<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Periodically detects administrator role grants that bypass WordPress hooks,
 * such as edits to wp_users/wp_usermeta through phpMyAdmin or direct SQL.
 */
final class WPGUARD_DB_Admin_Monitor {
	private const CRON_HOOK = 'wpguard_db_admin_monitor_check';
	private const CRON_INTERVAL = 'wpguard_every_five_minutes';
	private const SNAPSHOT = 'wpguard_db_admin_monitor_snapshot';
	private const LOCK = 'wpguard_db_admin_monitor_lock';

	public static function hooks(): void {
		add_filter( 'cron_schedules', array( self::class, 'cron_schedules' ) );
		add_action( self::CRON_HOOK, array( self::class, 'check' ) );
		add_action( 'update_option_' . WPGUARD_Settings::OPTION, array( self::class, 'settings_changed' ), 20, 3 );
		add_action( 'add_option_' . WPGUARD_Settings::OPTION, array( self::class, 'settings_added' ), 20, 2 );
		add_action( 'set_user_role', array( self::class, 'role_set' ), 20, 3 );
		add_action( 'add_user_role', array( self::class, 'role_added' ), 20, 2 );
		add_action( 'remove_user_role', array( self::class, 'role_removed' ), 20, 2 );
		add_action( 'user_register', array( self::class, 'user_registered' ), 40, 1 );
		add_action( 'deleted_user', array( self::class, 'user_deleted' ), 20, 1 );
	}

	/** @param array<string,mixed> $schedules @return array<string,mixed> */
	public static function cron_schedules( array $schedules ): array {
		$schedules[ self::CRON_INTERVAL ] = array(
			'interval' => 5 * MINUTE_IN_SECONDS,
			'display'  => __( 'Every 5 minutes (Hard Guard admin monitor)', 'hard-guard-security' ),
		);
		return $schedules;
	}

	/** @param array<string,mixed> $old @param array<string,mixed> $new */
	public static function settings_changed( $old, $new, string $option = '' ): void {
		$was_enabled = is_array( $old ) && ! empty( $old['notify_db_admin_changes'] );
		$is_enabled = is_array( $new ) && ! empty( $new['notify_db_admin_changes'] );
		if ( $is_enabled && ! $was_enabled ) {
			self::seed_snapshot();
		}
		self::sync_schedule( $is_enabled );
	}

	/** @param mixed $new */
	public static function settings_added( string $option, $new ): void {
		self::settings_changed( array(), $new, $option );
	}

	public static function sync_schedule( ?bool $enabled = null ): void {
		$enabled = null !== $enabled ? $enabled : (bool) WPGUARD_Settings::get( 'notify_db_admin_changes' );
		if ( ! $enabled ) {
			wp_clear_scheduled_hook( self::CRON_HOOK );
			return;
		}
		// This never sends a first-run alert for existing administrators.
		if ( false === get_option( self::SNAPSHOT, false ) ) {
			self::seed_snapshot();
		}
		if ( ! wp_next_scheduled( self::CRON_HOOK ) ) {
			wp_schedule_event( time() + 5 * MINUTE_IN_SECONDS, self::CRON_INTERVAL, self::CRON_HOOK );
		}
	}

	/** Save a starting point before the first scheduled check. */
	private static function seed_snapshot(): void {
		$admins = self::current_admins();
		if ( null !== $admins ) {
			update_option( self::SNAPSHOT, array_keys( $admins ), false );
		}
	}

	/**
	 * Read the database directly rather than WP_User_Query or cached usermeta:
	 * direct phpMyAdmin changes do not invalidate WordPress object caches.
	 *
	 * @return array<int,array<string,mixed>>|null Null indicates a failed DB query.
	 */
	private static function current_admins(): ?array {
		global $wpdb;
		$key = $wpdb->prefix . 'capabilities';
		// wp_users/wp_usermeta are canonical WordPress table names, not user input.
		$rows = $wpdb->get_results(
			$wpdb->prepare(
				"SELECT u.ID, u.user_login, u.user_email, m.meta_value
				FROM {$wpdb->users} u
				INNER JOIN {$wpdb->usermeta} m ON m.user_id = u.ID
				WHERE m.meta_key = %s AND m.meta_value LIKE %s",
				$key,
				'%' . $wpdb->esc_like( 'administrator' ) . '%'
			),
			ARRAY_A
		);
		if ( ! is_array( $rows ) ) {
			return null;
		}
		$admins = array();
		foreach ( $rows as $row ) {
			$raw = (string) ( $row['meta_value'] ?? '' );
			// Serialized roles may be attacker-controlled. Never instantiate objects.
			$capabilities = @unserialize( $raw, array( 'allowed_classes' => false ) ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.serialize_unserialize -- Safe read of WP native serialized capabilities (no class instantiation).
			if ( ! is_array( $capabilities ) || empty( $capabilities['administrator'] ) ) {
				continue;
			}
			$id = (int) ( $row['ID'] ?? 0 );
			if ( $id > 0 ) {
				$admins[ $id ] = array(
					'ID'         => $id,
					'user_login' => (string) ( $row['user_login'] ?? '' ),
					'user_email' => (string) ( $row['user_email'] ?? '' ),
				);
			}
		}
		return $admins;
	}

	public static function check(): void {
		if ( ! WPGUARD_Settings::get( 'notify_db_admin_changes' ) || ! self::lock() ) {
			return;
		}
		try {
			$admins = self::current_admins();
			if ( null === $admins ) {
				return; // Keep baseline intact for a later retry if the DB is unavailable.
			}
			$prior = get_option( self::SNAPSHOT, false );
			if ( ! is_array( $prior ) ) {
				update_option( self::SNAPSHOT, array_keys( $admins ), false );
				return;
			}
			$known = array_fill_keys( array_map( 'intval', $prior ), true );
			foreach ( $admins as $id => $admin ) {
				if ( isset( $known[ $id ] ) ) {
					continue;
				}
				$context = array(
					'change'          => 'administrator_role_detected',
					'detection_method'=> 'direct_database_comparison',
					'target_user_id'  => $id,
					'target_username' => $admin['user_login'],
					'target_email'    => $admin['user_email'],
					'site_id'         => function_exists( 'get_current_blog_id' ) ? (int) get_current_blog_id() : 0,
					'actor_username'  => '', // Database changes cannot reliably identify their author or IP.
				);
				$message = __( 'Administrator privileges appeared since the previous database check. The change could have been made using phpMyAdmin or another direct database method. Its source cannot be determined.', 'hard-guard-security' );
				WPGUARD_Logger::log_event( 'admin_db_change_detected', array(
					'message'       => $message,
					'category'      => 'users',
					'severity'      => 'critical',
					'source'        => 'cron',
					'action'        => 'detect_administrator',
					'result'        => 'unknown',
					'actor_user_id' => 0,
					'object_type'   => 'user',
					'object_id'     => (string) $id,
					'object_name'   => $admin['user_login'],
					'username'      => $admin['user_login'],
					'context'       => $context,
					'notify'        => false,
				) );
				WPGUARD_Notifications::handle_event( 'admin_db_change_notice', '', $admin['user_login'], $message, $context );
			}
			// Also forget removed/demoted admins so a later re-grant is detected.
			update_option( self::SNAPSHOT, array_keys( $admins ), false );
		} finally {
			delete_option( self::LOCK );
		}
	}

	/** An atomic option insert prevents overlapping cron checks. */
	private static function lock(): bool {
		$now = time();
		if ( add_option( self::LOCK, $now, '', false ) ) {
			return true;
		}
		$existing = (int) get_option( self::LOCK, 0 );
		if ( $existing > 0 && $existing < $now - 120 ) {
			delete_option( self::LOCK );
			return add_option( self::LOCK, $now, '', false );
		}
		return false;
	}

	/** Admins created through the WordPress API are handled by immediate notifications. */
	private static function remember_role( int $user_id, bool $is_admin ): void {
		if ( ! WPGUARD_Settings::get( 'notify_db_admin_changes' ) ) {
			return;
		}
		$prior = get_option( self::SNAPSHOT, false );
		if ( ! is_array( $prior ) ) {
			return;
		}
		$known = array_fill_keys( array_map( 'intval', $prior ), true );
		if ( $is_admin ) {
			$known[ $user_id ] = true;
		} else {
			unset( $known[ $user_id ] );
		}
		update_option( self::SNAPSHOT, array_keys( $known ), false );
	}

	/** @param string[] $old_roles */
	public static function role_set( int $id, string $role, array $old_roles ): void {
		if ( 'administrator' === $role || in_array( 'administrator', $old_roles, true ) ) {
			self::remember_role( $id, 'administrator' === $role );
		}
	}

	public static function role_added( int $id, string $role ): void {
		if ( 'administrator' === $role ) {
			self::remember_role( $id, true );
		}
	}

	public static function role_removed( int $id, string $role ): void {
		if ( 'administrator' === $role ) {
			self::remember_role( $id, false );
		}
	}

	public static function user_registered( int $id ): void {
		$user = get_userdata( $id );
		if ( $user instanceof WP_User && in_array( 'administrator', (array) $user->roles, true ) ) {
			self::remember_role( $id, true );
		}
	}

	public static function user_deleted( int $id ): void {
		self::remember_role( $id, false );
	}
}
