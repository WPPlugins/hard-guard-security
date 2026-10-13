<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class WPGUARD_Notifications {
	/** @var array<string,array<string,mixed>> Administrator grants are deferred until user_register has had a chance to run. */
	private static array $pending_admin_grants = array();
	/** @var array<string,bool> Prevent two alerts for one account/change in a single request. */
	private static array $reported_admins = array();

	public static function hooks(): void {
		add_action( 'user_register', array( self::class, 'administrator_registered' ), 30, 1 );
		add_action( 'set_user_role', array( self::class, 'administrator_role_set' ), 10, 3 );
		add_action( 'add_user_role', array( self::class, 'administrator_role_added' ), 10, 2 );
		add_action( 'shutdown', array( self::class, 'flush_admin_grants' ), 10 );
	}

	private static function admin_alerts_enabled(): bool {
		return (bool) WPGUARD_Settings::get( 'notifications_enabled' ) && (bool) WPGUARD_Settings::get( 'notify_new_admin' );
	}

	/** WordPress creates a user with their role before firing user_register. */
	public static function administrator_registered( int $user_id ): void {
		unset( self::$pending_admin_grants[ self::admin_key( $user_id ) ] );
		if ( ! self::admin_alerts_enabled() ) {
			return;
		}
		$user = get_userdata( $user_id );
		if ( $user instanceof WP_User && in_array( 'administrator', (array) $user->roles, true ) ) {
			self::send_admin_alert( 'admin_created_notice', $user, self::admin_context( $user, 'account_created' ) );
		}
	}

	/** @param string[] $old_roles */
	public static function administrator_role_set( int $user_id, string $role, array $old_roles ): void {
		if ( 'administrator' === $role && ! in_array( 'administrator', $old_roles, true ) ) {
			self::queue_admin_grant( $user_id );
		}
	}

	public static function administrator_role_added( int $user_id, string $role ): void {
		if ( 'administrator' === $role ) {
			self::queue_admin_grant( $user_id );
		}
	}

	private static function queue_admin_grant( int $user_id ): void {
		$key = self::admin_key( $user_id );
		if ( ! self::admin_alerts_enabled() || isset( self::$pending_admin_grants[ $key ] ) ) {
			return;
		}
		$user = get_userdata( $user_id );
		if ( $user instanceof WP_User ) {
			self::$pending_admin_grants[ $key ] = self::admin_context( $user, 'administrator_role_granted' );
		}
	}

	/** Send promotions at request end so a new registration triggers one creation alert, not two emails. */
	public static function flush_admin_grants(): void {
		$pending = self::$pending_admin_grants;
		self::$pending_admin_grants = array();
		if ( ! self::admin_alerts_enabled() ) {
			return;
		}
		foreach ( $pending as $context ) {
			$site_id = (int) ( $context['site_id'] ?? 0 );
			$switch = $site_id > 0 && function_exists( 'switch_to_blog' ) && function_exists( 'restore_current_blog' ) && (int) get_current_blog_id() !== $site_id;
			if ( $switch ) {
				switch_to_blog( $site_id );
			}
			$user = get_userdata( (int) $context['target_user_id'] );
			if ( $user instanceof WP_User ) {
				self::send_admin_alert( 'admin_granted_notice', $user, $context );
			}
			if ( $switch ) {
				restore_current_blog();
			}
		}
	}

	/** @return array<string,mixed> */
	private static function admin_context( WP_User $user, string $change ): array {
		$actor = wp_get_current_user();
		return array(
			'change'          => $change,
			'site_id'         => function_exists( 'get_current_blog_id' ) ? (int) get_current_blog_id() : 0,
			'target_user_id'  => (int) $user->ID,
			'target_username' => (string) $user->user_login,
			'target_email'    => (string) $user->user_email,
			'actor_user_id'   => $actor instanceof WP_User ? (int) $actor->ID : 0,
			'actor_username'  => $actor instanceof WP_User ? (string) $actor->user_login : '',
		);
	}

	private static function admin_key( int $user_id ): string {
		return ( function_exists( 'get_current_blog_id' ) ? (int) get_current_blog_id() : 0 ) . ':' . $user_id;
	}

	/** @param array<string,mixed> $context */
	private static function send_admin_alert( string $type, WP_User $user, array $context ): void {
		$key = self::admin_key( (int) $user->ID );
		if ( isset( self::$reported_admins[ $key ] ) ) {
			return;
		}
		self::$reported_admins[ $key ] = true;
		$ip = class_exists( 'WPGUARD_IP', false ) ? WPGUARD_IP::client_ip() : '';
		self::handle_event(
			$type,
			(string) $ip,
			(string) $user->user_login,
			__( 'An administrator account was added or administrator access was granted.', 'hard-guard-security' ),
			$context
		);
	}

	/** @param array<string,mixed> $context */
	public static function handle_event( string $type, string $ip, string $username, string $message, array $context ): void {
		if ( ! WPGUARD_Settings::get( 'notifications_enabled' ) || ! self::event_enabled( $type, $context ) ) {
			return;
		}

		$cooldown = max( 0, min( 1440, (int) WPGUARD_Settings::get( 'notification_cooldown_minutes' ) ) );
		$key = 'wpguard_notice_mail_' . substr( hash( 'sha256', $type . '|' . $ip . '|' . strtolower( $username ) ), 0, 40 );
		if ( $cooldown > 0 && get_transient( $key ) ) {
			return;
		}

		$recipients = self::recipients();
		if ( empty( $recipients ) ) {
			return;
		}

		WPGUARD_Language::with_notification_locale(
			static function () use ( $type, $ip, $username, $message, $context, $recipients, $cooldown, $key ): void {
				$site_name = wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES );
				$subject = sprintf( '[Hard Guard Security] %s — %s', self::event_label( $type ), $site_name );
				$lines = array(
					/* translators: %s: site URL. */
					sprintf( __( 'Site: %s', 'hard-guard-security' ), home_url( '/' ) ),
					/* translators: %s: security event label. */
					sprintf( __( 'Event: %s', 'hard-guard-security' ), self::event_label( $type ) ),
					/* translators: %s: UTC date and time. */
					sprintf( __( 'Time (UTC): %s', 'hard-guard-security' ), current_time( 'mysql', true ) ),
					/* translators: %s: IP address. */
					sprintf( __( 'IP address: %s', 'hard-guard-security' ), '' !== $ip ? $ip : '-' ),
					/* translators: %s: WordPress username. */
					sprintf( __( 'Username: %s', 'hard-guard-security' ), '' !== $username ? $username : '-' ),
					/* translators: %s: localized security-event message. */
					sprintf( __( 'Message: %s', 'hard-guard-security' ), self::event_message( $type, $message ) ),
				);
				if ( in_array( $type, array( 'admin_created_notice', 'admin_granted_notice', 'admin_db_change_notice' ), true ) ) {
					$lines[] = sprintf( __( 'Account email: %s', 'hard-guard-security' ), (string) ( $context['target_email'] ?? '-' ) );
					$lines[] = sprintf( __( 'Changed by: %s', 'hard-guard-security' ), ! empty( $context['actor_username'] ) ? (string) $context['actor_username'] : __( 'Unknown (direct database checks cannot identify who made the change)', 'hard-guard-security' ) );
				}
				if ( ! empty( $context ) ) {
					$lines[] = __( 'Technical details:', 'hard-guard-security' ) . ' ' . wp_json_encode( $context, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE );
				}
				$lines[] = __( 'Security logs:', 'hard-guard-security' ) . ' ' . admin_url( 'admin.php?page=wpguard-logs' );
				$lines[] = '';
				$lines[] = __( 'This notification was generated by Hard Guard Security.', 'hard-guard-security' );

				if ( WPGUARD_Mailer::send( $recipients, $subject, implode( "\n", $lines ), array( 'Content-Type: text/plain; charset=UTF-8' ) ) ) {
					if ( $cooldown > 0 ) {
						set_transient( $key, 1, $cooldown * MINUTE_IN_SECONDS );
					}
					return;
				}

				WPGUARD_Logger::log( 'notification_mail_failed', $ip, $username, __( 'A configured security notification could not be sent.', 'hard-guard-security' ), array( 'source_event' => $type ), false );
			}
		);
	}

	/** @return string[] */
	public static function recipients(): array {
		$raw = (string) WPGUARD_Settings::get( 'notification_recipients' );
		if ( '' === trim( $raw ) ) {
			$raw = (string) get_option( 'admin_email', '' );
		}
		$items = preg_split( '/[\s,;]+/', $raw ) ?: array();
		$out = array();
		foreach ( $items as $item ) {
			$email = sanitize_email( $item );
			if ( is_email( $email ) ) {
				$out[ strtolower( $email ) ] = $email;
			}
		}
		return array_values( $out );
	}

	/** @param array<string,mixed> $context */
	private static function event_enabled( string $type, array $context ): bool {
		$map = array(
			'lockout'            => 'notify_lockout',
			'blacklist_block'     => 'notify_blacklist_block',
			'login_failed'       => 'notify_login_failed',
			'admin_created_notice' => 'notify_new_admin',
			'admin_granted_notice' => 'notify_new_admin',
			'admin_db_change_notice' => 'notify_db_admin_changes',
			'twofa_failed'       => 'notify_twofa_failed',
			'twofa_locked'       => 'notify_twofa_failed',
			'twofa_recovery_used'=> 'notify_twofa_recovery',
			'app_password_created'   => 'notify_app_password_created',
			'app_password_deleted'   => 'notify_app_password_deleted',
			'app_password_first_use' => 'notify_app_password_first_use',
			'app_password_new_ip'    => 'notify_app_password_new_ip',
			'app_password_failed'    => 'notify_app_password_failed',
		);
		if ( 'login_success' === $type ) {
			$roles = isset( $context['roles'] ) && is_array( $context['roles'] ) ? $context['roles'] : array();
			return (bool) WPGUARD_Settings::get( 'notify_admin_login' ) && in_array( 'administrator', $roles, true );
		}
		return isset( $map[ $type ] ) && (bool) WPGUARD_Settings::get( $map[ $type ] );
	}

	private static function event_label( string $type ): string {
		$labels = array(
			'lockout'             => __( 'Login source blocked', 'hard-guard-security' ),
			'blacklist_block'      => __( 'Blacklisted address blocked', 'hard-guard-security' ),
			'login_failed'        => __( 'Failed login attempt', 'hard-guard-security' ),
			'login_success'       => __( 'Administrator login', 'hard-guard-security' ),
			'admin_created_notice' => __( 'New administrator account created', 'hard-guard-security' ),
			'admin_granted_notice' => __( 'Administrator privileges granted', 'hard-guard-security' ),
			'admin_db_change_notice' => __( 'Administrator detected by database check', 'hard-guard-security' ),
			'twofa_failed'        => __( 'Failed two-factor challenge', 'hard-guard-security' ),
			'twofa_locked'        => __( 'Two-factor challenge blocked', 'hard-guard-security' ),
			'twofa_recovery_used' => __( 'Two-factor recovery code used', 'hard-guard-security' ),
			'app_password_created'   => __( 'Application Password created', 'hard-guard-security' ),
			'app_password_deleted'   => __( 'Application Password revoked', 'hard-guard-security' ),
			'app_password_first_use' => __( 'Application Password first used', 'hard-guard-security' ),
			'app_password_new_ip'    => __( 'Application Password used from a new IP', 'hard-guard-security' ),
			'app_password_failed'    => __( 'Application Password authentication failed', 'hard-guard-security' ),
		);
		return $labels[ $type ] ?? $type;
	}

	private static function event_message( string $type, string $fallback ): string {
		$messages = array(
			'lockout'                => __( 'A login source was blocked after reaching the configured failed-login limit.', 'hard-guard-security' ),
			'blacklist_block'        => __( 'An address listed in the Hard Guard Security blacklist was blocked.', 'hard-guard-security' ),
			'login_failed'           => __( 'A login attempt failed.', 'hard-guard-security' ),
			'login_success'          => __( 'An administrator signed in successfully.', 'hard-guard-security' ),
			'admin_created_notice'    => __( 'A new WordPress administrator account was created.', 'hard-guard-security' ),
			'admin_granted_notice'    => __( 'Administrator privileges were granted to an existing WordPress user.', 'hard-guard-security' ),
			'admin_db_change_notice' => __( 'Administrator privileges were detected during a direct database check. The source of the change is unknown.', 'hard-guard-security' ),
			'twofa_failed'           => __( 'A two-factor authentication challenge failed.', 'hard-guard-security' ),
			'twofa_locked'           => __( 'A two-factor authentication challenge was blocked.', 'hard-guard-security' ),
			'twofa_recovery_used'    => __( 'A two-factor recovery code was used.', 'hard-guard-security' ),
			'app_password_created'   => __( 'An Application Password was created.', 'hard-guard-security' ),
			'app_password_deleted'   => __( 'An Application Password was revoked.', 'hard-guard-security' ),
			'app_password_first_use' => __( 'An Application Password was used for the first time.', 'hard-guard-security' ),
			'app_password_new_ip'    => __( 'An Application Password was used from a new IP address.', 'hard-guard-security' ),
			'app_password_failed'    => __( 'Application Password authentication failed.', 'hard-guard-security' ),
		);
		return $messages[ $type ] ?? $fallback;
	}
}
