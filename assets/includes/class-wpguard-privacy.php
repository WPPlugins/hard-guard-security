<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter -- Privacy callbacks read and anonymize fixed plugin-owned tables derived from the WordPress prefix.

/**
 * WordPress personal-data exporter and eraser integration.
 *
 * Security records are anonymized instead of silently deleting unrelated event
 * metadata. Antispam incidents and active lockout records tied to the requested
 * email address are removed. Secret values and password hashes are never
 * included in exports.
 */
final class WPGUARD_Privacy {
	private const PAGE_SIZE = 100;

	/** @var string[] */
	private const USER_META_KEYS = array(
		'wpguard_interface_language',
		'wpguard_app_password_last_ips',
		'wpguard_2fa_method',
		'wpguard_2fa_totp_secret',
		'wpguard_2fa_pending_totp',
		'wpguard_2fa_pending_email',
		'wpguard_2fa_recovery_codes',
		'wpguard_2fa_last_counter',
		'wpguard_2fa_grace_deadline',
	);

	public static function hooks(): void {
		add_filter( 'wp_privacy_personal_data_exporters', array( __CLASS__, 'register_exporter' ) );
		add_filter( 'wp_privacy_personal_data_erasers', array( __CLASS__, 'register_eraser' ) );
	}

	/** @param array<string,array<string,mixed>> $exporters */
	public static function register_exporter( array $exporters ): array {
		$exporters['hard-guard-security'] = array(
			'exporter_friendly_name' => __( 'Hard Guard Security security data', 'hard-guard-security' ),
			'callback'               => array( __CLASS__, 'export' ),
		);
		return $exporters;
	}

	/** @param array<string,array<string,mixed>> $erasers */
	public static function register_eraser( array $erasers ): array {
		$erasers['hard-guard-security'] = array(
			'eraser_friendly_name' => __( 'Hard Guard Security security data', 'hard-guard-security' ),
			'callback'             => array( __CLASS__, 'erase' ),
		);
		return $erasers;
	}

	/**
	 * @return array{data:array<int,array<string,mixed>>,done:bool}
	 */
	public static function export( string $email_address, int $page = 1 ): array {
		global $wpdb;

		$page   = max( 1, $page );
		$offset = ( $page - 1 ) * self::PAGE_SIZE;
		$user   = get_user_by( 'email', $email_address );
		$data   = array();
		$done   = true;

		if ( 1 === $page && $user instanceof WP_User ) {
			$data[] = self::export_user_settings( $user );
		}

		$events_table = WPGUARD_Activator::events_table();
		if ( self::table_exists( $events_table ) ) {
			$event_rows = self::matching_events( $email_address, $user, $offset );
			foreach ( $event_rows as $row ) {
				$data[] = self::event_export_item( $row );
			}
			$done = $done && count( $event_rows ) < self::PAGE_SIZE;
		}

		$lockouts_table = WPGUARD_Activator::lockouts_table();
		if ( self::table_exists( $lockouts_table ) ) {
			$identifiers = self::user_identifiers( $email_address, $user );
			$rows = $wpdb->get_results( $wpdb->prepare( 'SELECT * FROM %i WHERE username IN (%s,%s) ORDER BY last_attempt DESC LIMIT %d OFFSET %d', $lockouts_table, $identifiers[0], $identifiers[1], self::PAGE_SIZE, $offset ) );
			foreach ( (array) $rows as $row ) {
				$data[] = array(
					'group_id'    => 'hard-guard-security-lockouts',
					'group_label' => __( 'Hard Guard Security lockout records', 'hard-guard-security' ),
					'item_id'     => 'wpguard-lockout-' . sanitize_key( (string) $row->key_hash ),
					'data'        => self::named_values(
						array(
							__( 'IP address', 'hard-guard-security' )   => (string) $row->ip,
							__( 'Username', 'hard-guard-security' )     => (string) $row->username,
							__( 'Failures', 'hard-guard-security' )     => (int) $row->failures,
							__( 'Locked until', 'hard-guard-security' ) => (string) $row->locked_until,
							__( 'Last attempt', 'hard-guard-security' ) => (string) $row->last_attempt,
						)
					),
				);
			}
			$done = $done && count( (array) $rows ) < self::PAGE_SIZE;
		}

		$spam_table = WPGUARD_Activator::spam_table();
		if ( self::table_exists( $spam_table ) ) {
			$hashes = self::email_hashes( $email_address );
			$rows   = $wpdb->get_results(
				$wpdb->prepare(
					'SELECT * FROM %i WHERE email_hash IN (%s,%s) ORDER BY id ASC LIMIT %d OFFSET %d',
					$spam_table,
					$hashes[0],
					$hashes[1],
					self::PAGE_SIZE,
					$offset
				)
			);
			foreach ( (array) $rows as $row ) {
				$data[] = array(
					'group_id'    => 'hard-guard-security-antispam',
					'group_label' => __( 'Hard Guard Security antispam incidents', 'hard-guard-security' ),
					'item_id'     => 'wpguard-spam-' . absint( $row->id ),
					'data'        => self::named_values(
						array(
							__( 'Time', 'hard-guard-security' )            => (string) $row->created_at,
							__( 'Source', 'hard-guard-security' )          => (string) $row->source,
							__( 'Status', 'hard-guard-security' )          => (string) $row->status,
							__( 'IP address', 'hard-guard-security' )      => (string) $row->ip,
							__( 'Identity', 'hard-guard-security' )        => (string) $row->identity,
							__( 'Email domain', 'hard-guard-security' )    => (string) $row->email_domain,
							__( 'Country', 'hard-guard-security' )         => (string) $row->country,
							__( 'Risk score', 'hard-guard-security' )      => (int) $row->score,
							__( 'Reasons', 'hard-guard-security' )         => self::decode_json_for_export( (string) $row->reasons ),
							__( 'Content excerpt', 'hard-guard-security' ) => (string) $row->content_excerpt,
							__( 'Request path', 'hard-guard-security' )    => (string) $row->request_uri,
						)
					),
				);
			}
			$done = $done && count( (array) $rows ) < self::PAGE_SIZE;
		}

		return array( 'data' => $data, 'done' => $done );
	}

	/**
	 * @return array{items_removed:bool,items_retained:bool,messages:string[],done:bool}
	 */
	public static function erase( string $email_address, int $page = 1 ): array {
		global $wpdb;

		$page          = max( 1, $page );
		$offset        = ( $page - 1 ) * self::PAGE_SIZE;
		$user          = get_user_by( 'email', $email_address );
		$items_removed = false;
		$items_retained = false;
		$messages      = array();
		$done          = true;

		if ( 1 === $page && $user instanceof WP_User ) {
			foreach ( self::USER_META_KEYS as $key ) {
				if ( metadata_exists( 'user', $user->ID, $key ) ) {
					delete_user_meta( $user->ID, $key );
					$items_removed = true;
				}
			}
			$messages[] = __( 'Hard Guard Security user preferences, 2FA configuration, recovery-code hashes, and Application Password IP history were removed. The user may need to configure 2FA again.', 'hard-guard-security' );
		}

		$events_table = WPGUARD_Activator::events_table();
		if ( self::table_exists( $events_table ) ) {
			$rows = self::matching_events( $email_address, $user, 0 );
			foreach ( $rows as $row ) {
				$anonymous_ip = '' !== (string) $row->ip ? (string) wp_privacy_anonymize_data( 'ip', (string) $row->ip ) : '';
				$wpdb->update(
					$events_table,
					array(
						'ip'             => $anonymous_ip,
						'username'       => '',
						'actor_user_id'  => 0,
						'actor_username' => '',
						'actor_role'     => '',
						'request_path'   => '',
						'object_name'    => 'user' === (string) $row->object_type ? '' : (string) $row->object_name,
						'context'        => null,
					),
					array( 'id' => absint( $row->id ) ),
					array( '%s', '%s', '%d', '%s', '%s', '%s', '%s', '%s' ),
					array( '%d' )
				);
				$items_removed = true;
				$items_retained = true;
			}
			if ( ! empty( $rows ) ) {
				$messages[] = __( 'Matching Audit Log records were anonymized. Non-personal event metadata was retained for security and integrity purposes.', 'hard-guard-security' );
			}
			$done = $done && count( $rows ) < self::PAGE_SIZE;
		}

		$lockouts_table = WPGUARD_Activator::lockouts_table();
		if ( self::table_exists( $lockouts_table ) ) {
			$identifiers  = self::user_identifiers( $email_address, $user );
			$keys = $wpdb->get_col( $wpdb->prepare( 'SELECT key_hash FROM %i WHERE username IN (%s,%s) ORDER BY key_hash ASC LIMIT %d', $lockouts_table, $identifiers[0], $identifiers[1], self::PAGE_SIZE ) );
			foreach ( (array) $keys as $key_hash ) {
				$wpdb->delete( $lockouts_table, array( 'key_hash' => (string) $key_hash ), array( '%s' ) );
				$items_removed = true;
			}
			$done = $done && count( (array) $keys ) < self::PAGE_SIZE;
		}

		$spam_table = WPGUARD_Activator::spam_table();
		if ( self::table_exists( $spam_table ) ) {
			$hashes = self::email_hashes( $email_address );
			$ids = $wpdb->get_col(
				$wpdb->prepare(
					'SELECT id FROM %i WHERE email_hash IN (%s,%s) ORDER BY id ASC LIMIT %d',
					$spam_table,
					$hashes[0],
					$hashes[1],
					self::PAGE_SIZE
				)
			);
			foreach ( (array) $ids as $id ) {
				$wpdb->delete( $spam_table, array( 'id' => absint( $id ) ), array( '%d' ) );
				$items_removed = true;
			}
			$done = $done && count( (array) $ids ) < self::PAGE_SIZE;
		}

		return array(
			'items_removed'  => $items_removed,
			'items_retained' => $items_retained,
			'messages'       => array_values( array_unique( $messages ) ),
			'done'           => $done,
		);
	}

	/** @return array<string,mixed> */
	private static function export_user_settings( WP_User $user ): array {
		$method         = (string) get_user_meta( $user->ID, 'wpguard_2fa_method', true );
		$recovery_codes = get_user_meta( $user->ID, 'wpguard_2fa_recovery_codes', true );
		$app_ips        = get_user_meta( $user->ID, 'wpguard_app_password_last_ips', true );
		return array(
			'group_id'    => 'hard-guard-security-account',
			'group_label' => __( 'Hard Guard Security account security settings', 'hard-guard-security' ),
			'item_id'     => 'wpguard-user-' . absint( $user->ID ),
			'data'        => self::named_values(
				array(
					__( 'Two-factor authentication method', 'hard-guard-security' ) => '' !== $method ? $method : 'off',
					__( 'Recovery codes remaining', 'hard-guard-security' )        => is_array( $recovery_codes ) ? count( $recovery_codes ) : 0,
					__( '2FA setup deadline', 'hard-guard-security' )              => (string) get_user_meta( $user->ID, 'wpguard_2fa_grace_deadline', true ),
					__( 'Stored Application Password IP entries', 'hard-guard-security' ) => is_array( $app_ips ) ? count( $app_ips ) : 0,
				)
			),
		);
	}

	/** @return object[] */
	private static function matching_events( string $email_address, $user, int $offset ): array {
		global $wpdb;
		$table       = WPGUARD_Activator::events_table();
		$identifiers = self::user_identifiers( $email_address, $user );
		$user_id     = $user instanceof WP_User ? absint( $user->ID ) : 0;
		return (array) $wpdb->get_results(
			$wpdb->prepare(
				'SELECT * FROM %i WHERE (username IN (%s,%s) OR actor_username IN (%s,%s) OR (%d > 0 AND actor_user_id = %d)) ORDER BY id ASC LIMIT %d OFFSET %d',
				$table, $identifiers[0], $identifiers[1], $identifiers[0], $identifiers[1], $user_id, $user_id, self::PAGE_SIZE, $offset
			)
		);
	}

	private static function event_export_item( object $row ): array {
		return array(
			'group_id'    => 'hard-guard-security-audit-log',
			'group_label' => __( 'Hard Guard Security Audit Log', 'hard-guard-security' ),
			'item_id'     => 'wpguard-event-' . absint( $row->id ),
			'data'        => self::named_values(
				array(
					__( 'Time', 'hard-guard-security' )         => (string) $row->created_at,
					__( 'Event type', 'hard-guard-security' )   => (string) $row->event_type,
					__( 'Severity', 'hard-guard-security' )     => (string) $row->severity,
					__( 'Category', 'hard-guard-security' )     => (string) $row->category,
					__( 'Result', 'hard-guard-security' )       => (string) $row->result,
					__( 'IP address', 'hard-guard-security' )   => (string) $row->ip,
					__( 'Username', 'hard-guard-security' )     => (string) $row->username,
					__( 'Actor username', 'hard-guard-security' ) => (string) $row->actor_username,
					__( 'Request path', 'hard-guard-security' ) => (string) $row->request_path,
					__( 'Object type', 'hard-guard-security' )  => (string) $row->object_type,
					__( 'Object name', 'hard-guard-security' )  => (string) $row->object_name,
					__( 'Message', 'hard-guard-security' )      => (string) $row->message,
					__( 'Technical context', 'hard-guard-security' ) => self::decode_json_for_export( (string) $row->context ),
				)
			),
		);
	}

	/** @param array<string,mixed> $values
	 *  @return array<int,array{name:string,value:mixed}>
	 */
	private static function named_values( array $values ): array {
		$out = array();
		foreach ( $values as $name => $value ) {
			if ( '' === $value || null === $value || array() === $value ) {
				continue;
			}
			$out[] = array( 'name' => (string) $name, 'value' => $value );
		}
		return $out;
	}

	/** @return string[] */
	private static function user_identifiers( string $email_address, $user ): array {
		$login = $user instanceof WP_User ? (string) $user->user_login : '';
		return array( strtolower( trim( $email_address ) ), strtolower( trim( $login ) ) );
	}

	/** @return string[] */
	private static function email_hashes( string $email_address ): array {
		$email = strtolower( trim( sanitize_email( $email_address ) ) );
		return array(
			hash_hmac( 'sha256', 'email|' . $email, wp_salt( 'auth' ) ),
			hash( 'sha256', $email ),
		);
	}

	private static function decode_json_for_export( string $value ): string {
		$decoded = json_decode( $value, true );
		return is_array( $decoded ) ? (string) wp_json_encode( $decoded, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_PRETTY_PRINT ) : $value;
	}

	private static function table_exists( string $table ): bool {
		global $wpdb;
		return $table === (string) $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', $wpdb->esc_like( $table ) ) );
	}
}
