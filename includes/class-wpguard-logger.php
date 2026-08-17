<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter -- Security event and lockout writes use fixed plugin-owned tables and must not be cached.


final class WPGUARD_Logger {
	private static string $request_id = '';

	/**
	 * Backward-compatible logger used throughout Hard Guard Security.
	 *
	 * @param array<string,mixed> $context
	 */
	public static function log( string $type, string $ip = '', string $username = '', string $message = '', array $context = array(), bool $notify = true ): void {
		$audit = isset( $context['_audit'] ) && is_array( $context['_audit'] ) ? $context['_audit'] : array();
		unset( $context['_audit'] );
		self::write(
			$type,
			array_merge(
				$audit,
				array(
					'ip'       => $ip,
					'username' => $username,
					'message'  => $message,
					'context'  => $context,
					'notify'   => $notify,
				)
			)
		);
	}

	/** @param array<string,mixed> $data */
	public static function log_event( string $type, array $data = array() ): void {
		self::write( $type, $data );
	}

	/** @param array<string,mixed> $data */
	private static function write( string $type, array $data ): void {
		global $wpdb;
		$clean_type = substr( sanitize_key( $type ), 0, 100 );
		if ( '' === $clean_type ) {
			return;
		}

		$meta = WPGUARD_Event_Registry::get( $clean_type );
		$context = isset( $data['context'] ) && is_array( $data['context'] ) ? $data['context'] : array();
		$actor = self::actor( $data, $context );
		$object = self::object( $meta, $data, $context );
		$ip = isset( $data['ip'] ) ? (string) $data['ip'] : '';
		if ( '' === $ip && class_exists( 'WPGUARD_IP' ) && ! self::is_cli() ) {
			$ip = WPGUARD_IP::client_ip();
		}
		$source = isset( $data['source'] ) ? sanitize_key( (string) $data['source'] ) : self::source();
		$method = isset( $data['http_method'] ) ? strtoupper( sanitize_key( (string) $data['http_method'] ) ) : self::method();
		$path = isset( $data['request_path'] ) ? self::sanitize_path( (string) $data['request_path'] ) : self::request_path();
		$request_id = isset( $data['request_id'] ) && '' !== (string) $data['request_id'] ? substr( sanitize_text_field( (string) $data['request_id'] ), 0, 64 ) : self::request_id();
		$severity = self::allowed( (string) ( $data['severity'] ?? $meta['severity'] ), WPGUARD_Event_Registry::severities(), 'info' );
		$category = self::allowed( (string) ( $data['category'] ?? $meta['category'] ), WPGUARD_Event_Registry::categories(), 'system' );
		$result = self::allowed( (string) ( $data['result'] ?? $meta['result'] ), WPGUARD_Event_Registry::results(), 'unknown' );
		$action = substr( sanitize_key( (string) ( $data['action'] ?? $meta['action'] ) ), 0, 100 );
		$message = sanitize_textarea_field( (string) ( $data['message'] ?? '' ) );
		if ( '' !== $message && class_exists( 'WPGUARD_Language', false ) ) {
			$message = WPGUARD_Language::normalize_stored_catalog_text( $message );
		}
		$legacy_username = substr( sanitize_text_field( (string) ( $data['username'] ?? $actor['username'] ) ), 0, 191 );
		$created_at = isset( $data['created_at'] ) ? sanitize_text_field( (string) $data['created_at'] ) : current_time( 'mysql', true );
		$event_uuid = function_exists( 'wp_generate_uuid4' ) ? wp_generate_uuid4() : substr( hash( 'sha256', uniqid( '', true ) . wp_rand() ), 0, 36 );
		$site_id = isset( $data['site_id'] ) ? absint( $data['site_id'] ) : ( function_exists( 'get_current_blog_id' ) ? get_current_blog_id() : 0 );

		$record = array(
			'event_uuid'       => $event_uuid,
			'event_type'       => $clean_type,
			'severity'         => $severity,
			'category'         => $category,
			'action'           => $action,
			'result'           => $result,
			'ip'               => substr( sanitize_text_field( $ip ), 0, 45 ),
			'username'         => $legacy_username,
			'actor_user_id'    => (int) $actor['id'],
			'actor_username'   => substr( sanitize_text_field( (string) $actor['username'] ), 0, 191 ),
			'actor_role'       => substr( sanitize_key( (string) $actor['role'] ), 0, 100 ),
			'source'           => substr( $source, 0, 50 ),
			'http_method'      => substr( $method, 0, 10 ),
			'request_path'     => substr( $path, 0, 500 ),
			'request_id'       => $request_id,
			'object_type'      => substr( sanitize_key( (string) $object['type'] ), 0, 50 ),
			'object_id'        => substr( sanitize_text_field( (string) $object['id'] ), 0, 191 ),
			'object_name'      => substr( sanitize_text_field( (string) $object['name'] ), 0, 191 ),
			'message'          => $message,
			'context'          => empty( $context ) ? null : wp_json_encode( self::sanitize_context( $context ), JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE ),
			'site_id'          => $site_id,
			'schema_version'   => 1,
			'created_at'       => $created_at,
		);

		$inserted = $wpdb->insert(
			WPGUARD_Activator::events_table(),
			$record,
			array( '%s', '%s', '%s', '%s', '%s', '%s', '%s', '%s', '%d', '%s', '%s', '%s', '%s', '%s', '%s', '%s', '%s', '%s', '%s', '%s', '%d', '%d', '%s' )
		);
		if ( false === $inserted ) {
			return;
		}
		$record['id'] = (int) $wpdb->insert_id;

		$notify = ! array_key_exists( 'notify', $data ) || (bool) $data['notify'];
		if ( $notify && class_exists( 'WPGUARD_Notifications' ) ) {
			WPGUARD_Notifications::handle_event( $clean_type, (string) $record['ip'], $legacy_username, $message, $context );
		}
		if ( empty( $context['_skip_alert_rules'] ) && class_exists( 'WPGUARD_Alert_Rules' ) ) {
			WPGUARD_Alert_Rules::evaluate( $record );
		}
	}

	public static function cleanup(): void {
		global $wpdb;
		$table = WPGUARD_Activator::events_table();
		$retention = array(
			'critical' => max( 1, min( 3650, (int) WPGUARD_Settings::get( 'audit_retention_critical' ) ) ),
			'high'     => max( 1, min( 3650, (int) WPGUARD_Settings::get( 'audit_retention_high' ) ) ),
			'medium'   => max( 1, min( 3650, (int) WPGUARD_Settings::get( 'audit_retention_medium' ) ) ),
			'low'      => max( 1, min( 3650, (int) WPGUARD_Settings::get( 'audit_retention_low' ) ) ),
			'info'     => max( 1, min( 3650, (int) WPGUARD_Settings::get( 'audit_retention_info' ) ) ),
		);
		foreach ( $retention as $severity => $days ) {
			$cutoff = gmdate( 'Y-m-d H:i:s', time() - ( $days * DAY_IN_SECONDS ) );
			do {
				$deleted = $wpdb->query( $wpdb->prepare( 'DELETE FROM %i WHERE schema_version = 1 AND severity = %s AND created_at < %s LIMIT 5000', $table, $severity, $cutoff ) );
			} while ( 5000 === (int) $deleted );
		}
		$legacy_days = max( 1, min( 3650, (int) WPGUARD_Settings::get( 'log_retention_days' ) ) );
		$lockout_cutoff = gmdate( 'Y-m-d H:i:s', time() - ( $legacy_days * DAY_IN_SECONDS ) );
		$wpdb->query( $wpdb->prepare( 'DELETE FROM %i WHERE last_attempt < %s', WPGUARD_Activator::lockouts_table(), $lockout_cutoff ) );

		$max = max( 1000, min( 1000000, (int) WPGUARD_Settings::get( 'audit_max_events' ) ) );
		$cutoff_id = $wpdb->get_var( $wpdb->prepare( 'SELECT id FROM %i WHERE schema_version = 1 ORDER BY id DESC LIMIT 1 OFFSET %d', $table, $max - 1 ) );
		if ( null !== $cutoff_id ) {
			$wpdb->query( $wpdb->prepare( 'DELETE FROM %i WHERE schema_version = 1 AND id < %d', $table, (int) $cutoff_id ) );
		}
	}

	public static function clear(): int {
		global $wpdb;
		$count = (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM %i', WPGUARD_Activator::events_table() ) );
		$wpdb->query( $wpdb->prepare( 'DELETE FROM %i', WPGUARD_Activator::events_table() ) );
		return $count;
	}

	/** @param array<string,mixed> $data @param array<string,mixed> $context @return array{id:int,username:string,role:string} */
	private static function actor( array $data, array $context ): array {
		$id = absint( $data['actor_user_id'] ?? $context['actor_user_id'] ?? 0 );
		$username = sanitize_text_field( (string) ( $data['actor_username'] ?? '' ) );
		$role = sanitize_key( (string) ( $data['actor_role'] ?? '' ) );
		if ( 0 === $id && function_exists( 'get_current_user_id' ) ) {
			$id = get_current_user_id();
		}
		if ( 0 === $id && isset( $context['user_id'] ) ) {
			$id = absint( $context['user_id'] );
		}
		if ( $id > 0 && function_exists( 'get_userdata' ) ) {
			$user = get_userdata( $id );
			if ( $user ) {
				$username = (string) $user->user_login;
				if ( ! empty( $user->roles ) ) {
					$role = sanitize_key( (string) reset( $user->roles ) );
				}
			}
		}
		if ( '' === $username ) {
			$username = sanitize_text_field( (string) ( $data['username'] ?? '' ) );
		}
		return array( 'id' => $id, 'username' => $username, 'role' => $role );
	}

	/** @param array<string,string> $meta @param array<string,mixed> $data @param array<string,mixed> $context @return array{type:string,id:string,name:string} */
	private static function object( array $meta, array $data, array $context ): array {
		$type = sanitize_key( (string) ( $data['object_type'] ?? $meta['object_type'] ?? 'system' ) );
		$id = (string) ( $data['object_id'] ?? '' );
		$name = (string) ( $data['object_name'] ?? '' );
		if ( '' === $id ) {
			foreach ( array( 'target_user_id', 'user_id', 'post_id', 'comment_id', 'scan_id', 'finding_id', 'quarantine_id', 'record_id' ) as $key ) {
				if ( isset( $context[ $key ] ) ) {
					$id = (string) $context[ $key ];
					break;
				}
			}
		}
		if ( '' === $name ) {
			foreach ( array( 'target_username', 'plugin', 'plugin_name', 'theme', 'theme_name', 'post_title', 'path', 'setting', 'recipient', 'name' ) as $key ) {
				if ( isset( $context[ $key ] ) && is_scalar( $context[ $key ] ) ) {
					$name = (string) $context[ $key ];
					break;
				}
			}
		}
		return array( 'type' => $type, 'id' => $id, 'name' => $name );
	}

	private static function source(): string {
		if ( self::is_cli() ) {
			return 'wp_cli';
		}
		if ( defined( 'DOING_CRON' ) && DOING_CRON ) {
			return 'cron';
		}
		if ( defined( 'REST_REQUEST' ) && REST_REQUEST ) {
			return 'rest_api';
		}
		if ( function_exists( 'wp_doing_ajax' ) && wp_doing_ajax() ) {
			return 'ajax';
		}
		if ( is_admin() ) {
			return 'wordpress_admin';
		}
		if ( false !== strpos( self::request_path(), 'wp-login.php' ) ) {
			return 'login_page';
		}
		return 'frontend';
	}

	private static function is_cli(): bool {
		return defined( 'WP_CLI' ) && WP_CLI;
	}

	private static function method(): string {
		return isset( $_SERVER['REQUEST_METHOD'] ) ? substr( strtoupper( sanitize_key( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) ), 0, 10 ) : '';
	}

	private static function request_path(): string {
		$uri = isset( $_SERVER['REQUEST_URI'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '';
		return self::sanitize_path( $uri );
	}

	private static function sanitize_path( string $uri ): string {
		$path = wp_parse_url( $uri, PHP_URL_PATH );
		return is_string( $path ) ? sanitize_text_field( $path ) : '';
	}

	private static function request_id(): string {
		if ( '' !== self::$request_id ) {
			return self::$request_id;
		}
		$incoming = '';
		foreach ( array( 'HTTP_X_REQUEST_ID', 'HTTP_X_CORRELATION_ID' ) as $header ) {
			if ( ! empty( $_SERVER[ $header ] ) ) {
				$incoming = substr( sanitize_text_field( wp_unslash( $_SERVER[ $header ] ) ), 0, 64 );
				break;
			}
		}
		self::$request_id = '' !== $incoming ? $incoming : ( function_exists( 'wp_generate_uuid4' ) ? wp_generate_uuid4() : substr( hash( 'sha256', uniqid( '', true ) ), 0, 36 ) );
		return self::$request_id;
	}

	/** @param mixed $value @return mixed */
	private static function sanitize_context_value( $value, int $depth = 0 ) {
		if ( $depth > 4 ) {
			return '[depth limit]';
		}
		if ( is_array( $value ) ) {
			$out = array();
			foreach ( array_slice( $value, 0, 100, true ) as $key => $item ) {
				$key = sanitize_key( (string) $key );
				if ( self::sensitive_key( $key ) ) {
					$out[ $key ] = '[redacted]';
				} else {
					$out[ $key ] = self::sanitize_context_value( $item, $depth + 1 );
				}
			}
			return $out;
		}
		if ( is_object( $value ) ) {
			return '[object ' . sanitize_text_field( get_class( $value ) ) . ']';
		}
		if ( is_bool( $value ) || is_int( $value ) || is_float( $value ) || null === $value ) {
			return $value;
		}
		return substr( sanitize_textarea_field( (string) $value ), 0, 2000 );
	}

	/** @param array<string,mixed> $context @return array<string,mixed> */
	private static function sanitize_context( array $context ): array {
		return (array) self::sanitize_context_value( $context );
	}

	private static function sensitive_key( string $key ): bool {
		foreach ( array( 'password', 'pass', 'token', 'nonce', 'secret', 'authorization', 'cookie', 'api_key', 'recovery_code' ) as $needle ) {
			if ( false !== strpos( $key, $needle ) ) {
				return true;
			}
		}
		return false;
	}

	/** @param string[] $allowed */
	private static function allowed( string $value, array $allowed, string $fallback ): string {
		$value = sanitize_key( $value );
		return in_array( $value, $allowed, true ) ? $value : $fallback;
	}
}
