<?php
if ( ! defined( 'ABSPATH' ) ) { exit; }

/** Database-backed fixed-window limits and per-account authentication serialization. */
final class WPGUARD_Auth_Guard {
	private static array $locks = array();

	public static function network_policy(): bool {
		return is_multisite() && isset( ((array) get_site_option( 'active_sitewide_plugins', array() ))[ plugin_basename( WPGUARD_FILE ) ] );
	}

	private static function table( bool $shared ): string {
		global $wpdb;
		return $shared && is_multisite() ? $wpdb->get_blog_prefix( get_main_site_id() ) . 'options' : $wpdb->options;
	}

	/** Atomic conditional increment; no cache or read-modify-write counter. */
	public static function take( string $scope, string $identity, int $limit, int $seconds, bool $shared = true ): bool {
		global $wpdb;
		$table = self::table( $shared );
		$key = 'wpguard_atomic_rate_' . $scope . '_' . hash( 'sha256', $identity );
		$window = intdiv( time(), $seconds ) * $seconds;
		// phpcs:disable WordPress.DB.DirectDatabaseQuery -- Atomic counter deliberately bypasses the option cache.
		if ( false === $wpdb->query( $wpdb->prepare( 'INSERT IGNORE INTO %i (option_name, option_value, autoload) VALUES (%s, %s, %s)', $table, $key, $window . ':0', 'no' ) ) ) { return false; }
		$result = $wpdb->query( $wpdb->prepare(
			"UPDATE %i SET option_value = IF(CAST(SUBSTRING_INDEX(option_value, ':', 1) AS UNSIGNED) = %d, CONCAT(%d, ':', CAST(SUBSTRING_INDEX(option_value, ':', -1) AS UNSIGNED) + 1), %s) WHERE option_name = %s AND (CAST(SUBSTRING_INDEX(option_value, ':', 1) AS UNSIGNED) < %d OR (CAST(SUBSTRING_INDEX(option_value, ':', 1) AS UNSIGNED) = %d AND CAST(SUBSTRING_INDEX(option_value, ':', -1) AS UNSIGNED) < %d))",
			$table, $window, $window, $window . ':1', $key, $window, $window, $limit
		) );
		// phpcs:enable WordPress.DB.DirectDatabaseQuery
		return 1 === $result;
	}

	/** Live Traffic only: one conditional UPDATE for existing counters. No cache-based limits. */
	public static function take_live( string $scope, string $identity, int $limit ): bool {
		global $wpdb;
		$table = self::table( false );
		$key = 'wpguard_atomic_rate_' . $scope . '_' . hash( 'sha256', $identity );
		$window = intdiv( time(), 10 ) * 10;
		// phpcs:disable WordPress.DB.DirectDatabaseQuery -- Conditional atomic update, no cache or read-modify-write.
		$result = $wpdb->query( $wpdb->prepare(
			"UPDATE %i SET option_value = IF(CAST(SUBSTRING_INDEX(option_value, ':', 1) AS UNSIGNED) = %d, CONCAT(%d, ':', CAST(SUBSTRING_INDEX(option_value, ':', -1) AS UNSIGNED) + 1), %s) WHERE option_name = %s AND (CAST(SUBSTRING_INDEX(option_value, ':', 1) AS UNSIGNED) < %d OR (CAST(SUBSTRING_INDEX(option_value, ':', 1) AS UNSIGNED) = %d AND CAST(SUBSTRING_INDEX(option_value, ':', -1) AS UNSIGNED) < %d))",
			$table, $window, $window, $window . ':1', $key, $window, $window, $limit
		) );
		if ( 1 === $result ) { return true; }
		if ( 0 !== $result ) { return false; }
		// Missing counter: insert first use. Duplicate/full counter or a concurrent first insert fails closed.
		$result = $wpdb->query( $wpdb->prepare( 'INSERT IGNORE INTO %i (option_name, option_value, autoload) VALUES (%s, %s, %s)', $table, $key, $window . ':1', 'no' ) );
		// phpcs:enable WordPress.DB.DirectDatabaseQuery
		return 1 === $result;
	}

	public static function account_limit( string $scope, int $user_id, int $limit, int $seconds ): bool {
		$bucket = substr( hash_hmac( 'sha256', WPGUARD_IP::client_ip(), wp_salt( 'nonce' ) ), 0, 3 );
		return self::take( $scope . '_ip', $bucket, max( 30, $limit * 5 ), $seconds ) && self::take( $scope . '_user', (string) $user_id, $limit, $seconds );
	}

	/** All authentication changes for a user use the same database-session lock. */
	public static function lock_user( int $user_id ): bool {
		global $wpdb;
		$name = self::lock_name( 'user:' . $user_id );
		if ( ! self::acquire( $name ) ) { return false; }
		wp_cache_delete( $user_id, 'user_meta' );
		return true;
	}

	private static function lock_name( string $scope ): string {
		global $wpdb;
		return 'hgs_' . substr( hash( 'sha256', DB_NAME . ':' . $wpdb->base_prefix . ':' . $scope ), 0, 48 );
	}

	public static function lock_filesystem(): bool { return self::acquire( self::lock_name( 'filesystem' ) ); }

	private static function acquire( string $name ): bool {
		global $wpdb;
		if ( isset( self::$locks[ $name ] ) ) { return self::holds_name( $name ); }
		if ( '1' !== (string) $wpdb->get_var( $wpdb->prepare( 'SELECT GET_LOCK(%s, 2)', $name ) ) ) { return false; }
		self::$locks[ $name ] = true;
		register_shutdown_function( static function () use ( $name ): void {
			global $wpdb;
			$wpdb->get_var( $wpdb->prepare( 'SELECT RELEASE_LOCK(%s)', $name ) );
			unset( self::$locks[ $name ] );
		} );
		return true;
	}

	public static function holds( int $user_id ): bool {
		global $wpdb;
		return self::holds_name( self::lock_name( 'user:' . $user_id ) );
	}

	private static function holds_name( string $name ): bool {
		global $wpdb;
		return isset( self::$locks[ $name ] ) && '1' === (string) $wpdb->get_var( $wpdb->prepare( 'SELECT IS_USED_LOCK(%s) = CONNECTION_ID()', $name ) );
	}

	public static function cleanup(): void {
		global $wpdb;
		$prefix = $wpdb->esc_like( 'wpguard_atomic_rate_' ) . '%';
		foreach ( array_unique( array( self::table( false ), self::table( true ) ) ) as $table ) {
			$wpdb->query( $wpdb->prepare( "DELETE FROM %i WHERE option_name LIKE %s AND CAST(SUBSTRING_INDEX(option_value, ':', 1) AS UNSIGNED) < %d", $table, $prefix, time() - DAY_IN_SECONDS ) );
		}
	}

	public static function require_post(): void {
		if ( 'POST' !== ( $_SERVER['REQUEST_METHOD'] ?? '' ) ) { wp_die( esc_html__( 'POST required.', 'hard-guard-security' ), '', array( 'response' => 405 ) ); }
	}

	public static function verify_current_password(): bool {
		$user = wp_get_current_user();
		$password = isset( $_POST['current_password'] ) && is_string( $_POST['current_password'] ) ? wp_unslash( $_POST['current_password'] ) : '';
		return $user->exists() && self::account_limit( 'reauth', (int) $user->ID, 5, 300 ) && '' !== $password && strlen( $password ) <= 4096 && wp_check_password( $password, $user->user_pass, $user->ID );
	}

	public static function require_password(): void {
		if ( ! self::verify_current_password() ) { wp_die( esc_html__( 'Current password verification failed or the attempt limit was reached. Try again later.', 'hard-guard-security' ), '', array( 'response' => 403 ) ); }
	}
}
