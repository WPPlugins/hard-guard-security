<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Lightweight, on-demand live visitor monitor.
 *
 * Nothing is recorded while the Audit Log -> Live Traffic screen is closed.
 * Opening the screen creates a short-lived monitor lease. Only while that lease
 * exists is a tiny public heartbeat script enqueued for newly rendered pages.
 */
final class WPGUARD_Live_Traffic {
	private const MONITOR_OPTION = 'wpguard_live_traffic_monitor';
	private const VISITORS_TRANSIENT = 'wpguard_live_traffic_visitors';
	private const MONITOR_TTL = 40;
	private const ONLINE_TTL = 75;
	private const RECORD_PREFIX = 'wpguard_live_record_';
	private const CLEANUP_HOOK = 'wpguard_live_traffic_cleanup';
	private const CLEANUP_INTERVAL = 120;
	private const MAX_VISITORS = 250;
	private const HEARTBEAT_INTERVAL_MS = 30000;
	private const ADMIN_POLL_INTERVAL_MS = 15000;

	private static ?self $instance = null;

	public static function instance(): self {
		if ( null === self::$instance ) {
			self::$instance = new self();
		}
		return self::$instance;
	}

	private function __construct() {}

	public function hooks(): void {
		add_action( 'wp_enqueue_scripts', array( $this, 'maybe_enqueue_public_monitor' ), 100 );
		add_action( 'wp_ajax_wpguard_live_traffic_ping', array( $this, 'visitor_ping' ) );
		add_action( 'wp_ajax_nopriv_wpguard_live_traffic_ping', array( $this, 'visitor_ping' ) );
		add_action( 'wp_ajax_wpguard_live_traffic_poll', array( $this, 'admin_poll' ) );
		add_action( self::CLEANUP_HOOK, array( __CLASS__, 'scheduled_cleanup' ) );
		add_action( 'wpguard_daily_cleanup', array( __CLASS__, 'prune_records' ) );
	}

	/**
	 * Start or refresh the short-lived monitor lease.
	 *
	 * @return array<string,mixed>
	 */
	public static function activate_monitor(): array {
		if ( ! current_user_can( 'wpguard_view_audit_log' ) ) {
			return array();
		}

		$state = self::monitor_state();
		$now = time();
		if ( empty( $state['token'] ) ) {
			$state['token'] = wp_generate_password( 40, false, false );
			delete_transient( self::VISITORS_TRANSIENT ); // Retire the old shared visitor list.
		}
		/* Refresh the autoloaded monitor lease only when it is close to expiry.
		 * This keeps inactive frontend reads in WordPress' normal alloptions cache
		 * and avoids invalidating that cache on every admin poll. */
		if ( (int) ( $state['expires'] ?? 0 ) <= $now + 15 ) {
			$state['expires'] = $now + self::MONITOR_TTL;
			update_option( self::MONITOR_OPTION, $state, true );
		}
		self::ensure_cleanup();
		return $state;
	}

	/** @return array<string,mixed> */
	private static function monitor_state(): array {
		$state = get_option( self::MONITOR_OPTION, array() );
		if ( ! is_array( $state ) || empty( $state['token'] ) || empty( $state['expires'] ) ) {
			return array();
		}
		if ( (int) $state['expires'] < time() ) {
			return array();
		}
		return $state;
	}

	public function maybe_enqueue_public_monitor(): void {
		$state = self::monitor_state();
		if ( empty( $state['token'] ) ) {
			return;
		}

		wp_enqueue_script(
			'wpguard-live-traffic',
			WPGUARD_URL . 'assets/live-traffic.js',
			array(),
			WPGUARD_VERSION,
			true
		);
		wp_localize_script(
			'wpguard-live-traffic',
			'wpguardLiveTraffic',
			array(
				'ajaxUrl'  => admin_url( 'admin-ajax.php' ),
				'action'   => 'wpguard_live_traffic_ping',
				'token'    => (string) $state['token'],
				'interval' => self::HEARTBEAT_INTERVAL_MS,
			)
		);
	}

	/** Atomic fixed-window counters; fixed number of IP buckets per site. */
	private static function allow_ping( string $ip ): bool {
		$bucket = substr( hash_hmac( 'sha256', $ip, wp_salt( 'nonce' ) ), 0, 2 );
		return WPGUARD_Auth_Guard::take_live( 'live_ip', $bucket, 30 ) && WPGUARD_Auth_Guard::take_live( 'live_total', 'site', 300 );
	}

	public function visitor_ping(): void {
		if ( 'POST' !== ( $_SERVER['REQUEST_METHOD'] ?? '' ) ) { wp_send_json_error( array( 'message' => 'method_not_allowed' ), 405 ); }
		$state = self::monitor_state();
		$token = isset( $_POST['token'] ) && is_string( $_POST['token'] ) && strlen( $_POST['token'] ) <= 80 ? wp_unslash( $_POST['token'] ) : '';
		if ( empty( $state['token'] ) || '' === $token || ! hash_equals( (string) $state['token'], $token ) ) {
			wp_send_json_error( array( 'message' => 'inactive' ), 403 );
		}

		$visitor_id = isset( $_POST['visitor_id'] ) && is_string( $_POST['visitor_id'] ) && strlen( $_POST['visitor_id'] ) <= 80 ? wp_unslash( $_POST['visitor_id'] ) : '';
		$visitor_id = preg_replace( '/[^a-zA-Z0-9_-]/', '', $visitor_id );
		if ( ! is_string( $visitor_id ) || strlen( $visitor_id ) < 12 || strlen( $visitor_id ) > 80 ) {
			wp_send_json_error( array( 'message' => 'invalid_visitor' ), 400 );
		}

		$ip = WPGUARD_IP::client_ip();
		if ( ! self::allow_ping( $ip ) ) { wp_send_json_error( array( 'message' => 'rate_limited' ), 429 ); }
		$visitor_id = hash( 'sha256', $ip . '|' . $visitor_id );
		$raw_path = isset( $_POST['path'] ) && is_string( $_POST['path'] ) ? wp_unslash( substr( $_POST['path'], 0, 2048 ) ) : '/';
		$path = self::sanitize_current_path( is_string( $raw_path ) ? $raw_path : '/' );
		$user = wp_get_current_user();
		$roles = $user instanceof WP_User ? (array) $user->roles : array();
		$ua = isset( $_SERVER['HTTP_USER_AGENT'] ) ? sanitize_text_field( wp_unslash( $_SERVER['HTTP_USER_AGENT'] ) ) : '';
		if ( strlen( $ua ) > 500 ) {
			$ua = substr( $ua, 0, 500 );
		}

		$now = time();
		$visitor = array(
			'id'           => $visitor_id,
			'ip'           => $ip,
			'user_id'      => $user instanceof WP_User ? (int) $user->ID : 0,
			'username'     => $user instanceof WP_User && $user->exists() ? (string) $user->user_login : '',
			'display_name' => $user instanceof WP_User && $user->exists() ? (string) $user->display_name : '',
			'role'         => ! empty( $roles ) ? sanitize_key( (string) reset( $roles ) ) : '',
			'path'         => $path,
			'user_agent'   => $ua,
			'last_seen'    => $now,
		);

		if ( ! self::store_visitor( (string) $state['token'], $visitor_id, $visitor, $now ) ) {
			wp_send_json_error( array( 'message' => 'storage_unavailable' ), 503 );
		}
		wp_send_json_success( array( 'ok' => true, 'monitor_expires' => (int) $state['expires'] ) );
	}

	public function admin_poll(): void {
		if ( 'POST' !== ( $_SERVER['REQUEST_METHOD'] ?? '' ) ) { wp_send_json_error( array( 'message' => 'method_not_allowed' ), 405 ); }
		check_ajax_referer( 'wpguard_live_traffic', 'nonce' );
		if ( ! current_user_can( 'wpguard_view_audit_log' ) ) {
			wp_send_json_error( array( 'message' => __( 'You are not allowed to view live traffic.', 'hard-guard-security' ) ), 403 );
		}

		self::activate_monitor();
		self::prune_records();
		$visitors = self::current_visitors();
		$guest_count = 0;
		$logged_in_count = 0;
		foreach ( $visitors as $visitor ) {
			if ( ! empty( $visitor['user_id'] ) ) {
				$logged_in_count++;
			} else {
				$guest_count++;
			}
		}

		wp_send_json_success(
			array(
				'visitors'    => $visitors,
				'total'       => count( $visitors ),
				'guests'      => $guest_count,
				'loggedIn'    => $logged_in_count,
				'generatedAt' => time(),
				'interval'    => self::ADMIN_POLL_INTERVAL_MS,
			)
		);
	}

	/** Each visitor has an independent, non-autoloaded row; never use the option cache for these rows. */
	private static function record_prefix( string $token ): string {
		return self::RECORD_PREFIX . hash( 'sha256', $token ) . '_';
	}

	private static function stamp( int $time ): string {
		return sprintf( '%010d', $time );
	}

	private static function store_visitor( string $token, string $id, array $visitor, int $now ): bool {
		global $wpdb;
		$json = wp_json_encode( $visitor );
		if ( ! is_string( $json ) || strlen( $json ) > 16384 ) { return false; }
		$key = self::record_prefix( $token ) . $id;
		$value = self::stamp( $now ) . ':' . $json;
		// phpcs:disable WordPress.DB.DirectDatabaseQuery -- Atomic per-visitor upsert, deliberately uncached.
		$result = $wpdb->query( $wpdb->prepare(
			"INSERT INTO %i (option_name, option_value, autoload) VALUES (%s, %s, 'no') ON DUPLICATE KEY UPDATE option_value = IF(LEFT(option_value, 10) <= LEFT(VALUES(option_value), 10), VALUES(option_value), option_value)",
			$wpdb->options, $key, $value
		) );
		// phpcs:enable WordPress.DB.DirectDatabaseQuery
		return false !== $result;
	}

	/** @return array<int,array<string,mixed>> */
	private static function current_visitors_raw(): array {
		global $wpdb;
		$state = self::monitor_state();
		if ( empty( $state['token'] ) ) { return array(); }
		$prefix = $wpdb->esc_like( self::record_prefix( (string) $state['token'] ) ) . '%';
		$rows = $wpdb->get_col( $wpdb->prepare(
			'SELECT option_value FROM %i WHERE option_name LIKE %s AND LEFT(option_value, 10) >= %s ORDER BY LEFT(option_value, 10) DESC, option_name ASC LIMIT %d',
			$wpdb->options, $prefix, self::stamp( time() - self::ONLINE_TTL ), self::MAX_VISITORS
		) );
		$out = array();
		foreach ( (array) $rows as $row ) {
			if ( ! is_string( $row ) || strlen( $row ) > 16400 ) { continue; }
			$visitor = json_decode( substr( $row, 11 ), true, 8 );
			if ( is_array( $visitor ) && ! empty( $visitor['id'] ) ) { $out[] = $visitor; }
		}
		return $out;
	}

	/** Delete expired rows; a new monitor never displays rows from a previous lease. */
	public static function prune_records(): void {
		global $wpdb;
		$wpdb->query( $wpdb->prepare(
			'DELETE FROM %i WHERE option_name LIKE %s AND LEFT(option_value, 10) < %s',
			$wpdb->options, $wpdb->esc_like( self::RECORD_PREFIX ) . '%', self::stamp( time() - self::ONLINE_TTL )
		) );
	}

	private static function ensure_cleanup(): void {
		if ( ! wp_next_scheduled( self::CLEANUP_HOOK ) ) {
			wp_schedule_single_event( time() + self::CLEANUP_INTERVAL, self::CLEANUP_HOOK );
		}
	}

	public static function scheduled_cleanup(): void {
		self::prune_records();
		$state = get_option( self::MONITOR_OPTION, array() );
		if ( is_array( $state ) && (int) ( $state['expires'] ?? 0 ) + self::ONLINE_TTL >= time() ) {
			self::ensure_cleanup();
		}
	}

	/** @return array<int,array<string,mixed>> */
	public static function current_visitors(): array {
		$visitors = self::current_visitors_raw();
		$now = time();
		$out = array();
		foreach ( $visitors as $visitor ) {
			if ( ! is_array( $visitor ) || (int) ( $visitor['last_seen'] ?? 0 ) < $now - self::ONLINE_TTL ) {
				continue;
			}
			$path = (string) ( $visitor['path'] ?? '/' );
			$out[] = array(
				'id'           => (string) ( $visitor['id'] ?? '' ),
				'ip'           => (string) ( $visitor['ip'] ?? '' ),
				'user_id'      => (int) ( $visitor['user_id'] ?? 0 ),
				'username'     => (string) ( $visitor['username'] ?? '' ),
				'display_name' => (string) ( $visitor['display_name'] ?? '' ),
				'role'         => (string) ( $visitor['role'] ?? '' ),
				'path'         => $path,
				'url'          => self::path_to_url( $path ),
				'device'       => self::describe_user_agent( (string) ( $visitor['user_agent'] ?? '' ) ),
				'last_seen'    => (int) ( $visitor['last_seen'] ?? 0 ),
				'age'          => max( 0, $now - (int) ( $visitor['last_seen'] ?? 0 ) ),
			);
		}
		usort(
			$out,
			static function ( array $a, array $b ): int {
				return (int) $a['age'] <=> (int) $b['age'];
			}
		);
		return $out;
	}

	private static function path_to_url( string $path ): string {
		$path = '/' . ltrim( $path, '/' );
		$home = wp_parse_url( home_url( '/' ) );
		if ( ! is_array( $home ) || empty( $home['host'] ) ) {
			return home_url( '/' );
		}
		$scheme = ! empty( $home['scheme'] ) ? (string) $home['scheme'] : ( is_ssl() ? 'https' : 'http' );
		$origin = $scheme . '://' . (string) $home['host'];
		if ( ! empty( $home['port'] ) ) {
			$origin .= ':' . (int) $home['port'];
		}
		return $origin . $path;
	}

	private static function sanitize_current_path( string $path ): string {
		$path = trim( $path );
		if ( '' === $path ) {
			return '/';
		}
		if ( strlen( $path ) > 2000 ) {
			$path = substr( $path, 0, 2000 );
		}
		$hash_pos = strpos( $path, '#' );
		if ( false !== $hash_pos ) {
			$path = substr( $path, 0, $hash_pos );
		}
		if ( 0 !== strpos( $path, '/' ) ) {
			$parsed = wp_parse_url( $path );
			$path = is_array( $parsed ) && isset( $parsed['path'] ) ? (string) $parsed['path'] : '/';
			if ( is_array( $parsed ) && ! empty( $parsed['query'] ) ) {
				$path .= '?' . (string) $parsed['query'];
			}
		}

		$parts = explode( '?', $path, 2 );
		$clean_path = '/' . ltrim( sanitize_text_field( $parts[0] ), '/' );
		if ( empty( $parts[1] ) ) {
			return $clean_path;
		}

		parse_str( $parts[1], $query );
		if ( ! is_array( $query ) ) {
			return $clean_path;
		}
		$query = self::redact_query_values( $query );
		$encoded = http_build_query( $query, '', '&', PHP_QUERY_RFC3986 );
		return '' !== $encoded ? $clean_path . '?' . $encoded : $clean_path;
	}

	/**
	 * @param array<mixed> $query Query arguments.
	 * @return array<mixed>
	 */
	private static function redact_query_values( array $query ): array {
		foreach ( $query as $key => $value ) {
			$key_string = strtolower( (string) $key );
			if ( preg_match( '/(?:pass|password|pwd|token|nonce|secret|authorization|auth|api[_-]?key|access[_-]?key)/i', $key_string ) ) {
				$query[ $key ] = '[redacted]';
				continue;
			}
			if ( is_array( $value ) ) {
				$query[ $key ] = self::redact_query_values( $value );
			} elseif ( is_scalar( $value ) ) {
				$query[ $key ] = sanitize_text_field( (string) $value );
			} else {
				$query[ $key ] = '';
			}
		}
		return $query;
	}

	public static function describe_user_agent( string $ua ): string {
		if ( '' === $ua ) {
			return __( 'Unknown device', 'hard-guard-security' );
		}

		$browser = __( 'Browser', 'hard-guard-security' );
		if ( preg_match( '/Edg\//i', $ua ) ) {
			$browser = 'Edge';
		} elseif ( preg_match( '/OPR\//i', $ua ) ) {
			$browser = 'Opera';
		} elseif ( preg_match( '/Firefox\//i', $ua ) ) {
			$browser = 'Firefox';
		} elseif ( preg_match( '/Chrome\//i', $ua ) ) {
			$browser = 'Chrome';
		} elseif ( preg_match( '/Safari\//i', $ua ) ) {
			$browser = 'Safari';
		}

		$os = '';
		if ( preg_match( '/Windows NT/i', $ua ) ) {
			$os = 'Windows';
		} elseif ( preg_match( '/Android/i', $ua ) ) {
			$os = 'Android';
		} elseif ( preg_match( '/iPhone|iPad|iPod/i', $ua ) ) {
			$os = 'iOS';
		} elseif ( preg_match( '/Macintosh|Mac OS X/i', $ua ) ) {
			$os = 'macOS';
		} elseif ( preg_match( '/Linux/i', $ua ) ) {
			$os = 'Linux';
		}

		$device = preg_match( '/iPad|Tablet/i', $ua ) ? __( 'Tablet', 'hard-guard-security' ) : ( preg_match( '/Mobile|iPhone|Android/i', $ua ) ? __( 'Mobile', 'hard-guard-security' ) : __( 'Desktop', 'hard-guard-security' ) );
		$parts = array_filter( array( $browser, $os, $device ) );
		return implode( ' · ', array_unique( $parts ) );
	}

	public static function clear(): void {
		delete_option( self::MONITOR_OPTION );
		delete_transient( self::VISITORS_TRANSIENT );
		wp_clear_scheduled_hook( self::CLEANUP_HOOK );
		global $wpdb;
		$wpdb->query( $wpdb->prepare( 'DELETE FROM %i WHERE option_name LIKE %s', $wpdb->options, $wpdb->esc_like( self::RECORD_PREFIX ) . '%' ) );
	}
}
