<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class WPGUARD_Login_URL {
	private const PENDING_OPTION = 'wpguard_login_pending';
	private const RECOVERY_OPTION = 'wpguard_recovery_token';

	public function hooks(): void {
		add_action( 'init', array( $this, 'register_rewrite' ), 1 );
		add_filter( 'query_vars', array( $this, 'query_vars' ) );
		add_action( 'template_redirect', array( $this, 'serve_custom_login' ), 0 );
		add_filter( 'login_url', array( $this, 'filter_login_url' ), 10, 3 );
		add_filter( 'lostpassword_url', array( $this, 'filter_lostpassword_url' ), 10, 2 );
		add_filter( 'register_url', array( $this, 'filter_register_url' ) );
		add_filter( 'site_url', array( $this, 'filter_site_url' ), 10, 4 );
		add_filter( 'network_site_url', array( $this, 'filter_network_site_url' ), 10, 3 );
		add_action( 'login_init', array( $this, 'block_default_login' ), 0 );
		add_action( 'init', array( $this, 'block_default_admin' ), 0 );
		add_action( 'init', array( $this, 'maybe_recovery' ), 0 );
		add_action( 'init', array( $this, 'maybe_rollback' ), 2 );
		add_action( 'init', array( $this, 'flush_if_needed' ), 999 );
	}

	public function register_rewrite(): void {
		if ( defined( 'WPGUARD_DISABLE_LOGIN_HIDING' ) && WPGUARD_DISABLE_LOGIN_HIDING ) {
			return;
		}
		if ( WPGUARD_Settings::get( 'custom_login_enabled' ) ) {
			$slug = preg_quote( (string) WPGUARD_Settings::get( 'login_slug' ), '#' );
			add_rewrite_rule( '^' . $slug . '/?$', 'index.php?wpguard_login=1', 'top' );
		}
	}

	/** @param string[] $vars
	 *  @return string[]
	 */
	public function query_vars( array $vars ): array {
		$vars[] = 'wpguard_login';
		return $vars;
	}

	public function serve_custom_login(): void {
		if ( 1 !== (int) get_query_var( 'wpguard_login' ) ) {
			return;
		}

		$this->confirm_pending_test();

		/*
		 * wp-login.php is normally executed in the global scope. Loading it from
		 * this method would otherwise keep its variables local to the method, while
		 * core login_header() and login_footer() read several of them as globals.
		 * Bind and initialise those variables before loading the core login script.
		 */
		global $pagenow, $error, $interim_login, $action, $user_login;

		$pagenow      = 'wp-login.php';
		$error        = '';
		$interim_login = false;
		$action       = 'login';
		$user_login   = '';

		$login_file = WPGUARD_Filesystem::core_path( 'wp-login.php' );
		if ( '' === $login_file || ! is_readable( $login_file ) ) {
			wp_die( esc_html__( 'WordPress login bootstrap could not be located.', 'hard-guard-security' ) );
		}
		require $login_file;
		exit;
	}

	public function filter_login_url( string $login_url, string $redirect, bool $force_reauth ): string {
		if ( ! WPGUARD_Settings::get( 'custom_login_enabled' ) || $this->hiding_disabled() ) {
			return $login_url;
		}
		$url = home_url( '/' . (string) WPGUARD_Settings::get( 'login_slug' ) . '/' );
		if ( '' !== $redirect ) {
			$url = add_query_arg( 'redirect_to', $redirect, $url );
		}
		if ( $force_reauth ) {
			$url = add_query_arg( 'reauth', '1', $url );
		}
		return $url;
	}

	public function filter_lostpassword_url( string $url, string $redirect ): string {
		$url = $this->filter_login_url( $url, $redirect, false );
		return add_query_arg( 'action', 'lostpassword', $url );
	}

	public function filter_register_url( string $url ): string {
		$url = $this->filter_login_url( $url, '', false );
		return add_query_arg( 'action', 'register', $url );
	}

	/** @param int|null $blog_id */
	public function filter_site_url( string $url, string $path, ?string $scheme, $blog_id ): string {
		return $this->replace_core_login_url( $url, $path );
	}

	public function filter_network_site_url( string $url, string $path, ?string $scheme ): string {
		return $this->replace_core_login_url( $url, $path );
	}

	private function replace_core_login_url( string $url, string $path ): string {
		if ( ! WPGUARD_Settings::get( 'custom_login_enabled' ) || $this->hiding_disabled() || false === strpos( $path, 'wp-login.php' ) ) {
			return $url;
		}
		$custom = home_url( '/' . (string) WPGUARD_Settings::get( 'login_slug' ) . '/' );
		$query = wp_parse_url( $url, PHP_URL_QUERY );
		$fragment = wp_parse_url( $url, PHP_URL_FRAGMENT );
		if ( is_string( $query ) && '' !== $query ) {
			$custom .= '?' . $query;
		}
		if ( is_string( $fragment ) && '' !== $fragment ) {
			$custom .= '#' . rawurlencode( $fragment );
		}
		return $custom;
	}

	public function block_default_login(): void {
		if ( ! WPGUARD_Settings::get( 'custom_login_enabled' ) || ! WPGUARD_Settings::get( 'block_default_login' ) || $this->hiding_disabled() ) {
			return;
		}
		$path = wp_parse_url( isset( $_SERVER['REQUEST_URI'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '', PHP_URL_PATH );
		if ( ! is_string( $path ) || 'wp-login.php' !== basename( $path ) || $this->has_recovery_cookie() ) {
			return;
		}
		status_header( 404 );
		nocache_headers();
		wp_die( esc_html__( 'Page not found.', 'hard-guard-security' ), esc_html__( 'Not found', 'hard-guard-security' ), array( 'response' => 404 ) );
	}

	/**
	 * Prevent anonymous admin-page requests from leaking the custom login URL via
	 * WordPress auth_redirect(). The core wp-admin directory is not renamed.
	 */
	public function block_default_admin(): void {
		if ( ! WPGUARD_Settings::get( 'custom_login_enabled' ) || ! WPGUARD_Settings::get( 'block_default_admin' ) || $this->hiding_disabled() ) {
			return;
		}

		$request_uri = isset( $_SERVER['REQUEST_URI'] ) && is_string( $_SERVER['REQUEST_URI'] ) ? wp_unslash( $_SERVER['REQUEST_URI'] ) : '';
		$request_path = wp_parse_url( $request_uri, PHP_URL_PATH );
		$admin_path = wp_parse_url( admin_url(), PHP_URL_PATH );
		if ( ! is_string( $request_path ) || ! is_string( $admin_path ) || '' === $admin_path ) {
			return;
		}

		// admin_url() includes the installation subdirectory when WordPress is not at /.
		$admin_path = rtrim( $admin_path, '/' );
		$request_path = rawurldecode( $request_path );
		if ( $request_path !== $admin_path && 0 !== strpos( $request_path, $admin_path . '/' ) ) {
			return;
		}

		$relative_path = ltrim( substr( $request_path, strlen( $admin_path ) ), '/' );
		// Public-facing integrations use these core endpoints without a login cookie.
		if ( in_array( $relative_path, array( 'admin-ajax.php', 'admin-post.php', 'load-scripts.php', 'load-styles.php' ), true ) ) {
			return;
		}
		// Public static WordPress admin assets must stay accessible on unusual rewrites.
		if ( preg_match( '#^(?:css|js|images)/#', $relative_path ) ) {
			return;
		}

		// Signed-in users must still be able to use the real WordPress administration.
		if ( is_user_logged_in() || $this->has_recovery_cookie() ) {
			return;
		}

		status_header( 404 );
		nocache_headers();
		wp_die( esc_html__( 'Page not found.', 'hard-guard-security' ), esc_html__( 'Not found', 'hard-guard-security' ), array( 'response' => 404 ) );
	}

	public function start_safety_test( array $old_settings, bool $requested_block, bool $requested_admin_block = false ): string {
		$token = wp_generate_password( 48, false, false );
		update_option(
			self::PENDING_OPTION,
			array(
				'token_hash'       => wp_hash_password( $token ),
				'old_settings'     => $old_settings,
				'requested_block'  => $requested_block ? 1 : 0,
				'requested_admin_block' => $requested_admin_block ? 1 : 0,
				'expires'          => time() + 5 * MINUTE_IN_SECONDS,
			),
			false
		);
		return add_query_arg( 'wpguard_test', rawurlencode( $token ), home_url( '/' . (string) WPGUARD_Settings::get( 'login_slug' ) . '/' ) );
	}

	private function confirm_pending_test(): void {
		$token = isset( $_GET['wpguard_test'] ) ? sanitize_text_field( wp_unslash( $_GET['wpguard_test'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- A random, hashed, five-minute one-time safety token is verified immediately below.
		$pending = get_option( self::PENDING_OPTION, array() );
		if ( '' === $token || ! is_array( $pending ) || empty( $pending['token_hash'] ) || ! wp_check_password( $token, (string) $pending['token_hash'] ) ) {
			return;
		}
		$settings = WPGUARD_Settings::get_all();
		$settings['block_default_login'] = empty( $pending['requested_block'] ) ? 0 : 1;
		$settings['block_default_admin'] = empty( $pending['requested_admin_block'] ) ? 0 : 1;
		WPGUARD_Settings::update( $settings );
		delete_option( self::PENDING_OPTION );
		update_option( 'wpguard_flush_rewrite', 1, false );
		WPGUARD_Logger::log( 'login_url_confirmed', WPGUARD_IP::client_ip(), '', __( 'Custom login URL safety test completed.', 'hard-guard-security' ) );
	}

	public function maybe_rollback(): void {
		$pending = get_option( self::PENDING_OPTION, array() );
		if ( ! is_array( $pending ) || empty( $pending['expires'] ) || time() <= (int) $pending['expires'] ) {
			return;
		}
		if ( ! empty( $pending['old_settings'] ) && is_array( $pending['old_settings'] ) ) {
			WPGUARD_Settings::update( $pending['old_settings'] );
		}
		delete_option( self::PENDING_OPTION );
		// Delay the flush until the next request, when the restored slug has been registered.
		update_option( 'wpguard_flush_rewrite', 2, false );
		WPGUARD_Logger::log( 'login_url_rollback', WPGUARD_IP::client_ip(), '', __( 'Custom login URL settings were rolled back after an incomplete safety test.', 'hard-guard-security' ) );
	}

	public function generate_recovery_url(): string {
		$token = wp_generate_password( 64, false, false );
		update_option( self::RECOVERY_OPTION, array( 'hash' => wp_hash_password( $token ), 'expires' => time() + DAY_IN_SECONDS ), false );
		return add_query_arg( 'wpguard_recovery', rawurlencode( $token ), home_url( '/' ) );
	}

	public function maybe_recovery(): void {
		$token = isset( $_GET['wpguard_recovery'] ) ? sanitize_text_field( wp_unslash( $_GET['wpguard_recovery'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- A random, hashed, expiring recovery token is verified immediately below.
		if ( '' === $token ) {
			return;
		}
		$stored = get_option( self::RECOVERY_OPTION, array() );
		if ( ! is_array( $stored ) || empty( $stored['hash'] ) || empty( $stored['expires'] ) || time() > (int) $stored['expires'] || ! wp_check_password( $token, (string) $stored['hash'] ) ) {
			wp_die( esc_html__( 'This recovery link is invalid or expired.', 'hard-guard-security' ), esc_html__( 'Invalid recovery link', 'hard-guard-security' ), array( 'response' => 403 ) );
		}
		delete_option( self::RECOVERY_OPTION );
		$bypass = wp_generate_password( 48, false, false );
		set_transient( 'wpguard_recovery_' . hash( 'sha256', $bypass ), 1, 15 * MINUTE_IN_SECONDS );
		$secure_cookie = is_ssl() || ( class_exists( 'WPGUARD_SSL' ) && WPGUARD_SSL::is_secure_request() ) || 'https' === wp_parse_url( home_url( '/' ), PHP_URL_SCHEME );
		setcookie( 'wpguard_recovery_bypass', $bypass, array( 'expires' => time() + 15 * MINUTE_IN_SECONDS, 'path' => COOKIEPATH ?: '/', 'domain' => (string) COOKIE_DOMAIN, 'secure' => $secure_cookie, 'httponly' => true, 'samesite' => 'Lax' ) );
		header( 'Referrer-Policy: no-referrer' );
		header( 'Cache-Control: no-store, private' );
		WPGUARD_Logger::log( 'recovery_used', WPGUARD_IP::client_ip(), '', __( 'Emergency recovery link used.', 'hard-guard-security' ) );
		$login_url = site_url( 'wp-login.php', 'login' );
		if ( $secure_cookie ) {
			$login_url = set_url_scheme( $login_url, 'https' );
		}
		wp_safe_redirect( $login_url );
		exit;
	}

	private function has_recovery_cookie(): bool {
		$value = isset( $_COOKIE['wpguard_recovery_bypass'] ) ? sanitize_text_field( wp_unslash( $_COOKIE['wpguard_recovery_bypass'] ) ) : '';
		return '' !== $value && (bool) get_transient( 'wpguard_recovery_' . hash( 'sha256', $value ) );
	}

	private function hiding_disabled(): bool {
		return defined( 'WPGUARD_DISABLE_LOGIN_HIDING' ) && WPGUARD_DISABLE_LOGIN_HIDING;
	}

	public function flush_if_needed(): void {
		$state = (int) get_option( 'wpguard_flush_rewrite', 0 );
		if ( 2 === $state ) {
			update_option( 'wpguard_flush_rewrite', 1, false );
			return;
		}
		if ( 1 === $state ) {
			flush_rewrite_rules( false );
			delete_option( 'wpguard_flush_rewrite' );
		}
	}
}
