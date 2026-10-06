<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class WPGUARD_Turnstile {
	public function hooks(): void {
		if ( ! WPGUARD_Settings::get( 'turnstile_enabled' ) ) {
			return;
		}
		add_action( 'login_enqueue_scripts', array( $this, 'enqueue' ) );
		add_action( 'login_form', array( $this, 'render' ) );
		add_action( 'woocommerce_login_form', array( $this, 'render' ) );
		add_action( 'wp_enqueue_scripts', array( $this, 'enqueue_woocommerce' ) );
		add_filter( 'authenticate', array( $this, 'validate' ), 3, 3 );
	}

	public function enqueue(): void {
		if ( '' === (string) WPGUARD_Settings::get( 'turnstile_site_key' ) ) {
			return;
		}
		wp_enqueue_style( 'wpguard-public', WPGUARD_URL . 'assets/public.css', array(), WPGUARD_VERSION );
		wp_enqueue_script( 'cloudflare-turnstile', 'https://challenges.cloudflare.com/turnstile/v0/api.js', array(), '1.0', array( 'strategy' => 'defer', 'in_footer' => true ) ); // phpcs:ignore PluginCheck.CodeAnalysis.EnqueuedResourceOffloading.OffloadedContent -- Turnstile requires Cloudflare's official challenge runtime; loading occurs only when the administrator enables this integration.
	}

	public function enqueue_woocommerce(): void {
		if ( function_exists( 'is_account_page' ) && is_account_page() ) {
			$this->enqueue();
		}
	}

	public function render(): void {
		$site_key = (string) WPGUARD_Settings::get( 'turnstile_site_key' );
		if ( '' === $site_key ) {
			return;
		}
		echo '<div class="cf-turnstile wpguard-turnstile" data-sitekey="' . esc_attr( $site_key ) . '" data-action="wpguard_login"></div>';
	}

	/** @param WP_User|WP_Error|null $user
	 *  @return WP_User|WP_Error|null
	 */
	public function validate( $user, string $username, string $password ) {
		if ( is_wp_error( $user ) || ! $this->is_login_submission() ) {
			return $user;
		}
		$ip = WPGUARD_IP::client_ip();
		if ( WPGUARD_IP::is_whitelisted( $ip ) ) {
			return $user;
		}
		$secret = WPGUARD_Settings::secret( 'turnstile_secret_key' );
		$token = isset( $_POST['cf-turnstile-response'] ) ? sanitize_text_field( wp_unslash( $_POST['cf-turnstile-response'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Missing -- WordPress login forms do not provide a plugin nonce; the one-time token is verified with Cloudflare.
		if ( '' === $secret || '' === $token || strlen( $token ) > 2048 ) {
			return new WP_Error( 'wpguard_turnstile_missing', __( 'Please complete the security verification.', 'hard-guard-security' ) );
		}

		$response = wp_remote_post(
			'https://challenges.cloudflare.com/turnstile/v0/siteverify',
			array(
				'timeout' => 10,
				'body'    => array(
					'secret'   => $secret,
					'response' => $token,
					'remoteip' => $ip,
				),
			)
		);
		if ( is_wp_error( $response ) ) {
			WPGUARD_Logger::log( 'turnstile_error', $ip, $username, $response->get_error_message() );
			return new WP_Error( 'wpguard_turnstile_unavailable', __( 'Security verification is temporarily unavailable. Please try again.', 'hard-guard-security' ) );
		}

		$data = json_decode( (string) wp_remote_retrieve_body( $response ), true );
		$expected_host = wp_parse_url( home_url(), PHP_URL_HOST );
		$valid = is_array( $data ) && ! empty( $data['success'] );
		$valid = $valid && isset( $data['action'] ) && 'wpguard_login' === (string) $data['action'];
		$valid = $valid && is_string( $expected_host ) && '' !== $expected_host && isset( $data['hostname'] ) && strtolower( (string) $data['hostname'] ) === strtolower( $expected_host );
		if ( ! $valid ) {
			WPGUARD_Logger::log( 'turnstile_failed', $ip, $username, __( 'Turnstile validation failed.', 'hard-guard-security' ), array( 'errors' => $data['error-codes'] ?? array() ) );
			return new WP_Error( 'wpguard_turnstile_failed', __( 'Security verification failed. Please try again.', 'hard-guard-security' ) );
		}
		return $user;
	}

	private function is_login_submission(): bool {
		if ( wp_doing_cron() || defined( 'WP_CLI' ) && WP_CLI || defined( 'REST_REQUEST' ) && REST_REQUEST ) {
			return false;
		}
		$method = isset( $_SERVER['REQUEST_METHOD'] ) ? strtoupper( sanitize_text_field( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) ) : '';
		if ( 'POST' !== $method ) {
			return false;
		}
		return (bool) apply_filters( 'wpguard_turnstile_login_submission', true );
	}
}
