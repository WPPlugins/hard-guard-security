<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Country-based access control for requests processed by WordPress.
 *
 * Country information is retrieved from the country.is API and cached locally.
 * Unknown countries are deliberately allowed to prevent accidental site-wide
 * lockouts when the API is unavailable.
 */
final class WPGUARD_Geo_Access {
	public function hooks(): void {
		add_action( 'init', array( $this, 'enforce' ), 0 );
	}

	public function enforce(): void {
		$mode = (string) WPGUARD_Settings::get( 'geoip_mode' );
		if ( ! in_array( $mode, array( 'block', 'allow' ), true ) || self::disabled() || self::system_request() ) {
			return;
		}

		$ip = WPGUARD_IP::client_ip();
		if ( '' !== $ip && WPGUARD_IP::is_whitelisted( $ip ) ) {
			return;
		}

		/* A logged-in administrator must retain a recovery path to Settings. */
		if ( is_user_logged_in() && current_user_can( 'manage_options' ) ) {
			return;
		}

		$country_info = WPGUARD_Antispam::country_info();
		$country      = strtoupper( (string) ( $country_info['code'] ?? '' ) );
		$countries    = self::country_list( (string) WPGUARD_Settings::get( 'geoip_countries' ) );

		/* Fail open when the location source is absent or the list is empty. */
		if ( '' === $country || empty( $countries ) || ! self::country_is_blocked( $country, $mode, $countries ) ) {
			return;
		}

		$user = wp_get_current_user();
		$path = self::request_path();
		WPGUARD_Logger::log(
			'geo_access_blocked',
			$ip,
			isset( $user->user_login ) ? (string) $user->user_login : '',
			/* translators: %s: runtime value shown in this message. */
			sprintf( __( 'Website access from country %s was blocked by the GeoIP policy.', 'hard-guard-security' ), $country ),
			array(
				'country'        => $country,
				'country_source' => (string) ( $country_info['source'] ?? '' ),
				'mode'           => $mode,
				'path'           => $path,
			),
			false
		);

		$message_html = '<p>' . nl2br( esc_html( self::block_message() ) ) . '</p>';
		$contact_url = self::block_contact_url();
		if ( '' !== $contact_url ) {
			$message_html .= '<p><a href="' . esc_url( $contact_url ) . '">' . esc_html( self::block_contact_label() ) . '</a></p>';
		}

		nocache_headers();
		wp_die(
			wp_kses_post( $message_html ),
			esc_html( self::block_title() ),
			array(
				'response'  => 403,
				'back_link' => false,
			)
		);
	}


	/** @param array<string,mixed>|null $settings */
	public static function block_title( ?array $settings = null ): string {
		$value = null === $settings ? WPGUARD_Settings::get( 'geoip_block_title' ) : ( $settings['geoip_block_title'] ?? '' );
		$value = trim( (string) $value );
		return '' !== $value ? $value : __( 'Access restricted', 'hard-guard-security' );
	}

	/** @param array<string,mixed>|null $settings */
	public static function block_message( ?array $settings = null ): string {
		$value = null === $settings ? WPGUARD_Settings::get( 'geoip_block_message' ) : ( $settings['geoip_block_message'] ?? '' );
		$value = trim( (string) $value );
		return '' !== $value ? $value : __( 'Access to this website is unavailable from your location.', 'hard-guard-security' );
	}

	/** @param array<string,mixed>|null $settings */
	public static function block_contact_url( ?array $settings = null ): string {
		$value = null === $settings ? WPGUARD_Settings::get( 'geoip_block_contact_url' ) : ( $settings['geoip_block_contact_url'] ?? '' );
		return trim( (string) $value );
	}

	/** @param array<string,mixed>|null $settings */
	public static function block_contact_label( ?array $settings = null ): string {
		$value = null === $settings ? WPGUARD_Settings::get( 'geoip_block_contact_label' ) : ( $settings['geoip_block_contact_label'] ?? '' );
		$value = trim( (string) $value );
		return '' !== $value ? $value : __( 'Contact the site administrator', 'hard-guard-security' );
	}

	/** @param string[] $countries */
	public static function country_is_blocked( string $country, string $mode, array $countries ): bool {
		$selected = in_array( strtoupper( $country ), $countries, true );
		return ( 'block' === $mode && $selected ) || ( 'allow' === $mode && ! $selected );
	}

	/** @return string[] */
	public static function country_list( string $value ): array {
		$items = preg_split( '/[\s,;]+/', strtoupper( $value ) ) ?: array();
		$out   = array();
		foreach ( $items as $item ) {
			if ( 1 === preg_match( '/^[A-Z]{2}$/', $item ) ) {
				$out[] = $item;
			}
		}
		return array_values( array_unique( $out ) );
	}

	private static function disabled(): bool {
		return defined( 'WPGUARD_DISABLE_GEOIP' ) && WPGUARD_DISABLE_GEOIP;
	}

	private static function system_request(): bool {
		if ( defined( 'WP_CLI' ) && WP_CLI ) {
			return true;
		}
		if ( function_exists( 'wp_doing_cron' ) ) {
			return wp_doing_cron();
		}
		return defined( 'DOING_CRON' ) && DOING_CRON;
	}

	private static function request_path(): string {
		$uri  = isset( $_SERVER['REQUEST_URI'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '/';
		$path = wp_parse_url( $uri, PHP_URL_PATH );
		return is_string( $path ) && '' !== $path ? substr( $path, 0, 500 ) : '/';
	}
}
