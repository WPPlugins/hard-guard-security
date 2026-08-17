<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * HTTPS redirection, mixed-content repair, and response security headers.
 */
final class WPGUARD_SSL {
	private const REDIRECT_MARKER = 'Hard Guard Security SSL Redirect';
	private const LEGACY_REDIRECT_MARKER = 'WP HARD GUARD SSL Redirect';
	private const REDIRECT_STATUS_OPTION = 'wpguard_ssl_redirect_status';

	/** Register runtime hooks. */
	public function hooks(): void {
		add_action( 'init', array( $this, 'maybe_redirect_https' ), 0 );
		add_action( 'init', array( $this, 'send_security_headers' ), 1 );
		add_action( 'send_headers', array( $this, 'send_security_headers' ), 20 );
		add_filter( 'wp_template_enhancement_output_buffer', array( $this, 'buffer_callback' ), 10, 1 );
		add_filter( 'the_content', array( $this, 'rewrite_local_mixed_content' ), 999 );
		add_filter( 'widget_text', array( $this, 'rewrite_local_mixed_content' ), 999 );
		add_filter( 'widget_text_content', array( $this, 'rewrite_local_mixed_content' ), 999 );
		add_filter( 'wp_get_attachment_url', array( $this, 'rewrite_local_url' ), 999 );
		add_filter( 'script_loader_src', array( $this, 'rewrite_local_url' ), 999 );
		add_filter( 'style_loader_src', array( $this, 'rewrite_local_url' ), 999 );
		add_filter( 'wp_calculate_image_srcset', array( $this, 'rewrite_srcset' ), 999 );
	}

	/**
	 * Detect HTTPS without trusting attacker-controlled forwarded headers.
	 */
	public static function is_secure_request(): bool {
		if ( self::is_native_secure_request() ) {
			return true;
		}

		$remote = WPGUARD_IP::normalize( isset( $_SERVER['REMOTE_ADDR'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) ) : '' );
		if ( '' === $remote ) {
			return false;
		}
		$trusted = WPGUARD_IP::lines( (string) WPGUARD_Settings::get( 'trusted_proxies' ) );
		if ( ! WPGUARD_IP::matches_any( $remote, $trusted ) ) {
			return false;
		}

		if ( ! empty( $_SERVER['HTTP_X_FORWARDED_PROTO'] ) ) {
			$proto = strtolower( trim( explode( ',', sanitize_text_field( wp_unslash( $_SERVER['HTTP_X_FORWARDED_PROTO'] ) ) )[0] ) );
			if ( 'https' === $proto || 'wss' === $proto ) {
				return true;
			}
		}
		if ( ! empty( $_SERVER['HTTP_CF_VISITOR'] ) ) {
			$visitor = json_decode( sanitize_text_field( wp_unslash( $_SERVER['HTTP_CF_VISITOR'] ) ), true );
			if ( is_array( $visitor ) && isset( $visitor['scheme'] ) && 'https' === strtolower( (string) $visitor['scheme'] ) ) {
				return true;
			}
		}
		return false;
	}


	/** Detect HTTPS from server variables without forwarded proxy headers. */
	public static function is_native_secure_request(): bool {
		if ( function_exists( 'is_ssl' ) && is_ssl() ) {
			return true;
		}
		if ( ! empty( $_SERVER['HTTPS'] ) && 'off' !== strtolower( sanitize_text_field( wp_unslash( $_SERVER['HTTPS'] ) ) ) ) {
			return true;
		}
		return isset( $_SERVER['SERVER_PORT'] ) && 443 === (int) $_SERVER['SERVER_PORT'];
	}


	/**
	 * Detect common HTTPS signals supplied by a CDN, load balancer, or reverse proxy.
	 *
	 * This does not by itself make a request trusted. It is used only to avoid
	 * installing an origin-level .htaccess redirect that could create a loop.
	 */
	public static function forwarded_https_signal_detected(): bool {
		if ( ! empty( $_SERVER['HTTP_X_FORWARDED_PROTO'] ) ) {
			$proto = strtolower( trim( explode( ',', sanitize_text_field( wp_unslash( $_SERVER['HTTP_X_FORWARDED_PROTO'] ) ) )[0] ) );
			if ( in_array( $proto, array( 'https', 'wss' ), true ) ) {
				return true;
			}
		}
		if ( ! empty( $_SERVER['HTTP_CF_VISITOR'] ) ) {
			$visitor = json_decode( sanitize_text_field( wp_unslash( $_SERVER['HTTP_CF_VISITOR'] ) ), true );
			if ( is_array( $visitor ) && isset( $visitor['scheme'] ) && 'https' === strtolower( (string) $visitor['scheme'] ) ) {
				return true;
			}
		}
		foreach ( array( 'HTTP_X_FORWARDED_SSL', 'HTTP_FRONT_END_HTTPS' ) as $key ) {
			if ( ! empty( $_SERVER[ $key ] ) ) {
				$value = strtolower( sanitize_text_field( wp_unslash( $_SERVER[ $key ] ) ) );
				if ( in_array( $value, array( 'on', '1', 'https' ), true ) ) {
					return true;
				}
			}
		}
		if ( ! empty( $_SERVER['HTTP_FORWARDED'] ) ) {
			$forwarded = strtolower( sanitize_text_field( wp_unslash( $_SERVER['HTTP_FORWARDED'] ) ) );
			if ( preg_match( '/(?:^|[;,\s])proto\s*=\s*"?https"?(?:[;,\s]|$)/i', $forwarded ) ) {
				return true;
			}
		}
		return false;
	}

	/** Redirect HTTP requests to the same path on HTTPS. */
	public function maybe_redirect_https(): void {
		if ( defined( 'WPGUARD_DISABLE_SSL_REDIRECT' ) && WPGUARD_DISABLE_SSL_REDIRECT ) {
			return;
		}
		$settings = WPGUARD_Settings::get_all();
		if ( 'php' !== self::redirect_method( $settings ) || self::is_secure_request() ) {
			return;
		}
		if ( ( defined( 'WP_CLI' ) && WP_CLI ) || ( function_exists( 'wp_doing_cron' ) && wp_doing_cron() ) ) {
			return;
		}

		$request_uri = isset( $_SERVER['REQUEST_URI'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '/';
		if ( '' === $request_uri || '/' !== $request_uri[0] ) {
			$request_uri = '/';
		}
		$request_path = (string) wp_parse_url( $request_uri, PHP_URL_PATH );
		if ( preg_match( '~^/\.well-known/(?:acme-challenge|pki-validation)/~i', $request_path ) ) {
			return;
		}
		$home = wp_parse_url( home_url( '/' ) );
		if ( ! is_array( $home ) || empty( $home['host'] ) ) {
			return;
		}
		$authority = (string) $home['host'];
		if ( ! empty( $home['port'] ) && ! in_array( (int) $home['port'], array( 80, 443 ), true ) ) {
			$authority .= ':' . (int) $home['port'];
		}
		$target = 'https://' . $authority . $request_uri;
		$method = isset( $_SERVER['REQUEST_METHOD'] ) ? strtoupper( sanitize_text_field( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) ) : 'GET';
		$status = in_array( $method, array( 'GET', 'HEAD' ), true ) ? 301 : 307;
		wp_safe_redirect( $target, $status, 'Hard Guard Security' );
		exit;
	}

	/** Send enabled security headers. */
	public function send_security_headers(): void {
		if ( headers_sent() ) {
			return;
		}
		$settings = WPGUARD_Settings::get_all();

		if ( ! empty( $settings['ssl_remove_powered_by'] ) ) {
			header_remove( 'X-Powered-By' );
		}
		if ( ! empty( $settings['ssl_hsts_enabled'] ) && self::is_secure_request() ) {
			header( 'Strict-Transport-Security: ' . self::hsts_value( $settings ), true );
		}
		if ( ! empty( $settings['ssl_upgrade_insecure_requests'] ) && self::is_secure_request() && ! self::has_exact_header( 'Content-Security-Policy', 'upgrade-insecure-requests' ) ) {
			// A separate CSP policy is valid and avoids overwriting a theme/plugin CSP.
			header( 'Content-Security-Policy: upgrade-insecure-requests', false );
		}
		if ( ! empty( $settings['ssl_nosniff'] ) ) {
			header( 'X-Content-Type-Options: nosniff', true );
		}
		if ( ! empty( $settings['ssl_referrer_policy_enabled'] ) ) {
			header( 'Referrer-Policy: ' . self::referrer_policy( (string) $settings['ssl_referrer_policy'] ), true );
		}
		if ( ! empty( $settings['ssl_frame_options_enabled'] ) ) {
			$frame = 'DENY' === strtoupper( (string) $settings['ssl_frame_options'] ) ? 'DENY' : 'SAMEORIGIN';
			header( 'X-Frame-Options: ' . $frame, true );
		}
		if ( ! empty( $settings['ssl_x_xss_protection_zero'] ) ) {
			// Modern browsers removed the old XSS auditor. Explicit zero prevents unsafe legacy filtering.
			header( 'X-XSS-Protection: 0', true );
		}
		if ( ! empty( $settings['ssl_permissions_policy_enabled'] ) ) {
			$permissions_policy = self::permissions_policy_value( $settings );
			if ( '' !== $permissions_policy ) {
				header( 'Permissions-Policy: ' . $permissions_policy, true );
			}
		}
	}

	/**
	 * Rewrite the completed front-end template output using WordPress' managed
	 * output-buffer API. WordPress opens and closes the buffer itself.
	 *
	 * @param string $buffer Full response body.
	 */
	public function buffer_callback( string $buffer ): string {
		if ( empty( WPGUARD_Settings::get( 'ssl_fix_mixed_content' ) ) || ! self::is_secure_request() ) {
			return $buffer;
		}
		if ( is_admin() || ( function_exists( 'wp_doing_ajax' ) && wp_doing_ajax() ) || is_feed() || is_trackback() || is_robots() ) {
			return $buffer;
		}
		if ( defined( 'REST_REQUEST' ) && REST_REQUEST ) {
			return $buffer;
		}
		foreach ( headers_list() as $header_line ) {
			if ( 0 === stripos( $header_line, 'Content-Type:' ) && false === stripos( $header_line, 'text/html' ) && false === stripos( $header_line, 'application/xhtml+xml' ) ) {
				return $buffer;
			}
		}
		return $this->rewrite_local_mixed_content( $buffer );
	}

	/** Rewrite only HTTP URLs pointing to this site's host. */
	public function rewrite_local_mixed_content( string $value ): string {
		if ( empty( WPGUARD_Settings::get( 'ssl_fix_mixed_content' ) ) || ! self::is_secure_request() || '' === $value ) {
			return $value;
		}
		$host = self::home_host();
		if ( '' === $host ) {
			return $value;
		}
		$quoted = preg_quote( $host, '#' );
		$normal_pattern  = "#http://{$quoted}(?=[:/\"'\\s<>]|$)#i";
		$escaped_pattern = "#http:\\\\/\\\\/{$quoted}(?=[:\\\\/\"'\\s<>]|$)#i";
		$value = (string) preg_replace( $normal_pattern, 'https://' . $host, $value );
		$value = (string) preg_replace( $escaped_pattern, 'https:\/\/' . $host, $value );
		return $value;
	}

	/** Rewrite a single same-host URL. */
	public function rewrite_local_url( string $url ): string {
		if ( empty( WPGUARD_Settings::get( 'ssl_fix_mixed_content' ) ) || ! self::is_secure_request() || '' === $url ) {
			return $url;
		}
		$parts = wp_parse_url( $url );
		if ( ! is_array( $parts ) || empty( $parts['host'] ) || 'http' !== strtolower( (string) ( $parts['scheme'] ?? '' ) ) ) {
			return $url;
		}
		if ( 0 !== strcasecmp( (string) $parts['host'], self::home_host() ) ) {
			return $url;
		}
		return set_url_scheme( $url, 'https' );
	}

	/** @param array<int,array<string,mixed>> $sources */
	public function rewrite_srcset( array $sources ): array {
		if ( empty( WPGUARD_Settings::get( 'ssl_fix_mixed_content' ) ) || ! self::is_secure_request() ) {
			return $sources;
		}
		foreach ( $sources as $width => $source ) {
			if ( isset( $source['url'] ) && is_string( $source['url'] ) ) {
				$sources[ $width ]['url'] = $this->rewrite_local_url( $source['url'] );
			}
		}
		return $sources;
	}

	/** @param array<string,mixed> $settings */
	public static function hsts_value( array $settings ): string {
		$allowed = array( 0, 300, 86400, 604800, 2592000, 31536000, 63072000 );
		$max_age = (int) ( $settings['ssl_hsts_max_age'] ?? 31536000 );
		if ( ! in_array( $max_age, $allowed, true ) ) {
			$max_age = 31536000;
		}
		$value = 'max-age=' . $max_age;
		if ( $max_age > 0 && ! empty( $settings['ssl_hsts_include_subdomains'] ) ) {
			$value .= '; includeSubDomains';
		}
		if ( $max_age >= 31536000 && ! empty( $settings['ssl_hsts_include_subdomains'] ) && ! empty( $settings['ssl_hsts_preload'] ) ) {
			$value .= '; preload';
		}
		return $value;
	}

	public static function referrer_policy( string $value ): string {
		$allowed = array( 'no-referrer', 'same-origin', 'strict-origin', 'strict-origin-when-cross-origin' );
		return in_array( $value, $allowed, true ) ? $value : 'strict-origin-when-cross-origin';
	}

	public static function permissions_policy_mode( string $value ): string {
		$allowed = array( 'default', 'none', 'self' );
		return in_array( $value, $allowed, true ) ? $value : 'default';
	}

	/** @param array<string,mixed> $settings */
	public static function permissions_policy_value( array $settings ): string {
		$features = array(
			'camera'      => 'ssl_permissions_camera',
			'microphone'  => 'ssl_permissions_microphone',
			'geolocation' => 'ssl_permissions_geolocation',
			'payment'     => 'ssl_permissions_payment',
		);
		$directives = array();
		foreach ( $features as $feature => $setting_key ) {
			$mode = self::permissions_policy_mode( (string) ( $settings[ $setting_key ] ?? 'default' ) );
			if ( 'none' === $mode ) {
				$directives[] = $feature . '=()';
			} elseif ( 'self' === $mode ) {
				$directives[] = $feature . '=(self)';
			}
		}
		return implode( ', ', $directives );
	}

	/** @param array<string,mixed> $settings @return array<string,string> */
	public static function active_headers( array $settings ): array {
		$headers = array();
		if ( ! empty( $settings['ssl_hsts_enabled'] ) ) {
			$headers['Strict-Transport-Security'] = self::hsts_value( $settings );
		}
		if ( ! empty( $settings['ssl_upgrade_insecure_requests'] ) ) {
			$headers['Content-Security-Policy'] = 'upgrade-insecure-requests';
		}
		if ( ! empty( $settings['ssl_nosniff'] ) ) {
			$headers['X-Content-Type-Options'] = 'nosniff';
		}
		if ( ! empty( $settings['ssl_referrer_policy_enabled'] ) ) {
			$headers['Referrer-Policy'] = self::referrer_policy( (string) $settings['ssl_referrer_policy'] );
		}
		if ( ! empty( $settings['ssl_frame_options_enabled'] ) ) {
			$headers['X-Frame-Options'] = 'DENY' === strtoupper( (string) $settings['ssl_frame_options'] ) ? 'DENY' : 'SAMEORIGIN';
		}
		if ( ! empty( $settings['ssl_x_xss_protection_zero'] ) ) {
			$headers['X-XSS-Protection'] = '0';
		}
		if ( ! empty( $settings['ssl_permissions_policy_enabled'] ) ) {
			$permissions_policy = self::permissions_policy_value( $settings );
			if ( '' !== $permissions_policy ) {
				$headers['Permissions-Policy'] = $permissions_policy;
			}
		}
		return $headers;
	}

	/** @param array<string,mixed> $settings */
	public static function apache_snippet( array $settings ): string {
		$lines = array( '# Hard Guard Security SSL — optional server-level equivalent. Do not duplicate settings already emitted by PHP.' );
		if ( 'none' !== self::redirect_method( $settings ) ) {
			$lines = array_merge( $lines, self::apache_redirect_rules() );
		}
		$headers = self::active_headers( $settings );
		if ( ! empty( $headers ) || ! empty( $settings['ssl_remove_powered_by'] ) ) {
			$lines[] = '<IfModule mod_headers.c>';
			foreach ( $headers as $name => $value ) {
				$condition = 'Strict-Transport-Security' === $name ? ' env=HTTPS' : '';
				$lines[] = 'Header always set ' . $name . ' "' . $value . '"' . $condition;
			}
			if ( ! empty( $settings['ssl_remove_powered_by'] ) ) {
				$lines[] = 'Header always unset X-Powered-By';
			}
			$lines[] = '</IfModule>';
		}
		return implode( "\n", $lines );
	}

	/** @param array<string,mixed> $settings */
	public static function nginx_snippet( array $settings ): string {
		$lines = array( '# Hard Guard Security SSL — optional Nginx equivalent. Add to the correct server block and avoid duplicate PHP headers.' );
		if ( 'none' !== self::redirect_method( $settings ) ) {
			$lines[] = '# Put this in the port 80 server block:';
			$home = wp_parse_url( home_url( '/' ) );
			$host = is_array( $home ) && ! empty( $home['host'] ) ? strtolower( (string) $home['host'] ) : '';
			$host = preg_replace( '/[^a-z0-9.:-]/i', '', $host ) ?? '';
			if ( '' !== $host ) {
				$authority = filter_var( $host, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6 ) ? '[' . $host . ']' : $host;
				if ( is_array( $home ) && ! empty( $home['port'] ) && ! in_array( (int) $home['port'], array( 80, 443 ), true ) ) {
					$authority .= ':' . (int) $home['port'];
				}
				$lines[] = 'return 301 https://' . $authority . '$request_uri;';
			}
		}
		foreach ( self::active_headers( $settings ) as $name => $value ) {
			$lines[] = 'add_header ' . $name . ' "' . $value . '" always;';
		}
		if ( ! empty( $settings['ssl_remove_powered_by'] ) ) {
			$lines[] = '# Hide X-Powered-By in PHP-FPM/php.ini; standard Nginx cannot remove an upstream header without headers-more.';
		}
		return implode( "\n", $lines );
	}


	/** @param array<string,mixed> $settings */
	public static function redirect_method( array $settings ): string {
		$method = isset( $settings['ssl_redirect_method'] ) ? sanitize_key( (string) $settings['ssl_redirect_method'] ) : '';
		if ( in_array( $method, array( 'none', 'php', 'htaccess' ), true ) ) {
			return $method;
		}
		return ! empty( $settings['ssl_force_https'] ) ? 'php' : 'none';
	}


	/**
	 * Return a human-readable, localized label for a redirect method.
	 */
	public static function redirect_method_label( string $method ): string {
		switch ( sanitize_key( $method ) ) {
			case 'php':
				return __( '301 through PHP / WordPress', 'hard-guard-security' );
			case 'htaccess':
				return __( '301 through .htaccess (Apache / LiteSpeed)', 'hard-guard-security' );
			case 'none':
			default:
				return __( 'No redirect', 'hard-guard-security' );
		}
	}

	/** @return array{family:string,label:string,automatic:bool} */
	public static function server(): array {
		return WPGUARD_System_Tweaks::server();
	}

	/** @return array<int,string> */
	public static function apache_redirect_rules(): array {
		$home = wp_parse_url( home_url( '/' ) );
		$host = is_array( $home ) && ! empty( $home['host'] ) ? strtolower( (string) $home['host'] ) : '';
		if ( function_exists( 'idn_to_ascii' ) && '' !== $host ) {
			$ascii = idn_to_ascii( $host, 0, defined( 'INTL_IDNA_VARIANT_UTS46' ) ? INTL_IDNA_VARIANT_UTS46 : 0 );
			if ( is_string( $ascii ) && '' !== $ascii ) {
				$host = $ascii;
			}
		}
		$host = preg_replace( '/[^a-z0-9.:-]/i', '', $host ) ?? '';
		if ( '' === $host ) {
			return array();
		}
		$authority = filter_var( $host, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6 ) ? '[' . $host . ']' : $host;
		if ( is_array( $home ) && ! empty( $home['port'] ) && ! in_array( (int) $home['port'], array( 80, 443 ), true ) ) {
			$authority .= ':' . (int) $home['port'];
		}
		return array(
			'<IfModule mod_rewrite.c>',
			'RewriteEngine On',
			'# Keep standard certificate-validation paths reachable over HTTP.',
			'RewriteCond %{REQUEST_URI} !^/\.well-known/(?:acme-challenge|pki-validation)/ [NC]',
			'RewriteCond %{HTTPS} !=on',
			'RewriteRule ^ https://' . $authority . '%{REQUEST_URI} [R=301,L,NE]',
			'</IfModule>',
		);
	}

	/**
	 * Apply the selected redirect method and maintain only Hard Guard Security's marker block.
	 *
	 * @param array<string,mixed> $settings
	 * @return array{state:string,message:string,details:string,updated_at:string}
	 */
	public static function apply_redirect_method( array $settings, bool $verify = true ): array {
		$method = self::redirect_method( $settings );
		$server = self::server();
		if ( 'htaccess' !== $method ) {
			$path = self::htaccess_path();
			$removed = self::remove_redirect_rules();
			$block_remains = self::redirect_block_exists( $path );
			if ( ! $removed && $block_remains ) {
				$status = array(
					'state'      => 'php' === $method ? 'warning' : 'error',
					'message'    => 'php' === $method
						? __( 'PHP redirection was selected, but the previous managed .htaccess redirect could not be removed. The server-level redirect may still run first.', 'hard-guard-security' )
						: __( 'Hard Guard Security redirection was set to disabled, but the managed .htaccess redirect could not be removed. Edit the file manually or make it writable.', 'hard-guard-security' ),
					'details'    => $path,
					'updated_at' => gmdate( 'Y-m-d H:i:s' ),
				);
				self::store_redirect_status( $status );
				return $status;
			}
			$status = array(
				'state'      => 'php' === $method ? 'active' : 'disabled',
				'message'    => 'php' === $method
					? __( 'HTTPS redirection is active through WordPress/PHP.', 'hard-guard-security' )
					: __( 'Hard Guard Security HTTPS redirection is disabled.', 'hard-guard-security' ),
				'details'    => '',
				'updated_at' => gmdate( 'Y-m-d H:i:s' ),
			);
			self::store_redirect_status( $status );
			return $status;
		}

		if ( ! $server['automatic'] ) {
			$status = array(
				'state'      => 'manual',
				/* translators: %s: runtime value shown in this message. */
				'message'    => sprintf( __( '%s does not use Apache-compatible .htaccess rules. This selection is not active and no redirect was enabled by Hard Guard Security. Add the generated redirect to the server configuration or choose the PHP method.', 'hard-guard-security' ), $server['label'] ),
				'details'    => '',
				'updated_at' => gmdate( 'Y-m-d H:i:s' ),
			);
			self::store_redirect_status( $status );
			return $status;
		}


		if ( ! self::is_native_secure_request() && self::forwarded_https_signal_detected() ) {
			self::remove_redirect_rules();
			$status = array(
				'state'      => 'error',
				'message'    => __( 'The .htaccess method was not enabled because this request contains an HTTPS signal from a CDN, load balancer, or reverse proxy while the origin itself is using HTTP. An origin .htaccess redirect could create an infinite loop. Use the proxy-aware PHP method or configure the redirect at the proxy/CDN.', 'hard-guard-security' ),
				'details'    => '',
				'updated_at' => gmdate( 'Y-m-d H:i:s' ),
			);
			self::store_redirect_status( $status );
			return $status;
		}
		$path = self::htaccess_path();
		$directory = dirname( $path );
		$filesystem = WPGUARD_Filesystem::instance();
		if ( ! $filesystem->is_dir( $directory ) || ( $filesystem->exists( $path ) && ! $filesystem->is_writable( $path ) ) || ( ! $filesystem->exists( $path ) && ! $filesystem->is_writable( $directory ) ) ) {
			$status = array(
				'state'      => 'error',
				'message'    => __( 'The .htaccess redirect could not be enabled because the site .htaccess file is not writable.', 'hard-guard-security' ),
				'details'    => $path,
				'updated_at' => gmdate( 'Y-m-d H:i:s' ),
			);
			self::store_redirect_status( $status );
			return $status;
		}

		$before_exists = $filesystem->exists( $path );
		$before = $before_exists ? $filesystem->get_contents( $path ) : '';
		if ( false === $before ) {
			$status = array(
				'state'      => 'error',
				'message'    => __( 'The existing .htaccess file could not be read, so Hard Guard Security did not change it.', 'hard-guard-security' ),
				'details'    => $path,
				'updated_at' => gmdate( 'Y-m-d H:i:s' ),
			);
			self::store_redirect_status( $status );
			return $status;
		}
		if ( ! function_exists( 'insert_with_markers' ) ) {
			$include = WPGUARD_Filesystem::admin_path( 'includes/misc.php' );
			if ( '' !== $include && is_readable( $include ) ) {
				require_once $include;
			}
		}
		/* Remove the legacy marker before writing the renamed block. */
		if ( self::legacy_redirect_block_exists( $path ) ) {
			insert_with_markers( $path, self::LEGACY_REDIRECT_MARKER, array() );
		}
		if ( ! insert_with_markers( $path, self::REDIRECT_MARKER, self::apache_redirect_rules() ) ) {
			$status = array(
				'state'      => 'error',
				'message'    => __( 'Hard Guard Security could not write the managed HTTPS redirect block to .htaccess.', 'hard-guard-security' ),
				'details'    => $path,
				'updated_at' => gmdate( 'Y-m-d H:i:s' ),
			);
			self::store_redirect_status( $status );
			return $status;
		}

		$state = 'active';
		$message = __( 'The 301 HTTPS redirect was written to the managed .htaccess block.', 'hard-guard-security' );
		$details = $path;
		if ( ! empty( $settings['trusted_proxies'] ) ) {
			$state = 'warning';
			$message = __( 'The .htaccess redirect was written, but this site has Trusted proxy addresses configured. If TLS terminates at a proxy and the origin receives HTTP, use the proxy configuration or the proxy-aware PHP method to avoid a redirect loop.', 'hard-guard-security' );
		}
		if ( $verify ) {
			$probe = WPGUARD_SSL_Diagnostics::redirect_diagnostic();
			if ( ! empty( $probe['fatal'] ) ) {
				self::restore_file( $path, (string) $before, $before_exists );
				$state = 'rolled_back';
				$message = __( 'The .htaccess redirect caused a server error during the safety check, so the previous file was restored.', 'hard-guard-security' );
				$details = (string) ( $probe['message'] ?? '' );
			} elseif ( 'pass' !== (string) ( $probe['status'] ?? '' ) ) {
				$state = 'unverified';
				$message = __( 'The .htaccess block was written, but the loopback test could not confirm a direct HTTP-to-HTTPS redirect. Check the site in a private browser window.', 'hard-guard-security' );
				$details .= ' — ' . (string) ( $probe['message'] ?? '' );
			}
		}
		$status = array(
			'state'      => $state,
			'message'    => $message,
			'details'    => $details,
			'updated_at' => gmdate( 'Y-m-d H:i:s' ),
		);
		self::store_redirect_status( $status );
		return $status;
	}

	/** Remove only the Hard Guard Security SSL redirect marker block. */
	public static function remove_redirect_rules(): bool {
		$path = self::htaccess_path();
		$filesystem = WPGUARD_Filesystem::instance();
		if ( ! $filesystem->exists( $path ) ) {
			return true;
		}
		if ( ! $filesystem->is_writable( $path ) ) {
			return false;
		}
		if ( ! function_exists( 'insert_with_markers' ) ) {
			$include = WPGUARD_Filesystem::admin_path( 'includes/misc.php' );
			if ( '' !== $include && is_readable( $include ) ) {
				require_once $include;
			}
		}
		$current_removed = (bool) insert_with_markers( $path, self::REDIRECT_MARKER, array() );
		$legacy_removed  = (bool) insert_with_markers( $path, self::LEGACY_REDIRECT_MARKER, array() );
		return $current_removed && $legacy_removed;
	}

	/**
	 * Persist redirect status without binding it to the language of the
	 * administrator who saved the SSL settings.
	 *
	 * @param array{state:string,message:string,details:string,updated_at:string} $status
	 */
	private static function store_redirect_status( array $status ): void {
		$stored = $status;
		if ( ! empty( $stored['message'] ) && class_exists( 'WPGUARD_Language', false ) ) {
			$stored['message'] = WPGUARD_Language::normalize_stored_catalog_text( (string) $stored['message'] );
		}
		update_option( self::REDIRECT_STATUS_OPTION, $stored, false );
	}

	/** @return array{state:string,message:string,details:string,updated_at:string} */
	public static function redirect_status(): array {
		$value = get_option( self::REDIRECT_STATUS_OPTION, array() );
		$status = wp_parse_args(
			is_array( $value ) ? $value : array(),
			array(
				'state'      => 'unknown',
				'message'    => __( 'Save the SSL settings to apply or verify the selected redirect method.', 'hard-guard-security' ),
				'details'    => '',
				'updated_at' => '',
			)
		);

		if ( ! empty( $status['message'] ) && class_exists( 'WPGUARD_Language', false ) ) {
			$status['message'] = WPGUARD_Language::translate_stored_catalog_text( (string) $status['message'] );
		}

		return $status;
	}

	private static function redirect_block_exists( string $path ): bool {
		$filesystem = WPGUARD_Filesystem::instance();
		if ( ! $filesystem->is_readable( $path ) ) {
			return false;
		}
		$content = $filesystem->get_contents( $path );
		return is_string( $content )
			&& ( false !== strpos( $content, '# BEGIN ' . self::REDIRECT_MARKER )
				|| false !== strpos( $content, '# BEGIN ' . self::LEGACY_REDIRECT_MARKER ) );
	}

	private static function legacy_redirect_block_exists( string $path ): bool {
		$filesystem = WPGUARD_Filesystem::instance();
		if ( ! $filesystem->is_readable( $path ) ) {
			return false;
		}
		$content = $filesystem->get_contents( $path );
		return is_string( $content ) && false !== strpos( $content, '# BEGIN ' . self::LEGACY_REDIRECT_MARKER );
	}

	private static function htaccess_path(): string {
		if ( ! function_exists( 'get_home_path' ) ) {
			$include = WPGUARD_Filesystem::admin_path( 'includes/file.php' );
			if ( '' !== $include && is_readable( $include ) ) {
				require_once $include;
			}
		}
		return trailingslashit( get_home_path() ) . '.htaccess';
	}

	private static function restore_file( string $path, string $content, bool $existed ): void {
		$filesystem = WPGUARD_Filesystem::instance();
		if ( $existed ) {
			$filesystem->put_contents( $path, $content, 0644 );
		} elseif ( $filesystem->exists( $path ) ) {
			$filesystem->delete( $path, false, 'f' );
		}
	}


	private static function has_exact_header( string $name, string $value ): bool {
		$expected = strtolower( $name . ': ' . $value );
		foreach ( headers_list() as $header_line ) {
			if ( strtolower( trim( $header_line ) ) === $expected ) {
				return true;
			}
		}
		return false;
	}

	private static function home_host(): string {
		$host = wp_parse_url( home_url( '/' ), PHP_URL_HOST );
		return is_string( $host ) ? strtolower( $host ) : '';
	}
}
