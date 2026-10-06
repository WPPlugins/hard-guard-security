<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Server-level hardening managed by a dedicated Hard Guard Security marker block.
 *
 * Automatic writes are intentionally limited to Apache-compatible servers.
 * Nginx does not read .htaccess, so an exact manual snippet is presented in
 * the admin screen instead of pretending the options are active.
 */
final class WPGUARD_System_Tweaks {
	private const MARKER = 'Hard Guard Security System Tweaks';
	private const LEGACY_MARKER = 'WP HARD GUARD System Tweaks';
	private const STATUS_OPTION = 'wpguard_tweaks_status';

	/** @return array{family:string,label:string,automatic:bool} */
	public static function server(): array {
		$software = isset( $_SERVER['SERVER_SOFTWARE'] ) ? strtolower( sanitize_text_field( wp_unslash( $_SERVER['SERVER_SOFTWARE'] ) ) ) : '';
		if ( false !== strpos( $software, 'litespeed' ) ) {
			return array( 'family' => 'litespeed', 'label' => 'LiteSpeed', 'automatic' => true );
		}
		if ( false !== strpos( $software, 'apache' ) ) {
			return array( 'family' => 'apache', 'label' => 'Apache', 'automatic' => true );
		}
		if ( false !== strpos( $software, 'nginx' ) ) {
			return array( 'family' => 'nginx', 'label' => 'Nginx', 'automatic' => false );
		}
		if ( false !== strpos( $software, 'iis' ) || false !== strpos( $software, 'microsoft-httpapi' ) ) {
			return array( 'family' => 'iis', 'label' => 'Microsoft IIS', 'automatic' => false );
		}
		return array( 'family' => 'unknown', 'label' => __( 'Unknown server', 'hard-guard-security' ), 'automatic' => false );
	}


	/**
	 * Enforce WordPress-level tweaks that do not depend on web-server rules.
	 *
	 * DISALLOW_FILE_EDIT is the native WordPress switch. The menu and direct
	 * request guards remain as a defence-in-depth fallback when another file
	 * defines that constant as false before plugins are loaded.
	 */
	public static function enforce_runtime_settings(): void {

		if ( ! self::runtime_setting_enabled( 'tweak_disable_file_editor' ) ) {
			return;
		}

		if ( ! defined( 'DISALLOW_FILE_EDIT' ) ) {
			define( 'DISALLOW_FILE_EDIT', true );
		}

		add_action( 'admin_menu', array( __CLASS__, 'remove_file_editor_menus' ), PHP_INT_MAX );
		add_action( 'admin_init', array( __CLASS__, 'block_file_editor_requests' ), 0 );
	}


	/**
	 * Read a System Tweaks setting from the main site when network-active.
	 * Server and endpoint hardening configured on the main site therefore has
	 * consistent behaviour across the whole WordPress network.
	 */
	public static function runtime_setting_enabled( string $key ): bool {
		if ( ! is_multisite() || is_main_site() ) {
			return ! empty( WPGUARD_Settings::get( $key ) );
		}

		$main_site_id = function_exists( 'get_main_site_id' ) ? (int) get_main_site_id() : 0;
		if ( $main_site_id <= 0 ) {
			return false;
		}

		switch_to_blog( $main_site_id );
		$enabled = ! empty( WPGUARD_Settings::get( $key ) );
		restore_current_blog();
		return $enabled;
	}

	/** Remove the core plugin and theme editor menu entries. */
	public static function remove_file_editor_menus(): void {
		remove_submenu_page( 'plugins.php', 'plugin-editor.php' );
		remove_submenu_page( 'themes.php', 'theme-editor.php' );
	}

	/** Block bookmarked or manually entered editor URLs. */
	public static function block_file_editor_requests(): void {
		global $pagenow;
		if ( ! in_array( (string) $pagenow, array( 'plugin-editor.php', 'theme-editor.php' ), true ) ) {
			return;
		}

		wp_die(
			esc_html__( 'The WordPress plugin and theme file editor has been disabled by Hard Guard Security.', 'hard-guard-security' ),
			esc_html__( 'File editor disabled', 'hard-guard-security' ),
			array( 'response' => 403 )
		);
	}

	/** @param array<string,mixed> $settings */
	public static function has_server_rules( array $settings ): bool {
		foreach ( array( 'tweak_protect_system_files', 'tweak_disable_directory_browsing', 'disable_xmlrpc', 'tweak_disable_php_uploads', 'tweak_disable_php_plugins', 'tweak_disable_php_themes' ) as $key ) {
			if ( ! empty( $settings[ $key ] ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Applies or removes the managed Apache/LiteSpeed rules.
	 *
	 * @param array<string,mixed> $settings Settings after sanitization.
	 * @return array{state:string,message:string,details:string}
	 */
	public static function apply( array $settings, bool $verify = true, bool $require_probe = false ): array {
		$server = self::server();
		$has_server_rules = self::has_server_rules( $settings );
		$runtime_enabled = ! empty( $settings['tweak_disable_file_editor'] )
			|| ! empty( $settings['tweak_disable_rest_users_api'] )
			|| ! empty( $settings['tweak_disable_user_enumeration'] )
			|| ! empty( $settings['disable_xmlrpc'] );
		if ( ! $server['automatic'] ) {
			if ( ! $has_server_rules ) {
				$status = array(
					'state'   => $runtime_enabled ? 'active' : 'disabled',
					'message' => $runtime_enabled
						? __( 'WordPress-level System Tweaks are active. No manual server configuration is required.', 'hard-guard-security' )
						: __( 'All System Tweaks are disabled. No manual server configuration is required.', 'hard-guard-security' ),
					'details' => '',
				);
				self::store_status( $status );
				return $status;
			}

			$status = array(
				'state'   => 'manual',
				'message' => $runtime_enabled
					/* translators: %s: runtime value shown in this message. */
					? sprintf( __( 'WordPress-level System Tweaks are active, but %s requires manual server configuration for the selected server rules. Copy the generated rules shown on this page.', 'hard-guard-security' ), $server['label'] )
					/* translators: %s: runtime value shown in this message. */
					: sprintf( __( 'Settings saved, but %s requires manual server configuration. Copy the generated rules shown on this page.', 'hard-guard-security' ), $server['label'] ),
				'details' => '',
			);
			self::store_status( $status );
			return $status;
		}

		$path = self::htaccess_path();
		if ( '' === $path ) {
			$status = array(
				'state'   => 'error',
				'message' => __( 'Hard Guard Security could not determine the site root directory, so no .htaccess rules were changed.', 'hard-guard-security' ),
				'details' => '',
			);
			self::store_status( $status );
			return $status;
		}
		if ( ! $has_server_rules && ! self::managed_block_exists( $path ) ) {
			$status = array(
				'state'   => $runtime_enabled ? 'active' : 'disabled',
				'message' => $runtime_enabled
					? __( 'WordPress-level System Tweaks are active. No server-level rules are selected.', 'hard-guard-security' )
					: __( 'All System Tweaks are disabled.', 'hard-guard-security' ),
				'details' => '',
			);
			self::store_status( $status );
			return $status;
		}

		$directory = dirname( $path );
		$filesystem = WPGUARD_Filesystem::instance();
		if ( ! $filesystem->is_dir( $directory ) || ( $filesystem->exists( $path ) && ! $filesystem->is_writable( $path ) ) || ( ! $filesystem->exists( $path ) && ! $filesystem->is_writable( $directory ) ) ) {
			$status = array(
				'state'   => 'error',
				'message' => __( 'The settings were saved, but the site .htaccess file is not writable. No server rules were changed.', 'hard-guard-security' ),
				'details' => $path,
			);
			self::store_status( $status );
			return $status;
		}

		$before_exists = $filesystem->exists( $path );
		$before = $before_exists ? $filesystem->get_contents( $path ) : '';
		if ( false === $before ) {
			$status = array(
				'state'   => 'error',
				'message' => __( 'The existing .htaccess file could not be read, so Hard Guard Security did not modify it.', 'hard-guard-security' ),
				'details' => $path,
			);
			self::store_status( $status );
			return $status;
		}

		if ( ! function_exists( 'insert_with_markers' ) ) {
			$include = WPGUARD_Filesystem::admin_path( 'includes/misc.php' );
			if ( '' !== $include && is_readable( $include ) ) {
				require_once $include;
			}
		}
		if ( ! function_exists( 'insert_with_markers' ) ) {
			$status = array( 'state' => 'error', 'message' => __( 'WordPress could not load its .htaccess marker helper, so no server rules were changed.', 'hard-guard-security' ), 'details' => '' );
			self::store_status( $status );
			return $status;
		}
		$lines = self::apache_rules( $settings );

		/* Remove the legacy marker before writing the renamed block. */
		if ( self::legacy_managed_block_exists( $path ) ) {
			insert_with_markers( $path, self::LEGACY_MARKER, array() );
		}
		$written = insert_with_markers( $path, self::MARKER, $lines );
		if ( ! $written ) {
			$status = array(
				'state'   => 'error',
				'message' => __( 'Hard Guard Security could not update the managed .htaccess block. The previous file was left unchanged.', 'hard-guard-security' ),
				'details' => $path,
			);
			self::store_status( $status );
			return $status;
		}

		$details = $path;
		$probe_unavailable = false;
		if ( $verify ) {
			$probe = self::loopback_probe();
			if ( 'server_error' === $probe['state'] ) {
				self::restore_file( $path, (string) $before, $before_exists );
				$status = array(
					'state'   => 'rolled_back',
					'message' => __( 'The new server rules caused a server error during the safety check, so the previous .htaccess file was restored.', 'hard-guard-security' ),
					'details' => $probe['details'],
				);
				self::store_status( $status );
				return $status;
			}
			if ( 'unavailable' === $probe['state'] ) {
				if ( $require_probe ) {
					self::restore_file( $path, (string) $before, $before_exists );
					$status = array(
						'state'   => 'rolled_back',
						'message' => __( 'The new server rules could not be verified during the safety check, so the previous .htaccess file was restored.', 'hard-guard-security' ),
						'details' => $probe['details'],
					);
					self::store_status( $status );
					return $status;
				}
				$probe_unavailable = true;
				$details .= ' — ' . $probe['details'];
			}
		}

		$unresolved = self::unresolved_targets( $settings );
		if ( ! empty( $unresolved ) ) {
			/* translators: %s: runtime value shown in this message. */
			$details .= ' — ' . sprintf( __( 'Could not resolve paths for: %s.', 'hard-guard-security' ), implode( ', ', $unresolved ) );
		}
		if ( empty( $lines ) ) {
			$state = $runtime_enabled ? 'active' : 'disabled';
			$message = $runtime_enabled
				? __( 'WordPress-level System Tweaks are active, and all automatic server rules were removed from the managed .htaccess block.', 'hard-guard-security' )
				: __( 'All automatic System Tweaks rules were removed from the managed .htaccess block.', 'hard-guard-security' );
		} elseif ( ! empty( $unresolved ) ) {
			$state = 'partial';
			$message = __( 'System Tweaks rules were written, but at least one selected directory could not be resolved.', 'hard-guard-security' );
		} elseif ( $probe_unavailable ) {
			$state = 'unverified';
			$message = __( 'System Tweaks rules were written, but the automatic loopback safety check could not run.', 'hard-guard-security' );
		} else {
			$state = 'active';
			$message = $runtime_enabled
				? __( 'System Tweaks rules were written to .htaccess successfully, and WordPress-level protections are active.', 'hard-guard-security' )
				: __( 'System Tweaks rules were written to .htaccess successfully.', 'hard-guard-security' );
		}
		$status = array(
			'state'   => $state,
			'message' => $message,
			'details' => $details,
		);
		self::store_status( $status );
		return $status;
	}

	/** Remove only the Hard Guard Security marker block. */
	public static function remove_managed_rules(): bool {
		$path = self::htaccess_path();
		if ( '' === $path ) {
			return false;
		}
		$filesystem = WPGUARD_Filesystem::instance();
		if ( ! $filesystem->exists( $path ) || ! $filesystem->is_writable( $path ) ) {
			return false;
		}
		if ( ! function_exists( 'insert_with_markers' ) ) {
			$include = WPGUARD_Filesystem::admin_path( 'includes/misc.php' );
			if ( '' !== $include && is_readable( $include ) ) {
				require_once $include;
			}
		}
		if ( ! function_exists( 'insert_with_markers' ) ) {
			return false;
		}
		$current_removed = (bool) insert_with_markers( $path, self::MARKER, array() );
		$legacy_removed  = (bool) insert_with_markers( $path, self::LEGACY_MARKER, array() );
		return $current_removed && $legacy_removed;
	}

	/** @return array{state:string,message:string,details:string,updated_at?:string} */
	public static function status(): array {
		$value = get_option( self::STATUS_OPTION, array() );
		if ( ! is_array( $value ) ) {
			$value = array();
		}
		return wp_parse_args(
			$value,
			array(
				'state'      => 'unknown',
				'message'    => __( 'The System Tweaks rules have not been applied yet.', 'hard-guard-security' ),
				'details'    => '',
				'updated_at' => '',
			)
		);
	}

	/**
	 * Build an Apache/LiteSpeed marker block.
	 *
	 * @param array<string,mixed> $settings
	 * @return string[]
	 */
	public static function apache_rules( array $settings ): array {
		$lines = array();
		if ( ! empty( $settings['tweak_protect_system_files'] ) ) {
			$lines[] = '# Protect sensitive WordPress files and direct access to selected internal PHP entry points.';
			$lines[] = '<FilesMatch "^(?:\\.htaccess|wp-config(?:-sample)?\\.php|readme\\.(?:html|txt)|license\\.txt)$">';
			$lines[] = '<IfModule mod_authz_core.c>';
			$lines[] = 'Require all denied';
			$lines[] = '</IfModule>';
			$lines[] = '<IfModule !mod_authz_core.c>';
			$lines[] = 'Order allow,deny';
			$lines[] = 'Deny from all';
			$lines[] = '</IfModule>';
			$lines[] = '</FilesMatch>';
			$lines[] = '<IfModule mod_rewrite.c>';
			$lines[] = 'RewriteEngine On';
			$lines[] = 'RewriteRule ^wp-admin/install\\.php$ - [F,L,NC]';
			$lines[] = 'RewriteRule ^wp-admin/includes/ - [F,L,NC]';
			$lines[] = 'RewriteRule ^wp-includes/[^/]+\\.php$ - [F,L,NC]';
			$lines[] = 'RewriteRule ^wp-includes/js/tinymce/langs/.+\\.php$ - [F,L,NC]';
			$lines[] = 'RewriteRule ^wp-includes/theme-compat/ - [F,L,NC]';
			$lines[] = '</IfModule>';
		}
		if ( ! empty( $settings['tweak_disable_directory_browsing'] ) ) {
			$lines[] = '# Disable web-server generated directory indexes.';
			$lines[] = 'Options -Indexes';
		}
		if ( ! empty( $settings['disable_xmlrpc'] ) ) {
			$lines[] = '# Block direct access to the WordPress XML-RPC endpoint before PHP runs.';
			$lines[] = '<FilesMatch "^xmlrpc\.php$">';
			$lines[] = '<IfModule mod_authz_core.c>';
			$lines[] = 'Require all denied';
			$lines[] = '</IfModule>';
			$lines[] = '<IfModule !mod_authz_core.c>';
			$lines[] = 'Order allow,deny';
			$lines[] = 'Deny from all';
			$lines[] = '</IfModule>';
			$lines[] = '</FilesMatch>';
		}

		$rewrite_lines = array();
		foreach ( self::php_targets() as $key => $data ) {
			if ( empty( $settings[ $key ] ) ) {
				continue;
			}
			$relative = self::relative_request_path( (string) $data[0], (string) $data[1] );
			if ( '' === $relative ) {
				continue;
			}
			$pattern = str_replace( '\\/', '/', preg_quote( trim( $relative, '/' ), '#' ) );
			$rewrite_lines[] = '# Block direct PHP-like requests in ' . (string) $data[2] . '.';
			$rewrite_lines[] = 'RewriteRule ^' . $pattern . '/.*\\.(?:php(?:[0-9]+)?|phtml|pht|phar|phps)$ - [F,L,NC]';
		}
		if ( ! empty( $rewrite_lines ) ) {
			$lines[] = '<IfModule mod_rewrite.c>';
			$lines[] = 'RewriteEngine On';
			$lines = array_merge( $lines, $rewrite_lines );
			$lines[] = '</IfModule>';
		}
		return $lines;
	}

	/**
	 * Return a manual Nginx snippet matching the selected settings.
	 *
	 * @param array<string,mixed> $settings
	 */
	public static function nginx_rules( array $settings ): string {
		$rules = array( '# Hard Guard Security System Tweaks — add inside the relevant server { } block, then test and reload Nginx.' );
		if ( ! empty( $settings['tweak_protect_system_files'] ) ) {
			$base = self::site_base_path();
			$prefix = '/' === $base ? '' : rtrim( $base, '/' );
			$rules[] = 'location ~* ^' . preg_quote( $prefix, '#' ) . '/(?:readme\\.(?:html|txt)|license\\.txt|wp-config(?:-sample)?\\.php|\\.htaccess)$ { deny all; }';
			$rules[] = 'location = ' . $prefix . '/wp-admin/install.php { deny all; }';
			$rules[] = 'location ~* ^' . preg_quote( $prefix, '#' ) . '/wp-admin/includes/ { deny all; }';
			$rules[] = 'location ~* ^' . preg_quote( $prefix, '#' ) . '/wp-includes/(?:[^/]+\\.php|js/tinymce/langs/.+\\.php|theme-compat/) { deny all; }';
		}
		if ( ! empty( $settings['tweak_disable_directory_browsing'] ) ) {
			$rules[] = 'autoindex off;';
		}
		if ( ! empty( $settings['disable_xmlrpc'] ) ) {
			$prefix = rtrim( self::site_base_path(), '/' );
			$rules[] = 'location = ' . $prefix . '/xmlrpc.php { deny all; access_log off; log_not_found off; }';
		}
		foreach ( self::php_targets() as $key => $target ) {
			if ( empty( $settings[ $key ] ) ) {
				continue;
			}
			$path = self::absolute_url_path( (string) $target[0] );
			if ( '' === $path ) {
				$relative = self::filesystem_relative_path( (string) $target[1] );
				if ( '' !== $relative ) {
					$path = rtrim( self::site_base_path(), '/' ) . '/' . ltrim( $relative, '/' );
				}
			}
			if ( '' !== $path ) {
				$rules[] = 'location ~* ^' . preg_quote( rtrim( $path, '/' ), '#' ) . '/.*\\.(?:php(?:[0-9]+)?|phtml|pht|phar|phps)$ { deny all; }';
			}
		}
		return implode( "\n", $rules );
	}

	private static function managed_block_exists( string $path ): bool {
		$filesystem = WPGUARD_Filesystem::instance();
		if ( ! $filesystem->exists( $path ) || ! $filesystem->is_readable( $path ) ) {
			return false;
		}
		$content = $filesystem->get_contents( $path );
		return is_string( $content )
			&& ( false !== strpos( $content, '# BEGIN ' . self::MARKER )
				|| false !== strpos( $content, '# BEGIN ' . self::LEGACY_MARKER ) );
	}

	private static function legacy_managed_block_exists( string $path ): bool {
		$filesystem = WPGUARD_Filesystem::instance();
		if ( ! $filesystem->exists( $path ) || ! $filesystem->is_readable( $path ) ) {
			return false;
		}
		$content = $filesystem->get_contents( $path );
		return is_string( $content ) && false !== strpos( $content, '# BEGIN ' . self::LEGACY_MARKER );
	}

	public static function marker(): string {
		return self::MARKER;
	}

	private static function htaccess_path(): string {
		$home = WPGUARD_Filesystem::home_root_dir();
		return '' === $home ? '' : trailingslashit( $home ) . '.htaccess';
	}

	/** @return array<string,array{0:string,1:string,2:string}> */
	private static function php_targets(): array {
		$uploads = self::uploads();
		$plugins_dir = WPGUARD_Filesystem::plugins_root_dir();
		return array(
			'tweak_disable_php_uploads' => array( $uploads['url'], $uploads['dir'], 'uploads' ),
			'tweak_disable_php_plugins' => array( plugins_url( '/' ), is_string( $plugins_dir ) ? $plugins_dir : '', 'plugins' ),
			'tweak_disable_php_themes'  => array( get_theme_root_uri(), get_theme_root(), 'themes' ),
		);
	}

	/** @param array<string,mixed> $settings
	 *  @return string[]
	 */
	private static function unresolved_targets( array $settings ): array {
		$unresolved = array();
		foreach ( self::php_targets() as $key => $target ) {
			if ( ! empty( $settings[ $key ] ) && '' === self::relative_request_path( (string) $target[0], (string) $target[1] ) ) {
				$unresolved[] = (string) $target[2];
			}
		}
		return $unresolved;
	}

	/** @return array{url:string,dir:string} */
	private static function uploads(): array {
		$uploads = wp_upload_dir( null, false, true );
		return array(
			'url' => empty( $uploads['baseurl'] ) ? content_url( '/uploads' ) : (string) $uploads['baseurl'],
			'dir' => empty( $uploads['basedir'] ) ? '' : (string) $uploads['basedir'],
		);
	}

	private static function relative_request_path( string $url, string $directory = '' ): string {
		$filesystem_path = self::filesystem_relative_path( $directory );
		if ( '' !== $filesystem_path ) {
			return $filesystem_path;
		}
		$target = self::absolute_url_path( $url );
		if ( '' === $target ) {
			return '';
		}
		$base = self::site_base_path();
		if ( '/' !== $base && 0 === strpos( $target, $base ) ) {
			$target = substr( $target, strlen( $base ) );
		}
		return trim( $target, '/' );
	}

	private static function filesystem_relative_path( string $directory ): string {
		if ( '' === $directory ) {
			return '';
		}
		$root = wp_normalize_path( trailingslashit( WPGUARD_Filesystem::wordpress_root_dir() ) );
		$directory = wp_normalize_path( $directory );
		if ( 0 !== strpos( trailingslashit( $directory ), $root ) ) {
			return '';
		}
		return trim( substr( $directory, strlen( $root ) ), '/' );
	}

	private static function absolute_url_path( string $url ): string {
		$home_host = strtolower( (string) wp_parse_url( home_url( '/' ), PHP_URL_HOST ) );
		$target_host = strtolower( (string) wp_parse_url( $url, PHP_URL_HOST ) );
		if ( '' !== $target_host && '' !== $home_host && $target_host !== $home_host ) {
			return '';
		}
		$path = (string) wp_parse_url( $url, PHP_URL_PATH );
		return '/' . ltrim( $path, '/' );
	}

	private static function site_base_path(): string {
		$path = (string) wp_parse_url( site_url( '/' ), PHP_URL_PATH );
		$path = '/' . trim( $path, '/' );
		return '/' === $path ? '/' : trailingslashit( $path );
	}

	/** @return array{state:string,details:string} */
	public static function safety_probe(): array {
		return self::loopback_probe();
	}

	/** @return array{state:string,details:string} */
	private static function loopback_probe(): array {
		$probe_url = add_query_arg( 'wpguard_tweaks_probe', wp_generate_password( 12, false, false ), home_url( '/' ) );
		$response = wp_remote_get(
			$probe_url,
			array(
				'timeout'     => 8,
				'redirection' => 0,
				'sslverify'   => apply_filters( 'https_local_ssl_verify', false ), // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- This is a WordPress core filter.
				'headers'     => array( 'Cache-Control' => 'no-cache' ),
			)
		);
		if ( is_wp_error( $response ) ) {
			/* translators: %s: runtime value shown in this message. */
			return array( 'state' => 'unavailable', 'details' => sprintf( __( 'Loopback safety check unavailable: %s', 'hard-guard-security' ), $response->get_error_message() ) );
		}
		$code = (int) wp_remote_retrieve_response_code( $response );
		if ( $code >= 500 ) {
			/* translators: %d: runtime value shown in this message. */
			return array( 'state' => 'server_error', 'details' => sprintf( __( 'The loopback request returned HTTP %d.', 'hard-guard-security' ), $code ) );
		}
		return array( 'state' => 'ok', 'details' => sprintf( 'HTTP %d', $code ) );
	}

	private static function restore_file( string $path, string $content, bool $existed ): void {
		$filesystem = WPGUARD_Filesystem::instance();
		if ( $existed ) {
			$filesystem->put_contents( $path, $content, 0644 );
		} elseif ( $filesystem->exists( $path ) ) {
			$filesystem->delete( $path, false, 'f' );
		}
	}

	/** @param array{state:string,message:string,details:string} $status */
	private static function store_status( array $status ): void {
		$status['updated_at'] = current_time( 'mysql', true );
		update_option( self::STATUS_OPTION, $status, false );
	}
}
