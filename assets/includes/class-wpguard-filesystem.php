<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Provides reusable filesystem location helpers and a direct WordPress
 * filesystem transport for local security files.
 */
final class WPGUARD_Filesystem {
	/** @var WP_Filesystem_Direct|null */
	private static $instance = null;

	/** @var string */
	private static $wordpress_root = '';

	/**
	 * Return the filesystem directory that contains this plugin's parent
	 * plugins directory. This deliberately derives the location from the main
	 * plugin file instead of WordPress internal plugin-directory constants.
	 */
	public static function plugins_root_dir(): string {
		if ( defined( 'WPGUARD_FILE' ) ) {
			return self::normalize_path( dirname( untrailingslashit( plugin_dir_path( WPGUARD_FILE ) ) ) );
		}
		return '';
	}

	/**
	 * Return the configured uploads base directory.
	 */
	public static function uploads_root_dir(): string {
		$uploads = wp_get_upload_dir();
		if ( ! empty( $uploads['error'] ) || empty( $uploads['basedir'] ) ) {
			return '';
		}
		return self::normalize_path( (string) $uploads['basedir'] );
	}

	/**
	 * Return the filesystem directory where the public site home lives.
	 * get_home_path() is preferred when WordPress has loaded the admin file API.
	 */
	public static function home_root_dir(): string {
		if ( function_exists( 'get_home_path' ) ) {
			$home = self::normalize_path( get_home_path() );
			if ( '' !== $home ) {
				return $home;
			}
		}

		$core = self::wordpress_root_dir();
		if ( '' === $core ) {
			return '';
		}

		$home_url_path = self::url_path_segments( home_url( '/' ) );
		$site_url_path = self::url_path_segments( site_url( '/' ) );
		if ( count( $site_url_path ) >= count( $home_url_path ) && array_slice( $site_url_path, 0, count( $home_url_path ) ) === $home_url_path ) {
			$relative = array_slice( $site_url_path, count( $home_url_path ) );
			$home = $core;
			foreach ( $relative as $unused ) {
				$home = dirname( $home );
			}
			return self::normalize_path( $home );
		}

		return $core;
	}

	/**
	 * Return the WordPress core filesystem directory without assuming that the content directory is below WordPress core.
	 */
	public static function wordpress_root_dir(): string {
		if ( '' !== self::$wordpress_root ) {
			return self::$wordpress_root;
		}

		$candidates = array();

		/* In wp-admin this is WordPress' public API for the installation root. */
		if ( function_exists( 'get_home_path' ) ) {
			$home = self::normalize_path( get_home_path() );
			if ( '' !== $home ) {
				$home_segments = self::url_path_segments( home_url( '/' ) );
				$site_segments = self::url_path_segments( site_url( '/' ) );
				$relative = array();
				if ( count( $site_segments ) >= count( $home_segments ) && array_slice( $site_segments, 0, count( $home_segments ) ) === $home_segments ) {
					$relative = array_slice( $site_segments, count( $home_segments ) );
				}
				$candidates[] = empty( $relative ) ? $home : self::normalize_path( trailingslashit( $home ) . implode( '/', $relative ) );
			}
		}

		/* Web, AJAX, cron and login requests all expose a script inside core. */
		if ( ! empty( $_SERVER['SCRIPT_FILENAME'] ) ) {
			$script = sanitize_text_field( wp_unslash( $_SERVER['SCRIPT_FILENAME'] ) );
			if ( '' !== $script ) {
				$candidates = array_merge( $candidates, self::ancestor_candidates( dirname( $script ) ) );
			}
		}

		/* DOCUMENT_ROOT + site_url path is a useful secondary hosting fallback. */
		if ( ! empty( $_SERVER['DOCUMENT_ROOT'] ) ) {
			$document_root = sanitize_text_field( wp_unslash( $_SERVER['DOCUMENT_ROOT'] ) );
			$site_path     = (string) wp_parse_url( site_url( '/' ), PHP_URL_PATH );
			if ( '' !== $document_root ) {
				$candidates[] = self::normalize_path( trailingslashit( $document_root ) . ltrim( $site_path, '/' ) );
			}
		}

		/* Standard non-symlinked layouts can also be discovered from this plugin. */
		if ( defined( 'WPGUARD_DIR' ) ) {
			$candidates = array_merge( $candidates, self::ancestor_candidates( WPGUARD_DIR ) );
		}

		foreach ( array_unique( array_filter( array_map( array( __CLASS__, 'normalize_path' ), $candidates ) ) ) as $candidate ) {
			if ( self::is_wordpress_root( $candidate ) ) {
				self::$wordpress_root = $candidate;
				return self::$wordpress_root;
			}
		}

		return '';
	}

	/** Return a file below the WordPress core directory. */
	public static function core_path( string $relative = '' ): string {
		$root = self::wordpress_root_dir();
		if ( '' === $root ) {
			return '';
		}
		$relative = ltrim( str_replace( '\\', '/', $relative ), '/' );
		return '' === $relative ? $root : self::normalize_path( trailingslashit( $root ) . $relative );
	}

	/** Return a file below wp-admin. */
	public static function admin_path( string $relative = '' ): string {
		$relative = ltrim( str_replace( '\\', '/', $relative ), '/' );
		return self::core_path( 'wp-admin' . ( '' === $relative ? '' : '/' . $relative ) );
	}

	/** Return a file below wp-includes. */
	public static function includes_path( string $relative = '' ): string {
		$relative = ltrim( str_replace( '\\', '/', $relative ), '/' );
		return self::core_path( 'wp-includes' . ( '' === $relative ? '' : '/' . $relative ) );
	}

	/**
	 * Return a direct WP_Filesystem transport for local paths.
	 *
	 * @return WP_Filesystem_Direct
	 */
	public static function instance() {
		if ( self::$instance instanceof WP_Filesystem_Direct ) {
			return self::$instance;
		}

		if ( ! class_exists( 'WP_Filesystem_Base', false ) ) {
			$include = self::admin_path( 'includes/class-wp-filesystem-base.php' );
			if ( '' !== $include && is_readable( $include ) ) {
				require_once $include;
			}
		}
		if ( ! class_exists( 'WP_Filesystem_Direct', false ) ) {
			$include = self::admin_path( 'includes/class-wp-filesystem-direct.php' );
			if ( '' !== $include && is_readable( $include ) ) {
				require_once $include;
			}
		}
		if ( ! class_exists( 'WP_Filesystem_Direct', false ) ) {
			throw new RuntimeException( 'Hard Guard Security could not locate the WordPress filesystem API.' );
		}

		self::$instance = new WP_Filesystem_Direct( null );
		return self::$instance;
	}

	/** @return string[] */
	private static function ancestor_candidates( string $start ): array {
		$candidates = array();
		$current    = self::normalize_path( $start );
		for ( $depth = 0; $depth < 8 && '' !== $current; ++$depth ) {
			$candidates[] = $current;
			$parent = self::normalize_path( dirname( $current ) );
			if ( $parent === $current ) {
				break;
			}
			$current = $parent;
		}
		return $candidates;
	}

	private static function is_wordpress_root( string $path ): bool {
		return '' !== $path
			&& is_file( trailingslashit( $path ) . 'wp-settings.php' )
			&& is_dir( trailingslashit( $path ) . 'wp-admin' )
			&& is_dir( trailingslashit( $path ) . 'wp-includes' );
	}

	/** @return string[] */
	private static function url_path_segments( string $url ): array {
		$path = trim( (string) wp_parse_url( $url, PHP_URL_PATH ), '/' );
		return '' === $path ? array() : array_values( array_filter( explode( '/', $path ), 'strlen' ) );
	}

	private static function normalize_path( string $path ): string {
		$path = wp_normalize_path( $path );
		return rtrim( $path, '/' );
	}
}
