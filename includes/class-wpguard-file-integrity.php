<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * On-demand WordPress core integrity and file-permission diagnostics.
 */
final class WPGUARD_File_Integrity {
	private const MAX_FINDINGS            = 400;
	private const MAX_FILES               = 30000;
	private const MAX_PERMISSION_ITEMS    = 100000;

	/** @return array<string,mixed> */
	public static function scan_integrity(): array {
		self::extend_time_limit();

		global $wp_version, $wp_local_package;
		$version = is_string( $wp_version ) ? $wp_version : get_bloginfo( 'version' );
		$locale  = ! empty( $wp_local_package ) ? (string) $wp_local_package : get_locale();
		$result  = array(
			'scanned_at'             => current_time( 'mysql', true ),
			'version'                => $version,
			'locale'                 => $locale,
			'checked_files'          => 0,
			'added_count'            => 0,
			'modified_count'         => 0,
			'removed_count'          => 0,
			'missing_count'          => 0,
			'unexpected_core_count'  => 0,
			'uploads_script_count'   => 0,
			'symlink_count'          => 0,
			'truncated'              => false,
			'findings'               => array(),
			'errors'                 => array(),
		);

		if ( '' === WPGUARD_Filesystem::wordpress_root_dir() ) {
			$result['errors'][] = __( 'The WordPress core directory could not be determined safely, so the integrity scan was not started.', 'hard-guard-security' );
			return $result;
		}

		if ( ! function_exists( 'get_core_checksums' ) ) {
			$include = WPGUARD_Filesystem::admin_path( 'includes/update.php' );
			if ( is_readable( $include ) ) {
				require_once $include;
			}
		}

		if ( ! function_exists( 'get_core_checksums' ) ) {
			$result['errors'][] = __( 'WordPress core checksum support is unavailable on this installation.', 'hard-guard-security' );
			return $result;
		}

		$checksums = get_core_checksums( $version, $locale );
		if ( ! is_array( $checksums ) || empty( $checksums ) ) {
			$result['errors'][] = sprintf(
				/* translators: 1: WordPress version, 2: locale. */
				__( 'Official WordPress.org checksums could not be retrieved for WordPress %1$s (%2$s). Check outbound HTTPS access and try again.', 'hard-guard-security' ),
				$version,
				$locale
			);
			return $result;
		}

		$expected = array();
		foreach ( $checksums as $relative => $checksum ) {
			$relative = self::normalise_relative_path( (string) $relative );
			if ( '' === $relative || ! self::safe_relative_path( $relative ) || ! self::is_core_integrity_path( $relative ) || self::is_ignored_integrity_path( $relative ) ) {
				continue;
			}

			$expected[ $relative ] = strtolower( (string) $checksum );
			$absolute = self::absolute_path( $relative );
			++$result['checked_files'];

			if ( ! is_file( $absolute ) ) {
				++$result['removed_count'];
				++$result['missing_count'];
				self::add_finding(
					$result,
					self::severity_for_removed_file( $relative ),
					'Removed core file',
					$relative,
					'The file is present in the official WordPress checksum list but is missing from this installation.',
					'',
					array(
						'change'      => 'removed',
						'fingerprint' => 'removed:' . $expected[ $relative ],
					)
				);
				continue;
			}

			$actual = md5_file( $absolute );
			if ( ! is_string( $actual ) || ! hash_equals( $expected[ $relative ], strtolower( $actual ) ) ) {
				++$result['modified_count'];
				$metadata = self::file_metadata( $absolute );
				$metadata['change'] = 'modified';
				$metadata['fingerprint'] = 'modified:' . ( is_string( $actual ) ? strtolower( $actual ) : 'unreadable' );
				self::add_finding(
					$result,
					self::severity_for_modified_file( $relative ),
					'Modified core file',
					$relative,
					'The file hash does not match the official checksum for the installed WordPress version and locale.',
					'',
					$metadata
				);
			}
		}

		self::scan_unexpected_core_files( $expected, $result );
		self::scan_upload_scripts( $result );
		self::enrich_integrity_history( $result );
		self::sort_integrity_findings( $result );

		return $result;
	}

	/** @return array<string,mixed> */
	public static function scan_permissions(): array {
		self::extend_time_limit();

		$result = array(
			'scanned_at'     => current_time( 'mysql', true ),
			'checked_items'  => 0,
			'critical_count' => 0,
			'warning_count'  => 0,
			'good_count'     => 0,
			'item_limit'     => self::MAX_PERMISSION_ITEMS,
			'truncated'      => false,
			'findings'       => array(),
			'errors'         => array(),
		);

		$core_root = WPGUARD_Filesystem::wordpress_root_dir();
		$home_root = WPGUARD_Filesystem::home_root_dir();
		if ( '' === $core_root ) {
			$result['errors'][] = __( 'The WordPress core directory could not be determined safely. Core permission checks were skipped.', 'hard-guard-security' );
		}
		$wp_config = '' === $core_root ? '' : trailingslashit( $core_root ) . 'wp-config.php';
		if ( '' !== $core_root && ! is_file( $wp_config ) ) {
			$parent_config = dirname( untrailingslashit( $core_root ) ) . '/wp-config.php';
			if ( is_file( $parent_config ) ) {
				$wp_config = $parent_config;
			}
		}
		$plugins_dir = WPGUARD_Filesystem::plugins_root_dir();
		$themes_dir  = function_exists( 'get_theme_root' ) ? get_theme_root() : '';

		$paths = array(
			$core_root,
			WPGUARD_Filesystem::admin_path(),
			WPGUARD_Filesystem::includes_path(),
			$plugins_dir,
			is_string( $themes_dir ) ? $themes_dir : '',
			$wp_config,
			'' === $home_root ? '' : trailingslashit( $home_root ) . '.htaccess',
			'' === $core_root ? '' : trailingslashit( $core_root ) . 'index.php',
		);
		$uploads = wp_get_upload_dir();
		if ( empty( $uploads['error'] ) && ! empty( $uploads['basedir'] ) ) {
			$paths[] = (string) $uploads['basedir'];
		}
		$paths = array_values( array_unique( array_filter( array_map( 'strval', $paths ) ) ) );

		$seen = array();
		foreach ( $paths as $path ) {
			self::inspect_permission( (string) $path, $result, $seen );
		}

		$recursive_roots = array_values(
			array_filter(
				array(
					WPGUARD_Filesystem::admin_path(),
					WPGUARD_Filesystem::includes_path(),
					$plugins_dir,
					is_string( $themes_dir ) ? $themes_dir : '',
				)
			)
		);
		foreach ( $recursive_roots as $root ) {
			self::scan_permission_tree( (string) $root, $result, $seen );
			if ( ! empty( $result['truncated'] ) ) {
				break;
			}
		}

		self::sort_permission_findings( $result );
		return $result;
	}

	/** @param array<string,string> $expected
	 *  @param array<string,mixed> $result
	 */
	private static function scan_unexpected_core_files( array $expected, array &$result ): void {
		self::scan_unexpected_root_files( $expected, $result );
		if ( ! empty( $result['truncated'] ) ) {
			return;
		}

		$enumerated = 0;
		foreach ( array( 'wp-admin', 'wp-includes' ) as $directory ) {
			$root = self::absolute_path( $directory );
			if ( ! is_dir( $root ) ) {
				continue;
			}
			try {
				$iterator = new RecursiveIteratorIterator(
					new RecursiveDirectoryIterator( $root, FilesystemIterator::SKIP_DOTS ),
					RecursiveIteratorIterator::LEAVES_ONLY
				);
				foreach ( $iterator as $item ) {
					if ( ++$enumerated > self::MAX_FILES ) {
						$result['truncated'] = true;
						return;
					}
					/** @var SplFileInfo $item */
					$relative = self::relative_path( $item->getPathname() );
					if ( self::is_ignored_integrity_path( $relative ) ) {
						continue;
					}
					if ( $item->isLink() ) {
						++$result['symlink_count'];
						$metadata = self::file_metadata( $item->getPathname() );
						$metadata['change'] = 'symlink';
						$metadata['fingerprint'] = 'symlink:' . (string) @readlink( $item->getPathname() ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- A broken link is still a valid finding.
						self::add_finding( $result, 'warning', 'Symlink in a core directory', $relative, 'Hard Guard Security does not follow symbolic links. Confirm that this link is expected and controlled by your hosting setup.', '', $metadata );
						continue;
					}
					if ( ! $item->isFile() ) {
						continue;
					}
					if ( ! isset( $expected[ $relative ] ) ) {
						++$result['checked_files'];
						self::record_added_file( $item->getPathname(), $relative, $result );
					}
				}
			} catch ( UnexpectedValueException $e ) {
				/* translators: 1: directory path, 2: scanner error message. */
				$result['errors'][] = sprintf( __( 'Could not scan %1$s: %2$s', 'hard-guard-security' ), $directory, $e->getMessage() );
			}
		}
	}

	/** @param array<string,string> $expected
	 *  @param array<string,mixed> $result
	 */
	private static function scan_unexpected_root_files( array $expected, array &$result ): void {
		try {
			$iterator = new DirectoryIterator( WPGUARD_Filesystem::wordpress_root_dir() );
			$enumerated = 0;
			foreach ( $iterator as $item ) {
				if ( $item->isDot() ) {
					continue;
				}
				if ( ++$enumerated > self::MAX_FILES ) {
					$result['truncated'] = true;
					return;
				}
				$relative = self::normalise_relative_path( $item->getFilename() );
				if ( '' === $relative || self::is_ignored_integrity_path( $relative ) ) {
					continue;
				}
				if ( $item->isLink() ) {
					++$result['checked_files'];
					++$result['symlink_count'];
					$metadata = self::file_metadata( $item->getPathname() );
					$metadata['change'] = 'symlink';
					$metadata['fingerprint'] = 'symlink:' . (string) @readlink( $item->getPathname() ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- A broken link is still a valid finding.
					self::add_finding( $result, 'warning', 'Symlink in the WordPress root', $relative, 'Hard Guard Security does not follow symbolic links. Confirm that this link is expected and controlled by your hosting setup.', '', $metadata );
					continue;
				}
				if ( $item->isDir() || isset( $expected[ $relative ] ) ) {
					continue;
				}
				if ( $item->isFile() ) {
					++$result['checked_files'];
					self::record_added_file( $item->getPathname(), $relative, $result );
				}
			}
		} catch ( UnexpectedValueException $e ) {
			/* translators: %s: scanner error message. */
			$result['errors'][] = sprintf( __( 'Could not scan the WordPress root directory: %s', 'hard-guard-security' ), $e->getMessage() );
		}
	}

	/** @param array<string,mixed> $result */
	private static function record_added_file( string $absolute, string $relative, array &$result ): void {
		++$result['added_count'];
		++$result['unexpected_core_count'];
		$is_script = self::is_executable_script( $relative );
		$metadata = self::file_metadata( $absolute );
		$metadata['change'] = 'added';
		$metadata['fingerprint'] = 'added:' . (string) ( $metadata['file_hash'] ?? '' );
		$message = $is_script
			? 'This executable file is not present in the official WordPress package. Unexpected scripts in the WordPress root or core directories require urgent review.'
			: 'This file is not present in the official WordPress package. Verify whether it was intentionally added by hosting, a security product, a deployment process, or a developer.';
		self::add_finding( $result, $is_script ? 'critical' : 'warning', 'Added file', $relative, $message, '', $metadata );
	}

	/** @param array<string,mixed> $result */
	private static function scan_upload_scripts( array &$result ): void {
		$uploads = wp_get_upload_dir();
		if ( ! empty( $uploads['error'] ) || empty( $uploads['basedir'] ) || ! is_dir( $uploads['basedir'] ) ) {
			return;
		}
		try {
			$iterator = new RecursiveIteratorIterator(
				new RecursiveDirectoryIterator( (string) $uploads['basedir'], FilesystemIterator::SKIP_DOTS ),
				RecursiveIteratorIterator::LEAVES_ONLY
			);
			$seen = 0;
			foreach ( $iterator as $item ) {
				if ( ++$seen > self::MAX_FILES ) {
					$result['truncated'] = true;
					break;
				}
				/** @var SplFileInfo $item */
				if ( $item->isLink() || ! $item->isFile() ) {
					continue;
				}
				$name = strtolower( $item->getFilename() );
				if ( 1 === preg_match( '/\.(?:php(?:[0-9]+)?|phtml|phar|phps|inc)$/i', $name ) ) {
					++$result['uploads_script_count'];
					$metadata = self::file_metadata( $item->getPathname() );
					$metadata['change'] = 'uploads-script';
					$metadata['fingerprint'] = 'uploads-script:' . (string) ( $metadata['file_hash'] ?? '' );
					self::add_finding( $result, 'critical', 'Executable script in uploads', self::relative_path( $item->getPathname() ), 'Executable PHP-like files are unusual in the uploads directory. Verify the file before deleting or quarantining it.', '', $metadata );
				}
			}
		} catch ( UnexpectedValueException $e ) {
			/* translators: %s: runtime value shown in this message. */
			$result['errors'][] = sprintf( __( 'Could not scan the uploads directory: %s', 'hard-guard-security' ), $e->getMessage() );
		}
	}

	/** @param array<string,mixed> $result
	 *  @param array<string,bool>  $seen
	 */
	private static function scan_permission_tree( string $root, array &$result, array &$seen ): void {
		if ( ! is_dir( $root ) ) {
			return;
		}
		try {
			$iterator = new RecursiveIteratorIterator(
				new RecursiveDirectoryIterator( $root, FilesystemIterator::SKIP_DOTS ),
				RecursiveIteratorIterator::SELF_FIRST
			);
			foreach ( $iterator as $item ) {
				if ( $result['checked_items'] >= self::MAX_PERMISSION_ITEMS ) {
					$result['truncated'] = true;
					return;
				}
				/** @var SplFileInfo $item */
				if ( $item->isLink() ) {
					self::inspect_permission( $item->getPathname(), $result, $seen );
					continue;
				}
				if ( $item->isDir() || $item->isFile() ) {
					self::inspect_permission( $item->getPathname(), $result, $seen );
				}
			}
		} catch ( UnexpectedValueException $e ) {
			/* translators: %1$s, %2$s: runtime value shown in this message. */
			$result['errors'][] = sprintf( __( 'Could not inspect permissions under %1$s: %2$s', 'hard-guard-security' ), self::display_path( $root ), $e->getMessage() );
		}
	}

	/** @param array<string,mixed> $result
	 *  @param array<string,bool>  $seen
	 */
	private static function inspect_permission( string $path, array &$result, array &$seen ): void {
		$normal = wp_normalize_path( $path );
		if ( isset( $seen[ $normal ] ) || ( ! file_exists( $path ) && ! is_link( $path ) ) ) {
			return;
		}
		$seen[ $normal ] = true;
		++$result['checked_items'];

		$mode = @fileperms( $path );
		if ( false === $mode ) {
			++$result['warning_count'];
			self::add_permission_finding( $result, 'warning', 'Permissions unavailable', self::display_path( $path ), 'PHP could not read the permission bits for this path.', '' );
			return;
		}

		$perms = $mode & 0777;
		$type  = is_dir( $path ) ? 'directory' : ( is_link( $path ) ? 'symlink' : 'file' );
		$status = 'good';
		$message = 'No broadly writable permission bits were detected.';

		if ( is_link( $path ) ) {
			$status  = 'warning';
			$message = 'Symbolic link detected. Confirm that its destination and ownership are expected.';
		} elseif ( 0 !== ( $perms & 0002 ) ) {
			$status  = 'critical';
			$message = 'World-writable permissions allow any local server account to modify this path.';
		} elseif ( 0 !== ( $perms & 0020 ) ) {
			$status  = 'warning';
			$message = 'Group-writable permissions may be required on some hosts, but should be reviewed with the hosting provider.';
		} elseif ( is_file( $path ) && 0 !== ( $perms & 0111 ) ) {
			$status  = 'warning';
			$message = 'This regular file has executable permission bits. WordPress PHP files normally do not need to be executable.';
		} elseif ( self::is_wp_config( $path ) && 0 !== ( $perms & 0004 ) ) {
			$status  = 'warning';
			$message = 'wp-config.php is readable by other local accounts. Tighter modes such as 400, 440, 600 or 640 may be appropriate depending on the server owner/group setup.';
		}

		if ( 'critical' === $status ) {
			++$result['critical_count'];
		} elseif ( 'warning' === $status ) {
			++$result['warning_count'];
		} else {
			++$result['good_count'];
		}

		// File Permissions is a diagnostic report, so keep every checked item.
		// The admin table is paginated to avoid rendering thousands of rows at once.
		self::add_permission_finding( $result, $status, ucfirst( $type ), self::display_path( $path ), $message, sprintf( '%04o', $perms ) );
	}

	/** @param array<string,mixed> $result */
	private static function add_permission_finding( array &$result, string $status, string $category, string $file, string $message, string $value = '' ): void {
		$result['findings'][] = array(
			'status'   => $status,
			'category' => $category,
			'file'     => $file,
			'value'    => $value,
			'message'  => $message,
		);
	}

	/** @param array<string,mixed> $result */
	private static function sort_permission_findings( array &$result ): void {
		$severity_order = array( 'critical' => 0, 'warning' => 1, 'good' => 2 );
		usort(
			$result['findings'],
			static function ( array $left, array $right ) use ( $severity_order ): int {
				$left_status  = sanitize_key( (string) ( $left['status'] ?? 'warning' ) );
				$right_status = sanitize_key( (string) ( $right['status'] ?? 'warning' ) );
				$severity_cmp = ( $severity_order[ $left_status ] ?? 9 ) <=> ( $severity_order[ $right_status ] ?? 9 );
				if ( 0 !== $severity_cmp ) {
					return $severity_cmp;
				}
				return strnatcasecmp( (string) ( $left['file'] ?? '' ), (string) ( $right['file'] ?? '' ) );
			}
		);
	}

	/** @param array<string,mixed> $result
	 *  @param array<string,mixed> $metadata
	 */
	private static function add_finding( array &$result, string $status, string $category, string $file, string $message, string $value = '', array $metadata = array() ): void {
		if ( count( $result['findings'] ) >= self::MAX_FINDINGS ) {
			$result['truncated'] = true;
			return;
		}
		$result['findings'][] = array_merge(
			array(
				'status'       => $status,
				'category'     => $category,
				'file'         => $file,
				'value'        => $value,
				'message'      => $message,
				'change'       => '',
				'file_size'    => null,
				'modified_at'  => '',
				'first_seen_at'=> '',
				'fingerprint'  => '',
			),
			$metadata
		);
	}

	private static function is_core_integrity_path( string $relative ): bool {
		$relative = self::normalise_relative_path( $relative );
		return false === strpos( $relative, '/' )
			|| 0 === strpos( $relative, 'wp-admin/' )
			|| 0 === strpos( $relative, 'wp-includes/' );
	}

	private static function is_ignored_integrity_path( string $relative ): bool {
		$relative = strtolower( self::normalise_relative_path( $relative ) );
		$ignored = array(
			'.ds_store',
			'.htaccess',
			'.user.ini',
			'thumbs.db',
			'error_log',
			'favicon.ico',
			'license.txt',
			'php.ini',
			'readme.html',
			'robots.txt',
			'web.config',
			'wp-config.php',
			'wp-config-sample.php',
			'wp-admin/.htaccess',
			'wp-includes/.htaccess',
		);
		return in_array( $relative, $ignored, true );
	}

	private static function is_executable_script( string $relative ): bool {
		return 1 === preg_match( '/\.(?:php(?:[0-9]+)?|phtml|phar|phps|inc)$/i', $relative );
	}

	private static function severity_for_modified_file( string $relative ): string {
		return self::is_executable_script( $relative ) ? 'critical' : 'warning';
	}

	private static function severity_for_removed_file( string $relative ): string {
		return self::is_executable_script( $relative ) ? 'critical' : 'warning';
	}

	/** @return array<string,mixed> */
	private static function file_metadata( string $absolute ): array {
		$metadata = array(
			'file_size'   => null,
			'modified_at' => '',
			'file_hash'   => '',
		);
		if ( ! is_file( $absolute ) ) {
			return $metadata;
		}

		$size = @filesize( $absolute ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Unreadable metadata must not abort a security scan.
		if ( false !== $size ) {
			$metadata['file_size'] = (int) $size;
		}
		$mtime = @filemtime( $absolute ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Unreadable metadata must not abort a security scan.
		if ( false !== $mtime ) {
			$metadata['modified_at'] = gmdate( 'Y-m-d H:i:s', (int) $mtime );
		}
		$hash = @md5_file( $absolute ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Unreadable files are still reported with available metadata.
		if ( is_string( $hash ) ) {
			$metadata['file_hash'] = strtolower( $hash );
		}
		return $metadata;
	}

	/** @param array<string,mixed> $result */
	private static function enrich_integrity_history( array &$result ): void {
		$previous = get_option( 'wpguard_file_integrity_history', array() );
		$previous = is_array( $previous ) ? $previous : array();
		$current  = array();
		$now      = current_time( 'mysql', true );

		foreach ( $result['findings'] as &$finding ) {
			if ( ! is_array( $finding ) ) {
				continue;
			}
			$change = sanitize_key( (string) ( $finding['change'] ?? $finding['category'] ?? 'finding' ) );
			$file   = self::normalise_relative_path( (string) ( $finding['file'] ?? '' ) );
			$key    = hash( 'sha256', $change . '|' . $file );
			$fingerprint = (string) ( $finding['fingerprint'] ?? '' );
			$old = isset( $previous[ $key ] ) && is_array( $previous[ $key ] ) ? $previous[ $key ] : array();
			$first_seen = ! empty( $old['first_seen_at'] ) ? (string) $old['first_seen_at'] : $now;
			$last_changed = ! empty( $old['last_changed_at'] ) && isset( $old['fingerprint'] ) && hash_equals( (string) $old['fingerprint'], $fingerprint )
				? (string) $old['last_changed_at']
				: $now;

			$finding['first_seen_at'] = $first_seen;
			unset( $finding['fingerprint'], $finding['file_hash'] );
			$current[ $key ] = array(
				'file'            => $file,
				'change'          => $change,
				'fingerprint'     => $fingerprint,
				'first_seen_at'   => $first_seen,
				'last_seen_at'    => $now,
				'last_changed_at' => $last_changed,
			);
		}
		unset( $finding );

		update_option( 'wpguard_file_integrity_history', $current, false );
	}

	/** @param array<string,mixed> $result */
	private static function sort_integrity_findings( array &$result ): void {
		$severity_order = array( 'critical' => 0, 'warning' => 1, 'missing' => 2, 'good' => 3 );
		$change_order   = array( 'added' => 0, 'modified' => 1, 'removed' => 2, 'uploads-script' => 3, 'symlink' => 4 );
		usort(
			$result['findings'],
			static function ( array $left, array $right ) use ( $severity_order, $change_order ): int {
				$left_status  = sanitize_key( (string) ( $left['status'] ?? 'warning' ) );
				$right_status = sanitize_key( (string) ( $right['status'] ?? 'warning' ) );
				$severity_cmp = ( $severity_order[ $left_status ] ?? 9 ) <=> ( $severity_order[ $right_status ] ?? 9 );
				if ( 0 !== $severity_cmp ) {
					return $severity_cmp;
				}
				$left_change  = sanitize_key( (string) ( $left['change'] ?? '' ) );
				$right_change = sanitize_key( (string) ( $right['change'] ?? '' ) );
				$change_cmp = ( $change_order[ $left_change ] ?? 9 ) <=> ( $change_order[ $right_change ] ?? 9 );
				if ( 0 !== $change_cmp ) {
					return $change_cmp;
				}
				return strnatcasecmp( (string) ( $left['file'] ?? '' ), (string) ( $right['file'] ?? '' ) );
			}
		);
	}

	private static function absolute_path( string $relative ): string {
		$root = WPGUARD_Filesystem::wordpress_root_dir();
		return '' === $root ? '' : trailingslashit( $root ) . str_replace( '/', DIRECTORY_SEPARATOR, ltrim( $relative, '/' ) );
	}

	private static function normalise_relative_path( string $relative ): string {
		return ltrim( str_replace( '\\', '/', $relative ), '/' );
	}

	private static function safe_relative_path( string $relative ): bool {
		return '' !== $relative && false === strpos( $relative, "\0" ) && ! preg_match( '#(?:^|/)\.\.(?:/|$)#', $relative );
	}

	private static function relative_path( string $absolute ): string {
		$root_dir = WPGUARD_Filesystem::wordpress_root_dir();
		$root = '' === $root_dir ? '' : trailingslashit( wp_normalize_path( $root_dir ) );
		$path = wp_normalize_path( $absolute );
		return 0 === strpos( $path, $root ) ? ltrim( substr( $path, strlen( $root ) ), '/' ) : $path;
	}

	private static function display_path( string $path ): string {
		return self::relative_path( $path );
	}

	private static function is_wp_config( string $path ): bool {
		return 'wp-config.php' === basename( $path );
	}

	private static function extend_time_limit(): void {
		if ( function_exists( 'set_time_limit' ) ) {
			@set_time_limit( 120 ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged,Squiz.PHP.DiscouragedFunctions.Discouraged -- Manual integrity scan; failure is harmless and host limits still apply.
		}
	}
}
