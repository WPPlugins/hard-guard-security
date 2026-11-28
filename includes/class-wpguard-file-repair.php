<?php
if ( ! defined( 'ABSPATH' ) ) { exit; }

require_once __DIR__ . '/class-wpguard-official-checksums.php';

/** Manual, exact-version repair. No downloaded content is executed or extracted. */
final class WPGUARD_File_Repair {
	private const BACKUP = 'wpguard_file_repair_backup';
	private const LOCK = 'wpguard_file_repair_lock';
	private const LIMIT = 1048576;
	private const ZIP_LIMIT = 67108864;
	private static $lock_token = '';

	private static function fail( string $message ): void { throw new RuntimeException( $message ); }

	public static function allowed( string $scope ): bool {
		return in_array( $scope, array( 'core', 'plugin' ), true ) && current_user_can( 'manage_options' )
			&& current_user_can( 'core' === $scope ? 'update_core' : 'update_plugins' )
			&& ( ! is_multisite() || ( is_main_site() && is_super_admin() ) )
			&& wp_is_file_mod_allowed( 'wpguard_file_repair' )
			&& ( ! defined( 'FS_METHOD' ) || 'direct' === FS_METHOD );
	}

	/** Re-authenticate destructive admin operations without retaining the password. */
	public static function verify_password( string $password ): void {
		if ( ! self::allowed( 'core' ) && ! self::allowed( 'plugin' ) ) { self::fail( self::policy_message() ); }
		$user = wp_get_current_user();
		$key = 'wpguard_repair_auth_' . (int) $user->ID;
		$attempts = (int) get_transient( $key );
		if ( $attempts >= 5 ) { self::fail( '[REAUTH_LIMIT] ' . __( 'Too many password attempts. Retry in 5 minutes.', 'hard-guard-security' ) ); }
		if ( '' === $password || strlen( $password ) > 4096 || ! $user->exists() || ! wp_check_password( $password, $user->user_pass, $user->ID ) ) {
			set_transient( $key, $attempts + 1, 300 );
			self::fail( '[REAUTH_FAILED] ' . __( 'Enter your current administrator password to confirm File Repair.', 'hard-guard-security' ) );
		}
		delete_transient( $key );
	}

	public static function policy_message(): string {
		if ( ! wp_is_file_mod_allowed( 'wpguard_file_repair' ) ) { return '[FILE_MODS_DISABLED] ' . __( 'WordPress or a security policy has disabled file modifications.', 'hard-guard-security' ); }
		if ( defined( 'FS_METHOD' ) && 'direct' !== FS_METHOD ) { return '[FILESYSTEM_METHOD] ' . __( 'File Repair requires direct filesystem access; the configured FS_METHOD is not direct.', 'hard-guard-security' ); }
		return '[REPAIR_PERMISSION] ' . __( 'File Repair requires the corresponding administrator update capability and, on Multisite, main-site super administrator access.', 'hard-guard-security' );
	}

	private static function relative( string $path ): bool {
		return '' !== $path && strlen( $path ) <= 512 && 0 === preg_match( '/[\\\\:\x00-\x1f\x7f]/', $path )
			&& ! preg_match( '#(?:^|/)(?:\.{1,2})?(?:/|$)#', $path );
	}

	/** Canonical target, refusing links, external paths and missing parent directories. */
	private static function target( string $relative ): string {
		if ( ! self::relative( $relative ) ) { self::fail( __( 'Unsafe file path.', 'hard-guard-security' ) ); }
		$root = WPGUARD_Filesystem::wordpress_root_dir();
		$real = '' !== $root ? realpath( $root ) : false;
		if ( false === $real ) { self::fail( __( 'WordPress root is unavailable.', 'hard-guard-security' ) ); }
		$root = rtrim( wp_normalize_path( $real ), '/' );
		$target = $root . '/' . $relative;
		clearstatcache( true );
		$parent = realpath( dirname( $target ) );
		if ( false === $parent || wp_normalize_path( $parent ) !== dirname( $target ) || is_link( $target ) || ( file_exists( $target ) && ! is_file( $target ) ) ) {
			self::fail( __( 'File or parent directory is unsafe or unavailable. Symbolic links are not repaired.', 'hard-guard-security' ) );
		}
		if ( defined( 'WPGUARD_DIR' ) ) {
			$own = realpath( WPGUARD_DIR );
			if ( false !== $own && 0 === strpos( $target, rtrim( wp_normalize_path( $own ), '/' ) . '/' ) ) { self::fail( __( 'Hard Guard Security cannot repair its own files while running.', 'hard-guard-security' ) ); }
		}
		return $target;
	}

	private static function local( string $relative ): array {
		$target = self::target( $relative );
		clearstatcache( true, $target );
		if ( ! file_exists( $target ) ) { return array( 'hash' => 'missing', 'bytes' => '', 'mode' => 0644 ); }
		$stat = stat( $target );
		if ( false === $stat || $stat['size'] > self::LIMIT || $stat['nlink'] !== 1 || ! is_readable( $target ) ) { self::fail( __( 'Local file is unreadable, hard-linked or exceeds the 1 MiB repair limit.', 'hard-guard-security' ) ); }
		$bytes = file_get_contents( $target, false, null, 0, self::LIMIT + 1 ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Bounded local read, no remote input.
		if ( false === $bytes || strlen( $bytes ) > self::LIMIT ) { self::fail( __( 'Could not read the local file completely.', 'hard-guard-security' ) ); }
		return array( 'hash' => hash( 'sha256', $bytes ), 'bytes' => $bytes, 'mode' => $stat['mode'] & 0777, 'stat' => $stat );
	}

	/** Follow only bounded HTTPS redirects between explicitly trusted WordPress.org endpoints. */
	private static function request( string $url, int $limit, string $destination = '' ): string {
		for ( $attempt = 0; $attempt <= 2; $attempt++ ) {
			$parts = wp_parse_url( $url );
			if ( ! is_array( $parts ) || 'https' !== ( $parts['scheme'] ?? '' ) || ! in_array( strtolower( $parts['host'] ?? '' ), array( 'api.wordpress.org', 'downloads.wordpress.org', 'core.svn.wordpress.org', 'plugins.svn.wordpress.org' ), true ) || isset( $parts['user'] ) || isset( $parts['pass'] ) || ( isset( $parts['port'] ) && 443 !== $parts['port'] ) ) {
				self::fail( '[HTTP_UNSAFE_REDIRECT] ' . __( 'Official request redirected to an unsupported address.', 'hard-guard-security' ) );
			}
			$args = array( 'timeout' => '' === $destination ? 20 : 40, 'redirection' => 0, 'sslverify' => true, 'limit_response_size' => $limit + 1, 'user-agent' => 'Hard-Guard-Security/' . WPGUARD_VERSION );
			if ( '' !== $destination ) {
				$args['stream'] = true;
				$args['filename'] = $destination;
			}
			$response = wp_safe_remote_get( $url, $args );
			if ( is_wp_error( $response ) ) { self::fail( '[HTTP_REQUEST_FAILED] ' . sanitize_text_field( $response->get_error_code() . ': ' . $response->get_error_message() ) ); }
			$status = (int) wp_remote_retrieve_response_code( $response );
			if ( in_array( $status, array( 301, 302, 303, 307, 308 ), true ) ) {
				$location = wp_remote_retrieve_header( $response, 'location' );
				if ( ! is_string( $location ) || '' === $location || 2 === $attempt ) { self::fail( '[HTTP_REDIRECT_LIMIT] ' . __( 'Official source returned an invalid or excessive redirect.', 'hard-guard-security' ) ); }
				$url = WP_Http::make_absolute_url( $location, $url );
				continue;
			}
			if ( 200 !== $status ) { self::fail( '[HTTP_' . $status . '] ' . sprintf( __( 'Official source %s returned HTTP %d.', 'hard-guard-security' ), $parts['host'], $status ) ); }
			if ( '' !== $destination ) {
				clearstatcache( true, $destination );
				$size = filesize( $destination );
				if ( false === $size || $size < 1 || $size > $limit ) { self::fail( '[ZIP_SIZE_LIMIT] ' . __( 'Official archive is empty or exceeds the 64 MiB download limit.', 'hard-guard-security' ) ); }
				return '';
			}
			$body = wp_remote_retrieve_body( $response );
			if ( ! is_string( $body ) || strlen( $body ) > $limit ) { self::fail( '[HTTP_SIZE_LIMIT] ' . __( 'Official response exceeds the safety limit.', 'hard-guard-security' ) ); }
			return $body;
		}
		self::fail( '[HTTP_REDIRECT_LIMIT] ' . __( 'Too many redirects.', 'hard-guard-security' ) );
		return '';
	}

	/** Read only one bounded entry; never extract or execute archive contents. */
	private static function archive_entry( string $archive, string $entry ): string {
		$zip = new ZipArchive();
		if ( true !== $zip->open( $archive, ZipArchive::RDONLY ) ) { self::fail( '[ZIP_INVALID] ' . __( 'Official package could not be opened as a ZIP archive.', 'hard-guard-security' ) ); }
		try {
			$stat = $zip->statName( $entry );
			if ( false === $stat || $stat['name'] !== $entry ) { self::fail( '[ZIP_ENTRY_MISSING] ' . __( 'The exact file is missing from the official ZIP package.', 'hard-guard-security' ) ); }
			if ( $stat['size'] < 0 || $stat['size'] > self::LIMIT ) { self::fail( '[ZIP_ENTRY_LIMIT] ' . __( 'The archive entry exceeds the 1 MiB repair limit.', 'hard-guard-security' ) ); }
			$stream = $zip->getStream( $entry );
			if ( false === $stream ) { self::fail( '[ZIP_ENTRY_READ] ' . __( 'Could not read the exact archive entry.', 'hard-guard-security' ) ); }
			try { $bytes = stream_get_contents( $stream, self::LIMIT + 1 ); }
			finally { fclose( $stream ); }
			if ( false === $bytes || strlen( $bytes ) !== $stat['size'] || strlen( $bytes ) > self::LIMIT ) { self::fail( '[ZIP_ENTRY_READ] ' . __( 'Archive entry could not be read completely within the safety limit.', 'hard-guard-security' ) ); }
			return $bytes;
		} finally { $zip->close(); }
	}

	private static function package_original( array $d, array $selection ): string {
		if ( ! class_exists( 'ZipArchive' ) || ! defined( 'ZipArchive::RDONLY' ) ) { self::fail( '[ZIP_UNAVAILABLE] ' . __( 'ZIP fallback requires the PHP ZipArchive extension with read-only support. Ask your host to enable it.', 'hard-guard-security' ) ); }
		if ( 'core' === $d['scope'] ) {
			$base = 'https://downloads.wordpress.org/release/';
			$name = 'wordpress-' . rawurlencode( $d['version'] ) . '.zip';
			$urls = array();
			if ( 'en_US' !== $d['locale'] ) { $urls[] = $base . rawurlencode( $d['locale'] ) . '/' . $name; }
			$urls[] = $base . $name;
			$entry = 'wordpress/' . $d['entry'];
		} else {
			$urls = array( 'https://downloads.wordpress.org/plugin/' . rawurlencode( $d['slug'] ) . '.' . rawurlencode( $d['version'] ) . '.zip' );
			$entry = $d['slug'] . '/' . $d['entry'];
		}
		$errors = array();
		foreach ( $urls as $url ) {
			$temp = tempnam( get_temp_dir(), 'wpguard-zip-' );
			if ( false === $temp ) { self::fail( '[ZIP_TEMP_FAILED] ' . __( 'Could not create temporary ZIP storage.', 'hard-guard-security' ) ); }
			try {
				self::request( $url, self::ZIP_LIMIT, $temp );
				$bytes = self::archive_entry( $temp, $entry );
				if ( ! WPGUARD_Official_Checksums::matches( $selection, hash( $selection['algorithm'], $bytes ) ) ) { self::fail( '[CHECKSUM_MISMATCH] ' . __( 'ZIP content does not match the official checksum for the installed version and locale.', 'hard-guard-security' ) ); }
				return $bytes;
			} catch ( RuntimeException $error ) {
				$errors[] = $url . ': ' . $error->getMessage();
			} finally { if ( is_file( $temp ) ) { unlink( $temp ); } }
		}
		self::fail( implode( ' | ', $errors ) );
		return '';
	}

	private static function encoded_path( string $path ): string { return implode( '/', array_map( 'rawurlencode', explode( '/', $path ) ) ); }

	/** A candidate is always reconstructed from the saved integrity report, never a submitted path. */
	private static function descriptor( string $scope, int $index ): array {
		if ( ! self::allowed( $scope ) ) { self::fail( self::policy_message() ); }
		$report = get_option( 'core' === $scope ? 'wpguard_file_integrity_result' : 'wpguard_plugin_integrity_result', array() );
		$finding = $report['findings'][ $index ] ?? array();
		$path = (string) ( $finding['file'] ?? '' );
		if ( ! in_array( $finding['change'] ?? '', array( 'modified', 'removed' ), true ) || ! self::relative( $path ) ) { self::fail( __( 'Select a modified or missing file from a current integrity report.', 'hard-guard-security' ) ); }
		if ( 'core' === $scope ) {
			global $wp_version, $wp_local_package;
			$version = (string) $wp_version;
			$locale = ! empty( $wp_local_package ) ? (string) $wp_local_package : get_locale();
			if ( ( $report['version'] ?? '' ) !== $version || ( $report['locale'] ?? '' ) !== $locale || ! preg_match( '/^[0-9]+(?:\.[0-9]+){1,3}$/D', $version ) || ! preg_match( '/^[a-zA-Z0-9_@-]+$/D', $locale )
				|| ! preg_match( '#^(?:wp-admin/|wp-includes/|(?:index|wp-[a-z-]+|xmlrpc)\.php$)#D', $path ) || in_array( strtolower( $path ), array( 'wp-config.php', 'wp-config-sample.php' ), true ) ) {
				self::fail( __( 'Core version, locale or file is not eligible. Rerun File Integrity after updates.', 'hard-guard-security' ) );
			}
			return array( 'scope' => $scope, 'index' => $index, 'relative' => $path, 'entry' => $path, 'version' => $version, 'locale' => $locale, 'slug' => '' );
		}
		$slug = (string) ( $finding['slug'] ?? '' ); $version = (string) ( $finding['version'] ?? '' );
		if ( ! preg_match( '/^[a-z0-9][a-z0-9-]*$/D', $slug ) || ! preg_match( '/^[0-9][a-zA-Z0-9._-]{0,63}$/D', $version ) || in_array( $version, array( '.', '..' ), true ) ) { self::fail( __( 'Invalid plugin identity.', 'hard-guard-security' ) ); }
		$matches = array();
		foreach ( (array) ( $report['plugins'] ?? array() ) as $plugin ) {
			if ( $slug === ( $plugin['slug'] ?? '' ) && $version === ( $plugin['version'] ?? '' ) && ( $finding['plugin'] ?? '' ) === ( $plugin['name'] ?? '' ) ) { $matches[] = (string) ( $plugin['plugin_file'] ?? '' ); }
		}
		if ( 1 !== count( $matches ) || ! self::relative( $matches[0] ) || dirname( $matches[0] ) !== $slug ) { self::fail( __( 'Renamed, single-file or ambiguous plugin directories are not supported.', 'hard-guard-security' ) ); }
		$root = rtrim( wp_normalize_path( WPGUARD_Filesystem::wordpress_root_dir() ), '/' );
		$plugin_dir = rtrim( wp_normalize_path( WP_PLUGIN_DIR ), '/' );
		if ( '' === $root || 0 !== strpos( $plugin_dir, $root . '/' ) ) { self::fail( __( 'External plugin directories are not supported.', 'hard-guard-security' ) ); }
		$prefix = substr( $plugin_dir, strlen( $root ) + 1 ) . '/';
		$main = self::target( $prefix . $matches[0] );
		if ( ! is_file( $main ) || ! function_exists( 'get_plugin_data' ) ) { self::fail( __( 'Installed plugin identity is unavailable.', 'hard-guard-security' ) ); }
		$data = get_plugin_data( $main, false, false );
		$uri = trim( (string) ( $data['UpdateURI'] ?? '' ) );
		if ( $version !== ( $data['Version'] ?? '' ) || ( '' !== $uri && ! in_array( strtolower( (string) wp_parse_url( $uri, PHP_URL_HOST ) ), array( 'wordpress.org', 'www.wordpress.org', 'plugins.wordpress.org' ), true ) ) ) { self::fail( __( 'Plugin version or update source changed. Rerun Plugins file integrity.', 'hard-guard-security' ) ); }
		return array( 'scope' => $scope, 'index' => $index, 'relative' => $prefix . $slug . '/' . $path, 'entry' => $path, 'version' => $version, 'locale' => '', 'slug' => $slug, 'main' => $prefix . $matches[0] );
	}

	private static function original( array $d, ?string $local_bytes = null, ?string &$source = null ): string {
		if ( 'core' === $d['scope'] ) {
			$json = self::request( 'https://api.wordpress.org/core/checksums/1.0/?version=' . rawurlencode( $d['version'] ) . '&locale=' . rawurlencode( $d['locale'] ), 8388608 );
			$manifest = json_decode( $json, true );
			$hashes = array( 'md5' => $manifest['checksums'][ $d['entry'] ] ?? '' );
			$url = 'https://core.svn.wordpress.org/tags/' . rawurlencode( $d['version'] ) . '/' . self::encoded_path( $d['entry'] );
		} else {
			$json = self::request( 'https://downloads.wordpress.org/plugin-checksums/' . rawurlencode( $d['slug'] ) . '/' . rawurlencode( $d['version'] ) . '.json', 8388608 );
			$manifest = json_decode( $json, true );
			if ( ( $manifest['plugin'] ?? $d['slug'] ) !== $d['slug'] || ( $manifest['version'] ?? $d['version'] ) !== $d['version'] ) { self::fail( __( 'Official manifest identity does not match.', 'hard-guard-security' ) ); }
			$hashes = $manifest['files'][ $d['entry'] ] ?? array();
			$url = 'https://plugins.svn.wordpress.org/' . rawurlencode( $d['slug'] ) . '/tags/' . rawurlencode( $d['version'] ) . '/' . self::encoded_path( $d['entry'] );
		}
		$selection = WPGUARD_Official_Checksums::select( $hashes );
		if ( empty( $selection ) ) { self::fail( __( 'No usable official SHA-256 or MD5 checksum exists for this exact file. Repair is unavailable.', 'hard-guard-security' ) ); }
		if ( null !== $local_bytes && WPGUARD_Official_Checksums::matches( $selection, hash( $selection['algorithm'], $local_bytes ) ) ) { self::fail( __( 'This file already matches an official checksum for this version. Refresh the integrity report.', 'hard-guard-security' ) ); }
		try {
			$bytes = self::request( $url, self::LIMIT );
			if ( ! WPGUARD_Official_Checksums::matches( $selection, hash( $selection['algorithm'], $bytes ) ) ) { self::fail( '[CHECKSUM_MISMATCH] ' . __( 'SVN content does not match the official checksum.', 'hard-guard-security' ) ); }
			$source = 'svn';
			return $bytes;
		} catch ( RuntimeException $svn_error ) {
			try {
				$bytes = self::package_original( $d, $selection );
				$source = 'zip';
				return $bytes;
			} catch ( RuntimeException $zip_error ) {
				self::fail( 'SVN: ' . $svn_error->getMessage() . ' | ZIP: ' . $zip_error->getMessage() . ' ' . __( 'No file was changed.', 'hard-guard-security' ) );
			}
		}
		return '';
	}

	private static function writable_target( string $relative, string $expected ): string {
		$target = self::target( $relative );
		if ( self::local( $relative )['hash'] !== $expected ) { self::fail( '[LOCAL_CHANGED] ' . __( 'The file changed. Refresh the integrity report and preview again.', 'hard-guard-security' ) ); }
		if ( ! is_writable( dirname( $target ) ) || ( 'missing' !== $expected && ! is_writable( $target ) ) ) { self::fail( '[FILESYSTEM_READ_ONLY] ' . __( 'PHP cannot write to the file or its parent directory. Check hosting ownership and permissions.', 'hard-guard-security' ) ); }
		return $target;
	}

	public static function preview( string $scope, int $index ): array {
		$d = self::descriptor( $scope, $index );
		$local = self::local( $d['relative'] );
		self::writable_target( $d['relative'], $local['hash'] );
		$source = null;
		$clean = self::original( $d, 'missing' === $local['hash'] ? null : $local['bytes'], $source );
		$hash = hash( 'sha256', $clean );
		if ( $hash === $local['hash'] ) { self::fail( __( 'This file already matches its verified original. Refresh the integrity report.', 'hard-guard-security' ) ); }
		return array( 'descriptor' => $d, 'before' => $local['hash'], 'after' => $hash, 'size' => strlen( $clean ), 'source' => $source, 'token' => wp_generate_uuid4() );
	}

	/** Exclusive creation fallback: never open an existing target for writing. */
	private static function create_missing( string $target, string $bytes, int $mode ): void {
		$old_umask = umask( 0077 );
		try { $handle = @fopen( $target, 'xb' ); } // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Exclusive creation; WP_Filesystem cannot guarantee no overwrite.
		finally { umask( $old_umask ); } // Keep initial permissions restrictive.
		if ( false === $handle ) { self::fail( '[EXCLUSIVE_CREATE_FAILED] ' . __( 'Could not create the missing file exclusively. It may already exist or the hosting filesystem may forbid creation.', 'hard-guard-security' ) ); }
		$identity = fstat( $handle );
		$ok = false;
		try {
			$length = strlen( $bytes );
			$offset = 0;
			while ( $offset < $length ) {
				$written = @fwrite( $handle, substr( $bytes, $offset ) );
				if ( false === $written || 0 === $written ) { break; }
				$offset += $written;
			}
			$ok = $offset === $length && fflush( $handle );
			clearstatcache( true, $target );
			$now = @lstat( $target );
			if ( ! $ok || ! self::same_inode( $identity, $now ) || ! hash_equals( hash( 'sha256', $bytes ), (string) @hash_file( 'sha256', $target ) ) || ! @chmod( $target, $mode & 0777 ) ) {
				$ok = false;
				self::fail( '[EXCLUSIVE_WRITE_FAILED] ' . __( 'Exclusive creation did not complete safely. Review the destination and retained backup.', 'hard-guard-security' ) );
			}
		} finally {
			fclose( $handle );
			if ( ! $ok ) {
				clearstatcache( true, $target );
				// Remove only the file created by this operation, never a replacement or symlink.
				if ( self::same_inode( $identity, @lstat( $target ) ) ) { @unlink( $target ); }
			}
		}
	}

	private static function same_inode( $first, $second ): bool {
		return is_array( $first ) && is_array( $second ) && $first['dev'] === $second['dev'] && $first['ino'] === $second['ino'] && ( $second['mode'] & 0170000 ) === 0100000 && 1 === $second['nlink'];
	}

	private static function same_metadata( $first, $second ): bool {
		return is_array( $first ) && is_array( $second ) && $first['uid'] === $second['uid'] && $first['gid'] === $second['gid'] && ( $first['mode'] & 07777 ) === ( $second['mode'] & 07777 );
	}

	private static function ownership_details( array $original, array $staged ): string {
		return sprintf( ' [target UID=%d GID=%d mode=%04o; staged UID=%d GID=%d mode=%04o]', $original['uid'], $original['gid'], $original['mode'] & 07777, $staged['uid'], $staged['gid'], $staged['mode'] & 07777 );
	}

	/** Write through an already locked handle. Never open with a truncating mode. */
	private static function write_handle( $handle, string $bytes ): bool {
		if ( ! @rewind( $handle ) ) { return false; }
		$length = strlen( $bytes );
		$offset = 0;
		while ( $offset < $length ) {
			$n = @fwrite( $handle, substr( $bytes, $offset ) );
			if ( false === $n || 0 === $n ) { return false; }
			$offset += $n;
		}
		return @ftruncate( $handle, $length ) && @fflush( $handle ) && ( ! function_exists( 'fsync' ) || @fsync( $handle ) );
	}

	private static function handle_matches( $handle, string $target, array $identity, string $hash ): bool {
		clearstatcache( true, $target );
		$now = @lstat( $target );
		$opened = @fstat( $handle );
		if ( ! self::same_inode( $identity, $now ) || ! self::same_inode( $identity, $opened ) || ! self::same_metadata( $identity, $now ) || ! self::same_metadata( $identity, $opened ) || ! @rewind( $handle ) ) { return false; }
		$read = @stream_get_contents( $handle, self::LIMIT + 1 );
		return is_string( $read ) && strlen( $read ) <= self::LIMIT && hash_equals( $hash, hash( 'sha256', $read ) );
	}

	/** Explicit opt-in only. Preserves inode/ownership; non-atomic even with advisory locking. */
	private static function replace_in_place( string $relative, string $expected, string $bytes, array $identity ): void {
		$target = self::writable_target( $relative, $expected );
		$handle = @fopen( $target, 'r+b' );
		if ( false === $handle ) { self::fail( '[COMPAT_OPEN_FAILED] ' . __( 'PHP could not open the existing file for compatibility repair.', 'hard-guard-security' ) ); }
		try {
			if ( ! @flock( $handle, LOCK_EX | LOCK_NB ) ) { self::fail( '[COMPAT_LOCK_FAILED] ' . __( 'Could not acquire the exclusive advisory file lock. No file was changed.', 'hard-guard-security' ) ); }
			if ( ! self::handle_matches( $handle, $target, $identity, $expected ) ) { self::fail( '[LOCAL_CHANGED] ' . __( 'File identity, permissions or content changed. No file was changed by this operation.', 'hard-guard-security' ) ); }
			$original = @stream_get_contents( $handle, self::LIMIT + 1, 0 );
			if ( ! is_string( $original ) || ! hash_equals( $expected, hash( 'sha256', $original ) ) || ! self::handle_matches( $handle, $target, $identity, $expected ) ) { self::fail( '[LOCAL_CHANGED] ' . __( 'Could not verify the original bytes before compatibility repair.', 'hard-guard-security' ) ); }
			try {
				if ( ! self::write_handle( $handle, $bytes ) || ! self::handle_matches( $handle, $target, $identity, hash( 'sha256', $bytes ) ) ) { self::fail( '[COMPAT_WRITE_FAILED]' ); }
			} catch ( Throwable $error ) {
				clearstatcache( true, $target );
				// Never write to a different inode or a file whose ownership/link count changed.
				$now = @lstat( $target );
				$opened = @fstat( $handle );
				if ( self::same_inode( $identity, $now ) && self::same_inode( $identity, $opened ) && self::same_metadata( $identity, $now ) && self::same_metadata( $identity, $opened ) && self::write_handle( $handle, $original ) && self::handle_matches( $handle, $target, $identity, $expected ) ) {
					if ( function_exists( 'opcache_invalidate' ) ) { @opcache_invalidate( $target, true ); }
					self::fail( '[COMPAT_ROLLED_BACK] ' . __( 'Compatibility repair failed; original bytes were restored and verified.', 'hard-guard-security' ) );
				}
				self::fail( '[COMPAT_ROLLBACK_FAILED] ' . __( 'Compatibility repair could not be verified or rolled back. Keep the backup and contact your hosting administrator immediately.', 'hard-guard-security' ) );
			}
		} finally { fclose( $handle ); }
	}

	/** Stage and verify in the same directory; prefer atomic replacement for existing files. */
	private static function replace( string $relative, string $expected, string $bytes, int $mode, bool $compatibility = false ): void {
		$target = self::writable_target( $relative, $expected );
		$parent_identity = @stat( dirname( $target ) );
		if ( ! is_array( $parent_identity ) ) { self::fail( '[FILESYSTEM_PARENT_CHANGED]' ); }
		$initial = 'missing' === $expected ? null : @lstat( $target );
		if ( 'missing' !== $expected && ( ! self::same_inode( $initial, $initial ) || ( $initial['mode'] & 07000 ) !== 0 ) ) { self::fail( '[FILESYSTEM_UNSAFE_METADATA] ' . __( 'Cannot safely preserve file identity or special permission bits.', 'hard-guard-security' ) ); }
		$temp = tempnam( dirname( $target ), '.wpguard-repair-' );
		if ( false === $temp ) { self::fail( __( 'Could not create a temporary file.', 'hard-guard-security' ) ); }
		try {
			if ( dirname( wp_normalize_path( $temp ) ) !== dirname( $target ) || ! chmod( $temp, 0600 ) || file_put_contents( $temp, $bytes ) !== strlen( $bytes ) || ! hash_equals( hash( 'sha256', $bytes ), (string) hash_file( 'sha256', $temp ) ) ) { self::fail( __( 'Could not stage and verify the replacement.', 'hard-guard-security' ) ); }
			$direct = false;
			if ( null !== $initial ) {
				// Only adjust the staged file; never change the existing target's owner/group.
				clearstatcache( true, $temp );
				$staged = @lstat( $temp );
				if ( ! is_array( $staged ) ) { self::fail( '[FILESYSTEM_STAT_FAILED]' ); }
				if ( $staged['uid'] !== $initial['uid'] && function_exists( 'chown' ) ) { @chown( $temp, $initial['uid'] ); }
				clearstatcache( true, $temp );
				if ( filegroup( $temp ) !== $initial['gid'] && function_exists( 'chgrp' ) ) { @chgrp( $temp, $initial['gid'] ); }
				clearstatcache( true, $temp );
				$staged = @lstat( $temp );
				if ( ! is_array( $staged ) ) { self::fail( '[FILESYSTEM_STAT_FAILED]' ); }
				if ( $staged['uid'] !== $initial['uid'] || $staged['gid'] !== $initial['gid'] ) {
					if ( ! $compatibility ) { self::fail( '[FILESYSTEM_OWNER_MISMATCH] ' . __( 'Cannot preserve owner or group by atomic replacement. Enable Compatibility Repair Mode for this operation or use hosting tools.', 'hard-guard-security' ) . self::ownership_details( $initial, $staged ) ); }
					$direct = true;
				}
			}
			if ( self::local( $relative )['hash'] !== $expected ) { self::fail( '[LOCAL_CHANGED] ' . __( 'File changed during staging.', 'hard-guard-security' ) ); }
			clearstatcache( true, $target );
			if ( null !== $initial && ( ! self::same_inode( $initial, @lstat( $target ) ) || ! self::same_metadata( $initial, @lstat( $target ) ) ) ) { self::fail( '[LOCAL_CHANGED] ' . __( 'File identity or metadata changed during staging.', 'hard-guard-security' ) ); }
			if ( $direct ) {
				self::replace_in_place( $relative, $expected, $bytes, $initial );
			} else {
				if ( ! @chmod( $temp, $mode & 0777 ) ) { self::fail( '[FILESYSTEM_MODE_FAILED] ' . __( 'Could not preserve file permissions.', 'hard-guard-security' ) ); }
				clearstatcache( true, $temp );
				if ( null !== $initial && ! self::same_metadata( $initial, @lstat( $temp ) ) ) { self::fail( '[FILESYSTEM_OWNER_MISMATCH] ' . __( 'Staged file metadata could not be preserved.', 'hard-guard-security' ) ); }
				$parent_now = @stat( dirname( self::target( $relative ) ) );
				if ( ! is_array( $parent_now ) || $parent_now['dev'] !== $parent_identity['dev'] || $parent_now['ino'] !== $parent_identity['ino'] || self::local( $relative )['hash'] !== $expected || is_link( $temp ) || ! hash_equals( hash( 'sha256', $bytes ), (string) @hash_file( 'sha256', $temp ) ) ) { self::fail( '[LOCAL_CHANGED] ' . __( 'File or parent changed before commit.', 'hard-guard-security' ) ); }
				if ( null !== $initial && ( ! self::same_inode( $initial, @lstat( $target ) ) || ! self::same_metadata( $initial, @lstat( $target ) ) ) ) { self::fail( '[LOCAL_CHANGED]' ); }
				if ( 'missing' === $expected ) {
					if ( ! function_exists( 'link' ) || ! @link( $temp, $target ) ) {
						self::writable_target( $relative, 'missing' );
						self::create_missing( $target, $bytes, $mode );
					}
				} elseif ( ! @rename( $temp, $target ) ) { self::fail( '[ATOMIC_REPLACE_FAILED] ' . __( 'The filesystem refused the atomic replacement.', 'hard-guard-security' ) ); }
			}
		} finally { if ( is_file( $temp ) ) { @unlink( $temp ); } }
		clearstatcache( true, $target );
		if ( ! hash_equals( hash( 'sha256', $bytes ), self::local( $relative )['hash'] ) || ( null !== $initial && ! self::same_metadata( $initial, @lstat( $target ) ) ) ) { self::fail( __( 'Post-write verification failed. The backup is retained; review immediately.', 'hard-guard-security' ) ); }
		if ( function_exists( 'opcache_invalidate' ) ) { @opcache_invalidate( $target, true ); }
	}

	private static function lock(): void {
		global $wpdb;
		$token = wp_generate_uuid4();
		// Unique option_name plus INSERT IGNORE is an atomic acquisition across PHP workers.
		// add_option() alone can update a duplicate row in a concurrent request.
		$inserted = $wpdb->query( $wpdb->prepare( 'INSERT IGNORE INTO %i (option_name, option_value, autoload) VALUES (%s, %s, %s)', $wpdb->options, self::LOCK, $token, 'no' ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Atomic repair mutex.
		if ( 1 !== $inserted ) { self::fail( __( 'A repair operation is already locked or the database is unavailable. If an interrupted operation left a stale lock, contact your hosting administrator.', 'hard-guard-security' ) ); }
		self::$lock_token = $token;
	}

	private static function unlock(): void {
		global $wpdb;
		if ( '' !== self::$lock_token ) {
			$wpdb->query( $wpdb->prepare( 'DELETE FROM %i WHERE option_name = %s AND option_value = %s', $wpdb->options, self::LOCK, self::$lock_token ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Release only this worker's lock.
			self::$lock_token = '';
		}
	}

	public static function backup(): array { $value = get_option( self::BACKUP, array() ); return is_array( $value ) ? $value : array(); }

	/** Compare the current file against both backup and verified replacement. */
	public static function backup_status( array $backup ): string {
		if ( ! self::allowed( (string) ( $backup['scope'] ?? '' ) ) ) { return 'unknown'; }
		try {
			$hash = self::local( (string) ( $backup['relative'] ?? '' ) )['hash'];
			if ( $hash === ( $backup['after'] ?? '' ) ) { return 'repaired'; }
			if ( $hash === ( $backup['before'] ?? '' ) ) { return 'unchanged'; }
			return 'changed';
		} catch ( RuntimeException $error ) { return 'unknown'; }
	}

	public static function repair( array $preview, bool $compatibility = false ): void {
		if ( ! WPGUARD_Auth_Guard::lock_filesystem() ) { self::fail( '[FILESYSTEM_BUSY] ' . __( 'Another file operation is running. Try again.', 'hard-guard-security' ) ); }
		self::lock();
		try {
			if ( self::backup() ) { self::fail( '[BACKUP_PENDING] ' . __( 'Resolve or discard the previous repair backup before starting another repair.', 'hard-guard-security' ) ); }
			$old = $preview['descriptor'] ?? array();
			$d = self::descriptor( (string) ( $old['scope'] ?? '' ), (int) ( $old['index'] ?? -1 ) );
			if ( $d !== $old ) { self::fail( __( 'The integrity report or installed version changed. Preview again.', 'hard-guard-security' ) ); }
			$local = self::local( $d['relative'] );
			self::writable_target( $d['relative'], $local['hash'] );
			$bytes = self::original( $d, 'missing' === $local['hash'] ? null : $local['bytes'] );
			if ( $local['hash'] !== $preview['before'] || hash( 'sha256', $bytes ) !== $preview['after'] ) { self::fail( __( 'Local or official file changed since preview. Preview again.', 'hard-guard-security' ) ); }
			$backup = array( 'id' => wp_generate_uuid4(), 'scope' => $d['scope'], 'relative' => $d['relative'], 'before' => $local['hash'], 'after' => $preview['after'], 'original' => base64_encode( $local['bytes'] ), 'mode' => $local['mode'], 'time' => time(), 'descriptor' => $d );
			if ( ! add_option( self::BACKUP, $backup, '', false ) || self::backup() !== $backup ) { self::fail( __( 'Could not save and verify the repair backup. No file was changed.', 'hard-guard-security' ) ); }
			try {
				self::replace( $d['relative'], $local['hash'], $bytes, $local['mode'], $compatibility );
			} catch ( Throwable $error ) {
				// Clear only this operation's backup, and only when original content and identity are verified unchanged.
				try {
					$current = self::local( $d['relative'] );
					if ( false === strpos( $error->getMessage(), '[COMPAT_ROLLBACK_FAILED]' ) && $current['hash'] === $local['hash'] && ( 'missing' === $local['hash'] || ( self::same_inode( $local['stat'], $current['stat'] ) && self::same_metadata( $local['stat'], $current['stat'] ) ) ) && self::backup() === $backup ) { delete_option( self::BACKUP ); }
				} catch ( Throwable $check_error ) { /* Retain the backup when state cannot be verified. */ }
				throw $error;
			}
		} finally { self::unlock(); }
	}

	public static function resolve( string $id, bool $undo, bool $compatibility = false ): string {
		if ( ! WPGUARD_Auth_Guard::lock_filesystem() ) { self::fail( '[FILESYSTEM_BUSY] ' . __( 'Another file operation is running. Try again.', 'hard-guard-security' ) ); }
		self::lock();
		try {
			$b = self::backup();
			if ( ! $b || $id !== ( $b['id'] ?? '' ) || ! self::allowed( (string) ( $b['scope'] ?? '' ) ) ) { self::fail( __( 'Repair backup is unavailable or not permitted.', 'hard-guard-security' ) ); }
			$relative = (string) $b['relative'];
			if ( $undo ) {
				// Refuse undo after component updates even when an individual file stayed identical.
				$d = $b['descriptor'] ?? array();
				if ( 'core' === $b['scope'] ) {
					global $wp_version, $wp_local_package;
					$locale = ! empty( $wp_local_package ) ? (string) $wp_local_package : get_locale();
					if ( ( $d['version'] ?? '' ) !== $wp_version || ( $d['locale'] ?? '' ) !== $locale ) { self::fail( __( 'Core version or locale changed. Undo refused.', 'hard-guard-security' ) ); }
				} else {
					$main = self::target( (string) ( $d['main'] ?? '' ) );
					$data = is_file( $main ) && function_exists( 'get_plugin_data' ) ? get_plugin_data( $main, false, false ) : array();
					if ( ( $d['version'] ?? '' ) !== ( $data['Version'] ?? '' ) ) { self::fail( __( 'Plugin version changed. Undo refused.', 'hard-guard-security' ) ); }
				}
				$local = self::local( $relative );
				if ( $local['hash'] !== $b['after'] ) { self::fail( __( 'The repaired file has changed. Undo refused; backup retained.', 'hard-guard-security' ) ); }
				if ( 'missing' === $b['before'] ) {
					$target = self::target( $relative );
					clearstatcache( true );
					if ( ! self::same_inode( $local['stat'], @lstat( $target ) ) || ! self::same_metadata( $local['stat'], @lstat( $target ) ) || self::local( $relative )['hash'] !== $b['after'] || ! unlink( $target ) ) { self::fail( __( 'Could not remove the restored file.', 'hard-guard-security' ) ); }
					if ( function_exists( 'opcache_invalidate' ) ) { opcache_invalidate( $target, true ); }
				} else {
					$bytes = base64_decode( (string) $b['original'], true );
					if ( false === $bytes || ! hash_equals( $b['before'], hash( 'sha256', $bytes ) ) ) { self::fail( __( 'Backup checksum does not match.', 'hard-guard-security' ) ); }
					self::replace( $relative, $b['after'], $bytes, (int) $b['mode'], $compatibility );
				}
			}
			if ( ! delete_option( self::BACKUP ) ) { self::fail( __( 'Could not clear the backup record.', 'hard-guard-security' ) ); }
			return $relative;
		} finally { self::unlock(); }
	}
}
