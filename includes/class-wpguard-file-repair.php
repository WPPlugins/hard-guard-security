<?php
if ( ! defined( 'ABSPATH' ) ) { exit; }

require_once __DIR__ . '/class-wpguard-official-checksums.php';

/** Manual, exact-version repair. No downloaded content is executed or extracted. */
final class WPGUARD_File_Repair {
	private const BACKUP = 'wpguard_file_repair_backup';
	private const LOCK = 'wpguard_file_repair_lock';
	private const LIMIT = 1048576;
	private static $lock_token = '';

	private static function fail( string $message ): void { throw new RuntimeException( $message ); }

	public static function allowed( string $scope ): bool {
		return in_array( $scope, array( 'core', 'plugin' ), true ) && current_user_can( 'manage_options' )
			&& current_user_can( 'core' === $scope ? 'update_core' : 'update_plugins' )
			&& ( ! is_multisite() || ( is_main_site() && is_super_admin() ) )
			&& wp_is_file_mod_allowed( 'wpguard_file_repair' )
			&& ( ! defined( 'FS_METHOD' ) || 'direct' === FS_METHOD );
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
		return array( 'hash' => hash( 'sha256', $bytes ), 'bytes' => $bytes, 'mode' => $stat['mode'] & 0777 );
	}

	private static function request( string $url, int $limit ): string {
		$response = wp_safe_remote_get( $url, array( 'timeout' => 20, 'redirection' => 0, 'sslverify' => true, 'limit_response_size' => $limit + 1, 'user-agent' => 'Hard-Guard-Security/' . WPGUARD_VERSION ) );
		if ( is_wp_error( $response ) || 200 !== (int) wp_remote_retrieve_response_code( $response ) ) { self::fail( __( 'Official WordPress.org source is unavailable. No file was changed.', 'hard-guard-security' ) ); }
		$body = wp_remote_retrieve_body( $response );
		if ( ! is_string( $body ) || strlen( $body ) > $limit ) { self::fail( __( 'Official response exceeds the safety limit.', 'hard-guard-security' ) ); }
		return $body;
	}

	private static function encoded_path( string $path ): string { return implode( '/', array_map( 'rawurlencode', explode( '/', $path ) ) ); }

	/** A candidate is always reconstructed from the saved integrity report, never a submitted path. */
	private static function descriptor( string $scope, int $index ): array {
		if ( ! self::allowed( $scope ) ) { self::fail( __( 'File repair is not permitted for this account or filesystem configuration.', 'hard-guard-security' ) ); }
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

	private static function original( array $d, ?string $local_bytes = null ): string {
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
		$bytes = self::request( $url, self::LIMIT );
		if ( ! WPGUARD_Official_Checksums::matches( $selection, hash( $selection['algorithm'], $bytes ) ) ) { self::fail( __( 'Downloaded source does not match any official checksum. No file was changed.', 'hard-guard-security' ) ); }
		return $bytes;
	}

	public static function preview( string $scope, int $index ): array {
		$d = self::descriptor( $scope, $index );
		$local = self::local( $d['relative'] ); $clean = self::original( $d, 'missing' === $local['hash'] ? null : $local['bytes'] );
		$hash = hash( 'sha256', $clean );
		if ( $hash === $local['hash'] ) { self::fail( __( 'This file already matches its verified original. Refresh the integrity report.', 'hard-guard-security' ) ); }
		return array( 'descriptor' => $d, 'before' => $local['hash'], 'after' => $hash, 'size' => strlen( $clean ), 'token' => wp_generate_uuid4() );
	}

	/** Atomic same-directory replacement; no truncation of the active file. */
	private static function replace( string $relative, string $expected, string $bytes, int $mode ): void {
		$target = self::target( $relative );
		if ( self::local( $relative )['hash'] !== $expected || ! is_writable( dirname( $target ) ) || ( 'missing' !== $expected && ! is_writable( $target ) ) ) { self::fail( __( 'File changed or is not writable. No replacement was attempted.', 'hard-guard-security' ) ); }
		$temp = tempnam( dirname( $target ), '.wpguard-repair-' );
		if ( false === $temp ) { self::fail( __( 'Could not create a temporary file.', 'hard-guard-security' ) ); }
		try {
			if ( dirname( wp_normalize_path( $temp ) ) !== dirname( $target ) || ! chmod( $temp, 0600 ) || file_put_contents( $temp, $bytes ) !== strlen( $bytes ) || ! hash_equals( hash( 'sha256', $bytes ), (string) hash_file( 'sha256', $temp ) ) ) { self::fail( __( 'Could not stage and verify the replacement.', 'hard-guard-security' ) ); }
			if ( 'missing' !== $expected && ( fileowner( $temp ) !== fileowner( $target ) || filegroup( $temp ) !== filegroup( $target ) ) ) { self::fail( __( 'Replacement would change file owner or group. Use your hosting tools instead.', 'hard-guard-security' ) ); }
			if ( ! chmod( $temp, $mode & 0777 ) || self::local( $relative )['hash'] !== $expected ) { self::fail( __( 'Permissions could not be preserved or file changed during staging.', 'hard-guard-security' ) ); }
			// link() creates a missing destination without overwriting a concurrently created file.
			$ok = 'missing' === $expected ? ( function_exists( 'link' ) && link( $temp, $target ) ) : rename( $temp, $target );
			if ( ! $ok ) { self::fail( __( 'The filesystem refused the atomic replacement.', 'hard-guard-security' ) ); }
		} finally { if ( is_file( $temp ) ) { unlink( $temp ); } }
		clearstatcache( true, $target );
		if ( ! hash_equals( hash( 'sha256', $bytes ), self::local( $relative )['hash'] ) ) { self::fail( __( 'Post-write verification failed. The backup is retained; review immediately.', 'hard-guard-security' ) ); }
		if ( function_exists( 'opcache_invalidate' ) ) { opcache_invalidate( $target, true ); }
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

	public static function repair( array $preview ): void {
		self::lock();
		try {
			if ( self::backup() ) { self::fail( __( 'Resolve or discard the previous repair backup before starting another repair.', 'hard-guard-security' ) ); }
			$old = $preview['descriptor'] ?? array();
			$d = self::descriptor( (string) ( $old['scope'] ?? '' ), (int) ( $old['index'] ?? -1 ) );
			if ( $d !== $old ) { self::fail( __( 'The integrity report or installed version changed. Preview again.', 'hard-guard-security' ) ); }
			$local = self::local( $d['relative'] ); $bytes = self::original( $d, 'missing' === $local['hash'] ? null : $local['bytes'] );
			if ( $local['hash'] !== $preview['before'] || hash( 'sha256', $bytes ) !== $preview['after'] ) { self::fail( __( 'Local or official file changed since preview. Preview again.', 'hard-guard-security' ) ); }
			$backup = array( 'id' => wp_generate_uuid4(), 'scope' => $d['scope'], 'relative' => $d['relative'], 'before' => $local['hash'], 'after' => $preview['after'], 'original' => base64_encode( $local['bytes'] ), 'mode' => $local['mode'], 'time' => time(), 'descriptor' => $d );
			if ( ! add_option( self::BACKUP, $backup, '', false ) || self::backup() !== $backup ) { self::fail( __( 'Could not save and verify the repair backup. No file was changed.', 'hard-guard-security' ) ); }
			self::replace( $d['relative'], $local['hash'], $bytes, $local['mode'] );
		} finally { self::unlock(); }
	}

	public static function resolve( string $id, bool $undo ): string {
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
					if ( self::local( $relative )['hash'] !== $b['after'] || ! unlink( $target ) ) { self::fail( __( 'Could not remove the restored file.', 'hard-guard-security' ) ); }
					if ( function_exists( 'opcache_invalidate' ) ) { opcache_invalidate( $target, true ); }
				} else {
					$bytes = base64_decode( (string) $b['original'], true );
					if ( false === $bytes || ! hash_equals( $b['before'], hash( 'sha256', $bytes ) ) ) { self::fail( __( 'Backup checksum does not match.', 'hard-guard-security' ) ); }
					self::replace( $relative, $b['after'], $bytes, (int) $b['mode'] );
				}
			}
			if ( ! delete_option( self::BACKUP ) ) { self::fail( __( 'Could not clear the backup record.', 'hard-guard-security' ) ); }
			return $relative;
		} finally { self::unlock(); }
	}
}
