<?php
if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) ) {
	exit;
}

require_once __DIR__ . '/includes/class-wpguard-filesystem.php';
if ( ! function_exists( 'insert_with_markers' ) ) {
	$include = WPGUARD_Filesystem::admin_path( 'includes/misc.php' );
	if ( '' !== $include && is_readable( $include ) ) {
		require_once $include;
	}
}

/**
 * Normalize a filesystem path without requiring plugin bootstrap classes.
 */
function wpguard_uninstall_normalize_path( string $path ): string {
	$path = function_exists( 'wp_normalize_path' ) ? wp_normalize_path( $path ) : str_replace( '\\', '/', $path );
	return rtrim( $path, '/' );
}


/**
 * Return the two built-in quarantine locations. Orphan sweeping is limited to
 * these dedicated plugin directories; a custom directory is cleaned only from
 * recorded database paths to avoid touching unrelated files.
 *
 * @return string[]
 */
function wpguard_uninstall_standard_quarantine_directories(): array {
	$wordpress_root = WPGUARD_Filesystem::wordpress_root_dir();
	$directories = array();
	if ( '' !== $wordpress_root ) {
		$directories[] = wpguard_uninstall_normalize_path( trailingslashit( dirname( untrailingslashit( $wordpress_root ) ) ) . '.wpguard-quarantine' );
	}

	$uploads_dir = WPGUARD_Filesystem::uploads_root_dir();
	if ( '' !== $uploads_dir ) {
		$directories[] = wpguard_uninstall_normalize_path( trailingslashit( $uploads_dir ) . 'wpguard-quarantine' );
	}

	return $directories;
}

/**
 * Return the dedicated directories in which Hard Guard Security can store quarantine files.
 *
 * @return string[]
 */
function wpguard_uninstall_quarantine_directories(): array {
	$directories = wpguard_uninstall_standard_quarantine_directories();

	if ( defined( 'WPGUARD_QUARANTINE_DIR' ) && is_string( WPGUARD_QUARANTINE_DIR ) && '' !== trim( WPGUARD_QUARANTINE_DIR ) ) {
		$directories[] = WPGUARD_QUARANTINE_DIR;
	}

	$normalized = array();
	foreach ( $directories as $directory ) {
		$directory = wpguard_uninstall_normalize_path( (string) $directory );
		if ( '' !== $directory ) {
			$normalized[ strtolower( $directory ) ] = $directory;
		}
	}
	return array_values( $normalized );
}

/**
 * Confirm that a database path is a plugin-generated quarantine file in a dedicated directory.
 */
function wpguard_uninstall_is_safe_quarantine_file( string $path ): bool {
	$path = wpguard_uninstall_normalize_path( $path );
	if ( '' === $path || false !== strpos( $path, "\0" ) || preg_match( '#(?:^|/)\.\.(?:/|$)#', $path ) || is_link( $path ) ) {
		return false;
	}
	if ( 1 !== preg_match( '/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}\.quarantine$/i', basename( $path ) ) ) {
		return false;
	}

	foreach ( wpguard_uninstall_quarantine_directories() as $directory ) {
		clearstatcache( true );
		$real = realpath( $directory );
		if ( is_link( $directory ) || false === $real || wpguard_uninstall_normalize_path( $real ) !== wpguard_uninstall_normalize_path( $directory ) ) {
			continue;
		}
		$st = @lstat( $path );
		if ( ! is_array( $st ) || ( $st['mode'] & 0170000 ) !== 0100000 || 1 !== $st['nlink'] ) { continue; }
		if ( wpguard_uninstall_normalize_path( dirname( $path ) ) === wpguard_uninstall_normalize_path( $directory ) ) {
			return true;
		}
	}
	return false;
}

/**
 * Remove a plugin-generated quarantine file if it still exists and is safe to delete.
 */
function wpguard_uninstall_delete_quarantine_file( string $path ): void {
	if ( ! wpguard_uninstall_is_safe_quarantine_file( $path ) || ! is_file( $path ) ) {
		return;
	}
	$filesystem = WPGUARD_Filesystem::instance();
	$filesystem->delete( $path, false, 'f' );
}

/**
 * Delete recorded and orphaned plugin quarantine files, then remove plugin protection files
 * and the directory itself when it is empty. Unknown files are never deleted.
 */
function wpguard_uninstall_delete_quarantine_files( string $table ): void {
	global $wpdb;

	$table_exists = (string) $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', $wpdb->esc_like( $table ) ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Required to safely inspect the plugin's optional quarantine table during uninstall.
	if ( $table_exists === $table ) {
		$paths = $wpdb->get_col( $wpdb->prepare( 'SELECT stored_path FROM %i', $table ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- The table name is generated from $wpdb->prefix and checked for existence above.
		foreach ( $paths as $path ) {
			wpguard_uninstall_delete_quarantine_file( (string) $path );
		}
	}

	$filesystem = WPGUARD_Filesystem::instance();
	foreach ( wpguard_uninstall_quarantine_directories() as $directory ) {
		if ( ! is_dir( $directory ) || is_link( $directory ) ) {
			continue;
		}

		$standard_directories = wpguard_uninstall_standard_quarantine_directories();
		if ( in_array( wpguard_uninstall_normalize_path( $directory ), $standard_directories, true ) ) {
			$entries = @scandir( $directory ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Uninstall cleanup must continue when a hosting permission blocks one quarantine directory.
			if ( is_array( $entries ) ) {
				foreach ( $entries as $entry ) {
					if ( '.' === $entry || '..' === $entry ) {
						continue;
					}
					$path = trailingslashit( $directory ) . $entry;
					if ( wpguard_uninstall_is_safe_quarantine_file( $path ) ) {
						wpguard_uninstall_delete_quarantine_file( $path );
					}
				}
			}
		}

		$control_files = array(
			'index.php'  => "<?php\nhttp_response_code(404);\nexit;\n",
			'.htaccess'  => "<IfModule mod_authz_core.c>\nRequire all denied\n</IfModule>\n<IfModule !mod_authz_core.c>\nOrder allow,deny\nDeny from all\n</IfModule>\n",
			'web.config' => '<?xml version="1.0" encoding="UTF-8"?><configuration><system.webServer><authorization><deny users="*" /></authorization></system.webServer></configuration>',
		);
		foreach ( $control_files as $control_file => $expected_content ) {
			$path = trailingslashit( $directory ) . $control_file;
			if ( ! is_file( $path ) || is_link( $path ) ) {
				continue;
			}
			$content = @file_get_contents( $path ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- A failed read simply preserves the file.
			if ( is_string( $content ) && hash_equals( $expected_content, $content ) ) {
				$filesystem->delete( $path, false, 'f' );
			}
		}

		$remaining = @scandir( $directory ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Best-effort cleanup; a permission failure must not stop database removal.
		if ( is_array( $remaining ) && empty( array_diff( $remaining, array( '.', '..' ) ) ) ) {
			$filesystem->rmdir( $directory, false );
		}
	}
}

/**
 * Remove the plugin's managed Apache/LiteSpeed rules. This operational cleanup is
 * performed even when the administrator chose to retain database data.
 */
function wpguard_uninstall_remove_managed_rules(): void {
	$filesystem = WPGUARD_Filesystem::instance();
	$home_root  = WPGUARD_Filesystem::home_root_dir();
	$htaccess   = '' === $home_root ? '' : trailingslashit( $home_root ) . '.htaccess';
	if ( '' !== $htaccess && $filesystem->exists( $htaccess ) ) {
		if ( $filesystem->is_writable( $htaccess ) ) {
			insert_with_markers( $htaccess, 'Hard Guard Security System Tweaks', array() );
			insert_with_markers( $htaccess, 'Hard Guard Security SSL Redirect', array() );
		} else {
			error_log( 'Hard Guard Security uninstall: .htaccess is not writable; managed root rules could not be removed.' ); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log -- No administration screen exists after uninstall; the server log is the only durable diagnostic channel.
		}
	}

	$uploads = wp_upload_dir( null, false );
	$upload_htaccess = ! empty( $uploads['basedir'] ) ? trailingslashit( (string) $uploads['basedir'] ) . '.htaccess' : '';
	if ( '' !== $upload_htaccess && $filesystem->exists( $upload_htaccess ) && $filesystem->is_writable( $upload_htaccess ) ) {
		$content = $filesystem->get_contents( $upload_htaccess );
		if ( is_string( $content ) && false !== strpos( $content, '# BEGIN Hard Guard Security Upload Shield' ) ) {
			insert_with_markers( $upload_htaccess, 'Hard Guard Security Upload Shield', array() );
			$after = $filesystem->get_contents( $upload_htaccess );
			if ( is_string( $after ) && '' === trim( $after ) ) {
				$filesystem->delete( $upload_htaccess, false, 'f' );
			}
		}
	}
}

/**
 * Remove scheduled tasks and capabilities that must not survive plugin removal.
 */
function wpguard_uninstall_remove_runtime_artifacts(): void {
	// Temporary Live Traffic records are not historical data; clear even if other settings are retained.
	require_once __DIR__ . '/includes/class-wpguard-live-traffic.php';
	WPGUARD_Live_Traffic::clear();
	wp_clear_scheduled_hook( 'wpguard_daily_cleanup' );
	wp_clear_scheduled_hook( 'wpguard_db_admin_monitor_check' );
	wp_clear_scheduled_hook( 'wpguard_scanner_automatic_start' );
	wp_clear_scheduled_hook( 'wpguard_scanner_automatic_step' );
	wp_clear_scheduled_hook( 'wpguard_vulnerability_db_update' );
	wp_clear_scheduled_hook( 'wpguard_daily_server_rules_check' );

	$capabilities = array(
		'wpguard_view_audit_log',
		'wpguard_export_audit_log',
		'wpguard_manage_audit_log',
		'wpguard_delete_audit_log',
	);
	$wp_roles = wp_roles();
	if ( $wp_roles ) {
		foreach ( array_keys( $wp_roles->roles ) as $role_name ) {
			$role = get_role( (string) $role_name );
			if ( ! $role ) {
				continue;
			}
			foreach ( $capabilities as $capability ) {
				$role->remove_cap( $capability );
			}
		}
	}
}

/**
 * Check the uninstall preference before any plugin options are removed.
 * On Multisite, the current site and the main site can authorize network-wide cleanup.
 */
function wpguard_uninstall_delete_requested(): bool {
	$settings = get_option( 'wpguard_settings', array() );
	if ( is_array( $settings ) && ! empty( $settings['delete_data_on_uninstall'] ) ) {
		return true;
	}
	if ( ! is_multisite() ) {
		return false;
	}

	$main_site_id = function_exists( 'get_main_site_id' ) ? (int) get_main_site_id() : 1;
	if ( $main_site_id <= 0 || $main_site_id === (int) get_current_blog_id() ) {
		return false;
	}

	switch_to_blog( $main_site_id );
	$main_settings = get_option( 'wpguard_settings', array() );
	restore_current_blog();
	return is_array( $main_settings ) && ! empty( $main_settings['delete_data_on_uninstall'] );
}

/**
 * Remove locally cached threat-intelligence files when complete data cleanup was requested.
 * Only Hard Guard Security's own upload subdirectory is touched.
 */
function wpguard_uninstall_delete_intelligence_cache(): void {
	$uploads = wp_upload_dir( null, false );
	$basedir = isset( $uploads['basedir'] ) ? (string) $uploads['basedir'] : '';
	if ( '' === $basedir ) {
		return;
	}

	$plugin_dir = trailingslashit( $basedir ) . 'hard-guard-security';
	$directory  = trailingslashit( $plugin_dir ) . 'intelligence';
	if ( ! is_dir( $directory ) || is_link( $directory ) ) {
		return;
	}

	$items = @scandir( $directory ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Best-effort uninstall cleanup.
	if ( is_array( $items ) ) {
		foreach ( $items as $item ) {
			if ( '.' === $item || '..' === $item ) {
				continue;
			}
			$path = trailingslashit( $directory ) . $item;
			if ( is_file( $path ) && ! is_link( $path ) && preg_match( '/^(?:vulnerabilities-v1(?:-[a-f0-9]{64})?\.json\.gz(?:\.sig)?|\.(?:feed|sig)-[A-Za-z0-9]+\.tmp)$/', $item ) ) {
				@unlink( $path ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged,WordPress.WP.AlternativeFunctions.unlink_unlink -- Deletes only plugin-owned cache files during requested cleanup.
			}
		}
	}

	$remaining = @scandir( $directory ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Best-effort cleanup.
	if ( is_array( $remaining ) && empty( array_diff( $remaining, array( '.', '..' ) ) ) ) {
		@rmdir( $directory ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged,WordPress.WP.AlternativeFunctions.file_system_operations_rmdir
	}
	$parent_remaining = @scandir( $plugin_dir ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Remove parent only if Hard Guard left it empty.
	if ( is_array( $parent_remaining ) && empty( array_diff( $parent_remaining, array( '.', '..' ) ) ) ) {
		@rmdir( $plugin_dir ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged,WordPress.WP.AlternativeFunctions.file_system_operations_rmdir
	}
}

/**
 * Permanently remove every per-site table and option owned by Hard Guard Security.
 */
function wpguard_uninstall_delete_site_data(): void {
	global $wpdb;

	wpguard_uninstall_delete_intelligence_cache();

	$quarantine_table = $wpdb->prefix . 'wpguard_quarantine';
	wpguard_uninstall_delete_quarantine_files( $quarantine_table );

	$tables = array(
		$wpdb->prefix . 'wpguard_events',
		$wpdb->prefix . 'wpguard_audit_alert_rules',
		$wpdb->prefix . 'wpguard_lockouts',
		$wpdb->prefix . 'wpguard_spam',
		$wpdb->prefix . 'wpguard_scan_files',
		$wpdb->prefix . 'wpguard_scan_findings',
		$wpdb->prefix . 'wpguard_database_findings',
		$wpdb->prefix . 'wpguard_vulnerability_findings',
		$wpdb->prefix . 'wpguard_scans',
		$quarantine_table,
	);
	foreach ( $tables as $table ) {
		$wpdb->query( $wpdb->prepare( 'DROP TABLE IF EXISTS %i', $table ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.SchemaChange,WordPress.DB.DirectDatabaseQuery.NoCaching -- Explicit cleanup of the plugin's own tables during uninstall.
	}

	$option_prefix          = $wpdb->esc_like( 'wpguard_' ) . '%';
	$transient_prefix       = $wpdb->esc_like( '_transient_wpguard_' ) . '%';
	$transient_timeout      = $wpdb->esc_like( '_transient_timeout_wpguard_' ) . '%';
	$site_transient_prefix  = $wpdb->esc_like( '_site_transient_wpguard_' ) . '%';
	$site_transient_timeout = $wpdb->esc_like( '_site_transient_timeout_wpguard_' ) . '%';
	$wpdb->query(
		$wpdb->prepare(
			'DELETE FROM %i WHERE option_name LIKE %s OR option_name LIKE %s OR option_name LIKE %s OR option_name LIKE %s OR option_name LIKE %s',
			$wpdb->options,
			$option_prefix,
			$transient_prefix,
			$transient_timeout,
			$site_transient_prefix,
			$site_transient_timeout
		)
	); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Deletes only options and transient records owned by this plugin.
}

/**
 * Permanently remove network-wide and user-wide records owned by Hard Guard Security.
 */
function wpguard_uninstall_delete_global_data(): void {
	global $wpdb;

	$meta_prefix = $wpdb->esc_like( 'wpguard_' ) . '%';
	$wpdb->query( $wpdb->prepare( 'DELETE FROM %i WHERE meta_key LIKE %s', $wpdb->usermeta, $meta_prefix ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Removes all present and future Hard Guard Security user metadata, including 2FA data.

	if ( is_multisite() && ! empty( $wpdb->sitemeta ) ) {
		$site_meta_prefix          = $wpdb->esc_like( 'wpguard_' ) . '%';
		$site_transient_prefix     = $wpdb->esc_like( '_site_transient_wpguard_' ) . '%';
		$site_transient_timeout    = $wpdb->esc_like( '_site_transient_timeout_wpguard_' ) . '%';
		$wpdb->query(
			$wpdb->prepare(
				'DELETE FROM %i WHERE meta_key LIKE %s OR meta_key LIKE %s OR meta_key LIKE %s',
				$wpdb->sitemeta,
				$site_meta_prefix,
				$site_transient_prefix,
				$site_transient_timeout
			)
		); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Removes only network metadata owned by this plugin.
	}
}

$wpguard_delete_data = wpguard_uninstall_delete_requested();
wpguard_uninstall_remove_managed_rules();

if ( is_multisite() ) {
	$wpguard_site_ids = get_sites( array( 'fields' => 'ids', 'number' => 0 ) );
	foreach ( $wpguard_site_ids as $wpguard_site_id ) {
		switch_to_blog( (int) $wpguard_site_id );
		wpguard_uninstall_remove_runtime_artifacts();
		if ( $wpguard_delete_data ) {
			wpguard_uninstall_delete_site_data();
		}
		restore_current_blog();
	}
} else {
	wpguard_uninstall_remove_runtime_artifacts();
	if ( $wpguard_delete_data ) {
		wpguard_uninstall_delete_site_data();
	}
}

if ( $wpguard_delete_data ) {
	wpguard_uninstall_delete_global_data();
}
