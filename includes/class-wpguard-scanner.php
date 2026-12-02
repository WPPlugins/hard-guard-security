<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter -- Scanner state, queues and findings live in fixed plugin-owned tables and must remain uncached.


/**
 * Batched local security scanner. It never executes inspected files and never
 * sends file contents or database content to an external service.
 */
final class WPGUARD_Scanner {
	private const MAX_FILES             = 100000;
	private const DISCOVERY_ENTRIES_BATCH = 350;
	private const SCAN_FILES_BATCH      = 10;
	private const COVERAGE_DETAIL_LIMIT = 100;
	private const PARTIAL_READ_LIMIT    = 16777216; // Existing hash bound for ordinary files.
	private const RESUMABLE_FILE_LIMIT  = 134217728;
	private const RESUMABLE_STEP_BYTES  = 4194304;
	private const RESUMABLE_MAX_SEGMENTS = 1024;
	private const PARTIAL_WINDOW_MAX    = 1048576;
	private const PARTIAL_OVERLAP       = 65536;
	private const MAX_FINDINGS_PER_SCAN = 2000;
	private const OPTION_IGNORED_HASHES = 'wpguard_scanner_ignored_hashes';
	public const DEFAULT_SKIP_EXTENSIONS = 'mp3,mp4,mov,avi,flv,wav,otf,ttf,woff,woff2';

	/** Allow only deliberately supported non-code extensions. */
	public static function sanitize_scan_exclusions( array $settings ): array {
		$allowed = explode( ',', self::DEFAULT_SKIP_EXTENSIONS . ',jpg,jpeg,png,gif,webp,bmp,ico,pdf,doc,docx,ppt,pptx,pps,ppsx,xls,xlsx,zip,rar,7z,gz' );
		$extensions = array();
		$directories = array();
		$invalid = false;
		foreach ( array( 'scanner_skip_extensions', 'scanner_skip_directories' ) as $key ) {
			$raw = $settings[ $key ] ?? ( 'scanner_skip_extensions' === $key ? self::DEFAULT_SKIP_EXTENSIONS : '' );
			if ( ! is_string( $raw ) || strlen( $raw ) > 8192 ) {
				$invalid = true;
				continue;
			}
			foreach ( explode( ',', $raw ) as $entry ) {
				$entry = trim( $entry );
				if ( '' === $entry ) { continue; }
				if ( 'scanner_skip_extensions' === $key ) {
					$entry = strtolower( ltrim( $entry, '.' ) );
					if ( ! in_array( $entry, $allowed, true ) ) { $invalid = true; continue; }
					$extensions[] = $entry;
				} else {
					$entry = rtrim( $entry, '/' );
					// Exact, root-relative paths or single names; no globs or traversal.
					if ( ! preg_match( '#^[a-zA-Z0-9_.-][a-zA-Z0-9_. /-]*$#D', $entry ) || preg_match( '#(?:^|/)(?:\.{1,2})(?:/|$)|//#', $entry ) || self::protected_exclusion_directory( $entry ) ) {
						$invalid = true;
						continue;
					}
					$directories[] = $entry;
				}
			}
		}
		return array( 'enabled' => ! empty( $settings['scanner_exclusions_enabled'] ) && in_array( $settings['scanner_exclusions_enabled'], array( true, 1, '1' ), true ), 'extensions' => array_values( array_unique( $extensions ) ), 'directories' => array_values( array_unique( $directories ) ), 'invalid' => $invalid );
	}

	private static function protected_exclusion_directory( string $relative ): bool {
		if ( in_array( strtolower( $relative ), array( '', 'wp-admin', 'wp-content', 'wp-includes' ), true ) ) { return true; }
		// Respect a relocated content root (including its ancestors inside WordPress).
		if ( defined( 'WP_CONTENT_DIR' ) && self::path_inside_root( WP_CONTENT_DIR ) ) {
			$content_root = self::relative_path( WP_CONTENT_DIR );
			if ( $relative === $content_root || 0 === strpos( $content_root, $relative . '/' ) ) { return true; }
		}
		return false;
	}

	private static function excluded_directory( string $relative, array $context ): bool {
		$policy = $context['scan_exclusions'] ?? array();
		if ( empty( $policy['enabled'] ) || self::protected_exclusion_directory( $relative ) || ! empty( self::sc_persistence_directory_rules( strtolower( $relative ) ) ) ) { return false; }
		// Check ancestors too: a Custom Scan can start below a configured exclusion.
		foreach ( (array) ( $policy['directories'] ?? array() ) as $entry ) {
			$path = $relative;
			while ( '' !== $path && '.' !== $path ) {
				if ( ! self::protected_exclusion_directory( $path ) && empty( self::sc_persistence_directory_rules( strtolower( $path ) ) ) && ( false === strpos( $entry, '/' ) ? basename( $path ) === $entry : $path === $entry ) ) { return true; }
				$path = dirname( $path );
			}
		}
		return false;
	}

	private static function excluded_file( string $absolute, string $relative, int $size, array $context ): bool {
		$policy = $context['scan_exclusions'] ?? array();
		$extension = strtolower( pathinfo( $relative, PATHINFO_EXTENSION ) );
		if ( empty( $policy['enabled'] ) || ! in_array( $extension, (array) ( $policy['extensions'] ?? array() ), true ) ) { return false; }
		if ( self::is_sc_persistence_candidate_path( $relative ) || preg_match( '/\.(?:php[0-9]*|phtml|pht|phar|phps|inc|cgi|pl|py|sh|asp|aspx|jsp|exe|so|htaccess|ini)(?:\.|$)/i', basename( $relative ) ) ) { return false; }
		if ( ! self::hidden_php_target( $relative ) ) { return true; }
		// For supported images/PDFs, skip only after a bounded full-byte PHP check
		// and a matching file header. Uncertain files retain the normal scan path.
		$limit = max( MB_IN_BYTES, (int) ( $context['max_bytes'] ?? 5 * MB_IN_BYTES ) );
		if ( $size <= 0 || $size > $limit || $size > self::content_memory_budget() ) { return false; }
		$content = @file_get_contents( $absolute, false, null, 0, $size + 1 ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
		if ( ! is_string( $content ) || strlen( $content ) !== $size || false !== strpos( $content, '<?' ) ) { return false; }
		if ( 'pdf' === $extension ) { return 0 === strpos( $content, '%PDF-' ); }
		if ( ! function_exists( 'getimagesizefromstring' ) ) { return false; }
		$info = @getimagesizefromstring( $content ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
		$types = array( 'jpg' => IMAGETYPE_JPEG, 'jpeg' => IMAGETYPE_JPEG, 'png' => IMAGETYPE_PNG, 'gif' => IMAGETYPE_GIF, 'webp' => IMAGETYPE_WEBP, 'bmp' => IMAGETYPE_BMP, 'ico' => IMAGETYPE_ICO );
		return is_array( $info ) && isset( $types[ $extension ] ) && ( $info[2] ?? 0 ) === $types[ $extension ];
	}


	/** @return array<string,mixed> */
	public static function start( string $type, int $user_id, string $trigger = 'manual', bool $database_scan = false, string $custom_scope = '' ): array {
		global $wpdb;
		$type = in_array( $type, array( 'quick', 'full', 'database', 'custom' ), true ) ? $type : 'quick';
		$database_only = 'database' === $type;
		// A database-only run cannot be turned into a file scan by an unchecked checkbox or an AJAX caller.
		$database_scan = $database_only || $database_scan;
		$trigger = 'automatic' === $trigger ? 'automatic' : 'manual';

		$running = $wpdb->get_row( $wpdb->prepare( "SELECT id, scan_type, status, stage, total_files, processed_files, findings_count, critical_count, high_count, suspicious_count, low_count, vulnerability_count, vuln_critical_count, vuln_high_count, vuln_medium_count, vuln_low_count, outdated_count, vulnerability_db_advisories, vulnerability_db_generated, current_file, context, error_message, started_by, started_at, finished_at FROM %i WHERE status = 'running' ORDER BY id DESC LIMIT 1", self::scans_table() ) );
		if ( $running ) {
			$started = strtotime( (string) $running->started_at . ' UTC' );
			if ( $started && $started > time() - 2 * HOUR_IN_SECONDS ) {
				return array( 'error' => __( 'Another Hard Guard Security scan is already running.', 'hard-guard-security' ), 'scan_id' => (int) $running->id );
			}
			$wpdb->update( self::scans_table(), array( 'status' => 'failed', 'stage' => 'failed', 'error_message' => __( 'The scan became stale and was closed automatically.', 'hard-guard-security' ), 'finished_at' => current_time( 'mysql', true ) ), array( 'id' => (int) $running->id ) );
		}

		$settings = WPGUARD_Settings::get_all();
		$max_mb   = max( 1, min( 50, (int) ( $settings['scanner_max_file_mb'] ?? 5 ) ) );
		$recent   = max( 1, min( 365, (int) ( $settings['scanner_quick_recent_days'] ?? 30 ) ) );
		$root     = $database_only ? '' : self::normalise( WPGUARD_Filesystem::wordpress_root_dir() );
		if ( ! $database_only && '' === $root ) {
			return array( 'error' => __( 'Hard Guard Security could not determine the WordPress installation directory.', 'hard-guard-security' ) );
		}
		$custom_roots = array();
		if ( 'custom' === $type ) {
			$custom_roots = self::custom_scan_roots( $custom_scope, $root );
			if ( empty( $custom_roots ) ) {
				return array( 'error' => __( 'Select at least one scan directory. All selected directories must be readable, non-symlink directories inside the WordPress installation.', 'hard-guard-security' ) );
			}
		}
		$exclusions = self::sanitize_scan_exclusions( $settings );
		if ( $database_only ) { $exclusions['enabled'] = false; }
		unset( $exclusions['invalid'] );
		$context  = array(
			'scan_exclusions'       => $exclusions,
			'coverage_version'      => 2,
			'coverage_details'      => array(),
			'coverage_counts'       => array(),
			'files_skipped'         => 0,
			'directories_skipped'   => 0,
			'custom_scope'          => 'custom' === $type ? $custom_scope : '',
			'custom_roots'          => $custom_roots,
			'engine_version'        => 2,
			'root'                  => $root,
			'dir_queue'             => $database_only ? array() : ( 'custom' === $type ? $custom_roots : array( $root ) ),
			'directories_processed' => 0,
			'max_bytes'             => $max_mb * MB_IN_BYTES,
			'recent_after'          => time() - $recent * DAY_IN_SECONDS,
			'truncated'             => false,
			'notes'                 => array(),
			'trigger'               => $trigger,
			'database_scan'         => array(
				'enabled'      => $database_scan,
				'initialised'  => false,
				'completed'    => false,
				'rows_scanned' => 0,
				'total_rows'   => 0,
				'truncated'    => false,
			),
		);

		$inserted = $wpdb->insert(
			self::scans_table(),
			array(
				'scan_type'       => $type,
				'status'          => 'running',
				'stage'           => $database_only ? 'database' : 'discover',
				'total_files'     => 0,
				'processed_files' => 0,
				'findings_count'  => 0,
				'critical_count'  => 0,
				'high_count'      => 0,
				'suspicious_count'=> 0,
				'low_count'       => 0,
				'current_file'    => $database_only ? __( 'Preparing database malware scan…', 'hard-guard-security' ) : __( 'Preparing local file index…', 'hard-guard-security' ),
				'context'         => wp_json_encode( $context ),
				'error_message'   => '',
				'started_by'      => $user_id,
				'started_at'      => current_time( 'mysql', true ),
				'finished_at'     => null,
			),
			array( '%s', '%s', '%s', '%d', '%d', '%d', '%d', '%d', '%d', '%d', '%s', '%s', '%s', '%d', '%s', '%s' )
		);
		if ( false === $inserted ) {
			return array( 'error' => __( 'Hard Guard Security could not create a scan record in the database.', 'hard-guard-security' ) );
		}
		$scan_id = (int) $wpdb->insert_id;
		try {
			$actor = 'automatic' === $trigger ? 'WP-Cron' : wp_get_current_user()->user_login;
			$message = 'automatic' === $trigger ? __( 'An automatic security scan was started.', 'hard-guard-security' ) : ( $database_only ? __( 'A database-only malware scan was started.', 'hard-guard-security' ) : __( 'A manual malware scan was started.', 'hard-guard-security' ) );
			WPGUARD_Logger::log( 'scanner_started', WPGUARD_IP::client_ip(), $actor, $message, array( 'scan_id' => $scan_id, 'type' => $type, 'trigger' => $trigger, 'database_scan' => $database_scan ? 1 : 0, 'custom_scope' => $context['custom_scope'] ), false );
		} catch ( Throwable $exception ) {
			/* A logging problem must never invalidate a scan that was already created. */
			if ( defined( 'WP_DEBUG_LOG' ) && WP_DEBUG_LOG ) {
				error_log( 'Hard Guard Security could not write the scanner_started log event: ' . $exception->getMessage() ); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log
			}
		}
		return self::status( $scan_id );
	}

	/** @return array<string,mixed> */
	public static function step( int $scan_id ): array {
		global $wpdb;
		$scan = self::get_scan( $scan_id );
		if ( ! $scan ) {
			return array( 'error' => __( 'The requested scan does not exist.', 'hard-guard-security' ) );
		}
		if ( 'running' !== (string) $scan->status ) {
			return self::status( $scan_id );
		}

		if ( function_exists( 'set_time_limit' ) ) {
			@set_time_limit( 20 ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged,Squiz.PHP.DiscouragedFunctions.Discouraged -- Bounded scanner batch; failure is harmless and processing remains time-limited by the host.
		}

		try {
			switch ( (string) $scan->stage ) {
				case 'core_allowlist':
				case 'core_checksums':
					self::prepare_core_checksums( $scan );
					break;
				case 'plugin_checksums':
					self::prepare_plugin_checksum( $scan );
					break;
				case 'discover':
					self::discover_batch( $scan );
					break;
				case 'scan':
					self::scan_batch( $scan );
					break;
				case 'database':
					self::scan_database( $scan );
					break;
				case 'vulnerabilities':
					self::scan_vulnerabilities( $scan );
					break;
				default:
					self::fail( $scan_id, __( 'Unknown scanner stage.', 'hard-guard-security' ) );
			}
		} catch ( Throwable $exception ) {
			self::fail( $scan_id, $exception->getMessage() );
		}

		return self::status( $scan_id );
	}

	/** @return array<string,mixed> */
	public static function stop( int $scan_id ): array {
		global $wpdb;
		$scan = self::get_scan( $scan_id );
		$automatic = $scan && self::is_automatic_scan( $scan );
		$wpdb->update(
			self::scans_table(),
			array( 'status' => 'stopped', 'stage' => 'stopped', 'finished_at' => current_time( 'mysql', true ), 'current_file' => '' ),
			array( 'id' => $scan_id, 'status' => 'running' )
		);
		$actor = $automatic ? 'WP-Cron' : wp_get_current_user()->user_login;
		$message = $automatic ? __( 'An automatic security scan was stopped.', 'hard-guard-security' ) : __( 'A manual security scan was stopped.', 'hard-guard-security' );
		WPGUARD_Logger::log( 'scanner_stopped', WPGUARD_IP::client_ip(), $actor, $message, array( 'scan_id' => $scan_id, 'trigger' => $automatic ? 'automatic' : 'manual' ), false );
		return self::status( $scan_id );
	}

	/** @return array<string,mixed> */
	public static function status( int $scan_id ): array {
		$scan = self::get_scan( $scan_id );
		if ( ! $scan ) {
			return array( 'error' => __( 'The requested scan does not exist.', 'hard-guard-security' ) );
		}
		$total     = max( 0, (int) $scan->total_files );
		$processed = max( 0, (int) $scan->processed_files );
		$stage     = (string) $scan->stage;
		$progress  = 0;
		if ( in_array( $stage, array( 'core_allowlist', 'core_checksums' ), true ) ) {
			$progress = 1;
		} elseif ( 'plugin_checksums' === $stage ) {
			$progress = 4;
		} elseif ( 'discover' === $stage ) {
			$progress = 4;
		} elseif ( 'scan' === $stage ) {
			$context = self::decode_context( $scan );
			$db_enabled = ! empty( $context['database_scan']['enabled'] );
			$has_vulnerabilities = 'full' === (string) $scan->scan_type && WPGUARD_Settings::get( 'vulnerability_monitor_enabled' );
			$span = $db_enabled ? 70 : ( $has_vulnerabilities ? 82 : 90 );
			$progress = $total > 0 ? 10 + (int) floor( $span * min( $processed, $total ) / $total ) : 10;
		} elseif ( 'database' === $stage ) {
			$context = self::decode_context( $scan );
			$db = isset( $context['database_scan'] ) && is_array( $context['database_scan'] ) ? $context['database_scan'] : array();
			$targets = isset( $db['targets'] ) && is_array( $db['targets'] ) ? array_values( $db['targets'] ) : array();
			$max_ids = isset( $db['max_ids'] ) && is_array( $db['max_ids'] ) ? $db['max_ids'] : array();
			$last_ids = isset( $db['last_ids'] ) && is_array( $db['last_ids'] ) ? $db['last_ids'] : array();
			$target_index = max( 0, (int) ( $db['target_index'] ?? 0 ) );
			$db_total_units = 0;
			$db_done_units = 0;
			foreach ( $targets as $index => $target ) {
				$max_id = max( 0, (int) ( $max_ids[ $target ] ?? 0 ) );
				$db_total_units += $max_id;
				if ( $index < $target_index ) {
					$db_done_units += $max_id;
				} elseif ( $index === $target_index ) {
					$db_done_units += min( $max_id, max( 0, (int) ( $last_ids[ $target ] ?? 0 ) ) );
				}
			}
			// Standalone database scans have their own full progress range instead of inheriting
			// the 82%-92% range reserved for the database phase of a file scan.
			$progress_base = 'database' === (string) $scan->scan_type ? 3 : 82;
			$progress_span = 'database' === (string) $scan->scan_type ? 94 : 10;
			$progress = $db_total_units > 0 ? $progress_base + (int) floor( $progress_span * min( $db_done_units, $db_total_units ) / $db_total_units ) : $progress_base;
		} elseif ( 'vulnerabilities' === $stage ) {
			$progress = 96;
		} elseif ( in_array( $stage, array( 'completed', 'completed_large', 'completed_limited' ), true ) ) {
			$progress = 100;
		} elseif ( in_array( (string) $scan->status, array( 'stopped', 'failed', 'incomplete' ), true ) ) {
			$progress = $total > 0 ? min( 99, 10 + (int) floor( 90 * min( $processed, $total ) / $total ) ) : 0;
		}

		$context = self::decode_context( $scan );
		$database_state = isset( $context['database_scan'] ) && is_array( $context['database_scan'] ) ? $context['database_scan'] : array();
		$file_severity_counts = self::open_file_severity_counts( $scan_id );

		return array(
			'scan_id'          => (int) $scan->id,
			'type'             => (string) $scan->scan_type,
			'type_label'       => self::scan_display_label( $scan ),
			'custom_scope'     => 'custom' === (string) $scan->scan_type ? (string) ( $context['custom_scope'] ?? '' ) : '',
			'status'           => (string) $scan->status,
			'status_label'     => self::scan_status_label( (string) $scan->status ),
			'stage'            => $stage,
			'stage_label'      => self::stage_label( $stage ),
			'progress'         => max( 0, min( 100, $progress ) ),
			'total_files'      => $total,
			'processed_files'  => $processed,
			'exclusions_enabled' => ! empty( $context['scan_exclusions']['enabled'] ),
			'excluded_extensions' => ! empty( $context['scan_exclusions']['enabled'] ) ? (array) ( $context['scan_exclusions']['extensions'] ?? array() ) : array(),
			'excluded_directories' => ! empty( $context['scan_exclusions']['enabled'] ) ? (array) ( $context['scan_exclusions']['directories'] ?? array() ) : array(),
			'files_skipped' => (int) ( $context['files_skipped'] ?? 0 ),
			'directories_skipped' => (int) ( $context['directories_skipped'] ?? 0 ),
			'findings_count'   => (int) $scan->findings_count,
			'file_severity_counts' => $file_severity_counts,
			'critical_count'   => (int) $scan->critical_count,
			'high_count'       => (int) $scan->high_count,
			'suspicious_count' => (int) $scan->suspicious_count,
			'low_count'        => (int) $scan->low_count,
			'vulnerability_count' => (int) ( $scan->vulnerability_count ?? 0 ),
			'vuln_critical_count'  => (int) ( $scan->vuln_critical_count ?? 0 ),
			'vuln_high_count'      => (int) ( $scan->vuln_high_count ?? 0 ),
			'vuln_medium_count'    => (int) ( $scan->vuln_medium_count ?? 0 ),
			'vuln_low_count'       => (int) ( $scan->vuln_low_count ?? 0 ),
			'outdated_count'       => (int) ( $scan->outdated_count ?? 0 ),
			'vulnerability_db_advisories' => (int) ( $scan->vulnerability_db_advisories ?? 0 ),
			'vulnerability_db_generated'  => (string) ( $scan->vulnerability_db_generated ?? '' ),
			'database_scan_enabled' => ! empty( $database_state['enabled'] ),
			'oversize_files' => (int) ( $context['oversize_files'] ?? 0 ),
			'coverage_counts' => (array) ( $context['coverage_counts'] ?? array() ),
			'coverage_details' => (array) ( $context['coverage_details'] ?? array() ),
			'database_incomplete' => ! empty( $database_state['incomplete'] ),
			'database_failed_targets' => array_keys( (array) ( $database_state['failed_targets'] ?? array() ) ),
			'database_rows_scanned' => (int) ( $database_state['rows_scanned'] ?? 0 ),
			'database_rows_total'   => (int) ( $database_state['total_rows'] ?? 0 ),
			'database_findings_count' => class_exists( 'WPGUARD_Database_Scanner', false ) ? WPGUARD_Database_Scanner::findings_count( (int) $scan->id ) : 0,
			'current_file'     => (string) $scan->current_file,
			'error'            => (string) $scan->error_message,
			'started_at'       => (string) $scan->started_at,
			'finished_at'      => (string) $scan->finished_at,
		);
	}

	/** @return object|null */
	public static function latest_scan() {
		global $wpdb;
		return $wpdb->get_row( $wpdb->prepare( 'SELECT id, scan_type, status, stage, total_files, processed_files, findings_count, critical_count, high_count, suspicious_count, low_count, vulnerability_count, vuln_critical_count, vuln_high_count, vuln_medium_count, vuln_low_count, outdated_count, vulnerability_db_advisories, vulnerability_db_generated, current_file, context, error_message, started_by, started_at, finished_at FROM %i ORDER BY id DESC LIMIT 1', self::scans_table() ) );
	}

	/** @return object|null */
	public static function running_scan() {
		global $wpdb;
		return $wpdb->get_row( $wpdb->prepare( "SELECT id, scan_type, status, stage, total_files, processed_files, findings_count, critical_count, high_count, suspicious_count, low_count, vulnerability_count, vuln_critical_count, vuln_high_count, vuln_medium_count, vuln_low_count, outdated_count, vulnerability_db_advisories, vulnerability_db_generated, current_file, context, error_message, started_by, started_at, finished_at FROM %i WHERE status = 'running' ORDER BY id DESC LIMIT 1", self::scans_table() ) );
	}

	/** @param object $scan */
	public static function is_automatic_scan( $scan ): bool {
		return 'automatic' === self::scan_trigger( $scan );
	}

	/** @param object $scan */
	public static function scan_trigger( $scan ): string {
		$context = json_decode( (string) ( $scan->context ?? '' ), true );
		return is_array( $context ) && isset( $context['trigger'] ) && 'automatic' === (string) $context['trigger'] ? 'automatic' : 'manual';
	}

	/** @param object $scan */
	public static function scan_trigger_label( $scan ): string {
		return self::is_automatic_scan( $scan ) ? __( 'Automatic', 'hard-guard-security' ) : __( 'Manual', 'hard-guard-security' );
	}

	/** @return object|null */
	public static function get_scan( int $scan_id ) {
		global $wpdb;
		return $wpdb->get_row( $wpdb->prepare( 'SELECT id, scan_type, status, stage, total_files, processed_files, findings_count, critical_count, high_count, suspicious_count, low_count, vulnerability_count, vuln_critical_count, vuln_high_count, vuln_medium_count, vuln_low_count, outdated_count, vulnerability_db_advisories, vulnerability_db_generated, current_file, context, error_message, started_by, started_at, finished_at FROM %i WHERE id = %d', self::scans_table(), $scan_id ) );
	}

	/** @return object[] */
	public static function history( int $limit = 20 ): array {
		global $wpdb;
		$limit = max( 1, min( 100, $limit ) );
		return $wpdb->get_results( $wpdb->prepare( 'SELECT id, scan_type, status, stage, total_files, processed_files, findings_count, critical_count, high_count, suspicious_count, low_count, vulnerability_count, vuln_critical_count, vuln_high_count, vuln_medium_count, vuln_low_count, outdated_count, vulnerability_db_advisories, vulnerability_db_generated, current_file, context, error_message, started_by, started_at, finished_at FROM %i ORDER BY id DESC LIMIT %d', self::scans_table(), $limit ) );
	}

	/** Paginated coverage paths from the stored scan queue; never re-read live files. */
	public static function coverage_paths( int $scan_id, int $offset = 0, string $group = 'limited' ): ?array {
		global $wpdb;
		$filters = array(
			'metadata' => "status = 'metadata_only'",
			'large' => "status = 'windowed_complete'",
			'limited' => "status IN ('content_partial','content_skipped','content_unverified','content_limited','missing','unreadable','pending')",
		);
		if ( ! isset( $filters[ $group ] ) ) { return null; }
		$filter = $filters[ $group ];
		$rows = $wpdb->get_results( $wpdb->prepare( "SELECT relative_path, status FROM %i WHERE scan_id = %d AND {$filter} ORDER BY id ASC LIMIT 101 OFFSET %d", self::scan_files_table(), $scan_id, max( 0, min( self::MAX_FILES, $offset ) ) ) );
		return is_array( $rows ) && empty( $wpdb->last_error ) ? $rows : null;
	}

	/** Classify the recorded evidence, without altering detection or final scan policy. */
	private static function limited_file_status( string $reason, int $bytes, int $size, string $hash ): string {
		if ( 'windowed_complete' === $reason && $bytes === $size && '' !== $hash ) { return 'windowed_complete'; }
		if ( in_array( $reason, array( 'file_changed', 'hash_limit' ), true ) || ( $size > 0 && $bytes >= $size ) ) { return 'content_unverified'; }
		return $bytes > 0 ? 'content_partial' : 'content_skipped';
	}

	/** Older queue entries lack individual coverage categories. Only use stored evidence. */
	public static function coverage_display_counts( array $context ): array {
		$counts = (array) ( $context['coverage_file_statuses'] ?? array() );
		$legacy = max( 0, (int) ( $counts['content_limited'] ?? 0 ) );
		if ( (int) ( $context['coverage_version'] ?? 0 ) === 1 && ! isset( $counts['windowed_complete'] ) ) {
			$windowed = max( 0, (int) ( $context['coverage_counts']['windowed_complete'] ?? 0 ) );
			if ( $windowed <= $legacy ) { $counts['windowed_complete'] = $windowed; $legacy -= $windowed; }
		}
		$counts['content_limited'] = $legacy;
		return $counts;
	}

	public static function coverage_file_status_label( string $status, array $detail = array() ): string {
		if ( 'content_limited' === $status && 'windowed_complete' === ( $detail['reason'] ?? '' ) && isset( $detail['bytes'], $detail['size'] ) && (int) $detail['bytes'] === (int) $detail['size'] ) { $status = 'windowed_complete'; }
		$labels = array(
			'scanned' => __( 'Whole-file analysed', 'hard-guard-security' ),
			'windowed_complete' => __( 'Windowed analysis – all bytes examined', 'hard-guard-security' ),
			'content_partial' => __( 'Partial content analysis', 'hard-guard-security' ),
			'content_skipped' => __( 'Content not analysed', 'hard-guard-security' ),
			'content_unverified' => __( 'Content not verified', 'hard-guard-security' ),
			'content_limited' => __( 'Limited content (legacy record)', 'hard-guard-security' ),
			'metadata_only' => __( 'Metadata only', 'hard-guard-security' ),
			'missing' => __( 'Missing', 'hard-guard-security' ),
			'unreadable' => __( 'Unreadable', 'hard-guard-security' ),
			'pending' => __( 'Pending', 'hard-guard-security' ),
			'excluded' => __( 'Excluded', 'hard-guard-security' ),
		);
		return $labels[ $status ] ?? __( 'Unknown coverage status', 'hard-guard-security' );
	}

	/** @return object[] */
	public static function findings( int $scan_id, string $severity = '', string $status = '', int $limit = 200, int $offset = 0 ): array {
		global $wpdb;
		$severity = in_array( $severity, array( 'critical', 'high', 'suspicious', 'low', 'informational' ), true ) ? $severity : '';
		$status   = in_array( $status, array( 'open', 'false_positive', 'ignored', 'quarantined', 'restored' ), true ) ? $status : '';
		$limit    = max( 1, min( 500, $limit ) );
		$offset   = max( 0, $offset );
		$table    = self::findings_table();

		if ( '' !== $severity && '' !== $status ) {
			return $wpdb->get_results( $wpdb->prepare( "SELECT id, scan_id, severity, score, relative_path, path_hash, file_hash, file_size, modified_at, line_number, rules, excerpt, checksum_status, status, created_at FROM %i WHERE scan_id = %d AND severity = %s AND status = %s ORDER BY FIELD(severity,'critical','high','suspicious','low','informational'), score DESC, id ASC LIMIT %d OFFSET %d", $table, $scan_id, $severity, $status, $limit, $offset ) );
		}
		if ( '' !== $severity ) {
			return $wpdb->get_results( $wpdb->prepare( "SELECT id, scan_id, severity, score, relative_path, path_hash, file_hash, file_size, modified_at, line_number, rules, excerpt, checksum_status, status, created_at FROM %i WHERE scan_id = %d AND severity = %s ORDER BY FIELD(severity,'critical','high','suspicious','low','informational'), score DESC, id ASC LIMIT %d OFFSET %d", $table, $scan_id, $severity, $limit, $offset ) );
		}
		if ( '' !== $status ) {
			return $wpdb->get_results( $wpdb->prepare( "SELECT id, scan_id, severity, score, relative_path, path_hash, file_hash, file_size, modified_at, line_number, rules, excerpt, checksum_status, status, created_at FROM %i WHERE scan_id = %d AND status = %s ORDER BY FIELD(severity,'critical','high','suspicious','low','informational'), score DESC, id ASC LIMIT %d OFFSET %d", $table, $scan_id, $status, $limit, $offset ) );
		}
		return $wpdb->get_results( $wpdb->prepare( "SELECT id, scan_id, severity, score, relative_path, path_hash, file_hash, file_size, modified_at, line_number, rules, excerpt, checksum_status, status, created_at FROM %i WHERE scan_id = %d ORDER BY FIELD(severity,'critical','high','suspicious','low','informational'), score DESC, id ASC LIMIT %d OFFSET %d", $table, $scan_id, $limit, $offset ) );
	}

	/** Exact open file findings by severity; independent of legacy summary counters. */
	public static function open_file_severity_counts( int $scan_id ): array {
		global $wpdb;
		$counts = array_fill_keys( array( 'critical', 'high', 'suspicious', 'low', 'informational' ), 0 );
		if ( $scan_id < 1 ) {
			return $counts;
		}
		$rows = $wpdb->get_results( $wpdb->prepare( "SELECT severity, COUNT(*) AS total FROM %i WHERE scan_id = %d AND status = 'open' GROUP BY severity", self::findings_table(), $scan_id ) );
		foreach ( (array) $rows as $row ) {
			$severity = (string) ( $row->severity ?? '' );
			if ( array_key_exists( $severity, $counts ) ) {
				$counts[ $severity ] = max( 0, (int) ( $row->total ?? 0 ) );
			}
		}
		return $counts;
	}

	public static function findings_count( int $scan_id, string $severity = '', string $status = '' ): int {
		global $wpdb;
		$severity = in_array( $severity, array( 'critical', 'high', 'suspicious', 'low', 'informational' ), true ) ? $severity : '';
		$status   = in_array( $status, array( 'open', 'false_positive', 'ignored', 'quarantined', 'restored' ), true ) ? $status : '';
		$table    = self::findings_table();

		if ( '' !== $severity && '' !== $status ) {
			return (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM %i WHERE scan_id = %d AND severity = %s AND status = %s', $table, $scan_id, $severity, $status ) );
		}
		if ( '' !== $severity ) {
			return (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM %i WHERE scan_id = %d AND severity = %s', $table, $scan_id, $severity ) );
		}
		if ( '' !== $status ) {
			return (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM %i WHERE scan_id = %d AND status = %s', $table, $scan_id, $status ) );
		}
		return (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM %i WHERE scan_id = %d', $table, $scan_id ) );
	}


	/**
	 * Remove findings and temporary indexed-file rows for one completed/stopped scan.
	 * The scan summary remains in history, while quarantine records and ignored hashes
	 * are intentionally preserved.
	 *
	 * @return array<string,mixed>
	 */
	public static function clear_scan_results( int $scan_id ): array {
		global $wpdb;
		$scan = self::get_scan( $scan_id );
		if ( ! $scan ) {
			return array( 'error' => __( 'The requested scan does not exist.', 'hard-guard-security' ) );
		}
		if ( 'running' === (string) $scan->status ) {
			return array( 'error' => __( 'Stop the running scan before clearing its results.', 'hard-guard-security' ) );
		}

		$wpdb->query( 'START TRANSACTION' ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery
		$deleted_findings = $wpdb->delete( self::findings_table(), array( 'scan_id' => $scan_id ), array( '%d' ) );
		$deleted_database_findings = $wpdb->delete( WPGUARD_Database_Scanner::table(), array( 'scan_id' => $scan_id ), array( '%d' ) );
		$deleted_vulnerabilities = $wpdb->delete( WPGUARD_Vulnerability_Monitor::table(), array( 'scan_id' => $scan_id ), array( '%d' ) );
		$deleted_files    = $wpdb->delete( self::scan_files_table(), array( 'scan_id' => $scan_id ), array( '%d' ) );
		$old_context = self::decode_context( $scan );
		$preserved_context = wp_json_encode( array(
			'trigger' => self::scan_trigger( $scan ),
			'database_scan' => array( 'enabled' => ! empty( $old_context['database_scan']['enabled'] ), 'cleared' => true ),
		) );
		$updated          = $wpdb->update(
			self::scans_table(),
			array(
				'findings_count'   => 0,
				'critical_count'   => 0,
				'high_count'       => 0,
				'suspicious_count' => 0,
				'low_count'        => 0,
				'vulnerability_count' => 0,
				'vuln_critical_count' => 0,
				'vuln_high_count' => 0,
				'vuln_medium_count' => 0,
				'vuln_low_count' => 0,
				'outdated_count' => 0,
				'vulnerability_db_advisories' => 0,
				'vulnerability_db_generated' => '',
				'current_file'     => '',
				'context'          => $preserved_context,
			),
			array( 'id' => $scan_id ),
			array( '%d', '%d', '%d', '%d', '%d', '%d', '%d', '%d', '%d', '%d', '%d', '%d', '%s', '%s', '%s' ),
			array( '%d' )
		);

		if ( false === $deleted_findings || false === $deleted_database_findings || false === $deleted_vulnerabilities || false === $deleted_files || false === $updated ) {
			$wpdb->query( 'ROLLBACK' ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery
			return array( 'error' => __( 'Hard Guard Security could not clear the selected scan results.', 'hard-guard-security' ) );
		}
		$wpdb->query( 'COMMIT' ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery

		WPGUARD_Logger::log(
			'scanner_results_cleared',
			WPGUARD_IP::client_ip(),
			wp_get_current_user()->user_login,
			__( 'Scanner findings and temporary file-index rows were cleared.', 'hard-guard-security' ),
			array(
				'scan_id'          => $scan_id,
				'findings_deleted' => (int) $deleted_findings,
				'database_findings_deleted' => (int) $deleted_database_findings,
				'vulnerabilities_deleted' => (int) $deleted_vulnerabilities,
				'files_deleted'    => (int) $deleted_files,
			),
			false
		);

		return array(
			'success'          => true,
			'scan_id'          => $scan_id,
			'findings_deleted' => (int) $deleted_findings,
			'files_deleted'    => (int) $deleted_files,
		);
	}

	/**
	 * Remove all scan results and scan-history rows. Quarantine records/files and
	 * the exact-hash ignore list are preserved so cleanup cannot restore or expose
	 * a quarantined file and does not silently change future allow decisions.
	 *
	 * @return array<string,mixed>
	 */
	public static function clear_scan_history(): array {
		global $wpdb;
		$running = (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM %i WHERE status = 'running'", self::scans_table() ) );
		if ( $running > 0 ) {
			return array( 'error' => __( 'Stop the running scan before clearing scan history.', 'hard-guard-security' ) );
		}

		$scan_count    = (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM %i', self::scans_table() ) );
		$finding_count = (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM %i', self::findings_table() ) );
		$file_count    = (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM %i', self::scan_files_table() ) );
		$database_finding_count = (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM %i', WPGUARD_Database_Scanner::table() ) );
		$vulnerability_count = (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM %i', WPGUARD_Vulnerability_Monitor::table() ) );

		$wpdb->query( 'START TRANSACTION' ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery
		$deleted_findings = $wpdb->query( $wpdb->prepare( 'DELETE FROM %i', self::findings_table() ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery
		$deleted_files    = $wpdb->query( $wpdb->prepare( 'DELETE FROM %i', self::scan_files_table() ) );
		$deleted_database_findings = $wpdb->query( $wpdb->prepare( 'DELETE FROM %i', WPGUARD_Database_Scanner::table() ) );
		$deleted_vulnerabilities = $wpdb->query( $wpdb->prepare( 'DELETE FROM %i', WPGUARD_Vulnerability_Monitor::table() ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery
		$deleted_scans    = $wpdb->query( $wpdb->prepare( 'DELETE FROM %i', self::scans_table() ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery
		if ( false === $deleted_findings || false === $deleted_database_findings || false === $deleted_vulnerabilities || false === $deleted_files || false === $deleted_scans ) {
			$wpdb->query( 'ROLLBACK' ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery
			return array( 'error' => __( 'Hard Guard Security could not clear scanner history.', 'hard-guard-security' ) );
		}
		$wpdb->query( 'COMMIT' ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery

		WPGUARD_Logger::log(
			'scanner_history_cleared',
			WPGUARD_IP::client_ip(),
			wp_get_current_user()->user_login,
			__( 'All scanner results and scan-history rows were cleared.', 'hard-guard-security' ),
			array(
				'scans_deleted'    => $scan_count,
				'findings_deleted' => $finding_count,
				'database_findings_deleted' => $database_finding_count,
				'files_deleted'    => $file_count,
			),
			false
		);

		return array(
			'success'          => true,
			'scans_deleted'    => $scan_count,
			'findings_deleted' => $finding_count,
			'files_deleted'    => $file_count,
		);
	}

	/** @return array<string,mixed> */
	public static function mark_finding_false_positive( int $finding_id, int $user_id ): array {
		global $wpdb;
		$finding = $wpdb->get_row( $wpdb->prepare( 'SELECT id, scan_id, severity, score, relative_path, path_hash, file_hash, file_size, modified_at, line_number, rules, excerpt, checksum_status, status, created_at FROM %i WHERE id = %d', self::findings_table(), $finding_id ) );
		if ( ! $finding || 'open' !== (string) $finding->status ) {
			return array( 'error' => __( 'This finding cannot be marked as a false alarm.', 'hard-guard-security' ) );
		}
		$updated = $wpdb->update( self::findings_table(), array( 'status' => 'false_positive' ), array( 'id' => $finding_id, 'status' => 'open' ) );
		if ( false === $updated || 0 === $updated ) {
			return array( 'error' => __( 'Hard Guard Security could not update this finding.', 'hard-guard-security' ) );
		}
		self::refresh_open_finding_counts( (int) $finding->scan_id );
		WPGUARD_Logger::log(
			'scanner_false_positive',
			WPGUARD_IP::client_ip(),
			wp_get_current_user()->user_login,
			__( 'A scanner finding was marked as a false alarm.', 'hard-guard-security' ),
			array(
				'finding_id' => $finding_id,
				'path'       => (string) $finding->relative_path,
				'user_id'    => $user_id,
			),
			false
		);
		return array( 'success' => true );
	}

	/** @return array<string,mixed> */
	public static function ignore_finding_hash( int $finding_id ): array {
		global $wpdb;
		$finding = $wpdb->get_row( $wpdb->prepare( 'SELECT id, scan_id, severity, score, relative_path, path_hash, file_hash, file_size, modified_at, line_number, rules, excerpt, checksum_status, status, created_at FROM %i WHERE id = %d', self::findings_table(), $finding_id ) );
		if ( ! $finding || '' === (string) $finding->file_hash ) {
			return array( 'error' => __( 'This finding has no stable file hash to ignore.', 'hard-guard-security' ) );
		}
		$affected_scan_ids = (array) $wpdb->get_col( $wpdb->prepare( "SELECT DISTINCT scan_id FROM %i WHERE file_hash = %s AND status = 'open'", self::findings_table(), (string) $finding->file_hash ) );
		$ignored = self::ignored_hashes();
		$ignored[ (string) $finding->file_hash ] = array(
			'path'       => (string) $finding->relative_path,
			'ignored_at' => current_time( 'mysql', true ),
			'ignored_by' => get_current_user_id(),
		);
		if ( count( $ignored ) > 1000 ) {
			$ignored = array_slice( $ignored, -1000, null, true );
		}
		update_option( self::OPTION_IGNORED_HASHES, $ignored, false );
		$wpdb->update( self::findings_table(), array( 'status' => 'ignored' ), array( 'file_hash' => (string) $finding->file_hash, 'status' => 'open' ) );
		foreach ( $affected_scan_ids as $affected_scan_id ) {
			self::refresh_open_finding_counts( (int) $affected_scan_id );
		}
		return array( 'success' => true );
	}

	/** @return array<string,mixed> */
	public static function quarantine_finding( int $finding_id, int $user_id ): array {
		if ( ! self::quarantine_allowed() || $user_id !== get_current_user_id() ) {
			return array( 'error' => __( 'Quarantine file modifications are not permitted by the current WordPress security policy or user permissions.', 'hard-guard-security' ) );
		}
		if ( ! WPGUARD_Auth_Guard::lock_filesystem() ) { return array( 'error' => __( 'Another file operation is running. Try again.', 'hard-guard-security' ) ); }
		global $wpdb;
		$finding = $wpdb->get_row( $wpdb->prepare( 'SELECT id, scan_id, severity, score, relative_path, path_hash, file_hash, file_size, modified_at, line_number, rules, excerpt, checksum_status, status, created_at FROM %i WHERE id = %d', self::findings_table(), $finding_id ) );
		if ( ! $finding || 'open' !== (string) $finding->status ) {
			return array( 'error' => __( 'This finding cannot be quarantined.', 'hard-guard-security' ) );
		}
		$absolute = self::quarantine_target( (string) $finding->relative_path );
		if ( ! self::safe_existing_file( $absolute ) ) {
			return array( 'error' => __( 'The file is missing, unreadable, outside WordPress, or is a symbolic link.', 'hard-guard-security' ) );
		}
		if ( self::protected_from_quarantine( $absolute ) || self::is_quarantine_path( (string) $finding->relative_path ) ) {
			return array( 'error' => __( 'Hard Guard Security refuses to quarantine this critical bootstrap/configuration file or its own active files.', 'hard-guard-security' ) );
		}
		$directory = self::quarantine_directory();
		if ( is_wp_error( $directory ) ) {
			return array( 'error' => $directory->get_error_message() );
		}
		$stored_name = wp_generate_uuid4() . '.quarantine';
		$stored_path = trailingslashit( $directory ) . $stored_name;
		$hash = (string) $finding->file_hash;
		$stat = self::quarantine_file_stat( $absolute );
		if ( ! $stat || $stat['size'] > 104857600 || ! preg_match( '/^[a-f0-9]{64}$/D', $hash ) || ! hash_equals( $hash, (string) @hash_file( 'sha256', $absolute ) ) ) {
			return array( 'error' => __( 'File changed since scanning or has no verified SHA-256. Scan again.', 'hard-guard-security' ) );
		}
		$metadata = array( 'original_mode' => $stat['mode'] & 0777, 'original_mtime' => $stat['mtime'], 'original_uid' => $stat['uid'], 'original_gid' => $stat['gid'] );
		$copy = self::quarantine_copy( $absolute, $stored_path, $hash, $stat, 0600 );
		if ( ! $copy ) {
			return array( 'error' => __( 'Could not create and verify a private quarantine copy. The original was not removed.', 'hard-guard-security' ) );
		}
		$wpdb->insert(
			self::quarantine_table(),
			array(
				'finding_id'     => $finding_id,
				'scan_id'        => (int) $finding->scan_id,
				'original_path'  => (string) $finding->relative_path,
				'stored_path'    => $stored_path,
				'file_hash'      => is_string( $hash ) ? $hash : '',
				'file_size'      => (int) $stat['size'],
				'metadata'       => wp_json_encode( $metadata ),
				'quarantined_by' => $user_id,
				'quarantined_at' => current_time( 'mysql', true ),
				'restored_by'    => 0,
				'restored_at'    => null,
				'status'         => 'quarantined',
			)
		);
		$quarantine_id = (int) $wpdb->insert_id;
		if ( $quarantine_id <= 0 ) {
			self::quarantine_unlink( $stored_path, $copy, $hash );
			return array( 'error' => __( 'The file was not quarantined because Hard Guard Security could not record the operation in the database.', 'hard-guard-security' ) );
		}
		if ( ! self::quarantine_unlink( $absolute, $stat, $hash ) ) {
			return array( 'error' => __( 'A verified quarantine copy was retained, but the original could not be safely removed. Review both files using hosting tools.', 'hard-guard-security' ) );
		}
		if ( function_exists( 'opcache_invalidate' ) ) { @opcache_invalidate( $absolute, true ); }
		$wpdb->update( self::findings_table(), array( 'status' => 'quarantined' ), array( 'id' => $finding_id ) );
		self::refresh_open_finding_counts( (int) $finding->scan_id );
		WPGUARD_Logger::log( 'scanner_file_quarantined', WPGUARD_IP::client_ip(), wp_get_current_user()->user_login, __( 'A suspicious file was moved to quarantine.', 'hard-guard-security' ), array( 'finding_id' => $finding_id, 'path' => (string) $finding->relative_path ), false );
		return array( 'success' => true, 'quarantine_id' => $quarantine_id );
	}

	/** @return array<string,mixed> */
	public static function restore_quarantine( int $quarantine_id, int $user_id ): array {
		if ( ! self::quarantine_allowed() || $user_id !== get_current_user_id() ) {
			return array( 'error' => __( 'Quarantine file modifications are not permitted by the current WordPress security policy or user permissions.', 'hard-guard-security' ) );
		}
		if ( ! WPGUARD_Auth_Guard::lock_filesystem() ) { return array( 'error' => __( 'Another file operation is running. Try again.', 'hard-guard-security' ) ); }
		global $wpdb;
		$row = $wpdb->get_row( $wpdb->prepare( 'SELECT id, finding_id, scan_id, original_path, stored_path, file_hash, file_size, metadata, quarantined_by, quarantined_at, restored_by, restored_at, status FROM %i WHERE id = %d', self::quarantine_table(), $quarantine_id ) );
		if ( ! $row || 'quarantined' !== (string) $row->status ) {
			return array( 'error' => __( 'The quarantined file is unavailable.', 'hard-guard-security' ) );
		}
		$stored = (string) $row->stored_path;
		$hash = (string) $row->file_hash;
		$stat = self::valid_quarantine_storage( $stored ) ? self::quarantine_file_stat( $stored ) : false;
		if ( ! $stat || $stat['size'] > 104857600 || ! preg_match( '/^[a-f0-9]{64}$/D', $hash ) || ! hash_equals( $hash, (string) @hash_file( 'sha256', $stored ) ) ) {
			return array( 'error' => __( 'Quarantine source is unsafe, public, missing, or has a different SHA-256. Use hosting tools to review legacy files; automatic restore was refused.', 'hard-guard-security' ) );
		}
		$destination = self::quarantine_target( (string) $row->original_path );
		if ( '' === $destination || self::protected_from_quarantine( $destination ) || self::is_quarantine_path( (string) $row->original_path ) || file_exists( $destination ) || is_link( $destination ) || ! is_writable( dirname( $destination ) ) ) {
			return array( 'error' => __( 'The original path is unsafe, not writable or already occupied. No file will be overwritten.', 'hard-guard-security' ) );
		}
		$metadata = json_decode( (string) $row->metadata, true );
		$mode = is_array( $metadata ) && isset( $metadata['original_mode'] ) && is_int( $metadata['original_mode'] ) ? $metadata['original_mode'] & 0777 : 0600;
		$copy = self::quarantine_copy( $stored, $destination, $hash, $stat, $mode, is_array( $metadata ) ? $metadata : array() );
		if ( ! $copy ) {
			return array( 'error' => __( 'Restoration failed verification. The quarantine copy was retained.', 'hard-guard-security' ) );
		}
		if ( false === $wpdb->update( self::quarantine_table(), array( 'status' => 'restored', 'restored_by' => $user_id, 'restored_at' => current_time( 'mysql', true ) ), array( 'id' => $quarantine_id ) ) ) {
			self::quarantine_unlink( $destination, $copy, $hash );
			return array( 'error' => __( 'Could not record restoration. The quarantine copy was retained; check the destination.', 'hard-guard-security' ) );
		}
		$removed = self::quarantine_unlink( $stored, $stat, $hash );
		if ( function_exists( 'opcache_invalidate' ) ) { @opcache_invalidate( $destination, true ); }
		$wpdb->update( self::findings_table(), array( 'status' => 'restored' ), array( 'id' => (int) $row->finding_id ) );
		self::refresh_open_finding_counts( (int) $row->scan_id );
		WPGUARD_Logger::log( 'scanner_file_restored', WPGUARD_IP::client_ip(), wp_get_current_user()->user_login, __( 'A file was restored from quarantine.', 'hard-guard-security' ), array( 'quarantine_id' => $quarantine_id, 'path' => (string) $row->original_path ), false );
		return $removed ? array( 'success' => true ) : array( 'error' => __( 'The file was restored and verified, but the private quarantine copy could not be removed. Review it using hosting tools.', 'hard-guard-security' ) );
	}

	/** @return object[] */
	public static function quarantine_items( int $limit = 100 ): array {
		global $wpdb;
		$limit = max( 1, min( 500, $limit ) );
		return $wpdb->get_results( $wpdb->prepare( 'SELECT id, finding_id, scan_id, original_path, stored_path, file_hash, file_size, metadata, quarantined_by, quarantined_at, restored_by, restored_at, status FROM %i ORDER BY id DESC LIMIT %d', self::quarantine_table(), $limit ) );
	}

	/** @return array<string,mixed> */
	public static function report( int $scan_id ): array {
		$scan = self::get_scan( $scan_id );
		if ( ! $scan ) {
			return array();
		}
		$rows = self::findings( $scan_id, '', '', 500, 0 );
		$findings = array();
		foreach ( $rows as $row ) {
			$rules = json_decode( (string) $row->rules, true );
			$findings[] = array(
				'id'              => (int) $row->id,
				'severity'        => (string) $row->severity,
				'score'           => (int) $row->score,
				'path'            => (string) $row->relative_path,
				'hash'            => (string) $row->file_hash,
				'size'            => (int) $row->file_size,
				'modified_at'     => (string) $row->modified_at,
				'line'            => (int) $row->line_number,
				'rules'           => self::localized_finding_rules( is_array( $rules ) ? $rules : array() ),
				'excerpt'         => WPGUARD_Behavioural_Heuristics::safe_report_excerpt( (string) $row->excerpt, 0, (string) $row->relative_path ),
				'checksum_status' => (string) $row->checksum_status,
				'status'          => (string) $row->status,
			);
		}
		return array(
			'generated_at' => current_time( 'mysql', true ),
			'site'         => home_url( '/' ),
			'scanner'      => 'Hard Guard Security ' . WPGUARD_VERSION,
			'scan'         => self::status( $scan_id ),
			'findings'      => $findings, // Backward-compatible key retained for existing report consumers.
			'file_findings' => $findings,
			'database_findings' => WPGUARD_Database_Scanner::export( $scan_id ),
			'vulnerabilities' => WPGUARD_Vulnerability_Monitor::export( $scan_id ),
			'truncated'    => self::findings_count( $scan_id ) > count( $findings ),
		);
	}

	public static function scans_table(): string {
		global $wpdb;
		return $wpdb->prefix . 'wpguard_scans';
	}
	public static function scan_files_table(): string {
		global $wpdb;
		return $wpdb->prefix . 'wpguard_scan_files';
	}
	public static function findings_table(): string {
		global $wpdb;
		return $wpdb->prefix . 'wpguard_scan_findings';
	}
	public static function quarantine_table(): string {
		global $wpdb;
		return $wpdb->prefix . 'wpguard_quarantine';
	}

	/** @param object $scan */
	private static function prepare_core_checksums( $scan ): void {
		/*
		 * Scanner engine 2 is intentionally local-only. Older scan rows can still
		 * contain the legacy core_allowlist/core_checksums stages, so transition
		 * them directly into discovery without contacting api.wordpress.org.
		 * Core integrity/checksum verification belongs to Tools > File Integrity.
		 */
		$context = self::decode_context( $scan );
		$context['notes'][] = __( 'Legacy checksum preparation was skipped by the local incremental scanner engine.', 'hard-guard-security' );
		self::update_scan(
			(int) $scan->id,
			array(
				'stage'        => 'discover',
				'context'      => wp_json_encode( $context ),
				'current_file' => __( 'Indexing WordPress files locally…', 'hard-guard-security' ),
			)
		);
	}

	/**
	 * Backward-compatible transition for a scan started by 1.6.0/1.6.1.
	 * Plugin checksum comparison was removed from Scanner because legitimate
	 * plugin updates and local changes produced too many malware false alarms.
	 *
	 * @param object $scan
	 */
	private static function prepare_plugin_checksum( $scan ): void {
		$context = self::decode_context( $scan );
		unset( $context['plugin_queue'], $context['plugin_index'], $context['plugin_checksum_roots'], $context['checksum_unavailable'] );
		self::update_scan(
			(int) $scan->id,
			array(
				'stage'        => 'discover',
				'context'      => wp_json_encode( $context ),
				'current_file' => __( 'Indexing WordPress directories…', 'hard-guard-security' ),
			)
		);
	}

	/** @param object $scan */
	private static function discover_batch( $scan ): void {
		global $wpdb;
		$context = self::decode_context( $scan );
		$queue   = isset( $context['dir_queue'] ) && is_array( $context['dir_queue'] ) ? array_values( $context['dir_queue'] ) : array();
		$root    = (string) ( $context['root'] ?? self::normalise( WPGUARD_Filesystem::wordpress_root_dir() ) );
		$context['directories_processed'] = max( 0, (int) ( $context['directories_processed'] ?? 0 ) );
		$entries_processed = 0;
		$current = '';

		while ( ! empty( $queue ) && $entries_processed < self::DISCOVERY_ENTRIES_BATCH ) {
			$queue_item = array_shift( $queue );
			++$entries_processed;
			if ( is_array( $queue_item ) ) {
				$directory = self::normalise( (string) ( $queue_item['path'] ?? '' ) );
				$offset    = max( 0, (int) ( $queue_item['offset'] ?? 0 ) );
			} else {
				// Backward compatibility with scan state created by earlier releases.
				$directory = self::normalise( (string) $queue_item );
				$offset    = 0;
			}

			$current = self::relative_path( $directory );
			if ( ( 'custom' === (string) $scan->scan_type && ! self::custom_path_allowed( $directory, $context ) ) || ! self::path_inside_root( $directory ) || is_link( $directory ) || self::skip_directory( $directory, (string) $scan->scan_type ) ) {
				++$context['directories_processed'];
				continue;
			}

			if ( self::excluded_directory( $current, $context ) ) {
				$context['directories_skipped'] = (int) ( $context['directories_skipped'] ?? 0 ) + 1;
				++$context['directories_processed'];
				continue;
			}
			$items = is_dir( $directory ) ? @scandir( $directory ) : false; // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
			if ( ! is_array( $items ) ) {
				self::record_coverage( $context, '' === $current ? '.' : $current, 'directory_unreadable', null, 0 );
				++$context['directories_processed'];
				continue;
			}

			$items = array_values( array_diff( $items, array( '.', '..' ) ) );
			$total_items = count( $items );
			if ( $offset >= $total_items ) {
				++$context['directories_processed'];
				continue;
			}

			$remaining = self::DISCOVERY_ENTRIES_BATCH - $entries_processed;
			$end = min( $total_items, $offset + $remaining );
			$file_rows = array();

			for ( $index = $offset; $index < $end; ++$index ) {
				$name = (string) $items[ $index ];
				++$entries_processed;
				$absolute = self::normalise( $directory . '/' . $name );
				if ( is_link( $absolute ) ) {
					continue;
				}

				if ( is_dir( $absolute ) ) {
					$relative_directory = self::relative_path( $absolute );
					$directory_rules = self::deduplicate_rules( self::sc_persistence_directory_rules( strtolower( $relative_directory ) ) );
					if ( ! empty( $directory_rules ) ) {
						$directory_mtime = @filemtime( $absolute ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
						self::add_finding(
							(int) $scan->id,
							self::aggregate_score( $directory_rules ),
							$relative_directory,
							'',
							0,
							false === $directory_mtime ? 0 : (int) $directory_mtime,
							$directory_rules,
							'',
							'not_used'
						);
					}
					$queue[] = array( 'path' => $absolute, 'offset' => 0 );
					continue;
				}

				if ( ! is_file( $absolute ) ) {
					continue;
				}
				$relative = self::relative_path( $absolute );
				$size = @filesize( $absolute ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
				$mtime = @filemtime( $absolute ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
				if ( ! self::should_queue_actual( $relative, (string) $scan->scan_type, false === $size ? 0 : (int) $size, false === $mtime ? 0 : (int) $mtime, $context ) ) {
					continue;
				}
				if ( self::excluded_file( $absolute, $relative, false === $size ? 0 : (int) $size, $context ) ) {
					$context['files_skipped'] = (int) ( $context['files_skipped'] ?? 0 ) + 1;
					continue;
				}
				$file_rows[] = array(
					'relative_path' => $relative,
					'source'        => self::source_for_actual( $relative, $context ),
					'scope'         => self::scope_for_actual( $relative, $context ),
				);
			}

			if ( ! self::enqueue_actual_files_batch( (int) $scan->id, $file_rows ) ) { self::fail( (int) $scan->id, __( 'File index could not be saved.', 'hard-guard-security' ) ); return; }

			if ( $end < $total_items ) {
				// Continue the same large directory on the next request. Keeping it at
				// the front prevents one huge folder from turning a single AJAX call
				// into an unbounded operation.
				array_unshift( $queue, array( 'path' => $directory, 'offset' => $end ) );
			} else {
				++$context['directories_processed'];
			}
		}

		$context['dir_queue'] = array_values( $queue );
		$count_raw = $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM %i WHERE scan_id = %d', self::scan_files_table(), (int) $scan->id ) );
		if ( null === $count_raw || ! empty( $wpdb->last_error ) ) { self::fail( (int) $scan->id, __( 'File index could not be counted.', 'hard-guard-security' ) ); return; }
		$count = (int) $count_raw;
		if ( $count >= self::MAX_FILES ) {
			$context['truncated'] = true;
			$context['dir_queue'] = array();
			$queue = array();
		}

		if ( empty( $queue ) ) {
			$total = $count;
			self::update_scan( (int) $scan->id, array( 'stage' => 'scan', 'total_files' => $total, 'context' => wp_json_encode( $context ), 'current_file' => __( 'Local file index completed', 'hard-guard-security' ) ) );
			return;
		}

		self::update_scan( (int) $scan->id, array( 'context' => wp_json_encode( $context ), 'current_file' => '' !== $current ? $current : __( 'Indexing WordPress files locally…', 'hard-guard-security' ) ) );
	}

	/** @param object $scan */
	private static function scan_batch( $scan ): void {
		global $wpdb;
		$rows = $wpdb->get_results( $wpdb->prepare( 'SELECT id, scan_id, path_hash, relative_path, expected_hash, checksum_source, scope, status, actual_hash FROM %i WHERE scan_id = %d AND status = \'pending\' ORDER BY id ASC LIMIT %d', self::scan_files_table(), (int) $scan->id, self::SCAN_FILES_BATCH ) );
		if ( ! is_array( $rows ) || ! empty( $wpdb->last_error ) ) { self::fail( (int) $scan->id, __( 'File queue could not be read. Scan incomplete.', 'hard-guard-security' ) ); return; }
		if ( empty( $rows ) ) {
			$context = self::decode_context( $scan );
			if ( ! empty( $context['database_scan']['enabled'] ) ) {
				self::update_scan( (int) $scan->id, array( 'stage' => 'database', 'current_file' => __( 'Preparing database malware scan…', 'hard-guard-security' ) ) );
			} elseif ( 'full' === (string) $scan->scan_type && WPGUARD_Settings::get( 'vulnerability_monitor_enabled' ) ) {
				self::update_scan( (int) $scan->id, array( 'stage' => 'vulnerabilities', 'current_file' => __( 'Checking installed software for known vulnerabilities…', 'hard-guard-security' ) ) );
			} else {
				self::finish( (int) $scan->id );
			}
			return;
		}
		$processed = 0;
		$current   = '';
		$context = self::decode_context( $scan );
		$started = microtime( true );
		foreach ( $rows as $row ) {
			$current = (string) $row->relative_path;
			self::scan_file_row( $scan, $row, $context );
			if ( ! empty( $context['large_file_state'] ) ) {
				$progress = $context['large_file_state'];
				$current .= ' — ' . size_format( (int) $progress['offset'], 2 ) . ' / ' . size_format( (int) $progress['size'], 2 );
				break; // Persist before another request; do not count a pending file twice.
			}
			++$processed;
			if ( microtime( true ) - $started >= 3.0 ) { break; }
		}
		if ( false === $wpdb->query( $wpdb->prepare( 'UPDATE %i SET processed_files = processed_files + %d, current_file = %s, context = %s WHERE id = %d AND status = %s', self::scans_table(), $processed, $current, wp_json_encode( $context ), (int) $scan->id, 'running' ) ) ) { self::fail( (int) $scan->id, __( 'File scan progress could not be saved.', 'hard-guard-security' ) ); }
	}

	/** @param object $scan
	 *  @param object $row
	 */
	private static function scan_file_row( $scan, $row, array &$context ): void {
		global $wpdb;
		$absolute = self::absolute_path( (string) $row->relative_path );
		clearstatcache( true, $absolute );
		if ( ( 'custom' === (string) $scan->scan_type && ! self::custom_path_allowed( $absolute, self::decode_context( $scan ) ) ) || ! is_file( $absolute ) || is_link( $absolute ) || ! self::path_inside_root( $absolute ) ) {
			// Missing Core files belong to Tools > File Integrity, not Scanner.
			unset( $context['large_file_state'] );
			self::record_coverage( $context, (string) $row->relative_path, 'missing', null, 0 );
			self::save_file_status( $row, 'missing', '' );
			return;
		}

		if ( ! is_readable( $absolute ) ) {
			// Permission/read failures belong to File Permissions Scan.
			unset( $context['large_file_state'] );
			self::record_coverage( $context, (string) $row->relative_path, 'unreadable', null, 0 );
			self::save_file_status( $row, 'unreadable', '' );
			return;
		}

		$size_raw = @filesize( $absolute ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
		if ( false === $size_raw ) { unset( $context['large_file_state'] ); self::record_coverage( $context, (string) $row->relative_path, 'unreadable', null, 0 ); self::save_file_status( $row, 'unreadable', '' ); return; }
		$size  = (int) $size_raw; // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
		$mtime = (int) @filemtime( $absolute ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
		$max_bytes = max( MB_IN_BYTES, (int) ( $context['max_bytes'] ?? 5 * MB_IN_BYTES ) );
		$relative = (string) $row->relative_path;
		$scannable = self::content_scannable( strtolower( $relative ), $size );
		$reason = '';
		if ( $scannable && $size > $max_bytes ) { $reason = 'size_limit'; }
		elseif ( $scannable && $size > self::content_memory_budget( self::is_code_extension( $relative ) ) ) { $reason = 'memory_limit'; }
		$state = (array) ( $context['large_file_state'] ?? array() );
		$resuming = ! empty( $state ) && (int) ( $state['row_id'] ?? 0 ) === (int) $row->id;
		if ( ! empty( $state ) && ! $resuming ) { throw new RuntimeException( __( 'Large-file scan checkpoint does not match the pending queue.', 'hard-guard-security' ) ); }
		$stream = $resuming || ( '' !== $reason && self::resumable_text_path( $relative ) );
		$hash_allowed = ! $stream && $size <= max( self::PARTIAL_READ_LIMIT, $max_bytes );
		$hash = $hash_allowed ? @hash_file( 'sha256', $absolute ) : false; // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
		$hash = is_string( $hash ) ? $hash : '';
		if ( $stream ) {
			if ( ! $resuming ) { $state = array( 'row_id' => (int) $row->id, 'reason' => $reason ); }
			$partial = self::resume_large_file( $absolute, $relative, $size, $max_bytes, $state );
			if ( ! $partial['done'] ) { $context['large_file_state'] = $partial['state']; return; }
			unset( $context['large_file_state'] );
			$hash = $partial['hash'];
		}
		$rules = array();
		$checksum_status = '' !== (string) $row->expected_hash ? 'allowlisted' : 'not_used';

		/*
		 * Core hashes are deliberately not compared here. File Integrity already
		 * reports modified/missing Core files. The manifest only identifies an
		 * extra executable file placed in a Core directory.
		 */
		if ( 'core_extra' === (string) $row->scope && self::is_executable_path( (string) $row->relative_path ) ) {
			$rules[] = array(
				'code'  => 'unexpected_executable_core_file',
				'label' => __( 'Unexpected executable file in a WordPress core directory.', 'hard-guard-security' ),
				'score' => 90,
			);
			$checksum_status = 'unexpected';
		}

		$relative_lower = strtolower( (string) $row->relative_path );
		$rules = array_merge( $rules, self::sc_persistence_location_rules( $relative_lower ) );
		if ( self::is_upload_path( $relative_lower ) && self::is_executable_path( $relative_lower ) ) {
			$rules[] = array( 'code' => 'php_in_uploads', 'label' => __( 'Executable PHP-like file in the uploads directory.', 'hard-guard-security' ), 'score' => 95 );
		}
		if ( self::is_double_extension( $relative_lower ) ) {
			$rules[] = array( 'code' => 'double_extension', 'label' => __( 'File uses a media/document extension followed by an executable PHP extension.', 'hard-guard-security' ), 'score' => 90 );
		}

		$excerpt = '';
		$line = 0;
		$file_status = $scannable ? 'scanned' : 'metadata_only';
		$analysed_bytes = 0;
		if ( $stream ) {
			$file_status = 'content_limited';
			$reason = $partial['reason'];
			$analysed_bytes = $partial['bytes'];
			$rules = array_merge( $rules, $partial['rules'] );
			$line = $partial['line'];
			// Never persist raw excerpts from partial lexical contexts.
			if ( ! empty( $partial['rules'] ) ) { $excerpt = __( '[Excerpt omitted: windowed analysis requires manual review.]', 'hard-guard-security' ); }
		} elseif ( $scannable && '' !== $reason ) {
			$file_status = 'content_limited';

		} elseif ( $scannable ) {
			$content = @file_get_contents( $absolute, false, null, 0, min( $max_bytes, $size ) + 1 ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
			if ( is_string( $content ) && strlen( $content ) <= $max_bytes && strlen( $content ) === $size ) {
				$analysed_bytes = strlen( $content );
				$analysis = self::analyse_content( $content, (string) $row->relative_path );
				$rules = array_merge( $rules, $analysis['rules'] );
				$rules = array_merge( $rules, self::linked_backdoor_loader_rules( $content, $absolute, $analysis['rules'], 'custom' === (string) $scan->scan_type ? $context : null ) );
				// Only reclassify a location-only finding after the complete content analysis.
				$rules = self::contextual_location_rules( $rules, $content, (string) $row->relative_path );
				$excerpt = $analysis['excerpt'];
				$line = $analysis['line'];
				if ( self::is_htaccess_path( $relative_lower ) && ( WPGUARD_Settings::get( 'suspicious_htaccess_scanner' ) || self::is_upload_path( $relative_lower ) ) && class_exists( 'WPGUARD_Server_Rules_Guard', false ) ) {
					$htaccess_analysis = WPGUARD_Server_Rules_Guard::analyse_htaccess_content( $content, (string) $row->relative_path );
					$rules = array_merge( $rules, $htaccess_analysis['rules'] );
					if ( ! empty( $htaccess_analysis['rules'] ) ) {
						$excerpt = (string) $htaccess_analysis['excerpt'];
						$line = (int) $htaccess_analysis['line'];
					}
				}
			} else { $file_status = 'content_limited'; $reason = 'read_failed'; }
		}
		// Do not describe a changing file or failed hash as fully checked.
		clearstatcache( true, $absolute );
		if ( @filesize( $absolute ) !== $size || (int) @filemtime( $absolute ) !== $mtime ) { $file_status = 'content_limited'; $reason = 'file_changed'; $hash = ''; }
		elseif ( '' === $hash && 'content_limited' !== $file_status ) { $file_status = 'content_limited'; $reason = $hash_allowed ? 'read_failed' : 'hash_limit'; }
		if ( 'content_limited' === $file_status ) {
			if ( self::is_executable_path( $relative ) && ( $analysed_bytes < $size || '' === $hash ) ) { $rules[] = array( 'code' => 'executable_content_not_fully_examined', 'label' => __( 'Executable file content was not fully examined. Review its source and integrity manually.', 'hard-guard-security' ), 'score' => 50 ); }
			if ( $size > $max_bytes && $scannable ) { $context['oversize_files'] = (int) ( $context['oversize_files'] ?? 0 ) + 1; }
			self::record_coverage( $context, (string) $row->relative_path, $reason, $size, $analysed_bytes );
			$file_status = self::limited_file_status( $reason, $analysed_bytes, $size, $hash );
		}

		$rules = self::deduplicate_rules( $rules );
		if ( ! empty( $rules ) ) {
			$score = self::aggregate_score( $rules );
			self::add_finding( (int) $scan->id, $score, (string) $row->relative_path, $hash, $size, $mtime, $rules, $excerpt, $checksum_status, $line );
		}
		self::save_file_status( $row, $file_status, $hash );
	}

	private static function save_file_status( $row, string $status, string $hash ): void {
		global $wpdb;
		if ( false === $wpdb->update( self::scan_files_table(), array( 'status' => $status, 'actual_hash' => $hash ), array( 'id' => (int) $row->id ) ) ) {
			throw new RuntimeException( __( 'File scan result could not be saved.', 'hard-guard-security' ) );
		}
	}

	/** Store bounded, root-relative examples and exact counters (not malware findings). */
	private static function record_coverage( array &$context, string $path, string $reason, ?int $size, int $bytes ): void {
		$context['coverage_counts'][ $reason ] = (int) ( $context['coverage_counts'][ $reason ] ?? 0 ) + 1;
		if ( count( (array) ( $context['coverage_details'] ?? array() ) ) < self::COVERAGE_DETAIL_LIMIT ) {
			$context['coverage_details'][] = array( 'path' => $path, 'reason' => $reason, 'size' => $size, 'bytes' => $bytes );
		}
	}

	/** Conservative headroom for tokenization, regexes and the live WP process. */
	private static function content_memory_budget( bool $php = false ): int {
		$raw = trim( (string) ini_get( 'memory_limit' ) );
		if ( '-1' === $raw ) { return 50 * MB_IN_BYTES; }
		$limit = (int) $raw;
		$unit = strtolower( substr( $raw, -1 ) );
		if ( 'g' === $unit ) { $limit *= 1024 * 1024 * 1024; }
		elseif ( 'm' === $unit ) { $limit *= 1024 * 1024; }
		elseif ( 'k' === $unit ) { $limit *= 1024; }
		return max( 0, (int) floor( ( $limit - memory_get_usage( true ) - 16 * MB_IN_BYTES ) / ( $php ? 64 : 12 ) ) );
	}

	/** Text only: never window binary containers. */
	private static function resumable_text_path( string $relative ): bool {
		$ext = strtolower( pathinfo( $relative, PATHINFO_EXTENSION ) );
		return 'phar' !== $ext && ( self::is_code_extension( $relative ) || in_array( $ext, array( 'js', 'mjs', 'cjs', 'html', 'htm', 'svg' ), true ) );
	}

	private static function stream_identity( array $stat ): array {
		return array_map( 'intval', array( $stat['dev'], $stat['ino'], $stat['size'], $stat['mtime'], $stat['ctime'], $stat['mode'] ) );
	}

	/** A resumable, bounded analysis. Persist only offsets, digests and rule labels, never source bytes. */
	private static function resume_large_file( string $absolute, string $relative, int $size, int $max_bytes, array $state ): array {
		$result = array( 'done' => true, 'state' => array(), 'hash' => '', 'rules' => (array) ( $state['rules'] ?? array() ), 'line' => (int) ( $state['line'] ?? 0 ), 'bytes' => (int) ( $state['offset'] ?? 0 ), 'reason' => 'read_failed' );
		$handle = @fopen( $absolute, 'rb' ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen,WordPress.PHP.NoSilencedErrors.Discouraged
		if ( ! is_resource( $handle ) ) { return $result; }
		$started = microtime( true );
		try {
			$stat = fstat( $handle );
			clearstatcache( true, $absolute );
			$path_stat = @lstat( $absolute ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
			if ( ! $stat || ! $path_stat || ( $stat['mode'] & 0170000 ) !== 0100000 || self::stream_identity( $stat ) !== self::stream_identity( $path_stat ) || (int) $stat['size'] !== $size ) { $result['reason'] = 'file_changed'; return $result; }
			$identity = self::stream_identity( $stat );
			if ( isset( $state['identity'] ) && $state['identity'] !== $identity ) { $result['reason'] = 'file_changed'; return $result; }
			$state['identity'] = $identity;
			$state['size'] = $size;
			$state['offset'] = $result['bytes'];
			$state['lines'] = (int) ( $state['lines'] ?? 0 );
			$state['segments'] = (array) ( $state['segments'] ?? array() );
			$state['rules'] = $result['rules'];
			$state['line'] = $result['line'];
			$php = self::is_code_extension( $relative );
			$budget = min( $size, self::RESUMABLE_FILE_LIMIT );
			$step_start = $state['offset'];
			while ( $state['offset'] < $budget && count( $state['segments'] ) < self::RESUMABLE_MAX_SEGMENTS && $state['offset'] - $step_start < self::RESUMABLE_STEP_BYTES && microtime( true ) - $started < 2.0 ) {
				$memory_window = self::content_memory_budget( $php );
				// PHP tokens can cost many times their source size; preserve extra headroom.
				if ( $php ) { $memory_window = min( 262144, (int) floor( $memory_window / 3 ) ); }
				$window = min( self::PARTIAL_WINDOW_MAX, $max_bytes, $memory_window );
				if ( $window < 65536 ) { $result['reason'] = 'memory_limit'; return $result; }
				$offset = $state['offset'];
				$overlap = min( $offset, self::PARTIAL_OVERLAP, (int) floor( $window / 4 ) );
				$length = min( $window - $overlap, $budget - $offset, self::RESUMABLE_STEP_BYTES - ( $offset - $step_start ) );
				if ( 0 !== fseek( $handle, $offset - $overlap ) ) { return $result; }
				$content = fread( $handle, $length + $overlap ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread
				if ( ! is_string( $content ) || strlen( $content ) !== $length + $overlap ) { return $result; }
				$analysis = self::analyse_content( $content, $relative );
				// Keep a conservative additional PHP view for windows without an opening tag.
				// This is not a complete lexical parser; findings from partial context require review.
				if ( $php && $offset > 0 && ! preg_match( '/<\?(?:php\b|=)/i', $content ) ) {
					$extra = self::analyse_content( '<?php ' . $content, $relative );
					if ( empty( $analysis['rules'] ) && ! empty( $extra['rules'] ) ) { $analysis['line'] = $extra['line']; }
					$analysis['rules'] = self::deduplicate_rules( array_merge( $analysis['rules'], $extra['rules'] ) );
					unset( $extra );
				}
				if ( ! empty( $analysis['rules'] ) ) {
					$state['rules'] = self::deduplicate_rules( array_merge( $state['rules'], $analysis['rules'] ) );
					if ( ! $state['line'] ) { $state['line'] = max( 1, $state['lines'] - ( $overlap ? substr_count( $content, "\n", 0, $overlap ) : 0 ) + max( 1, (int) $analysis['line'] ) ); }
				}
				$unique = substr( $content, $overlap );
				$state['segments'][] = array( $length, hash( 'sha256', $unique ) );
				$state['lines'] += substr_count( $unique, "\n" );
				$state['offset'] += $length;
				$result['bytes'] = $state['offset']; $result['rules'] = $state['rules']; $result['line'] = $state['line'];
				unset( $content, $unique, $analysis );
			}
			clearstatcache( true, $absolute );
			$after = @lstat( $absolute ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
			$after_handle = fstat( $handle );
			if ( ! $after || ! $after_handle || self::stream_identity( $after ) !== $identity || self::stream_identity( $after_handle ) !== $identity ) { $result['reason'] = 'file_changed'; return $result; }
			if ( $state['offset'] < $budget && count( $state['segments'] ) < self::RESUMABLE_MAX_SEGMENTS ) {
				if ( $state['offset'] === $step_start ) { $result['reason'] = 'stream_budget'; return $result; }
				$result['done'] = false; $result['state'] = $state; return $result;
			}
			if ( $state['offset'] < $size ) { $result['reason'] = 'stream_budget'; return $result; }
			// PHP HashContext cannot be serialized between requests. Perform one bounded
			// streaming verification pass, checking every segment against the analysed bytes.
			// Defer this pass to a separate cycle rather than stacking it on a slow analysis.
			if ( $step_start !== $size ) { $result['done'] = false; $result['state'] = $state; return $result; }
			if ( 0 !== fseek( $handle, 0 ) ) { return $result; }
			$hash = hash_init( 'sha256' );
			foreach ( $state['segments'] as $segment ) {
				if ( microtime( true ) - $started >= 2.0 ) { $result['reason'] = 'hash_limit'; return $result; }
				if ( self::content_memory_budget() < (int) $segment[0] ) { $result['reason'] = 'memory_limit'; return $result; }
				$bytes = fread( $handle, (int) $segment[0] ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread
				if ( ! is_string( $bytes ) || strlen( $bytes ) !== (int) $segment[0] ) { return $result; }
				if ( ! hash_equals( (string) $segment[1], hash( 'sha256', $bytes ) ) ) { $result['reason'] = 'file_changed'; return $result; }
				hash_update( $hash, $bytes ); unset( $bytes );
			}
			clearstatcache( true, $absolute );
			$after = @lstat( $absolute ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
			$after_handle = fstat( $handle );
			if ( ! $after || ! $after_handle || self::stream_identity( $after ) !== $identity || self::stream_identity( $after_handle ) !== $identity ) { $result['reason'] = 'file_changed'; return $result; }
			$result['hash'] = hash_final( $hash );
			$result['reason'] = 'windowed_complete'; // All bytes examined, not all whole-file context.
			return $result;
		} finally { fclose( $handle ); } // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
	}

	/**
	 * Reclassify only a sole location finding, never suppress content findings.
	 * Installed plugin files are supporting context, not a trust or integrity proof.
	 * Unreadable/oversized files never reach this method.
	 *
	 * @param array<int,array<string,mixed>> $rules Existing location and content findings.
	 * @return array<int,array<string,mixed>>
	 */
	private static function contextual_location_rules( array $rules, string $content, string $relative_path ): array {
		if ( 1 !== count( $rules ) ) {
			return $rules;
		}
		$relative = self::clean_relative( $relative_path );
		$code = (string) ( $rules[0]['code'] ?? '' );
		if ( 'php_in_uploads' === $code ) {
			// A complete, inert directory index is not a malware finding. Other
			// content/location indicators above must still be retained.
			if ( 'index.php' === basename( $relative ) && self::is_upload_path( strtolower( $relative ) ) && self::is_safe_directory_index( $content ) ) {
				return array();
			}
			$uploads = wp_get_upload_dir();
			$base = empty( $uploads['basedir'] ) ? '' : self::relative_path( (string) $uploads['basedir'] );
			if ( '' === $base || self::is_absolute_filesystem_path( $base ) || dirname( $relative ) !== trailingslashit( $base ) . 'sucuri' ) {
				return $rules;
			}
			$names = array( 'auditlogs', 'auditqueue', 'failedlogins', 'hookdata', 'ignorescanning', 'integrity', 'lastlogins', 'plugindata', 'settings', 'sitecheck', 'trustip', 'vulnerabilities' );
			if ( ! in_array( basename( $relative ), array_map( static function ( $name ) { return 'sucuri-' . $name . '.php'; }, $names ), true )
				|| ! self::is_sucuri_data_file( $content, basename( $relative ) )
				|| ! self::context_plugin_present( array( 'sucuri-scanner/sucuri.php' ), 'Sucuri Security' ) ) {
				return $rules;
			}
			return array( array(
				'code' => 'context_sucuri_data_file',
				'label' => __( 'Recognized Sucuri protected data file; no other scanner indicators detected. This is not an integrity verification.', 'hard-guard-security' ),
				'score' => 5,
			) );
		}
		// Really Simple Security can leave an inert marker after retiring its header file.
		// Match the complete content, not just its name or a comment prefix. This
		// marker is non-executable even if the originating plugin was uninstalled.
		if ( 'unexpected_php_wp_content_root' === $code && 'wp-content/advanced-headers.php' === $relative
			&& self::is_retired_security_header_file( $content ) ) {
			return array( array(
				'code' => 'context_retired_security_headers',
				'label' => __( 'Recognized retired security-header placeholder containing only comments. No executable statements detected.', 'hard-guard-security' ),
				'score' => 5,
			) );
		}
		if ( 'unexpected_php_wp_content_root' === $code && 'wp-content/advanced-headers.php' === $relative
			&& self::is_static_security_header_file( $content )
			&& self::context_plugin_present( array( 'really-simple-ssl/rlrsssl-really-simple-ssl.php', 'really-simple-ssl-pro/really-simple-ssl-pro.php', 'really-simple-ssl-pro/really-simple-ssl-pro-multisite.php', 'really-simple-ssl-pro/rlrsssl-really-simple-ssl-pro.php' ), 'Really Simple' ) ) {
			return array( array(
				'code' => 'context_static_security_headers',
				'label' => __( 'Recognized static security-header configuration associated with Really Simple Security; no other scanner indicators detected. Review header values separately.', 'hard-guard-security' ),
				'score' => 5,
			) );
		}
		return $rules;
	}

	/** Match only complete known harmless directory-index contents, never a prefix. */
	private static function is_safe_directory_index( string $content ): bool {
		if ( strlen( $content ) > 512 ) {
			return false;
		}
		// Accept common line endings and trailing ASCII whitespace only. Do not
		// strip PHP tags, arbitrary comments, binary bytes or executable statements.
		$normalised = rtrim( str_replace( "\r\n", "\n", $content ), " \t\r\n" );
		return in_array( $normalised, array(
			'',
			'<?php',
			"<?php\n// Silence is golden.",
			'<?php // Silence is golden.',
			"<?php\nheader( \$_SERVER['SERVER_PROTOCOL'] . ' 404 Not Found' );\nheader( 'Status: 404 Not Found' );",
		), true );
	}

	/** Recognize only the complete, inert retired header-file marker. */
	private static function is_retired_security_header_file( string $content ): bool {
		return 1 === preg_match( '/\A<\?php\r?\n\/\/ This file was created by Really Simple Security\r?\n\/\/ It is no longer used and safe to delete(?:\r?\n)?\z/D', $content );
	}

	/** Check installed plugin metadata without including or executing its code. */
	private static function context_plugin_present( array $paths, string $name_prefix ): bool {
		if ( ! defined( 'WP_PLUGIN_DIR' ) || ! function_exists( 'get_file_data' ) ) {
			return false;
		}
		foreach ( $paths as $path ) {
			$file = trailingslashit( WP_PLUGIN_DIR ) . $path;
			if ( ! is_file( $file ) || ! is_readable( $file ) || is_link( $file ) ) {
				continue;
			}
			$headers = get_file_data( $file, array( 'Name' => 'Plugin Name' ) );
			if ( 0 === strpos( (string) ( $headers['Name'] ?? '' ), $name_prefix ) ) {
				return true;
			}
		}
		return false;
	}

	/** Validate Sucuri's legacy guard or its documented cache metadata and JSON records. */
	private static function is_sucuri_data_file( string $content, string $basename ): bool {
		$metadata = false;
		if ( preg_match( '/\A<\?php[ \t]+exit[ \t]*\([ \t]*0[ \t]*\)[ \t]*;[ \t]*\?>/D', $content, $match ) ) {
			// Legacy protected data, including the last-login log.
		} elseif ( preg_match( '/\A<\?php\r?\n\/\/ datastore=([a-z]+);\r?\n\/\/ created_on=[0-9]{1,12};\r?\n\/\/ updated_on=[0-9]{1,12};\r?\nexit\(0\);\r?\n\?>\r?\n/D', $content, $match ) && 'sucuri-' . $match[1] . '.php' === $basename ) {
			$metadata = true;
		} else {
			return false;
		}
		$data = substr( $content, strlen( $match[0] ) );
		// Preserve the existing conservative content checks; never ignore executable markup.
		if ( false !== strpos( $data, '<?' ) || preg_match( '/[\x00-\x08\x0B\x0C\x0E-\x1F]|<\s*(?:script|iframe)\b/i', $data ) ) {
			return false;
		}
		if ( $metadata ) {
			// Cache entries use an alphanumeric/underscore key followed by JSON, one per line.
			// No deserialization or execution; only validate the record grammar.
			foreach ( explode( "\n", $data ) as $line ) {
				$line = trim( $line );
				if ( '' === $line ) {
					continue;
				}
				$separator = strpos( $line, ':' );
				if ( false === $separator || ! preg_match( '/\A[A-Za-z0-9_]+\z/D', substr( $line, 0, $separator ) ) ) {
					return false;
				}
				json_decode( substr( $line, $separator + 1 ), true, 128 );
				if ( JSON_ERROR_NONE !== json_last_error() ) {
					return false;
				}
			}
		}
		return true;
	}

	/**
	 * A deliberately narrow grammar: literal security header calls only, with an
	 * optional headers_sent guard. Anything more complex remains review-worthy.
	 * No PHP execution, interpolation, variable reads, or general function calls.
	 */
	private static function is_static_security_header_file( string $content ): bool {
		if ( strlen( $content ) > 64 * 1024 || 0 !== strpos( $content, '<?php' ) ) {
			return false;
		}
		try {
			$tokens = token_get_all( $content, TOKEN_PARSE );
		} catch ( Throwable $exception ) {
			return false;
		}
		$parts = array();
		foreach ( $tokens as $token ) {
			if ( is_array( $token ) && in_array( $token[0], array( T_WHITESPACE, T_COMMENT, T_DOC_COMMENT, T_OPEN_TAG ), true ) ) {
				continue;
			}
			if ( is_array( $token ) && T_CLOSE_TAG === $token[0] ) {
				$parts[] = '?>';
				continue;
			}
			$parts[] = is_array( $token ) ? $token[1] : $token;
		}
		if ( '?>' === end( $parts ) ) {
			array_pop( $parts );
		}
		// An optional single guard around all header calls.
		if ( array( 'if', '(', '!', 'headers_sent', '(', ')', ')', '{' ) === array_slice( $parts, 0, 8 ) ) {
			if ( '}' !== end( $parts ) ) { return false; }
			$parts = array_slice( $parts, 8, -1 );
		}
		$names = array( 'strict-transport-security', 'content-security-policy', 'content-security-policy-report-only', 'x-content-type-options', 'x-frame-options', 'x-xss-protection', 'referrer-policy', 'permissions-policy', 'cross-origin-opener-policy', 'cross-origin-resource-policy', 'cross-origin-embedder-policy', 'x-permitted-cross-domain-policies', 'x-download-options', 'x-dns-prefetch-control', 'expect-ct' );
		$count = count( $parts );
		if ( 0 === $count ) { return false; }
		for ( $i = 0; $i < $count; ) {
			if ( 'header' !== ( $parts[$i++] ?? '' ) || '(' !== ( $parts[$i++] ?? '' ) ) { return false; }
			$literal = $parts[$i++] ?? '';
			// Reject escapes, interpolation, nonliteral arguments and control characters.
			if ( strlen( $literal ) < 3 || ! in_array( $literal[0], array( "'", '"' ), true ) || substr( $literal, -1 ) !== $literal[0] ) { return false; }
			$value = substr( $literal, 1, -1 );
			if ( false !== strpos( $value, $literal[0] ) || false !== strpos( $value, '\\' ) || false !== strpos( $value, '$' ) || preg_match( '/[\x00-\x1F\x7F]/', $value )
				|| ! preg_match( '/\A([A-Za-z-]+):[ \t]*\S.*\z/D', $value, $match ) || ! in_array( strtolower( $match[1] ), $names, true ) ) { return false; }
			if ( ',' === ( $parts[$i] ?? '' ) ) {
				++$i;
				if ( ! in_array( $parts[$i++] ?? '', array( 'true', 'false' ), true ) ) { return false; }
			}
			if ( ')' !== ( $parts[$i++] ?? '' ) || ';' !== ( $parts[$i++] ?? '' ) ) { return false; }
		}
		return true;
	}

	/**
	 * Correlate a loader with a sibling executable backdoor without executing it.
	 * Only already-identified executable loaders are followed; filenames are
	 * tightly constrained and the target must be a readable regular sibling file.
	 *
	 * @param array<int,array<string,mixed>> $source_rules
	 * @return array<int,array<string,mixed>>
	 */
	private static function linked_backdoor_loader_rules( string $source, string $absolute, array $source_rules, ?array $custom_context = null ): array {
		if ( ! preg_match( '~\b(?:include|require)(?:_once)?\b~i', $source ) ) { return array(); }
		$view = WPGUARD_Behavioural_Heuristics::php_executable_view( $source );
		
		$legacy = false;
		$review = false;
		foreach ( $source_rules as $rule ) {
			$legacy = $legacy || 'unusual_wordpress_php_loader' === ( $rule['code'] ?? '' );
			$review = $review || (int) ( $rule['score'] ?? 0 ) >= 50;
		}
		if ( ! $review ) { return array(); }
		$root = WPGUARD_Filesystem::wordpress_root_dir();
		if ( '' === $root || false === realpath( $root ) ) { return array(); }
		$pattern = <<<'REGEX'
~\b(?:include|require)(?:_once)?\s*\(?\s*(?:__DIR__|dirname\s*\(\s*__FILE__\s*\))\s*\.\s*(['"])/([a-zA-Z0-9_.-]{1,100}\.php)\1\s*\)?\s*;~i
REGEX;
		if ( $legacy ) {
			// Preserve the original randomly named sibling-loader case, but not arbitrary path strings.
			$pattern = <<<'REGEX'
~\b(?:include|require)(?:_once)?\s*\(?\s*(?:(?:__DIR__|dirname\s*\(\s*__FILE__\s*\))\s*\.\s*)?(['"])/?(wp-[a-f0-9]{5,16}\.php)\1\s*\)?\s*;~i
REGEX;
		}
		$cursor = 0;
		$seen = array();
		for ( $i = 0; $i < 8 && preg_match( $pattern, $source, $match, PREG_OFFSET_CAPTURE, $cursor ); ++$i ) {
			$start = (int) $match[0][1];
			$cursor = $start + strlen( $match[0][0] );
			if ( ' ' === ( $view[$start] ?? ' ' ) ) { continue; }
			$filename = $match[2][0];
			$target = dirname( $absolute ) . '/' . $filename;
			if ( isset( $seen[$target] ) || is_link( $target ) || ! is_file( $target ) || ! is_readable( $target ) ) { continue; }
			$seen[$target] = true;
			$real = realpath( $target );
			if ( false === $real || $real === realpath( $absolute ) || ! self::custom_real_path_inside( $target, $root ) || self::is_quarantine_path( self::relative_path( $real ) ) || ( null !== $custom_context && ! self::custom_path_allowed( $real, $custom_context ) ) ) { continue; }
			$size = @filesize( $real ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
			if ( false === $size || $size > 512 * 1024 ) { continue; }
			$body = @file_get_contents( $real, false, null, 0, 512 * 1024 + 1 ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
			if ( ! is_string( $body ) || strlen( $body ) > 512 * 1024 ) { continue; }
			$result = WPGUARD_Behavioural_Heuristics::analyse( $body, $filename );
			foreach ( $result['rules'] as $rule ) {
				if ( (int) ( $rule['score'] ?? 0 ) >= 100 ) {
					return array( array( 'code' => 'loader_references_detected_backdoor', 'label' => __( 'This PHP loader references a sibling file with high-scoring backdoor indicators. Review both files.', 'hard-guard-security' ), 'score' => $legacy ? 110 : 90 ) );
				}
			}
		}
		return array();
	}

	/** @return array{rules:array<int,array<string,mixed>>,excerpt:string,line:int} */
	private static function analyse_content( string $content, string $relative_path ): array {
		$rules = array();
		$first_offset = null;
		$relative_lower = strtolower( $relative_path );
		$extension = strtolower( pathinfo( $relative_lower, PATHINFO_EXTENSION ) );
		$is_php_code = self::is_code_extension( $relative_lower ) || ( in_array( $extension, array( '', 'bak', 'tmp', 'dat', 'old', 'html', 'htm', 'svg' ), true ) && preg_match( '/<\?php(?:\s|$)|<\?=/i', $content ) );
		$js_standalone = in_array( $extension, array( 'js', 'mjs', 'cjs' ), true );
		$signature_content = $is_php_code ? self::php_without_comments( $content ) : $content;

		// Additional WordPress-specific, read-only persistence heuristics.
		if ( $is_php_code ) {
			$behaviour = WPGUARD_Behavioural_Heuristics::analyse( $content, $relative_path );
			$rules = array_merge( $rules, $behaviour['rules'] );
			if ( null !== $behaviour['offset'] ) {
				$first_offset = (int) $behaviour['offset'];
			}
		}


		/*
		 * Content-level persistence signatures must evaluate executable/configuration
		 * content, not documentation. For PHP-capable files comments are blanked while
		 * preserving byte offsets and line breaks, so a word or code example in a
		 * comment cannot become a High/Critical malware finding.
		 */
		if ( $is_php_code || in_array( strtolower( basename( $relative_lower ) ), array( '.htaccess', '.user.ini', 'php.ini' ), true ) ) {
			self::analyse_sc_persistence_content( $signature_content, $relative_lower, $rules, $first_offset );
		}
		if ( $js_standalone || $is_php_code || in_array( $extension, array( 'html', 'htm', 'svg' ), true ) ) {
			$javascript = WPGUARD_Behavioural_Heuristics::analyse_javascript( $content, $js_standalone );
			$rules = array_merge( $rules, $javascript['rules'] );
			if ( null !== $javascript['offset'] ) { $first_offset = self::earlier_offset( $first_offset, $javascript['offset'] ); }
		}

		if ( $is_php_code || in_array( $extension, array( 'html', 'htm', 'svg' ), true ) ) {
			$markup = WPGUARD_Behavioural_Heuristics::analyse_markup( $content, $is_php_code );
			$rules = array_merge( $rules, $markup['rules'] );
			if ( null !== $markup['offset'] ) { $first_offset = self::earlier_offset( $first_offset, $markup['offset'] ); }
		}

		/*
		 * Detect concealed WordPress plugins. JavaScript is analysed separately above.
		 */
		if ( $is_php_code ) {
			self::analyse_hidden_plugin( $signature_content, $content, $rules, $first_offset );
		}

		/*
		 * Run executable-code signatures only for PHP-capable files. Searching
		 * raw logs, documentation, JSON or text assets previously caused code
		 * examples to be reported as malware.
		 */
		if ( $is_php_code ) {
			$code_view = self::php_code_view( $content );
			$patterns = array(
				array(
					'code'    => 'decoder_execution_chain',
					'label'   => __( 'Decoded or decompressed data is passed directly to eval() or assert().', 'hard-guard-security' ),
					'score'   => 100,
					'pattern' => '/\b(?:eval|assert)\s*\(\s*+(?:@\s*+)?(?:base64_decode|gzinflate|gzuncompress|str_rot13)\s*\(/i',
				),
				array(
					'code'    => 'indirect_decoder_execution',
					'label'   => __( 'Decoded or decompressed data is stored and then executed dynamically.', 'hard-guard-security' ),
					'score'   => 100,
					'pattern' => '/(\$[A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?:base64_decode|gzinflate|gzuncompress|str_rot13)\s*\([^;]{0,1200};(?:(?!\1\s*=).){0,1800}\b(?:eval|assert)\s*\(\s*\1\s*\)/is',
				),
				array(
					'code'    => 'request_command_execution',
					'label'   => __( 'Operating-system command execution appears to use request-controlled data.', 'hard-guard-security' ),
					'score'   => 100,
					'pattern' => '/\b(?:shell_exec|system|passthru|exec|popen|proc_open)\s*\([^;]{0,700}\$_(?:GET|POST|REQUEST|COOKIE|FILES)/is',
				),
				array(
					'code'    => 'variable_request_function',
					'label'   => __( 'A function name appears to be taken from request data and then executed.', 'hard-guard-security' ),
					'score'   => 100,
					'pattern' => '/(\$[A-Za-z_][A-Za-z0-9_]*)\s*=\s*\$_(?:GET|POST|REQUEST|COOKIE)[^;]{0,500};(?:(?!\1\s*=).){0,900}\1\s*\(/is',
				),
				array(
					'code'    => 'request_callback_execution',
					'label'   => __( 'Request data appears to select a callback executed through call_user_func().', 'hard-guard-security' ),
					'score'   => 100,
					'pattern' => '/\bcall_user_func(?:_array)?\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE)/is',
				),
				array(
					'code'    => 'request_code_evaluation',
					'label'   => __( 'Request-controlled data appears to be evaluated as PHP code.', 'hard-guard-security' ),
					'score'   => 100,
					'pattern' => '/\b(?:eval|assert)\s*\([^;]{0,700}\$_(?:GET|POST|REQUEST|COOKIE)/is',
				),
			);

			foreach ( $patterns as $rule ) {
				if ( preg_match( $rule['pattern'], $code_view, $match, PREG_OFFSET_CAPTURE ) ) {
					$rules[] = array( 'code' => $rule['code'], 'label' => $rule['label'], 'score' => $rule['score'] );
					if ( null === $first_offset ) {
						$first_offset = (int) $match[0][1];
					}
				}
			}

			$request_include_offset = self::request_dynamic_include_offset( $content );
			if ( false !== $request_include_offset ) {
				$rules[] = array(
					'code'  => 'request_dynamic_include',
					'label' => __( 'Request-controlled data appears in an include or require expression.', 'hard-guard-security' ),
					'score' => 100,
				);
				if ( null === $first_offset ) {
					$first_offset = $request_include_offset;
				}
			}
		}

		/*
		 * A PHP marker hidden in a static/media file is a strong signal. Limit
		 * this to extensions where PHP examples are not normal content.
		 */
		if ( ! self::is_code_extension( $relative_lower ) && self::hidden_php_target( $relative_lower ) && false !== ( $hidden_offset = self::hidden_php_offset( $content, $relative_lower ) ) ) {
			$rules[] = array( 'code' => 'php_hidden_in_static_file', 'label' => __( 'PHP code marker found inside a static or media file.', 'hard-guard-security' ), 'score' => 95 );
			if ( null === $first_offset ) {
				$first_offset = $hidden_offset;
			}
		}
		// Ambiguous short markers inside validated raster payload are not standalone findings.

		/*
		 * When a high-confidence executable signature exists only inside a PHP
		 * comment, keep it out of malware severity scoring. A single informational
		 * note is allowed so administrators can understand why a suspicious-looking
		 * code sample or IOC reference was not treated as executable malware.
		 */
		if ( $is_php_code && empty( $rules ) ) {
			self::analyse_php_comment_only_signatures( $content, $rules, $first_offset );
		}

		$first_offset = null === $first_offset ? 0 : (int) $first_offset;
		$line = 1 + substr_count( substr( $content, 0, $first_offset ), "\n" );
		$excerpt = empty( $rules ) ? '' : ( self::image_extension( $relative_lower ) ? '[Binary image excerpt omitted.]' : self::safe_excerpt( $content, $first_offset, $relative_path ) );
		return array( 'rules' => self::deduplicate_rules( $rules ), 'excerpt' => $excerpt, 'line' => $line );
	}

	/**
	 * File/path indicators for the SC self-healing WordPress malware family.
	 * Published filenames are treated as strong IOCs, while generic patterns are
	 * deliberately scored lower because the family can randomize names.
	 *
	 * @return array<int,array<string,mixed>>
	 */
	private static function sc_persistence_location_rules( string $relative_lower ): array {
		$relative_lower = strtolower( self::clean_relative( $relative_lower ) );
		$rules = array();

		if ( 'wp-includes/wp-vcd.php' === $relative_lower ) {
			$rules[] = array( 'code' => 'wp_vcd_observed_core_path', 'label' => __( 'File matches a historically reported WP-VCD path. Verify its contents and provenance.', 'hard-guard-security' ), 'score' => 80 );
		}

		if ( in_array( $relative_lower, array( 'wp-content/mu-plugins/hyper-engine-kit.php', 'wp-content/plugins/hyper-engine-kit/hyper-engine-kit.php' ), true ) ) {
			$rules[] = array(
				'code'  => 'sc_observed_backdoor_plugin_path',
				'label' => __( 'File matches a published SC backdoor plugin path (hyper-engine-kit).', 'hard-guard-security' ),
				'score' => 120,
			);
		}
		if ( 'wp-content/c1b12371.php' === $relative_lower ) {
			$rules[] = array(
				'code'  => 'sc_observed_shim_path',
				'label' => __( 'File matches the published SC visible shim path observed by Sucuri.', 'hard-guard-security' ),
				'score' => 100,
			);
		}

		if ( preg_match( '#^wp-content/\.[^/]+\.(?:php(?:[0-9]+)?|phtml|pht|phar|phps|inc)$#i', $relative_lower ) ) {
			$rules[] = array(
				'code'  => 'hidden_php_wp_content_root',
				'label' => __( 'Hidden dot-prefixed PHP file found directly in wp-content; this location is used by the SC first-stage loader.', 'hard-guard-security' ),
				'score' => 80,
			);
		}

		/*
		 * PHP files directly in wp-content are unusual, but WordPress and several
		 * established caching/database integrations legitimately use named drop-ins
		 * there. Keep those paths content-scanned while suppressing the location-only
		 * warning. Unknown root-level PHP is review-worthy even when empty.
		 */
		if ( preg_match( '#^wp-content/[^/]+\.(?:php(?:[0-9]+)?|phtml|pht|phar|phps|inc)$#i', $relative_lower )
			&& ! self::is_expected_wp_content_root_php( $relative_lower )
			&& ! preg_match( '#^wp-content/\.[^/]+\.(?:php(?:[0-9]+)?|phtml|pht|phar|phps|inc)$#i', $relative_lower )
			&& 'wp-content/c1b12371.php' !== $relative_lower ) {
			$rules[] = array(
				'code'  => 'unexpected_php_wp_content_root',
				'label' => __( 'Unexpected PHP-like file found directly in wp-content. This location is uncommon outside known WordPress drop-ins and should be reviewed.', 'hard-guard-security' ),
				'score' => 55,
			);
		}

		if ( preg_match( '#^wp-content/mu-plugins/\.[^/]+\.(?:php(?:[0-9]+)?|phtml|pht|phar|phps|inc)$#i', $relative_lower ) ) {
			$rules[] = array(
				'code'  => 'hidden_php_mu_plugins',
				'label' => __( 'Hidden dot-prefixed PHP-like file found in mu-plugins. Normal must-use plugins are PHP files, but hidden executable files there are unusual and should be reviewed.', 'hard-guard-security' ),
				'score' => 80,
			);
		}

		if ( preg_match( '#^wp-content/\.[^/]+/.+\.(?:php(?:[0-9]+)?|phtml|pht|phar|phps|inc)$#i', $relative_lower ) ) {
			$rules[] = array(
				'code'  => 'php_in_hidden_wp_content_directory',
				'label' => __( 'Executable PHP-like file found inside a hidden dot-prefixed directory under wp-content.', 'hard-guard-security' ),
				'score' => 95,
			);
		}

		if ( preg_match( '#^wp-content/\.anything/.+#i', $relative_lower ) ) {
			$rules[] = array(
				'code'  => 'sc_anything_directory_content',
				'label' => __( 'File is located inside the hidden wp-content/.anything directory observed on an SC-infected site.', 'hard-guard-security' ),
				'score' => 95,
			);
		}

		if ( preg_match( '#^wp-content/(?:uploads/.*|themes/[^/]+/.*|)?[a-f0-9]{10,64}\.zip$#i', $relative_lower ) ) {
			$rules[] = array(
				'code'  => 'random_hex_restore_zip',
				'label' => __( 'Random hex-named ZIP restore bundle found in an SC persistence location.', 'hard-guard-security' ),
				'score' => 60,
			);
		}

		return $rules;
	}

	/**
	 * Root-level PHP files that are legitimate WordPress drop-ins or common
	 * integration configuration files. This is only a location-heuristic
	 * allowlist: file contents are still scanned normally.
	 */
	private static function is_expected_wp_content_root_php( string $relative_lower ): bool {
		$relative_lower = strtolower( self::clean_relative( $relative_lower ) );
		return in_array(
			$relative_lower,
			array(
				'wp-content/index.php',
				'wp-content/advanced-cache.php',
				'wp-content/db.php',
				'wp-content/db-error.php',
				'wp-content/install.php',
				'wp-content/maintenance.php',
				'wp-content/object-cache.php',
				'wp-content/php-error.php',
				'wp-content/fatal-error-handler.php',
				'wp-content/sunrise.php',
				'wp-content/wp-cache-config.php',
			),
			true
		);
	}

	/**
	 * Hidden-directory indicators associated with SC persistence. A hidden
	 * directory directly under wp-content is unusual enough to review, while
	 * the exact .anything path is treated as a stronger site-observed IOC.
	 *
	 * @return array<int,array<string,mixed>>
	 */
	private static function sc_persistence_directory_rules( string $relative_lower ): array {
		$relative_lower = strtolower( rtrim( self::clean_relative( $relative_lower ), '/' ) );
		$rules = array();

		if ( 1 === preg_match( '#^wp-content/\.[^/]+$#i', $relative_lower ) ) {
			$rules[] = array(
				'code'  => 'hidden_wp_content_directory',
				'label' => __( 'Hidden dot-prefixed directory found directly under wp-content; review it for concealed loaders or restore material.', 'hard-guard-security' ),
				'score' => 55,
			);
		}

		if ( 'wp-content/.anything' === $relative_lower ) {
			$rules[] = array(
				'code'  => 'sc_observed_anything_directory',
				'label' => __( 'Hidden wp-content/.anything directory matches an SC infection indicator observed on this site family.', 'hard-guard-security' ),
				'score' => 95,
			);
		}

		return $rules;
	}

	/**
	 * Content indicators that remain useful even when the malware randomizes its
	 * filenames or removes the older SC begin/end comments.
	 *
	 * @param array<int,array<string,mixed>> $rules
	 */
	private static function analyse_sc_persistence_content( string $content, string $relative_lower, array &$rules, ?int &$first_offset ): void {
		$sc_marker = 'SC_' . 'AUTO_PREPEND';
		$basename = strtolower( basename( $relative_lower ) );
		$is_config = in_array( $basename, array( '.user.ini', 'php.ini', '.htaccess' ), true );
		$code_view = $is_config ? $content : self::php_code_view( $content );
		if ( false !== stripos( $content, $sc_marker ) && ( $is_config || false !== stripos( $code_view, $sc_marker ) || preg_match( '/\b(?:define|defined)\s*\(\s*[\x27\x22]' . preg_quote( $sc_marker, '/' ) . '[\x27\x22]/i', $content ) ) ) {
			$rules[] = array(
				'code'  => 'sc_autoprepend_marker',
				'label' => __( 'File contains the SC auto-prepend guard marker associated with the SC persistence loader.', 'hard-guard-security' ),
				'score' => 120,
			);
			$first_offset = self::earlier_offset( $first_offset, (int) stripos( $content, $sc_marker ) );
		}

		if ( $is_config && preg_match( '/(?:BEGIN|END)[^\r\n]{0,60}\bSC_[A-Z0-9_]{2,}/i', $content, $marker, PREG_OFFSET_CAPTURE ) ) {
			$rules[] = array(
				'code'  => 'sc_bounded_marker',
				'label' => __( 'File contains an SC_-style begin/end marker associated with the published self-healing backdoor.', 'hard-guard-security' ),
				'score' => 110,
			);
			$first_offset = self::earlier_offset( $first_offset, (int) $marker[0][1] );
		}

		if ( $is_config ) {
			// Interpret each directive independently; an empty or disabled value is not a loader.
			$pattern = <<<'REGEX'
~^[ \t]*(?:(?:php_admin_value|php_value)[ \t]+)?(auto_prepend_file|auto_append_file)[ \t]*(?:=[ \t]*|[ \t]+)([^\r\n]*)~im
REGEX;
			if ( preg_match_all( $pattern, $content, $directives, PREG_SET_ORDER | PREG_OFFSET_CAPTURE ) ) {
				foreach ( $directives as $directive ) {
					$value = trim( $directive[2][0] );
					if ( preg_match( '~^([\'"])(.*?)\1(?:[ \t]*(?:[;#].*)?)$~', $value, $quoted ) ) { $value = $quoted[2]; }
					else { $value = trim( (string) preg_replace( '~[ \t]+[;#].*$|^[;#].*$~', '', $value ) ); }
					if ( in_array( strtolower( $value ), array( '', 'none', 'off', 'false', '0', 'null' ), true ) ) { continue; }
					$hidden = preg_match( '~[\\\\/]\.[^\\\\/\r\n]+\.php\b~i', $value );
					$rules[] = array(
						'code' => $hidden ? 'sc_hidden_auto_prepend' : ( 'auto_prepend_file' === strtolower( $directive[1][0] ) ? 'php_auto_prepend_config' : 'htaccess_auto_prepend_append' ),
						'label' => $hidden ? __( 'PHP configuration references a hidden dot-prefixed loader. Verify the file.', 'hard-guard-security' ) : __( 'PHP configuration enables an automatic file loader. Verify that the referenced file is expected and trusted.', 'hard-guard-security' ),
						'score' => $hidden ? 120 : 70,
					);
					$first_offset = self::earlier_offset( $first_offset, (int) $directive[0][1] );
				}
			}
		}

		$is_rebuild_location = in_array( $relative_lower, array( 'wp-content/db.php', 'wp-content/advanced-cache.php' ), true )
			|| 1 === preg_match( '#^wp-content/themes/[^/]+/functions\.php$#i', $relative_lower );
		if ( $is_rebuild_location && preg_match( '/H4sI[A-Za-z0-9+\/=\r\n]{512,}/', $content, $gzip_match, PREG_OFFSET_CAPTURE ) ) {
			$encoded = preg_replace( '/\s+/', '', (string) $gzip_match[0][0] );
			if ( is_string( $encoded ) && strlen( $encoded ) <= 4 * 131072 ) {
				$compressed = base64_decode( $encoded, true );
				if ( is_string( $compressed ) && "\x1f\x8b" === substr( $compressed, 0, 2 ) && function_exists( 'gzdecode' ) ) {
					$decoded = @gzdecode( $compressed, 131072 ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Malformed attacker-controlled compressed data must not emit scanner warnings.
					if ( is_string( $decoded ) && ( false !== stripos( $decoded, '<?php' ) || preg_match( '/<\?(?:=)?/', $decoded ) ) ) {
						$rules[] = array(
							'code'  => 'sc_embedded_gzip_php_payload',
							'label' => __( 'A WordPress drop-in or theme functions.php contains a gzip+Base64 blob that decompresses to PHP code, matching SC restore payload storage.', 'hard-guard-security' ),
							'score' => 120,
						);
						$first_offset = self::earlier_offset( $first_offset, (int) $gzip_match[0][1] );
					}
				}
			}
		}
		if ( $is_rebuild_location
			&& preg_match( '/\b(?:base64_decode|gzdecode|gzinflate|gzuncompress)\s*\(/i', $code_view, $decode_match, PREG_OFFSET_CAPTURE )
			&& preg_match( '/\b(?:file_put_contents|fopen|rename|copy)\s*\(/i', $code_view )
			&& preg_match( '~(?:mu-plugins|plugins[\\\\/]|WPMU_PLUGIN_DIR|WP_PLUGIN_DIR)~i', $content ) ) {
			$rules[] = array(
				'code'  => 'sc_dropin_theme_rebuilder',
				'label' => __( 'A WordPress drop-in or theme functions.php decodes/compresses data and writes plugin files, matching the SC self-rebuild technique.', 'hard-guard-security' ),
				'score' => 115,
			);
			$first_offset = self::earlier_offset( $first_offset, (int) $decode_match[0][1] );
		}

		if ( preg_match( '#^wp-content/[^/]+\.php$#i', $relative_lower )
			&& preg_match( '~\b(?:include|include_once|require|require_once)\b\s*\(?[^;]{0,500}(?:__DIR__|dirname\s*\(\s*__FILE__\s*\))[^;]{0,500}["\'][\\/]\.[^"\']+\.php~is', $content, $shim_match, PREG_OFFSET_CAPTURE ) ) {
			$rules[] = array(
				'code'  => 'sc_visible_hidden_loader_shim',
				'label' => __( 'A PHP file directly in wp-content includes a hidden dot-prefixed sibling, matching the SC visible-shim loader pattern.', 'hard-guard-security' ),
				'score' => 100,
			);
			$first_offset = self::earlier_offset( $first_offset, (int) $shim_match[0][1] );
		}

		$executable = $code_view;
		if ( preg_match( '/\b(?:shm_attach|shm_put_var|shmop_open|shmop_write)\s*\(/i', $executable, $shm_match, PREG_OFFSET_CAPTURE )
			&& preg_match( '/\b(?:eval|assert|file_put_contents)\s*\(/i', $executable )
			&& preg_match( '/\b(?:base64_decode|gzdecode|gzinflate|shm_get_var|shmop_read)\s*\(/i', $executable ) ) {
			$rules[] = array(
				'code'  => 'system_v_shared_memory_php',
				'label' => __( 'PHP code uses System V/shared-memory APIs in a pattern that can support in-memory malware persistence.', 'hard-guard-security' ),
				'score' => 80,
			);
			$first_offset = self::earlier_offset( $first_offset, (int) $shm_match[0][1] );
		}
	}

	private static function earlier_offset( ?int $current, int $candidate ): int {
		return null === $current ? max( 0, $candidate ) : min( $current, max( 0, $candidate ) );
	}

	/**
	 * Return the byte offset of a real PHP include/require expression that
	 * directly contains request-controlled data, or false when none exists.
	 *
	 * Using PHP tokens avoids treating identifiers such as
	 * require_jetpack_authentication() as the language construct `require`.
	 *
	 * @return int|false
	 */
	private static function request_dynamic_include_offset( string $content ) {
		if ( ! function_exists( 'token_get_all' ) ) {
			if ( preg_match( '/\b(?:include|include_once|require|require_once)\b\s*\(?[^;]{0,700}\$_(?:GET|POST|REQUEST|COOKIE)\b/is', $content, $match, PREG_OFFSET_CAPTURE ) ) {
				return (int) $match[0][1];
			}
			return false;
		}

		try {
			$tokens = token_get_all( $content );
		} catch ( Throwable $exception ) {
			return false;
		}

		$include_tokens = array( T_INCLUDE, T_INCLUDE_ONCE, T_REQUIRE, T_REQUIRE_ONCE );
		$request_vars = array( '$_GET', '$_POST', '$_REQUEST', '$_COOKIE' );
		$offset = 0;
		$include_offset = null;
		$expression_bytes = 0;

		foreach ( $tokens as $token ) {
			$text = is_array( $token ) ? (string) $token[1] : (string) $token;
			$type = is_array( $token ) ? (int) $token[0] : null;

			if ( null === $include_offset && null !== $type && in_array( $type, $include_tokens, true ) ) {
				$include_offset = $offset;
				$expression_bytes = 0;
			} elseif ( null !== $include_offset ) {
				$expression_bytes += strlen( $text );

				if ( T_VARIABLE === $type && in_array( $text, $request_vars, true ) ) {
					return $include_offset;
				}

				if ( ';' === $text || $expression_bytes > 700 ) {
					$include_offset = null;
					$expression_bytes = 0;
				}
			}

			$offset += strlen( $text );
		}

		return false;
	}

	/**
	 * Return PHP source with comment bytes replaced by spaces while preserving
	 * line endings and overall byte offsets. Strings and executable tokens stay
	 * untouched because persistence signatures may legitimately need to inspect
	 * encoded payload strings.
	 */

	/**
	 * Detect a plugin hiding its own entry in wp-admin.
	 *
	 * @param array<int,array<string,mixed>> $rules
	 */
	private static function analyse_hidden_plugin( string $signature_content, string $content, array &$rules, ?int &$first_offset ): void {
		/*
		 * Hiding the current plugin from all_plugins() is not necessarily a
		 * compromise by itself. Keep this indicator at Suspicious severity.
		 * PHP comments are blanked in $signature_content.
		 */
		if ( preg_match(
			'/\badd_filter\s*\(\s*[\x27\x22]all_plugins[\x27\x22]\s*,.{0,1400}?\bunset\s*\(\s*\$[A-Za-z_][A-Za-z0-9_]*\s*\[\s*plugin_basename\s*\(\s*__FILE__\s*\)\s*\]\s*\)/is',
			$signature_content,
			$hide_match,
			PREG_OFFSET_CAPTURE
		) && ' ' !== ( self::php_code_view( $content )[ (int) $hide_match[0][1] ] ?? ' ' ) ) {
			$rules[] = array(
				'code'  => 'hidden_plugin_self_removal',
				'label' => __( 'A plugin hides its own entry from the WordPress installed plugins list.', 'hard-guard-security' ),
				'score' => 70,
			);
			$first_offset = self::earlier_offset( $first_offset, (int) $hide_match[0][1] );
		}


	}

	private static function php_without_comments( string $content ): string {
		if ( ! function_exists( 'token_get_all' ) ) {
			return $content;
		}

		$out = '';
		try {
			$tokens = token_get_all( $content );
			foreach ( $tokens as $token ) {
				if ( is_string( $token ) ) {
					$out .= $token;
					continue;
				}

				$type = (int) $token[0];
				$text = (string) $token[1];
				if ( in_array( $type, array( T_COMMENT, T_DOC_COMMENT ), true ) ) {
					/* Preserve offsets/line numbers while making comment content inert. */
					$out .= (string) preg_replace( '/[^\\r\\n]/', ' ', $text );
				} else {
					$out .= $text;
				}
			}
		} catch ( Throwable $exception ) {
			return $content;
		}

		return $out;
	}

	/**
	 * Report a dangerous-looking signature that occurs only in a PHP comment as
	 * Informational. This never contributes enough score to become Low,
	 * Suspicious, High, or Critical.
	 *
	 * @param array<int,array<string,mixed>> $rules
	 */
	private static function analyse_php_comment_only_signatures( string $content, array &$rules, ?int &$first_offset ): void {
		if ( ! function_exists( 'token_get_all' ) ) {
			return;
		}

		$sc_marker = 'SC_' . 'AUTO_PREPEND';
		$patterns = array(
			'/\\b' . preg_quote( $sc_marker, '/' ) . '\\b/i',
			'/(?:BEGIN|END)[^\\r\\n]{0,60}\\bSC_[A-Z0-9_]{2,}/i',
			'/\\b(?:eval|assert)\\s*\\(\\s*(?:@\\s*)?(?:base64_decode|gzinflate|gzuncompress|str_rot13)\\s*\\(/i',
			'/\\b(?:shell_exec|system|passthru|exec|popen|proc_open)\\s*\\([^;]{0,700}\\$_(?:GET|POST|REQUEST|COOKIE|FILES)/is',
			'/\\bcall_user_func(?:_array)?\\s*\\(\\s*\\$_(?:GET|POST|REQUEST|COOKIE)/is',
			'/\\b(?:eval|assert)\\s*\\([^;]{0,700}\\$_(?:GET|POST|REQUEST|COOKIE)/is',
		);

		$offset = 0;
		try {
			$tokens = token_get_all( $content );
			foreach ( $tokens as $token ) {
				$text = is_array( $token ) ? (string) $token[1] : (string) $token;
				$type = is_array( $token ) ? (int) $token[0] : null;

				if ( null !== $type && in_array( $type, array( T_COMMENT, T_DOC_COMMENT ), true ) ) {
					foreach ( $patterns as $pattern ) {
						if ( preg_match( $pattern, $text, $match, PREG_OFFSET_CAPTURE ) ) {
							$rules[] = array(
								'code'  => 'comment_only_signature_reference',
								'label' => __( 'A malware-like signature appears only inside a PHP comment. It is informational and is not treated as executable malware.', 'hard-guard-security' ),
								'score' => 5,
							);
							$first_offset = self::earlier_offset( $first_offset, $offset + (int) $match[0][1] );
							return;
						}
					}
				}

				$offset += strlen( $text );
			}
		} catch ( Throwable $exception ) {
			return;
		}
	}

	private static function php_code_view( string $content ): string {
		return WPGUARD_Behavioural_Heuristics::php_executable_view( $content );
	}

	/** @param array<int,array<string,mixed>> $rules */
	private static function aggregate_score( array $rules ): int {
		$scores = array();
		$location_only_codes = array(
			'unexpected_executable_core_file',
			'php_in_uploads',
			'double_extension',
			'sc_observed_backdoor_plugin_path',
			'sc_observed_shim_path',
			'wp_vcd_observed_core_path',
			'hidden_php_wp_content_root',
			'unexpected_php_wp_content_root',
			'hidden_php_mu_plugins',
			'php_in_hidden_wp_content_directory',
			'sc_anything_directory_content',
			'hidden_wp_content_directory',
			'sc_observed_anything_directory',
			'random_hex_restore_zip',
		);
		$has_non_location_rule = false;
		$strong_content_rule = false;
		foreach ( $rules as $rule ) {
			$code = sanitize_key( (string) ( $rule['code'] ?? '' ) );
			$group = WPGUARD_Behavioural_Heuristics::risk_group( $code );
			$scores[ $group ] = max( $scores[ $group ] ?? 0, (int) ( $rule['score'] ?? 0 ) );
			if ( '' !== $code && ! in_array( $code, $location_only_codes, true ) ) {
				$has_non_location_rule = true;
				if ( (int) ( $rule['score'] ?? 0 ) >= 90 ) { $strong_content_rule = true; }
			}
		}
		rsort( $scores, SORT_NUMERIC );
		if ( empty( $scores ) ) {
			return 0;
		}
		$score = $scores[0];
		for ( $i = 1, $count = count( $scores ); $i < $count; $i++ ) {
			$score += (int) ceil( $scores[ $i ] * 0.35 );
		}

		/*
		 * Location and filename indicators are intentionally strong (High), but
		 * must not become Critical merely because several describe the same file.
		 * Example: uploads/image.jpg.php matches both php_in_uploads and
		 * double_extension, yet there may be no malicious behaviour in its body.
		 * A content or server-configuration rule can still elevate it to Critical.
		 */
		if ( ! $has_non_location_rule || ! $strong_content_rule ) {
			$score = min( 99, $score );
		}

		return min( 150, $score );
	}

	/** @param array<int,array<string,mixed>> $rules
	 *  @return array<int,array<string,mixed>>
	 */
	private static function deduplicate_rules( array $rules ): array {
		$out = array();
		foreach ( $rules as $rule ) {
			$code = sanitize_key( (string) ( $rule['code'] ?? '' ) );
			if ( '' === $code ) {
				continue;
			}
			if ( ! isset( $out[ $code ] ) || (int) $rule['score'] > (int) $out[ $code ]['score'] ) {
				$out[ $code ] = array(
					'code'  => $code,
					'label' => sanitize_text_field( self::finding_rule_source_label( $code, (string) ( $rule['label'] ?? $code ) ) ),
					'score' => max( 0, min( 150, (int) ( $rule['score'] ?? 0 ) ) ),
				);
			}
		}
		return array_values( $out );
	}

	/**
	 * Return a Scanner finding reason in the currently selected interface language.
	 *
	 * Older releases stored the already translated label in the database. Resolve
	 * known rule codes directly and use the stored-text normalizer only as a
	 * fallback so existing results change language without requiring a new scan.
	 */
	public static function finding_rule_label( string $code, string $stored_label = '' ): string {
		switch ( sanitize_key( $code ) ) {
			case 'executable_content_not_fully_examined':
				return __( 'Executable file content was not fully examined. Review its source and integrity manually.', 'hard-guard-security' );
			case 'wp_vcd_observed_core_path':
				return __( 'File matches a historically reported WP-VCD path. Verify its contents and provenance.', 'hard-guard-security' );
			case 'markup_verification_decoded_clipboard':
				return __( 'A verification or browser-update prompt accompanies clipboard writing, decoding and event handling. Review for deceptive instructions.', 'hard-guard-security' );
			case 'js_checkout_decoded_transport':
				return __( 'A payment-field selector occurs near event handling and a request to a decoded destination. Review payment integration.', 'hard-guard-security' );
			case 'js_decoded_chain_execution':
				return __( 'A decoded JavaScript value reaches dynamic execution through simple local aliases.', 'hard-guard-security' );
			case 'php_request_alias_include':
				return __( 'A request-derived variable appears to reach an include or require expression.', 'hard-guard-security' );
			case 'js_decoded_alias_execution':
				return __( 'A decoded JavaScript variable appears to reach dynamic code execution.', 'hard-guard-security' );
			case 'php_request_alias_execution':
				return __( 'A request-derived variable appears to reach a dangerous execution function.', 'hard-guard-security' );
			case 'php_webshell_capability_cluster':
				return __( 'Request handling, operating-system command execution and filesystem operations occur together. Review this code.', 'hard-guard-security' );
			case 'js_decoded_execution':
				return __( 'JavaScript passes decoded data directly into dynamic code execution.', 'hard-guard-security' );
			case 'js_obfuscated_execution':
				return __( 'JavaScript combines several decoding techniques with dynamic code execution.', 'hard-guard-security' );
			case 'js_obfuscated_redirect':
				return __( 'JavaScript combines decoding with a browser navigation operation. Review the destination.', 'hard-guard-security' );
			case 'js_form_collection_transport':
				return __( 'JavaScript combines form data collection, event handling, decoding and outbound requests. Review the destination and purpose.', 'hard-guard-security' );
			case 'js_form_decoded_transport':
				return __( 'Form collection occurs near a request with a decoded destination. Review the destination and data flow.', 'hard-guard-security' );
			case 'js_decoded_attribute_gated_loader':
				return __( 'JavaScript decodes script metadata, removes an attribute and inserts a script alongside visitor-selection logic. Review the destination.', 'hard-guard-security' );
			case 'php_remote_response_eval':
				return __( 'A retrieved response appears to reach PHP code evaluation through a local assignment chain.', 'hard-guard-security' );
			case 'php_encrypted_remote_execution_review':
				return __( 'PHP combines decryption, remote response retrieval and dynamic code evaluation. Review the source and data flow.', 'hard-guard-security' );
			case 'js_decoded_script_insertion':
				return __( 'JavaScript assigns a decoded source to a script element and inserts it into the document. Review the source.', 'hard-guard-security' );
			case 'markup_hidden_external_links':
				return __( 'A hidden markup element contains multiple external link destinations. Review for injected SEO spam.', 'hard-guard-security' );
			case 'markup_hidden_external_iframe':
				return __( 'Hidden markup contains an iframe loading an external URL.', 'hard-guard-security' );
			case 'php_request_alias_chain':
				return __( 'A request-derived value reaches a dangerous PHP operation through simple variable assignments.', 'hard-guard-security' );
			case 'hidden_admin_persistence':
				return __( 'Creates privileged WordPress users while hiding accounts from user lists.', 'hard-guard-security' );
			case 'admin_account_resurrection':
				return __( 'User deletion hooks can recreate an administrator account.', 'hard-guard-security' );
			case 'secret_rest_admin_control':
				return __( 'Secret-authenticated REST routes can create or modify WordPress administrators.', 'hard-guard-security' );
			case 'self_replicating_wp_backdoor':
				return __( 'PHP reads its own source and deploys copies to WordPress directories.', 'hard-guard-security' );
			case 'wordpress_loader_injection':
				return __( 'Self-copying code can append PHP loaders to other WordPress components.', 'hard-guard-security' );
			case 'wordpress_admin_registration_backdoor':
				return __( 'Code enables administrator as the default role alongside an access mechanism.', 'hard-guard-security' );
			case 'wordpress_admin_registration_change':
				return __( 'Code changes the default role of new WordPress users to administrator.', 'hard-guard-security' );
			case 'wordfence_exclusion_tampering':
				return __( 'Direct database writes add broad Wordfence scan exclusions for plugin directories.', 'hard-guard-security' );
			case 'security_scanner_exclusion_change':
				return __( 'Code prepares broad plugin-directory scanning exclusions.', 'hard-guard-security' );
			case 'plugin_concealment_with_backdoor':
				return __( 'Code hides plugin entries while implementing privileged-access mechanisms.', 'hard-guard-security' );
			case 'unusual_wordpress_php_loader':
				return __( 'PHP file loads a randomly named local wp-*.php file.', 'hard-guard-security' );
			case 'loader_references_detected_backdoor':
				return __( 'This PHP loader references a sibling file with high-scoring backdoor indicators. Review both files.', 'hard-guard-security' );
			case 'security_ui_concealment':
				return __( 'Admin JavaScript conceals Wordfence scan exclusions from the settings form.', 'hard-guard-security' );
			case 'unexpected_executable_core_file':
				return __( 'Unexpected executable file in a WordPress core directory.', 'hard-guard-security' );
			case 'context_sucuri_data_file':
				return __( 'Recognized Sucuri protected data file; no other scanner indicators detected. This is not an integrity verification.', 'hard-guard-security' );
			case 'context_retired_security_headers':
				return __( 'Recognized retired security-header placeholder containing only comments. No executable statements detected.', 'hard-guard-security' );
			case 'context_static_security_headers':
				return __( 'Recognized static security-header configuration associated with Really Simple Security; no other scanner indicators detected. Review header values separately.', 'hard-guard-security' );
			case 'php_in_uploads':
				return __( 'Executable PHP-like file in the uploads directory.', 'hard-guard-security' );
			case 'double_extension':
				return __( 'File uses a media/document extension followed by an executable PHP extension.', 'hard-guard-security' );
			case 'php_request_import_command_console':
				return __( 'PHP imports request variables and executes a variable matching an HTML form field as a system command. Review for an exposed webshell.', 'hard-guard-security' );
			case 'php_legacy_request_shell_review':
				return __( 'PHP imports request variables and combines variable command execution with directory navigation. Review for a legacy webshell.', 'hard-guard-security' );
			case 'markup_defacement_review':
				return __( 'HTML contains an explicit defacement title and matching defacement metadata. Verify whether the page was replaced.', 'hard-guard-security' );
			case 'php_unsafe_upload_write':
				return __( 'PHP writes an uploaded file directly to a client-supplied filename. Review authorization, file-type checks and destination.', 'hard-guard-security' );
			case 'php_shell_upload_write':
				return __( 'PHP writes an uploaded file to a client-supplied filename and emits a shell-upload success message.', 'hard-guard-security' );
			case 'php_remote_payload_write':
				return __( 'Request-controlled remote data is downloaded directly into an executable PHP file.', 'hard-guard-security' );
			case 'php_nested_decoder_execution':
				return __( 'PHP evaluates data passed through multiple nested decoding or decompression functions.', 'hard-guard-security' );
			case 'php_obfuscated_webshell_capabilities':
				return __( 'Obfuscated PHP global references occur with an unsafe upload and network or log-suppression operations. Review for a webshell.', 'hard-guard-security' );
			case 'php_obfuscated_decoder_execution':
				return __( 'PHP dynamically executes data processed by statically resolved decoder aliases.', 'hard-guard-security' );
			case 'htaccess_malicious_script_whitelist':
				return __( '.htaccess denies broad script access but publicly grants access to a list of unusual PHP filenames.', 'hard-guard-security' );
			case 'decoder_execution_chain':
				return __( 'Decoded or decompressed data is passed directly to eval() or assert().', 'hard-guard-security' );
			case 'indirect_decoder_execution':
				return __( 'Decoded or decompressed data is stored and then executed dynamically.', 'hard-guard-security' );
			case 'request_command_execution':
				return __( 'Operating-system command execution appears to use request-controlled data.', 'hard-guard-security' );
			case 'request_dynamic_include':
				return __( 'Request-controlled data appears in an include or require expression.', 'hard-guard-security' );
			case 'variable_request_function':
				return __( 'A function name appears to be taken from request data and then executed.', 'hard-guard-security' );
			case 'request_callback_execution':
				return __( 'Request data appears to select a callback executed through call_user_func().', 'hard-guard-security' );
			case 'request_code_evaluation':
				return __( 'Request-controlled data appears to be evaluated as PHP code.', 'hard-guard-security' );
			case 'php_hidden_in_static_file':
				return __( 'PHP code marker found inside a static or media file.', 'hard-guard-security' );
			case 'hidden_plugin_self_removal':
				return __( 'A plugin hides its own entry from the WordPress installed plugins list.', 'hard-guard-security' );
			case 'obfuscated_inline_js_loader':
				return __( 'Inline JavaScript decodes a large numeric payload using XOR and Base64, then executes it with new Function().', 'hard-guard-security' );
			case 'comment_only_signature_reference':
				return __( 'A malware-like signature appears only inside a PHP comment. It is informational and is not treated as executable malware.', 'hard-guard-security' );
			case 'sc_observed_backdoor_plugin_path':
				return __( 'File matches a published SC backdoor plugin path (hyper-engine-kit).', 'hard-guard-security' );
			case 'sc_observed_shim_path':
				return __( 'File matches the published SC visible shim path observed by Sucuri.', 'hard-guard-security' );
			case 'hidden_php_wp_content_root':
				return __( 'Hidden dot-prefixed PHP file found directly in wp-content; this location is used by the SC first-stage loader.', 'hard-guard-security' );
			case 'unexpected_php_wp_content_root':
				return __( 'Unexpected PHP-like file found directly in wp-content. This location is uncommon outside known WordPress drop-ins and should be reviewed.', 'hard-guard-security' );
			case 'hidden_php_mu_plugins':
				return __( 'Hidden dot-prefixed PHP-like file found in mu-plugins. Normal must-use plugins are PHP files, but hidden executable files there are unusual and should be reviewed.', 'hard-guard-security' );
			case 'php_in_hidden_wp_content_directory':
				return __( 'Executable PHP-like file found inside a hidden dot-prefixed directory under wp-content.', 'hard-guard-security' );
			case 'sc_anything_directory_content':
				return __( 'File is located inside the hidden wp-content/.anything directory observed on an SC-infected site.', 'hard-guard-security' );
			case 'hidden_wp_content_directory':
				return __( 'Hidden dot-prefixed directory found directly under wp-content; review it for concealed loaders or restore material.', 'hard-guard-security' );
			case 'sc_observed_anything_directory':
				return __( 'Hidden wp-content/.anything directory matches an SC infection indicator observed on this site family.', 'hard-guard-security' );
			case 'random_hex_restore_zip':
				return __( 'Random hex-named ZIP restore bundle found in an SC persistence location.', 'hard-guard-security' );
			case 'sc_autoprepend_marker':
				return __( 'File contains the SC auto-prepend guard marker associated with the SC persistence loader.', 'hard-guard-security' );
			case 'sc_bounded_marker':
				return __( 'File contains an SC_-style begin/end marker associated with the published self-healing backdoor.', 'hard-guard-security' );
			case 'sc_hidden_auto_prepend':
				return __( 'PHP auto_prepend_file points to a hidden dot-prefixed PHP loader, matching the SC bootstrap persistence pattern.', 'hard-guard-security' );
			case 'php_auto_prepend_config':
				return __( 'Server configuration enables PHP auto_prepend_file. Verify that the prepended file is expected and trusted.', 'hard-guard-security' );
			case 'sc_dropin_theme_rebuilder':
				return __( 'A WordPress drop-in or theme functions.php decodes/compresses data and writes plugin files, matching the SC self-rebuild technique.', 'hard-guard-security' );
			case 'sc_embedded_gzip_php_payload':
				return __( 'A WordPress drop-in or theme functions.php contains a gzip+Base64 blob that decompresses to PHP code, matching SC restore payload storage.', 'hard-guard-security' );
			case 'sc_visible_hidden_loader_shim':
				return __( 'A PHP file directly in wp-content includes a hidden dot-prefixed sibling, matching the SC visible-shim loader pattern.', 'hard-guard-security' );
			case 'system_v_shared_memory_php':
				return __( 'PHP code uses System V/shared-memory APIs in a pattern that can support in-memory malware persistence.', 'hard-guard-security' );
			case 'htaccess_php_media_handler':
				return __( '.htaccess enables PHP/CGI execution for a static or media file extension.', 'hard-guard-security' );
			case 'htaccess_auto_prepend_append':
				return __( '.htaccess configures PHP auto_prepend_file or auto_append_file.', 'hard-guard-security' );
			case 'htaccess_php_handler_risky_dir':
				return __( '.htaccess assigns a PHP/CGI handler to executable PHP-like extensions inside an uploads, cache, or temporary directory.', 'hard-guard-security' );
			case 'htaccess_php_sethandler_risky_dir':
				return __( '.htaccess enables a PHP handler inside an uploads, cache, or temporary directory.', 'hard-guard-security' );
			case 'htaccess_php_engine_on_risky_dir':
				return __( '.htaccess explicitly enables the PHP engine inside an uploads, cache, or temporary directory.', 'hard-guard-security' );
			case 'htaccess_exec_cgi_risky_dir':
				return __( '.htaccess enables CGI execution inside an uploads, cache, or temporary directory.', 'hard-guard-security' );
			case 'htaccess_php_public_grant_risky_dir':
				return __( '.htaccess explicitly grants public access to PHP-like files inside an uploads, cache, or temporary directory.', 'hard-guard-security' );
		}

		$fallback = '' !== $stored_label ? $stored_label : $code;
		if ( class_exists( 'WPGUARD_Language', false ) ) {
			return WPGUARD_Language::translate_stored_text( $fallback, self::finding_rule_source_texts() );
		}

		return $fallback;
	}

	/** @param array<int,array<string,mixed>> $rules
	 *  @return array<int,array<string,mixed>>
	 */
	private static function localized_finding_rules( array $rules ): array {
		foreach ( $rules as &$rule ) {
			if ( ! is_array( $rule ) ) {
				continue;
			}
			$rule['label'] = self::finding_rule_label(
				(string) ( $rule['code'] ?? '' ),
				(string) ( $rule['label'] ?? '' )
			);
		}
		unset( $rule );
		return $rules;
	}

	private static function finding_rule_source_label( string $code, string $fallback = '' ): string {
		$labels = array_combine( self::finding_rule_codes(), self::finding_rule_source_texts() );
		return is_array( $labels ) && isset( $labels[ $code ] ) ? $labels[ $code ] : $fallback;
	}

	/** @return array<int,string> */
	private static function finding_rule_codes(): array {
		return array(
			'js_decoded_chain_execution',
			'js_checkout_decoded_transport',
			'markup_verification_decoded_clipboard',
			'wp_vcd_observed_core_path',

			'php_request_alias_include',
			'js_decoded_alias_execution',
			'php_request_alias_execution',
			'php_webshell_capability_cluster',
			'js_decoded_execution',
			'js_obfuscated_execution',
			'js_obfuscated_redirect',
			'js_form_collection_transport',
			'js_form_decoded_transport',
			'js_decoded_attribute_gated_loader',
			'php_remote_response_eval',
			'php_encrypted_remote_execution_review',
			'js_decoded_script_insertion',
			'markup_hidden_external_links',
			'markup_hidden_external_iframe',
			'php_request_alias_chain',
			'unexpected_executable_core_file',
			'context_sucuri_data_file',
			'context_retired_security_headers',
			'context_static_security_headers',
			'php_in_uploads',
			'double_extension',
			'php_request_import_command_console',
			'php_legacy_request_shell_review',
			'markup_defacement_review',
			'php_unsafe_upload_write',
			'php_shell_upload_write',
			'php_remote_payload_write',
			'php_nested_decoder_execution',
			'php_obfuscated_webshell_capabilities',
			'php_obfuscated_decoder_execution',
			'htaccess_malicious_script_whitelist',
			'decoder_execution_chain',
			'indirect_decoder_execution',
			'request_command_execution',
			'request_dynamic_include',
			'variable_request_function',
			'request_callback_execution',
			'request_code_evaluation',
			'php_hidden_in_static_file',
			'hidden_plugin_self_removal',
			'obfuscated_inline_js_loader',
			'comment_only_signature_reference',
			'sc_observed_backdoor_plugin_path',
			'sc_observed_shim_path',
			'hidden_php_wp_content_root',
			'unexpected_php_wp_content_root',
			'hidden_php_mu_plugins',
			'php_in_hidden_wp_content_directory',
			'sc_anything_directory_content',
			'hidden_wp_content_directory',
			'sc_observed_anything_directory',
			'random_hex_restore_zip',
			'sc_autoprepend_marker',
			'sc_bounded_marker',
			'sc_hidden_auto_prepend',
			'php_auto_prepend_config',
			'sc_dropin_theme_rebuilder',
			'sc_embedded_gzip_php_payload',
			'sc_visible_hidden_loader_shim',
			'system_v_shared_memory_php',
			'htaccess_php_media_handler',
			'htaccess_auto_prepend_append',
			'htaccess_php_handler_risky_dir',
			'htaccess_php_sethandler_risky_dir',
			'htaccess_php_engine_on_risky_dir',
			'htaccess_exec_cgi_risky_dir',
			'htaccess_php_public_grant_risky_dir',
		);
	}

	/** @return array<int,string> */
	private static function finding_rule_source_texts(): array {
		return array(
			'A decoded JavaScript value reaches dynamic execution through simple local aliases.',
			'A payment-field selector occurs near event handling and a request to a decoded destination. Review payment integration.',
			'A verification or browser-update prompt accompanies clipboard writing, decoding and event handling. Review for deceptive instructions.',
			'File matches a historically reported WP-VCD path. Verify its contents and provenance.',

			'A request-derived variable appears to reach an include or require expression.',
			'A decoded JavaScript variable appears to reach dynamic code execution.',
			'A request-derived variable appears to reach a dangerous execution function.',
			'Request handling, operating-system command execution and filesystem operations occur together. Review this code.',
			'JavaScript passes decoded data directly into dynamic code execution.',
			'JavaScript combines several decoding techniques with dynamic code execution.',
			'JavaScript combines decoding with a browser navigation operation. Review the destination.',
			'JavaScript combines form data collection, event handling, decoding and outbound requests. Review the destination and purpose.',
			'Form collection occurs near a request with a decoded destination. Review the destination and data flow.',
			'JavaScript decodes script metadata, removes an attribute and inserts a script alongside visitor-selection logic. Review the destination.',
			'A retrieved response appears to reach PHP code evaluation through a local assignment chain.',
			'PHP combines decryption, remote response retrieval and dynamic code evaluation. Review the source and data flow.',
			'JavaScript assigns a decoded source to a script element and inserts it into the document. Review the source.',
			'A hidden markup element contains multiple external link destinations. Review for injected SEO spam.',
			'Hidden markup contains an iframe loading an external URL.',
			'A request-derived value reaches a dangerous PHP operation through simple variable assignments.',
			'Unexpected executable file in a WordPress core directory.',
			'Recognized Sucuri protected data file; no other scanner indicators detected. This is not an integrity verification.',
			'Recognized retired security-header placeholder containing only comments. No executable statements detected.',
			'Recognized static security-header configuration associated with Really Simple Security; no other scanner indicators detected. Review header values separately.',
			'Executable PHP-like file in the uploads directory.',
			'File uses a media/document extension followed by an executable PHP extension.',
			'PHP imports request variables and executes a variable matching an HTML form field as a system command. Review for an exposed webshell.',
			'PHP imports request variables and combines variable command execution with directory navigation. Review for a legacy webshell.',
			'HTML contains an explicit defacement title and matching defacement metadata. Verify whether the page was replaced.',
			'PHP writes an uploaded file directly to a client-supplied filename. Review authorization, file-type checks and destination.',
			'PHP writes an uploaded file to a client-supplied filename and emits a shell-upload success message.',
			'Request-controlled remote data is downloaded directly into an executable PHP file.',
			'PHP evaluates data passed through multiple nested decoding or decompression functions.',
			'Obfuscated PHP global references occur with an unsafe upload and network or log-suppression operations. Review for a webshell.',
			'PHP dynamically executes data processed by statically resolved decoder aliases.',
			'.htaccess denies broad script access but publicly grants access to a list of unusual PHP filenames.',
			'Decoded or decompressed data is passed directly to eval() or assert().',
			'Decoded or decompressed data is stored and then executed dynamically.',
			'Operating-system command execution appears to use request-controlled data.',
			'Request-controlled data appears in an include or require expression.',
			'A function name appears to be taken from request data and then executed.',
			'Request data appears to select a callback executed through call_user_func().',
			'Request-controlled data appears to be evaluated as PHP code.',
			'PHP code marker found inside a static or media file.',
			'A plugin hides its own entry from the WordPress installed plugins list.',
			'Inline JavaScript decodes a large numeric payload using XOR and Base64, then executes it with new Function().',
			'A malware-like signature appears only inside a PHP comment. It is informational and is not treated as executable malware.',
			'File matches a published SC backdoor plugin path (hyper-engine-kit).',
			'File matches the published SC visible shim path observed by Sucuri.',
			'Hidden dot-prefixed PHP file found directly in wp-content; this location is used by the SC first-stage loader.',
			'Unexpected PHP-like file found directly in wp-content. This location is uncommon outside known WordPress drop-ins and should be reviewed.',
			'Hidden dot-prefixed PHP-like file found in mu-plugins. Normal must-use plugins are PHP files, but hidden executable files there are unusual and should be reviewed.',
			'Executable PHP-like file found inside a hidden dot-prefixed directory under wp-content.',
			'File is located inside the hidden wp-content/.anything directory observed on an SC-infected site.',
			'Hidden dot-prefixed directory found directly under wp-content; review it for concealed loaders or restore material.',
			'Hidden wp-content/.anything directory matches an SC infection indicator observed on this site family.',
			'Random hex-named ZIP restore bundle found in an SC persistence location.',
			'File contains the SC auto-prepend guard marker associated with the SC persistence loader.',
			'File contains an SC_-style begin/end marker associated with the published self-healing backdoor.',
			'PHP auto_prepend_file points to a hidden dot-prefixed PHP loader, matching the SC bootstrap persistence pattern.',
			'Server configuration enables PHP auto_prepend_file. Verify that the prepended file is expected and trusted.',
			'A WordPress drop-in or theme functions.php decodes/compresses data and writes plugin files, matching the SC self-rebuild technique.',
			'A WordPress drop-in or theme functions.php contains a gzip+Base64 blob that decompresses to PHP code, matching SC restore payload storage.',
			'A PHP file directly in wp-content includes a hidden dot-prefixed sibling, matching the SC visible-shim loader pattern.',
			'PHP code uses System V/shared-memory APIs in a pattern that can support in-memory malware persistence.',
			'.htaccess enables PHP/CGI execution for a static or media file extension.',
			'.htaccess configures PHP auto_prepend_file or auto_append_file.',
			'.htaccess assigns a PHP/CGI handler to executable PHP-like extensions inside an uploads, cache, or temporary directory.',
			'.htaccess enables a PHP handler inside an uploads, cache, or temporary directory.',
			'.htaccess explicitly enables the PHP engine inside an uploads, cache, or temporary directory.',
			'.htaccess enables CGI execution inside an uploads, cache, or temporary directory.',
			'.htaccess explicitly grants public access to PHP-like files inside an uploads, cache, or temporary directory.',
		);
	}

	/** @param array<int,array<string,mixed>> $rules */
	private static function add_finding( int $scan_id, int $score, string $relative_path, string $hash, int $size, int $mtime, array $rules, string $excerpt, string $checksum_status, int $line = 0 ): void {
		global $wpdb;
		if ( '' !== $hash && isset( self::ignored_hashes()[ $hash ] ) ) {
			$status = 'ignored';
		} else {
			$status = 'open';
		}
		$count = (int) $wpdb->get_var( $wpdb->prepare( 'SELECT findings_count FROM %i WHERE id = %d', self::scans_table(), $scan_id ) );
		if ( $count >= self::MAX_FINDINGS_PER_SCAN ) {
			return;
		}
		$severity = self::severity( $score );
		$wpdb->insert(
			self::findings_table(),
			array(
				'scan_id'         => $scan_id,
				'severity'        => $severity,
				'score'           => $score,
				'relative_path'   => self::clean_relative( $relative_path ),
				'path_hash'       => hash( 'sha256', self::clean_relative( $relative_path ) ),
				'file_hash'       => $hash,
				'file_size'       => $size,
				'modified_at'     => $mtime > 0 ? gmdate( 'Y-m-d H:i:s', $mtime ) : null,
				'line_number'     => max( 0, $line ),
				'rules'           => wp_json_encode( $rules, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE ),
				'excerpt'         => WPGUARD_Behavioural_Heuristics::safe_report_excerpt( $excerpt, 0, $relative_path ),
				'checksum_status' => sanitize_key( $checksum_status ),
				'status'          => $status,
				'created_at'      => current_time( 'mysql', true ),
			)
		);
		if ( ! $wpdb->insert_id ) {
			return;
		}

		/*
		 * Keep a historical total of all findings, including ignored hashes, but
		 * severity counters represent findings that still require review. This
		 * prevents an ignored hash from triggering Critical/High notifications.
		 */
		if ( 'open' !== $status ) {
			$wpdb->query( $wpdb->prepare( 'UPDATE %i SET findings_count = findings_count + 1 WHERE id = %d', self::scans_table(), $scan_id ) );
			return;
		}

		$column = 'low_count';
		if ( 'critical' === $severity ) {
			$column = 'critical_count';
		} elseif ( 'high' === $severity ) {
			$column = 'high_count';
		} elseif ( 'suspicious' === $severity ) {
			$column = 'suspicious_count';
		}
		$wpdb->query( $wpdb->prepare( 'UPDATE %i SET findings_count = findings_count + 1, %i = %i + 1 WHERE id = %d', self::scans_table(), $column, $column, $scan_id ) );
	}

	/**
	 * Recalculate active severity counters after a finding is resolved, ignored,
	 * quarantined or otherwise leaves the open state.
	 */
	private static function refresh_open_finding_counts( int $scan_id ): void {
		global $wpdb;
		if ( $scan_id <= 0 ) {
			return;
		}

		$counts = array(
			'critical'   => 0,
			'high'       => 0,
			'suspicious' => 0,
			'low'        => 0,
		);
		$rows = (array) $wpdb->get_results( $wpdb->prepare( "SELECT severity, COUNT(*) AS total FROM %i WHERE scan_id = %d AND status = 'open' GROUP BY severity", self::findings_table(), $scan_id ) );
		foreach ( $rows as $row ) {
			$severity = (string) ( $row->severity ?? '' );
			if ( array_key_exists( $severity, $counts ) ) {
				$counts[ $severity ] = (int) ( $row->total ?? 0 );
			}
		}

		$wpdb->update(
			self::scans_table(),
			array(
				'critical_count'   => $counts['critical'],
				'high_count'       => $counts['high'],
				'suspicious_count' => $counts['suspicious'],
				'low_count'        => $counts['low'],
			),
			array( 'id' => $scan_id ),
			array( '%d', '%d', '%d', '%d' ),
			array( '%d' )
		);
	}


	/** @param object $scan */
	private static function scan_database( $scan ): void {
		$done = WPGUARD_Database_Scanner::step( $scan );
		if ( ! $done ) {
			return;
		}
		if ( 'full' === (string) $scan->scan_type && WPGUARD_Settings::get( 'vulnerability_monitor_enabled' ) ) {
			self::update_scan( (int) $scan->id, array( 'stage' => 'vulnerabilities', 'current_file' => __( 'Checking installed software for known vulnerabilities…', 'hard-guard-security' ) ) );
			return;
		}
		self::finish( (int) $scan->id );
	}

	/** @param object $scan */
	private static function scan_vulnerabilities( $scan ): void {
		WPGUARD_Vulnerability_Monitor::scan( (int) $scan->id );
		self::finish( (int) $scan->id );
	}

	private static function coverage_final_status( array $context, array $counts, bool $count_error, int $total, int $processed ): string {
		$db = (array) ( $context['database_scan'] ?? array() );
		if ( array_diff( array_keys( $counts ), array( 'scanned', 'metadata_only', 'pending', 'missing', 'unreadable', 'content_limited', 'windowed_complete', 'content_partial', 'content_skipped', 'content_unverified' ) ) ) { return 'incomplete'; }
		if ( $count_error || ! empty( $context['large_file_state'] ) || array_sum( $counts ) !== $total || $processed !== $total || ! empty( $counts['pending'] ) || ! empty( $context['truncated'] ) || ! empty( $context['coverage_counts']['directory_unreadable'] ) || ! empty( $db['incomplete'] ) || ! empty( $db['failed_targets'] ) || ! empty( $db['partial_rows'] ) || ! empty( $db['truncated'] ) || ( ! empty( $db['enabled'] ) && empty( $db['completed'] ) ) ) { return 'incomplete'; }
		$windowed = (int) ( $counts['windowed_complete'] ?? 0 );
		$reasons = (array) ( $context['coverage_counts'] ?? array() );
		$windowed_recorded = (int) ( $reasons['windowed_complete'] ?? 0 );
		unset( $reasons['windowed_complete'] );
		// Size alone is not a coverage failure. Require consistent, verified windowed results.
		if ( (int) ( $context['oversize_files'] ?? 0 ) > $windowed || $windowed !== $windowed_recorded || array_filter( $reasons ) || ! empty( $counts['missing'] ) || ! empty( $counts['unreadable'] ) || ! empty( $counts['content_limited'] ) || ! empty( $counts['content_partial'] ) || ! empty( $counts['content_skipped'] ) || ! empty( $counts['content_unverified'] ) ) { return 'completed_limited'; }
		if ( $windowed > 0 ) { return 'completed_large'; }
		return 'completed';
	}

	private static function finish( int $scan_id ): void {
		global $wpdb;
		$scan = self::get_scan( $scan_id );
		if ( ! $scan || 'running' !== (string) $scan->status ) {
			return;
		}
		if ( 'custom' !== (string) $scan->scan_type || ! empty( self::decode_context( $scan )['database_scan']['enabled'] ) ) {
			WPGUARD_Database_Scanner::audit_security_posture( $scan_id );
		}
		$context = self::decode_context( $scan );
		$counts = $wpdb->get_results( $wpdb->prepare( "SELECT status, COUNT(*) AS amount FROM %i WHERE scan_id = %d GROUP BY status", self::scan_files_table(), $scan_id ) );
		$count_error = ! is_array( $counts ) || ! empty( $wpdb->last_error );
		$file_counts = array();
		foreach ( is_array( $counts ) ? $counts : array() as $entry ) { $file_counts[ (string) $entry->status ] = (int) $entry->amount; }
		$context['coverage_file_statuses'] = $file_counts;
		$context['coverage_count_error'] = $count_error;
		$final_status = self::coverage_final_status( $context, $file_counts, $count_error, (int) $scan->total_files, (int) $scan->processed_files );
		$incomplete = in_array( $final_status, array( 'incomplete', 'completed_limited' ), true );
		if ( false === $wpdb->update( self::scans_table(), array( 'status' => $final_status, 'stage' => $final_status, 'context' => wp_json_encode( $context ), 'current_file' => '', 'finished_at' => current_time( 'mysql', true ), 'error_message' => $incomplete ? __( 'Some content was not fully analysed. Review scan limits and database coverage.', 'hard-guard-security' ) : '' ), array( 'id' => $scan_id, 'status' => 'running' ) ) ) { throw new RuntimeException( __( 'Final scan coverage could not be saved.', 'hard-guard-security' ) ); }
		$scan = self::get_scan( $scan_id );
		$automatic = self::is_automatic_scan( $scan );
		$actor = $automatic ? 'WP-Cron' : wp_get_current_user()->user_login;
		$message = $incomplete ? __( 'A security scan ended with incomplete coverage.', 'hard-guard-security' ) : ( $automatic ? __( 'An automatic security scan completed.', 'hard-guard-security' ) : __( 'A manual security scan completed.', 'hard-guard-security' ) );
		WPGUARD_Logger::log( $incomplete ? 'scanner_incomplete' : 'scanner_completed', WPGUARD_IP::client_ip(), $actor, $message, array( 'scan_id' => $scan_id, 'findings' => (int) $scan->findings_count, 'critical' => (int) $scan->critical_count, 'high' => (int) $scan->high_count, 'vulnerabilities' => (int) ( $scan->vulnerability_count ?? 0 ), 'outdated' => (int) ( $scan->outdated_count ?? 0 ), 'database_findings' => WPGUARD_Database_Scanner::findings_count( $scan_id ), 'trigger' => $automatic ? 'automatic' : 'manual' ), false );
		self::send_completion_notification( $scan );
	}

	/** @param object $scan */
	private static function send_completion_notification( $scan ): void {
		if ( ! WPGUARD_Settings::get( 'notifications_enabled' ) ) {
			return;
		}
		$threshold = (string) WPGUARD_Settings::get( 'scanner_notify_severity' );
		$file_notify = WPGUARD_Settings::get( 'scanner_notify_findings' ) && ( 'critical' === $threshold ? (int) $scan->critical_count > 0 : ( (int) $scan->critical_count + (int) $scan->high_count ) > 0 );
		$db_counts = WPGUARD_Database_Scanner::severity_counts( (int) $scan->id );
		$db_notify = WPGUARD_Settings::get( 'scanner_notify_findings' ) && ( 'critical' === $threshold ? (int) $db_counts['critical'] > 0 : ( (int) $db_counts['critical'] + (int) $db_counts['high'] ) > 0 );
		$new_vulnerabilities = WPGUARD_Settings::get( 'vulnerability_notify_findings' ) ? WPGUARD_Vulnerability_Monitor::new_vulnerability_count( (int) $scan->id ) : 0;
		if ( ! $file_notify && ! $db_notify && $new_vulnerabilities < 1 ) {
			return;
		}
		$recipients = WPGUARD_Notifications::recipients();
		if ( empty( $recipients ) ) {
			return;
		}
		WPGUARD_Language::with_notification_locale(
			static function () use ( $recipients, $scan ): void {
				$db_counts = WPGUARD_Database_Scanner::severity_counts( (int) $scan->id );
				$subject = sprintf(
					/* translators: %s: site name. */
					__( '[Hard Guard Security] Security scan findings — %s', 'hard-guard-security' ),
					wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES )
				);
				$message = implode( "\n", array(
					/* translators: %s: site URL. */
					sprintf( __( 'Site: %s', 'hard-guard-security' ), home_url( '/' ) ),
					/* translators: %d: scan ID. */
					sprintf( __( 'Scan ID: %d', 'hard-guard-security' ), (int) $scan->id ),
					__( 'Status:', 'hard-guard-security' ) . ' ' . self::scan_status_label( (string) $scan->status ),
					/* translators: %s: scan type. */
					sprintf( __( 'Type: %s', 'hard-guard-security' ), self::scan_display_label( $scan ) ),
					/* translators: %s: scan trigger. */
					sprintf( __( 'Run: %s', 'hard-guard-security' ), self::scan_trigger_label( $scan ) ),
					/* translators: %d: number of critical findings. */
					sprintf( __( 'Critical: %d', 'hard-guard-security' ), (int) $scan->critical_count ),
					/* translators: %d: number of high-severity findings. */
					sprintf( __( 'High: %d', 'hard-guard-security' ), (int) $scan->high_count ),
					/* translators: %d: number of suspicious findings. */
					sprintf( __( 'Suspicious: %d', 'hard-guard-security' ), (int) $scan->suspicious_count ),
					/* translators: %d: number of low-severity findings. */
					sprintf( __( 'Low: %d', 'hard-guard-security' ), (int) $scan->low_count ),
					__( 'Database findings:', 'hard-guard-security' ) . ' ' . WPGUARD_Database_Scanner::findings_count( (int) $scan->id ),
					__( 'Database Critical:', 'hard-guard-security' ) . ' ' . (int) ( $db_counts['critical'] ?? 0 ),
					__( 'Database High:', 'hard-guard-security' ) . ' ' . (int) ( $db_counts['high'] ?? 0 ),
					__( 'Database Suspicious:', 'hard-guard-security' ) . ' ' . (int) ( $db_counts['suspicious'] ?? 0 ),
					__( 'Vulnerabilities:', 'hard-guard-security' ) . ' ' . (int) ( $scan->vulnerability_count ?? 0 ),
					__( 'New vulnerability alerts:', 'hard-guard-security' ) . ' ' . WPGUARD_Vulnerability_Monitor::new_vulnerability_count( (int) $scan->id ),
					__( 'Outdated components:', 'hard-guard-security' ) . ' ' . (int) ( $scan->outdated_count ?? 0 ),
					__( 'Results:', 'hard-guard-security' ) . ' ' . admin_url( 'admin.php?page=wpguard-scanner&scan_id=' . (int) $scan->id ),
					'',
					__( 'Hard Guard Security Scanner reports focused high-confidence indicators. Review every finding before changing or deleting a file.', 'hard-guard-security' ),
				) );
				WPGUARD_Mailer::send( $recipients, $subject, $message, array( 'Content-Type: text/plain; charset=UTF-8' ) );
			}
		);
	}

	private static function fail( int $scan_id, string $message ): void {
		global $wpdb;
		$scan = self::get_scan( $scan_id );
		$automatic = $scan && self::is_automatic_scan( $scan );
		$clean_message = sanitize_textarea_field( $message );
		$wpdb->update( self::scans_table(), array( 'status' => 'failed', 'stage' => 'failed', 'error_message' => $clean_message, 'finished_at' => current_time( 'mysql', true ) ), array( 'id' => $scan_id ) );
		$actor = $automatic ? 'WP-Cron' : wp_get_current_user()->user_login;
		$log_message = $automatic ? __( 'An automatic security scan failed.', 'hard-guard-security' ) : __( 'A manual security scan failed.', 'hard-guard-security' );
		WPGUARD_Logger::log( 'scanner_failed', WPGUARD_IP::client_ip(), $actor, $log_message, array( 'scan_id' => $scan_id, 'error' => $clean_message, 'trigger' => $automatic ? 'automatic' : 'manual' ), false );
	}

	/** @param array<string,mixed> $values */
	private static function update_scan( int $scan_id, array $values ): void {
		global $wpdb;
		$wpdb->update( self::scans_table(), $values, array( 'id' => $scan_id ) );
	}

	/**
	 * Insert the WordPress core filename allowlist with a small number of SQL
	 * queries. scan_id + path_hash is unique, so INSERT IGNORE safely handles
	 * duplicates without an existence SELECT for every core file.
	 *
	 * @param array<string,string> $checksums
	 */
	private static function enqueue_core_allowlist_batch( int $scan_id, array $checksums, string $source ): void {
		global $wpdb;
		$table = self::scan_files_table();
		$rows = array();

		foreach ( $checksums as $relative_path => $expected_hash ) {
			$relative_path = self::clean_relative( (string) $relative_path );
			if ( '' === $relative_path || ! self::safe_relative( $relative_path ) ) {
				continue;
			}
			$rows[] = array(
				$scan_id,
				hash( 'sha256', $relative_path ),
				$relative_path,
				strtolower( (string) $expected_hash ),
				$source,
				'core',
				'pending',
				'',
			);
		}

		foreach ( array_chunk( $rows, 150 ) as $chunk ) {
			$placeholders = array();
			$args = array( $table );
			foreach ( $chunk as $row ) {
				$placeholders[] = '(%d,%s,%s,%s,%s,%s,%s,%s)';
				array_push( $args, ...$row );
			}
			$sql = 'INSERT IGNORE INTO %i (scan_id,path_hash,relative_path,expected_hash,checksum_source,scope,status,actual_hash) VALUES ' . implode( ',', $placeholders );
			$wpdb->query( $wpdb->prepare( $sql, $args ) );
		}
	}

	/**
	 * Queue locally discovered files using bounded bulk INSERTs. This keeps the
	 * discovery request fast on shared hosting and avoids a SELECT + INSERT pair
	 * for every PHP file. The unique scan_path key safely deduplicates rows.
	 *
	 * @param array<int,array{relative_path:string,source:string,scope:string}> $files
	 */
	private static function enqueue_actual_files_batch( int $scan_id, array $files ): bool {
		global $wpdb;
		if ( empty( $files ) ) {
			return true;
		}

		$table = self::scan_files_table();
		$rows = array();
		foreach ( $files as $file ) {
			$relative_path = self::clean_relative( (string) ( $file['relative_path'] ?? '' ) );
			if ( '' === $relative_path || ! self::safe_relative( $relative_path ) ) {
				continue;
			}
			$rows[] = array(
				$scan_id,
				hash( 'sha256', $relative_path ),
				$relative_path,
				'',
				(string) ( $file['source'] ?? '' ),
				(string) ( $file['scope'] ?? 'site' ),
				'pending',
				'',
			);
		}

		foreach ( array_chunk( $rows, 120 ) as $chunk ) {
			$placeholders = array();
			$args = array( $table );
			foreach ( $chunk as $row ) {
				$placeholders[] = '(%d,%s,%s,%s,%s,%s,%s,%s)';
				array_push( $args, ...$row );
			}
			$sql = 'INSERT IGNORE INTO %i (scan_id,path_hash,relative_path,expected_hash,checksum_source,scope,status,actual_hash) VALUES ' . implode( ',', $placeholders );
			if ( false === $wpdb->query( $wpdb->prepare( $sql, $args ) ) ) { return false; }
		}
		return true;
	}

	private static function enqueue_file( int $scan_id, string $relative_path, string $expected_hash, string $source, string $scope ): void {
		global $wpdb;
		$relative_path = self::clean_relative( $relative_path );
		if ( '' === $relative_path || ! self::safe_relative( $relative_path ) ) {
			return;
		}
		$path_hash = hash( 'sha256', $relative_path );
		$existing = $wpdb->get_row( $wpdb->prepare( 'SELECT id, expected_hash, checksum_source, scope FROM %i WHERE scan_id = %d AND path_hash = %s', self::scan_files_table(), $scan_id, $path_hash ) );
		if ( $existing ) {
			$updates = array();
			if ( '' !== $expected_hash && '' === (string) $existing->expected_hash ) {
				$updates['expected_hash'] = strtolower( $expected_hash );
				$updates['checksum_source'] = $source;
				$updates['scope'] = $scope;
			}
			if ( ! empty( $updates ) ) {
				$wpdb->update( self::scan_files_table(), $updates, array( 'id' => (int) $existing->id ) );
			}
			return;
		}
		$wpdb->insert(
			self::scan_files_table(),
			array(
				'scan_id'         => $scan_id,
				'path_hash'       => $path_hash,
				'relative_path'   => $relative_path,
				'expected_hash'   => strtolower( $expected_hash ),
				'checksum_source' => $source,
				'scope'           => $scope,
				'status'          => 'pending',
				'actual_hash'     => '',
			)
		);
	}

	/** Parse the fixed set of scope identifiers, including legacy combinations. */
	private static function custom_scope_parts( string $scope ): array {
		$allowed = array( 'plugins', 'themes', 'uploads', 'wp-admin', 'wp-content', 'wp-includes' );
		$parts = explode( '_', $scope );
		if ( array_diff( $parts, $allowed ) || count( $parts ) !== count( array_unique( $parts ) ) ) {
			return array();
		}
		return array_values( array_intersect( $allowed, $parts ) );
	}

	/** Resolve only administrator-selected, WordPress-defined directory groups. */
	private static function custom_scan_roots( string $scope, string $root ): array {
		$parts = self::custom_scope_parts( $scope );
		if ( empty( $parts ) ) {
			return array();
		}
		$directories = array();
		if ( in_array( 'plugins', $parts, true ) ) {
			$directories[] = WP_PLUGIN_DIR;
		}
		if ( in_array( 'themes', $parts, true ) ) {
			global $wp_theme_directories;
			$directories = array_merge( $directories, ! empty( $wp_theme_directories ) && is_array( $wp_theme_directories ) ? $wp_theme_directories : array( get_theme_root() ) );
		}
		if ( in_array( 'uploads', $parts, true ) ) {
			$directories[] = WPGUARD_Filesystem::uploads_root_dir();
		}
		if ( in_array( 'wp-admin', $parts, true ) ) {
			$directories[] = $root . '/wp-admin';
		}
		if ( in_array( 'wp-content', $parts, true ) ) {
			$directories[] = WP_CONTENT_DIR;
		}
		if ( in_array( 'wp-includes', $parts, true ) ) {
			$directories[] = $root . '/' . WPINC;
		}
		$roots = array();
		foreach ( $directories as $directory ) {
			$directory = self::normalise( (string) $directory );
			if ( $directory === $root || ! self::custom_real_path_inside( $directory, $root ) || ! is_dir( $directory ) || ! is_readable( $directory ) || self::skip_directory( $directory, 'custom' ) ) {
				return array();
			}
			$roots[] = $directory;
		}
		// Validate every selected directory first, then avoid traversing nested roots twice.
		$roots = array_values( array_unique( $roots ) );
		return array_values( array_filter( $roots, static function ( $directory ) use ( $roots ) {
			foreach ( $roots as $parent ) {
				if ( $parent !== $directory && 0 === strpos( $directory, $parent . '/' ) ) {
					return false;
				}
			}
			return true;
		} ) );
	}

	/** Refuse symlinks (including intermediate components), traversal and external paths. */
	private static function custom_real_path_inside( string $path, string $root ): bool {
		$path = self::normalise( $path );
		$root = self::normalise( $root );
		if ( '' === $root || 0 !== strpos( $path . '/', $root . '/' ) || $path === $root || ! self::safe_relative( substr( $path, strlen( $root ) + 1 ) ) ) {
			return false;
		}
		$real_root = realpath( $root );
		$real_path = realpath( $path );
		if ( false === $real_root || false === $real_path ) {
			return false;
		}
		return self::normalise( $real_path ) === self::normalise( $real_root ) . substr( $path, strlen( $root ) ) && ! is_link( $path );
	}

	private static function custom_path_allowed( string $path, array $context ): bool {
		$path = self::normalise( $path );
		$root = self::normalise( WPGUARD_Filesystem::wordpress_root_dir() );
		foreach ( (array) ( $context['custom_roots'] ?? array() ) as $directory ) {
			$directory = self::normalise( (string) $directory );
			if ( '' !== $directory && 0 === strpos( $path . '/', $directory . '/' ) && self::custom_real_path_inside( $path, $root ) ) {
				return true;
			}
		}
		return false;
	}

	private static function plugin_queue(): array {
		// Retained for compatibility with older serialized scan state.
		return array();
	}

	/** @param array<string,mixed> $context */
	private static function should_queue_actual( string $relative, string $type, int $size, int $mtime, array $context ): bool {
		if ( 'custom' === $type && ( ! self::safe_relative( $relative ) || ! self::custom_path_allowed( self::absolute_path( $relative ), $context ) ) ) {
			return false;
		}
		$relative = strtolower( self::clean_relative( $relative ) );
		if ( '' === $relative || self::is_quarantine_path( $relative ) ) {
			return false;
		}
		$max_bytes = max( MB_IN_BYTES, (int) ( $context['max_bytes'] ?? 5 * MB_IN_BYTES ) );
		if ( self::is_sc_persistence_candidate_path( $relative ) ) {
			return true;
		}
		if ( self::is_htaccess_path( $relative ) && ( WPGUARD_Settings::get( 'suspicious_htaccess_scanner' ) || self::is_upload_path( $relative ) ) ) {
			return $size <= 65536;
		}
		if ( self::is_core_directory_path( $relative ) ) {
			return true;
		}
		if ( in_array( $type, array( 'full', 'custom' ), true ) ) {
			return self::is_executable_path( $relative ) || self::is_double_extension( $relative ) || ( self::content_scannable( $relative, $size ) && ( self::hidden_php_target( $relative ) || in_array( strtolower( pathinfo( $relative, PATHINFO_EXTENSION ) ), array( '', 'js', 'mjs', 'cjs', 'html', 'htm', 'bak', 'tmp', 'dat', 'old' ), true ) ) );
		}
		if ( self::is_upload_path( $relative ) ) {
			return self::is_executable_path( $relative ) || self::is_double_extension( $relative ) || ( $size <= min( $max_bytes, 512 * 1024 ) && self::hidden_php_target( $relative ) );
		}
		if ( self::is_executable_path( $relative ) || self::is_double_extension( $relative ) ) {
			return true;
		}
		if ( $mtime >= (int) ( $context['recent_after'] ?? 0 ) && self::hidden_php_target( $relative ) ) {
			return true;
		}
		return false;
	}

	private static function is_sc_persistence_candidate_path( string $relative ): bool {
		$relative = strtolower( self::clean_relative( $relative ) );
		$basename = strtolower( basename( $relative ) );
		if ( in_array( $basename, array( '.user.ini', 'php.ini', '.htaccess' ), true ) ) {
			return true;
		}
		if ( in_array( $relative, array( 'wp-content/c1b12371.php', 'wp-content/db.php', 'wp-content/advanced-cache.php', 'wp-content/mu-plugins/hyper-engine-kit.php', 'wp-content/plugins/hyper-engine-kit/hyper-engine-kit.php' ), true ) ) {
			return true;
		}
		if ( preg_match( '#^wp-content/\.[^/]+\.(?:php(?:[0-9]+)?|phtml|pht|phar|phps|inc)$#i', $relative ) ) {
			return true;
		}
		if ( preg_match( '#^wp-content/[^/]+\.(?:php(?:[0-9]+)?|phtml|pht|phar|phps|inc)$#i', $relative ) && ! self::is_expected_wp_content_root_php( $relative ) ) {
			return true;
		}
		if ( preg_match( '#^wp-content/mu-plugins/\.[^/]+\.(?:php(?:[0-9]+)?|phtml|pht|phar|phps|inc)$#i', $relative ) ) {
			return true;
		}
		if ( preg_match( '#^wp-content/(?:uploads/.*|themes/[^/]+/.*|)?[a-f0-9]{10,64}\.zip$#i', $relative ) ) {
			return true;
		}
		return 1 === preg_match( '#^wp-content/themes/[^/]+/functions\.php$#i', $relative );
	}

	/** @param array<string,mixed> $context */
	private static function scope_for_actual( string $relative, array $context ): string {
		$relative = self::clean_relative( $relative );
		if ( self::is_core_directory_path( strtolower( $relative ) ) ) {
			return 'core_local';
		}
		return self::is_upload_path( strtolower( $relative ) ) ? 'uploads' : 'site';
	}

	/** @param array<string,mixed> $context */
	private static function source_for_actual( string $relative, array $context ): string {
		return '';
	}

	private static function skip_directory( string $absolute, string $scan_type ): bool {
		$relative = strtolower( self::relative_path( $absolute ) );
		if ( '' === $relative ) {
			return false;
		}
		if ( self::is_quarantine_path( $relative ) ) {
			return true;
		}
		$always = array( '.git', '.svn', 'node_modules' );
		foreach ( $always as $skip ) {
			if ( $relative === $skip || 0 === strpos( $relative, $skip . '/' ) ) {
				return true;
			}
		}
		if ( 'quick' === $scan_type ) {
					}
		return false;
	}

	private static function content_scannable( string $relative, int $size ): bool {
		$extension = strtolower( pathinfo( $relative, PATHINFO_EXTENSION ) );
		$allowed = array( 'js', 'mjs', 'cjs', 'bak', 'tmp', 'dat', 'old', 'pdf', 'html', 'htm', 'css', 'svg', 'xml', 'json', 'txt', 'log', 'conf', 'config', 'ini', 'htaccess', 'user.ini', 'ico', 'jpg', 'jpeg', 'png', 'gif', 'webp', 'bmp' );
		if ( self::is_code_extension( $relative ) ) { return true; }
		if ( '' === $extension ) {
			return $size <= 2 * MB_IN_BYTES;
		}
		return in_array( $extension, $allowed, true );
	}

	private static function image_extension( string $relative ): bool {
		return in_array( strtolower( pathinfo( $relative, PATHINFO_EXTENSION ) ), array( 'jpg', 'jpeg', 'png', 'gif', 'webp', 'bmp', 'ico' ), true );
	}
	/** Keep high-confidence code markers; distinguish ambiguous short tags in raster data. */
	private static function hidden_php_offset( string $content, string $relative ) {
		$pattern = '/<\?php(?:\s|$)|<\?=|<\?(?=\s+(?:\$|echo\b|eval\b|include\b|require\b))/i';
		$cursor = 0;
		$markers = 0;
		while ( preg_match( $pattern, $content, $match, PREG_OFFSET_CAPTURE, $cursor ) ) {
			$offset = (int) $match[0][1];
			$cursor = $offset + strlen( $match[0][0] );
			if ( ++$markers > 16 ) { return $offset; }
			if ( '<?=' !== $match[0][0] || ! self::image_extension( $relative ) || ! self::raster_payload_at( $content, $offset ) ) { return $offset; }
			$sample = substr( $content, $cursor, 8192 );
			$close = strpos( $sample, '?>' );
			if ( false !== $close ) {
				try { token_get_all( '<?=' . substr( $sample, 0, $close + 2 ), TOKEN_PARSE ); return $offset; }
				catch ( ParseError $error ) { /* Not a syntactically valid PHP fragment. */ }
			}
			if ( ! preg_match( '/^>/', $sample ) && ! preg_match( '/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F-\xFF]/', substr( $sample, 0, 64 ) ) ) { return $offset; }
			if ( preg_match( '/^\s*(?:\$|[\x27\x22(]|[a-z_][a-z0-9_]*\s*\()/i', $sample ) ) { return $offset; }
		}
		return false;
	}

	/**
	 * Confirm the complete container structure before discounting an ambiguous
	 * short PHP marker. Metadata, headers, trailing bytes and unknown formats
	 * are never classified as raster payload. This is not an image decoder.
	 */
	private static function raster_payload_at( string $data, int $offset ): bool {
		$n = strlen( $data );
		$inside = false;
		if ( 0 === strpos( $data, "\x89PNG\r\n\x1a\n" ) ) {
			$seen_data = false;
			for ( $i = 8, $steps = 0; $i + 12 <= $n && ++$steps <= 16384; $i = $end ) {
				$len = unpack( 'N', substr( $data, $i, 4 ) )[1];
				$type = substr( $data, $i + 4, 4 );
				if ( $len < 0 || $len > $n - $i - 12 || ! preg_match( '/^[A-Za-z]{4}$/D', $type ) ) { return false; }
				$end = $i + 12 + $len;
				if ( hash( 'crc32b', substr( $data, $i + 4, $len + 4 ), true ) !== substr( $data, $end - 4, 4 ) ) { return false; }
				if ( 8 === $i && ( 'IHDR' !== $type || 13 !== $len ) ) { return false; }
				if ( 8 !== $i && 'IHDR' === $type ) { return false; }
				if ( 'IEND' === $type ) { return 0 === $len && $seen_data && $inside; }
				if ( 'IDAT' === $type && $len > 0 ) { $seen_data = true; }
				if ( in_array( $type, array( 'IDAT', 'PLTE' ), true ) && $offset >= $i + 8 && $offset + 3 <= $end - 4 ) { $inside = true; }
			}
			return false;
		}
		if ( in_array( substr( $data, 0, 6 ), array( 'GIF87a', 'GIF89a' ), true ) && $n >= 13 ) {
			$i = 13; $packed = ord( $data[10] ); $seen_image = false; $steps = 0;
			if ( $packed & 128 ) {
				$end = $i + 3 * ( 2 << ( $packed & 7 ) );
				if ( $end > $n ) { return false; }
				$inside = $offset >= $i && $offset + 3 <= $end;
				$i = $end;
			}
			while ( $i < $n && ++$steps <= 100000 ) {
				$kind = ord( $data[$i++] );
				if ( 0x3b === $kind ) { return $inside && $seen_image; }
				$image = 0x2c === $kind;
				if ( $image ) {
					if ( $i + 9 > $n ) { return false; }
					$packed = ord( $data[$i + 8] ); $i += 9;
					if ( $packed & 128 ) {
						$end = $i + 3 * ( 2 << ( $packed & 7 ) );
						if ( $end > $n ) { return false; }
						$inside = $inside || ( $offset >= $i && $offset + 3 <= $end ); $i = $end;
					}
					if ( $i >= $n || ord( $data[$i] ) < 2 || ord( $data[$i] ) > 8 ) { return false; }
					++$i; $seen_image = true;
				} elseif ( 0x21 === $kind && $i < $n ) { ++$i; } else { return false; }
				$terminated = false;
				while ( $i < $n && ++$steps <= 100000 ) {
					$len = ord( $data[$i++] );
					if ( 0 === $len ) { $terminated = true; break; }
					$end = $i + $len;
					if ( $end > $n ) { return false; }
					if ( $image && $offset >= $i && $offset + 3 <= $end ) { $inside = true; }
					$i = $end;
				}
				if ( ! $terminated ) { return false; }
			}
			return false;
		}
		if ( 0 === strpos( $data, "\xff\xd8" ) ) {
			$i = 2; $scan = false; $seen_scan = false; $seen_frame = false;
			for ( $steps = 0; $i < $n && ++$steps <= 100000; ) {
				if ( $scan ) {
					$marker = strpos( $data, "\xff", $i );
					if ( false === $marker || $marker + 1 >= $n ) { return false; }
					if ( $offset >= $i && $offset + 3 <= $marker ) { $inside = true; }
					$j = $marker + 1;
					while ( $j < $n && "\xff" === $data[$j] ) { ++$j; }
					if ( $j >= $n ) { return false; }
					$code = ord( $data[$j] );
					if ( 0 === $code || ( $code >= 0xd0 && $code <= 0xd7 ) ) { $i = $j + 1; continue; }
					$i = $marker; $scan = false;
				}
				if ( $i + 1 >= $n || "\xff" !== $data[$i] ) { return false; }
				while ( $i < $n && "\xff" === $data[$i] ) { ++$i; }
				if ( $i >= $n ) { return false; }
				$code = ord( $data[$i++] );
				if ( 0xd9 === $code ) { return $inside && $seen_scan && $seen_frame; }
				if ( $i + 2 > $n || $code < 0xc0 || ( $code >= 0xd0 && $code <= 0xd8 ) ) { return false; }
				$len = unpack( 'n', substr( $data, $i, 2 ) )[1];
				if ( $len < 2 || $i + $len > $n ) { return false; }
				if ( in_array( $code, array( 0xc0, 0xc1, 0xc2, 0xc3, 0xc5, 0xc6, 0xc7, 0xc9, 0xca, 0xcb, 0xcd, 0xce, 0xcf ), true ) ) { $seen_frame = $len >= 8; }
				$i += $len; $scan = 0xda === $code; $seen_scan = $seen_scan || $scan;
			}
			return false;
		}
		if ( $n >= 20 && 'RIFF' === substr( $data, 0, 4 ) && 'WEBP' === substr( $data, 8, 4 ) ) {
			$size = unpack( 'V', substr( $data, 4, 4 ) )[1];
			if ( $size < 12 || $size > $n - 8 || $size % 2 ) { return false; }
			$limit = $size + 8; $seen_image = false;
			for ( $i = 12, $steps = 0; $i + 8 <= $limit && ++$steps <= 16384; $i = $end ) {
				$type = substr( $data, $i, 4 ); $len = unpack( 'V', substr( $data, $i + 4, 4 ) )[1];
				if ( $len < 0 || $len > $limit - $i - 8 ) { return false; }
				$start = $i + 8; $end = $start + $len + ( $len % 2 );
				if ( $end > $limit ) { return false; }
				$header = 0;
				if ( 'VP8 ' === $type && $len >= 10 && 0 === ( ord( $data[$start] ) & 1 ) && "\x9d\x01\x2a" === substr( $data, $start + 3, 3 ) ) { $header = 10; }
				if ( 'VP8L' === $type && $len >= 5 && "\x2f" === $data[$start] && 0 === ( ord( $data[$start + 4] ) & 0xe0 ) ) { $header = 5; }
				if ( 'ANMF' === $type || 'ANIM' === $type ) { return false; } // Unknown/animated layout: retain review.
				if ( in_array( $type, array( 'VP8 ', 'VP8L' ), true ) ) {
					if ( ! $header || $seen_image ) { return false; }
					$seen_image = true;
					if ( $offset >= $start + $header && $offset + 3 <= $start + $len ) { $inside = true; }
				}
			}
			return $i === $limit && $seen_image && $inside;
		}
		return false;
	}

	private static function hidden_php_target( string $relative ): bool {
		$extension = strtolower( pathinfo( $relative, PATHINFO_EXTENSION ) );
		return in_array( $extension, array( 'jpg', 'jpeg', 'png', 'gif', 'webp', 'bmp', 'ico', 'svg', 'pdf' ), true );
	}

	private static function is_code_extension( string $relative ): bool {
		return self::is_executable_path( $relative );
	}

	private static function is_executable_path( string $relative ): bool {
		return 1 === preg_match( '/\.(?:php(?:[0-9]+)?|phtml|pht|phar|phps|inc)$/i', $relative );
	}

	private static function is_double_extension( string $relative ): bool {
		return 1 === preg_match( '/\.(?:jpe?g|png|gif|webp|bmp|ico|txt|log|pdf|zip)\.(?:php(?:[0-9]+)?|phtml|pht|phar|phps|inc)$/i', $relative );
	}


	private static function is_htaccess_path( string $relative ): bool {
		return '.htaccess' === strtolower( basename( str_replace( '\\', '/', $relative ) ) );
	}

	private static function is_upload_path( string $relative ): bool {
		$uploads = wp_get_upload_dir();
		if ( empty( $uploads['basedir'] ) ) {
			return false;
		}
		$base = strtolower( self::relative_path( (string) $uploads['basedir'] ) );
		return $relative === $base || 0 === strpos( $relative, trailingslashit( $base ) );
	}

	private static function is_core_directory_path( string $relative ): bool {
		return 'wp-admin' === $relative || 0 === strpos( $relative, 'wp-admin/' ) || 'wp-includes' === $relative || 0 === strpos( $relative, 'wp-includes/' );
	}

	private static function safe_excerpt( string $content, int $offset, string $relative ): string {
		return WPGUARD_Behavioural_Heuristics::safe_report_excerpt( $content, $offset, $relative );
	}

	/** @return array<string,mixed> */
	private static function decode_context( $scan ): array {
		$context = json_decode( (string) $scan->context, true );
		return is_array( $context ) ? $context : array();
	}

	/** @return array<string,mixed> */
	private static function ignored_hashes(): array {
		$value = get_option( self::OPTION_IGNORED_HASHES, array() );
		return is_array( $value ) ? $value : array();
	}

	private static function severity( int $score ): string {
		if ( $score >= 100 ) {
			return 'critical';
		}
		if ( $score >= 80 ) {
			return 'high';
		}
		if ( $score >= 50 ) {
			return 'suspicious';
		}
		if ( $score >= 20 ) {
			return 'low';
		}
		return 'informational';
	}

	public static function scan_status_label( string $status ): string {
		$labels = array(
			'running'   => __( 'Running', 'hard-guard-security' ),
			'completed' => __( 'Completed', 'hard-guard-security' ),
			'completed_large' => __( 'Completed with large files', 'hard-guard-security' ),
			'completed_limited' => __( 'Completed with limitations', 'hard-guard-security' ),
			'incomplete' => __( 'Incomplete', 'hard-guard-security' ),
			'stopped'   => __( 'Stopped', 'hard-guard-security' ),
			'failed'    => __( 'Failed', 'hard-guard-security' ),
		);
		return $labels[ $status ] ?? $status;
	}

	public static function scan_display_label( $scan ): string {
		$label = self::scan_type_label( (string) $scan->scan_type );
		if ( 'custom' !== (string) $scan->scan_type ) {
			return $label;
		}
		$context = self::decode_context( $scan );
		$scopes = array(
			'plugins' => __( 'Plugins', 'hard-guard-security' ),
			'themes' => __( 'Themes', 'hard-guard-security' ),
			'plugins_themes' => __( 'Plugins and Themes', 'hard-guard-security' ),
			'uploads' => __( 'Uploads', 'hard-guard-security' ),
			'plugins_uploads' => __( 'Plugins and Uploads', 'hard-guard-security' ),
			'themes_uploads' => __( 'Themes and Uploads', 'hard-guard-security' ),
			'plugins_themes_uploads' => __( 'Plugins, Themes and Uploads', 'hard-guard-security' ),
		);
		$scope = (string) ( $context['custom_scope'] ?? '' );
		if ( isset( $scopes[ $scope ] ) ) {
			$label .= ' — ' . $scopes[ $scope ];
		} else {
			$names = array();
			foreach ( self::custom_scope_parts( $scope ) as $part ) {
				$names[] = $scopes[ $part ] ?? $part;
			}
			if ( ! empty( $names ) ) {
				$label .= ' — ' . implode( ', ', $names );
			}
		}
		if ( ! empty( $context['database_scan']['enabled'] ) ) {
			$label .= ' + ' . __( 'Database Scan', 'hard-guard-security' );
		}
		return $label;
	}

	public static function scan_type_label( string $type ): string {
		$labels = array(
			'quick' => __( 'Quick Scan', 'hard-guard-security' ),
			'full'  => __( 'Full Scan', 'hard-guard-security' ),
			'custom' => __( 'Custom Scan', 'hard-guard-security' ),
			'database' => __( 'Database Scan', 'hard-guard-security' ),
		);
		return $labels[ $type ] ?? $type;
	}

	public static function severity_label( string $severity ): string {
		$labels = array(
			'critical'      => __( 'Critical', 'hard-guard-security' ),
			'high'          => __( 'High', 'hard-guard-security' ),
			'suspicious'    => __( 'Suspicious', 'hard-guard-security' ),
			'low'           => __( 'Low', 'hard-guard-security' ),
			'informational' => __( 'Informational', 'hard-guard-security' ),
		);
		return $labels[ $severity ] ?? $severity;
	}

	public static function quarantine_status_label( string $status ): string {
		$labels = array(
			'quarantined' => __( 'Quarantined', 'hard-guard-security' ),
			'restored'    => __( 'Restored', 'hard-guard-security' ),
		);
		return $labels[ $status ] ?? $status;
	}

	private static function stage_label( string $stage ): string {
		$labels = array(
			'core_allowlist'   => __( 'Migrating legacy scanner state', 'hard-guard-security' ),
			'core_checksums'   => __( 'Migrating legacy scanner state', 'hard-guard-security' ),
			'plugin_checksums' => __( 'Updating legacy scan state', 'hard-guard-security' ),
			'discover'         => __( 'Indexing WordPress files locally', 'hard-guard-security' ),
			'scan'             => __( 'Scanning file contents', 'hard-guard-security' ),
			'database'         => __( 'Scanning database content', 'hard-guard-security' ),
			'vulnerabilities'  => __( 'Checking vulnerabilities and installed versions', 'hard-guard-security' ),
			'completed'        => __( 'Completed', 'hard-guard-security' ),
			'completed_large' => __( 'Completed with large files', 'hard-guard-security' ),
			'completed_limited' => __( 'Completed with limitations', 'hard-guard-security' ),
			'incomplete'       => __( 'Incomplete', 'hard-guard-security' ),
			'stopped'          => __( 'Stopped', 'hard-guard-security' ),
			'failed'           => __( 'Failed', 'hard-guard-security' ),
		);
		return $labels[ $stage ] ?? $stage;
	}

	private static function clean_relative( string $path ): string {
		return ltrim( str_replace( '\\', '/', $path ), '/' );
	}

	private static function safe_relative( string $path ): bool {
		return '' !== $path && false === strpos( $path, "\0" ) && ! preg_match( '#(?:^|/)\.\.(?:/|$)#', $path );
	}

	private static function normalise( string $path ): string {
		return rtrim( function_exists( 'wp_normalize_path' ) ? wp_normalize_path( $path ) : str_replace( '\\', '/', $path ), '/' );
	}

	private static function relative_path( string $absolute ): string {
		$root = trailingslashit( self::normalise( WPGUARD_Filesystem::wordpress_root_dir() ) );
		$path = self::normalise( $absolute );
		return 0 === strpos( $path . '/', $root ) ? ltrim( substr( $path, strlen( rtrim( $root, '/' ) ) ), '/' ) : $path;
	}

	private static function absolute_path( string $relative ): string {
		$root = WPGUARD_Filesystem::wordpress_root_dir();
		return '' === $root ? '' : self::normalise( trailingslashit( $root ) . self::clean_relative( $relative ) );
	}

	private static function is_absolute_filesystem_path( string $path ): bool {
		$path = str_replace( '\\', '/', trim( $path ) );
		return '' !== $path && ( '/' === $path[0] || 1 === preg_match( '/^[A-Za-z]:\//', $path ) );
	}

	private static function path_inside_root( string $absolute ): bool {
		$root = trailingslashit( self::normalise( WPGUARD_Filesystem::wordpress_root_dir() ) );
		$path = self::normalise( $absolute );
		return $path === rtrim( $root, '/' ) || 0 === strpos( $path . '/', $root );
	}

	public static function quarantine_allowed(): bool {
		return current_user_can( 'manage_options' ) && current_user_can( 'update_plugins' ) && current_user_can( 'update_core' )
			&& ( ! is_multisite() || ( is_main_site() && is_super_admin() ) )
			&& wp_is_file_mod_allowed( 'wpguard_quarantine' ) && ( ! defined( 'FS_METHOD' ) || 'direct' === FS_METHOD );
	}

	private static function quarantine_target( string $relative ): string {
		if ( '' === $relative || strlen( $relative ) > 1024 || preg_match( '/[\\\\:\x00-\x1f\x7f]/', $relative ) || preg_match( '#(?:^|/)(?:\.{1,2})?(?:/|$)#', $relative ) ) { return ''; }
		$root_path = WPGUARD_Filesystem::wordpress_root_dir();
		$root = '' !== $root_path ? realpath( $root_path ) : false;
		if ( false === $root ) { return ''; }
		$target = self::normalise( $root ) . '/' . $relative;
		clearstatcache( true );
		return self::canonical_parent( $target ) && ! is_link( $target ) && ( ! file_exists( $target ) || is_file( $target ) ) ? $target : '';
	}

	private static function canonical_parent( string $path ): bool {
		if ( '' === $path ) { return false; }
		clearstatcache( true );
		$parent = realpath( dirname( $path ) );
		return false !== $parent && self::normalise( $parent ) === self::normalise( dirname( $path ) );
	}

	private static function quarantine_file_stat( string $path ) {
		if ( ! self::canonical_parent( $path ) ) { return false; }
		$st = @lstat( $path );
		return is_array( $st ) && ( $st['mode'] & 0170000 ) === 0100000 && 1 === $st['nlink'] && ( $st['mode'] & 07000 ) === 0 ? $st : false;
	}

	private static function quarantine_same( $a, $b ): bool {
		return is_array( $a ) && is_array( $b ) && $a['dev'] === $b['dev'] && $a['ino'] === $b['ino'] && $a['nlink'] === $b['nlink'] && $a['uid'] === $b['uid'] && $a['gid'] === $b['gid'] && $a['mode'] === $b['mode'];
	}

	private static function safe_existing_file( string $absolute ): bool {
		return '' !== $absolute && self::quarantine_file_stat( $absolute ) && is_readable( $absolute );
	}

	/** Exclusive creation with bounded streaming; never overwrites an existing file. */
	private static function quarantine_copy( string $source, string $target, string $hash, array $stat, int $mode, array $metadata = array() ) {
		if ( $stat['size'] > 104857600 || ! self::canonical_parent( $target ) || ! self::quarantine_same( $stat, self::quarantine_file_stat( $source ) ) ) { return false; }
		$parent_stat = @stat( dirname( $target ) );
		$in = @fopen( $source, 'rb' );
		if ( false === $in ) { return false; }
		$out = false; $created = false; $ok = false;
		try {
			if ( ! @flock( $in, LOCK_SH | LOCK_NB ) || ! self::quarantine_same( $stat, fstat( $in ) ) || ! self::quarantine_same( $stat, self::quarantine_file_stat( $source ) ) ) { return false; }
			if ( ! self::canonical_parent( $target ) || ! self::quarantine_same( $parent_stat, @stat( dirname( $target ) ) ) ) { return false; }
			$old = umask( 0077 );
			try { $out = @fopen( $target, 'x+b' ); } finally { umask( $old ); }
			if ( false === $out ) { return false; }
			$created = fstat( $out );
			if ( ! self::quarantine_same( $created, self::quarantine_file_stat( $target ) ) || ! self::quarantine_same( $parent_stat, @stat( dirname( $target ) ) ) ) { return false; }
			if ( @stream_copy_to_stream( $in, $out, 104857601 ) !== $stat['size'] || ! @fflush( $out ) || ! @rewind( $out ) ) { return false; }
			$ctx = hash_init( 'sha256' ); hash_update_stream( $ctx, $out );
			if ( ! hash_equals( $hash, hash_final( $ctx ) ) || ! self::quarantine_same( $stat, self::quarantine_file_stat( $source ) ) || ! self::quarantine_same( $created, self::quarantine_file_stat( $target ) ) ) { return false; }
			if ( isset( $metadata['original_uid'] ) && (int) $metadata['original_uid'] !== $created['uid'] && function_exists( 'chown' ) ) { @chown( $target, (int) $metadata['original_uid'] ); }
			if ( isset( $metadata['original_gid'] ) && (int) $metadata['original_gid'] !== $created['gid'] && function_exists( 'chgrp' ) ) { @chgrp( $target, (int) $metadata['original_gid'] ); }
			if ( ! @chmod( $target, $mode & 0777 ) ) { return false; }
			$final = self::quarantine_file_stat( $target );
			if ( ! self::quarantine_same( fstat( $out ), $final ) || ! hash_equals( $hash, (string) @hash_file( 'sha256', $target ) ) || ( $final['mode'] & 0777 ) !== $mode || ( isset( $metadata['original_uid'] ) && (int) $metadata['original_uid'] !== $final['uid'] ) || ( isset( $metadata['original_gid'] ) && (int) $metadata['original_gid'] !== $final['gid'] ) ) { return false; }
			$ok = true; return $final;
		} finally {
			if ( is_resource( $out ) ) {
				$opened = fstat( $out ); fclose( $out );
				if ( ! $ok && self::quarantine_same( $opened, self::quarantine_file_stat( $target ) ) ) { @unlink( $target ); }
			}
			fclose( $in );
		}
	}

	private static function quarantine_unlink( string $path, array $stat, string $hash ): bool {
		if ( ! self::canonical_parent( $path ) ) { return false; }
		$parent = @stat( dirname( $path ) );
		return self::quarantine_same( $stat, self::quarantine_file_stat( $path ) ) && hash_equals( $hash, (string) @hash_file( 'sha256', $path ) ) && self::quarantine_same( $parent, @stat( dirname( $path ) ) ) && self::quarantine_same( $stat, self::quarantine_file_stat( $path ) ) && @unlink( $path );
	}

	private static function protected_from_quarantine( string $absolute ): bool {
		$relative = strtolower( self::relative_path( $absolute ) );
		$protected = array( 'wp-config.php', '.htaccess', 'index.php', 'wp-load.php', 'wp-settings.php', 'wp-blog-header.php', 'wp-admin/admin.php' );
		if ( in_array( $relative, $protected, true ) ) {
			return true;
		}
		$wpguard = strtolower( self::relative_path( WPGUARD_DIR ) );
		return $relative === $wpguard || 0 === strpos( $relative, trailingslashit( $wpguard ) );
	}

	private static function quarantine_candidates(): array {
		$root = WPGUARD_Filesystem::wordpress_root_dir();
		$paths = array();
		if ( defined( 'WPGUARD_QUARANTINE_DIR' ) && is_string( WPGUARD_QUARANTINE_DIR ) && self::is_absolute_filesystem_path( WPGUARD_QUARANTINE_DIR ) ) { $paths[] = self::normalise( WPGUARD_QUARANTINE_DIR ); }
		if ( '' !== $root ) { $paths[] = self::normalise( dirname( untrailingslashit( $root ) ) . '/.wpguard-quarantine' ); }
		return array_unique( $paths );
	}

	/** A path outside known public trees is required; HTTP aliases still require hosting configuration. */
	private static function private_quarantine_directory( string $candidate ): bool {
		if ( ! self::is_absolute_filesystem_path( $candidate ) || ! self::canonical_parent( $candidate ) || is_link( $candidate ) ) { return false; }
		$public = array( WPGUARD_Filesystem::wordpress_root_dir(), WPGUARD_Filesystem::home_root_dir(), WPGUARD_Filesystem::uploads_root_dir(), defined( 'WP_CONTENT_DIR' ) ? WP_CONTENT_DIR : '' );
		$doc = isset( $_SERVER['DOCUMENT_ROOT'] ) && is_string( $_SERVER['DOCUMENT_ROOT'] ) && '' !== $_SERVER['DOCUMENT_ROOT'] ? realpath( $_SERVER['DOCUMENT_ROOT'] ) : false;
		$explicit = defined( 'WPGUARD_QUARANTINE_DIR' ) && is_string( WPGUARD_QUARANTINE_DIR ) && self::normalise( WPGUARD_QUARANTINE_DIR ) === $candidate;
		if ( false === $doc && ! $explicit ) { return false; }
		if ( false !== $doc ) { $public[] = $doc; }
		foreach ( $public as $path ) {
			if ( '' === $path ) { continue; }
			$real = realpath( $path );
			$root = self::normalise( false === $real ? $path : $real );
			if ( '' === $root || $candidate === $root || 0 === strpos( $candidate . '/', $root . '/' ) || 0 === strpos( $root . '/', $candidate . '/' ) ) { return false; }
		}
		return true;
	}

	private static function valid_quarantine_storage( string $stored ): bool {
		$dir = dirname( $stored );
		if ( ! preg_match( '/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}\.quarantine$/iD', basename( $stored ) ) || ! in_array( $dir, self::quarantine_candidates(), true ) || ! self::private_quarantine_directory( $dir ) ) { return false; }
		$st = @lstat( $dir );
		return is_array( $st ) && ( $st['mode'] & 0170000 ) === 0040000 && ( $st['mode'] & 0077 ) === 0 && ( ! function_exists( 'posix_geteuid' ) || $st['uid'] === posix_geteuid() );
	}

	/** @return string|WP_Error */
	private static function quarantine_directory() {
		foreach ( self::quarantine_candidates() as $candidate ) {
			if ( ! self::private_quarantine_directory( $candidate ) ) { continue; }
			if ( ! is_dir( $candidate ) && ! @mkdir( $candidate, 0700 ) ) { continue; }
			if ( ! self::valid_quarantine_storage( $candidate . '/00000000-0000-0000-0000-000000000000.quarantine' ) || ! is_writable( $candidate ) ) { continue; }
			return $candidate;
		}
		return new WP_Error( 'wpguard_quarantine_unavailable', __( 'No private writable quarantine directory with owner-only permissions is available. Configure WPGUARD_QUARANTINE_DIR outside every public web directory with your hosting provider.', 'hard-guard-security' ) );
	}

	private static function is_quarantine_path( string $relative ): bool {
		$relative = strtolower( trim( self::clean_relative( $relative ), '/' ) );
		$candidates = array();
		$uploads_dir = WPGUARD_Filesystem::uploads_root_dir();
		if ( '' !== $uploads_dir ) {
			$content_candidate = self::relative_path( trailingslashit( $uploads_dir ) . 'wpguard-quarantine' );
			if ( self::safe_relative( $content_candidate ) ) {
				$candidates[] = strtolower( trim( self::clean_relative( $content_candidate ), '/' ) );
			}
		}
		if ( defined( 'WPGUARD_QUARANTINE_DIR' ) && is_string( WPGUARD_QUARANTINE_DIR ) && self::path_inside_root( WPGUARD_QUARANTINE_DIR ) ) {
			$custom_candidate = self::relative_path( WPGUARD_QUARANTINE_DIR );
			if ( self::safe_relative( $custom_candidate ) ) {
				$candidates[] = strtolower( trim( self::clean_relative( $custom_candidate ), '/' ) );
			}
		}
		foreach ( array_unique( array_filter( $candidates ) ) as $candidate ) {
			if ( $relative === $candidate || 0 === strpos( $relative, $candidate . '/' ) ) {
				return true;
			}
		}
		return false;
	}
}
