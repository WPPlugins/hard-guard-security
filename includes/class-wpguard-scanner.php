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
	private const DISCOVERY_DIRS_BATCH  = 24;
	private const SCAN_FILES_BATCH      = 10;
	private const MAX_FINDINGS_PER_SCAN = 2000;
	private const OPTION_IGNORED_HASHES = 'wpguard_scanner_ignored_hashes';

	/** @return array<string,mixed> */
	public static function start( string $type, int $user_id, string $trigger = 'manual', bool $database_scan = false ): array {
		global $wpdb;
		$type = 'full' === $type ? 'full' : 'quick';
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
		$root     = self::normalise( WPGUARD_Filesystem::wordpress_root_dir() );
		if ( '' === $root ) {
			return array( 'error' => __( 'Hard Guard Security could not determine the WordPress installation directory.', 'hard-guard-security' ) );
		}
		$context  = array(
			'root'                  => $root,
			'dir_queue'             => array( $root ),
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
				'stage'           => 'core_allowlist',
				'total_files'     => 0,
				'processed_files' => 0,
				'findings_count'  => 0,
				'critical_count'  => 0,
				'high_count'      => 0,
				'suspicious_count'=> 0,
				'low_count'       => 0,
				'current_file'    => '',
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
			$message = 'automatic' === $trigger ? __( 'An automatic security scan was started.', 'hard-guard-security' ) : __( 'A manual malware scan was started.', 'hard-guard-security' );
			WPGUARD_Logger::log( 'scanner_started', WPGUARD_IP::client_ip(), $actor, $message, array( 'scan_id' => $scan_id, 'type' => $type, 'trigger' => $trigger, 'database_scan' => $database_scan ? 1 : 0 ), false );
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
			$progress = 2;
		} elseif ( 'plugin_checksums' === $stage ) {
			$progress = 4;
		} elseif ( 'discover' === $stage ) {
			$progress = 9;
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
			$progress = $db_total_units > 0 ? 82 + (int) floor( 10 * min( $db_done_units, $db_total_units ) / $db_total_units ) : 82;
		} elseif ( 'vulnerabilities' === $stage ) {
			$progress = 96;
		} elseif ( 'completed' === $stage ) {
			$progress = 100;
		} elseif ( in_array( (string) $scan->status, array( 'stopped', 'failed' ), true ) ) {
			$progress = $total > 0 ? min( 99, 10 + (int) floor( 90 * min( $processed, $total ) / $total ) ) : 0;
		}

		$context = self::decode_context( $scan );
		$database_state = isset( $context['database_scan'] ) && is_array( $context['database_scan'] ) ? $context['database_scan'] : array();

		return array(
			'scan_id'          => (int) $scan->id,
			'type'             => (string) $scan->scan_type,
			'type_label'       => self::scan_type_label( (string) $scan->scan_type ),
			'status'           => (string) $scan->status,
			'status_label'     => self::scan_status_label( (string) $scan->status ),
			'stage'            => $stage,
			'stage_label'      => self::stage_label( $stage ),
			'progress'         => max( 0, min( 100, $progress ) ),
			'total_files'      => $total,
			'processed_files'  => $processed,
			'findings_count'   => (int) $scan->findings_count,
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
		global $wpdb;
		$finding = $wpdb->get_row( $wpdb->prepare( 'SELECT id, scan_id, severity, score, relative_path, path_hash, file_hash, file_size, modified_at, line_number, rules, excerpt, checksum_status, status, created_at FROM %i WHERE id = %d', self::findings_table(), $finding_id ) );
		if ( ! $finding || 'open' !== (string) $finding->status ) {
			return array( 'error' => __( 'This finding cannot be quarantined.', 'hard-guard-security' ) );
		}
		$absolute = self::absolute_path( (string) $finding->relative_path );
		if ( ! self::safe_existing_file( $absolute ) ) {
			return array( 'error' => __( 'The file is missing, unreadable, outside WordPress, or is a symbolic link.', 'hard-guard-security' ) );
		}
		if ( self::protected_from_quarantine( $absolute ) ) {
			return array( 'error' => __( 'Hard Guard Security refuses to quarantine this critical bootstrap/configuration file or its own active files.', 'hard-guard-security' ) );
		}
		$directory = self::quarantine_directory();
		if ( is_wp_error( $directory ) ) {
			return array( 'error' => $directory->get_error_message() );
		}
		$stored_name = wp_generate_uuid4() . '.quarantine';
		$stored_path = trailingslashit( $directory ) . $stored_name;
		$hash        = @hash_file( 'sha256', $absolute ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
		$mode        = @fileperms( $absolute ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
		$metadata    = array(
			'original_mode'  => false === $mode ? null : ( $mode & 0777 ),
			'original_mtime' => @filemtime( $absolute ), // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
		);

		$filesystem = WPGUARD_Filesystem::instance();
		$moved = $filesystem->move( $absolute, $stored_path, false );
		if ( ! $moved ) {
			return array( 'error' => __( 'The hosting filesystem did not allow Hard Guard Security to move this file.', 'hard-guard-security' ) );
		}
		$filesystem->chmod( $stored_path, 0600 );
		$wpdb->insert(
			self::quarantine_table(),
			array(
				'finding_id'     => $finding_id,
				'scan_id'        => (int) $finding->scan_id,
				'original_path'  => (string) $finding->relative_path,
				'stored_path'    => $stored_path,
				'file_hash'      => is_string( $hash ) ? $hash : '',
				'file_size'      => (int) $finding->file_size,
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
			$filesystem->move( $stored_path, $absolute, false );
			return array( 'error' => __( 'The file was not quarantined because Hard Guard Security could not record the operation in the database.', 'hard-guard-security' ) );
		}
		$wpdb->update( self::findings_table(), array( 'status' => 'quarantined' ), array( 'id' => $finding_id ) );
		self::refresh_open_finding_counts( (int) $finding->scan_id );
		WPGUARD_Logger::log( 'scanner_file_quarantined', WPGUARD_IP::client_ip(), wp_get_current_user()->user_login, __( 'A suspicious file was moved to quarantine.', 'hard-guard-security' ), array( 'finding_id' => $finding_id, 'path' => (string) $finding->relative_path ), false );
		return array( 'success' => true, 'quarantine_id' => $quarantine_id );
	}

	/** @return array<string,mixed> */
	public static function restore_quarantine( int $quarantine_id, int $user_id ): array {
		global $wpdb;
		$row = $wpdb->get_row( $wpdb->prepare( 'SELECT id, finding_id, scan_id, original_path, stored_path, file_hash, file_size, metadata, quarantined_by, quarantined_at, restored_by, restored_at, status FROM %i WHERE id = %d', self::quarantine_table(), $quarantine_id ) );
		$filesystem = WPGUARD_Filesystem::instance();
		if ( ! $row || 'quarantined' !== (string) $row->status || ! $filesystem->is_file( (string) $row->stored_path ) ) {
			return array( 'error' => __( 'The quarantined file is unavailable.', 'hard-guard-security' ) );
		}
		$destination = self::absolute_path( (string) $row->original_path );
		if ( ! self::path_inside_root( $destination ) || $filesystem->exists( $destination ) ) {
			return array( 'error' => __( 'The original path is unsafe or already contains another file. Hard Guard Security will not overwrite it.', 'hard-guard-security' ) );
		}
		$parent = dirname( $destination );
		if ( ! $filesystem->is_dir( $parent ) || ! $filesystem->is_writable( $parent ) ) {
			return array( 'error' => __( 'The original directory is not writable.', 'hard-guard-security' ) );
		}
		$moved = $filesystem->move( (string) $row->stored_path, $destination, false );
		if ( ! $moved ) {
			return array( 'error' => __( 'The hosting filesystem did not allow Hard Guard Security to restore this file.', 'hard-guard-security' ) );
		}
		$metadata = json_decode( (string) $row->metadata, true );
		if ( is_array( $metadata ) && isset( $metadata['original_mode'] ) && is_int( $metadata['original_mode'] ) ) {
			$filesystem->chmod( $destination, $metadata['original_mode'] );
		}
		$wpdb->update( self::quarantine_table(), array( 'status' => 'restored', 'restored_by' => $user_id, 'restored_at' => current_time( 'mysql', true ) ), array( 'id' => $quarantine_id ) );
		$wpdb->update( self::findings_table(), array( 'status' => 'restored' ), array( 'id' => (int) $row->finding_id ) );
		self::refresh_open_finding_counts( (int) $row->scan_id );
		WPGUARD_Logger::log( 'scanner_file_restored', WPGUARD_IP::client_ip(), wp_get_current_user()->user_login, __( 'A file was restored from quarantine.', 'hard-guard-security' ), array( 'quarantine_id' => $quarantine_id, 'path' => (string) $row->original_path ), false );
		return array( 'success' => true );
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
				'excerpt'         => (string) $row->excerpt,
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
		global $wp_version, $wp_local_package;
		if ( ! function_exists( 'get_core_checksums' ) ) {
			$include = WPGUARD_Filesystem::admin_path( 'includes/update.php' );
			if ( is_readable( $include ) ) {
				require_once $include;
			}
		}
		$context = self::decode_context( $scan );
		if ( function_exists( 'get_core_checksums' ) ) {
			$version   = is_string( $wp_version ) ? $wp_version : get_bloginfo( 'version' );
			$locale    = ! empty( $wp_local_package ) ? (string) $wp_local_package : get_locale();
			$checksums = get_core_checksums( $version, $locale );
			if ( is_array( $checksums ) ) {
				foreach ( $checksums as $path => $hash ) {
					/*
					 * Scanner uses the official list only as a filename allowlist
					 * for wp-admin/wp-includes. Modified and missing Core files
					 * are handled by Tools > File Integrity, not malware findings.
					 */
					self::enqueue_file( (int) $scan->id, (string) $path, (string) $hash, 'wordpress-core-allowlist:' . $version . ':' . $locale, 'core' );
				}
			} else {
				$context['notes'][] = __( 'The official WordPress core filename allowlist was unavailable. Unexpected core-file detection may be less precise.', 'hard-guard-security' );
			}
		} else {
			$context['notes'][] = __( 'WordPress core filename allowlist support was unavailable.', 'hard-guard-security' );
		}
		self::update_scan(
			(int) $scan->id,
			array(
				'stage'        => 'discover',
				'context'      => wp_json_encode( $context ),
				'current_file' => __( 'Indexing WordPress directories…', 'hard-guard-security' ),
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
		$queue   = isset( $context['dir_queue'] ) && is_array( $context['dir_queue'] ) ? $context['dir_queue'] : array();
		$root    = (string) ( $context['root'] ?? self::normalise( WPGUARD_Filesystem::wordpress_root_dir() ) );
		$processed_dirs = 0;
		$current = '';
		while ( ! empty( $queue ) && $processed_dirs < self::DISCOVERY_DIRS_BATCH ) {
			$directory = array_shift( $queue );
			$directory = self::normalise( (string) $directory );
			$current   = self::relative_path( $directory );
			++$processed_dirs;
			++$context['directories_processed'];
			if ( ! self::path_inside_root( $directory ) || ! is_dir( $directory ) || is_link( $directory ) || self::skip_directory( $directory, (string) $scan->scan_type ) ) {
				continue;
			}
			$items = @scandir( $directory ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
			if ( ! is_array( $items ) ) {
				continue;
			}
			foreach ( $items as $name ) {
				if ( '.' === $name || '..' === $name ) {
					continue;
				}
				$absolute = self::normalise( $directory . '/' . $name );
				if ( is_link( $absolute ) ) {
					// Symlinks are skipped for safety but are not malware findings.
					continue;
				}
				if ( is_dir( $absolute ) ) {
					$queue[] = $absolute;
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
				$scope  = self::scope_for_actual( $relative, $context );
				$source = self::source_for_actual( $relative, $context );
				self::enqueue_file( (int) $scan->id, $relative, '', $source, $scope );
			}
			$count = (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM %i WHERE scan_id = %d', self::scan_files_table(), (int) $scan->id ) );
			if ( $count >= self::MAX_FILES ) {
				$context['truncated'] = true;
				$queue = array();
				break;
			}
		}
		$context['dir_queue'] = array_values( $queue );
		if ( empty( $queue ) ) {
			$total = (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM %i WHERE scan_id = %d', self::scan_files_table(), (int) $scan->id ) );
			self::update_scan( (int) $scan->id, array( 'stage' => 'scan', 'total_files' => $total, 'context' => wp_json_encode( $context ), 'current_file' => __( 'File index completed', 'hard-guard-security' ) ) );
			return;
		}
		self::update_scan( (int) $scan->id, array( 'context' => wp_json_encode( $context ), 'current_file' => $current ) );
	}

	/** @param object $scan */
	private static function scan_batch( $scan ): void {
		global $wpdb;
		$rows = $wpdb->get_results( $wpdb->prepare( 'SELECT id, scan_id, path_hash, relative_path, expected_hash, checksum_source, scope, status, actual_hash FROM %i WHERE scan_id = %d AND status = \'pending\' ORDER BY id ASC LIMIT %d', self::scan_files_table(), (int) $scan->id, self::SCAN_FILES_BATCH ) );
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
		foreach ( $rows as $row ) {
			$current = (string) $row->relative_path;
			self::scan_file_row( $scan, $row );
			++$processed;
		}
		$wpdb->query( $wpdb->prepare( 'UPDATE %i SET processed_files = processed_files + %d, current_file = %s WHERE id = %d', self::scans_table(), $processed, $current, (int) $scan->id ) );
	}

	/** @param object $scan
	 *  @param object $row
	 */
	private static function scan_file_row( $scan, $row ): void {
		global $wpdb;
		$absolute = self::absolute_path( (string) $row->relative_path );
		if ( ! is_file( $absolute ) || is_link( $absolute ) || ! self::path_inside_root( $absolute ) ) {
			// Missing Core files belong to Tools > File Integrity, not Scanner.
			$wpdb->update( self::scan_files_table(), array( 'status' => 'missing' ), array( 'id' => (int) $row->id ) );
			return;
		}

		if ( ! is_readable( $absolute ) ) {
			// Permission/read failures belong to File Permissions Scan.
			$wpdb->update( self::scan_files_table(), array( 'status' => 'unreadable' ), array( 'id' => (int) $row->id ) );
			return;
		}

		$size  = (int) @filesize( $absolute ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
		$mtime = (int) @filemtime( $absolute ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
		$hash  = @hash_file( 'sha256', $absolute ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
		$hash  = is_string( $hash ) ? $hash : '';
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
		if ( self::is_upload_path( $relative_lower ) && self::is_executable_path( $relative_lower ) ) {
			$rules[] = array( 'code' => 'php_in_uploads', 'label' => __( 'Executable PHP-like file in the uploads directory.', 'hard-guard-security' ), 'score' => 95 );
		}
		if ( self::is_double_extension( $relative_lower ) ) {
			$rules[] = array( 'code' => 'double_extension', 'label' => __( 'File uses a media/document extension followed by an executable PHP extension.', 'hard-guard-security' ), 'score' => 90 );
		}

		$context   = self::decode_context( $scan );
		$max_bytes = max( MB_IN_BYTES, (int) ( $context['max_bytes'] ?? 5 * MB_IN_BYTES ) );
		$excerpt = '';
		$line = 0;
		if ( $size <= $max_bytes && self::content_scannable( $relative_lower, $size ) ) {
			$content = @file_get_contents( $absolute ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
			if ( is_string( $content ) ) {
				$analysis = self::analyse_content( $content, (string) $row->relative_path );
				$rules = array_merge( $rules, $analysis['rules'] );
				$excerpt = $analysis['excerpt'];
				$line = $analysis['line'];
				if ( self::is_htaccess_path( $relative_lower ) && WPGUARD_Settings::get( 'suspicious_htaccess_scanner' ) && class_exists( 'WPGUARD_Server_Rules_Guard', false ) ) {
					$htaccess_analysis = WPGUARD_Server_Rules_Guard::analyse_htaccess_content( $content, (string) $row->relative_path );
					$rules = array_merge( $rules, $htaccess_analysis['rules'] );
					if ( ! empty( $htaccess_analysis['rules'] ) ) {
						$excerpt = (string) $htaccess_analysis['excerpt'];
						$line = (int) $htaccess_analysis['line'];
					}
				}
			}
		}

		$rules = self::deduplicate_rules( $rules );
		if ( ! empty( $rules ) ) {
			$score = self::aggregate_score( $rules );
			self::add_finding( (int) $scan->id, $score, (string) $row->relative_path, $hash, $size, $mtime, $rules, $excerpt, $checksum_status, $line );
		}
		$wpdb->update( self::scan_files_table(), array( 'status' => 'scanned', 'actual_hash' => $hash ), array( 'id' => (int) $row->id ) );
	}

	/** @return array{rules:array<int,array<string,mixed>>,excerpt:string,line:int} */
	private static function analyse_content( string $content, string $relative_path ): array {
		$rules = array();
		$first_offset = null;
		$relative_lower = strtolower( $relative_path );
		$is_php_code = self::is_code_extension( $relative_lower );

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
					'pattern' => '/\b(?:eval|assert)\s*\(\s*(?:@\s*)?(?:base64_decode|gzinflate|gzuncompress|str_rot13)\s*\(/i',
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
						$needle = is_array( $match[0] ) ? (string) $match[0][0] : '';
						$raw_offset = '' !== $needle ? stripos( $content, $needle ) : false;
						$first_offset = false === $raw_offset ? 0 : $raw_offset;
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
		if ( ! $is_php_code && self::hidden_php_target( $relative_lower ) && preg_match( '/<\?(?!xml\b)/i', $content, $hidden, PREG_OFFSET_CAPTURE ) ) {
			$rules[] = array( 'code' => 'php_hidden_in_static_file', 'label' => __( 'PHP code marker found inside a static or media file.', 'hard-guard-security' ), 'score' => 95 );
			if ( null === $first_offset ) {
				$first_offset = (int) $hidden[0][1];
			}
		}

		$first_offset = null === $first_offset ? 0 : (int) $first_offset;
		$line = 1 + substr_count( substr( $content, 0, $first_offset ), "\n" );
		$excerpt = empty( $rules ) ? '' : self::safe_excerpt( $content, $first_offset, $relative_path );
		return array( 'rules' => self::deduplicate_rules( $rules ), 'excerpt' => $excerpt, 'line' => $line );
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

	private static function php_code_view( string $content ): string {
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
				if ( in_array( $type, array( T_COMMENT, T_DOC_COMMENT, T_CONSTANT_ENCAPSED_STRING, T_ENCAPSED_AND_WHITESPACE, T_INLINE_HTML ), true ) ) {
					$out .= ' ';
				} else {
					$out .= (string) $token[1];
				}
			}
		} catch ( Throwable $exception ) {
			return $content;
		}
		return $out;
	}

	/** @param array<int,array<string,mixed>> $rules */
	private static function aggregate_score( array $rules ): int {
		$scores = array();
		$location_only_codes = array( 'unexpected_executable_core_file', 'php_in_uploads', 'double_extension' );
		$has_non_location_rule = false;
		foreach ( $rules as $rule ) {
			$scores[] = max( 0, (int) ( $rule['score'] ?? 0 ) );
			$code = sanitize_key( (string) ( $rule['code'] ?? '' ) );
			if ( '' !== $code && ! in_array( $code, $location_only_codes, true ) ) {
				$has_non_location_rule = true;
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
		if ( ! $has_non_location_rule ) {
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
			case 'unexpected_executable_core_file':
				return __( 'Unexpected executable file in a WordPress core directory.', 'hard-guard-security' );
			case 'php_in_uploads':
				return __( 'Executable PHP-like file in the uploads directory.', 'hard-guard-security' );
			case 'double_extension':
				return __( 'File uses a media/document extension followed by an executable PHP extension.', 'hard-guard-security' );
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
			'unexpected_executable_core_file',
			'php_in_uploads',
			'double_extension',
			'decoder_execution_chain',
			'indirect_decoder_execution',
			'request_command_execution',
			'request_dynamic_include',
			'variable_request_function',
			'request_callback_execution',
			'request_code_evaluation',
			'php_hidden_in_static_file',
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
			'Unexpected executable file in a WordPress core directory.',
			'Executable PHP-like file in the uploads directory.',
			'File uses a media/document extension followed by an executable PHP extension.',
			'Decoded or decompressed data is passed directly to eval() or assert().',
			'Decoded or decompressed data is stored and then executed dynamically.',
			'Operating-system command execution appears to use request-controlled data.',
			'Request-controlled data appears in an include or require expression.',
			'A function name appears to be taken from request data and then executed.',
			'Request data appears to select a callback executed through call_user_func().',
			'Request-controlled data appears to be evaluated as PHP code.',
			'PHP code marker found inside a static or media file.',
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
				'excerpt'         => $excerpt,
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

	private static function finish( int $scan_id ): void {
		global $wpdb;
		$scan = self::get_scan( $scan_id );
		if ( ! $scan || 'running' !== (string) $scan->status ) {
			return;
		}
		$wpdb->update( self::scans_table(), array( 'status' => 'completed', 'stage' => 'completed', 'processed_files' => (int) $scan->total_files, 'current_file' => '', 'finished_at' => current_time( 'mysql', true ) ), array( 'id' => $scan_id ) );
		$scan = self::get_scan( $scan_id );
		$automatic = self::is_automatic_scan( $scan );
		$actor = $automatic ? 'WP-Cron' : wp_get_current_user()->user_login;
		$message = $automatic ? __( 'An automatic security scan completed.', 'hard-guard-security' ) : __( 'A manual security scan completed.', 'hard-guard-security' );
		WPGUARD_Logger::log( 'scanner_completed', WPGUARD_IP::client_ip(), $actor, $message, array( 'scan_id' => $scan_id, 'findings' => (int) $scan->findings_count, 'critical' => (int) $scan->critical_count, 'high' => (int) $scan->high_count, 'vulnerabilities' => (int) ( $scan->vulnerability_count ?? 0 ), 'outdated' => (int) ( $scan->outdated_count ?? 0 ), 'database_findings' => WPGUARD_Database_Scanner::findings_count( $scan_id ), 'trigger' => $automatic ? 'automatic' : 'manual' ), false );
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
					/* translators: %s: scan type. */
					sprintf( __( 'Type: %s', 'hard-guard-security' ), self::scan_type_label( (string) $scan->scan_type ) ),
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

	/** @return array<int,array<string,string>> */
	private static function plugin_queue(): array {
		// Retained for compatibility with older serialized scan state.
		return array();
	}

	/** @param array<string,mixed> $context */
	private static function should_queue_actual( string $relative, string $type, int $size, int $mtime, array $context ): bool {
		$relative = strtolower( self::clean_relative( $relative ) );
		if ( '' === $relative || self::is_quarantine_path( $relative ) ) {
			return false;
		}
		$max_bytes = max( MB_IN_BYTES, (int) ( $context['max_bytes'] ?? 5 * MB_IN_BYTES ) );
		if ( self::is_htaccess_path( $relative ) && WPGUARD_Settings::get( 'suspicious_htaccess_scanner' ) ) {
			return $size <= 65536;
		}
		if ( self::is_core_directory_path( $relative ) ) {
			return true;
		}
		if ( 'full' === $type ) {
			return self::is_code_extension( $relative ) || self::hidden_php_target( $relative ) || self::is_double_extension( $relative );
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

	/** @param array<string,mixed> $context */
	private static function scope_for_actual( string $relative, array $context ): string {
		$relative = self::clean_relative( $relative );
		if ( self::is_core_directory_path( strtolower( $relative ) ) ) {
			return 'core_extra';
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
		$allowed = array( 'php', 'php3', 'php4', 'php5', 'php7', 'php8', 'phtml', 'phar', 'phps', 'inc', 'js', 'mjs', 'html', 'htm', 'css', 'svg', 'xml', 'json', 'txt', 'log', 'conf', 'config', 'ini', 'htaccess', 'user.ini', 'ico', 'jpg', 'jpeg', 'png', 'gif', 'webp', 'bmp' );
		if ( '' === $extension ) {
			return $size <= 2 * MB_IN_BYTES;
		}
		return in_array( $extension, $allowed, true );
	}

	private static function image_extension( string $relative ): bool {
		return in_array( strtolower( pathinfo( $relative, PATHINFO_EXTENSION ) ), array( 'jpg', 'jpeg', 'png', 'gif', 'webp', 'bmp', 'ico' ), true );
	}

	private static function hidden_php_target( string $relative ): bool {
		$extension = strtolower( pathinfo( $relative, PATHINFO_EXTENSION ) );
		return in_array( $extension, array( 'jpg', 'jpeg', 'png', 'gif', 'webp', 'bmp', 'ico', 'svg', 'pdf' ), true );
	}

	private static function is_code_extension( string $relative ): bool {
		return in_array( strtolower( pathinfo( $relative, PATHINFO_EXTENSION ) ), array( 'php', 'php3', 'php4', 'php5', 'php7', 'php8', 'phtml', 'phar', 'phps', 'inc' ), true );
	}

	private static function is_executable_path( string $relative ): bool {
		return 1 === preg_match( '/\.(?:php(?:[0-9]+)?|phtml|phar|phps|inc)$/i', $relative );
	}

	private static function is_double_extension( string $relative ): bool {
		return 1 === preg_match( '/\.(?:jpe?g|png|gif|webp|bmp|ico|txt|log|pdf|zip)\.(?:php(?:[0-9]+)?|phtml|phar|phps|inc)$/i', $relative );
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
		$basename = strtolower( basename( $relative ) );
		if ( in_array( $basename, array( 'wp-config.php', '.env', 'config.php', 'configuration.php' ), true ) ) {
			return '[Excerpt hidden because this file may contain credentials or secret keys.]';
		}
		$start = max( 0, $offset - 160 );
		$excerpt = substr( $content, $start, 420 );
		$excerpt = preg_replace( '/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/', ' ', (string) $excerpt );
		$excerpt = preg_replace( '/(?i)(password|passwd|secret|api[_-]?key|token)(\s*[=:>]\s*)[^\s,;\"\']+/', '$1$2[REDACTED]', (string) $excerpt );
		return trim( (string) $excerpt );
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
			'stopped'   => __( 'Stopped', 'hard-guard-security' ),
			'failed'    => __( 'Failed', 'hard-guard-security' ),
		);
		return $labels[ $status ] ?? $status;
	}

	public static function scan_type_label( string $type ): string {
		$labels = array(
			'quick' => __( 'Quick Scan', 'hard-guard-security' ),
			'full'  => __( 'Full Scan', 'hard-guard-security' ),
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
			'core_allowlist'   => __( 'Preparing trusted WordPress core file list', 'hard-guard-security' ),
			'core_checksums'   => __( 'Preparing trusted WordPress core file list', 'hard-guard-security' ),
			'plugin_checksums' => __( 'Updating legacy scan state', 'hard-guard-security' ),
			'discover'         => __( 'Indexing files', 'hard-guard-security' ),
			'scan'             => __( 'Scanning file contents', 'hard-guard-security' ),
			'database'         => __( 'Scanning database content', 'hard-guard-security' ),
			'vulnerabilities'  => __( 'Checking vulnerabilities and installed versions', 'hard-guard-security' ),
			'completed'        => __( 'Completed', 'hard-guard-security' ),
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

	private static function safe_existing_file( string $absolute ): bool {
		$real = realpath( $absolute );
		return false !== $real && self::path_inside_root( $real ) && is_file( $real ) && ! is_link( $absolute ) && is_readable( $real );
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

	/** @return string|WP_Error */
	private static function quarantine_directory() {
		$wordpress_root = WPGUARD_Filesystem::wordpress_root_dir();
		$root_parent    = '' === $wordpress_root ? '' : dirname( untrailingslashit( $wordpress_root ) );
		$candidates  = array();

		if ( defined( 'WPGUARD_QUARANTINE_DIR' ) && is_string( WPGUARD_QUARANTINE_DIR ) && self::is_absolute_filesystem_path( WPGUARD_QUARANTINE_DIR ) ) {
			$candidates[] = self::normalise( WPGUARD_QUARANTINE_DIR );
		}
		$filesystem = WPGUARD_Filesystem::instance();
		if ( $filesystem->is_dir( $root_parent ) && $filesystem->is_writable( $root_parent ) ) {
			$candidates[] = trailingslashit( $root_parent ) . '.wpguard-quarantine';
		}

		/*
		 * A directory inside the public WordPress tree is a fallback only when
		 * the detected server can enforce the generated deny file. Nginx and an
		 * unknown server must use a private directory outside the WordPress core directory (or the
		 * WPGUARD_QUARANTINE_DIR constant) because they do not honor .htaccess.
		 */
		$uploads_dir       = WPGUARD_Filesystem::uploads_root_dir();
		$content_candidate = '' !== $uploads_dir
			? trailingslashit( $uploads_dir ) . 'wpguard-quarantine'
			: '';
		$content_outside   = '' !== $content_candidate && ! self::path_inside_root( $content_candidate );
		$server_family     = '';
		if ( class_exists( 'WPGUARD_System_Tweaks' ) ) {
			$server = WPGUARD_System_Tweaks::server();
			$server_family = sanitize_key( (string) ( $server['family'] ?? '' ) );
		} else {
			$software = isset( $_SERVER['SERVER_SOFTWARE'] ) ? strtolower( sanitize_text_field( wp_unslash( $_SERVER['SERVER_SOFTWARE'] ) ) ) : '';
			$server_family = false !== strpos( $software, 'litespeed' ) ? 'litespeed' : ( false !== strpos( $software, 'apache' ) ? 'apache' : ( false !== strpos( $software, 'iis' ) ? 'iis' : '' ) );
		}
		if ( '' !== $content_candidate && ( $content_outside || in_array( $server_family, array( 'apache', 'litespeed', 'iis' ), true ) ) ) {
			$candidates[] = $content_candidate;
		}

		$candidates = array_values( array_unique( array_filter( array_map( array( __CLASS__, 'normalise' ), $candidates ) ) ) );
		foreach ( $candidates as $candidate ) {
			if ( self::path_inside_root( $candidate ) && ! in_array( $server_family, array( 'apache', 'litespeed', 'iis' ), true ) ) {
				continue;
			}
			if ( ! is_dir( $candidate ) && ! wp_mkdir_p( $candidate ) ) {
				continue;
			}
			if ( ! $filesystem->is_writable( $candidate ) ) {
				continue;
			}
			$filesystem->put_contents( trailingslashit( $candidate ) . 'index.php', "<?php\nhttp_response_code(404);\nexit;\n", 0644 );
			$filesystem->put_contents( trailingslashit( $candidate ) . '.htaccess', "<IfModule mod_authz_core.c>\nRequire all denied\n</IfModule>\n<IfModule !mod_authz_core.c>\nOrder allow,deny\nDeny from all\n</IfModule>\n", 0644 );
			$filesystem->put_contents( trailingslashit( $candidate ) . 'web.config', "<?xml version=\"1.0\" encoding=\"UTF-8\"?><configuration><system.webServer><authorization><deny users=\"*\" /></authorization></system.webServer></configuration>", 0644 );
			return self::normalise( $candidate );
		}
		return new WP_Error( 'wpguard_quarantine_unavailable', __( 'No safe writable quarantine directory is available. Configure WPGUARD_QUARANTINE_DIR to a private directory outside the public WordPress path.', 'hard-guard-security' ) );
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
