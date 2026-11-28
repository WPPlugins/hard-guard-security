<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter -- Activation and migration routines inspect fixed plugin-owned tables derived from the WordPress prefix.


final class WPGUARD_Activator {
	private const SCANNER_SCHEMA_OPTION  = 'wpguard_scanner_schema_version';
	private const SCANNER_SCHEMA_VERSION = 2;

	public static function needs_upgrade(): bool {
		return (string) get_option( 'wpguard_db_version', '' ) !== WPGUARD_VERSION
			|| (int) get_option( self::SCANNER_SCHEMA_OPTION, 0 ) < self::SCANNER_SCHEMA_VERSION;
	}

	public static function activate( bool $network_wide = false ): void {
		if ( version_compare( PHP_VERSION, '7.4', '<' ) ) {
			deactivate_plugins( plugin_basename( WPGUARD_FILE ) );
			wp_die( esc_html__( 'Hard Guard Security requires PHP 7.4 or newer.', 'hard-guard-security' ) );
		}

		if ( version_compare( get_bloginfo( 'version' ), '7.0', '<' ) ) {
			deactivate_plugins( plugin_basename( WPGUARD_FILE ) );
			wp_die( esc_html__( 'Hard Guard Security requires WordPress 7.0 or newer.', 'hard-guard-security' ) );
		}

		if ( is_multisite() && $network_wide ) {
			$site_ids = get_sites( array( 'fields' => 'ids', 'number' => 0 ) );
			foreach ( $site_ids as $site_id ) {
				switch_to_blog( (int) $site_id );
				self::activate_site();
				restore_current_blog();
			}
		} else {
			self::activate_site();
		}
	}

	public static function activate_site(): void {
		global $wpdb;
		$previous_plugin_version = (string) get_option( 'wpguard_db_version', '' );
		WPGUARD_Settings::remove_retired_ssl_setting();

		/*
		 * Versions 1.18.12 through 1.18.14.10 are schema-compatible patches on top of
		 * 1.18.11; they make no database/schema changes. Avoid repeating dbDelta,
		 * file-system rule writes and other migration actions merely because the
		 * plugin version changed. This also covers a reactivation of 1.18.14.
		 *
		 * Preserve a full installation/migration path for fresh installations,
		 * older versions and sites without the current scanner schema/settings.
		 */
		if (
			in_array( $previous_plugin_version, array( '1.18.11', '1.18.12', '1.18.14', '1.18.14.1', '1.18.14.2', '1.18.14.3', '1.18.14.4', '1.18.14.5', '1.18.14.6', '1.18.14.7', '1.18.14.8', '1.18.14.9', '1.18.14.10' ), true )
			&& (int) get_option( self::SCANNER_SCHEMA_OPTION, 0 ) >= self::SCANNER_SCHEMA_VERSION
			&& is_array( get_option( WPGUARD_Settings::OPTION, false ) )
		) {
			update_option( 'wpguard_db_version', WPGUARD_VERSION, false );
			// Restore runtime protections and scheduled jobs even after a manual reactivation.
			self::restore_activation_runtime();
			return;
		}

		$include = WPGUARD_Filesystem::admin_path( 'includes/upgrade.php' );
		if ( '' === $include || ! is_readable( $include ) ) {
			throw new RuntimeException( 'Hard Guard Security could not locate the WordPress database upgrade API.' );
		}
		require_once $include;

		$charset = $wpdb->get_charset_collate();
		$lockouts = self::lockouts_table();
		$events = self::events_table();
		$spam = self::spam_table();
		$scans = self::scans_table();
		$scan_files = self::scan_files_table();
		$scan_findings = self::scan_findings_table();
		$database_findings = self::database_findings_table();
		$quarantine = self::quarantine_table();
		$vulnerability_findings = self::vulnerability_findings_table();
		$alert_rules = self::alert_rules_table();

		$sql_lockouts = "CREATE TABLE {$lockouts} (
			key_hash char(64) NOT NULL,
			ip varchar(45) NOT NULL DEFAULT '',
			username varchar(191) NOT NULL DEFAULT '',
			failures int unsigned NOT NULL DEFAULT 0,
			lock_level int unsigned NOT NULL DEFAULT 0,
			window_started datetime NULL,
			locked_until datetime NULL,
			last_attempt datetime NULL,
			PRIMARY KEY  (key_hash),
			KEY locked_until (locked_until),
			KEY last_attempt (last_attempt)
		) {$charset};";

		$sql_events = "CREATE TABLE {$events} (
			id bigint unsigned NOT NULL AUTO_INCREMENT,
			event_uuid char(36) NOT NULL DEFAULT '',
			event_type varchar(100) NOT NULL,
			severity varchar(20) NOT NULL DEFAULT 'info',
			category varchar(50) NOT NULL DEFAULT 'system',
			action varchar(100) NOT NULL DEFAULT '',
			result varchar(20) NOT NULL DEFAULT 'unknown',
			ip varchar(45) NOT NULL DEFAULT '',
			username varchar(191) NOT NULL DEFAULT '',
			actor_user_id bigint unsigned NOT NULL DEFAULT 0,
			actor_username varchar(191) NOT NULL DEFAULT '',
			actor_role varchar(100) NOT NULL DEFAULT '',
			source varchar(50) NOT NULL DEFAULT '',
			http_method varchar(10) NOT NULL DEFAULT '',
			request_path varchar(500) NOT NULL DEFAULT '',
			request_id varchar(64) NOT NULL DEFAULT '',
			object_type varchar(50) NOT NULL DEFAULT '',
			object_id varchar(191) NOT NULL DEFAULT '',
			object_name varchar(191) NOT NULL DEFAULT '',
			message text NULL,
			context longtext NULL,
			site_id bigint unsigned NOT NULL DEFAULT 0,
			schema_version tinyint unsigned NOT NULL DEFAULT 0,
			created_at datetime NOT NULL,
			PRIMARY KEY  (id),
			KEY event_type_created (event_type,created_at),
			KEY severity_created (severity,created_at),
			KEY category_created (category,created_at),
			KEY actor_created (actor_user_id,created_at),
			KEY ip_created (ip,created_at),
			KEY object_lookup (object_type,object_id),
			KEY request_id (request_id),
			KEY site_created (site_id,created_at),
			KEY created_at (created_at)
		) {$charset};";

		$sql_alert_rules = "CREATE TABLE {$alert_rules} (
			id bigint unsigned NOT NULL AUTO_INCREMENT,
			name varchar(191) NOT NULL,
			enabled tinyint unsigned NOT NULL DEFAULT 0,
			event_type varchar(100) NOT NULL DEFAULT '',
			category varchar(50) NOT NULL DEFAULT '',
			min_severity varchar(20) NOT NULL DEFAULT 'high',
			result varchar(20) NOT NULL DEFAULT '',
			threshold_count int unsigned NOT NULL DEFAULT 1,
			window_minutes int unsigned NOT NULL DEFAULT 10,
			group_by varchar(20) NOT NULL DEFAULT 'all',
			cooldown_minutes int unsigned NOT NULL DEFAULT 30,
			recipients text NULL,
			last_triggered_at datetime NULL,
			created_at datetime NOT NULL,
			updated_at datetime NOT NULL,
			PRIMARY KEY  (id),
			KEY enabled (enabled),
			KEY event_type (event_type),
			KEY category (category)
		) {$charset};";

		$sql_spam = "CREATE TABLE {$spam} (
			id bigint unsigned NOT NULL AUTO_INCREMENT,
			source varchar(30) NOT NULL DEFAULT '',
			status varchar(20) NOT NULL DEFAULT '',
			ip varchar(45) NOT NULL DEFAULT '',
			identity varchar(191) NOT NULL DEFAULT '',
			email_hash char(64) NOT NULL DEFAULT '',
			email_domain varchar(191) NOT NULL DEFAULT '',
			reputation_key char(64) NOT NULL DEFAULT '',
			country char(2) NOT NULL DEFAULT '',
			language varchar(12) NOT NULL DEFAULT '',
			score int unsigned NOT NULL DEFAULT 0,
			reasons longtext NULL,
			reason_codes longtext NULL,
			content_excerpt text NULL,
			object_id bigint unsigned NOT NULL DEFAULT 0,
			request_uri varchar(500) NOT NULL DEFAULT '',
			created_at datetime NOT NULL,
			PRIMARY KEY  (id),
			KEY source_status (source,status),
			KEY created_at (created_at),
			KEY reputation_key (reputation_key),
			KEY country (country),
			KEY email_hash (email_hash)
		) {$charset};";


		$sql_scans = "CREATE TABLE {$scans} (
			id bigint unsigned NOT NULL AUTO_INCREMENT,
			scan_type varchar(20) NOT NULL DEFAULT 'quick',
			status varchar(20) NOT NULL DEFAULT 'running',
			stage varchar(30) NOT NULL DEFAULT 'discover',
			total_files bigint unsigned NOT NULL DEFAULT 0,
			processed_files bigint unsigned NOT NULL DEFAULT 0,
			findings_count int unsigned NOT NULL DEFAULT 0,
			critical_count int unsigned NOT NULL DEFAULT 0,
			high_count int unsigned NOT NULL DEFAULT 0,
			suspicious_count int unsigned NOT NULL DEFAULT 0,
			low_count int unsigned NOT NULL DEFAULT 0,
			vulnerability_count int unsigned NOT NULL DEFAULT 0,
			vuln_critical_count int unsigned NOT NULL DEFAULT 0,
			vuln_high_count int unsigned NOT NULL DEFAULT 0,
			vuln_medium_count int unsigned NOT NULL DEFAULT 0,
			vuln_low_count int unsigned NOT NULL DEFAULT 0,
			outdated_count int unsigned NOT NULL DEFAULT 0,
			vulnerability_db_advisories int unsigned NOT NULL DEFAULT 0,
			vulnerability_db_generated varchar(40) NOT NULL DEFAULT '',
			current_file text NULL,
			context longtext NULL,
			error_message text NULL,
			started_by bigint unsigned NOT NULL DEFAULT 0,
			started_at datetime NOT NULL,
			finished_at datetime NULL,
			PRIMARY KEY  (id),
			KEY status (status),
			KEY started_at (started_at)
		) {$charset};";

		$sql_scan_files = "CREATE TABLE {$scan_files} (
			id bigint unsigned NOT NULL AUTO_INCREMENT,
			scan_id bigint unsigned NOT NULL,
			path_hash char(64) NOT NULL,
			relative_path text NOT NULL,
			expected_hash char(64) NOT NULL DEFAULT '',
			checksum_source varchar(191) NOT NULL DEFAULT '',
			scope varchar(30) NOT NULL DEFAULT 'site',
			status varchar(20) NOT NULL DEFAULT 'pending',
			actual_hash char(64) NOT NULL DEFAULT '',
			PRIMARY KEY  (id),
			UNIQUE KEY scan_path (scan_id,path_hash),
			KEY scan_status (scan_id,status)
		) {$charset};";

		$sql_scan_findings = "CREATE TABLE {$scan_findings} (
			id bigint unsigned NOT NULL AUTO_INCREMENT,
			scan_id bigint unsigned NOT NULL,
			severity varchar(20) NOT NULL DEFAULT 'low',
			score int unsigned NOT NULL DEFAULT 0,
			relative_path text NOT NULL,
			path_hash char(64) NOT NULL,
			file_hash char(64) NOT NULL DEFAULT '',
			file_size bigint unsigned NOT NULL DEFAULT 0,
			modified_at datetime NULL,
			line_number int unsigned NOT NULL DEFAULT 0,
			rules longtext NULL,
			excerpt text NULL,
			checksum_status varchar(30) NOT NULL DEFAULT 'not_available',
			status varchar(20) NOT NULL DEFAULT 'open',
			created_at datetime NOT NULL,
			PRIMARY KEY  (id),
			KEY scan_severity (scan_id,severity),
			KEY scan_status (scan_id,status),
			KEY file_hash (file_hash)
		) {$charset};";

		$sql_database_findings = "CREATE TABLE {$database_findings} (
			id bigint unsigned NOT NULL AUTO_INCREMENT,
			scan_id bigint unsigned NOT NULL,
			severity varchar(20) NOT NULL DEFAULT 'suspicious',
			score int unsigned NOT NULL DEFAULT 0,
			table_name varchar(191) NOT NULL DEFAULT '',
			record_id bigint unsigned NOT NULL DEFAULT 0,
			record_key varchar(255) NOT NULL DEFAULT '',
			column_name varchar(100) NOT NULL DEFAULT '',
			context longtext NULL,
			rules longtext NULL,
			excerpt text NULL,
			status varchar(20) NOT NULL DEFAULT 'open',
			created_at datetime NOT NULL,
			PRIMARY KEY  (id),
			KEY scan_severity (scan_id,severity),
			KEY scan_record (scan_id,record_id),
			KEY scan_status (scan_id,status)
		) {$charset};";

		$sql_vulnerability_findings = "CREATE TABLE {$vulnerability_findings} (
			id bigint unsigned NOT NULL AUTO_INCREMENT,
			scan_id bigint unsigned NOT NULL,
			component_type varchar(20) NOT NULL DEFAULT '',
			component_slug varchar(191) NOT NULL DEFAULT '',
			component_name varchar(191) NOT NULL DEFAULT '',
			installed_version varchar(100) NOT NULL DEFAULT '',
			latest_version varchar(100) NOT NULL DEFAULT '',
			active tinyint unsigned NOT NULL DEFAULT 0,
			status varchar(20) NOT NULL DEFAULT 'vulnerable',
			advisory_id varchar(100) NOT NULL DEFAULT '',
			cve varchar(40) NOT NULL DEFAULT '',
			title text NULL,
			severity varchar(20) NOT NULL DEFAULT 'none',
			cvss decimal(4,1) NOT NULL DEFAULT 0.0,
			fixed_in varchar(100) NOT NULL DEFAULT '',
			affected_range text NULL,
			known_exploited tinyint unsigned NOT NULL DEFAULT 0,
			sources text NULL,
			reference_urls longtext NULL,
			is_new tinyint unsigned NOT NULL DEFAULT 0,
			created_at datetime NOT NULL,
			PRIMARY KEY  (id),
			KEY scan_status (scan_id,status),
			KEY scan_severity (scan_id,severity),
			KEY advisory_id (advisory_id),
			KEY component (component_type,component_slug)
		) {$charset};";

		$sql_quarantine = "CREATE TABLE {$quarantine} (
			id bigint unsigned NOT NULL AUTO_INCREMENT,
			finding_id bigint unsigned NOT NULL,
			scan_id bigint unsigned NOT NULL,
			original_path text NOT NULL,
			stored_path text NOT NULL,
			file_hash char(64) NOT NULL DEFAULT '',
			file_size bigint unsigned NOT NULL DEFAULT 0,
			metadata longtext NULL,
			quarantined_by bigint unsigned NOT NULL DEFAULT 0,
			quarantined_at datetime NOT NULL,
			restored_by bigint unsigned NOT NULL DEFAULT 0,
			restored_at datetime NULL,
			status varchar(20) NOT NULL DEFAULT 'quarantined',
			PRIMARY KEY  (id),
			KEY finding_id (finding_id),
			KEY scan_id (scan_id),
			KEY status (status)
		) {$charset};";

		dbDelta( $sql_lockouts );
		dbDelta( $sql_events );
		dbDelta( $sql_alert_rules );
		dbDelta( $sql_spam );
		dbDelta( $sql_scans );
		dbDelta( $sql_scan_files );
		dbDelta( $sql_scan_findings );
		dbDelta( $sql_database_findings );
		dbDelta( $sql_vulnerability_findings );

		self::migrate_scanner_engine( $previous_plugin_version );

		// MySQL 8.0 reserves REFERENCES. Older Hard Guard builds used an unquoted
		// `references` column, which could prevent this table from being created.
		// The safe replacement is `reference_urls`. If an older table exists (for
		// example on MariaDB), preserve any historical data in the new column.
		$legacy_references = $wpdb->get_var( $wpdb->prepare( 'SHOW COLUMNS FROM %i LIKE %s', $vulnerability_findings, 'references' ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery -- Schema migration for the plugin-owned table.
		if ( 'references' === (string) $legacy_references ) {
			$wpdb->query( $wpdb->prepare( "UPDATE %i SET reference_urls = `references` WHERE (reference_urls IS NULL OR reference_urls = '') AND `references` IS NOT NULL", $vulnerability_findings ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery -- Schema migration for the plugin-owned table.
		}

		dbDelta( $sql_quarantine );

		if ( false === get_option( WPGUARD_Settings::OPTION, false ) ) {
			add_option( WPGUARD_Settings::OPTION, WPGUARD_Settings::defaults(), '', false );
		}
		if ( false === get_option( 'wpguard_live_traffic_monitor', false ) ) {
			add_option( 'wpguard_live_traffic_monitor', '', '', true );
		}
		$stored_settings = WPGUARD_Settings::get_all();
		$raw_settings = get_option( WPGUARD_Settings::OPTION, array() );
		$settings_changed = false;
		if ( is_array( $raw_settings ) && ! array_key_exists( 'client_ip_source', $raw_settings ) ) {
			$stored_settings['client_ip_source'] = '' !== trim( (string) ( $raw_settings['trusted_proxies'] ?? '' ) ) ? 'legacy_auto' : 'remote_addr';
			$settings_changed = true;
		}
		if ( is_array( $raw_settings ) && array_key_exists( 'notification_language', $raw_settings ) ) {
			unset( $stored_settings['notification_language'] );
			$settings_changed = true;
		}
		$stored_turnstile = (string) ( $stored_settings['turnstile_secret_key'] ?? '' );
		if ( '' !== $stored_turnstile && WPGUARD_Crypto::available() && ! WPGUARD_Crypto::is_encrypted( $stored_turnstile ) ) {
			$encrypted_turnstile = WPGUARD_Crypto::encrypt( $stored_turnstile );
			if ( '' !== $encrypted_turnstile ) {
				$stored_settings['turnstile_secret_key'] = $encrypted_turnstile;
				$settings_changed = true;
			}
		}
		if ( $settings_changed ) {
			WPGUARD_Settings::update( $stored_settings );
		}
		self::grant_capabilities();
		self::seed_alert_rules();
		self::migrate_events_batch( 1000 );
		update_option( 'wpguard_db_version', WPGUARD_VERSION, false );
		self::restore_activation_runtime();
	}

	/**
	 * Restore security rules and recurring tasks on activation without re-running
	 * schema migrations. This is also used for maintenance-only updates.
	 */
	private static function restore_activation_runtime(): void {
		update_option( 'wpguard_flush_rewrite', 1, false );

		if ( ! is_multisite() || is_main_site() ) {
			$settings = WPGUARD_Settings::get_all();
			if ( 'none' !== WPGUARD_SSL::redirect_method( $settings ) ) {
				WPGUARD_SSL::apply_redirect_method( $settings, false );
			}
			$tweak_keys = array( 'tweak_protect_system_files', 'tweak_disable_directory_browsing', 'tweak_disable_file_editor', 'disable_xmlrpc', 'tweak_disable_rest_users_api', 'tweak_disable_user_enumeration', 'tweak_disable_php_uploads', 'tweak_disable_php_plugins', 'tweak_disable_php_themes' );
			foreach ( $tweak_keys as $tweak_key ) {
				if ( ! empty( $settings[ $tweak_key ] ) ) {
					WPGUARD_System_Tweaks::apply( $settings, false );
					break;
				}
			}
			if ( ! empty( $settings['upload_directory_shield'] ) ) {
				WPGUARD_Server_Rules_Guard::apply_settings( $settings, false );
			}
		}

		if ( ! wp_next_scheduled( 'wpguard_daily_cleanup' ) ) {
			wp_schedule_event( time() + HOUR_IN_SECONDS, 'daily', 'wpguard_daily_cleanup' );
		}
		WPGUARD_Scanner_Scheduler::sync( WPGUARD_Settings::get_all() );
		WPGUARD_Server_Rules_Guard::sync_schedule( WPGUARD_Settings::get_all() );
		WPGUARD_Vulnerability_DB::ensure_schedule();
	}


	/**
	 * Migrate transient scanner state when the scanner engine changes.
	 *
	 * wpguard_scan_files is a disposable work queue, not scan history. Keeping
	 * queue rows created by an older engine can leave a new scanner attached to
	 * incompatible discovery state. Completed scan summaries/findings, quarantine
	 * records, settings and ignored hashes are deliberately preserved.
	 */
	private static function migrate_scanner_engine( string $previous_plugin_version ): void {
		global $wpdb;
		$stored_schema = (int) get_option( self::SCANNER_SCHEMA_OPTION, 0 );
		if ( $stored_schema >= self::SCANNER_SCHEMA_VERSION ) {
			return;
		}

		$now = current_time( 'mysql', true );
		$closed_scans = $wpdb->query(
			$wpdb->prepare(
				"UPDATE %i SET status = 'failed', stage = 'failed', current_file = '', error_message = %s, finished_at = %s WHERE status = 'running'",
				self::scans_table(),
				__( 'The unfinished scan was closed automatically because the scanner engine was upgraded.', 'hard-guard-security' ),
				$now
			)
		); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery -- One-time migration of plugin-owned scanner state.

		$deleted_queue_rows = $wpdb->query(
			$wpdb->prepare( 'DELETE FROM %i', self::scan_files_table() )
		); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery -- The scan-files table is a disposable scanner work queue.

		if ( false === $closed_scans || false === $deleted_queue_rows ) {
			if ( defined( 'WP_DEBUG_LOG' ) && WP_DEBUG_LOG ) {
				error_log( 'Hard Guard Security could not finish the scanner-state migration. It will retry on the next request.' ); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log
			}
			return;
		}

		// Old automatic step events can still reference a scan that was just closed.
		wp_clear_scheduled_hook( 'wpguard_scanner_automatic_step' );
		update_option( self::SCANNER_SCHEMA_OPTION, self::SCANNER_SCHEMA_VERSION, false );

		if ( '' !== $previous_plugin_version ) {
			update_option(
				'wpguard_scanner_migration_notice',
				array(
					'message' => __( 'Scanner engine upgraded. Old temporary scan state was reset automatically; settings and completed scan findings were preserved.', 'hard-guard-security' ),
					'from' => $previous_plugin_version,
					'to' => WPGUARD_VERSION,
					'closed_scans' => max( 0, (int) $closed_scans ),
					'queue_rows_removed' => max( 0, (int) $deleted_queue_rows ),
				),
				false
			);
		}
	}

	public static function deactivate( bool $network_wide = false ): void {
		if ( is_multisite() && $network_wide ) {
			$site_ids = get_sites( array( 'fields' => 'ids', 'number' => 0 ) );
			foreach ( $site_ids as $site_id ) {
				switch_to_blog( (int) $site_id );
				self::deactivate_site();
				restore_current_blog();
			}
		} else {
			self::deactivate_site();
		}
	}

	private static function deactivate_site(): void {
		wp_clear_scheduled_hook( 'wpguard_daily_cleanup' );
		WPGUARD_Scanner_Scheduler::clear();
		WPGUARD_Server_Rules_Guard::clear_schedule();
		WPGUARD_Vulnerability_DB::clear_schedule();
		WPGUARD_Server_Rules_Guard::remove_upload_shield();
		WPGUARD_System_Tweaks::remove_managed_rules();
		WPGUARD_SSL::remove_redirect_rules();
		if ( ! class_exists( 'WPGUARD_Live_Traffic' ) ) {
			require_once WPGUARD_DIR . 'includes/class-wpguard-live-traffic.php';
		}
		WPGUARD_Live_Traffic::clear();
		delete_option( 'rewrite_rules' );
	}

	public static function lockouts_table(): string {
		global $wpdb;
		return $wpdb->prefix . 'wpguard_lockouts';
	}

	public static function events_table(): string {
		global $wpdb;
		return $wpdb->prefix . 'wpguard_events';
	}

	public static function spam_table(): string {
		global $wpdb;
		return $wpdb->prefix . 'wpguard_spam';
	}

	public static function scans_table(): string {
		global $wpdb;
		return $wpdb->prefix . 'wpguard_scans';
	}

	public static function scan_files_table(): string {
		global $wpdb;
		return $wpdb->prefix . 'wpguard_scan_files';
	}

	public static function scan_findings_table(): string {
		global $wpdb;
		return $wpdb->prefix . 'wpguard_scan_findings';
	}

	public static function database_findings_table(): string {
		global $wpdb;
		return $wpdb->prefix . 'wpguard_database_findings';
	}

	public static function vulnerability_findings_table(): string {
		global $wpdb;
		return $wpdb->prefix . 'wpguard_vulnerability_findings';
	}

	public static function quarantine_table(): string {
		global $wpdb;
		return $wpdb->prefix . 'wpguard_quarantine';
	}

	public static function alert_rules_table(): string {
		global $wpdb;
		return $wpdb->prefix . 'wpguard_audit_alert_rules';
	}

	public static function grant_capabilities(): void {
		$role = get_role( 'administrator' );
		if ( ! $role ) {
			return;
		}
		foreach ( array( 'wpguard_view_audit_log', 'wpguard_export_audit_log', 'wpguard_manage_audit_log', 'wpguard_delete_audit_log' ) as $capability ) {
			$role->add_cap( $capability );
		}
	}

	public static function seed_alert_rules(): void {
		global $wpdb;
		$table = self::alert_rules_table();
		if ( (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM %i', $table ) ) > 0 ) {
			return;
		}
		$now = current_time( 'mysql', true );
		$rules = array(
			array( __( 'Administrator account created', 'hard-guard-security' ), 'admin_created', '', 'critical', '', 1, 10, 'all', 30 ),
			array( __( 'Administrator privileges granted', 'hard-guard-security' ), 'admin_granted', '', 'critical', '', 1, 10, 'all', 30 ),
			array( __( 'Administrator 2FA reset', 'hard-guard-security' ), 'twofa_admin_reset', '', 'critical', '', 1, 10, 'all', 30 ),
			array( __( 'Software update failed', 'hard-guard-security' ), '', 'software', 'high', 'failed', 1, 10, 'object', 60 ),
			array( __( 'Repeated failed logins', 'hard-guard-security' ), 'login_failed', '', 'medium', 'failed', 5, 10, 'ip', 30 ),
			array( __( 'Audit Log records purged', 'hard-guard-security' ), 'audit_logs_purged', '', 'critical', '', 1, 10, 'all', 60 ),
		);
		foreach ( $rules as $rule ) {
			$wpdb->insert(
				$table,
				array( 'name' => $rule[0], 'enabled' => 0, 'event_type' => $rule[1], 'category' => $rule[2], 'min_severity' => $rule[3], 'result' => $rule[4], 'threshold_count' => $rule[5], 'window_minutes' => $rule[6], 'group_by' => $rule[7], 'cooldown_minutes' => $rule[8], 'recipients' => '', 'created_at' => $now, 'updated_at' => $now ),
				array( '%s', '%d', '%s', '%s', '%s', '%s', '%d', '%d', '%s', '%d', '%s', '%s', '%s' )
			);
		}
	}

	public static function migrate_events_batch( int $limit = 500 ): int {
		global $wpdb;
		$table = self::events_table();
		$rows = $wpdb->get_results( $wpdb->prepare( 'SELECT id, event_type, username, context FROM %i WHERE schema_version = 0 ORDER BY id ASC LIMIT %d', $table, max( 1, min( 5000, $limit ) ) ) );
		foreach ( (array) $rows as $row ) {
			$meta = WPGUARD_Event_Registry::get( (string) $row->event_type );
			$context = json_decode( (string) $row->context, true );
			$context = is_array( $context ) ? $context : array();
			$actor_id = absint( $context['actor_user_id'] ?? 0 );
			$actor_name = (string) $row->username;
			$actor_role = '';
			if ( $actor_id > 0 ) {
				$user = get_userdata( $actor_id );
				if ( $user ) {
					$actor_name = (string) $user->user_login;
					$actor_role = ! empty( $user->roles ) ? (string) reset( $user->roles ) : '';
				}
			}
			$object_id = '';
			foreach ( array( 'target_user_id', 'user_id', 'post_id', 'comment_id', 'scan_id', 'finding_id', 'record_id' ) as $key ) {
				if ( isset( $context[ $key ] ) ) { $object_id = (string) $context[ $key ]; break; }
			}
			$wpdb->update(
				$table,
				array( 'event_uuid' => function_exists( 'wp_generate_uuid4' ) ? wp_generate_uuid4() : substr( hash( 'sha256', (string) $row->id ), 0, 36 ), 'severity' => $meta['severity'], 'category' => $meta['category'], 'action' => $meta['action'], 'result' => $meta['result'], 'actor_user_id' => $actor_id, 'actor_username' => $actor_name, 'actor_role' => $actor_role, 'source' => 'legacy', 'object_type' => $meta['object_type'], 'object_id' => $object_id, 'site_id' => get_current_blog_id(), 'schema_version' => 1 ),
				array( 'id' => (int) $row->id ),
				array( '%s', '%s', '%s', '%s', '%s', '%d', '%s', '%s', '%s', '%s', '%s', '%d', '%d' ),
				array( '%d' )
			);
		}
		return count( $rows );
	}
}
