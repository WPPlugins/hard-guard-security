<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

// phpcs:disable WordPress.Security.NonceVerification.Missing -- Scanner AJAX and form handlers verify their nonce and capability through the guard helpers before reading request data.


final class WPGUARD_Scanner_Admin {
	private static ?self $instance = null;

	public static function instance(): self {
		if ( null === self::$instance ) {
			self::$instance = new self();
		}
		return self::$instance;
	}

	private function __construct() {}

	/** Render a keyboard-accessible link to the exact open-findings filter. */
	private static function severity_counter( string $severity, ?int $count, int $scan_id, bool $active = false ): void {
		$url = $scan_id > 0 ? add_query_arg( array( 'page' => 'wpguard-scanner', 'scan_id' => $scan_id, 'severity' => $severity, 'finding_status' => 'open' ), admin_url( 'admin.php' ) ) . '#wpguard-file-results' : '';
		?>
		<a class="wpguard-scanner-severity wpguard-scanner-count-link <?php echo esc_attr( $severity ); ?>" data-wpguard-severity="<?php echo esc_attr( $severity ); ?>"<?php if ( '' !== $url ) : ?> href="<?php echo esc_url( $url ); ?>"<?php else : ?> aria-disabled="true"<?php endif; ?><?php if ( $active ) : ?> aria-current="true"<?php endif; ?>><?php echo esc_html( WPGUARD_Scanner::severity_label( $severity ) ); ?>: <b data-wpguard-count><?php echo esc_html( null === $count ? '—' : (string) $count ); ?></b></a>
		<?php
	}

	public function hooks(): void {
		add_action( 'wp_ajax_wpguard_scanner_start', array( $this, 'ajax_start' ) );
		add_action( 'wp_ajax_wpguard_scanner_step', array( $this, 'ajax_step' ) );
		add_action( 'wp_ajax_wpguard_scanner_status', array( $this, 'ajax_status' ) );
		add_action( 'wp_ajax_wpguard_scanner_stop', array( $this, 'ajax_stop' ) );
		add_action( 'wp_ajax_wpguard_scanner_ignore', array( $this, 'ajax_ignore' ) );
		add_action( 'wp_ajax_wpguard_scanner_bulk_action', array( $this, 'ajax_bulk_action' ) );
		add_action( 'wp_ajax_wpguard_scanner_quarantine', array( $this, 'ajax_quarantine' ) );
		add_action( 'wp_ajax_wpguard_scanner_restore', array( $this, 'ajax_restore' ) );
		add_action( 'admin_post_wpguard_scanner_save_settings', array( $this, 'save_settings' ) );
		add_action( 'admin_post_wpguard_vulnerability_db_update', array( $this, 'update_vulnerability_db' ) );
		add_action( 'admin_post_wpguard_scanner_export', array( $this, 'export_report' ) );
		add_action( 'admin_post_wpguard_scanner_clear_results', array( $this, 'clear_results' ) );
		add_action( 'admin_post_wpguard_scanner_clear_history', array( $this, 'clear_history' ) );
	}

	public function page(): void {
		$this->guard();
		$latest = WPGUARD_Scanner::latest_scan();
		$selected_id = isset( $_GET['scan_id'] ) ? absint( $_GET['scan_id'] ) : ( $latest ? (int) $latest->id : 0 ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended
		$scan = $selected_id > 0 ? WPGUARD_Scanner::get_scan( $selected_id ) : null;
		$severity = isset( $_GET['severity'] ) ? sanitize_key( wp_unslash( $_GET['severity'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Recommended
		$finding_status = isset( $_GET['finding_status'] ) ? sanitize_key( wp_unslash( $_GET['finding_status'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Recommended
		$paged = max( 1, isset( $_GET['paged'] ) ? absint( $_GET['paged'] ) : 1 ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended
		$per_page = 100;
		$findings = $scan ? WPGUARD_Scanner::findings( (int) $scan->id, $severity, $finding_status, $per_page, ( $paged - 1 ) * $per_page ) : array();
		$total_findings = $scan ? WPGUARD_Scanner::findings_count( (int) $scan->id, $severity, $finding_status ) : 0;
		$db_paged = max( 1, isset( $_GET['db_paged'] ) ? absint( $_GET['db_paged'] ) : 1 ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended
		$db_per_page = 100;
		$database_findings = $scan ? WPGUARD_Database_Scanner::findings( (int) $scan->id, $db_per_page, ( $db_paged - 1 ) * $db_per_page ) : array();
		$total_database_findings = $scan ? WPGUARD_Database_Scanner::findings_count( (int) $scan->id ) : 0;
		$database_severity_counts = $scan ? WPGUARD_Database_Scanner::severity_counts( (int) $scan->id ) : array( 'critical' => 0, 'high' => 0, 'suspicious' => 0, 'low' => 0 );
		$scan_context = $scan ? json_decode( (string) $scan->context, true ) : array();
		$scan_context = is_array( $scan_context ) ? $scan_context : array();
		$database_scan_state = isset( $scan_context['database_scan'] ) && is_array( $scan_context['database_scan'] ) ? $scan_context['database_scan'] : array();
		$history = WPGUARD_Scanner::history( 20 );
		$history_database_counts = WPGUARD_Database_Scanner::counts_for_scans( array_map( static function ( $item ): int { return (int) $item->id; }, $history ) );
		$quarantine = WPGUARD_Scanner::quarantine_items( 100 );
		$settings = WPGUARD_Settings::get_all();
		$vulnerability_filter = isset( $_GET['vuln_filter'] ) ? sanitize_key( wp_unslash( $_GET['vuln_filter'] ) ) : 'all'; // phpcs:ignore WordPress.Security.NonceVerification.Recommended
		$vulnerability_filter = in_array( $vulnerability_filter, array( 'all', 'vulnerable', 'outdated' ), true ) ? $vulnerability_filter : 'all';
		$vulnerability_findings = $scan ? WPGUARD_Vulnerability_Monitor::findings( (int) $scan->id, $vulnerability_filter ) : array();
		$vulnerability_db_status = WPGUARD_Vulnerability_DB::status();
		$vulnerability_db_generated_display = self::format_utc_datetime( (string) ( $vulnerability_db_status['generated'] ?? '' ) );
		$vulnerability_db_last_checked_display = self::format_utc_datetime( (string) ( $vulnerability_db_status['last_success'] ?? '' ) );
		$next_automatic_scan = WPGUARD_Scanner_Scheduler::next_run();
		$automatic_scan_running = $latest && 'running' === (string) $latest->status && WPGUARD_Scanner::is_automatic_scan( $latest );
		$latest_status = $latest ? WPGUARD_Scanner::status( (int) $latest->id ) : array();
		$latest_database_findings = $latest ? WPGUARD_Database_Scanner::findings_count( (int) $latest->id ) : 0;
		$latest_file_counts = $latest_status['file_severity_counts'] ?? WPGUARD_Scanner::open_file_severity_counts( 0 );
		$selected_file_counts = $scan ? ( $latest && (int) $latest->id === (int) $scan->id ? $latest_file_counts : WPGUARD_Scanner::open_file_severity_counts( (int) $scan->id ) ) : array();
		$latest_file_scan_id = $latest && 'database' !== (string) $latest->scan_type ? (int) $latest->id : 0;
		$status_labels = array(
			'open'           => __( 'Open', 'hard-guard-security' ),
			'false_positive' => __( 'False alarm', 'hard-guard-security' ),
			'ignored'        => __( 'Ignored in future scans', 'hard-guard-security' ),
			'quarantined'    => __( 'Quarantined', 'hard-guard-security' ),
			'restored'       => __( 'Restored', 'hard-guard-security' ),
		);
		?>
		<div class="wrap wpguard-wrap wpguard-scanner-wrap">
			<h1><?php esc_html_e( 'Scanner', 'hard-guard-security' ); ?></h1>
			<p><strong><?php esc_html_e( 'Behavioural Heuristics Engine', 'hard-guard-security' ); ?></strong> <?php echo esc_html( WPGUARD_Behavioural_Heuristics::ENGINE_VERSION ); ?> — <?php esc_html_e( 'Local static PHP, JavaScript and HTML analysis. Findings require review; scanned code is never executed.', 'hard-guard-security' ); ?></p>
			<p><?php esc_html_e( 'Scan WordPress files and/or database content locally for focused malware indicators. Database Scan checks only WordPress database content; Full Scan also checks installed WordPress, plugin and theme versions against the downloaded Hard Guard vulnerability database. Files, database content, plugin inventory and scan results are not uploaded to Hard Guard.', 'hard-guard-security' ); ?></p>
			<div class="notice notice-warning inline"><p><strong><?php esc_html_e( 'Important:', 'hard-guard-security' ); ?></strong> <?php esc_html_e( 'A scanner can produce false positives and cannot guarantee that a site is clean. Review every result and make a full backup before quarantining a file.', 'hard-guard-security' ); ?></p></div>
			<div class="notice notice-info inline"><p><?php esc_html_e( 'Hard Guard Security Scanner searches website files for specific signs of malicious or injected code, including executable files in unusual locations, hidden PHP, double file extensions, obfuscated code-execution chains, and commands controlled by request data. It intentionally avoids broad checksum, permission, unreadable-file, and symlink warnings that commonly cause false positives. Run a new scan after updating because earlier scan results are not recalculated.', 'hard-guard-security' ); ?></p></div>

			<?php if ( isset( $_GET['exclusions_invalid'] ) ) : // phpcs:ignore WordPress.Security.NonceVerification.Recommended ?>
				<div class="notice notice-warning is-dismissible"><p><?php esc_html_e( 'Invalid or protected scan exclusions were removed. Review the saved exclusion settings.', 'hard-guard-security' ); ?></p></div>
			<?php endif; ?>
			<?php if ( isset( $_GET['scanner_cleared'] ) ) : // phpcs:ignore WordPress.Security.NonceVerification.Recommended ?>
				<div class="notice notice-success is-dismissible"><p>
					<?php
					$cleared = sanitize_key( wp_unslash( $_GET['scanner_cleared'] ) ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended
					echo esc_html( 'history' === $cleared ? __( 'All scanner results and scan history were cleared. Quarantine and ignored hashes were preserved.', 'hard-guard-security' ) : __( 'The selected scan results were cleared. Its summary remains in scan history.', 'hard-guard-security' ) );
					?>
				</p></div>
			<?php endif; ?>
			<?php if ( isset( $_GET['vulnerability_db_updated'] ) ) : // phpcs:ignore WordPress.Security.NonceVerification.Recommended ?>
				<div class="notice notice-success is-dismissible"><p><?php esc_html_e( 'The signed Hard Guard vulnerability database was updated successfully.', 'hard-guard-security' ); ?></p></div>
			<?php elseif ( isset( $_GET['vulnerability_db_current'] ) ) : // phpcs:ignore WordPress.Security.NonceVerification.Recommended ?>
				<div class="notice notice-success is-dismissible"><p><?php esc_html_e( 'The vulnerability database was checked successfully. You already have the latest version.', 'hard-guard-security' ); ?></p></div>
			<?php elseif ( isset( $_GET['vulnerability_db_error'] ) ) : // phpcs:ignore WordPress.Security.NonceVerification.Recommended ?>
				<div class="notice notice-error is-dismissible"><p><?php esc_html_e( 'The vulnerability database could not be updated. The previous verified database was kept.', 'hard-guard-security' ); ?></p></div>
			<?php endif; ?>

			<div class="wpguard-cards">
				<div class="wpguard-card"><strong id="wpguard-scanner-last-status"><?php echo esc_html( $latest ? WPGUARD_Scanner::scan_status_label( (string) $latest->status ) : '—' ); ?></strong><span><?php esc_html_e( 'latest scan', 'hard-guard-security' ); ?></span></div>
				<div class="wpguard-card"><strong id="wpguard-scanner-last-files"><?php echo esc_html( $latest ? (string) $latest->processed_files . ' / ' . (string) $latest->total_files : '—' ); ?></strong><span><?php esc_html_e( 'files checked', 'hard-guard-security' ); ?></span></div>
				<div class="wpguard-card"><strong id="wpguard-scanner-last-findings"><?php echo esc_html( $latest ? (string) $latest->findings_count : '—' ); ?></strong><span><?php esc_html_e( 'file findings', 'hard-guard-security' ); ?></span></div>
				<div class="wpguard-card"><strong id="wpguard-scanner-last-database-findings"><?php echo esc_html( $latest ? (string) $latest_database_findings : '—' ); ?></strong><span><?php esc_html_e( 'database findings', 'hard-guard-security' ); ?></span></div>
				<div class="wpguard-card wpguard-scanner-finding-card">
					<strong id="wpguard-scanner-last-critical"><?php echo esc_html( $latest ? (string) ( $latest_file_counts['critical'] + $latest_file_counts['high'] ) : '—' ); ?></strong>
					<span><?php esc_html_e( 'critical/high file findings', 'hard-guard-security' ); ?></span>
					<div class="wpguard-scanner-card-counts" data-wpguard-latest-counts>
						<?php foreach ( array( 'critical', 'high' ) as $level ) { self::severity_counter( $level, $latest ? $latest_file_counts[ $level ] : null, $latest_file_scan_id ); } ?>
					</div>
				</div>
				<div class="wpguard-card wpguard-scanner-finding-card">
					<strong id="wpguard-scanner-last-other"><?php echo esc_html( $latest ? (string) ( $latest_file_counts['suspicious'] + $latest_file_counts['low'] + $latest_file_counts['informational'] ) : '—' ); ?></strong>
					<span><?php esc_html_e( 'other file findings', 'hard-guard-security' ); ?></span>
					<div class="wpguard-scanner-card-counts" data-wpguard-latest-counts>
						<?php foreach ( array( 'suspicious', 'low', 'informational' ) as $level ) { self::severity_counter( $level, $latest ? $latest_file_counts[ $level ] : null, $latest_file_scan_id ); } ?>
					</div>
				</div>
			</div>

			<p class="description"><?php esc_html_e( 'Severity counters show open file findings only. The file findings total includes all statuses. Select a severity to filter the results.', 'hard-guard-security' ); ?></p>

			<div class="wpguard-panel">
				<h2><?php esc_html_e( 'Start a manual scan', 'hard-guard-security' ); ?></h2>
				<div class="wpguard-scanner-actions">
					<button type="button" class="button button-primary button-hero wpguard-scanner-start" data-scan-type="quick"><?php esc_html_e( 'Quick Scan', 'hard-guard-security' ); ?></button>
					<button type="button" class="button button-secondary button-hero wpguard-scanner-start" data-scan-type="full"><?php esc_html_e( 'Full Scan', 'hard-guard-security' ); ?></button>
					<button type="button" class="button button-secondary button-hero wpguard-scanner-start" data-scan-type="database"><?php esc_html_e( 'Database Scan', 'hard-guard-security' ); ?></button>
				</div>
				<?php if ( ! empty( $settings['scanner_exclusions_enabled'] ) ) : ?><div class="notice notice-warning inline"><p><?php esc_html_e( 'Scan exclusions are enabled. New file scans will use the saved exclusions in Scanner settings.', 'hard-guard-security' ); ?></p></div><?php endif; ?>
				<label class="wpguard-check wpguard-database-scan-option"><input type="checkbox" id="wpguard-scanner-database-scan" value="1" autocomplete="off"> <strong><?php esc_html_e( 'Also scan the database', 'hard-guard-security' ); ?></strong> — <?php esc_html_e( 'add a read-only database malware check to Quick Scan, Full Scan or Custom Scan', 'hard-guard-security' ); ?></label>
				<p class="description"><?php esc_html_e( 'Database Scan checks only wp_options, wp_posts, wp_postmeta and database persistence metadata, without scanning any files. Quick Scan with the checkbox checks wp_options; Full Scan and Custom Scan with the checkbox check all three tables. Database records are never modified or cleaned automatically.', 'hard-guard-security' ); ?></p>
				<fieldset class="wpguard-custom-scan">
					<legend><strong><?php esc_html_e( 'Custom Scan', 'hard-guard-security' ); ?></strong></legend>
					<p class="description"><?php esc_html_e( 'Choose one or more directories to scan recursively. The wp-content option includes must-use plugins, plugins, themes, uploads and other eligible files inside wp-content. Inactive plugins and themes are included. Uses Full Scan file detection and the same file limits, with an optional database scan using the checkbox above, and without a vulnerability scan.', 'hard-guard-security' ); ?></p>
					<label class="wpguard-check"><input type="checkbox" id="wpguard-custom-plugins" autocomplete="off"> <?php esc_html_e( 'Plugins', 'hard-guard-security' ); ?></label>
					<label class="wpguard-check"><input type="checkbox" id="wpguard-custom-themes" autocomplete="off"> <?php esc_html_e( 'Themes', 'hard-guard-security' ); ?></label>
					<label class="wpguard-check"><input type="checkbox" id="wpguard-custom-uploads" autocomplete="off"> <?php esc_html_e( 'Uploads', 'hard-guard-security' ); ?></label>
					<label class="wpguard-check"><input type="checkbox" id="wpguard-custom-wp-admin" autocomplete="off"> <code>wp-admin</code></label>
					<label class="wpguard-check"><input type="checkbox" id="wpguard-custom-wp-content" autocomplete="off"> <code>wp-content</code></label>
					<label class="wpguard-check"><input type="checkbox" id="wpguard-custom-wp-includes" autocomplete="off"> <code>wp-includes</code></label>
					<button type="button" class="button button-secondary button-hero wpguard-scanner-start" data-scan-type="custom"><?php esc_html_e( 'Custom Scan', 'hard-guard-security' ); ?></button>
				</fieldset>
				<div class="wpguard-grid">
					<div><h3><?php esc_html_e( 'Quick Scan', 'hard-guard-security' ); ?></h3><p><?php esc_html_e( 'Checks for executable files in uploads, double extensions, PHP hidden in static files, suspicious persistence locations, and dangerous execution chains controlled by request data. Core checksum verification is kept separate in File Integrity so malware scanning stays local and incremental. Permissions and symlinks are not reported as malware.', 'hard-guard-security' ); ?></p></div>
					<div><h3><?php esc_html_e( 'Full Scan', 'hard-guard-security' ); ?></h3><p><?php esc_html_e( 'Indexes the WordPress directory and scans supported PHP, JavaScript, HTML, selected data and media files within scan limits. Archives are not unpacked. After file scanning, it separately checks WordPress Core, plugin and theme versions for known vulnerabilities and locally known updates. This can take a long time on large sites.', 'hard-guard-security' ); ?></p></div>
				</div>

				<div id="wpguard-scanner-progress" class="wpguard-scanner-progress"<?php echo ! empty( $latest_status ) && 'running' === ( $latest_status['status'] ?? '' ) ? '' : ' hidden'; ?> data-scan-id="<?php echo esc_attr( (string) ( $latest_status['scan_id'] ?? 0 ) ); ?>">
					<div class="wpguard-progress-track" role="progressbar" aria-valuemin="0" aria-valuemax="100" aria-valuenow="<?php echo esc_attr( (string) ( $latest_status['progress'] ?? 0 ) ); ?>"><span data-progress="<?php echo esc_attr( (string) ( $latest_status['progress'] ?? 0 ) ); ?>"></span></div>
					<div class="wpguard-scanner-progress-line"><strong id="wpguard-scanner-percent"><?php echo esc_html( (string) ( $latest_status['progress'] ?? 0 ) ); ?>%</strong> <span id="wpguard-scanner-stage"><?php echo esc_html( (string) ( $latest_status['stage_label'] ?? '' ) ); ?></span></div>
					<p><strong><?php esc_html_e( 'Type:', 'hard-guard-security' ); ?></strong> <span id="wpguard-scanner-type"><?php echo esc_html( (string) ( $latest_status['type_label'] ?? '' ) ); ?></span></p>
					<p><strong><?php esc_html_e( 'Current item:', 'hard-guard-security' ); ?></strong> <code id="wpguard-scanner-current-file"><?php echo esc_html( (string) ( $latest_status['current_file'] ?? '' ) ); ?></code></p>
					<?php /* translators: %1$d, %2$d, %3$d: runtime value shown in this message. */ ?>
					<p id="wpguard-scanner-counter"><?php echo 'database' === (string) ( $latest_status['type'] ?? '' ) ? esc_html( sprintf( __( '%1$d database rows checked; %2$d database findings.', 'hard-guard-security' ), (int) ( $latest_status['database_rows_scanned'] ?? 0 ), (int) ( $latest_status['database_findings_count'] ?? 0 ) ) ) : esc_html( sprintf( __( '%1$d of %2$d files checked; %3$d findings.', 'hard-guard-security' ), (int) ( $latest_status['processed_files'] ?? 0 ), (int) ( $latest_status['total_files'] ?? 0 ), (int) ( $latest_status['findings_count'] ?? 0 ) ) ); ?></p>
					<p id="wpguard-scanner-exclusion-counter" <?php echo empty( $latest_status['exclusions_enabled'] ) ? 'hidden' : ''; ?>><?php echo esc_html( sprintf( __( '%1$d files skipped; %2$d directories skipped.', 'hard-guard-security' ), (int) ( $latest_status['files_skipped'] ?? 0 ), (int) ( $latest_status['directories_skipped'] ?? 0 ) ) ); ?></p>
					<button type="button" class="button" id="wpguard-scanner-stop"><?php esc_html_e( 'Stop scan', 'hard-guard-security' ); ?></button>
					<p id="wpguard-scanner-error" class="wpguard-scanner-error"></p>
				</div>
			</div>

			<div class="wpguard-panel">
				<h2><?php esc_html_e( 'Scanner settings', 'hard-guard-security' ); ?></h2>
				<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
					<input type="hidden" name="action" value="wpguard_scanner_save_settings">
					<?php wp_nonce_field( 'wpguard_scanner_save_settings' ); ?>
					<div class="wpguard-grid">
						<div>
							<strong><?php esc_html_e( 'Scan mode', 'hard-guard-security' ); ?></strong>
							<label class="wpguard-check"><input type="radio" name="scanner_schedule_mode" value="manual" <?php checked( (string) ( $settings['scanner_schedule_mode'] ?? 'manual' ), 'manual' ); ?>> <?php esc_html_e( 'MANUAL', 'hard-guard-security' ); ?></label>
							<label class="wpguard-check"><input type="radio" name="scanner_schedule_mode" value="automatic" <?php checked( (string) ( $settings['scanner_schedule_mode'] ?? 'manual' ), 'automatic' ); ?>> <?php esc_html_e( 'AUTOMATIC', 'hard-guard-security' ); ?></label>
							<span class="description"><?php esc_html_e( 'Automatic mode runs a Full Scan in background WP-Cron batches. Manual Quick, Full and Custom Scan buttons remain available.', 'hard-guard-security' ); ?></span>
						</div>
						<label><?php esc_html_e( 'Automatic scan interval (days)', 'hard-guard-security' ); ?><input type="number" min="1" max="365" name="scanner_schedule_days" value="<?php echo esc_attr( (string) ( $settings['scanner_schedule_days'] ?? 7 ) ); ?>"><span class="description"><?php esc_html_e( 'When Automatic mode is enabled, the next Full Scan is scheduled this many days after saving these settings or after the previous automatic scan finishes.', 'hard-guard-security' ); ?></span></label>
						<label><?php esc_html_e( 'Maximum file size for whole-file analysis (MB)', 'hard-guard-security' ); ?><input type="number" min="1" max="50" name="scanner_max_file_mb" value="<?php echo esc_attr( (string) ( $settings['scanner_max_file_mb'] ?? 5 ) ); ?>"><span class="description"><?php esc_html_e( 'Larger eligible text files receive bounded partial analysis when memory permits. Images and other containers require whole-file analysis. Limits are reported separately; path-based checks remain enabled.', 'hard-guard-security' ); ?></span></label>
						<label><?php esc_html_e( 'Quick Scan recent-file period (days)', 'hard-guard-security' ); ?><input type="number" min="1" max="365" name="scanner_quick_recent_days" value="<?php echo esc_attr( (string) ( $settings['scanner_quick_recent_days'] ?? 30 ) ); ?>"></label>
					</div>
					<?php if ( 'automatic' === (string) ( $settings['scanner_schedule_mode'] ?? 'manual' ) ) : ?>
						<?php if ( $automatic_scan_running ) : ?><p><strong><?php esc_html_e( 'Automatic scan is running.', 'hard-guard-security' ); ?></strong> <?php esc_html_e( 'The next automatic scan will be scheduled after this scan finishes.', 'hard-guard-security' ); ?></p><?php else : ?><p><strong><?php esc_html_e( 'Next automatic scan:', 'hard-guard-security' ); ?></strong> <?php echo $next_automatic_scan > 0 ? esc_html( wp_date( 'Y-m-d H:i:s T', $next_automatic_scan ) ) : esc_html__( 'Not scheduled yet.', 'hard-guard-security' ); ?></p><?php endif; ?>
						<p class="description"><?php esc_html_e( 'WP-Cron runs scheduled jobs when WordPress cron is triggered, so an automatic scan can start later than the displayed time on a low-traffic site.', 'hard-guard-security' ); ?></p>
						<?php if ( defined( 'DISABLE_WP_CRON' ) && DISABLE_WP_CRON ) : ?><div class="notice notice-warning inline"><p><?php esc_html_e( 'WP-Cron spawning is disabled on this site. Automatic scans require the server to invoke WordPress cron regularly.', 'hard-guard-security' ); ?></p></div><?php endif; ?>
					<?php endif; ?>
					<div class="wpguard-vulnerability-settings">
						<h3><?php esc_html_e( 'Scan Exclusions', 'hard-guard-security' ); ?></h3>
						<label class="wpguard-check"><input type="checkbox" name="scanner_exclusions_enabled" value="1" <?php checked( ! empty( $settings['scanner_exclusions_enabled'] ) ); ?>> <?php esc_html_e( 'Enable scan exclusions', 'hard-guard-security' ); ?></label>
						<p><label for="wpguard-skip-extensions"><?php esc_html_e( 'Skip files with the following extensions:', 'hard-guard-security' ); ?></label></p>
						<textarea class="large-text" rows="2" maxlength="8192" id="wpguard-skip-extensions" name="scanner_skip_extensions"><?php echo esc_textarea( (string) ( $settings['scanner_skip_extensions'] ?? WPGUARD_Scanner::DEFAULT_SKIP_EXTENSIONS ) ); ?></textarea>
						<p class="description"><?php esc_html_e( 'Comma-separated extensions. Only supported non-code types are accepted. Supported images and PDFs must pass a basic content check before exclusion. PHP, scripts, server configuration and other critical types cannot be excluded by extension.', 'hard-guard-security' ); ?></p>
						<p><label for="wpguard-skip-directories"><?php esc_html_e( 'Skip directories with the following names or relative paths:', 'hard-guard-security' ); ?></label></p>
						<textarea class="large-text" rows="2" maxlength="8192" id="wpguard-skip-directories" name="scanner_skip_directories" placeholder="cache, backups, wp-content/upgrade"><?php echo esc_textarea( (string) ( $settings['scanner_skip_directories'] ?? '' ) ); ?></textarea>
						<p class="description"><?php esc_html_e( 'Comma-separated exact directory names or WordPress-root-relative paths (case-sensitive). No wildcards or absolute paths. The WordPress root, wp-admin, wp-content and wp-includes cannot be excluded in their entirety.', 'hard-guard-security' ); ?></p>
						<div class="notice notice-warning inline"><p><?php esc_html_e( 'Excluded directories and their contents are not scanned for malware, even in Custom Scan. Exclusions can hide threats, including PHP files inside excluded directories. File Integrity, Server Rules Guard, database and vulnerability checks are unaffected. Settings apply to new scans only.', 'hard-guard-security' ); ?></p></div>
						<p><button type="submit" class="button" name="scanner_restore_exclusions" value="1"><?php esc_html_e( 'Restore exclusion defaults', 'hard-guard-security' ); ?></button></p>
					</div>
					<div class="wpguard-vulnerability-settings">
						<h3><?php esc_html_e( 'Vulnerability monitoring', 'hard-guard-security' ); ?></h3>
						<label class="wpguard-check"><input type="checkbox" name="vulnerability_monitor_enabled" value="1" <?php checked( ! empty( $settings['vulnerability_monitor_enabled'] ) ); ?>> <?php esc_html_e( 'Check vulnerabilities and outdated components during Full Scan and Automatic Scan', 'hard-guard-security' ); ?></label>
						<label class="wpguard-check"><input type="checkbox" name="vulnerability_db_auto_update" value="1" <?php checked( ! empty( $settings['vulnerability_db_auto_update'] ) ); ?>> <?php esc_html_e( 'Automatically download the signed vulnerability database every 12 hours', 'hard-guard-security' ); ?></label>
						<label class="wpguard-check"><input type="checkbox" name="vulnerability_notify_findings" value="1" <?php checked( ! empty( $settings['vulnerability_notify_findings'] ) ); ?>> <?php esc_html_e( 'Email me when a new vulnerability is detected or its risk changes', 'hard-guard-security' ); ?></label>
						<p class="description"><strong><?php esc_html_e( 'Threat intelligence database:', 'hard-guard-security' ); ?></strong> <?php echo esc_html( (string) ( $vulnerability_db_status['advisories'] ?? 0 ) ); ?> <?php esc_html_e( 'advisories', 'hard-guard-security' ); ?> · <?php echo esc_html( (string) ( $vulnerability_db_status['version_entries'] ?? 0 ) ); ?> <?php esc_html_e( 'version records', 'hard-guard-security' ); ?> · <strong><?php esc_html_e( 'Generated:', 'hard-guard-security' ); ?></strong> <?php echo esc_html( '' !== $vulnerability_db_generated_display ? $vulnerability_db_generated_display : __( 'unknown', 'hard-guard-security' ) ); ?> · <strong><?php esc_html_e( 'Last checked:', 'hard-guard-security' ); ?></strong> <?php echo esc_html( '' !== $vulnerability_db_last_checked_display ? $vulnerability_db_last_checked_display : __( 'never', 'hard-guard-security' ) ); ?>. <?php esc_html_e( 'The database is downloaded without sending the site domain, plugin/theme inventory or scan results.', 'hard-guard-security' ); ?></p>
						<?php if ( 'production' !== (string) ( $vulnerability_db_status['kind'] ?? '' ) || (int) ( $vulnerability_db_status['advisories'] ?? 0 ) < 1 ) : ?><div class="notice notice-warning inline"><p><strong><?php esc_html_e( 'Vulnerability coverage is not active yet.', 'hard-guard-security' ); ?></strong> <?php esc_html_e( 'Update the Hard Guard vulnerability database to enable known-vulnerability detection. Outdated-component checks can still use the local WordPress update cache.', 'hard-guard-security' ); ?></p></div><?php endif; ?>
						<?php if ( 'production' === (string) ( $vulnerability_db_status['kind'] ?? '' ) && (int) ( $vulnerability_db_status['version_entries'] ?? 0 ) < 1 ) : ?><div class="notice notice-warning inline"><p><?php esc_html_e( 'The signed version index is not available yet. Outdated detection is limited to the existing local WordPress update cache until the next feed includes version records.', 'hard-guard-security' ); ?></p></div><?php endif; ?>
						<?php if ( ! empty( $vulnerability_db_status['stale'] ) && 'production' === (string) ( $vulnerability_db_status['kind'] ?? '' ) ) : ?><div class="notice notice-warning inline"><p><?php esc_html_e( 'The verified vulnerability database is more than 3 days old. Results may not include recent advisories.', 'hard-guard-security' ); ?></p></div><?php endif; ?>
						<?php if ( ! empty( $vulnerability_db_status['last_error'] ) ) : ?><div class="notice notice-warning inline"><p><?php echo esc_html( (string) $vulnerability_db_status['last_error'] ); ?></p></div><?php endif; ?>
						<?php if ( ! empty( $vulnerability_db_status['sources'] ) && is_array( $vulnerability_db_status['sources'] ) ) : ?>
							<p class="description"><strong><?php esc_html_e( 'Sources in this database:', 'hard-guard-security' ); ?></strong>
							<?php $source_labels = array(); $uses_nvd = false; foreach ( $vulnerability_db_status['sources'] as $source ) { if ( ! is_array( $source ) ) { continue; } $name = sanitize_text_field( (string) ( $source['name'] ?? '' ) ); $license = sanitize_text_field( (string) ( $source['license'] ?? '' ) ); if ( '' !== $name ) { $source_labels[] = $name . ( '' !== $license ? ' (' . $license . ')' : '' ); } if ( false !== stripos( $name, 'National Vulnerability Database' ) ) { $uses_nvd = true; } } echo esc_html( implode( '; ', $source_labels ) ); ?>.</p>
							<?php if ( $uses_nvd ) : ?><p class="description"><?php esc_html_e( 'This product uses data from the NVD API but is not endorsed or certified by the NVD.', 'hard-guard-security' ); ?></p><?php endif; ?>
						<?php endif; ?>
						<?php if ( ! empty( $vulnerability_db_status['version_sources'] ) && is_array( $vulnerability_db_status['version_sources'] ) ) : ?>
							<p class="description"><strong><?php esc_html_e( 'Version index source:', 'hard-guard-security' ); ?></strong> <?php $version_source_labels = array(); foreach ( $vulnerability_db_status['version_sources'] as $source ) { if ( ! is_array( $source ) ) { continue; } $name = sanitize_text_field( (string) ( $source['name'] ?? '' ) ); if ( '' !== $name ) { $version_source_labels[] = $name; } } echo esc_html( implode( '; ', $version_source_labels ) ); ?>.</p>
						<?php endif; ?>
						<p><button type="submit" class="button" form="wpguard-vulnerability-update-form"><?php esc_html_e( 'Update vulnerability database now', 'hard-guard-security' ); ?></button></p>
					</div>
					<label class="wpguard-check"><input type="checkbox" name="scanner_notify_findings" value="1" <?php checked( ! empty( $settings['scanner_notify_findings'] ) ); ?>> <?php esc_html_e( 'Send an email after a completed scan reaches the selected severity', 'hard-guard-security' ); ?></label>
					<label><?php esc_html_e( 'Notification threshold', 'hard-guard-security' ); ?><select name="scanner_notify_severity"><option value="high" <?php selected( (string) ( $settings['scanner_notify_severity'] ?? 'high' ), 'high' ); ?>><?php esc_html_e( 'High or Critical', 'hard-guard-security' ); ?></option><option value="critical" <?php selected( (string) ( $settings['scanner_notify_severity'] ?? 'high' ), 'critical' ); ?>><?php esc_html_e( 'Critical only', 'hard-guard-security' ); ?></option></select></label>
					<p class="description"><?php esc_html_e( 'Scanner alerts use the existing Hard Guard Security email/SMTP configuration and require Email notifications to be enabled in Settings.', 'hard-guard-security' ); ?></p>
					<?php submit_button( __( 'Save scanner settings', 'hard-guard-security' ) ); ?>
				</form>
				<form id="wpguard-vulnerability-update-form" method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>"><input type="hidden" name="action" value="wpguard_vulnerability_db_update"><?php wp_nonce_field( 'wpguard_vulnerability_db_update' ); ?></form>
			</div>

			<?php if ( $scan ) : ?>
			<div class="wpguard-panel" id="wpguard-file-results">
				<?php /* translators: %d: runtime value shown in this message. */ ?>
				<h2><?php echo esc_html( sprintf( __( 'Results for scan #%d', 'hard-guard-security' ), (int) $scan->id ) ); ?></h2>
				<p><strong><?php esc_html_e( 'Type:', 'hard-guard-security' ); ?></strong> <?php echo esc_html( WPGUARD_Scanner::scan_display_label( $scan ) ); ?> &nbsp; <strong><?php esc_html_e( 'Run:', 'hard-guard-security' ); ?></strong> <?php echo esc_html( WPGUARD_Scanner::scan_trigger_label( $scan ) ); ?> &nbsp; <strong><?php esc_html_e( 'Status:', 'hard-guard-security' ); ?></strong> <?php echo esc_html( WPGUARD_Scanner::scan_status_label( (string) $scan->status ) ); ?> &nbsp; <strong><?php esc_html_e( 'Started (UTC):', 'hard-guard-security' ); ?></strong> <?php echo esc_html( (string) $scan->started_at ); ?></p>
				<?php if ( ! empty( $scan_context['scan_exclusions']['enabled'] ) ) : ?>
					<div class="notice notice-warning inline"><p><strong><?php esc_html_e( 'Scan exclusions were enabled.', 'hard-guard-security' ); ?></strong> <?php echo esc_html( sprintf( __( '%1$d files skipped; %2$d directories skipped.', 'hard-guard-security' ), (int) ( $scan_context['files_skipped'] ?? 0 ), (int) ( $scan_context['directories_skipped'] ?? 0 ) ) ); ?></p>
					<p><?php esc_html_e( 'Excluded extensions:', 'hard-guard-security' ); ?> <code><?php echo esc_html( implode( ', ', (array) ( $scan_context['scan_exclusions']['extensions'] ?? array() ) ) ?: '—' ); ?></code><br><?php esc_html_e( 'Excluded directories:', 'hard-guard-security' ); ?> <code><?php echo esc_html( implode( ', ', (array) ( $scan_context['scan_exclusions']['directories'] ?? array() ) ) ?: '—' ); ?></code></p>
					<p class="description"><?php esc_html_e( 'File counts cover eligible files skipped by extension outside excluded directories. Descendants of skipped directories are not counted individually.', 'hard-guard-security' ); ?></p></div>
				<?php endif; ?>
				<?php if ( in_array( (string) $scan->status, array( 'incomplete', 'completed_limited' ), true ) ) : ?>
					<div class="notice notice-warning inline"><p><strong><?php echo esc_html( WPGUARD_Scanner::scan_status_label( (string) $scan->status ) ); ?>:</strong> <?php esc_html_e( 'Some content could not be fully analysed. Results are not a clean bill of health.', 'hard-guard-security' ); ?></p></div>
				<?php endif; ?>
				<?php if ( isset( $scan_context['coverage_file_statuses'] ) || in_array( (string) $scan->status, array( 'incomplete', 'completed_limited', 'completed_large' ), true ) ) : ?>
					<?php
					$coverage_counts = (array) ( $scan_context['coverage_counts'] ?? array() );
					$coverage_statuses = (array) ( $scan_context['coverage_file_statuses'] ?? array() );
					$coverage_details = (array) ( $scan_context['coverage_details'] ?? array() );
					$coverage_display = WPGUARD_Scanner::coverage_display_counts( $scan_context );
					$coverage_by_path = array_column( $coverage_details, null, 'path' );
					$large_details = array();
					$limited_details = array();
					foreach ( $coverage_details as $detail ) {
						if ( 'windowed_complete' === ( $detail['reason'] ?? '' ) && isset( $detail['size'], $detail['bytes'] ) && (int) $detail['size'] === (int) $detail['bytes'] ) { $large_details[] = $detail; }
						else { $limited_details[] = $detail; }
					}
					$large_count = (int) ( $coverage_counts['windowed_complete'] ?? 0 );
					$limitation_counts = $coverage_counts;
					unset( $limitation_counts['windowed_complete'] );
					$coverage_labels = array(
						'size_limit' => __( 'Above whole-file size limit (partial or skipped content)', 'hard-guard-security' ),
						'windowed_complete' => __( 'All bytes successfully analysed using memory-efficient windowed scanning. Some whole-file context checks may be limited.', 'hard-guard-security' ),
						'stream_budget' => __( 'Resumable analysis safety budget reached; review unexamined content', 'hard-guard-security' ),
						'memory_limit' => __( 'Limited by available PHP memory', 'hard-guard-security' ),
						'missing' => __( 'File missing or no longer accessible within the scan scope', 'hard-guard-security' ),
						'unreadable' => __( 'File unreadable', 'hard-guard-security' ),
						'read_failed' => __( 'File read or hash failed', 'hard-guard-security' ),
						'file_changed' => __( 'File changed during analysis', 'hard-guard-security' ),
						'hash_limit' => __( 'File exceeds bounded hash read limit', 'hard-guard-security' ),
						'directory_unreadable' => __( 'Directory could not be indexed', 'hard-guard-security' ),
					);
					?>
					<details class="wpguard-panel" <?php echo 'completed' === (string) $scan->status ? '' : 'open'; ?>><summary><strong><?php esc_html_e( 'Scan coverage report', 'hard-guard-security' ); ?></strong></summary>
					<p><?php echo esc_html( sprintf( __( 'Files processed: %1$d / %2$d. Whole-file analysis threshold: %3$s.', 'hard-guard-security' ), (int) $scan->processed_files, (int) $scan->total_files, size_format( (int) ( $scan_context['max_bytes'] ?? 5 * MB_IN_BYTES ) ) ) ); ?></p>
					<?php if ( ! empty( $scan_context['coverage_version'] ) && isset( $scan_context['coverage_file_statuses'] ) && empty( $scan_context['coverage_count_error'] ) ) : ?>
					<ul>
					<?php foreach ( array( 'scanned', 'windowed_complete', 'content_partial', 'content_skipped', 'content_unverified', 'metadata_only', 'missing', 'unreadable', 'pending', 'content_limited' ) as $coverage_key ) : ?>
						<?php if ( 'content_limited' === $coverage_key && empty( $coverage_display[ $coverage_key ] ) ) { continue; } ?>
						<li><?php echo esc_html( WPGUARD_Scanner::coverage_file_status_label( $coverage_key ) . ': ' . (int) ( $coverage_display[ $coverage_key ] ?? 0 ) ); ?></li>
					<?php endforeach; ?>
					</ul>
					<?php if ( ! empty( $scan_context['scan_exclusions']['enabled'] ) ) : ?>
					<p><?php echo esc_html( WPGUARD_Scanner::coverage_file_status_label( 'excluded' ) . ': ' . sprintf( __( '%1$d files skipped; %2$d directories skipped.', 'hard-guard-security' ), (int) ( $scan_context['files_skipped'] ?? 0 ), (int) ( $scan_context['directories_skipped'] ?? 0 ) ) ); ?> <?php esc_html_e( 'Excluded entries are outside the file queue totals; descendants of excluded directories are not counted individually.', 'hard-guard-security' ); ?></p>
					<?php endif; ?>
					<?php else : ?><p><?php esc_html_e( 'Detailed whole-file coverage totals are unavailable for this scan. Run a new scan with the updated scanner.', 'hard-guard-security' ); ?></p><?php endif; ?>
					<p><?php echo esc_html( sprintf( __( 'Large files detected: %d.', 'hard-guard-security' ), (int) ( $scan_context['oversize_files'] ?? 0 ) ) ); ?></p>
					<?php if ( ! empty( $scan_context['truncated'] ) ) : ?><p><?php esc_html_e( 'The file indexing safety limit was reached.', 'hard-guard-security' ); ?></p><?php endif; ?>
					<?php if ( ! empty( $scan_context['coverage_count_error'] ) ) : ?><p><?php esc_html_e( 'The final file queue counts could not be verified.', 'hard-guard-security' ); ?></p><?php endif; ?>
					<p><?php esc_html_e( 'Database content scan:', 'hard-guard-security' ); ?> <?php echo esc_html( empty( $database_scan_state['enabled'] ) ? __( 'Not requested', 'hard-guard-security' ) : ( ! empty( $database_scan_state['completed'] ) && empty( $database_scan_state['incomplete'] ) ? __( 'Completed', 'hard-guard-security' ) : __( 'Incomplete', 'hard-guard-security' ) ) ); ?></p>
					<?php if ( $limitation_counts ) : ?><ul><?php foreach ( $limitation_counts as $reason => $amount ) : ?><li><?php echo esc_html( ( $coverage_labels[ $reason ] ?? (string) $reason ) . ': ' . (int) $amount ); ?></li><?php endforeach; ?></ul><?php endif; ?>
					<?php if ( $large_count > 0 ) : ?>
					<p class="description"><?php esc_html_e( 'Large files were successfully analysed using memory-efficient windowed scanning. All bytes were examined and integrity was verified. Some whole-file context checks may be limited.', 'hard-guard-security' ); ?></p>
					<?php endif; ?>
					<?php foreach ( array( 'large' => $large_details, 'limited' => $limited_details ) as $detail_group => $detail_rows ) : if ( ! $detail_rows ) { continue; } ?>
					<h4><?php echo esc_html( 'large' === $detail_group ? __( 'Large file analysis details', 'hard-guard-security' ) : __( 'Scan limitation details', 'hard-guard-security' ) ); ?></h4>
					<div class="wpguard-table-wrap"><table class="widefat striped"><thead><tr><th><?php esc_html_e( 'File / directory', 'hard-guard-security' ); ?></th><th><?php esc_html_e( 'Size', 'hard-guard-security' ); ?></th><th><?php esc_html_e( 'Content bytes examined', 'hard-guard-security' ); ?></th><th><?php echo esc_html( 'large' === $detail_group ? __( 'Analysis method', 'hard-guard-security' ) : __( 'Coverage limitation', 'hard-guard-security' ) ); ?></th></tr></thead><tbody>
					<?php foreach ( $detail_rows as $detail ) : ?><tr><td><code><?php echo esc_html( (string) ( $detail['path'] ?? '' ) ); ?></code></td><td><?php echo esc_html( isset( $detail['size'] ) ? size_format( (int) $detail['size'], 2 ) : '—' ); ?></td><td><?php echo esc_html( size_format( (int) ( $detail['bytes'] ?? 0 ), 2 ) ); ?></td><td><?php echo esc_html( $coverage_labels[ $detail['reason'] ?? '' ] ?? (string) ( $detail['reason'] ?? '' ) ); ?></td></tr><?php endforeach; ?>
					</tbody></table></div>
					<p class="description"><?php echo esc_html( sprintf( __( 'Showing %1$d of %2$d recorded entries (up to 100 examples shared across coverage groups). These are coverage notices, not malware findings.', 'hard-guard-security' ), count( $detail_rows ), 'large' === $detail_group ? $large_count : array_sum( $limitation_counts ) ) ); ?></p>
					<?php endforeach; ?>
					<?php
					$coverage_groups = array(
						'large' => array( 'count' => (int) ( $coverage_statuses['windowed_complete'] ?? 0 ), 'title' => __( 'Large files analysed', 'hard-guard-security' ), 'param' => 'large_page', 'anchor' => 'wpguard-coverage-large' ),
						'limited' => array( 'count' => array_sum( array_intersect_key( $coverage_statuses, array_flip( array( 'content_limited', 'content_partial', 'content_skipped', 'content_unverified', 'missing', 'unreadable', 'pending' ) ) ) ), 'title' => __( 'Files with actual scan limitations (paginated)', 'hard-guard-security' ), 'param' => 'coverage_page', 'anchor' => 'wpguard-coverage-paths' ),
						'metadata' => array( 'count' => (int) ( $coverage_statuses['metadata_only'] ?? 0 ), 'title' => __( 'Files checked by metadata and path only', 'hard-guard-security' ), 'param' => 'metadata_page', 'anchor' => 'wpguard-coverage-metadata' ),
					);
					foreach ( $coverage_groups as $coverage_group => $coverage_group_info ) :
						if ( $coverage_group_info['count'] < 1 ) { continue; }
						$coverage_page = max( 1, min( 1001, (int) ceil( $coverage_group_info['count'] / 100 ), absint( $_GET[ $coverage_group_info['param'] ] ?? 1 ) ) ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended
						$coverage_paths = WPGUARD_Scanner::coverage_paths( (int) $scan->id, ( $coverage_page - 1 ) * 100, $coverage_group );
					?>
					<h4 id="<?php echo esc_attr( $coverage_group_info['anchor'] ); ?>"><?php echo esc_html( $coverage_group_info['title'] ); ?></h4>
					<?php if ( 'limited' === $coverage_group && ! empty( $coverage_statuses['content_limited'] ) ) : ?><p class="description"><?php esc_html_e( 'Legacy records may include fully examined windowed files; their original status is retained.', 'hard-guard-security' ); ?></p><?php endif; ?>
					<?php if ( 'metadata' === $coverage_group ) : ?><p class="description"><?php esc_html_e( 'These file types were checked by path and metadata, not by content heuristics. This is not a malware finding.', 'hard-guard-security' ); ?></p><?php endif; ?>
					<?php if ( null === $coverage_paths || empty( $coverage_paths ) ) : ?><p><?php esc_html_e( 'Coverage paths could not be loaded.', 'hard-guard-security' ); ?></p><?php else : ?>
					<ul><?php foreach ( array_slice( $coverage_paths, 0, 100 ) as $coverage_path ) : ?><li><code><?php echo esc_html( (string) $coverage_path->relative_path ); ?></code> — <?php echo esc_html( WPGUARD_Scanner::coverage_file_status_label( (string) $coverage_path->status, $coverage_by_path[ (string) $coverage_path->relative_path ] ?? array() ) ); ?></li><?php endforeach; ?></ul>
					<?php foreach ( array( -1, 1 ) as $direction ) : if ( ( $direction < 0 && $coverage_page > 1 ) || ( $direction > 0 && count( $coverage_paths ) > 100 ) ) : ?><a class="button" href="<?php echo esc_url( add_query_arg( array( 'page' => 'wpguard-scanner', 'scan_id' => (int) $scan->id, $coverage_group_info['param'] => $coverage_page + $direction ), admin_url( 'admin.php' ) ) . '#' . $coverage_group_info['anchor'] ); ?>"><?php echo esc_html( $direction < 0 ? __( 'Previous', 'hard-guard-security' ) : __( 'Next', 'hard-guard-security' ) ); ?></a> <?php endif; endforeach; ?>
					<?php endif; endforeach; ?>
					</details>
				<?php endif; ?>
				<?php if ( 'failed' === (string) $scan->status && '' !== trim( (string) $scan->error_message ) ) : ?>
					<div class="notice notice-error inline wpguard-scan-failure"><p><strong><?php esc_html_e( 'Scan failed:', 'hard-guard-security' ); ?></strong></p><pre style="white-space:pre-wrap;overflow-wrap:anywhere;margin:0 0 10px;"><?php echo esc_html( (string) $scan->error_message ); ?></pre></div>
				<?php endif; ?>
				<?php if ( 'database' !== (string) $scan->scan_type ) : ?>
				<div class="wpguard-scanner-severity-cards wpguard-scanner-card-counts" data-wpguard-selected-counts="<?php echo esc_attr( (string) $scan->id ); ?>">
					<?php foreach ( $selected_file_counts as $level => $count ) { self::severity_counter( $level, $count, (int) $scan->id, 'open' === $finding_status && $severity === $level ); } ?>
				</div>
				<?php endif; ?>
				<form method="get" class="wpguard-scanner-filter">
					<input type="hidden" name="page" value="wpguard-scanner"><input type="hidden" name="scan_id" value="<?php echo esc_attr( (string) $scan->id ); ?>">
					<?php if ( 'database' !== (string) $scan->scan_type ) : ?>
					<select name="severity"><option value=""><?php esc_html_e( 'All severities', 'hard-guard-security' ); ?></option><?php foreach ( array( 'critical', 'high', 'suspicious', 'low', 'informational' ) as $value ) : ?><option value="<?php echo esc_attr( $value ); ?>" <?php selected( $severity, $value ); ?>><?php echo esc_html( WPGUARD_Scanner::severity_label( $value ) ); ?></option><?php endforeach; ?></select>
					<select name="finding_status"><option value=""><?php esc_html_e( 'All statuses', 'hard-guard-security' ); ?></option><?php foreach ( $status_labels as $value => $label ) : ?><option value="<?php echo esc_attr( $value ); ?>" <?php selected( $finding_status, $value ); ?>><?php echo esc_html( $label ); ?></option><?php endforeach; ?></select>
					<button class="button"><?php esc_html_e( 'Filter', 'hard-guard-security' ); ?></button>
					<?php endif; ?>
					<a class="button" href="<?php echo esc_url( wp_nonce_url( admin_url( 'admin-post.php?action=wpguard_scanner_export&scan_id=' . (int) $scan->id ), 'wpguard_scanner_export_' . (int) $scan->id ) ); ?>"><?php esc_html_e( 'Export JSON report', 'hard-guard-security' ); ?></a>
				</form>
				<?php if ( 'running' !== (string) $scan->status ) : ?>
				<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" class="wpguard-scanner-cleanup-form" data-wpguard-confirm="<?php echo esc_attr( __( 'Clear all findings and temporary indexed-file rows for this scan? The scan summary, quarantine and ignored hashes will remain.', 'hard-guard-security' ) ); ?>">
					<input type="hidden" name="action" value="wpguard_scanner_clear_results">
					<input type="hidden" name="scan_id" value="<?php echo esc_attr( (string) $scan->id ); ?>">
					<?php wp_nonce_field( 'wpguard_scanner_clear_results_' . (int) $scan->id ); ?>
					<button type="submit" class="button wpguard-button-danger"><?php esc_html_e( 'Clear this scan results', 'hard-guard-security' ); ?></button>
					<span class="description"><?php esc_html_e( 'Removes displayed findings and temporary scan-index data, but keeps this scan in history.', 'hard-guard-security' ); ?></span>
				</form>
				<?php endif; ?>
				<?php if ( 'database' !== (string) $scan->scan_type ) : ?>
				<div id="wpguard-scanner-bulk-panel" class="wpguard-scanner-bulk-panel">
					<p><strong id="wpguard-scanner-selected-count"><?php esc_html_e( '0 files selected.', 'hard-guard-security' ); ?></strong> <?php esc_html_e( 'What should Hard Guard Security do with the selected files?', 'hard-guard-security' ); ?></p>
					<div class="wpguard-scanner-bulk-actions">
						<button type="button" class="button wpguard-scanner-bulk-action" data-bulk-action="false_positive" disabled><?php esc_html_e( 'Mark as false alarm', 'hard-guard-security' ); ?></button>
						<button type="button" class="button button-secondary wpguard-scanner-bulk-action" data-bulk-action="quarantine" disabled><?php esc_html_e( 'Move to quarantine', 'hard-guard-security' ); ?></button>
						<button type="button" class="button wpguard-scanner-bulk-action" data-bulk-action="ignore_hash" disabled><?php esc_html_e( 'Ignore exact file version in future scans', 'hard-guard-security' ); ?></button>
					</div>
					<p class="description"><?php esc_html_e( 'False alarm changes only the current result. Ignoring stores the current SHA-256 hash, so a modified version of the file will be detected again. Quarantine moves the file and can break the website.', 'hard-guard-security' ); ?></p>
					<p id="wpguard-scanner-bulk-result" class="wpguard-scanner-bulk-result" aria-live="polite"></p>
				</div>
				<div class="wpguard-table-wrap"><table class="widefat striped wpguard-scanner-results"><thead><tr><th class="wpguard-scanner-select-column"><label><input type="checkbox" id="wpguard-scanner-select-all" aria-label="<?php esc_attr_e( 'Select all open findings on this page', 'hard-guard-security' ); ?>"> <span><?php esc_html_e( 'Select all open findings on this page', 'hard-guard-security' ); ?></span></label></th><th><?php esc_html_e( 'Severity', 'hard-guard-security' ); ?></th><th><?php esc_html_e( 'File / directory', 'hard-guard-security' ); ?></th><th><?php esc_html_e( 'Reasons', 'hard-guard-security' ); ?></th><th><?php esc_html_e( 'Details', 'hard-guard-security' ); ?></th></tr></thead><tbody>
				<?php if ( empty( $findings ) ) : ?><tr><td colspan="5"><?php esc_html_e( 'No findings match this view.', 'hard-guard-security' ); ?></td></tr><?php else : foreach ( $findings as $finding ) : $rules = json_decode( (string) $finding->rules, true ); $directory_finding = false; foreach ( is_array( $rules ) ? $rules : array() as $finding_rule ) { if ( in_array( (string) ( $finding_rule['code'] ?? '' ), array( 'hidden_wp_content_directory', 'sc_observed_anything_directory' ), true ) ) { $directory_finding = true; break; } } ?>
					<tr data-finding-id="<?php echo esc_attr( (string) $finding->id ); ?>">
						<?php /* translators: %s: runtime value shown in this message. */ ?>
						<th class="wpguard-scanner-select-column"><?php if ( 'open' === (string) $finding->status && ! $directory_finding ) : ?><input type="checkbox" class="wpguard-scanner-finding-select" value="<?php echo esc_attr( (string) $finding->id ); ?>" aria-label="<?php echo esc_attr( sprintf( __( 'Select %s', 'hard-guard-security' ), (string) $finding->relative_path ) ); ?>"><?php else : ?><span aria-hidden="true">—</span><?php endif; ?></th>
						<td><span class="wpguard-scanner-severity <?php echo esc_attr( (string) $finding->severity ); ?>"><?php echo esc_html( WPGUARD_Scanner::severity_label( (string) $finding->severity ) . ' ' . (int) $finding->score ); ?></span><br><small><?php echo esc_html( $status_labels[ (string) $finding->status ] ?? (string) $finding->status ); ?></small></td>
						<td><code><?php echo esc_html( (string) $finding->relative_path ); ?></code><br><small>SHA-256: <?php echo esc_html( (string) $finding->file_hash ?: '—' ); ?></small></td>
						<td><ul><?php foreach ( is_array( $rules ) ? $rules : array() as $rule ) : ?><li><strong><?php echo esc_html( (string) ( $rule['code'] ?? '' ) ); ?></strong> — <?php echo esc_html( WPGUARD_Scanner::finding_rule_label( (string) ( $rule['code'] ?? '' ), (string) ( $rule['label'] ?? '' ) ) ); ?></li><?php endforeach; ?></ul></td>
						<?php /* translators: %d: runtime value shown in this message. */ ?>
						<td><?php if ( (int) $finding->line_number > 0 ) : ?><strong><?php echo esc_html( sprintf( __( 'Line %d', 'hard-guard-security' ), (int) $finding->line_number ) ); ?></strong><br><?php endif; ?><small><?php echo esc_html( size_format( (int) $finding->file_size ) ); ?> · <?php echo esc_html( (string) $finding->modified_at ); ?></small><?php if ( '' !== (string) $finding->excerpt ) : ?><details><summary><?php esc_html_e( 'Show escaped excerpt', 'hard-guard-security' ); ?></summary><pre><code><?php echo esc_html( WPGUARD_Behavioural_Heuristics::safe_report_excerpt( (string) $finding->excerpt, 0, (string) $finding->relative_path ) ); ?></code></pre></details><?php endif; ?></td>
					</tr>
				<?php endforeach; endif; ?>
				</tbody></table></div>
				<?php if ( $total_findings > $per_page ) : echo wp_kses_post( paginate_links( array( 'base' => add_query_arg( 'paged', '%#%' ), 'format' => '', 'current' => $paged, 'total' => (int) ceil( $total_findings / $per_page ) ) ) ); endif; ?>
				<?php endif; ?>
			</div>
			<?php endif; ?>

			<?php if ( ! empty( $database_scan_state['enabled'] ) || $total_database_findings > 0 ) : ?>
			<div class="wpguard-panel wpguard-database-results">
				<h2><?php esc_html_e( 'Database findings', 'hard-guard-security' ); ?></h2>
				<p><?php esc_html_e( 'These results are separate from file findings. Database Malware Scanner is read-only and reports behavioural indicators found in WordPress database content. It does not delete or rewrite SQL records.', 'hard-guard-security' ); ?></p>
				<p class="description"><strong><?php esc_html_e( 'Rows checked:', 'hard-guard-security' ); ?></strong> <?php echo esc_html( (string) (int) ( $database_scan_state['rows_scanned'] ?? 0 ) ); ?> · <strong><?php esc_html_e( 'Mode:', 'hard-guard-security' ); ?></strong> <?php echo 'quick' === (string) $scan->scan_type ? esc_html__( 'wp_options', 'hard-guard-security' ) : esc_html__( 'wp_options + wp_posts + wp_postmeta', 'hard-guard-security' ); ?></p>
				<?php if ( ! empty( $database_scan_state['failed_targets'] ) ) : ?><div class="notice notice-warning inline"><p><?php echo esc_html( sprintf( __( 'Database areas with failed or incomplete checks: %s.', 'hard-guard-security' ), implode( ', ', array_keys( (array) $database_scan_state['failed_targets'] ) ) ) ); ?></p></div><?php endif; ?>
				<?php if ( ! empty( $database_scan_state['partial_rows'] ) ) : ?><div class="notice notice-warning inline"><p><?php echo esc_html( sprintf( __( 'Database rows partially analysed because they exceeded the 2 MiB per-record safety limit: %d.', 'hard-guard-security' ), (int) $database_scan_state['partial_rows'] ) ); ?></p></div><?php endif; ?>
				<?php if ( ! empty( $database_scan_state['truncated'] ) ) : ?><div class="notice notice-warning inline"><p><?php esc_html_e( 'Database findings reached the safety limit for this scan. Review the current findings and run another scan after remediation.', 'hard-guard-security' ); ?></p></div><?php endif; ?>
				<div class="wpguard-scanner-severity-cards">
					<span class="wpguard-scanner-severity critical"><?php echo esc_html( sprintf( __( 'Critical: %d', 'hard-guard-security' ), (int) ( $database_severity_counts['critical'] ?? 0 ) ) ); ?></span>
					<span class="wpguard-scanner-severity high"><?php echo esc_html( sprintf( __( 'High: %d', 'hard-guard-security' ), (int) ( $database_severity_counts['high'] ?? 0 ) ) ); ?></span>
					<span class="wpguard-scanner-severity suspicious"><?php echo esc_html( sprintf( __( 'Suspicious: %d', 'hard-guard-security' ), (int) ( $database_severity_counts['suspicious'] ?? 0 ) ) ); ?></span>
					<span class="wpguard-scanner-severity low"><?php echo esc_html( sprintf( __( 'Low: %d', 'hard-guard-security' ), (int) ( $database_severity_counts['low'] ?? 0 ) ) ); ?></span>
				</div>
				<div class="wpguard-table-wrap"><table class="widefat striped wpguard-database-results-table"><thead><tr><th><?php esc_html_e( 'Severity', 'hard-guard-security' ); ?></th><th><?php esc_html_e( 'Database location', 'hard-guard-security' ); ?></th><th><?php esc_html_e( 'Reasons', 'hard-guard-security' ); ?></th><th><?php esc_html_e( 'Details', 'hard-guard-security' ); ?></th></tr></thead><tbody>
				<?php if ( empty( $database_findings ) ) : ?><tr><td colspan="4"><?php esc_html_e( 'No suspicious database content was found in this scan.', 'hard-guard-security' ); ?></td></tr><?php else : foreach ( $database_findings as $db_finding ) : $db_rules = json_decode( (string) $db_finding->rules, true ); $db_context = json_decode( (string) $db_finding->context, true ); ?>
					<tr>
						<td><span class="wpguard-scanner-severity <?php echo esc_attr( (string) $db_finding->severity ); ?>"><?php echo esc_html( WPGUARD_Scanner::severity_label( (string) $db_finding->severity ) . ' ' . (int) $db_finding->score ); ?></span></td>
						<td><code><?php echo esc_html( (string) $db_finding->table_name ); ?></code><br><strong>#<?php echo esc_html( (string) $db_finding->record_id ); ?></strong> · <code><?php echo esc_html( (string) $db_finding->column_name ); ?></code><?php if ( '' !== (string) $db_finding->record_key ) : ?><br><small><?php echo esc_html( (string) $db_finding->record_key ); ?></small><?php endif; ?></td>
						<td><ul><?php foreach ( is_array( $db_rules ) ? $db_rules : array() as $db_rule ) : ?><li><strong><?php echo esc_html( (string) ( $db_rule['code'] ?? '' ) ); ?></strong> — <?php echo esc_html( (string) ( $db_rule['label'] ?? '' ) ); ?></li><?php endforeach; ?></ul></td>
						<td><?php if ( is_array( $db_context ) && ! empty( $db_context['autoload'] ) ) : ?><small><?php echo esc_html( 'autoload: ' . (string) $db_context['autoload'] ); ?></small><br><?php endif; ?><?php if ( is_array( $db_context ) && ! empty( $db_context['post_id'] ) ) : ?><small><?php echo esc_html( 'post_id: ' . (string) (int) $db_context['post_id'] ); ?></small><br><?php endif; ?><?php if ( is_array( $db_context ) && ! empty( $db_context['post_type'] ) ) : ?><small><?php echo esc_html( 'post_type: ' . (string) $db_context['post_type'] ); ?></small><br><?php endif; ?><?php if ( '' !== (string) $db_finding->excerpt ) : ?><details><summary><?php esc_html_e( 'Show escaped excerpt', 'hard-guard-security' ); ?></summary><pre><code><?php echo esc_html( WPGUARD_Behavioural_Heuristics::safe_report_excerpt( (string) $db_finding->excerpt, 0, (string) $db_finding->record_key ) ); ?></code></pre></details><?php else : ?>—<?php endif; ?></td>
					</tr>
				<?php endforeach; endif; ?>
				</tbody></table></div>
				<?php if ( $total_database_findings > $db_per_page ) : echo wp_kses_post( paginate_links( array( 'base' => add_query_arg( 'db_paged', '%#%' ), 'format' => '', 'current' => $db_paged, 'total' => (int) ceil( $total_database_findings / $db_per_page ) ) ) ); endif; ?>
			</div>
			<?php endif; ?>


			<?php if ( $scan && 'full' === (string) $scan->scan_type ) : ?>
			<div class="wpguard-panel wpguard-vulnerability-results">
				<h2><?php esc_html_e( 'Vulnerabilities & updates', 'hard-guard-security' ); ?></h2>
				<p><?php esc_html_e( 'This section is separate from file scanning. Vulnerabilities are matched locally by installed version. Outdated means the installed version is older than the signed Hard Guard version index or the existing local WordPress update cache. A component can be both vulnerable and outdated.', 'hard-guard-security' ); ?></p>
				<p class="description"><strong><?php esc_html_e( 'Database used for this scan:', 'hard-guard-security' ); ?></strong> <?php echo esc_html( (string) ( $scan->vulnerability_db_advisories ?? 0 ) ); ?> <?php esc_html_e( 'advisories', 'hard-guard-security' ); ?> · <?php echo esc_html( (string) ( $scan->vulnerability_db_generated ?? '' ) ?: __( 'generation date unavailable', 'hard-guard-security' ) ); ?></p>
				<?php if ( (int) ( $scan->vulnerability_db_advisories ?? 0 ) < 1 ) : ?><div class="notice notice-warning inline"><p><?php esc_html_e( 'Known-vulnerability coverage was unavailable for this scan. A zero vulnerability count must not be interpreted as a clean result.', 'hard-guard-security' ); ?></p></div><?php endif; ?>
				<div class="wpguard-scanner-severity-cards">
					<span class="wpguard-scanner-severity critical"><?php echo esc_html( sprintf( __( 'Critical: %d', 'hard-guard-security' ), (int) ( $scan->vuln_critical_count ?? 0 ) ) ); ?></span>
					<span class="wpguard-scanner-severity high"><?php echo esc_html( sprintf( __( 'High: %d', 'hard-guard-security' ), (int) ( $scan->vuln_high_count ?? 0 ) ) ); ?></span>
					<span class="wpguard-scanner-severity suspicious"><?php echo esc_html( sprintf( __( 'Medium: %d', 'hard-guard-security' ), (int) ( $scan->vuln_medium_count ?? 0 ) ) ); ?></span>
					<span class="wpguard-scanner-severity low"><?php echo esc_html( sprintf( __( 'Low: %d', 'hard-guard-security' ), (int) ( $scan->vuln_low_count ?? 0 ) ) ); ?></span>
					<span class="wpguard-scanner-severity"><?php echo esc_html( sprintf( __( 'Outdated: %d', 'hard-guard-security' ), (int) ( $scan->outdated_count ?? 0 ) ) ); ?></span>
				</div>
				<p class="wpguard-vulnerability-filters">
					<a class="button <?php echo 'all' === $vulnerability_filter ? 'button-primary' : ''; ?>" href="<?php echo esc_url( add_query_arg( array( 'page' => 'wpguard-scanner', 'scan_id' => (int) $scan->id, 'vuln_filter' => 'all' ), admin_url( 'admin.php' ) ) ); ?>"><?php esc_html_e( 'All', 'hard-guard-security' ); ?></a>
					<a class="button <?php echo 'vulnerable' === $vulnerability_filter ? 'button-primary' : ''; ?>" href="<?php echo esc_url( add_query_arg( array( 'page' => 'wpguard-scanner', 'scan_id' => (int) $scan->id, 'vuln_filter' => 'vulnerable' ), admin_url( 'admin.php' ) ) ); ?>"><?php esc_html_e( 'Vulnerable', 'hard-guard-security' ); ?></a>
					<a class="button <?php echo 'outdated' === $vulnerability_filter ? 'button-primary' : ''; ?>" href="<?php echo esc_url( add_query_arg( array( 'page' => 'wpguard-scanner', 'scan_id' => (int) $scan->id, 'vuln_filter' => 'outdated' ), admin_url( 'admin.php' ) ) ); ?>"><?php esc_html_e( 'Outdated', 'hard-guard-security' ); ?></a>
				</p>
				<div class="wpguard-table-wrap"><table class="widefat striped"><thead><tr><th><?php esc_html_e( 'Component', 'hard-guard-security' ); ?></th><th><?php esc_html_e( 'Installed', 'hard-guard-security' ); ?></th><th><?php esc_html_e( 'Status', 'hard-guard-security' ); ?></th><th><?php esc_html_e( 'Risk', 'hard-guard-security' ); ?></th><th><?php esc_html_e( 'Fix / latest', 'hard-guard-security' ); ?></th><th><?php esc_html_e( 'Advisory', 'hard-guard-security' ); ?></th></tr></thead><tbody>
				<?php if ( empty( $vulnerability_findings ) ) : ?><tr><td colspan="6"><?php esc_html_e( 'No vulnerability or outdated-component findings match this view.', 'hard-guard-security' ); ?></td></tr><?php else : foreach ( $vulnerability_findings as $vuln ) : ?>
					<tr>
						<td><strong><?php echo esc_html( (string) $vuln->component_name ); ?></strong><br><small><?php echo esc_html( ucfirst( (string) $vuln->component_type ) . ' · ' . (string) $vuln->component_slug ); ?> · <?php echo ! empty( $vuln->active ) ? esc_html__( 'ACTIVE', 'hard-guard-security' ) : esc_html__( 'INACTIVE', 'hard-guard-security' ); ?></small></td>
						<td><code><?php echo esc_html( (string) $vuln->installed_version ); ?></code></td>
						<td><?php echo 'vulnerable' === (string) $vuln->status ? '<strong>🔴 ' . esc_html__( 'Vulnerable', 'hard-guard-security' ) . '</strong>' : '<strong>⚠ ' . esc_html__( 'Outdated', 'hard-guard-security' ) . '</strong>'; ?><?php if ( ! empty( $vuln->known_exploited ) ) : ?><br><strong><?php esc_html_e( 'Known exploited', 'hard-guard-security' ); ?></strong><?php endif; ?><?php if ( ! empty( $vuln->is_new ) ) : ?><br><small><?php esc_html_e( 'New or changed risk', 'hard-guard-security' ); ?></small><?php endif; ?></td>
						<td><?php if ( 'vulnerable' === (string) $vuln->status ) : ?><strong><?php echo esc_html( ucfirst( (string) $vuln->severity ) ); ?></strong><?php if ( (float) $vuln->cvss > 0 ) : ?><br>CVSS <?php echo esc_html( number_format_i18n( (float) $vuln->cvss, 1 ) ); ?><?php endif; ?><?php else : ?>—<?php endif; ?></td>
						<td><?php if ( '' !== (string) $vuln->fixed_in ) : ?><strong><?php echo esc_html( (string) $vuln->fixed_in ); ?></strong><?php elseif ( '' !== (string) $vuln->latest_version ) : ?><?php echo esc_html( (string) $vuln->latest_version ); ?><?php else : ?>—<?php endif; ?></td>
						<td><?php if ( '' !== (string) $vuln->advisory_id ) : ?><strong><?php echo esc_html( (string) $vuln->advisory_id ); ?></strong><?php endif; ?><?php if ( '' !== (string) $vuln->cve && (string) $vuln->cve !== (string) $vuln->advisory_id ) : ?><br><?php echo esc_html( (string) $vuln->cve ); ?><?php endif; ?><?php if ( '' !== (string) $vuln->title ) : ?><br><small><?php echo esc_html( (string) $vuln->title ); ?></small><?php endif; ?></td>
					</tr>
				<?php endforeach; endif; ?>
				</tbody></table></div>
			</div>
			<?php endif; ?>

			<div class="wpguard-panel">
				<h2><?php esc_html_e( 'Quarantine', 'hard-guard-security' ); ?></h2>
				<p><?php esc_html_e( 'New quarantine files require a private owner-only directory outside known public web roots. Legacy public quarantine files are not automatically restored or migrated. Review them with hosting tools. Hard Guard Security does not delete them automatically.', 'hard-guard-security' ); ?></p>
				<div class="wpguard-table-wrap"><table class="widefat striped"><thead><tr><th>ID</th><th><?php esc_html_e( 'Original path', 'hard-guard-security' ); ?></th><th><?php esc_html_e( 'Date', 'hard-guard-security' ); ?></th><th><?php esc_html_e( 'Status', 'hard-guard-security' ); ?></th><th><?php esc_html_e( 'Action', 'hard-guard-security' ); ?></th></tr></thead><tbody>
				<?php if ( empty( $quarantine ) ) : ?><tr><td colspan="5"><?php esc_html_e( 'Quarantine is empty.', 'hard-guard-security' ); ?></td></tr><?php else : foreach ( $quarantine as $item ) : ?><tr><td><?php echo esc_html( (string) $item->id ); ?></td><td><code><?php echo esc_html( (string) $item->original_path ); ?></code></td><td><?php echo esc_html( (string) $item->quarantined_at ); ?></td><td><?php echo esc_html( WPGUARD_Scanner::quarantine_status_label( (string) $item->status ) ); ?></td><td><?php if ( 'quarantined' === (string) $item->status ) : ?><button type="button" class="button wpguard-scanner-restore" data-quarantine-id="<?php echo esc_attr( (string) $item->id ); ?>"><?php esc_html_e( 'Restore', 'hard-guard-security' ); ?></button><?php else : ?>—<?php endif; ?></td></tr><?php endforeach; endif; ?>
				</tbody></table></div>
			</div>

			<div class="wpguard-panel">
				<h2><?php esc_html_e( 'Scan history', 'hard-guard-security' ); ?></h2>
				<div class="wpguard-table-wrap"><table class="widefat striped"><thead><tr><th>ID</th><th><?php esc_html_e( 'Type', 'hard-guard-security' ); ?></th><th><?php esc_html_e( 'Run', 'hard-guard-security' ); ?></th><th><?php esc_html_e( 'Status', 'hard-guard-security' ); ?></th><th><?php esc_html_e( 'Files', 'hard-guard-security' ); ?></th><th><?php esc_html_e( 'File findings', 'hard-guard-security' ); ?></th><th><?php esc_html_e( 'Database findings', 'hard-guard-security' ); ?></th><th><?php esc_html_e( 'Vulnerabilities', 'hard-guard-security' ); ?></th><th><?php esc_html_e( 'Outdated', 'hard-guard-security' ); ?></th><th><?php esc_html_e( 'Started (UTC)', 'hard-guard-security' ); ?></th></tr></thead><tbody>
				<?php if ( empty( $history ) ) : ?><tr><td colspan="10"><?php esc_html_e( 'No scans have been run.', 'hard-guard-security' ); ?></td></tr><?php else : foreach ( $history as $item ) : ?><tr><td><a href="<?php echo esc_url( admin_url( 'admin.php?page=wpguard-scanner&scan_id=' . (int) $item->id ) ); ?>">#<?php echo esc_html( (string) $item->id ); ?></a></td><td><?php echo esc_html( WPGUARD_Scanner::scan_display_label( $item ) ); ?></td><td><?php echo esc_html( WPGUARD_Scanner::scan_trigger_label( $item ) ); ?></td><td><?php echo esc_html( WPGUARD_Scanner::scan_status_label( (string) $item->status ) ); ?></td><td><?php echo esc_html( (string) $item->processed_files . ' / ' . (string) $item->total_files ); ?></td><td><?php echo esc_html( (string) $item->findings_count ); ?></td><td><?php echo esc_html( (string) ( $history_database_counts[ (int) $item->id ] ?? 0 ) ); ?></td><td><?php echo esc_html( (string) ( $item->vulnerability_count ?? 0 ) ); ?></td><td><?php echo esc_html( (string) ( $item->outdated_count ?? 0 ) ); ?></td><td><?php echo esc_html( (string) $item->started_at ); ?></td></tr><?php endforeach; endif; ?>
				</tbody></table></div>

				<?php if ( ! empty( $history ) ) : ?>
				<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" class="wpguard-scanner-cleanup-form wpguard-scanner-clear-all" data-wpguard-confirm="<?php echo esc_attr( __( 'Permanently clear all scanner results and scan history? Quarantine records/files and ignored hashes will not be removed.', 'hard-guard-security' ) ); ?>">
					<input type="hidden" name="action" value="wpguard_scanner_clear_history">
					<?php wp_nonce_field( 'wpguard_scanner_clear_history' ); ?>
					<button type="submit" class="button wpguard-button-danger"><?php esc_html_e( 'Clear all results and scan history', 'hard-guard-security' ); ?></button>
					<span class="description"><?php esc_html_e( 'This does not delete quarantined files or the exact-hash ignore list.', 'hard-guard-security' ); ?></span>
				</form>
				<?php endif; ?>
			</div>
		</div>
		<?php
	}

	public function ajax_start(): void {
		$this->guard_ajax();

		/*
		 * Some shared hosts display PHP notices/warnings directly in AJAX output.
		 * Even when the scan row is created successfully, that output corrupts the
		 * JSON response and the browser incorrectly reports a failed request. Keep
		 * the response channel clean and log unexpected output only for debugging.
		 */
		$buffer_level = ob_get_level();
		ob_start();

		try {
			$type   = isset( $_POST['scan_type'] ) ? sanitize_key( wp_unslash( $_POST['scan_type'] ) ) : 'quick';
			$database_scan = ! empty( $_POST['database_scan'] ) && '1' === (string) wp_unslash( $_POST['database_scan'] );
			$custom_scope = isset( $_POST['custom_scope'] ) && is_string( $_POST['custom_scope'] ) ? sanitize_key( wp_unslash( $_POST['custom_scope'] ) ) : '';
			$result = WPGUARD_Scanner::start( $type, get_current_user_id(), 'manual', $database_scan, $custom_scope );
		} catch ( Throwable $exception ) {
			$this->discard_scanner_ajax_output( $buffer_level, 'start-error' );
			if ( defined( 'WP_DEBUG_LOG' ) && WP_DEBUG_LOG ) {
				error_log( 'Hard Guard Security Scanner start error: ' . $exception->getMessage() ); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log
			}
			wp_send_json_error(
				array( 'error' => __( 'Hard Guard Security could not start the scan. Check the PHP error log for details.', 'hard-guard-security' ) ),
				500
			);
		}

		$this->discard_scanner_ajax_output( $buffer_level, 'start' );

		isset( $result['error'] ) ? wp_send_json_error( $result, 400 ) : wp_send_json_success( $result );
	}

	public function ajax_step(): void {
		$this->guard_ajax();

		/*
		 * A scan step may touch thousands of third-party files and directories.
		 * Misconfigured hosts/plugins sometimes emit notices or warnings while that
		 * happens. The scan can still advance successfully, but any stray output
		 * before wp_send_json_* corrupts the AJAX JSON response. Keep the response
		 * channel clean, just as ajax_start() does.
		 */
		$buffer_level = ob_get_level();
		ob_start();

		try {
			$result = WPGUARD_Scanner::step( absint( $_POST['scan_id'] ?? 0 ) );
		} catch ( Throwable $exception ) {
			$this->discard_scanner_ajax_output( $buffer_level, 'step-error' );
			if ( defined( 'WP_DEBUG_LOG' ) && WP_DEBUG_LOG ) {
				error_log( 'Hard Guard Security Scanner step error: ' . $exception->getMessage() ); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log
			}
			wp_send_json_error(
				array( 'error' => __( 'Hard Guard Security could not process this scan step. Check the PHP error log for details.', 'hard-guard-security' ) ),
				500
			);
		}

		$this->discard_scanner_ajax_output( $buffer_level, 'step' );
		isset( $result['error'] ) && empty( $result['scan_id'] ) ? wp_send_json_error( $result, 400 ) : wp_send_json_success( $result );
	}

	public function ajax_status(): void {
		$this->guard_ajax();
		$buffer_level = ob_get_level();
		ob_start();

		try {
			$scan_id = absint( $_POST['scan_id'] ?? 0 );
			if ( $scan_id < 1 ) {
				$latest = WPGUARD_Scanner::latest_scan();
				if ( ! $latest || 'running' !== (string) $latest->status ) {
					$this->discard_scanner_ajax_output( $buffer_level, 'status' );
					wp_send_json_error( array( 'error' => __( 'No running Hard Guard Security scan was found.', 'hard-guard-security' ) ), 404 );
				}
				$scan_id = (int) $latest->id;
			}
			$result = WPGUARD_Scanner::status( $scan_id );
		} catch ( Throwable $exception ) {
			$this->discard_scanner_ajax_output( $buffer_level, 'status-error' );
			if ( defined( 'WP_DEBUG_LOG' ) && WP_DEBUG_LOG ) {
				error_log( 'Hard Guard Security Scanner status error: ' . $exception->getMessage() ); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log
			}
			wp_send_json_error( array( 'error' => __( 'Hard Guard Security could not read the scan status.', 'hard-guard-security' ) ), 500 );
		}

		$this->discard_scanner_ajax_output( $buffer_level, 'status' );
		isset( $result['error'] ) ? wp_send_json_error( $result, 404 ) : wp_send_json_success( $result );
	}

	public function ajax_stop(): void {
		$this->guard_ajax();
		wp_send_json_success( WPGUARD_Scanner::stop( absint( $_POST['scan_id'] ?? 0 ) ) );
	}

	public function ajax_bulk_action(): void {
		$this->guard_ajax();
		$bulk_action = isset( $_POST['bulk_action'] ) ? sanitize_key( wp_unslash( $_POST['bulk_action'] ) ) : '';
		$raw_ids = isset( $_POST['finding_ids'] ) && is_string( $_POST['finding_ids'] ) ? sanitize_text_field( wp_unslash( $_POST['finding_ids'] ) ) : '[]';
		$decoded = is_string( $raw_ids ) ? json_decode( $raw_ids, true ) : $raw_ids;
		$ids = is_array( $decoded ) ? array_values( array_unique( array_filter( array_map( 'absint', $decoded ) ) ) ) : array();
		$ids = array_slice( $ids, 0, 100 );
		if ( empty( $ids ) ) {
			wp_send_json_error( array( 'error' => __( 'Select at least one open scanner finding.', 'hard-guard-security' ) ), 400 );
		}
		if ( ! in_array( $bulk_action, array( 'false_positive', 'ignore_hash', 'quarantine' ), true ) ) {
			wp_send_json_error( array( 'error' => __( 'The selected scanner action is not supported.', 'hard-guard-security' ) ), 400 );
		}
		if ( 'quarantine' === $bulk_action && ! WPGUARD_Scanner::quarantine_allowed() ) {
			wp_send_json_error( array( 'error' => __( 'Quarantine file modifications are blocked by WordPress policy or your permissions.', 'hard-guard-security' ) ), 403 );
		}
		if ( 'quarantine' === $bulk_action && ! $this->verify_current_password() ) {
			wp_send_json_error( array( 'error' => __( 'The current administrator password is incorrect or the temporary password attempt limit was reached. Retry in 5 minutes.', 'hard-guard-security' ) ), 403 );
		}

		$succeeded = array();
		$failed = array();
		foreach ( $ids as $finding_id ) {
			if ( 'false_positive' === $bulk_action ) {
				$result = WPGUARD_Scanner::mark_finding_false_positive( $finding_id, get_current_user_id() );
			} elseif ( 'ignore_hash' === $bulk_action ) {
				$result = WPGUARD_Scanner::ignore_finding_hash( $finding_id );
			} else {
				$result = WPGUARD_Scanner::quarantine_finding( $finding_id, get_current_user_id() );
			}
			if ( isset( $result['error'] ) ) {
				$failed[] = array( 'finding_id' => $finding_id, 'error' => (string) $result['error'] );
			} else {
				$succeeded[] = $finding_id;
			}
		}

		wp_send_json_success(
			array(
				'action'          => $bulk_action,
				'selected_count'  => count( $ids ),
				'succeeded_count' => count( $succeeded ),
				'failed_count'    => count( $failed ),
				'succeeded'       => $succeeded,
				'failed'          => $failed,
			)
		);
	}

	public function ajax_ignore(): void {
		$this->guard_ajax();
		$result = WPGUARD_Scanner::ignore_finding_hash( absint( $_POST['finding_id'] ?? 0 ) );
		isset( $result['error'] ) ? wp_send_json_error( $result, 400 ) : wp_send_json_success( $result );
	}

	public function ajax_quarantine(): void {
		$this->guard_ajax();
		if ( ! WPGUARD_Scanner::quarantine_allowed() ) { wp_send_json_error( array( 'error' => __( 'Quarantine file modifications are blocked by WordPress policy or your permissions.', 'hard-guard-security' ) ), 403 ); }
		if ( ! $this->verify_current_password() ) {
			wp_send_json_error( array( 'error' => __( 'The current administrator password is incorrect or the temporary password attempt limit was reached. Retry in 5 minutes.', 'hard-guard-security' ) ), 403 );
		}
		$result = WPGUARD_Scanner::quarantine_finding( absint( $_POST['finding_id'] ?? 0 ), get_current_user_id() );
		isset( $result['error'] ) ? wp_send_json_error( $result, 400 ) : wp_send_json_success( $result );
	}

	public function ajax_restore(): void {
		$this->guard_ajax();
		if ( ! WPGUARD_Scanner::quarantine_allowed() ) { wp_send_json_error( array( 'error' => __( 'Quarantine file modifications are blocked by WordPress policy or your permissions.', 'hard-guard-security' ) ), 403 ); }
		if ( ! $this->verify_current_password() ) {
			wp_send_json_error( array( 'error' => __( 'The current administrator password is incorrect or the temporary password attempt limit was reached. Retry in 5 minutes.', 'hard-guard-security' ) ), 403 );
		}
		$result = WPGUARD_Scanner::restore_quarantine( absint( $_POST['quarantine_id'] ?? 0 ), get_current_user_id() );
		isset( $result['error'] ) ? wp_send_json_error( $result, 400 ) : wp_send_json_success( $result );
	}

	public function save_settings(): void {
		WPGUARD_Auth_Guard::require_post();
		$this->guard();
		check_admin_referer( 'wpguard_scanner_save_settings' );
		$settings = WPGUARD_Settings::get_all();
		$restore_exclusions = isset( $_POST['scanner_restore_exclusions'] );
		$exclusions = WPGUARD_Scanner::sanitize_scan_exclusions( $restore_exclusions ? WPGUARD_Settings::defaults() : array(
			'scanner_exclusions_enabled' => isset( $_POST['scanner_exclusions_enabled'] ) ? 1 : 0,
			'scanner_skip_extensions' => wp_unslash( $_POST['scanner_skip_extensions'] ?? '' ),
			'scanner_skip_directories' => wp_unslash( $_POST['scanner_skip_directories'] ?? '' ),
		) );
		$settings['scanner_exclusions_enabled'] = $exclusions['enabled'] ? 1 : 0;
		$settings['scanner_skip_extensions'] = implode( ',', $exclusions['extensions'] );
		$settings['scanner_skip_directories'] = implode( ',', $exclusions['directories'] );
		if ( $restore_exclusions ) {
			WPGUARD_Settings::update( $settings );
			wp_safe_redirect( admin_url( 'admin.php?page=wpguard-scanner&settings_saved=1' ) );
			exit;
		}
		$settings['scanner_max_file_mb'] = max( 1, min( 50, absint( $_POST['scanner_max_file_mb'] ?? 5 ) ) );
		$settings['scanner_quick_recent_days'] = max( 1, min( 365, absint( $_POST['scanner_quick_recent_days'] ?? 30 ) ) );
		$mode = isset( $_POST['scanner_schedule_mode'] ) ? sanitize_key( wp_unslash( $_POST['scanner_schedule_mode'] ) ) : 'manual';
		$settings['scanner_schedule_mode'] = 'automatic' === $mode ? 'automatic' : 'manual';
		$settings['scanner_schedule_days'] = max( 1, min( 365, absint( $_POST['scanner_schedule_days'] ?? 7 ) ) );
		$settings['vulnerability_monitor_enabled'] = isset( $_POST['vulnerability_monitor_enabled'] ) ? 1 : 0;
		$settings['vulnerability_db_auto_update'] = isset( $_POST['vulnerability_db_auto_update'] ) ? 1 : 0;
		$settings['vulnerability_notify_findings'] = isset( $_POST['vulnerability_notify_findings'] ) ? 1 : 0;
		$settings['scanner_notify_findings'] = isset( $_POST['scanner_notify_findings'] ) ? 1 : 0;
		$threshold = isset( $_POST['scanner_notify_severity'] ) ? sanitize_key( wp_unslash( $_POST['scanner_notify_severity'] ) ) : 'high';
		$settings['scanner_notify_severity'] = 'critical' === $threshold ? 'critical' : 'high';
		WPGUARD_Settings::update( $settings );
		WPGUARD_Scanner_Scheduler::sync( $settings, true );
		if ( ! empty( $settings['vulnerability_monitor_enabled'] ) && ! empty( $settings['vulnerability_db_auto_update'] ) ) { WPGUARD_Vulnerability_DB::ensure_schedule(); } else { WPGUARD_Vulnerability_DB::clear_schedule(); }
		wp_safe_redirect( admin_url( 'admin.php?page=wpguard-scanner&settings_saved=1' . ( $exclusions['invalid'] ? '&exclusions_invalid=1' : '' ) ) );
		exit;
	}


	public function update_vulnerability_db(): void {
		WPGUARD_Auth_Guard::require_post();
		$this->guard();
		check_admin_referer( 'wpguard_vulnerability_db_update' );
		$result = WPGUARD_Vulnerability_DB::update_now();
		if ( isset( $result['error'] ) ) {
			$key = 'vulnerability_db_error';
		} elseif ( ! empty( $result['unchanged'] ) ) {
			$key = 'vulnerability_db_current';
		} else {
			$key = 'vulnerability_db_updated';
		}
		wp_safe_redirect( add_query_arg( $key, '1', admin_url( 'admin.php?page=wpguard-scanner' ) ) );
		exit;
	}


	private static function format_utc_datetime( string $value ): string {
		$value = trim( $value );
		if ( '' === $value ) {
			return '';
		}
		try {
			$utc = new DateTimeZone( 'UTC' );
			$date = new DateTimeImmutable( $value, $utc );
			$format = trim( (string) get_option( 'date_format' ) . ' ' . (string) get_option( 'time_format' ) );
			return wp_date( '' !== $format ? $format : 'Y-m-d H:i:s', $date->getTimestamp(), wp_timezone() );
		} catch ( Exception $e ) {
			return sanitize_text_field( $value );
		}
	}

	public function clear_results(): void {
		WPGUARD_Auth_Guard::require_post();
		$this->guard();
		$scan_id = absint( $_POST['scan_id'] ?? 0 );
		check_admin_referer( 'wpguard_scanner_clear_results_' . $scan_id );
		$result = WPGUARD_Scanner::clear_scan_results( $scan_id );
		if ( isset( $result['error'] ) ) {
			wp_die( esc_html( (string) $result['error'] ), '', array( 'response' => 400 ) );
		}
		wp_safe_redirect( admin_url( 'admin.php?page=wpguard-scanner&scan_id=' . $scan_id . '&scanner_cleared=results' ) );
		exit;
	}

	public function clear_history(): void {
		WPGUARD_Auth_Guard::require_post();
		$this->guard();
		check_admin_referer( 'wpguard_scanner_clear_history' );
		$result = WPGUARD_Scanner::clear_scan_history();
		if ( isset( $result['error'] ) ) {
			wp_die( esc_html( (string) $result['error'] ), '', array( 'response' => 400 ) );
		}
		wp_safe_redirect( admin_url( 'admin.php?page=wpguard-scanner&scanner_cleared=history' ) );
		exit;
	}

	public function export_report(): void {
		$this->guard();
		$scan_id = absint( $_GET['scan_id'] ?? 0 ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended
		check_admin_referer( 'wpguard_scanner_export_' . $scan_id );
		$report = WPGUARD_Scanner::report( $scan_id );
		if ( empty( $report ) ) {
			wp_die( esc_html__( 'The requested scan report does not exist.', 'hard-guard-security' ), '', array( 'response' => 404 ) );
		}
		nocache_headers();
		header( 'Content-Type: application/json; charset=UTF-8' );
		header( 'Content-Disposition: attachment; filename="hard-guard-security-scan-' . $scan_id . '.json"' );
		echo wp_json_encode( $report, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE );
		exit;
	}

	private function guard(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to manage Hard Guard Security Scanner.', 'hard-guard-security' ), '', array( 'response' => 403 ) );
		}
	}

	/**
	 * Remove notices/warnings accidentally printed during scanner AJAX work so
	 * the browser always receives valid JSON. Preserve diagnostics in debug.log.
	 */
	private function discard_scanner_ajax_output( int $buffer_level, string $context ): void {
		$target_level = $buffer_level;
		if ( defined( 'WPGUARD_SCANNER_AJAX_BUFFER_BASE' ) ) {
			$target_level = min( $target_level, max( 0, (int) WPGUARD_SCANNER_AJAX_BUFFER_BASE ) );
		}

		$unexpected_output = '';
		while ( ob_get_level() > $target_level ) {
			$chunk = ob_get_clean();
			if ( is_string( $chunk ) ) {
				$unexpected_output = $chunk . $unexpected_output;
			}
		}

		if ( '' !== trim( $unexpected_output ) && defined( 'WP_DEBUG_LOG' ) && WP_DEBUG_LOG ) {
			error_log( 'Hard Guard Security Scanner discarded unexpected ' . sanitize_key( $context ) . ' output: ' . substr( wp_strip_all_tags( $unexpected_output ), 0, 2000 ) ); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log
		}
	}

	private function guard_ajax(): void {
		if ( 'POST' !== ( $_SERVER['REQUEST_METHOD'] ?? '' ) ) { wp_send_json_error( array( 'error' => __( 'POST required.', 'hard-guard-security' ) ), 405 ); }
		check_ajax_referer( 'wpguard_scanner', 'nonce' );
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_send_json_error( array( 'error' => __( 'You do not have permission to manage Hard Guard Security Scanner.', 'hard-guard-security' ) ), 403 );
		}
	}

	private function verify_current_password(): bool {
		$password = isset( $_POST['password'] ) && is_string( $_POST['password'] ) ? wp_unslash( $_POST['password'] ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Passwords must not be altered before wp_check_password().
		$user = wp_get_current_user();
		if ( ! WPGUARD_Scanner::quarantine_allowed() || ! $user->exists() ) { return false; }
		$key = 'wpguard_quarantine_auth_' . (int) $user->ID;
		$attempts = (int) get_transient( $key );
		if ( $attempts >= 5 ) { return false; }
		if ( '' === $password || strlen( $password ) > 4096 || ! wp_check_password( $password, $user->user_pass, $user->ID ) ) { set_transient( $key, $attempts + 1, 300 ); return false; }
		delete_transient( $key );
		return true;
	}
}
