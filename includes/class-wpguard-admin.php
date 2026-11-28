<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter -- Dashboard counters read fixed plugin-owned tables and intentionally show current security state.
// phpcs:disable WordPress.Security.NonceVerification.Missing -- Administrative mutation handlers call guard_post() or guard_tweaks_post() before processing request values.


final class WPGUARD_Admin {
	private const NOTICE_PREFIX = 'wpguard_notice_';
	private const VALIDATION_PREFIX = 'wpguard_validation_input_';

	public function hooks(): void {
		add_action( 'admin_menu', array( $this, 'menu' ) );
		add_action( 'admin_enqueue_scripts', array( $this, 'assets' ) );
		add_action( 'admin_post_wpguard_save_settings', array( $this, 'save_settings' ) );
		add_action( 'admin_post_wpguard_test_geoip', array( $this, 'test_geoip' ) );
		add_action( 'admin_post_wpguard_check_admin_username', array( $this, 'check_admin_username' ) );
		add_action( 'admin_post_wpguard_save_tweaks', array( $this, 'save_tweaks' ) );
		add_action( 'admin_post_wpguard_save_ssl', array( $this, 'save_ssl' ) );
		add_action( 'admin_post_wpguard_ssl_scan_mixed', array( $this, 'scan_ssl_mixed' ) );
		add_action( 'admin_post_wpguard_ssl_scan_certificate', array( $this, 'scan_ssl_certificate' ) );
		add_action( 'admin_post_wpguard_ssl_scan_headers', array( $this, 'scan_ssl_headers' ) );
		add_action( 'admin_post_wpguard_send_test_email', array( $this, 'send_test_email' ) );
		add_action( 'admin_post_wpguard_export', array( $this, 'export_settings' ) );
		add_action( 'admin_post_wpguard_import', array( $this, 'import_settings' ) );
		add_action( 'admin_post_wpguard_generate_recovery', array( $this, 'generate_recovery' ) );
		add_action( 'admin_post_wpguard_file_repair', array( $this, 'file_repair' ) );
		add_action( 'admin_post_wpguard_run_file_integrity', array( $this, 'run_file_integrity' ) );
		add_action( 'admin_post_wpguard_run_plugin_integrity', array( $this, 'run_plugin_integrity' ) );
		add_action( 'admin_post_wpguard_run_permissions_scan', array( $this, 'run_permissions_scan' ) );
		add_filter( 'admin_footer_text', array( $this, 'footer_text' ) );
	}

	public function menu(): void {
		add_menu_page( __( 'Hard Guard Security', 'hard-guard-security' ), __( 'Hard Guard Security', 'hard-guard-security' ), 'manage_options', 'wpguard', array( $this, 'dashboard_page' ), 'dashicons-shield-alt', 80 );
		add_submenu_page( 'wpguard', __( 'Dashboard', 'hard-guard-security' ), __( 'Dashboard', 'hard-guard-security' ), 'manage_options', 'wpguard', array( $this, 'dashboard_page' ) );
		add_submenu_page( 'wpguard', __( 'Settings', 'hard-guard-security' ), __( 'Settings', 'hard-guard-security' ), 'manage_options', 'wpguard-settings', array( $this, 'settings_page' ) );
		add_submenu_page( 'wpguard', __( 'Two-factor authentication', 'hard-guard-security' ), __( '2FA', 'hard-guard-security' ), 'manage_options', 'wpguard-2fa', array( WPGUARD_Two_Factor::instance(), 'admin_page' ) );
		add_users_page( __( 'Two-factor authentication', 'hard-guard-security' ), __( 'Two-factor authentication', 'hard-guard-security' ), 'read', 'wpguard-my-2fa', array( WPGUARD_Two_Factor::instance(), 'admin_page' ) );
		add_submenu_page( 'wpguard', __( 'Application Passwords', 'hard-guard-security' ), __( 'App Passwords', 'hard-guard-security' ), 'manage_options', 'wpguard-application-passwords', array( WPGUARD_Application_Passwords::instance(), 'admin_page' ) );
		if ( ! is_multisite() || is_main_site() ) {
			$tweaks_capability = is_multisite() ? 'manage_network_options' : 'manage_options';
			add_submenu_page( 'wpguard', __( 'System Tweaks Settings', 'hard-guard-security' ), __( 'Tweaks Settings', 'hard-guard-security' ), $tweaks_capability, 'wpguard-tweaks', array( $this, 'tweaks_page' ) );
		}
		add_submenu_page( 'wpguard', __( 'SSL and HTTPS', 'hard-guard-security' ), __( 'SSL', 'hard-guard-security' ), 'manage_options', 'wpguard-ssl', array( $this, 'ssl_page' ) );
		add_submenu_page( 'wpguard', __( 'Antispam', 'hard-guard-security' ), __( 'Antispam', 'hard-guard-security' ), 'manage_options', 'wpguard-antispam', array( WPGUARD_Antispam_Admin::instance(), 'page' ) );
		add_submenu_page( 'wpguard', __( 'Scanner', 'hard-guard-security' ), __( 'Scanner', 'hard-guard-security' ), 'manage_options', 'wpguard-scanner', array( WPGUARD_Scanner_Admin::instance(), 'page' ) );
		if ( current_user_can( 'manage_options' ) ) {
			add_submenu_page( 'wpguard', __( 'Audit Log', 'hard-guard-security' ), __( 'Audit Log', 'hard-guard-security' ), 'wpguard_view_audit_log', 'wpguard-logs', array( $this, 'logs_page' ) );
		} elseif ( current_user_can( 'wpguard_view_audit_log' ) ) {
			add_menu_page( __( 'Hard Guard Security Audit Log', 'hard-guard-security' ), __( 'Audit Log', 'hard-guard-security' ), 'wpguard_view_audit_log', 'wpguard-logs', array( $this, 'logs_page' ), 'dashicons-list-view', 80 );
		}
		add_submenu_page( 'wpguard', __( 'Tools', 'hard-guard-security' ), __( 'Tools', 'hard-guard-security' ), 'manage_options', 'wpguard-tools', array( $this, 'tools_page' ) );
		add_submenu_page( 'wpguard', __( 'Help', 'hard-guard-security' ), __( 'Help', 'hard-guard-security' ), 'manage_options', 'wpguard-help', array( $this, 'help_page' ) );
	}

	public function assets( string $hook ): void {
		if ( false === strpos( $hook, 'wpguard' ) ) {
			return;
		}
		wp_enqueue_style( 'wpguard-admin', WPGUARD_URL . 'assets/admin.css', array(), WPGUARD_VERSION );
		wp_enqueue_script( 'wpguard-admin', WPGUARD_URL . 'assets/admin.js', array(), WPGUARD_VERSION, true );
		if ( false !== strpos( $hook, 'wpguard-2fa' ) || false !== strpos( $hook, 'wpguard-my-2fa' ) ) {
			wp_enqueue_script( 'wpguard-qrcode', WPGUARD_URL . 'assets/vendor/wpguard-qr/wpguard-qrcode.js', array(), WPGUARD_VERSION, true );
			wp_enqueue_script( 'wpguard-admin-2fa-qr', WPGUARD_URL . 'assets/admin-2fa-qr.js', array( 'wpguard-qrcode' ), WPGUARD_VERSION, true );
		}
		if ( false !== strpos( $hook, 'wpguard-scanner' ) ) {
			wp_enqueue_script( 'wpguard-admin-scanner', WPGUARD_URL . 'assets/admin-scanner.js', array(), WPGUARD_VERSION, true );
			wp_localize_script( 'wpguard-admin-scanner', 'wpguardScanner', array(
				'ajaxUrl' => admin_url( 'admin-ajax.php' ),
				'nonce'   => wp_create_nonce( 'wpguard_scanner' ),
				'pageUrl' => admin_url( 'admin.php?page=wpguard-scanner' ),
				'messages'=> array(
					'invalidResponse'   => __( 'The server returned an invalid scanner response.', 'hard-guard-security' ),
					'requestFailed'     => __( 'The scanner request failed.', 'hard-guard-security' ),
					'reconnecting'      => __( 'Reconnecting to the running scan…', 'hard-guard-security' ),
					'responseLost'      => __( 'The scan was probably created, but the initial server response was interrupted. Reconnecting automatically…', 'hard-guard-security' ),
					'filesChecked'      => __( 'files checked', 'hard-guard-security' ),
					'filesSkipped'      => __( 'files skipped', 'hard-guard-security' ),
					'directoriesSkipped'=> __( 'directories skipped', 'hard-guard-security' ),
					'findings'          => __( 'file findings', 'hard-guard-security' ),
					'databaseRowsChecked' => __( 'database rows checked', 'hard-guard-security' ),
					'databaseFindings'    => __( 'database findings', 'hard-guard-security' ),
					'starting'          => __( 'Starting scan', 'hard-guard-security' ),
					'waitingForServer'  => __( 'Waiting for the server to create the scan…', 'hard-guard-security' ),
					'quickScan'         => __( 'Quick Scan', 'hard-guard-security' ),
					'fullScan'          => __( 'Full Scan', 'hard-guard-security' ),
					'customScan'        => __( 'Custom Scan', 'hard-guard-security' ),
					'customSelection'   => __( 'Select at least one directory before starting Custom Scan.', 'hard-guard-security' ),
					'databaseScan'      => __( 'Database Scan', 'hard-guard-security' ),
					'fullConfirm'       => __( 'A Full Scan can use substantial CPU and disk I/O. Start it now?', 'hard-guard-security' ),
					'stopConfirm'       => __( 'Stop the current scan? Partial results will remain available.', 'hard-guard-security' ),
					'ignoreConfirm'     => __( 'Ignore this exact SHA-256 hash in current and future scans? A changed file will be detected again.', 'hard-guard-security' ),
					'quarantineConfirm' => __( 'Move this file to quarantine? This can break the website. Make sure you have a backup.', 'hard-guard-security' ),
					'restoreConfirm'    => __( 'Restore this quarantined file to its original path?', 'hard-guard-security' ),
					'passwordPrompt'          => __( 'Enter your current WordPress account password to confirm this filesystem change:', 'hard-guard-security' ),
					'selectedFiles'           => __( 'Selected files:', 'hard-guard-security' ),
					'noSelection'             => __( 'Select at least one open scanner finding.', 'hard-guard-security' ),
					'bulkProcessing'          => __( 'Applying the selected action…', 'hard-guard-security' ),
					/* translators: %1$d, %2$d: runtime value shown in this message. */
					'bulkComplete'            => __( 'Completed: %1$d. Failed: %2$d.', 'hard-guard-security' ),
					'bulkFalsePositiveConfirm'=> __( 'Mark the selected findings as false alarms? They may be reported again by a future scan.', 'hard-guard-security' ),
					'bulkIgnoreConfirm'       => __( 'Ignore the exact current SHA-256 versions of the selected files in future scans? Changed files will be detected again.', 'hard-guard-security' ),
					'bulkQuarantineConfirm'   => __( 'Move the selected files to quarantine? This can break the website. Make sure you have a complete backup.', 'hard-guard-security' ),
				),
			) );
		}
		if ( false !== strpos( $hook, 'wpguard-logs' ) ) {
			wp_enqueue_script( 'wpguard-audit-log', WPGUARD_URL . 'assets/admin-audit-log.js', array(), WPGUARD_VERSION, true );
			wp_localize_script( 'wpguard-audit-log', 'wpguardAuditLog', array(
				'liveTraffic' => array(
					'loggedInUser' => __( 'Logged-in user', 'hard-guard-security' ),
					'guest'        => __( 'Guest', 'hard-guard-security' ),
					'now'          => __( 'Now', 'hard-guard-security' ),
					'secondsAgo'   => __( '%d sec ago', 'hard-guard-security' ),
					'liveRefresh'  => __( 'Live · auto refresh', 'hard-guard-security' ),
					'noVisitors'   => __( 'No visitors have loaded or navigated to a monitored page in the last 75 seconds.', 'hard-guard-security' ),
					'unknownDevice'=> __( 'Unknown device', 'hard-guard-security' ),
					'interrupted'  => __( 'Connection interrupted', 'hard-guard-security' ),
				),
			) );
		}
		if ( false !== strpos( $hook, 'wpguard-tweaks' ) ) {
			wp_enqueue_script( 'wpguard-admin-tweaks', WPGUARD_URL . 'assets/admin-tweaks.js', array(), WPGUARD_VERSION, true );
			wp_localize_script( 'wpguard-admin-tweaks', 'wpguardTweaks', array( 'highRiskConfirm' => __( 'Blocking direct PHP requests in plugin or theme directories can break integrations that use direct PHP endpoints. Apply these high-risk rules now?', 'hard-guard-security' ) ) );
		}
	}

	public function dashboard_page(): void {
		$this->guard();
		global $wpdb;
		$events = WPGUARD_Activator::events_table();
		$lockout_table = WPGUARD_Activator::lockouts_table();
		$today = gmdate( 'Y-m-d H:i:s', time() - DAY_IN_SECONDS );
		$failed = (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM %i WHERE event_type = %s AND created_at >= %s', $events, 'login_failed', $today ) );
		$lockouts = (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM %i WHERE event_type = %s AND created_at >= %s', $events, 'lockout', $today ) );
		$blocked_ips = (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(DISTINCT ip) FROM %i WHERE event_type = %s AND ip <> '' AND created_at >= %s", $events, 'lockout', $today ) );
		$active_lockouts = (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(DISTINCT ip) FROM %i WHERE ip <> '' AND locked_until IS NOT NULL AND locked_until > UTC_TIMESTAMP()", $lockout_table ) );
		$latest_audit_events = $wpdb->get_results( $wpdb->prepare( 'SELECT id, event_type, severity, result, ip, username, actor_username, message, created_at FROM %i ORDER BY id DESC LIMIT 10', $events ) );
		$settings = WPGUARD_Settings::get_all();
		$method = WPGUARD_Two_Factor::user_method( get_current_user_id() );
		?>
		<div class="wrap wpguard-wrap">
			<?php /* translators: %s: runtime value shown in this message. */ ?>
			<h1><?php echo esc_html( sprintf( __( 'Hard Guard Security %s', 'hard-guard-security' ), WPGUARD_VERSION ) ); ?></h1>
			<?php $this->notice(); ?>
			<div class="notice notice-warning inline"><p><?php esc_html_e( 'Hard Guard Security reduces selected security risks, but does not guarantee complete protection against all attacks, vulnerabilities, configuration errors, or data loss. Before making changes, create a backup and test the configuration in a staging environment.', 'hard-guard-security' ); ?></p></div>
			<div class="wpguard-cards wpguard-dashboard-security-stats">
				<a class="wpguard-card wpguard-card-link" href="<?php echo esc_url( admin_url( 'admin.php?page=wpguard-logs&tab=events&search=login_failed' ) ); ?>"><strong><?php echo esc_html( (string) $failed ); ?></strong><span><?php esc_html_e( 'failed logins / 24 h', 'hard-guard-security' ); ?></span></a>
				<a class="wpguard-card wpguard-card-link" href="<?php echo esc_url( admin_url( 'admin.php?page=wpguard-logs&tab=events&search=lockout' ) ); ?>"><strong><?php echo esc_html( (string) $lockouts ); ?></strong><span><?php esc_html_e( 'lockouts / 24 h', 'hard-guard-security' ); ?></span></a>
				<a class="wpguard-card wpguard-card-link" href="<?php echo esc_url( admin_url( 'admin.php?page=wpguard-logs&tab=login-security&range=24h' ) ); ?>"><strong><?php echo esc_html( (string) $blocked_ips ); ?></strong><span><?php esc_html_e( 'blocked IPs / 24 h', 'hard-guard-security' ); ?></span></a>
				<a class="wpguard-card wpguard-card-link" href="<?php echo esc_url( admin_url( 'admin.php?page=wpguard-logs&tab=login-security&range=24h#wpguard-active-lockouts' ) ); ?>"><strong><?php echo esc_html( (string) $active_lockouts ); ?></strong><span><?php esc_html_e( 'active IP lockouts', 'hard-guard-security' ); ?></span></a>
			</div>
			<?php $this->dashboard_audit_events( (array) $latest_audit_events ); ?>
			<div class="wpguard-panel">
				<h2><?php esc_html_e( 'Current protection', 'hard-guard-security' ); ?></h2>
				<ul>
					<li><?php echo ! empty( $settings['enabled'] ) ? '✅' : '⚠️'; ?> <?php esc_html_e( 'Progressive login limiting', 'hard-guard-security' ); ?></li>
					<li><?php echo ! empty( $settings['custom_login_enabled'] ) ? '✅' : '—'; ?> <?php esc_html_e( 'Custom login URL', 'hard-guard-security' ); ?></li>
					<li><?php echo ! empty( $settings['turnstile_enabled'] ) ? '✅' : '—'; ?> <?php esc_html_e( 'Cloudflare Turnstile', 'hard-guard-security' ); ?></li>
					<li><?php echo ! empty( $settings['notifications_enabled'] ) ? '✅' : '—'; ?> <?php esc_html_e( 'Email security notifications', 'hard-guard-security' ); ?></li>
					<li><?php echo 'off' !== $method && ! empty( $settings['twofa_enabled'] ) ? '✅' : '—'; ?> <?php esc_html_e( '2FA for the current administrator', 'hard-guard-security' ); ?></li>
					<li><?php echo WPGUARD_System_Tweaks::runtime_setting_enabled( 'disable_xmlrpc' ) ? '✅' : '—'; ?> <?php esc_html_e( 'XML-RPC disabled', 'hard-guard-security' ); ?></li>
					<li><?php echo ( ! empty( $settings['tweak_protect_system_files'] ) || ! empty( $settings['tweak_disable_directory_browsing'] ) || ! empty( $settings['tweak_disable_file_editor'] ) || WPGUARD_System_Tweaks::runtime_setting_enabled( 'tweak_disable_rest_users_api' ) || WPGUARD_System_Tweaks::runtime_setting_enabled( 'tweak_disable_user_enumeration' ) || ! empty( $settings['tweak_disable_php_uploads'] ) || ! empty( $settings['tweak_disable_php_plugins'] ) || ! empty( $settings['tweak_disable_php_themes'] ) ) ? '✅' : '—'; ?> <?php esc_html_e( 'Other selected System Tweaks', 'hard-guard-security' ); ?></li>
					<li><?php echo ( ! empty( $settings['ssl_force_https'] ) || ! empty( $settings['ssl_hsts_enabled'] ) || ! empty( $settings['ssl_fix_mixed_content'] ) || ! empty( $settings['ssl_upgrade_insecure_requests'] ) || ! empty( $settings['ssl_nosniff'] ) ) ? '✅' : '—'; ?> <?php esc_html_e( 'SSL and security-header protection', 'hard-guard-security' ); ?></li>
					<li><?php echo ! empty( $settings['antispam_enabled'] ) ? '✅' : '—'; ?> <?php esc_html_e( 'Local form antispam', 'hard-guard-security' ); ?></li>
					<li><?php echo 'off' !== (string) $settings['geoip_mode'] ? '✅' : '—'; ?> <?php esc_html_e( 'GeoIP country access control', 'hard-guard-security' ); ?></li>
					<?php $scanner_latest = WPGUARD_Scanner::latest_scan(); ?><li><?php echo $scanner_latest && 'completed' === (string) $scanner_latest->status ? '✅' : '—'; ?> <?php esc_html_e( 'File malware scanner', 'hard-guard-security' ); ?></li>
				</ul>
				<p><a class="button button-primary" href="<?php echo esc_url( admin_url( 'admin.php?page=wpguard-settings' ) ); ?>"><?php esc_html_e( 'Configure protection', 'hard-guard-security' ); ?></a> <a class="button" href="<?php echo esc_url( admin_url( 'admin.php?page=wpguard-2fa' ) ); ?>"><?php esc_html_e( 'Configure 2FA', 'hard-guard-security' ); ?></a> <a class="button" href="<?php echo esc_url( admin_url( 'admin.php?page=wpguard-ssl' ) ); ?>"><?php esc_html_e( 'SSL settings', 'hard-guard-security' ); ?></a> <a class="button" href="<?php echo esc_url( admin_url( 'admin.php?page=wpguard-antispam' ) ); ?>"><?php esc_html_e( 'Antispam', 'hard-guard-security' ); ?></a> <a class="button" href="<?php echo esc_url( admin_url( 'admin.php?page=wpguard-scanner' ) ); ?>"><?php esc_html_e( 'Scanner', 'hard-guard-security' ); ?></a> <?php if ( ! is_multisite() || ( is_main_site() && current_user_can( 'manage_network_options' ) ) ) : ?><a class="button" href="<?php echo esc_url( admin_url( 'admin.php?page=wpguard-tweaks' ) ); ?>"><?php esc_html_e( 'System Tweaks', 'hard-guard-security' ); ?></a><?php endif; ?></p>
			</div>
			<?php WPGUARD_Donations::render_panel(); ?>
		</div>
		<?php
	}


	/** @param array<int,object> $rows */
	private function dashboard_audit_events( array $rows ): void {
		$can_view = current_user_can( 'wpguard_view_audit_log' );
		$events_url = admin_url( 'admin.php?page=wpguard-logs&tab=events' );
		?>
		<section class="wpguard-panel wpguard-table-wrap wpguard-dashboard-audit">
			<div class="wpguard-dashboard-audit-header">
				<h2><?php esc_html_e( 'Latest 10 Audit Log events', 'hard-guard-security' ); ?></h2>
				<?php if ( $can_view ) : ?><a class="button" href="<?php echo esc_url( $events_url ); ?>"><?php esc_html_e( 'Open Audit Log', 'hard-guard-security' ); ?></a><?php endif; ?>
			</div>
			<table class="widefat striped wpguard-dashboard-audit-events">
				<thead><tr>
					<th><?php esc_html_e( 'Time', 'hard-guard-security' ); ?></th>
					<th><?php esc_html_e( 'Risk level', 'hard-guard-security' ); ?></th>
					<th><?php esc_html_e( 'Event', 'hard-guard-security' ); ?></th>
					<th><?php esc_html_e( 'User', 'hard-guard-security' ); ?></th>
					<th><?php esc_html_e( 'IP address', 'hard-guard-security' ); ?></th>
					<th><?php esc_html_e( 'Result', 'hard-guard-security' ); ?></th>
				</tr></thead>
				<tbody>
				<?php if ( empty( $rows ) ) : ?>
					<tr><td colspan="6"><?php esc_html_e( 'No events recorded.', 'hard-guard-security' ); ?></td></tr>
				<?php else : foreach ( $rows as $row ) :
					$meta = WPGUARD_Event_Registry::get( (string) $row->event_type );
					$severity = in_array( (string) $row->severity, WPGUARD_Event_Registry::severities(), true ) ? (string) $row->severity : (string) $meta['severity'];
					$result = in_array( (string) $row->result, WPGUARD_Event_Registry::results(), true ) ? (string) $row->result : (string) $meta['result'];
					$actor = trim( (string) $row->actor_username );
					if ( '' === $actor ) {
						$actor = trim( (string) $row->username );
					}
					$event_url = add_query_arg( 'event_id', (int) $row->id, $events_url );
					$message = trim( (string) $row->message );
					if ( '' !== $message && class_exists( 'WPGUARD_Language', false ) ) {
						$message = WPGUARD_Language::translate_stored_catalog_text( $message );
					}
					?>
					<tr>
						<td><?php echo esc_html( $this->dashboard_audit_time( (string) $row->created_at ) ); ?></td>
						<td><span class="wpguard-audit-badge wpguard-audit-<?php echo esc_attr( sanitize_key( $severity ) ); ?>"><?php echo esc_html( $this->dashboard_audit_severity_label( $severity ) ); ?></span></td>
						<td class="wpguard-dashboard-audit-event">
							<?php if ( $can_view ) : ?><a href="<?php echo esc_url( $event_url ); ?>"><?php echo esc_html( (string) $meta['label'] ); ?></a><?php else : ?><strong><?php echo esc_html( (string) $meta['label'] ); ?></strong><?php endif; ?>
							<?php if ( '' !== $message && $message !== (string) $meta['label'] ) : ?><small><?php echo esc_html( $message ); ?></small><?php endif; ?>
						</td>
						<td><?php echo '' !== $actor ? esc_html( $actor ) : '&mdash;'; ?></td>
						<td><?php echo '' !== (string) $row->ip ? '<code>' . esc_html( (string) $row->ip ) . '</code>' : '&mdash;'; ?></td>
						<td><span class="wpguard-audit-result wpguard-audit-result-<?php echo esc_attr( sanitize_key( $result ) ); ?>"><?php echo esc_html( $this->dashboard_audit_result_label( $result ) ); ?></span></td>
					</tr>
				<?php endforeach; endif; ?>
				</tbody>
			</table>
		</section>
		<?php
	}

	private function dashboard_audit_time( string $utc ): string {
		if ( 'utc' === (string) WPGUARD_Settings::get( 'audit_time_zone' ) ) {
			return $utc . ' UTC';
		}
		$timestamp = strtotime( $utc . ' UTC' );
		return false === $timestamp ? $utc : wp_date( 'Y-m-d H:i:s', $timestamp );
	}

	private function dashboard_audit_severity_label( string $severity ): string {
		$labels = array(
			'critical' => __( 'Critical', 'hard-guard-security' ),
			'high'     => __( 'High', 'hard-guard-security' ),
			'medium'   => __( 'Medium', 'hard-guard-security' ),
			'low'      => __( 'Low', 'hard-guard-security' ),
			'info'     => __( 'Info', 'hard-guard-security' ),
		);
		$key = sanitize_key( $severity );
		return $labels[ $key ] ?? ucfirst( $key );
	}

	private function dashboard_audit_result_label( string $result ): string {
		$labels = array(
			'success'   => __( 'Success', 'hard-guard-security' ),
			'failed'    => __( 'Failed', 'hard-guard-security' ),
			'blocked'   => __( 'Blocked', 'hard-guard-security' ),
			'denied'    => __( 'Denied', 'hard-guard-security' ),
			'partial'   => __( 'Partial', 'hard-guard-security' ),
			'cancelled' => __( 'Cancelled', 'hard-guard-security' ),
			'unknown'   => __( 'Unknown', 'hard-guard-security' ),
		);
		$key = sanitize_key( $result );
		return $labels[ $key ] ?? ucfirst( $key );
	}

	public function settings_page(): void {
		$this->guard();
		$s = WPGUARD_Settings::get_all();
		$pending = get_transient( self::VALIDATION_PREFIX . get_current_user_id() );
		delete_transient( self::VALIDATION_PREFIX . get_current_user_id() );
		if ( is_array( $pending ) ) {
			$s = wp_parse_args( $pending, $s );
		}
		?>
		<div class="wrap wpguard-wrap">
			<h1><?php esc_html_e( 'Hard Guard Security settings', 'hard-guard-security' ); ?></h1>
			<?php $this->notice(); ?>
			<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
				<input type="hidden" name="action" value="wpguard_save_settings">
				<?php wp_nonce_field( 'wpguard_save_settings' ); ?>
				<div class="wpguard-panel">
					<h2><?php esc_html_e( 'Login protection', 'hard-guard-security' ); ?></h2>
					<?php $this->checkbox( 'enabled', __( 'Enable login rate limiting', 'hard-guard-security' ), $s ); ?>
					<p class="description"><?php esc_html_e( 'Login rate limiting also protects standard WooCommerce My Account login forms.', 'hard-guard-security' ); ?></p>
					<div class="wpguard-grid">
						<?php $this->number( 'max_attempts', __( 'Attempts before lockout', 'hard-guard-security' ), $s, 1, 100 ); ?>
						<?php $this->number( 'window_minutes', __( 'Attempt window (minutes)', 'hard-guard-security' ), $s, 1, 1440 ); ?>
					</div>
					<label><?php esc_html_e( 'Progressive lockouts (minutes, comma-separated)', 'hard-guard-security' ); ?><input class="regular-text" type="text" name="lockout_steps" value="<?php echo esc_attr( (string) $s['lockout_steps'] ); ?>"></label>
					<label><?php esc_html_e( 'Counting mode', 'hard-guard-security' ); ?><select name="key_mode"><?php foreach ( array( 'combo' => __( 'IP + username', 'hard-guard-security' ), 'ip' => __( 'IP only', 'hard-guard-security' ), 'username' => __( 'Username only', 'hard-guard-security' ) ) as $value => $label ) : ?><option value="<?php echo esc_attr( $value ); ?>" <?php selected( $s['key_mode'], $value ); ?>><?php echo esc_html( $label ); ?></option><?php endforeach; ?></select></label>
					<?php $this->checkbox( 'ip_wide_protection', __( 'Also count all failed usernames together for the same IP address (recommended)', 'hard-guard-security' ), $s ); ?>
					<p class="description"><?php esc_html_e( 'This IP-wide counter prevents an attacker from bypassing the limit by changing the username after every attempt.', 'hard-guard-security' ); ?></p>
					<?php $this->checkbox( 'block_login_page_during_lockout', __( 'Block the login page for an IP while its lockout is active', 'hard-guard-security' ), $s ); ?>
					<p class="description"><?php esc_html_e( 'The blocked IP receives HTTP 429 and the exact unlock time when opening wp-login.php, wp-admin, or the custom login URL. Password reset remains available.', 'hard-guard-security' ); ?></p>
				</div>

				<div class="wpguard-panel">
					<h2><?php esc_html_e( 'Networks and proxies', 'hard-guard-security' ); ?></h2>
					<p class="description"><?php esc_html_e( 'One IPv4, IPv6 or CIDR range per line. ASN identifiers such as AS9141 and hostnames are not accepted. Forwarded client-IP headers are trusted only when REMOTE_ADDR matches a trusted proxy and the matching header source is selected explicitly.', 'hard-guard-security' ); ?></p>
					<label><?php esc_html_e( 'Client IP source', 'hard-guard-security' ); ?>
						<select name="client_ip_source">
							<?php foreach ( array( 'remote_addr', 'x_forwarded_for', 'x_real_ip', 'cf_connecting_ip', 'forwarded', 'legacy_auto' ) as $source ) : ?>
								<option value="<?php echo esc_attr( $source ); ?>" <?php selected( (string) $s['client_ip_source'], $source ); ?>><?php echo esc_html( WPGUARD_IP::source_label( $source ) ); ?></option>
							<?php endforeach; ?>
						</select>
					</label>
					<p class="description"><?php esc_html_e( 'Use Direct connection unless this WordPress installation receives requests through a trusted reverse proxy, CDN, or load balancer. Select only the header that your proxy overwrites with a trusted value.', 'hard-guard-security' ); ?></p>
					<?php if ( 'legacy_auto' === (string) $s['client_ip_source'] ) : ?>
						<div class="notice notice-warning inline"><p><strong><?php esc_html_e( 'Legacy proxy detection is enabled.', 'hard-guard-security' ); ?></strong> <?php esc_html_e( 'This compatibility mode tries multiple forwarded headers and keeps the pre-1.11 behavior. Select the exact header set by your proxy to enable hardened client-IP detection.', 'hard-guard-security' ); ?></p></div>
					<?php endif; ?>
					<div class="wpguard-grid"><?php $this->textarea( 'whitelist', __( 'Whitelist', 'hard-guard-security' ), $s ); ?><?php $this->textarea( 'blacklist', __( 'Blacklist', 'hard-guard-security' ), $s ); ?><?php $this->textarea( 'trusted_proxies', __( 'Trusted proxy addresses', 'hard-guard-security' ), $s ); ?></div>
					<?php $this->proxy_diagnostics(); ?>
				</div>

				<div class="wpguard-panel" id="wpguard-geoip-settings">
					<h2><?php esc_html_e( 'GeoIP country access control', 'hard-guard-security' ); ?></h2>
					<p><?php esc_html_e( 'Apply a country allowlist or blocklist to requests processed by WordPress across the website, including public pages, login, administration and API endpoints.', 'hard-guard-security' ); ?></p>
					<label><?php esc_html_e( 'Country policy', 'hard-guard-security' ); ?>
						<select name="geoip_mode">
							<?php foreach ( array( 'off' => __( 'Disabled', 'hard-guard-security' ), 'block' => __( 'Block selected countries', 'hard-guard-security' ), 'allow' => __( 'Allow only selected countries', 'hard-guard-security' ) ) as $value => $label ) : ?>
								<option value="<?php echo esc_attr( $value ); ?>" <?php selected( (string) $s['geoip_mode'], $value ); ?>><?php echo esc_html( $label ); ?></option>
							<?php endforeach; ?>
						</select>
					</label>
					<p class="description"><?php esc_html_e( 'Country detection uses only the country.is API. The visitor IP address is sent to country.is when GeoIP access control, Antispam country rules, the administrator safety check, or the manual test requires a country lookup.', 'hard-guard-security' ); ?></p>
					<label><?php esc_html_e( 'Country codes', 'hard-guard-security' ); ?>
						<textarea name="geoip_countries" rows="4" class="large-text code" placeholder="PL,DE,CZ"><?php echo esc_textarea( (string) $s['geoip_countries'] ); ?></textarea>
					</label>
					<p class="description"><?php esc_html_e( 'Enter ISO 3166-1 alpha-2 codes separated by commas, spaces or new lines. Example: PL, DE, CZ.', 'hard-guard-security' ); ?></p>
					<h3><?php esc_html_e( 'Blocked visitor message', 'hard-guard-security' ); ?></h3>
					<p class="description"><?php esc_html_e( 'Customize the HTTP 403 page shown to visitors blocked by the GeoIP policy. Leave a field blank to use its translated default.', 'hard-guard-security' ); ?></p>
					<label><?php esc_html_e( 'Page title', 'hard-guard-security' ); ?>
						<input class="regular-text" type="text" name="geoip_block_title" maxlength="160" value="<?php echo esc_attr( (string) $s['geoip_block_title'] ); ?>" placeholder="<?php echo esc_attr( WPGUARD_Geo_Access::block_title( array() ) ); ?>">
					</label>
					<label><?php esc_html_e( 'Message', 'hard-guard-security' ); ?>
						<textarea name="geoip_block_message" rows="3" class="large-text" maxlength="1000" placeholder="<?php echo esc_attr( WPGUARD_Geo_Access::block_message( array() ) ); ?>"><?php echo esc_textarea( (string) $s['geoip_block_message'] ); ?></textarea>
					</label>
					<div class="wpguard-grid">
						<label><?php esc_html_e( 'Optional contact or help URL', 'hard-guard-security' ); ?>
							<input type="text" name="geoip_block_contact_url" value="<?php echo esc_attr( (string) $s['geoip_block_contact_url'] ); ?>" placeholder="https://example.com/contact or mailto:admin@example.com">
						</label>
						<label><?php esc_html_e( 'Contact link label', 'hard-guard-security' ); ?>
							<input type="text" name="geoip_block_contact_label" maxlength="120" value="<?php echo esc_attr( (string) $s['geoip_block_contact_label'] ); ?>" placeholder="<?php echo esc_attr( WPGUARD_Geo_Access::block_contact_label( array() ) ); ?>">
						</label>
					</div>
					<div class="wpguard-geoip-message-preview" aria-label="<?php esc_attr_e( 'Blocked visitor message preview', 'hard-guard-security' ); ?>">
						<strong><?php echo esc_html( WPGUARD_Geo_Access::block_title( $s ) ); ?></strong>
						<p><?php echo nl2br( esc_html( WPGUARD_Geo_Access::block_message( $s ) ) ); ?></p>
						<?php if ( '' !== WPGUARD_Geo_Access::block_contact_url( $s ) ) : ?>
							<p><a href="<?php echo esc_url( WPGUARD_Geo_Access::block_contact_url( $s ) ); ?>" target="_blank" rel="noopener noreferrer"><?php echo esc_html( WPGUARD_Geo_Access::block_contact_label( $s ) ); ?></a></p>
						<?php endif; ?>
					</div>
					<?php
					$geoip_info = WPGUARD_Antispam::country_info( false );
					$geoip_test_url = wp_nonce_url(
						admin_url( 'admin-post.php?action=wpguard_test_geoip' ),
						'wpguard_test_geoip'
					);
					?>
					<p><strong><?php esc_html_e( 'Current country source:', 'hard-guard-security' ); ?></strong> <?php echo esc_html( (string) $geoip_info['source'] ); ?><?php if ( '' !== (string) $geoip_info['code'] ) : ?> — <code><?php echo esc_html( (string) $geoip_info['code'] ); ?></code><?php endif; ?></p>
					<p class="description"><?php esc_html_e( 'No external GeoIP lookup was performed while loading this page.', 'hard-guard-security' ); ?></p>
					<p>
						<a class="button button-secondary" href="<?php echo esc_url( $geoip_test_url ); ?>" data-wpguard-confirm="<?php echo esc_attr__( 'This test sends your current public IP address to country.is. Run the test now?', 'hard-guard-security' ); ?>"><?php esc_html_e( 'Test country detection', 'hard-guard-security' ); ?></a>
					</p>
					<div class="notice notice-warning inline"><p><?php esc_html_e( 'The IP/CIDR whitelist always bypasses GeoIP blocking. Unknown countries are allowed when country.is is unavailable. WP-Cron and WP-CLI are excluded. If you lose access, define WPGUARD_DISABLE_GEOIP as true in wp-config.php.', 'hard-guard-security' ); ?></p></div>
					<p class="description"><?php esc_html_e( 'Hard Guard Security uses the country.is IP-to-country API and caches successful results for 24 hours and failed lookups for 10 minutes. PHP-level blocking cannot stop static files or pages served from cache before WordPress runs.', 'hard-guard-security' ); ?></p>
				</div>

				<div class="wpguard-panel">
					<h2><?php esc_html_e( 'Custom login URL', 'hard-guard-security' ); ?></h2>
					<?php $this->checkbox( 'custom_login_enabled', __( 'Enable a custom login URL', 'hard-guard-security' ), $s ); ?>
					<label><?php esc_html_e( 'Login path', 'hard-guard-security' ); ?><div class="wpguard-url-field"><code><?php echo esc_html( trailingslashit( home_url() ) ); ?></code><input type="text" name="login_slug" value="<?php echo esc_attr( (string) $s['login_slug'] ); ?>"></div></label>
					<?php $this->checkbox( 'block_default_login', __( 'Return 404 for direct wp-login.php requests after the safety test', 'hard-guard-security' ), $s ); ?>
					<?php $this->checkbox( 'block_default_admin', __( 'Return 404 for unauthenticated wp-admin page requests after the safety test', 'hard-guard-security' ), $s ); ?>
					<p class="description"><?php esc_html_e( 'Stops wp-admin from redirecting anonymous visitors and bots to your custom login URL. Signed-in users keep admin access; public AJAX, admin-post, and core script/style endpoints remain available.', 'hard-guard-security' ); ?></p>
					<p class="description"><?php esc_html_e( 'Changing this section starts a five-minute safety test. Requested login and admin-path blocks are activated only after the new URL is opened successfully.', 'hard-guard-security' ); ?></p>
				</div>

				<div class="wpguard-panel">
					<h2><?php esc_html_e( 'Cloudflare Turnstile', 'hard-guard-security' ); ?></h2>
					<?php $this->checkbox( 'turnstile_enabled', __( 'Require Turnstile on WordPress and WooCommerce login forms', 'hard-guard-security' ), $s ); ?>
					<label><?php esc_html_e( 'Site key', 'hard-guard-security' ); ?><input class="regular-text" type="text" name="turnstile_site_key" value="<?php echo esc_attr( (string) $s['turnstile_site_key'] ); ?>"></label>
					<label><?php esc_html_e( 'Secret key', 'hard-guard-security' ); ?><input class="regular-text" type="password" name="turnstile_secret_key" value="" autocomplete="new-password" placeholder="<?php esc_attr_e( 'Leave blank to keep the current secret', 'hard-guard-security' ); ?>"></label>
				</div>

				<div class="wpguard-panel">
					<h2><?php esc_html_e( 'Email notifications', 'hard-guard-security' ); ?></h2>
					<?php $this->checkbox( 'notifications_enabled', __( 'Enable security notifications by email', 'hard-guard-security' ), $s ); ?>
					<label><?php esc_html_e( 'Recipients', 'hard-guard-security' ); ?><textarea name="notification_recipients" rows="3" placeholder="<?php echo esc_attr( (string) get_option( 'admin_email', '' ) ); ?>"><?php echo esc_textarea( (string) $s['notification_recipients'] ); ?></textarea><span class="description"><?php esc_html_e( 'Separate multiple addresses with commas or new lines. Empty means the WordPress administration email.', 'hard-guard-security' ); ?></span></label>
					<p class="description"><?php esc_html_e( 'Security notifications, scanner reports, antispam reports, Audit Log alerts, and test emails use the WordPress site language. User-specific 2FA messages use the recipient’s WordPress language.', 'hard-guard-security' ); ?></p>
					<div class="wpguard-grid">
						<?php $this->number( 'notification_cooldown_minutes', __( 'Repeat-notification cooldown (minutes)', 'hard-guard-security' ), $s, 0, 1440 ); ?>
					</div>
					<h3><?php esc_html_e( 'Send a notification when:', 'hard-guard-security' ); ?></h3>
					<?php $this->checkbox( 'notify_lockout', __( 'A login source reaches a progressive lockout', 'hard-guard-security' ), $s ); ?>
					<?php $this->checkbox( 'notify_blacklist_block', __( 'An address from the blacklist is blocked', 'hard-guard-security' ), $s ); ?>
					<?php $this->checkbox( 'notify_login_failed', __( 'Any individual login attempt fails (can create many emails)', 'hard-guard-security' ), $s ); ?>
					<?php $this->checkbox( 'notify_admin_login', __( 'An administrator successfully signs in', 'hard-guard-security' ), $s ); ?>
					<?php $this->checkbox( 'notify_new_admin', __( 'A new administrator is created or administrator privileges are granted', 'hard-guard-security' ), $s ); ?>
					<?php $this->checkbox( 'notify_db_admin_changes', __( 'Check new admin in phpMyAdmin', 'hard-guard-security' ), $s ); ?>
					<p class="description"><?php esc_html_e( 'Checks the WordPress database for newly detected administrator privileges approximately every 5 minutes, including changes made using phpMyAdmin or SQL outside WordPress. Uses WP-Cron (traffic-dependent); logs detections and emails only when notifications are enabled. The source, actor and IP of direct database edits cannot be determined.', 'hard-guard-security' ); ?></p>
					<?php $this->checkbox( 'notify_twofa_failed', __( 'A 2FA challenge fails or is blocked', 'hard-guard-security' ), $s ); ?>
					<?php $this->checkbox( 'notify_twofa_recovery', __( 'A 2FA recovery code is used', 'hard-guard-security' ), $s ); ?>
				</div>

				<div class="wpguard-panel">
					<h2><?php esc_html_e( 'Mail delivery', 'hard-guard-security' ); ?></h2>
					<label><?php esc_html_e( 'Transport', 'hard-guard-security' ); ?><select name="mail_transport"><option value="native" <?php selected( $s['mail_transport'], 'native' ); ?>><?php esc_html_e( 'WordPress wp_mail() / server mail transport', 'hard-guard-security' ); ?></option><option value="smtp" <?php selected( $s['mail_transport'], 'smtp' ); ?>><?php esc_html_e( 'Custom SMTP for Hard Guard Security messages', 'hard-guard-security' ); ?></option></select></label>
					<p class="description"><?php esc_html_e( 'SMTP configuration applies only while Hard Guard Security sends its own notifications and 2FA codes. It does not replace mail delivery for other plugins.', 'hard-guard-security' ); ?></p>
					<div class="wpguard-grid">
						<label><?php esc_html_e( 'SMTP host', 'hard-guard-security' ); ?><input type="text" name="smtp_host" value="<?php echo esc_attr( (string) $s['smtp_host'] ); ?>" placeholder="smtp.example.com"></label>
						<?php $this->number( 'smtp_port', __( 'SMTP port', 'hard-guard-security' ), $s, 1, 65535 ); ?>
						<label><?php esc_html_e( 'Encryption', 'hard-guard-security' ); ?><select name="smtp_encryption"><option value="none" <?php selected( $s['smtp_encryption'], 'none' ); ?>><?php esc_html_e( 'None', 'hard-guard-security' ); ?></option><option value="tls" <?php selected( $s['smtp_encryption'], 'tls' ); ?>>TLS / STARTTLS</option><option value="ssl" <?php selected( $s['smtp_encryption'], 'ssl' ); ?>>SSL / SMTPS</option></select></label>
						<?php $this->checkbox( 'smtp_auth', __( 'SMTP server requires authentication', 'hard-guard-security' ), $s ); ?>
						<label><?php esc_html_e( 'SMTP username', 'hard-guard-security' ); ?><input type="text" name="smtp_username" value="<?php echo esc_attr( (string) $s['smtp_username'] ); ?>" autocomplete="off"></label>
						<label><?php esc_html_e( 'SMTP password', 'hard-guard-security' ); ?><input type="password" name="smtp_password" value="" autocomplete="new-password" placeholder="<?php esc_attr_e( 'Leave blank to keep the saved password', 'hard-guard-security' ); ?>"></label>
						<label><?php esc_html_e( 'From email', 'hard-guard-security' ); ?><input type="email" name="smtp_from_email" value="<?php echo esc_attr( (string) $s['smtp_from_email'] ); ?>"></label>
						<label><?php esc_html_e( 'From name', 'hard-guard-security' ); ?><input type="text" name="smtp_from_name" value="<?php echo esc_attr( (string) $s['smtp_from_name'] ); ?>" placeholder="Hard Guard Security"></label>
					</div>
					<?php if ( ! WPGUARD_Crypto::available() ) : ?><p class="notice notice-error inline"><?php esc_html_e( 'Neither Sodium nor OpenSSL is available. SMTP passwords and authenticator secrets cannot be stored securely.', 'hard-guard-security' ); ?></p><?php endif; ?>
				</div>

				<div class="wpguard-panel" id="wpguard-data-hiding">
					<h2><?php esc_html_e( 'Data hiding', 'hard-guard-security' ); ?></h2>
					<?php $this->checkbox( 'hide_generator', __( 'Hide WordPress generator and discovery links', 'hard-guard-security' ), $s ); ?>
					<?php $this->checkbox( 'disable_feeds', __( 'Disable public RSS and Atom feeds', 'hard-guard-security' ), $s ); ?>
					<p class="description"><?php esc_html_e( 'Removes feed discovery links and returns a 404 response for public WordPress feeds. Enable only if the site does not use RSS readers, podcast feeds, or integrations that consume feeds.', 'hard-guard-security' ); ?></p>
					<?php $this->checkbox( 'remove_asset_versions', __( 'Remove version query strings from public CSS and JavaScript URLs', 'hard-guard-security' ), $s ); ?>
					<hr>
					<h3><?php esc_html_e( 'Admin username check', 'hard-guard-security' ); ?></h3>
					<p class="description"><?php esc_html_e( 'Checks whether an administrator account still uses the common default username “admin”. This check is read-only and does not change any user account.', 'hard-guard-security' ); ?></p>
					<?php
					$admin_username_check_url = wp_nonce_url(
						admin_url( 'admin-post.php?action=wpguard_check_admin_username' ),
						'wpguard_check_admin_username'
					);
					?>
					<p><a class="button button-secondary" href="<?php echo esc_url( $admin_username_check_url ); ?>"><?php esc_html_e( 'Check admin username', 'hard-guard-security' ); ?></a></p>
				</div>

				<div class="wpguard-panel">
					<h2><?php esc_html_e( 'Plugin uninstallation', 'hard-guard-security' ); ?></h2>
					<?php $this->checkbox( 'delete_data_on_uninstall', __( 'Permanently delete all Hard Guard Security data, including settings, logs, user 2FA data, database tables and Scanner quarantine files, when the plugin is uninstalled', 'hard-guard-security' ), $s ); ?>
					<p class="description"><?php esc_html_e( 'This setting controls only permanent data removal during plugin uninstallation. It is unrelated to the data-hiding options above. Deactivating the plugin does not delete stored data.', 'hard-guard-security' ); ?></p>
				</div>
				<?php submit_button( __( 'Save settings', 'hard-guard-security' ) ); ?>
			</form>

			<div class="wpguard-panel">
				<h2><?php esc_html_e( 'Send a test email', 'hard-guard-security' ); ?></h2>
				<p><?php esc_html_e( 'Save the delivery settings above before running this test.', 'hard-guard-security' ); ?></p>
				<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>"><input type="hidden" name="action" value="wpguard_send_test_email"><?php wp_nonce_field( 'wpguard_send_test_email' ); ?><label><?php esc_html_e( 'Test recipient', 'hard-guard-security' ); ?><input type="email" name="test_recipient" value="<?php echo esc_attr( (string) get_option( 'admin_email', '' ) ); ?>" required></label><?php submit_button( __( 'Send test email', 'hard-guard-security' ), 'secondary', 'submit', false ); ?></form>
			</div>
		</div>
		<?php
	}


	public function tweaks_page(): void {
		$this->guard_tweaks();
		$s = WPGUARD_Settings::get_all();
		$server = WPGUARD_System_Tweaks::server();
		$status = WPGUARD_System_Tweaks::status();
		$guard_status = WPGUARD_Server_Rules_Guard::status();
		$guard_next_run = WPGUARD_Server_Rules_Guard::next_run();
		$guard_findings = WPGUARD_Server_Rules_Guard::current_htaccess_findings();
		$htaccess_severity_labels = array(
			'critical' => __( 'Critical', 'hard-guard-security' ),
			'high' => __( 'High', 'hard-guard-security' ),
			'medium' => __( 'Medium', 'hard-guard-security' ),
			'low' => __( 'Low', 'hard-guard-security' ),
		);
		$has_server_rules = WPGUARD_System_Tweaks::has_server_rules( $s );
		$status_class = in_array( $status['state'], array( 'active', 'disabled' ), true ) ? 'success' : ( in_array( $status['state'], array( 'error', 'rolled_back' ), true ) ? 'error' : 'warning' );
		?>
		<div class="wrap wpguard-wrap">
			<h1><?php esc_html_e( 'System Tweaks Settings', 'hard-guard-security' ); ?></h1>
			<p><?php esc_html_e( 'Configure WordPress-level endpoint protections and server-level hardening rules for this site.', 'hard-guard-security' ); ?></p>
			<?php $this->notice(); ?>
			<div class="notice notice-<?php echo esc_attr( $status_class ); ?> inline wpguard-tweaks-status">
				<p><strong><?php esc_html_e( 'Detected server:', 'hard-guard-security' ); ?></strong> <?php echo esc_html( $server['label'] ); ?> — <?php echo esc_html( (string) $status['message'] ); ?></p>
				<?php if ( ! empty( $status['details'] ) ) : ?><p><code><?php echo esc_html( (string) $status['details'] ); ?></code></p><?php endif; ?>
				<?php /* translators: %s: runtime value shown in this message. */ ?>
				<?php if ( ! empty( $status['updated_at'] ) ) : ?><p class="description"><?php echo esc_html( sprintf( __( 'Last change: %s UTC', 'hard-guard-security' ), (string) $status['updated_at'] ) ); ?></p><?php endif; ?>
			</div>

			<?php if ( is_multisite() ) : ?>
				<div class="notice notice-warning inline"><p><?php esc_html_e( 'Multisite warning: plugin and theme rules affect shared directories and therefore all sites in this WordPress network.', 'hard-guard-security' ); ?></p></div>
			<?php endif; ?>

			<form class="wpguard-tweaks-form" method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
				<input type="hidden" name="action" value="wpguard_save_tweaks">
				<?php wp_nonce_field( 'wpguard_save_tweaks' ); ?>
				<div class="wpguard-tweaks-box">
					<div class="wpguard-tweak-section">
						<div class="wpguard-tweak-heading"><h2><?php esc_html_e( 'File Access', 'hard-guard-security' ); ?></h2></div>
						<div class="wpguard-tweak-options">
							<?php $this->tweak_checkbox( 'tweak_protect_system_files', __( 'Protect System Files', 'hard-guard-security' ), __( 'Blocks public access to readme files, license.txt, wp-config.php, .htaccess, the installer, wp-admin/includes, and sensitive PHP entry points inside wp-includes. Public WordPress JavaScript, CSS, images, and fonts remain available.', 'hard-guard-security' ), $s ); ?>
							<?php $this->tweak_checkbox( 'tweak_disable_directory_browsing', __( 'Disable Directory Browsing', 'hard-guard-security' ), __( 'Prevents visitors from seeing an automatically generated list of files when a directory has no index file.', 'hard-guard-security' ), $s ); ?>
							<?php $this->tweak_checkbox( 'tweak_disable_file_editor', __( 'Disable File Editor', 'hard-guard-security' ), __( 'Disables the WordPress file editor for plugins and themes. Once activated, files must be edited manually using FTP, SFTP, SSH, a hosting file manager, or another external tool.', 'hard-guard-security' ), $s ); ?>
						</div>
					</div>
					<div class="wpguard-tweak-section">
						<div class="wpguard-tweak-heading"><h2><?php esc_html_e( 'Error display diagnostics', 'hard-guard-security' ); ?></h2></div>
						<div class="wpguard-tweak-options">
							<p class="description"><?php esc_html_e( 'Hard Guard Security reports the current PHP and WordPress error-display settings but does not change PHP limits or ini settings globally. Configure production error display in wp-config.php, php.ini, or your hosting control panel.', 'hard-guard-security' ); ?></p>
							<p class="description"><strong><?php esc_html_e( 'Current runtime values:', 'hard-guard-security' ); ?></strong> <code>WP_DEBUG: <?php echo esc_html( ( defined( 'WP_DEBUG' ) && WP_DEBUG ) ? 'true' : 'false' ); ?></code> <code>WP_DEBUG_DISPLAY: <?php echo esc_html( ( defined( 'WP_DEBUG_DISPLAY' ) && WP_DEBUG_DISPLAY ) ? 'true' : 'false' ); ?></code> <code>display_errors: <?php echo esc_html( filter_var( ini_get( 'display_errors' ), FILTER_VALIDATE_BOOLEAN ) ? 'On' : 'Off' ); ?></code> <code>display_startup_errors: <?php echo esc_html( filter_var( ini_get( 'display_startup_errors' ), FILTER_VALIDATE_BOOLEAN ) ? 'On' : 'Off' ); ?></code></p>
						</div>
					</div>
					<div class="wpguard-tweak-section">
						<div class="wpguard-tweak-heading"><h2><?php esc_html_e( 'Endpoint Exposure', 'hard-guard-security' ); ?></h2></div>
						<div class="wpguard-tweak-options">
							<?php $this->tweak_checkbox( 'disable_xmlrpc', __( 'Block XML-RPC Access', 'hard-guard-security' ), __( 'Blocks xmlrpc.php. Apache and LiteSpeed receive a managed .htaccess deny rule; all servers also use a PHP-level 403 fallback. Remote publishing, some mobile applications, Jetpack-style integrations, pingbacks, and legacy services may stop working.', 'hard-guard-security' ), $s ); ?>
							<?php $this->tweak_checkbox( 'tweak_disable_rest_users_api', __( 'Disable public REST Users API', 'hard-guard-security' ), __( 'Hides and blocks unauthenticated requests to the core /wp/v2/users endpoints while preserving access for authenticated administrators and trusted integrations.', 'hard-guard-security' ), $s ); ?>
							<?php $this->tweak_checkbox( 'tweak_disable_user_enumeration', __( 'Block User Enumeration', 'hard-guard-security' ), __( 'Returns 404 for public author archives and numeric author queries, and removes the native user sitemap. This can break public author profile and archive pages.', 'hard-guard-security' ), $s ); ?>
						</div>
					</div>
					<div class="wpguard-tweak-section">
						<div class="wpguard-tweak-heading"><h2><?php esc_html_e( 'PHP Execution', 'hard-guard-security' ); ?></h2></div>
						<div class="wpguard-tweak-options">
							<?php $this->tweak_checkbox( 'tweak_disable_php_uploads', __( 'Disable PHP in Uploads', 'hard-guard-security' ), __( 'Blocks direct HTTP requests to PHP-like files in the uploads directory. This reduces the risk from malicious uploaded scripts.', 'hard-guard-security' ), $s ); ?>
							<?php $this->tweak_checkbox( 'tweak_disable_php_plugins', __( 'Disable PHP in Plugins', 'hard-guard-security' ), __( 'Blocks direct HTTP requests to PHP-like files inside plugin directories. High risk: some plugins use direct PHP endpoints and may stop working.', 'hard-guard-security' ), $s, true ); ?>
							<?php $this->tweak_checkbox( 'tweak_disable_php_themes', __( 'Disable PHP in Themes', 'hard-guard-security' ), __( 'Blocks direct HTTP requests to PHP-like files inside theme directories. High risk: legacy themes or integrations may rely on direct PHP endpoints.', 'hard-guard-security' ), $s, true ); ?>
						</div>
					</div>
					<div class="wpguard-tweak-section">
						<div class="wpguard-tweak-heading"><h2><?php esc_html_e( 'Server Rules Protection', 'hard-guard-security' ); ?></h2></div>
						<div class="wpguard-tweak-options">
							<?php $this->tweak_checkbox( 'server_rules_integrity_autoheal', __( 'Server Rules Integrity + Auto-Heal', 'hard-guard-security' ), __( 'Once every 24 hours, checks only Hard Guard-managed .htaccess blocks. If they were removed or functionally modified, Hard Guard restores only its own block after a loopback safety check. Foreign .htaccess rules are never overwritten.', 'hard-guard-security' ), $s ); ?>
							<?php $this->tweak_checkbox( 'upload_directory_shield', __( 'Upload Directory Shield', 'hard-guard-security' ), __( 'Adds a second Hard Guard-managed .htaccess block directly inside the WordPress uploads directory to deny PHP-like files, including double extensions such as shell.php.jpg. Existing foreign rules in that file are preserved.', 'hard-guard-security' ), $s ); ?>
							<?php $this->tweak_checkbox( 'suspicious_htaccess_scanner', __( 'Suspicious .htaccess Scanner', 'hard-guard-security' ), __( 'Once every 24 hours, scans .htaccess files inside the WordPress installation for dangerous PHP/CGI handler changes, PHP auto-prepend/append directives, and execution-enabling rules in uploads, cache, or temporary directories. It reports findings but never deletes foreign .htaccess files automatically.', 'hard-guard-security' ), $s ); ?>
							<p class="description"><strong><?php esc_html_e( 'Automatic check interval:', 'hard-guard-security' ); ?></strong> <?php esc_html_e( '24 hours (WP-Cron). Upload Directory Shield itself remains active continuously at the web-server level.', 'hard-guard-security' ); ?></p>
							<?php if ( $guard_next_run > 0 ) : ?><p class="description"><strong><?php esc_html_e( 'Next automatic check:', 'hard-guard-security' ); ?></strong> <?php echo esc_html( wp_date( 'Y-m-d H:i:s', $guard_next_run ) ); ?></p><?php endif; ?>
							<?php if ( ! empty( $guard_status['last_check_at'] ) ) : ?><p class="description"><strong><?php esc_html_e( 'Last automatic check:', 'hard-guard-security' ); ?></strong> <?php echo esc_html( (string) $guard_status['last_check_at'] ); ?> UTC<?php if ( isset( $guard_status['htaccess_scan_count'] ) ) : ?> — <?php echo esc_html( sprintf( __( '%1$d suspicious .htaccess file(s) found among %2$d checked.', 'hard-guard-security' ), (int) $guard_status['htaccess_scan_count'], (int) ( $guard_status['htaccess_scan_files'] ?? 0 ) ) ); ?><?php endif; ?></p><?php endif; ?>
							<?php if ( ! empty( $guard_status['shield_message'] ) ) : ?><p class="description"><strong><?php esc_html_e( 'Upload Shield status:', 'hard-guard-security' ); ?></strong> <?php echo esc_html( (string) $guard_status['shield_message'] ); ?><?php if ( ! empty( $guard_status['shield_details'] ) ) : ?> <code><?php echo esc_html( (string) $guard_status['shield_details'] ); ?></code><?php endif; ?></p><?php endif; ?>

							<?php if ( ! empty( $guard_status['htaccess_scan_at'] ) ) : ?>
								<div class="wpguard-htaccess-findings">
									<?php if ( empty( $s['suspicious_htaccess_scanner'] ) ) : ?><p class="description"><strong><?php esc_html_e( 'Scanner status:', 'hard-guard-security' ); ?></strong> <?php esc_html_e( 'Suspicious .htaccess Scanner is currently disabled. The results below are retained from the last completed automatic scan.', 'hard-guard-security' ); ?></p><?php endif; ?>
									<?php if ( ! empty( $guard_findings ) ) : ?>
										<details>
											<summary><strong><?php echo esc_html( sprintf( __( 'View suspicious .htaccess findings (%d)', 'hard-guard-security' ), count( $guard_findings ) ) ); ?></strong></summary>
											<p class="description"><?php esc_html_e( 'Current findings from the most recently completed automatic .htaccess scan. Audit Log keeps the historical detection events.', 'hard-guard-security' ); ?></p>
											<div class="wpguard-table-scroll">
												<table class="widefat striped">
													<thead><tr>
														<th><?php esc_html_e( 'Severity', 'hard-guard-security' ); ?></th>
														<th><?php esc_html_e( 'File', 'hard-guard-security' ); ?></th>
														<th><?php esc_html_e( 'Line', 'hard-guard-security' ); ?></th>
														<th><?php esc_html_e( 'Detected rule', 'hard-guard-security' ); ?></th>
														<th><?php esc_html_e( 'Matched directive', 'hard-guard-security' ); ?></th>
													</tr></thead>
													<tbody>
													<?php foreach ( $guard_findings as $finding ) : ?>
														<?php
														$severity = isset( $finding['severity'] ) ? strtolower( (string) $finding['severity'] ) : 'high';
														$rules = isset( $finding['rules'] ) && is_array( $finding['rules'] ) ? $finding['rules'] : array();
														$rule_labels = array();
														foreach ( $rules as $rule_code ) {
															$rule_labels[] = WPGUARD_Server_Rules_Guard::htaccess_rule_label( (string) $rule_code );
														}
														?>
														<tr>
															<td><strong><?php echo esc_html( $htaccess_severity_labels[ $severity ] ?? ucfirst( $severity ) ); ?></strong></td>
															<td><code><?php echo esc_html( (string) ( $finding['path'] ?? '' ) ); ?></code></td>
															<td><?php echo esc_html( (string) ( (int) ( $finding['line'] ?? 0 ) ) ); ?></td>
															<td><?php echo esc_html( implode( '; ', $rule_labels ) ); ?></td>
															<td><?php if ( ! empty( $finding['excerpt'] ) ) : ?><code><?php echo esc_html( (string) $finding['excerpt'] ); ?></code><?php else : ?>—<?php endif; ?></td>
														</tr>
													<?php endforeach; ?>
													</tbody>
												</table>
											</div>
										</details>
									<?php elseif ( isset( $guard_status['htaccess_scan_count'] ) && 0 === (int) $guard_status['htaccess_scan_count'] ) : ?>
										<p><strong><?php esc_html_e( 'Suspicious .htaccess findings:', 'hard-guard-security' ); ?></strong> <?php esc_html_e( 'No suspicious .htaccess files were found in the most recent automatic scan.', 'hard-guard-security' ); ?></p>
									<?php else : ?>
										<p class="description"><strong><?php esc_html_e( 'Suspicious .htaccess findings:', 'hard-guard-security' ); ?></strong> <?php esc_html_e( 'This result was created by an older Hard Guard version that stored only the finding count. File-level details will be available after the next automatic scan.', 'hard-guard-security' ); ?></p>
									<?php endif; ?>
									<?php if ( ! empty( $guard_status['htaccess_scan_truncated'] ) ) : ?><p class="description"><strong><?php esc_html_e( 'Scan warning:', 'hard-guard-security' ); ?></strong> <?php esc_html_e( 'The directory safety limit was reached, so this scan did not inspect the entire WordPress tree.', 'hard-guard-security' ); ?></p><?php endif; ?>
								</div>
							<?php elseif ( ! empty( $s['suspicious_htaccess_scanner'] ) ) : ?>
								<p class="description"><strong><?php esc_html_e( 'Suspicious .htaccess findings:', 'hard-guard-security' ); ?></strong> <?php esc_html_e( 'No automatic scan has completed yet. Results will appear here after the first 24-hour check.', 'hard-guard-security' ); ?></p>
							<?php endif; ?>
						</div>
					</div>
				</div>
				<p class="description"><?php esc_html_e( 'Disable File Editor, REST Users API protection, and User Enumeration protection work at WordPress level on Apache, LiteSpeed, Nginx and IIS. Block XML-RPC also has a PHP-level fallback, while Apache/LiteSpeed additionally receive a managed .htaccess rule.', 'hard-guard-security' ); ?></p>
				<?php submit_button( __( 'Save and apply tweaks', 'hard-guard-security' ) ); ?>
			</form>

			<?php if ( 'nginx' === $server['family'] && $has_server_rules ) : ?>
				<div class="wpguard-panel">
					<h2><?php esc_html_e( 'Required Nginx configuration', 'hard-guard-security' ); ?></h2>
					<p><?php esc_html_e( 'Nginx ignores .htaccess. Copy the following block into the correct server block, test the configuration, and reload Nginx. Saving the checkboxes alone does not activate these rules.', 'hard-guard-security' ); ?></p>
					<textarea class="wpguard-code-area" rows="14" readonly><?php echo esc_textarea( WPGUARD_System_Tweaks::nginx_rules( $s ) ); ?></textarea>
				</div>
			<?php elseif ( ! $server['automatic'] && $has_server_rules ) : ?>
				<div class="wpguard-panel"><h2><?php esc_html_e( 'Manual configuration required', 'hard-guard-security' ); ?></h2><p><?php esc_html_e( 'Automatic server-rule installation is currently available only for Apache-compatible .htaccess configurations. The selected options are saved but are not active on this server.', 'hard-guard-security' ); ?></p></div>
			<?php else : ?>
				<div class="wpguard-panel">
					<details><summary><?php esc_html_e( 'Preview managed .htaccess rules', 'hard-guard-security' ); ?></summary><textarea class="wpguard-code-area" rows="14" readonly><?php echo esc_textarea( implode( "\n", WPGUARD_System_Tweaks::apache_rules( $s ) ) ); ?></textarea></details>
					<p class="description"><?php esc_html_e( 'Hard Guard Security changes only the block between “BEGIN Hard Guard Security System Tweaks” and “END Hard Guard Security System Tweaks”. A loopback request checks for HTTP 5xx errors after every save and restores the previous file if the new block breaks the site.', 'hard-guard-security' ); ?></p>
				</div>
			<?php endif; ?>
		</div>
		<?php
	}


	public function ssl_page(): void {
		$this->guard();
		$s = WPGUARD_Settings::get_all();
		$is_https = WPGUARD_SSL::is_secure_request();
		$https_url = set_url_scheme( home_url( '/' ), 'https' );
		$headers = WPGUARD_SSL::active_headers( $s );
		$redirect_method = WPGUARD_SSL::redirect_method( $s );
		$redirect_status = WPGUARD_SSL::redirect_status();
		$server = WPGUARD_SSL::server();
		$mixed_result = WPGUARD_SSL_Diagnostics::mixed_result();
		$certificate_result = WPGUARD_SSL_Diagnostics::certificate_result();
		$headers_result = WPGUARD_SSL_Diagnostics::headers_result();
		$max_age_options = array(
			0        => __( '0 — clear cached HSTS policy (requires HSTS enabled)', 'hard-guard-security' ),
			300      => __( '5 minutes — initial test', 'hard-guard-security' ),
			86400    => __( '1 day', 'hard-guard-security' ),
			604800   => __( '1 week', 'hard-guard-security' ),
			2592000  => __( '30 days', 'hard-guard-security' ),
			31536000 => __( '1 year', 'hard-guard-security' ),
			63072000 => __( '2 years — preload recommendation', 'hard-guard-security' ),
		);
		?>
		<div class="wrap wpguard-wrap">
			<h1><?php esc_html_e( 'SSL and HTTPS', 'hard-guard-security' ); ?></h1>
			<p><?php esc_html_e( 'Choose how HTTP is redirected, locate mixed-content resources, check the certificate, and inspect the security headers actually returned by the website.', 'hard-guard-security' ); ?></p>
			<?php $this->notice(); ?>

			<div class="notice <?php echo $is_https ? 'notice-success' : 'notice-warning'; ?> inline">
				<p><strong><?php esc_html_e( 'Current administrator request:', 'hard-guard-security' ); ?></strong> <?php echo $is_https ? esc_html__( 'HTTPS detected', 'hard-guard-security' ) : esc_html__( 'HTTPS was not detected', 'hard-guard-security' ); ?></p>
				<p><?php esc_html_e( 'Before enabling a redirect or HSTS, verify that the certificate is valid and that the HTTPS version works without certificate warnings.', 'hard-guard-security' ); ?> <a href="<?php echo esc_url( $https_url ); ?>" target="_blank" rel="noopener noreferrer"><?php esc_html_e( 'Open the HTTPS site in a new tab ↗', 'hard-guard-security' ); ?></a></p>
			</div>

			<div class="wpguard-cards wpguard-ssl-cards">
				<div class="wpguard-card"><strong><?php echo esc_html( WPGUARD_SSL::redirect_method_label( $redirect_method ) ); ?></strong><span><?php esc_html_e( 'redirect method', 'hard-guard-security' ); ?></span></div>
				<div class="wpguard-card"><strong><?php echo esc_html( (string) ( $mixed_result['summary']['potential_resources'] ?? '—' ) ); ?></strong><span><?php esc_html_e( 'mixed resources found', 'hard-guard-security' ); ?></span></div>
				<div class="wpguard-card"><strong><?php echo esc_html( isset( $certificate_result['days_remaining'] ) ? (string) $certificate_result['days_remaining'] : '—' ); ?></strong><span><?php esc_html_e( 'certificate days left', 'hard-guard-security' ); ?></span></div>
				<div class="wpguard-card"><strong><?php echo esc_html( (string) ( $headers_result['summary']['pass'] ?? '—' ) ); ?></strong><span><?php esc_html_e( 'header checks passed', 'hard-guard-security' ); ?></span></div>
			</div>

			<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
				<input type="hidden" name="action" value="wpguard_save_ssl">
				<?php wp_nonce_field( 'wpguard_save_ssl' ); ?>

				<div class="wpguard-tweaks-box">
					<div class="wpguard-tweak-section">
						<div class="wpguard-tweak-heading"><h2><?php esc_html_e( 'HTTPS redirect method', 'hard-guard-security' ); ?></h2></div>
						<div class="wpguard-tweak-options">
							<label class="wpguard-tweak-option"><span class="wpguard-tweak-control"><strong><?php esc_html_e( 'Method', 'hard-guard-security' ); ?></strong></span><span class="description">
								<select name="ssl_redirect_method">
									<option value="none" <?php selected( $redirect_method, 'none' ); ?>><?php esc_html_e( 'No redirect', 'hard-guard-security' ); ?></option>
									<option value="php" <?php selected( $redirect_method, 'php' ); ?>><?php esc_html_e( '301 through PHP / WordPress', 'hard-guard-security' ); ?></option>
									<option value="htaccess" <?php selected( $redirect_method, 'htaccess' ); ?>><?php esc_html_e( '301 through .htaccess (Apache / LiteSpeed)', 'hard-guard-security' ); ?></option>
								</select>
								<br><?php esc_html_e( 'PHP is proxy-aware and works on most servers. .htaccess runs before PHP and is faster on direct Apache/LiteSpeed installations.', 'hard-guard-security' ); ?>
							</span></label>
							<?php if ( 'nginx' === (string) $server['family'] ) : ?>
								<div class="notice notice-warning inline"><p><strong><?php esc_html_e( 'Nginx does not use .htaccess.', 'hard-guard-security' ); ?></strong> <?php esc_html_e( 'Selecting the .htaccess method only saves the selection; it does not activate a redirect on Nginx. Choose the PHP method or copy the generated Nginx redirect into the server configuration.', 'hard-guard-security' ); ?></p></div>
							<?php endif; ?>
							<div class="notice notice-warning inline"><p><strong><?php esc_html_e( 'Reverse proxy warning:', 'hard-guard-security' ); ?></strong> <?php esc_html_e( 'Do not use the .htaccess method when Cloudflare, a CDN, load balancer, or reverse proxy terminates HTTPS and sends HTTP to the origin. This can create an infinite redirect loop. Use the PHP method or configure the redirect at the proxy/CDN.', 'hard-guard-security' ); ?></p></div>
							<?php if ( ! WPGUARD_SSL::is_native_secure_request() && WPGUARD_SSL::forwarded_https_signal_detected() ) : ?>
								<div class="notice notice-error inline"><p><?php esc_html_e( 'An HTTPS forwarding signal was detected while the origin request is HTTP. Hard Guard Security will refuse to install the .htaccess redirect because it could cause a loop.', 'hard-guard-security' ); ?></p></div>
							<?php endif; ?>
							<?php if ( 'none' === $redirect_method ) : ?>
								<label class="wpguard-tweak-option"><span class="wpguard-tweak-control"><input type="checkbox" name="ssl_force_https_confirm" value="1"> <strong><?php esc_html_e( 'I have opened the HTTPS site and confirmed that its certificate and pages work', 'hard-guard-security' ); ?></strong></span><span class="description"><?php esc_html_e( 'This confirmation is required the first time any Hard Guard Security redirect method is enabled.', 'hard-guard-security' ); ?></span></label>
							<?php endif; ?>
							<div class="wpguard-tweak-option"><span class="wpguard-tweak-control"><strong><?php esc_html_e( 'Detected server', 'hard-guard-security' ); ?></strong></span><span class="description"><?php echo esc_html( $server['label'] ); ?> — <?php echo $server['automatic'] ? esc_html__( '.htaccess management available', 'hard-guard-security' ) : esc_html__( '.htaccess management unavailable', 'hard-guard-security' ); ?></span></div>
							<div class="wpguard-tweak-option"><span class="wpguard-tweak-control"><strong><?php esc_html_e( 'Redirect status', 'hard-guard-security' ); ?></strong> <?php $this->ssl_badge( (string) $redirect_status['state'] ); ?></span><span class="description"><?php echo esc_html( (string) $redirect_status['message'] ); ?><?php if ( ! empty( $redirect_status['details'] ) ) : ?><br><code><?php echo esc_html( (string) $redirect_status['details'] ); ?></code><?php endif; ?></span></div>
						</div>
					</div>

					<div class="wpguard-tweak-section">
						<div class="wpguard-tweak-heading"><h2><?php esc_html_e( 'Mixed-content repair', 'hard-guard-security' ); ?></h2></div>
						<div class="wpguard-tweak-options">
							<?php $this->tweak_checkbox( 'ssl_fix_mixed_content', __( 'Fix local mixed content', 'hard-guard-security' ), __( 'Changes only this site’s own http:// resource URLs to https:// in generated HTML, content, widgets, attachments, scripts, styles, and responsive images. It does not permanently edit the database.', 'hard-guard-security' ), $s ); ?>
							<?php $this->tweak_checkbox( 'ssl_upgrade_insecure_requests', __( 'Upgrade insecure requests (limited CSP directive)', 'hard-guard-security' ), __( 'Adds only Content-Security-Policy: upgrade-insecure-requests. Browsers try HTTPS for insecure resources, including external resources, but this does not create a full Content Security Policy and does not restrict which script, style, image, or connection sources are allowed. A resource without HTTPS will stop loading.', 'hard-guard-security' ), $s, true ); ?>
						</div>
					</div>

					<div class="wpguard-tweak-section">
						<div class="wpguard-tweak-heading"><h2><?php esc_html_e( 'HTTP Strict Transport Security (HSTS)', 'hard-guard-security' ); ?></h2></div>
						<div class="wpguard-tweak-options">
							<?php $this->tweak_checkbox( 'ssl_hsts_enabled', __( 'Enable HSTS header', 'hard-guard-security' ), __( 'Tells browsers to use HTTPS for future visits. A wrong HSTS configuration can make the domain inaccessible until the policy expires.', 'hard-guard-security' ), $s, true ); ?>
							<label class="wpguard-tweak-option"><span class="wpguard-tweak-control"><strong><?php esc_html_e( 'HSTS max-age', 'hard-guard-security' ); ?></strong></span><span class="description"><select name="ssl_hsts_max_age">
							<?php foreach ( $max_age_options as $seconds => $label ) : ?><option value="<?php echo esc_attr( (string) $seconds ); ?>" <?php selected( (int) $s['ssl_hsts_max_age'], (int) $seconds ); ?>><?php echo esc_html( $label ); ?></option><?php endforeach; ?>
							</select></span></label>
							<?php $this->tweak_checkbox( 'ssl_hsts_include_subdomains', __( 'Include all subdomains', 'hard-guard-security' ), __( 'Adds includeSubDomains. Enable only when every current and future subdomain supports HTTPS.', 'hard-guard-security' ), $s, true ); ?>
							<?php $this->tweak_checkbox( 'ssl_hsts_preload', __( 'Request HSTS preload eligibility', 'hard-guard-security' ), __( 'Adds the preload token. Actual preload requires a separate submission and can take a long time to reverse.', 'hard-guard-security' ), $s, true ); ?>
						</div>
					</div>

					<div class="wpguard-tweak-section">
						<div class="wpguard-tweak-heading"><h2><?php esc_html_e( 'Additional security headers', 'hard-guard-security' ); ?></h2></div>
						<div class="wpguard-tweak-options">
							<?php $this->tweak_checkbox( 'ssl_nosniff', __( 'Prevent MIME sniffing', 'hard-guard-security' ), __( 'Adds X-Content-Type-Options: nosniff.', 'hard-guard-security' ), $s ); ?>
							<?php $this->tweak_checkbox( 'ssl_referrer_policy_enabled', __( 'Set Referrer-Policy', 'hard-guard-security' ), __( 'Controls how much of the current URL is shared with another site.', 'hard-guard-security' ), $s ); ?>
							<label class="wpguard-tweak-option"><span class="wpguard-tweak-control"><strong><?php esc_html_e( 'Referrer policy value', 'hard-guard-security' ); ?></strong></span><span class="description"><select name="ssl_referrer_policy">
								<option value="strict-origin-when-cross-origin" <?php selected( (string) $s['ssl_referrer_policy'], 'strict-origin-when-cross-origin' ); ?>>strict-origin-when-cross-origin (recommended)</option>
								<option value="same-origin" <?php selected( (string) $s['ssl_referrer_policy'], 'same-origin' ); ?>>same-origin</option>
								<option value="strict-origin" <?php selected( (string) $s['ssl_referrer_policy'], 'strict-origin' ); ?>>strict-origin</option>
								<option value="no-referrer" <?php selected( (string) $s['ssl_referrer_policy'], 'no-referrer' ); ?>>no-referrer</option>
							</select></span></label>
							<?php $this->tweak_checkbox( 'ssl_frame_options_enabled', __( 'Clickjacking protection', 'hard-guard-security' ), __( 'Adds X-Frame-Options. DENY can break page builders, previews, checkout, or integrations.', 'hard-guard-security' ), $s ); ?>
							<label class="wpguard-tweak-option"><span class="wpguard-tweak-control"><strong><?php esc_html_e( 'Frame policy', 'hard-guard-security' ); ?></strong></span><span class="description"><select name="ssl_frame_options"><option value="SAMEORIGIN" <?php selected( (string) $s['ssl_frame_options'], 'SAMEORIGIN' ); ?>>SAMEORIGIN</option><option value="DENY" <?php selected( (string) $s['ssl_frame_options'], 'DENY' ); ?>>DENY</option></select></span></label>
							<?php $this->tweak_checkbox( 'ssl_permissions_policy_enabled', __( 'Set Permissions-Policy', 'hard-guard-security' ), __( 'Restricts access to selected browser features. Incorrect settings can block camera, microphone, location, or payment functionality used by the site or embedded content.', 'hard-guard-security' ), $s, true ); ?>
							<label class="wpguard-tweak-option"><span class="wpguard-tweak-control"><strong><?php esc_html_e( 'Camera access', 'hard-guard-security' ); ?></strong></span><span class="description"><select name="ssl_permissions_camera">
								<option value="default" <?php selected( (string) $s['ssl_permissions_camera'], 'default' ); ?>><?php esc_html_e( 'Browser default — omit directive', 'hard-guard-security' ); ?></option>
								<option value="none" <?php selected( (string) $s['ssl_permissions_camera'], 'none' ); ?>><?php esc_html_e( 'Block everywhere — camera=()', 'hard-guard-security' ); ?></option>
								<option value="self" <?php selected( (string) $s['ssl_permissions_camera'], 'self' ); ?>><?php esc_html_e( 'Allow this origin — camera=(self)', 'hard-guard-security' ); ?></option>
							</select></span></label>
							<label class="wpguard-tweak-option"><span class="wpguard-tweak-control"><strong><?php esc_html_e( 'Microphone access', 'hard-guard-security' ); ?></strong></span><span class="description"><select name="ssl_permissions_microphone">
								<option value="default" <?php selected( (string) $s['ssl_permissions_microphone'], 'default' ); ?>><?php esc_html_e( 'Browser default — omit directive', 'hard-guard-security' ); ?></option>
								<option value="none" <?php selected( (string) $s['ssl_permissions_microphone'], 'none' ); ?>><?php esc_html_e( 'Block everywhere — microphone=()', 'hard-guard-security' ); ?></option>
								<option value="self" <?php selected( (string) $s['ssl_permissions_microphone'], 'self' ); ?>><?php esc_html_e( 'Allow this origin — microphone=(self)', 'hard-guard-security' ); ?></option>
							</select></span></label>
							<label class="wpguard-tweak-option"><span class="wpguard-tweak-control"><strong><?php esc_html_e( 'Location access', 'hard-guard-security' ); ?></strong></span><span class="description"><select name="ssl_permissions_geolocation">
								<option value="default" <?php selected( (string) $s['ssl_permissions_geolocation'], 'default' ); ?>><?php esc_html_e( 'Browser default — omit directive', 'hard-guard-security' ); ?></option>
								<option value="none" <?php selected( (string) $s['ssl_permissions_geolocation'], 'none' ); ?>><?php esc_html_e( 'Block everywhere — geolocation=()', 'hard-guard-security' ); ?></option>
								<option value="self" <?php selected( (string) $s['ssl_permissions_geolocation'], 'self' ); ?>><?php esc_html_e( 'Allow this origin — geolocation=(self)', 'hard-guard-security' ); ?></option>
							</select></span></label>
							<label class="wpguard-tweak-option"><span class="wpguard-tweak-control"><strong><?php esc_html_e( 'Payment access', 'hard-guard-security' ); ?></strong></span><span class="description"><select name="ssl_permissions_payment">
								<option value="default" <?php selected( (string) $s['ssl_permissions_payment'], 'default' ); ?>><?php esc_html_e( 'Browser default — recommended for stores', 'hard-guard-security' ); ?></option>
								<option value="none" <?php selected( (string) $s['ssl_permissions_payment'], 'none' ); ?>><?php esc_html_e( 'Block Payment Request API — payment=()', 'hard-guard-security' ); ?></option>
								<option value="self" <?php selected( (string) $s['ssl_permissions_payment'], 'self' ); ?>><?php esc_html_e( 'Allow this origin — payment=(self)', 'hard-guard-security' ); ?></option>
							</select><br><?php esc_html_e( 'Keep the browser default if WooCommerce or another integration may use Apple Pay, Google Pay, or the Payment Request API.', 'hard-guard-security' ); ?></span></label>
							<?php $this->tweak_checkbox( 'ssl_remove_powered_by', __( 'Remove X-Powered-By', 'hard-guard-security' ), __( 'Removes the PHP/framework disclosure header when PHP allows it.', 'hard-guard-security' ), $s ); ?>
							<div class="notice notice-info inline"><p><?php esc_html_e( 'These security-header options are emitted by PHP only when a request reaches WordPress. They do not automatically cover static files, server-generated error pages, or responses served directly by a CDN or full-page cache. For site-wide coverage, add equivalent rules at the web server or CDN and disable duplicate PHP headers.', 'hard-guard-security' ); ?></p></div>
						</div>
					</div>
				</div>

				<div class="notice notice-info inline"><p><strong><?php esc_html_e( 'Not included:', 'hard-guard-security' ); ?></strong> <?php esc_html_e( 'Expect-CT and X-XSS-Protection are obsolete and are not sent by Hard Guard Security. The Security Headers Scan still checks X-XSS-Protection.', 'hard-guard-security' ); ?></p></div>
				<?php submit_button( __( 'Save SSL settings', 'hard-guard-security' ) ); ?>
			</form>

			<div id="wpguard-mixed-scan" class="wpguard-panel">
				<h2><?php esc_html_e( 'Mixed Content Scan', 'hard-guard-security' ); ?></h2>
				<p><?php esc_html_e( 'A normal link to an HTTP website is not mixed content. The scanner counts insecure resources such as images, scripts, stylesheets, iframes, media, forms, srcset entries, and CSS url() references.', 'hard-guard-security' ); ?></p>
				<div class="wpguard-actions-row">
					<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>"><input type="hidden" name="action" value="wpguard_ssl_scan_mixed"><input type="hidden" name="scan_mode" value="database"><?php wp_nonce_field( 'wpguard_ssl_scan_mixed' ); ?><?php submit_button( __( 'Quick database scan', 'hard-guard-security' ), 'secondary', 'submit', false ); ?></form>
					<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>"><input type="hidden" name="action" value="wpguard_ssl_scan_mixed"><input type="hidden" name="scan_mode" value="frontend"><?php wp_nonce_field( 'wpguard_ssl_scan_mixed' ); ?><label><?php esc_html_e( 'Pages:', 'hard-guard-security' ); ?> <select name="max_pages"><option>10</option><option selected>25</option><option>50</option><option>100</option></select></label> <?php submit_button( __( 'Deep front-end scan', 'hard-guard-security' ), 'secondary', 'submit', false ); ?></form>
				</div>
				<?php $this->render_mixed_scan( $mixed_result ); ?>
			</div>

			<div class="wpguard-panel">
				<h2><?php esc_html_e( 'SSL Certificate Health Check', 'hard-guard-security' ); ?></h2>
				<p><?php esc_html_e( 'Checks the live certificate for the current site hostname, trust verification, hostname coverage, issuer, validity dates, days remaining, TLS protocol, and whether the certificate also covers the www/non-www alternative.', 'hard-guard-security' ); ?></p>
				<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>"><input type="hidden" name="action" value="wpguard_ssl_scan_certificate"><?php wp_nonce_field( 'wpguard_ssl_scan_certificate' ); ?><?php submit_button( __( 'Check certificate now', 'hard-guard-security' ), 'secondary', 'submit', false ); ?></form>
				<?php $this->render_certificate_scan( $certificate_result ); ?>
			</div>

			<div class="wpguard-panel">
				<h2><?php esc_html_e( 'Security Headers Scan', 'hard-guard-security' ); ?></h2>
				<p><?php esc_html_e( 'Fetches the public HTTPS page and checks the headers visitors actually receive. This can reveal missing values, hosting-level overrides, duplicate responsibilities, or headers added outside WordPress.', 'hard-guard-security' ); ?></p>
				<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>"><input type="hidden" name="action" value="wpguard_ssl_scan_headers"><?php wp_nonce_field( 'wpguard_ssl_scan_headers' ); ?><?php submit_button( __( 'Scan live headers', 'hard-guard-security' ), 'secondary', 'submit', false ); ?></form>
				<?php $this->render_headers_scan( $headers_result ); ?>
			</div>

			<div class="wpguard-panel">
				<h2><?php esc_html_e( 'Active header preview', 'hard-guard-security' ); ?></h2>
				<?php if ( empty( $headers ) ) : ?><p><?php esc_html_e( 'No Hard Guard Security SSL security headers are currently selected.', 'hard-guard-security' ); ?></p><?php else : ?><pre class="wpguard-code-block"><code><?php foreach ( $headers as $name => $value ) { echo esc_html( $name . ': ' . $value ) . "\n"; } ?></code></pre><?php endif; ?>
			</div>

			<div class="wpguard-panel">
				<h2><?php esc_html_e( 'Optional server-level configuration', 'hard-guard-security' ); ?></h2>
				<p><?php esc_html_e( 'Advanced administrators may move equivalent rules to Apache/LiteSpeed or Nginx. Disable the matching PHP option afterward to avoid duplicate headers or redirects.', 'hard-guard-security' ); ?></p>
				<details><summary><?php esc_html_e( 'Apache / LiteSpeed example', 'hard-guard-security' ); ?></summary><textarea class="wpguard-code-area" rows="14" readonly><?php echo esc_textarea( WPGUARD_SSL::apache_snippet( $s ) ); ?></textarea></details>
				<details><summary><?php esc_html_e( 'Nginx example', 'hard-guard-security' ); ?></summary><textarea class="wpguard-code-area" rows="14" readonly><?php echo esc_textarea( WPGUARD_SSL::nginx_snippet( $s ) ); ?></textarea></details>
			</div>
		</div>
		<?php
	}

	/** @param array<string,mixed> $result */
	private function render_mixed_scan( array $result ): void {
		if ( empty( $result ) ) {
			echo '<p class="description">' . esc_html__( 'No mixed-content scan has been run yet.', 'hard-guard-security' ) . '</p>';
			return;
		}
		$summary = is_array( $result['summary'] ?? null ) ? $result['summary'] : array();
		echo '<p><strong>' . esc_html__( 'Last scan:', 'hard-guard-security' ) . '</strong> ' . esc_html( (string) ( $result['checked_at'] ?? '' ) ) . ' UTC — ' . esc_html( (string) ( $result['mode'] ?? '' ) ) . ' — ' . esc_html( (string) ( $result['duration_ms'] ?? 0 ) ) . ' ms</p>';
		echo '<div class="wpguard-cards wpguard-mini-cards">';
		foreach ( array(
			'potential_resources' => __( 'potential resources', 'hard-guard-security' ),
			'unique_urls' => __( 'unique URLs', 'hard-guard-security' ),
			'local_findings' => __( 'local findings', 'hard-guard-security' ),
			'external_findings' => __( 'external findings', 'hard-guard-security' ),
			'normal_http_links' => __( 'normal HTTP links', 'hard-guard-security' ),
			'items_scanned' => __( 'items/pages scanned', 'hard-guard-security' ),
		) as $key => $label ) {
			echo '<div class="wpguard-card"><strong>' . esc_html( (string) ( $summary[ $key ] ?? 0 ) ) . '</strong><span>' . esc_html( $label ) . '</span></div>';
		}
		echo '</div>';
		if ( ! empty( $result['truncated'] ) ) {
			echo '<div class="notice notice-warning inline"><p>' . esc_html__( 'The scan reached a safety or display limit. The total count can be higher than the rows shown below.', 'hard-guard-security' ) . '</p></div>';
		}
		if ( ! empty( $result['errors'] ) && is_array( $result['errors'] ) ) {
			echo '<details><summary>' . esc_html__( 'Scan warnings', 'hard-guard-security' ) . '</summary><ul>';
			foreach ( $result['errors'] as $error ) {
				echo '<li>' . esc_html( (string) $error ) . '</li>';
			}
			echo '</ul></details>';
		}
		$findings = is_array( $result['findings'] ?? null ) ? $result['findings'] : array();
		if ( empty( $findings ) ) {
			echo '<p><strong>✅ ' . esc_html__( 'No insecure resource URLs were found in the scanned scope.', 'hard-guard-security' ) . '</strong></p>';
			return;
		}
		echo '<div class="wpguard-table-scroll"><table class="widefat striped"><thead><tr><th>' . esc_html__( 'Location', 'hard-guard-security' ) . '</th><th>' . esc_html__( 'Source', 'hard-guard-security' ) . '</th><th>' . esc_html__( 'Type', 'hard-guard-security' ) . '</th><th>' . esc_html__( 'Scope', 'hard-guard-security' ) . '</th><th>' . esc_html__( 'Insecure URL', 'hard-guard-security' ) . '</th></tr></thead><tbody>';
		foreach ( $findings as $finding ) {
			echo '<tr><td>' . esc_html( (string) ( $finding['location'] ?? '' ) ) . '</td><td><code>' . esc_html( (string) ( $finding['source'] ?? '' ) ) . '</code></td><td>' . esc_html( (string) ( $finding['type'] ?? '' ) ) . '</td><td>' . esc_html( (string) ( $finding['scope'] ?? '' ) ) . '</td><td><code class="wpguard-break-all">' . esc_html( (string) ( $finding['url'] ?? '' ) ) . '</code></td></tr>';
		}
		echo '</tbody></table></div>';
	}

	/** @param array<string,mixed> $result */
	private function render_certificate_scan( array $result ): void {
		if ( empty( $result ) ) {
			echo '<p class="description">' . esc_html__( 'No certificate check has been run yet.', 'hard-guard-security' ) . '</p>';
			return;
		}
		echo '<p>'; $this->ssl_badge( (string) ( $result['status'] ?? 'unknown' ) ); echo ' <strong>' . esc_html( (string) ( $result['message'] ?? '' ) ) . '</strong></p>';
		echo '<table class="widefat striped wpguard-key-value"><tbody>';
		$rows = array(
			__( 'Checked', 'hard-guard-security' ) => (string) ( $result['checked_at'] ?? '' ) . ' UTC',
			__( 'Hostname', 'hard-guard-security' ) => (string) ( $result['host'] ?? '' ),
			__( 'Verified trust chain', 'hard-guard-security' ) => ! empty( $result['verified'] ) ? __( 'Yes', 'hard-guard-security' ) : __( 'No', 'hard-guard-security' ),
			__( 'Hostname covered', 'hard-guard-security' ) => ! empty( $result['hostname_match'] ) ? __( 'Yes', 'hard-guard-security' ) : __( 'No', 'hard-guard-security' ),
			__( 'Issuer', 'hard-guard-security' ) => (string) ( $result['issuer'] ?? '' ),
			__( 'Common name', 'hard-guard-security' ) => (string) ( $result['common_name'] ?? '' ),
			__( 'Valid from', 'hard-guard-security' ) => (string) ( $result['valid_from'] ?? '' ) . ' UTC',
			__( 'Valid until', 'hard-guard-security' ) => (string) ( $result['valid_to'] ?? '' ) . ' UTC',
			__( 'Days remaining', 'hard-guard-security' ) => isset( $result['days_remaining'] ) ? (string) $result['days_remaining'] : '',
			__( 'TLS protocol', 'hard-guard-security' ) => (string) ( $result['protocol'] ?? '' ),
			__( 'Cipher', 'hard-guard-security' ) => (string) ( $result['cipher'] ?? '' ),
			__( 'Alternate hostname', 'hard-guard-security' ) => (string) ( $result['alternate_host'] ?? '' ) . ' — ' . ( ! empty( $result['alternate_covered'] ) ? __( 'covered', 'hard-guard-security' ) : __( 'not covered', 'hard-guard-security' ) ),
		);
		foreach ( $rows as $label => $value ) {
			if ( '' !== trim( $value ) ) {
				echo '<tr><th>' . esc_html( $label ) . '</th><td>' . esc_html( $value ) . '</td></tr>';
			}
		}
		echo '</tbody></table>';
		if ( ! empty( $result['verification_error'] ) ) {
			echo '<p class="description"><strong>' . esc_html__( 'Verification error:', 'hard-guard-security' ) . '</strong> ' . esc_html( (string) $result['verification_error'] ) . '</p>';
		}
		if ( ! empty( $result['san_names'] ) && is_array( $result['san_names'] ) ) {
			echo '<details><summary>' . esc_html__( 'Certificate DNS names', 'hard-guard-security' ) . '</summary><code class="wpguard-break-all">' . esc_html( implode( ', ', $result['san_names'] ) ) . '</code></details>';
		}
	}

	/** @param array<string,mixed> $result */
	private function render_headers_scan( array $result ): void {
		if ( empty( $result ) ) {
			echo '<p class="description">' . esc_html__( 'No live header scan has been run yet.', 'hard-guard-security' ) . '</p>';
			return;
		}
		if ( 'error' === (string) ( $result['status'] ?? '' ) ) {
			echo '<div class="notice notice-error inline"><p>' . esc_html( (string) ( $result['message'] ?? '' ) ) . '</p></div>';
			return;
		}
		$summary = is_array( $result['summary'] ?? null ) ? $result['summary'] : array();
		echo '<p><strong>' . esc_html__( 'Last scan:', 'hard-guard-security' ) . '</strong> ' . esc_html( (string) ( $result['checked_at'] ?? '' ) ) . ' UTC — HTTP ' . esc_html( (string) ( $result['http_status'] ?? '' ) ) . '</p>';
		echo '<div class="wpguard-cards wpguard-mini-cards"><div class="wpguard-card"><strong>' . esc_html( (string) ( $summary['pass'] ?? 0 ) ) . '</strong><span>' . esc_html__( 'passed', 'hard-guard-security' ) . '</span></div><div class="wpguard-card"><strong>' . esc_html( (string) ( $summary['limited'] ?? 0 ) ) . '</strong><span>' . esc_html__( 'limited', 'hard-guard-security' ) . '</span></div><div class="wpguard-card"><strong>' . esc_html( (string) ( $summary['optional'] ?? 0 ) ) . '</strong><span>' . esc_html__( 'optional', 'hard-guard-security' ) . '</span></div><div class="wpguard-card"><strong>' . esc_html( (string) ( $summary['warning'] ?? 0 ) ) . '</strong><span>' . esc_html__( 'warnings', 'hard-guard-security' ) . '</span></div><div class="wpguard-card"><strong>' . esc_html( (string) ( $summary['fail'] ?? 0 ) ) . '</strong><span>' . esc_html__( 'missing/failed', 'hard-guard-security' ) . '</span></div></div>';
		$redirect = is_array( $result['redirect'] ?? null ) ? $result['redirect'] : array();
		if ( ! empty( $redirect ) ) {
			echo '<p><strong>' . esc_html__( 'HTTP redirect test:', 'hard-guard-security' ) . '</strong> '; $this->ssl_badge( (string) ( $redirect['status'] ?? 'unknown' ) ); echo ' ' . esc_html( (string) ( $redirect['message'] ?? '' ) );
			if ( ! empty( $redirect['code'] ) ) { echo ' — HTTP ' . esc_html( (string) $redirect['code'] ); }
			if ( ! empty( $redirect['location'] ) ) { echo ' → <code class="wpguard-break-all">' . esc_html( (string) $redirect['location'] ) . '</code>'; }
			echo '</p>';
		}
		$checks = is_array( $result['checks'] ?? null ) ? $result['checks'] : array();
		if ( ! empty( $checks ) ) {
			echo '<div class="wpguard-table-scroll"><table class="widefat striped"><thead><tr><th>' . esc_html__( 'Check', 'hard-guard-security' ) . '</th><th>' . esc_html__( 'Status', 'hard-guard-security' ) . '</th><th>' . esc_html__( 'Value', 'hard-guard-security' ) . '</th><th>' . esc_html__( 'Explanation', 'hard-guard-security' ) . '</th></tr></thead><tbody>';
			foreach ( $checks as $check ) {
				echo '<tr><td><strong>' . esc_html( (string) ( $check['name'] ?? '' ) ) . '</strong></td><td>'; $this->ssl_badge( (string) ( $check['status'] ?? 'unknown' ) ); echo '</td><td><code class="wpguard-break-all">' . esc_html( (string) ( $check['value'] ?? '' ) ) . '</code></td><td>' . esc_html( (string) ( $check['message'] ?? '' ) ) . '</td></tr>';
			}
			echo '</tbody></table></div>';
		}
		$live_headers = is_array( $result['headers'] ?? null ) ? $result['headers'] : array();
		if ( ! empty( $live_headers ) ) {
			echo '<details><summary>' . esc_html__( 'All retrieved response headers', 'hard-guard-security' ) . '</summary><pre class="wpguard-code-block"><code>';
			foreach ( $live_headers as $name => $values ) {
				echo esc_html( $name . ': ' . implode( ' | ', (array) $values ) ) . "\n";
			}
			echo '</code></pre></details>';
		}
	}

	private function ssl_badge( string $state ): void {
		$state = sanitize_key( $state );
		$class = in_array( $state, array( 'pass', 'good', 'valid', 'active' ), true ) ? 'good' : ( in_array( $state, array( 'optional', 'informational' ), true ) ? 'neutral' : ( in_array( $state, array( 'warning', 'limited', 'unverified', 'manual', 'partial' ), true ) ? 'warning' : 'bad' ) );
		echo '<span class="wpguard-status-badge wpguard-status-' . esc_attr( $class ) . '">' . esc_html( $this->scan_status_label( $state ) ) . '</span>';
	}

	private function scan_status_label( string $state ): string {
		switch ( $state ) {
			case 'pass':
				return __( 'Pass', 'hard-guard-security' );
			case 'good':
				return __( 'Good', 'hard-guard-security' );
			case 'valid':
				return __( 'Valid', 'hard-guard-security' );
			case 'active':
				return __( 'Active', 'hard-guard-security' );
			case 'optional':
				return __( 'Optional', 'hard-guard-security' );
			case 'informational':
				return __( 'Informational', 'hard-guard-security' );
			case 'warning':
				return __( 'Warning', 'hard-guard-security' );
			case 'limited':
				return __( 'Limited', 'hard-guard-security' );
			case 'unverified':
				return __( 'Unverified', 'hard-guard-security' );
			case 'manual':
				return __( 'Manual', 'hard-guard-security' );
			case 'partial':
				return __( 'Partial', 'hard-guard-security' );
			case 'critical':
				return __( 'Critical', 'hard-guard-security' );
			case 'bad':
				return __( 'Bad', 'hard-guard-security' );
			case 'fail':
			case 'failed':
				return __( 'Failed', 'hard-guard-security' );
			case 'error':
				return __( 'Error', 'hard-guard-security' );
			case 'missing':
				return __( 'Missing', 'hard-guard-security' );
			case 'disabled':
				return __( 'Disabled', 'hard-guard-security' );
			case 'secure':
				return __( 'Secure', 'hard-guard-security' );
			case 'unknown':
			default:
				return __( 'Unknown', 'hard-guard-security' );
		}
	}

	public function logs_page(): void {
		WPGUARD_Audit_Admin::instance()->page();
	}

	public function tools_page(): void {
		$this->guard();
		?>
		<div class="wrap wpguard-wrap"><h1><?php esc_html_e( 'Hard Guard Security tools', 'hard-guard-security' ); ?></h1><?php $this->notice(); ?>
			<div class="wpguard-panel">
				<h2><?php esc_html_e( 'Emergency recovery', 'hard-guard-security' ); ?></h2>
				<p><?php esc_html_e( 'Generate a single-use URL valid for 24 hours. Using it permits direct wp-login.php access for 15 minutes in the current browser.', 'hard-guard-security' ); ?></p>
				<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>"><input type="hidden" name="action" value="wpguard_generate_recovery"><?php wp_nonce_field( 'wpguard_generate_recovery' ); ?><?php submit_button( __( 'Generate recovery URL', 'hard-guard-security' ), 'secondary', 'submit', false ); ?></form>
				<h3><?php esc_html_e( 'Emergency constants in wp-config.php', 'hard-guard-security' ); ?></h3>
				<p><?php esc_html_e( 'There are four independent emergency codes. Open the wp-config.php file in the main WordPress directory—the same directory that contains wp-admin, wp-content and wp-includes—using FTP, SFTP or your hosting file manager.', 'hard-guard-security' ); ?></p>
				<p><?php esc_html_e( 'Insert only the code you need before the line “That’s all, stop editing! Happy publishing.” Save the file, regain access, repair the setting, and then remove the emergency code from wp-config.php.', 'hard-guard-security' ); ?></p>
				<ol class="wpguard-emergency-list">
					<li><strong><?php esc_html_e( 'Temporarily restore direct wp-login.php access:', 'hard-guard-security' ); ?></strong><pre class="wpguard-code-block"><code>define('WPGUARD_DISABLE_LOGIN_HIDING', true);</code></pre></li>
					<li><strong><?php esc_html_e( 'Temporarily bypass Hard Guard Security 2FA:', 'hard-guard-security' ); ?></strong><pre class="wpguard-code-block"><code>define('WPGUARD_DISABLE_2FA', true);</code></pre></li>
					<li><strong><?php esc_html_e( 'Temporarily disable Hard Guard Security HTTP-to-HTTPS redirects:', 'hard-guard-security' ); ?></strong><pre class="wpguard-code-block"><code>define('WPGUARD_DISABLE_SSL_REDIRECT', true);</code></pre></li>
					<li><strong><?php esc_html_e( 'Temporarily disable login rate limiting and active lockouts:', 'hard-guard-security' ); ?></strong><pre class="wpguard-code-block"><code>define('WPGUARD_DISABLE_RATE_LIMITING', true);</code></pre></li>
				</ol>
				<p class="description"><strong><?php esc_html_e( 'Important:', 'hard-guard-security' ); ?></strong> <?php esc_html_e( 'These codes weaken the selected protection while present. Delete them immediately after access is restored and the problem is fixed.', 'hard-guard-security' ); ?></p>
			</div>
			<?php
			$integrity_result        = get_option( 'wpguard_file_integrity_result', array() );
			$plugin_integrity_result = get_option( 'wpguard_plugin_integrity_result', array() );
			$permission_result       = get_option( 'wpguard_file_permissions_result', array() );
			?>
			<div class="wpguard-panel">
				<h2><?php esc_html_e( 'File Integrity', 'hard-guard-security' ); ?></h2>
				<p><?php esc_html_e( 'Compares security-relevant WordPress core files with official checksums. It checks files directly in the WordPress root plus wp-admin and wp-includes, reports added files in those locations, and separately detects executable PHP-like files inside uploads.', 'hard-guard-security' ); ?></p>
				<p class="description"><?php esc_html_e( 'Plugin files, theme files, language packs, standard server configuration files, and optional WordPress documentation files are excluded from Core integrity checks to reduce false alarms.', 'hard-guard-security' ); ?></p>
				<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
					<input type="hidden" name="action" value="wpguard_run_file_integrity">
					<?php wp_nonce_field( 'wpguard_run_file_integrity' ); ?>
					<?php submit_button( __( 'Run File Integrity Scan', 'hard-guard-security' ), 'primary', 'submit', false ); ?>
				</form>
				<?php $this->render_integrity_result( is_array( $integrity_result ) ? $integrity_result : array() ); ?>
			</div>
			<div class="wpguard-panel">
				<h2><?php esc_html_e( 'Plugins file integrity', 'hard-guard-security' ); ?></h2>
				<p><?php esc_html_e( 'Verifies installed WordPress.org plugins against the official checksum manifest for each exact installed plugin version. Modified, missing, added, and symbolic-link files are reported without changing anything on disk.', 'hard-guard-security' ); ?></p>
				<p class="description"><?php esc_html_e( 'Premium, custom, renamed, or older plugin versions without a published WordPress.org checksum manifest are shown as Unverified, not as infected. Only the plugin slug and installed version are sent to downloads.wordpress.org; plugin file contents stay on this server.', 'hard-guard-security' ); ?></p>
				<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
					<input type="hidden" name="action" value="wpguard_run_plugin_integrity">
					<?php wp_nonce_field( 'wpguard_run_plugin_integrity' ); ?>
					<?php submit_button( __( 'Run Plugins File Integrity Scan', 'hard-guard-security' ), 'secondary', 'submit', false ); ?>
				</form>
				<?php $this->render_plugin_integrity_result( is_array( $plugin_integrity_result ) ? $plugin_integrity_result : array() ); ?>
			</div>
			<?php $this->render_file_repair( is_array( $integrity_result ) ? $integrity_result : array(), is_array( $plugin_integrity_result ) ? $plugin_integrity_result : array() ); ?>
			<div class="wpguard-panel">
				<h2><?php esc_html_e( 'File Permissions Scan', 'hard-guard-security' ); ?></h2>
				<p><?php esc_html_e( 'Reviews important WordPress paths and recursively checks core, plugin and theme directories for world-writable, group-writable, executable or unusually exposed permissions. The report lists every checked item and orders results Critical, Warning, then Good.', 'hard-guard-security' ); ?></p>
				<p class="description"><?php esc_html_e( 'The scan is read-only and never changes permissions. Correct values depend on server ownership and hosting configuration, so review warnings with your hosting provider before using chmod.', 'hard-guard-security' ); ?></p>
				<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
					<input type="hidden" name="action" value="wpguard_run_permissions_scan">
					<?php wp_nonce_field( 'wpguard_run_permissions_scan' ); ?>
					<?php submit_button( __( 'Run File Permissions Scan', 'hard-guard-security' ), 'secondary', 'submit', false ); ?>
				</form>
				<?php $this->render_permissions_result( is_array( $permission_result ) ? $permission_result : array() ); ?>
			</div>
			<div class="wpguard-panel"><h2><?php esc_html_e( 'Export settings', 'hard-guard-security' ); ?></h2><form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>"><input type="hidden" name="action" value="wpguard_export"><?php wp_nonce_field( 'wpguard_export' ); ?><?php submit_button( __( 'Download JSON', 'hard-guard-security' ), 'secondary', 'submit', false ); ?></form></div>
			<div class="wpguard-panel"><h2><?php esc_html_e( 'Import settings', 'hard-guard-security' ); ?></h2><form method="post" enctype="multipart/form-data" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>"><input type="hidden" name="action" value="wpguard_import"><?php wp_nonce_field( 'wpguard_import' ); ?><input type="file" name="settings_file" accept="application/json,.json" required><label><?php esc_html_e( 'Current WordPress password', 'hard-guard-security' ); ?><input type="password" name="current_password" autocomplete="current-password" required></label><?php submit_button( __( 'Import JSON', 'hard-guard-security' ), 'secondary', 'submit', false ); ?></form></div>
		</div>
		<?php
	}


	public function help_page(): void {
		$this->guard();
		$links = array(
			'cloudflare_signup'     => 'https://dash.cloudflare.com/sign-up',
			'cloudflare_turnstile'  => 'https://dash.cloudflare.com/?to=/:account/turnstile',
			'turnstile_docs'        => 'https://developers.cloudflare.com/turnstile/get-started/',
			'cloudflare_ips'        => 'https://www.cloudflare.com/ips/',
			'google_auth_android'   => 'https://play.google.com/store/apps/details?id=com.google.android.apps.authenticator2',
			'google_auth_ios'       => 'https://apps.apple.com/app/google-authenticator/id388497605',
			'google_auth_help'      => 'https://support.google.com/accounts/answer/1066447',
			'wordpress_mfa'         => 'https://developer.wordpress.org/advanced-administration/security/mfa/',
			'wordpress_app_passwords' => 'https://developer.wordpress.org/advanced-administration/security/application-passwords/',
			'wordpress_bruteforce'  => 'https://developer.wordpress.org/advanced-administration/security/brute-force/',
			'wordpress_hardening'   => 'https://developer.wordpress.org/advanced-administration/security/hardening/',
			'wordpress_backups'     => 'https://developer.wordpress.org/advanced-administration/security/backup/',
			'wordpress_wp_mail'     => 'https://developer.wordpress.org/reference/functions/wp_mail/',
			'wordpress_phpmailer'   => 'https://developer.wordpress.org/reference/hooks/phpmailer_init/',
			'wordpress_wp_config'   => 'https://developer.wordpress.org/advanced-administration/wordpress/wp-config/',
			'wordpress_xmlrpc'      => 'https://developer.wordpress.org/reference/hooks/xmlrpc_enabled/',
			'wordpress_rest_users'  => 'https://developer.wordpress.org/rest-api/reference/users/',
			'wordpress_rest_endpoints' => 'https://developer.wordpress.org/reference/hooks/rest_endpoints/',
			'wordpress_nginx'       => 'https://developer.wordpress.org/advanced-administration/server/web-server/nginx/',
			'wordpress_https'       => 'https://developer.wordpress.org/advanced-administration/security/https/',
			'wordpress_checksums'   => 'https://developer.wordpress.org/reference/functions/get_core_checksums/',
			'wordpress_plugin_checksums' => 'https://developer.wordpress.org/news/2024/09/website-security-checks-wp-cli-for-site-owners-and-administrators/',
			'wordpress_plugin_checksums' => 'https://developer.wordpress.org/cli/commands/plugin/verify-checksums/',
			'wordpress_permissions' => 'https://developer.wordpress.org/advanced-administration/server/file-permissions/',
			'mdn_hsts'                => 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Strict-Transport-Security',
			'mdn_upgrade_insecure'     => 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Content-Security-Policy/upgrade-insecure-requests',
			'mdn_security_headers'     => 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers',
			'hsts_preload'            => 'https://hstspreload.org/',
			'iso_country_codes'       => 'https://en.wikipedia.org/wiki/ISO_3166-1_alpha-2',
		);
		$settings_url = admin_url( 'admin.php?page=wpguard-settings' );
		$twofa_url    = admin_url( 'admin.php?page=wpguard-2fa' );
		$app_passwords_url = admin_url( 'admin.php?page=wpguard-application-passwords' );
		$tweaks_url   = admin_url( 'admin.php?page=wpguard-tweaks' );
		$logs_url     = admin_url( 'admin.php?page=wpguard-logs' );
		$tools_url    = admin_url( 'admin.php?page=wpguard-tools' );
		$ssl_url      = admin_url( 'admin.php?page=wpguard-ssl' );
		$antispam_url = admin_url( 'admin.php?page=wpguard-antispam' );
		$scanner_url  = admin_url( 'admin.php?page=wpguard-scanner' );
		?>
		<div class="wrap wpguard-wrap wpguard-help">
			<?php /* translators: %s: runtime value shown in this message. */ ?>
			<h1><?php echo esc_html( sprintf( __( 'Hard Guard Security %s — Help', 'hard-guard-security' ), WPGUARD_VERSION ) ); ?></h1>
			<?php $this->notice(); ?>

			<div class="wpguard-panel wpguard-help-intro">
				<p><?php esc_html_e( 'This page explains every Hard Guard Security feature, gives practical examples, and links to the relevant configuration screens and official documentation.', 'hard-guard-security' ); ?></p>
				<p><strong><?php esc_html_e( 'Hard Guard Security reduces selected security risks, but does not guarantee complete protection against all attacks, vulnerabilities, configuration errors, or data loss. Before making changes, create a backup and test the configuration in a staging environment.', 'hard-guard-security' ); ?></strong></p>
				<p class="wpguard-help-actions">
					<a class="button button-primary" href="<?php echo esc_url( $settings_url ); ?>"><?php esc_html_e( 'Open Settings', 'hard-guard-security' ); ?></a>
					<a class="button" href="<?php echo esc_url( $twofa_url ); ?>"><?php esc_html_e( 'Open 2FA', 'hard-guard-security' ); ?></a>
					<a class="button" href="<?php echo esc_url( $app_passwords_url ); ?>"><?php esc_html_e( 'Open App Passwords', 'hard-guard-security' ); ?></a>
					<?php if ( ! is_multisite() || is_main_site() ) : ?><a class="button" href="<?php echo esc_url( $tweaks_url ); ?>"><?php esc_html_e( 'Open Tweaks Settings', 'hard-guard-security' ); ?></a><?php endif; ?>
					<a class="button" href="<?php echo esc_url( $ssl_url ); ?>"><?php esc_html_e( 'Open SSL', 'hard-guard-security' ); ?></a>
					<a class="button" href="<?php echo esc_url( $antispam_url ); ?>"><?php esc_html_e( 'Open Antispam', 'hard-guard-security' ); ?></a>
					<a class="button" href="<?php echo esc_url( $scanner_url ); ?>"><?php esc_html_e( 'Open Scanner', 'hard-guard-security' ); ?></a>
					<a class="button" href="<?php echo esc_url( $logs_url ); ?>"><?php esc_html_e( 'Open Audit Log', 'hard-guard-security' ); ?></a>
					<a class="button" href="<?php echo esc_url( $tools_url ); ?>"><?php esc_html_e( 'Open Tools', 'hard-guard-security' ); ?></a>
				</p>
			</div>

			<nav class="wpguard-panel wpguard-help-nav" aria-label="<?php esc_attr_e( 'Help contents', 'hard-guard-security' ); ?>">
				<strong><?php esc_html_e( 'Contents', 'hard-guard-security' ); ?></strong>
				<a href="#wpguard-help-start"><?php esc_html_e( 'Recommended setup', 'hard-guard-security' ); ?></a>
				<a href="#wpguard-help-dashboard"><?php esc_html_e( 'Dashboard', 'hard-guard-security' ); ?></a>
				<a href="#wpguard-help-login"><?php esc_html_e( 'Login protection', 'hard-guard-security' ); ?></a>
				<a href="#wpguard-help-networks"><?php esc_html_e( 'Networks and proxies', 'hard-guard-security' ); ?></a>
				<a href="#wpguard-help-geoip"><?php esc_html_e( 'GeoIP country access', 'hard-guard-security' ); ?></a>
				<a href="#wpguard-help-custom-login"><?php esc_html_e( 'Custom login URL', 'hard-guard-security' ); ?></a>
				<a href="#wpguard-help-turnstile"><?php esc_html_e( 'Cloudflare Turnstile', 'hard-guard-security' ); ?></a>
				<a href="#wpguard-help-email"><?php esc_html_e( 'Notifications and SMTP', 'hard-guard-security' ); ?></a>
				<a href="#wpguard-help-hardening"><?php esc_html_e( 'Data hiding', 'hard-guard-security' ); ?></a>
				<a href="#wpguard-help-uninstall"><?php esc_html_e( 'Plugin uninstallation', 'hard-guard-security' ); ?></a>
				<a href="#wpguard-help-2fa"><?php esc_html_e( '2FA', 'hard-guard-security' ); ?></a>
				<a href="#wpguard-help-app-passwords"><?php esc_html_e( 'Application Passwords', 'hard-guard-security' ); ?></a>
				<a href="#wpguard-help-tweaks"><?php esc_html_e( 'Tweaks Settings', 'hard-guard-security' ); ?></a>
				<a href="#wpguard-help-ssl"><?php esc_html_e( 'SSL and HTTPS', 'hard-guard-security' ); ?></a>
				<a href="#wpguard-help-antispam"><?php esc_html_e( 'Antispam', 'hard-guard-security' ); ?></a>
				<a href="#wpguard-help-scanner"><?php esc_html_e( 'Scanner', 'hard-guard-security' ); ?></a>
				<a href="#wpguard-help-logs"><?php esc_html_e( 'Audit Log', 'hard-guard-security' ); ?></a>
				<a href="#wpguard-help-tools"><?php esc_html_e( 'Tools and recovery', 'hard-guard-security' ); ?></a>
				<a href="#wpguard-help-troubleshooting"><?php esc_html_e( 'Troubleshooting', 'hard-guard-security' ); ?></a>
				<a href="#wpguard-help-links"><?php esc_html_e( 'Official resources', 'hard-guard-security' ); ?></a>
			</nav>

			<section id="wpguard-help-start" class="wpguard-panel wpguard-help-section">
				<h2><?php esc_html_e( 'Recommended first-time setup', 'hard-guard-security' ); ?></h2>
				<ol>
					<li><?php esc_html_e( 'Keep only one installed and active copy of Hard Guard Security.', 'hard-guard-security' ); ?></li>
					<li><?php esc_html_e( 'Enable login rate limiting with 5 attempts, a 15-minute window, and progressive lockouts of 5, 30, and 1440 minutes.', 'hard-guard-security' ); ?></li>
					<li><?php esc_html_e( 'If the site uses Cloudflare, a load balancer, or a reverse proxy, configure Trusted proxy addresses and select the exact client-IP header written by that proxy before relying on logged client IP addresses.', 'hard-guard-security' ); ?></li>
					<li><?php esc_html_e( 'Before enabling GeoIP access control, confirm the displayed country source and add a trusted recovery IP or CIDR to the whitelist.', 'hard-guard-security' ); ?></li>
					<li><?php esc_html_e( 'Configure mail delivery and send a test email before enabling email-based 2FA.', 'hard-guard-security' ); ?></li>
					<li><?php esc_html_e( 'Enable Turnstile and test the login form in a private browser window.', 'hard-guard-security' ); ?></li>
					<li><?php esc_html_e( 'Enable authenticator-app 2FA for administrator accounts and store recovery codes outside WordPress.', 'hard-guard-security' ); ?></li>
					<li><?php esc_html_e( 'Generate an emergency recovery URL before blocking direct wp-login.php access.', 'hard-guard-security' ); ?></li>
					<li><?php esc_html_e( 'Run the certificate check, verify the HTTPS version, then choose a redirect method. Run mixed-content and header scans before increasing HSTS.', 'hard-guard-security' ); ?></li>
					<li><?php esc_html_e( 'Enable low-risk tweaks first. Test the high-risk plugin and theme PHP blocking options only on staging.', 'hard-guard-security' ); ?></li>
					<li><?php esc_html_e( 'Review Audit Log retention, confirm the correct time zone, and create alerts for administrator changes and failed software updates.', 'hard-guard-security' ); ?></li>
				</ol>
				<p><a href="<?php echo esc_url( $links['wordpress_backups'] ); ?>" target="_blank" rel="noopener noreferrer"><?php esc_html_e( 'Official WordPress backup guidance ↗', 'hard-guard-security' ); ?></a></p>
			</section>

			<section id="wpguard-help-dashboard" class="wpguard-panel wpguard-help-section">
				<h2><?php esc_html_e( 'Dashboard', 'hard-guard-security' ); ?></h2>
				<p><?php esc_html_e( 'The Dashboard shows failed logins, lockouts, unique blocked IP addresses from the last 24 hours, and the number of IP addresses that are actively locked right now. Select a statistic to open the related Audit Log view.', 'hard-guard-security' ); ?></p>
				<p><?php esc_html_e( 'Below the login statistics, the Dashboard shows the 10 most recent Audit Log events. Use the event link to open that record in the full Events view.', 'hard-guard-security' ); ?></p>
				<p class="description"><?php esc_html_e( 'Example: a high number of failed logins with only a few lockouts may mean that attempts are spread across many IP addresses or usernames.', 'hard-guard-security' ); ?></p>
			</section>


			<section id="wpguard-help-login" class="wpguard-panel wpguard-help-section">
				<h2><?php esc_html_e( 'Login protection', 'hard-guard-security' ); ?></h2>
				<div class="wpguard-help-grid">
					<div><h3><?php esc_html_e( 'Enable login rate limiting', 'hard-guard-security' ); ?></h3><p><?php esc_html_e( 'Counts failed password attempts and temporarily blocks further attempts after the configured threshold.', 'hard-guard-security' ); ?></p><p><?php esc_html_e( 'Login rate limiting also protects standard WooCommerce My Account login forms.', 'hard-guard-security' ); ?></p></div>
					<div><h3><?php esc_html_e( 'Attempts before lockout', 'hard-guard-security' ); ?></h3><p><?php esc_html_e( 'The number of failures allowed inside the attempt window. A value of 5 is a practical starting point.', 'hard-guard-security' ); ?></p></div>
					<div><h3><?php esc_html_e( 'Attempt window', 'hard-guard-security' ); ?></h3><p><?php esc_html_e( 'Failures older than this window are not combined with newer failures for the current threshold.', 'hard-guard-security' ); ?></p></div>
					<div><h3><?php esc_html_e( 'Progressive lockouts', 'hard-guard-security' ); ?></h3><p><?php esc_html_e( 'A comma-separated list of lockout durations in minutes. When the last level is reached, that duration is reused for later lockouts.', 'hard-guard-security' ); ?></p></div>
					<div><h3><?php esc_html_e( 'Counting mode', 'hard-guard-security' ); ?></h3><p><?php esc_html_e( 'IP + username keeps a separate counter for every entered username. IP-only combines all usernames from one address. Username-only combines attacks against an account from different addresses.', 'hard-guard-security' ); ?></p></div>
					<div><h3><?php esc_html_e( 'IP-wide protection', 'hard-guard-security' ); ?></h3><p><?php esc_html_e( 'When enabled, Hard Guard Security also counts every failed username from the same IP together. This prevents username rotation from bypassing the configured threshold.', 'hard-guard-security' ); ?></p></div>
					<div><h3><?php esc_html_e( 'Block the login page', 'hard-guard-security' ); ?></h3><p><?php esc_html_e( 'During an active IP lockout, wp-login.php, wp-admin and the custom login URL show HTTP 429 with the exact unlock time. Password reset actions remain available.', 'hard-guard-security' ); ?></p></div>
				</div>
				<div class="wpguard-help-example"><strong><?php esc_html_e( 'Example configuration', 'hard-guard-security' ); ?></strong><pre><code><?php echo esc_html( __( 'Attempts: 5
Window: 15 minutes
Lockouts: 5,30,1440
Mode: IP + username
IP-wide protection: enabled
Block login page: enabled', 'hard-guard-security' ) ); ?></code></pre><p><?php esc_html_e( 'The fifth failed password attempt from the IP immediately shows the lockout message. The first lockout lasts 5 minutes, the next 30 minutes, and the third and later lockouts last 24 hours.', 'hard-guard-security' ); ?></p></div>
				<p><a href="<?php echo esc_url( $links['wordpress_bruteforce'] ); ?>" target="_blank" rel="noopener noreferrer"><?php esc_html_e( 'WordPress guide to brute-force attacks ↗', 'hard-guard-security' ); ?></a></p>
			</section>

			<section id="wpguard-help-networks" class="wpguard-panel wpguard-help-section">
				<h2><?php esc_html_e( 'Networks and proxies', 'hard-guard-security' ); ?></h2>
				<h3><?php esc_html_e( 'Whitelist', 'hard-guard-security' ); ?></h3>
				<p><?php esc_html_e( 'Addresses on the whitelist bypass Hard Guard Security login rate limiting and the blacklist. Add only networks you fully trust.', 'hard-guard-security' ); ?></p>
				<p><?php esc_html_e( 'Only literal IPv4, IPv6 and CIDR entries are accepted. ASN identifiers such as AS9141, hostnames and arbitrary text are rejected, and invalid network settings are not saved.', 'hard-guard-security' ); ?></p>
				<h3><?php esc_html_e( 'Blacklist', 'hard-guard-security' ); ?></h3>
				<p><?php esc_html_e( 'Addresses on the blacklist cannot use the login form. A blacklist match is also written to Logs and can trigger an email notification.', 'hard-guard-security' ); ?></p>
				<h3><?php esc_html_e( 'Client IP source', 'hard-guard-security' ); ?></h3>
				<p><?php esc_html_e( 'Direct connection uses REMOTE_ADDR and is the safest default. If a trusted proxy sits directly in front of WordPress, select only the client-IP header that proxy is configured to overwrite. Do not enable a header merely because it appears in the request.', 'hard-guard-security' ); ?></p>
				<p><?php esc_html_e( 'X-Forwarded-For and Forwarded chains are evaluated from the server side toward the visitor. Hard Guard Security skips trusted proxy hops from the right and stops at the first untrusted address. Invalid, incomplete, oversized, or excessively long chains fall back to REMOTE_ADDR.', 'hard-guard-security' ); ?></p>
				<p><?php esc_html_e( 'When a request passes through more than one proxy, add every proxy or CDN hop that is allowed to append to the selected chain. If an intermediate proxy is not trusted, that proxy address becomes the resolved client IP and addresses to its left are ignored.', 'hard-guard-security' ); ?></p>
				<h3><?php esc_html_e( 'Trusted proxy addresses', 'hard-guard-security' ); ?></h3>
				<p><?php esc_html_e( 'Forwarded client-IP headers are considered only when the direct server address (REMOTE_ADDR) matches this list. Do not place visitor IP ranges here; enter only the addresses of your proxy, CDN, load balancer, or hosting gateway.', 'hard-guard-security' ); ?></p>
				<div class="wpguard-help-example"><strong><?php esc_html_e( 'Accepted examples — one entry per line', 'hard-guard-security' ); ?></strong><pre><code>203.0.113.25
203.0.113.0/24
2001:db8:1234::/48</code></pre><p class="description"><?php esc_html_e( 'These are documentation-only example ranges. Replace them with real addresses supplied by your provider.', 'hard-guard-security' ); ?></p></div>
				<p><?php esc_html_e( 'Use the Proxy diagnostics table in Settings to verify REMOTE_ADDR, the selected source, the forwarded headers received by PHP, and the final resolved visitor IP.', 'hard-guard-security' ); ?></p>
				<p><a href="<?php echo esc_url( $links['cloudflare_ips'] ); ?>" target="_blank" rel="noopener noreferrer"><?php esc_html_e( 'Current Cloudflare proxy IP ranges ↗', 'hard-guard-security' ); ?></a></p>
			</section>

			<section id="wpguard-help-geoip" class="wpguard-panel wpguard-help-section">
				<h2><?php esc_html_e( 'GeoIP country access', 'hard-guard-security' ); ?></h2>
				<p><?php esc_html_e( 'GeoIP access control applies a country policy to requests that reach WordPress. It can block selected countries or allow only selected countries for public pages, login, administration and API endpoints.', 'hard-guard-security' ); ?></p>
				<div class="wpguard-help-grid">
					<div><h3><?php esc_html_e( 'Disabled', 'hard-guard-security' ); ?></h3><p><?php esc_html_e( 'No site-wide country restriction is applied.', 'hard-guard-security' ); ?></p></div>
					<div><h3><?php esc_html_e( 'Block selected countries', 'hard-guard-security' ); ?></h3><p><?php esc_html_e( 'Visitors from listed country codes receive HTTP 403. Visitors from other or unknown countries are allowed.', 'hard-guard-security' ); ?></p></div>
					<div><h3><?php esc_html_e( 'Allow only selected countries', 'hard-guard-security' ); ?></h3><p><?php esc_html_e( 'Visitors from listed countries are allowed. A visitor with a different recognized country receives HTTP 403. Unknown countries are allowed to prevent an outage when geolocation data is unavailable.', 'hard-guard-security' ); ?></p></div>
					<div><h3><?php esc_html_e( 'Country source', 'hard-guard-security' ); ?></h3><p><?php esc_html_e( 'Hard Guard Security determines the visitor country only through the country.is IP-to-country API. Successful results are cached locally for 24 hours and failed lookups for 10 minutes.', 'hard-guard-security' ); ?></p></div>
					<div><h3><?php esc_html_e( 'Exceptions', 'hard-guard-security' ); ?></h3><p><?php esc_html_e( 'The existing IP/CIDR whitelist bypasses the country rule. Logged-in administrators, WP-Cron and WP-CLI are also allowed so the site can be recovered and maintained.', 'hard-guard-security' ); ?></p></div>
					<div><h3><?php esc_html_e( 'Limitations', 'hard-guard-security' ); ?></h3><p><?php esc_html_e( 'The rule runs in PHP after WordPress starts. It does not block static files and may not run for a full-page response returned earlier by a CDN or server cache. It is not DDoS protection.', 'hard-guard-security' ); ?></p></div>
				</div>
				<div class="wpguard-help-example"><strong><?php esc_html_e( 'Allow only Poland and Germany', 'hard-guard-security' ); ?></strong><pre><code><?php echo esc_html( __( 'Policy: Allow only selected countries
Countries: PL, DE', 'hard-guard-security' ) ); ?></code></pre><p><?php esc_html_e( 'A visitor recognized as US receives HTTP 403. A visitor whose country cannot be determined is allowed and can be investigated in server or proxy configuration.', 'hard-guard-security' ); ?></p></div>
				<h3><?php esc_html_e( 'Blocked visitor message', 'hard-guard-security' ); ?></h3>
				<p><?php esc_html_e( 'Settings → GeoIP lets you customize the HTTP 403 page title and message. The default message is: “Access to this website is unavailable from your location.” You can also add an optional https://, http:// or mailto: contact link and customize its label. Leave fields blank to use translated defaults.', 'hard-guard-security' ); ?></p>
				<p><?php esc_html_e( 'Custom text is stored as plain text. HTML and scripts are removed. The response code remains HTTP 403 and cannot be changed.', 'hard-guard-security' ); ?></p>
				<p><strong><?php esc_html_e( 'Emergency bypass:', 'hard-guard-security' ); ?></strong> <code>define( 'WPGUARD_DISABLE_GEOIP', true );</code></p>
				<p><a class="button" href="<?php echo esc_url( $settings_url . '#wpguard-geoip-settings' ); ?>"><?php esc_html_e( 'Open GeoIP settings', 'hard-guard-security' ); ?></a></p>
			</section>

			<section id="wpguard-help-custom-login" class="wpguard-panel wpguard-help-section">
				<h2><?php esc_html_e( 'Custom login URL', 'hard-guard-security' ); ?></h2>
				<p><?php esc_html_e( 'Creates a friendly login path and can return HTTP 404 for direct wp-login.php and anonymous wp-admin requests, without redirecting bots to the custom login path. It does not rename the WordPress wp-admin directory or replace rate limiting, 2FA, updates, and server security.', 'hard-guard-security' ); ?></p>
				<div class="wpguard-help-example"><strong><?php esc_html_e( 'Example', 'hard-guard-security' ); ?></strong><pre><code><?php echo esc_html( __( 'Login path: secure-login
Result: https://example.com/secure-login/', 'hard-guard-security' ) ); ?></code></pre></div>
				<p><?php esc_html_e( 'After changing the path, Hard Guard Security starts a five-minute safety test. Open the displayed test URL in another tab. Requested wp-login.php and wp-admin blocking is activated only after the new URL works. If the test is not completed, the old settings are restored.', 'hard-guard-security' ); ?></p>
				<p><strong><?php esc_html_e( 'Before enabling 404 blocking:', 'hard-guard-security' ); ?></strong> <?php esc_html_e( 'generate an emergency recovery URL in Tools and save it securely.', 'hard-guard-security' ); ?></p>
			</section>

			<section id="wpguard-help-turnstile" class="wpguard-panel wpguard-help-section">
				<h2><?php esc_html_e( 'Cloudflare Turnstile', 'hard-guard-security' ); ?></h2>
				<p><?php esc_html_e( 'Turnstile adds bot verification to the standard WordPress and WooCommerce login forms. It can be used even when the website itself does not use Cloudflare as a CDN.', 'hard-guard-security' ); ?></p>
				<ol>
					<li><a href="<?php echo esc_url( $links['cloudflare_signup'] ); ?>" target="_blank" rel="noopener noreferrer"><?php esc_html_e( 'Create a free Cloudflare account ↗', 'hard-guard-security' ); ?></a></li>
					<li><a href="<?php echo esc_url( $links['cloudflare_turnstile'] ); ?>" target="_blank" rel="noopener noreferrer"><?php esc_html_e( 'Open the Turnstile dashboard ↗', 'hard-guard-security' ); ?></a> <?php esc_html_e( 'and choose Add widget.', 'hard-guard-security' ); ?></li>
					<li><?php esc_html_e( 'Enter a descriptive widget name, add the website hostname, and choose Managed mode as a safe default.', 'hard-guard-security' ); ?></li>
					<li><?php esc_html_e( 'Copy the Site key and Secret key into Hard Guard Security → Settings → Cloudflare Turnstile.', 'hard-guard-security' ); ?></li>
					<li><?php esc_html_e( 'Enable Turnstile, save, sign out, and test a login in a private browser window.', 'hard-guard-security' ); ?></li>
				</ol>
				<div class="wpguard-help-example"><strong><?php esc_html_e( 'Example hostname', 'hard-guard-security' ); ?></strong><pre><code>example.com</code></pre><p><?php esc_html_e( 'Do not paste the Secret key into public code, screenshots, support tickets, or exported settings files.', 'hard-guard-security' ); ?></p></div>
				<p><a href="<?php echo esc_url( $links['turnstile_docs'] ); ?>" target="_blank" rel="noopener noreferrer"><?php esc_html_e( 'Official Cloudflare Turnstile setup guide ↗', 'hard-guard-security' ); ?></a></p>
			</section>

			<section id="wpguard-help-email" class="wpguard-panel wpguard-help-section">
				<h2><?php esc_html_e( 'Email notifications and mail delivery', 'hard-guard-security' ); ?></h2>
				<h3><?php esc_html_e( 'Email language', 'hard-guard-security' ); ?></h3>
				<p><?php esc_html_e( 'Security notifications, scanner reports, antispam reports, Audit Log alerts, and test emails use the WordPress site language. User-specific 2FA messages use the recipient’s WordPress language.', 'hard-guard-security' ); ?></p>
				<h3><?php esc_html_e( 'Notification recipients', 'hard-guard-security' ); ?></h3>
				<p><?php esc_html_e( 'Enter one or more addresses separated by commas or new lines. Leaving the field empty uses the WordPress administration email.', 'hard-guard-security' ); ?></p>
				<h3><?php esc_html_e( 'Cooldown', 'hard-guard-security' ); ?></h3>
				<p><?php esc_html_e( 'Suppresses repeated notifications for the same event and source during the selected number of minutes. Set 0 only when every matching event must produce an email.', 'hard-guard-security' ); ?></p>
				<h3><?php esc_html_e( 'Available event criteria', 'hard-guard-security' ); ?></h3>
				<ul>
					<li><?php esc_html_e( 'Progressive lockout started.', 'hard-guard-security' ); ?></li>
					<li><?php esc_html_e( 'Blacklisted address blocked.', 'hard-guard-security' ); ?></li>
					<li><?php esc_html_e( 'Every failed login — potentially high email volume.', 'hard-guard-security' ); ?></li>
					<li><?php esc_html_e( 'Administrator signed in successfully.', 'hard-guard-security' ); ?></li>
					<li><?php esc_html_e( 'An administrator account was created or administrator privileges were granted to a user.', 'hard-guard-security' ); ?></li>
					<li><?php esc_html_e( '2FA failed or was blocked.', 'hard-guard-security' ); ?></li>
					<li><?php esc_html_e( 'A recovery code was used.', 'hard-guard-security' ); ?></li>
				</ul>
				<div class="wpguard-help-example"><strong><?php esc_html_e( 'Recommended alert example', 'hard-guard-security' ); ?></strong><pre><code><?php echo esc_html( __( 'Cooldown: 30 minutes
Enabled: lockout, blacklist, 2FA failure, recovery-code use
Disabled: every individual failed login', 'hard-guard-security' ) ); ?></code></pre></div>
				<h3><?php esc_html_e( 'WordPress wp_mail()', 'hard-guard-security' ); ?></h3>
				<p><?php esc_html_e( 'Uses the website’s existing WordPress mail configuration. Choose this when normal WordPress emails are already delivered reliably.', 'hard-guard-security' ); ?></p>
				<h3><?php esc_html_e( 'Custom SMTP', 'hard-guard-security' ); ?></h3>
				<p><?php esc_html_e( 'Uses the SMTP host only while Hard Guard Security sends its own alerts and email 2FA codes. It does not change mail delivery for other plugins.', 'hard-guard-security' ); ?></p>
				<p><strong><?php esc_html_e( 'From email', 'hard-guard-security' ); ?></strong> · <strong><?php esc_html_e( 'From name', 'hard-guard-security' ); ?></strong></p>
				<div class="wpguard-help-example"><strong><?php esc_html_e( 'Typical SMTP combinations', 'hard-guard-security' ); ?></strong><pre><code><?php echo esc_html( __( 'STARTTLS: port 587, encryption TLS
SMTPS:    port 465, encryption SSL
Plain:    port 25, encryption None (only when your provider requires it)', 'hard-guard-security' ) ); ?></code></pre><p><?php esc_html_e( 'Use the exact host, port, encryption, username, sender address, and password or app password supplied by your email provider. Then send a test email.', 'hard-guard-security' ); ?></p></div>
				<p><a href="<?php echo esc_url( $links['wordpress_wp_mail'] ); ?>" target="_blank" rel="noopener noreferrer"><?php esc_html_e( 'WordPress wp_mail() reference ↗', 'hard-guard-security' ); ?></a> · <a href="<?php echo esc_url( $links['wordpress_phpmailer'] ); ?>" target="_blank" rel="noopener noreferrer"><?php esc_html_e( 'WordPress PHPMailer configuration hook ↗', 'hard-guard-security' ); ?></a></p>
			</section>

			<section id="wpguard-help-hardening" class="wpguard-panel wpguard-help-section">
				<h2><?php esc_html_e( 'Data hiding', 'hard-guard-security' ); ?></h2>
				<div class="wpguard-help-grid">
					<div><h3><?php esc_html_e( 'Hide WordPress generator and discovery links', 'hard-guard-security' ); ?></h3><p><?php esc_html_e( 'Removes selected public metadata such as the generator, RSD, and Windows Live Writer discovery links. This reduces information disclosure but does not conceal WordPress completely.', 'hard-guard-security' ); ?></p></div>
					<div><h3><?php esc_html_e( 'Disable public RSS and Atom feeds', 'hard-guard-security' ); ?></h3><p><?php esc_html_e( 'Removes WordPress feed discovery links from the public page head and returns a 404 response for feed requests, including main, category, tag, author, search, post-comment, and other native feeds. Do not enable this if readers, podcast clients, or external integrations rely on feeds.', 'hard-guard-security' ); ?></p></div>
					<div><h3><?php esc_html_e( 'Remove asset version query strings', 'hard-guard-security' ); ?></h3><p><?php esc_html_e( 'Removes the ver query argument from public CSS and JavaScript URLs. This is mainly cosmetic and can make cache invalidation less predictable after updates.', 'hard-guard-security' ); ?></p></div>
					<div><h3><?php esc_html_e( 'Admin username check', 'hard-guard-security' ); ?></h3><p><?php esc_html_e( 'Performs a read-only check for an administrator account using the common default username “admin”. A unique username reduces one predictable input for automated login attempts, but it does not replace rate limiting, strong passwords, or two-factor authentication.', 'hard-guard-security' ); ?></p></div>
				</div>
				<p><a href="<?php echo esc_url( $links['wordpress_hardening'] ); ?>" target="_blank" rel="noopener noreferrer"><?php esc_html_e( 'Official WordPress hardening guide ↗', 'hard-guard-security' ); ?></a></p>
			</section>

			<section id="wpguard-help-uninstall" class="wpguard-panel wpguard-help-section">
				<h2><?php esc_html_e( 'Plugin uninstallation', 'hard-guard-security' ); ?></h2>
				<h3><?php esc_html_e( 'Delete data on uninstall', 'hard-guard-security' ); ?></h3>
				<p><?php esc_html_e( 'When enabled, uninstalling Hard Guard Security permanently removes all plugin settings, logs, transients, user metadata including 2FA, every plugin database table, and files stored in Scanner quarantine. On Multisite, the main-site setting applies to every site. Deactivation alone does not delete this data.', 'hard-guard-security' ); ?></p>
				<p><strong><?php esc_html_e( 'This cleanup is permanent and cannot be undone.', 'hard-guard-security' ); ?></strong></p>
			</section>

			<section id="wpguard-help-2fa" class="wpguard-panel wpguard-help-section">
				<h2><?php esc_html_e( 'Two-factor authentication (2FA)', 'hard-guard-security' ); ?></h2>
				<p><?php esc_html_e( 'Global 2FA support must be enabled first. Every user has an independent method, authenticator secret and recovery-code set, so one administrator can use email while another uses an authenticator application.', 'hard-guard-security' ); ?></p>
				<h3><?php esc_html_e( 'Settings', 'hard-guard-security' ); ?></h3>
				<ul>
					<li><strong><?php esc_html_e( 'Email code validity (minutes)', 'hard-guard-security' ); ?></strong>: <code>min=3, max=15, default=5</code></li>
					<li><strong><?php esc_html_e( 'Maximum challenge attempts', 'hard-guard-security' ); ?></strong>: <code>min=3, max=10, default=5</code></li>
					<li><strong><?php esc_html_e( 'Setup grace period (days)', 'hard-guard-security' ); ?></strong>: <code>min=0, max=30, default=7</code></li>
				</ul>
				<div class="wpguard-help-grid">
					<div><h3><?php esc_html_e( 'User management', 'hard-guard-security' ); ?></h3><p><?php esc_html_e( 'Administrators can review the 2FA status, selected method, recovery-code count and enforcement deadline for other administrators and required roles. Resetting another user’s 2FA requires the acting administrator’s current WordPress password.', 'hard-guard-security' ); ?></p></div>
					<div><h3><?php esc_html_e( 'Required roles and grace period', 'hard-guard-security' ); ?></h3><p><?php esc_html_e( 'Selected roles may be required to configure 2FA. Users without a method can sign in during the configured grace period and receive a persistent warning. After the deadline, new interactive logins are blocked until an administrator resets the setup period or 2FA is configured.', 'hard-guard-security' ); ?></p></div>
					<div><h3><?php esc_html_e( 'Unavailable method protection', 'hard-guard-security' ); ?></h3><p><?php esc_html_e( 'Disabling email or TOTP globally no longer lets users with that configured method bypass 2FA. They must use a remaining recovery code; if none remains, an administrator must reset 2FA or use the documented emergency bypass.', 'hard-guard-security' ); ?></p></div>
					<div><h3><?php esc_html_e( 'Personal setup page', 'hard-guard-security' ); ?></h3><p><?php esc_html_e( 'Administrators configure 2FA in Hard Guard Security → 2FA. Other roles can use Profile → Two-factor authentication when a role policy requires them to set up protection.', 'hard-guard-security' ); ?></p></div>
				</div>
				<h3><?php esc_html_e( 'Email 2FA', 'hard-guard-security' ); ?></h3>
				<p><?php esc_html_e( 'After a correct password, Hard Guard Security sends a six-digit code to the account email address. Configure and test mail delivery before enabling this method.', 'hard-guard-security' ); ?></p>
				<h3><?php esc_html_e( 'Authenticator application (TOTP)', 'hard-guard-security' ); ?></h3>
				<ol>
					<li><?php esc_html_e( 'Install a TOTP-compatible application.', 'hard-guard-security' ); ?> <a href="<?php echo esc_url( $links['google_auth_android'] ); ?>" target="_blank" rel="noopener noreferrer"><?php esc_html_e( 'Google Authenticator for Android ↗', 'hard-guard-security' ); ?></a> · <a href="<?php echo esc_url( $links['google_auth_ios'] ); ?>" target="_blank" rel="noopener noreferrer"><?php esc_html_e( 'Google Authenticator for iPhone ↗', 'hard-guard-security' ); ?></a></li>
					<li><?php esc_html_e( 'Open Hard Guard Security → 2FA, enter the current WordPress password, and choose Configure authenticator application.', 'hard-guard-security' ); ?></li>
					<li><?php esc_html_e( 'Scan the QR code. When scanning is unavailable, enter the displayed setup key manually.', 'hard-guard-security' ); ?></li>
					<li><?php esc_html_e( 'Enter the current six-digit app code to confirm that the account was added correctly.', 'hard-guard-security' ); ?></li>
				</ol>
				<p><strong><?php esc_html_e( 'Duplicate entry in Google Authenticator:', 'hard-guard-security' ); ?></strong> <?php esc_html_e( 'If the same 2FA account appears twice, first confirm that both entries generate the same code, then swipe the duplicate entry to the left and use the delete option.', 'hard-guard-security' ); ?></p>
				<h3><?php esc_html_e( 'Recovery codes', 'hard-guard-security' ); ?></h3>
				<p><?php esc_html_e( 'Ten single-use recovery codes are generated after 2FA setup. Store them in a password manager or another secure location outside the website. Generating a new set invalidates the old set.', 'hard-guard-security' ); ?></p>
				<div class="wpguard-help-example"><strong><?php esc_html_e( 'Login example', 'hard-guard-security' ); ?></strong><pre><code><?php echo esc_html( __( '1. Enter WordPress username and password.
2. Enter the six-digit app/email code or one unused recovery code.
3. The WordPress session is created only after successful 2FA.', 'hard-guard-security' ) ); ?></code></pre><p><?php esc_html_e( 'Role enforcement applies to interactive browser logins. REST API, XML-RPC and Application Password access are controlled separately; review the App Passwords and Tweaks Settings policies for accounts that use integrations.', 'hard-guard-security' ); ?></p></div>
				<p><a href="<?php echo esc_url( $links['wordpress_mfa'] ); ?>" target="_blank" rel="noopener noreferrer"><?php esc_html_e( 'WordPress multi-factor authentication guidance ↗', 'hard-guard-security' ); ?></a> · <a href="<?php echo esc_url( $links['google_auth_help'] ); ?>" target="_blank" rel="noopener noreferrer"><?php esc_html_e( 'Google Authenticator help ↗', 'hard-guard-security' ); ?></a></p>
			</section>


			<section id="wpguard-help-app-passwords" class="wpguard-panel wpguard-help-section">
				<h2><?php esc_html_e( 'Application Passwords', 'hard-guard-security' ); ?></h2>
				<p><?php esc_html_e( 'Application Passwords are separate, revocable credentials for REST API, XML-RPC, mobile applications, scripts, and other integrations. They are not the user’s normal WordPress password.', 'hard-guard-security' ); ?></p>
				<p><strong><?php esc_html_e( 'Important:', 'hard-guard-security' ); ?></strong> <?php esc_html_e( 'They authenticate outside the interactive wp-login.php screen, so login-page Turnstile and interactive 2FA are not displayed. Use a dedicated account with the minimum required role whenever possible.', 'hard-guard-security' ); ?></p>
				<div class="wpguard-help-grid">
					<div><h3><?php esc_html_e( 'Availability policy', 'hard-guard-security' ); ?></h3><p><?php esc_html_e( 'Allow all eligible users, allow only selected roles, disable selected roles, or disable Application Passwords for everyone. Existing credentials remain stored when blocked but cannot authenticate until the policy allows them again.', 'hard-guard-security' ); ?></p></div>
					<div><h3><?php esc_html_e( 'Central inventory', 'hard-guard-security' ); ?></h3><p><?php esc_html_e( 'Shows the user, application name, creation time, last-use time, the last client IP resolved by Hard Guard Security after an observed use, and whether the current policy allows the credential. The password hash and plaintext secret are never displayed.', 'hard-guard-security' ); ?></p></div>
					<div><h3><?php esc_html_e( 'Revocation', 'hard-guard-security' ); ?></h3><p><?php esc_html_e( 'Revoke one credential or every credential belonging to a user. Revocation is immediate and the connected application must be configured with a newly generated credential.', 'hard-guard-security' ); ?></p></div>
					<div><h3><?php esc_html_e( 'Security alerts', 'hard-guard-security' ); ?></h3><p><?php esc_html_e( 'Optional alerts cover creation, revocation, first use, use from a different recorded IP, and failed authentication. Global email notifications and mail delivery must also be enabled in Settings.', 'hard-guard-security' ); ?></p></div>
					<div><h3><?php esc_html_e( 'Inactive credentials', 'hard-guard-security' ); ?></h3><p><?php esc_html_e( 'The inventory can filter credentials never used or inactive for 30, 90, or 180 days. Optional automatic revocation can remove credentials inactive for 90, 180, or 365 days and is disabled by default.', 'hard-guard-security' ); ?></p></div>
					<div><h3><?php esc_html_e( 'Last-use data', 'hard-guard-security' ); ?></h3><p><?php esc_html_e( 'WordPress stores a last-use timestamp and IP address for each credential. Core updates this usage record at most once per day, so it is an audit aid rather than a per-request access log.', 'hard-guard-security' ); ?></p></div>
				</div>
				<div class="wpguard-help-example"><strong><?php esc_html_e( 'Recommended example', 'hard-guard-security' ); ?></strong><pre><code><?php echo esc_html( __( 'Policy: Disable for selected roles
Selected roles: administrator
Alerts: creation, revocation, first use, new IP
Automatic revocation: Disabled
Integration account: editor or custom least-privilege role', 'hard-guard-security' ) ); ?></code></pre></div>
				<p><a href="<?php echo esc_url( $app_passwords_url ); ?>"><?php esc_html_e( 'Open Application Passwords settings', 'hard-guard-security' ); ?></a> · <a href="<?php echo esc_url( $links['wordpress_app_passwords'] ); ?>" target="_blank" rel="noopener noreferrer"><?php esc_html_e( 'Official WordPress Application Passwords documentation ↗', 'hard-guard-security' ); ?></a></p>
			</section>

			<section id="wpguard-help-tweaks" class="wpguard-panel wpguard-help-section">
				<h2><?php esc_html_e( 'Tweaks Settings', 'hard-guard-security' ); ?></h2>
				<p><?php esc_html_e( 'These options harden file access and reduce public endpoint exposure. Apache and LiteSpeed rules are installed in a managed .htaccess block and checked by a loopback request. WordPress-level protections work on every supported server; Nginx server rules require the generated manual snippet.', 'hard-guard-security' ); ?></p>
				<div class="wpguard-help-grid">
					<div><h3><?php esc_html_e( 'Protect System Files', 'hard-guard-security' ); ?></h3><p><?php esc_html_e( 'Blocks public access to readme and license files, wp-config.php, .htaccess, installation files, wp-admin/includes, and selected internal PHP entry points.', 'hard-guard-security' ); ?></p></div>
					<div><h3><?php esc_html_e( 'Disable Directory Browsing', 'hard-guard-security' ); ?></h3><p><?php esc_html_e( 'Prevents the web server from automatically listing files when a directory contains no index file.', 'hard-guard-security' ); ?></p></div>
					<div><h3><?php esc_html_e( 'Disable File Editor', 'hard-guard-security' ); ?></h3><p><?php esc_html_e( 'Disables the built-in plugin and theme source editors. Normal updates remain available; edit files through SFTP, SSH, deployment tools, or the hosting file manager.', 'hard-guard-security' ); ?></p></div>
					<div><h3><?php esc_html_e( 'Block XML-RPC Access', 'hard-guard-security' ); ?></h3><p><?php esc_html_e( 'Blocks xmlrpc.php itself. Apache/LiteSpeed use .htaccess before PHP; all servers also return a PHP-level 403. Test Jetpack, mobile applications, remote publishing, pingbacks, and integrations before enabling.', 'hard-guard-security' ); ?></p></div>
					<div><h3><?php esc_html_e( 'Disable public REST Users API', 'hard-guard-security' ); ?></h3><p><?php esc_html_e( 'Removes and blocks anonymous /wp/v2/users routes while retaining authenticated REST access. This reduces public username and author-profile discovery without disabling the whole REST API.', 'hard-guard-security' ); ?></p></div>
					<div><h3><?php esc_html_e( 'Block User Enumeration', 'hard-guard-security' ); ?></h3><p><?php esc_html_e( 'Returns 404 for public author ID and author slug archives and removes the WordPress user sitemap. Public author archive pages will no longer work.', 'hard-guard-security' ); ?></p></div>
					<div><h3><?php esc_html_e( 'Disable PHP in Uploads', 'hard-guard-security' ); ?></h3><p><?php esc_html_e( 'Blocks direct web requests to PHP-like files in the uploads directory. This is usually the safest PHP execution rule to enable.', 'hard-guard-security' ); ?></p></div>
					<div><h3><?php esc_html_e( 'Disable PHP in Plugins', 'hard-guard-security' ); ?></h3><p><strong><?php esc_html_e( 'High risk.', 'hard-guard-security' ); ?></strong> <?php esc_html_e( 'Can break plugins that use direct PHP endpoints, callbacks, download handlers, or legacy integrations.', 'hard-guard-security' ); ?></p></div>
					<div><h3><?php esc_html_e( 'Disable PHP in Themes', 'hard-guard-security' ); ?></h3><p><strong><?php esc_html_e( 'High risk.', 'hard-guard-security' ); ?></strong> <?php esc_html_e( 'Can break legacy themes or integrations that directly request PHP files inside the theme directory.', 'hard-guard-security' ); ?></p></div>
					<div><h3><?php esc_html_e( 'Server Rules Integrity + Auto-Heal', 'hard-guard-security' ); ?></h3><p><?php esc_html_e( 'Once every 24 hours, compares only Hard Guard-managed .htaccess directives with the expected rules. If they were changed or removed, automatic repair is attempted only when safety probes can verify the result; foreign rules outside Hard Guard markers are never replaced.', 'hard-guard-security' ); ?></p></div>
					<div><h3><?php esc_html_e( 'Upload Directory Shield', 'hard-guard-security' ); ?></h3><p><?php esc_html_e( 'Adds a dedicated PHP-like execution deny block to uploads/.htaccess while preserving existing foreign content. The shield covers nested uploads folders and double extensions such as shell.php.jpg.', 'hard-guard-security' ); ?></p></div>
					<div><h3><?php esc_html_e( 'Suspicious .htaccess Scanner', 'hard-guard-security' ); ?></h3><p><?php esc_html_e( 'Performs a lightweight .htaccess-only scan once every 24 hours and also participates in manual malware scans. It reports dangerous execution directives but does not automatically delete foreign .htaccess files.', 'hard-guard-security' ); ?></p></div>
				</div>
				<div class="wpguard-help-example"><strong><?php esc_html_e( 'Recommended order', 'hard-guard-security' ); ?></strong><pre><code><?php echo esc_html( __( '1. Protect System Files
2. Disable Directory Browsing
3. Disable File Editor
4. Disable public REST Users API
5. Consider User Enumeration blocking only if author archives are not needed
6. Block XML-RPC only after testing integrations
7. Disable PHP in Uploads
8. Test the site
9. Consider plugin/theme PHP blocking only on staging', 'hard-guard-security' ) ); ?></code></pre></div>
				<p><?php esc_html_e( 'After each change, test login, checkout, payments, forms, downloads, webhooks, scheduled tasks, and any external integrations used by the site.', 'hard-guard-security' ); ?></p>
				<p><a href="<?php echo esc_url( $links['wordpress_wp_config'] ); ?>" target="_blank" rel="noopener noreferrer"><?php esc_html_e( 'WordPress wp-config.php guide ↗', 'hard-guard-security' ); ?></a> · <a href="<?php echo esc_url( $links['wordpress_xmlrpc'] ); ?>" target="_blank" rel="noopener noreferrer"><?php esc_html_e( 'XML-RPC behavior ↗', 'hard-guard-security' ); ?></a> · <a href="<?php echo esc_url( $links['wordpress_rest_users'] ); ?>" target="_blank" rel="noopener noreferrer"><?php esc_html_e( 'REST Users API ↗', 'hard-guard-security' ); ?></a> · <a href="<?php echo esc_url( $links['wordpress_nginx'] ); ?>" target="_blank" rel="noopener noreferrer"><?php esc_html_e( 'WordPress Nginx guidance ↗', 'hard-guard-security' ); ?></a></p>
			</section>


			<section id="wpguard-help-ssl" class="wpguard-panel wpguard-help-section">
				<h2><?php esc_html_e( 'SSL and HTTPS', 'hard-guard-security' ); ?></h2>
				<div class="wpguard-help-grid">
					<div><h3><?php esc_html_e( 'Redirect method', 'hard-guard-security' ); ?></h3><p><?php esc_html_e( 'No redirect leaves HTTPS enforcement to the hosting platform or CDN. PHP redirect is proxy-aware and works across common servers. The .htaccess method is active only on Apache/LiteSpeed and can create an infinite loop when TLS terminates at a proxy that sends HTTP to the origin. Nginx ignores .htaccess.', 'hard-guard-security' ); ?></p></div>
					<div><h3><?php esc_html_e( 'Mixed Content Scan', 'hard-guard-security' ); ?></h3><p><?php esc_html_e( 'Quick scan searches posts, metadata, and options. Deep scan crawls rendered public pages. Results distinguish insecure resources from ordinary HTTP hyperlinks and show source, type, scope, and URL.', 'hard-guard-security' ); ?></p></div>
					<div><h3><?php esc_html_e( 'Certificate Health Check', 'hard-guard-security' ); ?></h3><p><?php esc_html_e( 'Checks the live certificate trust chain, hostname coverage, issuer, start and expiry dates, remaining days, TLS protocol, cipher, and www/non-www coverage. Outbound TLS connections must be allowed by the host.', 'hard-guard-security' ); ?></p></div>
					<div><h3><?php esc_html_e( 'Security Headers Scan', 'hard-guard-security' ); ?></h3><p><?php esc_html_e( 'Fetches the public HTTPS response and evaluates HSTS, nosniff, Referrer-Policy, frame protection, CSP, Permissions-Policy, X-Powered-By disclosure, and legacy XSS-filter behavior. It also checks the first HTTP redirect response.', 'hard-guard-security' ); ?></p></div>
					<div><h3><?php esc_html_e( 'Fix local mixed content', 'hard-guard-security' ); ?></h3><p><?php esc_html_e( 'Rewrites only resources using this site’s own hostname in generated output. It does not permanently edit the database and does not blindly upgrade third-party URLs.', 'hard-guard-security' ); ?></p></div>
					<div><h3><?php esc_html_e( 'Upgrade insecure requests', 'hard-guard-security' ); ?></h3><p><?php esc_html_e( 'The CSP directive asks the browser to upgrade insecure resources. Test carefully because an external HTTP-only image, script, font, or iframe will fail.', 'hard-guard-security' ); ?></p></div>
					<div><h3><?php esc_html_e( 'HSTS', 'hard-guard-security' ); ?></h3><p><?php esc_html_e( 'After receiving HSTS over HTTPS, a browser remembers to use HTTPS. Start with 5 minutes and increase gradually only after the site, subdomains, mail, APIs, and control panels have been audited.', 'hard-guard-security' ); ?></p></div>
					<div><h3><?php esc_html_e( 'Security headers', 'hard-guard-security' ); ?></h3><p><?php esc_html_e( 'nosniff reduces MIME confusion, Referrer-Policy limits URL disclosure, and frame protection reduces clickjacking. The live scan validates header values and distinguishes a full content-restricting CSP from the limited upgrade-insecure-requests directive. PHP headers cover only responses that reach WordPress, while the live scan also sees headers added by hosting or a CDN.', 'hard-guard-security' ); ?></p><ul><li><?php esc_html_e( 'Prevent MIME sniffing', 'hard-guard-security' ); ?></li><li><?php esc_html_e( 'Set Referrer-Policy', 'hard-guard-security' ); ?></li><li><?php esc_html_e( 'Clickjacking protection', 'hard-guard-security' ); ?>: <code>SAMEORIGIN</code> / <code>DENY</code></li><li><?php esc_html_e( 'Remove X-Powered-By', 'hard-guard-security' ); ?></li></ul></div>
					<div><h3><?php esc_html_e( 'Permissions-Policy', 'hard-guard-security' ); ?></h3><p><?php esc_html_e( 'Configure camera, microphone, geolocation, and payment access independently. Use browser defaults for features required by the site, and test checkout, embedded content, video calls, maps, and location-based forms after every change.', 'hard-guard-security' ); ?></p></div>
				</div>
				<div class="wpguard-help-example"><strong><?php esc_html_e( 'Safe rollout example', 'hard-guard-security' ); ?></strong><pre><code><?php echo esc_html( __( '1. Run Certificate Health Check.
2. Open the HTTPS site and test login, checkout, forms and REST API.
3. Choose PHP redirect, or .htaccess only on direct Apache/LiteSpeed hosting.
4. Run both Mixed Content scans and repair reported resources.
5. Enable nosniff and Referrer-Policy, then run Security Headers Scan.
6. Configure Permissions-Policy only for features whose requirements are known.
7. Enable HSTS with max-age=300 and increase gradually.
8. Use includeSubDomains/preload only after auditing every subdomain.', 'hard-guard-security' ) ); ?></code></pre></div>
				<p><?php esc_html_e( 'Scanner can run manually or automatically on a configurable day interval, and its latest results are stored locally in WordPress. A scan can be incomplete when loopback requests, outbound connections, DNS, OpenSSL, or remote access are restricted by the hosting provider.', 'hard-guard-security' ); ?></p>
				<p><?php esc_html_e( 'Hard Guard Security does not send Expect-CT or X-XSS-Protection because these headers are obsolete. The live scan accepts an absent X-XSS-Protection header or a value of 0 and warns about other or conflicting values. Existing manually configured server or CDN headers are not changed.', 'hard-guard-security' ); ?></p>
				<p><a href="<?php echo esc_url( $links['wordpress_https'] ); ?>" target="_blank" rel="noopener noreferrer"><?php esc_html_e( 'WordPress HTTPS guidance ↗', 'hard-guard-security' ); ?></a> · <a href="<?php echo esc_url( $links['mdn_hsts'] ); ?>" target="_blank" rel="noopener noreferrer"><?php esc_html_e( 'HSTS reference ↗', 'hard-guard-security' ); ?></a> · <a href="<?php echo esc_url( $links['hsts_preload'] ); ?>" target="_blank" rel="noopener noreferrer"><?php esc_html_e( 'HSTS preload service ↗', 'hard-guard-security' ); ?></a></p>
			</section>

			<section id="wpguard-help-antispam" class="wpguard-panel wpguard-help-section">
				<h2><?php esc_html_e( 'Antispam', 'hard-guard-security' ); ?></h2>
				<p><?php esc_html_e( 'Hard Guard Security Antispam protects native WordPress comments, WooCommerce reviews that use the comment system, native user registration, and—when enabled—the classic WooCommerce My Account registration and lost-password request forms. It combines a honeypot, signed timing token, JavaScript confirmation, per-IP rate limits, link and phrase rules, local history, email-domain rules, optional country scoring, and heuristic language detection. WooCommerce checkout and Store API account creation are intentionally not intercepted.', 'hard-guard-security' ); ?></p>
				<h3><?php esc_html_e( 'Disable comments completely', 'hard-guard-security' ); ?></h3>
				<p><?php esc_html_e( 'Use this independent switch when the site should not use comments at all. Hard Guard Security closes comments and pings, blocks native and REST submissions, hides existing comments and comment feeds on the public site, removes comment controls and comment-management screens from the panel, and disables WooCommerce product reviews. It does not delete any existing comment records; turning the switch off restores them.', 'hard-guard-security' ); ?></p>
				<div class="wpguard-help-example"><strong><?php esc_html_e( 'Recommended first setup', 'hard-guard-security' ); ?></strong><pre><code><?php echo esc_html( __( 'Enable comments and registration
Optionally enable WooCommerce My Account registration and lost-password protection
Honeypot: enabled
JavaScript token: enabled
Math CAPTCHA: Only for suspicious visitors
Minimum time: 3 seconds
Comment limit: 3 per 10 minutes
Registration limit: 2 per 60 minutes
Password reset limit: 5 per 60 minutes
Thresholds: 30 / 60 / 100
Country mode: Disabled or risk-score only', 'hard-guard-security' ) ); ?></code></pre></div>
				<h3><?php esc_html_e( 'Settings', 'hard-guard-security' ); ?></h3>
				<div class="wpguard-help-grid">
					<div><h4><?php esc_html_e( 'Minimum form completion time (seconds)', 'hard-guard-security' ); ?></h4><p><code>min=0, max=30, default=3</code></p></div>
					<div><h4><?php esc_html_e( 'Maximum links in a comment', 'hard-guard-security' ); ?></h4><p><code>min=0, max=50, default=3</code></p></div>
					<div><h4><?php esc_html_e( 'Blocked phrases and wildcard patterns — one per line', 'hard-guard-security' ); ?></h4><p><?php esc_html_e( 'Use plain text or * as a wildcard, for example “cheap * pills”. Lines beginning with # are treated as comments. Arbitrary regular expressions are intentionally not executed.', 'hard-guard-security' ); ?></p></div>
					<div><h4><?php esc_html_e( 'Trusted email domains', 'hard-guard-security' ); ?> · <?php esc_html_e( 'Blocked email domains', 'hard-guard-security' ); ?> · <?php esc_html_e( 'Disposable email domains', 'hard-guard-security' ); ?></h4><p><code>example.com</code></p></div>
					<div><h4><?php esc_html_e( 'Store a short content excerpt in the local quarantine', 'hard-guard-security' ); ?></h4><p><code>default=enabled</code></p></div>
					<div><h4><?php esc_html_e( 'Send an alert when an unusual spam wave is detected', 'hard-guard-security' ); ?></h4><p><?php esc_html_e( 'Outbreak threshold — incidents per hour', 'hard-guard-security' ); ?>: <code>min=10, max=10000, default=100</code></p></div>
				</div>
				<h3><?php esc_html_e( 'Country filtering', 'hard-guard-security' ); ?></h3>
				<p><?php esc_html_e( 'The safest mode is to add risk points rather than block a whole country. Country detection uses the country.is API. Unknown countries are not blocked when the API is unavailable.', 'hard-guard-security' ); ?></p>
				<p><strong><?php esc_html_e( 'Country filtering applies only to protected comments, registrations, and WooCommerce lost-password requests. It does not block visiting, browsing, or checkout.', 'hard-guard-security' ); ?></strong></p>
				<p><a href="<?php echo esc_url( $links['iso_country_codes'] ); ?>" target="_blank" rel="noopener noreferrer"><?php esc_html_e( 'ISO 3166-1 alpha-2 country code list ↗', 'hard-guard-security' ); ?></a> <?php esc_html_e( 'Examples: PL = Poland, DE = Germany, US = United States.', 'hard-guard-security' ); ?></p>
				<h3><?php esc_html_e( 'Quarantine and false positives', 'hard-guard-security' ); ?></h3>
				<p><?php esc_html_e( 'Every flagged incident records its score and reasons. Marking an item as Not spam removes it from local reputation; when it is a native comment, Hard Guard Security also approves the existing comment. Review the quarantine before making thresholds stricter.', 'hard-guard-security' ); ?></p>
				<h3><?php esc_html_e( 'Privacy and limitations', 'hard-guard-security' ); ?></h3>
				<p><?php esc_html_e( 'The module does not send content to an external antispam API. Email addresses are hashed in the Hard Guard Security table, although native WordPress comments retain their normal comment data. WooCommerce support uses dedicated classic My Account hooks; generic third-party form interception, checkout interception, and Store API interception are not included because dedicated integrations are safer.', 'hard-guard-security' ); ?></p>
			</section>

			<section id="wpguard-help-scanner" class="wpguard-panel wpguard-help-section">
				<h2><?php esc_html_e( 'Scanner', 'hard-guard-security' ); ?></h2>
				<p><?php esc_html_e( 'Hard Guard Security Scanner performs local file analysis manually or on an automatic schedule. It does not execute inspected code and does not upload file contents to an external scanning service. No ClamAV integration is included.', 'hard-guard-security' ); ?></p>
				<h3><?php esc_html_e( 'Settings', 'hard-guard-security' ); ?></h3>
				<ul>
					<li><strong><?php esc_html_e( 'Scan mode', 'hard-guard-security' ); ?></strong>: <?php esc_html_e( 'MANUAL keeps scheduling disabled. AUTOMATIC runs a Full Scan at the configured day interval through WordPress cron.', 'hard-guard-security' ); ?></li>
					<li><strong><?php esc_html_e( 'Automatic scan interval (days)', 'hard-guard-security' ); ?></strong>: <code>min=1, max=365, default=7</code></li>
					<li><strong><?php esc_html_e( 'Maximum file size for content analysis (MB)', 'hard-guard-security' ); ?></strong>: <code>min=1, max=50, default=5</code>. <?php esc_html_e( 'Content signatures are skipped for files above this limit. Strong path-based indicators such as PHP in uploads and double extensions are still checked.', 'hard-guard-security' ); ?></li>
					<li><strong><?php esc_html_e( 'Quick Scan recent-file period (days)', 'hard-guard-security' ); ?></strong>: <code>min=1, max=365, default=30</code></li>
					<li><strong><?php esc_html_e( 'Send an email after a completed scan reaches the selected severity', 'hard-guard-security' ); ?></strong>: <?php esc_html_e( 'High or Critical', 'hard-guard-security' ); ?> / <?php esc_html_e( 'Critical only', 'hard-guard-security' ); ?></li>
				</ul>
				<p class="description"><?php esc_html_e( 'Scanner alerts use the existing Hard Guard Security email/SMTP configuration and require Email notifications to be enabled in Settings.', 'hard-guard-security' ); ?></p>
				<div class="wpguard-help-grid">
					<div><h3><?php esc_html_e( 'Quick Scan', 'hard-guard-security' ); ?></h3><p><?php esc_html_e( 'Checks high-confidence indicators: executable files in uploads, double extensions, PHP hidden in static files, unexpected executable additions to WordPress core directories, and dangerous code-execution chains. It does not report routine checksum or permission differences.', 'hard-guard-security' ); ?></p></div>
					<div><h3><?php esc_html_e( 'Full Scan', 'hard-guard-security' ); ?></h3><p><?php esc_html_e( 'Indexes the full WordPress installation, including custom, commercial, and must-use code. It can consume substantial CPU and disk I/O and should be run outside peak traffic hours.', 'hard-guard-security' ); ?></p></div>
					<div><h3><?php esc_html_e( 'Live progress', 'hard-guard-security' ); ?></h3><p><?php esc_html_e( 'The progress bar runs from 0% to 100% and displays the current preparation stage, number of checked files, findings count, and the path of the file currently being inspected. Manual scans use small AJAX batches; automatic scans use bounded WP-Cron batches and continue through scheduled step events.', 'hard-guard-security' ); ?></p></div>
					<div><h3><?php esc_html_e( 'Risk scoring', 'hard-guard-security' ); ?></h3><p><?php esc_html_e( 'A single function such as base64_decode(), eval(), exec(), file_get_contents() or create_function() is not reported by itself. Scanner reports stronger combinations such as decoded data executed by eval(), request-controlled system commands, request-controlled includes, PHP in uploads, hidden PHP in static files, and executable files unexpectedly added to core directories.', 'hard-guard-security' ); ?></p></div>
					<div><h3><?php esc_html_e( 'Selecting and reviewing findings', 'hard-guard-security' ); ?></h3><p><?php esc_html_e( 'Select one or more open findings with the checkboxes, or use the checkbox in the table header to select all open findings on the current page. The action panel then lets you mark the current results as false alarms, move the selected files to quarantine, or ignore their exact current hashes in future scans.', 'hard-guard-security' ); ?></p></div>
					<div><h3><?php esc_html_e( 'False alarm versus ignored hash', 'hard-guard-security' ); ?></h3><p><?php esc_html_e( 'Mark as false alarm changes only the selected result in the current scan; the file can be reported again later. Ignore exact file version stores the current SHA-256 hash, so the unchanged file is skipped in later scans, while any modification creates a different hash and is detected again.', 'hard-guard-security' ); ?></p></div>
					<div><h3><?php esc_html_e( 'Quarantine and restore', 'hard-guard-security' ); ?></h3><p><?php esc_html_e( 'Quarantine requires the current administrator password once for the selected batch, renames each successfully moved file to a non-executable form, and records its original location. Hard Guard Security does not automatically quarantine or delete findings. It prefers a private directory outside WordPress; on Nginx or an unknown server, define WPGUARD_QUARANTINE_DIR outside the public web root if no safe directory can be created. Moving a legitimate file can break the site, so create a backup first.', 'hard-guard-security' ); ?></p></div>
					<div><h3><?php esc_html_e( 'Clearing results', 'hard-guard-security' ); ?></h3><p><?php esc_html_e( 'Clear this scan results removes findings and temporary indexed-file rows while keeping the scan summary in history. Clear all results and scan history removes all scan records. Neither action deletes quarantined files nor the exact-SHA-256 ignore list.', 'hard-guard-security' ); ?></p></div>
				</div>
				<div class="wpguard-help-example"><strong><?php esc_html_e( 'Recommended use', 'hard-guard-security' ); ?></strong><pre><code><?php echo esc_html( __( '1. Create a complete backup.
2. Run Quick Scan and review High or Critical findings.
3. Use Tools → File Integrity separately when you need Core checksum diagnostics.
4. Run Full Scan outside peak traffic hours.
5. Inspect every High or Critical result before taking action.
6. Select one or more reviewed findings and choose false alarm, ignore exact version, or quarantine.
7. Quarantine only after confirming the file is not required.
8. Export the JSON report for a developer or security specialist.', 'hard-guard-security' ) ); ?></code></pre></div>
				<p><?php esc_html_e( 'Scanner does not classify modified or missing Core/plugin checksums as malware. The official Core list is used only to distinguish expected core filenames from an unexpected executable addition. Use Tools → File Integrity for modified and missing WordPress Core files.', 'hard-guard-security' ); ?></p>
				<p><strong><?php esc_html_e( 'A clean result does not guarantee that the website is free of malware.', 'hard-guard-security' ); ?></strong> <?php esc_html_e( 'Obfuscated, novel, database-only, memory-resident, or externally injected threats may not be detected. Treat the scanner as one diagnostic layer, not a replacement for backups, updates, server monitoring, and an independent incident response review.', 'hard-guard-security' ); ?></p>
				<p><a href="<?php echo esc_url( $links['wordpress_checksums'] ); ?>" target="_blank" rel="noopener noreferrer"><?php esc_html_e( 'WordPress Core checksum reference ↗', 'hard-guard-security' ); ?></a></p>
			</section>

			<section id="wpguard-help-logs" class="wpguard-panel wpguard-help-section">
				<h2><?php esc_html_e( 'Audit Log', 'hard-guard-security' ); ?></h2>
				<p><?php esc_html_e( 'Audit Log records security and administrative activity so you can reconstruct what happened, who performed an action, what was affected, where the request came from, and whether it succeeded.', 'hard-guard-security' ); ?></p>
				<p><strong><?php esc_html_e( 'Audit Log is an investigation and accountability tool, not an immutable external archive.', 'hard-guard-security' ); ?></strong> <?php esc_html_e( 'A WordPress or database administrator can still change data stored in the same database. Export important evidence or forward it to an external system when stronger tamper resistance is required.', 'hard-guard-security' ); ?></p>

				<div class="wpguard-help-grid">
					<div><h3><?php esc_html_e( 'Overview', 'hard-guard-security' ); ?></h3><p><?php esc_html_e( 'Shows Critical and High events from the last 24 hours, failed or blocked activity, administrator changes, total stored events, the configured event limit, pending legacy migration, active IP addresses, and the latest high-risk entries.', 'hard-guard-security' ); ?></p></div>
					<div><h3><?php esc_html_e( 'Logins & IP blocks', 'hard-guard-security' ); ?></h3><p><?php esc_html_e( 'Shows failed-login and lockout statistics for 24 hours, 7 days, or 30 days, including unique blocked IP addresses, current active lockouts, a trend chart, and the most active suspicious IP addresses.', 'hard-guard-security' ); ?></p></div>
					<div><h3><?php esc_html_e( 'Events', 'hard-guard-security' ); ?></h3><p><?php esc_html_e( 'Displays the chronological event table. Filter by date, risk level, user, IP address, source, category, result, or search for a plugin, user, event, message, or object.', 'hard-guard-security' ); ?></p></div>
					<div><h3><?php esc_html_e( 'Alert Rules', 'hard-guard-security' ); ?></h3><p><?php esc_html_e( 'Creates email alerts for selected event types or categories. Rules can use a minimum severity, result, threshold, time window, grouping key, cooldown, and custom recipients.', 'hard-guard-security' ); ?></p></div>
					<div><h3><?php esc_html_e( 'Retention', 'hard-guard-security' ); ?></h3><p><?php esc_html_e( 'Controls how long each severity is kept and the maximum number of normalized events. Old records are removed automatically in batches.', 'hard-guard-security' ); ?></p></div>
					<div><h3><?php esc_html_e( 'Export', 'hard-guard-security' ); ?></h3><p><?php esc_html_e( 'Exports the currently selected event range and filters as CSV or JSON. Export access is controlled separately from viewing the log.', 'hard-guard-security' ); ?></p></div>
					<div><h3><?php esc_html_e( 'Settings', 'hard-guard-security' ); ?></h3><p><?php esc_html_e( 'Controls WordPress activity tracking, content and comment events, security-setting changes, displayed time zone, events per page, and IP masking during export.', 'hard-guard-security' ); ?></p></div>
				</div>

				<h3><?php esc_html_e( 'Events table and event details', 'hard-guard-security' ); ?></h3>
				<p><?php esc_html_e( 'The main columns are Time, Level, Event, User, IP, Object, and Result. Select an event row to open its full details without leaving the table.', 'hard-guard-security' ); ?></p>
				<ul>
					<li><?php esc_html_e( 'Summary contains the Event ID, UUID, UTC timestamp, category, action, and result.', 'hard-guard-security' ); ?></li>
					<li><?php esc_html_e( 'Actor and target identifies the acting user, role, user ID, request source, client IP, and affected object.', 'hard-guard-security' ); ?></li>
					<li><?php esc_html_e( 'Technical details contains the HTTP method, sanitized request path, Request ID, message, and additional context.', 'hard-guard-security' ); ?></li>
					<li><?php esc_html_e( 'Request ID connects multiple events created during the same request. Use Show related events from this request to review the complete sequence.', 'hard-guard-security' ); ?></li>
				</ul>
				<p class="description"><?php esc_html_e( 'The request path is stored without its query string. Passwords, secrets, tokens, nonces, cookies, authorization values, API keys, and recovery codes are removed from structured context before storage.', 'hard-guard-security' ); ?></p>

				<h3><?php esc_html_e( 'Recorded event categories', 'hard-guard-security' ); ?></h3>
				<div class="wpguard-help-grid">
					<div><h4><?php esc_html_e( 'Authentication', 'hard-guard-security' ); ?></h4><p><?php esc_html_e( 'Successful and failed logins, logout, lockouts, blacklist blocks, manual unlocks, 2FA success and failure, recovery-code use, 2FA reset, custom login URL changes, and Application Password activity.', 'hard-guard-security' ); ?></p></div>
					<div><h4><?php esc_html_e( 'Users', 'hard-guard-security' ); ?></h4><p><?php esc_html_e( 'Account creation and deletion, role changes, administrator privileges, email and password changes, profile changes, session resets, and Multisite membership changes.', 'hard-guard-security' ); ?></p></div>
					<div><h4><?php esc_html_e( 'Software', 'hard-guard-security' ); ?></h4><p><?php esc_html_e( 'Plugin and theme installation, activation, deactivation, update, deletion, active theme changes, WordPress Core updates, failed updates, and automatic update failures.', 'hard-guard-security' ); ?></p></div>
					<div><h4><?php esc_html_e( 'Content', 'hard-guard-security' ); ?></h4><p><?php esc_html_e( 'Creation, update, publication, trash, restore, and permanent deletion of posts, pages, and custom post types. Autosaves, revisions, and selected internal WordPress post types are excluded.', 'hard-guard-security' ); ?></p></div>
					<div><h4><?php esc_html_e( 'Settings and audit administration', 'hard-guard-security' ); ?></h4><p><?php esc_html_e( 'Security-relevant WordPress settings, Hard Guard Security configuration, Audit Log settings, alert rules, retention, exports, and log deletion.', 'hard-guard-security' ); ?></p></div>
					<div><h4><?php esc_html_e( 'Other Hard Guard Security modules', 'hard-guard-security' ); ?></h4><p><?php esc_html_e( 'Scanner, quarantine, file integrity, Antispam, notifications, SSL diagnostics, and other security-module events continue to use the same normalized Audit Log.', 'hard-guard-security' ); ?></p></div>
				</div>
				<p><?php esc_html_e( 'Comment activity is available but disabled by default because busy sites can generate many records. Enable it only when moderation history is important.', 'hard-guard-security' ); ?></p>

				<h3><?php esc_html_e( 'Risk levels and results', 'hard-guard-security' ); ?></h3>
				<div class="wpguard-help-grid">
					<div><h4><?php esc_html_e( 'Risk levels', 'hard-guard-security' ); ?></h4><ul>
						<li><strong><?php esc_html_e( 'Critical', 'hard-guard-security' ); ?>:</strong> <?php esc_html_e( 'an action that may immediately affect administrative control, evidence, or essential protection.', 'hard-guard-security' ); ?></li>
						<li><strong><?php esc_html_e( 'High', 'hard-guard-security' ); ?>:</strong> <?php esc_html_e( 'a significant security or software change that should be reviewed promptly.', 'hard-guard-security' ); ?></li>
						<li><strong><?php esc_html_e( 'Medium', 'hard-guard-security' ); ?>:</strong> <?php esc_html_e( 'an important account, content, configuration, or authentication event.', 'hard-guard-security' ); ?></li>
						<li><strong><?php esc_html_e( 'Low', 'hard-guard-security' ); ?>:</strong> <?php esc_html_e( 'a lower-risk change useful for investigation and accountability.', 'hard-guard-security' ); ?></li>
						<li><strong><?php esc_html_e( 'Info', 'hard-guard-security' ); ?>:</strong> <?php esc_html_e( 'routine activity that provides context.', 'hard-guard-security' ); ?></li>
					</ul></div>
					<div><h4><?php esc_html_e( 'Results', 'hard-guard-security' ); ?></h4><ul>
						<li><strong><?php esc_html_e( 'Success', 'hard-guard-security' ); ?>:</strong> <?php esc_html_e( 'the requested action completed.', 'hard-guard-security' ); ?></li>
						<li><strong><?php esc_html_e( 'Failed', 'hard-guard-security' ); ?>:</strong> <?php esc_html_e( 'the action was attempted but did not complete.', 'hard-guard-security' ); ?></li>
						<li><strong><?php esc_html_e( 'Blocked', 'hard-guard-security' ); ?>:</strong> <?php esc_html_e( 'a security control stopped the request.', 'hard-guard-security' ); ?></li>
						<li><strong><?php esc_html_e( 'Denied', 'hard-guard-security' ); ?>:</strong> <?php esc_html_e( 'permission or policy refused the action.', 'hard-guard-security' ); ?></li>
						<li><strong><?php esc_html_e( 'Partial', 'hard-guard-security' ); ?>:</strong> <?php esc_html_e( 'only part of a multi-item action completed.', 'hard-guard-security' ); ?></li>
						<li><strong><?php esc_html_e( 'Cancelled', 'hard-guard-security' ); ?>:</strong> <?php esc_html_e( 'the action was stopped before completion.', 'hard-guard-security' ); ?></li>
						<li><strong><?php esc_html_e( 'Unknown', 'hard-guard-security' ); ?>:</strong> <?php esc_html_e( 'the outcome could not be determined reliably.', 'hard-guard-security' ); ?></li>
					</ul></div>
				</div>

				<h3><?php esc_html_e( 'How Alert Rules work', 'hard-guard-security' ); ?></h3>
				<p><?php esc_html_e( 'A rule is evaluated after a new normalized event is stored. The event must match the selected event type, category, result, and minimum severity. Empty event type, category, or result fields act as wildcards.', 'hard-guard-security' ); ?></p>
				<ul>
					<li><?php esc_html_e( 'Threshold is the number of matching events required inside the configured time window.', 'hard-guard-security' ); ?></li>
					<li><?php esc_html_e( 'Group by separates the threshold by IP address, actor, object, or combines all matching events.', 'hard-guard-security' ); ?></li>
					<li><?php esc_html_e( 'Cooldown prevents the same rule and group from repeatedly sending email for the configured number of minutes.', 'hard-guard-security' ); ?></li>
					<li><?php esc_html_e( 'When recipients are empty, Hard Guard Security uses the addresses configured for security notifications.', 'hard-guard-security' ); ?></li>
				</ul>
				<div class="wpguard-help-example"><strong><?php esc_html_e( 'Repeated failed-login example', 'hard-guard-security' ); ?></strong><pre><code><?php echo esc_html( __( 'Event type: login_failed
Minimum severity: Medium
Result: Failed
Threshold: 5
Window: 10 minutes
Group by: IP address
Cooldown: 30 minutes', 'hard-guard-security' ) ); ?></code></pre><p><?php esc_html_e( 'This rule sends an email after five matching failures from the same IP within ten minutes, then suppresses another email for that rule and IP for thirty minutes.', 'hard-guard-security' ); ?></p></div>

				<h3><?php esc_html_e( 'Retention and secure deletion', 'hard-guard-security' ); ?></h3>
				<p><?php esc_html_e( 'Default retention is 365 days for Critical, 180 for High, 90 for Medium, and 30 for Low and Info. Cleanup runs automatically and deletes normalized events in batches of up to 5,000 records. The maximum-event limit removes the oldest normalized events after the configured cap is exceeded.', 'hard-guard-security' ); ?></p>
				<ul>
					<li><strong><?php esc_html_e( 'Maximum stored events', 'hard-guard-security' ); ?></strong>: <code>min=1000, max=1000000, default=100000</code></li>
					<li><strong><?php esc_html_e( 'Displayed time zone', 'hard-guard-security' ); ?></strong>: <?php esc_html_e( 'Site time zone', 'hard-guard-security' ); ?> / <code>UTC</code></li>
					<li><strong><?php esc_html_e( 'Events per page', 'hard-guard-security' ); ?></strong>: <code>25, 50, 100, 200</code></li>
				</ul>
				<p><?php esc_html_e( 'Legacy records awaiting migration are not deleted by the new severity-based cleanup. They continue to use the older general retention setting until migrated.', 'hard-guard-security' ); ?></p>
				<p><strong><?php esc_html_e( 'Deleting all events is permanent.', 'hard-guard-security' ); ?></strong> <?php esc_html_e( 'The user must have the delete capability, enter the current account password, and type DELETE. Hard Guard Security then creates a new Critical event recording who performed the purge and how many records were removed.', 'hard-guard-security' ); ?></p>

				<h3><?php esc_html_e( 'Export and privacy', 'hard-guard-security' ); ?></h3>
				<p><?php esc_html_e( 'CSV and JSON exports use the selected date, severity, actor, IP, source, category, result, and search filters. Large exports are read in batches to reduce memory use.', 'hard-guard-security' ); ?></p>
				<ul>
					<li><?php esc_html_e( 'CSV values that could be interpreted as spreadsheet formulas are prefixed safely.', 'hard-guard-security' ); ?></li>
					<li><?php esc_html_e( 'Optional IP masking replaces the last IPv4 octet or shortens IPv6 addresses in the exported file only.', 'hard-guard-security' ); ?></li>
					<li><?php esc_html_e( 'Performing an export creates a separate Audit Log event, but that new export event is not inserted into the file currently being generated.', 'hard-guard-security' ); ?></li>
				</ul>

				<h3><?php esc_html_e( 'Settings, permissions, and Multisite', 'hard-guard-security' ); ?></h3>
				<h4><?php esc_html_e( 'How Audit Log settings work', 'hard-guard-security' ); ?></h4>
				<p><?php esc_html_e( 'The first four checkboxes are hierarchical. Track WordPress activity is the master switch for content, comments, and security-setting tracking. IP masking is independent and affects exported files only.', 'hard-guard-security' ); ?></p>
				<div class="wpguard-help-grid">
					<div><h4><?php esc_html_e( 'Track WordPress activity in addition to Hard Guard Security security events', 'hard-guard-security' ); ?></h4><p><?php esc_html_e( 'Enables additional WordPress hooks for logout and session resets, users and roles, plugins, themes, WordPress Core updates, Multisite membership, and the three optional categories below. Turning it off does not disable security events produced directly by Hard Guard Security, including failed logins, IP lockouts, 2FA, Application Passwords, Scanner, quarantine, and other protection-module events. The content, comment, and setting options below have no effect while this master switch is off.', 'hard-guard-security' ); ?></p></div>
					<div><h4><?php esc_html_e( 'Record posts, pages and custom post types', 'hard-guard-security' ); ?></h4><p><?php esc_html_e( 'Records creation, publication, update, trashing, restoration, and permanent deletion of posts, pages, and custom post types. This can include products, courses, events, forms, and other content created by plugins. Autosaves, revisions, navigation menu items, custom CSS, Customizer changesets, oEmbed cache, and privacy requests are excluded. The log stores the item ID, title, type, status, and changed field names; it does not store the full content or the value of a post password.', 'hard-guard-security' ); ?></p></div>
					<div><h4><?php esc_html_e( 'Record comment creation, moderation and deletion', 'hard-guard-security' ); ?></h4><p><?php esc_html_e( 'Records comment creation, status changes such as approval, spam, or trash, and deletion. The log stores the comment ID, author name, related post ID, and old and new status. Comment text, author email, and author URL are not stored. This option is disabled by default because spam or busy discussions can generate many events.', 'hard-guard-security' ); ?></p></div>
					<div><h4><?php esc_html_e( 'Record security-relevant WordPress and Hard Guard Security settings', 'hard-guard-security' ); ?></h4><p><?php esc_html_e( 'Records changes to selected security-relevant WordPress options: administrator email, public registration, default user role, site URLs, permalinks, search-engine visibility, default comment status, active plugins, active theme, and automatic update lists. For Hard Guard Security settings, only changed setting names are recorded, and keys containing password or secret are excluded. The entire wp_options table is not monitored.', 'hard-guard-security' ); ?></p></div>
					<div><h4><?php esc_html_e( 'Mask the last part of IP addresses in exports', 'hard-guard-security' ); ?></h4><p><?php esc_html_e( 'Changes exported CSV and JSON files only. Stored events, the Events table, filters, Alert Rules, and event details continue to use the full address. IPv4 exports replace the last octet with 0; IPv6 exports retain the first four groups and append ::. Enable this before sharing exports externally; leave it off when an investigation requires exact source addresses.', 'hard-guard-security' ); ?></p></div>
				</div>
				<p><?php esc_html_e( 'Disabling WordPress activity tracking stops the additional user, software, content, comment, and WordPress-setting hooks. Core Hard Guard Security security events produced by protection modules can still be recorded.', 'hard-guard-security' ); ?></p>
				<p><?php esc_html_e( 'Access is separated into four capabilities so a role editor can delegate only the required actions:', 'hard-guard-security' ); ?></p>
				<div class="wpguard-help-example"><pre><code>wpguard_view_audit_log
wpguard_export_audit_log
wpguard_manage_audit_log
wpguard_delete_audit_log</code></pre></div>
				<p><?php esc_html_e( 'On Multisite, every site keeps its own event table and retention settings. Network Admin provides a combined recent-events view that checks up to 100 sites, reads up to 25 recent events from each, sorts them by time, and displays up to 200 entries.', 'hard-guard-security' ); ?></p>

				<h3><?php esc_html_e( 'Legacy event migration', 'hard-guard-security' ); ?></h3>
				<p><?php esc_html_e( 'After upgrading from an older Hard Guard Security version, legacy rows are converted gradually in batches of 500 whenever an authorized Audit Log viewer opens the administration area. The Overview shows how many rows are still waiting.', 'hard-guard-security' ); ?></p>
				<p><?php esc_html_e( 'Migrated legacy events may not contain a reliable actor, object, source, result, or Request ID because those values were not stored by the older schema. They are marked as legacy data rather than guessed.', 'hard-guard-security' ); ?></p>

				<div class="wpguard-help-example"><strong><?php esc_html_e( 'Example event interpretation', 'hard-guard-security' ); ?></strong><pre><code><?php echo esc_html( __( 'Critical | Administrator privileges granted | andrzej | 192.0.2.10 | user:joanna | Success', 'hard-guard-security' ) ); ?></code></pre><p><?php esc_html_e( 'Open the row to confirm the actor and target IDs, assigned role, source, request path, result, and any related events generated by the same request.', 'hard-guard-security' ); ?></p></div>
				<p><a class="button" href="<?php echo esc_url( $logs_url ); ?>"><?php esc_html_e( 'Open Audit Log', 'hard-guard-security' ); ?></a></p>
			</section>
			<section id="wpguard-help-tools" class="wpguard-panel wpguard-help-section">
				<h2><?php esc_html_e( 'Tools, export, and emergency recovery', 'hard-guard-security' ); ?></h2>
				<h3><?php esc_html_e( 'Emergency recovery URL', 'hard-guard-security' ); ?></h3>
				<p><?php esc_html_e( 'The generated link is single-use and valid for 24 hours. Opening it permits direct wp-login.php access for 15 minutes in the current browser. Store it as securely as a password.', 'hard-guard-security' ); ?></p>
				<h3><?php esc_html_e( 'Emergency constants', 'hard-guard-security' ); ?></h3>
				<p><?php esc_html_e( 'Add only the required line to wp-config.php in the main WordPress directory, before the “That’s all, stop editing!” comment. Remove the line immediately after access is restored.', 'hard-guard-security' ); ?></p>
				<div class="wpguard-help-example"><strong><?php esc_html_e( 'Restore direct wp-login.php access', 'hard-guard-security' ); ?></strong><pre><code>define('WPGUARD_DISABLE_LOGIN_HIDING', true);</code></pre><strong><?php esc_html_e( 'Temporarily bypass Hard Guard Security 2FA', 'hard-guard-security' ); ?></strong><pre><code>define('WPGUARD_DISABLE_2FA', true);</code></pre><strong><?php esc_html_e( 'Temporarily disable the Hard Guard Security HTTPS redirect', 'hard-guard-security' ); ?></strong><pre><code>define('WPGUARD_DISABLE_SSL_REDIRECT', true);</code></pre><strong><?php esc_html_e( 'Temporarily disable login rate limiting and active lockouts', 'hard-guard-security' ); ?></strong><pre><code>define('WPGUARD_DISABLE_RATE_LIMITING', true);</code></pre></div>
				<h3><?php esc_html_e( 'File Integrity', 'hard-guard-security' ); ?></h3>
				<p><?php esc_html_e( 'The manual scan retrieves official WordPress.org checksums for the installed version and locale. It compares expected core files directly in the WordPress root and under wp-admin and wp-includes, and reports modified or removed core files.', 'hard-guard-security' ); ?></p>
				<p><?php esc_html_e( 'It also reports files that are not part of the official package when they are found directly in the WordPress root or under wp-admin or wp-includes, PHP-like executable files found under uploads, and symbolic links in the WordPress root or core directories. Symbolic links are reported but not followed.', 'hard-guard-security' ); ?></p>
				<p><?php esc_html_e( 'When WordPress is updated, the next scan automatically uses the new installed version. The scan does not treat normal plugin/theme updates as core changes and does not prove that every reported file is malicious.', 'hard-guard-security' ); ?></p>
				<div class="wpguard-help-example"><strong><?php esc_html_e( 'How to interpret results', 'hard-guard-security' ); ?></strong><pre><code><?php echo esc_html( __( 'ADDED = file not present in the official package, found in the WordPress root, wp-admin, or wp-includes
MODIFIED = core file hash differs from WordPress.org
REMOVED = file from the official checksum list is absent
UPLOADS SCRIPT = PHP-like executable file under uploads requiring immediate review
SYMLINK = symbolic link in the WordPress root, wp-admin, or wp-includes; the scan does not follow it', 'hard-guard-security' ) ); ?></code></pre></div>
				<p><?php esc_html_e( 'Core checksum and added-file checks exclude plugin files, theme files, language packs, and directories other than wp-admin and wp-includes. The separate uploads check only looks for PHP-like executable files.', 'hard-guard-security' ); ?></p>
				<p><?php esc_html_e( 'Common root and configuration files are also excluded: .DS_Store, .htaccess, .user.ini, Thumbs.db, error_log, favicon.ico, license.txt, php.ini, readme.html, robots.txt, web.config, wp-config.php, wp-config-sample.php, plus .htaccess inside wp-admin and wp-includes.', 'hard-guard-security' ); ?></p>
				<p><?php esc_html_e( 'For safety, each directory scan phase stops after 30,000 enumerated items and the report stores at most 400 findings. If a limit is reached, the result is marked as truncated and may not contain every issue.', 'hard-guard-security' ); ?></p>
				<p><?php esc_html_e( 'For existing files, the report shows the file size and filesystem modification time. First detected is preserved while the same unresolved finding continues across later scans. The modification time does not identify who changed the file and is not guaranteed to be its creation time.', 'hard-guard-security' ); ?></p>
				<p><?php esc_html_e( 'The File Integrity scan is read-only. It does not delete, restore, quarantine, or modify files. Back up the site and verify whether hosting, a security product, deployment tooling, an update, or a developer intentionally created or changed a reported file before taking action.', 'hard-guard-security' ); ?></p>
				<p><a href="<?php echo esc_url( $links['wordpress_checksums'] ); ?>" target="_blank" rel="noopener noreferrer"><?php esc_html_e( 'Official WordPress core checksum reference ↗', 'hard-guard-security' ); ?></a></p>
				<h3><?php esc_html_e( 'Plugins file integrity', 'hard-guard-security' ); ?></h3>
				<p><?php esc_html_e( 'This read-only scan requests the official WordPress.org checksum manifest for each installed plugin slug and exact installed version, then compares SHA-256 checksums locally. If SHA-256 is unavailable for a manifest entry, MD5 is used as a compatibility fallback.', 'hard-guard-security' ); ?></p>
				<p><?php esc_html_e( 'Modified and missing files are reported. Files present inside a plugin directory but absent from the official package are reported as Added; executable PHP-like additions are Critical. Symbolic links are reported and not followed.', 'hard-guard-security' ); ?></p>
				<p><?php esc_html_e( 'Plugins without a published WordPress.org checksum manifest, including many premium or custom plugins, are marked Unverified. Unverified is not a malware verdict.', 'hard-guard-security' ); ?></p>
				<p><a href="<?php echo esc_url( $links['wordpress_plugin_checksums'] ); ?>" target="_blank" rel="noopener noreferrer"><?php esc_html_e( 'WordPress plugin checksum verification guidance ↗', 'hard-guard-security' ); ?></a></p>
				<h3><?php esc_html_e( 'File Permissions Scan', 'hard-guard-security' ); ?></h3>
				<p><?php esc_html_e( 'This read-only scan checks important paths and recursively reviews core, plugin, and theme directories. World-writable paths are critical; group-writable or executable files are warnings because correct ownership models differ between hosting platforms.', 'hard-guard-security' ); ?></p>
				<p><?php esc_html_e( 'Do not apply recursive chmod commands directly from a generic recommendation. Confirm the correct owner, group, PHP handler, and deployment method with the hosting provider.', 'hard-guard-security' ); ?></p>
				<p><a href="<?php echo esc_url( $links['wordpress_permissions'] ); ?>" target="_blank" rel="noopener noreferrer"><?php esc_html_e( 'Official WordPress file permissions guidance ↗', 'hard-guard-security' ); ?></a></p>
				<h3><?php esc_html_e( 'Export and import', 'hard-guard-security' ); ?></h3>
				<p><?php esc_html_e( 'Export downloads a JSON configuration file. Turnstile secrets, SMTP passwords, authenticator secrets, and recovery codes are not exported. After importing on another site, enter secret values again and test every protection.', 'hard-guard-security' ); ?></p>
				<p><?php esc_html_e( 'The settings file must be a non-empty JSON file no larger than 1 MB.', 'hard-guard-security' ); ?></p>
				<p><?php esc_html_e( 'Settings imported. Secret keys, SMTP passwords, direct wp-login.php and wp-admin blocking, and server-level System Tweaks were not imported.', 'hard-guard-security' ); ?></p>
				<h3><?php esc_html_e( 'Duplicate-copy protection', 'hard-guard-security' ); ?></h3>
				<p><?php esc_html_e( 'When another Hard Guard Security copy has already loaded, the later copy stops before registering its classes and hooks. Hard Guard Security also hides activation actions for other detected copies. Keep only the newest copy installed and active.', 'hard-guard-security' ); ?></p>
			</section>

			<section id="wpguard-help-troubleshooting" class="wpguard-panel wpguard-help-section">
				<h2><?php esc_html_e( 'Troubleshooting', 'hard-guard-security' ); ?></h2>
				<dl class="wpguard-help-faq">
					<dt><?php esc_html_e( 'The custom login URL does not work.', 'hard-guard-security' ); ?></dt><dd><?php esc_html_e( 'Use the saved recovery URL or add WPGUARD_DISABLE_LOGIN_HIDING to wp-config.php. Then disable custom login hiding, refresh permalinks, clear page/server cache, and test again.', 'hard-guard-security' ); ?></dd>
					<dt><?php esc_html_e( 'Force HTTPS causes a redirect loop.', 'hard-guard-security' ); ?></dt><dd><?php esc_html_e( 'Add WPGUARD_DISABLE_SSL_REDIRECT to wp-config.php, regain access, and disable Force HTTPS. If the site is behind Cloudflare or another proxy, add only the actual proxy addresses to Trusted proxy addresses and verify the forwarded protocol.', 'hard-guard-security' ); ?></dd>
					<dt><?php esc_html_e( 'The authenticator phone or email is unavailable.', 'hard-guard-security' ); ?></dt><dd><?php esc_html_e( 'Use one unused recovery code. If none is available, temporarily add WPGUARD_DISABLE_2FA to wp-config.php, sign in, repair 2FA, and remove the constant.', 'hard-guard-security' ); ?></dd>
					<dt><?php esc_html_e( 'My IP address is locked out of the login page.', 'hard-guard-security' ); ?></dt><dd><?php esc_html_e( 'Wait until the displayed unlock time or temporarily add WPGUARD_DISABLE_RATE_LIMITING to wp-config.php. Sign in, review the counting mode, whitelist and trusted-proxy configuration, then remove the constant immediately.', 'hard-guard-security' ); ?></dd>
					<dt><?php esc_html_e( 'Test email fails.', 'hard-guard-security' ); ?></dt><dd><?php esc_html_e( 'Check the host, port, encryption mode, authentication, username, password or app password, and From email. Also ask the hosting provider whether outbound SMTP ports are blocked.', 'hard-guard-security' ); ?></dd>
					<dt><?php esc_html_e( 'Logs show the proxy address instead of the visitor.', 'hard-guard-security' ); ?></dt><dd><?php esc_html_e( 'Open Settings → Networks and proxies. Add only the real proxy or load-balancer addresses to Trusted proxy addresses, select the exact client-IP header written by that proxy, and verify the result in Proxy diagnostics. Never trust forwarded headers from every visitor.', 'hard-guard-security' ); ?></dd>
					<dt><?php esc_html_e( 'Audit Log shows legacy events awaiting migration.', 'hard-guard-security' ); ?></dt><dd><?php esc_html_e( 'Keep Hard Guard Security active and open an administration page as a user who can view Audit Log. Up to 500 legacy records are migrated per authorized administration request until the counter reaches zero.', 'hard-guard-security' ); ?></dd>
					<dt><?php esc_html_e( 'An Audit Log alert did not send email.', 'hard-guard-security' ); ?></dt><dd><?php esc_html_e( 'Confirm that the rule is enabled, the event meets every selected condition, the threshold and grouping are correct, the cooldown has expired, and the configured notification recipients can receive the Hard Guard Security test email.', 'hard-guard-security' ); ?></dd>
					<dt><?php esc_html_e( 'Nginx tweaks are saved but not active.', 'hard-guard-security' ); ?></dt><dd><?php esc_html_e( 'Copy the generated Nginx block into the correct server configuration, run nginx -t, and reload Nginx. WordPress cannot write Nginx server configuration automatically.', 'hard-guard-security' ); ?></dd>
					<dt><?php esc_html_e( 'A plugin, theme, payment, or download stopped working after tweaks.', 'hard-guard-security' ); ?></dt><dd><?php esc_html_e( 'Disable PHP blocking for Plugins or Themes first. These are compatibility-sensitive rules. On Nginx, also remove or adjust the corresponding manually installed rule.', 'hard-guard-security' ); ?></dd>
					<dt><?php esc_html_e( 'Warnings say Hard Guard Security constants are already defined.', 'hard-guard-security' ); ?></dt><dd><?php esc_html_e( 'Two copies are probably installed or loaded. Keep the newest version active, deactivate and delete older copies, then clear PHP OPcache and website cache if necessary.', 'hard-guard-security' ); ?></dd>
				</dl>
			</section>

			<section id="wpguard-help-links" class="wpguard-panel wpguard-help-section">
				<h2><?php esc_html_e( 'Official resources', 'hard-guard-security' ); ?></h2>
				<ul class="wpguard-help-links">
					<li><a href="<?php echo esc_url( $links['cloudflare_signup'] ); ?>" target="_blank" rel="noopener noreferrer"><?php esc_html_e( 'Create a Cloudflare account', 'hard-guard-security' ); ?></a></li>
					<li><a href="<?php echo esc_url( $links['turnstile_docs'] ); ?>" target="_blank" rel="noopener noreferrer"><?php esc_html_e( 'Cloudflare Turnstile documentation', 'hard-guard-security' ); ?></a></li>
					<li><a href="<?php echo esc_url( $links['wordpress_hardening'] ); ?>" target="_blank" rel="noopener noreferrer"><?php esc_html_e( 'Hardening WordPress', 'hard-guard-security' ); ?></a></li>
					<li><a href="<?php echo esc_url( $links['wordpress_mfa'] ); ?>" target="_blank" rel="noopener noreferrer"><?php esc_html_e( 'WordPress multi-factor authentication guidance', 'hard-guard-security' ); ?></a></li>
					<li><a href="<?php echo esc_url( $links['wordpress_app_passwords'] ); ?>" target="_blank" rel="noopener noreferrer"><?php esc_html_e( 'WordPress Application Passwords documentation', 'hard-guard-security' ); ?></a></li>
					<li><a href="<?php echo esc_url( $links['wordpress_bruteforce'] ); ?>" target="_blank" rel="noopener noreferrer"><?php esc_html_e( 'WordPress brute-force attack guidance', 'hard-guard-security' ); ?></a></li>
					<li><a href="<?php echo esc_url( $links['wordpress_wp_mail'] ); ?>" target="_blank" rel="noopener noreferrer"><?php esc_html_e( 'WordPress wp_mail() reference', 'hard-guard-security' ); ?></a></li>
					<li><a href="<?php echo esc_url( $links['wordpress_wp_config'] ); ?>" target="_blank" rel="noopener noreferrer"><?php esc_html_e( 'Editing wp-config.php', 'hard-guard-security' ); ?></a></li>
					<li><a href="<?php echo esc_url( $links['wordpress_nginx'] ); ?>" target="_blank" rel="noopener noreferrer"><?php esc_html_e( 'WordPress Nginx guidance', 'hard-guard-security' ); ?></a></li>
					<li><a href="<?php echo esc_url( $links['wordpress_https'] ); ?>" target="_blank" rel="noopener noreferrer"><?php esc_html_e( 'WordPress HTTPS guidance', 'hard-guard-security' ); ?></a></li>
					<li><a href="<?php echo esc_url( $links['wordpress_checksums'] ); ?>" target="_blank" rel="noopener noreferrer"><?php esc_html_e( 'WordPress core checksum reference', 'hard-guard-security' ); ?></a></li>
					<li><a href="<?php echo esc_url( $links['wordpress_plugin_checksums'] ); ?>" target="_blank" rel="noopener noreferrer"><?php esc_html_e( 'WordPress.org plugin checksum verification', 'hard-guard-security' ); ?></a></li>
					<li><a href="<?php echo esc_url( $links['wordpress_permissions'] ); ?>" target="_blank" rel="noopener noreferrer"><?php esc_html_e( 'WordPress file permissions guidance', 'hard-guard-security' ); ?></a></li>
					<li><a href="<?php echo esc_url( $links['iso_country_codes'] ); ?>" target="_blank" rel="noopener noreferrer"><?php esc_html_e( 'ISO 3166-1 alpha-2 country codes', 'hard-guard-security' ); ?></a></li>
					<li><a href="<?php echo esc_url( $links['mdn_hsts'] ); ?>" target="_blank" rel="noopener noreferrer"><?php esc_html_e( 'HSTS header reference', 'hard-guard-security' ); ?></a></li>
					<li><a href="<?php echo esc_url( $links['mdn_upgrade_insecure'] ); ?>" target="_blank" rel="noopener noreferrer"><?php esc_html_e( 'upgrade-insecure-requests reference', 'hard-guard-security' ); ?></a></li>
					<li><a href="<?php echo esc_url( $links['hsts_preload'] ); ?>" target="_blank" rel="noopener noreferrer"><?php esc_html_e( 'HSTS preload service', 'hard-guard-security' ); ?></a></li>
					<li><a href="<?php echo esc_url( $links['wordpress_backups'] ); ?>" target="_blank" rel="noopener noreferrer"><?php esc_html_e( 'WordPress backup guidance', 'hard-guard-security' ); ?></a></li>
				</ul>
				<p class="description"><?php esc_html_e( 'External links open in a new tab. Hard Guard Security does not send configuration data when you open these documentation links.', 'hard-guard-security' ); ?></p>
			</section>
		</div>
		<?php
	}



	public function save_ssl(): void {
		$this->guard_post( 'wpguard_save_ssl' );
		$old = WPGUARD_Settings::get_all();
		$new = $old;
		$boolean_keys = array(
			'ssl_fix_mixed_content',
			'ssl_upgrade_insecure_requests',
			'ssl_hsts_enabled',
			'ssl_hsts_include_subdomains',
			'ssl_hsts_preload',
			'ssl_nosniff',
			'ssl_referrer_policy_enabled',
			'ssl_frame_options_enabled',
			'ssl_permissions_policy_enabled',
			'ssl_remove_powered_by',
		);
		foreach ( $boolean_keys as $key ) {
			$new[ $key ] = isset( $_POST[ $key ] ) ? 1 : 0; // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Nonce verified by guard_post() before this allowlisted checkbox loop.
		}

		$requested_method = isset( $_POST['ssl_redirect_method'] ) ? sanitize_key( wp_unslash( $_POST['ssl_redirect_method'] ) ) : 'none'; // phpcs:ignore WordPress.Security.NonceVerification.Missing
		$new['ssl_redirect_method'] = in_array( $requested_method, array( 'none', 'php', 'htaccess' ), true ) ? $requested_method : 'none';
		$new['ssl_force_https'] = 'none' === $new['ssl_redirect_method'] ? 0 : 1;

		$allowed_ages = array( 0, 300, 86400, 604800, 2592000, 31536000, 63072000 );
		$requested_age = isset( $_POST['ssl_hsts_max_age'] ) ? absint( $_POST['ssl_hsts_max_age'] ) : (int) $old['ssl_hsts_max_age']; // phpcs:ignore WordPress.Security.NonceVerification.Missing
		$new['ssl_hsts_max_age'] = in_array( $requested_age, $allowed_ages, true ) ? $requested_age : 31536000;
		$new['ssl_referrer_policy'] = WPGUARD_SSL::referrer_policy( isset( $_POST['ssl_referrer_policy'] ) ? sanitize_text_field( wp_unslash( $_POST['ssl_referrer_policy'] ) ) : (string) $old['ssl_referrer_policy'] ); // phpcs:ignore WordPress.Security.NonceVerification.Missing
		$new['ssl_frame_options'] = isset( $_POST['ssl_frame_options'] ) && 'DENY' === strtoupper( sanitize_text_field( wp_unslash( $_POST['ssl_frame_options'] ) ) ) ? 'DENY' : 'SAMEORIGIN'; // phpcs:ignore WordPress.Security.NonceVerification.Missing
		foreach ( array( 'camera', 'microphone', 'geolocation', 'payment' ) as $feature ) {
			$key = 'ssl_permissions_' . $feature;
			$new[ $key ] = WPGUARD_SSL::permissions_policy_mode( isset( $_POST[ $key ] ) ? sanitize_key( wp_unslash( $_POST[ $key ] ) ) : (string) ( $old[ $key ] ?? 'default' ) ); // phpcs:ignore WordPress.Security.NonceVerification.Missing
		}

		$old_method = WPGUARD_SSL::redirect_method( $old );
		if ( 'none' === $old_method && 'none' !== $new['ssl_redirect_method'] && empty( $_POST['ssl_force_https_confirm'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Missing
			$new['ssl_redirect_method'] = 'none';
			$new['ssl_force_https'] = 0;
			WPGUARD_Settings::update( $new );
			$this->set_notice( 'error', __( 'HTTPS redirection was not enabled. Open the HTTPS version first and select the confirmation checkbox.', 'hard-guard-security' ) );
			wp_safe_redirect( admin_url( 'admin.php?page=wpguard-ssl' ) );
			exit;
		}

		$messages = array();
		if ( 0 === (int) $new['ssl_hsts_max_age'] ) {
			$new['ssl_hsts_include_subdomains'] = 0;
			$new['ssl_hsts_preload'] = 0;
			if ( ! empty( $new['ssl_hsts_enabled'] ) ) {
				$messages[] = __( 'HSTS is enabled with max-age=0. The header will ask browsers that receive an HTTPS response to remove the cached HSTS policy.', 'hard-guard-security' );
			} else {
				$messages[] = __( 'HSTS max-age=0 was saved, but no HSTS header will be sent while “Enable HSTS header” is disabled. To clear a cached browser policy, enable HSTS temporarily with max-age=0 and visit the site over HTTPS.', 'hard-guard-security' );
			}
		} elseif ( ! empty( $new['ssl_hsts_preload'] ) && ( empty( $new['ssl_hsts_include_subdomains'] ) || (int) $new['ssl_hsts_max_age'] < 31536000 ) ) {
			$new['ssl_hsts_preload'] = 0;
			$messages[] = __( 'The preload token was not enabled because it requires includeSubDomains and a max-age of at least one year.', 'hard-guard-security' );
		}
		if ( ! empty( $new['ssl_hsts_enabled'] ) && ! WPGUARD_SSL::is_secure_request() ) {
			$messages[] = __( 'HSTS was saved, but it is sent only over HTTPS. Confirm proxy detection and Trusted proxy addresses.', 'hard-guard-security' );
		}
		if ( ! empty( $new['ssl_permissions_policy_enabled'] ) && '' === WPGUARD_SSL::permissions_policy_value( $new ) ) {
			$messages[] = __( 'Permissions-Policy is enabled, but every feature is set to the browser default. No Permissions-Policy header will be emitted until at least one feature is restricted.', 'hard-guard-security' );
		}

		WPGUARD_Settings::update( $new );
		$redirect_status = WPGUARD_SSL::apply_redirect_method( $new, true );
		if ( in_array( (string) $redirect_status['state'], array( 'error', 'rolled_back' ), true ) ) {
			$new['ssl_redirect_method'] = 'none';
			$new['ssl_force_https'] = 0;
			WPGUARD_Settings::update( $new );
			WPGUARD_SSL::remove_redirect_rules();
			$messages[] = (string) $redirect_status['message'];
		} elseif ( in_array( (string) $redirect_status['state'], array( 'warning', 'manual', 'unverified' ), true ) ) {
			$messages[] = (string) $redirect_status['message'];
		}

		$type = empty( $messages ) ? 'success' : 'warning';
		$message = __( 'SSL settings saved.', 'hard-guard-security' );
		if ( ! empty( $messages ) ) {
			$message .= ' ' . implode( ' ', array_unique( $messages ) );
		}
		$this->set_notice( $type, $message );
		WPGUARD_Logger::log(
			'ssl_settings_saved',
			WPGUARD_IP::client_ip(),
			wp_get_current_user()->user_login,
			__( 'SSL, redirect, and security-header settings saved.', 'hard-guard-security' ),
			array(
				'redirect_method' => (string) $new['ssl_redirect_method'],
				'hsts'            => (int) $new['ssl_hsts_enabled'],
				'mixed'           => (int) $new['ssl_fix_mixed_content'],
			),
			false
		);
		wp_safe_redirect( admin_url( 'admin.php?page=wpguard-ssl' ) );
		exit;
	}

	public function scan_ssl_mixed(): void {
		$this->guard_post( 'wpguard_ssl_scan_mixed' );
		$mode = isset( $_POST['scan_mode'] ) && 'frontend' === sanitize_key( wp_unslash( $_POST['scan_mode'] ) ) ? 'frontend' : 'database'; // phpcs:ignore WordPress.Security.NonceVerification.Missing
		$max_pages = isset( $_POST['max_pages'] ) ? max( 1, min( 100, absint( $_POST['max_pages'] ) ) ) : 25; // phpcs:ignore WordPress.Security.NonceVerification.Missing
		$result = WPGUARD_SSL_Diagnostics::scan_mixed_content( $mode, $max_pages );
		$count = (int) ( $result['summary']['potential_resources'] ?? 0 );
		$message = 0 === $count
			? __( 'Mixed-content scan completed. No insecure resource URLs were found in the scanned scope.', 'hard-guard-security' )
			/* translators: %d: runtime value shown in this message. */
			: sprintf( _n( 'Mixed-content scan found %d insecure resource occurrence.', 'Mixed-content scan found %d insecure resource occurrences.', $count, 'hard-guard-security' ), $count );
		if ( ! empty( $result['truncated'] ) ) {
			$message .= ' ' . __( 'The scan reached a safety or display limit.', 'hard-guard-security' );
		}
		$this->set_notice( 0 === $count ? 'success' : 'warning', $message );
		WPGUARD_Logger::log( 'ssl_mixed_scan', WPGUARD_IP::client_ip(), wp_get_current_user()->user_login, $message, array( 'mode' => $mode, 'count' => $count ), false );
		wp_safe_redirect( admin_url( 'admin.php?page=wpguard-ssl#wpguard-mixed-scan' ) );
		exit;
	}

	public function scan_ssl_certificate(): void {
		$this->guard_post( 'wpguard_ssl_scan_certificate' );
		$result = WPGUARD_SSL_Diagnostics::scan_certificate();
		$status = (string) ( $result['status'] ?? 'error' );
		$message = (string) ( $result['message'] ?? __( 'Certificate check completed.', 'hard-guard-security' ) );
		$type = in_array( $status, array( 'valid' ), true ) ? 'success' : ( in_array( $status, array( 'warning' ), true ) ? 'warning' : 'error' );
		$this->set_notice( $type, $message );
		WPGUARD_Logger::log( 'ssl_certificate_scan', WPGUARD_IP::client_ip(), wp_get_current_user()->user_login, $message, array( 'status' => $status, 'days' => (int) ( $result['days_remaining'] ?? 0 ) ), false );
		wp_safe_redirect( admin_url( 'admin.php?page=wpguard-ssl' ) );
		exit;
	}

	public function scan_ssl_headers(): void {
		$this->guard_post( 'wpguard_ssl_scan_headers' );
		$result = WPGUARD_SSL_Diagnostics::scan_headers();
		$status = (string) ( $result['status'] ?? 'error' );
		$message = (string) ( $result['message'] ?? __( 'Security header scan completed.', 'hard-guard-security' ) );
		$this->set_notice( 'good' === $status ? 'success' : ( 'warning' === $status ? 'warning' : 'error' ), $message );
		WPGUARD_Logger::log( 'ssl_headers_scan', WPGUARD_IP::client_ip(), wp_get_current_user()->user_login, $message, array( 'summary' => $result['summary'] ?? array() ), false );
		wp_safe_redirect( admin_url( 'admin.php?page=wpguard-ssl' ) );
		exit;
	}

	public function save_tweaks(): void {
		$this->guard_tweaks_post( 'wpguard_save_tweaks' );
		$settings = WPGUARD_Settings::get_all();
		$keys = array( 'tweak_protect_system_files', 'tweak_disable_directory_browsing', 'tweak_disable_file_editor', 'disable_xmlrpc', 'tweak_disable_rest_users_api', 'tweak_disable_user_enumeration', 'tweak_disable_php_uploads', 'tweak_disable_php_plugins', 'tweak_disable_php_themes', 'server_rules_integrity_autoheal', 'upload_directory_shield', 'suspicious_htaccess_scanner' );
		foreach ( $keys as $key ) {
			$settings[ $key ] = isset( $_POST[ $key ] ) ? 1 : 0; // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Nonce verified by guard_tweaks_post() before this allowlisted checkbox loop.
		}
		WPGUARD_Settings::update( $settings );
		$result = WPGUARD_System_Tweaks::apply( $settings, true );
		$guard_result = WPGUARD_Server_Rules_Guard::apply_settings( $settings, true );
		$type = in_array( $result['state'], array( 'active', 'disabled' ), true ) ? 'success' : ( in_array( $result['state'], array( 'error', 'rolled_back' ), true ) ? 'error' : 'warning' );
		if ( ! empty( $settings['upload_directory_shield'] ) && in_array( (string) $guard_result['state'], array( 'error', 'rolled_back' ), true ) ) {
			$type = 'error';
		} elseif ( ! empty( $settings['upload_directory_shield'] ) && ! in_array( (string) $guard_result['state'], array( 'active', 'disabled' ), true ) && 'error' !== $type ) {
			$type = 'warning';
		}
		$message = (string) $result['message'];
		if ( ! empty( $result['details'] ) ) {
			$message .= ' ' . (string) $result['details'];
		}
		if ( ! empty( $settings['upload_directory_shield'] ) ) {
			$message .= ' ' . (string) $guard_result['message'];
			if ( ! empty( $guard_result['details'] ) ) {
				$message .= ' ' . (string) $guard_result['details'];
			}
		}
		$this->set_notice( $type, $message );
		WPGUARD_Logger::log( 'system_tweaks_saved', WPGUARD_IP::client_ip(), wp_get_current_user()->user_login, __( 'System Tweaks settings saved.', 'hard-guard-security' ), array( 'state' => $result['state'], 'server' => WPGUARD_System_Tweaks::server()['family'], 'integrity_autoheal' => (int) $settings['server_rules_integrity_autoheal'], 'upload_shield' => (int) $settings['upload_directory_shield'], 'htaccess_scanner' => (int) $settings['suspicious_htaccess_scanner'] ), false );
		wp_safe_redirect( admin_url( 'admin.php?page=wpguard-tweaks' ) );
		exit;
	}

	public function save_settings(): void {
		$this->guard_post( 'wpguard_save_settings' );
		$old = WPGUARD_Settings::get_all();
		$errors = array();
		$new = $this->sanitize_settings( $_POST, $old, false, $errors ); // phpcs:ignore WordPress.Security.NonceVerification.Missing
		if ( ! empty( $errors ) ) {
			$pending = $new;
			foreach ( array( 'lockout_steps', 'whitelist', 'blacklist', 'trusted_proxies', 'geoip_countries', 'login_slug', 'turnstile_site_key', 'notification_recipients', 'smtp_host', 'smtp_from_email' ) as $key ) {
				if ( isset( $_POST[ $key ] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Missing
					$pending[ $key ] = sanitize_textarea_field( wp_unslash( $_POST[ $key ] ) ); // phpcs:ignore WordPress.Security.NonceVerification.Missing
				}
			}
			unset( $pending['turnstile_secret_key'], $pending['smtp_password'] );
			set_transient( self::VALIDATION_PREFIX . get_current_user_id(), $pending, 5 * MINUTE_IN_SECONDS );
			/* translators: %s: runtime value shown in this message. */
			$this->set_notice( 'error', sprintf( __( 'Settings were not saved. %s', 'hard-guard-security' ), implode( ' ', $errors ) ) );
			wp_safe_redirect( admin_url( 'admin.php?page=wpguard-settings' ) );
			exit;
		}
		$login_changed = (int) $old['custom_login_enabled'] !== (int) $new['custom_login_enabled'] || (string) $old['login_slug'] !== (string) $new['login_slug'] || (int) $old['block_default_login'] !== (int) $new['block_default_login'] || (int) $old['block_default_admin'] !== (int) $new['block_default_admin'];
		$requested_block = ! empty( $new['block_default_login'] );
		$requested_admin_block = ! empty( $new['block_default_admin'] );
		if ( $login_changed && ! empty( $new['custom_login_enabled'] ) ) {
			$new['block_default_login'] = 0;
			$new['block_default_admin'] = 0;
		}
		WPGUARD_Settings::update( $new );
		update_option( 'wpguard_flush_rewrite', 1, false );
		if ( $login_changed && ! empty( $new['custom_login_enabled'] ) ) {
			$test_url = ( new WPGUARD_Login_URL() )->start_safety_test( $old, $requested_block, $requested_admin_block );
			$this->set_notice( 'warning', __( 'Settings saved. Open the safety-test URL within five minutes; otherwise the previous login settings will be restored.', 'hard-guard-security' ), $test_url );
		} elseif ( ( ! empty( $_POST['smtp_password'] ) || ! empty( $_POST['turnstile_secret_key'] ) ) && ! WPGUARD_Crypto::available() ) { // phpcs:ignore WordPress.Security.NonceVerification.Missing
			$this->set_notice( 'warning', __( 'Settings were saved, but the submitted secret was not changed because secure encryption is unavailable.', 'hard-guard-security' ) );
		} else {
			$this->set_notice( 'success', __( 'Settings saved.', 'hard-guard-security' ) );
		}
		wp_safe_redirect( admin_url( 'admin.php?page=wpguard-settings' ) );
		exit;
	}


	public function test_geoip(): void {
		$this->guard();
		check_admin_referer( 'wpguard_test_geoip' );
		$info = WPGUARD_Antispam::country_info();
		$code = strtoupper( (string) ( $info['code'] ?? '' ) );
		$source = (string) ( $info['source'] ?? __( 'Unavailable', 'hard-guard-security' ) );
		if ( '' !== $code ) {
			$this->set_notice(
				'success',
				sprintf(
					/* translators: %1$s: detected country code, %2$s: country-data source. */
					__( 'Country detection test: %1$s — %2$s.', 'hard-guard-security' ),
					$code,
					$source
				)
			);
		} else {
			$this->set_notice(
				'warning',
				sprintf(
					/* translators: %s: country-data source or failure reason. */
					__( 'Country detection test could not determine your country. Source: %s.', 'hard-guard-security' ),
					$source
				)
			);
		}
		wp_safe_redirect( admin_url( 'admin.php?page=wpguard-settings' ) );
		exit;
	}

	public function check_admin_username(): void {
		$this->guard();
		check_admin_referer( 'wpguard_check_admin_username' );

		$admin_user = get_user_by( 'login', 'admin' );
		$is_administrator = $admin_user instanceof WP_User && user_can( $admin_user, 'manage_options' );

		if ( $is_administrator ) {
			$this->set_notice(
				'warning',
				__( 'Default administrator username detected: “admin”. Using a predictable administrator username can make automated login attacks easier. Consider changing it to a unique username.', 'hard-guard-security' )
			);
		} else {
			$this->set_notice(
				'success',
				__( 'No administrator account using the default username “admin” was detected.', 'hard-guard-security' )
			);
		}

		wp_safe_redirect( admin_url( 'admin.php?page=wpguard-settings#wpguard-data-hiding' ) );
		exit;
	}

	public function send_test_email(): void {
		$this->guard_post( 'wpguard_send_test_email' );
		$recipient = isset( $_POST['test_recipient'] ) ? sanitize_email( wp_unslash( $_POST['test_recipient'] ) ) : '';
		if ( ! is_email( $recipient ) ) {
			$this->set_notice( 'error', __( 'Enter a valid test recipient.', 'hard-guard-security' ) );
		} else {
			$sent = (bool) WPGUARD_Language::with_notification_locale(
				static function () use ( $recipient ): bool {
					$message = sprintf(
						/* translators: 1: site URL, 2: mail transport, 3: UTC time. */
						__( 'Hard Guard Security mail delivery is working.

Site: %1$s
Transport: %2$s
Time (UTC): %3$s', 'hard-guard-security' ),
						home_url( '/' ),
						(string) WPGUARD_Settings::get( 'mail_transport' ),
						current_time( 'mysql', true )
					);
					return WPGUARD_Mailer::send( $recipient, __( 'Hard Guard Security test email', 'hard-guard-security' ), $message, array( 'Content-Type: text/plain; charset=UTF-8' ) );
				}
			);
			if ( $sent ) {
				/* translators: %s: recipient email address. */
				$this->set_notice( 'success', sprintf( __( 'The test email was accepted by the configured mail transport for: %s. If it does not arrive, check the Spam folder and the sender domain mail configuration.', 'hard-guard-security' ), $recipient ) );
				WPGUARD_Logger::log( 'mail_test_success', WPGUARD_IP::client_ip(), wp_get_current_user()->user_login, __( 'Test email sent.', 'hard-guard-security' ), array( 'recipient' => $recipient ), false );
			} else {
				$error = WPGUARD_Mailer::last_error();
				$notice = __( 'The test email could not be sent. Check the SMTP host, port, encryption, credentials and sender address.', 'hard-guard-security' );
				if ( '' !== $error ) {
					/* translators: %s: mail transport error. */
					$notice .= ' ' . sprintf( __( 'Mail error: %s', 'hard-guard-security' ), $error );
				}
				$this->set_notice( 'error', $notice );
				WPGUARD_Logger::log( 'mail_test_failed', WPGUARD_IP::client_ip(), wp_get_current_user()->user_login, __( 'Test email failed.', 'hard-guard-security' ), array( 'recipient' => $recipient, 'error' => $error ), false );
			}
		}
		wp_safe_redirect( admin_url( 'admin.php?page=wpguard-settings' ) );
		exit;
	}

	public function clear_logs(): void {
		$this->guard_post( 'wpguard_clear_logs' );
		WPGUARD_Logger::clear();
		$this->set_notice( 'success', __( 'Security logs deleted.', 'hard-guard-security' ) );
		wp_safe_redirect( admin_url( 'admin.php?page=wpguard-logs' ) );
		exit;
	}


	private function render_file_repair( array $core, array $plugins ): void {
		$backup = WPGUARD_File_Repair::backup();
		$key = 'wpguard_repair_preview_' . get_current_user_id();
		$preview = get_transient( $key );
		?>
		<div class="wpguard-panel" id="wpguard-file-repair">
			<h2><?php esc_html_e( 'File Repair', 'hard-guard-security' ); ?></h2>
			<?php $this->notice( 'repair' ); ?>
			<p><?php esc_html_e( 'Restore a modified or missing Core or WordPress.org plugin file from a verified exact-version official source. Run the integrity checks above first. Repair is manual and does not prove that a site is free of malware.', 'hard-guard-security' ); ?></p>
			<p class="description"><?php esc_html_e( 'One file and one rollback backup at a time (1 MiB per file). Requires direct writable filesystem access. If SVN is unavailable, an exact-version official ZIP can be used (64 MiB package limit; PHP ZipArchive required). Themes, custom/premium plugins, external directories, symlinks, and Hard Guard Security itself are not supported. Keep a full site backup before proceeding.', 'hard-guard-security' ); ?></p>
			<?php if ( $backup && WPGUARD_File_Repair::allowed( (string) ( $backup['scope'] ?? '' ) ) ) : ?>
				<h3><?php esc_html_e( 'Pending repair backup', 'hard-guard-security' ); ?></h3>
				<p><code><?php echo esc_html( (string) $backup['relative'] ); ?></code></p>
				<?php $repair_status = WPGUARD_File_Repair::backup_status( $backup ); ?>
				<?php if ( 'repaired' === $repair_status ) : ?>
					<div class="notice notice-success inline"><p><?php esc_html_e( 'Current file matches the verified replacement SHA-256. The previous integrity report may still show the old finding.', 'hard-guard-security' ); ?></p></div>
				<?php elseif ( 'unchanged' === $repair_status ) : ?>
					<div class="notice notice-warning inline"><p><?php esc_html_e( 'Current file still matches its pre-repair state. The replacement is not present.', 'hard-guard-security' ); ?></p></div>
				<?php else : ?>
					<div class="notice notice-warning inline"><p><?php esc_html_e( 'Current file differs from the verified replacement or could not be read. Keep the backup and investigate.', 'hard-guard-security' ); ?></p></div>
				<?php endif; ?>
				<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
					<?php $scan_action = 'core' === $backup['scope'] ? 'wpguard_run_file_integrity' : 'wpguard_run_plugin_integrity'; ?>
					<input type="hidden" name="action" value="<?php echo esc_attr( $scan_action ); ?>">
					<?php wp_nonce_field( $scan_action ); ?>
					<?php submit_button( __( 'Refresh integrity report', 'hard-guard-security' ), 'secondary', 'submit', false ); ?>
				</form>
				<p><?php esc_html_e( 'Undo restores the previous bytes, which may contain malware, or removes a previously missing file. Discard permanently deletes the rollback copy. Review the site before choosing either action. If a repair failed before changing the file, verify its current state and discard the pending backup before retrying.', 'hard-guard-security' ); ?></p>
				<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
					<input type="hidden" name="action" value="wpguard_file_repair">
					<input type="hidden" name="backup_id" value="<?php echo esc_attr( (string) $backup['id'] ); ?>">
					<?php wp_nonce_field( 'wpguard_file_repair' ); ?>
					<label><input type="checkbox" name="confirm" value="1" required> <?php esc_html_e( 'I understand the consequences and confirm the selected action.', 'hard-guard-security' ); ?></label>
					<p><label><?php esc_html_e( 'Current administrator password', 'hard-guard-security' ); ?><br><input type="password" name="repair_password" autocomplete="current-password" required maxlength="4096"></label></p>
					<p><label><input type="checkbox" name="compatibility_repair" value="1"> <?php esc_html_e( 'Compatibility Repair Mode (only if atomic replacement cannot preserve ownership)', 'hard-guard-security' ); ?></label><br><span class="description"><?php esc_html_e( 'Optional, non-atomic write to the existing file. A verified backup and advisory lock are used, but interruption or concurrent readers can still cause problems. Use a full site backup and a maintenance window.', 'hard-guard-security' ); ?></span></p>
					<p><button class="button" name="operation" value="undo"><?php esc_html_e( 'Undo repair', 'hard-guard-security' ); ?></button> <button class="button" name="operation" value="discard"><?php esc_html_e( 'Discard backup', 'hard-guard-security' ); ?></button></p>
				</form>
			<?php elseif ( $backup ) : ?>
				<p><?php esc_html_e( 'A backup exists. An administrator with the corresponding update capability must resolve it.', 'hard-guard-security' ); ?></p>
			<?php elseif ( WPGUARD_File_Repair::allowed( 'core' ) || WPGUARD_File_Repair::allowed( 'plugin' ) ) : ?>
				<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
					<input type="hidden" name="action" value="wpguard_file_repair"><input type="hidden" name="operation" value="preview">
					<?php wp_nonce_field( 'wpguard_file_repair' ); ?>
					<label for="wpguard-repair-candidate"><?php esc_html_e( 'Modified or missing file', 'hard-guard-security' ); ?></label>
					<select id="wpguard-repair-candidate" name="candidate" required><option value=""><?php esc_html_e( 'Select a file from the latest integrity reports', 'hard-guard-security' ); ?></option>
					<?php foreach ( array( 'core' => $core, 'plugin' => $plugins ) as $scope => $report ) : if ( ! WPGUARD_File_Repair::allowed( $scope ) ) { continue; } ?>
						<?php foreach ( (array) ( $report['findings'] ?? array() ) as $index => $finding ) : if ( ! in_array( $finding['change'] ?? '', array( 'modified', 'removed' ), true ) ) { continue; } ?>
							<option value="<?php echo esc_attr( $scope . ':' . $index ); ?>"><?php echo esc_html( ( 'core' === $scope ? 'Core' : (string) ( $finding['slug'] ?? '' ) ) . ' — ' . (string) ( $finding['file'] ?? '' ) . ' (' . (string) $finding['change'] . ')' ); ?></option>
						<?php endforeach; ?>
					<?php endforeach; ?>
					</select>
					<button class="button button-secondary"><?php esc_html_e( 'Verify original and preview', 'hard-guard-security' ); ?></button>
				</form>
				<?php if ( is_array( $preview ) && ! empty( $preview['descriptor'] ) && WPGUARD_File_Repair::allowed( (string) $preview['descriptor']['scope'] ) ) : ?>
					<h3><?php esc_html_e( 'Verified repair preview', 'hard-guard-security' ); ?></h3>
					<p><code><?php echo esc_html( (string) $preview['descriptor']['relative'] ); ?></code></p>
					<p><?php esc_html_e( 'Verified source:', 'hard-guard-security' ); ?> <?php echo esc_html( 'zip' === ( $preview['source'] ?? '' ) ? __( 'Official WordPress.org ZIP', 'hard-guard-security' ) : ( 'svn' === ( $preview['source'] ?? '' ) ? __( 'Official WordPress.org SVN', 'hard-guard-security' ) : __( 'Official WordPress.org source', 'hard-guard-security' ) ) ); ?></p>
					<?php if ( '.htaccess' === basename( (string) $preview['descriptor']['relative'] ) ) : ?>
						<p class="description"><?php esc_html_e( 'Restoring .htaccess can change server access rules. Verify that the site and affected plugin still work after repair; keep the rollback backup until verified.', 'hard-guard-security' ); ?></p>
					<?php endif; ?>
					<p><?php esc_html_e( 'Installed version:', 'hard-guard-security' ); ?> <?php echo esc_html( (string) $preview['descriptor']['version'] ); ?><br><?php esc_html_e( 'Current SHA-256:', 'hard-guard-security' ); ?> <code class="wpguard-break-all"><?php echo esc_html( (string) $preview['before'] ); ?></code><br><?php esc_html_e( 'Verified original SHA-256:', 'hard-guard-security' ); ?> <code class="wpguard-break-all"><?php echo esc_html( (string) $preview['after'] ); ?></code></p>
					<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
						<input type="hidden" name="action" value="wpguard_file_repair"><input type="hidden" name="operation" value="repair"><input type="hidden" name="token" value="<?php echo esc_attr( (string) $preview['token'] ); ?>">
						<?php wp_nonce_field( 'wpguard_file_repair' ); ?>
						<label><input type="checkbox" name="confirm" value="1" required> <?php esc_html_e( 'I have reviewed the target and accept that local customizations will be replaced. Create a rollback backup and repair this file.', 'hard-guard-security' ); ?></label>
						<p><label><?php esc_html_e( 'Current administrator password', 'hard-guard-security' ); ?><br><input type="password" name="repair_password" autocomplete="current-password" required maxlength="4096"></label></p>
					<p><label><input type="checkbox" name="compatibility_repair" value="1"> <?php esc_html_e( 'Compatibility Repair Mode (only if atomic replacement cannot preserve ownership)', 'hard-guard-security' ); ?></label><br><span class="description"><?php esc_html_e( 'Optional, non-atomic write to the existing file. A verified backup and advisory lock are used, but interruption or concurrent readers can still cause problems. Use a full site backup and a maintenance window.', 'hard-guard-security' ); ?></span></p>
						<?php submit_button( __( 'Repair / restore file', 'hard-guard-security' ), 'primary' ); ?>
					</form>
				<?php endif; ?>
			<?php else : ?>
				<p><?php echo esc_html( WPGUARD_File_Repair::policy_message() ); ?></p>
			<?php endif; ?>
		</div>
		<?php
	}

	public function file_repair(): void {
		$this->guard_post( 'wpguard_file_repair' );
		$key = 'wpguard_repair_preview_' . get_current_user_id();
		$operation = isset( $_POST['operation'] ) && is_string( $_POST['operation'] ) ? sanitize_key( wp_unslash( $_POST['operation'] ) ) : '';
		try {
			if ( 'POST' !== ( $_SERVER['REQUEST_METHOD'] ?? '' ) ) { throw new RuntimeException( __( 'POST required.', 'hard-guard-security' ) ); }
			if ( 'preview' === $operation ) {
				delete_transient( $key );
				$selection = isset( $_POST['candidate'] ) && is_string( $_POST['candidate'] ) ? sanitize_text_field( wp_unslash( $_POST['candidate'] ) ) : '';
				if ( ! preg_match( '/^(core|plugin):([0-9]{1,6})$/D', $selection, $match ) || WPGUARD_File_Repair::backup() ) { throw new RuntimeException( __( 'Select a valid candidate and resolve any previous backup first.', 'hard-guard-security' ) ); }
				$preview = WPGUARD_File_Repair::preview( $match[1], (int) $match[2] );
				if ( ! set_transient( $key, $preview, 10 * MINUTE_IN_SECONDS ) ) { throw new RuntimeException( __( 'Could not save the repair preview.', 'hard-guard-security' ) ); }
				$this->set_notice( 'success', __( 'Original file verified. Review and confirm the repair below.', 'hard-guard-security' ), '', 'repair' );
			} else {
				if ( ! isset( $_POST['confirm'] ) || '1' !== $_POST['confirm'] ) { throw new RuntimeException( __( 'Explicit confirmation is required.', 'hard-guard-security' ) ); }
				WPGUARD_File_Repair::verify_password( isset( $_POST['repair_password'] ) && is_string( $_POST['repair_password'] ) ? wp_unslash( $_POST['repair_password'] ) : '' ); // Password must not be sanitized.
				if ( 'repair' === $operation ) {
					$preview = get_transient( $key );
					$token = isset( $_POST['token'] ) && is_string( $_POST['token'] ) ? sanitize_text_field( wp_unslash( $_POST['token'] ) ) : '';
					if ( ! is_array( $preview ) || empty( $preview['token'] ) || ! hash_equals( $preview['token'], $token ) ) { throw new RuntimeException( __( 'Preview expired or changed. Verify the original again.', 'hard-guard-security' ) ); }
					delete_transient( $key );
					WPGUARD_File_Repair::repair( $preview, '1' === ( $_POST['compatibility_repair'] ?? '' ) );
					$path = $preview['descriptor']['relative'];
				} elseif ( in_array( $operation, array( 'undo', 'discard' ), true ) ) {
					$id = isset( $_POST['backup_id'] ) && is_string( $_POST['backup_id'] ) ? sanitize_text_field( wp_unslash( $_POST['backup_id'] ) ) : '';
					$path = WPGUARD_File_Repair::resolve( $id, 'undo' === $operation, '1' === ( $_POST['compatibility_repair'] ?? '' ) );
				} else { throw new RuntimeException( __( 'Unknown repair action.', 'hard-guard-security' ) ); }
				$message = 'repair' === $operation ? sprintf( __( 'Repaired and verified SHA-256: %s. Refresh the integrity report to remove the old finding.', 'hard-guard-security' ), $path ) : __( 'File Repair operation completed. Rerun the integrity scan to refresh the report.', 'hard-guard-security' );
				$this->set_notice( 'success', $message, '', 'repair' );
				WPGUARD_Logger::log( 'file_repair_' . $operation, WPGUARD_IP::client_ip(), wp_get_current_user()->user_login, __( 'Manual File Repair operation completed.', 'hard-guard-security' ), array( 'path' => $path ), false );
			}
		} catch ( RuntimeException $e ) {
			WPGUARD_Logger::log( 'file_repair_failed', WPGUARD_IP::client_ip(), wp_get_current_user()->user_login, __( 'File Repair operation failed or was refused.', 'hard-guard-security' ), array( 'operation' => in_array( $operation, array( 'preview', 'repair', 'undo', 'discard' ), true ) ? $operation : 'unknown' ), false );
			$this->set_notice( 'error', $e->getMessage(), '', 'repair' );
		} catch ( Throwable $e ) {
			WPGUARD_Logger::log( 'file_repair_failed', WPGUARD_IP::client_ip(), wp_get_current_user()->user_login, __( 'File Repair operation failed or was refused.', 'hard-guard-security' ), array(), false );
			$this->set_notice( 'error', __( 'File Repair could not complete. Check the backup and current file before retrying.', 'hard-guard-security' ), '', 'repair' );
		}
		wp_safe_redirect( admin_url( 'admin.php?page=wpguard-tools#wpguard-file-repair' ) );
		exit;
	}

	public function run_file_integrity(): void {
		$this->guard_post( 'wpguard_run_file_integrity' );
		$result = WPGUARD_File_Integrity::scan_integrity();
		update_option( 'wpguard_file_integrity_result', $result, false );
		$issues = (int) ( $result['modified_count'] ?? 0 ) + (int) ( $result['removed_count'] ?? $result['missing_count'] ?? 0 ) + (int) ( $result['added_count'] ?? $result['unexpected_core_count'] ?? 0 ) + (int) ( $result['uploads_script_count'] ?? 0 ) + (int) ( $result['symlink_count'] ?? 0 );
		if ( ! empty( $result['errors'] ) ) {
			$this->set_notice( 'warning', __( 'The File Integrity scan completed with errors. Review the report below.', 'hard-guard-security' ) );
		} elseif ( $issues > 0 ) {
			/* translators: %d: runtime value shown in this message. */
			$this->set_notice( 'warning', sprintf( _n( 'The File Integrity scan found %d item that requires review.', 'The File Integrity scan found %d items that require review.', $issues, 'hard-guard-security' ), $issues ) );
		} else {
			$this->set_notice( 'success', __( 'The WordPress integrity scan found no added, modified, removed, or executable uploads files that require review.', 'hard-guard-security' ) );
		}
		WPGUARD_Logger::log( 'file_integrity_scan', WPGUARD_IP::client_ip(), wp_get_current_user()->user_login, __( 'Manual file integrity scan completed.', 'hard-guard-security' ), array( 'issues' => $issues ), false );
		wp_safe_redirect( admin_url( 'admin.php?page=wpguard-tools#wpguard-file-integrity-results' ) );
		exit;
	}

	public function run_plugin_integrity(): void {
		$this->guard_post( 'wpguard_run_plugin_integrity' );
		$result = WPGUARD_File_Integrity::scan_plugin_integrity();
		update_option( 'wpguard_plugin_integrity_result', $result, false );
		$critical = (int) ( $result['critical_count'] ?? 0 );
		$warnings = (int) ( $result['warning_count'] ?? 0 );
		$changed  = (int) ( $result['changed_count'] ?? 0 );
		$informational = (int) ( $result['informational_count'] ?? 0 );
		$unverified = (int) ( $result['unverifiable_count'] ?? 0 );
		if ( ! empty( $result['errors'] ) ) {
			$this->set_notice( 'warning', __( 'The Plugins file integrity scan completed with one or more retrieval or filesystem errors. Review the report below.', 'hard-guard-security' ) );
		} elseif ( $critical > 0 ) {
			/* translators: %d: number of critical checksum findings. */
			$this->set_notice( 'warning', sprintf( _n( 'The plugin integrity scan found %d critical file difference.', 'The plugin integrity scan found %d critical file differences.', $critical, 'hard-guard-security' ), $critical ) );
		} elseif ( $warnings > 0 ) {
			/* translators: %d: number of plugins with file differences. */
			$this->set_notice( 'warning', sprintf( _n( 'The plugin integrity scan found changes in %d plugin.', 'The plugin integrity scan found changes in %d plugins.', $changed, 'hard-guard-security' ), $changed ) );
		} elseif ( $informational > 0 ) {
			$this->set_notice( 'success', __( 'Plugin integrity completed with informational documentation differences. Review the report; no warning or critical file difference was recorded.', 'hard-guard-security' ) );
		} else {
			$message = __( 'All verifiable WordPress.org plugins match their official checksum manifests.', 'hard-guard-security' );
			if ( $unverified > 0 ) {
				/* translators: %d: plugins without an official checksum manifest. */
				$message .= ' ' . sprintf( _n( '%d plugin could not be verified.', '%d plugins could not be verified.', $unverified, 'hard-guard-security' ), $unverified );
			}
			$this->set_notice( 'success', $message );
		}
		WPGUARD_Logger::log( 'plugin_integrity_scan', WPGUARD_IP::client_ip(), wp_get_current_user()->user_login, __( 'Manual plugin file integrity scan completed.', 'hard-guard-security' ), array( 'critical' => $critical, 'warnings' => $warnings, 'informational' => $informational, 'changed_plugins' => $changed, 'unverified_plugins' => $unverified ), false );
		wp_safe_redirect( admin_url( 'admin.php?page=wpguard-tools#wpguard-plugin-integrity-results' ) );
		exit;
	}

	public function run_permissions_scan(): void {
		$this->guard_post( 'wpguard_run_permissions_scan' );
		$result = WPGUARD_File_Integrity::scan_permissions();
		update_option( 'wpguard_file_permissions_result', $result, false );
		$critical = (int) ( $result['critical_count'] ?? 0 );
		$warnings = (int) ( $result['warning_count'] ?? 0 );
		if ( ! empty( $result['errors'] ) ) {
			$this->set_notice( 'warning', __( 'The File Permissions scan completed with errors. Review the report below.', 'hard-guard-security' ) );
		} elseif ( $critical > 0 ) {
			/* translators: %d: runtime value shown in this message. */
			$this->set_notice( 'warning', sprintf( _n( 'The permissions scan found %d critical item.', 'The permissions scan found %d critical items.', $critical, 'hard-guard-security' ), $critical ) );
		} elseif ( $warnings > 0 ) {
			/* translators: %d: runtime value shown in this message. */
			$this->set_notice( 'warning', sprintf( _n( 'The permissions scan found %d warning.', 'The permissions scan found %d warnings.', $warnings, 'hard-guard-security' ), $warnings ) );
		} else {
			$this->set_notice( 'success', __( 'The permissions scan did not find broadly writable or unusually executable paths.', 'hard-guard-security' ) );
		}
		WPGUARD_Logger::log( 'file_permissions_scan', WPGUARD_IP::client_ip(), wp_get_current_user()->user_login, __( 'Manual file permissions scan completed.', 'hard-guard-security' ), array( 'critical' => $critical, 'warnings' => $warnings ), false );
		wp_safe_redirect( admin_url( 'admin.php?page=wpguard-tools#wpguard-file-permissions-results' ) );
		exit;
	}

	private function render_integrity_result( array $result ): void {
		if ( empty( $result['scanned_at'] ) ) {
			return;
		}
		$added   = (int) ( $result['added_count'] ?? $result['unexpected_core_count'] ?? 0 );
		$removed = (int) ( $result['removed_count'] ?? $result['missing_count'] ?? 0 );
		?>
		<div id="wpguard-file-integrity-results" class="wpguard-scan-results">
			<h3><?php esc_html_e( 'Latest File Integrity result', 'hard-guard-security' ); ?></h3>
			<?php /* translators: %1$s, %2$s, %3$s: runtime value shown in this message. */ ?>
			<p class="description"><?php echo esc_html( sprintf( __( 'Scanned at %1$s UTC using WordPress %2$s checksums for locale %3$s.', 'hard-guard-security' ), (string) $result['scanned_at'], (string) ( $result['version'] ?? '' ), (string) ( $result['locale'] ?? '' ) ) ); ?></p>
			<div class="wpguard-cards">
				<div class="wpguard-card"><strong><?php echo esc_html( (string) ( $result['checked_files'] ?? 0 ) ); ?></strong><span><?php esc_html_e( 'files checked', 'hard-guard-security' ); ?></span></div>
				<div class="wpguard-card"><strong><?php echo esc_html( (string) $added ); ?></strong><span><?php esc_html_e( 'added files', 'hard-guard-security' ); ?></span></div>
				<div class="wpguard-card"><strong><?php echo esc_html( (string) ( $result['modified_count'] ?? 0 ) ); ?></strong><span><?php esc_html_e( 'modified core', 'hard-guard-security' ); ?></span></div>
				<div class="wpguard-card"><strong><?php echo esc_html( (string) $removed ); ?></strong><span><?php esc_html_e( 'removed core', 'hard-guard-security' ); ?></span></div>
				<div class="wpguard-card"><strong><?php echo esc_html( (string) ( $result['uploads_script_count'] ?? 0 ) ); ?></strong><span><?php esc_html_e( 'scripts in uploads', 'hard-guard-security' ); ?></span></div>
				<div class="wpguard-card"><strong><?php echo esc_html( (string) ( $result['symlink_count'] ?? 0 ) ); ?></strong><span><?php esc_html_e( 'symlinks', 'hard-guard-security' ); ?></span></div>
			</div>
			<?php $this->render_scan_errors( $result ); ?>
			<?php $this->render_integrity_findings( is_array( $result['findings'] ?? null ) ? $result['findings'] : array() ); ?>
			<?php if ( ! empty( $result['truncated'] ) ) : ?><p class="notice notice-warning inline"><strong><?php esc_html_e( 'The report was truncated because the safety file/result limit was reached.', 'hard-guard-security' ); ?></strong></p><?php endif; ?>
			<p class="description"><?php esc_html_e( 'Modified at is the filesystem modification time, not a guaranteed creation time. First detected is the moment Hard Guard Security first observed the current unresolved finding.', 'hard-guard-security' ); ?></p>
			<p class="description"><?php esc_html_e( 'Do not delete a file only because it appears here. First create a backup and verify whether an update, hosting tool, security product, custom deployment, or developer intentionally changed it.', 'hard-guard-security' ); ?></p>
		</div>
		<?php
	}

	private function render_integrity_findings( array $findings ): void {
		if ( empty( $findings ) ) {
			echo '<p><strong>✅ ' . esc_html__( 'No integrity findings were recorded.', 'hard-guard-security' ) . '</strong></p>';
			return;
		}

		echo '<div class="wpguard-table-scroll"><table class="widefat striped"><thead><tr>';
		echo '<th>' . esc_html__( 'Change', 'hard-guard-security' ) . '</th>';
		echo '<th>' . esc_html__( 'Severity', 'hard-guard-security' ) . '</th>';
		echo '<th>' . esc_html__( 'File size', 'hard-guard-security' ) . '</th>';
		echo '<th>' . esc_html__( 'Modified at', 'hard-guard-security' ) . '</th>';
		echo '<th>' . esc_html__( 'First detected', 'hard-guard-security' ) . '</th>';
		echo '<th>' . esc_html__( 'File path', 'hard-guard-security' ) . '</th>';
		echo '<th>' . esc_html__( 'Explanation', 'hard-guard-security' ) . '</th>';
		echo '</tr></thead><tbody>';

		foreach ( $findings as $finding ) {
			$status = sanitize_key( (string) ( $finding['status'] ?? 'warning' ) );
			$change = sanitize_key( (string) ( $finding['change'] ?? '' ) );
			if ( '' === $change ) {
				$category = strtolower( (string) ( $finding['category'] ?? '' ) );
				$change = false !== strpos( $category, 'missing' ) ? 'removed' : ( false !== strpos( $category, 'modified' ) ? 'modified' : 'added' );
			}
			$size = isset( $finding['file_size'] ) && is_numeric( $finding['file_size'] ) ? size_format( (int) $finding['file_size'], 2 ) : '—';
			$modified = ! empty( $finding['modified_at'] ) ? (string) $finding['modified_at'] . ' UTC' : '—';
			$first_seen = ! empty( $finding['first_seen_at'] ) ? (string) $finding['first_seen_at'] . ' UTC' : '—';

			echo '<tr><td><strong>' . esc_html( $this->integrity_change_label( $change ) ) . '</strong></td><td>';
			$this->ssl_badge( $status );
			echo '</td><td>' . esc_html( $size ) . '</td><td>' . esc_html( $modified ) . '</td><td>' . esc_html( $first_seen ) . '</td><td><code class="wpguard-break-all">' . esc_html( (string) ( $finding['file'] ?? '' ) ) . '</code></td><td>' . esc_html( $this->translate_stored_scan_text( (string) ( $finding['message'] ?? '' ) ) ) . '</td></tr>';
		}
		echo '</tbody></table></div>';
	}

	private function integrity_change_label( string $change ): string {
		switch ( $change ) {
			case 'modified':
				return __( 'MODIFIED', 'hard-guard-security' );
			case 'removed':
				return __( 'REMOVED', 'hard-guard-security' );
			case 'uploads-script':
				return __( 'UPLOADS SCRIPT', 'hard-guard-security' );
			case 'symlink':
				return __( 'SYMLINK', 'hard-guard-security' );
			case 'added':
			default:
				return __( 'ADDED', 'hard-guard-security' );
		}
	}

	private function render_plugin_integrity_result( array $result ): void {
		if ( empty( $result['scanned_at'] ) ) {
			return;
		}
		?>
		<div id="wpguard-plugin-integrity-results" class="wpguard-scan-results">
			<h3><?php esc_html_e( 'Latest Plugins file integrity result', 'hard-guard-security' ); ?></h3>
			<p class="description"><?php echo esc_html( sprintf( /* translators: %s: UTC scan time. */ __( 'Scanned at %s UTC using official checksum manifests for exact installed plugin versions.', 'hard-guard-security' ), (string) $result['scanned_at'] ) ); ?></p>
			<div class="wpguard-cards">
				<div class="wpguard-card"><strong><?php echo esc_html( (string) ( $result['plugin_count'] ?? 0 ) ); ?></strong><span><?php esc_html_e( 'plugins found', 'hard-guard-security' ); ?></span></div>
				<div class="wpguard-card"><strong><?php echo esc_html( (string) ( $result['verified_count'] ?? 0 ) ); ?></strong><span><?php esc_html_e( 'official manifests', 'hard-guard-security' ); ?></span></div>
				<div class="wpguard-card"><strong><?php echo esc_html( (string) ( $result['clean_count'] ?? 0 ) ); ?></strong><span><?php esc_html_e( 'matching plugins', 'hard-guard-security' ); ?></span></div>
				<div class="wpguard-card"><strong><?php echo esc_html( (string) ( $result['changed_count'] ?? 0 ) ); ?></strong><span><?php esc_html_e( 'plugins changed', 'hard-guard-security' ); ?></span></div>
				<div class="wpguard-card"><strong><?php echo esc_html( (string) ( $result['unverifiable_count'] ?? 0 ) ); ?></strong><span><?php esc_html_e( 'unverified', 'hard-guard-security' ); ?></span></div>
				<div class="wpguard-card"><strong><?php echo esc_html( (string) ( $result['checked_files'] ?? 0 ) ); ?></strong><span><?php esc_html_e( 'files checksummed', 'hard-guard-security' ); ?></span></div>
			</div>
			<?php $this->render_scan_errors( $result ); ?>
			<?php if ( ! empty( $result['informational_count'] ) ) : ?>
				<p class="description"><?php echo esc_html( sprintf( /* translators: %d: informational findings. */ __( 'Informational documentation differences: %d', 'hard-guard-security' ), (int) $result['informational_count'] ) ); ?></p>
			<?php endif; ?>
			<?php $this->render_plugin_integrity_plugins( is_array( $result['plugins'] ?? null ) ? $result['plugins'] : array() ); ?>
			<?php $this->render_plugin_integrity_findings( is_array( $result['findings'] ?? null ) ? $result['findings'] : array() ); ?>
			<?php if ( ! empty( $result['truncated'] ) ) : ?>
				<p class="notice notice-warning inline"><strong><?php esc_html_e( 'The plugin integrity report reached its safety limit. Review the results shown and rerun after reducing unusually large plugin directories if necessary.', 'hard-guard-security' ); ?></strong></p>
			<?php endif; ?>
			<p class="description"><?php esc_html_e( 'A checksum difference proves that the installed files differ from the official WordPress.org package for that exact version; it does not by itself prove malware. Confirm intentional customizations before replacing files.', 'hard-guard-security' ); ?></p>
		</div>
		<?php
	}

	private function render_plugin_integrity_plugins( array $plugins ): void {
		if ( empty( $plugins ) ) {
			return;
		}
		echo '<h4>' . esc_html__( 'Plugin verification summary', 'hard-guard-security' ) . '</h4>';
		echo '<div class="wpguard-table-scroll"><table class="widefat striped"><thead><tr>';
		echo '<th>' . esc_html__( 'Plugin', 'hard-guard-security' ) . '</th><th>' . esc_html__( 'Version', 'hard-guard-security' ) . '</th><th>' . esc_html__( 'Status', 'hard-guard-security' ) . '</th><th>' . esc_html__( 'Files checked', 'hard-guard-security' ) . '</th><th>' . esc_html__( 'Modified', 'hard-guard-security' ) . '</th><th>' . esc_html__( 'Missing', 'hard-guard-security' ) . '</th><th>' . esc_html__( 'Added', 'hard-guard-security' ) . '</th><th>' . esc_html__( 'Details', 'hard-guard-security' ) . '</th>';
		echo '</tr></thead><tbody>';
		foreach ( $plugins as $plugin ) {
			$status = sanitize_key( (string) ( $plugin['status'] ?? 'unverified' ) );
			echo '<tr><td><strong>' . esc_html( (string) ( $plugin['name'] ?? '' ) ) . '</strong><br><code>' . esc_html( (string) ( $plugin['slug'] ?? '' ) ) . '</code></td><td>' . esc_html( (string) ( $plugin['version'] ?? '' ) ) . '</td><td>';
			$this->ssl_badge( $status );
			echo '</td><td>' . esc_html( (string) ( $plugin['checked_files'] ?? 0 ) ) . '</td><td>' . esc_html( (string) ( $plugin['modified_count'] ?? 0 ) ) . '</td><td>' . esc_html( (string) ( $plugin['missing_count'] ?? 0 ) ) . '</td><td>' . esc_html( (string) ( $plugin['added_count'] ?? 0 ) ) . '</td><td>' . esc_html( (string) ( $plugin['note'] ?? '' ) ) . '</td></tr>';
		}
		echo '</tbody></table></div>';
	}

	private function render_plugin_integrity_findings( array $findings ): void {
		echo '<h4>' . esc_html__( 'File differences', 'hard-guard-security' ) . '</h4>';
		if ( empty( $findings ) ) {
			echo '<p><strong>✅ ' . esc_html__( 'No file differences were recorded for plugins with official checksum manifests.', 'hard-guard-security' ) . '</strong></p>';
			return;
		}
		echo '<div class="wpguard-table-scroll"><table class="widefat striped"><thead><tr>';
		echo '<th>' . esc_html__( 'Change', 'hard-guard-security' ) . '</th><th>' . esc_html__( 'Severity', 'hard-guard-security' ) . '</th><th>' . esc_html__( 'Plugin', 'hard-guard-security' ) . '</th><th>' . esc_html__( 'Version', 'hard-guard-security' ) . '</th><th>' . esc_html__( 'File path', 'hard-guard-security' ) . '</th><th>' . esc_html__( 'Explanation', 'hard-guard-security' ) . '</th>';
		echo '</tr></thead><tbody>';
		foreach ( $findings as $finding ) {
			$status = sanitize_key( (string) ( $finding['status'] ?? 'warning' ) );
			$change = sanitize_key( (string) ( $finding['change'] ?? 'modified' ) );
			echo '<tr><td><strong>' . esc_html( strtoupper( str_replace( '-', ' ', $change ) ) ) . '</strong></td><td>';
			$this->ssl_badge( $status );
			echo '</td><td>' . esc_html( (string) ( $finding['plugin'] ?? '' ) ) . '</td><td>' . esc_html( (string) ( $finding['version'] ?? '' ) ) . '</td><td><code class="wpguard-break-all">' . esc_html( (string) ( $finding['file'] ?? '' ) ) . '</code></td><td>' . esc_html( (string) ( $finding['message'] ?? '' ) ) . '</td></tr>';
		}
		echo '</tbody></table></div>';
	}

	private function render_permissions_result( array $result ): void {
		if ( empty( $result['scanned_at'] ) ) {
			return;
		}
		?>
		<div id="wpguard-file-permissions-results" class="wpguard-scan-results">
			<h3><?php esc_html_e( 'Latest File Permissions result', 'hard-guard-security' ); ?></h3>
			<?php /* translators: %s: runtime value shown in this message. */ ?>
			<p class="description"><?php echo esc_html( sprintf( __( 'Scanned at %s UTC. The report is read-only.', 'hard-guard-security' ), (string) $result['scanned_at'] ) ); ?></p>
			<div class="wpguard-cards">
				<div class="wpguard-card"><strong><?php echo esc_html( (string) ( $result['checked_items'] ?? 0 ) ); ?></strong><span><?php esc_html_e( 'items checked', 'hard-guard-security' ); ?></span></div>
				<div class="wpguard-card"><strong><?php echo esc_html( (string) ( $result['critical_count'] ?? 0 ) ); ?></strong><span><?php esc_html_e( 'critical', 'hard-guard-security' ); ?></span></div>
				<div class="wpguard-card"><strong><?php echo esc_html( (string) ( $result['warning_count'] ?? 0 ) ); ?></strong><span><?php esc_html_e( 'warnings', 'hard-guard-security' ); ?></span></div>
				<div class="wpguard-card"><strong><?php echo esc_html( (string) ( $result['good_count'] ?? 0 ) ); ?></strong><span><?php esc_html_e( 'no broad-write issue', 'hard-guard-security' ); ?></span></div>
			</div>
			<?php $this->render_scan_errors( $result ); ?>
			<?php $this->render_permissions_findings( is_array( $result['findings'] ?? null ) ? $result['findings'] : array() ); ?>
			<?php if ( ! empty( $result['truncated'] ) ) : ?>
				<p class="notice notice-warning inline"><strong><?php echo esc_html( sprintf( __( 'The permissions scan reached its safety limit of %s checked items. Results up to that point are complete and sorted by severity.', 'hard-guard-security' ), number_format_i18n( (int) ( $result['item_limit'] ?? 100000 ) ) ) ); ?></strong></p>
			<?php endif; ?>
			<p class="description"><?php esc_html_e( 'Typical starting points are 755 for directories and 644 for files, while wp-config.php is often restricted further. Shared hosting, PHP-FPM and deployment ownership models differ; do not apply recursive chmod commands without confirming the correct owner and group.', 'hard-guard-security' ); ?></p>
		</div>
		<?php
	}


	private function render_permissions_findings( array $findings ): void {
		if ( empty( $findings ) ) {
			echo '<p><strong>✅ ' . esc_html__( 'No permission findings were recorded.', 'hard-guard-security' ) . '</strong></p>';
			return;
		}

		$severity_order = array( 'critical' => 0, 'warning' => 1, 'good' => 2 );
		usort(
			$findings,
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

		$per_page    = 200;
		$total       = count( $findings );
		$total_pages = max( 1, (int) ceil( $total / $per_page ) );
		$current     = isset( $_GET['wpguard_permissions_page'] ) ? max( 1, absint( wp_unslash( $_GET['wpguard_permissions_page'] ) ) ) : 1; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only report pagination.
		$current     = min( $current, $total_pages );
		$offset      = ( $current - 1 ) * $per_page;
		$page_rows   = array_slice( $findings, $offset, $per_page );
		$first       = $offset + 1;
		$last        = min( $offset + count( $page_rows ), $total );

		echo '<p class="description"><strong>' . esc_html__( 'Order:', 'hard-guard-security' ) . '</strong> ' . esc_html__( 'Critical → Warning → Good.', 'hard-guard-security' ) . ' ';
		echo esc_html( sprintf( __( 'Showing %1$s–%2$s of %3$s checked items.', 'hard-guard-security' ), number_format_i18n( $first ), number_format_i18n( $last ), number_format_i18n( $total ) ) ) . '</p>';

		$this->render_file_findings( $page_rows, __( 'No permission findings were recorded.', 'hard-guard-security' ) );

		if ( $total_pages <= 1 ) {
			return;
		}

		$base_url = admin_url( 'admin.php?page=wpguard-tools' );
		echo '<div class="tablenav"><div class="tablenav-pages">';
		echo '<span class="displaying-num">' . esc_html( sprintf( _n( '%s item', '%s items', $total, 'hard-guard-security' ), number_format_i18n( $total ) ) ) . '</span>';

		if ( $current > 1 ) {
			$first_url = add_query_arg( 'wpguard_permissions_page', 1, $base_url ) . '#wpguard-file-permissions-results';
			$prev_url  = add_query_arg( 'wpguard_permissions_page', $current - 1, $base_url ) . '#wpguard-file-permissions-results';
			echo '<a class="first-page button" href="' . esc_url( $first_url ) . '"><span aria-hidden="true">«</span><span class="screen-reader-text">' . esc_html__( 'First page', 'hard-guard-security' ) . '</span></a> ';
			echo '<a class="prev-page button" href="' . esc_url( $prev_url ) . '"><span aria-hidden="true">‹</span><span class="screen-reader-text">' . esc_html__( 'Previous page', 'hard-guard-security' ) . '</span></a> ';
		} else {
			echo '<span class="tablenav-pages-navspan button disabled" aria-hidden="true">«</span> <span class="tablenav-pages-navspan button disabled" aria-hidden="true">‹</span> ';
		}

		echo '<span class="paging-input">' . esc_html( (string) $current ) . ' / <span class="total-pages">' . esc_html( (string) $total_pages ) . '</span></span> ';

		if ( $current < $total_pages ) {
			$next_url = add_query_arg( 'wpguard_permissions_page', $current + 1, $base_url ) . '#wpguard-file-permissions-results';
			$last_url = add_query_arg( 'wpguard_permissions_page', $total_pages, $base_url ) . '#wpguard-file-permissions-results';
			echo '<a class="next-page button" href="' . esc_url( $next_url ) . '"><span aria-hidden="true">›</span><span class="screen-reader-text">' . esc_html__( 'Next page', 'hard-guard-security' ) . '</span></a> ';
			echo '<a class="last-page button" href="' . esc_url( $last_url ) . '"><span aria-hidden="true">»</span><span class="screen-reader-text">' . esc_html__( 'Last page', 'hard-guard-security' ) . '</span></a>';
		} else {
			echo '<span class="tablenav-pages-navspan button disabled" aria-hidden="true">›</span> <span class="tablenav-pages-navspan button disabled" aria-hidden="true">»</span>';
		}
		echo '</div></div>';
	}

	private function render_scan_errors( array $result ): void {
		$errors = is_array( $result['errors'] ?? null ) ? $result['errors'] : array();
		if ( empty( $errors ) ) {
			return;
		}
		echo '<div class="notice notice-error inline"><p><strong>' . esc_html__( 'Scan messages:', 'hard-guard-security' ) . '</strong></p><ul>';
		foreach ( $errors as $error ) {
			echo '<li>' . esc_html( $this->translate_stored_scan_text( (string) $error ) ) . '</li>';
		}
		echo '</ul></div>';
	}

	private function render_file_findings( array $findings, string $empty_message ): void {
		if ( empty( $findings ) ) {
			echo '<p><strong>✅ ' . esc_html( $empty_message ) . '</strong></p>';
			return;
		}
		echo '<div class="wpguard-table-scroll"><table class="widefat striped"><thead><tr><th>' . esc_html__( 'Status', 'hard-guard-security' ) . '</th><th>' . esc_html__( 'Type', 'hard-guard-security' ) . '</th><th>' . esc_html__( 'File or path', 'hard-guard-security' ) . '</th><th>' . esc_html__( 'Value', 'hard-guard-security' ) . '</th><th>' . esc_html__( 'Explanation', 'hard-guard-security' ) . '</th></tr></thead><tbody>';
		foreach ( $findings as $finding ) {
			$status = sanitize_key( (string) ( $finding['status'] ?? 'warning' ) );
			echo '<tr><td>'; $this->ssl_badge( $status ); echo '</td><td>' . esc_html( $this->translate_stored_scan_text( (string) ( $finding['category'] ?? '' ) ) ) . '</td><td><code class="wpguard-break-all">' . esc_html( (string) ( $finding['file'] ?? '' ) ) . '</code></td><td><code>' . esc_html( (string) ( $finding['value'] ?? '' ) ) . '</code></td><td>' . esc_html( $this->translate_stored_scan_text( (string) ( $finding['message'] ?? '' ) ) ) . '</td></tr>';
		}
		echo '</tbody></table></div>';
	}


	/**
	 * Translate scan text when it is displayed instead of permanently storing
	 * the interface language used by the admin-post request. This also repairs
	 * English results saved by releases up to 1.10.25.
	 */
	private function translate_stored_scan_text( string $text ): string {
		$source_texts = array(
			'File',
			'Directory',
			'Symlink',
			'Removed core file',
			'Modified core file',
			'Symlink in a core directory',
			'Symlink in the WordPress root',
			'Added file',
			'Executable script in uploads',
			'Permissions unavailable',
			'The file is present in the official WordPress checksum list but is missing from this installation.',
			'The file hash does not match the official checksum for the installed WordPress version and locale.',
			'Hard Guard Security does not follow symbolic links. Confirm that this link is expected and controlled by your hosting setup.',
			'This executable file is not present in the official WordPress package. Unexpected scripts in the WordPress root or core directories require urgent review.',
			'This file is not present in the official WordPress package. Verify whether it was intentionally added by hosting, a security product, a deployment process, or a developer.',
			'Executable PHP-like files are unusual in the uploads directory. Verify the file before deleting or quarantining it.',
			'PHP could not read the permission bits for this path.',
			'No broadly writable permission bits were detected.',
			'Symbolic link detected. Confirm that its destination and ownership are expected.',
			'World-writable permissions allow any local server account to modify this path.',
			'Group-writable permissions may be required on some hosts, but should be reviewed with the hosting provider.',
			'This regular file has executable permission bits. WordPress PHP files normally do not need to be executable.',
			'wp-config.php is readable by other local accounts. Tighter modes such as 400, 440, 600 or 640 may be appropriate depending on the server owner/group setup.',
			'WordPress core checksum support is unavailable on this installation.',
		);

		if ( class_exists( 'WPGUARD_Language', false ) ) {
			return WPGUARD_Language::translate_stored_text( $text, $source_texts );
		}

		return $text;
	}


	public function export_settings(): void {
		$this->guard_post( 'wpguard_export' );
		$data = WPGUARD_Settings::get_all();
		$data['turnstile_secret_key'] = '';
		$data['smtp_password'] = '';
		nocache_headers();
		header( 'Content-Type: application/json; charset=utf-8' );
		header( 'Content-Disposition: attachment; filename=hard-guard-security-settings-' . gmdate( 'Y-m-d' ) . '.json' );
		echo wp_json_encode( array( 'plugin' => 'hard-guard-security', 'version' => WPGUARD_VERSION, 'settings' => $data ), JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES );
		exit;
	}

	public function import_settings(): void {
		$this->guard_post( 'wpguard_import' );
		WPGUARD_Auth_Guard::require_password();
		if ( empty( $_FILES['settings_file']['tmp_name'] ) || ! is_uploaded_file( $_FILES['settings_file']['tmp_name'] ) ) { // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
			$this->set_notice( 'error', __( 'No valid JSON file was uploaded.', 'hard-guard-security' ) );
			wp_safe_redirect( admin_url( 'admin.php?page=wpguard-tools' ) );
			exit;
		}
		$uploaded_size = isset( $_FILES['settings_file']['size'] ) ? (int) $_FILES['settings_file']['size'] : (int) filesize( $_FILES['settings_file']['tmp_name'] ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
		if ( $uploaded_size < 1 || $uploaded_size > 1048576 ) {
			$this->set_notice( 'error', __( 'The settings file must be a non-empty JSON file no larger than 1 MB.', 'hard-guard-security' ) );
			wp_safe_redirect( admin_url( 'admin.php?page=wpguard-tools' ) );
			exit;
		}
		$raw = file_get_contents( $_FILES['settings_file']['tmp_name'], false, null, 0, 1048577 ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
		$data = json_decode( is_string( $raw ) ? $raw : '', true );
		if ( ! is_array( $data ) || ( isset( $data['plugin'] ) && 'hard-guard-security' !== (string) $data['plugin'] ) || empty( $data['settings'] ) || ! is_array( $data['settings'] ) ) {
			$this->set_notice( 'error', __( 'The file does not contain valid Hard Guard Security settings.', 'hard-guard-security' ) );
			wp_safe_redirect( admin_url( 'admin.php?page=wpguard-tools' ) );
			exit;
		}
		$old = WPGUARD_Settings::get_all();
		$errors = array();
		$new = $this->sanitize_settings( $data['settings'], $old, true, $errors );
		if ( ! empty( $errors ) ) {
			/* translators: %s: runtime value shown in this message. */
			$this->set_notice( 'error', sprintf( __( 'The settings file was not imported. %s', 'hard-guard-security' ), implode( ' ', $errors ) ) );
			wp_safe_redirect( admin_url( 'admin.php?page=wpguard-tools' ) );
			exit;
		}
		if ( ! WPGUARD_Two_Factor::can_manage_policy() ) {
			foreach ( $old as $key => $value ) { if ( 0 === strpos( $key, 'twofa_' ) ) { $new[$key] = $value; } }
		} else { $new['twofa_policy_revision'] = bin2hex( random_bytes( 16 ) ); }
		$new['turnstile_secret_key'] = (string) $old['turnstile_secret_key'];
		$new['smtp_password'] = (string) $old['smtp_password'];
		$new['block_default_login'] = 0;
		$new['block_default_admin'] = 0;
		WPGUARD_Settings::update( $new );
		WPGUARD_Scanner_Scheduler::sync( $new, true );
		update_option( 'wpguard_flush_rewrite', 1, false );
		$this->set_notice( 'success', __( 'Settings imported. Secret keys, SMTP passwords, direct wp-login.php and wp-admin blocking, and server-level System Tweaks were not imported.', 'hard-guard-security' ) );
		wp_safe_redirect( admin_url( 'admin.php?page=wpguard-tools' ) );
		exit;
	}

	public function generate_recovery(): void {
		$this->guard_post( 'wpguard_generate_recovery' );
		$url = ( new WPGUARD_Login_URL() )->generate_recovery_url();
		$this->set_notice( 'warning', __( 'Copy and store this single-use recovery URL securely. It is shown only once.', 'hard-guard-security' ), $url );
		wp_safe_redirect( admin_url( 'admin.php?page=wpguard-tools' ) );
		exit;
	}

	/** @param array<string,mixed> $input
	 *  @param array<string,mixed> $old
	 *  @return array<string,mixed>
	 */
	private function sanitize_settings( array $input, array $old, bool $import = false, array &$errors = array() ): array {
		$out = wp_parse_args( $old, WPGUARD_Settings::defaults() );
		unset( $out['notification_language'] );
		$checkboxes = array( 'enabled', 'ip_wide_protection', 'block_login_page_during_lockout', 'custom_login_enabled', 'block_default_login', 'block_default_admin', 'turnstile_enabled', 'hide_generator', 'disable_feeds', 'remove_asset_versions', 'delete_data_on_uninstall', 'notifications_enabled', 'notify_lockout', 'notify_blacklist_block', 'notify_login_failed', 'notify_admin_login', 'notify_new_admin', 'notify_db_admin_changes', 'notify_twofa_failed', 'notify_twofa_recovery', 'smtp_auth' );
		foreach ( $checkboxes as $key ) {
			if ( ! $import || array_key_exists( $key, $input ) ) {
				$out[ $key ] = WPGUARD_Settings::bool( $input[ $key ] ?? 0 );
			}
		}
		$out['max_attempts'] = max( 1, min( 100, absint( $input['max_attempts'] ?? $out['max_attempts'] ) ) );
		$out['window_minutes'] = max( 1, min( 1440, absint( $input['window_minutes'] ?? $out['window_minutes'] ) ) );
		$out['log_retention_days'] = max( 1, min( 365, absint( $input['log_retention_days'] ?? $out['log_retention_days'] ) ) );
		$out['notification_cooldown_minutes'] = max( 0, min( 1440, absint( $input['notification_cooldown_minutes'] ?? $out['notification_cooldown_minutes'] ) ) );
		$lockout_steps = WPGUARD_Validation::lockout_steps( (string) wp_unslash( $input['lockout_steps'] ?? $out['lockout_steps'] ) );
		if ( ! empty( $lockout_steps['invalid'] ) ) {
			$errors[] = __( 'Progressive lockouts must contain one to ten strictly increasing whole-minute values between 1 and 525600.', 'hard-guard-security' );
		} else {
			$out['lockout_steps'] = $lockout_steps['value'];
		}
		$out['key_mode'] = in_array( $input['key_mode'] ?? '', array( 'ip', 'username', 'combo' ), true ) ? $input['key_mode'] : (string) $out['key_mode'];
		if ( ! $import || array_key_exists( 'client_ip_source', $input ) ) {
			$out['client_ip_source'] = WPGUARD_IP::sanitize_source( (string) ( $input['client_ip_source'] ?? $out['client_ip_source'] ) );
		}
		$network_fields = array(
			'whitelist'       => __( 'Whitelist', 'hard-guard-security' ),
			'blacklist'       => __( 'Blacklist', 'hard-guard-security' ),
			'trusted_proxies' => __( 'Trusted proxy addresses', 'hard-guard-security' ),
		);
		foreach ( $network_fields as $key => $label ) {
			$validated = WPGUARD_Validation::ip_cidr_list( (string) wp_unslash( $input[ $key ] ?? $out[ $key ] ) );
			if ( ! empty( $validated['invalid'] ) ) {
				$errors[] = sprintf(
					/* translators: %1$s, %2$s: runtime value shown in this message. */
					__( '%1$s contains invalid IP or CIDR entries: %2$s.', 'hard-guard-security' ),
					$label,
					implode( ', ', array_slice( $validated['invalid'], 0, 5 ) )
				);
			} else {
				$out[ $key ] = $validated['value'];
			}
		}
		$out['geoip_mode'] = in_array( $input['geoip_mode'] ?? '', array( 'off', 'block', 'allow' ), true ) ? (string) $input['geoip_mode'] : (string) $out['geoip_mode'];
		unset( $out['geoip_source_strategy'] ); // Remove the obsolete pre-1.10.29 source-strategy setting.
		$geo_countries = WPGUARD_Validation::country_codes( (string) wp_unslash( $input['geoip_countries'] ?? $out['geoip_countries'] ) );
		if ( ! empty( $geo_countries['invalid'] ) ) {
			/* translators: %s: runtime value shown in this message. */
			$errors[] = sprintf( __( 'GeoIP country codes are invalid: %s.', 'hard-guard-security' ), implode( ', ', array_slice( $geo_countries['invalid'], 0, 10 ) ) );
		} else {
			$out['geoip_countries'] = $geo_countries['value'];
		}
		if ( 'off' !== $out['geoip_mode'] && '' === trim( (string) $out['geoip_countries'] ) ) {
			$errors[] = __( 'Select at least one country before enabling GeoIP access control.', 'hard-guard-security' );
		}
		$geoip_policy_changed =
			(string) ( $old['geoip_mode'] ?? 'off' ) !== (string) $out['geoip_mode']
			|| (string) ( $old['geoip_countries'] ?? '' ) !== (string) $out['geoip_countries']
			|| (string) ( $old['whitelist'] ?? '' ) !== (string) $out['whitelist'];
		if ( 'off' !== $out['geoip_mode'] && $geoip_policy_changed ) {
			$current_country = WPGUARD_Antispam::country_code();
			$resolved_current_ip = WPGUARD_IP::resolve( $out );
			$current_ip = (string) ( $resolved_current_ip['ip'] ?? '' );
			if (
				'' !== $current_country
				&& WPGUARD_Geo_Access::country_is_blocked( $current_country, (string) $out['geoip_mode'], WPGUARD_Geo_Access::country_list( (string) $out['geoip_countries'] ) )
				&& ( '' === $current_ip || ! WPGUARD_IP::matches_any( $current_ip, WPGUARD_IP::lines( (string) $out['whitelist'] ) ) )
			) {
				/* translators: %s: runtime value shown in this message. */
				$errors[] = sprintf( __( 'The new GeoIP policy would block your current country (%s). Add your current IP or CIDR to the whitelist before enabling this policy.', 'hard-guard-security' ), $current_country );
			}
		}
		$raw_geoip_title = (string) wp_unslash( $input['geoip_block_title'] ?? $out['geoip_block_title'] );
		$geoip_title = sanitize_text_field( $raw_geoip_title );
		if ( strlen( $geoip_title ) > 160 ) {
			$errors[] = __( 'The GeoIP blocked-page title cannot exceed 160 characters.', 'hard-guard-security' );
		} else {
			$out['geoip_block_title'] = $geoip_title;
		}
		$raw_geoip_message = (string) wp_unslash( $input['geoip_block_message'] ?? $out['geoip_block_message'] );
		$geoip_message = sanitize_textarea_field( $raw_geoip_message );
		if ( strlen( $geoip_message ) > 1000 ) {
			$errors[] = __( 'The GeoIP blocked-page message cannot exceed 1000 characters.', 'hard-guard-security' );
		} else {
			$out['geoip_block_message'] = $geoip_message;
		}
		$raw_geoip_contact_url = (string) wp_unslash( $input['geoip_block_contact_url'] ?? $out['geoip_block_contact_url'] );
		$geoip_contact_url = WPGUARD_Validation::contact_url( $raw_geoip_contact_url );
		if ( '' !== trim( $raw_geoip_contact_url ) && '' === $geoip_contact_url ) {
			$errors[] = __( 'The GeoIP contact URL must use https://, http:// or mailto: and contain a valid address.', 'hard-guard-security' );
		} else {
			$out['geoip_block_contact_url'] = $geoip_contact_url;
		}
		$raw_geoip_contact_label = (string) wp_unslash( $input['geoip_block_contact_label'] ?? $out['geoip_block_contact_label'] );
		$geoip_contact_label = sanitize_text_field( $raw_geoip_contact_label );
		if ( strlen( $geoip_contact_label ) > 120 ) {
			$errors[] = __( 'The GeoIP contact-link label cannot exceed 120 characters.', 'hard-guard-security' );
		} else {
			$out['geoip_block_contact_label'] = $geoip_contact_label;
		}
		$login_slug = WPGUARD_Validation::login_slug( (string) wp_unslash( $input['login_slug'] ?? $out['login_slug'] ) );
		if ( '' === $login_slug ) {
			$errors[] = __( 'The custom login path must contain only lowercase letters, numbers and single hyphens, and it cannot use a reserved WordPress path.', 'hard-guard-security' );
		} else {
			$out['login_slug'] = $login_slug;
		}
		$site_key = WPGUARD_Validation::opaque_key( (string) wp_unslash( $input['turnstile_site_key'] ?? $out['turnstile_site_key'] ) );
		if ( ! empty( $input['turnstile_site_key'] ) && '' === $site_key ) {
			$errors[] = __( 'The Turnstile site key is invalid or too long.', 'hard-guard-security' );
		} else {
			$out['turnstile_site_key'] = $site_key;
		}
		$raw_new_secret = isset( $input['turnstile_secret_key'] ) ? (string) wp_unslash( $input['turnstile_secret_key'] ) : '';
		$new_secret = WPGUARD_Validation::opaque_key( $raw_new_secret );
		if ( '' !== trim( $raw_new_secret ) && '' === $new_secret ) {
			$errors[] = __( 'The Turnstile secret key is invalid or too long.', 'hard-guard-security' );
		}
		$old_secret = (string) $old['turnstile_secret_key'];
		if ( '' !== $new_secret && WPGUARD_Crypto::available() ) {
			$encrypted_secret = WPGUARD_Crypto::encrypt( $new_secret );
			$out['turnstile_secret_key'] = '' !== $encrypted_secret ? $encrypted_secret : $old_secret;
		} elseif ( '' === $new_secret && '' !== $old_secret && WPGUARD_Crypto::available() && ! WPGUARD_Crypto::is_encrypted( $old_secret ) ) {
			/* Migrate a plaintext secret saved by Hard Guard Security 1.3.0 or older. */
			$migrated_secret = WPGUARD_Crypto::encrypt( $old_secret );
			$out['turnstile_secret_key'] = '' !== $migrated_secret ? $migrated_secret : $old_secret;
		} else {
			$out['turnstile_secret_key'] = $old_secret;
		}
		$recipients = WPGUARD_Validation::email_list( (string) wp_unslash( $input['notification_recipients'] ?? $out['notification_recipients'] ) );
		if ( ! empty( $recipients['invalid'] ) ) {
			/* translators: %s: runtime value shown in this message. */
			$errors[] = sprintf( __( 'Notification recipients contain invalid email addresses: %s.', 'hard-guard-security' ), implode( ', ', array_slice( $recipients['invalid'], 0, 5 ) ) );
		} else {
			$out['notification_recipients'] = $recipients['value'];
		}
		$out['mail_transport'] = in_array( $input['mail_transport'] ?? '', array( 'native', 'smtp' ), true ) ? $input['mail_transport'] : (string) $out['mail_transport'];
		$raw_smtp_host = (string) wp_unslash( $input['smtp_host'] ?? $out['smtp_host'] );
		$smtp_host = WPGUARD_Validation::hostname( $raw_smtp_host );
		if ( '' !== trim( $raw_smtp_host ) && '' === $smtp_host ) {
			$errors[] = __( 'The SMTP host must be a valid hostname or IP address without a protocol or port.', 'hard-guard-security' );
		} else {
			$out['smtp_host'] = $smtp_host;
		}
		$out['smtp_port'] = max( 1, min( 65535, absint( $input['smtp_port'] ?? $out['smtp_port'] ) ) );
		$out['smtp_encryption'] = in_array( $input['smtp_encryption'] ?? '', array( 'none', 'tls', 'ssl' ), true ) ? $input['smtp_encryption'] : (string) $out['smtp_encryption'];
		$out['smtp_username'] = sanitize_text_field( (string) wp_unslash( $input['smtp_username'] ?? $out['smtp_username'] ) );
		$raw_from_email = (string) wp_unslash( $input['smtp_from_email'] ?? $out['smtp_from_email'] );
		$from_email = WPGUARD_Validation::email( $raw_from_email );
		if ( '' !== trim( $raw_from_email ) && '' === $from_email ) {
			$errors[] = __( 'The SMTP From email address is invalid.', 'hard-guard-security' );
		} else {
			$out['smtp_from_email'] = $from_email;
		}
		$out['smtp_from_name'] = sanitize_text_field( (string) wp_unslash( $input['smtp_from_name'] ?? $out['smtp_from_name'] ) );
		$new_password = isset( $input['smtp_password'] ) ? (string) wp_unslash( $input['smtp_password'] ) : '';
		if ( '' !== $new_password && WPGUARD_Crypto::available() ) {
			$encrypted = WPGUARD_Crypto::encrypt( $new_password );
			$out['smtp_password'] = '' !== $encrypted ? $encrypted : (string) $old['smtp_password'];
		} else {
			$out['smtp_password'] = (string) $old['smtp_password'];
		}

		if ( $import ) {
			foreach ( array( 'twofa_enabled', 'twofa_allow_email', 'twofa_allow_totp' ) as $key ) {
				if ( array_key_exists( $key, $input ) ) {
					$out[ $key ] = WPGUARD_Settings::bool( $input[ $key ] );
				}
			}
			$out['twofa_code_ttl_minutes'] = max( 3, min( 15, absint( $input['twofa_code_ttl_minutes'] ?? $out['twofa_code_ttl_minutes'] ) ) );
			$out['twofa_max_attempts'] = max( 3, min( 10, absint( $input['twofa_max_attempts'] ?? $out['twofa_max_attempts'] ) ) );
			$out['twofa_grace_days'] = max( 0, min( 30, absint( $input['twofa_grace_days'] ?? $out['twofa_grace_days'] ) ) );
			$valid_roles = function_exists( 'wp_roles' ) ? array_keys( wp_roles()->roles ) : array();
			$import_roles = isset( $input['twofa_required_roles'] ) && is_array( $input['twofa_required_roles'] ) ? array_map( 'sanitize_key', $input['twofa_required_roles'] ) : (array) $out['twofa_required_roles'];
			$out['twofa_required_roles'] = array_values( array_intersect( array_unique( $import_roles ), $valid_roles ) );
			if ( ! empty( $out['twofa_required_roles'] ) && empty( $out['twofa_allow_email'] ) && ( empty( $out['twofa_allow_totp'] ) || ! WPGUARD_Crypto::available() ) ) {
				$out['twofa_required_roles'] = array();
			}
		}
		if ( $import ) {
			$exclusions = WPGUARD_Scanner::sanitize_scan_exclusions( array_intersect_key( $input, array_flip( array( 'scanner_exclusions_enabled', 'scanner_skip_extensions', 'scanner_skip_directories' ) ) ) + $out );
			$out['scanner_exclusions_enabled'] = $exclusions['enabled'] ? 1 : 0;
			$out['scanner_skip_extensions'] = implode( ',', $exclusions['extensions'] );
			$out['scanner_skip_directories'] = implode( ',', $exclusions['directories'] );
			if ( $exclusions['invalid'] ) { $errors[] = __( 'Invalid or protected scan exclusions were supplied.', 'hard-guard-security' ); }
			$out['scanner_max_file_mb'] = max( 1, min( 50, absint( $input['scanner_max_file_mb'] ?? $out['scanner_max_file_mb'] ) ) );
			$out['scanner_quick_recent_days'] = max( 1, min( 365, absint( $input['scanner_quick_recent_days'] ?? $out['scanner_quick_recent_days'] ) ) );
			if ( array_key_exists( 'scanner_notify_findings', $input ) ) {
				$out['scanner_notify_findings'] = WPGUARD_Settings::bool( $input['scanner_notify_findings'] );
			}
			$out['scanner_notify_severity'] = isset( $input['scanner_notify_severity'] ) && 'critical' === sanitize_key( (string) $input['scanner_notify_severity'] ) ? 'critical' : 'high';
			$out['scanner_schedule_mode'] = isset( $input['scanner_schedule_mode'] ) && 'automatic' === sanitize_key( (string) $input['scanner_schedule_mode'] ) ? 'automatic' : 'manual';
			$out['scanner_schedule_days'] = max( 1, min( 365, absint( $input['scanner_schedule_days'] ?? $out['scanner_schedule_days'] ) ) );
		}
		if ( class_exists( 'WPGUARD_Application_Passwords' ) ) {
			$out = WPGUARD_Application_Passwords::sanitize_settings( $input, $out, $import );
		}
		if ( ! empty( $out['turnstile_enabled'] ) ) {
			$submitted_secret = isset( $input['turnstile_secret_key'] ) ? WPGUARD_Validation::opaque_key( (string) wp_unslash( $input['turnstile_secret_key'] ) ) : '';
			if ( '' === (string) $out['turnstile_site_key'] ) {
				$errors[] = __( 'Turnstile cannot be enabled without a site key.', 'hard-guard-security' );
			}
			if ( '' === $submitted_secret && '' === (string) $old['turnstile_secret_key'] ) {
				$errors[] = __( 'Turnstile cannot be enabled without a secret key.', 'hard-guard-security' );
			}
		}
		if ( 'smtp' === (string) $out['mail_transport'] && '' === (string) $out['smtp_host'] ) {
			$errors[] = __( 'Custom SMTP cannot be enabled without an SMTP host.', 'hard-guard-security' );
		}
		return $out;
	}


	private function tweak_checkbox( string $name, string $label, string $description, array $settings, bool $high_risk = false ): void {
		echo '<label class="wpguard-tweak-option"><span class="wpguard-tweak-control"><input type="checkbox" name="' . esc_attr( $name ) . '" value="1" ' . checked( ! empty( $settings[ $name ] ), true, false ) . '> <strong>' . esc_html( $label ) . '</strong>';
		if ( $high_risk ) {
			echo ' <span class="wpguard-risk">' . esc_html__( 'High risk', 'hard-guard-security' ) . '</span>';
		}
		echo '</span><span class="description">' . esc_html( $description ) . '</span></label>';
	}


	public function footer_text( $text ): string {
		$text = is_string( $text ) ? $text : '';
		if ( ! function_exists( 'get_current_screen' ) ) {
			return $text;
		}

		$screen = get_current_screen();
		if ( ! $screen || false === strpos( (string) $screen->id, 'wpguard' ) ) {
			return $text;
		}

		$website_url  = 'https://github.com/endriu7777/WP-Hard-Guard';
		$website_link = sprintf(
			'<a href="%1$s" target="_blank" rel="noopener noreferrer">%2$s</a>',
			esc_url( $website_url ),
			esc_html( $website_url )
		);

		return sprintf(
			/* translators: %1$s: plugin version; %2$s: author name; %3$s: email address; %4$s: linked website address. */
			esc_html__( 'Hard Guard Security %1$s — Author: %2$s | Email: %3$s | %4$s', 'hard-guard-security' ),
			esc_html( WPGUARD_VERSION ),
			esc_html( 'Andrzej Kupis' ),
			esc_html( 'contact@wp-hard-guard.ma7.eu' ),
			$website_link
		);
	}

	private function guard_tweaks(): void {
		$this->guard();
		if ( is_multisite() && ( ! is_main_site() || ! current_user_can( 'manage_network_options' ) ) ) {
			wp_die( esc_html__( 'Server-level System Tweaks can be changed only by a network administrator from the main site dashboard.', 'hard-guard-security' ), '', array( 'response' => 403 ) );
		}
	}

	private function guard_tweaks_post( string $nonce_action ): void {
		WPGUARD_Auth_Guard::require_post();
		$this->guard_tweaks();
		check_admin_referer( $nonce_action );
	}

	private function proxy_diagnostics(): void {
		$diagnostics = WPGUARD_IP::diagnostics();
		$reason_labels = array(
			'remote_addr_invalid' => __( 'REMOTE_ADDR is missing or invalid.', 'hard-guard-security' ),
			'remote_not_trusted'  => __( 'REMOTE_ADDR is not in Trusted proxy addresses, so forwarded headers were ignored.', 'hard-guard-security' ),
			'header_missing'      => __( 'The selected proxy header is not present.', 'hard-guard-security' ),
			'header_invalid'      => __( 'The selected proxy header is malformed or unsafe to parse.', 'hard-guard-security' ),
			'too_many_hops'       => __( 'The forwarded chain contains too many hops.', 'hard-guard-security' ),
			'all_hops_trusted'    => __( 'Every address in the forwarded chain is trusted; Hard Guard Security fell back to REMOTE_ADDR.', 'hard-guard-security' ),
			'source_invalid'      => __( 'The configured client-IP source is invalid.', 'hard-guard-security' ),
			'legacy_no_candidate' => __( 'Legacy automatic detection did not find a usable forwarded address.', 'hard-guard-security' ),
		);
		$reason = (string) ( $diagnostics['reason'] ?? '' );
		$resolved_from = (string) ( $diagnostics['resolved_from'] ?? 'remote_addr' );
		if ( 0 === strpos( $resolved_from, 'legacy_' ) ) {
			$legacy_source = substr( $resolved_from, 7 );
			$resolved_label = sprintf( /* translators: %s: proxy-header name. */ __( 'Legacy automatic: %s', 'hard-guard-security' ), WPGUARD_IP::source_label( $legacy_source ) );
		} else {
			$resolved_label = WPGUARD_IP::source_label( $resolved_from );
		}
		?>
		<div class="wpguard-proxy-diagnostics">
			<h3><?php esc_html_e( 'Proxy diagnostics', 'hard-guard-security' ); ?></h3>
			<p class="description"><?php esc_html_e( 'Current request using saved settings. Header values are shown only to administrators on this page and are not sent to the plugin author.', 'hard-guard-security' ); ?></p>
			<table class="widefat striped">
				<tbody>
					<tr><th><?php esc_html_e( 'REMOTE_ADDR', 'hard-guard-security' ); ?></th><td><code><?php echo esc_html( (string) ( $diagnostics['remote_addr'] ?? '' ) ?: '—' ); ?></code></td></tr>
					<tr><th><?php esc_html_e( 'Direct peer trusted', 'hard-guard-security' ); ?></th><td><?php echo ! empty( $diagnostics['remote_trusted'] ) ? esc_html__( 'Yes', 'hard-guard-security' ) : esc_html__( 'No', 'hard-guard-security' ); ?></td></tr>
					<tr><th><?php esc_html_e( 'Configured source', 'hard-guard-security' ); ?></th><td><?php echo esc_html( WPGUARD_IP::source_label( (string) ( $diagnostics['source'] ?? 'remote_addr' ) ) ); ?></td></tr>
					<tr><th><?php esc_html_e( 'Resolved visitor IP', 'hard-guard-security' ); ?></th><td><code><?php echo esc_html( (string) ( $diagnostics['ip'] ?? '' ) ?: '—' ); ?></code></td></tr>
					<tr><th><?php esc_html_e( 'Resolved from', 'hard-guard-security' ); ?></th><td><?php echo esc_html( $resolved_label ); ?></td></tr>
					<?php if ( ! empty( $diagnostics['fallback'] ) && '' !== $reason ) : ?>
						<tr><th><?php esc_html_e( 'Fallback reason', 'hard-guard-security' ); ?></th><td><?php echo esc_html( $reason_labels[ $reason ] ?? $reason ); ?></td></tr>
					<?php endif; ?>
					<?php foreach ( (array) ( $diagnostics['headers'] ?? array() ) as $name => $value ) : ?>
						<tr><th><?php echo esc_html( (string) $name ); ?></th><td><code><?php echo '' !== (string) $value ? esc_html( (string) $value ) : '—'; ?></code></td></tr>
					<?php endforeach; ?>
				</tbody>
			</table>
		</div>
		<?php
	}

	private function checkbox( string $name, string $label, array $settings ): void {
		echo '<label class="wpguard-check"><input type="checkbox" name="' . esc_attr( $name ) . '" value="1" ' . checked( ! empty( $settings[ $name ] ), true, false ) . '> ' . esc_html( $label ) . '</label>';
	}

	private function number( string $name, string $label, array $settings, int $min, int $max ): void {
		echo '<label>' . esc_html( $label ) . '<input type="number" name="' . esc_attr( $name ) . '" min="' . esc_attr( (string) $min ) . '" max="' . esc_attr( (string) $max ) . '" value="' . esc_attr( (string) $settings[ $name ] ) . '"></label>';
	}

	private function textarea( string $name, string $label, array $settings ): void {
		echo '<label>' . esc_html( $label ) . '<textarea name="' . esc_attr( $name ) . '" rows="7">' . esc_textarea( (string) $settings[ $name ] ) . '</textarea></label>';
	}

	private function guard(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You are not allowed to manage these settings.', 'hard-guard-security' ), '', array( 'response' => 403 ) );
		}
	}

	private function guard_post( string $nonce_action ): void {
		WPGUARD_Auth_Guard::require_post();
		$this->guard();
		check_admin_referer( $nonce_action );
	}

	private function set_notice( string $type, string $message, string $url = '', string $context = '' ): void {
		set_transient( self::NOTICE_PREFIX . get_current_user_id() . ( 'repair' === $context ? '_repair' : '' ), array( 'type' => $type, 'message' => $message, 'url' => $url ), 5 * MINUTE_IN_SECONDS );
	}

	private function notice( string $context = '' ): void {
		$key = self::NOTICE_PREFIX . get_current_user_id() . ( 'repair' === $context ? '_repair' : '' );
		$notice = get_transient( $key );
		delete_transient( $key );
		if ( ! is_array( $notice ) || empty( $notice['message'] ) ) {
			return;
		}
		$type = in_array( $notice['type'] ?? '', array( 'success', 'warning', 'error', 'info' ), true ) ? $notice['type'] : 'info';
		echo '<div class="notice notice-' . esc_attr( $type ) . ( 'repair' === $context ? ' inline' : ' is-dismissible' ) . '"><p>' . esc_html( (string) $notice['message'] );
		if ( ! empty( $notice['url'] ) ) {
			echo '<br><code class="wpguard-recovery-url">' . esc_html( (string) $notice['url'] ) . '</code><br><a class="button" target="_blank" rel="noopener" href="' . esc_url( (string) $notice['url'] ) . '">' . esc_html__( 'Open URL', 'hard-guard-security' ) . '</a>';
		}
		echo '</p></div>';
	}
}
