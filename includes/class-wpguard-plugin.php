<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class WPGUARD_Plugin {
	private static ?self $instance = null;
	private bool $booted = false;

	public static function instance(): self {
		if ( null === self::$instance ) {
			self::$instance = new self();
		}
		return self::$instance;
	}

	private function __construct() {}

	public function boot(): void {
		if ( $this->booted ) {
			return;
		}
		$this->booted = true;
		WPGUARD_Settings::hooks();
		if ( WPGUARD_Activator::needs_upgrade() ) {
			WPGUARD_Activator::activate_site();
		}
		WPGUARD_System_Tweaks::enforce_runtime_settings();
		WPGUARD_Server_Rules_Guard::hooks();
		WPGUARD_Server_Rules_Guard::sync_schedule();
		WPGUARD_Two_Factor::instance()->hooks();
		( new WPGUARD_Rate_Limiter() )->hooks();
		add_action( 'wpguard_daily_cleanup', array( 'WPGUARD_Auth_Guard', 'cleanup' ) );
		( new WPGUARD_Turnstile() )->hooks();
		WPGUARD_Application_Passwords::instance()->hooks();
		( new WPGUARD_Login_URL() )->hooks();
		( new WPGUARD_Hardening() )->hooks();
		( new WPGUARD_SSL() )->hooks();
		WPGUARD_Antispam::instance()->hooks();
		( new WPGUARD_Geo_Access() )->hooks();
		WPGUARD_Audit::instance()->hooks();
		WPGUARD_Notifications::hooks();
		WPGUARD_DB_Admin_Monitor::hooks();
		WPGUARD_DB_Admin_Monitor::sync_schedule();
		if ( class_exists( 'WPGUARD_Live_Traffic' ) ) {
			WPGUARD_Live_Traffic::instance()->hooks();
		}
		WPGUARD_Scanner_Scheduler::hooks();
		WPGUARD_Vulnerability_DB::hooks();
		WPGUARD_Vulnerability_DB::ensure_schedule();
		WPGUARD_Privacy::hooks();
		( new WPGUARD_Donations() )->hooks();
		if ( is_admin() ) {
			add_action( 'admin_notices', array( $this, 'scanner_migration_notice' ) );
			( new WPGUARD_Admin() )->hooks();
			WPGUARD_Antispam_Admin::instance()->hooks();
			WPGUARD_Scanner_Admin::instance()->hooks();
			WPGUARD_Audit_Admin::instance()->hooks();
		}
		add_action( 'wpguard_daily_cleanup', array( 'WPGUARD_Logger', 'cleanup' ) );
		add_action( 'wp_initialize_site', array( $this, 'activate_new_site' ), 10, 1 );
		add_action( 'admin_init', array( $this, 'privacy_policy' ) );
	}


	public function scanner_migration_notice(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}
		$notice = get_option( 'wpguard_scanner_migration_notice', array() );
		if ( ! is_array( $notice ) || empty( $notice['message'] ) ) {
			return;
		}
		delete_option( 'wpguard_scanner_migration_notice' );
		?>
		<div class="notice notice-success is-dismissible"><p><strong><?php esc_html_e( 'Hard Guard Security:', 'hard-guard-security' ); ?></strong> <?php echo esc_html( (string) $notice['message'] ); ?></p></div>
		<?php
	}

	/** @param WP_Site $site */
	public function activate_new_site( $site ): void {
		if ( ! is_multisite() ) {
			return;
		}
		if ( ! function_exists( 'is_plugin_active_for_network' ) ) {
			$include = WPGUARD_Filesystem::admin_path( 'includes/plugin.php' );
			if ( '' !== $include && is_readable( $include ) ) {
				require_once $include;
			}
		}
		if ( ! is_plugin_active_for_network( plugin_basename( WPGUARD_FILE ) ) ) {
			return;
		}
		switch_to_blog( (int) $site->blog_id );
		WPGUARD_Activator::activate_site();
		restore_current_blog();
	}

	public function privacy_policy(): void {
		if ( ! function_exists( 'wp_add_privacy_policy_content' ) ) {
			return;
		}
		$content = '<p>' . esc_html__( 'Hard Guard Security does not send telemetry, usage statistics, scan results, website files, or installed software inventory to the plugin author. When Vulnerability Monitoring is enabled, it can download the public signed threat-intelligence database from the Hard Guard feed server; the server can receive ordinary connection metadata such as the requesting IP address, request time, requested URL, HTTP headers, and the Hard-Guard-Security User-Agent.', 'hard-guard-security' ) . '</p>';
		$content .= '<p>' . esc_html__( 'Hard Guard Security stores security and administrative Audit Log events in the local WordPress database. Depending on enabled Audit Log categories, records can include login results, IP addresses, usernames, user and role changes, software updates, content actions, request paths without query strings, event time and technical context. Known password, token, nonce, cookie, authorization and API-key fields are redacted before storage. The configured severity-specific retention periods and maximum-event limit control automatic deletion.', 'hard-guard-security' ) . '</p>';
		$content .= '<p>' . esc_html__( 'The Active Sessions screen reads existing WordPress login-session metadata only when an authorized administrator opens that screen. The Live Traffic screen is also on-demand: while it is open, Hard Guard Security temporarily receives short browser heartbeats containing the resolved visitor IP address, logged-in WordPress user identity when applicable, current page path, user agent and last-seen time. Live Traffic data is temporary, is not added to the Audit Log, and stops being collected shortly after the monitoring screen is closed. Visitors expire from the display after 75 seconds; expired temporary database records are deleted during monitoring or scheduled cleanup, which may be delayed if WP-Cron is not running. Sensitive query-parameter names such as passwords, tokens, nonces and API keys are redacted.', 'hard-guard-security' ) . '</p>';
		$content .= '<p>' . esc_html__( 'When Cloudflare Turnstile is enabled, the browser loads a Cloudflare script and a validation token, IP address and related request data are sent to Cloudflare for verification.', 'hard-guard-security' ) . '</p>';
		$turnstile_addendum_link = '<a href="' . esc_url( 'https://www.cloudflare.com/turnstile-privacy-policy/' ) . '" target="_blank" rel="noopener noreferrer">' . esc_html__( 'Turnstile Privacy Addendum', 'hard-guard-security' ) . '</a>';
		/* translators: %s: Link to Cloudflare's Turnstile Privacy Addendum. */
		$content .= '<p>' . wp_kses_post( sprintf( __( "Website administrators should review Cloudflare's %s and reference it in their own privacy policy where required.", 'hard-guard-security' ), $turnstile_addendum_link ) ) . '</p>';
		$content .= '<p>' . esc_html__( 'Hard Guard Security sends email through the SMTP server selected and configured by the website administrator.', 'hard-guard-security' ) . '</p>';
		$content .= '<p>' . esc_html__( 'The SMTP password is stored encrypted in the local WordPress database when Sodium or OpenSSL is available.', 'hard-guard-security' ) . '</p>';
		$content .= '<p>' . esc_html__( 'Authenticator secrets are stored encrypted in WordPress user metadata when Sodium or OpenSSL is available. Recovery codes are stored as one-way password hashes. When role enforcement is enabled, Hard Guard Security also stores a per-user 2FA setup deadline.', 'hard-guard-security' ) . '</p>';
		$content .= '<p>' . esc_html__( 'When Application Password management is enabled, Hard Guard Security records security events such as credential creation, revocation, first use, use from a different resolved client IP, and failed authentication. Hard Guard Security stores the last resolved client IP per credential in user metadata for new-IP alerts. Plaintext Application Passwords and their stored hashes are never written to Hard Guard Security logs or settings.', 'hard-guard-security' ) . '</p>';
		$country_service_link = '<a href="' . esc_url( 'https://country.is/' ) . '" target="_blank" rel="noopener noreferrer">country.is</a>';
		/* translators: %s: Link to the country.is service website. */
		$content .= '<p>' . wp_kses_post( sprintf( __( 'When GeoIP Access Control or Antispam country rules require a country lookup, Hard Guard Security sends the resolved visitor IP address to the %s IP-to-country service. Successful results are cached locally for 24 hours and failed lookups for 10 minutes. An administrator can also run Test country detection after accepting the displayed confirmation. Blocked requests can be written to the local Audit Log with the country code, resolved client IP, request path without query parameters, policy mode, and country-data source.', 'hard-guard-security' ), $country_service_link ) ) . '</p>';
		$content .= '<p>' . esc_html__( 'Loading the Settings page and saving unrelated settings do not initiate country.is lookups. When Antispam country rules are active, opening the Antispam page performs a cached country.is lookup for the current administrator IP so the real service status can be displayed. Protected submissions, active GeoIP Access Control, the administrator-country safety check, and the explicit country-detection test can also require a lookup.', 'hard-guard-security' ) . '</p>';
		$content .= '<p>' . esc_html__( 'When Antispam is enabled, Hard Guard Security stores local incident records such as IP address, a keyed one-way hash of the submitted email, email domain, risk score, reasons, country code returned by country.is, and an optional short content excerpt. Retention settings control automatic deletion.', 'hard-guard-security' ) . '</p>';
		$content .= '<p>' . esc_html__( 'When Scanner runs manually or automatically, Hard Guard Security stores local scan metadata, file paths, checksums, matched rule identifiers, line numbers, risk scores, and short escaped excerpts. When an administrator explicitly selects Database Malware Scanner for a manual scan, Hard Guard Security also inspects selected WordPress database content locally and stores database table/record identifiers, matched behavioural rules, risk scores, and short escaped/redacted excerpts in a separate local findings table. Database Malware Scanner is read-only and does not modify scanned WordPress records. Automatic scans are scheduled through WordPress cron and remain on the website server. Quarantined files remain on the server in protected non-executable form until restored or manually removed. File contents and scanned database content are not uploaded to an external scanning service.', 'hard-guard-security' ) . '</p>';
		$content .= '<p>' . esc_html__( 'When Vulnerability Monitoring is enabled, Hard Guard Security periodically downloads a signed public threat-intelligence database using a neutral Hard-Guard-Security User-Agent. The request does not contain the website URL, installed plugin/theme list, installed versions, scan results, file names, or file contents. WordPress Core, plugin and theme versions are compared to the downloaded database locally. Hard Guard Security can also read the existing local WordPress update cache to label components as outdated without initiating an additional WordPress.org update request.', 'hard-guard-security' ) . '</p>';
		$content .= '<p>' . esc_html__( 'When an administrator runs WordPress Core or supported plugin file-integrity checks, Hard Guard Security requests official checksum data from WordPress.org for the installed software version and locale. Website files and file contents are not sent to WordPress.org.', 'hard-guard-security' ) . '</p>';
		$content .= '<p>' . esc_html__( 'When an administrator explicitly uses File Repair, Hard Guard Security requests an official exact-version checksum and original file from WordPress.org (Core or plugin SVN and checksum services). The official component identity and file path are included in these requests; local contents and hashes stay on the site. A local database backup of the previous file is retained until the administrator undoes the repair or discards the backup. It may contain sensitive or malicious code and is not executed.', 'hard-guard-security' ) . '</p>';
		$content .= '<p>' . esc_html__( 'SSL, security-header and loopback safety diagnostics can make HTTP or TLS requests to the administrator’s own website. These checks do not send website files to the plugin author.', 'hard-guard-security' ) . '</p>';
		wp_add_privacy_policy_content( 'Hard Guard Security', wp_kses_post( wpautop( $content ) ) );
	}
}
