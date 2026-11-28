<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter -- Moderation screens query the plugin's fixed spam table and require live data.
// phpcs:disable WordPress.Security.NonceVerification.Missing -- State-changing handlers verify nonces and capabilities through guard_post() before request values are read.


final class WPGUARD_Antispam_Admin {
	private const NOTICE_PREFIX = 'wpguard_antispam_notice_';
	private const VALIDATION_PREFIX = 'wpguard_antispam_validation_';
	private static ?self $instance = null;

	public static function instance(): self {
		if ( null === self::$instance ) {
			self::$instance = new self();
		}
		return self::$instance;
	}

	private function __construct() {}

	public function hooks(): void {
		add_action( 'admin_post_wpguard_save_antispam', array( $this, 'save' ) );
		add_action( 'admin_post_wpguard_antispam_record_action', array( $this, 'record_action' ) );
		add_action( 'admin_post_wpguard_antispam_clear', array( $this, 'clear' ) );
		add_action( 'admin_post_wpguard_antispam_send_digest', array( $this, 'send_digest' ) );
	}

	public function page(): void {
		$this->guard();
		$s = WPGUARD_Settings::get_all();
		$pending = get_transient( self::VALIDATION_PREFIX . get_current_user_id() );
		delete_transient( self::VALIDATION_PREFIX . get_current_user_id() );
		if ( is_array( $pending ) ) {
			$s = wp_parse_args( $pending, $s );
		}
		$summary = WPGUARD_Antispam::stats_summary( 7 );
		$country_lookup_enabled = 'off' !== (string) $s['antispam_country_mode'] && '' !== trim( (string) $s['antispam_countries'] );
		$country_info = WPGUARD_Antispam::country_info( $country_lookup_enabled );
		$recipients = WPGUARD_Notifications::recipients();
		$transport = (string) WPGUARD_Settings::get( 'mail_transport' );
		$records = $this->records();
		$quarantine_total = $this->record_count();
		?>
		<div class="wrap wpguard-wrap wpguard-antispam-wrap">
			<h1><?php esc_html_e( 'Hard Guard Security Antispam', 'hard-guard-security' ); ?></h1>
			<?php $this->notice(); ?>

			<div class="wpguard-cards wpguard-ssl-cards">
				<div class="wpguard-card"><strong><?php echo esc_html( (string) $summary['total'] ); ?></strong><span><?php esc_html_e( 'submissions checked / 7 days', 'hard-guard-security' ); ?></span></div>
				<div class="wpguard-card"><strong><?php echo esc_html( (string) ( $summary['moderate'] + $summary['spam'] + $summary['reject'] ) ); ?></strong><span><?php esc_html_e( 'flagged / 7 days', 'hard-guard-security' ); ?></span></div>
				<div class="wpguard-card"><strong><?php echo esc_html( (string) $summary['registration'] ); ?></strong><span><?php esc_html_e( 'registrations checked', 'hard-guard-security' ); ?></span></div>
				<div class="wpguard-card"><strong><?php echo esc_html( (string) $quarantine_total ); ?></strong><span><?php esc_html_e( 'quarantine records', 'hard-guard-security' ); ?></span></div>
			</div>

			<nav class="wpguard-panel wpguard-help-nav" aria-label="<?php esc_attr_e( 'Antispam sections', 'hard-guard-security' ); ?>">
				<strong><?php esc_html_e( 'Sections', 'hard-guard-security' ); ?></strong>
				<a href="#wpguard-antispam-overview"><?php esc_html_e( 'Overview', 'hard-guard-security' ); ?></a>
				<a href="#wpguard-antispam-forms"><?php esc_html_e( 'Protected Forms', 'hard-guard-security' ); ?></a>
				<a href="#wpguard-antispam-detection"><?php esc_html_e( 'Detection', 'hard-guard-security' ); ?></a>
				<a href="#wpguard-antispam-country"><?php esc_html_e( 'Country & Language', 'hard-guard-security' ); ?></a>
				<a href="#wpguard-antispam-email"><?php esc_html_e( 'Email Rules', 'hard-guard-security' ); ?></a>
				<a href="#wpguard-antispam-management"><?php esc_html_e( 'Spam Management', 'hard-guard-security' ); ?></a>
				<a href="#wpguard-antispam-notifications"><?php esc_html_e( 'Notifications', 'hard-guard-security' ); ?></a>
				<a href="#wpguard-antispam-statistics"><?php esc_html_e( 'Statistics', 'hard-guard-security' ); ?></a>
				<a href="#wpguard-antispam-quarantine"><?php esc_html_e( 'Quarantine', 'hard-guard-security' ); ?></a>
			</nav>

			<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
				<input type="hidden" name="action" value="wpguard_save_antispam">
				<?php wp_nonce_field( 'wpguard_save_antispam' ); ?>

				<section id="wpguard-antispam-overview" class="wpguard-panel wpguard-help-section">
					<h2><?php esc_html_e( 'Overview', 'hard-guard-security' ); ?></h2>
					<?php $this->checkbox( 'antispam_enabled', __( 'Enable Hard Guard Security Antispam', 'hard-guard-security' ), $s ); ?>
					<p><?php esc_html_e( 'The module protects native WordPress comments and registration, WooCommerce reviews, and optional classic WooCommerce My Account registration and lost-password request forms. Submission content is evaluated locally. When country rules are active, only the resolved visitor IP address is sent to country.is. Other signals are combined into a risk score.', 'hard-guard-security' ); ?></p>
					<div class="notice notice-info inline"><p><?php esc_html_e( 'Start with the recommended defaults. Review the quarantine before lowering score thresholds or using strict country allowlists.', 'hard-guard-security' ); ?></p></div>
				</section>

				<section id="wpguard-antispam-forms" class="wpguard-panel wpguard-help-section">
					<h2><?php esc_html_e( 'Protected Forms', 'hard-guard-security' ); ?></h2>
					<?php $this->checkbox( 'antispam_disable_comments', __( 'Disable comments completely', 'hard-guard-security' ), $s ); ?>
					<p class="description"><?php esc_html_e( 'Closes comments, reviews, pingbacks and trackbacks, blocks native and REST comment submissions, hides existing comments and comment feeds on the public site, and removes comment controls and comment-management screens from the WordPress panel. Existing comments are not deleted and return when this option is disabled. WooCommerce product reviews are also disabled.', 'hard-guard-security' ); ?></p>
					<div class="notice notice-warning inline"><p><?php esc_html_e( 'This switch works independently from Enable Hard Guard Security Antispam. Use it when the website should not accept or display comments at all.', 'hard-guard-security' ); ?></p></div>
					<?php $this->checkbox( 'antispam_protect_comments', __( 'Protect native WordPress comments and WooCommerce reviews', 'hard-guard-security' ), $s ); ?>
					<?php $this->checkbox( 'antispam_protect_registration', __( 'Protect native WordPress user registration', 'hard-guard-security' ), $s ); ?>
					<?php $this->checkbox( 'antispam_protect_woocommerce_registration', __( 'Protect WooCommerce My Account registration', 'hard-guard-security' ), $s ); ?>
					<?php $this->checkbox( 'antispam_protect_woocommerce_lost_password', __( 'Protect WooCommerce lost-password requests', 'hard-guard-security' ), $s ); ?>
					<p class="description"><?php esc_html_e( 'WooCommerce protection targets the classic My Account forms only. Checkout, checkout account creation, and Store API registration are not intercepted.', 'hard-guard-security' ); ?></p>
					<?php $this->checkbox( 'antispam_protect_pingbacks', __( 'Also inspect pingbacks and trackbacks', 'hard-guard-security' ), $s ); ?>
					<?php $this->checkbox( 'antispam_trust_logged_in', __( 'Trust logged-in users', 'hard-guard-security' ), $s ); ?>
					<?php $this->checkbox( 'antispam_trust_approved_commenters', __( 'Reduce the risk score for previously approved commenters', 'hard-guard-security' ), $s ); ?>
					<p class="description"><?php esc_html_e( 'External form plugins are not intercepted generically in this release. Dedicated adapters are safer and can be added later for Contact Form 7, WPForms, Elementor Forms, Fluent Forms, and Gravity Forms.', 'hard-guard-security' ); ?></p>
				</section>

				<section id="wpguard-antispam-detection" class="wpguard-panel wpguard-help-section">
					<h2><?php esc_html_e( 'Detection', 'hard-guard-security' ); ?></h2>
					<div class="wpguard-grid">
						<div>
							<?php $this->checkbox( 'antispam_honeypot', __( 'Enable hidden honeypot field', 'hard-guard-security' ), $s ); ?>
							<?php $this->checkbox( 'antispam_js_token', __( 'Require a JavaScript-confirmed form token', 'hard-guard-security' ), $s ); ?>
							<?php $this->select( 'antispam_math_captcha_mode', __( 'Math CAPTCHA', 'hard-guard-security' ), $s, array(
								'off'        => __( 'Off', 'hard-guard-security' ),
								'always'     => __( 'Always', 'hard-guard-security' ),
								'suspicious' => __( 'Only for suspicious visitors', 'hard-guard-security' ),
							) ); ?>
							<p class="description"><?php esc_html_e( 'Adds a small arithmetic challenge to protected comments, registration forms, and WooCommerce lost-password requests. Suspicious mode shows it when the visitor IP has recent local spam/reject history or is close to the rate limit for that form type.', 'hard-guard-security' ); ?></p>
							<?php $this->number( 'antispam_min_submission_seconds', __( 'Minimum form completion time (seconds)', 'hard-guard-security' ), $s, 0, 30 ); ?>
							<?php $this->number( 'antispam_max_links', __( 'Maximum links in a comment', 'hard-guard-security' ), $s, 0, 50 ); ?>
						</div>
						<div>
							<?php $this->number( 'antispam_comment_rate_limit', __( 'Comments allowed per IP/window', 'hard-guard-security' ), $s, 0, 1000 ); ?>
							<?php $this->number( 'antispam_comment_rate_window', __( 'Comment rate window (minutes)', 'hard-guard-security' ), $s, 1, 1440 ); ?>
							<?php $this->number( 'antispam_registration_rate_limit', __( 'Registrations allowed per IP/window', 'hard-guard-security' ), $s, 0, 1000 ); ?>
							<?php $this->number( 'antispam_registration_rate_window', __( 'Registration rate window (minutes)', 'hard-guard-security' ), $s, 1, 1440 ); ?>
							<?php $this->number( 'antispam_password_reset_rate_limit', __( 'Password reset requests allowed per IP/window', 'hard-guard-security' ), $s, 0, 1000 ); ?>
							<?php $this->number( 'antispam_password_reset_rate_window', __( 'Password reset rate window (minutes)', 'hard-guard-security' ), $s, 1, 1440 ); ?>
						</div>
					</div>
					<?php $this->textarea( 'antispam_blocked_patterns', __( 'Blocked phrases and wildcard patterns — one per line', 'hard-guard-security' ), $s, 7 ); ?>
					<p class="description"><?php esc_html_e( 'Use plain text or * as a wildcard, for example “cheap * pills”. Lines beginning with # are treated as comments. Arbitrary regular expressions are intentionally not executed.', 'hard-guard-security' ); ?></p>
					<h3><?php esc_html_e( 'Risk score thresholds', 'hard-guard-security' ); ?></h3>
					<div class="wpguard-grid">
						<?php $this->number( 'antispam_moderate_threshold', __( 'Send comments to moderation at', 'hard-guard-security' ), $s, 1, 99 ); ?>
						<?php $this->number( 'antispam_spam_threshold', __( 'Mark as spam / block registration or password reset at', 'hard-guard-security' ), $s, 2, 199 ); ?>
						<?php $this->number( 'antispam_reject_threshold', __( 'Reject comments immediately at', 'hard-guard-security' ), $s, 3, 300 ); ?>
					</div>
					<div class="wpguard-help-example"><strong><?php esc_html_e( 'Default scoring example', 'hard-guard-security' ); ?></strong><pre><code>Honeypot filled: +100
Too fast: +30
JavaScript token missing: +25
Rate limit exceeded: +60
Blocked email domain: +100
Country risk list: configurable
Previous local spam: up to +40</code></pre></div>
				</section>

				<section id="wpguard-antispam-country" class="wpguard-panel wpguard-help-section">
					<h2><?php esc_html_e( 'Country & Language', 'hard-guard-security' ); ?></h2>
					<p><strong><?php esc_html_e( 'Country lookup status:', 'hard-guard-security' ); ?></strong> <?php echo esc_html( $country_info['source'] ); ?><?php if ( '' !== $country_info['code'] ) : ?> — <code><?php echo esc_html( $country_info['code'] ); ?></code><?php elseif ( ! $country_lookup_enabled ) : ?> — <?php esc_html_e( 'not tested because country filtering is disabled or has no countries', 'hard-guard-security' ); ?><?php endif; ?></p>
					<p class="description"><?php esc_html_e( 'Country detection uses only the country.is API. When country rules are active, opening this Antispam page checks the current administrator IP and displays the real API result. Comment, registration, and password-reset form content is not sent to country.is.', 'hard-guard-security' ); ?></p>
					<?php if ( $country_lookup_enabled && '' === $country_info['code'] ) : ?><div class="notice notice-error inline"><p><?php esc_html_e( 'Country filtering is active, but country.is did not return a valid country for the current request. Review the failure action below because it now controls whether submissions are allowed, moderated, or blocked.', 'hard-guard-security' ); ?></p></div><?php endif; ?>
					<div class="notice notice-info inline"><p><?php esc_html_e( 'Country filtering applies only to protected comments, registrations, and WooCommerce lost-password requests. It does not block visiting or browsing the site.', 'hard-guard-security' ); ?></p></div>
					<label><?php esc_html_e( 'Country filtering mode', 'hard-guard-security' ); ?><select name="antispam_country_mode">
						<option value="off" <?php selected( $s['antispam_country_mode'], 'off' ); ?>><?php esc_html_e( 'Disabled', 'hard-guard-security' ); ?></option>
						<option value="score" <?php selected( $s['antispam_country_mode'], 'score' ); ?>><?php esc_html_e( 'Add risk score for selected countries', 'hard-guard-security' ); ?></option>
						<option value="allow" <?php selected( $s['antispam_country_mode'], 'allow' ); ?>><?php esc_html_e( 'Allow only selected countries', 'hard-guard-security' ); ?></option>
						<option value="block" <?php selected( $s['antispam_country_mode'], 'block' ); ?>><?php esc_html_e( 'Block selected countries', 'hard-guard-security' ); ?></option>
					</select></label>
					<?php $this->textarea( 'antispam_countries', __( 'Selected countries — ISO 3166-1 alpha-2 codes', 'hard-guard-security' ), $s, 3 ); ?>
					<p class="description"><a href="https://en.wikipedia.org/wiki/ISO_3166-1_alpha-2" target="_blank" rel="noopener noreferrer"><?php esc_html_e( 'Open the ISO 3166-1 alpha-2 country code list ↗', 'hard-guard-security' ); ?></a> <?php esc_html_e( 'Enter two-letter codes separated by commas or new lines, for example: PL, DE, US.', 'hard-guard-security' ); ?></p>
					<?php $this->number( 'antispam_country_score', __( 'Risk points for selected country', 'hard-guard-security' ), $s, 1, 100 ); ?>
					<label><?php esc_html_e( 'When country cannot be determined', 'hard-guard-security' ); ?><select name="antispam_country_unknown_action">
						<option value="allow" <?php selected( $s['antispam_country_unknown_action'], 'allow' ); ?>><?php esc_html_e( 'Allow the submission', 'hard-guard-security' ); ?></option>
						<option value="moderate" <?php selected( $s['antispam_country_unknown_action'], 'moderate' ); ?>><?php esc_html_e( 'Moderate comments and block registrations', 'hard-guard-security' ); ?></option>
						<option value="reject" <?php selected( $s['antispam_country_unknown_action'], 'reject' ); ?>><?php esc_html_e( 'Block the submission', 'hard-guard-security' ); ?></option>
					</select></label>
					<div class="notice notice-warning inline"><p><?php esc_html_e( 'Allow-only and blocklist modes are strict policies: matching submissions are rejected directly and trusted-email score reductions cannot override them. IP geolocation is approximate, so risk scoring is safer when false positives would be costly.', 'hard-guard-security' ); ?></p></div>
					<h3><?php esc_html_e( 'Language filtering', 'hard-guard-security' ); ?></h3>
					<?php $this->checkbox( 'antispam_language_enabled', __( 'Check comment language', 'hard-guard-security' ), $s ); ?>
					<?php $this->textarea( 'antispam_allowed_languages', __( 'Allowed language codes', 'hard-guard-security' ), $s, 3 ); ?>
					<label><?php esc_html_e( 'When a detected language is not allowed', 'hard-guard-security' ); ?><select name="antispam_disallowed_language_action">
						<option value="moderate" <?php selected( $s['antispam_disallowed_language_action'], 'moderate' ); ?>><?php esc_html_e( 'Send the comment to moderation', 'hard-guard-security' ); ?></option>
						<option value="spam" <?php selected( $s['antispam_disallowed_language_action'], 'spam' ); ?>><?php esc_html_e( 'Mark the comment as spam', 'hard-guard-security' ); ?></option>
						<option value="reject" <?php selected( $s['antispam_disallowed_language_action'], 'reject' ); ?>><?php esc_html_e( 'Reject the comment immediately', 'hard-guard-security' ); ?></option>
					</select></label>
					<label><?php esc_html_e( 'When language is unknown', 'hard-guard-security' ); ?><select name="antispam_unknown_language_action">
						<option value="allow" <?php selected( $s['antispam_unknown_language_action'], 'allow' ); ?>><?php esc_html_e( 'Allow the comment', 'hard-guard-security' ); ?></option>
						<option value="moderate" <?php selected( $s['antispam_unknown_language_action'], 'moderate' ); ?>><?php esc_html_e( 'Send the comment to moderation', 'hard-guard-security' ); ?></option>
						<option value="spam" <?php selected( $s['antispam_unknown_language_action'], 'spam' ); ?>><?php esc_html_e( 'Mark the comment as spam', 'hard-guard-security' ); ?></option>
						<option value="reject" <?php selected( $s['antispam_unknown_language_action'], 'reject' ); ?>><?php esc_html_e( 'Reject the comment immediately', 'hard-guard-security' ); ?></option>
					</select></label>
					<p class="description"><?php esc_html_e( 'Language actions are direct decisions and are not weakened by trusted-email score reductions. Detection is a local heuristic for common Latin, Cyrillic, Arabic, and CJK text; very short comments are reported as unknown.', 'hard-guard-security' ); ?></p>
				</section>

				<section id="wpguard-antispam-email" class="wpguard-panel wpguard-help-section">
					<h2><?php esc_html_e( 'Email Rules', 'hard-guard-security' ); ?></h2>
					<div class="wpguard-grid">
						<?php $this->textarea( 'antispam_trusted_emails', __( 'Trusted email addresses', 'hard-guard-security' ), $s, 5 ); ?>
						<?php $this->textarea( 'antispam_trusted_domains', __( 'Trusted email domains', 'hard-guard-security' ), $s, 5 ); ?>
						<?php $this->textarea( 'antispam_blocked_email_domains', __( 'Blocked email domains', 'hard-guard-security' ), $s, 5 ); ?>
						<?php $this->textarea( 'antispam_disposable_email_domains', __( 'Disposable email domains', 'hard-guard-security' ), $s, 5 ); ?>
					</div>
					<p class="description"><?php esc_html_e( 'Enter one value per line or separate values with commas. Trusted email rules lower the score but do not bypass a filled honeypot or other strong evidence. Hard Guard Security does not download or promise to maintain a global disposable-domain database.', 'hard-guard-security' ); ?></p>
				</section>

				<section id="wpguard-antispam-management" class="wpguard-panel wpguard-help-section">
					<h2><?php esc_html_e( 'Spam Management', 'hard-guard-security' ); ?></h2>
					<?php $this->checkbox( 'antispam_store_excerpt', __( 'Store a short content excerpt in the local quarantine', 'hard-guard-security' ), $s ); ?>
					<?php $this->checkbox( 'antispam_auto_delete', __( 'Automatically delete old quarantine records', 'hard-guard-security' ), $s ); ?>
					<?php $this->number( 'antispam_retention_days', __( 'Quarantine retention (days)', 'hard-guard-security' ), $s, 1, 365 ); ?>
					<p class="description"><?php esc_html_e( 'Full email addresses are not stored in the Hard Guard Security quarantine table. Hard Guard Security stores a hash, email domain, IP, score, reasons, and—when enabled—a maximum 500-character content excerpt. Native spam comments still retain their original data in the WordPress comments table.', 'hard-guard-security' ); ?></p>
				</section>

				<section id="wpguard-antispam-notifications" class="wpguard-panel wpguard-help-section">
					<h2><?php esc_html_e( 'Notifications', 'hard-guard-security' ); ?></h2>
					<?php $this->checkbox( 'antispam_digest_enabled', __( 'Send antispam digest emails', 'hard-guard-security' ), $s ); ?>
					<label><?php esc_html_e( 'Digest frequency', 'hard-guard-security' ); ?><select name="antispam_digest_frequency"><option value="daily" <?php selected( $s['antispam_digest_frequency'], 'daily' ); ?>><?php esc_html_e( 'Daily', 'hard-guard-security' ); ?></option><option value="weekly" <?php selected( $s['antispam_digest_frequency'], 'weekly' ); ?>><?php esc_html_e( 'Weekly', 'hard-guard-security' ); ?></option></select></label>
					<?php $this->checkbox( 'antispam_outbreak_alert_enabled', __( 'Send an alert when an unusual spam wave is detected', 'hard-guard-security' ), $s ); ?>
					<?php $this->number( 'antispam_outbreak_threshold', __( 'Outbreak threshold — incidents per hour', 'hard-guard-security' ), $s, 10, 10000 ); ?>
					<p class="description"><?php esc_html_e( 'Messages use the recipients and wp_mail/SMTP transport configured in Hard Guard Security Settings. Outbreak alerts have a six-hour cooldown.', 'hard-guard-security' ); ?></p>
					<p class="description"><strong><?php esc_html_e( 'Current delivery:', 'hard-guard-security' ); ?></strong> <?php echo esc_html( 'smtp' === $transport ? __( 'Custom SMTP', 'hard-guard-security' ) : __( 'WordPress wp_mail()', 'hard-guard-security' ) ); ?> — <strong><?php esc_html_e( 'recipients:', 'hard-guard-security' ); ?></strong> <?php echo esc_html( ! empty( $recipients ) ? implode( ', ', $recipients ) : __( 'none', 'hard-guard-security' ) ); ?>. <a href="<?php echo esc_url( admin_url( 'admin.php?page=wpguard-settings' ) ); ?>"><?php esc_html_e( 'Open mail settings', 'hard-guard-security' ); ?></a></p>
				</section>

				<?php submit_button( __( 'Save Antispam settings', 'hard-guard-security' ) ); ?>
			</form>

			<section id="wpguard-antispam-statistics" class="wpguard-panel wpguard-help-section">
				<h2><?php esc_html_e( 'Statistics — last 7 days', 'hard-guard-security' ); ?></h2>
				<p class="description"><?php esc_html_e( 'Statistics are created only when Antispam checks a real comment, review, pingback, trackback, registration, or protected WooCommerce lost-password request. Sending a digest does not create sample data. Submissions bypassed for administrators or trusted logged-in users are not counted. Clean submissions may have no recorded reason, and countries appear only when country.is returns a valid country code.', 'hard-guard-security' ); ?></p>
				<div class="wpguard-grid">
					<div><h3><?php esc_html_e( 'Top reasons', 'hard-guard-security' ); ?></h3><?php $this->simple_count_list( (array) $summary['reasons'], __( 'No reasons recorded yet.', 'hard-guard-security' ) ); ?></div>
					<div><h3><?php esc_html_e( 'Detected countries', 'hard-guard-security' ); ?></h3><?php $this->simple_count_list( (array) $summary['countries'], __( 'No country data is available yet.', 'hard-guard-security' ) ); ?></div>
				</div>
				<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>"><input type="hidden" name="action" value="wpguard_antispam_send_digest"><?php wp_nonce_field( 'wpguard_antispam_send_digest' ); ?><?php submit_button( __( 'Send 7-day digest now', 'hard-guard-security' ), 'secondary', 'submit', false ); ?></form>
			</section>

			<section id="wpguard-antispam-quarantine" class="wpguard-panel wpguard-help-section">
				<h2><?php esc_html_e( 'Quarantine and recent incidents', 'hard-guard-security' ); ?></h2>
				<p><?php esc_html_e( 'Mark a record as a false positive to exclude it from local reputation. For a native comment, the action also approves the WordPress comment when it still exists.', 'hard-guard-security' ); ?></p>
				<?php $this->render_records( $records ); ?>
				<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" data-wpguard-confirm="<?php echo esc_attr( __( 'Delete every Hard Guard Security antispam quarantine record?', 'hard-guard-security' ) ); ?>"><input type="hidden" name="action" value="wpguard_antispam_clear"><?php wp_nonce_field( 'wpguard_antispam_clear' ); ?><?php submit_button( __( 'Clear antispam quarantine', 'hard-guard-security' ), 'delete', 'submit', false ); ?></form>
			</section>
		</div>
		<?php
	}

	public function save(): void {
		$this->guard_post( 'wpguard_save_antispam' );
		$settings = WPGUARD_Settings::get_all();
		$checkboxes = array(
			'antispam_enabled', 'antispam_disable_comments', 'antispam_protect_comments', 'antispam_protect_registration', 'antispam_protect_woocommerce_registration', 'antispam_protect_woocommerce_lost_password', 'antispam_protect_pingbacks',
			'antispam_trust_logged_in', 'antispam_trust_approved_commenters', 'antispam_honeypot', 'antispam_js_token',
			'antispam_language_enabled', 'antispam_store_excerpt', 'antispam_auto_delete', 'antispam_digest_enabled',
			'antispam_outbreak_alert_enabled',
		);
		foreach ( $checkboxes as $key ) {
			$settings[ $key ] = isset( $_POST[ $key ] ) ? 1 : 0; // phpcs:ignore WordPress.Security.NonceVerification.Missing
		}
		$numbers = array(
			'antispam_min_submission_seconds' => array( 0, 30 ),
			'antispam_max_links' => array( 0, 50 ),
			'antispam_comment_rate_limit' => array( 0, 1000 ),
			'antispam_comment_rate_window' => array( 1, 1440 ),
			'antispam_registration_rate_limit' => array( 0, 1000 ),
			'antispam_registration_rate_window' => array( 1, 1440 ),
			'antispam_password_reset_rate_limit' => array( 0, 1000 ),
			'antispam_password_reset_rate_window' => array( 1, 1440 ),
			'antispam_moderate_threshold' => array( 1, 99 ),
			'antispam_spam_threshold' => array( 2, 199 ),
			'antispam_reject_threshold' => array( 3, 300 ),
			'antispam_country_score' => array( 1, 100 ),
			'antispam_retention_days' => array( 1, 365 ),
			'antispam_outbreak_threshold' => array( 10, 10000 ),
		);
		foreach ( $numbers as $key => $range ) {
			$value = isset( $_POST[ $key ] ) ? absint( $_POST[ $key ] ) : (int) $settings[ $key ]; // phpcs:ignore WordPress.Security.NonceVerification.Missing
			$settings[ $key ] = max( $range[0], min( $range[1], $value ) );
		}
		$settings['antispam_spam_threshold'] = max( (int) $settings['antispam_moderate_threshold'] + 1, (int) $settings['antispam_spam_threshold'] );
		$settings['antispam_reject_threshold'] = max( (int) $settings['antispam_spam_threshold'] + 1, (int) $settings['antispam_reject_threshold'] );
		$errors = array();
		$structured_fields = array(
			'antispam_blocked_patterns' => array( 'method' => 'blocked_patterns', 'label' => __( 'Blocked phrases or wildcards', 'hard-guard-security' ) ),
			'antispam_countries' => array( 'method' => 'country_codes', 'label' => __( 'Country codes', 'hard-guard-security' ) ),
			'antispam_allowed_languages' => array( 'method' => 'language_codes', 'label' => __( 'Allowed language codes', 'hard-guard-security' ) ),
			'antispam_trusted_emails' => array( 'method' => 'email_list', 'label' => __( 'Trusted email addresses', 'hard-guard-security' ) ),
			'antispam_trusted_domains' => array( 'method' => 'domain_list', 'label' => __( 'Trusted email domains', 'hard-guard-security' ) ),
			'antispam_blocked_email_domains' => array( 'method' => 'domain_list', 'label' => __( 'Blocked email domains', 'hard-guard-security' ) ),
			'antispam_disposable_email_domains' => array( 'method' => 'domain_list', 'label' => __( 'Disposable email domains', 'hard-guard-security' ) ),
		);
		foreach ( $structured_fields as $key => $definition ) {
			$raw = isset( $_POST[ $key ] ) ? sanitize_textarea_field( wp_unslash( $_POST[ $key ] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Nonce verified by guard_post() before this loop.
			$method = (string) $definition['method'];
			$validated = WPGUARD_Validation::$method( $raw );
			if ( ! empty( $validated['invalid'] ) ) {
				$errors[] = sprintf(
					/* translators: %1$s, %2$s: runtime value shown in this message. */
					__( '%1$s contains invalid entries: %2$s.', 'hard-guard-security' ),
					(string) $definition['label'],
					implode( ', ', array_slice( $validated['invalid'], 0, 5 ) )
				);
			} else {
				$settings[ $key ] = $validated['value'];
			}
		}
		$math_captcha_mode = isset( $_POST['antispam_math_captcha_mode'] ) ? sanitize_key( wp_unslash( $_POST['antispam_math_captcha_mode'] ) ) : 'off'; // phpcs:ignore WordPress.Security.NonceVerification.Missing
		$settings['antispam_math_captcha_mode'] = in_array( $math_captcha_mode, array( 'off', 'always', 'suspicious' ), true ) ? $math_captcha_mode : 'off';
		$country_mode = isset( $_POST['antispam_country_mode'] ) ? sanitize_key( wp_unslash( $_POST['antispam_country_mode'] ) ) : 'off'; // phpcs:ignore WordPress.Security.NonceVerification.Missing
		$settings['antispam_country_mode'] = in_array( $country_mode, array( 'off', 'score', 'allow', 'block' ), true ) ? $country_mode : 'off';
		$country_unknown_action = isset( $_POST['antispam_country_unknown_action'] ) ? sanitize_key( wp_unslash( $_POST['antispam_country_unknown_action'] ) ) : 'allow'; // phpcs:ignore WordPress.Security.NonceVerification.Missing
		$settings['antispam_country_unknown_action'] = in_array( $country_unknown_action, array( 'allow', 'moderate', 'reject' ), true ) ? $country_unknown_action : 'allow';
		$unknown_action = isset( $_POST['antispam_unknown_language_action'] ) ? sanitize_key( wp_unslash( $_POST['antispam_unknown_language_action'] ) ) : 'moderate'; // phpcs:ignore WordPress.Security.NonceVerification.Missing
		$settings['antispam_unknown_language_action'] = in_array( $unknown_action, array( 'allow', 'moderate', 'spam', 'reject' ), true ) ? $unknown_action : 'moderate';
		$disallowed_language_action = isset( $_POST['antispam_disallowed_language_action'] ) ? sanitize_key( wp_unslash( $_POST['antispam_disallowed_language_action'] ) ) : 'spam'; // phpcs:ignore WordPress.Security.NonceVerification.Missing
		$settings['antispam_disallowed_language_action'] = in_array( $disallowed_language_action, array( 'moderate', 'spam', 'reject' ), true ) ? $disallowed_language_action : 'spam';
		$frequency = isset( $_POST['antispam_digest_frequency'] ) ? sanitize_key( wp_unslash( $_POST['antispam_digest_frequency'] ) ) : 'weekly'; // phpcs:ignore WordPress.Security.NonceVerification.Missing
		$settings['antispam_digest_frequency'] = in_array( $frequency, array( 'daily', 'weekly' ), true ) ? $frequency : 'weekly';
		if ( ! empty( $errors ) ) {
			$pending = $settings;
			foreach ( array_keys( $structured_fields ) as $key ) {
				if ( isset( $_POST[ $key ] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Missing
					$pending[ $key ] = sanitize_textarea_field( wp_unslash( $_POST[ $key ] ) ); // phpcs:ignore WordPress.Security.NonceVerification.Missing
				}
			}
			set_transient( self::VALIDATION_PREFIX . get_current_user_id(), $pending, 5 * MINUTE_IN_SECONDS );
			/* translators: %s: runtime value shown in this message. */
			$this->set_notice( 'error', sprintf( __( 'Antispam settings were not saved. %s', 'hard-guard-security' ), implode( ' ', $errors ) ) );
			wp_safe_redirect( admin_url( 'admin.php?page=wpguard-antispam' ) );
			exit;
		}
		WPGUARD_Settings::update( $settings );
		WPGUARD_Logger::log( 'antispam_settings_saved', WPGUARD_IP::client_ip(), wp_get_current_user()->user_login, __( 'Antispam settings saved.', 'hard-guard-security' ), array(), false );
		$this->set_notice( 'success', __( 'Antispam settings saved.', 'hard-guard-security' ) );
		wp_safe_redirect( admin_url( 'admin.php?page=wpguard-antispam' ) );
		exit;
	}

	public function record_action(): void {
		$this->guard_post( 'wpguard_antispam_record_action' );
		global $wpdb;
		$id = isset( $_POST['record_id'] ) ? absint( $_POST['record_id'] ) : 0; // phpcs:ignore WordPress.Security.NonceVerification.Missing
		$operation = isset( $_POST['operation'] ) ? sanitize_key( wp_unslash( $_POST['operation'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Missing
		$table = WPGUARD_Activator::spam_table();
		$record = $id > 0 ? $wpdb->get_row( $wpdb->prepare( 'SELECT id, source, status, ip, identity, email_hash, email_domain, reputation_key, country, language, score, reasons, reason_codes, content_excerpt, object_id, request_uri, created_at FROM %i WHERE id = %d', $table, $id ) ) : null;
		if ( ! $record ) {
			$this->set_notice( 'error', __( 'The antispam record was not found.', 'hard-guard-security' ) );
		} elseif ( 'false_positive' === $operation ) {
			$wpdb->update( $table, array( 'status' => 'false_positive' ), array( 'id' => $id ), array( '%s' ), array( '%d' ) );
			if ( 'comment' === $record->source && (int) $record->object_id > 0 && get_comment( (int) $record->object_id ) ) {
				wp_set_comment_status( (int) $record->object_id, 'approve' );
			}
			WPGUARD_Logger::log( 'antispam_false_positive', WPGUARD_IP::client_ip(), wp_get_current_user()->user_login, __( 'An antispam record was marked as a false positive.', 'hard-guard-security' ), array( 'record_id' => $id, 'source' => $record->source ), false );
			$this->set_notice( 'success', __( 'The record was marked as a false positive.', 'hard-guard-security' ) );
		} elseif ( 'delete' === $operation ) {
			$wpdb->delete( $table, array( 'id' => $id ), array( '%d' ) );
			$this->set_notice( 'success', __( 'The antispam record was deleted.', 'hard-guard-security' ) );
		} else {
			$this->set_notice( 'error', __( 'Unknown antispam action.', 'hard-guard-security' ) );
		}
		wp_safe_redirect( admin_url( 'admin.php?page=wpguard-antispam#wpguard-antispam-quarantine' ) );
		exit;
	}

	public function clear(): void {
		$this->guard_post( 'wpguard_antispam_clear' );
		global $wpdb;
		$wpdb->query( $wpdb->prepare( 'DELETE FROM %i', WPGUARD_Activator::spam_table() ) );
		$this->set_notice( 'success', __( 'The Hard Guard Security antispam quarantine was cleared.', 'hard-guard-security' ) );
		wp_safe_redirect( admin_url( 'admin.php?page=wpguard-antispam#wpguard-antispam-quarantine' ) );
		exit;
	}

	public function send_digest(): void {
		$this->guard_post( 'wpguard_antispam_send_digest' );
		$recipients = WPGUARD_Notifications::recipients();
		if ( empty( $recipients ) ) {
			$this->set_notice( 'error', __( 'The digest cannot be sent because no valid notification recipient is configured.', 'hard-guard-security' ) );
		} elseif ( WPGUARD_Antispam::maybe_send_digest( true ) ) {
			/* translators: %s: comma-separated recipient email addresses. */
			$this->set_notice( 'success', sprintf( __( 'The 7-day antispam digest was accepted by the configured mail transport for: %s. If it does not arrive, check the Spam folder and test mail delivery in Hard Guard Security Settings.', 'hard-guard-security' ), implode( ', ', $recipients ) ) );
		} else {
			$error = WPGUARD_Mailer::last_error();
			$message = __( 'The antispam digest could not be sent. Check recipients and mail/SMTP settings.', 'hard-guard-security' );
			if ( '' !== $error ) {
				/* translators: %s: mail transport error. */
				$message .= ' ' . sprintf( __( 'Mail error: %s', 'hard-guard-security' ), $error );
			}
			$this->set_notice( 'error', $message );
		}
		wp_safe_redirect( admin_url( 'admin.php?page=wpguard-antispam#wpguard-antispam-statistics' ) );
		exit;
	}

	/** @return object[] */
	private function records(): array {
		global $wpdb;
		$table = WPGUARD_Activator::spam_table();
		return (array) $wpdb->get_results( $wpdb->prepare( 'SELECT id, source, status, ip, identity, email_hash, email_domain, reputation_key, country, language, score, reasons, reason_codes, content_excerpt, object_id, request_uri, created_at FROM %i ORDER BY id DESC LIMIT 100', $table ) );
	}

	private function record_count(): int {
		global $wpdb;
		return (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM %i', WPGUARD_Activator::spam_table() ) );
	}

	/** @param object[] $records */
	private function render_records( array $records ): void {
		if ( empty( $records ) ) {
			echo '<p class="description">' . esc_html__( 'No antispam incidents have been recorded.', 'hard-guard-security' ) . '</p>';
			return;
		}
		?>
		<div class="wpguard-table-scroll"><table class="widefat striped"><thead><tr>
			<th><?php esc_html_e( 'Time (UTC)', 'hard-guard-security' ); ?></th><th><?php esc_html_e( 'Source / status', 'hard-guard-security' ); ?></th><th><?php esc_html_e( 'Score', 'hard-guard-security' ); ?></th><th><?php esc_html_e( 'IP / country', 'hard-guard-security' ); ?></th><th><?php esc_html_e( 'Identity', 'hard-guard-security' ); ?></th><th><?php esc_html_e( 'Reasons and excerpt', 'hard-guard-security' ); ?></th><th><?php esc_html_e( 'Actions', 'hard-guard-security' ); ?></th>
		</tr></thead><tbody>
		<?php foreach ( $records as $record ) :
			$reasons = json_decode( (string) $record->reasons, true );
			$reasons = is_array( $reasons ) ? $reasons : array();
			?>
			<tr>
				<td><?php echo esc_html( (string) $record->created_at ); ?></td>
				<td><code><?php echo esc_html( (string) $record->source ); ?></code><br><?php $this->status_badge( (string) $record->status ); ?></td>
				<td><strong><?php echo esc_html( (string) $record->score ); ?></strong><?php if ( '' !== (string) $record->language ) : ?><br><small><?php echo esc_html( strtoupper( (string) $record->language ) ); ?></small><?php endif; ?></td>
				<td><code><?php echo esc_html( (string) $record->ip ); ?></code><?php if ( '' !== (string) $record->country ) : ?><br><strong><?php echo esc_html( (string) $record->country ); ?></strong><?php endif; ?></td>
				<td><?php echo esc_html( (string) $record->identity ); ?><?php if ( '' !== (string) $record->email_domain ) : ?><br><code>@<?php echo esc_html( (string) $record->email_domain ); ?></code><?php endif; ?></td>
				<td><?php if ( ! empty( $reasons ) ) : ?><ul class="wpguard-compact-list"><?php foreach ( array_slice( $reasons, 0, 5 ) as $reason ) : ?><li><?php echo esc_html( (string) $reason ); ?></li><?php endforeach; ?></ul><?php endif; ?><?php if ( '' !== (string) $record->content_excerpt ) : ?><details><summary><?php esc_html_e( 'Excerpt', 'hard-guard-security' ); ?></summary><p class="wpguard-break-all"><?php echo esc_html( (string) $record->content_excerpt ); ?></p></details><?php endif; ?></td>
				<td><form class="wpguard-record-actions" method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>"><input type="hidden" name="action" value="wpguard_antispam_record_action"><input type="hidden" name="record_id" value="<?php echo esc_attr( (string) $record->id ); ?>"><?php wp_nonce_field( 'wpguard_antispam_record_action' ); ?><?php if ( 'false_positive' !== $record->status ) : ?><button class="button button-small" name="operation" value="false_positive"><?php esc_html_e( 'Not spam', 'hard-guard-security' ); ?></button><?php endif; ?><button class="button button-small button-link-delete" name="operation" value="delete" data-wpguard-confirm="<?php echo esc_attr( __( 'Delete this antispam record?', 'hard-guard-security' ) ); ?>"><?php esc_html_e( 'Delete', 'hard-guard-security' ); ?></button></form></td>
			</tr>
		<?php endforeach; ?>
		</tbody></table></div>
		<?php
	}

	private function status_badge( string $status ): void {
		$class = 'false_positive' === $status ? 'good' : ( 'moderation' === $status ? 'warning' : 'bad' );
		echo '<span class="wpguard-status-badge wpguard-status-' . esc_attr( $class ) . '">' . esc_html( strtoupper( str_replace( '_', ' ', $status ) ) ) . '</span>';
	}

	/** @param array<string,int> $items */
	private function simple_count_list( array $items, string $empty ): void {
		if ( empty( $items ) ) {
			echo '<p class="description">' . esc_html( $empty ) . '</p>';
			return;
		}
		echo '<ol class="wpguard-count-list">';
		foreach ( array_slice( $items, 0, 10, true ) as $key => $count ) {
			echo '<li><code>' . esc_html( (string) $key ) . '</code><strong>' . esc_html( (string) $count ) . '</strong></li>';
		}
		echo '</ol>';
	}

	private function checkbox( string $name, string $label, array $settings ): void {
		echo '<label class="wpguard-check"><input type="checkbox" name="' . esc_attr( $name ) . '" value="1" ' . checked( ! empty( $settings[ $name ] ), true, false ) . '> ' . esc_html( $label ) . '</label>';
	}

	private function number( string $name, string $label, array $settings, int $min, int $max ): void {
		echo '<label>' . esc_html( $label ) . '<input type="number" name="' . esc_attr( $name ) . '" min="' . esc_attr( (string) $min ) . '" max="' . esc_attr( (string) $max ) . '" value="' . esc_attr( (string) $settings[ $name ] ) . '"></label>';
	}

	/** @param array<string,string> $options */
	private function select( string $name, string $label, array $settings, array $options ): void {
		$current = isset( $settings[ $name ] ) ? (string) $settings[ $name ] : '';
		echo '<label>' . esc_html( $label ) . '<select name="' . esc_attr( $name ) . '">';
		foreach ( $options as $value => $option_label ) {
			echo '<option value="' . esc_attr( (string) $value ) . '" ' . selected( $current, (string) $value, false ) . '>' . esc_html( (string) $option_label ) . '</option>';
		}
		echo '</select></label>';
	}

	private function textarea( string $name, string $label, array $settings, int $rows ): void {
		echo '<label>' . esc_html( $label ) . '<textarea name="' . esc_attr( $name ) . '" rows="' . esc_attr( (string) $rows ) . '">' . esc_textarea( (string) $settings[ $name ] ) . '</textarea></label>';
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

	private function set_notice( string $type, string $message ): void {
		set_transient( self::NOTICE_PREFIX . get_current_user_id(), array( 'type' => $type, 'message' => $message ), 5 * MINUTE_IN_SECONDS );
	}

	private function notice(): void {
		$key = self::NOTICE_PREFIX . get_current_user_id();
		$notice = get_transient( $key );
		delete_transient( $key );
		if ( ! is_array( $notice ) || empty( $notice['message'] ) ) {
			return;
		}
		$type = in_array( $notice['type'] ?? '', array( 'success', 'warning', 'error', 'info' ), true ) ? $notice['type'] : 'info';
		echo '<div class="notice notice-' . esc_attr( $type ) . ' is-dismissible"><p>' . esc_html( (string) $notice['message'] ) . '</p></div>';
	}
}
