<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

// phpcs:disable WordPress.Security.NonceVerification.Missing -- Admin handlers use guard_user_post(); public challenge requests verify their own nonce, while the core login POST has no plugin nonce.


final class WPGUARD_Two_Factor {
	private const METHOD_META = 'wpguard_2fa_method';
	private const SECRET_META = 'wpguard_2fa_totp_secret';
	private const PENDING_TOTP_META = 'wpguard_2fa_pending_totp';
	private const PENDING_EMAIL_META = 'wpguard_2fa_pending_email';
	private const RECOVERY_META = 'wpguard_2fa_recovery_codes';
	private const LAST_COUNTER_META = 'wpguard_2fa_last_counter';
	private const GRACE_META = 'wpguard_2fa_grace_deadline';
	private const NOTICE_PREFIX = 'wpguard_notice_';
	private const CHALLENGE_PREFIX = 'wpguard_2fa_challenge_';
	private static ?self $instance = null;

	public static function instance(): self {
		if ( null === self::$instance ) {
			self::$instance = new self();
		}
		return self::$instance;
	}

	private function __construct() {}

	public function hooks(): void {
		add_filter( 'authenticate', array( $this, 'intercept_login' ), 99, 3 );
		add_action( 'login_form_wpguard_2fa', array( $this, 'render_challenge' ) );
		add_action( 'admin_post_wpguard_save_2fa_policy', array( $this, 'save_policy' ) );
		add_action( 'admin_post_wpguard_2fa_begin_email', array( $this, 'begin_email' ) );
		add_action( 'admin_post_wpguard_2fa_confirm_email', array( $this, 'confirm_email' ) );
		add_action( 'admin_post_wpguard_2fa_begin_totp', array( $this, 'begin_totp' ) );
		add_action( 'admin_post_wpguard_2fa_confirm_totp', array( $this, 'confirm_totp' ) );
		add_action( 'admin_post_wpguard_2fa_disable', array( $this, 'disable' ) );
		add_action( 'admin_post_wpguard_2fa_regenerate_recovery', array( $this, 'regenerate_recovery' ) );
		add_action( 'admin_post_wpguard_2fa_reset_user', array( $this, 'reset_user_2fa' ) );
		add_action( 'admin_post_wpguard_2fa_reset_grace', array( $this, 'reset_user_grace' ) );
		add_action( 'admin_notices', array( $this, 'setup_notice' ) );
		add_action( 'network_admin_notices', array( $this, 'setup_notice' ) );
	}

	/** @param WP_User|WP_Error|null $user
	 *  @return WP_User|WP_Error|null
	 */
	public function intercept_login( $user, string $username, string $password ) {
		if ( ! $user instanceof WP_User || ! $this->is_interactive_login() || ! $this->globally_enabled() ) {
			return $user;
		}

		$method = self::user_method( $user->ID );
		if ( 'off' === $method ) {
			if ( ! self::user_requires_2fa( $user ) ) {
				return $user;
			}
			$deadline = $this->grace_deadline( $user, true );
			if ( $deadline > time() ) {
				return $user;
			}
			WPGUARD_Logger::log( 'twofa_setup_required', WPGUARD_IP::client_ip(), $user->user_login, __( 'Login blocked because required two-factor authentication was not configured before the grace period expired.', 'hard-guard-security' ), array( 'user_id' => $user->ID, 'deadline' => $deadline ) );
			return new WP_Error(
				'wpguard_2fa_setup_required',
				__( 'Two-factor authentication is required for this account and the setup period has expired. Contact a site administrator to reset the setup period, or use the documented emergency bypass in wp-config.php.', 'hard-guard-security' )
			);
		}

		$method_available = ( 'email' === $method && WPGUARD_Settings::get( 'twofa_allow_email' ) && is_email( $user->user_email ) )
			|| ( 'totp' === $method && WPGUARD_Settings::get( 'twofa_allow_totp' ) && '' !== $this->user_totp_secret( $user->ID ) );
		if ( ! $method_available ) {
			if ( 0 === self::recovery_code_count( $user->ID ) ) {
				WPGUARD_Logger::log( 'twofa_method_unavailable', WPGUARD_IP::client_ip(), $user->user_login, __( 'Login blocked because the configured two-factor method is unavailable and no recovery code remains.', 'hard-guard-security' ), array( 'configured_method' => $method, 'user_id' => $user->ID ) );
				return new WP_Error(
					'wpguard_2fa_method_unavailable',
					__( 'The configured two-factor method is currently unavailable. Contact a site administrator to reset 2FA, or use the documented emergency bypass in wp-config.php.', 'hard-guard-security' )
				);
			}
			$method = 'recovery';
		}

		$token = wp_generate_password( 64, false, false );
		$ttl = max( 3, min( 15, (int) WPGUARD_Settings::get( 'twofa_code_ttl_minutes' ) ) ) * MINUTE_IN_SECONDS;
		$challenge = array(
			'user_id'     => $user->ID,
			'method'      => $method,
			'expires'     => time() + $ttl,
			'attempts'    => 0,
			'remember'    => empty( $_POST['rememberme'] ) ? 0 : 1, // phpcs:ignore WordPress.Security.NonceVerification.Missing
			'redirect_to' => $this->requested_redirect(),
			'created_at'  => time(),
			'login_name'  => $username,
			'sent_at'     => 0,
		);

		if ( 'email' === $method ) {
			$result = $this->attach_and_send_email_code( $challenge, $user );
			if ( is_wp_error( $result ) ) {
				WPGUARD_Logger::log( 'twofa_email_failed', WPGUARD_IP::client_ip(), $user->user_login, __( 'The two-factor email code could not be sent.', 'hard-guard-security' ), array( 'user_id' => $user->ID ), false );
				if ( self::recovery_code_count( $user->ID ) > 0 ) {
					$challenge['method'] = 'recovery';
				} else {
					return $result;
				}
			} else {
				$challenge = $result;
			}
		}

		set_transient( self::challenge_key( $token ), $challenge, $ttl );
		$url = add_query_arg(
			array(
				'action' => 'wpguard_2fa',
				'token'  => rawurlencode( $token ),
			),
			wp_login_url()
		);
		wp_safe_redirect( $url );
		exit;
	}

	public function render_challenge(): void {
		$token = isset( $_REQUEST['token'] ) ? sanitize_text_field( wp_unslash( $_REQUEST['token'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Recommended
		$challenge = $this->get_challenge( $token );
		$errors = new WP_Error();
		if ( ! is_array( $challenge ) ) {
			$errors->add( 'wpguard_2fa_expired', __( 'This two-factor challenge is invalid or has expired. Please sign in again.', 'hard-guard-security' ) );
			$this->login_screen( $token, array(), $errors );
			return;
		}

		$user = get_user_by( 'id', (int) $challenge['user_id'] );
		if ( ! $user instanceof WP_User ) {
			delete_transient( self::challenge_key( $token ) );
			$errors->add( 'wpguard_2fa_user', __( 'The account for this challenge no longer exists.', 'hard-guard-security' ) );
			$this->login_screen( $token, array(), $errors );
			return;
		}

		if ( 'POST' === strtoupper( (string) ( isset( $_SERVER['REQUEST_METHOD'] ) ? sanitize_key( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) : '' ) ) ) {
			if ( ! isset( $_POST['_wpnonce'] ) || ! wp_verify_nonce( sanitize_text_field( wp_unslash( $_POST['_wpnonce'] ) ), 'wpguard_2fa_' . $token ) ) {
				$errors->add( 'wpguard_2fa_nonce', __( 'The security token is invalid. Reload the page and try again.', 'hard-guard-security' ) );
			} elseif ( ! empty( $_POST['wpguard_resend'] ) && 'email' === $challenge['method'] ) {
				if ( time() - (int) ( $challenge['sent_at'] ?? 0 ) < MINUTE_IN_SECONDS ) {
					$errors->add( 'wpguard_2fa_resend_wait', __( 'Please wait one minute before requesting another code.', 'hard-guard-security' ) );
				} else {
					$result = $this->attach_and_send_email_code( $challenge, $user );
					if ( is_wp_error( $result ) ) {
						$errors->add( 'wpguard_2fa_resend_failed', $result->get_error_message() );
					} else {
						$challenge = $result;
						$this->store_challenge( $token, $challenge );
						$errors->add( 'wpguard_2fa_resent', __( 'A new code was sent.', 'hard-guard-security' ) );
					}
				}
			} else {
				$code = isset( $_POST['wpguard_2fa_code'] ) ? strtoupper( trim( sanitize_text_field( wp_unslash( $_POST['wpguard_2fa_code'] ) ) ) ) : '';
				$verification = $this->verify_challenge_code( $challenge, $user, $code );
				if ( true === $verification ) {
					delete_transient( self::challenge_key( $token ) );
					wp_set_current_user( $user->ID );
					wp_set_auth_cookie( $user->ID, ! empty( $challenge['remember'] ) );
					( new WPGUARD_Rate_Limiter() )->record_success( $user, (string) ( $challenge['login_name'] ?? $user->user_login ) );
					do_action( 'wp_login', $user->user_login, $user ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- This is the WordPress core login action.
					WPGUARD_Logger::log( 'twofa_success', WPGUARD_IP::client_ip(), $user->user_login, __( 'Two-factor authentication completed.', 'hard-guard-security' ), array( 'method' => $challenge['method'], 'user_id' => $user->ID ) );
					$redirect = wp_validate_redirect( (string) $challenge['redirect_to'], admin_url() );
					wp_safe_redirect( $redirect );
					exit;
				}

				$challenge['attempts'] = (int) $challenge['attempts'] + 1;
				$max_attempts = max( 3, min( 10, (int) WPGUARD_Settings::get( 'twofa_max_attempts' ) ) );
				WPGUARD_Logger::log( 'twofa_failed', WPGUARD_IP::client_ip(), $user->user_login, __( 'Invalid two-factor authentication code.', 'hard-guard-security' ), array( 'method' => $challenge['method'], 'attempt' => $challenge['attempts'], 'user_id' => $user->ID ) );
				if ( (int) $challenge['attempts'] >= $max_attempts ) {
					delete_transient( self::challenge_key( $token ) );
					WPGUARD_Logger::log( 'twofa_locked', WPGUARD_IP::client_ip(), $user->user_login, __( 'Two-factor challenge invalidated after too many attempts.', 'hard-guard-security' ), array( 'method' => $challenge['method'], 'user_id' => $user->ID ) );
					$errors->add( 'wpguard_2fa_locked', __( 'Too many invalid codes. Please sign in again.', 'hard-guard-security' ) );
					$challenge = array();
				} else {
					$this->store_challenge( $token, $challenge );
					$errors->add( 'wpguard_2fa_invalid', __( 'The code is invalid. Try again.', 'hard-guard-security' ) );
				}
			}
		}

		$this->login_screen( $token, $challenge, $errors, $user );
	}

	public function admin_page(): void {
		$this->guard_user();
		$user = wp_get_current_user();
		$can_manage = current_user_can( 'manage_options' );
		$s = WPGUARD_Settings::get_all();
		$method = self::user_method( $user->ID );
		$pending_totp = get_user_meta( $user->ID, self::PENDING_TOTP_META, true );
		$pending_email = get_user_meta( $user->ID, self::PENDING_EMAIL_META, true );
		$plain_codes = get_transient( 'wpguard_2fa_codes_' . $user->ID );
		$role_names = function_exists( 'wp_roles' ) ? wp_roles()->get_names() : array();
		$required_roles = array_map( 'sanitize_key', (array) ( $s['twofa_required_roles'] ?? array() ) );
		if ( is_array( $plain_codes ) ) {
			delete_transient( 'wpguard_2fa_codes_' . $user->ID );
		}
		?>
		<div class="wrap wpguard-wrap">
			<h1><?php esc_html_e( 'Two-factor authentication', 'hard-guard-security' ); ?></h1>
			<?php $this->notice(); ?>
			<?php if ( is_array( $plain_codes ) && ! empty( $plain_codes ) ) : ?>
				<div class="notice notice-warning"><p><strong><?php esc_html_e( 'Save these recovery codes now. They will not be shown again.', 'hard-guard-security' ); ?></strong></p><pre class="wpguard-codes"><?php echo esc_html( implode( "\n", $plain_codes ) ); ?></pre></div>
			<?php endif; ?>

			<?php if ( $can_manage ) : ?>
			<div class="wpguard-panel">
				<h2><?php esc_html_e( 'Global 2FA settings', 'hard-guard-security' ); ?></h2>
				<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
					<input type="hidden" name="action" value="wpguard_save_2fa_policy">
					<?php wp_nonce_field( 'wpguard_save_2fa_policy' ); ?>
					<label class="wpguard-check"><input type="checkbox" name="twofa_enabled" value="1" <?php checked( ! empty( $s['twofa_enabled'] ) ); ?>> <?php esc_html_e( 'Enable two-factor authentication support', 'hard-guard-security' ); ?></label>
					<label class="wpguard-check"><input type="checkbox" name="twofa_allow_email" value="1" <?php checked( ! empty( $s['twofa_allow_email'] ) ); ?>> <?php esc_html_e( 'Allow one-time codes sent by email', 'hard-guard-security' ); ?></label>
					<label class="wpguard-check"><input type="checkbox" name="twofa_allow_totp" value="1" <?php checked( ! empty( $s['twofa_allow_totp'] ) ); ?>> <?php esc_html_e( 'Allow authenticator applications (TOTP)', 'hard-guard-security' ); ?></label>
					<div class="wpguard-grid">
						<label><?php esc_html_e( 'Email code validity (minutes)', 'hard-guard-security' ); ?><input type="number" name="twofa_code_ttl_minutes" min="3" max="15" value="<?php echo esc_attr( (string) $s['twofa_code_ttl_minutes'] ); ?>"></label>
						<label><?php esc_html_e( 'Maximum challenge attempts', 'hard-guard-security' ); ?><input type="number" name="twofa_max_attempts" min="3" max="10" value="<?php echo esc_attr( (string) $s['twofa_max_attempts'] ); ?>"></label>
						<label><?php esc_html_e( 'Setup grace period (days)', 'hard-guard-security' ); ?><input type="number" name="twofa_grace_days" min="0" max="30" value="<?php echo esc_attr( (string) ( $s['twofa_grace_days'] ?? 7 ) ); ?>"><span class="description"><?php esc_html_e( 'Users in required roles may sign in without 2FA until this period expires. Use 0 for immediate enforcement.', 'hard-guard-security' ); ?></span></label>
					</div>
					<fieldset class="wpguard-role-fieldset"><legend><strong><?php esc_html_e( 'Require 2FA for selected roles', 'hard-guard-security' ); ?></strong></legend>
						<p class="description"><?php esc_html_e( 'After the grace period, accounts in these roles cannot sign in until an administrator resets their setup period or 2FA is configured.', 'hard-guard-security' ); ?></p>
						<?php foreach ( $role_names as $role_key => $role_label ) : ?>
							<label class="wpguard-check"><input type="checkbox" name="twofa_required_roles[]" value="<?php echo esc_attr( (string) $role_key ); ?>" <?php checked( in_array( (string) $role_key, $required_roles, true ) ); ?>> <?php echo esc_html( translate_user_role( (string) $role_label ) ); ?></label>
						<?php endforeach; ?>
					</fieldset>
					<?php submit_button( __( 'Save 2FA settings', 'hard-guard-security' ) ); ?>
				</form>
				<details class="wpguard-emergency-details">
					<summary><?php esc_html_e( 'Emergency 2FA bypass instructions', 'hard-guard-security' ); ?></summary>
					<p><?php esc_html_e( 'Using FTP, SFTP or your hosting file manager, open wp-config.php in the main WordPress directory—the directory containing wp-admin, wp-content and wp-includes.', 'hard-guard-security' ); ?></p>
					<p><?php esc_html_e( 'Add the following line before “That’s all, stop editing! Happy publishing.”:', 'hard-guard-security' ); ?></p>
					<pre class="wpguard-code-block"><code>define('WPGUARD_DISABLE_2FA', true);</code></pre>
					<p class="description"><?php esc_html_e( 'Remove this line immediately after you log in and repair or disable the affected 2FA configuration.', 'hard-guard-security' ); ?></p>
				</details>
			</div>
			<?php $this->render_user_management( $s ); ?>
			<?php endif; ?>

			<div class="wpguard-panel">
				<h2><?php esc_html_e( 'Your account', 'hard-guard-security' ); ?></h2>
				<p><?php esc_html_e( 'Current method:', 'hard-guard-security' ); ?> <strong><?php echo esc_html( $this->method_label( $method ) ); ?></strong></p>
				<p><?php esc_html_e( 'Account email:', 'hard-guard-security' ); ?> <code><?php echo esc_html( $user->user_email ); ?></code></p>
				<?php if ( 'off' !== $method && ! $this->method_available_for_user( $method, $user ) ) : ?>
					<div class="notice notice-error inline"><p><strong><?php esc_html_e( 'Your configured 2FA method is currently unavailable.', 'hard-guard-security' ); ?></strong> <?php esc_html_e( 'Future logins will require an unused recovery code until the method is re-enabled or 2FA is reset.', 'hard-guard-security' ); ?></p></div>
				<?php endif; ?>
				<?php if ( self::user_requires_2fa( $user ) && 'off' === $method ) : ?>
					<?php $deadline = $this->grace_deadline( $user, true ); ?>
					<div class="notice notice-warning inline"><p><strong><?php esc_html_e( '2FA is required for your role.', 'hard-guard-security' ); ?></strong> <?php echo esc_html( $this->grace_label( $deadline ) ); ?></p></div>
				<?php endif; ?>
				<?php if ( 'off' !== $method ) : ?>
					<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" class="wpguard-inline-form">
						<input type="hidden" name="action" value="wpguard_2fa_disable"><?php wp_nonce_field( 'wpguard_2fa_disable' ); ?>
						<label><?php esc_html_e( 'Current WordPress password', 'hard-guard-security' ); ?><input type="password" name="current_password" autocomplete="current-password" required></label>
						<?php submit_button( __( 'Disable 2FA for my account', 'hard-guard-security' ), 'delete', 'submit', false ); ?>
					</form>
					<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" class="wpguard-inline-form">
						<input type="hidden" name="action" value="wpguard_2fa_regenerate_recovery"><?php wp_nonce_field( 'wpguard_2fa_regenerate_recovery' ); ?>
						<label><?php esc_html_e( 'Current WordPress password', 'hard-guard-security' ); ?><input type="password" name="current_password" autocomplete="current-password" required></label>
						<?php submit_button( __( 'Generate new recovery codes', 'hard-guard-security' ), 'secondary', 'submit', false ); ?>
					</form>
				<?php endif; ?>
			</div>

			<?php if ( ! empty( $s['twofa_allow_email'] ) ) : ?>
				<div class="wpguard-panel">
					<h2><?php esc_html_e( 'Email authentication', 'hard-guard-security' ); ?></h2>
					<?php if ( is_array( $pending_email ) && ! empty( $pending_email['expires'] ) && time() <= (int) $pending_email['expires'] ) : ?>
						<p><?php esc_html_e( 'Enter the verification code sent to your account email.', 'hard-guard-security' ); ?></p>
						<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>"><input type="hidden" name="action" value="wpguard_2fa_confirm_email"><?php wp_nonce_field( 'wpguard_2fa_confirm_email' ); ?><label><?php esc_html_e( 'Verification code', 'hard-guard-security' ); ?><input type="text" name="verification_code" inputmode="numeric" pattern="[0-9]{6}" maxlength="6" required></label><?php submit_button( __( 'Confirm email 2FA', 'hard-guard-security' ) ); ?></form>
					<?php else : ?>
						<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>"><input type="hidden" name="action" value="wpguard_2fa_begin_email"><?php wp_nonce_field( 'wpguard_2fa_begin_email' ); ?><label><?php esc_html_e( 'Current WordPress password', 'hard-guard-security' ); ?><input type="password" name="current_password" autocomplete="current-password" required></label><?php submit_button( __( 'Send verification code and enable email 2FA', 'hard-guard-security' ), 'secondary' ); ?></form>
					<?php endif; ?>
				</div>
			<?php endif; ?>

			<?php if ( ! empty( $s['twofa_allow_totp'] ) ) : ?>
				<div class="wpguard-panel">
					<h2><?php esc_html_e( 'Authenticator application', 'hard-guard-security' ); ?></h2>
					<?php if ( is_array( $pending_totp ) && ! empty( $pending_totp['expires'] ) && time() <= (int) $pending_totp['expires'] ) : ?>
						<?php
						$secret = WPGUARD_Crypto::decrypt( (string) $pending_totp['secret'] );
						$issuer = wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES );
						if ( '' === trim( $issuer ) ) {
							$issuer = wp_parse_url( home_url( '/' ), PHP_URL_HOST ) ?: 'WordPress';
						}
						$provisioning_uri = WPGUARD_TOTP::provisioning_uri( $secret, $user->user_email, $issuer );
						?>
						<p><?php esc_html_e( 'Open your authenticator application, add a new account and scan the QR code below.', 'hard-guard-security' ); ?></p>
						<div class="wpguard-qr-setup">
							<div
								class="wpguard-qr-code"
								data-wpguard-qr-uri="<?php echo esc_attr( $provisioning_uri ); ?>"
								data-label="<?php esc_attr_e( 'QR code for configuring an authenticator application', 'hard-guard-security' ); ?>"
								data-error-text="<?php esc_attr_e( 'The QR code could not be generated. Use the setup key below.', 'hard-guard-security' ); ?>"
							><span class="spinner is-active"></span></div>
							<div class="wpguard-qr-instructions">
								<ol>
									<li><?php esc_html_e( 'Open Google Authenticator, Microsoft Authenticator, Authy or another TOTP application.', 'hard-guard-security' ); ?></li>
									<li><?php esc_html_e( 'Choose Add account and Scan a QR code.', 'hard-guard-security' ); ?></li>
									<li><?php esc_html_e( 'Scan the code, then enter the six-digit code generated by the application.', 'hard-guard-security' ); ?></li>
								</ol>
								<p class="description"><?php esc_html_e( 'The QR code is generated locally in your browser. The 2FA secret is not sent to an external QR-code service.', 'hard-guard-security' ); ?></p>
							</div>
						</div>
						<details class="wpguard-manual-setup">
							<summary><?php esc_html_e( 'Cannot scan? Configure the application manually', 'hard-guard-security' ); ?></summary>
							<p><strong><?php esc_html_e( 'Account:', 'hard-guard-security' ); ?></strong> <code><?php echo esc_html( $user->user_email ); ?></code></p>
							<p><strong><?php esc_html_e( 'Setup key:', 'hard-guard-security' ); ?></strong> <code id="wpguard-totp-secret" class="wpguard-secret"><?php echo esc_html( $secret ); ?></code> <button type="button" class="button button-small" data-copy-target="#wpguard-totp-secret" data-success-text="<?php esc_attr_e( 'Copied', 'hard-guard-security' ); ?>"><?php esc_html_e( 'Copy key', 'hard-guard-security' ); ?></button></p>
							<p><strong><?php esc_html_e( 'Type:', 'hard-guard-security' ); ?></strong> TOTP &nbsp; <strong><?php esc_html_e( 'Digits:', 'hard-guard-security' ); ?></strong> 6 &nbsp; <strong><?php esc_html_e( 'Period:', 'hard-guard-security' ); ?></strong> 30 s &nbsp; <strong><?php esc_html_e( 'Algorithm:', 'hard-guard-security' ); ?></strong> SHA-1</p>
							<details><summary><?php esc_html_e( 'Show provisioning URI', 'hard-guard-security' ); ?></summary><code class="wpguard-recovery-url"><?php echo esc_html( $provisioning_uri ); ?></code></details>
						</details>
						<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" class="wpguard-totp-confirm"><input type="hidden" name="action" value="wpguard_2fa_confirm_totp"><?php wp_nonce_field( 'wpguard_2fa_confirm_totp' ); ?><label><?php esc_html_e( 'Six-digit code from the application', 'hard-guard-security' ); ?><input type="text" name="verification_code" inputmode="numeric" pattern="[0-9]{6}" maxlength="6" autocomplete="one-time-code" required></label><?php submit_button( __( 'Confirm and enable authenticator 2FA', 'hard-guard-security' ) ); ?></form>
					<?php else : ?>
						<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>"><input type="hidden" name="action" value="wpguard_2fa_begin_totp"><?php wp_nonce_field( 'wpguard_2fa_begin_totp' ); ?><label><?php esc_html_e( 'Current WordPress password', 'hard-guard-security' ); ?><input type="password" name="current_password" autocomplete="current-password" required></label><?php submit_button( __( 'Configure authenticator application', 'hard-guard-security' ), 'secondary' ); ?></form>
					<?php endif; ?>
				</div>
			<?php endif; ?>
		</div>
		<?php
	}

	public function save_policy(): void {
		$this->guard_manager_post( 'wpguard_save_2fa_policy' );
		$s = WPGUARD_Settings::get_all();
		$s['twofa_enabled'] = empty( $_POST['twofa_enabled'] ) ? 0 : 1;
		$s['twofa_allow_email'] = empty( $_POST['twofa_allow_email'] ) ? 0 : 1;
		$s['twofa_allow_totp'] = empty( $_POST['twofa_allow_totp'] ) ? 0 : 1;
		$s['twofa_code_ttl_minutes'] = max( 3, min( 15, absint( $_POST['twofa_code_ttl_minutes'] ?? 5 ) ) );
		$s['twofa_max_attempts'] = max( 3, min( 10, absint( $_POST['twofa_max_attempts'] ?? 5 ) ) );
		$s['twofa_grace_days'] = max( 0, min( 30, absint( $_POST['twofa_grace_days'] ?? 7 ) ) );
		$valid_roles = function_exists( 'wp_roles' ) ? array_keys( wp_roles()->roles ) : array();
		$posted_roles = isset( $_POST['twofa_required_roles'] ) && is_array( $_POST['twofa_required_roles'] ) ? array_map( 'sanitize_key', wp_unslash( $_POST['twofa_required_roles'] ) ) : array();
		$posted_roles = array_unique( array_map( 'sanitize_key', $posted_roles ) );
		$s['twofa_required_roles'] = array_values( array_intersect( $posted_roles, $valid_roles ) );
		$has_usable_method = ! empty( $s['twofa_allow_email'] ) || ( ! empty( $s['twofa_allow_totp'] ) && WPGUARD_Crypto::available() );
		if ( ! empty( $s['twofa_enabled'] ) && ! empty( $s['twofa_required_roles'] ) && ! $has_usable_method ) {
			$this->set_notice( 'error', __( 'Role enforcement was not saved because no usable 2FA setup method is enabled. Enable email codes or authenticator applications with PHP encryption support.', 'hard-guard-security' ) );
			$this->redirect_admin();
		}
		WPGUARD_Settings::update( $s );
		$this->set_notice( 'success', __( 'Two-factor settings and role policy saved.', 'hard-guard-security' ) );
		$this->redirect_admin();
	}

	public function begin_email(): void {
		$this->guard_user_post( 'wpguard_2fa_begin_email' );
		$user = wp_get_current_user();
		if ( ! WPGUARD_Settings::get( 'twofa_allow_email' ) || ! is_email( $user->user_email ) || ! $this->valid_current_password( $user ) ) {
			$this->set_notice( 'error', __( 'Email 2FA could not be started. Check the account email and current password.', 'hard-guard-security' ) );
			$this->redirect_admin();
		}
		$code = (string) random_int( 100000, 999999 );
		$pending = array( 'hash' => $this->code_hash( $code ), 'expires' => time() + 10 * MINUTE_IN_SECONDS );
		$sent = (bool) WPGUARD_Language::with_user_locale(
			(int) $user->ID,
			static function () use ( $user, $code ): bool {
				$message = sprintf(
					/* translators: 1: verification code, 2: site URL. */
					__( 'Your Hard Guard Security verification code is: %1$s

The code expires in 10 minutes.
Site: %2$s', 'hard-guard-security' ),
					$code,
					home_url( '/' )
				);
				return WPGUARD_Mailer::send( $user->user_email, __( 'Confirm email two-factor authentication', 'hard-guard-security' ), $message, array( 'Content-Type: text/plain; charset=UTF-8' ) );
			}
		);
		if ( ! $sent ) {
			$this->set_notice( 'error', __( 'The verification email could not be sent. Check the mail or SMTP settings.', 'hard-guard-security' ) );
			$this->redirect_admin();
		}
		update_user_meta( $user->ID, self::PENDING_EMAIL_META, $pending );
		$this->set_notice( 'success', __( 'A verification code was sent to your account email.', 'hard-guard-security' ) );
		$this->redirect_admin();
	}

	public function confirm_email(): void {
		$this->guard_user_post( 'wpguard_2fa_confirm_email' );
		$user = wp_get_current_user();
		$pending = get_user_meta( $user->ID, self::PENDING_EMAIL_META, true );
		$code = isset( $_POST['verification_code'] ) ? preg_replace( '/\D+/', '', sanitize_text_field( wp_unslash( $_POST['verification_code'] ) ) ) : '';
		if ( ! is_array( $pending ) || empty( $pending['expires'] ) || time() > (int) $pending['expires'] || ! hash_equals( (string) $pending['hash'], $this->code_hash( (string) $code ) ) ) {
			$this->set_notice( 'error', __( 'The email verification code is invalid or expired.', 'hard-guard-security' ) );
			$this->redirect_admin();
		}
		update_user_meta( $user->ID, self::METHOD_META, 'email' );
		delete_user_meta( $user->ID, self::GRACE_META );
		delete_user_meta( $user->ID, self::PENDING_EMAIL_META );
		delete_user_meta( $user->ID, self::SECRET_META );
		delete_user_meta( $user->ID, self::LAST_COUNTER_META );
		$this->create_recovery_codes( $user->ID );
		WPGUARD_Logger::log( 'twofa_enabled', WPGUARD_IP::client_ip(), $user->user_login, __( 'Email two-factor authentication enabled.', 'hard-guard-security' ), array( 'method' => 'email', 'user_id' => $user->ID ) );
		$this->set_notice( 'success', __( 'Email two-factor authentication is now enabled.', 'hard-guard-security' ) );
		$this->redirect_admin();
	}

	public function begin_totp(): void {
		$this->guard_user_post( 'wpguard_2fa_begin_totp' );
		$user = wp_get_current_user();
		if ( ! WPGUARD_Settings::get( 'twofa_allow_totp' ) || ! WPGUARD_Crypto::available() || ! $this->valid_current_password( $user ) ) {
			$this->set_notice( 'error', __( 'Authenticator setup could not be started. Check the current password and PHP encryption support.', 'hard-guard-security' ) );
			$this->redirect_admin();
		}
		$secret = WPGUARD_TOTP::generate_secret();
		$encrypted = WPGUARD_Crypto::encrypt( $secret );
		if ( '' === $encrypted ) {
			$this->set_notice( 'error', __( 'The authenticator secret could not be encrypted.', 'hard-guard-security' ) );
			$this->redirect_admin();
		}
		update_user_meta( $user->ID, self::PENDING_TOTP_META, array( 'secret' => $encrypted, 'expires' => time() + 15 * MINUTE_IN_SECONDS ) );
		$this->set_notice( 'info', __( 'Scan the QR code with your authenticator application, then enter the generated code.', 'hard-guard-security' ) );
		$this->redirect_admin();
	}

	public function confirm_totp(): void {
		$this->guard_user_post( 'wpguard_2fa_confirm_totp' );
		$user = wp_get_current_user();
		$pending = get_user_meta( $user->ID, self::PENDING_TOTP_META, true );
		$code = isset( $_POST['verification_code'] ) ? sanitize_text_field( wp_unslash( $_POST['verification_code'] ) ) : '';
		$secret = is_array( $pending ) ? WPGUARD_Crypto::decrypt( (string) ( $pending['secret'] ?? '' ) ) : '';
		$counter = '' !== $secret ? WPGUARD_TOTP::verify( $secret, $code, 1 ) : null;
		if ( ! is_array( $pending ) || empty( $pending['expires'] ) || time() > (int) $pending['expires'] || null === $counter ) {
			$this->set_notice( 'error', __( 'The authenticator code is invalid or the setup session expired.', 'hard-guard-security' ) );
			$this->redirect_admin();
		}
		update_user_meta( $user->ID, self::SECRET_META, (string) $pending['secret'] );
		update_user_meta( $user->ID, self::METHOD_META, 'totp' );
		delete_user_meta( $user->ID, self::GRACE_META );
		update_user_meta( $user->ID, self::LAST_COUNTER_META, $counter );
		delete_user_meta( $user->ID, self::PENDING_TOTP_META );
		delete_user_meta( $user->ID, self::PENDING_EMAIL_META );
		$this->create_recovery_codes( $user->ID );
		WPGUARD_Logger::log( 'twofa_enabled', WPGUARD_IP::client_ip(), $user->user_login, __( 'Authenticator two-factor authentication enabled.', 'hard-guard-security' ), array( 'method' => 'totp', 'user_id' => $user->ID ) );
		$this->set_notice( 'success', __( 'Authenticator two-factor authentication is now enabled.', 'hard-guard-security' ) );
		$this->redirect_admin();
	}

	public function disable(): void {
		$this->guard_user_post( 'wpguard_2fa_disable' );
		$user = wp_get_current_user();
		if ( self::user_requires_2fa( $user ) ) {
			$this->set_notice( 'error', __( '2FA is required for your role and cannot be disabled from your account. A site administrator can change the role policy or reset your 2FA.', 'hard-guard-security' ) );
			$this->redirect_admin();
		}
		if ( ! $this->valid_current_password( $user ) ) {
			$this->set_notice( 'error', __( 'The current WordPress password is incorrect.', 'hard-guard-security' ) );
			$this->redirect_admin();
		}
		$this->clear_user_2fa( $user->ID );
		WPGUARD_Logger::log( 'twofa_disabled', WPGUARD_IP::client_ip(), $user->user_login, __( 'Two-factor authentication disabled.', 'hard-guard-security' ), array( 'user_id' => $user->ID ) );
		$this->set_notice( 'success', __( 'Two-factor authentication has been disabled for your account.', 'hard-guard-security' ) );
		$this->redirect_admin();
	}

	public function regenerate_recovery(): void {
		$this->guard_user_post( 'wpguard_2fa_regenerate_recovery' );
		$user = wp_get_current_user();
		if ( 'off' === self::user_method( $user->ID ) || ! $this->valid_current_password( $user ) ) {
			$this->set_notice( 'error', __( 'Recovery codes could not be generated. Check the current password.', 'hard-guard-security' ) );
			$this->redirect_admin();
		}
		$this->create_recovery_codes( $user->ID );
		$this->set_notice( 'success', __( 'New recovery codes were generated. Previous codes no longer work.', 'hard-guard-security' ) );
		$this->redirect_admin();
	}

	public function reset_user_2fa(): void {
		$this->guard_manager();
		$user_id = absint( $_POST['user_id'] ?? 0 );
		check_admin_referer( 'wpguard_2fa_reset_user_' . $user_id );
		$target = get_user_by( 'id', $user_id );
		$current = wp_get_current_user();
		if ( ! $target instanceof WP_User || ! current_user_can( 'edit_user', $user_id ) || ( is_multisite() && is_super_admin( $user_id ) && ! is_super_admin( $current->ID ) ) ) {
			$this->set_notice( 'error', __( 'You are not allowed to reset 2FA for this user.', 'hard-guard-security' ) );
			$this->redirect_admin();
		}
		if ( ! $this->valid_current_password( $current ) ) {
			$this->set_notice( 'error', __( 'Your current WordPress password is incorrect.', 'hard-guard-security' ) );
			$this->redirect_admin();
		}
		$this->clear_user_2fa( $user_id );
		if ( self::user_requires_2fa( $target ) ) {
			$this->reset_grace_deadline( $target );
		}
		WPGUARD_Logger::log( 'twofa_admin_reset', WPGUARD_IP::client_ip(), $target->user_login, __( 'Two-factor authentication was reset by an administrator.', 'hard-guard-security' ), array( 'target_user_id' => $user_id, 'actor_user_id' => $current->ID ) );
		/* translators: %s: runtime value shown in this message. */
		$this->set_notice( 'success', sprintf( __( '2FA was reset for %s.', 'hard-guard-security' ), $target->user_login ) );
		$this->redirect_admin();
	}

	public function reset_user_grace(): void {
		$this->guard_manager();
		$user_id = absint( $_POST['user_id'] ?? 0 );
		check_admin_referer( 'wpguard_2fa_reset_grace_' . $user_id );
		$target = get_user_by( 'id', $user_id );
		$current = wp_get_current_user();
		if ( ! $target instanceof WP_User || ! current_user_can( 'edit_user', $user_id ) || ! self::user_requires_2fa( $target ) || ( is_multisite() && is_super_admin( $user_id ) && ! is_super_admin( $current->ID ) ) ) {
			$this->set_notice( 'error', __( 'The 2FA setup period could not be reset for this user.', 'hard-guard-security' ) );
			$this->redirect_admin();
		}
		if ( ! $this->valid_current_password( $current ) ) {
			$this->set_notice( 'error', __( 'Your current WordPress password is incorrect.', 'hard-guard-security' ) );
			$this->redirect_admin();
		}
		$deadline = $this->reset_grace_deadline( $target );
		WPGUARD_Logger::log( 'twofa_grace_reset', WPGUARD_IP::client_ip(), $target->user_login, __( 'The 2FA setup grace period was reset by an administrator.', 'hard-guard-security' ), array( 'target_user_id' => $user_id, 'actor_user_id' => $current->ID, 'deadline' => $deadline ) );
		/* translators: %s: runtime value shown in this message. */
		$this->set_notice( 'success', sprintf( __( 'The 2FA setup period was reset for %s.', 'hard-guard-security' ), $target->user_login ) );
		$this->redirect_admin();
	}

	public static function user_requires_2fa( WP_User $user ): bool {
		if ( ! (bool) WPGUARD_Settings::get( 'twofa_enabled' ) ) {
			return false;
		}
		$required_roles = array_map( 'sanitize_key', (array) WPGUARD_Settings::get( 'twofa_required_roles' ) );
		return ! empty( array_intersect( $required_roles, (array) $user->roles ) );
	}

	public static function recovery_code_count( int $user_id ): int {
		$hashes = get_user_meta( $user_id, self::RECOVERY_META, true );
		return is_array( $hashes ) ? count( $hashes ) : 0;
	}

	public static function user_method( int $user_id ): string {
		$method = (string) get_user_meta( $user_id, self::METHOD_META, true );
		return in_array( $method, array( 'email', 'totp' ), true ) ? $method : 'off';
	}

	private function method_available_for_user( string $method, WP_User $user ): bool {
		if ( 'email' === $method ) {
			return (bool) WPGUARD_Settings::get( 'twofa_allow_email' ) && is_email( $user->user_email );
		}
		if ( 'totp' === $method ) {
			return (bool) WPGUARD_Settings::get( 'twofa_allow_totp' ) && '' !== $this->user_totp_secret( $user->ID );
		}
		return false;
	}

	private function grace_deadline( WP_User $user, bool $create ): int {
		$stored = (int) get_user_meta( $user->ID, self::GRACE_META, true );
		if ( $stored > 0 || ! $create || ! self::user_requires_2fa( $user ) || 'off' !== self::user_method( $user->ID ) ) {
			return $stored;
		}
		return $this->reset_grace_deadline( $user );
	}

	private function reset_grace_deadline( WP_User $user ): int {
		$days = max( 0, min( 30, (int) WPGUARD_Settings::get( 'twofa_grace_days' ) ) );
		$deadline = time() + ( $days * DAY_IN_SECONDS );
		update_user_meta( $user->ID, self::GRACE_META, $deadline );
		return $deadline;
	}

	private function grace_label( int $deadline ): string {
		if ( $deadline <= 0 ) {
			return __( 'The setup deadline has not been initialized yet.', 'hard-guard-security' );
		}
		if ( $deadline <= time() ) {
			return __( 'The setup period has expired. A new login will be blocked until 2FA is configured or an administrator resets the period.', 'hard-guard-security' );
		}
		return sprintf(
			/* translators: %1$s, %2$s: runtime value shown in this message. */
			__( 'Configure 2FA before %1$s (%2$s remaining).', 'hard-guard-security' ),
			wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), $deadline ),
			human_time_diff( time(), $deadline )
		);
	}

	public function setup_notice(): void {
		static $shown = false;
		if ( $shown || ! is_user_logged_in() || ! $this->globally_enabled() ) {
			return;
		}
		$shown = true;
		$user = wp_get_current_user();
		if ( ! self::user_requires_2fa( $user ) || 'off' !== self::user_method( $user->ID ) ) {
			return;
		}
		$deadline = $this->grace_deadline( $user, true );
		$url = current_user_can( 'manage_options' ) ? admin_url( 'admin.php?page=wpguard-2fa' ) : admin_url( 'profile.php?page=wpguard-my-2fa' );
		$type = $deadline <= time() ? 'error' : 'warning';
		echo '<div class="notice notice-' . esc_attr( $type ) . '"><p><strong>' . esc_html__( 'Hard Guard Security: two-factor authentication is required for your role.', 'hard-guard-security' ) . '</strong> ' . esc_html( $this->grace_label( $deadline ) ) . ' <a href="' . esc_url( $url ) . '">' . esc_html__( 'Configure 2FA now', 'hard-guard-security' ) . '</a></p></div>';
	}

	/** @param array<string,mixed> $settings */
	private function render_user_management( array $settings ): void {
		$required_roles = array_values( array_filter( array_map( 'sanitize_key', (array) ( $settings['twofa_required_roles'] ?? array() ) ) ) );
		$list_roles = array_values( array_unique( array_merge( array( 'administrator' ), $required_roles ) ) );
		$page = max( 1, absint( $_GET['twofa_users_page'] ?? 1 ) ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended
		$per_page = 50;
		$query = new WP_User_Query(
			array(
				'role__in' => $list_roles,
				'number'   => $per_page,
				'offset'   => ( $page - 1 ) * $per_page,
				'orderby'  => 'display_name',
				'order'    => 'ASC',
				'fields'   => 'all',
			)
		);
		$users = $query->get_results();
		$total = (int) $query->get_total();
		$total_pages = max( 1, (int) ceil( $total / $per_page ) );
		?>
		<div class="wpguard-panel">
			<h2><?php esc_html_e( '2FA users management', 'hard-guard-security' ); ?></h2>
			<p><?php esc_html_e( 'Each user has an independent 2FA method, secret and recovery-code set. The table lists administrators and every role currently covered by the required-role policy.', 'hard-guard-security' ); ?></p>
			<div class="wpguard-table-wrap"><table class="widefat striped">
				<thead><tr><th><?php esc_html_e( 'User', 'hard-guard-security' ); ?></th><th><?php esc_html_e( 'Roles', 'hard-guard-security' ); ?></th><th><?php esc_html_e( 'Method', 'hard-guard-security' ); ?></th><th><?php esc_html_e( 'Policy status', 'hard-guard-security' ); ?></th><th><?php esc_html_e( 'Recovery codes', 'hard-guard-security' ); ?></th><th><?php esc_html_e( 'Administrator actions', 'hard-guard-security' ); ?></th></tr></thead>
				<tbody>
				<?php if ( empty( $users ) ) : ?><tr><td colspan="6"><?php esc_html_e( 'No matching users were found.', 'hard-guard-security' ); ?></td></tr><?php endif; ?>
				<?php foreach ( $users as $managed_user ) : ?>
					<?php
					$method = self::user_method( $managed_user->ID );
					$required = self::user_requires_2fa( $managed_user );
					$deadline = ( $required && 'off' === $method ) ? $this->grace_deadline( $managed_user, true ) : 0;
					if ( 'off' !== $method && ! $this->method_available_for_user( $method, $managed_user ) ) {
						$status = __( 'Configured method unavailable; recovery code required', 'hard-guard-security' );
					} elseif ( 'off' !== $method ) {
						$status = __( 'Protected', 'hard-guard-security' );
					} elseif ( $required ) {
						$status = $this->grace_label( $deadline );
					} else {
						$status = __( 'Optional and not configured', 'hard-guard-security' );
					}
					$can_edit = current_user_can( 'edit_user', $managed_user->ID ) && ( ! is_multisite() || ! is_super_admin( $managed_user->ID ) || is_super_admin() );
					?>
					<tr>
						<td><strong><?php echo esc_html( $managed_user->display_name ); ?></strong><br><code><?php echo esc_html( $managed_user->user_login ); ?></code><br><?php echo esc_html( $managed_user->user_email ); ?></td>
						<td><?php echo esc_html( implode( ', ', array_map( 'sanitize_key', (array) $managed_user->roles ) ) ); ?></td>
						<td><?php echo esc_html( $this->method_label( $method ) ); ?></td>
						<td><?php echo esc_html( $status ); ?></td>
						<td><?php echo esc_html( (string) self::recovery_code_count( $managed_user->ID ) ); ?></td>
						<td>
						<?php if ( $can_edit ) : ?>
							<?php if ( 'off' !== $method ) : ?>
							<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" class="wpguard-user-action-form">
								<input type="hidden" name="action" value="wpguard_2fa_reset_user"><input type="hidden" name="user_id" value="<?php echo esc_attr( (string) $managed_user->ID ); ?>"><?php wp_nonce_field( 'wpguard_2fa_reset_user_' . $managed_user->ID ); ?>
								<label><span class="screen-reader-text"><?php esc_html_e( 'Your current password', 'hard-guard-security' ); ?></span><input type="password" name="current_password" autocomplete="current-password" placeholder="<?php esc_attr_e( 'Your current password', 'hard-guard-security' ); ?>" required></label>
								<button type="submit" class="button button-small"><?php esc_html_e( 'Reset 2FA', 'hard-guard-security' ); ?></button>
							</form>
							<?php endif; ?>
							<?php if ( $required && 'off' === $method ) : ?>
							<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" class="wpguard-user-action-form">
								<input type="hidden" name="action" value="wpguard_2fa_reset_grace"><input type="hidden" name="user_id" value="<?php echo esc_attr( (string) $managed_user->ID ); ?>"><?php wp_nonce_field( 'wpguard_2fa_reset_grace_' . $managed_user->ID ); ?>
								<label><span class="screen-reader-text"><?php esc_html_e( 'Your current password', 'hard-guard-security' ); ?></span><input type="password" name="current_password" autocomplete="current-password" placeholder="<?php esc_attr_e( 'Your current password', 'hard-guard-security' ); ?>" required></label>
								<button type="submit" class="button button-small"><?php esc_html_e( 'Reset setup period', 'hard-guard-security' ); ?></button>
							</form>
							<?php endif; ?>
						<?php else : ?>—<?php endif; ?>
						</td>
					</tr>
				<?php endforeach; ?>
				</tbody>
			</table></div>
			<?php if ( $total_pages > 1 ) : ?>
				<p class="tablenav-pages"><?php
				$pagination_base = str_replace( '999999999', '%#%', esc_url( add_query_arg( 'twofa_users_page', '999999999', admin_url( 'admin.php?page=wpguard-2fa' ) ) ) );
				echo wp_kses_post(
					(string) paginate_links(
						array(
							'base'      => $pagination_base,
							'format'    => '',
							'current'   => $page,
							'total'     => $total_pages,
							'prev_text' => '&laquo;',
							'next_text' => '&raquo;',
						)
					)
				);
				?></p>
			<?php endif; ?>
		</div>
		<?php
	}

	private function globally_enabled(): bool {
		return ! ( defined( 'WPGUARD_DISABLE_2FA' ) && WPGUARD_DISABLE_2FA ) && (bool) WPGUARD_Settings::get( 'twofa_enabled' );
	}

	private function is_interactive_login(): bool {
		if ( defined( 'XMLRPC_REQUEST' ) || defined( 'REST_REQUEST' ) || defined( 'WP_CLI' ) || wp_doing_ajax() || wp_doing_cron() ) {
			return false;
		}
		if ( 'POST' !== strtoupper( (string) ( isset( $_SERVER['REQUEST_METHOD'] ) ? sanitize_key( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) : '' ) ) ) {
			return false;
		}
		/*
		 * Do not depend on field names such as log/pwd. Custom login forms often
		 * call wp_signon() with different POST names; limiting the check to core
		 * field names would let those browser logins bypass 2FA. API, XML-RPC,
		 * AJAX, cron and WP-CLI requests are excluded above.
		 */
		return (bool) apply_filters( 'wpguard_2fa_interactive_authentication', true );
	}

	private function requested_redirect(): string {
		$value = isset( $_REQUEST['redirect_to'] ) ? sanitize_url( wp_unslash( $_REQUEST['redirect_to'] ) ) : admin_url(); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only redirect target validated again with wp_validate_redirect().
		return wp_validate_redirect( (string) $value, admin_url() );
	}

	/** @param array<string,mixed> $challenge
	 *  @return array<string,mixed>|WP_Error
	 */
	private function attach_and_send_email_code( array $challenge, WP_User $user ) {
		$code = (string) random_int( 100000, 999999 );
		$challenge['email_code_hash'] = $this->code_hash( $code );
		$challenge['sent_at'] = time();
		$minutes = max( 3, min( 15, (int) WPGUARD_Settings::get( 'twofa_code_ttl_minutes' ) ) );
		$sent = (bool) WPGUARD_Language::with_user_locale(
			(int) $user->ID,
			static function () use ( $user, $code, $minutes ): bool {
				$message = sprintf(
					__( "Your Hard Guard Security login code is: %1\$s\n\nThe code expires in %2\$d minutes.\nSite: %3\$s\nIP address: %4\$s\n\nIf this was not you, change your password and review the security logs.", 'hard-guard-security' ),
					$code,
					$minutes,
					home_url( '/' ),
					WPGUARD_IP::client_ip()
				);
				return WPGUARD_Mailer::send( $user->user_email, __( 'Your Hard Guard Security login code', 'hard-guard-security' ), $message, array( 'Content-Type: text/plain; charset=UTF-8' ) );
			}
		);
		if ( ! $sent ) {
			return new WP_Error( 'wpguard_2fa_email_failed', __( 'The two-factor email could not be sent. Contact the site administrator.', 'hard-guard-security' ) );
		}
		return $challenge;
	}

	/** @param array<string,mixed> $challenge */
	private function verify_challenge_code( array $challenge, WP_User $user, string $code ): bool {
		if ( $this->use_recovery_code( $user->ID, $code ) ) {
			WPGUARD_Logger::log( 'twofa_recovery_used', WPGUARD_IP::client_ip(), $user->user_login, __( 'A two-factor recovery code was used.', 'hard-guard-security' ), array( 'user_id' => $user->ID ) );
			return true;
		}

		if ( 'email' === $challenge['method'] ) {
			$digits = preg_replace( '/\D+/', '', $code );
			return is_string( $digits ) && 6 === strlen( $digits ) && ! empty( $challenge['email_code_hash'] ) && hash_equals( (string) $challenge['email_code_hash'], $this->code_hash( $digits ) );
		}

		if ( 'totp' === $challenge['method'] ) {
			$secret = $this->user_totp_secret( $user->ID );
			$counter = WPGUARD_TOTP::verify( $secret, $code, 1 );
			$last = (int) get_user_meta( $user->ID, self::LAST_COUNTER_META, true );
			if ( null !== $counter && $counter > $last ) {
				update_user_meta( $user->ID, self::LAST_COUNTER_META, $counter );
				return true;
			}
		}
		return false;
	}

	private function use_recovery_code( int $user_id, string $candidate ): bool {
		$candidate = strtoupper( preg_replace( '/[^A-Z0-9]/', '', $candidate ) );
		if ( ! is_string( $candidate ) || 12 !== strlen( $candidate ) ) {
			return false;
		}
		$hashes = get_user_meta( $user_id, self::RECOVERY_META, true );
		if ( ! is_array( $hashes ) ) {
			return false;
		}
		foreach ( $hashes as $index => $hash ) {
			if ( wp_check_password( $candidate, (string) $hash ) ) {
				unset( $hashes[ $index ] );
				update_user_meta( $user_id, self::RECOVERY_META, array_values( $hashes ) );
				return true;
			}
		}
		return false;
	}

	private function create_recovery_codes( int $user_id ): void {
		$plain = array();
		$hashes = array();
		for ( $i = 0; $i < 10; $i++ ) {
			$raw = strtoupper( substr( bin2hex( random_bytes( 6 ) ), 0, 12 ) );
			$plain[] = substr( $raw, 0, 4 ) . '-' . substr( $raw, 4, 4 ) . '-' . substr( $raw, 8, 4 );
			$hashes[] = wp_hash_password( $raw );
		}
		update_user_meta( $user_id, self::RECOVERY_META, $hashes );
		set_transient( 'wpguard_2fa_codes_' . $user_id, $plain, 10 * MINUTE_IN_SECONDS );
	}

	private function user_totp_secret( int $user_id ): string {
		return WPGUARD_Crypto::decrypt( (string) get_user_meta( $user_id, self::SECRET_META, true ) );
	}

	private function code_hash( string $code ): string {
		return hash_hmac( 'sha256', $code, wp_salt( 'nonce' ) );
	}

	/** @return array<string,mixed>|null */
	private function get_challenge( string $token ): ?array {
		if ( '' === $token ) {
			return null;
		}
		$value = get_transient( self::challenge_key( $token ) );
		if ( ! is_array( $value ) || empty( $value['expires'] ) || time() > (int) $value['expires'] ) {
			delete_transient( self::challenge_key( $token ) );
			return null;
		}
		return $value;
	}

	/** @param array<string,mixed> $challenge */
	private function store_challenge( string $token, array $challenge ): void {
		$ttl = max( 1, (int) $challenge['expires'] - time() );
		set_transient( self::challenge_key( $token ), $challenge, $ttl );
	}

	private static function challenge_key( string $token ): string {
		return self::CHALLENGE_PREFIX . hash( 'sha256', $token );
	}

	/** @param array<string,mixed> $challenge */
	private function login_screen( string $token, array $challenge, WP_Error $errors, ?WP_User $user = null ): void {
		login_header( __( 'Two-factor authentication', 'hard-guard-security' ), '', $errors );
		if ( empty( $challenge ) || ! $user instanceof WP_User ) {
			echo '<p class="message"><a href="' . esc_url( wp_login_url() ) . '">' . esc_html__( 'Return to sign in', 'hard-guard-security' ) . '</a></p>';
			login_footer();
			exit;
		}
		$method = (string) $challenge['method'];
		?>
		<form name="wpguard-2fa-form" id="wpguard-2fa-form" action="<?php echo esc_url( add_query_arg( array( 'action' => 'wpguard_2fa', 'token' => rawurlencode( $token ) ), wp_login_url() ) ); ?>" method="post">
			<?php wp_nonce_field( 'wpguard_2fa_' . $token ); ?>
			<input type="hidden" name="token" value="<?php echo esc_attr( $token ); ?>">
			<?php if ( 'email' === $method ) : ?>
				<?php /* translators: %s: runtime value shown in this message. */ ?>
				<p class="message"><?php echo esc_html( sprintf( __( 'Enter the code sent to %s.', 'hard-guard-security' ), $this->mask_email( $user->user_email ) ) ); ?></p>
			<?php elseif ( 'totp' === $method ) : ?>
				<p class="message"><?php esc_html_e( 'Enter the six-digit code from your authenticator application.', 'hard-guard-security' ); ?></p>
			<?php else : ?>
				<p class="message"><?php esc_html_e( 'Your configured 2FA method is unavailable. Enter one unused recovery code, or contact a site administrator to reset 2FA.', 'hard-guard-security' ); ?></p>
			<?php endif; ?>
			<p><label for="wpguard_2fa_code"><?php esc_html_e( 'Authentication or recovery code', 'hard-guard-security' ); ?><br><input type="text" name="wpguard_2fa_code" id="wpguard_2fa_code" class="input" value="" size="24" inputmode="text" autocomplete="one-time-code" autofocus required></label></p>
			<p class="submit"><input type="submit" name="wp-submit" class="button button-primary button-large" value="<?php esc_attr_e( 'Verify and sign in', 'hard-guard-security' ); ?>"></p>
			<?php if ( 'email' === $method ) : ?><p class="submit"><button type="submit" name="wpguard_resend" value="1" class="button button-secondary"><?php esc_html_e( 'Send a new code', 'hard-guard-security' ); ?></button></p><?php endif; ?>
		</form>
		<p id="nav"><a href="<?php echo esc_url( wp_login_url() ); ?>"><?php esc_html_e( 'Cancel and return to sign in', 'hard-guard-security' ); ?></a></p>
		<?php
		login_footer();
		exit;
	}

	private function mask_email( string $email ): string {
		$parts = explode( '@', $email, 2 );
		if ( 2 !== count( $parts ) ) {
			return $email;
		}
		$local = $parts[0];
		$visible = substr( $local, 0, min( 2, strlen( $local ) ) );
		return $visible . str_repeat( '*', max( 2, strlen( $local ) - strlen( $visible ) ) ) . '@' . $parts[1];
	}

	private function valid_current_password( WP_User $user ): bool {
		$password = isset( $_POST['current_password'] ) ? (string) wp_unslash( $_POST['current_password'] ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Passwords must not be altered before wp_check_password().
		return '' !== $password && wp_check_password( $password, $user->user_pass, $user->ID );
	}

	private function clear_user_2fa( int $user_id ): void {
		foreach ( array( self::METHOD_META, self::SECRET_META, self::PENDING_TOTP_META, self::PENDING_EMAIL_META, self::RECOVERY_META, self::LAST_COUNTER_META, self::GRACE_META ) as $key ) {
			delete_user_meta( $user_id, $key );
		}
	}

	private function method_label( string $method ): string {
		if ( 'email' === $method ) {
			return __( 'Email code', 'hard-guard-security' );
		}
		if ( 'totp' === $method ) {
			return __( 'Authenticator application', 'hard-guard-security' );
		}
		return __( 'Disabled', 'hard-guard-security' );
	}

	private function guard_user(): void {
		if ( ! is_user_logged_in() || ! current_user_can( 'read' ) ) {
			wp_die( esc_html__( 'You are not allowed to configure two-factor authentication.', 'hard-guard-security' ), '', array( 'response' => 403 ) );
		}
	}

	private function guard_manager(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You are not allowed to manage the two-factor authentication policy.', 'hard-guard-security' ), '', array( 'response' => 403 ) );
		}
	}

	private function guard_user_post( string $action ): void {
		$this->guard_user();
		check_admin_referer( $action );
	}

	private function guard_manager_post( string $action ): void {
		$this->guard_manager();
		check_admin_referer( $action );
	}

	private function set_notice( string $type, string $message ): void {
		set_transient( self::NOTICE_PREFIX . get_current_user_id(), array( 'type' => $type, 'message' => $message, 'url' => '' ), 5 * MINUTE_IN_SECONDS );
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

	private function redirect_admin(): void {
		$url = current_user_can( 'manage_options' ) ? admin_url( 'admin.php?page=wpguard-2fa' ) : admin_url( 'profile.php?page=wpguard-my-2fa' );
		wp_safe_redirect( $url );
		exit;
	}
}
