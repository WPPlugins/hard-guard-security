<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter -- Real-time reputation and cleanup operations use the plugin's fixed, prefix-derived spam table.


/**
 * Antispam protection for WordPress comments, registration, and selected WooCommerce My Account forms.
 *
 * Protected submission content is evaluated locally. When country rules are
 * active, only the resolved visitor IP address is sent to the country.is API.
 * Email addresses are hashed before they are written to the Hard Guard Security
 * quarantine table.
 */
final class WPGUARD_Antispam {
	private static ?self $instance = null;

	/** @var array<string,mixed>|null */
	private ?array $pending_comment = null;

	public static function instance(): self {
		if ( null === self::$instance ) {
			self::$instance = new self();
		}
		return self::$instance;
	}

	private function __construct() {}

	public function hooks(): void {
		add_action( 'wp_enqueue_scripts', array( $this, 'enqueue_frontend' ) );
		add_action( 'login_enqueue_scripts', array( $this, 'enqueue_frontend' ) );
		add_action( 'comment_form_after_fields', array( $this, 'comment_fields' ) );
		add_action( 'comment_form_logged_in_after', array( $this, 'comment_fields' ) );
		add_filter( 'pre_comment_approved', array( $this, 'filter_comment' ), 20, 2 );
		add_action( 'comment_post', array( $this, 'finalize_comment' ), 20, 3 );
		add_action( 'register_form', array( $this, 'registration_fields' ) );
		add_filter( 'registration_errors', array( $this, 'filter_registration' ), 20, 3 );
		add_action( 'woocommerce_register_form', array( $this, 'woocommerce_registration_fields' ) );
		add_filter( 'woocommerce_process_registration_errors', array( $this, 'filter_woocommerce_registration' ), 20, 4 );
		add_action( 'woocommerce_lostpassword_form', array( $this, 'woocommerce_lost_password_fields' ) );
		add_action( 'lostpassword_post', array( $this, 'filter_woocommerce_lost_password' ), 20, 2 );
		add_action( 'wpguard_daily_cleanup', array( __CLASS__, 'daily_maintenance' ) );

		// Complete comment shutdown is independent from the antispam scoring engine.
		if ( self::comments_disabled() ) {
			add_filter( 'comments_open', array( $this, 'close_comments' ), PHP_INT_MAX, 2 );
			add_filter( 'pings_open', array( $this, 'close_comments' ), PHP_INT_MAX, 2 );
			add_filter( 'get_default_comment_status', array( $this, 'close_default_comment_status' ), PHP_INT_MAX, 3 );
			add_filter( 'comments_array', array( $this, 'hide_frontend_comments' ), PHP_INT_MAX, 2 );
			add_filter( 'get_comments_number', array( $this, 'hide_frontend_comment_count' ), PHP_INT_MAX, 2 );
			add_filter( 'comments_template', array( $this, 'empty_comments_template' ), PHP_INT_MAX );
			add_action( 'pre_comment_on_post', array( $this, 'block_comment_submission' ), PHP_INT_MAX );
			add_filter( 'rest_pre_insert_comment', array( $this, 'block_rest_comment_write' ), PHP_INT_MAX, 2 );
			add_filter( 'rest_pre_dispatch', array( $this, 'protect_rest_comments' ), PHP_INT_MAX, 3 );
			add_filter( 'feed_links_show_comments_feed', '__return_false', PHP_INT_MAX );
			add_filter( 'feed_links_extra_show_post_comments_feed', '__return_false', PHP_INT_MAX );
			add_action( 'template_redirect', array( $this, 'block_comment_feed' ), 1 );
			add_action( 'init', array( $this, 'remove_comment_support' ), PHP_INT_MAX );
			add_action( 'admin_menu', array( $this, 'hide_comments_admin_menu' ), PHP_INT_MAX );
			add_action( 'admin_init', array( $this, 'block_comments_admin_pages' ), 1 );
			add_action( 'wp_dashboard_setup', array( $this, 'hide_comments_dashboard_widget' ), PHP_INT_MAX );
			add_action( 'admin_bar_menu', array( $this, 'hide_comments_admin_bar' ), PHP_INT_MAX );
			add_filter( 'manage_posts_columns', array( $this, 'remove_comments_column' ), PHP_INT_MAX );
			add_filter( 'manage_pages_columns', array( $this, 'remove_comments_column' ), PHP_INT_MAX );
		}
	}

	public static function comments_disabled(): bool {
		return (bool) WPGUARD_Settings::get( 'antispam_disable_comments' );
	}

	/** @param mixed $open */
	public function close_comments( $open, int $post_id = 0 ): bool {
		return false;
	}

	public function close_default_comment_status( string $status, string $post_type = 'post', string $comment_type = 'comment' ): string {
		return 'closed';
	}

	/**
	 * Hide existing comments only on the public site. Records remain untouched in
	 * the database and become visible again after the setting is disabled.
	 *
	 * @param array<int,mixed> $comments
	 * @return array<int,mixed>
	 */
	public function hide_frontend_comments( array $comments, int $post_id = 0 ): array {
		return is_admin() ? $comments : array();
	}

	/** @param int|string $count @return int */
	public function hide_frontend_comment_count( $count, int $post_id = 0 ): int {
		return is_admin() ? (int) $count : 0;
	}

	public function empty_comments_template( string $template ): string {
		if ( is_admin() ) {
			return $template;
		}
		return WPGUARD_DIR . 'templates/comments-disabled.php';
	}

	public function block_comment_submission( int $post_id ): void {
		wp_die(
			esc_html__( 'Comments are disabled on this website.', 'hard-guard-security' ),
			esc_html__( 'Comments disabled', 'hard-guard-security' ),
			array( 'response' => 403, 'back_link' => true )
		);
	}

	/**
	 * @param array<string,mixed>|WP_Error $prepared_comment
	 * @return WP_Error
	 */
	public function block_rest_comment_write( $prepared_comment, $request ) {
		return new WP_Error(
			'wpguard_comments_disabled',
			__( 'Comments are disabled on this website.', 'hard-guard-security' ),
			array( 'status' => 403 )
		);
	}

	/**
	 * Hide public REST comment reads while leaving authenticated moderators able
	 * to inspect existing records. Writes are blocked separately for everyone.
	 *
	 * @param mixed $result
	 * @return mixed
	 */
	public function protect_rest_comments( $result, $server, $request ) {
		if ( is_wp_error( $result ) || ! is_object( $request ) || ! method_exists( $request, 'get_route' ) ) {
			return $result;
		}
		$route = (string) $request->get_route();
		if ( 1 !== preg_match( '#^/wp/v2/comments(?:/|$)#', $route ) ) {
			return $result;
		}
		if ( current_user_can( 'moderate_comments' ) ) {
			return $result;
		}
		return new WP_Error(
			'wpguard_comments_disabled',
			__( 'Comments are disabled on this website.', 'hard-guard-security' ),
			array( 'status' => 404 )
		);
	}

	public function block_comment_feed(): void {
		if ( ! is_comment_feed() ) {
			return;
		}
		wp_die(
			esc_html__( 'Comment feeds are disabled on this website.', 'hard-guard-security' ),
			esc_html__( 'Comments disabled', 'hard-guard-security' ),
			array( 'response' => 404 )
		);
	}

	public function remove_comment_support(): void {
		$post_types = get_post_types( array(), 'names' );
		if ( ! is_array( $post_types ) ) {
			return;
		}
		foreach ( $post_types as $post_type ) {
			remove_post_type_support( (string) $post_type, 'comments' );
			remove_post_type_support( (string) $post_type, 'trackbacks' );
		}
	}

	public function hide_comments_admin_menu(): void {
		remove_menu_page( 'edit-comments.php' );
	}

	public function block_comments_admin_pages(): void {
		global $pagenow;
		if ( ! in_array( (string) $pagenow, array( 'edit-comments.php', 'comment.php' ), true ) ) {
			return;
		}
		wp_safe_redirect( admin_url( 'admin.php?page=wpguard-antispam#wpguard-antispam-forms' ) );
		exit;
	}

	public function hide_comments_dashboard_widget(): void {
		remove_meta_box( 'dashboard_recent_comments', 'dashboard', 'normal' );
	}

	/** @param WP_Admin_Bar $admin_bar */
	public function hide_comments_admin_bar( $admin_bar ): void {
		if ( is_object( $admin_bar ) && method_exists( $admin_bar, 'remove_node' ) ) {
			$admin_bar->remove_node( 'comments' );
		}
	}

	/** @param array<string,string> $columns @return array<string,string> */
	public function remove_comments_column( array $columns ): array {
		unset( $columns['comments'] );
		return $columns;
	}

	public function enqueue_frontend(): void {
		if ( ! self::enabled() ) {
			return;
		}
		wp_enqueue_style( 'wpguard-public', WPGUARD_URL . 'assets/public.css', array(), WPGUARD_VERSION );
		wp_enqueue_script( 'wpguard-antispam', WPGUARD_URL . 'assets/antispam.js', array(), WPGUARD_VERSION, true );
	}

	public function comment_fields(): void {
		if ( ! self::enabled_for( 'comment' ) ) {
			return;
		}
		$this->render_form_fields( 'comment' );
	}

	public function registration_fields(): void {
		if ( ! self::enabled_for( 'registration' ) ) {
			return;
		}
		$this->render_form_fields( 'registration' );
	}

	public function woocommerce_registration_fields(): void {
		if ( ! self::enabled_for( 'woocommerce_registration' ) ) {
			return;
		}
		$this->render_form_fields( 'woocommerce_registration' );
	}

	public function woocommerce_lost_password_fields(): void {
		if ( ! self::enabled_for( 'woocommerce_lost_password' ) ) {
			return;
		}
		if ( is_user_logged_in() && WPGUARD_Settings::get( 'antispam_trust_logged_in' ) ) {
			return;
		}
		$this->render_form_fields( 'woocommerce_lost_password' );
	}

	private function render_form_fields( string $source ): void {
		$trusted_logged_in = is_user_logged_in() && WPGUARD_Settings::get( 'antispam_trust_logged_in' );
		$math_eligible = ! $trusted_logged_in && ( 'comment' !== $source || ! current_user_can( 'moderate_comments' ) );
		$math_required = $math_eligible && self::math_captcha_required_for_request( $source );
		$token = self::make_form_token( $source, $math_required );
		$hp_name = 'wpguard_hp_' . substr( hash_hmac( 'sha256', gmdate( 'Y-m-d' ) . '|' . $source, wp_salt( 'nonce' ) ), 0, 12 );
		?>
		<div class="wpguard-antispam-fields" data-wpguard-antispam-token="<?php echo esc_attr( $token ); ?>" aria-hidden="true">
			<label><?php esc_html_e( 'Leave this field empty', 'hard-guard-security' ); ?><input type="text" name="<?php echo esc_attr( $hp_name ); ?>" value="" tabindex="-1" autocomplete="off"></label>
			<input type="hidden" name="wpguard_as_time" value="<?php echo esc_attr( $token ); ?>">
			<input type="hidden" class="wpguard-antispam-js" name="wpguard_as_js" value="">
		</div>
		<?php if ( $math_required ) : ?>
			<?php $challenge = self::make_math_challenge( $source ); ?>
			<p class="comment-form-wpguard-math wpguard-antispam-math">
				<label><?php esc_html_e( 'Security check', 'hard-guard-security' ); ?>: <strong><?php echo esc_html( (string) $challenge['question'] ); ?></strong>
					<input type="text" name="wpguard_math_answer" value="" inputmode="numeric" pattern="[0-9]*" maxlength="3" autocomplete="off" required aria-required="true">
				</label>
				<input type="hidden" name="wpguard_math_challenge" value="<?php echo esc_attr( (string) $challenge['token'] ); ?>">
			</p>
		<?php endif; ?>
		<?php
	}

	/**
	 * @param int|string|WP_Error $approved
	 * @param array<string,mixed> $commentdata
	 * @return int|string|WP_Error
	 */
	public function filter_comment( $approved, array $commentdata ) {
		if ( ! self::enabled_for( 'comment' ) || $this->should_bypass_comment( $commentdata ) ) {
			return $approved;
		}

		$type = isset( $commentdata['comment_type'] ) ? (string) $commentdata['comment_type'] : '';
		if ( ! in_array( $type, array( 'pingback', 'trackback' ), true ) ) {
			$this->validate_comment_math_captcha();
		}

		$content = isset( $commentdata['comment_content'] ) ? (string) $commentdata['comment_content'] : '';
		$email = isset( $commentdata['comment_author_email'] ) ? sanitize_email( (string) $commentdata['comment_author_email'] ) : '';
		$identity = isset( $commentdata['comment_author'] ) ? sanitize_text_field( (string) $commentdata['comment_author'] ) : '';
		$evaluation = self::evaluate( 'comment', $content, $email, $identity );
		$this->pending_comment = array(
			'evaluation' => $evaluation,
			'content'    => $content,
			'email'      => $email,
			'identity'   => $identity,
		);

		self::increment_stats( 'comment', (string) $evaluation['decision'], $evaluation );

		if ( 'reject' === $evaluation['decision'] ) {
			self::record_incident( 'comment', 'rejected', $evaluation, $identity, $email, $content, 0 );
			WPGUARD_Logger::log( 'antispam_comment_rejected', (string) $evaluation['ip'], $identity, __( 'A comment submission was rejected by the antispam module.', 'hard-guard-security' ), array( 'score' => $evaluation['score'], 'reasons' => $evaluation['reason_codes'] ), false );
			wp_die(
				esc_html__( 'Your comment could not be submitted because it was identified as automated or abusive. Please go back, wait a moment, and try again without unnecessary links.', 'hard-guard-security' ),
				esc_html__( 'Comment blocked', 'hard-guard-security' ),
				array( 'response' => 403, 'back_link' => true )
			);
		}

		if ( 'spam' === $evaluation['decision'] ) {
			return 'spam';
		}
		if ( 'moderate' === $evaluation['decision'] && 'spam' !== $approved ) {
			return 0;
		}
		return $approved;
	}

	/** @param int|string $approved @param array<string,mixed> $commentdata */
	public function finalize_comment( int $comment_id, $approved, array $commentdata ): void {
		if ( null === $this->pending_comment ) {
			return;
		}
		$pending = $this->pending_comment;
		$this->pending_comment = null;
		$evaluation = is_array( $pending['evaluation'] ?? null ) ? $pending['evaluation'] : array();
		$decision = (string) ( $evaluation['decision'] ?? 'allow' );
		if ( 'allow' === $decision ) {
			return;
		}
		$status = 'spam' === $decision || 'spam' === $approved ? 'spam' : 'moderation';
		self::record_incident(
			'comment',
			$status,
			$evaluation,
			(string) ( $pending['identity'] ?? '' ),
			(string) ( $pending['email'] ?? '' ),
			(string) ( $pending['content'] ?? '' ),
			$comment_id
		);
		WPGUARD_Logger::log( 'antispam_comment_' . $status, (string) ( $evaluation['ip'] ?? '' ), (string) ( $pending['identity'] ?? '' ), __( 'A comment was classified by the antispam module.', 'hard-guard-security' ), array( 'comment_id' => $comment_id, 'score' => $evaluation['score'] ?? 0, 'reasons' => $evaluation['reason_codes'] ?? array() ), false );
	}

	/**
	 * @param WP_Error $errors
	 * @return WP_Error
	 */
	public function filter_registration( $errors, string $sanitized_user_login, string $user_email ) {
		if ( ! self::enabled_for( 'registration' ) || is_user_logged_in() ) {
			return $errors;
		}
		$captcha_error = $this->validate_math_captcha( 'registration' );
		if ( '' !== $captcha_error ) {
			$errors->add( 'wpguard_security_challenge', $captcha_error );
			return $errors;
		}
		$evaluation = self::evaluate( 'registration', $sanitized_user_login, sanitize_email( $user_email ), $sanitized_user_login );
		self::increment_stats( 'registration', (string) $evaluation['decision'], $evaluation );
		if ( in_array( $evaluation['decision'], array( 'spam', 'reject' ), true ) ) {
			$errors->add( 'wpguard_antispam', __( 'Registration could not be completed. Please wait a moment and try again.', 'hard-guard-security' ) );
			self::record_incident( 'registration', 'rejected', $evaluation, $sanitized_user_login, $user_email, '', 0 );
			WPGUARD_Logger::log( 'antispam_registration_rejected', (string) $evaluation['ip'], $sanitized_user_login, __( 'A user registration was rejected by the antispam module.', 'hard-guard-security' ), array( 'score' => $evaluation['score'], 'reasons' => $evaluation['reason_codes'] ), false );
		}
		return $errors;
	}


	/**
	 * Protect the classic WooCommerce My Account registration form only.
	 *
	 * @param WP_Error $errors
	 * @return WP_Error
	 */
	public function filter_woocommerce_registration( $errors, string $username, string $password, string $email ) {
		if ( ! self::enabled_for( 'woocommerce_registration' ) || is_user_logged_in() ) {
			return $errors;
		}

		$captcha_error = $this->validate_math_captcha( 'woocommerce_registration' );
		if ( '' !== $captcha_error ) {
			$errors->add( 'wpguard_security_challenge', $captcha_error );
			return $errors;
		}

		$identity = sanitize_user( $username );
		if ( '' === $identity ) {
			$identity = sanitize_email( $email );
		}
		$evaluation = self::evaluate( 'woocommerce_registration', $identity, sanitize_email( $email ), $identity );
		self::increment_stats( 'woocommerce_registration', (string) $evaluation['decision'], $evaluation );
		if ( in_array( $evaluation['decision'], array( 'spam', 'reject' ), true ) ) {
			$errors->add( 'wpguard_antispam', __( 'Registration could not be completed. Please wait a moment and try again.', 'hard-guard-security' ) );
			self::record_incident( 'woocommerce_registration', 'rejected', $evaluation, $identity, $email, '', 0 );
			WPGUARD_Logger::log( 'antispam_woocommerce_registration_rejected', (string) $evaluation['ip'], $identity, __( 'A WooCommerce registration was rejected by the antispam module.', 'hard-guard-security' ), array( 'score' => $evaluation['score'], 'reasons' => $evaluation['reason_codes'] ), false );
		}
		return $errors;
	}

	/**
	 * Protect only WooCommerce's lost-password request form. WooCommerce reuses
	 * WordPress' lostpassword_post hook, so request markers keep native WordPress
	 * password reset handling outside this adapter.
	 *
	 * @param WP_Error      $errors
	 * @param WP_User|false $user_data
	 */
	public function filter_woocommerce_lost_password( $errors, $user_data = false ): void {
		if ( ! self::enabled_for( 'woocommerce_lost_password' ) || ! self::is_woocommerce_lost_password_request() ) {
			return;
		}
		if ( is_user_logged_in() && WPGUARD_Settings::get( 'antispam_trust_logged_in' ) ) {
			return;
		}

		$captcha_error = $this->validate_math_captcha( 'woocommerce_lost_password' );
		if ( '' !== $captcha_error ) {
			$errors->add( 'wpguard_security_challenge', $captcha_error );
			return;
		}

		$submitted = isset( $_POST['user_login'] ) ? sanitize_text_field( wp_unslash( $_POST['user_login'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Missing -- WooCommerce verifies its lost-password nonce before firing lostpassword_post.
		$email = is_email( $submitted ) ? sanitize_email( $submitted ) : '';
		$identity = sanitize_user( $submitted );
		if ( $user_data instanceof WP_User ) {
			$email = sanitize_email( $user_data->user_email );
			$identity = sanitize_user( $user_data->user_login );
		}

		$evaluation = self::evaluate( 'woocommerce_lost_password', $submitted, $email, $identity );
		self::increment_stats( 'woocommerce_lost_password', (string) $evaluation['decision'], $evaluation );
		if ( in_array( $evaluation['decision'], array( 'spam', 'reject' ), true ) ) {
			$errors->add( 'wpguard_antispam', __( 'Password reset could not be requested. Please wait a moment and try again.', 'hard-guard-security' ) );
			self::record_incident( 'woocommerce_lost_password', 'rejected', $evaluation, $identity, $email, '', 0 );
			WPGUARD_Logger::log( 'antispam_woocommerce_password_reset_rejected', (string) $evaluation['ip'], $identity, __( 'A WooCommerce password reset request was rejected by the antispam module.', 'hard-guard-security' ), array( 'score' => $evaluation['score'], 'reasons' => $evaluation['reason_codes'] ), false );
		}
	}

	private static function is_woocommerce_lost_password_request(): bool {
		return isset( $_POST['wc_reset_password'], $_POST['woocommerce-lost-password-nonce'], $_POST['user_login'] ); // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Detection only; WooCommerce verifies the nonce before processing.
	}

	/** @param array<string,mixed> $commentdata */
	private function should_bypass_comment( array $commentdata ): bool {
		if ( current_user_can( 'moderate_comments' ) ) {
			return true;
		}
		if ( is_user_logged_in() && WPGUARD_Settings::get( 'antispam_trust_logged_in' ) ) {
			return true;
		}
		$type = isset( $commentdata['comment_type'] ) ? (string) $commentdata['comment_type'] : '';
		if ( in_array( $type, array( 'pingback', 'trackback' ), true ) && ! WPGUARD_Settings::get( 'antispam_protect_pingbacks' ) ) {
			return true;
		}
		return false;
	}

	public static function enabled(): bool {
		return (bool) WPGUARD_Settings::get( 'antispam_enabled' );
	}

	public static function enabled_for( string $source ): bool {
		if ( ! self::enabled() ) {
			return false;
		}
		if ( 'comment' === $source ) {
			return (bool) WPGUARD_Settings::get( 'antispam_protect_comments' );
		}
		if ( 'registration' === $source ) {
			return (bool) WPGUARD_Settings::get( 'antispam_protect_registration' );
		}
		if ( 'woocommerce_registration' === $source ) {
			return (bool) WPGUARD_Settings::get( 'antispam_protect_woocommerce_registration' );
		}
		if ( 'woocommerce_lost_password' === $source ) {
			return (bool) WPGUARD_Settings::get( 'antispam_protect_woocommerce_lost_password' );
		}
		return false;
	}

	/**
	 * @return array<string,mixed>
	 */
	public static function evaluate( string $source, string $content, string $email, string $identity ): array {
		$ip = WPGUARD_IP::client_ip();
		$score = 0;
		$reasons = array();
		$reason_codes = array();
		$forced_decision = '';
		$country_mode = (string) WPGUARD_Settings::get( 'antispam_country_mode' );
		$countries = self::country_list( (string) WPGUARD_Settings::get( 'antispam_countries' ) );
		$country = '';
		$content_oversized = strlen( $content ) > 200000;
		if ( $content_oversized ) {
			$content = substr( $content, 0, 200000 );
		}
		$language = 'comment' === $source ? self::detect_language( $content ) : '';

		if ( '' !== $ip && WPGUARD_IP::is_whitelisted( $ip ) ) {
			return array(
				'score' => 0,
				'decision' => 'allow',
				'reasons' => array( __( 'The client IP is on the Hard Guard Security whitelist.', 'hard-guard-security' ) ),
				'reason_codes' => array( 'ip_whitelisted' ),
				'ip' => $ip,
				'country' => $country,
				'language' => $language,
			);
		}

		if ( 'off' !== $country_mode && ! empty( $countries ) ) {
			$country = self::country_code();
		}

		$add = static function ( int $points, string $code, string $message ) use ( &$score, &$reasons, &$reason_codes ): void {
			$score += $points;
			$reasons[] = $message;
			$reason_codes[] = $code;
		};
		$subtract = static function ( int $points, string $code, string $message ) use ( &$score, &$reasons, &$reason_codes ): void {
			$score -= $points;
			$reasons[] = $message;
			$reason_codes[] = $code;
		};
		$force = static function ( string $decision, string $code, string $message ) use ( &$forced_decision, &$reasons, &$reason_codes ): void {
			$priority = array( 'allow' => 0, 'moderate' => 1, 'spam' => 2, 'reject' => 3 );
			if ( ( $priority[ $decision ] ?? 0 ) > ( $priority[ $forced_decision ] ?? 0 ) ) {
				$forced_decision = $decision;
			}
			$reasons[] = $message;
			$reason_codes[] = $code;
		};

		if ( $content_oversized ) {
			$add( 100, 'payload_too_large', __( 'The submitted content exceeded the antispam analysis limit.', 'hard-guard-security' ) );
		}

		if ( WPGUARD_Settings::get( 'antispam_honeypot' ) ) {
			foreach ( $_POST as $key => $value ) { // phpcs:ignore WordPress.Security.NonceVerification.Missing
				if ( 0 === strpos( (string) $key, 'wpguard_hp_' ) && '' !== trim( is_scalar( $value ) ? (string) wp_unslash( $value ) : '' ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Missing
					$add( 100, 'honeypot', __( 'The hidden honeypot field was filled.', 'hard-guard-security' ) );
					break;
				}
			}
		}

		$time_token = isset( $_POST['wpguard_as_time'] ) ? sanitize_text_field( wp_unslash( $_POST['wpguard_as_time'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Missing
		$token_data = self::verify_form_token( $time_token, $source );
		if ( empty( $token_data ) ) {
			$add( 20, 'missing_or_invalid_time_token', __( 'The signed form timing token was missing or invalid.', 'hard-guard-security' ) );
		} else {
			$age = time() - (int) $token_data['time'];
			$minimum = max( 0, min( 30, (int) WPGUARD_Settings::get( 'antispam_min_submission_seconds' ) ) );
			if ( $minimum > 0 && $age < $minimum ) {
				/* translators: %d: runtime value shown in this message. */
				$add( 30, 'submitted_too_fast', sprintf( __( 'The form was submitted in less than %d seconds.', 'hard-guard-security' ), $minimum ) );
			}
		}

		if ( WPGUARD_Settings::get( 'antispam_js_token' ) && ! empty( $token_data ) ) {
			$js_token = isset( $_POST['wpguard_as_js'] ) ? sanitize_text_field( wp_unslash( $_POST['wpguard_as_js'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Missing
			if ( '' === $js_token || ! hash_equals( $time_token, $js_token ) || empty( self::verify_form_token( $js_token, $source ) ) ) {
				$add( 25, 'javascript_token_missing', __( 'The JavaScript form token was not confirmed.', 'hard-guard-security' ) );
			}
		}

		$rate = self::rate_count_and_increment( $source, $ip );
		if ( $rate['limited'] ) {
			/* translators: %1$d, %2$d: runtime value shown in this message. */
			$add( 60, 'rate_limit', sprintf( __( 'The submission limit was exceeded (%1$d attempts in %2$d minutes).', 'hard-guard-security' ), $rate['count'], $rate['window'] ) );
		}

		if ( 'comment' === $source ) {
			$max_links = max( 0, min( 50, (int) WPGUARD_Settings::get( 'antispam_max_links' ) ) );
			$link_count = self::count_links( $content );
			if ( $max_links >= 0 && $link_count > $max_links ) {
				/* translators: %1$d, %2$d: runtime value shown in this message. */
				$add( min( 60, 20 + ( ( $link_count - $max_links ) * 5 ) ), 'too_many_links', sprintf( __( 'The content contains %1$d links; the configured maximum is %2$d.', 'hard-guard-security' ), $link_count, $max_links ) );
			}
			$matched = self::match_custom_pattern( $content );
			if ( '' !== $matched ) {
				/* translators: %s: runtime value shown in this message. */
				$add( 50, 'blocked_pattern', sprintf( __( 'The content matched a blocked phrase or wildcard: %s', 'hard-guard-security' ), $matched ) );
			}
		}

		$email = sanitize_email( $email );
		$email_domain = self::email_domain( $email );
		$trusted_emails = self::lines_lower( (string) WPGUARD_Settings::get( 'antispam_trusted_emails' ) );
		$trusted_domains = self::lines_lower( (string) WPGUARD_Settings::get( 'antispam_trusted_domains' ) );
		$blocked_domains = self::lines_lower( (string) WPGUARD_Settings::get( 'antispam_blocked_email_domains' ) );
		$disposable_domains = self::lines_lower( (string) WPGUARD_Settings::get( 'antispam_disposable_email_domains' ) );
		if ( '' !== $email && in_array( strtolower( $email ), $trusted_emails, true ) ) {
			$subtract( 40, 'trusted_email', __( 'The email address is on the trusted list.', 'hard-guard-security' ) );
		} elseif ( '' !== $email_domain && in_array( $email_domain, $trusted_domains, true ) ) {
			$subtract( 30, 'trusted_email_domain', __( 'The email domain is on the trusted list.', 'hard-guard-security' ) );
		}
		if ( '' !== $email_domain && in_array( $email_domain, $blocked_domains, true ) ) {
			$add( 100, 'blocked_email_domain', __( 'The email domain is blocked.', 'hard-guard-security' ) );
		}
		if ( '' !== $email_domain && in_array( $email_domain, $disposable_domains, true ) ) {
			$add( 60, 'disposable_email_domain', __( 'The email domain is configured as disposable.', 'hard-guard-security' ) );
		}

		if ( 'comment' === $source && WPGUARD_Settings::get( 'antispam_trust_approved_commenters' ) && '' !== $email && self::has_approved_comment( $email ) ) {
			$subtract( 20, 'approved_commenter', __( 'This email address has a previously approved comment.', 'hard-guard-security' ) );
		}

		$history = self::reputation_count( $ip, $email, $email_domain );
		if ( $history > 0 ) {
			$points = min( 40, $history * 5 );
			/* translators: %d: runtime value shown in this message. */
			$add( $points, 'local_reputation', sprintf( __( 'Related identifiers have %d previous spam incidents in the local history.', 'hard-guard-security' ), $history ) );
		}

		$country_score = max( 1, min( 100, (int) WPGUARD_Settings::get( 'antispam_country_score' ) ) );
		if ( 'off' !== $country_mode && ! empty( $countries ) ) {
			if ( '' === $country ) {
				$unknown_country_action = (string) WPGUARD_Settings::get( 'antispam_country_unknown_action' );
				if ( 'moderate' === $unknown_country_action ) {
					$decision = 'comment' === $source ? 'moderate' : 'reject';
					$force( $decision, 'country_unavailable', __( 'The visitor country could not be determined by country.is.', 'hard-guard-security' ) );
				} elseif ( 'reject' === $unknown_country_action ) {
					$force( 'reject', 'country_unavailable', __( 'The visitor country could not be determined by country.is.', 'hard-guard-security' ) );
				}
			} else {
				$is_selected = in_array( $country, $countries, true );
				if ( 'score' === $country_mode && $is_selected ) {
					/* translators: %s: runtime value shown in this message. */
					$add( $country_score, 'country_risk', sprintf( __( 'The country %s is on the risk-score list.', 'hard-guard-security' ), $country ) );
				} elseif ( 'allow' === $country_mode && ! $is_selected ) {
					/* translators: %s: runtime value shown in this message. */
					$force( 'reject', 'country_not_allowed', sprintf( __( 'The country %s is not on the allowlist.', 'hard-guard-security' ), $country ) );
				} elseif ( 'block' === $country_mode && $is_selected ) {
					/* translators: %s: runtime value shown in this message. */
					$force( 'reject', 'country_blocked', sprintf( __( 'The country %s is on the blocklist.', 'hard-guard-security' ), $country ) );
				}
			}
		}

		if ( 'comment' === $source && WPGUARD_Settings::get( 'antispam_language_enabled' ) ) {
			$allowed_languages = self::language_list( (string) WPGUARD_Settings::get( 'antispam_allowed_languages' ) );
			if ( 'unknown' === $language ) {
				$unknown_action = (string) WPGUARD_Settings::get( 'antispam_unknown_language_action' );
				if ( in_array( $unknown_action, array( 'moderate', 'spam', 'reject' ), true ) ) {
					$force( $unknown_action, 'language_unknown', __( 'The comment language could not be identified reliably.', 'hard-guard-security' ) );
				}
			} elseif ( ! empty( $allowed_languages ) && ! in_array( $language, $allowed_languages, true ) ) {
				$language_action = (string) WPGUARD_Settings::get( 'antispam_disallowed_language_action' );
				if ( ! in_array( $language_action, array( 'moderate', 'spam', 'reject' ), true ) ) {
					$language_action = 'spam';
				}
				/* translators: %s: runtime value shown in this message. */
				$force( $language_action, 'language_not_allowed', sprintf( __( 'The detected language (%s) is not allowed.', 'hard-guard-security' ), $language ) );
			}
		}

		$score = max( 0, $score );
		$moderate = max( 1, min( 99, (int) WPGUARD_Settings::get( 'antispam_moderate_threshold' ) ) );
		$spam = max( $moderate + 1, min( 199, (int) WPGUARD_Settings::get( 'antispam_spam_threshold' ) ) );
		$reject = max( $spam + 1, min( 300, (int) WPGUARD_Settings::get( 'antispam_reject_threshold' ) ) );
		$decision = 'allow';
		if ( $score >= $reject ) {
			$decision = 'reject';
		} elseif ( $score >= $spam ) {
			$decision = 'spam';
		} elseif ( $score >= $moderate ) {
			$decision = 'moderate';
		}
		$priority = array( 'allow' => 0, 'moderate' => 1, 'spam' => 2, 'reject' => 3 );
		if ( ( $priority[ $forced_decision ] ?? 0 ) > ( $priority[ $decision ] ?? 0 ) ) {
			$decision = $forced_decision;
		}

		return array(
			'score' => $score,
			'decision' => $decision,
			'reasons' => $reasons,
			'reason_codes' => array_values( array_unique( $reason_codes ) ),
			'ip' => $ip,
			'country' => $country,
			'language' => $language,
			'rate_count' => $rate['count'],
		);
	}

	private static function make_form_token( string $source, bool $math_required = false ): string {
		$payload = wp_json_encode(
			array(
				'source' => $source,
				'time'   => time(),
				'random' => wp_generate_password( 12, false, false ),
				'math'   => $math_required ? 1 : 0,
			)
		);
		$encoded = self::base64url_encode( (string) $payload );
		$signature = hash_hmac( 'sha256', $encoded, wp_salt( 'nonce' ) );
		return $encoded . '.' . $signature;
	}

	private static function math_captcha_required_for_request( string $source ): bool {
		$mode = (string) WPGUARD_Settings::get( 'antispam_math_captcha_mode' );
		if ( 'always' === $mode ) {
			return true;
		}
		if ( 'suspicious' !== $mode ) {
			return false;
		}

		$ip = WPGUARD_IP::client_ip();
		if ( '' === $ip || WPGUARD_IP::is_whitelisted( $ip ) ) {
			return false;
		}
		if ( self::reputation_count( $ip, '', '' ) > 0 ) {
			return true;
		}

		$rate = self::rate_state( $source, $ip, false );
		list( $limit_key ) = self::rate_setting_keys( $source );
		$limit = max( 0, min( 1000, (int) WPGUARD_Settings::get( $limit_key ) ) );
		if ( $limit <= 0 ) {
			return false;
		}
		$trigger = max( 1, $limit - 1 );
		return $rate['count'] >= $trigger;
	}

	/** @return array{question:string,token:string} */
	private static function make_math_challenge( string $source ): array {
		$operation = (int) wp_rand( 0, 2 );
		if ( 0 === $operation ) {
			$a = (int) wp_rand( 2, 20 );
			$b = (int) wp_rand( 2, 20 );
			$op = 'add';
			$symbol = '+';
		} elseif ( 1 === $operation ) {
			$a = (int) wp_rand( 3, 20 );
			$b = (int) wp_rand( 2, $a );
			$op = 'sub';
			$symbol = '−';
		} else {
			$a = (int) wp_rand( 2, 10 );
			$b = (int) wp_rand( 2, 10 );
			$op = 'mul';
			$symbol = '×';
		}

		$payload = wp_json_encode(
			array(
				'source' => $source,
				'time'   => time(),
				'a'      => $a,
				'b'      => $b,
				'op'     => $op,
				'random' => wp_generate_password( 12, false, false ),
			)
		);
		$encoded = self::base64url_encode( (string) $payload );
		$signature = hash_hmac( 'sha256', $encoded, wp_salt( 'nonce' ) );
		return array(
			'question' => $a . ' ' . $symbol . ' ' . $b . ' =',
			'token'    => $encoded . '.' . $signature,
		);
	}

	private function validate_comment_math_captcha(): void {
		$error = $this->validate_math_captcha( 'comment' );
		if ( '' === $error ) {
			return;
		}
		wp_die(
			esc_html( $error ),
			esc_html__( 'Security check failed', 'hard-guard-security' ),
			array( 'response' => 403, 'back_link' => true )
		);
	}

	private function validate_math_captcha( string $source ): string {
		$mode = (string) WPGUARD_Settings::get( 'antispam_math_captcha_mode' );
		if ( ! in_array( $mode, array( 'always', 'suspicious' ), true ) ) {
			return '';
		}

		$time_token = isset( $_POST['wpguard_as_time'] ) ? sanitize_text_field( wp_unslash( $_POST['wpguard_as_time'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Missing
		$form_data = self::verify_form_token( $time_token, $source );
		$token_required = ! empty( $form_data ) && ! empty( $form_data['math'] );
		$required = 'always' === $mode || ( 'suspicious' === $mode && $token_required );
		if ( ! $required ) {
			return '';
		}

		$challenge_token = isset( $_POST['wpguard_math_challenge'] ) ? sanitize_text_field( wp_unslash( $_POST['wpguard_math_challenge'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Missing
		$answer = isset( $_POST['wpguard_math_answer'] ) ? trim( sanitize_text_field( wp_unslash( $_POST['wpguard_math_answer'] ) ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Missing
		$challenge = self::verify_math_challenge( $challenge_token, $source );
		if ( empty( $challenge ) ) {
			return __( 'The security challenge is missing or expired. Please try again.', 'hard-guard-security' );
		}
		if ( 1 !== preg_match( '/^\d{1,3}$/', $answer ) || (int) $answer !== self::math_challenge_answer( $challenge ) ) {
			return __( 'Incorrect security answer. Please try again.', 'hard-guard-security' );
		}
		return '';
	}

	/** @return array<string,mixed> */
	private static function verify_math_challenge( string $token, string $source ): array {
		if ( '' === $token || false === strpos( $token, '.' ) ) {
			return array();
		}
		list( $encoded, $signature ) = array_pad( explode( '.', $token, 2 ), 2, '' );
		$expected = hash_hmac( 'sha256', $encoded, wp_salt( 'nonce' ) );
		if ( ! hash_equals( $expected, $signature ) ) {
			return array();
		}
		$data = json_decode( self::base64url_decode( $encoded ), true );
		if (
			! is_array( $data )
			|| (string) ( $data['source'] ?? '' ) !== $source
			|| ! isset( $data['a'], $data['b'], $data['op'], $data['time'] )
			|| ! in_array( (string) $data['op'], array( 'add', 'sub', 'mul' ), true )
		) {
			return array();
		}
		$age = time() - (int) $data['time'];
		if ( $age < -300 || $age > 6 * HOUR_IN_SECONDS ) {
			return array();
		}
		$a = (int) $data['a'];
		$b = (int) $data['b'];
		if ( $a < 0 || $a > 100 || $b < 0 || $b > 100 ) {
			return array();
		}
		return $data;
	}

	/** @param array<string,mixed> $challenge */
	private static function math_challenge_answer( array $challenge ): int {
		$a = (int) ( $challenge['a'] ?? 0 );
		$b = (int) ( $challenge['b'] ?? 0 );
		switch ( (string) ( $challenge['op'] ?? '' ) ) {
			case 'sub':
				return $a - $b;
			case 'mul':
				return $a * $b;
			case 'add':
			default:
				return $a + $b;
		}
	}

	/** @return array<string,mixed> */
	private static function verify_form_token( string $token, string $source ): array {
		if ( '' === $token || false === strpos( $token, '.' ) ) {
			return array();
		}
		list( $encoded, $signature ) = array_pad( explode( '.', $token, 2 ), 2, '' );
		$expected = hash_hmac( 'sha256', $encoded, wp_salt( 'nonce' ) );
		if ( ! hash_equals( $expected, $signature ) ) {
			return array();
		}
		$decoded = self::base64url_decode( $encoded );
		$data = json_decode( $decoded, true );
		if ( ! is_array( $data ) || (string) ( $data['source'] ?? '' ) !== $source || empty( $data['time'] ) ) {
			return array();
		}
		$age = time() - (int) $data['time'];
		if ( $age < -300 || $age > 6 * HOUR_IN_SECONDS ) {
			return array();
		}
		return $data;
	}

	private static function base64url_encode( string $value ): string {
		return rtrim( strtr( base64_encode( $value ), '+/', '-_' ), '=' );
	}

	private static function base64url_decode( string $value ): string {
		$padding = strlen( $value ) % 4;
		if ( $padding > 0 ) {
			$value .= str_repeat( '=', 4 - $padding );
		}
		$decoded = base64_decode( strtr( $value, '-_', '+/' ), true );
		return false === $decoded ? '' : $decoded;
	}

	/** @return array{limited:bool,count:int,window:int} */
	private static function rate_count_and_increment( string $source, string $ip ): array {
		return self::rate_state( $source, $ip, true );
	}

	/** @return array{limited:bool,count:int,window:int} */
	private static function rate_state( string $source, string $ip, bool $increment ): array {
		list( $limit_key, $window_key ) = self::rate_setting_keys( $source );
		$limit = max( 0, min( 1000, (int) WPGUARD_Settings::get( $limit_key ) ) );
		$window = max( 1, min( 1440, (int) WPGUARD_Settings::get( $window_key ) ) );
		if ( 0 === $limit || '' === $ip ) {
			return array( 'limited' => false, 'count' => $increment ? 1 : 0, 'window' => $window );
		}
		$rate_bucket = self::rate_bucket( $source );
		$key = 'wpguard_as_rate_' . substr( hash( 'sha256', $rate_bucket . '|' . $ip ), 0, 40 );
		$now = time();
		$items = get_transient( $key );
		$items = is_array( $items ) ? array_map( 'intval', $items ) : array();
		$cutoff = $now - ( $window * MINUTE_IN_SECONDS );
		$items = array_values( array_filter( $items, static fn( int $timestamp ): bool => $timestamp >= $cutoff ) );
		if ( $increment ) {
			$items[] = $now;
		}
		$count = count( $items );
		if ( $increment ) {
			$storage_limit = max( 20, min( 2000, $limit + 20 ) );
			if ( $count > $storage_limit ) {
				$items = array_slice( $items, -$storage_limit );
			}
			set_transient( $key, $items, $window * MINUTE_IN_SECONDS );
		}
		return array( 'limited' => $count > $limit, 'count' => $count, 'window' => $window );
	}


	private static function rate_bucket( string $source ): string {
		if ( in_array( $source, array( 'registration', 'woocommerce_registration' ), true ) ) {
			return 'registration';
		}
		if ( 'woocommerce_lost_password' === $source ) {
			return 'password_reset';
		}
		return 'comment';
	}

	/** @return array{0:string,1:string} */
	private static function rate_setting_keys( string $source ): array {
		if ( in_array( $source, array( 'registration', 'woocommerce_registration' ), true ) ) {
			return array( 'antispam_registration_rate_limit', 'antispam_registration_rate_window' );
		}
		if ( 'woocommerce_lost_password' === $source ) {
			return array( 'antispam_password_reset_rate_limit', 'antispam_password_reset_rate_window' );
		}
		return array( 'antispam_comment_rate_limit', 'antispam_comment_rate_window' );
	}

	private static function count_links( string $content ): int {
		if ( '' === $content ) {
			return 0;
		}
		preg_match_all( '~(?:https?://|www\.)[^\s<>"\']+~iu', $content, $matches );
		return isset( $matches[0] ) ? count( array_unique( $matches[0] ) ) : 0;
	}

	private static function match_custom_pattern( string $content ): string {
		$patterns = preg_split( '/\R+/', (string) WPGUARD_Settings::get( 'antispam_blocked_patterns' ) ) ?: array();
		foreach ( $patterns as $pattern ) {
			$pattern = trim( $pattern );
			if ( '' === $pattern || 0 === strpos( $pattern, '#' ) || strlen( $pattern ) > 200 ) {
				continue;
			}
			$regex = '~' . str_replace( '\*', '.*', preg_quote( $pattern, '~' ) ) . '~iu';
			if ( 1 === preg_match( $regex, $content ) ) {
				return $pattern;
			}
		}
		return '';
	}

	private static function email_domain( string $email ): string {
		$position = strrpos( $email, '@' );
		return false === $position ? '' : strtolower( substr( $email, $position + 1 ) );
	}

	/** @return string[] */
	private static function lines_lower( string $value ): array {
		$items = preg_split( '/[\s,;]+/', strtolower( $value ) ) ?: array();
		return array_values( array_unique( array_filter( array_map( 'trim', $items ) ) ) );
	}

	/** @return string[] */
	private static function country_list( string $value ): array {
		$items = preg_split( '/[\s,;]+/', strtoupper( $value ) ) ?: array();
		$out = array();
		foreach ( $items as $item ) {
			if ( 1 === preg_match( '/^[A-Z]{2}$/', $item ) ) {
				$out[] = $item;
			}
		}
		return array_values( array_unique( $out ) );
	}

	/** @return string[] */
	private static function language_list( string $value ): array {
		$items = preg_split( '/[\s,;]+/', strtolower( $value ) ) ?: array();
		$out = array();
		foreach ( $items as $item ) {
			if ( 1 === preg_match( '/^[a-z]{2,3}$/', $item ) ) {
				$out[] = $item;
			}
		}
		return array_values( array_unique( $out ) );
	}

	private static function has_approved_comment( string $email ): bool {
		global $wpdb;
		return (bool) $wpdb->get_var( $wpdb->prepare( "SELECT comment_ID FROM %i WHERE comment_author_email = %s AND comment_approved = '1' LIMIT 1", $wpdb->comments, $email ) );
	}

	private static function identifier_hash( string $type, string $value ): string {
		return hash_hmac( 'sha256', $type . '|' . strtolower( trim( $value ) ), wp_salt( 'auth' ) );
	}

	private static function reputation_count( string $ip, string $email, string $domain ): int {
		global $wpdb;
		$has_ip     = '' !== $ip;
		$has_email  = '' !== $email;
		$has_domain = '' !== $domain;
		if ( ! $has_ip && ! $has_email && ! $has_domain ) {
			return 0;
		}

		$table       = WPGUARD_Activator::spam_table();
		$cutoff      = gmdate( 'Y-m-d H:i:s', time() - ( 90 * DAY_IN_SECONDS ) );
		$email_hmac  = $has_email ? self::identifier_hash( 'email', $email ) : '';
		$email_legacy = $has_email ? hash( 'sha256', strtolower( $email ) ) : '';
		$domain      = $has_domain ? strtolower( $domain ) : '';

		if ( $has_ip && $has_email && $has_domain ) {
			return (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM %i WHERE (ip = %s OR email_hash = %s OR email_hash = %s OR email_domain = %s) AND status IN ('spam','rejected') AND created_at >= %s", $table, $ip, $email_hmac, $email_legacy, $domain, $cutoff ) );
		}
		if ( $has_ip && $has_email ) {
			return (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM %i WHERE (ip = %s OR email_hash = %s OR email_hash = %s) AND status IN ('spam','rejected') AND created_at >= %s", $table, $ip, $email_hmac, $email_legacy, $cutoff ) );
		}
		if ( $has_ip && $has_domain ) {
			return (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM %i WHERE (ip = %s OR email_domain = %s) AND status IN ('spam','rejected') AND created_at >= %s", $table, $ip, $domain, $cutoff ) );
		}
		if ( $has_email && $has_domain ) {
			return (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM %i WHERE (email_hash = %s OR email_hash = %s OR email_domain = %s) AND status IN ('spam','rejected') AND created_at >= %s", $table, $email_hmac, $email_legacy, $domain, $cutoff ) );
		}
		if ( $has_ip ) {
			return (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM %i WHERE ip = %s AND status IN ('spam','rejected') AND created_at >= %s", $table, $ip, $cutoff ) );
		}
		if ( $has_email ) {
			return (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM %i WHERE (email_hash = %s OR email_hash = %s) AND status IN ('spam','rejected') AND created_at >= %s", $table, $email_hmac, $email_legacy, $cutoff ) );
		}
		return (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM %i WHERE email_domain = %s AND status IN ('spam','rejected') AND created_at >= %s", $table, $domain, $cutoff ) );
	}

	/**
	 * Resolve the visitor country using the country.is API.
	 *
	 * Passing false reports the configured source without making an HTTP request.
	 * Successful results are cached for 24 hours and failed lookups for 10 minutes.
	 *
	 * @return array{code:string,source:string}
	 */
	public static function country_info( bool $perform_lookup = true ): array {
		if ( ! $perform_lookup ) {
			return array( 'code' => '', 'source' => 'country.is API' );
		}

		return self::external_country_info( WPGUARD_IP::client_ip() );
	}

	public static function country_code( bool $perform_lookup = true ): string {
		$info = self::country_info( $perform_lookup );
		return $info['code'];
	}

	/** @return array{code:string,source:string} */
	private static function external_country_info( string $ip ): array {
		if (
			'' === $ip
			|| false === filter_var( $ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE )
		) {
			return array( 'code' => '', 'source' => __( 'Unavailable', 'hard-guard-security' ) );
		}

		$cache_key = 'wpguard_geoip_' . substr( hash_hmac( 'sha256', $ip, wp_salt( 'auth' ) ), 0, 40 );
		$cached = get_transient( $cache_key );
		if ( is_array( $cached ) && isset( $cached['code'] ) ) {
			$cached_code = strtoupper( (string) $cached['code'] );
			if ( 1 === preg_match( '/^[A-Z]{2}$/', $cached_code ) ) {
				return array( 'code' => $cached_code, 'source' => 'country.is API (' . __( 'cached', 'hard-guard-security' ) . ')' );
			}
			return array( 'code' => '', 'source' => __( 'country.is API unavailable', 'hard-guard-security' ) );
		}

		$url = 'https://api.country.is/' . rawurlencode( $ip );
		$response = wp_safe_remote_get(
			$url,
			array(
				'timeout'             => 2,
				'redirection'         => 0,
				'limit_response_size' => 4096,
				'user-agent'          => 'Hard Guard Security/' . ( defined( 'WPGUARD_VERSION' ) ? WPGUARD_VERSION : 'unknown' ),
			)
		);
		if ( is_wp_error( $response ) || 200 !== (int) wp_remote_retrieve_response_code( $response ) ) {
			set_transient( $cache_key, array( 'code' => '' ), 10 * MINUTE_IN_SECONDS );
			return array( 'code' => '', 'source' => __( 'country.is API unavailable', 'hard-guard-security' ) );
		}

		$data = json_decode( (string) wp_remote_retrieve_body( $response ), true );
		$code = is_array( $data ) ? strtoupper( sanitize_text_field( (string) ( $data['country'] ?? '' ) ) ) : '';
		if ( 1 !== preg_match( '/^[A-Z]{2}$/', $code ) || in_array( $code, array( 'XX', 'T1' ), true ) ) {
			set_transient( $cache_key, array( 'code' => '' ), 10 * MINUTE_IN_SECONDS );
			return array( 'code' => '', 'source' => __( 'country.is API unavailable', 'hard-guard-security' ) );
		}

		set_transient( $cache_key, array( 'code' => $code ), DAY_IN_SECONDS );
		return array( 'code' => $code, 'source' => 'country.is API' );
	}

	public static function detect_language( string $content ): string {
		$text = trim( wp_strip_all_tags( html_entity_decode( $content, ENT_QUOTES | ENT_HTML5, 'UTF-8' ) ) );
		if ( self::text_length( $text ) < 20 ) {
			return 'unknown';
		}
		if ( preg_match( '/[\x{0600}-\x{06FF}]/u', $text ) ) {
			return 'ar';
		}
		if ( preg_match( '/[\x{4E00}-\x{9FFF}]/u', $text ) ) {
			return 'zh';
		}
		if ( preg_match( '/[\x{0400}-\x{04FF}]/u', $text ) ) {
			return preg_match( '/[іїєґІЇЄҐ]/u', $text ) ? 'uk' : 'ru';
		}
		$normalized = self::text_lower( (string) preg_replace( '/[^\p{L}\s]+/u', ' ', $text ) );
		$words = preg_split( '/\s+/u', $normalized ) ?: array();
		$word_set = array_count_values( array_filter( $words, static fn( string $word ): bool => WPGUARD_Antispam::text_length( $word ) > 1 ) );
		$markers = array(
			'pl' => array( 'jest', 'oraz', 'nie', 'się', 'dla', 'który', 'która', 'bardzo', 'dziękuję', 'proszę', 'czy', 'jak', 'można', 'strona' ),
			'en' => array( 'the', 'and', 'this', 'that', 'with', 'for', 'you', 'your', 'very', 'please', 'thanks', 'can', 'website', 'comment' ),
			'de' => array( 'und', 'der', 'die', 'das', 'ist', 'nicht', 'mit', 'für', 'sie', 'bitte', 'danke', 'sehr', 'kann', 'seite' ),
			'es' => array( 'que', 'para', 'con', 'una', 'por', 'los', 'las', 'gracias', 'muy', 'puede', 'sitio', 'comentario' ),
			'fr' => array( 'que', 'pour', 'avec', 'une', 'des', 'les', 'merci', 'très', 'peut', 'site', 'commentaire' ),
			'it' => array( 'che', 'per', 'con', 'una', 'della', 'grazie', 'molto', 'può', 'sito', 'commento' ),
		);
		$scores = array();
		foreach ( $markers as $language => $language_words ) {
			$scores[ $language ] = 0;
			foreach ( $language_words as $word ) {
				$scores[ $language ] += isset( $word_set[ $word ] ) ? min( 2, (int) $word_set[ $word ] ) : 0;
			}
		}
		arsort( $scores );
		$best = (string) array_key_first( $scores );
		return (int) ( $scores[ $best ] ?? 0 ) >= 2 ? $best : 'unknown';
	}

	public static function text_length( string $value ): int {
		return function_exists( 'mb_strlen' ) ? (int) mb_strlen( $value, 'UTF-8' ) : strlen( $value );
	}

	private static function text_lower( string $value ): string {
		return function_exists( 'mb_strtolower' ) ? mb_strtolower( $value, 'UTF-8' ) : strtolower( $value );
	}

	private static function text_substr( string $value, int $start, int $length ): string {
		return function_exists( 'mb_substr' ) ? (string) mb_substr( $value, $start, $length, 'UTF-8' ) : substr( $value, $start, $length );
	}

	/**
	 * @param array<string,mixed> $evaluation
	 */
	private static function record_incident( string $source, string $status, array $evaluation, string $identity, string $email, string $content, int $object_id ): void {
		global $wpdb;
		$ip = (string) ( $evaluation['ip'] ?? '' );
		$email = sanitize_email( $email );
		$domain = self::email_domain( $email );
		$reputation_key = '' !== $email ? self::identifier_hash( 'email', $email ) : ( '' !== $ip ? self::identifier_hash( 'ip', $ip ) : self::identifier_hash( 'identity', $identity ) );
		$store_excerpt = (bool) WPGUARD_Settings::get( 'antispam_store_excerpt' );
		$excerpt = $store_excerpt ? self::text_substr( sanitize_textarea_field( $content ), 0, 500 ) : '';
		$wpdb->insert(
			WPGUARD_Activator::spam_table(),
			array(
				'source'         => substr( sanitize_key( $source ), 0, 30 ),
				'status'         => substr( sanitize_key( $status ), 0, 20 ),
				'ip'             => substr( sanitize_text_field( $ip ), 0, 45 ),
				'identity'       => substr( sanitize_text_field( $identity ), 0, 191 ),
				'email_hash'     => '' !== $email ? self::identifier_hash( 'email', $email ) : '',
				'email_domain'   => substr( sanitize_text_field( $domain ), 0, 191 ),
				'reputation_key' => $reputation_key,
				'country'        => substr( sanitize_text_field( (string) ( $evaluation['country'] ?? '' ) ), 0, 2 ),
				'language'       => substr( sanitize_key( (string) ( $evaluation['language'] ?? '' ) ), 0, 12 ),
				'score'          => (int) ( $evaluation['score'] ?? 0 ),
				'reasons'        => wp_json_encode( $evaluation['reasons'] ?? array(), JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES ),
				'reason_codes'   => wp_json_encode( $evaluation['reason_codes'] ?? array() ),
				'content_excerpt'=> $excerpt,
				'object_id'      => $object_id,
				'request_uri'    => substr( sanitize_text_field( isset( $_SERVER['REQUEST_URI'] ) ? (string) wp_unslash( $_SERVER['REQUEST_URI'] ) : '' ), 0, 500 ),
				'created_at'     => current_time( 'mysql', true ),
			),
			array( '%s', '%s', '%s', '%s', '%s', '%s', '%s', '%s', '%s', '%d', '%s', '%s', '%s', '%d', '%s', '%s' )
		);
		self::maybe_send_outbreak_alert();
	}

	/** @param array<string,mixed> $evaluation */
	private static function increment_stats( string $source, string $decision, array $evaluation ): void {
		$stats = get_option( 'wpguard_antispam_stats', array() );
		$stats = is_array( $stats ) ? $stats : array();
		$date = gmdate( 'Y-m-d' );
		if ( ! isset( $stats[ $date ] ) || ! is_array( $stats[ $date ] ) ) {
			$stats[ $date ] = array( 'total' => 0, 'allowed' => 0, 'moderate' => 0, 'spam' => 0, 'reject' => 0, 'comment' => 0, 'registration' => 0, 'password_reset' => 0, 'reasons' => array(), 'countries' => array() );
		}
		$stats[ $date ]['total']++;
		$stats[ $date ][ isset( $stats[ $date ][ $decision ] ) ? $decision : 'allowed' ]++;
		$stats_source = in_array( $source, array( 'registration', 'woocommerce_registration' ), true ) ? 'registration' : ( 'woocommerce_lost_password' === $source ? 'password_reset' : 'comment' );
		$stats[ $date ][ $stats_source ] = (int) ( $stats[ $date ][ $stats_source ] ?? 0 ) + 1;
		foreach ( (array) ( $evaluation['reason_codes'] ?? array() ) as $code ) {
			$code = sanitize_key( (string) $code );
			$stats[ $date ]['reasons'][ $code ] = (int) ( $stats[ $date ]['reasons'][ $code ] ?? 0 ) + 1;
		}
		$country = (string) ( $evaluation['country'] ?? '' );
		if ( '' !== $country ) {
			$stats[ $date ]['countries'][ $country ] = (int) ( $stats[ $date ]['countries'][ $country ] ?? 0 ) + 1;
		}
		$cutoff = gmdate( 'Y-m-d', time() - ( 45 * DAY_IN_SECONDS ) );
		foreach ( array_keys( $stats ) as $stat_date ) {
			if ( $stat_date < $cutoff ) {
				unset( $stats[ $stat_date ] );
			}
		}
		update_option( 'wpguard_antispam_stats', $stats, false );
	}

	/** @return array<string,mixed> */
	public static function stats_summary( int $days = 7 ): array {
		$stats = get_option( 'wpguard_antispam_stats', array() );
		$stats = is_array( $stats ) ? $stats : array();
		$out = array( 'total' => 0, 'allowed' => 0, 'moderate' => 0, 'spam' => 0, 'reject' => 0, 'comment' => 0, 'registration' => 0, 'password_reset' => 0, 'reasons' => array(), 'countries' => array() );
		$cutoff = gmdate( 'Y-m-d', time() - ( max( 1, $days ) - 1 ) * DAY_IN_SECONDS );
		foreach ( $stats as $date => $day ) {
			if ( $date < $cutoff || ! is_array( $day ) ) {
				continue;
			}
			foreach ( array( 'total', 'allowed', 'moderate', 'spam', 'reject', 'comment', 'registration', 'password_reset' ) as $key ) {
				$out[ $key ] += (int) ( $day[ $key ] ?? 0 );
			}
			foreach ( (array) ( $day['reasons'] ?? array() ) as $key => $count ) {
				$out['reasons'][ $key ] = (int) ( $out['reasons'][ $key ] ?? 0 ) + (int) $count;
			}
			foreach ( (array) ( $day['countries'] ?? array() ) as $key => $count ) {
				$out['countries'][ $key ] = (int) ( $out['countries'][ $key ] ?? 0 ) + (int) $count;
			}
		}
		arsort( $out['reasons'] );
		arsort( $out['countries'] );
		return $out;
	}

	public static function daily_maintenance(): void {
		global $wpdb;
		if ( WPGUARD_Settings::get( 'antispam_auto_delete' ) ) {
			$days = max( 1, min( 365, (int) WPGUARD_Settings::get( 'antispam_retention_days' ) ) );
			$cutoff = gmdate( 'Y-m-d H:i:s', time() - ( $days * DAY_IN_SECONDS ) );
			$wpdb->query( $wpdb->prepare( 'DELETE FROM %i WHERE created_at < %s', WPGUARD_Activator::spam_table(), $cutoff ) );
		}
		$table = WPGUARD_Activator::spam_table();
		$cutoff_id = $wpdb->get_var( $wpdb->prepare( 'SELECT id FROM %i ORDER BY id DESC LIMIT 1 OFFSET 49999', $table ) );
		if ( null !== $cutoff_id ) {
			$wpdb->query( $wpdb->prepare( 'DELETE FROM %i WHERE id < %d', $table, (int) $cutoff_id ) );
		}
		self::maybe_send_digest( false );
	}

	public static function maybe_send_digest( bool $manual = false ): bool {
		if ( ! $manual && ! WPGUARD_Settings::get( 'antispam_digest_enabled' ) ) {
			return false;
		}
		$frequency = (string) WPGUARD_Settings::get( 'antispam_digest_frequency' );
		$interval = 'daily' === $frequency ? DAY_IN_SECONDS : WEEK_IN_SECONDS;
		$last = (int) get_option( 'wpguard_antispam_last_digest', 0 );
		if ( ! $manual && $last > 0 && time() - $last < $interval ) {
			return false;
		}
		$since = $manual ? time() - ( 7 * DAY_IN_SECONDS ) : ( $last > 0 ? $last : time() - $interval );
		global $wpdb;
		$table = WPGUARD_Activator::spam_table();
		$cutoff = gmdate( 'Y-m-d H:i:s', $since );
		$incident_total = (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM %i WHERE created_at >= %s', $table, $cutoff ) );
		if ( 0 === $incident_total && ! $manual ) {
			update_option( 'wpguard_antispam_last_digest', time(), false );
			return false;
		}
		$by_source = $wpdb->get_results( $wpdb->prepare( 'SELECT source, status, COUNT(*) AS total FROM %i WHERE created_at >= %s GROUP BY source, status ORDER BY total DESC', $table, $cutoff ), ARRAY_A );
		$recipients = WPGUARD_Notifications::recipients();
		if ( empty( $recipients ) ) {
			return false;
		}
		$summary_days = $manual ? 7 : ( 'daily' === $frequency ? 1 : 7 );
		$summary = self::stats_summary( $summary_days );
		$sent = (bool) WPGUARD_Language::with_notification_locale(
			static function () use ( $recipients, $cutoff, $summary, $incident_total, $by_source ): bool {
				$lines = array(
					/* translators: %s: site URL. */
					sprintf( __( 'Site: %s', 'hard-guard-security' ), home_url( '/' ) ),
					/* translators: %s: UTC date and time. */
					sprintf( __( 'Period start (UTC): %s', 'hard-guard-security' ), $cutoff ),
					/* translators: %d: number of checked submissions. */
					sprintf( __( 'Submissions checked: %d', 'hard-guard-security' ), (int) $summary['total'] ),
					/* translators: %d: number of allowed submissions. */
					sprintf( __( 'Allowed: %d', 'hard-guard-security' ), (int) $summary['allowed'] ),
					/* translators: %d: number of moderated submissions. */
					sprintf( __( 'Moderated: %d', 'hard-guard-security' ), (int) $summary['moderate'] ),
					/* translators: %d: number of spam submissions. */
					sprintf( __( 'Marked as spam: %d', 'hard-guard-security' ), (int) $summary['spam'] ),
					/* translators: %d: number of rejected submissions. */
					sprintf( __( 'Rejected: %d', 'hard-guard-security' ), (int) $summary['reject'] ),
					/* translators: %d: number of quarantine incidents. */
					sprintf( __( 'Quarantine incidents: %d', 'hard-guard-security' ), $incident_total ),
					'',
					__( 'Incidents by source and status:', 'hard-guard-security' ),
				);
				if ( empty( $by_source ) ) {
					$lines[] = __( '- None', 'hard-guard-security' );
				} else {
					foreach ( (array) $by_source as $row ) {
						$lines[] = sprintf( '- %s / %s: %d', self::digest_source_label( (string) $row['source'] ), self::digest_status_label( (string) $row['status'] ), (int) $row['total'] );
					}
				}
				$lines[] = '';
				$lines[] = __( 'Top reasons:', 'hard-guard-security' );
				if ( empty( $summary['reasons'] ) ) {
					$lines[] = __( '- None recorded', 'hard-guard-security' );
				} else {
					foreach ( array_slice( (array) $summary['reasons'], 0, 10, true ) as $reason => $count ) {
						$lines[] = sprintf( '- %s: %d', self::digest_reason_label( (string) $reason ), (int) $count );
					}
				}
				$lines[] = '';
				$lines[] = __( 'Detected countries:', 'hard-guard-security' );
				if ( empty( $summary['countries'] ) ) {
					$lines[] = __( '- None available', 'hard-guard-security' );
				} else {
					foreach ( array_slice( (array) $summary['countries'], 0, 10, true ) as $country => $count ) {
						$lines[] = sprintf( '- %s: %d', (string) $country, (int) $count );
					}
				}
				$lines[] = '';
				$lines[] = __( 'Review:', 'hard-guard-security' ) . ' ' . admin_url( 'admin.php?page=wpguard-antispam#wpguard-antispam-quarantine' );
				$subject = sprintf(
					/* translators: %s: site name. */
					__( '[Hard Guard Security] Antispam digest — %s', 'hard-guard-security' ),
					wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES )
				);
				return WPGUARD_Mailer::send( $recipients, $subject, implode( "\n", $lines ), array( 'Content-Type: text/plain; charset=UTF-8' ) );
			}
		);
		if ( $sent ) {
			update_option( 'wpguard_antispam_last_digest', time(), false );
			WPGUARD_Logger::log( 'antispam_digest_sent', '', '', __( 'The antispam digest was sent.', 'hard-guard-security' ), array( 'incidents' => $incident_total, 'checked' => (int) $summary['total'], 'manual' => $manual ), false );
		} else {
			WPGUARD_Logger::log( 'antispam_digest_failed', '', '', __( 'The antispam digest could not be sent.', 'hard-guard-security' ), array( 'recipients' => $recipients, 'error' => WPGUARD_Mailer::last_error(), 'manual' => $manual ), false );
		}
		return $sent;
	}

	private static function maybe_send_outbreak_alert(): void {
		if ( ! WPGUARD_Settings::get( 'antispam_outbreak_alert_enabled' ) ) {
			return;
		}
		$threshold = max( 10, min( 10000, (int) WPGUARD_Settings::get( 'antispam_outbreak_threshold' ) ) );
		if ( get_transient( 'wpguard_antispam_outbreak_alert' ) ) {
			return;
		}
		$counter_key = 'wpguard_antispam_hour_count_' . gmdate( 'YmdH' );
		$count = (int) get_transient( $counter_key ) + 1;
		set_transient( $counter_key, $count, 2 * HOUR_IN_SECONDS );
		if ( $count < $threshold ) {
			return;
		}
		$recipients = WPGUARD_Notifications::recipients();
		if ( empty( $recipients ) ) {
			return;
		}
		$sent = (bool) WPGUARD_Language::with_notification_locale(
			static function () use ( $recipients, $count ): bool {
				$message = sprintf(
					/* translators: 1: incident count, 2: site URL, 3: review URL. */
					__( "Hard Guard Security detected %1\$d antispam incidents during the last hour.\n\nSite: %2\$s\nReview: %3\$s", 'hard-guard-security' ),
					$count,
					home_url( '/' ),
					admin_url( 'admin.php?page=wpguard-antispam#wpguard-antispam-quarantine' )
				);
				$subject = sprintf(
					/* translators: %s: site name. */
					__( '[Hard Guard Security] Antispam outbreak — %s', 'hard-guard-security' ),
					get_bloginfo( 'name' )
				);
				return WPGUARD_Mailer::send( $recipients, $subject, $message, array( 'Content-Type: text/plain; charset=UTF-8' ) );
			}
		);
		if ( $sent ) {
			set_transient( 'wpguard_antispam_outbreak_alert', 1, 6 * HOUR_IN_SECONDS );
			WPGUARD_Logger::log( 'antispam_outbreak_alert', '', '', __( 'An antispam outbreak alert was sent.', 'hard-guard-security' ), array( 'incidents_last_hour' => $count ), false );
		}
	}

	private static function digest_source_label( string $source ): string {
		$labels = array(
			'comment'                       => __( 'Comment or review', 'hard-guard-security' ),
			'registration'                  => __( 'Registration', 'hard-guard-security' ),
			'woocommerce_registration'      => __( 'WooCommerce registration', 'hard-guard-security' ),
			'woocommerce_lost_password'     => __( 'WooCommerce password reset request', 'hard-guard-security' ),
			'pingback'                      => __( 'Pingback', 'hard-guard-security' ),
			'trackback'                     => __( 'Trackback', 'hard-guard-security' ),
		);
		return $labels[ $source ] ?? $source;
	}

	private static function digest_status_label( string $status ): string {
		$labels = array(
			'allow'    => __( 'Allowed', 'hard-guard-security' ),
			'moderate' => __( 'Moderated', 'hard-guard-security' ),
			'spam'     => __( 'Spam', 'hard-guard-security' ),
			'reject'   => __( 'Rejected', 'hard-guard-security' ),
		);
		return $labels[ $status ] ?? $status;
	}

	private static function digest_reason_label( string $reason ): string {
		$labels = array(
			'honeypot'                      => __( 'Honeypot field was filled', 'hard-guard-security' ),
			'missing_or_invalid_time_token' => __( 'Submission timing token was missing or invalid', 'hard-guard-security' ),
			'submitted_too_fast'            => __( 'Submission was sent too quickly', 'hard-guard-security' ),
			'javascript_token_missing'       => __( 'JavaScript confirmation token was missing', 'hard-guard-security' ),
			'too_many_links'                 => __( 'Too many links', 'hard-guard-security' ),
			'blocked_pattern'                => __( 'Blocked phrase pattern matched', 'hard-guard-security' ),
			'blocked_email_domain'           => __( 'Blocked email domain', 'hard-guard-security' ),
			'disposable_email_domain'        => __( 'Disposable email domain', 'hard-guard-security' ),
			'rate_limit'                     => __( 'Rate limit exceeded', 'hard-guard-security' ),
			'local_reputation'               => __( 'Local reputation score', 'hard-guard-security' ),
			'country_risk'                   => __( 'Country risk score', 'hard-guard-security' ),
			'country_blocked'                => __( 'Country is blocked', 'hard-guard-security' ),
			'country_not_allowed'            => __( 'Country is not on the allowlist', 'hard-guard-security' ),
			'language_not_allowed'           => __( 'Detected language is not allowed', 'hard-guard-security' ),
			'language_unknown'               => __( 'Submission language could not be determined', 'hard-guard-security' ),
			'payload_too_large'              => __( 'Submission payload was too large', 'hard-guard-security' ),
			'approved_commenter'             => __( 'Previously approved commenter', 'hard-guard-security' ),
			'trusted_email'                  => __( 'Trusted email address', 'hard-guard-security' ),
			'trusted_email_domain'           => __( 'Trusted email domain', 'hard-guard-security' ),
			'ip_whitelisted'                 => __( 'IP address is whitelisted', 'hard-guard-security' ),
		);
		return $labels[ $reason ] ?? $reason;
	}
}
