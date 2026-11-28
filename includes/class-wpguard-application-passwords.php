<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Policy, visibility, audit logging and central revocation for WordPress
 * Application Passwords. Plaintext application passwords are never stored or
 * written to Hard Guard Security logs.
 */
final class WPGUARD_Application_Passwords {
	private static ?self $instance = null;
	private const NOTICE_PREFIX = 'wpguard_app_password_notice_';
	private const USER_META_KEY = '_application_passwords';
	private const USER_META_LAST_IPS = 'wpguard_app_password_last_ips';

	/** @var array<string,string> */
	private array $delete_reasons = array();

	public static function instance(): self {
		if ( null === self::$instance ) {
			self::$instance = new self();
		}
		return self::$instance;
	}

	private function __construct() {}

	public function hooks(): void {
		add_filter( 'wp_is_application_passwords_available', array( $this, 'filter_globally_available' ), 20, 1 );
		add_action( 'wp_authenticate_application_password_errors', array( $this, 'enforce_twofa_policy' ), PHP_INT_MAX, 2 );
		add_filter( 'wp_is_application_passwords_available_for_user', array( $this, 'filter_available_for_user' ), PHP_INT_MAX, 2 );
		add_action( 'wp_create_application_password', array( $this, 'created' ), 10, 4 );
		add_action( 'wp_update_application_password', array( $this, 'updated' ), 10, 3 );
		add_action( 'wp_delete_application_password', array( $this, 'deleted' ), 10, 2 );
		add_action( 'application_password_did_authenticate', array( $this, 'authenticated' ), 10, 2 );
		add_action( 'application_password_failed_authentication', array( $this, 'authentication_failed' ), 10, 1 );
		add_action( 'wpguard_daily_cleanup', array( $this, 'cleanup_inactive' ), 20 );

		if ( is_admin() ) {
			add_action( 'admin_post_wpguard_save_application_passwords', array( $this, 'save_settings' ) );
			add_action( 'admin_post_wpguard_revoke_application_password', array( $this, 'revoke_one' ) );
			add_action( 'admin_post_wpguard_revoke_all_application_passwords', array( $this, 'revoke_all' ) );
		}
	}

	/**
	 * Keep the core HTTPS/local-environment check intact unless Hard Guard Security is set
	 * to disable Application Passwords globally.
	 */
	public function filter_globally_available( bool $available ): bool {
		if ( 'disable_all' === (string) WPGUARD_Settings::get( 'app_passwords_policy' ) ) {
			return false;
		}
		return $available;
	}

	public function enforce_twofa_policy( WP_Error $errors, WP_User $user ): void {
		if ( WPGUARD_Two_Factor::protects_user( $user ) ) { $errors->add( 'wpguard_2fa_application_password', __( 'Application Passwords are disabled for accounts protected by 2FA.', 'hard-guard-security' ) ); }
	}

	/** @param WP_User $user */
	public function filter_available_for_user( bool $available, $user ): bool {
		if ( ! $available || ! $user instanceof WP_User || WPGUARD_Two_Factor::protects_user( $user ) ) {
			return false;
		}

		$policy = (string) WPGUARD_Settings::get( 'app_passwords_policy' );
		if ( 'disable_all' === $policy ) {
			return false;
		}
		if ( 'allow_all' === $policy || '' === $policy ) {
			return true;
		}

		$selected = self::selected_roles();
		$roles    = self::user_roles( $user );
		$matches  = ! empty( array_intersect( $selected, $roles ) );

		if ( 'allow_selected_roles' === $policy ) {
			return $matches;
		}
		if ( 'deny_selected_roles' === $policy ) {
			return ! $matches;
		}

		return $available;
	}

	/** @return string[] */
	private static function selected_roles(): array {
		$roles = WPGUARD_Settings::get( 'app_passwords_roles' );
		$roles = is_array( $roles ) ? $roles : array();
		$out   = array();
		foreach ( $roles as $role ) {
			$key = sanitize_key( (string) $role );
			if ( '' !== $key ) {
				$out[ $key ] = $key;
			}
		}
		return array_values( $out );
	}

	/** @param WP_User $user
	 *  @return string[]
	 */
	private static function user_roles( $user ): array {
		$roles = is_array( $user->roles ?? null ) ? array_map( 'sanitize_key', $user->roles ) : array();
		if ( function_exists( 'is_multisite' ) && is_multisite() && function_exists( 'is_super_admin' ) && is_super_admin( (int) $user->ID ) ) {
			$roles[] = 'administrator';
		}
		return array_values( array_unique( array_filter( $roles ) ) );
	}

	/**
	 * @param int                 $user_id
	 * @param array<string,mixed> $item
	 * @param string              $new_password Intentionally ignored.
	 * @param array<string,mixed> $args
	 */
	public function created( int $user_id, array $item, string $new_password, array $args ): void { // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter.FoundAfterLastUsed
		$user = get_userdata( $user_id );
		if ( ! $user instanceof WP_User ) {
			return;
		}

		WPGUARD_Logger::log(
			'app_password_created',
			WPGUARD_IP::client_ip(),
			(string) $user->user_login,
			__( 'An Application Password was created.', 'hard-guard-security' ),
			self::safe_context( $user, $item )
		);
	}

	/**
	 * @param int                 $user_id
	 * @param array<string,mixed> $item
	 * @param array<string,mixed> $update
	 */
	public function updated( int $user_id, array $item, array $update ): void {
		$user = get_userdata( $user_id );
		if ( ! $user instanceof WP_User ) {
			return;
		}
		$context = self::safe_context( $user, $item );
		$context['updated_fields'] = array_values( array_intersect( array_keys( $update ), array( 'name', 'app_id' ) ) );
		WPGUARD_Logger::log( 'app_password_updated', WPGUARD_IP::client_ip(), (string) $user->user_login, __( 'An Application Password was updated.', 'hard-guard-security' ), $context, false );
	}

	/** @param int $user_id
	 *  @param array<string,mixed> $item
	 */
	public function deleted( int $user_id, array $item ): void {
		$user = get_userdata( $user_id );
		if ( ! $user instanceof WP_User ) {
			return;
		}
		$key = self::delete_key( $user_id, (string) ( $item['uuid'] ?? '' ) );
		$context = self::safe_context( $user, $item );
		$ip_map = self::last_ip_map( $user_id );
		if ( isset( $ip_map[ (string) ( $item['uuid'] ?? '' ) ] ) ) {
			unset( $ip_map[ (string) ( $item['uuid'] ?? '' ) ] );
			if ( empty( $ip_map ) ) {
				delete_user_meta( $user_id, self::USER_META_LAST_IPS );
			} else {
				update_user_meta( $user_id, self::USER_META_LAST_IPS, $ip_map );
			}
		}
		$context['reason'] = $this->delete_reasons[ $key ] ?? 'manual_or_external';
		unset( $this->delete_reasons[ $key ] );
		WPGUARD_Logger::log( 'app_password_deleted', WPGUARD_IP::client_ip(), (string) $user->user_login, __( 'An Application Password was revoked.', 'hard-guard-security' ), $context );
	}

	/** @param WP_User $user
	 *  @param array<string,mixed> $item
	 */
	public function authenticated( $user, array $item ): void {
		if ( ! $user instanceof WP_User ) {
			return;
		}

		$ip        = WPGUARD_IP::client_ip();
		$last_used = isset( $item['last_used'] ) ? (int) $item['last_used'] : 0;
		$uuid      = sanitize_text_field( (string) ( $item['uuid'] ?? '' ) );
		$ip_map    = self::last_ip_map( (int) $user->ID );
		$previous  = isset( $ip_map[ $uuid ]['ip'] ) ? sanitize_text_field( (string) $ip_map[ $uuid ]['ip'] ) : '';
		$context   = self::safe_context( $user, $item );
		$context['previous_ip'] = $previous;

		if ( '' !== $uuid && '' !== $ip ) {
			$ip_map[ $uuid ] = array( 'ip' => $ip, 'time' => time() );
			update_user_meta( (int) $user->ID, self::USER_META_LAST_IPS, $ip_map );
		}

		if ( $last_used <= 0 ) {
			WPGUARD_Logger::log( 'app_password_first_use', $ip, (string) $user->user_login, __( 'An Application Password was used for the first time.', 'hard-guard-security' ), $context );
			return;
		}

		if ( '' !== $ip && '' !== $previous && ! hash_equals( $previous, $ip ) ) {
			WPGUARD_Logger::log( 'app_password_new_ip', $ip, (string) $user->user_login, __( 'An Application Password was used from a different resolved client IP address.', 'hard-guard-security' ), $context );
			return;
		}

		WPGUARD_Logger::log( 'app_password_used', $ip, (string) $user->user_login, __( 'An Application Password authenticated successfully.', 'hard-guard-security' ), $context, false );
	}

	/** @param WP_Error $error */
	public function authentication_failed( $error ): void {
		if ( ! $error instanceof WP_Error ) {
			return;
		}
		$username = isset( $_SERVER['PHP_AUTH_USER'] ) ? sanitize_user( wp_unslash( (string) $_SERVER['PHP_AUTH_USER'] ) ) : '';
		$codes    = array_map( 'sanitize_key', $error->get_error_codes() );
		WPGUARD_Logger::log(
			'app_password_failed',
			WPGUARD_IP::client_ip(),
			$username,
			__( 'Application Password authentication failed.', 'hard-guard-security' ),
			array( 'error_codes' => array_slice( $codes, 0, 10 ) )
		);
	}

	/** @return array<string,array<string,mixed>> */
	private static function last_ip_map( int $user_id ): array {
		$value = get_user_meta( $user_id, self::USER_META_LAST_IPS, true );
		return is_array( $value ) ? $value : array();
	}

	/**
	 * @param WP_User             $user
	 * @param array<string,mixed> $item
	 * @return array<string,mixed>
	 */
	private static function safe_context( $user, array $item ): array {
		return array(
			'user_id'          => (int) $user->ID,
			'roles'            => self::user_roles( $user ),
			'application_name' => sanitize_text_field( (string) ( $item['name'] ?? '' ) ),
			'uuid'             => sanitize_text_field( (string) ( $item['uuid'] ?? '' ) ),
			'app_id'           => sanitize_text_field( (string) ( $item['app_id'] ?? '' ) ),
			'created'          => isset( $item['created'] ) ? (int) $item['created'] : 0,
			'last_used'        => isset( $item['last_used'] ) ? (int) $item['last_used'] : 0,
		);
	}

	public function admin_page(): void {
		$this->guard();
		$settings = WPGUARD_Settings::get_all();
		$roles    = function_exists( 'wp_roles' ) ? wp_roles()->roles : array();
		$filter   = isset( $_GET['credential_status'] ) ? sanitize_key( wp_unslash( $_GET['credential_status'] ) ) : 'all'; // phpcs:ignore WordPress.Security.NonceVerification.Recommended
		if ( ! in_array( $filter, array( 'all', 'never', 'inactive_30', 'inactive_90', 'inactive_180' ), true ) ) {
			$filter = 'all';
		}
		$data = $this->credential_rows( $filter );
		?>
		<div class="wrap wpguard-wrap">
			<h1><?php esc_html_e( 'Application Passwords', 'hard-guard-security' ); ?></h1>
			<?php $this->notice(); ?>
			<div class="wpguard-panel">
				<p><strong><?php esc_html_e( 'Application Passwords are revocable credentials for REST API, XML-RPC, mobile applications, scripts, and other integrations.', 'hard-guard-security' ); ?></strong></p>
				<p><?php esc_html_e( 'They do not use the interactive wp-login.php form, so login-page Turnstile and interactive 2FA are not displayed. Create credentials only for trusted integrations and preferably for a user with the minimum required role.', 'hard-guard-security' ); ?></p>
				<p><a class="button button-secondary" href="<?php echo esc_url( admin_url( 'profile.php' ) ); ?>"><?php esc_html_e( 'Open my WordPress profile to create a credential', 'hard-guard-security' ); ?></a></p>
				<?php if ( function_exists( 'wp_is_application_passwords_supported' ) && ! wp_is_application_passwords_supported() ) : ?>
					<p class="notice notice-warning inline"><strong><?php esc_html_e( 'WordPress reports that Application Passwords are not supported in the current environment. They normally require HTTPS or a local development environment.', 'hard-guard-security' ); ?></strong></p>
				<?php endif; ?>
			</div>

			<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
				<input type="hidden" name="action" value="wpguard_save_application_passwords">
				<?php wp_nonce_field( 'wpguard_save_application_passwords' ); ?>
				<div class="wpguard-panel">
					<h2><?php esc_html_e( 'Availability policy', 'hard-guard-security' ); ?></h2>
					<label><strong><?php esc_html_e( 'Policy', 'hard-guard-security' ); ?></strong>
						<select name="app_passwords_policy">
							<option value="allow_all" <?php selected( $settings['app_passwords_policy'], 'allow_all' ); ?>><?php esc_html_e( 'Allow for all eligible users (default)', 'hard-guard-security' ); ?></option>
							<option value="allow_selected_roles" <?php selected( $settings['app_passwords_policy'], 'allow_selected_roles' ); ?>><?php esc_html_e( 'Allow only selected roles', 'hard-guard-security' ); ?></option>
							<option value="deny_selected_roles" <?php selected( $settings['app_passwords_policy'], 'deny_selected_roles' ); ?>><?php esc_html_e( 'Disable for selected roles', 'hard-guard-security' ); ?></option>
							<option value="disable_all" <?php selected( $settings['app_passwords_policy'], 'disable_all' ); ?>><?php esc_html_e( 'Disable for everyone', 'hard-guard-security' ); ?></option>
						</select>
					</label>
					<p class="description"><?php esc_html_e( 'Changing the policy immediately affects authentication. Existing credentials remain stored until revoked, but credentials blocked by policy cannot authenticate.', 'hard-guard-security' ); ?></p>
					<h3><?php esc_html_e( 'Selected roles', 'hard-guard-security' ); ?></h3>
					<div class="wpguard-grid">
					<?php foreach ( $roles as $role_key => $role_data ) : ?>
						<label><input type="checkbox" name="app_passwords_roles[]" value="<?php echo esc_attr( (string) $role_key ); ?>" <?php checked( in_array( (string) $role_key, self::selected_roles(), true ) ); ?>> <?php echo esc_html( translate_user_role( (string) ( $role_data['name'] ?? $role_key ) ) ); ?> <code><?php echo esc_html( (string) $role_key ); ?></code></label>
					<?php endforeach; ?>
					</div>
				</div>

				<div class="wpguard-panel">
					<h2><?php esc_html_e( 'Security alerts and lifecycle', 'hard-guard-security' ); ?></h2>
					<?php $this->checkbox( 'notify_app_password_created', __( 'Notify when an Application Password is created', 'hard-guard-security' ), $settings ); ?>
					<?php $this->checkbox( 'notify_app_password_deleted', __( 'Notify when an Application Password is revoked', 'hard-guard-security' ), $settings ); ?>
					<?php $this->checkbox( 'notify_app_password_first_use', __( 'Notify when a credential is used for the first time', 'hard-guard-security' ), $settings ); ?>
					<?php $this->checkbox( 'notify_app_password_new_ip', __( 'Notify when a credential is used from a different Hard Guard Security-resolved client IP address', 'hard-guard-security' ), $settings ); ?>
					<?php $this->checkbox( 'notify_app_password_failed', __( 'Notify on failed Application Password authentication (can create many emails)', 'hard-guard-security' ), $settings ); ?>
					<label><strong><?php esc_html_e( 'Automatically revoke inactive credentials', 'hard-guard-security' ); ?></strong>
						<select name="app_passwords_auto_revoke_days">
							<option value="0" <?php selected( (int) $settings['app_passwords_auto_revoke_days'], 0 ); ?>><?php esc_html_e( 'Disabled', 'hard-guard-security' ); ?></option>
							<option value="90" <?php selected( (int) $settings['app_passwords_auto_revoke_days'], 90 ); ?>><?php esc_html_e( 'After 90 days', 'hard-guard-security' ); ?></option>
							<option value="180" <?php selected( (int) $settings['app_passwords_auto_revoke_days'], 180 ); ?>><?php esc_html_e( 'After 180 days', 'hard-guard-security' ); ?></option>
							<option value="365" <?php selected( (int) $settings['app_passwords_auto_revoke_days'], 365 ); ?>><?php esc_html_e( 'After 365 days', 'hard-guard-security' ); ?></option>
						</select>
					</label>
					<p class="description"><?php esc_html_e( 'For never-used credentials, inactivity is counted from creation. For used credentials, it is counted from the last-use timestamp maintained by WordPress. Automatic revocation is disabled by default.', 'hard-guard-security' ); ?></p>
					<?php if ( empty( $settings['notifications_enabled'] ) ) : ?><p class="notice notice-info inline"><?php esc_html_e( 'The alert choices are saved, but email delivery remains inactive until Email notifications are enabled in Hard Guard Security → Settings.', 'hard-guard-security' ); ?></p><?php endif; ?>
				</div>
				<p class="description"><?php esc_html_e( 'Application Passwords are blocked for accounts protected by 2FA, regardless of this policy.', 'hard-guard-security' ); ?></p><label><?php esc_html_e( 'Current WordPress password', 'hard-guard-security' ); ?><input type="password" name="current_password" autocomplete="current-password" required></label>
				<?php submit_button( __( 'Save Application Password policy', 'hard-guard-security' ) ); ?>
			</form>

			<div class="wpguard-panel">
				<h2><?php esc_html_e( 'Credential inventory', 'hard-guard-security' ); ?></h2>
				<div class="wpguard-cards">
					<div class="wpguard-card"><strong><?php echo esc_html( (string) $data['total_credentials'] ); ?></strong><span><?php esc_html_e( 'active credentials loaded', 'hard-guard-security' ); ?></span></div>
					<div class="wpguard-card"><strong><?php echo esc_html( (string) $data['users_count'] ); ?></strong><span><?php esc_html_e( 'users with credentials', 'hard-guard-security' ); ?></span></div>
					<div class="wpguard-card"><strong><?php echo esc_html( (string) $data['never_used'] ); ?></strong><span><?php esc_html_e( 'never used', 'hard-guard-security' ); ?></span></div>
					<div class="wpguard-card"><strong><?php echo esc_html( (string) $data['inactive_180'] ); ?></strong><span><?php esc_html_e( 'inactive 180+ days', 'hard-guard-security' ); ?></span></div>
				</div>
				<form method="get" class="wpguard-inline-form">
					<input type="hidden" name="page" value="wpguard-application-passwords">
					<label><?php esc_html_e( 'Show', 'hard-guard-security' ); ?> <select name="credential_status">
						<option value="all" <?php selected( $filter, 'all' ); ?>><?php esc_html_e( 'All credentials', 'hard-guard-security' ); ?></option>
						<option value="never" <?php selected( $filter, 'never' ); ?>><?php esc_html_e( 'Never used', 'hard-guard-security' ); ?></option>
						<option value="inactive_30" <?php selected( $filter, 'inactive_30' ); ?>><?php esc_html_e( 'Inactive 30+ days', 'hard-guard-security' ); ?></option>
						<option value="inactive_90" <?php selected( $filter, 'inactive_90' ); ?>><?php esc_html_e( 'Inactive 90+ days', 'hard-guard-security' ); ?></option>
						<option value="inactive_180" <?php selected( $filter, 'inactive_180' ); ?>><?php esc_html_e( 'Inactive 180+ days', 'hard-guard-security' ); ?></option>
					</select></label>
					<?php submit_button( __( 'Filter', 'hard-guard-security' ), 'secondary', 'submit', false ); ?>
				</form>
				<?php if ( ! empty( $data['truncated'] ) ) : ?><p class="notice notice-warning inline"><?php esc_html_e( 'The inventory is limited to the first 200 users with Application Password metadata. Revoke obsolete credentials regularly on very large networks.', 'hard-guard-security' ); ?></p><?php endif; ?>
				<?php $this->render_rows( $data['rows'] ); ?>
			</div>
		</div>
		<?php
	}

	/** @return array<string,mixed> */
	private function credential_rows( string $filter ): array {
		if ( ! class_exists( 'WP_Application_Passwords' ) || ! class_exists( 'WP_User_Query' ) ) {
			return array( 'rows' => array(), 'total_credentials' => 0, 'users_count' => 0, 'never_used' => 0, 'inactive_180' => 0, 'truncated' => false );
		}

		$query = new WP_User_Query(
			array(
				'blog_id'      => get_current_blog_id(),
				'fields'       => 'all',
				'meta_key'     => self::USER_META_KEY, // phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_key -- Core Application Passwords are discoverable only through this usermeta key; the inventory is capped at 200 users.
				'meta_compare' => 'EXISTS',
				'number'       => 200,
				'orderby'      => 'ID',
				'order'        => 'ASC',
				'count_total'  => true,
			)
		);
		$users = $query->get_results();
		$now   = time();
		$rows  = array();
		$total = 0;
		$never = 0;
		$old180 = 0;
		$users_with_credentials = 0;

		foreach ( $users as $user ) {
			if ( ! $user instanceof WP_User ) {
				continue;
			}
			$passwords = WP_Application_Passwords::get_user_application_passwords( (int) $user->ID );
			$resolved_ips = self::last_ip_map( (int) $user->ID );
			if ( empty( $passwords ) ) {
				continue;
			}
			++$users_with_credentials;
			foreach ( $passwords as $item ) {
				if ( ! is_array( $item ) ) {
					continue;
				}
				++$total;
				$last_used = isset( $item['last_used'] ) ? (int) $item['last_used'] : 0;
				$created   = isset( $item['created'] ) ? (int) $item['created'] : 0;
				$reference = $last_used > 0 ? $last_used : $created;
				if ( $last_used <= 0 ) {
					++$never;
				}
				if ( $reference > 0 && $reference <= $now - ( 180 * DAY_IN_SECONDS ) ) {
					++$old180;
				}
				if ( ! self::matches_filter( $filter, $last_used, $reference, $now ) ) {
					continue;
				}
				$rows[] = array(
					'user'       => $user,
					'item'       => $item,
					'allowed'    => function_exists( 'wp_is_application_passwords_available_for_user' ) ? wp_is_application_passwords_available_for_user( $user ) : true,
					'reference'  => $reference,
					'resolved_ip'  => isset( $resolved_ips[ (string) ( $item['uuid'] ?? '' ) ]['ip'] ) ? sanitize_text_field( (string) $resolved_ips[ (string) ( $item['uuid'] ?? '' ) ]['ip'] ) : '',
				);
			}
		}

		usort(
			$rows,
			static function ( array $a, array $b ): int {
				return (int) $b['reference'] <=> (int) $a['reference'];
			}
		);

		return array(
			'rows'              => $rows,
			'total_credentials' => $total,
			'users_count'       => $users_with_credentials,
			'never_used'        => $never,
			'inactive_180'      => $old180,
			'truncated'         => method_exists( $query, 'get_total' ) && (int) $query->get_total() > count( $users ),
		);
	}

	private static function matches_filter( string $filter, int $last_used, int $reference, int $now ): bool {
		if ( 'all' === $filter ) {
			return true;
		}
		if ( 'never' === $filter ) {
			return $last_used <= 0;
		}
		$days = array( 'inactive_30' => 30, 'inactive_90' => 90, 'inactive_180' => 180 );
		return isset( $days[ $filter ] ) && $reference > 0 && $reference <= $now - ( $days[ $filter ] * DAY_IN_SECONDS );
	}

	/** @param array<int,array<string,mixed>> $rows */
	private function render_rows( array $rows ): void {
		if ( empty( $rows ) ) {
			echo '<p><strong>' . esc_html__( 'No Application Passwords match the selected filter.', 'hard-guard-security' ) . '</strong></p>';
			return;
		}
		$seen_users = array();
		?>
		<div class="wpguard-table-scroll"><table class="widefat striped">
			<thead><tr><th><?php esc_html_e( 'User', 'hard-guard-security' ); ?></th><th><?php esc_html_e( 'Application', 'hard-guard-security' ); ?></th><th><?php esc_html_e( 'Created', 'hard-guard-security' ); ?></th><th><?php esc_html_e( 'Last used', 'hard-guard-security' ); ?></th><th><?php esc_html_e( 'Last IP', 'hard-guard-security' ); ?></th><th><?php esc_html_e( 'Policy', 'hard-guard-security' ); ?></th><th><?php esc_html_e( 'Actions', 'hard-guard-security' ); ?></th></tr></thead>
			<tbody>
			<?php foreach ( $rows as $row ) :
				$user = $row['user'];
				$item = $row['item'];
				$created = ! empty( $item['created'] ) ? wp_date( 'Y-m-d H:i', (int) $item['created'] ) : '—';
				$last_used = ! empty( $item['last_used'] ) ? wp_date( 'Y-m-d H:i', (int) $item['last_used'] ) : __( 'Never', 'hard-guard-security' );
				$can_edit = current_user_can( 'edit_user', (int) $user->ID );
			?>
			<tr>
				<td><strong><?php echo esc_html( (string) $user->user_login ); ?></strong><br><span class="description"><?php echo esc_html( (string) $user->user_email ); ?></span><br><code><?php echo esc_html( implode( ', ', self::user_roles( $user ) ) ); ?></code>
				<?php if ( $can_edit ) : $edit_link = get_edit_user_link( (int) $user->ID ); ?>
					<?php if ( $edit_link ) : ?><br><a href="<?php echo esc_url( $edit_link ); ?>"><?php esc_html_e( 'Open user profile', 'hard-guard-security' ); ?></a><?php endif; ?>
				<?php endif; ?>
				<?php if ( $can_edit && empty( $seen_users[ (int) $user->ID ] ) ) : $seen_users[ (int) $user->ID ] = true; ?>
					<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" class="wpguard-application-password-revoke-all" data-wpguard-confirm="<?php echo esc_attr( __( 'Revoke every Application Password for this user? All connected integrations will immediately stop authenticating.', 'hard-guard-security' ) ); ?>">
						<input type="hidden" name="action" value="wpguard_revoke_all_application_passwords"><input type="hidden" name="user_id" value="<?php echo esc_attr( (string) $user->ID ); ?>">
						<?php wp_nonce_field( 'wpguard_revoke_all_application_passwords_' . (int) $user->ID ); ?>
						<button type="submit" class="button-link-delete"><?php esc_html_e( 'Revoke all for user', 'hard-guard-security' ); ?></button>
					</form>
				<?php endif; ?>
				</td>
				<td><strong><?php echo esc_html( (string) ( $item['name'] ?? '' ) ); ?></strong><br><code class="wpguard-break-all"><?php echo esc_html( (string) ( $item['uuid'] ?? '' ) ); ?></code></td>
				<td><?php echo esc_html( $created ); ?></td>
				<td><?php echo esc_html( $last_used ); ?></td>
				<td><code><?php echo esc_html( ! empty( $row['resolved_ip'] ) ? (string) $row['resolved_ip'] : '—' ); ?></code></td>
				<td><?php if ( ! empty( $row['allowed'] ) ) : ?><span class="wpguard-status-badge wpguard-status-good"><?php esc_html_e( 'Allowed', 'hard-guard-security' ); ?></span><?php else : ?><span class="wpguard-status-badge wpguard-status-warning"><?php esc_html_e( 'Blocked', 'hard-guard-security' ); ?></span><?php endif; ?></td>
				<td>
				<?php if ( $can_edit ) : ?>
					<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" data-wpguard-confirm="<?php echo esc_attr( __( 'Revoke this Application Password? The integration using it will immediately stop authenticating.', 'hard-guard-security' ) ); ?>">
						<input type="hidden" name="action" value="wpguard_revoke_application_password"><input type="hidden" name="user_id" value="<?php echo esc_attr( (string) $user->ID ); ?>"><input type="hidden" name="uuid" value="<?php echo esc_attr( (string) ( $item['uuid'] ?? '' ) ); ?>">
						<?php wp_nonce_field( 'wpguard_revoke_application_password_' . (int) $user->ID . '_' . (string) ( $item['uuid'] ?? '' ) ); ?>
						<button type="submit" class="button button-small"><?php esc_html_e( 'Revoke', 'hard-guard-security' ); ?></button>
					</form>
				<?php else : ?><span class="description"><?php esc_html_e( 'Insufficient permission', 'hard-guard-security' ); ?></span><?php endif; ?>
				</td>
			</tr>
			<?php endforeach; ?>
			</tbody>
		</table></div>
		<?php
	}

	public function save_settings(): void {
		$this->guard_post( 'wpguard_save_application_passwords' );
		WPGUARD_Auth_Guard::require_password();
		$old = WPGUARD_Settings::get_all();
		$new = self::sanitize_settings( $_POST, $old, false ); // phpcs:ignore WordPress.Security.NonceVerification.Missing
		WPGUARD_Settings::update( $new );
		WPGUARD_Logger::log( 'app_password_policy_saved', WPGUARD_IP::client_ip(), (string) wp_get_current_user()->user_login, __( 'Application Password policy was saved.', 'hard-guard-security' ), array( 'policy' => $new['app_passwords_policy'], 'roles' => $new['app_passwords_roles'] ), false );
		$this->set_notice( 'success', __( 'Application Password policy saved.', 'hard-guard-security' ) );
		wp_safe_redirect( admin_url( 'admin.php?page=wpguard-application-passwords' ) );
		exit;
	}

	public function revoke_one(): void {
		WPGUARD_Auth_Guard::require_post();
		$this->guard();
		$user_id = isset( $_POST['user_id'] ) ? absint( $_POST['user_id'] ) : 0;
		$uuid    = isset( $_POST['uuid'] ) ? sanitize_text_field( wp_unslash( $_POST['uuid'] ) ) : '';
		check_admin_referer( 'wpguard_revoke_application_password_' . $user_id . '_' . $uuid );
		if ( $user_id <= 0 || '' === $uuid || ! current_user_can( 'edit_user', $user_id ) || ! class_exists( 'WP_Application_Passwords' ) ) {
			wp_die( esc_html__( 'You are not allowed to revoke this credential.', 'hard-guard-security' ) );
		}
		$this->delete_reasons[ self::delete_key( $user_id, $uuid ) ] = 'central_inventory';
		$result = WP_Application_Passwords::delete_application_password( $user_id, $uuid );
		if ( is_wp_error( $result ) ) {
			$this->set_notice( 'error', $result->get_error_message() );
		} else {
			$this->set_notice( 'success', __( 'Application Password revoked.', 'hard-guard-security' ) );
		}
		wp_safe_redirect( admin_url( 'admin.php?page=wpguard-application-passwords' ) );
		exit;
	}

	public function revoke_all(): void {
		WPGUARD_Auth_Guard::require_post();
		$this->guard();
		$user_id = isset( $_POST['user_id'] ) ? absint( $_POST['user_id'] ) : 0;
		check_admin_referer( 'wpguard_revoke_all_application_passwords_' . $user_id );
		if ( $user_id <= 0 || ! current_user_can( 'edit_user', $user_id ) || ! class_exists( 'WP_Application_Passwords' ) ) {
			wp_die( esc_html__( 'You are not allowed to revoke these credentials.', 'hard-guard-security' ) );
		}
		$passwords = WP_Application_Passwords::get_user_application_passwords( $user_id );
		foreach ( $passwords as $item ) {
			if ( is_array( $item ) && ! empty( $item['uuid'] ) ) {
				$this->delete_reasons[ self::delete_key( $user_id, (string) $item['uuid'] ) ] = 'central_inventory_all';
			}
		}
		$result = WP_Application_Passwords::delete_all_application_passwords( $user_id );
		if ( is_wp_error( $result ) ) {
			$this->set_notice( 'error', $result->get_error_message() );
		} else {
			$this->set_notice( 'success', __( 'All Application Passwords for the selected user were revoked.', 'hard-guard-security' ) );
		}
		wp_safe_redirect( admin_url( 'admin.php?page=wpguard-application-passwords' ) );
		exit;
	}

	public function cleanup_inactive(): void {
		$days = (int) WPGUARD_Settings::get( 'app_passwords_auto_revoke_days' );
		if ( ! in_array( $days, array( 90, 180, 365 ), true ) || ! class_exists( 'WP_Application_Passwords' ) || ! class_exists( 'WP_User_Query' ) ) {
			return;
		}

		$cutoff     = time() - ( $days * DAY_IN_SECONDS );
		$paged      = 1;
		$candidates = array();
		do {
			$query = new WP_User_Query(
				array(
					'fields'       => 'ids',
					'meta_key'     => self::USER_META_KEY, // phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_key -- Scheduled cleanup is paginated in batches of 100 and requires the core Application Passwords usermeta key.
					'meta_compare' => 'EXISTS',
					'number'       => 100,
					'paged'        => $paged,
					'orderby'      => 'ID',
					'order'        => 'ASC',
					'count_total'  => false,
				)
			);
			$user_ids = $query->get_results();
			foreach ( $user_ids as $user_id ) {
				$passwords = WP_Application_Passwords::get_user_application_passwords( (int) $user_id );
				foreach ( $passwords as $item ) {
					if ( ! is_array( $item ) || empty( $item['uuid'] ) ) {
						continue;
					}
					$last_used = isset( $item['last_used'] ) ? (int) $item['last_used'] : 0;
					$created   = isset( $item['created'] ) ? (int) $item['created'] : 0;
					$reference = $last_used > 0 ? $last_used : $created;
					if ( $reference <= 0 || $reference > $cutoff ) {
						continue;
					}
					$candidates[] = array( 'user_id' => (int) $user_id, 'uuid' => (string) $item['uuid'] );
					if ( count( $candidates ) >= 500 ) {
						break 3;
					}
				}
			}
			++$paged;
		} while ( count( $user_ids ) === 100 && $paged <= 100 );

		/* Delete only after the paged scan, so removing user meta cannot shift the query and skip users. */
		$revoked = 0;
		foreach ( $candidates as $candidate ) {
			$user_id = (int) $candidate['user_id'];
			$uuid    = (string) $candidate['uuid'];
			$this->delete_reasons[ self::delete_key( $user_id, $uuid ) ] = 'automatic_inactivity_' . $days . '_days';
			$result = WP_Application_Passwords::delete_application_password( $user_id, $uuid );
			if ( true === $result ) {
				++$revoked;
			}
		}

		if ( $revoked > 0 ) {
			WPGUARD_Logger::log( 'app_password_auto_cleanup', '', '', __( 'Inactive Application Passwords were automatically revoked.', 'hard-guard-security' ), array( 'revoked' => $revoked, 'days' => $days ), false );
		}
	}

	/**
	 * Sanitizes Application Password fields for the dedicated form and JSON
	 * imports. Missing fields are preserved unless the dedicated form contains
	 * the policy key.
	 *
	 * @param array<string,mixed> $input
	 * @param array<string,mixed> $settings
	 * @return array<string,mixed>
	 */
	public static function sanitize_settings( array $input, array $settings, bool $import ): array {
		$has_section = array_key_exists( 'app_passwords_policy', $input );
		if ( ! $has_section && ! $import ) {
			return $settings;
		}

		$policies = array( 'allow_all', 'allow_selected_roles', 'deny_selected_roles', 'disable_all' );
		if ( $has_section || array_key_exists( 'app_passwords_policy', $input ) ) {
			$policy = sanitize_key( (string) ( $input['app_passwords_policy'] ?? 'allow_all' ) );
			$settings['app_passwords_policy'] = in_array( $policy, $policies, true ) ? $policy : 'allow_all';
		}

		if ( $has_section || array_key_exists( 'app_passwords_roles', $input ) ) {
			$available_roles = function_exists( 'wp_roles' ) ? array_keys( wp_roles()->roles ) : array();
			$submitted = isset( $input['app_passwords_roles'] ) && is_array( $input['app_passwords_roles'] ) ? $input['app_passwords_roles'] : array();
			$clean = array();
			foreach ( $submitted as $role ) {
				$key = sanitize_key( (string) $role );
				if ( '' !== $key && ( empty( $available_roles ) || in_array( $key, $available_roles, true ) ) ) {
					$clean[ $key ] = $key;
				}
			}
			$settings['app_passwords_roles'] = array_values( $clean );
		}

		$checkboxes = array( 'notify_app_password_created', 'notify_app_password_deleted', 'notify_app_password_first_use', 'notify_app_password_new_ip', 'notify_app_password_failed' );
		foreach ( $checkboxes as $key ) {
			if ( $has_section || array_key_exists( $key, $input ) ) {
				$settings[ $key ] = WPGUARD_Settings::bool( $input[ $key ] ?? 0 );
			}
		}

		if ( $has_section || array_key_exists( 'app_passwords_auto_revoke_days', $input ) ) {
			$days = absint( $input['app_passwords_auto_revoke_days'] ?? 0 );
			$settings['app_passwords_auto_revoke_days'] = in_array( $days, array( 0, 90, 180, 365 ), true ) ? $days : 0;
		}
		return $settings;
	}

	private function checkbox( string $name, string $label, array $settings ): void {
		echo '<label><input type="checkbox" name="' . esc_attr( $name ) . '" value="1" ' . checked( ! empty( $settings[ $name ] ), true, false ) . '> ' . esc_html( $label ) . '</label>';
	}

	private static function delete_key( int $user_id, string $uuid ): string {
		return $user_id . ':' . $uuid;
	}

	private function guard(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to manage Application Passwords.', 'hard-guard-security' ) );
		}
	}

	private function guard_post( string $nonce_action ): void {
		$this->guard();
		WPGUARD_Auth_Guard::require_post();
		check_admin_referer( $nonce_action );
	}

	private function set_notice( string $type, string $message ): void {
		set_transient( self::NOTICE_PREFIX . get_current_user_id(), array( 'type' => sanitize_key( $type ), 'message' => sanitize_text_field( $message ) ), 120 );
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
