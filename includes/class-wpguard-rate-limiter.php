<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter -- Lockout checks query the plugin's fixed table and require current uncached values.


final class WPGUARD_Rate_Limiter {
	public function hooks(): void {
		add_filter( 'authenticate', array( $this, 'pre_authenticate' ), 5, 3 );
		add_filter( 'authenticate', array( $this, 'count_failed_authentication' ), 98, 3 );
		add_filter( 'authenticate', array( $this, 'login_succeeded' ), PHP_INT_MAX, 3 );
		add_action( 'init', array( $this, 'block_locked_entry_request' ), -100 );
		add_action( 'login_init', array( $this, 'block_locked_login_page' ), -100 );
	}

	/** @param WP_User|WP_Error|null $user
	 *  @return WP_User|WP_Error|null
	 */
	public function pre_authenticate( $user, string $username, string $password ) {
		if ( $this->is_disabled() || ! WPGUARD_Settings::get( 'enabled' ) || is_wp_error( $user ) ) {
			return $user;
		}

		$ip = WPGUARD_IP::client_ip();
		if ( WPGUARD_IP::is_whitelisted( $ip ) ) {
			return $user;
		}
		if ( WPGUARD_IP::is_blacklisted( $ip ) ) {
			WPGUARD_Logger::log( 'blacklist_block', $ip, $username, __( 'Blocked by IP blacklist.', 'hard-guard-security' ) );
			return new WP_Error( 'wpguard_blacklisted', __( 'Login is not available from this network.', 'hard-guard-security' ) );
		}

		$row = $this->active_lock_for_credentials( $ip, $username );
		return $row ? $this->lockout_error( $row ) : $user;
	}

	/**
	 * Count a failed username/password check inside the authenticate pipeline.
	 * Doing this before wp-login.php renders the error means the threshold attempt
	 * itself receives the lockout message instead of waiting for the next request.
	 *
	 * @param WP_User|WP_Error|null $user
	 * @return WP_User|WP_Error|null
	 */
	public function count_failed_authentication( $user, string $username, string $password ) {
		if ( $this->is_disabled() || ! WPGUARD_Settings::get( 'enabled' ) || ! is_wp_error( $user ) ) {
			return $user;
		}

		$credential_errors = array( 'invalid_username', 'invalid_email', 'incorrect_password' );
		if ( ! array_intersect( $credential_errors, $user->get_error_codes() ) ) {
			return $user;
		}

		$ip = WPGUARD_IP::client_ip();
		if ( WPGUARD_IP::is_whitelisted( $ip ) ) {
			return $user;
		}

		$keys = $this->counter_keys( $ip, $username );
		$locked_row = null;
		$locked_scope = '';
		foreach ( $keys as $scope => $key ) {
			$result = $this->increment_counter( $key, $ip, $username );
			if ( ! empty( $result['locked'] ) && isset( $result['row'] ) ) {
				if ( ! $locked_row || strtotime( (string) $result['row']->locked_until . ' UTC' ) > strtotime( (string) $locked_row->locked_until . ' UTC' ) ) {
					$locked_row = $result['row'];
					$locked_scope = (string) $scope;
				}
			}
		}

		if ( $locked_row ) {
			$until = strtotime( (string) $locked_row->locked_until . ' UTC' );
			$minutes = false === $until ? 0 : max( 1, (int) ceil( ( $until - time() ) / MINUTE_IN_SECONDS ) );
			WPGUARD_Logger::log(
				'lockout',
				$ip,
				$username,
				__( 'Progressive login lockout started.', 'hard-guard-security' ),
				array(
					'minutes' => $minutes,
					'level'   => (int) $locked_row->lock_level,
					'scope'   => $locked_scope,
				)
			);
			return $this->lockout_error( $locked_row );
		}

		WPGUARD_Logger::log( 'login_failed', $ip, $username, __( 'Invalid login attempt.', 'hard-guard-security' ) );
		return $user;
	}

	/** @param WP_User|WP_Error|null $user
	 *  @return WP_User|WP_Error|null
	 */
	public function login_succeeded( $user, string $username, string $password ) {
		if ( $user instanceof WP_User ) {
			$this->record_success( $user, $username );
		}
		return $user;
	}

	public function record_success( WP_User $user, string $login_name ): void {
		$ip = WPGUARD_IP::client_ip();
		$this->delete_row( $this->key_hash_for_mode( (string) WPGUARD_Settings::get( 'key_mode' ), $ip, $login_name ) );
		if ( WPGUARD_Settings::get( 'ip_wide_protection' ) ) {
			$this->delete_row( $this->key_hash_for_mode( 'ip', $ip, $login_name ) );
		}
		WPGUARD_Logger::log( 'login_success', $ip, $user->user_login, __( 'Successful login.', 'hard-guard-security' ), array( 'user_id' => $user->ID, 'roles' => array_values( $user->roles ) ) );
	}

	/**
	 * Block a locked IP as soon as it requests the current login entry point.
	 *
	 * This early route-aware check is intentionally independent of the rewrite
	 * rule that serves the custom login page. It therefore follows the current
	 * login slug immediately after an administrator changes it and does not rely
	 * on a previously cached or flushed rewrite target.
	 */
	public function block_locked_entry_request(): void {
		$this->maybe_block_locked_login_request( false );
	}

	/**
	 * Fallback inside wp-login.php. This also covers unusual integrations that
	 * load the core login script without requesting a conventional login path.
	 */
	public function block_locked_login_page(): void {
		$this->maybe_block_locked_login_request( true );
	}

	private function maybe_block_locked_login_request( bool $known_login_context ): void {
		if ( $this->is_disabled() || ! WPGUARD_Settings::get( 'enabled' ) || ! WPGUARD_Settings::get( 'block_login_page_during_lockout' ) ) {
			return;
		}
		if ( function_exists( 'is_user_logged_in' ) && is_user_logged_in() ) {
			return;
		}
		if ( ! $known_login_context && ! $this->is_login_entry_request() ) {
			return;
		}

		// phpcs:disable WordPress.Security.NonceVerification.Recommended -- Read-only routing value on the public login request; no state is changed from this parameter.
		$action = isset( $_REQUEST['action'] ) && is_scalar( $_REQUEST['action'] )
			? sanitize_key( wp_unslash( (string) $_REQUEST['action'] ) )
			: 'login';
		// phpcs:enable WordPress.Security.NonceVerification.Recommended
		$allowed_actions = array( 'lostpassword', 'retrievepassword', 'resetpass', 'rp', 'register', 'logout', 'postpass', 'confirmaction' );
		if ( in_array( $action, $allowed_actions, true ) ) {
			return;
		}

		$ip = WPGUARD_IP::client_ip();
		if ( WPGUARD_IP::is_whitelisted( $ip ) ) {
			return;
		}
		$row = $this->active_lock_for_ip( $ip );
		if ( ! $row ) {
			return;
		}

		$until = strtotime( (string) $row->locked_until . ' UTC' );
		if ( false === $until || $until <= time() ) {
			return;
		}
		$remaining = max( 1, $until - time() );
		$minutes = max( 1, (int) ceil( $remaining / MINUTE_IN_SECONDS ) );
		$until_text = $this->format_until( $until );

		status_header( 429 );
		nocache_headers();
		if ( ! headers_sent() ) {
			header( 'Retry-After: ' . $remaining );
			header( 'Cache-Control: no-store, private' );
		}
		$message = sprintf(
			/* translators: 1: local date/time when login is available again, 2: remaining minutes. */
			__( 'Too many failed login attempts were detected from your IP address. The login form is blocked until %1$s (about %2$d minutes remaining).', 'hard-guard-security' ),
			$until_text,
			$minutes
		);
		$message .= '<br><br>' . esc_html__( 'Password reset remains available. If you are the site owner and need emergency access, use the documented WPGUARD_DISABLE_RATE_LIMITING constant in wp-config.php and remove it immediately after the problem is fixed.', 'hard-guard-security' );
		wp_die( wp_kses_post( $message ), esc_html__( 'Login temporarily blocked', 'hard-guard-security' ), array( 'response' => 429 ) );
	}

	/**
	 * Detect only the public entry points that should be hidden during an IP
	 * lockout. The current custom slug is read from settings on every request, so
	 * changing it cannot leave the lockout tied to the previous path.
	 */
	private function is_login_entry_request(): bool {
		$request_uri = isset( $_SERVER['REQUEST_URI'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '';
		$path = wp_parse_url( $request_uri, PHP_URL_PATH );
		if ( ! is_string( $path ) || '' === $path ) {
			return false;
		}

		$normalized = static function ( string $value ): string {
			$value = rawurldecode( $value );
			$value = '/' . trim( preg_replace( '#/+#', '/', $value ) ?: '/', '/' );
			return '/' === $value ? '/' : untrailingslashit( $value );
		};

		$request_path = $normalized( $path );
		if ( 'wp-login.php' === basename( $request_path ) ) {
			return true;
		}

		$admin_path = wp_parse_url( admin_url( '/' ), PHP_URL_PATH );
		if ( is_string( $admin_path ) ) {
			$admin_path = $normalized( $admin_path );
			if ( $request_path === $admin_path || $request_path === $admin_path . '/index.php' ) {
				return true;
			}
		}

		if ( ! WPGUARD_Settings::get( 'custom_login_enabled' ) ) {
			return false;
		}
		$slug = trim( (string) WPGUARD_Settings::get( 'login_slug' ), '/' );
		if ( '' === $slug ) {
			return false;
		}
		$home_path = wp_parse_url( home_url( '/' ), PHP_URL_PATH );
		$home_path = is_string( $home_path ) ? trim( $home_path, '/' ) : '';
		$custom_path = '/' . ltrim( ( '' !== $home_path ? $home_path . '/' : '' ) . $slug, '/' );
		return $request_path === $normalized( $custom_path );
	}

	/** @return array<string,string> */
	private function counter_keys( string $ip, string $username ): array {
		$mode = (string) WPGUARD_Settings::get( 'key_mode' );
		$keys = array( $mode => $this->key_hash_for_mode( $mode, $ip, $username ) );
		if ( WPGUARD_Settings::get( 'ip_wide_protection' ) && 'ip' !== $mode ) {
			$keys['ip'] = $this->key_hash_for_mode( 'ip', $ip, $username );
		}
		return array_unique( $keys );
	}

	/** @return array{locked:bool,row:object} */
	private function increment_counter( string $key, string $ip, string $username ): array {
		$mutex = $this->acquire_mutex( $key );
		try {
			$row = $this->get_row( $key );
			$now = time();
			$window_seconds = max( 1, (int) WPGUARD_Settings::get( 'window_minutes' ) ) * MINUTE_IN_SECONDS;
			$failures = 1;
			$level = $row ? (int) $row->lock_level : 0;
			if ( $row && ! empty( $row->last_attempt ) ) {
				$last_attempt = strtotime( $row->last_attempt . ' UTC' );
				if ( false !== $last_attempt && ( $now - $last_attempt ) > DAY_IN_SECONDS ) {
					$level = 0;
				}
			}
			$window_started = $now;
			if ( $row && ! empty( $row->window_started ) ) {
				$started = strtotime( $row->window_started . ' UTC' );
				if ( false !== $started && ( $now - $started ) <= $window_seconds ) {
					$failures = (int) $row->failures + 1;
					$window_started = $started;
				}
			}

			$locked_until = null;
			$locked = false;
			$max = max( 1, (int) WPGUARD_Settings::get( 'max_attempts' ) );
			if ( $failures >= $max ) {
				$steps = $this->lockout_steps();
				$minutes = $steps[ min( $level, count( $steps ) - 1 ) ];
				$locked_until = gmdate( 'Y-m-d H:i:s', $now + ( $minutes * MINUTE_IN_SECONDS ) );
				++$level;
				$failures = 0;
				$window_started = $now;
				$locked = true;
			}

			$this->save_row( $key, $ip, $username, $failures, $level, $window_started, $locked_until, $now );
			$saved = $this->get_row( $key );
			return array( 'locked' => $locked, 'row' => $saved ?: (object) array( 'locked_until' => $locked_until, 'lock_level' => $level ) );
		} finally {
			$this->release_mutex( $mutex );
		}
	}

	private function acquire_mutex( string $key ): string {
		global $wpdb;
		$name = 'wpguard_' . substr( $key, 0, 40 );
		$result = $wpdb->get_var( $wpdb->prepare( 'SELECT GET_LOCK(%s, 2)', $name ) );
		return 1 === (int) $result ? $name : '';
	}

	private function release_mutex( string $name ): void {
		if ( '' === $name ) {
			return;
		}
		global $wpdb;
		$wpdb->get_var( $wpdb->prepare( 'SELECT RELEASE_LOCK(%s)', $name ) );
	}

	private function key_hash_for_mode( string $mode, string $ip, string $username ): string {
		$username = strtolower( trim( $username ) );
		if ( 'ip' === $mode ) {
			$raw = 'ip|' . $ip;
		} elseif ( 'username' === $mode ) {
			$raw = 'username|' . $username;
		} else {
			$raw = 'combo|' . $ip . '|' . $username;
		}
		return hash_hmac( 'sha256', $raw, wp_salt( 'auth' ) );
	}

	/** @return object|null */
	private function active_lock_for_credentials( string $ip, string $username ) {
		$active = null;
		foreach ( $this->counter_keys( $ip, $username ) as $key ) {
			$row = $this->get_row( $key );
			if ( ! $this->row_is_locked( $row ) ) {
				continue;
			}
			if ( ! $active || strtotime( (string) $row->locked_until . ' UTC' ) > strtotime( (string) $active->locked_until . ' UTC' ) ) {
				$active = $row;
			}
		}
		return $active;
	}

	/** @return object|null */
	private function active_lock_for_ip( string $ip ) {
		global $wpdb;
		$table = WPGUARD_Activator::lockouts_table();
		$row = $wpdb->get_row( $wpdb->prepare( 'SELECT key_hash, ip, username, failures, lock_level, window_started, locked_until, last_attempt FROM %i WHERE ip = %s AND locked_until IS NOT NULL AND locked_until > UTC_TIMESTAMP() ORDER BY locked_until DESC LIMIT 1', $table, $ip ) );
		return $this->row_is_locked( $row ) ? $row : null;
	}

	/** @param object|null $row */
	private function row_is_locked( $row ): bool {
		if ( ! $row || empty( $row->locked_until ) ) {
			return false;
		}
		$until = strtotime( (string) $row->locked_until . ' UTC' );
		return false !== $until && $until > time();
	}

	/** @param object $row */
	private function lockout_error( $row ): WP_Error {
		$until = strtotime( (string) $row->locked_until . ' UTC' );
		$until = false === $until ? time() + MINUTE_IN_SECONDS : $until;
		$minutes = max( 1, (int) ceil( ( $until - time() ) / MINUTE_IN_SECONDS ) );
		return new WP_Error(
			'wpguard_locked',
			sprintf(
				/* translators: 1: local date/time when login is available again, 2: remaining minutes. */
				__( 'Too many login attempts. Login is blocked until %1$s. Try again in about %2$d minutes.', 'hard-guard-security' ),
				$this->format_until( $until ),
				$minutes
			)
		);
	}

	private function format_until( int $timestamp ): string {
		$format = function_exists( 'get_option' ) ? (string) get_option( 'date_format', 'Y-m-d' ) . ' ' . (string) get_option( 'time_format', 'H:i' ) : 'Y-m-d H:i';
		return function_exists( 'wp_date' ) ? wp_date( $format, $timestamp ) : date_i18n( $format, $timestamp );
	}

	/** @return object|null */
	private function get_row( string $key ) {
		global $wpdb;
		return $wpdb->get_row( $wpdb->prepare( 'SELECT key_hash, ip, username, failures, lock_level, window_started, locked_until, last_attempt FROM %i WHERE key_hash = %s', WPGUARD_Activator::lockouts_table(), $key ) );
	}

	private function delete_row( string $key ): void {
		global $wpdb;
		$wpdb->delete( WPGUARD_Activator::lockouts_table(), array( 'key_hash' => $key ), array( '%s' ) );
	}

	private function save_row( string $key, string $ip, string $username, int $failures, int $level, int $started, ?string $locked_until, int $last ): void {
		global $wpdb;
		$wpdb->replace(
			WPGUARD_Activator::lockouts_table(),
			array(
				'key_hash'       => $key,
				'ip'             => substr( $ip, 0, 45 ),
				'username'       => substr( $username, 0, 191 ),
				'failures'       => $failures,
				'lock_level'     => $level,
				'window_started' => gmdate( 'Y-m-d H:i:s', $started ),
				'locked_until'   => $locked_until,
				'last_attempt'   => gmdate( 'Y-m-d H:i:s', $last ),
			),
			array( '%s', '%s', '%s', '%d', '%d', '%s', '%s', '%s' )
		);
	}

	/** @return int[] */
	private function lockout_steps(): array {
		$raw = preg_split( '/[\s,]+/', (string) WPGUARD_Settings::get( 'lockout_steps' ) ) ?: array();
		$steps = array();
		foreach ( $raw as $value ) {
			$value = (int) $value;
			if ( $value > 0 ) {
				$steps[] = min( 43200, $value );
			}
		}
		return $steps ?: array( 5, 30, 1440 );
	}

	private function is_disabled(): bool {
		return defined( 'WPGUARD_DISABLE_RATE_LIMITING' ) && WPGUARD_DISABLE_RATE_LIMITING;
	}
}
