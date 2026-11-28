<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class WPGUARD_Settings {
	public const OPTION = 'wpguard_settings';

	/** @var array<int,array<string,mixed>> */
	private static array $cache = array();
	private static ?array $defaults_cache = null;
	private static bool $hooks_registered = false;

	public static function hooks(): void {
		if ( self::$hooks_registered ) {
			return;
		}
		self::$hooks_registered = true;
		add_action( 'add_option_' . self::OPTION, array( self::class, 'clear_cache' ) );
		add_action( 'update_option_' . self::OPTION, array( self::class, 'clear_cache' ) );
		add_action( 'delete_option_' . self::OPTION, array( self::class, 'clear_cache' ) );
	}

	public static function clear_cache(): void {
		unset( self::$cache[ self::cache_key() ] );
	}

	private static function cache_key(): int {
		return function_exists( 'get_current_blog_id' ) ? (int) get_current_blog_id() : 0;
	}

	/** @return array<string,mixed> */
	public static function defaults(): array {
		if ( null !== self::$defaults_cache ) {
			return self::$defaults_cache;
		}

		self::$defaults_cache = array(
			'enabled'                   => 1,
			'max_attempts'              => 5,
			'window_minutes'            => 15,
			'lockout_steps'             => '5,30,1440',
			'key_mode'                  => 'combo',
			'ip_wide_protection'         => 1,
			'block_login_page_during_lockout' => 1,
			'whitelist'                 => '',
			'blacklist'                 => '',
			'trusted_proxies'           => '',
			'client_ip_source'          => 'remote_addr',
			'geoip_mode'                => 'off',
			'geoip_countries'           => '',
			'geoip_block_title'          => '',
			'geoip_block_message'        => '',
			'geoip_block_contact_url'    => '',
			'geoip_block_contact_label'  => '',
			'log_retention_days'        => 90,
			'audit_log_enabled'          => 1,
			'audit_log_content'          => 1,
			'audit_log_comments'         => 0,
			'audit_log_settings'         => 1,
			'audit_time_zone'            => 'site',
			'audit_events_per_page'      => 50,
			'audit_mask_export_ip'       => 0,
			'audit_retention_critical'   => 365,
			'audit_retention_high'       => 180,
			'audit_retention_medium'     => 90,
			'audit_retention_low'        => 30,
			'audit_retention_info'       => 30,
			'audit_max_events'           => 100000,
			'custom_login_enabled'      => 0,
			'login_slug'                => 'secure-login',
			'block_default_login'       => 0,
			'block_default_admin'       => 0,
			'turnstile_enabled'         => 0,
			'turnstile_site_key'        => '',
			'turnstile_secret_key'      => '',
			'disable_xmlrpc'            => 0,
			'hide_generator'            => 1,
			'disable_feeds'             => 0,
			'remove_asset_versions'     => 0,
			'delete_data_on_uninstall'  => 0,
			'notifications_enabled'      => 0,
			'notification_recipients'    => '',
			'notification_cooldown_minutes' => 30,
			'notify_lockout'             => 1,
			'notify_blacklist_block'     => 1,
			'notify_login_failed'        => 0,
			'notify_admin_login'         => 0,
			'notify_new_admin'          => 1,
			'notify_db_admin_changes'    => 0,
			'notify_twofa_failed'        => 1,
			'notify_twofa_recovery'      => 1,
			'mail_transport'             => 'native',
			'smtp_host'                  => '',
			'smtp_port'                  => 587,
			'smtp_encryption'            => 'tls',
			'smtp_auth'                  => 1,
			'smtp_username'              => '',
			'smtp_password'              => '',
			'smtp_from_email'            => '',
			'smtp_from_name'             => '',
			'twofa_enabled'              => 0,
			'twofa_policy_revision'      => '',
			'twofa_allow_email'          => 1,
			'twofa_allow_totp'           => 1,
			'twofa_code_ttl_minutes'     => 5,
			'twofa_max_attempts'         => 5,
			'twofa_required_roles'       => array(),
			'twofa_grace_days'           => 7,
			'app_passwords_policy'           => 'allow_all',
			'app_passwords_roles'            => array(),
			'app_passwords_auto_revoke_days' => 0,
			'notify_app_password_created'    => 1,
			'notify_app_password_deleted'    => 1,
			'notify_app_password_first_use'  => 1,
			'notify_app_password_new_ip'     => 1,
			'notify_app_password_failed'     => 0,
			'tweak_protect_system_files'       => 0,
			'tweak_disable_directory_browsing' => 0,
			'tweak_disable_file_editor'        => 0,
			'tweak_disable_rest_users_api'       => 0,
			'tweak_disable_user_enumeration'     => 0,
			'tweak_disable_php_uploads'         => 0,
			'tweak_disable_php_plugins'         => 0,
			'tweak_disable_php_themes'          => 0,
			'server_rules_integrity_autoheal' => 0,
			'upload_directory_shield'             => 0,
			'suspicious_htaccess_scanner'         => 1, // New installations: detect unsafe server rules by default.
			'ssl_force_https'                  => 0, // Backward-compatible mirror of ssl_redirect_method.
			'ssl_redirect_method'               => 'none',
			'ssl_fix_mixed_content'             => 0,
			'ssl_upgrade_insecure_requests'      => 0,
			'ssl_hsts_enabled'                   => 0,
			'ssl_hsts_max_age'                   => 31536000,
			'ssl_hsts_include_subdomains'        => 0,
			'ssl_hsts_preload'                   => 0,
			'ssl_nosniff'                        => 0,
			'ssl_referrer_policy_enabled'        => 0,
			'ssl_referrer_policy'                => 'strict-origin-when-cross-origin',
			'ssl_frame_options_enabled'          => 0,
			'ssl_frame_options'                  => 'SAMEORIGIN',
			'ssl_permissions_policy_enabled'     => 0,
			'ssl_permissions_camera'             => 'none',
			'ssl_permissions_microphone'         => 'none',
			'ssl_permissions_geolocation'        => 'none',
			'ssl_permissions_payment'            => 'default',
			'ssl_remove_powered_by'              => 0,
			'antispam_enabled'                    => 0,
			'antispam_disable_comments'            => 0,
			'antispam_protect_comments'           => 1,
			'antispam_protect_registration'       => 1,
			'antispam_protect_woocommerce_registration' => 0,
			'antispam_protect_woocommerce_lost_password' => 0,
			'antispam_protect_pingbacks'          => 0,
			'antispam_trust_logged_in'            => 1,
			'antispam_trust_approved_commenters'  => 1,
			'antispam_honeypot'                   => 1,
			'antispam_js_token'                   => 1,
			'antispam_math_captcha_mode'          => 'off',
			'antispam_min_submission_seconds'     => 3,
			'antispam_comment_rate_limit'         => 3,
			'antispam_comment_rate_window'        => 10,
			'antispam_registration_rate_limit'    => 2,
			'antispam_registration_rate_window'   => 60,
			'antispam_password_reset_rate_limit'   => 5,
			'antispam_password_reset_rate_window'  => 60,
			'antispam_max_links'                  => 3,
			'antispam_blocked_patterns'           => '',
			'antispam_moderate_threshold'         => 30,
			'antispam_spam_threshold'             => 60,
			'antispam_reject_threshold'           => 100,
			'antispam_country_mode'               => 'off',
			'antispam_countries'                  => '',
			'antispam_country_score'              => 25,
			'antispam_country_unknown_action'     => 'allow',
			'antispam_language_enabled'           => 0,
			'antispam_allowed_languages'          => 'pl,en,de',
			'antispam_unknown_language_action'    => 'moderate',
			'antispam_disallowed_language_action' => 'spam',
			'antispam_trusted_emails'             => '',
			'antispam_trusted_domains'            => '',
			'antispam_blocked_email_domains'      => '',
			'antispam_disposable_email_domains'   => '',
			'antispam_store_excerpt'              => 1,
			'antispam_auto_delete'                => 1,
			'antispam_retention_days'             => 30,
			'antispam_digest_enabled'             => 0,
			'antispam_digest_frequency'           => 'weekly',
			'antispam_outbreak_alert_enabled'     => 0,
			'antispam_outbreak_threshold'         => 100,
			'scanner_exclusions_enabled'          => 0,
			'scanner_skip_extensions'             => 'mp3,mp4,mov,avi,flv,wav,otf,ttf,woff,woff2',
			'scanner_skip_directories'            => '',
			'scanner_max_file_mb'                 => 5,
			'scanner_quick_recent_days'           => 30,
			'scanner_notify_findings'             => 1,
			'scanner_notify_severity'             => 'high',
			'scanner_schedule_mode'              => 'manual',
			'scanner_schedule_days'              => 7,
			'vulnerability_monitor_enabled'       => 1,
			'vulnerability_db_auto_update'         => 0,
			'vulnerability_notify_findings'       => 1,
		);

		return self::$defaults_cache;
	}

	/** @return array<string,mixed> */
	public static function get_all(): array {
		$cache_key = self::cache_key();
		if ( array_key_exists( $cache_key, self::$cache ) ) {
			return self::$cache[ $cache_key ];
		}

		$value = get_option( self::OPTION, array() );
		$value = is_array( $value ) ? $value : array();
		unset( $value['ssl_x_xss_protection_zero'] ); // Retired setting; exclude it from runtime and exports.
		// Migrate the 1.0.x Force HTTPS boolean to the explicit redirect method.
		if ( ! array_key_exists( 'ssl_redirect_method', $value ) ) {
			$value['ssl_redirect_method'] = ! empty( $value['ssl_force_https'] ) ? 'php' : 'none';
		}
		self::$cache[ $cache_key ] = wp_parse_args( $value, self::defaults() );
		return self::$cache[ $cache_key ];
	}

	/** @return mixed */
	public static function get( string $key ) {
		$all = self::get_all();
		return $all[ $key ] ?? null;
	}

	/**
	 * Read an encrypted setting while remaining compatible with values saved by
	 * older Hard Guard Security versions. Plaintext fallback is migration-only.
	 */
	public static function secret( string $key ): string {
		$value = (string) self::get( $key );
		if ( '' === $value ) {
			return '';
		}
		if ( WPGUARD_Crypto::is_encrypted( $value ) ) {
			return WPGUARD_Crypto::decrypt( $value );
		}
		return $value;
	}

	/** @param array<string,mixed> $settings */
	public static function update( array $settings ): bool {
		unset( $settings['ssl_x_xss_protection_zero'] );
		$merged = wp_parse_args( $settings, self::defaults() );
		$updated = update_option( self::OPTION, $merged, false );
		self::$cache[ self::cache_key() ] = $merged;
		return $updated;
	}

	/** Remove the retired SSL option without changing other stored settings. */
	public static function remove_retired_ssl_setting(): void {
		$stored = get_option( self::OPTION, array() );
		if ( is_array( $stored ) && array_key_exists( 'ssl_x_xss_protection_zero', $stored ) ) {
			unset( $stored['ssl_x_xss_protection_zero'] );
			update_option( self::OPTION, $stored, false );
			self::clear_cache();
		}
	}

	/** @param mixed $value */
	public static function bool( $value ): int {
		return empty( $value ) ? 0 : 1;
	}

	public static function sanitize_slug( string $slug ): string {
		$slug = trim( sanitize_title( $slug ), '/' );
		$reserved = array( 'wp-admin', 'wp-login', 'wp-login.php', 'admin', 'login', 'xmlrpc.php', 'wp-json' );
		if ( '' === $slug || in_array( $slug, $reserved, true ) ) {
			return 'secure-login';
		}
		return $slug;
	}
}
