<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Central metadata registry for audit events.
 *
 * Event metadata is intentionally kept in one place so the logger, table,
 * exports and alert engine always use the same category, severity and label.
 */
final class WPGUARD_Event_Registry {
	/** @var array<string,array<string,string>>|null */
	private static $events = null;

	/** @return array<string,array<string,string>> */
	public static function all(): array {
		if ( null !== self::$events ) {
			return self::$events;
		}

		$events = array(
			// Authentication.
			'login_success'              => self::event( 'authentication', 'info', 'login', 'success', __( 'Successful login', 'hard-guard-security' ), 'user' ),
			'login_failed'               => self::event( 'authentication', 'medium', 'login', 'failed', __( 'Failed login', 'hard-guard-security' ), 'user' ),
			'logout'                     => self::event( 'authentication', 'info', 'logout', 'success', __( 'User logged out', 'hard-guard-security' ), 'user' ),
			'lockout'                    => self::event( 'authentication', 'high', 'lock', 'blocked', __( 'Login source locked', 'hard-guard-security' ), 'ip' ),
			'manual_unlock'              => self::event( 'authentication', 'high', 'unlock', 'success', __( 'Login source manually unlocked', 'hard-guard-security' ), 'ip' ),
			'blacklist_block'            => self::event( 'authentication', 'high', 'block', 'blocked', __( 'Blacklisted IP blocked', 'hard-guard-security' ), 'ip' ),
			'turnstile_error'            => self::event( 'authentication', 'medium', 'verify', 'failed', __( 'Turnstile verification error', 'hard-guard-security' ), 'request' ),
			'turnstile_failed'           => self::event( 'authentication', 'medium', 'verify', 'failed', __( 'Turnstile verification failed', 'hard-guard-security' ), 'request' ),
			'login_url_confirmed'        => self::event( 'settings', 'medium', 'change_login_url', 'success', __( 'Custom login URL confirmed', 'hard-guard-security' ), 'setting' ),
			'login_url_rollback'         => self::event( 'settings', 'high', 'rollback_login_url', 'success', __( 'Custom login URL rolled back', 'hard-guard-security' ), 'setting' ),
			'recovery_used'              => self::event( 'authentication', 'high', 'use_recovery', 'success', __( 'Emergency recovery link used', 'hard-guard-security' ), 'request' ),

			// Two-factor authentication.
			'twofa_success'              => self::event( 'authentication', 'info', 'verify_2fa', 'success', __( 'Two-factor authentication completed', 'hard-guard-security' ), 'user' ),
			'twofa_failed'               => self::event( 'authentication', 'high', 'verify_2fa', 'failed', __( 'Invalid two-factor code', 'hard-guard-security' ), 'user' ),
			'twofa_locked'               => self::event( 'authentication', 'high', 'verify_2fa', 'blocked', __( 'Two-factor challenge locked', 'hard-guard-security' ), 'user' ),
			'twofa_recovery_used'        => self::event( 'authentication', 'high', 'use_2fa_recovery', 'success', __( 'Two-factor recovery code used', 'hard-guard-security' ), 'user' ),
			'twofa_enabled'              => self::event( 'users', 'medium', 'enable_2fa', 'success', __( 'Two-factor authentication enabled', 'hard-guard-security' ), 'user' ),
			'twofa_disabled'             => self::event( 'users', 'high', 'disable_2fa', 'success', __( 'Two-factor authentication disabled', 'hard-guard-security' ), 'user' ),
			'twofa_admin_reset'          => self::event( 'users', 'critical', 'reset_2fa', 'success', __( 'Two-factor authentication reset by administrator', 'hard-guard-security' ), 'user' ),
			'twofa_grace_reset'          => self::event( 'users', 'high', 'reset_2fa_grace', 'success', __( 'Two-factor grace period reset', 'hard-guard-security' ), 'user' ),
			'twofa_setup_required'       => self::event( 'authentication', 'high', 'require_2fa', 'blocked', __( 'Login blocked because 2FA was not configured', 'hard-guard-security' ), 'user' ),
			'twofa_method_unavailable'   => self::event( 'authentication', 'high', 'verify_2fa', 'failed', __( 'Configured two-factor method unavailable', 'hard-guard-security' ), 'user' ),
			'twofa_email_failed'         => self::event( 'authentication', 'medium', 'send_2fa_code', 'failed', __( 'Two-factor email could not be sent', 'hard-guard-security' ), 'user' ),

			// Application Passwords.
			'app_password_created'       => self::event( 'authentication', 'critical', 'create_application_password', 'success', __( 'Application Password created', 'hard-guard-security' ), 'application_password' ),
			'app_password_updated'       => self::event( 'authentication', 'medium', 'update_application_password', 'success', __( 'Application Password updated', 'hard-guard-security' ), 'application_password' ),
			'app_password_deleted'       => self::event( 'authentication', 'high', 'revoke_application_password', 'success', __( 'Application Password revoked', 'hard-guard-security' ), 'application_password' ),
			'app_password_first_use'     => self::event( 'authentication', 'high', 'use_application_password', 'success', __( 'Application Password used for the first time', 'hard-guard-security' ), 'application_password' ),
			'app_password_new_ip'        => self::event( 'authentication', 'high', 'use_application_password', 'success', __( 'Application Password used from a new IP', 'hard-guard-security' ), 'application_password' ),
			'app_password_used'          => self::event( 'authentication', 'info', 'use_application_password', 'success', __( 'Application Password authenticated', 'hard-guard-security' ), 'application_password' ),
			'app_password_failed'        => self::event( 'authentication', 'high', 'use_application_password', 'failed', __( 'Application Password authentication failed', 'hard-guard-security' ), 'application_password' ),
			'app_password_policy_saved'  => self::event( 'settings', 'high', 'change_application_password_policy', 'success', __( 'Application Password policy changed', 'hard-guard-security' ), 'setting' ),
			'app_password_auto_cleanup'  => self::event( 'authentication', 'medium', 'revoke_application_password', 'success', __( 'Inactive Application Passwords automatically revoked', 'hard-guard-security' ), 'application_password' ),

			// Users and sessions.
			'user_created'               => self::event( 'users', 'medium', 'create', 'success', __( 'User account created', 'hard-guard-security' ), 'user' ),
			'admin_created'              => self::event( 'users', 'critical', 'create', 'success', __( 'Administrator account created', 'hard-guard-security' ), 'user' ),
			'user_deleted'               => self::event( 'users', 'high', 'delete', 'success', __( 'User account deleted', 'hard-guard-security' ), 'user' ),
			'user_role_changed'          => self::event( 'users', 'high', 'change_role', 'success', __( 'User role changed', 'hard-guard-security' ), 'user' ),
			'admin_granted'              => self::event( 'users', 'critical', 'grant_administrator', 'success', __( 'Administrator privileges granted', 'hard-guard-security' ), 'user' ),
			'admin_db_change_detected'   => self::event( 'users', 'critical', 'detect_administrator', 'unknown', __( 'Administrator detected by database monitor', 'hard-guard-security' ), 'user' ),
			'admin_revoked'              => self::event( 'users', 'critical', 'revoke_administrator', 'success', __( 'Administrator privileges revoked', 'hard-guard-security' ), 'user' ),
			'user_email_changed'         => self::event( 'users', 'high', 'change_email', 'success', __( 'User email address changed', 'hard-guard-security' ), 'user' ),
			'user_password_changed'      => self::event( 'users', 'high', 'change_password', 'success', __( 'User password changed', 'hard-guard-security' ), 'user' ),
			'user_profile_changed'       => self::event( 'users', 'medium', 'update_profile', 'success', __( 'User profile changed', 'hard-guard-security' ), 'user' ),
			'user_session_destroyed'     => self::event( 'authentication', 'medium', 'destroy_session', 'success', __( 'User session reset', 'hard-guard-security' ), 'user' ),
			'user_added_to_site'         => self::event( 'users', 'medium', 'add_to_site', 'success', __( 'User added to site', 'hard-guard-security' ), 'user' ),
			'user_removed_from_site'     => self::event( 'users', 'high', 'remove_from_site', 'success', __( 'User removed from site', 'hard-guard-security' ), 'user' ),

			// Plugins, themes and Core.
			'plugin_installed'           => self::event( 'software', 'high', 'install', 'success', __( 'Plugin installed', 'hard-guard-security' ), 'plugin' ),
			'plugin_activated'           => self::event( 'software', 'high', 'activate', 'success', __( 'Plugin activated', 'hard-guard-security' ), 'plugin' ),
			'plugin_deactivated'         => self::event( 'software', 'medium', 'deactivate', 'success', __( 'Plugin deactivated', 'hard-guard-security' ), 'plugin' ),
			'plugin_updated'             => self::event( 'software', 'medium', 'update', 'success', __( 'Plugin updated', 'hard-guard-security' ), 'plugin' ),
			'plugin_update_failed'       => self::event( 'software', 'high', 'update', 'failed', __( 'Plugin update failed', 'hard-guard-security' ), 'plugin' ),
			'plugin_deleted'             => self::event( 'software', 'high', 'delete', 'success', __( 'Plugin deleted', 'hard-guard-security' ), 'plugin' ),
			'theme_installed'            => self::event( 'software', 'high', 'install', 'success', __( 'Theme installed', 'hard-guard-security' ), 'theme' ),
			'theme_activated'            => self::event( 'software', 'high', 'activate', 'success', __( 'Active theme changed', 'hard-guard-security' ), 'theme' ),
			'theme_updated'              => self::event( 'software', 'medium', 'update', 'success', __( 'Theme updated', 'hard-guard-security' ), 'theme' ),
			'theme_update_failed'        => self::event( 'software', 'high', 'update', 'failed', __( 'Theme update failed', 'hard-guard-security' ), 'theme' ),
			'theme_deleted'              => self::event( 'software', 'high', 'delete', 'success', __( 'Theme deleted', 'hard-guard-security' ), 'theme' ),
			'core_updated'               => self::event( 'software', 'high', 'update', 'success', __( 'WordPress Core updated', 'hard-guard-security' ), 'core' ),
			'core_update_failed'         => self::event( 'software', 'critical', 'update', 'failed', __( 'WordPress Core update failed', 'hard-guard-security' ), 'core' ),

			// Content.
			'content_created'            => self::event( 'content', 'low', 'create', 'success', __( 'Content created', 'hard-guard-security' ), 'content' ),
			'content_published'          => self::event( 'content', 'medium', 'publish', 'success', __( 'Content published', 'hard-guard-security' ), 'content' ),
			'content_updated'            => self::event( 'content', 'low', 'update', 'success', __( 'Content updated', 'hard-guard-security' ), 'content' ),
			'content_trashed'            => self::event( 'content', 'medium', 'trash', 'success', __( 'Content moved to trash', 'hard-guard-security' ), 'content' ),
			'content_restored'           => self::event( 'content', 'medium', 'restore', 'success', __( 'Content restored from trash', 'hard-guard-security' ), 'content' ),
			'content_deleted'            => self::event( 'content', 'high', 'delete', 'success', __( 'Content permanently deleted', 'hard-guard-security' ), 'content' ),
			'comment_created'            => self::event( 'content', 'low', 'create_comment', 'success', __( 'Comment created', 'hard-guard-security' ), 'comment' ),
			'comment_status_changed'     => self::event( 'content', 'medium', 'change_comment_status', 'success', __( 'Comment status changed', 'hard-guard-security' ), 'comment' ),
			'comment_deleted'            => self::event( 'content', 'medium', 'delete_comment', 'success', __( 'Comment deleted', 'hard-guard-security' ), 'comment' ),

			// Settings and Audit Log management.
			'wordpress_setting_changed'  => self::event( 'settings', 'high', 'change_setting', 'success', __( 'WordPress setting changed', 'hard-guard-security' ), 'setting' ),
			'wpguard_settings_changed'    => self::event( 'settings', 'high', 'change_security_setting', 'success', __( 'Hard Guard Security settings changed', 'hard-guard-security' ), 'setting' ),
			'geo_access_blocked'         => self::event( 'authentication', 'high', 'block_country', 'blocked', __( 'GeoIP access blocked', 'hard-guard-security' ), 'country' ),
			'ssl_settings_saved'         => self::event( 'settings', 'high', 'change_ssl_settings', 'success', __( 'SSL security settings changed', 'hard-guard-security' ), 'setting' ),
			'system_tweaks_saved'        => self::event( 'settings', 'high', 'change_hardening_settings', 'success', __( 'System hardening settings changed', 'hard-guard-security' ), 'setting' ),
			'server_rules_integrity_violation' => self::event( 'system', 'critical', 'detect_rule_tampering', 'failed', __( 'Server rules integrity violation', 'hard-guard-security' ), 'file' ),
			'server_rules_auto_healed'    => self::event( 'system', 'high', 'restore_server_rules', 'success', __( 'Server rules restored automatically', 'hard-guard-security' ), 'file' ),
			'server_rules_auto_heal_failed' => self::event( 'system', 'critical', 'restore_server_rules', 'failed', __( 'Server rules automatic repair failed', 'hard-guard-security' ), 'file' ),
			'suspicious_htaccess_detected' => self::event( 'scanner', 'critical', 'detect_suspicious_htaccess', 'failed', __( 'Suspicious .htaccess detected', 'hard-guard-security' ), 'file' ),
			'antispam_settings_saved'    => self::event( 'settings', 'medium', 'change_antispam_settings', 'success', __( 'Antispam settings changed', 'hard-guard-security' ), 'setting' ),
			'audit_settings_changed'     => self::event( 'audit', 'high', 'change_audit_settings', 'success', __( 'Audit Log settings changed', 'hard-guard-security' ), 'audit_log' ),
			'audit_retention_changed'    => self::event( 'audit', 'high', 'change_retention', 'success', __( 'Audit Log retention changed', 'hard-guard-security' ), 'audit_log' ),
			'audit_rule_created'         => self::event( 'audit', 'high', 'create_alert_rule', 'success', __( 'Audit alert rule created', 'hard-guard-security' ), 'alert_rule' ),
			'audit_rule_updated'         => self::event( 'audit', 'high', 'update_alert_rule', 'success', __( 'Audit alert rule updated', 'hard-guard-security' ), 'alert_rule' ),
			'audit_rule_deleted'         => self::event( 'audit', 'high', 'delete_alert_rule', 'success', __( 'Audit alert rule deleted', 'hard-guard-security' ), 'alert_rule' ),
			'audit_exported'             => self::event( 'audit', 'medium', 'export', 'success', __( 'Audit Log exported', 'hard-guard-security' ), 'audit_log' ),
			'audit_logs_purged'          => self::event( 'audit', 'critical', 'purge', 'success', __( 'Audit Log records purged', 'hard-guard-security' ), 'audit_log' ),
			'audit_alert_triggered'      => self::event( 'audit', 'high', 'send_alert', 'success', __( 'Audit alert rule triggered', 'hard-guard-security' ), 'alert_rule' ),

			// Existing operational events.
			'mail_test_success'          => self::event( 'system', 'info', 'send_test_email', 'success', __( 'Test email sent', 'hard-guard-security' ), 'email' ),
			'mail_test_failed'           => self::event( 'system', 'medium', 'send_test_email', 'failed', __( 'Test email failed', 'hard-guard-security' ), 'email' ),
			'notification_mail_failed'   => self::event( 'system', 'high', 'send_notification', 'failed', __( 'Security notification could not be sent', 'hard-guard-security' ), 'email' ),
			'file_repair_failed' => self::event( 'scanner', 'high', 'repair', 'failed', __( 'File Repair operation failed or was refused', 'hard-guard-security' ), 'file' ),
			'file_repair_repair' => self::event( 'scanner', 'high', 'repair', 'success', __( 'File repaired from official source', 'hard-guard-security' ), 'file' ),
			'file_repair_undo' => self::event( 'scanner', 'high', 'undo_repair', 'success', __( 'File repair undone', 'hard-guard-security' ), 'file' ),
			'file_repair_discard' => self::event( 'scanner', 'medium', 'discard_repair_backup', 'success', __( 'File repair backup discarded', 'hard-guard-security' ), 'file' ),
			'file_integrity_scan'        => self::event( 'scanner', 'medium', 'scan', 'success', __( 'File Integrity scan completed', 'hard-guard-security' ), 'scan' ),
			'file_permissions_scan'      => self::event( 'scanner', 'medium', 'scan', 'success', __( 'File permissions scan completed', 'hard-guard-security' ), 'scan' ),
			'scanner_started'            => self::event( 'scanner', 'info', 'start_scan', 'success', __( 'Malware scan started', 'hard-guard-security' ), 'scan' ),
			'scanner_stopped'            => self::event( 'scanner', 'medium', 'stop_scan', 'success', __( 'Malware scan stopped', 'hard-guard-security' ), 'scan' ),
			'scanner_completed'          => self::event( 'scanner', 'medium', 'complete_scan', 'success', __( 'Malware scan completed', 'hard-guard-security' ), 'scan' ),
			'scanner_failed'             => self::event( 'scanner', 'high', 'scan', 'failed', __( 'Malware scan failed', 'hard-guard-security' ), 'scan' ),
			'scanner_file_quarantined'   => self::event( 'scanner', 'critical', 'quarantine', 'success', __( 'Suspicious file quarantined', 'hard-guard-security' ), 'file' ),
			'scanner_file_restored'      => self::event( 'scanner', 'high', 'restore', 'success', __( 'File restored from quarantine', 'hard-guard-security' ), 'file' ),
			'ssl_mixed_scan'             => self::event( 'scanner', 'info', 'scan', 'success', __( 'Mixed content scan completed', 'hard-guard-security' ), 'scan' ),
			'ssl_certificate_scan'       => self::event( 'scanner', 'info', 'scan', 'success', __( 'SSL certificate scan completed', 'hard-guard-security' ), 'scan' ),
			'ssl_headers_scan'           => self::event( 'scanner', 'info', 'scan', 'success', __( 'Security headers scan completed', 'hard-guard-security' ), 'scan' ),
			'antispam_comment_rejected'  => self::event( 'antispam', 'medium', 'reject', 'blocked', __( 'Comment rejected by antispam', 'hard-guard-security' ), 'comment' ),
			'antispam_registration_rejected' => self::event( 'antispam', 'high', 'reject', 'blocked', __( 'Registration rejected by antispam', 'hard-guard-security' ), 'user' ),
			'antispam_woocommerce_registration_rejected' => self::event( 'antispam', 'high', 'reject', 'blocked', __( 'WooCommerce registration rejected by antispam', 'hard-guard-security' ), 'user' ),
			'antispam_woocommerce_password_reset_rejected' => self::event( 'antispam', 'high', 'reject', 'blocked', __( 'WooCommerce password reset request rejected by antispam', 'hard-guard-security' ), 'user' ),
			'antispam_false_positive'    => self::event( 'antispam', 'low', 'mark_false_positive', 'success', __( 'Antispam incident marked as false positive', 'hard-guard-security' ), 'antispam_record' ),
			'antispam_digest_sent'       => self::event( 'antispam', 'info', 'send_digest', 'success', __( 'Antispam digest sent', 'hard-guard-security' ), 'email' ),
			'antispam_digest_failed'     => self::event( 'antispam', 'medium', 'send_digest', 'failed', __( 'Antispam digest failed', 'hard-guard-security' ), 'email' ),
			'antispam_outbreak_alert'    => self::event( 'antispam', 'high', 'send_alert', 'success', __( 'Antispam outbreak alert sent', 'hard-guard-security' ), 'email' ),
		);

		/** @var array<string,array<string,string>> $events */
		$events = apply_filters( 'wpguard_audit_event_registry', $events );
		self::$events = $events;
		return self::$events;
	}

	/** @return array<string,string> */
	public static function get( string $type ): array {
		$type = sanitize_key( $type );
		$events = self::all();
		if ( isset( $events[ $type ] ) ) {
			return $events[ $type ];
		}
		if ( 0 === strpos( $type, 'antispam_comment_' ) ) {
			return self::event( 'antispam', 'low', 'classify', 'success', __( 'Comment classified by antispam', 'hard-guard-security' ), 'comment' );
		}
		return self::event( 'system', 'info', str_replace( '-', '_', $type ), 'unknown', self::humanize( $type ), 'system' );
	}

	/** @return string[] */
	public static function categories(): array {
		return array( 'authentication', 'users', 'software', 'content', 'settings', 'audit', 'scanner', 'antispam', 'system' );
	}

	/** @return string[] */
	public static function severities(): array {
		return array( 'critical', 'high', 'medium', 'low', 'info' );
	}

	/** @return string[] */
	public static function results(): array {
		return array( 'success', 'failed', 'blocked', 'denied', 'partial', 'cancelled', 'unknown' );
	}

	public static function severity_rank( string $severity ): int {
		$ranks = array( 'info' => 1, 'low' => 2, 'medium' => 3, 'high' => 4, 'critical' => 5 );
		return $ranks[ sanitize_key( $severity ) ] ?? 1;
	}

	private static function event( string $category, string $severity, string $action, string $result, string $label, string $object_type ): array {
		return array(
			'category'    => $category,
			'severity'    => $severity,
			'action'      => $action,
			'result'      => $result,
			'label'       => $label,
			'object_type' => $object_type,
		);
	}

	private static function humanize( string $type ): string {
		return ucwords( str_replace( array( '_', '-' ), ' ', $type ) );
	}
}
