<?php
/**
 * Plugin Name: Hard Guard Security
 * Plugin URI: https://github.com/endriu7777/WP-Hard-Guard
 * Description: Login protection, 2FA, audit logs, local malware scanning, vulnerability monitoring, antispam, SSL diagnostics, and WordPress hardening.
 * Version: 1.18.14.27
 * Requires at least: 7.0
 * Requires PHP: 7.4
 * Author: Andrzej Kupis
 * Author URI: https://github.com/endriu7777
 * License: GPL-2.0-or-later
 * License URI: https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain: hard-guard-security
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/*
 * Bootstrap-level duplicate protection must run before Hard Guard Security constants and
 * classes are declared. This prevents two installed copies from registering
 * the same hooks or redeclaring the same classes.
 */
$wpguard_current_plugin = function_exists( 'plugin_basename' )
	? plugin_basename( __FILE__ )
	: basename( dirname( __FILE__ ) ) . '/' . basename( __FILE__ );

$wpguard_duplicate_notice = static function (): void {
	if ( ! function_exists( 'get_option' ) ) {
		return;
	}

	$notice = get_option( 'wpguard_duplicate_resolution_notice', array() );
	if ( ! is_array( $notice ) || empty( $notice['message'] ) ) {
		return;
	}

	if ( function_exists( 'current_user_can' ) && ! current_user_can( 'activate_plugins' ) && ! current_user_can( 'manage_network_plugins' ) ) {
		return;
	}

	delete_option( 'wpguard_duplicate_resolution_notice' );
	$message = (string) $notice['message'];
	?>
	<div class="notice notice-warning is-dismissible"><p><strong><?php echo function_exists( 'esc_html' ) ? esc_html( 'Hard Guard Security:' ) : 'Hard Guard Security:'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Static fallback used before WordPress escaping functions are available. ?></strong> <?php echo function_exists( 'esc_html' ) ? esc_html( $message ) : htmlspecialchars( $message, ENT_QUOTES, 'UTF-8' ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- htmlspecialchars() is the safe bootstrap fallback before WordPress is fully loaded. ?></p></div>
	<?php
};

if ( function_exists( 'add_action' ) ) {
	add_action( 'admin_notices', $wpguard_duplicate_notice );
	add_action( 'network_admin_notices', $wpguard_duplicate_notice );
}

$wpguard_is_copy = static function ( string $plugin_file ) use ( $wpguard_current_plugin ): bool {
	if ( $plugin_file === $wpguard_current_plugin ) {
		return true;
	}

	if ( ! function_exists( 'get_plugins' ) ) {
		return false;
	}

	$plugins = get_plugins();
	if ( ! isset( $plugins[ $plugin_file ] ) || ! is_array( $plugins[ $plugin_file ] ) ) {
		return false;
	}

	$data = $plugins[ $plugin_file ];
	$name   = isset( $data['Name'] ) ? trim( (string) $data['Name'] ) : '';
	$author = isset( $data['AuthorName'] ) ? trim( wp_strip_all_tags( (string) $data['AuthorName'] ) ) : '';
	$domain = isset( $data['TextDomain'] ) ? trim( (string) $data['TextDomain'] ) : '';

	return 'Hard Guard Security' === $name
		&& 'Andrzej Kupis' === $author
		&& 'hard-guard-security' === $domain;
};

/*
 * Do not alter the active_plugins option during normal bootstrap. The first
 * Hard Guard Security copy loaded wins; any later copy is skipped by the constant/class
 * guard below. This prevents duplicate hooks without silently deactivating
 * another plugin or creating a load-order outage.
 */

/* Protect against manual double-includes or copies that cannot be identified by their plugin header. */
if ( defined( 'WPGUARD_VERSION' ) || defined( 'WPGUARD_FILE' ) || class_exists( 'WPGUARD_Plugin', false ) ) {
	if ( function_exists( 'update_option' ) ) {
		update_option(
			'wpguard_duplicate_resolution_notice',
			array(
				'message' => function_exists( '__' ) ? __( 'Hard Guard Security was already loaded, so this additional copy was skipped. Keep only one installed and active copy.', 'hard-guard-security' ) : 'Hard Guard Security was already loaded, so this additional copy was skipped. Keep only one installed and active copy.',
				'time'    => time(),
			)
		);
	}
	return;
}

define( 'WPGUARD_VERSION', '1.18.14.27' );
define( 'WPGUARD_FILE', __FILE__ );
define( 'WPGUARD_DIR', plugin_dir_path( __FILE__ ) );
define( 'WPGUARD_URL', plugin_dir_url( __FILE__ ) );

/*
 * Start buffering scanner AJAX output as early as this plugin can. Some hosts
 * or third-party plugins print warnings during plugin bootstrap, before the
 * scanner AJAX handler itself runs. Those bytes would otherwise corrupt the
 * JSON response even if the scanner step completed successfully.
 */
if ( defined( 'DOING_AJAX' ) && DOING_AJAX && isset( $_REQUEST['action'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read only to protect the scanner response channel during bootstrap.
	$wpguard_bootstrap_ajax_action = (string) wp_unslash( $_REQUEST['action'] ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended
	if ( in_array( $wpguard_bootstrap_ajax_action, array( 'wpguard_scanner_start', 'wpguard_scanner_step', 'wpguard_scanner_status' ), true ) ) {
		if ( ! defined( 'WPGUARD_SCANNER_AJAX_BUFFER_BASE' ) ) {
			define( 'WPGUARD_SCANNER_AJAX_BUFFER_BASE', ob_get_level() );
		}
		ob_start();
	}
	unset( $wpguard_bootstrap_ajax_action );
}

require_once WPGUARD_DIR . 'includes/class-wpguard-language.php';
require_once WPGUARD_DIR . 'includes/class-wpguard-settings.php';
require_once WPGUARD_DIR . 'includes/class-wpguard-validation.php';
require_once WPGUARD_DIR . 'includes/class-wpguard-filesystem.php';
require_once WPGUARD_DIR . 'includes/class-wpguard-crypto.php';
require_once WPGUARD_DIR . 'includes/class-wpguard-mailer.php';
require_once WPGUARD_DIR . 'includes/class-wpguard-notifications.php';
require_once WPGUARD_DIR . 'includes/class-wpguard-db-admin-monitor.php';
require_once WPGUARD_DIR . 'includes/class-wpguard-totp.php';
require_once WPGUARD_DIR . 'includes/class-wpguard-auth-guard.php';
require_once WPGUARD_DIR . 'includes/class-wpguard-two-factor.php';
require_once WPGUARD_DIR . 'includes/class-wpguard-application-passwords.php';
require_once WPGUARD_DIR . 'includes/class-wpguard-event-registry.php';
require_once WPGUARD_DIR . 'includes/class-wpguard-activator.php';
require_once WPGUARD_DIR . 'includes/class-wpguard-ip.php';
require_once WPGUARD_DIR . 'includes/class-wpguard-logger.php';
require_once WPGUARD_DIR . 'includes/class-wpguard-alert-rules.php';
require_once WPGUARD_DIR . 'includes/class-wpguard-audit.php';
/* Live Traffic is loaded in admin, or temporarily on frontend only while an authorized live-monitor lease exists. */
$wpguard_live_monitor = get_option( 'wpguard_live_traffic_monitor', '' );
$wpguard_live_monitor_active = is_array( $wpguard_live_monitor )
	&& ! empty( $wpguard_live_monitor['expires'] )
	&& (int) $wpguard_live_monitor['expires'] >= time();
if ( is_admin() || wp_doing_cron() || $wpguard_live_monitor_active ) {
	require_once WPGUARD_DIR . 'includes/class-wpguard-live-traffic.php';
}
unset( $wpguard_live_monitor, $wpguard_live_monitor_active );
require_once WPGUARD_DIR . 'includes/class-wpguard-rate-limiter.php';
require_once WPGUARD_DIR . 'includes/class-wpguard-turnstile.php';
require_once WPGUARD_DIR . 'includes/class-wpguard-login-url.php';
require_once WPGUARD_DIR . 'includes/class-wpguard-hardening.php';
require_once WPGUARD_DIR . 'includes/class-wpguard-system-tweaks.php';
require_once WPGUARD_DIR . 'includes/class-wpguard-server-rules-guard.php';
require_once WPGUARD_DIR . 'includes/class-wpguard-ssl.php';
require_once WPGUARD_DIR . 'includes/class-wpguard-ssl-diagnostics.php';
require_once WPGUARD_DIR . 'includes/class-wpguard-file-integrity.php';
require_once WPGUARD_DIR . 'includes/class-wpguard-file-repair.php';
require_once WPGUARD_DIR . 'includes/class-wpguard-vulnerability-db.php';
require_once WPGUARD_DIR . 'includes/class-wpguard-vulnerability-monitor.php';
require_once WPGUARD_DIR . 'includes/class-wpguard-database-scanner.php';
require_once WPGUARD_DIR . 'includes/class-wpguard-behavioural-heuristics.php';
require_once WPGUARD_DIR . 'includes/class-wpguard-scanner.php';
require_once WPGUARD_DIR . 'includes/class-wpguard-scanner-scheduler.php';
require_once WPGUARD_DIR . 'includes/class-wpguard-antispam.php';
require_once WPGUARD_DIR . 'includes/class-wpguard-geo-access.php';
require_once WPGUARD_DIR . 'includes/class-wpguard-privacy.php';
require_once WPGUARD_DIR . 'includes/class-wpguard-donations.php';

/* Administration classes are not needed during normal frontend requests. */
if ( is_admin() ) {
	require_once WPGUARD_DIR . 'includes/class-wpguard-scanner-admin.php';
	require_once WPGUARD_DIR . 'includes/class-wpguard-antispam-admin.php';
	require_once WPGUARD_DIR . 'includes/class-wpguard-admin.php';
	require_once WPGUARD_DIR . 'includes/class-wpguard-audit-admin.php';
}

require_once WPGUARD_DIR . 'includes/class-wpguard-plugin.php';

register_activation_hook( __FILE__, array( 'WPGUARD_Activator', 'activate' ) );
register_deactivation_hook( __FILE__, array( 'WPGUARD_Activator', 'deactivate' ) );

/* Hide activation actions for other installed Hard Guard Security copies while this copy is active. */
$wpguard_disable_duplicate_activation = static function ( array $actions, string $plugin_file ) use ( $wpguard_current_plugin, $wpguard_is_copy ): array {
	if ( $plugin_file !== $wpguard_current_plugin && $wpguard_is_copy( $plugin_file ) ) {
		unset( $actions['activate'], $actions['network_activate'] );
		$actions['wpguard_duplicate'] = '<span class="wpguard-duplicate-copy">' . esc_html__( 'Another Hard Guard Security copy is already active', 'hard-guard-security' ) . '</span>';
	}
	return $actions;
};
add_filter( 'plugin_action_links', $wpguard_disable_duplicate_activation, 10, 2 );
add_filter( 'network_admin_plugin_action_links', $wpguard_disable_duplicate_activation, 10, 2 );

add_action(
	'plugins_loaded',
	static function (): void {
		WPGUARD_Plugin::instance()->boot();
	}
);
