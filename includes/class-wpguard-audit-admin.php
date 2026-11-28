<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter -- Audit screens query plugin-owned, prefix-derived tables and require live uncached results.
// phpcs:disable WordPress.Security.NonceVerification.Missing -- Every state-changing handler verifies its action and capability through post_guard() before reading request data.


final class WPGUARD_Audit_Admin {
	private static ?self $instance = null;

	public static function instance(): self {
		if ( null === self::$instance ) {
			self::$instance = new self();
		}
		return self::$instance;
	}

	private function __construct() {}

	public function hooks(): void {
		add_action( 'network_admin_menu', array( $this, 'network_menu' ) );
		add_action( 'admin_post_wpguard_audit_save_rule', array( $this, 'save_rule' ) );
		add_action( 'admin_post_wpguard_audit_delete_rule', array( $this, 'delete_rule' ) );
		add_action( 'admin_post_wpguard_audit_save_retention', array( $this, 'save_retention' ) );
		add_action( 'admin_post_wpguard_audit_save_settings', array( $this, 'save_settings' ) );
		add_action( 'admin_post_wpguard_audit_export', array( $this, 'export' ) );
		add_action( 'admin_post_wpguard_audit_purge', array( $this, 'purge' ) );
		add_action( 'admin_init', array( $this, 'continue_migration' ) );
	}

	public function network_menu(): void {
		if ( ! is_multisite() ) {
			return;
		}
		add_menu_page( __( 'Hard Guard Security Audit Log', 'hard-guard-security' ), __( 'Hard Guard Security Audit', 'hard-guard-security' ), 'manage_network_options', 'wpguard-network-audit', array( $this, 'network_page' ), 'dashicons-shield-alt', 81 );
	}

	public function continue_migration(): void {
		if ( current_user_can( 'wpguard_view_audit_log' ) || current_user_can( 'manage_network_options' ) ) {
			WPGUARD_Activator::migrate_events_batch( 500 );
		}
	}

	public function page(): void {
		$this->guard( 'wpguard_view_audit_log' );
		$tabs = array(
			'overview'       => __( 'Overview', 'hard-guard-security' ),
			'login-security' => __( 'Logins & IP blocks', 'hard-guard-security' ),
			'active-sessions'=> __( 'Active Sessions', 'hard-guard-security' ),
			'live-traffic'   => __( 'Live Traffic', 'hard-guard-security' ),
			'events'         => __( 'Events', 'hard-guard-security' ),
		);
		if ( current_user_can( 'wpguard_manage_audit_log' ) ) {
			$tabs['alert-rules'] = __( 'Alert Rules', 'hard-guard-security' );
			$tabs['retention'] = __( 'Retention', 'hard-guard-security' );
		}
		if ( current_user_can( 'wpguard_export_audit_log' ) ) {
			$tabs['export'] = __( 'Export', 'hard-guard-security' );
		}
		if ( current_user_can( 'wpguard_manage_audit_log' ) ) {
			$tabs['settings'] = __( 'Settings', 'hard-guard-security' );
		}
		$tab = isset( $_GET['tab'] ) ? sanitize_key( wp_unslash( $_GET['tab'] ) ) : 'overview'; // phpcs:ignore WordPress.Security.NonceVerification.Recommended
		if ( ! isset( $tabs[ $tab ] ) ) {
			$tab = 'overview';
		}
		?>
		<div class="wrap wpguard-wrap wpguard-audit-wrap">
			<h1><?php esc_html_e( 'Audit Log', 'hard-guard-security' ); ?></h1>
			<?php $this->notice(); ?>
			<nav class="nav-tab-wrapper wpguard-audit-tabs" aria-label="<?php esc_attr_e( 'Audit Log sections', 'hard-guard-security' ); ?>">
				<?php foreach ( $tabs as $slug => $label ) : ?>
					<a class="nav-tab <?php echo $tab === $slug ? 'nav-tab-active' : ''; ?>" href="<?php echo esc_url( admin_url( 'admin.php?page=wpguard-logs&tab=' . $slug ) ); ?>"><?php echo esc_html( $label ); ?></a>
				<?php endforeach; ?>
			</nav>
			<?php
			if ( 'overview' === $tab ) {
				$this->overview();
			} elseif ( 'login-security' === $tab ) {
				$this->login_security();
			} elseif ( 'active-sessions' === $tab ) {
				$this->active_sessions();
			} elseif ( 'live-traffic' === $tab ) {
				$this->live_traffic();
			} elseif ( 'events' === $tab ) {
				$this->events();
			} elseif ( 'alert-rules' === $tab ) {
				$this->alert_rules();
			} elseif ( 'retention' === $tab ) {
				$this->retention();
			} elseif ( 'export' === $tab ) {
				$this->export_page();
			} else {
				$this->settings_page();
			}
			?>
		</div>
		<?php
	}


	private function active_sessions(): void {
		$user_ids = get_users( array( 'fields' => 'ids', 'meta_key' => 'session_tokens', 'number' => -1 ) );
		$rows = array();
		$users_with_sessions = array();
		$admin_sessions = 0;
		$multiple_accounts = 0;
		$now = time();

		foreach ( array_unique( array_map( 'absint', (array) $user_ids ) ) as $user_id ) {
			if ( $user_id < 1 ) {
				continue;
			}
			$user = get_userdata( $user_id );
			if ( ! $user instanceof WP_User ) {
				continue;
			}
			$manager = WP_Session_Tokens::get_instance( $user_id );
			$sessions = $manager->get_all();
			$valid_count = 0;
			foreach ( (array) $sessions as $session ) {
				if ( ! is_array( $session ) || (int) ( $session['expiration'] ?? 0 ) <= $now ) {
					continue;
				}
				$valid_count++;
				$roles = (array) $user->roles;
				$role = ! empty( $roles ) ? (string) reset( $roles ) : '';
				if ( in_array( 'administrator', $roles, true ) ) {
					$admin_sessions++;
				}
				$rows[] = array(
					'user'       => $user,
					'role'       => $role,
					'ip'         => isset( $session['ip'] ) ? WPGUARD_IP::normalize( (string) $session['ip'] ) : '',
					'device'     => WPGUARD_Live_Traffic::describe_user_agent( isset( $session['ua'] ) ? (string) $session['ua'] : '' ),
					'login'      => (int) ( $session['login'] ?? 0 ),
					'expiration' => (int) ( $session['expiration'] ?? 0 ),
				);
			}
			if ( $valid_count > 0 ) {
				$users_with_sessions[ $user_id ] = true;
			}
			if ( $valid_count > 1 ) {
				$multiple_accounts++;
			}
		}

		usort(
			$rows,
			static function ( array $a, array $b ): int {
				return (int) $b['login'] <=> (int) $a['login'];
			}
		);
		?>
		<div class="wpguard-cards wpguard-audit-summary wpguard-session-summary">
			<div class="wpguard-card"><strong><?php echo esc_html( number_format_i18n( count( $rows ) ) ); ?></strong><span><?php esc_html_e( 'Active sessions', 'hard-guard-security' ); ?></span></div>
			<div class="wpguard-card"><strong><?php echo esc_html( number_format_i18n( count( $users_with_sessions ) ) ); ?></strong><span><?php esc_html_e( 'Logged-in users', 'hard-guard-security' ); ?></span></div>
			<div class="wpguard-card"><strong><?php echo esc_html( number_format_i18n( $admin_sessions ) ); ?></strong><span><?php esc_html_e( 'Administrator sessions', 'hard-guard-security' ); ?></span></div>
			<div class="wpguard-card"><strong><?php echo esc_html( number_format_i18n( $multiple_accounts ) ); ?></strong><span><?php esc_html_e( 'Accounts with multiple sessions', 'hard-guard-security' ); ?></span></div>
		</div>
		<section class="wpguard-panel">
			<h2><?php esc_html_e( 'Currently valid WordPress login sessions', 'hard-guard-security' ); ?></h2>
			<p><?php esc_html_e( 'This screen is informational only. Hard Guard Security reads existing WordPress session data only when you open this tab; it does not continuously scan sessions in the background.', 'hard-guard-security' ); ?></p>
			<p class="description"><?php esc_html_e( 'A valid login session means the browser can remain signed in until the session expires. It does not necessarily mean the person is actively viewing the site at this exact moment.', 'hard-guard-security' ); ?></p>
			<p><a class="button" href="<?php echo esc_url( admin_url( 'admin.php?page=wpguard-logs&tab=active-sessions' ) ); ?>"><?php esc_html_e( 'Refresh sessions', 'hard-guard-security' ); ?></a></p>
		</section>
		<section class="wpguard-panel wpguard-table-wrap">
			<table class="widefat striped wpguard-active-sessions-table">
				<thead><tr>
					<th><?php esc_html_e( 'User', 'hard-guard-security' ); ?></th>
					<th><?php esc_html_e( 'Role', 'hard-guard-security' ); ?></th>
					<th><?php esc_html_e( 'IP address', 'hard-guard-security' ); ?></th>
					<th><?php esc_html_e( 'Device / browser', 'hard-guard-security' ); ?></th>
					<th><?php esc_html_e( 'Logged in', 'hard-guard-security' ); ?></th>
					<th><?php esc_html_e( 'Expires', 'hard-guard-security' ); ?></th>
				</tr></thead>
				<tbody>
				<?php if ( empty( $rows ) ) : ?>
					<tr><td colspan="6"><?php esc_html_e( 'No valid WordPress login sessions were found.', 'hard-guard-security' ); ?></td></tr>
				<?php else : foreach ( $rows as $row ) : $user = $row['user']; ?>
					<tr>
						<td><strong><?php echo esc_html( (string) $user->user_login ); ?></strong><?php if ( '' !== (string) $user->display_name && (string) $user->display_name !== (string) $user->user_login ) : ?><small><?php echo esc_html( (string) $user->display_name ); ?></small><?php endif; ?></td>
						<td><?php echo esc_html( '' !== (string) $row['role'] ? ucfirst( str_replace( '_', ' ', (string) $row['role'] ) ) : '—' ); ?></td>
						<td><code><?php echo esc_html( '' !== (string) $row['ip'] ? (string) $row['ip'] : '—' ); ?></code></td>
						<td><?php echo esc_html( (string) $row['device'] ); ?></td>
						<td><?php echo $row['login'] > 0 ? esc_html( wp_date( 'Y-m-d H:i:s', (int) $row['login'] ) ) : '—'; ?></td>
						<td><?php echo $row['expiration'] > 0 ? esc_html( wp_date( 'Y-m-d H:i:s', (int) $row['expiration'] ) ) : '—'; ?></td>
					</tr>
				<?php endforeach; endif; ?>
				</tbody>
			</table>
		</section>
		<?php
	}

	private function live_traffic(): void {
		WPGUARD_Live_Traffic::activate_monitor();
		$nonce = wp_create_nonce( 'wpguard_live_traffic' );
		?>
		<div id="wpguard-live-traffic" class="wpguard-live-traffic" data-nonce="<?php echo esc_attr( $nonce ); ?>">
			<div class="wpguard-cards wpguard-audit-summary wpguard-live-summary">
				<div class="wpguard-card"><strong data-live-total>0</strong><span><?php esc_html_e( 'Visitors online', 'hard-guard-security' ); ?></span></div>
				<div class="wpguard-card"><strong data-live-guests>0</strong><span><?php esc_html_e( 'Guests', 'hard-guard-security' ); ?></span></div>
				<div class="wpguard-card"><strong data-live-users>0</strong><span><?php esc_html_e( 'Logged-in users', 'hard-guard-security' ); ?></span></div>
				<div class="wpguard-card"><strong class="wpguard-live-dot">●</strong><span><?php esc_html_e( 'On-demand monitoring', 'hard-guard-security' ); ?></span></div>
			</div>
			<section class="wpguard-panel">
				<div class="wpguard-live-heading">
					<div><h2><?php esc_html_e( 'Visitors viewing the website now', 'hard-guard-security' ); ?></h2><p><?php esc_html_e( 'Live monitoring runs only while this tab remains open. After you leave the tab, collection stops automatically within about 40 seconds. The last 75 seconds of activity are displayed (up to 250 visitors); expired temporary records are removed by scheduled cleanup. No Audit Log history is kept.', 'hard-guard-security' ); ?></p></div>
					<span class="wpguard-live-status" data-live-status><?php esc_html_e( 'Starting…', 'hard-guard-security' ); ?></span>
				</div>
				<p class="description"><?php esc_html_e( 'Visitors appear after they load or navigate to a WordPress-rendered page while monitoring is active. Full-page caches or reverse proxies can bypass WordPress, so some cached page views may not appear. Sensitive query parameters are redacted.', 'hard-guard-security' ); ?></p>
			</section>
			<section class="wpguard-panel wpguard-table-wrap">
				<table class="widefat striped wpguard-live-traffic-table">
					<thead><tr>
						<th><?php esc_html_e( 'Visitor', 'hard-guard-security' ); ?></th>
						<th><?php esc_html_e( 'IP address', 'hard-guard-security' ); ?></th>
						<th><?php esc_html_e( 'Current page', 'hard-guard-security' ); ?></th>
						<th><?php esc_html_e( 'Device / browser', 'hard-guard-security' ); ?></th>
						<th><?php esc_html_e( 'Last activity', 'hard-guard-security' ); ?></th>
					</tr></thead>
					<tbody data-live-rows><tr><td colspan="5"><?php esc_html_e( 'Waiting for visitors to load or navigate to a page…', 'hard-guard-security' ); ?></td></tr></tbody>
				</table>
			</section>
		</div>
		<?php
	}

	private function overview(): void {
		global $wpdb;
		$table = WPGUARD_Activator::events_table();
		$day = gmdate( 'Y-m-d H:i:s', time() - DAY_IN_SECONDS );
		$total = (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM %i', $table ) );
		$critical = (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM %i WHERE severity = 'critical' AND created_at >= %s", $table, $day ) );
		$high = (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM %i WHERE severity = 'high' AND created_at >= %s", $table, $day ) );
		$failed = (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM %i WHERE result IN ('failed','blocked','denied') AND created_at >= %s", $table, $day ) );
		$admins = (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM %i WHERE event_type IN ('admin_created','admin_granted','admin_revoked') AND created_at >= %s", $table, $day ) );
		$latest = $wpdb->get_results( $wpdb->prepare( "SELECT id, event_uuid, event_type, severity, category, action, result, ip, username, actor_user_id, actor_username, actor_role, source, http_method, request_path, request_id, object_type, object_id, object_name, message, context, site_id, schema_version, created_at FROM %i WHERE severity IN ('critical','high') ORDER BY id DESC LIMIT 10", $table ) );
		$top_ips = $wpdb->get_results( $wpdb->prepare( "SELECT ip, COUNT(*) AS amount FROM %i WHERE ip <> '' AND created_at >= %s AND event_type IN ('login_failed','lockout','blacklist_block','turnstile_failed','twofa_failed','twofa_locked','geo_access_blocked') GROUP BY ip ORDER BY amount DESC LIMIT 5", $table, $day ) );
		$pending = (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM %i WHERE schema_version = 0', $table ) );
		?>
		<div class="wpguard-cards wpguard-audit-summary">
			<div class="wpguard-card"><strong><?php echo esc_html( number_format_i18n( $critical ) ); ?></strong><span><?php esc_html_e( 'Critical, last 24 hours', 'hard-guard-security' ); ?></span></div>
			<div class="wpguard-card"><strong><?php echo esc_html( number_format_i18n( $high ) ); ?></strong><span><?php esc_html_e( 'High, last 24 hours', 'hard-guard-security' ); ?></span></div>
			<div class="wpguard-card"><strong><?php echo esc_html( number_format_i18n( $failed ) ); ?></strong><span><?php esc_html_e( 'Failed or blocked', 'hard-guard-security' ); ?></span></div>
			<div class="wpguard-card"><strong><?php echo esc_html( number_format_i18n( $admins ) ); ?></strong><span><?php esc_html_e( 'Administrator changes', 'hard-guard-security' ); ?></span></div>
		</div>
		<div class="wpguard-grid wpguard-audit-overview-grid">
			<section class="wpguard-panel">
				<h2><?php esc_html_e( 'Audit Log status', 'hard-guard-security' ); ?></h2>
				<table class="widefat wpguard-key-value"><tbody>
				<tr><th><?php esc_html_e( 'Activity tracking', 'hard-guard-security' ); ?></th><td><?php echo WPGUARD_Settings::get( 'audit_log_enabled' ) ? esc_html__( 'Enabled', 'hard-guard-security' ) : esc_html__( 'Disabled', 'hard-guard-security' ); ?></td></tr>
				<tr><th><?php esc_html_e( 'Stored events', 'hard-guard-security' ); ?></th><td><?php echo esc_html( number_format_i18n( $total ) ); ?></td></tr>
				<tr><th><?php esc_html_e( 'Maximum events', 'hard-guard-security' ); ?></th><td><?php echo esc_html( number_format_i18n( (int) WPGUARD_Settings::get( 'audit_max_events' ) ) ); ?></td></tr>
				<tr><th><?php esc_html_e( 'Legacy events awaiting migration', 'hard-guard-security' ); ?></th><td><?php echo esc_html( number_format_i18n( $pending ) ); ?></td></tr>
				<tr><th><?php esc_html_e( 'Current site ID', 'hard-guard-security' ); ?></th><td><?php echo esc_html( (string) get_current_blog_id() ); ?></td></tr>
				</tbody></table>
			</section>
			<section class="wpguard-panel">
				<h2><?php esc_html_e( 'Most active suspicious IP addresses, last 24 hours', 'hard-guard-security' ); ?></h2>
				<?php if ( empty( $top_ips ) ) : ?><p><?php esc_html_e( 'No suspicious IP activity recorded.', 'hard-guard-security' ); ?></p><?php else : ?>
				<ul class="wpguard-count-list"><?php foreach ( $top_ips as $item ) : ?><li><code><?php echo esc_html( (string) $item->ip ); ?></code><strong><?php echo esc_html( number_format_i18n( (int) $item->amount ) ); ?></strong></li><?php endforeach; ?></ul>
				<?php endif; ?>
				<p><a class="button" href="<?php echo esc_url( admin_url( 'admin.php?page=wpguard-logs&tab=login-security' ) ); ?>"><?php esc_html_e( 'Open login and IP block statistics', 'hard-guard-security' ); ?></a></p>
			</section>
		</div>
		<section class="wpguard-panel wpguard-table-wrap">
			<h2 class="wpguard-panel-title"><?php esc_html_e( 'Latest critical and high-risk events', 'hard-guard-security' ); ?></h2>
			<?php $this->events_table( $latest, false, false ); ?>
		</section>
		<?php
	}

	private function login_security(): void {
		global $wpdb;
		$events = WPGUARD_Activator::events_table();
		$lockouts = WPGUARD_Activator::lockouts_table();
		$range = isset( $_GET['range'] ) ? sanitize_key( wp_unslash( $_GET['range'] ) ) : '24h'; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only report selector.
		if ( ! in_array( $range, array( '24h', '7d', '30d' ), true ) ) {
			$range = '24h';
		}

		$range_seconds = array( '24h' => DAY_IN_SECONDS, '7d' => 7 * DAY_IN_SECONDS, '30d' => 30 * DAY_IN_SECONDS );
		$range_labels = array(
			'24h' => __( 'Last 24 hours', 'hard-guard-security' ),
			'7d'  => __( 'Last 7 days', 'hard-guard-security' ),
			'30d' => __( 'Last 30 days', 'hard-guard-security' ),
		);
		$from = gmdate( 'Y-m-d H:i:s', time() - $range_seconds[ $range ] );
		$day = gmdate( 'Y-m-d H:i:s', time() - DAY_IN_SECONDS );

		$failed = (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM %i WHERE event_type = 'login_failed' AND created_at >= %s", $events, $from ) );
		$lockout_count = (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM %i WHERE event_type = 'lockout' AND created_at >= %s", $events, $from ) );
		$blocked_ips = (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(DISTINCT ip) FROM %i WHERE event_type = 'lockout' AND ip <> '' AND created_at >= %s", $events, $from ) );
		$active_blocks = (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(DISTINCT ip) FROM %i WHERE ip <> '' AND locked_until IS NOT NULL AND locked_until > UTC_TIMESTAMP()", $lockouts ) );

		$top_ips = $wpdb->get_results( $wpdb->prepare(
			"SELECT ip,
				SUM(event_type = 'login_failed') AS failed_logins,
				SUM(event_type = 'lockout') AS lockouts,
				SUM(result IN ('blocked','denied')) AS blocked_events,
				COUNT(*) AS suspicious_events,
				MAX(created_at) AS last_activity
			FROM %i
			WHERE ip <> '' AND created_at >= %s
				AND event_type IN ('login_failed','lockout','blacklist_block','turnstile_failed','twofa_failed','twofa_locked','geo_access_blocked')
			GROUP BY ip
			ORDER BY suspicious_events DESC, lockouts DESC, failed_logins DESC
			LIMIT 10",
			$events,
			$from
		) );

		$active_rows = $wpdb->get_results( $wpdb->prepare(
			"SELECT l.ip,
				GROUP_CONCAT(DISTINCT NULLIF(l.username, '') ORDER BY l.username SEPARATOR ', ') AS usernames,
				MAX(l.locked_until) AS locked_until,
				MAX(l.last_attempt) AS last_attempt,
				MAX(l.lock_level) AS lock_level,
				COALESCE(MAX(e.failed_24h), 0) AS failed_24h
			FROM %i l
			LEFT JOIN (
				SELECT ip, COUNT(*) AS failed_24h
				FROM %i
				WHERE event_type = 'login_failed' AND created_at >= %s
				GROUP BY ip
			) e ON e.ip = l.ip
			WHERE l.ip <> '' AND l.locked_until IS NOT NULL AND l.locked_until > UTC_TIMESTAMP()
			GROUP BY l.ip
			ORDER BY locked_until DESC",
			$lockouts,
			$events,
			$day
		) );

		$bucket_format = '24h' === $range ? '%Y-%m-%d %H' : '%Y-%m-%d';
		$chart_rows = $wpdb->get_results( $wpdb->prepare(
			"SELECT DATE_FORMAT(created_at, %s) AS bucket,
				SUM(event_type = 'login_failed') AS failed,
				SUM(event_type = 'lockout') AS lockouts
			FROM %i
			WHERE created_at >= %s AND event_type IN ('login_failed','lockout')
			GROUP BY bucket
			ORDER BY bucket ASC",
			$bucket_format,
			$events,
			$from
		) );
		$chart = $this->login_chart_data( (array) $chart_rows, $range );
		?>
		<div class="wpguard-audit-range-tabs" aria-label="<?php esc_attr_e( 'Statistics period', 'hard-guard-security' ); ?>">
			<?php foreach ( array( '24h' => __( '24 h', 'hard-guard-security' ), '7d' => __( '7 days', 'hard-guard-security' ), '30d' => __( '30 days', 'hard-guard-security' ) ) as $slug => $label ) : ?>
				<a class="button <?php echo $range === $slug ? 'button-primary' : ''; ?>" href="<?php echo esc_url( admin_url( 'admin.php?page=wpguard-logs&tab=login-security&range=' . $slug ) ); ?>"><?php echo esc_html( $label ); ?></a>
			<?php endforeach; ?>
		</div>
		<div class="wpguard-cards wpguard-audit-summary">
			<a class="wpguard-card wpguard-card-link" href="<?php echo esc_url( admin_url( 'admin.php?page=wpguard-logs&tab=events&search=login_failed' ) ); ?>"><strong><?php echo esc_html( number_format_i18n( $failed ) ); ?></strong><span><?php esc_html_e( 'Failed logins', 'hard-guard-security' ); ?></span><small><?php echo esc_html( $range_labels[ $range ] ); ?></small></a>
			<a class="wpguard-card wpguard-card-link" href="<?php echo esc_url( admin_url( 'admin.php?page=wpguard-logs&tab=events&search=lockout' ) ); ?>"><strong><?php echo esc_html( number_format_i18n( $lockout_count ) ); ?></strong><span><?php esc_html_e( 'Lockouts', 'hard-guard-security' ); ?></span><small><?php echo esc_html( $range_labels[ $range ] ); ?></small></a>
			<div class="wpguard-card"><strong><?php echo esc_html( number_format_i18n( $blocked_ips ) ); ?></strong><span><?php esc_html_e( 'Unique blocked IPs', 'hard-guard-security' ); ?></span><small><?php echo esc_html( $range_labels[ $range ] ); ?></small></div>
			<div class="wpguard-card"><strong><?php echo esc_html( number_format_i18n( $active_blocks ) ); ?></strong><span><?php esc_html_e( 'Active IP lockouts now', 'hard-guard-security' ); ?></span><small><?php esc_html_e( 'Current rate-limiter state', 'hard-guard-security' ); ?></small></div>
		</div>

		<section class="wpguard-panel wpguard-login-chart-panel">
			<div class="wpguard-dashboard-audit-header">
				<div><h2><?php esc_html_e( 'Failed logins and lockouts', 'hard-guard-security' ); ?></h2><p class="description"><?php echo esc_html( $range_labels[ $range ] ); ?></p></div>
				<div class="wpguard-login-chart-legend"><span class="wpguard-login-chart-key wpguard-login-chart-failed"><?php esc_html_e( 'Failed logins', 'hard-guard-security' ); ?></span><span class="wpguard-login-chart-key wpguard-login-chart-lockout"><?php esc_html_e( 'Lockouts', 'hard-guard-security' ); ?></span></div>
			</div>
			<?php $this->render_login_chart( $chart ); ?>
		</section>

		<div class="wpguard-grid wpguard-login-security-grid">
			<section class="wpguard-panel wpguard-table-wrap">
				<h2 class="wpguard-panel-title"><?php esc_html_e( 'Most active suspicious IP addresses', 'hard-guard-security' ); ?></h2>
				<table class="widefat striped wpguard-login-security-table"><thead><tr>
					<th><?php esc_html_e( 'IP address', 'hard-guard-security' ); ?></th>
					<th><?php esc_html_e( 'Failed logins', 'hard-guard-security' ); ?></th>
					<th><?php esc_html_e( 'Lockouts', 'hard-guard-security' ); ?></th>
					<th><?php esc_html_e( 'Blocked events', 'hard-guard-security' ); ?></th>
					<th><?php esc_html_e( 'Last activity', 'hard-guard-security' ); ?></th>
					<th><?php esc_html_e( 'Events', 'hard-guard-security' ); ?></th>
				</tr></thead><tbody>
				<?php if ( empty( $top_ips ) ) : ?><tr><td colspan="6"><?php esc_html_e( 'No suspicious IP activity recorded in this period.', 'hard-guard-security' ); ?></td></tr><?php else : foreach ( $top_ips as $row ) : ?>
				<tr>
					<td><code><?php echo esc_html( (string) $row->ip ); ?></code></td>
					<td><?php echo esc_html( number_format_i18n( (int) $row->failed_logins ) ); ?></td>
					<td><?php echo esc_html( number_format_i18n( (int) $row->lockouts ) ); ?></td>
					<td><?php echo esc_html( number_format_i18n( (int) $row->blocked_events ) ); ?></td>
					<td><?php echo esc_html( $this->display_time( (string) $row->last_activity ) ); ?></td>
					<td><a href="<?php echo esc_url( admin_url( 'admin.php?page=wpguard-logs&tab=events&ip=' . rawurlencode( (string) $row->ip ) ) ); ?>"><?php esc_html_e( 'View events', 'hard-guard-security' ); ?></a></td>
				</tr>
				<?php endforeach; endif; ?>
				</tbody></table>
			</section>

			<section class="wpguard-panel wpguard-table-wrap" id="wpguard-active-lockouts">
				<h2 class="wpguard-panel-title"><?php esc_html_e( 'Active IP lockouts', 'hard-guard-security' ); ?></h2>
				<table class="widefat striped wpguard-login-security-table"><thead><tr>
					<th><?php esc_html_e( 'IP address', 'hard-guard-security' ); ?></th>
					<th><?php esc_html_e( 'Failed logins / 24 h', 'hard-guard-security' ); ?></th>
					<th><?php esc_html_e( 'Usernames', 'hard-guard-security' ); ?></th>
					<th><?php esc_html_e( 'Level', 'hard-guard-security' ); ?></th>
					<th><?php esc_html_e( 'Blocked until', 'hard-guard-security' ); ?></th>
					<th><?php esc_html_e( 'Last attempt', 'hard-guard-security' ); ?></th>
				</tr></thead><tbody>
				<?php if ( empty( $active_rows ) ) : ?><tr><td colspan="6"><?php esc_html_e( 'There are no active IP lockouts.', 'hard-guard-security' ); ?></td></tr><?php else : foreach ( $active_rows as $row ) : ?>
				<tr>
					<td><code><?php echo esc_html( (string) $row->ip ); ?></code></td>
					<td><?php echo esc_html( number_format_i18n( (int) $row->failed_24h ) ); ?></td>
					<td><?php echo esc_html( '' !== trim( (string) $row->usernames ) ? (string) $row->usernames : '—' ); ?></td>
					<td><?php echo esc_html( number_format_i18n( (int) $row->lock_level ) ); ?></td>
					<td><?php echo esc_html( $this->display_time( (string) $row->locked_until ) ); ?></td>
					<td><?php echo esc_html( $this->display_time( (string) $row->last_attempt ) ); ?></td>
				</tr>
				<?php endforeach; endif; ?>
				</tbody></table>
			</section>
		</div>
		<?php
	}

	/** @param object[] $rows @return array<int,array{label:string,failed:int,lockouts:int}> */
	private function login_chart_data( array $rows, string $range ): array {
		$points = array();
		if ( '24h' === $range ) {
			$end = strtotime( gmdate( 'Y-m-d H:00:00' ) . ' UTC' );
			$start = $end - ( 23 * HOUR_IN_SECONDS );
			for ( $i = 0; $i < 24; $i++ ) {
				$timestamp = $start + ( $i * HOUR_IN_SECONDS );
				$key = gmdate( 'Y-m-d H', $timestamp );
				$points[ $key ] = array( 'label' => gmdate( 'H:00', $timestamp ), 'failed' => 0, 'lockouts' => 0 );
			}
			foreach ( $rows as $row ) {
				$key = (string) $row->bucket;
				if ( ! isset( $points[ $key ] ) ) { continue; }
				$points[ $key ]['failed'] = (int) $row->failed;
				$points[ $key ]['lockouts'] = (int) $row->lockouts;
			}
		} else {
			$days = '7d' === $range ? 7 : 30;
			$end = strtotime( gmdate( 'Y-m-d 00:00:00' ) . ' UTC' );
			$start = $end - ( ( $days - 1 ) * DAY_IN_SECONDS );
			for ( $i = 0; $i < $days; $i++ ) {
				$timestamp = $start + ( $i * DAY_IN_SECONDS );
				$key = gmdate( 'Y-m-d', $timestamp );
				$points[ $key ] = array( 'label' => gmdate( 'm-d', $timestamp ), 'failed' => 0, 'lockouts' => 0 );
			}
			foreach ( $rows as $row ) {
				$key = (string) $row->bucket;
				if ( ! isset( $points[ $key ] ) ) { continue; }
				$points[ $key ]['failed'] = (int) $row->failed;
				$points[ $key ]['lockouts'] = (int) $row->lockouts;
			}
		}
		return array_values( $points );
	}

	/** @param array<int,array{label:string,failed:int,lockouts:int}> $points */
	private function render_login_chart( array $points ): void {
		$max = 1;
		foreach ( $points as $point ) {
			$max = max( $max, (int) $point['failed'], (int) $point['lockouts'] );
		}
		?>
		<div class="wpguard-login-chart" style="--wpguard-chart-columns: <?php echo esc_attr( (string) max( 1, count( $points ) ) ); ?>;">
			<?php foreach ( $points as $index => $point ) :
				$failed_height = 0 === (int) $point['failed'] ? 0 : max( 2, (int) round( ( (int) $point['failed'] / $max ) * 100 ) );
				$lockout_height = 0 === (int) $point['lockouts'] ? 0 : max( 2, (int) round( ( (int) $point['lockouts'] / $max ) * 100 ) );
				$show_label = count( $points ) <= 12 || 0 === $index % ( count( $points ) > 24 ? 5 : 4 ) || $index === count( $points ) - 1;
				?>
				<div class="wpguard-login-chart-column" aria-label="<?php echo esc_attr( sprintf( __( '%1$s: %2$d failed logins, %3$d lockouts', 'hard-guard-security' ), $point['label'], (int) $point['failed'], (int) $point['lockouts'] ) ); ?>">
					<div class="wpguard-login-chart-bars">
						<span class="wpguard-login-chart-bar wpguard-login-chart-failed" style="height: <?php echo esc_attr( (string) $failed_height ); ?>%;" title="<?php echo esc_attr( sprintf( __( '%d failed logins', 'hard-guard-security' ), (int) $point['failed'] ) ); ?>"></span>
						<span class="wpguard-login-chart-bar wpguard-login-chart-lockout" style="height: <?php echo esc_attr( (string) $lockout_height ); ?>%;" title="<?php echo esc_attr( sprintf( __( '%d lockouts', 'hard-guard-security' ), (int) $point['lockouts'] ) ); ?>"></span>
					</div>
					<span class="wpguard-login-chart-label"><?php echo $show_label ? esc_html( $point['label'] ) : '&nbsp;'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Static nbsp for chart spacing. ?></span>
				</div>
			<?php endforeach; ?>
		</div>
		<?php
	}

	private function events(): void {
		global $wpdb;
		$page = max( 1, isset( $_GET['paged'] ) ? absint( $_GET['paged'] ) : 1 ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended
		$per_page = max( 10, min( 200, (int) WPGUARD_Settings::get( 'audit_events_per_page' ) ) );
		$filters = $this->filters_from_request();
		$args = $this->filter_query_args( $filters );
		$table = WPGUARD_Activator::events_table();
		$total = (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM %i WHERE (%s = '' OR created_at >= %s)
			AND (%s = '' OR created_at <= %s)
			AND (%s = '' OR severity = %s)
			AND (%s = '' OR actor_username LIKE %s OR username LIKE %s)
			AND (%s = '' OR ip = %s)
			AND (%s = '' OR source = %s)
			AND (%s = '' OR category = %s)
			AND (%s = '' OR result = %s)
			AND (%s = '' OR request_id = %s)
			AND (%d = 0 OR id = %d)
			AND (%s = '' OR event_type LIKE %s OR action LIKE %s OR actor_username LIKE %s OR username LIKE %s OR object_name LIKE %s OR object_id LIKE %s OR message LIKE %s)", $table, ...$args ) );
		$rows = $wpdb->get_results( $wpdb->prepare( "SELECT id, event_uuid, event_type, severity, category, action, result, ip, username, actor_user_id, actor_username, actor_role, source, http_method, request_path, request_id, object_type, object_id, object_name, message, context, site_id, schema_version, created_at FROM %i WHERE (%s = '' OR created_at >= %s)
			AND (%s = '' OR created_at <= %s)
			AND (%s = '' OR severity = %s)
			AND (%s = '' OR actor_username LIKE %s OR username LIKE %s)
			AND (%s = '' OR ip = %s)
			AND (%s = '' OR source = %s)
			AND (%s = '' OR category = %s)
			AND (%s = '' OR result = %s)
			AND (%s = '' OR request_id = %s)
			AND (%d = 0 OR id = %d)
			AND (%s = '' OR event_type LIKE %s OR action LIKE %s OR actor_username LIKE %s OR username LIKE %s OR object_name LIKE %s OR object_id LIKE %s OR message LIKE %s) ORDER BY id DESC LIMIT %d OFFSET %d", $table, ...array_merge( $args, array( $per_page, ( $page - 1 ) * $per_page ) ) ) );
		?>
		<section class="wpguard-panel wpguard-audit-filters">
			<form method="get">
				<input type="hidden" name="page" value="wpguard-logs"><input type="hidden" name="tab" value="events">
				<?php $this->filter_fields( $filters ); ?>
				<div class="wpguard-filter-actions"><button class="button button-primary" type="submit"><?php esc_html_e( 'Apply filters', 'hard-guard-security' ); ?></button><a class="button" href="<?php echo esc_url( admin_url( 'admin.php?page=wpguard-logs&tab=events' ) ); ?>"><?php esc_html_e( 'Reset', 'hard-guard-security' ); ?></a></div>
			</form>
		</section>
		<?php /* translators: %s: runtime value shown in this message. */ ?>
		<p class="wpguard-audit-result-count"><?php echo esc_html( sprintf( _n( '%s matching event', '%s matching events', $total, 'hard-guard-security' ), number_format_i18n( $total ) ) ); ?></p>
		<section class="wpguard-panel wpguard-table-wrap">
			<?php $this->events_table( $rows, true, false ); ?>
		</section>
		<?php
		$base = add_query_arg( array_merge( array( 'page' => 'wpguard-logs', 'tab' => 'events', 'paged' => '%#%' ), array_filter( $filters, static function ( $value ): bool { return '' !== (string) $value; } ) ), admin_url( 'admin.php' ) );
		echo wp_kses_post( paginate_links( array( 'base' => $base, 'format' => '', 'current' => $page, 'total' => max( 1, (int) ceil( $total / $per_page ) ) ) ) );
	}

	/** @param object[] $rows */
	private function events_table( array $rows, bool $dialogs, bool $show_site ): void {
		$dialog_html = '';
		?>
		<table class="widefat striped wpguard-audit-events"><thead><tr>
			<th><?php esc_html_e( 'Time', 'hard-guard-security' ); ?></th>
			<th><?php esc_html_e( 'Level', 'hard-guard-security' ); ?></th>
			<th><?php esc_html_e( 'Event', 'hard-guard-security' ); ?></th>
			<th><?php esc_html_e( 'User', 'hard-guard-security' ); ?></th>
			<th><?php esc_html_e( 'IP', 'hard-guard-security' ); ?></th>
			<th><?php esc_html_e( 'Object', 'hard-guard-security' ); ?></th>
			<th><?php esc_html_e( 'Result', 'hard-guard-security' ); ?></th>
			<?php if ( $show_site ) : ?><th><?php esc_html_e( 'Site', 'hard-guard-security' ); ?></th><?php endif; ?>
		</tr></thead><tbody>
		<?php if ( empty( $rows ) ) : ?>
			<tr><td colspan="<?php echo $show_site ? '8' : '7'; ?>"><?php esc_html_e( 'No events match the selected filters.', 'hard-guard-security' ); ?></td></tr>
		<?php else : foreach ( $rows as $row ) :
			$meta = WPGUARD_Event_Registry::get( (string) $row->event_type );
			$dialog_id = 'wpguard-event-' . (int) $row->id . '-' . (int) ( $row->_blog_id ?? 0 );
			?>
			<tr class="<?php echo $dialogs ? 'wpguard-audit-event-row' : ''; ?>" <?php echo $dialogs ? 'tabindex="0" role="button" data-audit-dialog="' . esc_attr( $dialog_id ) . '"' : ''; ?>>
				<td><span title="<?php echo esc_attr( (string) $row->created_at . ' UTC' ); ?>"><?php echo esc_html( $this->display_time( (string) $row->created_at ) ); ?></span></td>
				<td><?php $this->severity_badge( (string) $row->severity ); ?></td>
				<td><strong><?php echo esc_html( (string) $meta['label'] ); ?></strong><br><code><?php echo esc_html( (string) $row->event_type ); ?></code></td>
				<td><?php echo esc_html( '' !== (string) $row->actor_username ? (string) $row->actor_username : (string) $row->username ); ?><?php if ( ! empty( $row->actor_role ) ) : ?><br><small><?php echo esc_html( (string) $row->actor_role ); ?></small><?php endif; ?></td>
				<td><code><?php echo esc_html( '' !== (string) $row->ip ? (string) $row->ip : '—' ); ?></code></td>
				<td><?php echo esc_html( $this->object_label( $row ) ); ?></td>
				<td><?php $this->result_badge( (string) $row->result ); ?></td>
				<?php if ( $show_site ) : ?><td><?php echo esc_html( (string) ( $row->_site_name ?? $row->site_id ) ); ?></td><?php endif; ?>
			</tr>
			<?php if ( $dialogs ) { ob_start(); $this->event_dialog( $row, $dialog_id ); $dialog_html .= (string) ob_get_clean(); } ?>
		<?php endforeach; endif; ?>
		</tbody></table>
		<?php echo $dialog_html; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped ?>
		<?php
	}

	/** @param object $row */
	private function event_dialog( $row, string $dialog_id ): void {
		$context = json_decode( (string) $row->context, true );
		$context = is_array( $context ) ? $context : array();
		$meta = WPGUARD_Event_Registry::get( (string) $row->event_type );
		$message = (string) $row->message;
		if ( '' !== $message && class_exists( 'WPGUARD_Language', false ) ) {
			$message = WPGUARD_Language::translate_stored_catalog_text( $message );
		}
		?>
		<dialog id="<?php echo esc_attr( $dialog_id ); ?>" class="wpguard-audit-dialog">
			<div class="wpguard-audit-dialog-header"><div><span class="wpguard-audit-kicker"><?php echo esc_html( strtoupper( $this->severity_label( (string) $row->severity ) ) ); ?></span><h2><?php echo esc_html( (string) $meta['label'] ); ?></h2></div><button type="button" class="button-link wpguard-audit-dialog-close" aria-label="<?php esc_attr_e( 'Close event details', 'hard-guard-security' ); ?>">×</button></div>
			<div class="wpguard-audit-detail-grid">
				<section><h3><?php esc_html_e( 'Summary', 'hard-guard-security' ); ?></h3><dl>
					<dt><?php esc_html_e( 'Event ID', 'hard-guard-security' ); ?></dt><dd><?php echo esc_html( (string) $row->id ); ?></dd>
					<dt><?php esc_html_e( 'Event UUID', 'hard-guard-security' ); ?></dt><dd><code><?php echo esc_html( (string) $row->event_uuid ); ?></code></dd>
					<dt><?php esc_html_e( 'Time', 'hard-guard-security' ); ?></dt><dd><?php echo esc_html( (string) $row->created_at ); ?> UTC</dd>
					<dt><?php esc_html_e( 'Category', 'hard-guard-security' ); ?></dt><dd><?php echo esc_html( $this->category_label( (string) $row->category ) ); ?></dd>
					<dt><?php esc_html_e( 'Action', 'hard-guard-security' ); ?></dt><dd><?php echo esc_html( (string) $row->action ); ?></dd>
					<dt><?php esc_html_e( 'Result', 'hard-guard-security' ); ?></dt><dd><?php echo esc_html( $this->result_label( (string) $row->result ) ); ?></dd>
				</dl></section>
				<section><h3><?php esc_html_e( 'Actor and target', 'hard-guard-security' ); ?></h3><dl>
					<dt><?php esc_html_e( 'Actor', 'hard-guard-security' ); ?></dt><dd><?php echo esc_html( '' !== (string) $row->actor_username ? (string) $row->actor_username : ( '' !== (string) $row->username ? (string) $row->username : '—' ) ); ?></dd>
					<dt><?php esc_html_e( 'Actor role', 'hard-guard-security' ); ?></dt><dd><?php echo esc_html( '' !== (string) $row->actor_role ? (string) $row->actor_role : '—' ); ?></dd>
					<dt><?php esc_html_e( 'Actor user ID', 'hard-guard-security' ); ?></dt><dd><?php echo esc_html( (string) $row->actor_user_id ); ?></dd>
					<dt><?php esc_html_e( 'Source', 'hard-guard-security' ); ?></dt><dd><?php echo esc_html( $this->source_label( (string) $row->source ) ); ?></dd>
					<dt><?php esc_html_e( 'IP', 'hard-guard-security' ); ?></dt><dd><code><?php echo esc_html( '' !== (string) $row->ip ? (string) $row->ip : '—' ); ?></code></dd>
					<dt><?php esc_html_e( 'Object', 'hard-guard-security' ); ?></dt><dd><?php echo esc_html( $this->object_label( $row ) ); ?></dd>
				</dl></section>
			</div>
			<section><h3><?php esc_html_e( 'Technical details', 'hard-guard-security' ); ?></h3><dl class="wpguard-audit-tech-details">
				<dt><?php esc_html_e( 'Method', 'hard-guard-security' ); ?></dt><dd><?php echo esc_html( '' !== (string) $row->http_method ? (string) $row->http_method : '—' ); ?></dd>
				<dt><?php esc_html_e( 'Request path', 'hard-guard-security' ); ?></dt><dd><code><?php echo esc_html( '' !== (string) $row->request_path ? (string) $row->request_path : '—' ); ?></code></dd>
				<dt><?php esc_html_e( 'Request ID', 'hard-guard-security' ); ?></dt><dd><code><?php echo esc_html( '' !== (string) $row->request_id ? (string) $row->request_id : '—' ); ?></code></dd>
				<dt><?php esc_html_e( 'Message', 'hard-guard-security' ); ?></dt><dd><?php echo esc_html( $message ); ?></dd>
			</dl></section>
			<?php if ( ! empty( $context ) ) : ?><details open><summary><?php esc_html_e( 'Additional context', 'hard-guard-security' ); ?></summary><pre class="wpguard-code-block"><code><?php echo esc_html( wp_json_encode( $context, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE ) ); ?></code></pre></details><?php endif; ?>
			<?php if ( '' !== (string) $row->request_id ) : ?><p><a class="button" href="<?php echo esc_url( admin_url( 'admin.php?page=wpguard-logs&tab=events&request_id=' . rawurlencode( (string) $row->request_id ) ) ); ?>"><?php esc_html_e( 'Show related events from this request', 'hard-guard-security' ); ?></a></p><?php endif; ?>
		</dialog>
		<?php
	}

	private function alert_rules(): void {
		$this->guard( 'wpguard_manage_audit_log' );
		global $wpdb;
		$table = WPGUARD_Activator::alert_rules_table();
		$rules = $wpdb->get_results( $wpdb->prepare( 'SELECT id, name, enabled, event_type, category, min_severity, result, threshold_count, window_minutes, group_by, cooldown_minutes, recipients, last_triggered_at, created_at, updated_at FROM %i ORDER BY enabled DESC, id ASC', $table ) );
		$edit_id = isset( $_GET['rule_id'] ) ? absint( $_GET['rule_id'] ) : 0; // phpcs:ignore WordPress.Security.NonceVerification.Recommended
		$editing = $edit_id > 0 ? $wpdb->get_row( $wpdb->prepare( 'SELECT id, name, enabled, event_type, category, min_severity, result, threshold_count, window_minutes, group_by, cooldown_minutes, recipients, last_triggered_at, created_at, updated_at FROM %i WHERE id = %d', $table, $edit_id ) ) : null;
		?>
		<section class="wpguard-panel wpguard-table-wrap"><h2 class="wpguard-panel-title"><?php esc_html_e( 'Alert rules', 'hard-guard-security' ); ?></h2>
		<table class="widefat striped"><thead><tr><th><?php esc_html_e( 'Rule', 'hard-guard-security' ); ?></th><th><?php esc_html_e( 'Status', 'hard-guard-security' ); ?></th><th><?php esc_html_e( 'Condition', 'hard-guard-security' ); ?></th><th><?php esc_html_e( 'Threshold', 'hard-guard-security' ); ?></th><th><?php esc_html_e( 'Cooldown', 'hard-guard-security' ); ?></th><th><?php esc_html_e( 'Actions', 'hard-guard-security' ); ?></th></tr></thead><tbody>
		<?php foreach ( (array) $rules as $rule ) : ?>
		<?php /* translators: %s, %d: runtime value shown in this message. */ ?>
		<tr><td><strong><?php echo esc_html( (string) $rule->name ); ?></strong><?php if ( ! empty( $rule->last_triggered_at ) ) : ?><br><small><?php echo esc_html( sprintf( __( 'Last triggered: %s UTC', 'hard-guard-security' ), (string) $rule->last_triggered_at ) ); ?></small><?php endif; ?></td><td><?php echo $rule->enabled ? esc_html__( 'Enabled', 'hard-guard-security' ) : esc_html__( 'Disabled', 'hard-guard-security' ); ?></td><td><code><?php echo esc_html( '' !== (string) $rule->event_type ? (string) $rule->event_type : ( '' !== (string) $rule->category ? 'category:' . (string) $rule->category : 'all events' ) ); ?></code><br><?php echo esc_html( '≥ ' . $this->severity_label( (string) $rule->min_severity ) . ( '' !== (string) $rule->result ? ', ' . $this->result_label( (string) $rule->result ) : '' ) ); ?></td><td><?php echo esc_html( sprintf( '%d / %d min, %s', (int) $rule->threshold_count, (int) $rule->window_minutes, $this->group_label( (string) $rule->group_by ) ) ); ?></td><td><?php echo esc_html( sprintf( _n( '%d minute', '%d minutes', (int) $rule->cooldown_minutes, 'hard-guard-security' ), (int) $rule->cooldown_minutes ) ); ?></td><td><a class="button button-small" href="<?php echo esc_url( admin_url( 'admin.php?page=wpguard-logs&tab=alert-rules&rule_id=' . (int) $rule->id ) ); ?>"><?php esc_html_e( 'Edit', 'hard-guard-security' ); ?></a> <form class="wpguard-inline-delete" method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" data-wpguard-confirm="<?php echo esc_attr( __( 'Delete this alert rule?', 'hard-guard-security' ) ); ?>"><input type="hidden" name="action" value="wpguard_audit_delete_rule"><input type="hidden" name="rule_id" value="<?php echo esc_attr( (string) $rule->id ); ?>"><?php wp_nonce_field( 'wpguard_audit_delete_rule' ); ?><button class="button button-small button-link-delete" type="submit"><?php esc_html_e( 'Delete', 'hard-guard-security' ); ?></button></form></td></tr>
		<?php endforeach; ?>
		</tbody></table></section>
		<section class="wpguard-panel"><h2><?php echo $editing ? esc_html__( 'Edit alert rule', 'hard-guard-security' ) : esc_html__( 'Create alert rule', 'hard-guard-security' ); ?></h2>
		<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>"><input type="hidden" name="action" value="wpguard_audit_save_rule"><input type="hidden" name="rule_id" value="<?php echo esc_attr( (string) ( $editing->id ?? 0 ) ); ?>"><?php wp_nonce_field( 'wpguard_audit_save_rule' ); ?>
		<label><?php esc_html_e( 'Name', 'hard-guard-security' ); ?><input required type="text" name="name" value="<?php echo esc_attr( (string) ( $editing->name ?? '' ) ); ?>"></label>
		<label class="wpguard-check"><input type="checkbox" name="enabled" value="1" <?php checked( (int) ( $editing->enabled ?? 0 ), 1 ); ?>> <?php esc_html_e( 'Enable this rule', 'hard-guard-security' ); ?></label>
		<div class="wpguard-grid">
		<label><?php esc_html_e( 'Specific event type (optional)', 'hard-guard-security' ); ?><select name="event_type"><option value=""><?php esc_html_e( 'Any event type', 'hard-guard-security' ); ?></option><?php foreach ( WPGUARD_Event_Registry::all() as $type => $meta ) : ?><option value="<?php echo esc_attr( $type ); ?>" <?php selected( (string) ( $editing->event_type ?? '' ), $type ); ?>><?php echo esc_html( $meta['label'] . ' (' . $type . ')' ); ?></option><?php endforeach; ?></select></label>
		<label><?php esc_html_e( 'Category (used when event type is empty)', 'hard-guard-security' ); ?><select name="category"><option value=""><?php esc_html_e( 'Any category', 'hard-guard-security' ); ?></option><?php foreach ( WPGUARD_Event_Registry::categories() as $category ) : ?><option value="<?php echo esc_attr( $category ); ?>" <?php selected( (string) ( $editing->category ?? '' ), $category ); ?>><?php echo esc_html( $this->category_label( $category ) ); ?></option><?php endforeach; ?></select></label>
		<label><?php esc_html_e( 'Minimum severity', 'hard-guard-security' ); ?><select name="min_severity"><?php foreach ( WPGUARD_Event_Registry::severities() as $severity ) : ?><option value="<?php echo esc_attr( $severity ); ?>" <?php selected( (string) ( $editing->min_severity ?? 'high' ), $severity ); ?>><?php echo esc_html( $this->severity_label( $severity ) ); ?></option><?php endforeach; ?></select></label>
		<label><?php esc_html_e( 'Result', 'hard-guard-security' ); ?><select name="result"><option value=""><?php esc_html_e( 'Any result', 'hard-guard-security' ); ?></option><?php foreach ( WPGUARD_Event_Registry::results() as $result ) : ?><option value="<?php echo esc_attr( $result ); ?>" <?php selected( (string) ( $editing->result ?? '' ), $result ); ?>><?php echo esc_html( $this->result_label( $result ) ); ?></option><?php endforeach; ?></select></label>
		<label><?php esc_html_e( 'Threshold count', 'hard-guard-security' ); ?><input type="number" min="1" max="10000" name="threshold_count" value="<?php echo esc_attr( (string) ( $editing->threshold_count ?? 1 ) ); ?>"></label>
		<label><?php esc_html_e( 'Time window (minutes)', 'hard-guard-security' ); ?><input type="number" min="1" max="10080" name="window_minutes" value="<?php echo esc_attr( (string) ( $editing->window_minutes ?? 10 ) ); ?>"></label>
		<label><?php esc_html_e( 'Group threshold by', 'hard-guard-security' ); ?><select name="group_by"><?php foreach ( array( 'all' => __( 'All matching events', 'hard-guard-security' ), 'ip' => __( 'IP address', 'hard-guard-security' ), 'actor' => __( 'Actor', 'hard-guard-security' ), 'object' => __( 'Object', 'hard-guard-security' ) ) as $value => $label ) : ?><option value="<?php echo esc_attr( $value ); ?>" <?php selected( (string) ( $editing->group_by ?? 'all' ), $value ); ?>><?php echo esc_html( $label ); ?></option><?php endforeach; ?></select></label>
		<label><?php esc_html_e( 'Cooldown (minutes)', 'hard-guard-security' ); ?><input type="number" min="0" max="10080" name="cooldown_minutes" value="<?php echo esc_attr( (string) ( $editing->cooldown_minutes ?? 30 ) ); ?>"></label>
		</div>
		<label><?php esc_html_e( 'Recipients (optional)', 'hard-guard-security' ); ?><textarea name="recipients" rows="3"><?php echo esc_textarea( (string) ( $editing->recipients ?? '' ) ); ?></textarea><span class="description"><?php esc_html_e( 'Leave empty to use the notification recipients configured in Hard Guard Security.', 'hard-guard-security' ); ?></span></label>
		<?php submit_button( $editing ? __( 'Update rule', 'hard-guard-security' ) : __( 'Create rule', 'hard-guard-security' ) ); ?>
		</form></section>
		<?php
	}

	private function retention(): void {
		$this->guard( 'wpguard_manage_audit_log' );
		?>
		<section class="wpguard-panel"><h2><?php esc_html_e( 'Retention by severity', 'hard-guard-security' ); ?></h2><p><?php esc_html_e( 'Older events are removed daily in batches. Higher-risk records can be retained longer than informational activity.', 'hard-guard-security' ); ?></p>
		<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>"><input type="hidden" name="action" value="wpguard_audit_save_retention"><?php wp_nonce_field( 'wpguard_audit_save_retention' ); ?>
		<div class="wpguard-grid"><?php foreach ( WPGUARD_Event_Registry::severities() as $severity ) : ?><label><?php echo esc_html( $this->severity_label( $severity ) . ' — ' . __( 'days', 'hard-guard-security' ) ); ?><input type="number" min="1" max="3650" name="retention_<?php echo esc_attr( $severity ); ?>" value="<?php echo esc_attr( (string) WPGUARD_Settings::get( 'audit_retention_' . $severity ) ); ?>"></label><?php endforeach; ?><label><?php esc_html_e( 'Maximum stored events', 'hard-guard-security' ); ?><input type="number" min="1000" max="1000000" step="1000" name="max_events" value="<?php echo esc_attr( (string) WPGUARD_Settings::get( 'audit_max_events' ) ); ?>"></label></div>
		<?php submit_button( __( 'Save retention', 'hard-guard-security' ) ); ?></form></section>
		<?php if ( current_user_can( 'wpguard_delete_audit_log' ) ) : ?>
		<section class="wpguard-panel wpguard-danger-zone"><h2><?php esc_html_e( 'Delete Audit Log records', 'hard-guard-security' ); ?></h2><p><?php esc_html_e( 'This removes the current records. Hard Guard Security will immediately create a new critical event recording who performed the purge.', 'hard-guard-security' ); ?></p>
		<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>"><input type="hidden" name="action" value="wpguard_audit_purge"><?php wp_nonce_field( 'wpguard_audit_purge' ); ?><label><?php esc_html_e( 'Current WordPress password', 'hard-guard-security' ); ?><input required type="password" name="current_password" autocomplete="current-password"></label><label><?php esc_html_e( 'Type DELETE to confirm', 'hard-guard-security' ); ?><input required type="text" name="confirmation" autocomplete="off"></label><?php submit_button( __( 'Delete all Audit Log records', 'hard-guard-security' ), 'delete' ); ?></form></section>
		<?php endif; ?>
		<?php
	}

	private function export_page(): void {
		$this->guard( 'wpguard_export_audit_log' );
		$filters = $this->filters_from_request();
		?>
		<section class="wpguard-panel"><h2><?php esc_html_e( 'Export Audit Log', 'hard-guard-security' ); ?></h2><p><?php esc_html_e( 'Export filtered records as CSV or JSON. Request paths exclude query strings, and known secret fields are redacted before storage.', 'hard-guard-security' ); ?></p>
		<form method="get" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>"><input type="hidden" name="action" value="wpguard_audit_export"><?php wp_nonce_field( 'wpguard_audit_export' ); ?><?php $this->filter_fields( $filters ); ?><label><?php esc_html_e( 'Format', 'hard-guard-security' ); ?><select name="format"><option value="csv">CSV</option><option value="json">JSON</option></select></label><?php submit_button( __( 'Download export', 'hard-guard-security' ) ); ?></form></section>
		<?php
	}

	private function settings_page(): void {
		$this->guard( 'wpguard_manage_audit_log' );
		?>
		<section class="wpguard-panel"><h2><?php esc_html_e( 'Audit Log settings', 'hard-guard-security' ); ?></h2>
		<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>"><input type="hidden" name="action" value="wpguard_audit_save_settings"><?php wp_nonce_field( 'wpguard_audit_save_settings' ); ?>
		<label class="wpguard-check"><input type="checkbox" name="audit_log_enabled" value="1" <?php checked( (int) WPGUARD_Settings::get( 'audit_log_enabled' ), 1 ); ?>> <?php esc_html_e( 'Track WordPress activity in addition to Hard Guard Security security events', 'hard-guard-security' ); ?></label>
		<label class="wpguard-check"><input type="checkbox" name="audit_log_content" value="1" <?php checked( (int) WPGUARD_Settings::get( 'audit_log_content' ), 1 ); ?>> <?php esc_html_e( 'Record posts, pages and custom post types', 'hard-guard-security' ); ?></label>
		<label class="wpguard-check"><input type="checkbox" name="audit_log_comments" value="1" <?php checked( (int) WPGUARD_Settings::get( 'audit_log_comments' ), 1 ); ?>> <?php esc_html_e( 'Record comment creation, moderation and deletion', 'hard-guard-security' ); ?></label>
		<label class="wpguard-check"><input type="checkbox" name="audit_log_settings" value="1" <?php checked( (int) WPGUARD_Settings::get( 'audit_log_settings' ), 1 ); ?>> <?php esc_html_e( 'Record security-relevant WordPress and Hard Guard Security settings', 'hard-guard-security' ); ?></label>
		<label class="wpguard-check"><input type="checkbox" name="audit_mask_export_ip" value="1" <?php checked( (int) WPGUARD_Settings::get( 'audit_mask_export_ip' ), 1 ); ?>> <?php esc_html_e( 'Mask the last part of IP addresses in exports', 'hard-guard-security' ); ?></label>
		<div class="wpguard-grid"><label><?php esc_html_e( 'Displayed time zone', 'hard-guard-security' ); ?><select name="audit_time_zone"><option value="site" <?php selected( (string) WPGUARD_Settings::get( 'audit_time_zone' ), 'site' ); ?>><?php esc_html_e( 'Site time zone', 'hard-guard-security' ); ?></option><option value="utc" <?php selected( (string) WPGUARD_Settings::get( 'audit_time_zone' ), 'utc' ); ?>>UTC</option></select></label><label><?php esc_html_e( 'Events per page', 'hard-guard-security' ); ?><select name="audit_events_per_page"><?php foreach ( array( 25, 50, 100, 200 ) as $amount ) : ?><option value="<?php echo esc_attr( (string) $amount ); ?>" <?php selected( (int) WPGUARD_Settings::get( 'audit_events_per_page' ), $amount ); ?>><?php echo esc_html( (string) $amount ); ?></option><?php endforeach; ?></select></label></div>
		<?php submit_button( __( 'Save Audit Log settings', 'hard-guard-security' ) ); ?>
		</form></section>
		<section class="wpguard-panel"><h2><?php esc_html_e( 'Capabilities', 'hard-guard-security' ); ?></h2><p><?php esc_html_e( 'Hard Guard Security creates separate capabilities so access can be delegated with a role editor without granting all plugin administration rights.', 'hard-guard-security' ); ?></p><code>wpguard_view_audit_log</code><br><code>wpguard_export_audit_log</code><br><code>wpguard_manage_audit_log</code><br><code>wpguard_delete_audit_log</code></section>
		<?php
	}

	public function network_page(): void {
		$this->guard( 'manage_network_options' );
		$sites = get_sites( array( 'number' => 100, 'fields' => 'ids' ) );
		$rows = array();
		foreach ( $sites as $site_id ) {
			switch_to_blog( (int) $site_id );
			global $wpdb;
			$table = WPGUARD_Activator::events_table();
			if ( $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', $table ) ) === $table ) {
				$site_rows = $wpdb->get_results( $wpdb->prepare( 'SELECT id, event_uuid, event_type, severity, category, action, result, ip, username, actor_user_id, actor_username, actor_role, source, http_method, request_path, request_id, object_type, object_id, object_name, message, context, site_id, schema_version, created_at FROM %i ORDER BY id DESC LIMIT 25', $table ) );
				$name = get_bloginfo( 'name' ) . ' (#' . (int) $site_id . ')';
				foreach ( (array) $site_rows as $row ) {
					$row->_blog_id = (int) $site_id;
					$row->_site_name = $name;
					$rows[] = $row;
				}
			}
			restore_current_blog();
		}
		usort( $rows, static function ( $a, $b ): int { return strcmp( (string) $b->created_at, (string) $a->created_at ); } );
		$rows = array_slice( $rows, 0, 200 );
		?>
		<?php /* translators: %d: runtime value shown in this message. */ ?>
		<div class="wrap wpguard-wrap wpguard-audit-wrap"><h1><?php esc_html_e( 'Hard Guard Security Network Audit Log', 'hard-guard-security' ); ?></h1><p><?php echo esc_html( sprintf( __( 'Latest activity aggregated from up to %d sites. Each site keeps its own local Audit Log table and retention policy.', 'hard-guard-security' ), count( $sites ) ) ); ?></p><section class="wpguard-panel wpguard-table-wrap"><?php $this->events_table( $rows, false, true ); ?></section></div>
		<?php
	}

	public function save_rule(): void {
		$this->post_guard( 'wpguard_audit_save_rule', 'wpguard_manage_audit_log' );
		global $wpdb;
		$table = WPGUARD_Activator::alert_rules_table();
		$id = isset( $_POST['rule_id'] ) ? absint( $_POST['rule_id'] ) : 0;
		$name = isset( $_POST['name'] ) ? substr( sanitize_text_field( wp_unslash( $_POST['name'] ) ), 0, 191 ) : '';
		if ( '' === $name ) {
			$this->redirect_notice( 'error', __( 'Alert rule name is required.', 'hard-guard-security' ), 'alert-rules' );
		}
		$event_type = isset( $_POST['event_type'] ) ? sanitize_key( wp_unslash( $_POST['event_type'] ) ) : '';
		$category = isset( $_POST['category'] ) ? sanitize_key( wp_unslash( $_POST['category'] ) ) : '';
		$severity = isset( $_POST['min_severity'] ) ? sanitize_key( wp_unslash( $_POST['min_severity'] ) ) : 'high';
		$result = isset( $_POST['result'] ) ? sanitize_key( wp_unslash( $_POST['result'] ) ) : '';
		$group = isset( $_POST['group_by'] ) ? sanitize_key( wp_unslash( $_POST['group_by'] ) ) : 'all';
		$recipients_raw = isset( $_POST['recipients'] ) ? sanitize_textarea_field( wp_unslash( $_POST['recipients'] ) ) : '';
		$recipients = WPGUARD_Validation::email_list( $recipients_raw );
		$rule_errors = array();
		if ( '' !== $event_type && ! isset( WPGUARD_Event_Registry::all()[ $event_type ] ) ) {
			$rule_errors[] = __( 'Select a valid event type.', 'hard-guard-security' );
		}
		if ( '' !== $category && ! in_array( $category, WPGUARD_Event_Registry::categories(), true ) ) {
			$rule_errors[] = __( 'Select a valid event category.', 'hard-guard-security' );
		}
		if ( ! in_array( $severity, WPGUARD_Event_Registry::severities(), true ) ) {
			$rule_errors[] = __( 'Select a valid minimum severity.', 'hard-guard-security' );
		}
		if ( '' !== $result && ! in_array( $result, WPGUARD_Event_Registry::results(), true ) ) {
			$rule_errors[] = __( 'Select a valid event result.', 'hard-guard-security' );
		}
		if ( ! in_array( $group, array( 'all', 'ip', 'actor', 'object' ), true ) ) {
			$rule_errors[] = __( 'Select a valid alert grouping method.', 'hard-guard-security' );
		}
		if ( ! empty( $recipients['invalid'] ) ) {
			/* translators: %s: runtime value shown in this message. */
			$rule_errors[] = sprintf( __( 'Alert recipients contain invalid email addresses: %s.', 'hard-guard-security' ), implode( ', ', array_slice( $recipients['invalid'], 0, 5 ) ) );
		}
		if ( ! empty( $rule_errors ) ) {
			$this->redirect_notice( 'error', implode( ' ', $rule_errors ), 'alert-rules' );
		}
		$data = array(
			'name' => $name,
			'enabled' => empty( $_POST['enabled'] ) ? 0 : 1,
			'event_type' => isset( WPGUARD_Event_Registry::all()[ $event_type ] ) ? $event_type : '',
			'category' => in_array( $category, WPGUARD_Event_Registry::categories(), true ) ? $category : '',
			'min_severity' => in_array( $severity, WPGUARD_Event_Registry::severities(), true ) ? $severity : 'high',
			'result' => in_array( $result, WPGUARD_Event_Registry::results(), true ) ? $result : '',
			'threshold_count' => max( 1, min( 10000, absint( $_POST['threshold_count'] ?? 1 ) ) ),
			'window_minutes' => max( 1, min( 10080, absint( $_POST['window_minutes'] ?? 10 ) ) ),
			'group_by' => in_array( $group, array( 'all', 'ip', 'actor', 'object' ), true ) ? $group : 'all',
			'cooldown_minutes' => max( 0, min( 10080, absint( $_POST['cooldown_minutes'] ?? 30 ) ) ),
			'recipients' => $recipients['value'],
			'updated_at' => current_time( 'mysql', true ),
		);
		if ( $id > 0 ) {
			$wpdb->update( $table, $data, array( 'id' => $id ) );
			$event = 'audit_rule_updated';
		} else {
			$data['created_at'] = current_time( 'mysql', true );
			$wpdb->insert( $table, $data );
			$id = (int) $wpdb->insert_id;
			$event = 'audit_rule_created';
		}
		WPGUARD_Alert_Rules::clear_cache();
		WPGUARD_Logger::log_event( $event, array( 'message' => __( 'An Audit Log alert rule was saved.', 'hard-guard-security' ), 'object_type' => 'alert_rule', 'object_id' => (string) $id, 'object_name' => $name, 'context' => array( 'enabled' => $data['enabled'], 'event_type' => $data['event_type'], 'category' => $data['category'], '_skip_alert_rules' => true ), 'notify' => false ) );
		$this->redirect_notice( 'success', __( 'Alert rule saved.', 'hard-guard-security' ), 'alert-rules' );
	}

	public function delete_rule(): void {
		$this->post_guard( 'wpguard_audit_delete_rule', 'wpguard_manage_audit_log' );
		global $wpdb;
		$table = WPGUARD_Activator::alert_rules_table();
		$id = absint( $_POST['rule_id'] ?? 0 );
		$rule = $wpdb->get_row( $wpdb->prepare( 'SELECT id, name, enabled, event_type, category, min_severity, result, threshold_count, window_minutes, group_by, cooldown_minutes, recipients, last_triggered_at, created_at, updated_at FROM %i WHERE id = %d', $table, $id ) );
		if ( $rule ) {
			$wpdb->delete( $table, array( 'id' => $id ), array( '%d' ) );
			WPGUARD_Alert_Rules::clear_cache();
			WPGUARD_Logger::log_event( 'audit_rule_deleted', array( 'message' => __( 'An Audit Log alert rule was deleted.', 'hard-guard-security' ), 'object_type' => 'alert_rule', 'object_id' => (string) $id, 'object_name' => (string) $rule->name, 'context' => array( '_skip_alert_rules' => true ), 'notify' => false ) );
		}
		$this->redirect_notice( 'success', __( 'Alert rule deleted.', 'hard-guard-security' ), 'alert-rules' );
	}

	public function save_retention(): void {
		$this->post_guard( 'wpguard_audit_save_retention', 'wpguard_manage_audit_log' );
		$settings = WPGUARD_Settings::get_all();
		$context = array();
		foreach ( WPGUARD_Event_Registry::severities() as $severity ) {
			$key = 'audit_retention_' . $severity;
			$value = max( 1, min( 3650, absint( $_POST['retention_' . $severity] ?? $settings[ $key ] ) ) );
			$settings[ $key ] = $value;
			$context[ $severity ] = $value;
		}
		$settings['audit_max_events'] = max( 1000, min( 1000000, absint( $_POST['max_events'] ?? $settings['audit_max_events'] ) ) );
		$settings['log_retention_days'] = (int) $settings['audit_retention_medium'];
		WPGUARD_Settings::update( $settings );
		$context['max_events'] = $settings['audit_max_events'];
		$context['_skip_alert_rules'] = true;
		WPGUARD_Logger::log_event( 'audit_retention_changed', array( 'message' => __( 'Audit Log retention settings were changed.', 'hard-guard-security' ), 'object_type' => 'audit_log', 'object_name' => 'Retention', 'context' => $context, 'notify' => false ) );
		$this->redirect_notice( 'success', __( 'Audit Log retention saved.', 'hard-guard-security' ), 'retention' );
	}

	public function save_settings(): void {
		$this->post_guard( 'wpguard_audit_save_settings', 'wpguard_manage_audit_log' );
		$settings = WPGUARD_Settings::get_all();
		foreach ( array( 'audit_log_enabled', 'audit_log_content', 'audit_log_comments', 'audit_log_settings', 'audit_mask_export_ip' ) as $key ) {
			$settings[ $key ] = empty( $_POST[ $key ] ) ? 0 : 1;
		}
		$settings['audit_time_zone'] = isset( $_POST['audit_time_zone'] ) && 'utc' === sanitize_key( wp_unslash( $_POST['audit_time_zone'] ) ) ? 'utc' : 'site';
		$per_page = absint( $_POST['audit_events_per_page'] ?? 50 );
		$settings['audit_events_per_page'] = in_array( $per_page, array( 25, 50, 100, 200 ), true ) ? $per_page : 50;
		WPGUARD_Settings::update( $settings );
		WPGUARD_Logger::log_event( 'audit_settings_changed', array( 'message' => __( 'Audit Log settings were changed.', 'hard-guard-security' ), 'object_type' => 'audit_log', 'object_name' => 'Settings', 'context' => array( 'activity_tracking' => $settings['audit_log_enabled'], 'content' => $settings['audit_log_content'], 'comments' => $settings['audit_log_comments'], 'settings' => $settings['audit_log_settings'], '_skip_alert_rules' => true ), 'notify' => false ) );
		$this->redirect_notice( 'success', __( 'Audit Log settings saved.', 'hard-guard-security' ), 'settings' );
	}

	public function purge(): void {
		$this->post_guard( 'wpguard_audit_purge', 'wpguard_delete_audit_log' );
		$confirmation = isset( $_POST['confirmation'] ) ? strtoupper( trim( sanitize_text_field( wp_unslash( $_POST['confirmation'] ) ) ) ) : '';
		$password = isset( $_POST['current_password'] ) ? (string) wp_unslash( $_POST['current_password'] ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Passwords must not be altered before wp_check_password().
		$user = wp_get_current_user();
		if ( 'DELETE' !== $confirmation || ! wp_check_password( $password, $user->user_pass, $user->ID ) ) {
			$this->redirect_notice( 'error', __( 'The Audit Log was not deleted. Enter your current password and type DELETE exactly.', 'hard-guard-security' ), 'retention' );
		}
		$count = WPGUARD_Logger::clear();
		WPGUARD_Logger::log_event( 'audit_logs_purged', array( 'message' => __( 'All previous Audit Log records were deleted.', 'hard-guard-security' ), 'object_type' => 'audit_log', 'object_name' => 'Audit Log', 'context' => array( 'deleted_records' => $count, '_skip_alert_rules' => true ), 'notify' => false ) );
		/* translators: %d: runtime value shown in this message. */
		$this->redirect_notice( 'success', sprintf( _n( '%d Audit Log record was deleted.', '%d Audit Log records were deleted.', $count, 'hard-guard-security' ), $count ), 'retention' );
	}

	public function export(): void {
		$this->guard( 'wpguard_export_audit_log' );
		check_admin_referer( 'wpguard_audit_export' );
		$format = isset( $_GET['format'] ) && 'json' === sanitize_key( wp_unslash( $_GET['format'] ) ) ? 'json' : 'csv';
		$filters = $this->filters_from_request();
		$args = $this->filter_query_args( $filters );
		global $wpdb;
		$table = WPGUARD_Activator::events_table();
		$count = (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM %i WHERE (%s = '' OR created_at >= %s)
			AND (%s = '' OR created_at <= %s)
			AND (%s = '' OR severity = %s)
			AND (%s = '' OR actor_username LIKE %s OR username LIKE %s)
			AND (%s = '' OR ip = %s)
			AND (%s = '' OR source = %s)
			AND (%s = '' OR category = %s)
			AND (%s = '' OR result = %s)
			AND (%s = '' OR request_id = %s)
			AND (%d = 0 OR id = %d)
			AND (%s = '' OR event_type LIKE %s OR action LIKE %s OR actor_username LIKE %s OR username LIKE %s OR object_name LIKE %s OR object_id LIKE %s OR message LIKE %s)", $table, ...$args ) );
		$snapshot_max_id = (int) $wpdb->get_var( $wpdb->prepare( "SELECT COALESCE(MAX(id), 0) FROM %i WHERE (%s = '' OR created_at >= %s)
			AND (%s = '' OR created_at <= %s)
			AND (%s = '' OR severity = %s)
			AND (%s = '' OR actor_username LIKE %s OR username LIKE %s)
			AND (%s = '' OR ip = %s)
			AND (%s = '' OR source = %s)
			AND (%s = '' OR category = %s)
			AND (%s = '' OR result = %s)
			AND (%s = '' OR request_id = %s)
			AND (%d = 0 OR id = %d)
			AND (%s = '' OR event_type LIKE %s OR action LIKE %s OR actor_username LIKE %s OR username LIKE %s OR object_name LIKE %s OR object_id LIKE %s OR message LIKE %s)", $table, ...$args ) );
		WPGUARD_Logger::log_event( 'audit_exported', array( 'message' => __( 'Audit Log records were exported.', 'hard-guard-security' ), 'object_type' => 'audit_log', 'object_name' => strtoupper( $format ), 'context' => array( 'format' => $format, 'matching_records' => $count, 'filters' => $filters, '_skip_alert_rules' => true ), 'notify' => false ) );
		$filename = 'wpguard-audit-' . gmdate( 'Y-m-d-His' ) . '.' . $format;
		nocache_headers();
		header( 'Content-Type: ' . ( 'json' === $format ? 'application/json' : 'text/csv' ) . '; charset=UTF-8' );
		header( 'Content-Disposition: attachment; filename="' . $filename . '"' );
		$columns = array( 'id', 'event_uuid', 'created_at', 'severity', 'category', 'event_type', 'action', 'result', 'actor_user_id', 'actor_username', 'actor_role', 'ip', 'source', 'http_method', 'request_path', 'request_id', 'object_type', 'object_id', 'object_name', 'message', 'context', 'site_id' );
		if ( 'csv' === $format ) {
			$output = fopen( 'php://output', 'wb' );
			if ( false === $output ) { exit; }
			echo "\xEF\xBB\xBF";
			fputcsv( $output, $columns );
		} else {
			echo '[';
		}
		$offset = 0;
		$first = true;
		do {
			if ( $snapshot_max_id > 0 ) {
				$rows = $wpdb->get_results( $wpdb->prepare( "SELECT id, event_uuid, event_type, severity, category, action, result, ip, username, actor_user_id, actor_username, actor_role, source, http_method, request_path, request_id, object_type, object_id, object_name, message, context, site_id, schema_version, created_at FROM %i WHERE (%s = '' OR created_at >= %s)
			AND (%s = '' OR created_at <= %s)
			AND (%s = '' OR severity = %s)
			AND (%s = '' OR actor_username LIKE %s OR username LIKE %s)
			AND (%s = '' OR ip = %s)
			AND (%s = '' OR source = %s)
			AND (%s = '' OR category = %s)
			AND (%s = '' OR result = %s)
			AND (%s = '' OR request_id = %s)
			AND (%d = 0 OR id = %d)
			AND (%s = '' OR event_type LIKE %s OR action LIKE %s OR actor_username LIKE %s OR username LIKE %s OR object_name LIKE %s OR object_id LIKE %s OR message LIKE %s) AND id <= %d ORDER BY id ASC LIMIT 1000 OFFSET %d", $table, ...array_merge( $args, array( $snapshot_max_id, $offset ) ) ), ARRAY_A );
			} else {
				$rows = array();
			}
			foreach ( (array) $rows as $row ) {
				if ( WPGUARD_Settings::get( 'audit_mask_export_ip' ) ) {
					$row['ip'] = $this->mask_ip( (string) $row['ip'] );
				}
				if ( 'csv' === $format ) {
					$line = array();
					foreach ( $columns as $column ) {
						$line[] = $this->csv_safe( (string) ( $row[ $column ] ?? '' ) );
					}
					fputcsv( $output, $line );
				} else {
					if ( ! $first ) { echo ','; }
					echo wp_json_encode( $row, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE );
					$first = false;
				}
			}
			$offset += 1000;
		} while ( count( $rows ) === 1000 && $offset < 1000000 );
		if ( 'json' === $format ) { echo ']'; }
		exit;
	}

	/** @return array<string,string> */
	private function filters_from_request(): array {
		$request_method = isset( $_SERVER['REQUEST_METHOD'] ) ? sanitize_key( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) : 'GET';
		$source = 'POST' === $request_method ? $_POST : $_GET; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only filters; no state is changed.
		return array(
			'date_from'  => isset( $source['date_from'] ) ? sanitize_text_field( wp_unslash( $source['date_from'] ) ) : '',
			'date_to'    => isset( $source['date_to'] ) ? sanitize_text_field( wp_unslash( $source['date_to'] ) ) : '',
			'severity'   => isset( $source['severity'] ) ? sanitize_key( wp_unslash( $source['severity'] ) ) : '',
			'actor'      => isset( $source['actor'] ) ? sanitize_text_field( wp_unslash( $source['actor'] ) ) : '',
			'ip'         => isset( $source['ip'] ) ? sanitize_text_field( wp_unslash( $source['ip'] ) ) : '',
			'source'     => isset( $source['source'] ) ? sanitize_key( wp_unslash( $source['source'] ) ) : '',
			'category'   => isset( $source['category'] ) ? sanitize_key( wp_unslash( $source['category'] ) ) : '',
			'result'     => isset( $source['result'] ) ? sanitize_key( wp_unslash( $source['result'] ) ) : '',
			'search'     => isset( $source['search'] ) ? sanitize_text_field( wp_unslash( $source['search'] ) ) : '',
			'request_id' => isset( $source['request_id'] ) ? substr( sanitize_text_field( wp_unslash( $source['request_id'] ) ), 0, 64 ) : '',
			'event_id'   => isset( $source['event_id'] ) ? (string) absint( $source['event_id'] ) : '',
		);
	}

	/** @param array<string,string> $filters @return array<int,mixed> */
	private function filter_query_args( array $filters ): array {
		global $wpdb;
		$date_from = preg_match( '/^\d{4}-\d{2}-\d{2}$/', $filters['date_from'] ) ? $filters['date_from'] . ' 00:00:00' : '';
		$date_to = preg_match( '/^\d{4}-\d{2}-\d{2}$/', $filters['date_to'] ) ? $filters['date_to'] . ' 23:59:59' : '';
		$severity = in_array( $filters['severity'], WPGUARD_Event_Registry::severities(), true ) ? $filters['severity'] : '';
		$actor = '' !== $filters['actor'] ? '%' . $wpdb->esc_like( $filters['actor'] ) . '%' : '';
		$category = in_array( $filters['category'], WPGUARD_Event_Registry::categories(), true ) ? $filters['category'] : '';
		$result = in_array( $filters['result'], WPGUARD_Event_Registry::results(), true ) ? $filters['result'] : '';
		$event_id = '' !== $filters['event_id'] ? (int) $filters['event_id'] : 0;
		$search = '' !== $filters['search'] ? '%' . $wpdb->esc_like( $filters['search'] ) . '%' : '';
		return array(
			$date_from, $date_from,
			$date_to, $date_to,
			$severity, $severity,
			$actor, $actor, $actor,
			$filters['ip'], $filters['ip'],
			$filters['source'], $filters['source'],
			$category, $category,
			$result, $result,
			$filters['request_id'], $filters['request_id'],
			$event_id, $event_id,
			$search, $search, $search, $search, $search, $search, $search, $search,
		);
	}

	/** @param array<string,string> $filters */
	private function filter_fields( array $filters ): void {
		$sources = array( 'wordpress_admin', 'login_page', 'frontend', 'rest_api', 'ajax', 'cron', 'wp_cli', 'legacy' );
		?>
		<div class="wpguard-audit-filter-grid">
		<label><?php esc_html_e( 'Date from', 'hard-guard-security' ); ?><input type="date" name="date_from" value="<?php echo esc_attr( $filters['date_from'] ); ?>"></label>
		<label><?php esc_html_e( 'Date to', 'hard-guard-security' ); ?><input type="date" name="date_to" value="<?php echo esc_attr( $filters['date_to'] ); ?>"></label>
		<label><?php esc_html_e( 'Risk level', 'hard-guard-security' ); ?><select name="severity"><option value=""><?php esc_html_e( 'All levels', 'hard-guard-security' ); ?></option><?php foreach ( WPGUARD_Event_Registry::severities() as $severity ) : ?><option value="<?php echo esc_attr( $severity ); ?>" <?php selected( $filters['severity'], $severity ); ?>><?php echo esc_html( $this->severity_label( $severity ) ); ?></option><?php endforeach; ?></select></label>
		<label><?php esc_html_e( 'User', 'hard-guard-security' ); ?><input type="text" name="actor" value="<?php echo esc_attr( $filters['actor'] ); ?>"></label>
		<label><?php esc_html_e( 'IP address', 'hard-guard-security' ); ?><input type="text" name="ip" value="<?php echo esc_attr( $filters['ip'] ); ?>"></label>
		<label><?php esc_html_e( 'Source', 'hard-guard-security' ); ?><select name="source"><option value=""><?php esc_html_e( 'All sources', 'hard-guard-security' ); ?></option><?php foreach ( $sources as $source ) : ?><option value="<?php echo esc_attr( $source ); ?>" <?php selected( $filters['source'], $source ); ?>><?php echo esc_html( $this->source_label( $source ) ); ?></option><?php endforeach; ?></select></label>
		<label><?php esc_html_e( 'Category', 'hard-guard-security' ); ?><select name="category"><option value=""><?php esc_html_e( 'All categories', 'hard-guard-security' ); ?></option><?php foreach ( WPGUARD_Event_Registry::categories() as $category ) : ?><option value="<?php echo esc_attr( $category ); ?>" <?php selected( $filters['category'], $category ); ?>><?php echo esc_html( $this->category_label( $category ) ); ?></option><?php endforeach; ?></select></label>
		<label><?php esc_html_e( 'Result', 'hard-guard-security' ); ?><select name="result"><option value=""><?php esc_html_e( 'All results', 'hard-guard-security' ); ?></option><?php foreach ( WPGUARD_Event_Registry::results() as $result ) : ?><option value="<?php echo esc_attr( $result ); ?>" <?php selected( $filters['result'], $result ); ?>><?php echo esc_html( $this->result_label( $result ) ); ?></option><?php endforeach; ?></select></label>
		<label class="wpguard-audit-search-field"><?php esc_html_e( 'Search plugin, user, event or object', 'hard-guard-security' ); ?><input type="search" name="search" value="<?php echo esc_attr( $filters['search'] ); ?>"></label>
		</div>
		<?php if ( '' !== $filters['event_id'] ) : ?><input type="hidden" name="event_id" value="<?php echo esc_attr( $filters['event_id'] ); ?>"><?php endif; ?>
		<?php if ( '' !== $filters['request_id'] ) : ?><input type="hidden" name="request_id" value="<?php echo esc_attr( $filters['request_id'] ); ?>"><p><strong><?php esc_html_e( 'Request ID:', 'hard-guard-security' ); ?></strong> <code><?php echo esc_html( $filters['request_id'] ); ?></code></p><?php endif; ?>
		<?php
	}

	/** @param object $row */
	private function object_label( $row ): string {
		$name = trim( (string) $row->object_name );
		$id = trim( (string) $row->object_id );
		$type = trim( (string) $row->object_type );
		if ( '' !== $name ) { return $name . ( '' !== $id ? ' (' . $type . ':' . $id . ')' : '' ); }
		if ( '' !== $id ) { return $type . ':' . $id; }
		return '—';
	}

	private function display_time( string $utc ): string {
		if ( 'utc' === (string) WPGUARD_Settings::get( 'audit_time_zone' ) ) { return $utc . ' UTC'; }
		$timestamp = strtotime( $utc . ' UTC' );
		return false === $timestamp ? $utc : wp_date( 'Y-m-d H:i:s', $timestamp );
	}

	private function severity_badge( string $severity ): void { echo '<span class="wpguard-audit-badge wpguard-audit-' . esc_attr( sanitize_key( $severity ) ) . '">' . esc_html( $this->severity_label( $severity ) ) . '</span>'; }
	private function result_badge( string $result ): void { echo '<span class="wpguard-audit-result wpguard-audit-result-' . esc_attr( sanitize_key( $result ) ) . '">' . esc_html( $this->result_label( $result ) ) . '</span>'; }

	private function severity_label( string $severity ): string {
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

	private function result_label( string $result ): string {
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

	private function category_label( string $category ): string {
		$labels = array(
			'authentication' => __( 'Authentication', 'hard-guard-security' ),
			'users'          => __( 'Users', 'hard-guard-security' ),
			'software'       => __( 'Software', 'hard-guard-security' ),
			'content'        => __( 'Content', 'hard-guard-security' ),
			'settings'       => __( 'Settings', 'hard-guard-security' ),
			'audit'          => __( 'Audit', 'hard-guard-security' ),
			'scanner'        => __( 'Scanner', 'hard-guard-security' ),
			'antispam'       => __( 'Antispam', 'hard-guard-security' ),
			'system'         => __( 'System', 'hard-guard-security' ),
		);
		$key = sanitize_key( $category );
		return $labels[ $key ] ?? ucfirst( $key );
	}

	private function source_label( string $source ): string {
		$labels = array(
			'wordpress_admin' => __( 'WordPress admin', 'hard-guard-security' ),
			'login_page'      => __( 'Login page', 'hard-guard-security' ),
			'frontend'        => __( 'Frontend', 'hard-guard-security' ),
			'rest_api'        => __( 'REST API', 'hard-guard-security' ),
			'ajax'            => __( 'AJAX', 'hard-guard-security' ),
			'cron'            => __( 'Cron', 'hard-guard-security' ),
			'wp_cli'          => __( 'WP-CLI', 'hard-guard-security' ),
			'legacy'          => __( 'Legacy', 'hard-guard-security' ),
		);
		$key = sanitize_key( $source );
		return $labels[ $key ] ?? str_replace( '_', ' ', ucfirst( $key ) );
	}

	private function group_label( string $group ): string {
		$labels = array(
			'all'    => __( 'All matching events', 'hard-guard-security' ),
			'ip'     => __( 'IP address', 'hard-guard-security' ),
			'actor'  => __( 'Actor', 'hard-guard-security' ),
			'object' => __( 'Object', 'hard-guard-security' ),
		);
		$key = sanitize_key( $group );
		return $labels[ $key ] ?? ucfirst( $key );
	}

	private function guard( string $capability ): void {
		if ( ! current_user_can( $capability ) ) { wp_die( esc_html__( 'You do not have permission to access this Audit Log section.', 'hard-guard-security' ) ); }
	}
	private function post_guard( string $nonce, string $capability ): void { WPGUARD_Auth_Guard::require_post(); $this->guard( $capability ); check_admin_referer( $nonce ); }

	private function redirect_notice( string $type, string $message, string $tab ): void {
		set_transient( 'wpguard_audit_notice_' . get_current_user_id(), array( 'type' => $type, 'message' => $message ), 60 );
		wp_safe_redirect( admin_url( 'admin.php?page=wpguard-logs&tab=' . $tab ) );
		exit;
	}

	private function notice(): void {
		$key = 'wpguard_audit_notice_' . get_current_user_id();
		$notice = get_transient( $key );
		if ( ! is_array( $notice ) || empty( $notice['message'] ) ) { return; }
		delete_transient( $key );
		$type = in_array( (string) $notice['type'], array( 'success', 'warning', 'error', 'info' ), true ) ? (string) $notice['type'] : 'info';
		echo '<div class="notice notice-' . esc_attr( $type ) . ' is-dismissible"><p>' . esc_html( (string) $notice['message'] ) . '</p></div>';
	}

	private function mask_ip( string $ip ): string {
		if ( false !== strpos( $ip, ':' ) ) { $parts = explode( ':', $ip ); return implode( ':', array_slice( $parts, 0, 4 ) ) . '::'; }
		$parts = explode( '.', $ip ); if ( 4 === count( $parts ) ) { $parts[3] = '0'; return implode( '.', $parts ); } return $ip;
	}
	private function csv_safe( string $value ): string { return preg_match( '/^[\x00-\x20]*[=+\-@]/', $value ) ? "'" . $value : $value; }
}
