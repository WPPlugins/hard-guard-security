<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter -- Alert evaluation uses the plugin's fixed, prefix-derived tables and must use current event data.


final class WPGUARD_Alert_Rules {
	private static bool $evaluating = false;

	/** @var array<int,array<int,object>> */
	private static array $active_rules_cache = array();

	/** @param array<string,mixed> $event */
	public static function evaluate( array $event ): void {
		if ( self::$evaluating || empty( $event['id'] ) || ! class_exists( 'WPGUARD_Mailer' ) ) {
			return;
		}
		self::$evaluating = true;
		try {
			global $wpdb;
			$table = WPGUARD_Activator::alert_rules_table();
			$rules = self::active_rules();
			foreach ( (array) $rules as $rule ) {
				if ( ! self::matches( $rule, $event ) ) {
					continue;
				}
				$group = self::group_value( (string) $rule->group_by, $event );
				$cooldown_key = 'wpguard_audit_rule_' . (int) $rule->id . '_' . substr( hash( 'sha256', $group ), 0, 20 );
				if ( get_transient( $cooldown_key ) ) {
					continue;
				}
				if ( ! self::threshold_met( $rule, $event, $group ) ) {
					continue;
				}
				$recipients = self::recipients( (string) $rule->recipients );
				if ( empty( $recipients ) ) {
					continue;
				}
				$sent = (bool) WPGUARD_Language::with_notification_locale(
					static function () use ( $event, $rule, $recipients ): bool {
						$label = (string) ( WPGUARD_Event_Registry::get( (string) $event['event_type'] )['label'] ?? $event['event_type'] );
						$subject = sprintf(
							/* translators: 1: alert rule name, 2: site name. */
							__( '[Hard Guard Security Audit] %1$s — %2$s', 'hard-guard-security' ),
							(string) $rule->name,
							wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES )
						);
						$lines = array(
							/* translators: %s: runtime value shown in this message. */
							sprintf( __( 'Rule: %s', 'hard-guard-security' ), (string) $rule->name ),
							/* translators: %s: runtime value shown in this message. */
							sprintf( __( 'Event: %s', 'hard-guard-security' ), $label ),
							/* translators: %s: runtime value shown in this message. */
							sprintf( __( 'Severity: %s', 'hard-guard-security' ), self::severity_label( (string) $event['severity'] ) ),
							/* translators: %s: runtime value shown in this message. */
							sprintf( __( 'Result: %s', 'hard-guard-security' ), self::result_label( (string) $event['result'] ) ),
							/* translators: %s: runtime value shown in this message. */
							sprintf( __( 'Actor: %s', 'hard-guard-security' ), '' !== (string) $event['actor_username'] ? (string) $event['actor_username'] : '-' ),
							/* translators: %s: runtime value shown in this message. */
							sprintf( __( 'IP: %s', 'hard-guard-security' ), '' !== (string) $event['ip'] ? (string) $event['ip'] : '-' ),
							/* translators: %s: runtime value shown in this message. */
							sprintf( __( 'Object: %s', 'hard-guard-security' ), '' !== (string) $event['object_name'] ? (string) $event['object_name'] : '-' ),
							/* translators: %s: runtime value shown in this message. */
							sprintf( __( 'Time (UTC): %s', 'hard-guard-security' ), (string) $event['created_at'] ),
							__( 'Hard Guard Security Audit Log:', 'hard-guard-security' ) . ' ' . admin_url( 'admin.php?page=wpguard-logs&tab=events&event_id=' . (int) $event['id'] ),
						);
						return WPGUARD_Mailer::send( $recipients, $subject, implode( "\n", $lines ), array( 'Content-Type: text/plain; charset=UTF-8' ) );
					}
				);
				if ( $sent ) {
					$minutes = max( 0, min( 10080, (int) $rule->cooldown_minutes ) );
					if ( $minutes > 0 ) {
						set_transient( $cooldown_key, 1, $minutes * MINUTE_IN_SECONDS );
					}
					$wpdb->update( $table, array( 'last_triggered_at' => current_time( 'mysql', true ) ), array( 'id' => (int) $rule->id ), array( '%s' ), array( '%d' ) );
					WPGUARD_Logger::log_event(
						'audit_alert_triggered',
						array(
							'message'     => __( 'An Audit Log alert rule sent an email notification.', 'hard-guard-security' ),
							'object_type' => 'alert_rule',
							'object_id'   => (string) $rule->id,
							'object_name' => (string) $rule->name,
							'context'     => array( 'source_event_id' => (int) $event['id'], 'source_event_type' => (string) $event['event_type'], '_skip_alert_rules' => true ),
							'notify'      => false,
						)
					);
				}
			}
		} finally {
			self::$evaluating = false;
		}
	}


	/** @return array<int,object> */
	private static function active_rules(): array {
		$cache_key = function_exists( 'get_current_blog_id' ) ? (int) get_current_blog_id() : 0;
		if ( array_key_exists( $cache_key, self::$active_rules_cache ) ) {
			return self::$active_rules_cache[ $cache_key ];
		}

		global $wpdb;
		$table = WPGUARD_Activator::alert_rules_table();
		$rules = $wpdb->get_results( $wpdb->prepare( 'SELECT id, name, enabled, event_type, category, min_severity, result, threshold_count, window_minutes, group_by, cooldown_minutes, recipients, last_triggered_at, created_at, updated_at FROM %i WHERE enabled = 1 ORDER BY id ASC', $table ) );
		self::$active_rules_cache[ $cache_key ] = is_array( $rules ) ? $rules : array();
		return self::$active_rules_cache[ $cache_key ];
	}

	public static function clear_cache(): void {
		$cache_key = function_exists( 'get_current_blog_id' ) ? (int) get_current_blog_id() : 0;
		unset( self::$active_rules_cache[ $cache_key ] );
	}

	/** @param object $rule @param array<string,mixed> $event */
	private static function matches( $rule, array $event ): bool {
		if ( '' !== (string) $rule->event_type && (string) $rule->event_type !== (string) $event['event_type'] ) {
			return false;
		}
		if ( '' !== (string) $rule->category && (string) $rule->category !== (string) $event['category'] ) {
			return false;
		}
		if ( '' !== (string) $rule->result && (string) $rule->result !== (string) $event['result'] ) {
			return false;
		}
		return WPGUARD_Event_Registry::severity_rank( (string) $event['severity'] ) >= WPGUARD_Event_Registry::severity_rank( (string) $rule->min_severity );
	}

	/** @param object $rule @param array<string,mixed> $event */
	private static function threshold_met( $rule, array $event, string $group ): bool {
		$threshold = max( 1, min( 10000, (int) $rule->threshold_count ) );
		if ( 1 === $threshold ) {
			return true;
		}
		global $wpdb;
		$table = WPGUARD_Activator::events_table();
		$window = max( 1, min( 10080, (int) $rule->window_minutes ) );
		$cutoff = gmdate( 'Y-m-d H:i:s', time() - ( $window * MINUTE_IN_SECONDS ) );
		$event_type = (string) $rule->event_type;
		$category = (string) $rule->category;
		$result = (string) $rule->result;
		$group_by = (string) $rule->group_by;
		$ip = 'ip' === $group_by ? $group : '';
		$actor = 'actor' === $group_by ? $group : '';
		$object_type = '';
		$object_id = '';
		if ( 'object' === $group_by ) {
			$parts = explode( ':', $group, 2 );
			$object_type = (string) ( $parts[0] ?? '' );
			$object_id = (string) ( $parts[1] ?? '' );
		}
		$severities = $wpdb->get_col(
			$wpdb->prepare(
				"SELECT severity FROM %i WHERE created_at >= %s
				AND (%s = '' OR event_type = %s)
				AND (%s = '' OR category = %s)
				AND (%s = '' OR result = %s)
				AND (%s = '' OR ip = %s)
				AND (%s = '' OR actor_username = %s)
				AND (%s = '' OR (object_type = %s AND object_id = %s))",
				$table,
				$cutoff,
				$event_type, $event_type,
				$category, $category,
				$result, $result,
				$ip, $ip,
				$actor, $actor,
				$object_type, $object_type, $object_id
			)
		);
		$count = 0;
		$minimum = WPGUARD_Event_Registry::severity_rank( (string) $rule->min_severity );
		foreach ( (array) $severities as $severity ) {
			if ( WPGUARD_Event_Registry::severity_rank( (string) $severity ) >= $minimum ) {
				$count++;
			}
		}
		return $count >= $threshold;
	}

	/** @param array<string,mixed> $event */
	private static function group_value( string $group_by, array $event ): string {
		if ( 'ip' === $group_by ) {
			return (string) $event['ip'];
		}
		if ( 'actor' === $group_by ) {
			return (string) $event['actor_username'];
		}
		if ( 'object' === $group_by ) {
			return (string) $event['object_type'] . ':' . (string) $event['object_id'];
		}
		return 'all';
	}

	private static function severity_label( string $severity ): string {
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

	private static function result_label( string $result ): string {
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

	/** @return string[] */
	private static function recipients( string $raw ): array {
		if ( '' === trim( $raw ) ) {
			return WPGUARD_Notifications::recipients();
		}
		$items = preg_split( '/[\s,;]+/', $raw ) ?: array();
		$out = array();
		foreach ( $items as $item ) {
			$email = sanitize_email( $item );
			if ( is_email( $email ) ) {
				$out[ strtolower( $email ) ] = $email;
			}
		}
		return array_values( $out );
	}
}
