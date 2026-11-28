<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter -- Read-only batched malware inspection of fixed WordPress tables plus writes to the plugin-owned findings table.

/**
 * Read-only database malware scanner.
 *
 * The detector intentionally does not rely on a remote malware-signature feed.
 * It combines a small number of high-signal behavioural indicators with the
 * database context in which content is stored. Findings are written to a
 * separate plugin-owned table and the scanned WordPress records are never
 * changed by this class.
 */
final class WPGUARD_Database_Scanner {
	private const BATCH_SIZE       = 100;
	private const MAX_VALUE_BYTES  = 524288; // 512 KiB per field; enough for code/content analysis without loading multi-megabyte builder blobs at once.
	private const MAX_DECODE_BYTES = 131072; // 128 KiB per decoded payload.
	private const MAX_FINDINGS     = 2000;
	private const MAX_STRUCTURED_STRINGS = 80;

	/** @param object $scan */
	public static function step( $scan ): bool {
		global $wpdb;
		$context = self::decode_context( $scan );
		$db = isset( $context['database_scan'] ) && is_array( $context['database_scan'] ) ? $context['database_scan'] : array();
		if ( empty( $db['enabled'] ) ) {
			return true;
		}

		if ( empty( $db['initialised'] ) ) {
			$db = self::initialise_state( (string) $scan->scan_type );
			$context['database_scan'] = $db;
			self::save_context( (int) $scan->id, $context, __( 'Preparing database malware scan…', 'hard-guard-security' ) );
			return false;
		}

		/*
		 * SC-style persistence can also live outside ordinary WordPress rows.
		 * Check database triggers once per opt-in database scan before walking the
		 * regular content batches. WordPress core does not create triggers on its
		 * users/usermeta tables, so they are worth surfacing for review, especially
		 * when the trigger body attempts to recreate privileged users.
		 */
		if ( empty( $db['persistence_metadata_checked'] ) ) {
			self::scan_persistence_metadata( (int) $scan->id );
			$db['persistence_metadata_checked'] = true;
			$context['database_scan'] = $db;
			self::save_context( (int) $scan->id, $context, __( 'Checking database persistence metadata…', 'hard-guard-security' ) );
			return false;
		}

		$targets = isset( $db['targets'] ) && is_array( $db['targets'] ) ? array_values( $db['targets'] ) : array();
		$target_index = max( 0, (int) ( $db['target_index'] ?? 0 ) );
		if ( $target_index >= count( $targets ) ) {
			$db['completed'] = true;
			$context['database_scan'] = $db;
			self::save_context( (int) $scan->id, $context, __( 'Database malware scan completed', 'hard-guard-security' ) );
			return true;
		}

		$target = sanitize_key( (string) $targets[ $target_index ] );
		$last_id = max( 0, (int) ( $db['last_ids'][ $target ] ?? 0 ) );
		$rows = self::fetch_batch( $target, $last_id );
		if ( empty( $rows ) ) {
			$db['target_index'] = $target_index + 1;
			$db['last_ids'][ $target ] = 0;
			$context['database_scan'] = $db;
			self::save_context( (int) $scan->id, $context, self::target_complete_label( $target ) );
			return false;
		}

		$last_seen = $last_id;
		foreach ( $rows as $row ) {
			$record = self::normalise_row( $target, $row );
			if ( empty( $record ) ) {
				continue;
			}
			$last_seen = max( $last_seen, (int) $record['id'] );
			$db['rows_scanned'] = max( 0, (int) ( $db['rows_scanned'] ?? 0 ) ) + 1;
			$analysis = self::analyse_record( $record );
			// Preserve a low-severity, name-only SC prefix observation in the
			// report; other low-scoring records keep the existing 50-point cutoff.
			if ( empty( $analysis['rules'] ) || ( (int) ( $analysis['score'] ?? 0 ) < 50 && ! self::is_sc_prefix_only_finding( $analysis ) ) ) {
				continue;
			}
			if ( self::findings_count( (int) $scan->id ) >= self::MAX_FINDINGS ) {
				$db['truncated'] = true;
				$db['completed'] = true;
				$db['target_index'] = count( $targets );
				break;
			}
			self::add_finding( (int) $scan->id, $record, $analysis );
		}
		$db['last_ids'][ $target ] = $last_seen;
		$context['database_scan'] = $db;
		self::save_context(
			(int) $scan->id,
			$context,
			sprintf(
				/* translators: %1$s: database area label, %2$d: number of database rows scanned so far. */
				__( 'Scanning database: %1$s — %2$d rows checked', 'hard-guard-security' ),
				self::target_label( $target ),
				(int) $db['rows_scanned']
			)
		);
		return ! empty( $db['completed'] );
	}

	/** @return array<string,mixed> */
	private static function initialise_state( string $scan_type ): array {
		$targets = array( 'options' );
		if ( in_array( $scan_type, array( 'full', 'database', 'custom' ), true ) ) {
			$targets[] = 'posts';
			$targets[] = 'postmeta';
		}
		return array(
			'enabled'      => true,
			'initialised'  => true,
			'completed'    => false,
			'targets'      => $targets,
			'target_index' => 0,
			'last_ids'     => array_fill_keys( $targets, 0 ),
			'rows_scanned' => 0,
			'total_rows'   => 0,
			'max_ids'      => self::max_ids( $targets ),
			'truncated'    => false,
		);
	}

	/** @param array<int,string> $targets
	 *  @return array<string,int>
	 */
	private static function max_ids( array $targets ): array {
		global $wpdb;
		$out = array();
		foreach ( $targets as $target ) {
			if ( 'options' === $target ) {
				$out[ $target ] = (int) $wpdb->get_var( $wpdb->prepare( 'SELECT MAX(option_id) FROM %i', $wpdb->options ) );
			} elseif ( 'posts' === $target ) {
				$out[ $target ] = (int) $wpdb->get_var( $wpdb->prepare( 'SELECT MAX(ID) FROM %i', $wpdb->posts ) );
			} elseif ( 'postmeta' === $target ) {
				$out[ $target ] = (int) $wpdb->get_var( $wpdb->prepare( 'SELECT MAX(meta_id) FROM %i', $wpdb->postmeta ) );
			}
		}
		return $out;
	}

	/** @return object[] */
	private static function fetch_batch( string $target, int $last_id ): array {
		global $wpdb;
		if ( 'options' === $target ) {
			/* option_name itself can be the IOC (for example sc_* control rows). */
			return (array) $wpdb->get_results( $wpdb->prepare( 'SELECT option_id, option_name, option_value, autoload FROM %i WHERE option_id > %d ORDER BY option_id ASC LIMIT %d', $wpdb->options, $last_id, self::BATCH_SIZE ) );
		}
		if ( 'posts' === $target ) {
			return (array) $wpdb->get_results( $wpdb->prepare( "SELECT ID, post_type, post_status, post_title, post_content FROM %i WHERE ID > %d AND post_content <> '' AND post_type <> 'revision' ORDER BY ID ASC LIMIT %d", $wpdb->posts, $last_id, self::BATCH_SIZE ) );
		}
		if ( 'postmeta' === $target ) {
			return (array) $wpdb->get_results( $wpdb->prepare( "SELECT meta_id, post_id, meta_key, meta_value FROM %i WHERE meta_id > %d AND meta_value <> '' ORDER BY meta_id ASC LIMIT %d", $wpdb->postmeta, $last_id, self::BATCH_SIZE ) );
		}
		return array();
	}

	/** @return array<string,mixed> */
	private static function normalise_row( string $target, $row ): array {
		global $wpdb;
		if ( 'options' === $target ) {
			$name = (string) ( $row->option_name ?? '' );
			if ( 0 === strpos( $name, 'wpguard_' ) ) {
				return array();
			}
			return array(
				'target'      => 'options',
				'table'       => $wpdb->options,
				'id'          => (int) ( $row->option_id ?? 0 ),
				'column'      => 'option_value',
				'key'         => $name,
				'value'       => (string) ( $row->option_value ?? '' ),
				'context'     => array( 'option_name' => $name, 'autoload' => (string) ( $row->autoload ?? '' ) ),
			);
		}
		if ( 'posts' === $target ) {
			return array(
				'target'      => 'posts',
				'table'       => $wpdb->posts,
				'id'          => (int) ( $row->ID ?? 0 ),
				'column'      => 'post_content',
				'key'         => (string) ( $row->post_type ?? 'post' ) . ': ' . wp_strip_all_tags( (string) ( $row->post_title ?? '' ) ),
				'value'       => (string) ( $row->post_content ?? '' ),
				'context'     => array( 'post_type' => (string) ( $row->post_type ?? '' ), 'post_status' => (string) ( $row->post_status ?? '' ), 'post_title' => (string) ( $row->post_title ?? '' ) ),
			);
		}
		if ( 'postmeta' === $target ) {
			return array(
				'target'      => 'postmeta',
				'table'       => $wpdb->postmeta,
				'id'          => (int) ( $row->meta_id ?? 0 ),
				'column'      => 'meta_value',
				'key'         => (string) ( $row->meta_key ?? '' ),
				'value'       => (string) ( $row->meta_value ?? '' ),
				'context'     => array( 'post_id' => (int) ( $row->post_id ?? 0 ), 'meta_key' => (string) ( $row->meta_key ?? '' ) ),
			);
		}
		return array();
	}

	/** @param array<string,mixed> $record
	 *  @return array{score:int,rules:array<int,array<string,mixed>>,excerpt:string}
	 */
	public static function analyse_record( array $record ): array {
		$value = (string) ( $record['value'] ?? '' );
		if ( strlen( $value ) > self::MAX_VALUE_BYTES ) {
			$value = substr( $value, 0, self::MAX_VALUE_BYTES );
		}

		$rules = array();
		$first_offset = null;
		self::analyse_sc_persistence_iocs( $value, $rules, $first_offset, $record );
		self::analyse_wordpress_persistence_options( $value, $rules, $first_offset, $record );

		if ( '' === $value ) {
			$rules = self::deduplicate_rules( $rules );
			return array( 'score' => self::aggregate_score( $rules ), 'rules' => $rules, 'excerpt' => '' );
		}
		$safe_code_context = self::safe_code_context( $record );
		$context_risk = self::context_risk_score( $record );
		$php_behaviour_relevant = self::php_behaviour_relevant( $record );

		/*
		 * PHP examples in ordinary post/page content are text, not executable PHP.
		 * Restrict command/eval heuristics to options and database locations that
		 * are plausibly used as executable-code storage. This deliberately trades
		 * some theoretical coverage for substantially fewer tutorial/code-sample
		 * false positives. Browser-executed JavaScript/HTML is still analysed in
		 * every supported content location.
		 */
		if ( $php_behaviour_relevant ) {
			self::match_rule( $rules, $first_offset, $value, 'db_request_command_execution', __( 'Database content appears to execute an operating-system command using request-controlled data.', 'hard-guard-security' ), 100, '/\b(?:shell_exec|system|passthru|exec|popen|proc_open)\s*\([^;]{0,800}\$_(?:GET|POST|REQUEST|COOKIE|FILES)/is' );
			self::match_rule( $rules, $first_offset, $value, 'db_request_code_evaluation', __( 'Database content appears to evaluate request-controlled data as PHP code.', 'hard-guard-security' ), 100, '/\b(?:eval|assert)\s*\([^;]{0,800}\$_(?:GET|POST|REQUEST|COOKIE)/is' );
			self::match_rule( $rules, $first_offset, $value, 'db_request_dynamic_include', __( 'Database content appears to include or require a path controlled by request data.', 'hard-guard-security' ), 95, '/\b(?:include|include_once|require|require_once)\s*(?:\(|\s)[^;]{0,700}\$_(?:GET|POST|REQUEST|COOKIE)/is' );
			self::match_rule( $rules, $first_offset, $value, 'db_decoder_execution_chain', __( 'Database content decodes or decompresses data and passes it directly to eval() or assert().', 'hard-guard-security' ), 95, '/\b(?:eval|assert)\s*\(\s*(?:@\s*)?(?:base64_decode|gzinflate|gzuncompress|str_rot13)\s*\(/i' );
			self::match_rule( $rules, $first_offset, $value, 'db_variable_request_function', __( 'Database content appears to execute a function name controlled by request data.', 'hard-guard-security' ), 95, '/\$[A-Za-z_][A-Za-z0-9_]*\s*=\s*\$_(?:GET|POST|REQUEST|COOKIE)[^;]{0,300};.{0,700}\$[A-Za-z_][A-Za-z0-9_]*\s*\(/is' );
		}

		if ( $php_behaviour_relevant && preg_match( '/<\?(?:php|=)?/i', $value, $php_match, PREG_OFFSET_CAPTURE ) ) {
			$php_score = $safe_code_context ? 5 : 20 + $context_risk;
			if ( $php_score >= 20 ) {
				$rules[] = array( 'code' => 'db_php_code_unusual_context', 'label' => __( 'Executable PHP code is stored in a database location where code is not normally expected.', 'hard-guard-security' ), 'score' => min( 45, $php_score ) );
				$first_offset = self::earlier_offset( $first_offset, (int) $php_match[0][1] );
			}
		}

		self::analyse_javascript( $value, $rules, $first_offset, $record, $safe_code_context );
		self::analyse_hidden_markup( $value, $rules, $first_offset );
		self::analyse_encoded_payloads( $value, $rules, $first_offset, $record );
		self::analyse_structured_values( $value, $rules, $first_offset, $record );

		$rules = self::deduplicate_rules( $rules );
		$score = self::aggregate_score( $rules );
		if ( $score >= 50 && $context_risk > 0 && ! $safe_code_context ) {
			$rules[] = array( 'code' => 'db_risky_storage_context', 'label' => __( 'The suspicious content is stored in an unusually named or automatically loaded database entry.', 'hard-guard-security' ), 'score' => min( 25, $context_risk ) );
			$rules = self::deduplicate_rules( $rules );
			$score = self::aggregate_score( $rules );
		}

		return array(
			'score'   => $score,
			'rules'   => $rules,
			'excerpt' => $score >= 50 ? self::safe_excerpt( $value, null === $first_offset ? 0 : $first_offset, $record ) : '',
		);
	}

	/**
	 * WordPress-native backdoor state; independent of one fixed random option key.
	 * Operates on strings only (never unserialize unknown database values).
	 *
	 * @param array<int,array<string,mixed>> $rules
	 * @param array<string,mixed> $record
	 */
	private static function analyse_wordpress_persistence_options( string $value, array &$rules, ?int &$first_offset, array $record ): void {
		if ( 'options' !== (string) ( $record['target'] ?? '' ) ) {
			return;
		}
		$key = (string) ( $record['key'] ?? '' );
		// Serialized manifests with multiple generated PHP replicas and injected
		// loader locations are more specific than cache or backup option names.
		if ( preg_match( '/wp-content\/(?:themes|plugins|mu-plugins|uploads)\/[^"\r\n;]{0,250}\/wp-[a-f0-9]{5,16}\.php/i', $value, $m, PREG_OFFSET_CAPTURE )
			&& preg_match( '/(?:s:\d+:"(?:droppers|plugincopy|theme|mu)"|"host";s:\d+:"|@include_once)/i', $value )
			&& substr_count( $value, '.php' ) >= 3 ) {
			$rules[] = array( 'code' => 'db_php_replication_manifest', 'label' => __( 'WordPress option stores locations of multiple randomly named PHP backdoor copies and loaders.', 'hard-guard-security' ), 'score' => 125 );
			$first_offset = self::earlier_offset( $first_offset, (int) $m[0][1] );
		}
	}

	/**
	 * Run small, read-only critical security checks with EVERY scan. The optional
	 * full database scan is still needed to inspect all options and post content.
	 * These findings use the existing database-findings table and UI.
	 */
	public static function audit_security_posture( int $scan_id ): void {
		global $wpdb;
		$role = (string) get_option( 'default_role', 'subscriber' );
		$registration = (bool) get_option( 'users_can_register', false );
		if ( 'administrator' === strtolower( trim( $role ) ) ) {
			$score = $registration ? 130 : 95;
			self::add_finding( $scan_id, array(
				'target' => 'options', 'table' => $wpdb->options, 'id' => 0,
				'column' => 'option_value', 'key' => 'default_role', 'value' => $role,
				'context' => array( 'registration_enabled' => $registration ? 1 : 0 ),
			), array(
				'score' => $score,
				'rules' => array( array(
					'code' => $registration ? 'db_open_admin_registration' : 'db_default_administrator_role',
					'label' => $registration
						? __( 'Public registration is enabled with administrator as the default role.', 'hard-guard-security' )
						: __( 'New WordPress accounts are configured to become administrators.', 'hard-guard-security' ),
					'score' => $score,
				) ),
				'excerpt' => 'default_role = administrator',
			) );
		}

		// Wordfence stores scan_exclude in its separate wfconfig table.
		// Verify the table exists before querying. A missing Wordfence is normal.
		$wf_table = $wpdb->prefix . 'wfconfig';
		$present = $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', $wpdb->esc_like( $wf_table ) ) );
		if ( $present !== $wf_table ) {
			return;
		}
		$excludes = $wpdb->get_var( $wpdb->prepare( 'SELECT val FROM %i WHERE name = %s LIMIT 1', $wf_table, 'scan_exclude' ) );
		if ( ! is_string( $excludes ) || '' === $excludes ) {
			return;
		}
		if ( preg_match( '#(?:^|[\r\n])\s*wp-content/(?:mu-)?plugins/\*\s*(?:[\r\n]|$)#i', $excludes ) ) {
			self::add_finding( $scan_id, array(
				'target' => 'wordfence_config', 'table' => $wf_table, 'id' => 0,
				'column' => 'val', 'key' => 'scan_exclude', 'value' => $excludes,
				'context' => array( 'source' => 'wordfence' ),
			), array(
				'score' => 120,
				'rules' => array( array(
					'code' => 'db_wordfence_broad_plugin_exclusions',
					'label' => __( 'Wordfence excludes entire plugin or must-use plugin directories from malware scanning.', 'hard-guard-security' ),
					'score' => 120,
				) ),
				'excerpt' => 'scan_exclude: wp-content/(mu-)plugins/*',
			) );
		}
	}

	/**
	 * High-confidence indicators for the SC self-healing WordPress malware family.
	 * These checks are intentionally local/read-only and focus on published
	 * persistence artifacts rather than a single filename, because filenames can
	 * vary between infections.
	 *
	 * @param array<int,array<string,mixed>> $rules
	 * @param array<string,mixed>            $record
	 */
	private static function analyse_sc_persistence_iocs( string $value, array &$rules, ?int &$first_offset, array $record ): void {
		$target = (string) ( $record['target'] ?? '' );
		$key = (string) ( $record['key'] ?? '' );
		$key_lower = strtolower( $key );

		if ( 'options' === $target && preg_match( '/^(?:sc_|_transient_sc_|_transient_timeout_sc_)/i', $key ) ) {
			// Generic sc_* prefixes are also used by legitimate plugins. Reserve
			// the existing High rating for exact, previously observed SC artifacts.
			$known_sc_artifacts = array(
				'sc_own_rec',
				'sc_own_manifest',
				'sc_init_src_ts',
				'sc_initialized',
				'sc_last_fetch_ts',
				'sc_scrub_ts',
				'sc_oc_dat_ok',
				'sc_sync_bk',
				'sc_persist_manifest',
				'sc_last_rpc',
				'sc_c2_cache',
				'sc_last_c2',
				'sc_payload_persistent',
				'sc_last_heal_ts',
				'sc_js_printed_ts',
				'sc_last_recovery_check',
				'sc_sw_ep_hits',
				'sc_sw_ep_last',
				'sc_lb_mode',
				'sc_sw_had',
				'sc_sw_last_url',
				'_transient_sc_recover_check',
				'_transient_timeout_sc_recover_check',
				'_transient_sc_payload_t',
				'_transient_timeout_sc_payload_t',
				'_transient_sc_heal_scan',
				'_transient_timeout_sc_heal_scan',
				'_transient_sc_spread_interval',
				'_transient_timeout_sc_spread_interval',
				'_transient_sc_guard',
				'_transient_timeout_sc_guard',
			);
			$known_artifact = in_array( $key_lower, $known_sc_artifacts, true );
			$rules[] = array(
				'code'  => 'db_sc_control_option_name',
				'label' => $known_artifact
					? __( 'The option name matches a known SC self-healing backdoor control/transient artifact.', 'hard-guard-security' )
					: __( 'The option name has an sc_* prefix; the name alone does not confirm malware.', 'hard-guard-security' ),
				'score' => $known_artifact ? 90 : 10,
			);
			$first_offset = self::earlier_offset( $first_offset, 0 );
		}

		if ( '' === $value ) {
			return;
		}

		$sc_marker = 'SC_' . 'AUTO_PREPEND';
		if ( false !== stripos( $value, $sc_marker ) ) {
			$rules[] = array(
				'code'  => 'db_sc_autoprepend_marker',
				'label' => __( 'Database content contains the SC auto-prepend guard marker associated with the SC persistence loader.', 'hard-guard-security' ),
				'score' => 120,
			);
			$first_offset = self::earlier_offset( $first_offset, (int) stripos( $value, $sc_marker ) );
		}

		if ( preg_match( '/(?:BEGIN|END)[^\r\n]{0,60}\bSC_[A-Z0-9_]{2,}/i', $value, $marker, PREG_OFFSET_CAPTURE ) ) {
			$rules[] = array(
				'code'  => 'db_sc_bounded_marker',
				'label' => __( 'Database content contains an SC_-style begin/end marker associated with the published self-healing backdoor.', 'hard-guard-security' ),
				'score' => 110,
			);
			$first_offset = self::earlier_offset( $first_offset, (int) $marker[0][1] );
		}

		$cron_sc_pattern = '~(?:' . preg_quote( $sc_marker, '~' ) . '|hyper-engine-kit|(?:^|[\\/])\.?[a-f0-9]{6,16}\.php\b)~i';
		if ( 'options' === $target && 'cron' === $key_lower && preg_match( $cron_sc_pattern, $value, $cron_match, PREG_OFFSET_CAPTURE ) ) {
			$rules[] = array(
				'code'  => 'db_sc_cron_persistence',
				'label' => __( 'The WordPress cron option references an SC-family marker or published restore component.', 'hard-guard-security' ),
				'score' => 115,
			);
			$first_offset = self::earlier_offset( $first_offset, (int) $cron_match[0][1] );
		}

		if ( 'options' === $target ) {
			self::analyse_sc_gzip_option_payload( $value, $rules, $first_offset, $key );
		}
	}

	/** @param array<int,array<string,mixed>> $rules */
	private static function analyse_sc_gzip_option_payload( string $value, array &$rules, ?int &$first_offset, string $key ): void {
		if ( strlen( $value ) < 1024 || ! function_exists( 'gzdecode' ) ) {
			return;
		}
		if ( ! preg_match( '/H4sI[A-Za-z0-9+\/=\r\n]{512,}/', $value, $match, PREG_OFFSET_CAPTURE ) ) {
			return;
		}

		$encoded = preg_replace( '/\s+/', '', (string) $match[0][0] );
		if ( ! is_string( $encoded ) || strlen( $encoded ) > 4 * self::MAX_DECODE_BYTES ) {
			return;
		}
		$compressed = base64_decode( $encoded, true );
		if ( ! is_string( $compressed ) || strlen( $compressed ) < 16 || "\x1f\x8b" !== substr( $compressed, 0, 2 ) ) {
			return;
		}
		$decoded = @gzdecode( $compressed, self::MAX_DECODE_BYTES ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Malformed attacker-controlled compressed data must fail closed without emitting warnings.
		if ( ! is_string( $decoded ) || '' === $decoded ) {
			return;
		}
		if ( false === stripos( $decoded, '<?php' ) && ! preg_match( '/<\?(?:=)?/', $decoded ) ) {
			return;
		}

		$score = preg_match( '/^[a-f0-9]{12,64}$/i', $key ) ? 125 : 105;
		$rules[] = array(
			'code'  => 'db_sc_gzip_php_payload',
			'label' => __( 'A WordPress option contains a gzip+Base64 payload that decompresses to PHP code, matching the SC database persistence technique.', 'hard-guard-security' ),
			'score' => $score,
		);
		$first_offset = self::earlier_offset( $first_offset, (int) $match[0][1] );
	}

	/**
	 * Inspect database triggers related to WordPress users. This is best-effort:
	 * hosts may deny access to information_schema.TRIGGERS, in which case the
	 * normal database scan continues without error.
	 */
	private static function scan_persistence_metadata( int $scan_id ): void {
		global $wpdb;
		$db_name = defined( 'DB_NAME' ) ? (string) DB_NAME : (string) ( $wpdb->dbname ?? '' );
		if ( '' === $db_name ) {
			return;
		}
		$users_table = (string) $wpdb->users;
		$usermeta_table = (string) $wpdb->usermeta;
		$rows = $wpdb->get_results(
			$wpdb->prepare(
				'SELECT TRIGGER_NAME, EVENT_OBJECT_TABLE, EVENT_MANIPULATION, ACTION_TIMING, ACTION_STATEMENT FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA = %s AND EVENT_OBJECT_TABLE IN (%s, %s) LIMIT 50',
				$db_name,
				$users_table,
				$usermeta_table
			)
		);
		if ( ! is_array( $rows ) || empty( $rows ) ) {
			return;
		}

		foreach ( $rows as $row ) {
			$statement = (string) ( $row->ACTION_STATEMENT ?? '' );
			$rules = array(
				array(
					'code'  => 'db_wordpress_user_trigger',
					'label' => __( 'A database trigger exists on a WordPress users/usermeta table. WordPress core does not require such triggers; review it for persistence.', 'hard-guard-security' ),
					'score' => 80,
				),
			);
			if ( preg_match( '/(?:administrator|capabilities|user_pass|user_login|insert\s+into[\s\S]{0,600}user(?:meta|s))/i', $statement ) ) {
				$rules[] = array(
					'code'  => 'db_privileged_user_recreation_trigger',
					'label' => __( 'The database trigger appears able to recreate or modify a privileged WordPress account, consistent with persistence behavior.', 'hard-guard-security' ),
					'score' => 120,
				);
			}
			$rules = self::deduplicate_rules( $rules );
			$record = array(
				'target'  => 'database_trigger',
				'table'   => 'information_schema.TRIGGERS',
				'id'      => 0,
				'column'  => 'ACTION_STATEMENT',
				'key'     => (string) ( $row->TRIGGER_NAME ?? '' ),
				'value'   => $statement,
				'context' => array(
					'event_object_table' => (string) ( $row->EVENT_OBJECT_TABLE ?? '' ),
					'event_manipulation' => (string) ( $row->EVENT_MANIPULATION ?? '' ),
					'action_timing'       => (string) ( $row->ACTION_TIMING ?? '' ),
				),
			);
			self::add_finding(
				$scan_id,
				$record,
				array(
					'score'   => self::aggregate_score( $rules ),
					'rules'   => $rules,
					'excerpt' => self::safe_excerpt( $statement, 0, $record ),
				)
			);
		}
	}

	/** @param array<int,array<string,mixed>> $rules */
	private static function analyse_javascript( string $value, array &$rules, ?int &$first_offset, array $record, bool $safe_code_context ): void {
		$has_script = false !== stripos( $value, '<script' ) || preg_match( '/\b(?:window\.)?(?:location|document\.location)\b/i', $value );
		if ( ! $has_script && ! preg_match( '/\b(?:eval|atob|String\.fromCharCode|document\.write|createElement)\s*\(/i', $value ) ) {
			return;
		}

		$has_redirect = preg_match( '/\b(?:window\.)?location(?:\.href|\.replace|\.assign)?\s*(?:=|\()|\bdocument\.location\s*=/i', $value, $redirect_match, PREG_OFFSET_CAPTURE );
		$has_obfuscation = preg_match( '/\b(?:atob|String\.fromCharCode|unescape|eval|Function)\s*\(/i', $value, $obf_match, PREG_OFFSET_CAPTURE );
		$external_urls = self::external_urls( $value );
		if ( $has_redirect && $has_obfuscation ) {
			$rules[] = array( 'code' => 'db_obfuscated_redirect', 'label' => __( 'Database JavaScript combines a redirect with code or URL obfuscation.', 'hard-guard-security' ), 'score' => ! empty( $external_urls ) ? 80 : 65 );
			$first_offset = self::earlier_offset( $first_offset, (int) $redirect_match[0][1] );
		}
		if ( $has_redirect && ! $has_obfuscation && ! empty( $external_urls ) && 'options' === (string) ( $record['target'] ?? '' ) && ! $safe_code_context && self::context_risk_score( $record ) >= 8 ) {
			$rules[] = array( 'code' => 'db_external_redirect_risky_option', 'label' => __( 'An unusually stored WordPress option contains JavaScript that redirects visitors to an external domain.', 'hard-guard-security' ), 'score' => 60 );
			$first_offset = self::earlier_offset( $first_offset, (int) $redirect_match[0][1] );
		}
		if ( preg_match( '/\beval\s*\(\s*(?:atob|unescape|decodeURIComponent)\s*\(/i', $value, $match, PREG_OFFSET_CAPTURE ) ) {
			$rules[] = array( 'code' => 'db_obfuscated_js_execution', 'label' => __( 'Database JavaScript decodes data and immediately executes it.', 'hard-guard-security' ), 'score' => 85 );
			$first_offset = self::earlier_offset( $first_offset, (int) $match[0][1] );
		}
		if ( preg_match( '/createElement\s*\(\s*[\'\"]script[\'\"]\s*\)/i', $value, $match, PREG_OFFSET_CAPTURE ) && preg_match( '/\.src\s*=|setAttribute\s*\(\s*[\'\"]src[\'\"]/i', $value ) && ( $has_obfuscation || ! empty( $external_urls ) ) ) {
			$rules[] = array( 'code' => 'db_dynamic_remote_script', 'label' => __( 'Database JavaScript dynamically creates a script element and assigns a remote or obfuscated source.', 'hard-guard-security' ), 'score' => $safe_code_context ? 55 : 70 );
			$first_offset = self::earlier_offset( $first_offset, (int) $match[0][1] );
		}
	}

	/** @param array<int,array<string,mixed>> $rules */
	private static function analyse_hidden_markup( string $value, array &$rules, ?int &$first_offset ): void {
		if ( preg_match( '/<iframe\b[^>]*(?:width\s*=\s*[\'\"]?0|height\s*=\s*[\'\"]?0|display\s*:\s*none|visibility\s*:\s*hidden)[^>]*>/is', $value, $match, PREG_OFFSET_CAPTURE ) ) {
			$iframe = (string) $match[0][0];
			if ( ! self::is_standard_wordpress_oembed( $value, $iframe ) && ! empty( self::external_urls( $iframe ) ) ) {
				$rules[] = array( 'code' => 'db_hidden_external_iframe', 'label' => __( 'Database content contains a hidden or zero-size iframe that loads an external URL.', 'hard-guard-security' ), 'score' => 80 );
				$first_offset = self::earlier_offset( $first_offset, (int) $match[0][1] );
			}
		}
		$hidden = preg_match( '/(?:display\s*:\s*none|visibility\s*:\s*hidden|left\s*:\s*-\s*(?:[1-9][0-9]{2,})px|text-indent\s*:\s*-\s*(?:[1-9][0-9]{2,})px)/i', $value, $hidden_match, PREG_OFFSET_CAPTURE );
		if ( $hidden ) {
			$urls = self::external_urls( $value );
			if ( count( $urls ) >= 12 ) {
				$rules[] = array( 'code' => 'db_hidden_link_injection', 'label' => __( 'Hidden database content contains many external links, which is consistent with injected SEO spam.', 'hard-guard-security' ), 'score' => 75 );
				$first_offset = self::earlier_offset( $first_offset, (int) $hidden_match[0][1] );
			} elseif ( count( $urls ) >= 5 ) {
				$rules[] = array( 'code' => 'db_possible_hidden_link_injection', 'label' => __( 'Hidden database content contains multiple external links and should be reviewed for SEO spam.', 'hard-guard-security' ), 'score' => 55 );
				$first_offset = self::earlier_offset( $first_offset, (int) $hidden_match[0][1] );
			}
		}
	}

	/** @param array<int,array<string,mixed>> $rules */
	private static function analyse_encoded_payloads( string $value, array &$rules, ?int &$first_offset, array $record ): void {
		$candidates = array();
		if ( preg_match_all( '/(?:base64_decode|atob)\s*\(\s*[\'\"]([A-Za-z0-9+\/_=-]{24,})[\'\"]\s*\)/i', $value, $matches, PREG_OFFSET_CAPTURE ) ) {
			foreach ( array_slice( $matches[1], 0, 4 ) as $match ) {
				$candidates[] = array( (string) $match[0], (int) $match[1] );
			}
		}
		foreach ( $candidates as $candidate ) {
			$encoded = strtr( $candidate[0], '-_', '+/' );
			$decoded = base64_decode( $encoded, true );
			if ( ! is_string( $decoded ) || '' === $decoded || strlen( $decoded ) > self::MAX_DECODE_BYTES ) {
				continue;
			}
			$decoded_rules = array();
			$decoded_offset = null;
			self::match_rule( $decoded_rules, $decoded_offset, $decoded, 'db_decoded_request_command_execution', __( 'A Base64-decoded database payload contains request-controlled command execution.', 'hard-guard-security' ), 100, '/\b(?:shell_exec|system|passthru|exec|popen|proc_open)\s*\([^;]{0,800}\$_(?:GET|POST|REQUEST|COOKIE|FILES)/is' );
			self::match_rule( $decoded_rules, $decoded_offset, $decoded, 'db_decoded_php_backdoor', __( 'A Base64-decoded database payload contains PHP code with dynamic execution or request-controlled behaviour.', 'hard-guard-security' ), 90, '/<\?(?:php|=)?[\s\S]{0,6000}(?:\b(?:eval|assert|shell_exec|system|passthru|exec|popen|proc_open)\s*\(|\$_(?:GET|POST|REQUEST|COOKIE))/i' );
			if ( preg_match( '/\b(?:window\.)?location(?:\.href|\.replace|\.assign)?\s*(?:=|\()|\bdocument\.location\s*=/i', $decoded ) && ! empty( self::external_urls( $decoded ) ) ) {
				$decoded_rules[] = array( 'code' => 'db_decoded_external_redirect', 'label' => __( 'A Base64-decoded database payload contains an external browser redirect.', 'hard-guard-security' ), 'score' => 80 );
			}
			if ( preg_match( '#^https?://#i', trim( $decoded ) ) && ! empty( self::external_urls( $decoded ) ) && preg_match( '/\b(?:window\.)?location(?:\.href|\.replace|\.assign)?\s*(?:=|\()[^;]{0,400}(?:atob|base64_decode)\s*\(/i', $value ) ) {
				$decoded_rules[] = array( 'code' => 'db_decoded_redirect_target', 'label' => __( 'An encoded redirect target resolves to an external URL.', 'hard-guard-security' ), 'score' => 75 );
			}
			if ( ! empty( $decoded_rules ) ) {
				$rules = array_merge( $rules, $decoded_rules );
				$rules[] = array( 'code' => 'db_encoded_payload_confirmed', 'label' => __( 'Suspicious behaviour was confirmed only after decoding an embedded Base64 payload.', 'hard-guard-security' ), 'score' => 30 );
				$first_offset = self::earlier_offset( $first_offset, (int) $candidate[1] );
			}
		}
	}

	/** @param array<int,array<string,mixed>> $rules */
	private static function analyse_structured_values( string $value, array &$rules, ?int &$first_offset, array $record ): void {
		$strings = self::structured_strings( $value );
		if ( empty( $strings ) ) {
			return;
		}
		foreach ( $strings as $string ) {
			if ( $string === $value || strlen( $string ) < 24 ) {
				continue;
			}
			$local_rules = array();
			$local_offset = null;
			self::match_rule( $local_rules, $local_offset, $string, 'db_structured_request_command_execution', __( 'A value nested inside JSON or serialized database data executes a command using request-controlled data.', 'hard-guard-security' ), 100, '/\b(?:shell_exec|system|passthru|exec|popen|proc_open)\s*\([^;]{0,800}\$_(?:GET|POST|REQUEST|COOKIE|FILES)/is' );
			self::match_rule( $local_rules, $local_offset, $string, 'db_structured_decoder_execution', __( 'A value nested inside JSON or serialized database data decodes data and executes it dynamically.', 'hard-guard-security' ), 90, '/\b(?:eval|assert)\s*\(\s*(?:@\s*)?(?:base64_decode|gzinflate|gzuncompress|str_rot13)\s*\(/i' );
			if ( ! empty( $local_rules ) ) {
				$rules = array_merge( $rules, $local_rules );
				$rules[] = array( 'code' => 'db_nested_executable_content', 'label' => __( 'The suspicious code is nested inside structured JSON or serialized database data.', 'hard-guard-security' ), 'score' => 20 );
				$position = strpos( $value, $string );
				if ( false !== $position ) {
					$first_offset = self::earlier_offset( $first_offset, (int) $position );
				}
			}
		}
	}

	/** @return array<int,string> */
	private static function structured_strings( string $value ): array {
		if ( strlen( $value ) > self::MAX_VALUE_BYTES ) {
			return array();
		}
		$trim = ltrim( $value );
		$data = null;
		if ( '' !== $trim && ( '{' === $trim[0] || '[' === $trim[0] ) ) {
			$decoded = json_decode( $value, true );
			if ( JSON_ERROR_NONE === json_last_error() && is_array( $decoded ) ) {
				$data = $decoded;
			}
		} elseif ( function_exists( 'is_serialized' ) && is_serialized( $value ) && ! preg_match( '/^[OC]:\d+:/', $trim ) ) {
			$decoded = @unserialize( $value, array( 'allowed_classes' => false ) ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged,WordPress.PHP.DiscouragedPHPFunctions.serialize_unserialize -- Classes are disabled and only inspection of local DB content is performed.
			if ( is_array( $decoded ) ) {
				$data = $decoded;
			}
		}
		if ( ! is_array( $data ) ) {
			return array();
		}
		$out = array();
		self::flatten_strings( $data, $out );
		return $out;
	}

	/** @param mixed $value
	 *  @param array<int,string> $out
	 */
	private static function flatten_strings( $value, array &$out ): void {
		if ( count( $out ) >= self::MAX_STRUCTURED_STRINGS ) {
			return;
		}
		if ( is_string( $value ) ) {
			if ( '' !== $value && strlen( $value ) <= self::MAX_VALUE_BYTES ) {
				$out[] = $value;
			}
			return;
		}
		if ( ! is_array( $value ) ) {
			return;
		}
		foreach ( $value as $item ) {
			self::flatten_strings( $item, $out );
			if ( count( $out ) >= self::MAX_STRUCTURED_STRINGS ) {
				break;
			}
		}
	}

	/**
	 * Recognise the markup generated by WordPress' native oEmbed handler.
	 *
	 * WordPress intentionally renders its embed iframe as visibility:hidden until
	 * wp-embed.js sizes it. Without this exemption, legitimate external embeds are
	 * indistinguishable from the scanner's hidden-iframe heuristic. Requiring the
	 * complete WordPress marker set keeps generic hidden iframes covered.
	 */
	private static function is_standard_wordpress_oembed( string $value, string $iframe ): bool {
		$has_iframe_class = 1 === preg_match( '/\bclass\s*=\s*([\'\"])[^\'\"]*\bwp-embedded-content\b[^\'\"]*\1/i', $iframe );
		$has_sandbox = 1 === preg_match( '/\bsandbox\s*=\s*([\'\"])[^\'\"]*\ballow-scripts\b[^\'\"]*\1/i', $iframe );
		$has_restricted = 1 === preg_match( '/\bsecurity\s*=\s*([\'\"])restricted\1/i', $iframe );
		$has_embed_src = 1 === preg_match( '/\bsrc\s*=\s*([\'\"])https?:\/\/[^\'\"<>\s]+\/embed\/(?:[^\'\"<>\s]*)?\1/i', $iframe );
		$has_embed_blockquote = 1 === preg_match( '/<blockquote\b[^>]*\bclass\s*=\s*([\'\"])[^\'\"]*\bwp-embedded-content\b[^\'\"]*\1[^>]*>/i', $value );

		return $has_iframe_class && $has_sandbox && $has_restricted && $has_embed_src && $has_embed_blockquote;
	}

	/** @return array<int,string> */
	private static function external_urls( string $value ): array {
		if ( ! preg_match_all( '#https?://([a-z0-9.-]+)(?::\d+)?(?:/[^\s\"\'<>]*)?#i', $value, $matches ) ) {
			return array();
		}
		$home_host = strtolower( (string) wp_parse_url( home_url( '/' ), PHP_URL_HOST ) );
		$domains = array();
		foreach ( $matches[1] as $host ) {
			$host = strtolower( trim( (string) $host, '. ' ) );
			if ( '' === $host || $host === $home_host || ( '' !== $home_host && substr( $host, -strlen( '.' . $home_host ) ) === '.' . $home_host ) ) {
				continue;
			}
			$domains[ $host ] = true;
		}
		return array_keys( $domains );
	}

	/** @param array<string,mixed> $record */
	private static function php_behaviour_relevant( array $record ): bool {
		$target = (string) ( $record['target'] ?? '' );
		$key = strtolower( (string) ( $record['key'] ?? '' ) );
		$context = isset( $record['context'] ) && is_array( $record['context'] ) ? $record['context'] : array();
		if ( 'options' === $target ) {
			return true;
		}
		if ( 'posts' === $target ) {
			return 1 === preg_match( '/(?:wpcode|snippet|code[_-]?block|php[_-]?code)/i', (string) ( $context['post_type'] ?? '' ) );
		}
		if ( 'postmeta' === $target ) {
			return 1 === preg_match( '/(?:wpcode|snippet|php[_-]?code|custom[_-]?php|code[_-]?block)/i', $key );
		}
		return false;
	}

	/** @param array<string,mixed> $record */
	private static function safe_code_context( array $record ): bool {
		$key = strtolower( (string) ( $record['key'] ?? '' ) );
		$target = (string) ( $record['target'] ?? '' );
		$context = isset( $record['context'] ) && is_array( $record['context'] ) ? $record['context'] : array();
		$known = '/(?:wpcode|snippet|custom[_-]?(?:js|javascript|css|code)|header[_-]?footer|insert[_-]?headers|analytics|tracking|tag[_-]?manager|elementor|et_divi|divi|oxygen|bricks|code[_-]?block)/i';
		if ( preg_match( $known, $key ) ) {
			return true;
		}
		if ( 'posts' === $target && preg_match( '/(?:wpcode|snippet|custom_css|elementor_library)/i', (string) ( $context['post_type'] ?? '' ) ) ) {
			return true;
		}
		return false;
	}

	/** @param array<string,mixed> $record */
	private static function context_risk_score( array $record ): int {
		$key = (string) ( $record['key'] ?? '' );
		$target = (string) ( $record['target'] ?? '' );
		$context = isset( $record['context'] ) && is_array( $record['context'] ) ? $record['context'] : array();
		$score = 0;
		if ( 'options' === $target ) {
			$autoload = strtolower( (string) ( $context['autoload'] ?? '' ) );
			if ( in_array( $autoload, array( 'yes', 'on', 'auto-on', 'auto' ), true ) ) {
				$score += 8;
			}
			if ( preg_match( '/^(?:_?[a-z0-9]{10,}|[a-z]{1,4}_[a-z0-9]{12,})$/i', $key ) && ! preg_match( '/(?:transient|cache|session|cron)/i', $key ) ) {
				$score += 10;
			}
		}
		return min( 20, $score );
	}

	/** @param array<int,array<string,mixed>> $rules */
	private static function match_rule( array &$rules, ?int &$first_offset, string $value, string $code, string $label, int $score, string $pattern ): void {
		if ( preg_match( $pattern, $value, $match, PREG_OFFSET_CAPTURE ) ) {
			$rules[] = array( 'code' => $code, 'label' => $label, 'score' => $score );
			$first_offset = self::earlier_offset( $first_offset, (int) $match[0][1] );
		}
	}

	private static function earlier_offset( ?int $current, int $candidate ): int {
		return null === $current ? max( 0, $candidate ) : min( $current, max( 0, $candidate ) );
	}

	/** @param array<int,array<string,mixed>> $rules
	 *  @return array<int,array<string,mixed>>
	 */
	private static function deduplicate_rules( array $rules ): array {
		$out = array();
		foreach ( $rules as $rule ) {
			$code = sanitize_key( (string) ( $rule['code'] ?? '' ) );
			if ( '' === $code ) {
				continue;
			}
			$score = max( 0, min( 150, (int) ( $rule['score'] ?? 0 ) ) );
			if ( ! isset( $out[ $code ] ) || $score > (int) $out[ $code ]['score'] ) {
				$out[ $code ] = array( 'code' => $code, 'label' => sanitize_text_field( (string) ( $rule['label'] ?? $code ) ), 'score' => $score );
			}
		}
		return array_values( $out );
	}

	/** @param array<int,array<string,mixed>> $rules */
	private static function aggregate_score( array $rules ): int {
		$scores = array();
		foreach ( $rules as $rule ) {
			$scores[] = max( 0, (int) ( $rule['score'] ?? 0 ) );
		}
		rsort( $scores, SORT_NUMERIC );
		if ( empty( $scores ) ) {
			return 0;
		}
		$score = $scores[0];
		for ( $i = 1, $count = count( $scores ); $i < $count; $i++ ) {
			$score += (int) ceil( $scores[ $i ] * 0.30 );
		}
		return min( 150, $score );
	}

	/**
	 * A prefix-only finding is informational, but still deserves an entry in
	 * the scan report. Other low-scoring heuristics remain unreported.
	 *
	 * @param array<string,mixed> $analysis
	 */
	private static function is_sc_prefix_only_finding( array $analysis ): bool {
		$rules = isset( $analysis['rules'] ) && is_array( $analysis['rules'] ) ? $analysis['rules'] : array();
		return 1 === count( $rules )
			&& 'db_sc_control_option_name' === (string) ( $rules[0]['code'] ?? '' )
			&& 10 === (int) ( $rules[0]['score'] ?? 0 )
			&& 10 === (int) ( $analysis['score'] ?? 0 );
	}

	/** @param array<string,mixed> $record */
	private static function safe_excerpt( string $value, int $offset, array $record ): string {
		$key = strtolower( (string) ( $record['key'] ?? '' ) );
		if ( preg_match( '/(?:password|passwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|private[_-]?key)/i', $key ) ) {
			return '[Excerpt hidden because this database field may contain credentials or secret tokens.]';
		}
		$start = max( 0, $offset - 140 );
		$excerpt = substr( $value, $start, 420 );
		$excerpt = preg_replace( '/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/', ' ', (string) $excerpt );
		$excerpt = preg_replace( '/(?i)(password|passwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token)(\s*[=:>][\s\"\']*)[^\s,;\"\'<>]+/', '$1$2[REDACTED]', (string) $excerpt );
		return trim( (string) $excerpt );
	}

	/** @param array<string,mixed> $record
	 *  @param array<string,mixed> $analysis
	 */
	private static function add_finding( int $scan_id, array $record, array $analysis ): void {
		global $wpdb;
		$score = max( 0, (int) ( $analysis['score'] ?? 0 ) );
		$severity = self::severity( $score );
		$wpdb->insert(
			self::table(),
			array(
				'scan_id'      => $scan_id,
				'severity'     => $severity,
				'score'        => $score,
				'table_name'   => (string) ( $record['table'] ?? '' ),
				'record_id'    => (int) ( $record['id'] ?? 0 ),
				'record_key'   => substr( sanitize_text_field( (string) ( $record['key'] ?? '' ) ), 0, 250 ),
				'column_name'  => sanitize_key( (string) ( $record['column'] ?? '' ) ),
				'context'      => wp_json_encode( isset( $record['context'] ) && is_array( $record['context'] ) ? $record['context'] : array() ),
				'rules'        => wp_json_encode( (array) ( $analysis['rules'] ?? array() ) ),
				'excerpt'      => (string) ( $analysis['excerpt'] ?? '' ),
				'status'       => 'open',
				'created_at'   => current_time( 'mysql', true ),
			),
			array( '%d', '%s', '%d', '%s', '%d', '%s', '%s', '%s', '%s', '%s', '%s', '%s' )
		);
	}

	public static function table(): string {
		global $wpdb;
		return $wpdb->prefix . 'wpguard_database_findings';
	}

	/** @return object[] */
	public static function findings( int $scan_id, int $limit = 200, int $offset = 0 ): array {
		global $wpdb;
		$limit = max( 1, min( 500, $limit ) );
		$offset = max( 0, $offset );
		return (array) $wpdb->get_results( $wpdb->prepare( "SELECT id, scan_id, severity, score, table_name, record_id, record_key, column_name, context, rules, excerpt, status, created_at FROM %i WHERE scan_id = %d ORDER BY FIELD(severity,'critical','high','suspicious','low','informational'), score DESC, id ASC LIMIT %d OFFSET %d", self::table(), $scan_id, $limit, $offset ) );
	}

	public static function findings_count( int $scan_id ): int {
		global $wpdb;
		return (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM %i WHERE scan_id = %d', self::table(), $scan_id ) );
	}

	/** @return array<string,int> */
	public static function severity_counts( int $scan_id ): array {
		global $wpdb;
		$out = array( 'critical' => 0, 'high' => 0, 'suspicious' => 0, 'low' => 0 );
		$rows = (array) $wpdb->get_results( $wpdb->prepare( 'SELECT severity, COUNT(*) AS total FROM %i WHERE scan_id = %d GROUP BY severity', self::table(), $scan_id ) );
		foreach ( $rows as $row ) {
			$key = (string) ( $row->severity ?? '' );
			if ( array_key_exists( $key, $out ) ) {
				$out[ $key ] = (int) ( $row->total ?? 0 );
			}
		}
		return $out;
	}

	/** @param array<int,int> $scan_ids
	 * @return array<int,int>
	 */
	public static function counts_for_scans( array $scan_ids ): array {
		$scan_ids = array_values( array_unique( array_filter( array_map( 'absint', $scan_ids ) ) ) );
		$out = array();
		foreach ( $scan_ids as $scan_id ) {
			$out[ $scan_id ] = self::findings_count( $scan_id );
		}
		return $out;
	}

	/** @return array<int,array<string,mixed>> */
	public static function export( int $scan_id ): array {
		$out = array();
		foreach ( self::findings( $scan_id, 500, 0 ) as $row ) {
			$rules = json_decode( (string) $row->rules, true );
			$context = json_decode( (string) $row->context, true );
			$out[] = array(
				'id'         => (int) $row->id,
				'severity'   => (string) $row->severity,
				'score'      => (int) $row->score,
				'table'      => (string) $row->table_name,
				'record_id'  => (int) $row->record_id,
				'record_key' => (string) $row->record_key,
				'column'     => (string) $row->column_name,
				'context'    => is_array( $context ) ? $context : array(),
				'rules'      => is_array( $rules ) ? $rules : array(),
				'excerpt'    => (string) $row->excerpt,
				'status'     => (string) $row->status,
			);
		}
		return $out;
	}

	private static function severity( int $score ): string {
		if ( $score >= 100 ) {
			return 'critical';
		}
		if ( $score >= 80 ) {
			return 'high';
		}
		if ( $score >= 50 ) {
			return 'suspicious';
		}
		return 'low';
	}

	/** @param object $scan
	 *  @return array<string,mixed>
	 */
	private static function decode_context( $scan ): array {
		$context = json_decode( (string) ( $scan->context ?? '' ), true );
		return is_array( $context ) ? $context : array();
	}

	/** @param array<string,mixed> $context */
	private static function save_context( int $scan_id, array $context, string $label ): void {
		global $wpdb;
		$wpdb->update( WPGUARD_Scanner::scans_table(), array( 'context' => wp_json_encode( $context ), 'current_file' => $label ), array( 'id' => $scan_id ) );
	}

	private static function target_label( string $target ): string {
		$labels = array(
			'options'  => __( 'WordPress options', 'hard-guard-security' ),
			'posts'    => __( 'post/page content', 'hard-guard-security' ),
			'postmeta' => __( 'post metadata', 'hard-guard-security' ),
		);
		return $labels[ $target ] ?? $target;
	}

	private static function target_complete_label( string $target ): string {
		return sprintf(
			/* translators: %s: database area label. */
			__( 'Database area completed: %s', 'hard-guard-security' ),
			self::target_label( $target )
		);
	}
}
