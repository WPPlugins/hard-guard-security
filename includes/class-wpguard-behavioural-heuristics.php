<?php
/**
 * Conservative, read-only WordPress persistence checks used by Malware Scanner.
 *
 * These rules detect conjunctions of suspicious operations rather than keywords
 * alone. They never execute, include, decode, or write scanned content.
 *
 * @package Hard_Guard_Security
 */
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class WPGUARD_Behavioural_Heuristics {
	/**
	 * Analyse PHP source without executing it.
	 *
	 * @param string $content Scanned PHP source.
	 * @param string $relative_path Relative filename, retained for future context rules.
	 * @return array{rules:array<int,array<string,mixed>>,offset:int|null}
	 */
	public static function analyse( string $content, string $relative_path = '' ): array {
		$rules = array();
		$first_offset = null;
		if ( '' === $content ) {
			return array( 'rules' => $rules, 'offset' => null );
		}

		// Replace PHP comments with spaces while keeping line endings and offsets.
		// Documentation and indicators quoted in comments are not executable PHP.
		$source = self::without_php_comments( $content );

		self::add_combination(
			$source, $rules, $first_offset, 'hidden_admin_persistence',
			__( 'Creates privileged WordPress users while hiding accounts from user lists.', 'hard-guard-security' ), 115, 8500,
			array(
				'/\b(?:wp_create_user|wp_insert_user|wp_update_user)\s*\(/i',
				'/\b(?:administrator|set_role\s*\(\s*[\'\"]administrator[\'\"])\b/i',
				'/\b(?:pre_user_query|pre_get_users|users_list_table_query_args)\b/i',
			)
		);

		self::add_combination(
			$source, $rules, $first_offset, 'admin_account_resurrection',
			__( 'User deletion hooks can recreate an administrator account.', 'hard-guard-security' ), 115, 8500,
			array(
				'/\badd_action\s*\(\s*[\'\"](?:deleted_user|delete_user)[\'\"]/i',
				'/\b(?:wp_create_user|wp_insert_user)\s*\(/i',
				'/[\'\"]administrator[\'\"]/i',
			)
		);

		self::add_combination(
			$source, $rules, $first_offset, 'secret_rest_admin_control',
			__( 'Secret-authenticated REST routes can create or modify WordPress administrators.', 'hard-guard-security' ), 115, 10000,
			array(
				'/\bregister_rest_route\s*\(/i',
				'/\b(?:wp_insert_user|wp_create_user|wp_update_user|set_role)\s*\(/i',
				'/[\'\"]administrator[\'\"]/i',
				'/\b(?:hash_equals|wp_check_password)\s*\(|\$_(?:GET|POST|REQUEST|COOKIE)\s*\[/i',
			)
		);

		self::add_combination(
			$source, $rules, $first_offset, 'self_replicating_wp_backdoor',
			__( 'PHP reads its own source and deploys copies to WordPress directories.', 'hard-guard-security' ), 115, 8000,
			array(
				'/\b(?:file_get_contents|file)\s*\(\s*__FILE__\s*\)|\bcopy\s*\(\s*__FILE__\s*,/i',
				'/\b(?:file_put_contents|copy|fwrite)\s*\(/i',
				'/wp-content\/(?:plugins|themes|mu-plugins|uploads)/i',
			)
		);

		self::add_combination(
			$source, $rules, $first_offset, 'wordpress_loader_injection',
			__( 'Self-copying code can append PHP loaders to other WordPress components.', 'hard-guard-security' ), 110, 8000,
			array(
				'/\bfile_put_contents\s*\(/i',
				'/\bFILE_APPEND\b/i',
				'/\b(?:include|require)(?:_once)?\b/i',
				'/wp-[a-f0-9]{5,16}\.php/i',
			)
		);

		self::add_direct(
			$source, $rules, $first_offset, 'wordpress_admin_registration_change',
			__( 'Code changes the default role of new WordPress users to administrator.', 'hard-guard-security' ), 95,
			'/\bupdate_option\s*\(\s*[\'\"]default_role[\'\"]\s*,\s*[\'\"]administrator[\'\"]\s*\)/i'
		);

		self::add_combination(
			$source, $rules, $first_offset, 'wordpress_admin_registration_backdoor',
			__( 'Code enables administrator as the default role alongside an access mechanism.', 'hard-guard-security' ), 110, 6000,
			array(
				'/\bupdate_option\s*\(\s*[\'\"]default_role[\'\"]\s*,\s*[\'\"]administrator[\'\"]/i',
				'/\bupdate_option\s*\(\s*[\'\"]users_can_register[\'\"]\s*,\s*(?:1|true)/i',
				'/\$_(?:GET|POST|REQUEST|COOKIE)\s*\[|\bregister_rest_route\s*\(/i',
			)
		);

		self::add_combination(
			$source, $rules, $first_offset, 'wordfence_exclusion_tampering',
			__( 'Direct database writes add broad Wordfence scan exclusions for plugin directories.', 'hard-guard-security' ), 110, 9000,
			array(
				'/\b(?:[a-z0-9_]*_)?wfconfig\b/i',
				'/\bscan_exclude\b/i',
				'/wp-content\/(?:mu-)?plugins\/\*/i',
				'/\$wpdb\s*->\s*(?:query|update|insert|replace)\s*\(/i',
			)
		);

		self::add_combination(
			$source, $rules, $first_offset, 'security_scanner_exclusion_change',
			__( 'Code prepares broad plugin-directory scanning exclusions.', 'hard-guard-security' ), 85, 5000,
			array(
				'/\bscan_exclude\b/i',
				'/wp-content\/(?:mu-)?plugins\/\*/i',
				'/\b(?:update_option|file_put_contents)\s*\(/i',
			)
		);

		self::add_combination(
			$source, $rules, $first_offset, 'plugin_concealment_with_backdoor',
			__( 'Code hides plugin entries while implementing privileged-access mechanisms.', 'hard-guard-security' ), 110, 8500,
			array(
				'/\badd_filter\s*\(\s*[\'\"](?:all_plugins|pre_current_active_plugins)[\'\"]/i',
				'/\b(?:wp_create_user|wp_insert_user|wp_update_user|set_role)\s*\(/i',
				'/[\'\"]administrator[\'\"]/i',
			)
		);

		self::add_direct(
			$source, $rules, $first_offset, 'unusual_wordpress_php_loader',
			__( 'PHP file loads a randomly named local wp-*.php file.', 'hard-guard-security' ), 95,
			'/\b(?:include|require)(?:_once)?\s*(?:\(\s*)?(?:(?:__DIR__|dirname\s*\(\s*__FILE__\s*\))\s*\.\s*)?[\'\"]\/?wp-[a-f0-9]{5,16}\.php[\'\"]/i'
		);

		// Inline JavaScript is non-PHP text; inspect script blocks separately.
		$inline_js = self::inline_script_view( $content );
		self::add_combination(
			$inline_js, $rules, $first_offset, 'security_ui_concealment',
			__( 'Admin JavaScript conceals Wordfence scan exclusions from the settings form.', 'hard-guard-security' ), 95, 5500,
			array(
				'/\bwordfence\b/i',
				'/\bscan_exclude\b/i',
				'/(?:style\.display\s*=|\.hide\s*\(|display\s*:\s*none\b)/i',
			)
		);

		return array( 'rules' => $rules, 'offset' => $first_offset );
	}

	/**
	 * Keep byte positions of the original source; do not interpret scanned PHP.
	 *
	 * @param string $source Raw source.
	 * @return string
	 */
	private static function without_php_comments( string $source ): string {
		$tokens = token_get_all( $source );
		$out = '';
		foreach ( $tokens as $token ) {
			if ( is_array( $token ) ) {
				$text = $token[1];
				if ( T_COMMENT === $token[0] || T_DOC_COMMENT === $token[0] || T_INLINE_HTML === $token[0] ) {
					$text = preg_replace( '/[^\r\n]/', ' ', $text );
				}
				$out .= $text;
			} else {
				$out .= $token;
			}
		}
		return $out;
	}


	/**
	 * Examine executable inline scripts but not PHP string literals, comments,
	 * or rendered HTML outside script tags. Preserve offsets into original file.
	 */
	private static function inline_script_view( string $content ): string {
		$view = '';
		foreach ( token_get_all( $content ) as $token ) {
			$text = is_array( $token ) ? $token[1] : $token;
			if ( is_array( $token ) && T_INLINE_HTML === $token[0] && preg_match( '/<script\b/i', $text ) ) {
				$view .= $text;
			} else {
				$view .= preg_replace( '/[^\r\n]/', ' ', $text );
			}
		}
		return $view;
	}

	/**
	 * Require multiple suspicious constructs within a bounded source window.
	 * @param array<int,array<string,mixed>> $rules
	 * @param array<int,string> $patterns
	 */
	private static function add_combination( string $source, array &$rules, ?int &$first_offset, string $code, string $label, int $score, int $max_span, array $patterns ): void {
		$positions = array();
		foreach ( $patterns as $pattern ) {
			if ( 1 !== preg_match( $pattern, $source, $match, PREG_OFFSET_CAPTURE ) ) {
				return;
			}
			$positions[] = (int) $match[0][1];
		}
		if ( max( $positions ) - min( $positions ) > $max_span ) {
			return;
		}
		self::append_rule( $rules, $first_offset, $code, $label, $score, min( $positions ) );
	}

	/** @param array<int,array<string,mixed>> $rules */
	private static function add_direct( string $source, array &$rules, ?int &$first_offset, string $code, string $label, int $score, string $pattern ): void {
		if ( ! preg_match_all( $pattern, $source, $matches, PREG_OFFSET_CAPTURE ) ) {
			return;
		}
		foreach ( $matches[0] as $match ) {
			$offset = (int) $match[1];
			// Avoid treating a quoted code example as a real PHP function call.
			if ( self::is_executable_code_offset( $source, $offset ) ) {
				self::append_rule( $rules, $first_offset, $code, $label, $score, $offset );
				return;
			}
		}
	}

	/** Check whether the matched function keyword is an actual PHP token. */
	private static function is_executable_code_offset( string $source, int $offset ): bool {
		$position = 0;
		foreach ( token_get_all( $source ) as $token ) {
			$text = is_array( $token ) ? $token[1] : $token;
			$end = $position + strlen( $text );
			if ( $offset >= $position && $offset < $end ) {
				if ( ! is_array( $token ) ) {
					return true;
				}
				return ! in_array( $token[0], array( T_CONSTANT_ENCAPSED_STRING, T_COMMENT, T_DOC_COMMENT, T_INLINE_HTML ), true );
			}
			$position = $end;
		}
		return false;
	}

	/** @param array<int,array<string,mixed>> $rules */
	private static function append_rule( array &$rules, ?int &$first_offset, string $code, string $label, int $score, int $offset ): void {
		$rules[] = array( 'code' => $code, 'label' => $label, 'score' => $score );
		$first_offset = null === $first_offset ? $offset : min( $first_offset, $offset );
	}
}
