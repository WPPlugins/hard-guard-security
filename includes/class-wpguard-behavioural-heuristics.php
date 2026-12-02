<?php
/**
 * Conservative, read-only WordPress persistence checks used by Malware Scanner.
 *
 * These rules detect conjunctions of suspicious operations rather than keywords
 * alone. They never execute, include, decompress, or write scanned content. Limited literal normalization is static only.
 *
 * @package Hard_Guard_Security
 */
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class WPGUARD_Behavioural_Heuristics {
	public const ENGINE_VERSION = '3.3.8';

	/** Hide credential-like excerpts before truncation; no raw secret in a clipped window. */
	public static function safe_report_excerpt( string $value, int $offset, string $context = '', int $before = 160 ): string {
		if ( '' === $value ) { return ''; }
		$credential = '~(?:password|passwd|passphrase|secret|api[_ -]?key|access[_ -]?token|auth[_ -]?token|refresh[_ -]?token|private[_ -]?key|authorization|db[_ -]?pass|(?:auth|secure_auth|logged_in|nonce)[_-](?:key|salt)|bearer\s+|-----BEGIN [A-Z ]*PRIVATE KEY|token\b)~i';
		if ( preg_match( $credential, $context ) || preg_match( '~(?:^|/)(?:wp-config|config|configuration)(?:\.|$)|(?:^|/)\.env(?:\.|$)~i', $context ) ) {
			return '[Excerpt hidden because this location may contain credentials.]';
		}
		if ( preg_match( $credential, $value ) || preg_match( '~https?://[^\s/]+:[^\s/@]+@~i', $value ) ) {
			return '[Excerpt hidden because it may contain credentials.]';
		}
		$excerpt = substr( $value, max( 0, $offset - $before ), 420 );
		return trim( (string) preg_replace( '/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/', ' ', $excerpt ) );
	}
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
		$code = self::php_executable_view( $content );

		self::add_combination(
			$source, $rules, $first_offset, 'hidden_admin_persistence',
			__( 'Creates privileged WordPress users while hiding accounts from user lists.', 'hard-guard-security' ), 115, 8500,
			array(
				'/\b(?:wp_create_user|wp_insert_user|wp_update_user)\s*\(/i',
				'/\b(?:administrator|set_role\s*\(\s*[\'\"]administrator[\'\"])\b/i',
				'/\b(?:pre_user_query|pre_get_users|users_list_table_query_args)\b/i',
			), $code
		);

		self::add_combination(
			$source, $rules, $first_offset, 'admin_account_resurrection',
			__( 'User deletion hooks can recreate an administrator account.', 'hard-guard-security' ), 115, 8500,
			array(
				'/\badd_action\s*\(\s*[\'\"](?:deleted_user|delete_user)[\'\"]/i',
				'/\b(?:wp_create_user|wp_insert_user)\s*\(/i',
				'/[\'\"]administrator[\'\"]/i',
			), $code
		);

		self::add_combination(
			$source, $rules, $first_offset, 'secret_rest_admin_control',
			__( 'Secret-authenticated REST routes can create or modify WordPress administrators.', 'hard-guard-security' ), 115, 10000,
			array(
				'/\bregister_rest_route\s*\(/i',
				'/\b(?:wp_insert_user|wp_create_user|wp_update_user|set_role)\s*\(/i',
				'/[\'\"]administrator[\'\"]/i',
				'/\b(?:hash_equals|wp_check_password)\s*\(|\$_(?:GET|POST|REQUEST|COOKIE)\s*\[/i',
			), $code
		);

		self::add_combination(
			$source, $rules, $first_offset, 'self_replicating_wp_backdoor',
			__( 'PHP reads its own source and deploys copies to WordPress directories.', 'hard-guard-security' ), 115, 8000,
			array(
				'/\b(?:file_get_contents|file)\s*\(\s*__FILE__\s*\)|\bcopy\s*\(\s*__FILE__\s*,/i',
				'/\b(?:file_put_contents|copy|fwrite)\s*\(/i',
				'/wp-content\/(?:plugins|themes|mu-plugins|uploads)/i',
			), $code
		);

		self::add_combination(
			$source, $rules, $first_offset, 'wordpress_loader_injection',
			__( 'Self-copying code can append PHP loaders to other WordPress components.', 'hard-guard-security' ), 110, 8000,
			array(
				'/\bfile_put_contents\s*\(/i',
				'/\bFILE_APPEND\b/i',
				'/\b(?:include|require)(?:_once)?\b/i',
				'/wp-[a-f0-9]{5,16}\.php/i',
			), $code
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
			), $code
		);

		self::add_combination(
			$source, $rules, $first_offset, 'wordfence_exclusion_tampering',
			__( 'Direct database writes add broad Wordfence scan exclusions for plugin directories.', 'hard-guard-security' ), 110, 9000,
			array(
				'/\b(?:[a-z0-9_]*_)?wfconfig\b/i',
				'/\bscan_exclude\b/i',
				'/wp-content\/(?:mu-)?plugins\/\*/i',
				'/\$wpdb\s*->\s*(?:query|update|insert|replace)\s*\(/i',
			), $code
		);

		self::add_combination(
			$source, $rules, $first_offset, 'security_scanner_exclusion_change',
			__( 'Code prepares broad plugin-directory scanning exclusions.', 'hard-guard-security' ), 85, 5000,
			array(
				'/\bscan_exclude\b/i',
				'/wp-content\/(?:mu-)?plugins\/\*/i',
				'/\b(?:update_option|file_put_contents)\s*\(/i',
			), $code
		);

		self::add_combination(
			$source, $rules, $first_offset, 'plugin_concealment_with_backdoor',
			__( 'Code hides plugin entries while implementing privileged-access mechanisms.', 'hard-guard-security' ), 110, 8500,
			array(
				'/\badd_filter\s*\(\s*[\'\"](?:all_plugins|pre_current_active_plugins)[\'\"]/i',
				'/\b(?:wp_create_user|wp_insert_user|wp_update_user|set_role)\s*\(/i',
				'/[\'\"]administrator[\'\"]/i',
			), $code
		);

		self::add_direct(
			$source, $rules, $first_offset, 'unusual_wordpress_php_loader',
			__( 'PHP file loads a randomly named local wp-*.php file.', 'hard-guard-security' ), 95,
			'/\b(?:include|require)(?:_once)?\s*(?:\(\s*)?(?:(?:__DIR__|dirname\s*\(\s*__FILE__\s*\))\s*\.\s*)?[\'\"]\/?wp-[a-f0-9]{5,16}\.php[\'\"]/i'
		);

		self::analyse_php_flows( $code, $rules, $first_offset );
		self::analyse_file_uploads( $source, $code, $rules, $first_offset );
		self::analyse_legacy_webshell( $content, $code, $rules, $first_offset );
		self::analyse_payload_loaders( $source, $code, $rules, $first_offset );
		self::analyse_advanced_php_obfuscation( $content, $source, $code, $rules, $first_offset );
		self::analyse_webshell_review( $content, $code, $rules, $first_offset );
		self::analyse_short_tag_review( $content, $rules, $first_offset );

		// Correlate independent executable indicators, never decrypt or fetch data.
		// This is review evidence, not proof of a remote-to-eval data flow.
		self::add_combination( $code, $rules, $first_offset, 'php_encrypted_remote_execution_review', __( 'PHP combines decryption, remote response retrieval and dynamic code evaluation. Review the source and data flow.', 'hard-guard-security' ), 85, 12000, array(
			'~\bopenssl_decrypt\s*\(~i',
			'~\b(?:curl_exec|wp_remote_retrieve_body)\s*\(~i',
			'~\beval\s*\(~i',
		) );
		self::analyse_remote_response_flow( $code, $rules, $first_offset );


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
	 * Require multiple suspicious constructs within a bounded source window.
	 * @param array<int,array<string,mixed>> $rules
	 * @param array<int,string> $patterns
	 */
	private static function add_combination( string $source, array &$rules, ?int &$first_offset, string $code, string $label, int $score, int $max_span, array $patterns, ?string $executable = null ): void {
		$positions = array();
		foreach ( $patterns as $pattern ) {
			$hits = array();
			$cursor = 0;
			// Bound work per rule; consider later occurrences rather than only the first.
			for ( $i = 0; $i < 256 && preg_match( $pattern, $source, $match, PREG_OFFSET_CAPTURE, $cursor ); ++$i ) {
				$offset = (int) $match[0][1];
				$text = (string) $match[0][0];
				$cursor = $offset + max( 1, strlen( $text ) );
				// Calls, variable references and include keywords must begin in real code.
				if ( null !== $executable && preg_match( '/^(?:[a-z_][a-z0-9_]*\s*\(|\$|(?:include|require)(?:_once)?\b)/i', $text ) && ' ' === ( $executable[ $offset ] ?? ' ' ) ) {
					continue;
				}
				$hits[] = $offset;
			}
			if ( empty( $hits ) ) { return; }
			$positions[] = $hits;
		}
		$events = array();
		foreach ( $positions as $group => $hits ) {
			foreach ( $hits as $hit ) { $events[] = array( $hit, $group ); }
		}
		usort( $events, static function ( $a, $b ) { return $a[0] <=> $b[0]; } );
		$counts = array();
		$left = 0;
		foreach ( $events as $right => $event ) {
			$counts[ $event[1] ] = ( $counts[ $event[1] ] ?? 0 ) + 1;
			while ( $event[0] - $events[ $left ][0] > $max_span ) {
				$group = $events[ $left++ ][1];
				if ( 0 === --$counts[ $group ] ) { unset( $counts[ $group ] ); }
			}
			if ( count( $counts ) === count( $patterns ) ) {
				self::append_rule( $rules, $first_offset, $code, $label, $score, $events[ $left ][0] );
				return;
			}
		}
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
		$view = self::php_executable_view( $source );
		return isset( $view[ $offset ] ) && ' ' !== $view[ $offset ];
	}

	/** Mask non-executable tokens and preserve exact byte offsets. No source is evaluated. */
	public static function php_executable_view( string $source ): string {
		$out = '';
		$quoted = false;
		foreach ( token_get_all( $source ) as $token ) {
			$text = is_array( $token ) ? $token[1] : $token;
			$type = is_array( $token ) ? $token[0] : null;
			if ( T_START_HEREDOC === $type || ( null === $type && in_array( $text, array( '"', '`' ), true ) && false === $quoted ) ) {
				$quoted = T_START_HEREDOC === $type ? 'heredoc' : $text;
				$out .= self::blank( $text );
				continue;
			}
			if ( false !== $quoted ) {
				if ( ( 'heredoc' === $quoted && T_END_HEREDOC === $type ) || ( null === $type && $text === $quoted ) ) { $quoted = false; }
				$out .= self::blank( $text );
				continue;
			}
			$out .= in_array( $type, array( T_COMMENT, T_DOC_COMMENT, T_CONSTANT_ENCAPSED_STRING, T_ENCAPSED_AND_WHITESPACE, T_INLINE_HTML ), true ) ? self::blank( $text ) : $text;
		}
		return $out;
	}

	private static function blank( string $text ): string {
		return (string) preg_replace( '/[^\r\n]/', ' ', $text );
	}

	/** Limited, local data-flow approximation: simple assignments followed by dangerous sinks. */
	private static function analyse_php_flows( string $source, array &$rules, ?int &$offset ): void {
		$cursor = 0;
		for ( $i = 0; $i < 256 && preg_match( '~(\$[a-z_][a-z0-9_]*)\s*=\s*\$_(?:GET|POST|REQUEST|COOKIE|FILES)\b[^;]{0,400};~i', $source, $assignment, PREG_OFFSET_CAPTURE, $cursor ); ++$i ) {
			$start = (int) $assignment[0][1];
			$cursor = $start + strlen( $assignment[0][0] );
			$variable = preg_quote( $assignment[1][0], '~' );
			$window = substr( $source, $cursor, 1000 );
			// Stop at reassignment or a scope boundary. This is not interprocedural taint analysis.
			if ( preg_match( '~' . $variable . '\s*(?:[.+=-]?=)(?!=)|\bfunction\b|[{}]~i', $window, $boundary, PREG_OFFSET_CAPTURE ) ) {
				$window = substr( $window, 0, (int) $boundary[0][1] );
			}
			if ( preg_match( '~\b(?i:eval|system|shell_exec|passthru|exec|popen|proc_open)\s*\(\s*+@?\s*+' . $variable . '(?![a-zA-Z0-9_])~', $window ) ) {
				self::append_rule( $rules, $offset, 'php_request_alias_execution', __( 'A request-derived variable appears to reach a dangerous execution function.', 'hard-guard-security' ), 100, $start );
				break;
			}
			if ( preg_match( '~\b(?i:include|include_once|require|require_once)\b\s*(?:\(\s*)?' . $variable . '(?![a-zA-Z0-9_])~', $window ) ) {
				self::append_rule( $rules, $offset, 'php_request_alias_include', __( 'A request-derived variable appears to reach an include or require expression.', 'hard-guard-security' ), 100, $start );
				break;
			}
		}
		// Track a bounded chain of plain variable copies, stopping on a scope or
		// control-flow boundary. This is intentionally not a complete PHP parser.
		$cursor = 0;
		for ( $i = 0; $i < 128 && preg_match( '~(\$[a-zA-Z_][a-zA-Z0-9_]*)\s*=\s*\$_(?:GET|POST|REQUEST|COOKIE|FILES)\b[^;{}]{0,400};~', $source, $seed, PREG_OFFSET_CAPTURE, $cursor ); ++$i ) {
			$start = (int) $seed[0][1];
			$cursor = $start + strlen( $seed[0][0] );
			$tainted = array( $seed[1][0] => true );
			$tail = substr( $source, $cursor, 1400 );
			for ( $j = 0; $j < 12; ++$j ) {
				if ( preg_match( '~^\s*(\$[a-zA-Z_][a-zA-Z0-9_]*)\s*=\s*(\$[a-zA-Z_][a-zA-Z0-9_]*)\s*;~', $tail, $copy ) ) {
					if ( isset( $tainted[$copy[2]] ) ) { $tainted[$copy[1]] = true; } else { unset( $tainted[$copy[1]] ); }
					$tail = substr( $tail, strlen( $copy[0] ) );
					continue;
				}
				if ( count( $tainted ) > 1 && preg_match( '~^\s*+(?:@\s*+)?(?:(?:eval|system|shell_exec|passthru|exec|popen|proc_open)\s*\(\s*|(?:include|include_once|require|require_once)\b\s*(?:\(\s*)?)(\$[a-zA-Z_][a-zA-Z0-9_]*)(?![a-zA-Z0-9_])~i', $tail, $sink ) && isset( $tainted[$sink[1]] ) ) {
					self::append_rule( $rules, $offset, 'php_request_alias_chain', __( 'A request-derived value reaches a dangerous PHP operation through simple variable assignments.', 'hard-guard-security' ), 100, $start );
				}
				break;
			}
		}
		self::add_combination( $source, $rules, $offset, 'php_webshell_capability_cluster', __( 'Request handling, operating-system command execution and filesystem operations occur together. Review this code.', 'hard-guard-security' ), 70, 3500, array(
			'~\$_(?:GET|POST|REQUEST|COOKIE|FILES)\b~i',
			'~\b(?:shell_exec|passthru|system|proc_open|popen)\s*\(~i',
			'~\b(?:file_put_contents|move_uploaded_file|chmod|unlink)\s*\(~i',
		) );
	}




	/** Correlate legacy request-variable import, native command execution and an interactive UI. */
	private static function analyse_legacy_webshell( string $content, string $code, array &$rules, ?int &$offset ): void {
		// A bounded correlation, not a proof of authorization or complete taint tracking.
		$import = <<<'REGEX'
~(?<![\w$>:\\])(?:\\)?(?i:extract)\s*\(\s*\$(?:HTTP_(?:GET|POST)_VARS|_(?:GET|POST|REQUEST))\s*\)~
REGEX;
		if ( ! preg_match( $import, $code ) ) { return; }
		$html = self::inline_markup_view( $content );
		$html = self::without_nonvisible_markup( $html );
		// Keep actual form controls, not text in PHP strings or HTML comments.
		$form_fields = array();
		$cursor = 0;
		for ( $i = 0; $i < 128 && preg_match( '~<form\b[^>]{0,2048}>[\s\S]{0,24000}?</form\s*>~i', $html, $form, PREG_OFFSET_CAPTURE, $cursor ); ++$i ) {
			$cursor = $form[0][1] + strlen( $form[0][0] );
			preg_match_all( '~<(?:input|textarea)\b[^>]{0,2048}>~i', $form[0][0], $controls );
			foreach ( array_slice( $controls[0], 0, 256 ) as $control ) {
				if ( preg_match( '~\sname\s*=\s*(?:"([a-zA-Z_][a-zA-Z0-9_]*)"|\'([a-zA-Z_][a-zA-Z0-9_]*)\'|([a-zA-Z_][a-zA-Z0-9_]*)(?=\s|/?>))~i', $control, $name ) ) {
					$field = $name[1] ?: ( $name[2] ?: $name[3] );
					$form_fields[$field] = true;
				}
			}
		}
		$sink = <<<'REGEX'
~(?<![\w$>:\\])(?:\\)?(?i:system|exec|shell_exec|passthru|popen|proc_open)\s*\(\s*(\$[a-zA-Z_][a-zA-Z0-9_]*)(?=\s*[,)]\s*)~
REGEX;
		$cursor = 0;
		$review = null;
		for ( $i = 0; $i < 128 && preg_match( $sink, $code, $hit, PREG_OFFSET_CAPTURE, $cursor ); ++$i ) {
			$start = (int) $hit[0][1];
			$cursor = $start + strlen( $hit[0][0] );
			$base = max( 0, $start - 24000 );
			$before = substr( $code, $base, $start - $base );
			if ( ! preg_match( $import, $before ) ) { continue; }
			$field = substr( $hit[1][0], 1 );
			if ( isset( $form_fields[$field] ) ) {
				self::append_rule( $rules, $offset, 'php_request_import_command_console', __( 'PHP imports request variables and executes a variable matching an HTML form field as a system command. Review for an exposed webshell.', 'hard-guard-security' ), 110, $start );
				return;
			}
			// Older shells can generate the interface dynamically; require multiple
			// filesystem-navigation capabilities before reporting a review indicator.
			if ( preg_match( '~(?<![\w$>:])(?i:chdir)\s*\(~', $before ) && preg_match( '~(?<![\w$>:])(?i:opendir)\s*\(~', $before ) && preg_match( '~(?<![\w$>:])(?i:readdir)\s*\(~', $before ) ) { $review = $start; }
		}
		if ( null !== $review ) {
			self::append_rule( $rules, $offset, 'php_legacy_request_shell_review', __( 'PHP imports request variables and combines variable command execution with directory navigation. Review for a legacy webshell.', 'hard-guard-security' ), 85, $review );
		}
	}

	/** Keep literal markup and preserve byte offsets. Never render scanned content. */
	private static function inline_markup_view( string $content ): string {
		$html = '';
		foreach ( token_get_all( $content ) as $token ) {
			$text = is_array( $token ) ? $token[1] : $token;
			$html .= is_array( $token ) && T_INLINE_HTML === $token[0] ? $text : self::blank( $text );
		}
		return $html;
	}

	private static function without_nonvisible_markup( string $content ): string {
		return (string) preg_replace_callback( '~<!--.*?(?:-->|$)|<(script|style|template|pre|code)\b[^>]*>.*?(?:</\1\s*>|$)~is', static function ( $m ) { return self::blank( $m[0] ); }, $content );
	}

	/** Explicit defacement title plus corroborating defacement metadata; review only. */
	private static function analyse_defacement_markup( string $content, array &$rules, ?int &$offset ): void {
		if ( false === stripos( $content, '<title' ) || false === stripos( $content, '<meta' ) || false === stripos( $content, 'defaced' ) ) { return; }
		$view = self::without_nonvisible_markup( $content );
		if ( ! preg_match( '~<title\b[^>]{0,512}>\s*hacked\s+by\s+[^<\r\n]{1,256}</title\s*>~i', $view, $title, PREG_OFFSET_CAPTURE ) ) { return; }
		$base = max( 0, $title[0][1] - 4096 );
		$nearby = substr( $view, $base, 8192 );
		preg_match_all( '~<meta\b[^>]{0,1024}>~i', $nearby, $tags );
		foreach ( $tags[0] as $tag ) {
			if ( preg_match( '~\sname\s*=\s*(?:"keywords"|\'keywords\'|keywords(?=\s|/?>))~i', $tag ) && preg_match( '~\scontent\s*=\s*(?:"defaced"|\'defaced\'|defaced(?=\s|/?>))~i', $tag ) ) {
				self::append_rule( $rules, $offset, 'markup_defacement_review', __( 'HTML contains an explicit defacement title and matching defacement metadata. Verify whether the page was replaced.', 'hard-guard-security' ), 55, (int) $title[0][1] );
				return;
			}
		}
	}

	/** Detect direct upload-to-client-filename writes, without executing the source. */
	private static function analyse_file_uploads( string $source, string $code, array &$rules, ?int &$offset ): void {
		if ( false === strpos( $code, '$_FILES' ) ) { return; }
		// Require both arguments of the same native filesystem call, and the same
		// upload field. Literal keys are inspected only in the comment-free source;
		// the executable view must independently confirm the complete call structure.
		$pattern = <<<'REGEX'
~(?<![\w$\\])(?:\\)?(?i:copy|move_uploaded_file|rename)\s*\(\s*\$_FILES\s*\[\s*(?:(['"])([a-zA-Z0-9_.-]{1,128})\1|([0-9]{1,10}))\s*\]\s*\[\s*(['"])tmp_name\4\s*\]\s*,\s*\$_FILES\s*\[\s*(?:(['"])([a-zA-Z0-9_.-]{1,128})\5|([0-9]{1,10}))\s*\]\s*\[\s*(['"])name\8\s*\]\s*\)~
REGEX;
		$structure = <<<'REGEX'
~^(?:\\)?(?i:copy|move_uploaded_file|rename)\s*\(\s*\$_FILES\s*\[\s*(?:[0-9]{1,10})?\s*\]\s*\[\s*\]\s*,\s*\$_FILES\s*\[\s*(?:[0-9]{1,10})?\s*\]\s*\[\s*\]\s*\)$~D
REGEX;
		$cursor = 0;
		$best = null;
		for ( $i = 0; $i < 128 && preg_match( $pattern, $source, $hit, PREG_OFFSET_CAPTURE, $cursor ); ++$i ) {
			$start = (int) $hit[0][1];
			$length = strlen( $hit[0][0] );
			$cursor = $start + $length;
			if ( ( '' !== $hit[2][0] ? $hit[2][0] : $hit[3][0] ) !== ( '' !== $hit[6][0] ? $hit[6][0] : $hit[7][0] ) || ! preg_match( $structure, substr( $code, $start, $length ) ) ) { continue; }
			// Do not treat method calls, static calls, or namespaced lookalikes as native calls.
			$before = substr( $code, max( 0, $start - 256 ), min( 256, $start ) );
			if ( preg_match( '~(?:->|::|\\\\|\bfunction)\s*$~i', $before ) ) { continue; }
			if ( null === $best ) { $best = $start; }
			// A nearby executable echo of a shell-upload success message is additional
			// evidence, not a prerequisite for the generic risky-write finding.
			$after = substr( $source, $cursor, 512 );
			if ( preg_match( '~\becho\s+([\'\"])[^\'\"\r\n]{0,160}\bshell\s+uploaded\b[^\'\"\r\n]{0,160}\1~i', $after, $message, PREG_OFFSET_CAPTURE ) ) {
				$pos = $cursor + (int) $message[0][1];
				if ( 0 === strcasecmp( 'echo', substr( $code, $pos, 4 ) ) ) {
					self::append_rule( $rules, $offset, 'php_shell_upload_write', __( 'PHP writes an uploaded file to a client-supplied filename and emits a shell-upload success message.', 'hard-guard-security' ), 110, $start );
					return;
				}
			}
		}
		if ( null !== $best ) {
			self::append_rule( $rules, $offset, 'php_unsafe_upload_write', __( 'PHP writes an uploaded file directly to a client-supplied filename. Review authorization, file-type checks and destination.', 'hard-guard-security' ), 85, $best );
		}
	}

	/** Inspect nested decoder calls and normalize only short, literal hexadecimal escapes. */
	private static function analyse_advanced_php_obfuscation( string $content, string $source, string $code, array &$rules, ?int &$offset ): void {
		// Match only actual nested calls in the executable view, not quoted examples.
		$chain = <<<'REGEX'
~\beval\s*\(\s*+((?:@?\s*+(?:base64_decode|gzinflate|gzuncompress|gzdecode|str_rot13|hex2bin|htmlspecialchars_decode|html_entity_decode|urldecode|rawurldecode)\s*\(\s*+){2,12})~i
REGEX;
		if ( preg_match( $chain, $code, $hit, PREG_OFFSET_CAPTURE ) && preg_match_all( '~\b(?:base64_decode|gzinflate|gzuncompress|gzdecode|str_rot13|hex2bin)\s*\(~i', $hit[1][0] ) >= 2 ) {
			self::append_rule( $rules, $offset, 'php_nested_decoder_execution', __( 'PHP evaluates data passed through multiple nested decoding or decompression functions.', 'hard-guard-security' ), 120, (int) $hit[0][1] );
		}
		// Fast gate: ordinary PHP never needs an additional tokenization pass.
		if ( false === strpos( $source, '\x' ) || false === strpos( $code, '$_FILES' ) ) { return; }
		$normalized = '';
		$position = 0;
		$global_count = 0;
		$global_offset = null;
		$changed = false;
		foreach ( token_get_all( $content ) as $token ) {
			$text = is_array( $token ) ? $token[1] : $token;
			$length = strlen( $text );
			$replacement = substr( $source, $position, $length );
			// Only simple double-quoted identifier literals, never interpolated strings,
			// arbitrary payloads, comments, or long embedded HTML. Preserve byte offsets.
			if ( is_array( $token ) && T_CONSTANT_ENCAPSED_STRING === $token[0] && $length <= 512 && '"' === $text[0] && false !== strpos( $text, '\x' ) ) {
				$body = substr( $text, 1, -1 );
				if ( preg_match( '~^(?:[a-zA-Z0-9_]|\\\\x[0-9a-fA-F]{1,2})+$~D', $body ) ) {
					$decoded = preg_replace_callback( '~\\\\x([0-9a-fA-F]{1,2})~', static function ( $m ) { return chr( hexdec( $m[1] ) ); }, $body );
					if ( is_string( $decoded ) && preg_match( '~^[a-zA-Z0-9_]+$~D', $decoded ) ) {
						$replacement = str_pad( '"' . $decoded . '"', $length, ' ' );
						$changed = true;
						if ( 'GLOBALS' === $decoded && '${' === substr( $code, max( 0, $position - 2 ), 2 ) ) {
							++$global_count;
							if ( null === $global_offset ) { $global_offset = $position - 2; }
						}
					}
				}
			}
			$normalized .= $replacement;
			$position += $length;
		}
		if ( ! $changed ) { return; }
		// Reuse the same executable-code checks and original byte positions for upload detection.
		$upload = array();
		$upload_offset = null;
		self::analyse_file_uploads( $normalized, $code, $upload, $upload_offset );
		foreach ( $upload as $rule ) {
			self::append_rule( $rules, $offset, $rule['code'], $rule['label'], $rule['score'], (int) $upload_offset );
		}
		// Obfuscated global indirection alone is not malware. Require a risky upload
		// plus actual outbound HTTP operations or explicit error-log suppression.
		$log_suppression = false;
		if ( preg_match( '~\bini_set\s*\(\s*[\'\"]log_errors[\'\"]\s*,\s*0\s*\)~i', $normalized, $log_hit, PREG_OFFSET_CAPTURE ) ) {
			$log_suppression = (bool) preg_match( '~^ini_set\s*\(\s*,\s*0\s*\)$~iD', substr( $code, $log_hit[0][1], strlen( $log_hit[0][0] ) ) );
		}
		if ( $global_count >= 4 && ! empty( $upload ) && ( ( preg_match( '~\bcurl_init\s*\(~i', $code ) && preg_match( '~\bcurl_exec\s*\(~i', $code ) ) || $log_suppression ) ) {
			self::append_rule( $rules, $offset, 'php_obfuscated_webshell_capabilities', __( 'Obfuscated PHP global references occur with an unsafe upload and network or log-suppression operations. Review for a webshell.', 'hard-guard-security' ), 115, (int) $global_offset );
		}
	}

	/** Static review of packed execution and independent webshell capabilities. */
	private static function analyse_webshell_review( string $content, string $code, array &$rules, ?int &$offset ): void {
		// Use lexer tokens to inspect actual eval arguments and legacy executable
		// regular-expression replacements. Never evaluate or unpack the argument.
		if ( preg_match( '~\b(?:eval|preg_replace)\s*\(~i', $code ) ) {
			$tokens = token_get_all( $content );
			$position = 0;
			$count = count( $tokens );
			$packed_reported = false;
			$replacement_reported = false;
			for ( $i = 0; $i < $count; ++$i ) {
				$token = $tokens[$i];
				$text = is_array( $token ) ? $token[1] : $token;
				$start = $position;
				$position += strlen( $text );
				if ( ! is_array( $token ) || ' ' === ( $code[$start] ?? ' ' ) ) { continue; }
				$is_eval = T_EVAL === $token[0];
				$is_replace = T_STRING === $token[0] && 0 === strcasecmp( $text, 'preg_replace' );
				if ( ! $is_eval && ! $is_replace ) { continue; }
				if ( $is_replace && preg_match( '~(?:->|::|\\\\|\bfunction)\s*$~i', substr( $code, max( 0, $start - 128 ), min( 128, $start ) ) ) ) { continue; }
				$j = $i + 1;
				while ( $j < $count && is_array( $tokens[$j] ) && in_array( $tokens[$j][0], array( T_WHITESPACE, T_COMMENT, T_DOC_COMMENT ), true ) ) { ++$j; }
				if ( '(' !== ( $tokens[$j] ?? null ) ) { continue; }
				$depth = 1;
				$arg = 0;
				$pattern = '';
				$large_literal = false;
				$decoder = false;
				for ( ++$j, $end = min( $count, $j + 512 ); $j < $end && $depth > 0; ++$j ) {
					$part = $tokens[$j];
					if ( is_string( $part ) ) {
						if ( '(' === $part ) { ++$depth; }
						elseif ( ')' === $part ) { --$depth; }
						elseif ( ',' === $part && 1 === $depth ) { ++$arg; }
						continue;
					}
					if ( T_CONSTANT_ENCAPSED_STRING === $part[0] ) {
						if ( $is_replace && 0 === $arg && 1 === $depth && '' === $pattern && strlen( $part[1] ) <= 256 ) { $pattern = substr( $part[1], 1, -1 ); }
						if ( ( $is_eval || 1 === $arg ) && strlen( $part[1] ) >= 1024 ) { $large_literal = true; }
					}
					if ( T_STRING === $part[0] && in_array( strtolower( $part[1] ), array( 'base64_decode', 'gzinflate', 'gzuncompress', 'gzdecode', 'str_rot13', 'hex2bin' ), true ) ) { $decoder = true; }
				}
				if ( $is_eval && $decoder ) {
					self::append_rule( $rules, $offset, 'php_eval_decoder_review', __( 'Dynamic PHP evaluation contains a decoding or decompression operation. Review the origin of the evaluated data.', 'hard-guard-security' ), 100, $start );
					break;
				}
				if ( $is_eval && $large_literal && ! $packed_reported ) {
					self::append_rule( $rules, $offset, 'php_packed_eval_literal_review', __( 'PHP evaluates an expression containing a large literal. Review for packed or embedded executable code.', 'hard-guard-security' ), 85, $start );
					$packed_reported = true;
				}
				// The historical /e modifier is executable only on older PHP releases.
				if ( $is_replace && ! $replacement_reported && $large_literal && strlen( $pattern ) > 2 && preg_match( '~^([^a-zA-Z0-9\s\\\\]).*\1[imsxADSUXJu]*e[imsxADSUXJu]*$~sD', $pattern ) ) {
					self::append_rule( $rules, $offset, 'php_legacy_executable_replacement_review', __( 'A legacy regular expression uses an executable replacement modifier with a large literal. Review for embedded PHP code.', 'hard-guard-security' ), 85, $start );
					$replacement_reported = true;
				}
			}
		}
		// Independent capabilities are review evidence, not proof of an exposed
		// or unauthenticated console. Avoid treating database tools alone as malware.
		if ( ! preg_match( '~\$(?:_(?:GET|POST|REQUEST|FILES|COOKIE)|HTTP_(?:GET|POST|POST_FILES|COOKIE)_VARS)\b~', $code, $request, PREG_OFFSET_CAPTURE ) ) { return; }
		$command = preg_match( '~(?<![\w$:>])(?:shell_exec|system|passthru|exec|popen|proc_open)\s*\(\s*+@?\s*+(?:\$|[a-zA-Z_][a-zA-Z0-9_]*\s*\()~i', $code );
		$navigation = preg_match( '~(?<![\w$:>])(?:chdir|opendir|readdir|scandir|glob|getcwd)\s*\(~i', $code );
		$read = preg_match( '~(?<![\w$:>])(?:readfile|file_get_contents|fread|fpassthru|file)\s*\(~i', $code );
		$write = preg_match( '~(?<![\w$:>])(?:file_put_contents|fwrite|unlink|chmod|rename|copy|move_uploaded_file|symlink)\s*\(~i', $code );
		$command_count = preg_match_all( '~(?<![\w$:>])(?:shell_exec|system|passthru|exec|popen|proc_open)\s*\(~i', $code );
		$runtime = preg_match( '~\b(?:error_reporting|ini_set|set_time_limit)\s*\(~i', $code );
		$decoded_input = preg_match( '~\b(?:base64_decode|gzinflate|gzuncompress|str_rot13|hex2bin)\s*\(~i', $code );
		$interactive_form = $command && false !== stripos( $content, '<form' ) && preg_match( '~<form\b~i', self::without_nonvisible_markup( self::inline_markup_view( $content ) ) );
		foreach ( $rules as $existing ) {
			if ( ( 'request_execution' === self::risk_group( $existing['code'] ) && $existing['score'] >= 85 ) || 'php_obfuscated_webshell_capabilities' === $existing['code'] ) { return; }
		}
		if ( $command && ( ( $navigation && ( $read || $write ) ) || ( $command_count >= 2 && $runtime && $read ) || ( $interactive_form && ( $navigation || $decoded_input ) ) ) ) {
			self::append_rule( $rules, $offset, 'php_interactive_shell_capabilities_review', __( 'PHP combines web request handling and system-command execution with filesystem, decoding or interactive-console indicators. Review authorization and purpose.', 'hard-guard-security' ), 85, (int) $request[0][1] );
		} elseif ( $navigation && $read && $write && $runtime && preg_match( '~\b(?:readfile|fpassthru|move_uploaded_file|chmod|unlink)\s*\(~i', $code ) ) {
			self::append_rule( $rules, $offset, 'php_file_manager_capabilities_review', __( 'PHP combines web request handling, filesystem navigation, file reads and writes, and runtime-setting changes. Review this file manager.', 'hard-guard-security' ), 55, (int) $request[0][1] );
		}
	}

	/** Review old PHP short tags even when the host disables short_open_tag. */
	private static function analyse_short_tag_review( string $content, array &$rules, ?int &$offset ): void {
		if ( ! preg_match( '~<\?(?!php\b|=|xml\b)(?=[\s$@/])~i', $content ) ) { return; }
		// Only reinterpret short-tag candidates inside inline HTML, never inside
		// normal PHP comments/strings. Skip common documentation and markup blocks.
		$position = 0;
		foreach ( token_get_all( $content ) as $token ) {
			$text = is_array( $token ) ? $token[1] : $token;
			if ( is_array( $token ) && T_INLINE_HTML === $token[0] ) {
				$visible = self::without_nonvisible_markup( $text );
				if ( preg_match( '~<\?(?!php\b|=|xml\b)(?=[\s$@/])~i', $visible, $match, PREG_OFFSET_CAPTURE ) ) {
					$start = (int) $match[0][1];
					// Only a candidate view, no changes to the original source or INI settings.
					$sample = preg_replace( '~<\?(?!php\b|=|xml\b)(?=[\s$@/])~i', '<?php ', substr( $text, $start ) );
					if ( is_string( $sample ) ) {
						$view = self::php_executable_view( $sample );
						$local = array(); $local_offset = null;
						self::analyse_webshell_review( $sample, $view, $local, $local_offset );
						self::analyse_php_flows( $view, $local, $local_offset );
						foreach ( $local as $rule ) {
							self::append_rule( $rules, $offset, $rule['code'], $rule['label'], $rule['score'], $position + $start );
						}
					}
					// One alternate view per file keeps additional tokenization bounded.
					return;
				}
			}
			$position += strlen( $text );
		}
	}

	/** Detect tightly coupled executable writes and indirect decoding without running scanned PHP. */
	private static function analyse_payload_loaders( string $source, string $code, array &$rules, ?int &$offset ): void {
		// Require an actual nested read/write call, a literal executable destination,
		// an HTTP(S) URL (possibly split into literals), and request data in that URL.
		$write = <<<'REGEX'
~(?<![\w:$>])file_put_contents\s*\(\s*(['"])[^'"\r\n]{1,240}\.(?:php[0-9]*|phtml|pht|phar|phps|inc)\1\s*,\s*+@?\s*+file_get_contents\s*\(\s*~i
REGEX;
		$cursor = 0;
		for ( $i = 0; $i < 128 && preg_match( $write, $source, $hit, PREG_OFFSET_CAPTURE, $cursor ); ++$i ) {
			$start = (int) $hit[0][1];
			$cursor = $start + strlen( $hit[0][0] );
			if ( ! preg_match( '~^file_put_contents\s*\(\s*,\s*+@?\s*+file_get_contents\s*\(\s*$~i', substr( $code, $start, $cursor - $start ) ) ) { continue; }
			$url = substr( $source, $cursor, 2048 );
			// Accept only simple literal concatenations followed by a direct request value.
			if ( ! preg_match( '~^((?:[\'\"][^\'\"\\\\\r\n]{1,512}[\'\"]\s*\.\s*){1,16})(\$_(?:GET|POST|REQUEST|COOKIE)\s*\[\s*[\'\"][^\'\"\r\n]{1,128}[\'\"]\s*\])\s*\)~i', $url, $parts, PREG_OFFSET_CAPTURE ) ) { continue; }
			preg_match_all( '~([\'\"])([^\'\"]*)\1~', $parts[1][0], $literals );
			$prefix = implode( '', $literals[2] );
			$request_pos = $cursor + (int) $parts[2][1];
			if ( preg_match( '~^https?://[^/\s]+~i', $prefix ) && '$' === ( $code[ $request_pos ] ?? '' ) ) {
				self::append_rule( $rules, $offset, 'php_remote_payload_write', __( 'Request-controlled remote data is downloaded directly into an executable PHP file.', 'hard-guard-security' ), 110, $start );
				break;
			}
		}

		// Resolve only simple literal aliases in a bounded window preceding eval.
		// No PHP evaluation, payload decoding, dynamic invocation or network access.
		$cursor = 0;
		for ( $i = 0; $i < 128 && preg_match( '~\beval\s*\(\s*+@?\s*+(\$[a-z_][a-z0-9_]*)\s*\(\s*+@?\s*+(\$[a-z_][a-z0-9_]*)\s*\(~i', $code, $hit, PREG_OFFSET_CAPTURE, $cursor ); ++$i ) {
			$start = (int) $hit[0][1];
			$cursor = $start + strlen( $hit[0][0] );
			$base = max( 0, $start - 16384 );
			$outer = self::literal_function_alias( $source, $code, $hit[1][0], $base, $start );
			$inner = self::literal_function_alias( $source, $code, $hit[2][0], $base, $start );
			$decoders = array( 'base64_decode', 'gzinflate', 'gzuncompress', 'gzdecode', 'str_rot13', 'hex2bin' );
			if ( in_array( $outer, $decoders, true ) && in_array( $inner, $decoders, true ) ) {
				self::append_rule( $rules, $offset, 'php_obfuscated_decoder_execution', __( 'PHP dynamically executes data processed by statically resolved decoder aliases.', 'hard-guard-security' ), 120, $start );
				break;
			}
		}
	}

	/** Bounded, straight-line response-to-eval indicator. Never retrieve or evaluate content. */
	private static function analyse_remote_response_flow( string $code, array &$rules, ?int &$offset ): void {
		$cursor = 0;
		for ( $i = 0; $i < 128 && preg_match( '~(\$[a-zA-Z_][a-zA-Z0-9_]*)\s*=\s*+@?\s*+(?:curl_exec|wp_remote_retrieve_body)\s*\([^;{}]{0,600}\)\s*;~i', $code, $hit, PREG_OFFSET_CAPTURE, $cursor ); ++$i ) {
			$start = (int) $hit[0][1];
			$cursor = $start + strlen( $hit[0][0] );
			$tainted = array( $hit[1][0] => true );
			$tail = substr( $code, $cursor, 1800 );
			for ( $j = 0; $j < 12; ++$j ) {
				if ( preg_match( '~^\s*(\$[a-zA-Z_][a-zA-Z0-9_]*)\s*=\s*(\$[a-zA-Z_][a-zA-Z0-9_]*)\s*;~', $tail, $copy ) ) {
					if ( isset( $tainted[$copy[2]] ) ) { $tainted[$copy[1]] = true; } else { unset( $tainted[$copy[1]] ); }
					$tail = substr( $tail, strlen( $copy[0] ) );
					continue;
				}
				if ( preg_match( '~^\s*+@?\s*+eval\s*\(\s*(\$[a-zA-Z_][a-zA-Z0-9_]*)\s*\)~i', $tail, $sink ) && isset( $tainted[$sink[1]] ) ) {
					self::append_rule( $rules, $offset, 'php_remote_response_eval', __( 'A retrieved response appears to reach PHP code evaluation through a local assignment chain.', 'hard-guard-security' ), 110, $start );
					return;
				}
				break;
			}
		}
	}

	/** Resolve a plain ASCII literal assignment or concatenation of literal string offsets. */
	private static function literal_function_alias( string $source, string $code, string $variable, int $base, int $end ): string {
		$window = substr( $code, $base, $end - $base );
		$pattern = '~' . preg_quote( $variable, '~' ) . '(?![a-zA-Z0-9_])\s*=(?!=|>)~';
		if ( ! preg_match_all( $pattern, $window, $assignments, PREG_OFFSET_CAPTURE ) ) { return ''; }
		$last = end( $assignments[0] );
		$assignment = $base + (int) $last[1];
		$rhs = $assignment + strlen( $last[0] );
		$tail = substr( $source, $rhs, min( 4096, $end - $rhs ) );
		if ( preg_match( '~^\s*([\'\"])([a-zA-Z0-9_]{1,64})\1\s*;~', $tail, $literal ) ) { return strtolower( $literal[2] ); }
		if ( ! preg_match( '~^\s*((?:\$[a-zA-Z_][a-zA-Z0-9_]*\s*\[\s*[0-9]{1,3}\s*\]\s*\.\s*){1,63}\$[a-zA-Z_][a-zA-Z0-9_]*\s*\[\s*[0-9]{1,3}\s*\])\s*;~', $tail, $expression ) ) { return ''; }
		preg_match_all( '~(\$[a-zA-Z_][a-zA-Z0-9_]*)\s*\[\s*([0-9]{1,3})\s*\]~', $expression[1], $indices, PREG_SET_ORDER );
		$result = '';
		$alphabets = array();
		foreach ( $indices as $index ) {
			$name = $index[1];
			if ( ! isset( $alphabets[ $name ] ) ) {
				$before = substr( $code, $base, $assignment - $base );
				if ( ! preg_match_all( '~' . preg_quote( $name, '~' ) . '(?![a-zA-Z0-9_])\s*=(?!=|>)~', $before, $matches, PREG_OFFSET_CAPTURE ) ) { return ''; }
				$match = end( $matches[0] );
				$pos = $base + (int) $match[1] + strlen( $match[0] );
				if ( ! preg_match( '~^\s*([\'\"])([a-zA-Z0-9_]{1,256})\1\s*;~', substr( $source, $pos, 512 ), $alphabet ) ) { return ''; }
				$alphabets[ $name ] = $alphabet[2];
			}
			$char = $alphabets[ $name ][ (int) $index[2] ] ?? '';
			if ( '' === $char ) { return ''; }
			$result .= $char;
		}
		return strtolower( $result );
	}

	/** Scan standalone JS and actual inline script bodies. Bounded static analysis, not a JS runtime. */
	public static function analyse_javascript( string $content, bool $standalone ): array {
		$rules = array();
		$offset = null;
		if ( $standalone ) {
			self::javascript_rules( $content, $rules, $offset, 0 );
		} else {
			foreach ( self::javascript_blocks( $content ) as $block ) { self::javascript_rules( $block[0], $rules, $offset, $block[1] ); }
		}
		return array( 'rules' => $rules, 'offset' => $offset );
	}

	/** Extract actual inline script bodies with their original byte offsets. */
	public static function javascript_blocks( string $content ): array {
		if ( false === stripos( $content, '<script' ) ) { return array(); }
		$html = '';
		foreach ( token_get_all( $content ) as $token ) {
			$text = is_array( $token ) ? $token[1] : $token;
			$html .= is_array( $token ) && T_INLINE_HTML === $token[0] ? $text : self::blank( $text );
		}
		$html = (string) preg_replace_callback( '~<!--.*?(?:-->|$)|<(textarea|title)\b[^>]*>.*?(?:</\1\s*>|$)~is', static function ( $m ) { return self::blank( $m[0] ); }, $html );
		$result = array();
		$cursor = 0;
		for ( $i = 0; $i < 128 && preg_match( '~<script\b([^>]*)>(.*?)</script\s*>~is', $html, $block, PREG_OFFSET_CAPTURE, $cursor ); ++$i ) {
			$cursor = (int) $block[0][1] + strlen( $block[0][0] );
			if ( preg_match( '~(?:^|\s)type\s*=\s*["\']?(?:application/(?:ld\+json|json)|text/(?:plain|template))~i', $block[1][0] ) ) { continue; }
			$result[] = array( $block[2][0], (int) $block[2][1] );
		}
		return $result;
	}

	public static function javascript_executable_view( string $source ): string {
		// Lightweight lexer: remove comments and quoted literals while preserving byte offsets.
		// Template interpolation and regex literals are not fully parsed by this conservative lexer.
		$view = '';
		$length = strlen( $source );
		$cursor = 0;
		while ( $cursor < $length ) {
			$start = $cursor;
			$c = $source[ $cursor++ ];
			$next = $source[ $cursor ] ?? '';
			if ( '/' === $c && '/' === $next ) {
				$cursor += strcspn( $source, "\r\n", $cursor );
			} elseif ( '/' === $c && '*' === $next ) {
				$end = strpos( $source, '*/', $cursor + 1 );
				$cursor = false === $end ? $length : $end + 2;
			} elseif ( in_array( $c, array( "'", '"', '`' ), true ) ) {
				while ( $cursor < $length ) {
					$x = $source[ $cursor++ ];
					if ( '\\' === $x && $cursor < $length ) { ++$cursor; continue; }
					if ( $x === $c ) { break; }
				}
			} else {
				$cursor += strcspn( $source, "/\"'`", $cursor );
				$view .= substr( $source, $start, $cursor - $start );
				continue;
			}
			$view .= self::blank( substr( $source, $start, $cursor - $start ) );
		}
		return $view;
	}

	private static function javascript_rules( string $source, array &$rules, ?int &$offset, int $base ): void {
		if ( ! preg_match( '~\b(?:eval|Function|location|sendBeacon|fetch|wordfence|createElement|clipboard|XMLHttpRequest)\b~i', $source ) ) { return; }
		$view = self::javascript_executable_view( $source );
		$local = array();
		$first = null;
		if ( preg_match( '~\b(?:eval|Function)\s*\(\s*(?:atob|unescape|decodeURIComponent|String\s*\.\s*fromCharCode)\s*\(~i', $view, $hit, PREG_OFFSET_CAPTURE ) ) {
			self::append_rule( $local, $first, 'js_decoded_execution', __( 'JavaScript passes decoded data directly into dynamic code execution.', 'hard-guard-security' ), 95, (int) $hit[0][1] );
		}
		$cursor = 0;
		for ( $i = 0; $i < 128 && preg_match( '~\b(?:const|let|var)\s+([a-zA-Z_$][a-zA-Z0-9_$]*)\s*=\s*(?:atob|unescape|decodeURIComponent|String\s*\.\s*fromCharCode)\s*\([^;]{0,800};~', $view, $assignment, PREG_OFFSET_CAPTURE, $cursor ); ++$i ) {
			$start = (int) $assignment[0][1];
			$cursor = $start + strlen( $assignment[0][0] );
			$variable = preg_quote( $assignment[1][0], '~' );
			$window = substr( $view, $cursor, 1000 );
			if ( preg_match( '~(?<![a-zA-Z0-9_$])' . $variable . '\s*(?:[.+=-]?=)(?!=)|\bfunction\b|[{}]~', $window, $boundary, PREG_OFFSET_CAPTURE ) ) {
				$window = substr( $window, 0, (int) $boundary[0][1] );
			}
			if ( preg_match( '~\b(?:eval|Function)\s*\(\s*' . $variable . '(?![a-zA-Z0-9_$])~', $window ) ) {
				self::append_rule( $local, $first, 'js_decoded_alias_execution', __( 'A decoded JavaScript variable appears to reach dynamic code execution.', 'hard-guard-security' ), 95, $start );
				break;
			}
		}
		self::add_combination( $view, $local, $first, 'js_obfuscated_execution', __( 'JavaScript combines several decoding techniques with dynamic code execution.', 'hard-guard-security' ), 75, 1800, array(
			'~\b(?:eval|new\s+Function)\s*\(~', '~\batob\s*\(~', '~\bString\s*\.\s*fromCharCode\s*\(~',
		) );
		self::analyse_redirect_flow( $view, $local, $first );
		self::add_combination( $view, $local, $first, 'js_form_collection_transport', __( 'JavaScript combines form data collection, event handling, decoding and outbound requests. Review the destination and purpose.', 'hard-guard-security' ), 45, 1200, array(
			'~\b(?:new\s+FormData|serializeArray)\s*\(~', '~\b(?:addEventListener|onsubmit)\b~', '~\b(?:sendBeacon|fetch)\s*\(~', '~\b(?:atob|unescape|decodeURIComponent|String\s*\.\s*fromCharCode)\s*\(~',
		) );
		// Require a decoded source on the same script variable that is inserted into the DOM.
		// Check the original literal only after confirming the call starts in executable JS.
		$cursor = 0;
		$pattern = <<<'REGEX'
~\b(?:const|let|var)\s+([a-zA-Z_$][\w$]*)\s*=\s*document\s*\.\s*createElement\s*\(\s*(['"])script\2\s*\)~i
REGEX;
		for ( $i = 0; $i < 128 && preg_match( $pattern, $source, $hit, PREG_OFFSET_CAPTURE, $cursor ); ++$i ) {
			$start = (int) $hit[0][1];
			$cursor = $start + strlen( $hit[0][0] );
			if ( ' ' === ( $view[ $start ] ?? ' ' ) ) { continue; }
			$name = preg_quote( $hit[1][0], '~' );
			$window = substr( $view, $cursor, 1500 );
			if ( preg_match( '~(?<![\w$])' . $name . '\s*=(?!=|>)|\bfunction\b|[{}]~', $window, $boundary, PREG_OFFSET_CAPTURE ) ) {
				$window = substr( $window, 0, (int) $boundary[0][1] );
			}
			if ( preg_match( '~(?<![\w$])' . $name . '\s*\.\s*src\s*=\s*(?:atob|unescape|decodeURIComponent|String\s*\.\s*fromCharCode)\s*\([^;]{0,500};~', $window, $assignment, PREG_OFFSET_CAPTURE ) ) {
				$tail = substr( $window, (int) $assignment[0][1] + strlen( $assignment[0][0] ) );
				if ( preg_match( '~\b(?:appendChild|append|prepend)\s*\(\s*' . $name . '(?![\w$])~', $tail ) ) {
					self::append_rule( $local, $first, 'js_decoded_script_insertion', __( 'JavaScript assigns a decoded source to a script element and inserts it into the document. Review the source.', 'hard-guard-security' ), 65, $start );
					break;
				}
			}
		}
		self::analyse_contextual_script_loader( $source, $view, $local, $first );
		self::analyse_advanced_javascript( $source, $view, $local, $first );
		self::add_combination( $view, $local, $first, 'js_form_decoded_transport', __( 'Form collection occurs near a request with a decoded destination. Review the destination and data flow.', 'hard-guard-security' ), 55, 1200, array(
			'~\b(?:new\s+FormData|serializeArray)\s*\(~', '~\b(?:addEventListener|onsubmit)\b~', '~\b(?:sendBeacon|fetch)\s*\(\s*(?:atob|unescape|decodeURIComponent|String\s*\.\s*fromCharCode)\s*\(~',
		) );
		self::analyse_security_ui( $source, $view, $local, $first );
		if ( $base > 0 && strlen( $view ) <= 131072 && preg_match( '/\[(?:\s*\d{1,3}\s*,){64,}\s*\d{1,3}\s*\]/', $view, $hit, PREG_OFFSET_CAPTURE ) && preg_match( '/\bString\s*\.\s*fromCharCode\s*\([^)]{0,250}\^/i', $view ) && preg_match( '/\batob\s*\(/i', $view ) && preg_match( '/\bnew\s+Function\s*\(/i', $view ) ) {
			self::append_rule( $local, $first, 'obfuscated_inline_js_loader', __( 'Inline JavaScript decodes a large numeric payload using XOR and Base64, then executes it with new Function().', 'hard-guard-security' ), 100, (int) $hit[0][1] );
		}
		foreach ( $local as $rule ) { $rules[] = $rule; }
		if ( null !== $first ) { $offset = null === $offset ? $base + $first : min( $offset, $base + $first ); }
	}


	/** Require a decoded value at a navigation sink, not merely nearby URL handling. */
	private static function analyse_redirect_flow( string $view, array &$rules, ?int &$offset ): void {
		$decoder = '(?:atob|unescape|String\s*\.\s*fromCharCode)\s*\(';
		$sink = '(?<![\w$.])(?:(?:window|document|self|globalThis)\s*\.\s*)?location\s*(?:\.\s*(?:replace|assign)\s*\(|(?:\.\s*href\s*)?=(?!=|>)\s*)';
		if ( ! preg_match( '~' . $decoder . '~', $view ) || ! preg_match( '~' . $sink . '~', $view ) ) { return; }
		$label = __( 'A decoded JavaScript value appears to reach browser navigation. Review the destination.', 'hard-guard-security' );
		if ( preg_match( '~' . $sink . '\s*(?:decodeURIComponent\s*\(\s*)?' . $decoder . '~', $view, $hit, PREG_OFFSET_CAPTURE ) ) {
			self::append_rule( $rules, $offset, 'js_obfuscated_redirect', $label, 60, (int) $hit[0][1] );
			return;
		}
		$cursor = 0;
		$pattern = '~(?<![\w$.])([a-zA-Z_$][\w$]*)\s*=(?!=|>)\s*(?:decodeURIComponent\s*\(\s*)?' . $decoder . '[^;{}]{0,800}(?:;|(?=\r?\n))~';
		for ( $i = 0; $i < 128 && preg_match( $pattern, $view, $match, PREG_OFFSET_CAPTURE, $cursor ); ++$i ) {
			$start = (int) $match[0][1];
			$cursor = $start + strlen( $match[0][0] );
			$aliases = array( $match[1][0] => true );
			$window = substr( $view, $cursor, 1600 );
			foreach ( array_slice( preg_split( '~[;\r\n]~', $window, 13 ), 0, 12 ) as $statement ) {
				$statement = trim( $statement );
				if ( '' === $statement ) { continue; }
				if ( preg_match( '~^' . $sink . '\s*([a-zA-Z_$][\w$]*)\s*\)?\s*\}*\s*$~D', $statement, $target ) && isset( $aliases[$target[1]] ) ) {
					self::append_rule( $rules, $offset, 'js_obfuscated_redirect', $label, 60, $start );
					return;
				}
				if ( preg_match( '~^(?:(?:const|let|var)\s+)?([a-zA-Z_$][\w$]*)\s*=(?!=|>)\s*([a-zA-Z_$][\w$]*)\s*$~D', $statement, $alias ) ) {
					if ( isset( $aliases[$alias[2]] ) ) { $aliases[$alias[1]] = true; } else { unset( $aliases[$alias[1]] ); }
					continue;
				}
				break;
			}
		}
	}

	/** Tie a concealment operation to an explicit security-setting selector. */
	private static function analyse_security_ui( string $source, string $view, array &$rules, ?int &$offset ): void {
		if ( false === stripos( $source, 'wordfence' ) || false === stripos( $source, 'scan_exclude' ) ) { return; }
		$selector = <<<'REGEX'
~(?<![\w$.])(?:(?:document\s*\.\s*)?(?:querySelector|getElementById)|jQuery|\$)\s*\(\s*(['"])([^'"\r\n]{0,150}\bscan_exclude\b[^'"\r\n]{0,100})\1\s*\)~i
REGEX;
		$cursor = 0;
		$label = __( 'JavaScript appears to hide an explicit Wordfence scan-exclusion setting. Review the context.', 'hard-guard-security' );
		for ( $i = 0; $i < 64 && preg_match( $selector, $source, $hit, PREG_OFFSET_CAPTURE, $cursor ); ++$i ) {
			$start = (int) $hit[0][1];
			$cursor = $start + strlen( $hit[0][0] );
			if ( ' ' === ( $view[$start] ?? ' ' ) ) { continue; }
			$tail = substr( $source, $cursor, 220 );
			$tail_view = substr( $view, $cursor, 220 );
			$prefix = '~^\s*\.\s*';
			if ( preg_match( $prefix . 'hide\s*\(~', $tail_view ) || ( preg_match( $prefix . 'style\s*\.\s*display\s*=(?!=|>)~', $tail_view ) && preg_match( $prefix . 'style\s*\.\s*display\s*=\s*([\'"])none\1~i', $tail ) ) ) {
				self::append_rule( $rules, $offset, 'security_ui_concealment', $label, 75, $start );
				return;
			}
			$before = substr( $view, max( 0, $start - 160 ), min( 160, $start ) );
			if ( ! preg_match( '~(?<![\w$.])([a-zA-Z_$][\w$]*)\s*=(?!=|>)\s*$~D', $before, $alias ) ) { continue; }
			$name = preg_quote( $alias[1], '~' );
			$prefix = '~^\s*;?\s*' . $name . '\s*\.\s*';
			if ( preg_match( $prefix . 'hide\s*\(~', $tail_view ) || ( preg_match( $prefix . 'style\s*\.\s*display\s*=(?!=|>)~', $tail_view ) && preg_match( $prefix . 'style\s*\.\s*display\s*=\s*([\'"])none\1~i', $tail ) ) ) {
				self::append_rule( $rules, $offset, 'security_ui_concealment', $label, 75, $start );
				return;
			}
		}
	}

	/**
	 * Review obfuscated script loading when several independent indicators agree.
	 * Recognise simple aliases and parenthesised assignments without evaluating JS.
	 * The bounded association is deliberately not a full JS data-flow parser.
	 */
	private static function analyse_contextual_script_loader( string $source, string $view, array &$rules, ?int &$offset ): void {
		if ( ! preg_match( '~\b(?:atob|fromCharCode)\s*\(~', $view ) ) { return; }
		$cursor = 0;
		$pattern = <<<'REGEX'
~(?<![\w$\.])([a-zA-Z_$][\w$]*)\s*=\s*[a-zA-Z_$][\w$]*\s*\.\s*createElement\s*\(\s*(['"])script\2\s*\)~i
REGEX;
		for ( $i = 0; $i < 128 && preg_match( $pattern, $source, $hit, PREG_OFFSET_CAPTURE, $cursor ); ++$i ) {
			$start = (int) $hit[0][1];
			$cursor = $start + strlen( $hit[0][0] );
			if ( ' ' === ( $view[$start] ?? ' ' ) || ! preg_match( '~\.\s*createElement\s*\(~i', substr( $view, $start, $cursor - $start ) ) ) { continue; }
			$name = preg_quote( $hit[1][0], '~' );
			$before = substr( $view, max( 0, $start - 3500 ), min( 3500, $start ) );
			$after = substr( $view, $cursor, 3000 );
			// Locate an actual source assignment followed by insertion of the same element.
			if ( ! preg_match( '~(?<![\w$.])' . $name . '\s*\.\s*src\s*=(?!=|>)\s*~', $after, $src, PREG_OFFSET_CAPTURE ) ) { continue; }
			$src_start = (int) $src[0][1];
			$src_end = $src_start + strlen( $src[0][0] );
			$prior = substr( $after, 0, $src_start );
			if ( preg_match( '~(?<![\w$.])' . $name . '\s*=(?!=|>)~', $prior ) ) { continue; }
			if ( ! preg_match( '~\b(?:appendChild|append|prepend|insertBefore)\s*\(\s*' . $name . '(?![\w$])~', $after, $insert, PREG_OFFSET_CAPTURE, $src_end ) ) { continue; }
			$between = substr( $after, $src_end, (int) $insert[0][1] - $src_end );
			if ( self::javascript_top_level_write( $between, $name ) ) { continue; }
			$expression = substr( $between, 0, 400 );
			// Correlate a decoded script attribute with the source, attribute removal,
			// and visitor-selection indicators. Ordinary loaders lack this conjunction.
			$attribute = '~(?<![\w$.])([a-zA-Z_$][\w$]*)\s*=\s*atob\s*\(\s*document\s*\.\s*currentScript\s*\.\s*(?:getAttribute\s*\(|attributes\s*\.\s*getNamedItem\s*\()~';
			if ( preg_match_all( $attribute, $before, $decoded, PREG_SET_ORDER | PREG_OFFSET_CAPTURE ) ) {
				foreach ( $decoded as $candidate ) {
					$alias = preg_quote( $candidate[1][0], '~' );
					$following = substr( $before, (int) $candidate[0][1] + strlen( $candidate[0][0] ) );
					if ( preg_match( '~(?<![\w$.])' . $alias . '\s*=(?!=|>)~', $following . $prior ) ) { continue; }
					if ( preg_match( '~(?<![\w$.])' . $alias . '(?![\w$])~', $expression ) && preg_match( '~\bcurrentScript\s*\.\s*(?:removeAttribute|attributes\s*\.\s*removeNamedItem)\s*\(~', $following . $prior ) && preg_match( '~\bdocument\s*\.\s*referrer\b~', $before ) && preg_match( '~\bdocument\s*\.\s*cookie\b~', $before ) ) {
						self::append_rule( $rules, $offset, 'js_decoded_attribute_gated_loader', __( 'JavaScript decodes script metadata, removes an attribute and inserts a script alongside visitor-selection logic. Review the destination.', 'hard-guard-security' ), 85, $start );
						return;
					}
				}
			}
		}
	}

	/** Check for a straight-line reassignment, ignoring nested expression bodies. */
	private static function javascript_top_level_write( string $view, string $quoted_name ): bool {
		if ( ! preg_match_all( '~(?<![\w$.])' . $quoted_name . '\s*(?:\.\s*src\s*)?=(?!=|>)~', $view, $matches, PREG_OFFSET_CAPTURE ) ) { return false; }
		$depth = 0;
		$cursor = 0;
		foreach ( $matches[0] as $match ) {
			for ( ; $cursor < (int) $match[1]; ++$cursor ) {
				$c = $view[$cursor];
				if ( '(' === $c || '[' === $c || '{' === $c ) { ++$depth; }
				elseif ( ')' === $c || ']' === $c || '}' === $c ) { $depth = max( 0, $depth - 1 ); }
			}
			if ( 0 === $depth ) { return true; }
		}
		return false;
	}


	/** Bounded, static review of additional JS indicator combinations. No code is run. */
	private static function analyse_advanced_javascript( string $source, string $view, array &$rules, ?int &$offset ): void {
		// Correlate simple decoder aliases with dynamic execution across assignments.
		$cursor = 0;
		for ( $i = 0; $i < 64 && preg_match( '~\b(?:const|let|var)\s+([a-zA-Z_$][\w$]*)\s*=\s*(?:atob|unescape|decodeURIComponent|String\s*\.\s*fromCharCode)\s*\([^;]{0,800};~', $view, $match, PREG_OFFSET_CAPTURE, $cursor ); ++$i ) {
			$start = (int) $match[0][1];
			$cursor = $start + strlen( $match[0][0] );
			$aliases = array( $match[1][0] => true );
			$window = substr( $view, $cursor, 1500 );
			// Only simple, straight-line statements; stop at scope boundaries or unrecognised statements.
			foreach ( array_slice( explode( ';', $window, 10 ), 0, 9 ) as $statement ) {
				if ( preg_match( '~^\s*(?:const|let|var)\s+([a-zA-Z_$][\w$]*)\s*=\s*([a-zA-Z_$][\w$]*)\s*$~D', $statement, $alias ) ) {
					if ( isset( $aliases[$alias[2]] ) ) { $aliases[$alias[1]] = true; } else { unset( $aliases[$alias[1]] ); }
					continue;
				}
				if ( preg_match( '~^\s*(?:eval|(?:new\s+)?Function)\s*\(\s*([a-zA-Z_$][\w$]*)\s*\)\s*$~D', $statement, $sink ) && isset( $aliases[$sink[1]] ) ) {
					self::append_rule( $rules, $offset, 'js_decoded_chain_execution', __( 'A decoded JavaScript value reaches dynamic execution through simple local aliases.', 'hard-guard-security' ), 95, $start );
				}
				break;
			}
		}
		// Sensitive-field text alone is not evidence. Require a selector call in executable code,
		// form event handling and a decoded outbound destination in a bounded neighbourhood.
		$cursor = 0;
		$pattern = <<<'REGEX'
~\b(?:querySelector|getElementById|querySelectorAll)\s*\(\s*(['"])[^'"\r\n]{0,100}(?:cc-number|cc-csc|card[_-]?(?:number|cvv|cvc)|cardnumber|security[_-]?code)[^'"\r\n]{0,100}\1\s*\)~i
REGEX;
		for ( $i = 0; $i < 32 && preg_match( $pattern, $source, $hit, PREG_OFFSET_CAPTURE, $cursor ); ++$i ) {
			$start = (int) $hit[0][1];
			$cursor = $start + strlen( $hit[0][0] );
			if ( ' ' === ( $view[$start] ?? ' ' ) ) { continue; }
			$window = substr( $view, max( 0, $start - 700 ), 2100 );
			if ( preg_match( '~\b(?:addEventListener|onsubmit)\b~', $window ) && preg_match( '~\b(?:fetch|sendBeacon)\s*\(\s*(?:atob|unescape|decodeURIComponent|String\s*\.\s*fromCharCode)\s*\(~', $window ) ) {
				self::append_rule( $rules, $offset, 'js_checkout_decoded_transport', __( 'A payment-field selector occurs near event handling and a request to a decoded destination. Review payment integration.', 'hard-guard-security' ), 75, $start );
				break;
			}
		}
	}

	/** Review deceptive verification/update prompts only when paired with active suspicious script operations. */
	private static function analyse_deceptive_markup( string $html, array &$rules, ?int &$offset ): void {
		if ( ! preg_match( '~(?:verify\s+(?:that\s+)?you\s+are\s+human|browser\s+update\s+required|update\s+your\s+browser|system\s+verification\s+required)~i', $html ) ) { return; }
		$visible = (string) preg_replace( '~<!--.*?(?:-->|$)|<(script|style|textarea|title|pre|code)\b[^>]*>.*?(?:</\1\s*>|$)~is', ' ', $html );
		$visible = html_entity_decode( strip_tags( $visible ), ENT_QUOTES | ENT_HTML5, 'UTF-8' );
		if ( ! preg_match( '~(?:verify\s+(?:that\s+)?you\s+are\s+human|browser\s+update\s+required|update\s+your\s+browser|system\s+verification\s+required)~i', $visible ) ) { return; }
		foreach ( self::javascript_blocks( $html ) as $block ) {
			$view = self::javascript_executable_view( $block[0] );
			if ( preg_match( '~\b(?:navigator\s*\.\s*)?clipboard\s*\.\s*writeText\s*\(~', $view, $hit, PREG_OFFSET_CAPTURE ) && preg_match( '~\b(?:atob|String\s*\.\s*fromCharCode|unescape)\s*\(~', $view ) && preg_match( '~\b(?:addEventListener|onclick)\b~', $view ) ) {
				self::append_rule( $rules, $offset, 'markup_verification_decoded_clipboard', __( 'A verification or browser-update prompt accompanies clipboard writing, decoding and event handling. Review for deceptive instructions.', 'hard-guard-security' ), 65, $block[1] + (int) $hit[0][1] );
				break;
			}
		}
	}

	/** Static markup inspection: associate hidden ancestors with actual links, not unrelated URLs. */
	public static function analyse_markup( string $content, bool $php_file = false ): array {
		$rules = array();
		$offset = null;
		if ( false === strpos( $content, '<' ) ) { return array( 'rules' => $rules, 'offset' => $offset ); }
		if ( $php_file ) {
			$html = '';
			foreach ( token_get_all( $content ) as $token ) {
				$text = is_array( $token ) ? $token[1] : $token;
				$html .= is_array( $token ) && T_INLINE_HTML === $token[0] ? $text : self::blank( $text );
			}
			$content = $html;
		}
		self::analyse_deceptive_markup( $content, $rules, $offset );
		self::analyse_defacement_markup( $content, $rules, $offset );
		if ( ! preg_match( '~<(?:a|iframe)\b~i', $content ) ) { return array( 'rules' => $rules, 'offset' => $offset ); }
		$content = (string) preg_replace_callback( '~<!--.*?(?:-->|$)|<(script|style|textarea|title)\b[^>]*>.*?(?:</\1\s*>|$)~is', static function ( $m ) { return self::blank( $m[0] ); }, $content );
		$pattern = <<<'REGEX'
~<(/?)([a-z][a-z0-9:-]*)(\s+(?:[^<>"']|"[^"]*"|'[^']*')*)?\s*/?>~i
REGEX;
		$stack = array();
		$groups = array();
		$cursor = 0;
		$home = strtolower( (string) wp_parse_url( home_url( '/' ), PHP_URL_HOST ) );
		for ( $i = 0; $i < 50000 && preg_match( $pattern, $content, $tag, PREG_OFFSET_CAPTURE, $cursor ); ++$i ) {
			$start = (int) $tag[0][1];
			$cursor = $start + strlen( $tag[0][0] );
			$name = strtolower( $tag[2][0] );
			if ( '/' === $tag[1][0] ) {
				for ( $j = count( $stack ) - 1; $j >= 0; --$j ) {
					if ( $name === $stack[$j]['name'] ) { $stack = array_slice( $stack, 0, $j ); break; }
				}
				continue;
			}
			$attrs = array();
			preg_match_all( '~([^\s=/>]+)(?:\s*=\s*(?:"([^"]*)"|\'([^\']*)\'|([^\s>]+)))?~', $tag[3][0] ?? '', $matches, PREG_SET_ORDER | PREG_UNMATCHED_AS_NULL );
			foreach ( $matches as $attr ) {
				$key = strtolower( $attr[1] );
				if ( ! isset( $attrs[$key] ) ) { $attrs[$key] = html_entity_decode( $attr[2] ?? $attr[3] ?? $attr[4] ?? '', ENT_QUOTES | ENT_HTML5, 'UTF-8' ); }
			}
			$hidden = isset( $attrs['hidden'] ) || preg_match( '~(?:^|;)\s*(?:display\s*:\s*none|visibility\s*:\s*hidden|(?:left|text-indent)\s*:\s*-\s*[1-9][0-9]{2,}px)\s*(?:!important)?\s*(?:;|$)~i', $attrs['style'] ?? '' );
			$parent = empty( $stack ) ? null : $stack[count( $stack ) - 1]['group'];
			$group = null !== $parent ? $parent : ( $hidden ? $start : null );
			if ( 'iframe' === $name && ( null !== $group || '0' === ( $attrs['width'] ?? '' ) || '0' === ( $attrs['height'] ?? '' ) ) ) {
				$host = self::external_markup_host( $attrs['src'] ?? '', $home );
				$embed = preg_match( '~(?:^|\s)wp-embedded-content(?:\s|$)~', $attrs['class'] ?? '' ) && preg_match( '~(?:^|\s)allow-scripts(?:\s|$)~', $attrs['sandbox'] ?? '' ) && 'restricted' === ( $attrs['security'] ?? '' ) && preg_match( '~/embed/(?:[^\s]*)$~i', $attrs['src'] ?? '' ) && preg_match( '~<blockquote\b[^>]*\bclass\s*=\s*[\'"][^\'"]*\bwp-embedded-content\b[^\'"]*[\'"]~i', $content );
				if ( '' !== $host && ! $embed && ! isset( $iframe_found ) ) { $iframe_found = true; self::append_rule( $rules, $offset, 'markup_hidden_external_iframe', __( 'Hidden markup contains an iframe loading an external URL.', 'hard-guard-security' ), 80, $start ); }
			}
			if ( 'a' === $name && null !== $group ) {
				$host = self::external_markup_host( $attrs['href'] ?? '', $home );
				if ( '' !== $host && ( isset( $groups[$group] ) || count( $groups ) < 1024 ) ) {
					if ( count( $groups[$group] ?? array() ) < 12 ) { $groups[$group][$host] = true; }
				}
			}
			if ( ! in_array( $name, array( 'area','base','br','col','embed','hr','img','input','link','meta','param','source','track','wbr' ), true ) && ! preg_match( '~/\s*>$~', $tag[0][0] ) ) {
				if ( count( $stack ) >= 256 ) { break; }
				$stack[] = array( 'name' => $name, 'group' => $group );
			}
		}
		foreach ( $groups as $start => $hosts ) {
			if ( count( $hosts ) >= 5 ) { self::append_rule( $rules, $offset, 'markup_hidden_external_links', __( 'A hidden markup element contains multiple external link destinations. Review for injected SEO spam.', 'hard-guard-security' ), count( $hosts ) >= 12 ? 75 : 55, (int) $start ); }
		}
		return array( 'rules' => $rules, 'offset' => $offset );
	}

	private static function external_markup_host( string $url, string $home ): string {
		if ( 0 === strpos( $url, '//' ) ) { $url = 'https:' . $url; }
		if ( ! preg_match( '~^https?://~i', $url ) ) { return ''; }
		$host = strtolower( rtrim( (string) wp_parse_url( $url, PHP_URL_HOST ), '.' ) );
		return '' === $host || $host === $home || ( '' !== $home && substr( $host, -strlen( '.' . $home ) ) === '.' . $home ) ? '' : $host;
	}

	/** Correlated evidence should not inflate severity just because several rules describe it. */
	public static function risk_group( string $code ): string {
		$groups = array(
			'decoded_execution' => array( 'decoder_execution_chain', 'indirect_decoder_execution', 'php_obfuscated_decoder_execution', 'php_nested_decoder_execution', 'php_eval_decoder_review', 'php_packed_eval_literal_review', 'db_decoder_execution_chain', 'db_structured_decoder_execution' ),
			'js_execution' => array( 'js_decoded_chain_execution', 'js_decoded_execution', 'js_decoded_alias_execution', 'js_obfuscated_execution', 'db_obfuscated_js_execution', 'obfuscated_inline_js_loader' ),
			'request_execution' => array( 'php_request_import_command_console', 'php_legacy_request_shell_review', 'php_request_alias_chain', 'php_request_alias_execution', 'php_request_alias_include', 'request_command_execution', 'request_code_evaluation', 'request_dynamic_include' ),
			'js_redirect' => array( 'js_obfuscated_redirect', 'db_obfuscated_redirect', 'db_decoded_redirect_target', 'db_decoded_external_redirect' ),
			'js_script_insertion' => array( 'js_decoded_script_insertion', 'js_decoded_attribute_gated_loader', 'db_dynamic_remote_script' ),
			'php_remote_execution' => array( 'php_encrypted_remote_execution_review', 'php_remote_response_eval' ),
			'js_form' => array( 'js_checkout_decoded_transport', 'js_form_collection_transport', 'js_form_decoded_transport' ),
			'webshell_capabilities' => array( 'php_webshell_capability_cluster', 'php_interactive_shell_capabilities_review', 'php_file_manager_capabilities_review' ),
			'upload_write' => array( 'php_unsafe_upload_write', 'php_shell_upload_write', 'php_obfuscated_webshell_capabilities' ),
			'admin_registration' => array( 'wordpress_admin_registration_change', 'wordpress_admin_registration_backdoor' ),
			'auto_prepend' => array( 'sc_hidden_auto_prepend', 'php_auto_prepend_config', 'htaccess_auto_prepend_append' ),
		);
		foreach ( $groups as $group => $codes ) { if ( in_array( $code, $codes, true ) ) { return $group; } }
		return $code;
	}

	/** @param array<int,array<string,mixed>> $rules */
	private static function append_rule( array &$rules, ?int &$first_offset, string $code, string $label, int $score, int $offset ): void {
		$rules[] = array( 'code' => $code, 'label' => $label, 'score' => $score );
		$first_offset = null === $first_offset ? $offset : min( $first_offset, $offset );
	}
}
