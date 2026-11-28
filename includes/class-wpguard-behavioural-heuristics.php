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
	public const ENGINE_VERSION = '2.1';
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
		self::analyse_payload_loaders( $source, $code, $rules, $first_offset );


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
			if ( preg_match( '~\b(?i:eval|system|shell_exec|passthru|exec|popen|proc_open)\s*\(\s*@?\s*' . $variable . '(?![a-zA-Z0-9_])~', $window ) ) {
				self::append_rule( $rules, $offset, 'php_request_alias_execution', __( 'A request-derived variable appears to reach a dangerous execution function.', 'hard-guard-security' ), 100, $start );
				break;
			}
			if ( preg_match( '~\b(?i:include|include_once|require|require_once)\b\s*(?:\(\s*)?' . $variable . '(?![a-zA-Z0-9_])~', $window ) ) {
				self::append_rule( $rules, $offset, 'php_request_alias_include', __( 'A request-derived variable appears to reach an include or require expression.', 'hard-guard-security' ), 100, $start );
				break;
			}
		}
		self::add_combination( $source, $rules, $offset, 'php_webshell_capability_cluster', __( 'Request handling, operating-system command execution and filesystem operations occur together. Review this code.', 'hard-guard-security' ), 70, 3500, array(
			'~\$_(?:GET|POST|REQUEST|COOKIE|FILES)\b~i',
			'~\b(?:shell_exec|passthru|system|proc_open|popen)\s*\(~i',
			'~\b(?:file_put_contents|move_uploaded_file|chmod|unlink)\s*\(~i',
		) );
	}


	/** Detect tightly coupled executable writes and indirect decoding without running scanned PHP. */
	private static function analyse_payload_loaders( string $source, string $code, array &$rules, ?int &$offset ): void {
		// Require an actual nested read/write call, a literal executable destination,
		// an HTTP(S) URL (possibly split into literals), and request data in that URL.
		$write = <<<'REGEX'
~(?<![\w:$>])file_put_contents\s*\(\s*(['"])[^'"\r\n]{1,240}\.(?:php[0-9]*|phtml|pht|phar|phps|inc)\1\s*,\s*@?\s*file_get_contents\s*\(\s*~i
REGEX;
		$cursor = 0;
		for ( $i = 0; $i < 128 && preg_match( $write, $source, $hit, PREG_OFFSET_CAPTURE, $cursor ); ++$i ) {
			$start = (int) $hit[0][1];
			$cursor = $start + strlen( $hit[0][0] );
			if ( ! preg_match( '~^file_put_contents\s*\(\s*,\s*@?\s*file_get_contents\s*\(\s*$~i', substr( $code, $start, $cursor - $start ) ) ) { continue; }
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
		for ( $i = 0; $i < 128 && preg_match( '~\beval\s*\(\s*@?\s*(\$[a-z_][a-z0-9_]*)\s*\(\s*@?\s*(\$[a-z_][a-z0-9_]*)\s*\(~i', $code, $hit, PREG_OFFSET_CAPTURE, $cursor ); ++$i ) {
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
			// Preserve positions, exclude PHP and HTML comments, then inspect script bodies only.
			$html = '';
			foreach ( token_get_all( $content ) as $token ) {
				$text = is_array( $token ) ? $token[1] : $token;
				$html .= is_array( $token ) && T_INLINE_HTML === $token[0] ? $text : self::blank( $text );
			}
			$html = (string) preg_replace_callback( '~<!--.*?(?:-->|$)~s', static function ( $m ) { return self::blank( $m[0] ); }, $html );
			if ( preg_match_all( '~<script\b([^>]*)>(.*?)</script\s*>~is', $html, $blocks, PREG_SET_ORDER | PREG_OFFSET_CAPTURE ) ) {
				foreach ( array_slice( $blocks, 0, 128 ) as $block ) {
					if ( preg_match( '~\btype\s*=\s*["\']?(?:application/(?:ld\+json|json)|text/(?:plain|template))~i', $block[1][0] ) ) { continue; }
					self::javascript_rules( $block[2][0], $rules, $offset, (int) $block[2][1] );
				}
			}
		}
		return array( 'rules' => $rules, 'offset' => $offset );
	}

	private static function javascript_rules( string $source, array &$rules, ?int &$offset, int $base ): void {
		if ( ! preg_match( '~\b(?:eval|Function|location|sendBeacon|fetch|wordfence)\b~i', $source ) ) { return; }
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
		$local = array();
		$first = null;
		if ( preg_match( '~\b(?:eval|Function)\s*\(\s*(?:atob|unescape|String\s*\.\s*fromCharCode)\s*\(~i', $view, $hit, PREG_OFFSET_CAPTURE ) ) {
			self::append_rule( $local, $first, 'js_decoded_execution', __( 'JavaScript passes decoded data directly into dynamic code execution.', 'hard-guard-security' ), 95, (int) $hit[0][1] );
		}
		$cursor = 0;
		for ( $i = 0; $i < 128 && preg_match( '~\b(?:const|let|var)\s+([a-zA-Z_$][a-zA-Z0-9_$]*)\s*=\s*(?:atob|unescape|String\s*\.\s*fromCharCode)\s*\([^;]{0,800};~', $view, $assignment, PREG_OFFSET_CAPTURE, $cursor ); ++$i ) {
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
		self::add_combination( $view, $local, $first, 'js_obfuscated_redirect', __( 'JavaScript combines decoding with a browser navigation operation. Review the destination.', 'hard-guard-security' ), 60, 900, array(
			'~\b(?:atob|unescape)\s*\(~', '~\b(?:window\s*\.\s*)?location\s*\.\s*(?:replace|assign)\s*\(~',
		) );
		self::add_combination( $view, $local, $first, 'js_form_collection_transport', __( 'JavaScript combines form data collection, event handling, decoding and outbound requests. Review the destination and purpose.', 'hard-guard-security' ), 45, 1200, array(
			'~\b(?:new\s+FormData|serializeArray)\s*\(~', '~\b(?:addEventListener|onsubmit)\b~', '~\b(?:sendBeacon|fetch)\s*\(~', '~\b(?:atob|unescape|String\s*\.\s*fromCharCode)\s*\(~',
		) );
		if ( preg_match( '/\bwordfence\b/i', $source ) && preg_match( '/\bscan_exclude\b/i', $source ) && preg_match( '/(?:style\.display\s*=|\.hide\s*\()/i', $view, $hit, PREG_OFFSET_CAPTURE ) ) {
			self::append_rule( $local, $first, 'security_ui_concealment', __( 'Admin JavaScript conceals Wordfence scan exclusions from the settings form.', 'hard-guard-security' ), 75, (int) $hit[0][1] );
		}
		if ( $base > 0 && strlen( $view ) <= 131072 && preg_match( '/\[(?:\s*\d{1,3}\s*,){64,}\s*\d{1,3}\s*\]/', $view, $hit, PREG_OFFSET_CAPTURE ) && preg_match( '/\bString\s*\.\s*fromCharCode\s*\([^)]{0,250}\^/i', $view ) && preg_match( '/\batob\s*\(/i', $view ) && preg_match( '/\bnew\s+Function\s*\(/i', $view ) ) {
			self::append_rule( $local, $first, 'obfuscated_inline_js_loader', __( 'Inline JavaScript decodes a large numeric payload using XOR and Base64, then executes it with new Function().', 'hard-guard-security' ), 100, (int) $hit[0][1] );
		}
		foreach ( $local as $rule ) { $rules[] = $rule; }
		if ( null !== $first ) { $offset = null === $offset ? $base + $first : min( $offset, $base + $first ); }
	}

	/** @param array<int,array<string,mixed>> $rules */
	private static function append_rule( array &$rules, ?int &$first_offset, string $code, string $label, int $score, int $offset ): void {
		$rules[] = array( 'code' => $code, 'label' => $label, 'score' => $score );
		$first_offset = null === $first_offset ? $offset : min( $first_offset, $offset );
	}
}
