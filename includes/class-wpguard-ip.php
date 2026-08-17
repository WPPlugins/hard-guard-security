<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class WPGUARD_IP {
	private const MAX_HEADER_LENGTH = 4096;
	private const MAX_FORWARDED_HOPS = 32;

	public static function client_ip(): string {
		$result = self::resolve();
		return (string) $result['ip'];
	}

	/**
	 * Resolve the visitor IP using an explicit proxy-header trust policy.
	 *
	 * @param array<string,mixed>|null $settings Optional settings override, primarily for validation and diagnostics.
	 * @param array<string,mixed>|null $server   Optional server-variable override, primarily for tests.
	 * @return array<string,mixed>
	 */
	public static function resolve( ?array $settings = null, ?array $server = null ): array {
		$settings = is_array( $settings ) ? wp_parse_args( $settings, WPGUARD_Settings::defaults() ) : WPGUARD_Settings::get_all();
		$server = is_array( $server ) ? $server : $_SERVER;
		$remote = self::normalize( self::server_value( $server, 'REMOTE_ADDR' ) );
		$source = self::sanitize_source( (string) ( $settings['client_ip_source'] ?? 'remote_addr' ) );
		$trusted = self::lines( (string) ( $settings['trusted_proxies'] ?? '' ) );
		$remote_trusted = '' !== $remote && self::matches_any( $remote, $trusted );

		$result = array(
			'ip'             => $remote,
			'source'         => $source,
			'resolved_from'  => 'remote_addr',
			'remote_addr'    => $remote,
			'remote_trusted' => $remote_trusted,
			'fallback'       => false,
			'reason'         => '',
		);

		if ( '' === $remote ) {
			$result['reason'] = 'remote_addr_invalid';
			return $result;
		}

		if ( 'remote_addr' === $source ) {
			return $result;
		}

		if ( ! $remote_trusted ) {
			$result['fallback'] = true;
			$result['reason'] = 'remote_not_trusted';
			return $result;
		}

		switch ( $source ) {
			case 'x_forwarded_for':
				$parsed = self::from_chain_header( self::server_value( $server, 'HTTP_X_FORWARDED_FOR' ), $remote, $trusted, 'x_forwarded_for' );
				break;
			case 'x_real_ip':
				$parsed = self::from_single_header( self::server_value( $server, 'HTTP_X_REAL_IP' ), 'x_real_ip' );
				break;
			case 'cf_connecting_ip':
				$parsed = self::from_single_header( self::server_value( $server, 'HTTP_CF_CONNECTING_IP' ), 'cf_connecting_ip' );
				break;
			case 'forwarded':
				$forwarded = self::parse_forwarded_for_chain( self::server_value( $server, 'HTTP_FORWARDED' ) );
				$parsed = self::from_parsed_chain( $forwarded, $remote, $trusted, 'forwarded' );
				break;
			case 'legacy_auto':
				$parsed = self::legacy_auto( $server, $trusted );
				break;
			default:
				$parsed = array( 'ip' => '', 'resolved_from' => '', 'reason' => 'source_invalid' );
		}

		if ( '' !== (string) ( $parsed['ip'] ?? '' ) ) {
			$result['ip'] = (string) $parsed['ip'];
			$result['resolved_from'] = (string) ( $parsed['resolved_from'] ?? $source );
			return $result;
		}

		$result['fallback'] = true;
		$result['reason'] = (string) ( $parsed['reason'] ?? 'header_invalid' );
		return $result;
	}

	/** @return array<string,mixed> */
	public static function diagnostics(): array {
		$result = self::resolve();
		$result['headers'] = array(
			'CF-Connecting-IP' => self::diagnostic_header( 'HTTP_CF_CONNECTING_IP' ),
			'X-Real-IP'        => self::diagnostic_header( 'HTTP_X_REAL_IP' ),
			'X-Forwarded-For'  => self::diagnostic_header( 'HTTP_X_FORWARDED_FOR' ),
			'Forwarded'        => self::diagnostic_header( 'HTTP_FORWARDED' ),
		);
		return $result;
	}

	public static function sanitize_source( string $source ): string {
		$allowed = array( 'remote_addr', 'x_forwarded_for', 'x_real_ip', 'cf_connecting_ip', 'forwarded', 'legacy_auto' );
		return in_array( $source, $allowed, true ) ? $source : 'remote_addr';
	}

	public static function source_label( string $source ): string {
		$labels = array(
			'remote_addr'      => __( 'Direct connection (REMOTE_ADDR)', 'hard-guard-security' ),
			'x_forwarded_for'  => __( 'X-Forwarded-For', 'hard-guard-security' ),
			'x_real_ip'        => __( 'X-Real-IP', 'hard-guard-security' ),
			'cf_connecting_ip' => __( 'Cloudflare (CF-Connecting-IP)', 'hard-guard-security' ),
			'forwarded'        => __( 'Forwarded (RFC 7239)', 'hard-guard-security' ),
			'legacy_auto'      => __( 'Legacy automatic detection (not recommended)', 'hard-guard-security' ),
		);
		$source = self::sanitize_source( $source );
		return $labels[ $source ];
	}

	public static function normalize( string $ip ): string {
		$ip = trim( $ip, " \t\n\r\0\x0B[]" );
		if ( false === filter_var( $ip, FILTER_VALIDATE_IP ) ) {
			return '';
		}
		$packed = inet_pton( $ip );
		return false === $packed ? '' : (string) inet_ntop( $packed );
	}

	/** @return string[] */
	public static function lines( string $value ): array {
		$parts = preg_split( '/[\r\n,]+/', $value ) ?: array();
		$out = array();
		foreach ( $parts as $part ) {
			$part = trim( $part );
			if ( '' !== $part ) {
				$out[] = $part;
			}
		}
		return array_values( array_unique( $out ) );
	}

	/** @param string[] $rules */
	public static function matches_any( string $ip, array $rules ): bool {
		foreach ( $rules as $rule ) {
			if ( self::in_cidr( $ip, $rule ) ) {
				return true;
			}
		}
		return false;
	}

	public static function in_cidr( string $ip, string $rule ): bool {
		$ip = self::normalize( $ip );
		$rule = trim( $rule );
		if ( '' === $ip || '' === $rule ) {
			return false;
		}
		if ( false === strpos( $rule, '/' ) ) {
			$normalized_rule = self::normalize( $rule );
			return '' !== $normalized_rule && hash_equals( $normalized_rule, $ip );
		}

		list( $network, $prefix_raw ) = array_pad( explode( '/', $rule, 2 ), 2, '' );
		$network = self::normalize( $network );
		if ( '' === $network || ! ctype_digit( $prefix_raw ) ) {
			return false;
		}
		$ip_bin = inet_pton( $ip );
		$network_bin = inet_pton( $network );
		if ( false === $ip_bin || false === $network_bin || strlen( $ip_bin ) !== strlen( $network_bin ) ) {
			return false;
		}
		$max = 8 * strlen( $ip_bin );
		$prefix = (int) $prefix_raw;
		if ( $prefix < 0 || $prefix > $max ) {
			return false;
		}
		$bytes = intdiv( $prefix, 8 );
		$bits = $prefix % 8;
		if ( $bytes > 0 && substr( $ip_bin, 0, $bytes ) !== substr( $network_bin, 0, $bytes ) ) {
			return false;
		}
		if ( 0 === $bits ) {
			return true;
		}
		$mask = ( 0xFF << ( 8 - $bits ) ) & 0xFF;
		return ( ord( $ip_bin[ $bytes ] ) & $mask ) === ( ord( $network_bin[ $bytes ] ) & $mask );
	}

	public static function is_whitelisted( string $ip ): bool {
		return self::matches_any( $ip, self::lines( (string) WPGUARD_Settings::get( 'whitelist' ) ) );
	}

	public static function is_blacklisted( string $ip ): bool {
		return self::matches_any( $ip, self::lines( (string) WPGUARD_Settings::get( 'blacklist' ) ) );
	}

	/** @param array<string,mixed> $server */
	private static function server_value( array $server, string $key ): string {
		if ( ! isset( $server[ $key ] ) || ! is_scalar( $server[ $key ] ) ) {
			return '';
		}
		return trim( (string) $server[ $key ] );
	}

	private static function diagnostic_header( string $key ): string {
		$value = self::server_value( $_SERVER, $key );
		if ( '' === $value ) {
			return '';
		}
		$value = preg_replace( '/[\x00-\x1F\x7F]+/', ' ', $value );
		$value = is_string( $value ) ? trim( $value ) : '';
		if ( strlen( $value ) > 300 ) {
			$value = substr( $value, 0, 300 ) . '…';
		}
		return $value;
	}

	/** @return array<string,string> */
	private static function from_single_header( string $value, string $source ): array {
		if ( '' === $value ) {
			return array( 'ip' => '', 'resolved_from' => '', 'reason' => 'header_missing' );
		}
		if ( strlen( $value ) > self::MAX_HEADER_LENGTH || false !== strpos( $value, ',' ) || preg_match( '/[\r\n\x00]/', $value ) ) {
			return array( 'ip' => '', 'resolved_from' => '', 'reason' => 'header_invalid' );
		}
		$ip = self::normalize( $value );
		if ( '' === $ip ) {
			return array( 'ip' => '', 'resolved_from' => '', 'reason' => 'header_invalid' );
		}
		return array( 'ip' => $ip, 'resolved_from' => $source, 'reason' => '' );
	}

	/** @param string[] $trusted
	 *  @return array<string,string>
	 */
	private static function from_chain_header( string $value, string $remote, array $trusted, string $source ): array {
		$parsed = self::parse_xff_chain( $value );
		return self::from_parsed_chain( $parsed, $remote, $trusted, $source );
	}

	/** @param array<string,mixed> $parsed
	 *  @param string[] $trusted
	 *  @return array<string,string>
	 */
	private static function from_parsed_chain( array $parsed, string $remote, array $trusted, string $source ): array {
		if ( empty( $parsed['valid'] ) ) {
			return array( 'ip' => '', 'resolved_from' => '', 'reason' => (string) ( $parsed['reason'] ?? 'header_invalid' ) );
		}
		$chain = isset( $parsed['ips'] ) && is_array( $parsed['ips'] ) ? $parsed['ips'] : array();
		$chain[] = $remote;
		for ( $i = count( $chain ) - 1; $i >= 0; $i-- ) {
			$ip = (string) $chain[ $i ];
			if ( ! self::matches_any( $ip, $trusted ) ) {
				return array( 'ip' => $ip, 'resolved_from' => $source, 'reason' => '' );
			}
		}
		return array( 'ip' => '', 'resolved_from' => '', 'reason' => 'all_hops_trusted' );
	}

	/** @return array<string,mixed> */
	private static function parse_xff_chain( string $value ): array {
		if ( '' === $value ) {
			return array( 'valid' => false, 'ips' => array(), 'reason' => 'header_missing' );
		}
		if ( strlen( $value ) > self::MAX_HEADER_LENGTH || preg_match( '/[\r\n\x00]/', $value ) ) {
			return array( 'valid' => false, 'ips' => array(), 'reason' => 'header_invalid' );
		}
		$parts = explode( ',', $value );
		if ( count( $parts ) > self::MAX_FORWARDED_HOPS ) {
			return array( 'valid' => false, 'ips' => array(), 'reason' => 'too_many_hops' );
		}
		$ips = array();
		foreach ( $parts as $part ) {
			$ip = self::normalize_forwarded_for( trim( $part ) );
			if ( '' === $ip ) {
				return array( 'valid' => false, 'ips' => array(), 'reason' => 'header_invalid' );
			}
			$ips[] = $ip;
		}
		return array( 'valid' => true, 'ips' => $ips, 'reason' => '' );
	}

	/** @return array<string,mixed> */
	private static function parse_forwarded_for_chain( string $value ): array {
		if ( '' === $value ) {
			return array( 'valid' => false, 'ips' => array(), 'reason' => 'header_missing' );
		}
		if ( strlen( $value ) > self::MAX_HEADER_LENGTH || preg_match( '/[\r\n\x00]/', $value ) ) {
			return array( 'valid' => false, 'ips' => array(), 'reason' => 'header_invalid' );
		}
		$elements = self::split_quoted( $value, ',' );
		if ( false === $elements || count( $elements ) > self::MAX_FORWARDED_HOPS ) {
			return array( 'valid' => false, 'ips' => array(), 'reason' => false === $elements ? 'header_invalid' : 'too_many_hops' );
		}

		$ips = array();
		foreach ( $elements as $element ) {
			$params = self::split_quoted( $element, ';' );
			if ( false === $params ) {
				return array( 'valid' => false, 'ips' => array(), 'reason' => 'header_invalid' );
			}
			$for_value = null;
			foreach ( $params as $param ) {
				$pair = explode( '=', $param, 2 );
				if ( 2 !== count( $pair ) || 'for' !== strtolower( trim( $pair[0] ) ) ) {
					continue;
				}
				if ( null !== $for_value ) {
					return array( 'valid' => false, 'ips' => array(), 'reason' => 'header_invalid' );
				}
				$for_value = trim( $pair[1] );
			}
			if ( null === $for_value ) {
				return array( 'valid' => false, 'ips' => array(), 'reason' => 'header_invalid' );
			}
			$ip = self::normalize_forwarded_for( $for_value );
			if ( '' === $ip ) {
				return array( 'valid' => false, 'ips' => array(), 'reason' => 'header_invalid' );
			}
			$ips[] = $ip;
		}

		return array( 'valid' => true, 'ips' => $ips, 'reason' => '' );
	}

	/**
	 * Split an RFC-style comma/semicolon list without splitting inside quoted strings.
	 *
	 * @return string[]|false
	 */
	private static function split_quoted( string $value, string $separator ) {
		$out = array();
		$current = '';
		$quoted = false;
		$escaped = false;
		$length = strlen( $value );
		for ( $i = 0; $i < $length; $i++ ) {
			$char = $value[ $i ];
			if ( $escaped ) {
				$current .= $char;
				$escaped = false;
				continue;
			}
			if ( $quoted && '\\' === $char ) {
				$current .= $char;
				$escaped = true;
				continue;
			}
			if ( '"' === $char ) {
				$quoted = ! $quoted;
				$current .= $char;
				continue;
			}
			if ( ! $quoted && $separator === $char ) {
				$current = trim( $current );
				if ( '' === $current ) {
					return false;
				}
				$out[] = $current;
				$current = '';
				continue;
			}
			$current .= $char;
		}
		if ( $quoted || $escaped ) {
			return false;
		}
		$current = trim( $current );
		if ( '' === $current ) {
			return false;
		}
		$out[] = $current;
		return $out;
	}

	private static function normalize_forwarded_for( string $value ): string {
		$value = trim( $value );
		if ( strlen( $value ) >= 2 && '"' === $value[0] && '"' === $value[ strlen( $value ) - 1 ] ) {
			$value = substr( $value, 1, -1 );
			$value = preg_replace( '/\\\\(.)/', '$1', $value );
			$value = is_string( $value ) ? $value : '';
		}
		$value = trim( $value );
		if ( '' === $value || 'unknown' === strtolower( $value ) || '_' === substr( $value, 0, 1 ) ) {
			return '';
		}

		if ( '[' === substr( $value, 0, 1 ) ) {
			if ( 1 !== preg_match( '/^\[([^\]]+)\](?::([0-9]{1,5}))?$/', $value, $match ) ) {
				return '';
			}
			if ( isset( $match[2] ) && '' !== $match[2] && (int) $match[2] > 65535 ) {
				return '';
			}
			return self::normalize( (string) $match[1] );
		}

		$normalized = self::normalize( $value );
		if ( '' !== $normalized ) {
			return $normalized;
		}

		if ( 1 === preg_match( '/^([^:]+):([0-9]{1,5})$/', $value, $match ) && (int) $match[2] <= 65535 ) {
			$ip = self::normalize( (string) $match[1] );
			if ( '' !== $ip && false !== filter_var( $ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 ) ) {
				return $ip;
			}
		}
		return '';
	}

	/** @param array<string,mixed> $server
	 *  @param string[] $trusted
	 *  @return array<string,string>
	 */
	private static function legacy_auto( array $server, array $trusted ): array {
		$headers = array(
			'HTTP_CF_CONNECTING_IP' => 'cf_connecting_ip',
			'HTTP_X_REAL_IP'        => 'x_real_ip',
			'HTTP_X_FORWARDED_FOR'  => 'x_forwarded_for',
		);
		foreach ( $headers as $header => $source ) {
			$value = self::server_value( $server, $header );
			if ( '' === $value || strlen( $value ) > self::MAX_HEADER_LENGTH || preg_match( '/[\r\n\x00]/', $value ) ) {
				continue;
			}
			$candidates = array_map( 'trim', explode( ',', $value ) );
			if ( count( $candidates ) > self::MAX_FORWARDED_HOPS ) {
				continue;
			}
			foreach ( $candidates as $candidate ) {
				$ip = self::normalize( $candidate );
				if ( '' !== $ip && ! self::matches_any( $ip, $trusted ) ) {
					return array( 'ip' => $ip, 'resolved_from' => 'legacy_' . $source, 'reason' => '' );
				}
			}
		}
		return array( 'ip' => '', 'resolved_from' => '', 'reason' => 'legacy_no_candidate' );
	}
}
