<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Validation and canonicalization helpers for structured administrator input.
 *
 * The methods intentionally return invalid tokens instead of translated error
 * messages so every administration surface can provide its own field label.
 */
final class WPGUARD_Validation {
	/**
	 * @return array{value:string,invalid:string[]}
	 */
	public static function ip_cidr_list( string $value ): array {
		$items   = self::split( $value, '/[\r\n,]+/' );
		$valid   = array();
		$invalid = array();

		foreach ( $items as $item ) {
			$canonical = self::canonical_ip_or_cidr( $item );
			if ( '' === $canonical ) {
				$invalid[] = $item;
				continue;
			}
			$valid[] = $canonical;
		}

		return array(
			'value'   => implode( "\n", array_values( array_unique( $valid ) ) ),
			'invalid' => array_values( array_unique( $invalid ) ),
		);
	}

	public static function canonical_ip_or_cidr( string $value ): string {
		$value = trim( $value );
		if ( '' === $value ) {
			return '';
		}

		if ( false === strpos( $value, '/' ) ) {
			return self::canonical_ip( $value );
		}

		$parts = explode( '/', $value, 2 );
		$ip    = self::canonical_ip( $parts[0] );
		$raw   = trim( $parts[1] );
		if ( '' === $ip || '' === $raw || ! ctype_digit( $raw ) ) {
			return '';
		}

		$packed = inet_pton( $ip );
		if ( false === $packed ) {
			return '';
		}
		$prefix = (int) $raw;
		$max    = strlen( $packed ) * 8;
		if ( $prefix < 0 || $prefix > $max ) {
			return '';
		}

		$network = '';
		$bits_left = $prefix;
		for ( $index = 0, $length = strlen( $packed ); $index < $length; $index++ ) {
			$byte = ord( $packed[ $index ] );
			if ( $bits_left >= 8 ) {
				$network .= chr( $byte );
				$bits_left -= 8;
			} elseif ( $bits_left > 0 ) {
				$mask = ( 0xFF << ( 8 - $bits_left ) ) & 0xFF;
				$network .= chr( $byte & $mask );
				$bits_left = 0;
			} else {
				$network .= "\0";
			}
		}

		$network_ip = inet_ntop( $network );
		return false === $network_ip ? '' : $network_ip . '/' . $prefix;
	}

	/**
	 * @return array{value:string,invalid:string[]}
	 */
	public static function email_list( string $value ): array {
		$items   = self::split( $value, '/[\s,;]+/' );
		$valid   = array();
		$invalid = array();
		foreach ( $items as $item ) {
			$email = strtolower( trim( $item ) );
			if ( false === filter_var( $email, FILTER_VALIDATE_EMAIL ) || strlen( $email ) > 254 ) {
				$invalid[] = $item;
				continue;
			}
			$valid[] = $email;
		}
		return array(
			'value'   => implode( "\n", array_values( array_unique( $valid ) ) ),
			'invalid' => array_values( array_unique( $invalid ) ),
		);
	}

	/**
	 * @return array{value:string,invalid:string[]}
	 */
	public static function domain_list( string $value ): array {
		$items   = self::split( $value, '/[\s,;]+/' );
		$valid   = array();
		$invalid = array();
		foreach ( $items as $item ) {
			$domain = self::canonical_domain( $item );
			if ( '' === $domain ) {
				$invalid[] = $item;
				continue;
			}
			$valid[] = $domain;
		}
		return array(
			'value'   => implode( "\n", array_values( array_unique( $valid ) ) ),
			'invalid' => array_values( array_unique( $invalid ) ),
		);
	}

	/**
	 * @return array{value:string,invalid:string[]}
	 */
	public static function country_codes( string $value ): array {
		$items   = self::split( strtoupper( $value ), '/[\s,;]+/' );
		$valid   = array();
		$invalid = array();
		$allowed = array_flip( explode( ' ', self::iso_country_codes() ) );
		foreach ( $items as $item ) {
			if ( ! isset( $allowed[ $item ] ) ) {
				$invalid[] = $item;
				continue;
			}
			$valid[] = $item;
		}
		return array(
			'value'   => implode( ',', array_values( array_unique( $valid ) ) ),
			'invalid' => array_values( array_unique( $invalid ) ),
		);
	}

	/**
	 * @return array{value:string,invalid:string[]}
	 */
	public static function language_codes( string $value ): array {
		$items   = self::split( strtolower( $value ), '/[\s,;]+/' );
		$valid   = array();
		$invalid = array();
		foreach ( $items as $item ) {
			if ( 1 !== preg_match( '/^[a-z]{2,3}(?:-[a-z]{2})?$/', $item ) ) {
				$invalid[] = $item;
				continue;
			}
			$valid[] = $item;
		}
		return array(
			'value'   => implode( ',', array_values( array_unique( $valid ) ) ),
			'invalid' => array_values( array_unique( $invalid ) ),
		);
	}

	/**
	 * @return array{value:string,invalid:string[]}
	 */
	public static function blocked_patterns( string $value ): array {
		$items   = preg_split( '/\R+/', $value ) ?: array();
		$valid   = array();
		$invalid = array();
		foreach ( $items as $item ) {
			$item = trim( $item );
			if ( '' === $item ) {
				continue;
			}
			if ( strlen( $item ) > 200 || 1 === preg_match( '/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/', $item ) ) {
				$invalid[] = $item;
				continue;
			}
			$valid[] = $item;
		}
		return array(
			'value'   => implode( "\n", array_values( array_unique( $valid ) ) ),
			'invalid' => array_values( array_unique( $invalid ) ),
		);
	}

	/**
	 * @return array{value:string,invalid:string[]}
	 */
	public static function lockout_steps( string $value ): array {
		$items   = self::split( $value, '/[\s,;]+/' );
		$valid   = array();
		$invalid = array();
		$previous = 0;
		if ( count( $items ) > 10 ) {
			return array( 'value' => '', 'invalid' => $items );
		}
		foreach ( $items as $item ) {
			if ( ! ctype_digit( $item ) ) {
				$invalid[] = $item;
				continue;
			}
			$minutes = (int) $item;
			if ( $minutes < 1 || $minutes > 525600 || $minutes <= $previous ) {
				$invalid[] = $item;
				continue;
			}
			$valid[]  = (string) $minutes;
			$previous = $minutes;
		}
		if ( empty( $items ) ) {
			$invalid[] = '';
		}
		return array(
			'value'   => implode( ',', $valid ),
			'invalid' => array_values( array_unique( $invalid ) ),
		);
	}

	public static function email( string $value ): string {
		$value = strtolower( trim( $value ) );
		return false !== filter_var( $value, FILTER_VALIDATE_EMAIL ) && strlen( $value ) <= 254 ? $value : '';
	}

	public static function opaque_key( string $value, int $max_length = 255 ): string {
		$value = trim( $value );
		if ( '' === $value ) {
			return '';
		}
		if ( strlen( $value ) > $max_length || 1 === preg_match( '/\s|[\x00-\x1F\x7F]/', $value ) ) {
			return '';
		}
		return $value;
	}

	public static function contact_url( string $value ): string {
		$value = trim( $value );
		if ( '' === $value ) {
			return '';
		}

		$scheme = strtolower( (string) wp_parse_url( $value, PHP_URL_SCHEME ) );
		if ( ! in_array( $scheme, array( 'http', 'https', 'mailto' ), true ) ) {
			return '';
		}

		if ( 'mailto' === $scheme ) {
			$email = substr( $value, 7 );
			return self::email( $email ) !== '' ? 'mailto:' . self::email( $email ) : '';
		}

		if ( false === filter_var( $value, FILTER_VALIDATE_URL ) || strlen( $value ) > 2048 ) {
			return '';
		}

		return $value;
	}

	public static function hostname( string $value ): string {
		$value = trim( strtolower( $value ) );
		if ( '' === $value ) {
			return '';
		}
		$ip = self::canonical_ip( trim( $value, '[]' ) );
		if ( '' !== $ip ) {
			return $ip;
		}
		$domain = self::canonical_domain( $value );
		if ( '' !== $domain ) {
			return $domain;
		}
		return 1 === preg_match( '/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/', $value ) ? $value : '';
	}

	public static function login_slug( string $value ): string {
		$value = trim( strtolower( $value ), " /\t\n\r\0\x0B" );
		if ( '' === $value || strlen( $value ) > 100 || 1 !== preg_match( '/^[a-z0-9]+(?:-[a-z0-9]+)*$/', $value ) ) {
			return '';
		}
		$reserved = array( 'wp-admin', 'wp-login', 'wp-login.php', 'admin', 'login', 'xmlrpc.php', 'wp-json' );
		return in_array( $value, $reserved, true ) ? '' : $value;
	}

	private static function canonical_ip( string $value ): string {
		$value = trim( $value, " \t\n\r\0\x0B[]" );
		if ( false === filter_var( $value, FILTER_VALIDATE_IP ) ) {
			return '';
		}
		$packed = inet_pton( $value );
		if ( false === $packed ) {
			return '';
		}
		$canonical = inet_ntop( $packed );
		return false === $canonical ? '' : strtolower( $canonical );
	}

	private static function canonical_domain( string $value ): string {
		$value = strtolower( rtrim( trim( $value ), '.' ) );
		if ( '' === $value || strlen( $value ) > 253 || false !== strpos( $value, '://' ) || false !== strpos( $value, '/' ) ) {
			return '';
		}
		if ( function_exists( 'idn_to_ascii' ) ) {
			$flags = defined( 'IDNA_DEFAULT' ) ? IDNA_DEFAULT : 0;
			$variant = defined( 'INTL_IDNA_VARIANT_UTS46' ) ? INTL_IDNA_VARIANT_UTS46 : 0;
			$ascii = idn_to_ascii( $value, $flags, $variant );
			if ( is_string( $ascii ) && '' !== $ascii ) {
				$value = strtolower( $ascii );
			}
		}
		if ( 1 !== preg_match( '/^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/', $value ) ) {
			return '';
		}
		return $value;
	}

	/** @return string[] */
	private static function split( string $value, string $pattern ): array {
		$parts = preg_split( $pattern, trim( $value ) ) ?: array();
		return array_values( array_filter( array_map( 'trim', $parts ), static fn( string $item ): bool => '' !== $item ) );
	}

	private static function iso_country_codes(): string {
		return 'AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BV BW BY BZ CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI FJ FK FM FO FR GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM JO JP KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT MU MV MW MX MY MZ NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PN PR PS PT PW PY QA RE RO RS RU RW SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ UA UG UM US UY UZ VA VC VE VG VI VN VU WF WS YE YT ZA ZM ZW';
	}
}
