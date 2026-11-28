<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class WPGUARD_TOTP {
	private const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

	public static function generate_secret( int $bytes = 20 ): string {
		return self::base32_encode( random_bytes( max( 16, min( 64, $bytes ) ) ) );
	}

	public static function provisioning_uri( string $secret, string $account, string $issuer ): string {
		$label = rawurlencode( $issuer ) . ':' . rawurlencode( $account );
		$query = http_build_query(
			array(
				'secret'    => $secret,
				'issuer'    => $issuer,
				'algorithm' => 'SHA1',
				'digits'    => 6,
				'period'    => 30,
			),
			'',
			'&',
			PHP_QUERY_RFC3986
		);
		return 'otpauth://totp/' . $label . '?' . $query;
	}

	public static function code( string $secret, ?int $timestamp = null, int $digits = 6, int $period = 30, string $algorithm = 'sha1' ): string {
		$timestamp = null === $timestamp ? time() : $timestamp;
		$counter = intdiv( $timestamp, max( 1, $period ) );
		return self::hotp( $secret, $counter, $digits, $algorithm );
	}

	public static function verify( string $secret, string $code, int $window = 1, ?int $timestamp = null ): ?int {
		if ( ! preg_match( '/^[0-9]{6}$/D', $code ) || ! preg_match( '/^[A-Z2-7]{26,103}$/Di', $secret ) || strlen( self::base32_decode( $secret ) ) < 16 ) {
			return null;
		}
		$timestamp = null === $timestamp ? time() : $timestamp;
		$current = intdiv( $timestamp, 30 );
		for ( $offset = -abs( $window ); $offset <= abs( $window ); $offset++ ) {
			$counter = $current + $offset;
			if ( $counter >= 0 && hash_equals( self::hotp( $secret, $counter, 6, 'sha1' ), $code ) ) {
				return $counter;
			}
		}
		return null;
	}

	public static function base32_encode( string $binary ): string {
		$bits = '';
		$length = strlen( $binary );
		for ( $i = 0; $i < $length; $i++ ) {
			$bits .= str_pad( decbin( ord( $binary[ $i ] ) ), 8, '0', STR_PAD_LEFT );
		}
		$out = '';
		for ( $i = 0, $bit_length = strlen( $bits ); $i < $bit_length; $i += 5 ) {
			$chunk = substr( $bits, $i, 5 );
			$chunk = str_pad( $chunk, 5, '0', STR_PAD_RIGHT );
			$out .= self::ALPHABET[ bindec( $chunk ) ];
		}
		return $out;
	}

	private static function hotp( string $secret, int $counter, int $digits, string $algorithm ): string {
		$key = self::base32_decode( $secret );
		if ( '' === $key ) {
			return '';
		}
		$high = intdiv( $counter, 4294967296 );
		$low = $counter % 4294967296;
		$binary_counter = pack( 'N2', $high, $low );
		$hash = hash_hmac( $algorithm, $binary_counter, $key, true );
		$offset = ord( $hash[ strlen( $hash ) - 1 ] ) & 0x0f;
		$value = unpack( 'N', substr( $hash, $offset, 4 ) );
		$integer = (int) ( $value[1] & 0x7fffffff );
		$modulo = 10 ** max( 6, min( 10, $digits ) );
		return str_pad( (string) ( $integer % $modulo ), $digits, '0', STR_PAD_LEFT );
	}

	private static function base32_decode( string $value ): string {
		$value = strtoupper( preg_replace( '/[^A-Z2-7]/i', '', $value ) );
		if ( '' === $value ) {
			return '';
		}
		$bits = '';
		$length = strlen( $value );
		for ( $i = 0; $i < $length; $i++ ) {
			$position = strpos( self::ALPHABET, $value[ $i ] );
			if ( false === $position ) {
				return '';
			}
			$bits .= str_pad( decbin( $position ), 5, '0', STR_PAD_LEFT );
		}
		$out = '';
		for ( $i = 0, $bit_length = strlen( $bits ); $i + 8 <= $bit_length; $i += 8 ) {
			$out .= chr( bindec( substr( $bits, $i, 8 ) ) );
		}
		return $out;
	}
}
