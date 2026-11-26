<?php
if ( ! defined( 'ABSPATH' ) ) { exit; }

/** Shared exact-version checksum validation for integrity and repair. */
final class WPGUARD_Official_Checksums {
	/** Accept a single digest or a list of alternative digests. Never downgrade a published SHA-256 mismatch to MD5. */
	public static function select( $entry ): array {
		if ( ! is_array( $entry ) ) { return array(); }
		foreach ( array( 'sha256' => 64, 'md5' => 32 ) as $algorithm => $length ) {
			if ( ! array_key_exists( $algorithm, $entry ) || null === $entry[ $algorithm ] || '' === $entry[ $algorithm ] || array() === $entry[ $algorithm ] ) { continue; }
			$values = is_array( $entry[ $algorithm ] ) ? $entry[ $algorithm ] : array( $entry[ $algorithm ] );
			$valid = array();
			foreach ( $values as $value ) {
				if ( is_string( $value ) && strlen( $value ) === $length && 1 === preg_match( '/^[a-fA-F0-9]+$/D', $value ) ) { $valid[ strtolower( $value ) ] = true; }
			}
			// A nonempty but wholly malformed stronger field is not a reason to downgrade.
			return $valid ? array( 'algorithm' => $algorithm, 'digests' => array_keys( $valid ) ) : array();
		}
		return array();
	}

	public static function matches( array $selection, $actual ): bool {
		if ( ! is_string( $actual ) || empty( $selection['digests'] ) ) { return false; }
		foreach ( $selection['digests'] as $expected ) {
			if ( hash_equals( $expected, strtolower( $actual ) ) ) { return true; }
		}
		return false;
	}
}
