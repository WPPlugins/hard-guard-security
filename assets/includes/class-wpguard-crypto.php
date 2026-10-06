<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class WPGUARD_Crypto {
	public static function available(): bool {
		return function_exists( 'sodium_crypto_secretbox' ) || function_exists( 'openssl_encrypt' );
	}

	public static function is_encrypted( string $value ): bool {
		return 0 === strpos( $value, 's1:' ) || 0 === strpos( $value, 'o1:' );
	}

	public static function encrypt( string $value ): string {
		if ( '' === $value ) {
			return '';
		}

		$key = self::key();
		if ( function_exists( 'sodium_crypto_secretbox' ) ) {
			$nonce = random_bytes( SODIUM_CRYPTO_SECRETBOX_NONCEBYTES );
			$ciphertext = sodium_crypto_secretbox( $value, $nonce, $key );
			return 's1:' . base64_encode( $nonce . $ciphertext );
		}

		if ( function_exists( 'openssl_encrypt' ) ) {
			$iv = random_bytes( 12 );
			$tag = '';
			$ciphertext = openssl_encrypt( $value, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $iv, $tag );
			if ( false !== $ciphertext ) {
				return 'o1:' . base64_encode( $iv . $tag . $ciphertext );
			}
		}

		return '';
	}

	public static function decrypt( string $value ): string {
		if ( '' === $value ) {
			return '';
		}

		$key = self::key();
		if ( 0 === strpos( $value, 's1:' ) && function_exists( 'sodium_crypto_secretbox_open' ) ) {
			$decoded = base64_decode( substr( $value, 3 ), true );
			if ( false === $decoded || strlen( $decoded ) <= SODIUM_CRYPTO_SECRETBOX_NONCEBYTES ) {
				return '';
			}
			$nonce = substr( $decoded, 0, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES );
			$ciphertext = substr( $decoded, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES );
			$plain = sodium_crypto_secretbox_open( $ciphertext, $nonce, $key );
			return false === $plain ? '' : $plain;
		}

		if ( 0 === strpos( $value, 'o1:' ) && function_exists( 'openssl_decrypt' ) ) {
			$decoded = base64_decode( substr( $value, 3 ), true );
			if ( false === $decoded || strlen( $decoded ) <= 28 ) {
				return '';
			}
			$iv = substr( $decoded, 0, 12 );
			$tag = substr( $decoded, 12, 16 );
			$ciphertext = substr( $decoded, 28 );
			$plain = openssl_decrypt( $ciphertext, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $iv, $tag );
			return false === $plain ? '' : $plain;
		}

		return '';
	}

	private static function key(): string {
		$material = wp_salt( 'auth' ) . '|' . wp_salt( 'secure_auth' ) . '|wpguard-secrets-v1';
		return hash( 'sha256', $material, true );
	}
}
