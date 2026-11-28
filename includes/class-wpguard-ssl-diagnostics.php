<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Diagnostics must scan current core content directly; caching could hide active mixed-content findings.


/**
 * On-demand SSL, redirect, header, and mixed-content diagnostics.
 *
 * Results are stored locally in non-autoloaded options. No scan data is sent
 * to a Hard Guard Security service.
 */
final class WPGUARD_SSL_Diagnostics {
	private const MIXED_OPTION = 'wpguard_ssl_mixed_scan';
	private const CERT_OPTION  = 'wpguard_ssl_certificate_scan';
	private const HEADERS_OPTION = 'wpguard_ssl_headers_scan';
	private const MAX_FINDINGS = 500;

	/** @return array<string,mixed> */
	public static function mixed_result(): array {
		$value = get_option( self::MIXED_OPTION, array() );
		return is_array( $value ) ? $value : array();
	}

	/** @return array<string,mixed> */
	public static function certificate_result(): array {
		$value = get_option( self::CERT_OPTION, array() );
		return is_array( $value ) ? $value : array();
	}

	/** @return array<string,mixed> */
	public static function headers_result(): array {
		$value = get_option( self::HEADERS_OPTION, array() );
		return is_array( $value ) ? $value : array();
	}

	/**
	 * Scan database content or rendered front-end pages for insecure resource URLs.
	 *
	 * @return array<string,mixed>
	 */
	public static function scan_mixed_content( string $mode, int $max_pages = 25 ): array {
		$mode = 'frontend' === $mode ? 'frontend' : 'database';
		$result = 'frontend' === $mode
			? self::scan_frontend( max( 1, min( 100, $max_pages ) ) )
			: self::scan_database();
		update_option( self::MIXED_OPTION, $result, false );
		return $result;
	}

	/** @return array<string,mixed> */
	private static function scan_database(): array {
		global $wpdb;
		$started = microtime( true );
		$findings = array();
		$total_occurrences = 0;
		$normal_links = 0;
		$items_scanned = 0;
		$truncated = false;
		$errors = array();
		$plain_like = '%' . $wpdb->esc_like( 'http://' ) . '%';
		$escaped_like = '%' . $wpdb->esc_like( 'http:\/\/' ) . '%';

		$post_limit = 5000;
		$posts = $wpdb->get_results(
			$wpdb->prepare(
				"SELECT ID, post_title, post_type, post_content, post_excerpt FROM %i WHERE post_status NOT IN ('trash','auto-draft') AND (post_content LIKE %s OR post_content LIKE %s OR post_excerpt LIKE %s OR post_excerpt LIKE %s) ORDER BY ID ASC LIMIT %d",
				$wpdb->posts,
				$plain_like,
				$escaped_like,
				$plain_like,
				$escaped_like,
				$post_limit
			),
			ARRAY_A
		);
		if ( is_array( $posts ) ) {
			if ( count( $posts ) >= $post_limit ) {
				$truncated = true;
			}
			foreach ( $posts as $post ) {
				++$items_scanned;
				$label = sprintf( 'Post #%d (%s): %s', (int) $post['ID'], sanitize_key( (string) $post['post_type'] ), self::short_text( (string) $post['post_title'], 80 ) );
				self::collect_value( (string) $post['post_content'], $label, 'post_content', $findings, $total_occurrences, $normal_links );
				self::collect_value( (string) $post['post_excerpt'], $label, 'post_excerpt', $findings, $total_occurrences, $normal_links );
			}
		} else {
			$errors[] = __( 'The posts table could not be scanned.', 'hard-guard-security' );
		}

		$meta_limit = 5000;
		$meta = $wpdb->get_results(
			$wpdb->prepare(
				"SELECT meta_id, post_id, meta_key, meta_value FROM %i WHERE meta_value LIKE %s OR meta_value LIKE %s ORDER BY meta_id ASC LIMIT %d",
				$wpdb->postmeta,
				$plain_like,
				$escaped_like,
				$meta_limit
			),
			ARRAY_A
		);
		if ( is_array( $meta ) ) {
			if ( count( $meta ) >= $meta_limit ) {
				$truncated = true;
			}
			foreach ( $meta as $row ) {
				++$items_scanned;
				$label = sprintf( 'Post meta #%d — post #%d', (int) $row['meta_id'], (int) $row['post_id'] );
				self::collect_value( (string) $row['meta_value'], $label, 'meta:' . self::short_text( (string) $row['meta_key'], 80 ), $findings, $total_occurrences, $normal_links );
			}
		} else {
			$errors[] = __( 'The post metadata table could not be scanned.', 'hard-guard-security' );
		}

		$option_limit = 3000;
		$options = $wpdb->get_results(
			$wpdb->prepare(
				"SELECT option_id, option_name, option_value FROM %i WHERE (option_value LIKE %s OR option_value LIKE %s) AND option_name NOT IN ('home','siteurl') ORDER BY option_id ASC LIMIT %d",
				$wpdb->options,
				$plain_like,
				$escaped_like,
				$option_limit
			),
			ARRAY_A
		);
		if ( is_array( $options ) ) {
			if ( count( $options ) >= $option_limit ) {
				$truncated = true;
			}
			foreach ( $options as $row ) {
				++$items_scanned;
				self::collect_value( (string) $row['option_value'], 'Option: ' . self::short_text( (string) $row['option_name'], 100 ), 'option_value', $findings, $total_occurrences, $normal_links );
			}
		} else {
			$errors[] = __( 'The options table could not be scanned.', 'hard-guard-security' );
		}

		return self::mixed_result_payload(
			'database',
			$findings,
			$total_occurrences,
			$normal_links,
			$items_scanned,
			$truncated,
			$errors,
			$started
		);
	}

	/** @return array<string,mixed> */
	private static function scan_frontend( int $max_pages ): array {
		$started = microtime( true );
		$home = set_url_scheme( home_url( '/' ), 'https' );
		$home_host = strtolower( (string) wp_parse_url( $home, PHP_URL_HOST ) );
		$queue = array( $home );
		$queued = array( self::normal_url_key( $home ) => true );
		$visited = array();
		$findings = array();
		$total_occurrences = 0;
		$normal_links = 0;
		$errors = array();
		$deadline = microtime( true ) + 45.0;
		$truncated = false;

		while ( ! empty( $queue ) && count( $visited ) < $max_pages ) {
			if ( microtime( true ) >= $deadline ) {
				$truncated = true;
				$errors[] = __( 'The front-end scan stopped at its 45-second safety limit.', 'hard-guard-security' );
				break;
			}
			$url = array_shift( $queue );
			$key = self::normal_url_key( $url );
			if ( isset( $visited[ $key ] ) ) {
				continue;
			}
			$visited[ $key ] = true;

			$response = wp_safe_remote_get(
				$url,
				array(
					'timeout'     => 12,
					'redirection' => 3,
					'sslverify'   => true,
					'headers'     => array( 'Cache-Control' => 'no-cache' ),
					'user-agent'  => 'Hard Guard Security/' . WPGUARD_VERSION . ' mixed-content scanner; ' . home_url( '/' ),
				)
			);
			if ( is_wp_error( $response ) ) {
				$errors[] = self::short_text( $url . ' — ' . $response->get_error_message(), 240 );
				continue;
			}
			$code = (int) wp_remote_retrieve_response_code( $response );
			$content_type = strtolower( (string) wp_remote_retrieve_header( $response, 'content-type' ) );
			if ( $code < 200 || $code >= 400 ) {
				$errors[] = sprintf( '%s — HTTP %d', self::short_text( $url, 180 ), $code );
				continue;
			}
			if ( '' !== $content_type && false === strpos( $content_type, 'text/html' ) && false === strpos( $content_type, 'application/xhtml+xml' ) ) {
				continue;
			}
			$body = (string) wp_remote_retrieve_body( $response );
			if ( strlen( $body ) > 2 * 1024 * 1024 ) {
				$body = substr( $body, 0, 2 * 1024 * 1024 );
				$truncated = true;
			}
			self::collect_value( $body, self::short_text( $url, 180 ), 'rendered HTML', $findings, $total_occurrences, $normal_links );

			foreach ( self::discover_internal_links( $body, $url, $home_host ) as $link ) {
				$link_key = self::normal_url_key( $link );
				if ( isset( $queued[ $link_key ] ) || isset( $visited[ $link_key ] ) ) {
					continue;
				}
				$queued[ $link_key ] = true;
				$queue[] = $link;
				if ( count( $queue ) > 500 ) {
					$queue = array_slice( $queue, 0, 500 );
					$truncated = true;
					break;
				}
			}
		}
		if ( ! empty( $queue ) || count( $visited ) >= $max_pages ) {
			$truncated = true;
		}

		return self::mixed_result_payload(
			'frontend',
			$findings,
			$total_occurrences,
			$normal_links,
			count( $visited ),
			$truncated,
			$errors,
			$started,
			array( 'max_pages' => $max_pages )
		);
	}

	/**
	 * Extract potential mixed-content resources and normal HTTP hyperlinks.
	 *
	 * @return array{resources:array<int,array{type:string,url:string}>,normal_links:int}
	 */
	public static function extract_mixed_resources( string $value ): array {
		$resources = array();
		$normal_links = 0;
		if ( '' === $value || false === stripos( $value, 'http:' ) ) {
			return array( 'resources' => array(), 'normal_links' => 0 );
		}

		$decoded = str_replace( array( 'http:\\/\\/', 'http:\/\/' ), 'http://', $value );
		$tag_pattern = '~<(img|script|iframe|audio|video|source|embed|object|form|input)\b[^>]*?\b(src|href|data|poster|action)\s*=\s*(["\'])(http://[^"\'<>\s]+)\3~i';
		if ( preg_match_all( $tag_pattern, $decoded, $matches, PREG_SET_ORDER ) ) {
			foreach ( $matches as $match ) {
				$resources[] = array( 'type' => strtolower( (string) $match[1] ) . ':' . strtolower( (string) $match[2] ), 'url' => self::clean_url( (string) $match[4] ) );
			}
		}

		$link_pattern = '~<link\b(?=[^>]*\brel\s*=\s*(["\'])(?:stylesheet|preload|modulepreload|icon|manifest)\1)[^>]*\bhref\s*=\s*(["\'])(http://[^"\'<>\s]+)\2~i';
		if ( preg_match_all( $link_pattern, $decoded, $links, PREG_SET_ORDER ) ) {
			foreach ( $links as $match ) {
				$resources[] = array( 'type' => 'link:href', 'url' => self::clean_url( (string) $match[3] ) );
			}
		}

		if ( preg_match_all( '~\bsrcset\s*=\s*(["\'])(.*?)\1~is', $decoded, $srcsets, PREG_SET_ORDER ) ) {
			foreach ( $srcsets as $srcset ) {
				if ( preg_match_all( '~(?:^|[,\s])\s*(http://[^,\s"\']+)~i', (string) $srcset[2], $urls ) ) {
					foreach ( $urls[1] as $url ) {
						$resources[] = array( 'type' => 'srcset', 'url' => self::clean_url( (string) $url ) );
					}
				}
			}
		}

		if ( preg_match_all( '~url\(\s*(["\']?)(http://[^)"\']+)\1\s*\)~i', $decoded, $css_urls, PREG_SET_ORDER ) ) {
			foreach ( $css_urls as $match ) {
				$resources[] = array( 'type' => 'css:url', 'url' => self::clean_url( (string) $match[2] ) );
			}
		}
		if ( preg_match_all( '~@import\s+(?:url\(\s*)?(["\'])(http://[^"\']+)\1~i', $decoded, $imports, PREG_SET_ORDER ) ) {
			foreach ( $imports as $match ) {
				$resources[] = array( 'type' => 'css:import', 'url' => self::clean_url( (string) $match[2] ) );
			}
		}

		if ( preg_match_all( '~<a\b[^>]*?\bhref\s*=\s*(["\'])http://[^"\']+\1~i', $decoded, $anchors ) ) {
			$normal_links = count( $anchors[0] );
		}

		return array( 'resources' => $resources, 'normal_links' => $normal_links );
	}

	/** @return array<string,mixed> */
	public static function scan_certificate(): array {
		$started = microtime( true );
		$host = strtolower( (string) wp_parse_url( home_url( '/' ), PHP_URL_HOST ) );
		$result = self::certificate_for_host( $host );
		$result['checked_at'] = gmdate( 'Y-m-d H:i:s' );
		$result['duration_ms'] = (int) round( ( microtime( true ) - $started ) * 1000 );
		update_option( self::CERT_OPTION, $result, false );
		return $result;
	}

	/**
	 * @return array<string,mixed>
	 */
	private static function certificate_for_host( string $host ): array {
		if ( '' === $host ) {
			return array( 'status' => 'error', 'message' => __( 'The site hostname could not be determined.', 'hard-guard-security' ) );
		}
		if ( ! function_exists( 'openssl_x509_parse' ) || ! function_exists( 'stream_socket_client' ) ) {
			return array( 'status' => 'unavailable', 'host' => $host, 'message' => __( 'PHP OpenSSL stream functions are unavailable on this server.', 'hard-guard-security' ) );
		}
		$ascii_host = function_exists( 'idn_to_ascii' ) ? idn_to_ascii( $host, 0, defined( 'INTL_IDNA_VARIANT_UTS46' ) ? INTL_IDNA_VARIANT_UTS46 : 0 ) : $host;
		if ( ! is_string( $ascii_host ) || '' === $ascii_host ) {
			$ascii_host = $host;
		}

		$verify_error = '';
		$verified = true;
		$socket = self::open_tls_socket( $ascii_host, true, $verify_error );
		if ( ! is_resource( $socket ) ) {
			$verified = false;
			$capture_error = '';
			$socket = self::open_tls_socket( $ascii_host, false, $capture_error );
			if ( ! is_resource( $socket ) ) {
				return array(
					'status'  => 'error',
					'host'    => $host,
					'verified'=> false,
					/* translators: %s: runtime value shown in this message. */
					'message' => sprintf( __( 'TLS connection failed: %s', 'hard-guard-security' ), self::short_text( $verify_error ?: $capture_error, 220 ) ),
				);
			}
		}

		$params = stream_context_get_params( $socket );
		$certificate = $params['options']['ssl']['peer_certificate'] ?? null;
		$parsed = $certificate ? openssl_x509_parse( $certificate, false ) : false;
		$meta = stream_get_meta_data( $socket );
		fclose( $socket ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Closes a TLS network stream, not a filesystem handle.
		if ( ! is_array( $parsed ) ) {
			return array( 'status' => 'error', 'host' => $host, 'verified' => $verified, 'message' => __( 'The server certificate could not be parsed.', 'hard-guard-security' ) );
		}

		$valid_from = isset( $parsed['validFrom_time_t'] ) ? (int) $parsed['validFrom_time_t'] : 0;
		$valid_to = isset( $parsed['validTo_time_t'] ) ? (int) $parsed['validTo_time_t'] : 0;
		$now = time();
		$days_remaining = $valid_to > 0 ? (int) floor( ( $valid_to - $now ) / DAY_IN_SECONDS ) : 0;
		$names = self::certificate_names( $parsed );
		$hostname_match = self::hostname_matches_names( $ascii_host, $names );
		$alternate = 0 === strpos( $ascii_host, 'www.' ) ? substr( $ascii_host, 4 ) : 'www.' . $ascii_host;
		$alternate_covered = self::hostname_matches_names( $alternate, $names );

		$status = 'valid';
		$message = __( 'The certificate is valid for the current hostname.', 'hard-guard-security' );
		if ( $valid_to > 0 && $valid_to < $now ) {
			$status = 'expired';
			$message = __( 'The certificate has expired.', 'hard-guard-security' );
		} elseif ( $valid_from > 0 && $valid_from > $now ) {
			$status = 'invalid';
			$message = __( 'The certificate is not valid yet.', 'hard-guard-security' );
		} elseif ( ! $verified || ! $hostname_match ) {
			$status = 'invalid';
			$message = $hostname_match ? __( 'The certificate was retrieved, but PHP could not verify its trust chain.', 'hard-guard-security' ) : __( 'The certificate does not cover the current hostname.', 'hard-guard-security' );
		} elseif ( $valid_to > 0 && $days_remaining <= 14 ) {
			$status = 'critical';
			$message = __( 'The certificate is valid but expires within 14 days.', 'hard-guard-security' );
		} elseif ( $valid_to > 0 && $days_remaining <= 30 ) {
			$status = 'warning';
			$message = __( 'The certificate is valid but expires within 30 days.', 'hard-guard-security' );
		}

		$issuer = '';
		if ( isset( $parsed['issuer']['CN'] ) ) {
			$issuer = (string) $parsed['issuer']['CN'];
		} elseif ( isset( $parsed['issuer']['O'] ) ) {
			$issuer = is_array( $parsed['issuer']['O'] ) ? implode( ', ', $parsed['issuer']['O'] ) : (string) $parsed['issuer']['O'];
		}
		$crypto = isset( $meta['crypto'] ) && is_array( $meta['crypto'] ) ? $meta['crypto'] : array();

		return array(
			'status'              => $status,
			'message'             => $message,
			'host'                => $host,
			'verified'            => $verified,
			'hostname_match'      => $hostname_match,
			'issuer'              => $issuer,
			'common_name'         => isset( $parsed['subject']['CN'] ) ? (string) $parsed['subject']['CN'] : '',
			'valid_from'          => $valid_from > 0 ? gmdate( 'Y-m-d H:i:s', $valid_from ) : '',
			'valid_to'            => $valid_to > 0 ? gmdate( 'Y-m-d H:i:s', $valid_to ) : '',
			'days_remaining'      => $days_remaining,
			'san_names'           => array_slice( $names, 0, 100 ),
			'alternate_host'      => $alternate,
			'alternate_covered'   => $alternate_covered,
			'protocol'            => isset( $crypto['protocol'] ) ? (string) $crypto['protocol'] : '',
			'cipher'              => isset( $crypto['cipher_name'] ) ? (string) $crypto['cipher_name'] : '',
			'verification_error'  => $verified ? '' : self::short_text( $verify_error, 240 ),
		);
	}

	/** Only globally routable destinations; reject transitional IPv6 ranges as well. */
	private static function public_tls_ip( string $ip ): bool {
		if ( ! filter_var( $ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE ) ) { return false; }
		$packed = inet_pton( $ip );
		if ( false === $packed ) { return false; }
		if ( 4 === strlen( $packed ) ) {
			$a = ord( $packed[0] ); $b = ord( $packed[1] );
			return $a > 0 && $a < 224 && ! ( 100 === $a && $b >= 64 && $b <= 127 ) && ! ( 192 === $a && 0 === $b ) && ! ( 198 === $a && in_array( $b, array( 18, 19 ), true ) ) && ! ( 192 === $a && 88 === $b && 99 === ord( $packed[2] ) ) && ! ( 198 === $a && 51 === $b && 100 === ord( $packed[2] ) ) && ! ( 203 === $a && 0 === $b && 113 === ord( $packed[2] ) );
		}
		return 16 === strlen( $packed ) && ( ord( $packed[0] ) & 0xe0 ) === 0x20 && substr( $packed, 0, 2 ) !== "\x20\x02" && ! ( substr( $packed, 0, 2 ) === "\x20\x01" && ord( $packed[2] ) <= 1 ) && substr( $packed, 0, 4 ) !== "\x20\x01\x0d\xb8" && ( ord( $packed[0] ) !== 0x3f || ( ord( $packed[1] ) & 0xf0 ) !== 0xf0 );
	}

	private static function resolve_tls_ip( string $host ): string {
		$host = trim( $host, '[]' );
		if ( filter_var( $host, FILTER_VALIDATE_IP ) ) { return self::public_tls_ip( $host ) ? $host : ''; }
		if ( strlen( $host ) > 253 || ! preg_match( '/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/iD', $host ) ) { return ''; }
		$records = function_exists( 'dns_get_record' ) ? @dns_get_record( $host, DNS_A | DNS_AAAA ) : false;
		$ips = array();
		foreach ( is_array( $records ) ? $records : array() as $record ) { $ip = $record['ip'] ?? $record['ipv6'] ?? ''; if ( '' !== $ip ) { $ips[] = $ip; } }
		if ( empty( $ips ) && function_exists( 'gethostbynamel' ) ) { $ips = (array) @gethostbynamel( $host ); }
		if ( empty( $ips ) ) { return ''; }
		foreach ( $ips as $ip ) { if ( ! is_string( $ip ) || ! self::public_tls_ip( $ip ) ) { return ''; } }
		return reset( $ips );
	}

	/** @return resource|false */
	private static function open_tls_socket( string $host, bool $verify, string &$error ) {
		$ip = self::resolve_tls_ip( $host );
		if ( '' === $ip ) { $error = __( 'TLS diagnostic refused a non-public or unresolved destination.', 'hard-guard-security' ); return false; }
		$address = false !== strpos( $ip, ':' ) ? '[' . $ip . ']' : $ip;
		$context = stream_context_create(
			array(
				'ssl' => array(
					'capture_peer_cert'       => true,
					'capture_peer_cert_chain' => true,
					'verify_peer'             => $verify,
					'verify_peer_name'        => $verify,
					'allow_self_signed'       => ! $verify,
					'peer_name'               => $host,
					'SNI_enabled'              => true,
					'disable_compression'      => true,
				)
			)
		);
		$errno = 0;
		$errstr = '';
		$socket = @stream_socket_client( 'ssl://' . $address . ':443', $errno, $errstr, 10, STREAM_CLIENT_CONNECT, $context );
		$error = trim( $errstr . ( $errno ? ' (' . $errno . ')' : '' ) );
		return $socket;
	}

	/** @param array<string,mixed> $parsed @return array<int,string> */
	private static function certificate_names( array $parsed ): array {
		$names = array();
		$san = isset( $parsed['extensions']['subjectAltName'] ) ? (string) $parsed['extensions']['subjectAltName'] : '';
		if ( '' !== $san ) {
			foreach ( explode( ',', $san ) as $part ) {
				$part = trim( $part );
				if ( 0 === stripos( $part, 'DNS:' ) ) {
					$names[] = strtolower( trim( substr( $part, 4 ) ) );
				}
			}
		}
		if ( empty( $names ) && isset( $parsed['subject']['CN'] ) ) {
			$names[] = strtolower( (string) $parsed['subject']['CN'] );
		}
		return array_values( array_unique( array_filter( $names ) ) );
	}

	/** @param array<int,string> $names */
	public static function hostname_matches_names( string $host, array $names ): bool {
		$host = strtolower( rtrim( $host, '.' ) );
		foreach ( $names as $name ) {
			$name = strtolower( rtrim( (string) $name, '.' ) );
			if ( $name === $host ) {
				return true;
			}
			if ( 0 === strpos( $name, '*.' ) ) {
				$suffix = substr( $name, 1 );
				if ( substr( $host, -strlen( $suffix ) ) === $suffix && substr_count( $host, '.' ) === substr_count( $name, '.' ) ) {
					return true;
				}
			}
		}
		return false;
	}

	/** @return array<string,mixed> */
	public static function scan_headers(): array {
		$started = microtime( true );
		$https_url = set_url_scheme( home_url( '/' ), 'https' );
		$response = wp_safe_remote_get(
			$https_url,
			array(
				'timeout'     => 12,
				'redirection' => 5,
				'sslverify'   => true,
				'headers'     => array( 'Cache-Control' => 'no-cache' ),
				'user-agent'  => 'Hard Guard Security/' . WPGUARD_VERSION . ' security-header scanner; ' . home_url( '/' ),
			)
		);
		if ( is_wp_error( $response ) ) {
			$result = array(
				'status'      => 'error',
				'message'     => $response->get_error_message(),
				'url'         => $https_url,
				'checked_at'  => gmdate( 'Y-m-d H:i:s' ),
				'duration_ms' => (int) round( ( microtime( true ) - $started ) * 1000 ),
			);
			update_option( self::HEADERS_OPTION, $result, false );
			return $result;
		}

		$headers = self::response_headers( $response );
		$checks = self::evaluate_headers( $headers );
		$pass = 0;
		$limited = 0;
		$optional = 0;
		$warning = 0;
		$fail = 0;
		foreach ( $checks as $check ) {
			if ( 'pass' === $check['status'] ) {
				++$pass;
			} elseif ( 'limited' === $check['status'] ) {
				++$limited;
			} elseif ( 'optional' === $check['status'] ) {
				++$optional;
			} elseif ( 'warning' === $check['status'] ) {
				++$warning;
			} else {
				++$fail;
			}
		}
		$redirect = self::redirect_diagnostic();
		$result = array(
			'status'       => ( $fail > 0 || $warning > 0 ) ? 'warning' : ( $limited > 0 ? 'limited' : 'good' ),
			'message'      => $fail > 0 ? __( 'The scan found missing or invalid security headers.', 'hard-guard-security' ) : ( $warning > 0 ? __( 'The scan found weak or invalid values that should be reviewed.', 'hard-guard-security' ) : ( $limited > 0 ? __( 'Essential checks passed, but one or more headers provide only limited protection.', 'hard-guard-security' ) : ( $optional > 0 ? __( 'All required checks passed. Optional headers are not configured.', 'hard-guard-security' ) : __( 'All evaluated header values passed.', 'hard-guard-security' ) ) ) ),
			'url'          => $https_url,
			'http_status'  => (int) wp_remote_retrieve_response_code( $response ),
			'headers'      => $headers,
			'checks'       => $checks,
			'summary'      => array( 'pass' => $pass, 'limited' => $limited, 'optional' => $optional, 'warning' => $warning, 'fail' => $fail ),
			'redirect'     => $redirect,
			'checked_at'   => gmdate( 'Y-m-d H:i:s' ),
			'duration_ms'  => (int) round( ( microtime( true ) - $started ) * 1000 ),
		);
		update_option( self::HEADERS_OPTION, $result, false );
		return $result;
	}

	/** @param array<string,array<int,string>> $headers @return array<int,array<string,string>> */
	public static function evaluate_headers( array $headers ): array {
		$get_values = static function ( string $name ) use ( $headers ): array {
			$key = strtolower( $name );
			$values = isset( $headers[ $key ] ) && is_array( $headers[ $key ] ) ? $headers[ $key ] : array();
			$result = array();
			foreach ( $values as $value ) {
				$value = trim( (string) $value );
				if ( '' !== $value ) {
					$result[] = $value;
				}
			}
			return $result;
		};
		$display = static function ( array $values ): string {
			return implode( ' | ', $values );
		};
		$tokens = static function ( array $values ): array {
			$result = array();
			foreach ( $values as $value ) {
				foreach ( explode( ',', (string) $value ) as $token ) {
					$token = strtolower( trim( $token ) );
					if ( '' !== $token ) {
						$result[] = $token;
					}
				}
			}
			return $result;
		};
		$csp_directives = static function ( array $values ): array {
			$result = array();
			foreach ( $values as $policy ) {
				foreach ( explode( ';', strtolower( (string) $policy ) ) as $directive ) {
					$directive = trim( $directive );
					if ( '' === $directive ) {
						continue;
					}
					$parts = preg_split( '/\s+/', $directive, 2 );
					$name = isset( $parts[0] ) ? sanitize_key( $parts[0] ) : '';
					if ( '' !== $name ) {
						$result[ $name ] = isset( $parts[1] ) ? trim( $parts[1] ) : '';
					}
				}
			}
			return $result;
		};

		$checks = array();

		$hsts_values = $get_values( 'strict-transport-security' );
		$hsts = $display( $hsts_values );
		$hsts_status = 'fail';
		$hsts_message = __( 'HSTS is missing from the HTTPS response.', 'hard-guard-security' );
		if ( ! empty( $hsts_values ) ) {
			$max_ages = array();
			foreach ( $hsts_values as $value ) {
				if ( preg_match_all( '/(?:^|;)\s*max-age\s*=\s*([0-9]+)\s*(?:;|$)/i', $value, $matches ) ) {
					foreach ( $matches[1] as $age ) {
						$max_ages[] = (int) $age;
					}
				}
			}
			if ( 1 !== count( $max_ages ) || count( $hsts_values ) > 1 ) {
				$hsts_message = __( 'HSTS contains a missing, duplicated, or conflicting max-age directive. Send one valid Strict-Transport-Security policy.', 'hard-guard-security' );
			} elseif ( 0 === $max_ages[0] ) {
				$hsts_status = 'warning';
				$hsts_message = __( 'HSTS max-age=0 asks browsers to remove the cached policy; it does not enforce HTTPS for future visits.', 'hard-guard-security' );
			} elseif ( $max_ages[0] < 15552000 ) {
				$hsts_status = 'warning';
				$hsts_message = __( 'HSTS is syntactically valid, but max-age is shorter than 180 days. Short values are useful for testing but provide limited long-term protection.', 'hard-guard-security' );
			} else {
				$hsts_status = 'pass';
				$hsts_message = __( 'HSTS has a valid max-age of at least 180 days. Confirm that includeSubDomains and preload match the site’s intended scope.', 'hard-guard-security' );
			}
			if ( false !== stripos( $hsts, 'preload' ) && ( false === stripos( $hsts, 'includesubdomains' ) || empty( $max_ages ) || $max_ages[0] < 31536000 ) ) {
				$hsts_status = 'warning';
				$hsts_message = __( 'The HSTS preload token is present without includeSubDomains or without a max-age of at least one year.', 'hard-guard-security' );
			}
		}
		$checks[] = array( 'name' => 'Strict-Transport-Security', 'status' => $hsts_status, 'value' => $hsts, 'message' => $hsts_message );

		$nosniff_values = $get_values( 'x-content-type-options' );
		$nosniff = $display( $nosniff_values );
		$nosniff_ok = 1 === count( $nosniff_values ) && 'nosniff' === strtolower( trim( $nosniff_values[0] ) );
		$checks[] = array(
			'name' => 'X-Content-Type-Options',
			'status' => $nosniff_ok ? 'pass' : 'fail',
			'value' => $nosniff,
			'message' => $nosniff_ok ? __( 'MIME sniffing protection is active with the exact nosniff value.', 'hard-guard-security' ) : ( '' === $nosniff ? __( 'The nosniff directive is missing.', 'hard-guard-security' ) : __( 'X-Content-Type-Options is present but its value is invalid or duplicated. The expected value is exactly nosniff.', 'hard-guard-security' ) ),
		);

		$referrer_values = $get_values( 'referrer-policy' );
		$referrer = $display( $referrer_values );
		$referrer_tokens = $tokens( $referrer_values );
		$recognized_referrers = array( 'no-referrer', 'no-referrer-when-downgrade', 'origin', 'origin-when-cross-origin', 'same-origin', 'strict-origin', 'strict-origin-when-cross-origin', 'unsafe-url' );
		$effective_referrer = '';
		foreach ( $referrer_tokens as $token ) {
			if ( in_array( $token, $recognized_referrers, true ) ) {
				$effective_referrer = $token;
			}
		}
		$strong_referrers = array( 'no-referrer', 'same-origin', 'strict-origin', 'strict-origin-when-cross-origin' );
		if ( '' === $referrer ) {
			$referrer_status = 'fail';
			$referrer_message = __( 'Referrer-Policy is missing.', 'hard-guard-security' );
		} elseif ( '' === $effective_referrer ) {
			$referrer_status = 'fail';
			$referrer_message = __( 'Referrer-Policy is present, but no recognized policy value was found.', 'hard-guard-security' );
		} elseif ( in_array( $effective_referrer, $strong_referrers, true ) ) {
			$referrer_status = 'pass';
			/* translators: %s: effective Referrer-Policy value. */
			$referrer_message = sprintf( __( 'The effective referrer policy is %s and provides strong cross-origin privacy.', 'hard-guard-security' ), $effective_referrer );
		} else {
			$referrer_status = 'warning';
			/* translators: %s: effective Referrer-Policy value. */
			$referrer_message = sprintf( __( 'The effective referrer policy is %s. It is valid, but it can disclose more URL information than the recommended strict policies.', 'hard-guard-security' ), $effective_referrer );
		}
		$checks[] = array( 'name' => 'Referrer-Policy', 'status' => $referrer_status, 'value' => $referrer, 'message' => $referrer_message );

		$xframe_values = $get_values( 'x-frame-options' );
		$xframe = $display( $xframe_values );
		$valid_xframe = false;
		foreach ( $xframe_values as $value ) {
			if ( in_array( strtoupper( trim( $value ) ), array( 'DENY', 'SAMEORIGIN' ), true ) ) {
				$valid_xframe = true;
			}
		}
		$csp_values = $get_values( 'content-security-policy' );
		$csp = $display( $csp_values );
		$csp_map = $csp_directives( $csp_values );
		$frame_ancestors = isset( $csp_map['frame-ancestors'] ) && '' !== trim( (string) $csp_map['frame-ancestors'] );
		if ( $valid_xframe || $frame_ancestors ) {
			$frame_status = ( ! empty( $xframe_values ) && ! $valid_xframe ) ? 'warning' : 'pass';
			$frame_message = $frame_status === 'pass' ? __( 'Clickjacking protection uses a valid X-Frame-Options value or CSP frame-ancestors directive.', 'hard-guard-security' ) : __( 'CSP frame-ancestors is valid, but X-Frame-Options also contains an invalid or obsolete value.', 'hard-guard-security' );
		} elseif ( ! empty( $xframe_values ) ) {
			$frame_status = 'fail';
			$frame_message = __( 'X-Frame-Options is present, but only DENY or SAMEORIGIN are valid modern values. No CSP frame-ancestors fallback was found.', 'hard-guard-security' );
		} else {
			$frame_status = 'fail';
			$frame_message = __( 'Neither a valid X-Frame-Options value nor CSP frame-ancestors was found.', 'hard-guard-security' );
		}
		$checks[] = array( 'name' => __( 'Frame protection', 'hard-guard-security' ), 'status' => $frame_status, 'value' => $xframe ?: ( $frame_ancestors ? 'CSP frame-ancestors' : '' ), 'message' => $frame_message );

		$csp_report_values = $get_values( 'content-security-policy-report-only' );
		$limited_directives = array( 'upgrade-insecure-requests', 'block-all-mixed-content', 'report-uri', 'report-to' );
		$fetch_restriction_directives = array( 'default-src', 'script-src', 'script-src-elem', 'script-src-attr', 'style-src', 'style-src-elem', 'style-src-attr', 'img-src', 'connect-src', 'font-src', 'media-src', 'object-src', 'frame-src', 'child-src', 'worker-src', 'manifest-src' );
		$has_fetch_restriction = false;
		foreach ( $fetch_restriction_directives as $directive ) {
			if ( array_key_exists( $directive, $csp_map ) ) {
				$has_fetch_restriction = true;
				break;
			}
		}
		$only_limited = ! empty( $csp_map );
		foreach ( array_keys( $csp_map ) as $directive ) {
			if ( ! in_array( $directive, $limited_directives, true ) ) {
				$only_limited = false;
				break;
			}
		}
		if ( empty( $csp_values ) && empty( $csp_report_values ) ) {
			$csp_status = 'optional';
			$csp_value = '';
			$csp_message = __( 'No content-restricting CSP was found. A full CSP is optional and should be deployed carefully, preferably in report-only mode first.', 'hard-guard-security' );
		} elseif ( empty( $csp_values ) ) {
			$csp_status = 'limited';
			$csp_value = 'Report-Only: ' . $display( $csp_report_values );
			$csp_message = __( 'A Content-Security-Policy-Report-Only header is present, but it does not enforce restrictions. Review reports before enabling an enforcing policy.', 'hard-guard-security' );
		} elseif ( $only_limited && isset( $csp_map['upgrade-insecure-requests'] ) ) {
			$csp_status = 'limited';
			$csp_value = $csp;
			$csp_message = __( 'Only the upgrade-insecure-requests CSP directive was detected. It upgrades HTTP resources but is not a full CSP and does not restrict allowed script, style, image, or connection sources.', 'hard-guard-security' );
		} elseif ( $has_fetch_restriction ) {
			$csp_status = 'pass';
			$csp_value = $csp;
			$csp_message = __( 'An enforcing CSP with content-restriction directives is present. Review its source lists and compatibility; the scanner cannot prove that the policy is complete.', 'hard-guard-security' );
		} else {
			$csp_status = 'limited';
			$csp_value = $csp;
			$csp_message = __( 'A CSP header is present, but no recognized content-restriction directive was found. It may provide only limited protection.', 'hard-guard-security' );
		}
		$checks[] = array( 'name' => 'Content-Security-Policy', 'status' => $csp_status, 'value' => $csp_value, 'message' => $csp_message );

		$permissions_values = $get_values( 'permissions-policy' );
		$permissions = $display( $permissions_values );
		$permissions_rules = array();
		$permissions_invalid = false;
		$permissions_duplicate = false;
		$permissions_sensitive_wildcard = false;
		$sensitive_features = array( 'camera', 'microphone', 'geolocation', 'payment', 'display-capture' );
		foreach ( $permissions_values as $value ) {
			$parts = preg_split( '/\s*,\s*/', trim( $value ) );
			if ( ! is_array( $parts ) ) {
				$permissions_invalid = true;
				continue;
			}
			foreach ( $parts as $part ) {
				if ( '' === $part ) {
					continue;
				}
				if ( ! preg_match( '/^([a-z][a-z0-9-]*)\s*=\s*(\*|\([^)]*\))$/i', $part, $matches ) ) {
					$permissions_invalid = true;
					continue;
				}
				$feature = strtolower( $matches[1] );
				$allowlist = trim( $matches[2] );
				if ( isset( $permissions_rules[ $feature ] ) ) {
					$permissions_duplicate = true;
				}
				$permissions_rules[ $feature ] = $allowlist;
				if ( '*' === $allowlist && in_array( $feature, $sensitive_features, true ) ) {
					$permissions_sensitive_wildcard = true;
				}
			}
		}
		if ( '' === $permissions ) {
			$permissions_status = 'optional';
			$permissions_message = __( 'Permissions-Policy is not set. It is optional and should be configured only when the site’s camera, microphone, location, and payment requirements are known.', 'hard-guard-security' );
		} elseif ( $permissions_invalid || empty( $permissions_rules ) || $permissions_duplicate ) {
			$permissions_status = 'warning';
			$permissions_message = __( 'Permissions-Policy is present, but it contains invalid, duplicated, or unrecognized feature rules. Expected syntax includes camera=(), microphone=(self), or payment=*.', 'hard-guard-security' );
		} elseif ( $permissions_sensitive_wildcard ) {
			$permissions_status = 'limited';
			$permissions_message = __( 'Permissions-Policy is syntactically valid, but at least one sensitive feature is allowed for every origin with *. Restrict it to self, selected origins, or disable it when possible.', 'hard-guard-security' );
		} else {
			$permissions_status = 'pass';
			$permissions_message = __( 'Permissions-Policy is syntactically valid and does not broadly allow sensitive features for every origin. Omitted features continue to use browser defaults.', 'hard-guard-security' );
		}
		$checks[] = array(
			'name' => 'Permissions-Policy',
			'status' => $permissions_status,
			'value' => $permissions,
			'message' => $permissions_message,
		);

		$powered_values = $get_values( 'x-powered-by' );
		$powered = $display( $powered_values );
		$checks[] = array(
			'name' => 'X-Powered-By disclosure',
			'status' => '' === $powered ? 'pass' : 'warning',
			'value' => $powered,
			'message' => '' === $powered ? __( 'No X-Powered-By disclosure was detected.', 'hard-guard-security' ) : __( 'The response discloses a framework or PHP version through X-Powered-By.', 'hard-guard-security' ),
		);

		$xss_values = $get_values( 'x-xss-protection' );
		$xss = $display( $xss_values );
		$xss_safe = empty( $xss_values );
		if ( ! empty( $xss_values ) ) {
			$xss_safe = true;
			foreach ( $xss_values as $value ) {
				if ( '0' !== trim( $value ) ) {
					$xss_safe = false;
					break;
				}
			}
		}
		$checks[] = array(
			'name' => __( 'Legacy X-XSS-Protection', 'hard-guard-security' ),
			'status' => $xss_safe ? 'pass' : 'warning',
			'value' => $xss,
			'message' => $xss_safe ? __( 'The deprecated browser XSS filter is absent or explicitly disabled.', 'hard-guard-security' ) : __( 'A non-zero or conflicting X-XSS-Protection value is enabled. The legacy browser filter is deprecated; use a carefully designed CSP and correct output escaping instead.', 'hard-guard-security' ),
		);
		return $checks;
	}

	/** @return array<string,mixed> */
	public static function redirect_diagnostic(): array {
		$url = set_url_scheme( home_url( '/' ), 'http' );
		$response = wp_safe_remote_get(
			$url,
			array(
				'timeout'     => 10,
				'redirection' => 0,
				'sslverify'   => false,
				'headers'     => array( 'Cache-Control' => 'no-cache' ),
				'user-agent'  => 'Hard Guard Security/' . WPGUARD_VERSION . ' redirect diagnostic; ' . home_url( '/' ),
			)
		);
		if ( is_wp_error( $response ) ) {
			return array( 'status' => 'unavailable', 'fatal' => false, 'url' => $url, 'message' => $response->get_error_message() );
		}
		$code = (int) wp_remote_retrieve_response_code( $response );
		$location = (string) wp_remote_retrieve_header( $response, 'location' );
		$location_scheme = strtolower( (string) wp_parse_url( $location, PHP_URL_SCHEME ) );
		$direct = in_array( $code, array( 301, 302, 307, 308 ), true ) && 'https' === $location_scheme;
		if ( ! $direct ) {
			return array(
				'status'   => 'fail',
				'fatal'    => $code >= 500,
				'url'      => $url,
				'code'     => $code,
				'location' => $location,
				'message'  => __( 'The HTTP request did not return a direct redirect to HTTPS.', 'hard-guard-security' ),
			);
		}

		$https_url = set_url_scheme( home_url( '/' ), 'https' );
		$final = wp_safe_remote_get(
			$https_url,
			array(
				'timeout'     => 12,
				'redirection' => 4,
				'sslverify'   => true,
				'headers'     => array( 'Cache-Control' => 'no-cache' ),
				'user-agent'  => 'Hard Guard Security/' . WPGUARD_VERSION . ' redirect loop diagnostic; ' . home_url( '/' ),
			)
		);
		if ( is_wp_error( $final ) ) {
			$message = $final->get_error_message();
			$loop = false !== stripos( $message, 'redirect' );
			return array(
				'status'   => 'fail',
				'fatal'    => $loop,
				'url'      => $url,
				'code'     => $code,
				'location' => $location,
				'message'  => $loop ? __( 'HTTP redirects to HTTPS, but the HTTPS verification detected a possible redirect loop.', 'hard-guard-security' ) : $message,
			);
		}
		$final_code = (int) wp_remote_retrieve_response_code( $final );
		$healthy = $final_code >= 200 && $final_code < 500;
		return array(
			'status'     => $healthy ? 'pass' : 'fail',
			'fatal'      => $final_code >= 500,
			'url'        => $url,
			'code'       => $code,
			'location'   => $location,
			'final_code' => $final_code,
			'message'    => $healthy ? __( 'HTTP redirects directly to HTTPS and the HTTPS page responds without a redirect loop.', 'hard-guard-security' ) : __( 'HTTP redirects to HTTPS, but the HTTPS page returned a server error.', 'hard-guard-security' ),
		);
	}

	/** @param mixed $response @return array<string,array<int,string>> */
	private static function response_headers( $response ): array {
		$raw = wp_remote_retrieve_headers( $response );
		$result = array();
		if ( is_object( $raw ) && method_exists( $raw, 'getAll' ) ) {
			$source = $raw->getAll();
		} elseif ( $raw instanceof Traversable ) {
			$source = iterator_to_array( $raw );
		} else {
			$source = is_object( $raw ) ? (array) $raw : ( is_array( $raw ) ? $raw : array() );
		}
		$source = is_array( $source ) ? $source : array();
		foreach ( $source as $name => $value ) {
			$name = strtolower( trim( (string) $name ) );
			if ( '' === $name || 0 === strpos( $name, "\0" ) ) {
				continue;
			}
			$values = is_array( $value ) ? $value : array( $value );
			$result[ $name ] = array_values( array_map( 'strval', $values ) );
		}
		// Core retrieval remains the reliable fallback for the headers we evaluate.
		foreach ( array( 'strict-transport-security', 'x-content-type-options', 'referrer-policy', 'x-frame-options', 'content-security-policy', 'content-security-policy-report-only', 'permissions-policy', 'x-powered-by', 'x-xss-protection', 'server' ) as $name ) {
			$value = wp_remote_retrieve_header( $response, $name );
			if ( '' !== (string) $value ) {
				$result[ $name ] = is_array( $value ) ? array_map( 'strval', $value ) : array( (string) $value );
			}
		}
		ksort( $result );
		return $result;
	}

	/**
	 * @param array<int,array<string,string>> $findings
	 */
	private static function collect_value( string $value, string $location, string $source, array &$findings, int &$total_occurrences, int &$normal_links ): void {
		$extracted = self::extract_mixed_resources( $value );
		$normal_links += (int) $extracted['normal_links'];
		foreach ( $extracted['resources'] as $resource ) {
			++$total_occurrences;
			if ( count( $findings ) >= self::MAX_FINDINGS ) {
				continue;
			}
			$url = (string) $resource['url'];
			$resource_host = strtolower( (string) wp_parse_url( $url, PHP_URL_HOST ) );
			$home_host = strtolower( (string) wp_parse_url( home_url( '/' ), PHP_URL_HOST ) );
			$findings[] = array(
				'location' => self::short_text( $location, 180 ),
				'source'   => self::short_text( $source, 100 ),
				'type'     => (string) $resource['type'],
				'url'      => self::short_text( $url, 500 ),
				'scope'    => '' !== $resource_host && $resource_host === $home_host ? 'local' : 'external',
			);
		}
	}

	/** @param array<int,array<string,string>> $findings @param array<int,string> $errors @param array<string,mixed> $extra @return array<string,mixed> */
	private static function mixed_result_payload( string $mode, array $findings, int $total_occurrences, int $normal_links, int $items_scanned, bool $truncated, array $errors, float $started, array $extra = array() ): array {
		$unique = array();
		$local = 0;
		$external = 0;
		foreach ( $findings as $finding ) {
			$unique[ (string) $finding['url'] ] = true;
			if ( 'local' === (string) $finding['scope'] ) {
				++$local;
			} else {
				++$external;
			}
		}
		return array_merge(
			array(
				'status'      => $total_occurrences > 0 ? 'warning' : 'good',
				'mode'        => $mode,
				'checked_at'  => gmdate( 'Y-m-d H:i:s' ),
				'duration_ms' => (int) round( ( microtime( true ) - $started ) * 1000 ),
				'summary'     => array(
					'potential_resources' => $total_occurrences,
					'unique_urls'          => count( $unique ),
					'local_findings'       => $local,
					'external_findings'    => $external,
					'normal_http_links'    => $normal_links,
					'items_scanned'        => $items_scanned,
					'displayed_findings'   => count( $findings ),
				),
				'findings'    => $findings,
				'truncated'   => $truncated || $total_occurrences > count( $findings ),
				'errors'      => array_slice( $errors, 0, 50 ),
			),
			$extra
		);
	}

	/** @return array<int,string> */
	private static function discover_internal_links( string $html, string $base_url, string $home_host ): array {
		$hrefs = array();
		if ( class_exists( 'DOMDocument' ) ) {
			$previous = libxml_use_internal_errors( true );
			$dom = new DOMDocument();
			@$dom->loadHTML( $html, LIBXML_NOWARNING | LIBXML_NOERROR | LIBXML_NONET );
			foreach ( $dom->getElementsByTagName( 'a' ) as $anchor ) {
				$hrefs[] = (string) $anchor->getAttribute( 'href' );
			}
			libxml_clear_errors();
			libxml_use_internal_errors( $previous );
		} elseif ( preg_match_all( '~<a\b[^>]*\bhref\s*=\s*(["\'])(.*?)\1~is', $html, $matches ) ) {
			$hrefs = $matches[2];
		}

		$links = array();
		foreach ( $hrefs as $href ) {
			$href = html_entity_decode( trim( (string) $href ), ENT_QUOTES | ENT_HTML5, 'UTF-8' );
			if ( '' === $href || '#' === $href[0] || preg_match( '~^(?:mailto|tel|javascript|data):~i', $href ) ) {
				continue;
			}
			$url = self::absolute_url( $href, $base_url );
			$host = strtolower( (string) wp_parse_url( $url, PHP_URL_HOST ) );
			$scheme = strtolower( (string) wp_parse_url( $url, PHP_URL_SCHEME ) );
			$path = (string) wp_parse_url( $url, PHP_URL_PATH );
			if ( $host !== $home_host || ! in_array( $scheme, array( 'http', 'https' ), true ) ) {
				continue;
			}
			if ( preg_match( '~/(?:wp-admin|wp-login\.php)(?:/|$)~i', $path ) || preg_match( '~\.(?:jpg|jpeg|png|gif|webp|svg|css|js|pdf|zip|gz|mp4|mp3|woff2?|ttf|ico)$~i', $path ) ) {
				continue;
			}
			$links[] = set_url_scheme( strtok( $url, '#' ), 'https' );
		}
		return array_values( array_unique( $links ) );
	}

	private static function absolute_url( string $href, string $base ): string {
		if ( preg_match( '~^https?://~i', $href ) ) {
			return $href;
		}
		$base_parts = wp_parse_url( $base );
		if ( ! is_array( $base_parts ) || empty( $base_parts['host'] ) ) {
			return '';
		}
		$scheme = isset( $base_parts['scheme'] ) ? (string) $base_parts['scheme'] : 'https';
		$authority = (string) $base_parts['host'] . ( isset( $base_parts['port'] ) ? ':' . (int) $base_parts['port'] : '' );
		if ( 0 === strpos( $href, '//' ) ) {
			return $scheme . ':' . $href;
		}
		if ( 0 === strpos( $href, '/' ) ) {
			return $scheme . '://' . $authority . $href;
		}
		$base_path = isset( $base_parts['path'] ) ? (string) $base_parts['path'] : '/';
		$directory = preg_replace( '~/[^/]*$~', '/', $base_path );
		$path = (string) $directory . $href;
		$segments = array();
		foreach ( explode( '/', $path ) as $segment ) {
			if ( '' === $segment || '.' === $segment ) {
				continue;
			}
			if ( '..' === $segment ) {
				array_pop( $segments );
			} else {
				$segments[] = $segment;
			}
		}
		return $scheme . '://' . $authority . '/' . implode( '/', $segments );
	}

	private static function normal_url_key( string $url ): string {
		$parts = wp_parse_url( $url );
		if ( ! is_array( $parts ) ) {
			return strtolower( $url );
		}
		$path = isset( $parts['path'] ) && '' !== $parts['path'] ? rtrim( (string) $parts['path'], '/' ) : '/';
		$query = isset( $parts['query'] ) ? '?' . (string) $parts['query'] : '';
		return strtolower( (string) ( $parts['host'] ?? '' ) . $path . $query );
	}

	private static function clean_url( string $url ): string {
		return html_entity_decode( rtrim( trim( $url ), "\\\"'.,;" ), ENT_QUOTES | ENT_HTML5, 'UTF-8' );
	}

	private static function short_text( string $value, int $length ): string {
		$value = trim( preg_replace( '/\s+/', ' ', $value ) ?? $value );
		if ( function_exists( 'mb_strlen' ) && mb_strlen( $value ) > $length ) {
			return mb_substr( $value, 0, $length - 1 ) . '…';
		}
		return strlen( $value ) > $length ? substr( $value, 0, $length - 3 ) . '...' : $value;
	}
}
