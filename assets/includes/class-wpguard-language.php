<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Translation helpers for Hard Guard Security.
 *
 * The administration interface follows the locale selected by WordPress for the
 * current user/request. WordPress.org language packs are loaded by WordPress' native
 * just-in-time translation system; the plugin does not ship or override catalogs.
 *
 * This class only provides temporary locale switching for email generation and
 * compatibility helpers for language-dependent text stored by older releases.
 */
final class WPGUARD_Language {
	/** @var array<string,array<string,mixed>> */
	private static array $catalogs = array();

	/** @var array<string,mixed>|null */
	private static ?array $stored_text_index = null;

	/**
	 * Run a callback using the WordPress site locale for administrative emails.
	 *
	 * @param callable $callback Callback to execute.
	 * @return mixed
	 */
	public static function with_notification_locale( callable $callback ) {
		$locale = function_exists( 'get_locale' ) ? (string) get_locale() : '';
		return self::with_locale( $locale, $callback );
	}

	/**
	 * Run a callback using the preferred WordPress locale of a specific user.
	 *
	 * @param int      $user_id  WordPress user ID.
	 * @param callable $callback Callback to execute.
	 * @return mixed
	 */
	public static function with_user_locale( int $user_id, callable $callback ) {
		$switched = false;
		if ( $user_id > 0 && function_exists( 'switch_to_user_locale' ) ) {
			$switched = (bool) switch_to_user_locale( $user_id );
		} elseif ( $user_id > 0 && function_exists( 'get_user_locale' ) && function_exists( 'switch_to_locale' ) ) {
			$switched = (bool) switch_to_locale( (string) get_user_locale( $user_id ) );
		}

		try {
			return $callback();
		} finally {
			if ( $switched && function_exists( 'restore_previous_locale' ) ) {
				restore_previous_locale();
			}
		}
	}

	/**
	 * Run a callback under a specific installed WordPress locale when possible.
	 *
	 * @param callable $callback Callback to execute.
	 * @return mixed
	 */
	private static function with_locale( string $locale, callable $callback ) {
		$switched = false;
		if ( '' !== $locale && function_exists( 'switch_to_locale' ) ) {
			$switched = (bool) switch_to_locale( $locale );
		}

		try {
			return $callback();
		} finally {
			if ( $switched && function_exists( 'restore_previous_locale' ) ) {
				restore_previous_locale();
			}
		}
	}

	/**
	 * Translate a stored language-dependent label or explanation into the
	 * current WordPress locale. Older releases could save already translated
	 * scan text, so installed language-pack catalogs are also used to recover
	 * the canonical English source before rendering it.
	 *
	 * @param array<int,string> $source_texts Canonical English scan strings.
	 */
	public static function translate_stored_text( string $text, array $source_texts ): string {
		$source = $text;

		foreach ( $source_texts as $candidate ) {
			if ( ! is_string( $candidate ) || '' === $candidate ) {
				continue;
			}
			if ( hash_equals( $candidate, $text ) ) {
				$source = $candidate;
				break;
			}

			foreach ( self::supported_locales() as $locale ) {
				$stored_translation = self::catalog_message( $locale, $candidate );
				if ( null !== $stored_translation && hash_equals( $stored_translation, $text ) ) {
					$source = $candidate;
					break 2;
				}
			}
		}

		$locale = self::effective_locale();
		if ( 'en_US' === $locale ) {
			return $source;
		}
		if ( ! in_array( $locale, self::supported_locales(), true ) ) {
			return $source;
		}

		$translated = self::catalog_message( $locale, $source );
		return null === $translated ? $source : $translated;
	}

	/**
	 * Normalize a message that may already have been translated by a previous
	 * request back to its canonical English gettext source.
	 *
	 * Audit Log records must not permanently inherit the interface language of
	 * the administrator who triggered an event. Unknown external error messages
	 * are returned unchanged.
	 */
	public static function normalize_stored_catalog_text( string $text ): string {
		$resolved = self::resolve_stored_catalog_text( $text );
		if ( null === $resolved ) {
			return $text;
		}

		return self::render_resolved_catalog_text( $resolved, 'en_US', $text );
	}

	/**
	 * Translate a previously stored gettext message into the currently selected
	 * Hard Guard Security interface language.
	 *
	 * This handles both exact strings and sprintf-style messages saved by older
	 * releases in Polish, German, Spanish, French or Italian.
	 */
	public static function translate_stored_catalog_text( string $text ): string {
		$resolved = self::resolve_stored_catalog_text( $text );
		if ( null === $resolved ) {
			return $text;
		}

		return self::render_resolved_catalog_text( $resolved, self::effective_locale(), $text );
	}

	/**
	 * Resolve an English gettext source and any sprintf arguments from text that
	 * may be English or one of the installed WordPress.org translations.
	 *
	 * @return array{source:string,args:array<int,string>}|null
	 */
	private static function resolve_stored_catalog_text( string $text ): ?array {
		$index = self::stored_text_index();
		if ( isset( $index['exact'][ $text ] ) && is_string( $index['exact'][ $text ] ) ) {
			return array( 'source' => $index['exact'][ $text ], 'args' => array() );
		}

		foreach ( $index['patterns'] as $pattern ) {
			if ( ! is_array( $pattern ) || empty( $pattern['regex'] ) || empty( $pattern['source'] ) || ! isset( $pattern['positions'] ) || ! is_array( $pattern['positions'] ) ) {
				continue;
			}

			$matches = array();
			$matched = preg_match( (string) $pattern['regex'], $text, $matches );
			if ( 1 !== $matched ) {
				continue;
			}

			$args = array();
			foreach ( $pattern['positions'] as $capture => $argument ) {
				$capture_index = (int) $capture + 1;
				$argument_index = max( 0, (int) $argument );
				$args[ $argument_index ] = isset( $matches[ $capture_index ] ) ? (string) $matches[ $capture_index ] : '';
			}
			if ( ! empty( $args ) ) {
				ksort( $args );
				$last = max( array_keys( $args ) );
				for ( $i = 0; $i <= $last; $i++ ) {
					if ( ! array_key_exists( $i, $args ) ) {
						$args[ $i ] = '';
					}
				}
				ksort( $args );
			}

			return array( 'source' => (string) $pattern['source'], 'args' => array_values( $args ) );
		}

		return null;
	}

	/**
	 * Build exact and sprintf-pattern reverse indexes for installed language-pack catalogs.
	 *
	 * @return array{exact:array<string,string>,patterns:array<int,array<string,mixed>>}
	 */
	private static function stored_text_index(): array {
		if ( null !== self::$stored_text_index ) {
			return self::$stored_text_index;
		}

		$sources = array();
		foreach ( self::supported_locales() as $locale ) {
			$catalog = self::catalog( $locale );
			if ( empty( $catalog['messages'] ) || ! is_array( $catalog['messages'] ) ) {
				continue;
			}
			foreach ( $catalog['messages'] as $source => $translation ) {
				if ( is_string( $source ) && '' !== $source && false === strpos( $source, "\x04" ) && is_string( $translation ) && '' !== $translation ) {
					$sources[ $source ] = true;
				}
			}
		}

		$exact = array();
		$patterns = array();
		$seen_patterns = array();
		foreach ( array_keys( $sources ) as $source ) {
			$variants = array( $source );
			foreach ( self::supported_locales() as $locale ) {
				$catalog = self::catalog( $locale );
				$value = isset( $catalog['messages'][ $source ] ) && is_string( $catalog['messages'][ $source ] ) ? $catalog['messages'][ $source ] : '';
				if ( '' !== $value ) {
					foreach ( explode( "\0", $value ) as $form ) {
						if ( '' !== $form ) {
							$variants[] = $form;
						}
					}
				}
			}

			foreach ( array_unique( $variants ) as $variant ) {
				if ( ! isset( $exact[ $variant ] ) ) {
					$exact[ $variant ] = $source;
				}

				$compiled = self::compile_printf_pattern( $variant );
				if ( null === $compiled ) {
					continue;
				}
				$key = $source . "\0" . $variant;
				if ( isset( $seen_patterns[ $key ] ) ) {
					continue;
				}
				$seen_patterns[ $key ] = true;
				$patterns[] = array(
					'source'      => $source,
					'regex'       => $compiled['regex'],
					'positions'   => $compiled['positions'],
					'specificity' => $compiled['specificity'],
				);
			}
		}

		usort(
			$patterns,
			static function ( array $left, array $right ): int {
				return (int) ( $right['specificity'] ?? 0 ) <=> (int) ( $left['specificity'] ?? 0 );
			}
		);

		self::$stored_text_index = array( 'exact' => $exact, 'patterns' => $patterns );
		return self::$stored_text_index;
	}

	/**
	 * Convert a printf format into a conservative regular expression and retain
	 * the mapping between capture groups and printf argument positions.
	 *
	 * @return array{regex:string,positions:array<int,int>,specificity:int}|null
	 */
	private static function compile_printf_pattern( string $format ): ?array {
		$token_pattern = '/%%|%(?:([1-9][0-9]*)\$)?[-+0-9\'\.]*[bcdeEfFgGosuxX]/';
		$count = preg_match_all( $token_pattern, $format, $tokens, PREG_OFFSET_CAPTURE );
		if ( false === $count || 0 === $count ) {
			return null;
		}

		$regex = '';
		$positions = array();
		$offset = 0;
		$sequential = 0;
		$capture = 0;
		$literal_length = 0;
		foreach ( $tokens[0] as $index => $token_data ) {
			$token = (string) $token_data[0];
			$token_offset = (int) $token_data[1];
			$literal = substr( $format, $offset, $token_offset - $offset );
			$literal_length += strlen( trim( $literal ) );
			$regex .= preg_quote( $literal, '~' );

			if ( '%%' === $token ) {
				$regex .= '%';
			} else {
				$position = isset( $tokens[1][ $index ][0] ) && '' !== (string) $tokens[1][ $index ][0]
					? max( 0, (int) $tokens[1][ $index ][0] - 1 )
					: $sequential++;
				$regex .= '(.*?)';
				$positions[ $capture++ ] = $position;
			}

			$offset = $token_offset + strlen( $token );
		}

		$tail = substr( $format, $offset );
		$literal_length += strlen( trim( $tail ) );
		$regex .= preg_quote( $tail, '~' );
		if ( empty( $positions ) || $literal_length < 4 ) {
			return null;
		}

		return array( 'regex' => '~^' . $regex . '$~us', 'positions' => $positions, 'specificity' => $literal_length );
	}

	/**
	 * Render a resolved catalog source in the requested locale.
	 *
	 * @param array{source:string,args:array<int,string>} $resolved
	 */
	private static function render_resolved_catalog_text( array $resolved, string $locale, string $fallback ): string {
		$source = (string) $resolved['source'];
		$format = 'en_US' === $locale ? $source : self::catalog_message( $locale, $source );
		if ( null === $format || '' === $format ) {
			$format = $source;
		}

		$args = isset( $resolved['args'] ) && is_array( $resolved['args'] ) ? $resolved['args'] : array();
		if ( empty( $args ) ) {
			return $format;
		}

		try {
			$rendered = vsprintf( $format, $args );
		} catch ( Throwable $error ) {
			return $fallback;
		}

		return false === $rendered ? $fallback : $rendered;
	}

	/**
	 * Resolve the locale selected by WordPress for the current request/user.
	 */
	private static function effective_locale(): string {
		if ( function_exists( 'determine_locale' ) ) {
			return self::normalize_locale( (string) determine_locale() );
		}
		if ( function_exists( 'get_user_locale' ) ) {
			return self::normalize_locale( (string) get_user_locale() );
		}
		if ( function_exists( 'get_locale' ) ) {
			return self::normalize_locale( (string) get_locale() );
		}
		return 'en_US';
	}

	/**
	 * Map regional variants to a supported Hard Guard Security locale.
	 */
	private static function normalize_locale( string $locale ): string {
		$locale = str_replace( '-', '_', trim( $locale ) );
		$prefix = strtolower( substr( $locale, 0, 2 ) );
		$map = array(
			'en' => 'en_US',
			'pl' => 'pl_PL',
			'de' => 'de_DE',
			'es' => 'es_ES',
			'fr' => 'fr_FR',
			'it' => 'it_IT',
		);
		return $map[ $prefix ] ?? $locale;
	}

	/**
	 * @return array<int,string>
	 */
	private static function supported_locales(): array {
		return array( 'pl_PL', 'de_DE', 'es_ES', 'fr_FR', 'it_IT' );
	}

	/**
	 * Read one translation from the selected runtime catalog.
	 */
	private static function catalog_message( string $locale, string $key ): ?string {
		$catalog = self::catalog( $locale );
		if ( ! isset( $catalog['messages'] ) || ! is_array( $catalog['messages'] ) || ! array_key_exists( $key, $catalog['messages'] ) ) {
			return null;
		}

		$value = $catalog['messages'][ $key ];
		if ( ! is_string( $value ) || '' === $value ) {
			return null;
		}
		return false === strpos( $value, "\0" ) ? $value : explode( "\0", $value )[0];
	}

	/**
	 * Load and cache an installed WordPress.org language-pack catalog.
	 *
	 * Compiled translations are intentionally not bundled with the plugin package.
	 * WordPress.org language packs remain the source of translated runtime catalogs.
	 *
	 * @return array<string,mixed>
	 */
	private static function catalog( string $locale ): array {
		if ( isset( self::$catalogs[ $locale ] ) ) {
			return self::$catalogs[ $locale ];
		}
		if ( ! in_array( $locale, self::supported_locales(), true ) || ! defined( 'WP_LANG_DIR' ) ) {
			return array();
		}

		$catalog = self::catalog_from_base(
			trailingslashit( WP_LANG_DIR ) . 'plugins/hard-guard-security-' . $locale
		);

		self::$catalogs[ $locale ] = $catalog;
		return self::$catalogs[ $locale ];
	}

	/**
	 * Load one .l10n.php or .mo catalog from a base path without the extension.
	 *
	 * @return array<string,mixed>
	 */
	private static function catalog_from_base( string $base ): array {
		$php_file = $base . '.l10n.php';
		if ( is_readable( $php_file ) ) {
			$data = include $php_file;
			return is_array( $data ) ? $data : array();
		}

		$mo_file = $base . '.mo';
		if ( ! is_readable( $mo_file ) ) {
			return array();
		}

		if ( ! class_exists( 'MO' ) ) {
			$mo_library = WPGUARD_Filesystem::includes_path( 'pomo/mo.php' );
			if ( is_readable( $mo_library ) ) {
				require_once $mo_library;
			}
		}
		if ( ! class_exists( 'MO' ) ) {
			return array();
		}

		$mo = new MO();
		if ( ! $mo->import_from_file( $mo_file ) ) {
			return array();
		}

		$messages = array();
		foreach ( $mo->entries as $entry ) {
			if ( ! is_object( $entry ) || empty( $entry->singular ) || empty( $entry->translations ) || ! is_array( $entry->translations ) ) {
				continue;
			}
			$key = ! empty( $entry->context ) ? (string) $entry->context . "\x04" . (string) $entry->singular : (string) $entry->singular;
			$messages[ $key ] = implode( "\0", array_map( 'strval', $entry->translations ) );
		}

		return array( 'messages' => $messages );
	}

}
