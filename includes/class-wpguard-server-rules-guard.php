<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Protects Hard Guard-managed .htaccess blocks and performs a lightweight
 * daily scan for hostile .htaccess directives.
 */
final class WPGUARD_Server_Rules_Guard {
	private const DAILY_HOOK = 'wpguard_daily_server_rules_check';
	private const UPLOAD_MARKER = 'Hard Guard Security Upload Shield';
	private const STATUS_OPTION = 'wpguard_server_rules_guard_status';
	private const FINDINGS_OPTION = 'wpguard_suspicious_htaccess_known';
	private const CURRENT_FINDINGS_OPTION = 'wpguard_suspicious_htaccess_findings';
	private const MAX_HTACCESS_BYTES = 65536;
	private const MAX_DIRECTORIES = 20000;

	public static function hooks(): void {
		add_action( self::DAILY_HOOK, array( self::class, 'daily_check' ) );
	}

	/** @param array<string,mixed>|null $settings */
	public static function sync_schedule( ?array $settings = null ): void {
		$settings = is_array( $settings ) ? $settings : WPGUARD_Settings::get_all();
		if ( ! self::enabled( $settings ) ) {
			wp_clear_scheduled_hook( self::DAILY_HOOK );
			return;
		}
		if ( ! wp_next_scheduled( self::DAILY_HOOK ) ) {
			wp_schedule_event( time() + DAY_IN_SECONDS, 'daily', self::DAILY_HOOK );
		}
	}

	public static function clear_schedule(): void {
		wp_clear_scheduled_hook( self::DAILY_HOOK );
	}

	/**
	 * Apply immediate configuration changes. The recurring integrity and
	 * suspicious-.htaccess checks still run at most once every 24 hours.
	 *
	 * @param array<string,mixed> $settings
	 * @return array<string,mixed>
	 */
	public static function apply_settings( array $settings, bool $verify = true ): array {
		self::sync_schedule( $settings );
		$server = WPGUARD_System_Tweaks::server();
		$result = array(
			'state'   => 'disabled',
			'message' => __( 'Server Rules Protection is disabled.', 'hard-guard-security' ),
			'details' => '',
		);

		if ( ! empty( $settings['upload_directory_shield'] ) ) {
			if ( $server['automatic'] ) {
				$result = self::apply_upload_shield( $verify );
			} else {
				$result = array(
					'state'   => 'manual',
					'message' => __( 'Upload Directory Shield uses .htaccess and cannot be installed automatically on this server.', 'hard-guard-security' ),
					'details' => (string) $server['label'],
				);
			}
		} else {
			self::remove_upload_shield();
		}

		self::store_status(
			array(
				'shield_state'   => (string) $result['state'],
				'shield_message' => (string) $result['message'],
				'shield_details' => (string) $result['details'],
				'shield_checked_at' => current_time( 'mysql', true ),
			)
		);
		return $result;
	}

	/** Run the automatic once-per-24-hours protection check. */
	public static function daily_check(): void {
		$settings = WPGUARD_Settings::get_all();
		if ( ! self::enabled( $settings ) ) {
			self::clear_schedule();
			return;
		}

		$status = array(
			'last_check_at' => current_time( 'mysql', true ),
			'integrity_state' => 'disabled',
			'integrity_message' => __( 'Server Rules Integrity is disabled.', 'hard-guard-security' ),
		);

		if ( ! empty( $settings['server_rules_integrity_autoheal'] ) ) {
			$integrity = self::check_integrity( $settings, true );
			$status['integrity_state'] = (string) $integrity['state'];
			$status['integrity_message'] = (string) $integrity['message'];
		}

		if ( ! empty( $settings['suspicious_htaccess_scanner'] ) ) {
			$scan = self::scan_suspicious_htaccess();
			$status['htaccess_scan_at'] = (string) $scan['checked_at'];
			$status['htaccess_scan_count'] = (int) $scan['count'];
			$status['htaccess_scan_files'] = (int) $scan['files_checked'];
			$status['htaccess_scan_truncated'] = ! empty( $scan['truncated'] ) ? 1 : 0;
		}

		self::store_status( $status );
	}

	/**
	 * Verify only Hard Guard-managed blocks. Foreign .htaccess content is never
	 * compared, replaced, or removed.
	 *
	 * @param array<string,mixed> $settings
	 * @return array{state:string,message:string}
	 */
	public static function check_integrity( array $settings, bool $auto_heal = true ): array {
		$server = WPGUARD_System_Tweaks::server();
		if ( ! $server['automatic'] ) {
			return array( 'state' => 'manual', 'message' => __( 'Automatic .htaccess integrity monitoring is unavailable on this server.', 'hard-guard-security' ) );
		}

		$violations = array();
		if ( WPGUARD_System_Tweaks::has_server_rules( $settings ) ) {
			$home_root = WPGUARD_Filesystem::home_root_dir();
			if ( '' === $home_root ) {
				$violations['root'] = 'unresolved';
			} else {
				$root_check = self::managed_block_matches(
					trailingslashit( $home_root ) . '.htaccess',
					WPGUARD_System_Tweaks::marker(),
					WPGUARD_System_Tweaks::apache_rules( $settings )
				);
				if ( ! $root_check['matches'] ) {
					$violations['root'] = $root_check['reason'];
				}
			}
		}

		if ( ! empty( $settings['upload_directory_shield'] ) ) {
			$upload_path = self::upload_htaccess_path();
			if ( '' === $upload_path ) {
				$violations['uploads'] = 'unresolved';
			} else {
				$upload_check = self::managed_block_matches( $upload_path, self::UPLOAD_MARKER, self::upload_shield_rules() );
				if ( ! $upload_check['matches'] ) {
					$violations['uploads'] = $upload_check['reason'];
				}
			}
		}

		if ( empty( $violations ) ) {
			return array( 'state' => 'intact', 'message' => __( 'Hard Guard managed server rules are intact.', 'hard-guard-security' ) );
		}

		WPGUARD_Logger::log_event(
			'server_rules_integrity_violation',
			array(
				'message'  => __( 'Hard Guard managed server rules were modified or removed outside Hard Guard Security.', 'hard-guard-security' ),
				'severity' => 'critical',
				'result'   => 'failed',
				'context'  => array( 'violations' => $violations ),
				'notify'   => true,
			)
		);

		if ( ! $auto_heal ) {
			return array( 'state' => 'modified', 'message' => __( 'Hard Guard managed server rules were modified. Automatic repair was not requested.', 'hard-guard-security' ) );
		}

		/* Auto-heal is deliberately fail-closed when a safety probe cannot run. */
		$probe = WPGUARD_System_Tweaks::safety_probe();
		if ( 'ok' !== (string) $probe['state'] ) {
			WPGUARD_Logger::log_event(
				'server_rules_auto_heal_failed',
				array(
					'message'  => __( 'Automatic server-rule repair was skipped because the loopback safety check was unavailable or the site was already returning a server error.', 'hard-guard-security' ),
					'severity' => 'critical',
					'result'   => 'failed',
					'context'  => array( 'probe' => (string) $probe['state'], 'details' => (string) $probe['details'] ),
					'notify'   => true,
				)
			);
			return array( 'state' => 'repair_skipped', 'message' => __( 'Managed rules were modified, but automatic repair was skipped because the safety check could not be completed.', 'hard-guard-security' ) );
		}

		$repaired = array();
		$failed = array();
		if ( isset( $violations['root'] ) ) {
			$result = WPGUARD_System_Tweaks::apply( $settings, true, true );
			if ( in_array( (string) $result['state'], array( 'active', 'partial' ), true ) ) {
				$repaired[] = 'root';
			} else {
				$failed['root'] = (string) $result['state'];
			}
		}
		if ( isset( $violations['uploads'] ) ) {
			$result = self::apply_upload_shield( true, true );
			if ( 'active' === (string) $result['state'] ) {
				$repaired[] = 'uploads';
			} else {
				$failed['uploads'] = (string) $result['state'];
			}
		}

		if ( empty( $failed ) ) {
			WPGUARD_Logger::log_event(
				'server_rules_auto_healed',
				array(
					'message'  => __( 'Hard Guard automatically restored its managed server rules after an integrity violation.', 'hard-guard-security' ),
					'severity' => 'high',
					'result'   => 'success',
					'context'  => array( 'repaired' => $repaired ),
					'notify'   => true,
				)
			);
			return array( 'state' => 'healed', 'message' => __( 'Modified Hard Guard server rules were restored automatically and passed the safety check.', 'hard-guard-security' ) );
		}

		WPGUARD_Logger::log_event(
			'server_rules_auto_heal_failed',
			array(
				'message'  => __( 'Hard Guard detected modified server rules but could not restore every managed block safely.', 'hard-guard-security' ),
				'severity' => 'critical',
				'result'   => 'failed',
				'context'  => array( 'repaired' => $repaired, 'failed' => $failed ),
				'notify'   => true,
			)
		);
		return array( 'state' => 'repair_failed', 'message' => __( 'Hard Guard detected modified server rules but could not restore every managed block safely.', 'hard-guard-security' ) );
	}

	/** @return array{state:string,message:string,details:string} */
	public static function apply_upload_shield( bool $verify = true, bool $require_verified = false ): array {
		$server = WPGUARD_System_Tweaks::server();
		if ( ! $server['automatic'] ) {
			return array( 'state' => 'manual', 'message' => __( 'Upload Directory Shield requires Apache/LiteSpeed .htaccess support.', 'hard-guard-security' ), 'details' => (string) $server['label'] );
		}
		$path = self::upload_htaccess_path();
		if ( '' === $path ) {
			return array( 'state' => 'error', 'message' => __( 'The WordPress uploads directory could not be resolved.', 'hard-guard-security' ), 'details' => '' );
		}
		$directory = dirname( $path );
		$filesystem = WPGUARD_Filesystem::instance();
		if ( ! $filesystem->is_dir( $directory ) || ( $filesystem->exists( $path ) && ! $filesystem->is_writable( $path ) ) || ( ! $filesystem->exists( $path ) && ! $filesystem->is_writable( $directory ) ) ) {
			return array( 'state' => 'error', 'message' => __( 'The uploads .htaccess file or directory is not writable.', 'hard-guard-security' ), 'details' => $path );
		}

		$before_exists = $filesystem->exists( $path );
		$before = $before_exists ? $filesystem->get_contents( $path ) : '';
		if ( false === $before ) {
			return array( 'state' => 'error', 'message' => __( 'The existing uploads .htaccess file could not be read.', 'hard-guard-security' ), 'details' => $path );
		}
		if ( ! function_exists( 'insert_with_markers' ) ) {
			$include = WPGUARD_Filesystem::admin_path( 'includes/misc.php' );
			if ( '' !== $include && is_readable( $include ) ) {
				require_once $include;
			}
		}
		if ( ! function_exists( 'insert_with_markers' ) ) {
			return array( 'state' => 'error', 'message' => __( 'WordPress could not load its .htaccess marker helper.', 'hard-guard-security' ), 'details' => '' );
		}
		if ( ! insert_with_markers( $path, self::UPLOAD_MARKER, self::upload_shield_rules() ) ) {
			return array( 'state' => 'error', 'message' => __( 'Hard Guard could not write the Upload Directory Shield block.', 'hard-guard-security' ), 'details' => $path );
		}

		if ( ! $verify ) {
			return array( 'state' => 'active', 'message' => __( 'Upload Directory Shield was written.', 'hard-guard-security' ), 'details' => $path );
		}

		$test = self::canary_test();
		if ( 'server_error' === $test['state'] ) {
			self::restore_file( $path, (string) $before, $before_exists );
			return array( 'state' => 'rolled_back', 'message' => __( 'Upload Directory Shield caused a server error and the previous uploads .htaccess file was restored.', 'hard-guard-security' ), 'details' => (string) $test['details'] );
		}
		if ( 'ok' === $test['state'] ) {
			return array( 'state' => 'active', 'message' => __( 'Upload Directory Shield is active and its HTTP 403 protection was verified.', 'hard-guard-security' ), 'details' => $path );
		}
		if ( $require_verified ) {
			self::restore_file( $path, (string) $before, $before_exists );
			return array( 'state' => 'rolled_back', 'message' => __( 'Upload Directory Shield could not be verified during automatic repair, so the previous uploads .htaccess file was restored.', 'hard-guard-security' ), 'details' => (string) $test['details'] );
		}
		return array( 'state' => 'unverified', 'message' => __( 'Upload Directory Shield was written, but its HTTP protection could not be verified.', 'hard-guard-security' ), 'details' => (string) $test['details'] );
	}

	public static function remove_upload_shield(): bool {
		$path = self::upload_htaccess_path();
		if ( '' === $path ) {
			return false;
		}
		$filesystem = WPGUARD_Filesystem::instance();
		if ( ! $filesystem->exists( $path ) ) {
			return true;
		}
		if ( ! $filesystem->is_writable( $path ) ) {
			return false;
		}
		$content = $filesystem->get_contents( $path );
		if ( ! is_string( $content ) || false === strpos( $content, '# BEGIN ' . self::UPLOAD_MARKER ) ) {
			return true;
		}
		if ( ! function_exists( 'insert_with_markers' ) ) {
			$include = WPGUARD_Filesystem::admin_path( 'includes/misc.php' );
			if ( '' !== $include && is_readable( $include ) ) {
				require_once $include;
			}
		}
		if ( ! function_exists( 'insert_with_markers' ) ) {
			return false;
		}
		if ( ! insert_with_markers( $path, self::UPLOAD_MARKER, array() ) ) {
			return false;
		}
		$after = $filesystem->get_contents( $path );
		if ( is_string( $after ) && '' === trim( $after ) ) {
			$filesystem->delete( $path, false, 'f' );
		}
		return true;
	}

	/** @return string[] */
	public static function upload_shield_rules(): array {
		return array(
			'# Managed by Hard Guard Security: block PHP-like execution in WordPress uploads.',
			'<FilesMatch "(?i)\\.(php[0-9]*|phtml|pht|phps|phar)(\\.|$)">',
			'<IfModule mod_authz_core.c>',
			'Require all denied',
			'</IfModule>',
			'<IfModule !mod_authz_core.c>',
			'Order allow,deny',
			'Deny from all',
			'</IfModule>',
			'</FilesMatch>',
		);
	}

	/**
	 * Analyze one .htaccess file. Rules are context-aware to avoid treating
	 * normal root hosting configuration as malware.
	 *
	 * @return array{rules:array<int,array<string,mixed>>,line:int,excerpt:string}
	 */
	public static function analyse_htaccess_content( string $content, string $relative_path ): array {
		$rules = array();
		$first_offset = null;
		$risky = self::risky_htaccess_location( $relative_path );
		$patterns = array(
			array(
				'code' => 'htaccess_php_media_handler',
				'label' => __( '.htaccess enables PHP/CGI execution for a static or media file extension.', 'hard-guard-security' ),
				'score' => 100,
				'pattern' => '/^\\s*(?:AddHandler|AddType)\\b[^\\r\\n]*(?:php|cgi)[^\\r\\n]*\\.(?:jpe?g|png|gif|webp|bmp|ico|svg|pdf|txt|log|css|js|html?|xml)\\b/im',
			),
			array(
				'code' => 'htaccess_auto_prepend_append',
				'label' => __( '.htaccess configures PHP auto_prepend_file or auto_append_file.', 'hard-guard-security' ),
				'score' => 85,
				'pattern' => <<<'REGEX'
~^[ \t]*(?:php_value|php_admin_value)[ \t]+auto_(?:prepend|append)_file[ \t]+(?![ \t]*(?:"(?:none|off|false|0|null)?"|'(?:none|off|false|0|null)?'|none|off|false|0|null)?[ \t]*(?:[#;][^\r\n]*)?\r?$)[ \t]*\S[^\r\n]*~im
REGEX,
			),
		);
		if ( $risky ) {
			$patterns[] = array(
				'code' => 'htaccess_php_handler_risky_dir',
				'label' => __( '.htaccess assigns a PHP/CGI handler to executable PHP-like extensions inside an uploads, cache, or temporary directory.', 'hard-guard-security' ),
				'score' => 95,
				'pattern' => '/^\s*(?:AddHandler|AddType)\b[^\r\n]*(?:php|fcgi|cgi)[^\r\n]*\.(?:php[0-9]*|phtml|pht|phps|phar)\b/im',
			);
			$patterns[] = array(
				'code' => 'htaccess_php_sethandler_risky_dir',
				'label' => __( '.htaccess enables a PHP handler inside an uploads, cache, or temporary directory.', 'hard-guard-security' ),
				'score' => 95,
				'pattern' => '/^\\s*SetHandler\\s+[^\\r\\n]*(?:php|fcgi|cgi)/im',
			);
			$patterns[] = array(
				'code' => 'htaccess_php_engine_on_risky_dir',
				'label' => __( '.htaccess explicitly enables the PHP engine inside an uploads, cache, or temporary directory.', 'hard-guard-security' ),
				'score' => 90,
				'pattern' => '/^\\s*php_(?:flag|admin_flag)\\s+engine\\s+on\\b/im',
			);
			$patterns[] = array(
				'code' => 'htaccess_exec_cgi_risky_dir',
				'label' => __( '.htaccess enables CGI execution inside an uploads, cache, or temporary directory.', 'hard-guard-security' ),
				'score' => 80,
				'pattern' => '/^\\s*Options\\s+[^\\r\\n]*\\+ExecCGI\\b/im',
			);

		}

		foreach ( $patterns as $rule ) {
			if ( preg_match( $rule['pattern'], $content, $match, PREG_OFFSET_CAPTURE ) ) {
				$rules[] = array( 'code' => $rule['code'], 'label' => $rule['label'], 'score' => $rule['score'] );
				if ( null === $first_offset ) {
					$first_offset = (int) $match[0][1];
				}
			}
		}

		if ( $risky ) {
			$public_grant_offset = self::php_public_grant_filesmatch_offset( $content );
			if ( false !== $public_grant_offset ) {
				$rules[] = array(
					'code' => 'htaccess_php_public_grant_risky_dir',
					'label' => __( '.htaccess explicitly grants public access to PHP-like files inside an uploads, cache, or temporary directory.', 'hard-guard-security' ),
					'score' => 95,
				);
				if ( null === $first_offset ) {
					$first_offset = $public_grant_offset;
				}
			}
		}
		$whitelist_offset = self::script_whitelist_offset( $content );
		if ( false !== $whitelist_offset ) {
			$rules[] = array( 'code' => 'htaccess_malicious_script_whitelist', 'label' => __( '.htaccess denies broad script access but publicly grants access to a list of unusual PHP filenames.', 'hard-guard-security' ), 'score' => 100 );
			$first_offset = null === $first_offset ? $whitelist_offset : min( $first_offset, $whitelist_offset );
		}
		$offset = null === $first_offset ? 0 : $first_offset;
		$line = 1 + substr_count( substr( $content, 0, $offset ), "\n" );
		$excerpt = empty( $rules ) ? '' : self::htaccess_excerpt( $content, $offset );
		return array( 'rules' => $rules, 'line' => $line, 'excerpt' => $excerpt );
	}

	/** @return array{checked_at:string,count:int,files_checked:int,truncated:bool,findings:array<int,array<string,mixed>>} */
	public static function scan_suspicious_htaccess(): array {
		$wordpress_root = WPGUARD_Filesystem::wordpress_root_dir();
		$root = '' === $wordpress_root ? '' : wp_normalize_path( trailingslashit( $wordpress_root ) );
		if ( '' === $root ) {
			return array(
				'checked_at' => current_time( 'mysql', true ),
				'count' => 0,
				'files_checked' => 0,
				'truncated' => false,
				'findings' => array(),
			);
		}
		$queue = array( rtrim( $root, '/' ) );
		$queue_index = 0;
		$directories = 0;
		$files_checked = 0;
		$findings = array();
		$truncated = false;
		while ( isset( $queue[ $queue_index ] ) ) {
			$dir = $queue[ $queue_index ];
			++$queue_index;
			++$directories;
			if ( $directories > self::MAX_DIRECTORIES ) {
				$truncated = true;
				break;
			}
			if ( is_link( $dir ) || self::skip_scan_directory( $dir ) ) {
				continue;
			}
			$items = @scandir( $dir ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Security scan tolerates unreadable directories.
			if ( ! is_array( $items ) ) {
				continue;
			}
			foreach ( $items as $name ) {
				if ( '.' === $name || '..' === $name ) {
					continue;
				}
				$path = wp_normalize_path( $dir . '/' . $name );
				if ( is_link( $path ) ) {
					continue;
				}
				if ( is_dir( $path ) ) {
					$queue[] = $path;
					continue;
				}
				if ( '.htaccess' !== strtolower( $name ) || ! is_file( $path ) || ! is_readable( $path ) ) {
					continue;
				}
				++$files_checked;
				$size = @filesize( $path ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
				if ( false === $size || (int) $size > self::MAX_HTACCESS_BYTES ) {
					continue;
				}
				$content = @file_get_contents( $path ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
				if ( ! is_string( $content ) ) {
					continue;
				}
				$relative = ltrim( substr( $path, strlen( $root ) ), '/' );
				$analysis = self::analyse_htaccess_content( $content, $relative );
				if ( empty( $analysis['rules'] ) ) {
					continue;
				}
				$codes = array();
				$rule_scores = array();
				$max_score = 0;
				foreach ( $analysis['rules'] as $rule ) {
					$code = (string) $rule['code'];
					$score = isset( $rule['score'] ) ? (int) $rule['score'] : 0;
					$codes[] = $code;
					$rule_scores[ $code ] = $score;
					$max_score = max( $max_score, $score );
				}
				$findings[] = array(
					'path' => $relative,
					'line' => (int) $analysis['line'],
					'rules' => $codes,
					'rule_scores' => $rule_scores,
					'severity' => self::severity_from_score( $max_score ),
					'excerpt' => (string) $analysis['excerpt'],
					'fingerprint' => hash( 'sha256', $relative . "\n" . implode( ',', $codes ) . "\n" . $content ),
				);
			}
		}

		self::log_new_htaccess_findings( $findings );
		self::store_current_htaccess_findings( $findings );
		return array(
			'checked_at' => current_time( 'mysql', true ),
			'count' => count( $findings ),
			'files_checked' => $files_checked,
			'truncated' => $truncated,
			'findings' => $findings,
		);
	}

	/** @return array<string,mixed> */
	public static function status(): array {
		$value = get_option( self::STATUS_OPTION, array() );
		return is_array( $value ) ? $value : array();
	}

	/**
	 * Return the complete set of findings from the most recently completed
	 * automatic suspicious-.htaccess scan. This is a current-state snapshot;
	 * the Audit Log remains the historical event record.
	 *
	 * @return array<int,array<string,mixed>>
	 */
	public static function current_htaccess_findings(): array {
		$value = get_option( self::CURRENT_FINDINGS_OPTION, array() );
		if ( ! is_array( $value ) ) {
			return array();
		}
		$findings = array();
		foreach ( $value as $finding ) {
			if ( ! is_array( $finding ) || empty( $finding['path'] ) ) {
				continue;
			}
			$findings[] = $finding;
		}
		return $findings;
	}

	public static function htaccess_rule_label( string $code ): string {
		switch ( $code ) {
			case 'htaccess_malicious_script_whitelist':
				return __( '.htaccess denies broad script access but publicly grants access to a list of unusual PHP filenames.', 'hard-guard-security' );
			case 'htaccess_php_media_handler':
				return __( 'PHP/CGI execution enabled for a static or media file extension', 'hard-guard-security' );
			case 'htaccess_auto_prepend_append':
				return __( 'PHP auto_prepend_file or auto_append_file configured', 'hard-guard-security' );
			case 'htaccess_php_handler_risky_dir':
				return __( 'PHP/CGI handler assigned inside uploads, cache, or a temporary directory', 'hard-guard-security' );
			case 'htaccess_php_sethandler_risky_dir':
				return __( 'PHP handler enabled with SetHandler inside a risky directory', 'hard-guard-security' );
			case 'htaccess_php_engine_on_risky_dir':
				return __( 'PHP engine explicitly enabled inside a risky directory', 'hard-guard-security' );
			case 'htaccess_exec_cgi_risky_dir':
				return __( 'CGI execution enabled inside a risky directory', 'hard-guard-security' );
			case 'htaccess_php_public_grant_risky_dir':
				return __( 'Public access explicitly granted to PHP-like files inside a risky directory', 'hard-guard-security' );
			default:
				return $code;
		}
	}

	public static function next_run(): int {
		$next = wp_next_scheduled( self::DAILY_HOOK );
		return false === $next ? 0 : (int) $next;
	}

	public static function upload_marker(): string {
		return self::UPLOAD_MARKER;
	}

	/** @param array<string,mixed> $settings */
	private static function enabled( array $settings ): bool {
		/* The shield itself is enforced continuously by the web server; cron is
		 * needed only for integrity/auto-heal and the suspicious-file scan. */
		return ! empty( $settings['server_rules_integrity_autoheal'] )
			|| ! empty( $settings['suspicious_htaccess_scanner'] );
	}

	/** @return array{matches:bool,reason:string} */
	private static function managed_block_matches( string $path, string $marker, array $expected_lines ): array {
		$filesystem = WPGUARD_Filesystem::instance();
		if ( ! $filesystem->exists( $path ) ) {
			return array( 'matches' => false, 'reason' => 'missing_file' );
		}
		if ( ! $filesystem->is_readable( $path ) ) {
			return array( 'matches' => false, 'reason' => 'unreadable' );
		}
		$content = $filesystem->get_contents( $path );
		if ( ! is_string( $content ) ) {
			return array( 'matches' => false, 'reason' => 'unreadable' );
		}
		$block = self::extract_block( $content, $marker );
		if ( null === $block ) {
			return array( 'matches' => false, 'reason' => 'missing_block' );
		}
		$expected = implode( "\n", $expected_lines );
		return array(
			'matches' => hash_equals( hash( 'sha256', self::normalize_rules( $expected ) ), hash( 'sha256', self::normalize_rules( $block ) ) ),
			'reason' => 'modified_block',
		);
	}

	private static function extract_block( string $content, string $marker ): ?string {
		$begin = '# BEGIN ' . $marker;
		$end = '# END ' . $marker;
		$start = strpos( $content, $begin );
		if ( false === $start ) {
			return null;
		}
		$start += strlen( $begin );
		$finish = strpos( $content, $end, $start );
		if ( false === $finish ) {
			return null;
		}
		return substr( $content, $start, $finish - $start );
	}

	private static function normalize_rules( string $content ): string {
		$content = str_replace( array( "\r\n", "\r" ), "\n", $content );
		$lines = explode( "\n", $content );
		$out = array();
		foreach ( $lines as $line ) {
			$line = trim( $line );
			if ( '' === $line || 0 === strpos( $line, '#' ) ) {
				continue;
			}
			$line = preg_replace( '/[\\t ]+/', ' ', $line );
			$out[] = (string) $line;
		}
		return implode( "\n", $out );
	}

	private static function upload_htaccess_path(): string {
		$uploads = wp_upload_dir( null, false, true );
		if ( ! empty( $uploads['error'] ) || empty( $uploads['basedir'] ) ) {
			return '';
		}
		return trailingslashit( (string) $uploads['basedir'] ) . '.htaccess';
	}

	/** @return array{state:string,details:string} */
	private static function canary_test(): array {
		$uploads = wp_upload_dir( null, false, true );
		if ( ! empty( $uploads['error'] ) || empty( $uploads['basedir'] ) || empty( $uploads['baseurl'] ) ) {
			return array( 'state' => 'unavailable', 'details' => __( 'Uploads URL or directory could not be resolved.', 'hard-guard-security' ) );
		}
		$directory = (string) $uploads['basedir'];
		if ( ! is_dir( $directory ) || ! is_writable( $directory ) ) {
			return array( 'state' => 'unavailable', 'details' => __( 'The uploads directory is not writable for the protection test.', 'hard-guard-security' ) );
		}
		$name = 'wpguard-shield-' . strtolower( wp_generate_password( 10, false, false ) ) . '.php';
		$path = trailingslashit( $directory ) . $name;
		$filesystem = WPGUARD_Filesystem::instance();
		if ( ! $filesystem->put_contents( $path, 'Hard Guard Security upload shield test.', 0644 ) ) {
			return array( 'state' => 'unavailable', 'details' => __( 'The temporary Upload Shield test file could not be created.', 'hard-guard-security' ) );
		}
		$url = trailingslashit( (string) $uploads['baseurl'] ) . rawurlencode( $name );
		$response = wp_remote_get(
			$url,
			array(
				'timeout' => 8,
				'redirection' => 0,
				'sslverify' => apply_filters( 'https_local_ssl_verify', false ), // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound
				'headers' => array( 'Cache-Control' => 'no-cache' ),
			)
		);
		$filesystem->delete( $path, false, 'f' );
		if ( is_wp_error( $response ) ) {
			return array( 'state' => 'unavailable', 'details' => $response->get_error_message() );
		}
		$code = (int) wp_remote_retrieve_response_code( $response );
		if ( 403 === $code ) {
			return array( 'state' => 'ok', 'details' => 'HTTP 403' );
		}
		if ( $code >= 500 ) {
			return array( 'state' => 'server_error', 'details' => 'HTTP ' . $code );
		}
		return array( 'state' => 'unverified', 'details' => 'HTTP ' . $code );
	}

	private static function restore_file( string $path, string $content, bool $existed ): void {
		$filesystem = WPGUARD_Filesystem::instance();
		if ( $existed ) {
			$filesystem->put_contents( $path, $content, 0644 );
		} elseif ( $filesystem->exists( $path ) ) {
			$filesystem->delete( $path, false, 'f' );
		}
	}

	/**
	 * Return the offset of an active public-access directive that applies to
	 * PHP-like files in one FilesMatch block, or false when none is present.
	 *
	 * Parse each FilesMatch block independently so a grant in a later block
	 * cannot be combined with a PHP match from an earlier block. Comment-only
	 * lines are blanked while preserving byte offsets for accurate excerpts.
	 *
	 * @return int|false
	 */
	private static function php_public_grant_filesmatch_offset( string $content ) {
		$scan_content = preg_replace_callback(
			'/^[\t ]*#.*$/m',
			static function ( array $match ): string {
				return str_repeat( ' ', strlen( $match[0] ) );
			},
			$content
		);
		if ( ! is_string( $scan_content ) ) {
			return false;
		}

		if ( ! preg_match_all( '/<FilesMatch\b[^>]*>.*?<\/FilesMatch\s*>/is', $scan_content, $blocks, PREG_OFFSET_CAPTURE ) ) {
			return false;
		}

		foreach ( $blocks[0] as $block_match ) {
			$block = (string) $block_match[0];
			$block_offset = (int) $block_match[1];
			if ( ! preg_match( '/^<FilesMatch\b[^>]*>/is', $block, $opening_match ) ) {
				continue;
			}

			$opening = (string) $opening_match[0];
			if ( ! preg_match( '/(?<![a-z0-9_])(?:php[0-9]*|phtml|pht|phps|phar)(?![a-z0-9_])/i', $opening ) ) {
				continue;
			}

			if ( preg_match( '/^[\t ]*(?:Require\s+all\s+granted|Allow\s+from\s+all)\b/im', $block, $grant_match, PREG_OFFSET_CAPTURE ) ) {
				return $block_offset + (int) $grant_match[0][1];
			}
		}

		return false;
	}


	/** Identify broad script denial followed by explicit multi-file PHP exceptions. */
	private static function script_whitelist_offset( string $content ) {
		$source = preg_replace_callback( '/^[\t ]*#[^\r\n]*/m', static function ( $m ) { return str_repeat( ' ', strlen( $m[0] ) ); }, $content );
		if ( ! is_string( $source ) || ! preg_match_all( '~<FilesMatch\s+([\'\"])([^\r\n]*?)\1\s*>(.*?)</FilesMatch\s*>~is', $source, $blocks, PREG_SET_ORDER | PREG_OFFSET_CAPTURE ) ) { return false; }
		$denied = false;
		foreach ( $blocks as $block ) {
			$selector = $block[2][0];
			$body = $block[3][0];
			// Limit the broad-deny recognizer to extension selectors, not named PHP files.
			if ( preg_match( '~^\^?(?:\\\\?\.)?(?:\((?:\?:)?(?:[a-z0-9]+\|)*php(?:\|[a-z0-9]+)*\)|php)\$$~i', $selector ) && preg_match( '~^[\t ]*(?:Deny\s+from\s+all|Require\s+all\s+denied)\b~im', $body ) ) {
				$denied = true;
				continue;
			}
			if ( ! $denied || ! preg_match( '~^[\t ]*(?:Allow\s+from\s+all|Require\s+all\s+granted)\b~im', $body ) || ! preg_match( '~^\^\((?:\?:)?(.+)\)\$$~D', $selector, $names ) ) { continue; }
			$files = explode( '|', $names[1] );
			$unusual = array();
			foreach ( $files as $file ) {
				if ( ! preg_match( '~^[a-z0-9_-]+\\\\?\.php$~iD', $file ) ) { continue; }
				$name = strtolower( str_replace( '\\', '', $file ) );
				// Do not flag a normal allowlist of standard WordPress entry points.
				if ( ! in_array( $name, array( 'index.php', 'wp-login.php', 'wp-cron.php', 'xmlrpc.php', 'wp-comments-post.php', 'wp-signup.php', 'wp-activate.php', 'wp-trackback.php', 'wp-mail.php', 'admin.php', 'admin-ajax.php', 'admin-post.php', 'async-upload.php' ), true ) ) { $unusual[ $name ] = true; }
			}
			// Small custom application allowlists can be legitimate. Require a larger
			// set of nonstandard PHP names or a deceptive WordPress-like spelling.
			$lookalike = false;
			foreach ( array_keys( $unusual ) as $name ) {
				if ( preg_match( '~^wp-[a-z0-9_-]*[01][a-z0-9_-]*\.php$~i', $name ) ) { $lookalike = true; break; }
			}
			if ( count( $unusual ) >= 4 || ( count( $unusual ) >= 2 && $lookalike ) ) { return (int) $block[0][1]; }
		}
		return false;
	}

	private static function risky_htaccess_location( string $relative_path ): bool {
		$relative = strtolower( str_replace( '\\', '/', $relative_path ) );
		$uploads = wp_get_upload_dir();
		$wordpress_root = WPGUARD_Filesystem::wordpress_root_dir();
		if ( ! empty( $uploads['basedir'] ) && '' !== $wordpress_root ) {
			$root = wp_normalize_path( trailingslashit( $wordpress_root ) );
			$upload_dir = wp_normalize_path( (string) $uploads['basedir'] );
			if ( 0 === strpos( trailingslashit( $upload_dir ), $root ) ) {
				$upload_rel = strtolower( trim( substr( $upload_dir, strlen( $root ) ), '/' ) );
				if ( '' !== $upload_rel && ( $relative === $upload_rel . '/.htaccess' || 0 === strpos( $relative, $upload_rel . '/' ) ) ) {
					return true;
				}
			}
		}
		return 1 === preg_match( '#(?:^|/)(?:cache|caches|tmp|temp|temporary|uploads?)(?:/|$)#i', $relative );
	}

	private static function htaccess_excerpt( string $content, int $offset ): string {
		$start = strrpos( substr( $content, 0, $offset ), "\n" );
		$start = false === $start ? 0 : $start + 1;
		$end = strpos( $content, "\n", $offset );
		$end = false === $end ? strlen( $content ) : $end;
		$line = trim( substr( $content, $start, $end - $start ) );
		$line = preg_replace( '/[\\x00-\\x1F\\x7F]/', ' ', (string) $line );
		$line = preg_replace( "~(?i)(password|passwd|secret|api[_-]?key|token)(\\s*[=:>]\\s*)[^\\s,;\"']+~", '$1$2[REDACTED]', (string) $line );
		return substr( (string) $line, 0, 500 );
	}

	private static function skip_scan_directory( string $absolute ): bool {
		$wordpress_root = WPGUARD_Filesystem::wordpress_root_dir();
		if ( '' === $wordpress_root ) {
			return true;
		}
		$root = wp_normalize_path( trailingslashit( $wordpress_root ) );
		$absolute = wp_normalize_path( $absolute );
		if ( rtrim( $root, '/' ) === rtrim( $absolute, '/' ) ) {
			return false;
		}
		if ( 0 !== strpos( trailingslashit( $absolute ), $root ) ) {
			return true;
		}
		$relative = strtolower( trim( substr( $absolute, strlen( $root ) ), '/' ) );
		if ( '' === $relative ) {
			return false;
		}
		foreach ( array( '.git', '.svn', 'node_modules' ) as $skip ) {
			if ( $relative === $skip || 0 === strpos( $relative, $skip . '/' ) ) {
				return true;
			}
		}
		$uploads_dir = WPGUARD_Filesystem::uploads_root_dir();
		if ( '' !== $uploads_dir ) {
			$quarantine = wp_normalize_path( trailingslashit( $uploads_dir ) . 'wpguard-quarantine' );
			if ( $absolute === $quarantine || 0 === strpos( trailingslashit( $absolute ), trailingslashit( $quarantine ) ) ) {
				return true;
			}
		}
		return false;
	}

	private static function severity_from_score( int $score ): string {
		if ( $score >= 95 ) {
			return 'critical';
		}
		if ( $score >= 85 ) {
			return 'high';
		}
		if ( $score >= 70 ) {
			return 'medium';
		}
		return 'low';
	}

	/** @param array<int,array<string,mixed>> $findings */
	private static function store_current_htaccess_findings( array $findings ): void {
		$snapshot = array();
		foreach ( $findings as $finding ) {
			$snapshot[] = array(
				'path' => isset( $finding['path'] ) ? (string) $finding['path'] : '',
				'line' => isset( $finding['line'] ) ? (int) $finding['line'] : 0,
				'rules' => isset( $finding['rules'] ) && is_array( $finding['rules'] ) ? array_values( array_map( 'strval', $finding['rules'] ) ) : array(),
				'rule_scores' => isset( $finding['rule_scores'] ) && is_array( $finding['rule_scores'] ) ? $finding['rule_scores'] : array(),
				'severity' => isset( $finding['severity'] ) ? (string) $finding['severity'] : 'high',
				'excerpt' => isset( $finding['excerpt'] ) ? (string) $finding['excerpt'] : '',
				'fingerprint' => isset( $finding['fingerprint'] ) ? (string) $finding['fingerprint'] : '',
			);
		}
		update_option( self::CURRENT_FINDINGS_OPTION, $snapshot, false );
	}

	/** @param array<int,array<string,mixed>> $findings */
	private static function log_new_htaccess_findings( array $findings ): void {
		$known = get_option( self::FINDINGS_OPTION, array() );
		$known = is_array( $known ) ? $known : array();
		$current = array();
		foreach ( $findings as $finding ) {
			$path = (string) $finding['path'];
			$fingerprint = (string) $finding['fingerprint'];
			$current[ $path ] = $fingerprint;
			if ( isset( $known[ $path ] ) && hash_equals( (string) $known[ $path ], $fingerprint ) ) {
				continue;
			}
			WPGUARD_Logger::log_event(
				'suspicious_htaccess_detected',
				array(
					'message' => __( 'Suspicious .htaccess directives were detected during the daily server-rules scan.', 'hard-guard-security' ),
					'severity' => isset( $finding['severity'] ) ? (string) $finding['severity'] : 'critical',
					'result' => 'failed',
					'object_type' => 'file',
					'object_name' => $path,
					'context' => array( 'path' => $path, 'line' => (int) $finding['line'], 'rules' => $finding['rules'] ),
					'notify' => true,
				)
			);
		}
		update_option( self::FINDINGS_OPTION, $current, false );
	}

	/** @param array<string,mixed> $status */
	private static function store_status( array $status ): void {
		$current = get_option( self::STATUS_OPTION, array() );
		$current = is_array( $current ) ? $current : array();
		update_option( self::STATUS_OPTION, array_merge( $current, $status ), false );
	}
}
