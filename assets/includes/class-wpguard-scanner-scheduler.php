<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Runs automatic security scans in small WP-Cron batches so large sites do not
 * need to complete a full scan inside one PHP request.
 */
final class WPGUARD_Scanner_Scheduler {
	private const START_HOOK = 'wpguard_scanner_automatic_start';
	private const STEP_HOOK  = 'wpguard_scanner_automatic_step';
	private const STEP_DELAY = 60;
	private const BUSY_RETRY = 15 * MINUTE_IN_SECONDS;
	private const RUN_BUDGET = 12.0;

	public static function hooks(): void {
		add_action( self::START_HOOK, array( self::class, 'handle_start' ) );
		add_action( self::STEP_HOOK, array( self::class, 'handle_step' ), 10, 1 );
	}

	/** @param array<string,mixed>|null $settings */
	public static function sync( ?array $settings = null, bool $reset_from_now = false ): void {
		$settings = is_array( $settings ) ? $settings : WPGUARD_Settings::get_all();
		$mode     = self::mode( $settings );

		if ( 'automatic' !== $mode ) {
			wp_clear_scheduled_hook( self::START_HOOK );
			wp_clear_scheduled_hook( self::STEP_HOOK );
			self::stop_running_automatic_scan();
			return;
		}

		$running = WPGUARD_Scanner::running_scan();
		if ( $running && WPGUARD_Scanner::is_automatic_scan( $running ) ) {
			wp_clear_scheduled_hook( self::START_HOOK );
			self::schedule_step( (int) $running->id );
			return;
		}

		wp_clear_scheduled_hook( self::STEP_HOOK );
		if ( $reset_from_now ) {
			wp_clear_scheduled_hook( self::START_HOOK );
		}
		if ( ! wp_next_scheduled( self::START_HOOK ) ) {
			self::schedule_next_start( time() + self::interval_seconds( $settings ) );
		}
	}

	public static function handle_start(): void {
		if ( ! self::enabled() ) {
			return;
		}
		$lock = self::acquire_lock();
		if ( '' === $lock ) {
			self::schedule_next_start( time() + self::BUSY_RETRY );
			return;
		}

		try {
			$running = WPGUARD_Scanner::running_scan();
			if ( $running ) {
				if ( WPGUARD_Scanner::is_automatic_scan( $running ) ) {
					self::schedule_step( (int) $running->id );
					return;
				}
				self::schedule_next_start( time() + self::BUSY_RETRY );
				return;
			}

			$result = WPGUARD_Scanner::start( 'full', 0, 'automatic' );
			if ( isset( $result['error'] ) ) {
				self::schedule_next_start( time() + self::BUSY_RETRY );
				return;
			}

			$scan_id = absint( $result['scan_id'] ?? 0 );
			if ( $scan_id > 0 ) {
				self::process( $scan_id );
			}
		} finally {
			self::release_lock( $lock );
		}
	}

	public static function handle_step( int $scan_id ): void {
		$scan_id = absint( $scan_id );
		if ( $scan_id < 1 ) {
			return;
		}
		if ( ! self::enabled() ) {
			$scan = WPGUARD_Scanner::get_scan( $scan_id );
			if ( $scan && 'running' === (string) $scan->status && WPGUARD_Scanner::is_automatic_scan( $scan ) ) {
				WPGUARD_Scanner::stop( $scan_id );
			}
			return;
		}
		$lock = self::acquire_lock();
		if ( '' === $lock ) {
			self::schedule_step( $scan_id );
			return;
		}

		try {
			self::process( $scan_id );
		} finally {
			self::release_lock( $lock );
		}
	}

	public static function next_run(): int {
		$next = wp_next_scheduled( self::START_HOOK );
		return false === $next ? 0 : (int) $next;
	}

	public static function clear(): void {
		wp_clear_scheduled_hook( self::START_HOOK );
		wp_clear_scheduled_hook( self::STEP_HOOK );
	}

	/** @param array<string,mixed> $settings */
	public static function mode( array $settings ): string {
		return isset( $settings['scanner_schedule_mode'] ) && 'automatic' === sanitize_key( (string) $settings['scanner_schedule_mode'] ) ? 'automatic' : 'manual';
	}

	/** @param array<string,mixed> $settings */
	public static function days( array $settings ): int {
		return max( 1, min( 365, absint( $settings['scanner_schedule_days'] ?? 7 ) ) );
	}

	private static function enabled(): bool {
		return 'automatic' === self::mode( WPGUARD_Settings::get_all() );
	}

	/** @param array<string,mixed> $settings */
	private static function interval_seconds( array $settings ): int {
		return self::days( $settings ) * DAY_IN_SECONDS;
	}

	private static function process( int $scan_id ): void {
		$scan = WPGUARD_Scanner::get_scan( $scan_id );
		if ( ! $scan || ! WPGUARD_Scanner::is_automatic_scan( $scan ) ) {
			return;
		}

		$deadline = microtime( true ) + self::RUN_BUDGET;
		$status   = WPGUARD_Scanner::status( $scan_id );
		while ( 'running' === (string) ( $status['status'] ?? '' ) && microtime( true ) < $deadline ) {
			$status = WPGUARD_Scanner::step( $scan_id );
			if ( isset( $status['error'] ) && empty( $status['scan_id'] ) ) {
				break;
			}
		}

		if ( 'running' === (string) ( $status['status'] ?? '' ) ) {
			self::schedule_step( $scan_id );
			return;
		}

		wp_clear_scheduled_hook( self::STEP_HOOK, array( $scan_id ) );
		if ( self::enabled() ) {
			self::schedule_next_start( time() + self::interval_seconds( WPGUARD_Settings::get_all() ) );
		}
	}

	private static function schedule_step( int $scan_id ): void {
		$args = array( $scan_id );
		if ( ! wp_next_scheduled( self::STEP_HOOK, $args ) ) {
			wp_schedule_single_event( time() + self::STEP_DELAY, self::STEP_HOOK, $args );
		}
	}

	private static function schedule_next_start( int $timestamp ): void {
		wp_clear_scheduled_hook( self::START_HOOK );
		wp_schedule_single_event( max( time() + 60, $timestamp ), self::START_HOOK );
	}

	private static function acquire_lock(): string {
		global $wpdb;
		$site_key = $wpdb->prefix . '|' . ( function_exists( 'get_current_blog_id' ) ? (string) get_current_blog_id() : '0' );
		$name = 'wpguard_scan_' . substr( hash( 'sha256', $site_key ), 0, 40 );
		$result = $wpdb->get_var( $wpdb->prepare( 'SELECT GET_LOCK(%s, 1)', $name ) );
		return 1 === (int) $result ? $name : '';
	}

	private static function release_lock( string $name ): void {
		if ( '' === $name ) {
			return;
		}
		global $wpdb;
		$wpdb->get_var( $wpdb->prepare( 'SELECT RELEASE_LOCK(%s)', $name ) );
	}

	private static function stop_running_automatic_scan(): void {
		$running = WPGUARD_Scanner::running_scan();
		if ( $running && WPGUARD_Scanner::is_automatic_scan( $running ) ) {
			WPGUARD_Scanner::stop( (int) $running->id );
		}
	}
}
