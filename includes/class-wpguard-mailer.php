<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class WPGUARD_Mailer {
	private static string $last_error = '';

	public static function last_error(): string {
		return self::$last_error;
	}

	/** @param string|string[] $to
	 *  @param string[] $headers
	 */
	public static function send( $to, string $subject, string $message, array $headers = array() ): bool {
		self::$last_error = '';
		$transport = (string) WPGUARD_Settings::get( 'mail_transport' );

		$failure_callback = static function ( $error ): void {
			if ( is_wp_error( $error ) ) {
				self::$last_error = sanitize_text_field( $error->get_error_message() );
			}
		};
		add_action( 'wp_mail_failed', $failure_callback, 10, 1 );

		if ( 'smtp' !== $transport ) {
			try {
				$result = (bool) wp_mail( $to, $subject, $message, $headers );
			} catch ( Throwable $exception ) {
				self::$last_error = sanitize_text_field( $exception->getMessage() );
				$result = false;
			} finally {
				remove_action( 'wp_mail_failed', $failure_callback, 10 );
			}
			if ( ! $result && '' === self::$last_error ) {
				self::$last_error = __( 'WordPress wp_mail() returned false without an additional error message.', 'hard-guard-security' );
			}
			return $result;
		}

		$host = trim( (string) WPGUARD_Settings::get( 'smtp_host' ) );
		$port = (int) WPGUARD_Settings::get( 'smtp_port' );
		if ( '' === $host || $port < 1 || $port > 65535 ) {
			remove_action( 'wp_mail_failed', $failure_callback, 10 );
			self::$last_error = __( 'The SMTP host or port is missing or invalid.', 'hard-guard-security' );
			return false;
		}

		$callback = static function ( $phpmailer ): void {
			$phpmailer->isSMTP();
			$phpmailer->Host = (string) WPGUARD_Settings::get( 'smtp_host' );
			$phpmailer->Port = (int) WPGUARD_Settings::get( 'smtp_port' );
			$phpmailer->SMTPAuth = (bool) WPGUARD_Settings::get( 'smtp_auth' );
			$phpmailer->Username = (string) WPGUARD_Settings::get( 'smtp_username' );
			$phpmailer->Password = WPGUARD_Settings::secret( 'smtp_password' );
			$phpmailer->Timeout = 20;
			$encryption = (string) WPGUARD_Settings::get( 'smtp_encryption' );
			if ( 'tls' === $encryption ) {
				$phpmailer->SMTPSecure = 'tls';
				$phpmailer->SMTPAutoTLS = true;
			} elseif ( 'ssl' === $encryption ) {
				$phpmailer->SMTPSecure = 'ssl';
				$phpmailer->SMTPAutoTLS = false;
			} else {
				$phpmailer->SMTPSecure = '';
				$phpmailer->SMTPAutoTLS = false;
			}
			$from_email = sanitize_email( (string) WPGUARD_Settings::get( 'smtp_from_email' ) );
			$from_name = sanitize_text_field( (string) WPGUARD_Settings::get( 'smtp_from_name' ) );
			if ( is_email( $from_email ) ) {
				$phpmailer->setFrom( $from_email, $from_name, false );
			}
		};

		add_action( 'phpmailer_init', $callback, 999 );
		try {
			$result = (bool) wp_mail( $to, $subject, $message, $headers );
		} catch ( Throwable $exception ) {
			self::$last_error = sanitize_text_field( $exception->getMessage() );
			$result = false;
		} finally {
			remove_action( 'phpmailer_init', $callback, 999 );
			remove_action( 'wp_mail_failed', $failure_callback, 10 );
		}
		if ( ! $result && '' === self::$last_error ) {
			self::$last_error = __( 'The SMTP transport returned false without an additional error message.', 'hard-guard-security' );
		}
		return $result;
	}
}
