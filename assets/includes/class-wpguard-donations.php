<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Voluntary support links for the free WordPress.org edition.
 *
 * The donation request is intentionally limited to Hard Guard Security screens and
 * the plugin row. It never blocks features, displays global notices, tracks
 * clicks, or loads PayPal scripts, images, or tracking pixels in WordPress.
 */
final class WPGUARD_Donations {
	private const PAYPAL_HOSTED_BUTTON_ID = 'PWTVTARRF9Q2A';
	private const PAYPAL_FORM_ACTION = 'https://www.paypal.com/donate';
	private const DEFAULT_URL = 'https://www.paypal.com/donate?hosted_button_id=PWTVTARRF9Q2A';

	public function hooks(): void {
		add_filter( 'plugin_action_links_' . plugin_basename( WPGUARD_FILE ), array( $this, 'action_links' ) );
	}

	public static function url(): string {
		$default = defined( 'WPGUARD_DONATE_URL' ) && is_string( WPGUARD_DONATE_URL )
			? WPGUARD_DONATE_URL
			: self::DEFAULT_URL;

		/**
		 * Filters the voluntary donation URL.
		 *
		 * Return an empty string to hide donation links.
		 *
		 * @param string $url Donation URL.
		 */
		$url = apply_filters( 'wpguard_donate_url', $default );
		return is_string( $url ) ? esc_url_raw( trim( $url ), array( 'https' ) ) : '';
	}

	/** @param array<string,string> $links */
	public function action_links( array $links ): array {
		$settings = '<a href="' . esc_url( admin_url( 'admin.php?page=wpguard-settings' ) ) . '">' . esc_html__( 'Settings', 'hard-guard-security' ) . '</a>';
		array_unshift( $links, $settings );

		$url = self::url();
		if ( '' !== $url ) {
			$links[] = '<a href="' . esc_url( $url ) . '" target="_blank" rel="noopener noreferrer">' . esc_html__( 'Donate', 'hard-guard-security' ) . '</a>';
		}
		return $links;
	}

	private static function uses_default_paypal_button( string $url ): bool {
		return self::DEFAULT_URL === $url;
	}

	public static function render_panel(): void {
		$url = self::url();
		if ( '' === $url || ! current_user_can( 'manage_options' ) ) {
			return;
		}
		?>
		<div class="wpguard-panel wpguard-donation-panel">
			<h2><?php esc_html_e( 'Support Hard Guard Security', 'hard-guard-security' ); ?></h2>
			<p><?php esc_html_e( 'Voluntary donation to support the development of the free Hard Guard Security plugin.', 'hard-guard-security' ); ?></p>
			<?php if ( self::uses_default_paypal_button( $url ) ) : ?>
				<form action="<?php echo esc_url( self::PAYPAL_FORM_ACTION ); ?>" method="post" target="_blank" rel="noopener noreferrer">
					<input type="hidden" name="hosted_button_id" value="<?php echo esc_attr( self::PAYPAL_HOSTED_BUTTON_ID ); ?>" />
					<button type="submit" class="button button-secondary"><?php esc_html_e( 'Donate with PayPal', 'hard-guard-security' ); ?></button>
				</form>
			<?php else : ?>
				<p><a class="button button-secondary" href="<?php echo esc_url( $url ); ?>" target="_blank" rel="noopener noreferrer"><?php esc_html_e( 'Donate', 'hard-guard-security' ); ?></a></p>
			<?php endif; ?>
		</div>
		<?php
	}
}
