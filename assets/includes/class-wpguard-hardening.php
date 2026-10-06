<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class WPGUARD_Hardening {
	public function hooks(): void {
		if ( WPGUARD_Settings::get( 'hide_generator' ) ) {
			remove_action( 'wp_head', 'wp_generator' );
			remove_action( 'wp_head', 'rsd_link' );
			remove_action( 'wp_head', 'wlwmanifest_link' );
			add_filter( 'the_generator', '__return_empty_string' );
		}
		if ( WPGUARD_Settings::get( 'disable_feeds' ) ) {
			remove_action( 'wp_head', 'feed_links', 2 );
			remove_action( 'wp_head', 'feed_links_extra', 3 );
			add_filter( 'feed_links_show_posts_feed', '__return_false', PHP_INT_MAX );
			add_filter( 'feed_links_show_comments_feed', '__return_false', PHP_INT_MAX );
			add_filter( 'feed_links_extra_show_post_comments_feed', '__return_false', PHP_INT_MAX );
			add_action( 'template_redirect', array( $this, 'block_public_feed_request' ), 0 );
		}

		if ( WPGUARD_Settings::get( 'remove_asset_versions' ) ) {
			add_filter( 'style_loader_src', array( $this, 'remove_version_arg' ), 999 );
			add_filter( 'script_loader_src', array( $this, 'remove_version_arg' ), 999 );
		}

		if ( WPGUARD_System_Tweaks::runtime_setting_enabled( 'disable_xmlrpc' ) ) {
			/*
			 * xmlrpc_enabled alone disables only authenticated XML-RPC methods.
			 * Emptying xmlrpc_methods removes the exposed method registry, while the
			 * early request guard below blocks the endpoint itself on every server.
			 */
			add_filter( 'xmlrpc_enabled', '__return_false' );
			add_filter( 'xmlrpc_methods', '__return_empty_array', PHP_INT_MAX );
			add_action( 'init', array( $this, 'block_xmlrpc_request' ), 0 );
			add_filter( 'wp_headers', array( $this, 'remove_pingback_header' ), PHP_INT_MAX );
			remove_action( 'wp_head', 'rsd_link' );
		}

		if ( WPGUARD_System_Tweaks::runtime_setting_enabled( 'tweak_disable_rest_users_api' ) ) {
			add_filter( 'rest_endpoints', array( $this, 'filter_public_rest_user_endpoints' ), PHP_INT_MAX );
			add_filter( 'rest_pre_dispatch', array( $this, 'block_public_rest_users_request' ), 9, 3 );
		}

		if ( WPGUARD_System_Tweaks::runtime_setting_enabled( 'tweak_disable_user_enumeration' ) ) {
			add_action( 'template_redirect', array( $this, 'block_public_author_archives' ), 0 );
			add_filter( 'wp_sitemaps_add_provider', array( $this, 'remove_user_sitemap_provider' ), 10, 2 );
		}
	}

	/**
	 * Hide native public WordPress feeds without affecting normal front-end,
	 * REST API, admin, or authenticated application traffic.
	 */
	public function block_public_feed_request(): void {
		if ( ! function_exists( 'is_feed' ) || ! is_feed() ) {
			return;
		}

		global $wp_query;
		if ( is_object( $wp_query ) && method_exists( $wp_query, 'set_404' ) ) {
			$wp_query->set_404();
		}

		status_header( 404 );
		nocache_headers();
		if ( ! headers_sent() ) {
			header( 'X-Robots-Tag: noindex, nofollow', true );
		}

		wp_die(
			esc_html__( 'RSS and Atom feeds are disabled on this website.', 'hard-guard-security' ),
			esc_html__( 'Feed not available', 'hard-guard-security' ),
			array( 'response' => 404 )
		);
	}

	public function remove_version_arg( string $src ): string {
		return remove_query_arg( 'ver', $src );
	}

	/**
	 * Return a direct HTTP 403 for xmlrpc.php even when no web-server rule can
	 * be installed (for example on Nginx before the manual snippet is added).
	 */
	public function block_xmlrpc_request(): void {
		if ( ! defined( 'XMLRPC_REQUEST' ) || ! XMLRPC_REQUEST ) {
			return;
		}

		status_header( 403 );
		nocache_headers();
		if ( ! headers_sent() ) {
			header( 'Content-Type: text/plain; charset=UTF-8' );
			header( 'X-Robots-Tag: noindex, nofollow', true );
		}
		echo esc_html__( 'XML-RPC access is disabled by Hard Guard Security.', 'hard-guard-security' );
		exit;
	}

	/** @param array<string,string> $headers
	 *  @return array<string,string>
	 */
	public function remove_pingback_header( array $headers ): array {
		unset( $headers['X-Pingback'], $headers['x-pingback'] );
		return $headers;
	}

	/**
	 * Hide the core /wp/v2/users routes from the public REST index and route
	 * matcher. Authenticated requests remain available for legitimate tools.
	 *
	 * @param array<string,mixed> $endpoints
	 * @return array<string,mixed>
	 */
	public function filter_public_rest_user_endpoints( array $endpoints ): array {
		if ( is_user_logged_in() ) {
			return $endpoints;
		}

		foreach ( array_keys( $endpoints ) as $route ) {
			if ( 1 === preg_match( '#^/wp/v2/users(?:/|$)#', (string) $route ) ) {
				unset( $endpoints[ $route ] );
			}
		}
		return $endpoints;
	}

	/**
	 * Defence-in-depth for direct and batch REST requests. Returning a 404
	 * avoids confirming that a public user endpoint exists.
	 *
	 * @param mixed $result
	 * @param mixed $server
	 * @param mixed $request
	 * @return mixed
	 */
	public function block_public_rest_users_request( $result, $server, $request ) {
		unset( $server );
		if ( null !== $result || is_user_logged_in() || ! is_object( $request ) || ! method_exists( $request, 'get_route' ) ) {
			return $result;
		}

		$route = (string) $request->get_route();
		if ( 1 !== preg_match( '#^/wp/v2/users(?:/|$)#', $route ) ) {
			return $result;
		}

		return new WP_Error(
			'wpguard_rest_users_disabled',
			__( 'The public REST users API is disabled.', 'hard-guard-security' ),
			array( 'status' => 404 )
		);
	}

	/**
	 * Prevent anonymous author-ID and author-slug archive requests from
	 * disclosing account slugs. This intentionally disables public author
	 * archive pages while the option is active.
	 */
	public function block_public_author_archives(): void {
		if ( is_user_logged_in() || ! function_exists( 'is_author' ) || ! is_author() ) {
			return;
		}

		global $wp_query;
		if ( is_object( $wp_query ) && method_exists( $wp_query, 'set_404' ) ) {
			$wp_query->set_404();
		}
		status_header( 404 );
		nocache_headers();

		$template = function_exists( 'get_404_template' ) ? get_404_template() : '';
		if ( is_string( $template ) && '' !== $template && is_readable( $template ) ) {
			include $template;
			exit;
		}

		wp_die(
			esc_html__( 'The requested page was not found.', 'hard-guard-security' ),
			esc_html__( 'Not found', 'hard-guard-security' ),
			array( 'response' => 404 )
		);
	}

	/**
	 * Remove the native WordPress user sitemap, which otherwise publishes
	 * author archive URLs for accounts with public posts.
	 *
	 * @param mixed  $provider
	 * @param string $name
	 * @return mixed
	 */
	public function remove_user_sitemap_provider( $provider, string $name ) {
		return 'users' === $name ? false : $provider;
	}
}
