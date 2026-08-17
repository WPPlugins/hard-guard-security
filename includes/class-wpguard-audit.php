<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/** Registers WordPress activity hooks and converts them into normalized events. */
// phpcs:ignore-file update_modification_detected -- This class records changes to WordPress auto-update options; it does not filter or replace the update process.
final class WPGUARD_Audit {
	private static ?self $instance = null;
	/** @var array<int,array<string,mixed>> */
	private array $deleting_users = array();
	/** @var array<int,array<string,mixed>> */
	private array $deleting_posts = array();

	public static function instance(): self {
		if ( null === self::$instance ) {
			self::$instance = new self();
		}
		return self::$instance;
	}

	private function __construct() {}

	public function hooks(): void {
		add_action( 'wp_logout', array( $this, 'logout' ), 10, 1 );
		add_action( 'user_register', array( $this, 'user_registered' ), 20, 2 );
		add_action( 'delete_user', array( $this, 'before_user_deleted' ), 10, 3 );
		add_action( 'deleted_user', array( $this, 'user_deleted' ), 10, 3 );
		add_action( 'set_user_role', array( $this, 'user_role_changed' ), 10, 3 );
		add_action( 'add_user_role', array( $this, 'user_role_added' ), 10, 2 );
		add_action( 'remove_user_role', array( $this, 'user_role_removed' ), 10, 2 );
		add_action( 'profile_update', array( $this, 'profile_updated' ), 20, 3 );
		add_action( 'after_password_reset', array( $this, 'password_reset' ), 10, 2 );
		add_action( 'destroy_user_session', array( $this, 'session_destroyed' ), 10, 2 );
		add_action( 'destroy_other_sessions', array( $this, 'other_sessions_destroyed' ), 10, 1 );
		add_action( 'destroy_all_sessions', array( $this, 'all_sessions_destroyed' ), 10, 1 );
		add_action( 'add_user_to_blog', array( $this, 'user_added_to_site' ), 10, 3 );
		add_action( 'remove_user_from_blog', array( $this, 'user_removed_from_site' ), 10, 2 );

		add_action( 'activated_plugin', array( $this, 'plugin_activated' ), 10, 2 );
		add_action( 'deactivated_plugin', array( $this, 'plugin_deactivated' ), 10, 2 );
		add_action( 'deleted_plugin', array( $this, 'plugin_deleted' ), 10, 2 );
		add_action( 'switch_theme', array( $this, 'theme_switched' ), 10, 3 );
		add_action( 'deleted_theme', array( $this, 'theme_deleted' ), 10, 2 );
		add_action( 'upgrader_process_complete', array( $this, 'upgrader_complete' ), 10, 2 );
		add_filter( 'upgrader_install_package_result', array( $this, 'upgrader_result' ), 10, 2 );
		add_action( 'automatic_updates_complete', array( $this, 'automatic_updates_complete' ), 10, 1 );

		add_action( 'wp_after_insert_post', array( $this, 'content_saved' ), 20, 4 );
		add_action( 'wp_trash_post', array( $this, 'content_trashed' ), 10, 2 );
		add_action( 'untrashed_post', array( $this, 'content_restored' ), 10, 1 );
		add_action( 'before_delete_post', array( $this, 'before_content_deleted' ), 10, 2 );
		add_action( 'deleted_post', array( $this, 'content_deleted' ), 10, 2 );

		add_action( 'wp_insert_comment', array( $this, 'comment_created' ), 20, 2 );
		add_action( 'transition_comment_status', array( $this, 'comment_status_changed' ), 10, 3 );
		add_action( 'deleted_comment', array( $this, 'comment_deleted' ), 10, 2 );

		add_action( 'updated_option', array( $this, 'option_updated' ), 20, 3 );
		add_action( 'added_option', array( $this, 'option_added' ), 20, 2 );
	}

	public function logout( int $user_id = 0 ): void {
		if ( ! $this->activity_enabled() ) { return; }
		$user = $user_id > 0 ? get_userdata( $user_id ) : wp_get_current_user();
		WPGUARD_Logger::log_event( 'logout', $this->user_event_data( $user, __( 'A user logged out.', 'hard-guard-security' ) ) );
	}

	/** @param array<string,mixed> $userdata */
	public function user_registered( int $user_id, array $userdata = array() ): void {
		if ( ! $this->activity_enabled() ) { return; }
		$user = get_userdata( $user_id );
		if ( ! $user ) {
			return;
		}
		$is_admin = in_array( 'administrator', (array) $user->roles, true );
		WPGUARD_Logger::log_event(
			$is_admin ? 'admin_created' : 'user_created',
			$this->user_event_data(
				$user,
				$is_admin ? __( 'An administrator account was created.', 'hard-guard-security' ) : __( 'A user account was created.', 'hard-guard-security' ),
				array( 'assigned_roles' => array_values( (array) $user->roles ) )
			)
		);
	}

	/** @param WP_User|null $user */
	public function before_user_deleted( int $user_id, ?int $reassign = null, $user = null ): void {
		if ( ! $this->activity_enabled() ) { return; }
		$user = $user instanceof WP_User ? $user : get_userdata( $user_id );
		if ( $user ) {
			$this->deleting_users[ $user_id ] = array( 'login' => (string) $user->user_login, 'roles' => array_values( (array) $user->roles ), 'reassign' => $reassign );
		}
	}

	/** @param WP_User|null $user */
	public function user_deleted( int $user_id, ?int $reassign = null, $user = null ): void {
		if ( ! $this->activity_enabled() ) { return; }
		$data = $this->deleting_users[ $user_id ] ?? array( 'login' => '', 'roles' => array(), 'reassign' => $reassign );
		unset( $this->deleting_users[ $user_id ] );
		WPGUARD_Logger::log_event(
			'user_deleted',
			array(
				'message'     => __( 'A user account was deleted.', 'hard-guard-security' ),
				'object_type' => 'user',
				'object_id'   => (string) $user_id,
				'object_name' => (string) $data['login'],
				'context'     => array( 'roles' => $data['roles'], 'content_reassigned_to' => $data['reassign'] ),
			)
		);
	}

	/** @param string[] $old_roles */
	public function user_role_changed( int $user_id, string $role, array $old_roles ): void {
		if ( ! $this->activity_enabled() ) { return; }
		$user = get_userdata( $user_id );
		if ( ! $user ) {
			return;
		}
		$type = 'user_role_changed';
		if ( 'administrator' === $role && ! in_array( 'administrator', $old_roles, true ) ) {
			$type = 'admin_granted';
		} elseif ( 'administrator' !== $role && in_array( 'administrator', $old_roles, true ) ) {
			$type = 'admin_revoked';
		}
		WPGUARD_Logger::log_event( $type, $this->user_event_data( $user, __( 'A user role was changed.', 'hard-guard-security' ), array( 'old_roles' => array_values( $old_roles ), 'new_roles' => array_values( (array) $user->roles ) ) ) );
	}

	public function user_role_added( int $user_id, string $role ): void {
		if ( ! $this->activity_enabled() ) { return; }
		if ( 'administrator' !== $role ) {
			return;
		}
		$user = get_userdata( $user_id );
		if ( $user ) {
			WPGUARD_Logger::log_event( 'admin_granted', $this->user_event_data( $user, __( 'Administrator privileges were granted.', 'hard-guard-security' ), array( 'role' => $role ) ) );
		}
	}

	public function user_role_removed( int $user_id, string $role ): void {
		if ( ! $this->activity_enabled() ) { return; }
		if ( 'administrator' !== $role ) {
			return;
		}
		$user = get_userdata( $user_id );
		if ( $user ) {
			WPGUARD_Logger::log_event( 'admin_revoked', $this->user_event_data( $user, __( 'Administrator privileges were revoked.', 'hard-guard-security' ), array( 'role' => $role ) ) );
		}
	}

	/** @param array<string,mixed> $userdata */
	public function profile_updated( int $user_id, WP_User $old_user, array $userdata = array() ): void {
		if ( ! $this->activity_enabled() ) { return; }
		$user = get_userdata( $user_id );
		if ( ! $user ) {
			return;
		}
		if ( (string) $old_user->user_email !== (string) $user->user_email ) {
			$email_change = array( 'email' => array( 'old' => (string) $old_user->user_email, 'new' => (string) $user->user_email ) );
			WPGUARD_Logger::log_event( 'user_email_changed', $this->user_event_data( $user, __( 'A user email address was changed.', 'hard-guard-security' ), $email_change ) );
		}
		$profile_changes = array();
		foreach ( array( 'display_name', 'user_nicename' ) as $field ) {
			if ( (string) $old_user->{$field} !== (string) $user->{$field} ) {
				$profile_changes[ $field ] = array( 'old' => (string) $old_user->{$field}, 'new' => (string) $user->{$field} );
			}
		}
		if ( ! empty( $profile_changes ) ) {
			WPGUARD_Logger::log_event( 'user_profile_changed', $this->user_event_data( $user, __( 'A user profile was changed.', 'hard-guard-security' ), $profile_changes ) );
		}
		if ( isset( $userdata['user_pass'] ) && '' !== (string) $userdata['user_pass'] ) {
			WPGUARD_Logger::log_event( 'user_password_changed', $this->user_event_data( $user, __( 'A user password was changed.', 'hard-guard-security' ) ) );
		}
	}

	public function password_reset( WP_User $user, string $new_pass ): void {
		if ( ! $this->activity_enabled() ) { return; }
		WPGUARD_Logger::log_event( 'user_password_changed', $this->user_event_data( $user, __( 'A user password was reset.', 'hard-guard-security' ) ) );
	}

	public function session_destroyed( int $user_id, string $session_token ): void {
		$this->log_session_event( $user_id, 'single' );
	}

	public function other_sessions_destroyed( int $user_id ): void {
		$this->log_session_event( $user_id, 'other' );
	}

	public function all_sessions_destroyed( int $user_id ): void {
		$this->log_session_event( $user_id, 'all' );
	}

	private function log_session_event( int $user_id, string $scope ): void {
		if ( ! $this->activity_enabled() ) { return; }
		$user = get_userdata( $user_id );
		if ( $user ) {
			WPGUARD_Logger::log_event( 'user_session_destroyed', $this->user_event_data( $user, __( 'One or more user sessions were reset.', 'hard-guard-security' ), array( 'scope' => $scope ) ) );
		}
	}

	public function user_added_to_site( int $user_id, string $role, int $blog_id ): void {
		if ( ! $this->activity_enabled() ) { return; }
		$user = get_userdata( $user_id );
		if ( $user ) {
			WPGUARD_Logger::log_event( 'user_added_to_site', $this->user_event_data( $user, __( 'A user was added to a site.', 'hard-guard-security' ), array( 'role' => $role, 'blog_id' => $blog_id ) ) );
		}
	}

	public function user_removed_from_site( int $user_id, int $blog_id ): void {
		if ( ! $this->activity_enabled() ) { return; }
		$user = get_userdata( $user_id );
		if ( $user ) {
			WPGUARD_Logger::log_event( 'user_removed_from_site', $this->user_event_data( $user, __( 'A user was removed from a site.', 'hard-guard-security' ), array( 'blog_id' => $blog_id ) ) );
		}
	}

	public function plugin_activated( string $plugin, bool $network_wide ): void {
		if ( ! $this->activity_enabled() ) { return; }
		$this->log_plugin( 'plugin_activated', $plugin, __( 'A plugin was activated.', 'hard-guard-security' ), array( 'network_wide' => $network_wide ) );
	}

	public function plugin_deactivated( string $plugin, bool $network_wide ): void {
		if ( ! $this->activity_enabled() ) { return; }
		$this->log_plugin( 'plugin_deactivated', $plugin, __( 'A plugin was deactivated.', 'hard-guard-security' ), array( 'network_wide' => $network_wide ) );
	}

	public function plugin_deleted( string $plugin_file, bool $deleted ): void {
		if ( ! $this->activity_enabled() ) { return; }
		if ( $deleted ) {
			$this->log_plugin( 'plugin_deleted', $plugin_file, __( 'A plugin was deleted.', 'hard-guard-security' ) );
		}
	}

	public function theme_switched( string $new_name, WP_Theme $new_theme, WP_Theme $old_theme ): void {
		if ( ! $this->activity_enabled() ) { return; }
		WPGUARD_Logger::log_event(
			'theme_activated',
			array(
				'message'     => __( 'The active theme was changed.', 'hard-guard-security' ),
				'object_type' => 'theme',
				'object_id'   => (string) $new_theme->get_stylesheet(),
				'object_name' => $new_name,
				'context'     => array( 'old_theme' => (string) $old_theme->get( 'Name' ), 'new_theme' => $new_name ),
			)
		);
	}

	public function theme_deleted( string $stylesheet, bool $deleted ): void {
		if ( ! $this->activity_enabled() ) { return; }
		if ( $deleted ) {
			WPGUARD_Logger::log_event( 'theme_deleted', array( 'message' => __( 'A theme was deleted.', 'hard-guard-security' ), 'object_type' => 'theme', 'object_id' => $stylesheet, 'object_name' => $stylesheet ) );
		}
	}

	/** @param object $upgrader @param array<string,mixed> $hook_extra */
	public function upgrader_complete( $upgrader, array $hook_extra ): void {
		if ( ! $this->activity_enabled() ) { return; }
		$action = sanitize_key( (string) ( $hook_extra['action'] ?? '' ) );
		$type = sanitize_key( (string) ( $hook_extra['type'] ?? '' ) );
		if ( ! in_array( $action, array( 'install', 'update' ), true ) || ! in_array( $type, array( 'plugin', 'theme', 'core' ), true ) ) {
			return;
		}
		$automatic = ! empty( $hook_extra['automatic'] );
		if ( 'core' === $type ) {
			WPGUARD_Logger::log_event( 'core_updated', array( 'message' => __( 'WordPress Core was updated.', 'hard-guard-security' ), 'object_type' => 'core', 'object_id' => get_bloginfo( 'version' ), 'object_name' => 'WordPress', 'context' => array( 'update_type' => $automatic ? 'automatic' : 'manual' ) ) );
			return;
		}
		$items = array();
		if ( 'plugin' === $type ) {
			$items = isset( $hook_extra['plugins'] ) ? (array) $hook_extra['plugins'] : array( (string) ( $hook_extra['plugin'] ?? '' ) );
		} else {
			$items = isset( $hook_extra['themes'] ) ? (array) $hook_extra['themes'] : array( (string) ( $hook_extra['theme'] ?? '' ) );
		}
		foreach ( array_filter( $items ) as $item ) {
			$event = $type . '_' . ( 'install' === $action ? 'installed' : 'updated' );
			/* translators: %s: runtime value shown in this message. */
			WPGUARD_Logger::log_event( $event, array( 'message' => sprintf( 'plugin' === $type ? __( 'Plugin %s completed.', 'hard-guard-security' ) : __( 'Theme %s completed.', 'hard-guard-security' ), $action ), 'object_type' => $type, 'object_id' => (string) $item, 'object_name' => $this->software_name( $type, (string) $item ), 'context' => array( 'update_type' => $automatic ? 'automatic' : 'manual' ) ) );
		}
	}

	/** @param mixed $result @param array<string,mixed> $hook_extra @return mixed */
	public function upgrader_result( $result, array $hook_extra ) {
		if ( ! $this->activity_enabled() ) { return $result; }
		if ( ! is_wp_error( $result ) ) {
			return $result;
		}
		$type = sanitize_key( (string) ( $hook_extra['type'] ?? '' ) );
		if ( ! in_array( $type, array( 'plugin', 'theme', 'core' ), true ) ) {
			return $result;
		}
		$event = 'core' === $type ? 'core_update_failed' : $type . '_update_failed';
		$item = (string) ( $hook_extra[ $type ] ?? $hook_extra['plugin'] ?? $hook_extra['theme'] ?? 'WordPress' );
		WPGUARD_Logger::log_event( $event, array( 'message' => $result->get_error_message(), 'object_type' => $type, 'object_id' => $item, 'object_name' => $this->software_name( $type, $item ), 'result' => 'failed', 'context' => array( 'error_code' => $result->get_error_code() ) ) );
		return $result;
	}

	/** @param array<string,mixed> $results */
	public function automatic_updates_complete( array $results ): void {
		if ( ! $this->activity_enabled() ) { return; }
		foreach ( array( 'core', 'plugin', 'theme' ) as $type ) {
			foreach ( (array) ( $results[ $type ] ?? array() ) as $update ) {
				$result = is_object( $update ) && isset( $update->result ) ? $update->result : null;
				if ( ! is_wp_error( $result ) ) {
					continue;
				}
				$item = 'WordPress';
				if ( is_object( $update ) && isset( $update->item ) ) {
					$update_item = $update->item;
					if ( is_object( $update_item ) ) {
						$item = (string) ( $update_item->{$type} ?? $update_item->plugin ?? $update_item->theme ?? $update_item->current ?? 'WordPress' );
					} elseif ( is_array( $update_item ) ) {
						$item = (string) ( $update_item[ $type ] ?? $update_item['plugin'] ?? $update_item['theme'] ?? $update_item['current'] ?? 'WordPress' );
					}
				}
				$event = 'core' === $type ? 'core_update_failed' : $type . '_update_failed';
				WPGUARD_Logger::log_event( $event, array( 'message' => $result->get_error_message(), 'object_type' => $type, 'object_id' => $item, 'object_name' => $this->software_name( $type, $item ), 'source' => 'cron', 'result' => 'failed', 'context' => array( 'update_type' => 'automatic', 'error_code' => $result->get_error_code() ) ) );
			}
		}
	}

	/** @param WP_Post|null $post_before */
	public function content_saved( int $post_id, WP_Post $post, bool $update, $post_before ): void {
		if ( ! WPGUARD_Settings::get( 'audit_log_enabled' ) || ! WPGUARD_Settings::get( 'audit_log_content' ) || ! $this->track_post( $post ) ) {
			return;
		}
		$context = array( 'post_type' => $post->post_type, 'status' => $post->post_status );
		$event = 'content_created';
		if ( ! $update ) {
			$event = 'publish' === $post->post_status ? 'content_published' : 'content_created';
		} else {
			$event = 'content_updated';
			$changed = array();
			if ( $post_before instanceof WP_Post ) {
				foreach ( array( 'post_title', 'post_status', 'post_author', 'post_name', 'post_password', 'comment_status', 'ping_status' ) as $field ) {
					if ( (string) $post_before->{$field} !== (string) $post->{$field} ) {
						$changed[] = $field;
					}
				}
				$context['old_status'] = $post_before->post_status;
				$context['new_status'] = $post->post_status;
			}
			$context['changed_fields'] = $changed;
			if ( 'publish' !== (string) ( $context['old_status'] ?? '' ) && 'publish' === $post->post_status ) {
				$event = 'content_published';
			}
		}
		WPGUARD_Logger::log_event( $event, array( 'message' => __( 'WordPress content was saved.', 'hard-guard-security' ), 'object_type' => $post->post_type, 'object_id' => (string) $post_id, 'object_name' => (string) $post->post_title, 'context' => $context ) );
	}

	public function content_trashed( int $post_id, string $previous_status = '' ): void {
		$this->log_post_action( 'content_trashed', $post_id, __( 'Content was moved to trash.', 'hard-guard-security' ), array( 'previous_status' => $previous_status ) );
	}

	public function content_restored( int $post_id ): void {
		$this->log_post_action( 'content_restored', $post_id, __( 'Content was restored from trash.', 'hard-guard-security' ) );
	}

	public function before_content_deleted( int $post_id, WP_Post $post ): void {
		if ( ! $this->activity_enabled() || ! WPGUARD_Settings::get( 'audit_log_content' ) ) { return; }
		if ( $this->track_post( $post ) ) {
			$this->deleting_posts[ $post_id ] = array( 'title' => $post->post_title, 'type' => $post->post_type, 'status' => $post->post_status );
		}
	}

	public function content_deleted( int $post_id, WP_Post $post ): void {
		if ( ! WPGUARD_Settings::get( 'audit_log_enabled' ) || ! WPGUARD_Settings::get( 'audit_log_content' ) ) {
			return;
		}
		$data = $this->deleting_posts[ $post_id ] ?? array( 'title' => $post->post_title, 'type' => $post->post_type, 'status' => $post->post_status );
		unset( $this->deleting_posts[ $post_id ] );
		WPGUARD_Logger::log_event( 'content_deleted', array( 'message' => __( 'Content was permanently deleted.', 'hard-guard-security' ), 'object_type' => (string) $data['type'], 'object_id' => (string) $post_id, 'object_name' => (string) $data['title'], 'context' => array( 'status' => $data['status'] ) ) );
	}

	public function comment_created( int $comment_id, WP_Comment $comment ): void {
		if ( ! WPGUARD_Settings::get( 'audit_log_enabled' ) || ! WPGUARD_Settings::get( 'audit_log_comments' ) ) {
			return;
		}
		WPGUARD_Logger::log_event( 'comment_created', array( 'message' => __( 'A comment was created.', 'hard-guard-security' ), 'object_type' => 'comment', 'object_id' => (string) $comment_id, 'object_name' => (string) $comment->comment_author, 'context' => array( 'post_id' => (int) $comment->comment_post_ID, 'status' => (string) $comment->comment_approved ) ) );
	}

	public function comment_status_changed( string $new_status, string $old_status, WP_Comment $comment ): void {
		if ( ! WPGUARD_Settings::get( 'audit_log_enabled' ) || ! WPGUARD_Settings::get( 'audit_log_comments' ) || $new_status === $old_status ) {
			return;
		}
		WPGUARD_Logger::log_event( 'comment_status_changed', array( 'message' => __( 'A comment status was changed.', 'hard-guard-security' ), 'object_type' => 'comment', 'object_id' => (string) $comment->comment_ID, 'object_name' => (string) $comment->comment_author, 'context' => array( 'old_status' => $old_status, 'new_status' => $new_status, 'post_id' => (int) $comment->comment_post_ID ) ) );
	}

	public function comment_deleted( int $comment_id, WP_Comment $comment ): void {
		if ( WPGUARD_Settings::get( 'audit_log_enabled' ) && WPGUARD_Settings::get( 'audit_log_comments' ) ) {
			WPGUARD_Logger::log_event( 'comment_deleted', array( 'message' => __( 'A comment was deleted.', 'hard-guard-security' ), 'object_type' => 'comment', 'object_id' => (string) $comment_id, 'object_name' => (string) $comment->comment_author, 'context' => array( 'post_id' => (int) $comment->comment_post_ID ) ) );
		}
	}

	/** @param mixed $old_value @param mixed $value */
	public function option_updated( string $option, $old_value, $value ): void {
		$this->log_option_change( $option, $old_value, $value, false );
	}

	/** @param mixed $value */
	public function option_added( string $option, $value ): void {
		$this->log_option_change( $option, null, $value, true );
	}

	/** @param mixed $old_value @param mixed $value */
	private function log_option_change( string $option, $old_value, $value, bool $added ): void {
		if ( ! WPGUARD_Settings::get( 'audit_log_enabled' ) || ! WPGUARD_Settings::get( 'audit_log_settings' ) ) {
			return;
		}
		if ( WPGUARD_Settings::OPTION === $option ) {
			$old = is_array( $old_value ) ? $old_value : array();
			$new = is_array( $value ) ? $value : array();
			$changed = array_keys( array_diff_assoc( $new, $old ) );
			$changed = array_values( array_filter( $changed, static function ( $key ): bool { return false === stripos( (string) $key, 'password' ) && false === stripos( (string) $key, 'secret' ); } ) );
			if ( empty( $changed ) ) {
				return;
			}
			WPGUARD_Logger::log_event( 'wpguard_settings_changed', array( 'message' => __( 'Hard Guard Security security settings were changed.', 'hard-guard-security' ), 'object_type' => 'setting', 'object_id' => $option, 'object_name' => 'Hard Guard Security', 'context' => array( 'changed_keys' => array_slice( $changed, 0, 100 ) ) ) );
			return;
		}
		$plugin_auto_updates_option = 'auto_update_' . 'plugins';
		$theme_auto_updates_option  = 'auto_update_' . 'themes';
		$tracked = array( 'admin_email', 'users_can_register', 'default_role', 'siteurl', 'home', 'permalink_structure', 'blog_public', 'default_comment_status', 'active_plugins', 'template', 'stylesheet', $plugin_auto_updates_option, $theme_auto_updates_option );
		if ( ! in_array( $option, $tracked, true ) ) {
			return;
		}
		WPGUARD_Logger::log_event( 'wordpress_setting_changed', array( 'message' => __( 'A security-relevant WordPress setting was changed.', 'hard-guard-security' ), 'object_type' => 'setting', 'object_id' => $option, 'object_name' => $option, 'context' => array( 'operation' => $added ? 'added' : 'updated', 'old_value' => $this->safe_setting_value( $option, $old_value ), 'new_value' => $this->safe_setting_value( $option, $value ) ) ) );
	}

	private function activity_enabled(): bool {
		return (bool) WPGUARD_Settings::get( 'audit_log_enabled' );
	}

	/** @param WP_User|false|null $user @param array<string,mixed> $context @return array<string,mixed> */
	private function user_event_data( $user, string $message, array $context = array() ): array {
		if ( ! $user instanceof WP_User ) {
			return array( 'message' => $message, 'object_type' => 'user', 'context' => $context );
		}
		return array( 'message' => $message, 'object_type' => 'user', 'object_id' => (string) $user->ID, 'object_name' => (string) $user->user_login, 'context' => array_merge( array( 'target_user_id' => (int) $user->ID, 'target_username' => (string) $user->user_login, 'roles' => array_values( (array) $user->roles ) ), $context ) );
	}

	/** @param array<string,mixed> $context */
	private function log_plugin( string $event, string $plugin, string $message, array $context = array() ): void {
		WPGUARD_Logger::log_event( $event, array( 'message' => $message, 'object_type' => 'plugin', 'object_id' => $plugin, 'object_name' => $this->software_name( 'plugin', $plugin ), 'context' => $context ) );
	}

	private function software_name( string $type, string $item ): string {
		if ( 'plugin' === $type ) {
			if ( ! function_exists( 'get_plugins' ) ) {
				$include = WPGUARD_Filesystem::admin_path( 'includes/plugin.php' );
				if ( '' !== $include && is_readable( $include ) ) {
					require_once $include;
				}
			}
			if ( function_exists( 'get_plugins' ) ) {
				$plugins = get_plugins();
				if ( isset( $plugins[ $item ]['Name'] ) && '' !== (string) $plugins[ $item ]['Name'] ) {
					return (string) $plugins[ $item ]['Name'];
				}
			}
		}
		if ( 'theme' === $type ) {
			$theme = wp_get_theme( $item );
			if ( $theme->exists() ) {
				return (string) $theme->get( 'Name' );
			}
		}
		return '' !== $item ? $item : 'WordPress';
	}

	private function track_post( WP_Post $post ): bool {
		if ( wp_is_post_revision( $post->ID ) || wp_is_post_autosave( $post->ID ) ) {
			return false;
		}
		return ! in_array( $post->post_type, array( 'revision', 'nav_menu_item', 'custom_css', 'customize_changeset', 'oembed_cache', 'user_request' ), true );
	}

	/** @param array<string,mixed> $context */
	private function log_post_action( string $event, int $post_id, string $message, array $context = array() ): void {
		if ( ! WPGUARD_Settings::get( 'audit_log_enabled' ) || ! WPGUARD_Settings::get( 'audit_log_content' ) ) {
			return;
		}
		$post = get_post( $post_id );
		if ( $post && $this->track_post( $post ) ) {
			WPGUARD_Logger::log_event( $event, array( 'message' => $message, 'object_type' => $post->post_type, 'object_id' => (string) $post_id, 'object_name' => (string) $post->post_title, 'context' => array_merge( array( 'post_type' => $post->post_type, 'status' => $post->post_status ), $context ) ) );
		}
	}

	/** @param mixed $value @return mixed */
	private function safe_setting_value( string $option, $value ) {
		if ( in_array( $option, array( 'active_plugins', 'auto_update_' . 'plugins', 'auto_update_' . 'themes' ), true ) ) {
			return is_array( $value ) ? array_values( array_map( 'sanitize_text_field', $value ) ) : array();
		}
		if ( is_bool( $value ) || is_int( $value ) || is_float( $value ) || null === $value ) {
			return $value;
		}
		return substr( sanitize_text_field( (string) $value ), 0, 500 );
	}
}
