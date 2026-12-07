<?php
/**
 * Platform checks: versions, configuration and hardening.
 *
 * @package Tecinfosp_SSR
 */

defined( 'ABSPATH' ) || exit;

/**
 * Inspects the WordPress installation and server configuration.
 */
class Tecinfosp_SSR_Environment {

	/**
	 * Run all environment checks.
	 *
	 * @return array
	 */
	public static function findings() {
		$findings = array();

		// WordPress core update pending.
		$core = get_site_transient( 'update_core' );
		if ( isset( $core->updates[0]->response, $core->updates[0]->current ) && 'upgrade' === $core->updates[0]->response ) {
			$findings[] = array(
				'id'             => 'core_outdated',
				'severity'       => 'high',
				'title'          => __( 'WordPress is out of date', 'tecinfosp-site-security-report' ),
				/* translators: 1: installed version, 2: latest version. */
				'description'    => sprintf( __( 'Installed version: %1$s. Latest version: %2$s.', 'tecinfosp-site-security-report' ), get_bloginfo( 'version' ), $core->updates[0]->current ),
				'recommendation' => __( 'Back up the site and update WordPress. Most core releases include security fixes.', 'tecinfosp-site-security-report' ),
			);
		}

		// PHP version.
		if ( version_compare( PHP_VERSION, '7.4', '<' ) ) {
			$php_severity = 'critical';
		} elseif ( version_compare( PHP_VERSION, '8.2', '<' ) ) {
			$php_severity = 'medium';
		} else {
			$php_severity = '';
		}
		if ( $php_severity ) {
			$findings[] = array(
				'id'             => 'php_outdated',
				'severity'       => $php_severity,
				'title'          => __( 'PHP version no longer receives security fixes', 'tecinfosp-site-security-report' ),
				/* translators: %s: PHP version. */
				'description'    => sprintf( __( 'The server runs PHP %s.', 'tecinfosp-site-security-report' ), PHP_VERSION ),
				'recommendation' => __( 'Ask your host to move the site to a PHP version that still has security support.', 'tecinfosp-site-security-report' ),
			);
		}

		// HTTPS.
		if ( 'https' !== wp_parse_url( home_url(), PHP_URL_SCHEME ) ) {
			$findings[] = array(
				'id'             => 'no_https',
				'severity'       => 'high',
				'title'          => __( 'The site does not use HTTPS', 'tecinfosp-site-security-report' ),
				'description'    => __( 'Passwords and session cookies travel unencrypted and can be intercepted.', 'tecinfosp-site-security-report' ),
				'recommendation' => __( 'Install an SSL certificate and change the site address to https:// in Settings > General.', 'tecinfosp-site-security-report' ),
			);
		}

		// Debug output shown to visitors.
		if ( defined( 'WP_DEBUG' ) && WP_DEBUG && ( ! defined( 'WP_DEBUG_DISPLAY' ) || WP_DEBUG_DISPLAY ) ) {
			$findings[] = array(
				'id'             => 'debug_display',
				'severity'       => 'medium',
				'title'          => __( 'Debug messages are shown to visitors', 'tecinfosp-site-security-report' ),
				'description'    => __( 'Error messages can reveal file paths and other details that help an attacker.', 'tecinfosp-site-security-report' ),
				'recommendation' => __( 'Set WP_DEBUG to false in wp-config.php, or set WP_DEBUG_DISPLAY to false and log errors instead.', 'tecinfosp-site-security-report' ),
			);
		}

		// Debug log readable from the web.
		if ( file_exists( WP_CONTENT_DIR . '/debug.log' ) ) {
			$findings[] = array(
				'id'             => 'debug_log',
				'severity'       => 'medium',
				'title'          => __( 'A debug.log file exists in wp-content', 'tecinfosp-site-security-report' ),
				'description'    => __( 'On most servers this file can be opened by anyone who knows its address.', 'tecinfosp-site-security-report' ),
				'recommendation' => __( 'Delete the file, or move the log outside the public folder with the WP_DEBUG_LOG constant.', 'tecinfosp-site-security-report' ),
			);
		}

		// Built-in file editor.
		if ( ! defined( 'DISALLOW_FILE_EDIT' ) || ! DISALLOW_FILE_EDIT ) {
			$findings[] = array(
				'id'             => 'file_edit',
				'severity'       => 'low',
				'title'          => __( 'The theme and plugin file editor is enabled', 'tecinfosp-site-security-report' ),
				'description'    => __( 'Anyone who gets into an administrator account can run PHP code through the editor.', 'tecinfosp-site-security-report' ),
				'recommendation' => __( "Add define( 'DISALLOW_FILE_EDIT', true ); to wp-config.php.", 'tecinfosp-site-security-report' ),
			);
		}

		// Default "admin" username.
		if ( username_exists( 'admin' ) ) {
			$findings[] = array(
				'id'             => 'admin_username',
				'severity'       => 'medium',
				'title'          => __( 'An account uses the username "admin"', 'tecinfosp-site-security-report' ),
				'description'    => __( 'It is the first username that automated attacks try.', 'tecinfosp-site-security-report' ),
				'recommendation' => __( 'Create a new administrator with a different username, log in with it and delete the "admin" account.', 'tecinfosp-site-security-report' ),
			);
		}

		// wp-config.php readable by every user on the server.
		$config = file_exists( ABSPATH . 'wp-config.php' ) ? ABSPATH . 'wp-config.php' : dirname( ABSPATH ) . '/wp-config.php';
		if ( file_exists( $config ) && ( fileperms( $config ) & 0004 ) ) {
			$findings[] = array(
				'id'             => 'config_perms',
				'severity'       => 'low',
				'title'          => __( 'wp-config.php can be read by other users on the server', 'tecinfosp-site-security-report' ),
				'description'    => __( 'The file holds the database password and secret keys.', 'tecinfosp-site-security-report' ),
				'recommendation' => __( 'Set the file permissions to 640 or 600, if your host allows it.', 'tecinfosp-site-security-report' ),
			);
		}

		// Inactive plugins still installed.
		if ( ! function_exists( 'get_plugins' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}
		$inactive = array();
		foreach ( get_plugins() as $file => $data ) {
			if ( ! is_plugin_active( $file ) ) {
				$inactive[] = $data['Name'];
			}
		}
		if ( $inactive ) {
			$findings[] = array(
				'id'             => 'inactive_plugins',
				'severity'       => 'low',
				'title'          => __( 'Inactive plugins are still installed', 'tecinfosp-site-security-report' ),
				'description'    => __( 'The code of an inactive plugin can still be reached and exploited.', 'tecinfosp-site-security-report' ),
				'recommendation' => __( 'Delete the plugins you do not use.', 'tecinfosp-site-security-report' ),
				'items'          => $inactive,
			);
		}

		return $findings;
	}
}
