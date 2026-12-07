<?php
/**
 * Plugin Name:       TECINFOSP Site Security Report
 * Description:       Monitors your WordPress site for signs of intrusion, known vulnerabilities and insecure configuration, and suggests improvements.
 * Version:           0.6.0
 * Requires at least: 6.2
 * Requires PHP:      7.4
 * Author:            TECINFOSP
 * License:           GPL-2.0-or-later
 * License URI:       https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain:       tecinfosp-site-security-report
 *
 * @package Tecinfosp_SSR
 */

defined( 'ABSPATH' ) || exit;

define( 'TECINFOSP_SSR_VERSION', '0.6.0' );
define( 'TECINFOSP_SSR_FILE', __FILE__ );
define( 'TECINFOSP_SSR_DIR', plugin_dir_path( __FILE__ ) );
define( 'TECINFOSP_SSR_CRON_HOOK', 'tecinfosp_ssr_daily_scan' );

/*
 * Address of the TECINFOSP page listing its other systems. While empty, the brand is shown without a link.
 */
if ( ! defined( 'TECINFOSP_SSR_BRAND_URL' ) ) {
	define( 'TECINFOSP_SSR_BRAND_URL', '' );
}

require_once TECINFOSP_SSR_DIR . 'includes/class-tecinfosp-ssr-i18n.php';
require_once TECINFOSP_SSR_DIR . 'includes/class-tecinfosp-ssr-events.php';
require_once TECINFOSP_SSR_DIR . 'includes/class-tecinfosp-ssr-environment.php';
require_once TECINFOSP_SSR_DIR . 'includes/class-tecinfosp-ssr-integrity.php';
require_once TECINFOSP_SSR_DIR . 'includes/class-tecinfosp-ssr-vulnerabilities.php';
require_once TECINFOSP_SSR_DIR . 'includes/class-tecinfosp-ssr-scanner.php';
require_once TECINFOSP_SSR_DIR . 'includes/class-tecinfosp-ssr-admin.php';

/**
 * Activation: create the events table and schedule the daily scan.
 */
function tecinfosp_ssr_activate() {
	Tecinfosp_SSR_Events::install();
	if ( ! wp_next_scheduled( TECINFOSP_SSR_CRON_HOOK ) ) {
		wp_schedule_event( time() + HOUR_IN_SECONDS, 'daily', TECINFOSP_SSR_CRON_HOOK );
	}
}
register_activation_hook( __FILE__, 'tecinfosp_ssr_activate' );

/**
 * Deactivation: remove the scheduled scan.
 */
function tecinfosp_ssr_deactivate() {
	wp_clear_scheduled_hook( TECINFOSP_SSR_CRON_HOOK );
}
register_deactivation_hook( __FILE__, 'tecinfosp_ssr_deactivate' );

/**
 * Daily routine: run a scan and prune old events.
 */
function tecinfosp_ssr_run_daily() {
	Tecinfosp_SSR_Scanner::run();
	Tecinfosp_SSR_Events::prune( 30 );
}
add_action( TECINFOSP_SSR_CRON_HOOK, 'tecinfosp_ssr_run_daily' );

/**
 * When the interface language changes, rescan so the stored report is written in the new language.
 *
 * @param mixed $old_value Previous settings.
 * @param mixed $value     New settings.
 */
function tecinfosp_ssr_on_settings_change( $old_value, $value ) {
	$before = is_array( $old_value ) && isset( $old_value['language'] ) ? $old_value['language'] : 'auto';
	$after  = is_array( $value ) && isset( $value['language'] ) ? $value['language'] : 'auto';
	if ( $before !== $after && Tecinfosp_SSR_Scanner::last() ) {
		Tecinfosp_SSR_I18n::reset();
		Tecinfosp_SSR_Scanner::run();
	}
}
add_action( 'update_option_tecinfosp_ssr_settings', 'tecinfosp_ssr_on_settings_change', 10, 2 );

/**
 * Same as above for the first time the settings are saved.
 *
 * @param string $option Option name.
 * @param mixed  $value  New settings.
 */
function tecinfosp_ssr_on_settings_added( $option, $value ) {
	tecinfosp_ssr_on_settings_change( array(), $value );
}
add_action( 'add_option_tecinfosp_ssr_settings', 'tecinfosp_ssr_on_settings_added', 10, 2 );

Tecinfosp_SSR_I18n::register( 'tecinfosp-site-security-report', TECINFOSP_SSR_DIR . 'languages/' );
Tecinfosp_SSR_Events::init();

if ( is_admin() ) {
	Tecinfosp_SSR_Admin::init();
}
