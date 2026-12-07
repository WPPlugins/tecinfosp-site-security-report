<?php
/**
 * Uninstall: remove everything the plugin stored.
 *
 * @package Tecinfosp_SSR
 */

defined( 'WP_UNINSTALL_PLUGIN' ) || exit;

global $wpdb;

wp_clear_scheduled_hook( 'tecinfosp_ssr_daily_scan' );

delete_option( 'tecinfosp_ssr_last_scan' );
delete_option( 'tecinfosp_ssr_settings' );
delete_option( 'tecinfosp_ssr_acknowledged' );

// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.DirectDatabaseQuery.SchemaChange
$wpdb->query( $wpdb->prepare( 'DROP TABLE IF EXISTS %i', $wpdb->prefix . 'tecinfosp_ssr_events' ) );

// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
$wpdb->query(
	$wpdb->prepare(
		'DELETE FROM %i WHERE option_name LIKE %s OR option_name LIKE %s',
		$wpdb->options,
		$wpdb->esc_like( '_transient_tecinfosp_ssr_' ) . '%',
		$wpdb->esc_like( '_transient_timeout_tecinfosp_ssr_' ) . '%'
	)
);
