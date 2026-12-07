<?php
/**
 * Plugin and theme vulnerability checks.
 *
 * @package Tecinfosp_SSR
 */

defined( 'ABSPATH' ) || exit;

/**
 * Flags outdated, abandoned, closed and known-vulnerable plugins and themes.
 */
class Tecinfosp_SSR_Vulnerabilities {

	/**
	 * Run the checks.
	 *
	 * @return array
	 */
	public static function findings() {
		if ( ! function_exists( 'get_plugins' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}

		$settings = get_option( 'tecinfosp_ssr_settings', array() );
		$token    = isset( $settings['wpscan_token'] ) ? (string) $settings['wpscan_token'] : '';
		$updates  = get_site_transient( 'update_plugins' );

		$outdated   = array();
		$closed     = array();
		$abandoned  = array();
		$vulnerable = array();
		$use_wpscan = '' !== $token;

		foreach ( get_plugins() as $file => $data ) {
			$slug    = dirname( $file );
			$slug    = '.' === $slug ? basename( $file, '.php' ) : $slug;
			$name    = $data['Name'];
			$version = $data['Version'];

			if ( isset( $updates->response[ $file ]->new_version ) ) {
				/* translators: 1: plugin name, 2: installed version, 3: available version. */
				$outdated[] = sprintf( __( '%1$s: %2$s installed, %3$s available', 'tecinfosp-site-security-report' ), $name, $version, $updates->response[ $file ]->new_version );
			}

			$info = self::directory_info( $slug );
			if ( 'closed' === $info['status'] ) {
				$closed[] = $name;
			} elseif ( 'ok' === $info['status'] && $info['last_updated'] && $info['last_updated'] < time() - 2 * YEAR_IN_SECONDS ) {
				/* translators: 1: plugin name, 2: date of last update. */
				$abandoned[] = sprintf( __( '%1$s: last updated %2$s', 'tecinfosp-site-security-report' ), $name, wp_date( get_option( 'date_format' ), $info['last_updated'] ) );
			}

			if ( $use_wpscan ) {
				$known = self::wpscan( $slug, $token );
				if ( null === $known ) {
					$use_wpscan = false; // Quota reached or token rejected: stop asking for this scan.
					continue;
				}
				foreach ( $known as $vuln ) {
					if ( '' === $vuln['fixed_in'] ) {
						/* translators: 1: plugin name, 2: vulnerability title. */
						$vulnerable[] = sprintf( __( '%1$s: %2$s (no fix released)', 'tecinfosp-site-security-report' ), $name, $vuln['title'] );
					} elseif ( version_compare( $version, $vuln['fixed_in'], '<' ) ) {
						/* translators: 1: plugin name, 2: vulnerability title, 3: version with the fix. */
						$vulnerable[] = sprintf( __( '%1$s: %2$s (fixed in %3$s)', 'tecinfosp-site-security-report' ), $name, $vuln['title'], $vuln['fixed_in'] );
					}
				}
			}
		}

		$findings = array();

		if ( $vulnerable ) {
			$findings[] = array(
				'id'             => 'plugins_vulnerable',
				'severity'       => 'critical',
				'title'          => __( 'Plugins with known vulnerabilities', 'tecinfosp-site-security-report' ),
				'description'    => __( 'The installed versions of these plugins have publicly documented security flaws.', 'tecinfosp-site-security-report' ),
				'recommendation' => __( 'Update to the fixed version right away. If no fix exists, deactivate and delete the plugin and look for an alternative.', 'tecinfosp-site-security-report' ),
				'items'          => $vulnerable,
			);
		}

		if ( $closed ) {
			$findings[] = array(
				'id'             => 'plugins_closed',
				'severity'       => 'high',
				'title'          => __( 'Plugins removed from the WordPress.org directory', 'tecinfosp-site-security-report' ),
				'description'    => __( 'These plugins were closed in the official directory, which often happens because of an unresolved security issue. They will not receive updates.', 'tecinfosp-site-security-report' ),
				'recommendation' => __( 'Replace them with maintained alternatives.', 'tecinfosp-site-security-report' ),
				'items'          => $closed,
			);
		}

		if ( $outdated ) {
			$findings[] = array(
				'id'             => 'plugins_outdated',
				'severity'       => 'medium',
				'title'          => __( 'Plugins with updates available', 'tecinfosp-site-security-report' ),
				'description'    => __( 'Outdated plugins are the most common way WordPress sites get compromised.', 'tecinfosp-site-security-report' ),
				'recommendation' => __( 'Back up the site and update these plugins. Consider enabling automatic updates.', 'tecinfosp-site-security-report' ),
				'items'          => $outdated,
			);
		}

		if ( $abandoned ) {
			$findings[] = array(
				'id'             => 'plugins_abandoned',
				'severity'       => 'medium',
				'title'          => __( 'Plugins not updated in over two years', 'tecinfosp-site-security-report' ),
				'description'    => __( 'Plugins without maintenance are unlikely to get a fix if a flaw is discovered.', 'tecinfosp-site-security-report' ),
				'recommendation' => __( 'Look for actively maintained alternatives.', 'tecinfosp-site-security-report' ),
				'items'          => $abandoned,
			);
		}

		$theme_updates = get_site_transient( 'update_themes' );
		if ( ! empty( $theme_updates->response ) && is_array( $theme_updates->response ) ) {
			$themes = array();
			foreach ( $theme_updates->response as $stylesheet => $update ) {
				$theme    = wp_get_theme( $stylesheet );
				$themes[] = $theme->exists() ? $theme->get( 'Name' ) : $stylesheet;
			}
			$findings[] = array(
				'id'             => 'themes_outdated',
				'severity'       => 'medium',
				'title'          => __( 'Themes with updates available', 'tecinfosp-site-security-report' ),
				'description'    => __( 'Installed themes can be exploited even when they are not active.', 'tecinfosp-site-security-report' ),
				'recommendation' => __( 'Update these themes and delete the ones you do not use.', 'tecinfosp-site-security-report' ),
				'items'          => $themes,
			);
		}

		return $findings;
	}

	/**
	 * Status of a plugin in the WordPress.org directory.
	 *
	 * @param string $slug Plugin slug.
	 * @return array{status:string,last_updated:int} Status is ok, closed or unknown.
	 */
	private static function directory_info( $slug ) {
		$key    = 'tecinfosp_ssr_dir_' . md5( $slug );
		$cached = get_transient( $key );
		if ( is_array( $cached ) ) {
			return $cached;
		}

		$result   = array(
			'status'       => 'unknown',
			'last_updated' => 0,
		);
		$url      = add_query_arg(
			array(
				'action'  => 'plugin_information',
				'request' => array(
					'slug'   => $slug,
					'fields' => array(
						'sections' => 0,
						'versions' => 0,
					),
				),
			),
			'https://api.wordpress.org/plugins/info/1.2/'
		);
		$response = wp_remote_get( $url, array( 'timeout' => 10 ) );

		if ( is_wp_error( $response ) ) {
			return $result; // Network problem: do not cache.
		}

		$body = json_decode( wp_remote_retrieve_body( $response ), true );
		if ( is_array( $body ) ) {
			if ( isset( $body['error'] ) ) {
				if ( 'closed' === $body['error'] || ! empty( $body['closed'] ) ) {
					$result['status'] = 'closed';
				}
			} elseif ( isset( $body['slug'] ) ) {
				$result['status']       = 'ok';
				$result['last_updated'] = isset( $body['last_updated'] ) ? (int) strtotime( $body['last_updated'] ) : 0;
			}
		}

		set_transient( $key, $result, 12 * HOUR_IN_SECONDS );
		return $result;
	}

	/**
	 * Known vulnerabilities for a plugin, from the WPScan API (optional, needs the user's own token).
	 *
	 * @param string $slug  Plugin slug.
	 * @param string $token WPScan API token.
	 * @return array|null List of vulnerabilities, or null when the API refused the request.
	 */
	private static function wpscan( $slug, $token ) {
		$key    = 'tecinfosp_ssr_vuln_' . md5( $slug );
		$cached = get_transient( $key );
		if ( is_array( $cached ) ) {
			return $cached;
		}

		$response = wp_remote_get(
			'https://wpscan.com/api/v3/plugins/' . rawurlencode( $slug ),
			array(
				'timeout' => 10,
				'headers' => array( 'Authorization' => 'Token token=' . $token ),
			)
		);

		if ( is_wp_error( $response ) ) {
			return null;
		}

		$code = (int) wp_remote_retrieve_response_code( $response );
		$list = array();

		if ( 200 === $code ) {
			$body = json_decode( wp_remote_retrieve_body( $response ), true );
			if ( isset( $body[ $slug ]['vulnerabilities'] ) && is_array( $body[ $slug ]['vulnerabilities'] ) ) {
				foreach ( $body[ $slug ]['vulnerabilities'] as $vuln ) {
					$list[] = array(
						'title'    => isset( $vuln['title'] ) ? sanitize_text_field( $vuln['title'] ) : '',
						'fixed_in' => isset( $vuln['fixed_in'] ) ? sanitize_text_field( (string) $vuln['fixed_in'] ) : '',
					);
				}
			}
		} elseif ( 404 !== $code ) {
			return null; // 401, 403, 429…: token invalid or daily quota reached.
		}

		set_transient( $key, $list, DAY_IN_SECONDS );
		return $list;
	}
}
