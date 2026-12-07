<?php
/**
 * Activity log: logins, new administrators, plugin and theme changes.
 *
 * @package Tecinfosp_SSR
 */

defined( 'ABSPATH' ) || exit;

/**
 * Records security-relevant events and turns suspicious patterns into findings.
 */
class Tecinfosp_SSR_Events {

	/**
	 * Full table name.
	 *
	 * @return string
	 */
	public static function table() {
		global $wpdb;
		return $wpdb->prefix . 'tecinfosp_ssr_events';
	}

	/**
	 * Create or update the events table.
	 */
	public static function install() {
		global $wpdb;
		require_once ABSPATH . 'wp-admin/includes/upgrade.php';

		$table   = self::table();
		$charset = $wpdb->get_charset_collate();

		dbDelta(
			"CREATE TABLE {$table} (
			id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
			event_type varchar(40) NOT NULL,
			subject varchar(191) NOT NULL DEFAULT '',
			ip varchar(45) NOT NULL DEFAULT '',
			created_at datetime NOT NULL,
			PRIMARY KEY  (id),
			KEY event_type (event_type),
			KEY created_at (created_at)
			) {$charset};"
		);
	}

	/**
	 * Register hooks.
	 */
	public static function init() {
		add_action( 'wp_login_failed', array( __CLASS__, 'on_login_failed' ) );
		add_action( 'wp_login', array( __CLASS__, 'on_login' ), 10, 2 );
		add_action( 'user_register', array( __CLASS__, 'on_user_register' ) );
		add_action( 'set_user_role', array( __CLASS__, 'on_set_user_role' ), 10, 3 );
		add_action( 'activated_plugin', array( __CLASS__, 'on_plugin_activated' ) );
		add_action( 'deactivated_plugin', array( __CLASS__, 'on_plugin_deactivated' ) );
		add_action( 'switch_theme', array( __CLASS__, 'on_switch_theme' ) );
	}

	/**
	 * Human-readable labels for event types.
	 *
	 * @return array<string,string>
	 */
	public static function labels() {
		return array(
			'login_failed'       => __( 'Failed login', 'tecinfosp-site-security-report' ),
			'login_success'      => __( 'Login', 'tecinfosp-site-security-report' ),
			'admin_login'        => __( 'Administrator login', 'tecinfosp-site-security-report' ),
			'admin_created'      => __( 'Administrator account created', 'tecinfosp-site-security-report' ),
			'admin_role_granted' => __( 'Administrator role granted', 'tecinfosp-site-security-report' ),
			'plugin_activated'   => __( 'Plugin activated', 'tecinfosp-site-security-report' ),
			'plugin_deactivated' => __( 'Plugin deactivated', 'tecinfosp-site-security-report' ),
			'theme_switched'     => __( 'Theme switched', 'tecinfosp-site-security-report' ),
		);
	}

	/**
	 * Visitor IP as seen by the server. Proxy headers are ignored on purpose: they can be forged.
	 *
	 * @return string
	 */
	private static function ip() {
		$ip = isset( $_SERVER['REMOTE_ADDR'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) ) : '';
		return filter_var( $ip, FILTER_VALIDATE_IP ) ? $ip : '';
	}

	/**
	 * Store one event.
	 *
	 * @param string $type    Event type key.
	 * @param string $subject Username, plugin file or theme name.
	 */
	public static function log( $type, $subject = '' ) {
		global $wpdb;

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery
		$wpdb->insert(
			self::table(),
			array(
				'event_type' => sanitize_key( $type ),
				'subject'    => mb_substr( sanitize_text_field( (string) $subject ), 0, 191 ),
				'ip'         => self::ip(),
				'created_at' => gmdate( 'Y-m-d H:i:s' ),
			),
			array( '%s', '%s', '%s', '%s' )
		);

		/**
		 * Fires after an event is recorded. Used by add-ons (e.g. real-time alerts).
		 *
		 * @param string $type    Event type key.
		 * @param string $subject Event subject.
		 */
		do_action( 'tecinfosp_ssr_event_logged', $type, $subject );
	}

	/**
	 * Failed login.
	 *
	 * @param string $username Attempted username.
	 */
	public static function on_login_failed( $username ) {
		self::log( 'login_failed', $username );
	}

	/**
	 * Successful login.
	 *
	 * @param string  $user_login Username.
	 * @param WP_User $user       User object.
	 */
	public static function on_login( $user_login, $user ) {
		$is_admin = $user instanceof WP_User && user_can( $user, 'manage_options' );
		self::log( $is_admin ? 'admin_login' : 'login_success', $user_login );
	}

	/**
	 * New user registered: only administrators are logged.
	 *
	 * @param int $user_id User ID.
	 */
	public static function on_user_register( $user_id ) {
		$user = get_userdata( $user_id );
		if ( $user && in_array( 'administrator', (array) $user->roles, true ) ) {
			self::log( 'admin_created', $user->user_login );
		}
	}

	/**
	 * Role change: log when an existing user becomes administrator.
	 *
	 * @param int      $user_id   User ID.
	 * @param string   $role      New role.
	 * @param string[] $old_roles Previous roles.
	 */
	public static function on_set_user_role( $user_id, $role, $old_roles ) {
		if ( 'administrator' !== $role || empty( $old_roles ) || in_array( 'administrator', (array) $old_roles, true ) ) {
			return;
		}
		$user = get_userdata( $user_id );
		if ( $user ) {
			self::log( 'admin_role_granted', $user->user_login );
		}
	}

	/**
	 * Plugin activated.
	 *
	 * @param string $plugin Plugin file.
	 */
	public static function on_plugin_activated( $plugin ) {
		self::log( 'plugin_activated', $plugin );
	}

	/**
	 * Plugin deactivated.
	 *
	 * @param string $plugin Plugin file.
	 */
	public static function on_plugin_deactivated( $plugin ) {
		self::log( 'plugin_deactivated', $plugin );
	}

	/**
	 * Theme switched.
	 *
	 * @param string $new_name New theme name.
	 */
	public static function on_switch_theme( $new_name ) {
		self::log( 'theme_switched', $new_name );
	}

	/**
	 * Most recent events.
	 *
	 * @param int $limit Number of rows.
	 * @return array
	 */
	public static function recent( $limit = 50 ) {
		global $wpdb;

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$rows = $wpdb->get_results(
			$wpdb->prepare(
				'SELECT event_type, subject, ip, created_at FROM %i ORDER BY id DESC LIMIT %d',
				self::table(),
				absint( $limit )
			)
		);

		return is_array( $rows ) ? $rows : array();
	}

	/**
	 * Delete events older than N days.
	 *
	 * @param int $days Retention in days.
	 */
	public static function prune( $days ) {
		global $wpdb;

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$wpdb->query(
			$wpdb->prepare(
				'DELETE FROM %i WHERE created_at < %s',
				self::table(),
				gmdate( 'Y-m-d H:i:s', time() - absint( $days ) * DAY_IN_SECONDS )
			)
		);
	}

	/**
	 * Findings derived from the activity log.
	 *
	 * @return array
	 */
	public static function findings() {
		global $wpdb;

		$findings = array();
		$table    = self::table();

		// Brute force: many failed logins from the same IP in the last 24 hours.
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$attackers = $wpdb->get_results(
			$wpdb->prepare(
				"SELECT ip, COUNT(*) AS attempts FROM %i WHERE event_type = %s AND created_at >= %s AND ip <> '' GROUP BY ip HAVING attempts >= %d ORDER BY attempts DESC LIMIT 10",
				$table,
				'login_failed',
				gmdate( 'Y-m-d H:i:s', time() - DAY_IN_SECONDS ),
				10
			)
		);

		if ( ! empty( $attackers ) ) {
			$items = array();
			$ips   = array();
			$max   = 0;
			foreach ( $attackers as $row ) {
				$ips[] = (string) $row->ip;
				$max   = max( $max, (int) $row->attempts );
				/* translators: 1: IP address, 2: number of attempts. */
				$items[] = sprintf( __( '%1$s: %2$d failed attempts', 'tecinfosp-site-security-report' ), $row->ip, (int) $row->attempts );
			}
			$findings[] = array(
				'id'             => 'brute_force',
				'severity'       => $max >= 50 ? 'high' : 'medium',
				'title'          => __( 'Possible brute-force attack on the login page', 'tecinfosp-site-security-report' ),
				'description'    => __( 'These IP addresses failed to log in many times in the last 24 hours.', 'tecinfosp-site-security-report' ),
				'recommendation' => __( 'Use strong passwords and two-factor authentication, and consider limiting login attempts or blocking these addresses at the server or firewall.', 'tecinfosp-site-security-report' ),
				'items'          => $items,
				// The attempt count changes on every scan; the address identifies the attacker.
				'keys'           => $ips,
				'ack_label'      => __( 'I am aware, hide these addresses for 7 days', 'tecinfosp-site-security-report' ),
				'ack_days'       => 7,
			);
		}

		// New administrators in the last 7 days.
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$admins = $wpdb->get_col(
			$wpdb->prepare(
				'SELECT DISTINCT subject FROM %i WHERE event_type IN ( %s, %s ) AND created_at >= %s LIMIT 20',
				$table,
				'admin_created',
				'admin_role_granted',
				gmdate( 'Y-m-d H:i:s', time() - 7 * DAY_IN_SECONDS )
			)
		);

		if ( ! empty( $admins ) ) {
			$findings[] = array(
				'id'             => 'new_admins',
				'severity'       => 'high',
				'title'          => __( 'New administrator accounts in the last 7 days', 'tecinfosp-site-security-report' ),
				'description'    => __( 'Attackers often create an administrator account to keep access to a site.', 'tecinfosp-site-security-report' ),
				'recommendation' => __( 'Confirm that you recognise each of these accounts. Delete any you do not, then change all administrator passwords.', 'tecinfosp-site-security-report' ),
				'items'          => array_map( 'strval', $admins ),
				'ack_label'      => __( 'I recognise these accounts', 'tecinfosp-site-security-report' ),
			);
		}

		return $findings;
	}
}
