<?php
/**
 * Admin screen.
 *
 * @package Tecinfosp_SSR
 */

defined( 'ABSPATH' ) || exit;

/**
 * Report, activity log and settings.
 */
class Tecinfosp_SSR_Admin {

	const SLUG = 'tecinfosp-ssr';

	/**
	 * Register hooks.
	 */
	public static function init() {
		add_action( 'admin_menu', array( __CLASS__, 'menu' ) );
		add_action( 'admin_init', array( __CLASS__, 'register_settings' ) );
		add_action( 'admin_post_tecinfosp_ssr_scan', array( __CLASS__, 'handle_scan' ) );
		add_action( 'admin_post_tecinfosp_ssr_ack', array( __CLASS__, 'handle_ack' ) );
		add_action( 'admin_enqueue_scripts', array( __CLASS__, 'styles' ) );
	}

	/**
	 * Add the menu entry.
	 */
	public static function menu() {
		add_menu_page(
			__( 'Site Security Report', 'tecinfosp-site-security-report' ),
			__( 'Security Report', 'tecinfosp-site-security-report' ),
			'manage_options',
			self::SLUG,
			array( __CLASS__, 'render' ),
			'dashicons-shield',
			80
		);
	}

	/**
	 * Register the settings.
	 */
	public static function register_settings() {
		register_setting(
			'tecinfosp_ssr',
			'tecinfosp_ssr_settings',
			array(
				'type'              => 'array',
				'sanitize_callback' => array( __CLASS__, 'sanitize_settings' ),
				'default'           => array(
					'wpscan_token' => '',
					'language'     => 'auto',
				),
			)
		);
	}

	/**
	 * Sanitize settings. Fields missing from the form keep their saved value,
	 * because the language selector and the settings tab are separate forms.
	 *
	 * @param mixed $input Raw input.
	 * @return array
	 */
	public static function sanitize_settings( $input ) {
		$saved = get_option( 'tecinfosp_ssr_settings', array() );
		$saved = is_array( $saved ) ? $saved : array();
		$clean = array(
			'wpscan_token' => isset( $saved['wpscan_token'] ) ? (string) $saved['wpscan_token'] : '',
			'language'     => isset( $saved['language'] ) ? (string) $saved['language'] : 'auto',
		);

		if ( is_array( $input ) ) {
			if ( isset( $input['wpscan_token'] ) ) {
				$clean['wpscan_token'] = preg_replace( '/[^A-Za-z0-9_\-]/', '', sanitize_text_field( $input['wpscan_token'] ) );
			}
			if ( isset( $input['language'] ) && in_array( $input['language'], array( 'auto', 'en', 'pt_BR', 'es' ), true ) ) {
				$clean['language'] = $input['language'];
			}
		}

		return $clean;
	}

	/**
	 * Styles for the plugin screen only.
	 *
	 * @param string $hook Current admin page.
	 */
	public static function styles( $hook ) {
		if ( 'toplevel_page_' . self::SLUG !== $hook ) {
			return;
		}
		wp_enqueue_style( 'tecinfosp-ssr-admin', plugins_url( 'assets/admin.css', TECINFOSP_SSR_FILE ), array(), TECINFOSP_SSR_VERSION );
	}

	/**
	 * Handle the "Scan now" button.
	 */
	public static function handle_scan() {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You are not allowed to do this.', 'tecinfosp-site-security-report' ), 403 );
		}
		check_admin_referer( 'tecinfosp_ssr_scan' );

		Tecinfosp_SSR_Scanner::run();

		wp_safe_redirect(
			add_query_arg(
				array(
					'page'    => self::SLUG,
					'scanned' => 1,
				),
				admin_url( 'admin.php' )
			)
		);
		exit;
	}

	/**
	 * Handle "I have checked this" and its undo on an issue.
	 */
	public static function handle_ack() {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You are not allowed to do this.', 'tecinfosp-site-security-report' ), 403 );
		}
		check_admin_referer( 'tecinfosp_ssr_ack' );

		$id   = isset( $_POST['finding'] ) ? sanitize_key( wp_unslash( $_POST['finding'] ) ) : '';
		$undo = ! empty( $_POST['undo'] );
		if ( $undo ) {
			Tecinfosp_SSR_Scanner::unacknowledge( $id );
		} else {
			Tecinfosp_SSR_Scanner::acknowledge( $id );
		}

		wp_safe_redirect(
			add_query_arg(
				array(
					'page'      => self::SLUG,
					'confirmed' => $undo ? 'undone' : 'yes',
				),
				admin_url( 'admin.php' )
			)
		);
		exit;
	}

	/**
	 * Confirmation form printed on an issue.
	 *
	 * @param array  $finding Finding.
	 * @param bool   $undo    Whether this is the undo button of a confirmed issue.
	 */
	private static function ack_form( $finding, $undo ) {
		if ( $undo ) {
			$label = __( 'Undo confirmation', 'tecinfosp-site-security-report' );
		} elseif ( ! empty( $finding['ack_label'] ) ) {
			$label = $finding['ack_label'];
		} else {
			$label = __( 'I have checked this, stop warning me', 'tecinfosp-site-security-report' );
		}
		?>
		<form class="tssr-ack" method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
			<input type="hidden" name="action" value="tecinfosp_ssr_ack" />
			<input type="hidden" name="finding" value="<?php echo esc_attr( $finding['id'] ); ?>" />
			<?php if ( $undo ) : ?><input type="hidden" name="undo" value="1" /><?php endif; ?>
			<?php wp_nonce_field( 'tecinfosp_ssr_ack', '_wpnonce', true ); ?>
			<?php submit_button( $label, 'secondary', 'submit', false ); ?>
		</form>
		<?php
	}

	/**
	 * Severity labels, most serious first.
	 *
	 * @return array<string,string>
	 */
	private static function severity_labels() {
		return array(
			'critical' => __( 'Critical', 'tecinfosp-site-security-report' ),
			'high'     => __( 'High', 'tecinfosp-site-security-report' ),
			'medium'   => __( 'Medium', 'tecinfosp-site-security-report' ),
			'low'      => __( 'Low', 'tecinfosp-site-security-report' ),
		);
	}

	/**
	 * Address of a tab.
	 *
	 * @param string $tab Tab key.
	 * @return string
	 */
	private static function tab_url( $tab ) {
		return add_query_arg(
			array(
				'page' => self::SLUG,
				'tab'  => $tab,
			),
			admin_url( 'admin.php' )
		);
	}

	/**
	 * Render the page.
	 */
	public static function render() {
		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}

		$tabs = array(
			'overview' => __( 'Overview', 'tecinfosp-site-security-report' ),
			'activity' => __( 'Activity', 'tecinfosp-site-security-report' ),
			'settings' => __( 'Settings', 'tecinfosp-site-security-report' ),
		);
		// phpcs:disable WordPress.Security.NonceVerification.Recommended -- display-only flags.
		$tab     = isset( $_GET['tab'] ) ? sanitize_key( wp_unslash( $_GET['tab'] ) ) : 'overview';
		$scanned = isset( $_GET['scanned'] );
		$ack     = isset( $_GET['confirmed'] ) ? sanitize_key( wp_unslash( $_GET['confirmed'] ) ) : '';
		$saved   = isset( $_GET['settings-updated'] );
		// phpcs:enable
		$tab     = isset( $tabs[ $tab ] ) ? $tab : 'overview';
		$choice  = Tecinfosp_SSR_I18n::choice();
		?>
		<div class="wrap tssr">
			<hr class="wp-header-end" />

			<?php if ( $scanned ) : ?>
				<div class="notice notice-success is-dismissible"><p><?php esc_html_e( 'Scan finished.', 'tecinfosp-site-security-report' ); ?></p></div>
			<?php endif; ?>
			<?php if ( 'yes' === $ack ) : ?>
				<div class="notice notice-success is-dismissible"><p><?php esc_html_e( 'Confirmation saved. The issue left the list and no longer lowers the score.', 'tecinfosp-site-security-report' ); ?></p></div>
			<?php elseif ( 'undone' === $ack ) : ?>
				<div class="notice notice-success is-dismissible"><p><?php esc_html_e( 'Confirmation undone. The issue is back on the list.', 'tecinfosp-site-security-report' ); ?></p></div>
			<?php endif; ?>
			<?php if ( $saved ) : ?>
				<div class="notice notice-success is-dismissible"><p><?php esc_html_e( 'Settings saved.', 'tecinfosp-site-security-report' ); ?></p></div>
			<?php endif; ?>

			<header class="tssr-hero">
				<div class="tssr-hero__id">
					<svg class="tssr-hero__mark" viewBox="0 0 44 44" aria-hidden="true" focusable="false">
						<path d="M22 3 6 9v11c0 10.2 6.6 17.9 16 21 9.4-3.100 16-10.800 16-21V9L22 3Z" fill="#fff" fill-opacity=".12" stroke="#fff" stroke-width="2" stroke-linejoin="round"/>
						<path d="M12.500 21.500c2.600-4 5.800-6 9.500-6s6.900 2 9.500 6c-2.600 4-5.800 6-9.500 6s-6.900-2-9.500-6Z" fill="none" stroke="#fff" stroke-width="2" stroke-linejoin="round"/>
						<circle cx="22" cy="21.500" r="3" fill="#fff"/>
					</svg>
					<div>
						<h1>
							<?php esc_html_e( 'Site Security Report', 'tecinfosp-site-security-report' ); ?>
							<span class="tssr-hero__brand"><?php esc_html_e( 'by TECINFOSP®', 'tecinfosp-site-security-report' ); ?></span>
						</h1>
						<p class="tssr-hero__about"><?php esc_html_e( 'This plugin checks your site every day for signs of intrusion, known vulnerabilities and risky settings, and tells you in plain language what to fix first.', 'tecinfosp-site-security-report' ); ?></p>
					</div>
				</div>

				<form class="tssr-lang" method="post" action="options.php">
					<?php settings_fields( 'tecinfosp_ssr' ); ?>
					<label for="tssr-language"><?php esc_html_e( 'Language', 'tecinfosp-site-security-report' ); ?></label>
					<select id="tssr-language" name="tecinfosp_ssr_settings[language]">
						<?php foreach ( Tecinfosp_SSR_I18n::languages() as $code => $label ) : ?>
							<option value="<?php echo esc_attr( $code ); ?>" <?php selected( $choice, $code ); ?>><?php echo esc_html( $label ); ?></option>
						<?php endforeach; ?>
					</select>
					<?php submit_button( __( 'Change', 'tecinfosp-site-security-report' ), 'secondary', 'submit', false ); ?>
				</form>
			</header>

			<nav class="nav-tab-wrapper tssr-tabs" aria-label="<?php esc_attr_e( 'Report sections', 'tecinfosp-site-security-report' ); ?>">
				<?php foreach ( $tabs as $key => $label ) : ?>
					<a class="nav-tab <?php echo $key === $tab ? 'nav-tab-active' : ''; ?>" href="<?php echo esc_url( self::tab_url( $key ) ); ?>" <?php echo $key === $tab ? 'aria-current="page"' : ''; ?>><?php echo esc_html( $label ); ?></a>
				<?php endforeach; ?>
			</nav>

			<?php
			if ( 'activity' === $tab ) {
				self::render_activity();
			} elseif ( 'settings' === $tab ) {
				self::render_settings();
			} else {
				self::render_overview();
			}
			?>

			<p class="tssr-footer">
				<?php esc_html_e( 'Site Security Report is a TECINFOSP® system.', 'tecinfosp-site-security-report' ); ?>
				<?php if ( TECINFOSP_SSR_BRAND_URL ) : ?>
					<a href="<?php echo esc_url( TECINFOSP_SSR_BRAND_URL ); ?>" target="_blank" rel="noopener noreferrer"><?php esc_html_e( 'See the other TECINFOSP® systems', 'tecinfosp-site-security-report' ); ?></a>
				<?php endif; ?>
			</p>
		</div>
		<?php
	}

	/**
	 * Overview tab: verdict, score and the list of issues.
	 */
	private static function render_overview() {
		$scan     = Tecinfosp_SSR_Scanner::last();
		$findings = isset( $scan['findings'] ) && is_array( $scan['findings'] ) ? $scan['findings'] : array();
		$checked  = isset( $scan['acknowledged'] ) && is_array( $scan['acknowledged'] ) ? $scan['acknowledged'] : array();
		$labels   = self::severity_labels();
		$counts   = array_fill_keys( array_keys( $labels ), 0 );

		foreach ( $findings as $finding ) {
			$severity = isset( $finding['severity'], $counts[ $finding['severity'] ] ) ? $finding['severity'] : 'low';
			++$counts[ $severity ];
		}

		if ( ! $scan ) {
			$verdict = __( 'Run the first scan to see how your site is doing', 'tecinfosp-site-security-report' );
		} elseif ( $counts['critical'] ) {
			$verdict = __( 'Your site is at risk', 'tecinfosp-site-security-report' );
		} elseif ( $counts['high'] || $counts['medium'] ) {
			$verdict = __( 'Your site needs attention', 'tecinfosp-site-security-report' );
		} else {
			$verdict = __( 'Your site is in good shape', 'tecinfosp-site-security-report' );
		}
		?>
		<section class="tssr-status">
			<div class="tssr-status__top">
				<div>
					<h2 class="tssr-status__verdict"><?php echo esc_html( $verdict ); ?></h2>
					<p class="tssr-status__meta">
						<?php
						if ( $scan ) {
							printf(
								/* translators: 1: number of issues, 2: date and time of the scan. */
								esc_html__( '%1$d issues found. Last scan: %2$s.', 'tecinfosp-site-security-report' ),
								count( $findings ),
								esc_html( wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), (int) $scan['time'] ) )
							);
						} else {
							esc_html_e( 'The scan takes a few seconds and changes nothing on your site.', 'tecinfosp-site-security-report' );
						}
						?>
					</p>
				</div>

				<div class="tssr-status__side">
					<?php if ( $scan ) : ?>
						<div class="tssr-score">
							<span class="tssr-score__value"><?php echo esc_html( (int) $scan['score'] ); ?></span><span class="tssr-score__of">/100</span>
							<span class="tssr-score__label"><?php esc_html_e( 'Security score', 'tecinfosp-site-security-report' ); ?></span>
						</div>
					<?php endif; ?>
					<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
						<input type="hidden" name="action" value="tecinfosp_ssr_scan" />
						<?php wp_nonce_field( 'tecinfosp_ssr_scan' ); ?>
						<?php submit_button( __( 'Scan now', 'tecinfosp-site-security-report' ), 'primary large', 'submit', false ); ?>
					</form>
				</div>
			</div>

			<?php if ( $scan ) : ?>
				<div class="tssr-bar" aria-hidden="true">
					<?php if ( ! $findings ) : ?>
						<span class="is-ok" style="flex-grow:1"></span>
					<?php endif; ?>
					<?php foreach ( $counts as $severity => $count ) : ?>
						<?php if ( $count ) : ?>
							<span class="is-<?php echo esc_attr( $severity ); ?>" style="flex-grow:<?php echo esc_attr( $count ); ?>"></span>
						<?php endif; ?>
					<?php endforeach; ?>
				</div>
				<ul class="tssr-legend">
					<?php foreach ( $counts as $severity => $count ) : ?>
						<li><span class="tssr-dot is-<?php echo esc_attr( $severity ); ?>"></span><b><?php echo esc_html( $count ); ?></b> <?php echo esc_html( $labels[ $severity ] ); ?></li>
					<?php endforeach; ?>
				</ul>
			<?php endif; ?>
		</section>

		<?php if ( $scan ) : ?>
			<h2 class="tssr-heading"><?php esc_html_e( 'What to fix, most serious first', 'tecinfosp-site-security-report' ); ?></h2>

			<?php if ( ! $findings ) : ?>
				<div class="tssr-issues"><p class="tssr-empty"><?php esc_html_e( 'Nothing to fix. The last scan found no issues.', 'tecinfosp-site-security-report' ); ?></p></div>
			<?php else : ?>
				<div class="tssr-issues">
					<?php foreach ( $findings as $finding ) : ?>
						<?php
						$severity = isset( $finding['severity'], $labels[ $finding['severity'] ] ) ? $finding['severity'] : 'low';
						$open     = in_array( $severity, array( 'critical', 'high' ), true );
						?>
						<details class="tssr-issue is-<?php echo esc_attr( $severity ); ?>" <?php echo $open ? 'open' : ''; ?>>
							<summary>
								<span class="tssr-sev is-<?php echo esc_attr( $severity ); ?>"><?php echo esc_html( $labels[ $severity ] ); ?></span>
								<span class="tssr-issue__title"><?php echo esc_html( $finding['title'] ); ?></span>
							</summary>
							<div class="tssr-issue__body">
								<p><?php echo esc_html( $finding['description'] ); ?></p>
								<?php if ( ! empty( $finding['items'] ) && is_array( $finding['items'] ) ) : ?>
									<ul class="tssr-issue__items">
										<?php foreach ( $finding['items'] as $item ) : ?>
											<li><?php echo esc_html( $item ); ?></li>
										<?php endforeach; ?>
									</ul>
								<?php endif; ?>
								<div class="tssr-fix">
									<strong><?php esc_html_e( 'What to do', 'tecinfosp-site-security-report' ); ?></strong>
									<?php echo esc_html( $finding['recommendation'] ); ?>
								</div>
								<div class="tssr-actions">
									<?php
									self::ack_form( $finding, false );
									/**
									 * Fires at the end of each issue. Add-ons can print extra actions.
									 *
									 * @param array $finding Finding data.
									 */
									do_action( 'tecinfosp_ssr_finding_actions', $finding );
									?>
								</div>
							</div>
						</details>
					<?php endforeach; ?>
				</div>
			<?php endif; ?>

			<?php if ( $checked ) : ?>
				<details class="tssr-confirmed">
					<summary>
						<?php
						/* translators: %d: number of issues. */
						echo esc_html( sprintf( __( 'Confirmed by you (%d)', 'tecinfosp-site-security-report' ), count( $checked ) ) );
						?>
					</summary>
					<p class="tssr-confirmed__note"><?php esc_html_e( 'You confirmed these issues, so they are out of the list and of the score. If something new appears under the same issue, it shows again.', 'tecinfosp-site-security-report' ); ?></p>
					<?php foreach ( $checked as $finding ) : ?>
						<?php $severity = isset( $finding['severity'], $labels[ $finding['severity'] ] ) ? $finding['severity'] : 'low'; ?>
						<div class="tssr-confirmed__item">
							<div>
								<strong><?php echo esc_html( $finding['title'] ); ?></strong>
								<span class="tssr-confirmed__sev"><?php echo esc_html( $labels[ $severity ] ); ?></span>
								<?php if ( ! empty( $finding['items'] ) && is_array( $finding['items'] ) ) : ?>
									<ul class="tssr-issue__items">
										<?php foreach ( $finding['items'] as $item ) : ?>
											<li><?php echo esc_html( $item ); ?></li>
										<?php endforeach; ?>
									</ul>
								<?php endif; ?>
							</div>
							<?php self::ack_form( $finding, true ); ?>
						</div>
					<?php endforeach; ?>
				</details>
			<?php endif; ?>
		<?php endif; ?>
		<?php
	}

	/**
	 * Activity tab.
	 */
	private static function render_activity() {
		$events = Tecinfosp_SSR_Events::recent( 100 );
		$labels = Tecinfosp_SSR_Events::labels();
		?>
		<p class="tssr-intro"><?php esc_html_e( 'Logins, new administrators and plugin or theme changes from the last 30 days. Look for anything you do not recognise.', 'tecinfosp-site-security-report' ); ?></p>
		<table class="widefat striped tssr-table">
			<thead>
				<tr>
					<th><?php esc_html_e( 'Date', 'tecinfosp-site-security-report' ); ?></th>
					<th><?php esc_html_e( 'Event', 'tecinfosp-site-security-report' ); ?></th>
					<th><?php esc_html_e( 'Detail', 'tecinfosp-site-security-report' ); ?></th>
					<th><?php esc_html_e( 'IP address', 'tecinfosp-site-security-report' ); ?></th>
				</tr>
			</thead>
			<tbody>
				<?php if ( ! $events ) : ?>
					<tr><td colspan="4"><?php esc_html_e( 'Nothing recorded yet.', 'tecinfosp-site-security-report' ); ?></td></tr>
				<?php endif; ?>
				<?php foreach ( $events as $event ) : ?>
					<tr>
						<td><?php echo esc_html( get_date_from_gmt( $event->created_at, 'Y-m-d H:i' ) ); ?></td>
						<td><?php echo esc_html( isset( $labels[ $event->event_type ] ) ? $labels[ $event->event_type ] : $event->event_type ); ?></td>
						<td><?php echo esc_html( $event->subject ); ?></td>
						<td><?php echo esc_html( $event->ip ); ?></td>
					</tr>
				<?php endforeach; ?>
			</tbody>
		</table>
		<?php
	}

	/**
	 * Settings tab.
	 */
	private static function render_settings() {
		$settings = get_option( 'tecinfosp_ssr_settings', array() );
		$token    = is_array( $settings ) && isset( $settings['wpscan_token'] ) ? $settings['wpscan_token'] : '';
		?>
		<form class="tssr-settings" method="post" action="options.php">
			<?php settings_fields( 'tecinfosp_ssr' ); ?>
			<table class="form-table" role="presentation">
				<tr>
					<th scope="row"><label for="tssr-wpscan-token"><?php esc_html_e( 'WPScan API token (optional)', 'tecinfosp-site-security-report' ); ?></label></th>
					<td>
						<input type="password" id="tssr-wpscan-token" class="regular-text" autocomplete="off"
							name="tecinfosp_ssr_settings[wpscan_token]" value="<?php echo esc_attr( $token ); ?>" />
						<p class="description">
							<?php esc_html_e( 'With a token, each scan also checks your plugins against the WPScan vulnerability database. The slug of each installed plugin is sent to wpscan.com. Without a token, nothing is sent to WPScan.', 'tecinfosp-site-security-report' ); ?>
						</p>
						<p class="description">
							<strong><?php esc_html_e( 'How to get a token:', 'tecinfosp-site-security-report' ); ?></strong>
							<?php esc_html_e( 'create a free account at wpscan.com and copy the token shown on your profile page. The free plan has a daily limit of lookups.', 'tecinfosp-site-security-report' ); ?>
							<a href="https://wpscan.com/" target="_blank" rel="noopener noreferrer"><?php esc_html_e( 'Open wpscan.com', 'tecinfosp-site-security-report' ); ?></a>
						</p>
					</td>
				</tr>
			</table>
			<?php submit_button( __( 'Save settings', 'tecinfosp-site-security-report' ) ); ?>
		</form>
		<?php
	}
}
