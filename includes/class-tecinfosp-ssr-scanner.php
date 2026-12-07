<?php
/**
 * Scan orchestration, scoring and the issues the site owner has confirmed.
 *
 * @package Tecinfosp_SSR
 */

defined( 'ABSPATH' ) || exit;

/**
 * Runs every check and stores the result.
 */
class Tecinfosp_SSR_Scanner {

	const OPTION     = 'tecinfosp_ssr_last_scan';
	const ACK_OPTION = 'tecinfosp_ssr_acknowledged';

	/**
	 * Severity weights used for sorting and scoring.
	 *
	 * @return array<string,int>
	 */
	public static function weights() {
		return array(
			'critical' => 25,
			'high'     => 15,
			'medium'   => 7,
			'low'      => 2,
		);
	}

	/**
	 * Run a full scan.
	 *
	 * @return array Scan result: time, score, findings, acknowledged, all.
	 */
	public static function run() {
		if ( function_exists( 'set_time_limit' ) ) {
			// phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, Squiz.PHP.DiscouragedFunctions.Discouraged
			@set_time_limit( 300 );
		}

		// Refresh update information so version checks use current data.
		wp_version_check();
		wp_update_plugins();
		wp_update_themes();

		$findings = array_merge(
			Tecinfosp_SSR_Integrity::findings(),
			Tecinfosp_SSR_Events::findings(),
			Tecinfosp_SSR_Vulnerabilities::findings(),
			Tecinfosp_SSR_Environment::findings()
		);

		/**
		 * Filters the list of findings. Add-ons can append their own checks.
		 *
		 * Each finding: id, severity (critical|high|medium|low), title, description, recommendation,
		 * items (optional), keys (optional: stable identifier of each item, same order as items),
		 * ack_label (optional: text of the confirmation button), ack_days (optional: days a confirmation lasts).
		 *
		 * @param array $findings Findings.
		 */
		$findings = (array) apply_filters( 'tecinfosp_ssr_findings', $findings );

		$previous = get_option( self::OPTION, array() );
		$result   = self::build( $findings, time() );

		update_option( self::OPTION, $result, false );

		/**
		 * Fires after a scan finishes. Add-ons use it to send alerts or apply fixes.
		 * $result['findings'] holds only the issues the site owner has not confirmed.
		 *
		 * @param array $result   Current scan result.
		 * @param array $previous Previous scan result (empty array on the first scan).
		 */
		do_action( 'tecinfosp_ssr_scan_completed', $result, is_array( $previous ) ? $previous : array() );

		return $result;
	}

	/**
	 * Turn the raw findings into a result: open issues, confirmed issues and score.
	 *
	 * @param array $all  Every finding of the scan.
	 * @param int   $time Scan time.
	 * @return array
	 */
	private static function build( $all, $time ) {
		$weights = self::weights();
		$parts   = self::split( $all );
		$score   = 100;

		foreach ( $parts['open'] as $finding ) {
			$score -= isset( $weights[ $finding['severity'] ] ) ? $weights[ $finding['severity'] ] : 0;
		}

		$sort = static function ( $a, $b ) use ( $weights ) {
			$wa = isset( $weights[ $a['severity'] ] ) ? $weights[ $a['severity'] ] : 0;
			$wb = isset( $weights[ $b['severity'] ] ) ? $weights[ $b['severity'] ] : 0;
			return $wb <=> $wa;
		};
		usort( $parts['open'], $sort );
		usort( $parts['confirmed'], $sort );

		return array(
			'time'         => $time,
			'score'        => max( 0, $score ),
			'findings'     => $parts['open'],
			'acknowledged' => $parts['confirmed'],
			'all'          => array_values( $all ),
		);
	}

	/**
	 * Stable identifiers of what a finding reports: its keys, else its items, else "*" for the finding itself.
	 *
	 * @param array $finding Finding.
	 * @return string[]
	 */
	private static function keys( $finding ) {
		if ( ! empty( $finding['items'] ) && is_array( $finding['items'] ) ) {
			$items = array_values( $finding['items'] );
			$keys  = isset( $finding['keys'] ) && is_array( $finding['keys'] ) && count( $finding['keys'] ) === count( $items ) ? array_values( $finding['keys'] ) : $items;
			return array_map( 'strval', $keys );
		}
		return array( '*' );
	}

	/**
	 * Confirmations saved by the site owner: finding id => ( key => time ).
	 *
	 * @return array
	 */
	private static function confirmations() {
		$saved = get_option( self::ACK_OPTION, array() );
		return is_array( $saved ) ? $saved : array();
	}

	/**
	 * Separate the findings into open and confirmed. When only some items of a finding were
	 * confirmed, the finding is split in two, so anything new stays visible.
	 *
	 * @param array $all Every finding of the scan.
	 * @return array{open:array,confirmed:array}
	 */
	private static function split( $all ) {
		$saved     = self::confirmations();
		$open      = array();
		$confirmed = array();

		foreach ( $all as $finding ) {
			$id    = isset( $finding['id'] ) ? (string) $finding['id'] : '';
			$known = isset( $saved[ $id ] ) && is_array( $saved[ $id ] ) ? $saved[ $id ] : array();

			// Some confirmations expire (e.g. an attack that is still going on a week later).
			if ( ! empty( $finding['ack_days'] ) ) {
				$limit = time() - absint( $finding['ack_days'] ) * DAY_IN_SECONDS;
				$known = array_filter(
					$known,
					static function ( $when ) use ( $limit ) {
						return (int) $when >= $limit;
					}
				);
			}

			$keys = self::keys( $finding );
			$hide = array();
			foreach ( $keys as $index => $key ) {
				if ( isset( $known[ $key ] ) ) {
					$hide[] = $index;
				}
			}

			if ( ! $hide ) {
				$open[] = $finding;
			} elseif ( count( $hide ) === count( $keys ) ) {
				$confirmed[] = $finding;
			} else {
				$items       = array_values( $finding['items'] );
				$open[]      = self::subset( $finding, $items, $keys, array_diff( array_keys( $keys ), $hide ) );
				$confirmed[] = self::subset( $finding, $items, $keys, $hide );
			}
		}

		return array(
			'open'      => $open,
			'confirmed' => $confirmed,
		);
	}

	/**
	 * Copy of a finding with only some of its items.
	 *
	 * @param array    $finding Finding.
	 * @param array    $items   Its items.
	 * @param string[] $keys    Its keys.
	 * @param int[]    $indexes Positions to keep.
	 * @return array
	 */
	private static function subset( $finding, $items, $keys, $indexes ) {
		$finding['items'] = array();
		$finding['keys']  = array();
		foreach ( $indexes as $index ) {
			$finding['items'][] = $items[ $index ];
			$finding['keys'][]  = $keys[ $index ];
		}
		return $finding;
	}

	/**
	 * Recalculate the stored result after a confirmation changes, without scanning again.
	 */
	private static function rebuild() {
		$last = self::last();
		if ( ! $last ) {
			return;
		}
		$all = isset( $last['all'] ) && is_array( $last['all'] ) ? $last['all'] : $last['findings'];
		update_option( self::OPTION, self::build( $all, (int) $last['time'] ), false );
	}

	/**
	 * The site owner confirms an open issue: what it reports now is hidden and stops counting.
	 * Anything new under the same issue will show again.
	 *
	 * @param string $id Finding id.
	 * @return bool False when no such open issue exists.
	 */
	public static function acknowledge( $id ) {
		$last = self::last();
		foreach ( $last ? $last['findings'] : array() as $finding ) {
			if ( isset( $finding['id'] ) && $finding['id'] === $id ) {
				$saved = self::confirmations();
				foreach ( self::keys( $finding ) as $key ) {
					$saved[ $id ][ $key ] = time();
				}
				update_option( self::ACK_OPTION, $saved, false );
				self::rebuild();
				return true;
			}
		}
		return false;
	}

	/**
	 * Undo every confirmation of an issue.
	 *
	 * @param string $id Finding id.
	 */
	public static function unacknowledge( $id ) {
		$saved = self::confirmations();
		unset( $saved[ $id ] );
		update_option( self::ACK_OPTION, $saved, false );
		self::rebuild();
	}

	/**
	 * Last stored scan.
	 *
	 * @return array
	 */
	public static function last() {
		$last = get_option( self::OPTION, array() );
		if ( ! is_array( $last ) || ! isset( $last['findings'] ) ) {
			return array();
		}
		$last['acknowledged'] = isset( $last['acknowledged'] ) && is_array( $last['acknowledged'] ) ? $last['acknowledged'] : array();
		return $last;
	}
}
