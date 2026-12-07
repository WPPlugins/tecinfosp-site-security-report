<?php
/**
 * File integrity: core files against official checksums, and PHP files in uploads.
 *
 * @package Tecinfosp_SSR
 */

defined( 'ABSPATH' ) || exit;

/**
 * Detects modified or unexpected files, a common sign of intrusion.
 */
class Tecinfosp_SSR_Integrity {

	const MAX_FILES = 50000;
	const MAX_ITEMS = 25;

	/**
	 * Run the integrity checks.
	 *
	 * @return array
	 */
	public static function findings() {
		return array_merge( self::check_core(), self::check_uploads() );
	}

	/**
	 * Whether a file name has an executable PHP extension.
	 *
	 * @param string $name File name.
	 * @return bool
	 */
	private static function is_php( $name ) {
		return (bool) preg_match( '/\.(php\d?|phtml|phar)$/i', $name );
	}

	/**
	 * Compare core files with the checksums published by WordPress.org.
	 *
	 * @return array
	 */
	private static function check_core() {
		// wp_get_wp_version() (WordPress 6.7+) returns the version from the core files, which plugins cannot change.
		$version = function_exists( 'wp_get_wp_version' ) ? wp_get_wp_version() : get_bloginfo( 'version' );

		// Compare against the package that was actually installed, not the language shown on screen:
		// a site installed in English and later switched to another language still has the en_US files.
		$package = isset( $GLOBALS['wp_local_package'] ) && is_string( $GLOBALS['wp_local_package'] ) ? $GLOBALS['wp_local_package'] : 'en_US';

		if ( ! function_exists( 'get_core_checksums' ) ) {
			require_once ABSPATH . 'wp-admin/includes/update.php';
		}
		$checksums = get_core_checksums( $version, $package );
		if ( ! is_array( $checksums ) && 'en_US' !== $package ) {
			$checksums = get_core_checksums( $version, 'en_US' );
		}
		if ( ! is_array( $checksums ) ) {
			return array(
				array(
					'id'             => 'core_checksums_unavailable',
					'severity'       => 'low',
					'title'          => __( 'WordPress core files could not be verified', 'tecinfosp-site-security-report' ),
					'description'    => __( 'The official checksums could not be downloaded from WordPress.org.', 'tecinfosp-site-security-report' ),
					'recommendation' => __( 'Check that the server can reach api.wordpress.org and run the scan again.', 'tecinfosp-site-security-report' ),
				),
			);
		}

		$modified = array();
		foreach ( $checksums as $file => $md5 ) {
			// Bundled themes/plugins are checked elsewhere; readme and license are plain text that hosts often edit or remove.
			if ( 0 === strpos( $file, 'wp-content/' ) || in_array( $file, array( 'readme.html', 'license.txt' ), true ) ) {
				continue;
			}
			$path = ABSPATH . $file;
			if ( is_readable( $path ) && md5_file( $path ) !== $md5 ) {
				$modified[] = $file;
			}
		}

		$unknown = array();
		foreach ( array( 'wp-admin', WPINC ) as $dir ) {
			foreach ( self::files( ABSPATH . $dir ) as $path ) {
				$relative = ltrim( str_replace( '\\', '/', substr( $path, strlen( ABSPATH ) ) ), '/' );
				if ( self::is_php( $relative ) && ! isset( $checksums[ $relative ] ) ) {
					$unknown[] = $relative;
				}
			}
		}

		$findings = array();

		if ( $modified ) {
			$findings[] = array(
				'id'             => 'core_modified',
				'severity'       => 'critical',
				'title'          => __( 'WordPress core files were modified', 'tecinfosp-site-security-report' ),
				'description'    => __( 'These files differ from the official release. Legitimate plugins do not change core files.', 'tecinfosp-site-security-report' ),
				'recommendation' => __( 'Reinstall WordPress from Dashboard > Updates ("Re-install version") and investigate how the files were changed.', 'tecinfosp-site-security-report' ),
				'items'          => self::limit( $modified ),
			);
		}

		if ( $unknown ) {
			$findings[] = array(
				'id'             => 'core_unknown_files',
				'severity'       => 'critical',
				'title'          => __( 'Unexpected PHP files inside WordPress core folders', 'tecinfosp-site-security-report' ),
				'description'    => __( 'These files are not part of the official release. Backdoors are often hidden in wp-admin and wp-includes.', 'tecinfosp-site-security-report' ),
				'recommendation' => __( 'Inspect each file. If you did not put it there, remove it and treat the site as compromised: change passwords and secret keys.', 'tecinfosp-site-security-report' ),
				'items'          => self::limit( $unknown ),
			);
		}

		return $findings;
	}

	/**
	 * Look for PHP files in the uploads folder, where only media should live.
	 *
	 * @return array
	 */
	private static function check_uploads() {
		$uploads = wp_get_upload_dir();
		if ( empty( $uploads['basedir'] ) || ! is_dir( $uploads['basedir'] ) ) {
			return array();
		}

		$found = array();
		foreach ( self::files( $uploads['basedir'] ) as $path ) {
			if ( ! self::is_php( $path ) ) {
				continue;
			}
			// Tiny index.php placeholders ("Silence is golden") are harmless.
			if ( 'index.php' === basename( $path ) && filesize( $path ) <= 100 ) {
				continue;
			}
			$found[] = ltrim( str_replace( '\\', '/', substr( $path, strlen( $uploads['basedir'] ) ) ), '/' );
		}

		if ( ! $found ) {
			return array();
		}

		return array(
			array(
				'id'             => 'uploads_php',
				'severity'       => 'high',
				'title'          => __( 'PHP files found in the uploads folder', 'tecinfosp-site-security-report' ),
				'description'    => __( 'The uploads folder should hold media only. Executable files there are a frequent sign of a compromised site, although a few plugins store PHP files in it.', 'tecinfosp-site-security-report' ),
				'recommendation' => __( 'Review each file and delete those that do not belong to a plugin you trust. Consider blocking PHP execution in the uploads folder at the server level.', 'tecinfosp-site-security-report' ),
				'items'          => self::limit( $found ),
			),
		);
	}

	/**
	 * List files under a directory, up to MAX_FILES.
	 *
	 * @param string $dir Directory path.
	 * @return string[]
	 */
	private static function files( $dir ) {
		$files = array();
		if ( ! is_dir( $dir ) ) {
			return $files;
		}

		try {
			$iterator = new RecursiveIteratorIterator(
				new RecursiveDirectoryIterator( $dir, FilesystemIterator::SKIP_DOTS ),
				RecursiveIteratorIterator::LEAVES_ONLY,
				RecursiveIteratorIterator::CATCH_GET_CHILD
			);
			foreach ( $iterator as $file ) {
				if ( $file->isFile() ) {
					$files[] = $file->getPathname();
					if ( count( $files ) >= self::MAX_FILES ) {
						break;
					}
				}
			}
		} catch ( Exception $e ) {
			return $files;
		}

		return $files;
	}

	/**
	 * Trim a long list for display.
	 *
	 * @param string[] $items Items.
	 * @return string[]
	 */
	private static function limit( $items ) {
		$total = count( $items );
		if ( $total <= self::MAX_ITEMS ) {
			return $items;
		}
		$items = array_slice( $items, 0, self::MAX_ITEMS );
		/* translators: %d: number of additional files. */
		$items[] = sprintf( __( '…and %d more', 'tecinfosp-site-security-report' ), $total - self::MAX_ITEMS );
		return $items;
	}
}
