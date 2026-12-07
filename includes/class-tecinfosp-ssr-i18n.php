<?php
/**
 * Interface language: follow WordPress, or a language chosen in the plugin.
 *
 * @package Tecinfosp_SSR
 */

defined( 'ABSPATH' ) || exit;

/**
 * Serves the bundled translations and applies the language chosen by the user.
 */
class Tecinfosp_SSR_I18n {

	/**
	 * Folder holding the translation files of each text domain.
	 *
	 * @var array<string,string>
	 */
	private static $dirs = array();

	/**
	 * Loaded translation maps, keyed by domain then language.
	 *
	 * @var array
	 */
	private static $maps = array();

	/**
	 * Resolved language for this request: array( language, follows WordPress? ).
	 *
	 * @var array|null
	 */
	private static $current = null;

	/**
	 * Languages offered in the selector.
	 *
	 * @return array<string,string>
	 */
	public static function languages() {
		return array(
			'auto'  => __( 'Same as WordPress', 'tecinfosp-site-security-report' ),
			'en'    => 'English',
			'pt_BR' => 'Português (Brasil)',
			'es'    => 'Español',
		);
	}

	/**
	 * Serve translations for a text domain from a folder of "{domain}-{language}.php" files.
	 *
	 * @param string $domain Text domain.
	 * @param string $dir    Folder path with trailing slash.
	 */
	public static function register( $domain, $dir ) {
		self::$dirs[ $domain ] = $dir;
		add_filter( 'gettext_' . $domain, array( __CLASS__, 'translate' ), 10, 3 );
	}

	/**
	 * Language saved in the settings.
	 *
	 * @return string
	 */
	public static function choice() {
		$settings = get_option( 'tecinfosp_ssr_settings', array() );
		$choice   = is_array( $settings ) && isset( $settings['language'] ) ? $settings['language'] : 'auto';
		return in_array( $choice, array( 'auto', 'en', 'pt_BR', 'es' ), true ) ? $choice : 'auto';
	}

	/**
	 * Forget the resolved language (after the setting changes).
	 */
	public static function reset() {
		self::$current = null;
	}

	/**
	 * Resolve the language for this request.
	 *
	 * @return array{0:string,1:bool}
	 */
	private static function current() {
		if ( null !== self::$current ) {
			return self::$current;
		}

		$choice = self::choice();
		$auto   = 'auto' === $choice;
		if ( $auto ) {
			$prefix = substr( determine_locale(), 0, 2 );
			if ( 'pt' === $prefix ) {
				$choice = 'pt_BR';
			} elseif ( 'es' === $prefix ) {
				$choice = 'es';
			} else {
				$choice = 'en';
			}
		}

		$resolved = array( $choice, $auto );
		// The user's own language is only known once WordPress has finished loading.
		if ( did_action( 'init' ) ) {
			self::$current = $resolved;
		}
		return $resolved;
	}

	/**
	 * Translation map for a domain and language.
	 *
	 * @param string $domain Text domain.
	 * @param string $lang   Language code.
	 * @return array<string,string>
	 */
	private static function map( $domain, $lang ) {
		if ( ! isset( self::$maps[ $domain ][ $lang ] ) ) {
			$file = self::$dirs[ $domain ] . $domain . '-' . $lang . '.php';
			$map  = is_readable( $file ) ? include $file : array();
			self::$maps[ $domain ][ $lang ] = is_array( $map ) ? $map : array();
		}
		return self::$maps[ $domain ][ $lang ];
	}

	/**
	 * Filter callback for gettext_{domain}.
	 *
	 * @param string $translation Translation found by WordPress.
	 * @param string $text        Original English text.
	 * @param string $domain      Text domain.
	 * @return string
	 */
	public static function translate( $translation, $text, $domain ) {
		list( $lang, $auto ) = self::current();

		if ( $auto && $translation !== $text ) {
			return $translation; // WordPress already has a translation for the site language: keep it.
		}
		if ( 'en' === $lang ) {
			return $text;
		}

		$map = self::map( $domain, $lang );
		return isset( $map[ $text ] ) ? $map[ $text ] : $translation;
	}
}
