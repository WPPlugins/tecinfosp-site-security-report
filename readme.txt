=== TECINFOSP Site Security Report ===
Contributors: tecinfosp
Tags: security, vulnerability, monitoring, integrity, audit
Requires at least: 6.2
Tested up to: 7.1
Requires PHP: 7.4
Stable tag: 0.6.0
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

A plain-language security report: signs of intrusion, known vulnerabilities and risky settings, ranked by what to fix first. In EN, PT-BR and ES.

== Description ==

TECINFOSP Site Security Report scans your WordPress site every day and answers one question in plain language: what should I fix first?

It is a report, not a firewall. It is made for site owners who are not security specialists:

* One verdict at the top ("Your site is at risk", "needs attention" or "is in good shape") and a score from 0 to 100.
* Every issue comes with a short explanation and the exact action to take, most serious first.
* The whole interface is available in English, Português (Brasil) and Español, selectable inside the plugin regardless of the site language.
* When an issue is expected (a new administrator you created, a file you put there), confirm it with one click and it leaves the list and the score. Anything new under the same issue shows again.
* Nothing runs on visitor page loads, and no account or key is required.

**Intrusion signs**

* WordPress core files that differ from the official release
* Unexpected PHP files inside wp-admin and wp-includes
* PHP files in the uploads folder
* Repeated failed logins from the same IP address
* Administrator accounts created or promoted recently

**Vulnerabilities**

* Plugins and themes with updates available
* Plugins closed in the WordPress.org directory
* Plugins not updated in over two years
* Known vulnerabilities in installed plugins (optional, with your own WPScan API token)

**Platform**

* Outdated WordPress and PHP versions
* Missing HTTPS
* Debug output shown to visitors, exposed debug.log
* File editor enabled, "admin" username, wp-config.php permissions, unused plugins

**Languages**

The interface is available in English, Português (Brasil) and Español. It follows the WordPress language by default, and you can pick another one at the top of the plugin screen.

TECINFOSP Site Security Report is developed by TECINFOSP®.

**Activity log**

Logins, failed logins, new administrators, plugin activation and theme changes, kept for 30 days.

== External services ==

This plugin connects to the following services:

**WordPress.org API (api.wordpress.org)**
Used on every scan to download the official checksums of WordPress core files and to check whether each installed plugin is still available and maintained in the plugin directory. It sends your WordPress version, locale and the slugs of installed plugins. [Privacy policy](https://wordpress.org/about/privacy/).

**WPScan API (wpscan.com)**: optional
Used only if you enter your own WPScan API token in the settings. On each scan it sends the slug of each installed plugin, together with your token, to look up known vulnerabilities. Nothing is sent to WPScan when no token is set. [Terms](https://wpscan.com/terms/), [Privacy policy](https://automattic.com/privacy/).

== Privacy ==

The activity log stores usernames and IP addresses of login attempts in your own database. Entries are deleted after 30 days, and everything is removed when the plugin is uninstalled. No data is sent to the plugin author.

== Installation ==

1. Upload the plugin folder to `/wp-content/plugins/`, or install the zip from Plugins > Add New.
2. Activate the plugin.
3. Open the "Security Report" menu and click "Scan now".

== Frequently Asked Questions ==

= Does it fix the problems it finds? =

No. This plugin reports issues and explains how to resolve them.

= Does it slow down my site? =

Scans run once a day in the background, or when you click "Scan now". Nothing runs on visitor page loads apart from recording login events.

= For developers =

* `tecinfosp_ssr_findings` filter: add your own checks.
* `tecinfosp_ssr_scan_completed` action: runs after each scan with the current and previous results.
* `tecinfosp_ssr_event_logged` action: runs when an activity event is recorded.
* `tecinfosp_ssr_finding_actions` action: runs at the end of each issue card on the report screen.

== Changelog ==

= 0.6.0 =
* Renamed to TECINFOSP Site Security Report.
* The WordPress version is read with wp_get_wp_version(); core files are no longer included directly.

= 0.5.0 =
* Confirm an issue you have checked: it leaves the list and the score, stays under "Confirmed by you" and can be undone. New items under the same issue show again.

= 0.3.0 =
* Plugin renamed.

= 0.2.1 =
* Settings: instructions for getting a WPScan API token.

= 0.2.0 =
* New report screen: plain-language verdict, score, issues grouped by severity, separate tabs for activity and settings.
* Language selector: English, Português (Brasil), Español.
* Fixed: core files were wrongly reported as modified on sites whose WordPress language differs from the installed package.

= 0.1.0 =
* First release.
