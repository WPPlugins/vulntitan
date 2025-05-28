=== VulnTitan – Security Scanner: Vulnerabilities, Malware & File Integrity ===
Tags: security, vulnerability scanner, malware scanner, file integrity, wordpress security, site protection, plugin vulnerabilities, theme vulnerabilities, real-time scanner, free security plugin
Donate link: https://www.paypal.com/ncp/payment/TPGXWZTJX7TDE
Tested up to: 6.8
Requires PHP: 7.4
Stable tag: 1.0.7
License: GPLv2
License URI: https://www.gnu.org/licenses/gpl-2.0.html

VulnTitan is lightweight WordPress security plugin that helps you detect known vulnerabilities, malware infections, and unauthorized file changes. It uses real-time threat data from the VulnTitan API to scan your plugins, themes, and WordPress core for critical issues. With easy-to-understand results, no bloat, and modern scanning logic, VulnTitan gives you the essential tools to secure your site — without slowing it down.

== Description ==
VulnTitan is lightweight WordPress security plugin that helps you detect known vulnerabilities, malware infections, and unauthorized file changes. It uses real-time threat data from the VulnTitan API to scan your plugins, themes, and WordPress core for critical issues. With easy-to-understand results, no bloat, and modern scanning logic, VulnTitan gives you the essential tools to secure your site — without slowing it down.

== External services ==

This plugin connects to an external API at https://vulntitan.com/api/vulnerabilities to fetch up-to-date vulnerability data for WordPress core, plugins, and themes. This data is essential to detect known vulnerabilities during scan operations.

When a scan is performed, the following data is sent to the VulnTitan API:
- The slug and version of each plugin, theme, or WordPress core installation on the site.

This data is transmitted only during scans initiated by the user or by scheduled scan settings. No personal or user-identifying information is collected, transmitted, or stored.

The external service is provided by VulnTitan.com.

- Terms of Service: https://vulntitan.com/terms
- Privacy Policy: https://vulntitan.com/privacy

== Screenshots ==

1. Dashboard view of the vulnerability scanner.
2. Example vulnerability detection results.

== Installation ==

= From your WordPress dashboard =

1. Navigate to **Plugins > Add New**
2. Click **Upload Plugin**
3. Upload the downloaded ZIP file of the plugin
4. Click **Install Now**, then **Activate**

= From FTP or File Manager =

1. Upload the extracted `vulntitan` folder to the `/wp-content/plugins/` directory
2. Go to your WordPress dashboard
3. Navigate to **Plugins > Installed Plugins**
4. Find **VulnTitan Scanner** and click **Activate**

= Once activated =

- Go to **VulnTitan** in your admin menu
- Click **Scan Now** to start scanning your plugins, themes, and core files
- View detailed vulnerability results in real-time

== Frequently Asked Questions ==

= Who owns the VulnTitan API? =
The VulnTitan API is developed, owned, and maintained by the same team behind this plugin. It is not a third-party service. The API is hosted and operated solely by the plugin authors to provide accurate and real-time vulnerability data for WordPress sites.

= What data does the plugin send to the API? =
The plugin sends only non-personal information such as plugin slugs, theme slugs, and WordPress core version numbers. No personal user data, login credentials, email addresses, or any sensitive site information is transmitted or stored.

= Why does the plugin need to connect to the VulnTitan API? =
The VulnTitan API provides up-to-date vulnerability data for plugins, themes, and the WordPress core. This connection is required to scan and detect known security issues based on your installed components.

= Is API usage optional? =
No. The API connection is required for the plugin to function as intended. However, no personal data is collected or stored, and the API is subject to fair use limits to ensure consistent availability.

== Changelog ==

= v1.0.7 - 28 May, 2025 =
* Minor changes.

= v1.0.6 - 28 May, 2025 =
* Improved description and tags.
* Minor changes.

= v1.0.5 - 19 May, 2025 =
* Improved malware scanner to eliminate false-positive results.
* Improved malware scanner scanning speed.
* Improved integrity scanner scanning speed.

= v1.0.4 - 18 May, 2025 =
* Updated themes scanning (all themes are being scanned now).
* Updated readme.txt installation section.
* Introducing the redesigned VulnTitan dashboard for a smoother experience.
* Added malware scanner feature.
* Added file integrity scanner feature.

= v1.0.3 - 13 May, 2025 =
Minor changes.

= v1.0.2 - 12  May, 2025 =
* Minor changes.

= v1.0.1 - 11 May, 2025 =
* Minor changes.

= v1.0.0 - 04 May, 2025  =
* Initial release.
