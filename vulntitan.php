<?php
/**
 * Plugin Name: VulnTitan
 * Plugin URI: https://vulntitan.com/vulntitan/
 * Description: Detect known security vulnerabilities in plugins, themes, and core files using real-time data from the VulnTitan API.
 * Version: 1.0.5
 * Author: VulnTitan
 * Author URI: https://vulntitan.com
 * License: GPLv2 or later
 * License URI: https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain: vulntitan
 * Domain Path: /languages
 * Requires PHP: 7.4
 */

defined('ABSPATH') || exit;

// Use Composer autoload
$autoload = __DIR__ . '/vendor/autoload.php';
if (file_exists($autoload)) {
    require_once $autoload;
} else {
    wp_die('Autoload file missing.');
}

use VulnTitan\Plugin;

// Development mode to bust caching
define('VULNTITAN_DEVELOPMENT', false);

// Define plugin constants
define('VULNTITAN_PLUGIN_VERSION', VULNTITAN_DEVELOPMENT ? uniqid() : '1.0.5');
define('VULNTITAN_PLUGIN_BASENAME', plugin_basename(__FILE__));
define('VULNTITAN_PLUGIN_DIR', untrailingslashit(plugin_dir_path(__FILE__)));
define('VULNTITAN_PLUGIN_URL', untrailingslashit(plugins_url('', __FILE__)));
define('VULNTITAN_BASELINE_FILE', VULNTITAN_PLUGIN_DIR . '/storage/vulntitan_baseline.json');

// Bootstrap plugin
add_action('plugins_loaded', function () {
    (new Plugin())->init();
});
