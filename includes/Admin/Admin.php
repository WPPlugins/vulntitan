<?php

namespace VulnTitan\Admin;

use VulnTitan\Api\Client;

class Admin 
{
    public function init(): void
    {
        if (is_admin()) {
            add_action('admin_menu', [$this, 'addAdminMenu']);
        }

        add_action('admin_enqueue_scripts', [$this, 'enqueueAssets']);
        add_action('wp_ajax_vulntitan_scan_item', [$this, 'handleAjaxScan']);
    }

    public function enqueueAssets($hook)
    {
        wp_enqueue_style(
            'vulntitan-admin-global',
            VULNTITAN_PLUGIN_URL . '/assets/css/admin-global.min.css',
            [],
            VULNTITAN_PLUGIN_VERSION
        );

        if ($hook !== 'toplevel_page_vulntitan') {
            return;
        }

        wp_enqueue_style(
            'vulntitan-admin',
            VULNTITAN_PLUGIN_URL . '/assets/css/admin.min.css',
            [],
            VULNTITAN_PLUGIN_VERSION
        );

        wp_register_script(
            'vulntitan-scan',
            VULNTITAN_PLUGIN_URL . '/assets/js/vulnerability-scan.min.js',
            ['jquery'],
            VULNTITAN_PLUGIN_VERSION,
            true
        );

        // Collect scan items
        $scanItems = [];

        require_once ABSPATH . 'wp-admin/includes/plugin.php';
        $plugins = get_plugins();

        foreach ($plugins as $pluginFile => $pluginData) {
            $scanItems[] = [
                'type'    => 'plugin',
                'slug'    => dirname($pluginFile),
                'version' => $pluginData['Version'],
                'label'   => 'Plugin: ' . $pluginData['Name'],
            ];
        }

        $theme = wp_get_theme();
        $scanItems[] = [
            'type'    => 'theme',
            'slug'    => $theme->get_stylesheet(),
            'version' => $theme->get('Version'),
            'label'   => 'Theme: ' . $theme->get('Name'),
        ];

        $scanItems[] = [
            'type'    => 'core',
            'slug'    => 'wordpress',
            'version' => get_bloginfo('version'),
            'label'   => 'WordPress Core',
        ];

        wp_localize_script('vulntitan-scan', 'VulnTitanScan', [
            'ajaxUrl' => admin_url('admin-ajax.php'),
            'nonce'   => wp_create_nonce('vulntitan_ajax_scan'),
            'scanItems' => $scanItems,
            'i18n' => [
                'scanning' => esc_html__('Scanning...', 'vulntitan'),
                'scan_now' => esc_html__('Scan Now', 'vulntitan'),
                'no_targets' => esc_html__('No scan targets found.', 'vulntitan'),
                'scan_finished' => esc_html__('Scan finished.', 'vulntitan'),
                'scan_stopped' => esc_html__('Scan stopped due to error.', 'vulntitan'),
                'error' => esc_html__('Error', 'vulntitan'),
                'no_vulns' => esc_html__('No vulnerabilities found.', 'vulntitan'),
                'read_more' => esc_html__('Read More', 'vulntitan'),
                'severity' => esc_html__('Severity', 'vulntitan'),
                'cve' => esc_html__('CVE', 'vulntitan'),
            ]
        ]);

        wp_enqueue_script('vulntitan-scan');
    }

    public function addAdminMenu(): void
    {
        add_menu_page(
            esc_html__('VulnTitan Scanner', 'vulntitan'),
            esc_html__('VulnTitan', 'vulntitan'),
            'manage_options',
            'vulntitan',
            [ScannerPage::class, 'render'],
            VULNTITAN_PLUGIN_URL . '/assets/img/vulntitan-32x32.png?ver=0.1',
        );
    }

    public function handleAjaxScan()
    {
        check_ajax_referer('vulntitan_ajax_scan', 'nonce');

        $item = isset($_POST['item']) ? (array) wp_unslash($_POST['item']) : null;

        $type = sanitize_key($item['type']);
        $slug = sanitize_text_field($item['slug']);
        $version = sanitize_text_field($item['version']);

        if (!$item || !isset($type, $slug, $version)) {
            wp_send_json_error(['message' => esc_html__('Invalid scan item.', 'vulntitan')]);
        }

        $client = new Client();

        // Run the scan based on type
        $result = match ($item['type']) {
            'plugin' => $client->checkPlugin($slug, $version),
            'theme'  => $client->checkTheme($slug, $version),
            'core'   => $client->checkCore($version),
            default  => ['success' => false, 'message' => esc_html__('Unknown item type.', 'vulntitan'), 'vulnerabilities' => []],
        };

        // If API call failed
        if (!($result['success'] ?? false)) {
            wp_send_json_error(['message' => $result['message'] ?? esc_html__('Unknown error occurred.', 'vulntitan')]);
        }

        // Successful response
        wp_send_json_success([
            'message' => $result['message'],
            'vulnerabilities' => $result['vulnerabilities'],
        ]);
    }
}
