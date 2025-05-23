<?php

namespace VulnTitan\Admin;

use VulnTitan\Admin\Pages\Dashboard;
use VulnTitan\Admin\Pages\Upgrade;

class Admin 
{
    public function init(): void
    {
        if (is_admin()) {
            add_action('admin_menu', [$this, 'addAdminMenu']);
        }

        add_action('admin_enqueue_scripts', [$this, 'enqueueAssets']);

        (new Ajax())->register();
    }

    public function enqueueAssets($hook)
    {
        $isDev = defined('VULNTITAN_DEVELOPMENT') && VULNTITAN_DEVELOPMENT === true;

        $cssSuffix = $isDev ? '' : '.min';
        $jsSuffix  = $isDev ? '' : '.min';

        wp_enqueue_style(
            'vulntitan-admin-global',
            VULNTITAN_PLUGIN_URL . "/assets/css/admin-global{$cssSuffix}.css",
            [],
            VULNTITAN_PLUGIN_VERSION
        );

        if ($hook !== 'toplevel_page_vulntitan' && $hook !==  'vulntitan_page_vulntitan-upgrade') {
            return;
        }

        if ($hook === 'vulntitan_page_vulntitan-upgrade') {
            wp_enqueue_style(
                'vulntitan-upgrade',
                VULNTITAN_PLUGIN_URL . "/assets/css/upgrade{$cssSuffix}.css",
                [],
                VULNTITAN_PLUGIN_VERSION
            );
        }

        wp_enqueue_style(
            'vulntitan-admin',
            VULNTITAN_PLUGIN_URL . "/assets/css/admin{$cssSuffix}.css",
            [],
            VULNTITAN_PLUGIN_VERSION
        );

        wp_register_script(
            'vulntitan-core', 
            VULNTITAN_PLUGIN_URL . "/assets/js/core.js", 
            ['jquery'], 
            VULNTITAN_PLUGIN_VERSION, 
            true
        );

        wp_register_script(
            'vulntitan-malware-scanner',
            VULNTITAN_PLUGIN_URL . "/assets/js/malware-scanner{$jsSuffix}.js",
            ['jquery'],
            VULNTITAN_PLUGIN_VERSION,
            true
        );

        wp_register_script(
            'vulntitan-integrity-scanner',
            VULNTITAN_PLUGIN_URL . "/assets/js/integrity-scanner{$jsSuffix}.js",
            ['jquery'],
            VULNTITAN_PLUGIN_VERSION,
            true
        );

        wp_register_script(
            'vulntitan-vulnerability-scanner',
            VULNTITAN_PLUGIN_URL . "/assets/js/vulnerability-scanner{$jsSuffix}.js",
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

        $themes = wp_get_themes();
        foreach ($themes as $slug => $theme) {
            $version = $theme->get('Version');
            $name    = $theme->get('Name');

            if (!$slug || !$version) {
                continue;
            }

            $scanItems[] = [
                'type'    => 'theme',
                'slug'    => $slug, // or $theme->get_stylesheet()
                'version' => $version,
                'label'   => 'Theme: ' . $name,
            ];
        }

        $scanItems[] = [
            'type'    => 'core',
            'slug'    => 'wordpress',
            'version' => get_bloginfo('version'),
            'label'   => 'WordPress Core',
        ];

        wp_localize_script('vulntitan-core', 'VulnTitan', [
            'ajaxUrl' => admin_url('admin-ajax.php'),
            'nonce'   => wp_create_nonce('vulntitan_ajax_scan'),
            'scanItems' => $scanItems,
            'i18n' => [
                'base' => esc_html__('Base', 'vulntitan'),
                'scanning' => esc_html__('Scanning', 'vulntitan'),
                'scanning_for_malware' => esc_html__('Scanning files for malware', 'vulntitan'),
                'start_scan' => esc_html__('Start Scan', 'vulntitan'),
                'scan_now' => esc_html__('Scan Now', 'vulntitan'),
                'preparing' => esc_html__('Preparing...', 'vulntitan'),
                'scan_finished' => esc_html__('Scan finished.', 'vulntitan'),
                'issues_found' => esc_html__('issue(s) found', 'vulntitan'),
                'no_targets' => esc_html__('No scan targets found.', 'vulntitan'),
                'scan_stopped' => esc_html__('Scan stopped due to error.', 'vulntitan'),
                'scan_init_failed' => esc_html__('Scan initialization failed.', 'vulntitan'),
                'no_files_to_scan' => esc_html__('No matching files to scan.', 'vulntitan'),
                'completed' => esc_html__('Completed.', 'vulntitan'),
                'unknown' => esc_html__('unknown', 'vulntitan'),
                'error' => esc_html__('Error', 'vulntitan'),
                'no_vulns' => esc_html__('No vulnerabilities found.', 'vulntitan'),
                'read_more' => esc_html__('Read More', 'vulntitan'),
                'severity' => esc_html__('Severity', 'vulntitan'),
                'cve' => esc_html__('CVE', 'vulntitan'),
            ]
        ]);

        wp_enqueue_script('vulntitan-core');
        wp_enqueue_script('vulntitan-malware-scanner');
        wp_enqueue_script('vulntitan-integrity-scanner');
        wp_enqueue_script('vulntitan-vulnerability-scanner');
    }

    public function addAdminMenu(): void
    {
        add_menu_page(
            esc_html__('VulnTitan', 'vulntitan'),
            esc_html__('VulnTitan', 'vulntitan'),
            'manage_options',
            'vulntitan',
            [Dashboard::class, 'render'],
            VULNTITAN_PLUGIN_URL . '/assets/img/vulntitan-32x32.png?ver=0.1',
        );

        add_submenu_page(
            'vulntitan',
            esc_html__('Dashboard', 'vulntitan'),
            esc_html__('Dashboard', 'vulntitan'),
            'manage_options',
            'vulntitan',
        );

        add_submenu_page(
            'vulntitan',
            esc_html__('Upgrade', 'vulntitan'),
            esc_html__('Upgrade', 'vulntitan'),
            'manage_options',
            'vulntitan-upgrade',
            [Upgrade::class, 'render'],
        );
    }
}
