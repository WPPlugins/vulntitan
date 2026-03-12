<?php

namespace VulnTitan\Admin;

use VulnTitan\Admin\Pages\Dashboard;
use VulnTitan\Admin\Pages\Firewall;

class Admin 
{
    protected function assetVersion(string $relativePath): string
    {
        $file = VULNTITAN_PLUGIN_DIR . '/' . ltrim($relativePath, '/');

        if (!file_exists($file)) {
            return (string) VULNTITAN_PLUGIN_VERSION;
        }

        $mtime = filemtime($file);
        return $mtime !== false ? (string) $mtime : (string) VULNTITAN_PLUGIN_VERSION;
    }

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
            $this->assetVersion("assets/css/admin-global{$cssSuffix}.css")
        );

        $isDashboardPage = $hook === 'toplevel_page_vulntitan';
        $isFirewallPage = $hook === 'vulntitan_page_vulntitan-firewall';

        if (!$isDashboardPage && !$isFirewallPage) {
            return;
        }

        wp_enqueue_style(
            'vulntitan-admin',
            VULNTITAN_PLUGIN_URL . "/assets/css/admin{$cssSuffix}.css",
            [],
            $this->assetVersion("assets/css/admin{$cssSuffix}.css")
        );

        wp_register_script(
            'vulntitan-core', 
            VULNTITAN_PLUGIN_URL . "/assets/js/core.js", 
            ['jquery'], 
            $this->assetVersion('assets/js/core.js'), 
            true
        );

        wp_register_script(
            'vulntitan-malware-scanner',
            VULNTITAN_PLUGIN_URL . "/assets/js/malware-scanner{$jsSuffix}.js",
            ['jquery'],
            $this->assetVersion("assets/js/malware-scanner{$jsSuffix}.js"),
            true
        );

        wp_register_script(
            'vulntitan-integrity-scanner',
            VULNTITAN_PLUGIN_URL . "/assets/js/integrity-scanner{$jsSuffix}.js",
            ['jquery'],
            $this->assetVersion("assets/js/integrity-scanner{$jsSuffix}.js"),
            true
        );

        wp_register_script(
            'vulntitan-vulnerability-scanner',
            VULNTITAN_PLUGIN_URL . "/assets/js/vulnerability-scanner{$jsSuffix}.js",
            ['jquery'],
            $this->assetVersion("assets/js/vulnerability-scanner{$jsSuffix}.js"),
            true
        );

        wp_register_script(
            'vulntitan-firewall',
            VULNTITAN_PLUGIN_URL . "/assets/js/firewall{$jsSuffix}.js",
            ['jquery'],
            $this->assetVersion("assets/js/firewall{$jsSuffix}.js"),
            true
        );

        if ($isFirewallPage) {
            wp_localize_script('vulntitan-firewall', 'VulnTitan', [
                'ajaxUrl' => admin_url('admin-ajax.php'),
                'nonce'   => wp_create_nonce('vulntitan_ajax_scan'),
                'i18n' => [
                    'firewall_loading' => esc_html__('Loading firewall data...', 'vulntitan'),
                    'firewall_load_failed' => esc_html__('Failed to load firewall data.', 'vulntitan'),
                    'firewall_settings_saved' => esc_html__('Firewall settings saved.', 'vulntitan'),
                    'firewall_save_failed' => esc_html__('Failed to save firewall settings.', 'vulntitan'),
                    'firewall_logs_cleared' => esc_html__('Firewall logs cleared.', 'vulntitan'),
                    'firewall_clear_failed' => esc_html__('Failed to clear firewall logs.', 'vulntitan'),
                    'firewall_confirm_clear' => esc_html__('Clear firewall log history?', 'vulntitan'),
                    'firewall_overview_total' => esc_html__('Events (24h)', 'vulntitan'),
                    'firewall_overview_blocked' => esc_html__('Blocked (24h)', 'vulntitan'),
                    'firewall_overview_login_failed' => esc_html__('Login Failed (24h)', 'vulntitan'),
                    'firewall_overview_lockouts' => esc_html__('Lockouts (24h)', 'vulntitan'),
                    'firewall_mu_active' => esc_html__('MU loader active', 'vulntitan'),
                    'firewall_mu_inactive' => esc_html__('MU loader inactive', 'vulntitan'),
                    'firewall_no_logs' => esc_html__('No firewall events recorded yet.', 'vulntitan'),
                    'firewall_custom_login_disabled' => esc_html__('Custom login URL is disabled. Leave the slug blank to keep the default WordPress login endpoints.', 'vulntitan'),
                    'firewall_event_unknown' => esc_html__('Unknown event', 'vulntitan'),
                    'firewall_event_login_failed' => esc_html__('Login failed', 'vulntitan'),
                    'firewall_event_login_blocked' => esc_html__('Login blocked', 'vulntitan'),
                    'firewall_event_login_lockout' => esc_html__('IP lockout', 'vulntitan'),
                    'firewall_event_login_recovered' => esc_html__('Login recovered', 'vulntitan'),
                    'firewall_event_request_blocked' => esc_html__('Request blocked', 'vulntitan'),
                ],
            ]);

            wp_enqueue_script('vulntitan-firewall');
            return;
        }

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
                'no_problematic_files' => esc_html__('No problematic files detected.', 'vulntitan'),
                'problematic_files_detected' => esc_html__('problematic file(s) detected.', 'vulntitan'),
                'integrity_internal_queue_notice' => esc_html__('This is a temporary VulnTitan queue file generated during scanning. It is usually removed automatically and should not be manually deleted while scan tasks are active.', 'vulntitan'),
                'integrity_internal_storage_notice' => esc_html__('This file is inside VulnTitan internal storage. Review carefully before taking action.', 'vulntitan'),
                'integrity_next_step_core_modified' => esc_html__('Core files are modified. Replace them with clean WordPress core files for the same WordPress version.', 'vulntitan'),
                'integrity_next_step_extension_modified' => esc_html__('Plugin/theme files are modified. If changes are not intentional, reinstall affected plugins/themes from trusted sources.', 'vulntitan'),
                'integrity_next_step_missing' => esc_html__('Some expected files are missing. Restore from a trusted package or backup.', 'vulntitan'),
                'integrity_next_step_unexpected' => esc_html__('Unexpected files were detected. Verify file ownership and purpose before deletion.', 'vulntitan'),
                'integrity_next_step_error' => esc_html__('Some files could not be analyzed. Check file permissions and server access, then rerun the scan.', 'vulntitan'),
                'integrity_next_step_finalize' => esc_html__('After fixes, rerun Integrity scan and regenerate baseline only when results are expected.', 'vulntitan'),
                'vuln_overview_title' => esc_html__('Vulnerability Overview', 'vulntitan'),
                'vuln_scanned_targets' => esc_html__('Scanned Targets', 'vulntitan'),
                'vuln_vulnerable_targets' => esc_html__('Vulnerable Targets', 'vulntitan'),
                'vuln_total_findings' => esc_html__('Total Findings', 'vulntitan'),
                'vuln_components_title' => esc_html__('Vulnerable Components', 'vulntitan'),
                'vuln_components_empty' => esc_html__('No vulnerable components detected so far.', 'vulntitan'),
                'vuln_details_title' => esc_html__('Scan Details', 'vulntitan'),
                'vuln_component_clean' => esc_html__('No vulnerabilities found for this component.', 'vulntitan'),
                'vuln_issues_found' => esc_html__('issue(s) found', 'vulntitan'),
                'vuln_type_plugin' => esc_html__('Plugin', 'vulntitan'),
                'vuln_type_theme' => esc_html__('Theme', 'vulntitan'),
                'vuln_type_core' => esc_html__('Core', 'vulntitan'),
                'vuln_type_unknown' => esc_html__('Component', 'vulntitan'),
                'vuln_severity_critical' => esc_html__('Critical', 'vulntitan'),
                'vuln_severity_high' => esc_html__('High', 'vulntitan'),
                'vuln_severity_medium' => esc_html__('Medium', 'vulntitan'),
                'vuln_severity_low' => esc_html__('Low', 'vulntitan'),
                'vuln_severity_unknown' => esc_html__('Unknown', 'vulntitan'),
                'malware_overview_title' => esc_html__('Malware Overview', 'vulntitan'),
                'malware_total_files' => esc_html__('Total Files', 'vulntitan'),
                'malware_processed_files' => esc_html__('Processed', 'vulntitan'),
                'malware_clean_files' => esc_html__('Clean', 'vulntitan'),
                'malware_infected_files' => esc_html__('Infected', 'vulntitan'),
                'malware_problematic_files' => esc_html__('Problematic Files', 'vulntitan'),
                'malware_problematic_none' => esc_html__('No problematic files detected in malware scan.', 'vulntitan'),
                'malware_problematic_detected' => esc_html__('problematic file(s) detected by malware scan.', 'vulntitan'),
                'malware_status_clean' => esc_html__('clean', 'vulntitan'),
                'malware_status_infected' => esc_html__('infected', 'vulntitan'),
                'malware_status_skipped' => esc_html__('skipped', 'vulntitan'),
                'malware_status_error' => esc_html__('error', 'vulntitan'),
                'malware_preview_toggle' => esc_html__('Open code preview', 'vulntitan'),
                'malware_preview_line' => esc_html__('Line', 'vulntitan'),
                'malware_fix_apply' => esc_html__('Apply Fix', 'vulntitan'),
                'malware_fixing' => esc_html__('Fixing...', 'vulntitan'),
                'malware_fixed' => esc_html__('Fixed', 'vulntitan'),
                'malware_fix_confirm' => esc_html__('Apply safe fix for this suspicious line? A backup will be created.', 'vulntitan'),
                'malware_fix_no_line' => esc_html__('This finding has no exact line, so auto-fix is not available.', 'vulntitan'),
                'malware_fix_unavailable' => esc_html__('Auto-fix is disabled for low-risk findings.', 'vulntitan'),
                'malware_fix_success' => esc_html__('Fix applied.', 'vulntitan'),
                'malware_fix_error' => esc_html__('Auto-fix failed.', 'vulntitan'),
                'malware_fix_backup' => esc_html__('Backup', 'vulntitan'),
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
            VULNTITAN_PLUGIN_URL . '/assets/img/vulntitan-32x32.png?ver=2.0',
            74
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
            esc_html__('Firewall', 'vulntitan'),
            esc_html__('Firewall', 'vulntitan'),
            'manage_options',
            'vulntitan-firewall',
            [Firewall::class, 'render'],
        );

    }
}
