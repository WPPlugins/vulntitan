<?php

namespace VulnTitan\Admin\Pages;

class TemplateParts
{
    public static function header()
    { ?>
        <div class="vulntitan-topbar">
            <div class="vulntitan-logo">
                <img src="<?php echo esc_url(VULNTITAN_PLUGIN_URL); ?>/assets/img/vulntitan-dark.png" alt="VulnTitan" class="vulntitan-logo-img">

                <h1 style="display: flex; align-items: center;">
                    <span class="vulntitan-text-white">Vuln</span><span class="vulntitan-text-sky">Titan</span>
                </h1>
            </div>
            <nav class="vulntitan-nav-links">
                <a href="<?php echo esc_url( admin_url('admin.php?page=vulntitan') ); ?>"
                    class="<?php echo self::get_current_screen()->id === 'toplevel_page_vulntitan' ? 'active' : ''; ?>">
                    <?php esc_html_e('Dashboard', 'vulntitan'); ?>
                </a>

                <a href="https://vulntitan.com/vulntitan-pro/?utm_source=vulntitan-dashboard&utm_medium=wp-admin&utm_campaign=upgrade-to-pro" target="_blank" rel="noopener noreferrer">
                    <?php esc_html_e('Upgrade to PRO', 'vulntitan'); ?>
                </a>
            </nav>
        </div>
        <?php
    }

    public static function sidebar()
    { ?>
        <!-- Right Sidebar -->
        <aside class="vulntitan-sidebar">
            <h3>🚀 Upgrade to PRO</h3>
            <ul class="vultitan-list">
                <li>🔄 Scheduled automatic scans</li>
                <li>📬 Email notifications with scan PDF reports</li>
                <li>🧪 Advanced malware and integrity scanners</li>
                <li>📊 Detailed PDF reports for audits</li>
                <li>📞 Priority support with faster response times</li>
            </ul>
            <a href="https://vulntitan.com/vulntitan-pro/?utm_source=vulntitan-dashboard&utm_medium=sidebar&utm_campaign=upgrade" target="_blank" class="vultitan-btn-primary" rel="noopener noreferrer">
                ⭐ <?php esc_html_e('Upgrade to PRO', 'vulntitan'); ?>
            </a>

            <hr style="margin: 1.5rem 0; border-color: #20252F;">

            <h3>📬 Need Help?</h3>
            <p class="text-sm">
                <?php esc_html_e('Priority support is available to Pro users.', 'vulntitan'); ?>
            </p>
            <a href="https://vulntitan.com/support" target="_blank" class="vultitan-btn-small" rel="noopener noreferrer">🛠 <?php esc_html_e('Contact Support', 'vulntitan'); ?></a>
        </aside>
    <?php
    }


    public static function footer()
    { ?>
        <p class="vulntitan-version">
            <span class="vulntitan-badge">VulnTitan v<?php echo esc_html(self::get_plugin_version()); ?></span>
        </p>
    <?php
    }

    public static function get_current_screen() {
        return get_current_screen();
    }

    public static function get_plugin_version()
    {
        $pluginData = get_plugin_data(VULNTITAN_PLUGIN_DIR . '/vulntitan.php');
        
        return $pluginData['Version'] ?? '1.0.0'; 
    }
}
