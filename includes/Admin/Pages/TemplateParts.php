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
                <a href="<?php echo esc_url( admin_url('admin.php?page=vulntitan-firewall') ); ?>"
                    class="<?php echo self::get_current_screen()->id === 'vulntitan_page_vulntitan-firewall' ? 'active' : ''; ?>">
                    <?php esc_html_e('Firewall', 'vulntitan'); ?>
                </a>
            </nav>
        </div>
        <?php
    }

    public static function sidebar()
    { ?>
        <!-- Right Sidebar -->
        <aside class="vulntitan-sidebar">
            <h3>📬 Need Help?</h3>
            <p class="text-sm">
                <?php esc_html_e('Need help with scan results or security hardening? Contact our support team.', 'vulntitan'); ?>
            </p>
            <a href="https://vulntitan.com/contact" target="_blank" class="vultitan-btn-small" rel="noopener noreferrer">🛠 <?php esc_html_e('Contact Support', 'vulntitan'); ?></a>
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
