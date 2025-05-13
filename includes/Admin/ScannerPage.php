<?php

namespace VulnTitan\Admin;

class ScannerPage {

    public static function render(): void
    { 
        $pluginData = get_plugin_data(VULNTITAN_PLUGIN_DIR . '/vulntitan.php');
        $pluginVersion = $pluginData['Version'] ?? '1.0.0'; ?>

        <div class="wrap vulntitan-wrapper">
            <div class="vulntitan-layout">
                <div class="vulntitan-main">
                    <div class="vulntitan-header">
                        <div class="vulntitan-logo-wrapper">
                            <img src="<?php echo esc_url( VULNTITAN_PLUGIN_URL ); ?>/assets/img/vulntitan-dark.png" alt="VulnTitan" class="vulntitan-logo-img">
                            <h1 class="vuln-font-extrabold">
                                <span class="vuln-text-white">Vuln</span><span class="vuln-text-sky">Titan</span>
                            </h1>
                            <p class="vuln-logo-slogan vuln-text-xs vuln-text-gray-400">
                                <?php esc_html_e('The WordPress Vulnerability Index', 'vulntitan'); ?>
                            </p>
                        </div>
                        <div class="vuln-mt-10">
                            <!-- Scan Now Button Form -->
                            <button id="vulntitan-scan-btn" class="button button-primary"><?php esc_html_e('Scan Now', 'vulntitan'); ?></button>
                        </div>
                    </div>

                    <div class="vulntitan-notice">
                    🔒 
                    <?php
                        echo wp_kses(
                            sprintf(
                                // Translators: %s is a hyperlink to the VulnTitan API website.
                                esc_html__(
                                    'This plugin communicates with the %s to retrieve up-to-date vulnerability data for installed plugins, themes, and WordPress core. No personal data is transmitted.',
                                    'vulntitan'
                                ),
                                '<a href="https://vulntitan.com" target="_blank" class="vulntitan-link">VulnTitan API</a>'
                            ),
                            [
                                'a' => [
                                    'href' => [],
                                    'target' => [],
                                    'class' => [],
                                ]
                            ]
                        );
                    ?>
                    </div>

                    <div id="vulntitan-scan-progress-bar-container">
                        <div id="vulntitan-scan-progress" style="height: 24px; background: #1f2937; border-radius: 4px; overflow: hidden; position: relative;">
                            <div id="vulntitan-scan-progress-bar" style="height: 100%; width: 0%; background: #00b4ff; transition: width 0.3s;">
                                <span id="vulntitan-scan-progress-text" style="position: absolute; left: 50%; top: 0; width: 100%; text-align: center; color: #fff; font-weight: bold; line-height: 24px; transform: translateX(-50%); margin:0 10px;">0%</span>
                            </div>
                        </div>
                    </div>


                    <div id="vulntitan-scan-results-container" style="background-color: #131c2b; max-height: 400px; height: 100%; overflow-y: auto; padding:0 20px;">
                        <div id="vulntitan-scan-results" style="margin-top: 20px;"></div>
                    </div>
                </div>
                <!-- Right Sidebar -->
                <aside class="vulntitan-sidebar">
                    <h3>🔥 <?php esc_html_e('Security Tips', 'vulntitan'); ?></h3>
                    <ul style="padding-left: 1rem;">
                        <li>✅ <?php esc_html_e('Keep plugins/themes updated', 'vulntitan'); ?></li>
                        <li>🔒 <?php esc_html_e('Use strong admin passwords', 'vulntitan'); ?></li>
                        <li>🧱 <?php esc_html_e('Use a firewall or WAF', 'vulntitan'); ?></li>
                    </ul>

                    <hr style="margin: 1.5rem 0; border-color: #2e3b4f;">

                    <h3>📢 <?php esc_html_e('Announcements', 'vulntitan'); ?></h3>
                    <p>🔒 <?php esc_html_e('This plugin communicates with the VulnTitan API to retrieve up-to-date vulnerability data. No personal data is collected or transmitted.', 'vulntitan'); ?></p>
                </aside>
            </div>
            <p class="vulntitan-version"><code>VulnTitan v<?php echo esc_html($pluginVersion); ?></code></p>
        </div>
    <?php
    }
}
