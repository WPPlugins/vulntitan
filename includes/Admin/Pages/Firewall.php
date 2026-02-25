<?php

namespace VulnTitan\Admin\Pages;

class Firewall extends TemplateParts
{
    public static function render()
    { ?>
        <div class="wrap vulntitan-wrapper">
            <div class="vulntitan-layout">
                <div class="vulntitan-main">
                    <?php self::header(); ?>

                    <div class="vulntitan-dashboard-section-wrapper vulntitan-firewall-page" id="vulntitan-firewall-page">
                        <div class="vulntitan-firewall-header">
                            <h2 class="vulntitan-firewall-title"><?php esc_html_e('Firewall Control Center', 'vulntitan'); ?></h2>
                            <p class="vulntitan-firewall-subtitle"><?php esc_html_e('Harden access with login lockout rules and monitor blocked traffic in real time. Firewall runtime is loaded through MU plugins.', 'vulntitan'); ?></p>
                        </div>

                        <div id="vulntitan-firewall-feedback" class="vulntitan-firewall-feedback" style="display:none;"></div>
                        <div id="vulntitan-firewall-overview" class="vulntitan-firewall-overview"></div>

                        <div class="vulntitan-firewall-grid">
                            <section class="vulntitan-firewall-panel">
                                <h3 class="vulntitan-firewall-panel-title"><?php esc_html_e('Firewall Settings', 'vulntitan'); ?></h3>

                                <div class="vulntitan-firewall-form">
                                    <label class="vulntitan-firewall-toggle">
                                        <input type="checkbox" id="vulntitan-firewall-enabled" class="vulntitan-firewall-checkbox" checked>
                                        <span><?php esc_html_e('Enable Firewall', 'vulntitan'); ?></span>
                                    </label>

                                    <label class="vulntitan-firewall-toggle">
                                        <input type="checkbox" id="vulntitan-firewall-login-protection" class="vulntitan-firewall-checkbox" checked>
                                        <span><?php esc_html_e('Enable Login Protection', 'vulntitan'); ?></span>
                                    </label>

                                    <div class="vulntitan-firewall-field-group">
                                        <h4 class="vulntitan-firewall-group-title"><?php esc_html_e('WAF Payload Protection', 'vulntitan'); ?></h4>
                                        <p class="vulntitan-firewall-group-description"><?php esc_html_e('Inspect request parameters for common SQL injection and command injection payloads.', 'vulntitan'); ?></p>
                                    </div>

                                    <label class="vulntitan-firewall-toggle">
                                        <input type="checkbox" id="vulntitan-firewall-waf-sqli-enabled" class="vulntitan-firewall-checkbox" checked>
                                        <span><?php esc_html_e('Enable SQL Injection Rule Set', 'vulntitan'); ?></span>
                                    </label>

                                    <label class="vulntitan-firewall-toggle">
                                        <input type="checkbox" id="vulntitan-firewall-waf-command-enabled" class="vulntitan-firewall-checkbox" checked>
                                        <span><?php esc_html_e('Enable Command Injection Rule Set', 'vulntitan'); ?></span>
                                    </label>

                                    <label class="vulntitan-firewall-field">
                                        <span class="vulntitan-firewall-field-label"><?php esc_html_e('WAF Whitelist (Path patterns)', 'vulntitan'); ?></span>
                                        <textarea id="vulntitan-firewall-waf-whitelist-paths" class="vulntitan-firewall-input vulntitan-firewall-textarea" rows="5" placeholder="/wp-json/my-plugin/*&#10;/custom-safe-endpoint"></textarea>
                                        <small class="vulntitan-firewall-field-help"><?php esc_html_e('One pattern per line. Use * wildcard only when needed. Whitelist applies to SQLi/Command rules, not traversal/sensitive-file blocks.', 'vulntitan'); ?></small>
                                    </label>

                                    <label class="vulntitan-firewall-field">
                                        <span class="vulntitan-firewall-field-label"><?php esc_html_e('Max failed attempts', 'vulntitan'); ?></span>
                                        <input type="number" id="vulntitan-firewall-max-attempts" class="vulntitan-firewall-input" min="2" max="20" value="5">
                                    </label>

                                    <label class="vulntitan-firewall-field">
                                        <span class="vulntitan-firewall-field-label"><?php esc_html_e('Lockout duration (minutes)', 'vulntitan'); ?></span>
                                        <input type="number" id="vulntitan-firewall-lockout-minutes" class="vulntitan-firewall-input" min="5" max="240" value="15">
                                    </label>

                                    <label class="vulntitan-firewall-field">
                                        <span class="vulntitan-firewall-field-label"><?php esc_html_e('Log retention (days)', 'vulntitan'); ?></span>
                                        <input type="number" id="vulntitan-firewall-log-retention" class="vulntitan-firewall-input" min="1" max="365" value="30">
                                    </label>
                                </div>

                                <div class="vulntitan-firewall-actions">
                                    <button type="button" class="vulntitan-fw-btn vulntitan-fw-btn-primary" id="vulntitan-firewall-save-settings"><?php esc_html_e('Save Settings', 'vulntitan'); ?></button>
                                    <button type="button" class="vulntitan-fw-btn vulntitan-fw-btn-secondary" id="vulntitan-firewall-refresh"><?php esc_html_e('Refresh', 'vulntitan'); ?></button>
                                    <button type="button" class="vulntitan-fw-btn vulntitan-fw-btn-danger" id="vulntitan-firewall-clear-logs"><?php esc_html_e('Clear Logs', 'vulntitan'); ?></button>
                                </div>
                            </section>

                            <section class="vulntitan-firewall-panel">
                                <h3 class="vulntitan-firewall-panel-title"><?php esc_html_e('Recent Firewall Events', 'vulntitan'); ?></h3>
                                <div id="vulntitan-firewall-logs-empty" class="vulntitan-firewall-empty">
                                    <?php esc_html_e('No firewall events recorded yet.', 'vulntitan'); ?>
                                </div>
                                <div id="vulntitan-firewall-logs-list" class="vulntitan-firewall-log-list"></div>
                            </section>
                        </div>
                    </div>
                </div>
                <?php self::sidebar(); ?>
            </div>
            <?php self::footer(); ?>
        </div>
    <?php
    }
}
