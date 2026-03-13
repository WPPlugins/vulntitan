<?php

namespace VulnTitan\Admin\Pages;

class Firewall extends TemplateParts
{
    public static function render()
    { ?>
        <div class="wrap vulntitan-wrapper vulntitan-wrapper--firewall">
            <div class="vulntitan-layout">
                <div class="vulntitan-main">
                    <?php self::header(); ?>

                    <div class="vulntitan-dashboard-section-wrapper vulntitan-firewall-page" id="vulntitan-firewall-page">
                        <section class="vulntitan-firewall-hero">
                            <div class="vulntitan-firewall-hero-content">
                                <span class="vulntitan-elite-kicker"><?php esc_html_e('Firewall Command Center', 'vulntitan'); ?></span>
                                <h2 class="vulntitan-firewall-title"><?php esc_html_e('Adaptive WAF and Login Shield', 'vulntitan'); ?></h2>
                                <p class="vulntitan-firewall-subtitle"><?php esc_html_e('Harden access with intelligent lockout policies, payload inspection, and real-time traffic telemetry. Firewall runtime is deployed as an MU loader.', 'vulntitan'); ?></p>
                                <div class="vulntitan-firewall-hero-metrics">
                                    <span class="vulntitan-metric-pill"><?php esc_html_e('Threat Containment', 'vulntitan'); ?></span>
                                    <span class="vulntitan-metric-pill"><?php esc_html_e('WAF Payload Guard', 'vulntitan'); ?></span>
                                    <span class="vulntitan-metric-pill"><?php esc_html_e('Identity Lockouts', 'vulntitan'); ?></span>
                                </div>
                            </div>
                            <div class="vulntitan-firewall-hero-panel">
                                <div class="vulntitan-panel-title"><?php esc_html_e('Live Overview', 'vulntitan'); ?></div>
                                <div id="vulntitan-firewall-overview" class="vulntitan-firewall-overview"></div>
                            </div>
                        </section>

                        <div id="vulntitan-firewall-feedback" class="vulntitan-firewall-feedback" style="display:none;"></div>

                        <div class="vulntitan-firewall-grid">
                            <section class="vulntitan-firewall-panel vulntitan-firewall-panel--settings">
                                <div class="vulntitan-firewall-panel-head">
                                    <h3 class="vulntitan-firewall-panel-title"><?php esc_html_e('Firewall Settings', 'vulntitan'); ?></h3>
                                    <span class="vulntitan-firewall-panel-meta"><?php esc_html_e('Policy and runtime controls', 'vulntitan'); ?></span>
                                </div>

                                <div class="vulntitan-firewall-form">
                                    <div class="vulntitan-firewall-workspace">
                                        <div class="vulntitan-firewall-tabs" role="tablist" aria-label="<?php esc_attr_e('Firewall setting groups', 'vulntitan'); ?>">
                                            <button
                                                type="button"
                                                class="vulntitan-firewall-tab is-active"
                                                id="vulntitan-firewall-tab-access"
                                                data-firewall-tab="access"
                                                role="tab"
                                                aria-selected="true"
                                                aria-controls="vulntitan-firewall-panel-access"
                                            >
                                                <span class="vulntitan-firewall-tab-title"><?php esc_html_e('Access Shield', 'vulntitan'); ?></span>
                                                <span class="vulntitan-firewall-tab-desc"><?php esc_html_e('Runtime, login gate, and hidden entry path.', 'vulntitan'); ?></span>
                                            </button>
                                            <button
                                                type="button"
                                                class="vulntitan-firewall-tab"
                                                id="vulntitan-firewall-tab-waf"
                                                data-firewall-tab="waf"
                                                role="tab"
                                                aria-selected="false"
                                                aria-controls="vulntitan-firewall-panel-waf"
                                                tabindex="-1"
                                            >
                                                <span class="vulntitan-firewall-tab-title"><?php esc_html_e('WAF Rules', 'vulntitan'); ?></span>
                                                <span class="vulntitan-firewall-tab-desc"><?php esc_html_e('Payload inspection and safe route exceptions.', 'vulntitan'); ?></span>
                                            </button>
                                            <button
                                                type="button"
                                                class="vulntitan-firewall-tab"
                                                id="vulntitan-firewall-tab-lockouts"
                                                data-firewall-tab="lockouts"
                                                role="tab"
                                                aria-selected="false"
                                                aria-controls="vulntitan-firewall-panel-lockouts"
                                                tabindex="-1"
                                            >
                                                <span class="vulntitan-firewall-tab-title"><?php esc_html_e('Lockouts & Logs', 'vulntitan'); ?></span>
                                                <span class="vulntitan-firewall-tab-desc"><?php esc_html_e('Brute-force thresholds, lock windows, and retention.', 'vulntitan'); ?></span>
                                            </button>
                                        </div>

                                        <div class="vulntitan-firewall-tab-panels">
                                            <section
                                                class="vulntitan-firewall-tab-panel is-active"
                                                id="vulntitan-firewall-panel-access"
                                                data-firewall-tab-panel="access"
                                                role="tabpanel"
                                                aria-labelledby="vulntitan-firewall-tab-access"
                                            >
                                                <div class="vulntitan-firewall-tab-panel-head">
                                                    <div class="vulntitan-firewall-section-title"><?php esc_html_e('Access Shield', 'vulntitan'); ?></div>
                                                    <div class="vulntitan-firewall-section-desc"><?php esc_html_e('Control the live firewall runtime and hide the default WordPress login endpoints behind a custom entry path.', 'vulntitan'); ?></div>
                                                </div>

                                                <div class="vulntitan-firewall-section">
                                                    <div class="vulntitan-firewall-section-title"><?php esc_html_e('Core Protection', 'vulntitan'); ?></div>
                                                    <div class="vulntitan-firewall-section-desc"><?php esc_html_e('Master switches for the firewall runtime and login shield.', 'vulntitan'); ?></div>

                                                    <label class="vulntitan-firewall-toggle">
                                                        <input type="checkbox" id="vulntitan-firewall-enabled" class="vulntitan-firewall-checkbox" checked>
                                                        <span><?php esc_html_e('Enable Firewall', 'vulntitan'); ?></span>
                                                    </label>

                                                    <label class="vulntitan-firewall-toggle">
                                                        <input type="checkbox" id="vulntitan-firewall-login-protection" class="vulntitan-firewall-checkbox" checked>
                                                        <span><?php esc_html_e('Enable Login Protection', 'vulntitan'); ?></span>
                                                    </label>
                                                </div>

                                                <div class="vulntitan-firewall-section">
                                                    <div class="vulntitan-firewall-section-title"><?php esc_html_e('Hidden Login Route', 'vulntitan'); ?></div>
                                                    <div class="vulntitan-firewall-section-desc"><?php esc_html_e('Replace the public login path with a private slug known only to administrators.', 'vulntitan'); ?></div>

                                                    <label class="vulntitan-firewall-field">
                                                        <span class="vulntitan-firewall-field-label"><?php esc_html_e('Custom Login Slug', 'vulntitan'); ?></span>
                                                        <input type="text" id="vulntitan-firewall-custom-login-slug" class="vulntitan-firewall-input" placeholder="secure-portal" autocomplete="off" spellcheck="false">
                                                        <small class="vulntitan-firewall-field-help"><?php esc_html_e('Leave blank to keep the default WordPress login URLs. When set, logged-out visitors hitting wp-login.php or wp-admin will receive a 404 instead of the login screen.', 'vulntitan'); ?></small>
                                                        <small class="vulntitan-firewall-field-help"><?php esc_html_e('Use a unique slug that is not already used by an existing page.', 'vulntitan'); ?></small>
                                                        <small class="vulntitan-firewall-field-help">
                                                            <?php esc_html_e('Active login URL:', 'vulntitan'); ?>
                                                            <code id="vulntitan-firewall-custom-login-url" class="vulntitan-firewall-runtime-path"><?php esc_html_e('Disabled', 'vulntitan'); ?></code>
                                                        </small>
                                                    </label>
                                                </div>
                                            </section>

                                            <section
                                                class="vulntitan-firewall-tab-panel"
                                                id="vulntitan-firewall-panel-waf"
                                                data-firewall-tab-panel="waf"
                                                role="tabpanel"
                                                aria-labelledby="vulntitan-firewall-tab-waf"
                                                hidden
                                            >
                                                <div class="vulntitan-firewall-tab-panel-head">
                                                    <div class="vulntitan-firewall-section-title"><?php esc_html_e('WAF Rules', 'vulntitan'); ?></div>
                                                    <div class="vulntitan-firewall-section-desc"><?php esc_html_e('Tune payload inspection so risky requests are blocked early while known-safe paths stay operational.', 'vulntitan'); ?></div>
                                                </div>

                                                <div class="vulntitan-firewall-section">
                                                    <div class="vulntitan-firewall-section-title"><?php esc_html_e('Payload Protection', 'vulntitan'); ?></div>
                                                    <div class="vulntitan-firewall-section-desc"><?php esc_html_e('Inspect request parameters for common SQL injection and command injection payloads.', 'vulntitan'); ?></div>

                                                    <label class="vulntitan-firewall-toggle">
                                                        <input type="checkbox" id="vulntitan-firewall-waf-sqli-enabled" class="vulntitan-firewall-checkbox" checked>
                                                        <span><?php esc_html_e('Enable SQL Injection Rule Set', 'vulntitan'); ?></span>
                                                    </label>

                                                    <label class="vulntitan-firewall-toggle">
                                                        <input type="checkbox" id="vulntitan-firewall-waf-command-enabled" class="vulntitan-firewall-checkbox" checked>
                                                        <span><?php esc_html_e('Enable Command Injection Rule Set', 'vulntitan'); ?></span>
                                                    </label>
                                                </div>

                                                <div class="vulntitan-firewall-section">
                                                    <div class="vulntitan-firewall-section-title"><?php esc_html_e('Trusted Exceptions', 'vulntitan'); ?></div>
                                                    <div class="vulntitan-firewall-section-desc"><?php esc_html_e('Whitelist routes that should bypass payload rules, without weakening traversal or sensitive-file protection.', 'vulntitan'); ?></div>

                                                    <label class="vulntitan-firewall-field">
                                                        <span class="vulntitan-firewall-field-label"><?php esc_html_e('WAF Whitelist (Path patterns)', 'vulntitan'); ?></span>
                                                        <textarea id="vulntitan-firewall-waf-whitelist-paths" class="vulntitan-firewall-input vulntitan-firewall-textarea" rows="5" placeholder="/wp-json/my-plugin/*&#10;/custom-safe-endpoint"></textarea>
                                                        <small class="vulntitan-firewall-field-help"><?php esc_html_e('One pattern per line. Use * wildcard only when needed. Whitelist applies to SQLi/Command rules, not traversal/sensitive-file blocks.', 'vulntitan'); ?></small>
                                                    </label>
                                                </div>
                                            </section>

                                            <section
                                                class="vulntitan-firewall-tab-panel"
                                                id="vulntitan-firewall-panel-lockouts"
                                                data-firewall-tab-panel="lockouts"
                                                role="tabpanel"
                                                aria-labelledby="vulntitan-firewall-tab-lockouts"
                                                hidden
                                            >
                                                <div class="vulntitan-firewall-tab-panel-head">
                                                    <div class="vulntitan-firewall-section-title"><?php esc_html_e('Lockouts & Logs', 'vulntitan'); ?></div>
                                                    <div class="vulntitan-firewall-section-desc"><?php esc_html_e('Set aggressive but safe thresholds for failed logins and determine how long firewall intelligence stays available in the log store.', 'vulntitan'); ?></div>
                                                </div>

                                                <div class="vulntitan-firewall-section">
                                                    <div class="vulntitan-firewall-section-title"><?php esc_html_e('Login Lockout Policy', 'vulntitan'); ?></div>
                                                    <div class="vulntitan-firewall-section-desc"><?php esc_html_e('Tighten brute force resilience with adaptive limits and retention.', 'vulntitan'); ?></div>

                                                    <div class="vulntitan-firewall-field-grid">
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
                                                </div>

                                                <div class="vulntitan-firewall-section">
                                                    <div class="vulntitan-firewall-section-title"><?php esc_html_e('Executive Weekly Digest', 'vulntitan'); ?></div>
                                                    <div class="vulntitan-firewall-section-desc"><?php esc_html_e('Send a polished HTML security summary to the main administrator with the previous 7 complete days of blocked events, login abuse, and WAF detections.', 'vulntitan'); ?></div>

                                                    <label class="vulntitan-firewall-toggle">
                                                        <input type="checkbox" id="vulntitan-firewall-weekly-summary-email-enabled" class="vulntitan-firewall-checkbox" checked>
                                                        <span><?php esc_html_e('Enable Weekly Security Email', 'vulntitan'); ?></span>
                                                    </label>

                                                    <div class="vulntitan-firewall-field-grid">
                                                        <label class="vulntitan-firewall-field">
                                                            <span class="vulntitan-firewall-field-label"><?php esc_html_e('Recipient Email', 'vulntitan'); ?></span>
                                                            <input type="email" id="vulntitan-firewall-weekly-summary-email-recipient" class="vulntitan-firewall-input" placeholder="admin@example.com" autocomplete="email" spellcheck="false">
                                                            <small class="vulntitan-firewall-field-help"><?php esc_html_e('Defaults to the primary WordPress administrator email when left blank or invalid.', 'vulntitan'); ?></small>
                                                            <small class="vulntitan-firewall-field-help"><?php esc_html_e('Digest is scheduled weekly and reports on the previous 7 complete days.', 'vulntitan'); ?></small>
                                                        </label>
                                                    </div>
                                                </div>
                                            </section>
                                        </div>
                                    </div>
                                </div>

                                <div class="vulntitan-firewall-actions">
                                    <button type="button" class="vulntitan-fw-btn vulntitan-fw-btn-primary" id="vulntitan-firewall-save-settings"><?php esc_html_e('Save Settings', 'vulntitan'); ?></button>
                                    <button type="button" class="vulntitan-fw-btn vulntitan-fw-btn-secondary" id="vulntitan-firewall-refresh"><?php esc_html_e('Refresh', 'vulntitan'); ?></button>
                                    <button type="button" class="vulntitan-fw-btn vulntitan-fw-btn-danger" id="vulntitan-firewall-clear-logs"><?php esc_html_e('Clear Logs', 'vulntitan'); ?></button>
                                </div>
                            </section>

                            <section class="vulntitan-firewall-panel vulntitan-firewall-panel--logs">
                                <div class="vulntitan-firewall-panel-head">
                                    <h3 class="vulntitan-firewall-panel-title"><?php esc_html_e('Recent Firewall Events', 'vulntitan'); ?></h3>
                                    <span class="vulntitan-firewall-panel-meta"><?php esc_html_e('Realtime telemetry feed', 'vulntitan'); ?></span>
                                </div>
                                <div id="vulntitan-firewall-logs-empty" class="vulntitan-firewall-empty">
                                    <?php esc_html_e('No firewall events recorded yet.', 'vulntitan'); ?>
                                </div>
                                <div id="vulntitan-firewall-logs-list" class="vulntitan-firewall-log-list"></div>
                            </section>
                        </div>
                    </div>
                </div>
            </div>
            <?php self::footer(); ?>
        </div>
    <?php
    }
}
