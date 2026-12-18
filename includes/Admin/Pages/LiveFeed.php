<?php
namespace VulnTitan\Admin\Pages;

class LiveFeed extends TemplateParts
{
    public static function render() { ?>
        <div class="wrap vulntitan-wrapper vulntitan-wrapper--feed">
            <?php self::header(); ?>
            <div class="vt-content vulntitan-firewall-page" id="vulntitan-firewall-page">
                <header class="vt-page-heading"><div><div class="vt-eyebrow"><?php esc_html_e('YOUR SITE, IN REAL TIME', 'vulntitan'); ?></div><h1><?php esc_html_e('Firewall', 'vulntitan'); ?></h1><p><?php esc_html_e('See what is happening, understand each event, and take action.', 'vulntitan'); ?></p></div><a class="vt-button vt-button-outline" href="<?php echo esc_url(admin_url('admin.php?page=vulntitan-settings#reports')); ?>"><?php self::icon('settings'); ?><?php esc_html_e('Log settings', 'vulntitan'); ?></a></header>
                <section class="vulntitan-firewall-hero"><div class="vulntitan-firewall-hero-panel"><div id="vulntitan-firewall-overview" class="vulntitan-firewall-overview"></div></div></section>
                        <div id="vulntitan-firewall-feedback" class="vulntitan-firewall-feedback" style="display:none;"></div>

                <div class="vt-firewall-view-tabs" role="tablist" aria-label="<?php esc_attr_e('Firewall sections', 'vulntitan'); ?>">
                    <button type="button" id="vt-firewall-tab-logs" class="vt-firewall-view-tab is-active" role="tab" aria-selected="true" aria-controls="vt-firewall-panel-logs" tabindex="0" data-firewall-view="logs"><?php esc_html_e('Activity logs', 'vulntitan'); ?></button>
                    <button type="button" id="vt-firewall-tab-ip" class="vt-firewall-view-tab" role="tab" aria-selected="false" aria-controls="vt-firewall-panel-ip" tabindex="-1" data-firewall-view="ip"><?php esc_html_e('IP management', 'vulntitan'); ?></button>
                </div>

                        <div id="vt-firewall-panel-logs" class="vulntitan-firewall-grid" role="tabpanel" aria-labelledby="vt-firewall-tab-logs" data-firewall-view-panel="logs">
                            <section class="vulntitan-firewall-panel vulntitan-firewall-panel--logs">
                                <div class="vulntitan-firewall-panel-head vulntitan-firewall-panel-head--feed">
                                    <div class="vulntitan-firewall-panel-head-copy">
                                        <h3 class="vulntitan-firewall-panel-title"><?php esc_html_e('Firewall activity', 'vulntitan'); ?></h3>
                                        <span id="vulntitan-firewall-feed-meta" class="vulntitan-firewall-panel-meta"><?php esc_html_e('Auto-refresh every 5 seconds', 'vulntitan'); ?></span>
                                    </div>
                                    <div class="vulntitan-firewall-feed-live">
                                        <span id="vulntitan-firewall-feed-status" class="vulntitan-firewall-live-pill is-live"><?php esc_html_e('Live', 'vulntitan'); ?></span>
                                        <button type="button" class="vulntitan-fw-btn vulntitan-fw-btn-secondary vulntitan-fw-btn-compact" id="vulntitan-firewall-feed-toggle"><?php esc_html_e('Pause', 'vulntitan'); ?></button>
                                        <button type="button" class="vulntitan-fw-btn vulntitan-fw-btn-danger vulntitan-fw-btn-compact" id="vulntitan-firewall-clear-logs"><?php esc_html_e('Clear Logs', 'vulntitan'); ?></button>
                                    </div>
                                </div>
                                <div class="vulntitan-firewall-feed-toolbar" role="toolbar" aria-label="<?php esc_attr_e('Firewall activity controls', 'vulntitan'); ?>">
                                    <div class="vulntitan-firewall-feed-filters" role="group" aria-label="<?php esc_attr_e('Activity filters', 'vulntitan'); ?>">
                                        <button type="button" class="vulntitan-firewall-filter-chip is-active" data-firewall-feed-filter="all"><?php esc_html_e('All', 'vulntitan'); ?></button>
                                        <button type="button" class="vulntitan-firewall-filter-chip" data-firewall-feed-filter="blocked"><?php esc_html_e('Blocked', 'vulntitan'); ?></button>
                                        <button type="button" class="vulntitan-firewall-filter-chip" data-firewall-feed-filter="forms"><?php esc_html_e('Forms', 'vulntitan'); ?></button>
                                        <button type="button" class="vulntitan-firewall-filter-chip" data-firewall-feed-filter="login"><?php esc_html_e('Login', 'vulntitan'); ?></button>
                                        <button type="button" class="vulntitan-firewall-filter-chip" data-firewall-feed-filter="spam"><?php esc_html_e('Spam', 'vulntitan'); ?></button>
                                        <button type="button" class="vulntitan-firewall-filter-chip" data-firewall-feed-filter="waf"><?php esc_html_e('WAF', 'vulntitan'); ?></button>
                                        <button type="button" class="vulntitan-firewall-filter-chip" data-firewall-feed-filter="sql"><?php esc_html_e('SQL injection', 'vulntitan'); ?></button>
                                        <button type="button" class="vulntitan-firewall-filter-chip" data-firewall-feed-filter="command"><?php esc_html_e('Command injection', 'vulntitan'); ?></button>
                                    </div>
                                    <label class="vulntitan-firewall-feed-search">
                                        <span class="screen-reader-text"><?php esc_html_e('Search firewall activity', 'vulntitan'); ?></span>
                                        <input
                                            type="search"
                                            id="vulntitan-firewall-feed-search"
                                            class="vulntitan-firewall-input"
                                            placeholder="<?php echo esc_attr__('Search IP, path, username, or rule', 'vulntitan'); ?>"
                                            autocomplete="off"
                                            spellcheck="false"
                                        >
                                    </label>
                                </div>
                                <div class="vt-firewall-detection-filters" role="group" aria-label="<?php esc_attr_e('Block type and detection rule filters', 'vulntitan'); ?>">
                                    <label for="vulntitan-firewall-block-type"><?php esc_html_e('Block type', 'vulntitan'); ?>
                                        <select id="vulntitan-firewall-block-type" class="vulntitan-firewall-input vulntitan-firewall-select">
                                            <?php foreach ([
                                                'all' => __('All block types', 'vulntitan'),
                                                'sql' => __('SQL injection', 'vulntitan'),
                                                'command' => __('Command injection', 'vulntitan'),
                                                'traversal' => __('Path traversal', 'vulntitan'),
                                                'sensitive_files' => __('Sensitive file probes', 'vulntitan'),
                                                'login_lockout' => __('Login lockouts', 'vulntitan'),
                                                'two_factor' => __('Two-factor lockouts', 'vulntitan'),
                                                'login_access' => __('Hidden login protection', 'vulntitan'),
                                                'xmlrpc_policy' => __('XML-RPC policy', 'vulntitan'),
                                                'xmlrpc_rate_limit' => __('XML-RPC rate limiting', 'vulntitan'),
                                                'forms' => __('Form spam', 'vulntitan'),
                                                'comment_spam' => __('Comment spam', 'vulntitan'),
                                                'comment_rate_limit' => __('Comment rate limiting', 'vulntitan'),
                                                'other_waf' => __('Other WAF rules', 'vulntitan'),
                                                'other' => __('Other blocks', 'vulntitan'),
                                            ] as $value => $label) { ?>
                                                <option value="<?php echo esc_attr($value); ?>"><?php echo esc_html($label); ?></option>
                                            <?php } ?>
                                        </select>
                                    </label>
                                    <label for="vulntitan-firewall-rule-filter"><?php esc_html_e('Detection rule', 'vulntitan'); ?>
                                        <select id="vulntitan-firewall-rule-filter" class="vulntitan-firewall-input vulntitan-firewall-select"><option value="all"><?php esc_html_e('All detection rules', 'vulntitan'); ?></option></select>
                                    </label>
                                    <button type="button" id="vulntitan-firewall-filter-reset" class="vulntitan-fw-btn vulntitan-fw-btn-secondary" disabled><?php esc_html_e('Reset filters', 'vulntitan'); ?></button>
                                    <p><?php esc_html_e('Detection rules are taken from recent blocked activity. Combine filters with the IP or request search.', 'vulntitan'); ?></p>
                                </div>
                                <div id="vulntitan-firewall-feed-summary" class="vulntitan-firewall-feed-summary" aria-live="polite"></div>
                                <div id="vulntitan-firewall-log-detail" class="vulntitan-firewall-log-detail" role="region" hidden></div>
                                <div id="vulntitan-firewall-logs-empty" class="vulntitan-firewall-empty">
                                    <?php esc_html_e('No firewall events recorded yet.', 'vulntitan'); ?>
                                </div>
                                <div id="vulntitan-firewall-logs-list" class="vulntitan-firewall-log-list"></div>
                                <div id="vulntitan-firewall-load-more" class="vulntitan-firewall-load-more" hidden>
                                    <button type="button" class="vulntitan-fw-btn vulntitan-fw-btn-secondary" data-firewall-load-more>
                                        <?php esc_html_e('Load more', 'vulntitan'); ?>
                                    </button>
                                </div>
                            </section>
                        </div>

                <section id="vt-firewall-panel-ip" class="vulntitan-firewall-panel vt-ip-management" role="tabpanel" aria-labelledby="vt-firewall-tab-ip" data-firewall-view-panel="ip" hidden>
                    <div class="vulntitan-firewall-panel-head">
                        <div><h2 id="vt-ip-heading" class="vulntitan-firewall-panel-title"><?php esc_html_e('IP management', 'vulntitan'); ?></h2>
                        <p><?php esc_html_e('Manage current login and two-factor lockouts separately from past blocked requests.', 'vulntitan'); ?></p></div>
                    </div>
                    <div class="vt-ip-toolbar">
                        <div class="vulntitan-firewall-feed-filters" role="group" aria-label="<?php esc_attr_e('IP sections', 'vulntitan'); ?>">
                            <button type="button" class="vulntitan-firewall-filter-chip is-active" data-ip-section="blocked" aria-pressed="true"><?php esc_html_e('Blocked IPs', 'vulntitan'); ?> <span data-ip-count="blocked">0</span></button>
                            <button type="button" class="vulntitan-firewall-filter-chip" data-ip-section="whitelisted" aria-pressed="false"><?php esc_html_e('Whitelisted IPs', 'vulntitan'); ?> <span data-ip-count="whitelisted">0</span></button>
                            <button type="button" class="vulntitan-firewall-filter-chip" data-ip-section="resolved" aria-pressed="false"><?php esc_html_e('Recently unblocked / expired', 'vulntitan'); ?> <span data-ip-count="resolved">0</span></button>
                        </div>
                        <label><span class="screen-reader-text"><?php esc_html_e('Search IP addresses', 'vulntitan'); ?></span><input type="search" id="vt-ip-search" class="vulntitan-firewall-input" placeholder="<?php esc_attr_e('Search IP or reason', 'vulntitan'); ?>"></label>
                    </div>
                    <p id="vt-ip-description" class="vt-ip-description"></p>
                    <div id="vt-ip-list" class="vt-ip-list" aria-live="polite"><p class="vt-ip-empty"><?php esc_html_e('Loading IP status…', 'vulntitan'); ?></p></div>
                    <button type="button" id="vt-ip-more" class="vulntitan-fw-btn vulntitan-fw-btn-secondary" hidden><?php esc_html_e('Load more', 'vulntitan'); ?></button>
                    <form id="vt-ip-whitelist-form" class="vt-ip-add" hidden>
                        <label for="vt-ip-address"><?php esc_html_e('IP address', 'vulntitan'); ?></label>
                        <input type="text" id="vt-ip-address" class="vulntitan-firewall-input" required autocomplete="off" placeholder="192.0.2.1">
                        <label for="vt-ip-scope"><?php esc_html_e('Whitelist scope', 'vulntitan'); ?></label>
                        <select id="vt-ip-scope" class="vulntitan-firewall-input vulntitan-firewall-select"><option value="login"><?php esc_html_e('Login lockouts', 'vulntitan'); ?></option><option value="xmlrpc"><?php esc_html_e('XML-RPC policy', 'vulntitan'); ?></option></select>
                        <button type="submit" class="vulntitan-fw-btn vulntitan-fw-btn-primary"><?php esc_html_e('Whitelist IP', 'vulntitan'); ?></button>
                    </form>

                    <details class="vt-ip-paths"><summary><?php esc_html_e('WAF path exceptions', 'vulntitan'); ?></summary><div id="vt-ip-path-list"></div><a class="vt-text-link" href="<?php echo esc_url(admin_url('admin.php?page=vulntitan-settings#waf')); ?>"><?php esc_html_e('Manage path exceptions in Settings', 'vulntitan'); ?></a></details>
                </section>

                    <div id="vt-ip-confirm-backdrop" class="vt-ip-confirm-backdrop" aria-hidden="true" hidden></div>
                    <dialog id="vt-ip-confirm" class="vt-ip-confirm" role="dialog" aria-modal="true" aria-labelledby="vt-ip-confirm-title" aria-describedby="vt-ip-confirm-message">
                        <h2 id="vt-ip-confirm-title"><?php esc_html_e('Confirm IP action', 'vulntitan'); ?></h2>
                        <p id="vt-ip-confirm-message"></p>
                        <dl class="vt-ip-confirm-context"><div><dt><?php esc_html_e('IP address', 'vulntitan'); ?></dt><dd id="vt-ip-confirm-address"></dd></div><div><dt><?php esc_html_e('Protection scope', 'vulntitan'); ?></dt><dd id="vt-ip-confirm-scope"></dd></div></dl>
                        <div class="vt-ip-confirm-actions"><button type="button" id="vt-ip-confirm-cancel" class="vulntitan-fw-btn vulntitan-fw-btn-secondary" autofocus><?php esc_html_e('Cancel', 'vulntitan'); ?></button><button type="button" id="vt-ip-confirm-accept" class="vulntitan-fw-btn vulntitan-fw-btn-primary"><?php esc_html_e('Confirm', 'vulntitan'); ?></button></div>
                    </dialog>

            </div>
            <?php self::footer(); ?>
        </div>
    <?php }
}
