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

                        <div class="vulntitan-firewall-grid">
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

            </div>
            <?php self::footer(); ?>
        </div>
    <?php }
}
