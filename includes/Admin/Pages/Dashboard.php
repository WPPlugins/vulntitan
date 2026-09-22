<?php
namespace VulnTitan\Admin\Pages;

use VulnTitan\Services\FirewallService;

class Dashboard extends TemplateParts
{
    public static function render()
    {
        $settings = FirewallService::getSettings();
        $summary = FirewallService::getSummary(24);
        $mu = FirewallService::getMuLoaderStatus();
        $firewallActive = !empty($settings['enabled']) && !empty($mu['installed']) && !empty($mu['runtime_exists']);
        $approvals = FirewallService::getPendingApprovalCount();
        $layers = [
            [__('Request firewall', 'vulntitan'), __('Filters malicious requests', 'vulntitan'), $firewallActive, 'waf'],
            [__('Login protection', 'vulntitan'), __('Limits failed sign-in attempts', 'vulntitan'), $firewallActive && !empty($settings['login_protection_enabled']), 'login'],
            [__('Two-factor authentication', 'vulntitan'), __('Adds an authenticator challenge', 'vulntitan'), !empty($settings['two_factor_enabled']), 'identity'],
            [__('Comment & form protection', 'vulntitan'), __('Checks incoming submissions', 'vulntitan'), !empty($settings['comment_shield_enabled']) || !empty($settings['form_shield_enabled']), 'spam'],
        ];
        $activeLayers = count(array_filter($layers, static function ($layer) { return $layer[2]; }));
        ?>
        <div class="wrap vulntitan-wrapper vulntitan-wrapper--dashboard">
            <?php self::header(); ?>
            <div class="vt-content">
                <header class="vt-page-heading">
                    <div><div class="vt-eyebrow"><?php esc_html_e('A CLEAR VIEW OF YOUR SECURITY', 'vulntitan'); ?></div>
                    <h1><?php esc_html_e('Security overview', 'vulntitan'); ?></h1>
                    <p><?php esc_html_e('Monitor your protection. Find issues. Keep your WordPress site safe.', 'vulntitan'); ?></p></div>
                    <a class="vt-button vt-button-outline" href="<?php echo esc_url(admin_url('admin.php?page=vulntitan-settings')); ?>"><?php self::icon('settings'); ?><?php esc_html_e('Manage settings', 'vulntitan'); ?></a>
                </header>
                <section class="vt-scanner-section" id="vulntitan-scanners" aria-labelledby="vulntitan-scanners-heading">
                    <div class="vt-section-heading">
                        <div><h2 id="vulntitan-scanners-heading"><?php esc_html_e('Run a security scan', 'vulntitan'); ?></h2><p><?php esc_html_e('Choose what to check. Review the results before taking action.', 'vulntitan'); ?></p></div>
                        <span class="vt-subtle-label"><?php self::icon('search'); ?><?php esc_html_e('3 scanners', 'vulntitan'); ?></span>
                    </div>
                    <div class="vt-scanners">
                        <?php foreach ([
                            ['vulnerability', 'search', __('Vulnerability scan', 'vulntitan'), __('Check WordPress, plugins and themes for known security vulnerabilities.', 'vulntitan'), __('Scan for vulnerabilities', 'vulntitan')],
                            ['malware', 'bug', __('Malware scan', 'vulntitan'), __('Find malicious code, backdoors and suspicious patterns in your files.', 'vulntitan'), __('Scan for malware', 'vulntitan')],
                            ['integrity', 'file', __('File integrity scan', 'vulntitan'), __('Compare files against official checksums and trusted baselines.', 'vulntitan'), __('Check file integrity', 'vulntitan')],
                        ] as [$slug, $icon, $title, $description, $action]) : ?>
                            <article class="vt-scanner vt-scanner--<?php echo esc_attr($slug); ?>" aria-labelledby="vulntitan-<?php echo esc_attr($slug); ?>-heading">
                                <div class="vt-scanner-top"><span class="vt-scanner-icon"><?php self::icon($icon); ?></span><h3 id="vulntitan-<?php echo esc_attr($slug); ?>-heading"><?php echo esc_html($title); ?></h3></div>
                                <p><?php echo esc_html($description); ?></p>
                                <button type="button" class="vulntitan-scan-button" id="vulntitan-start-<?php echo esc_attr($slug); ?>-scan" data-idle-label="<?php echo esc_attr($action); ?>"><?php echo esc_html($action); ?></button>
                            </article>
                        <?php endforeach; ?>
                    </div>
                    <section class="vulntitan-elite-output">
                        <div id="vulntitan-scan-progress-bar-container" class="vulntitan-panel vulntitan-panel--progress is-hidden">
                            <div class="vulntitan-panel-title"><?php esc_html_e('Scan Progress', 'vulntitan'); ?></div>
                            <div id="vulntitan-scan-progress">
                                <div id="vulntitan-scan-progress-bar"></div>
                                <span id="vulntitan-scan-progress-text">0%</span>
                            </div>
                            <div class="vulntitan-scan-progress-actions">
                                <button type="button" class="vulntitan-scan-control-btn" id="vulntitan-stop-vulnerability-scan" disabled>
                                    <?php esc_html_e('Stop scan', 'vulntitan'); ?>
                                </button>
                                <button type="button" class="vulntitan-scan-control-btn" id="vulntitan-retry-vulnerability-failed" disabled>
                                    <?php esc_html_e('Retry failed', 'vulntitan'); ?>
                                </button>
                            </div>
                            <div id="vulntitan-scan-progress-note" class="vulntitan-scan-progress-note" aria-live="polite"></div>
                        </div>

                        <div id="vulntitan-integrity-legend-container" class="vulntitan-panel vulntitan-panel--legend is-hidden">
                            <div class="vulntitan-panel-title"><?php esc_html_e('Integrity Status Legend', 'vulntitan'); ?></div>
                            <div class="vulntitan-panel-subtitle">
                                <?php esc_html_e('Quick guide: each status color explains what the scanner found for that file.', 'vulntitan'); ?>
                            </div>
                            <div id="vulntitan-integrity-legend-grid" class="vulntitan-integrity-legend-grid">
                                <div class="vulntitan-integrity-legend-item">
                                    <span class="vulntitan-integrity-legend-dot" style="background:#087b64;"></span>
                                    <span class="vulntitan-integrity-legend-text"><strong>OK</strong> - <?php esc_html_e('File hash matches expected baseline/checksum.', 'vulntitan'); ?></span>
                                </div>
                                <div class="vulntitan-integrity-legend-item">
                                    <span class="vulntitan-integrity-legend-dot" style="background:#946200;"></span>
                                    <span class="vulntitan-integrity-legend-text"><strong>MODIFIED</strong> - <?php esc_html_e('File exists, but hash differs from expected value.', 'vulntitan'); ?></span>
                                </div>
                                <div class="vulntitan-integrity-legend-item">
                                    <span class="vulntitan-integrity-legend-dot" style="background:#b42332;"></span>
                                    <span class="vulntitan-integrity-legend-text"><strong>MISSING</strong> - <?php esc_html_e('File is expected but not present on disk.', 'vulntitan'); ?></span>
                                </div>
                                <div class="vulntitan-integrity-legend-item">
                                    <span class="vulntitan-integrity-legend-dot" style="background:#3858e9;"></span>
                                    <span class="vulntitan-integrity-legend-text"><strong>UNEXPECTED</strong> - <?php esc_html_e('File was found, but no expected hash exists in baseline/checksum.', 'vulntitan'); ?></span>
                                </div>
                            </div>
                            <div id="vulntitan-integrity-legend-extra" class="vulntitan-integrity-legend-extra">
                                <span class="vulntitan-integrity-legend-dot" style="background:#7051aa;"></span>
                                <span class="vulntitan-integrity-legend-text"><strong>ERROR</strong> - <?php esc_html_e('Scanner could not process this file due to a runtime/read issue.', 'vulntitan'); ?></span>
                            </div>
                        </div>

                        <div id="vulntitan-malware-overview-container" class="vulntitan-panel is-hidden">
                            <div id="vulntitan-malware-overview-content"></div>
                        </div>

                        <div id="vulntitan-vuln-overview-container" class="vulntitan-panel vulntitan-panel--vuln-overview is-hidden">
                            <div id="vulntitan-vuln-overview-content"></div>
                        </div>

                        <div id="vulntitan-malware-problematic-container" class="vulntitan-panel vulntitan-panel--danger is-hidden">
                            <div class="vulntitan-panel-title is-danger">
                                <?php esc_html_e('Problematic Malware Files', 'vulntitan'); ?>
                            </div>
                            <div class="vulntitan-panel-subtitle">
                                <?php esc_html_e('Review infected files and inspect suspicious code preview before taking action.', 'vulntitan'); ?>
                            </div>
                            <div id="vulntitan-malware-problematic-summary" class="vulntitan-panel-summary"></div>
                            <div id="vulntitan-malware-problematic-list" class="vulntitan-panel-grid"></div>
                        </div>

                        <div id="vulntitan-scan-results-container" class="vulntitan-panel vulntitan-panel--results is-hidden">
                            <div class="vulntitan-panel-title"><?php esc_html_e('Scan Output', 'vulntitan'); ?></div>
                            <div id="vulntitan-scan-results"></div>
                        </div>

                        <div id="vulntitan-integrity-problematic-container" class="vulntitan-panel vulntitan-panel--danger is-hidden">
                            <div class="vulntitan-panel-title is-danger">
                                <?php esc_html_e('Problematic Integrity Files', 'vulntitan'); ?>
                            </div>
                            <div class="vulntitan-panel-subtitle">
                                <?php esc_html_e('Files listed below require review because they differ from expected integrity state.', 'vulntitan'); ?>
                            </div>
                            <div id="vulntitan-integrity-problematic-summary" class="vulntitan-panel-summary"></div>
                            <div id="vulntitan-integrity-problematic-list" class="vulntitan-panel-grid is-scrollable"></div>
                        </div>

                        <div id="vulntitan-integrity-next-steps-container" class="vulntitan-panel vulntitan-panel--info is-hidden">
                            <div class="vulntitan-panel-title is-info">
                                <?php esc_html_e('Recommended Next Steps', 'vulntitan'); ?>
                            </div>
                            <div class="vulntitan-panel-subtitle">
                                <?php esc_html_e('Follow these actions before deleting or replacing files.', 'vulntitan'); ?>
                            </div>
                            <ol id="vulntitan-integrity-next-steps-list" class="vulntitan-panel-list"></ol>
                        </div>
                    </section>
                </section>

                <section class="vt-overview-banner">
                    <div class="vt-shield-illustration"><?php self::icon('shield'); ?></div>
                    <div class="vt-banner-copy"><span class="vt-status <?php echo $firewallActive ? 'is-on' : 'is-off'; ?>"><?php echo $firewallActive ? esc_html__('FIREWALL ACTIVE', 'vulntitan') : esc_html__('FIREWALL NEEDS ATTENTION', 'vulntitan'); ?></span>
                        <h2><?php echo $firewallActive ? esc_html__('Protection is on. Stay one step ahead.', 'vulntitan') : esc_html__('Let’s get your protection ready.', 'vulntitan'); ?></h2>
                        <p><?php esc_html_e('Your firewall handles incoming threats. Run a scan to check what is already on your site.', 'vulntitan'); ?></p>
                    </div>
                    <div class="vt-banner-aside"><span><?php esc_html_e('PROTECTION LAYERS', 'vulntitan'); ?></span><strong><?php echo esc_html($activeLayers); ?><small> / 4</small></strong><a href="<?php echo esc_url(admin_url('admin.php?page=vulntitan-settings')); ?>"><?php esc_html_e('Review your setup', 'vulntitan'); ?> →</a></div>
                </section>
                <section class="vt-stats" aria-label="<?php esc_attr_e('Security activity in the last 24 hours', 'vulntitan'); ?>">
                    <?php foreach ([['shield', __('Threats blocked', 'vulntitan'), $summary['blocked'], __('Requests stopped by your protection', 'vulntitan')], ['lock', __('Failed logins', 'vulntitan'), $summary['login_failed'], __('Unsuccessful sign-in attempts', 'vulntitan')], ['message', __('Spam blocked', 'vulntitan'), $summary['spam_blocked'] + $summary['forms_blocked'], __('Comments and form submissions', 'vulntitan')], ['check', __('Pending approvals', 'vulntitan'), $approvals, __('Requests waiting for your review', 'vulntitan')]] as $index => [$icon, $label, $value, $detail]) : ?>
                        <a class="vt-stat" href="<?php echo esc_url(admin_url('admin.php?page=' . ($index === 3 ? 'vulntitan-settings#approvals' : 'vulntitan-live-feed'))); ?>"><div class="vt-stat-top"><span><?php echo esc_html($label); ?></span><?php self::icon($icon); ?></div><div class="vt-stat-value"><?php echo esc_html(number_format_i18n($value)); ?><span><?php echo $index === 3 ? esc_html__('to review', 'vulntitan') : esc_html__('last 24 hours', 'vulntitan'); ?></span></div><p><?php echo esc_html($detail); ?></p></a>
                    <?php endforeach; ?>
                </section>
                <section class="vt-dashboard-bottom">
                    <div class="vt-surface"><div class="vt-card-heading"><h2><?php esc_html_e('Your protection', 'vulntitan'); ?></h2><a class="vt-text-link" href="<?php echo esc_url(admin_url('admin.php?page=vulntitan-settings')); ?>"><?php esc_html_e('Manage', 'vulntitan'); ?> →</a></div>
                        <?php foreach ($layers as [$label, $description, $enabled, $group]) : ?>
                            <a class="vt-protection-row" href="<?php echo esc_url(admin_url('admin.php?page=vulntitan-settings#' . $group)); ?>"><span class="vt-layer-icon <?php echo $enabled ? 'is-on' : 'is-off'; ?>"><?php self::icon($enabled ? 'check' : 'shield'); ?></span><span class="vt-layer-copy"><strong><?php echo esc_html($label); ?></strong><small><?php echo esc_html($description); ?></small></span><span class="vt-status <?php echo $enabled ? 'is-on' : 'is-off'; ?>"><?php echo $enabled ? esc_html__('Enabled', 'vulntitan') : esc_html__('Not enabled', 'vulntitan'); ?></span></a>
                        <?php endforeach; ?>
                    </div>
                    <div class="vt-surface vt-activity-card"><div class="vt-card-heading"><h2><?php esc_html_e('Security activity', 'vulntitan'); ?></h2><span class="vt-subtle-label"><?php esc_html_e('Last 24 hours', 'vulntitan'); ?></span></div><div class="vt-activity-empty"><span class="vt-activity-icon"><?php self::icon('activity'); ?></span><h3><?php
                            if (empty($summary['total'])) {
                                esc_html_e('A quiet day so far', 'vulntitan');
                            } else {
                                echo esc_html(sprintf(
                                    /* translators: %s: number of security events recorded in the last 24 hours. */
                                    _n('%s event recorded', '%s events recorded', $summary['total'], 'vulntitan'),
                                    number_format_i18n($summary['total'])
                                ));
                            }
                            ?></h3><p><?php echo empty($summary['total']) ? esc_html__('No security events recorded in the last 24 hours. Firewall will show new activity as it happens.', 'vulntitan') : esc_html__('Open Firewall to inspect requests, login attempts, and actions taken by your protection.', 'vulntitan'); ?></p><a class="vt-button vt-button-outline" href="<?php echo esc_url(admin_url('admin.php?page=vulntitan-live-feed')); ?>"><?php esc_html_e('Open Firewall', 'vulntitan'); ?><?php self::icon('arrow'); ?></a></div></div>
                </section>
            </div>
            <?php self::footer(); ?>
        </div>
        <?php
    }
}
