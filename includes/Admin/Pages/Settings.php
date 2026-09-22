<?php
namespace VulnTitan\Admin\Pages;

use VulnTitan\Services\FirewallService;

class Settings extends TemplateParts
{
    public static function render()
    {
        $contactForm7Installed = class_exists('\WPCF7_Submission') && class_exists('\WPCF7_ContactForm');
        $fluentFormsInstalled = defined('FLUENTFORM') && class_exists('\FluentForm\App\Modules\SubmissionHandler\SubmissionHandler');
        $woocommerceInstalled = FirewallService::isWooCommerceActive();
        $proxyStatus = FirewallService::getProxyStatus();
        $showProxyAlert = !empty($proxyStatus['has_forwarded_headers']) && empty($proxyStatus['trust_forwarded']);
        $showProxyDisabledNotice = empty($proxyStatus['has_forwarded_headers']) && (!empty($proxyStatus['trust_cloudflare']) || !empty($proxyStatus['trusted_proxy_count']));
        $proxyAlertStyle = $showProxyAlert ? '' : 'display:none;';
        $proxyDisabledStyle = $showProxyDisabledNotice ? '' : 'display:none;';
        ?>
        <div class="wrap vulntitan-wrapper vulntitan-wrapper--settings">
            <?php self::header(); ?>
            <div class="vt-content vulntitan-firewall-page" id="vulntitan-firewall-page">
                <header class="vt-page-heading">
                    <div><div class="vt-eyebrow"><?php esc_html_e('YOUR SECURITY, YOUR WAY', 'vulntitan'); ?></div>
                        <h1><?php esc_html_e('Settings', 'vulntitan'); ?></h1>
                        <p><?php esc_html_e('Everything you need to protect your site, all in one place.', 'vulntitan'); ?></p>
                    </div>
                    <label class="vt-search"><?php self::icon('search'); ?><span class="screen-reader-text"><?php esc_html_e('Search settings', 'vulntitan'); ?></span><input type="search" id="vulntitan-settings-search" placeholder="<?php esc_attr_e('Find a setting…', 'vulntitan'); ?>" autocomplete="off"></label>
                </header>
                <div id="vulntitan-firewall-feedback" class="vulntitan-firewall-feedback" style="display:none;"></div>
                <form id="vulntitan-settings-form" class="vulntitan-firewall-form" novalidate>
                    <div class="vulntitan-firewall-settings-layout">
                        <aside class="vulntitan-firewall-settings-nav" aria-label="<?php esc_attr_e('Settings navigation', 'vulntitan'); ?>">
                            <div class="vt-nav-label"><?php esc_html_e('PROTECTION SETTINGS', 'vulntitan'); ?></div>
                            <div class="vulntitan-firewall-tabs" role="tablist" aria-orientation="vertical" aria-label="<?php esc_attr_e('Settings groups', 'vulntitan'); ?>">
                                <button type="button" class="vulntitan-firewall-tab is-active" id="vulntitan-firewall-tab-waf" data-firewall-tab="waf" role="tab" aria-selected="true" aria-controls="vulntitan-firewall-panel-waf" tabindex="0">
                                    <?php self::icon('shield'); ?><span class="vulntitan-firewall-tab-copy"><span class="vulntitan-firewall-tab-title"><?php esc_html_e('Firewall', 'vulntitan'); ?></span><span class="vulntitan-firewall-tab-desc"><?php esc_html_e('Request filtering & exceptions', 'vulntitan'); ?></span></span></button>
                                <button type="button" class="vulntitan-firewall-tab" id="vulntitan-firewall-tab-login" data-firewall-tab="login" role="tab" aria-selected="false" aria-controls="vulntitan-firewall-panel-login" tabindex="-1">
                                    <?php self::icon('lock'); ?><span class="vulntitan-firewall-tab-copy"><span class="vulntitan-firewall-tab-title"><?php esc_html_e('Login protection', 'vulntitan'); ?></span><span class="vulntitan-firewall-tab-desc"><?php esc_html_e('Login URL, passwords & lockouts', 'vulntitan'); ?></span></span></button>
                                <button type="button" class="vulntitan-firewall-tab" id="vulntitan-firewall-tab-identity" data-firewall-tab="identity" role="tab" aria-selected="false" aria-controls="vulntitan-firewall-panel-identity" tabindex="-1">
                                    <?php self::icon('key'); ?><span class="vulntitan-firewall-tab-copy"><span class="vulntitan-firewall-tab-title"><?php esc_html_e('Two-factor authentication', 'vulntitan'); ?></span><span class="vulntitan-firewall-tab-desc"><?php esc_html_e('Account verification & devices', 'vulntitan'); ?></span></span></button>
                                <button type="button" class="vulntitan-firewall-tab" id="vulntitan-firewall-tab-captcha" data-firewall-tab="captcha" role="tab" aria-selected="false" aria-controls="vulntitan-firewall-panel-captcha" tabindex="-1">
                                    <?php self::icon('check'); ?><span class="vulntitan-firewall-tab-copy"><span class="vulntitan-firewall-tab-title"><?php esc_html_e('CAPTCHA', 'vulntitan'); ?></span><span class="vulntitan-firewall-tab-desc"><?php esc_html_e('Human verification for forms', 'vulntitan'); ?></span></span></button>
                                <button type="button" class="vulntitan-firewall-tab" id="vulntitan-firewall-tab-spam" data-firewall-tab="spam" role="tab" aria-selected="false" aria-controls="vulntitan-firewall-panel-spam" tabindex="-1">
                                    <?php self::icon('message'); ?><span class="vulntitan-firewall-tab-copy"><span class="vulntitan-firewall-tab-title"><?php esc_html_e('Spam protection', 'vulntitan'); ?></span><span class="vulntitan-firewall-tab-desc"><?php esc_html_e('Comments & contact forms', 'vulntitan'); ?></span></span></button>
                                <button type="button" class="vulntitan-firewall-tab" id="vulntitan-firewall-tab-network" data-firewall-tab="network" role="tab" aria-selected="false" aria-controls="vulntitan-firewall-panel-network" tabindex="-1">
                                    <?php self::icon('globe'); ?><span class="vulntitan-firewall-tab-copy"><span class="vulntitan-firewall-tab-title"><?php esc_html_e('Network & API', 'vulntitan'); ?></span><span class="vulntitan-firewall-tab-desc"><?php esc_html_e('Cloudflare, proxies & XML-RPC', 'vulntitan'); ?></span></span></button>
                                <button type="button" class="vulntitan-firewall-tab" id="vulntitan-firewall-tab-reports" data-firewall-tab="reports" role="tab" aria-selected="false" aria-controls="vulntitan-firewall-panel-reports" tabindex="-1">
                                    <?php self::icon('mail'); ?><span class="vulntitan-firewall-tab-copy"><span class="vulntitan-firewall-tab-title"><?php esc_html_e('Notifications & logs', 'vulntitan'); ?></span><span class="vulntitan-firewall-tab-desc"><?php esc_html_e('Email summaries & retention', 'vulntitan'); ?></span></span></button>
                                <button type="button" class="vulntitan-firewall-tab" id="vulntitan-firewall-tab-approvals" data-firewall-tab="approvals" role="tab" aria-selected="false" aria-controls="vulntitan-firewall-panel-approvals" tabindex="-1">
                                    <?php self::icon('check'); ?><span class="vulntitan-firewall-tab-copy"><span class="vulntitan-firewall-tab-title"><?php esc_html_e('Approvals', 'vulntitan'); ?></span><span class="vulntitan-firewall-tab-desc"><?php esc_html_e('Review blocked requests', 'vulntitan'); ?></span></span><span id="vulntitan-firewall-approvals-count" class="vulntitan-firewall-tab-count" aria-hidden="true"></span></button>
                            </div>
                            <div class="vt-settings-help"><?php self::icon('info'); ?><p><?php esc_html_e('Changes apply only after you save. You can move between sections without losing your edits.', 'vulntitan'); ?></p></div>
                        </aside>
                        <div class="vulntitan-firewall-tab-panels">
                            <div id="vulntitan-settings-search-status" class="vt-search-status" role="status" hidden></div>
                            <section class="vulntitan-firewall-tab-panel is-active" id="vulntitan-firewall-panel-waf" data-firewall-tab-panel="waf" role="tabpanel" aria-labelledby="vulntitan-firewall-tab-waf" >
                                <div class="vulntitan-firewall-tab-panel-head"><span class="vt-eyebrow"><?php esc_html_e('Firewall', 'vulntitan'); ?></span><h2><?php esc_html_e('Protect incoming requests', 'vulntitan'); ?></h2><p><?php esc_html_e('Manage your firewall, block malicious requests, and fine-tune trusted exceptions.', 'vulntitan'); ?></p></div>

<div class="vulntitan-firewall-section">
    <div class="vulntitan-firewall-section-title"><?php esc_html_e('Core Protection', 'vulntitan'); ?></div>
    <div class="vulntitan-firewall-section-desc"><?php esc_html_e('Check incoming requests handled by WordPress for common attack patterns.', 'vulntitan'); ?></div>

    <label class="vulntitan-firewall-toggle">
        <input type="checkbox" id="vulntitan-firewall-enabled" class="vulntitan-firewall-checkbox" aria-describedby="vulntitan-firewall-enabled-help" checked>
        <span><?php esc_html_e('Enable Firewall', 'vulntitan'); ?></span>
    </label>
    <p class="vt-toggle-help" id="vulntitan-firewall-enabled-help"><?php esc_html_e('Blocks suspicious file paths and attempts to reach sensitive files such as .env or wp-config.php. Keep enabled for the SQL and command rules below, login lockouts, and your XML-RPC policy to work.', 'vulntitan'); ?></p>
</div>

<div class="vulntitan-firewall-section">
    <div class="vulntitan-firewall-section-title"><?php esc_html_e('Payload Protection', 'vulntitan'); ?></div>
    <div class="vulntitan-firewall-section-desc"><?php esc_html_e('Inspect URLs and selected submitted fields for attempts to attack your database or run commands on your server.', 'vulntitan'); ?></div>

    <label class="vulntitan-firewall-toggle">
        <input type="checkbox" id="vulntitan-firewall-waf-sqli-enabled" class="vulntitan-firewall-checkbox" aria-describedby="vulntitan-firewall-sqli-help vulntitan-firewall-payload-requirement" checked>
        <span><?php esc_html_e('Enable SQL Injection Rule Set', 'vulntitan'); ?></span>
    </label>
    <p class="vt-toggle-help" id="vulntitan-firewall-sqli-help"><?php esc_html_e('Looks for SQL injection patterns: attempts to send database instructions through a URL or form field to access your site’s data. Matching requests are blocked and recorded in Firewall.', 'vulntitan'); ?></p>

    <label class="vulntitan-firewall-toggle vt-toggle-spaced">
        <input type="checkbox" id="vulntitan-firewall-waf-command-enabled" class="vulntitan-firewall-checkbox" aria-describedby="vulntitan-firewall-command-help vulntitan-firewall-payload-requirement" checked>
        <span><?php esc_html_e('Enable Command Injection Rule Set', 'vulntitan'); ?></span>
    </label>
    <p class="vt-toggle-help" id="vulntitan-firewall-command-help"><?php esc_html_e('Looks for attempts to run operating-system commands through request data, such as downloading a script or deleting files. Matching requests are blocked and recorded in Firewall.', 'vulntitan'); ?></p>
    <p class="vt-toggle-requirement" id="vulntitan-firewall-payload-requirement"><?php self::icon('info'); ?><span><?php esc_html_e('Both rule sets require Enable Firewall. Recommended: keep both enabled.', 'vulntitan'); ?></span></p>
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

<div class="vulntitan-firewall-section">
    <div class="vulntitan-firewall-section-title"><?php esc_html_e('Learning Mode', 'vulntitan'); ?></div>
    <div class="vulntitan-firewall-section-desc"><?php esc_html_e('Generate smart allowlist suggestions from repeated admin-triggered WAF blocks. This never auto-whitelists—everything requires approval.', 'vulntitan'); ?></div>

    <label class="vulntitan-firewall-toggle">
        <input type="checkbox" id="vulntitan-firewall-learning-enabled" class="vulntitan-firewall-checkbox">
        <span><?php esc_html_e('Enable learning suggestions', 'vulntitan'); ?></span>
    </label>

    <div class="vulntitan-firewall-field-grid">
        <label class="vulntitan-firewall-field">
            <span class="vulntitan-firewall-field-label"><?php esc_html_e('Minimum hits to suggest', 'vulntitan'); ?></span>
            <input type="number" id="vulntitan-firewall-learning-threshold" class="vulntitan-firewall-input" min="2" max="20" value="3">
        </label>

        <label class="vulntitan-firewall-field">
            <span class="vulntitan-firewall-field-label"><?php esc_html_e('Lookback window (days)', 'vulntitan'); ?></span>
            <input type="number" id="vulntitan-firewall-learning-window" class="vulntitan-firewall-input" min="1" max="30" value="7">
        </label>

        <div class="vulntitan-firewall-field">
            <span class="vulntitan-firewall-field-label"><?php esc_html_e('Suggestions', 'vulntitan'); ?></span>
            <button type="button" class="vulntitan-fw-btn vulntitan-fw-btn-secondary" id="vulntitan-firewall-learning-refresh"><?php esc_html_e('Refresh suggestions', 'vulntitan'); ?></button>
            <small class="vulntitan-firewall-field-help"><?php esc_html_e('Learning only analyzes WAF blocks triggered by logged-in administrators.', 'vulntitan'); ?></small>
        </div>
    </div>
</div>

<div class="vulntitan-firewall-section">
    <div class="vulntitan-firewall-section-title"><?php esc_html_e('Learning Suggestions', 'vulntitan'); ?></div>
    <div class="vulntitan-firewall-section-desc"><?php esc_html_e('Review suggested whitelist patterns derived from repeated WAF blocks. Approving adds a pattern to the WAF whitelist.', 'vulntitan'); ?></div>
    <div id="vulntitan-firewall-learning-empty" class="vulntitan-firewall-approvals-empty">
        <?php esc_html_e('Learning suggestions are disabled.', 'vulntitan'); ?>
    </div>
    <div id="vulntitan-firewall-learning-list" class="vulntitan-firewall-log-list"></div>
</div>
                            </section>
                            <section class="vulntitan-firewall-tab-panel" id="vulntitan-firewall-panel-login" data-firewall-tab-panel="login" role="tabpanel" aria-labelledby="vulntitan-firewall-tab-login" hidden>
                                <div class="vulntitan-firewall-tab-panel-head"><span class="vt-eyebrow"><?php esc_html_e('Login protection', 'vulntitan'); ?></span><h2><?php esc_html_e('Keep unwanted visitors out', 'vulntitan'); ?></h2><p><?php esc_html_e('Choose how people reach your login page and limit repeated sign-in attempts.', 'vulntitan'); ?></p></div>

<div class="vulntitan-firewall-section"><div class="vulntitan-firewall-section-title"><?php esc_html_e('Brute-force protection', 'vulntitan'); ?></div><div class="vulntitan-firewall-section-desc"><?php esc_html_e('Limit repeated failed login attempts using the policy below.', 'vulntitan'); ?></div>

    <label class="vulntitan-firewall-toggle">
        <input type="checkbox" id="vulntitan-firewall-login-protection" class="vulntitan-firewall-checkbox" checked>
        <span><?php esc_html_e('Enable Login Protection', 'vulntitan'); ?></span>
    </label></div>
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

<div class="vulntitan-firewall-section">
    <div class="vulntitan-firewall-section-title"><?php esc_html_e('Login Lockout Policy', 'vulntitan'); ?></div>
    <div class="vulntitan-firewall-section-desc"><?php esc_html_e('Tighten brute force resilience with adaptive limits and trusted IP exceptions.', 'vulntitan'); ?></div>

    <div class="vulntitan-firewall-field-grid">
        <label class="vulntitan-firewall-field">
            <span class="vulntitan-firewall-field-label"><?php esc_html_e('Max failed attempts', 'vulntitan'); ?></span>
            <input type="number" id="vulntitan-firewall-max-attempts" class="vulntitan-firewall-input" min="2" max="20" value="5">
        </label>

        <label class="vulntitan-firewall-field">
            <span class="vulntitan-firewall-field-label"><?php esc_html_e('Lockout duration (minutes)', 'vulntitan'); ?></span>
            <input type="number" id="vulntitan-firewall-lockout-minutes" class="vulntitan-firewall-input" min="5" max="240" value="15">
        </label>

    </div>

    <div class="vulntitan-firewall-field-grid">
        <label class="vulntitan-firewall-field">
            <span class="vulntitan-firewall-field-label"><?php esc_html_e('Login Lockout IP Allowlist', 'vulntitan'); ?></span>
            <textarea id="vulntitan-firewall-lockout-allowlist" class="vulntitan-firewall-input vulntitan-firewall-textarea" rows="4" placeholder="203.0.113.10&#10;198.51.100.42"></textarea>
            <small class="vulntitan-firewall-field-help"><?php esc_html_e('Allowlisted IPs bypass login lockouts only. One IPv4 or IPv6 address per line.', 'vulntitan'); ?></small>
        </label>
    </div>
</div>

<div class="vulntitan-firewall-section">
    <div class="vulntitan-firewall-section-title"><?php esc_html_e('Password Policy', 'vulntitan'); ?></div>
    <div class="vulntitan-firewall-section-desc"><?php esc_html_e('Reject weak passwords during profile updates, password resets, and compatible registration flows.', 'vulntitan'); ?></div>

    <label class="vulntitan-firewall-toggle">
        <input type="checkbox" id="vulntitan-firewall-weak-password-blocking-enabled" class="vulntitan-firewall-checkbox">
        <span><?php esc_html_e('Block weak passwords', 'vulntitan'); ?></span>
    </label>
</div>
                            </section>
                            <section class="vulntitan-firewall-tab-panel" id="vulntitan-firewall-panel-identity" data-firewall-tab-panel="identity" role="tabpanel" aria-labelledby="vulntitan-firewall-tab-identity" hidden>
                                <div class="vulntitan-firewall-tab-panel-head"><span class="vt-eyebrow"><?php esc_html_e('Two-factor authentication', 'vulntitan'); ?></span><h2><?php esc_html_e('Add another layer to sign-in', 'vulntitan'); ?></h2><p><?php esc_html_e('Require an authenticator code for selected user roles and manage trusted devices.', 'vulntitan'); ?></p></div>

<div class="vulntitan-firewall-section">
    <div class="vulntitan-firewall-section-title"><?php esc_html_e('Two-Factor Authentication', 'vulntitan'); ?></div>
    <a class="vt-text-link" href="<?php echo esc_url(admin_url('profile.php#vulntitan-login-security')); ?>"><?php esc_html_e('Set up 2FA on my profile', 'vulntitan'); ?> →</a>
    <div class="vulntitan-firewall-section-desc"><?php esc_html_e('Require a TOTP authenticator code for users in selected roles. Enrollment is completed from each user profile.', 'vulntitan'); ?></div>

    <details class="vulntitan-firewall-guidance-note">
        <summary class="vulntitan-firewall-guidance-summary">
            <span class="vulntitan-firewall-guidance-kicker"><?php esc_html_e('2FA Rollout', 'vulntitan'); ?></span>
            <span class="vulntitan-firewall-guidance-title"><?php esc_html_e('Recommended administrator rollout', 'vulntitan'); ?></span>
        </summary>
        <ol class="vulntitan-firewall-guidance-list">
            <li><?php esc_html_e('Enable global 2FA enforcement here first.', 'vulntitan'); ?></li>
            <li><?php esc_html_e('Select the roles that must use 2FA, then have each of those users enroll from their WordPress profile.', 'vulntitan'); ?></li>
            <li><?php esc_html_e('Confirm recovery codes are stored offline before enforcing sign-in changes team-wide.', 'vulntitan'); ?></li>
            <li><?php esc_html_e('Use trusted devices only on managed machines.', 'vulntitan'); ?></li>
        </ol>
    </details>

    <?php
    $roleOptions = function_exists('wp_roles') ? wp_roles()->get_names() : [];
    if (!is_array($roleOptions)) {
        $roleOptions = [];
    }
    $roleCount = count($roleOptions);
    $roleSize = min(8, max(3, $roleCount));
    ?>

    <label class="vulntitan-firewall-toggle">
        <input type="checkbox" id="vulntitan-firewall-two-factor-enabled" class="vulntitan-firewall-checkbox">
        <span><?php esc_html_e('Enable TOTP 2FA enforcement', 'vulntitan'); ?></span>
    </label>
    <small class="vulntitan-firewall-field-help"><?php esc_html_e('Users in the selected roles must complete setup before using the admin dashboard.', 'vulntitan'); ?></small>

    <div class="vulntitan-firewall-field-grid">
        <label class="vulntitan-firewall-field">
            <span class="vulntitan-firewall-field-label"><?php esc_html_e('Roles that must enable 2FA', 'vulntitan'); ?></span>
            <select id="vulntitan-firewall-two-factor-roles" class="vulntitan-firewall-input" multiple size="<?php echo (int) $roleSize; ?>">
                <?php foreach ($roleOptions as $roleKey => $roleLabel) : ?>
                    <?php
                    $label = function_exists('translate_user_role') ? translate_user_role($roleLabel) : $roleLabel;
                    ?>
                    <option value="<?php echo esc_attr($roleKey); ?>"><?php echo esc_html($label); ?></option>
                <?php endforeach; ?>
            </select>
            <small class="vulntitan-firewall-field-help"><?php esc_html_e('Select one or more roles that must enroll in 2FA. Hold Command/Ctrl to select multiple roles.', 'vulntitan'); ?></small>
        </label>
    </div>

    <div class="vulntitan-firewall-field-grid">
        <label class="vulntitan-firewall-field">
            <span class="vulntitan-firewall-field-label"><?php esc_html_e('Trusted device duration (days)', 'vulntitan'); ?></span>
            <input type="number" id="vulntitan-firewall-trusted-device-days" class="vulntitan-firewall-input" min="0" max="90" value="30">
            <small class="vulntitan-firewall-field-help"><?php esc_html_e('Set to 0 to require 2FA on every sign-in. Administrators and editors can enroll from their WordPress profile page.', 'vulntitan'); ?></small>
        </label>
    </div>
</div>
                            </section>
                            <section class="vulntitan-firewall-tab-panel" id="vulntitan-firewall-panel-captcha" data-firewall-tab-panel="captcha" role="tabpanel" aria-labelledby="vulntitan-firewall-tab-captcha" hidden>
                                <div class="vulntitan-firewall-tab-panel-head"><span class="vt-eyebrow"><?php esc_html_e('CAPTCHA', 'vulntitan'); ?></span><h2><?php esc_html_e('Make sure it is a real person', 'vulntitan'); ?></h2><p><?php esc_html_e('Connect a CAPTCHA provider and choose which forms need a challenge.', 'vulntitan'); ?></p></div>

<div class="vulntitan-firewall-section">
    <div class="vulntitan-firewall-section-title"><?php esc_html_e('CAPTCHA Challenge Layer', 'vulntitan'); ?></div>
    <div class="vulntitan-firewall-section-desc"><?php esc_html_e('Deploy Cloudflare Turnstile or hCaptcha to WordPress and WooCommerce login/register screens, WordPress lost-password, and optional comment submission screens.', 'vulntitan'); ?></div>

    <details class="vulntitan-firewall-guidance-note">
        <summary class="vulntitan-firewall-guidance-summary">
            <span class="vulntitan-firewall-guidance-kicker"><?php esc_html_e('CAPTCHA Setup', 'vulntitan'); ?></span>
            <span class="vulntitan-firewall-guidance-title"><?php esc_html_e('Recommended challenge rollout', 'vulntitan'); ?></span>
        </summary>
        <ol class="vulntitan-firewall-guidance-list">
            <li><?php esc_html_e('Choose Cloudflare Turnstile or hCaptcha and save both the site key and secret key.', 'vulntitan'); ?></li>
            <li><?php esc_html_e('Start with login and lost-password protection, then expand to registration, WooCommerce account forms, or comments if your site uses them.', 'vulntitan'); ?></li>
            <li><?php esc_html_e('Test every protected form once before considering the rollout complete.', 'vulntitan'); ?></li>
        </ol>
    </details>

    <div class="vulntitan-firewall-field-grid">
        <label class="vulntitan-firewall-field">
            <span class="vulntitan-firewall-field-label"><?php esc_html_e('Provider', 'vulntitan'); ?></span>
            <select id="vulntitan-firewall-captcha-provider" class="vulntitan-firewall-input">
                <option value="none"><?php esc_html_e('Disabled', 'vulntitan'); ?></option>
                <option value="turnstile"><?php esc_html_e('Cloudflare Turnstile', 'vulntitan'); ?></option>
                <option value="hcaptcha"><?php esc_html_e('hCaptcha', 'vulntitan'); ?></option>
            </select>
            <small class="vulntitan-firewall-field-help"><?php esc_html_e('Challenge forms only activate when a provider and both API keys are saved.', 'vulntitan'); ?></small>
        </label>

        <label class="vulntitan-firewall-field">
            <span class="vulntitan-firewall-field-label"><?php esc_html_e('Site Key', 'vulntitan'); ?></span>
            <input type="text" id="vulntitan-firewall-captcha-site-key" class="vulntitan-firewall-input" autocomplete="off" spellcheck="false">
            <small class="vulntitan-firewall-field-help"><?php esc_html_e('Public key rendered in the widget shown to visitors.', 'vulntitan'); ?></small>
        </label>

        <label class="vulntitan-firewall-field">
            <span class="vulntitan-firewall-field-label"><?php esc_html_e('Secret Key', 'vulntitan'); ?></span>
            <input type="text" id="vulntitan-firewall-captcha-secret-key" class="vulntitan-firewall-input" autocomplete="off" spellcheck="false">
            <small class="vulntitan-firewall-field-help"><?php esc_html_e('Private server-side credential used to verify challenge responses.', 'vulntitan'); ?></small>
        </label>
    </div>

    <div class="vulntitan-firewall-field-grid">
        <label class="vulntitan-firewall-toggle">
            <input type="checkbox" id="vulntitan-firewall-captcha-login-enabled" class="vulntitan-firewall-checkbox">
            <span><?php esc_html_e('Protect login form', 'vulntitan'); ?></span>
        </label>

        <label class="vulntitan-firewall-toggle">
            <input type="checkbox" id="vulntitan-firewall-captcha-register-enabled" class="vulntitan-firewall-checkbox">
            <span><?php esc_html_e('Protect registration form', 'vulntitan'); ?></span>
        </label>

        <div class="vulntitan-firewall-field">
            <label class="vulntitan-firewall-toggle">
                <input
                    type="checkbox"
                    id="vulntitan-firewall-captcha-woocommerce-login-enabled"
                    class="vulntitan-firewall-checkbox"
                    data-provider-installed="<?php echo $woocommerceInstalled ? '1' : '0'; ?>"
                    <?php disabled(!$woocommerceInstalled); ?>
                >
                <span><?php esc_html_e('Protect WooCommerce login form', 'vulntitan'); ?></span>
            </label>
            <?php if (!$woocommerceInstalled) : ?>
                <small class="vulntitan-firewall-field-help"><?php esc_html_e('Not active. Install and activate WooCommerce to enable this form.', 'vulntitan'); ?></small>
            <?php endif; ?>
        </div>

        <div class="vulntitan-firewall-field">
            <label class="vulntitan-firewall-toggle">
                <input
                    type="checkbox"
                    id="vulntitan-firewall-captcha-woocommerce-register-enabled"
                    class="vulntitan-firewall-checkbox"
                    data-provider-installed="<?php echo $woocommerceInstalled ? '1' : '0'; ?>"
                    <?php disabled(!$woocommerceInstalled); ?>
                >
                <span><?php esc_html_e('Protect WooCommerce registration form', 'vulntitan'); ?></span>
            </label>
            <?php if (!$woocommerceInstalled) : ?>
                <small class="vulntitan-firewall-field-help"><?php esc_html_e('Not active. Install and activate WooCommerce to enable this form.', 'vulntitan'); ?></small>
            <?php endif; ?>
        </div>

        <label class="vulntitan-firewall-toggle">
            <input type="checkbox" id="vulntitan-firewall-captcha-lostpassword-enabled" class="vulntitan-firewall-checkbox">
            <span><?php esc_html_e('Protect lost password form', 'vulntitan'); ?></span>
        </label>

        <label class="vulntitan-firewall-toggle">
            <input type="checkbox" id="vulntitan-firewall-captcha-comment-enabled" class="vulntitan-firewall-checkbox">
            <span><?php esc_html_e('Protect comment form', 'vulntitan'); ?></span>
        </label>
    </div>
</div>
                            </section>
                            <section class="vulntitan-firewall-tab-panel" id="vulntitan-firewall-panel-spam" data-firewall-tab-panel="spam" role="tabpanel" aria-labelledby="vulntitan-firewall-tab-spam" hidden>
                                <div class="vulntitan-firewall-tab-panel-head"><span class="vt-eyebrow"><?php esc_html_e('Spam protection', 'vulntitan'); ?></span><h2><?php esc_html_e('Keep conversations spam-free', 'vulntitan'); ?></h2><p><?php esc_html_e('Protect comments and supported forms, then tune the shared spam checks.', 'vulntitan'); ?></p></div>

<div class="vulntitan-firewall-section">
    <div class="vulntitan-firewall-section-title"><?php esc_html_e('Comments', 'vulntitan'); ?></div>
    <div class="vulntitan-firewall-section-desc"><?php esc_html_e('Protect native WordPress comments with anti-spam heuristics and decide whether suspicious submissions should be held or blocked.', 'vulntitan'); ?></div>

    <label class="vulntitan-firewall-toggle">
        <input type="checkbox" id="vulntitan-firewall-comment-shield-enabled" class="vulntitan-firewall-checkbox">
        <span><?php esc_html_e('Enable Comment Shield', 'vulntitan'); ?></span>
    </label>

    <label class="vulntitan-firewall-field">
        <span class="vulntitan-firewall-field-label"><?php esc_html_e('Suspicious Comment Action', 'vulntitan'); ?></span>
        <select id="vulntitan-firewall-comment-suspicious-action" class="vulntitan-firewall-input">
            <option value="hold"><?php esc_html_e('Hold for moderation', 'vulntitan'); ?></option>
            <option value="block"><?php esc_html_e('Block immediately', 'vulntitan'); ?></option>
        </select>
        <small class="vulntitan-firewall-field-help"><?php esc_html_e('Objective bot signals like honeypot fills and repeated rate-limit abuse are always blocked. This setting controls how softer heuristics behave for comments; Contact Form 7 matches are blocked and logged in WAF because there is no moderation queue.', 'vulntitan'); ?></small>
    </label>
</div>

<div class="vulntitan-firewall-section">
    <div class="vulntitan-firewall-section-title"><?php esc_html_e('Forms', 'vulntitan'); ?></div>
    <div class="vulntitan-firewall-section-desc"><?php esc_html_e('Turn on shared form protection once, then enable supported providers individually as you add integrations over time.', 'vulntitan'); ?></div>

    <label class="vulntitan-firewall-toggle">
        <input type="checkbox" id="vulntitan-firewall-form-shield-enabled" class="vulntitan-firewall-checkbox">
        <span><?php esc_html_e('Enable Form Shield', 'vulntitan'); ?></span>
    </label>

    <div class="vulntitan-firewall-field-grid">
        <div class="vulntitan-firewall-field">
            <label class="vulntitan-firewall-toggle">
                <input
                    type="checkbox"
                    id="vulntitan-firewall-form-provider-cf7-enabled"
                    class="vulntitan-firewall-checkbox"
                    data-provider-installed="<?php echo $contactForm7Installed ? '1' : '0'; ?>"
                    <?php disabled(!$contactForm7Installed); ?>
                >
                <span><?php esc_html_e('Protect Contact Form 7', 'vulntitan'); ?></span>
            </label>
            <?php if (!$contactForm7Installed) : ?>
                <small class="vulntitan-firewall-field-help"><?php esc_html_e('Not installed. Install and activate Contact Form 7 to enable this provider.', 'vulntitan'); ?></small>
            <?php endif; ?>
        </div>

        <div class="vulntitan-firewall-field">
            <label class="vulntitan-firewall-toggle">
                <input
                    type="checkbox"
                    id="vulntitan-firewall-form-provider-fluentforms-enabled"
                    class="vulntitan-firewall-checkbox"
                    data-provider-installed="<?php echo $fluentFormsInstalled ? '1' : '0'; ?>"
                    <?php disabled(!$fluentFormsInstalled); ?>
                >
                <span><?php esc_html_e('Protect Fluent Forms', 'vulntitan'); ?></span>
            </label>
            <?php if (!$fluentFormsInstalled) : ?>
                <small class="vulntitan-firewall-field-help"><?php esc_html_e('Not installed. Install and activate Fluent Forms to enable this provider.', 'vulntitan'); ?></small>
            <?php endif; ?>
        </div>
    </div>

    <small class="vulntitan-firewall-field-help"><?php esc_html_e('Enabled form providers are blocked and logged in WAF because form flows do not have a moderation queue.', 'vulntitan'); ?></small>
</div>

<div class="vulntitan-firewall-section">
    <div class="vulntitan-firewall-section-title"><?php esc_html_e('Shared Heuristics', 'vulntitan'); ?></div>
    <div class="vulntitan-firewall-section-desc"><?php esc_html_e('Tune the shared heuristics used by comments and enabled form providers, so future integrations can reuse the same core anti-spam engine.', 'vulntitan'); ?></div>

    <div class="vulntitan-firewall-field-grid">
        <label class="vulntitan-firewall-field">
            <span class="vulntitan-firewall-field-label"><?php esc_html_e('Minimum submit time (seconds)', 'vulntitan'); ?></span>
            <input type="number" id="vulntitan-firewall-submission-min-submit-seconds" class="vulntitan-firewall-input" min="1" max="30" value="3">
        </label>

        <label class="vulntitan-firewall-field">
            <span class="vulntitan-firewall-field-label"><?php esc_html_e('Link limit', 'vulntitan'); ?></span>
            <input type="number" id="vulntitan-firewall-submission-max-links" class="vulntitan-firewall-input" min="0" max="20" value="2">
        </label>

        <label class="vulntitan-firewall-field">
            <span class="vulntitan-firewall-field-label"><?php esc_html_e('Rate limit attempts', 'vulntitan'); ?></span>
            <input type="number" id="vulntitan-firewall-submission-rate-limit-attempts" class="vulntitan-firewall-input" min="1" max="20" value="3">
        </label>
    </div>

    <div class="vulntitan-firewall-field-grid">
        <label class="vulntitan-firewall-field">
            <span class="vulntitan-firewall-field-label"><?php esc_html_e('Rate limit window (minutes)', 'vulntitan'); ?></span>
            <input type="number" id="vulntitan-firewall-submission-rate-limit-window-minutes" class="vulntitan-firewall-input" min="1" max="120" value="10">
            <small class="vulntitan-firewall-field-help"><?php esc_html_e('The same time window is also used for duplicate-content detection from the same visitor fingerprint.', 'vulntitan'); ?></small>
        </label>
    </div>
</div>
                            </section>
                            <section class="vulntitan-firewall-tab-panel" id="vulntitan-firewall-panel-network" data-firewall-tab-panel="network" role="tabpanel" aria-labelledby="vulntitan-firewall-tab-network" hidden>
                                <div class="vulntitan-firewall-tab-panel-head"><span class="vt-eyebrow"><?php esc_html_e('Network & API', 'vulntitan'); ?></span><h2><?php esc_html_e('Configure your network', 'vulntitan'); ?></h2><p><?php esc_html_e('Set trusted proxies and control access to the WordPress XML-RPC API.', 'vulntitan'); ?></p></div>

<div class="vulntitan-firewall-section">
    <div class="vulntitan-firewall-section-title"><?php esc_html_e('Cloudflare or proxy', 'vulntitan'); ?></div>
    <div class="vulntitan-firewall-section-desc"><?php esc_html_e('Use this only if your site runs through Cloudflare or another proxy. It helps VulnTitan block the real visitor, not the server in front of your site.', 'vulntitan'); ?></div>

    <label class="vulntitan-firewall-toggle">
        <input type="checkbox" id="vulntitan-firewall-trust-cloudflare" class="vulntitan-firewall-checkbox">
        <span><?php esc_html_e('My site uses Cloudflare', 'vulntitan'); ?></span>
    </label>

    <div id="vulntitan-firewall-proxy-alert" class="vulntitan-firewall-proxy-note" role="note" style="<?php echo esc_attr($proxyAlertStyle); ?>">
        <div class="vulntitan-firewall-proxy-note-title"><?php esc_html_e('Proxy traffic detected', 'vulntitan'); ?></div>
        <div class="vulntitan-firewall-proxy-note-text"><?php esc_html_e('VulnTitan sees that this request came through a proxy. If this is Cloudflare, keep "My site uses Cloudflare" turned on. If it is another service, add its proxy IP below.', 'vulntitan'); ?></div>
        <?php if (!empty($proxyStatus['remote_addr'])) : ?>
            <small class="vulntitan-firewall-field-help">
                <?php esc_html_e('Detected proxy address:', 'vulntitan'); ?>
                <code><?php echo esc_html($proxyStatus['remote_addr']); ?></code>
            </small>
        <?php endif; ?>
    </div>

    <div id="vulntitan-firewall-proxy-missing" class="vulntitan-firewall-proxy-note" role="note" style="<?php echo esc_attr($proxyDisabledStyle); ?>">
        <div class="vulntitan-firewall-proxy-note-title"><?php esc_html_e('Cloudflare not visible on this request', 'vulntitan'); ?></div>
        <div class="vulntitan-firewall-proxy-note-text"><?php esc_html_e('This admin page is not showing Cloudflare information right now. If public visitors really go through Cloudflare, you can keep this on. If not, turn it off.', 'vulntitan'); ?></div>
    </div>

    <label class="vulntitan-firewall-field">
        <span class="vulntitan-firewall-field-label"><?php esc_html_e('Other proxy IPs', 'vulntitan'); ?></span>
        <textarea id="vulntitan-firewall-trusted-proxies" class="vulntitan-firewall-textarea" rows="4" placeholder="203.0.113.10"></textarea>
        <small class="vulntitan-firewall-field-help"><?php esc_html_e('Leave this empty unless your host or CDN gave you proxy IP addresses to trust.', 'vulntitan'); ?></small>
        <small class="vulntitan-firewall-field-help"><?php esc_html_e('If you only use Cloudflare, turn on the Cloudflare option above and leave this field empty.', 'vulntitan'); ?></small>
    </label>
</div>

<div class="vulntitan-firewall-section">
    <div class="vulntitan-firewall-section-title"><?php esc_html_e('XML-RPC Policy', 'vulntitan'); ?></div>
    <div class="vulntitan-firewall-section-desc"><?php esc_html_e('Allow, disable, or rate-limit XML-RPC traffic, with optional IP allowlisting for trusted integrations.', 'vulntitan'); ?></div>

    <div class="vulntitan-firewall-field-grid">
        <label class="vulntitan-firewall-field">
            <span class="vulntitan-firewall-field-label"><?php esc_html_e('Policy', 'vulntitan'); ?></span>
            <select id="vulntitan-firewall-xmlrpc-policy" class="vulntitan-firewall-input">
                <option value="allow"><?php esc_html_e('Allow XML-RPC', 'vulntitan'); ?></option>
                <option value="disable"><?php esc_html_e('Disable XML-RPC', 'vulntitan'); ?></option>
                <option value="rate_limit"><?php esc_html_e('Rate-limit XML-RPC', 'vulntitan'); ?></option>
            </select>
            <small class="vulntitan-firewall-field-help"><?php esc_html_e('Disable XML-RPC unless you actively rely on the WordPress mobile app, Jetpack, or another remote publishing integration.', 'vulntitan'); ?></small>
        </label>

        <label class="vulntitan-firewall-field">
            <span class="vulntitan-firewall-field-label"><?php esc_html_e('Rate limit attempts', 'vulntitan'); ?></span>
            <input type="number" id="vulntitan-firewall-xmlrpc-rate-limit-attempts" class="vulntitan-firewall-input" min="1" max="500" value="20">
        </label>

        <label class="vulntitan-firewall-field">
            <span class="vulntitan-firewall-field-label"><?php esc_html_e('Rate limit window (minutes)', 'vulntitan'); ?></span>
            <input type="number" id="vulntitan-firewall-xmlrpc-rate-limit-window-minutes" class="vulntitan-firewall-input" min="1" max="240" value="10">
        </label>
    </div>

    <label class="vulntitan-firewall-field">
        <span class="vulntitan-firewall-field-label"><?php esc_html_e('XML-RPC IP Allowlist', 'vulntitan'); ?></span>
        <textarea id="vulntitan-firewall-xmlrpc-allowlist" class="vulntitan-firewall-input vulntitan-firewall-textarea" rows="4" placeholder="203.0.113.10&#10;198.51.100.42"></textarea>
        <small class="vulntitan-firewall-field-help"><?php esc_html_e('One IPv4 or IPv6 address per line. Allowlisted IPs bypass XML-RPC disable and rate-limit rules.', 'vulntitan'); ?></small>
    </label>
</div>
                            </section>
                            <section class="vulntitan-firewall-tab-panel" id="vulntitan-firewall-panel-reports" data-firewall-tab-panel="reports" role="tabpanel" aria-labelledby="vulntitan-firewall-tab-reports" hidden>
                                <div class="vulntitan-firewall-tab-panel-head"><span class="vt-eyebrow"><?php esc_html_e('Notifications & logs', 'vulntitan'); ?></span><h2><?php esc_html_e('Stay informed, on your terms', 'vulntitan'); ?></h2><p><?php esc_html_e('Choose where to send security summaries and how long to keep event logs.', 'vulntitan'); ?></p></div>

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

<div class="vulntitan-firewall-section">
    <div class="vulntitan-firewall-section-title"><?php esc_html_e('Firewall Log Retention', 'vulntitan'); ?></div>
    <div class="vulntitan-firewall-section-desc"><?php esc_html_e('Control how long firewall activity stays in the database and delete old or all log entries when needed.', 'vulntitan'); ?></div>

    <div class="vulntitan-firewall-field-grid">
        <label class="vulntitan-firewall-field">
            <span class="vulntitan-firewall-field-label"><?php esc_html_e('Automatic retention (days)', 'vulntitan'); ?></span>
            <input type="number" id="vulntitan-firewall-log-retention" class="vulntitan-firewall-input" min="1" max="365" value="30">
            <small class="vulntitan-firewall-field-help"><?php esc_html_e('Saved value is enforced by the daily VulnTitan cleanup task. Use 1-365 days.', 'vulntitan'); ?></small>
        </label>

        <div class="vulntitan-firewall-field">
            <span class="vulntitan-firewall-field-label"><?php esc_html_e('Manual cleanup', 'vulntitan'); ?></span>
            <div class="vulntitan-firewall-inline-actions">
                <button type="button" class="vulntitan-fw-btn vulntitan-fw-btn-secondary" id="vulntitan-firewall-prune-logs"><?php esc_html_e('Delete expired logs now', 'vulntitan'); ?></button>
                <button type="button" class="vulntitan-fw-btn vulntitan-fw-btn-danger" id="vulntitan-firewall-clear-logs"><?php esc_html_e('Delete all firewall logs', 'vulntitan'); ?></button>
            </div>
            <small class="vulntitan-firewall-field-help"><?php esc_html_e('Expired cleanup uses the number of days currently shown above. Deleting all logs is permanent.', 'vulntitan'); ?></small>
        </div>
    </div>
</div>
                            </section>
                            <section class="vulntitan-firewall-tab-panel" id="vulntitan-firewall-panel-approvals" data-firewall-tab-panel="approvals" role="tabpanel" aria-labelledby="vulntitan-firewall-tab-approvals" hidden>
                                <div class="vulntitan-firewall-tab-panel-head"><span class="vt-eyebrow"><?php esc_html_e('Approvals', 'vulntitan'); ?></span><h2><?php esc_html_e('Review trusted requests', 'vulntitan'); ?></h2><p><?php esc_html_e('Review blocked requests before adding a targeted firewall exception.', 'vulntitan'); ?></p></div>

<div class="vulntitan-firewall-section">
    <div id="vulntitan-firewall-approvals-empty" class="vulntitan-firewall-approvals-empty">
        <?php esc_html_e('No pending approvals right now.', 'vulntitan'); ?>
    </div>
    <div id="vulntitan-firewall-approvals-list" class="vulntitan-firewall-log-list"></div>
</div>
                            </section>
                        </div>
                    </div>
                    <div class="vulntitan-firewall-actions">
                        <div class="vt-save-state" id="vulntitan-settings-save-state" role="status" aria-live="polite"><?php esc_html_e('Loading your settings…', 'vulntitan'); ?></div>
                        <button type="button" class="vulntitan-fw-btn vulntitan-fw-btn-secondary" id="vulntitan-firewall-refresh"><?php esc_html_e('Discard changes', 'vulntitan'); ?></button>
                        <button type="submit" class="vulntitan-fw-btn vulntitan-fw-btn-primary" id="vulntitan-firewall-save-settings" disabled><?php esc_html_e('Save changes', 'vulntitan'); ?></button>
                    </div>
                </form>
            </div>
            <?php self::footer(); ?>
        </div>
        <?php
    }
}
