jQuery(document).ready(function ($) {
    const FEED_REFRESH_INTERVAL_MS = 5000;
    const LOG_PAGE_SIZE = 30;
    const $firewallRoot = $('#vulntitan-firewall-page');
    if (!$firewallRoot.length) {
        return;
    }

    const $firewallViewTabs = $firewallRoot.find('[data-firewall-view]');
    const $firewallViewPanels = $firewallRoot.find('[data-firewall-view-panel]');
    const $firewallOverview = $('#vulntitan-firewall-overview');
    const $firewallFeedback = $('#vulntitan-firewall-feedback');
    const $firewallLogsList = $('#vulntitan-firewall-logs-list');
    const $firewallLogsEmpty = $('#vulntitan-firewall-logs-empty');
    const $firewallLogDetail = $('#vulntitan-firewall-log-detail');
    const $firewallLoadMore = $('#vulntitan-firewall-load-more');
    const $firewallFeedMeta = $('#vulntitan-firewall-feed-meta');
    const $firewallFeedStatus = $('#vulntitan-firewall-feed-status');
    const $firewallFeedToggle = $('#vulntitan-firewall-feed-toggle');
    const $firewallFeedSearch = $('#vulntitan-firewall-feed-search');
    const $firewallBlockType = $('#vulntitan-firewall-block-type');
    const $firewallRuleFilter = $('#vulntitan-firewall-rule-filter');
    const $firewallFilterReset = $('#vulntitan-firewall-filter-reset');
    const $firewallFeedSummary = $('#vulntitan-firewall-feed-summary');
    const $firewallFeedFilters = $firewallRoot.find('[data-firewall-feed-filter]');
    const $firewallEnabled = $('#vulntitan-firewall-enabled');
    const $firewallLoginProtection = $('#vulntitan-firewall-login-protection');
    const $firewallCustomLoginSlug = $('#vulntitan-firewall-custom-login-slug');
    const $firewallCustomLoginUrl = $('#vulntitan-firewall-custom-login-url');
    const $firewallTwoFactorEnabled = $('#vulntitan-firewall-two-factor-enabled');
    const $firewallTwoFactorRoles = $('#vulntitan-firewall-two-factor-roles');
    const $firewallTrustedDeviceDays = $('#vulntitan-firewall-trusted-device-days');
    const $firewallCaptchaProvider = $('#vulntitan-firewall-captcha-provider');
    const $firewallCaptchaSiteKey = $('#vulntitan-firewall-captcha-site-key');
    const $firewallCaptchaSecretKey = $('#vulntitan-firewall-captcha-secret-key');
    const $firewallCaptchaLoginEnabled = $('#vulntitan-firewall-captcha-login-enabled');
    const $firewallCaptchaRegisterEnabled = $('#vulntitan-firewall-captcha-register-enabled');
    const $firewallCaptchaWooCommerceLoginEnabled = $('#vulntitan-firewall-captcha-woocommerce-login-enabled');
    const $firewallCaptchaWooCommerceRegisterEnabled = $('#vulntitan-firewall-captcha-woocommerce-register-enabled');
    const $firewallCaptchaLostPasswordEnabled = $('#vulntitan-firewall-captcha-lostpassword-enabled');
    const $firewallCaptchaCommentEnabled = $('#vulntitan-firewall-captcha-comment-enabled');
    const $firewallXmlrpcPolicy = $('#vulntitan-firewall-xmlrpc-policy');
    const $firewallXmlrpcAllowlist = $('#vulntitan-firewall-xmlrpc-allowlist');
    const $firewallXmlrpcRateLimitAttempts = $('#vulntitan-firewall-xmlrpc-rate-limit-attempts');
    const $firewallXmlrpcRateLimitWindowMinutes = $('#vulntitan-firewall-xmlrpc-rate-limit-window-minutes');
    const $firewallWeakPasswordBlockingEnabled = $('#vulntitan-firewall-weak-password-blocking-enabled');
    const $firewallWafSqliEnabled = $('#vulntitan-firewall-waf-sqli-enabled');
    const $firewallWafCommandEnabled = $('#vulntitan-firewall-waf-command-enabled');
    const $firewallWafWhitelistPaths = $('#vulntitan-firewall-waf-whitelist-paths');
    const $firewallLearningEnabled = $('#vulntitan-firewall-learning-enabled');
    const $firewallLearningThreshold = $('#vulntitan-firewall-learning-threshold');
    const $firewallLearningWindow = $('#vulntitan-firewall-learning-window');
    const $firewallLearningRefresh = $('#vulntitan-firewall-learning-refresh');
    const $firewallLearningList = $('#vulntitan-firewall-learning-list');
    const $firewallLearningEmpty = $('#vulntitan-firewall-learning-empty');
    const $firewallTrustCloudflare = $('#vulntitan-firewall-trust-cloudflare');
    const $firewallTrustedProxies = $('#vulntitan-firewall-trusted-proxies');
    const $firewallProxyAlert = $('#vulntitan-firewall-proxy-alert');
    const $firewallProxyMissing = $('#vulntitan-firewall-proxy-missing');
    const $firewallMaxAttempts = $('#vulntitan-firewall-max-attempts');
    const $firewallLockoutMinutes = $('#vulntitan-firewall-lockout-minutes');
    const $firewallCommentShieldEnabled = $('#vulntitan-firewall-comment-shield-enabled');
    const $firewallFormShieldEnabled = $('#vulntitan-firewall-form-shield-enabled');
    const $firewallFormProviderCf7Enabled = $('#vulntitan-firewall-form-provider-cf7-enabled');
    const $firewallFormProviderFluentFormsEnabled = $('#vulntitan-firewall-form-provider-fluentforms-enabled');
    const $firewallCommentSuspiciousAction = $('#vulntitan-firewall-comment-suspicious-action');
    const $firewallSubmissionMinSubmitSeconds = $('#vulntitan-firewall-submission-min-submit-seconds');
    const $firewallSubmissionMaxLinks = $('#vulntitan-firewall-submission-max-links');
    const $firewallSubmissionRateLimitAttempts = $('#vulntitan-firewall-submission-rate-limit-attempts');
    const $firewallSubmissionRateLimitWindowMinutes = $('#vulntitan-firewall-submission-rate-limit-window-minutes');
    const $firewallLogRetention = $('#vulntitan-firewall-log-retention');
    const $firewallLockoutAllowlist = $('#vulntitan-firewall-lockout-allowlist');
    const $firewallWeeklySummaryEmailEnabled = $('#vulntitan-firewall-weekly-summary-email-enabled');
    const $firewallWeeklySummaryEmailRecipient = $('#vulntitan-firewall-weekly-summary-email-recipient');
    const $firewallApprovalsList = $('#vulntitan-firewall-approvals-list');
    const $firewallApprovalsEmpty = $('#vulntitan-firewall-approvals-empty');
    const $firewallApprovalsCount = $('#vulntitan-firewall-approvals-count');
    const $firewallSaveSettings = $('#vulntitan-firewall-save-settings');
    const $firewallRefresh = $('#vulntitan-firewall-refresh');
    const $firewallClearLogs = $('#vulntitan-firewall-clear-logs');
    const $firewallPruneLogs = $('#vulntitan-firewall-prune-logs');
    const $firewallTabs = $firewallRoot.find('[data-firewall-tab]');
    const $firewallTabPanels = $firewallRoot.find('[data-firewall-tab-panel]');
    const i18n = (window.VulnTitan && window.VulnTitan.i18n) ? window.VulnTitan.i18n : {};
    const state = {
        hardBusy: false,
        requestInFlight: false,
        feedPaused: false,
        activeFilter: 'all',
        blockType: 'all',
        activeRule: 'all',
        searchTerm: '',
        allLogs: [],
        approvals: [],
        learningSuggestions: [],
        learningLoaded: false,
        learningLoading: false,
        selectedLogId: '',
        visibleLogLimit: LOG_PAGE_SIZE,
        lastUpdatedAt: null,
        lastRefreshFailed: false,
        refreshTimerId: null,
        proxyStatus: {},
        ipManagement: null,
        ipSection: 'blocked',
        ipSearch: '',
        ipLimit: 20,
        ipActionInFlight: false,
        ipConfirmationInFlight: false,
        ipVersion: 0
    };
    const $settingsForm = $('#vulntitan-settings-form');
    const $settingsSaveState = $('#vulntitan-settings-save-state');
    const $settingsSearch = $('#vulntitan-settings-search');
    const $searchStatus = $('#vulntitan-settings-search-status');
    let settingsLoaded = false;
    let savedFingerprint = '';
    let activeSettingsTab = 'waf';

    function settingsFingerprint() {
        return JSON.stringify($settingsForm.find('.vulntitan-firewall-tab-panels input, .vulntitan-firewall-tab-panels select, .vulntitan-firewall-tab-panels textarea').map(function () {
            return { id: this.id, value: this.type === 'checkbox' ? this.checked : $(this).val() };
        }).get());
    }

    function hasUnsavedSettings() {
        return $settingsForm.length && settingsLoaded && savedFingerprint !== settingsFingerprint();
    }

    function updateSettingsStatus() {
        if (!$settingsForm.length) return;
        const dirty = hasUnsavedSettings();
        $settingsSaveState.toggleClass('is-dirty', !!dirty).text(
            !settingsLoaded ? (state.hardBusy ? (i18n.settings_loading || 'Loading your settings…') : (i18n.settings_not_loaded || 'Settings have not loaded. Use Reload settings to try again.')) :
            state.hardBusy ? (i18n.settings_working || 'Working…') :
            dirty ? (i18n.settings_unsaved || 'You have unsaved changes') :
            (i18n.settings_saved || 'All changes saved')
        );
        $firewallSaveSettings.prop('disabled', !settingsLoaded || state.hardBusy || !dirty);
        $firewallRefresh.text(settingsLoaded ? (i18n.settings_discard || 'Discard changes') : (i18n.settings_reload || 'Reload settings'));
    }

    function guardUnsavedSettings() {
        if (!hasUnsavedSettings()) return false;
        setFeedback('warning', i18n.settings_save_first || 'Save or discard your settings changes before reviewing requests.');
        return true;
    }

    function searchSettings() {
        const term = String($settingsSearch.val() || '').trim().toLocaleLowerCase();
        $settingsForm.toggleClass('vt-is-searching', !!term);
        if (!term) {
            $firewallTabPanels.find('.vulntitan-firewall-section').prop('hidden', false);
            $searchStatus.prop('hidden', true);
            activateTab(activeSettingsTab);
            return;
        }
        let matches = 0;
        $firewallTabPanels.each(function () {
            let panelMatches = 0;
            $(this).find('.vulntitan-firewall-section').each(function () {
                const matched = $(this).text().toLocaleLowerCase().includes(term);
                $(this).prop('hidden', !matched);
                if (matched) { matches++; panelMatches++; }
            });
            $(this).toggleClass('is-active', panelMatches > 0).prop('hidden', !panelMatches);
        });
        $searchStatus.prop('hidden', false).text(matches ?
            (i18n.settings_matches || '%s matching sections. Clear search to return to your settings.').replace('%s', matches) :
            (i18n.settings_no_matches || 'No matching settings. Try “login”, “email”, “Cloudflare”, or “CAPTCHA”.'));
    }

    let latestMuLoaderStatus = null;
    let feedbackTimer = null;
    let feedbackHideTimer = null;

    function isInstalledProviderControl($control) {
        return String($control.data('providerInstalled') || '1') === '1';
    }

    function escapeHtml(value) {
        return String(value == null ? '' : value).replace(/[&<>"']/g, function (match) {
            return {
                '&': '&amp;',
                '<': '&lt;',
                '>': '&gt;',
                '"': '&quot;',
                "'": '&#039;'
            }[match];
        });
    }

    function clearFeedbackTimers() {
        if (feedbackTimer) {
            window.clearTimeout(feedbackTimer);
            feedbackTimer = null;
        }

        if (feedbackHideTimer) {
            window.clearTimeout(feedbackHideTimer);
            feedbackHideTimer = null;
        }
    }

    function dismissFeedback() {
        clearFeedbackTimers();

        $firewallFeedback.removeClass('is-visible');
        feedbackHideTimer = window.setTimeout(function () {
            $firewallFeedback.hide().empty();
            feedbackHideTimer = null;
        }, 180);
    }

    function getFeedbackConfig(type) {
        switch (type) {
            case 'success':
                return {
                    label: i18n.firewall_toast_success || 'Saved',
                    duration: 3200
                };
            case 'warning':
                return {
                    label: i18n.firewall_toast_warning || 'Review',
                    duration: 5200
                };
            case 'error':
                return {
                    label: i18n.firewall_toast_error || 'Error',
                    duration: 6200
                };
            default:
                return {
                    label: i18n.firewall_toast_info || 'Working',
                    duration: 0
                };
        }
    }

    function setFeedback(type, message) {
        if (!message) {
            dismissFeedback();
            return;
        }

        const normalizedType = (type === 'success' || type === 'error' || type === 'warning') ? type : 'info';
        const config = getFeedbackConfig(normalizedType);
        const liveMode = normalizedType === 'error' ? 'assertive' : 'polite';

        clearFeedbackTimers();

        $firewallFeedback
            .html(`
                <div class="vulntitan-firewall-toast is-${normalizedType}" role="status" aria-live="${liveMode}">
                    <span class="vulntitan-firewall-toast-badge">${escapeHtml(config.label)}</span>
                    <div class="vulntitan-firewall-toast-message">${escapeHtml(message)}</div>
                    <button type="button" class="vulntitan-firewall-toast-close" data-firewall-toast-close aria-label="${escapeHtml(i18n.firewall_toast_close || 'Dismiss notification')}">x</button>
                </div>
            `)
            .show();

        window.requestAnimationFrame(function () {
            $firewallFeedback.addClass('is-visible');
        });

        if (config.duration > 0) {
            feedbackTimer = window.setTimeout(function () {
                dismissFeedback();
            }, config.duration);
        }
    }

    function isBlockedRow(row) {
        if (!row) return false;
        const type = String(row.event_type || '').toLowerCase();
        return isTruthy(row.blocked) || row.event_action === 'block' || [
            'request_blocked', 'login_blocked', 'login_lockout', 'comment_spam_blocked', 'comment_rate_limited'
        ].includes(type);
    }

    function isFormBlockedRow(row) {
        if (!row || !isBlockedRow(row)) return false;
        return ['contact_form_7', 'fluent_forms'].includes(String(row.event_source || '').toLowerCase())
            || ['contact_form_spam', 'form_spam'].includes(String(row.rule_group || '').toLowerCase());
    }

    function getBlockType(row) {
        if (!isBlockedRow(row)) return '';
        const type = String(row.event_type || '').toLowerCase();
        const group = String(row.rule_group || '').toLowerCase();
        const rule = String(row.rule_id || '').toLowerCase();
        if (group === 'waf_sqli' || rule.startsWith('sqli_')) return 'sql';
        if (group === 'waf_command_injection' || rule.startsWith('cmd_')) return 'command';
        if (rule === 'path_traversal') return 'traversal';
        if (rule === 'sensitive_file_probe') return 'sensitive_files';
        if (group === 'two_factor' || rule === 'totp_rate_limited') return 'two_factor';
        if (group === 'login_access') return 'login_access';
        if (group === 'xmlrpc_policy' || rule.startsWith('xmlrpc_')) return rule === 'xmlrpc_rate_limit' ? 'xmlrpc_rate_limit' : 'xmlrpc_policy';
        if (isFormBlockedRow(row)) return 'forms';
        if (type === 'comment_rate_limited') return 'comment_rate_limit';
        if (group === 'comment_spam' || type === 'comment_spam_blocked') return 'comment_spam';
        if (type === 'login_lockout' || type === 'login_blocked') return 'login_lockout';
        if (group === 'waf' || group.startsWith('waf_')) return 'other_waf';
        return 'other';
    }

    function isWafBlockedRow(row) {
        return ['sql', 'command', 'traversal', 'sensitive_files', 'other_waf'].includes(getBlockType(row));
    }

    function getRowRuleIds(row) {
        const matched = row.details && Array.isArray(row.details.matched_rule_ids) ? row.details.matched_rule_ids : [];
        return [...new Set([row.rule_id, ...matched].filter(id => typeof id === 'string' && id.trim()).map(id => id.trim().toLowerCase()))];
    }

    function getEventLabel(logOrEventType) {
        if (typeof logOrEventType === 'object' && isFormBlockedRow(logOrEventType)) {
            return i18n.firewall_event_form_blocked || 'Form blocked';
        }

        const eventType = typeof logOrEventType === 'object'
            ? String(logOrEventType.event_type || '').toLowerCase()
            : String(logOrEventType || '').toLowerCase();

        switch (eventType) {
            case 'login_failed':
                return i18n.firewall_event_login_failed || 'Login failed';
            case 'login_blocked':
                return i18n.firewall_event_login_blocked || 'Login blocked';
            case 'login_lockout':
                return i18n.firewall_event_login_lockout || 'IP lockout';
            case 'ip_unblocked':
                return ipText('event_unblocked', 'IP unblocked');
            case 'ip_whitelisted':
                return ipText('event_whitelisted', 'IP whitelisted');
            case 'ip_whitelist_removed':
                return ipText('event_whitelist_removed', 'IP whitelist removed');
            case 'login_recovered':
                return i18n.firewall_event_login_recovered || 'Login recovered';
            case 'request_blocked':
                return i18n.firewall_event_request_blocked || 'Request blocked';
            case 'comment_spam_blocked':
                return i18n.firewall_event_comment_spam_blocked || 'Comment spam blocked';
            case 'comment_spam_held':
                return i18n.firewall_event_comment_spam_held || 'Comment held for review';
            case 'comment_pending_review':
                return i18n.firewall_event_comment_pending_review || 'Comment entered pending review';
            case 'comment_rate_limited':
                return i18n.firewall_event_comment_rate_limited || 'Comment rate limited';
            default:
                return i18n.firewall_event_unknown || 'Unknown event';
        }
    }

    function getEventBadgeClass(eventType) {
        switch (String(eventType || '').toLowerCase()) {
            case 'request_blocked':
            case 'login_blocked':
            case 'login_lockout':
            case 'comment_spam_blocked':
            case 'comment_rate_limited':
                return 'is-danger';
            case 'comment_spam_held':
            case 'comment_pending_review':
            case 'login_failed':
                return 'is-warning';
            case 'ip_unblocked':
            case 'ip_whitelisted':
            case 'login_recovered':
                return 'is-success';
            default:
                return 'is-info';
        }
    }

    function isTruthy(value) {
        return value === true || value === 1 || value === '1';
    }

    function buildRequestLine(row) {
        const method = String(row.request_method || '').trim();
        const target = String(row.request_uri || row.request_path || '/').trim() || '/';
        return `${method} ${target}`.trim();
    }

    function formatLocalTime(date) {
        if (!(date instanceof Date) || Number.isNaN(date.getTime())) {
            return '';
        }

        try {
            return date.toLocaleTimeString([], {
                hour: '2-digit',
                minute: '2-digit',
                second: '2-digit'
            });
        } catch (error) {
            return date.toTimeString().slice(0, 8);
        }
    }

    function isEmptyStructuredValue(value) {
        if (value == null || value === '') {
            return true;
        }

        if (Array.isArray(value)) {
            return value.length === 0;
        }

        if (typeof value === 'object') {
            return Object.keys(value).length === 0;
        }

        return false;
    }

    function formatValue(value, emptyFallback) {
        if (value == null || value === '') {
            return emptyFallback || (i18n.firewall_feed_none || 'n/a');
        }

        if (typeof value === 'boolean') {
            return value ? (i18n.firewall_feed_yes || 'Yes') : (i18n.firewall_feed_no || 'No');
        }

        if (Array.isArray(value)) {
            return value.length ? value.join(', ') : (emptyFallback || (i18n.firewall_feed_none || 'n/a'));
        }

        if (typeof value === 'object') {
            try {
                return JSON.stringify(value);
            } catch (error) {
                return emptyFallback || (i18n.firewall_feed_none || 'n/a');
            }
        }

        return String(value);
    }

    function formatFlag(value) {
        return isTruthy(value) ? (i18n.firewall_feed_yes || 'Yes') : (i18n.firewall_feed_no || 'No');
    }

    function updateFeedChrome() {
        let statusClass = 'is-live';
        let statusLabel = i18n.firewall_feed_live || 'Live';
        let metaText = i18n.firewall_feed_meta_live || 'Auto-refresh every 5 seconds';

        if (state.feedPaused) {
            statusClass = 'is-paused';
            statusLabel = i18n.firewall_feed_paused || 'Paused';
            metaText = i18n.firewall_feed_meta_paused || 'Live updates are paused';
        } else if (state.requestInFlight) {
            statusClass = 'is-updating';
            statusLabel = i18n.firewall_feed_updating || 'Updating';
        } else if (state.lastRefreshFailed) {
            statusClass = 'is-warning';
            metaText = i18n.firewall_feed_meta_failed || 'Refresh failed. Showing last successful snapshot.';
        } else if (state.lastUpdatedAt instanceof Date) {
            metaText = `${i18n.firewall_feed_updated_prefix || 'Updated'} ${formatLocalTime(state.lastUpdatedAt)} · ${i18n.firewall_feed_meta_live || 'Auto-refresh every 5 seconds'}`;
        }

        $firewallFeedStatus
            .removeClass('is-live is-paused is-updating is-warning')
            .addClass(statusClass)
            .text(statusLabel);

        $firewallFeedMeta.text(metaText);
        $firewallFeedToggle.text(state.feedPaused ? (i18n.firewall_feed_resume || 'Resume') : (i18n.firewall_feed_pause || 'Pause'));
    }

    function renderOverview(summary, muLoader) {
        const data = summary || {};
        const mu = muLoader || {};
        const muInstalled = !!mu.installed;
        const muStatusLabel = muInstalled
            ? (i18n.firewall_mu_active || 'MU loader active')
            : (i18n.firewall_mu_inactive || 'MU loader inactive');
        const runtimePathHtml = mu.path
            ? `<code class="vulntitan-firewall-runtime-path">${escapeHtml(mu.path)}</code>`
            : '';
        const runtimeErrorHtml = mu.error
            ? `<div class="vulntitan-firewall-runtime-error">${escapeHtml(mu.error)}</div>`
            : '';

        $firewallOverview.html(`
            <div class="vulntitan-firewall-overview-grid">
                <article class="vulntitan-firewall-stat-card is-info">
                    <span class="vulntitan-firewall-stat-label">${escapeHtml(i18n.firewall_overview_total || 'Events (24h)')}</span>
                    <strong class="vulntitan-firewall-stat-value">${Number(data.total || 0)}</strong>
                </article>
                <article class="vulntitan-firewall-stat-card is-danger">
                    <span class="vulntitan-firewall-stat-label">${escapeHtml(i18n.firewall_overview_blocked || 'Blocked (24h)')}</span>
                    <strong class="vulntitan-firewall-stat-value">${Number(data.blocked || 0)}</strong>
                </article>
                <article class="vulntitan-firewall-stat-card is-accent">
                    <span class="vulntitan-firewall-stat-label">${escapeHtml(i18n.firewall_overview_forms_blocked || 'Forms Blocked (24h)')}</span>
                    <strong class="vulntitan-firewall-stat-value">${Number(data.forms_blocked || 0)}</strong>
                </article>
                <article class="vulntitan-firewall-stat-card is-warning">
                    <span class="vulntitan-firewall-stat-label">${escapeHtml(i18n.firewall_overview_login_failed || 'Login Failed (24h)')}</span>
                    <strong class="vulntitan-firewall-stat-value">${Number(data.login_failed || 0)}</strong>
                </article>
                <article class="vulntitan-firewall-stat-card is-accent">
                    <span class="vulntitan-firewall-stat-label">${escapeHtml(i18n.firewall_overview_lockouts || 'Lockouts (24h)')}</span>
                    <strong class="vulntitan-firewall-stat-value">${Number(data.lockouts || 0)}</strong>
                </article>
                <article class="vulntitan-firewall-stat-card is-danger">
                    <span class="vulntitan-firewall-stat-label">${escapeHtml(i18n.firewall_overview_spam_blocked || 'Spam Blocked (24h)')}</span>
                    <strong class="vulntitan-firewall-stat-value">${Number(data.spam_blocked || 0)}</strong>
                </article>
                <article class="vulntitan-firewall-stat-card is-warning">
                    <span class="vulntitan-firewall-stat-label">${escapeHtml(i18n.firewall_overview_spam_held || 'Spam Held (24h)')}</span>
                    <strong class="vulntitan-firewall-stat-value">${Number(data.spam_held || 0)}</strong>
                </article>
            </div>
            <div class="vulntitan-firewall-runtime ${muInstalled ? 'is-active' : 'is-inactive'}">
                <span class="vulntitan-firewall-runtime-dot" aria-hidden="true"></span>
                <span class="vulntitan-firewall-runtime-label">${escapeHtml(muStatusLabel)}</span>
                ${runtimePathHtml}
            </div>
            ${runtimeErrorHtml}
        `);
    }

    function renderLoginAccess(loginAccess) {
        const data = loginAccess || {};
        const customUrl = String(data.url || '').trim();

        if (!customUrl) {
            $firewallCustomLoginUrl.text(
                i18n.firewall_custom_login_disabled || 'Custom login URL is disabled. Leave the slug blank to keep the default WordPress login endpoints.'
            );
            return;
        }

        $firewallCustomLoginUrl.text(customUrl);
    }

    function getLocationTabId() {
        const hash = window.location.hash ? String(window.location.hash).replace('#', '') : '';
        const rawTab = hash.replace(/^tab-/, '').trim();
        const aliases = { access: 'network', lockouts: 'login' };
        const normalized = aliases[rawTab] || rawTab;
        if (!normalized) {
            return '';
        }

        return $firewallTabs.filter(`[data-firewall-tab="${normalized}"]`).length ? normalized : '';
    }

    function updateTabHash(tabId) {
        const normalizedTab = String(tabId || '').trim();
        if (!normalizedTab) {
            return;
        }

        const newHash = `#${normalizedTab}`;
        if (window.location.hash === newHash) {
            return;
        }

        if (window.history && window.history.replaceState) {
            window.history.replaceState(null, document.title, newHash);
        } else {
            window.location.hash = normalizedTab;
        }
    }

    function activateTab(tabId) {
        const normalizedTab = String(tabId || '').trim();
        if (!normalizedTab) {
            return;
        }

        activeSettingsTab = normalizedTab;
        $firewallTabs.each(function () {
            const $tab = $(this);
            const isActive = String($tab.data('firewallTab')) === normalizedTab;

            $tab
                .toggleClass('is-active', isActive)
                .attr('aria-selected', isActive ? 'true' : 'false')
                .attr('tabindex', isActive ? '0' : '-1');
        });

        $firewallTabPanels.each(function () {
            const $panel = $(this);
            const isActive = String($panel.data('firewallTabPanel')) === normalizedTab;

            $panel
                .toggleClass('is-active', isActive)
                .prop('hidden', !isActive);
        });

        if (normalizedTab === 'waf') {
            maybeLoadLearningSuggestions(false);
        }
    }

    function refreshIdentityControlState() {
        const isTwoFactorEnabled = $firewallTwoFactorEnabled.is(':checked');
        const captchaProvider = String($firewallCaptchaProvider.val() || 'none');
        const hasCaptchaProvider = captchaProvider !== 'none';
        const isXmlrpcRateLimit = String($firewallXmlrpcPolicy.val() || 'allow') === 'rate_limit';

        $firewallTwoFactorRoles.prop('disabled', state.hardBusy || !isTwoFactorEnabled);
        $firewallTrustedDeviceDays.prop('disabled', state.hardBusy || !isTwoFactorEnabled);
        $firewallCaptchaSiteKey.prop('disabled', state.hardBusy || !hasCaptchaProvider);
        $firewallCaptchaSecretKey.prop('disabled', state.hardBusy || !hasCaptchaProvider);
        $firewallCaptchaLoginEnabled.prop('disabled', state.hardBusy || !hasCaptchaProvider);
        $firewallCaptchaRegisterEnabled.prop('disabled', state.hardBusy || !hasCaptchaProvider);
        $firewallCaptchaWooCommerceLoginEnabled.prop('disabled', state.hardBusy || !hasCaptchaProvider || !isInstalledProviderControl($firewallCaptchaWooCommerceLoginEnabled));
        $firewallCaptchaWooCommerceRegisterEnabled.prop('disabled', state.hardBusy || !hasCaptchaProvider || !isInstalledProviderControl($firewallCaptchaWooCommerceRegisterEnabled));
        $firewallCaptchaLostPasswordEnabled.prop('disabled', state.hardBusy || !hasCaptchaProvider);
        $firewallCaptchaCommentEnabled.prop('disabled', state.hardBusy || !hasCaptchaProvider);
        $firewallXmlrpcRateLimitAttempts.prop('disabled', state.hardBusy || !isXmlrpcRateLimit);
        $firewallXmlrpcRateLimitWindowMinutes.prop('disabled', state.hardBusy || !isXmlrpcRateLimit);
    }

    function updateProxyWarnings() {
        const hasForwarded = !!(state.proxyStatus && state.proxyStatus.has_forwarded_headers);
        const hasTrustedConfig = $firewallTrustCloudflare.is(':checked')
            || String($firewallTrustedProxies.val() || '').trim() !== '';

        if ($firewallProxyAlert.length) {
            $firewallProxyAlert.toggle(hasForwarded && !hasTrustedConfig);
        }

        if ($firewallProxyMissing.length) {
            $firewallProxyMissing.toggle(!hasForwarded && hasTrustedConfig);
        }
    }

    function applySettings(settings) {
        const data = settings || {};

        $firewallEnabled.prop('checked', !!Number(data.enabled || 0));
        $firewallLoginProtection.prop('checked', !!Number(data.login_protection_enabled || 0));
        $firewallCustomLoginSlug.val(String(data.custom_login_slug || ''));
        $firewallTwoFactorEnabled.prop('checked', !!Number(data.two_factor_enabled || 0));
        $firewallTwoFactorRoles.val(Array.isArray(data.two_factor_roles) ? data.two_factor_roles : []);
        $firewallTrustedDeviceDays.val(Number(data.trusted_device_days || 30));
        $firewallCaptchaProvider.val(String(data.captcha_provider || 'none'));
        $firewallCaptchaSiteKey.val(String(data.captcha_site_key || ''));
        $firewallCaptchaSecretKey.val(String(data.captcha_secret_key || ''));
        $firewallCaptchaLoginEnabled.prop('checked', !!Number(data.captcha_login_enabled || 0));
        $firewallCaptchaRegisterEnabled.prop('checked', !!Number(data.captcha_register_enabled || 0));
        $firewallCaptchaWooCommerceLoginEnabled.prop('checked', !!Number(data.captcha_woocommerce_login_enabled || 0));
        $firewallCaptchaWooCommerceRegisterEnabled.prop('checked', !!Number(data.captcha_woocommerce_register_enabled || 0));
        $firewallCaptchaLostPasswordEnabled.prop('checked', !!Number(data.captcha_lostpassword_enabled || 0));
        $firewallCaptchaCommentEnabled.prop('checked', !!Number(data.captcha_comment_enabled || 0));
        $firewallXmlrpcPolicy.val(String(data.xmlrpc_policy || 'allow'));
        $firewallXmlrpcAllowlist.val(
            Array.isArray(data.xmlrpc_allowlist_ips) ? data.xmlrpc_allowlist_ips.join('\n') : ''
        );
        $firewallXmlrpcRateLimitAttempts.val(Number(data.xmlrpc_rate_limit_attempts || 20));
        $firewallXmlrpcRateLimitWindowMinutes.val(Number(data.xmlrpc_rate_limit_window_minutes || 10));
        $firewallWeakPasswordBlockingEnabled.prop('checked', !!Number(data.weak_password_blocking_enabled || 0));
        $firewallWafSqliEnabled.prop('checked', !!Number(data.waf_sqli_enabled || 0));
        $firewallWafCommandEnabled.prop('checked', !!Number(data.waf_command_injection_enabled || 0));
        $firewallWafWhitelistPaths.val(
            Array.isArray(data.waf_whitelist_paths) ? data.waf_whitelist_paths.join('\n') : ''
        );
        $firewallLearningEnabled.prop('checked', !!Number(data.learning_mode_enabled || 0));
        $firewallLearningThreshold.val(Number(data.learning_suggestion_threshold || 3));
        $firewallLearningWindow.val(Number(data.learning_suggestion_window_days || 7));
        $firewallTrustCloudflare.prop('checked', !!Number(data.trust_cloudflare || 0));
        $firewallTrustedProxies.val(
            Array.isArray(data.trusted_proxies) ? data.trusted_proxies.join('\n') : ''
        );
        $firewallMaxAttempts.val(Number(data.max_attempts || 5));
        $firewallLockoutMinutes.val(Number(data.lockout_minutes || 15));
        $firewallCommentShieldEnabled.prop('checked', !!Number(data.comment_shield_enabled || 0));
        $firewallFormShieldEnabled.prop('checked', !!Number(data.form_shield_enabled || 0));
        $firewallFormProviderCf7Enabled.prop('checked', !!Number(data.form_provider_cf7_enabled || data.cf7_shield_enabled || 0));
        $firewallFormProviderFluentFormsEnabled.prop('checked', !!Number(data.form_provider_fluentforms_enabled || 0));
        $firewallCommentSuspiciousAction.val(String(data.comment_suspicious_action || 'hold'));
        $firewallSubmissionMinSubmitSeconds.val(Number(data.submission_min_submit_seconds || data.comment_min_submit_seconds || 3));
        $firewallSubmissionMaxLinks.val(Number(data.submission_max_links || data.comment_max_links || 2));
        $firewallSubmissionRateLimitAttempts.val(Number(data.submission_rate_limit_attempts || data.comment_rate_limit_attempts || 3));
        $firewallSubmissionRateLimitWindowMinutes.val(Number(data.submission_rate_limit_window_minutes || data.comment_rate_limit_window_minutes || 10));
        $firewallLogRetention.val(Number(data.log_retention_days || 30));
        $firewallLockoutAllowlist.val(
            Array.isArray(data.lockout_allowlist_ips) ? data.lockout_allowlist_ips.join('\n') : ''
        );
        $firewallWeeklySummaryEmailEnabled.prop('checked', !!Number(data.weekly_summary_email_enabled || 0));
        $firewallWeeklySummaryEmailRecipient.val(String(data.weekly_summary_email_recipient || ''));
        refreshIdentityControlState();
        updateProxyWarnings();
        if ($settingsForm.length) { settingsLoaded = true; savedFingerprint = settingsFingerprint(); updateSettingsStatus(); }
    }

    function matchesFeedCategory(row) {
        const type = String(row.event_type || '').toLowerCase();
        const group = String(row.rule_group || '').toLowerCase();
        switch (state.activeFilter) {
            case 'blocked': return isBlockedRow(row);
            case 'forms': return isFormBlockedRow(row);
            case 'login': return type.startsWith('login_') || ['two_factor', 'login_access'].includes(group);
            case 'spam': return type.startsWith('comment_') || isFormBlockedRow(row);
            case 'waf': return isWafBlockedRow(row);
            case 'sql': return getBlockType(row) === 'sql';
            case 'command': return getBlockType(row) === 'command';
            default: return true;
        }
    }

    function matchesFeedFilter(row) {
        if (!matchesFeedCategory(row)) return false;
        if (state.blockType !== 'all' && getBlockType(row) !== state.blockType) return false;
        if (state.activeRule === 'all') return true;
        if (!isBlockedRow(row)) return false;
        const rules = getRowRuleIds(row);
        return state.activeRule === 'no_rule' ? !rules.length : rules.includes(state.activeRule.replace(/^rule:/, ''));
    }

    function getDetectionRuleOptions() {
        const rules = new Set();
        let withoutRule = false;
        state.allLogs.forEach(function (row) {
            if (!isBlockedRow(row) || !matchesFeedCategory(row) || (state.blockType !== 'all' && getBlockType(row) !== state.blockType)) return;
            const ids = getRowRuleIds(row);
            if (!ids.length) withoutRule = true;
            ids.forEach(id => rules.add(id));
        });
        // Keep a selected rule after it leaves the recent snapshot: show an empty result instead of silently widening the filter.
        if (state.activeRule.startsWith('rule:')) rules.add(state.activeRule.slice(5));
        const options = [...rules].sort().map(id => ({ value: 'rule:' + id, label: id }));
        if (withoutRule || state.activeRule === 'no_rule') options.push({ value: 'no_rule', label: i18n.firewall_filter_no_rule || 'No recorded rule' });
        return options;
    }

    function renderDetectionFilters() {
        if (!$firewallRuleFilter.length) return;
        const html = `<option value="all">${escapeHtml(i18n.firewall_filter_all_rules || 'All detection rules')}</option>`
            + getDetectionRuleOptions().map(option => `<option value="${escapeHtml(option.value)}">${escapeHtml(option.label)}</option>`).join('');
        if ($firewallRuleFilter.html() !== html) $firewallRuleFilter.html(html);
        $firewallRuleFilter.val(state.activeRule);
        $firewallBlockType.val(state.blockType);
        $firewallFilterReset.prop('disabled', state.hardBusy || (state.activeFilter === 'all' && state.blockType === 'all' && state.activeRule === 'all' && !state.searchTerm));
    }

    function selectFirewallView(view, focus) {
        const selectedView = view === 'ip' ? 'ip' : 'logs';
        $firewallViewTabs.each(function () {
            const active = $(this).attr('data-firewall-view') === selectedView;
            $(this).toggleClass('is-active', active).attr('aria-selected', String(active)).attr('tabindex', active ? '0' : '-1');
            if (active && focus) this.focus();
        });
        $firewallViewPanels.each(function () {
            $(this).prop('hidden', $(this).attr('data-firewall-view-panel') !== selectedView);
        });
    }

    function selectFeedCategory(category) {
        state.activeFilter = category;
        state.blockType = 'all';
        state.activeRule = 'all';
        resetVisibleLogLimit();
    }

    function matchesFeedSearch(row) {
        if (!state.searchTerm) {
            return true;
        }

        const haystack = [
            row.ip_address,
            row.username,
            row.request_uri,
            row.request_path,
            row.request_host,
            row.reason,
            row.rule_id,
            row.rule_group,
            row.matched_pattern
        ].join(' ').toLowerCase();

        return haystack.indexOf(state.searchTerm) !== -1;
    }

    function getVisibleLogs() {
        return state.allLogs.filter(function (row) {
            return matchesFeedFilter(row) && matchesFeedSearch(row);
        });
    }

    function resetVisibleLogLimit() {
        state.visibleLogLimit = LOG_PAGE_SIZE;
    }

    function buildFeedSummary(visibleCount, totalCount) {
        if (!totalCount) {
            return '';
        }

        return `${i18n.firewall_feed_showing_prefix || 'Showing'} ${visibleCount} ${i18n.firewall_feed_of || 'of'} ${totalCount} ${i18n.firewall_feed_events || 'events'}`;
    }

    function buildDetailSection(title, contentHtml) {
        if (!contentHtml) {
            return '';
        }

        return `
            <section class="vulntitan-firewall-detail-section">
                <h4 class="vulntitan-firewall-detail-section-title">${escapeHtml(title)}</h4>
                ${contentHtml}
            </section>
        `;
    }

    function buildKeyValueGrid(items) {
        const rows = items.filter(function (item) {
            return item && item.value != null && item.value !== '';
        });

        if (!rows.length) {
            return '';
        }

        return `
            <dl class="vulntitan-firewall-detail-grid">
                ${rows.map(function (item) {
                    return `
                        <div class="vulntitan-firewall-detail-cell">
                            <dt>${escapeHtml(item.label)}</dt>
                            <dd>${escapeHtml(item.value)}</dd>
                        </div>
                    `;
                }).join('')}
            </dl>
        `;
    }

    function buildStructuredBlock(value) {
        if (isEmptyStructuredValue(value)) {
            return '';
        }

        let serialized = '';

        try {
            serialized = JSON.stringify(value, null, 2);
        } catch (error) {
            serialized = String(value);
        }

        if (!serialized) {
            return '';
        }

        return `<pre class="vulntitan-firewall-detail-pre">${escapeHtml(serialized)}</pre>`;
    }

    function ipText(key, fallback) {
        return i18n['firewall_ip_' + key] || fallback;
    }

    function ipScopeLabel(scope, userId) {
        return scope === 'two_factor' ? ipText('two_factor', 'Two-factor lockout') + ' · ' + ipText('user', 'User') + ' #' + Number(userId || 0)
            : scope === 'xmlrpc' ? ipText('xmlrpc', 'XML-RPC policy') : ipText('login', 'Login lockouts');
    }

    function ipDate(value) {
        const date = new Date(value);
        return value && !Number.isNaN(date.getTime()) ? date.toLocaleString() : '';
    }

    function ipButton(action, ip, scope, userId, label) {
        return `<button type="button" class="vulntitan-fw-btn vulntitan-fw-btn-secondary" data-ip-action="${escapeHtml(action)}" data-ip="${escapeHtml(ip)}" data-scope="${escapeHtml(scope)}" data-user-id="${Number(userId || 0)}" ${state.ipActionInFlight ? 'disabled' : ''}>${escapeHtml(label)}</button>`;
    }

    function buildLockoutActions(log) {
        const current = log && log.ip_state;
        if (!current || !current.valid) return '';
        const ip = String(log.ip_address);
        const twoFactor = log.rule_group === 'two_factor' || (log.details && log.details.scope === 'two_factor');
        const locked = twoFactor ? current.two_factor_locked : current.login_locked;
        const scope = twoFactor ? 'two_factor' : 'login';
        const until = twoFactor ? current.two_factor_until_local : current.login_until_local;
        const status = locked
            ? (scope === 'login' && !current.login_enforced ? ipText('paused', 'Stored lockout; login protection is paused or whitelisted') : ipText('locked', 'Currently blocked'))
            : ipText('unlocked', 'No active lockout');
        const whitelist = current.login_whitelisted ? ipText('whitelisted', 'Whitelisted for login lockouts') : '';
        const buttons = (locked ? ipButton('unblock', ip, scope, log.user_id, twoFactor ? ipText('clear_2fa', 'Clear 2FA lockout') : (i18n.firewall_lockout_unblock || 'Unblock IP')) : '')
            + (!twoFactor && !current.login_whitelisted ? ipButton('allowlist', ip, 'login', 0, ipText('whitelist_login', 'Whitelist for login')) : '');
        return buildDetailSection(ipText('current', 'Current IP status'), `
            <div class="vt-ip-current ${locked ? 'is-locked' : 'is-clear'}" role="status">
                <strong>${escapeHtml(ipScopeLabel(scope, log.user_id))}: ${escapeHtml(status)}</strong>
                ${until ? `<span>${escapeHtml(ipText('expires', 'Expires'))}: ${escapeHtml(until)}</span>` : ''}
                ${whitelist ? `<span>${escapeHtml(whitelist)}</span>` : ''}
                ${current.xmlrpc_whitelisted ? `<span>${escapeHtml(ipText('xmlrpc_whitelisted', 'Whitelisted for XML-RPC policy'))}</span>` : ''}
            </div>
            <p class="vt-ip-description">${escapeHtml(ipText('event_history', 'The event records a past request. Whitelisting for login does not bypass WAF rules, spam checks, or two-factor verification.'))}</p>
            <div class="vulntitan-firewall-detail-actions">${buttons}</div>`);
    }

    function renderIpManagement() {
        const data = state.ipManagement;
        const $list = $('#vt-ip-list');
        if (!$list.length || !data) return;
        const activeIpButton = $list.has(document.activeElement).length ? document.activeElement : null;
        const descriptions = {
            blocked: ipText('blocked_help', 'Active login and two-factor lockouts, including their reason and expiry. A blocked WAF request does not create a lasting IP ban.'),
            whitelisted: ipText('whitelist_help', 'Each whitelist applies only to its named protection. Login whitelisting clears login lockouts; WAF, spam checks and two-factor verification stay active.'),
            resolved: ipText('resolved_help', 'The latest 50 resolved lockouts within your log retention period. An IP can be blocked again after it is unblocked.')
        };
        $('#vt-ip-description').text(descriptions[state.ipSection] + ' ' + ipText('timezone', 'Site timezone') + ': ' + (data.timezone || 'UTC') + '.');
        $firewallRoot.find('[data-ip-section]').each(function () {
            const selected = $(this).attr('data-ip-section') === state.ipSection;
            $(this).toggleClass('is-active', selected).attr('aria-pressed', String(selected));
        });
        ['blocked', 'whitelisted', 'resolved'].forEach(function (key) {
            $firewallRoot.find('[data-ip-count="' + key + '"]').text((data[key] || []).length);
        });
        const rows = (data[state.ipSection] || []).filter(function (row) {
            return [row.ip_address, row.reason, ipScopeLabel(row.scope, row.user_id)].join(' ').toLowerCase().includes(state.ipSearch);
        });
        const html = rows.slice(0, state.ipLimit).map(function (row) {
            const ip = String(row.ip_address || '');
            let detail = '', actions = '';
            if (state.ipSection === 'blocked') {
                detail = `<strong>${escapeHtml(row.reason)}</strong><span>${escapeHtml(ipText('expires', 'Expires'))}: ${escapeHtml(row.until_local || ipDate(row.until))}</span>`;
                if (!row.enforced) detail += `<span>${escapeHtml(ipText('paused', 'Stored lockout; login protection is paused or whitelisted'))}</span>`;
                actions = ipButton('unblock', ip, row.scope, row.user_id, row.scope === 'two_factor' ? ipText('clear_2fa', 'Clear 2FA lockout') : (i18n.firewall_lockout_unblock || 'Unblock IP'));
                const already = (data.whitelisted || []).some(item => item.ip_address === ip && item.scope === 'login');
                if (row.scope === 'login' && !already) actions += ipButton('allowlist', ip, 'login', 0, ipText('whitelist_login', 'Whitelist for login'));
            } else if (state.ipSection === 'whitelisted') {
                detail = `<span>${escapeHtml(ipText('whitelist_active', 'Whitelist active'))}</span>`;
                actions = ipButton('remove_allowlist', ip, row.scope, 0, ipText('remove', 'Remove from whitelist'));
            } else {
                const labels = { unblocked: ipText('unblocked', 'Unblocked by administrator'), whitelisted: ipText('whitelisted', 'Whitelisted for login lockouts'), expired: ipText('expired', 'Lockout expired'), login_success: ipText('recovered', 'Cleared after successful login'), cleared: ipText('cleared', 'Lockout cleared') };
                detail = `<strong>${escapeHtml(labels[row.resolution] || labels.cleared)}</strong><span>${escapeHtml(row.resolved_local || ipDate(row.resolved))}</span><span>${escapeHtml(row.reason)}</span>`;
            }
            return `<article class="vt-ip-row"><div class="vt-ip-identity"><code>${escapeHtml(ip)}</code><span>${escapeHtml(ipScopeLabel(row.scope, row.user_id))}</span></div><div class="vt-ip-info">${detail}</div><div class="vt-ip-actions">${actions}</div></article>`;
        }).join('');
        $list.html(html || `<p class="vt-ip-empty">${escapeHtml(state.ipSearch ? ipText('no_match', 'No matching IP addresses.') : ipText('empty_' + state.ipSection, 'No entries in this section.'))}</p>`);
        if (!data.available) $list.prepend(`<p class="vt-ip-alert" role="alert">${escapeHtml(ipText('unavailable', 'The lockout registry is unavailable. Refresh to retry.'))}</p>`);
        if (activeIpButton && activeIpButton.hasAttribute('data-ip-action')) {
            const replacement = $list.find('[data-ip-action]').filter(function () {
                return ['data-ip-action', 'data-ip', 'data-scope', 'data-user-id'].every(attribute => this.getAttribute(attribute) === activeIpButton.getAttribute(attribute));
            }).get(0) || $firewallRoot.find('[data-ip-section].is-active').get(0);
            if (replacement) replacement.focus({ preventScroll: true });
        }
        $('#vt-ip-more').prop('hidden', rows.length <= state.ipLimit);
        $('#vt-ip-whitelist-form').prop('hidden', state.ipSection !== 'whitelisted').find('button').prop('disabled', state.ipActionInFlight);
        $('#vt-ip-path-list').html((data.path_exceptions || []).map(path => `<code>${escapeHtml(path)}</code>`).join('') || `<p>${escapeHtml(ipText('no_paths', 'No WAF path exceptions configured.'))}</p>`);
    }

    function renderLogDetail(log) {
        if (!log) {
            $firewallLogDetail.prop('hidden', true).removeAttr('aria-labelledby').empty().insertBefore($firewallLogsList);
            return;
        }

        const detailHtml = `
            <div class="vulntitan-firewall-detail-card">
                <div class="vulntitan-firewall-detail-head">
                    <div class="vulntitan-firewall-detail-head-copy">
                        <span class="vulntitan-firewall-log-badge ${escapeHtml(getEventBadgeClass(log.event_type || ''))}">
                            ${escapeHtml(getEventLabel(log))}
                        </span>
                        <time class="vulntitan-firewall-log-time">${escapeHtml(log.created_at_local || log.created_at || '')}</time>
                    </div>
                    <button type="button" class="vulntitan-fw-btn vulntitan-fw-btn-secondary vulntitan-firewall-detail-close" data-firewall-detail-close>
                        ${escapeHtml(i18n.firewall_feed_close_details || 'Close details')}
                    </button>
                </div>
                <div class="vulntitan-firewall-detail-request">${escapeHtml(buildRequestLine(log))}</div>
                ${buildDetailSection(
                    i18n.firewall_feed_request || 'Request',
                    buildKeyValueGrid([
                        { label: 'Host', value: formatValue(log.request_host, '') },
                        { label: 'Path', value: formatValue(log.request_path, '') },
                        { label: 'Scheme', value: formatValue(log.request_scheme, '') },
                        { label: 'Request ID', value: formatValue(log.request_id, '') },
                        { label: 'Response', value: Number(log.response_code || 0) > 0 ? String(log.response_code) : '' },
                        { label: 'Referer', value: formatValue(log.referer, '') },
                        { label: 'User-Agent', value: formatValue(log.user_agent, '') }
                    ])
                )}
                ${buildDetailSection(
                    i18n.firewall_feed_actor || 'Actor',
                    buildKeyValueGrid([
                        { label: 'IP', value: formatValue(log.ip_address, '') },
                        { label: 'Forwarded For', value: formatValue(log.forwarded_for, '') },
                        { label: 'Country', value: formatValue(log.country_code, '') },
                        { label: 'User', value: formatValue(log.username, '') },
                        { label: 'User ID', value: Number(log.user_id || 0) > 0 ? String(log.user_id) : '' },
                        { label: 'Session', value: formatValue(log.session_id, '') },
                        { label: 'Source', value: formatValue(log.event_source, '') }
                    ])
                )}
                ${buildDetailSection(
                    i18n.firewall_feed_detection || 'Detection',
                    buildKeyValueGrid([
                        { label: 'Action', value: formatValue(log.event_action, '') },
                        { label: 'Severity', value: Number(log.severity || 0) > 0 ? String(log.severity) : '' },
                        { label: 'Rule ID', value: formatValue(log.rule_id, '') },
                        { label: 'Rule Group', value: formatValue(log.rule_group, '') },
                        { label: 'Pattern', value: formatValue(log.matched_pattern, '') },
                        { label: ipText('event_blocked', 'Blocked at event time'), value: formatFlag(log.blocked) }
                    ])
                )}
                ${buildDetailSection(
                    i18n.firewall_feed_flags || 'Flags',
                    buildKeyValueGrid([
                        { label: 'Authenticated', value: formatFlag(log.is_authenticated) },
                        { label: 'AJAX', value: formatFlag(log.is_ajax) },
                        { label: 'REST', value: formatFlag(log.is_rest) },
                        { label: 'XML-RPC', value: formatFlag(log.is_xmlrpc) },
                        { label: 'WP Login', value: formatFlag(log.is_wp_login) }
                    ])
                )}
                ${buildDetailSection(
                    i18n.firewall_feed_reason || 'Reason',
                    log.reason ? `<div class="vulntitan-firewall-detail-copy">${escapeHtml(log.reason)}</div>` : ''
                )}
                ${buildLockoutActions(log)}
                ${buildDetailSection(i18n.firewall_feed_details || 'Details', buildStructuredBlock(log.details))}
                ${buildDetailSection(i18n.firewall_feed_context || 'Context', buildStructuredBlock(log.context))}
            </div>
        `;

        const $toggle = getLogToggle(String(log.id || ''));
        $firewallLogDetail.html(detailHtml)
            .attr('aria-labelledby', $toggle.attr('id'))
            .prop('hidden', false)
            .insertAfter($toggle);
    }

    function getLogToggle(id) {
        return $firewallLogsList.find('[data-firewall-log-id]').filter(function () {
            return String($(this).attr('data-firewall-log-id')) === id;
        });
    }

    function focusLogToggle(id) {
        const button = getLogToggle(id).get(0);
        if (button) {
            button.focus({ preventScroll: true });
        }
    }

    function renderFeed() {
        renderDetectionFilters();
        const activeElement = document.activeElement;
        const focusedLogId = $firewallLogsList.find('[data-firewall-log-id]').filter(activeElement).attr('data-firewall-log-id');
        const focusedDetailAction = $firewallLogDetail.has(activeElement).length
            ? ['data-firewall-detail-close', 'data-ip-action'].find(function (attribute) {
                return activeElement.hasAttribute(attribute);
            })
            : null;
        // Keep the shared detail panel and its delegated actions when refreshing the list.
        $firewallLogDetail.detach();
        const filteredLogs = getVisibleLogs();
        const totalLogs = state.allLogs.length;
        const filteredTotal = filteredLogs.length;
        const visibleLimit = Math.max(state.visibleLogLimit || LOG_PAGE_SIZE, LOG_PAGE_SIZE);
        const visibleLogs = filteredLogs.slice(0, visibleLimit);
        const selectedVisible = visibleLogs.some(function (row) {
            return String(row.id || '') === state.selectedLogId;
        });

        if (!selectedVisible) {
            state.selectedLogId = '';
        }

        $firewallFeedFilters.each(function () {
            const $button = $(this);
            const isActive = String($button.data('firewallFeedFilter')) === state.activeFilter;
            $button.toggleClass('is-active', isActive).attr('aria-pressed', isActive ? 'true' : 'false');
        });

        $firewallFeedSummary.text(buildFeedSummary(visibleLogs.length, filteredTotal));

        if (!visibleLogs.length) {
            $firewallLogsList.empty();
            renderLogDetail(null);
            $firewallLogsEmpty
                .text(totalLogs ? (i18n.firewall_no_filtered_logs || 'No events match the current filters.') : (i18n.firewall_no_logs || 'No firewall events recorded yet.'))
                .show();
            $firewallLoadMore.hide();
            return;
        }

        $firewallLogsEmpty.hide();
        $firewallLogsList.html(visibleLogs.map(function (row) {
            const eventType = String(row.event_type || '');
            const eventClass = getEventBadgeClass(eventType);
            const eventLabel = getEventLabel(row);
            const createdAt = row.created_at_local || row.created_at || '';
            const ipAddress = row.ip_address || '-';
            const username = row.username || '';
            const requestLine = buildRequestLine(row);
            const reason = row.reason || '';
            const source = row.event_source || '';
            const ruleId = row.rule_id || '';
            const isSelected = String(row.id || '') === state.selectedLogId;
            const toggleLabel = isSelected
                ? (i18n.firewall_feed_hide_details || 'Hide details')
                : (i18n.firewall_feed_view_details || 'View details');

            return `
                <button type="button" id="vulntitan-firewall-log-${escapeHtml(String(row.id || ''))}" class="vulntitan-firewall-log-item ${isSelected ? 'is-selected' : ''}" data-firewall-log-id="${escapeHtml(String(row.id || ''))}" aria-expanded="${isSelected ? 'true' : 'false'}" aria-controls="vulntitan-firewall-log-detail">
                    <span class="vulntitan-firewall-log-summary">
                    <span class="vulntitan-firewall-log-head">
                        <span class="vulntitan-firewall-log-badge ${eventClass}">
                            ${escapeHtml(eventLabel)}
                        </span>
                        <time class="vulntitan-firewall-log-time">${escapeHtml(createdAt)}</time>
                    </span>
                    <span class="vulntitan-firewall-log-request">${escapeHtml(requestLine || '/')}</span>
                    <span class="vulntitan-firewall-log-meta">
                        <span class="vulntitan-firewall-log-meta-item">IP: ${escapeHtml(ipAddress)}</span>
                        ${username ? `<span class="vulntitan-firewall-log-meta-item">User: ${escapeHtml(username)}</span>` : ''}
                        ${source ? `<span class="vulntitan-firewall-log-meta-item">Source: ${escapeHtml(source)}</span>` : ''}
                        ${ruleId ? `<span class="vulntitan-firewall-log-meta-item">Rule: ${escapeHtml(ruleId)}</span>` : ''}
                    </span>
                    ${reason ? `<span class="vulntitan-firewall-log-reason">${escapeHtml(reason)}</span>` : ''}
                    </span>
                    <span class="vulntitan-firewall-log-toggle">
                        <span>${escapeHtml(toggleLabel)}</span>
                        <svg class="vulntitan-firewall-log-chevron" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false"><path d="m6 9 6 6 6-6"/></svg>
                    </span>
                </button>
            `;
        }).join(''));

        if (state.selectedLogId) {
            const selectedLog = visibleLogs.find(function (row) {
                return String(row.id || '') === state.selectedLogId;
            }) || null;
            renderLogDetail(selectedLog);
        } else {
            renderLogDetail(null);
        }

        if (focusedLogId) {
            focusLogToggle(focusedLogId);
        } else if (focusedDetailAction) {
            const detailButton = $firewallLogDetail.find('[' + focusedDetailAction + ']').filter(function () {
                return focusedDetailAction !== 'data-ip-action' || this.getAttribute('data-ip-action') === activeElement.getAttribute('data-ip-action');
            }).get(0);
            if (detailButton) {
                detailButton.focus({ preventScroll: true });
            } else {
                focusLogToggle(state.selectedLogId);
            }
        }

        const canLoadMore = filteredTotal > visibleLogs.length;
        if ($firewallLoadMore.length) {
            $firewallLoadMore.toggle(canLoadMore);
            $firewallLoadMore.find('[data-firewall-load-more]').text(i18n.firewall_feed_load_more || 'Load more');
        }
    }

    function syncIpWhitelistFields(settings) {
        if (!$settingsForm.length || !settingsLoaded || !settings || hasUnsavedSettings()) return;
        $firewallLockoutAllowlist.val((settings.lockout_allowlist_ips || []).join('\n'));
        $firewallXmlrpcAllowlist.val((settings.xmlrpc_allowlist_ips || []).join('\n'));
        savedFingerprint = settingsFingerprint();
        updateSettingsStatus();
    }

    function applyPayload(payload, options) {
        const data = payload || {};
        const config = $.extend({
            syncSettings: true
        }, options || {});

        latestMuLoaderStatus = data.mu_loader || latestMuLoaderStatus;
        state.allLogs = Array.isArray(data.logs) ? data.logs : [];
        state.approvals = Array.isArray(data.approvals) ? data.approvals : [];
        state.proxyStatus = data.proxy_status || state.proxyStatus || {};
        state.lastUpdatedAt = new Date();
        state.lastRefreshFailed = false;

        if (config.syncSettings) {
            applySettings(data.settings || {});
            renderLoginAccess(data.login_access || {});
            renderLearningSuggestions();
        }

        if (!config.syncSettings) syncIpWhitelistFields(data.settings);
        state.ipManagement = data.ip_management || state.ipManagement;
        renderIpManagement();
        renderOverview(data.summary || {}, latestMuLoaderStatus || {});
        renderFeed();
        renderApprovals();
        updateFeedChrome();
        updateProxyWarnings();
    }

    function setBusyState(isBusy) {
        state.hardBusy = !!isBusy;

        $firewallRoot.toggleClass('is-busy', !!isBusy);
        $firewallSaveSettings.prop('disabled', !!isBusy);
        $firewallRefresh.prop('disabled', !!isBusy);
        $firewallClearLogs.prop('disabled', !!isBusy);
        $firewallPruneLogs.prop('disabled', !!isBusy);
        $firewallFeedToggle.prop('disabled', !!isBusy);
        $firewallFeedSearch.prop('disabled', !!isBusy);
        $firewallFeedFilters.prop('disabled', !!isBusy);
        $firewallBlockType.prop('disabled', !!isBusy);
        $firewallRuleFilter.prop('disabled', !!isBusy);
        renderDetectionFilters();
        $firewallLoadMore.find('[data-firewall-load-more]').prop('disabled', !!isBusy);
        $firewallTabs.prop('disabled', !!isBusy);
        $firewallEnabled.prop('disabled', !!isBusy);
        $firewallLoginProtection.prop('disabled', !!isBusy);
        $firewallCustomLoginSlug.prop('disabled', !!isBusy);
        $firewallTwoFactorEnabled.prop('disabled', !!isBusy);
        $firewallCaptchaProvider.prop('disabled', !!isBusy);
        $firewallXmlrpcPolicy.prop('disabled', !!isBusy);
        $firewallXmlrpcAllowlist.prop('disabled', !!isBusy);
        $firewallWeakPasswordBlockingEnabled.prop('disabled', !!isBusy);
        $firewallWafSqliEnabled.prop('disabled', !!isBusy);
        $firewallWafCommandEnabled.prop('disabled', !!isBusy);
        $firewallWafWhitelistPaths.prop('disabled', !!isBusy);
        $firewallLearningEnabled.prop('disabled', !!isBusy);
        $firewallLearningThreshold.prop('disabled', !!isBusy);
        $firewallLearningWindow.prop('disabled', !!isBusy);
        $firewallLearningRefresh.prop('disabled', !!isBusy);
        $firewallTrustCloudflare.prop('disabled', !!isBusy);
        $firewallTrustedProxies.prop('disabled', !!isBusy);
        $firewallMaxAttempts.prop('disabled', !!isBusy);
        $firewallLockoutMinutes.prop('disabled', !!isBusy);
        $firewallCommentShieldEnabled.prop('disabled', !!isBusy);
        $firewallFormShieldEnabled.prop('disabled', !!isBusy);
        $firewallFormProviderCf7Enabled.prop('disabled', !!isBusy || !isInstalledProviderControl($firewallFormProviderCf7Enabled));
        $firewallFormProviderFluentFormsEnabled.prop('disabled', !!isBusy || !isInstalledProviderControl($firewallFormProviderFluentFormsEnabled));
        $firewallCommentSuspiciousAction.prop('disabled', !!isBusy);
        $firewallSubmissionMinSubmitSeconds.prop('disabled', !!isBusy);
        $firewallSubmissionMaxLinks.prop('disabled', !!isBusy);
        $firewallSubmissionRateLimitAttempts.prop('disabled', !!isBusy);
        $firewallSubmissionRateLimitWindowMinutes.prop('disabled', !!isBusy);
        $firewallLogRetention.prop('disabled', !!isBusy);
        $firewallLockoutAllowlist.prop('disabled', !!isBusy);
        $firewallWeeklySummaryEmailEnabled.prop('disabled', !!isBusy);
        $firewallWeeklySummaryEmailRecipient.prop('disabled', !!isBusy);
        refreshIdentityControlState();
        updateSettingsStatus();
    }

    function loadFirewallData(options) {
        const config = $.extend({
            showLoadingNotice: false,
            hardBusy: false,
            silentError: false,
            clearFeedbackOnSuccess: false,
            syncSettings: false
        }, options || {});

        if (state.requestInFlight || state.ipActionInFlight) {
            return;
        }
        const ipVersion = state.ipVersion;

        if (config.hardBusy) {
            setBusyState(true);
        }

        state.requestInFlight = true;
        updateFeedChrome();

        if (config.showLoadingNotice) {
            setFeedback('info', i18n.firewall_refreshing || 'Refreshing firewall data...');
        }

        $.post(VulnTitan.ajaxUrl, {
            action: 'vulntitan_firewall_get_data',
            nonce: VulnTitan.nonce
        }, function (response) {
            if (ipVersion !== state.ipVersion) return;
            if (!response || !response.success) {
                state.lastRefreshFailed = true;
                updateFeedChrome();

                if (!config.silentError) {
                    const message = (response && response.data && response.data.message)
                        ? response.data.message
                        : (i18n.firewall_load_failed || 'Failed to load firewall data.');
                    setFeedback('error', message);
                }
                return;
            }

            applyPayload(response.data || {}, {
                syncSettings: config.syncSettings
            });

            if (config.clearFeedbackOnSuccess) {
                setFeedback('', '');
            }
        }).fail(function () {
            if (ipVersion !== state.ipVersion) return;
            state.lastRefreshFailed = true;
            updateFeedChrome();

            if (!config.silentError) {
                setFeedback('error', i18n.firewall_load_failed || 'Failed to load firewall data.');
            }
        }).always(function () {
            state.requestInFlight = false;
            updateFeedChrome();

            if (config.hardBusy) {
                setBusyState(false);
            }
        });
    }

    function renderApprovals() {
        if (!$firewallApprovalsList.length) {
            return;
        }

        const approvals = Array.isArray(state.approvals) ? state.approvals : [];
        const count = approvals.length;

        if ($firewallApprovalsCount.length) {
            $firewallApprovalsCount
                .text(count ? String(count) : '')
                .toggleClass('is-visible', count > 0);
        }

        if (!count) {
            $firewallApprovalsList.empty();
            $firewallApprovalsEmpty.show();
            return;
        }

        $firewallApprovalsEmpty.hide();
        $firewallApprovalsList.html(approvals.map(renderApprovalItem).join(''));
    }

    function renderApprovalItem(row) {
        const logId = String(row.id || '');
        const createdAt = row.created_at_local || row.created_at || '';
        const requestLine = buildRequestLine(row);
        const ruleGroup = row.rule_group || '';
        const ruleId = row.rule_id || '';
        const reason = row.reason || '';
        const username = row.username || '';
        const action = row.approval_action || '';
        const restRoute = row.approval_rest_route || '';
        const pattern = row.approval_pattern || '';
        const actionLabel = action
            ? `${i18n.firewall_approval_action || 'Action'}: ${action}`
            : (restRoute ? `${i18n.firewall_approval_route || 'Route'}: ${restRoute}` : '');
        const canApprove = !!pattern;
        const patternHtml = pattern
            ? `<div class="vulntitan-firewall-approval-pattern"><span>${escapeHtml(i18n.firewall_approval_pattern || 'Whitelist pattern')}:</span> <code>${escapeHtml(pattern)}</code></div>`
            : `<div class="vulntitan-firewall-approval-pattern is-empty">${escapeHtml(i18n.firewall_approval_no_pattern || 'No safe auto-approval pattern available.')}</div>`;

        return `
            <div class="vulntitan-firewall-log-item vulntitan-firewall-approval-card">
                <div class="vulntitan-firewall-log-head">
                    <span class="vulntitan-firewall-log-badge is-danger">
                        ${escapeHtml(i18n.firewall_event_request_blocked || 'Request blocked')}
                    </span>
                    <time class="vulntitan-firewall-log-time">${escapeHtml(createdAt)}</time>
                </div>
                <div class="vulntitan-firewall-log-request">${escapeHtml(requestLine || '/')}</div>
                <div class="vulntitan-firewall-log-meta">
                    ${ruleGroup ? `<span class="vulntitan-firewall-log-meta-item">Group: ${escapeHtml(ruleGroup)}</span>` : ''}
                    ${ruleId ? `<span class="vulntitan-firewall-log-meta-item">Rule: ${escapeHtml(ruleId)}</span>` : ''}
                    ${actionLabel ? `<span class="vulntitan-firewall-log-meta-item">${escapeHtml(actionLabel)}</span>` : ''}
                    ${username ? `<span class="vulntitan-firewall-log-meta-item">User: ${escapeHtml(username)}</span>` : ''}
                </div>
                ${reason ? `<div class="vulntitan-firewall-log-reason">${escapeHtml(reason)}</div>` : ''}
                ${patternHtml}
                <div class="vulntitan-firewall-approval-actions">
                    <button type="button" class="vulntitan-fw-btn vulntitan-fw-btn-primary" data-firewall-approval-allow="${escapeHtml(logId)}" ${canApprove ? '' : 'disabled'}>
                        ${escapeHtml(i18n.firewall_approval_allow || 'Approve')}
                    </button>
                    <button type="button" class="vulntitan-fw-btn vulntitan-fw-btn-secondary" data-firewall-approval-dismiss="${escapeHtml(logId)}">
                        ${escapeHtml(i18n.firewall_approval_dismiss || 'Dismiss')}
                    </button>
                </div>
            </div>
        `;
    }

    function renderLearningSuggestions() {
        if (!$firewallLearningList.length) {
            return;
        }

        const enabled = $firewallLearningEnabled.is(':checked');
        const suggestions = Array.isArray(state.learningSuggestions) ? state.learningSuggestions : [];

        if (!enabled) {
            $firewallLearningList.empty();
            $firewallLearningEmpty
                .text(i18n.firewall_learning_disabled || 'Learning suggestions are disabled.')
                .show();
            return;
        }

        if (!suggestions.length) {
            $firewallLearningList.empty();
            $firewallLearningEmpty
                .text(i18n.firewall_learning_empty || 'No learning suggestions yet.')
                .show();
            return;
        }

        $firewallLearningEmpty.hide();
        $firewallLearningList.html(suggestions.map(renderLearningItem).join(''));
    }

    function renderLearningItem(item) {
        const pattern = String(item.pattern || '');
        const lastSeen = item.last_seen_local || item.last_seen || '';
        const count = Number(item.count || 0);
        const ruleGroup = item.rule_group || '';
        const ruleId = item.rule_id || '';
        const action = item.approval_action || '';
        const restRoute = item.approval_rest_route || '';
        const actionLabel = action
            ? `${i18n.firewall_approval_action || 'Action'}: ${action}`
            : (restRoute ? `${i18n.firewall_approval_route || 'Route'}: ${restRoute}` : '');

        return `
            <div class="vulntitan-firewall-log-item vulntitan-firewall-approval-card">
                <div class="vulntitan-firewall-log-head">
                    <span class="vulntitan-firewall-log-badge is-warning">
                        ${escapeHtml(i18n.firewall_learning_suggestion || 'Learning suggestion')}
                    </span>
                    <time class="vulntitan-firewall-log-time">${escapeHtml(lastSeen)}</time>
                </div>
                <div class="vulntitan-firewall-log-request">${escapeHtml(pattern || '/')}</div>
                <div class="vulntitan-firewall-log-meta">
                    <span class="vulntitan-firewall-log-meta-item">${escapeHtml(i18n.firewall_learning_hits || 'Hits')}: ${count}</span>
                    ${ruleGroup ? `<span class="vulntitan-firewall-log-meta-item">Group: ${escapeHtml(ruleGroup)}</span>` : ''}
                    ${ruleId ? `<span class="vulntitan-firewall-log-meta-item">Rule: ${escapeHtml(ruleId)}</span>` : ''}
                    ${actionLabel ? `<span class="vulntitan-firewall-log-meta-item">${escapeHtml(actionLabel)}</span>` : ''}
                </div>
                <div class="vulntitan-firewall-approval-pattern">
                    <span>${escapeHtml(i18n.firewall_approval_pattern || 'Whitelist pattern')}:</span>
                    <code>${escapeHtml(pattern)}</code>
                </div>
                <div class="vulntitan-firewall-approval-actions">
                    <button type="button" class="vulntitan-fw-btn vulntitan-fw-btn-primary" data-firewall-learning-allow="${escapeHtml(pattern)}">
                        ${escapeHtml(i18n.firewall_learning_allow || 'Allow')}
                    </button>
                    <button type="button" class="vulntitan-fw-btn vulntitan-fw-btn-secondary" data-firewall-learning-dismiss="${escapeHtml(pattern)}">
                        ${escapeHtml(i18n.firewall_learning_dismiss || 'Dismiss')}
                    </button>
                </div>
            </div>
        `;
    }

    function loadLearningSuggestions(options) {
        if (!$firewallLearningList.length) {
            return;
        }

        const config = $.extend({
            silent: false,
            force: false
        }, options || {});

        if (!$firewallLearningEnabled.is(':checked')) {
            state.learningSuggestions = [];
            renderLearningSuggestions();
            return;
        }

        if (state.learningLoading) {
            return;
        }

        if (state.learningLoaded && !config.force) {
            renderLearningSuggestions();
            return;
        }

        state.learningLoading = true;

        if (!config.silent) {
            setFeedback('info', i18n.firewall_learning_loading || 'Loading learning suggestions...');
        }

        $.post(VulnTitan.ajaxUrl, {
            action: 'vulntitan_firewall_get_learning',
            nonce: VulnTitan.nonce
        }, function (response) {
            if (!response || !response.success) {
                const message = (response && response.data && response.data.message)
                    ? response.data.message
                    : (i18n.firewall_learning_failed || 'Failed to load learning suggestions.');
                if (!config.silent) {
                    setFeedback('error', message);
                }
                return;
            }

            const payload = response.data || {};
            state.learningSuggestions = Array.isArray(payload.suggestions) ? payload.suggestions : [];
            state.learningLoaded = true;
            renderLearningSuggestions();

            if (!config.silent) {
                setFeedback('success', i18n.firewall_learning_updated || 'Learning suggestions updated.');
            }
        }).fail(function () {
            if (!config.silent) {
                setFeedback('error', i18n.firewall_learning_failed || 'Failed to load learning suggestions.');
            }
        }).always(function () {
            state.learningLoading = false;
        });
    }

    function maybeLoadLearningSuggestions(force) {
        if (force) {
            loadLearningSuggestions({ force: true, silent: true });
            return;
        }

        if (!state.learningLoaded) {
            loadLearningSuggestions({ silent: true });
        } else {
            renderLearningSuggestions();
        }
    }

    function saveSettings() {
        if ($settingsForm.length && !settingsLoaded) return;
        const invalidField = $settingsForm.find('input, select, textarea').toArray().find(function (field) {
            return !field.disabled && !field.checkValidity();
        });
        if (invalidField) {
            $settingsSearch.val('');
            searchSettings();
            const tabId = $(invalidField).closest('[data-firewall-tab-panel]').data('firewallTabPanel');
            activateTab(tabId);
            updateTabHash(tabId);
            invalidField.reportValidity();
            return;
        }
        if (state.requestInFlight) {
            return;
        }

        const selectedTwoFactorRoles = $firewallTwoFactorRoles.val();
        setBusyState(true);
        state.requestInFlight = true;
        updateFeedChrome();
        setFeedback('info', i18n.firewall_saving || 'Saving settings…');

        $.post(VulnTitan.ajaxUrl, {
            action: 'vulntitan_firewall_save_settings',
            nonce: VulnTitan.nonce,
            enabled: $firewallEnabled.is(':checked') ? 1 : 0,
            login_protection_enabled: $firewallLoginProtection.is(':checked') ? 1 : 0,
            custom_login_slug: String($firewallCustomLoginSlug.val() || ''),
            two_factor_enabled: $firewallTwoFactorEnabled.is(':checked') ? 1 : 0,
            two_factor_roles: Array.isArray(selectedTwoFactorRoles) ? selectedTwoFactorRoles : [],
            trusted_device_days: Number($firewallTrustedDeviceDays.val() || 30),
            captcha_provider: String($firewallCaptchaProvider.val() || 'none'),
            captcha_site_key: String($firewallCaptchaSiteKey.val() || ''),
            captcha_secret_key: String($firewallCaptchaSecretKey.val() || ''),
            captcha_login_enabled: $firewallCaptchaLoginEnabled.is(':checked') ? 1 : 0,
            captcha_register_enabled: $firewallCaptchaRegisterEnabled.is(':checked') ? 1 : 0,
            captcha_woocommerce_login_enabled: $firewallCaptchaWooCommerceLoginEnabled.is(':checked') ? 1 : 0,
            captcha_woocommerce_register_enabled: $firewallCaptchaWooCommerceRegisterEnabled.is(':checked') ? 1 : 0,
            captcha_lostpassword_enabled: $firewallCaptchaLostPasswordEnabled.is(':checked') ? 1 : 0,
            captcha_comment_enabled: $firewallCaptchaCommentEnabled.is(':checked') ? 1 : 0,
            xmlrpc_policy: String($firewallXmlrpcPolicy.val() || 'allow'),
            xmlrpc_allowlist_ips: String($firewallXmlrpcAllowlist.val() || ''),
            xmlrpc_rate_limit_attempts: Number($firewallXmlrpcRateLimitAttempts.val() || 20),
            xmlrpc_rate_limit_window_minutes: Number($firewallXmlrpcRateLimitWindowMinutes.val() || 10),
            weak_password_blocking_enabled: $firewallWeakPasswordBlockingEnabled.is(':checked') ? 1 : 0,
            waf_sqli_enabled: $firewallWafSqliEnabled.is(':checked') ? 1 : 0,
            waf_command_injection_enabled: $firewallWafCommandEnabled.is(':checked') ? 1 : 0,
            waf_whitelist_paths: String($firewallWafWhitelistPaths.val() || ''),
            learning_mode_enabled: $firewallLearningEnabled.is(':checked') ? 1 : 0,
            learning_suggestion_threshold: Number($firewallLearningThreshold.val() || 3),
            learning_suggestion_window_days: Number($firewallLearningWindow.val() || 7),
            trust_cloudflare: $firewallTrustCloudflare.is(':checked') ? 1 : 0,
            trusted_proxies: String($firewallTrustedProxies.val() || ''),
            max_attempts: Number($firewallMaxAttempts.val() || 5),
            lockout_minutes: Number($firewallLockoutMinutes.val() || 15),
            comment_shield_enabled: $firewallCommentShieldEnabled.is(':checked') ? 1 : 0,
            form_shield_enabled: $firewallFormShieldEnabled.is(':checked') ? 1 : 0,
            form_provider_cf7_enabled: $firewallFormProviderCf7Enabled.is(':checked') ? 1 : 0,
            form_provider_fluentforms_enabled: $firewallFormProviderFluentFormsEnabled.is(':checked') ? 1 : 0,
            comment_suspicious_action: String($firewallCommentSuspiciousAction.val() || 'hold'),
            submission_min_submit_seconds: Number($firewallSubmissionMinSubmitSeconds.val() || 3),
            submission_max_links: Number($firewallSubmissionMaxLinks.val() || 2),
            submission_rate_limit_attempts: Number($firewallSubmissionRateLimitAttempts.val() || 3),
            submission_rate_limit_window_minutes: Number($firewallSubmissionRateLimitWindowMinutes.val() || 10),
            log_retention_days: Number($firewallLogRetention.val() || 30),
            lockout_allowlist_ips: String($firewallLockoutAllowlist.val() || ''),
            weekly_summary_email_enabled: $firewallWeeklySummaryEmailEnabled.is(':checked') ? 1 : 0,
            weekly_summary_email_recipient: String($firewallWeeklySummaryEmailRecipient.val() || '')
        }, function (response) {
            if (!response || !response.success) {
                const message = (response && response.data && response.data.message)
                    ? response.data.message
                    : (i18n.firewall_save_failed || 'Failed to save firewall settings.');
                setFeedback('error', message);
                return;
            }

            const payload = response.data || {};
            applyPayload(payload, {
                syncSettings: true
            });

            const activeTab = String($firewallTabs.filter('.is-active').data('firewallTab') || '');
            if (activeTab === 'waf' && $firewallLearningEnabled.is(':checked')) {
                state.learningLoaded = false;
                loadLearningSuggestions({
                    silent: true,
                    force: true
                });
            }

            const muInstall = payload.mu_loader_install || {};
            if (payload.notice) {
                setFeedback('warning', payload.notice);
                return;
            }

            if (muInstall.success === false && muInstall.error) {
                setFeedback('warning', muInstall.error);
                return;
            }

            setFeedback('success', i18n.firewall_settings_saved || 'Settings saved.');
        }).fail(function () {
            setFeedback('error', i18n.firewall_save_failed || 'Failed to save firewall settings.');
        }).always(function () {
            state.requestInFlight = false;
            updateFeedChrome();
            setBusyState(false);
        });
    }

    function applyLogCleanupPayload(payload) {
        state.ipManagement = payload.ip_management || state.ipManagement;
        renderIpManagement();
        state.selectedLogId = '';
        state.allLogs = Array.isArray(payload.logs) ? payload.logs : [];
        state.approvals = Array.isArray(payload.approvals) ? payload.approvals : [];
        state.lastUpdatedAt = new Date();
        state.lastRefreshFailed = false;

        renderOverview(payload.summary || {}, latestMuLoaderStatus || {});
        renderFeed();
        renderApprovals();
        updateFeedChrome();
    }

    function pruneLogs() {
        if (state.requestInFlight) {
            return;
        }

        const confirmMessage = i18n.firewall_confirm_prune || 'Delete firewall logs older than the current retention period?';
        if (!window.confirm(confirmMessage)) {
            return;
        }

        setBusyState(true);
        state.requestInFlight = true;
        updateFeedChrome();
        setFeedback('info', i18n.firewall_pruning || 'Deleting expired firewall logs...');

        $.post(VulnTitan.ajaxUrl, {
            action: 'vulntitan_firewall_prune_logs',
            nonce: VulnTitan.nonce,
            retention_days: Number($firewallLogRetention.val() || 30)
        }, function (response) {
            if (!response || !response.success) {
                const message = (response && response.data && response.data.message)
                    ? response.data.message
                    : (i18n.firewall_prune_failed || 'Failed to delete expired firewall logs.');
                setFeedback('error', message);
                return;
            }

            applyLogCleanupPayload(response.data || {});
            setFeedback('success', i18n.firewall_logs_pruned || 'Expired firewall logs deleted.');
        }).fail(function () {
            setFeedback('error', i18n.firewall_prune_failed || 'Failed to delete expired firewall logs.');
        }).always(function () {
            state.requestInFlight = false;
            updateFeedChrome();
            setBusyState(false);
        });
    }

    function clearLogs() {
        if (state.requestInFlight) {
            return;
        }

        const confirmMessage = i18n.firewall_confirm_clear || 'Permanently delete all firewall logs?';
        if (!window.confirm(confirmMessage)) {
            return;
        }

        setBusyState(true);
        state.requestInFlight = true;
        updateFeedChrome();
        setFeedback('info', i18n.firewall_clearing || 'Clearing firewall logs...');

        $.post(VulnTitan.ajaxUrl, {
            action: 'vulntitan_firewall_clear_logs',
            nonce: VulnTitan.nonce
        }, function (response) {
            if (!response || !response.success) {
                const message = (response && response.data && response.data.message)
                    ? response.data.message
                    : (i18n.firewall_clear_failed || 'Failed to clear firewall logs.');
                setFeedback('error', message);
                return;
            }

            applyLogCleanupPayload(response.data || {});
            setFeedback('success', i18n.firewall_logs_cleared || 'Firewall logs cleared.');
        }).fail(function () {
            setFeedback('error', i18n.firewall_clear_failed || 'Failed to clear firewall logs.');
        }).always(function () {
            state.requestInFlight = false;
            updateFeedChrome();
            setBusyState(false);
        });
    }

    function confirmIpAction(message, ip, scope, userId) {
        const dialog = document.getElementById('vt-ip-confirm');
        if (!dialog) return Promise.resolve(false);
        const nativeDialog = typeof dialog.showModal === 'function';
        const backdrop = document.getElementById('vt-ip-confirm-backdrop');
        if (state.ipConfirmationInFlight) return Promise.resolve(false);
        state.ipConfirmationInFlight = true;
        const origin = document.activeElement;
        document.getElementById('vt-ip-confirm-message').textContent = message;
        document.getElementById('vt-ip-confirm-address').textContent = ip;
        document.getElementById('vt-ip-confirm-scope').textContent = ipScopeLabel(scope || 'login', userId);
        const accept = document.getElementById('vt-ip-confirm-accept');
        const cancel = document.getElementById('vt-ip-confirm-cancel');
        return new Promise(function (resolve) {
            const close = function (value) {
                if (nativeDialog) dialog.close(value);
                else {
                    dialog.removeAttribute('open');
                    dialog.classList.remove('is-fallback');
                    backdrop.hidden = true;
                    dialog.returnValue = value;
                    finished();
                }
            };
            const accepted = function () { close('confirm'); };
            const cancelled = function () { close('cancel'); };
            const trapFocus = function (event) {
                if (!nativeDialog && event.key === 'Escape') { event.preventDefault(); cancelled(); return; }
                if (event.key !== 'Tab') return;
                if (event.shiftKey && document.activeElement === cancel) { event.preventDefault(); accept.focus(); }
                else if (!event.shiftKey && document.activeElement === accept) { event.preventDefault(); cancel.focus(); }
            };
            const finished = function () {
                accept.removeEventListener('click', accepted);
                cancel.removeEventListener('click', cancelled);
                dialog.removeEventListener('keydown', trapFocus);
                dialog.removeEventListener('close', finished);
                state.ipConfirmationInFlight = false;
                if (origin && origin.isConnected) origin.focus({ preventScroll: true });
                else {
                    const fallback = $firewallViewTabs.filter('[aria-selected="true"]').get(0) || $firewallRoot.find('[data-ip-section].is-active').get(0);
                    if (fallback) fallback.focus({ preventScroll: true });
                }
                resolve(dialog.returnValue === 'confirm');
            };
            accept.addEventListener('click', accepted);
            cancel.addEventListener('click', cancelled);
            dialog.addEventListener('close', finished, { once: true });
            dialog.addEventListener('keydown', trapFocus);
            dialog.returnValue = '';
            try {
                if (nativeDialog) dialog.showModal();
                else {
                    backdrop.hidden = false;
                    dialog.classList.add('is-fallback');
                    dialog.setAttribute('open', '');
                }
                cancel.focus();
            } catch (error) {
                dialog.removeEventListener('close', finished);
                dialog.returnValue = '';
                finished();
                setFeedback('error', i18n.firewall_action_failed || 'Action failed.');
            }
        });
    }

    async function sendLockoutAction(action, ipAddress, $button, confirmMessage, successMessage, scope, userId) {
        const ip = String(ipAddress || '').trim();
        const actionView = $button.closest('[data-firewall-view-panel]').attr('data-firewall-view-panel') || '';
        if (!ip || state.ipActionInFlight || state.ipConfirmationInFlight || state.hardBusy || guardUnsavedSettings()) return;
        if (confirmMessage && !await confirmIpAction(confirmMessage, ip, scope, userId)) return;
        if (state.ipActionInFlight || state.hardBusy || guardUnsavedSettings()) return;
        state.ipActionInFlight = true;
        state.ipVersion++;
        $firewallRoot.find('[data-ip-action], #vt-ip-whitelist-form button').prop('disabled', true);
        setFeedback('info', i18n.firewall_action_in_progress || 'Working...');
        $.post(VulnTitan.ajaxUrl, {
            action: action, nonce: VulnTitan.nonce, ip: ip, scope: scope || 'login', user_id: Number(userId || 0)
        }, function (response) {
            if (!response || !response.success) {
                setFeedback('error', response && response.data && response.data.message || i18n.firewall_action_failed || 'Action failed.');
                return;
            }
            const payload = response.data || {};
            state.ipManagement = payload.ip_management || state.ipManagement;
            state.allLogs = Array.isArray(payload.logs) ? payload.logs : state.allLogs;
            // Sync these fields without replacing any unsaved settings.
            syncIpWhitelistFields(payload.settings);
            renderFeed();
            renderIpManagement();
            setFeedback('success', successMessage);
            if ($button.closest('#vt-ip-whitelist-form').length) $('#vt-ip-address').val('');
            const currentView = $firewallViewTabs.filter('[aria-selected="true"]').attr('data-firewall-view') || '';
            if (!actionView || actionView === currentView) {
                const focusTarget = $button.closest('#vt-ip-whitelist-form').length ? $('#vt-ip-address').get(0)
                    : actionView === 'ip' ? $firewallRoot.find('[data-ip-section].is-active').get(0)
                    : getLogToggle(state.selectedLogId).get(0) || $firewallViewTabs.filter('[aria-selected="true"]').get(0);
                if (focusTarget) focusTarget.focus({ preventScroll: true });
            }
        }).fail(function () {
            setFeedback('error', i18n.firewall_action_failed || 'Action failed.');
        }).always(function () {
            state.ipActionInFlight = false;
            $firewallRoot.find('[data-ip-action], #vt-ip-whitelist-form button').prop('disabled', false);
            if ($button && $button.length) $button.prop('disabled', false);
        });
    }

    function sendApprovalAction(action, logId, $button, confirmMessage, successMessage) {
        const id = parseInt(logId, 10);
        if (!Number.isInteger(id) || id <= 0) {
            setFeedback('error', i18n.firewall_approval_invalid || 'Invalid approval request.');
            return;
        }

        if (confirmMessage && !window.confirm(confirmMessage)) {
            return;
        }

        if ($button && $button.length) {
            $button.prop('disabled', true);
        }

        setFeedback('info', i18n.firewall_action_in_progress || 'Working...');

        $.post(VulnTitan.ajaxUrl, {
            action: action,
            nonce: VulnTitan.nonce,
            log_id: id
        }, function (response) {
            if (!response || !response.success) {
                const message = (response && response.data && response.data.message)
                    ? response.data.message
                    : (i18n.firewall_action_failed || 'Action failed.');
                setFeedback('error', message);
                return;
            }

            const payload = response.data || {};
            if (payload.settings) {
                applySettings(payload.settings);
            }

            if (Array.isArray(payload.approvals)) {
                state.approvals = payload.approvals;
                renderApprovals();
            }

            setFeedback('success', successMessage);
        }).fail(function () {
            setFeedback('error', i18n.firewall_action_failed || 'Action failed.');
        }).always(function () {
            if ($button && $button.length) {
                $button.prop('disabled', false);
            }
        });
    }

    function sendLearningAction(action, pattern, $button, confirmMessage, successMessage) {
        const cleanPattern = String(pattern || '').trim();
        if (!cleanPattern) {
            setFeedback('error', i18n.firewall_approval_invalid || 'Invalid learning suggestion.');
            return;
        }

        if (confirmMessage && !window.confirm(confirmMessage)) {
            return;
        }

        if ($button && $button.length) {
            $button.prop('disabled', true);
        }

        setFeedback('info', i18n.firewall_action_in_progress || 'Working...');

        $.post(VulnTitan.ajaxUrl, {
            action: action,
            nonce: VulnTitan.nonce,
            pattern: cleanPattern
        }, function (response) {
            if (!response || !response.success) {
                const message = (response && response.data && response.data.message)
                    ? response.data.message
                    : (i18n.firewall_action_failed || 'Action failed.');
                setFeedback('error', message);
                return;
            }

            const payload = response.data || {};
            if (payload.settings) {
                applySettings(payload.settings);
            }

            if (Array.isArray(payload.suggestions)) {
                state.learningSuggestions = payload.suggestions;
                state.learningLoaded = true;
                renderLearningSuggestions();
            }

            setFeedback('success', successMessage);
        }).fail(function () {
            setFeedback('error', i18n.firewall_action_failed || 'Action failed.');
        }).always(function () {
            if ($button && $button.length) {
                $button.prop('disabled', false);
            }
        });
    }

    function handleFeedToggle() {
        state.feedPaused = !state.feedPaused;
        updateFeedChrome();

        if (!state.feedPaused && !state.requestInFlight) {
            loadFirewallData({
                silentError: true
            });
        }
    }

    function startRefreshTimer() {
        if (state.refreshTimerId) {
            window.clearInterval(state.refreshTimerId);
        }

        state.refreshTimerId = window.setInterval(function () {
            if (state.feedPaused || state.hardBusy || state.requestInFlight || document.hidden) {
                return;
            }

            loadFirewallData({
                silentError: true
            });
        }, FEED_REFRESH_INTERVAL_MS);
    }

    $firewallRefresh.off('click').on('click', function () {
        if (hasUnsavedSettings() && !window.confirm(i18n.settings_confirm_discard || 'Discard all unsaved settings changes?')) return;
        loadFirewallData({
            showLoadingNotice: true,
            hardBusy: true,
            clearFeedbackOnSuccess: true,
            syncSettings: true
        });
    });

    $firewallSaveSettings.off('click').on('click', function (event) {
        event.preventDefault();
        saveSettings();
    });
    $settingsForm.on('submit', function (event) { event.preventDefault(); saveSettings(); });
    $settingsForm.on('input change', 'input, select, textarea', updateSettingsStatus);
    $settingsSearch.on('input', searchSettings);
    window.addEventListener('beforeunload', function (event) {
        if (hasUnsavedSettings()) { event.preventDefault(); event.returnValue = ''; }
    });
    $(window).on('hashchange', function () {
        const tabId = getLocationTabId();
        if (tabId) { $settingsSearch.val(''); searchSettings(); activateTab(tabId); }
    });

    $firewallClearLogs.off('click').on('click', function () {
        clearLogs();
    });

    $firewallPruneLogs.off('click').on('click', function () {
        pruneLogs();
    });

    $firewallFeedToggle.off('click').on('click', function () {
        handleFeedToggle();
    });

    $firewallViewTabs.on('click', function () {
        selectFirewallView($(this).attr('data-firewall-view'));
    });
    $firewallViewTabs.on('keydown', function (event) {
        if (!['ArrowLeft', 'ArrowRight', 'ArrowUp', 'ArrowDown', 'Home', 'End'].includes(event.key)) return;
        event.preventDefault();
        const current = $firewallViewTabs.index(this);
        const last = $firewallViewTabs.length - 1;
        const next = event.key === 'Home' ? 0 : event.key === 'End' ? last
            : ['ArrowLeft', 'ArrowUp'].includes(event.key) ? (current === 0 ? last : current - 1)
            : (current === last ? 0 : current + 1);
        selectFirewallView($firewallViewTabs.eq(next).attr('data-firewall-view'), true);
    });

    $firewallFeedFilters.off('click').on('click', function () {
        selectFeedCategory(String($(this).data('firewallFeedFilter') || 'all'));
        renderFeed();
    });

    $firewallBlockType.on('change', function () {
        state.blockType = String($(this).val() || 'all');
        state.activeFilter = state.blockType === 'all' ? 'all' : 'blocked';
        state.activeRule = 'all';
        resetVisibleLogLimit();
        renderFeed();
    });
    $firewallRuleFilter.on('change', function () {
        state.activeRule = String($(this).val() || 'all');
        resetVisibleLogLimit();
        renderFeed();
    });
    $firewallFilterReset.on('click', function () {
        selectFeedCategory('all');
        state.searchTerm = '';
        $firewallFeedSearch.val('');
        renderFeed();
    });

    $firewallFeedSearch.off('input').on('input', function () {
        state.searchTerm = String($(this).val() || '').trim().toLowerCase();
        resetVisibleLogLimit();
        renderFeed();
    });

    $firewallLogsList.off('click', '[data-firewall-log-id]').on('click', '[data-firewall-log-id]', function () {
        const selectedId = String($(this).data('firewallLogId') || '');

        state.selectedLogId = state.selectedLogId === selectedId ? '' : selectedId;
        renderFeed();
        focusLogToggle(selectedId);
    });

    $firewallLogDetail.off('click', '[data-firewall-detail-close]').on('click', '[data-firewall-detail-close]', function () {
        const selectedId = state.selectedLogId;
        state.selectedLogId = '';
        renderFeed();
        focusLogToggle(selectedId);
    });

    $firewallRoot.on('click', '[data-ip-action]', function () {
        const $button = $(this);
        const action = $button.attr('data-ip-action');
        const scope = $button.attr('data-scope');
        const removing = action === 'remove_allowlist';
        const message = action === 'unblock' ? ipText('confirm_unblock', 'Clear this lockout?')
            : removing ? ipText('confirm_remove', 'Remove this IP from the selected whitelist? Protection will apply to future requests.')
            : scope === 'xmlrpc' ? ipText('confirm_xmlrpc', 'Whitelist this IP for the XML-RPC policy?') : ipText('confirm_login', 'Whitelist this IP for login lockouts? WAF and two-factor protection will remain active.');
        sendLockoutAction('vulntitan_firewall_' + action + '_ip', $button.attr('data-ip'), $button, message,
            action === 'unblock' ? ipText('unblock_success', 'Lockout cleared. Current IP status updated.') : removing ? ipText('remove_success', 'IP removed from whitelist.') : ipText('whitelist_success', 'IP whitelisted for the selected protection.'), scope, $button.attr('data-user-id'));
    });
    $firewallRoot.on('click', '[data-ip-section]', function () {
        state.ipSection = $(this).attr('data-ip-section');
        state.ipLimit = 20;
        renderIpManagement();
    });
    $('#vt-ip-search').on('input', function () {
        state.ipSearch = String($(this).val() || '').trim().toLowerCase();
        state.ipLimit = 20;
        renderIpManagement();
    });
    $('#vt-ip-more').on('click', function () {
        state.ipLimit += 20;
        renderIpManagement();
    });
    $('#vt-ip-whitelist-form').on('submit', function (event) {
        event.preventDefault();
        const scope = String($('#vt-ip-scope').val() || 'login');
        sendLockoutAction('vulntitan_firewall_allowlist_ip', $('#vt-ip-address').val(), $(this).find('button'),
            scope === 'login' ? ipText('confirm_login', 'Whitelist this IP for login lockouts? WAF and two-factor protection will remain active.') : ipText('confirm_xmlrpc', 'Whitelist this IP for the XML-RPC policy?'),
            ipText('whitelist_success', 'IP whitelisted for the selected protection.'), scope, 0);
    });

    $firewallApprovalsList.off('click', '[data-firewall-approval-allow]').on('click', '[data-firewall-approval-allow]', function () {
        if (guardUnsavedSettings()) return;
        const $button = $(this);
        const logId = String($button.data('firewallApprovalAllow') || '');
        sendApprovalAction(
            'vulntitan_firewall_approve_request',
            logId,
            $button,
            i18n.firewall_approval_confirm || 'Approve this request and whitelist its pattern?',
            i18n.firewall_approval_success || 'Whitelist updated.'
        );
    });

    $firewallApprovalsList.off('click', '[data-firewall-approval-dismiss]').on('click', '[data-firewall-approval-dismiss]', function () {
        const $button = $(this);
        const logId = String($button.data('firewallApprovalDismiss') || '');
        sendApprovalAction(
            'vulntitan_firewall_dismiss_approval',
            logId,
            $button,
            i18n.firewall_approval_confirm_dismiss || 'Dismiss this approval request?',
            i18n.firewall_approval_dismissed || 'Approval dismissed.'
        );
    });

    $firewallLearningRefresh.off('click').on('click', function () {
        loadLearningSuggestions({
            silent: false,
            force: true
        });
    });

    $firewallLearningEnabled.off('change').on('change', function () {
        if ($firewallLearningEnabled.is(':checked')) {
            state.learningLoaded = false;
            loadLearningSuggestions({
                silent: true,
                force: true
            });
            return;
        }

        state.learningLoaded = false;
        state.learningSuggestions = [];
        renderLearningSuggestions();
    });

    $firewallLearningList.off('click', '[data-firewall-learning-allow]').on('click', '[data-firewall-learning-allow]', function () {
        if (guardUnsavedSettings()) return;
        const $button = $(this);
        const pattern = String($button.data('firewallLearningAllow') || '');
        sendLearningAction(
            'vulntitan_firewall_apply_learning',
            pattern,
            $button,
            i18n.firewall_learning_confirm_allow || 'Allow this suggested pattern and add it to the WAF whitelist?',
            i18n.firewall_approval_success || 'Whitelist updated.'
        );
    });

    $firewallLearningList.off('click', '[data-firewall-learning-dismiss]').on('click', '[data-firewall-learning-dismiss]', function () {
        const $button = $(this);
        const pattern = String($button.data('firewallLearningDismiss') || '');
        sendLearningAction(
            'vulntitan_firewall_dismiss_learning',
            pattern,
            $button,
            i18n.firewall_learning_confirm_dismiss || 'Dismiss this learning suggestion?',
            i18n.firewall_learning_dismissed || 'Learning suggestion dismissed.'
        );
    });

    $firewallLoadMore.off('click', '[data-firewall-load-more]').on('click', '[data-firewall-load-more]', function () {
        state.visibleLogLimit += LOG_PAGE_SIZE;
        renderFeed();
    });

    $firewallFeedback.off('click', '[data-firewall-toast-close]').on('click', '[data-firewall-toast-close]', function () {
        dismissFeedback();
    });

    $firewallTabs.off('click').on('click', function () {
        $settingsSearch.val('');
        searchSettings();
        const tabId = $(this).data('firewallTab');
        activateTab(tabId);
        updateTabHash(tabId);
    });

    $firewallTwoFactorEnabled.off('change').on('change', function () {
        refreshIdentityControlState();
    });

    $firewallCaptchaProvider.off('change').on('change', function () {
        refreshIdentityControlState();
    });

    $firewallXmlrpcPolicy.off('change').on('change', function () {
        refreshIdentityControlState();
    });

    $firewallTrustCloudflare.off('change').on('change', function () {
        updateProxyWarnings();
    });

    $firewallTrustedProxies.off('input').on('input', function () {
        updateProxyWarnings();
    });

    $firewallTabs.off('keydown').on('keydown', function (event) {
        const keys = ['ArrowLeft', 'ArrowRight', 'ArrowUp', 'ArrowDown', 'Home', 'End'];
        if (keys.indexOf(event.key) === -1) {
            return;
        }

        event.preventDefault();

        const currentIndex = $firewallTabs.index(this);
        if (currentIndex < 0) {
            return;
        }

        let nextIndex = currentIndex;

        if (event.key === 'Home') {
            nextIndex = 0;
        } else if (event.key === 'End') {
            nextIndex = $firewallTabs.length - 1;
        } else if (event.key === 'ArrowLeft' || event.key === 'ArrowUp') {
            nextIndex = currentIndex === 0 ? $firewallTabs.length - 1 : currentIndex - 1;
        } else if (event.key === 'ArrowRight' || event.key === 'ArrowDown') {
            nextIndex = currentIndex === $firewallTabs.length - 1 ? 0 : currentIndex + 1;
        }

        $settingsSearch.val('');
        searchSettings();
        const $nextTab = $firewallTabs.eq(nextIndex);
        const nextTabId = $nextTab.data('firewallTab');
        activateTab(nextTabId);
        updateTabHash(nextTabId);
        $nextTab.trigger('focus');
    });

    $(document).on('visibilitychange', function () {
        if (!document.hidden && !state.feedPaused && !state.requestInFlight && !state.hardBusy) {
            loadFirewallData({
                silentError: true
            });
        }
    });

    activateTab(
        getLocationTabId()
        || $firewallTabs.filter('.is-active').first().data('firewallTab')
        || $firewallTabs.first().data('firewallTab')
    );
    selectFirewallView('logs');
    updateFeedChrome();
    startRefreshTimer();
    loadFirewallData({
        silentError: false,
        hardBusy: !!$settingsForm.length,
        syncSettings: true
    });
});
