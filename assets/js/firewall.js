jQuery(document).ready(function ($) {
    const $firewallRoot = $('#vulntitan-firewall-page');
    if (!$firewallRoot.length) {
        return;
    }

    const $firewallOverview = $('#vulntitan-firewall-overview');
    const $firewallFeedback = $('#vulntitan-firewall-feedback');
    const $firewallLogsList = $('#vulntitan-firewall-logs-list');
    const $firewallLogsEmpty = $('#vulntitan-firewall-logs-empty');
    const $firewallEnabled = $('#vulntitan-firewall-enabled');
    const $firewallLoginProtection = $('#vulntitan-firewall-login-protection');
    const $firewallWafSqliEnabled = $('#vulntitan-firewall-waf-sqli-enabled');
    const $firewallWafCommandEnabled = $('#vulntitan-firewall-waf-command-enabled');
    const $firewallWafWhitelistPaths = $('#vulntitan-firewall-waf-whitelist-paths');
    const $firewallMaxAttempts = $('#vulntitan-firewall-max-attempts');
    const $firewallLockoutMinutes = $('#vulntitan-firewall-lockout-minutes');
    const $firewallLogRetention = $('#vulntitan-firewall-log-retention');
    const $firewallSaveSettings = $('#vulntitan-firewall-save-settings');
    const $firewallRefresh = $('#vulntitan-firewall-refresh');
    const $firewallClearLogs = $('#vulntitan-firewall-clear-logs');
    const i18n = (window.VulnTitan && window.VulnTitan.i18n) ? window.VulnTitan.i18n : {};
    let latestMuLoaderStatus = null;

    function escapeHtml(str) {
        return String(str).replace(/[&<>"']/g, function (m) {
            return {
                '&': '&amp;',
                '<': '&lt;',
                '>': '&gt;',
                '"': '&quot;',
                "'": '&#039;'
            }[m];
        });
    }

    function setFeedback(type, message) {
        if (!message) {
            $firewallFeedback.hide().empty();
            return;
        }

        const normalizedType = (type === 'success' || type === 'error' || type === 'warning') ? type : 'info';

        $firewallFeedback
            .html(`<div class="vulntitan-firewall-notice is-${normalizedType}">${escapeHtml(message)}</div>`)
            .show();
    }

    function getEventLabel(eventType) {
        switch (String(eventType || '').toLowerCase()) {
            case 'login_failed':
                return i18n.firewall_event_login_failed || 'Login failed';
            case 'login_blocked':
                return i18n.firewall_event_login_blocked || 'Login blocked';
            case 'login_lockout':
                return i18n.firewall_event_login_lockout || 'IP lockout';
            case 'login_recovered':
                return i18n.firewall_event_login_recovered || 'Login recovered';
            case 'request_blocked':
                return i18n.firewall_event_request_blocked || 'Request blocked';
            default:
                return i18n.firewall_event_unknown || 'Unknown event';
        }
    }

    function getEventBadgeClass(eventType) {
        switch (String(eventType || '').toLowerCase()) {
            case 'request_blocked':
            case 'login_blocked':
            case 'login_lockout':
                return 'is-danger';
            case 'login_failed':
                return 'is-warning';
            case 'login_recovered':
                return 'is-success';
            default:
                return 'is-info';
        }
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
                <article class="vulntitan-firewall-stat-card is-warning">
                    <span class="vulntitan-firewall-stat-label">${escapeHtml(i18n.firewall_overview_login_failed || 'Login Failed (24h)')}</span>
                    <strong class="vulntitan-firewall-stat-value">${Number(data.login_failed || 0)}</strong>
                </article>
                <article class="vulntitan-firewall-stat-card is-accent">
                    <span class="vulntitan-firewall-stat-label">${escapeHtml(i18n.firewall_overview_lockouts || 'Lockouts (24h)')}</span>
                    <strong class="vulntitan-firewall-stat-value">${Number(data.lockouts || 0)}</strong>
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

    function applySettings(settings) {
        const data = settings || {};

        $firewallEnabled.prop('checked', !!Number(data.enabled || 0));
        $firewallLoginProtection.prop('checked', !!Number(data.login_protection_enabled || 0));
        $firewallWafSqliEnabled.prop('checked', !!Number(data.waf_sqli_enabled || 0));
        $firewallWafCommandEnabled.prop('checked', !!Number(data.waf_command_injection_enabled || 0));
        $firewallWafWhitelistPaths.val(
            Array.isArray(data.waf_whitelist_paths) ? data.waf_whitelist_paths.join('\n') : ''
        );
        $firewallMaxAttempts.val(Number(data.max_attempts || 5));
        $firewallLockoutMinutes.val(Number(data.lockout_minutes || 15));
        $firewallLogRetention.val(Number(data.log_retention_days || 30));
    }

    function renderLogs(logs) {
        if (!Array.isArray(logs) || !logs.length) {
            $firewallLogsList.empty();
            $firewallLogsEmpty
                .text(i18n.firewall_no_logs || 'No firewall events recorded yet.')
                .show();
            return;
        }

        $firewallLogsEmpty.hide();
        $firewallLogsList.html(logs.map(function (row) {
            const eventType = String(row.event_type || '');
            const eventClass = getEventBadgeClass(eventType);
            const eventLabel = getEventLabel(eventType);
            const createdAt = row.created_at_local || row.created_at || '';
            const ipAddress = row.ip_address || '-';
            const username = row.username || '';
            const method = row.request_method || '';
            const requestUri = row.request_uri || '';
            const reason = row.reason || '';
            const requestLine = `${String(method || '').trim()} ${String(requestUri || '/').trim()}`.trim();

            return `
                <article class="vulntitan-firewall-log-item">
                    <div class="vulntitan-firewall-log-head">
                        <span class="vulntitan-firewall-log-badge ${eventClass}">
                            ${escapeHtml(eventLabel)}
                        </span>
                        <time class="vulntitan-firewall-log-time">${escapeHtml(createdAt)}</time>
                    </div>
                    <div class="vulntitan-firewall-log-request">${escapeHtml(requestLine || '/')}</div>
                    <div class="vulntitan-firewall-log-meta">
                        <span class="vulntitan-firewall-log-meta-item">IP: ${escapeHtml(ipAddress)}</span>
                        ${username ? `<span class="vulntitan-firewall-log-meta-item">User: ${escapeHtml(username)}</span>` : ''}
                    </div>
                    ${reason ? `<div class="vulntitan-firewall-log-reason">${escapeHtml(reason)}</div>` : ''}
                </article>
            `;
        }).join(''));
    }

    function setBusyState(isBusy) {
        $firewallRoot.toggleClass('is-busy', isBusy);
        $firewallSaveSettings.prop('disabled', isBusy);
        $firewallRefresh.prop('disabled', isBusy);
        $firewallClearLogs.prop('disabled', isBusy);
        $firewallEnabled.prop('disabled', isBusy);
        $firewallLoginProtection.prop('disabled', isBusy);
        $firewallWafSqliEnabled.prop('disabled', isBusy);
        $firewallWafCommandEnabled.prop('disabled', isBusy);
        $firewallWafWhitelistPaths.prop('disabled', isBusy);
        $firewallMaxAttempts.prop('disabled', isBusy);
        $firewallLockoutMinutes.prop('disabled', isBusy);
        $firewallLogRetention.prop('disabled', isBusy);
    }

    function loadFirewallData(showLoadingNotice) {
        setBusyState(true);

        if (showLoadingNotice) {
            setFeedback('info', i18n.firewall_loading || 'Loading firewall data...');
        }

        $.post(VulnTitan.ajaxUrl, {
            action: 'vulntitan_firewall_get_data',
            nonce: VulnTitan.nonce
        }, function (response) {
            if (!response || !response.success) {
                const message = (response && response.data && response.data.message)
                    ? response.data.message
                    : (i18n.firewall_load_failed || 'Failed to load firewall data.');
                setFeedback('error', message);
                return;
            }

            const payload = response.data || {};
            latestMuLoaderStatus = payload.mu_loader || null;
            applySettings(payload.settings || {});
            renderOverview(payload.summary || {}, latestMuLoaderStatus || {});
            renderLogs(payload.logs || []);
            setFeedback('', '');
        }).fail(function () {
            setFeedback('error', i18n.firewall_load_failed || 'Failed to load firewall data.');
        }).always(function () {
            setBusyState(false);
        });
    }

    function saveSettings() {
        setBusyState(true);
        setFeedback('info', i18n.firewall_loading || 'Loading firewall data...');

        $.post(VulnTitan.ajaxUrl, {
            action: 'vulntitan_firewall_save_settings',
            nonce: VulnTitan.nonce,
            enabled: $firewallEnabled.is(':checked') ? 1 : 0,
            login_protection_enabled: $firewallLoginProtection.is(':checked') ? 1 : 0,
            waf_sqli_enabled: $firewallWafSqliEnabled.is(':checked') ? 1 : 0,
            waf_command_injection_enabled: $firewallWafCommandEnabled.is(':checked') ? 1 : 0,
            waf_whitelist_paths: String($firewallWafWhitelistPaths.val() || ''),
            max_attempts: Number($firewallMaxAttempts.val() || 5),
            lockout_minutes: Number($firewallLockoutMinutes.val() || 15),
            log_retention_days: Number($firewallLogRetention.val() || 30)
        }, function (response) {
            if (!response || !response.success) {
                const message = (response && response.data && response.data.message)
                    ? response.data.message
                    : (i18n.firewall_save_failed || 'Failed to save firewall settings.');
                setFeedback('error', message);
                return;
            }

            const payload = response.data || {};
            latestMuLoaderStatus = payload.mu_loader || latestMuLoaderStatus;
            applySettings(payload.settings || {});
            renderOverview(payload.summary || {}, latestMuLoaderStatus || {});
            renderLogs(payload.logs || []);

            const muInstall = payload.mu_loader_install || {};
            if (muInstall.success === false && muInstall.error) {
                setFeedback('warning', muInstall.error);
                return;
            }

            setFeedback('success', i18n.firewall_settings_saved || 'Firewall settings saved.');
        }).fail(function () {
            setFeedback('error', i18n.firewall_save_failed || 'Failed to save firewall settings.');
        }).always(function () {
            setBusyState(false);
        });
    }

    function clearLogs() {
        const confirmMessage = i18n.firewall_confirm_clear || 'Clear firewall log history?';
        if (!window.confirm(confirmMessage)) {
            return;
        }

        setBusyState(true);
        setFeedback('info', i18n.firewall_loading || 'Loading firewall data...');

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

            const payload = response.data || {};
            renderOverview(payload.summary || {}, latestMuLoaderStatus || {});
            renderLogs(payload.logs || []);
            setFeedback('success', i18n.firewall_logs_cleared || 'Firewall logs cleared.');
        }).fail(function () {
            setFeedback('error', i18n.firewall_clear_failed || 'Failed to clear firewall logs.');
        }).always(function () {
            setBusyState(false);
        });
    }

    $firewallRefresh.off('click').on('click', function () {
        loadFirewallData(true);
    });

    $firewallSaveSettings.off('click').on('click', function () {
        saveSettings();
    });

    $firewallClearLogs.off('click').on('click', function () {
        clearLogs();
    });

    loadFirewallData(true);
});
