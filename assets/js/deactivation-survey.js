(function () {
    'use strict';

    const config = window.VulnTitanDeactivation;
    const dialog = document.getElementById('vulntitan-deactivation-dialog');
    if (!config || !dialog || typeof dialog.showModal !== 'function' || !window.fetch || !window.AbortController) {
        return;
    }

    const form = document.getElementById('vulntitan-deactivation-form');
    const skip = document.getElementById('vulntitan-deactivation-skip');
    const send = form.querySelector('button[type="submit"]');
    const close = dialog.querySelector('.vulntitan-deactivation__close');
    const status = document.getElementById('vulntitan-deactivation-status');
    let originalLink = null;
    let deactivationUrl = '';
    let sending = false;
    let navigating = false;

    function deactivate() {
        if (!navigating && deactivationUrl) {
            navigating = true;
            window.location.assign(deactivationUrl);
        }
    }

    document.addEventListener('click', function (event) {
        const link = event.target.closest('a');
        const row = link && link.closest('tr[data-plugin]');
        if (!row || row.getAttribute('data-plugin') !== config.plugin || event.defaultPrevented ||
            event.button !== 0 || event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) {
            return;
        }

        const url = new URL(link.href, window.location.href);
        if (url.origin !== window.location.origin || url.searchParams.get('action') !== 'deactivate' ||
            url.searchParams.get('plugin') !== config.plugin) {
            return;
        }

        originalLink = link;
        deactivationUrl = link.href; // Keep WordPress's original capability, nonce and network checks.
        skip.href = deactivationUrl;
        form.reset();
        send.disabled = false;
        close.disabled = false;
        sending = false;
        navigating = false;
        status.textContent = '';
        try {
            dialog.showModal();
            event.preventDefault();
            close.focus();
        } catch (error) {
            // Native deactivation continues if the browser cannot open the dialog.
        }
    });

    close.addEventListener('click', function () {
        dialog.close();
    });
    dialog.addEventListener('cancel', function (event) {
        if (sending) {
            event.preventDefault();
            deactivate();
        }
    });
    dialog.addEventListener('close', function () {
        if (originalLink) originalLink.focus();
    });
    skip.addEventListener('click', function (event) {
        event.preventDefault();
        deactivate();
    });

    form.addEventListener('submit', function (event) {
        event.preventDefault();
        if (sending || !deactivationUrl || !form.reportValidity()) return;

        sending = true;
        send.disabled = true;
        close.disabled = true;
        status.textContent = config.sending;

        const body = new FormData(form);
        body.set('action', config.action);
        body.set('nonce', config.nonce);
        body.set('consent', '1');
        const controller = new AbortController();
        // A broken network or mail transport must never trap the administrator here.
        const timeout = window.setTimeout(function () {
            controller.abort();
            deactivate();
        }, 5000);

        window.fetch(config.ajaxUrl, {
            method: 'POST',
            credentials: 'same-origin',
            body: body,
            signal: controller.signal,
        }).catch(function () {
            // Feedback is best-effort; even an HTTP error must allow deactivation.
        }).finally(function () {
            window.clearTimeout(timeout);
            deactivate();
        });
    });
}());
