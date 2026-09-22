/** Small presentation enhancements; scan engines own all scan behavior. */
jQuery(function ($) {
    if (document.getElementById('vulntitan-scanners')) {
        function updateScannerNavigation() {
            const isScanners = window.location.hash === '#vulntitan-scanners';
            $('[data-vt-nav="vulntitan"]').toggleClass('active', !isScanners).attr('aria-current', isScanners ? null : 'page');
            $('[data-vt-nav="vulntitan#vulntitan-scanners"]').toggleClass('active', isScanners).attr('aria-current', isScanners ? 'location' : null);
        }
        updateScannerNavigation();
        $(window).on('hashchange.vulntitanScanners', updateScannerNavigation);
    }
    const progress = document.getElementById('vulntitan-scan-progress-bar-container');
    if (!progress) return;
    let wasHidden = true;
    // Only the vulnerability engine currently supports stop and retry controls.
    document.querySelectorAll('.vulntitan-scan-button').forEach(function (button) {
        // A scan disables its button immediately, before a delegated jQuery click can match it.
        button.addEventListener('click', function () {
            $('.vulntitan-scan-progress-actions').toggle(this.id === 'vulntitan-start-vulnerability-scan');
        });
    });
    new MutationObserver(function () {
        const hidden = window.getComputedStyle(progress).display === 'none';
        if (wasHidden && !hidden) {
            progress.scrollIntoView({ behavior: window.matchMedia('(prefers-reduced-motion: reduce)').matches ? 'instant' : 'smooth', block: 'start' });
        }
        wasHidden = hidden;
    }).observe(progress, { attributes: true, attributeFilter: ['class', 'style'] });
});
