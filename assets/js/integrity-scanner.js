jQuery(document).ready(function ($) {
    $('#vulntitan-start-integrity-scan').off('click').on('click', function () {
        const $btn = $(this);
        const $btnVul = $('#vulntitan-start-vulnerability-scan');
        const $btnMlw = $('#vulntitan-start-malware-scan');
        const $resultsContainer = $('#vulntitan-scan-results-container');
        const $progressBarContainer = $('#vulntitan-scan-progress-bar-container');

        $btn.prop('disabled', true).addClass('scanning').text(VulnTitan.i18n.scanning+'...');
        $btnVul.prop('disabled', true);
        $btnMlw.prop('disabled', true);
        $resultsContainer.empty().show();
        $progressBarContainer.show();

        $('#vulntitan-scan-progress-bar').css('width', '0%');
        $('#vulntitan-scan-progress-text').text('0%');

        $.post(VulnTitan.ajaxUrl, {
            action: 'vulntitan_integrity_scan_init',
            nonce: VulnTitan.nonce
        }, function (res) {
            if (res.success) {
                const files = res.data.files || [];
                let currentIndex = 0;

                if (!files.length) {
                    $resultsContainer.html(`<p>${VulnTitan.i18n.no_files_to_scan}</p>`);
                    resetUI();
                    return;
                }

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

                const batchSize = 10;

                function scanNextBatch() {
                    if (currentIndex >= files.length) {
                        $('#vulntitan-scan-progress-text').text(VulnTitan.i18n.scan_finished);
                        resetUI();
                        return;
                    }
                
                    const batch = files.slice(currentIndex, currentIndex + batchSize);
                
                    $.post(VulnTitan.ajaxUrl, {
                        action: 'vulntitan_integrity_scan_batch',
                        nonce: VulnTitan.nonce,
                        file_paths: batch
                    }, function (res) {
                        if (res.success && Array.isArray(res.data.results)) {
                            res.data.results.forEach(result => {
                                const status = result.status;
                                const color = status === 'ok' ? '#10b981'
                                            : status === 'modified' ? '#f59e0b'
                                            : status === 'missing' ? '#ef4444'
                                            : '#38bdf8';
                
                                $resultsContainer.append(`
                                    <div class="vuln-scan-result-item" style="padding: 10px 0; border-bottom: 1px solid #20252F;">
                                        <div style="font-weight: bold; color: ${color}; text-transform: uppercase;">${escapeHtml(status)}</div>
                                        <div style="font-size: 14px; color: #e5e7eb;">${escapeHtml(result.file_path)}</div>
                                    </div>
                                `);
                            });
                
                            $resultsContainer.scrollTop($resultsContainer.prop('scrollHeight'));
                        }
                
                        currentIndex += batchSize;
                        const percent = Math.round((currentIndex / files.length) * 100);
                        $('#vulntitan-scan-progress-bar').css('width', percent + '%');
                        $('#vulntitan-scan-progress-text').text(`${percent}%`);
                        setTimeout(scanNextBatch, 200); // optional delay between batches
                    });
                }

                scanNextBatch();
            } else {
                $resultsContainer.html(`<p>${VulnTitan.i18n.scan_init_failed}</p>`);
                resetUI();
            }
        });

        function resetUI() {
            $btn.prop('disabled', false).removeClass('scanning').text(VulnTitan.i18n.start_scan);
            $btnVul.prop('disabled', false);
            $btnMlw.prop('disabled', false);
            $progressBarContainer.hide();
        }
    });
});
