<?php

namespace VulnTitan\Admin\Pages;

class Dashboard extends TemplateParts
{
    public static function render() { ?>
        <div class="wrap vulntitan-wrapper">
            <div class="vulntitan-layout">
                <div class="vulntitan-main">
                    <?php self::header(); ?>

                    <div class="vulntitan-dashboard-section-wrapper">
                        <div class="vulntitan-dashboard-section">
                            <div class="vulntitan-dashboard-card">
                                <div class="vulntitan-card-header">
                                    <h2 class="vulntitan-card-title">
                                        <div class="vulntitan-card-icon">
                                            <img src="<?php echo esc_url( VULNTITAN_PLUGIN_URL ); ?>/assets/img/vulnerability-icon.png">
                                        </div> 
                                        <?php esc_html_e('Vulnerability', 'vulntitan'); ?>
                                    </h2>
                                </div>

                                <button type="button" class="vulntitan-scan-button" id="vulntitan-start-vulnerability-scan">
                                    <?php esc_html_e('Start Scan', 'vulntitan'); ?>
                                </button>
                                
                                <p class="vulntitan-card-description">
                                    <?php esc_html_e('Detects known vulnerabilities in installed plugins, themes, and the WordPress core by comparing against a real-time vulnerability database.', 'vulntitan'); ?>
                                </p>
                            </div>

                            <div class="vulntitan-dashboard-card malware-scan-card">
                                <div class="vulntitan-card-header">
                                    <h2 class="vulntitan-card-title">
                                        <div class="vulntitan-card-icon">
                                            <img src="<?php echo esc_url( VULNTITAN_PLUGIN_URL ); ?>/assets/img/malware-icon.png">
                                        </div> 
                                        <?php esc_html_e('Malware', 'vulntitan'); ?>
                                    </h2>
                                </div>
                                
                                <button type="button" class="vulntitan-scan-button" id="vulntitan-start-malware-scan">
                                    <?php esc_html_e('Start Scan', 'vulntitan'); ?>
                                </button>
                                
                                <p class="vulntitan-card-description">
                                    <?php esc_html_e('Scans your WordPress files for malicious patterns, obfuscated code, and known backdoor behaviors to detect potential infections.', 'vulntitan'); ?>
                                </p>
                            </div>


                            <div class="vulntitan-dashboard-card">
                                <h2 class="vulntitan-card-title">
                                    <div class="vulntitan-card-icon">
                                        <img src="<?php echo esc_url( VULNTITAN_PLUGIN_URL ); ?>/assets/img/integrity-icon.png">
                                    </div> 
                                    <?php esc_html_e('Integrity', 'vulntitan'); ?>
                                </h2>
                            
                                <button type="button" class="vulntitan-scan-button" id="vulntitan-start-integrity-scan">
                                    <?php esc_html_e('Start Scan', 'vulntitan'); ?>
                                </button>

                                <p class="vulntitan-card-description">
                                    <?php esc_html_e('Verifies the integrity of core, plugin, and theme files by comparing their hashes against a secure baseline or official WordPress checksums.', 'vulntitan'); ?>
                                </p>
                            </div>
                        </div>
                        
                        <div id="vulntitan-scan-progress-bar-container" style="display: none;">
                            <div id="vulntitan-scan-progress" style="height: 24px; background: #1f2937; border-radius: 4px; overflow: hidden; position: relative;">
                                <div id="vulntitan-scan-progress-bar" style="height: 100%; width: 0%; background: #2052d7; transition: width 0.3s;">
                                    <span id="vulntitan-scan-progress-text" style="position: absolute; left: 50%; top: 0; width: 100%; text-align: center; color: #fff; font-weight: bold; line-height: 24px; transform: translateX(-50%); margin:0 10px;">0%</span>
                                </div>
                            </div>
                        </div>

                        <div id="vulntitan-integrity-legend-container" class="vuln-mt-20" style="display:none; border: 1px solid #20252F; background-color: #0F151C; border-radius: 8px; padding: 12px 14px;">
                            <style>
                                #vulntitan-integrity-legend-grid {
                                    display: grid;
                                    grid-template-columns: repeat(4, minmax(0, 1fr));
                                    gap: 8px;
                                    margin-top: 10px;
                                }

                                .vulntitan-integrity-legend-item {
                                    display: flex;
                                    align-items: flex-start;
                                    gap: 8px;
                                    border: 1px solid #20252F;
                                    border-radius: 6px;
                                    padding: 8px 10px;
                                    background: #121b25;
                                    min-width: 0;
                                }

                                .vulntitan-integrity-legend-dot {
                                    width: 10px;
                                    height: 10px;
                                    border-radius: 50%;
                                    flex: 0 0 10px;
                                    margin-top: 3px;
                                }

                                .vulntitan-integrity-legend-text {
                                    font-size: 12px;
                                    color: #cbd5e1;
                                    line-height: 1.45;
                                }

                                #vulntitan-integrity-legend-extra {
                                    margin-top: 10px;
                                    display: flex;
                                    align-items: flex-start;
                                    gap: 8px;
                                    padding: 8px 10px;
                                    border: 1px dashed #3a2f49;
                                    border-radius: 6px;
                                    background: #15131c;
                                }

                                #vulntitan-integrity-legend-extra .vulntitan-integrity-legend-text {
                                    color: #ddd6fe;
                                }

                                @media (max-width: 782px) {
                                    #vulntitan-integrity-legend-grid {
                                        grid-template-columns: repeat(2, minmax(0, 1fr));
                                    }
                                }
                            </style>

                            <div style="font-size: 13px; font-weight: 700; color: #d8e2ef;">
                                <?php esc_html_e('Integrity Status Legend', 'vulntitan'); ?>
                            </div>
                            <div style="font-size: 12px; color: #9fb3c8; margin-top: 4px;">
                                <?php esc_html_e('Quick guide: each status color explains what the scanner found for that file.', 'vulntitan'); ?>
                            </div>
                            <div id="vulntitan-integrity-legend-grid">
                                <div class="vulntitan-integrity-legend-item">
                                    <span class="vulntitan-integrity-legend-dot" style="background:#10b981;"></span>
                                    <span class="vulntitan-integrity-legend-text"><strong>OK</strong> - <?php esc_html_e('File hash matches expected baseline/checksum.', 'vulntitan'); ?></span>
                                </div>
                                <div class="vulntitan-integrity-legend-item">
                                    <span class="vulntitan-integrity-legend-dot" style="background:#f59e0b;"></span>
                                    <span class="vulntitan-integrity-legend-text"><strong>MODIFIED</strong> - <?php esc_html_e('File exists, but hash differs from expected value.', 'vulntitan'); ?></span>
                                </div>
                                <div class="vulntitan-integrity-legend-item">
                                    <span class="vulntitan-integrity-legend-dot" style="background:#ef4444;"></span>
                                    <span class="vulntitan-integrity-legend-text"><strong>MISSING</strong> - <?php esc_html_e('File is expected but not present on disk.', 'vulntitan'); ?></span>
                                </div>
                                <div class="vulntitan-integrity-legend-item">
                                    <span class="vulntitan-integrity-legend-dot" style="background:#38bdf8;"></span>
                                    <span class="vulntitan-integrity-legend-text"><strong>UNEXPECTED</strong> - <?php esc_html_e('File was found, but no expected hash exists in baseline/checksum.', 'vulntitan'); ?></span>
                                </div>
                            </div>
                            <div id="vulntitan-integrity-legend-extra">
                                <span class="vulntitan-integrity-legend-dot" style="background:#a78bfa;"></span>
                                <span class="vulntitan-integrity-legend-text"><strong>ERROR</strong> - <?php esc_html_e('Scanner could not process this file due to a runtime/read issue.', 'vulntitan'); ?></span>
                            </div>
                        </div>

                        <div id="vulntitan-malware-overview-container" class="vuln-mt-20" style="display:none; border: 1px solid #20252F; background-color: #0F151C; border-radius: 8px; padding: 12px 14px;">
                            <div id="vulntitan-malware-overview-content"></div>
                        </div>

                        <div id="vulntitan-malware-problematic-container" class="vuln-mt-20" style="display:none; border: 1px solid #3b2020; background-color: #140f12; border-radius: 8px; padding: 12px 14px;">
                            <div style="font-size: 13px; font-weight: 700; color: #fecaca;">
                                <?php esc_html_e('Problematic Malware Files', 'vulntitan'); ?>
                            </div>
                            <div style="font-size: 12px; color: #fda4af; margin-top: 4px;">
                                <?php esc_html_e('Review infected files and inspect suspicious code preview before taking action.', 'vulntitan'); ?>
                            </div>
                            <div id="vulntitan-malware-problematic-summary" style="margin-top: 10px;"></div>
                            <div id="vulntitan-malware-problematic-list" style="display:grid; grid-template-columns: repeat(auto-fit, minmax(300px, 1fr)); gap: 8px; margin-top: 10px;"></div>
                        </div>

                        <div id="vulntitan-scan-results-container" class="vuln-mt-30" style="display:none; border: 1px solid #20252F; background-color: #0F151C; max-height: 400px; height: 100%; overflow-y: auto; padding:0 20px;">
                            <div id="vulntitan-scan-results" style="margin-top: 20px;"></div>
                        </div>

                        <div id="vulntitan-integrity-problematic-container" class="vuln-mt-20" style="display:none; border: 1px solid #3b2020; background-color: #140f12; border-radius: 8px; padding: 12px 14px;">
                            <div style="font-size: 13px; font-weight: 700; color: #fecaca;">
                                <?php esc_html_e('Problematic Integrity Files', 'vulntitan'); ?>
                            </div>
                            <div style="font-size: 12px; color: #fda4af; margin-top: 4px;">
                                <?php esc_html_e('Files listed below require review because they differ from expected integrity state.', 'vulntitan'); ?>
                            </div>
                            <div id="vulntitan-integrity-problematic-summary" style="margin-top: 10px;"></div>
                            <div id="vulntitan-integrity-problematic-list" style="display:grid; grid-template-columns: repeat(auto-fit, minmax(300px, 1fr)); gap: 8px; margin-top: 10px; max-height: 260px; overflow-y: auto; padding-right: 4px;"></div>
                        </div>

                        <div id="vulntitan-integrity-next-steps-container" class="vuln-mt-20" style="display:none; border: 1px solid #1f3346; background-color: #101a24; border-radius: 8px; padding: 12px 14px;">
                            <div style="font-size: 13px; font-weight: 700; color: #bfdbfe;">
                                <?php esc_html_e('Recommended Next Steps', 'vulntitan'); ?>
                            </div>
                            <div style="font-size: 12px; color: #93c5fd; margin-top: 4px;">
                                <?php esc_html_e('Follow these actions before deleting or replacing files.', 'vulntitan'); ?>
                            </div>
                            <ol id="vulntitan-integrity-next-steps-list" style="margin: 10px 0 0 20px; color: #dbeafe; font-size: 12px; line-height: 1.6;"></ol>
                        </div>
                        
                    </div>
                </div>
                <?php self::sidebar(); ?>
            </div>
            <?php self::footer(); ?>
        </div>
       <?php
    }
}
