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

                        <div id="vulntitan-scan-results-container" class="vuln-mt-30" style="display:none; border: 1px solid #20252F; background-color: #0F151C; max-height: 400px; height: 100%; overflow-y: auto; padding:0 20px;">
                            <div id="vulntitan-scan-results" style="margin-top: 20px;"></div>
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
