<?php

namespace VulnTitan\Admin\Pages;

class Upgrade extends TemplateParts
{
    public static function render() { ?>
        <div class="wrap vulntitan-wrapper">
            <div class="vulntitan-layout">
                <div class="vulntitan-main">
                    <?php self::header(); ?>

                    <div class="vultitan-upgrade-section">
                        <h1 class="vultitan-upgrade-title">🚀 Upgrade to VulnTitan PRO</h1>
                        <p class="vultitan-upgrade-subtitle">Unlock advanced protection, automation, and premium features for your site.</p>

                        <div class="vultitan-comparison-table">
                            <table>
                                <thead>
                                    <tr>
                                        <th>Feature</th>
                                        <th>Free</th>
                                        <th>PRO</th>
                                    </tr>
                                </thead>
                                <tbody>
                                    <tr><td>🔍 Vulnerability Scanning</td><td>✅</td><td>✅</td></tr>
                                    <tr><td>🧬 File Integrity Scanner</td><td>✅ (Limited)</td><td>✅</td></tr>
                                    <tr><td>🛡 Malware Scanner</td><td>✅ (Limited)</td><td>✅</td></tr>
                                    <tr><td>🕒 Scheduled Auto-Scans</td><td>❌</td><td>✅</td></tr>
                                    <tr><td>📧 Email Alerts</td><td>❌</td><td>✅</td></tr>
                                    <tr><td>📄 PDF Report Generation</td><td>❌</td><td>✅</td></tr>
                                    <tr><td>📜 Scan History</td><td>❌</td><td>✅</td></tr>
                                    <tr><td>🧠 AI-Powered Vulnerability Insights</td><td>❌</td><td>✅</td></tr>
                                    <tr><td>☁️ Cloud-Based Scan Storage</td><td>❌</td><td>✅</td></tr>
                                    <tr><td>🧰 Premium Support</td><td>❌</td><td>✅</td></tr>
                                </tbody>
                            </table>
                        </div>

                        <div class="vultitan-upgrade-benefits">
                            <h2>💡 Why Go PRO?</h2>
                            <ul>
                                <li>✔️ Detect malware before it causes damage</li>
                                <li>✔️ Automatically scan your site daily or weekly</li>
                                <li>✔️ Receive email alerts when something changes</li>
                                <li>✔️ Download PDF security reports for clients</li>
                                <li>✔️ Get insights with AI vulnerability summaries</li>
                            </ul>
                        </div>

                        <div class="vultitan-upgrade-cta">
                            <h2>🔓 Get Full Protection Now</h2>
                            <p>Starting from just $4.99/month</p>
                            <a href="https://vulntitan.com/vulntitan-pro/?utm_source=plugin-free&utm_medium=upgrade-page&utm_campaign=vulntitan-upgrade"
                            class="vultitan-btn-upgrade" target="_blank">
                                Upgrade to PRO →
                            </a>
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
