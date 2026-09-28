<?php

namespace VulnTitan\Admin;

/** Optional, explicitly submitted feedback. Deactivation remains a core WordPress action. */
class DeactivationSurvey
{
    private const ACTION = 'vulntitan_deactivation_feedback';
    private const RECIPIENT = 'deactivated@vulntitan.com';

    public function register(): void
    {
        add_action('admin_enqueue_scripts', [$this, 'enqueueAssets']);
        // Render before footer scripts run, so the dialog exists when its script initializes.
        add_action('admin_footer', [$this, 'render']);
        add_action('wp_ajax_' . self::ACTION, [$this, 'submit']);
    }

    private function canSubmit(): bool
    {
        if (!current_user_can('deactivate_plugin', VULNTITAN_PLUGIN_BASENAME)) {
            return false;
        }

        return !is_plugin_active_for_network(VULNTITAN_PLUGIN_BASENAME)
            || current_user_can('manage_network_plugins');
    }

    public function enqueueAssets(string $hook): void
    {
        if ($hook !== 'plugins.php' || !$this->canSubmit()) {
            return;
        }

        $suffix = defined('VULNTITAN_DEVELOPMENT') && VULNTITAN_DEVELOPMENT ? '' : '.min';
        wp_enqueue_style(
            'vulntitan-deactivation-survey',
            VULNTITAN_PLUGIN_URL . '/assets/css/deactivation-survey.css',
            [],
            VULNTITAN_PLUGIN_VERSION
        );
        wp_enqueue_script(
            'vulntitan-deactivation-survey',
            VULNTITAN_PLUGIN_URL . '/assets/js/deactivation-survey' . $suffix . '.js',
            [],
            VULNTITAN_PLUGIN_VERSION,
            true
        );
        wp_localize_script('vulntitan-deactivation-survey', 'VulnTitanDeactivation', [
            'plugin' => VULNTITAN_PLUGIN_BASENAME,
            'ajaxUrl' => admin_url('admin-ajax.php'),
            'action' => self::ACTION,
            'nonce' => wp_create_nonce(self::ACTION),
            'sending' => __('Sending feedback…', 'vulntitan'),
        ]);
    }

    private static function reasons(): array
    {
        return [
            'one_time_scan' => __('I only needed a one-time scan.', 'vulntitan'),
            'scan_problem' => __('A scan did not work or took too long.', 'vulntitan'),
            'unclear_results' => __('The results were inaccurate or unclear.', 'vulntitan'),
            'performance_conflict' => __('The plugin slowed down my site or caused a conflict.', 'vulntitan'),
            'missing_feature' => __('A feature I need is missing.', 'vulntitan'),
            'another_plugin' => __('I am switching to another solution.', 'vulntitan'),
            'temporary' => __('I am temporarily deactivating it for testing.', 'vulntitan'),
            'other' => __('Other reason.', 'vulntitan'),
        ];
    }

    public function render(): void
    {
        $screen = get_current_screen();
        if (!$screen || !in_array($screen->id, ['plugins', 'plugins-network'], true) || !$this->canSubmit()) {
            return;
        }
        ?>
        <dialog id="vulntitan-deactivation-dialog" class="vulntitan-deactivation" aria-labelledby="vulntitan-deactivation-title" aria-describedby="vulntitan-deactivation-intro">
            <form id="vulntitan-deactivation-form">
                <div class="vulntitan-deactivation__content">
                <div class="vulntitan-deactivation__heading">
                    <div>
                        <p class="vulntitan-deactivation__brand">VulnTitan</p>
                        <h2 id="vulntitan-deactivation-title"><?php esc_html_e('Before you deactivate', 'vulntitan'); ?></h2>
                    </div>
                    <button type="button" class="vulntitan-deactivation__close" aria-label="<?php esc_attr_e('Cancel deactivation', 'vulntitan'); ?>">&times;</button>
                </div>
                <p id="vulntitan-deactivation-intro"><?php esc_html_e('Your feedback helps us improve VulnTitan. This survey is optional.', 'vulntitan'); ?></p>
                <fieldset>
                    <legend><?php esc_html_e('What is your main reason for deactivating?', 'vulntitan'); ?></legend>
                    <?php foreach (self::reasons() as $value => $label) : ?>
                        <label class="vulntitan-deactivation__reason">
                            <input type="radio" name="reason" value="<?php echo esc_attr($value); ?>" required>
                            <span><?php echo esc_html($label); ?></span>
                        </label>
                    <?php endforeach; ?>
                </fieldset>
                <label class="vulntitan-deactivation__details" for="vulntitan-deactivation-details"><?php esc_html_e('Anything else you would like us to know? (optional)', 'vulntitan'); ?></label>
                <textarea id="vulntitan-deactivation-details" name="details" rows="3" maxlength="2000" aria-describedby="vulntitan-deactivation-details-help"></textarea>
                <p id="vulntitan-deactivation-details-help" class="description"><?php esc_html_e('Please do not include passwords, personal information, or scan contents.', 'vulntitan'); ?></p>
                <div class="vulntitan-deactivation__privacy">
                    <p>
                        <?php
                        /* translators: %s: feedback email address. */
                        printf(esc_html__('By choosing “Send feedback & deactivate”, you agree to email your selected reason, comments, and the versions below to %s.', 'vulntitan'), esc_html(self::RECIPIENT));
                        ?>
                    </p>
                    <p class="vulntitan-deactivation__versions">
                        <?php echo esc_html(sprintf('VulnTitan %s · WordPress %s · PHP %s', VULNTITAN_PLUGIN_VERSION, get_bloginfo('version'), PHP_VERSION)); ?>
                    </p>
                    <p><?php esc_html_e('The email is sent through your site’s mail service. Its sender address and mail headers may identify your site. No feedback is sent when you skip.', 'vulntitan'); ?></p>
                    <a href="https://vulntitan.com/privacy" target="_blank" rel="noopener noreferrer"><?php esc_html_e('Privacy policy', 'vulntitan'); ?></a>
                </div>
                <p id="vulntitan-deactivation-status" role="status" aria-live="polite"></p>
                </div>
                <div class="vulntitan-deactivation__actions">
                    <button type="submit" class="button button-primary"><?php esc_html_e('Send feedback & deactivate', 'vulntitan'); ?></button>
                    <a id="vulntitan-deactivation-skip" class="button" href="#"><?php esc_html_e('Skip & deactivate', 'vulntitan'); ?></a>
                </div>
            </form>
        </dialog>
        <?php
    }

    public function submit(): void
    {
        if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
            wp_send_json_error(['message' => __('POST is required.', 'vulntitan')], 405);
        }
        if (!$this->canSubmit()) {
            wp_send_json_error(['message' => __('You cannot deactivate this plugin.', 'vulntitan')], 403);
        }
        check_ajax_referer(self::ACTION, 'nonce');

        // Only the explicit send action supplies consent; opening or skipping does not.
        if (!isset($_POST['consent']) || $_POST['consent'] !== '1') {
            wp_send_json_error(['message' => __('Feedback consent is required.', 'vulntitan')], 400);
        }
        $reason = isset($_POST['reason']) && is_string($_POST['reason'])
            ? sanitize_key(wp_unslash($_POST['reason'])) : '';
        if (!isset(self::reasons()[$reason])) {
            wp_send_json_error(['message' => __('Please select a reason.', 'vulntitan')], 400);
        }
        if (isset($_POST['details']) && (!is_string($_POST['details']) || strlen($_POST['details']) > 12000)) {
            wp_send_json_error(['message' => __('The comment is too long or invalid.', 'vulntitan')], 400);
        }
        $details = isset($_POST['details']) ? sanitize_textarea_field(wp_unslash($_POST['details'])) : '';
        if (function_exists('mb_substr')) {
            $details = mb_substr($details, 0, 2000);
        } else {
            $details = wp_check_invalid_utf8(substr($details, 0, 2000), true);
        }

        // Local, per-administrator cooldown prevents repeated clicks from sending duplicate mail.
        $lock = 'vulntitan_feedback_' . get_current_user_id();
        if (get_transient($lock)) {
            wp_send_json_error(['message' => __('Feedback was already submitted recently.', 'vulntitan')], 429);
        }
        set_transient($lock, 1, MINUTE_IN_SECONDS);

        $body = implode("\n", [
            'VulnTitan deactivation feedback',
            '',
            'Reason code: ' . $reason,
            'Reason: ' . self::reasons()[$reason],
            '',
            'Comment:',
            $details !== '' ? $details : '(No comment provided)',
            '',
            'VulnTitan version: ' . VULNTITAN_PLUGIN_VERSION,
            'WordPress version: ' . get_bloginfo('version'),
            'PHP version: ' . PHP_VERSION,
            '',
            'The administrator explicitly chose to send this feedback before deactivation.',
            'This feedback does not confirm that the plugin was deleted or permanently abandoned.',
        ]);

        try {
            $sent = wp_mail(self::RECIPIENT, '[VulnTitan] Deactivation feedback: ' . $reason, $body, ['Content-Type: text/plain; charset=UTF-8']);
        } catch (\Throwable $error) {
            $sent = false;
        }

        if (!$sent) {
            wp_send_json_error(['message' => __('Feedback could not be sent. You can still deactivate VulnTitan.', 'vulntitan')], 500);
        }
        wp_send_json_success();
    }
}
