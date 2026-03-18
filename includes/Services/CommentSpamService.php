<?php

namespace VulnTitan\Services;

use WP_Error;

class CommentSpamService
{
    protected const TOKEN_FIELD = 'vulntitan_comment_token';
    protected const HONEYPOT_FIELD = 'vulntitan_contact_hp';
    protected const DUPLICATE_PREFIX = 'vulntitan_cs_dup_';
    protected const RATE_LIMIT_PREFIX = 'vulntitan_cs_rate_';
    protected const MIN_TOKEN_AGE = 1;

    protected static bool $booted = false;

    /**
     * Cached decision for the current request so multi-step comment insertion
     * does not increment counters or emit duplicate logs.
     *
     * @var array<string,mixed>|null
     */
    protected static ?array $pendingDecision = null;

    public static function boot(): void
    {
        if (self::$booted) {
            return;
        }

        self::$booted = true;

        add_action('comment_form_after_fields', [__CLASS__, 'renderCommentFormFields']);
        add_action('comment_form_logged_in_after', [__CLASS__, 'renderCommentFormFields']);
        add_filter('preprocess_comment', [__CLASS__, 'captureCommentDecision'], 9);
        add_filter('rest_preprocess_comment', [__CLASS__, 'captureRestCommentDecision'], 10, 2);
        add_filter('pre_comment_approved', [__CLASS__, 'applyCommentDecision'], 10, 2);
    }

    public static function renderCommentFormFields(): void
    {
        if (!self::isEnabled()) {
            return;
        }

        $postId = 0;
        if (function_exists('get_the_ID')) {
            $postId = (int) get_the_ID();
        }

        echo '<p class="comment-form-vulntitan-honeypot" style="position:absolute;left:-9999px;top:auto;width:1px;height:1px;overflow:hidden;" aria-hidden="true">';
        echo '<label for="vulntitan-contact-hp">' . esc_html__('Leave this field empty', 'vulntitan') . '</label>';
        echo '<input type="text" id="vulntitan-contact-hp" name="' . esc_attr(self::HONEYPOT_FIELD) . '" value="" tabindex="-1" autocomplete="off" inputmode="text">';
        echo '</p>';
        echo '<input type="hidden" name="' . esc_attr(self::TOKEN_FIELD) . '" value="' . esc_attr(self::buildFormToken($postId)) . '">';
    }

    public static function captureCommentDecision(array $commentData): array
    {
        self::$pendingDecision = self::evaluateDecision($commentData, false);

        return $commentData;
    }

    /**
     * @param array<string,mixed> $preparedComment
     * @return array<string,mixed>
     */
    public static function captureRestCommentDecision(array $preparedComment, $request): array
    {
        self::$pendingDecision = self::evaluateDecision($preparedComment, true);

        return $preparedComment;
    }

    /**
     * @param int|string|WP_Error $approved
     * @param array<string,mixed> $commentData
     * @return int|string|WP_Error
     */
    public static function applyCommentDecision($approved, array $commentData)
    {
        if (is_wp_error($approved)) {
            return $approved;
        }

        $decision = self::$pendingDecision;
        if ($decision === null) {
            $decision = self::evaluateDecision($commentData, defined('REST_REQUEST') && REST_REQUEST);
            self::$pendingDecision = $decision;
        }

        if (($decision['action'] ?? 'allow') === 'allow') {
            return $approved;
        }

        if (($decision['action'] ?? '') !== 'block' && in_array($approved, ['spam', 'trash'], true)) {
            return $approved;
        }

        if (empty($decision['logged'])) {
            self::logDecision($decision, $commentData);
            self::$pendingDecision['logged'] = true;
            $decision['logged'] = true;
        }

        if (($decision['action'] ?? '') === 'block') {
            return new WP_Error(
                (string) ($decision['error_code'] ?? 'vulntitan_comment_spam_blocked'),
                (string) ($decision['message'] ?? __('Your comment was blocked by anti-spam protection.', 'vulntitan')),
                (int) ($decision['response_code'] ?? 403)
            );
        }

        return 0;
    }

    protected static function evaluateDecision(array $commentData, bool $isRest): array
    {
        $decision = self::allowDecision();

        if (!self::isEnabled() || !self::supportsCommentType($commentData)) {
            return $decision;
        }

        if (self::shouldBypass($commentData)) {
            return $decision;
        }

        $settings = FirewallService::getSettings();
        $commentContent = isset($commentData['comment_content']) ? (string) wp_unslash($commentData['comment_content']) : '';
        $normalizedContent = self::normalizeCommentContent($commentContent);
        $postId = (int) ($commentData['comment_post_ID'] ?? 0);
        $ipAddress = self::resolveIpAddress($commentData);
        $visitorKey = self::buildVisitorKey($commentData, $ipAddress);
        $rateWindowMinutes = max(1, (int) ($settings['submission_rate_limit_window_minutes'] ?? $settings['comment_rate_limit_window_minutes'] ?? 10));
        $rateCount = self::incrementRateCounter($visitorKey, $rateWindowMinutes);
        $maxAttempts = max(1, (int) ($settings['submission_rate_limit_attempts'] ?? $settings['comment_rate_limit_attempts'] ?? 3));

        if ($rateCount > $maxAttempts) {
            return self::buildDecision(
                'block',
                'comment_rate_limited',
                'ip_rate_limit',
                __('Comment submission rate limit exceeded.', 'vulntitan'),
                __('Too many comment attempts from your connection. Please wait before trying again.', 'vulntitan'),
                429,
                [
                    'post_id' => $postId,
                    'rate_count' => $rateCount,
                    'rate_limit' => $maxAttempts,
                    'window_minutes' => $rateWindowMinutes,
                ],
                [
                    'comment_hash' => self::buildCommentHash($normalizedContent),
                    'link_count' => self::countLinks($commentContent),
                ]
            );
        }

        $honeypotValue = self::readRequestField(self::HONEYPOT_FIELD);
        if ($honeypotValue !== '') {
            return self::buildDecision(
                'block',
                'comment_spam_blocked',
                'honeypot_filled',
                __('Blocked comment submission because the hidden honeypot field was filled.', 'vulntitan'),
                __('Your comment was blocked by anti-spam protection.', 'vulntitan'),
                403,
                [
                    'post_id' => $postId,
                    'rate_count' => $rateCount,
                    'window_minutes' => $rateWindowMinutes,
                ],
                [
                    'comment_hash' => self::buildCommentHash($normalizedContent),
                ]
            );
        }

        if (!$isRest) {
            $tokenValidation = self::validateFormToken((string) self::readRequestField(self::TOKEN_FIELD), $postId);
            if (!empty($tokenValidation['present']) && empty($tokenValidation['valid'])) {
                return self::buildDecisionFromSuspiciousAction(
                    (string) ($settings['comment_suspicious_action'] ?? 'hold'),
                    'invalid_form_token',
                    __('Comment form token validation failed.', 'vulntitan'),
                    [
                        'post_id' => $postId,
                        'rate_count' => $rateCount,
                        'window_minutes' => $rateWindowMinutes,
                    ],
                    [
                        'comment_hash' => self::buildCommentHash($normalizedContent),
                    ]
                );
            }

            $minSeconds = max(self::MIN_TOKEN_AGE, (int) ($settings['submission_min_submit_seconds'] ?? $settings['comment_min_submit_seconds'] ?? 3));
            $tokenAge = (int) ($tokenValidation['age'] ?? 0);
            if (!empty($tokenValidation['valid']) && $tokenAge > 0 && $tokenAge < $minSeconds) {
                return self::buildDecisionFromSuspiciousAction(
                    (string) ($settings['comment_suspicious_action'] ?? 'hold'),
                    'submitted_too_fast',
                    __('Comment was submitted faster than the configured minimum time threshold.', 'vulntitan'),
                    [
                        'post_id' => $postId,
                        'rate_count' => $rateCount,
                        'window_minutes' => $rateWindowMinutes,
                        'submitted_after_seconds' => $tokenAge,
                        'minimum_seconds' => $minSeconds,
                    ],
                    [
                        'comment_hash' => self::buildCommentHash($normalizedContent),
                    ]
                );
            }
        }

        if ($normalizedContent !== '') {
            $duplicateHits = self::markDuplicateFingerprint($postId, $visitorKey, $normalizedContent, $rateWindowMinutes);
            if ($duplicateHits > 1) {
                return self::buildDecisionFromSuspiciousAction(
                    (string) ($settings['comment_suspicious_action'] ?? 'hold'),
                    'duplicate_comment_hash',
                    __('Repeated duplicate comment content detected in the active protection window.', 'vulntitan'),
                    [
                        'post_id' => $postId,
                        'rate_count' => $rateCount,
                        'window_minutes' => $rateWindowMinutes,
                        'duplicate_hits' => $duplicateHits,
                    ],
                    [
                        'comment_hash' => self::buildCommentHash($normalizedContent),
                    ]
                );
            }
        }

        if (!self::isAuthenticatedCommenter($commentData)) {
            $linkCount = self::countLinks($commentContent);
            $maxLinks = max(0, (int) ($settings['submission_max_links'] ?? $settings['comment_max_links'] ?? 2));

            if ($linkCount > $maxLinks) {
                return self::buildDecisionFromSuspiciousAction(
                    (string) ($settings['comment_suspicious_action'] ?? 'hold'),
                    'too_many_links',
                    __('Comment contains more links than the configured threshold for guest commenters.', 'vulntitan'),
                    [
                        'post_id' => $postId,
                        'rate_count' => $rateCount,
                        'window_minutes' => $rateWindowMinutes,
                        'link_count' => $linkCount,
                        'max_links' => $maxLinks,
                    ],
                    [
                        'comment_hash' => self::buildCommentHash($normalizedContent),
                        'link_count' => $linkCount,
                    ]
                );
            }
        }

        return $decision;
    }

    protected static function allowDecision(): array
    {
        return [
            'action' => 'allow',
            'logged' => false,
        ];
    }

    protected static function buildDecisionFromSuspiciousAction(string $action, string $ruleId, string $reason, array $details, array $context): array
    {
        if ($action === 'block') {
            return self::buildDecision(
                'block',
                'comment_spam_blocked',
                $ruleId,
                $reason,
                __('Your comment was blocked by anti-spam protection.', 'vulntitan'),
                403,
                $details,
                $context
            );
        }

        return self::buildDecision(
            'hold',
            'comment_spam_held',
            $ruleId,
            $reason,
            __('Your comment is awaiting moderation.', 'vulntitan'),
            0,
            $details,
            $context
        );
    }

    protected static function buildDecision(
        string $action,
        string $eventType,
        string $ruleId,
        string $reason,
        string $message,
        int $responseCode,
        array $details,
        array $context
    ): array {
        $details['action'] = $action;

        return [
            'action' => $action,
            'event_type' => $eventType,
            'rule_group' => 'comment_spam',
            'rule_id' => $ruleId,
            'reason' => $reason,
            'message' => $message,
            'error_code' => 'vulntitan_' . $eventType,
            'response_code' => $responseCode,
            'details' => $details,
            'context' => $context,
            'logged' => false,
        ];
    }

    protected static function logDecision(array $decision, array $commentData): void
    {
        $ipAddress = self::resolveIpAddress($commentData);
        $eventType = (string) ($decision['event_type'] ?? 'comment_spam_blocked');
        $isBlocked = ($decision['action'] ?? '') === 'block';

        FirewallService::logEvent($eventType, [
            'event_source' => 'comment_shield',
            'event_action' => $isBlocked ? 'block' : 'log',
            'blocked' => $isBlocked ? 1 : 0,
            'response_code' => (int) ($decision['response_code'] ?? ($isBlocked ? 403 : 0)),
            'severity' => $isBlocked ? 4 : 2,
            'ip_address' => $ipAddress,
            'username' => self::resolveUsername($commentData),
            'request_method' => strtoupper((string) ($_SERVER['REQUEST_METHOD'] ?? 'POST')),
            'request_uri' => (string) ($_SERVER['REQUEST_URI'] ?? ''),
            'request_path' => (string) parse_url((string) ($_SERVER['REQUEST_URI'] ?? ''), PHP_URL_PATH),
            'rule_group' => (string) ($decision['rule_group'] ?? 'comment_spam'),
            'rule_id' => (string) ($decision['rule_id'] ?? ''),
            'reason' => (string) ($decision['reason'] ?? ''),
            'details' => $decision['details'] ?? [],
            'context' => $decision['context'] ?? [],
        ]);
    }

    protected static function isEnabled(): bool
    {
        $settings = FirewallService::getSettings();

        return !empty($settings['comment_shield_enabled']);
    }

    protected static function supportsCommentType(array $commentData): bool
    {
        $commentType = strtolower(trim((string) ($commentData['comment_type'] ?? 'comment')));

        return $commentType === '' || $commentType === 'comment';
    }

    protected static function shouldBypass(array $commentData): bool
    {
        if (function_exists('current_user_can') && current_user_can('moderate_comments')) {
            return true;
        }

        $userId = (int) ($commentData['user_id'] ?? $commentData['user_ID'] ?? 0);
        if ($userId <= 0 || !function_exists('get_userdata')) {
            return false;
        }

        $user = get_userdata($userId);

        return $user instanceof \WP_User && $user->has_cap('moderate_comments');
    }

    protected static function resolveIpAddress(array $commentData): string
    {
        $ipAddress = trim((string) ($commentData['comment_author_IP'] ?? ''));
        if ($ipAddress !== '') {
            return $ipAddress;
        }

        return FirewallService::detectClientIp();
    }

    protected static function resolveUsername(array $commentData): string
    {
        if (!empty($commentData['user_id']) && function_exists('get_userdata')) {
            $user = get_userdata((int) $commentData['user_id']);
            if ($user instanceof \WP_User) {
                return sanitize_user((string) $user->user_login, true);
            }
        }

        return sanitize_user((string) ($commentData['comment_author'] ?? ''), true);
    }

    protected static function buildVisitorKey(array $commentData, string $ipAddress): string
    {
        $parts = [
            (string) ($commentData['user_id'] ?? $commentData['user_ID'] ?? 0),
            strtolower(trim((string) wp_unslash($commentData['comment_author_email'] ?? ''))),
            $ipAddress,
            strtolower(trim((string) wp_unslash($commentData['comment_agent'] ?? ($_SERVER['HTTP_USER_AGENT'] ?? '')))),
        ];

        return sha1(implode('|', $parts));
    }

    protected static function incrementRateCounter(string $visitorKey, int $windowMinutes): int
    {
        $transientKey = self::RATE_LIMIT_PREFIX . substr($visitorKey, 0, 40);
        $data = get_transient($transientKey);

        if (!is_array($data)) {
            $data = [
                'count' => 0,
                'started_at' => time(),
            ];
        }

        $data['count'] = max(0, (int) ($data['count'] ?? 0)) + 1;
        $data['started_at'] = (int) ($data['started_at'] ?? time());

        set_transient($transientKey, $data, max(1, $windowMinutes) * MINUTE_IN_SECONDS);

        return (int) $data['count'];
    }

    protected static function markDuplicateFingerprint(int $postId, string $visitorKey, string $normalizedContent, int $windowMinutes): int
    {
        $contentHash = self::buildCommentHash($normalizedContent);
        if ($contentHash === '') {
            return 0;
        }

        $transientKey = self::DUPLICATE_PREFIX . substr(sha1($postId . '|' . $visitorKey . '|' . $contentHash), 0, 40);
        $count = (int) get_transient($transientKey);
        $count++;

        set_transient($transientKey, $count, max(1, $windowMinutes) * MINUTE_IN_SECONDS);

        return $count;
    }

    protected static function normalizeCommentContent(string $content): string
    {
        $content = wp_strip_all_tags($content);
        $content = strtolower(trim($content));
        $content = preg_replace('/\s+/u', ' ', $content);

        return is_string($content) ? $content : '';
    }

    protected static function buildCommentHash(string $normalizedContent): string
    {
        if ($normalizedContent === '') {
            return '';
        }

        return sha1($normalizedContent);
    }

    protected static function countLinks(string $content): int
    {
        if ($content === '') {
            return 0;
        }

        preg_match_all('/https?:\/\/|www\./i', $content, $matches);

        return is_array($matches[0] ?? null) ? count($matches[0]) : 0;
    }

    protected static function isAuthenticatedCommenter(array $commentData): bool
    {
        return !empty($commentData['user_id']) || !empty($commentData['user_ID']);
    }

    protected static function buildFormToken(int $postId): string
    {
        $timestamp = time();
        $payload = $timestamp . '|' . max(0, $postId);
        $signature = wp_hash($payload . '|' . self::TOKEN_FIELD);

        return $payload . '|' . $signature;
    }

    protected static function validateFormToken(string $rawToken, int $postId): array
    {
        $token = trim($rawToken);
        if ($token === '') {
            return [
                'present' => false,
                'valid' => false,
                'age' => 0,
            ];
        }

        $parts = explode('|', $token, 3);
        if (count($parts) !== 3) {
            return [
                'present' => true,
                'valid' => false,
                'age' => 0,
            ];
        }

        [$timestampRaw, $postIdRaw, $signature] = $parts;
        $timestamp = (int) $timestampRaw;
        $tokenPostId = (int) $postIdRaw;
        $expected = wp_hash($timestampRaw . '|' . $postIdRaw . '|' . self::TOKEN_FIELD);

        if ($timestamp <= 0 || $tokenPostId < 0 || !hash_equals($expected, $signature)) {
            return [
                'present' => true,
                'valid' => false,
                'age' => 0,
            ];
        }

        if ($postId > 0 && $tokenPostId > 0 && $postId !== $tokenPostId) {
            return [
                'present' => true,
                'valid' => false,
                'age' => 0,
            ];
        }

        return [
            'present' => true,
            'valid' => true,
            'age' => max(0, time() - $timestamp),
        ];
    }

    protected static function readRequestField(string $field): string
    {
        if (!isset($_REQUEST[$field])) {
            return '';
        }

        $value = wp_unslash($_REQUEST[$field]);
        if (!is_scalar($value) && $value !== null) {
            return '';
        }

        return trim((string) $value);
    }
}
