<?php

namespace VulnTitan\Services;

if (!defined('ABSPATH')) {
    exit;
}

/** An index of lockouts; the protection transients remain the source of truth. */
class FirewallIpService
{
    protected static array $ready = [];

    protected static function table(): string
    {
        global $wpdb;
        return $wpdb->prefix . 'vulntitan_ip_lockouts';
    }

    protected static function timezone(): \DateTimeZone
    {
        if (function_exists('wp_timezone')) {
            return wp_timezone();
        }
        $name = (string) get_option('timezone_string', '');
        if ($name === '') {
            $minutes = (int) round((float) get_option('gmt_offset', 0) * 60);
            $name = sprintf('%s%02d:%02d', $minutes < 0 ? '-' : '+', intdiv(abs($minutes), 60), abs($minutes) % 60);
        }
        try {
            return new \DateTimeZone($name);
        } catch (\Exception $exception) {
            return new \DateTimeZone('UTC');
        }
    }

    protected static function localTime(int $timestamp): string
    {
        return (new \DateTimeImmutable('@' . $timestamp))->setTimezone(self::timezone())->format('Y-m-d H:i:s');
    }

    protected static function ensureTable(): bool
    {
        global $wpdb;
        $table = self::table();
        if (array_key_exists($table, self::$ready)) {
            return self::$ready[$table];
        }
        $exists = $wpdb->get_var($wpdb->prepare('SHOW TABLES LIKE %s', $wpdb->esc_like($table))) === $table;
        if (!$exists || (int) get_option('vulntitan_ip_schema_version', 0) < 1) {
            require_once ABSPATH . 'wp-admin/includes/upgrade.php';
            $collate = $wpdb->get_charset_collate();
            dbDelta("CREATE TABLE {$table} (
                ip_address varchar(45) NOT NULL,
                scope varchar(16) NOT NULL,
                user_id bigint(20) unsigned NOT NULL DEFAULT 0,
                reason varchar(255) NOT NULL DEFAULT '',
                started_at bigint(20) unsigned NOT NULL DEFAULT 0,
                until_at bigint(20) unsigned NOT NULL DEFAULT 0,
                resolved_at bigint(20) unsigned NOT NULL DEFAULT 0,
                resolution varchar(24) NOT NULL DEFAULT '',
                PRIMARY KEY  (ip_address,scope,user_id),
                KEY resolved_at (resolved_at),
                KEY until_at (until_at)
            ) {$collate};");
            self::$ready[$table] = $wpdb->get_var($wpdb->prepare('SHOW TABLES LIKE %s', $wpdb->esc_like($table))) === $table;
            if (self::$ready[$table]) {
                self::importExistingLocks();
                update_option('vulntitan_ip_schema_version', 1, false);
            }
        } else {
            self::$ready[$table] = true;
        }
        return self::$ready[$table];
    }

    protected static function importExistingLocks(): void
    {
        if (!FirewallService::ensureTable()) {
            return;
        }
        global $wpdb;
        $events = FirewallService::getTableName();
        // Login lockouts last at most four hours. Do not depend on the feed's 120-row limit.
        $since = gmdate('Y-m-d H:i:s', time() - 4 * HOUR_IN_SECONDS);
        $lastId = (int) $wpdb->get_var("SELECT MAX(id) FROM {$events}");
        $afterId = 0;
        // Bound PHP memory while still migrating locks outside the recent feed.
        do {
            $rows = (array) $wpdb->get_results($wpdb->prepare(
                "SELECT id, ip_address, user_id, rule_group, reason, created_at FROM {$events}
                 WHERE id > %d AND id <= %d AND created_at >= %s AND (event_type = 'login_lockout' OR rule_group = 'two_factor') ORDER BY id ASC LIMIT 200",
                $afterId, $lastId, $since
            ), ARRAY_A);
            foreach ($rows as $row) {
                $afterId = (int) $row['id'];
                $scope = $row['rule_group'] === 'two_factor' ? 'two_factor' : 'login';
                $userId = $scope === 'two_factor' ? (int) $row['user_id'] : 0;
                $until = self::lockUntil((string) $row['ip_address'], $scope, $userId);
                if ($until > time()) {
                    self::record((string) $row['ip_address'], $scope, $userId, $until, (string) $row['reason'], (int) strtotime($row['created_at'] . ' UTC'));
                }
            }
        } while (count($rows) === 200);
    }

    public static function record(string $ip, string $scope, int $userId, int $until, string $reason, int $started = 0, bool $onlyIfMissing = false): void
    {
        if (!filter_var($ip, FILTER_VALIDATE_IP) || !in_array($scope, ['login', 'two_factor'], true) || !self::ensureTable()) {
            return;
        }
        global $wpdb;
        if ($onlyIfMissing) {
            $table = self::table();
            $wpdb->query($wpdb->prepare("INSERT IGNORE INTO {$table} (ip_address, scope, user_id, reason, started_at, until_at) VALUES (%s, %s, %d, %s, %d, %d)",
                $ip, $scope, $scope === 'login' ? 0 : $userId, sanitize_text_field($reason), $started ?: time(), $until));
            return;
        }
        $wpdb->replace(self::table(), [
            'ip_address' => $ip, 'scope' => $scope, 'user_id' => $scope === 'login' ? 0 : $userId,
            'reason' => substr(sanitize_text_field($reason), 0, 255),
            'started_at' => $started ?: time(), 'until_at' => $until, 'resolved_at' => 0, 'resolution' => '',
        ], ['%s', '%s', '%d', '%s', '%d', '%d', '%d', '%s']);
    }

    protected static function lockUntil(string $ip, string $scope, int $userId): int
    {
        if ($scope === 'two_factor') {
            return LoginSecurityService::getIpLockoutUntil($userId, $ip);
        }
        $lock = get_transient('vulntitan_fw_lock_' . md5($ip));
        return is_array($lock) ? (int) ($lock['until'] ?? 0) : 0;
    }

    public static function getState(string $ip, int $userId = 0): array
    {
        $valid = (bool) filter_var($ip, FILTER_VALIDATE_IP);
        $loginUntil = $valid ? self::lockUntil($ip, 'login', 0) : 0;
        $twoFactorUntil = $valid && $userId > 0 ? self::lockUntil($ip, 'two_factor', $userId) : 0;
        $settings = FirewallService::getSettings();
        return [
            'valid' => $valid,
            'login_locked' => $loginUntil > time(),
            'login_enforced' => !empty($settings['enabled']) && !empty($settings['login_protection_enabled']) && !FirewallService::isLockoutIpAllowlisted($ip),
            'login_until' => $loginUntil > time() ? gmdate('c', $loginUntil) : '',
            'two_factor_locked' => $twoFactorUntil > time(),
            'two_factor_until' => $twoFactorUntil > time() ? gmdate('c', $twoFactorUntil) : '',
            'login_until_local' => $loginUntil > time() ? self::localTime($loginUntil) : '',
            'two_factor_until_local' => $twoFactorUntil > time() ? self::localTime($twoFactorUntil) : '',
            'login_whitelisted' => $valid && FirewallService::isLockoutIpAllowlisted($ip),
            'xmlrpc_whitelisted' => $valid && FirewallService::isXmlrpcIpAllowlisted($ip),
        ];
    }

    public static function resolve(string $ip, string $scope, int $userId, string $resolution, bool $overwrite = false): void
    {
        if (!self::ensureTable()) {
            return;
        }
        global $wpdb;
        $where = ['ip_address' => $ip, 'scope' => $scope, 'user_id' => $userId];
        if (!$overwrite) {
            $where['resolved_at'] = 0;
        }
        $wpdb->update(self::table(), ['resolved_at' => time(), 'resolution' => $resolution], $where);
    }

    public static function unblock(string $ip, string $scope = 'login', int $userId = 0): bool
    {
        $until = self::lockUntil($ip, $scope, $userId);
        if ($until > time()) {
            self::record($ip, $scope, $userId, $until, $scope === 'login' ? 'IP locked due to repeated failed logins.' : 'Too many invalid two-factor verification attempts.', 0, true);
        }
        if ($until > 0 && $until <= time()) {
            self::resolve($ip, $scope, $userId, 'expired');
        }
        if ($scope === 'two_factor') {
            LoginSecurityService::clearIpLockout($userId, $ip);
        } else {
            FirewallService::clearLoginLockout($ip);
        }
        if (self::lockUntil($ip, $scope, $userId) > time()) {
            return false;
        }
        if ($until > time()) {
            self::resolve($ip, $scope, $userId, 'unblocked', true);
            FirewallService::logEvent('ip_unblocked', ['ip_address' => $ip, 'user_id' => $userId,
                'event_source' => 'admin', 'reason' => 'Administrator cleared the IP lockout.',
                'details' => ['scope' => $scope, 'actor_user_id' => get_current_user_id()]]);
        }
        return true;
    }

    public static function getManagementData(): array
    {
        $settings = FirewallService::getSettings();
        $data = ['available' => self::ensureTable(), 'blocked' => [], 'whitelisted' => [], 'resolved' => [],
            'path_exceptions' => $settings['waf_whitelist_paths'], 'timezone' => self::timezone()->getName()];
        foreach (['login' => 'lockout_allowlist_ips', 'xmlrpc' => 'xmlrpc_allowlist_ips'] as $scope => $key) {
            foreach ($settings[$key] as $ip) {
                $data['whitelisted'][] = ['ip_address' => $ip, 'scope' => $scope];
            }
        }
        if (!$data['available']) {
            return $data;
        }
        global $wpdb;
        $table = self::table();
        $rows = $wpdb->get_results("SELECT * FROM {$table} WHERE resolved_at = 0 ORDER BY started_at DESC", ARRAY_A);
        if (!is_array($rows)) {
            $data['available'] = false;
            return $data;
        }
        foreach ($rows as $row) {
            $until = self::lockUntil($row['ip_address'], $row['scope'], (int) $row['user_id']);
            if ($until <= time()) {
                self::resolve($row['ip_address'], $row['scope'], (int) $row['user_id'], (int) $row['until_at'] <= time() ? 'expired' : 'cleared');
                continue;
            }
            $row['until'] = gmdate('c', $until);
            $row['until_local'] = self::localTime($until);
            $row['started'] = gmdate('c', (int) $row['started_at']);
            $row['enforced'] = $row['scope'] !== 'login' || (!empty($settings['enabled']) && !empty($settings['login_protection_enabled']) && !FirewallService::isLockoutIpAllowlisted($row['ip_address']));
            $data['blocked'][] = $row;
        }
        // Match event retention for resolved entries; active locks survive clearing event logs.
        $wpdb->query($wpdb->prepare("DELETE FROM {$table} WHERE resolved_at > 0 AND resolved_at < %d", time() - (int) $settings['log_retention_days'] * DAY_IN_SECONDS));
        $rows = $wpdb->get_results("SELECT * FROM {$table} WHERE resolved_at > 0 ORDER BY resolved_at DESC LIMIT 50", ARRAY_A);
        foreach ((array) $rows as $row) {
            $row['resolved'] = gmdate('c', (int) $row['resolved_at']);
            $row['resolved_local'] = self::localTime((int) $row['resolved_at']);
            $row['currently_locked'] = self::lockUntil($row['ip_address'], $row['scope'], (int) $row['user_id']) > time();
            $data['resolved'][] = $row;
        }
        return $data;
    }
}
