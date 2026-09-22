<?php

namespace VulnTitan\Services;

class LoginAccessService
{
    protected const PUBLIC_ADMIN_SCRIPTS = [
        'admin-ajax.php',
        'admin-post.php',
        'load-scripts.php',
        'load-styles.php',
    ];

    protected static bool $booted = false;
    protected static bool $customLoginRequest = false;
    protected static bool $customLoginContextPrimed = false;

    public static function boot(): void
    {
        if (self::$booted) {
            return;
        }

        self::$booted = true;
        self::primeCustomLoginRequestContext();

        add_action('init', [__CLASS__, 'interceptRequests'], 0);
        add_action('wp_loaded', [__CLASS__, 'maybeRenderCustomLogin'], 0);
        add_filter('site_url', [__CLASS__, 'filterSiteUrl'], 10, 4);
        add_filter('network_site_url', [__CLASS__, 'filterNetworkSiteUrl'], 10, 3);
        add_filter('login_url', [__CLASS__, 'replaceGeneratedLoginUrl'], 10, 3);
        add_filter('logout_url', [__CLASS__, 'replaceGeneratedLoginUrl'], 10, 2);
        add_filter('lostpassword_url', [__CLASS__, 'replaceGeneratedLoginUrl'], 10, 2);
        add_filter('register_url', [__CLASS__, 'replaceGeneratedLoginUrl']);
        add_filter('lostpassword_redirect', [__CLASS__, 'filterLostPasswordRedirect']);
        add_filter('wp_redirect', [__CLASS__, 'replaceGeneratedLoginUrl'], 10, 2);
    }

    public static function interceptRequests(): void
    {
        if (!FirewallService::isCustomLoginEnabled()) {
            return;
        }

        if ((defined('WP_CLI') && WP_CLI) || (defined('XMLRPC_REQUEST') && XMLRPC_REQUEST)) {
            return;
        }

        $requestPath = self::getCurrentRequestPath();
        if ($requestPath === '') {
            return;
        }

        if (self::isCustomLoginPath($requestPath)) {
            self::markCustomLoginRequest();
            return;
        }

        if (self::isDefaultLoginPath($requestPath)) {
            self::denyAccess(
                'default_login_path',
                'Blocked direct access to the default WordPress login path.',
                'wp-login.php'
            );
        }

        if (self::isProtectedAdminPath($requestPath)) {
            self::denyAccess(
                'default_admin_path',
                'Blocked direct access to the default WordPress admin path for a logged-out visitor.',
                'wp-admin'
            );
        }
    }

    public static function maybeRenderCustomLogin(): void
    {
        if (!self::$customLoginRequest) {
            return;
        }

        self::maybeRedirectCanonicalCustomLoginPath();
        self::primeCustomLoginContext();

        global $pagenow, $action, $error, $interim_login, $user_login;

        $pagenow = 'wp-login.php';
        $action = is_string($action ?? null) && $action !== '' ? $action : 'login';
        $error = is_string($error ?? null) ? $error : '';
        $interim_login = $interim_login ?? false;
        $user_login = is_string($user_login ?? null) ? $user_login : '';

        require_once ABSPATH . 'wp-login.php';
        exit;
    }

    public static function filterSiteUrl($url, $path, $scheme, $blogId)
    {
        if (!FirewallService::isCustomLoginEnabled() || !is_string($path)) {
            return $url;
        }

        $replacement = self::buildCustomLoginUrlFromPath($path, is_string($scheme) ? $scheme : 'login');

        return $replacement !== '' ? $replacement : $url;
    }

    public static function filterNetworkSiteUrl($url, $path, $scheme)
    {
        if (!FirewallService::isCustomLoginEnabled() || !is_string($path)) {
            return $url;
        }

        $replacement = self::buildCustomLoginUrlFromPath($path, is_string($scheme) ? $scheme : 'login', true);

        return $replacement !== '' ? $replacement : $url;
    }

    public static function replaceGeneratedLoginUrl($url)
    {
        if (!FirewallService::isCustomLoginEnabled() || !is_string($url) || $url === '') {
            return $url;
        }

        $relativeMatch = [];
        $relativePattern = self::getRelativeLoginUrlPattern();
        if ($relativePattern !== '' && preg_match($relativePattern, $url, $relativeMatch)) {
            $queryArgs = [];
            if (!empty($relativeMatch[1])) {
                parse_str((string) $relativeMatch[1], $queryArgs);
            }

            $customUrl = FirewallService::getCustomLoginUrl($queryArgs);
            if ($customUrl === '') {
                return $url;
            }

            if (!empty($relativeMatch[2])) {
                $customUrl .= '#' . (string) $relativeMatch[2];
            }

            return $customUrl;
        }

        $parts = wp_parse_url($url);
        if (!is_array($parts)) {
            return $url;
        }

        $requestPath = self::stripSiteBasePath((string) ($parts['path'] ?? ''));
        if (!self::isLoginRewriteCandidatePath($requestPath)) {
            return $url;
        }

        $scheme = (string) ($parts['scheme'] ?? '');
        $customUrl = FirewallService::getCustomLoginUrl([], $scheme !== '' ? $scheme : 'login');
        if ($customUrl === '') {
            return $url;
        }

        if (!empty($parts['query'])) {
            parse_str((string) $parts['query'], $queryArgs);
            if ($queryArgs) {
                $customUrl = add_query_arg($queryArgs, $customUrl);
            }
        }

        if (!empty($parts['fragment'])) {
            $customUrl .= '#' . (string) $parts['fragment'];
        }

        return $customUrl;
    }

    public static function filterLostPasswordRedirect($redirectTo)
    {
        if (!FirewallService::isCustomLoginEnabled()) {
            return $redirectTo;
        }

        if (!is_string($redirectTo) || trim($redirectTo) === '') {
            return FirewallService::getCustomLoginUrl([
                'checkemail' => 'confirm',
            ]);
        }

        return self::replaceGeneratedLoginUrl($redirectTo);
    }

    protected static function buildCustomLoginUrlFromPath(string $path, string $scheme = 'login', bool $network = false): string
    {
        $pattern = self::getRelativeLoginUrlPattern();
        $matches = [];

        if ($pattern === '' || !preg_match($pattern, ltrim($path, '/'), $matches)) {
            return '';
        }

        $slug = FirewallService::getCustomLoginSlug();
        if ($slug === '') {
            return '';
        }

        $customUrl = $network && function_exists('network_home_url')
            ? network_home_url('/' . user_trailingslashit($slug), $scheme)
            : FirewallService::getCustomLoginUrl([], $scheme);

        if ($customUrl === '') {
            return '';
        }

        $queryString = isset($matches[1]) ? (string) $matches[1] : '';
        if ($queryString !== '') {
            parse_str($queryString, $queryArgs);
            if ($queryArgs) {
                $customUrl = add_query_arg($queryArgs, $customUrl);
            }
        }

        return $customUrl;
    }

    protected static function primeCustomLoginRequestContext(): void
    {
        if (!FirewallService::isCustomLoginEnabled()) {
            return;
        }

        if ((defined('WP_CLI') && WP_CLI) || (defined('XMLRPC_REQUEST') && XMLRPC_REQUEST)) {
            return;
        }

        $requestPath = self::getCurrentRequestPath();
        if ($requestPath === '' || !self::isCustomLoginPath($requestPath)) {
            return;
        }

        self::markCustomLoginRequest();
    }

    protected static function markCustomLoginRequest(): void
    {
        self::$customLoginRequest = true;
        self::primeCustomLoginContext();
    }

    protected static function primeCustomLoginContext(): void
    {
        if (self::$customLoginContextPrimed) {
            return;
        }

        self::$customLoginContextPrimed = true;

        global $pagenow;

        $pagenow = 'wp-login.php';

        $scriptPath = self::getWpLoginScriptPath();
        if ($scriptPath !== '') {
            $_SERVER['SCRIPT_NAME'] = $scriptPath;
            $_SERVER['PHP_SELF'] = $scriptPath;
        }
    }

    protected static function maybeRedirectCanonicalCustomLoginPath(): void
    {
        if (!get_option('permalink_structure')) {
            return;
        }

        if (strtoupper((string) ($_SERVER['REQUEST_METHOD'] ?? 'GET')) !== 'GET') {
            return;
        }

        $requestPath = self::getCurrentRequestPath();
        $canonicalPath = self::stripSiteBasePath((string) wp_parse_url(FirewallService::getCustomLoginUrl(), PHP_URL_PATH));
        if ($requestPath === '' || $canonicalPath === '') {
            return;
        }

        if ($requestPath === $canonicalPath || untrailingslashit($requestPath) !== untrailingslashit($canonicalPath)) {
            return;
        }

        $redirectUrl = FirewallService::getCustomLoginUrl();
        $queryString = (string) ($_SERVER['QUERY_STRING'] ?? '');
        if ($queryString !== '') {
            $redirectUrl .= '?' . $queryString;
        }

        wp_safe_redirect($redirectUrl);
        exit;
    }

    protected static function getRelativeLoginUrlPattern(): string
    {
        $slug = trim(FirewallService::getCustomLoginSlug(), '/');
        $prefix = '';

        if ($slug !== '') {
            $prefix = '(?:' . preg_quote($slug, '~') . '/)?';
        }

        return '~^/?' . $prefix . 'wp-login\.php(?:\?([^#]*))?(?:#(.*))?$~i';
    }

    protected static function isCustomLoginPath(string $requestPath): bool
    {
        $slug = trim(FirewallService::getCustomLoginSlug(), '/');
        if ($slug === '') {
            return false;
        }

        return trim($requestPath, '/') === $slug;
    }

    protected static function isDefaultLoginPath(string $requestPath): bool
    {
        $normalized = strtolower($requestPath);

        return $normalized === '/wp-login.php' || strpos($normalized, '/wp-login.php') === 0;
    }

    protected static function isLoginRewriteCandidatePath(string $requestPath): bool
    {
        if (self::isDefaultLoginPath($requestPath)) {
            return true;
        }

        $slug = trim(FirewallService::getCustomLoginSlug(), '/');
        if ($slug === '') {
            return false;
        }

        $normalized = strtolower('/' . ltrim($requestPath, '/'));
        $nestedPath = '/' . strtolower($slug) . '/wp-login.php';

        return $normalized === $nestedPath || strpos($normalized, $nestedPath . '?') === 0 || strpos($normalized, $nestedPath . '/') === 0;
    }

    protected static function isProtectedAdminPath(string $requestPath): bool
    {
        if (is_user_logged_in()) {
            return false;
        }

        $normalized = strtolower($requestPath);
        if ($normalized !== '/wp-admin' && $normalized !== '/wp-admin/' && strpos($normalized, '/wp-admin/') !== 0) {
            return false;
        }

        if ((function_exists('wp_doing_ajax') && wp_doing_ajax()) || (defined('DOING_CRON') && DOING_CRON)) {
            return false;
        }

        if (preg_match('#^/wp-admin/(?:css|images|js)/#', $normalized)) {
            return false;
        }

        if (preg_match('/\.(?:css|js|png|gif|svg|jpg|jpeg|webp|woff2?|ttf|eot)$/', $normalized)) {
            return false;
        }

        $scriptName = strtolower(basename((string) ($_SERVER['SCRIPT_NAME'] ?? '')));

        return !in_array($scriptName, self::PUBLIC_ADMIN_SCRIPTS, true);
    }

    protected static function getCurrentRequestPath(): string
    {
        $requestUri = (string) ($_SERVER['REQUEST_URI'] ?? '');
        if ($requestUri === '') {
            return '';
        }

        $path = (string) (parse_url($requestUri, PHP_URL_PATH) ?: '');

        return self::stripSiteBasePath($path);
    }

    protected static function stripSiteBasePath(string $path): string
    {
        $normalizedPath = '/' . ltrim($path, '/');
        $sitePath = (string) wp_parse_url(home_url('/'), PHP_URL_PATH);
        $sitePath = '/' . trim($sitePath, '/');
        $sitePath = $sitePath === '//' ? '/' : $sitePath;

        if ($sitePath !== '/' && strpos($normalizedPath, $sitePath) === 0) {
            $normalizedPath = substr($normalizedPath, strlen($sitePath));
        }

        if ($normalizedPath === '' || $normalizedPath === false) {
            return '/';
        }

        return '/' . ltrim($normalizedPath, '/');
    }

    protected static function getWpLoginScriptPath(): string
    {
        $sitePath = (string) wp_parse_url(site_url('/'), PHP_URL_PATH);
        $sitePath = '/' . trim($sitePath, '/');
        $sitePath = $sitePath === '//' ? '/' : $sitePath;

        if ($sitePath === '/') {
            return '/wp-login.php';
        }

        return rtrim($sitePath, '/') . '/wp-login.php';
    }

    protected static function denyAccess(string $ruleId, string $reason, string $matchedPattern): void
    {
        FirewallService::logEvent('request_blocked', [
            'ip_address' => FirewallService::detectClientIp(),
            'reason' => $reason,
            'request_uri' => (string) ($_SERVER['REQUEST_URI'] ?? ''),
            'event_source' => 'login_access',
            'rule_group' => 'login_access',
            'rule_id' => $ruleId,
            'matched_pattern' => $matchedPattern,
            'response_code' => 404,
            'blocked' => 1,
            'details' => [
                'request_path' => self::getCurrentRequestPath(),
            ],
        ]);

        self::renderNotFound();
    }

    protected static function renderNotFound(): void
    {
        $charset = function_exists('get_bloginfo') ? (string) get_bloginfo('charset') : 'UTF-8';
        $homeUrl = function_exists('home_url') ? (string) home_url('/') : '/';
        $brandUrl = 'https://vulntitan.com';
        $logoUrl = defined('VULNTITAN_PLUGIN_URL')
            ? trailingslashit(VULNTITAN_PLUGIN_URL) . 'assets/img/vulntitan-logo-2.png'
            : '';

        $styles = <<<'CSS'
:root{color-scheme:light}
*{box-sizing:border-box}
html{font-size:16px}
body{margin:0;min-height:100vh;min-height:100svh;display:flex;align-items:center;justify-content:center;padding:32px 20px;background:#f7f8fc;color:#202537;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;-webkit-font-smoothing:antialiased}
.vt404{width:100%;max-width:760px;border:1px solid #e1e5ee;border-radius:16px;background:#fff;box-shadow:0 12px 40px rgba(32,37,55,.04);overflow:hidden}
.vt404-topbar{display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:16px;padding:22px 28px;border-bottom:1px solid #e1e5ee}
.vt404-brand{display:flex;align-items:center;gap:11px;min-width:0}
.vt404-brand img{display:block;width:36px;height:auto}
.vt404-brand-kicker{display:block;margin-bottom:3px;font-size:10px;letter-spacing:.12em;text-transform:uppercase;color:#646b7c;font-weight:600}
.vt404-brand-site{display:block;font-size:20px;line-height:1.1;font-weight:750;letter-spacing:-.03em;color:#202537}
.vt404-status{display:inline-flex;align-items:center;gap:7px;padding:7px 11px;border-radius:6px;border:1px solid #d7defc;background:#eef1ff;font-size:12px;font-weight:600;color:#3858e9}
.vt404-status-dot{width:6px;height:6px;border-radius:50%;background:#3858e9}
.vt404-body{padding:44px 28px 40px;text-align:center}
.vt404-symbol{display:flex;align-items:center;justify-content:center;width:64px;height:64px;margin:0 auto 22px;border:1px solid #d7defc;border-radius:16px;background:#eef1ff;color:#3858e9}
.vt404-symbol svg{width:32px;height:32px}
.vt404-eyebrow{font-size:11px;font-weight:700;letter-spacing:.12em;text-transform:uppercase;color:#3858e9}
.vt404-code{margin:10px 0 0;font-size:clamp(3rem,9vw,4.25rem);line-height:1.08;font-weight:750;letter-spacing:-.055em;color:#202537}
.vt404-title{margin:14px 0 12px;font-size:clamp(1.2rem,3vw,1.4rem);line-height:1.3;font-weight:600;letter-spacing:-.02em}
.vt404-text{margin:0 auto;max-width:28rem;font-size:15px;line-height:1.75;color:#646b7c}
.vt404-chips{display:flex;flex-wrap:wrap;justify-content:center;gap:8px;margin-top:22px}
.vt404-chip{display:inline-flex;align-items:center;padding:6px 10px;border-radius:6px;border:1px solid #e1e5ee;background:#f7f8fc;font-size:11px;font-weight:500;color:#535d73}
.vt404-actions{display:flex;flex-wrap:wrap;justify-content:center;gap:10px;margin-top:30px}
.vt404-cta{display:inline-flex;align-items:center;justify-content:center;min-height:44px;padding:10px 17px;border-radius:7px;border:1px solid transparent;text-decoration:none;font-size:13px;font-weight:600;line-height:1.5;transition:background .15s ease,border-color .15s ease}
.vt404-cta:after{content:"\2192";margin-left:9px;font-size:16px}
.vt404-cta-primary{background:#3858e9;border-color:#3858e9;color:#fff}
.vt404-cta-primary:hover{background:#2848d7;border-color:#2848d7}
.vt404-cta-secondary{background:#fff;border-color:#e1e5ee;color:#3d4660}
.vt404-cta-secondary:hover{background:#f7f8fc;border-color:#acb9fa}
.vt404 a:focus-visible{outline:3px solid #3858e9;outline-offset:4px}
.vt404-footer{display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:12px;padding:18px 28px;background:#fafbfe;color:#646b7c;font-size:12px;border-top:1px solid #e1e5ee}
.vt404-footer-brand{display:flex;flex-wrap:wrap;gap:5px}
.vt404-footer a{color:#3858e9;text-decoration:none;font-weight:600}
.vt404-footer a:hover{text-decoration:underline}
@media(max-width:520px){body{padding:16px 12px}.vt404-topbar,.vt404-footer{padding:18px 20px}.vt404-body{padding:32px 20px}.vt404-actions{display:grid}.vt404-cta{width:100%}.vt404-status{font-size:11px}.vt404-footer{justify-content:center;text-align:center}}
@media(prefers-reduced-motion:reduce){.vt404-cta{transition:none}}
CSS;

        status_header(404);
        nocache_headers();
        header('X-Robots-Tag: noindex, nofollow', true);
        header('Content-Type: text/html; charset=' . $charset);

        echo '<!DOCTYPE html>'
            . '<html lang="en">'
            . '<head>'
            . '<meta charset="' . esc_attr($charset) . '">'
            . '<meta name="viewport" content="width=device-width, initial-scale=1">'
            . '<title>Protected Access</title>'
            . '<meta name="color-scheme" content="light">'
            . '<style>' . wp_kses($styles, []) . '</style>'
            . '</head>'
            . '<body>'
            . '<main class="vt404" aria-labelledby="vt404-title">'
            . '<div class="vt404-topbar">'
            . '<div class="vt404-brand">';

        if ($logoUrl !== '') {
            echo '<img src="' . esc_url($logoUrl) . '" alt="VulnTitan">';
        }

        echo '<div class="vt404-brand-copy">'
            . '<span class="vt404-brand-kicker">Security</span>'
            . '<span class="vt404-brand-site">VulnTitan</span>'
            . '</div>'
            . '</div>'
            . '<div class="vt404-status"><span class="vt404-status-dot" aria-hidden="true"></span>Security Shield</div>'
            . '</div>'
            . '<div class="vt404-body">'
            . '<div class="vt404-symbol" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3 4.5 6v5c0 5 3.3 8.2 7.5 10 4.2-1.8 7.5-5 7.5-10V6L12 3Z"/><path d="m8.5 12 2.3 2.3 4.7-4.7"/></svg></div>'
            . '<div class="vt404-eyebrow">VulnTitan Access Shield</div>'
            . '<h1 class="vt404-code">Shield</h1>'
            . '<h2 id="vt404-title" class="vt404-title">Protected Access</h2>'
            . '<p class="vt404-text">This route is secured by VulnTitan and is not exposed publicly.</p>'
            . '<div class="vt404-chips">'
            . '<span class="vt404-chip">Route Hidden</span>'
            . '<span class="vt404-chip">Access Guard</span>'
            . '<span class="vt404-chip">VulnTitan</span>'
            . '</div>'
            . '<div class="vt404-actions">'
            . '<a class="vt404-cta vt404-cta-primary" href="' . esc_url($homeUrl) . '">Return to Homepage</a>'
            . '<a class="vt404-cta vt404-cta-secondary" href="' . esc_url($brandUrl) . '" target="_blank" rel="noopener noreferrer">Learn About VulnTitan</a>'
            . '</div>'
            . '</div>'
            . '<div class="vt404-footer">'
            . '<div>Protected endpoint</div>'
            . '<div class="vt404-footer-brand"><span>Powered by</span><a href="' . esc_url($brandUrl) . '" target="_blank" rel="noopener noreferrer">VulnTitan.com</a></div>'
            . '</div>'
            . '</main>'
            . '</body>'
            . '</html>';
        exit;
    }
}
