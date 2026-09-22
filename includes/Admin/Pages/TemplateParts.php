<?php
namespace VulnTitan\Admin\Pages;

class TemplateParts
{
    public static function icon(string $name): void
    {
        $paths = [
            'shield' => '<path d="M12 3 4 6v6c0 5 8 9 8 9s8-4 8-9V6z"/><path d="m8 12 3 3 5-6"/>',
            'grid' => '<rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/>',
            'activity' => '<path d="M3 12h4l3-8 4 16 3-8h4"/>',
            'settings' => '<path d="M4 7h16M4 17h16"/><circle cx="8" cy="7" r="3"/><circle cx="16" cy="17" r="3"/>',
            'search' => '<circle cx="10.5" cy="10.5" r="6.5"/><path d="m16 16 5 5"/>',
            'arrow' => '<path d="M5 12h14m-5-5 5 5-5 5"/>',
            'lock' => '<rect x="5" y="10" width="14" height="11" rx="2"/><path d="M8 10V7a4 4 0 0 1 8 0v3m-4 5v2"/>',
            'key' => '<circle cx="8" cy="9" r="5"/><path d="m12 13 8 8m-5-5 3-3m0 6 3-3"/>',
            'check' => '<circle cx="12" cy="12" r="9"/><path d="m8 12 3 3 5-6"/>',
            'message' => '<path d="M21 11a9 9 0 0 1-9 9H3l2-5a9 9 0 1 1 16-4Z"/><path d="M8 9h8m-8 4h5"/>',
            'globe' => '<circle cx="12" cy="12" r="9"/><ellipse cx="12" cy="12" rx="4" ry="9"/><path d="M3 12h18"/>',
            'mail' => '<rect x="3" y="5" width="18" height="14" rx="2"/><path d="m3 6 9 7 9-7"/>',
            'file' => '<path d="M14 3H5v18h14V8zM14 3v5h5M8 12h8m-8 4h5"/>',
            'info' => '<circle cx="12" cy="12" r="9"/><path d="M12 11v6m0-10v1"/>',
            'bug' => '<rect x="7" y="7" width="10" height="13" rx="5"/><path d="m8 7-2-3m10 3 2-3M3 10h4m10 0h4M3 16h4m10 0h4m-9-9v13"/>',
        ];
        // Only fixed, internal SVG paths are rendered.
        echo '<svg class="vt-icon" width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' . wp_kses($paths[$name] ?? $paths['shield'], [
            'path' => ['d' => true],
            'rect' => ['x' => true, 'y' => true, 'width' => true, 'height' => true, 'rx' => true],
            'circle' => ['cx' => true, 'cy' => true, 'r' => true],
            'ellipse' => ['cx' => true, 'cy' => true, 'rx' => true, 'ry' => true],
        ]) . '</svg>';
    }

    public static function header()
    {
        $screenId = self::get_current_screen_id();
        $nav = [
            ['vulntitan', 'grid', __('Overview', 'vulntitan'), $screenId === 'toplevel_page_vulntitan'],
            ['vulntitan#vulntitan-scanners', 'search', __('Scanners', 'vulntitan'), false],
            ['vulntitan-live-feed', 'shield', __('Firewall', 'vulntitan'), $screenId === 'vulntitan_page_vulntitan-live-feed'],
            ['vulntitan-settings', 'settings', __('Settings', 'vulntitan'), in_array($screenId, ['vulntitan_page_vulntitan-settings', 'vulntitan_page_vulntitan-firewall'], true)],
        ];
        ?>
        <header class="vulntitan-topbar">
            <a class="vt-brand" href="<?php echo esc_url(admin_url('admin.php?page=vulntitan')); ?>" aria-label="<?php esc_attr_e('VulnTitan overview', 'vulntitan'); ?>">
                <span class="vt-brand-mark"><img src="<?php echo esc_url(VULNTITAN_PLUGIN_URL . '/assets/img/vulntitan-logo-2.png'); ?>" alt="" width="34" height="38"></span>
                <span>Vuln<span class="vt-brand-accent">Titan</span></span><span class="vt-version-tag"><?php echo esc_html(VULNTITAN_PLUGIN_VERSION); ?></span>
            </a>
            <nav class="vulntitan-nav-links" aria-label="<?php esc_attr_e('VulnTitan navigation', 'vulntitan'); ?>">
                <?php foreach ($nav as [$slug, $icon, $label, $active]) : ?>
                    <a href="<?php echo esc_url(admin_url('admin.php?page=' . $slug)); ?>" data-vt-nav="<?php echo esc_attr($slug); ?>" class="<?php echo $active ? 'active' : ''; ?>" <?php if ($active) echo 'aria-current="page"'; ?>><?php self::icon($icon); ?><?php echo esc_html($label); ?></a>
                <?php endforeach; ?>
            </nav>
            <span class="vt-site-label"><?php self::icon('globe'); ?><?php echo esc_html(wp_parse_url(home_url(), PHP_URL_HOST)); ?></span>
        </header>
        <?php
    }

    public static function footer()
    { ?>
        <footer class="vt-footer"><span><?php esc_html_e('VulnTitan · WordPress security, made simple.', 'vulntitan'); ?></span><a href="https://wordpress.org/support/plugin/vulntitan/" target="_blank" rel="noopener noreferrer"><?php esc_html_e('Help & support', 'vulntitan'); ?> ↗</a></footer>
    <?php }

    public static function get_current_screen_id(): string
    {
        $screen = function_exists('get_current_screen') ? get_current_screen() : null;
        return is_object($screen) && isset($screen->id) ? (string) $screen->id : '';
    }

    public static function get_plugin_version()
    {
        return defined('VULNTITAN_PLUGIN_VERSION') ? VULNTITAN_PLUGIN_VERSION : '1.0.0';
    }
}
