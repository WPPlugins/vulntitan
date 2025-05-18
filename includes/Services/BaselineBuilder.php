<?php

namespace VulnTitan\Services;

use FilesystemIterator;
use RecursiveIteratorIterator;
use RecursiveDirectoryIterator;

class BaselineBuilder
{
    public static function build(): array
    {
        $baseline = [];

        // Core files
        $rii = new RecursiveIteratorIterator(
            new RecursiveDirectoryIterator(ABSPATH, FilesystemIterator::SKIP_DOTS)
        );

        foreach ($rii as $file) {
            if ($file->isFile()) {
                $relative = self::normalizePath($file->getPathname());
                $baseline[$relative] = sha1_file($file->getPathname());
            }
        }

        // Plugins
        foreach (self::getPluginFiles() as $path) {
            $baseline[$path] = sha1_file(ABSPATH . $path);
        }

        // Themes
        foreach (self::getThemeFiles() as $path) {
            $baseline[$path] = sha1_file(ABSPATH . $path);
        }

        return $baseline;
    }

    protected static function ensureStorageFolder(): void
    {
        $dir = dirname(VULNTITAN_BASELINE_FILE);
        if (!is_dir($dir)) {
            wp_mkdir_p($dir);
        }
    }

    public static function save(): bool
    {
        self::ensureStorageFolder();

        $data = self::build();
        return file_put_contents(VULNTITAN_BASELINE_FILE, json_encode($data, JSON_PRETTY_PRINT)) !== false;
    }

    public static function exists(): bool
    {
        return file_exists(VULNTITAN_BASELINE_FILE);
    }

    public static function load(): array
    {
        if (!self::exists()) return [];
        return json_decode(file_get_contents(VULNTITAN_BASELINE_FILE), true) ?? [];
    }

    protected static function getPluginFiles(): array
    {
        $paths = [];
        $plugins = get_plugins();
        foreach ($plugins as $file => $_) {
            $full = WP_PLUGIN_DIR . '/' . $file;
            $dir  = is_file($full) ? dirname($full) : WP_PLUGIN_DIR . '/' . dirname($file);
            $paths = array_merge($paths, self::getAllFiles($dir));
        }
        return $paths;
    }

    protected static function getThemeFiles(): array
    {
        $paths = [];
        foreach (wp_get_themes() as $theme) {
            $paths = array_merge($paths, self::getAllFiles($theme->get_stylesheet_directory()));
        }
        return $paths;
    }

    protected static function getAllFiles(string $dir): array
    {
        $files = [];
        if (!is_dir($dir)) return $files;

        $rii = new RecursiveIteratorIterator(
            new RecursiveDirectoryIterator($dir, FilesystemIterator::SKIP_DOTS)
        );

        foreach ($rii as $file) {
            if (!$file->isFile()) continue;

            $absPath = $file->getPathname();
            $relPath = self::normalizePath($absPath);

            // Skip temporary or cache files
            if (
                str_starts_with($relPath, 'wp-content/uploads/') ||
                preg_match('/\.(log|tmp|bak|zip|gz|tar|rar|7z)$/i', $absPath)
            ) continue;

            $files[] = $relPath;
        }

        return $files;
    }

    protected static function normalizePath(string $path): string
    {
        return ltrim(str_replace(['\\', '//'], '/', str_replace(realpath(ABSPATH), '', realpath($path) ?: $path)), '/');
    }
}
