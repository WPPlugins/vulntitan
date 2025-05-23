<?php

namespace VulnTitan\Services;

use FilesystemIterator;
use RecursiveIteratorIterator;
use RecursiveDirectoryIterator;

class FileIntegrityScanner
{
    protected string $wpVersion;
    public array $coreHashes = [];
    public array $baseline = [];
    protected array $scannedFiles = [];

    protected array $skipExtensions = [
        'gif', 'png', 'jpg', 'svg', 'webp',
        'log', 'zip', 'tar', 'gz', 'rar', '7z',
        'map', 'json', 'md', 'txt', 'csv',
        'lock', 'sqlite', 'db', 'ds_store', 'css',
        'scss', 'woff', 'woff2', 'ttf', 'otf', 'eot',
    ];
    
    protected array $skipFolders = [
        'node_modules',
        'vendor',
        '.git',
        'uploads',
        'cache',
        'backups',
        '.svn'
    ];

    public function __construct(array $baseline = [])
    {
        $this->wpVersion = get_bloginfo('version');
        $this->baseline = $this->normalizeBaselinePaths($baseline);
    }

    public function loadBaseline(): void
    {
        $file = VULNTITAN_BASELINE_FILE;

        if (file_exists($file)) {
            $raw = json_decode(file_get_contents($file), true) ?? [];
            $this->baseline = $this->normalizeBaselinePaths($raw);
        }
    }

    public function loadCoreHashes(): void
    {
        $locale = get_locale();
        $response = wp_remote_get("https://api.wordpress.org/core/checksums/1.0/?version={$this->wpVersion}&locale={$locale}");

        if (!is_wp_error($response) && wp_remote_retrieve_response_code($response) === 200) {
            $data = json_decode(wp_remote_retrieve_body($response), true);
            if (!empty($data['files'])) {
                $this->coreHashes = $this->normalizeBaselinePaths($data['files']);
            }
        }
    }

    public function scanSingleFile(string $relativePath): array
    {
        $absolutePath = realpath(ABSPATH . $relativePath);

        if (!$absolutePath) {
            return [
                'file_path'     => $relativePath,
                'status'        => 'missing',
                'actual_hash'   => null,
                'expected_hash' => null,
                'is_core'       => false,
            ];
        }

        $normalizedPath = $this->normalizePath($absolutePath);
        $isCore = isset($this->coreHashes[$normalizedPath]);
        $expectedHash = $isCore
            ? $this->coreHashes[$normalizedPath]
            : ($this->baseline[$normalizedPath] ?? null);

        $actualHash = sha1_file($absolutePath);

        $status = match (true) {
            !$expectedHash => 'unexpected',
            $actualHash !== $expectedHash => 'modified',
            default => 'ok'
        };

        return [
            'file_path'     => $normalizedPath,
            'status'        => $status,
            'actual_hash'   => $actualHash,
            'expected_hash' => $expectedHash,
            'is_core'       => $isCore,
        ];
    }

    public function collectAllFilePaths(): array
    {
        $files = [];

        $directoryIterator = new \RecursiveDirectoryIterator(ABSPATH, \FilesystemIterator::SKIP_DOTS);
        $iterator = new \RecursiveIteratorIterator($directoryIterator);

        foreach ($iterator as $fileInfo) {
            $filePath = $fileInfo->getPathname();

            // Skip folders
            foreach ($this->skipFolders as $folder) {
                if (strpos($filePath, DIRECTORY_SEPARATOR . $folder . DIRECTORY_SEPARATOR) !== false) {
                    continue 2; // skip to next file
                }
            }

            // Skip file extensions
            $extension = strtolower(pathinfo($filePath, PATHINFO_EXTENSION));
            if (in_array($extension, $this->skipExtensions, true)) {
                continue;
            }

            // Add relative path
            $relativePath = ltrim(str_replace(ABSPATH, '', $filePath), '/\\');
            $files[] = $relativePath;
        }

        return $files;
    }

    protected function getAllFiles(string $dir): array
    {
        $files = [];

        if (!is_dir($dir)) {
            return $files;
        }

        $rii = new RecursiveIteratorIterator(
            new RecursiveDirectoryIterator(ABSPATH, FilesystemIterator::SKIP_DOTS)
        );

        foreach ($rii as $file) {
            if (!$file->isFile()) continue;

            $filePath = $file->getPathname();
            $relativePath = $this->normalizePath($filePath);

            if (
                str_starts_with($relativePath, 'wp-content/uploads/') ||
                str_starts_with($relativePath, 'wp-content/cache/') ||
                str_starts_with($relativePath, 'wp-content/backups/')
            ) continue;

            if (preg_match('/\.(log|tmp|bak|zip|gz|tar|rar|7z)$/i', $filePath)) continue;

            $files[] = $filePath;
        }

        return $files;
    }

    protected function normalizePath(string $path): string
    {
        return ltrim(str_replace(['\\', '//'], '/', str_replace(realpath(ABSPATH), '', realpath($path) ?: $path)), '/');
    }

    protected function normalizeBaselinePaths(array $array): array
    {
        $normalized = [];

        foreach ($array as $path => $hash) {
            $key = $this->normalizePath($path);
            $normalized[$key] = $hash;
        }

        return $normalized;
    }
}
