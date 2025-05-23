<?php

namespace VulnTitan\Admin;

use Throwable;
use VulnTitan\Services\MalwareScanner;
use VulnTitan\Services\VulnerabilityScanner;
use VulnTitan\Services\FileIntegrityScanner;

class Ajax
{
    public function register(): void
    {
        add_action('wp_ajax_vulntitan_vulnerability_scan_item', [$this, 'vulnerabilityScan']);
        add_action('wp_ajax_vulntitan_malware_scan_init', [$this, 'malwareScanInit']);
        add_action('wp_ajax_vulntitan_malware_scan_file', [$this, 'malwareScanFile']);
        add_action('wp_ajax_vulntitan_malware_scan_batch', [$this, 'malwareScanBatch']);
        add_action('wp_ajax_vulntitan_integrity_scan_init', [$this, 'integrityScanInit']);
        add_action('wp_ajax_vulntitan_integrity_scan_file', [$this, 'integrityScanFile']);
        add_action('wp_ajax_vulntitan_integrity_scan_batch', [$this, 'integrityScanBatch']);
    }

    public function vulnerabilityScan(): void
    {
        (new VulnerabilityScanner())->runScan();
    }

    public function malwareScanInit(): void
    {
        check_ajax_referer('vulntitan_ajax_scan', 'nonce');

        $scanner = new MalwareScanner(get_option('vulntitan_malware_scan_scope', 'all'));

        wp_send_json_success([
            'files'     => $scanner->getFilesToScan(),
            'scope'     => $scanner->getScope(),
            'base_path' => $scanner->getBasePath(),
        ]);
    }

    public function malwareScanFile(): void
    {
        check_ajax_referer('vulntitan_ajax_scan', 'nonce');

        $file = realpath( sanitize_text_field( wp_unslash( $_POST['file_path'] ?? '' ) ) );

        if (!$file || strpos($file, ABSPATH) !== 0 || !file_exists($file)) {
            wp_send_json_error(['message' => esc_html__('Invalid or missing file.', 'vulntitan')]);
        }

        try {
            $scanner = new MalwareScanner(get_option('vulntitan_malware_scan_scope', 'all'));
            $result = $scanner->scanSingleFile($file);

            wp_send_json_success([
                'findings'   => $result,
                'scope'      => $scanner->getScope(),
                'base_path'  => $scanner->getBasePath(),
            ]);
        } catch (Throwable $e) {
            wp_send_json_error([
                'message' => esc_html__('Scan failed.', 'vulntitan'),
                'error'   => $e->getMessage(),
            ]);
        }
    }

    public function malwareScanBatch(): void
    {
        check_ajax_referer('vulntitan_ajax_scan', 'nonce');

        $filePaths = $_POST['file_paths'] ?? [];

        if (!is_array($filePaths) || empty($filePaths)) {
            wp_send_json_error(['message' => esc_html__('No files provided.', 'vulntitan')]);
        }

        $scanner = new MalwareScanner(get_option('vulntitan_malware_scan_scope', 'all'));
        $results = [];

        foreach ($filePaths as $inputPath) {
            // Normalize: if path is absolute, convert it to relative
            if (strpos($inputPath, ABSPATH) === 0) {
                $relativePath = ltrim(str_replace(ABSPATH, '', $inputPath), '/\\');
            } else {
                $relativePath = ltrim($inputPath, '/\\');
            }
        
            $absolutePath = ABSPATH . $relativePath;
        
            // Ensure the resolved path stays within WP directory (security check)
            $realAbsolute = realpath($absolutePath);
            $realBase = realpath(ABSPATH);
        
            if (!$realAbsolute || strpos($realAbsolute, $realBase) !== 0) {
                $results[] = [
                    'file' => $relativePath,
                    'skipped' => true,
                    'reason' => esc_html__('Invalid or unsafe file path.', 'vulntitan'),
                ];
                continue;
            }
        
            if (!file_exists($realAbsolute)) {
                $results[] = [
                    'file' => $relativePath,
                    'skipped' => true,
                    'reason' => esc_html__('File not found.', 'vulntitan'),
                ];
                continue;
            }
        
            try {
                $findings = $scanner->scanSingleFile($realAbsolute);
                $results[] = [
                    'file'      => $relativePath,
                    'findings'  => $findings,
                ];
            } catch (Throwable $e) {
                $results[] = [
                    'file'  => $relativePath,
                    'error' => $e->getMessage(),
                ];
            }
        }

        wp_send_json_success([
            'results'   => $results,
            'scope'     => $scanner->getScope(),
            'base_path' => $scanner->getBasePath(),
        ]);
    }

    public function integrityScanInit(): void
    {
        check_ajax_referer('vulntitan_ajax_scan', 'nonce');

        $scanner = new FileIntegrityScanner();
        $files = $scanner->collectAllFilePaths();

        wp_send_json_success([
            'files' => $files,
        ]);
    }

    public function integrityScanFile(): void
    {
        check_ajax_referer('vulntitan_ajax_scan', 'nonce');

        $file = sanitize_text_field( wp_unslash( $_POST['file_path'] ?? '' ) );
        $relative = ltrim(str_replace('\\', '/', str_replace(ABSPATH, '', $file)), '/');

        if (!$relative || !file_exists(ABSPATH . $relative)) {
            wp_send_json_error(['message' => esc_html__('File not found.', 'vulntitan')]);
        }

        try {
            $scanner = new FileIntegrityScanner();
            $scanner->loadCoreHashes();
            $scanner->loadBaseline();

            $result = $scanner->scanSingleFile($relative);

            wp_send_json_success([
                'result' => $result,
            ]);
        } catch (Throwable $e) {
            wp_send_json_error([
                'message' => esc_html__('Integrity scan failed.', 'vulntitan'),
                'error'   => $e->getMessage(),
            ]);
        }
    }

    public function integrityScanBatch(): void
    {
        check_ajax_referer('vulntitan_ajax_scan', 'nonce');
    
        $filePaths = $_POST['file_paths'] ?? [];
    
        if (!is_array($filePaths) || empty($filePaths)) {
            wp_send_json_error(['message' => esc_html__('No files provided.', 'vulntitan')]);
        }
    
        $scanner = new FileIntegrityScanner();
        $scanner->loadCoreHashes();
        $scanner->loadBaseline();
    
        $results = [];
    
        foreach ($filePaths as $inputPath) {
            $relativePath = ltrim(str_replace('\\', '/', str_replace(ABSPATH, '', $inputPath)), '/');
            $absolutePath = ABSPATH . $relativePath;
    
            if (!file_exists($absolutePath)) {
                $results[] = [
                    'file_path' => $relativePath,
                    'status'    => 'missing',
                ];
                continue;
            }
    
            try {
                $scanResult = $scanner->scanSingleFile($relativePath);
    
                $results[] = [
                    'file_path' => $relativePath,
                    'status'    => $scanResult['status'] ?? 'unknown',
                ];
            } catch (Throwable $e) {
                $results[] = [
                    'file_path' => $relativePath,
                    'status'    => 'error',
                    'error'     => $e->getMessage(),
                ];
            }
        }
    
        wp_send_json_success([
            'results' => $results,
        ]);
    }    
}
