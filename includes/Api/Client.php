<?php

namespace VulnTitan\Api;

/**
 * VulnTitan API Client
 *
 * This class communicates with the external VulnTitan API (https://vulntitan.com/api/vulnerabilities)
 * to retrieve known vulnerabilities for plugins, themes, and WordPress core.
 *
 * Data sent:
 * - Plugin/theme/core slug and version.
 *
 * No personal or user-identifiable data is transmitted.
 *
 * @package VulnTitan
 */
class Client {

    protected string $endpoint = 'https://vulntitan.com/api/vulnerabilities';

    public function checkPlugin(string $slug, string $version): array
    {
        $url = esc_url_raw(add_query_arg([
            'type' => 'plugin',
            'slug' => $slug,
            'version' => $version,
        ], $this->endpoint));

        return $this->fetch($url);
    }

    public function checkTheme(string $slug, string $version): array
    {
        $url = esc_url_raw(add_query_arg([
            'type' => 'theme',
            'slug' => $slug,
            'version' => $version,
        ], $this->endpoint));

        return $this->fetch($url);
    }

    public function checkCore(string $version): array
    {
        $url = esc_url_raw(add_query_arg([
            'type' => 'core',
            'version' => $version,
        ], $this->endpoint));

        return $this->fetch($url);
    }

    /**
     * Executes a GET request to the external VulnTitan vulnerability API.
     *
     * Sends minimal data (slug and version) to retrieve vulnerability information.
     * Includes site URL in the User-Agent header for tracking plugin usage (non-personal).
     *
     * @param string $url The fully constructed API URL with query parameters.
     * @return array Structured response including success, message, and vulnerabilities.
     */
    protected function fetch(string $url): array
    {
        $response = wp_remote_get($url, [
            'headers' => [
                'User-Agent' => 'VulnTitanScanner/1.0; ' . home_url(),
            ],
        ]);

        if (is_wp_error($response)) {
            return [
                'success' => false,
                'message' => sprintf(
                    // Translators: %s is the error message returned by the WordPress HTTP API.
                    esc_html__('Request failed: %s', 'vulntitan'),
                    $response->get_error_message()
                ), 
                'vulnerabilities' => [],
            ];
        }        

        $status = wp_remote_retrieve_response_code($response);
        $body = wp_remote_retrieve_body($response);

        if ($status !== 200) {
            return [
                'success' => false,
                'message' => sprintf(
                    // Translators: %d is the HTTP status code returned by the API (e.g., 403, 500).
                    esc_html__('API returned HTTP status %d.', 'vulntitan'), 
                    $status
                ), 
                'vulnerabilities' => [],
            ];
        }        

        $data = json_decode($body, true);

        if (json_last_error() !== JSON_ERROR_NONE || !isset($data)) {
            return [
                'success' => false,
                'message' => esc_html__('Invalid JSON response or missing data key.', 'vulntitan'),
                'vulnerabilities' => [],
            ];
        }

        return [
            'success' => true,
            'message' => empty($data['data']) ? esc_html__('No vulnerabilities found.', 'vulntitan') : esc_html__('Vulnerabilities found.', 'vulntitan'),
            'vulnerabilities' => $data['data'] ?? [],
        ];
    }
}
