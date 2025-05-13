<?php

namespace VulnTitan\Services;

use VulnTitan\Api\Client;

class PluginScanner {

    public function scanInstalledPlugins(): array
    {
        if (!function_exists('get_plugins')) {
            require_once ABSPATH . 'wp-admin/includes/plugin.php';
        }

        $plugins = get_plugins();
        $client = new Client();

        $results = [];

        foreach ($plugins as $pluginPath => $pluginData) {
            $slug = dirname($pluginPath);
            $version = $pluginData['Version'];

            $vulns = $client->checkPlugin($slug, $version);
            if (!is_array($vulns)) {
                continue;
            }

            foreach ($vulns as $vuln) {
                $results[] = [
                    'name' => $pluginData['Name'],
                    'vulnerability' => $vuln['title'] ?? __('Unknown issue', 'vulntitan'),
                ];
            }
        }

        return $results;
    }
}
