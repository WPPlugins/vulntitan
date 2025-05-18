<?php

namespace VulnTitan;

use VulnTitan\Admin\Admin;
use VulnTitan\Services\BaselineBuilder;

class Plugin {

    public $admin;

    public function init(): void
    {
        $this->maybe_generate_baseline();
        $this->admin = new Admin();
        $this->admin->init();
    }

    public function maybe_generate_baseline()
    {
        if (!defined('VULNTITAN_BASELINE_FILE')) return;

        if (!file_exists(VULNTITAN_BASELINE_FILE)) {
            if (class_exists(BaselineBuilder::class)) {
                BaselineBuilder::save();
                update_option('vulntitan_baseline_generated_at', current_time('mysql'));
            }
        }
    }
}
