<?php

namespace VulnTitan;

use VulnTitan\Admin\Admin;

class Plugin {

    public $admin;

    public function init(): void
    {
        $this->admin = new Admin();
        $this->admin->init();
    }
}
