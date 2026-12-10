<?php

return [

    /*
    |--------------------------------------------------------------------------
    | Production environments
    |--------------------------------------------------------------------------
    |
    | Checks marked "production only" (APP_DEBUG, cookie flags, debug tools...)
    | run only when APP_ENV is one of these. In CI, run the scan with your
    | production configuration, e.g. `APP_ENV=production php artisan security:scan`.
    |
    */

    'production_environments' => ['production', 'prod'],

    /*
    |--------------------------------------------------------------------------
    | Source paths (relative to the application base path)
    |--------------------------------------------------------------------------
    */

    'code_paths' => ['app', 'routes'],

    'model_paths' => ['app'],

    /*
    |--------------------------------------------------------------------------
    | Baseline
    |--------------------------------------------------------------------------
    |
    | Default file used by `--baseline` when no path is given.
    |
    */

    'baseline' => 'security-scan-baseline.json',

    /*
    |--------------------------------------------------------------------------
    | Disabled checks
    |--------------------------------------------------------------------------
    |
    | Check IDs to skip entirely, e.g. ['LSS071'].
    |
    */

    'disabled' => [],

    /*
    |--------------------------------------------------------------------------
    | Extra checks
    |--------------------------------------------------------------------------
    |
    | Class names of your own checks implementing
    | Hoseininjast\SecurityScan\Contracts\Check.
    |
    */

    'checks' => [],

    /*
    |--------------------------------------------------------------------------
    | composer audit
    |--------------------------------------------------------------------------
    */

    'composer_audit' => [
        'enabled' => true,
        'binary' => null, // null = find "composer" on PATH
        'timeout' => 120,
    ],

    /*
    |--------------------------------------------------------------------------
    | Scan history
    |--------------------------------------------------------------------------
    |
    | `security:scan --save` and the dashboard's "Scan now" button store the
    | JSON report here (null = storage/app/security-scan). Only the newest
    | `keep` scans are kept. Nothing is written unless you ask for it.
    |
    */

    'history' => [
        'path' => env('SECURITY_SCAN_HISTORY_PATH'),
        'keep' => 50,
    ],

];
