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
    | Front-end scan paths
    |--------------------------------------------------------------------------
    |
    | Directories scanned for front-end checks (Inertia, Livewire, Ziggy, Vite,
    | Vue, React, Blade XSS sinks). Paths are relative to the application base
    | path. The scanner never descends into node_modules or vendor.
    |
    */

    'frontend_paths' => ['resources/js', 'resources/views'],

    'exclude_paths' => [],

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

    /*
    |--------------------------------------------------------------------------
    | Dashboard
    |--------------------------------------------------------------------------
    |
    | A web dashboard at /{path} to browse results and run scans. Off by
    | default: set SECURITY_SCAN_DASHBOARD=true to turn it on.
    |
    | Who may open it is decided by the `viewSecurityScan` gate. Until you
    | define that gate, the dashboard only opens in the "local" environment.
    | In production, define it for specific staff, for example:
    |
    |   Gate::define('viewSecurityScan', fn ($user) => in_array($user->email, [
    |       'you@example.com',
    |   ]));
    |
    */

    'dashboard' => [
        'enabled' => (bool) env('SECURITY_SCAN_DASHBOARD', false),

        'path' => env('SECURITY_SCAN_PATH', 'security-scan'),

        'domain' => env('SECURITY_SCAN_DOMAIN'),

        // Must include a group that starts the session and verifies CSRF tokens ("web" does both).
        'middleware' => ['web'],

        // en or fa. null = follow the application locale (falls back to en).
        'locale' => env('SECURITY_SCAN_LOCALE'),

        // Show source lines around a finding. null = everywhere except production.
        'show_code' => env('SECURITY_SCAN_SHOW_CODE'),

        // Run "Scan now" on the queue instead of during the request. null = run immediately;
        // or a queue connection name, e.g. "redis".
        'queue_connection' => env('SECURITY_SCAN_QUEUE_CONNECTION'),
        'queue' => env('SECURITY_SCAN_QUEUE'),

        // "Scan now" presses allowed per user (or IP) per minute.
        'scan_rate_limit' => 3,
    ],

];
