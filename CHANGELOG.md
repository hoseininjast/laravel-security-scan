# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Check IDs are part of the public API: they are never renumbered or reused. Raising a check's default severity
or adding a check can make a previously green `--ci` run fail, so those changes are listed under **Changed**
or **Added** with the check ID.

## [2.1.0] - 2026-12-12

### Added

- **Front-end scanning.** The scanner now detects the application's stack (Inertia, Ziggy, Livewire, Vite+Vue/React)
  from `composer.json`/`package.json` and scans front-end sources, without running any JavaScript or Node tooling.
  New options:
  - `frontend_paths` (default: `resources/js`, `resources/views`) and `code_paths`/`model_paths` overrides in
    `config/security-scan.php`.
- Checks:
  - LSS120 Front-end `VITE_`/`MIX_` env vars with secret-like names (reports variable names only, never values)
  - LSS121 Source maps under `public/build`, `public/js`, `public/css` in production (review)
  - LSS122 `public/hot` (Vite dev server URL) in production (review, production only)
  - LSS123 Inertia sharing entire models, the whole authenticated user (`$request->user()`, `auth()->user()`),
    `config()` or `env()` with the front-end (review)
  - LSS124 `Inertia::render()` receiving whole models, collections or the authenticated user model
    (password hash and remember token included) (review)
  - LSS125 Ziggy configured without `only`/`except`/`groups`, exposing every route including admin and internal (review)
  - LSS126 XSS sinks with dynamic data: Vue `v-html`, React `dangerouslySetInnerHTML`, Blade `{!! !!}` (review)
- Persian translations for all seven new checks.

### Changed

- `ScanContext` gains `codePaths`, `modelPaths`, `frontendPaths` and a `StackDetector`; existing checks keep their
  behaviour.
- CI installs the package into fresh Inertia (Vue and React) and Livewire starter kits in addition to the plain
  Laravel 10–13 apps. The starter-kit jobs accept only the three stock Fortify routes that ship without rate
  limiting (LSS080) through a committed baseline; any other finding fails the job.
- Stock applications stay quiet: `session()->get()`/`request()->all()` are not mistaken for Eloquent collections,
  `collect([...])` of scalars is not flagged, public-by-design variables (`VITE_PUSHER_APP_KEY`,
  `*_PUBLISHABLE_KEY`) are skipped by LSS120, and Fortify's server-generated `qrCodeSvg` is skipped by LSS126.
- Pushing a `v*.*.*` tag now validates the commit (Pint, PHPStan, Pest), creates the GitHub Release from the
  changelog and notifies Packagist. Packagist credentials are optional (`PACKAGIST_USERNAME`,
  `PACKAGIST_API_TOKEN`); see the README's "Releasing" section.

## [2.0.0] - 2026-12-11

### Added

- **Dashboard** at `/security-scan`, off by default (`SECURITY_SCAN_DASHBOARD=true`). Overview with a trend of recent
  scans and new/resolved findings, filterable findings, finding detail with source lines, check catalogue and scan
  history. English and Persian (RTL), light and dark themes, no external assets. Access through the
  `viewSecurityScan` gate (local environment only until it is defined). "Scan now" is rate limited and can run on a
  queue.
- Scan history: `--save` and `--trigger=cli|schedule` store results in `storage/app/security-scan`.
- `--format=markdown` and `--format=html`.
- `--only=` and `--skip=` to choose checks.
- Inline suppressions: `// security-scan-ignore LSS070: reason` on the reported line or the line above.
- Stale baseline entries (fixed findings still listed in the baseline) are reported.
- Checks:
  - LSS011 Default filesystem disk is public
  - LSS031 CSRF exceptions (`*`, sensitive paths, `web` group without CSRF, routes excluding it); understands
    Laravel 13's `PreventRequestForgery`
  - LSS053 Horizon, Pulse and Log Viewer open to everyone or to any signed-in user (production)
  - LSS054 This package's dashboard enabled with an open gate (production)
  - LSS101 Sanctum wildcard stateful domains; token expiry left unset while the app issues tokens (review)
- LSS060 and LSS061 follow traits, so `$guarded = []` set in a trait is found.
- LSS060 reports **high** when a model with `$guarded = []` receives unfiltered request data
  (`Model::create($request->all())` and similar).
- Route checks work with cached routes (`route:cache`); cached closures are read as text, never unserialized.
- CI installs the package into a fresh Laravel 10, 11, 12 and 13 app and expects zero findings.

### Changed

- **Requires `laravel/framework`** instead of the individual `illuminate/*` packages.
- LSS090 reports Ignition's `_ignition/*` routes only in production with `APP_DEBUG` on: Ignition answers 404 on them
  otherwise. Stock Laravel 10 apps no longer get three high findings.
- Baselines also record each entry's file. Existing baseline files keep working.
- `composer audit` runs with an explicit PHP CLI binary and passes `HOME`/`COMPOSER_HOME`, so it also works from web
  workers (the dashboard).

## [1.0.0] - 2026-12-11

First stable release.

### Added

- `php artisan security:scan` with `--format=table|json|sarif`, `--severity=low|medium|high`, `--ci`,
  `--baseline[=path]`, `--generate-baseline` and `--no-composer-audit`.
- Checks:
  - LSS001 `APP_DEBUG` enabled in production
  - LSS002 `APP_KEY` missing, wrong length or low entropy
  - LSS003 `APP_ENV` looks wrong
  - LSS010 Sensitive files in `public/`, including a misdirected `public/storage` link
  - LSS020 Session cookie flags (`secure`, `http_only`, `same_site`)
  - LSS021 Risky session drivers (`cookie`, `array`) in production
  - LSS030 CORS wildcard origins with credentials
  - LSS040 Trusted proxies set to `*` (Laravel 10 middleware and Laravel 11+ `bootstrap/app.php`)
  - LSS050 Telescope with an open gate or without the `Authorize` middleware
  - LSS051 Laravel Debugbar enabled in production
  - LSS052 Ignition runnable solutions enabled
  - LSS060 Models with `$guarded = []` and global `Model::unguard()`
  - LSS061 Models with neither `$fillable` nor `$guarded` (review)
  - LSS070 Raw SQL built with interpolation (review)
  - LSS080 Login, register and password reset routes without rate limiting
  - LSS090 Routes calling `phpinfo()`, Ignition endpoints and leftover test routes
  - LSS100 Weak bcrypt / Argon2 settings
  - LSS110 `composer audit` advisories and abandoned packages
- Support for Laravel 10, 11, 12 and 13 on PHP 8.2+.

[Unreleased]: https://github.com/hoseininjast/laravel-security-scan/compare/v2.0.0...HEAD
[2.0.0]: https://github.com/hoseininjast/laravel-security-scan/compare/v1.0.0...v2.0.0
[1.0.0]: https://github.com/hoseininjast/laravel-security-scan/releases/tag/v1.0.0
