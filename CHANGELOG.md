# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Check IDs are part of the public API: they are never renumbered or reused. Raising a check's default severity
or adding a check can make a previously green `--ci` run fail, so those changes are listed under **Changed**
or **Added** with the check ID.

## [Unreleased]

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

[Unreleased]: https://github.com/hoseininjast/laravel-security-scan/compare/v1.0.0...HEAD
[1.0.0]: https://github.com/hoseininjast/laravel-security-scan/releases/tag/v1.0.0
