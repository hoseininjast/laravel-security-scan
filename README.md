# Laravel Security Scan

[![tests](https://github.com/hoseininjast/laravel-security-scan/actions/workflows/tests.yml/badge.svg)](https://github.com/hoseininjast/laravel-security-scan/actions/workflows/tests.yml)
[![Latest Version on Packagist](https://img.shields.io/packagist/v/hoseininjast/laravel-security-scan.svg)](https://packagist.org/packages/hoseininjast/laravel-security-scan)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE.md)

A **read-only** security configuration scanner for Laravel applications.

```bash
php artisan security:scan
```

It looks for the configuration mistakes that most often turn into real incidents: debug mode in production,
weak `APP_KEY`, `.env` files under `public/`, open Telescope dashboards, CORS wildcards with credentials,
unthrottled login routes, unguarded models, and known-vulnerable dependencies.

It prefers **few, accurate checks** over many noisy ones. Every check documents how it can be wrong,
and heuristic checks are labelled **review**, never "vulnerable".

![Sample output](docs/images/sample-output.png)

> _Screenshot placeholder: replace `docs/images/sample-output.png` with a capture of `php artisan security:scan`._

- [Requirements](#requirements)
- [Installation](#installation)
- [Usage](#usage)
- [Checks](#checks)
- [What "read-only" means](#what-read-only-means)
- [CI integration](#ci-integration)
- [Baselines](#baselines)
- [Configuration](#configuration)
- [Contributing](#contributing) · [Security](#security) · [License](#license)

## Requirements

- PHP 8.2+
- Laravel 10, 11, 12 or 13

## Installation

```bash
composer require --dev hoseininjast/laravel-security-scan
```

The service provider is auto-discovered. Optionally publish the config:

```bash
php artisan vendor:publish --tag=security-scan-config
```

> **Note:** `hoseininjast` is a placeholder. See [Publishing to Packagist](#publishing-to-packagist) for how to rename it.

## Usage

```bash
# Human-readable table (default)
php artisan security:scan

# Machine-readable output
php artisan security:scan --format=json
php artisan security:scan --format=sarif > security-scan.sarif

# Only show medium and high findings
php artisan security:scan --severity=medium

# Fail the build (exit code 1) when there is a finding at or above --severity
php artisan security:scan --ci --severity=high

# Ignore findings you have accepted (see Baselines)
php artisan security:scan --baseline
php artisan security:scan --baseline=path/to/baseline.json

# Skip the composer audit step (e.g. no network access)
php artisan security:scan --no-composer-audit
```

### Options

| Option | Description |
|--------|-------------|
| `--format=table\|json\|sarif` | Output format. Default `table`. JSON and SARIF go to stdout; errors go to stderr. |
| `--severity=low\|medium\|high` | Minimum severity to report. With `--ci` it is also the failure threshold. Default `low`. |
| `--ci` | Exit with code `1` if any reported finding is at or above `--severity`. |
| `--baseline[=path]` | Ignore findings whose fingerprints are listed in the baseline file. Default path: `security-scan-baseline.json`. |
| `--generate-baseline` | Print a baseline JSON document for the current findings to stdout. |
| `--no-composer-audit` | Do not run `composer audit`. |

### Exit codes

| Code | Meaning |
|------|---------|
| `0` | No findings at or above the threshold, or `--ci` was not given. |
| `1` | `--ci` was given and at least one finding is at or above `--severity`. |
| `2` | Invalid usage (unknown format/severity, missing or invalid baseline file). |

A check that crashes is reported as an error (in the table, on stderr for JSON, and as a tool notification in SARIF);
it does not change the exit code, so a flaky network during `composer audit` will not fail your build.

### Production-only checks

Some checks only make sense in production (debug mode, cookie flags, debug tools, hashing cost). They run only when
`APP_ENV` is in `security-scan.production_environments` (default `production`, `prod`). Locally they are skipped and the
table output tells you how many were skipped. To scan your production configuration in CI, run the command with
production environment variables:

```bash
APP_ENV=production APP_DEBUG=false SESSION_SECURE_COOKIE=true php artisan security:scan --ci
```

## Checks

| ID | Check | Severity | Production only |
|----|-------|----------|-----------------|
| LSS001 | `APP_DEBUG` enabled in production | high | yes |
| LSS002 | `APP_KEY` missing, wrong length or low entropy | high | no |
| LSS003 | `APP_ENV` looks wrong (local env with a public https URL, misspelled env) | medium | no |
| LSS010 | Sensitive files in `public/` (`.env`, dumps, keys, backups, logs, `.git`, wrong `storage` link) | high | no |
| LSS020 | Session cookie flags (`secure`, `http_only`, `same_site`) | medium | yes |
| LSS021 | Risky session driver (`cookie`, `array`) | low | yes |
| LSS030 | CORS wildcard origin combined with `supports_credentials` | high | no |
| LSS040 | Trusted proxies set to `*` | medium | no |
| LSS050 | Telescope enabled with an open or missing gate | high | yes |
| LSS051 | Laravel Debugbar enabled | high | yes |
| LSS052 | Ignition runnable solutions enabled | high | yes |
| LSS060 | Models with `$guarded = []`, global `Model::unguard()` | medium | no |
| LSS061 | Models with neither `$fillable` nor `$guarded` (review) | low | no |
| LSS070 | Raw SQL built with interpolation (review) | medium | no |
| LSS080 | Login/register/password reset routes without rate limiting | medium | no |
| LSS090 | Routes calling `phpinfo()`, Ignition endpoints, leftover test routes | high | no |
| LSS100 | Weak bcrypt rounds / Argon2 settings | medium | yes |
| LSS110 | `composer audit` advisories and abandoned packages | high | no |

Each finding includes a plain-English explanation, how to fix it, and a documentation link. The full reference, including
**how each check can false-positive**, is in [docs/checks.md](docs/checks.md).

### Example output

From `tests/Fixtures/apps/insecure` with `--severity=medium`, trimmed:

```text
 Laravel Security Scan  environment: production  production checks: on  checks run: 18

┌────────┬─────────────────┬────────────────────────────────────────────┬────────────────────────────────────────────┐
│ ID     │ Severity        │ Finding                                    │ Location                                   │
├────────┼─────────────────┼────────────────────────────────────────────┼────────────────────────────────────────────┤
│ LSS001 │ HIGH            │ APP_DEBUG is enabled in production         │ config/app.php                             │
│ LSS010 │ HIGH            │ Sensitive files inside public/             │ public/.env                                │
│ LSS090 │ HIGH            │ phpinfo or test/debug route exposed        │ app/Http/Controllers/DebugController.php:7 │
│ LSS040 │ MEDIUM          │ All proxies are trusted                    │ bootstrap/app.php                          │
│ LSS060 │ MEDIUM          │ Mass assignment protection disabled        │ app/Models/Post.php:7                      │
│ LSS070 │ MEDIUM (review) │ Raw SQL built with interpolation           │ app/Repositories/PostRepository.php:13     │
│ LSS080 │ MEDIUM          │ Authentication route without rate limiting │ app/Http/Controllers/AuthController.php:10 │
└────────┴─────────────────┴────────────────────────────────────────────┴────────────────────────────────────────────┘

 HIGH LSS010 Sensitive files inside public/
   public/.env is publicly downloadable: environment file (credentials, APP_KEY).
   at public/.env
   Fix: Move the file out of public/ (or delete it) and rotate any secret it contained. Make sure the web server
   document root is public/ and not the project root. The public/storage link should point to storage/app/public only.
   Docs: https://laravel.com/docs/deployment#server-configuration
   Fingerprint: a31860d0c514d2ef

 MEDIUM (review) LSS070 Raw SQL built with interpolation
   ->whereRaw() is given a SQL string built from variables. Check that no user input reaches it unbound.
   at app/Repositories/PostRepository.php:13
   ...

 Summary: 6 high, 13 medium, 0 low, 4 below severity threshold
```

## What "read-only" means

The scanner **never modifies files** and **never executes application code** beyond booting the framework, which is
what any `artisan` command does. Concretely:

- Configuration is read from the booted config repository.
- Routes are read from the router. Building the HTTP kernel applies middleware configuration (groups, trusted proxies)
  to the router, but no request is handled and no middleware, controller or closure runs.
- Controllers, models, form requests and service providers are **parsed** with
  [nikic/php-parser](https://github.com/nikic/PHP-Parser), located through Composer's class map without being loaded.
  Gates (e.g. `viewTelescope`) are analysed statically, not called.
- Files under `public/` are matched by name only; their contents are never read.
- The only external process is `composer audit --locked --no-plugins --no-scripts`, which reads `composer.lock` and
  queries Packagist's advisory database (network access required). Disable it with `--no-composer-audit` or
  `security-scan.composer_audit.enabled`.
- `--generate-baseline` prints to stdout; it does not write a file.

## CI integration

### GitHub Actions with code scanning (SARIF)

```yaml
name: security-scan
on: [push, pull_request]

permissions:
  contents: read
  security-events: write

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: shivammathur/setup-php@v2
        with:
          php-version: '8.4'
      - run: composer install --no-interaction --prefer-dist
      - run: cp .env.example .env && php artisan key:generate

      - name: Scan (SARIF)
        env:
          APP_ENV: production
          APP_DEBUG: 'false'
        run: php artisan security:scan --format=sarif --baseline > security-scan.sarif

      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: security-scan.sarif
          category: laravel-security-scan

      - name: Fail on high findings
        env:
          APP_ENV: production
          APP_DEBUG: 'false'
        run: php artisan security:scan --ci --severity=high --baseline
```

> Using `php artisan key:generate` in CI means the scanned `APP_KEY` is a fresh random one. LSS002 then checks
> only the format; scan the real key where it lives (e.g. a deploy step) if you want that covered.

### GitLab CI

```yaml
security-scan:
  image: php:8.4
  script:
    - composer install --no-interaction
    - APP_ENV=production php artisan security:scan --ci --severity=medium --format=json > security-scan.json
  artifacts:
    when: always
    paths: [security-scan.json]
```

## Baselines

A baseline lists findings you have reviewed and accepted, so `--ci` only fails on **new** problems.

```bash
php artisan security:scan --generate-baseline > security-scan-baseline.json
php artisan security:scan --ci --baseline
```

Each entry is identified by a fingerprint derived from the check ID and a stable key (a model class, a file and method,
a config key). Fingerprints do **not** include line numbers, so moving code around does not invalidate the baseline.
Fill in the `reason` field so reviewers know why a finding was accepted:

```json
{
  "version": 1,
  "findings": [
    {
      "id": "LSS040",
      "fingerprint": "8f1c2e0a9b7d4c11",
      "title": "All proxies are trusted",
      "file": "bootstrap/app.php",
      "reason": "Runs on Laravel Cloud; only reachable through its load balancer."
    }
  ]
}
```

Commit the baseline file and review changes to it like code.

## Configuration

`config/security-scan.php` (after publishing):

| Key | Default | Description |
|-----|---------|-------------|
| `production_environments` | `['production', 'prod']` | `APP_ENV` values that enable production-only checks. |
| `code_paths` | `['app', 'routes']` | Directories scanned for raw SQL and `Model::unguard()`. |
| `model_paths` | `['app']` | Directories scanned for Eloquent models. |
| `baseline` | `security-scan-baseline.json` | Default baseline path for `--baseline`. |
| `disabled` | `[]` | Check IDs to skip, e.g. `['LSS061']`. |
| `checks` | `[]` | Your own check classes implementing `Hoseininjast\SecurityScan\Contracts\Check`. |
| `composer_audit.enabled` | `true` | Run `composer audit`. |
| `composer_audit.binary` | `null` | Path to Composer (or `composer.phar`); `null` searches `PATH`. |
| `composer_audit.timeout` | `120` | Seconds. |

## Limitations

This is a configuration and static scanner, not a penetration test. It cannot see your web server, WAF or network
setup, it does not follow data flow, and a clean scan does not mean an application is secure. Use it alongside code
review, dependency updates and, for anything important, a professional assessment.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md), including **how to add a check**.

```bash
composer test      # Pest
composer lint      # Pint (check only)
composer analyse   # PHPStan level 8
composer docs      # regenerate docs/checks.md
```

## Security

Please report vulnerabilities in this package privately. See [SECURITY.md](SECURITY.md).

## Publishing to Packagist

1. **Pick your vendor name.** Replace the placeholder everywhere:

   ```bash
   grep -rl 'hoseininjast\|Hoseininjast' --exclude-dir=vendor . \
     | xargs sed -i '' -e 's/hoseininjast/acme/g' -e 's/Hoseininjast/Acme/g'   # GNU sed: use -i without ''
   composer dump-autoload
   ```

   Also update `authors` in `composer.json` and the copyright line in `LICENSE.md`.
2. **Push to a public GitHub repository**, e.g. `github.com/acme/laravel-security-scan`.
3. **Tag a release** following SemVer: `git tag v1.0.0 && git push origin v1.0.0` (move the `Unreleased` section in
   `CHANGELOG.md` under the new version first).
4. **Submit the package** at <https://packagist.org/packages/submit> with the repository URL.
5. **Enable auto-updates**: install the Packagist GitHub app or add the Packagist webhook (Packagist shows the exact
   steps on the package page) so new tags are picked up automatically.
6. **Enable private vulnerability reporting** in the GitHub repository settings (Security → Private vulnerability reporting)
   so the process in [SECURITY.md](SECURITY.md) works.

## License

The MIT License (MIT). See [LICENSE.md](LICENSE.md).
