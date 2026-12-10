<p align="center">
  <img src="art/banner.png" alt="Laravel Security Scan" width="100%">
</p>

<p align="center">
  <a href="https://github.com/hoseininjast/laravel-security-scan/actions/workflows/tests.yml"><img src="https://img.shields.io/github/actions/workflow/status/hoseininjast/laravel-security-scan/tests.yml?branch=main&label=tests&logo=github&style=flat-square" alt="Tests"></a>
  <a href="https://packagist.org/packages/hoseininjast/laravel-security-scan"><img src="https://img.shields.io/packagist/v/hoseininjast/laravel-security-scan?style=flat-square&logo=packagist&logoColor=white&color=FF2D20" alt="Latest version"></a>
  <a href="https://packagist.org/packages/hoseininjast/laravel-security-scan"><img src="https://img.shields.io/packagist/dt/hoseininjast/laravel-security-scan?style=flat-square&color=blue" alt="Total downloads"></a>
  <a href="https://packagist.org/packages/hoseininjast/laravel-security-scan"><img src="https://img.shields.io/packagist/dependency-v/hoseininjast/laravel-security-scan/php?style=flat-square&logo=php&logoColor=white&color=777BB4" alt="PHP version"></a>
  <img src="https://img.shields.io/badge/Laravel-10%20%7C%2011%20%7C%2012%20%7C%2013-FF2D20?style=flat-square&logo=laravel&logoColor=white" alt="Laravel 10 | 11 | 12 | 13">
  <img src="https://img.shields.io/badge/PHPStan-level%208-2A5EA7?style=flat-square" alt="PHPStan level 8">
  <img src="https://img.shields.io/badge/code%20style-pint-orange?style=flat-square" alt="Code style: Pint">
  <a href="LICENSE.md"><img src="https://img.shields.io/badge/license-MIT-green?style=flat-square" alt="MIT License"></a>
</p>

<p align="center">
  <a href="#installation">Installation</a> ·
  <a href="#usage">Usage</a> ·
  <a href="#checks">Checks</a> ·
  <a href="#ci-integration">CI</a> ·
  <a href="#baselines">Baselines</a> ·
  <a href="docs/checks.md">Check reference</a> ·
  <a href="README.fa.md">فارسی</a>
</p>

---

**Laravel Security Scan** is a **read-only** security configuration scanner for Laravel applications.
One command finds the mistakes that most often turn into real incidents: debug mode in production, a weak `APP_KEY`,
a `.env` file inside `public/`, an open Telescope dashboard, CORS wildcards with credentials, unthrottled login routes,
unguarded models and known-vulnerable dependencies.

```bash
composer require --dev hoseininjast/laravel-security-scan
php artisan security:scan
```

<p align="center">
  <img src="art/terminal.png" alt="Sample output of php artisan security:scan" width="92%">
</p>

## Why this scanner

- **Few, accurate checks.** 18 checks that are right far more often than they are wrong, instead of a hundred noisy ones.
- **Honest about its limits.** Every check documents how it can false-positive. Static guesses are labelled
  **review**, never "vulnerable".
- **Actionable.** Each finding explains the risk in plain English, says how to fix it and links to the docs.
- **Safe to run anywhere.** It never modifies files and never executes your application code. [Details](#what-read-only-means).
- **Built for CI.** Table, JSON and [SARIF](https://sarifweb.azurewebsites.net/) output, a severity threshold,
  meaningful exit codes, and baselines for accepted findings.

## Installation

Requires **PHP 8.2+** and **Laravel 10, 11, 12 or 13**.

```bash
composer require --dev hoseininjast/laravel-security-scan
```

The service provider is auto-discovered. Optionally publish the config file:

```bash
php artisan vendor:publish --tag=security-scan-config
```

## Usage

```bash
php artisan security:scan                               # human-readable table
php artisan security:scan --severity=medium             # hide low findings
php artisan security:scan --format=json                 # for scripts
php artisan security:scan --format=sarif > scan.sarif   # for GitHub code scanning
php artisan security:scan --ci --severity=high          # exit 1 on high findings
php artisan security:scan --baseline                    # ignore accepted findings
```

| Option | Description |
|--------|-------------|
| `--format=table\|json\|sarif` | Output format. Default `table`. JSON and SARIF go to stdout, errors to stderr. |
| `--severity=low\|medium\|high` | Minimum severity to report. With `--ci` it is also the failure threshold. Default `low`. |
| `--ci` | Exit with code `1` when a reported finding is at or above `--severity`. |
| `--baseline[=path]` | Ignore findings listed in a baseline file. Default path: `security-scan-baseline.json`. |
| `--generate-baseline` | Print a baseline for the current findings to stdout. |
| `--no-composer-audit` | Skip `composer audit` (for example without network access). |

| Exit code | Meaning |
|-----------|---------|
| `0` | No findings at or above the threshold, or `--ci` was not given. |
| `1` | `--ci` was given and at least one finding is at or above `--severity`. |
| `2` | Invalid usage: unknown format or severity, missing or invalid baseline file. |

A check that crashes is reported as an error but does not change the exit code, so a flaky network during
`composer audit` will not fail your build.

### Production-only checks

Some checks only matter in production: debug mode, cookie flags, debug tools and hashing cost. They run when `APP_ENV`
is listed in `security-scan.production_environments` (default `production`, `prod`) and are skipped otherwise; the
table output tells you how many were skipped. To scan your production configuration in CI, pass production values:

```bash
APP_ENV=production APP_DEBUG=false SESSION_SECURE_COOKIE=true php artisan security:scan --ci
```

## How it works

<p align="center">
  <img src="art/how-it-works.png" alt="Inputs (config, routes, source code, public/ file names, composer.lock) flow into security:scan, which outputs a table, JSON, SARIF and an exit code" width="92%">
</p>

## Checks

<p align="center">
  <img src="art/checks.png" alt="Overview of the 18 checks grouped by area with their severities" width="100%">
</p>

| ID | Check | Severity | Production only |
|----|-------|:--------:|:---------------:|
| [LSS001](docs/checks.md#lss001) | `APP_DEBUG` enabled in production | 🔴 high | ✓ |
| [LSS002](docs/checks.md#lss002) | `APP_KEY` missing, wrong length or low entropy | 🔴 high | |
| [LSS003](docs/checks.md#lss003) | `APP_ENV` looks wrong (local env with a public https URL, misspelled env) | 🟠 medium | |
| [LSS010](docs/checks.md#lss010) | Sensitive files in `public/` (`.env`, dumps, keys, backups, logs, `.git`, wrong `storage` link) | 🔴 high | |
| [LSS020](docs/checks.md#lss020) | Session cookie flags (`secure`, `http_only`, `same_site`) | 🟠 medium | ✓ |
| [LSS021](docs/checks.md#lss021) | Risky session driver (`cookie`, `array`) | 🔵 low | ✓ |
| [LSS030](docs/checks.md#lss030) | CORS wildcard origin combined with `supports_credentials` | 🔴 high | |
| [LSS040](docs/checks.md#lss040) | Trusted proxies set to `*` | 🟠 medium | |
| [LSS050](docs/checks.md#lss050) | Telescope with an open gate or without `Authorize` middleware | 🔴 high | ✓ |
| [LSS051](docs/checks.md#lss051) | Laravel Debugbar enabled | 🔴 high | ✓ |
| [LSS052](docs/checks.md#lss052) | Ignition runnable solutions enabled | 🔴 high | ✓ |
| [LSS060](docs/checks.md#lss060) | Models with `$guarded = []`, global `Model::unguard()` | 🟠 medium | |
| [LSS061](docs/checks.md#lss061) | Models with neither `$fillable` nor `$guarded` · *review* | 🔵 low | |
| [LSS070](docs/checks.md#lss070) | Raw SQL built with interpolation · *review* | 🟠 medium | |
| [LSS080](docs/checks.md#lss080) | Login, register and password reset routes without rate limiting | 🟠 medium | |
| [LSS090](docs/checks.md#lss090) | Routes calling `phpinfo()`, Ignition endpoints, leftover test routes | 🔴 high | |
| [LSS100](docs/checks.md#lss100) | Weak bcrypt rounds or Argon2 settings | 🟠 medium | ✓ |
| [LSS110](docs/checks.md#lss110) | `composer audit` advisories and abandoned packages | 🔴 high | |

The [check reference](docs/checks.md) explains each risk, the fix, and **every known way the check can be wrong**.

## What "read-only" means

The scanner **never modifies files** and **never executes application code** beyond booting the framework, which is
what every `artisan` command does.

- Configuration is read from the booted config repository.
- Routes are read from the router. The HTTP kernel is built so middleware groups and trusted proxies are applied, but
  no request is handled and no middleware, controller or closure runs.
- Controllers, models, form requests and service providers are **parsed** with
  [nikic/php-parser](https://github.com/nikic/PHP-Parser) and located through Composer's class map without being
  loaded. Gates such as `viewTelescope` are analysed, never called.
- Files under `public/` are matched by name only; their contents are never read.
- The only external process is `composer audit --locked --no-plugins --no-scripts`, which reads `composer.lock` and
  needs network access. Turn it off with `--no-composer-audit`.
- `--generate-baseline` prints to stdout; it does not write a file.

## CI integration

### GitHub Actions with code scanning

Findings appear in the repository's **Security → Code scanning** tab and as annotations on pull requests.

```yaml
name: security-scan

on: [push, pull_request]

permissions:
  contents: read
  security-events: write

jobs:
  scan:
    runs-on: ubuntu-latest
    env:
      APP_ENV: production
      APP_DEBUG: 'false'
    steps:
      - uses: actions/checkout@v4
      - uses: shivammathur/setup-php@v2
        with:
          php-version: '8.4'
      - run: composer install --no-interaction --prefer-dist
      - run: cp .env.example .env && php artisan key:generate

      - name: Scan (SARIF)
        run: php artisan security:scan --format=sarif --baseline > security-scan.sarif

      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: security-scan.sarif
          category: laravel-security-scan

      - name: Fail on high findings
        run: php artisan security:scan --ci --severity=high --baseline
```

> [!NOTE]
> `php artisan key:generate` in CI gives the scan a fresh random `APP_KEY`, so LSS002 then only checks the format.
> Scan where the real key lives (for example in a deploy step) to cover it.

### GitLab CI

```yaml
security-scan:
  image: php:8.4
  variables:
    APP_ENV: production
  script:
    - composer install --no-interaction
    - php artisan security:scan --ci --severity=medium --format=json > security-scan.json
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

Fingerprints are built from the check ID and a stable key (a model class, a file and method, a config key). They do
**not** include line numbers, so moving code around keeps the baseline valid. Fill in `reason` so reviewers know why a
finding was accepted, commit the file, and review changes to it like code:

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

## Configuration

<details>
<summary><code>config/security-scan.php</code> options</summary>

| Key | Default | Description |
|-----|---------|-------------|
| `production_environments` | `['production', 'prod']` | `APP_ENV` values that enable production-only checks. |
| `code_paths` | `['app', 'routes']` | Directories scanned for raw SQL and `Model::unguard()`. |
| `model_paths` | `['app']` | Directories scanned for Eloquent models. |
| `baseline` | `security-scan-baseline.json` | Default baseline path for `--baseline`. |
| `disabled` | `[]` | Check IDs to skip, for example `['LSS061']`. |
| `checks` | `[]` | Your own check classes implementing `Hoseininjast\SecurityScan\Contracts\Check`. |
| `composer_audit.enabled` | `true` | Run `composer audit`. |
| `composer_audit.binary` | `null` | Path to Composer or `composer.phar`; `null` searches `PATH`. |
| `composer_audit.timeout` | `120` | Seconds. |

</details>

### Writing your own checks

Implement `Hoseininjast\SecurityScan\Contracts\Check` (or extend `Checks\AbstractCheck`) and register the class in
`security-scan.checks`. [CONTRIBUTING.md](CONTRIBUTING.md#how-to-add-a-check) walks through a complete example
with tests.

## Limitations

This is a configuration and static scanner, not a penetration test. It cannot see your web server, WAF or network
setup, and it does not follow data flow. A clean scan does not mean an application is secure. Use it alongside code
review, regular dependency updates and, for anything important, a professional assessment.

## Contributing

Bug reports, false-positive reports and new checks are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md).

```bash
composer test      # Pest
composer lint      # Pint
composer analyse   # PHPStan level 8
composer docs      # regenerate docs/checks.md
```

## Security

Please report vulnerabilities privately. See [SECURITY.md](SECURITY.md).

## Changelog

See [CHANGELOG.md](CHANGELOG.md).

## Credits

- [Hosein Normohamadi](https://github.com/hoseininjast)
- [All contributors](https://github.com/hoseininjast/laravel-security-scan/graphs/contributors)

## License

The MIT License (MIT). See [LICENSE.md](LICENSE.md).
