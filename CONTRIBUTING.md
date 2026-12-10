# Contributing

Thanks for helping! Bug reports, false-positive reports and new checks are all welcome.

> **Found a vulnerability in this package?** Do not open a public issue. See [SECURITY.md](SECURITY.md).

## Development setup

```bash
git clone https://github.com/hoseininjast/laravel-security-scan.git
cd laravel-security-scan
composer install

composer test      # Pest test suite
composer lint      # Pint, check only (composer format to fix)
composer analyse   # PHPStan level 8 with Larastan
composer docs      # regenerate docs/checks.md from the check classes
```

You can run the command against the Testbench skeleton app:

```bash
vendor/bin/testbench security:scan
APP_ENV=production vendor/bin/testbench security:scan --format=json
```

## Principles

Read these before adding or changing a check. Pull requests that break them will be asked to change.

1. **Read-only.** A check may read configuration, the route table and files. It must never write files, call
   application code (controllers, closures, gates, policies, model methods), open database connections or make
   network requests. `composer audit` (LSS110) is the single documented exception.
2. **Accuracy over coverage.** A check that is right 95% of the time is worth more than five that are right 60% of
   the time. If a heuristic is noisy, narrow it, lower its severity, or mark it `FindingKind::Review`.
3. **Declare how it can be wrong.** Every check implements `falsePositives()`. Be honest and specific.
4. **Heuristics are reviews, never verdicts.** Static guesses (e.g. raw SQL interpolation) use `FindingKind::Review`
   and must not use the word "vulnerable".
5. **Never print secrets.** Report that `APP_KEY` is weak, not what it is.
6. **Stable fingerprints.** The `key` you pass to `finding()` must identify the occurrence without line numbers
   (a class name, a relative file path plus method, a config key) so baselines survive unrelated edits.

## How to add a check

### 1. Pick an ID

IDs are grouped by area. Take the next free number in the right group and never reuse or renumber an ID:

| Range | Area |
|-------|------|
| LSS001-009 | Application config (`app.*`) |
| LSS010-019 | Files and filesystem |
| LSS020-029 | Sessions and cookies |
| LSS030-049 | HTTP: CORS, proxies, headers |
| LSS050-059 | Debug and developer tools |
| LSS060-079 | Code: models, queries |
| LSS080-099 | Routes |
| LSS100-109 | Cryptography and hashing |
| LSS110-119 | Dependencies |

### 2. Write the check

Create `src/Checks/YourCheck.php` extending `AbstractCheck`:

```php
<?php

declare(strict_types=1);

namespace Hoseininjast\SecurityScan\Checks;

use Hoseininjast\SecurityScan\ScanContext;
use Hoseininjast\SecurityScan\Severity;

final class FilesystemPublicVisibilityCheck extends AbstractCheck
{
    public function id(): string
    {
        return 'LSS011';
    }

    public function title(): string
    {
        return 'Default filesystem disk is public';
    }

    public function severity(): Severity
    {
        return Severity::Medium;
    }

    public function description(): string
    {
        return 'Plain-English explanation of the risk: what an attacker can do and why it matters.';
    }

    public function remediation(): string
    {
        return 'Concrete steps to fix it, with the exact config key or code to change.';
    }

    public function docsUrl(): string
    {
        return 'https://laravel.com/docs/filesystem';
    }

    public function falsePositives(): array
    {
        return [
            'A specific, realistic situation in which this finding is not a real problem.',
        ];
    }

    public function productionOnly(): bool
    {
        return false; // true if it only matters when APP_ENV is production
    }

    public function run(ScanContext $context): iterable
    {
        if ($context->config('filesystems.default') === 'public') {
            yield $this->finding(
                'filesystems.default is "public": files stored without an explicit disk are web-accessible.',
                key: 'default-disk',          // stable, no line numbers
                file: 'config/filesystems.php',
            );
        }
    }
}
```

What `ScanContext` gives you:

| Member | Use |
|--------|-----|
| `config($key, $default)` | Read the booted configuration. |
| `router` | The route table (`$context->router->getRoutes()`). |
| `basePath`, `publicPath`, `path('relative')`, `relativePath($absolute)` | Paths. Always report files relative to the base path. |
| `environment`, `isProduction()` | Current environment. Prefer `productionOnly()` over checking this yourself. |
| `parser` | `parseFile()` / `phpFiles()` for name-resolved ASTs (nikic/php-parser 5). |
| `classes->fileFor($class)` | Locate a class's file **without loading it**. |
| `providerLoaded(...)` | Whether a package's service provider is registered. |
| `codePaths`, `modelPaths` | Directories configured for source scanning. |

Helpers live in `src/Support`: `Ast` (properties, attributes, call names), `EloquentModels` (model discovery with
inheritance), `RouteActionSource` (a route action's source code without running it).

### 3. Register it

Add the class to `CheckRegistry::builtIn()` in report order.

### 4. Test it with fixture apps

Fixture apps live in `tests/Fixtures/apps/`:

- `insecure/` must **trigger** the check;
- `secure/` must **not** trigger it.

Add the smallest files that demonstrate both cases (a model, a route file, a `public/` file...). Fixture classes are
never autoloaded; the test helper maps them for the class locator by parsing.

Then write `tests/Checks/YourCheckTest.php`:

```php
it('flags a public default disk', function () {
    config(['filesystems.default' => 'public']);

    expect(findingKeys($this->runCheck(new FilesystemPublicVisibilityCheck, $this->fixtureContext('secure'))))
        ->toBe(['default-disk']);
});

it('accepts a private default disk', function () {
    config(['filesystems.default' => 'local']);

    expect($this->runCheck(new FilesystemPublicVisibilityCheck, $this->fixtureContext('secure')))->toBeEmpty();
});
```

Useful helpers (see `tests/TestCase.php`): `fixtureContext($app, ['env' => ..., 'providers' => [...]])`,
`loadFixtureRoutes($app)`, `runCheck($check, $context)`, `findingKeys($findings)`.

Cover at least: one positive case, one negative case, and each known false-positive you deliberately avoid.

### 5. Document it

```bash
composer docs
```

This regenerates `docs/checks.md` from your class; a test fails if you forget. Add the check to the tables in
`README.md` and `README.fa.md`, and an entry under `Unreleased` in `CHANGELOG.md`.

The dashboard shows check texts in Persian from `resources/lang/fa/checks.php`. Add your check there too if you can;
otherwise the English text is shown, so it is not required.

### 6. Before opening the PR

```bash
composer lint && composer analyse && composer test
```

## Reporting a false positive

Open an issue with the check ID, a minimal code/config sample that triggers it, and why it is not a problem. These
reports are the most valuable contribution you can make: they either lead to a narrower check or to a new entry in
its `falsePositives()` list.

## Commit messages and pull requests

Small, focused commits with a message that says why. One check per pull request, please.
