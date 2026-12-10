<?php

declare(strict_types=1);

namespace Hoseininjast\SecurityScan\Checks;

use Hoseininjast\SecurityScan\FindingKind;
use Hoseininjast\SecurityScan\ScanContext;
use Hoseininjast\SecurityScan\Severity;

/**
 * Catches APP_ENV values that are probably wrong:
 *  - a non-production environment (local, dev, testing...) whose APP_URL is a public https host;
 *  - an environment name that is not one of the conventional ones (typo such as "prodution").
 *
 * Getting APP_ENV wrong silently disables every production-only safeguard (and every
 * production-only check in this scanner), and enables things like `local`-only Telescope access.
 */
final class AppEnvCheck extends AbstractCheck
{
    private const NON_PRODUCTION = ['local', 'dev', 'development', 'testing', 'test'];

    private const KNOWN = ['production', 'prod', 'staging', 'stage', 'qa', 'uat', 'preview', 'demo', 'local', 'dev', 'development', 'testing', 'test', 'ci'];

    public function id(): string
    {
        return 'LSS003';
    }

    public function title(): string
    {
        return 'APP_ENV looks wrong';
    }

    public function severity(): Severity
    {
        return Severity::Medium;
    }

    public function description(): string
    {
        return 'Laravel and many packages relax security when APP_ENV is "local" (for example Telescope is open to everyone '
            .'in the local environment, and production-only safeguards are skipped). A deployed site running with a non-production '
            .'APP_ENV, or a misspelled one, gets none of the production protections.';
    }

    public function remediation(): string
    {
        return 'Set APP_ENV=production on production servers. Use a conventional name (production, staging, local, testing) '
            .'and add any custom production-like name to security-scan.production_environments.';
    }

    public function docsUrl(): string
    {
        return 'https://laravel.com/docs/configuration#determining-the-current-environment';
    }

    public function falsePositives(): array
    {
        return [
            'A local or development environment that intentionally uses a real https domain (e.g. via a tunnel or *.test domain with a public TLD).',
            'A custom but deliberate environment name; add it to production_environments or baseline the finding.',
        ];
    }

    public function run(ScanContext $context): iterable
    {
        $env = strtolower($context->environment);

        if (in_array($env, self::NON_PRODUCTION, true)) {
            $host = $this->publicHttpsHost((string) $context->config('app.url', ''));

            if ($host !== null) {
                yield $this->finding(
                    "APP_ENV is \"{$context->environment}\" but APP_URL points to the public https host \"{$host}\". "
                        .'If this is a deployed environment, APP_ENV is probably wrong.',
                    'non-production-with-public-url',
                    kind: FindingKind::Review,
                    file: '.env',
                );
            }

            return;
        }

        if (! in_array($env, self::KNOWN, true) && ! $context->isProduction()) {
            yield $this->finding(
                "APP_ENV is \"{$context->environment}\", which is not a conventional environment name. "
                    .'Production-only safeguards will not apply.',
                'unknown:'.$env,
                severity: Severity::Low,
                kind: FindingKind::Review,
                file: '.env',
            );
        }
    }

    private function publicHttpsHost(string $url): ?string
    {
        $parts = parse_url($url);

        if (! is_array($parts) || ($parts['scheme'] ?? '') !== 'https' || ! isset($parts['host'])) {
            return null;
        }

        $host = strtolower($parts['host']);

        if ($host === 'localhost' || filter_var($host, FILTER_VALIDATE_IP) !== false) {
            return null;
        }

        foreach (['.test', '.local', '.localhost', '.example', '.invalid', '.internal', '.lan', '.home.arpa'] as $suffix) {
            if (str_ends_with($host, $suffix)) {
                return null;
            }
        }

        return $host;
    }
}
