<?php

declare(strict_types=1);

namespace Hoseininjast\SecurityScan\Checks;

use Hoseininjast\SecurityScan\FindingKind;
use Hoseininjast\SecurityScan\ScanContext;
use Hoseininjast\SecurityScan\Severity;
use Hoseininjast\SecurityScan\Support\GateAnalyzer;

/**
 * Telescope records every request, query, job, mail and exception, including headers, cookies and
 * request bodies. In production, access is controlled only by the `viewTelescope` gate.
 *
 * The gate is NOT executed (that would run application code). Instead the gate definition in
 * App\Providers\TelescopeServiceProvider is read statically and matched against known-permissive shapes.
 */
final class TelescopeCheck extends AbstractCheck
{
    private const PROVIDER = 'Laravel\\Telescope\\TelescopeServiceProvider';

    private const AUTHORIZE = 'Laravel\\Telescope\\Http\\Middleware\\Authorize';

    public function id(): string
    {
        return 'LSS050';
    }

    public function title(): string
    {
        return 'Telescope exposed in production';
    }

    public function severity(): Severity
    {
        return Severity::High;
    }

    public function description(): string
    {
        return 'Telescope stores and displays requests (with cookies, headers and bodies), SQL, mail, jobs and exceptions. '
            .'If the dashboard is reachable by anyone other than your team, it leaks session cookies, passwords posted in forms and personal data.';
    }

    public function remediation(): string
    {
        return 'Restrict the viewTelescope gate in App\\Providers\\TelescopeServiceProvider to specific staff (by email or role), '
            .'keep Authorize in telescope.middleware, or do not register Telescope in production (TELESCOPE_ENABLED=false, '
            .'or register its provider only in the local environment and install it with --dev).';
    }

    public function docsUrl(): string
    {
        return 'https://laravel.com/docs/telescope#dashboard-authorization';
    }

    public function falsePositives(): array
    {
        return [
            'The gate delegates to a method or policy that this static check cannot follow; it then reports only the low "review" finding.',
            'The Telescope path is additionally protected at the web server or network level (VPN, IP allow-list).',
        ];
    }

    public function productionOnly(): bool
    {
        return true;
    }

    public function run(ScanContext $context): iterable
    {
        if (! $context->providerLoaded(self::PROVIDER) || ! filter_var($context->config('telescope.enabled', true), FILTER_VALIDATE_BOOL)) {
            return;
        }

        $path = (string) $context->config('telescope.path', 'telescope');
        $middleware = array_map('strval', (array) $context->config('telescope.middleware', []));

        if (! in_array(self::AUTHORIZE, $middleware, true) && ! in_array('\\'.self::AUTHORIZE, $middleware, true)) {
            yield $this->finding(
                "Telescope is enabled at /{$path} and telescope.middleware does not include the Authorize middleware, so the viewTelescope gate is never checked.",
                'no-authorize',
                file: 'config/telescope.php',
            );

            return;
        }

        $providerFile = $context->classes->fileFor('App\\Providers\\TelescopeServiceProvider');
        $verdict = $providerFile === null ? null : GateAnalyzer::verdict($context, [$providerFile], 'viewTelescope', 'Telescope');

        if ($verdict === 'open') {
            yield $this->finding(
                "The viewTelescope gate always returns true: anyone can open /{$path} in production.",
                'gate-open',
                file: $context->relativePath((string) $providerFile),
            );
        } elseif ($verdict === 'any-user') {
            yield $this->finding(
                "The viewTelescope gate allows any authenticated user to open /{$path}. If users can register, that is everyone.",
                'gate-any-user',
                severity: Severity::Medium,
                file: $context->relativePath((string) $providerFile),
            );
        } elseif ($verdict === null) {
            yield $this->finding(
                "Telescope is enabled in production at /{$path}. Its viewTelescope gate could not be verified statically; confirm it only allows your team.",
                'enabled',
                severity: Severity::Low,
                kind: FindingKind::Review,
            );
        }
    }
}
