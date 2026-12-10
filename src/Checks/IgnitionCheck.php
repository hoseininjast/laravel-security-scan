<?php

declare(strict_types=1);

namespace Hoseininjast\SecurityScan\Checks;

use Hoseininjast\SecurityScan\ScanContext;
use Hoseininjast\SecurityScan\Severity;

/**
 * Ignition's "runnable solutions" let the error page execute fixes (write files, run migrations) via
 * POST /_ignition/execute-solution. A flaw in this feature was exploited for remote code execution
 * (CVE-2021-3129). It must never be enabled where untrusted users can reach the app.
 */
final class IgnitionCheck extends AbstractCheck
{
    private const PROVIDERS = [
        'Spatie\\LaravelIgnition\\IgnitionServiceProvider',
        'Facade\\Ignition\\IgnitionServiceProvider',
    ];

    public function id(): string
    {
        return 'LSS052';
    }

    public function title(): string
    {
        return 'Ignition error page features enabled in production';
    }

    public function severity(): Severity
    {
        return Severity::High;
    }

    public function description(): string
    {
        return 'Ignition (spatie/laravel-ignition, facade/ignition) can run "solutions" from the error page, which writes files '
            .'and runs commands on the server. Combined with debug mode this has been exploited for remote code execution.';
    }

    public function remediation(): string
    {
        return 'Set IGNITION_ENABLE_RUNNABLE_SOLUTIONS=false (and APP_DEBUG=false), install Ignition only as a dev dependency, '
            .'and update it: facade/ignition < 2.5.2 is vulnerable to CVE-2021-3129.';
    }

    public function docsUrl(): string
    {
        return 'https://github.com/spatie/laravel-ignition';
    }

    public function falsePositives(): array
    {
        return [
            'Runnable solutions are enabled but APP_DEBUG is false, so the solution routes are not registered. Reported at low severity in that case.',
        ];
    }

    public function productionOnly(): bool
    {
        return true;
    }

    public function run(ScanContext $context): iterable
    {
        if (! $context->providerLoaded(...self::PROVIDERS)) {
            return;
        }

        $runnable = $context->config('ignition.enable_runnable_solutions');
        $debug = filter_var($context->config('app.debug'), FILTER_VALIDATE_BOOL);

        // facade/ignition treated null as "follow app.debug".
        $enabled = $runnable === null ? ($debug && $context->providerLoaded(self::PROVIDERS[1])) : filter_var($runnable, FILTER_VALIDATE_BOOL);

        if ($enabled) {
            yield $this->finding(
                $debug
                    ? 'Ignition runnable solutions are enabled and APP_DEBUG is true: /_ignition/execute-solution can run code on the server.'
                    : 'Ignition runnable solutions are enabled. They are inactive while APP_DEBUG is false, but one config change away.',
                'runnable-solutions',
                severity: $debug ? Severity::High : Severity::Low,
                file: 'config/ignition.php',
            );
        }
    }
}
