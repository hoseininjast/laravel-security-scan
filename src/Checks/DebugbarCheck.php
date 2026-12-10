<?php

declare(strict_types=1);

namespace Hoseininjast\SecurityScan\Checks;

use Hoseininjast\SecurityScan\ScanContext;
use Hoseininjast\SecurityScan\Severity;

final class DebugbarCheck extends AbstractCheck
{
    private const PROVIDERS = [
        'Barryvdh\\Debugbar\\ServiceProvider',
        'Fruitcake\\LaravelDebugbar\\ServiceProvider',
    ];

    public function id(): string
    {
        return 'LSS051';
    }

    public function title(): string
    {
        return 'Laravel Debugbar enabled in production';
    }

    public function severity(): Severity
    {
        return Severity::High;
    }

    public function description(): string
    {
        return 'Debugbar injects a toolbar into every page showing SQL queries with bindings, session data, request data and '
            .'config. It also stores previous requests that can be browsed through its routes, including other users\' requests.';
    }

    public function remediation(): string
    {
        return 'Install Debugbar with `composer require --dev`, deploy with `composer install --no-dev`, and set '
            .'DEBUGBAR_ENABLED=false (or leave it null and keep APP_DEBUG=false) in production.';
    }

    public function docsUrl(): string
    {
        return 'https://github.com/barryvdh/laravel-debugbar#installation';
    }

    public function falsePositives(): array
    {
        return [
            'Debugbar is enabled only for specific IPs/users through custom code that this check cannot see.',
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

        $enabled = $context->config('debugbar.enabled');
        $effective = $enabled === null ? filter_var($context->config('app.debug'), FILTER_VALIDATE_BOOL) : filter_var($enabled, FILTER_VALIDATE_BOOL);

        if ($effective) {
            yield $this->finding(
                $enabled === null
                    ? 'Debugbar is installed and follows APP_DEBUG, which is true.'
                    : 'Debugbar is installed and debugbar.enabled is true.',
                'enabled',
                file: 'config/debugbar.php',
            );
        }
    }
}
