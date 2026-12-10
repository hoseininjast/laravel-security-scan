<?php

declare(strict_types=1);

namespace Hoseininjast\SecurityScan\Checks;

use Hoseininjast\SecurityScan\ScanContext;
use Hoseininjast\SecurityScan\Severity;

final class AppDebugCheck extends AbstractCheck
{
    public function id(): string
    {
        return 'LSS001';
    }

    public function title(): string
    {
        return 'APP_DEBUG is enabled in production';
    }

    public function severity(): Severity
    {
        return Severity::High;
    }

    public function description(): string
    {
        return 'With debug mode on, any unhandled exception renders a detailed error page that can include '
            .'stack traces, source code, SQL queries and environment variables such as database passwords and API keys.';
    }

    public function remediation(): string
    {
        return 'Set APP_DEBUG=false in the production .env file, then run `php artisan config:cache` again.';
    }

    public function docsUrl(): string
    {
        return 'https://laravel.com/docs/configuration#debug-mode';
    }

    public function falsePositives(): array
    {
        return [
            'The scan was run with APP_ENV=production but with a local .env or config cache that is not what is actually deployed.',
        ];
    }

    public function productionOnly(): bool
    {
        return true;
    }

    public function run(ScanContext $context): iterable
    {
        if (filter_var($context->config('app.debug'), FILTER_VALIDATE_BOOL)) {
            yield $this->finding(
                "app.debug is true while APP_ENV is \"{$context->environment}\".",
                'app.debug',
                file: 'config/app.php',
            );
        }
    }
}
