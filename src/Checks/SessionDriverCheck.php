<?php

declare(strict_types=1);

namespace Hoseininjast\SecurityScan\Checks;

use Hoseininjast\SecurityScan\ScanContext;
use Hoseininjast\SecurityScan\Severity;

final class SessionDriverCheck extends AbstractCheck
{
    public function id(): string
    {
        return 'LSS021';
    }

    public function title(): string
    {
        return 'Risky session driver in production';
    }

    public function severity(): Severity
    {
        return Severity::Low;
    }

    public function description(): string
    {
        return 'With the "cookie" driver all session data lives in the browser. The server cannot revoke a session: a stolen '
            .'or copied cookie keeps working after logout until it expires. The "array" driver keeps nothing between requests, '
            .'which usually means the production config is not the one you intended.';
    }

    public function remediation(): string
    {
        return 'Use a server-side driver (database, redis, file on a single server) so sessions can be invalidated. '
            .'If you keep the cookie driver, keep session lifetimes short.';
    }

    public function docsUrl(): string
    {
        return 'https://laravel.com/docs/session#configuration';
    }

    public function falsePositives(): array
    {
        return [
            'A stateless app (API with tokens only) that never relies on the session for authentication.',
        ];
    }

    public function productionOnly(): bool
    {
        return true;
    }

    public function run(ScanContext $context): iterable
    {
        $driver = strtolower((string) $context->config('session.driver', 'file'));

        if ($driver === 'cookie') {
            yield $this->finding(
                'session.driver is "cookie": sessions cannot be revoked server-side (logout does not invalidate a copied cookie).',
                'cookie',
                file: 'config/session.php',
            );
        } elseif ($driver === 'array') {
            yield $this->finding(
                'session.driver is "array" in production: sessions are not persisted. This is usually a configuration mistake.',
                'array',
                file: 'config/session.php',
            );
        }
    }
}
