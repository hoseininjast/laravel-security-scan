<?php

declare(strict_types=1);

namespace Hoseininjast\SecurityScan\Checks;

use Hoseininjast\SecurityScan\ScanContext;
use Hoseininjast\SecurityScan\Severity;

final class SessionCookieCheck extends AbstractCheck
{
    public function id(): string
    {
        return 'LSS020';
    }

    public function title(): string
    {
        return 'Insecure session cookie flags';
    }

    public function severity(): Severity
    {
        return Severity::Medium;
    }

    public function description(): string
    {
        return 'The session cookie is the login. Without Secure it can be sent over plain http and sniffed; without HttpOnly '
            .'any XSS can steal it; with SameSite=None (or unset) it is sent on cross-site requests, which weakens CSRF protection.';
    }

    public function remediation(): string
    {
        return 'In production set SESSION_SECURE_COOKIE=true, keep session.http_only=true, and use SESSION_SAME_SITE=lax (or strict).';
    }

    public function docsUrl(): string
    {
        return 'https://laravel.com/docs/session#configuration';
    }

    public function falsePositives(): array
    {
        return [
            'session.secure is null/false but TLS is terminated at a proxy and the app is never reachable over http. Browsers will still send the cookie over http if a http URL is ever visited.',
            'SameSite=None is required on purpose (e.g. the app is embedded in a third-party iframe) and Secure is set.',
        ];
    }

    public function productionOnly(): bool
    {
        return true;
    }

    public function run(ScanContext $context): iterable
    {
        $secure = $context->config('session.secure');
        $httpOnly = $context->config('session.http_only', true);
        $sameSite = $context->config('session.same_site');
        $sameSite = is_string($sameSite) ? strtolower($sameSite) : null;

        if (! filter_var($secure, FILTER_VALIDATE_BOOL)) {
            yield $this->finding(
                'session.secure is '.var_export($secure, true).': the session cookie can be sent over unencrypted http.',
                'secure',
                file: 'config/session.php',
                remediation: 'Set SESSION_SECURE_COOKIE=true in production.',
            );
        }

        if (! filter_var($httpOnly, FILTER_VALIDATE_BOOL)) {
            yield $this->finding(
                'session.http_only is false: JavaScript (including injected scripts) can read the session cookie.',
                'http_only',
                file: 'config/session.php',
                remediation: "Set 'http_only' => true in config/session.php.",
            );
        }

        if ($sameSite === null || $sameSite === '') {
            yield $this->finding(
                'session.same_site is not set: browsers fall back to their own default, which varies.',
                'same_site:null',
                severity: Severity::Low,
                file: 'config/session.php',
                remediation: 'Set SESSION_SAME_SITE=lax.',
            );
        } elseif ($sameSite === 'none') {
            yield $this->finding(
                'session.same_site is "none": the session cookie is sent on cross-site requests.',
                'same_site:none',
                severity: filter_var($secure, FILTER_VALIDATE_BOOL) ? Severity::Low : Severity::Medium,
                file: 'config/session.php',
                remediation: 'Use SESSION_SAME_SITE=lax unless cross-site embedding is required; SameSite=None also requires Secure.',
            );
        }
    }
}
