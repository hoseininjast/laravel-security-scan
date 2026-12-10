<?php

declare(strict_types=1);

namespace Hoseininjast\SecurityScan\Checks;

use Hoseininjast\SecurityScan\FindingKind;
use Hoseininjast\SecurityScan\ScanContext;
use Hoseininjast\SecurityScan\Severity;
use Hoseininjast\SecurityScan\Support\GateAnalyzer;

/**
 * This package's own dashboard, enabled in production with a permissive viewSecurityScan gate.
 * A list of your weaknesses is exactly what an attacker wants, so the scanner checks itself.
 */
final class SecurityScanDashboardCheck extends AbstractCheck
{
    public function id(): string
    {
        return 'LSS054';
    }

    public function title(): string
    {
        return 'Security Scan dashboard exposed in production';
    }

    public function severity(): Severity
    {
        return Severity::High;
    }

    public function description(): string
    {
        return 'The Security Scan dashboard lists this application\'s security weaknesses, with file names and source lines. '
            .'Anyone who can open it gets a map of what to attack, and can start scans.';
    }

    public function remediation(): string
    {
        return 'Define the viewSecurityScan gate for specific staff only (by email or role). If you do not need the dashboard '
            .'in production, set SECURITY_SCAN_DASHBOARD=false there.';
    }

    public function docsUrl(): string
    {
        return 'https://github.com/hoseininjast/laravel-security-scan#dashboard';
    }

    public function falsePositives(): array
    {
        return [
            'The gate delegates to a method or policy this static check cannot follow; then only a low "review" finding is reported.',
            'The dashboard path is additionally protected at the web server or network level (VPN, IP allow-list).',
        ];
    }

    public function productionOnly(): bool
    {
        return true;
    }

    public function run(ScanContext $context): iterable
    {
        if (! filter_var($context->config('security-scan.dashboard.enabled', false), FILTER_VALIDATE_BOOL)) {
            return;
        }

        $path = trim((string) $context->config('security-scan.dashboard.path', 'security-scan'), '/');
        $verdict = GateAnalyzer::verdict($context, GateAnalyzer::providerFiles($context), 'viewSecurityScan');

        if ($verdict === 'open') {
            yield $this->finding(
                "The viewSecurityScan gate always returns true: anyone can open the Security Scan dashboard at /{$path}.",
                'gate-open',
            );
        } elseif ($verdict === 'any-user') {
            yield $this->finding(
                "The viewSecurityScan gate allows any logged-in user to open the Security Scan dashboard at /{$path}.",
                'gate-any-user',
                severity: Severity::Medium,
            );
        } elseif ($verdict === null) {
            yield $this->finding(
                "The Security Scan dashboard is enabled at /{$path}. Its viewSecurityScan gate could not be verified statically; confirm it only allows your team.",
                'unverified',
                severity: Severity::Low,
                kind: FindingKind::Review,
            );
        }
    }
}
