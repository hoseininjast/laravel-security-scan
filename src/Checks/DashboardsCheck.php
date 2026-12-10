<?php

declare(strict_types=1);

namespace Hoseininjast\SecurityScan\Checks;

use Hoseininjast\SecurityScan\FindingKind;
use Hoseininjast\SecurityScan\ScanContext;
use Hoseininjast\SecurityScan\Severity;
use Hoseininjast\SecurityScan\Support\GateAnalyzer;

/**
 * Operational dashboards (Horizon, Pulse, Log Viewer) guarded by a permissive gate in production.
 * Each package denies everyone outside the local environment until a gate is defined, so only a
 * gate that is defined AND permissive is reported. Gates are read statically, never executed.
 */
final class DashboardsCheck extends AbstractCheck
{
    /**
     * @var list<array{name: string, provider: string, gate: string, auth: string, enabled: string|null, path: string, defaultPath: string, data: string}>
     */
    private const DASHBOARDS = [
        [
            'name' => 'Horizon', 'provider' => 'Laravel\\Horizon\\HorizonServiceProvider', 'gate' => 'viewHorizon', 'auth' => 'Horizon',
            'enabled' => null, 'path' => 'horizon.path', 'defaultPath' => 'horizon',
            'data' => 'queued job payloads (often containing user data) and lets visitors retry or delete jobs',
        ],
        [
            'name' => 'Pulse', 'provider' => 'Laravel\\Pulse\\PulseServiceProvider', 'gate' => 'viewPulse', 'auth' => 'Pulse',
            'enabled' => 'pulse.enabled', 'path' => 'pulse.path', 'defaultPath' => 'pulse',
            'data' => 'slow queries, exceptions, user identities and server metrics',
        ],
        [
            'name' => 'Log Viewer', 'provider' => 'Opcodes\\LogViewer\\LogViewerServiceProvider', 'gate' => 'viewLogViewer', 'auth' => 'LogViewer',
            'enabled' => 'log-viewer.enabled', 'path' => 'log-viewer.route_path', 'defaultPath' => 'log-viewer',
            'data' => 'every log file, including stack traces, request data and anything your code logs',
        ],
    ];

    public function id(): string
    {
        return 'LSS053';
    }

    public function title(): string
    {
        return 'Horizon, Pulse or Log Viewer exposed in production';
    }

    public function severity(): Severity
    {
        return Severity::High;
    }

    public function description(): string
    {
        return 'Horizon, Pulse and Log Viewer show internal data (job payloads, queries, logs) and Horizon can retry or delete jobs. '
            .'Outside the local environment each one is protected only by its gate; a gate that returns true, or only checks that '
            .'someone is logged in, opens it to every visitor or every registered user.';
    }

    public function remediation(): string
    {
        return 'Restrict the gate (viewHorizon, viewPulse, viewLogViewer) to specific staff, by email or role, in a service provider. '
            .'If you do not use the dashboard in production, disable it there.';
    }

    public function docsUrl(): string
    {
        return 'https://laravel.com/docs/horizon#dashboard-authorization';
    }

    public function falsePositives(): array
    {
        return [
            'The gate delegates to a method or policy this static check cannot follow; then only a low "review" finding is reported.',
            'The dashboard path is additionally protected at the web server or network level (VPN, IP allow-list).',
            'Registration is closed and every account is staff, so "any logged-in user" is acceptable.',
        ];
    }

    public function productionOnly(): bool
    {
        return true;
    }

    public function run(ScanContext $context): iterable
    {
        $files = GateAnalyzer::providerFiles($context);

        foreach (self::DASHBOARDS as $dashboard) {
            if (! $context->providerLoaded($dashboard['provider'])) {
                continue;
            }

            if ($dashboard['enabled'] !== null && ! filter_var($context->config($dashboard['enabled'], true), FILTER_VALIDATE_BOOL)) {
                continue;
            }

            $name = $dashboard['name'];
            $path = trim((string) $context->config($dashboard['path'], $dashboard['defaultPath']), '/');
            $key = strtolower(str_replace(' ', '-', $name));

            $verdict = GateAnalyzer::verdict($context, $files, $dashboard['gate'], $dashboard['auth']);

            if ($verdict === 'open') {
                yield $this->finding(
                    "The {$dashboard['gate']} gate always returns true: anyone can open {$name} at /{$path}, which shows {$dashboard['data']}.",
                    $key.':gate-open',
                );
            } elseif ($verdict === 'any-user') {
                yield $this->finding(
                    "The {$dashboard['gate']} gate allows any logged-in user to open {$name} at /{$path}. If users can register, that is everyone.",
                    $key.':gate-any-user',
                    severity: Severity::Medium,
                );
            } elseif ($verdict === null) {
                yield $this->finding(
                    "{$name} is installed at /{$path}. Its {$dashboard['gate']} gate could not be verified statically; confirm it only allows your team.",
                    $key.':unverified',
                    severity: Severity::Low,
                    kind: FindingKind::Review,
                );
            }
        }
    }
}
