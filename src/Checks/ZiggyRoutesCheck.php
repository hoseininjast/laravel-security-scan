<?php

declare(strict_types=1);

namespace Hoseininjast\SecurityScan\Checks;

use Hoseininjast\SecurityScan\FindingKind;
use Hoseininjast\SecurityScan\ScanContext;
use Hoseininjast\SecurityScan\Severity;

/**
 * ZiggyServiceProvider exposing every route (including admin/internal) with no 'only'/'except'/groups.
 */
final class ZiggyRoutesCheck extends AbstractCheck
{
    public function id(): string
    {
        return 'LSS125';
    }

    public function title(): string
    {
        return 'Ziggy exposing all routes including admin/internal';
    }

    public function severity(): Severity
    {
        return Severity::Medium;
    }

    public function description(): string
    {
        return 'Ziggy exposes Laravel routes to JavaScript. By default, it exports ALL routes including admin, '
            .'internal, and debug routes. This reveals your application\'s URL structure, parameter names, '
            .'and potentially sensitive endpoints to anyone who loads the front-end. Use "only", "except", '
            .'or "groups" to limit exposed routes.';
    }

    public function remediation(): string
    {
        return 'In config/ziggy.php (or ZiggyServiceProvider), configure the routes to expose: '
            ."'only' => ['frontend.*', 'api.public.*'], "
            ."'except' => ['admin.*', 'telescope.*', 'horizon.*', '_ignition/*'], "
            ."or 'groups' => ['web', 'api'] (excluding 'admin' group). "
            .'Alternatively, publish the Ziggy config and set the routes explicitly.';
    }

    public function docsUrl(): string
    {
        return 'https://github.com/tightenco/ziggy#configuration';
    }

    public function falsePositives(): array
    {
        return [
            'All routes are intentionally public (no admin/internal areas).',
            'Admin routes are behind auth middleware; exposure of route names/params is acceptable.',
            'The "except" pattern in config is not recognised by this static check (e.g. regex patterns).',
            'Ziggy is only used in a context where route exposure is not a concern.',
        ];
    }

    public function run(ScanContext $context): iterable
    {
        if (! $context->stackDetector->hasZiggy()) {
            return;
        }

        $config = $context->config;

        // Ziggy v2 nests the route filters under "routes"; v1 kept them at the top level.
        // Accept either layout so older publishings do not look like "expose everything".
        $ziggyConfig = $config->get('ziggy.routes', []);
        if (! is_array($ziggyConfig)) {
            $ziggyConfig = [];
        }
        $legacyConfig = $config->get('ziggy', []);
        if (! is_array($legacyConfig)) {
            $legacyConfig = [];
        }

        $hasOnly = ! empty($ziggyConfig['only']) || ! empty($legacyConfig['only']);
        $hasExcept = ! empty($ziggyConfig['except']) || ! empty($legacyConfig['except']);
        $hasGroups = ! empty($ziggyConfig['groups']) || ! empty($legacyConfig['groups']);

        if ($hasOnly || $hasExcept || $hasGroups) {
            // Configuration exists to limit routes - not a finding
            return;
        }

        // Get all routes to see if there are admin/internal ones
        $routes = $context->router->getRoutes()->getRoutes();
        $hasAdminRoutes = false;
        $hasInternalRoutes = false;

        foreach ($routes as $route) {
            $name = $route->getName();
            $uri = $route->uri();

            if ($name !== null && (str_starts_with($name, 'admin.') || str_contains($name, 'admin.'))) {
                $hasAdminRoutes = true;
            }

            if (str_starts_with($uri, 'admin/') || str_contains($uri, '/admin/')) {
                $hasAdminRoutes = true;
            }

            if (str_starts_with($uri, '_debug/') || str_starts_with($uri, '_ignition/')
                || str_starts_with($uri, 'telescope/') || str_starts_with($uri, 'horizon/')) {
                $hasInternalRoutes = true;
            }
        }

        $message = 'Ziggy is configured to expose ALL routes to the front-end.';
        if ($hasAdminRoutes) {
            $message .= ' Admin routes detected (e.g. admin.*, /admin/*).';
        }
        if ($hasInternalRoutes) {
            $message .= ' Internal/debug routes detected (telescope, horizon, ignition, etc.).';
        }
        $message .= ' Use "only", "except", or "groups" in config/ziggy.php to limit exposure.';

        yield $this->finding(
            $message,
            key: 'ziggy:all-routes',
            file: 'config/ziggy.php',
            kind: FindingKind::Review,
        );
    }
}
