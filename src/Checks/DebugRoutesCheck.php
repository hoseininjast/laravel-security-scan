<?php

declare(strict_types=1);

namespace Hoseininjast\SecurityScan\Checks;

use Hoseininjast\SecurityScan\FindingKind;
use Hoseininjast\SecurityScan\ScanContext;
use Hoseininjast\SecurityScan\Severity;
use Hoseininjast\SecurityScan\Support\RouteActionSource;

/**
 * Routes that call phpinfo(), Ignition's solution endpoints, and (in production) routes whose URI
 * looks like a leftover test/debug endpoint.
 */
final class DebugRoutesCheck extends AbstractCheck
{
    private const TEST_SEGMENTS = ['test', 'tests', 'testing', 'debug', 'dump', 'sandbox', 'playground', 'phpinfo', 'php-info', 'info.php', 'tinker'];

    public function id(): string
    {
        return 'LSS090';
    }

    public function title(): string
    {
        return 'phpinfo or test/debug route exposed';
    }

    public function severity(): Severity
    {
        return Severity::High;
    }

    public function description(): string
    {
        return 'phpinfo() prints every environment variable (database passwords, APP_KEY, API tokens) and server details. '
            .'Leftover test or debug routes often skip authorization and expose internals or let anyone trigger actions.';
    }

    public function remediation(): string
    {
        return 'Delete the route, or register it only in local development: if (app()->environment(\'local\')) { Route::get(...); }';
    }

    public function docsUrl(): string
    {
        return 'https://www.php.net/manual/en/function.phpinfo.php';
    }

    public function falsePositives(): array
    {
        return [
            'A route named like /test or /debug that is a real, intended feature (e.g. a "test connection" endpoint behind auth). Reported as low-severity review.',
            'phpinfo() behind strong authorization for administrators. Still not recommended.',
        ];
    }

    public function run(ScanContext $context): iterable
    {
        foreach ($context->router->getRoutes()->getRoutes() as $route) {
            $uri = trim($route->uri(), '/');
            $label = implode('|', array_diff($route->methods(), ['HEAD'])).' /'.$uri;

            // Ignition registers these routes whenever it is installed, but its middleware answers 404
            // unless debug mode is on. They are reachable only with APP_DEBUG=true.
            if (str_starts_with($uri, '_ignition/')) {
                if ($context->isProduction() && filter_var($context->config('app.debug', false), FILTER_VALIDATE_BOOL)) {
                    yield $this->finding(
                        "{$label} is reachable: Ignition's debug endpoints answer while APP_DEBUG is on in production.",
                        'ignition:'.$uri,
                    );
                }

                continue;
            }

            $source = RouteActionSource::for($route, $context);

            if ($source !== null && ! $this->isVendor($source->file) && preg_match('/\bphpinfo\s*\(/i', $source->code) === 1) {
                yield $this->finding(
                    "{$label} calls phpinfo().",
                    'phpinfo:'.$uri,
                    file: $context->relativePath($source->file),
                    line: $source->startLine ?: null,
                );

                continue;
            }

            if ($context->isProduction() && $this->looksLikeTestRoute($uri) && ($source === null || ! $this->isVendor($source->file))) {
                yield $this->finding(
                    "{$label} looks like a test or debug endpoint and is registered in production.",
                    'test-route:'.$uri,
                    severity: Severity::Low,
                    file: $source !== null ? $context->relativePath($source->file) : null,
                    line: $source?->startLine ?: null,
                    kind: FindingKind::Review,
                );
            }
        }
    }

    private function looksLikeTestRoute(string $uri): bool
    {
        $first = strtolower(explode('/', $uri)[0]);

        return in_array($first, self::TEST_SEGMENTS, true)
            || preg_match('/^(test|debug)[-_]/', $first) === 1
            || str_contains(strtolower($uri), 'phpinfo');
    }

    private function isVendor(string $file): bool
    {
        return str_contains(str_replace('\\', '/', $file), '/vendor/');
    }
}
