<?php

declare(strict_types=1);

namespace Hoseininjast\SecurityScan\Checks;

use PhpParser\Node;
use ReflectionClass;
use Hoseininjast\SecurityScan\ScanContext;
use Hoseininjast\SecurityScan\Severity;
use Hoseininjast\SecurityScan\Support\Ast;

/**
 * Detects "trust every proxy" in the places Laravel configures it:
 *  - Laravel 11+: ->withMiddleware(fn ($m) => $m->trustProxies(at: '*')) in bootstrap/app.php
 *    (read statically, and from TrustProxies::$alwaysTrustProxies if the HTTP kernel was built);
 *  - Laravel 10: protected $proxies = '*' in app/Http/Middleware/TrustProxies.php;
 *  - the legacy fideloper/proxy config key trustedproxy.proxies.
 */
final class TrustedProxiesCheck extends AbstractCheck
{
    private const ALL = ['*', '**'];

    public function id(): string
    {
        return 'LSS040';
    }

    public function title(): string
    {
        return 'All proxies are trusted';
    }

    public function severity(): Severity
    {
        return Severity::Medium;
    }

    public function description(): string
    {
        return 'Trusting every proxy makes Laravel believe X-Forwarded-For/-Host/-Proto headers from anyone. If the app can be '
            .'reached without going through your load balancer (or the balancer passes these headers through), clients can '
            .'spoof their IP address (bypassing IP-based rate limits and allow-lists), the scheme and the host used in generated URLs such as password reset links.';
    }

    public function remediation(): string
    {
        return 'Trust only the addresses of your load balancers / CDN, e.g. $middleware->trustProxies(at: [\'10.0.0.0/8\']). '
            .'Only use "*" when the app is unreachable except through a proxy that overwrites (not appends to) X-Forwarded-* headers.';
    }

    public function docsUrl(): string
    {
        return 'https://laravel.com/docs/requests#configuring-trusted-proxies';
    }

    public function falsePositives(): array
    {
        return [
            'The app runs on a platform (Heroku, Laravel Cloud/Vapor, AWS ELB, Kubernetes ingress) where it is only reachable through a proxy whose IP is unknown and that sanitises X-Forwarded-* headers. This is the documented use of "*"; review and baseline it.',
        ];
    }

    public function run(ScanContext $context): iterable
    {
        $bootstrap = $context->path('bootstrap/app.php');

        if (is_file($bootstrap) && preg_match('/trustProxies\s*\(\s*(?:at\s*:\s*)?([\'"])\*{1,2}\1/', (string) file_get_contents($bootstrap)) === 1) {
            yield $this->finding('bootstrap/app.php calls trustProxies(at: \'*\').', 'trust-all', file: 'bootstrap/app.php');

            return;
        }

        $runtime = $this->runtimeAlwaysTrusted();
        if ($runtime !== null && $this->isAll($runtime)) {
            yield $this->finding('The TrustProxies middleware is configured to trust all proxies (\'*\').', 'trust-all', file: 'bootstrap/app.php');

            return;
        }

        $file = $context->classes->fileFor('App\\Http\\Middleware\\TrustProxies');
        if ($file !== null && $this->appMiddlewareTrustsAll($context, $file)) {
            yield $this->finding(
                'App\\Http\\Middleware\\TrustProxies sets protected $proxies = \'*\'.',
                'trust-all',
                file: $context->relativePath($file),
            );

            return;
        }

        $legacy = $context->config('trustedproxy.proxies');
        if (is_string($legacy) && $this->isAll($legacy)) {
            yield $this->finding('config trustedproxy.proxies is \'*\'.', 'trust-all', file: 'config/trustedproxy.php');
        }
    }

    private function runtimeAlwaysTrusted(): mixed
    {
        $class = 'Illuminate\\Http\\Middleware\\TrustProxies';

        if (! class_exists($class) || ! property_exists($class, 'alwaysTrustProxies')) {
            return null;
        }

        $property = (new ReflectionClass($class))->getProperty('alwaysTrustProxies');
        $property->setAccessible(true);

        return $property->getValue();
    }

    private function appMiddlewareTrustsAll(ScanContext $context, string $file): bool
    {
        $ast = $context->parser->parseFile($file);

        foreach (Ast::classes($ast ?? []) as $class) {
            $default = Ast::properties($class)['proxies'] ?? null;

            if ($default instanceof Node\Scalar\String_) {
                return $this->isAll($default->value);
            }
        }

        return false;
    }

    private function isAll(mixed $value): bool
    {
        if (is_array($value)) {
            return count($value) === 1 && in_array(reset($value), self::ALL, true);
        }

        return is_string($value) && in_array(trim($value), self::ALL, true);
    }
}
