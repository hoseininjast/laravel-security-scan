<?php

declare(strict_types=1);

namespace Hoseininjast\SecurityScan\Checks;

use Hoseininjast\SecurityScan\ScanContext;
use Hoseininjast\SecurityScan\Severity;
use Hoseininjast\SecurityScan\Support\RouteActionSource;
use Illuminate\Routing\Route;

/**
 * Login, registration, password reset and 2FA routes that accept POST without any rate limiting.
 *
 * A route counts as rate limited when it has throttle middleware (directly or via a middleware group),
 * or when its action / form request visibly uses RateLimiter (as Laravel Breeze's LoginRequest does)
 * or the legacy ThrottlesLogins trait.
 */
final class AuthRouteThrottleCheck extends AbstractCheck
{
    private const NAMES = [
        'login', 'login.store', 'login.attempt', 'register', 'register.store',
        'password.email', 'password.store', 'two-factor.login', 'two-factor.login.store',
    ];

    private const URI_PATTERN = '~(^|/)(login|log-in|signin|sign-in|register|signup|sign-up|forgot-password|reset-password|password/(email|reset)|two-factor-challenge)$~i';

    private const LIMITER_PATTERN = '/\bRateLimiter\b|tooManyAttempts|ensureIsNotRateLimited|ThrottlesLogins/';

    public function id(): string
    {
        return 'LSS080';
    }

    public function title(): string
    {
        return 'Authentication route without rate limiting';
    }

    public function severity(): Severity
    {
        return Severity::Medium;
    }

    public function description(): string
    {
        return 'Without rate limiting, attackers can try unlimited passwords against the login form (brute force / credential stuffing), '
            .'flood the password reset form to spam users\' inboxes, or create accounts in bulk.';
    }

    public function remediation(): string
    {
        return 'Add throttle middleware, e.g. ->middleware(\'throttle:6,1\') or a named limiter defined with RateLimiter::for(\'login\', ...) '
            .'keyed by email + IP. With Fortify, keep fortify.limiters.login configured.';
    }

    public function docsUrl(): string
    {
        return 'https://laravel.com/docs/routing#rate-limiting';
    }

    public function falsePositives(): array
    {
        return [
            'Rate limiting is enforced outside Laravel (WAF, API gateway, Cloudflare rules, nginx limit_req).',
            'Rate limiting happens in a service class or middleware with an unusual name that the controller calls indirectly.',
        ];
    }

    public function run(ScanContext $context): iterable
    {
        foreach ($context->router->getRoutes()->getRoutes() as $route) {
            if (! $this->isAuthRoute($route) || $this->isThrottled($route, $context)) {
                continue;
            }

            $source = RouteActionSource::for($route, $context);

            if ($source !== null && $this->actionRateLimits($source, $context)) {
                continue;
            }

            $label = 'POST /'.ltrim($route->uri(), '/').($route->getName() ? " ({$route->getName()})" : '');

            yield $this->finding(
                "{$label} has no throttle middleware and no visible RateLimiter use.",
                'route:'.($route->getName() ?? $route->uri()),
                file: $source !== null ? $context->relativePath($source->file) : null,
                line: $source?->startLine ?: null,
            );
        }
    }

    private function isAuthRoute(Route $route): bool
    {
        if (! in_array('POST', $route->methods(), true)) {
            return false;
        }

        $name = $route->getName();

        if ($name !== null && in_array($name, self::NAMES, true)) {
            return true;
        }

        return preg_match(self::URI_PATTERN, trim($route->uri(), '/')) === 1;
    }

    private function isThrottled(Route $route, ScanContext $context): bool
    {
        try {
            $middleware = $context->router->gatherRouteMiddleware($route);
        } catch (\Throwable) {
            $middleware = $route->gatherMiddleware();
        }

        foreach ($middleware as $item) {
            if (! is_string($item)) {
                continue;
            }

            if (str_starts_with($item, 'throttle') || str_contains($item, 'ThrottleRequests')) {
                return true;
            }
        }

        return false;
    }

    private function actionRateLimits(RouteActionSource $source, ScanContext $context): bool
    {
        if (preg_match(self::LIMITER_PATTERN, $source->code) === 1) {
            return true;
        }

        foreach ($source->traits as $trait) {
            if (str_ends_with($trait, 'ThrottlesLogins')) {
                return true;
            }
        }

        // Form requests and other injected classes (e.g. Breeze's LoginRequest::authenticate()).
        foreach ($source->parameterTypes as $type) {
            $file = $context->classes->fileFor($type);

            if ($file !== null && ! str_contains($file, '/vendor/') && preg_match(self::LIMITER_PATTERN, (string) file_get_contents($file)) === 1) {
                return true;
            }
        }

        return false;
    }
}
