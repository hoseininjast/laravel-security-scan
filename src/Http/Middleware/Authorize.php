<?php

declare(strict_types=1);

namespace Hoseininjast\SecurityScan\Http\Middleware;

use Closure;
use Illuminate\Contracts\Auth\Access\Gate;
use Illuminate\Contracts\Foundation\Application;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

/**
 * Lets a request into the dashboard only if the `viewSecurityScan` gate allows it. When the
 * application has not defined that gate, only the "local" environment is allowed. Every
 * response gets headers that keep it out of frames and caches.
 */
final class Authorize
{
    public const GATE = 'viewSecurityScan';

    public function __construct(
        private readonly Gate $gate,
        private readonly Application $app,
    ) {}

    public function handle(Request $request, Closure $next): Response
    {
        $allowed = $this->gate->has(self::GATE)
            ? $this->gate->forUser($request->user())->check(self::GATE)
            : $this->app->environment('local');

        abort_unless($allowed, 403);

        $response = $next($request);

        if ($response instanceof Response) {
            $response->headers->set('X-Frame-Options', 'DENY');
            $response->headers->set('X-Content-Type-Options', 'nosniff');
            $response->headers->set('Referrer-Policy', 'no-referrer');
            $response->headers->set('Cache-Control', 'no-store, private');
            $response->headers->set('X-Robots-Tag', 'noindex, nofollow');
        }

        return $response;
    }
}
