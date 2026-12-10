<?php

declare(strict_types=1);

namespace Hoseininjast\SecurityScan\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

/**
 * Picks the dashboard language: ?lang= (remembered in the session), then the configured
 * locale, then the application locale. Only en and fa exist; anything else falls back to en.
 */
final class SetLocale
{
    public const LOCALES = ['en', 'fa'];

    public function handle(Request $request, Closure $next): Response
    {
        $requested = $request->query('lang');

        if (is_string($requested) && in_array($requested, self::LOCALES, true) && $request->hasSession()) {
            $request->session()->put('security-scan.locale', $requested);
        }

        $candidates = [
            $request->hasSession() ? $request->session()->get('security-scan.locale') : null,
            config('security-scan.dashboard.locale'),
            app()->getLocale(),
        ];

        $locale = 'en';
        foreach ($candidates as $candidate) {
            if (is_string($candidate) && in_array(substr($candidate, 0, 2), self::LOCALES, true)) {
                $locale = substr($candidate, 0, 2);

                break;
            }
        }

        app()->setLocale($locale);

        return $next($request);
    }
}
