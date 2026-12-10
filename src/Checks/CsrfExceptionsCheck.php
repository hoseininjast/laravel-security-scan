<?php

declare(strict_types=1);

namespace Hoseininjast\SecurityScan\Checks;

use Hoseininjast\SecurityScan\Finding;
use Hoseininjast\SecurityScan\ScanContext;
use Hoseininjast\SecurityScan\Severity;
use Hoseininjast\SecurityScan\Support\Ast;
use PhpParser\Node;
use PhpParser\NodeFinder;

/**
 * CSRF protection switched off too broadly: a "*" exception, exceptions for login/account routes,
 * a "web" middleware group without CSRF verification, or state-changing routes that remove it.
 *
 * Exceptions are read from App\Http\Middleware\VerifyCsrfToken::$except (Laravel 10),
 * validateCsrfTokens(except: [...]) / preventRequestForgery(except: [...]) in bootstrap/app.php
 * (Laravel 11+) and ValidateCsrfToken::except([...]) / PreventRequestForgery::except([...]) calls.
 */
final class CsrfExceptionsCheck extends AbstractCheck
{
    /** Path segments that should never be exempt: they change the logged-in user's state. */
    private const SENSITIVE = ['login', 'logout', 'register', 'password', 'profile', 'account', 'settings', 'admin', 'user', 'two-factor', 'email'];

    public function id(): string
    {
        return 'LSS031';
    }

    public function title(): string
    {
        return 'CSRF protection disabled too broadly';
    }

    public function severity(): Severity
    {
        return Severity::High;
    }

    public function description(): string
    {
        return 'CSRF protection stops other websites from submitting forms to your app with your users\' session cookies. '
            .'Exempting every route, or routes that change the account (login, password, profile, admin), lets any website '
            .'a logged-in user visits act on their behalf.';
    }

    public function remediation(): string
    {
        return 'Exempt only the exact routes that receive third-party callbacks (for example webhooks/stripe), and verify those '
            .'callbacks with a signature instead. Keep CSRF verification in the "web" middleware group. Move token-authenticated '
            .'API endpoints to routes/api.php rather than exempting them from CSRF.';
    }

    public function docsUrl(): string
    {
        return 'https://laravel.com/docs/csrf#csrf-excluding-uris';
    }

    public function falsePositives(): array
    {
        return [
            'An exempt path that matches a sensitive word (e.g. "user") but only receives signed third-party callbacks.',
            'Routes authenticated only by API tokens (never by the session cookie) that live in the web routes file.',
            'A custom CSRF middleware whose class name contains neither "Csrf" nor "RequestForgery" is not recognised in the web group.',
        ];
    }

    public function run(ScanContext $context): iterable
    {
        foreach ($this->exceptions($context) as [$pattern, $file, $line]) {
            $normalized = trim($pattern, '/');

            if ($normalized === '*' || $normalized === '') {
                yield $this->finding(
                    "CSRF verification is disabled for every route (exception \"{$pattern}\").",
                    'except:'.$pattern,
                    file: $file,
                    line: $line,
                );

                continue;
            }

            $segments = preg_split('#[/.*_]+#', strtolower($normalized)) ?: [];

            if (array_intersect($segments, self::SENSITIVE) !== []) {
                yield $this->finding(
                    "CSRF verification is disabled for \"{$pattern}\", which looks like an account or admin route.",
                    'except:'.$pattern,
                    severity: Severity::Medium,
                    file: $file,
                    line: $line,
                );
            }
        }

        yield from $this->webGroup($context);
        yield from $this->routesWithoutCsrf($context);
    }

    /** @return iterable<Finding> */
    private function webGroup(ScanContext $context): iterable
    {
        $groups = $context->router->getMiddlewareGroups();

        if (! isset($groups['web'])) {
            return;
        }

        foreach ((array) $groups['web'] as $middleware) {
            if (is_string($middleware) && self::isCsrfMiddleware($middleware)) {
                return;
            }
        }

        yield $this->finding(
            'The "web" middleware group does not verify CSRF tokens, so no session-authenticated form is protected.',
            'web-group',
        );
    }

    /** @return iterable<Finding> */
    private function routesWithoutCsrf(ScanContext $context): iterable
    {
        foreach ($context->router->getRoutes()->getRoutes() as $route) {
            if (array_diff($route->methods(), ['GET', 'HEAD', 'OPTIONS']) === []) {
                continue;
            }

            foreach ($route->excludedMiddleware() as $excluded) {
                if (is_string($excluded) && self::isCsrfMiddleware($excluded)) {
                    $uri = $route->uri();

                    yield $this->finding(
                        "Route {$uri} removes CSRF verification with withoutMiddleware().",
                        'route:'.$uri,
                        severity: Severity::Medium,
                    );

                    break;
                }
            }
        }
    }

    /**
     * @return list<array{0: string, 1: string|null, 2: int|null}> [pattern, file, line]
     */
    private function exceptions(ScanContext $context): array
    {
        $found = [];

        // Laravel 10 and earlier skeletons: protected $except = [...] on the app's middleware.
        $middleware = $context->classes->fileFor('App\\Http\\Middleware\\VerifyCsrfToken');

        if ($middleware !== null) {
            foreach (Ast::classes($context->parser->parseFile($middleware) ?? []) as $class) {
                foreach ($this->strings(Ast::properties($class)['except'] ?? null) as [$pattern, $line]) {
                    $found[] = [$pattern, $context->relativePath($middleware), $line];
                }
            }
        }

        // Laravel 11+: ->validateCsrfTokens(except: [...]), ->preventRequestForgery(except: [...]) (13) and ::except([...]).
        $finder = new NodeFinder;
        $files = array_filter([$context->path('bootstrap/app.php'), ...$context->parser->phpFiles([$context->path('app/Providers')])], 'is_file');

        foreach ($files as $file) {
            $calls = $finder->find($context->parser->parseFile($file) ?? [], static fn (Node $n): bool => (
                ($n instanceof Node\Expr\MethodCall && in_array(Ast::callName($n), ['validatecsrftokens', 'preventrequestforgery'], true))
                || ($n instanceof Node\Expr\StaticCall && Ast::callName($n) === 'except'
                    && $n->class instanceof Node\Name && self::isCsrfMiddleware($n->class->toString()))
            ));

            foreach ($calls as $call) {
                if (! $call instanceof Node\Expr\CallLike) {
                    continue;
                }

                foreach ($call->getArgs() as $index => $arg) {
                    $named = $arg->name?->toString();

                    if ($named === 'except' || ($named === null && $index === 0)) {
                        foreach ($this->strings($arg->value) as [$pattern, $line]) {
                            $found[] = [$pattern, $context->relativePath($file), $line];
                        }
                    }
                }
            }
        }

        return $found;
    }

    /** VerifyCsrfToken / ValidateCsrfToken (Laravel 10-12), PreventRequestForgery (Laravel 13), or app subclasses. */
    private static function isCsrfMiddleware(string $class): bool
    {
        return stripos($class, 'csrf') !== false || stripos($class, 'requestforgery') !== false;
    }

    /** @return list<array{0: string, 1: int}> */
    private function strings(?Node\Expr $expr): array
    {
        if ($expr instanceof Node\Scalar\String_) {
            return [[$expr->value, $expr->getStartLine()]];
        }

        if (! $expr instanceof Node\Expr\Array_) {
            return [];
        }

        $strings = [];

        foreach ($expr->items as $item) {
            if ($item !== null && $item->value instanceof Node\Scalar\String_) {
                $strings[] = [$item->value->value, $item->value->getStartLine()];
            }
        }

        return $strings;
    }
}
