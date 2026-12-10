<?php

declare(strict_types=1);

namespace Hoseininjast\SecurityScan\Checks;

use PhpParser\Node;
use PhpParser\NodeFinder;
use Hoseininjast\SecurityScan\FindingKind;
use Hoseininjast\SecurityScan\ScanContext;
use Hoseininjast\SecurityScan\Severity;

/**
 * Telescope records every request, query, job, mail and exception, including headers, cookies and
 * request bodies. In production, access is controlled only by the `viewTelescope` gate.
 *
 * The gate is NOT executed (that would run application code). Instead the gate definition in
 * App\Providers\TelescopeServiceProvider is read statically and matched against known-permissive shapes.
 */
final class TelescopeCheck extends AbstractCheck
{
    private const PROVIDER = 'Laravel\\Telescope\\TelescopeServiceProvider';

    private const AUTHORIZE = 'Laravel\\Telescope\\Http\\Middleware\\Authorize';

    public function id(): string
    {
        return 'LSS050';
    }

    public function title(): string
    {
        return 'Telescope exposed in production';
    }

    public function severity(): Severity
    {
        return Severity::High;
    }

    public function description(): string
    {
        return 'Telescope stores and displays requests (with cookies, headers and bodies), SQL, mail, jobs and exceptions. '
            .'If the dashboard is reachable by anyone other than your team, it leaks session cookies, passwords posted in forms and personal data.';
    }

    public function remediation(): string
    {
        return 'Restrict the viewTelescope gate in App\\Providers\\TelescopeServiceProvider to specific staff (by email or role), '
            .'keep Authorize in telescope.middleware, or do not register Telescope in production (TELESCOPE_ENABLED=false, '
            .'or register its provider only in the local environment and install it with --dev).';
    }

    public function docsUrl(): string
    {
        return 'https://laravel.com/docs/telescope#dashboard-authorization';
    }

    public function falsePositives(): array
    {
        return [
            'The gate delegates to a method or policy that this static check cannot follow; it then reports only the low "review" finding.',
            'The Telescope path is additionally protected at the web server or network level (VPN, IP allow-list).',
        ];
    }

    public function productionOnly(): bool
    {
        return true;
    }

    public function run(ScanContext $context): iterable
    {
        if (! $context->providerLoaded(self::PROVIDER) || ! filter_var($context->config('telescope.enabled', true), FILTER_VALIDATE_BOOL)) {
            return;
        }

        $path = (string) $context->config('telescope.path', 'telescope');
        $middleware = array_map('strval', (array) $context->config('telescope.middleware', []));

        if (! in_array(self::AUTHORIZE, $middleware, true) && ! in_array('\\'.self::AUTHORIZE, $middleware, true)) {
            yield $this->finding(
                "Telescope is enabled at /{$path} and telescope.middleware does not include the Authorize middleware, so the viewTelescope gate is never checked.",
                'no-authorize',
                file: 'config/telescope.php',
            );

            return;
        }

        $providerFile = $context->classes->fileFor('App\\Providers\\TelescopeServiceProvider');
        $verdict = $providerFile === null ? null : $this->gateVerdict($context, $providerFile);

        if ($verdict === 'open') {
            yield $this->finding(
                "The viewTelescope gate always returns true: anyone can open /{$path} in production.",
                'gate-open',
                file: $context->relativePath((string) $providerFile),
            );
        } elseif ($verdict === 'any-user') {
            yield $this->finding(
                "The viewTelescope gate allows any authenticated user to open /{$path}. If users can register, that is everyone.",
                'gate-any-user',
                severity: Severity::Medium,
                file: $context->relativePath((string) $providerFile),
            );
        } elseif ($verdict === null) {
            yield $this->finding(
                "Telescope is enabled in production at /{$path}. Its viewTelescope gate could not be verified statically; confirm it only allows your team.",
                'enabled',
                severity: Severity::Low,
                kind: FindingKind::Review,
            );
        }
    }

    /** @return 'open'|'any-user'|'restricted'|null */
    private function gateVerdict(ScanContext $context, string $file): ?string
    {
        $ast = $context->parser->parseFile($file);

        if ($ast === null) {
            return null;
        }

        $finder = new NodeFinder;

        /** @var list<Node\Expr\StaticCall> $calls */
        $calls = $finder->find($ast, static fn (Node $n): bool => $n instanceof Node\Expr\StaticCall
            && $n->class instanceof Node\Name
            && in_array(strtolower($n->name instanceof Node\Identifier ? $n->name->toString() : ''), ['define', 'auth'], true));

        foreach ($calls as $call) {
            $method = strtolower((string) ($call->name instanceof Node\Identifier ? $call->name->toString() : ''));
            $class = $call->class instanceof Node\Name ? $call->class->toString() : '';
            $args = $call->getArgs();

            if ($method === 'define' && str_ends_with($class, 'Gate')
                && isset($args[0], $args[1]) && ($args[0]->value instanceof Node\Scalar\String_) && $args[0]->value->value === 'viewTelescope') {
                return $this->closureVerdict($args[1]->value);
            }

            if ($method === 'auth' && str_ends_with($class, 'Telescope') && isset($args[0])) {
                $verdict = $this->closureVerdict($args[0]->value);
                if ($verdict === 'open') {
                    return 'open';
                }
            }
        }

        // No gate defined in the app provider: Telescope's parent provider defines one with an empty
        // allow-list, which denies everyone in non-local environments.
        return 'restricted';
    }

    /** @return 'open'|'any-user'|'restricted'|null */
    private function closureVerdict(Node\Expr $expr): ?string
    {
        $returned = null;

        if ($expr instanceof Node\Expr\ArrowFunction) {
            $returned = $expr->expr;
        } elseif ($expr instanceof Node\Expr\Closure) {
            $stmts = array_values(array_filter($expr->stmts, static fn (Node $s): bool => ! $s instanceof Node\Stmt\Nop));
            if (count($stmts) === 1 && $stmts[0] instanceof Node\Stmt\Return_) {
                $returned = $stmts[0]->expr;
            }
        }

        if ($returned === null) {
            return null;
        }

        if ($returned instanceof Node\Expr\ConstFetch && strtolower($returned->name->toString()) === 'true') {
            return 'open';
        }

        if ($this->onlyChecksPresence($returned)) {
            return 'any-user';
        }

        return 'restricted';
    }

    private function onlyChecksPresence(Node\Expr $expr): bool
    {
        // $user !== null, null !== $user, $user != null
        if ($expr instanceof Node\Expr\BinaryOp\NotIdentical || $expr instanceof Node\Expr\BinaryOp\NotEqual) {
            $isNull = static fn (Node\Expr $e): bool => $e instanceof Node\Expr\ConstFetch && strtolower($e->name->toString()) === 'null';

            return ($expr->left instanceof Node\Expr\Variable && $isNull($expr->right))
                || ($expr->right instanceof Node\Expr\Variable && $isNull($expr->left));
        }

        // (bool) $user, isset($user), ! is_null($user)
        if ($expr instanceof Node\Expr\Cast\Bool_) {
            return $expr->expr instanceof Node\Expr\Variable;
        }

        if ($expr instanceof Node\Expr\Isset_) {
            return count($expr->vars) === 1 && $expr->vars[0] instanceof Node\Expr\Variable;
        }

        if ($expr instanceof Node\Expr\BooleanNot && $expr->expr instanceof Node\Expr\FuncCall
            && $expr->expr->name instanceof Node\Name && strtolower($expr->expr->name->toString()) === 'is_null') {
            return true;
        }

        // auth()->check()
        return $expr instanceof Node\Expr\MethodCall && $expr->name instanceof Node\Identifier
            && strtolower($expr->name->toString()) === 'check'
            && $expr->var instanceof Node\Expr\FuncCall && $expr->var->name instanceof Node\Name
            && strtolower($expr->var->name->toString()) === 'auth';
    }
}
