<?php

declare(strict_types=1);

namespace Hoseininjast\SecurityScan\Support;

use Hoseininjast\SecurityScan\ScanContext;
use PhpParser\Node;
use PhpParser\NodeFinder;

/**
 * Judges authorization gates (Gate::define('viewX', ...), Package::auth(...)) by reading their
 * source. Gates are never executed: that would run application code.
 */
final class GateAnalyzer
{
    /**
     * Verdict for a gate defined anywhere in the given files.
     *
     * - 'open': the callback always returns true;
     * - 'any-user': it only checks that a user is logged in;
     * - 'restricted': it checks something more, or no definition was found (the package default applies);
     * - null: a definition exists but its shape cannot be judged statically.
     *
     * @param  list<string>  $files
     * @param  string|null  $authClass  short class name of a facade with a static auth() callback, e.g. "Horizon"
     * @return 'open'|'any-user'|'restricted'|null
     */
    public static function verdict(ScanContext $context, array $files, string $gate, ?string $authClass = null): ?string
    {
        $finder = new NodeFinder;
        $found = 'restricted';

        foreach ($files as $file) {
            $ast = $context->parser->parseFile($file);

            if ($ast === null) {
                continue;
            }

            /** @var list<Node\Expr\StaticCall> $calls */
            $calls = $finder->find($ast, static fn (Node $n): bool => $n instanceof Node\Expr\StaticCall
                && $n->class instanceof Node\Name
                && in_array(Ast::callName($n), ['define', 'auth'], true));

            foreach ($calls as $call) {
                $class = $call->class instanceof Node\Name ? $call->class->toString() : '';
                $args = $call->getArgs();

                if (Ast::callName($call) === 'define' && str_ends_with($class, 'Gate')
                    && isset($args[0], $args[1]) && Ast::stringValue($args[0]->value) === $gate) {
                    return self::closureVerdict($args[1]->value);
                }

                if ($authClass !== null && Ast::callName($call) === 'auth' && str_ends_with($class, $authClass) && isset($args[0])) {
                    $verdict = self::closureVerdict($args[0]->value);

                    if ($verdict === 'open' || $verdict === 'any-user') {
                        $found = $verdict;
                    }
                }
            }
        }

        return $found;
    }

    /**
     * Files of the application's service providers (app/Providers), where gates are defined.
     *
     * @return list<string>
     */
    public static function providerFiles(ScanContext $context): array
    {
        return $context->parser->phpFiles([$context->path('app/Providers')]);
    }

    /** @return 'open'|'any-user'|'restricted'|null */
    public static function closureVerdict(Node\Expr $expr): ?string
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

        if (self::onlyChecksPresence($returned)) {
            return 'any-user';
        }

        return 'restricted';
    }

    private static function onlyChecksPresence(Node\Expr $expr): bool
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
