<?php

declare(strict_types=1);

namespace Hoseininjast\SecurityScan\Support;

use Closure;
use Hoseininjast\SecurityScan\ScanContext;
use Illuminate\Routing\Route;
use Illuminate\Routing\RouteAction;
use PhpParser\Node;
use PhpParser\NodeFinder;
use ReflectionFunction;

/**
 * Finds the source code of a route's action WITHOUT executing it: closures via reflection metadata
 * (file + line numbers), controller methods via Composer's class map and the PHP parser.
 */
final class RouteActionSource
{
    public function __construct(
        public readonly string $file,
        public readonly int $startLine,
        public readonly int $endLine,
        public readonly string $code,
        /** @var list<string> fully qualified parameter type names */
        public readonly array $parameterTypes = [],
        /** @var list<string> traits used by the controller class */
        public readonly array $traits = [],
    ) {}

    public static function for(Route $route, ScanContext $context): ?self
    {
        $uses = $route->getAction('uses');

        if (RouteAction::containsSerializedClosure($route->getAction())) {
            return is_string($uses) ? self::forSerializedClosure($uses, $context) : null;
        }

        if ($uses instanceof Closure) {
            return self::forClosure($uses);
        }

        if (! is_string($uses)) {
            return null;
        }

        [$class, $method] = str_contains($uses, '@') ? explode('@', $uses, 2) : [$uses, '__invoke'];

        return self::forMethod($context, $class, $method);
    }

    private static function forClosure(Closure $closure): ?self
    {
        $reflection = new ReflectionFunction($closure);
        $file = $reflection->getFileName();

        if ($file === false || ! is_file($file)) {
            return null;
        }

        $start = (int) $reflection->getStartLine();
        $end = (int) $reflection->getEndLine();
        $lines = file($file) ?: [];
        $code = implode('', array_slice($lines, $start - 1, $end - $start + 1));

        $types = [];
        foreach ($reflection->getParameters() as $parameter) {
            $type = $parameter->getType();
            if ($type instanceof \ReflectionNamedType && ! $type->isBuiltin()) {
                $types[] = $type->getName();
            }
        }

        return new self($file, $start, $end, $code, $types);
    }

    /**
     * Closures in cached routes (php artisan route:cache) are stored serialized. The closure's source
     * code is a plain string inside that payload, so it is read as text: the payload is never
     * unserialized, because unserializing a closure evaluates its code.
     */
    private static function forSerializedClosure(string $serialized, ScanContext $context): ?self
    {
        $marker = 's:8:"function";s:';
        $at = strpos($serialized, $marker);

        if ($at === false || preg_match('/\G(\d+):"/', $serialized, $m, 0, $at + strlen($marker)) !== 1) {
            return null;
        }

        $code = substr($serialized, $at + strlen($marker) + strlen($m[0]), (int) $m[1]);

        $types = [];
        $ast = $context->parser->parseCode('<?php '.$code.';');
        $function = $ast === null ? null : (new NodeFinder)->findFirst($ast, static fn (Node $n): bool => $n instanceof Node\Expr\Closure || $n instanceof Node\Expr\ArrowFunction);

        if ($function instanceof Node\Expr\Closure || $function instanceof Node\Expr\ArrowFunction) {
            foreach ($function->params as $param) {
                if ($param->type instanceof Node\Name) {
                    $types[] = ltrim($param->type->toString(), '\\');
                }
            }
        }

        // The code now lives in the route cache file; there is no meaningful line number.
        $cache = $context->path('bootstrap/cache/routes-v7.php');

        return new self($cache, 0, 0, $code, $types);
    }

    private static function forMethod(ScanContext $context, string $class, string $method): ?self
    {
        $file = $context->classes->fileFor($class);
        $ast = $file === null ? null : $context->parser->parseFile($file);

        if ($file === null || $ast === null) {
            return null;
        }

        foreach (Ast::classes($ast) as $node) {
            if (Ast::className($node) !== ltrim($class, '\\')) {
                continue;
            }

            $traits = [];
            foreach ($node->stmts as $stmt) {
                if ($stmt instanceof Node\Stmt\TraitUse) {
                    foreach ($stmt->traits as $trait) {
                        $traits[] = $trait->toString();
                    }
                }
            }

            $classMethod = $node->getMethod($method);

            if ($classMethod === null) {
                return new self($file, $node->getStartLine(), $node->getEndLine(), '', [], $traits);
            }

            $lines = file($file) ?: [];
            $code = implode('', array_slice($lines, $classMethod->getStartLine() - 1, $classMethod->getEndLine() - $classMethod->getStartLine() + 1));

            $types = [];
            foreach ($classMethod->params as $param) {
                if ($param->type instanceof Node\Name) {
                    $types[] = $param->type->toString();
                }
            }

            return new self($file, $classMethod->getStartLine(), $classMethod->getEndLine(), $code, $types, $traits);
        }

        return null;
    }
}
