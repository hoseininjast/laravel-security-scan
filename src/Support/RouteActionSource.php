<?php

declare(strict_types=1);

namespace Hoseininjast\SecurityScan\Support;

use Closure;
use Illuminate\Routing\Route;
use PhpParser\Node;
use ReflectionFunction;
use Hoseininjast\SecurityScan\ScanContext;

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
