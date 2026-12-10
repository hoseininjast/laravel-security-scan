<?php

declare(strict_types=1);

namespace Hoseininjast\SecurityScan\Support;

use PhpParser\Node;
use PhpParser\NodeFinder;

/**
 * Small AST helpers that work with nikic/php-parser v4 and v5.
 */
final class Ast
{
    /**
     * Property declarations (name => default value node) declared directly in a class.
     *
     * @return array<string, Node\Expr|null>
     */
    public static function properties(Node\Stmt\ClassLike $class): array
    {
        $properties = [];

        foreach ($class->stmts as $stmt) {
            if (! $stmt instanceof Node\Stmt\Property) {
                continue;
            }

            foreach ($stmt->props as $prop) {
                $properties[$prop->name->toString()] = $prop->default;
            }
        }

        return $properties;
    }

    /**
     * Fully qualified names of attributes on a class.
     *
     * @return list<string>
     */
    public static function attributeNames(Node\Stmt\Class_ $class): array
    {
        $names = [];

        foreach ($class->attrGroups as $group) {
            foreach ($group->attrs as $attr) {
                $names[] = $attr->name->toString();
            }
        }

        return $names;
    }

    /**
     * Fully qualified names of the traits a class or trait uses directly.
     *
     * @return list<string>
     */
    public static function traitUses(Node\Stmt\ClassLike $class): array
    {
        $traits = [];

        foreach ($class->stmts as $stmt) {
            if ($stmt instanceof Node\Stmt\TraitUse) {
                foreach ($stmt->traits as $trait) {
                    $traits[] = $trait->toString();
                }
            }
        }

        return $traits;
    }

    /**
     * @param  list<Node>  $ast
     * @return list<Node\Stmt\Trait_>
     */
    public static function traits(array $ast): array
    {
        /** @var list<Node\Stmt\Trait_> */
        return array_values((new NodeFinder)->findInstanceOf($ast, Node\Stmt\Trait_::class));
    }

    /** @param  list<Node>  $ast
     * @return list<Node\Stmt\Class_>
     */
    public static function classes(array $ast): array
    {
        /** @var list<Node\Stmt\Class_> */
        return array_values(array_filter(
            (new NodeFinder)->findInstanceOf($ast, Node\Stmt\Class_::class),
            static fn (Node\Stmt\Class_ $c): bool => $c->name !== null,
        ));
    }

    public static function className(Node\Stmt\ClassLike $class): string
    {
        if (isset($class->namespacedName)) {
            return $class->namespacedName->toString();
        }

        return $class->name?->toString() ?? '';
    }

    public static function isEmptyArray(?Node\Expr $expr): bool
    {
        return $expr instanceof Node\Expr\Array_ && $expr->items === [];
    }

    public static function stringValue(?Node\Expr $expr): ?string
    {
        return $expr instanceof Node\Scalar\String_ ? $expr->value : null;
    }

    /** Lower-cased method / static call name, or null for dynamic names. */
    public static function callName(Node $node): ?string
    {
        if (($node instanceof Node\Expr\MethodCall || $node instanceof Node\Expr\StaticCall || $node instanceof Node\Expr\NullsafeMethodCall)
            && $node->name instanceof Node\Identifier) {
            return strtolower($node->name->toString());
        }

        return null;
    }
}
