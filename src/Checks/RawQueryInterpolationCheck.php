<?php

declare(strict_types=1);

namespace YourVendor\SecurityScan\Checks;

use PhpParser\Node;
use PhpParser\NodeFinder;
use YourVendor\SecurityScan\FindingKind;
use YourVendor\SecurityScan\ScanContext;
use YourVendor\SecurityScan\Severity;
use YourVendor\SecurityScan\Support\Ast;

/**
 * Static heuristic: raw SQL methods whose SQL argument is built with variable interpolation,
 * concatenation or sprintf(). Findings are always "review" items, never "vulnerable": the scanner
 * cannot know whether the interpolated value is user-controlled.
 */
final class RawQueryInterpolationCheck extends AbstractCheck
{
    /** Builder methods (instance or static) whose first argument is raw SQL. */
    private const RAW_METHODS = [
        'whereraw', 'orwhereraw', 'havingraw', 'orhavingraw', 'selectraw', 'orderbyraw', 'groupbyraw',
    ];

    /** DB facade static methods whose first argument is SQL. */
    private const DB_METHODS = [
        'raw', 'select', 'selectone', 'statement', 'unprepared', 'insert', 'update', 'delete', 'affectingstatement', 'cursor', 'scalar',
    ];

    /** Function calls whose result is safe to interpolate. */
    private const SAFE_FUNCTIONS = ['intval', 'floatval', 'count', 'abs', 'max', 'min', 'str_repeat', 'array_fill'];

    /** Method calls whose result is a schema identifier, not user input. */
    private const SAFE_METHODS = ['gettable', 'getkeyname', 'getqualifiedkeyname', 'qualifycolumn', 'gettableprefix', 'getforeignkey', 'getmorphclass', 'wrap', 'wraptable'];

    public function id(): string
    {
        return 'LSS070';
    }

    public function title(): string
    {
        return 'Raw SQL built with interpolation (review)';
    }

    public function severity(): Severity
    {
        return Severity::Medium;
    }

    public function description(): string
    {
        return 'Raw query methods (DB::raw, whereRaw, selectRaw, orderByRaw...) send their SQL string to the database as-is. '
            .'If a variable inside that string can be influenced by a user, it is a SQL injection. This is a static heuristic: '
            .'it flags interpolation and concatenation for a human to review, it does not prove the code is vulnerable.';
    }

    public function remediation(): string
    {
        return 'Use bindings: ->whereRaw(\'price > ?\', [$price]). For identifiers (column names, sort direction) that cannot '
            .'be bound, validate against an allow-list first, e.g. in_array($column, [\'name\', \'created_at\'], true).';
    }

    public function docsUrl(): string
    {
        return 'https://laravel.com/docs/queries#raw-expressions';
    }

    public function falsePositives(): array
    {
        return [
            'The interpolated value is a constant, a config value, an allow-listed column name or otherwise never user-controlled.',
            'The value is cast or validated earlier in the method (casts inline in the SQL string, like (int) $id, are already ignored).',
        ];
    }

    public function run(ScanContext $context): iterable
    {
        $finder = new NodeFinder;

        foreach ($context->parser->phpFiles($context->codePaths) as $file) {
            $ast = $context->parser->parseFile($file);

            if ($ast === null) {
                continue;
            }

            $relative = $context->relativePath($file);
            $perFile = [];

            /** @var list<Node\Expr\CallLike> $calls */
            $calls = $finder->find($ast, fn (Node $n): bool => $this->isRawCall($n));

            // In a fluent chain every call starts on the chain's first line; use the method name's line.
            usort($calls, fn (Node $a, Node $b): int => $this->line($a) <=> $this->line($b));

            foreach ($calls as $call) {
                $args = $call->getArgs();

                if ($args === [] || ! $this->isInterpolated($args[0]->value)) {
                    continue;
                }

                $method = (string) Ast::callName($call);
                $prefix = $call instanceof Node\Expr\StaticCall && $call->class instanceof Node\Name
                    ? $this->shortName($call->class->toString()).'::' : '->';

                // Fingerprint by method and occurrence index so line shifts don't invalidate baselines.
                $perFile[$method] = ($perFile[$method] ?? 0) + 1;

                yield $this->finding(
                    "{$prefix}{$this->displayName($method)}() is given a SQL string built from variables. Check that no user input reaches it unbound.",
                    $relative.':'.$method.':'.$perFile[$method],
                    file: $relative,
                    line: $this->line($call),
                    kind: FindingKind::Review,
                );
            }
        }
    }

    private function line(Node $call): int
    {
        $name = $call instanceof Node\Expr\MethodCall || $call instanceof Node\Expr\StaticCall || $call instanceof Node\Expr\NullsafeMethodCall
            ? $call->name : null;

        return $name instanceof Node ? $name->getStartLine() : $call->getStartLine();
    }

    private function isRawCall(Node $node): bool
    {
        $name = Ast::callName($node);

        if ($name === null) {
            return false;
        }

        if (in_array($name, self::RAW_METHODS, true)) {
            return true;
        }

        return $node instanceof Node\Expr\StaticCall
            && $node->class instanceof Node\Name
            && $this->shortName($node->class->toString()) === 'DB'
            && in_array($name, self::DB_METHODS, true);
    }

    private function isInterpolated(Node\Expr $expr): bool
    {
        if ($expr instanceof Node\Scalar\Encapsed || $expr instanceof Node\Scalar\InterpolatedString) {
            foreach ($expr->parts as $part) {
                if (! $part instanceof Node\Scalar\EncapsedStringPart && ! $part instanceof Node\InterpolatedStringPart && ! $this->isSafe($part)) {
                    return true;
                }
            }

            return false;
        }

        if ($expr instanceof Node\Expr\BinaryOp\Concat) {
            return ! $this->isSafe($expr->left) || ! $this->isSafe($expr->right);
        }

        if ($expr instanceof Node\Expr\FuncCall && $expr->name instanceof Node\Name
            && in_array(strtolower($expr->name->toString()), ['sprintf', 'vsprintf'], true)) {
            foreach (array_slice($expr->getArgs(), 1) as $arg) {
                if (! $this->isSafe($arg->value)) {
                    return true;
                }
            }
        }

        return false;
    }

    /** True when the expression cannot carry attacker-controlled SQL. */
    private function isSafe(Node $expr): bool
    {
        if ($expr instanceof Node\Scalar\String_ || $expr instanceof Node\Scalar\LNumber || $expr instanceof Node\Scalar\DNumber
            || $expr instanceof Node\Scalar\Int_ || $expr instanceof Node\Scalar\Float_
            || $expr instanceof Node\Expr\ClassConstFetch || $expr instanceof Node\Expr\ConstFetch
            || $expr instanceof Node\Scalar\MagicConst) {
            return true;
        }

        if ($expr instanceof Node\Expr\Cast\Int_ || $expr instanceof Node\Expr\Cast\Double || $expr instanceof Node\Expr\Cast\Bool_) {
            return true;
        }

        if ($expr instanceof Node\Expr\BinaryOp\Concat) {
            return $this->isSafe($expr->left) && $this->isSafe($expr->right);
        }

        if ($expr instanceof Node\Scalar\Encapsed || $expr instanceof Node\Scalar\InterpolatedString) {
            return $expr instanceof Node\Expr && ! $this->isInterpolated($expr);
        }

        if ($expr instanceof Node\Expr\FuncCall && $expr->name instanceof Node\Name) {
            $name = strtolower($expr->name->toString());

            if (in_array($name, self::SAFE_FUNCTIONS, true)) {
                return true;
            }

            // implode(',', array_fill(0, count($ids), '?')) — placeholder lists.
            if (in_array($name, ['implode', 'join'], true)) {
                foreach ($expr->getArgs() as $arg) {
                    if ($arg->value instanceof Node\Expr\FuncCall && $this->isSafe($arg->value)) {
                        return true;
                    }
                }
            }
        }

        $method = Ast::callName($expr);

        return $method !== null && in_array($method, self::SAFE_METHODS, true);
    }

    private function shortName(string $class): string
    {
        $pos = strrpos($class, '\\');

        return $pos === false ? $class : substr($class, $pos + 1);
    }

    private function displayName(string $lower): string
    {
        $map = [
            'whereraw' => 'whereRaw', 'orwhereraw' => 'orWhereRaw', 'havingraw' => 'havingRaw', 'orhavingraw' => 'orHavingRaw',
            'selectraw' => 'selectRaw', 'orderbyraw' => 'orderByRaw', 'groupbyraw' => 'groupByRaw', 'joinraw' => 'joinRaw',
            'selectone' => 'selectOne', 'affectingstatement' => 'affectingStatement',
        ];

        return $map[$lower] ?? $lower;
    }
}
