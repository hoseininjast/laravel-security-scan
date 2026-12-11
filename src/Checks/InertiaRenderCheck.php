<?php

declare(strict_types=1);

namespace Hoseininjast\SecurityScan\Checks;

use Hoseininjast\SecurityScan\Finding;
use Hoseininjast\SecurityScan\FindingKind;
use Hoseininjast\SecurityScan\ScanContext;
use Hoseininjast\SecurityScan\Severity;
use PhpParser\Node;
use PhpParser\NodeFinder;

/**
 * Controllers passing whole Eloquent models or ->get() collections straight into
 * Inertia::render(). Heuristic, so review.
 */
final class InertiaRenderCheck extends AbstractCheck
{
    public function id(): string
    {
        return 'LSS124';
    }

    public function title(): string
    {
        return 'Inertia::render() receiving whole models or collections';
    }

    public function severity(): Severity
    {
        return Severity::Medium;
    }

    public function description(): string
    {
        return 'Passing entire Eloquent models or ->get() collections directly to Inertia::render() exposes all '
            .'model attributes to the front-end as JSON. This can leak sensitive data like password hashes, '
            .'remember tokens, internal flags, or pivots. This check flags such patterns for review.';
    }

    public function remediation(): string
    {
        return 'Transform data before passing to Inertia::render(): use API Resources (ModelResource::collection()), '
            .'->only() to select specific attributes, or custom arrays. Example: '
            ."\$users = User::all()->map(fn (\$u) => ['id' => \$u->id, 'name' => \$u->name]);";
    }

    public function docsUrl(): string
    {
        return 'https://inertiajs.com/responses';
    }

    public function falsePositives(): array
    {
        return [
            'Model\'s $hidden/$visible protects sensitive fields (this check cannot verify that).',
            'Collection is already transformed via API Resources (check cannot detect resource usage).',
            'Data is only used in non-rendered components or for client-side logic that does not display it.',
            'The model genuinely has no sensitive attributes (e.g. a Category lookup table).',
        ];
    }

    public function run(ScanContext $context): iterable
    {
        if (! $context->stackDetector->hasInertia()) {
            return;
        }

        $finder = new NodeFinder;

        foreach ($context->parser->phpFiles($context->codePaths) as $file) {
            $ast = $context->parser->parseFile($file);

            if ($ast === null) {
                continue;
            }

            $relative = $context->relativePath($file);

            if ($context->isExcluded($file)) {
                continue;
            }

            $renderCalls = $finder->find($ast, fn (Node $n): bool => $n instanceof Node\Expr\StaticCall
                && $n->class instanceof Node\Name
                && $this->isInertiaClass($n->class)
                && $n->name instanceof Node\Identifier
                && strtolower($n->name->toString()) === 'render'
            );

            foreach ($renderCalls as $call) {
                if (! $call instanceof Node\Expr\StaticCall) {
                    continue;
                }

                yield from $this->checkRenderCall($call, $relative, $context);
            }
        }
    }

    private function isInertiaClass(Node\Name $class): bool
    {
        $name = $class->toString();

        return $name === 'Inertia'
            || $name === 'Inertia\\Inertia'
            || str_ends_with($name, '\\Inertia');
    }

    /** @return iterable<Finding> */
    private function checkRenderCall(Node\Expr\StaticCall $call, string $file, ScanContext $context): iterable
    {
        $args = $call->getArgs();

        // Inertia::render(component, props) - check the second argument (props)
        if (count($args) < 2) {
            return;
        }

        $props = $args[1]->value;

        if (! $props instanceof Node\Expr\Array_) {
            // Could be a variable holding props - we can't analyze it statically
            return;
        }

        $perFileCount = 0;

        foreach ($props->items as $item) {
            if (! $item instanceof Node\Expr\ArrayItem) {
                continue;
            }

            $value = $item->value;
            $key = $item->key instanceof Node\Scalar\String_ ? $item->key->value : 'unknown';

            // Check for whole model/collection passed directly
            if ($this->isWholeModelOrCollection($value)) {
                $perFileCount++;
                $fpKey = $file.':render:'.$key.':'.$perFileCount;

                yield $this->finding(
                    "Inertia::render() receives a whole Eloquent model/collection for prop '{$key}'. "
                    .'All attributes (including sensitive ones) will be serialized to the front-end. '
                    .'Use API Resources or ->only() to select specific fields.',
                    key: $fpKey,
                    file: $file,
                    line: $value->getStartLine(),
                    kind: FindingKind::Review,
                );
            }

            // Check for raw query builder ->get() or ->all()
            if ($this->isRawQueryBuilderGet($value)) {
                $perFileCount++;
                $fpKey = $file.':render:query:'.$perFileCount;

                yield $this->finding(
                    "Inertia::render() receives a raw query builder result (->get()/->all()) for prop '{$key}'. "
                    .'This returns full models with all attributes. Transform via API Resources or select specific columns.',
                    key: $fpKey,
                    file: $file,
                    line: $value->getStartLine(),
                    kind: FindingKind::Review,
                );
            }
        }
    }

    private function isWholeModelOrCollection(Node\Expr $expr): bool
    {
        // Model::all(), Model::get(), Model::query()->get(), $model->relationship, collect([...])
        if ($expr instanceof Node\Expr\MethodCall) {
            $method = $expr->name instanceof Node\Identifier ? strtolower($expr->name->toString()) : '';
            if (in_array($method, ['all', 'get', 'pluck', 'load'], true)) {
                return true;
            }
        }

        if ($expr instanceof Node\Expr\StaticCall) {
            $method = $expr->name instanceof Node\Identifier ? strtolower($expr->name->toString()) : '';
            if (in_array($method, ['all', 'get', 'query'], true)) {
                return true;
            }
        }

        // collect() helper
        if ($expr instanceof Node\Expr\FuncCall && $expr->name instanceof Node\Name) {
            if (strtolower($expr->name->toString()) === 'collect') {
                return true;
            }
        }

        return false;
    }

    private function isRawQueryBuilderGet(Node\Expr $expr): bool
    {
        if (! $expr instanceof Node\Expr\MethodCall) {
            return false;
        }

        $method = $expr->name instanceof Node\Identifier ? strtolower($expr->name->toString()) : '';
        if (! in_array($method, ['get', 'all'], true)) {
            return false;
        }

        // Check if it's chained from ->query() or a model class
        $var = $expr->var;
        if ($var instanceof Node\Expr\MethodCall
            && $var->name instanceof Node\Identifier
            && strtolower($var->name->toString()) === 'query') {
            return true;
        }

        if ($var instanceof Node\Expr\StaticCall
            && $var->class instanceof Node\Name) {
            return true;
        }

        return false;
    }
}
