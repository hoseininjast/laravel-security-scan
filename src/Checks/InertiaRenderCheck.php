<?php

declare(strict_types=1);

namespace Hoseininjast\SecurityScan\Checks;

use Hoseininjast\SecurityScan\Finding;
use Hoseininjast\SecurityScan\FindingKind;
use Hoseininjast\SecurityScan\ScanContext;
use Hoseininjast\SecurityScan\Severity;
use Hoseininjast\SecurityScan\Support\EloquentData;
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
            .'model attributes to the front-end as JSON. This also applies to the whole authenticated user model '
            .'($request->user(), auth()->user()), which carries the password hash and remember token. '
            .'This check flags such patterns for review.';
    }

    public function remediation(): string
    {
        return 'Transform data before passing to Inertia::render(): use API Resources (ModelResource::collection()), '
            .'->only() to select specific attributes, or custom arrays. The authenticated user should be narrowed, '
            .'e.g. $request->user()->only(\'id\', \'name\', \'email\'). Example: '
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
            'The whole authenticated user model is intentionally shared with a public component that renders no sensitive fields.',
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
            if (EloquentData::isWholeModelOrCollection($value)) {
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
            // Check for the whole authenticated user model without ->only()
            if (EloquentData::isWholeUserModel($value)) {
                $perFileCount++;
                $fpKey = $file.':render:user:'.$key.':'.$perFileCount;

                yield $this->finding(
                    "Inertia::render() passes the whole authenticated user model for prop '{$key}'. "
                    .'All user attributes (including the password hash and remember token) will be serialized. '
                    ."Narrow it with ->only('id', 'name', 'email') or an API Resource.",
                    key: $fpKey,
                    file: $file,
                    line: $value->getStartLine(),
                    kind: FindingKind::Review,
                );
            }
        }
    }
}
