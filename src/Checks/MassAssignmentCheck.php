<?php

declare(strict_types=1);

namespace Hoseininjast\SecurityScan\Checks;

use Hoseininjast\SecurityScan\Finding;
use Hoseininjast\SecurityScan\ScanContext;
use Hoseininjast\SecurityScan\Severity;
use Hoseininjast\SecurityScan\Support\Ast;
use Hoseininjast\SecurityScan\Support\EloquentModels;
use Hoseininjast\SecurityScan\Support\ModelInfo;
use PhpParser\Node;
use PhpParser\NodeFinder;

/**
 * Models with `protected $guarded = []` (or #[Unguarded]) and no $fillable allow-list, plus
 * global `Model::unguard()` calls in application code.
 */
final class MassAssignmentCheck extends AbstractCheck
{
    public function id(): string
    {
        return 'LSS060';
    }

    public function title(): string
    {
        return 'Mass assignment protection disabled';
    }

    public function severity(): Severity
    {
        return Severity::Medium;
    }

    public function description(): string
    {
        return 'With $guarded = [] every column can be set through create(), fill() or update(). If request data ever '
            .'reaches those methods unfiltered (e.g. $request->all()), users can set columns such as is_admin, role or user_id.';
    }

    public function remediation(): string
    {
        return 'Declare an explicit $fillable list of the columns users may set, or at least guard sensitive columns. '
            .'Pass $request->validated() rather than $request->all() to create()/update().';
    }

    public function docsUrl(): string
    {
        return 'https://laravel.com/docs/eloquent#mass-assignment';
    }

    public function falsePositives(): array
    {
        return [
            'The model is only ever filled from validated/whitelisted arrays ($request->validated(), $request->only()). This is a valid, deliberate style; baseline the finding.',
            'Model::unguard() inside code that only runs in seeders or console commands.',
            'The high-severity variant matches $request->all() by name: a variable called $request that holds a filtered array is reported too.',
        ];
    }

    public function run(ScanContext $context): iterable
    {
        /** @var array<string, list<ModelInfo>> $groups unguarded models, keyed by where $guarded = [] is declared */
        $groups = [];

        foreach (EloquentModels::discover($context) as $model) {
            if ($model->isUnguarded()) {
                $groups[$model->guardedDeclaredIn ?? $model->class][] = $model;
            }
        }

        $sinks = $groups === [] ? [] : $this->requestDataSinks($context);

        foreach ($groups as $declaredIn => $models) {
            $model = $models[0];
            $inherited = $declaredIn !== $model->class;
            $file = $inherited ? ($model->guardedDeclaredInFile ?? $model->file) : $model->file;

            $sink = null;
            foreach ($models as $candidate) {
                $sink ??= $sinks[$candidate->class] ?? null;
            }

            $message = $inherited
                ? "{$model->class} inherits \$guarded = [] from {$declaredIn}; all attributes are mass assignable."
                : "{$model->class} sets \$guarded = []; all attributes are mass assignable.";

            if ($sink !== null) {
                // The combination is what makes it exploitable: a separate key so a baseline that
                // accepted the plain "unguarded" finding does not silence this one.
                yield $this->finding(
                    $message." Unfiltered request data reaches it: {$sink['call']} in {$sink['file']}:{$sink['line']}.",
                    'model:'.$declaredIn.'+request-data',
                    severity: Severity::High,
                    file: $sink['file'],
                    line: $sink['line'],
                );

                continue;
            }

            yield $this->finding(
                $message,
                'model:'.$declaredIn,
                file: $context->relativePath($file),
                line: $inherited ? null : $model->line,
            );
        }

        yield from $this->globalUnguard($context);
    }

    private const SINK_METHODS = ['create', 'make', 'fill', 'update', 'firstorcreate', 'firstornew', 'updateorcreate', 'createquietly', 'updatequietly'];

    /**
     * Calls such as Post::create($request->all()), Post::query()->create(request()->all()),
     * Post::findOrFail($id)->update($request->except('x')) and new Post($request->all()), keyed by
     * model class. Instance calls on variables are not followed: their type is unknown statically.
     *
     * @return array<string, array{call: string, file: string, line: int}>
     */
    private function requestDataSinks(ScanContext $context): array
    {
        $finder = new NodeFinder;
        $sinks = [];

        foreach ($context->parser->phpFiles($context->codePaths) as $file) {
            $ast = $context->parser->parseFile($file);

            if ($ast === null) {
                continue;
            }

            foreach ($finder->find($ast, static fn (Node $n): bool => $n instanceof Node\Expr\New_
                || $n instanceof Node\Expr\StaticCall || $n instanceof Node\Expr\MethodCall) as $node) {
                $class = null;
                $args = [];

                if ($node instanceof Node\Expr\New_ && $node->class instanceof Node\Name) {
                    $class = $node->class->toString();
                    $args = $node->getArgs();
                    $call = 'new '.$this->shortName($class).'(…)';
                } elseif (($node instanceof Node\Expr\StaticCall || $node instanceof Node\Expr\MethodCall)
                    && in_array(Ast::callName($node), self::SINK_METHODS, true)) {
                    $class = $this->rootClass($node);
                    $args = $node->getArgs();
                    $call = $class === null ? '' : $this->shortName($class).'::…'.Ast::callName($node).'(…)';
                }

                if ($class === null || in_array(strtolower($class), ['self', 'static', 'parent'], true)) {
                    continue;
                }

                foreach ($args as $arg) {
                    if ($this->isUnfilteredRequestData($arg->value)) {
                        $sinks[ltrim($class, '\\')] ??= ['call' => $call ?? '', 'file' => $context->relativePath($file), 'line' => $node->getStartLine()];
                        break;
                    }
                }
            }
        }

        return $sinks;
    }

    /** Class at the root of a call chain: Post::create(), Post::query()->create(), Post::find(1)->update(). */
    private function rootClass(Node\Expr $node): ?string
    {
        for ($depth = 0; $depth < 10; $depth++) {
            if ($node instanceof Node\Expr\StaticCall) {
                return $node->class instanceof Node\Name ? $node->class->toString() : null;
            }

            if (! $node instanceof Node\Expr\MethodCall) {
                return null;
            }

            $node = $node->var;
        }

        return null;
    }

    /** $request->all(), request()->all(), Request::all(), ->except(...), ->input() / ->post() without a key. */
    private function isUnfilteredRequestData(Node\Expr $expr): bool
    {
        $name = Ast::callName($expr);

        if ($name === null) {
            return false;
        }

        $withoutKey = in_array($name, ['input', 'post'], true) && $expr instanceof Node\Expr\MethodCall && $expr->getArgs() === [];

        if (! in_array($name, ['all', 'except'], true) && ! $withoutKey) {
            return false;
        }

        if ($expr instanceof Node\Expr\StaticCall) {
            return $expr->class instanceof Node\Name && str_ends_with(strtolower($expr->class->toString()), 'request');
        }

        if (! $expr instanceof Node\Expr\MethodCall) {
            return false;
        }

        $target = $expr->var;

        return ($target instanceof Node\Expr\Variable && is_string($target->name) && str_contains(strtolower($target->name), 'request'))
            || ($target instanceof Node\Expr\FuncCall && $target->name instanceof Node\Name && strtolower($target->name->toString()) === 'request')
            || ($target instanceof Node\Expr\PropertyFetch && $target->name instanceof Node\Identifier && strtolower($target->name->toString()) === 'request');
    }

    private function shortName(string $class): string
    {
        $pos = strrpos($class, '\\');

        return $pos === false ? $class : substr($class, $pos + 1);
    }

    /** @return iterable<Finding> */
    private function globalUnguard(ScanContext $context): iterable
    {
        $finder = new NodeFinder;

        foreach ($context->parser->phpFiles($context->codePaths) as $file) {
            $ast = $context->parser->parseFile($file);

            if ($ast === null) {
                continue;
            }

            $calls = $finder->find($ast, static fn (Node $n): bool => $n instanceof Node\Expr\StaticCall
                && $n->name instanceof Node\Identifier
                && strtolower($n->name->toString()) === 'unguard'
                && $n->class instanceof Node\Name
                && ($n->getArgs() === [] || ! ($n->getArgs()[0]->value instanceof Node\Expr\ConstFetch && strtolower($n->getArgs()[0]->value->name->toString()) === 'false')));

            foreach ($calls as $call) {
                $relative = $context->relativePath($file);

                yield $this->finding(
                    "Model::unguard() is called in {$relative}: mass assignment protection is disabled for every model.",
                    'unguard:'.$relative,
                    file: $relative,
                    line: $call->getStartLine(),
                );
            }
        }
    }
}
