<?php

declare(strict_types=1);

namespace Hoseininjast\SecurityScan\Checks;

use Hoseininjast\SecurityScan\Finding;
use Hoseininjast\SecurityScan\ScanContext;
use Hoseininjast\SecurityScan\Severity;
use Hoseininjast\SecurityScan\Support\EloquentModels;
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
        ];
    }

    public function run(ScanContext $context): iterable
    {
        $reported = [];

        foreach (EloquentModels::discover($context) as $model) {
            if (! $model->isUnguarded()) {
                continue;
            }

            $declaredIn = $model->guardedDeclaredIn ?? $model->class;

            if (isset($reported[$declaredIn])) {
                continue;
            }
            $reported[$declaredIn] = true;

            $inherited = $declaredIn !== $model->class;
            $file = $inherited ? ($model->guardedDeclaredInFile ?? $model->file) : $model->file;

            yield $this->finding(
                $inherited
                    ? "{$model->class} inherits \$guarded = [] from {$declaredIn}; all attributes are mass assignable."
                    : "{$model->class} sets \$guarded = []; all attributes are mass assignable.",
                'model:'.$declaredIn,
                file: $context->relativePath($file),
                line: $inherited ? null : $model->line,
            );
        }

        yield from $this->globalUnguard($context);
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
