<?php

declare(strict_types=1);

namespace Hoseininjast\SecurityScan\Checks;

use Hoseininjast\SecurityScan\FindingKind;
use Hoseininjast\SecurityScan\ScanContext;
use Hoseininjast\SecurityScan\Severity;
use Hoseininjast\SecurityScan\Support\EloquentModels;

/**
 * Models that declare neither $fillable nor $guarded anywhere in their hierarchy.
 *
 * Laravel's default ($guarded = ['*']) is SAFE: nothing can be mass assigned. This is therefore a
 * low-severity review item about undeclared intent, not a vulnerability. It becomes relevant when
 * someone later "fixes" a MassAssignmentException by adding $guarded = [].
 */
final class UndeclaredMassAssignmentCheck extends AbstractCheck
{
    public function id(): string
    {
        return 'LSS061';
    }

    public function title(): string
    {
        return 'Model declares neither $fillable nor $guarded';
    }

    public function severity(): Severity
    {
        return Severity::Low;
    }

    public function description(): string
    {
        return 'The model relies on Laravel\'s default of guarding every attribute. That default is safe, but the '
            .'intended mass-assignable columns are not documented, and the common "fix" for the resulting MassAssignmentException '
            .'is $guarded = [], which opens every column.';
    }

    public function remediation(): string
    {
        return 'Add an explicit $fillable list (or $guarded with the sensitive columns) so the intent is reviewed and visible.';
    }

    public function docsUrl(): string
    {
        return 'https://laravel.com/docs/eloquent#mass-assignment';
    }

    public function falsePositives(): array
    {
        return [
            'Read-only models or models that are never mass assigned. Nothing is exploitable here; disable LSS061 if you prefer the default.',
            'Mass assignment rules set at runtime (e.g. in a constructor or with mergeFillable()), which this static check does not follow.',
        ];
    }

    public function run(ScanContext $context): iterable
    {
        foreach (EloquentModels::discover($context) as $model) {
            if ($model->abstract || ! $model->declaresNothing()) {
                continue;
            }

            yield $this->finding(
                "{$model->class} declares neither \$fillable nor \$guarded (defaults to fully guarded).",
                'model:'.$model->class,
                file: $context->relativePath($model->file),
                line: $model->line,
                kind: FindingKind::Review,
            );
        }
    }
}
