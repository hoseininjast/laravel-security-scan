<?php

declare(strict_types=1);

namespace Hoseininjast\SecurityScan;

use Hoseininjast\SecurityScan\Contracts\Check;
use Throwable;

final class Scanner
{
    /** @param  list<Check>  $checks */
    public function __construct(private readonly array $checks) {}

    /** @return list<Check> */
    public function checks(): array
    {
        return $this->checks;
    }

    public function scan(ScanContext $context, Severity $threshold = Severity::Low, ?Baseline $baseline = null): ScanResult
    {
        $findings = [];
        $ran = [];
        $skipped = [];
        $errors = [];
        $baselined = 0;
        $below = 0;
        $seen = [];

        foreach ($this->checks as $check) {
            if ($check->productionOnly() && ! $context->isProduction()) {
                $skipped[] = $check;

                continue;
            }

            $ran[] = $check;

            try {
                foreach ($check->run($context) as $finding) {
                    $fingerprint = $finding->fingerprint();

                    if (isset($seen[$fingerprint])) {
                        continue;
                    }
                    $seen[$fingerprint] = true;

                    if ($baseline?->contains($finding)) {
                        $baselined++;

                        continue;
                    }

                    if (! $finding->severity->isAtLeast($threshold)) {
                        $below++;

                        continue;
                    }

                    $findings[] = $finding;
                }
            } catch (Throwable $e) {
                $errors[$check->id()] = $e->getMessage();
            }
        }

        usort($findings, static fn (Finding $a, Finding $b): int => [$b->severity->rank(), $a->checkId, $a->file ?? '', $a->line ?? 0]
            <=> [$a->severity->rank(), $b->checkId, $b->file ?? '', $b->line ?? 0]);

        return new ScanResult(
            environment: $context->environment,
            production: $context->isProduction(),
            findings: $findings,
            checks: $ran,
            skipped: $skipped,
            errors: $errors,
            baselined: $baselined,
            belowThreshold: $below,
        );
    }
}
