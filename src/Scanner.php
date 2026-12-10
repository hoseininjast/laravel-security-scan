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

    /**
     * A scanner limited to the given check IDs (when $only is not empty) minus $skip.
     *
     * @param  list<string>  $only
     * @param  list<string>  $skip
     *
     * @throws \InvalidArgumentException for an ID that is not a registered check
     */
    public function filtered(array $only, array $skip): self
    {
        $known = array_map(static fn (Check $c): string => $c->id(), $this->checks);
        $unknown = array_values(array_diff([...$only, ...$skip], $known));

        if ($unknown !== []) {
            throw new \InvalidArgumentException('Unknown check ID: '.implode(', ', $unknown).'. Known IDs: '.implode(', ', $known).'.');
        }

        return new self(array_values(array_filter(
            $this->checks,
            static fn (Check $c): bool => ($only === [] || in_array($c->id(), $only, true)) && ! in_array($c->id(), $skip, true),
        )));
    }

    public function scan(ScanContext $context, Severity $threshold = Severity::Low, ?Baseline $baseline = null): ScanResult
    {
        $findings = [];
        $ran = [];
        $skipped = [];
        $errors = [];
        $baselined = 0;
        $below = 0;
        $suppressed = 0;
        $seen = [];
        $matched = [];
        $suppressions = new Suppressions($context);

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
                        $matched[$fingerprint] = true;
                        $baselined++;

                        continue;
                    }

                    if ($suppressions->suppresses($finding)) {
                        $suppressed++;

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
            suppressed: $suppressed,
            staleBaseline: $baseline?->stale(
                $matched,
                array_values(array_diff(array_map(static fn (Check $c): string => $c->id(), $ran), array_keys($errors))),
            ) ?? [],
        );
    }
}
