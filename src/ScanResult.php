<?php

declare(strict_types=1);

namespace Hoseininjast\SecurityScan;

use Hoseininjast\SecurityScan\Contracts\Check;

final class ScanResult
{
    /**
     * @param  list<Finding>  $findings  findings that are reported (after severity filter and baseline)
     * @param  list<Check>  $checks  checks that ran
     * @param  list<Check>  $skipped  checks skipped because they only apply to production
     * @param  array<string, string>  $errors  check ID => error message for checks that failed to run
     * @param  int  $baselined  number of findings suppressed by the baseline
     * @param  int  $belowThreshold  number of findings hidden by the severity filter
     * @param  int  $suppressed  number of findings silenced by a `security-scan-ignore` comment
     * @param  list<array{id: string, fingerprint: string, file: string|null}>  $staleBaseline  baseline entries that matched nothing
     */
    public function __construct(
        public readonly string $environment,
        public readonly bool $production,
        public readonly array $findings,
        public readonly array $checks,
        public readonly array $skipped = [],
        public readonly array $errors = [],
        public readonly int $baselined = 0,
        public readonly int $belowThreshold = 0,
        public readonly int $suppressed = 0,
        public readonly array $staleBaseline = [],
    ) {}

    public function hasFindingsAtOrAbove(Severity $threshold): bool
    {
        foreach ($this->findings as $finding) {
            if ($finding->severity->isAtLeast($threshold)) {
                return true;
            }
        }

        return false;
    }

    /** @return array<string, int> */
    public function countsBySeverity(): array
    {
        $counts = ['high' => 0, 'medium' => 0, 'low' => 0];

        foreach ($this->findings as $finding) {
            $counts[$finding->severity->value]++;
        }

        return $counts;
    }
}
