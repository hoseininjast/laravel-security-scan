<?php

declare(strict_types=1);

namespace Hoseininjast\SecurityScan\History;

use DateTimeImmutable;

/**
 * One saved scan: metadata plus the JSON report (the same document as --format=json).
 */
final class StoredScan
{
    /** @param  array<string, mixed>  $report */
    public function __construct(
        public readonly string $id,
        public readonly DateTimeImmutable $createdAt,
        public readonly string $trigger,
        public readonly string $threshold,
        public readonly int $durationMs,
        public readonly array $report,
    ) {}

    /** @return array{high: int, medium: int, low: int, total: int} */
    public function summary(): array
    {
        $summary = is_array($this->report['summary'] ?? null) ? $this->report['summary'] : [];

        return [
            'high' => (int) ($summary['high'] ?? 0),
            'medium' => (int) ($summary['medium'] ?? 0),
            'low' => (int) ($summary['low'] ?? 0),
            'total' => (int) ($summary['total'] ?? 0),
        ];
    }

    /** @return list<array<string, mixed>> */
    public function findings(): array
    {
        $findings = $this->report['findings'] ?? [];

        return is_array($findings) ? array_values(array_filter($findings, 'is_array')) : [];
    }

    /** @return array<string, mixed>|null */
    public function finding(string $fingerprint): ?array
    {
        foreach ($this->findings() as $finding) {
            if (($finding['fingerprint'] ?? null) === $fingerprint) {
                return $finding;
            }
        }

        return null;
    }

    public function environment(): string
    {
        return is_string($this->report['environment'] ?? null) ? $this->report['environment'] : '';
    }
}
