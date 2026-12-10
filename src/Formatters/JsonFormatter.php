<?php

declare(strict_types=1);

namespace Hoseininjast\SecurityScan\Formatters;

use Hoseininjast\SecurityScan\Contracts\Check;
use Hoseininjast\SecurityScan\ScanResult;
use Symfony\Component\Console\Output\OutputInterface;

final class JsonFormatter implements Formatter
{
    public function render(ScanResult $result, OutputInterface $output): void
    {
        $output->writeln(
            (string) json_encode(self::document($result), JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE),
            OutputInterface::OUTPUT_RAW,
        );
    }

    /** @return array<string, mixed> */
    public static function document(ScanResult $result): array
    {
        return [
            'tool' => 'laravel-security-scan',
            'environment' => $result->environment,
            'production' => $result->production,
            'summary' => [
                ...$result->countsBySeverity(),
                'total' => count($result->findings),
                'baselined' => $result->baselined,
                'suppressed' => $result->suppressed,
                'below_threshold' => $result->belowThreshold,
            ],
            'findings' => $result->findings,
            'checks_run' => array_map(static fn (Check $c): string => $c->id(), $result->checks),
            'checks_skipped' => array_map(static fn (Check $c): array => ['id' => $c->id(), 'reason' => 'production only'], $result->skipped),
            'stale_baseline' => $result->staleBaseline,
            'errors' => (object) $result->errors,
        ];
    }
}
