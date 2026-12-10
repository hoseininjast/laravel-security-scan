<?php

declare(strict_types=1);

namespace Hoseininjast\SecurityScan;

use Hoseininjast\SecurityScan\History\ScanHistory;
use Hoseininjast\SecurityScan\History\StoredScan;
use Illuminate\Contracts\Config\Repository as Config;
use Illuminate\Contracts\Foundation\Application;

/**
 * Runs a full scan the way the dashboard and scheduled scans need it: all severities, the
 * configured baseline (when the file exists), and the result saved to the history.
 */
final class ScanRunner
{
    public function __construct(
        private readonly Scanner $scanner,
        private readonly ScanContextFactory $contexts,
        private readonly ScanHistory $history,
        private readonly Config $config,
        private readonly Application $app,
    ) {}

    public function runAndSave(string $trigger): StoredScan
    {
        $started = hrtime(true);
        $result = $this->scanner->scan($this->contexts->make(), Severity::Low, $this->configuredBaseline());
        $durationMs = (int) ((hrtime(true) - $started) / 1_000_000);

        return $this->history->save($result, $trigger, Severity::Low->value, $durationMs);
    }

    private function configuredBaseline(): ?Baseline
    {
        $path = (string) $this->config->get('security-scan.baseline', 'security-scan-baseline.json');

        if ($path === '') {
            return null;
        }

        $path = str_starts_with($path, '/') ? $path : $this->app->basePath($path);

        return is_file($path) ? Baseline::fromFile($path) : null;
    }
}
