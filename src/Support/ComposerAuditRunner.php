<?php

declare(strict_types=1);

namespace Hoseininjast\SecurityScan\Support;

interface ComposerAuditRunner
{
    /**
     * Runs `composer audit` for the project in $basePath.
     *
     * @return array<string, mixed>|null decoded JSON report, or null when composer audit is unavailable
     *
     * @throws \RuntimeException when composer audit ran but its output could not be understood
     */
    public function run(string $basePath): ?array;
}
