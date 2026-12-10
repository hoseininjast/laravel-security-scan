<?php

declare(strict_types=1);

namespace Hoseininjast\SecurityScan\Jobs;

use Hoseininjast\SecurityScan\ScanRunner;
use Illuminate\Bus\Queueable;
use Illuminate\Contracts\Queue\ShouldBeUnique;
use Illuminate\Contracts\Queue\ShouldQueue;
use Illuminate\Queue\InteractsWithQueue;

/** "Scan now" from the dashboard, when a queue is configured. Only one runs at a time. */
final class RunScan implements ShouldBeUnique, ShouldQueue
{
    use InteractsWithQueue;
    use Queueable;

    public int $uniqueFor = 600;

    public int $tries = 1;

    public function __construct(public readonly string $trigger = 'dashboard') {}

    public function handle(ScanRunner $runner): void
    {
        $runner->runAndSave($this->trigger);
    }
}
