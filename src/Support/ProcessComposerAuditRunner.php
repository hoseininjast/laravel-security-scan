<?php

declare(strict_types=1);

namespace Hoseininjast\SecurityScan\Support;

use RuntimeException;
use Symfony\Component\Process\ExecutableFinder;
use Symfony\Component\Process\Process;

/**
 * Runs `composer audit --locked --format=json`. --locked reads composer.lock only, so it never
 * touches vendor/ and does not run any Composer scripts or plugins (--no-plugins, --no-scripts).
 */
final class ProcessComposerAuditRunner implements ComposerAuditRunner
{
    public function __construct(
        private readonly ?string $binary = null,
        private readonly int $timeout = 120,
    ) {}

    public function run(string $basePath): ?array
    {
        if (! is_file($basePath.'/composer.lock')) {
            return null;
        }

        $command = $this->command();

        if ($command === null) {
            return null;
        }

        $process = new Process(
            [...$command, 'audit', '--locked', '--format=json', '--no-interaction', '--no-plugins', '--no-scripts'],
            $basePath,
            ['COMPOSER_NO_INTERACTION' => '1'],
            null,
            $this->timeout,
        );

        $process->run();

        // Exit codes: 0 = clean, 1 = vulnerabilities, 2 = abandoned packages (bitmask in newer Composer).
        $output = trim($process->getOutput());

        if ($output === '') {
            throw new RuntimeException('composer audit produced no output: '.trim($process->getErrorOutput()));
        }

        // Some Composer versions print warnings before the JSON document.
        $start = strpos($output, '{');
        $decoded = $start === false ? null : json_decode(substr($output, $start), true);

        if (! is_array($decoded)) {
            throw new RuntimeException('Could not parse composer audit output.');
        }

        return $decoded;
    }

    /** @return list<string>|null */
    private function command(): ?array
    {
        if ($this->binary !== null && $this->binary !== '') {
            return str_ends_with($this->binary, '.phar') ? [PHP_BINARY, $this->binary] : [$this->binary];
        }

        $found = (new ExecutableFinder)->find('composer');

        return $found === null ? null : [$found];
    }
}
