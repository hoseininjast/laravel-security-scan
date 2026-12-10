<?php

declare(strict_types=1);

namespace Hoseininjast\SecurityScan\Support;

use RuntimeException;
use Symfony\Component\Process\ExecutableFinder;
use Symfony\Component\Process\PhpExecutableFinder;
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
            ['COMPOSER_NO_INTERACTION' => '1', ...$this->homeEnvironment()],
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
        $composer = $this->binary !== null && $this->binary !== '' ? $this->binary : (new ExecutableFinder)->find('composer');

        if ($composer === null) {
            return null;
        }

        // composer is usually a PHP script ("#!/usr/bin/env php") or a .phar. Run it with an explicit
        // PHP CLI binary: web workers (PHP-FPM, artisan serve) often have a PATH without php, and
        // under FPM PHP_BINARY is php-fpm itself.
        if (str_ends_with($composer, '.phar') || self::isPhpScript($composer)) {
            $php = (new PhpExecutableFinder)->find(false);

            return $php === false ? null : [$php, $composer];
        }

        return [$composer];
    }

    /**
     * Composer refuses to run without HOME or COMPOSER_HOME. Web workers often lack both, or have
     * them only in getenv(), which Symfony Process does not forward unless they are also in
     * $_SERVER. Pass them explicitly, with a private fallback directory.
     *
     * @return array<string, string>
     */
    private function homeEnvironment(): array
    {
        $env = [];

        foreach (['COMPOSER_HOME', 'HOME'] as $name) {
            $value = getenv($name);

            if (is_string($value) && $value !== '') {
                $env[$name] = $value;
            }
        }

        return $env !== [] ? $env : ['COMPOSER_HOME' => sys_get_temp_dir().'/security-scan-composer'];
    }

    private static function isPhpScript(string $file): bool
    {
        $handle = is_file($file) ? @fopen($file, 'rb') : false;

        if ($handle === false) {
            return false;
        }

        $firstLine = (string) fgets($handle, 128);
        fclose($handle);

        return str_starts_with($firstLine, '#!') && str_contains($firstLine, 'php');
    }
}
