<?php

declare(strict_types=1);

namespace Hoseininjast\SecurityScan\Console;

use Hoseininjast\SecurityScan\Baseline;
use Hoseininjast\SecurityScan\Formatters\Formatter;
use Hoseininjast\SecurityScan\Formatters\HtmlFormatter;
use Hoseininjast\SecurityScan\Formatters\JsonFormatter;
use Hoseininjast\SecurityScan\Formatters\MarkdownFormatter;
use Hoseininjast\SecurityScan\Formatters\SarifFormatter;
use Hoseininjast\SecurityScan\Formatters\TableFormatter;
use Hoseininjast\SecurityScan\History\ScanHistory;
use Hoseininjast\SecurityScan\ScanContextFactory;
use Hoseininjast\SecurityScan\Scanner;
use Hoseininjast\SecurityScan\Severity;
use Illuminate\Console\Command;
use Illuminate\Contracts\Http\Kernel as HttpKernel;
use InvalidArgumentException;
use Symfony\Component\Console\Output\ConsoleOutputInterface;
use Symfony\Component\Console\Output\OutputInterface;
use Throwable;

final class SecurityScanCommand extends Command
{
    public const EXIT_FINDINGS = 1;

    public const EXIT_USAGE = 2;

    protected $signature = 'security:scan
        {--format=table : Output format: table, json, sarif, markdown or html}
        {--severity=low : Minimum severity to report and to fail on: low, medium or high}
        {--ci : Exit with code 1 when there are findings at or above --severity}
        {--baseline= : Ignore findings listed in a baseline file (default path from config: security-scan-baseline.json)}
        {--generate-baseline : Print a baseline JSON document of the current findings to stdout (nothing is written to disk)}
        {--only= : Run only these checks (comma-separated IDs, e.g. LSS001,LSS031)}
        {--skip= : Skip these checks (comma-separated IDs)}
        {--save : Also store the report in the scan history (storage/app/security-scan), e.g. for the dashboard}
        {--trigger=cli : Label stored with --save: cli or schedule}
        {--no-composer-audit : Skip running composer audit}';

    protected $description = 'Scan the Laravel application configuration for common security problems (read-only).';

    public function handle(Scanner $scanner, ScanContextFactory $contexts, ScanHistory $history): int
    {
        $format = strtolower((string) $this->option('format'));
        $severity = Severity::tryFrom(strtolower((string) $this->option('severity')));
        $formatter = $this->formatter($format);

        if ($formatter === null) {
            $this->stderr("Unknown --format \"{$format}\". Use table, json, sarif, markdown or html.");

            return self::EXIT_USAGE;
        }

        if ($severity === null) {
            $this->stderr('Unknown --severity "'.$this->option('severity').'". Use low, medium or high.');

            return self::EXIT_USAGE;
        }

        try {
            $baseline = $this->loadBaseline();
        } catch (InvalidArgumentException $e) {
            $this->stderr($e->getMessage());

            return self::EXIT_USAGE;
        }

        try {
            $scanner = $scanner->filtered($this->ids('only'), $this->ids('skip'));
        } catch (InvalidArgumentException $e) {
            $this->stderr($e->getMessage());

            return self::EXIT_USAGE;
        }

        $this->bootHttpKernel();

        $started = hrtime(true);
        $context = $contexts->make(composerAudit: ! $this->option('no-composer-audit'));
        $result = $scanner->scan($context, $severity, $baseline);

        if ($this->option('save') && ! $this->option('generate-baseline')) {
            try {
                $trigger = $this->option('trigger') === 'schedule' ? 'schedule' : 'cli';
                $saved = $history->save($result, $trigger, $severity->value, (int) ((hrtime(true) - $started) / 1_000_000));
                $this->stderr("Saved scan {$saved->id} to {$history->directory()}.", error: false);
            } catch (Throwable $e) {
                $this->stderr('Could not save the scan: '.$e->getMessage());
            }
        }

        if ($this->option('generate-baseline')) {
            $this->output->write(Baseline::render($result->findings), false, OutputInterface::OUTPUT_RAW);

            return self::SUCCESS;
        }

        $formatter->render($result, $this->output->getOutput());

        if ($format !== 'table') {
            foreach ($result->errors as $id => $message) {
                $this->stderr("Check {$id} could not run: {$message}");
            }
        }

        return $this->option('ci') && $result->hasFindingsAtOrAbove($severity)
            ? self::EXIT_FINDINGS
            : self::SUCCESS;
    }

    private function formatter(string $format): ?Formatter
    {
        return match ($format) {
            'table' => new TableFormatter,
            'json' => new JsonFormatter,
            'sarif' => new SarifFormatter,
            'markdown', 'md' => new MarkdownFormatter,
            'html' => new HtmlFormatter($this->laravel->make('view'), $this->laravel->make('translator'), $this->laravel->make(Scanner::class)->checks()),
            default => null,
        };
    }

    /** @return list<string> */
    private function ids(string $option): array
    {
        $value = $this->option($option);

        return is_string($value) && $value !== ''
            ? array_values(array_filter(array_map(static fn (string $id): string => strtoupper(trim($id)), explode(',', $value))))
            : [];
    }

    private function loadBaseline(): ?Baseline
    {
        if (! $this->input->hasParameterOption('--baseline')) {
            return null;
        }

        $path = $this->option('baseline');
        $path = is_string($path) && $path !== '' ? $path : (string) config('security-scan.baseline', 'security-scan-baseline.json');

        if (! str_starts_with($path, '/') && preg_match('/^[A-Za-z]:[\\\\\/]/', $path) !== 1) {
            $path = $this->laravel->basePath($path);
        }

        return Baseline::fromFile($path);
    }

    /**
     * Building the HTTP kernel applies middleware configuration (groups, trusted proxies) to the
     * router, exactly as a web request would. No request is handled and no middleware runs.
     */
    private function bootHttpKernel(): void
    {
        try {
            if ($this->laravel->bound(HttpKernel::class)) {
                $this->laravel->make(HttpKernel::class);
            }
        } catch (Throwable) {
            // Not fatal: route middleware groups may be incomplete.
        }
    }

    private function stderr(string $message, bool $error = true): void
    {
        $output = $this->output->getOutput();
        $target = $output instanceof ConsoleOutputInterface ? $output->getErrorOutput() : $output;
        $target->writeln($error ? "<error>{$message}</error>" : " <fg=gray>{$message}</>");
    }
}
