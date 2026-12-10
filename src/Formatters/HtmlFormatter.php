<?php

declare(strict_types=1);

namespace Hoseininjast\SecurityScan\Formatters;

use DateTimeImmutable;
use DateTimeZone;
use Hoseininjast\SecurityScan\Contracts\Check;
use Hoseininjast\SecurityScan\ScanResult;
use Hoseininjast\SecurityScan\Support\CheckCatalog;
use Illuminate\Contracts\Translation\Translator;
use Illuminate\Contracts\View\Factory;
use Symfony\Component\Console\Output\OutputInterface;

/**
 * A single self-contained HTML file (inline CSS, no scripts, no external requests), e.g. to keep
 * as a CI artifact: php artisan security:scan --format=html > security-report.html
 */
final class HtmlFormatter implements Formatter
{
    /** @param  list<Check>  $checks */
    public function __construct(
        private readonly Factory $views,
        private readonly Translator $translator,
        private readonly array $checks,
    ) {}

    public function render(ScanResult $result, OutputInterface $output): void
    {
        $report = json_decode((string) json_encode(JsonFormatter::document($result), JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE), true);

        $output->write($this->views->make('security-scan::report', [
            'report' => is_array($report) ? $report : [],
            'createdAt' => new DateTimeImmutable('now', new DateTimeZone('UTC')),
            'catalog' => CheckCatalog::describe($this->checks, $this->translator),
            'rtl' => $this->translator->getLocale() === 'fa',
        ])->render(), false, OutputInterface::OUTPUT_RAW);
    }
}
