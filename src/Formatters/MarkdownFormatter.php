<?php

declare(strict_types=1);

namespace Hoseininjast\SecurityScan\Formatters;

use Hoseininjast\SecurityScan\Finding;
use Hoseininjast\SecurityScan\FindingKind;
use Hoseininjast\SecurityScan\ScanResult;
use Hoseininjast\SecurityScan\Severity;
use Symfony\Component\Console\Output\OutputInterface;

/**
 * GitHub-flavoured Markdown, for pull request comments and job summaries ($GITHUB_STEP_SUMMARY).
 */
final class MarkdownFormatter implements Formatter
{
    public function render(ScanResult $result, OutputInterface $output): void
    {
        $counts = $result->countsBySeverity();
        $lines = [];

        $lines[] = '## Laravel Security Scan';
        $lines[] = '';
        $lines[] = sprintf(
            '**%d high** · **%d medium** · **%d low** — environment `%s`, %d checks run%s',
            $counts['high'],
            $counts['medium'],
            $counts['low'],
            $result->environment,
            count($result->checks),
            $result->skipped !== [] ? sprintf(' (%d production-only checks skipped)', count($result->skipped)) : '',
        );
        $lines[] = '';

        if ($result->findings === []) {
            $lines[] = 'No findings. :white_check_mark:';
        } else {
            $lines[] = '| | ID | Finding | Location |';
            $lines[] = '|---|---|---|---|';

            foreach ($result->findings as $finding) {
                $lines[] = sprintf(
                    '| %s | %s | %s | %s |',
                    $this->severity($finding),
                    $finding->checkId,
                    $this->cell($finding->message),
                    $finding->file === null ? '' : '`'.$this->cell($this->location($finding)).'`',
                );
            }

            $lines[] = '';
            $lines[] = '<details><summary>How to fix</summary>';
            $lines[] = '';

            foreach ($result->findings as $finding) {
                $lines[] = sprintf('- **%s %s**: %s [Docs](%s)', $finding->checkId, $this->cell($finding->title), $this->cell($finding->remediation), $finding->docsUrl);
            }

            $lines[] = '';
            $lines[] = '</details>';
        }

        $notes = array_filter([
            $result->baselined > 0 ? "{$result->baselined} accepted in the baseline" : null,
            $result->suppressed > 0 ? "{$result->suppressed} suppressed inline" : null,
            $result->belowThreshold > 0 ? "{$result->belowThreshold} below the severity threshold" : null,
            $result->staleBaseline !== [] ? count($result->staleBaseline).' stale baseline entries' : null,
        ]);

        if ($notes !== [] || $result->errors !== []) {
            $lines[] = '';
        }

        if ($notes !== []) {
            $lines[] = '_Not shown: '.implode(', ', $notes).'._';
        }

        foreach ($result->errors as $id => $message) {
            $lines[] = "> [!WARNING]\n> {$id} could not run: ".$this->cell($message);
        }

        $output->writeln(implode("\n", $lines), OutputInterface::OUTPUT_RAW);
    }

    private function severity(Finding $finding): string
    {
        $label = match ($finding->severity) {
            Severity::High => ':red_circle: High',
            Severity::Medium => ':orange_circle: Medium',
            Severity::Low => ':large_blue_circle: Low',
        };

        return $finding->kind === FindingKind::Review ? $label.' (review)' : $label;
    }

    private function location(Finding $finding): string
    {
        return $finding->line !== null ? "{$finding->file}:{$finding->line}" : (string) $finding->file;
    }

    private function cell(string $text): string
    {
        return str_replace(['|', "\n", '<', '>'], ['\\|', ' ', '&lt;', '&gt;'], $text);
    }
}
