<?php

declare(strict_types=1);

namespace Hoseininjast\SecurityScan\Formatters;

use Symfony\Component\Console\Helper\Table;
use Symfony\Component\Console\Output\OutputInterface;
use Hoseininjast\SecurityScan\Finding;
use Hoseininjast\SecurityScan\FindingKind;
use Hoseininjast\SecurityScan\ScanResult;
use Hoseininjast\SecurityScan\Severity;

final class TableFormatter implements Formatter
{
    public function render(ScanResult $result, OutputInterface $output): void
    {
        $output->writeln('');
        $output->writeln(sprintf(
            ' <options=bold>Laravel Security Scan</>  environment: <comment>%s</comment>  production checks: %s  checks run: %d',
            $result->environment,
            $result->production ? 'on' : 'off',
            count($result->checks),
        ));

        if ($result->skipped !== []) {
            $output->writeln(sprintf(
                ' <fg=gray>%d production-only checks skipped. Run with APP_ENV=production to include them.</>',
                count($result->skipped),
            ));
        }

        $output->writeln('');

        if ($result->findings === []) {
            $output->writeln(' <info>No findings.</info>');
        } else {
            $table = new Table($output);
            $table->setStyle('box');
            $table->setHeaders(['ID', 'Severity', 'Finding', 'Location']);

            foreach ($result->findings as $finding) {
                $table->addRow([
                    $finding->checkId,
                    $this->severityLabel($finding),
                    $this->wrap($finding->title, 48),
                    $this->location($finding),
                ]);
            }

            $table->render();
            $output->writeln('');

            foreach ($result->findings as $finding) {
                $this->details($finding, $output);
            }
        }

        foreach ($result->errors as $id => $message) {
            $output->writeln(" <error> ERROR </error> {$id} could not run: {$message}");
        }

        $counts = $result->countsBySeverity();
        $output->writeln(sprintf(
            ' <options=bold>Summary:</> <fg=red>%d high</>, <fg=yellow>%d medium</>, %d low%s%s',
            $counts['high'],
            $counts['medium'],
            $counts['low'],
            $result->baselined > 0 ? ", {$result->baselined} suppressed by baseline" : '',
            $result->belowThreshold > 0 ? ", {$result->belowThreshold} below severity threshold" : '',
        ));
        $output->writeln('');
    }

    private function details(Finding $finding, OutputInterface $output): void
    {
        $output->writeln(sprintf(' %s <options=bold>%s</> %s', $this->severityLabel($finding), $finding->checkId, $finding->title));
        $output->writeln('   '.$finding->message);
        if ($finding->file !== null) {
            $output->writeln('   <fg=gray>at</> '.$this->location($finding));
        }
        $output->writeln('   <info>Fix:</info> '.$finding->remediation);
        $output->writeln('   <fg=gray>Docs: '.$finding->docsUrl.'</>');
        $output->writeln('   <fg=gray>Fingerprint: '.$finding->fingerprint().'</>');
        $output->writeln('');
    }

    private function severityLabel(Finding $finding): string
    {
        $label = match ($finding->severity) {
            Severity::High => '<fg=red;options=bold>HIGH</>',
            Severity::Medium => '<fg=yellow>MEDIUM</>',
            Severity::Low => '<fg=cyan>LOW</>',
        };

        return $finding->kind === FindingKind::Review ? $label.' <fg=gray>(review)</>' : $label;
    }

    private function location(Finding $finding): string
    {
        if ($finding->file === null) {
            return '-';
        }

        return $finding->line !== null ? "{$finding->file}:{$finding->line}" : $finding->file;
    }

    private function wrap(string $text, int $width): string
    {
        return wordwrap($text, $width, "\n", true);
    }
}
