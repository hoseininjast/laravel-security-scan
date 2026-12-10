<?php

declare(strict_types=1);

namespace Hoseininjast\SecurityScan\Checks;

use Hoseininjast\SecurityScan\ScanContext;
use Hoseininjast\SecurityScan\Severity;

/**
 * Includes the results of `composer audit --locked`: known vulnerabilities in the locked dependency
 * versions (from Packagist / GitHub security advisories) and abandoned packages.
 *
 * This is the only check that runs an external process and needs network access. If Composer
 * or composer.lock is missing, the check reports nothing.
 */
final class ComposerAuditCheck extends AbstractCheck
{
    public function id(): string
    {
        return 'LSS110';
    }

    public function title(): string
    {
        return 'Vulnerable or abandoned dependency (composer audit)';
    }

    public function severity(): Severity
    {
        return Severity::High;
    }

    public function description(): string
    {
        return 'A package in composer.lock has a published security advisory for the locked version. '
            .'Known vulnerabilities in dependencies are among the most commonly exploited issues.';
    }

    public function remediation(): string
    {
        return 'Update the package: `composer update vendor/package --with-dependencies`, then re-run `composer audit`. '
            .'If no fix exists, read the advisory to see whether the vulnerable feature is used and consider a replacement.';
    }

    public function docsUrl(): string
    {
        return 'https://getcomposer.org/doc/03-cli.md#audit';
    }

    public function falsePositives(): array
    {
        return [
            'The advisory affects a feature or code path your application does not use.',
            'The package is only a dev dependency that is not installed in production (composer install --no-dev).',
        ];
    }

    public function run(ScanContext $context): iterable
    {
        if ($context->composerAudit === null) {
            return;
        }

        $report = $context->composerAudit->run($context->basePath);

        if ($report === null) {
            return;
        }

        $advisories = is_array($report['advisories'] ?? null) ? $report['advisories'] : [];

        foreach ($advisories as $package => $list) {
            if (! is_array($list)) {
                continue;
            }

            foreach ($list as $advisory) {
                if (! is_array($advisory)) {
                    continue;
                }

                $package = (string) ($advisory['packageName'] ?? $package);
                $id = (string) ($advisory['cve'] ?? '') ?: (string) ($advisory['advisoryId'] ?? 'unknown');
                $title = (string) ($advisory['title'] ?? 'Security advisory');
                $affected = (string) ($advisory['affectedVersions'] ?? '');
                $link = (string) ($advisory['link'] ?? '');

                yield $this->finding(
                    "{$package}: {$title} ({$id}".($affected !== '' ? ", affected: {$affected}" : '').')'.($link !== '' ? " {$link}" : ''),
                    'advisory:'.$package.':'.$id,
                    severity: $this->mapSeverity($advisory['severity'] ?? null),
                    file: 'composer.lock',
                );
            }
        }

        $abandoned = is_array($report['abandoned'] ?? null) ? $report['abandoned'] : [];

        foreach ($abandoned as $package => $replacement) {
            yield $this->finding(
                "{$package} is abandoned and will not receive security fixes".(is_string($replacement) && $replacement !== '' ? "; suggested replacement: {$replacement}." : '.'),
                'abandoned:'.$package,
                severity: Severity::Low,
                file: 'composer.lock',
                remediation: 'Plan a migration to a maintained package.',
            );
        }
    }

    private function mapSeverity(mixed $severity): Severity
    {
        return match (is_string($severity) ? strtolower($severity) : null) {
            'critical', 'high' => Severity::High,
            'low' => Severity::Low,
            default => Severity::Medium,
        };
    }
}
