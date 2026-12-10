<?php

declare(strict_types=1);

namespace Hoseininjast\SecurityScan\Formatters;

use Symfony\Component\Console\Output\OutputInterface;
use Hoseininjast\SecurityScan\Contracts\Check;
use Hoseininjast\SecurityScan\Finding;
use Hoseininjast\SecurityScan\FindingKind;
use Hoseininjast\SecurityScan\ScanResult;

/**
 * SARIF 2.1.0 output, suitable for GitHub code scanning (github/codeql-action/upload-sarif).
 */
final class SarifFormatter implements Formatter
{
    public const SCHEMA = 'https://json.schemastore.org/sarif-2.1.0.json';

    public function __construct(private readonly string $version = '1.0.0') {}

    public function render(ScanResult $result, OutputInterface $output): void
    {
        $rules = [];
        $ruleIndex = [];

        foreach ($result->checks as $check) {
            $ruleIndex[$check->id()] = count($rules);
            $rules[] = $this->rule($check);
        }

        $results = array_map(fn (Finding $f): array => $this->result($f, $ruleIndex[$f->checkId] ?? null), $result->findings);

        $document = [
            '$schema' => self::SCHEMA,
            'version' => '2.1.0',
            'runs' => [[
                'tool' => [
                    'driver' => [
                        'name' => 'laravel-security-scan',
                        'informationUri' => 'https://github.com/hoseininjast/laravel-security-scan',
                        'semanticVersion' => $this->version,
                        'rules' => $rules,
                    ],
                ],
                'results' => $results,
                'invocations' => [[
                    'executionSuccessful' => $result->errors === [],
                    'toolExecutionNotifications' => array_map(
                        static fn (string $id, string $message): array => [
                            'level' => 'error',
                            'message' => ['text' => "Check {$id} failed: {$message}"],
                            'descriptor' => ['id' => $id],
                        ],
                        array_keys($result->errors),
                        array_values($result->errors),
                    ),
                ]],
                'properties' => ['environment' => $result->environment],
            ]],
        ];

        $output->writeln(
            (string) json_encode($document, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE),
            OutputInterface::OUTPUT_RAW,
        );
    }

    /** @return array<string, mixed> */
    private function rule(Check $check): array
    {
        $falsePositives = implode("\n", array_map(static fn (string $fp): string => "- {$fp}", $check->falsePositives()));

        return [
            'id' => $check->id(),
            'name' => preg_replace('/[^A-Za-z0-9]+/', '', ucwords($check->title())),
            'shortDescription' => ['text' => $check->title()],
            'fullDescription' => ['text' => $check->description()],
            'help' => [
                'text' => $check->remediation()."\n\nKnown false positives:\n".$falsePositives,
                'markdown' => "**Fix:** {$check->remediation()}\n\n**Known false positives:**\n{$falsePositives}\n\n[Documentation]({$check->docsUrl()})",
            ],
            'helpUri' => $check->docsUrl(),
            'defaultConfiguration' => ['level' => $check->severity()->sarifLevel()],
            'properties' => [
                'tags' => ['security'],
                'security-severity' => $check->severity()->securityScore(),
            ],
        ];
    }

    /** @return array<string, mixed> */
    private function result(Finding $finding, ?int $ruleIndex): array
    {
        $message = $finding->message;
        if ($finding->kind === FindingKind::Review) {
            $message = '[review] '.$message;
        }

        $result = [
            'ruleId' => $finding->checkId,
            'level' => $finding->severity->sarifLevel(),
            'kind' => $finding->kind === FindingKind::Review ? 'review' : 'fail',
            'message' => ['text' => $message.' Fix: '.$finding->remediation],
            'partialFingerprints' => ['laravelSecurityScan/v1' => $finding->fingerprint()],
            'properties' => [
                'security-severity' => $finding->severity->securityScore(),
                'severity' => $finding->severity->value,
            ],
        ];

        if ($ruleIndex !== null) {
            $result['ruleIndex'] = $ruleIndex;
        }

        // Code scanning requires a location; fall back to the project root config file.
        $location = [
            'physicalLocation' => [
                'artifactLocation' => ['uri' => $finding->file ?? 'composer.json', 'uriBaseId' => '%SRCROOT%'],
            ],
        ];

        if ($finding->line !== null && $finding->line > 0) {
            $location['physicalLocation']['region'] = ['startLine' => $finding->line];
        }

        $result['locations'] = [$location];

        return $result;
    }
}
