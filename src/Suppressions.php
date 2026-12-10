<?php

declare(strict_types=1);

namespace Hoseininjast\SecurityScan;

/**
 * Inline suppressions: a comment on the reported line, or on the line directly above it.
 *
 *   // security-scan-ignore LSS070: the column comes from a fixed allow-list
 *   $query->orderByRaw("{$column} desc");
 *
 * Several IDs may be listed, separated by commas. A reason after the colon is required: a
 * comment without one does not suppress anything, so every exception is explained in review.
 */
final class Suppressions
{
    private const PATTERN = '/security-scan-ignore\s+(LSS\d{3}(?:\s*,\s*LSS\d{3})*)\s*:\s*\S/i';

    /** @var array<string, list<string>> relative file => lines */
    private array $files = [];

    public function __construct(private readonly ScanContext $context) {}

    public function suppresses(Finding $finding): bool
    {
        if ($finding->file === null || $finding->line === null || $finding->line < 1) {
            return false;
        }

        $lines = $this->lines($finding->file);

        foreach ([$finding->line - 1, $finding->line - 2] as $index) {
            if (isset($lines[$index]) && preg_match(self::PATTERN, $lines[$index], $m) === 1) {
                $ids = array_map(static fn (string $id): string => strtoupper(trim($id)), explode(',', $m[1]));

                if (in_array($finding->checkId, $ids, true)) {
                    return true;
                }
            }
        }

        return false;
    }

    /** @return list<string> */
    private function lines(string $relative): array
    {
        if (! array_key_exists($relative, $this->files)) {
            $path = $this->context->path($relative);
            $real = realpath($path);
            $base = realpath($this->context->basePath);

            // Only files inside the application are read.
            $inside = $real !== false && $base !== false && str_starts_with($real, $base.DIRECTORY_SEPARATOR);

            $this->files[$relative] = $inside && is_file($real) ? (file($real, FILE_IGNORE_NEW_LINES) ?: []) : [];
        }

        return $this->files[$relative];
    }
}
