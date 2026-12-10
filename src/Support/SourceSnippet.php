<?php

declare(strict_types=1);

namespace Hoseininjast\SecurityScan\Support;

/**
 * A few source lines around a finding, for the dashboard. Reads only regular files inside the
 * application base path, resolved with realpath so "../" and symlinks cannot leave it.
 */
final class SourceSnippet
{
    /**
     * @return list<array{number: int, code: string, highlight: bool}>|null
     */
    public static function around(string $basePath, ?string $relative, ?int $line, int $context = 5): ?array
    {
        if ($relative === null || $relative === '' || $line === null || $line < 1) {
            return null;
        }

        $base = realpath($basePath);
        $file = realpath($basePath.'/'.ltrim($relative, '/'));

        if ($base === false || $file === false || ! is_file($file) || ! str_starts_with($file, $base.DIRECTORY_SEPARATOR)) {
            return null;
        }

        // Never show environment files, even if a finding points at one.
        if (str_starts_with(basename($file), '.env')) {
            return null;
        }

        $lines = file($file, FILE_IGNORE_NEW_LINES);

        if ($lines === false || ! isset($lines[$line - 1])) {
            return null;
        }

        $snippet = [];
        $from = max(1, $line - $context);
        $to = min(count($lines), $line + $context);

        for ($number = $from; $number <= $to; $number++) {
            $snippet[] = ['number' => $number, 'code' => $lines[$number - 1], 'highlight' => $number === $line];
        }

        return $snippet;
    }
}
