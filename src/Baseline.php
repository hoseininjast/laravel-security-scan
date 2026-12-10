<?php

declare(strict_types=1);

namespace Hoseininjast\SecurityScan;

use InvalidArgumentException;

/**
 * A list of accepted findings, identified by fingerprint. Stored as JSON:
 *
 *   {
 *     "version": 1,
 *     "findings": [
 *       { "id": "LSS070", "fingerprint": "ab12...", "file": "app/Models/Post.php", "reason": "Only filled from validated()" }
 *     ]
 *   }
 *
 * The scanner never writes this file. `--generate-baseline` prints it to stdout. Entries that no
 * longer match any finding are reported as stale so the file can be cleaned up.
 */
final class Baseline
{
    /** @param  array<string, array{id: string, fingerprint: string, file: string|null}>  $entries  keyed by fingerprint */
    private function __construct(private readonly array $entries) {}

    public static function fromFile(string $path): self
    {
        if (! is_file($path)) {
            throw new InvalidArgumentException("Baseline file not found: {$path}");
        }

        $data = json_decode((string) file_get_contents($path), true);

        if (! is_array($data) || ! isset($data['findings']) || ! is_array($data['findings'])) {
            throw new InvalidArgumentException("Baseline file is not valid: {$path}");
        }

        $entries = [];
        foreach ($data['findings'] as $entry) {
            if (is_array($entry) && isset($entry['fingerprint']) && is_string($entry['fingerprint'])) {
                $entries[$entry['fingerprint']] = [
                    'id' => is_string($entry['id'] ?? null) ? $entry['id'] : '',
                    'fingerprint' => $entry['fingerprint'],
                    'file' => is_string($entry['file'] ?? null) ? $entry['file'] : null,
                ];
            }
        }

        return new self($entries);
    }

    public function contains(Finding $finding): bool
    {
        return isset($this->entries[$finding->fingerprint()]);
    }

    public function count(): int
    {
        return count($this->entries);
    }

    /**
     * Entries that matched none of the given fingerprints, limited to checks that actually ran:
     * an entry for a production-only check is not stale just because this run was not production.
     *
     * @param  array<string, true>  $matched  fingerprints that matched a finding
     * @param  list<string>  $ranCheckIds
     * @return list<array{id: string, fingerprint: string, file: string|null}>
     */
    public function stale(array $matched, array $ranCheckIds): array
    {
        return array_values(array_filter(
            $this->entries,
            static fn (array $entry): bool => ! isset($matched[$entry['fingerprint']]) && in_array($entry['id'], $ranCheckIds, true),
        ));
    }

    /** @param  list<Finding>  $findings */
    public static function render(array $findings): string
    {
        $entries = array_map(static fn (Finding $f): array => [
            'id' => $f->checkId,
            'fingerprint' => $f->fingerprint(),
            'title' => $f->title,
            'file' => $f->file,
            'reason' => '',
        ], $findings);

        return json_encode(['version' => 1, 'findings' => $entries], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES)."\n";
    }
}
