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
 * The scanner never writes this file. `--generate-baseline` prints it to stdout.
 */
final class Baseline
{
    /** @param  array<string, true>  $fingerprints */
    private function __construct(private readonly array $fingerprints) {}

    public static function fromFile(string $path): self
    {
        if (! is_file($path)) {
            throw new InvalidArgumentException("Baseline file not found: {$path}");
        }

        $data = json_decode((string) file_get_contents($path), true);

        if (! is_array($data) || ! isset($data['findings']) || ! is_array($data['findings'])) {
            throw new InvalidArgumentException("Baseline file is not valid: {$path}");
        }

        $fingerprints = [];
        foreach ($data['findings'] as $entry) {
            if (is_array($entry) && isset($entry['fingerprint']) && is_string($entry['fingerprint'])) {
                $fingerprints[$entry['fingerprint']] = true;
            }
        }

        return new self($fingerprints);
    }

    public function contains(Finding $finding): bool
    {
        return isset($this->fingerprints[$finding->fingerprint()]);
    }

    public function count(): int
    {
        return count($this->fingerprints);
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
