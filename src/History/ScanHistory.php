<?php

declare(strict_types=1);

namespace Hoseininjast\SecurityScan\History;

use DateTimeImmutable;
use DateTimeZone;
use Hoseininjast\SecurityScan\Formatters\JsonFormatter;
use Hoseininjast\SecurityScan\ScanResult;
use RuntimeException;

/**
 * Saved scans as JSON files in one directory (storage/app/security-scan by default). This is the
 * only place the package writes, and only when asked to (--save, or the dashboard's "Scan now").
 */
final class ScanHistory
{
    /** IDs are generated here; anything else is rejected before touching the filesystem. */
    private const ID_PATTERN = '/^\d{8}T\d{6}Z-[a-f0-9]{8}$/';

    public function __construct(
        private readonly string $directory,
        private readonly int $keep = 50,
    ) {}

    public function save(ScanResult $result, string $trigger, string $threshold, int $durationMs): StoredScan
    {
        $now = new DateTimeImmutable('now', new DateTimeZone('UTC'));
        $id = $now->format('Ymd\THis\Z').'-'.bin2hex(random_bytes(4));

        // Round-trip through JSON so the in-memory copy has exactly the shape that is read back later.
        $report = json_decode((string) json_encode(JsonFormatter::document($result), JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE), true);

        if (! is_array($report)) {
            throw new RuntimeException('Could not encode the scan report.');
        }

        $scan = new StoredScan($id, $now, $trigger, $threshold, $durationMs, $report);

        $this->ensureDirectory();

        $json = json_encode([
            'id' => $scan->id,
            'created_at' => $now->format(DATE_ATOM),
            'trigger' => $trigger,
            'threshold' => $threshold,
            'duration_ms' => $durationMs,
            'report' => $scan->report,
        ], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR);

        // Write then rename, so readers never see a half-written file.
        $temporary = $this->directory.'/.'.$id.'.tmp';

        if (file_put_contents($temporary, $json, LOCK_EX) === false || ! rename($temporary, $this->file($id))) {
            @unlink($temporary);

            throw new RuntimeException("Could not save the scan to {$this->directory}.");
        }

        @chmod($this->file($id), 0640);

        $this->prune();

        return $scan;
    }

    /**
     * Saved scans, newest first.
     *
     * @return list<StoredScan>
     */
    public function all(?int $limit = null): array
    {
        $scans = [];

        foreach (array_slice($this->ids(), 0, $limit) as $id) {
            $scan = $this->find($id);

            if ($scan !== null) {
                $scans[] = $scan;
            }
        }

        return $scans;
    }

    public function latest(): ?StoredScan
    {
        return $this->all(1)[0] ?? null;
    }

    public function find(string $id): ?StoredScan
    {
        if (preg_match(self::ID_PATTERN, $id) !== 1 || ! is_file($this->file($id))) {
            return null;
        }

        $data = json_decode((string) file_get_contents($this->file($id)), true);

        if (! is_array($data) || ! is_array($data['report'] ?? null)) {
            return null;
        }

        $created = DateTimeImmutable::createFromFormat(DATE_ATOM, (string) ($data['created_at'] ?? ''));

        return new StoredScan(
            id: $id,
            createdAt: $created === false ? new DateTimeImmutable('@0') : $created,
            trigger: (string) ($data['trigger'] ?? 'unknown'),
            threshold: (string) ($data['threshold'] ?? 'low'),
            durationMs: (int) ($data['duration_ms'] ?? 0),
            report: $data['report'],
        );
    }

    public function directory(): string
    {
        return $this->directory;
    }

    /** @return list<string> newest first */
    private function ids(): array
    {
        $ids = [];

        foreach (glob($this->directory.'/*.json') ?: [] as $file) {
            $id = basename($file, '.json');

            if (preg_match(self::ID_PATTERN, $id) === 1) {
                $ids[] = $id;
            }
        }

        rsort($ids, SORT_STRING);

        return $ids;
    }

    private function prune(): void
    {
        foreach (array_slice($this->ids(), max(1, $this->keep)) as $id) {
            @unlink($this->file($id));
        }
    }

    private function file(string $id): string
    {
        return $this->directory.'/'.$id.'.json';
    }

    private function ensureDirectory(): void
    {
        if (! is_dir($this->directory) && ! @mkdir($this->directory, 0750, true) && ! is_dir($this->directory)) {
            throw new RuntimeException("Could not create {$this->directory}.");
        }

        // Keep the directory out of version control and web roots even if misconfigured.
        if (! is_file($this->directory.'/.gitignore')) {
            @file_put_contents($this->directory.'/.gitignore', "*\n!.gitignore\n");
        }
    }
}
