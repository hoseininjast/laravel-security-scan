<?php

declare(strict_types=1);

namespace Hoseininjast\SecurityScan;

use JsonSerializable;

final class Finding implements JsonSerializable
{
    /**
     * @param  string  $checkId  ID of the check that produced this finding, e.g. "LSS001".
     * @param  string  $message  What was observed, in plain English, specific to this occurrence.
     * @param  string  $key  A stable identifier for this occurrence (no line numbers), used for the
     *                       fingerprint so baselines survive unrelated edits.
     * @param  string|null  $file  Path relative to the application base path, if any.
     */
    public function __construct(
        public readonly string $checkId,
        public readonly string $title,
        public readonly Severity $severity,
        public readonly string $message,
        public readonly string $remediation,
        public readonly string $docsUrl,
        public readonly string $key = '',
        public readonly FindingKind $kind = FindingKind::Issue,
        public readonly ?string $file = null,
        public readonly ?int $line = null,
    ) {}

    public function fingerprint(): string
    {
        return substr(hash('sha256', $this->checkId.'|'.$this->key), 0, 16);
    }

    /** @return array<string, mixed> */
    public function jsonSerialize(): array
    {
        return [
            'id' => $this->checkId,
            'title' => $this->title,
            'severity' => $this->severity->value,
            'kind' => $this->kind->value,
            'message' => $this->message,
            'remediation' => $this->remediation,
            'docs' => $this->docsUrl,
            'file' => $this->file,
            'line' => $this->line,
            'fingerprint' => $this->fingerprint(),
        ];
    }
}
