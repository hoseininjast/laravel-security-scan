<?php

declare(strict_types=1);

namespace Hoseininjast\SecurityScan\Checks;

use Hoseininjast\SecurityScan\Contracts\Check;
use Hoseininjast\SecurityScan\Finding;
use Hoseininjast\SecurityScan\FindingKind;
use Hoseininjast\SecurityScan\Severity;

abstract class AbstractCheck implements Check
{
    public function productionOnly(): bool
    {
        return false;
    }

    protected function finding(
        string $message,
        string $key = '',
        ?Severity $severity = null,
        ?string $file = null,
        ?int $line = null,
        FindingKind $kind = FindingKind::Issue,
        ?string $remediation = null,
    ): Finding {
        return new Finding(
            checkId: $this->id(),
            title: $this->title(),
            severity: $severity ?? $this->severity(),
            message: $message,
            remediation: $remediation ?? $this->remediation(),
            docsUrl: $this->docsUrl(),
            key: $key,
            kind: $kind,
            file: $file,
            line: $line,
        );
    }
}
