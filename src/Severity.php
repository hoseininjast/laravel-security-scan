<?php

declare(strict_types=1);

namespace Hoseininjast\SecurityScan;

enum Severity: string
{
    case Low = 'low';
    case Medium = 'medium';
    case High = 'high';

    public function rank(): int
    {
        return match ($this) {
            self::Low => 1,
            self::Medium => 2,
            self::High => 3,
        };
    }

    public function isAtLeast(self $threshold): bool
    {
        return $this->rank() >= $threshold->rank();
    }

    /** SARIF result level for this severity. */
    public function sarifLevel(): string
    {
        return match ($this) {
            self::Low => 'note',
            self::Medium => 'warning',
            self::High => 'error',
        };
    }

    /** GitHub code scanning "security-severity" score (0.0 - 10.0). */
    public function securityScore(): string
    {
        return match ($this) {
            self::Low => '3.0',
            self::Medium => '5.5',
            self::High => '8.0',
        };
    }
}
