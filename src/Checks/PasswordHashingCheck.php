<?php

declare(strict_types=1);

namespace Hoseininjast\SecurityScan\Checks;

use Hoseininjast\SecurityScan\ScanContext;
use Hoseininjast\SecurityScan\Severity;

/**
 * Weak password hashing cost settings. Thresholds follow the OWASP Password Storage Cheat Sheet:
 * bcrypt cost >= 10, Argon2id memory >= 19 MiB with time cost >= 2.
 */
final class PasswordHashingCheck extends AbstractCheck
{
    public const MIN_BCRYPT_ROUNDS = 10;

    public const MIN_ARGON_MEMORY_KIB = 19456;

    public const MIN_ARGON_TIME = 2;

    public function id(): string
    {
        return 'LSS100';
    }

    public function title(): string
    {
        return 'Weak password hashing settings';
    }

    public function severity(): Severity
    {
        return Severity::Medium;
    }

    public function description(): string
    {
        return 'If your database leaks, the hashing cost decides how fast attackers can guess passwords offline. '
            .'Low bcrypt rounds or low Argon2 memory/time make cracking much cheaper. Test suites often lower these '
            .'(BCRYPT_ROUNDS=4), which is fine in tests and dangerous in production.';
    }

    public function remediation(): string
    {
        return 'Use bcrypt rounds of 12 (Laravel\'s default) or Argon2id with at least 19 MiB memory and time cost 2 '
            .'(Laravel\'s defaults are 64 MiB, time 4). Remove BCRYPT_ROUNDS overrides from the production environment.';
    }

    public function docsUrl(): string
    {
        return 'https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html';
    }

    public function falsePositives(): array
    {
        return [
            'The app stores no user passwords (e.g. SSO only), so the hasher is never used for passwords.',
        ];
    }

    public function productionOnly(): bool
    {
        return true;
    }

    public function run(ScanContext $context): iterable
    {
        $driver = strtolower((string) $context->config('hashing.driver', 'bcrypt'));

        if ($driver === 'bcrypt') {
            $rounds = (int) $context->config('hashing.bcrypt.rounds', 12);

            if ($rounds < self::MIN_BCRYPT_ROUNDS) {
                yield $this->finding(
                    "hashing.bcrypt.rounds is {$rounds}; use at least ".self::MIN_BCRYPT_ROUNDS.' (Laravel default: 12).',
                    'bcrypt-rounds',
                    file: 'config/hashing.php',
                );
            }

            return;
        }

        if (in_array($driver, ['argon', 'argon2id', 'argon2i'], true)) {
            $memory = (int) $context->config('hashing.argon.memory', 65536);
            $time = (int) $context->config('hashing.argon.time', 4);

            if ($memory < self::MIN_ARGON_MEMORY_KIB) {
                yield $this->finding(
                    "hashing.argon.memory is {$memory} KiB; use at least ".self::MIN_ARGON_MEMORY_KIB.' KiB (19 MiB).',
                    'argon-memory',
                    file: 'config/hashing.php',
                );
            }

            if ($time < self::MIN_ARGON_TIME) {
                yield $this->finding(
                    "hashing.argon.time is {$time}; use at least ".self::MIN_ARGON_TIME.'.',
                    'argon-time',
                    file: 'config/hashing.php',
                );
            }

            if ($driver === 'argon') {
                yield $this->finding(
                    'hashing.driver is "argon" (Argon2i). Argon2id is the recommended variant.',
                    'argon2i',
                    severity: Severity::Low,
                    file: 'config/hashing.php',
                    remediation: "Set 'driver' => 'argon2id' in config/hashing.php. Existing hashes keep working and are rehashed on login.",
                );
            }
        }
    }
}
