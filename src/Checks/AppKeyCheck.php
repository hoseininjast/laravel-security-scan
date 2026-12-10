<?php

declare(strict_types=1);

namespace Hoseininjast\SecurityScan\Checks;

use Hoseininjast\SecurityScan\ScanContext;
use Hoseininjast\SecurityScan\Severity;

/**
 * Reports a missing, malformed or obviously weak APP_KEY. The key value is never printed.
 */
final class AppKeyCheck extends AbstractCheck
{
    /** Key lengths in bytes required by Laravel's supported ciphers. */
    private const CIPHER_KEY_LENGTHS = [
        'aes-128-cbc' => 16,
        'aes-256-cbc' => 32,
        'aes-128-gcm' => 16,
        'aes-256-gcm' => 32,
    ];

    public function id(): string
    {
        return 'LSS002';
    }

    public function title(): string
    {
        return 'APP_KEY is missing or weak';
    }

    public function severity(): Severity
    {
        return Severity::High;
    }

    public function description(): string
    {
        return 'APP_KEY encrypts cookies, sessions and anything passed to Crypt, and signs URLs. A missing, short '
            .'or guessable key lets attackers forge or decrypt those values; with some session setups this can lead to code execution.';
    }

    public function remediation(): string
    {
        return 'Run `php artisan key:generate --show` and store the result as APP_KEY in your secret store. '
            .'Rotate it if it was ever committed or shared (keep the old one in APP_PREVIOUS_KEYS during rotation).';
    }

    public function docsUrl(): string
    {
        return 'https://laravel.com/docs/encryption#gracefully-rotating-encryption-keys';
    }

    public function falsePositives(): array
    {
        return [
            'The key is injected at runtime (e.g. by a secrets manager) and the scan ran without it.',
        ];
    }

    public function run(ScanContext $context): iterable
    {
        $key = $context->config('app.key');
        $cipher = strtolower((string) $context->config('app.cipher', 'AES-256-CBC'));

        if (! is_string($key) || trim($key) === '') {
            yield $this->finding('APP_KEY is not set.', 'missing', file: '.env');

            return;
        }

        $raw = str_starts_with($key, 'base64:') ? base64_decode(substr($key, 7), true) : $key;

        if ($raw === false) {
            yield $this->finding('APP_KEY starts with "base64:" but is not valid base64.', 'invalid-base64', file: '.env');

            return;
        }

        $expected = self::CIPHER_KEY_LENGTHS[$cipher] ?? null;

        if ($expected !== null && strlen($raw) !== $expected) {
            yield $this->finding(
                sprintf('APP_KEY is %d bytes long but cipher %s needs exactly %d bytes.', strlen($raw), strtoupper($cipher), $expected),
                'length',
                file: '.env',
            );

            return;
        }

        if ($this->looksWeak($raw)) {
            yield $this->finding(
                'APP_KEY has very low entropy (repeated or sequential characters, or a placeholder value). It was probably not generated randomly.',
                'weak',
                file: '.env',
            );
        }
    }

    private function looksWeak(string $raw): bool
    {
        // Few distinct bytes: a random 16/32-byte key practically always has > 10.
        if (count(array_unique(str_split($raw))) <= 6) {
            return true;
        }

        $lower = strtolower($raw);
        foreach (['secret', 'password', 'changeme', 'somerandomstring', '1234567890', 'abcdefghij', 'laravel'] as $word) {
            if (str_contains($lower, $word)) {
                return true;
            }
        }

        return false;
    }
}
