<?php

declare(strict_types=1);

namespace Hoseininjast\SecurityScan\Checks;

use Hoseininjast\SecurityScan\ScanContext;
use Hoseininjast\SecurityScan\Severity;

/**
 * VITE_* (or MIX_*) variables in .env / .env.example whose names look like secrets
 * (SECRET, PRIVATE, PASSWORD, DB_, AWS_SECRET, STRIPE_SECRET, TOKEN, KEY, etc.).
 * These are compiled into the public JS bundle. Report variable names only, never values.
 */
final class ViteEnvSecretsCheck extends AbstractCheck
{
    /** Patterns that suggest a variable name holds a secret. */
    private const SECRET_PATTERNS = [
        '/_SECRET$/i',
        '/_PRIVATE$/i',
        '/_PASSWORD$/i',
        '/^DB_/i',
        '/^AWS_SECRET/i',
        '/^STRIPE_SECRET/i',
        '/_TOKEN$/i',
        '/^SECRET_/i',
        '/_KEY$/i',
        '/^PRIVATE_/i',
        '/_SECRET_KEY$/i',
        '/^APP_KEY$/i',
        '/^ENCRYPTION_KEY$/i',
        '/^JWT_SECRET$/i',
        '/^PASSPHRASE$/i',
    ];

    /** Prefixes that indicate the variable is exposed to the front-end bundle. */
    private const FRONTEND_PREFIXES = ['VITE_', 'MIX_'];

    public function id(): string
    {
        return 'LSS120';
    }

    public function title(): string
    {
        return 'Front-end exposed env vars with secret-like names';
    }

    public function severity(): Severity
    {
        return Severity::High;
    }

    public function description(): string
    {
        return 'Variables prefixed with VITE_ or MIX_ are embedded into the public JavaScript bundle at build time. '
            .'If their names suggest they hold secrets (SECRET, PRIVATE, PASSWORD, DB_, AWS_SECRET, STRIPE_SECRET, TOKEN, KEY, etc.), '
            .'those secrets become visible to anyone who loads your front-end assets. This check reports variable names only, never values.';
    }

    public function remediation(): string
    {
        return 'Move real secrets to non-prefixed variables (e.g. STRIPE_SECRET_KEY instead of VITE_STRIPE_SECRET_KEY) '
            .'and access them only from server-side code (controllers, jobs, commands). Use VITE_* only for truly public '
            .'configuration like API URLs, feature flags, or public keys meant for the browser.';
    }

    public function docsUrl(): string
    {
        return 'https://vitejs.dev/guide/env-and-mode.html#env-files';
    }

    public function falsePositives(): array
    {
        return [
            'Variable name matches pattern but value is not secret (e.g. VITE_APP_NAME, VITE_PUBLIC_KEY).',
            'User intentionally exposes a public key (e.g. VITE_STRIPE_PUBLISHABLE_KEY).',
            '.env.example has a placeholder but real .env uses a different (non-prefixed) name.',
            'The variable is used only in server-side code despite the prefix (unusual but possible).',
        ];
    }

    public function run(ScanContext $context): iterable
    {
        foreach (['.env', '.env.example'] as $file) {
            $path = $context->path($file);

            if (! is_file($path)) {
                continue;
            }

            $lines = file($path, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) ?: [];

            foreach ($lines as $lineNum => $line) {
                $line = trim($line);

                if ($line === '' || str_starts_with($line, '#')) {
                    continue;
                }

                // Parse KEY=VALUE
                $eqPos = strpos($line, '=');
                if ($eqPos === false) {
                    continue;
                }

                $key = trim(substr($line, 0, $eqPos));

                // Check if it has a front-end prefix
                $hasFrontendPrefix = false;
                foreach (self::FRONTEND_PREFIXES as $prefix) {
                    if (str_starts_with($key, $prefix)) {
                        $hasFrontendPrefix = true;
                        break;
                    }
                }

                if (! $hasFrontendPrefix) {
                    continue;
                }

                // Check if the key name looks like a secret
                foreach (self::SECRET_PATTERNS as $pattern) {
                    if (preg_match($pattern, $key)) {
                        $relative = $context->relativePath($path);

                        yield $this->finding(
                            "{$key} in {$relative} has a front-end prefix (VITE_*/MIX_*) but its name suggests a secret. "
                            .'This variable will be embedded in the public JS bundle.',
                            key: $relative.':'.$key,
                            file: $relative,
                            line: $lineNum + 1,
                        );
                        break;
                    }
                }
            }
        }
    }
}
