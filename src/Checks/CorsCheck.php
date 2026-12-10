<?php

declare(strict_types=1);

namespace Hoseininjast\SecurityScan\Checks;

use Hoseininjast\SecurityScan\ScanContext;
use Hoseininjast\SecurityScan\Severity;

final class CorsCheck extends AbstractCheck
{
    public function id(): string
    {
        return 'LSS030';
    }

    public function title(): string
    {
        return 'CORS allows any origin with credentials';
    }

    public function severity(): Severity
    {
        return Severity::High;
    }

    public function description(): string
    {
        return 'When allowed_origins is "*" and supports_credentials is true, Laravel\'s CORS middleware reflects the caller\'s '
            .'Origin header back. Any website a logged-in user visits can then make authenticated requests to your app and read the responses.';
    }

    public function remediation(): string
    {
        return 'List the exact front-end origins in config/cors.php allowed_origins (e.g. https://app.example.com), '
            .'or set supports_credentials to false if cookies are not needed cross-origin.';
    }

    public function docsUrl(): string
    {
        return 'https://laravel.com/docs/routing#cors';
    }

    public function falsePositives(): array
    {
        return [
            'The CORS paths only cover endpoints that are deliberately public and do not use cookies or session auth.',
            'An allowed_origins_patterns regex that looks broad but is anchored to your domain in a way this check does not recognise.',
        ];
    }

    public function run(ScanContext $context): iterable
    {
        if (! filter_var($context->config('cors.supports_credentials', false), FILTER_VALIDATE_BOOL)) {
            return;
        }

        $origins = (array) $context->config('cors.allowed_origins', []);
        $patterns = (array) $context->config('cors.allowed_origins_patterns', []);
        $paths = implode(', ', array_map('strval', (array) $context->config('cors.paths', [])));

        if (in_array('*', $origins, true)) {
            yield $this->finding(
                "cors.allowed_origins contains \"*\" and cors.supports_credentials is true (paths: {$paths}).",
                'wildcard-origin',
                file: 'config/cors.php',
            );

            return;
        }

        foreach ($patterns as $pattern) {
            if (is_string($pattern) && $this->matchesAnything($pattern)) {
                yield $this->finding(
                    "cors.allowed_origins_patterns contains \"{$pattern}\", which matches any origin, and supports_credentials is true.",
                    'wildcard-pattern:'.$pattern,
                    file: 'config/cors.php',
                );
            }
        }
    }

    private function matchesAnything(string $pattern): bool
    {
        $probes = ['https://attacker.invalid', 'http://evil.invalid'];

        foreach ($probes as $probe) {
            if (@preg_match($pattern, $probe) !== 1) {
                return false;
            }
        }

        return true;
    }
}
