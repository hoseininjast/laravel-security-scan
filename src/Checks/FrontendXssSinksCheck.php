<?php

declare(strict_types=1);

namespace Hoseininjast\SecurityScan\Checks;

use Hoseininjast\SecurityScan\Finding;
use Hoseininjast\SecurityScan\FindingKind;
use Hoseininjast\SecurityScan\ScanContext;
use Hoseininjast\SecurityScan\Severity;

/**
 * XSS sinks with dynamic data: v-html in .vue files, dangerouslySetInnerHTML in .jsx/.tsx,
 * {!! $var !!} in Blade (skip known-safe helpers and literals). Review.
 */
final class FrontendXssSinksCheck extends AbstractCheck
{
    /** Known-safe Blade helpers that escape output. */
    private const SAFE_BLADE_HELPERS = [
        'e', 'esc_html', 'esc_attr', 'esc_url', 'esc_js', 'esc_textarea',
        '__', 'trans', 'trans_choice', 'lang', 'Str::', 'Illuminate\\Support\\Str::',
    ];

    /**
     * Server-generated SVG props from Laravel Fortify's two-factor setup. Fortify builds the
     * QR code itself (BaconQrCode) and passes the markup as an already-trusted string.
     */
    private const TRUSTED_GENERATED_MARKUP = ['qrcodesvg'];

    public function id(): string
    {
        return 'LSS126';
    }

    public function title(): string
    {
        return 'XSS sinks with dynamic data in front-end templates';
    }

    public function severity(): Severity
    {
        return Severity::Medium;
    }

    public function description(): string
    {
        return 'Certain front-end patterns render raw HTML without escaping, creating XSS risk if the data '
            .'is user-controllable. This check flags: v-html in Vue (.vue files), dangerouslySetInnerHTML in '
            .'React (.jsx/.tsx), and {!! $var !!} in Blade templates. It skips known-safe helpers and literals. '
            .'Findings are marked "review" because static analysis cannot confirm the data source is tainted.';
    }

    public function remediation(): string
    {
        return 'Vue: avoid v-html; use v-text or interpolation ({{ }}) which escape. If HTML is required, '
            .'sanitize server-side (e.g. HTMLPurifier) or client-side (DOMPurify). '
            .'React: avoid dangerouslySetInnerHTML; use safe alternatives. If required, sanitize with DOMPurify. '
            .'Blade: use {{ }} (escapes by default) instead of {!! !!}. If raw HTML is needed, sanitize first.';
    }

    public function docsUrl(): string
    {
        return 'https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html';
    }

    public function falsePositives(): array
    {
        return [
            'Content is sanitized server-side (e.g. HTMLPurifier) before being passed to the template.',
            'Variable comes from trusted admin-only CMS, not user input.',
            'v-html/dangerouslySetInnerHTML used with a constant/literal string.',
            'Blade {!! !!} wraps a known-safe helper like e(), __(), or a trusted component.',
            'Value is server-generated markup, such as the qrCodeSvg prop from Fortify\'s two-factor setup.',
            'The data flows through a sanitization utility that this static check cannot trace.',
        ];
    }

    public function run(ScanContext $context): iterable
    {
        $frontendPaths = $context->frontendPaths;

        foreach ($frontendPaths as $basePath) {
            if (! is_dir($basePath)) {
                continue;
            }

            $iterator = new \RecursiveIteratorIterator(
                new \RecursiveDirectoryIterator($basePath, \RecursiveDirectoryIterator::SKIP_DOTS)
            );

            foreach ($iterator as $file) {
                if (! $file->isFile()) {
                    continue;
                }

                $absolute = $file->getPathname();

                if ($context->isExcluded($absolute)) {
                    continue;
                }

                $filename = strtolower($file->getFilename());
                $extension = strtolower($file->getExtension());

                if (str_ends_with($filename, '.blade.php')) {
                    yield from $this->checkBladeFile($absolute, $context);
                } elseif ($extension === 'vue') {
                    yield from $this->checkVueFile($absolute, $context);
                } elseif (in_array($extension, ['jsx', 'tsx'], true)) {
                    yield from $this->checkReactFile($absolute, $context);
                }
            }
        }
    }

    /** @return iterable<Finding> */
    private function checkVueFile(string $absolute, ScanContext $context): iterable
    {
        $content = @file_get_contents($absolute);
        if ($content === false) {
            return;
        }

        $relative = $context->relativePath($absolute);
        $lines = explode("\n", $content);

        foreach ($lines as $i => $line) {
            $lineNum = $i + 1;
            $trimmed = trim($line);

            // Skip comments
            if (preg_match('/^\s*<!--/', $trimmed) || preg_match('/^\s*\/\//', $trimmed)) {
                continue;
            }

            // Look for v-html with dynamic content (not just a literal)
            if (preg_match('/v-html\s*=\s*["\']([^"\']+)["\']/', $line, $matches)) {
                $expr = trim($matches[1]);

                // Skip if it's a simple literal or known-safe
                if ($this->isSafeVueExpression($expr)) {
                    continue;
                }

                yield $this->finding(
                    "Vue v-html with dynamic expression: {$expr}. "
                    .'This renders raw HTML without escaping. Ensure the data is sanitized or from a trusted source.',
                    key: 'xss:vue:v-html:'.$relative.':'.$lineNum,
                    file: $relative,
                    line: $lineNum,
                    kind: FindingKind::Review,
                );
            }

            // Also catch shorthand :v-html or v-bind:html
            if (preg_match('/(?:v-bind:html|:html)\s*=\s*["\']([^"\']+)["\']/', $line, $matches)) {
                $expr = trim($matches[1]);

                if ($this->isSafeVueExpression($expr)) {
                    continue;
                }

                yield $this->finding(
                    "Vue :html (v-bind:html) with dynamic expression: {$expr}. "
                    .'This renders raw HTML without escaping.',
                    key: 'xss:vue:bind-html:'.$relative.':'.$lineNum,
                    file: $relative,
                    line: $lineNum,
                    kind: FindingKind::Review,
                );
            }
        }
    }

    private function isSafeVueExpression(string $expr): bool
    {
        if ($this->isTrustedGeneratedMarkup($expr)) {
            return true;
        }

        // Literal strings
        if (preg_match('/^["\'].*["\']$/', $expr)) {
            return true;
        }

        // Simple property access that looks like a constant/config
        if (preg_match('/^(this\.)?\$?(config|env|settings|constants)\./i', $expr)) {
            return true;
        }

        // Known-safe helper calls
        if (preg_match('/\b(escape|sanitize|purify|DOMPurify|marked|marked\.parse)\s*\(/i', $expr)) {
            return true;
        }

        return false;
    }

    /** @return iterable<Finding> */
    private function checkReactFile(string $absolute, ScanContext $context): iterable
    {
        $content = @file_get_contents($absolute);
        if ($content === false) {
            return;
        }

        $relative = $context->relativePath($absolute);
        $lines = explode("\n", $content);

        foreach ($lines as $i => $line) {
            $lineNum = $i + 1;

            // Skip comments
            $trimmed = trim($line);
            if (preg_match('/^\s*\/\//', $trimmed) || preg_match('/^\s*\/\*/', $trimmed)) {
                continue;
            }

            // Look for dangerouslySetInnerHTML
            if (preg_match('/dangerouslySetInnerHTML\s*[=:]\s*\{\s*\{\s*__html\s*:\s*([^}]+)\s*\}\s*\}/', $line, $matches)) {
                $expr = trim($matches[1]);

                if ($this->isSafeReactExpression($expr)) {
                    continue;
                }

                yield $this->finding(
                    "React dangerouslySetInnerHTML with dynamic expression: {$expr}. "
                    .'This renders raw HTML without escaping. Ensure the data is sanitized (e.g. DOMPurify).',
                    key: 'xss:react:dangerouslySetInnerHTML:'.$relative.':'.$lineNum,
                    file: $relative,
                    line: $lineNum,
                    kind: FindingKind::Review,
                );
            }
        }
    }

    private function isSafeReactExpression(string $expr): bool
    {
        if ($this->isTrustedGeneratedMarkup($expr)) {
            return true;
        }

        // Literal strings
        if (preg_match('/^["\'].*["\']$/', $expr) || preg_match('/^`.*`$/', $expr)) {
            return true;
        }

        // DOMPurify or similar sanitization
        if (preg_match('/\b(DOMPurify|sanitize|purify|escape)\s*\(/i', $expr)) {
            return true;
        }

        // createMarkup or similar safe pattern
        if (preg_match('/createMarkup/i', $expr)) {
            return true;
        }

        return false;
    }

    /** @return iterable<Finding> */
    private function checkBladeFile(string $absolute, ScanContext $context): iterable
    {
        $content = @file_get_contents($absolute);
        if ($content === false) {
            return;
        }

        $relative = $context->relativePath($absolute);
        $lines = explode("\n", $content);

        foreach ($lines as $i => $line) {
            $lineNum = $i + 1;

            // Look for {!! ... !!}
            if (preg_match('/\{\!!\s*(.+?)\s*!!\}/', $line, $matches)) {
                $expr = trim($matches[1]);

                if ($this->isSafeBladeExpression($expr)) {
                    continue;
                }

                yield $this->finding(
                    "Blade {!! !!} with dynamic expression: {$expr}. "
                    .'This outputs raw HTML without escaping. Use {{ }} for escaped output, or sanitize the data first.',
                    key: 'xss:blade:raw:'.$relative.':'.$lineNum,
                    file: $relative,
                    line: $lineNum,
                    kind: FindingKind::Review,
                );
            }
        }
    }

    private function isSafeBladeExpression(string $expr): bool
    {
        if ($this->isTrustedGeneratedMarkup($expr)) {
            return true;
        }

        // Literal strings
        if (preg_match('/^["\'].*["\']$/', $expr)) {
            return true;
        }

        // Known-safe helpers
        foreach (self::SAFE_BLADE_HELPERS as $helper) {
            if (str_starts_with($expr, $helper.'(') || preg_match('/\b'.preg_quote($helper, '/').'\s*\(/i', $expr)) {
                return true;
            }
        }

        // Method calls on known-safe classes
        if (preg_match('/\b(Html::|Str::|Illuminate\\\\Support\\\\Str::)\w+\s*\(/i', $expr)) {
            return true;
        }

        // Escaped via e() or similar
        if (preg_match('/\be\s*\(/i', $expr)) {
            return true;
        }

        return false;
    }

    private function isTrustedGeneratedMarkup(string $expr): bool
    {
        $normalized = strtolower(trim($expr));
        $normalized = preg_replace('/^(?:this\.|\$this->|\$)/', '', $normalized) ?? $normalized;

        return in_array($normalized, self::TRUSTED_GENERATED_MARKUP, true);
    }
}
