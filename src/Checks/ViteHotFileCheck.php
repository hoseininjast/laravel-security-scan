<?php

declare(strict_types=1);

namespace Hoseininjast\SecurityScan\Checks;

use Hoseininjast\SecurityScan\FindingKind;
use Hoseininjast\SecurityScan\ScanContext;
use Hoseininjast\SecurityScan\Severity;

/**
 * public/hot file present in production (Vite dev server URL leaks, and assets load from it).
 */
final class ViteHotFileCheck extends AbstractCheck
{
    public function id(): string
    {
        return 'LSS122';
    }

    public function title(): string
    {
        return 'Vite dev server URL (public/hot) exposed in production';
    }

    public function severity(): Severity
    {
        return Severity::High;
    }

    public function productionOnly(): bool
    {
        return true;
    }

    public function description(): string
    {
        return 'The public/hot file is created by Vite\'s development server and contains the dev server URL '
            .'(e.g. http://localhost:5173). When present in production, Laravel\'s Vite plugin will attempt to '
            .'load assets from the dev server instead of the built files, causing broken assets and leaking '
            .'internal development URLs. It also indicates the production build step was not run or was incomplete.';
    }

    public function remediation(): string
    {
        return 'Ensure you run `npm run build` (or `vite build`) during deployment to generate production assets. '
            .'The public/hot file should never be committed to version control. Add it to .gitignore. '
            .'If using Laravel Forge or similar, verify the build step runs in your deployment script.';
    }

    public function docsUrl(): string
    {
        return 'https://laravel.com/docs/vite#running-vite';
    }

    public function falsePositives(): array
    {
        return [
            'File committed by accident but Vite not used in production (assets served from public/build).',
            'public/hot is a symlink to a dev-only location that 404s in production.',
            'The scan ran against a non-production environment with APP_ENV=production set.',
        ];
    }

    public function run(ScanContext $context): iterable
    {
        if (! $context->isProduction()) {
            return;
        }

        $hotFile = $context->publicPath.'/hot';

        if (! is_file($hotFile)) {
            return;
        }

        // Respect exclude paths
        if ($context->isExcluded($hotFile)) {
            return;
        }

        $relative = $context->relativePath($hotFile);

        // Read content to include in finding for context
        $content = @file_get_contents($hotFile);
        $content = $content !== false ? trim($content) : 'unreadable';

        yield $this->finding(
            "{$relative} exists in production with content: {$content}. "
            .'This file is created by Vite\'s dev server and causes assets to load from the dev URL instead of the production build.',
            key: 'vite-hot-file',
            file: $relative,
            kind: FindingKind::Review,
        );
    }
}
