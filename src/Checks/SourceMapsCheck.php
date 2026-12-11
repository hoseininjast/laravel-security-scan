<?php

declare(strict_types=1);

namespace Hoseininjast\SecurityScan\Checks;

use Hoseininjast\SecurityScan\FindingKind;
use Hoseininjast\SecurityScan\ScanContext;
use Hoseininjast\SecurityScan\Severity;

/**
 * Source maps (*.map) under public/build or public/js|css in production.
 */
final class SourceMapsCheck extends AbstractCheck
{
    public function id(): string
    {
        return 'LSS121';
    }

    public function title(): string
    {
        return 'Source maps exposed in production';
    }

    public function severity(): Severity
    {
        return Severity::Medium;
    }

    public function productionOnly(): bool
    {
        return true;
    }

    public function description(): string
    {
        return 'Source maps (.map files) allow anyone to reconstruct your original TypeScript, Vue, or React source code '
            .'from the minified production bundle. This reveals internal logic, API endpoints, variable names, and comments '
            .'that can aid attackers. They should never be deployed to production.';
    }

    public function remediation(): string
    {
        return 'Configure your build tool (Vite, Mix, Webpack) to not emit source maps in production. '
            .'For Vite: set build.sourcemap: false in vite.config.js for production mode. '
            .'For Laravel Mix: ensure mix.sourceMaps() is not called, or only enable it for development. '
            .'If source maps are needed for error tracking (Sentry, etc.), upload them directly to the service '
            .'instead of serving them publicly.';
    }

    public function docsUrl(): string
    {
        return 'https://vitejs.dev/config/build-options.html#build-sourcemap';
    }

    public function falsePositives(): array
    {
        return [
            'Intentionally published source maps for debugging (rare; not recommended).',
            'Build output directory symlinked elsewhere; the .map files exist but are not served by the web server.',
            'Source maps in a non-production environment that this scan ran against with APP_ENV=production.',
        ];
    }

    public function run(ScanContext $context): iterable
    {
        if (! $context->isProduction()) {
            return;
        }

        $searchDirs = [
            $context->publicPath.'/build',
            $context->publicPath.'/js',
            $context->publicPath.'/css',
        ];

        foreach ($searchDirs as $dir) {
            if (! is_dir($dir)) {
                continue;
            }

            $iterator = new \RecursiveIteratorIterator(
                new \RecursiveDirectoryIterator($dir, \RecursiveDirectoryIterator::SKIP_DOTS)
            );

            foreach ($iterator as $file) {
                if (! $file->isFile()) {
                    continue;
                }

                $filename = $file->getFilename();
                if (! str_ends_with($filename, '.map')) {
                    continue;
                }

                $absolute = $file->getPathname();

                // Respect exclude paths
                if ($context->isExcluded($absolute)) {
                    continue;
                }

                $relative = $context->relativePath($absolute);

                yield $this->finding(
                    "Source map file {$relative} is present in production. "
                    .'It allows reconstruction of original source code from minified assets.',
                    key: 'sourcemap:'.$relative,
                    file: $relative,
                    kind: FindingKind::Review,
                );
            }
        }
    }
}
