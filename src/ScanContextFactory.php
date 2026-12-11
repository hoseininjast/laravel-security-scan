<?php

declare(strict_types=1);

namespace Hoseininjast\SecurityScan;

use Hoseininjast\SecurityScan\Support\ClassLocator;
use Hoseininjast\SecurityScan\Support\CodeParser;
use Hoseininjast\SecurityScan\Support\ComposerAuditRunner;
use Hoseininjast\SecurityScan\Support\ProcessComposerAuditRunner;
use Hoseininjast\SecurityScan\Support\StackDetector;
use Illuminate\Contracts\Foundation\Application;
use Illuminate\Routing\Router;

final class ScanContextFactory
{
    public function __construct(private readonly Application $app) {}

    public function make(bool $composerAudit = true): ScanContext
    {
        $config = $this->app->make('config');
        $base = rtrim($this->app->basePath(), '/\\');

        $absolute = static fn (array $paths): array => array_values(array_map(
            static fn (string $p): string => str_starts_with($p, '/') || preg_match('/^[A-Za-z]:[\\\\\/]/', $p) === 1 ? rtrim($p, '/\\') : $base.'/'.trim($p, '/\\'),
            array_map('strval', $paths),
        ));

        $runner = null;
        if ($composerAudit && $config->get('security-scan.composer_audit.enabled', true)) {
            $runner = $this->app->bound(ComposerAuditRunner::class)
                ? $this->app->make(ComposerAuditRunner::class)
                : new ProcessComposerAuditRunner(
                    $config->get('security-scan.composer_audit.binary'),
                    (int) $config->get('security-scan.composer_audit.timeout', 120),
                );
        }

        return new ScanContext(
            basePath: $base,
            publicPath: rtrim($this->app->publicPath(), '/\\'),
            environment: (string) $this->app->environment(),
            config: $config,
            router: $this->app->make(Router::class),
            productionEnvironments: array_values(array_map('strval', (array) $config->get('security-scan.production_environments', ['production']))),
            codePaths: $absolute((array) $config->get('security-scan.code_paths', ['app', 'routes'])),
            modelPaths: $absolute((array) $config->get('security-scan.model_paths', ['app'])),
            frontendPaths: $absolute((array) $config->get('security-scan.frontend_paths', ['resources/js', 'resources/views'])),
            excludePaths: $absolute((array) $config->get('security-scan.exclude_paths', [])),
            parser: new CodeParser,
            classes: $this->app->bound(ClassLocator::class) ? $this->app->make(ClassLocator::class) : new ClassLocator,
            stackDetector: new StackDetector($base),
            composerAudit: $runner,
            loadedProviders: array_keys($this->app->getLoadedProviders()),
        );
    }
}
