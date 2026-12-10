<?php

declare(strict_types=1);

namespace Hoseininjast\SecurityScan;

use Illuminate\Contracts\Config\Repository as Config;
use Illuminate\Routing\Router;
use Hoseininjast\SecurityScan\Support\ClassLocator;
use Hoseininjast\SecurityScan\Support\CodeParser;
use Hoseininjast\SecurityScan\Support\ComposerAuditRunner;

/**
 * Everything a check is allowed to look at. Paths are absolute and have no trailing slash.
 */
final class ScanContext
{
    /**
     * @param  list<string>  $productionEnvironments
     * @param  list<string>  $codePaths  Absolute directories scanned for PHP source (raw queries, models...).
     * @param  list<string>  $modelPaths  Absolute directories scanned for Eloquent models.
     * @param  list<string>  $loadedProviders  Class names of service providers the application registered.
     */
    public function __construct(
        public readonly string $basePath,
        public readonly string $publicPath,
        public readonly string $environment,
        public readonly Config $config,
        public readonly Router $router,
        public readonly array $productionEnvironments,
        public readonly array $codePaths,
        public readonly array $modelPaths,
        public readonly CodeParser $parser,
        public readonly ClassLocator $classes,
        public readonly ?ComposerAuditRunner $composerAudit = null,
        public readonly array $loadedProviders = [],
    ) {}

    public function providerLoaded(string ...$classes): bool
    {
        foreach ($classes as $class) {
            if (in_array(ltrim($class, '\\'), $this->loadedProviders, true)) {
                return true;
            }
        }

        return false;
    }

    public function isProduction(): bool
    {
        return in_array($this->environment, $this->productionEnvironments, true);
    }

    public function config(string $key, mixed $default = null): mixed
    {
        return $this->config->get($key, $default);
    }

    public function relativePath(string $absolute): string
    {
        $path = str_replace('\\', '/', $absolute);

        foreach (array_unique([$this->basePath, (string) realpath($this->basePath)]) as $candidate) {
            $base = rtrim(str_replace('\\', '/', $candidate), '/').'/';

            if ($candidate !== '' && str_starts_with($path, $base)) {
                return substr($path, strlen($base));
            }
        }

        return $path;
    }

    public function path(string $relative = ''): string
    {
        return $relative === '' ? $this->basePath : $this->basePath.'/'.ltrim($relative, '/');
    }
}
