<?php

declare(strict_types=1);

namespace Hoseininjast\SecurityScan;

use Hoseininjast\SecurityScan\Support\ClassLocator;
use Hoseininjast\SecurityScan\Support\CodeParser;
use Hoseininjast\SecurityScan\Support\ComposerAuditRunner;
use Hoseininjast\SecurityScan\Support\StackDetector;
use Illuminate\Contracts\Config\Repository as Config;
use Illuminate\Routing\Router;

/**
 * Everything a check is allowed to look at. Paths are absolute and have no trailing slash.
 */
final class ScanContext
{
    /**
     * @param  list<string>  $productionEnvironments
     * @param  list<string>  $codePaths  Absolute directories scanned for PHP source (raw queries, models...).
     * @param  list<string>  $modelPaths  Absolute directories scanned for Eloquent models.
     * @param  list<string>  $frontendPaths  Absolute directories scanned for front-end source (JS, Vue, Blade...).
     * @param  list<string>  $excludePaths  Absolute directories/files to exclude from scanning.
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
        public readonly array $frontendPaths,
        public readonly array $excludePaths,
        public readonly CodeParser $parser,
        public readonly ClassLocator $classes,
        public readonly StackDetector $stackDetector,
        public readonly ?ComposerAuditRunner $composerAudit = null,
        public readonly array $loadedProviders = [],
    ) {}

    /**
     * Check if a given absolute path should be excluded from scanning.
     */
    public function isExcluded(string $absolutePath): bool
    {
        $path = str_replace('\\', '/', $absolutePath);

        foreach ($this->excludePaths as $exclude) {
            $exclude = str_replace('\\', '/', $exclude);
            if ($path === $exclude || str_starts_with($path, rtrim($exclude, '/').'/')) {
                return true;
            }
        }

        return false;
    }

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
