<?php

declare(strict_types=1);

namespace Hoseininjast\SecurityScan\Support;

use Composer\Autoload\ClassLoader;

/**
 * Finds the file that declares a class WITHOUT loading it, using Composer's autoloader maps.
 */
class ClassLocator
{
    /** @var array<string, string> explicit class => file overrides (used by tests) */
    private array $overrides = [];

    public function register(string $class, string $file): void
    {
        $this->overrides[ltrim($class, '\\')] = $file;
    }

    public function fileFor(string $class): ?string
    {
        $class = ltrim($class, '\\');

        if (isset($this->overrides[$class])) {
            return $this->overrides[$class];
        }

        if (! class_exists(ClassLoader::class, false)) {
            return null;
        }

        foreach (ClassLoader::getRegisteredLoaders() as $loader) {
            $file = $loader->findFile($class);

            if (is_string($file) && is_file($file)) {
                return realpath($file) ?: $file;
            }
        }

        return null;
    }
}
