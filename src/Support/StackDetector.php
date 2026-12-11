<?php

declare(strict_types=1);

namespace Hoseininjast\SecurityScan\Support;

use JsonException;

/**
 * Detects which front-end stacks are present in the application by inspecting
 * composer.json and package.json. Used to skip irrelevant checks.
 */
final class StackDetector
{
    /** @var array<string, bool> */
    private array $cache = [];

    public function __construct(
        private readonly string $basePath,
    ) {}

    /**
     * Check if Inertia + Vue/React is detected.
     */
    public function hasInertia(): bool
    {
        return $this->get('inertia', fn () => $this->detectInertia());
    }

    /**
     * Check if Inertia with Vue is detected.
     */
    public function hasInertiaVue(): bool
    {
        return $this->get('inertia-vue', fn () => $this->detectInertiaVue());
    }

    /**
     * Check if Inertia with React is detected.
     */
    public function hasInertiaReact(): bool
    {
        return $this->get('inertia-react', fn () => $this->detectInertiaReact());
    }

    /**
     * Check if Ziggy is detected.
     */
    public function hasZiggy(): bool
    {
        return $this->get('ziggy', fn () => $this->detectZiggy());
    }

    /**
     * Check if Livewire is detected.
     */
    public function hasLivewire(): bool
    {
        return $this->get('livewire', fn () => $this->detectLivewire());
    }

    /**
     * Check if Vite + Vue/React (without Inertia) is detected.
     */
    public function hasViteVue(): bool
    {
        return $this->get('vite-vue', fn () => $this->detectViteVue());
    }

    public function hasViteReact(): bool
    {
        return $this->get('vite-react', fn () => $this->detectViteReact());
    }

    /**
     * Check if any front-end stack is detected.
     */
    public function hasAnyFrontendStack(): bool
    {
        return $this->hasInertia() || $this->hasZiggy() || $this->hasLivewire()
            || $this->hasViteVue() || $this->hasViteReact();
    }

    /**
     * Get a summary of detected stacks for reporting.
     *
     * @return array<string, bool>
     */
    public function getDetectedStacks(): array
    {
        return [
            'inertia' => $this->hasInertia(),
            'inertia-vue' => $this->hasInertiaVue(),
            'inertia-react' => $this->hasInertiaReact(),
            'ziggy' => $this->hasZiggy(),
            'livewire' => $this->hasLivewire(),
            'vite-vue' => $this->hasViteVue(),
            'vite-react' => $this->hasViteReact(),
        ];
    }

    private function get(string $key, callable $detect): bool
    {
        if (! array_key_exists($key, $this->cache)) {
            $this->cache[$key] = $detect();
        }

        return $this->cache[$key];
    }

    private function detectInertia(): bool
    {
        return $this->hasComposerPackage('inertiajs/inertia-laravel')
            || $this->hasComposerPackage('inertiajs/inertia');
    }

    private function detectInertiaVue(): bool
    {
        if (! $this->hasInertia()) {
            return false;
        }

        return $this->hasNpmPackage('@inertiajs/vue3')
            || $this->hasNpmPackage('@inertiajs/vue2')
            || $this->hasNpmPackage('vue');
    }

    private function detectInertiaReact(): bool
    {
        if (! $this->hasInertia()) {
            return false;
        }

        return $this->hasNpmPackage('@inertiajs/react')
            || $this->hasNpmPackage('react');
    }

    private function detectZiggy(): bool
    {
        return $this->hasComposerPackage('tightenco/ziggy');
    }

    private function detectLivewire(): bool
    {
        return $this->hasComposerPackage('livewire/livewire');
    }

    private function detectViteVue(): bool
    {
        if ($this->hasInertia()) {
            return false; // Inertia handles Vue/React detection
        }

        return $this->hasNpmPackage('vite')
            && ($this->hasNpmPackage('vue') || $this->hasNpmPackage('@vitejs/plugin-vue'));
    }

    private function detectViteReact(): bool
    {
        if ($this->hasInertia()) {
            return false;
        }

        return $this->hasNpmPackage('vite')
            && ($this->hasNpmPackage('react') || $this->hasNpmPackage('@vitejs/plugin-react') || $this->hasNpmPackage('@vitejs/plugin-react-swc'));
    }

    private function hasComposerPackage(string $name): bool
    {
        $path = $this->basePath.'/composer.json';

        if (! is_file($path)) {
            return false;
        }

        $contents = file_get_contents($path);

        if ($contents === false) {
            return false;
        }

        try {
            $json = json_decode($contents, true, 512, JSON_THROW_ON_ERROR);
            $require = $json['require'] ?? [];
            $requireDev = $json['require-dev'] ?? [];

            return isset($require[$name]) || isset($requireDev[$name]);
        } catch (JsonException) {
            return false;
        }
    }

    private function hasNpmPackage(string $name): bool
    {
        $path = $this->basePath.'/package.json';

        if (! is_file($path)) {
            return false;
        }

        $contents = file_get_contents($path);

        if ($contents === false) {
            return false;
        }

        try {
            $json = json_decode($contents, true, 512, JSON_THROW_ON_ERROR);
            $deps = $json['dependencies'] ?? [];
            $devDeps = $json['devDependencies'] ?? [];

            return isset($deps[$name]) || isset($devDeps[$name]);
        } catch (JsonException) {
            return false;
        }
    }
}
