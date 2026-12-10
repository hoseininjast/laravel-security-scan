<?php

declare(strict_types=1);

namespace Hoseininjast\SecurityScan;

use Hoseininjast\SecurityScan\Console\SecurityScanCommand;
use Hoseininjast\SecurityScan\History\ScanHistory;
use Hoseininjast\SecurityScan\Http\Middleware\Authorize;
use Hoseininjast\SecurityScan\Http\Middleware\SetLocale;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\ServiceProvider;

final class SecurityScanServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        $this->mergeConfigFrom(__DIR__.'/../config/security-scan.php', 'security-scan');

        $this->app->bind(Scanner::class, function ($app): Scanner {
            $disabled = array_map('strval', (array) $app['config']->get('security-scan.disabled', []));
            $classes = [...CheckRegistry::builtIn(), ...(array) $app['config']->get('security-scan.checks', [])];

            $checks = [];
            foreach (array_unique($classes) as $class) {
                $check = $app->make($class);

                if ($check instanceof Contracts\Check && ! in_array($check->id(), $disabled, true)) {
                    $checks[] = $check;
                }
            }

            return new Scanner($checks);
        });

        $this->app->singleton(ScanHistory::class, function ($app): ScanHistory {
            $path = $app['config']->get('security-scan.history.path');

            return new ScanHistory(
                is_string($path) && $path !== '' ? rtrim($path, '/\\') : $app->storagePath('app/security-scan'),
                (int) $app['config']->get('security-scan.history.keep', 50),
            );
        });
    }

    public function boot(): void
    {
        $this->loadViewsFrom(__DIR__.'/../resources/views', 'security-scan');
        $this->loadTranslationsFrom(__DIR__.'/../resources/lang', 'security-scan');

        $this->registerDashboard();

        if (! $this->app->runningInConsole()) {
            return;
        }

        $this->publishes([
            __DIR__.'/../config/security-scan.php' => config_path('security-scan.php'),
        ], 'security-scan-config');

        $this->publishes([
            __DIR__.'/../resources/views' => resource_path('views/vendor/security-scan'),
        ], 'security-scan-views');

        $this->publishes([
            __DIR__.'/../resources/lang' => $this->app->langPath('vendor/security-scan'),
        ], 'security-scan-lang');

        $this->commands([SecurityScanCommand::class]);
    }

    /**
     * Routes exist only when SECURITY_SCAN_DASHBOARD is on. With cached routes, the cache already
     * holds them (or not): run route:cache again after changing the setting.
     */
    private function registerDashboard(): void
    {
        $config = $this->app->make('config');

        if (! $config->get('security-scan.dashboard.enabled', false) || $this->app->routesAreCached()) {
            return;
        }

        Route::group([
            'domain' => $config->get('security-scan.dashboard.domain'),
            'prefix' => trim((string) $config->get('security-scan.dashboard.path', 'security-scan'), '/'),
            'middleware' => [...(array) $config->get('security-scan.dashboard.middleware', ['web']), Authorize::class, SetLocale::class],
            'as' => 'security-scan.',
        ], function (): void {
            $this->loadRoutesFrom(__DIR__.'/../routes/dashboard.php');
        });
    }
}
