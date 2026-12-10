<?php

declare(strict_types=1);

namespace Hoseininjast\SecurityScan;

use Hoseininjast\SecurityScan\Console\SecurityScanCommand;
use Hoseininjast\SecurityScan\History\ScanHistory;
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
        if (! $this->app->runningInConsole()) {
            return;
        }

        $this->publishes([
            __DIR__.'/../config/security-scan.php' => config_path('security-scan.php'),
        ], 'security-scan-config');

        $this->commands([SecurityScanCommand::class]);
    }
}
