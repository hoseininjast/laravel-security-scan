<?php

namespace App\Providers;

use Illuminate\Support\Facades\Gate;
use Illuminate\Support\ServiceProvider;
use Inertia\Inertia;

class AppServiceProvider extends ServiceProvider
{
    public function boot(): void
    {
        Gate::define('viewPulse', function ($user) {
            return $user !== null && $user->isAdmin();
        });

        // Safe: Only sharing specific, non-sensitive data
        Inertia::share([
            'flash' => fn () => session()->all(),
            'auth' => fn () => [
                'user' => auth()->user() ? [
                    'name' => auth()->user()->name,
                    'email' => auth()->user()->email,
                ] : null,
            ],
        ]);

        // Safe: The application name is public information; stock starter kits share it too
        Inertia::share('appName', config('app.name'));
    }
}