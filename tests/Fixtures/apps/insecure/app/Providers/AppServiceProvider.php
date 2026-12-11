<?php

namespace App\Providers;

use App\Models\Post;
use App\Models\User;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Facades\Gate;
use Illuminate\Support\ServiceProvider;
use Inertia\Inertia;
use Opcodes\LogViewer\Facades\LogViewer;

class AppServiceProvider extends ServiceProvider
{
    public function boot(): void
    {
        Model::unguard();

        Gate::define('viewPulse', function ($user) {
            return $user !== null;
        });

        LogViewer::auth(fn ($request) => true);

        \Illuminate\Foundation\Http\Middleware\PreventRequestForgery::except(['admin/import']);

        // Vulnerable: Sharing entire model/collection with Inertia
        Inertia::share([
            'posts' => Post::all(),
            'users' => User::all(),
            'currentUser' => fn () => auth()->user(),
        ]);

        // Vulnerable: Sharing config directly
        Inertia::share('appConfig', config('app'));

        // Vulnerable: Sharing env directly
        Inertia::share('envVars', [
            'APP_KEY' => env('APP_KEY'),
            'STRIPE_SECRET' => env('STRIPE_SECRET'),
        ]);

        // Safe: Sharing only specific data
        Inertia::share('flash', fn () => session()->all());
    }
}