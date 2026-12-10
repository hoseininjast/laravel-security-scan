<?php

namespace App\Providers;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Facades\Gate;
use Illuminate\Support\ServiceProvider;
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
    }
}
