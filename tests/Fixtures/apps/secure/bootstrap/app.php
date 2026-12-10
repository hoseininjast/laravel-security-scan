<?php

use Illuminate\Foundation\Application;
use Illuminate\Foundation\Configuration\Middleware;

return Application::configure(basePath: dirname(__DIR__))
    ->withMiddleware(function (Middleware $middleware) {
        $middleware->trustProxies(at: ['10.0.0.0/8']);
        $middleware->preventRequestForgery(except: ['webhooks/stripe']);
    })
    ->create();
