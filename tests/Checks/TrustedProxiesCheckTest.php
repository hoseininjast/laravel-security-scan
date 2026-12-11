<?php

declare(strict_types=1);

use Hoseininjast\SecurityScan\Checks\TrustedProxiesCheck;
use Hoseininjast\SecurityScan\ScanContext;
use Illuminate\Http\Middleware\TrustProxies;

it('flags trustProxies(at: "*") in bootstrap/app.php', function () {
    $findings = $this->runCheck(new TrustedProxiesCheck, $this->fixtureContext('insecure'));

    expect($findings)->toHaveCount(1)
        ->and($findings[0]->file)->toBe('bootstrap/app.php');
});

it('accepts an explicit list of proxies', function () {
    expect($this->runCheck(new TrustedProxiesCheck, $this->fixtureContext('secure')))->toBeEmpty();
});

it('flags the Laravel 10 TrustProxies middleware with $proxies = "*"', function () {
    $context = $this->fixtureContext('insecure');
    $withoutBootstrap = new ScanContext(
        basePath: $context->basePath.'/app',
        publicPath: $context->publicPath,
        environment: 'production',
        config: $context->config,
        router: $context->router,
        productionEnvironments: ['production'],
        codePaths: [],
        modelPaths: [],
        frontendPaths: [],
        excludePaths: [],
        parser: $context->parser,
        classes: $context->classes,
        stackDetector: $context->stackDetector,
    );

    $findings = $this->runCheck(new TrustedProxiesCheck, $withoutBootstrap);

    expect($findings)->toHaveCount(1)
        ->and($findings[0]->message)->toContain('App\\Http\\Middleware\\TrustProxies');
});

it('reads the runtime TrustProxies configuration', function () {
    if (! property_exists(TrustProxies::class, 'alwaysTrustProxies')) {
        $this->markTestSkipped('TrustProxies::at() is not available in this Laravel version.');
    }

    TrustProxies::at('*');

    expect($this->runCheck(new TrustedProxiesCheck, $this->fixtureContext('secure')))->toHaveCount(1);
});
