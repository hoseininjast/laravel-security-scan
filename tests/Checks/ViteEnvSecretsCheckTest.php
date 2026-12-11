<?php

declare(strict_types=1);

use Hoseininjast\SecurityScan\Checks\ViteEnvSecretsCheck;
use Hoseininjast\SecurityScan\ScanContext;
use Hoseininjast\SecurityScan\Severity;
use Illuminate\Filesystem\Filesystem;

it('flags VITE_ and MIX_ variables with secret-like names', function () {
    $findings = $this->runCheck(new ViteEnvSecretsCheck, $this->fixtureContext('insecure'));

    expect($findings)->toHaveCount(5)
        ->and(findingKeys($findings))->toEqualCanonicalizing([
            '.env:VITE_API_KEY',
            '.env:VITE_STRIPE_SECRET',
            '.env:VITE_AWS_SECRET',
            '.env:MIX_PUSHER_APP_SECRET',
            '.env:VITE_GITHUB_TOKEN',
        ]);

    foreach ($findings as $finding) {
        expect($finding->severity)->toBe(Severity::High);
    }
});

it('reports variable names only, never values', function () {
    $findings = $this->runCheck(new ViteEnvSecretsCheck, $this->fixtureContext('insecure'));

    foreach ($findings as $finding) {
        expect($finding->message)->not->toContain('sk_live_')
            ->and($finding->message)->not->toContain('sk_test_')
            ->and($finding->message)->not->toContain('AKIAIOSFODNN7EXAMPLE')
            ->and($finding->message)->not->toContain('supersecret')
            ->and($finding->message)->not->toContain('ghp_');
    }
});

it('accepts VITE_ and MIX_ variables without secret-like names', function () {
    $tmp = sys_get_temp_dir().'/lss-vite-'.bin2hex(random_bytes(4));
    (new Filesystem)->makeDirectory($tmp, 0755, true);
    file_put_contents($tmp.'/.env', "VITE_APP_TITLE=My App\nMIX_API_URL=https://api.example.com\nVITE_DEBUG=true\n");

    $context = $this->fixtureContext('secure', ['base' => $tmp]);
    $context = new ScanContext(
        basePath: $tmp,
        publicPath: $tmp.'/public',
        environment: 'production',
        config: $context->config,
        router: $context->router,
        productionEnvironments: ['production'],
        codePaths: [],
        modelPaths: [],
        frontendPaths: [$tmp.'/resources/js', $tmp.'/resources/views'],
        excludePaths: [],
        parser: $context->parser,
        classes: $context->classes,
        stackDetector: $context->stackDetector,
    );

    expect($this->runCheck(new ViteEnvSecretsCheck, $context))->toBeEmpty();

    (new Filesystem)->deleteDirectory($tmp);
});

it('accepts public-by-design front-end variables', function () {
    $tmp = sys_get_temp_dir().'/lss-vite-'.bin2hex(random_bytes(4));
    (new Filesystem)->makeDirectory($tmp, 0755, true);
    file_put_contents($tmp.'/.env', implode("\n", [
        'VITE_PUSHER_APP_KEY="${PUSHER_APP_KEY}"',
        'VITE_PUSHER_APP_CLUSTER="${PUSHER_APP_CLUSTER}"',
        'VITE_STRIPE_PUBLISHABLE_KEY=pk_live_example',
        'MIX_PUSHER_APP_SECRET=real-secret',
        '',
    ]));

    $context = $this->fixtureContext('secure', ['base' => $tmp]);
    $context = new ScanContext(
        basePath: $tmp,
        publicPath: $tmp.'/public',
        environment: 'production',
        config: $context->config,
        router: $context->router,
        productionEnvironments: ['production'],
        codePaths: [],
        modelPaths: [],
        frontendPaths: [$tmp.'/resources/js', $tmp.'/resources/views'],
        excludePaths: [],
        parser: $context->parser,
        classes: $context->classes,
        stackDetector: $context->stackDetector,
    );

    expect(findingKeys($this->runCheck(new ViteEnvSecretsCheck, $context)))
        ->toBe(['.env:MIX_PUSHER_APP_SECRET']);

    (new Filesystem)->deleteDirectory($tmp);
});

it('ignores non-VITE_/MIX_ variables', function () {
    $tmp = sys_get_temp_dir().'/lss-vite-'.bin2hex(random_bytes(4));
    (new Filesystem)->makeDirectory($tmp, 0755, true);
    file_put_contents($tmp.'/.env', "APP_KEY=base64:secret\nDB_PASSWORD=secret\nSTRIPE_SECRET=sk_live_xyz\n");

    $context = $this->fixtureContext('secure', ['base' => $tmp]);
    $context = new ScanContext(
        basePath: $tmp,
        publicPath: $tmp.'/public',
        environment: 'production',
        config: $context->config,
        router: $context->router,
        productionEnvironments: ['production'],
        codePaths: [],
        modelPaths: [],
        frontendPaths: [$tmp.'/resources/js', $tmp.'/resources/views'],
        excludePaths: [],
        parser: $context->parser,
        classes: $context->classes,
        stackDetector: $context->stackDetector,
    );

    expect($this->runCheck(new ViteEnvSecretsCheck, $context))->toBeEmpty();

    (new Filesystem)->deleteDirectory($tmp);
});
