<?php

declare(strict_types=1);

use Hoseininjast\SecurityScan\Checks\SourceMapsCheck;
use Hoseininjast\SecurityScan\FindingKind;
use Hoseininjast\SecurityScan\ScanContext;
use Hoseininjast\SecurityScan\Severity;
use Illuminate\Filesystem\Filesystem;

it('flags .map files in public/build in production', function () {
    $findings = $this->runCheck(new SourceMapsCheck, $this->fixtureContext('insecure', ['env' => 'production']));

    expect($findings)->toHaveCount(2)
        ->and(findingKeys($findings))->toEqualCanonicalizing([
            'sourcemap:public/build/app.js.map',
            'sourcemap:public/build/app.css.map',
        ]);

    foreach ($findings as $finding) {
        expect($finding->severity)->toBe(Severity::Medium)
            ->and($finding->kind)->toBe(FindingKind::Review);
    }
});

it('flags .map files in public/js and public/css in production', function () {
    $tmp = sys_get_temp_dir().'/lss-sourcemaps-'.bin2hex(random_bytes(4));
    (new Filesystem)->makeDirectory($tmp.'/public/js', 0755, true);
    (new Filesystem)->makeDirectory($tmp.'/public/css', 0755, true);
    file_put_contents($tmp.'/public/js/app.js.map', '{"version":3,"sources":[]}');
    file_put_contents($tmp.'/public/css/app.css.map', '{"version":3,"sources":[]}');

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
        frontendPaths: [],
        excludePaths: [],
        parser: $context->parser,
        classes: $context->classes,
        stackDetector: $context->stackDetector,
    );

    $findings = $this->runCheck(new SourceMapsCheck, $context);

    expect($findings)->toHaveCount(2)
        ->and(findingKeys($findings))->toEqualCanonicalizing([
            'sourcemap:public/js/app.js.map',
            'sourcemap:public/css/app.css.map',
        ]);

    (new Filesystem)->deleteDirectory($tmp);
});

it('skips in non-production environments', function () {
    $findings = $this->runCheck(new SourceMapsCheck, $this->fixtureContext('insecure', ['env' => 'local']));

    expect($findings)->toBeEmpty();
});

it('accepts clean public directory in production', function () {
    $findings = $this->runCheck(new SourceMapsCheck, $this->fixtureContext('secure', ['env' => 'production']));

    expect($findings)->toBeEmpty();
});

it('flags only .map files, not other files', function () {
    $tmp = sys_get_temp_dir().'/lss-sourcemaps-'.bin2hex(random_bytes(4));
    (new Filesystem)->makeDirectory($tmp.'/public/build', 0755, true);
    file_put_contents($tmp.'/public/build/app.js', 'console.log("app");');
    file_put_contents($tmp.'/public/build/app.css', '.app {}');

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
        frontendPaths: [],
        excludePaths: [],
        parser: $context->parser,
        classes: $context->classes,
        stackDetector: $context->stackDetector,
    );

    expect($this->runCheck(new SourceMapsCheck, $context))->toBeEmpty();

    (new Filesystem)->deleteDirectory($tmp);
});
