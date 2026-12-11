<?php

declare(strict_types=1);

use Hoseininjast\SecurityScan\Checks\ViteHotFileCheck;
use Hoseininjast\SecurityScan\FindingKind;
use Hoseininjast\SecurityScan\ScanContext;
use Hoseininjast\SecurityScan\Severity;
use Illuminate\Filesystem\Filesystem;

it('flags public/hot file in production', function () {
    $findings = $this->runCheck(new ViteHotFileCheck, $this->fixtureContext('insecure', ['env' => 'production']));

    expect($findings)->toHaveCount(1)
        ->and(findingKeys($findings))->toBe(['vite-hot-file'])
        ->and($findings[0]->severity)->toBe(Severity::High)
        ->and($findings[0]->kind)->toBe(FindingKind::Review)
        ->and($findings[0]->message)->toContain("Vite's dev server");
});

it('skips in non-production environments', function () {
    $findings = $this->runCheck(new ViteHotFileCheck, $this->fixtureContext('insecure', ['env' => 'local']));

    expect($findings)->toBeEmpty();
});

it('accepts clean public directory in production', function () {
    $findings = $this->runCheck(new ViteHotFileCheck, $this->fixtureContext('secure', ['env' => 'production']));

    expect($findings)->toBeEmpty();
});

it('flags hot file with any content', function () {
    $tmp = sys_get_temp_dir().'/lss-hot-'.bin2hex(random_bytes(4));
    (new Filesystem)->makeDirectory($tmp.'/public', 0755, true);
    file_put_contents($tmp.'/public/hot', 'http://localhost:3000');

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

    $findings = $this->runCheck(new ViteHotFileCheck, $context);

    expect($findings)->toHaveCount(1)
        ->and($findings[0]->key)->toBe('vite-hot-file');

    (new Filesystem)->deleteDirectory($tmp);
});
