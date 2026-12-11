<?php

declare(strict_types=1);

use Hoseininjast\SecurityScan\Checks\RawQueryInterpolationCheck;
use Hoseininjast\SecurityScan\FindingKind;
use Hoseininjast\SecurityScan\ScanContext;
use Illuminate\Filesystem\Filesystem;

it('flags interpolation, concatenation and sprintf in raw SQL as review items', function () {
    $findings = $this->runCheck(new RawQueryInterpolationCheck, $this->fixtureContext('insecure'));

    $methods = array_map(fn ($f) => explode(':', $f->key)[1], $findings);

    expect($methods)->toBe(['whereraw', 'selectraw', 'orderbyraw', 'select', 'raw'])
        ->and(array_values(array_unique(array_map(fn ($f) => $f->kind->value, $findings))))->toBe([FindingKind::Review->value])
        ->and($findings[0]->file)->toBe('app/Repositories/PostRepository.php')
        ->and($findings[0]->line)->toBe(13);
});

it('never calls a finding vulnerable', function () {
    foreach ($this->runCheck(new RawQueryInterpolationCheck, $this->fixtureContext('insecure')) as $finding) {
        expect(strtolower($finding->message.$finding->title))->not->toContain('vulnerab');
    }
});

it('accepts bindings, casts, constants and placeholder lists', function () {
    expect($this->runCheck(new RawQueryInterpolationCheck, $this->fixtureContext('secure')))->toBeEmpty();
});

it('keeps fingerprints stable when lines move', function () {
    $check = new RawQueryInterpolationCheck;
    $before = $this->runCheck($check, $this->fixtureContext('insecure'))[0]->fingerprint();

    $tmp = sys_get_temp_dir().'/lss-raw-'.bin2hex(random_bytes(4));
    mkdir($tmp.'/app/Repositories', 0755, true);
    $code = file_get_contents(self::fixturePath('insecure').'/app/Repositories/PostRepository.php');
    file_put_contents($tmp.'/app/Repositories/PostRepository.php', str_replace('class PostRepository', "// moved\n\nclass PostRepository", $code));

    $base = $this->fixtureContext('insecure');
    $context = new ScanContext(
        basePath: $tmp,
        publicPath: $tmp.'/public',
        environment: 'production',
        config: $base->config,
        router: $base->router,
        productionEnvironments: ['production'],
        codePaths: [$tmp.'/app'],
        modelPaths: [$tmp.'/app'],
        frontendPaths: [],
        excludePaths: [],
        parser: $base->parser,
        classes: $base->classes,
        stackDetector: $base->stackDetector,
    );
    $after = $this->runCheck($check, $context)[0];

    expect($after->line)->toBe(15)
        ->and($after->fingerprint())->toBe($before);

    (new Filesystem)->deleteDirectory($tmp);
});
