<?php

declare(strict_types=1);

use Hoseininjast\SecurityScan\Checks\PublicSensitiveFilesCheck;
use Hoseininjast\SecurityScan\ScanContext;
use Hoseininjast\SecurityScan\Severity;
use Illuminate\Filesystem\Filesystem;

beforeEach(function () {
    $this->tmp = sys_get_temp_dir().'/lss-public-'.bin2hex(random_bytes(4));
    (new Filesystem)->makeDirectory($this->tmp.'/public', 0755, true);
    (new Filesystem)->makeDirectory($this->tmp.'/storage/app/public', 0755, true);
});

afterEach(function () {
    (new Filesystem)->deleteDirectory($this->tmp);
});

it('flags sensitive files in the insecure fixture', function () {
    $findings = $this->runCheck(new PublicSensitiveFilesCheck, $this->fixtureContext('insecure'));
    $bySeverity = [];
    foreach ($findings as $f) {
        $bySeverity[$f->key] = $f->severity;
    }

    expect($bySeverity)->toMatchArray([
        'file:public/.env' => Severity::High,
        'file:public/backup.sql' => Severity::High,
        'file:public/info.php' => Severity::High,
        'file:public/assets/laravel.log' => Severity::Medium,
        'file:public/composer.json' => Severity::Low,
    ])->and($bySeverity)->not->toHaveKey('file:public/index.php');
});

it('reports nothing for a clean public directory', function () {
    expect($this->runCheck(new PublicSensitiveFilesCheck, $this->fixtureContext('secure')))->toBeEmpty();
});

it('flags a .git directory inside public', function () {
    mkdir($this->tmp.'/public/.git');
    file_put_contents($this->tmp.'/public/.git/HEAD', 'ref: refs/heads/main');

    $context = $this->fixtureContext('secure', ['public' => $this->tmp.'/public']);
    $context = new ScanContext(
        basePath: $this->tmp,
        publicPath: $this->tmp.'/public',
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

    expect(findingKeys($this->runCheck(new PublicSensitiveFilesCheck, $context)))->toContain('dir:public/.git');
});

it('flags a storage link that exposes all of storage, but not the standard link', function (string $target, bool $expected) {
    symlink($this->tmp.'/'.$target, $this->tmp.'/public/storage');

    $base = $this->fixtureContext('secure');
    $context = new ScanContext(
        basePath: $this->tmp,
        publicPath: $this->tmp.'/public',
        environment: 'production',
        config: $base->config,
        router: $base->router,
        productionEnvironments: ['production'],
        codePaths: [],
        modelPaths: [],
        frontendPaths: [],
        excludePaths: [],
        parser: $base->parser,
        classes: $base->classes,
        stackDetector: $base->stackDetector,
    );

    $keys = findingKeys($this->runCheck(new PublicSensitiveFilesCheck, $context));

    expect(in_array('storage-link', $keys, true))->toBe($expected);
})->with([
    'storage root' => ['storage', true],
    'storage/app' => ['storage/app', true],
    'storage/app/public' => ['storage/app/public', false],
])->skipOnWindows();
