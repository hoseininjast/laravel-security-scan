<?php

declare(strict_types=1);

use Hoseininjast\SecurityScan\Formatters\SarifFormatter;
use Hoseininjast\SecurityScan\Scanner;
use Illuminate\Support\Facades\Artisan;

beforeEach(function () {
    // Point the command at the insecure fixture app's code; keep config focused and deterministic.
    $this->app->setBasePath(self::fixturePath('insecure'));
    config([
        'security-scan.code_paths' => ['app', 'routes'],
        'security-scan.model_paths' => ['app'],
        'security-scan.composer_audit.enabled' => false,
        'app.debug' => true,
    ]);
});

function scan(array $options = []): array
{
    $exit = Artisan::call('security:scan', $options);

    return [$exit, Artisan::output()];
}

it('prints a table with findings, fixes and docs links', function () {
    [$exit, $output] = scan();

    expect($exit)->toBe(0)
        ->and($output)->toContain('Laravel Security Scan')
        ->toContain('LSS060')
        ->toContain('Fix:')
        ->toContain('Docs: https://laravel.com/docs/eloquent#mass-assignment')
        ->toContain('production-only checks skipped');
});

it('outputs valid JSON', function () {
    [, $output] = scan(['--format' => 'json']);
    $json = json_decode($output, true);

    expect($json)->toBeArray()
        ->and($json['environment'])->toBe('testing')
        ->and($json['findings'])->not->toBeEmpty()
        ->and($json['findings'][0])->toHaveKeys(['id', 'title', 'severity', 'kind', 'message', 'remediation', 'docs', 'file', 'line', 'fingerprint']);
});

it('outputs SARIF 2.1.0 with rules and locations', function () {
    [, $output] = scan(['--format' => 'sarif']);
    $sarif = json_decode($output, true);

    expect($sarif['version'])->toBe('2.1.0')
        ->and($sarif['$schema'])->toBe(SarifFormatter::SCHEMA)
        ->and($sarif['runs'][0]['tool']['driver']['rules'])->not->toBeEmpty()
        ->and($sarif['runs'][0]['results'][0])->toHaveKeys(['ruleId', 'ruleIndex', 'level', 'message', 'locations', 'partialFingerprints']);

    foreach ($sarif['runs'][0]['results'] as $result) {
        expect($result['locations'][0]['physicalLocation']['artifactLocation']['uri'])->toBeString();
    }
});

it('runs production-only checks when the environment is production', function () {
    $this->app->detectEnvironment(fn () => 'production');

    [, $output] = scan(['--format' => 'json']);
    $ids = array_column(json_decode($output, true)['findings'], 'id');

    expect($ids)->toContain('LSS001');
});

it('exits non-zero in CI mode only for findings at or above the threshold', function () {
    expect(scan(['--ci' => true])[0])->toBe(1);

    // Without the public/ files, CSRF, mass assignment, and VITE secret checks, the insecure fixture
    // has medium findings but no high ones (production-only checks are skipped in the testing environment).
    config(['security-scan.disabled' => ['LSS010', 'LSS031', 'LSS060', 'LSS120']]);

    expect(scan(['--ci' => true, '--severity' => 'medium'])[0])->toBe(1)
        ->and(scan(['--ci' => true, '--severity' => 'high'])[0])->toBe(0)
        ->and(scan(['--severity' => 'low'])[0])->toBe(0);
});

it('filters output by severity', function () {
    [, $output] = scan(['--format' => 'json', '--severity' => 'medium']);
    $severities = array_unique(array_column(json_decode($output, true)['findings'], 'severity'));

    expect($severities)->not->toContain('low');
});

it('ignores findings listed in a baseline', function () {
    [, $baselineJson] = scan(['--generate-baseline' => true]);
    $baseline = json_decode($baselineJson, true);

    expect($baseline['version'])->toBe(1)
        ->and($baseline['findings'])->not->toBeEmpty();

    $file = sys_get_temp_dir().'/lss-baseline-'.bin2hex(random_bytes(4)).'.json';
    file_put_contents($file, $baselineJson);

    [$exit, $output] = scan(['--ci' => true, '--baseline' => $file, '--format' => 'json']);
    $json = json_decode($output, true);

    expect($exit)->toBe(0)
        ->and($json['findings'])->toBeEmpty()
        ->and($json['summary']['baselined'])->toBe(count($baseline['findings']));

    unlink($file);
});

it('rejects invalid options with exit code 2', function (array $options) {
    expect(scan($options)[0])->toBe(2);
})->with([
    'format' => [['--format' => 'xml']],
    'severity' => [['--severity' => 'critical']],
    'missing baseline' => [['--baseline' => '/does/not/exist.json']],
    'unknown check in --only' => [['--only' => 'LSS001,LSS999']],
    'unknown check in --skip' => [['--skip' => 'nope']],
]);

it('runs only the requested checks', function () {
    [, $output] = scan(['--format' => 'json', '--only' => 'lss060, LSS061']);
    $json = json_decode($output, true);

    expect($json['checks_run'])->toBe(['LSS060', 'LSS061'])
        ->and(array_values(array_unique(array_column($json['findings'], 'id'))))->toEqualCanonicalizing(['LSS060', 'LSS061']);

    [, $output] = scan(['--format' => 'json', '--skip' => 'LSS060']);
    expect(json_decode($output, true)['checks_run'])->not->toContain('LSS060');
});

it('outputs Markdown for pull request comments', function () {
    [, $output] = scan(['--format' => 'markdown']);

    expect($output)->toStartWith('## Laravel Security Scan')
        ->toContain('| | ID | Finding | Location |')
        ->toContain(':orange_circle: Medium | LSS060')
        ->toContain('<details><summary>How to fix</summary>');
});

it('never writes to the scanned application', function () {
    $before = fixtureSnapshot(self::fixturePath());

    scan();
    scan(['--format' => 'sarif']);
    scan(['--generate-baseline' => true]);

    expect(fixtureSnapshot(self::fixturePath()))->toBe($before);
});

it('respects disabled checks', function () {
    config(['security-scan.disabled' => ['LSS060', 'LSS061', 'LSS070']]);
    $this->app->forgetInstance(Scanner::class);

    [, $output] = scan(['--format' => 'json']);
    $ids = array_column(json_decode($output, true)['findings'], 'id');

    expect($ids)->not->toContain('LSS060')->not->toContain('LSS061')->not->toContain('LSS070');
});

function fixtureSnapshot(string $dir): array
{
    $snapshot = [];
    $it = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($dir, FilesystemIterator::SKIP_DOTS));
    foreach ($it as $file) {
        $snapshot[$file->getPathname()] = [$file->getMTime(), md5_file($file->getPathname())];
    }
    ksort($snapshot);

    return $snapshot;
}
