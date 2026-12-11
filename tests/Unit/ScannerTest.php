<?php

declare(strict_types=1);

use Hoseininjast\SecurityScan\Baseline;
use Hoseininjast\SecurityScan\CheckRegistry;
use Hoseininjast\SecurityScan\Checks\AbstractCheck;
use Hoseininjast\SecurityScan\Contracts\Check;
use Hoseininjast\SecurityScan\Finding;
use Hoseininjast\SecurityScan\ScanContext;
use Hoseininjast\SecurityScan\Scanner;
use Hoseininjast\SecurityScan\Severity;

function fakeCheck(string $id, callable $run, bool $productionOnly = false): Check
{
    return new class($id, $run, $productionOnly) extends AbstractCheck
    {
        public function __construct(private string $checkId, private $runner, private bool $prodOnly) {}

        public function id(): string
        {
            return $this->checkId;
        }

        public function title(): string
        {
            return 'Fake';
        }

        public function severity(): Severity
        {
            return Severity::Medium;
        }

        public function description(): string
        {
            return 'Fake check.';
        }

        public function remediation(): string
        {
            return 'Nothing.';
        }

        public function docsUrl(): string
        {
            return 'https://example.com';
        }

        public function falsePositives(): array
        {
            return [];
        }

        public function productionOnly(): bool
        {
            return $this->prodOnly;
        }

        public function run(ScanContext $context): iterable
        {
            return ($this->runner)($this);
        }

        public function make(string $key, Severity $severity, ?string $file = null, ?int $line = null): Finding
        {
            return $this->finding('message', $key, $severity, $file, $line);
        }
    };
}

it('records a failing check as an error and keeps scanning', function () {
    $scanner = new Scanner([
        fakeCheck('X1', fn () => throw new RuntimeException('boom')),
        fakeCheck('X2', fn ($c) => [$c->make('a', Severity::High)]),
    ]);

    $result = $scanner->scan($this->fixtureContext('secure'));

    expect($result->errors)->toBe(['X1' => 'boom'])
        ->and($result->findings)->toHaveCount(1);
});

it('skips production-only checks outside production', function () {
    $scanner = new Scanner([fakeCheck('X1', fn ($c) => [$c->make('a', Severity::High)], productionOnly: true)]);

    $result = $scanner->scan($this->fixtureContext('secure', ['env' => 'local']));

    expect($result->findings)->toBeEmpty()
        ->and($result->skipped)->toHaveCount(1);
});

it('sorts by severity and de-duplicates identical findings', function () {
    $scanner = new Scanner([fakeCheck('X1', fn ($c) => [
        $c->make('low', Severity::Low),
        $c->make('high', Severity::High),
        $c->make('high', Severity::High),
    ])]);

    $result = $scanner->scan($this->fixtureContext('secure'));

    expect(array_map(fn ($f) => $f->key, $result->findings))->toBe(['high', 'low']);
});

it('gives every built-in check a unique ID, docs link and false-positive notes', function () {
    $ids = [];

    foreach (CheckRegistry::builtIn() as $class) {
        $check = new $class;
        $ids[] = $check->id();

        expect($check->id())->toMatch('/^LSS\d{3}$/')
            ->and($check->title())->not->toBeEmpty()
            ->and($check->description())->not->toBeEmpty()
            ->and($check->remediation())->not->toBeEmpty()
            ->and($check->docsUrl())->toStartWith('https://')
            ->and($check->falsePositives())->not->toBeEmpty();
    }

    expect($ids)->toBe(array_unique($ids));
});

it('keeps docs/checks.md in sync with the check classes', function () {
    require_once __DIR__.'/../../tools/generate-check-docs.php';

    expect(file_get_contents(__DIR__.'/../../docs/checks.md'))->toBe(renderCheckDocs());
});

it('honours security-scan-ignore comments that give a reason', function () {
    $base = sys_get_temp_dir().'/lss-suppress-'.bin2hex(random_bytes(4));
    mkdir($base.'/app', 0755, true);
    file_put_contents($base.'/app/Repo.php', implode("\n", [
        '<?php',
        '// security-scan-ignore LSS901, LSS902: column comes from an allow-list',
        '$a = 1;',
        '$b = 2; // security-scan-ignore LSS901: same line works too',
        '// security-scan-ignore LSS901',
        '$c = 3;',
    ]));

    $context = $this->fixtureContext('secure');
    $context = new ScanContext(
        basePath: $base,
        publicPath: $base.'/public',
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

    $result = (new Scanner([
        fakeCheck('LSS901', fn ($c) => [
            $c->make('line3', Severity::High, 'app/Repo.php', 3),
            $c->make('line4', Severity::High, 'app/Repo.php', 4),
            $c->make('no-reason', Severity::High, 'app/Repo.php', 6),
            $c->make('outside', Severity::High, '../../etc/passwd', 1),
        ]),
        fakeCheck('LSS903', fn ($c) => [$c->make('other-id', Severity::High, 'app/Repo.php', 3)]),
    ]))->scan($context);

    expect(array_map(fn ($f) => $f->key, $result->findings))->toEqualCanonicalizing(['no-reason', 'outside', 'other-id'])
        ->and($result->suppressed)->toBe(2);

    unlink($base.'/app/Repo.php');
    rmdir($base.'/app');
    rmdir($base);
});

it('reports baseline entries that no longer match, only for checks that ran', function () {
    $file = sys_get_temp_dir().'/lss-stale-'.bin2hex(random_bytes(4)).'.json';
    $live = fakeCheck('LSS901', fn ($c) => [$c->make('still-here', Severity::High)]);
    $kept = $live->make('still-here', Severity::High)->fingerprint();

    file_put_contents($file, json_encode(['version' => 1, 'findings' => [
        ['id' => 'LSS901', 'fingerprint' => $kept, 'file' => null],
        ['id' => 'LSS901', 'fingerprint' => 'aaaaaaaaaaaaaaaa', 'file' => 'app/Gone.php'],
        ['id' => 'LSS902', 'fingerprint' => 'bbbbbbbbbbbbbbbb', 'file' => null],
    ]]));

    $result = (new Scanner([$live, fakeCheck('LSS902', fn () => [], productionOnly: true)]))
        ->scan($this->fixtureContext('secure', ['env' => 'local']), baseline: Baseline::fromFile($file));

    expect($result->findings)->toBeEmpty()
        ->and($result->baselined)->toBe(1)
        ->and(array_column($result->staleBaseline, 'fingerprint'))->toBe(['aaaaaaaaaaaaaaaa']);

    unlink($file);
});

it('filters checks with only and skip, and rejects unknown IDs', function () {
    $scanner = new Scanner([fakeCheck('LSS901', fn () => []), fakeCheck('LSS902', fn () => []), fakeCheck('LSS903', fn () => [])]);
    $ids = fn (Scanner $s) => array_map(fn ($c) => $c->id(), $s->checks());

    expect($ids($scanner->filtered(['LSS901', 'LSS902'], ['LSS902'])))->toBe(['LSS901'])
        ->and($ids($scanner->filtered([], ['LSS903'])))->toBe(['LSS901', 'LSS902'])
        ->and(fn () => $scanner->filtered(['LSS999'], []))->toThrow(InvalidArgumentException::class, 'LSS999');
});
