<?php

declare(strict_types=1);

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

        public function make(string $key, Severity $severity): Finding
        {
            return $this->finding('message', $key, $severity);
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
