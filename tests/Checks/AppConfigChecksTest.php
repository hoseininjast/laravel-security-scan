<?php

declare(strict_types=1);

use Hoseininjast\SecurityScan\Checks\AppDebugCheck;
use Hoseininjast\SecurityScan\Checks\AppEnvCheck;
use Hoseininjast\SecurityScan\Checks\AppKeyCheck;
use Hoseininjast\SecurityScan\FindingKind;
use Hoseininjast\SecurityScan\Severity;

describe('LSS001 APP_DEBUG', function () {
    it('flags debug mode in production', function () {
        config(['app.debug' => true]);

        $findings = $this->runCheck(new AppDebugCheck, $this->fixtureContext('secure'));

        expect($findings)->toHaveCount(1)
            ->and($findings[0]->severity)->toBe(Severity::High);
    });

    it('accepts debug mode off', function () {
        config(['app.debug' => false]);

        expect($this->runCheck(new AppDebugCheck, $this->fixtureContext('secure')))->toBeEmpty();
    });

    it('is a production-only check', function () {
        expect((new AppDebugCheck)->productionOnly())->toBeTrue();
    });
});

describe('LSS002 APP_KEY', function () {
    it('flags a missing key', function () {
        config(['app.key' => '']);

        expect(findingKeys($this->runCheck(new AppKeyCheck, $this->fixtureContext('secure'))))->toBe(['missing']);
    });

    it('flags a key of the wrong length for the cipher', function () {
        config(['app.key' => 'base64:'.base64_encode(random_bytes(16)), 'app.cipher' => 'AES-256-CBC']);

        expect(findingKeys($this->runCheck(new AppKeyCheck, $this->fixtureContext('secure'))))->toBe(['length']);
    });

    it('flags invalid base64', function () {
        config(['app.key' => 'base64:!!!not-base64!!!']);

        expect(findingKeys($this->runCheck(new AppKeyCheck, $this->fixtureContext('secure'))))->toBe(['invalid-base64']);
    });

    it('flags a low-entropy key of the right length', function (string $key) {
        config(['app.key' => $key, 'app.cipher' => 'AES-256-CBC']);

        expect(findingKeys($this->runCheck(new AppKeyCheck, $this->fixtureContext('secure'))))->toBe(['weak']);
    })->with([
        'repeated' => 'base64:'.base64_encode(str_repeat('a', 32)),
        'placeholder' => 'base64:'.base64_encode('SomeRandomStringSomeRandomString'),
    ]);

    it('accepts a random key and never prints it', function () {
        $key = 'base64:'.base64_encode(random_bytes(32));
        config(['app.key' => $key]);

        expect($this->runCheck(new AppKeyCheck, $this->fixtureContext('secure')))->toBeEmpty();

        config(['app.key' => 'base64:'.base64_encode(str_repeat('a', 32))]);
        $finding = $this->runCheck(new AppKeyCheck, $this->fixtureContext('secure'))[0];
        expect($finding->message)->not->toContain(base64_encode(str_repeat('a', 32)));
    });
});

describe('LSS003 APP_ENV', function () {
    it('flags a local environment with a public https URL', function () {
        config(['app.url' => 'https://shop.example.com']);

        $findings = $this->runCheck(new AppEnvCheck, $this->fixtureContext('secure', ['env' => 'local']));

        expect($findings)->toHaveCount(1)
            ->and($findings[0]->kind)->toBe(FindingKind::Review);
    });

    it('flags a misspelled environment name', function () {
        $findings = $this->runCheck(new AppEnvCheck, $this->fixtureContext('secure', ['env' => 'prodution']));

        expect(findingKeys($findings))->toBe(['unknown:prodution']);
    });

    it('accepts local development URLs and normal environments', function (string $env, string $url) {
        config(['app.url' => $url]);

        expect($this->runCheck(new AppEnvCheck, $this->fixtureContext('secure', ['env' => $env])))->toBeEmpty();
    })->with([
        ['local', 'http://localhost'],
        ['local', 'https://myapp.test'],
        ['local', 'https://127.0.0.1:8000'],
        ['production', 'https://shop.example.com'],
        ['staging', 'https://staging.example.com'],
    ]);
});
