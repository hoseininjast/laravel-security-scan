<?php

declare(strict_types=1);

use Hoseininjast\SecurityScan\Checks\ComposerAuditCheck;
use Hoseininjast\SecurityScan\Checks\PasswordHashingCheck;
use Hoseininjast\SecurityScan\Severity;
use Hoseininjast\SecurityScan\Support\ComposerAuditRunner;

describe('LSS100 password hashing', function () {
    it('flags low bcrypt rounds', function () {
        config(['hashing.driver' => 'bcrypt', 'hashing.bcrypt.rounds' => 4]);

        expect(findingKeys($this->runCheck(new PasswordHashingCheck, $this->fixtureContext('secure'))))->toBe(['bcrypt-rounds']);
    });

    it('flags weak argon settings and the argon2i variant', function () {
        config(['hashing.driver' => 'argon', 'hashing.argon.memory' => 1024, 'hashing.argon.time' => 1]);

        expect(findingKeys($this->runCheck(new PasswordHashingCheck, $this->fixtureContext('secure'))))
            ->toBe(['argon-memory', 'argon-time', 'argon2i']);
    });

    it('accepts Laravel defaults', function (array $config) {
        config($config);

        expect($this->runCheck(new PasswordHashingCheck, $this->fixtureContext('secure')))->toBeEmpty();
    })->with([
        'bcrypt 12' => [['hashing.driver' => 'bcrypt', 'hashing.bcrypt.rounds' => 12]],
        'argon2id defaults' => [['hashing.driver' => 'argon2id', 'hashing.argon.memory' => 65536, 'hashing.argon.time' => 4]],
    ]);
});

describe('LSS110 composer audit', function () {
    $fake = fn (?array $report) => new class($report) implements ComposerAuditRunner
    {
        public function __construct(private ?array $report) {}

        public function run(string $basePath): ?array
        {
            return $this->report;
        }
    };

    it('reports advisories with mapped severity and abandoned packages', function () use ($fake) {
        $report = [
            'advisories' => [
                'acme/http' => [[
                    'advisoryId' => 'PKSA-abcd', 'packageName' => 'acme/http', 'affectedVersions' => '<1.2.3',
                    'title' => 'Header injection', 'cve' => 'CVE-2026-0001', 'link' => 'https://example.com/a', 'severity' => 'critical',
                ]],
                'acme/log' => [[
                    'advisoryId' => 'PKSA-efgh', 'packageName' => 'acme/log', 'affectedVersions' => '<2.0',
                    'title' => 'Log forging', 'cve' => null, 'link' => '', 'severity' => null,
                ]],
            ],
            'abandoned' => ['acme/old' => 'acme/new'],
        ];

        $findings = $this->runCheck(new ComposerAuditCheck, $this->fixtureContext('secure', ['audit' => $fake($report)]));

        expect(findingKeys($findings))->toBe(['advisory:acme/http:CVE-2026-0001', 'advisory:acme/log:PKSA-efgh', 'abandoned:acme/old'])
            ->and($findings[0]->severity)->toBe(Severity::High)
            ->and($findings[1]->severity)->toBe(Severity::Medium)
            ->and($findings[2]->severity)->toBe(Severity::Low);
    });

    it('reports nothing for a clean audit or when composer is unavailable', function () use ($fake) {
        expect($this->runCheck(new ComposerAuditCheck, $this->fixtureContext('secure', ['audit' => $fake(['advisories' => [], 'abandoned' => []])])))->toBeEmpty()
            ->and($this->runCheck(new ComposerAuditCheck, $this->fixtureContext('secure', ['audit' => $fake(null)])))->toBeEmpty()
            ->and($this->runCheck(new ComposerAuditCheck, $this->fixtureContext('secure')))->toBeEmpty();
    });
});
