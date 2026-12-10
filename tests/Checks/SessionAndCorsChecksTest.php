<?php

declare(strict_types=1);

use Hoseininjast\SecurityScan\Checks\CorsCheck;
use Hoseininjast\SecurityScan\Checks\SessionCookieCheck;
use Hoseininjast\SecurityScan\Checks\SessionDriverCheck;
use Hoseininjast\SecurityScan\Severity;

describe('LSS020 session cookie flags', function () {
    it('flags insecure flags', function () {
        config(['session.secure' => null, 'session.http_only' => false, 'session.same_site' => 'none']);

        $findings = $this->runCheck(new SessionCookieCheck, $this->fixtureContext('secure'));

        expect(findingKeys($findings))->toBe(['secure', 'http_only', 'same_site:none'])
            ->and($findings[2]->severity)->toBe(Severity::Medium);
    });

    it('flags a missing same_site at low severity', function () {
        config(['session.secure' => true, 'session.http_only' => true, 'session.same_site' => null]);

        $findings = $this->runCheck(new SessionCookieCheck, $this->fixtureContext('secure'));

        expect(findingKeys($findings))->toBe(['same_site:null'])
            ->and($findings[0]->severity)->toBe(Severity::Low);
    });

    it('accepts secure settings', function () {
        config(['session.secure' => true, 'session.http_only' => true, 'session.same_site' => 'lax']);

        expect($this->runCheck(new SessionCookieCheck, $this->fixtureContext('secure')))->toBeEmpty();
    });
});

describe('LSS021 session driver', function () {
    it('flags the cookie and array drivers', function (string $driver) {
        config(['session.driver' => $driver]);

        expect(findingKeys($this->runCheck(new SessionDriverCheck, $this->fixtureContext('secure'))))->toBe([$driver]);
    })->with(['cookie', 'array']);

    it('accepts server-side drivers', function (string $driver) {
        config(['session.driver' => $driver]);

        expect($this->runCheck(new SessionDriverCheck, $this->fixtureContext('secure')))->toBeEmpty();
    })->with(['database', 'redis', 'file']);
});

describe('LSS030 CORS', function () {
    it('flags a wildcard origin with credentials', function () {
        config(['cors.allowed_origins' => ['*'], 'cors.supports_credentials' => true, 'cors.paths' => ['api/*']]);

        expect(findingKeys($this->runCheck(new CorsCheck, $this->fixtureContext('secure'))))->toBe(['wildcard-origin']);
    });

    it('flags a pattern that matches any origin with credentials', function () {
        config(['cors.allowed_origins' => [], 'cors.allowed_origins_patterns' => ['/.*/'], 'cors.supports_credentials' => true]);

        expect(findingKeys($this->runCheck(new CorsCheck, $this->fixtureContext('secure'))))->toBe(['wildcard-pattern:/.*/']);
    });

    it('accepts a wildcard without credentials, or credentials with explicit origins', function (array $config) {
        config($config);

        expect($this->runCheck(new CorsCheck, $this->fixtureContext('secure')))->toBeEmpty();
    })->with([
        'wildcard, no credentials' => [['cors.allowed_origins' => ['*'], 'cors.supports_credentials' => false]],
        'explicit origins' => [['cors.allowed_origins' => ['https://app.example.com'], 'cors.allowed_origins_patterns' => ['#^https://[a-z]+\.example\.com$#'], 'cors.supports_credentials' => true]],
    ]);
});
