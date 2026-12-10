<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Route;
use Hoseininjast\SecurityScan\Checks\AuthRouteThrottleCheck;
use Hoseininjast\SecurityScan\Checks\DebugRoutesCheck;
use Hoseininjast\SecurityScan\FindingKind;
use Hoseininjast\SecurityScan\Severity;

describe('LSS080 auth routes without throttle', function () {
    it('flags login, register and password reset routes without rate limiting', function () {
        $this->loadFixtureRoutes('insecure');

        $findings = $this->runCheck(new AuthRouteThrottleCheck, $this->fixtureContext('insecure'));

        expect(findingKeys($findings))->toBe(['route:login', 'route:register', 'route:password.email'])
            ->and($findings[0]->file)->toBe('app/Http/Controllers/AuthController.php');
    });

    it('accepts throttle middleware and Breeze-style RateLimiter use in a form request', function () {
        $this->loadFixtureRoutes('secure');

        expect($this->runCheck(new AuthRouteThrottleCheck, $this->fixtureContext('secure')))->toBeEmpty();
    });

    it('accepts throttle applied through a middleware group', function () {
        Route::middlewareGroup('auth-limited', ['throttle:5,1']);
        Route::middleware('auth-limited')->post('/api/login', fn () => 'ok');

        expect($this->runCheck(new AuthRouteThrottleCheck, $this->fixtureContext('secure')))->toBeEmpty();
    });

    it('ignores GET login pages', function () {
        Route::get('/login', fn () => 'form')->name('login');

        expect($this->runCheck(new AuthRouteThrottleCheck, $this->fixtureContext('secure')))->toBeEmpty();
    });
});

describe('LSS090 phpinfo and test routes', function () {
    it('flags phpinfo in closures and controllers, and test routes in production', function () {
        $this->loadFixtureRoutes('insecure');

        $findings = $this->runCheck(new DebugRoutesCheck, $this->fixtureContext('insecure'));
        $byKey = [];
        foreach ($findings as $f) {
            $byKey[$f->key] = $f;
        }

        expect(array_keys($byKey))->toEqualCanonicalizing(['phpinfo:phpinfo', 'phpinfo:server-info', 'test-route:test', 'test-route:debug-mail'])
            ->and($byKey['phpinfo:server-info']->severity)->toBe(Severity::High)
            ->and($byKey['phpinfo:server-info']->file)->toBe('app/Http/Controllers/DebugController.php')
            ->and($byKey['test-route:test']->severity)->toBe(Severity::Low)
            ->and($byKey['test-route:test']->kind)->toBe(FindingKind::Review);
    });

    it('only reports test-looking routes in production', function () {
        $this->loadFixtureRoutes('insecure');

        $keys = findingKeys($this->runCheck(new DebugRoutesCheck, $this->fixtureContext('insecure', ['env' => 'local'])));

        expect($keys)->toEqualCanonicalizing(['phpinfo:phpinfo', 'phpinfo:server-info']);
    });

    it('flags Ignition endpoints', function () {
        Route::post('/_ignition/execute-solution', fn () => 'ok');

        expect(findingKeys($this->runCheck(new DebugRoutesCheck, $this->fixtureContext('secure'))))
            ->toBe(['ignition:_ignition/execute-solution']);
    });

    it('does not flag ordinary routes that merely start with "test"', function () {
        $this->loadFixtureRoutes('secure');

        expect($this->runCheck(new DebugRoutesCheck, $this->fixtureContext('secure')))->toBeEmpty();
    });
});
