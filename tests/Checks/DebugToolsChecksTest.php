<?php

declare(strict_types=1);

use Hoseininjast\SecurityScan\Checks\DebugbarCheck;
use Hoseininjast\SecurityScan\Checks\IgnitionCheck;
use Hoseininjast\SecurityScan\Checks\TelescopeCheck;
use Hoseininjast\SecurityScan\FindingKind;
use Hoseininjast\SecurityScan\ScanContext;
use Hoseininjast\SecurityScan\Severity;
use Hoseininjast\SecurityScan\Support\ClassLocator;

const TELESCOPE = 'Laravel\\Telescope\\TelescopeServiceProvider';
const AUTHORIZE = 'Laravel\\Telescope\\Http\\Middleware\\Authorize';

describe('LSS050 Telescope', function () {
    beforeEach(function () {
        config(['telescope.enabled' => true, 'telescope.path' => 'telescope', 'telescope.middleware' => ['web', AUTHORIZE]]);
    });

    it('flags a gate that always returns true', function () {
        $findings = $this->runCheck(new TelescopeCheck, $this->fixtureContext('insecure', ['providers' => [TELESCOPE]]));

        expect(findingKeys($findings))->toBe(['gate-open'])
            ->and($findings[0]->file)->toBe('app/Providers/TelescopeServiceProvider.php');
    });

    it('flags Telescope without the Authorize middleware', function () {
        config(['telescope.middleware' => ['web']]);

        expect(findingKeys($this->runCheck(new TelescopeCheck, $this->fixtureContext('secure', ['providers' => [TELESCOPE]]))))
            ->toBe(['no-authorize']);
    });

    it('accepts a gate restricted to specific users', function () {
        expect($this->runCheck(new TelescopeCheck, $this->fixtureContext('secure', ['providers' => [TELESCOPE]])))->toBeEmpty();
    });

    it('ignores Telescope when it is not registered or disabled', function () {
        expect($this->runCheck(new TelescopeCheck, $this->fixtureContext('insecure')))->toBeEmpty();

        config(['telescope.enabled' => false]);
        expect($this->runCheck(new TelescopeCheck, $this->fixtureContext('insecure', ['providers' => [TELESCOPE]])))->toBeEmpty();
    });

    it('asks for review when the gate cannot be analysed', function () {
        // A base path without an app provider: the locator finds no TelescopeServiceProvider.
        $context = $this->fixtureContext('secure', ['providers' => [TELESCOPE]]);
        $context = new ScanContext(
            basePath: $context->basePath,
            publicPath: $context->publicPath,
            environment: 'production',
            config: $context->config,
            router: $context->router,
            productionEnvironments: ['production'],
            codePaths: [],
            modelPaths: [],
            frontendPaths: [],
            excludePaths: [],
            parser: $context->parser,
            classes: new ClassLocator,
            stackDetector: $context->stackDetector,
            composerAudit: null,
            loadedProviders: [TELESCOPE],
        );

        $findings = $this->runCheck(new TelescopeCheck, $context);

        expect(findingKeys($findings))->toBe(['enabled'])
            ->and($findings[0]->kind)->toBe(FindingKind::Review)
            ->and($findings[0]->severity)->toBe(Severity::Low);
    });
});

describe('LSS051 Debugbar', function () {
    $provider = 'Barryvdh\\Debugbar\\ServiceProvider';

    it('flags Debugbar enabled explicitly or via APP_DEBUG', function (?bool $enabled, bool $debug) use ($provider) {
        config(['debugbar.enabled' => $enabled, 'app.debug' => $debug]);

        expect($this->runCheck(new DebugbarCheck, $this->fixtureContext('secure', ['providers' => [$provider]])))->toHaveCount(1);
    })->with([
        'explicit' => [true, false],
        'follows APP_DEBUG' => [null, true],
    ]);

    it('accepts Debugbar disabled or not installed', function () use ($provider) {
        config(['debugbar.enabled' => null, 'app.debug' => false]);
        expect($this->runCheck(new DebugbarCheck, $this->fixtureContext('secure', ['providers' => [$provider]])))->toBeEmpty();

        config(['debugbar.enabled' => true]);
        expect($this->runCheck(new DebugbarCheck, $this->fixtureContext('secure')))->toBeEmpty();
    });
});

describe('LSS052 Ignition', function () {
    $provider = 'Spatie\\LaravelIgnition\\IgnitionServiceProvider';

    it('flags runnable solutions with debug on as high', function () use ($provider) {
        config(['ignition.enable_runnable_solutions' => true, 'app.debug' => true]);

        $findings = $this->runCheck(new IgnitionCheck, $this->fixtureContext('secure', ['providers' => [$provider]]));

        expect($findings)->toHaveCount(1)->and($findings[0]->severity)->toBe(Severity::High);
    });

    it('downgrades runnable solutions to low while debug is off', function () use ($provider) {
        config(['ignition.enable_runnable_solutions' => true, 'app.debug' => false]);

        $findings = $this->runCheck(new IgnitionCheck, $this->fixtureContext('secure', ['providers' => [$provider]]));

        expect($findings[0]->severity)->toBe(Severity::Low);
    });

    it('accepts runnable solutions disabled', function () use ($provider) {
        config(['ignition.enable_runnable_solutions' => false, 'app.debug' => true]);

        expect($this->runCheck(new IgnitionCheck, $this->fixtureContext('secure', ['providers' => [$provider]])))->toBeEmpty();
    });
});
