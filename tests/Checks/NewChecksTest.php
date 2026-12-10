<?php

declare(strict_types=1);

use Hoseininjast\SecurityScan\Checks\CsrfExceptionsCheck;
use Hoseininjast\SecurityScan\Checks\DashboardsCheck;
use Hoseininjast\SecurityScan\Checks\PublicDefaultDiskCheck;
use Hoseininjast\SecurityScan\Checks\SanctumCheck;
use Hoseininjast\SecurityScan\FindingKind;
use Hoseininjast\SecurityScan\Severity;
use Hoseininjast\SecurityScan\Tests\TestCase;
use Illuminate\Foundation\Http\Middleware\VerifyCsrfToken;
use Illuminate\Session\Middleware\StartSession;
use Illuminate\Support\Facades\Route;

const HORIZON = 'Laravel\\Horizon\\HorizonServiceProvider';
const PULSE = 'Laravel\\Pulse\\PulseServiceProvider';
const LOG_VIEWER = 'Opcodes\\LogViewer\\LogViewerServiceProvider';
const SANCTUM = 'Laravel\\Sanctum\\SanctumServiceProvider';

describe('LSS031 CSRF exceptions', function () {
    it('flags a "*" exception and account routes, from bootstrap/app.php and the Laravel 10 middleware', function () {
        $findings = $this->runCheck(new CsrfExceptionsCheck, $this->fixtureContext('insecure'));
        $byKey = [];
        foreach ($findings as $finding) {
            $byKey[$finding->key] = $finding;
        }

        expect(array_keys($byKey))->toEqualCanonicalizing(['except:*', 'except:account/*', 'except:admin/import'])
            ->and($byKey['except:*']->severity)->toBe(Severity::High)
            ->and($byKey['except:*']->file)->toBe('bootstrap/app.php')
            ->and($byKey['except:*']->line)->toBe(10)
            ->and($byKey['except:account/*']->severity)->toBe(Severity::Medium)
            ->and($byKey['except:account/*']->file)->toBe('app/Http/Middleware/VerifyCsrfToken.php');
    });

    it('accepts narrow webhook exceptions', function () {
        expect($this->runCheck(new CsrfExceptionsCheck, $this->fixtureContext('secure')))->toBeEmpty();
    });

    it('flags state-changing routes that remove CSRF verification', function () {
        Route::post('/profile', fn () => 'ok')->withoutMiddleware(VerifyCsrfToken::class);
        Route::get('/feed', fn () => 'ok')->withoutMiddleware(VerifyCsrfToken::class);

        expect(findingKeys($this->runCheck(new CsrfExceptionsCheck, $this->fixtureContext('secure'))))->toBe(['route:profile']);
    });

    it('recognises Laravel 13\'s PreventRequestForgery middleware and its except list', function () {
        $this->app['router']->middlewareGroup('web', ['Illuminate\\Foundation\\Http\\Middleware\\PreventRequestForgery']);
        Route::post('/settings', fn () => 'ok')->withoutMiddleware('Illuminate\\Foundation\\Http\\Middleware\\PreventRequestForgery');

        expect(findingKeys($this->runCheck(new CsrfExceptionsCheck, $this->fixtureContext('secure'))))->toBe(['route:settings']);
    });

    it('flags a web middleware group without CSRF verification', function () {
        $this->app['router']->middlewareGroup('web', [StartSession::class]);

        expect(findingKeys($this->runCheck(new CsrfExceptionsCheck, $this->fixtureContext('secure'))))->toBe(['web-group']);
    });
});

describe('LSS053 Horizon, Pulse and Log Viewer', function () {
    it('flags open and any-user gates', function () {
        $findings = $this->runCheck(new DashboardsCheck, $this->fixtureContext('insecure', ['providers' => [HORIZON, PULSE, LOG_VIEWER]]));
        $severities = [];
        foreach ($findings as $finding) {
            $severities[$finding->key] = $finding->severity;
        }

        expect($severities)->toEqual([
            'horizon:gate-open' => Severity::High,
            'pulse:gate-any-user' => Severity::Medium,
            'log-viewer:gate-open' => Severity::High,
        ]);
    });

    it('accepts restricted gates and the package defaults', function () {
        expect($this->runCheck(new DashboardsCheck, $this->fixtureContext('secure', ['providers' => [HORIZON, PULSE, LOG_VIEWER]])))->toBeEmpty();
    });

    it('ignores dashboards that are not installed or disabled', function () {
        config(['pulse.enabled' => false]);

        expect($this->runCheck(new DashboardsCheck, $this->fixtureContext('insecure')))->toBeEmpty()
            ->and($this->runCheck(new DashboardsCheck, $this->fixtureContext('insecure', ['providers' => [PULSE]])))->toBeEmpty();
    });

    it('is production-only', function () {
        expect((new DashboardsCheck)->productionOnly())->toBeTrue();
    });
});

describe('LSS101 Sanctum', function () {
    it('flags a wildcard stateful domain and tokens that never expire', function () {
        config(['sanctum.stateful' => ['localhost', '*'], 'sanctum.expiration' => null]);

        $findings = $this->runCheck(new SanctumCheck, $this->fixtureContext('insecure', ['providers' => [SANCTUM]]));

        expect(findingKeys($findings))->toBe(['stateful-wildcard', 'no-expiration'])
            ->and($findings[1]->message)->toContain('app/Http/Controllers/Api/TokenController.php:11')
            ->and($findings[1]->kind)->toBe(FindingKind::Review)
            ->and($findings[1]->severity)->toBe(Severity::Low);
    });

    it('does not report token expiry when the app never issues tokens', function () {
        config(['sanctum.stateful' => ['localhost'], 'sanctum.expiration' => null]);

        expect($this->runCheck(new SanctumCheck, $this->fixtureContext('secure', ['providers' => [SANCTUM]])))->toBeEmpty();
    });

    it('accepts explicit domains and an expiry', function () {
        config(['sanctum.stateful' => 'localhost,app.example.com', 'sanctum.expiration' => 60 * 24]);

        expect($this->runCheck(new SanctumCheck, $this->fixtureContext('secure', ['providers' => [SANCTUM]])))->toBeEmpty();
    });

    it('ignores apps without Sanctum', function () {
        config(['sanctum.stateful' => ['*']]);

        expect($this->runCheck(new SanctumCheck, $this->fixtureContext('secure')))->toBeEmpty();
    });
});

describe('LSS011 public default disk', function () {
    it('flags a default disk that is public', function (array $disks, string $default) {
        config(['filesystems.default' => $default, 'filesystems.disks' => $disks]);

        expect(findingKeys($this->runCheck(new PublicDefaultDiskCheck, $this->fixtureContext('secure'))))->toBe(['default:'.$default]);
    })->with([
        'the public disk' => [['public' => ['driver' => 'local', 'root' => '/x/storage/app/public', 'visibility' => 'public']], 'public'],
        's3 with public visibility' => [['s3' => ['driver' => 's3', 'visibility' => 'public']], 's3'],
        'local disk inside public/' => [['uploads' => ['driver' => 'local', 'root' => TestCase::fixturePath('secure').'/public/uploads']], 'uploads'],
    ]);

    it('accepts a private default disk', function () {
        config(['filesystems.default' => 'local', 'filesystems.disks.local' => ['driver' => 'local', 'root' => storage_path('app/private')]]);

        expect($this->runCheck(new PublicDefaultDiskCheck, $this->fixtureContext('secure')))->toBeEmpty();
    });
});
