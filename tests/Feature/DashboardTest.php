<?php

declare(strict_types=1);

use Hoseininjast\SecurityScan\Checks\SecurityScanDashboardCheck;
use Hoseininjast\SecurityScan\History\ScanHistory;
use Hoseininjast\SecurityScan\Jobs\RunScan;
use Hoseininjast\SecurityScan\ScanContext;
use Hoseininjast\SecurityScan\SecurityScanServiceProvider;
use Hoseininjast\SecurityScan\Severity;
use Hoseininjast\SecurityScan\Support\SourceSnippet;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\Bus;
use Illuminate\Support\Facades\Gate;

function enableDashboard(array $config = []): void
{
    config(['security-scan.dashboard.enabled' => true, ...$config]);
    (new SecurityScanServiceProvider(app()))->boot();
    app('router')->getRoutes()->refreshNameLookups();
}

beforeEach(function () {
    $this->historyDir = sys_get_temp_dir().'/lss-dash-'.bin2hex(random_bytes(4));
    $this->app->setBasePath(self::fixturePath('insecure'));

    config([
        'security-scan.history.path' => $this->historyDir,
        'security-scan.code_paths' => ['app', 'routes'],
        'security-scan.model_paths' => ['app'],
        'security-scan.composer_audit.enabled' => false,
    ]);
    $this->app->forgetInstance(ScanHistory::class);
});

afterEach(function () {
    foreach (array_merge(glob($this->historyDir.'/*') ?: [], glob($this->historyDir.'/.*') ?: []) as $file) {
        if (is_file($file)) {
            unlink($file);
        }
    }
    @rmdir($this->historyDir);
});

it('is not registered unless SECURITY_SCAN_DASHBOARD is on', function () {
    $this->get('/security-scan')->assertNotFound();
});

it('only opens in the local environment until a gate is defined', function () {
    enableDashboard();

    $this->get('/security-scan')->assertForbidden();

    $this->app->detectEnvironment(fn () => 'local');

    $this->get('/security-scan')->assertOk()->assertSee('php artisan security:scan --save');
});

it('follows the viewSecurityScan gate when it is defined', function () {
    enableDashboard();
    $this->app->detectEnvironment(fn () => 'local');

    Gate::define('viewSecurityScan', fn ($user = null) => false);
    $this->get('/security-scan')->assertForbidden();

    Gate::define('viewSecurityScan', fn ($user = null) => true);
    $this->app->detectEnvironment(fn () => 'production');
    $this->get('/security-scan')->assertOk();
});

it('sends headers that keep the dashboard out of frames, caches and search engines', function () {
    enableDashboard();
    Gate::define('viewSecurityScan', fn ($user = null) => true);

    $this->get('/security-scan')
        ->assertHeader('X-Frame-Options', 'DENY')
        ->assertHeader('X-Content-Type-Options', 'nosniff')
        ->assertHeader('Referrer-Policy', 'no-referrer')
        ->assertHeader('X-Robots-Tag', 'noindex, nofollow');
});

it('runs a scan, saves it, and shows the results on every page', function () {
    enableDashboard();
    Gate::define('viewSecurityScan', fn ($user = null) => true);

    $this->post('/security-scan/scans')->assertRedirect('/security-scan')->assertSessionHas('security-scan.status');

    $scan = app(ScanHistory::class)->latest();
    expect($scan)->not->toBeNull()
        ->and($scan->trigger)->toBe('dashboard')
        ->and($scan->summary()['total'])->toBeGreaterThan(0);

    $finding = collect($scan->findings())->firstWhere('id', 'LSS060');

    $this->get('/security-scan')->assertOk()->assertSee('LSS060')->assertSee(route('security-scan.report', ['scan' => $scan->id]), false);
    $this->get('/security-scan/findings?severity[]=high')->assertOk()->assertSee('LSS060')->assertDontSee('Tag declares neither');
    $this->get('/security-scan/findings?q=nothing-matches-this')->assertOk()->assertSee('No findings match these filters.');
    $this->get('/security-scan/findings/'.$finding['fingerprint'])->assertOk()
        ->assertSee($finding['message'])
        ->assertSee('"fingerprint": "'.$finding['fingerprint'].'"')
        ->assertSee('// security-scan-ignore LSS060: &lt;reason&gt;', false)
        ->assertSee('Post::query()-&gt;create($request-&gt;all());', false);
    $this->get('/security-scan/findings/0000000000000000')->assertNotFound();
    $this->get('/security-scan/checks')->assertOk()->assertSee('LSS054')->assertSee('Production only');
    $this->get('/security-scan/scans')->assertOk()->assertSee($scan->id, false);
    $this->get('/security-scan/scans/'.$scan->id.'/report')->assertOk()->assertSee('<!DOCTYPE html>', false);
    $this->get('/security-scan/scans/20990101T000000Z-deadbeef/report')->assertNotFound();
});

it('hides source lines in production unless show_code is turned on', function () {
    enableDashboard();
    Gate::define('viewSecurityScan', fn ($user = null) => true);
    $this->post('/security-scan/scans');
    $finding = collect(app(ScanHistory::class)->latest()->findings())->firstWhere('id', 'LSS060');

    $this->app->detectEnvironment(fn () => 'production');
    $this->get('/security-scan/findings/'.$finding['fingerprint'])->assertOk()
        ->assertSee('Source lines are hidden in this environment')
        ->assertDontSee('Post::query()-&gt;create', false);

    config(['security-scan.dashboard.show_code' => true]);
    $this->get('/security-scan/findings/'.$finding['fingerprint'])->assertSee('Post::query()-&gt;create', false);
});

it('switches to Persian with a right-to-left layout', function () {
    enableDashboard();
    Gate::define('viewSecurityScan', fn ($user = null) => true);

    $this->get('/security-scan/checks?lang=fa')->assertOk()
        ->assertSee('dir="rtl"', false)
        ->assertSee('بررسی‌ها')
        ->assertSeeText('APP_DEBUG در production روشن است')
        ->assertSee('<bdi dir="ltr">APP_DEBUG</bdi>', false);

    // Remembered in the session.
    $this->get('/security-scan/checks')->assertSee('dir="rtl"', false);
    $this->get('/security-scan/checks?lang=en')->assertSee('dir="ltr"', false);
});

it('rate limits the scan button', function () {
    enableDashboard(['security-scan.dashboard.scan_rate_limit' => 1]);
    Gate::define('viewSecurityScan', fn ($user = null) => true);

    $this->post('/security-scan/scans')->assertSessionHas('security-scan.status');
    $this->post('/security-scan/scans')->assertSessionHas('security-scan.error');

    expect(app(ScanHistory::class)->all())->toHaveCount(1);
});

it('queues the scan when a queue connection is configured', function () {
    Bus::fake();
    enableDashboard(['security-scan.dashboard.queue_connection' => 'redis', 'security-scan.dashboard.queue' => 'low']);
    Gate::define('viewSecurityScan', fn ($user = null) => true);

    $this->post('/security-scan/scans')->assertSessionHas('security-scan.status');

    Bus::assertDispatched(RunScan::class, fn (RunScan $job) => $job->connection === 'redis' && $job->queue === 'low');
    expect(app(ScanHistory::class)->all())->toBeEmpty();
});

it('reads source snippets only from regular files inside the application', function () {
    $base = self::fixturePath('insecure');

    expect(SourceSnippet::around($base, 'app/Http/Controllers/AuthController.php', 20, 1))->toHaveCount(3)
        ->and(SourceSnippet::around($base, '../secure/app/Models/Post.php', 1))->toBeNull()
        ->and(SourceSnippet::around($base, '/etc/passwd', 1))->toBeNull()
        ->and(SourceSnippet::around($base, 'public/.env', 1))->toBeNull()
        ->and(SourceSnippet::around($base, 'app/Http/Controllers/AuthController.php', 999))->toBeNull();
});

it('renders a standalone HTML report from the command', function () {
    Artisan::call('security:scan', ['--format' => 'html']);
    $html = Artisan::output();

    expect($html)->toStartWith('<!DOCTYPE html>')
        ->toContain('LSS060')
        ->not->toContain('<script');
});

describe('LSS054 the dashboard itself', function () {
    it('flags an open gate when the dashboard is enabled', function () {
        config(['security-scan.dashboard.enabled' => true]);
        $tmp = sys_get_temp_dir().'/lss-gate-'.bin2hex(random_bytes(4));
        mkdir($tmp.'/app/Providers', 0755, true);
        file_put_contents($tmp.'/app/Providers/AppServiceProvider.php', '<?php
            namespace App\Providers;
            use Illuminate\Support\Facades\Gate;
            class AppServiceProvider { public function boot() { Gate::define("viewSecurityScan", fn ($user) => $user !== null); } }');

        $context = $this->fixtureContext('secure');
        $context = new ScanContext(
            basePath: $tmp,
            publicPath: $tmp.'/public',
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

        $findings = $this->runCheck(new SecurityScanDashboardCheck, $context);

        expect(findingKeys($findings))->toBe(['gate-any-user'])
            ->and($findings[0]->severity)->toBe(Severity::Medium);

        unlink($tmp.'/app/Providers/AppServiceProvider.php');
        rmdir($tmp.'/app/Providers');
        rmdir($tmp.'/app');
        rmdir($tmp);
    });

    it('accepts the default (no gate: local only) and a disabled dashboard', function () {
        config(['security-scan.dashboard.enabled' => true]);
        expect($this->runCheck(new SecurityScanDashboardCheck, $this->fixtureContext('secure')))->toBeEmpty();

        config(['security-scan.dashboard.enabled' => false]);
        expect($this->runCheck(new SecurityScanDashboardCheck, $this->fixtureContext('insecure')))->toBeEmpty();
    });
});
