<?php

declare(strict_types=1);

use Hoseininjast\SecurityScan\Checks\InertiaRenderCheck;
use Hoseininjast\SecurityScan\FindingKind;
use Hoseininjast\SecurityScan\ScanContext;
use Hoseininjast\SecurityScan\Severity;
use Illuminate\Filesystem\Filesystem;

it('flags Inertia::render with whole models/collections', function () {
    $findings = $this->runCheck(new InertiaRenderCheck, $this->fixtureContext('insecure'));

    $keys = findingKeys($findings);
    // Should find the posts collection, users collection in DashboardController::index
    // currentUser is auth()->user() which is a single model but not detected by isWholeModelOrCollection
    expect($keys)->toContain('app/Http/Controllers/DashboardController.php:render:posts:1')
        ->and($keys)->toContain('app/Http/Controllers/DashboardController.php:render:users:3');

    foreach ($findings as $finding) {
        expect($finding->severity)->toBe(Severity::Medium)
            ->and($finding->kind)->toBe(FindingKind::Review);
    }
});

it('flags Inertia::render with model with relationships', function () {
    $findings = $this->runCheck(new InertiaRenderCheck, $this->fixtureContext('insecure'));

    // Find the 'post' prop from the show method (singular, not plural 'posts')
    $postFinding = array_values(array_filter($findings, fn ($f) => str_contains($f->key, 'render:post:')))[0];
    expect($postFinding)->not->toBeNull()
        ->and($postFinding->severity)->toBe(Severity::Medium)
        ->and($postFinding->kind)->toBe(FindingKind::Review);
    // Note: the generic message doesn't include the specific method name
});

it('accepts safe Inertia::render with only specific data', function () {
    $findings = $this->runCheck(new InertiaRenderCheck, $this->fixtureContext('secure'));

    expect($findings)->toBeEmpty();
});

it('flags Inertia::render in any controller', function () {
    $tmp = sys_get_temp_dir().'/lss-inertia-render-'.bin2hex(random_bytes(4));
    (new Filesystem)->makeDirectory($tmp.'/app/Http/Controllers', 0755, true);
    file_put_contents($tmp.'/app/Http/Controllers/TestController.php', '<?php
        namespace App\Http\Controllers;
        use App\Models\Post;
        use Inertia\Inertia;
        class TestController extends Controller {
            public function index() {
                return Inertia::render("Test", ["posts" => Post::all()]);
            }
        }
    ');

    $context = $this->fixtureContext('secure', ['base' => $tmp]);
    $context = new ScanContext(
        basePath: $tmp,
        publicPath: $tmp.'/public',
        environment: 'production',
        config: $context->config,
        router: $context->router,
        productionEnvironments: ['production'],
        codePaths: [$tmp.'/app'],
        modelPaths: [$tmp.'/app'],
        frontendPaths: [],
        excludePaths: [],
        parser: $context->parser,
        classes: $context->classes,
        stackDetector: $context->stackDetector,
    );

    $findings = $this->runCheck(new InertiaRenderCheck, $context);

    expect($findings)->toHaveCount(1)
        ->and($findings[0]->key)->toBe('app/Http/Controllers/TestController.php:render:posts:1');

    (new Filesystem)->deleteDirectory($tmp);
});
