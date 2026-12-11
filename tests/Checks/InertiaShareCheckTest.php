<?php

declare(strict_types=1);

use Hoseininjast\SecurityScan\Checks\InertiaShareCheck;
use Hoseininjast\SecurityScan\FindingKind;
use Hoseininjast\SecurityScan\ScanContext;
use Hoseininjast\SecurityScan\Severity;
use Hoseininjast\SecurityScan\Support\StackDetector;
use Illuminate\Filesystem\Filesystem;

it('flags Inertia::share with whole models/collections', function () {
    $findings = $this->runCheck(new InertiaShareCheck, $this->fixtureContext('insecure'));

    // Check for the specific findings we expect
    $keys = findingKeys($findings);

    expect($keys)->toContain('app/Providers/AppServiceProvider.php:share:model:posts')
        ->and($keys)->toContain('app/Providers/AppServiceProvider.php:share:model:users')
        ->and($keys)->toContain('app/Providers/AppServiceProvider.php:share:user:currentUser');

    foreach ($findings as $finding) {
        expect($finding->severity)->toBe(Severity::Medium)
            ->and($finding->kind)->toBe(FindingKind::Review);
    }
});

it('flags Inertia::share with config()', function () {
    $findings = $this->runCheck(new InertiaShareCheck, $this->fixtureContext('insecure'));

    $configFinding = array_values(array_filter($findings, fn ($f) => str_contains($f->key, 'share:config:')))[0];
    expect($configFinding)->not->toBeNull()
        ->and($configFinding->severity)->toBe(Severity::Medium)
        ->and($configFinding->kind)->toBe(FindingKind::Review)
        ->and($configFinding->message)->toContain('config(');
});

it('flags Inertia::share with env()', function () {
    $findings = $this->runCheck(new InertiaShareCheck, $this->fixtureContext('insecure'));

    $envFinding = array_values(array_filter($findings, fn ($f) => str_contains($f->key, 'share:env:')))[0];
    expect($envFinding)->not->toBeNull()
        ->and($envFinding->severity)->toBe(Severity::Medium)
        ->and($envFinding->kind)->toBe(FindingKind::Review)
        ->and($envFinding->message)->toContain('env(');
});

it('accepts safe Inertia::share with only specific data', function () {
    $findings = $this->runCheck(new InertiaShareCheck, $this->fixtureContext('secure'));

    expect($findings)->toBeEmpty();
});

it('flags config keys that can carry secrets', function () {
    $tmp = sys_get_temp_dir().'/lss-inertia-share-'.bin2hex(random_bytes(4));
    (new Filesystem)->makeDirectory($tmp.'/app/Providers', 0755, true);
    file_put_contents($tmp.'/app/Providers/CustomServiceProvider.php', '<?php
        namespace App\Providers;
        use Illuminate\Support\ServiceProvider;
        use Inertia\Inertia;
        class CustomServiceProvider extends ServiceProvider {
            public function boot(): void {
                Inertia::share([
                    "appKey" => config("app.key"),
                    "stripe" => fn () => config("services.stripe.secret"),
                    "appName" => config("app.name"),
                ]);
            }
        }
    ');
    file_put_contents($tmp.'/composer.json', json_encode([
        'require' => [
            'php' => '^8.2',
            'laravel/framework' => '^11.0',
            'inertiajs/inertia-laravel' => '^1.0',
        ],
    ]));
    file_put_contents($tmp.'/package.json', json_encode([
        'dependencies' => ['@inertiajs/vue3' => '^1.0', 'vue' => '^3.4.0'],
    ]));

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
        stackDetector: new StackDetector($tmp),
    );

    expect(findingKeys($this->runCheck(new InertiaShareCheck, $context)))
        ->toContain('app/Providers/CustomServiceProvider.php:share:config:appKey')
        ->toContain('app/Providers/CustomServiceProvider.php:share:config:stripe')
        ->not->toContain('app/Providers/CustomServiceProvider.php:share:config:appName');

    (new Filesystem)->deleteDirectory($tmp);
});

it('flags Inertia::share in any service provider', function () {
    $tmp = sys_get_temp_dir().'/lss-inertia-share-'.bin2hex(random_bytes(4));
    (new Filesystem)->makeDirectory($tmp.'/app/Providers', 0755, true);
    (new Filesystem)->makeDirectory($tmp.'/app/Models', 0755, true);
    file_put_contents($tmp.'/app/Providers/CustomServiceProvider.php', '<?php
        namespace App\Providers;
        use App\Models\Post;
        use Illuminate\Support\ServiceProvider;
        use Inertia\Inertia;
        class CustomServiceProvider extends ServiceProvider {
            public function boot(): void {
                Inertia::share("posts", Post::all());
            }
        }
    ');
    file_put_contents($tmp.'/app/Models/Post.php', '<?php
        namespace App\Models;
        use Illuminate\Database\Eloquent\Model;
        class Post extends Model {
            protected $fillable = ["title"];
        }
    ');
    file_put_contents($tmp.'/composer.json', json_encode([
        'require' => [
            'php' => '^8.2',
            'laravel/framework' => '^11.0',
            'inertiajs/inertia-laravel' => '^1.0',
        ],
    ]));
    file_put_contents($tmp.'/package.json', json_encode([
        'dependencies' => [
            '@inertiajs/vue3' => '^1.0',
            'vue' => '^3.4.0',
        ],
    ]));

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
        stackDetector: new StackDetector($tmp),
    );

    $findings = $this->runCheck(new InertiaShareCheck, $context);

    expect($findings)->toHaveCount(1)
        ->and($findings[0]->key)->toBe('app/Providers/CustomServiceProvider.php:share:model:posts');

    (new Filesystem)->deleteDirectory($tmp);
});
