<?php

declare(strict_types=1);

use Hoseininjast\SecurityScan\Checks\ZiggyRoutesCheck;
use Hoseininjast\SecurityScan\FindingKind;
use Hoseininjast\SecurityScan\ScanContext;
use Hoseininjast\SecurityScan\Severity;
use Illuminate\Filesystem\Filesystem;

it('flags Ziggy config without only/except/groups', function () {
    $findings = $this->runCheck(new ZiggyRoutesCheck, $this->fixtureContext('insecure'));

    expect($findings)->toHaveCount(1)
        ->and(findingKeys($findings))->toBe(['ziggy:all-routes'])
        ->and($findings[0]->severity)->toBe(Severity::Medium)
        ->and($findings[0]->kind)->toBe(FindingKind::Review)
        ->and($findings[0]->message)->toContain('expose ALL routes');
});

it('accepts Ziggy config with only', function () {
    $context = $this->fixtureContext('secure');
    // Set the ziggy config in the Laravel config repository
    $context->config->set('ziggy', ['routes' => ['only' => ['login', 'register', 'password.request', 'password.email', 'password.reset', 'logout', 'home', 'dashboard', 'profile.show', 'profile.update']]]);

    $findings = $this->runCheck(new ZiggyRoutesCheck, $context);

    expect($findings)->toBeEmpty();
});

it('accepts Ziggy config with except', function () {
    $tmp = sys_get_temp_dir().'/lss-ziggy-'.bin2hex(random_bytes(4));
    (new Filesystem)->makeDirectory($tmp.'/config', 0755, true);
    file_put_contents($tmp.'/config/ziggy.php', '<?php return [
        "routes" => [
            "except" => ["admin.*", "internal.*"],
        ],
    ];');

    $context = $this->fixtureContext('secure', ['base' => $tmp]);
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

    // Set the ziggy config in the Laravel config repository
    $context->config->set('ziggy', ['routes' => ['except' => ['admin.*', 'internal.*']]]);

    expect($this->runCheck(new ZiggyRoutesCheck, $context))->toBeEmpty();

    (new Filesystem)->deleteDirectory($tmp);
});

it('accepts Ziggy config with groups', function () {
    $tmp = sys_get_temp_dir().'/lss-ziggy-'.bin2hex(random_bytes(4));
    (new Filesystem)->makeDirectory($tmp.'/config', 0755, true);
    file_put_contents($tmp.'/config/ziggy.php', '<?php return [
        "routes" => [
            "groups" => ["web", "api"],
        ],
    ];');

    $context = $this->fixtureContext('secure', ['base' => $tmp]);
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

    // Set the ziggy config in the Laravel config repository
    $context->config->set('ziggy', ['routes' => ['groups' => ['web', 'api']]]);

    expect($this->runCheck(new ZiggyRoutesCheck, $context))->toBeEmpty();

    (new Filesystem)->deleteDirectory($tmp);
});

it('flags when routes key is missing entirely', function () {
    $tmp = sys_get_temp_dir().'/lss-ziggy-'.bin2hex(random_bytes(4));
    (new Filesystem)->makeDirectory($tmp.'/config', 0755, true);
    file_put_contents($tmp.'/config/ziggy.php', '<?php return [];');

    $context = $this->fixtureContext('secure', ['base' => $tmp]);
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

    // Set empty ziggy config in the Laravel config repository
    $context->config->set('ziggy', []);

    $findings = $this->runCheck(new ZiggyRoutesCheck, $context);

    expect($findings)->toHaveCount(1)
        ->and($findings[0]->key)->toBe('ziggy:all-routes');

    (new Filesystem)->deleteDirectory($tmp);
});
