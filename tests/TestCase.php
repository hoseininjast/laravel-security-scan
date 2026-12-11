<?php

declare(strict_types=1);

namespace Hoseininjast\SecurityScan\Tests;

use Hoseininjast\SecurityScan\Contracts\Check;
use Hoseininjast\SecurityScan\Finding;
use Hoseininjast\SecurityScan\ScanContext;
use Hoseininjast\SecurityScan\SecurityScanServiceProvider;
use Hoseininjast\SecurityScan\Support\Ast;
use Hoseininjast\SecurityScan\Support\ClassLocator;
use Hoseininjast\SecurityScan\Support\CodeParser;
use Hoseininjast\SecurityScan\Support\ComposerAuditRunner;
use Hoseininjast\SecurityScan\Support\StackDetector;
use Illuminate\Http\Middleware\TrustProxies;
use Orchestra\Testbench\TestCase as Orchestra;

abstract class TestCase extends Orchestra
{
    protected function getPackageProviders($app): array
    {
        return [SecurityScanServiceProvider::class];
    }

    protected function defineEnvironment($app): void
    {
        $app['config']->set('app.key', 'base64:'.base64_encode(random_bytes(32)));
        $app['config']->set('app.cipher', 'AES-256-CBC');
        $app['config']->set('app.debug', false);
        $app['config']->set('app.url', 'http://localhost');
    }

    protected function tearDown(): void
    {
        if (method_exists(TrustProxies::class, 'flushState')) {
            TrustProxies::flushState();
        }

        parent::tearDown();
    }

    public static function fixturePath(string $app = ''): string
    {
        return __DIR__.'/Fixtures/apps'.($app === '' ? '' : '/'.$app);
    }

    /**
     * Builds a scan context pointing at one of the fixture apps in tests/Fixtures/apps.
     *
     * @param  array{env?: string, providers?: list<string>, audit?: ComposerAuditRunner|null, public?: string}  $options
     */
    public function fixtureContext(string $app, array $options = []): ScanContext
    {
        $base = self::fixturePath($app);
        $parser = new CodeParser;

        // Fixture classes are not autoloadable: map them for the locator by parsing.
        $classes = new ClassLocator;
        foreach ($parser->phpFiles([$base.'/app']) as $file) {
            $ast = $parser->parseFile($file) ?? [];
            foreach ([...Ast::classes($ast), ...Ast::traits($ast)] as $class) {
                $classes->register(Ast::className($class), $file);
            }
        }

        return new ScanContext(
            basePath: $base,
            publicPath: $options['public'] ?? $base.'/public',
            environment: $options['env'] ?? 'production',
            config: $this->app['config'],
            router: $this->app['router'],
            productionEnvironments: ['production'],
            codePaths: [$base.'/app', $base.'/routes'],
            modelPaths: [$base.'/app'],
            frontendPaths: [$base.'/resources/js', $base.'/resources/views'],
            excludePaths: [],
            parser: $parser,
            classes: $classes,
            stackDetector: new StackDetector($base),
            composerAudit: $options['audit'] ?? null,
            loadedProviders: $options['providers'] ?? [],
        );
    }

    /** Registers the fixture app's routes/web.php on the test application's router. */
    public function loadFixtureRoutes(string $app): void
    {
        require self::fixturePath($app).'/routes/web.php';
        $this->app['router']->getRoutes()->refreshNameLookups();
    }

    /** @return list<Finding> */
    public function runCheck(Check $check, ScanContext $context): array
    {
        return array_values([...$check->run($context)]);
    }
}
