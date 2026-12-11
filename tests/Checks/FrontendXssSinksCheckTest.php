<?php

declare(strict_types=1);

use Hoseininjast\SecurityScan\Checks\FrontendXssSinksCheck;
use Hoseininjast\SecurityScan\FindingKind;
use Hoseininjast\SecurityScan\ScanContext;
use Hoseininjast\SecurityScan\Severity;
use Illuminate\Filesystem\Filesystem;

it('flags v-html in Vue files', function () {
    $findings = $this->runCheck(new FrontendXssSinksCheck, $this->fixtureContext('insecure'));

    $vHtmlFindings = array_filter($findings, fn ($f) => str_starts_with($f->key, 'xss:vue:v-html:'));
    expect($vHtmlFindings)->toHaveCount(3);
});

it('flags dangerouslySetInnerHTML in React files', function () {
    $findings = $this->runCheck(new FrontendXssSinksCheck, $this->fixtureContext('insecure'));

    $reactFindings = array_filter($findings, fn ($f) => str_starts_with($f->key, 'xss:react:dangerouslySetInnerHTML:'));
    expect($reactFindings)->toHaveCount(3);
});

it('flags {!! !!} in Blade files', function () {
    $findings = $this->runCheck(new FrontendXssSinksCheck, $this->fixtureContext('insecure'));

    $bladeFindings = array_filter($findings, fn ($f) => str_starts_with($f->key, 'xss:blade:raw:'));
    expect($bladeFindings)->toHaveCount(3);
});

it('flags all types with Medium severity and Review kind', function () {
    $findings = $this->runCheck(new FrontendXssSinksCheck, $this->fixtureContext('insecure'));

    foreach ($findings as $finding) {
        expect($finding->severity)->toBe(Severity::Medium)
            ->and($finding->kind)->toBe(FindingKind::Review);
    }
});

it('accepts safe Vue files with sanitized v-html', function () {
    $findings = $this->runCheck(new FrontendXssSinksCheck, $this->fixtureContext('secure'));

    $vHtmlFindings = array_filter($findings, fn ($f) => str_starts_with($f->key, 'xss:vue:v-html:'));
    expect($vHtmlFindings)->toBeEmpty();
});

it('accepts safe React files with sanitized dangerouslySetInnerHTML', function () {
    $findings = $this->runCheck(new FrontendXssSinksCheck, $this->fixtureContext('secure'));

    $reactFindings = array_filter($findings, fn ($f) => str_starts_with($f->key, 'xss:react:dangerouslySetInnerHTML:'));
    expect($reactFindings)->toBeEmpty();
});

it('accepts safe Blade files with only escaped output', function () {
    $findings = $this->runCheck(new FrontendXssSinksCheck, $this->fixtureContext('secure'));

    $bladeFindings = array_filter($findings, fn ($f) => str_starts_with($f->key, 'xss:blade:raw:'));
    expect($bladeFindings)->toBeEmpty();
});

it('accepts Fortify-generated QR code markup', function () {
    $tmp = sys_get_temp_dir().'/lss-xss-'.bin2hex(random_bytes(4));
    (new Filesystem)->makeDirectory($tmp.'/resources/js', 0755, true);
    (new Filesystem)->makeDirectory($tmp.'/resources/views', 0755, true);
    file_put_contents($tmp.'/resources/js/TwoFactorSetupModal.vue', '<template><div v-html="qrCodeSvg"></div></template>');
    file_put_contents($tmp.'/resources/views/qr.blade.php', '<div>{!! $qrCodeSvg !!}</div>');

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
        frontendPaths: [$tmp.'/resources/js', $tmp.'/resources/views'],
        excludePaths: [],
        parser: $context->parser,
        classes: $context->classes,
        stackDetector: $context->stackDetector,
    );

    expect($this->runCheck(new FrontendXssSinksCheck, $context))->toBeEmpty();

    (new Filesystem)->deleteDirectory($tmp);
});

it('flags v-html with user input patterns', function () {
    $tmp = sys_get_temp_dir().'/lss-xss-'.bin2hex(random_bytes(4));
    (new Filesystem)->makeDirectory($tmp.'/resources/js', 0755, true);
    file_put_contents($tmp.'/resources/js/Test.vue', '<template><div v-html="userInput"></div></template>
<script setup>
const userInput = ref(props.html)
</script>');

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
        frontendPaths: [$tmp.'/resources/js', $tmp.'/resources/views'],
        excludePaths: [],
        parser: $context->parser,
        classes: $context->classes,
        stackDetector: $context->stackDetector,
    );

    $findings = $this->runCheck(new FrontendXssSinksCheck, $context);

    expect($findings)->toHaveCount(1)
        ->and($findings[0]->key)->toBe('xss:vue:v-html:resources/js/Test.vue:1');

    (new Filesystem)->deleteDirectory($tmp);
});
