<?php

declare(strict_types=1);

use Hoseininjast\SecurityScan\Finding;
use Hoseininjast\SecurityScan\History\ScanHistory;
use Hoseininjast\SecurityScan\ScanResult;
use Hoseininjast\SecurityScan\Severity;
use Illuminate\Support\Facades\Artisan;

function historyDir(): string
{
    return sys_get_temp_dir().'/lss-history-'.bin2hex(random_bytes(4));
}

function sampleResult(int $high = 1): ScanResult
{
    $findings = [];
    for ($i = 0; $i < $high; $i++) {
        $findings[] = new Finding('LSS001', 'Title', Severity::High, 'Message', 'Fix', 'https://example.com', 'k'.$i);
    }

    return new ScanResult('production', true, $findings, []);
}

afterEach(function () {
    foreach (glob(sys_get_temp_dir().'/lss-history-*') ?: [] as $dir) {
        array_map('unlink', glob($dir.'/{,.}*', GLOB_BRACE) ? array_filter(glob($dir.'/{,.}*', GLOB_BRACE), 'is_file') : []);
        @rmdir($dir);
    }
});

it('saves scans and reads them back newest first', function () {
    $history = new ScanHistory(historyDir());

    $first = $history->save(sampleResult(1), 'cli', 'low', 12);
    usleep(1_100_000);
    $second = $history->save(sampleResult(2), 'dashboard', 'low', 34);

    expect(array_map(fn ($s) => $s->id, $history->all()))->toBe([$second->id, $first->id])
        ->and($history->latest()?->summary())->toBe(['high' => 2, 'medium' => 0, 'low' => 0, 'total' => 2])
        ->and($history->find($first->id)?->trigger)->toBe('cli')
        ->and($history->find($first->id)?->durationMs)->toBe(12)
        ->and($history->find($first->id)?->finding($first->findings()[0]['fingerprint'])['id'])->toBe('LSS001');
});

it('keeps only the newest scans', function () {
    $history = new ScanHistory($dir = historyDir(), keep: 2);

    foreach (range(1, 4) as $i) {
        $history->save(sampleResult(), 'cli', 'low', 1);
    }

    expect($history->all())->toHaveCount(2)
        ->and(glob($dir.'/*.json'))->toHaveCount(2)
        ->and(file_get_contents($dir.'/.gitignore'))->toBe("*\n!.gitignore\n");
});

it('rejects IDs that could reach other files', function (string $id) {
    $history = new ScanHistory(historyDir());
    $history->save(sampleResult(), 'cli', 'low', 1);

    expect($history->find($id))->toBeNull();
})->with(['../../etc/passwd', '20260101T000000Z-abcdef12/../x', '.gitignore', '']);

it('saves from the command only with --save', function () {
    $dir = historyDir();
    config(['security-scan.history.path' => $dir, 'security-scan.composer_audit.enabled' => false]);
    $this->app->forgetInstance(ScanHistory::class);

    Artisan::call('security:scan', ['--format' => 'json']);
    expect(is_dir($dir))->toBeFalse();

    Artisan::call('security:scan', ['--format' => 'json', '--save' => true]);
    expect(glob($dir.'/*.json'))->toHaveCount(1);
});
