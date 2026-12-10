<?php

declare(strict_types=1);

namespace Hoseininjast\SecurityScan\Http\Controllers;

use Hoseininjast\SecurityScan\History\ScanHistory;
use Hoseininjast\SecurityScan\History\StoredScan;
use Hoseininjast\SecurityScan\Jobs\RunScan;
use Hoseininjast\SecurityScan\Scanner;
use Hoseininjast\SecurityScan\ScanRunner;
use Hoseininjast\SecurityScan\Support\CheckCatalog;
use Hoseininjast\SecurityScan\Support\SourceSnippet;
use Illuminate\Contracts\Bus\Dispatcher;
use Illuminate\Contracts\Foundation\Application;
use Illuminate\Contracts\Translation\Translator;
use Illuminate\Contracts\View\Factory as ViewFactory;
use Illuminate\Contracts\View\View;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Http\Response;
use Illuminate\Support\Facades\RateLimiter;
use Throwable;

final class DashboardController
{
    private const SEVERITIES = ['high', 'medium', 'low'];

    public function __construct(
        private readonly ScanHistory $history,
        private readonly Scanner $scanner,
        private readonly Application $app,
        private readonly Translator $translator,
    ) {}

    public function overview(): View
    {
        $recent = $this->history->all(20);
        $latest = $recent[0] ?? null;
        $previous = $recent[1] ?? null;

        return $this->view('security-scan::dashboard.overview', [
            'latest' => $latest,
            'changes' => $latest !== null && $previous !== null ? $this->changes($latest, $previous) : null,
            'trend' => array_reverse($recent),
            'top' => $latest === null ? [] : array_slice($latest->findings(), 0, 6),
        ]);
    }

    public function findings(Request $request): View
    {
        $scan = $this->scanFrom($request);
        $findings = $scan?->findings() ?? [];

        $severity = array_values(array_intersect((array) $request->query('severity', []), self::SEVERITIES));
        $kind = in_array($request->query('kind'), ['issue', 'review'], true) ? (string) $request->query('kind') : null;
        $check = is_string($request->query('check')) ? $request->query('check') : null;
        $search = is_string($request->query('q')) ? trim($request->query('q')) : '';

        $filtered = array_values(array_filter($findings, static function (array $f) use ($severity, $kind, $check, $search): bool {
            return ($severity === [] || in_array($f['severity'] ?? null, $severity, true))
                && ($kind === null || ($f['kind'] ?? null) === $kind)
                && ($check === null || $check === '' || ($f['id'] ?? null) === $check)
                && ($search === '' || stripos(implode(' ', array_map('strval', [$f['id'] ?? '', $f['title'] ?? '', $f['message'] ?? '', $f['file'] ?? ''])), $search) !== false);
        }));

        return $this->view('security-scan::dashboard.findings', [
            'scan' => $scan,
            'findings' => $filtered,
            'total' => count($findings),
            'filters' => ['severity' => $severity, 'kind' => $kind, 'check' => $check, 'q' => $search],
            'checkIds' => array_values(array_unique(array_map(static fn (array $f): string => (string) ($f['id'] ?? ''), $findings))),
        ]);
    }

    public function finding(Request $request, string $fingerprint): View
    {
        $scan = $this->scanFrom($request);
        $finding = $scan?->finding($fingerprint);

        abort_if($scan === null || $finding === null, 404);

        $file = is_string($finding['file'] ?? null) ? $finding['file'] : null;
        $line = is_int($finding['line'] ?? null) ? $finding['line'] : null;

        return $this->view('security-scan::dashboard.finding', [
            'scan' => $scan,
            'finding' => $finding,
            'snippet' => $this->showCode() ? SourceSnippet::around($this->app->basePath(), $file, $line) : null,
            'codeHidden' => ! $this->showCode() && $file !== null && $line !== null,
            'baselineEntry' => json_encode([
                'id' => $finding['id'] ?? '',
                'fingerprint' => $fingerprint,
                'title' => $finding['title'] ?? '',
                'file' => $file,
                'reason' => '',
            ], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE),
            'suppression' => $line !== null ? '// security-scan-ignore '.($finding['id'] ?? '').': <reason>' : null,
        ]);
    }

    public function checks(): View
    {
        $latest = $this->history->latest();
        $counts = [];

        foreach ($latest?->findings() ?? [] as $finding) {
            $id = (string) ($finding['id'] ?? '');
            $counts[$id] = ($counts[$id] ?? 0) + 1;
        }

        return $this->view('security-scan::dashboard.checks', ['latest' => $latest, 'counts' => $counts]);
    }

    public function history(): View
    {
        $scans = $this->history->all();
        $rows = [];

        foreach ($scans as $index => $scan) {
            $rows[] = ['scan' => $scan, 'changes' => isset($scans[$index + 1]) ? $this->changes($scan, $scans[$index + 1]) : null];
        }

        return $this->view('security-scan::dashboard.history', ['rows' => $rows]);
    }

    public function report(string $scan): Response
    {
        $stored = $this->history->find($scan);

        abort_if($stored === null, 404);

        return new Response(
            $this->app->make(ViewFactory::class)->make('security-scan::report', [
                'report' => $stored->report,
                'createdAt' => $stored->createdAt,
                'catalog' => CheckCatalog::describe($this->scanner->checks(), $this->translator),
                'rtl' => $this->app->getLocale() === 'fa',
            ])->render(),
            200,
            ['Content-Type' => 'text/html; charset=UTF-8'],
        );
    }

    public function scan(Request $request): RedirectResponse
    {
        $key = 'security-scan:'.($request->user()?->getAuthIdentifier() ?? $request->ip());
        $limit = max(1, (int) config('security-scan.dashboard.scan_rate_limit', 3));

        if (RateLimiter::tooManyAttempts($key, $limit)) {
            return $this->back('error', __('security-scan::dashboard.flash.throttled', ['seconds' => RateLimiter::availableIn($key)]));
        }

        RateLimiter::hit($key, 60);

        $connection = config('security-scan.dashboard.queue_connection');

        try {
            if (is_string($connection) && $connection !== '') {
                $job = (new RunScan('dashboard'))->onConnection($connection);
                $queue = config('security-scan.dashboard.queue');

                if (is_string($queue) && $queue !== '') {
                    $job->onQueue($queue);
                }

                $this->app->make(Dispatcher::class)->dispatch($job);

                return $this->back('status', __('security-scan::dashboard.flash.queued'));
            }

            $scan = $this->app->make(ScanRunner::class)->runAndSave('dashboard');
        } catch (Throwable $e) {
            report($e);

            return $this->back('error', __('security-scan::dashboard.flash.failed'));
        }

        return $this->back('status', __('security-scan::dashboard.flash.done', ['count' => $scan->summary()['total']]));
    }

    /**
     * New and resolved findings between two scans, by fingerprint.
     *
     * @return array{new: int, resolved: int}
     */
    private function changes(StoredScan $current, StoredScan $previous): array
    {
        $fingerprints = static fn (StoredScan $s): array => array_map(static fn (array $f): string => (string) ($f['fingerprint'] ?? ''), $s->findings());
        $now = $fingerprints($current);
        $before = $fingerprints($previous);

        return ['new' => count(array_diff($now, $before)), 'resolved' => count(array_diff($before, $now))];
    }

    private function scanFrom(Request $request): ?StoredScan
    {
        $id = $request->query('scan');

        return is_string($id) && $id !== '' ? $this->history->find($id) : $this->history->latest();
    }

    private function showCode(): bool
    {
        $configured = config('security-scan.dashboard.show_code');

        if ($configured === null || $configured === '') {
            return ! $this->app->environment(config('security-scan.production_environments', ['production']));
        }

        return filter_var($configured, FILTER_VALIDATE_BOOL);
    }

    private function back(string $type, string $message): RedirectResponse
    {
        return redirect()->route('security-scan.overview')->with('security-scan.'.$type, $message);
    }

    /**
     * @param  view-string  $name
     * @param  array<string, mixed>  $data
     */
    private function view(string $name, array $data): View
    {
        return $this->app->make(ViewFactory::class)->make($name, [
            ...$data,
            'catalog' => CheckCatalog::describe($this->scanner->checks(), $this->translator),
            'environment' => (string) $this->app->environment(),
            'rtl' => $this->app->getLocale() === 'fa',
            'locale' => $this->app->getLocale(),
        ]);
    }
}
