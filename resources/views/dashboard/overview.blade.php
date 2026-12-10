@extends('security-scan::layout')

@section('title', __('security-scan::dashboard.nav.overview'))

@section('content')
@if($latest === null)
    <div class="card empty">
        @include('security-scan::partials.logo')
        <h2>{{ __('security-scan::dashboard.empty.title') }}</h2>
        <p class="muted">{{ __('security-scan::dashboard.empty.body') }}</p>
        <p><code class="inline ltr">php artisan security:scan --save</code></p>
        <form method="POST" action="{{ route('security-scan.scan') }}" data-scan-form>
            @csrf
            <button type="submit" class="btn btn-primary" data-label-busy="{{ __('security-scan::dashboard.scanning') }}">
                @include('security-scan::partials.icon', ['name' => 'scan'])<span>{{ __('security-scan::dashboard.scan_now') }}</span>
            </button>
        </form>
    </div>
@else
    @php
        $summary = $latest->summary();
        $report = $latest->report;
        $when = \Illuminate\Support\Carbon::instance($latest->createdAt)->setTimezone(config('app.timezone', 'UTC'))->locale($locale);
        $skipped = is_array($report['checks_skipped'] ?? null) ? count($report['checks_skipped']) : 0;
        $errors = is_array($report['errors'] ?? null) ? $report['errors'] : [];
        $stale = is_array($report['stale_baseline'] ?? null) ? count($report['stale_baseline']) : 0;
        $baselined = (int) ($report['summary']['baselined'] ?? 0);
        $suppressed = (int) ($report['summary']['suppressed'] ?? 0);
    @endphp

    <div class="grid grid-4">
        @foreach(['high', 'medium', 'low'] as $sev)
            <a class="card stat sev-{{ $sev }}" href="{{ route('security-scan.findings', ['severity' => [$sev]]) }}">
                <div class="label"><span class="dot"></span>{{ __('security-scan::dashboard.severity.'.$sev) }}</div>
                <div class="value">{{ $summary[$sev] }}</div>
            </a>
        @endforeach
        <a class="card stat" href="{{ route('security-scan.findings') }}">
            <div class="label">{{ __('security-scan::dashboard.total') }}</div>
            <div class="value">{{ $summary['total'] }}</div>
        </a>
    </div>

    <div class="grid grid-2 mt-16">
        <div class="stack">
            <div class="card">
                <div class="card-head">
                    <h2>{{ __('security-scan::dashboard.overview.trend') }}</h2>
                    <div class="legend">
                        @foreach(['high', 'medium', 'low'] as $sev)
                            <span class="sev-{{ $sev }}"><span class="dot"></span>{{ __('security-scan::dashboard.severity.'.$sev) }}</span>
                        @endforeach
                    </div>
                </div>
                <div class="card-body">
                    @include('security-scan::partials.trend', ['scans' => $trend])
                </div>
            </div>

            <div class="card">
                <div class="card-head">
                    <h2>{{ __('security-scan::dashboard.overview.top') }}</h2>
                    <a class="link small" href="{{ route('security-scan.findings') }}">{{ __('security-scan::dashboard.overview.all_findings') }}</a>
                </div>
                @if($top === [])
                    <div class="card-body empty compact">
                        @include('security-scan::partials.icon', ['name' => 'ok'])
                        <p class="muted">{{ __('security-scan::dashboard.overview.clean') }}</p>
                    </div>
                @else
                    <ul class="list">
                        @foreach($top as $finding)
                            @include('security-scan::partials.finding-row', ['finding' => $finding, 'scanId' => null])
                        @endforeach
                    </ul>
                @endif
            </div>
        </div>

        <div class="stack">
            <div class="card card-body">
                <p class="section-title">{{ __('security-scan::dashboard.overview.last_scan') }}</p>
                <div class="big">{{ $when->diffForHumans() }}</div>
                <div class="muted small">{{ $when->format('Y-m-d H:i') }}</div>
                <p class="small muted mt-10">
                    {{ __('security-scan::dashboard.overview.trigger.'.(in_array($latest->trigger, ['cli', 'dashboard', 'schedule'], true) ? $latest->trigger : 'unknown')) }}
                    · {{ __('security-scan::dashboard.overview.took', ['seconds' => number_format($latest->durationMs / 1000, 1)]) }}
                    · {{ __('security-scan::dashboard.environment') }} <span class="ltr">{{ $latest->environment() }}</span>
                </p>
                @if($changes !== null)
                    <div class="check-meta mt-12">
                        <span class="badge sev-high">{{ __('security-scan::dashboard.overview.new', ['count' => $changes['new']]) }}</span>
                        <span class="badge ok">{{ __('security-scan::dashboard.overview.resolved', ['count' => $changes['resolved']]) }}</span>
                        <span class="small muted">{{ __('security-scan::dashboard.overview.since_previous') }}</span>
                    </div>
                @endif
                <div class="mt-14">
                    <a class="btn btn-sm" href="{{ route('security-scan.report', ['scan' => $latest->id]) }}" target="_blank" rel="noopener">
                        @include('security-scan::partials.icon', ['name' => 'report']) {{ __('security-scan::dashboard.download_report') }}
                    </a>
                </div>
            </div>

            <div class="card card-body stack tight">
                <div class="small">{{ __('security-scan::dashboard.overview.checks_run', ['count' => is_array($report['checks_run'] ?? null) ? count($report['checks_run']) : 0]) }}</div>
                @if($skipped > 0)
                    <div class="notice">{{ __('security-scan::dashboard.overview.checks_skipped', ['count' => $skipped, 'env' => $latest->environment()]) }}</div>
                @endif
                @if($baselined > 0 || $suppressed > 0)
                    <div class="notice">{{ __('security-scan::dashboard.overview.hidden', ['baselined' => $baselined, 'suppressed' => $suppressed]) }}</div>
                @endif
                @if($stale > 0)
                    <div class="notice warn">{{ __('security-scan::dashboard.overview.stale', ['count' => $stale]) }}</div>
                @endif
                @if($errors !== [])
                    <div class="notice warn">
                        <b>{{ __('security-scan::dashboard.overview.errors') }}</b>
                        <ul class="ltr error-list">
                            @foreach($errors as $id => $message)
                                <li><span class="id">{{ $id }}</span> {{ $message }}</li>
                            @endforeach
                        </ul>
                    </div>
                @endif
            </div>
        </div>
    </div>
@endif
@endsection
