@php
    $nonce = null;
    $locale = $rtl ? 'fa' : 'en';
    $summary = is_array($report['summary'] ?? null) ? $report['summary'] : [];
    $findings = array_values(array_filter(is_array($report['findings'] ?? null) ? $report['findings'] : [], 'is_array'));
@endphp
<!DOCTYPE html>
<html lang="{{ $locale }}" dir="{{ $rtl ? 'rtl' : 'ltr' }}" data-theme="light">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <meta name="robots" content="noindex, nofollow">
    <title>{{ __('security-scan::dashboard.name') }} · {{ $createdAt?->format('Y-m-d H:i') }}</title>
    @include('security-scan::partials.styles')
    <style>
        body { background: var(--bg); }
        .report { max-width: 1040px; margin: 0 auto; padding: 32px 24px 48px; }
        .report-head { display: flex; align-items: center; gap: 14px; margin-bottom: 22px; }
        .report-head svg { width: 44px; height: 44px; }
        .finding { padding: 18px 20px; }
        .finding + .finding { border-top: 1px solid var(--border); }
        @media print { .report { padding: 0; } .card { box-shadow: none; } }
    </style>
</head>
<body>
<div class="report">
    <div class="report-head">
        @include('security-scan::partials.logo')
        <div>
            <h1>{{ __('security-scan::dashboard.name') }}</h1>
            <div class="muted small">
                {{ __('security-scan::dashboard.environment') }}: <span class="ltr">{{ $report['environment'] ?? '' }}</span>
                @if($createdAt) · <span class="ltr">{{ $createdAt->format('Y-m-d H:i T') }}</span>@endif
            </div>
        </div>
    </div>

    <div class="grid grid-4">
        @foreach(['high', 'medium', 'low'] as $sev)
            <div class="card stat sev-{{ $sev }}">
                <div class="label"><span class="dot"></span>{{ __('security-scan::dashboard.severity.'.$sev) }}</div>
                <div class="value">{{ (int) ($summary[$sev] ?? 0) }}</div>
            </div>
        @endforeach
        <div class="card stat">
            <div class="label">{{ __('security-scan::dashboard.total') }}</div>
            <div class="value">{{ (int) ($summary['total'] ?? 0) }}</div>
        </div>
    </div>

    <div class="card mt-16">
        @forelse($findings as $finding)
            @php
                $id = (string) ($finding['id'] ?? '');
                $check = $catalog[$id] ?? null;
                $location = ($finding['file'] ?? null) !== null ? $finding['file'].(($finding['line'] ?? null) !== null ? ':'.$finding['line'] : '') : null;
            @endphp
            <div class="finding">
                <div class="check-meta">
                    @include('security-scan::partials.severity', ['severity' => $finding['severity'] ?? 'low', 'kind' => $finding['kind'] ?? null])
                    <span class="id">{{ $id }}</span>
                    <b>{{ \Hoseininjast\SecurityScan\Support\Bidi::text($check['title'] ?? ($finding['title'] ?? ''), $rtl) }}</b>
                    @if($location)<span class="loc">{{ $location }}</span>@endif
                </div>
                <p class="mt-10" dir="auto">{{ $finding['message'] ?? '' }}</p>
                <p class="small"><b>{{ __('security-scan::dashboard.finding.fix') }}:</b> {{ \Hoseininjast\SecurityScan\Support\Bidi::text($rtl && $check !== null ? $check['remediation'] : ($finding['remediation'] ?? ''), $rtl) }}
                    @if(($finding['docs'] ?? null) !== null) <a class="link" href="{{ $finding['docs'] }}" rel="noopener noreferrer">{{ __('security-scan::dashboard.finding.docs') }} ↗</a>@endif
                </p>
            </div>
        @empty
            <div class="card-body empty compact">@include('security-scan::partials.icon', ['name' => 'ok'])<p class="muted">{{ __('security-scan::dashboard.overview.clean') }}</p></div>
        @endforelse
    </div>

    <p class="footer">{{ __('security-scan::dashboard.footer') }}</p>
</div>
</body>
</html>
