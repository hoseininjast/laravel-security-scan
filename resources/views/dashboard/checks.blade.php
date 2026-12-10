@extends('security-scan::layout')

@section('title', __('security-scan::dashboard.checks.title'))

@section('content')
<p class="muted">{{ __('security-scan::dashboard.checks.intro') }}</p>

<div class="grid grid-checks">
    @foreach($catalog as $check)
        @php $count = $counts[$check['id']] ?? 0; @endphp
        <div class="card check-card">
            <div class="check-meta">
                <span class="id">{{ $check['id'] }}</span>
                @include('security-scan::partials.severity', ['severity' => $check['severity']])
                @if($check['production_only'])<span class="badge prod">{{ __('security-scan::dashboard.checks.production_only') }}</span>@endif
                @if($latest === null)
                    <span class="badge kind">{{ __('security-scan::dashboard.checks.not_run') }}</span>
                @elseif($count > 0)
                    <a class="badge sev-high" href="{{ route('security-scan.findings', ['check' => $check['id']]) }}">{{ __('security-scan::dashboard.checks.findings', ['count' => $count]) }}</a>
                @else
                    <span class="badge ok">{{ __('security-scan::dashboard.checks.clean') }}</span>
                @endif
            </div>
            <h3>{{ \Hoseininjast\SecurityScan\Support\Bidi::text($check['title'], $rtl) }}</h3>
            <p class="small muted">{{ \Hoseininjast\SecurityScan\Support\Bidi::text($check['description'], $rtl) }}</p>
            <details>
                <summary>{{ __('security-scan::dashboard.finding.fix') }} · {{ __('security-scan::dashboard.finding.false_positives') }}</summary>
                <div class="prose small">
                    <p>{{ \Hoseininjast\SecurityScan\Support\Bidi::text($check['remediation'], $rtl) }}</p>
                    <ul>
                        @foreach($check['false_positives'] as $note)
                            <li>{{ \Hoseininjast\SecurityScan\Support\Bidi::text($note, $rtl) }}</li>
                        @endforeach
                    </ul>
                    <p class="mt-10"><a class="link" href="{{ $check['docs'] }}" target="_blank" rel="noopener noreferrer">{{ __('security-scan::dashboard.finding.docs') }} ↗</a></p>
                </div>
            </details>
        </div>
    @endforeach
</div>
@endsection
