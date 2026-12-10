@extends('security-scan::layout')

@section('title', __('security-scan::dashboard.findings.title'))

@section('content')
@if($scan === null)
    <div class="card empty">
        <h2>{{ __('security-scan::dashboard.empty.title') }}</h2>
        <p class="muted">{{ __('security-scan::dashboard.empty.body') }}</p>
        <p><code class="inline ltr">php artisan security:scan --save</code></p>
    </div>
@else
    <form class="card" method="GET" action="{{ route('security-scan.findings') }}">
        @if(request('scan'))<input type="hidden" name="scan" value="{{ $scan->id }}">@endif
        <div class="filters">
            @foreach(['high', 'medium', 'low'] as $sev)
                <label class="chip sev-{{ $sev }}">
                    <input type="checkbox" name="severity[]" value="{{ $sev }}" @checked(in_array($sev, $filters['severity'], true))>
                    <span class="dot"></span>{{ __('security-scan::dashboard.severity.'.$sev) }}
                </label>
            @endforeach
            <select class="input" name="kind" aria-label="{{ __('security-scan::dashboard.findings.all_kinds') }}">
                <option value="">{{ __('security-scan::dashboard.findings.all_kinds') }}</option>
                @foreach(['issue', 'review'] as $kind)
                    <option value="{{ $kind }}" @selected($filters['kind'] === $kind)>{{ __('security-scan::dashboard.kind.'.$kind) }}</option>
                @endforeach
            </select>
            <select class="input" name="check" aria-label="{{ __('security-scan::dashboard.findings.all_checks') }}">
                <option value="">{{ __('security-scan::dashboard.findings.all_checks') }}</option>
                @foreach($checkIds as $checkId)
                    <option value="{{ $checkId }}" @selected($filters['check'] === $checkId)>{{ $checkId }} · {{ $catalog[$checkId]['title'] ?? '' }}</option>
                @endforeach
            </select>
            <input class="input grow" type="search" name="q" value="{{ $filters['q'] }}" placeholder="{{ __('security-scan::dashboard.findings.search') }}">
            <button class="btn" type="submit">{{ __('security-scan::dashboard.findings.filter') }}</button>
            <a class="btn btn-ghost" href="{{ route('security-scan.findings', request('scan') ? ['scan' => $scan->id] : []) }}">{{ __('security-scan::dashboard.findings.reset') }}</a>
        </div>
    </form>

    <div class="card mt-16">
        <div class="card-head">
            <span class="small muted">{{ __('security-scan::dashboard.findings.showing', ['shown' => count($findings), 'total' => $total]) }}</span>
            @if(request('scan'))
                <span class="small muted">{{ __('security-scan::dashboard.findings.from_scan', ['id' => $scan->id]) }}</span>
            @endif
        </div>
        @if($findings === [])
            <div class="card-body empty compact"><p class="muted">{{ __('security-scan::dashboard.findings.none') }}</p></div>
        @else
            <ul class="list">
                @foreach($findings as $finding)
                    @include('security-scan::partials.finding-row', ['finding' => $finding, 'scanId' => request('scan') ? $scan->id : null])
                @endforeach
            </ul>
        @endif
    </div>
@endif
@endsection
