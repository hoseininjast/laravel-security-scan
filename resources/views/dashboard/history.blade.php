@extends('security-scan::layout')

@section('title', __('security-scan::dashboard.history.title'))

@section('content')
@if($rows === [])
    <div class="card empty">
        <h2>{{ __('security-scan::dashboard.empty.title') }}</h2>
        <p class="muted">{{ __('security-scan::dashboard.empty.body') }}</p>
        <p><code class="inline ltr">php artisan security:scan --save</code></p>
    </div>
@else
    <div class="card">
        <table class="table">
            <thead>
            <tr>
                <th>{{ __('security-scan::dashboard.history.date') }}</th>
                <th>{{ __('security-scan::dashboard.history.trigger') }}</th>
                <th>{{ __('security-scan::dashboard.history.results') }}</th>
                <th>{{ __('security-scan::dashboard.history.changes') }}</th>
                <th>{{ __('security-scan::dashboard.history.duration') }}</th>
                <th></th>
            </tr>
            </thead>
            <tbody>
            @foreach($rows as $row)
                @php
                    $scan = $row['scan'];
                    $s = $scan->summary();
                    $when = \Illuminate\Support\Carbon::instance($scan->createdAt)->setTimezone(config('app.timezone', 'UTC'))->locale($locale);
                @endphp
                <tr class="clickable" data-href="{{ route('security-scan.findings', ['scan' => $scan->id]) }}">
                    <td><div>{{ $when->diffForHumans() }}</div><div class="small muted ltr">{{ $when->format('Y-m-d H:i') }}</div></td>
                    <td>{{ __('security-scan::dashboard.overview.trigger.'.(in_array($scan->trigger, ['cli', 'dashboard', 'schedule'], true) ? $scan->trigger : 'unknown')) }} <span class="small muted ltr">· {{ $scan->environment() }}</span></td>
                    <td class="check-meta">
                        <span class="badge sev-high">{{ $s['high'] }}</span>
                        <span class="badge sev-medium">{{ $s['medium'] }}</span>
                        <span class="badge sev-low">{{ $s['low'] }}</span>
                    </td>
                    <td class="small">
                        @if($row['changes'] !== null)
                            <span class="badge sev-high">+{{ $row['changes']['new'] }}</span>
                            <span class="badge ok">−{{ $row['changes']['resolved'] }}</span>
                        @else
                            <span class="muted">—</span>
                        @endif
                    </td>
                    <td class="small muted">{{ number_format($scan->durationMs / 1000, 1) }}s</td>
                    <td class="check-meta">
                        <a class="link small" href="{{ route('security-scan.findings', ['scan' => $scan->id]) }}">{{ __('security-scan::dashboard.history.view') }}</a>
                        <a class="link small" href="{{ route('security-scan.report', ['scan' => $scan->id]) }}" target="_blank" rel="noopener">HTML</a>
                    </td>
                </tr>
            @endforeach
            </tbody>
        </table>
    </div>
@endif

<div class="card card-body mt-16">
    <p class="small muted">{{ __('security-scan::dashboard.history.schedule_hint') }}</p>
    <pre class="copyable">use Illuminate\Support\Facades\Schedule;

Schedule::command('security:scan --save --trigger=schedule')->daily();</pre>
</div>
@endsection
