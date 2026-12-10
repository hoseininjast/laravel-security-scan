@extends('security-scan::layout')

@php
    $id = (string) ($finding['id'] ?? '');
    $check = $catalog[$id] ?? null;
    $title = $check['title'] ?? ($finding['title'] ?? $id);
    $location = ($finding['file'] ?? null) !== null ? $finding['file'].(($finding['line'] ?? null) !== null ? ':'.$finding['line'] : '') : null;
    $remediation = $locale !== 'en' && $check !== null ? $check['remediation'] : ($finding['remediation'] ?? '');
@endphp

@section('title', $title)

@section('content')
<p><a class="link small" href="{{ route('security-scan.findings', request('scan') ? ['scan' => $scan->id] : []) }}">@include('security-scan::partials.icon', ['name' => 'back']) {{ __('security-scan::dashboard.finding.back') }}</a></p>

<div class="grid grid-2">
    <div class="stack">
        <div class="card card-body">
            <div class="check-meta">
                @include('security-scan::partials.severity', ['severity' => $finding['severity'] ?? 'low', 'kind' => $finding['kind'] ?? null])
                <span class="id">{{ $id }}</span>
                @if($location)<span class="loc">{{ $location }}</span>@endif
            </div>
            <p class="section-title mt-16">{{ __('security-scan::dashboard.finding.what') }}</p>
            <p class="big" dir="auto">{{ $finding['message'] ?? '' }}</p>
            @if(($finding['kind'] ?? null) === 'review')
                <div class="notice">{{ __('security-scan::dashboard.finding.review_note') }}</div>
            @endif
        </div>

        @if($snippet !== null)
            <div class="card">
                <div class="card-head"><h2>{{ __('security-scan::dashboard.finding.code') }}</h2><span class="loc">{{ $location }}</span></div>
                <div class="card-body">
                    <div class="code"><table>
                        @foreach($snippet as $row)
                            <tr @class(['hl' => $row['highlight']])><td class="n">{{ $row['number'] }}</td><td>{{ $row['code'] }}</td></tr>
                        @endforeach
                    </table></div>
                </div>
            </div>
        @elseif($codeHidden)
            <div class="notice">{{ __('security-scan::dashboard.finding.code_hidden') }}</div>
        @endif

        <div class="card card-body prose">
            <p class="section-title">{{ __('security-scan::dashboard.finding.why') }}</p>
            <p>{{ \Hoseininjast\SecurityScan\Support\Bidi::text($check['description'] ?? '', $rtl) }}</p>
            <p class="section-title mt-16">{{ __('security-scan::dashboard.finding.fix') }}</p>
            <p>{{ \Hoseininjast\SecurityScan\Support\Bidi::text($remediation, $rtl) }}</p>
            @if(($finding['docs'] ?? null) !== null)
                <p><a class="link" href="{{ $finding['docs'] }}" target="_blank" rel="noopener noreferrer">{{ __('security-scan::dashboard.finding.docs') }} ↗</a></p>
            @endif
        </div>
    </div>

    <div class="stack">
        @if(($check['false_positives'] ?? []) !== [])
            <div class="card card-body prose">
                <p class="section-title">{{ __('security-scan::dashboard.finding.false_positives') }}</p>
                <ul>
                    @foreach($check['false_positives'] as $note)
                        <li>{{ \Hoseininjast\SecurityScan\Support\Bidi::text($note, $rtl) }}</li>
                    @endforeach
                </ul>
            </div>
        @endif

        <div class="card card-body">
            <p class="section-title">{{ __('security-scan::dashboard.finding.accept') }}</p>
            <p class="small muted">{{ __('security-scan::dashboard.finding.accept_help') }}</p>
            <div class="copy-wrap">
                <pre class="copyable" id="baseline-entry">{{ $baselineEntry }}</pre>
                <button type="button" class="btn btn-sm" data-copy="baseline-entry" data-copied="{{ __('security-scan::dashboard.finding.copied') }}">{{ __('security-scan::dashboard.finding.copy') }}</button>
            </div>

            @if($suppression !== null)
                <p class="section-title mt-16">{{ __('security-scan::dashboard.finding.suppress') }}</p>
                <p class="small muted">{{ __('security-scan::dashboard.finding.suppress_help') }}</p>
                <div class="copy-wrap">
                    <pre class="copyable" id="suppression">{{ $suppression }}</pre>
                    <button type="button" class="btn btn-sm" data-copy="suppression" data-copied="{{ __('security-scan::dashboard.finding.copied') }}">{{ __('security-scan::dashboard.finding.copy') }}</button>
                </div>
            @endif

            <p class="small muted mt-16">{{ __('security-scan::dashboard.finding.fingerprint') }}: <span class="mono">{{ $finding['fingerprint'] ?? '' }}</span></p>
        </div>
    </div>
</div>
@endsection
