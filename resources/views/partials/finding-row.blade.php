@php
    $id = (string) ($finding['id'] ?? '');
    $title = $catalog[$id]['title'] ?? ($finding['title'] ?? $id);
    $location = ($finding['file'] ?? null) !== null ? $finding['file'].(($finding['line'] ?? null) !== null ? ':'.$finding['line'] : '') : null;
    $params = ['fingerprint' => $finding['fingerprint'] ?? ''] + ($scanId !== null ? ['scan' => $scanId] : []);
@endphp
<li>
    <a class="row-link" href="{{ route('security-scan.finding', $params) }}">
        <div>@include('security-scan::partials.severity', ['severity' => $finding['severity'] ?? 'low', 'kind' => $finding['kind'] ?? null])</div>
        <div class="min-0">
            <div class="title"><span class="id">{{ $id }}</span> {{ \Hoseininjast\SecurityScan\Support\Bidi::text($title, $rtl) }}</div>
            <div class="msg" dir="auto">{{ $finding['message'] ?? '' }}</div>
        </div>
        <div class="loc">{{ $location ?? '' }}</div>
    </a>
</li>
