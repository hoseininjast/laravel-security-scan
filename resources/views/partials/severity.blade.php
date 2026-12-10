@php $sev = in_array($severity ?? null, ['high', 'medium', 'low'], true) ? $severity : 'low'; @endphp
<span class="badge sev-{{ $sev }}"><span class="dot"></span>{{ __('security-scan::dashboard.severity.'.$sev) }}</span>
@if(($kind ?? null) === 'review')
    <span class="badge kind">{{ __('security-scan::dashboard.kind.review') }}</span>
@endif
