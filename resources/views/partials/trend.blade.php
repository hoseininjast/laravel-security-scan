@php
    $width = 640; $height = 190; $pad = 24;
    $count = max(1, count($scans));
    $max = max([1, ...array_map(fn ($s) => $s->summary()['total'], $scans)]);
    $slot = ($width - $pad) / max($count, 8);
    $barWidth = max(6, min(36, $slot * .62));
@endphp
<svg class="chart" viewBox="0 0 {{ $width }} {{ $height }}" preserveAspectRatio="none" role="img" aria-label="{{ __('security-scan::dashboard.overview.trend') }}" direction="ltr">
    @foreach([0, .5, 1] as $tick)
        @php $y = $height - $pad - ($height - 2 * $pad) * $tick; @endphp
        <line x1="{{ $pad }}" x2="{{ $width }}" y1="{{ $y }}" y2="{{ $y }}" stroke="var(--border)" stroke-dasharray="{{ $tick === 0 ? '' : '3 4' }}"/>
        <text x="0" y="{{ $y + 4 }}" font-size="11" fill="var(--muted)">{{ (int) round($max * $tick) }}</text>
    @endforeach
    @foreach($scans as $index => $scan)
        @php
            $s = $scan->summary();
            $x = $pad + $slot * $index + ($slot - $barWidth) / 2;
            $base = $height - $pad;
            $scale = ($height - 2 * $pad) / $max;
        @endphp
        <g>
            <title>{{ $scan->createdAt->format('Y-m-d H:i') }} — {{ $s['high'] }} / {{ $s['medium'] }} / {{ $s['low'] }}</title>
            @foreach(['high' => 'var(--high)', 'medium' => 'var(--medium)', 'low' => 'var(--low)'] as $sev => $color)
                @php $h = $s[$sev] * $scale; @endphp
                @if($h > 0)
                    <rect x="{{ $x }}" y="{{ $base - $h }}" width="{{ $barWidth }}" height="{{ $h }}" fill="{{ $color }}" rx="2"/>
                    @php $base -= $h; @endphp
                @endif
            @endforeach
            @if($s['total'] === 0)
                <rect x="{{ $x }}" y="{{ $height - $pad - 3 }}" width="{{ $barWidth }}" height="3" fill="var(--ok)" rx="1.5"/>
            @endif
        </g>
    @endforeach
</svg>
