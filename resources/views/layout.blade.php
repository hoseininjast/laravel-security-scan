@php
    $nonce = \Illuminate\Support\Facades\Vite::cspNonce();
    $current = request()->route()?->getName();
    $nav = ['overview' => 'security-scan.overview', 'findings' => 'security-scan.findings', 'checks' => 'security-scan.checks', 'history' => 'security-scan.scans'];
@endphp
<!DOCTYPE html>
<html lang="{{ $locale }}" dir="{{ $rtl ? 'rtl' : 'ltr' }}">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <meta name="robots" content="noindex, nofollow">
    <title>@yield('title') · {{ __('security-scan::dashboard.name') }}</title>
    <script @if($nonce) nonce="{{ $nonce }}" @endif>
        document.documentElement.dataset.theme = localStorage.getItem('security-scan.theme')
            || (matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light');
    </script>
    @include('security-scan::partials.styles')
</head>
<body>
<div class="shell">
    <aside class="sidebar">
        <a class="brand" href="{{ route('security-scan.overview') }}">
            @include('security-scan::partials.logo')
            <span>{{ __('security-scan::dashboard.name') }}<small>Laravel</small></span>
        </a>
        <nav class="nav">
            @foreach($nav as $key => $route)
                <a href="{{ route($route) }}" @class(['active' => $current === $route || ($key === 'findings' && $current === 'security-scan.finding')])>
                    @include('security-scan::partials.icon', ['name' => $key])
                    {{ __('security-scan::dashboard.nav.'.$key) }}
                </a>
            @endforeach
        </nav>
        <div class="spacer"></div>
        <div class="env">{{ __('security-scan::dashboard.environment') }}: <b class="ltr">{{ $environment }}</b></div>
    </aside>

    <div class="main">
        <header class="topbar">
            <h1>@yield('title')</h1>
            <div class="actions">
                <a class="btn btn-ghost btn-sm" href="{{ request()->fullUrlWithQuery(['lang' => $rtl ? 'en' : 'fa']) }}">
                    @include('security-scan::partials.icon', ['name' => 'lang']) {{ __('security-scan::dashboard.language') }}
                </a>
                <button type="button" class="btn btn-ghost btn-sm" data-theme-toggle title="{{ __('security-scan::dashboard.theme') }}" aria-label="{{ __('security-scan::dashboard.theme') }}">
                    @include('security-scan::partials.icon', ['name' => 'theme'])
                </button>
                <form method="POST" action="{{ route('security-scan.scan') }}" data-scan-form>
                    @csrf
                    <button type="submit" class="btn btn-primary" data-label-busy="{{ __('security-scan::dashboard.scanning') }}">
                        @include('security-scan::partials.icon', ['name' => 'scan'])
                        <span>{{ __('security-scan::dashboard.scan_now') }}</span>
                    </button>
                </form>
            </div>
        </header>

        <main class="content">
            @if(session('security-scan.status'))
                <div class="flash status" role="status">{{ session('security-scan.status') }}</div>
            @endif
            @if(session('security-scan.error'))
                <div class="flash error" role="alert">{{ session('security-scan.error') }}</div>
            @endif

            @yield('content')

            <p class="footer">{{ __('security-scan::dashboard.footer') }}</p>
        </main>
    </div>
</div>

<script @if($nonce) nonce="{{ $nonce }}" @endif>
    document.querySelector('[data-theme-toggle]')?.addEventListener('click', () => {
        const next = document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark';
        document.documentElement.dataset.theme = next;
        localStorage.setItem('security-scan.theme', next);
    });
    document.querySelectorAll('[data-scan-form]').forEach((form) => form.addEventListener('submit', () => {
        const button = form.querySelector('button');
        button.disabled = true;
        button.querySelector('span').textContent = button.dataset.labelBusy;
    }));
    document.querySelectorAll('[data-copy]').forEach((button) => button.addEventListener('click', async () => {
        const text = document.getElementById(button.dataset.copy)?.textContent ?? '';
        await navigator.clipboard.writeText(text);
        const original = button.textContent;
        button.textContent = button.dataset.copied;
        setTimeout(() => button.textContent = original, 1500);
    }));
    document.querySelectorAll('tr[data-href]').forEach((row) => row.addEventListener('click', (event) => {
        if (! event.target.closest('a')) window.location = row.dataset.href;
    }));
</script>
</body>
</html>
