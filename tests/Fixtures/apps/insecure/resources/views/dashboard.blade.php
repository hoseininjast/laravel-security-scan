<!DOCTYPE html>
<html>
<head>
    <title>Dashboard</title>
</head>
<body>
    <div class="container">
        <h1>Welcome, {{ $user->name }}</h1>

        {{-- Vulnerable: Raw output with user-controlled content --}}
        <div class="bio">
            {!! $user->bio !!}
        </div>

        {{-- Vulnerable: Raw output with request input --}}
        <div class="search-results">
            {!! request('query') !!}
        </div>

        {{-- Safe: Escaped output --}}
        <div class="safe-content">
            {{ $user->description }}
        </div>

        {{-- Vulnerable: Raw output with model relationship --}}
        <div class="posts">
            @foreach($user->posts as $post)
                <article>
                    <h2>{{ $post->title }}</h2>
                    <div>{!! $post->content !!}</div>
                </article>
            @endforeach
        </div>
    </div>
</body>
</html>