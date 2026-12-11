<!DOCTYPE html>
<html>
<head>
    <title>Dashboard</title>
</head>
<body>
    <div class="container">
        <h1>Welcome, {{ $user->name }}</h1>

        {{-- Safe: Escaped output --}}
        <div class="bio">
            {{ $user->bio }}
        </div>

        {{-- Safe: Escaped output --}}
        <div class="search-results">
            {{ request('query') }}
        </div>

        {{-- Safe: Escaped output with model relationship --}}
        <div class="posts">
            @foreach($user->posts as $post)
                <article>
                    <h2>{{ $post->title }}</h2>
                    <div>{{ $post->content }}</div>
                </article>
            @endforeach
        </div>
    </div>
</body>
</html>