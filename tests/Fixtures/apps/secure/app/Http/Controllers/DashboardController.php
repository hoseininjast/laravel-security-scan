<?php

namespace App\Http\Controllers;

use App\Models\Post;
use Inertia\Inertia;

class DashboardController extends Controller
{
    public function index()
    {
        // Safe: Only passing specific data, not whole models/collections
        return Inertia::render('Dashboard', [
            'posts' => Post::query()
                ->select('id', 'title', 'excerpt', 'created_at')
                ->latest()
                ->take(10)
                ->get()
                ->map(fn ($post) => [
                    'id' => $post->id,
                    'title' => $post->title,
                    'excerpt' => $post->excerpt,
                    'created_at' => $post->created_at->toISOString(),
                ]),
            'stats' => [
                'total_posts' => Post::count(),
                'published_posts' => Post::where('published', true)->count(),
            ],
        ]);
    }

    public function show(Post $post)
    {
        // Safe: Only passing specific fields, not the whole model with relationships
        return Inertia::render('Post/Show', [
            'post' => [
                'id' => $post->id,
                'title' => $post->title,
                'content' => $post->content,
                'author' => [
                    'name' => $post->author->name,
                ],
                'tags' => $post->tags->map(fn ($tag) => $tag->name),
            ],
        ]);
    }
}