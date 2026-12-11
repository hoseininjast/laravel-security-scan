<?php

namespace App\Http\Controllers;

use App\Models\Post;
use App\Models\User;
use Inertia\Inertia;

class DashboardController extends Controller
{
    public function index()
    {
        // Vulnerable: Passing entire model/collection to Inertia::render
        return Inertia::render('Dashboard', [
            'posts' => Post::with('comments', 'tags')->get(),
            'users' => User::all(),
            'currentUser' => auth()->user(),
        ]);
    }

    public function show(Post $post)
    {
        // Vulnerable: Passing model with all relationships loaded
        return Inertia::render('Post/Show', [
            'post' => $post->load('author', 'comments.author', 'tags'),
            'relatedPosts' => Post::where('category_id', $post->category_id)->get(),
        ]);
    }

    public function settings()
    {
        // Safe: Only passing specific data, not whole models
        return Inertia::render('Settings', [
            'user' => [
                'name' => auth()->user()->name,
                'email' => auth()->user()->email,
            ],
            'preferences' => auth()->user()->preferences,
        ]);
    }
}