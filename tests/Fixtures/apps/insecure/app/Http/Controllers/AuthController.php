<?php

namespace App\Http\Controllers;

use App\Models\Post;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;

class AuthController
{
    public function login(Request $request)
    {
        Auth::attempt($request->only('email', 'password'));

        return redirect('/');
    }

    public function register(Request $request)
    {
        Post::query()->create($request->all());

        return redirect('/');
    }
}
