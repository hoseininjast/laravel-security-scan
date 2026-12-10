<?php

namespace App\Http\Controllers\Auth;

use App\Http\Requests\Auth\LoginRequest;

class AuthenticatedSessionController
{
    public function store(LoginRequest $request)
    {
        $request->authenticate();

        return redirect('/');
    }
}
