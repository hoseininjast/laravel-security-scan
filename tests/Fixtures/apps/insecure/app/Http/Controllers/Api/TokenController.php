<?php

namespace App\Http\Controllers\Api;

use Illuminate\Http\Request;

class TokenController
{
    public function store(Request $request)
    {
        return ['token' => $request->user()->createToken('api')->plainTextToken];
    }
}
