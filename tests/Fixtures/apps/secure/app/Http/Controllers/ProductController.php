<?php

namespace App\Http\Controllers;

use App\Models\Product;
use Illuminate\Http\Request;

class ProductController
{
    public function store(Request $request)
    {
        // Product has a $fillable allow-list (from a trait): $request->all() is filtered by it.
        return Product::create($request->all());
    }
}
