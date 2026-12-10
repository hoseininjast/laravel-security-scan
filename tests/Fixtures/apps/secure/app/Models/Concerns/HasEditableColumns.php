<?php

namespace App\Models\Concerns;

trait HasEditableColumns
{
    protected $fillable = ['name', 'price'];
}
