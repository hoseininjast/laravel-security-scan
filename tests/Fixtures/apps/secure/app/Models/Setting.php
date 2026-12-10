<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;

// $guarded = [] together with a non-empty $fillable: the allow-list still applies.
class Setting extends Model
{
    protected $fillable = ['key', 'value'];

    protected $guarded = [];
}
