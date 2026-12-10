<?php

namespace App\Models;

use App\Models\Concerns\HasEditableColumns;
use Illuminate\Database\Eloquent\Model;

class Product extends Model
{
    use HasEditableColumns;
}
