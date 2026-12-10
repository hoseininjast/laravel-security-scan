<?php

namespace App\Models;

class Invoice extends BaseModel
{
    protected $casts = ['total' => 'decimal:2'];
}
