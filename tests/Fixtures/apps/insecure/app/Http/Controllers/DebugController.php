<?php

namespace App\Http\Controllers;

class DebugController
{
    public function info()
    {
        phpinfo();
    }
}
