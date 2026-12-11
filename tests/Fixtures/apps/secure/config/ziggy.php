<?php

return [
    /*
     * Only include specific routes (secure)
     */
    'routes' => [
        'only' => [
            'login',
            'register',
            'password.request',
            'password.email',
            'password.reset',
            'logout',
            'home',
            'dashboard',
            'profile.show',
            'profile.update',
        ],
    ],
];