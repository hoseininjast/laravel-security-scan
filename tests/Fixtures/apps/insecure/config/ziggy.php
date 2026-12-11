<?php

return [
    /*
     * Include all routes by default (vulnerable)
     */
    'routes' => [
        // No 'only', 'except', or 'groups' specified - exposes ALL routes
    ],

    /*
     * The route helpers will be available in JavaScript as:
     * route('route.name', params)
     */
];