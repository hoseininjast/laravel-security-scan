<?php

declare(strict_types=1);

namespace YourVendor\SecurityScan;

use YourVendor\SecurityScan\Checks;

final class CheckRegistry
{
    /**
     * Built-in checks, in report order.
     *
     * @return list<class-string<Contracts\Check>>
     */
    public static function builtIn(): array
    {
        return [
            Checks\AppDebugCheck::class,
            Checks\AppKeyCheck::class,
            Checks\AppEnvCheck::class,
            Checks\PublicSensitiveFilesCheck::class,
            Checks\SessionCookieCheck::class,
            Checks\SessionDriverCheck::class,
            Checks\CorsCheck::class,
            Checks\TrustedProxiesCheck::class,
            Checks\TelescopeCheck::class,
            Checks\DebugbarCheck::class,
            Checks\IgnitionCheck::class,
            Checks\MassAssignmentCheck::class,
            Checks\UndeclaredMassAssignmentCheck::class,
            Checks\RawQueryInterpolationCheck::class,
            Checks\AuthRouteThrottleCheck::class,
            Checks\DebugRoutesCheck::class,
            Checks\PasswordHashingCheck::class,
            Checks\ComposerAuditCheck::class,
        ];
    }
}
