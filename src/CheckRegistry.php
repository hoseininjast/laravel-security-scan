<?php

declare(strict_types=1);

namespace Hoseininjast\SecurityScan;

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
            Checks\PublicDefaultDiskCheck::class,
            Checks\SessionCookieCheck::class,
            Checks\SessionDriverCheck::class,
            Checks\CorsCheck::class,
            Checks\CsrfExceptionsCheck::class,
            Checks\TrustedProxiesCheck::class,
            Checks\TelescopeCheck::class,
            Checks\DebugbarCheck::class,
            Checks\IgnitionCheck::class,
            Checks\DashboardsCheck::class,
            Checks\SecurityScanDashboardCheck::class,
            Checks\MassAssignmentCheck::class,
            Checks\UndeclaredMassAssignmentCheck::class,
            Checks\RawQueryInterpolationCheck::class,
            Checks\AuthRouteThrottleCheck::class,
            Checks\DebugRoutesCheck::class,
            Checks\PasswordHashingCheck::class,
            Checks\SanctumCheck::class,
            Checks\ComposerAuditCheck::class,
            // Front-end checks (v2.1)
            Checks\ViteEnvSecretsCheck::class,
            Checks\SourceMapsCheck::class,
            Checks\ViteHotFileCheck::class,
            Checks\InertiaShareCheck::class,
            Checks\InertiaRenderCheck::class,
            Checks\ZiggyRoutesCheck::class,
            Checks\FrontendXssSinksCheck::class,
        ];
    }
}
