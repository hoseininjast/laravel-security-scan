<?php

declare(strict_types=1);

namespace Hoseininjast\SecurityScan\Support;

use Hoseininjast\SecurityScan\Contracts\Check;
use Illuminate\Contracts\Translation\Translator;

/**
 * Check metadata for the dashboard and HTML report, translated when a translation exists
 * (resources/lang/{locale}/checks.php), otherwise the English text from the check class.
 */
final class CheckCatalog
{
    /**
     * @param  list<Check>  $checks
     * @return array<string, array{id: string, title: string, severity: string, description: string, remediation: string, false_positives: list<string>, docs: string, production_only: bool}>
     */
    public static function describe(array $checks, ?Translator $translator = null): array
    {
        $catalog = [];

        foreach ($checks as $check) {
            $id = $check->id();
            $text = static function (string $field, string $fallback) use ($translator, $id): string {
                $key = "security-scan::checks.{$id}.{$field}";

                return $translator !== null && $translator->has($key) ? (string) $translator->get($key) : $fallback;
            };

            $falsePositives = $check->falsePositives();
            $key = "security-scan::checks.{$id}.false_positives";

            if ($translator !== null && $translator->has($key) && is_array($translated = $translator->get($key))) {
                $falsePositives = array_values(array_map('strval', $translated));
            }

            $catalog[$id] = [
                'id' => $id,
                'title' => $text('title', $check->title()),
                'severity' => $check->severity()->value,
                'description' => $text('description', $check->description()),
                'remediation' => $text('remediation', $check->remediation()),
                'false_positives' => $falsePositives,
                'docs' => $check->docsUrl(),
                'production_only' => $check->productionOnly(),
            ];
        }

        return $catalog;
    }
}
