<?php

declare(strict_types=1);

use YourVendor\SecurityScan\Finding;
use YourVendor\SecurityScan\Tests\TestCase;

uses(TestCase::class)->in(__DIR__);

/**
 * @param  list<Finding>  $findings
 * @return list<string>
 */
function findingKeys(array $findings): array
{
    return array_map(static fn (Finding $f): string => $f->key, $findings);
}
