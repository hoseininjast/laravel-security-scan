<?php

declare(strict_types=1);

namespace Hoseininjast\SecurityScan;

/**
 * Tells the reader how confident a finding is.
 *
 * - Issue:  the configuration is known to be insecure as observed.
 * - Review: a heuristic matched; a human must decide. Never call these "vulnerable".
 */
enum FindingKind: string
{
    case Issue = 'issue';
    case Review = 'review';
}
