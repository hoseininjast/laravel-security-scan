<?php

declare(strict_types=1);

namespace Hoseininjast\SecurityScan\Contracts;

use Hoseininjast\SecurityScan\Finding;
use Hoseininjast\SecurityScan\ScanContext;
use Hoseininjast\SecurityScan\Severity;

/**
 * A single, focused security check.
 *
 * Checks MUST be read-only: they may read configuration, the route table and files on disk,
 * but must never write files, call application code (controllers, closures, gates, models)
 * or make network requests (the composer audit check is the documented exception).
 */
interface Check
{
    /** Stable identifier, e.g. "LSS001". Never reuse or renumber an ID. */
    public function id(): string;

    /** Short human title, e.g. "APP_DEBUG enabled in production". */
    public function title(): string;

    /** The default severity of findings from this check. */
    public function severity(): Severity;

    /** Plain-English explanation of the risk. */
    public function description(): string;

    /** How to fix it. */
    public function remediation(): string;

    /** Link to documentation that explains the issue or the fix. */
    public function docsUrl(): string;

    /**
     * Known ways this check can report something that is not actually a problem.
     *
     * @return list<string>
     */
    public function falsePositives(): array;

    /** Whether this check only makes sense when the scanned environment is production. */
    public function productionOnly(): bool;

    /** @return iterable<Finding> */
    public function run(ScanContext $context): iterable;
}
