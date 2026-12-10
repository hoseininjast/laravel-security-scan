<?php

declare(strict_types=1);

namespace Hoseininjast\SecurityScan\Support;

final class ModelInfo
{
    /**
     * @param  'set'|'empty'|null  $fillable  null = not declared anywhere in the chain
     * @param  'set'|'empty'|null  $guarded  'empty' = $guarded = [] (or #[Unguarded])
     */
    public function __construct(
        public readonly string $class,
        public readonly string $file,
        public readonly int $line,
        public readonly bool $abstract,
        public readonly ?string $fillable,
        public readonly ?string $guarded,
        public readonly ?string $guardedDeclaredIn,
        public readonly ?string $guardedDeclaredInFile,
    ) {}

    /** Mass assignment is fully open: $guarded = [] and no non-empty $fillable allow-list. */
    public function isUnguarded(): bool
    {
        return $this->guarded === 'empty' && $this->fillable !== 'set';
    }

    public function declaresNothing(): bool
    {
        return $this->fillable === null && $this->guarded === null;
    }
}
