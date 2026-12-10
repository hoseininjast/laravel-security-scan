<?php

declare(strict_types=1);

use Hoseininjast\SecurityScan\Checks\MassAssignmentCheck;
use Hoseininjast\SecurityScan\Checks\UndeclaredMassAssignmentCheck;
use Hoseininjast\SecurityScan\FindingKind;
use Hoseininjast\SecurityScan\Severity;

describe('LSS060 mass assignment', function () {
    it('flags $guarded = [] directly, via a base class, and Model::unguard()', function () {
        $findings = $this->runCheck(new MassAssignmentCheck, $this->fixtureContext('insecure'));

        expect(findingKeys($findings))->toEqualCanonicalizing([
            'model:App\\Models\\Post+request-data',
            'model:App\\Models\\BaseModel',
            'model:App\\Models\\Concerns\\OpensAttributes',
            'unguard:app/Providers/AppServiceProvider.php',
        ]);
    });

    it('escalates to high when unfiltered request data reaches an unguarded model', function () {
        $findings = $this->runCheck(new MassAssignmentCheck, $this->fixtureContext('insecure'));
        $post = array_values(array_filter($findings, fn ($f) => str_starts_with($f->key, 'model:App\\Models\\Post')))[0];

        expect($post->severity)->toBe(Severity::High)
            ->and($post->file)->toBe('app/Http/Controllers/AuthController.php')
            ->and($post->line)->toBe(20)
            ->and($post->message)->toContain('Post::…create(…)');
    });

    it('follows $guarded = [] declared in a trait', function () {
        $findings = $this->runCheck(new MassAssignmentCheck, $this->fixtureContext('insecure'));
        $trait = array_values(array_filter($findings, fn ($f) => str_contains($f->key, 'OpensAttributes')))[0];

        expect($trait->file)->toBe('app/Models/Concerns/OpensAttributes.php')
            ->and($trait->severity)->toBe(Severity::Medium);
    });

    it('reports an unguarded base class once, not per child', function () {
        $findings = $this->runCheck(new MassAssignmentCheck, $this->fixtureContext('insecure'));
        $base = array_values(array_filter($findings, fn ($f) => $f->key === 'model:App\\Models\\BaseModel'));

        expect($base)->toHaveCount(1)
            ->and($base[0]->file)->toBe('app/Models/BaseModel.php');
    });

    it('ignores classes that are not Eloquent models', function () {
        $findings = $this->runCheck(new MassAssignmentCheck, $this->fixtureContext('insecure'));

        expect(findingKeys($findings))->not->toContain('model:App\\Models\\NotAModel');
    });

    it('accepts $fillable (also from a trait), partial $guarded, and $guarded = [] with a $fillable allow-list', function () {
        expect($this->runCheck(new MassAssignmentCheck, $this->fixtureContext('secure')))->toBeEmpty();
    });
});

describe('LSS061 undeclared mass assignment', function () {
    it('flags models with neither $fillable nor $guarded as review items', function () {
        $findings = $this->runCheck(new UndeclaredMassAssignmentCheck, $this->fixtureContext('insecure'));

        expect(findingKeys($findings))->toBe(['model:App\\Models\\Tag'])
            ->and($findings[0]->kind)->toBe(FindingKind::Review);
    });

    it('accepts models that declare either, including the #[Fillable] attribute and traits', function () {
        expect($this->runCheck(new UndeclaredMassAssignmentCheck, $this->fixtureContext('secure')))->toBeEmpty();
    });
});
