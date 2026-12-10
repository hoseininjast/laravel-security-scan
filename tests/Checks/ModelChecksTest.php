<?php

declare(strict_types=1);

use Hoseininjast\SecurityScan\Checks\MassAssignmentCheck;
use Hoseininjast\SecurityScan\Checks\UndeclaredMassAssignmentCheck;
use Hoseininjast\SecurityScan\FindingKind;

describe('LSS060 mass assignment', function () {
    it('flags $guarded = [] directly, via a base class, and Model::unguard()', function () {
        $findings = $this->runCheck(new MassAssignmentCheck, $this->fixtureContext('insecure'));

        expect(findingKeys($findings))->toEqualCanonicalizing([
            'model:App\\Models\\Post',
            'model:App\\Models\\BaseModel',
            'unguard:app/Providers/AppServiceProvider.php',
        ]);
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

    it('accepts $fillable, partial $guarded, and $guarded = [] with a $fillable allow-list', function () {
        expect($this->runCheck(new MassAssignmentCheck, $this->fixtureContext('secure')))->toBeEmpty();
    });
});

describe('LSS061 undeclared mass assignment', function () {
    it('flags models with neither $fillable nor $guarded as review items', function () {
        $findings = $this->runCheck(new UndeclaredMassAssignmentCheck, $this->fixtureContext('insecure'));

        expect(findingKeys($findings))->toBe(['model:App\\Models\\Tag'])
            ->and($findings[0]->kind)->toBe(FindingKind::Review);
    });

    it('accepts models that declare either, including the #[Fillable] attribute', function () {
        expect($this->runCheck(new UndeclaredMassAssignmentCheck, $this->fixtureContext('secure')))->toBeEmpty();
    });
});
