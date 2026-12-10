<?php

declare(strict_types=1);

use Hoseininjast\SecurityScan\Support\Bidi;

it('isolates code inside right-to-left text and escapes everything', function () {
    expect((string) Bidi::isolate('به جای $request->all() از <b>validated()</b> استفاده کنید.'))
        ->toBe('به جای <bdi dir="ltr">$request-&gt;all()</bdi> از <bdi dir="ltr">&lt;b&gt;validated()&lt;/b&gt;</bdi> استفاده کنید.');
});

it('keeps unbalanced brackets and full stops outside the isolated code', function () {
    expect((string) Bidi::isolate('آرایه‌ها ($request->validated()، $request->only()) پر می‌شود و config:cache.'))
        ->toBe('آرایه‌ها (<bdi dir="ltr">$request-&gt;validated()</bdi>، <bdi dir="ltr">$request-&gt;only()</bdi>) پر می‌شود و <bdi dir="ltr">config:cache</bdi>.');
});

it('leaves punctuation-only runs alone and only isolates on rtl pages', function () {
    expect((string) Bidi::isolate('(مثلاً)'))->toBe('(مثلاً)')
        ->and((string) Bidi::text('a <b>', false))->toBe('a &lt;b&gt;');
});
