## What does this change?

<!-- One or two sentences. Link the issue: Fixes #123 -->

## Checklist

- [ ] Tests added or updated (`composer test`)
- [ ] `composer lint` and `composer analyse` pass
- [ ] For a new or changed check: fixtures in `tests/Fixtures/apps/insecure` (triggers) and `secure` (does not)
- [ ] For a new or changed check: `falsePositives()` is honest and specific, and `composer docs` was run
- [ ] The check stays read-only (no writes, no calls into application code, no network)
- [ ] `CHANGELOG.md` updated under **Unreleased**
