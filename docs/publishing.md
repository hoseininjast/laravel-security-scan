# Releasing and publishing (maintainers)

The package is published on Packagist as
[`hoseininjast/laravel-security-scan`](https://packagist.org/packages/hoseininjast/laravel-security-scan)
from <https://github.com/hoseininjast/laravel-security-scan>. Packagist reads versions from Git tags; there is no
`version` field in `composer.json`.

## Cutting a release

1. Make sure `main` is green in GitHub Actions.
2. In `CHANGELOG.md`, move the `Unreleased` entries under a new heading `## [x.y.z] - YYYY-MM-DD` and update the
   compare links at the bottom.
3. Commit: `git commit -am "Release vx.y.z"`.
4. Tag and push: `git tag -a vx.y.z -m "vx.y.z" && git push origin main vx.y.z`.
5. Create the GitHub release from the tag, pasting the changelog section as notes:
   `gh release create vx.y.z --title "vx.y.z" --notes-file <(sed -n '/## \[x.y.z\]/,/## \[/p' CHANGELOG.md | sed '$d')`.
6. Packagist picks up the tag through the GitHub hook within a minute. Check the version on the package page.

Follow SemVer. Treat these as breaking (major) changes: removing or renaming a check ID, changing an exit code,
changing the JSON/SARIF/baseline structure, or changing fingerprints. Raising a check's default severity or adding a
check can turn a green `--ci` run red: release those as minor versions and call them out in the changelog.

## First-time setup (already done)

1. Repository created at github.com/hoseininjast/laravel-security-scan.
2. Package submitted at <https://packagist.org/packages/submit>.
3. GitHub → Packagist auto-update enabled (Packagist GitHub integration / webhook).
4. Private vulnerability reporting enabled in the repository's security settings, so the process in
   [SECURITY.md](../SECURITY.md) works.

## Repository assets

- `art/` holds the logo, banners and README images. Sources are in `art/src/`: edit the HTML (or `build.py`) and run
  `art/src/render.sh <name> <width> <height>` (needs Google Chrome and ImageMagick).
- `art/social-preview.png` (1280×640) is the repository's social preview image; upload it under
  Settings → General → Social preview.
