<?php

declare(strict_types=1);

namespace Hoseininjast\SecurityScan\Checks;

use Hoseininjast\SecurityScan\ScanContext;
use Hoseininjast\SecurityScan\Severity;

/**
 * The default filesystem disk is public. Every Storage::put() / $file->store() call that does not
 * name a disk then writes to a location anyone can download from.
 */
final class PublicDefaultDiskCheck extends AbstractCheck
{
    public function id(): string
    {
        return 'LSS011';
    }

    public function title(): string
    {
        return 'Default filesystem disk is public';
    }

    public function severity(): Severity
    {
        return Severity::Medium;
    }

    public function description(): string
    {
        return 'Files stored without naming a disk (Storage::put(), $request->file(\'x\')->store()) go to the default disk. '
            .'When that disk is public, uploaded documents, invoices and exports are reachable by anyone who guesses or finds their URL.';
    }

    public function remediation(): string
    {
        return 'Make a private disk the default (FILESYSTEM_DISK=local, or an S3 disk without "visibility" => "public") and '
            .'name the public disk explicitly where files really are public: $file->store(\'avatars\', \'public\').';
    }

    public function docsUrl(): string
    {
        return 'https://laravel.com/docs/filesystem#file-visibility';
    }

    public function falsePositives(): array
    {
        return [
            'The application only ever stores public assets (avatars, product images) and never private user files.',
        ];
    }

    public function run(ScanContext $context): iterable
    {
        $name = (string) $context->config('filesystems.default', 'local');
        $disk = $context->config("filesystems.disks.{$name}");

        if (! is_array($disk)) {
            return;
        }

        $public = ($disk['visibility'] ?? null) === 'public';
        $webRoot = ($disk['driver'] ?? null) === 'local' && is_string($disk['root'] ?? null) && $this->underPublic($context, $disk['root']);

        if ($public || $webRoot || $name === 'public') {
            yield $this->finding(
                "The default filesystem disk \"{$name}\" is public: files stored without naming a disk can be downloaded by anyone.",
                'default:'.$name,
                file: 'config/filesystems.php',
            );
        }
    }

    private function underPublic(ScanContext $context, string $root): bool
    {
        $root = rtrim(str_replace('\\', '/', $root), '/').'/';

        foreach (array_unique([$context->publicPath, (string) realpath($context->publicPath), $context->path('storage/app/public')]) as $candidate) {
            $prefix = rtrim(str_replace('\\', '/', $candidate), '/').'/';

            if ($candidate !== '' && str_starts_with($root, $prefix)) {
                return true;
            }
        }

        return false;
    }
}
