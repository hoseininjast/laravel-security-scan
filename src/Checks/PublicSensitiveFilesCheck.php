<?php

declare(strict_types=1);

namespace Hoseininjast\SecurityScan\Checks;

use Symfony\Component\Finder\Finder;
use Hoseininjast\SecurityScan\Finding;
use Hoseininjast\SecurityScan\ScanContext;
use Hoseininjast\SecurityScan\Severity;

/**
 * Looks for files under public/ that should never be served by the web server.
 * Only names and symlink targets are inspected; file contents are never read.
 */
final class PublicSensitiveFilesCheck extends AbstractCheck
{
    /** @var array<string, array{0: Severity, 1: string}> regex on the basename => [severity, reason] */
    private const PATTERNS = [
        '/^\.env(\..+)?$/i' => [Severity::High, 'environment file (credentials, APP_KEY)'],
        '/^(auth\.json|\.htpasswd|\.npmrc|\.pgpass|\.my\.cnf)$/i' => [Severity::High, 'credentials file'],
        '/^(id_rsa|id_ed25519|id_ecdsa)(\.pub)?$|\.(pem|key|p12|pfx)$/i' => [Severity::High, 'private key or certificate bundle'],
        '/\.(sql|sqlite|sqlite3|db)(\.(gz|bz2|zip|xz))?$/i' => [Severity::High, 'database dump or database file'],
        '/^(phpinfo|info|php_?info|test)\.php$/i' => [Severity::High, 'PHP info/test script'],
        '/\.(bak|old|orig|save|swp|backup)$|~$/i' => [Severity::Medium, 'backup copy (may expose source code)'],
        '/\.(zip|tar|tgz|tar\.gz|rar|7z)$/i' => [Severity::Medium, 'archive (often a site or database backup)'],
        '/\.log$/i' => [Severity::Medium, 'log file'],
        '/^(composer\.(json|lock)|package-lock\.json|yarn\.lock|artisan)$/i' => [Severity::Low, 'project metadata (reveals exact dependency versions)'],
    ];

    private const SENSITIVE_DIRECTORIES = ['.git', '.svn', '.hg', '.ssh', '.idea', '.vscode', 'storage', 'vendor', 'node_modules'];

    public function id(): string
    {
        return 'LSS010';
    }

    public function title(): string
    {
        return 'Sensitive files inside public/';
    }

    public function severity(): Severity
    {
        return Severity::High;
    }

    public function description(): string
    {
        return 'Everything in public/ can be downloaded by anyone who guesses the URL. Environment files, database dumps, '
            .'private keys, backups, logs or a .git directory there leak credentials and source code.';
    }

    public function remediation(): string
    {
        return 'Move the file out of public/ (or delete it) and rotate any secret it contained. Make sure the web server '
            .'document root is public/ and not the project root. The public/storage link should point to storage/app/public only.';
    }

    public function docsUrl(): string
    {
        return 'https://laravel.com/docs/deployment#server-configuration';
    }

    public function falsePositives(): array
    {
        return [
            'The web server explicitly denies the file (e.g. nginx `location ~ /\.` deny rule). The file is still one config mistake away from exposure.',
            'A downloadable archive or .sql file that is intentionally public (e.g. a published dataset).',
            'public/ is not the document root (the app is served from a different directory).',
        ];
    }

    public function run(ScanContext $context): iterable
    {
        $public = $context->publicPath;

        if (! is_dir($public)) {
            return;
        }

        yield from $this->checkStorageLink($context);

        $finder = (new Finder)->in($public)->ignoreDotFiles(false)->ignoreVCS(false)->depth('< 4')
            ->exclude(['storage', 'build', 'vendor'])->ignoreUnreadableDirs();

        foreach ($finder as $item) {
            $name = $item->getFilename();
            $relative = $context->relativePath($item->getPathname());

            if ($item->isDir()) {
                if (in_array($name, self::SENSITIVE_DIRECTORIES, true) && ! $item->isLink()) {
                    yield $this->finding(
                        "Directory {$relative}/ is inside the public web root.",
                        'dir:'.$relative,
                        file: $relative,
                    );
                }

                continue;
            }

            if ($name === '.env.example') {
                continue;
            }

            foreach (self::PATTERNS as $pattern => [$severity, $reason]) {
                if (preg_match($pattern, $name) === 1) {
                    yield $this->finding(
                        "{$relative} is publicly downloadable: {$reason}.",
                        'file:'.$relative,
                        severity: $severity,
                        file: $relative,
                    );

                    break;
                }
            }
        }
    }

    /** @return iterable<Finding> */
    private function checkStorageLink(ScanContext $context): iterable
    {
        $link = $context->publicPath.'/storage';

        if (! is_link($link)) {
            return;
        }

        $target = realpath($link);
        $storage = realpath($context->path('storage'));

        if ($target === false || $storage === false) {
            return;
        }

        $allowed = realpath($context->path('storage/app/public'));

        if ($target !== $allowed && ($target === $storage || str_starts_with($storage.'/', $target.'/') || in_array($target, [realpath($context->path('storage/app')), realpath($context->basePath)], true))) {
            yield $this->finding(
                'public/storage links to '.$context->relativePath($target).'/ instead of storage/app/public/, exposing private files, logs and sessions.',
                'storage-link',
                file: $context->relativePath($context->publicPath).'/storage',
            );
        }
    }
}
