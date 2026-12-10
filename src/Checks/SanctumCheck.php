<?php

declare(strict_types=1);

namespace Hoseininjast\SecurityScan\Checks;

use Hoseininjast\SecurityScan\FindingKind;
use Hoseininjast\SecurityScan\ScanContext;
use Hoseininjast\SecurityScan\Severity;
use Hoseininjast\SecurityScan\Support\Ast;
use PhpParser\Node;
use PhpParser\NodeFinder;

/**
 * Sanctum configuration: a wildcard in the stateful domains list, and API tokens that never expire.
 */
final class SanctumCheck extends AbstractCheck
{
    private const PROVIDER = 'Laravel\\Sanctum\\SanctumServiceProvider';

    public function id(): string
    {
        return 'LSS101';
    }

    public function title(): string
    {
        return 'Sanctum stateful domains or token expiry too permissive';
    }

    public function severity(): Severity
    {
        return Severity::Medium;
    }

    public function description(): string
    {
        return 'Requests from a domain in sanctum.stateful are authenticated with the session cookie. A "*" entry treats '
            .'every website as your own front end. Separately, with sanctum.expiration = null, personal access tokens stay '
            .'valid forever, so a token leaked once (in logs, a browser extension, a repository) works until someone revokes it.';
    }

    public function remediation(): string
    {
        return 'List only your own front-end hosts in SANCTUM_STATEFUL_DOMAINS. Set sanctum.expiration (minutes) to a '
            .'lifetime that fits your clients, or give tokens an expires_at when creating them, and prune expired tokens '
            .'with sanctum:prune-expired.';
    }

    public function docsUrl(): string
    {
        return 'https://laravel.com/docs/sanctum#token-expiration';
    }

    public function falsePositives(): array
    {
        return [
            'The app uses Sanctum only for SPA cookie authentication and never issues API tokens: the expiration setting is then irrelevant.',
            'Tokens are created with an explicit expires_at (the third argument of createToken()), which this check does not read.',
        ];
    }

    public function run(ScanContext $context): iterable
    {
        if (! $context->providerLoaded(self::PROVIDER)) {
            return;
        }

        $stateful = $context->config('sanctum.stateful', []);
        $domains = is_string($stateful) ? explode(',', $stateful) : (array) $stateful;

        foreach ($domains as $domain) {
            if (is_string($domain) && in_array(trim($domain), ['*', '*:*', '.*'], true)) {
                yield $this->finding(
                    'sanctum.stateful contains "'.trim($domain).'": requests from any website are treated as your own front end and authenticated with the session cookie.',
                    'stateful-wildcard',
                    file: 'config/sanctum.php',
                );

                break;
            }
        }

        // Only relevant when the application actually issues tokens: stock skeletons ship Sanctum
        // with expiration = null even when no token is ever created.
        $issuer = $context->config('sanctum.expiration') === null ? $this->firstTokenIssuer($context) : null;

        if ($issuer !== null) {
            yield $this->finding(
                "sanctum.expiration is null and the app issues tokens ({$issuer['file']}:{$issuer['line']}): personal access tokens never expire.",
                'no-expiration',
                severity: Severity::Low,
                file: 'config/sanctum.php',
                kind: FindingKind::Review,
            );
        }
    }

    /** @return array{file: string, line: int}|null first ->createToken() call in application code */
    private function firstTokenIssuer(ScanContext $context): ?array
    {
        $finder = new NodeFinder;

        foreach ($context->parser->phpFiles($context->codePaths) as $file) {
            $call = $finder->findFirst($context->parser->parseFile($file) ?? [], static fn (Node $n): bool => $n instanceof Node\Expr\MethodCall && Ast::callName($n) === 'createtoken');

            if ($call !== null) {
                return ['file' => $context->relativePath($file), 'line' => $call->getStartLine()];
            }
        }

        return null;
    }
}
