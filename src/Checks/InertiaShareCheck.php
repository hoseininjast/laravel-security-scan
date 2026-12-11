<?php

declare(strict_types=1);

namespace Hoseininjast\SecurityScan\Checks;

use Hoseininjast\SecurityScan\Finding;
use Hoseininjast\SecurityScan\FindingKind;
use Hoseininjast\SecurityScan\ScanContext;
use Hoseininjast\SecurityScan\Severity;
use PhpParser\Node;
use PhpParser\NodeFinder;

/**
 * HandleInertiaRequests::share() sharing whole models/config/env (e.g. 'user' => $request->user()
 * without ->only(), config(), env()), and controllers passing whole Eloquent models or ->get()
 * collections straight into Inertia::render(). Heuristic, so review.
 */
final class InertiaShareCheck extends AbstractCheck
{
    public function id(): string
    {
        return 'LSS123';
    }

    public function title(): string
    {
        return 'Inertia sharing entire models or config/env';
    }

    public function severity(): Severity
    {
        return Severity::Medium;
    }

    public function description(): string
    {
        return 'Inertia\'s share() method and Inertia::render() pass data directly to the front-end as JSON. '
            .'Sharing entire Eloquent models (e.g. $request->user() without ->only()) exposes all model attributes '
            .'including sensitive ones (password hashes, tokens, internal flags). Similarly, sharing config() or env() '
            .'can leak secrets. This is a static heuristic: it flags suspicious patterns for human review.';
    }

    public function remediation(): string
    {
        return 'In HandleInertiaRequests::share(), use ->only() to select specific attributes: '
            ."\$request->user()->only('id', 'name', 'email'). "
            .'Avoid sharing config() or env() directly; extract only the non-sensitive values you need. '
            .'In controllers, transform models via API Resources or ->only() before passing to Inertia::render().';
    }

    public function docsUrl(): string
    {
        return 'https://inertiajs.com/shared-data';
    }

    public function falsePositives(): array
    {
        return [
            'Model has no sensitive attributes (e.g. a simple lookup table).',
            'config()/env() only returns non-secret values (e.g. config("app.name"), env("APP_ENV")).',
            'Shared data is used only in components that do not render it (unlikely but possible).',
            'The model uses $hidden/$visible to protect sensitive fields (this check cannot verify that).',
        ];
    }

    public function run(ScanContext $context): iterable
    {
        if (! $context->stackDetector->hasInertia()) {
            return;
        }

        $finder = new NodeFinder;

        foreach ($context->parser->phpFiles($context->codePaths) as $file) {
            $ast = $context->parser->parseFile($file);

            if ($ast === null) {
                continue;
            }

            $relative = $context->relativePath($file);

            // Skip excluded paths
            if ($context->isExcluded($file)) {
                continue;
            }

            // 1. Check HandleInertiaRequests::share() method
            $shareMethods = $finder->find($ast, static fn (Node $n): bool => $n instanceof Node\Stmt\ClassMethod
                && strtolower($n->name->toString()) === 'share'
            );

            foreach ($shareMethods as $method) {
                if (! $method instanceof Node\Stmt\ClassMethod) {
                    continue;
                }

                yield from $this->checkShareMethod($method, $relative, $context);
            }

            // 2. Check for Inertia::share() static calls (e.g. in boot() methods)
            $shareCalls = $finder->find($ast, fn (Node $n): bool => $n instanceof Node\Expr\StaticCall
                && $n->class instanceof Node\Name
                && $this->isInertiaClass($n->class)
                && $n->name instanceof Node\Identifier
                && strtolower($n->name->toString()) === 'share'
            );

            foreach ($shareCalls as $call) {
                if (! $call instanceof Node\Expr\StaticCall) {
                    continue;
                }

                yield from $this->checkShareCall($call, $relative, $context);
            }

            // 3. Check controllers for Inertia::render() with whole models/collections
            $renderCalls = $finder->find($ast, fn (Node $n): bool => $n instanceof Node\Expr\StaticCall
                && $n->class instanceof Node\Name
                && $this->isInertiaClass($n->class)
                && $n->name instanceof Node\Identifier
                && strtolower($n->name->toString()) === 'render'
            );

            foreach ($renderCalls as $call) {
                if (! $call instanceof Node\Expr\StaticCall) {
                    continue;
                }

                yield from $this->checkRenderCall($call, $relative, $context);
            }
        }
    }

    private function isInertiaClass(Node\Name $class): bool
    {
        $name = $class->toString();

        return $name === 'Inertia'
            || $name === 'Inertia\\Inertia'
            || str_ends_with($name, '\\Inertia');
    }

    /** @return iterable<Finding> */
    private function checkShareMethod(Node\Stmt\ClassMethod $method, string $file, ScanContext $context): iterable
    {
        $returnStmt = $this->findReturn($method->stmts ?? []);
        if ($returnStmt === null || ! $returnStmt->expr instanceof Node\Expr\Array_) {
            return;
        }

        $array = $returnStmt->expr;

        foreach ($array->items as $item) {
            if (! $item instanceof Node\Expr\ArrayItem) {
                continue;
            }

            $value = $item->value;
            $key = $item->key instanceof Node\Scalar\String_ ? $item->key->value : 'unknown';

            // Check for $request->user() without ->only()
            if ($this->isRawUserCall($value)) {
                yield $this->finding(
                    "share() returns \$request->user() for key '{$key}' without ->only(). "
                    .'This exposes the entire User model (including password hash, tokens) to the front-end.',
                    key: $file.':share:user:'.$key,
                    file: $file,
                    line: $value->getStartLine(),
                    kind: FindingKind::Review,
                );
            }

            // Check for config() or env() calls (including nested in arrays)
            $configEnvCalls = $this->findConfigOrEnvCalls($value);

            foreach ($configEnvCalls as $call) {
                if (! $this->isSensitiveConfigEnvCall($call)) {
                    continue;
                }

                $func = $this->getFuncName($call);

                yield $this->finding(
                    "share() returns {$func}() for key '{$key}'. This may leak configuration or environment secrets to the front-end.",
                    key: $file.':share:'.$func.':'.$key,
                    file: $file,
                    line: $call->getStartLine(),
                    kind: FindingKind::Review,
                );
            }

            // Check for whole model/collection returns (e.g. Model::all(), Model::get(), $model->relationship)
            if ($this->isWholeModelOrCollection($value)) {
                yield $this->finding(
                    "share() returns a whole Eloquent model/collection for key '{$key}'. "
                    .'This may expose sensitive attributes to the front-end.',
                    key: $file.':share:model:'.$key,
                    file: $file,
                    line: $value->getStartLine(),
                    kind: FindingKind::Review,
                );
            }
        }
    }

    /** @return iterable<Finding> */
    private function checkShareCall(Node\Expr\StaticCall $call, string $file, ScanContext $context): iterable
    {
        $args = $call->getArgs();

        if (count($args) < 1) {
            return;
        }

        // Handle two calling conventions:
        // 1. Inertia::share([...]) - array as first argument
        // 2. Inertia::share('key', value, 'key2', value2, ...) - key-value pairs
        // 3. Inertia::share('key', value) - single key-value pair

        $firstArg = $args[0]->value;

        if ($firstArg instanceof Node\Expr\Array_) {
            // Format 1: Inertia::share([...])
            foreach ($firstArg->items as $item) {
                if (! $item instanceof Node\Expr\ArrayItem) {
                    continue;
                }
                yield from $this->checkShareValue($item->value, $item->key instanceof Node\Scalar\String_ ? $item->key->value : 'unknown', $file);
            }
        } else {
            // Format 2 & 3: key-value pairs
            // Iterate through args in pairs: key, value, key, value, ...
            for ($i = 0; $i < count($args); $i += 2) {
                $keyArg = $args[$i]->value;
                $valueArg = isset($args[$i + 1]) ? $args[$i + 1]->value : null;

                if ($valueArg === null) {
                    continue;
                }

                $key = $keyArg instanceof Node\Scalar\String_ ? $keyArg->value : 'unknown';
                yield from $this->checkShareValue($valueArg, $key, $file);
            }
        }
    }

    /** @return iterable<Finding> */
    private function checkShareValue(Node\Expr $value, string $key, string $file): iterable
    {
        // Check for $request->user() without ->only()
        if ($this->isRawUserCall($value)) {
            yield $this->finding(
                "Inertia::share() returns \$request->user() for key '{$key}' without ->only(). "
                .'This exposes the entire User model (including password hash, tokens) to the front-end.',
                key: $file.':share:user:'.$key,
                file: $file,
                line: $value->getStartLine(),
                kind: FindingKind::Review,
            );
        }

        // Check for config() or env() calls (including nested in arrays)
        $configEnvCalls = $this->findConfigOrEnvCalls($value);

        foreach ($configEnvCalls as $configEnvCall) {
            if (! $this->isSensitiveConfigEnvCall($configEnvCall)) {
                continue;
            }

            $func = $this->getFuncName($configEnvCall);

            yield $this->finding(
                "Inertia::share() returns {$func}() for key '{$key}'. This may leak configuration or environment secrets to the front-end.",
                key: $file.':share:'.$func.':'.$key,
                file: $file,
                line: $configEnvCall->getStartLine(),
                kind: FindingKind::Review,
            );
        }

        // Check for whole model/collection returns (e.g. Model::all(), Model::get(), $model->relationship)
        if ($this->isWholeModelOrCollection($value)) {
            yield $this->finding(
                "Inertia::share() returns a whole Eloquent model/collection for key '{$key}'. "
                .'This may expose sensitive attributes to the front-end.',
                key: $file.':share:model:'.$key,
                file: $file,
                line: $value->getStartLine(),
                kind: FindingKind::Review,
            );
        }
    }

    /** @return iterable<Finding> */
    private function checkRenderCall(Node\Expr\StaticCall $call, string $file, ScanContext $context): iterable
    {
        $args = $call->getArgs();

        // Inertia::render(component, props) - check the second argument (props)
        if (count($args) < 2) {
            return;
        }

        $props = $args[1]->value;

        if (! $props instanceof Node\Expr\Array_) {
            return;
        }

        foreach ($props->items as $item) {
            if (! $item instanceof Node\Expr\ArrayItem) {
                continue;
            }

            $value = $item->value;
            $key = $item->key instanceof Node\Scalar\String_ ? $item->key->value : 'unknown';

            // Check for whole model/collection passed directly
            if ($this->isWholeModelOrCollection($value)) {
                yield $this->finding(
                    "Inertia::render() passes a whole Eloquent model/collection for prop '{$key}'. "
                    .'This may expose sensitive attributes to the front-end. Use API Resources or ->only() to transform.',
                    key: $file.':render:model:'.$key,
                    file: $file,
                    line: $value->getStartLine(),
                    kind: FindingKind::Review,
                );
            }
        }
    }

    /** @param array<Node\Stmt> $stmts */
    private function findReturn(array $stmts): ?Node\Stmt\Return_
    {
        foreach ($stmts as $stmt) {
            if ($stmt instanceof Node\Stmt\Return_) {
                return $stmt;
            }
        }

        return null;
    }

    private function isRawUserCall(Node\Expr $expr): bool
    {
        // $request->user() or request()->user()
        if (! $expr instanceof Node\Expr\MethodCall) {
            return false;
        }

        if (! ($expr->name instanceof Node\Identifier && strtolower($expr->name->toString()) === 'user')) {
            return false;
        }

        // Check if it has ->only() or ->except() chained
        $parent = $expr;
        for ($i = 0; $i < 5; $i++) {
            if ($parent instanceof Node\Expr\MethodCall
                && $parent->name instanceof Node\Identifier
                && in_array(strtolower($parent->name->toString()), ['only', 'except'], true)) {
                return false; // Has ->only() or ->except()
            }
            if (! $parent instanceof Node\Expr\MethodCall) {
                break;
            }
            $parent = $parent->var;
        }

        $target = $expr->var;

        return ($target instanceof Node\Expr\Variable && is_string($target->name) && str_contains(strtolower($target->name), 'request'))
            || ($target instanceof Node\Expr\FuncCall && $target->name instanceof Node\Name && strtolower($target->name->toString()) === 'request');
    }

    private function isConfigOrEnvCall(Node\Expr $expr): bool
    {
        if ($expr instanceof Node\Expr\FuncCall && $expr->name instanceof Node\Name) {
            $name = strtolower($expr->name->toString());

            return in_array($name, ['config', 'env'], true);
        }

        return false;
    }

    private function getFuncName(Node\Expr $expr): string
    {
        if ($expr instanceof Node\Expr\FuncCall && $expr->name instanceof Node\Name) {
            return $expr->name->toString();
        }

        return 'unknown';
    }

    /**
     * Only config() calls that can carry secrets are worth reporting. Stock applications share
     * harmless values such as config('app.name') with Inertia. env() is always reported.
     */
    private function isSensitiveConfigEnvCall(Node\Expr\FuncCall $call): bool
    {
        $func = strtolower($this->getFuncName($call));

        if ($func === 'env') {
            return true;
        }

        if ($func !== 'config') {
            return false;
        }

        $args = $call->getArgs();
        $keyArg = isset($args[0]) ? $args[0]->value : null;

        // config() without a key returns the whole configuration repository.
        if ($keyArg === null) {
            return true;
        }

        // Dynamic keys cannot be checked statically.
        if (! $keyArg instanceof Node\Scalar\String_) {
            return true;
        }

        $key = strtolower($keyArg->value);

        // Sharing a whole namespace that holds credentials.
        if (in_array($key, ['app', 'database', 'services', 'auth', 'mail', 'broadcasting', 'filesystems'], true)) {
            return true;
        }

        return (bool) preg_match(
            '/(secret|passw|token|credential|api[_-]?key|(^|\.)key(\.|$)|private|encryption|cipher|stripe|paypal|aws|smtp|database|services\.|auth\.|sanctum|oauth)/i',
            $key
        );
    }

    /** @return list<Node\Expr\FuncCall> */
    private function findConfigOrEnvCalls(Node\Expr $expr): array
    {
        $results = [];

        if ($expr instanceof Node\Expr\FuncCall && $this->isConfigOrEnvCall($expr)) {
            $results[] = $expr;
        }

        // Recursively search in arrays
        if ($expr instanceof Node\Expr\Array_) {
            foreach ($expr->items as $item) {
                if ($item instanceof Node\Expr\ArrayItem) {
                    $results = array_merge($results, $this->findConfigOrEnvCalls($item->value));
                }
            }
        }

        // Recursively search in method call arguments
        if ($expr instanceof Node\Expr\MethodCall) {
            foreach ($expr->getArgs() as $arg) {
                $results = array_merge($results, $this->findConfigOrEnvCalls($arg->value));
            }
        }

        // Recursively search in static call arguments
        if ($expr instanceof Node\Expr\StaticCall) {
            foreach ($expr->getArgs() as $arg) {
                $results = array_merge($results, $this->findConfigOrEnvCalls($arg->value));
            }
        }

        // Recursively search in function call arguments
        if ($expr instanceof Node\Expr\FuncCall) {
            foreach ($expr->getArgs() as $arg) {
                $results = array_merge($results, $this->findConfigOrEnvCalls($arg->value));
            }
        }

        // Recursively search in arrow function bodies: fn () => config('app.key')
        if ($expr instanceof Node\Expr\ArrowFunction) {
            $results = array_merge($results, $this->findConfigOrEnvCalls($expr->expr));
        }

        return $results;
    }

    private function isWholeModelOrCollection(Node\Expr $expr): bool
    {
        // Model::all(), Model::get(), Model::query()->get(), $model->relationship, collect([...])
        if ($expr instanceof Node\Expr\MethodCall) {
            $method = $expr->name instanceof Node\Identifier ? strtolower($expr->name->toString()) : '';
            if (in_array($method, ['all', 'get', 'pluck'], true)) {
                return true;
            }
            // Check for relationship access without constraints
            if (in_array($method, ['load', 'with'], true)) {
                return true;
            }
        }

        if ($expr instanceof Node\Expr\StaticCall) {
            $method = $expr->name instanceof Node\Identifier ? strtolower($expr->name->toString()) : '';
            if (in_array($method, ['all', 'get', 'query'], true)) {
                return true;
            }
        }

        // collect() helper
        if ($expr instanceof Node\Expr\FuncCall && $expr->name instanceof Node\Name) {
            if (strtolower($expr->name->toString()) === 'collect') {
                return true;
            }
        }

        return false;
    }
}
