<?php

declare(strict_types=1);

namespace Hoseininjast\SecurityScan\Support;

use PhpParser\Node;

/**
 * Shared heuristics for spotting expressions that hand whole Eloquent models, model
 * collections or full result sets to the front-end. Used by LSS123 (Inertia::share)
 * and LSS124 (Inertia::render).
 *
 * The receiver matters: `Post::where(...)->get()` and `$post->comments()->get()` return
 * whole models, while `$request->session()->get('status')`, `Cache::get()` or
 * `collect([...])` do not. Flagging the latter would bury the real findings in noise
 * on stock Laravel applications.
 */
final class EloquentData
{
    /** Methods that build an Eloquent / query builder chain before the fetch call. */
    private const QUERY_METHODS = [
        'query', 'where', 'orwhere', 'wherein', 'wherenotin', 'wherebetween', 'wherenull',
        'wherenotnull', 'wheredate', 'wheremonth', 'whereyear', 'wherehas', 'wheredoesnthave',
        'orwherehas', 'with', 'withcount', 'orderby', 'latest', 'oldest', 'limit', 'take',
        'skip', 'offset', 'select', 'addselect', 'distinct', 'groupby', 'having', 'join',
        'leftjoin', 'rightjoin', 'from', 'search', 'filter', 'when', 'unless',
    ];

    /** Methods that fetch every column of a table or collection. */
    private const FETCH_METHODS = ['all', 'get', 'pluck'];

    /** Facades and helper classes whose get()/all() methods never return Eloquent data. */
    private const NON_MODEL_STATIC_CLASSES = [
        'app', 'arr', 'artisan', 'auth', 'blade', 'broadcast', 'bus', 'cache', 'concurrency',
        'config', 'cookie', 'crypt', 'date', 'db', 'event', 'file', 'gate', 'hash', 'http',
        'image', 'lang', 'log', 'mail', 'notification', 'number', 'password', 'process',
        'queue', 'ratelimiter', 'redirect', 'request', 'response', 'route', 'schema',
        'session', 'sleep', 'storage', 'str', 'url', 'validator', 'view', 'vite',
    ];

    /** Request/session/config chain methods whose ->get()/->all() never returns models. */
    private const NON_MODEL_METHODS = [
        'session', 'input', 'cookie', 'header', 'headers', 'config', 'cache', 'storage',
        'file', 'response', 'redirect', 'view', 'route', 'routes', 'validator', 'validation',
        'errors',
    ];

    /** Helper functions whose chains do not return Eloquent data. */
    private const NON_MODEL_FUNCTIONS = [
        'session', 'config', 'cache', 'cookie', 'request', 'old', 'url', 'route', 'storage',
        'file', 'response', 'redirect', 'view', 'validator', 'now', 'today',
    ];

    public static function isWholeModelOrCollection(Node\Expr $expr): bool
    {
        if ($expr instanceof Node\Expr\MethodCall) {
            $method = self::methodName($expr);

            // $post->load('comments') returns the model with every attribute intact.
            if ($method === 'load') {
                return true;
            }

            if (! in_array($method, self::FETCH_METHODS, true)) {
                return false;
            }

            return self::receiverFetchesModels($expr->var);
        }

        if ($expr instanceof Node\Expr\StaticCall) {
            $method = $expr->name instanceof Node\Identifier ? strtolower($expr->name->toString()) : '';

            return in_array($method, ['all', 'get', 'query'], true) && self::isModelClass($expr->class);
        }

        // collect(Model::all()) keeps whole models; collect([...]) and collect($values) do not.
        if ($expr instanceof Node\Expr\FuncCall
            && $expr->name instanceof Node\Name
            && strtolower($expr->name->toString()) === 'collect'
        ) {
            foreach ($expr->getArgs() as $arg) {
                if (self::isWholeModelOrCollection($arg->value)) {
                    return true;
                }
            }
        }

        return false;
    }

    /**
     * $request->user(), request()->user(), auth()->user() and Auth::user() return the whole
     * authenticated User model. ->only()/->except() narrowed values are a different outer
     * method call and are not matched; closures are unwrapped because Inertia resolves them.
     */
    public static function isWholeUserModel(Node\Expr $expr): bool
    {
        if ($expr instanceof Node\Expr\ArrowFunction) {
            return self::isWholeUserModel($expr->expr);
        }

        if ($expr instanceof Node\Expr\Closure) {
            foreach ($expr->stmts as $stmt) {
                if ($stmt instanceof Node\Stmt\Return_ && $stmt->expr !== null) {
                    return self::isWholeUserModel($stmt->expr);
                }
            }

            return false;
        }

        if ($expr instanceof Node\Expr\MethodCall) {
            if (self::methodName($expr) !== 'user') {
                return false;
            }

            $receiver = $expr->var;

            if ($receiver instanceof Node\Expr\Variable && is_string($receiver->name)) {
                return str_contains(strtolower($receiver->name), 'request');
            }

            return $receiver instanceof Node\Expr\FuncCall
                && $receiver->name instanceof Node\Name
                && in_array(strtolower($receiver->name->toString()), ['request', 'auth'], true);
        }

        if ($expr instanceof Node\Expr\StaticCall) {
            return $expr->name instanceof Node\Identifier
                && strtolower($expr->name->toString()) === 'user'
                && $expr->class instanceof Node\Name
                && self::classBasename($expr->class) === 'auth';
        }

        return false;
    }

    /** Whether a ->get()/->all()/->pluck() receiver is an Eloquent query or model chain. */
    private static function receiverFetchesModels(Node\Expr $receiver): bool
    {
        if ($receiver instanceof Node\Expr\StaticCall) {
            return self::isModelClass($receiver->class);
        }

        if ($receiver instanceof Node\Expr\MethodCall) {
            // Post::where(...)->get(), Post::query()->get()
            if (in_array(self::methodName($receiver), self::QUERY_METHODS, true)) {
                return true;
            }

            // Relationship access such as $post->comments()->get() returns whole models,
            // but request/session/config chains do not.
            return ! self::isKnownNonModelChain($receiver);
        }

        return false;
    }

    private static function isKnownNonModelChain(Node\Expr $expr): bool
    {
        $current = $expr;

        for ($depth = 0; $depth < 10; $depth++) {
            if ($current instanceof Node\Expr\MethodCall) {
                if (in_array(self::methodName($current), self::NON_MODEL_METHODS, true)) {
                    return true;
                }

                $current = $current->var;

                continue;
            }

            if ($current instanceof Node\Expr\StaticCall) {
                return ! self::isModelClass($current->class);
            }

            if ($current instanceof Node\Expr\FuncCall) {
                return $current->name instanceof Node\Name
                    && in_array(strtolower($current->name->toString()), self::NON_MODEL_FUNCTIONS, true);
            }

            return false;
        }

        return false;
    }

    private static function isModelClass(?Node $class): bool
    {
        if (! $class instanceof Node\Name) {
            return false;
        }

        return ! in_array(self::classBasename($class), self::NON_MODEL_STATIC_CLASSES, true);
    }

    private static function classBasename(Node\Name $class): string
    {
        $name = strtolower($class->toString());
        $position = strrpos($name, '\\');

        return $position === false ? $name : substr($name, $position + 1);
    }

    private static function methodName(Node\Expr\MethodCall|Node\Expr\StaticCall $call): string
    {
        return $call->name instanceof Node\Identifier ? strtolower($call->name->toString()) : '';
    }
}
