<?php

declare(strict_types=1);

namespace Hoseininjast\SecurityScan\Support;

use PhpParser\Node;
use WeakMap;
use Hoseininjast\SecurityScan\ScanContext;

/**
 * Discovers Eloquent models by parsing source files (never by loading the classes) and resolves
 * their effective $fillable / $guarded declarations through the inheritance chain.
 */
final class EloquentModels
{
    private const ELOQUENT_ROOTS = [
        'Illuminate\\Database\\Eloquent\\Model',
        'Illuminate\\Foundation\\Auth\\User',
        'Illuminate\\Database\\Eloquent\\Relations\\Pivot',
        'Illuminate\\Database\\Eloquent\\Relations\\MorphPivot',
    ];

    /** @var WeakMap<ScanContext, list<ModelInfo>>|null */
    private static ?WeakMap $cache = null;

    /** @var array<string, array{file: string, node: Node\Stmt\Class_}|null> */
    private array $classes = [];

    private function __construct(private readonly ScanContext $context) {}

    /** @return list<ModelInfo> */
    public static function discover(ScanContext $context): array
    {
        self::$cache ??= new WeakMap;

        return self::$cache[$context] ??= (new self($context))->find();
    }

    /** @return list<ModelInfo> */
    private function find(): array
    {
        $candidates = [];

        foreach ($this->context->parser->phpFiles($this->context->modelPaths) as $file) {
            foreach (Ast::classes($this->context->parser->parseFile($file) ?? []) as $class) {
                $name = Ast::className($class);
                $this->classes[$name] = ['file' => $file, 'node' => $class];
                $candidates[] = $name;
            }
        }

        $models = [];

        foreach ($candidates as $name) {
            $chain = $this->eloquentChain($name);

            if ($chain === null) {
                continue;
            }

            $models[] = $this->resolve($name, $chain);
        }

        return $models;
    }

    /**
     * Ancestor chain (self first) if the class is an Eloquent model, otherwise null.
     *
     * @return list<string>|null
     */
    private function eloquentChain(string $name): ?array
    {
        $chain = [];
        $current = $name;

        for ($depth = 0; $depth < 15; $depth++) {
            if (in_array($current, self::ELOQUENT_ROOTS, true)) {
                return $chain;
            }

            $info = $this->classInfo($current);

            if ($info === null || $info['node']->extends === null) {
                return null;
            }

            $chain[] = $current;
            $current = $info['node']->extends->toString();
        }

        return null;
    }

    /** @param  list<string>  $chain */
    private function resolve(string $name, array $chain): ModelInfo
    {
        $fillable = null;
        $guarded = null;
        $declaredIn = null;

        foreach ($chain as $class) {
            $info = $this->classInfo($class);

            if ($info === null) {
                continue;
            }

            foreach (Ast::attributeNames($info['node']) as $attribute) {
                $short = strtolower((string) substr($attribute, (int) strrpos('\\'.$attribute, '\\')));

                if ($short === 'unguarded' && $guarded === null) {
                    $guarded = ['state' => 'empty', 'class' => $class];
                } elseif ($short === 'guarded' && $guarded === null) {
                    $guarded = ['state' => 'set', 'class' => $class];
                } elseif ($short === 'fillable' && $fillable === null) {
                    $fillable = ['state' => 'set', 'class' => $class];
                }
            }

            $properties = Ast::properties($info['node']);

            if ($guarded === null && array_key_exists('guarded', $properties)) {
                $guarded = ['state' => Ast::isEmptyArray($properties['guarded']) ? 'empty' : 'set', 'class' => $class];
            }

            if ($fillable === null && array_key_exists('fillable', $properties)) {
                $fillable = ['state' => Ast::isEmptyArray($properties['fillable']) ? 'empty' : 'set', 'class' => $class];
            }
        }

        $node = $this->classes[$name]['node'] ?? null;
        $declaredIn = $guarded['class'] ?? null;

        return new ModelInfo(
            class: $name,
            file: $this->classes[$name]['file'] ?? '',
            line: $node?->getStartLine() ?? 0,
            abstract: $node?->isAbstract() ?? false,
            fillable: $fillable['state'] ?? null,
            guarded: $guarded['state'] ?? null,
            guardedDeclaredIn: $declaredIn,
            guardedDeclaredInFile: $declaredIn !== null ? ($this->classes[$declaredIn]['file'] ?? null) : null,
        );
    }

    /** @return array{file: string, node: Node\Stmt\Class_}|null */
    private function classInfo(string $class): ?array
    {
        if (array_key_exists($class, $this->classes)) {
            return $this->classes[$class];
        }

        $file = $this->context->classes->fileFor($class);

        if ($file === null) {
            return $this->classes[$class] = null;
        }

        foreach (Ast::classes($this->context->parser->parseFile($file) ?? []) as $node) {
            if (Ast::className($node) === $class) {
                return $this->classes[$class] = ['file' => $file, 'node' => $node];
            }
        }

        return $this->classes[$class] = null;
    }
}
