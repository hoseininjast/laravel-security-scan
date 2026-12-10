<?php

declare(strict_types=1);

namespace YourVendor\SecurityScan\Support;

use PhpParser\Error;
use PhpParser\Node;
use PhpParser\NodeTraverser;
use PhpParser\NodeVisitor\NameResolver;
use PhpParser\Parser;
use PhpParser\ParserFactory;
use Symfony\Component\Finder\Finder;

/**
 * Parses PHP files into name-resolved ASTs. Files are only read, never included or executed.
 */
final class CodeParser
{
    private ?Parser $parser = null;

    /** @var array<string, list<Node>|null> */
    private array $cache = [];

    /** @return list<Node>|null null when the file cannot be read or parsed */
    public function parseFile(string $path): ?array
    {
        if (array_key_exists($path, $this->cache)) {
            return $this->cache[$path];
        }

        $code = is_file($path) ? @file_get_contents($path) : false;

        return $this->cache[$path] = $code === false ? null : $this->parseCode($code);
    }

    /** @return list<Node>|null */
    public function parseCode(string $code): ?array
    {
        try {
            $ast = $this->parser()->parse($code);
        } catch (Error) {
            return null;
        }

        if ($ast === null) {
            return null;
        }

        $traverser = new NodeTraverser;
        $traverser->addVisitor(new NameResolver);

        /** @var list<Node> */
        return $traverser->traverse($ast);
    }

    /**
     * All PHP files below the given directories, skipping vendor/node_modules.
     *
     * @param  list<string>  $directories
     * @return list<string>
     */
    public function phpFiles(array $directories): array
    {
        $directories = array_values(array_filter($directories, 'is_dir'));

        if ($directories === []) {
            return [];
        }

        $finder = (new Finder)->files()->name('*.php')->in($directories)
            ->exclude(['vendor', 'node_modules'])->ignoreUnreadableDirs()->sortByName();

        $files = [];
        foreach ($finder as $file) {
            $files[] = $file->getRealPath() ?: $file->getPathname();
        }

        return array_values(array_unique($files));
    }

    private function parser(): Parser
    {
        if ($this->parser !== null) {
            return $this->parser;
        }

        $factory = new ParserFactory;

        // nikic/php-parser v5
        if (method_exists($factory, 'createForNewestSupportedVersion')) {
            return $this->parser = $factory->createForNewestSupportedVersion();
        }

        // nikic/php-parser v4
        /** @phpstan-ignore-next-line */
        return $this->parser = $factory->create(ParserFactory::PREFER_PHP7);
    }
}
