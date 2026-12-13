<?php

declare(strict_types=1);

namespace Antivirus360\AstWorker;

use PhpParser\Error;
use PhpParser\NodeTraverser;
use PhpParser\Parser;
use PhpParser\ParserFactory;

final class Analyzer
{
    private int $maxSize;
    private Parser $parser;

    public function __construct(int $maxSize = 10 * 1024 * 1024)
    {
        $this->maxSize = $maxSize;
        $this->parser = (new ParserFactory())->createForHostVersion();
    }

    /**
     * @return array<string, mixed>
     */
    public function analyze(string $code, string $path = ''): array
    {
        if (strlen($code) > $this->maxSize) {
            throw new \RuntimeException('archivo demasiado grande para el worker AST');
        }

        $result = [
            'path' => $path,
            'size' => strlen($code),
            'parse_error' => null,
            'findings' => [],
            'folded' => [],
            'removal' => null,
        ];

        try {
            $stmts = $this->parser->parse($code);
        } catch (Error $e) {
            $result['parse_error'] = $e->getMessage();
            return $result;
        }
        if ($stmts === null) {
            $result['parse_error'] = 'el parser no devolvió un AST';
            return $result;
        }

        // Pass 1: static constant folding (never executes untrusted code).
        $deobfuscator = new DeobfuscatorVisitor(1000);
        $foldTraverser = new NodeTraverser();
        $foldTraverser->addVisitor($deobfuscator);
        $stmts = $foldTraverser->traverse($stmts);

        // Pass 2: detection over the folded AST.
        $detector = new MalwareDetectorVisitor($code);
        $detectTraverser = new NodeTraverser();
        $detectTraverser->addVisitor($detector);
        $detectTraverser->traverse($stmts);

        $result['findings'] = $detector->getFindings();
        $result['folded'] = $deobfuscator->getFolded();

        $planner = new RemovalPlanner($code);
        $result['removal'] = $planner->plan($detector->getRemovalCandidates());

        return $result;
    }
}
