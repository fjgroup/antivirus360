<?php

declare(strict_types=1);

namespace Antivirus360\AstWorker;

use PhpParser\Error;
use PhpParser\Node\Stmt;
use PhpParser\ParserFactory;

/**
 * Turns removal candidates into byte ranges, applies them in memory and
 * validates the result with `php -l` (or the parser when exec() is disabled).
 * Nothing is written to the scanned file.
 */
final class RemovalPlanner
{
    private string $code;

    public function __construct(string $code)
    {
        $this->code = $code;
    }

    /**
     * @param list<array{node: Stmt, rule_ids: list<string>, confidence: string}> $candidates
     * @return array<string, mixed>|null
     */
    public function plan(array $candidates): ?array
    {
        $ranges = [];
        foreach ($candidates as $candidate) {
            // Solo se planifica el borrado de candidatos de confianza media o alta;
            // los de baja confianza quedan como hallazgos para revisión manual.
            if (!in_array($candidate['confidence'], ['medium', 'high'], true)) {
                continue;
            }
            $node = $candidate['node'];
            $start = $node->getStartFilePos();
            $end = $node->getEndFilePos();
            if (!is_int($start) || !is_int($end) || $start < 0 || $end < $start) {
                continue;
            }
            [$start, $end] = $this->expand($start, $end);
            $ranges[] = [
                'start' => $start,
                'end' => $end,
                'rule_ids' => $candidate['rule_ids'],
                'confidence' => $candidate['confidence'],
            ];
        }
        if ($ranges === []) {
            return null;
        }

        usort($ranges, static fn (array $a, array $b): int => $a['start'] <=> $b['start']);
        $merged = [];
        foreach ($ranges as $range) {
            $last = count($merged) - 1;
            if ($last >= 0 && $range['start'] <= $merged[$last]['end'] + 1) {
                $merged[$last]['end'] = max($merged[$last]['end'], $range['end']);
                $merged[$last]['rule_ids'] = array_values(array_unique(
                    array_merge($merged[$last]['rule_ids'], $range['rule_ids'])
                ));
                $merged[$last]['confidence'] = $this->minConfidence(
                    $merged[$last]['confidence'],
                    $range['confidence']
                );
            } else {
                $merged[] = $range;
            }
        }

        $confidence = 'high';
        foreach ($merged as &$range) {
            $range['start_line'] = substr_count($this->code, "\n", 0, $range['start']) + 1;
            $range['end_line'] = substr_count($this->code, "\n", 0, $range['end']) + 1;
            $removed = substr($this->code, $range['start'], $range['end'] - $range['start'] + 1);
            $range['removed_bytes'] = strlen($removed);
            $range['preview'] = $this->preview($removed);
            $confidence = $this->minConfidence($confidence, $range['confidence']);
        }
        unset($range);

        $proposed = $this->apply($merged);
        $lint = $this->lint($proposed);

        return [
            'ranges' => $merged,
            'lint_ok' => $lint['ok'],
            'lint_output' => $lint['output'],
            'would_empty' => $this->wouldEmpty($proposed),
            'confidence' => $confidence,
            'removed_bytes' => array_sum(array_column($merged, 'removed_bytes')),
        ];
    }

    /**
     * Extends the span over the trailing semicolon, spaces and one newline.
     *
     * @return array{0:int, 1:int}
     */
    private function expand(int $start, int $end): array
    {
        $length = strlen($this->code);
        $cursor = $end + 1;
        while ($cursor < $length && $this->code[$cursor] === ';') {
            $cursor++;
        }
        while ($cursor < $length && ($this->code[$cursor] === ' ' || $this->code[$cursor] === "\t")) {
            $cursor++;
        }
        if ($cursor < $length && $this->code[$cursor] === "\r") {
            $cursor++;
        }
        if ($cursor < $length && $this->code[$cursor] === "\n") {
            $cursor++;
        }
        return [$start, max($end, $cursor - 1)];
    }

    /**
     * @param list<array<string, mixed>> $ranges
     */
    private function apply(array $ranges): string
    {
        $out = $this->code;
        foreach (array_reverse($ranges) as $range) {
            $out = substr($out, 0, $range['start']) . substr($out, $range['end'] + 1);
        }
        return $out;
    }

    /**
     * @return array{ok: bool|null, output: string}
     */
    private function lint(string $code): array
    {
        if (!function_exists('exec')) {
            return $this->lintWithParser($code);
        }
        $tmp = tempnam(sys_get_temp_dir(), 'a360lint');
        if ($tmp === false) {
            return ['ok' => null, 'output' => 'no se pudo crear el archivo temporal'];
        }
        try {
            if (file_put_contents($tmp, $code) === false) {
                return ['ok' => null, 'output' => 'no se pudo escribir el archivo temporal'];
            }
            $output = [];
            $status = 0;
            exec(escapeshellarg(PHP_BINARY) . ' -n -l ' . escapeshellarg($tmp) . ' 2>&1', $output, $status);
            return [
                'ok' => $status === 0,
                'output' => implode("\n", array_slice($output, 0, 5)),
            ];
        } finally {
            @unlink($tmp);
        }
    }

    /**
     * Fallback when exec() is disabled in php.ini: parse the proposed code with
     * nikic/php-parser, which catches syntax errors without running anything.
     *
     * @return array{ok: bool|null, output: string}
     */
    private function lintWithParser(string $code): array
    {
        try {
            $parser = (new ParserFactory())->createForHostVersion();
            $parser->parse($code);
            return ['ok' => true, 'output' => 'validado con el parser (exec() deshabilitado)'];
        } catch (Error $e) {
            return ['ok' => false, 'output' => $e->getMessage()];
        }
    }

    private function wouldEmpty(string $code): bool
    {
        $stripped = (string) preg_replace('/<\?php|<\?=|\?>/i', '', $code);
        $stripped = (string) preg_replace('#/\*.*?\*/#s', '', $stripped);
        $stripped = (string) preg_replace('#//[^\n]*#', '', $stripped);
        return trim($stripped) === '';
    }

    private function preview(string $removed): string
    {
        $lines = preg_split('/\R/', $removed) ?: [];
        $lines = array_values(array_filter($lines, static fn (string $line): bool => trim($line) !== ''));
        $lines = array_slice($lines, 0, 3);
        return substr(implode("\n", $lines), 0, 240);
    }

    private function minConfidence(string $a, string $b): string
    {
        $rank = ['low' => 0, 'medium' => 1, 'high' => 2];
        return ($rank[$a] ?? 0) <= ($rank[$b] ?? 0) ? $a : $b;
    }
}
