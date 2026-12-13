<?php

declare(strict_types=1);

namespace Antivirus360\AstWorker;

use PhpParser\Node;
use PhpParser\Node\Expr;
use PhpParser\Node\InterpolatedStringPart;
use PhpParser\Node\Name;
use PhpParser\Node\Scalar;
use PhpParser\NodeVisitorAbstract;

/**
 * Statically folds constant expressions produced by common obfuscators.
 *
 * Only a small whitelist of pure functions is evaluated, and only with
 * constant arguments. User code is never executed.
 */
final class DeobfuscatorVisitor extends NodeVisitorAbstract
{
    private const MAX_STRING = 1048576;
    private const MAX_INPUT = 262144;

    private int $budget;
    /** @var list<array{line:int,from:string,to:string}> */
    private array $folded = [];

    public function __construct(int $budget = 1000)
    {
        $this->budget = $budget;
    }

    public function leaveNode(Node $node): ?Node
    {
        if ($this->budget <= 0) {
            return null;
        }
        if ($node instanceof Expr\BinaryOp\Concat) {
            $value = $this->constantValue($node);
            if (is_string($value)) {
                return $this->fold($node, new Scalar\String_($value, $node->getAttributes()));
            }
            return null;
        }
        if ($node instanceof Expr\FuncCall && $node->name instanceof Name) {
            $value = $this->constantValue($node);
            if (is_string($value)) {
                return $this->fold($node, new Scalar\String_($value, $node->getAttributes()));
            }
            if (is_int($value)) {
                return $this->fold($node, new Scalar\LNumber($value, $node->getAttributes()));
            }
        }
        if ($node instanceof Scalar\InterpolatedString) {
            $value = $this->encapsedValue($node);
            if ($value !== null) {
                return $this->fold($node, new Scalar\String_($value, $node->getAttributes()));
            }
        }
        return null;
    }

    /**
     * @return list<array{line:int,from:string,to:string}>
     */
    public function getFolded(): array
    {
        return $this->folded;
    }

    private function fold(Node $node, Node $replacement): Node
    {
        $this->budget--;
        $value = $replacement instanceof Scalar\String_ ? $replacement->value : (string) $replacement->value;
        $this->folded[] = [
            'line' => $node->getStartLine(),
            'from' => substr($this->shorten($node), 0, 120),
            'to' => substr(str_replace(["\r", "\n"], ' ', $value), 0, 120),
        ];
        return $replacement;
    }

    private function shorten(Node $node): string
    {
        if ($node instanceof Expr\FuncCall && $node->name instanceof Name) {
            return $node->name->toString() . '(...)';
        }
        if ($node instanceof Expr\BinaryOp\Concat) {
            return 'concatenación';
        }
        return $node->getType();
    }

    private function constantValue(Node $node): string|int|float|null
    {
        if ($node instanceof Scalar\String_) {
            return $node->value;
        }
        if ($node instanceof Scalar\LNumber) {
            return $node->value;
        }
        if ($node instanceof Scalar\DNumber) {
            return $node->value;
        }
        if ($node instanceof Expr\BinaryOp\Concat) {
            $left = $this->constantValue($node->left);
            $right = $this->constantValue($node->right);
            if (is_string($left) && is_string($right)) {
                if (strlen($left) + strlen($right) > self::MAX_STRING) {
                    return null;
                }
                return $left . $right;
            }
            return null;
        }
        if ($node instanceof Expr\FuncCall && $node->name instanceof Name) {
            return $this->callValue(strtolower($node->name->toString()), $node);
        }
        return null;
    }

    private function callValue(string $name, Expr\FuncCall $call): string|int|float|null
    {
        $values = [];
        foreach ($call->getArgs() as $arg) {
            if ($arg->unpack || $arg->name !== null) {
                return null;
            }
            $value = $this->constantValue($arg->value);
            if ($value === null) {
                return null;
            }
            $values[] = $value;
        }

        switch ($name) {
            case 'chr':
                if (count($values) === 1 && is_int($values[0]) && $values[0] >= 0 && $values[0] <= 255) {
                    return chr($values[0]);
                }
                return null;
            case 'ord':
                if (count($values) === 1 && is_string($values[0]) && $values[0] !== '') {
                    return ord($values[0][0]);
                }
                return null;
            case 'base64_decode':
                if (count($values) >= 1 && is_string($values[0]) && strlen($values[0]) <= self::MAX_INPUT) {
                    $out = base64_decode($values[0], false);
                    if ($out !== false && strlen($out) <= self::MAX_STRING) {
                        return $out;
                    }
                }
                return null;
            case 'gzinflate':
            case 'gzuncompress':
            case 'gzdecode':
                if (count($values) >= 1 && is_string($values[0]) && strlen($values[0]) <= self::MAX_INPUT) {
                    $out = @gzinflate($values[0], self::MAX_STRING);
                    if (!is_string($out) && $name === 'gzuncompress') {
                        $out = @gzuncompress($values[0], self::MAX_STRING);
                    }
                    if (!is_string($out) && $name === 'gzdecode') {
                        $out = @gzdecode($values[0], self::MAX_STRING);
                    }
                    if (is_string($out)) {
                        return $out;
                    }
                }
                return null;
            case 'str_rot13':
                if (count($values) === 1 && is_string($values[0]) && strlen($values[0]) <= self::MAX_INPUT) {
                    return str_rot13($values[0]);
                }
                return null;
            case 'hex2bin':
                if (count($values) === 1 && is_string($values[0])
                    && strlen($values[0]) % 2 === 0 && preg_match('/^[0-9a-f]+$/i', $values[0]) === 1
                    && strlen($values[0]) <= self::MAX_INPUT
                ) {
                    $out = hex2bin($values[0]);
                    if (is_string($out)) {
                        return $out;
                    }
                }
                return null;
            case 'strrev':
            case 'urldecode':
            case 'rawurldecode':
            case 'trim':
            case 'strtolower':
            case 'strtoupper':
                if (count($values) === 1 && is_string($values[0]) && strlen($values[0]) <= self::MAX_INPUT) {
                    return match ($name) {
                        'strrev' => strrev($values[0]),
                        'urldecode' => urldecode($values[0]),
                        'rawurldecode' => rawurldecode($values[0]),
                        'trim' => trim($values[0]),
                        'strtolower' => strtolower($values[0]),
                        'strtoupper' => strtoupper($values[0]),
                    };
                }
                return null;
            case 'intval':
                if (count($values) === 1) {
                    return (int) $values[0];
                }
                return null;
            case 'strval':
                if (count($values) === 1) {
                    return (string) $values[0];
                }
                return null;
        }
        return null;
    }

    private function encapsedValue(Scalar\InterpolatedString $node): ?string
    {
        $out = '';
        foreach ($node->parts as $part) {
            if ($part instanceof InterpolatedStringPart) {
                $out .= $part->value;
            } elseif ($part instanceof Scalar\String_) {
                $out .= $part->value;
            } else {
                return null;
            }
        }
        return strlen($out) <= self::MAX_STRING ? $out : null;
    }
}
