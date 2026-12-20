<?php

declare(strict_types=1);

use Antivirus360\AstWorker\Analyzer;

require __DIR__ . '/../vendor/autoload.php';

error_reporting(E_ALL);
ini_set('display_errors', 'stderr');

function respond(array $payload): void
{
    $json = json_encode(
        $payload,
        JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE
    );
    fwrite(STDOUT, $json . "\n");
    fflush(STDOUT);
}

$maxSize = 10 * 1024 * 1024;
foreach (array_slice($argv, 1) as $arg) {
    if (str_starts_with($arg, '--max-size=')) {
        $maxSize = max(1, (int) substr($arg, 11));
    }
}

$analyzer = new Analyzer($maxSize);

while (($line = fgets(STDIN)) !== false) {
    $line = trim($line);
    if ($line === '') {
        continue;
    }
    $request = json_decode($line, true);
    if (!is_array($request)) {
        respond(['id' => null, 'ok' => false, 'error' => 'JSON inválido']);
        continue;
    }
    $id = $request['id'] ?? null;
    $cmd = (string) ($request['cmd'] ?? '');

    try {
        if ($cmd === 'ping') {
            respond([
                'id' => $id,
                'ok' => true,
                'data' => ['pong' => true, 'php' => PHP_VERSION],
            ]);
        } elseif ($cmd === 'shutdown') {
            respond(['id' => $id, 'ok' => true, 'data' => ['bye' => true]]);
            break;
        } elseif ($cmd === 'analyze') {
            $content = null;
            if (isset($request['content_b64'])) {
                $content = base64_decode((string) $request['content_b64'], true);
                if ($content === false) {
                    throw new RuntimeException('content_b64 inválido');
                }
            } elseif (isset($request['path'])) {
                $path = (string) $request['path'];
                if ($path === '' || is_link($path) || !is_file($path)) {
                    throw new RuntimeException("no existe o enlace rechazado: {$path}");
                }
                $size = @filesize($path);
                if ($size === false || $size > $maxSize) {
                    throw new RuntimeException("archivo demasiado grande o ilegible: {$path}");
                }
                $content = @file_get_contents($path, false, null, 0, $maxSize + 1);
                if ($content === false || strlen($content) > $maxSize) {
                    throw new RuntimeException("no se pudo leer o excede el tamaño máximo: {$path}");
                }
            }
            if ($content === null) {
                throw new RuntimeException('falta content_b64 o path');
            }
            $data = $analyzer->analyze($content, (string) ($request['path'] ?? ''));
            respond(['id' => $id, 'ok' => true, 'data' => $data]);
        } else {
            throw new RuntimeException("comando desconocido: {$cmd}");
        }
    } catch (Throwable $e) {
        respond(['id' => $id, 'ok' => false, 'error' => $e->getMessage()]);
    }
}
