<?php

declare(strict_types=1);

/**
 * Antivirus360 backend module.
 *
 * The only privileged piece of the panel integration: it talks to the
 * antivirus360d daemon over a Unix socket. It never runs shell commands,
 * touches the database or reads the filesystem directly.
 */
class Antivirus360_Module extends Module_Skeleton
{
    // /.socket es visible dentro del jail de ApisCP (como MySQL o PHP).
    public const DAEMON_SOCKET = '/.socket/antivirus360/daemon.sock';

    protected $exportedFunctions = [
        '*' => PRIVILEGE_SITE | PRIVILEGE_USER,
        'status' => PRIVILEGE_SITE | PRIVILEGE_USER | PRIVILEGE_ADMIN,
        'incidents' => PRIVILEGE_SITE | PRIVILEGE_USER | PRIVILEGE_ADMIN,
        'scan' => PRIVILEGE_SITE | PRIVILEGE_ADMIN,
        'daemon_status' => PRIVILEGE_ADMIN,
    ];

    /**
     * Estado del daemon (versión, uptime, watchdog, consumo).
     */
    public function status(): array|false
    {
        return $this->daemon('status');
    }

    /**
     * Incidentes registrados para el sitio autenticado.
     */
    public function incidents(int $limit = 50): array|false
    {
        return $this->daemon('incidents', [
            'site' => $this->site,
            'limit' => max(1, min($limit, 200)),
        ]);
    }

    /**
     * Escaneo bajo demanda del sitio (o de una subruta válida).
     */
    public function scan(string $path = ''): array|false
    {
        $base = '/home/virtual/' . $this->site;
        $target = $path !== '' ? $path : $base . '/fst/var/www';
        $real = realpath($target);
        $baseReal = realpath($base);
        if ($real === false || $baseReal === false) {
            return error('la ruta no existe');
        }
        if ($real !== $baseReal && !str_starts_with($real, $baseReal . DIRECTORY_SEPARATOR)) {
            return error('ruta fuera del sitio');
        }
        return $this->daemon('scan', ['path' => $real]);
    }

    /**
     * Estado del daemon para el administrador.
     */
    public function daemon_status(): array|false
    {
        return $this->daemon('status');
    }

    /**
     * @param array<string, mixed> $params
     */
    private function daemon(string $command, array $params = []): array|false
    {
        $payload = json_encode(['cmd' => $command] + $params);
        if ($payload === false) {
            return error('no se pudo serializar la petición al daemon');
        }
        $errno = 0;
        $errstr = '';
        $socket = @stream_socket_client(
            'unix://' . self::DAEMON_SOCKET,
            $errno,
            $errstr,
            3
        );
        if ($socket === false) {
            return ['error' => 'no se pudo conectar al daemon: ' . ($errstr ?: 'socket cerrado')];
        }
        try {
            // Un escaneo completo puede tardar minutos; el daemon responde al terminar.
            stream_set_timeout($socket, 300);
            if (fwrite($socket, $payload . "\n") === false) {
                return error('no se pudo enviar la petición al daemon');
            }
            $response = fgets($socket);
        } finally {
            fclose($socket);
        }
        if ($response === false) {
            return ['error' => 'el daemon no respondió'];
        }
        $decoded = json_decode($response, true);
        if (!is_array($decoded)) {
            return ['error' => 'respuesta inválida del daemon'];
        }
        if (empty($decoded['ok'])) {
            return ['error' => (string) ($decoded['error'] ?? 'error del daemon')];
        }
        return is_array($decoded['data'] ?? null) ? $decoded['data'] : [];
    }
}
