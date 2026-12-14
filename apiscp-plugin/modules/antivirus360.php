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
        'vault_list' => PRIVILEGE_SITE | PRIVILEGE_USER,
        'whitelist_list' => PRIVILEGE_SITE | PRIVILEGE_USER,
        'restore' => PRIVILEGE_SITE,
        'whitelist' => PRIVILEGE_SITE,
        'whitelist_remove' => PRIVILEGE_SITE,
        'daemon_status' => PRIVILEGE_ADMIN,
        'uninstall' => PRIVILEGE_ADMIN,
    ];

    /**
     * Identificador interno del sitio (siteN), nunca el dominio.
     */
    private function siteId(): string
    {
        if (!$this->site) {
            return '';
        }
        return basename(dirname($this->domain_fs_path()));
    }

    /**
     * Estado del daemon (versión, uptime, watchdog, consumo).
     */
    public function status(): array|false
    {
        $site = $this->siteId();
        return $this->daemon('status', $site !== '' ? ['site' => $site] : []);
    }

    /**
     * Incidentes registrados para el sitio autenticado.
     */
    public function incidents(int $limit = 50): array|false
    {
        $site = $this->siteId();
        if ($site === '') {
            return [];
        }
        return $this->daemon('incidents', [
            'site' => $site,
            'limit' => max(1, min($limit, 200)),
        ]);
    }

    /**
     * Escaneo bajo demanda del sitio (o de una subruta válida).
     */
    public function scan(string $path = ''): array|false
    {
        if (!$this->site) {
            return error('el escaneo requiere una cuenta de sitio');
        }
        $base = $this->domain_fs_path();
        $target = $path !== '' ? $path : $base . '/var/www';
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
     * Copias del Vault disponibles para restaurar en el sitio.
     */
    public function vault_list(): array|false
    {
        $site = $this->siteId();
        if ($site === '') {
            return [];
        }
        return $this->daemon('vault_list', ['site' => $site]);
    }

    /**
     * Restaura un archivo desde una copia del Vault (rollback completo).
     */
    public function restore(string $incidentId): array|false
    {
        $site = $this->siteId();
        if ($site === '') {
            return error('la restauración requiere una cuenta de sitio');
        }
        if (preg_match('/^[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}$/', $incidentId) !== 1) {
            return error('identificador de incidente inválido');
        }
        return $this->daemon('restore', ['incident_id' => $incidentId, 'site' => $site]);
    }

    /**
     * Marca como falso positivo un incidente (lista blanca por ruta + hash + reglas).
     */
    public function whitelist(int $id): array|false
    {
        $site = $this->siteId();
        if ($site === '') {
            return error('la lista blanca requiere una cuenta de sitio');
        }
        $incidents = $this->daemon('incidents', ['site' => $site, 'limit' => 500]);
        if (!is_array($incidents)) {
            return error('no se pudieron leer los incidentes');
        }
        foreach ($incidents as $incident) {
            if ((int) ($incident['id'] ?? 0) === $id) {
                // Sin filtro de reglas: se aprueba ese contenido exacto (ruta + hash).
                // Las reglas evolucionan y un falso positivo no debe reaparecer con otra regla.
                return $this->daemon('whitelist_add', [
                    'path' => (string) ($incident['path'] ?? ''),
                    'site' => $site,
                    'rule_ids' => [],
                ]);
            }
        }
        return error('incidente no encontrado');
    }

    /**
     * Entradas activas de la lista blanca del sitio.
     */
    public function whitelist_list(): array|false
    {
        $site = $this->siteId();
        if ($site === '') {
            return [];
        }
        return $this->daemon('whitelist_list', ['site' => $site]);
    }

    /**
     * Elimina una entrada de la lista blanca.
     */
    public function whitelist_remove(int $id): array|false
    {
        $site = $this->siteId();
        if ($site === '') {
            return error('la lista blanca requiere una cuenta de sitio');
        }
        return $this->daemon('whitelist_remove', ['id' => $id, 'site' => $site]);
    }

    /**
     * Programa la desinstalación completa del producto (solo administrador).
     *
     * Se ejecuta unos segundos después para que esta petición termine antes de
     * retirar la app del panel. Los datos (Vault/incidentes) se conservan.
     */
    public function uninstall(): bool
    {
        $cmd = 'systemd-run --on-active=8 --collect --unit=antivirus360-uninstall '
            . '--description="Antivirus360 uninstall" /usr/local/bin/a360 uninstall --yes';
        $proc = \Util_Process::exec($cmd);
        if (empty($proc['success'])) {
            $detail = trim((string) ($proc['stderr'] ?? '') . ' ' . (string) ($proc['output'] ?? ''));
            return error('no se pudo programar la desinstalación: %s', $detail ?: 'error desconocido');
        }
        info('Desinstalación programada: el panel y el daemon se retirarán en unos segundos.');
        return true;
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
