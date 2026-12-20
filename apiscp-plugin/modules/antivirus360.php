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

    // El instalador sustituye estos marcadores por el token HMAC exclusivo del
    // panel (/etc/antivirus360/panel.token) y su identificador de clave ("panel").
    private const HMAC_SECRET = '__A360_HMAC_SECRET__';
    private const KEY_ID = '__A360_KEY_ID__';

    protected $exportedFunctions = [
        '*' => PRIVILEGE_SITE,
        'status' => PRIVILEGE_SITE | PRIVILEGE_ADMIN,
        'incidents' => PRIVILEGE_SITE | PRIVILEGE_ADMIN,
        'scan' => PRIVILEGE_SITE | PRIVILEGE_ADMIN,
        'scan_start' => PRIVILEGE_SITE | PRIVILEGE_ADMIN,
        'job_status' => PRIVILEGE_SITE | PRIVILEGE_ADMIN,
        'cms_verify' => PRIVILEGE_SITE | PRIVILEGE_ADMIN,
        'db_scan' => PRIVILEGE_SITE | PRIVILEGE_ADMIN,
        'db_apply' => PRIVILEGE_ADMIN,
        'vault_list' => PRIVILEGE_SITE | PRIVILEGE_ADMIN,
        'vault_diff' => PRIVILEGE_SITE | PRIVILEGE_ADMIN,
        'whitelist_list' => PRIVILEGE_SITE,
        'restore' => PRIVILEGE_SITE | PRIVILEGE_ADMIN,
        'whitelist' => PRIVILEGE_SITE,
        'whitelist_remove' => PRIVILEGE_SITE,
        'clean' => PRIVILEGE_SITE | PRIVILEGE_ADMIN,
        'compare_sites' => PRIVILEGE_ADMIN,
        'comparison_runs' => PRIVILEGE_ADMIN,
        'comparison_rows' => PRIVILEGE_ADMIN,
        'learn_hash' => PRIVILEGE_ADMIN,
        'hash_blacklist' => PRIVILEGE_ADMIN,
        'unlearn_hash' => PRIVILEGE_ADMIN,
        'daemon_status' => PRIVILEGE_ADMIN,
        'restart' => PRIVILEGE_ADMIN,
        'update' => PRIVILEGE_ADMIN,
        'host_audit' => PRIVILEGE_ADMIN,
        'waf_events' => PRIVILEGE_SITE | PRIVILEGE_ADMIN,
        'waf_rules' => PRIVILEGE_ADMIN,
        'waf_rule' => PRIVILEGE_ADMIN,
        'fortify' => PRIVILEGE_SITE,
        'notify_settings' => PRIVILEGE_ADMIN,
        'notify_save' => PRIVILEGE_ADMIN,
        'notify_test' => PRIVILEGE_ADMIN,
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
        $result = $this->daemon('status', $site !== '' ? ['site' => $site] : []);
        if (is_array($result) && !isset($result['error'])) {
            $result['site'] = $site;
        }
        return $result;
    }

    /**
     * Incidentes registrados para el sitio autenticado.
     */
    public function incidents(int $limit = 50): array|false
    {
        $site = $this->siteId();
        $params = ['limit' => max(1, min($limit, 200))];
        // Sin sitio (administrador) el daemon devuelve los incidentes de todas
        // las cuentas; un usuario de sitio solo ve los de la suya.
        if ($site !== '') {
            $params['site'] = $site;
        }
        return $this->daemon('incidents', $params);
    }

    /**
     * Valida y resuelve una ruta de escaneo dentro de la cuenta del sitio.
     */
    private function resolveSiteScanPath(string $path = ''): string|false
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
        return $real;
    }

    /**
     * Escaneo bajo demanda del sitio (o de una subruta válida).
     */
    public function scan(string $path = ''): array|false
    {
        $real = $this->resolveSiteScanPath($path);
        if ($real === false) {
            return false;
        }
        return $this->daemon('scan', ['path' => $real]);
    }

    /**
     * Inicia un escaneo asíncrono en segundo plano y devuelve su job_id.
     */
    public function scan_start(string $path = ''): array|false
    {
        $real = $this->resolveSiteScanPath($path);
        if ($real === false) {
            return false;
        }
        return $this->daemon('scan_start', ['path' => $real]);
    }

    /**
     * Consulta el estado y progreso de un trabajo en curso.
     */
    public function job_status(string $jobId): array|false
    {
        if (preg_match('/^[a-f0-9]{8,64}$/i', $jobId) !== 1) {
            return error('identificador de trabajo inválido');
        }
        return $this->daemon('job_status', ['job_id' => strtolower($jobId)]);
    }

    /**
     * Verifica la integridad del CMS del sitio (WordPress por checksums).
     */
    public function cms_verify(): array|false
    {
        if (!$this->site) {
            return error('la verificación requiere una cuenta de sitio');
        }
        return $this->daemon('cms_verify', ['site' => $this->siteId(), 'addons' => true]);
    }

    /**
     * Escanea la base de datos del CMS del sitio (solo lectura).
     */
    public function db_scan(): array|false
    {
        if (!$this->site) {
            return error('el escaneo requiere una cuenta de sitio');
        }
        return $this->daemon('db_scan', ['site' => $this->siteId()]);
    }

    /**
     * Limpia una fila detectada, identificada por el hash del valor original.
     */
    public function db_apply(string $sha256): array|false
    {
        if (!$this->site) {
            return error('la limpieza requiere una cuenta de sitio');
        }
        if (!preg_match('/^[a-f0-9]{64}$/i', $sha256)) {
            return error('hash de la fila inválido');
        }
        return $this->daemon('db_apply', [
            'site' => $this->siteId(),
            'sha256' => strtolower($sha256),
        ]);
    }

    /**
     * Copias del Vault disponibles para restaurar en el sitio.
     */
    public function vault_list(): array|false
    {
        $site = $this->siteId();
        // Sin sitio (administrador) el daemon devuelve las copias de todas las cuentas.
        return $this->daemon('vault_list', $site !== '' ? ['site' => $site] : []);
    }

    /**
     * Restaura un archivo o una fila de BD desde una copia del Vault (rollback completo).
     */
    public function restore(string $incidentId): array|false
    {
        if (preg_match('/^[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}$/', $incidentId) !== 1) {
            return error('identificador de incidente inválido');
        }
        $site = $this->siteId();
        $params = ['incident_id' => $incidentId];
        if ($site !== '') {
            $params['site'] = $site;
        }
        return $this->daemon('restore', $params);
    }

    /**
     * Diff (patch.diff) de una copia del Vault, para revisarlo antes de restaurar.
     */
    public function vault_diff(string $incidentId): array|false
    {
        if (preg_match('/^[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}$/', $incidentId) !== 1) {
            return error('identificador de incidente inválido');
        }
        $site = $this->siteId();
        $params = ['incident_id' => $incidentId];
        if ($site !== '') {
            $params['site'] = $site;
        }
        return $this->daemon('vault_diff', $params);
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
        if (!is_array($incidents) || isset($incidents['error'])) {
            return error(
                'no se pudieron leer los incidentes: %s',
                is_array($incidents) ? ($incidents['error'] ?? 'error desconocido') : 'daemon no disponible'
            );
        }
        foreach ($incidents as $incident) {
            if ((int) ($incident['id'] ?? 0) === $id) {
                // Sin filtro de reglas: se aprueba ese contenido exacto (ruta + hash).
                // Las reglas evolucionan y un falso positivo no debe reaparecer con otra regla.
                $params = [
                    'path' => (string) ($incident['path'] ?? ''),
                    'site' => $site,
                    'rule_ids' => [],
                ];
                // Hash del momento de la detección: evita aprobar contenido cambiado (TOCTOU).
                $digest = (string) ($incident['sha256'] ?? '');
                if (preg_match('/^[0-9a-fA-F]{64}$/', $digest) === 1) {
                    $params['sha256'] = $digest;
                }
                return $this->daemon('whitelist_add', $params);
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
     * Limpia el código malicioso extirpable de un incidente (AST de alta
     * confianza) guardando antes una copia en el Vault.
     */
    public function clean(int $id): bool
    {
        $site = $this->siteId();
        $params = ['limit' => 500];
        if ($site !== '') {
            $params['site'] = $site;
        }
        $incidents = $this->daemon('incidents', $params);
        if (!is_array($incidents) || isset($incidents['error'])) {
            return error(
                'no se pudieron leer los incidentes: %s',
                is_array($incidents) ? ($incidents['error'] ?? 'error desconocido') : 'daemon no disponible'
            );
        }
        $target = null;
        foreach ($incidents as $incident) {
            if ((int) ($incident['id'] ?? 0) === $id) {
                $target = $incident;
                break;
            }
        }
        if ($target === null) {
            return error('incidente no encontrado');
        }
        $cleanParams = ['path' => (string) ($target['path'] ?? '')];
        $digest = (string) ($target['sha256'] ?? '');
        if (preg_match('/^[0-9a-fA-F]{64}$/', $digest) === 1) {
            $cleanParams['sha256'] = strtolower($digest);
        }
        $result = $this->daemon('clean', $cleanParams);
        if (!is_array($result) || isset($result['error'])) {
            return error(
                'No se pudo limpiar: %s',
                is_array($result) ? ($result['error'] ?? 'error desconocido') : 'daemon no disponible'
            );
        }
        $applied = (array) ($result['applied'] ?? []);
        if ($applied) {
            $ids = array_values(array_filter(array_map(
                static fn ($item): string => (string) ($item['incident_id'] ?? ''),
                $applied
            )));
            info(
                'Limpieza aplicada en %d archivo(s). Copia en el Vault: %s. Si algo se rompió, restaura desde el Vault.',
                count($applied),
                $ids ? implode(', ', $ids) : '-'
            );
        } else {
            $skipped = (array) ($result['skipped'] ?? []);
            info(
                'No se aplicó limpieza automática: %s',
                (string) ($skipped[0]['reason'] ?? 'no hay una extirpación segura para este archivo')
            );
        }
        if (!empty($result['errors'])) {
            error('Errores durante la limpieza: %s', implode('; ', (array) $result['errors']));
        }
        return true;
    }

    /**
     * Compara A360 y ClamAV sobre los archivos web reales de los sitios.
     */
    public function compare_sites(): array|false
    {
        return $this->daemon('compare_sites');
    }

    /**
     * Ejecuciones de comparación guardadas (más recientes primero).
     */
    public function comparison_runs(): array|false
    {
        return $this->daemon('comparison_runs');
    }

    /**
     * Filas de una ejecución de comparación.
     */
    public function comparison_rows(string $runId): array|false
    {
        if ($runId === '') {
            return [];
        }
        if (preg_match('/^[A-Za-z0-9._-]{1,128}$/', $runId) !== 1) {
            return error('identificador de ejecución inválido');
        }
        return $this->daemon('comparison_rows', ['run_id' => $runId]);
    }

    /**
     * Marca el hash de una muestra del corpus para que A360 la reconozca.
     */
    public function learn_hash(string $path): array|false
    {
        if ($path === '') {
            return error('falta la ruta');
        }
        return $this->daemon('learn_hash', ['path' => $path]);
    }

    /**
     * Hashes aprendidos desde el panel.
     */
    public function hash_blacklist(): array|false
    {
        return $this->daemon('hash_blacklist');
    }

    /**
     * Elimina un hash aprendido.
     */
    public function unlearn_hash(int $id): array|false
    {
        return $this->daemon('unlearn_hash', ['id' => $id]);
    }

    /**
     * Eventos WAF (ModSecurity A360 y Snuffleupagus) del sitio o de todo el servidor.
     */
    public function waf_events(int $limit = 100): array|false
    {
        $site = $this->siteId();
        $params = ['limit' => max(1, min($limit, 500))];
        if ($site !== '') {
            $params['site'] = $site;
        }
        return $this->daemon('waf_events', $params);
    }

    /**
     * Restringe la escritura del servidor web en el sitio (webapp:fortify).
     */
    public function fortify(string $docroot = ''): bool
    {
        if (!$this->site) {
            return error('la fortificación requiere una cuenta de sitio');
        }
        $base = realpath($this->domain_fs_path());
        if ($base === false) {
            return error('no se encontró la raíz del sitio');
        }
        $www = $base . '/var/www';
        $targets = [];
        if ($docroot !== '') {
            if (preg_match('#^/var/www/[A-Za-z0-9_.-]+$#', $docroot) !== 1) {
                return error('ruta de fortificación inválida');
            }
            $baseName = basename($docroot);
            if ($baseName === '.' || $baseName === '..') {
                return error('ruta de fortificación inválida');
            }
            $candidate = $www . '/' . $baseName;
            if (!is_dir($candidate) || is_link($candidate)) {
                return error('la carpeta indicada no existe');
            }
            $targets[] = $docroot;
        } elseif (is_dir($www) && !is_link($www)) {
            if (is_dir($www . '/html') && !is_link($www . '/html')) {
                $targets[] = '/var/www/html';
            }
            $appMarkers = ['wp-config.php', 'wp-includes', 'configuration.php', 'artisan', 'composer.json', 'index.php'];
            foreach (@scandir($www) ?: [] as $entry) {
                if ($entry === '.' || $entry === '..' || $entry === 'html') {
                    continue;
                }
                if (preg_match('/^[A-Za-z0-9_.-]+$/', $entry) !== 1) {
                    continue;
                }
                $full = $www . '/' . $entry;
                if (!is_dir($full) || is_link($full)) {
                    continue;
                }
                foreach ($appMarkers as $marker) {
                    if (file_exists($full . '/' . $marker)) {
                        $targets[] = '/var/www/' . $entry;
                        break;
                    }
                }
            }
        }
        if (!$targets) {
            $targets[] = '/var/www/html';
        }
        $ok = false;
        foreach ($targets as $target) {
            if (\cmd('webapp_fortify', $this->domain, $target)) {
                $ok = true;
            }
        }
        if (!$ok) {
            // El comando de ApisCP ya dejó el motivo en el buffer de mensajes.
            return false;
        }
        info('Permisos del sitio fortificados: el servidor web ya no puede escribir en la app.');
        return true;
    }

    /**
     * Reglas WAF del sitio y cuáles están desactivadas por falso positivo.
     */
    public function waf_rules(): array|false
    {
        $site = $this->siteId();
        if ($site === '') {
            return error('requiere una cuenta de sitio');
        }
        return $this->daemon('waf_rules', ['site' => $site]);
    }

    /**
     * Activa o desactiva una regla WAF para el sitio (SecRuleRemoveById).
     */
    public function waf_rule(string $rule, bool $disable): array|false
    {
        $site = $this->siteId();
        if ($site === '') {
            return error('requiere una cuenta de sitio');
        }
        return $this->daemon('waf_rules', [
            'site' => $site,
            'action' => $disable ? 'disable' : 'enable',
            'rule_id' => $rule,
        ]);
    }

    /**
     * Auditoría de host: cron, claves SSH, procesos de sitios y correo.
     */
    public function host_audit(int $mailThreshold = 50): array|false
    {
        return $this->daemon('host_audit', ['mail_threshold' => max(1, $mailThreshold)]);
    }

    /**
     * Estado del daemon para el administrador.
     */
    public function daemon_status(): array|false
    {
        return $this->daemon('status');
    }

    /**
     * Reinicia los servicios de Antivirus360 (solo administrador).
     */
    public function restart(): array|false
    {
        return $this->daemon('restart');
    }

    /**
     * Actualiza Antivirus360 desde GitHub y reinstala (solo administrador).
     */
    public function update(): array|false
    {
        return $this->daemon('update');
    }

    /**
     * Configuración de avisos por correo (solo administrador).
     */
    public function notify_settings(): array|false
    {
        return $this->daemon('notify_get');
    }

    /**
     * Guarda el correo del administrador y si los avisos están activos.
     */
    public function notify_save(string $email, int $enabled = 1): array|false
    {
        return $this->daemon('notify_set', [
            'admin_email' => trim($email),
            'enabled' => $enabled !== 0,
        ]);
    }

    /**
     * Envía un correo de prueba al administrador configurado.
     */
    public function notify_test(): array|false
    {
        return $this->daemon('notify_test');
    }

    /**
     * @param array<string, mixed> $params
     */
    private function daemon(string $command, array $params = []): array|false
    {
        $secret = self::HMAC_SECRET;
        // Fail-closed: sin un secreto válido no se envían peticiones sin firma.
        // No se compara contra el placeholder: el instalador lo sustituye y la
        // comprobación quedaría siempre en falso.
        if (strlen($secret) !== 64 || !ctype_xdigit($secret)) {
            return error('el secreto HMAC del panel no está configurado; reinstala el plugin');
        }
        $inner = json_encode(['cmd' => $command] + $params, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
        if ($inner === false) {
            return error('no se pudo serializar la petición al daemon');
        }
        $ts = time();
        $nonce = bin2hex(random_bytes(16));
        $keyId = self::KEY_ID;
        $hasKeyId = $keyId !== '' && !str_starts_with($keyId, '__A360_');
        $transcript = $hasKeyId
            ? $ts . '.' . $nonce . '.' . $keyId . '.' . $inner
            : $ts . '.' . $nonce . '.' . $inner;
        $sig = hash_hmac('sha256', $transcript, $secret);
        $envelope = ['q' => $inner, 'ts' => $ts, 'nonce' => $nonce, 'sig' => $sig];
        if ($hasKeyId) {
            $envelope['kid'] = $keyId;
        }
        $payload = json_encode(
            $envelope,
            JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES
        );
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
