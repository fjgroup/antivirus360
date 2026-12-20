<?php

declare(strict_types=1);

namespace apps\antivirus360;

use Page_Container;

class Page extends Page_Container
{
    public function __construct()
    {
        parent::__construct();
    }

    public function index()
    {
        return view('index');
    }

    /**
     * Fin de una acción POST: redirige (POST-Redirect-GET) si el framework lo
     * permite y, si no, vuelve a renderizar el panel.
     */
    private function finish()
    {
        $url = \Template_Engine::app('antivirus360');
        if (function_exists('redirect')) {
            return \redirect($url);
        }
        return $this->index();
    }

    /**
     * Defensa en profundidad: las acciones administrativas exigen rol admin,
     * aunque el módulo ya aplique sus propios privilegios.
     */
    private function requireAdmin(): bool
    {
        if (\UCard::get()->is('admin')) {
            return true;
        }
        error('esta acción requiere una cuenta de administrador');
        return false;
    }

    /**
     * Diff de una copia del Vault (patch.diff) para revisarlo antes de restaurar.
     *
     * @return array<string, mixed>
     */
    public function getPatch(): array
    {
        $incidentId = (string) ($_GET['incident'] ?? '');
        if ($incidentId === '') {
            return [];
        }
        $result = \cmd('antivirus360_vault_diff', $incidentId);
        if (!is_array($result) || isset($result['error'])) {
            return [
                'incident_id' => $incidentId,
                'error' => is_array($result)
                    ? ($result['error'] ?? 'error desconocido')
                    : 'daemon no disponible',
            ];
        }
        return $result;
    }

    /**
     * @return array<string, mixed>
     */
    public function getStatus(): array
    {
        $status = \cmd('antivirus360_status');
        return is_array($status) ? $status : [];
    }

    /**
     * @return list<array<string, mixed>>
     */
    public function getIncidents(int $limit = 50): array
    {
        $incidents = \cmd('antivirus360_incidents', $limit);
        if (!is_array($incidents) || isset($incidents['error'])) {
            return [];
        }
        return array_values(array_filter(
            $incidents,
            static fn ($item): bool => is_array($item) && isset($item['path'])
        ));
    }

    /**
     * @return list<array<string, mixed>>
     */
    public function getVaultEntries(): array
    {
        $entries = \cmd('antivirus360_vault_list');
        if (!is_array($entries) || isset($entries['error'])) {
            return [];
        }
        return array_values(array_filter(
            $entries,
            static fn ($item): bool => is_array($item) && isset($item['incident_id'], $item['path'])
        ));
    }

    /**
     * Eventos WAF recientes (ModSecurity A360 / Snuffleupagus).
     *
     * @return array<string, mixed>
     */
    public function getWafEvents(): array
    {
        $result = \cmd('antivirus360_waf_events');
        return is_array($result) && !isset($result['error']) ? $result : [];
    }

    /**
     * @return list<array<string, mixed>>
     */
    public function getWhitelist(): array
    {
        $entries = \cmd('antivirus360_whitelist_list');
        if (!is_array($entries) || isset($entries['error'])) {
            return [];
        }
        return array_values(array_filter($entries, 'is_array'));
    }

    /**
     * Restaura un archivo desde el Vault.
     */
    public function restore()
    {
        $incidentId = (string) ($_POST['incident_id'] ?? '');
        if ($incidentId === '') {
            error('falta el identificador del incidente');
            return $this->finish();
        }
        $result = \cmd('antivirus360_restore', $incidentId);
        if (is_array($result) && !isset($result['error'])) {
            info('Archivo restaurado desde el Vault: %s', $result['path'] ?? '');
        } elseif (is_array($result) && isset($result['error'])) {
            error('No se pudo restaurar: %s', $result['error']);
        }
        return $this->finish();
    }

    /**
     * Marca un incidente como falso positivo.
     */
    public function whitelist()
    {
        $id = (int) ($_POST['id'] ?? 0);
        if ($id <= 0) {
            error('incidente inválido');
            return $this->finish();
        }
        $result = \cmd('antivirus360_whitelist', $id);
        if (is_array($result) && !isset($result['error'])) {
            info('Añadido a la lista blanca: %s', $result['path'] ?? '');
        } elseif (is_array($result) && isset($result['error'])) {
            error('No se pudo añadir a la lista blanca: %s', $result['error']);
        }
        return $this->finish();
    }

    /**
     * Elimina una entrada de la lista blanca.
     */
    public function whitelistRemove()
    {
        $id = (int) ($_POST['id'] ?? 0);
        if ($id <= 0) {
            error('entrada inválida');
            return $this->finish();
        }
        $result = \cmd('antivirus360_whitelist_remove', $id);
        if (is_array($result) && !isset($result['error'])) {
            info('Entrada de la lista blanca eliminada');
        } elseif (is_array($result) && isset($result['error'])) {
            error('No se pudo eliminar: %s', $result['error']);
        }
        return $this->finish();
    }

    /**
     * Historial y filas del verificador A360 vs ClamAV.
     *
     * @return array<string, mixed>
     */
    public function getVerification(): array
    {
        $runs = \cmd('antivirus360_comparison_runs');
        $runs = is_array($runs) && !isset($runs['error'])
            ? array_values(array_filter($runs, 'is_array'))
            : [];
        $fromRaw = (string) ($_GET['from'] ?? '');
        $toRaw = (string) ($_GET['to'] ?? '');
        $from = null;
        $to = null;
        if ($fromRaw !== '' && preg_match('/^\d{4}-\d{2}-\d{2}$/', $fromRaw) === 1
            && ($ts = strtotime($fromRaw . ' 00:00:00')) !== false) {
            $from = $ts;
        }
        if ($toRaw !== '' && preg_match('/^\d{4}-\d{2}-\d{2}$/', $toRaw) === 1
            && ($ts = strtotime($toRaw . ' 23:59:59')) !== false) {
            $to = $ts;
        }
        $runs = array_values(array_filter($runs, static function ($run) use ($from, $to) {
            $ts = (int) ($run['created_at'] ?? 0);
            return ($from === null || $ts >= $from) && ($to === null || $ts <= $to);
        }));
        $selected = (string) ($_GET['run'] ?? ($runs[0]['run_id'] ?? ''));
        $rows = [];
        if ($selected !== '') {
            $result = \cmd('antivirus360_comparison_rows', $selected);
            $rows = is_array($result) && !isset($result['error'])
                ? array_values(array_filter($result, 'is_array'))
                : [];
        }
        return [
            'runs' => $runs,
            'run_id' => $selected,
            'rows' => $rows,
            'from' => $fromRaw,
            'to' => $toRaw,
        ];
    }

    /**
     * Configuración de avisos por correo (solo administrador).
     *
     * @return array<string, mixed>
     */
    public function getNotifySettings(): array
    {
        $settings = \cmd('antivirus360_notify_settings');
        return is_array($settings) && !isset($settings['error']) ? $settings : [];
    }

    /**
     * Guarda el correo de avisos del administrador.
     */
    public function notifySettings()
    {
        if (!$this->requireAdmin()) {
            return $this->finish();
        }
        $email = trim((string) ($_POST['admin_email'] ?? ''));
        $enabled = !empty($_POST['enabled']) ? 1 : 0;
        $result = \cmd('antivirus360_notify_save', $email, $enabled);
        if (is_array($result) && isset($result['error'])) {
            error('No se pudieron guardar los avisos: %s', $result['error']);
        } elseif (is_array($result)) {
            info('Ajustes de avisos guardados: %s', (string) ($result['admin_email'] ?: 'sin correo'));
        }
        return $this->finish();
    }

    /**
     * Envía un correo de prueba con la configuración actual.
     */
    public function notifyTest()
    {
        if (!$this->requireAdmin()) {
            return $this->finish();
        }
        $result = \cmd('antivirus360_notify_test');
        if (is_array($result) && isset($result['error'])) {
            error('No se pudo enviar el correo de prueba: %s', $result['error']);
        } elseif (is_array($result) && !empty($result['sent'])) {
            info('Correo de prueba enviado por %s.', (string) ($result['via'] ?? 'MTA local'));
        }
        return $this->finish();
    }

    /**
     * Hashes marcados como maliciosos desde el panel.
     *
     * @return list<array<string, mixed>>
     */
    public function getLearnedHashes(): array
    {
        $entries = \cmd('antivirus360_hash_blacklist');
        if (!is_array($entries) || isset($entries['error'])) {
            return [];
        }
        return array_values(array_filter($entries, 'is_array'));
    }

    /**
     * Aprende el hash de una muestra del corpus (ClamAV la detectó y A360 no).
     */
    public function learn()
    {
        if (!$this->requireAdmin()) {
            return $this->finish();
        }
        $path = (string) ($_POST['path'] ?? '');
        if ($path === '') {
            error('falta la ruta de la muestra');
            return $this->finish();
        }
        $result = \cmd('antivirus360_learn_hash', $path);
        if (is_array($result) && isset($result['error'])) {
            error('No se pudo aprender el hash: %s', $result['error']);
        } elseif (is_array($result)) {
            info(
                'Hash aprendido: Antivirus360 reconocerá ese archivo (%s).',
                substr((string) ($result['sha256'] ?? ''), 0, 12)
            );
        }
        return $this->finish();
    }

    /**
     * Elimina un hash aprendido.
     */
    public function unlearn()
    {
        if (!$this->requireAdmin()) {
            return $this->finish();
        }
        $id = (int) ($_POST['id'] ?? 0);
        if ($id <= 0) {
            error('entrada inválida');
            return $this->finish();
        }
        $result = \cmd('antivirus360_unlearn_hash', $id);
        if (is_array($result) && isset($result['error'])) {
            error('No se pudo quitar el aprendizaje: %s', $result['error']);
        } elseif (is_array($result)) {
            info('Aprendizaje eliminado.');
        }
        return $this->finish();
    }

    /**
     * Ejecuta el verificador A360 vs ClamAV sobre todos los sitios.
     */
    public function verify()
    {
        if (!$this->requireAdmin()) {
            return $this->finish();
        }
        $result = \cmd('antivirus360_compare_sites');
        if (is_array($result) && isset($result['error'])) {
            error('No se pudo verificar: %s', $result['error']);
        } elseif (is_array($result)) {
            info(
                'Análisis completado: %d archivo(s); A360 %d, ClamAV %d (ambos %d).',
                (int) ($result['files'] ?? 0),
                (int) ($result['a360_hits'] ?? 0),
                (int) ($result['clamav_hits'] ?? 0),
                (int) ($result['both'] ?? 0)
            );
        }
        return $this->finish();
    }

    /**
     * Aplica la limpieza quirúrgica de un incidente (con copia en el Vault).
     */
    public function clean()
    {
        $id = (int) ($_POST['id'] ?? 0);
        if ($id <= 0) {
            error('incidente inválido');
            return $this->finish();
        }
        \cmd('antivirus360_clean', $id);
        return $this->finish();
    }

    /**
     * Lanza un escaneo del sitio y vuelve al panel con el resultado.
     */
    public function scan()
    {
        $result = \cmd('antivirus360_scan');
        if (is_array($result) && !isset($result['error'])) {
            $files = (int) ($result['files_scanned'] ?? 0);
            $findings = (int) ($result['findings_count'] ?? 0);
            $infected = (int) ($result['infected_files'] ?? 0);
            $clamav = (int) ($result['clamav']['hits'] ?? 0);
            info(
                'Escaneo completado: %d archivo(s) revisados; A360: %d detección(es) en %d archivo(s); ClamAV: %d detección(es).',
                $files,
                $findings,
                $infected,
                $clamav
            );
        } elseif (is_array($result) && isset($result['error'])) {
            error('No se pudo completar el escaneo: %s', $result['error']);
        }
        // Si devolvió false, el módulo ya dejó el motivo en el buffer de mensajes.
        return $this->finish();
    }

    private function wantsJson(): bool
    {
        return (($_SERVER['HTTP_X_REQUESTED_WITH'] ?? '') === 'XMLHttpRequest')
            || str_contains((string) ($_SERVER['HTTP_ACCEPT'] ?? ''), 'application/json');
    }

    /**
     * @param array<string, mixed> $payload
     */
    private function jsonResponse(array $payload, int $status = 200)
    {
        if (function_exists('response')) {
            return \response()->json($payload, $status);
        }
        if (class_exists(\Response::class)) {
            return \Response::json($payload, $status);
        }
        http_response_code($status);
        header('Content-Type: application/json; charset=utf-8');
        return json_encode($payload, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    }

    /**
     * Inicia un escaneo asíncrono y devuelve JSON con el job_id para polling.
     */
    public function scanStart()
    {
        $result = \cmd('antivirus360_scan_start');
        if (is_array($result) && !isset($result['error']) && !empty($result['job_id'])) {
            \Session::set('a360_scan_job_id', (string) $result['job_id']);
            if ($this->wantsJson()) {
                return $this->jsonResponse(['ok' => true, 'job' => $result]);
            }
            info('Escaneo iniciado en segundo plano.');
            return $this->finish();
        }
        $msg = is_array($result) && isset($result['error'])
            ? (string) $result['error']
            : 'no se pudo iniciar el escaneo';
        if ($this->wantsJson()) {
            return $this->jsonResponse(['ok' => false, 'error' => $msg], 400);
        }
        error('No se pudo iniciar el escaneo: %s', $msg);
        return $this->finish();
    }

    /**
     * Consulta el progreso de un escaneo asíncrono en curso.
     */
    public function scanStatus()
    {
        $jobId = trim((string) ($_GET['job_id'] ?? \Session::get('a360_scan_job_id') ?? ''));
        if ($jobId === '') {
            return $this->jsonResponse(['ok' => false, 'error' => 'falta job_id'], 400);
        }
        $result = \cmd('antivirus360_job_status', $jobId);
        if (!is_array($result) || isset($result['error'])) {
            \Session::forget('a360_scan_job_id');
            $msg = is_array($result) && isset($result['error'])
                ? (string) $result['error']
                : 'trabajo no disponible';
            return $this->jsonResponse(['ok' => false, 'error' => $msg], 404);
        }
        if (($result['status'] ?? '') !== 'running') {
            \Session::forget('a360_scan_job_id');
        }
        return $this->jsonResponse(['ok' => true, 'job' => $result]);
    }

    /**
     * Guarda un resultado en la sesión para mostrarlo tras el redirect.
     */
    private function remember(string $key, $result): void
    {
        \Session::set($key, is_array($result) ? $result : ['error' => 'la operación no devolvió datos']);
    }

    /**
     * Verifica la integridad del CMS del sitio.
     */
    public function cmsVerify()
    {
        $this->remember('a360_cms', \cmd('antivirus360_cms_verify'));
        return $this->finish();
    }

    /**
     * Escanea la base de datos del CMS (solo lectura).
     */
    public function dbScan()
    {
        $this->remember('a360_db', \cmd('antivirus360_db_scan'));
        return $this->finish();
    }

    /**
     * Fortifica los permisos del sitio tras limpiar o restaurar un incidente.
     */
    public function fortify()
    {
        $result = \cmd('antivirus360_fortify');
        if ($result === true) {
            info('Permisos fortificados: el servidor web ya no puede escribir en la app.');
        } elseif (is_array($result) && isset($result['error'])) {
            error('No se pudo fortificar: %s', $result['error']);
        }
        // Si devolvió false, el módulo ya dejó el motivo en el buffer de mensajes.
        return $this->finish();
    }

    /**
     * Reglas WAF del sitio y sus excepciones (solo administrador).
     *
     * @return array<string, mixed>
     */
    public function getWafRules(): array
    {
        $result = \cmd('antivirus360_waf_rules');
        return is_array($result) && !isset($result['error']) ? $result : [];
    }

    /**
     * Activa/desactiva una regla WAF del sitio (solo administrador).
     */
    public function wafRule()
    {
        if (!$this->requireAdmin()) {
            return $this->finish();
        }
        $rule = trim((string) ($_POST['rule'] ?? ''));
        $disable = ((string) ($_POST['action'] ?? '')) === 'disable';
        $result = \cmd('antivirus360_waf_rule', $rule, $disable);
        if (is_array($result) && !isset($result['error'])) {
            info('Regla %s %s para el sitio', $rule, $disable ? 'desactivada' : 'activada');
        } elseif (is_array($result) && isset($result['error'])) {
            error('No se pudo cambiar la regla: %s', $result['error']);
        }
        return $this->finish();
    }

    /**
     * Auditoría de host (solo administrador).
     */
    public function hostAudit()
    {
        if (!$this->requireAdmin()) {
            return $this->finish();
        }
        $this->remember('a360_hostaudit', \cmd('antivirus360_host_audit'));
        return $this->finish();
    }

    /**
     * Limpia una fila de la BD identificada por su hash (solo administrador).
     */
    public function dbApply()
    {
        if (!$this->requireAdmin()) {
            return $this->finish();
        }
        $digest = strtolower(trim((string) ($_POST['sha256'] ?? '')));
        $this->remember('a360_db_apply', \cmd('antivirus360_db_apply', $digest));
        return $this->finish();
    }

    /**
     * Reinicia los servicios de Antivirus360 (solo administrador).
     */
    public function restart()
    {
        if (!$this->requireAdmin()) {
            return $this->finish();
        }
        $this->remember('a360_restart', \cmd('antivirus360_restart'));
        return $this->finish();
    }

    /**
     * Actualiza Antivirus360 desde GitHub y reinstala (solo administrador).
     */
    public function update()
    {
        if (!$this->requireAdmin()) {
            return $this->finish();
        }
        $this->remember('a360_update', \cmd('antivirus360_update'));
        return $this->finish();
    }
}
