@extends('theme::layout')

@section('content')
@php
    $isAdmin = \UCard::get()->is('admin');
    $isSite = \UCard::get()->is('site');
    $hasPanelAccess = $isAdmin || $isSite;
@endphp

@if (!$hasPanelAccess)
    <div class="alert alert-warning">
        <i class="fa fa-lock"></i> Esta herramienta está disponible únicamente para el propietario del sitio o el administrador.
    </div>
@else
@php
    $status = $Page->getStatus();
    $hasSiteContext = !$isAdmin || !empty($status['site']);
    $incidents = $Page->getIncidents();
    $vault = $Page->getVaultEntries();
    $whitelist = $isAdmin ? [] : $Page->getWhitelist();
    $watchdog = is_array($status['watchdog'] ?? null) ? $status['watchdog'] : [];
    $csrf = \Session::get(\Auth_UI::CSRF_KEY, '');
    $actionLabels = [
        'none' => 'ninguna',
        'review' => 'revisar',
        'surgical' => 'quirúrgica',
        'restore_cms' => 'restaurar CMS',
        'quarantine' => 'cuarentena',
    ];
    $fileManagerUrl = static function (string $physicalPath) use ($isAdmin): string {
        // La app filemanager no está disponible para el rol admin (404).
        if ($isAdmin) {
            return '';
        }
        $virtualPath = preg_replace('#^/home/virtual/[^/]+/(?:fst|shadow)#', '', $physicalPath);
        if (!$virtualPath || $virtualPath === $physicalPath) {
            return '';
        }
        return \Template_Engine::app('filemanager')
            . '?cwd=' . urlencode(dirname($virtualPath))
            . '&f=' . urlencode($virtualPath);
    };
    $learned = $isAdmin ? $Page->getLearnedHashes() : [];
    $learnedHashes = array_column($learned, 'sha256');
    $patch = $Page->getPatch();
    $cmsResult = \Session::get('a360_cms');
    $dbResult = \Session::get('a360_db');
    $dbApplyResult = \Session::get('a360_db_apply');
    $activeScanJobId = !$isAdmin ? (string) (\Session::get('a360_scan_job_id') ?? '') : '';
@endphp

<div class="row mb-3">
    <div class="col-12 d-flex flex-wrap justify-content-between align-items-center">
        <h2 class="mb-0"><i class="fa fa-shield mr-1"></i> Antivirus360</h2>
        @if (!$isAdmin)
            <form id="a360-scan-form" method="POST" action="{{ \Template_Engine::app('antivirus360') }}/scan" class="mb-0"
                  data-base-url="{{ \Template_Engine::app('antivirus360') }}"
                  data-active-job="{{ $activeScanJobId }}">
                <input type="hidden" name="_token" value="{{ \Session::get(\Auth_UI::CSRF_KEY, '') }}">
                <button id="a360-scan-btn" type="submit" class="btn btn-primary">
                    <i class="fa fa-search"></i> Escanear mi sitio
                </button>
            </form>
        @endif
    </div>
</div>

@if (!$isAdmin)
<div id="a360-scan-progress" class="alert alert-info {{ $activeScanJobId !== '' ? '' : 'd-none' }}" role="status">
    <div class="d-flex justify-content-between align-items-center mb-1">
        <strong><i class="fa fa-spinner fa-spin mr-1"></i> <span id="a360-scan-title">Escaneando sitio…</span></strong>
        <span id="a360-scan-count" class="small">0 archivo(s)</span>
    </div>
    <div class="progress mb-1">
        <div id="a360-scan-bar" class="progress-bar progress-bar-striped progress-bar-animated w-100" role="progressbar"></div>
    </div>
    <div id="a360-scan-path" class="small text-muted text-truncate"></div>
</div>
@endif

@if (!$isAdmin && !empty($incidents))
    <div class="alert alert-info small">
        <i class="fa fa-info-circle"></i>
        <strong>¿Qué hago con un incidente?</strong>
        Revisa la ruta y las reglas. Si crees que la detección es un error y el archivo es
        legítimo, pulsa <em>Aprobar</em>. Si se aplicó una limpieza y algo se rompió, restaura
        la copia desde el Vault. El panel nunca pone en cuarentena archivos web por su cuenta:
        la limpieza quirúrgica se ejecuta desde el CLI del servidor.
    </div>
@endif

@if (!empty($status['error']))
    <div class="alert alert-warning">
        <i class="fa fa-plug"></i> Daemon de Antivirus360: {{ $status['error'] }}
    </div>
@elseif (empty($status))
    <div class="alert alert-warning">
        <i class="fa fa-plug"></i> El daemon de Antivirus360 no está disponible o no respondió.
    </div>
@else
    <div class="row">
        <div class="col-sm-6 col-xl-3 mb-3">
            <div class="card h-100">
                <div class="card-body">
                    <div class="text-muted text-uppercase small">Versión</div>
                    <div class="h4 mb-0"><i class="fa fa-code text-primary"></i> {{ $status['version'] ?? '?' }}</div>
                </div>
            </div>
        </div>
        <div class="col-sm-6 col-xl-3 mb-3">
            <div class="card h-100">
                <div class="card-body">
                    <div class="text-muted text-uppercase small">Tiempo activo</div>
                    <div class="h4 mb-0"><i class="fa fa-clock-o text-primary"></i> {{ gmdate('H:i:s', (int) ($status['uptime_seconds'] ?? 0)) }}</div>
                </div>
            </div>
        </div>
        <div class="col-sm-6 col-xl-3 mb-3">
            <div class="card h-100">
                <div class="card-body">
                    <div class="text-muted text-uppercase small">Incidentes</div>
                    <div class="h4 mb-0"><i class="fa fa-bug text-danger"></i> {{ $status['incidents'] ?? 0 }}</div>
                </div>
            </div>
        </div>
        <div class="col-sm-6 col-xl-3 mb-3">
            <div class="card h-100">
                <div class="card-body">
                    <div class="text-muted text-uppercase small">Vigilancia en tiempo real</div>
                    <div class="h4 mb-0">
                        @if (!empty($watchdog['running']))
                            <span class="badge badge-success"><i class="fa fa-eye"></i> activa</span>
                        @else
                            <span class="badge badge-secondary"><i class="fa fa-eye-slash"></i> detenida</span>
                        @endif
                    </div>
                    @if (!empty($status['memory_rss_kb']))
                        <div class="small text-muted mt-1">{{ round($status['memory_rss_kb'] / 1024) }} MB RAM</div>
                    @endif
                </div>
            </div>
        </div>
    </div>
@endif

@php
    $a360Incidents = array_values(array_filter($incidents, static fn ($item) => ($item['engine'] ?? 'a360') === 'a360'));
    $clamIncidents = array_values(array_filter($incidents, static fn ($item) => ($item['engine'] ?? '') === 'clamav'));
    $incidentGroups = $isAdmin
        ? [['title' => 'Últimos incidentes', 'hint' => 'Todas las cuentas', 'items' => $incidents, 'engine' => 'all']]
        : [
            ['title' => 'Detecciones Antivirus360', 'hint' => 'Solo se analiza la carpeta de tu cuenta', 'items' => $a360Incidents, 'engine' => 'a360'],
            ['title' => 'Detecciones ClamAV', 'hint' => 'Informativo: lo revisa el administrador', 'items' => $clamIncidents, 'engine' => 'clamav'],
        ];
@endphp
@foreach ($incidentGroups as $group)
<div class="card{{ $loop->first ? '' : ' mt-3' }}">
    <div class="card-header d-flex justify-content-between align-items-center">
        <span>
            <i class="fa {{ $group['engine'] === 'clamav' ? 'fa-bug' : 'fa-history' }}"></i>
            {{ $group['title'] }}
        </span>
        <span class="small text-muted">{{ $group['hint'] }}</span>
    </div>
    @if (empty($group['items']))
        <div class="card-body text-center text-muted py-4">
            <i class="fa fa-shield fa-2x mb-2 {{ $group['engine'] === 'clamav' ? 'text-warning' : 'text-success' }}"></i>
            <p class="mb-0">{{ $group['engine'] === 'clamav' ? 'ClamAV no ha detectado nada.' : 'Sin incidentes registrados.' }}</p>
        </div>
    @else
        <div class="table-responsive">
            <table class="table table-sm table-striped table-hover mb-0">
                <thead>
                    <tr>
                        <th>Fecha</th>
                        @if ($isAdmin)
                            <th>Sitio</th>
                            <th>Motor</th>
                        @endif
                        <th>Ruta</th>
                        <th>Acción</th>
                        <th>Severidad</th>
                        <th>Reglas</th>
                        <th>Acciones</th>
                    </tr>
                </thead>
                <tbody>
                    @foreach ($group['items'] as $incident)
                        @php
                            $severity = $incident['severity'] ?? 'info';
                            $badge = match ($severity) {
                                'critical' => 'danger',
                                'high' => 'warning',
                                'medium' => 'info',
                                'low' => 'secondary',
                                default => 'light',
                            };
                            $engine = $incident['engine'] ?? 'a360';
                            $physicalPath = (string) ($incident['path'] ?? '');
                            $incidentFileUrl = $fileManagerUrl($physicalPath);
                            $incidentHash = (string) ($incident['sha256'] ?? '');
                            $incidentLearned = $incidentHash !== '' && in_array($incidentHash, $learnedHashes, true);
                        @endphp
                        <tr>
                            <td class="text-nowrap">{{ date('d/m/Y \h\o\r\a: H:i', (int) ($incident['created_at'] ?? 0)) }}</td>
                            @if ($isAdmin)
                                <td class="text-nowrap">{{ $incident['site'] ?: '-' }}</td>
                                <td>
                                    <span class="badge badge-{{ $engine === 'clamav' ? 'warning' : 'danger' }}">
                                        {{ $engine === 'clamav' ? 'ClamAV' : 'A360' }}
                                    </span>
                                </td>
                            @endif
                            <td class="text-break">
                                {{ $physicalPath }}
                                @if ($incidentFileUrl)
                                    <a href="{{ $incidentFileUrl }}" target="_blank" rel="noopener" class="ml-1"
                                       title="Abrir en el gestor de archivos">
                                        <i class="fa fa-folder-open"></i>
                                    </a>
                                @endif
                                @if ($isAdmin && !empty($incident['site']))
                                    <form method="POST" action="{{ \Template_Engine::app('nexus') }}" class="d-inline mb-0">
                                        <input type="hidden" name="_token" value="{{ $csrf }}">
                                        <input type="hidden" name="hijack" value="{{ $incident['site'] }}">
                                        <button type="submit" class="btn btn-link btn-sm p-0 ml-1 align-baseline"
                                                title="Entrar a la cuenta {{ $incident['site'] }} para revisar el archivo">
                                            <i class="fa fa-sign-in"></i>
                                        </button>
                                    </form>
                                @endif
                            </td>
                            <td>{{ $actionLabels[$incident['action'] ?? ''] ?? ($incident['action'] ?? '') }}</td>
                            <td><span class="badge badge-{{ $badge }}" @if ($badge === 'light') style="color: #212529; background: #f8f9fa; border: 1px solid #dee2e6;" @endif>{{ $severity }}</span></td>
                            <td class="small">
                                @php $ruleList = (array) ($incident['rule_ids'] ?? []); @endphp
                                @forelse ($ruleList as $rule)
                                    <span class="badge d-block text-left mb-1"
                                          style="white-space: normal; word-break: break-all; color: #212529; background: #f8f9fa; border: 1px solid #dee2e6;">{{ $rule }}</span>
                                @empty
                                    <span class="text-muted">-</span>
                                @endforelse
                            </td>
                            <td class="text-nowrap">
                                @if ($engine === 'a360')
                                    <form method="POST" action="{{ \Template_Engine::app('antivirus360') }}/clean" class="mb-1"
                                          onsubmit="return confirm('¿Limpiar el código malicioso de este archivo? Se guardará una copia en el Vault por si algo se rompe.');">
                                        <input type="hidden" name="_token" value="{{ $csrf }}">
                                        <input type="hidden" name="id" value="{{ (int) ($incident['id'] ?? 0) }}">
                                        <button type="submit" class="btn btn-sm btn-outline-warning" title="Extirpar solo el código malicioso detectado (copia previa en el Vault)">
                                            <i class="fa fa-scissors"></i> Limpiar
                                        </button>
                                    </form>
                                    @if (!$isAdmin)
                                        <form method="POST" action="{{ \Template_Engine::app('antivirus360') }}/whitelist" class="mb-1">
                                            <input type="hidden" name="_token" value="{{ $csrf }}">
                                            <input type="hidden" name="id" value="{{ (int) ($incident['id'] ?? 0) }}">
                                            <button type="submit" class="btn btn-sm btn-outline-secondary" title="Aprobar este archivo (ruta + contenido): no volver a alertar">
                                                <i class="fa fa-check-circle"></i> Aprobar
                                            </button>
                                        </form>
                                        <form method="POST" action="{{ \Template_Engine::app('antivirus360') }}/fortify"
                                              onsubmit="return confirm('¿Restringir la escritura del servidor web en el sitio? Evita reinfecciones, pero bloquea instalaciones y actualizaciones hasta revertirlo.');">
                                            <input type="hidden" name="_token" value="{{ $csrf }}">
                                            <button type="submit" class="btn btn-sm btn-outline-success" title="Aplicar webapp:fortify al sitio">
                                                <i class="fa fa-lock"></i> Fortificar
                                            </button>
                                        </form>
                                    @endif
                                @elseif ($isAdmin)
                                    @if ($incidentLearned)
                                        <span class="badge badge-success">aprendido</span>
                                    @elseif ($incidentHash !== '')
                                        <form method="POST" action="{{ \Template_Engine::app('antivirus360') }}/learn" class="mb-0">
                                            <input type="hidden" name="_token" value="{{ $csrf }}">
                                            <input type="hidden" name="path" value="{{ $physicalPath }}">
                                            <button type="submit" class="btn btn-sm btn-outline-primary" title="Que Antivirus360 reconozca este archivo por su hash">
                                                <i class="fa fa-graduation-cap"></i> Aprender
                                            </button>
                                        </form>
                                    @endif
                                @endif
                            </td>
                        </tr>
                    @endforeach
                </tbody>
            </table>
        </div>
    @endif
</div>
@endforeach

<div class="card mt-3">
    <div class="card-header d-flex justify-content-between align-items-center">
        <span><i class="fa fa-undo"></i> Copias restaurables (Vault)</span>
        <span class="small text-muted">Rollback con hash verificado</span>
    </div>
    @if (empty($vault))
        <div class="card-body text-center text-muted py-4">
            <i class="fa fa-archive fa-2x mb-2"></i>
            <p class="mb-0">No hay copias de seguridad pendientes.</p>
        </div>
    @else
        <div class="table-responsive">
            <table class="table table-sm table-striped mb-0">
                <thead>
                    <tr>
                        <th>Fecha</th>
                        @if ($isAdmin)
                            <th>Sitio</th>
                        @endif
                        <th>Ruta</th>
                        <th>Acción</th>
                        <th>Estado</th>
                        <th></th>
                    </tr>
                </thead>
                <tbody>
                    @foreach ($vault as $entry)
                        @php
                            $restored = !empty($entry['restored_at']);
                        @endphp
                        <tr>
                            <td class="text-nowrap">
                                @php $vaultTs = strtotime((string) ($entry['created_at'] ?? '')); @endphp
                                {{ $vaultTs !== false ? date('d/m/Y \h\o\r\a: H:i', $vaultTs) : ($entry['created_at'] ?? '') }}
                            </td>
                            @if ($isAdmin)
                                <td class="text-nowrap">{{ $entry['site'] ?: '-' }}</td>
                            @endif
                            <td class="text-break">
                                {{ $entry['path'] ?? '' }}
                                @if (($entry['kind'] ?? '') === 'db_row' || !empty($entry['table']))
                                    <span class="badge badge-info ml-1">fila de BD</span>
                                @endif
                            </td>
                            <td>{{ $actionLabels[$entry['action'] ?? ''] ?? ($entry['action'] ?? '') }}</td>
                            <td>
                                @if ($restored)
                                    <span class="badge badge-success">restaurado</span>
                                @else
                                    <span class="badge badge-warning">pendiente</span>
                                @endif
                            </td>
                            <td class="text-right">
                                <a class="btn btn-sm btn-outline-secondary"
                                   href="{{ \Template_Engine::app('antivirus360') }}?incident={{ urlencode((string) $entry['incident_id']) }}#a360-patch"
                                   title="Ver el diff guardado en el Vault">
                                    <i class="fa fa-code"></i> Diff
                                </a>
                                @if (!$restored)
                                    <form method="POST" action="{{ \Template_Engine::app('antivirus360') }}/restore" class="mb-0"
                                          onsubmit="return confirm('¿Restaurar la versión original guardada en el Vault?');">
                                        <input type="hidden" name="_token" value="{{ $csrf }}">
                                        <input type="hidden" name="incident_id" value="{{ $entry['incident_id'] }}">
                                        <button type="submit" class="btn btn-sm btn-outline-primary">
                                            <i class="fa fa-undo"></i> Restaurar
                                        </button>
                                    </form>
                                @endif
                            </td>
                        </tr>
                    @endforeach
                </tbody>
            </table>
        </div>
    @endif
</div>

@if (!empty($patch))
<div class="card mt-3" id="a360-patch">
    <div class="card-header d-flex justify-content-between align-items-center">
        <span><i class="fa fa-code"></i> Diff de la copia <code>{{ $patch['incident_id'] ?? '' }}</code></span>
        <span class="small text-muted text-break">{{ $patch['path'] ?? '' }}</span>
    </div>
    <div class="card-body">
        @if (!empty($patch['error']))
            <div class="alert alert-warning mb-0">{{ $patch['error'] }}</div>
        @else
            @if (!empty($patch['truncated']))
                <div class="alert alert-info small">
                    Diff truncado; revisa el <code>patch.diff</code> completo en el Vault del servidor.
                </div>
            @endif
            <pre class="mb-0 small" style="max-height: 480px; overflow: auto;">{{ $patch['diff'] ?? '' }}</pre>
        @endif
    </div>
</div>
@endif

@if (!$isAdmin)
<div class="card mt-3">
    <div class="card-header d-flex justify-content-between align-items-center">
        <span><i class="fa fa-list-alt"></i> Lista blanca</span>
        <span class="small text-muted">Ruta + hash + reglas: no se vuelve a alertar</span>
    </div>
    @if (empty($whitelist))
        <div class="card-body text-center text-muted py-4">
            <i class="fa fa-filter fa-2x mb-2"></i>
            <p class="mb-0">Sin excepciones registradas.</p>
        </div>
    @else
        <div class="table-responsive">
            <table class="table table-sm table-striped mb-0">
                <thead>
                    <tr>
                        <th>Fecha</th>
                        <th>Ruta</th>
                        <th>Hash</th>
                        <th>Reglas</th>
                        <th></th>
                    </tr>
                </thead>
                <tbody>
                    @foreach ($whitelist as $entry)
                        @php $entryRules = (array) ($entry['rule_ids'] ?? []); @endphp
                        <tr>
                            <td class="text-nowrap">{{ date('d/m/Y \h\o\r\a: H:i', (int) ($entry['created_at'] ?? 0)) }}</td>
                            <td class="text-break">{{ $entry['path'] ?? '' }}</td>
                            <td><code>{{ substr((string) ($entry['sha256'] ?? ''), 0, 12) }}</code></td>
                            <td>
                                @forelse ($entryRules as $rule)
                                    <span class="badge" style="color: #212529; background: #f8f9fa; border: 1px solid #dee2e6;">{{ $rule }}</span>
                                @empty
                                    <span class="badge" style="color: #212529; background: #f8f9fa; border: 1px solid #dee2e6;">todas</span>
                                @endforelse
                            </td>
                            <td class="text-right">
                                <form method="POST" action="{{ \Template_Engine::app('antivirus360') }}/whitelist-remove" class="mb-0">
                                    <input type="hidden" name="_token" value="{{ $csrf }}">
                                    <input type="hidden" name="id" value="{{ (int) ($entry['id'] ?? 0) }}">
                                    <button type="submit" class="btn btn-sm btn-outline-danger">
                                        <i class="fa fa-times"></i> Quitar
                                    </button>
                                </form>
                            </td>
                        </tr>
                    @endforeach
                </tbody>
            </table>
        </div>
    @endif
</div>
@endif

@if ($isAdmin)
@php $notify = $Page->getNotifySettings(); @endphp
<div class="card mt-3">
    <div class="card-header">
        <i class="fa fa-envelope"></i> Avisos por correo
    </div>
    <div class="card-body">
        <p class="small text-muted mb-2">
            Se envía un correo al administrador cuando aparece una detección nueva de
            Antivirus360 o ClamAV (sin repetir avisos ya notificados). Usa el MTA local del
            servidor (SMTP en 127.0.0.1 o <code>sendmail</code>).
        </p>
        <form method="POST" action="{{ \Template_Engine::app('antivirus360') }}/notify-settings" class="form-inline mb-2">
            <input type="hidden" name="_token" value="{{ $csrf }}">
            <label class="small mr-2 mb-1">
                Correo del administrador
                <input type="email" name="admin_email" class="form-control form-control-sm"
                       value="{{ $notify['admin_email'] ?? '' }}" placeholder="admin@dominio.com">
            </label>
            <label class="small mr-2 mb-1">
                <input type="checkbox" name="enabled" value="1"
                       @if (!array_key_exists('enabled', $notify) || !empty($notify['enabled'])) checked @endif>
                Avisos activos
            </label>
            <button type="submit" class="btn btn-sm btn-primary mb-1">
                <i class="fa fa-save"></i> Guardar
            </button>
        </form>
        <form method="POST" action="{{ \Template_Engine::app('antivirus360') }}/notify-test" class="mb-0">
            <input type="hidden" name="_token" value="{{ $csrf }}">
            <button type="submit" class="btn btn-sm btn-outline-secondary"
                    @if (empty($notify['admin_email'])) disabled @endif>
                <i class="fa fa-paper-plane"></i> Enviar correo de prueba
            </button>
        </form>
    </div>
</div>

@php $waf = $Page->getWafEvents(); @endphp
@if (!empty($waf['events']))
    <div class="card mt-3">
        <div class="card-header d-flex justify-content-between align-items-center">
            <span><i class="fa fa-fire"></i> Eventos WAF</span>
            <span class="badge badge-secondary">{{ $waf['count'] ?? 0 }}</span>
        </div>
        <div class="card-body p-0">
            <div class="table-responsive">
                <table class="table table-sm mb-0">
                    <thead>
                        <tr>
                            <th>Fecha</th>
                            <th>Motor</th>
                            <th>Regla</th>
                            <th>IP</th>
                            @if ($isAdmin)
                                <th>Sitio</th>
                            @endif
                            <th>Ruta</th>
                        </tr>
                    </thead>
                    <tbody>
                        @foreach (($waf['events'] ?? []) as $event)
                            <tr class="small">
                                <td>{{ date('Y-m-d H:i', (int) ($event['created_at'] ?? 0)) }}</td>
                                <td>{{ $event['source'] ?? '' }}</td>
                                <td>
                                    {{ $event['rule_id'] ?? '' }}
                                    <span class="text-muted">{{ $event['severity'] ?? '' }}</span>
                                </td>
                                <td>{{ $event['ip'] ?? '' }}</td>
                                @if ($isAdmin)
                                    <td>{{ $event['site'] ?? '' }}</td>
                                @endif
                                <td class="text-break">{{ $event['uri'] ?? '' }}</td>
                            </tr>
                        @endforeach
                    </tbody>
                </table>
            </div>
        </div>
    </div>
@endif

<div class="card mt-3">
    <div class="card-header">
        <i class="fa fa-database"></i> CMS y base de datos
    </div>
    <div class="card-body">
        @if (!$hasSiteContext)
            <p class="small text-muted mb-2">
                Entra en una cuenta de sitio desde Nexus (<i class="fa fa-sign-in"></i>) para verificar su CMS y escanear su base de datos.
            </p>
        @else
            <div class="d-flex flex-wrap mb-2">
                <form method="POST" action="{{ \Template_Engine::app('antivirus360') }}/cms-verify"
                      class="mr-2 mb-2">
                    <input type="hidden" name="_token" value="{{ $csrf }}">
                    <button type="submit" class="btn btn-sm btn-outline-primary">
                        <i class="fa fa-wordpress"></i> Verificar CMS
                    </button>
                </form>
                <form method="POST" action="{{ \Template_Engine::app('antivirus360') }}/db-scan"
                      class="mb-2">
                    <input type="hidden" name="_token" value="{{ $csrf }}">
                    <button type="submit" class="btn btn-sm btn-outline-primary">
                        <i class="fa fa-search"></i> Escanear base de datos
                    </button>
                </form>
            </div>
        @endif

        @if (is_array($cmsResult))
            @if (isset($cmsResult['error']))
                <div class="alert alert-warning small mb-2">{{ $cmsResult['error'] }}</div>
            @else
                @php
                    $cmsItems = !empty($cmsResult['installations']) && is_array($cmsResult['installations'])
                        ? $cmsResult['installations']
                        : [$cmsResult];
                @endphp
                @foreach ($cmsItems as $cmsItem)
                    @if (isset($cmsItem['report']))
                        @php $report = $cmsItem['report']; @endphp
                        <div class="small mb-2">
                            <strong>{{ ucfirst($cmsItem['cms'] ?? 'CMS') }}</strong>
                            {{ $report['version'] ?? '' }}
                            @if (!empty($cmsItem['root']) && count($cmsItems) > 1)
                                <span class="text-muted">({{ $cmsItem['root'] }})</span>
                            @endif
                            · modificados: {{ count($report['modified'] ?? []) }}
                            · faltantes: {{ count($report['missing'] ?? []) }}
                            · extraños: {{ count($report['extra'] ?? []) }}
                            @if (!empty($report['error']))
                                <span class="text-danger">{{ $report['error'] }}</span>
                            @endif
                        </div>
                        @if (isset($cmsItem['addons']))
                            @php $addons = $cmsItem['addons']; @endphp
                            <div class="small mb-2">
                                Plugins: {{ count($addons['plugins'] ?? []) }}
                                · Temas: {{ count($addons['themes'] ?? []) }}
                                · problemas: {{ $addons['issues'] ?? 0 }}
                                @foreach (array_merge($addons['plugins'] ?? [], $addons['themes'] ?? []) as $addon)
                                    @if (!empty($addon['issues']) || !empty($addon['error']))
                                        <div class="ml-3">
                                            <strong>{{ $addon['kind'] ?? '' }} {{ $addon['slug'] ?? '' }}</strong>
                                            {{ $addon['version'] ?? '' }}
                                            @if (!empty($addon['error']))
                                                <span class="text-danger">{{ $addon['error'] }}</span>
                                            @else
                                                · modificados: {{ count($addon['modified'] ?? []) }}
                                                · faltantes: {{ count($addon['missing'] ?? []) }}
                                                · extraños: {{ count($addon['extra'] ?? []) }}
                                            @endif
                                        </div>
                                    @endif
                                @endforeach
                            </div>
                        @endif
                    @else
                        <div class="small mb-2">
                            {{ ucfirst($cmsItem['cms'] ?? 'CMS') }} detectado
                            @if (!empty($cmsItem['root']) && count($cmsItems) > 1)
                                <span class="text-muted">({{ $cmsItem['root'] }})</span>
                            @endif.
                            {{ $cmsItem['note'] ?? '' }}
                        </div>
                    @endif
                @endforeach
            @endif
        @endif

        @if (is_array($dbResult))
            @if (isset($dbResult['error']))
                <div class="alert alert-warning small mb-2">{{ $dbResult['error'] }}</div>
            @else
                @foreach ($dbResult as $item)
                    @php $findings = is_array($item['findings'] ?? null) ? $item['findings'] : []; @endphp
                    <div class="small mb-2">
                        <strong>{{ $item['credential']['cms'] ?? 'CMS' }}</strong>
                        {{ $item['credential']['database'] ?? '' }}
                        <span class="text-muted">({{ $item['credential']['source'] ?? '' }})</span>
                        @if (!empty($item['error']))
                            <span class="text-danger">{{ $item['error'] }}</span>
                        @endif
                        @if ($findings)
                            <ul class="list-unstyled mb-0 ml-3">
                                @foreach ($findings as $finding)
                                    <li class="mb-1">
                                        [{{ $finding['severity'] ?? '?' }}]
                                        {{ $finding['table'] ?? '' }}.{{ $finding['column'] ?? '' }}
                                        · {{ implode(', ', $finding['rule_ids'] ?? []) }}
                                        @if ($isAdmin && !empty($finding['cleanable']))
                                            <form method="POST"
                                                  action="{{ \Template_Engine::app('antivirus360') }}/db-apply"
                                                  class="d-inline"
                                                  onsubmit="return confirm('¿Limpiar esta fila? Se guarda una copia en el Vault.');">
                                                <input type="hidden" name="_token" value="{{ $csrf }}">
                                                <input type="hidden" name="sha256"
                                                       value="{{ $finding['original_sha256'] ?? '' }}">
                                                <button type="submit"
                                                        class="btn btn-sm btn-outline-danger ml-1">Limpiar</button>
                                            </form>
                                        @endif
                                    </li>
                                @endforeach
                            </ul>
                        @elseif (empty($item['error']))
                            <span class="text-muted">sin detecciones</span>
                        @endif
                    </div>
                @endforeach
            @endif
        @endif

        @if (is_array($dbApplyResult))
            @if (isset($dbApplyResult['error']))
                <div class="alert alert-warning small mb-0">{{ $dbApplyResult['error'] }}</div>
            @else
                @php
                    $appliedCount = 0;
                    $skippedCount = 0;
                    foreach ($dbApplyResult as $entry) {
                        $appliedCount += count($entry['result']['applied'] ?? []);
                        $skippedCount += count($entry['result']['skipped'] ?? []);
                    }
                @endphp
                <div class="small mb-0">
                    Limpieza: {{ $appliedCount }} fila(s) aplicadas, {{ $skippedCount }} omitida(s).
                </div>
            @endif
        @endif
    </div>
</div>

@if ($isAdmin)
    @php $wafRules = $Page->getWafRules(); @endphp
    @if (!empty($wafRules['rules']))
        <div class="card mt-3">
            <div class="card-header">
                <i class="fa fa-sliders"></i> Reglas WAF por sitio
                @if (!empty($wafRules['site']))
                    <span class="badge badge-secondary">{{ $wafRules['site'] }}</span>
                @endif
            </div>
            <div class="card-body">
                @if (empty($wafRules['site']))
                    <p class="small mb-0">Selecciona un sitio para gestionar sus excepciones WAF.</p>
                @else
                    <table class="table table-sm mb-0">
                        <tbody>
                            @foreach ($wafRules['rules'] as $rule)
                                @php $off = in_array($rule['id'], $wafRules['disabled'] ?? [], true); @endphp
                                <tr class="small">
                                    <td><code>{{ $rule['id'] }}</code></td>
                                    <td>{{ $rule['label'] }}</td>
                                    <td class="text-right">
                                        <form method="POST"
                                              action="{{ \Template_Engine::app('antivirus360') }}/waf-rule"
                                              class="d-inline">
                                            <input type="hidden" name="_token" value="{{ $csrf }}">
                                            <input type="hidden" name="rule" value="{{ $rule['id'] }}">
                                            <input type="hidden" name="action"
                                                   value="{{ $off ? 'enable' : 'disable' }}">
                                            <button type="submit"
                                                    class="btn btn-sm {{ $off ? 'btn-outline-success' : 'btn-outline-secondary' }}">
                                                {{ $off ? 'Activar' : 'Desactivar' }}
                                            </button>
                                        </form>
                                    </td>
                                </tr>
                            @endforeach
                        </tbody>
                    </table>
                    <p class="small text-muted mt-2 mb-0">
                        Archivo: <code>{{ $wafRules['file'] ?? '' }}</code>
                    </p>
                @endif
            </div>
        </div>
    @endif

    @php $hostAudit = \Session::get('a360_hostaudit'); @endphp
    <div class="card mt-3">
        <div class="card-header">
            <i class="fa fa-server"></i> Auditoría del host
        </div>
        <div class="card-body">
            <form method="POST" action="{{ \Template_Engine::app('antivirus360') }}/host-audit" class="mb-2">
                <input type="hidden" name="_token" value="{{ $csrf }}">
                <button type="submit" class="btn btn-sm btn-outline-primary">
                    <i class="fa fa-search"></i> Auditar cron, SSH, PHP ini, SUID, procesos y correo
                </button>
            </form>
            @if (is_array($hostAudit))
                @if (isset($hostAudit['error']))
                    <div class="alert alert-warning small mb-0">{{ $hostAudit['error'] }}</div>
                @else
                    <div class="small mb-2">
                        hallazgos: <strong>{{ $hostAudit['issues'] ?? 0 }}</strong>
                        · claves SSH inventariadas:
                        {{ count($hostAudit['inventory']['authorized_keys'] ?? []) }}
                        · ini PHP: {{ (int) ($hostAudit['inventory']['php_ini_files'] ?? 0) }}
                        · SUID/SGID: {{ (int) ($hostAudit['inventory']['suid_files'] ?? 0) }}
                    </div>
                    @foreach (($hostAudit['findings'] ?? []) as $finding)
                        <div class="small">
                            [{{ $finding['severity'] ?? '?' }}]
                            <strong>{{ $finding['rule_id'] ?? '' }}</strong>
                            {{ $finding['detail'] ?? '' }}
                        </div>
                    @endforeach
                    @foreach (($hostAudit['inventory']['mail_queue'] ?? []) as $site => $count)
                        <div class="small text-muted">correo en cola {{ $site }}: {{ $count }}</div>
                    @endforeach
                @endif
            @endif
        </div>
    </div>

    @php
        $restartResult = \Session::get('a360_restart');
        $updateResult = \Session::get('a360_update');
    @endphp
    <div class="card mt-3">
        <div class="card-header">
            <i class="fa fa-wrench"></i> Mantenimiento
        </div>
        <div class="card-body">
            <p class="small text-muted">
                La actualización descarga los cambios de GitHub y reinstala el servicio;
                el reinicio solo levanta de nuevo los servicios. Ambas tareas se ejecutan
                en segundo plano: el panel puede dejar de responder unos segundos.
            </p>
            <div class="d-flex flex-wrap">
                <form method="POST" action="{{ \Template_Engine::app('antivirus360') }}/update"
                      class="mr-2 mb-2"
                      onsubmit="return confirm('¿Actualizar Antivirus360 desde GitHub y reinstalar? Los servicios se reiniciarán.');">
                    <input type="hidden" name="_token" value="{{ $csrf }}">
                    <button type="submit" class="btn btn-sm btn-outline-primary">
                        <i class="fa fa-cloud-download"></i> Actualizar desde GitHub
                    </button>
                </form>
                <form method="POST" action="{{ \Template_Engine::app('antivirus360') }}/restart"
                      class="mb-2"
                      onsubmit="return confirm('¿Reiniciar los servicios de Antivirus360?');">
                    <input type="hidden" name="_token" value="{{ $csrf }}">
                    <button type="submit" class="btn btn-sm btn-outline-secondary">
                        <i class="fa fa-refresh"></i> Reiniciar Antivirus360
                    </button>
                </form>
            </div>
            @foreach (['a360_update' => ['result' => $updateResult, 'ok' => 'Actualización programada'], 'a360_restart' => ['result' => $restartResult, 'ok' => 'Reinicio programado']] as $item)
                @if (is_array($item['result']))
                    @if (isset($item['result']['error']))
                        <div class="alert alert-warning small mb-1">{{ $item['result']['error'] }}</div>
                    @else
                        <div class="alert alert-success small mb-1">
                            {{ $item['ok'] }}.
                            @if (!empty($item['result']['log']))
                                Registro: <code>{{ $item['result']['log'] }}</code>
                            @endif
                        </div>
                    @endif
                @endif
            @endforeach
        </div>
    </div>
@endif
<div class="card mt-3 border-danger">
    <div class="card-header text-danger">
        <i class="fa fa-trash"></i> Desinstalar Antivirus360
    </div>
    <div class="card-body">
        <p class="small mb-2">
            Por seguridad, la desinstalación solo se ejecuta desde la consola
            del servidor como <code>root</code>: el panel no puede retirar el
            antivirus de todo el servidor.
        </p>
        <p class="small mb-0">
            Conserva datos: <code>sudo a360 uninstall --yes</code> ·
            Borra también Vault e incidentes: <code>sudo a360 uninstall --yes --purge</code>
        </p>
    </div>
</div>

<div class="card mt-3">
    <div class="card-header d-flex flex-wrap justify-content-between align-items-center">
        <span><i class="fa fa-balance-scale"></i> Verificador A360 vs ClamAV en sitios</span>
        <form method="POST" action="{{ \Template_Engine::app('antivirus360') }}/verify" class="mb-0">
            <input type="hidden" name="_token" value="{{ $csrf }}">
            <button type="submit" class="btn btn-sm btn-outline-primary">
                <i class="fa fa-play"></i> Analizar ahora
            </button>
        </form>
    </div>
    <div class="card-body">
        @php $verification = $Page->getVerification(); @endphp
        <form method="GET" action="{{ \Template_Engine::app('antivirus360') }}" class="form-inline mb-3">
            <label class="small mr-2 mb-0">Desde
                <input type="date" name="from" value="{{ $verification['from'] }}" class="form-control form-control-sm">
            </label>
            <label class="small mr-2 mb-0">Hasta
                <input type="date" name="to" value="{{ $verification['to'] }}" class="form-control form-control-sm">
            </label>
            <button type="submit" class="btn btn-sm btn-outline-secondary">
                <i class="fa fa-filter"></i> Filtrar
            </button>
        </form>

        @if (empty($verification['runs']))
            <div class="alert alert-info mb-0 small">
                Sin análisis en ese rango. Pulsa <em>Analizar ahora</em> para revisar
                los sitios con ambos motores.
            </div>
        @else
            <div class="table-responsive mb-3">
                <table class="table table-sm mb-0">
                    <thead>
                        <tr>
                            <th>Fecha (local)</th><th>Analizados</th><th>Ambos</th>
                            <th>Solo A360</th><th>Solo ClamAV</th><th></th>
                        </tr>
                    </thead>
                    <tbody>
                    @foreach ($verification['runs'] as $run)
                        <tr class="{{ $run['run_id'] === $verification['run_id'] ? 'table-active' : '' }}">
                            <td class="text-nowrap">{{ date('d/m/Y \h\o\r\a: H:i', (int) ($run['created_at'] ?? 0)) }}</td>
                            <td>{{ (int) ($run['files'] ?? 0) }}</td>
                            <td>{{ (int) ($run['both_hits'] ?? 0) }}</td>
                            <td>{{ (int) ($run['only_a360'] ?? 0) }}</td>
                            <td>{{ (int) ($run['only_clam'] ?? 0) }}</td>
                            <td class="text-right">
                                <a class="btn btn-sm btn-outline-secondary"
                                   href="{{ \Template_Engine::app('antivirus360') }}?run={{ urlencode((string) $run['run_id']) }}&from={{ urlencode($verification['from']) }}&to={{ urlencode($verification['to']) }}">
                                    Ver
                                </a>
                            </td>
                        </tr>
                    @endforeach
                    </tbody>
                </table>
            </div>

            @if ($verification['run_id'] !== '' && !empty($verification['rows']))
                <h6 class="mt-3 mb-2">Detalle de la ejecución <code>{{ $verification['run_id'] }}</code></h6>
                <div class="table-responsive">
                    <table class="table table-sm mb-0">
                        <thead>
                            <tr>
                                <th>Archivo</th><th>Antivirus360</th><th>ClamAV</th>
                                <th>Reglas A360</th><th>Detalle ClamAV</th>
                            </tr>
                        </thead>
                        <tbody>
                        @foreach ($verification['rows'] as $row)
                            @continue(empty($row['antivirus360']) && empty($row['clamav']))
                            <tr class="{{ !empty($row['clamav']) && empty($row['antivirus360']) ? 'table-warning' : '' }}">
                                <td class="text-break"><code>{{ $row['path'] }}</code></td>
                                <td>
                                    @if (!empty($row['antivirus360']))
                                        <span class="badge badge-danger">detecta</span>
                                    @else
                                        <span class="badge badge-light" style="color:#212529;border:1px solid #dee2e6;">no</span>
                                    @endif
                                </td>
                                <td>
                                    @if (!empty($row['clamav']))
                                        <span class="badge badge-warning">detecta</span>
                                    @else
                                        <span class="badge badge-light" style="color:#212529;border:1px solid #dee2e6;">no</span>
                                    @endif
                                </td>
                                <td class="small">{{ implode(', ', (array) ($row['our_rules'] ?? [])) ?: '-' }}</td>
                                <td class="small">{{ $row['clamav_detail'] ?: '-' }}</td>
                            </tr>
                        @endforeach
                        </tbody>
                    </table>
                </div>
                <p class="small text-muted mt-2 mb-0">
                    Instantánea guardada de esa ejecución; solo se listan archivos detectados
                    por algún motor.
                </p>
            @endif
        @endif

        @if (!empty($learned))
            <div class="mt-3">
                <h6 class="mb-2">Hashes aprendidos</h6>
                <div class="table-responsive">
                    <table class="table table-sm mb-0">
                        <thead>
                            <tr><th>Fecha</th><th>Archivo</th><th>Hash</th><th></th></tr>
                        </thead>
                        <tbody>
                        @foreach ($learned as $item)
                            <tr>
                                <td class="text-nowrap">{{ date('d/m/Y \h\o\r\a: H:i', (int) ($item['created_at'] ?? 0)) }}</td>
                                <td class="text-break small">{{ $item['path'] ?: '-' }}</td>
                                <td><code>{{ substr((string) ($item['sha256'] ?? ''), 0, 12) }}</code></td>
                                <td class="text-right">
                                    <form method="POST" action="{{ \Template_Engine::app('antivirus360') }}/unlearn" class="mb-0">
                                        <input type="hidden" name="_token" value="{{ $csrf }}">
                                        <input type="hidden" name="id" value="{{ (int) ($item['id'] ?? 0) }}">
                                        <button type="submit" class="btn btn-sm btn-outline-danger">
                                            <i class="fa fa-times"></i> Quitar
                                        </button>
                                    </form>
                                </td>
                            </tr>
                        @endforeach
                        </tbody>
                    </table>
                </div>
            </div>
        @endif
    </div>
</div>
@endif
@if (!$isAdmin)
<script>
(function () {
    var form = document.getElementById('a360-scan-form');
    if (!form || !window.fetch) {
        return;
    }
    var baseUrl = form.getAttribute('data-base-url') || '';
    var btn = document.getElementById('a360-scan-btn');
    var box = document.getElementById('a360-scan-progress');
    var title = document.getElementById('a360-scan-title');
    var countEl = document.getElementById('a360-scan-count');
    var pathEl = document.getElementById('a360-scan-path');
    var bar = document.getElementById('a360-scan-bar');
    var timer = null;

    function setRunning(running, text) {
        if (btn) {
            btn.disabled = running;
        }
        if (box && running) {
            box.className = 'alert alert-info';
        }
        if (title && text) {
            title.textContent = text;
        }
    }

    function poll(jobId) {
        fetch(baseUrl + '/scan-status?job_id=' + encodeURIComponent(jobId), {
            headers: {'Accept': 'application/json', 'X-Requested-With': 'XMLHttpRequest'},
            credentials: 'same-origin'
        })
            .then(function (resp) { return resp.json(); })
            .then(function (data) {
                if (!data || !data.ok || !data.job) {
                    setRunning(false, (data && data.error) || 'No se pudo consultar el escaneo');
                    if (box) { box.className = 'alert alert-warning'; }
                    return;
                }
                var job = data.job;
                if (countEl) {
                    countEl.textContent = (job.files_scanned || 0) + ' archivo(s)';
                }
                if (pathEl) {
                    pathEl.textContent = job.current_path || '';
                }
                if (job.status === 'running') {
                    timer = window.setTimeout(function () { poll(jobId); }, 1200);
                    return;
                }
                setRunning(false);
                if (bar) {
                    bar.classList.remove('progress-bar-animated');
                }
                if (job.status === 'completed') {
                    var res = job.result || {};
                    var findings = res.findings_count || 0;
                    var clam = (res.clamav && res.clamav.hits) || 0;
                    if (box) {
                        box.className = findings > 0 || clam > 0 ? 'alert alert-warning' : 'alert alert-success';
                    }
                    if (title) {
                        title.textContent = 'Escaneo completado (' + (res.files_scanned || 0) + ' archivos, A360: ' + findings + ', ClamAV: ' + clam + '). Actualizando…';
                    }
                    window.setTimeout(function () { window.location.href = baseUrl; }, 800);
                } else {
                    if (box) { box.className = 'alert alert-danger'; }
                    if (title) { title.textContent = 'Error en escaneo: ' + (job.error || 'fallo desconocido'); }
                }
            })
            .catch(function () {
                setRunning(false, 'Error de red consultando el progreso');
                if (box) { box.className = 'alert alert-warning'; }
            });
    }

    form.addEventListener('submit', function (ev) {
        ev.preventDefault();
        if (timer) { window.clearTimeout(timer); }
        setRunning(true, 'Iniciando escaneo…');
        if (countEl) { countEl.textContent = '0 archivo(s)'; }
        if (pathEl) { pathEl.textContent = ''; }
        var body = new FormData(form);
        fetch(baseUrl + '/scan-start', {
            method: 'POST',
            body: body,
            headers: {'Accept': 'application/json', 'X-Requested-With': 'XMLHttpRequest'},
            credentials: 'same-origin'
        })
            .then(function (resp) { return resp.json(); })
            .then(function (data) {
                if (!data || !data.ok || !data.job || !data.job.job_id) {
                    setRunning(false, (data && data.error) || 'No se pudo iniciar el escaneo');
                    if (box) { box.className = 'alert alert-warning'; }
                    return;
                }
                setRunning(true, 'Escaneando sitio…');
                poll(data.job.job_id);
            })
            .catch(function () {
                form.submit();
            });
    });

    var activeJob = form.getAttribute('data-active-job') || '';
    if (activeJob) {
        setRunning(true, 'Escaneando sitio…');
        poll(activeJob);
    }
})();
</script>
@endif
@endif
@endsection
