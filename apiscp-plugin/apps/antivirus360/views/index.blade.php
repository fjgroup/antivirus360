@extends('theme::layout')

@section('content')
@php
    $isAdmin = \UCard::get()->is('admin');
    $status = $Page->getStatus();
    $incidents = $Page->getIncidents();
    $vault = $isAdmin ? [] : $Page->getVaultEntries();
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
@endphp

<div class="row mb-3">
    <div class="col-12 d-flex flex-wrap justify-content-between align-items-center">
        <h2 class="mb-0"><i class="fa fa-shield mr-1"></i> Antivirus360</h2>
        @if (!$isAdmin)
            <form method="POST" action="{{ \Template_Engine::app('antivirus360') }}/scan" class="mb-0">
                <input type="hidden" name="_token" value="{{ \Session::get(\Auth_UI::CSRF_KEY, '') }}">
                <button type="submit" class="btn btn-primary">
                    <i class="fa fa-search"></i> Escanear mi sitio
                </button>
            </form>
        @endif
    </div>
</div>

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

<div class="card">
    <div class="card-header d-flex justify-content-between align-items-center">
        <span><i class="fa fa-history"></i> Últimos incidentes</span>
        <span class="small text-muted">{{ $isAdmin ? 'Todas las cuentas' : 'Solo se analiza la carpeta de tu cuenta' }}</span>
    </div>
    @if (empty($incidents))
        <div class="card-body text-center text-muted py-5">
            <i class="fa fa-shield fa-3x mb-3 text-success"></i>
            <p class="mb-0">Sin incidentes registrados.</p>
        </div>
    @else
        <div class="table-responsive">
            <table class="table table-sm table-striped table-hover mb-0">
                <thead>
                    <tr>
                        <th>Fecha</th>
                        @if ($isAdmin)
                            <th>Sitio</th>
                        @endif
                        <th>Ruta</th>
                        <th>Acción</th>
                        <th>Severidad</th>
                        <th>Reglas</th>
                        <th>Acciones</th>
                    </tr>
                </thead>
                <tbody>
                    @foreach ($incidents as $incident)
                        @php
                            $severity = $incident['severity'] ?? 'info';
                            $badge = match ($severity) {
                                'critical' => 'danger',
                                'high' => 'warning',
                                'medium' => 'info',
                                'low' => 'secondary',
                                default => 'light',
                            };
                        @endphp
                        <tr>
                            <td class="text-nowrap">{{ date('Y-m-d H:i', (int) ($incident['created_at'] ?? 0)) }}</td>
                            @if ($isAdmin)
                                <td class="text-nowrap">{{ $incident['site'] ?: '-' }}</td>
                            @endif
                            @php
                                $physicalPath = (string) ($incident['path'] ?? '');
                                $virtualPath = preg_replace('#^/home/virtual/[^/]+/(?:fst|shadow)#', '', $physicalPath);
                                $fileManagerUrl = $virtualPath && $virtualPath !== $physicalPath
                                    ? \Template_Engine::app('filemanager') . '?cwd=' . urlencode(dirname($virtualPath)) . '&f=' . urlencode($virtualPath)
                                    : '';
                            @endphp
                            <td class="text-break">
                                {{ $physicalPath }}
                                @if ($fileManagerUrl)
                                    <a href="{{ $fileManagerUrl }}" target="_blank" rel="noopener" class="ml-1"
                                       title="Abrir en el gestor de archivos">
                                        <i class="fa fa-folder-open"></i>
                                    </a>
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
                                @if (in_array($incident['action'] ?? '', ['surgical', 'restore_cms'], true))
                                    <form method="POST" action="{{ \Template_Engine::app('antivirus360') }}/clean" class="mb-1"
                                          onsubmit="return confirm('¿Limpiar el código malicioso de este archivo? Se guardará una copia en el Vault por si algo se rompe.');">
                                        <input type="hidden" name="_token" value="{{ $csrf }}">
                                        <input type="hidden" name="id" value="{{ (int) ($incident['id'] ?? 0) }}">
                                        <button type="submit" class="btn btn-sm btn-outline-warning" title="Extirpar solo el código malicioso detectado (copia previa en el Vault)">
                                            <i class="fa fa-scissors"></i> Limpiar
                                        </button>
                                    </form>
                                @endif
                                @if (!$isAdmin)
                                    <form method="POST" action="{{ \Template_Engine::app('antivirus360') }}/whitelist" class="mb-0">
                                        <input type="hidden" name="_token" value="{{ $csrf }}">
                                        <input type="hidden" name="id" value="{{ (int) ($incident['id'] ?? 0) }}">
                                        <button type="submit" class="btn btn-sm btn-outline-secondary" title="Aprobar este archivo (ruta + contenido): no volver a alertar">
                                            <i class="fa fa-check-circle"></i> Aprobar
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

@if (!$isAdmin)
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
                            <td class="text-nowrap">{{ $entry['created_at'] ?? '' }}</td>
                            <td class="text-break">{{ $entry['path'] ?? '' }}</td>
                            <td>{{ $actionLabels[$entry['action'] ?? ''] ?? ($entry['action'] ?? '') }}</td>
                            <td>
                                @if ($restored)
                                    <span class="badge badge-success">restaurado</span>
                                @else
                                    <span class="badge badge-warning">pendiente</span>
                                @endif
                            </td>
                            <td class="text-right">
                                @if (!$restored && empty($entry['kind']))
                                    <form method="POST" action="{{ \Template_Engine::app('antivirus360') }}/restore" class="mb-0">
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
                            <td class="text-nowrap">{{ date('Y-m-d H:i', (int) ($entry['created_at'] ?? 0)) }}</td>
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
<div class="card mt-3 border-danger">
    <div class="card-header text-danger">
        <i class="fa fa-trash"></i> Desinstalar Antivirus360
    </div>
    <div class="card-body">
        <p class="small mb-2">
            Se detendrá el daemon y se retirarán la app y el módulo del panel.
            Los datos (Vault e incidentes) se conservan; para borrarlos usa
            <code>./deploy/uninstall.sh --purge</code> desde el repositorio.
        </p>
        <form method="POST" action="{{ \Template_Engine::app('antivirus360') }}/uninstall"
              onsubmit="return confirm('¿Desinstalar Antivirus360?');">
            <input type="hidden" name="_token" value="{{ $csrf }}">
            <div class="mb-2">
                <input type="checkbox" name="confirm" value="1" id="a360-confirm" required>
                <label class="small mb-0 ml-1" for="a360-confirm">
                    Confirmo que quiero desinstalar Antivirus360
                </label>
            </div>
            <button type="submit" class="btn btn-sm btn-danger">
                <i class="fa fa-trash"></i> Desinstalar
            </button>
        </form>
    </div>
</div>

<div class="card mt-3">
    <div class="card-header d-flex flex-wrap justify-content-between align-items-center">
        <span><i class="fa fa-balance-scale"></i> Comparación con ClamAV</span>
        <form method="POST" action="{{ \Template_Engine::app('antivirus360') }}/compare" class="mb-0">
            <input type="hidden" name="_token" value="{{ $csrf }}">
            <button type="submit" class="btn btn-sm btn-outline-primary">
                <i class="fa fa-play"></i> Comparar ahora
            </button>
        </form>
    </div>
    <div class="card-body">
        @php
            $compare = $Page->getCompare();
            $report = is_array($compare['report'] ?? null) ? $compare['report'] : null;
            $metrics = is_array($report['metrics'] ?? null) ? $report['metrics'] : [];
            $learned = $Page->getLearnedHashes();
            $learnedHashes = array_column($learned, 'sha256');
            $generatedAt = '';
            if (!empty($compare['generated_at']) && ($ts = strtotime((string) $compare['generated_at'])) !== false) {
                $generatedAt = gmdate('d-m-Y', $ts) . ' hora: ' . gmdate('H:i:s', $ts);
            }
        @endphp
        <p class="small text-muted">
            Corpus etiquetado (<code>infected/</code> + <code>clean/</code>):
            <code>{{ $compare['corpus'] ?? '/var/lib/antivirus360/corpus' }}</code>
            @if ($generatedAt)
                · última comparación: {{ $generatedAt }}
            @endif
        </p>
        @if (empty($compare['corpus_ready']))
            <div class="alert alert-warning mb-0 small">
                No hay corpus disponible. Crea <code>infected/</code> y <code>clean/</code>
                en esa ruta para comparar Antivirus360 con ClamAV.
            </div>
        @elseif (!$report)
            <div class="alert alert-info mb-0 small">
                Corpus listo. Pulsa <em>Comparar ahora</em> para generar el resumen.
            </div>
        @else
            <div class="table-responsive">
                <table class="table table-sm table-striped mb-2">
                    <thead>
                        <tr>
                            <th>Motor</th>
                            <th class="text-right">Aciertos (TP)</th>
                            <th class="text-right">Alarmas falsas (FP)</th>
                            <th class="text-right">No detectados (FN)</th>
                            <th class="text-right">Correctos (TN)</th>
                            <th class="text-right">Cobertura</th>
                            <th class="text-right">Precisión</th>
                            <th class="text-right">Tasa FP</th>
                        </tr>
                    </thead>
                    <tbody>
                    @foreach (['antivirus360' => 'Antivirus360', 'clamav' => 'ClamAV'] as $key => $label)
                        @php $m = is_array($metrics[$key] ?? null) ? $metrics[$key] : []; @endphp
                        <tr>
                            <td>{{ $label }}</td>
                            <td class="text-right">{{ $m['tp'] ?? 0 }}</td>
                            <td class="text-right">{{ $m['fp'] ?? 0 }}</td>
                            <td class="text-right">{{ $m['fn'] ?? 0 }}</td>
                            <td class="text-right">{{ $m['tn'] ?? 0 }}</td>
                            <td class="text-right">{{ number_format(100 * (float) ($m['recall'] ?? 0), 1) }}%</td>
                            <td class="text-right">{{ number_format(100 * (float) ($m['precision'] ?? 0), 1) }}%</td>
                            <td class="text-right">{{ number_format(100 * (float) ($m['fp_rate'] ?? 0), 2) }}%</td>
                        </tr>
                    @endforeach
                    </tbody>
                </table>
            </div>
            <span class="badge badge-{{ !empty($report['parity']) ? 'success' : 'warning' }}">
                Paridad: {{ !empty($report['parity']) ? 'SÍ' : 'NO' }}
            </span>
            <span class="small text-muted ml-2">
                Cobertura = de lo infectado, cuánto detecta · Precisión = de lo marcado,
                cuánto es malicioso · Tasa FP = limpios marcados por error.
            </span>

            @php
                $rows = is_array($report['rows'] ?? null) ? $report['rows'] : [];
                $both = count(array_filter($rows, static fn ($r) => !empty($r['antivirus360']) && !empty($r['clamav'])));
                $onlyOurs = count(array_filter($rows, static fn ($r) => !empty($r['antivirus360']) && empty($r['clamav'])));
                $onlyClam = count(array_filter($rows, static fn ($r) => !empty($r['clamav']) && empty($r['antivirus360'])));
                $neither = count($rows) - $both - $onlyOurs - $onlyClam;
            @endphp
            <div class="mt-3">
                <h6 class="mb-2">Comparación por archivo</h6>
                <div class="mb-2">
                    <span class="badge badge-success">Ambos detectan: {{ $both }}</span>
                    <span class="badge badge-info">Solo Antivirus360: {{ $onlyOurs }}</span>
                    <span class="badge badge-warning">Solo ClamAV: {{ $onlyClam }}</span>
                    <span class="badge badge-secondary">Ninguno: {{ $neither }}</span>
                </div>
                <div class="table-responsive">
                    <table class="table table-sm mb-0">
                        <thead>
                            <tr>
                                <th>Archivo</th>
                                <th>Etiqueta</th>
                                <th>Antivirus360</th>
                                <th>ClamAV</th>
                                <th>Reglas A360</th>
                                <th></th>
                            </tr>
                        </thead>
                        <tbody>
                        @foreach ($rows as $row)
                            @php
                                $rowHash = (string) ($row['sha256'] ?? '');
                                $isLearned = $rowHash !== '' && in_array($rowHash, $learnedHashes, true);
                                $isClamOnly = !empty($row['clamav']) && empty($row['antivirus360']);
                            @endphp
                            <tr>
                                <td class="text-break"><code>{{ $compare['corpus'] }}/{{ $row['path'] }}</code></td>
                                <td>{{ $row['label'] ?? '-' }}</td>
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
                                <td class="text-right">
                                    @if ($isClamOnly)
                                        @if ($isLearned)
                                            <span class="badge badge-success">aprendido</span>
                                        @else
                                            <form method="POST" action="{{ \Template_Engine::app('antivirus360') }}/learn" class="mb-0">
                                                <input type="hidden" name="_token" value="{{ $csrf }}">
                                                <input type="hidden" name="path" value="{{ $row['path'] }}">
                                                <button type="submit" class="btn btn-sm btn-outline-primary"
                                                        title="Que Antivirus360 reconozca este archivo por su hash">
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
                <p class="small text-muted mt-2 mb-0">
                    Etiqueta = ground truth del corpus (infectado/limpio). Las métricas de arriba
                    solo tienen sentido con ese etiquetado; esta tabla compara lo que detecta cada motor.
                </p>
            </div>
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
                                <td class="text-nowrap">{{ date('Y-m-d H:i', (int) ($item['created_at'] ?? 0)) }}</td>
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
@endsection
