@php
    $status = $Page->getStatus();
    $incidents = $Page->getIncidents();
@endphp

<div class="row">
    <div class="col-12">
        <h2 class="mb-3">Antivirus360</h2>

        @if (session('message'))
            <div class="alert alert-success">{{ session('message') }}</div>
        @endif
        @if (session('error'))
            <div class="alert alert-danger">{{ session('error') }}</div>
        @endif

        <form method="POST" action="{{ url()->current() }}/scan" class="mb-3">
            <input type="hidden" name="_token" value="{{ \Session::get(\Auth_UI::CSRF_KEY, '') }}">
            <button type="submit" class="btn btn-primary">
                Escanear mi sitio
            </button>
            <span class="text-muted ml-2">Solo se analiza la carpeta de tu cuenta; un escaneo a la vez.</span>
        </form>

        @if (!empty($status['error']))
            <div class="alert alert-warning">
                Daemon de Antivirus360: {{ $status['error'] }}
            </div>
        @elseif (empty($status))
            <div class="alert alert-warning">
                El daemon de Antivirus360 no está disponible o no respondió.
            </div>
        @else
            <div class="card mb-3">
                <div class="card-body">
                    <h5 class="card-title">Estado del daemon</h5>
                    <dl class="row mb-0">
                        <dt class="col-sm-3">Versión</dt>
                        <dd class="col-sm-9">{{ $status['version'] ?? 'desconocida' }}</dd>
                        <dt class="col-sm-3">Tiempo activo</dt>
                        <dd class="col-sm-9">{{ $status['uptime_seconds'] ?? 0 }} s</dd>
                        <dt class="col-sm-3">Incidentes</dt>
                        <dd class="col-sm-9">{{ $status['incidents'] ?? 0 }}</dd>
                        @if (!empty($status['watchdog']))
                            <dt class="col-sm-3">Watchdog</dt>
                            <dd class="col-sm-9">
                                {{ !empty($status['watchdog']['running']) ? 'activo' : 'detenido' }}
                            </dd>
                        @endif
                    </dl>
                </div>
            </div>
        @endif

        <div class="card">
            <div class="card-body">
                <h5 class="card-title">Últimos incidentes</h5>
                @if (empty($incidents))
                    <p class="text-muted mb-0">Sin incidentes registrados.</p>
                @else
                    <div class="table-responsive">
                        <table class="table table-sm table-striped mb-0">
                            <thead>
                                <tr>
                                    <th>Fecha</th>
                                    <th>Ruta</th>
                                    <th>Acción</th>
                                    <th>Severidad</th>
                                    <th>Reglas</th>
                                </tr>
                            </thead>
                            <tbody>
                                @foreach ($incidents as $incident)
                                    <tr>
                                        <td>{{ date('Y-m-d H:i', (int) ($incident['created_at'] ?? 0)) }}</td>
                                        <td class="text-break">{{ $incident['path'] ?? '' }}</td>
                                        <td>{{ $incident['action'] ?? '' }}</td>
                                        <td>{{ $incident['severity'] ?? '' }}</td>
                                        <td>{{ implode(', ', (array) ($incident['rule_ids'] ?? [])) }}</td>
                                    </tr>
                                @endforeach
                            </tbody>
                        </table>
                    </div>
                @endif
            </div>
        </div>
    </div>
</div>
