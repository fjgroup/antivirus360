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
        return is_array($incidents) ? array_values($incidents) : [];
    }

    /**
     * Lanza un escaneo del sitio y vuelve al panel con el resultado.
     */
    public function scan(): \Illuminate\Http\RedirectResponse
    {
        $result = \cmd('antivirus360_scan');
        if ($result === false) {
            return back()->with(
                'error',
                'No se pudo iniciar el escaneo: el daemon no responde o ya hay uno en curso para tu cuenta.'
            );
        }
        $files = (int) ($result['files_scanned'] ?? 0);
        $findings = (int) ($result['findings_count'] ?? 0);
        return back()->with(
            'message',
            "Escaneo completado: {$files} archivo(s) revisados, {$findings} hallazgo(s)."
        );
    }
}
