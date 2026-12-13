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
}
