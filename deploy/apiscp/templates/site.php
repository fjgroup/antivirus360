<?php
if ($templateClass->getApplicationFromId('dev')->exists()) {
    $templateClass->getApplicationFromId('dev')->remove();
}

$templateClass->create_link('Antivirus360', '/apps/antivirus360', true, '<i class="fa fa-shield" style="width:17.5px;margin-right:12.8px;text-align:center;display:inline-block"></i>', '');
