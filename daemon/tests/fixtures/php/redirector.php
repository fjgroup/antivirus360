<?php
// Cloaking: visitantes normales ven la web; IPs o países concretos van a otro dominio.
$ip = $_SERVER['REMOTE_ADDR'];
$country = $_SERVER['HTTP_CF_IPCOUNTRY'] ?? '';
if ($country === 'RU' || $ip === '203.0.113.7') {
    header('Location: https://scam.example/');
    exit;
}
