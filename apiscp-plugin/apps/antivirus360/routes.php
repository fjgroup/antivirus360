<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Route;

Route::get('', 'Page@index');
Route::post('scan', 'Page@scan');
Route::post('scan-start', 'Page@scanStart');
Route::get('scan-status', 'Page@scanStatus');
Route::post('cms-verify', 'Page@cmsVerify');
Route::post('db-scan', 'Page@dbScan');
Route::post('db-apply', 'Page@dbApply');
Route::post('host-audit', 'Page@hostAudit');
Route::post('restart', 'Page@restart');
Route::post('update', 'Page@update');
Route::post('waf-rule', 'Page@wafRule');
Route::post('fortify', 'Page@fortify');
Route::post('restore', 'Page@restore');
Route::post('whitelist', 'Page@whitelist');
Route::post('whitelist-remove', 'Page@whitelistRemove');
Route::post('clean', 'Page@clean');
Route::post('verify', 'Page@verify');
Route::post('learn', 'Page@learn');
Route::post('unlearn', 'Page@unlearn');
Route::post('notify-settings', 'Page@notifySettings');
Route::post('notify-test', 'Page@notifyTest');
