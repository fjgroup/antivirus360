<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Route;

Route::get('', 'Page@index');
Route::post('scan', 'Page@scan');
