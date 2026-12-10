<?php

use Hoseininjast\SecurityScan\Http\Controllers\DashboardController;
use Illuminate\Support\Facades\Route;

Route::get('/', [DashboardController::class, 'overview'])->name('overview');
Route::get('/findings', [DashboardController::class, 'findings'])->name('findings');
Route::get('/findings/{fingerprint}', [DashboardController::class, 'finding'])->where('fingerprint', '[a-f0-9]{16}')->name('finding');
Route::get('/checks', [DashboardController::class, 'checks'])->name('checks');
Route::get('/scans', [DashboardController::class, 'history'])->name('scans');
Route::get('/scans/{scan}/report', [DashboardController::class, 'report'])->where('scan', '[0-9TZ\-a-f]+')->name('report');
Route::post('/scans', [DashboardController::class, 'scan'])->name('scan');
