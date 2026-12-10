<?php

use App\Http\Controllers\AuthController;
use App\Http\Controllers\DebugController;
use Illuminate\Support\Facades\Route;

Route::post('/login', [AuthController::class, 'login'])->name('login');
Route::post('/register', [AuthController::class, 'register'])->name('register');
Route::post('/forgot-password', fn () => 'sent')->name('password.email');

Route::get('/phpinfo', fn () => phpinfo());
Route::get('/server-info', [DebugController::class, 'info']);
Route::get('/test', fn () => 'ok');
Route::get('/debug-mail', fn () => 'ok');
