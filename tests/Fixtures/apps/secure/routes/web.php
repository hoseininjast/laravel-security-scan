<?php

use App\Http\Controllers\Auth\AuthenticatedSessionController;
use Illuminate\Support\Facades\Route;

Route::post('/login', [AuthenticatedSessionController::class, 'store'])->name('login');
Route::post('/register', fn () => 'ok')->middleware('throttle:6,1')->name('register');
Route::post('/forgot-password', fn () => 'sent')->middleware('throttle:password-reset')->name('password.email');
Route::get('/dashboard', fn () => 'ok');
Route::get('/testimonials', fn () => 'ok');
