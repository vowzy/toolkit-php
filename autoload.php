<?php

declare(strict_types=1);

/**
 * Zero-dependency PSR-4 autoloader for the Toolkit\ namespace.
 *
 * Use this if you are NOT using Composer:
 *
 *     require __DIR__ . '/autoload.php';
 *     $client = new \Toolkit\Toolkit($appId, $appPublicKeyB64);
 *
 * If you ARE using Composer, ignore this file and `require 'vendor/autoload.php'` instead.
 */
spl_autoload_register(static function (string $class): void {
    $prefix = 'Toolkit\\';
    if (!str_starts_with($class, $prefix)) {
        return;
    }
    $relative = substr($class, strlen($prefix));
    $file = __DIR__ . '/src/' . str_replace('\\', '/', $relative) . '.php';
    if (is_file($file)) {
        require $file;
    }
});
