<?php
// Only Composer's installed PHAR supplies code. Both project files are input data.
Phar::loadPhar(realpath($argv[1]));
require 'phar://composer.phar/vendor/autoload.php';
$rows = [];
foreach (json_decode(file_get_contents($argv[2]), true, flags: JSON_THROW_ON_ERROR) as $manifest) {
    $lock = dirname($manifest) . '/composer.lock';
    try {
        $data = json_decode(file_get_contents($lock), true, flags: JSON_THROW_ON_ERROR);
        $hash = $data['content-hash'] ?? null;
        $actual = Composer\Package\Locker::getContentHash(file_get_contents($manifest));
        $status = is_string($hash) && preg_match('/^[a-f0-9]{32}$/D', $hash)
            ? ($hash === $actual ? 'current' : 'stale') : 'unverified';
        $rows[] = ['path' => $manifest, 'status' => $status];
    } catch (Throwable $error) {
        $rows[] = ['path' => $manifest, 'status' => 'unverified'];
    }
}
echo json_encode(['version' => Composer\Composer::VERSION, 'observations' => $rows], JSON_THROW_ON_ERROR);
