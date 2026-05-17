<?php
// Servir les fichiers statiques existants directement
if (php_sapi_name() === 'cli-server') {
    if (is_file(__DIR__ . parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH))) {
        return false;
    }
}
// Tout le reste → api.php
require __DIR__ . '/api.php';