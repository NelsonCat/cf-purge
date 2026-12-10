<?php
// Shared setup: config, database, session, security helpers.
declare(strict_types=1);

const APP_DIR = __DIR__;
const CONFIG_FILE = APP_DIR . '/config.php';

ini_set('display_errors', '0');
error_reporting(E_ALL);

function config(): array
{
    static $c = null;
    if ($c === null) {
        $c = is_file(CONFIG_FILE) ? (require CONFIG_FILE) : [];
        if (!is_array($c)) $c = [];
    }
    return $c;
}

function is_installed(): bool
{
    return !empty(config()['app_key']) && !empty(config()['db']);
}

function make_pdo(array $db): PDO
{
    $opts = [
        PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        PDO::ATTR_EMULATE_PREPARES => false,
    ];
    if (($db['driver'] ?? 'mysql') === 'sqlite') {
        $pdo = new PDO('sqlite:' . $db['path'], null, null, $opts);
        $pdo->exec('PRAGMA foreign_keys = ON');
        return $pdo;
    }
    $dsn = sprintf('mysql:host=%s;port=%d;dbname=%s;charset=utf8mb4', $db['host'], (int)($db['port'] ?? 3306), $db['name']);
    return new PDO($dsn, $db['user'], $db['pass'], $opts);
}

function db(): PDO
{
    static $pdo = null;
    if ($pdo === null) $pdo = make_pdo(config()['db']);
    return $pdo;
}

function q(string $sql, array $args = []): PDOStatement
{
    $st = db()->prepare($sql);
    $st->execute($args);
    return $st;
}

function now(): string
{
    return gmdate('Y-m-d H:i:s');
}

function is_https(): bool
{
    return (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off')
        || (($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '') === 'https')
        || (($_SERVER['SERVER_PORT'] ?? '') == 443);
}

function start_session(): void
{
    if (session_status() === PHP_SESSION_ACTIVE) return;
    session_name('cfpurge');
    session_set_cookie_params([
        'lifetime' => 0,
        'path' => '/',
        'secure' => is_https(),
        'httponly' => true,
        'samesite' => 'Strict',
    ]);
    session_start();
    // Idle timeout: 12 hours.
    $last = $_SESSION['last_seen'] ?? 0;
    if ($last && time() - $last > 12 * 3600) {
        $_SESSION = [];
        session_regenerate_id(true);
    }
    $_SESSION['last_seen'] = time();
}

function csrf_token(): string
{
    if (empty($_SESSION['csrf'])) $_SESSION['csrf'] = bin2hex(random_bytes(32));
    return $_SESSION['csrf'];
}

function current_user(bool $reload = false): ?array
{
    static $u = false;
    if ($u !== false && !$reload) return $u;
    $id = $_SESSION['uid'] ?? null;
    $u = null;
    if ($id) {
        $row = q('SELECT id, username, is_admin, active, must_change_pw, last_login FROM cfp_users WHERE id = ?', [$id])->fetch();
        if ($row && (int)$row['active'] === 1) {
            $row['id'] = (int)$row['id'];
            $row['is_admin'] = (int)$row['is_admin'] === 1;
            $row['must_change_pw'] = (int)$row['must_change_pw'] === 1;
            unset($row['active']);
            $u = $row;
        } else {
            unset($_SESSION['uid']);
        }
    }
    return $u;
}

function client_ip(): string
{
    return substr((string)($_SERVER['REMOTE_ADDR'] ?? ''), 0, 45);
}

// ---- secrets (Cloudflare tokens) are encrypted at rest with AES-256-GCM ----

function app_key(): string
{
    return base64_decode(config()['app_key']);
}

function encrypt_secret(string $plain): string
{
    $iv = random_bytes(12);
    $tag = '';
    $ct = openssl_encrypt($plain, 'aes-256-gcm', app_key(), OPENSSL_RAW_DATA, $iv, $tag);
    if ($ct === false) throw new RuntimeException('Encryption failed');
    return base64_encode($iv . $tag . $ct);
}

function decrypt_secret(string $enc): string
{
    $raw = base64_decode($enc);
    $plain = openssl_decrypt(substr($raw, 28), 'aes-256-gcm', app_key(), OPENSSL_RAW_DATA, substr($raw, 0, 12), substr($raw, 12, 16));
    if ($plain === false) throw new RuntimeException('Could not decrypt a stored token (was app_key changed?)');
    return $plain;
}

function token_hint(string $t): string
{
    return substr($t, 0, 4) . '…' . substr($t, -4);
}
