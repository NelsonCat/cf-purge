<?php
// JSON API for the Cache Purge app.  api.php?a=<action>
declare(strict_types=1);

require __DIR__ . '/app/bootstrap.php';
require __DIR__ . '/app/cloudflare.php';
require __DIR__ . '/app/schema.php';

const EXPIRY_WARN_DAYS = 14; // warn this many days before a token expires
const RETENTION_CHOICES = [0, 30, 90, 180, 365, 730, 1825]; // history retention in days; 0 = keep forever

header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store');
header('X-Content-Type-Options: nosniff');

function out(array $data, int $status = 200): void
{
    http_response_code($status);
    echo json_encode(['ok' => true] + $data, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
    exit;
}

function fail(string $msg, int $status = 400): void
{
    http_response_code($status);
    echo json_encode(['ok' => false, 'error' => $msg], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
    exit;
}

if (!is_installed()) fail('The app is not installed yet. Open install.php.', 503);

try {
    migrate(db());
    start_session();
    $action = (string)($_GET['a'] ?? '');
    $method = $_SERVER['REQUEST_METHOD'];
    $in = [];

    if ($method === 'POST') {
        // CSRF: every POST must carry the session's token in a header (cross-site forms cannot set headers).
        if (!hash_equals(csrf_token(), (string)($_SERVER['HTTP_X_CSRF_TOKEN'] ?? ''))) fail('Session expired. Reload the page.', 419);
        $in = json_decode((string)file_get_contents('php://input'), true);
        if (!is_array($in)) $in = [];
    } elseif ($method !== 'GET') {
        fail('Method not allowed', 405);
    }

    // ---------- public ----------
    if ($action === 'me' && $method === 'GET') {
        out(['user' => current_user(), 'csrf' => csrf_token()]);
    }
    if ($action === 'login' && $method === 'POST') action_login($in);

    // ---------- signed in ----------
    $me = current_user();
    if (!$me) fail('Please sign in.', 401);

    if ($action === 'logout' && $method === 'POST') {
        $_SESSION = [];
        session_regenerate_id(true);
        out([]);
    }
    if ($action === 'change_password' && $method === 'POST') action_change_password($me, $in);
    if ($me['must_change_pw']) fail('You must change your password first.', 403);

    $routes = [
        'GET zones' => 'action_zones',
        'POST purge' => 'action_purge',
        'GET history' => 'action_history',
        'GET history_export' => 'admin_history_export', // admins only
        'GET settings' => 'admin_settings',
        'POST settings_set' => 'admin_settings_set',
        'GET tokens' => 'action_tokens',
        'GET alerts' => 'action_alerts',
        'POST token_add' => 'action_token_add',
        'POST token_replace' => 'action_token_replace',
        'POST token_refresh' => 'action_token_refresh',
        'POST token_delete' => 'action_token_delete',
        // admin only
        'GET users' => 'admin_users',
        'POST user_create' => 'admin_user_create',
        'POST user_update' => 'admin_user_update',
        'POST user_delete' => 'admin_user_delete',
        'GET access' => 'admin_access',
        'POST access_set' => 'admin_access_set',
    ];
    $fn = $routes["$method $action"] ?? null;
    if (!$fn) fail('Unknown action', 404);
    if (str_starts_with($fn, 'admin_') && !$me['is_admin']) fail('Admins only.', 403);
    $fn($me, $in);
} catch (Throwable $e) {
    error_log('[cf-purge] ' . $e);
    fail('Server error: ' . $e->getMessage(), 500);
}

// =====================================================================
// Auth
// =====================================================================

function action_login(array $in): void
{
    $username = strtolower(trim((string)($in['username'] ?? '')));
    $password = (string)($in['password'] ?? '');
    $ip = client_ip();
    $since = gmdate('Y-m-d H:i:s', time() - 900);

    q('DELETE FROM cfp_login_attempts WHERE created_at < ?', [gmdate('Y-m-d H:i:s', time() - 86400)]);
    $byIp = (int)q('SELECT COUNT(*) FROM cfp_login_attempts WHERE ip = ? AND created_at > ?', [$ip, $since])->fetchColumn();
    $byUser = (int)q('SELECT COUNT(*) FROM cfp_login_attempts WHERE username = ? AND created_at > ?', [$username, $since])->fetchColumn();
    if ($byIp >= 20 || $byUser >= 5) fail('Too many failed sign-in attempts. Try again in 15 minutes.', 429);

    $u = q('SELECT id, password_hash, active FROM cfp_users WHERE username = ?', [$username])->fetch();
    // Always run a hash check so timing does not reveal whether the username exists.
    $hash = $u['password_hash'] ?? password_hash(random_bytes(12), PASSWORD_DEFAULT);
    $valid = password_verify($password, $hash) && $u && (int)$u['active'] === 1;
    if (!$valid) {
        q('INSERT INTO cfp_login_attempts (ip, username, created_at) VALUES (?, ?, ?)', [$ip, $username, now()]);
        fail('Wrong username or password.', 401);
    }
    q('DELETE FROM cfp_login_attempts WHERE username = ?', [$username]);
    if (password_needs_rehash($hash, PASSWORD_DEFAULT)) {
        q('UPDATE cfp_users SET password_hash = ? WHERE id = ?', [password_hash($password, PASSWORD_DEFAULT), $u['id']]);
    }
    q('UPDATE cfp_users SET last_login = ? WHERE id = ?', [now(), $u['id']]);
    session_regenerate_id(true);
    $_SESSION['uid'] = (int)$u['id'];
    unset($_SESSION['csrf']);
    out(['user' => current_user(), 'csrf' => csrf_token()]);
}

function check_password_strength(string $pw): void
{
    if (strlen($pw) < 10) fail('Password must be at least 10 characters.');
    if (strlen($pw) > 200) fail('Password is too long.');
}

function action_change_password(array $me, array $in): void
{
    $cur = (string)($in['current'] ?? '');
    $new = (string)($in['new'] ?? '');
    $hash = q('SELECT password_hash FROM cfp_users WHERE id = ?', [$me['id']])->fetchColumn();
    if (!password_verify($cur, (string)$hash)) fail('Current password is wrong.');
    check_password_strength($new);
    if ($new === $cur) fail('New password must be different.');
    q('UPDATE cfp_users SET password_hash = ?, must_change_pw = 0 WHERE id = ?', [password_hash($new, PASSWORD_DEFAULT), $me['id']]);
    session_regenerate_id(true);
    out(['user' => current_user(true)]);
}

// =====================================================================
// Zones & purge
// =====================================================================

/** Every zone this user may purge, one row per (token, zone). */
function accessible_zones(array $me): array
{
    $cols = 't.id AS token_id, t.label AS token_label, t.owner_id, z.zone_id, z.zone_name, z.plan, z.status';
    $rows = q("SELECT $cols FROM cfp_tokens t JOIN cfp_token_zones z ON z.token_id = t.id WHERE t.owner_id = ?", [$me['id']])->fetchAll();
    if ($me['is_admin']) {
        $shared = q("SELECT $cols FROM cfp_tokens t JOIN cfp_token_zones z ON z.token_id = t.id WHERE t.owner_id IS NULL")->fetchAll();
    } else {
        $shared = q("SELECT DISTINCT $cols FROM cfp_access a
            JOIN cfp_tokens t ON t.id = a.token_id AND t.owner_id IS NULL
            JOIN cfp_token_zones z ON z.token_id = t.id AND (a.zone_id = '*' OR a.zone_id = z.zone_id)
            WHERE a.user_id = ?", [$me['id']])->fetchAll();
    }
    $out = [];
    foreach (array_merge($rows, $shared) as $r) {
        $out[] = [
            'token_id' => (int)$r['token_id'],
            'token_label' => $r['token_label'],
            'personal' => $r['owner_id'] !== null,
            'zone_id' => $r['zone_id'],
            'name' => $r['zone_name'],
            'plan' => $r['plan'],
            'status' => $r['status'],
        ];
    }
    usort($out, fn($a, $b) => [$a['name'], $a['personal']] <=> [$b['name'], $b['personal']]);
    return $out;
}

function action_zones(array $me): void
{
    out(['zones' => accessible_zones($me)]);
}

function host_in_zone(string $host, string $zone): bool
{
    $host = strtolower($host);
    return $host === $zone || str_ends_with($host, '.' . $zone);
}

function action_purge(array $me, array $in): void
{
    $tokenId = (int)($in['token_id'] ?? 0);
    $zoneId = (string)($in['zone_id'] ?? '');
    $mode = (string)($in['mode'] ?? '');
    $items = $in['items'] ?? [];

    $zone = null;
    foreach (accessible_zones($me) as $z) {
        if ($z['token_id'] === $tokenId && $z['zone_id'] === $zoneId) { $zone = $z; break; }
    }
    if (!$zone) fail('You do not have access to that zone.', 403);

    $modes = ['purge_everything', 'files', 'hosts', 'prefixes', 'tags'];
    if (!in_array($mode, $modes, true)) fail('Unknown purge type.');

    if ($mode === 'purge_everything') {
        $body = ['purge_everything' => true];
        $items = [];
    } else {
        if (!is_array($items) || !$items) fail('Nothing to purge.');
        if (count($items) > 30) fail('At most 30 items per request.');
        $clean = [];
        foreach ($items as $it) {
            if (!is_string($it) || $it === '' || strlen($it) > 2048) fail('Invalid item.');
            $it = trim($it);
            if ($mode === 'files') {
                $host = parse_url($it, PHP_URL_HOST);
                if (!preg_match('#^https?://#i', $it) || !$host) fail("Not a valid URL: $it");
                if (!host_in_zone($host, $zone['name'])) fail("$it is not in zone {$zone['name']}.");
            } elseif ($mode === 'hosts' || $mode === 'prefixes') {
                $it = preg_replace('#^https?://#i', '', $it);
                $host = explode('/', $it, 2)[0];
                if (!host_in_zone($host, $zone['name'])) fail("$it is not in zone {$zone['name']}.");
            }
            $clean[] = $it;
        }
        $items = $clean;
        $body = [$mode => $items];
    }

    $trow = q('SELECT * FROM cfp_tokens WHERE id = ?', [$tokenId])->fetch();
    $secret = decrypt_secret((string)$trow['token_enc']);
    $j = cf_request($secret, 'POST', '/zones/' . rawurlencode($zoneId) . '/purge_cache', $body);
    $ok = !empty($j['success']);
    $err = $ok ? null : cf_error($j);

    if ($ok && $trow['token_status'] !== 'active') {
        q('UPDATE cfp_tokens SET token_status = ?, status_checked_at = ? WHERE id = ?', ['active', now(), $tokenId]);
    }
    if (!$ok && cf_is_auth_error($j)) {
        // Find out whether the token itself has expired or been revoked, and say so plainly.
        $trow = check_token_health($trow, $secret);
        $explain = token_problem_message($trow, $me);
        if ($explain) $err = $explain . ' (Cloudflare said: ' . $err . ')';
    }

    q('INSERT INTO cfp_log (user_id, username, token_id, token_label, zone_id, zone_name, mode, items, item_count, success, error, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)', [
        $me['id'], $me['username'], $tokenId, $zone['token_label'], $zoneId, $zone['name'], $mode,
        json_encode(array_slice($items, 0, 30), JSON_UNESCAPED_SLASHES), count($items), $ok ? 1 : 0, $err, now(),
    ]);

    prune_history(); // no-op unless a retention period is set; runs at most once a day

    if (!$ok) fail(str_starts_with($err, 'The Cloudflare token') ? $err : 'Cloudflare: ' . $err, 502);
    out([]);
}

// =====================================================================
// History: paging, filters, CSV export, retention
// =====================================================================

/**
 * WHERE clause for the history filters in the query string.
 * Non-admins are always limited to their own entries, whatever they ask for.
 * @return array{0:string, 1:array}
 */
function history_where(array $me): array
{
    $where = [];
    $args = [];
    if ($me['is_admin']) {
        $uid = (int)($_GET['user_id'] ?? 0);
        if ($uid > 0) { $where[] = 'user_id = ?'; $args[] = $uid; }
    } else {
        $where[] = 'user_id = ?';
        $args[] = $me['id'];
    }
    $zone = strtolower(trim((string)($_GET['zone'] ?? '')));
    if ($zone !== '') {
        $where[] = "zone_name LIKE ? ESCAPE '!'";
        $args[] = '%' . strtr($zone, ['!' => '!!', '%' => '!%', '_' => '!_']) . '%';
    }
    $status = (string)($_GET['status'] ?? '');
    if ($status === 'ok') $where[] = 'success = 1';
    elseif ($status === 'fail') $where[] = 'success = 0';
    $mode = (string)($_GET['mode'] ?? '');
    if (in_array($mode, ['purge_everything', 'files', 'hosts', 'prefixes', 'tags'], true)) { $where[] = 'mode = ?'; $args[] = $mode; }
    // from / to are UTC 'Y-m-d H:i:s' (the browser converts the user's local dates).
    foreach (['from' => '>=', 'to' => '<'] as $k => $op) {
        $v = (string)($_GET[$k] ?? '');
        if ($v === '') continue;
        if (!preg_match('/^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/', $v)) fail("Invalid '$k' date.");
        $where[] = "created_at $op ?";
        $args[] = $v;
    }
    return [$where ? 'WHERE ' . implode(' AND ', $where) : '', $args];
}

function action_history(array $me): void
{
    [$where, $args] = history_where($me);
    $total = (int)q("SELECT COUNT(*) FROM cfp_log $where", $args)->fetchColumn();

    // Keyset paging: newest first, then "everything older than the last id you have".
    $before = (int)($_GET['before_id'] ?? 0);
    $pageWhere = $where;
    $pageArgs = $args;
    if ($before > 0) {
        $pageWhere .= ($where ? ' AND' : 'WHERE') . ' id < ?';
        $pageArgs[] = $before;
    }
    $limit = 100;
    $rows = q("SELECT id, username, token_label, zone_name, mode, items, item_count, success, error, created_at
               FROM cfp_log $pageWhere ORDER BY id DESC LIMIT " . ($limit + 1), $pageArgs)->fetchAll();
    $hasMore = count($rows) > $limit;
    $rows = array_slice($rows, 0, $limit);
    foreach ($rows as &$r) {
        $r['id'] = (int)$r['id'];
        $r['items'] = json_decode($r['items'], true) ?: [];
        $r['success'] = (int)$r['success'] === 1;
        $r['item_count'] = (int)$r['item_count'];
        $r['created_at'] .= 'Z';
    }
    out(['entries' => $rows, 'has_more' => $hasMore, 'total' => $total]);
}

/** Download the filtered history as CSV (opens in Excel). Admins only (admin_ prefix). */
function admin_history_export(array $me): void
{
    [$where, $args] = history_where($me);
    $st = q("SELECT created_at, username, token_label, zone_name, mode, item_count, items, success, error
             FROM cfp_log $where ORDER BY id DESC LIMIT 100000", $args);

    header('Content-Type: text/csv; charset=utf-8');
    header('Content-Disposition: attachment; filename="purge-history-' . gmdate('Y-m-d') . '.csv"');
    $out = fopen('php://output', 'w');
    fwrite($out, "\xEF\xBB\xBF"); // BOM so Excel reads UTF-8
    // Stop spreadsheet apps from running cell contents as formulas.
    $safe = fn($v) => is_string($v) && $v !== '' && strpbrk($v[0], "=+-@\t\r") !== false ? "'" . $v : $v;
    fputcsv($out, ['Time (UTC)', 'User', 'Token', 'Zone', 'Type', 'Items', 'Purged', 'Result', 'Error'], ',', '"', '\\');
    while ($r = $st->fetch()) {
        $items = json_decode($r['items'], true) ?: [];
        fputcsv($out, array_map($safe, [
            $r['created_at'], $r['username'], $r['token_label'], $r['zone_name'], $r['mode'],
            (string)$r['item_count'], implode("\n", $items), (int)$r['success'] === 1 ? 'OK' : 'Failed', (string)$r['error'],
        ]), ',', '"', '\\');
    }
    fclose($out);
    exit;
}

function retention_cutoff(int $days): string
{
    return gmdate('Y-m-d H:i:s', time() - $days * 86400);
}

/** Delete entries older than the retention period. Runs at most once a day unless forced. */
function prune_history(bool $force = false): int
{
    $days = (int)meta_get('retention_days', '0');
    if ($days <= 0) return 0;
    if (!$force && time() - (int)meta_get('last_prune', '0') < 86400) return 0;
    $n = q('DELETE FROM cfp_log WHERE created_at < ?', [retention_cutoff($days)])->rowCount();
    meta_set('last_prune', (string)time());
    return $n;
}

function admin_settings(array $me): void
{
    $out = [
        'retention_days' => (int)meta_get('retention_days', '0'),
        'retention_choices' => RETENTION_CHOICES,
        'total_entries' => (int)q('SELECT COUNT(*) FROM cfp_log')->fetchColumn(),
        'oldest_entry' => ($o = q('SELECT MIN(created_at) FROM cfp_log')->fetchColumn()) ? $o . 'Z' : null,
    ];
    // Preview: how many entries a given retention period would delete right now.
    $preview = (int)($_GET['preview_days'] ?? 0);
    if ($preview > 0) {
        $out['would_delete'] = (int)q('SELECT COUNT(*) FROM cfp_log WHERE created_at < ?', [retention_cutoff($preview)])->fetchColumn();
    }
    out($out);
}

function admin_settings_set(array $me, array $in): void
{
    $days = (int)($in['retention_days'] ?? -1);
    if (!in_array($days, RETENTION_CHOICES, true)) fail('Choose one of the listed retention periods.');
    meta_set('retention_days', (string)$days);
    $deleted = prune_history(true);
    out(['retention_days' => $days, 'deleted' => $deleted]);
}

// =====================================================================
// Tokens (personal for everyone, shared for admins)
// =====================================================================

/**
 * Health of a stored token, worked out from what we last heard from Cloudflare plus the clock.
 * @return array{state:string, days_left:?int}  state: ok | expiring | expired | invalid | unknown
 */
function token_state(array $t): array
{
    $exp = $t['expires_on'] ?? null;
    $left = $exp ? (int)round((strtotime($exp . ' UTC') - time()) / 86400) : null;
    $status = $t['token_status'] ?? null;
    if ($status === 'expired' || ($exp && strtotime($exp . ' UTC') <= time())) return ['state' => 'expired', 'days_left' => $left];
    if ($status === 'invalid' || $status === 'disabled') return ['state' => 'invalid', 'days_left' => $left];
    if ($exp && $left !== null && $left < EXPIRY_WARN_DAYS) return ['state' => 'expiring', 'days_left' => $left];
    if ($status === null) return ['state' => 'unknown', 'days_left' => $left];
    return ['state' => 'ok', 'days_left' => $left];
}

/** Re-check a token with Cloudflare and store the result. Returns the updated row. */
function check_token_health(array $t, ?string $secret = null): array
{
    $secret ??= decrypt_secret($t['token_enc']);
    $v = cf_verify_token($secret);
    if (!$v['reachable']) return $t; // Cloudflare unreachable: keep what we knew.
    // Keep a known expiry date when Cloudflare just says "invalid" (it no longer tells us the date).
    $exp = $v['expires_on'] ?? ($v['status'] === 'invalid' ? ($t['expires_on'] ?? null) : null);
    $status = $v['status'];
    if ($status === 'invalid' && $exp && strtotime($exp . ' UTC') <= time()) $status = 'expired';
    q('UPDATE cfp_tokens SET token_status = ?, expires_on = ?, status_checked_at = ? WHERE id = ?', [$status, $exp, now(), $t['id']]);
    $t['token_status'] = $status;
    $t['expires_on'] = $exp;
    $t['status_checked_at'] = now();
    return $t;
}

/** A plain-English explanation of a broken token, or null if the token looks fine. */
function token_problem_message(array $t, array $me): ?string
{
    $s = token_state($t);
    $canFix = $t['owner_id'] === null ? $me['is_admin'] : (int)$t['owner_id'] === $me['id'];
    $fix = $canFix ? 'Replace it under Tokens.' : 'Ask an admin to replace it.';
    $name = '“' . $t['label'] . '”';
    if ($s['state'] === 'expired') {
        $when = $t['expires_on'] ? ' on ' . gmdate('j M Y', strtotime($t['expires_on'] . ' UTC')) : '';
        return "The Cloudflare token $name expired$when. $fix";
    }
    if ($s['state'] === 'invalid') {
        return "The Cloudflare token $name is no longer accepted by Cloudflare (it may have been rolled, revoked or deleted). $fix";
    }
    return null;
}

function token_row_out(array $t): array
{
    $count = (int)q('SELECT COUNT(*) FROM cfp_token_zones WHERE token_id = ?', [$t['id']])->fetchColumn();
    $s = token_state($t);
    return [
        'id' => (int)$t['id'],
        'label' => $t['label'],
        'hint' => $t['token_hint'],
        'shared' => $t['owner_id'] === null,
        'zone_count' => $count,
        'refreshed_at' => $t['zones_refreshed_at'] ? $t['zones_refreshed_at'] . 'Z' : null,
        'expires_on' => $t['expires_on'] ? $t['expires_on'] . 'Z' : null,
        'state' => $s['state'],
        'days_left' => $s['days_left'],
        'checked_at' => $t['status_checked_at'] ? $t['status_checked_at'] . 'Z' : null,
    ];
}

/** Tokens this user is responsible for that are expired, broken, or expiring soon. */
function action_alerts(array $me): void
{
    $rows = q('SELECT * FROM cfp_tokens WHERE owner_id = ?', [$me['id']])->fetchAll();
    if ($me['is_admin']) $rows = array_merge($rows, q('SELECT * FROM cfp_tokens WHERE owner_id IS NULL')->fetchAll());
    $alerts = [];
    foreach ($rows as $t) {
        $s = token_state($t);
        $kind = $t['owner_id'] === null ? 'shared' : 'personal';
        if ($s['state'] === 'expired' || $s['state'] === 'invalid') {
            $alerts[] = ['level' => 'err', 'token_id' => (int)$t['id'], 'message' => token_problem_message($t, $me)];
        } elseif ($s['state'] === 'expiring') {
            $d = $s['days_left'];
            $when = $d <= 0 ? 'today' : ($d === 1 ? 'tomorrow' : "in $d days");
            $alerts[] = ['level' => 'warn', 'token_id' => (int)$t['id'], 'message' =>
                "The $kind Cloudflare token “{$t['label']}” expires $when (" . gmdate('j M Y', strtotime($t['expires_on'] . ' UTC')) . '). Replace it under Tokens before then.'];
        }
    }
    out(['alerts' => $alerts]);
}

function action_tokens(array $me): void
{
    $mine = q('SELECT * FROM cfp_tokens WHERE owner_id = ? ORDER BY label', [$me['id']])->fetchAll();
    $shared = $me['is_admin'] ? q('SELECT * FROM cfp_tokens WHERE owner_id IS NULL ORDER BY label')->fetchAll() : [];
    out([
        'personal' => array_map('token_row_out', $mine),
        'shared' => array_map('token_row_out', $shared),
    ]);
}

/** Load a token the caller may manage. */
function managed_token(array $me, int $id): array
{
    $t = q('SELECT * FROM cfp_tokens WHERE id = ?', [$id])->fetch();
    if (!$t) fail('Token not found.', 404);
    $mine = $t['owner_id'] !== null && (int)$t['owner_id'] === $me['id'];
    $sharedAdmin = $t['owner_id'] === null && $me['is_admin'];
    if (!$mine && !$sharedAdmin) fail('Token not found.', 404);
    return $t;
}

function store_zones(int $tokenId, array $zones): void
{
    $pdo = db();
    $pdo->beginTransaction();
    q('DELETE FROM cfp_token_zones WHERE token_id = ?', [$tokenId]);
    $st = $pdo->prepare('INSERT INTO cfp_token_zones (token_id, zone_id, zone_name, plan, status) VALUES (?, ?, ?, ?, ?)');
    foreach ($zones as $z) $st->execute([$tokenId, $z['id'], $z['name'], $z['plan'], $z['status']]);
    q('UPDATE cfp_tokens SET zones_refreshed_at = ? WHERE id = ?', [now(), $tokenId]);
    $pdo->commit();
}

/**
 * Check a new token value with Cloudflare before storing it.
 * @return array{zones:array, verify:array}
 */
function vet_new_token(string $token): array
{
    if (!preg_match('/^[A-Za-z0-9_\-]{20,200}$/', $token)) fail('That does not look like a Cloudflare API token.');
    $res = cf_list_zones($token);
    if (!$res['ok']) fail('Cloudflare rejected the token: ' . $res['error']);
    if (!$res['zones']) {
        fail('Cloudflare accepted the token, but it is not applied to any zones. In Cloudflare, edit the token\'s Zone policy: '
            . 'give it Zone → Read and Cache Purge permissions, and set its Resources to All zones (or the account / zones you want).');
    }
    $v = cf_verify_token($token);
    if ($v['status'] === 'expired') fail('That token has already expired.');
    return ['zones' => $res['zones'], 'verify' => $v];
}

function action_token_add(array $me, array $in): void
{
    $label = trim((string)($in['label'] ?? ''));
    $token = trim((string)($in['token'] ?? ''));
    $shared = !empty($in['shared']);
    if ($shared && !$me['is_admin']) fail('Only admins can add shared tokens.', 403);
    if ($label === '' || strlen($label) > 100) fail('Give the token a label (max 100 characters).');
    $vet = vet_new_token($token);

    q('INSERT INTO cfp_tokens (owner_id, label, token_enc, token_hint, created_by, created_at, expires_on, token_status, status_checked_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)',
        [$shared ? null : $me['id'], $label, encrypt_secret($token), token_hint($token), $me['id'], now(),
         $vet['verify']['expires_on'], $vet['verify']['status'] ?? 'active', now()]);
    $id = (int)db()->lastInsertId();
    store_zones($id, $vet['zones']);
    out(['zone_count' => count($vet['zones']), 'expires_on' => $vet['verify']['expires_on'] ? $vet['verify']['expires_on'] . 'Z' : null]);
}

/** Swap in a new token value, keeping the label, zone list refresh, and every user's access grants. */
function action_token_replace(array $me, array $in): void
{
    $t = managed_token($me, (int)($in['id'] ?? 0));
    $token = trim((string)($in['token'] ?? ''));
    $vet = vet_new_token($token);

    $old = array_column(q('SELECT zone_id FROM cfp_token_zones WHERE token_id = ?', [$t['id']])->fetchAll(), 'zone_id');
    $new = array_column($vet['zones'], 'id');
    $missing = array_values(array_diff($old, $new));

    q('UPDATE cfp_tokens SET token_enc = ?, token_hint = ?, expires_on = ?, token_status = ?, status_checked_at = ? WHERE id = ?',
        [encrypt_secret($token), token_hint($token), $vet['verify']['expires_on'], $vet['verify']['status'] ?? 'active', now(), $t['id']]);
    store_zones((int)$t['id'], $vet['zones']);
    out([
        'zone_count' => count($vet['zones']),
        'missing_zones' => count($missing), // zones the old token could see but the new one cannot
        'expires_on' => $vet['verify']['expires_on'] ? $vet['verify']['expires_on'] . 'Z' : null,
    ]);
}

function action_token_refresh(array $me, array $in): void
{
    $t = managed_token($me, (int)($in['id'] ?? 0));
    $secret = decrypt_secret($t['token_enc']);
    $t = check_token_health($t, $secret);
    $res = cf_list_zones($secret);
    if (!$res['ok']) {
        $explain = token_problem_message($t, $me);
        fail($explain ?: 'Cloudflare: ' . $res['error'], 502);
    }
    store_zones((int)$t['id'], $res['zones']);
    out(['zone_count' => count($res['zones'])]);
}

function action_token_delete(array $me, array $in): void
{
    $t = managed_token($me, (int)($in['id'] ?? 0));
    q('DELETE FROM cfp_token_zones WHERE token_id = ?', [$t['id']]);
    q('DELETE FROM cfp_access WHERE token_id = ?', [$t['id']]);
    q('DELETE FROM cfp_tokens WHERE id = ?', [$t['id']]);
    out([]);
}

// =====================================================================
// Admin: users & access
// =====================================================================

function admin_users(array $me): void
{
    $rows = q('SELECT u.id, u.username, u.is_admin, u.active, u.must_change_pw, u.created_at, u.last_login,
        (SELECT COUNT(*) FROM cfp_access a WHERE a.user_id = u.id) AS grants
        FROM cfp_users u ORDER BY u.username')->fetchAll();
    foreach ($rows as &$r) {
        foreach (['id', 'grants'] as $k) $r[$k] = (int)$r[$k];
        foreach (['is_admin', 'active', 'must_change_pw'] as $k) $r[$k] = (int)$r[$k] === 1;
        $r['last_login'] = $r['last_login'] ? $r['last_login'] . 'Z' : null;
    }
    out(['users' => $rows]);
}

function admin_user_create(array $me, array $in): void
{
    $username = strtolower(trim((string)($in['username'] ?? '')));
    $password = (string)($in['password'] ?? '');
    if (!preg_match('/^[a-z0-9._@\-]{3,64}$/', $username)) fail('Username: 3–64 characters, letters, numbers, . _ - @ only.');
    check_password_strength($password);
    if (q('SELECT 1 FROM cfp_users WHERE username = ?', [$username])->fetchColumn()) fail('That username is taken.');
    q('INSERT INTO cfp_users (username, password_hash, is_admin, active, must_change_pw, created_at) VALUES (?, ?, ?, 1, 1, ?)',
        [$username, password_hash($password, PASSWORD_DEFAULT), !empty($in['is_admin']) ? 1 : 0, now()]);
    out(['id' => (int)db()->lastInsertId()]);
}

function admin_count(): int
{
    return (int)q('SELECT COUNT(*) FROM cfp_users WHERE is_admin = 1 AND active = 1')->fetchColumn();
}

function admin_user_update(array $me, array $in): void
{
    $id = (int)($in['id'] ?? 0);
    $u = q('SELECT * FROM cfp_users WHERE id = ?', [$id])->fetch();
    if (!$u) fail('User not found.', 404);
    $self = $id === $me['id'];

    if (array_key_exists('is_admin', $in)) {
        $v = $in['is_admin'] ? 1 : 0;
        if (!$v && $self) fail('You cannot remove your own admin role.');
        q('UPDATE cfp_users SET is_admin = ? WHERE id = ?', [$v, $id]);
    }
    if (array_key_exists('active', $in)) {
        $v = $in['active'] ? 1 : 0;
        if (!$v && $self) fail('You cannot disable yourself.');
        q('UPDATE cfp_users SET active = ? WHERE id = ?', [$v, $id]);
    }
    if (array_key_exists('password', $in)) {
        $pw = (string)$in['password'];
        check_password_strength($pw);
        q('UPDATE cfp_users SET password_hash = ?, must_change_pw = 1 WHERE id = ?', [password_hash($pw, PASSWORD_DEFAULT), $id]);
    }
    out([]);
}

function admin_user_delete(array $me, array $in): void
{
    $id = (int)($in['id'] ?? 0);
    if ($id === $me['id']) fail('You cannot delete yourself.');
    $ids = q('SELECT id FROM cfp_tokens WHERE owner_id = ?', [$id])->fetchAll(PDO::FETCH_COLUMN);
    foreach ($ids as $tid) q('DELETE FROM cfp_token_zones WHERE token_id = ?', [$tid]);
    q('DELETE FROM cfp_tokens WHERE owner_id = ?', [$id]);
    q('DELETE FROM cfp_access WHERE user_id = ?', [$id]);
    q('DELETE FROM cfp_users WHERE id = ?', [$id]);
    out([]);
}

function admin_access(array $me): void
{
    $uid = (int)($_GET['user_id'] ?? 0);
    $tokens = q('SELECT id, label FROM cfp_tokens WHERE owner_id IS NULL ORDER BY label')->fetchAll();
    foreach ($tokens as &$t) {
        $t['id'] = (int)$t['id'];
        $t['zones'] = q('SELECT zone_id, zone_name FROM cfp_token_zones WHERE token_id = ? ORDER BY zone_name', [$t['id']])->fetchAll();
    }
    $grants = q('SELECT token_id, zone_id FROM cfp_access WHERE user_id = ?', [$uid])->fetchAll();
    foreach ($grants as &$g) $g['token_id'] = (int)$g['token_id'];
    out(['tokens' => $tokens, 'grants' => $grants]);
}

function admin_access_set(array $me, array $in): void
{
    $uid = (int)($in['user_id'] ?? 0);
    if (!q('SELECT 1 FROM cfp_users WHERE id = ?', [$uid])->fetchColumn()) fail('User not found.', 404);
    $grants = $in['grants'] ?? [];
    if (!is_array($grants)) fail('Bad grants.');
    $sharedIds = array_map('intval', q('SELECT id FROM cfp_tokens WHERE owner_id IS NULL')->fetchAll(PDO::FETCH_COLUMN));

    $pdo = db();
    $pdo->beginTransaction();
    q('DELETE FROM cfp_access WHERE user_id = ?', [$uid]);
    $st = $pdo->prepare('INSERT INTO cfp_access (user_id, token_id, zone_id) VALUES (?, ?, ?)');
    $seen = [];
    foreach ($grants as $g) {
        $tid = (int)($g['token_id'] ?? 0);
        $zid = (string)($g['zone_id'] ?? '');
        if (!in_array($tid, $sharedIds, true)) continue;
        if ($zid !== '*' && !preg_match('/^[a-f0-9]{32}$/', $zid)) continue;
        if (isset($seen["$tid:$zid"])) continue;
        $seen["$tid:$zid"] = true;
        $st->execute([$uid, $tid, $zid]);
    }
    $pdo->commit();
    out([]);
}
