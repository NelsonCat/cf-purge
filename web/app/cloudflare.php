<?php
// Minimal Cloudflare API client (cURL).
declare(strict_types=1);

function cf_request(string $token, string $method, string $path, ?array $body = null): array
{
    // 'cf_api_base' in config.php exists only for local testing against a mock API.
    $base = config()['cf_api_base'] ?? 'https://api.cloudflare.com/client/v4';
    $ch = curl_init($base . $path);
    curl_setopt_array($ch, [
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_CUSTOMREQUEST => $method,
        CURLOPT_HTTPHEADER => ['Authorization: Bearer ' . $token, 'Content-Type: application/json'],
        CURLOPT_CONNECTTIMEOUT => 10,
        CURLOPT_TIMEOUT => 30,
    ]);
    if ($body !== null) curl_setopt($ch, CURLOPT_POSTFIELDS, json_encode($body));
    $raw = curl_exec($ch);
    $code = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
    if ($raw === false) {
        $err = curl_error($ch);
        curl_close($ch);
        return ['success' => false, 'errors' => [['message' => 'Could not reach Cloudflare: ' . $err]]];
    }
    curl_close($ch);
    $j = json_decode((string)$raw, true);
    if (!is_array($j)) {
        return ['success' => false, '_http' => $code, 'errors' => [['message' => "Unexpected response from Cloudflare (HTTP $code)"]]];
    }
    $j['_http'] = $code;
    return $j;
}

/** True when Cloudflare refused the request because of the token itself (or its permissions). */
function cf_is_auth_error(array $j): bool
{
    if (in_array($j['_http'] ?? 0, [401, 403], true)) return true;
    foreach ($j['errors'] ?? [] as $e) {
        if (in_array((int)($e['code'] ?? 0), [1000, 6003, 6111, 9106, 9109, 10000], true)) return true;
    }
    return false;
}

/**
 * Ask Cloudflare about the token itself.
 * @return array{reachable:bool, status:?string, expires_on:?string}
 *   status: active | expired | disabled | invalid, or null if Cloudflare could not be asked.
 *   expires_on: 'Y-m-d H:i:s' UTC, or null when the token never expires (or it is unknown).
 */
function cf_verify_token(string $token): array
{
    $parse = function (array $j): array {
        $r = $j['result'] ?? [];
        $exp = !empty($r['expires_on']) ? gmdate('Y-m-d H:i:s', strtotime($r['expires_on'])) : null;
        $status = strtolower((string)($r['status'] ?? 'active'));
        if ($exp && strtotime($exp . ' UTC') <= time()) $status = 'expired';
        return ['reachable' => true, 'status' => $status, 'expires_on' => $exp];
    };

    $j = cf_request($token, 'GET', '/user/tokens/verify');
    if (!empty($j['success'])) return $parse($j);
    if (!cf_is_auth_error($j)) return ['reachable' => false, 'status' => null, 'expires_on' => null];

    // Not a user token, or a dead one. Account-owned tokens must be verified under their account,
    // so find the account through a zone the token can see.
    $z = cf_request($token, 'GET', '/zones?per_page=1');
    if (!empty($z['success'])) {
        $acct = $z['result'][0]['account']['id'] ?? null;
        if ($acct) {
            $a = cf_request($token, 'GET', '/accounts/' . rawurlencode($acct) . '/tokens/verify');
            if (!empty($a['success'])) return $parse($a);
        }
        // The token works but its expiry cannot be read.
        return ['reachable' => true, 'status' => 'active', 'expires_on' => null];
    }
    if (cf_is_auth_error($z)) {
        // Expired, revoked, deleted or rolled tokens all end up here.
        return ['reachable' => true, 'status' => 'invalid', 'expires_on' => null];
    }
    return ['reachable' => false, 'status' => null, 'expires_on' => null];
}

function cf_error(array $j): string
{
    $msgs = [];
    foreach ($j['errors'] ?? [] as $e) {
        $msgs[] = (isset($e['code']) ? '[' . $e['code'] . '] ' : '') . ($e['message'] ?? 'error');
    }
    return $msgs ? implode('; ', $msgs) : 'Unknown Cloudflare error';
}

/** @return array{ok:bool, zones?:array, error?:string} */
function cf_list_zones(string $token): array
{
    $zones = [];
    for ($page = 1; $page <= 50; $page++) {
        $j = cf_request($token, 'GET', "/zones?per_page=50&page=$page&order=name");
        if (empty($j['success'])) return ['ok' => false, 'error' => cf_error($j)];
        foreach ($j['result'] as $z) {
            $zones[] = [
                'id' => $z['id'],
                'name' => strtolower($z['name']),
                'plan' => $z['plan']['name'] ?? null,
                'status' => $z['status'] ?? null,
            ];
        }
        $pages = (int)($j['result_info']['total_pages'] ?? 1);
        if ($page >= $pages) break;
    }
    return ['ok' => true, 'zones' => $zones];
}
