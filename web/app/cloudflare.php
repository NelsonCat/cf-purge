<?php
// Minimal Cloudflare API client (cURL).
declare(strict_types=1);

function cf_request(string $token, string $method, string $path, ?array $body = null): array
{
    $ch = curl_init('https://api.cloudflare.com/client/v4' . $path);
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
        return ['success' => false, 'errors' => [['message' => "Unexpected response from Cloudflare (HTTP $code)"]]];
    }
    return $j;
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
