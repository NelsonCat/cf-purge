<?php
// Database tables. All prefixed cfp_ so they can share a database with other apps.
declare(strict_types=1);

function schema_sql(string $driver): array
{
    $sqlite = $driver === 'sqlite';
    $pk = $sqlite ? 'INTEGER PRIMARY KEY AUTOINCREMENT' : 'INT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY';
    $ref = $sqlite ? 'INTEGER' : 'INT UNSIGNED';
    $eng = $sqlite ? '' : ' ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci';

    return [
        "CREATE TABLE IF NOT EXISTS cfp_users (
            id $pk,
            username VARCHAR(64) NOT NULL UNIQUE,
            password_hash VARCHAR(255) NOT NULL,
            is_admin TINYINT NOT NULL DEFAULT 0,
            active TINYINT NOT NULL DEFAULT 1,
            must_change_pw TINYINT NOT NULL DEFAULT 1,
            created_at DATETIME NOT NULL,
            last_login DATETIME NULL
        )$eng",

        // owner_id NULL = shared token managed by admins; otherwise a user's personal token.
        "CREATE TABLE IF NOT EXISTS cfp_tokens (
            id $pk,
            owner_id $ref NULL,
            label VARCHAR(100) NOT NULL,
            token_enc TEXT NOT NULL,
            token_hint VARCHAR(20) NOT NULL,
            created_by $ref NOT NULL,
            created_at DATETIME NOT NULL,
            zones_refreshed_at DATETIME NULL
        )$eng",

        // Zones each token can see (cached from Cloudflare; refreshed on demand).
        "CREATE TABLE IF NOT EXISTS cfp_token_zones (
            token_id $ref NOT NULL,
            zone_id CHAR(32) NOT NULL,
            zone_name VARCHAR(255) NOT NULL,
            plan VARCHAR(100) NULL,
            status VARCHAR(30) NULL,
            PRIMARY KEY (token_id, zone_id)
        )$eng",

        // Which shared-token zones a non-admin user may purge. zone_id '*' = all zones of that token.
        "CREATE TABLE IF NOT EXISTS cfp_access (
            user_id $ref NOT NULL,
            token_id $ref NOT NULL,
            zone_id VARCHAR(32) NOT NULL,
            PRIMARY KEY (user_id, token_id, zone_id)
        )$eng",

        "CREATE TABLE IF NOT EXISTS cfp_log (
            id $pk,
            user_id $ref NOT NULL,
            username VARCHAR(64) NOT NULL,
            token_id $ref NULL,
            token_label VARCHAR(100) NULL,
            zone_id CHAR(32) NOT NULL,
            zone_name VARCHAR(255) NOT NULL,
            mode VARCHAR(20) NOT NULL,
            items TEXT NOT NULL,
            item_count INT NOT NULL,
            success TINYINT NOT NULL,
            error TEXT NULL,
            created_at DATETIME NOT NULL
        )$eng",

        "CREATE TABLE IF NOT EXISTS cfp_login_attempts (
            id $pk,
            ip VARCHAR(45) NOT NULL,
            username VARCHAR(64) NOT NULL,
            created_at DATETIME NOT NULL
        )$eng",

        "CREATE TABLE IF NOT EXISTS cfp_meta (
            k VARCHAR(50) NOT NULL PRIMARY KEY,
            v VARCHAR(255) NOT NULL
        )$eng",
    ];
}

const SCHEMA_VERSION = 3;

/**
 * Bring an existing database up to SCHEMA_VERSION. Safe to call on every request:
 * after the first run it costs one small SELECT.
 */
function migrate(PDO $pdo): void
{
    try {
        $v = (int)$pdo->query("SELECT v FROM cfp_meta WHERE k = 'schema'")->fetchColumn();
    } catch (Throwable $e) {
        $v = 0; // cfp_meta missing: installed before migrations existed
    }
    if ($v >= SCHEMA_VERSION) return;

    $driver = $pdo->getAttribute(PDO::ATTR_DRIVER_NAME);
    $eng = $driver === 'sqlite' ? '' : ' ENGINE=InnoDB DEFAULT CHARSET=utf8mb4';
    $pdo->exec("CREATE TABLE IF NOT EXISTS cfp_meta (k VARCHAR(50) NOT NULL PRIMARY KEY, v VARCHAR(255) NOT NULL)$eng");

    if ($v < 2) {
        // Token expiry and health, read from Cloudflare's token verify endpoint.
        $cols = [
            'expires_on' => 'DATETIME NULL',          // UTC; NULL = no expiry / unknown
            'token_status' => 'VARCHAR(20) NULL',     // active | expired | disabled | invalid | NULL (unknown)
            'status_checked_at' => 'DATETIME NULL',
        ];
        foreach ($cols as $name => $type) {
            try {
                $pdo->exec("ALTER TABLE cfp_tokens ADD COLUMN $name $type");
            } catch (Throwable $e) {
                // Column already exists (e.g. a half-finished earlier run): ignore.
            }
        }
    }

    if ($v < 3) {
        // Indexes for paging and filtering a large purge history.
        foreach ([
            'CREATE INDEX cfp_log_created ON cfp_log (created_at)',
            'CREATE INDEX cfp_log_user ON cfp_log (user_id, id)',
        ] as $sql) {
            try {
                $pdo->exec($sql);
            } catch (Throwable $e) {
                // Index already exists: ignore.
            }
        }
    }

    $set = $driver === 'sqlite'
        ? "INSERT OR REPLACE INTO cfp_meta (k, v) VALUES ('schema', ?)"
        : "REPLACE INTO cfp_meta (k, v) VALUES ('schema', ?)";
    $pdo->prepare($set)->execute([(string)SCHEMA_VERSION]);
}

/** Small key/value settings stored in cfp_meta. */
function meta_get(string $k, ?string $default = null): ?string
{
    $v = q('SELECT v FROM cfp_meta WHERE k = ?', [$k])->fetchColumn();
    return $v === false ? $default : (string)$v;
}

function meta_set(string $k, string $v): void
{
    $sql = db()->getAttribute(PDO::ATTR_DRIVER_NAME) === 'sqlite'
        ? 'INSERT OR REPLACE INTO cfp_meta (k, v) VALUES (?, ?)'
        : 'REPLACE INTO cfp_meta (k, v) VALUES (?, ?)';
    q($sql, [$k, $v]);
}
