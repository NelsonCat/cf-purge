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
    ];
}
