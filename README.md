# Cloudflare Cache Purge

A small web app for purging Cloudflare cache without logging into the Cloudflare dashboard.

| Folder | What it is |
|---|---|
| `web/` | **Hosted, multi-user version** (PHP + MySQL). Upload this to your web host. |
| `cf-purge/` | The original single-user tool that runs on your own PC (Node). Double-click `Start Cache Purge.cmd`. |

## Features (web version)

- Purge by **URL**, **everything**, **hostname**, **prefix** or **cache tag**. URLs, hostnames and prefixes go to the right zone automatically, and long lists are split into batches of 30.
- **Users**: admins create accounts with a temporary password. Users must change it the first time they sign in. Admins can disable, promote or delete users and reset passwords.
- **Two kinds of API token**:
  - **Shared tokens**: added by admins. Admins can purge every zone. Other users can purge only the zones an admin grants them (**Users → Access**), either per zone or "all zones of this token".
  - **Personal tokens**: any user can add their own token, and only that user can use it.
- Tokens are encrypted in the database with AES-256-GCM. The key is in `app/config.php`, and the app never shows a token again after it is saved.
- **Token expiry**: the Tokens page shows each token's status and expiry date, read from Cloudflare. A banner warns admins (and owners of personal tokens) 14 days before a token expires, and again once it has expired or Cloudflare stops accepting it. **Replace** swaps in a new token value and keeps the label, zones and users' access. When a purge fails because of a dead token, the error says so and tells the user who can fix it.
- **History**: every purge is logged. On the **History** page, users see only their own purges and admins see everyone's.
  - Shows 100 entries at a time, with **Load more** to go back as far as the data goes.
  - Filters: user (admins only), zone, purge type, succeeded or failed, and a date range. Filters search the whole history, not just the loaded page.
  - **Export CSV** (admins only) downloads the filtered entries for Excel or audits (up to 100,000 rows). Cells that look like spreadsheet formulas are escaped.
  - **Retention** (admins): choose how long to keep history, from 30 days to 5 years, or keep it forever (the default). The app shows how many entries a new setting would delete and asks before deleting them. Older entries are then removed automatically once a day.
- **Security**: passwords are hashed with bcrypt, failed sign-ins are rate-limited (5 per user or 20 per IP in 15 minutes), cross-site requests are blocked with a CSRF header, session cookies are `HttpOnly` + `SameSite=Strict`, and `app/` is blocked from the web by `.htaccess`.

## Requirements

- PHP 8.0 or newer, with the `pdo_mysql`, `curl` and `openssl` extensions (standard on Hostinger and InfinityFree)
- A MySQL or MariaDB database
- HTTPS (both hosts give you a free SSL certificate)

## Deploy

1. **Create a database** in the hosting control panel and note its host, name, user and password.
   - InfinityFree: *MySQL Databases*. The host looks like `sqlXXX.infinityfree.com`, not `localhost`.
   - Hostinger: *Databases → Management*. The host is usually `localhost`.
2. **Upload the contents of `web/`** (not the folder itself) to the site root (`htdocs/` on InfinityFree, `public_html/` on Hostinger), or to a sub-folder such as `public_html/purge/`. Include the two `.htaccess` files, which are hidden files.
3. **Run the installer right away**: open `https://your-site/install.php`, enter the database details and choose an admin username and password.
   - If the host does not let PHP write files, the installer shows the contents of `app/config.php` for you to create yourself in File Manager.
4. **Delete `install.php`** from the server. It locks itself after the first install anyway.
5. Once SSL is active, uncomment the *Force HTTPS* block in `web/.htaccess`.
6. Sign in, open **Tokens** and add a shared token. Then open **Users** to create accounts and grant zone access.

### Creating a Cloudflare API token

In the Cloudflare dashboard, go to **User settings → API tokens → Create token → Start with a Zone policy**:

- Permissions: tick **Zone → Read** (under *DNS & Zones*) and **Cache Purge** (under *Cache & Performance*). Nothing else.
- Resources: **All zones**, or the account or zones this token should cover. If the token "is not applied to any zones", this is the setting to fix. If your login belongs to several Cloudflare accounts, pick the account that holds your domains.
- Expiration: choose a date (for example 1 year). The app warns you 14 days before it.

If you add zones in Cloudflare later, click **Refresh** on the token in the app.

### Replacing a token (expired, rolled or leaked)

1. In Cloudflare, roll the token, or create a new one with the same settings.
2. In the app, go to **Tokens** and click **Replace** on that token, then paste the new value.

The label, zone list and every user's access stay as they are. Don't use Delete followed by Add: deleting a shared token removes the zone access you granted users.

## Updating an existing install

1. Upload the new files over the old ones (everything in `web/` except `install.php`). Your `app/config.php` is not part of the download, so it is left as it is. Don't delete it.
2. The app upgrades the database by itself on the next request. You don't need to run the installer again.
3. Open **Tokens** and click **Refresh** on each token once, so the app reads each token's expiry date from Cloudflare.

## Notes on hosts

- **Hostinger** (paid shared hosting) is the better fit. It runs normal PHP + MySQL, and outbound HTTPS to `api.cloudflare.com` works.
- **InfinityFree** (free) runs this app, but keep in mind:
  - It shows a browser check on the first visit, which can make the first request in a session fail. Reload the page and it works.
  - Free hosting is not a great place to keep API tokens. Give tokens only the two permissions above, so a leaked token can only purge cache and list zones.
- Never change `app_key` in `app/config.php`: the stored tokens could no longer be decrypted.
- Back up the database. If you lose `app/config.php`, users must add their tokens again.

## Testing locally

```powershell
cd web
php -S localhost:8080
```

Open http://localhost:8080/install.php and choose **SQLite file (local testing)**. The database is created at `web/app/data.sqlite`. Don't upload that file.
