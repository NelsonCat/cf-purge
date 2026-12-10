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
- **History**: every purge is logged. Each user sees their own history, and admins see all activity.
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

In the Cloudflare dashboard, go to **My Profile → API Tokens → Create Token → Create Custom Token**:

- Permissions: **Zone · Cache Purge · Purge** and **Zone · Zone · Read**
- Zone Resources: all zones, or only the zones this token should cover

If you add zones in Cloudflare later, click **Refresh zones** on the token in the app.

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
