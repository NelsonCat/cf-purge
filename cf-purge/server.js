// Cloudflare Cache Purge - local tool
// Zero dependencies. Run: node server.js  (then open http://localhost:8787)
//
// Why a local server? Cloudflare's API does not allow browser (CORS) calls,
// so this tiny server serves the page and forwards only the few API calls
// the page needs. It listens on 127.0.0.1 only; your token never leaves
// this machine except to api.cloudflare.com.

const http = require("http");
const https = require("https");
const fs = require("fs");
const path = require("path");

const PORT = Number(process.env.PORT) || 8787;
const HOST = "127.0.0.1";
const CONFIG_FILE = path.join(__dirname, "config.json");
const PAGE_FILE = path.join(__dirname, "index.html");

function loadConfig() {
  try {
    return JSON.parse(fs.readFileSync(CONFIG_FILE, "utf8"));
  } catch {
    return {};
  }
}
function saveConfig(cfg) {
  fs.writeFileSync(CONFIG_FILE, JSON.stringify(cfg, null, 2));
}
function getToken() {
  return process.env.CF_API_TOKEN || loadConfig().apiToken || "";
}

function send(res, status, body, type = "application/json") {
  res.writeHead(status, {
    "Content-Type": type,
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
  });
  res.end(typeof body === "string" ? body : JSON.stringify(body));
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let data = "";
    req.on("data", (c) => {
      data += c;
      if (data.length > 1e6) reject(new Error("Body too large"));
    });
    req.on("end", () => resolve(data));
    req.on("error", reject);
  });
}

function cf(method, apiPath, body) {
  const token = getToken();
  return new Promise((resolve) => {
    if (!token) return resolve({ status: 401, json: { success: false, errors: [{ message: "No API token configured" }] } });
    const payload = body ? JSON.stringify(body) : null;
    const req = https.request(
      {
        host: "api.cloudflare.com",
        path: "/client/v4" + apiPath,
        method,
        headers: {
          Authorization: "Bearer " + token,
          "Content-Type": "application/json",
          ...(payload ? { "Content-Length": Buffer.byteLength(payload) } : {}),
        },
        timeout: 30000,
      },
      (r) => {
        let data = "";
        r.on("data", (c) => (data += c));
        r.on("end", () => {
          let json;
          try { json = JSON.parse(data); } catch { json = { success: false, errors: [{ message: "Bad response from Cloudflare (HTTP " + r.statusCode + ")" }] }; }
          resolve({ status: r.statusCode, json });
        });
      }
    );
    req.on("timeout", () => req.destroy(new Error("Request to Cloudflare timed out")));
    req.on("error", (e) => resolve({ status: 502, json: { success: false, errors: [{ message: e.message }] } }));
    if (payload) req.write(payload);
    req.end();
  });
}

const ZONE_ID = /^[a-f0-9]{32}$/;

const server = http.createServer(async (req, res) => {
  // Block DNS-rebinding and cross-site requests: only accept our own host/origin.
  const hostOk = /^(localhost|127\.0\.0\.1)(:\d+)?$/.test(req.headers.host || "");
  const origin = req.headers.origin;
  const originOk = !origin || /^http:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/.test(origin);
  if (!hostOk || !originOk) return send(res, 403, { success: false, errors: [{ message: "Forbidden" }] });

  const url = new URL(req.url, "http://localhost");
  const p = url.pathname;

  try {
    if (req.method === "GET" && (p === "/" || p === "/index.html")) {
      return send(res, 200, fs.readFileSync(PAGE_FILE, "utf8"), "text/html; charset=utf-8");
    }

    if (p === "/api/status" && req.method === "GET") {
      const token = getToken();
      return send(res, 200, {
        configured: !!token,
        source: process.env.CF_API_TOKEN ? "env" : token ? "config" : null,
        hint: token ? token.slice(0, 4) + "…" + token.slice(-4) : null,
      });
    }

    if (p === "/api/token" && req.method === "POST") {
      const { apiToken } = JSON.parse((await readBody(req)) || "{}");
      if (typeof apiToken !== "string") return send(res, 400, { success: false, errors: [{ message: "apiToken required" }] });
      const cfg = loadConfig();
      if (apiToken.trim()) cfg.apiToken = apiToken.trim();
      else delete cfg.apiToken;
      saveConfig(cfg);
      return send(res, 200, { success: true });
    }

    if (p === "/api/verify" && req.method === "GET") {
      const r = await cf("GET", "/user/tokens/verify");
      return send(res, r.status, r.json);
    }

    if (p === "/api/zones" && req.method === "GET") {
      // Fetch all zones across pages.
      const zones = [];
      for (let page = 1; page <= 50; page++) {
        const r = await cf("GET", `/zones?per_page=50&page=${page}&order=name`);
        if (!r.json.success) return send(res, r.status, r.json);
        zones.push(...r.json.result.map((z) => ({ id: z.id, name: z.name, status: z.status, plan: z.plan && z.plan.name })));
        const info = r.json.result_info || {};
        if (!info.total_pages || page >= info.total_pages) break;
      }
      return send(res, 200, { success: true, result: zones });
    }

    const m = p.match(/^\/api\/zones\/([^/]+)\/purge$/);
    if (m && req.method === "POST") {
      if (!ZONE_ID.test(m[1])) return send(res, 400, { success: false, errors: [{ message: "Invalid zone id" }] });
      const body = JSON.parse((await readBody(req)) || "{}");
      const allowed = ["purge_everything", "files", "hosts", "prefixes", "tags"];
      const keys = Object.keys(body);
      if (keys.length !== 1 || !allowed.includes(keys[0])) {
        return send(res, 400, { success: false, errors: [{ message: "Body must have exactly one of: " + allowed.join(", ") }] });
      }
      const r = await cf("POST", `/zones/${m[1]}/purge_cache`, body);
      return send(res, r.status, r.json);
    }

    send(res, 404, { success: false, errors: [{ message: "Not found" }] });
  } catch (e) {
    send(res, 500, { success: false, errors: [{ message: e.message }] });
  }
});

server.listen(PORT, HOST, () => {
  const link = `http://localhost:${PORT}`;
  console.log(`Cloudflare Cache Purge running at ${link}  (Ctrl+C to stop)`);
  if (process.argv.includes("--open")) {
    require("child_process").exec(process.platform === "win32" ? `start "" ${link}` : `open ${link}`);
  }
});
