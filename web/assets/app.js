"use strict";
(() => {
  const $ = (s, el = document) => el.querySelector(s);
  const root = $("#root");
  const h = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const fmt = (t) => (t ? new Date(t.replace(" ", "T")).toLocaleString() : "—");
  const BATCH = 30;

  const S = { me: null, csrf: "", zones: [], mode: "files", alerts: [] };
  const fmtDate = (t) => (t ? new Date(t.replace(" ", "T")).toLocaleDateString(undefined, { day: "numeric", month: "short", year: "numeric" }) : "");

  // ---------- storage scoped per user ----------
  const LS = {
    key: (k) => `cfp.${S.me ? S.me.id : 0}.${k}`,
    get(k, d) { try { return JSON.parse(localStorage.getItem(this.key(k))) ?? d; } catch { return d; } },
    set(k, v) { localStorage.setItem(this.key(k), JSON.stringify(v)); },
  };

  // ---------- API ----------
  async function api(action, body, query = {}) {
    const qs = new URLSearchParams({ a: action, ...query }).toString();
    const opts = { credentials: "same-origin", headers: {} };
    if (body !== undefined) {
      opts.method = "POST";
      opts.headers["Content-Type"] = "application/json";
      opts.headers["X-CSRF-Token"] = S.csrf;
      opts.body = JSON.stringify(body);
    }
    let r, j;
    try { r = await fetch("api.php?" + qs, opts); } catch { return { ok: false, error: "Network error — check your connection." }; }
    try { j = await r.json(); } catch { j = { ok: false, error: `Unexpected server response (HTTP ${r.status}). Reload the page.` }; }
    if (r.status === 401 && action !== "login") { S.me = null; render(); }
    if (r.status === 403 && j.error && j.error.includes("change your password")) { S.me.must_change_pw = true; render(); }
    return j;
  }
  const banner = (kind, text) => (text ? `<div class="banner ${kind}">${h(text)}</div>` : "");

  function busy(btn, on, label) {
    if (!btn) return;
    if (on) { btn.dataset.label = btn.textContent; btn.textContent = label || "Working…"; btn.disabled = true; }
    else { btn.textContent = btn.dataset.label || btn.textContent; btn.disabled = false; }
  }

  // ---------- modal ----------
  function openModal(html) { $("#modalBox").innerHTML = html; $("#modal").classList.remove("hidden"); }
  function closeModal() { $("#modal").classList.add("hidden"); $("#modalBox").innerHTML = ""; }
  $("#modal").addEventListener("click", (e) => { if (e.target.id === "modal") closeModal(); });

  // ---------- header ----------
  const VIEWS = [
    ["purge", "Purge"], ["history", "History"], ["tokens", "Tokens"], ["account", "Account"],
  ];
  const ADMIN_VIEWS = [["users", "Users"]];

  function renderHeader() {
    const me = S.me;
    const view = currentView();
    if (!me || me.must_change_pw) { $("#nav").innerHTML = ""; }
    else {
      const link = ([id, label]) => `<a href="#${id}" class="${view === id ? "active" : ""}">${label}</a>`;
      $("#nav").innerHTML = VIEWS.map(link).join("") + (me.is_admin ? '<span class="sep"></span>' + ADMIN_VIEWS.map(link).join("") : "");
    }
    $("#who").textContent = me ? me.username + (me.is_admin ? " (admin)" : "") : "";
    $("#logout").classList.toggle("hidden", !me);
  }
  $("#logout").onclick = async () => { await api("logout", {}); S.me = null; S.alerts = []; location.hash = ""; render(); };

  // ---------- token alerts (expired / expiring / broken tokens this user looks after) ----------
  async function loadAlerts() {
    const j = await api("alerts");
    S.alerts = j.ok ? j.alerts : [];
    renderAlerts();
  }
  function renderAlerts() {
    const show = S.me && !S.me.must_change_pw && S.alerts.length;
    const onTokens = currentView() === "tokens";
    $("#alerts").innerHTML = show
      ? S.alerts.map((a) => `<div class="banner ${a.level}"><span>${a.level === "err" ? "⚠ " : ""}${h(a.message)}</span>${onTokens ? "" : '<a href="#tokens">Open Tokens</a>'}</div>`).join("")
      : "";
  }

  function currentView() {
    let v = location.hash.slice(1) || "purge";
    if (v === "activity") v = "history"; // old link: "All activity" is now part of History
    const all = [...VIEWS, ...ADMIN_VIEWS].map((x) => x[0]);
    if (!all.includes(v)) return "purge";
    if (ADMIN_VIEWS.some((x) => x[0] === v) && !S.me?.is_admin) return "purge";
    return v;
  }
  window.addEventListener("hashchange", () => render());

  function render() {
    root.onclick = null;
    closeModal();
    renderHeader();
    renderAlerts();
    if (!S.me) return viewLogin();
    if (S.me.must_change_pw) return viewForcePassword();
    ({ purge: viewPurge, history: viewHistory, tokens: viewTokens, account: viewAccount, users: viewUsers })[currentView()]();
  }

  // =====================================================================
  // Login / password
  // =====================================================================
  function viewLogin() {
    root.innerHTML = `
      <div class="narrow"><div class="card">
        <h2>Sign in</h2>
        <div id="msg"></div>
        <form id="f">
          <label class="f" for="u">Username</label><input id="u" type="text" autocomplete="username" required>
          <label class="f" for="p">Password</label><input id="p" type="password" autocomplete="current-password" required>
          <div class="actions"><button class="primary" id="b">Sign in</button></div>
        </form>
      </div></div>`;
    $("#u").focus();
    $("#f").onsubmit = async (e) => {
      e.preventDefault();
      busy($("#b"), true, "Signing in…");
      const j = await api("login", { username: $("#u").value, password: $("#p").value });
      busy($("#b"), false);
      if (!j.ok) return ($("#msg").innerHTML = banner("err", j.error));
      S.me = j.user; S.csrf = j.csrf;
      await afterLogin();
    };
  }

  function passwordForm(title, intro) {
    return `
      <div class="card" style="max-width:460px">
        <h2>${title}</h2>${intro ? `<p class="muted">${intro}</p>` : ""}
        <div id="pmsg"></div>
        <form id="pf">
          <input type="text" autocomplete="username" value="${h(S.me.username)}" hidden>
          <label class="f">Current password</label><input id="pc" type="password" autocomplete="current-password" required>
          <label class="f">New password <span class="muted small">(at least 10 characters)</span></label><input id="pn" type="password" autocomplete="new-password" minlength="10" required>
          <label class="f">Repeat new password</label><input id="pr" type="password" autocomplete="new-password" required>
          <div class="actions"><button class="primary" id="pb">Change password</button></div>
        </form>
      </div>`;
  }
  function bindPasswordForm(onDone) {
    $("#pf").onsubmit = async (e) => {
      e.preventDefault();
      if ($("#pn").value !== $("#pr").value) return ($("#pmsg").innerHTML = banner("err", "The new passwords do not match."));
      busy($("#pb"), true);
      const j = await api("change_password", { current: $("#pc").value, new: $("#pn").value });
      busy($("#pb"), false);
      if (!j.ok) return ($("#pmsg").innerHTML = banner("err", j.error));
      S.me = j.user;
      onDone();
    };
  }
  function viewForcePassword() {
    root.innerHTML = `<div class="narrow">${passwordForm("Set your password", "Please replace the temporary password you were given.")}</div>`;
    bindPasswordForm(afterLogin);
  }
  function viewAccount() {
    root.innerHTML = `<div class="wrap">${passwordForm("Change password")}</div>`;
    bindPasswordForm(() => { viewAccount(); $("#pmsg").innerHTML = banner("ok", "Password changed."); });
  }

  async function afterLogin() {
    S.mode = LS.get("mode", "files");
    if (!S.me.must_change_pw) await Promise.all([loadZones(), loadAlerts()]);
    render();
  }

  // =====================================================================
  // Purge
  // =====================================================================
  async function loadZones() {
    const j = await api("zones");
    S.zones = j.ok ? j.zones.map((z) => ({ ...z, key: z.token_id + ":" + z.zone_id })) : [];
    S.zonesError = j.ok ? "" : j.error;
  }
  const zoneByKey = (k) => S.zones.find((z) => z.key === k);

  const HELP = {
    files: "One full URL per line, e.g. https://www.example.com/css/app.css — query strings matter. Each URL is sent to the zone it belongs to.",
    hosts: "One hostname per line, e.g. www.example.com or images.example.com.",
    prefixes: "One prefix per line, without scheme, e.g. www.example.com/blog/",
    tags: "One Cache-Tag per line. Sent to every ticked zone.",
  };
  const PLACEHOLDER = {
    files: "https://www.example.com/\nhttps://www.example.com/css/app.css",
    hosts: "www.example.com\nimages.example.com",
    prefixes: "www.example.com/blog/\nexample.com/assets/",
    tags: "product-123\nhomepage",
  };
  const NOUN = { files: ["URL", "URLs"], hosts: ["hostname", "hostnames"], prefixes: ["prefix", "prefixes"], tags: ["tag", "tags"] };

  function viewPurge() {
    if (!S.zones.length) {
      root.innerHTML = `<div class="wrap"><div class="card">
        ${banner("err", S.zonesError)}
        <h2>No zones yet</h2>
        <p>You don't have access to any Cloudflare zones yet.</p>
        <p>Add your own API token under <a href="#tokens">Tokens</a>${S.me.is_admin ? ", or add a shared token there and grant users access under <a href=\"#users\">Users</a>" : ", or ask an admin to give you access to a shared token's zones"}.</p>
        <button id="rz">Reload</button></div></div>`;
      $("#rz").onclick = async () => { await loadZones(); render(); };
      return;
    }
    root.innerHTML = `
      <div class="wrap grid">
        <aside class="card">
          <h2>Zones</h2>
          <input id="zf" type="text" placeholder="Filter zones…">
          <div class="row small muted" style="margin-top:8px">
            <span id="zc"></span><span class="spacer"></span>
            <button id="zn" class="link">Clear</button><button id="zr" class="link">Reload</button>
          </div>
          <div id="zl" class="zones"></div>
          <p class="small muted" style="margin-bottom:0">☆ pins a zone. Ticked zones are used for <b>Everything</b> and <b>Cache tags</b>; URLs, hostnames and prefixes find their zone automatically.</p>
        </aside>
        <section>
          <div class="card">
            <div class="tabs" id="tabs">
              <button class="tab" data-mode="files">URLs</button>
              <button class="tab" data-mode="purge_everything">Everything</button>
              <button class="tab" data-mode="hosts">Hostnames</button>
              <button class="tab" data-mode="prefixes">Prefixes</button>
              <button class="tab" data-mode="tags">Cache tags</button>
            </div>
            <div id="msg"></div>
            <div id="pin">
              <p class="help" id="help"></p>
              <textarea id="items" spellcheck="false"></textarea>
              <div class="preview" id="preview"></div>
            </div>
            <div id="pev" class="hidden">
              <p class="help">Removes <b>all</b> cached content for the ticked zones. The origin will see extra traffic while the cache refills.</p>
              <div id="evt"></div>
            </div>
            <div class="actions"><button id="go" class="primary">Purge</button><span id="prog" class="muted small"></span></div>
          </div>
        </section>
      </div>`;

    const keys = new Set(S.zones.map((z) => z.key));
    let selected = new Set(LS.get("selected", []).filter((k) => keys.has(k)));
    const pinned = new Set(LS.get("pinned", []));
    if (S.zones.length === 1) selected.add(S.zones[0].key);
    const multiToken = new Set(S.zones.map((z) => z.token_id)).size > 1;

    function renderZones() {
      const f = $("#zf").value.trim().toLowerCase();
      const list = S.zones.filter((z) => !f || z.name.includes(f))
        .sort((a, b) => (pinned.has(b.key) - pinned.has(a.key)) || a.name.localeCompare(b.name));
      $("#zl").innerHTML = list.map((z) => `
        <div class="zone">
          <input type="checkbox" id="z${h(z.key)}" data-k="${h(z.key)}" ${selected.has(z.key) ? "checked" : ""}>
          <label for="z${h(z.key)}">${h(z.name)}
            <div class="sub">${multiToken ? (z.personal ? "my token: " : "") + h(z.token_label) + " · " : ""}${h(z.plan || "")}${z.status && z.status !== "active" ? " · " + h(z.status) : ""}</div></label>
          <button class="star ${pinned.has(z.key) ? "on" : ""}" data-p="${h(z.key)}" title="Pin">${pinned.has(z.key) ? "★" : "☆"}</button>
        </div>`).join("") || '<p class="muted small">No zones match.</p>';
      $("#zc").textContent = `${selected.size} of ${S.zones.length} ticked`;
    }
    const save = () => LS.set("selected", [...selected]);
    $("#zl").onchange = (e) => { const k = e.target.dataset.k; if (!k) return; e.target.checked ? selected.add(k) : selected.delete(k); save(); renderZones(); update(); };
    $("#zl").onclick = (e) => { const k = e.target.dataset.p; if (!k) return; pinned.has(k) ? pinned.delete(k) : pinned.add(k); LS.set("pinned", [...pinned]); renderZones(); };
    $("#zf").oninput = renderZones;
    $("#zn").onclick = () => { selected.clear(); save(); renderZones(); update(); };
    $("#zr").onclick = async () => { await loadZones(); viewPurge(); };

    const lines = () => [...new Set($("#items").value.split(/[\r\n]+/).map((s) => s.trim()).filter(Boolean))];
    function zoneForHost(host) {
      let best = [];
      for (const z of S.zones) {
        if (host === z.name || host.endsWith("." + z.name)) {
          if (!best.length || z.name.length > best[0].name.length) best = [z];
          else if (z.name.length === best[0].name.length) best.push(z);
        }
      }
      // Same zone reachable via several tokens: prefer a ticked one, else the first.
      return best.find((z) => selected.has(z.key)) || best[0] || null;
    }
    function plan() {
      const groups = new Map(), bad = [], items = lines(), mode = S.mode;
      if (mode === "tags") { if (items.length) for (const k of selected) groups.set(k, items); return { groups, bad }; }
      for (let it of items) {
        let host = null;
        if (mode === "files") {
          if (!/^https?:\/\//i.test(it)) it = "https://" + it;
          try { host = new URL(it).hostname.toLowerCase(); } catch { /* invalid */ }
        } else {
          it = it.replace(/^https?:\/\//i, "");
          host = it.split("/")[0].toLowerCase();
          if (mode === "hosts") it = host;
        }
        if (!host) { bad.push([it, "not a valid URL"]); continue; }
        const z = zoneForHost(host);
        if (!z) { bad.push([it, "no zone you can purge"]); continue; }
        if (!groups.has(z.key)) groups.set(z.key, []);
        groups.get(z.key).push(it);
      }
      return { groups, bad };
    }
    const zlabel = (k) => { const z = zoneByKey(k); return z ? z.name + (multiToken ? ` (${z.personal ? "my token: " : ""}${z.token_label})` : "") : k; };

    function update() {
      document.querySelectorAll(".tab").forEach((t) => t.classList.toggle("active", t.dataset.mode === S.mode));
      const ev = S.mode === "purge_everything";
      $("#pin").classList.toggle("hidden", ev);
      $("#pev").classList.toggle("hidden", !ev);
      const btn = $("#go");
      if (ev) {
        $("#evt").innerHTML = selected.size ? [...selected].map((k) => `<span class="pill acc">${h(zlabel(k))}</span>`).join("") : '<p class="muted">Tick one or more zones on the left.</p>';
        btn.className = "danger";
        btn.textContent = selected.size ? `Purge everything in ${selected.size} zone${selected.size > 1 ? "s" : ""}` : "Purge everything";
        btn.disabled = !selected.size;
        return;
      }
      $("#help").textContent = HELP[S.mode];
      $("#items").placeholder = PLACEHOLDER[S.mode];
      const { groups, bad } = plan();
      const n = [...groups.values()].reduce((a, g) => a + g.length, 0);
      let html = "";
      for (const [k, g] of groups) html += `<div class="grp"><b>${h(zlabel(k))}</b> — ${g.length} item${g.length > 1 ? "s" : ""}</div>`;
      if (bad.length) html += `<div class="grp">${bad.map(([it, why]) => `<span class="pill bad">${h(it)} — ${h(why)}</span>`).join("")}</div>`;
      if (S.mode === "tags" && lines().length && !selected.size) html += '<div class="grp muted">Tick the zone(s) these tags belong to.</div>';
      $("#preview").innerHTML = html;
      const tagsCount = S.mode === "tags" ? lines().length : n;
      btn.className = "primary";
      btn.textContent = n ? `Purge ${tagsCount} ${NOUN[S.mode][tagsCount > 1 ? 1 : 0]}${S.mode === "tags" && groups.size > 1 ? ` in ${groups.size} zones` : ""}` : "Purge";
      btn.disabled = !n;
    }
    $("#tabs").onclick = (e) => {
      const m = e.target.dataset.mode; if (!m) return;
      S.mode = m; LS.set("mode", m); $("#msg").innerHTML = "";
      $("#items").value = LS.get("draft." + m, ""); update();
    };
    $("#items").oninput = () => { LS.set("draft." + S.mode, $("#items").value); update(); };

    $("#go").onclick = async () => {
      const jobs = [];
      if (S.mode === "purge_everything") {
        if (!confirm(`Purge EVERYTHING cached for:\n\n${[...selected].map(zlabel).join("\n")}\n\nContinue?`)) return;
        for (const k of selected) jobs.push({ k, items: [] });
      } else {
        for (const [k, g] of plan().groups) for (let i = 0; i < g.length; i += BATCH) jobs.push({ k, items: g.slice(i, i + BATCH) });
      }
      if (!jobs.length) return;
      $("#go").disabled = true; $("#msg").innerHTML = "";
      const errors = [];
      for (let i = 0; i < jobs.length; i++) {
        $("#prog").textContent = `Purging ${i + 1} of ${jobs.length}…`;
        const z = zoneByKey(jobs[i].k);
        const j = await api("purge", { token_id: z.token_id, zone_id: z.zone_id, mode: S.mode, items: jobs[i].items });
        if (!j.ok) errors.push(`${z.name}: ${j.error}`);
      }
      $("#prog").textContent = "";
      if (!errors.length) {
        $("#msg").innerHTML = banner("ok", `Done — ${jobs.length} purge request${jobs.length > 1 ? "s" : ""} accepted by Cloudflare.`);
        if (S.mode !== "purge_everything" && S.mode !== "tags") { $("#items").value = ""; LS.set("draft." + S.mode, ""); }
      } else {
        $("#msg").innerHTML = banner("err", `${errors.length} of ${jobs.length} requests failed:\n` + errors.join("\n"));
        $("#msg .banner").style.whiteSpace = "pre-line";
        loadAlerts(); // a failed purge may have revealed an expired token
      }
      update();
    };

    $("#items").value = LS.get("draft." + S.mode, "");
    renderZones(); update();
  }

  // =====================================================================
  // History
  // =====================================================================
  const MODE_LABEL = { files: "URLs", hosts: "Hostnames", prefixes: "Prefixes", tags: "Tags", purge_everything: "Everything" };
  function historyRows(entries, withUser) {
    return entries.map((e) => `<tr>
        <td class="${e.success ? "ok" : "err"}">${e.success ? "✓" : "✕"}</td>
        <td style="white-space:nowrap">${h(fmt(e.created_at))}</td>
        ${withUser ? `<td>${h(e.username)}</td>` : ""}
        <td>${h(e.zone_name)}<div class="muted small">${h(e.token_label || "")}</div></td>
        <td>${MODE_LABEL[e.mode] || h(e.mode)}${e.mode !== "purge_everything" ? ` (${e.item_count})` : ""}</td>
        <td class="items">${h(e.items.slice(0, 5).join("  "))}${e.items.length > 5 ? ` … +${e.item_count - 5} more` : ""}${e.error ? `<div class="err">${h(e.error)}</div>` : ""}</td>
      </tr>`).join("");
  }

  // Local calendar date (YYYY-MM-DD) → UTC "YYYY-MM-DD HH:MM:SS" at local midnight, optionally a day later.
  function localDayToUtc(d, plusDays = 0) {
    const t = new Date(d + "T00:00:00");
    t.setDate(t.getDate() + plusDays);
    return t.toISOString().slice(0, 19).replace("T", " ");
  }

  const RETENTION_LABEL = (d) => (d === 0 ? "Keep forever" : d % 365 === 0 ? `${d / 365} year${d > 365 ? "s" : ""}` : `${d} days`);

  async function viewHistory(retMsg) {
    const admin = S.me.is_admin;
    const f = (S.hf ||= { user_id: "", zone: "", mode: "", status: "", from: "", to: "" });
    root.innerHTML = `<div class="wrap">
      <div class="card">
        <h2>${admin ? "Purge history: all users" : "My purge history"}</h2>
        <form id="hf" class="row" style="margin-bottom:12px">
          ${admin ? '<select name="user_id" style="width:auto"><option value="">All users</option></select>' : ""}
          <input name="zone" type="text" placeholder="Zone contains…" style="width:170px">
          <select name="mode" style="width:auto"><option value="">All types</option>
            ${Object.entries(MODE_LABEL).map(([k, v]) => `<option value="${k}">${v}</option>`).join("")}</select>
          <select name="status" style="width:auto"><option value="">Any result</option><option value="ok">Succeeded</option><option value="fail">Failed</option></select>
          <label class="row small muted" style="gap:4px">From <input name="from" type="date" style="width:auto"></label>
          <label class="row small muted" style="gap:4px">To <input name="to" type="date" style="width:auto"></label>
          <button class="primary">Apply</button>
          <button type="button" id="hclear">Clear</button>
          <span class="spacer"></span>
          ${admin ? '<button type="button" id="hexport" title="Download the filtered entries as a CSV file for Excel">Export CSV</button>' : ""}
        </form>
        <div id="hsum" class="muted small" style="margin-bottom:6px"></div>
        <div class="tablewrap"><table>
          <thead><tr><th></th><th>When</th>${admin ? "<th>User</th>" : ""}<th>Zone</th><th>Type</th><th>Items</th></tr></thead>
          <tbody id="hrows"></tbody>
        </table></div>
        <div class="actions"><button id="hmore" class="hidden">Load more</button><span id="hload" class="muted small"></span></div>
      </div>
      ${admin ? `<div class="card" id="ret">
        <h2>History retention</h2>
        <div id="rmsg"></div>
        <div class="row">
          <label for="rdays">Keep purge history for</label>
          <select id="rdays" style="width:auto">${[0, 30, 90, 180, 365, 730, 1825].map((d) => `<option value="${d}">${RETENTION_LABEL(d)}</option>`).join("")}</select>
          <button id="rsave">Save</button>
          <span id="rprev" class="muted small"></span>
        </div>
        <p class="muted small" id="rinfo"></p>
      </div>` : ""}
    </div>`;

    const form = $("#hf");
    for (const k of Object.keys(f)) if (form[k]) form[k].value = f[k];

    if (admin) {
      api("users").then((j) => {
        if (!j.ok) return;
        const sel = form.user_id;
        sel.innerHTML += j.users.map((u) => `<option value="${u.id}">${h(u.username)}${u.id === S.me.id ? " (you)" : ""}</option>`).join("");
        sel.value = f.user_id;
      });
    }

    const params = () => {
      const p = {};
      if (f.user_id) p.user_id = f.user_id;
      if (f.zone) p.zone = f.zone;
      if (f.mode) p.mode = f.mode;
      if (f.status) p.status = f.status;
      if (f.from) p.from = localDayToUtc(f.from);
      if (f.to) p.to = localDayToUtc(f.to, 1); // include the whole "to" day
      return p;
    };

    let lastId = 0, shown = 0;
    async function load(reset) {
      if (reset) { lastId = 0; shown = 0; $("#hrows").innerHTML = ""; $("#hsum").textContent = "Loading…"; }
      $("#hmore").disabled = true; $("#hload").textContent = reset ? "" : "Loading…";
      const p = params();
      if (lastId) p.before_id = lastId;
      const j = await api("history", undefined, p);
      $("#hmore").disabled = false; $("#hload").textContent = "";
      if (!j.ok) { $("#hsum").innerHTML = banner("err", j.error); return; }
      $("#hrows").insertAdjacentHTML("beforeend", historyRows(j.entries, admin));
      shown += j.entries.length;
      if (j.entries.length) lastId = j.entries[j.entries.length - 1].id;
      const filtered = Object.values(f).some(Boolean);
      $("#hsum").textContent = j.total
        ? `Showing ${shown.toLocaleString()} of ${j.total.toLocaleString()} ${filtered ? "matching " : ""}entr${j.total === 1 ? "y" : "ies"}, newest first.`
        : filtered ? "No entries match these filters." : "No purges yet.";
      $("#hmore").classList.toggle("hidden", !j.has_more);
      if (admin) $("#hexport").disabled = !j.total;
    }

    form.onsubmit = (e) => {
      e.preventDefault();
      for (const k of Object.keys(f)) if (form[k]) f[k] = form[k].value.trim();
      if (f.from && f.to && f.from > f.to) { $("#hsum").innerHTML = banner("err", "The From date is after the To date."); return; }
      load(true);
    };
    $("#hclear").onclick = () => { for (const k of Object.keys(f)) { f[k] = ""; if (form[k]) form[k].value = ""; } load(true); };
    $("#hmore").onclick = () => load(false);
    if (admin) $("#hexport").onclick = () => { location.href = "api.php?" + new URLSearchParams({ a: "history_export", ...params() }); };

    load(true);
    if (admin) loadRetention(retMsg);
  }

  async function loadRetention(msg) {
    const j = await api("settings");
    if (!j.ok || !$("#ret")) return;
    const sel = $("#rdays");
    sel.value = String(j.retention_days);
    $("#rinfo").textContent = `${j.total_entries.toLocaleString()} entries stored` +
      (j.oldest_entry ? `, the oldest from ${fmtDate(j.oldest_entry)}.` : ".") +
      " Older entries are deleted automatically once a day; the default is to keep everything.";
    if (msg) $("#rmsg").innerHTML = banner(msg[0], msg[1]);
    $("#rprev").textContent = "";

    let wouldDelete = 0;
    sel.onchange = async () => {
      const d = +sel.value;
      $("#rprev").textContent = "";
      wouldDelete = 0;
      if (!d) return;
      const p = await api("settings", undefined, { preview_days: d });
      if (p.ok) {
        wouldDelete = p.would_delete;
        $("#rprev").textContent = wouldDelete ? `This will delete ${wouldDelete.toLocaleString()} older entr${wouldDelete === 1 ? "y" : "ies"} now.` : "No entries are old enough to be deleted yet.";
      }
    };
    $("#rsave").onclick = async () => {
      const d = +sel.value;
      if (wouldDelete && !confirm(`Permanently delete ${wouldDelete.toLocaleString()} history entr${wouldDelete === 1 ? "y" : "ies"} older than ${RETENTION_LABEL(d).toLowerCase()}?\n\nThis cannot be undone. Use Export CSV first if you want a copy.`)) return;
      const r = await api("settings_set", { retention_days: d });
      if (!r.ok) return loadRetention(["err", r.error]);
      const m = ["ok", d ? `Saved. History is kept for ${RETENTION_LABEL(d).toLowerCase()}${r.deleted ? `; ${r.deleted.toLocaleString()} older entries were deleted` : ""}.` : "Saved. History is kept forever."];
      r.deleted ? viewHistory(m) : loadRetention(m);
    };
  }

  // =====================================================================
  // Tokens
  // =====================================================================
  const TOKEN_HELP = `In Cloudflare go to <a href="https://dash.cloudflare.com/profile/api-tokens" target="_blank" rel="noopener">User settings → API tokens</a> → Create token →
    <b>Start with a Zone policy</b>. Tick <b>Zone → Read</b> (DNS &amp; Zones) and <b>Cache Purge</b> (Cache &amp; Performance), and set Resources to the zones it should cover.
    Tokens are stored encrypted and never shown again.`;

  function tokenStatus(t) {
    const exp = t.expires_on ? fmtDate(t.expires_on) : "";
    switch (t.state) {
      case "expired": return `<span class="chip err">Expired</span>${exp ? `<div class="muted small">${h(exp)}</div>` : ""}`;
      case "invalid": return '<span class="chip err">Rejected</span><div class="muted small">rolled, revoked or deleted</div>';
      case "expiring": return `<span class="chip warn">${t.days_left <= 0 ? "Expires today" : t.days_left === 1 ? "Expires tomorrow" : `Expires in ${t.days_left} days`}</span><div class="muted small">${h(exp)}</div>`;
      case "unknown": return '<span class="chip muted">Not checked</span><div class="muted small">click Refresh</div>';
      default: return `<span class="chip ok">Active</span><div class="muted small">${exp ? "expires " + h(exp) : "no expiry"}</div>`;
    }
  }

  function tokenSection(kind, list) {
    const shared = kind === "shared";
    return `<div class="card">
      <h2>${shared ? "Shared tokens (admins)" : "My personal tokens"}</h2>
      <p class="muted">${shared
        ? "Shared tokens belong to the organisation. Admins can purge all their zones; other users only purge the zones you grant them under <a href=\"#users\">Users → Access</a>."
        : "Only you can use your personal tokens. You can purge every zone they can see."}</p>
      ${list.length ? `<div class="tablewrap"><table>
        <tr><th>Label</th><th>Token</th><th>Status</th><th>Zones</th><th>Zones refreshed</th><th></th></tr>
        ${list.map((t) => `<tr>
          <td>${h(t.label)}</td><td><code>${h(t.hint)}</code></td><td>${tokenStatus(t)}</td><td>${t.zone_count}</td><td>${h(fmt(t.refreshed_at))}</td>
          <td style="text-align:right" class="row" data-t='${h(JSON.stringify({ id: t.id, label: t.label, shared: t.shared }))}'>
            <button class="sm ${t.state === "expired" || t.state === "invalid" || t.state === "expiring" ? "primary" : ""}" data-act="replace">Replace</button>
            <button class="sm" data-act="refresh">Refresh</button>
            <button class="sm" data-act="delete">Delete</button>
          </td>
        </tr>`).join("")}</table></div>` : '<p class="muted small">None yet.</p>'}
      <form class="addtok" data-shared="${shared ? 1 : 0}" style="margin-top:14px">
        <div class="row">
          <input name="label" type="text" placeholder="Label, e.g. ${shared ? "Company account" : "My sites"}" style="flex:1;min-width:160px" required maxlength="100">
          <input name="token" type="password" placeholder="Cloudflare API token" style="flex:2;min-width:220px" autocomplete="off" data-1p-ignore data-lpignore="true" required>
          <button class="primary">Add token</button>
        </div>
        <p class="muted small">${TOKEN_HELP}</p>
      </form>
    </div>`;
  }

  const plural = (n, w) => `${n} ${w}${n === 1 ? "" : "s"}`;
  const expiryNote = (e) => (e ? ` It expires on ${fmtDate(e)}.` : " It has no expiry date.");

  async function viewTokens(msg) {
    root.innerHTML = '<div class="wrap"><div id="msg"></div><div id="t" class="muted">Loading…</div></div>';
    const j = await api("tokens");
    if (!j.ok) return ($("#t").innerHTML = banner("err", j.error));
    if (msg) $("#msg").innerHTML = banner(msg[0], msg[1]);
    $("#t").outerHTML = tokenSection("personal", j.personal) + (S.me.is_admin ? tokenSection("shared", j.shared) : "");

    const after = async (m) => { await Promise.all([loadZones(), loadAlerts()]); viewTokens(m); };

    root.querySelectorAll("form.addtok").forEach((f) => (f.onsubmit = async (e) => {
      e.preventDefault();
      const b = $("button", f); busy(b, true, "Checking token…");
      const r = await api("token_add", { label: f.label.value, token: f.token.value, shared: f.dataset.shared === "1" });
      busy(b, false);
      if (!r.ok) return ($("#msg").innerHTML = banner("err", r.error));
      after(["ok", `Token added. It can see ${plural(r.zone_count, "zone")}.${expiryNote(r.expires_on)}`]);
    }));

    root.onclick = async (e) => {
      const act = e.target.dataset.act; if (!act) return;
      const t = JSON.parse(e.target.closest("[data-t]").dataset.t);
      if (act === "replace") return openReplace(t, after);
      if (act === "refresh") {
        busy(e.target, true, "Checking…");
        const r = await api("token_refresh", { id: t.id });
        return after(r.ok ? ["ok", `“${t.label}” checked: ${plural(r.zone_count, "zone")}.`] : ["err", r.error]);
      }
      if (act === "delete") {
        const extra = t.shared ? " Users who were given access to its zones will lose that access." : "";
        if (!confirm(`Delete the token "${t.label}"?${extra}\n\nTo swap in a new token value and keep everything else, use Replace instead.`)) return;
        const r = await api("token_delete", { id: t.id });
        after(r.ok ? ["ok", "Token deleted. Remember to also revoke it in Cloudflare if it's no longer needed."] : ["err", r.error]);
      }
    };
  }

  function openReplace(t, after) {
    openModal(`
      <h3>Replace token “${h(t.label)}”</h3>
      <p class="muted">Paste the new token value (for example after rolling or re-creating it in Cloudflare).
        The label${t.shared ? ", the users' zone access" : ""} and history stay as they are.</p>
      <div id="rmsg"></div>
      <form id="rf">
        <input name="token" type="password" placeholder="New Cloudflare API token" autocomplete="off" data-1p-ignore data-lpignore="true" required>
        <p class="muted small">${TOKEN_HELP}</p>
        <div class="actions"><button class="primary" id="rb">Replace token</button><button type="button" id="rc">Cancel</button></div>
      </form>`);
    $("#rf").token.focus();
    $("#rc").onclick = closeModal;
    $("#rf").onsubmit = async (e) => {
      e.preventDefault();
      busy($("#rb"), true, "Checking token…");
      const r = await api("token_replace", { id: t.id, token: e.target.token.value });
      busy($("#rb"), false);
      if (!r.ok) return ($("#rmsg").innerHTML = banner("err", r.error));
      closeModal();
      const lost = r.missing_zones ? ` Note: ${plural(r.missing_zones, "zone")} the old token could see ${r.missing_zones === 1 ? "is" : "are"} not covered by the new one.` : "";
      after([r.missing_zones ? "err" : "ok", `“${t.label}” replaced. It can see ${plural(r.zone_count, "zone")}.${expiryNote(r.expires_on)}${lost}`]);
    };
  }

  // =====================================================================
  // Admin: users
  // =====================================================================
  function randomPassword() {
    const c = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
    const a = crypto.getRandomValues(new Uint32Array(14));
    return [...a].map((x) => c[x % c.length]).join("");
  }
  async function viewUsers(msg) {
    root.onclick = null;
    root.innerHTML = '<div class="wrap"><div id="msg"></div><div id="t" class="muted">Loading…</div></div>';
    const j = await api("users");
    if (!j.ok) return ($("#t").innerHTML = banner("err", j.error));
    if (msg) { $("#msg").innerHTML = banner(msg[0], msg[1]); $("#msg .banner").style.whiteSpace = "pre-line"; }
    $("#t").outerHTML = `
      <div class="card"><h2>Users</h2><div class="tablewrap"><table>
        <tr><th>Username</th><th>Role</th><th>Status</th><th>Shared-zone access</th><th>Last sign-in</th><th></th></tr>
        ${j.users.map((u) => `<tr>
          <td>${h(u.username)}${u.id === S.me.id ? ' <span class="muted small">(you)</span>' : ""}</td>
          <td>${u.is_admin ? "Admin" : "User"}</td>
          <td>${u.active ? (u.must_change_pw ? "Must set password" : "Active") : '<span class="err">Disabled</span>'}</td>
          <td>${u.is_admin ? '<span class="muted">All</span>' : u.grants ? u.grants + " grant" + (u.grants > 1 ? "s" : "") : '<span class="muted">None</span>'}</td>
          <td>${h(fmt(u.last_login))}</td>
          <td style="text-align:right" class="row" data-u='${h(JSON.stringify({ id: u.id, username: u.username }))}'>
            ${u.is_admin ? "" : '<button class="sm" data-act="access">Access</button>'}
            <button class="sm" data-act="reset">Reset password</button>
            ${u.id === S.me.id ? "" : `
              <button class="sm" data-act="${u.is_admin ? "demote" : "promote"}">${u.is_admin ? "Make user" : "Make admin"}</button>
              <button class="sm" data-act="${u.active ? "disable" : "enable"}">${u.active ? "Disable" : "Enable"}</button>
              <button class="sm" data-act="delete">Delete</button>`}
          </td></tr>`).join("")}
      </table></div></div>
      <div class="card"><h2>Add user</h2>
        <form id="nu" class="row">
          <input name="username" type="text" placeholder="Username" style="flex:1;min-width:160px" required autocomplete="off">
          <input name="password" type="text" placeholder="Temporary password (10+ chars)" style="flex:1;min-width:200px" required minlength="10" autocomplete="off">
          <button type="button" id="gen">Generate</button>
          <label class="row" style="gap:4px"><input name="is_admin" type="checkbox"> Admin</label>
          <button class="primary">Create user</button>
        </form>
        <p class="muted small">Users must change the temporary password at first sign-in. Send it to them through a private channel.</p>
      </div>`;

    $("#gen").onclick = () => { $("#nu").password.value = randomPassword(); };
    $("#nu").onsubmit = async (e) => {
      e.preventDefault();
      const f = e.target;
      const r = await api("user_create", { username: f.username.value, password: f.password.value, is_admin: f.is_admin.checked });
      if (!r.ok) return ($("#msg").innerHTML = banner("err", r.error));
      viewUsers(["ok", `User "${f.username.value.trim().toLowerCase()}" created.\nTemporary password: ${f.password.value}`]);
    };
    root.onclick = async (e) => {
      const act = e.target.dataset.act; if (!act) return;
      const u = JSON.parse(e.target.closest("[data-u]").dataset.u);
      let r;
      if (act === "access") return openAccess(u);
      if (act === "reset") {
        const pw = randomPassword();
        if (!confirm(`Reset the password for ${u.username}? They will get a new temporary password and must change it at next sign-in.`)) return;
        r = await api("user_update", { id: u.id, password: pw });
        return viewUsers(r.ok ? ["ok", `New temporary password for ${u.username}: ${pw}`] : ["err", r.error]);
      }
      if (act === "delete") {
        if (!confirm(`Delete ${u.username}? Their personal tokens are deleted too. Their purge history is kept.`)) return;
        r = await api("user_delete", { id: u.id });
      }
      if (act === "promote" || act === "demote") r = await api("user_update", { id: u.id, is_admin: act === "promote" });
      if (act === "enable" || act === "disable") r = await api("user_update", { id: u.id, active: act === "enable" });
      viewUsers(r.ok ? null : ["err", r.error]);
    };
  }

  async function openAccess(u) {
    const j = await api("access", undefined, { user_id: u.id });
    if (!j.ok) return alert(j.error);
    const has = (tid, zid) => j.grants.some((g) => g.token_id === tid && g.zone_id === zid);
    openModal(`
      <h3>Zone access for ${h(u.username)}</h3>
      <p class="muted small">Choose which zones of the shared tokens this user may purge. Personal tokens they add themselves are always available to them.</p>
      ${j.tokens.length ? j.tokens.map((t) => `
        <div class="acc-token" data-t="${t.id}">
          <label><input type="checkbox" class="all" ${has(t.id, "*") ? "checked" : ""}> <b>${h(t.label)}</b> — all zones (${t.zones.length}), including zones added later</label>
          <input type="text" class="flt" placeholder="Filter zones…" style="margin-top:8px">
          <div class="acc-zones">${t.zones.map((z) => `<label><input type="checkbox" class="z" value="${h(z.zone_id)}" ${has(t.id, z.zone_id) ? "checked" : ""}> ${h(z.zone_name)}</label>`).join("")}</div>
        </div>`).join("") : '<p>No shared tokens yet. Add one under <a href="#tokens">Tokens</a>.</p>'}
      <div class="actions"><button class="primary" id="as">Save</button><button id="ac">Cancel</button></div>`);
    const box = $("#modalBox");
    const sync = (card) => { const all = $(".all", card).checked; card.querySelectorAll(".z").forEach((c) => (c.disabled = all)); };
    box.querySelectorAll(".acc-token").forEach((card) => {
      sync(card);
      $(".all", card).onchange = () => sync(card);
      $(".flt", card).oninput = (e) => {
        const f = e.target.value.toLowerCase();
        card.querySelectorAll(".acc-zones label").forEach((l) => l.classList.toggle("hidden", !l.textContent.toLowerCase().includes(f)));
      };
    });
    $("#ac").onclick = closeModal;
    $("#as").onclick = async () => {
      const grants = [];
      box.querySelectorAll(".acc-token").forEach((card) => {
        const tid = +card.dataset.t;
        if ($(".all", card).checked) grants.push({ token_id: tid, zone_id: "*" });
        else card.querySelectorAll(".z:checked").forEach((c) => grants.push({ token_id: tid, zone_id: c.value }));
      });
      const r = await api("access_set", { user_id: u.id, grants });
      closeModal();
      viewUsers(r.ok ? ["ok", `Access saved for ${u.username}.`] : ["err", r.error]);
    };
  }

  // =====================================================================
  // boot
  // =====================================================================
  (async () => {
    const j = await api("me");
    if (!j.ok) { root.innerHTML = `<div class="narrow">${banner("err", j.error)}</div>`; return; }
    S.me = j.user; S.csrf = j.csrf;
    if (S.me) await afterLogin(); else render();
  })();
})();
