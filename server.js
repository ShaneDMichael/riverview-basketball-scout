const crypto = require("crypto");
const fs = require("fs");
const path = require("path");
const express = require("express");

const app = express();
app.set("trust proxy", 1);

const PORT = Number(process.env.PORT || 3000);
const ACCESS_KEY = (process.env.ACCESS_KEY || "").trim();
const ADMIN_KEY = (process.env.ADMIN_KEY || ACCESS_KEY || "").trim();
const LOG_PATH = process.env.LOG_PATH || path.join(__dirname, "data", "usage_log.jsonl");
const MAX_MEM_EVENTS = 5000;

fs.mkdirSync(path.dirname(LOG_PATH), { recursive: true });

// Load existing JSONL events on startup (persists across restarts when Render Disk is attached)
const events = [];
if (fs.existsSync(LOG_PATH)) {
  try {
    const lines = fs.readFileSync(LOG_PATH, "utf8").split("\n").filter(Boolean);
    for (const line of lines.slice(-MAX_MEM_EVENTS)) {
      try {
        events.push(JSON.parse(line));
      } catch (_) {}
    }
  } catch (err) {
    console.error("[SCOUT_WARN] Could not read existing log file:", err.message);
  }
}

app.use(express.json({ limit: "32kb" }));
app.use(express.urlencoded({ extended: false }));

function parseCookies(req) {
  const out = {};
  const raw = req.headers.cookie || "";
  for (const part of raw.split(";")) {
    const idx = part.indexOf("=");
    if (idx === -1) continue;
    const k = part.slice(0, idx).trim();
    const v = part.slice(idx + 1).trim();
    if (k) out[k] = decodeURIComponent(v);
  }
  return out;
}

function safeEqual(a, b) {
  const ab = Buffer.from(String(a || ""));
  const bb = Buffer.from(String(b || ""));
  if (ab.length !== bb.length) return false;
  return crypto.timingSafeEqual(ab, bb);
}

function summarizeDevice(ua) {
  const s = String(ua || "");
  if (/iPhone/i.test(s)) return "iPhone";
  if (/iPad/i.test(s)) return "iPad";
  if (/Android/i.test(s)) return "Android";
  if (/Macintosh|Mac OS/i.test(s)) return "Mac";
  if (/Windows/i.test(s)) return "Windows";
  if (/Linux/i.test(s)) return "Linux";
  return "Other";
}

function formatET(date) {
  try {
    return new Intl.DateTimeFormat("en-US", {
      timeZone: "America/New_York",
      year: "numeric",
      month: "2-digit",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
      hour12: true,
    }).format(date);
  } catch (_) {
    return date.toISOString();
  }
}

function recordEvent(req, payload) {
  const now = new Date();
  const ip = (req.ip || req.headers["x-forwarded-for"] || "").toString().split(",")[0].trim();
  const ua = (req.headers["user-agent"] || "").toString().slice(0, 200);
  const entry = {
    ts_utc: now.toISOString(),
    ts_et: formatET(now),
    event: String(payload.event || "unknown").slice(0, 32),
    game: String(payload.game || "unknown").slice(0, 32),
    session_id: String(payload.session_id || "").slice(0, 40),
    device: summarizeDevice(ua),
    ip,
    counter: payload.counter ? 1 : 0,
    defender: String(payload.defender || "").slice(0, 32),
    toggles: String(payload.toggles || "").slice(0, 120),
    win_pct: payload.win_pct != null ? Number(payload.win_pct) : null,
    margin: payload.margin != null ? Number(payload.margin) : null,
    score: String(payload.score || "").slice(0, 24),
  };

  events.push(entry);
  if (events.length > MAX_MEM_EVENTS) events.shift();

  console.log("[SCOUT_EVENT]", JSON.stringify(entry));
  try {
    fs.appendFileSync(LOG_PATH, JSON.stringify(entry) + "\n", "utf8");
  } catch (err) {
    console.error("[SCOUT_WARN] Failed to append log:", err.message);
  }
  return entry;
}

function setAuthCookie(res, name, val) {
  const secure = process.env.NODE_ENV === "production" ? "; Secure" : "";
  res.setHeader(
    "Set-Cookie",
    `${name}=${encodeURIComponent(val)}; Path=/; HttpOnly; SameSite=Lax; Max-Age=2592000${secure}`
  );
}

function isViewerAuthed(req) {
  if (!ACCESS_KEY) return true;
  const cookies = parseCookies(req);
  if (cookies.scout_key && safeEqual(cookies.scout_key, ACCESS_KEY)) return true;
  if (req.query.key && safeEqual(req.query.key, ACCESS_KEY)) return true;
  return false;
}

function isAdminAuthed(req) {
  if (!ADMIN_KEY) return false;
  const cookies = parseCookies(req);
  if (cookies.scout_admin && safeEqual(cookies.scout_admin, ADMIN_KEY)) return true;
  if (req.query.admin_key && safeEqual(req.query.admin_key, ADMIN_KEY)) return true;
  if (req.headers["x-admin-key"] && safeEqual(req.headers["x-admin-key"], ADMIN_KEY)) return true;
  return false;
}

function renderLockPage(nextPath, errorMsg = "") {
  const safeNext = String(nextPath || "/").startsWith("/") ? nextPath : "/";
  return `<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Riverview Raiders — Access Required</title>
<style>
  body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#0f172a;color:#f1f5f9;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;padding:20px}
  .card{width:100%;max-width:380px;background:#1e293b;border:1px solid #334155;border-radius:14px;padding:24px;box-shadow:0 12px 30px rgba(0,0,0,.35)}
  h1{margin:0 0 6px;font-size:1.15rem}
  p{margin:0 0 16px;color:#94a3b8;font-size:.88rem}
  input{width:100%;box-sizing:border-box;padding:10px 12px;border-radius:8px;border:1px solid #475569;background:#0f172a;color:#f8fafc;font-size:1rem;margin-bottom:12px}
  button{width:100%;padding:10px;border-radius:8px;border:none;background:#3b82f6;color:#fff;font-weight:700;font-size:.95rem;cursor:pointer}
  .err{color:#f87171;font-size:.84rem;margin-bottom:10px}
</style></head>
<body><div class="card">
  <h1>Riverview Raiders — What-If Simulator</h1>
  <p>Enter the team passcode or open your direct coach link to continue.</p>
  ${errorMsg ? `<div class="err">${errorMsg}</div>` : ""}
  <form method="POST" action="/unlock">
    <input type="hidden" name="next" value="${safeNext.replace(/"/g, "&quot;")}">
    <input type="password" name="key" placeholder="Access key" autofocus required>
    <button type="submit">Open Simulator</button>
  </form>
</div></body></html>`;
}

// Health check
app.get("/health", (_req, res) => {
  res.json({ ok: true, protected: Boolean(ACCESS_KEY), events_loaded: events.length });
});

// Passcode unlock form handler
app.post("/unlock", (req, res) => {
  const nextPath = String(req.body.next || "/").startsWith("/") ? req.body.next : "/";
  if (!ACCESS_KEY || safeEqual(req.body.key || "", ACCESS_KEY)) {
    if (ACCESS_KEY) setAuthCookie(res, "scout_key", ACCESS_KEY);
    return res.redirect(nextPath);
  }
  return res.status(401).send(renderLockPage(nextPath, "Invalid access key."));
});

// Private admin logs dashboard
app.get("/admin/logs", (req, res) => {
  if (!ADMIN_KEY) {
    return res.status(503).send("Admin logs disabled: set ADMIN_KEY (or ACCESS_KEY) in Render Environment Variables.");
  }
  if (!isAdminAuthed(req)) {
    return res.status(401).send("Unauthorized. Append ?admin_key=YOUR_ADMIN_KEY to view private logs.");
  }
  if (req.query.admin_key) setAuthCookie(res, "scout_admin", ADMIN_KEY);

  const pageViews = events.filter((e) => e.event === "page_view").length;
  const whatIfs = events.filter((e) => e.event === "what_if").length;
  const uniqueSessions = new Set(events.map((e) => e.session_id || e.ip)).size;

  const scenarioCounts = new Map();
  for (const e of events) {
    if (e.event !== "what_if") continue;
    const label = `${e.game} | Def:${e.defender || "None"} | ${e.toggles || "Baseline"}${e.counter ? " | OppCounter" : ""}`;
    scenarioCounts.set(label, (scenarioCounts.get(label) || 0) + 1);
  }
  const topScenarios = [...scenarioCounts.entries()].sort((a, b) => b[1] - a[1]).slice(0, 8);

  const esc = (v) =>
    String(v == null ? "" : v)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;");

  const rowsHtml = [...events]
    .reverse()
    .slice(0, 300)
    .map(
      (e) => `<tr>
        <td>${esc(e.ts_et)}</td>
        <td><span class="tag ${e.event === "page_view" ? "pv" : "wi"}">${esc(e.event)}</span></td>
        <td>${esc(e.game)}</td>
        <td>${esc(e.device)}</td>
        <td>${esc(e.defender || "—")}</td>
        <td>${esc(e.toggles || "Baseline")}${e.counter ? " + OppCounter" : ""}</td>
        <td>${e.win_pct != null ? esc(e.win_pct.toFixed(1) + "%") : "—"}</td>
        <td>${esc(e.score || "—")}</td>
        <td class="mono">${esc((e.session_id || "").slice(0, 8))}</td>
      </tr>`
    )
    .join("");

  const topHtml = topScenarios.length
    ? topScenarios.map(([k, n]) => `<li><strong>${n}×</strong> — ${esc(k)}</li>`).join("")
    : "<li>No What-If toggles clicked yet.</li>";

  res.send(`<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Private Usage Log — Riverview What-If</title>
<style>
  body{margin:0;background:#0f172a;color:#e2e8f0;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;padding:20px}
  .wrap{max-width:1180px;margin:0 auto}
  .top{display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:12px;margin-bottom:18px}
  h1{margin:0;font-size:1.3rem}
  .btn{background:#2563eb;color:#fff;text-decoration:none;padding:8px 14px;border-radius:8px;font-weight:600;font-size:.86rem}
  .kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:12px;margin-bottom:18px}
  .kpi{background:#1e293b;border:1px solid #334155;border-radius:10px;padding:14px}
  .kpi .lbl{font-size:.75rem;color:#94a3b8;text-transform:uppercase;letter-spacing:.04em}
  .kpi .val{font-size:1.6rem;font-weight:800;margin-top:4px}
  .box{background:#1e293b;border:1px solid #334155;border-radius:10px;padding:14px;margin-bottom:18px;overflow-x:auto}
  .box h2{margin:0 0 10px;font-size:.95rem;color:#cbd5e1}
  ul{margin:0;padding-left:18px;font-size:.86rem;line-height:1.6}
  table{width:100%;border-collapse:collapse;font-size:.82rem}
  th,td{padding:8px 10px;border-bottom:1px solid #334155;text-align:left;white-space:nowrap}
  th{color:#94a3b8;font-weight:600}
  .tag{padding:2px 7px;border-radius:999px;font-size:.72rem;font-weight:700}
  .pv{background:#1d4ed8;color:#dbeafe}.wi{background:#047857;color:#d1fae5}
  .mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;color:#94a3b8}
</style></head>
<body><div class="wrap">
  <div class="top">
    <h1>Riverview What-If Simulator — Private Activity Log</h1>
    <div>
      <a class="btn" href="/admin/logs.csv">Download CSV</a>
    </div>
  </div>
  <div class="kpis">
    <div class="kpi"><div class="lbl">Page Views</div><div class="val">${pageViews}</div></div>
    <div class="kpi"><div class="lbl">What-If Tests</div><div class="val">${whatIfs}</div></div>
    <div class="kpi"><div class="lbl">Unique Sessions</div><div class="val">${uniqueSessions}</div></div>
    <div class="kpi"><div class="lbl">Access Key Mode</div><div class="val" style="font-size:1.1rem">${ACCESS_KEY ? "Protected" : "Open Link"}</div></div>
  </div>
  <div class="box"><h2>Most-Tested What-If Scenarios</h2><ul>${topHtml}</ul></div>
  <div class="box"><h2>Recent Activity (Newest First — up to 300)</h2>
    <table>
      <thead><tr><th>Time (ET)</th><th>Event</th><th>Game</th><th>Device</th><th>Defender</th><th>Toggles</th><th>Win%</th><th>Score</th><th>Session</th></tr></thead>
      <tbody>${rowsHtml || '<tr><td colspan="9">No activity recorded yet.</td></tr>'}</tbody>
    </table>
  </div>
</div></body></html>`);
});

// CSV export
app.get("/admin/logs.csv", (req, res) => {
  if (!isAdminAuthed(req)) return res.status(401).send("Unauthorized");
  const cols = ["ts_et", "ts_utc", "event", "game", "device", "session_id", "ip", "defender", "toggles", "counter", "win_pct", "margin", "score"];
  const csvEsc = (v) => `"${String(v == null ? "" : v).replace(/"/g, '""')}"`;
  const lines = [cols.join(",")];
  for (const e of events) {
    lines.push(cols.map((c) => csvEsc(e[c])).join(","));
  }
  res.setHeader("Content-Type", "text/csv; charset=utf-8");
  res.setHeader("Content-Disposition", 'attachment; filename="riverview_whatif_usage_log.csv"');
  res.send(lines.join("\n") + "\n");
});

// Client event beacon
app.post("/api/event", (req, res) => {
  if (!isViewerAuthed(req)) return res.status(401).json({ ok: false });
  recordEvent(req, req.body || {});
  res.status(204).end();
});

// Viewer auth gate for HTML pages
app.use((req, res, next) => {
  if (!ACCESS_KEY) return next();
  if (req.query.key && safeEqual(req.query.key, ACCESS_KEY)) {
    setAuthCookie(res, "scout_key", ACCESS_KEY);
    // Clean URL redirect so the secret key doesn't sit in browser history/screenshots
    const cleanUrl = req.path || "/";
    return res.redirect(cleanUrl);
  }
  if (isViewerAuthed(req)) return next();
  return res.status(401).send(renderLockPage(req.originalUrl));
});

const ALLOWED_PAGES = {
  "/": "index.html",
  "/index.html": "index.html",
  "/leechburg.html": "leechburg.html",
  "/jeannette.html": "jeannette.html",
};

for (const [route, file] of Object.entries(ALLOWED_PAGES)) {
  app.get(route, (_req, res) => {
    res.sendFile(path.join(__dirname, file));
  });
}

app.use((_req, res) => {
  res.status(404).send("Not found");
});

app.listen(PORT, () => {
  console.log(`[SCOUT_SERVER] Listening on port ${PORT} | ACCESS_KEY=${ACCESS_KEY ? "ON" : "OFF"} | ADMIN_KEY=${ADMIN_KEY ? "ON" : "OFF"} | LOG_PATH=${LOG_PATH}`);
});
