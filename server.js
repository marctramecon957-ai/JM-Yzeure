// Serveur de l'app du lycée Jean Monnet : aucune dépendance, Node 18+.
const http = require("http"), fs = require("fs"), path = require("path"), crypto = require("crypto");
const PORT = process.env.PORT || 3000;
const FILE = path.join(process.env.DATA_DIR || __dirname, "data.json");
const EMAILS = (process.env.ADMIN_EMAILS || "").split(",").map(s => s.trim().toLowerCase()).filter(Boolean);
const DOMAIN = (process.env.ADMIN_DOMAIN || "").trim().toLowerCase();
const CODE = process.env.ADMIN_CODE || "";
const SECRET = process.env.SECRET || crypto.createHash("sha256").update(EMAILS.join() + DOMAIN + CODE + "ljm").digest("hex");
const UP = (process.env.UPSTASH_URL || "").replace(/\/$/, ""), UT = process.env.UPSTASH_TOKEN || "";
const EMPTY = () => ({ cancel: {}, edit: {}, so: {}, hw: [] });
let state = EMPTY();
const INDEX = fs.readFileSync(path.join(__dirname, "index.html"));
const FILES = { "/logo.jpg": "image/jpeg", "/bg.jpg": "image/jpeg", "/photos.json": "application/json", "/manifest.webmanifest": "application/manifest+json", "/sw.js": "text/javascript", "/icon-192.png": "image/png", "/icon-512.png": "image/png" };

async function up(cmd) {
  const r = await fetch(UP, { method: "POST", headers: { Authorization: "Bearer " + UT }, body: JSON.stringify(cmd) });
  return (await r.json()).result;
}
async function load() {
  try {
    const raw = UP ? await up(["GET", "ljm_state"]) : fs.existsSync(FILE) ? fs.readFileSync(FILE, "utf8") : null;
    if (raw) state = Object.assign(EMPTY(), JSON.parse(raw));
  } catch (e) { console.error("load", e.message); }
}
async function store() {
  const raw = JSON.stringify(state);
  try { UP ? await up(["SET", "ljm_state", raw]) : fs.writeFileSync(FILE, raw); } catch (e) { console.error("store", e.message); }
}
const sign = p => crypto.createHmac("sha256", SECRET).update(p).digest("hex");
function makeToken(email) {
  const p = email + "|" + (Date.now() + 30 * 864e5);
  return Buffer.from(p).toString("base64url") + "." + sign(p);
}
function verify(h) {
  const t = (h || "").replace(/^Bearer /, ""), [b, s] = t.split(".");
  if (!b || !s) return null;
  const p = Buffer.from(b, "base64url").toString();
  const ok = s.length === 64 && crypto.timingSafeEqual(Buffer.from(s), Buffer.from(sign(p)));
  const [email, exp] = p.split("|");
  return ok && Date.now() < Number(exp) ? email : null;
}
const tries = new Map();
function limited(ip) {
  const now = Date.now(), a = (tries.get(ip) || []).filter(t => now - t < 6e5);
  a.push(now); tries.set(ip, a); return a.length > 10;
}
function body(req) {
  return new Promise((res, rej) => {
    let d = ""; req.on("data", c => { d += c; if (d.length > 3e5) { rej(new Error("trop gros")); req.destroy(); } });
    req.on("end", () => { try { res(JSON.parse(d || "{}")); } catch (e) { rej(e); } });
  });
}
const send = (res, code, obj) => { res.writeHead(code, { "Content-Type": "application/json" }); res.end(JSON.stringify(obj)); };

http.createServer(async (req, res) => {
  const url = req.url.split("?")[0];
  try {
    if (url === "/api/state" && req.method === "GET") return send(res, 200, state);
    if (url === "/api/state" && req.method === "PUT") {
      if (!verify(req.headers.authorization)) return send(res, 401, { error: "Non autorisé" });
      const b = await body(req);
      state = { cancel: b.cancel || {}, edit: b.edit || {}, so: b.so || {}, hw: Array.isArray(b.hw) ? b.hw : [] };
      await store(); return send(res, 200, { ok: true });
    }
    if (url === "/api/login" && req.method === "POST") {
      if (limited(req.socket.remoteAddress)) return send(res, 429, { error: "Trop d’essais, réessaie dans 10 minutes." });
      if (!EMAILS.length && !DOMAIN && !CODE) return send(res, 503, { error: "Admin non configuré sur le serveur." });
      const b = await body(req), e = String(b.email || "").trim().toLowerCase();
      const listed = EMAILS.includes(e) || (DOMAIN && e.endsWith("@" + DOMAIN));
      const ok = e.includes("@") && (EMAILS.length || DOMAIN ? listed : true) && (!CODE || b.code === CODE);
      if (!ok) return send(res, 403, { error: "Adresse ou code incorrect." });
      return send(res, 200, { email: e, token: makeToken(e) });
    }
    if (FILES[url] && fs.existsSync(path.join(__dirname, url))) {
      res.writeHead(200, { "Content-Type": FILES[url], "Cache-Control": url === "/sw.js" ? "no-cache" : "public, max-age=86400" });
      return res.end(fs.readFileSync(path.join(__dirname, url)));
    }
    if (url === "/health") return send(res, 200, { ok: true });
    res.writeHead(200, { "Content-Type": "text/html; charset=utf-8", "X-Content-Type-Options": "nosniff" });
    res.end(INDEX);
  } catch (e) { send(res, 400, { error: "Requête invalide" }); }
}).listen(PORT, async () => { await load(); console.log("Lycée Jean Monnet sur le port " + PORT); });
