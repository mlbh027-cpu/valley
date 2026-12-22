const express = require("express");
const crypto = require("crypto");
const Database = require("better-sqlite3");

const ADMIN_USER = (process.env.ADMIN_USER || "admin").trim();
const ADMIN_PASS = process.env.ADMIN_PASS || "";
if (ADMIN_PASS.length < 10) { console.error("Set ADMIN_PASS (at least 10 characters)"); process.exit(1); }
const RESERVED = new Set([ADMIN_USER.toLowerCase(), "admin", "administrator", "root", "المدير", "الادارة", "الإدارة"]);

const db = new Database(process.env.DB_PATH || "raseed.db");
db.pragma("journal_mode = WAL");
db.exec(`
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, username TEXT UNIQUE COLLATE NOCASE, pw TEXT, salt TEXT, acct TEXT UNIQUE, bal INTEGER DEFAULT 0, created TEXT);
CREATE TABLE IF NOT EXISTS admin_sessions(token TEXT PRIMARY KEY, created TEXT);
CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY, uid INTEGER, created TEXT);
CREATE TABLE IF NOT EXISTS contacts(uid INTEGER, cid INTEGER, PRIMARY KEY(uid,cid));
CREATE TABLE IF NOT EXISTS tx(id INTEGER PRIMARY KEY AUTOINCREMENT, f INTEGER, t INTEGER, a INTEGER, n TEXT, type TEXT, d TEXT);
CREATE TABLE IF NOT EXISTS req(id INTEGER PRIMARY KEY AUTOINCREMENT, f INTEGER, t INTEGER, a INTEGER, n TEXT, st TEXT DEFAULT 'open', d TEXT);
`);

const app = express();
app.set("trust proxy", 1);
app.use(express.json({ limit: "10kb" }));

/* CORS: the mobile apps call this server from another origin */
app.use((req, res, next) => {
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type, Authorization");
  res.setHeader("Access-Control-Allow-Methods", "GET,POST,OPTIONS");
  res.setHeader("X-Content-Type-Options", "nosniff");
  if (req.method === "OPTIONS") return res.sendStatus(204);
  next();
});
app.use(express.static("public"));

/* simple rate limit per IP */
const hits = new Map();
const limit = (max) => (req, res, next) => {
  const k = req.ip + req.path, now = Date.now(), h = (hits.get(k) || []).filter(t => now - t < 600000);
  if (h.length >= max) return res.status(429).json({ error: "محاولات كثيرة، حاول بعد قليل" });
  h.push(now); hits.set(k, h); next();
};
setInterval(() => hits.clear(), 3600000);

const now = () => new Date().toISOString();
const cents = (x) => Math.round(Number(x) * 100);
const money = (c) => c / 100;
const hashPw = (p, salt) => crypto.scryptSync(p, salt, 32).toString("hex");
const same = (a, b) => crypto.timingSafeEqual(
  crypto.createHash("sha256").update(String(a)).digest(), crypto.createHash("sha256").update(String(b)).digest());
const bad = (res, m, c = 400) => res.status(c).json({ error: m });
const validAmt = (a) => Number.isInteger(a) && a > 0 && a <= 100000000;
const note = (n) => String(n || "").trim().slice(0, 60);

function findUser(q) {
  q = String(q || "").trim();
  if (!q) return null;
  return db.prepare("SELECT * FROM users WHERE username=? OR acct=?").get(q, q);
}
function newAcct() {
  let a;
  do { a = String(Math.floor(1e7 + Math.random() * 9e7)); } while (db.prepare("SELECT 1 FROM users WHERE acct=?").get(a));
  return a;
}

function auth(req, res, next) {
  const m = (req.headers.authorization || "").match(/^Bearer (\w+)$/);
  const s = m && db.prepare("SELECT uid FROM sessions WHERE token=?").get(m[1]);
  if (!s) return bad(res, "انتهت الجلسة، سجّل الدخول من جديد", 401);
  req.user = db.prepare("SELECT * FROM users WHERE id=?").get(s.uid);
  req.token = m[1];
  next();
}
function adminAuth(req, res, next) {
  const m = (req.headers.authorization || "").match(/^Bearer (\w+)$/);
  const s = m && db.prepare("SELECT created FROM admin_sessions WHERE token=?").get(m[1]);
  if (!s || Date.now() - Date.parse(s.created) > 7 * 86400000) return bad(res, "سجّل دخول المدير من جديد", 401);
  req.adminToken = m[1];
  next();
}

/* ---------- user API ---------- */
function session(uid) {
  const token = crypto.randomBytes(32).toString("hex");
  db.prepare("INSERT INTO sessions VALUES(?,?,?)").run(token, uid, now());
  return token;
}
app.post("/api/register", limit(15), (req, res) => {
  const u = String(req.body.username || "").trim(), p = String(req.body.password || "");
  if (!/^[\p{L}\p{N}_.-]{3,20}$/u.test(u)) return bad(res, "الاسم 3 إلى 20 حرفاً بدون مسافات");
  if (p.length < 6) return bad(res, "كلمة المرور 6 أحرف على الأقل");
  if (RESERVED.has(u.toLowerCase()) || db.prepare("SELECT 1 FROM users WHERE username=?").get(u)) return bad(res, "الاسم مستخدم");
  const salt = crypto.randomBytes(16).toString("hex");
  const r = db.prepare("INSERT INTO users(username,pw,salt,acct,bal,created) VALUES(?,?,?,?,0,?)")
    .run(u, hashPw(p, salt), salt, newAcct(), now());
  res.json({ token: session(r.lastInsertRowid) });
});
app.post("/api/login", limit(30), (req, res) => {
  const u = db.prepare("SELECT * FROM users WHERE username=?").get(String(req.body.username || "").trim());
  if (!u || !same(u.pw, hashPw(String(req.body.password || ""), u.salt))) return bad(res, "بيانات الدخول غير صحيحة", 401);
  res.json({ token: session(u.id) });
});
app.post("/api/logout", auth, (req, res) => {
  db.prepare("DELETE FROM sessions WHERE token=?").run(req.token);
  res.json({ ok: true });
});

const TXQ = `SELECT tx.id,uf.username f,ut.username t,tx.a,tx.n,tx.type,tx.d FROM tx
 LEFT JOIN users uf ON uf.id=tx.f LEFT JOIN users ut ON ut.id=tx.t`;
const fixTx = (r) => ({ ...r, a: money(r.a) });

app.get("/api/me", auth, (req, res) => {
  const u = req.user;
  const history = db.prepare(`${TXQ} WHERE tx.f=? OR tx.t=? ORDER BY tx.id DESC LIMIT 100`).all(u.id, u.id).map(fixTx);
  const contacts = db.prepare("SELECT users.username FROM contacts JOIN users ON users.id=contacts.cid WHERE contacts.uid=?")
    .all(u.id).map(r => r.username);
  const st = db.prepare(`SELECT
    COALESCE(SUM(CASE WHEN f=? THEN a END),0) sent, COALESCE(SUM(CASE WHEN t=? THEN a END),0) rec, COUNT(*) n
    FROM tx WHERE type='tr' AND (f=? OR t=?)`).get(u.id, u.id, u.id, u.id);
  res.json({ username: u.username, acct: u.acct, bal: money(u.bal), contacts, history,
    stats: { sent: money(st.sent), received: money(st.rec), count: st.n } });
});

app.get("/api/lookup", auth, (req, res) => {
  const t = findUser(req.query.q);
  if (!t) return bad(res, "المستخدم غير موجود", 404);
  res.json({ username: t.username });
});

const transfer = db.transaction((f, t, a, n) => {
  const bal = db.prepare("SELECT bal FROM users WHERE id=?").get(f).bal;
  if (a > bal) throw new Error("الرصيد غير كافٍ");
  db.prepare("UPDATE users SET bal=bal-? WHERE id=?").run(a, f);
  db.prepare("UPDATE users SET bal=bal+? WHERE id=?").run(a, t);
  db.prepare("INSERT INTO tx(f,t,a,n,type,d) VALUES(?,?,?,?,'tr',?)").run(f, t, a, n, now());
});

app.post("/api/transfer", auth, limit(120), (req, res) => {
  const to = findUser(req.body.to), a = cents(req.body.amount);
  if (!to) return bad(res, "المستلم غير موجود");
  if (to.id === req.user.id) return bad(res, "لا يمكنك التحويل لنفسك");
  if (!validAmt(a)) return bad(res, "المبلغ غير صحيح");
  try { transfer(req.user.id, to.id, a, note(req.body.note)); res.json({ ok: true }); }
  catch (e) { bad(res, e.message); }
});

app.post("/api/contacts", auth, (req, res) => {
  const t = findUser(req.body.to);
  if (!t) return bad(res, "المستخدم غير موجود");
  if (req.body.on) db.prepare("INSERT OR IGNORE INTO contacts VALUES(?,?)").run(req.user.id, t.id);
  else db.prepare("DELETE FROM contacts WHERE uid=? AND cid=?").run(req.user.id, t.id);
  res.json({ ok: true });
});

/* requests: f = who asks, t = who pays */
const RQ = `SELECT req.id,uf.username "from",ut.username "to",req.a,req.n,req.st,req.d FROM req
 JOIN users uf ON uf.id=req.f JOIN users ut ON ut.id=req.t`;
app.get("/api/requests", auth, (req, res) => {
  const rows = db.prepare(`${RQ} WHERE req.f=? OR req.t=? ORDER BY req.id DESC LIMIT 50`).all(req.user.id, req.user.id);
  res.json({ requests: rows.map(fixTx) });
});
app.post("/api/requests", auth, limit(60), (req, res) => {
  const to = findUser(req.body.to), a = cents(req.body.amount);
  if (!to) return bad(res, "المستخدم غير موجود");
  if (to.id === req.user.id) return bad(res, "لا يمكنك الطلب من نفسك");
  if (!validAmt(a)) return bad(res, "المبلغ غير صحيح");
  db.prepare("INSERT INTO req(f,t,a,n,st,d) VALUES(?,?,?,?, 'open',?)").run(req.user.id, to.id, a, note(req.body.note), now());
  res.json({ ok: true });
});
const payReq = db.transaction((r) => {
  transfer(r.t, r.f, r.a, r.n);
  db.prepare("UPDATE req SET st='paid' WHERE id=?").run(r.id);
});
app.post("/api/requests/:id/:act", auth, (req, res) => {
  const r = db.prepare("SELECT * FROM req WHERE id=? AND st='open'").get(req.params.id);
  const act = req.params.act;
  if (!r) return bad(res, "الطلب غير متاح", 404);
  if (act === "cancel" && r.f === req.user.id) db.prepare("UPDATE req SET st='cancelled' WHERE id=?").run(r.id);
  else if (act === "decline" && r.t === req.user.id) db.prepare("UPDATE req SET st='declined' WHERE id=?").run(r.id);
  else if (act === "pay" && r.t === req.user.id) {
    try { payReq(r); } catch (e) { return bad(res, e.message); }
  } else return bad(res, "غير مسموح", 403);
  res.json({ ok: true });
});

app.post("/api/password", auth, limit(20), (req, res) => {
  const u = req.user;
  if (!same(u.pw, hashPw(String(req.body.old || ""), u.salt))) return bad(res, "كلمة المرور الحالية خاطئة");
  if (String(req.body.new || "").length < 6) return bad(res, "الجديدة 6 أحرف على الأقل");
  const salt = crypto.randomBytes(16).toString("hex");
  db.prepare("UPDATE users SET pw=?,salt=? WHERE id=?").run(hashPw(String(req.body.new), salt), salt, u.id);
  db.prepare("DELETE FROM sessions WHERE uid=? AND token<>?").run(u.id, req.token);
  res.json({ ok: true });
});
app.post("/api/account/delete", auth, limit(10), (req, res) => {
  const u = req.user;
  if (!same(u.pw, hashPw(String(req.body.password || ""), u.salt))) return bad(res, "كلمة المرور خاطئة");
  if (u.bal > 0) return bad(res, "لا يمكن حذف حساب فيه رصيد، حوّل رصيدك أولاً");
  db.prepare("DELETE FROM sessions WHERE uid=?").run(u.id);
  db.prepare("DELETE FROM contacts WHERE uid=? OR cid=?").run(u.id, u.id);
  db.prepare("UPDATE req SET st='cancelled' WHERE st='open' AND (f=? OR t=?)").run(u.id, u.id);
  db.prepare("DELETE FROM users WHERE id=?").run(u.id);
  res.json({ ok: true });
});

/* ---------- admin API ---------- */
app.post("/admin/login", limit(10), (req, res) => {
  const okU = same(String(req.body.username || "").trim().toLowerCase(), ADMIN_USER.toLowerCase());
  const okP = same(String(req.body.password || ""), ADMIN_PASS);
  if (!(okU && okP)) return bad(res, "بيانات المدير غير صحيحة", 401);
  const token = crypto.randomBytes(32).toString("hex");
  db.prepare("INSERT INTO admin_sessions VALUES(?,?)").run(token, now());
  res.json({ token });
});
app.post("/admin/logout", adminAuth, (req, res) => {
  db.prepare("DELETE FROM admin_sessions WHERE token=?").run(req.adminToken);
  res.json({ ok: true });
});
app.get("/admin/users", limit(300), adminAuth, (req, res) => {
  const users = db.prepare("SELECT username,acct,bal,created FROM users ORDER BY id DESC LIMIT 500").all()
    .map(u => ({ ...u, bal: money(u.bal) }));
  const t = db.prepare("SELECT COUNT(*) n, COALESCE(SUM(bal),0) s FROM users").get();
  res.json({ users, total: { count: t.n, sum: money(t.s) } });
});
app.get("/admin/tx", limit(300), adminAuth, (req, res) => {
  res.json({ tx: db.prepare(`${TXQ} ORDER BY tx.id DESC LIMIT 100`).all().map(fixTx) });
});
const adminMove = db.transaction((kind, uid, a, n) => {
  if (kind === "cr") {
    db.prepare("UPDATE users SET bal=bal+? WHERE id=?").run(a, uid);
    db.prepare("INSERT INTO tx(f,t,a,n,type,d) VALUES(NULL,?,?,?,'cr',?)").run(uid, a, n, now());
  } else {
    if (db.prepare("SELECT bal FROM users WHERE id=?").get(uid).bal < a) throw new Error("رصيد المستخدم أقل من المبلغ");
    db.prepare("UPDATE users SET bal=bal-? WHERE id=?").run(a, uid);
    db.prepare("INSERT INTO tx(f,t,a,n,type,d) VALUES(?,NULL,?,?,'db',?)").run(uid, a, n, now());
  }
});
for (const [path, kind] of [["credit", "cr"], ["debit", "db"]]) {
  app.post("/admin/" + path, limit(300), adminAuth, (req, res) => {
    const u = findUser(req.body.to), a = cents(req.body.amount);
    if (!u) return bad(res, "المستخدم غير موجود");
    if (!validAmt(a)) return bad(res, "المبلغ غير صحيح");
    try { adminMove(kind, u.id, a, note(req.body.note)); }
    catch (e) { return bad(res, e.message); }
    res.json({ ok: true, username: u.username, bal: money(db.prepare("SELECT bal FROM users WHERE id=?").get(u.id).bal) });
  });
}

app.listen(process.env.PORT || 3000, () => console.log("Raseed server on port " + (process.env.PORT || 3000)));
