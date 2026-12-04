const express = require("express");
const session = require("express-session");
const PgSession = require("connect-pg-simple")(session);
const { Pool } = require("pg");
const bcrypt = require("bcryptjs");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const path = require("path");

const app = express();
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.DATABASE_URL && !process.env.DATABASE_URL.includes("localhost")
    ? { rejectUnauthorized: false } : false
});
const PORT = process.env.PORT || 10000;
app.set("trust proxy", 1);
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: "30kb" }));
app.use(express.urlencoded({ extended: false, limit: "30kb" }));

app.use(session({
  store: new PgSession({ pool, createTableIfMissing: true, tableName: "user_sessions" }),
  secret: process.env.SESSION_SECRET,
  resave: false, saveUninitialized: false,
  cookie: { httpOnly: true, secure: process.env.NODE_ENV === "production",
    sameSite: "strict", maxAge: 8 * 60 * 60 * 1000 }
}));
const loginLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 8, standardHeaders: true, legacyHeaders: false });
const statuses = ["جدید", "در حال بررسی", "تأییدشده", "انجام‌شده", "لغوشده"];
const requireAdmin = (req, res, next) => req.session.admin ? next() : res.status(401).json({ error: "نیاز به ورود مدیر دارید." });

app.get("/api/health", (req, res) => res.json({ status: "ok", service: "mehrayin" }));

app.post("/api/requests", async (req, res) => {
  try {
    const { name, phone, eventDate, address, services, details } = req.body || {};
    if (!name || !phone || !address || !Array.isArray(services) || !services.length)
      return res.status(400).json({ error: "نام، تلفن، نشانی و حداقل یک خدمت الزامی است." });
    if (String(name).length > 100 || String(phone).length > 30 || String(address).length > 500)
      return res.status(400).json({ error: "طول یکی از فیلدها بیش از حد مجاز است." });
    const result = await pool.query(
      `INSERT INTO requests (name, phone, event_date, address, services, details)
       VALUES ($1,$2,$3,$4,$5,$6) RETURNING id`,
      [String(name).trim(), String(phone).trim(), eventDate || null, String(address).trim(),
       services.slice(0, 12).map(x => String(x).slice(0,80)), String(details || "").slice(0,2000)]
    );
    res.status(201).json({ ok: true, id: result.rows[0].id,
      message: "درخواست شما ثبت شد. همکاران مهرآئین با شما تماس می‌گیرند." });
  } catch (e) { console.error(e); res.status(500).json({ error: "ثبت درخواست انجام نشد." }); }
});

app.post("/api/admin/login", loginLimiter, async (req, res) => {
  try {
    const { username, password } = req.body || {};
    if (!process.env.ADMIN_USERNAME || !process.env.ADMIN_PASSWORD_HASH || !process.env.SESSION_SECRET)
      return res.status(503).json({ error: "تنظیمات مدیر روی سرور کامل نشده است." });
    const validUser = String(username || "") === process.env.ADMIN_USERNAME;
    const validPass = await bcrypt.compare(String(password || ""), process.env.ADMIN_PASSWORD_HASH);
    if (!validUser || !validPass) return res.status(401).json({ error: "نام کاربری یا رمز عبور اشتباه است." });
    req.session.admin = process.env.ADMIN_USERNAME;
    res.json({ ok: true });
  } catch (e) { console.error(e); res.status(500).json({ error: "ورود انجام نشد." }); }
});
app.post("/api/admin/logout", requireAdmin, (req, res) => req.session.destroy(() => res.json({ ok: true })));
app.get("/api/admin/me", (req, res) => res.json({ authenticated: !!req.session.admin }));
app.get("/api/admin/requests", requireAdmin, async (req, res) => {
  try {
    const r = await pool.query("SELECT * FROM requests ORDER BY created_at DESC LIMIT 500");
    res.json(r.rows);
  } catch (e) { console.error(e); res.status(500).json({ error: "دریافت سفارش‌ها انجام نشد." }); }
});
app.patch("/api/admin/requests/:id", requireAdmin, async (req, res) => {
  const { status, internal_note } = req.body || {};
  if (!statuses.includes(status)) return res.status(400).json({ error: "وضعیت نامعتبر است." });
  try {
    const r = await pool.query(
      "UPDATE requests SET status=$1, internal_note=$2, updated_at=NOW() WHERE id=$3 RETURNING id",
      [status, String(internal_note || "").slice(0,2000), req.params.id]
    );
    if (!r.rowCount) return res.status(404).json({ error: "درخواست پیدا نشد." });
    res.json({ ok: true });
  } catch (e) { console.error(e); res.status(500).json({ error: "ذخیره تغییرات انجام نشد." }); }
});

app.use(express.static(path.join(__dirname, "public")));
app.get("*", (req, res) => res.sendFile(path.join(__dirname, "public", "index.html")));

(async () => {
  if (!process.env.DATABASE_URL || !process.env.SESSION_SECRET) {
    console.error("Missing DATABASE_URL or SESSION_SECRET."); process.exit(1);
  }
  await pool.query(`CREATE TABLE IF NOT EXISTS requests (
    id BIGSERIAL PRIMARY KEY, name VARCHAR(100) NOT NULL, phone VARCHAR(30) NOT NULL,
    event_date DATE, address VARCHAR(500) NOT NULL, services TEXT[] NOT NULL,
    details TEXT DEFAULT '', status VARCHAR(30) NOT NULL DEFAULT 'جدید',
    internal_note TEXT DEFAULT '', created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  )`);
  app.listen(PORT, () => console.log(`Mehrayin listening on ${PORT}`));
})().catch(e => { console.error(e); process.exit(1); });
