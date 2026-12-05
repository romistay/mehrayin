
const express = require("express");
const session = require("express-session");
const PgSession = require("connect-pg-simple")(session);
const { Pool } = require("pg");
const bcrypt = require("bcryptjs");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const path = require("path");
const crypto = require("crypto");

const app = express();
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.DATABASE_URL && !process.env.DATABASE_URL.includes("localhost")
    ? { rejectUnauthorized: false } : false,
  max: 5,
  idleTimeoutMillis: 30000,
  connectionTimeoutMillis: 10000,
  keepAlive: true
});

const PORT = process.env.PORT || 10000;
app.set("trust proxy", 1);
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: "30kb" }));
app.use(express.urlencoded({ extended: false, limit: "30kb" }));
// اجازه ارتباط فرم کربلا از سایت GitHub Pages
app.use((req, res, next) => {
  const allowedOrigin = "https://romistay.github.io";
  const origin = req.headers.origin;

  if (origin === allowedOrigin) {
    res.setHeader("Access-Control-Allow-Origin", allowedOrigin);
    res.setHeader("Vary", "Origin");
    res.setHeader("Access-Control-Allow-Methods", "GET, POST, PATCH, OPTIONS");
    res.setHeader("Access-Control-Allow-Headers", "Content-Type");
  }

  if (req.method === "OPTIONS") {
    return res.sendStatus(204);
  }

  next();
});
app.use(session({
  store: new PgSession({
    pool,
    createTableIfMissing: true,
    tableName: "user_sessions"
  }),
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    secure: process.env.NODE_ENV === "production",
    sameSite: "strict",
    maxAge: 8 * 60 * 60 * 1000
  }
}));

const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 8,
  standardHeaders: true,
  legacyHeaders: false
});

const statuses = ["جدید", "در حال بررسی", "تأییدشده", "انجام‌شده", "لغوشده"];

const requireAdmin = (req, res, next) =>
  req.session.admin ? next() : res.status(401).json({
    error: "نیاز به ورود مدیر دارید."
  });

function createTrackingCode() {
  return "MH-" + Date.now().toString(36).toUpperCase() +
    "-" + crypto.randomBytes(3).toString("hex").toUpperCase();
}

app.get("/api/health", (req, res) =>
  res.json({ status: "ok", service: "mehrayin" })
);

// ثبت درخواست مشتری
app.post("/api/requests", async (req, res) => {
  try {
    const { name, phone, eventDate, address, services, details } = req.body || {};

    if (!name || !phone || !address ||
        !Array.isArray(services) || !services.length) {
      return res.status(400).json({
        error: "نام، تلفن، نشانی و حداقل یک خدمت الزامی است."
      });
    }

    if (
      String(name).length > 100 ||
      String(phone).length > 30 ||
      String(address).length > 500
    ) {
      return res.status(400).json({
        error: "طول یکی از فیلدها بیش از حد مجاز است."
      });
    }

    const trackingCode = createTrackingCode();

    const result = await pool.query(
      `INSERT INTO requests
       (name, phone, event_date, address, services, details, tracking_code)
       VALUES ($1,$2,$3,$4,$5,$6,$7)
       RETURNING id, tracking_code`,
      [
        String(name).trim(),
        String(phone).trim(),
        eventDate || null,
        String(address).trim(),
        services.slice(0, 12).map(x => String(x).slice(0, 80)),
        String(details || "").slice(0, 2000),
        trackingCode
      ]
    );

    res.status(201).json({
      ok: true,
      id: result.rows[0].id,
      tracking_code: result.rows[0].tracking_code,
      message: "درخواست شما ثبت شد. همکاران مهرآئین با شما تماس می‌گیرند."
    });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: "ثبت درخواست انجام نشد." });
  }
});

// ورود مدیر
app.post("/api/admin/login", loginLimiter, async (req, res) => {
  try {
    const { username, password } = req.body || {};

    if (
      !process.env.ADMIN_USERNAME ||
      !process.env.ADMIN_PASSWORD_HASH ||
      !process.env.SESSION_SECRET
    ) {
      return res.status(503).json({
        error: "تنظیمات مدیر روی سرور کامل نشده است."
      });
    }

    const validUser = String(username || "") === process.env.ADMIN_USERNAME;
    const validPass = await bcrypt.compare(
      String(password || ""),
      process.env.ADMIN_PASSWORD_HASH
    );

    if (!validUser || !validPass) {
      return res.status(401).json({
        error: "نام کاربری یا رمز عبور اشتباه است."
      });
    }

    req.session.admin = process.env.ADMIN_USERNAME;
    res.json({ ok: true });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: "ورود انجام نشد." });
  }
});

app.post("/api/admin/logout", requireAdmin, (req, res) => {
  req.session.destroy(() => res.json({ ok: true }));
});

app.get("/api/admin/me", (req, res) =>
  res.json({ authenticated: !!req.session.admin })
);

// دریافت درخواست‌ها با جست‌وجو و فیلتر
app.get("/api/admin/requests", requireAdmin, async (req, res) => {
  try {
    const search = String(req.query.search || "").trim().slice(0, 100);
    const status = String(req.query.status || "").trim();

    const values = [];
    const conditions = [];

    if (search) {
      values.push(`%${search}%`);
      const n = values.length;
      conditions.push(
        `(name ILIKE $${n} OR phone ILIKE $${n} OR tracking_code ILIKE $${n})`
      );
    }

    if (status && statuses.includes(status)) {
      values.push(status);
      conditions.push(`status = $${values.length}`);
    }

    const where = conditions.length
      ? "WHERE " + conditions.join(" AND ")
      : "";


const result = await pool.query(
  `SELECT
     id, name, phone, event_date, address,
     services, details, status, internal_note,
     tracking_code, created_at, updated_at
   FROM requests
   ${where}
   ORDER BY created_at DESC
   LIMIT 500`,
  values
);


    res.json(result.rows);
  } catch (e) {
    console.error(e);
    res.status(500).json({
      error: "دریافت درخواست‌ها انجام نشد."
    });
  }
});

// تغییر وضعیت و یادداشت داخلی
app.patch("/api/admin/requests/:id", requireAdmin, async (req, res) => {
  const { status, internal_note } = req.body || {};

  if (!statuses.includes(status)) {
    return res.status(400).json({ error: "وضعیت نامعتبر است." });
  }

  try {
    const result = await pool.query(
      `UPDATE requests
       SET status=$1, internal_note=$2, updated_at=NOW()
       WHERE id=$3
       RETURNING id, tracking_code, status`,
      [
        status,
        String(internal_note || "").slice(0, 2000),
        req.params.id
      ]
    );

    if (!result.rowCount) {
      return res.status(404).json({ error: "درخواست پیدا نشد." });
    }

    res.json({ ok: true, request: result.rows[0] });
  } catch (e) {
    console.error(e);
    res.status(500).json({
      error: "ذخیره تغییرات انجام نشد."
    });
  }
});


// ===== ثبت‌نام سفر زیارتی کربلا =====
const karbalaTableReady = pool.query(`
  CREATE TABLE IF NOT EXISTS karbala_registrations (
    id BIGSERIAL PRIMARY KEY,
    full_name VARCHAR(100) NOT NULL,
    phone VARCHAR(30) NOT NULL,
    people INTEGER NOT NULL DEFAULT 1,
    travel_type VARCHAR(40) NOT NULL,
    trip_date DATE,
    notes TEXT DEFAULT '',
    tracking_code VARCHAR(60) UNIQUE NOT NULL,
    status VARCHAR(30) NOT NULL DEFAULT 'جدید',
    payment_status VARCHAR(30) NOT NULL DEFAULT 'پرداخت نشده',
    internal_note TEXT DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  )
`);

// ثبت‌نام عمومی زائر

app.post("/api/karbala/registrations", async (req, res) => {
  try {
    await karbalaTableReady;

    // افزودن ستون زمان موردنظر، در صورت نبودن
    await pool.query(`
      ALTER TABLE karbala_registrations
      ADD COLUMN IF NOT EXISTS desired_time TEXT
    `);

    const {
      fullName, phone, people, travelType, desiredTime, notes
    } = req.body || {};

    const count = Number(people);

    const allowedTypes = [
      "ثبت‌نام سفر اعلام‌شده",
      "پیش‌ثبت‌نام سفر آینده"
    ];

    const allowedTimes = [
      "اولین سفر ممکن",
      "تا یک ماه آینده",
      "یک تا سه ماه آینده",
      "زمان خاصی مدنظرم نیست",
      "سایر موارد"
    ];

    if (
      !fullName ||
      !phone ||
      !allowedTypes.includes(travelType) ||
      !allowedTimes.includes(desiredTime) ||
      !Number.isInteger(count) ||
      count < 1 ||
      count > 10
    ) {
      return res.status(400).json({
        error: "لطفاً اطلاعات ضروری را صحیح وارد کنید."
      });
    }

    if (
      String(fullName).trim().length > 100 ||
      String(phone).trim().length > 30 ||
      String(notes || "").length > 2000
    ) {
      return res.status(400).json({
        error: "طول یکی از فیلدها بیش از حد مجاز است."
      });
    }

    const trackingCode =
      "KRB-" + Date.now().toString(36).toUpperCase() +
      "-" + crypto.randomBytes(3).toString("hex").toUpperCase();

    const result = await pool.query(
      `INSERT INTO karbala_registrations
       (full_name, phone, people, travel_type, desired_time, trip_date, notes, tracking_code)
       VALUES ($1,$2,$3,$4,$5,NULL,$6,$7)
       RETURNING tracking_code`,
      [
        String(fullName).trim(),
        String(phone).trim(),
        count,
        travelType,
        desiredTime,
        String(notes || "").trim(),
        trackingCode
      ]
    );

    res.status(201).json({
      ok: true,
      tracking_code: result.rows[0].tracking_code
    });
  } catch (e) {
    console.error(e);
    res.status(500).json({
      error: "ثبت‌نام انجام نشد. لطفاً دوباره تلاش کنید."
    });
  }
});
// پیگیری عمومی ثبت‌نام کربلا با کد رهگیری
const karbalaTrackLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 10,
  standardHeaders: true,
  legacyHeaders: false
});

app.get("/api/karbala/track/:trackingCode", karbalaTrackLimiter, async (req, res) => {
  try {
    await karbalaTableReady;

    const trackingCode = String(req.params.trackingCode || "")
      .trim()
      .toUpperCase();

    if (!/^KRB-[A-Z0-9]+-[A-F0-9]{6}$/.test(trackingCode)) {
      return res.status(404).json({
        error: "درخواستی با این کد پیگیری پیدا نشد."
      });
    }

    const result = await pool.query(
      `SELECT tracking_code, status, travel_type,
              desired_time, people, created_at
       FROM karbala_registrations
       WHERE tracking_code = $1
       LIMIT 1`,
      [trackingCode]
    );

    if (!result.rowCount) {
      return res.status(404).json({
        error: "درخواستی با این کد پیگیری پیدا نشد."
      });
    }

    res.json({
      ok: true,
      registration: result.rows[0]
    });
  } catch (e) {
    console.error(e);
    res.status(500).json({
      error: "پیگیری درخواست فعلاً امکان‌پذیر نیست."
    });
  }
});
// مشاهده ثبت‌نام‌های کربلا توسط مدیر
app.get("/api/admin/karbala/registrations", requireAdmin, async (req, res) => {
  try {
    await karbalaTableReady;
    const result = await pool.query(
      `SELECT * FROM karbala_registrations
       ORDER BY created_at DESC LIMIT 500`
    );
    res.json(result.rows);
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: "دریافت ثبت‌نام‌ها انجام نشد." });
  }
});

// تغییر وضعیت و وضعیت پرداخت توسط مدیر
app.patch("/api/admin/karbala/registrations/:id", requireAdmin, async (req, res) => {
  try {
    await karbalaTableReady;
    const { status, payment_status, internal_note } = req.body || {};
const allowedStatus = ["جدید", "در حال بررسی", "تأییدشده", "انجام‌شده", "لغوشده"];
    const allowedPayment = ["پرداخت نشده", "بیعانه پرداخت شده", "تسویه شده"];

    if (!allowedStatus.includes(status) || !allowedPayment.includes(payment_status)) {
      return res.status(400).json({ error: "وضعیت واردشده معتبر نیست." });
    }

    const result = await pool.query(
      `UPDATE karbala_registrations
       SET status=$1, payment_status=$2, internal_note=$3
       WHERE id=$4 RETURNING id`,
      [
        status,
        payment_status,
        String(internal_note || "").slice(0, 2000),
        req.params.id
      ]
    );

    if (!result.rowCount) {
      return res.status(404).json({ error: "ثبت‌نام پیدا نشد." });
    }

    res.json({ ok: true });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: "ذخیره تغییرات انجام نشد." });
  }
});
// ===== پایان بخش کربلا =====

app.use(express.static(path.join(__dirname, "public"), {
  maxAge: "1d",
  etag: true,
  lastModified: true
}));
app.get("*", (req, res) =>
  res.sendFile(path.join(__dirname, "public", "index.html"))
);

(async () => {
  if (!process.env.DATABASE_URL || !process.env.SESSION_SECRET) {
    console.error("Missing DATABASE_URL or SESSION_SECRET.");
    process.exit(1);
  }

  await pool.query(`
    CREATE TABLE IF NOT EXISTS requests (
      id BIGSERIAL PRIMARY KEY,
      name VARCHAR(100) NOT NULL,
      phone VARCHAR(30) NOT NULL,
      event_date DATE,
      address VARCHAR(500) NOT NULL,
      services TEXT[] NOT NULL,
      details TEXT DEFAULT '',
      status VARCHAR(30) NOT NULL DEFAULT 'جدید',
      internal_note TEXT DEFAULT '',
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )
  `);

  // افزودن ستون کد پیگیری به جدول موجود
  await pool.query(`
    ALTER TABLE requests
    ADD COLUMN IF NOT EXISTS tracking_code VARCHAR(50)
  `);

  // اختصاص کد پیگیری به درخواست‌های قدیمی
  await pool.query(`
    UPDATE requests
    SET tracking_code =
      'MH-OLD-' || TO_CHAR(created_at, 'YYYYMMDD') || '-' ||
      LPAD(id::TEXT, 6, '0')
    WHERE tracking_code IS NULL
  `);

  await pool.query(`
    ALTER TABLE requests
    ALTER COLUMN tracking_code SET NOT NULL
  `);

    await pool.query(`
    CREATE UNIQUE INDEX IF NOT EXISTS
    requests_tracking_code_unique
    ON requests (tracking_code)
  `);

  await karbalaTableReady;

  app.listen(PORT, () =>
    console.log(`Mehrayin listening on ${PORT}`)
  );
})().catch(e => {
  console.error(e);
  process.exit(1);
});
