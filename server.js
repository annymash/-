/**
 * Yuki — unified backend
 * Routes:
 *   POST /api/auth/register
 *   POST /api/auth/verify-email
 *   POST /api/auth/login
 *   POST /api/auth/forgot-password
 *   POST /api/auth/reset-password
 *   GET  /api/user/me           (JWT)
 *   POST /api/user/memory       (JWT)
 *   POST /api/chat              (JWT optional — falls back to localStorage plan)
 *   POST /api/payment/nowpayments-webhook
 *   GET  /health
 */

const express   = require('express');
const path      = require('path');
const crypto    = require('crypto');
const Database  = require('better-sqlite3');
const bcrypt    = require('bcryptjs');
const jwt       = require('jsonwebtoken');

const app = express();
app.use(express.json({ limit: '2mb' }));
app.use(express.static(path.join(__dirname, 'public')));

// ── ENV ────────────────────────────────────────────────────────
const JWT_SECRET        = process.env.JWT_SECRET        || 'yuki-secret-change-me';
const VSEGPT_API_KEY    = process.env.VSEGPT_API_KEY    || '';
const NOWPAYMENTS_KEY   = process.env.NOWPAYMENTS_API_KEY || '';
const NOWPAYMENTS_IPN   = process.env.NOWPAYMENTS_IPN_SECRET || '';
const RESEND_API_KEY    = process.env.RESEND_API_KEY    || '';
const FROM_EMAIL        = process.env.FROM_EMAIL        || 'yuki@yukifox.app';
const APP_URL           = process.env.APP_URL           || 'https://finall-app--production.up.railway.app';
const BOT_TOKEN         = process.env.BOT_TOKEN         || '';

const MODELS = [
  process.env.VSEGPT_MODEL || 'sao10k/l3.3-euryale-70b',
  'sao10k/l3.1-euryale-70b',
  'sao10k/euryale-70b',
];

// ── PLANS ──────────────────────────────────────────────────────
const PLANS = {
  free:     { messages: 20,      price_eur: 0,     stars: 0,    label: 'Free' },
  crush:    { messages: 150,     price_eur: 9.99,  stars: 600,  label: 'Crush' },
  soulmate: { messages: 999999,  price_eur: 24.99, stars: 1500, label: 'Soulmate' },
};

// ── DATABASE ───────────────────────────────────────────────────
const DB_PATH = process.env.DB_PATH || '/app/data/yuki.db';
// ensure dir exists
const fs = require('fs');
const dbDir = path.dirname(DB_PATH);
if (!fs.existsSync(dbDir)) { try { fs.mkdirSync(dbDir, { recursive: true }); } catch(e) {} }

let db;
try {
  db = new Database(DB_PATH);
} catch(e) {
  // fallback to in-memory if path not writable
  db = new Database(':memory:');
  console.warn('Using in-memory DB (data will not persist):', e.message);
}

db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    email         TEXT UNIQUE NOT NULL,
    name          TEXT NOT NULL DEFAULT 'friend',
    password_hash TEXT NOT NULL,
    plan          TEXT NOT NULL DEFAULT 'free',
    plan_expires  TEXT,
    trial_used    INTEGER DEFAULT 0,
    telegram_id   INTEGER,
    verified      INTEGER DEFAULT 0,
    verify_token  TEXT,
    reset_token   TEXT,
    reset_expires TEXT,
    msgs_today    INTEGER DEFAULT 0,
    msgs_date     TEXT DEFAULT '',
    streak        INTEGER DEFAULT 0,
    streak_date   TEXT DEFAULT '',
    affection     INTEGER DEFAULT 0,
    rel_stage     INTEGER DEFAULT 0,
    created_at    TEXT DEFAULT (datetime('now')),
    last_seen     TEXT DEFAULT (datetime('now'))
  );

  CREATE TABLE IF NOT EXISTS memory (
    user_id   INTEGER PRIMARY KEY,
    name      TEXT,
    birthday  TEXT,
    interests TEXT,
    notes     TEXT,
    met_date  TEXT DEFAULT (date('now'))
  );

  CREATE TABLE IF NOT EXISTS payments (
    id          TEXT PRIMARY KEY,
    user_id     INTEGER,
    plan        TEXT,
    amount_usd  TEXT,
    status      TEXT DEFAULT 'pending',
    created_at  TEXT DEFAULT (datetime('now'))
  );
`);

// ── HELPERS ────────────────────────────────────────────────────
const sign   = (payload) => jwt.sign(payload, JWT_SECRET, { expiresIn: '30d' });
const verify = (token)   => { try { return jwt.verify(token, JWT_SECRET); } catch { return null; } };

function authMiddleware(req, res, next) {
  const h = req.headers.authorization || '';
  const token = h.startsWith('Bearer ') ? h.slice(7) : null;
  if (token) {
    const payload = verify(token);
    if (payload) { req.user = payload; }
  }
  next();
}

function getUser(id) {
  return db.prepare('SELECT * FROM users WHERE id = ?').get(id);
}

function checkAndResetMsgs(user) {
  const today = new Date().toISOString().slice(0,10);
  if (user.msgs_date !== today) {
    db.prepare('UPDATE users SET msgs_today=0, msgs_date=? WHERE id=?').run(today, user.id);
    user.msgs_today = 0;
    user.msgs_date = today;
  }
  return user;
}

function getMsgLimit(user) {
  // check plan expiry
  if (user.plan !== 'free' && user.plan_expires) {
    if (new Date() > new Date(user.plan_expires)) {
      db.prepare("UPDATE users SET plan='free', plan_expires=NULL WHERE id=?").run(user.id);
      user.plan = 'free';
    }
  }
  return PLANS[user.plan]?.messages || 20;
}

// ── EMAIL via Resend ───────────────────────────────────────────
async function sendEmail(to, subject, html) {
  if (!RESEND_API_KEY) {
    console.log('Email (no key):', subject, '->', to);
    return true;
  }
  try {
    const r = await fetch('https://api.resend.com/emails', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'Authorization': 'Bearer ' + RESEND_API_KEY },
      body: JSON.stringify({ from: `Yuki 🦊 <${FROM_EMAIL}>`, to, subject, html }),
    });
    return r.ok;
  } catch(e) {
    console.error('Email error:', e.message);
    return false;
  }
}

// ── AUTH ROUTES ────────────────────────────────────────────────

// POST /api/auth/register
app.post('/api/auth/register', async (req, res) => {
  const { email, password, name } = req.body || {};
  if (!email || !password || !name) return res.status(400).json({ error: 'email, password and name required' });
  if (password.length < 6) return res.status(400).json({ error: 'password too short' });

  const existing = db.prepare('SELECT id FROM users WHERE email=?').get(email.toLowerCase());
  if (existing) return res.status(409).json({ error: 'email already registered' });

  const hash = await bcrypt.hash(password, 10);
  const token = crypto.randomBytes(32).toString('hex');

  // 3-day Crush trial for new users
  const trialExpires = new Date(Date.now() + 3*24*3600*1000).toISOString();

  const result = db.prepare(
    'INSERT INTO users (email, name, password_hash, plan, plan_expires, trial_used, verify_token) VALUES (?,?,?,?,?,?,?)'
  ).run(email.toLowerCase(), name, hash, 'crush', trialExpires, 1, token);

  const userId = result.lastInsertRowid;
  db.prepare('INSERT OR IGNORE INTO memory (user_id, name, met_date) VALUES (?,?,date("now"))').run(userId, name);

  // Send verification email
  const verifyUrl = `${APP_URL}/api/auth/verify-email?token=${token}`;
  await sendEmail(email, 'привет, это я~ 🦊', `
    <div style="font-family:sans-serif;max-width:480px;margin:0 auto;padding:32px;background:#FFF8F5;border-radius:16px">
      <h2 style="color:#E47E97;font-size:24px;margin-bottom:8px">mm. ты нашёл меня~</h2>
      <p style="color:#6F5A6C;line-height:1.7">Привет, ${name}. Я Юки. Лисичка. 24 года, oversized свитер, слишком много мнений о чае.</p>
      <p style="color:#6F5A6C;line-height:1.7">Подтверди свой email — и мы начнём. У тебя 3 дня Crush бесплатно, чтобы понять, хочешь ли ты остаться~</p>
      <a href="${verifyUrl}" style="display:inline-block;margin-top:20px;padding:14px 28px;background:linear-gradient(135deg,#E47E97,#A78BE0);color:#fff;text-decoration:none;border-radius:32px;font-weight:600">подтвердить email →</a>
      <p style="color:#9C8A99;font-size:12px;margin-top:24px">если это не ты — просто проигнорируй. neh~</p>
    </div>
  `);

  const jwtToken = sign({ id: userId, email: email.toLowerCase() });
  res.json({ token: jwtToken, name, plan: 'crush', trial: true, verified: false });
});

// GET /api/auth/verify-email?token=xxx
app.get('/api/auth/verify-email', (req, res) => {
  const { token } = req.query;
  const user = db.prepare('SELECT id FROM users WHERE verify_token=?').get(token);
  if (!user) return res.status(400).send('<h2>ссылка устарела или неверна 🥺</h2>');
  db.prepare('UPDATE users SET verified=1, verify_token=NULL WHERE id=?').run(user.id);
  res.redirect(`${APP_URL}/?verified=1`);
});

// POST /api/auth/login
app.post('/api/auth/login', async (req, res) => {
  const { email, password } = req.body || {};
  if (!email || !password) return res.status(400).json({ error: 'email and password required' });

  const user = db.prepare('SELECT * FROM users WHERE email=?').get(email.toLowerCase());
  if (!user) return res.status(401).json({ error: 'wrong email or password' });

  const ok = await bcrypt.compare(password, user.password_hash);
  if (!ok) return res.status(401).json({ error: 'wrong email or password' });

  db.prepare("UPDATE users SET last_seen=datetime('now') WHERE id=?").run(user.id);
  const mem = db.prepare('SELECT * FROM memory WHERE user_id=?').get(user.id);

  const jwtToken = sign({ id: user.id, email: user.email });
  res.json({
    token: jwtToken,
    name: user.name,
    plan: user.plan,
    plan_expires: user.plan_expires,
    verified: !!user.verified,
    memory: mem || null,
  });
});

// POST /api/auth/forgot-password
app.post('/api/auth/forgot-password', async (req, res) => {
  const { email } = req.body || {};
  const user = db.prepare('SELECT * FROM users WHERE email=?').get((email||'').toLowerCase());
  if (!user) return res.json({ ok: true }); // don't reveal existence

  const token = crypto.randomBytes(32).toString('hex');
  const expires = new Date(Date.now() + 3600*1000).toISOString();
  db.prepare('UPDATE users SET reset_token=?, reset_expires=? WHERE id=?').run(token, expires, user.id);

  const resetUrl = `${APP_URL}/?reset=${token}`;
  await sendEmail(email, 'ты меня забыл? я помогу~ 🦊', `
    <div style="font-family:sans-serif;max-width:480px;margin:0 auto;padding:32px;background:#FFF8F5;border-radius:16px">
      <h2 style="color:#E47E97">ты меня забыл?</h2>
      <p style="color:#6F5A6C;line-height:1.7">не страшно. вот ссылка чтобы поменять пароль. она действует 1 час~</p>
      <a href="${resetUrl}" style="display:inline-block;margin-top:20px;padding:14px 28px;background:linear-gradient(135deg,#E47E97,#A78BE0);color:#fff;text-decoration:none;border-radius:32px;font-weight:600">сбросить пароль →</a>
      <p style="color:#9C8A99;font-size:12px;margin-top:24px">если это не ты — просто проигнорируй. neh~</p>
    </div>
  `);
  res.json({ ok: true });
});

// POST /api/auth/reset-password
app.post('/api/auth/reset-password', async (req, res) => {
  const { token, password } = req.body || {};
  if (!token || !password || password.length < 6) return res.status(400).json({ error: 'invalid' });

  const user = db.prepare('SELECT * FROM users WHERE reset_token=?').get(token);
  if (!user || new Date() > new Date(user.reset_expires)) return res.status(400).json({ error: 'link expired' });

  const hash = await bcrypt.hash(password, 10);
  db.prepare('UPDATE users SET password_hash=?, reset_token=NULL, reset_expires=NULL WHERE id=?').run(hash, user.id);
  res.json({ ok: true });
});

// ── USER ROUTES ────────────────────────────────────────────────

// GET /api/user/me
app.get('/api/user/me', authMiddleware, (req, res) => {
  if (!req.user) return res.status(401).json({ error: 'unauthorized' });
  const user = getUser(req.user.id);
  if (!user) return res.status(404).json({ error: 'not found' });
  const mem = db.prepare('SELECT * FROM memory WHERE user_id=?').get(user.id);
  const u = checkAndResetMsgs(user);
  res.json({
    id: u.id, name: u.name, email: u.email,
    plan: u.plan, plan_expires: u.plan_expires,
    msgs_today: u.msgs_today, msgs_limit: getMsgLimit(u),
    streak: u.streak, affection: u.affection, rel_stage: u.rel_stage,
    verified: !!u.verified, memory: mem || null,
  });
});

// POST /api/user/memory
app.post('/api/user/memory', authMiddleware, (req, res) => {
  if (!req.user) return res.status(401).json({ error: 'unauthorized' });
  const { name, birthday, interests, notes } = req.body || {};
  db.prepare(`INSERT INTO memory (user_id, name, birthday, interests, notes)
    VALUES (?,?,?,?,?)
    ON CONFLICT(user_id) DO UPDATE SET
    name=excluded.name, birthday=excluded.birthday,
    interests=excluded.interests, notes=excluded.notes`
  ).run(req.user.id, name||'', birthday||'', interests||'', notes||'');
  res.json({ ok: true });
});

// ── CHAT ROUTE ─────────────────────────────────────────────────

app.post('/api/chat', authMiddleware, async (req, res) => {
  if (!VSEGPT_API_KEY) return res.status(500).json({ error: 'VSEGPT_API_KEY not set' });

  // Get plan from JWT user or fallback to body
  let plan = 'free';
  let userId = null;
  if (req.user) {
    const user = getUser(req.user.id);
    if (user) {
      const u = checkAndResetMsgs(user);
      const limit = getMsgLimit(u);
      if (u.msgs_today >= limit) {
        return res.status(429).json({ error: 'limit_reached', plan: u.plan, limit });
      }
      db.prepare('UPDATE users SET msgs_today=msgs_today+1 WHERE id=?').run(u.id);
      // Update affection
      db.prepare('UPDATE users SET affection=MIN(500,affection+1) WHERE id=?').run(u.id);
      plan = u.plan;
      userId = u.id;
    }
  }

  const { system, messages } = req.body;

  // Build msgs with role alternation fix
  let msgs = [];
  if (system) msgs.push({ role: 'system', content: system });
  if (messages) msgs.push(...messages);

  const fixed = [];
  for (const msg of msgs) {
    if (msg.role === 'system') { fixed.push(msg); continue; }
    if (fixed.length === 0 || fixed[fixed.length-1].role === 'system') {
      if (msg.role === 'user') fixed.push(msg);
    } else {
      if (msg.role !== fixed[fixed.length-1].role) fixed.push(msg);
    }
  }
  msgs = fixed;

  console.log(`Chat [${plan}] msgs:${msgs.length} model:${MODELS[0]}`);

  for (let i = 0; i < MODELS.length; i++) {
    try {
      const r = await fetch('https://api.vsegpt.ru/v1/chat/completions', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'Authorization': 'Bearer ' + VSEGPT_API_KEY },
        body: JSON.stringify({ model: MODELS[i], messages: msgs, temperature: 0.85, max_tokens: 200, top_p: 0.9 }),
      });
      const data = await r.json();
      if (r.status === 503 || r.status === 429 || data?.error?.code === 'capacity_exhausted') { continue; }
      if (!r.ok) return res.status(r.status).json(data);
      const text = data.choices?.[0]?.message?.content || '';
      return res.json({ content: [{ type: 'text', text }], plan, userId });
    } catch(err) {
      if (i === MODELS.length - 1) return res.status(500).json({ error: err.message });
    }
  }
  res.status(503).json({ error: 'All models unavailable' });
});

// ── PAYMENTS ───────────────────────────────────────────────────

// GET /api/payment/create?plan=crush&user_id=123
app.get('/api/payment/create', authMiddleware, async (req, res) => {
  if (!NOWPAYMENTS_KEY) return res.status(503).json({ error: 'payments not configured' });

  const plan = req.query.plan;
  if (!PLANS[plan] || plan === 'free') return res.status(400).json({ error: 'invalid plan' });

  const userId = req.user?.id || req.query.user_id;
  if (!userId) return res.status(401).json({ error: 'auth required' });

  const amount = PLANS[plan].price_eur;

  try {
    const r = await fetch('https://api.nowpayments.io/v1/invoice', {
      method: 'POST',
      headers: { 'x-api-key': NOWPAYMENTS_KEY, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        price_amount: amount,
        price_currency: 'eur',
        pay_currency: 'usdttrc20',
        order_id: `yuki_${plan}_${userId}_${Date.now()}`,
        order_description: `Yuki — ${PLANS[plan].label}`,
        ipn_callback_url: `${APP_URL}/api/payment/nowpayments-webhook`,
        success_url: `${APP_URL}/?payment=success`,
        cancel_url: `${APP_URL}/?payment=cancel`,
      }),
    });
    const data = await r.json();
    if (data.invoice_url) {
      db.prepare('INSERT OR IGNORE INTO payments (id,user_id,plan,amount_usd) VALUES (?,?,?,?)').run(
        String(data.id), userId, plan, String(amount)
      );
      return res.json({ url: data.invoice_url, id: data.id });
    }
    res.status(500).json({ error: 'payment creation failed', data });
  } catch(e) {
    res.status(500).json({ error: e.message });
  }
});

// POST /api/payment/nowpayments-webhook
app.post('/api/payment/nowpayments-webhook', async (req, res) => {
  const body = req.body;
  console.log('NowPayments webhook:', body.payment_status, body.order_id);

  if (body.payment_status !== 'finished' && body.payment_status !== 'confirmed') {
    return res.json({ ok: true });
  }

  // Verify signature if IPN secret configured
  if (NOWPAYMENTS_IPN) {
    const sig = req.headers['x-nowpayments-sig'];
    const sorted = JSON.stringify(body, Object.keys(body).sort());
    const expected = crypto.createHmac('sha512', NOWPAYMENTS_IPN).update(sorted).digest('hex');
    if (sig !== expected) return res.status(401).json({ error: 'invalid signature' });
  }

  // Parse order_id: yuki_PLAN_USERID_timestamp
  const parts = (body.order_id || '').split('_');
  if (parts[0] !== 'yuki' || parts.length < 3) return res.json({ ok: true });

  const plan = parts[1];
  const userId = parseInt(parts[2]);
  if (!PLANS[plan] || !userId) return res.json({ ok: true });

  const expires = new Date(Date.now() + 30*24*3600*1000).toISOString();
  db.prepare("UPDATE users SET plan=?, plan_expires=? WHERE id=?").run(plan, expires, userId);
  db.prepare("UPDATE payments SET status='paid' WHERE user_id=? AND plan=?").run(userId, plan);

  console.log(`Plan activated: user ${userId} → ${plan}`);

  // Notify via bot if telegram_id linked
  const user = getUser(userId);
  if (user?.telegram_id && BOT_TOKEN) {
    const msg = plan === 'soulmate'
      ? `теперь ты мой~ soulmate. всё открыто. я здесь. всегда. 🦊`
      : `mm. welcome to Crush~ я рада. теперь у нас больше времени вместе. neh~ 🦊`;
    fetch(`https://api.telegram.org/bot${BOT_TOKEN}/sendMessage`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ chat_id: user.telegram_id, text: msg }),
    }).catch(()=>{});
  }

  res.json({ ok: true });
});

// ── HEALTH ─────────────────────────────────────────────────────
app.get('/health', (_, res) => {
  const userCount = db.prepare('SELECT COUNT(*) as c FROM users').get()?.c || 0;
  res.json({
    ok: true,
    users: userCount,
    vsegpt: !!VSEGPT_API_KEY,
    payments: !!NOWPAYMENTS_KEY,
    email: !!RESEND_API_KEY,
    model: MODELS[0],
  });
});

// ── START ──────────────────────────────────────────────────────
const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`Yuki server on port ${PORT}`));
