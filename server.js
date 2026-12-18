// In Chat backend: Node.js + Express + Socket.io + SQLite
// Run: npm install && JWT_SECRET=kuch-bhi-lamba-secret npm start
require('dotenv').config();
const express = require('express');
const http = require('http');
const cors = require('cors');
const path = require('path');
const fs = require('fs');
const Database = require('better-sqlite3');
const jwt = require('jsonwebtoken');
const crypto = require('crypto');
const bcrypt = require('bcryptjs');
const multer = require('multer');
const QR = require('qrcode');
const { Server } = require('socket.io');

const PORT = Number(process.env.PORT || 3000);
if (!Number.isInteger(PORT) || PORT < 1 || PORT > 65535) {
  throw Error('PORT must be an integer between 1 and 65535');
}
const IS_PROD = process.env.NODE_ENV === 'production';
let SECRET = process.env.JWT_SECRET || '';
if (!SECRET || SECRET === 'change-me' || SECRET.length < 16) {
  // सुरक्षा: कमज़ोर/खाली secret से कोई भी नकली login token बना सकता है
  if (IS_PROD) throw Error('JWT_SECRET कम से कम 16 अक्षर का मज़बूत secret सेट करें');
  SECRET = crypto.randomBytes(32).toString('hex'); // dev: हर बार नया (restart पर सब logout)
  console.warn('[चेतावनी] JWT_SECRET सेट नहीं है; अस्थायी random secret इस्तेमाल हो रहा है।');
}
const BASE_FROM_ENV = process.env.BASE_URL ? process.env.BASE_URL.replace(/\/+$/, '') : '';
const BASE = BASE_FROM_ENV || `http://localhost:${PORT}`;
if (!BASE_FROM_ENV) console.warn('[चेतावनी] BASE_URL सेट नहीं है; QR का लिंक अनुरोध के host से बनेगा। असली उपयोग से पहले BASE_URL (https) सेट करें।');
const MAX_UPLOAD_BYTES = 25 * 1024 * 1024; // 25 MB

const UPLOADS_DIR = path.join(__dirname, 'uploads');
const DROPS_DIR = path.join(UPLOADS_DIR, 'drops');
fs.mkdirSync(UPLOADS_DIR, { recursive: true });
fs.mkdirSync(DROPS_DIR, { recursive: true });

const db = new Database(process.env.INCHAT_DB_PATH || path.join(__dirname, 'inchat.db'));
db.exec(`
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY,
  name,
  gmail,
  phone,
  username UNIQUE,
  pass,
  role,
  about DEFAULT '',
  verified DEFAULT 0
);
CREATE TABLE IF NOT EXISTS follows(shop INT, cust INT, ts INT, PRIMARY KEY(shop, cust));
CREATE TABLE IF NOT EXISTS msgs(id INTEGER PRIMARY KEY, shop INT, cust INT, sender INT, text, file, kind DEFAULT 'text', ts INT, seen INT DEFAULT 0);
CREATE TABLE IF NOT EXISTS status(id INTEGER PRIMARY KEY, uid INT, text, file, ts INT);
CREATE TABLE IF NOT EXISTS orders(id INTEGER PRIMARY KEY, shop INT, cust INT, detail, state DEFAULT 'नया', ts INT);
CREATE TABLE IF NOT EXISTS drops(
  id INTEGER PRIMARY KEY,
  code TEXT UNIQUE NOT NULL,
  shop_id INTEGER NOT NULL,
  sender_label TEXT NOT NULL,
  sender_user_id INTEGER,
  file_name TEXT NOT NULL,
  stored_name TEXT NOT NULL,
  mime_type TEXT NOT NULL,
  size_bytes INTEGER NOT NULL,
  note TEXT NOT NULL DEFAULT '',
  delete_token_hash TEXT NOT NULL,
  delete_after_download INTEGER NOT NULL DEFAULT 0,
  downloaded_at INTEGER,
  expires_at INTEGER,
  deleted_at INTEGER,
  created_at INTEGER NOT NULL
);
`);

// कैटलॉग सिस्टम हटाया गया: पुरानी items टेबल अब नहीं चाहिए
db.exec('DROP TABLE IF EXISTS items');
// सब बराबर: पुरानी बातचीत को (छोटा id, बड़ा id) की जोड़ी में रखें (sender वही रहता है)
db.exec('UPDATE msgs SET shop=cust, cust=shop WHERE shop>cust');

// पुराने डेटाबेस में phone पर UNIQUE था; एक नंबर पर कई अकाउंट के लिए उसे हटाते हैं (टेबल दोबारा बनाकर, डेटा वैसा ही रहता है)
(function relaxPhoneUnique() {
  const hasUniquePhone = db.pragma('index_list(users)').some(ix => ix.unique && db.pragma(`index_info(${ix.name})`).some(c => c.name === 'phone'));
  const hasUniqueGmail = db.pragma('index_list(users)').some(ix => ix.unique && db.pragma(`index_info(${ix.name})`).some(c => c.name === 'gmail'));
  if (!hasUniquePhone && !hasUniqueGmail) return;
  const cols = db.pragma('table_info(users)');
  const defs = cols.map(c => `${c.name} ${c.type || ''}${c.pk ? ' PRIMARY KEY' : ''}${c.notnull && !c.pk ? ' NOT NULL' : ''}${c.dflt_value !== null ? ' DEFAULT ' + c.dflt_value : ''}${c.name === 'username' ? ' UNIQUE' : ''}`);
  const names = cols.map(c => c.name).join(',');
  db.exec('BEGIN');
  try {
    db.exec(`CREATE TABLE users_new(${defs.join(',')})`);
    db.exec(`INSERT INTO users_new(${names}) SELECT ${names} FROM users`);
    db.exec('DROP TABLE users');
    db.exec('ALTER TABLE users_new RENAME TO users');
    db.exec('COMMIT');
  } catch (err) { db.exec('ROLLBACK'); throw err; }
})();
db.exec('CREATE INDEX IF NOT EXISTS users_phone_idx ON users(phone)');
db.exec('CREATE TABLE IF NOT EXISTS blocks(blocker INTEGER NOT NULL, blocked INTEGER NOT NULL, ts INTEGER NOT NULL, PRIMARY KEY(blocker, blocked))');
db.exec('CREATE INDEX IF NOT EXISTS blocks_blocked_idx ON blocks(blocked)');

const userColumns = db.pragma('table_info(users)').map(column => column.name);
if (!userColumns.includes('phone_verified')) db.exec('ALTER TABLE users ADD COLUMN phone_verified INTEGER NOT NULL DEFAULT 0');
if (!userColumns.includes('username_set')) db.exec('ALTER TABLE users ADD COLUMN username_set INTEGER NOT NULL DEFAULT 1'); // पुराने खातों का यूज़रनेम पहले से तय है
if (!userColumns.includes('username_changed_at')) db.exec('ALTER TABLE users ADD COLUMN username_changed_at INTEGER');
db.exec(`CREATE TABLE IF NOT EXISTS login_otps(
  phone TEXT PRIMARY KEY,
  code_hash TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0,
  last_sent_at INTEGER NOT NULL,
  sent_count INTEGER NOT NULL DEFAULT 1,
  window_start INTEGER NOT NULL
)`);

const msgColumns = db.pragma('table_info(msgs)').map(column => column.name);
if (!msgColumns.includes('expires_at')) db.exec('ALTER TABLE msgs ADD COLUMN expires_at INTEGER');
if (!msgColumns.includes('deleted_at')) db.exec('ALTER TABLE msgs ADD COLUMN deleted_at INTEGER');

db.exec('DROP TABLE IF EXISTS phone_otps'); // पुरानी दुकान-OTP टेबल; अब सबके लिए login_otps चलता है

const app = express();
const srv = http.createServer(app);
const ALLOWED_ORIGIN = (() => { try { return new URL(BASE).origin; } catch { return false; } })();
const io = new Server(srv, { cors: { origin: IS_PROD ? ALLOWED_ORIGIN : true }, maxHttpBufferSize: 1e5 });
if (process.env.TRUST_PROXY) app.set('trust proxy', Number(process.env.TRUST_PROXY) || 1);
app.disable('x-powered-by');

// सुरक्षा headers (XSS, clickjacking, MIME-sniffing से बचाव)
app.use((q, r, next) => {
  r.setHeader('X-Content-Type-Options', 'nosniff');
  r.setHeader('X-Frame-Options', 'DENY');
  r.setHeader('Referrer-Policy', 'no-referrer');
  r.setHeader('Permissions-Policy', 'camera=(self), geolocation=(self), microphone=()');
  r.setHeader('Content-Security-Policy',
    "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; " +
    "img-src 'self' blob: data:; media-src 'self' blob:; connect-src 'self' ws: wss:; " +
    "frame-src 'self' blob:; object-src 'self' blob:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'");
  next();
});

// कोई दूसरी वेबसाइट आपकी API नहीं बुला सकेगी (production में)
app.use(cors({ origin: IS_PROD ? ALLOWED_ORIGIN : true }), express.json({ limit: '100kb' }));

// ---- साधारण rate limit (brute-force और spam रोकने के लिए) ----
const hits = new Map();
function limiter(name, max, windowMs, keyFn) {
  return (q, r, next) => {
    const key = name + ':' + (keyFn ? keyFn(q) : q.ip);
    const now = Date.now();
    const rec = hits.get(key);
    if (!rec || rec.reset <= now) { hits.set(key, { n: 1, reset: now + windowMs }); return next(); }
    if (++rec.n > max) {
      r.setHeader('Retry-After', Math.ceil((rec.reset - now) / 1000));
      return r.status(429).json({ e: 'बहुत ज़्यादा कोशिशें हुईं; थोड़ी देर बाद दोबारा कोशिश करें' });
    }
    next();
  };
}
const gc = setInterval(() => { const now = Date.now(); for (const [k, v] of hits) if (v.reset <= now) hits.delete(k); }, 60000);
gc.unref?.();
const dropLimit = limiter('drop', 30, 60 * 60 * 1000);

app.use(express.static(path.join(__dirname, 'public')));
app.get('/vendor/html5-qrcode.min.js', (q, r) =>
  r.sendFile(path.join(__dirname, 'node_modules', 'html5-qrcode', 'html5-qrcode.min.js'))
);

// PWA icon + manifest for gentle web-app install flow
app.get('/icon.svg', (q, r) => {
  r.type('image/svg+xml').send(
    `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 128 128">
      <rect width="128" height="128" rx="28" fill="#0b8f6a"/>
      <path d="M32 36h64a12 12 0 0 1 12 12v36a12 12 0 0 1-12 12H56l-20 16v-16h-4a12 12 0 0 1-12-12V48a12 12 0 0 1 12-12z" fill="#fff"/>
      <circle cx="48" cy="66" r="6" fill="#0b8f6a"/>
      <circle cx="64" cy="66" r="6" fill="#0b8f6a"/>
      <circle cx="80" cy="66" r="6" fill="#0b8f6a"/>
    </svg>`
  );
});

app.get('/manifest.webmanifest', (q, r) => {
  r.type('application/manifest+json').json({
    name: 'In Chat — Private File Drop & Chat',
    short_name: 'In Chat',
    description: 'Instant QR file upload and username-only private chat.',
    start_url: '/',
    display: 'standalone',
    background_color: '#f4f6f5',
    theme_color: '#0b8f6a',
    icons: [
      { src: '/icon-192.png', sizes: '192x192', type: 'image/png', purpose: 'any' },
      { src: '/icon-512.png', sizes: '512x512', type: 'image/png', purpose: 'any' },
      { src: '/icon.svg', sizes: 'any', type: 'image/svg+xml', purpose: 'any' }
    ]
  });
});

// PWA: ऐप जैसा इंस्टॉल करने के लिए सरल service worker (कोई caching नहीं, निजी फ़ाइलें cache नहीं होतीं)
app.get('/sw.js', (q, r) => {
  r.type('application/javascript').setHeader('Cache-Control', 'no-cache');
  r.send("self.addEventListener('install',()=>self.skipWaiting());self.addEventListener('activate',e=>e.waitUntil(self.clients.claim()));self.addEventListener('fetch',()=>{});");
});

// QR स्कैन का सीधा लिंक: /s/<दुकान-यूज़रनेम> → सीधे फ़ाइल भेजने वाला पेज (फ़ोन कैमरा / Google Lens से खुलता है)
app.get('/s/:un', (q, r) => {
  r.setHeader('Cache-Control', 'no-store');
  r.sendFile(path.join(__dirname, 'public', 'index.html'));
});

// Serve non-drop chat/status uploads safely (drop files live in private uploads/drops)
app.use('/files', (q, r, next) => {
  if (q.path.startsWith('/drops')) return r.status(403).end();
  r.setHeader('Cache-Control', 'no-store');
  r.setHeader('Content-Disposition', 'inline');
  next();
}, express.static(UPLOADS_DIR));

const CHAT_MIME_OK = /^(image\/(jpeg|png|webp|gif)|video\/(mp4|webm)|audio\/(mpeg|mp4|ogg|webm|wav)|application\/pdf)$/;
const CHAT_EXT_MAP = {
  'image/jpeg': 'jpg', 'image/png': 'png', 'image/webp': 'webp', 'image/gif': 'gif',
  'video/mp4': 'mp4', 'video/webm': 'webm',
  'audio/mpeg': 'mp3', 'audio/mp4': 'm4a', 'audio/ogg': 'ogg', 'audio/webm': 'weba', 'audio/wav': 'wav',
  'application/pdf': 'pdf'
};
const up = multer({
  storage: multer.diskStorage({
    destination: UPLOADS_DIR,
    filename: (q, file, cb) => {
      const ext = CHAT_EXT_MAP[file.mimetype] || 'bin';
      cb(null, crypto.randomBytes(16).toString('hex') + '.' + ext);
    }
  }),
  limits: { fileSize: MAX_UPLOAD_BYTES },
  fileFilter: (q, file, cb) => {
    // SVG/HTML जैसी फ़ाइलें (जिनमें script चल सकती है) स्वीकार नहीं
    if (!CHAT_MIME_OK.test(file.mimetype)) return cb(httpError('यह फ़ाइल प्रकार स्वीकार नहीं (फोटो, वीडियो, ऑडियो या PDF भेजें)', 400));
    cb(null, true);
  }
});

const dropUpload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: MAX_UPLOAD_BYTES },
  fileFilter: (q, file, cb) => {
    const allowed = ['image/jpeg', 'image/png', 'image/webp', 'application/pdf'];
    if (!allowed.includes(file.mimetype)) {
      return cb(httpError('केवल फोटो (JPG, PNG, WebP) या PDF फ़ाइल स्वीकार है', 400));
    }
    cb(null, true);
  }
});

const sign = u => jwt.sign({ id: u.id }, SECRET, { expiresIn: '30d' });

function optionalAuth(q) {
  try {
    const hdr = q.headers.authorization || '';
    if (!hdr.startsWith('Bearer ')) return null;
    return jwt.verify(hdr.slice(7), SECRET);
  } catch {
    return null;
  }
}

const auth = (q, r, n) => {
  try {
    q.u = jwt.verify((q.headers.authorization || '').slice(7), SECRET);
    n();
  } catch {
    r.status(401).json({ e: 'लॉगिन करें' });
  }
};

const wrap = f => (q, r) => {
  const fail = e => {
    if (!r.headersSent) r.status(e.status || 400).json({ e: e.message });
  };
  try {
    Promise.resolve(f(q, r)).catch(fail);
  } catch (e) {
    fail(e);
  }
};

const httpError = (message, status) => Object.assign(Error(message), { status });

// सिर्फ़ अपने सर्वर की अपलोड की हुई फ़ाइल का लिंक मान्य (javascript: जैसे लिंक रोकने के लिए)
const SAFE_FILE_URL = /^\/files\/[A-Za-z0-9_.-]{1,120}$/;
const CHAT_KINDS = new Set(['text', 'image', 'video', 'audio', 'application', 'order']);
function cleanFileUrl(v) {
  const f = String(v || '');
  if (!f) return '';
  if (!SAFE_FILE_URL.test(f) || f.startsWith('/files/drops')) throw httpError('फ़ाइल का लिंक मान्य नहीं', 400);
  return f;
}
// हर साझा फ़ाइल अधिकतम 1 घंटे में अपने-आप डिलीट होती है (कम समय चुना जा सकता है, ज़्यादा नहीं)
const FILE_TTL_MS = 60 * 60 * 1000;
function cleanExpiry(v) {
  const n = Number(v);
  const now = Date.now();
  return Number.isFinite(n) && n > now && n <= now + FILE_TTL_MS ? Math.floor(n) : now + FILE_TTL_MS;
}


// ---- फ़ोन OTP लॉगिन ----
// असली SMS के लिए SMS_API_URL (https) और SMS_API_TOKEN सेट करें: सर्वर उस पर {phone, message, otp} POST करेगा।
// (भारत में SMS भेजने के लिए DLT पंजीकरण वाला provider चाहिए, जैसे MSG91/Fast2SMS/Twilio का webhook-adapter।)
// SMS provider के बिना सिर्फ़ development में OTP सर्वर कंसोल पर छपता है।
const DEV_OTP = !IS_PROD;
const SMS_API_URL = process.env.SMS_API_URL;
const PHONE_RE = /^[6-9]\d{9}$/;
const OTP_TTL_MS = 10 * 60 * 1000;
const RESEND_GAP_MS = 60 * 1000;
const USERNAME_RE = /^[a-z0-9_-]{3,20}$/;
const USERNAME_CHANGE_GAP_MS = 30 * 24 * 60 * 60 * 1000;
const RESERVED_USERNAMES = new Set(['admin', 'administrator', 'root', 'system', 'support', 'help', 'official', 'inchat', 'in-chat', 'in_chat',
  'api', 'www', 'null', 'undefined', 'me', 'shop', 'drop', 'drops', 'files', 'login', 'logout', 'signup', 'qr', 'status', 'moderator', 'security']);

const sha256 = val => crypto.createHash('sha256').update(String(val)).digest('hex');
const otpHash = (phone, code) => crypto.createHmac('sha256', SECRET).update(`${phone}:${code}`).digest('hex');

async function sendOtpSms(phone, code) {
  if (SMS_API_URL) {
    let endpoint;
    try { endpoint = new URL(SMS_API_URL); } catch { throw httpError('SMS provider URL अमान्य है', 500); }
    if (endpoint.protocol !== 'https:' && IS_PROD) throw httpError('SMS provider को HTTPS पर कॉन्फ़िगर करें', 500);
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 10000);
    try {
      const resp = await fetch(endpoint, {
        method: 'POST', redirect: 'error', signal: controller.signal,
        headers: { 'Content-Type': 'application/json', ...(process.env.SMS_API_TOKEN ? { Authorization: `Bearer ${process.env.SMS_API_TOKEN}` } : {}) },
        body: JSON.stringify({ phone, otp: code, message: `In Chat OTP: ${code}. 10 मिनट में समाप्त। किसी को न बताएँ।` })
      });
      if (!resp.ok) throw new Error('sms provider status ' + resp.status);
    } catch (err) {
      console.error('SMS भेजने में गड़बड़:', err.message);
      throw httpError('OTP भेजा नहीं जा सका; थोड़ी देर बाद कोशिश करें', 502);
    } finally {
      clearTimeout(timer);
    }
    return;
  }
  if (!DEV_OTP) throw httpError('OTP सेवा अभी चालू नहीं है', 503);
  console.log(`[DEV OTP] ${phone.slice(0, 2)}******${phone.slice(-2)}: ${code} (केवल development)`);
}

function fileMatchesMime(buffer, mime) {
  if (!buffer || buffer.length < 5) return false;
  if (mime === 'image/jpeg') return buffer[0] === 0xff && buffer[1] === 0xd8 && buffer[2] === 0xff;
  if (mime === 'image/png') return buffer.length >= 8 && buffer.subarray(0, 8).equals(Buffer.from('89504e470d0a1a0a', 'hex'));
  if (mime === 'image/webp') return buffer.length >= 12 && buffer.toString('ascii', 0, 4) === 'RIFF' && buffer.toString('ascii', 8, 12) === 'WEBP';
  if (mime === 'application/pdf') return buffer.toString('ascii', 0, 5) === '%PDF-';
  return false;
}

function imageMatchesMime(buffer, mime) {
  return mime !== 'application/pdf' && fileMatchesMime(buffer, mime);
}

function purgeDropRow(drop) {
  if (!drop || drop.deleted_at) return;
  const filePath = path.join(DROPS_DIR, path.basename(drop.stored_name));
  try {
    if (fs.existsSync(filePath)) fs.unlinkSync(filePath);
  } catch (err) {
    console.error('Drop file unlink failed:', err.message);
  }
  db.prepare('UPDATE drops SET deleted_at=? WHERE id=? AND deleted_at IS NULL').run(Date.now(), drop.id);
  io.to('u' + drop.shop_id).emit('drop_deleted', { code: drop.code });
}

function cleanupExpiredFiles() {
  const now = Date.now();
  const expiredDrops = db.prepare('SELECT * FROM drops WHERE deleted_at IS NULL AND expires_at IS NOT NULL AND expires_at<=?').all(now);
  for (const drop of expiredDrops) purgeDropRow(drop);

  const expiredMsgs = db.prepare('SELECT * FROM msgs WHERE deleted_at IS NULL AND expires_at IS NOT NULL AND expires_at<=?').all(now);
  for (const m of expiredMsgs) {
    if (m.file && m.file.startsWith('/files/')) {
      const target = path.join(UPLOADS_DIR, path.basename(m.file));
      try {
        if (fs.existsSync(target)) fs.unlinkSync(target);
      } catch (err) {
        console.error('Expired message file unlink failed:', err.message);
      }
    }
    db.prepare('UPDATE msgs SET deleted_at=?,file=?,kind=? WHERE id=?').run(now, '', 'expired', m.id);
    io.to('u' + m.shop).to('u' + m.cust).emit('msg_expired', { id: m.id, shop: m.shop, cust: m.cust });
  }
}

function sweepOrphanUploads() {
  // चैट में अपलोड हुई पर किसी संदेश से न जुड़ी फ़ाइलें भी 1 घंटे बाद हट जाती हैं
  try {
    const cutoff = Date.now() - FILE_TTL_MS - 5 * 60 * 1000;
    for (const entry of fs.readdirSync(UPLOADS_DIR, { withFileTypes: true })) {
      if (!entry.isFile() || !/^[0-9a-f]{32}(\.[a-z0-9]{2,5})?$/.test(entry.name)) continue;
      const full = path.join(UPLOADS_DIR, entry.name);
      if (fs.statSync(full).mtimeMs < cutoff) fs.unlinkSync(full);
    }
  } catch (err) { console.error('Orphan sweep failed:', err.message); }
}
db.prepare("UPDATE msgs SET expires_at=ts+? WHERE file<>'' AND expires_at IS NULL AND deleted_at IS NULL").run(FILE_TTL_MS);
db.prepare('UPDATE msgs SET expires_at=ts+? WHERE expires_at>ts+? AND deleted_at IS NULL').run(FILE_TTL_MS, FILE_TTL_MS);
db.prepare('UPDATE drops SET expires_at=created_at+? WHERE deleted_at IS NULL AND expires_at>created_at+?').run(FILE_TTL_MS, FILE_TTL_MS);
cleanupExpiredFiles();
sweepOrphanUploads();
const orphanTimer = setInterval(sweepOrphanUploads, 10 * 60 * 1000);
orphanTimer.unref?.();
const cleanupTimer = setInterval(cleanupExpiredFiles, 30000);
cleanupTimer.unref?.();

// ---- खाता: मोबाइल नंबर + OTP → इस नंबर के अकाउंट दिखें → पासवर्ड से लॉगिन (या पासवर्ड रीसेट / नया अकाउंट) ----
// एक नंबर पर अधिकतम MAX_ACCOUNTS_PER_PHONE अकाउंट (अलग-अलग श्रेणी के लिए)। नंबर किसी दूसरे यूज़र को कभी नहीं दिखता।
const MAX_ACCOUNTS_PER_PHONE = Math.min(6, Math.max(1, Number(process.env.MAX_ACCOUNTS_PER_PHONE) || 5));
const PHONE_PROOF_KEY = crypto.createHash('sha256').update('phone-proof:' + SECRET).digest('hex'); // login token से अलग key
const PHONE_PROOF_TTL_S = 15 * 60;
const RESET_FRESH_S = 10 * 60;
const WEAK_PASSWORDS = new Set(['123456', '1234567', '12345678', 'password', 'qwerty', '111111', '000000', 'abc123', 'iloveyou']);

const otpSendIpLimit = limiter('otp-send-ip', 10, 60 * 60 * 1000);
const otpVerifyLimit = limiter('otp-verify-ip', 30, 60 * 60 * 1000);
const nameCheckLimit = limiter('name-check', 60, 60 * 60 * 1000, q => String(q.u?.id || q.phoneProof?.phone || q.ip));
const pwLoginLimit = limiter('pw-login', 10, 15 * 60 * 1000, q => 'acct:' + String(q.body?.accountId || '').slice(0, 12));
const newAcctLimit = limiter('new-acct', 20, 60 * 60 * 1000);

const cleanPhone = v => String(v || '').replace(/\D/g, '').replace(/^91(?=\d{10}$)/, '');

function phoneProofFrom(q) {
  const raw = String(q.body?.phoneToken || q.headers['x-phone-token'] || '');
  try { return jwt.verify(raw, PHONE_PROOF_KEY); } catch { throw httpError('फ़ोन सत्यापन की समय-सीमा समाप्त हो गई; नंबर से दोबारा शुरू करें', 401); }
}
function accountsOf(phone) {
  return db.prepare('SELECT id,username,pass FROM users WHERE phone=? ORDER BY id').all(phone)
    .map(u => ({ id: u.id, username: u.username, hasPassword: Boolean(u.pass) }));
}
function passwordProblem(pw) {
  if (typeof pw !== 'string' || pw.length < 6) return 'पासवर्ड कम से कम 6 अक्षर का रखें';
  if (pw.length > 64) return 'पासवर्ड 64 अक्षर से लंबा नहीं हो सकता';
  if (WEAK_PASSWORDS.has(pw.toLowerCase())) return 'यह पासवर्ड बहुत आसान है; कोई और चुनें';
  return '';
}

app.post('/auth/otp/send', otpSendIpLimit, wrap(async (q, r) => {
  const phone = cleanPhone(q.body.phone);
  if (!PHONE_RE.test(phone)) throw httpError('सही 10 अंकों का मोबाइल नंबर डालें', 400);
  const now = Date.now();
  const existing = db.prepare('SELECT last_sent_at,sent_count,window_start FROM login_otps WHERE phone=?').get(phone);
  if (existing && now - existing.last_sent_at < RESEND_GAP_MS) {
    throw httpError('OTP अभी भेजा गया है; 60 सेकंड बाद दोबारा कोशिश करें', 429);
  }
  const fresh = !existing || now - existing.window_start > 60 * 60 * 1000;
  if (!fresh && existing.sent_count >= 5) throw httpError('इस नंबर पर बहुत OTP माँगे गए; एक घंटे बाद कोशिश करें', 429);
  const code = String(crypto.randomInt(100000, 1000000));
  db.prepare(`INSERT INTO login_otps(phone,code_hash,expires_at,attempts,last_sent_at,sent_count,window_start) VALUES(?,?,?,0,?,?,?)
    ON CONFLICT(phone) DO UPDATE SET code_hash=excluded.code_hash,expires_at=excluded.expires_at,attempts=0,
    last_sent_at=excluded.last_sent_at,sent_count=excluded.sent_count,window_start=excluded.window_start`)
    .run(phone, otpHash(phone, code), now + OTP_TTL_MS, now, fresh ? 1 : existing.sent_count + 1, fresh ? now : existing.window_start);
  await sendOtpSms(phone, code);
  // जवाब एक जैसा रहता है: इससे पता नहीं चलता कि इस नंबर पर अकाउंट है या नहीं
  r.json({ ok: 1, resendAfterSeconds: 60 });
}));

// OTP सही होने पर: इस नंबर के अकाउंटों की सूची + एक छोटी अवधि वाला "फ़ोन सत्यापित" टोकन (यह login token नहीं है)
app.post('/auth/otp/verify', otpVerifyLimit, wrap((q, r) => {
  const phone = cleanPhone(q.body.phone);
  const code = String(q.body.code || '');
  if (!PHONE_RE.test(phone) || !/^\d{6}$/.test(code)) throw httpError('नंबर या OTP सही नहीं है', 400);
  const otp = db.prepare('SELECT * FROM login_otps WHERE phone=?').get(phone);
  if (!otp || otp.expires_at < Date.now()) throw httpError('OTP की समय-सीमा समाप्त हो गई है; नया OTP लें', 400);
  if (otp.attempts >= 5) throw httpError('बहुत बार गलत OTP डाला गया; नया OTP लें', 429);
  const submitted = Buffer.from(otpHash(phone, code), 'hex');
  const expected = Buffer.from(otp.code_hash, 'hex');
  if (submitted.length !== expected.length || !crypto.timingSafeEqual(submitted, expected)) {
    db.prepare('UPDATE login_otps SET attempts=attempts+1 WHERE phone=?').run(phone);
    throw httpError('OTP सही नहीं है', 400);
  }
  db.prepare('DELETE FROM login_otps WHERE phone=?').run(phone); // एक OTP सिर्फ़ एक बार चलता है
  db.prepare('UPDATE users SET phone_verified=1 WHERE phone=?').run(phone);
  const accounts = accountsOf(phone);
  const phoneToken = jwt.sign({ phone, purpose: 'phone' }, PHONE_PROOF_KEY, { expiresIn: PHONE_PROOF_TTL_S });
  r.json({ phoneToken, accounts, canCreate: accounts.length < MAX_ACCOUNTS_PER_PHONE, maxAccounts: MAX_ACCOUNTS_PER_PHONE });
}));

// चुने हुए अकाउंट में पासवर्ड से लॉगिन (OTP पहले हो चुका है)
app.post('/auth/login', pwLoginLimit, wrap((q, r) => {
  const proof = phoneProofFrom(q);
  const u = db.prepare('SELECT * FROM users WHERE id=? AND phone=?').get(Number(q.body.accountId) || 0, proof.phone);
  if (!u) throw httpError('यह अकाउंट इस नंबर पर नहीं है', 404);
  if (!u.pass) throw httpError('इस अकाउंट का पासवर्ड सेट नहीं है; "पासवर्ड भूल गए?" से नया बनाएँ', 400);
  if (!bcrypt.compareSync(String(q.body.password || '').slice(0, 200), u.pass)) throw httpError('पासवर्ड गलत है', 401);
  r.json({ token: sign(u), username: u.username });
}));

// पासवर्ड रीसेट: हाल ही के OTP-सत्यापन के बाद नया पासवर्ड ("यूनिक कोड") चुनें
app.post('/auth/reset', pwLoginLimit, wrap((q, r) => {
  const proof = phoneProofFrom(q);
  if (Math.floor(Date.now() / 1000) - proof.iat > RESET_FRESH_S) throw httpError('सुरक्षा के लिए OTP दोबारा डालें', 401);
  const u = db.prepare('SELECT id FROM users WHERE id=? AND phone=?').get(Number(q.body.accountId) || 0, proof.phone);
  if (!u) throw httpError('यह अकाउंट इस नंबर पर नहीं है', 404);
  const bad = passwordProblem(q.body.newPassword);
  if (bad) throw httpError(bad, 400);
  db.prepare('UPDATE users SET pass=? WHERE id=?').run(bcrypt.hashSync(q.body.newPassword, 10), u.id);
  r.json({ ok: 1 });
}));

// नया अकाउंट (यूज़रनेम + पासवर्ड); एक नंबर पर सीमित अकाउंट
app.post('/auth/account/new', newAcctLimit, wrap((q, r) => {
  const proof = phoneProofFrom(q);
  const name = String(q.body.username || '').trim().toLowerCase().replace(/^@/, '');
  const badName = usernameProblem(name);
  if (badName) throw httpError(badName, 400);
  const badPw = passwordProblem(q.body.password);
  if (badPw) throw httpError(badPw, 400);
  const count = db.prepare('SELECT COUNT(*) c FROM users WHERE phone=?').get(proof.phone).c;
  if (count >= MAX_ACCOUNTS_PER_PHONE) throw httpError(`एक नंबर पर अधिकतम ${MAX_ACCOUNTS_PER_PHONE} अकाउंट बन सकते हैं`, 403);
  let info;
  try {
    info = db.prepare('INSERT INTO users(name,phone,username,pass,role,phone_verified,username_set) VALUES(?,?,?,?,?,1,1)')
      .run('', proof.phone, name, bcrypt.hashSync(q.body.password, 10), 'user');
  } catch (err) {
    if (String(err.message || '').includes('UNIQUE')) throw httpError('यह यूज़रनेम पहले से किसी और का है', 409);
    throw err;
  }
  const u = db.prepare('SELECT * FROM users WHERE id=?').get(info.lastInsertRowid);
  r.json({ token: sign(u), username: u.username });
}));

// यूज़रनेम उपलब्ध है या नहीं: लॉगिन टोकन या फ़ोन-सत्यापित टोकन, दोनों से चलता है
function authOrPhone(q, r, next) {
  try { q.u = jwt.verify((q.headers.authorization || '').slice(7), SECRET); return next(); } catch {}
  try { q.phoneProof = jwt.verify(String(q.headers['x-phone-token'] || ''), PHONE_PROOF_KEY); return next(); } catch {}
  r.status(401).json({ e: 'लॉगिन करें' });
}
app.get('/username/check', authOrPhone, nameCheckLimit, wrap((q, r) => {
  const name = String(q.query.u || '').trim().toLowerCase().replace(/^@/, '');
  const bad = usernameProblem(name);
  if (bad) return r.json({ available: false, reason: bad });
  const taken = db.prepare('SELECT id FROM users WHERE username=?').get(name);
  const mine = Boolean(taken && q.u && taken.id === q.u.id);
  r.json({ available: !taken || mine, reason: taken && !mine ? 'यह यूज़रनेम पहले से किसी और का है' : '' });
}));

function usernameProblem(name) {
  if (!USERNAME_RE.test(name)) return 'यूज़रनेम 3-20 अक्षर का हो: a-z, 0-9, - और _';
  if (RESERVED_USERNAMES.has(name) || /^user-[0-9a-f]{8}$/.test(name) || /^guest-/.test(name)) return 'यह यूज़रनेम इस्तेमाल नहीं हो सकता';
  return '';
}

app.post('/me/username', auth, wrap((q, r) => {
  const name = String(q.body.username || '').trim().toLowerCase().replace(/^@/, '');
  const bad = usernameProblem(name);
  if (bad) throw httpError(bad, 400);
  const u = db.prepare('SELECT id,username,username_set,username_changed_at FROM users WHERE id=?').get(q.u.id);
  if (!u) throw httpError('लॉगिन करें', 401);
  if (u.username === name && u.username_set) return r.json({ ok: 1, username: name });
  if (u.username_set && u.username_changed_at && Date.now() - u.username_changed_at < USERNAME_CHANGE_GAP_MS) {
    throw httpError('यूज़रनेम महीने में एक बार ही बदला जा सकता है', 429);
  }
  try {
    db.prepare('UPDATE users SET username=?,username_set=1,username_changed_at=? WHERE id=?').run(name, Date.now(), u.id);
  } catch (err) {
    if (String(err.message || '').includes('UNIQUE')) throw httpError('यह यूज़रनेम पहले से किसी और का है', 409);
    throw err;
  }
  r.json({ ok: 1, username: name });
}));

// कभी फ़ोन, gmail या असली नाम नहीं भेजा जाता — सिर्फ़ यूज़रनेम
app.get('/me', auth, (q, r) => {
  const u = db.prepare('SELECT id,username,about,username_changed_at FROM users WHERE id=?').get(q.u.id);
  if (!u) return r.status(401).json({ e: 'लॉगिन करें' });
  r.json({ id: u.id, username: u.username, about: u.about, usernameChangeAllowedAt: u.username_changed_at ? u.username_changed_at + USERNAME_CHANGE_GAP_MS : 0 });
});

app.patch('/me/about', auth, wrap((q, r) => {
  const about = String(q.body.about || '').trim().slice(0, 120);
  db.prepare('UPDATE users SET about=? WHERE id=?').run(about, q.u.id);
  r.json({ ok: 1, about });
}));

// ---- हर यूज़र का सार्वजनिक पेज (सिर्फ़ यूज़रनेम और छोटा परिचय) और QR ----
app.get('/user/:un', (q, r) => {
  const un = String(q.params.un || '').trim().toLowerCase().replace(/^@/, '');
  const u = db.prepare('SELECT id,username,about FROM users WHERE username=?').get(un);
  if (!u) return r.status(404).json({ e: 'यह यूज़रनेम नहीं मिला' });
  r.json(u);
});

app.get('/qr/:un.png', wrap(async (q, r) => {
  const un = String(q.params.un || '').trim().toLowerCase().replace(/^@/, '');
  if (!/^[a-z0-9_-]{3,20}$/.test(un)) throw httpError('यूज़रनेम सही नहीं', 400);
  const origin = BASE_FROM_ENV || `${q.protocol}://${q.get('host')}`;
  r.setHeader('Cache-Control', 'no-store');
  r.type('png').send(await QR.toBuffer(`${origin}/s/${un}`, { width: 600, margin: 2 }));
}));

// ---- QR Instant Browser File Drop (No login, no app download, no phone number required) ----
app.post('/drop/:un', dropLimit, dropUpload.single('file'), wrap((q, r) => {
  const un = String(q.params.un || '').trim().toLowerCase().replace(/^@/, '');
  const shop = db.prepare('SELECT id,username FROM users WHERE username=?').get(un);
  if (!shop) throw httpError('यह यूज़रनेम नहीं मिला', 404);
  if (!q.file) throw httpError('कृपया फोटो (JPG/PNG/WebP) या PDF चुनें', 400);
  const activeDrops = db.prepare('SELECT COUNT(*) c FROM drops WHERE shop_id=? AND deleted_at IS NULL').get(shop.id).c;
  if (activeDrops >= 300) throw httpError('इनका फ़ाइल इनबॉक्स अभी भरा है; थोड़ी देर बाद कोशिश करें', 429);
  if (!fileMatchesMime(q.file.buffer, q.file.mimetype)) {
    throw httpError('फ़ाइल का प्रकार अमान्य या क्षतिग्रस्त है (केवल JPG, PNG, WebP या PDF)', 400);
  }

  const extMap = { 'image/jpeg': 'jpg', 'image/png': 'png', 'image/webp': 'webp', 'application/pdf': 'pdf' };
  const ext = extMap[q.file.mimetype];
  const storedName = `drop-${shop.id}-${crypto.randomBytes(16).toString('hex')}.${ext}`;
  const targetPath = path.join(DROPS_DIR, storedName);

  const authUser = optionalAuth(q);
  let senderUserId = null;
  let senderLabel = '';
  if (authUser) {
    const uRow = db.prepare('SELECT id,username FROM users WHERE id=? AND username_set=1').get(authUser.id);
    if (uRow) {
      senderUserId = uRow.id;
      senderLabel = uRow.username;
    }
  }
  const rawSender = String(q.body.senderLabel || '').trim().toLowerCase().replace(/^@/, '');
  // बिना लॉगिन वाला व्यक्ति किसी पंजीकृत यूज़रनेम का नाम इस्तेमाल नहीं कर सकता (नकल रोकने के लिए)
  if (!senderLabel && /^[a-z0-9_-]{2,20}$/.test(rawSender) &&
      !db.prepare('SELECT 1 FROM users WHERE username=?').get(rawSender)) {
    senderLabel = rawSender;
  }

  if (senderUserId && hasBlock(shop.id, senderUserId)) {
    try { fs.unlinkSync(targetPath); } catch {}
    throw httpError('फ़ाइल भेजी नहीं जा सकी', 403);
  }
  const code = 'DRP-' + crypto.randomBytes(3).toString('hex').toUpperCase();
  if (!senderLabel) senderLabel = 'guest-' + code.slice(4).toLowerCase();

  const expiryRaw = String(q.body.expiry || '60');
  const deleteAfterDownload = expiryRaw === 'once' ? 1 : 0;
  const minutes = expiryRaw === '15' ? 15 : 60; // 'once' भी अधिकतम 1 घंटे में हट जाती है
  const now = Date.now();
  const expiresAt = now + minutes * 60 * 1000;

  const note = String(q.body.note || '').trim().slice(0, 200);
  const originalName = path.basename(String(q.file.originalname || `file.${ext}`)).slice(0, 120);
  const deleteToken = crypto.randomBytes(24).toString('hex');

  fs.writeFileSync(targetPath, q.file.buffer, { flag: 'wx' });
  try {
    db.prepare(`INSERT INTO drops(
      code,shop_id,sender_label,sender_user_id,file_name,stored_name,mime_type,
      size_bytes,note,delete_token_hash,delete_after_download,expires_at,created_at
    ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)`).run(
      code, shop.id, senderLabel, senderUserId, originalName, storedName,
      q.file.mimetype, q.file.size, note, sha256(deleteToken), deleteAfterDownload, expiresAt, now
    );
  } catch (err) {
    try { fs.unlinkSync(targetPath); } catch {}
    throw err;
  }

  const payload = {
    code,
    shopUsername: shop.username,
    senderLabel,
    fileName: originalName,
    mimeType: q.file.mimetype,
    sizeBytes: q.file.size,
    note,
    deleteAfterDownload: Boolean(deleteAfterDownload),
    expiresAt,
    createdAt: now
  };
  io.to('u' + shop.id).emit('drop', payload);

  r.json({
    ok: 1,
    ...payload,
    deleteToken
  });
}));

app.get('/drops', auth, wrap((q, r) => {
  cleanupExpiredFiles();
  const rows = db.prepare(`SELECT code,sender_label senderLabel,file_name fileName,mime_type mimeType,
    size_bytes sizeBytes,note,delete_after_download deleteAfterDownload,downloaded_at downloadedAt,
    expires_at expiresAt,created_at createdAt
    FROM drops WHERE shop_id=? AND deleted_at IS NULL ORDER BY created_at DESC LIMIT 100`).all(q.u.id);
  r.json(rows);
}));

app.get('/drop-file/:code', wrap((q, r) => {
  cleanupExpiredFiles();
  const drop = db.prepare('SELECT * FROM drops WHERE code=? AND deleted_at IS NULL').get(String(q.params.code || '').toUpperCase());
  if (!drop) throw httpError('फ़ाइल हटाई जा चुकी है या समय-सीमा समाप्त हो गई है', 404);

  const authUser = optionalAuth(q);
  const tokenParam = String(q.query.token || q.headers['x-delete-token'] || '');
  const isShopOwner = Boolean(authUser && authUser.id === drop.shop_id);
  const isUploader = Boolean(tokenParam && sha256(tokenParam) === drop.delete_token_hash);
  if (!isShopOwner && !isUploader) throw httpError('इस फ़ाइल को देखने की अनुमति नहीं है', 403);

  const filePath = path.join(DROPS_DIR, path.basename(drop.stored_name));
  if (!fs.existsSync(filePath)) {
    db.prepare('UPDATE drops SET deleted_at=? WHERE id=?').run(Date.now(), drop.id);
    throw httpError('फ़ाइल उपलब्ध नहीं है', 404);
  }

  const isDownload = q.query.download === '1';
  const isPrint = q.query.print === '1';
  const isConsumed = isDownload || isPrint;
  if (isConsumed && isShopOwner && !drop.downloaded_at) {
    db.prepare('UPDATE drops SET downloaded_at=? WHERE id=?').run(Date.now(), drop.id);
  }

  r.setHeader('Content-Type', drop.mime_type);
  r.setHeader('Cache-Control', 'no-store');
  const safeName = drop.file_name.replace(/["\r\n]/g, '_');
  r.setHeader('Content-Disposition', `${isDownload ? 'attachment' : 'inline'}; filename="${safeName}"`);

  if (isShopOwner && drop.delete_after_download && isConsumed) {
    r.on('finish', () => purgeDropRow(drop));
  }
  r.sendFile(filePath);
}));

app.post('/drop/:code/printed', auth, wrap((q, r) => {
  cleanupExpiredFiles();
  const drop = db.prepare('SELECT * FROM drops WHERE code=? AND deleted_at IS NULL').get(String(q.params.code || '').toUpperCase());
  if (!drop) return r.json({ ok: 1, deleted: true });
  if (drop.shop_id !== q.u.id) throw httpError('इस फ़ाइल को देखने की अनुमति नहीं है', 403);
  if (!drop.downloaded_at) {
    db.prepare('UPDATE drops SET downloaded_at=? WHERE id=?').run(Date.now(), drop.id);
  }
  if (drop.delete_after_download) {
    purgeDropRow(drop);
    return r.json({ ok: 1, deleted: true });
  }
  r.json({ ok: 1, deleted: false });
}));

app.delete('/drop/:code', wrap((q, r) => {
  const drop = db.prepare('SELECT * FROM drops WHERE code=? AND deleted_at IS NULL').get(String(q.params.code || '').toUpperCase());
  if (!drop) return r.json({ ok: 1, alreadyDeleted: true });

  const authUser = optionalAuth(q);
  const tokenParam = String(q.headers['x-delete-token'] || q.query.token || (q.body && q.body.token) || '');
  const isShopOwner = Boolean(authUser && authUser.id === drop.shop_id);
  const isUploader = Boolean(tokenParam && sha256(tokenParam) === drop.delete_token_hash);
  if (!isShopOwner && !isUploader) throw httpError('हटाने की अनुमति नहीं है', 403);

  purgeDropRow(drop);
  r.json({ ok: 1, deleted: true });
}));

// ---- चैट: दो यूज़र के बीच निजी बातचीत (सब बराबर) ----
// बातचीत की पहचान (छोटा id, बड़ा id) की जोड़ी से होती है; पुराने डेटा के कॉलम shop/cust का नाम वही रखा गया है।
const pairOf = (a, b) => (a < b ? [a, b] : [b, a]);
// 'by-me' = मैंने उसे ब्लॉक किया है, 'by-them' = उसने मुझे ब्लॉक किया है, '' = कोई ब्लॉक नहीं
function hasBlock(me, other) {
  if (db.prepare('SELECT 1 FROM blocks WHERE blocker=? AND blocked=?').get(me, other)) return 'by-me';
  if (db.prepare('SELECT 1 FROM blocks WHERE blocker=? AND blocked=?').get(other, me)) return 'by-them';
  return '';
}

app.post('/block/:id', auth, wrap((q, r) => {
  const other = otherUser(Number(q.params.id), q.u.id);
  db.prepare('INSERT OR IGNORE INTO blocks(blocker,blocked,ts) VALUES(?,?,?)').run(q.u.id, other.id, Date.now());
  r.json({ ok: 1, blocked: true });
}));

app.delete('/block/:id', auth, wrap((q, r) => {
  const id = Number(q.params.id);
  if (!Number.isInteger(id)) throw httpError('यूज़र सही नहीं है', 400);
  db.prepare('DELETE FROM blocks WHERE blocker=? AND blocked=?').run(q.u.id, id);
  r.json({ ok: 1, blocked: false });
}));

// सिर्फ़ मेरे द्वारा ब्लॉक किए गए यूज़र (यूज़रनेम के साथ); किसने मुझे ब्लॉक किया यह कभी नहीं बताया जाता
app.get('/blocks', auth, (q, r) => {
  r.json(db.prepare('SELECT u.id,u.username FROM blocks b JOIN users u ON u.id=b.blocked WHERE b.blocker=? ORDER BY b.ts DESC').all(q.u.id));
});
function otherUser(id, selfId) {
  if (!Number.isInteger(id) || id === selfId) throw httpError('चैट सही नहीं है', 400);
  const u = db.prepare('SELECT id,username FROM users WHERE id=?').get(id);
  if (!u) throw httpError('यह यूज़र नहीं मिला', 404);
  return u;
}

function save(a, b, sender, text, file, kind, expiresAt = null) {
  const [lo, hi] = pairOf(a, b);
  const ts = Date.now();
  const i = db.prepare('INSERT INTO msgs(shop,cust,sender,text,file,kind,ts,expires_at) VALUES(?,?,?,?,?,?,?,?)')
    .run(lo, hi, sender, text || '', file || '', kind || 'text', ts, expiresAt);
  const m = { id: i.lastInsertRowid, shop: lo, cust: hi, sender, text, file, kind, ts, expires_at: expiresAt };
  io.to('u' + lo).to('u' + hi).emit('msg', m);
  return m;
}

app.get('/chats', auth, (q, r) => {
  r.json(db.prepare(`SELECT u.id,u.username,u.about,
    (SELECT text FROM msgs m WHERE m.shop=MIN(?,u.id) AND m.cust=MAX(?,u.id) ORDER BY ts DESC LIMIT 1) last,
    (SELECT ts FROM msgs m WHERE m.shop=MIN(?,u.id) AND m.cust=MAX(?,u.id) ORDER BY ts DESC LIMIT 1) lastTs,
    (SELECT COUNT(*) FROM msgs m WHERE m.shop=MIN(?,u.id) AND m.cust=MAX(?,u.id) AND sender<>? AND seen=0) unread
    FROM users u WHERE u.id IN (
      SELECT CASE WHEN shop=? THEN cust ELSE shop END FROM msgs WHERE shop=? OR cust=?)
    ORDER BY lastTs DESC`).all(q.u.id, q.u.id, q.u.id, q.u.id, q.u.id, q.u.id, q.u.id, q.u.id, q.u.id, q.u.id)
    .map(c => ({ ...c, blockedByMe: Boolean(db.prepare('SELECT 1 FROM blocks WHERE blocker=? AND blocked=?').get(q.u.id, c.id)) })));
});

app.get('/messages/:other', auth, wrap((q, r) => {
  cleanupExpiredFiles();
  const other = otherUser(Number(q.params.other), q.u.id);
  const [lo, hi] = pairOf(q.u.id, other.id);
  db.prepare('UPDATE msgs SET seen=1 WHERE shop=? AND cust=? AND sender<>?').run(lo, hi, q.u.id);
  r.json(db.prepare('SELECT * FROM msgs WHERE shop=? AND cust=? ORDER BY ts').all(lo, hi));
}));

app.post('/upload', auth, up.single('f'), (q, r) => {
  if (!q.file) return r.status(400).json({ e: 'अपलोड नहीं हुआ' });
  const expMins = Math.min(60, Math.max(1, Number(q.body.expiresMinutes) || 60));
  const expiresAt = Date.now() + expMins * 60 * 1000;
  r.json({ url: '/files/' + q.file.filename, kind: q.file.mimetype.split('/')[0], expiresAt });
});

// Friendly multer & upload error handler
app.use((err, q, r, next) => {
  if (!err) return next();
  if (err.code === 'LIMIT_FILE_SIZE') {
    return r.status(413).json({ e: 'फ़ाइल 25 MB से बड़ी है; कृपया छोटी फ़ाइल चुनें' });
  }
  r.status(err.status || 400).json({ e: err.message || 'अपलोड नहीं हुआ' });
});

// ---- रीयल-टाइम ----
io.use((s, n) => {
  try {
    s.u = jwt.verify(s.handshake.auth.token, SECRET);
    n();
  } catch {
    n(Error('auth'));
  }
});

io.on('connection', s => {
  s.join('u' + s.u.id);
  s.on('send', payload => {
    try {
      if (!payload || !Number.isInteger(Number(payload.other))) throw Error('चैट सही नहीं है');
      const other = otherUser(Number(payload.other), s.u.id);
      // स्पैम रोकने के लिए: एक कनेक्शन से मिनट में अधिकतम 40 संदेश
      const nowMs = Date.now();
      s.sendTimes = (s.sendTimes || []).filter(t => nowMs - t < 60000);
      if (s.sendTimes.length >= 40) throw Error('बहुत तेज़ संदेश; थोड़ी देर रुकें');
      s.sendTimes.push(nowMs);
      if (hasBlock(s.u.id, other.id)) throw Error(hasBlock(s.u.id, other.id) === 'by-me' ? 'पहले इस यूज़र को अनब्लॉक करें' : 'संदेश भेजा नहीं जा सका');
      const text = String(payload.text || '').slice(0, 2000);
      const file = cleanFileUrl(payload.file);
      const kind = file ? (CHAT_KINDS.has(payload.kind) ? payload.kind : 'application') : 'text';
      if (!text && !file) throw Error('संदेश खाली है');
      save(s.u.id, other.id, s.u.id, text, file, kind, file ? cleanExpiry(payload.expiresAt) : null);
    } catch (e) {
      s.emit('action_error', e.message);
    }
  });
  s.on('typing', o => { if (Number.isInteger(Number(o)) && !hasBlock(s.u.id, Number(o))) io.to('u' + Number(o)).emit('typing', s.u.id); });
});

srv.on('error', e => {
  if (e.code === 'EADDRINUSE') {
    console.error(`Port ${PORT} is already in use. Stop the other server or set PORT to a free port.`);
    process.exitCode = 1;
    return;
  }
  throw e;
});

srv.listen(PORT, () => console.log('In Chat चालू: ' + BASE));
