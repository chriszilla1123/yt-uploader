import express from 'express';
import { google } from 'googleapis';
import fs from 'node:fs';
import fsp from 'node:fs/promises';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const env = process.env;
const PORT = Number(env.PORT) || 44435;
const VIDEO_DIR = path.resolve(env.VIDEO_DIR || path.join(__dirname, 'videos'));
const DATA_DIR = path.resolve(env.DATA_DIR || path.join(__dirname, 'data'));
const PRIVACY_VALUES = ['private', 'unlisted', 'public'];
const DEFAULT_PRIVACY = PRIVACY_VALUES.includes(env.DEFAULT_PRIVACY) ? env.DEFAULT_PRIVACY : 'private';
const { GOOGLE_CLIENT_ID, GOOGLE_CLIENT_SECRET, REDIRECT_URI } = env;

const AUTH_FILE = path.join(DATA_DIR, 'auth.json');
const TOKEN_PATH = path.join(DATA_DIR, 'tokens.json');
const VIDEO_EXT = new Set(['.mp4', '.mov', '.mkv', '.avi', '.webm', '.m4v', '.wmv', '.flv', '.mpg', '.mpeg', '.3gp']);
const SESSION_DAYS = 30;

fs.mkdirSync(DATA_DIR, { recursive: true });

let SESSION_SECRET = env.SESSION_SECRET;
if (!SESSION_SECRET) {
  SESSION_SECRET = crypto.randomBytes(32).toString('hex');
  console.warn('SESSION_SECRET not set: using a random one; logins reset on restart.');
}

if (env.DEFAULT_PRIVACY && env.DEFAULT_PRIVACY !== DEFAULT_PRIVACY) {
  console.warn(`Invalid DEFAULT_PRIVACY "${env.DEFAULT_PRIVACY}", using "private".`);
}

// ---------- Helpers ----------
const b64u = (buf) => Buffer.from(buf).toString('base64url');
const hmac = (s) => crypto.createHmac('sha256', SESSION_SECRET).update(s).digest('base64url');

function sign(obj) {
  const body = b64u(JSON.stringify(obj));
  return `${body}.${hmac(body)}`;
}
function unsign(tok) {
  if (!tok || typeof tok !== 'string') return null;
  const [body, sig] = tok.split('.');
  if (!body || !sig) return null;
  const expected = hmac(body);
  if (sig.length !== expected.length || !crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expected))) return null;
  try {
    const obj = JSON.parse(Buffer.from(body, 'base64url').toString());
    if (obj.exp && obj.exp < Date.now()) return null;
    return obj;
  } catch { return null; }
}

function parseCookies(req) {
  const out = {};
  for (const part of (req.headers.cookie || '').split(';')) {
    const i = part.indexOf('=');
    if (i > 0) out[part.slice(0, i).trim()] = decodeURIComponent(part.slice(i + 1).trim());
  }
  return out;
}
function setCookie(req, res, name, value, maxAgeSec) {
  const attrs = [`${name}=${encodeURIComponent(value)}`, 'Path=/', 'HttpOnly', 'SameSite=Lax', `Max-Age=${maxAgeSec}`];
  if (req.secure) attrs.push('Secure');
  const prev = res.getHeader('Set-Cookie') || [];
  res.setHeader('Set-Cookie', [...[].concat(prev), attrs.join('; ')]);
}

// ---------- Password storage ----------
// { auth } when set up, { auth: null } when no file (setup mode), { auth: null, error } when the file is unusable.
function loadAuth() {
  let raw;
  try {
    raw = fs.readFileSync(AUTH_FILE, 'utf8');
  } catch (e) {
    if (e.code === 'ENOENT') return { auth: null };
    return { auth: null, error: `Can't read ${AUTH_FILE} (${e.code}). Fix its owner/permissions (container runs as uid ${process.getuid?.()}) or delete it to reset the login.` };
  }
  try {
    const a = JSON.parse(raw);
    if (typeof a.username === 'string' && typeof a.salt === 'string' && typeof a.hash === 'string') return { auth: a };
  } catch { /* fall through */ }
  return { auth: null, error: `${AUTH_FILE} is corrupt. Delete it to reset the login.` };
}
const readAuth = () => loadAuth().auth;
function hashPassword(password, salt = crypto.randomBytes(16)) {
  const hash = crypto.scryptSync(password, salt, 64, { N: 16384, r: 8, p: 1 });
  return { salt: b64u(salt), hash: b64u(hash) };
}
function verifyPassword(auth, username, password) {
  const { hash } = hashPassword(password, Buffer.from(auth.salt, 'base64url'));
  const a = Buffer.from(hash), b = Buffer.from(auth.hash);
  const userOk = username === auth.username;
  return crypto.timingSafeEqual(a, b) && userOk;
}
// Sessions are tied to the current password hash, so resetting the password logs everyone out.
const authFingerprint = (auth) => auth.hash.slice(0, 16);

function currentUser(req) {
  const auth = readAuth();
  if (!auth) return null;
  const s = unsign(parseCookies(req).yt_sess);
  if (!s || s.u !== auth.username || s.f !== authFingerprint(auth)) return null;
  return s.u;
}
function startSession(req, res, auth) {
  const exp = Date.now() + SESSION_DAYS * 864e5;
  setCookie(req, res, 'yt_sess', sign({ u: auth.username, f: authFingerprint(auth), exp }), SESSION_DAYS * 86400);
}

// Basic brute-force protection: 5 failures per IP per 15 min.
const failures = new Map();
function tooManyFailures(ip) {
  const f = failures.get(ip);
  if (!f) return false;
  if (Date.now() - f.first > 15 * 60e3) { failures.delete(ip); return false; }
  return f.count >= 5;
}
function recordFailure(ip) {
  const f = failures.get(ip);
  if (!f || Date.now() - f.first > 15 * 60e3) failures.set(ip, { count: 1, first: Date.now() });
  else f.count++;
}

// ---------- Google OAuth ----------
const oauth = new google.auth.OAuth2(GOOGLE_CLIENT_ID, GOOGLE_CLIENT_SECRET);
try { oauth.setCredentials(JSON.parse(fs.readFileSync(TOKEN_PATH, 'utf8'))); } catch { /* not linked yet */ }
const saveTokens = (t) => fs.writeFileSync(TOKEN_PATH, JSON.stringify(t), { mode: 0o600 });
oauth.on('tokens', (t) => saveTokens({ ...oauth.credentials, ...t }));
const youtube = google.youtube({ version: 'v3', auth: oauth });
const redirectUri = (req) => REDIRECT_URI || `${req.protocol}://${req.get('host')}/oauth2callback`;

// ---------- Files ----------
let realRoot = null;
async function resolveInRoot(rel = '') {
  realRoot ??= await fsp.realpath(VIDEO_DIR);
  const inside = (p) => {
    const r = path.relative(realRoot, p);
    return r === '' || (!path.isAbsolute(r) && r !== '..' && !r.startsWith(`..${path.sep}`));
  };
  const p = path.resolve(realRoot, String(rel).replace(/^[/\\]+/, ''));
  if (!inside(p)) throw new Error('Invalid path');
  const real = await fsp.realpath(p); // follows symlinks; reject ones that leave the root
  if (!inside(real)) throw new Error('Invalid path');
  return { abs: real, rel: path.relative(realRoot, real).split(path.sep).join('/') };
}

// ---------- App ----------
const jobs = new Map();
const app = express();
app.set('trust proxy', env.TRUST_PROXY || 'loopback, linklocal, uniquelocal');
app.disable('x-powered-by');
app.use(express.json());
app.use((_req, res, next) => {
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'same-origin');
  next();
});
app.use(express.static(path.join(__dirname, 'public')));

app.get('/healthz', (_req, res) => res.send('ok'));

// --- App login ---
app.get('/api/session', (req, res) => {
  const { auth, error } = loadAuth();
  res.json({ setup: !auth && !error, error: error || null, user: currentUser(req) });
});

app.post('/api/setup', (req, res) => {
  const { username, password } = req.body || {};
  const st = loadAuth();
  if (st.error) return res.status(500).json({ error: st.error });
  if (st.auth) return res.status(409).json({ error: 'Already set up' });
  if (!username?.trim() || !password) return res.status(400).json({ error: 'Username and password required' });
  if (password.length < 8) return res.status(400).json({ error: 'Password must be at least 8 characters' });
  const auth = { username: username.trim(), ...hashPassword(password) };
  try {
    fs.writeFileSync(AUTH_FILE, JSON.stringify(auth), { mode: 0o600, flag: 'wx' });
  } catch (e) {
    if (e.code === 'EEXIST') return res.status(409).json({ error: 'Already set up' });
    return res.status(500).json({ error: `Can't write ${AUTH_FILE} (${e.code}). Check that ${DATA_DIR} is writable.` });
  }
  console.log(`Account "${auth.username}" created.`);
  startSession(req, res, auth);
  res.json({ ok: true });
});

app.post('/api/login', (req, res) => {
  const { auth, error } = loadAuth();
  if (error) return res.status(500).json({ error });
  if (!auth) return res.status(409).json({ error: 'Setup required' });
  if (tooManyFailures(req.ip)) return res.status(429).json({ error: 'Too many attempts, try again later' });
  const { username = '', password = '' } = req.body || {};
  if (!verifyPassword(auth, String(username), String(password))) {
    recordFailure(req.ip);
    return res.status(401).json({ error: 'Invalid username or password' });
  }
  failures.delete(req.ip);
  startSession(req, res, auth);
  res.json({ ok: true });
});

app.post('/api/logout', (req, res) => {
  setCookie(req, res, 'yt_sess', '', 0);
  res.json({ ok: true });
});

// Everything below requires an app login.
app.use((req, res, next) => {
  if (currentUser(req)) return next();
  if (req.path.startsWith('/api/')) return res.status(401).json({ error: 'Not logged in' });
  res.redirect('/');
});

// --- YouTube link ---
// youtube.readonly is needed to read processing status of uploaded videos.
const SCOPES = ['https://www.googleapis.com/auth/youtube.upload', 'https://www.googleapis.com/auth/youtube.readonly'];
const canReadStatus = () => String(oauth.credentials?.scope || '').includes('youtube.readonly');

app.get('/auth', (req, res) => {
  const state = crypto.randomBytes(16).toString('hex');
  const ru = redirectUri(req);
  setCookie(req, res, 'yt_oauth', sign({ state, ru, exp: Date.now() + 10 * 60e3 }), 600);
  res.redirect(oauth.generateAuthUrl({
    access_type: 'offline',
    prompt: 'consent',
    scope: SCOPES,
    redirect_uri: ru,
    state,
  }));
});

app.get('/oauth2callback', async (req, res) => {
  const st = unsign(parseCookies(req).yt_oauth);
  setCookie(req, res, 'yt_oauth', '', 0);
  if (!st || st.state !== req.query.state) return res.status(400).send('OAuth state mismatch. <a href="/">Back</a>');
  if (req.query.error) return res.status(400).send(`Google sign-in cancelled: ${String(req.query.error).replace(/[<>&]/g, '')}. <a href="/">Back</a>`);
  try {
    const { tokens } = await oauth.getToken({ code: String(req.query.code), redirect_uri: st.ru });
    oauth.setCredentials(tokens);
    saveTokens(tokens);
    res.redirect('/');
  } catch (e) {
    res.status(400).send(`Google auth failed: ${String(e.message).replace(/[<>&]/g, '')}. <a href="/">Back</a>`);
  }
});

app.post('/api/youtube/unlink', (_req, res) => {
  oauth.setCredentials({});
  fs.rmSync(TOKEN_PATH, { force: true });
  res.json({ ok: true });
});

app.get('/api/status', (_req, res) => {
  res.json({
    linked: Boolean(oauth.credentials?.refresh_token || oauth.credentials?.access_token),
    canReadStatus: canReadStatus(),
    configured: Boolean(GOOGLE_CLIENT_ID && GOOGLE_CLIENT_SECRET),
    defaultPrivacy: DEFAULT_PRIVACY,
  });
});

// --- Files ---
app.get('/api/files', async (req, res) => {
  try {
    const { abs, rel } = await resolveInRoot(req.query.dir || '');
    const entries = await fsp.readdir(abs, { withFileTypes: true });
    const items = [];
    for (const e of entries) {
      if (e.name.startsWith('.')) continue;
      const childRel = rel ? `${rel}/${e.name}` : e.name;
      let st;
      try {
        const r = await resolveInRoot(childRel);
        st = await fsp.stat(r.abs);
      } catch { continue; } // broken or escaping symlink
      if (st.isDirectory()) items.push({ type: 'dir', name: e.name, path: childRel, mtime: st.mtimeMs });
      else if (st.isFile() && VIDEO_EXT.has(path.extname(e.name).toLowerCase())) {
        items.push({ type: 'file', name: e.name, path: childRel, size: st.size, mtime: st.mtimeMs });
      }
    }
    items.sort((a, b) => (a.type !== b.type ? (a.type === 'dir' ? -1 : 1)
      : a.type === 'dir' ? a.name.localeCompare(b.name, undefined, { numeric: true }) : b.mtime - a.mtime));
    res.json({ dir: rel, items });
  } catch (e) {
    res.status(e.message === 'Invalid path' || e.code === 'ENOENT' ? 400 : 500).json({ error: e.code === 'ENOENT' ? 'Folder not found' : e.message });
  }
});

// --- Upload ---
app.post('/api/upload', async (req, res) => {
  const { file, title, description = '', privacy = DEFAULT_PRIVACY, madeForKids = false } = req.body || {};
  let target, st;
  try {
    target = await resolveInRoot(String(file || ''));
    st = await fsp.stat(target.abs);
    if (!st.isFile()) throw new Error();
  } catch {
    return res.status(400).json({ error: 'File not found' });
  }
  if (!String(title || '').trim()) return res.status(400).json({ error: 'Title required' });
  if (!PRIVACY_VALUES.includes(privacy)) return res.status(400).json({ error: 'Bad privacy value' });

  const id = crypto.randomUUID();
  const job = { id, file: target.rel, status: 'uploading', bytes: 0, total: st.size };
  jobs.set(id, job);
  res.json({ id });

  try {
    const r = await youtube.videos.insert({
      part: ['snippet', 'status'],
      requestBody: {
        snippet: { title: String(title).trim().slice(0, 100), description: String(description).slice(0, 5000) },
        status: { privacyStatus: privacy, selfDeclaredMadeForKids: Boolean(madeForKids) },
      },
      media: { body: fs.createReadStream(target.abs) },
    }, { onUploadProgress: (e) => { job.bytes = e.bytesRead; } });
    Object.assign(job, { bytes: st.size, videoId: r.data.id });
  } catch (e) {
    Object.assign(job, { status: 'error', error: e.errors?.[0]?.message || e.message });
    return;
  }
  trackProcessing(job);
});

// After upload, YouTube still has to process the video. Poll until it's processed, failed or we give up.
const POLL_MS = 10e3;
const POLL_MAX_MS = 3 * 3600e3;
async function trackProcessing(job) {
  if (!canReadStatus()) {
    Object.assign(job, { status: 'uploaded', note: 'Reconnect YouTube to see processing status' });
    return;
  }
  job.status = 'processing';
  const started = Date.now();
  while (Date.now() - started < POLL_MAX_MS) {
    try {
      const r = await youtube.videos.list({ part: ['status', 'processingDetails'], id: [job.videoId] });
      const v = r.data.items?.[0];
      if (!v) {
        Object.assign(job, { status: 'error', error: 'Video not found on YouTube (deleted?)' });
        return;
      }
      const us = v.status?.uploadStatus;
      const pd = v.processingDetails || {};
      const prog = pd.processingProgress || {};
      job.processing = {
        partsTotal: Number(prog.partsTotal) || 0,
        partsProcessed: Number(prog.partsProcessed) || 0,
        timeLeftMs: prog.timeLeftMs != null ? Number(prog.timeLeftMs) : null,
      };
      if (us === 'processed' || pd.processingStatus === 'succeeded') {
        job.status = 'done';
        return;
      }
      if (['failed', 'rejected', 'deleted'].includes(us) || ['failed', 'terminated'].includes(pd.processingStatus)) {
        const reason = v.status?.failureReason || v.status?.rejectionReason || pd.processingFailureReason || us || pd.processingStatus;
        Object.assign(job, { status: 'error', error: `YouTube processing ${us || pd.processingStatus}: ${reason}` });
        return;
      }
    } catch (e) {
      const msg = e.errors?.[0]?.message || e.message;
      if (e.code === 403) {
        Object.assign(job, { status: 'uploaded', note: 'Reconnect YouTube to see processing status' });
        return;
      }
      job.note = `Status check failed, retrying: ${msg}`;
    }
    await new Promise((r) => setTimeout(r, POLL_MS));
  }
  Object.assign(job, { status: 'uploaded', note: 'Still processing after 3h, check YouTube Studio' });
}

app.get('/api/jobs', (_req, res) => res.json([...jobs.values()].reverse()));

app.listen(PORT, () => {
  console.log(`YT uploader on :${PORT}  videos=${VIDEO_DIR}  data=${DATA_DIR}  defaultPrivacy=${DEFAULT_PRIVACY}`);
  const st = loadAuth();
  if (st.error) console.error(st.error);
  else if (!st.auth) console.log('No account yet: open the app to create one.');
});
