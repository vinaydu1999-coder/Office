/**
 * Chaurasiya & Associates – API Worker
 *
 * Sign-in with a user ID and password.
 *  - Passwords are stored only as salted PBKDF2-SHA256 hashes in D1 (table: users).
 *  - First start: sign in once with the ADMIN_USERNAME / ADMIN_PASSWORD secrets. That creates the
 *    first administrator, who must then choose their own password.
 *  - Repeated wrong passwords lock the account (and the IP address) for 15 minutes.
 *  - A signed, HttpOnly session cookie is issued. Changing a password ends all older sessions.
 *
 * Required secrets (Cloudflare dashboard): SESSION_SECRET, ADMIN_USERNAME, ADMIN_PASSWORD
 * Optional variable (wrangler.toml): PBKDF2_ITERATIONS (default 100000, maximum 100000)
 */

const KINDS = new Set(['clients', 'cases', 'tasks', 'docs', 'library', 'rooms', 'boards', 'settings']);
const ID_RE = /^[A-Za-z0-9_-]{1,64}$/;
const USER_RE = /^[a-z0-9._-]{3,32}$/;
const MAX_OPS = 45;              // D1 free plan allows a limited number of queries per request
const MAX_RECORD = 1_500_000;    // D1 rows are limited to about 2 MB
const MAX_BODY = 4_000_000;
const MIN_PW = 10;
const MAX_PW = 200;
const LOCK_MS = 15 * 60 * 1000;
const COOKIE = '__Host-cna';
const SESSION_SECONDS = 7 * 24 * 3600;

const json = (obj, status = 200, extra = {}) =>
  new Response(JSON.stringify(obj), {
    status,
    headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', ...extra },
  });

/* ---------- Encoding helpers ---------- */
const enc = new TextEncoder();
const b64urlToBytes = (s) => {
  s = s.replace(/-/g, '+').replace(/_/g, '/');
  s += '='.repeat((4 - (s.length % 4)) % 4);
  return Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
};
const bytesToB64url = (buf) => {
  let s = '';
  new Uint8Array(buf).forEach((b) => (s += String.fromCharCode(b)));
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
};
const b64urlToJson = (s) => JSON.parse(new TextDecoder().decode(b64urlToBytes(s)));

function timingEqual(a, b) {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i];
  return d === 0;
}
async function strEqual(a, b) {
  const [x, y] = await Promise.all([
    crypto.subtle.digest('SHA-256', enc.encode(a)),
    crypto.subtle.digest('SHA-256', enc.encode(b)),
  ]);
  return timingEqual(new Uint8Array(x), new Uint8Array(y));
}

/* ---------- Password hashing ---------- */
const iterations = (env) => {
  const n = parseInt(env.PBKDF2_ITERATIONS, 10);
  return Number.isFinite(n) && n >= 1000 && n <= 100000 ? n : 100000;
};

async function pbkdf2(password, salt, iter) {
  const key = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', salt, iterations: iter, hash: 'SHA-256' }, key, 256);
  return new Uint8Array(bits);
}

async function makeHash(password, env) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iter = iterations(env);
  const h = await pbkdf2(password, salt, iter);
  return `pbkdf2$${iter}$${bytesToB64url(salt)}$${bytesToB64url(h)}`;
}

async function verifyPassword(password, stored) {
  const [alg, iterStr, s, h] = String(stored).split('$');
  const iter = Number(iterStr);
  if (alg !== 'pbkdf2' || !(iter >= 1000 && iter <= 100000)) return false;
  const got = await pbkdf2(password, b64urlToBytes(s), iter);
  return timingEqual(got, b64urlToBytes(h));
}

function pwProblem(pw, username) {
  if (typeof pw !== 'string' || pw.length < MIN_PW) return `Password must be at least ${MIN_PW} characters.`;
  if (pw.length > MAX_PW) return 'Password is too long.';
  if (pw.toLowerCase().includes(username.toLowerCase())) return 'Password must not contain the user ID.';
  return '';
}

/* ---------- Tables (created automatically the first time) ---------- */
let tablesReady = false;
async function ensureTables(env) {
  if (tablesReady) return;
  await env.DB.batch([
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS users (
      username TEXT PRIMARY KEY, hash TEXT NOT NULL, role TEXT NOT NULL,
      ver INTEGER NOT NULL DEFAULT 1, must_change INTEGER NOT NULL DEFAULT 0, created INTEGER NOT NULL)`),
    env.DB.prepare('CREATE TABLE IF NOT EXISTS login_attempts (k TEXT PRIMARY KEY, n INTEGER NOT NULL, t INTEGER NOT NULL)'),
  ]);
  tablesReady = true;
}

/* ---------- Login throttling ---------- */
async function isLocked(env, keys) {
  const now = Date.now();
  for (const [k, max] of keys) {
    const r = await env.DB.prepare('SELECT n, t FROM login_attempts WHERE k = ?1').bind(k).first();
    if (r && r.n >= max && now - r.t < LOCK_MS) return true;
  }
  return false;
}
async function addFail(env, k) {
  await env.DB.prepare(
    `INSERT INTO login_attempts (k, n, t) VALUES (?1, 1, ?2)
     ON CONFLICT(k) DO UPDATE SET
       n = CASE WHEN ?2 - t >= ?3 THEN 1 ELSE n + 1 END,
       t = CASE WHEN ?2 - t >= ?3 THEN ?2 ELSE t END`
  ).bind(k, Date.now(), LOCK_MS).run();
}
const clearFails = (env, k) => env.DB.prepare('DELETE FROM login_attempts WHERE k = ?1').bind(k).run();

/* ---------- Session cookie (HMAC-signed) ---------- */
const hmacKey = (secret) =>
  crypto.subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify']);

async function makeSession(username, ver, env) {
  const payload = bytesToB64url(enc.encode(JSON.stringify({ u: username, v: ver, x: Math.floor(Date.now() / 1000) + SESSION_SECONDS })));
  const sig = await crypto.subtle.sign('HMAC', await hmacKey(env.SESSION_SECRET), enc.encode(payload));
  return payload + '.' + bytesToB64url(sig);
}

async function readSession(req, env) {
  const c = (req.headers.get('Cookie') || '').split(/;\s*/).find((x) => x.startsWith(COOKIE + '='));
  if (!c) return null;
  const [payload, sig] = c.slice(COOKIE.length + 1).split('.');
  if (!payload || !sig) return null;
  let ok = false;
  try {
    ok = await crypto.subtle.verify('HMAC', await hmacKey(env.SESSION_SECRET), b64urlToBytes(sig), enc.encode(payload));
  } catch { return null; }
  if (!ok) return null;
  let d;
  try { d = b64urlToJson(payload); } catch { return null; }
  if (!d.x || d.x * 1000 < Date.now()) return null;
  const row = await env.DB.prepare('SELECT username, role, ver, must_change FROM users WHERE username = ?1').bind(d.u).first();
  if (!row || row.ver !== d.v) return null; // deleted user or password changed => session ends
  return { username: row.username, role: row.role, mustChange: !!row.must_change };
}

const cookieHeader = (value, maxAge) =>
  `${COOKIE}=${value}; Path=/; Max-Age=${maxAge}; HttpOnly; Secure; SameSite=Lax`;

/* ---------- Auth handlers ---------- */
async function login(req, env) {
  if (!env.SESSION_SECRET) return json({ error: 'Sign-in is not configured yet (SESSION_SECRET is missing)' }, 503);
  await ensureTables(env);
  let body;
  try { body = await req.json(); } catch { return json({ error: 'Invalid request' }, 400); }
  const username = String(body.username || '').trim().toLowerCase();
  const password = String(body.password || '');
  const bad = () => json({ error: 'Wrong user ID or password' }, 401);
  if (!USER_RE.test(username) || !password || password.length > MAX_PW) return bad();

  const ip = req.headers.get('CF-Connecting-IP') || 'unknown';
  const uKey = 'u:' + username, iKey = 'ip:' + ip;
  if (await isLocked(env, [[uKey, 5], [iKey, 20]]))
    return json({ error: 'Too many failed attempts. Try again in 15 minutes.' }, 429);

  let user = await env.DB.prepare('SELECT username, hash, ver FROM users WHERE username = ?1').bind(username).first();
  let ok = false;
  if (user) {
    ok = await verifyPassword(password, user.hash);
  } else {
    // First start only: the very first sign-in uses the ADMIN_* secrets to create the first administrator
    const count = (await env.DB.prepare('SELECT COUNT(*) AS c FROM users').first()).c;
    if (count === 0 && env.ADMIN_USERNAME && env.ADMIN_PASSWORD) {
      const same =
        (await strEqual(username, String(env.ADMIN_USERNAME).trim().toLowerCase())) &&
        (await strEqual(password, String(env.ADMIN_PASSWORD)));
      if (same) {
        const hash = await makeHash(password, env);
        await env.DB.prepare(
          "INSERT INTO users (username, hash, role, ver, must_change, created) VALUES (?1, ?2, 'admin', 1, 1, ?3)"
        ).bind(username, hash, Date.now()).run();
        user = { username, ver: 1 };
        ok = true;
      }
    }
    if (!ok) await pbkdf2(password, crypto.getRandomValues(new Uint8Array(16)), iterations(env)); // keep timing similar
  }
  if (!ok) {
    await addFail(env, uKey);
    await addFail(env, iKey);
    return bad();
  }
  await clearFails(env, uKey);
  const token = await makeSession(user.username, user.ver, env);
  return json({ ok: true }, 200, { 'Set-Cookie': cookieHeader(token, SESSION_SECONDS) });
}

async function changePassword(req, env, user) {
  let body;
  try { body = await req.json(); } catch { return json({ error: 'Invalid request' }, 400); }
  const current = String(body.current || ''), next = String(body.next || '');
  const row = await env.DB.prepare('SELECT hash, ver FROM users WHERE username = ?1').bind(user.username).first();
  if (!row || !(await verifyPassword(current, row.hash))) return json({ error: 'Current password is wrong' }, 400);
  const prob = pwProblem(next, user.username);
  if (prob) return json({ error: prob }, 400);
  if (next === current) return json({ error: 'Choose a different password from the current one.' }, 400);
  const hash = await makeHash(next, env);
  await env.DB.prepare('UPDATE users SET hash = ?1, ver = ver + 1, must_change = 0 WHERE username = ?2').bind(hash, user.username).run();
  const token = await makeSession(user.username, row.ver + 1, env);
  return json({ ok: true }, 200, { 'Set-Cookie': cookieHeader(token, SESSION_SECONDS) });
}

/* ---------- User management (administrators only) ---------- */
async function listUsers(env) {
  const { results } = await env.DB.prepare('SELECT username, role, created FROM users ORDER BY created').all();
  return json({ users: results });
}

async function createUser(req, env) {
  let b;
  try { b = await req.json(); } catch { return json({ error: 'Invalid request' }, 400); }
  const username = String(b.username || '').trim().toLowerCase();
  const role = b.role === 'admin' ? 'admin' : 'advocate';
  if (!USER_RE.test(username)) return json({ error: 'User ID must be 3–32 characters: letters, numbers, . _ -' }, 400);
  const prob = pwProblem(String(b.password || ''), username);
  if (prob) return json({ error: prob }, 400);
  if (await env.DB.prepare('SELECT 1 AS x FROM users WHERE username = ?1').bind(username).first())
    return json({ error: 'That user ID already exists' }, 409);
  const hash = await makeHash(String(b.password), env);
  await env.DB.prepare(
    'INSERT INTO users (username, hash, role, ver, must_change, created) VALUES (?1, ?2, ?3, 1, 1, ?4)'
  ).bind(username, hash, role, Date.now()).run();
  return json({ ok: true });
}

async function resetUser(req, env) {
  let b;
  try { b = await req.json(); } catch { return json({ error: 'Invalid request' }, 400); }
  const username = String(b.username || '').trim().toLowerCase();
  const prob = pwProblem(String(b.password || ''), username);
  if (prob) return json({ error: prob }, 400);
  const hash = await makeHash(String(b.password), env);
  const r = await env.DB.prepare('UPDATE users SET hash = ?1, ver = ver + 1, must_change = 1 WHERE username = ?2').bind(hash, username).run();
  if (!r.meta.changes) return json({ error: 'User not found' }, 404);
  return json({ ok: true });
}

async function deleteUser(req, env, me) {
  let b;
  try { b = await req.json(); } catch { return json({ error: 'Invalid request' }, 400); }
  const username = String(b.username || '').trim().toLowerCase();
  if (username === me.username) return json({ error: 'You cannot delete your own account.' }, 400);
  const target = await env.DB.prepare('SELECT role FROM users WHERE username = ?1').bind(username).first();
  if (!target) return json({ error: 'User not found' }, 404);
  if (target.role === 'admin') {
    const n = (await env.DB.prepare("SELECT COUNT(*) AS c FROM users WHERE role = 'admin'").first()).c;
    if (n <= 1) return json({ error: 'You cannot delete the last administrator.' }, 400);
  }
  await env.DB.prepare('DELETE FROM users WHERE username = ?1').bind(username).run();
  return json({ ok: true });
}

/* ---------- Data handlers ---------- */
async function getData(env) {
  const { results } = await env.DB.prepare('SELECT kind, id, data FROM records').all();
  return json({ records: results });
}

async function postSync(req, env, who) {
  const text = await req.text();
  if (text.length > MAX_BODY) return json({ error: 'Request too large' }, 413);
  let body;
  try { body = JSON.parse(text); } catch { return json({ error: 'Invalid JSON' }, 400); }

  const upserts = Array.isArray(body.upserts) ? body.upserts : [];
  const deletes = Array.isArray(body.deletes) ? body.deletes : [];
  if (upserts.length + deletes.length > MAX_OPS) return json({ error: 'Too many changes in one request' }, 400);

  const now = Date.now();
  const stmts = [];
  for (const u of upserts) {
    if (!KINDS.has(u.kind) || !ID_RE.test(String(u.id)) || typeof u.data !== 'string')
      return json({ error: 'Invalid record' }, 400);
    if (u.data.length > MAX_RECORD)
      return json({ error: 'One record is too large to save (limit about 1.5 MB). If it is a sketch board, draw a smaller one.' }, 413);
    try { JSON.parse(u.data); } catch { return json({ error: 'Record is not valid JSON' }, 400); }
    stmts.push(env.DB.prepare(
      `INSERT INTO records (kind, id, data, updated, updated_by) VALUES (?1, ?2, ?3, ?4, ?5)
       ON CONFLICT(kind, id) DO UPDATE SET data = excluded.data, updated = excluded.updated, updated_by = excluded.updated_by`
    ).bind(u.kind, String(u.id), u.data, now, who));
  }
  for (const d of deletes) {
    if (!KINDS.has(d.kind) || !ID_RE.test(String(d.id))) return json({ error: 'Invalid record' }, 400);
    stmts.push(env.DB.prepare('DELETE FROM records WHERE kind = ?1 AND id = ?2').bind(d.kind, String(d.id)));
  }
  if (stmts.length) await env.DB.batch(stmts);
  return json({ ok: true });
}

/* ---------- Router ---------- */
export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    const p = url.pathname;
    if (!p.startsWith('/api/')) return new Response('Not found', { status: 404 });

    // Writes: same-origin only and JSON only (CSRF defence in depth)
    if (req.method !== 'GET') {
      const origin = req.headers.get('Origin');
      if (origin && new URL(origin).host !== url.host) return json({ error: 'Forbidden' }, 403);
      if (!(req.headers.get('Content-Type') || '').includes('application/json'))
        return json({ error: 'Content-Type must be application/json' }, 415);
    }

    try {
      if (p === '/api/login' && req.method === 'POST') return await login(req, env);
      if (p === '/api/logout' && req.method === 'POST') return json({ ok: true }, 200, { 'Set-Cookie': cookieHeader('', 0) });

      // Everything below needs a signed-in user (fail closed)
      let user;
      if (env.ALLOW_INSECURE_DEV === 'true') {
        await ensureTables(env);
        user = { username: 'dev', role: 'admin', mustChange: false }; // local testing only (.dev.vars)
      } else {
        if (!env.SESSION_SECRET) return json({ error: 'Sign-in is not configured yet (SESSION_SECRET is missing)' }, 503);
        await ensureTables(env);
        user = await readSession(req, env);
        if (!user) return json({ error: 'Please sign in' }, 401);
      }

      if (p === '/api/me' && req.method === 'GET')
        return json({ username: user.username, email: user.username, role: user.role, mustChange: user.mustChange });
      if (p === '/api/password' && req.method === 'POST') return await changePassword(req, env, user);

      if (user.mustChange) return json({ error: 'Please set your own password first' }, 403);

      if (p === '/api/data' && req.method === 'GET') return await getData(env);
      if (p === '/api/sync' && req.method === 'POST') return await postSync(req, env, user.username);

      if (p.startsWith('/api/users')) {
        if (user.role !== 'admin') return json({ error: 'Administrators only' }, 403);
        if (p === '/api/users' && req.method === 'GET') return await listUsers(env);
        if (p === '/api/users' && req.method === 'POST') return await createUser(req, env);
        if (p === '/api/users/reset' && req.method === 'POST') return await resetUser(req, env);
        if (p === '/api/users/delete' && req.method === 'POST') return await deleteUser(req, env, user);
      }
      return json({ error: 'Not found' }, 404);
    } catch (e) {
      return json({ error: 'Server error' }, 500);
    }
  },
};
