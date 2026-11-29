/**
 * Chaurasiya & Associates – API Worker
 * - Every /api/* request must carry a valid Cloudflare Access token (checked here, not just at the edge).
 * - Data is stored as one row per record in D1 (table: records).
 */

const KINDS = new Set(['clients', 'cases', 'tasks', 'docs', 'library', 'rooms', 'boards', 'settings']);
const ID_RE = /^[A-Za-z0-9_-]{1,64}$/;
const MAX_OPS = 45;              // D1 free plan allows a limited number of queries per request
const MAX_RECORD = 1_500_000;    // D1 rows are limited to about 2 MB
const MAX_BODY = 4_000_000;

const json = (obj, status = 200) =>
  new Response(JSON.stringify(obj), {
    status,
    headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' },
  });

/* ---------- Cloudflare Access token verification ---------- */
const b64urlToBytes = (s) => {
  s = s.replace(/-/g, '+').replace(/_/g, '/');
  s += '='.repeat((4 - (s.length % 4)) % 4);
  return Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
};
const b64urlToJson = (s) => JSON.parse(new TextDecoder().decode(b64urlToBytes(s)));

async function verifyAccessToken(token, env) {
  if (!token) throw new Error('missing token');
  const parts = token.split('.');
  if (parts.length !== 3) throw new Error('bad token');
  const header = b64urlToJson(parts[0]);
  const payload = b64urlToJson(parts[1]);
  if (header.alg !== 'RS256') throw new Error('bad alg');

  const certsRes = await fetch(`https://${env.TEAM_DOMAIN}/cdn-cgi/access/certs`, {
    cf: { cacheTtl: 3600, cacheEverything: true },
  });
  if (!certsRes.ok) throw new Error('cannot load certs');
  const certs = await certsRes.json();
  const jwk = (certs.keys || []).find((k) => k.kid === header.kid);
  if (!jwk) throw new Error('unknown key');

  const key = await crypto.subtle.importKey(
    'jwk', jwk, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']);
  const ok = await crypto.subtle.verify(
    'RSASSA-PKCS1-v1_5', key, b64urlToBytes(parts[2]),
    new TextEncoder().encode(parts[0] + '.' + parts[1]));
  if (!ok) throw new Error('bad signature');

  const aud = Array.isArray(payload.aud) ? payload.aud : [payload.aud];
  if (!aud.includes(env.POLICY_AUD)) throw new Error('bad audience');
  if (payload.iss !== `https://${env.TEAM_DOMAIN}`) throw new Error('bad issuer');
  if (!payload.exp || payload.exp * 1000 < Date.now()) throw new Error('expired');
  return payload.email || payload.sub || 'unknown';
}

/* ---------- Handlers ---------- */
async function getData(env) {
  const { results } = await env.DB.prepare('SELECT kind, id, data FROM records').all();
  return json({ records: results });
}

async function postSync(req, env, email) {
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
    ).bind(u.kind, String(u.id), u.data, now, email));
  }
  for (const d of deletes) {
    if (!KINDS.has(d.kind) || !ID_RE.test(String(d.id))) return json({ error: 'Invalid record' }, 400);
    stmts.push(env.DB.prepare('DELETE FROM records WHERE kind = ?1 AND id = ?2').bind(d.kind, String(d.id)));
  }
  if (stmts.length) await env.DB.batch(stmts);
  return json({ ok: true });
}

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    if (!url.pathname.startsWith('/api/')) return new Response('Not found', { status: 404 });

    // Same-origin only for writes (CSRF defence in depth)
    if (req.method !== 'GET') {
      const origin = req.headers.get('Origin');
      if (origin && new URL(origin).host !== url.host) return json({ error: 'Forbidden' }, 403);
      if (!(req.headers.get('Content-Type') || '').includes('application/json'))
        return json({ error: 'Content-Type must be application/json' }, 415);
    }

    // Authentication: fail closed
    let email;
    if (env.ALLOW_INSECURE_DEV === 'true') {
      email = 'dev@localhost'; // only set in .dev.vars for local testing
    } else {
      if (!env.TEAM_DOMAIN || !env.POLICY_AUD) return json({ error: 'Cloudflare Access is not configured yet' }, 503);
      try {
        email = await verifyAccessToken(req.headers.get('Cf-Access-Jwt-Assertion'), env);
      } catch {
        return json({ error: 'Unauthorized' }, 401);
      }
    }

    try {
      if (url.pathname === '/api/me' && req.method === 'GET') return json({ email });
      if (url.pathname === '/api/data' && req.method === 'GET') return await getData(env);
      if (url.pathname === '/api/sync' && req.method === 'POST') return await postSync(req, env, email);
      return json({ error: 'Not found' }, 404);
    } catch (e) {
      return json({ error: 'Server error' }, 500);
    }
  },
};
