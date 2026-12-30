// Owner admin login (email one-time code) + protected admin data.
// No Cloudflare Zero Trust / Access required. Session secret lives only in
// the Cloudflare Pages secret ADMIN_SESSION_SECRET (never in this repo).
const ADMIN_EMAIL = 'pasi@kestandyork.com';
const COOKIE = 'crc_admin_session';
const SESSION_SECONDS = 7 * 24 * 60 * 60;
const CODE_SECONDS = 10 * 60;

function json(data, status = 200, extra = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', ...extra },
  });
}
const enc = new TextEncoder();
function b64url(bytes) {
  let s = '';
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
function b64urlDecode(str) {
  const s = str.replace(/-/g, '+').replace(/_/g, '/');
  const bin = atob(s + '='.repeat((4 - (s.length % 4)) % 4));
  return Uint8Array.from(bin, c => c.charCodeAt(0));
}
function timingSafeEqual(a, b) {
  const x = enc.encode(String(a)), y = enc.encode(String(b));
  let diff = x.length ^ y.length;
  const n = Math.max(x.length, y.length);
  for (let i = 0; i < n; i++) diff |= (x[i % x.length] || 0) ^ (y[i % y.length] || 0);
  return diff === 0;
}
async function sha256Hex(text) {
  const digest = await crypto.subtle.digest('SHA-256', enc.encode(text));
  return [...new Uint8Array(digest)].map(b => b.toString(16).padStart(2, '0')).join('');
}
async function hmac(secret, message) {
  const key = await crypto.subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const sig = await crypto.subtle.sign('HMAC', key, enc.encode(message));
  return b64url(new Uint8Array(sig));
}
async function makeSession(env) {
  const payload = b64url(enc.encode(JSON.stringify({ sub: ADMIN_EMAIL, exp: Math.floor(Date.now() / 1000) + SESSION_SECONDS })));
  return payload + '.' + (await hmac(env.ADMIN_SESSION_SECRET, payload));
}
async function validSession(request, env) {
  if (!env.ADMIN_SESSION_SECRET) return false;
  const cookie = request.headers.get('Cookie') || '';
  const match = cookie.match(new RegExp('(?:^|;\\s*)' + COOKIE + '=([^;]+)'));
  if (!match) return false;
  const [payload, sig] = match[1].split('.');
  if (!payload || !sig) return false;
  const expected = await hmac(env.ADMIN_SESSION_SECRET, payload);
  if (!timingSafeEqual(sig, expected)) return false;
  try {
    const data = JSON.parse(new TextDecoder().decode(b64urlDecode(payload)));
    return data.sub === ADMIN_EMAIL && data.exp > Math.floor(Date.now() / 1000);
  } catch { return false; }
}
async function isAdmin(request, env) {
  const accessEmail = (request.headers.get('Cf-Access-Authenticated-User-Email') || '').toLowerCase();
  if (accessEmail === ADMIN_EMAIL) return true;
  return validSession(request, env);
}
function csrfOk(request) {
  if (request.headers.get('X-Requested-With') !== 'fetch') return false;
  const origin = request.headers.get('Origin');
  if (origin && origin !== new URL(request.url).origin) return false;
  return true;
}
async function ensureTables(env) {
  await env.DB.prepare(`CREATE TABLE IF NOT EXISTS admin_codes (
    id TEXT PRIMARY KEY, email TEXT NOT NULL, code_hash TEXT NOT NULL, salt TEXT NOT NULL,
    expires_at TEXT NOT NULL, attempts INTEGER NOT NULL DEFAULT 0,
    used_at TEXT, created_at TEXT NOT NULL)`).run();
  await env.DB.prepare('CREATE TABLE IF NOT EXISTS rate_limits (key TEXT PRIMARY KEY, count INTEGER, window_start INTEGER)').run();
}
// Max 5 code requests per hour per bucket (IP and email), using the
// existing rate_limits schema (key / count / window_start).
async function rateLimited(env, bucket) {
  const now = Math.floor(Date.now() / 1000);
  const win = now - (now % 3600);
  const key = bucket + ':' + win;
  await env.DB.prepare('INSERT INTO rate_limits (key, count, window_start) VALUES (?, 1, ?) ON CONFLICT(key) DO UPDATE SET count = count + 1')
    .bind(key, win).run();
  const row = await env.DB.prepare('SELECT count FROM rate_limits WHERE key = ?').bind(key).first();
  return (row?.count || 0) > 5;
}
function stripSensitive(row) {
  const out = { ...row };
  for (const k of Object.keys(out)) {
    if (/date_of_birth|^dob$|sin|card|bank|account_number|routing|transit|institution|password/i.test(k)) delete out[k];
  }
  return out;
}

async function requestCode(request, env) {
  if (!csrfOk(request)) return json({ ok: false, error: 'Invalid request.' }, 403);
  if (!env.ADMIN_SESSION_SECRET) return json({ ok: false, error: 'Admin login is not configured yet.' }, 503);
  let body = {};
  try { body = await request.json(); } catch {}
  const email = String(body.email || '').trim().toLowerCase();
  await ensureTables(env);
  const ip = request.headers.get('CF-Connecting-IP') || 'unknown';
  const ipLimited = await rateLimited(env, 'admin-code-ip:' + ip);
  const generic = json({ ok: true, message: 'If that email is authorized, a code has been sent.' });
  if (ipLimited) return json({ ok: false, error: 'Too many code requests. Please try again in an hour.' }, 429);
  if (email !== ADMIN_EMAIL) {
    await sha256Hex('dummy:' + email); // keep timing similar; no code is created or sent
    return generic;
  }
  if (await rateLimited(env, 'admin-code-email:' + email)) {
    return json({ ok: false, error: 'Too many code requests. Please try again in an hour.' }, 429);
  }
  let n;
  const buf = new Uint32Array(1);
  do { crypto.getRandomValues(buf); n = buf[0]; } while (n >= 4294000000);
  const code = String(n % 1000000).padStart(6, '0');
  const salt = b64url(crypto.getRandomValues(new Uint8Array(16)));
  const codeHash = await sha256Hex(salt + ':' + code);
  const now = new Date();
  await env.DB.prepare('UPDATE admin_codes SET used_at = ? WHERE email = ? AND used_at IS NULL')
    .bind(now.toISOString(), email).run();
  const id = crypto.randomUUID();
  await env.DB.prepare('INSERT INTO admin_codes (id, email, code_hash, salt, expires_at, attempts, created_at) VALUES (?, ?, ?, ?, ?, 0, ?)')
    .bind(id, email, codeHash, salt, new Date(now.getTime() + CODE_SECONDS * 1000).toISOString(), now.toISOString()).run();
  try {
    if (!env.NOTIFY) throw new Error('notify binding missing');
    const res = await env.NOTIFY.fetch('https://notify/send', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        subject: 'Your Canada Rebate Centre admin code',
        text: 'Your Canada Rebate Centre admin sign-in code is: ' + code + '\n\nIt expires in 10 minutes and can be used once. If you did not request this code, ignore this email.',
      }),
    });
    if (!res.ok) throw new Error('notify failed');
  } catch {
    await env.DB.prepare('UPDATE admin_codes SET used_at = ? WHERE id = ?').bind(new Date().toISOString(), id).run();
    return json({ ok: false, error: 'Could not send the code. Please try again.' }, 502);
  }
  return generic;
}

async function verifyCode(request, env) {
  if (!csrfOk(request)) return json({ ok: false, error: 'Invalid request.' }, 403);
  if (!env.ADMIN_SESSION_SECRET) return json({ ok: false, error: 'Admin login is not configured yet.' }, 503);
  let body = {};
  try { body = await request.json(); } catch {}
  const email = String(body.email || '').trim().toLowerCase();
  const code = String(body.code || '').trim();
  const invalid = json({ ok: false, error: 'Invalid or expired code.' }, 401);
  if (email !== ADMIN_EMAIL || !/^\d{6}$/.test(code)) return invalid;
  await ensureTables(env);
  const row = await env.DB.prepare(
    'SELECT * FROM admin_codes WHERE email = ? AND used_at IS NULL ORDER BY created_at DESC LIMIT 1')
    .bind(email).first();
  if (!row) return invalid;
  if (row.attempts >= 5 || new Date(row.expires_at).getTime() < Date.now()) {
    await env.DB.prepare('UPDATE admin_codes SET used_at = ? WHERE id = ?').bind(new Date().toISOString(), row.id).run();
    return invalid;
  }
  await env.DB.prepare('UPDATE admin_codes SET attempts = attempts + 1 WHERE id = ?').bind(row.id).run();
  const candidate = await sha256Hex(row.salt + ':' + code);
  if (!timingSafeEqual(candidate, row.code_hash)) {
    if (row.attempts + 1 >= 5) {
      await env.DB.prepare('UPDATE admin_codes SET used_at = ? WHERE id = ?').bind(new Date().toISOString(), row.id).run();
    }
    return invalid;
  }
  await env.DB.prepare('UPDATE admin_codes SET used_at = ? WHERE id = ?').bind(new Date().toISOString(), row.id).run();
  const session = await makeSession(env);
  return json({ ok: true, authenticated: true }, 200, {
    'Set-Cookie': COOKIE + '=' + session + '; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=' + SESSION_SECONDS,
  });
}

export async function onRequest(context) {
  const { request, env } = context;
  const url = new URL(request.url);
  const parts = context.params.path || [];
  const sub = Array.isArray(parts) ? parts.join('/') : String(parts);
  try {
    if (sub === 'request-code' && request.method === 'POST') return requestCode(request, env);
    if (sub === 'verify-code' && request.method === 'POST') return verifyCode(request, env);
    if (sub === 'session' && request.method === 'GET') {
      return json({ ok: true, authenticated: await isAdmin(request, env) });
    }
    if (sub === 'logout' && request.method === 'POST') {
      if (!csrfOk(request)) return json({ ok: false, error: 'Invalid request.' }, 403);
      return json({ ok: true, authenticated: false }, 200, {
        'Set-Cookie': COOKIE + '=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0',
      });
    }
    if (!(await isAdmin(request, env))) {
      return json({ ok: false, error: 'Admin sign-in required.' }, 401);
    }
    if (sub === '' && request.method === 'GET') {
      const [apps, jobs, auths] = await Promise.all([
        env.DB.prepare('SELECT * FROM applications ORDER BY created_at DESC LIMIT 500').all(),
        env.DB.prepare('SELECT * FROM contractor_jobs ORDER BY created_at DESC LIMIT 500').all(),
        env.DB.prepare('SELECT * FROM payment_authorizations ORDER BY created_at DESC LIMIT 500').all(),
      ]);
      return json({
        ok: true,
        applications: (apps.results || []).map(stripSensitive),
        jobs: (jobs.results || []).map(stripSensitive),
        authorizations: (auths.results || []).map(stripSensitive),
      });
    }
    if (sub === '' && request.method === 'DELETE') {
      if (!csrfOk(request)) return json({ ok: false, error: 'Invalid request.' }, 403);
      const tables = { applications: 'applications', jobs: 'contractor_jobs', authorizations: 'payment_authorizations' };
      const table = tables[url.searchParams.get('type')];
      const id = url.searchParams.get('id');
      if (!table || !id) return json({ ok: false, error: 'Missing record type or id.' }, 400);
      await env.DB.prepare('DELETE FROM ' + table + ' WHERE id = ?').bind(id).run();
      return json({ ok: true });
    }
    if (sub === 'status' && request.method === 'POST') { if (!csrfOk(request)) return json({ ok: false, error: 'Invalid request.' }, 403); let b = {}; try { b = await request.json(); } catch {} const allowed = ['Received — under review', 'Approved', 'Funded', 'Declined']; if (!b.id || !allowed.includes(b.status)) return json({ ok: false, error: 'Invalid status.' }, 400); try { await env.DB.prepare("ALTER TABLE applications ADD COLUMN status TEXT DEFAULT 'Received — under review'").run(); } catch {} await env.DB.prepare('UPDATE applications SET status = ? WHERE id = ?').bind(b.status, b.id).run(); return json({ ok: true, status: b.status }); } if (sub === 'test-records' && request.method === 'DELETE') {
      if (!csrfOk(request)) return json({ ok: false, error: 'Invalid request.' }, 403);
      const statements = [
        "DELETE FROM applications WHERE name LIKE 'TEST%' OR email = 'test@example.com'",
        "DELETE FROM contractor_jobs WHERE contractor_name LIKE 'TEST%' OR client_name LIKE 'TEST%' OR contractor_email = 'test@example.com' OR client_email = 'test@example.com'",
        "DELETE FROM payment_authorizations WHERE name LIKE 'TEST%' OR email = 'test@example.com'",
      ];
      for (const sql of statements) {
        try { await env.DB.prepare(sql).run(); } catch {}
      }
      return json({ ok: true });
    }
    return json({ ok: false, error: 'Not found.' }, 404);
  } catch (err) {
    return json({ ok: false, error: 'Admin request failed.' }, 500);
  }
}
