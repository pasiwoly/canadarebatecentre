// Customer portal login (email one-time code) + scoped customer data.
// Session secret lives only in the Cloudflare Pages secret
// PORTAL_SESSION_SECRET (never in this repo). Codes are stored hashed only.
const COOKIE = 'crc_portal_session';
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
async function makeSession(env, email) {
  const payload = b64url(enc.encode(JSON.stringify({ sub: email, scope: 'portal', exp: Math.floor(Date.now() / 1000) + SESSION_SECONDS })));
  return payload + '.' + (await hmac(env.PORTAL_SESSION_SECRET, payload));
}
async function sessionEmail(request, env) {
  if (!env.PORTAL_SESSION_SECRET) return null;
  const cookie = request.headers.get('Cookie') || '';
  const match = cookie.match(new RegExp('(?:^|;\\s*)' + COOKIE + '=([^;]+)'));
  if (!match) return null;
  const [payload, sig] = match[1].split('.');
  if (!payload || !sig) return null;
  const expected = await hmac(env.PORTAL_SESSION_SECRET, payload);
  if (!timingSafeEqual(sig, expected)) return null;
  try {
    const data = JSON.parse(new TextDecoder().decode(b64urlDecode(payload)));
    if (data.scope !== 'portal' || data.exp <= Math.floor(Date.now() / 1000)) return null;
    return String(data.sub || '').toLowerCase() || null;
  } catch { return null; }
}
function csrfOk(request) {
  if (request.headers.get('X-Requested-With') !== 'fetch') return false;
  const origin = request.headers.get('Origin');
  if (origin && origin !== new URL(request.url).origin) return false;
  return true;
}
async function ensureTables(env) {
  await env.DB.prepare(`CREATE TABLE IF NOT EXISTS portal_codes (
    id TEXT PRIMARY KEY, email TEXT NOT NULL, code_hash TEXT NOT NULL, salt TEXT NOT NULL,
    expires_at TEXT NOT NULL, attempts INTEGER NOT NULL DEFAULT 0,
    used_at TEXT, created_at TEXT NOT NULL)`).run();
  await env.DB.prepare('CREATE TABLE IF NOT EXISTS rate_limits (key TEXT PRIMARY KEY, count INTEGER, window_start INTEGER)').run();
}
async function rateLimited(env, bucket) {
  const now = Math.floor(Date.now() / 1000);
  const win = now - (now % 3600);
  const key = bucket + ':' + win;
  await env.DB.prepare('INSERT INTO rate_limits (key, count, window_start) VALUES (?, 1, ?) ON CONFLICT(key) DO UPDATE SET count = count + 1')
    .bind(key, win).run();
  const row = await env.DB.prepare('SELECT count FROM rate_limits WHERE key = ?').bind(key).first();
  return (row?.count || 0) > 5;
}
async function accountExists(env, email) {
  const app = await env.DB.prepare('SELECT id FROM applications WHERE lower(email) = ? LIMIT 1').bind(email).first();
  if (app) return true;
  const auth = await env.DB.prepare('SELECT id FROM payment_authorizations WHERE lower(email) = ? LIMIT 1').bind(email).first();
  return !!auth;
}

async function requestCode(request, env) {
  if (!csrfOk(request)) return json({ ok: false, error: 'Invalid request.' }, 403);
  if (!env.PORTAL_SESSION_SECRET) return json({ ok: false, error: 'Customer login is not configured yet.' }, 503);
  let body = {};
  try { body = await request.json(); } catch {}
  const email = String(body.email || '').trim().toLowerCase();
  const generic = json({ ok: true, message: 'If an account exists for that email, a code has been sent.' });
  await ensureTables(env);
  const ip = request.headers.get('CF-Connecting-IP') || 'unknown';
  if (await rateLimited(env, 'portal-code-ip:' + ip)) {
    return json({ ok: false, error: 'Too many code requests. Please try again in an hour.' }, 429);
  }
  if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email) || !(await accountExists(env, email))) {
    await sha256Hex('dummy:' + email); // similar timing; no code is created or sent
    return generic;
  }
  if (await rateLimited(env, 'portal-code-email:' + email)) {
    return json({ ok: false, error: 'Too many code requests. Please try again in an hour.' }, 429);
  }
  let n;
  const buf = new Uint32Array(1);
  do { crypto.getRandomValues(buf); n = buf[0]; } while (n >= 4294000000);
  const code = String(n % 1000000).padStart(6, '0');
  const salt = b64url(crypto.getRandomValues(new Uint8Array(16)));
  const codeHash = await sha256Hex(salt + ':' + code);
  const now = new Date();
  await env.DB.prepare('UPDATE portal_codes SET used_at = ? WHERE email = ? AND used_at IS NULL')
    .bind(now.toISOString(), email).run();
  const id = crypto.randomUUID();
  await env.DB.prepare('INSERT INTO portal_codes (id, email, code_hash, salt, expires_at, attempts, created_at) VALUES (?, ?, ?, ?, ?, 0, ?)')
    .bind(id, email, codeHash, salt, new Date(now.getTime() + CODE_SECONDS * 1000).toISOString(), now.toISOString()).run();
  try {
    if (!env.NOTIFY) throw new Error('notify binding missing');
    const res = await env.NOTIFY.fetch('https://notify/send', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        to: email,
        subject: 'Your Canada Rebate Centre sign-in code',
        text: 'Your Canada Rebate Centre customer portal sign-in code is: ' + code + '\n\nIt expires in 10 minutes and can be used once. If you did not request this code, ignore this email.',
      }),
    });
    if (!res.ok) throw new Error('notify failed');
  } catch {
    await env.DB.prepare('UPDATE portal_codes SET used_at = ? WHERE id = ?').bind(new Date().toISOString(), id).run();
    return json({ ok: false, error: 'Could not send the code. Please try again.' }, 502);
  }
  return generic;
}

async function verifyCode(request, env) {
  if (!csrfOk(request)) return json({ ok: false, error: 'Invalid request.' }, 403);
  if (!env.PORTAL_SESSION_SECRET) return json({ ok: false, error: 'Customer login is not configured yet.' }, 503);
  let body = {};
  try { body = await request.json(); } catch {}
  const email = String(body.email || '').trim().toLowerCase();
  const code = String(body.code || '').trim();
  const invalid = json({ ok: false, error: 'Invalid or expired code.' }, 401);
  if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email) || !/^\d{6}$/.test(code)) return invalid;
  await ensureTables(env);
  const row = await env.DB.prepare(
    'SELECT * FROM portal_codes WHERE email = ? AND used_at IS NULL ORDER BY created_at DESC LIMIT 1')
    .bind(email).first();
  if (!row) return invalid;
  if (row.attempts >= 5 || new Date(row.expires_at).getTime() < Date.now()) {
    await env.DB.prepare('UPDATE portal_codes SET used_at = ? WHERE id = ?').bind(new Date().toISOString(), row.id).run();
    return invalid;
  }
  await env.DB.prepare('UPDATE portal_codes SET attempts = attempts + 1 WHERE id = ?').bind(row.id).run();
  const candidate = await sha256Hex(row.salt + ':' + code);
  if (!timingSafeEqual(candidate, row.code_hash)) {
    if (row.attempts + 1 >= 5) {
      await env.DB.prepare('UPDATE portal_codes SET used_at = ? WHERE id = ?').bind(new Date().toISOString(), row.id).run();
    }
    return invalid;
  }
  await env.DB.prepare('UPDATE portal_codes SET used_at = ? WHERE id = ?').bind(new Date().toISOString(), row.id).run();
  const session = await makeSession(env, email);
  return json({ ok: true, authenticated: true }, 200, {
    'Set-Cookie': COOKIE + '=' + session + '; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=' + SESSION_SECONDS,
  });
}

async function customerData(env, email) {
  const [apps, auths, jobs] = await Promise.all([
    env.DB.prepare('SELECT * FROM applications WHERE lower(email) = ? ORDER BY created_at DESC LIMIT 50').bind(email).all(),
    env.DB.prepare('SELECT * FROM payment_authorizations WHERE lower(email) = ? ORDER BY created_at DESC LIMIT 50').bind(email).all(),
    env.DB.prepare('SELECT * FROM contractor_jobs WHERE lower(client_email) = ? ORDER BY created_at DESC LIMIT 50').bind(email).all(),
  ]);
  const applications = (apps.results || []).map(r => ({
    id: r.id, created_at: r.created_at, name: r.name, email: r.email,
    address: r.address || r.property_address || null,
    rebate_amount: r.rebate_amount ?? null,
    amount_financed: r.amount_financed ?? null,
    monthly_payment: r.monthly_payment ?? null,
    term_months: r.term_months ?? null,
    status: r.status || 'Received — under review',
  }));
  const tokens = new Set((apps.results || []).map(r => r.contractor_job_token || r.job_token || r.token).filter(Boolean));
  let jobRows = jobs.results || [];
  if (tokens.size) {
    const all = await env.DB.prepare('SELECT * FROM contractor_jobs ORDER BY created_at DESC LIMIT 500').all();
    const extra = (all.results || []).filter(r => tokens.has(r.token));
    const seen = new Set(jobRows.map(r => r.id));
    jobRows = jobRows.concat(extra.filter(r => !seen.has(r.id)));
  }
  return {
    ok: true,
    email,
    applications,
    authorizations: (auths.results || []).map(r => ({
      id: r.id, created_at: r.created_at, name: r.name, amount: r.amount ?? null,
      charge_authorization: !!r.charge_authorization,
      pad_authorization: !!r.pad_authorization,
    })),
    jobs: jobRows.map(r => ({
      id: r.id, created_at: r.created_at,
      company: r.contractor_name || r.business_name || r.company || null,
      client_name: r.client_name || null,
      address: r.job_address || r.address || r.client_address || r.property_address || null,
      rebate_amount: r.rebate_amount ?? r.amount ?? null,
    })),
  };
}

export async function onRequest(context) {
  const { request, env } = context;
  const parts = context.params.path || [];
  const sub = Array.isArray(parts) ? parts.join('/') : String(parts);
  try {
    if (sub === 'request-code' && request.method === 'POST') return requestCode(request, env);
    if (sub === 'verify-code' && request.method === 'POST') return verifyCode(request, env);
    if (sub === 'session' && request.method === 'GET') {
      const email = await sessionEmail(request, env);
      return json({ ok: true, authenticated: !!email, email: email || null });
    }
    if (sub === 'logout' && request.method === 'POST') {
      if (!csrfOk(request)) return json({ ok: false, error: 'Invalid request.' }, 403);
      return json({ ok: true, authenticated: false }, 200, {
        'Set-Cookie': COOKIE + '=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0',
      });
    }
    if (sub === 'data' && request.method === 'GET') {
      const email = await sessionEmail(request, env);
      if (!email) return json({ ok: false, error: 'Sign-in required.' }, 401);
      return json(await customerData(env, email));
    }
    return json({ ok: false, error: 'Not found.' }, 404);
  } catch (err) {
    return json({ ok: false, error: 'Portal request failed.' }, 500);
  }
}
