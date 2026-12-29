// Canada Rebate Centre secure form backend (Cloudflare Pages Functions + D1)
const TERMS_VERSION = "2026-12-29";
const OWNER_EMAIL = "pasi@kestandyork.com";
const json = (data, status = 200) => new Response(JSON.stringify(data), { status, headers: { "content-type": "application/json", "cache-control": "no-store" } });
const clean = (v, max = 500) => String(v ?? "").trim().slice(0, max);
const money = (v) => { const n = Number(String(v ?? "").replace(/[^0-9.]/g, "")); return Number.isFinite(n) ? n : 0; };
const isEmail = (v) => /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(v);
const truthy = (v) => v === true || v === "true" || v === "on" || v === 1 || v === "1";
const uid = () => crypto.randomUUID();
const token = () => { const b = new Uint8Array(24); crypto.getRandomValues(b); return [...b].map(x => x.toString(16).padStart(2, "0")).join(""); };
const SENSITIVE = /(^|_)(sin|card|cvc|cvv|bank|transit|institution|routing)(_|$)|social|expiry|account_?number/i;
function safePayload(body) { const out = {}; for (const [k, v] of Object.entries(body || {})) { if (SENSITIVE.test(k) || k === "website" || k === "company_website") continue; out[k] = typeof v === "string" ? clean(v, 1000) : v; } return out; }
async function ensureTables(db) {
  await db.batch([
    db.prepare("CREATE TABLE IF NOT EXISTS applications(id TEXT PRIMARY KEY,created_at TEXT,name TEXT,email TEXT,phone TEXT,date_of_birth TEXT,address TEXT,rebate_amount REAL,job_token TEXT,credit_consent INTEGER,terms_consent INTEGER,terms_version TEXT,ip TEXT,user_agent TEXT,payload TEXT)"),
    db.prepare("CREATE TABLE IF NOT EXISTS contractor_jobs(id TEXT PRIMARY KEY,token TEXT UNIQUE,created_at TEXT,contractor_name TEXT,contractor_email TEXT,contractor_phone TEXT,business_name TEXT,client_name TEXT,client_email TEXT,client_phone TEXT,job_address TEXT,amount REAL,work_description TEXT,terms_consent INTEGER,terms_version TEXT,ip TEXT,payload TEXT)"),
    db.prepare("CREATE TABLE IF NOT EXISTS payment_authorizations(id TEXT PRIMARY KEY,created_at TEXT,application_id TEXT,name TEXT,email TEXT,amount REAL,charge_authorization INTEGER,pad_authorization INTEGER,terms_version TEXT,ip TEXT,payload TEXT)"),
    db.prepare("CREATE TABLE IF NOT EXISTS rate_limits(key TEXT PRIMARY KEY,count INTEGER,window_start INTEGER)")
  ]);
}
async function rateLimited(db, ip, path) {
  const now = Math.floor(Date.now() / 1000), win = now - (now % 3600), key = ip + ":" + path + ":" + win;
  await db.prepare("INSERT INTO rate_limits(key,count,window_start) VALUES(?,1,?) ON CONFLICT(key) DO UPDATE SET count=count+1").bind(key, win).run();
  const row = await db.prepare("SELECT count FROM rate_limits WHERE key=?").bind(key).first();
  return row && row.count > 30;
}
async function notify(env, subject, name, amount, createdAt) {
  const mailer = env.NOTIFY || env.EMAIL;
  if (!mailer) return false;
  const text = subject + "\nName: " + name + "\nAmount: $" + Number(amount || 0).toFixed(2) + "\nTime: " + createdAt + "\nAdmin: https://canadarebatecentre.ca/admin\n";
  try { if (typeof mailer.send === "function") { await mailer.send({ to: OWNER_EMAIL, from: "notifications@canadarebatecentre.ca", subject, text }); return true; } const r = await mailer.fetch("https://notify/send", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ subject, text }) }); const detail = await r.text(); if (!r.ok) console.log("notification failed", r.status, detail); return r.ok ? true : ("HTTP " + r.status + " " + detail.slice(0, 300)); } catch (e) { console.log("notification failed", String(e && e.message || e)); return String(e && e.message || e); }
}
export async function onRequest(context) {
  const { request, env } = context;
  const url = new URL(request.url);
  const path = url.pathname.replace(/\/+$/, "") || "/api";
  if (!env.DB) return json({ ok: false, error: "Database is not configured yet. Please try again later." }, 503);
  const db = env.DB;
  const ip = request.headers.get("cf-connecting-ip") || "unknown";
  try { await ensureTables(db); } catch (e) { return json({ ok: false, error: "Database unavailable." }, 503); }
  if (request.method === "GET" && path === "/api/health") return json({ ok: true, service: "canadarebatecentre-api", terms_version: TERMS_VERSION, notify_bound: !!env.NOTIFY, notify_fetch: !!(env.NOTIFY && env.NOTIFY.fetch) });
  if (request.method === "GET" && path.startsWith("/api/job/")) {
    const t = decodeURIComponent(path.slice("/api/job/".length));
    if (!/^[a-f0-9]{32,64}$/i.test(t)) return json({ ok: false, error: "Invalid link." }, 400);
    const job = await db.prepare("SELECT client_name,client_email,client_phone,job_address,amount,work_description,contractor_name,business_name,created_at FROM contractor_jobs WHERE token=?").bind(t).first();
    if (!job) return json({ ok: false, error: "This link was not found." }, 404);
    return json({ ok: true, job });
  }
  if (path === "/api/admin" || path === "/api/admin/test-records") {
    const email = clean(request.headers.get("cf-access-authenticated-user-email") || "").toLowerCase();
    if (email !== OWNER_EMAIL) return json({ ok: false, error: "Unauthorized. Sign in through Cloudflare Access." }, 401);
    if (request.method === "DELETE" && path.endsWith("test-records")) {
      await db.batch([
        db.prepare("DELETE FROM applications WHERE name LIKE 'TEST%' OR email='test@example.com'"),
        db.prepare("DELETE FROM contractor_jobs WHERE client_name LIKE 'TEST%' OR contractor_name LIKE 'TEST%' OR client_email='test@example.com'"),
        db.prepare("DELETE FROM payment_authorizations WHERE name LIKE 'TEST%' OR email='test@example.com'")
      ]);
      return json({ ok: true, deleted: "test records" });
    }
    if (request.method !== "GET") return json({ ok: false, error: "Method not allowed." }, 405);
    const [applications, jobs, authorizations] = await Promise.all([
      db.prepare("SELECT id,created_at,name,email,phone,date_of_birth,address,rebate_amount,job_token,credit_consent,terms_consent,terms_version,ip FROM applications ORDER BY created_at DESC LIMIT 200").all(),
      db.prepare("SELECT id,token,created_at,contractor_name,contractor_email,contractor_phone,business_name,client_name,client_email,client_phone,job_address,amount,work_description,terms_consent,terms_version,ip FROM contractor_jobs ORDER BY created_at DESC LIMIT 200").all(),
      db.prepare("SELECT id,created_at,application_id,name,email,amount,charge_authorization,pad_authorization,terms_version,ip FROM payment_authorizations ORDER BY created_at DESC LIMIT 200").all()
    ]);
    return json({ ok: true, applications: applications.results, jobs: jobs.results, authorizations: authorizations.results });
  }
  if (request.method !== "POST") return json({ ok: false, error: "Not found." }, 404);
  let body = {};
  try { body = await request.json(); } catch { return json({ ok: false, error: "Invalid submission." }, 400); }
  if (clean(body.website || body.company_website)) return json({ ok: true });
  for (const k of Object.keys(body)) if (SENSITIVE.test(k) && clean(body[k])) return json({ ok: false, error: "Do not enter card, bank, or SIN details here." }, 400);
  if (await rateLimited(db, ip, path)) return json({ ok: false, error: "Too many submissions. Please wait and try again." }, 429);
  const now = new Date().toISOString();
  const payload = JSON.stringify(safePayload(body));
  if (path === "/api/apply") {
    const name = clean(body.name || body.full_name || body.client_name, 200), email = clean(body.email, 200), phone = clean(body.phone, 50);
    const dob = clean(body.date_of_birth || body.dob, 20), address = clean(body.address || body.home_address, 500), amount = money(body.rebate_amount ?? body.amount);
    const credit = truthy(body.credit_consent), terms = truthy(body.terms_consent);
    if (!name || !isEmail(email) || !phone || !address || amount <= 0) return json({ ok: false, error: "Please complete name, a valid email, phone, home address, and rebate amount." }, 400);
    if (!credit || !terms) return json({ ok: false, error: "Please check both consent boxes before continuing." }, 400);
    const id = uid();
    await db.prepare("INSERT INTO applications(id,created_at,name,email,phone,date_of_birth,address,rebate_amount,job_token,credit_consent,terms_consent,terms_version,ip,user_agent,payload) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)")
      .bind(id, now, name, email, phone, dob, address, amount, clean(body.job_token, 100) || null, 1, 1, TERMS_VERSION, ip, clean(request.headers.get("user-agent"), 300), payload).run();
    const notified = await notify(env, "New Canada Rebate Centre application", name, amount, now);
    return json({ ok: true, id, notified });
  }
  if (path === "/api/contractor") {
    const contractorName = clean(body.contractor_name || body.name, 200), contractorEmail = clean(body.contractor_email || body.email, 200);
    const clientName = clean(body.client_name, 200), jobAddress = clean(body.job_address || body.address, 500), amount = money(body.amount ?? body.rebate_amount);
    const terms = truthy(body.terms_consent ?? body.terms_agreed ?? true);
    if (!clientName || !jobAddress || amount <= 0) return json({ ok: false, error: "Please complete client name, job address, and amount." }, 400); if (contractorEmail && !isEmail(contractorEmail)) return json({ ok: false, error: "Please enter a valid contractor email." }, 400);
    const id = uid(), t = token();
    await db.prepare("INSERT INTO contractor_jobs(id,token,created_at,contractor_name,contractor_email,contractor_phone,business_name,client_name,client_email,client_phone,job_address,amount,work_description,terms_consent,terms_version,ip,payload) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)")
      .bind(id, t, now, contractorName, contractorEmail, clean(body.contractor_phone || body.phone, 50), clean(body.business_name, 200), clientName, clean(body.client_email, 200), clean(body.client_phone, 50), jobAddress, amount, clean(body.work_description, 1000), terms ? 1 : 0, TERMS_VERSION, ip, payload).run();
    const notified = await notify(env, "New Canada Rebate Centre contractor job", clientName, amount, now);
    return json({ ok: true, id, token: t, link: "https://canadarebatecentre.ca/apply?job=" + t, notified });
  }
  if (path === "/api/payment-authorization") {
    const name = clean(body.name, 200), email = clean(body.email, 200), amount = money(body.amount ?? body.rebate_amount);
    const charge = truthy(body.charge_authorization), pad = truthy(body.pad_authorization);
    if (!name || !isEmail(email)) return json({ ok: false, error: "Please enter your name and a valid email." }, 400);
    if (!charge || !pad) return json({ ok: false, error: "Please check both authorization boxes." }, 400);
    const id = uid();
    await db.prepare("INSERT INTO payment_authorizations(id,created_at,application_id,name,email,amount,charge_authorization,pad_authorization,terms_version,ip,payload) VALUES(?,?,?,?,?,?,?,?,?,?,?)")
      .bind(id, now, clean(body.application_id, 100) || null, name, email, amount, 1, 1, TERMS_VERSION, ip, payload).run();
    return json({ ok: true, id });
  }
  return json({ ok: false, error: "Not found." }, 404);
}
