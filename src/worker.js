// ArsTV panel backend: login, sessions and data storage on Cloudflare D1.
import { xtream } from './xtream.js';
const SESSION_SECONDS = 3600;          // sign out after 1 hour
const MAX_FAILS = 8, LOCK_MINUTES = 15; // brute-force protection
const ALLOWED_KEYS = new Set(['rp_flags_v1','rp_srv_v1','rp_msgs_v1','rp_money_v1','crm_contacts_v1','crm_logs_v1','crm_resellers_v1','rp_channels_v1','rp_packages_v1','rp_plans_v1','rp_credlog_v1']);
// SHA-256 of "username\npassword" for the very first sign-in only; the real
// password hash (PBKDF2) is stored in the database after that first login.
const BOOTSTRAP = { user: 'magdalenastoleska', sha: 'bb3386834b5d45ffede16c619283f331fb9d01dea560cf1c1a912ec8575747f9' };

const enc = new TextEncoder();
const hex = b => [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, '0')).join('');
const sha256 = async s => hex(await crypto.subtle.digest('SHA-256', enc.encode(s)));
const rand = n => hex(crypto.getRandomValues(new Uint8Array(n)));
async function pbkdf2(pw, salt, iter = 100000) {
  const key = await crypto.subtle.importKey('raw', enc.encode(pw), 'PBKDF2', false, ['deriveBits']);
  return hex(await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: enc.encode(salt), iterations: iter }, key, 256));
}
function safeEq(a, b) { if (a.length !== b.length) return false; let r = 0; for (let i = 0; i < a.length; i++) r |= a.charCodeAt(i) ^ b.charCodeAt(i); return r === 0; }
const norm = s => String(s == null ? '' : s).trim().replace(/\s+/g, ' ');

function json(data, status = 200, headers = {}) {
  return new Response(JSON.stringify(data), { status, headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', ...headers } });
}
const cookie = (tok, age) => `sid=${tok}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${age}`;
function getCookie(req, name) { const m = (req.headers.get('cookie') || '').match(new RegExp('(?:^|;\\s*)' + name + '=([^;]+)')); return m ? m[1] : null; }

let ready = false;
async function init(db) {
  if (ready) return;
  await db.batch([
    db.prepare('CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, salt TEXT NOT NULL, hash TEXT NOT NULL, role TEXT NOT NULL DEFAULT \'admin\', created INTEGER NOT NULL)'),
    db.prepare('CREATE TABLE IF NOT EXISTS sessions (token TEXT PRIMARY KEY, user_id INTEGER NOT NULL, expires INTEGER NOT NULL)'),
    db.prepare('CREATE TABLE IF NOT EXISTS state (k TEXT PRIMARY KEY, v TEXT NOT NULL, updated INTEGER NOT NULL)'),
    db.prepare('CREATE TABLE IF NOT EXISTS fails (ip TEXT PRIMARY KEY, n INTEGER NOT NULL, until INTEGER NOT NULL)'),
    db.prepare('CREATE TABLE IF NOT EXISTS activity (ts INTEGER NOT NULL, username TEXT, ip TEXT, country TEXT, ua TEXT, action TEXT)'),
  ]);
  ready = true;
}

async function currentUser(req, env) {
  const tok = getCookie(req, 'sid');
  if (!tok || !/^[0-9a-f]{64}$/.test(tok)) return null;
  const row = await env.DB.prepare('SELECT s.expires, u.id, u.username, u.role FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token = ?').bind(await sha256(tok)).first();
  if (!row || row.expires < Date.now()) return null;
  return row;
}

async function login(req, env) {
  const ip = req.headers.get('cf-connecting-ip') || 'unknown', now = Date.now();
  const f = await env.DB.prepare('SELECT n, until FROM fails WHERE ip = ?').bind(ip).first();
  if (f && f.until > now) return json({ error: 'Too many attempts. Try again in ' + Math.ceil((f.until - now) / 60000) + ' min.' }, 429);
  let body; try { body = await req.json(); } catch { return json({ error: 'Bad request' }, 400); }
  const u = norm(body.u).toLowerCase(), p = norm(body.p);
  if (!u || !p || u.length > 100 || p.length > 200) return json({ error: 'Wrong username or password.' }, 401);

  let user = await env.DB.prepare('SELECT * FROM users WHERE username = ?').bind(u).first();
  let ok = false;
  if (user) ok = safeEq(await pbkdf2(p, user.salt), user.hash);
  else {
    const any = await env.DB.prepare('SELECT COUNT(*) AS c FROM users').first();
    if (!any.c && u === BOOTSTRAP.user && safeEq(await sha256(u + '\n' + p), BOOTSTRAP.sha)) {
      const salt = rand(16);
      await env.DB.prepare('INSERT INTO users (username, salt, hash, role, created) VALUES (?, ?, ?, \'admin\', ?)').bind(u, salt, await pbkdf2(p, salt), now).run();
      user = await env.DB.prepare('SELECT * FROM users WHERE username = ?').bind(u).first();
      ok = true;
    }
  }
  if (!ok) {
    const n = (f && f.until <= now && f.n >= MAX_FAILS ? 0 : (f ? f.n : 0)) + 1;
    await env.DB.prepare('INSERT INTO fails (ip, n, until) VALUES (?, ?, ?) ON CONFLICT(ip) DO UPDATE SET n = excluded.n, until = excluded.until')
      .bind(ip, n, n >= MAX_FAILS ? now + LOCK_MINUTES * 60000 : 0).run();
    return json({ error: 'Wrong username or password.' }, 401);
  }
  await env.DB.prepare('DELETE FROM fails WHERE ip = ?').bind(ip).run();
  await env.DB.prepare('DELETE FROM sessions WHERE expires < ?').bind(now).run();
  const tok = rand(32), expires = now + SESSION_SECONDS * 1000;
  await env.DB.prepare('INSERT INTO sessions (token, user_id, expires) VALUES (?, ?, ?)').bind(await sha256(tok), user.id, expires).run();
  return json({ ok: true, user: user.username, expires }, 200, { 'set-cookie': cookie(tok, SESSION_SECONDS) });
}

async function api(req, env, url) {
  await init(env.DB);
  const path = url.pathname, m = req.method;
  if (m !== 'GET' && m !== 'HEAD') {
    const origin = req.headers.get('origin');
    if (origin && origin !== url.origin) return json({ error: 'Forbidden' }, 403);
  }
  if (path === '/api/login' && m === 'POST') return login(req, env);
  if (path === '/api/logout' && m === 'POST') {
    const tok = getCookie(req, 'sid');
    if (tok) await env.DB.prepare('DELETE FROM sessions WHERE token = ?').bind(await sha256(tok)).run();
    return json({ ok: true }, 200, { 'set-cookie': cookie('x', 0) });
  }
  const me = await currentUser(req, env);
  if (!me) return json({ error: 'Not signed in' }, 401);
  if (path === '/api/me') return json({ user: me.username, role: me.role, expires: me.expires });
  if (path === '/api/state' && m === 'GET') {
    const { results } = await env.DB.prepare('SELECT k, v FROM state').all();
    const out = {}; for (const r of results) out[r.k] = r.v;
    return json({ state: out, expires: me.expires });
  }
  if (path === '/api/state' && m === 'PUT') {
    let body; try { body = await req.json(); } catch { return json({ error: 'Bad request' }, 400); }
    const now = Date.now(), stmts = [];
    for (const [k, v] of Object.entries(body.set || {})) {
      if (!ALLOWED_KEYS.has(k) || typeof v !== 'string' || v.length > 1500000) continue;
      stmts.push(env.DB.prepare('INSERT INTO state (k, v, updated) VALUES (?, ?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v, updated = excluded.updated').bind(k, v, now));
    }
    for (const k of body.del || []) if (ALLOWED_KEYS.has(k)) stmts.push(env.DB.prepare('DELETE FROM state WHERE k = ?').bind(k));
    if (stmts.length) await env.DB.batch(stmts);
    return json({ ok: true, saved: stmts.length });
  }
  if (path === '/api/password' && m === 'POST') {
    let body; try { body = await req.json(); } catch { return json({ error: 'Bad request' }, 400); }
    const user = await env.DB.prepare('SELECT * FROM users WHERE id = ?').bind(me.id).first();
    if (!safeEq(await pbkdf2(norm(body.old), user.salt), user.hash)) return json({ error: 'Current password is wrong.' }, 400);
    const np = norm(body.new);
    if (np.length < 8) return json({ error: 'New password must have at least 8 characters.' }, 400);
    const salt = rand(16);
    await env.DB.batch([
      env.DB.prepare('UPDATE users SET salt = ?, hash = ? WHERE id = ?').bind(salt, await pbkdf2(np, salt), me.id),
      env.DB.prepare('DELETE FROM sessions WHERE user_id = ? AND token != ?').bind(me.id, await sha256(getCookie(req, 'sid'))),
    ]);
    return json({ ok: true });
  }
  return json({ error: 'Not found' }, 404);
}

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    if (url.pathname.startsWith('/api/')) {
      if (!env.DB) return json({ error: 'Database is not connected yet.' }, 503);
      try { return await api(req, env, url); }
      catch (e) { return json({ error: 'Server error' }, 500); }
    }
    if (/^\/(get\.php|player_api\.php|panel_api\.php|xmltv\.php|playlist\/|live\/)/.test(url.pathname) || /^\/[^/]+\/[^/]+\/\d+(\.(ts|m3u8))?$/.test(url.pathname)) {
      if (!env.DB) return new Response('Service not ready', { status: 503 });
      try { await init(env.DB); const r = await xtream(req, env, url); if (r) return r; }
      catch (e) { return new Response('Server error', { status: 500 }); }
    }
    return env.ASSETS.fetch(req);
  },
};
