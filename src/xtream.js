// Xtream Codes compatible API for IPTV apps (IPTV Smarters, Xtream IPTV Player,
// TiviMate, Net IPTV / Smart IPTV via M3U). Video is never served by Cloudflare:
// /live/... only checks the line and redirects to the channel's source URL.
const TZ = 'Europe/Skopje';

function tzOffset(ms) {
  const p = {};
  for (const x of new Intl.DateTimeFormat('en-US', { timeZone: TZ, hourCycle: 'h23', year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit' }).formatToParts(new Date(ms))) p[x.type] = x.value;
  return Date.UTC(+p.year, +p.month - 1, +p.day, +p.hour % 24, +p.minute, +p.second) - Math.floor(ms / 1000) * 1000;
}
function localToEpoch(s) {           // "2026-12-03T05:00" in Skopje time -> ms
  const m = /^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2})/.exec(String(s || ''));
  if (!m) return null;
  const t = Date.UTC(+m[1], +m[2] - 1, +m[3], +m[4], +m[5]);
  return t - tzOffset(t);
}
function fmtLocal(ms) {
  const d = new Date(ms + tzOffset(ms)), z = n => String(n).padStart(2, '0');
  return `${d.getUTCFullYear()}-${z(d.getUTCMonth() + 1)}-${z(d.getUTCDate())} ${z(d.getUTCHours())}:${z(d.getUTCMinutes())}:${z(d.getUTCSeconds())}`;
}

async function loadState(db, keys) {
  const q = 'SELECT k, v FROM state WHERE k IN (' + keys.map(() => '?').join(',') + ')';
  const { results } = await db.prepare(q).bind(...keys).all();
  const out = {};
  for (const r of results) { try { out[r.k] = JSON.parse(r.v); } catch { out[r.k] = null; } }
  return out;
}

async function getLine(env, req, u, p) {
  if (!u || !p) return { ok: false };
  const st = await loadState(env.DB, ['crm_contacts_v1', 'rp_channels_v1', 'rp_packages_v1', 'rp_plans_v1']);
  const lines = Array.isArray(st.crm_contacts_v1) ? st.crm_contacts_v1 : [];
  const line = lines.find(r => !r.mag && String(r.username) === u && String(r.password) === p);
  if (!line) return { ok: false };
  const now = Date.now(), exp = localToEpoch(line.exp);
  let status = 'Active';
  if (line.status === 'inactive') status = 'Banned';
  else if (exp && exp < now) status = 'Expired';
  const ip = req.headers.get('cf-connecting-ip') || '', ua = req.headers.get('user-agent') || '';
  if (status === 'Active' && Array.isArray(line.ips) && line.ips.length && !line.ips.includes(ip)) status = 'Disabled';
  if (status === 'Active' && !line.bypassUa && Array.isArray(line.uas) && line.uas.length && !line.uas.some(x => ua.toLowerCase().includes(String(x).toLowerCase()))) status = 'Disabled';
  const chans = (Array.isArray(st.rp_channels_v1) ? st.rp_channels_v1 : []).filter(c => c && c.status !== 'inactive' && c.url);
  const pk = Array.isArray(st.rp_packages_v1) ? st.rp_packages_v1 : [];
  const ids = new Set(line.chs || []);
  for (const pid of line.pks || []) { const b = pk.find(x => x.id === pid); if (b) for (const c of b.chs || []) ids.add(c); }
  const list = chans.filter(c => ids.has(c.id));
  const plan = (Array.isArray(st.rp_plans_v1) ? st.rp_plans_v1 : []).find(x => x.id === line.plan);
  return { ok: true, line, status, exp, list, trial: !!(plan && plan.trial) };
}

async function logActivity(env, req, user, action) {
  try {
    await env.DB.prepare('INSERT INTO activity (ts, username, ip, country, ua, action) VALUES (?, ?, ?, ?, ?, ?)')
      .bind(Date.now(), user, req.headers.get('cf-connecting-ip') || '', (req.cf && req.cf.country) || '', (req.headers.get('user-agent') || '').slice(0, 200), action).run();
    if (Math.random() < 0.02) await env.DB.prepare('DELETE FROM activity WHERE ts < ?').bind(Date.now() - 14 * 864e5).run();
  } catch {}
}

function categories(list) {
  const names = [...new Set(list.map(c => c.cat || 'Uncategorized'))].sort((a, b) => a.localeCompare(b));
  const map = new Map(names.map((n, i) => [n, String(i + 1)]));
  return { names, map };
}
const J = (d, s = 200) => new Response(JSON.stringify(d), { status: s, headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', 'access-control-allow-origin': '*' } });
const T = (t, s = 200, h = {}) => new Response(t, { status: s, headers: { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store', 'access-control-allow-origin': '*', ...h } });
const esc = s => String(s == null ? '' : s).replace(/"/g, "'").replace(/[\r\n]+/g, ' ');

function playlist(url, r, u, p, type, output) {
  const ext = /^(m3u8|hls)$/i.test(output || '') ? 'm3u8' : 'ts';
  const plus = type !== 'm3u';
  let out = '#EXTM3U\n';
  for (const c of r.list) {
    out += plus
      ? `#EXTINF:-1 tvg-id="" tvg-name="${esc(c.name)}" tvg-logo="${esc(c.logo)}" group-title="${esc(c.cat || 'Uncategorized')}",${esc(c.name)}\n`
      : `#EXTINF:-1,${esc(c.name)}\n`;
    const e = /\.m3u8(\?|$)/i.test(c.url) ? 'm3u8' : ext;
    out += `${url.origin}/live/${encodeURIComponent(u)}/${encodeURIComponent(p)}/${c.id}.${e}\n`;
  }
  return T(out, 200, { 'content-type': 'audio/x-mpegurl; charset=utf-8', 'content-disposition': 'inline; filename="playlist.m3u"' });
}

export async function xtream(req, env, url) {
  const path = url.pathname, q = url.searchParams;

  if (path === '/player_api.php' || path === '/panel_api.php') {
    const u = q.get('username') || '', p = q.get('password') || '';
    const r = await getLine(env, req, u, p);
    if (!r.ok) return J({ user_info: { auth: 0 } });
    const action = q.get('action') || '';
    if (!action) {
      await logActivity(env, req, u, 'login');
      const now = Date.now(), l = r.line;
      return J({
        user_info: { username: u, password: p, message: 'Welcome to ArsTV', auth: 1, status: r.status, exp_date: r.exp ? String(Math.floor(r.exp / 1000)) : null, is_trial: r.trial ? '1' : '0', active_cons: '0', created_at: String(Math.floor(((l.created && Date.parse(l.created)) || now) / 1000)), max_connections: String(l.maxc || 1), allowed_output_formats: ['m3u8', 'ts'] },
        server_info: { url: url.hostname, port: url.protocol === 'https:' ? '443' : '80', https_port: '443', server_protocol: url.protocol.replace(':', ''), rtmp_port: '0', timezone: TZ, timestamp_now: Math.floor(now / 1000), time_now: fmtLocal(now) },
      });
    }
    if (r.status !== 'Active') return J([]);
    const { names, map } = categories(r.list);
    if (action === 'get_live_categories') return J(names.map(n => ({ category_id: map.get(n), category_name: n, parent_id: 0 })));
    if (action === 'get_live_streams') {
      const cat = q.get('category_id');
      return J(r.list.filter(c => !cat || map.get(c.cat || 'Uncategorized') === cat).map((c, i) => ({
        num: i + 1, name: c.name, stream_type: 'live', stream_id: c.id, stream_icon: c.logo || '', epg_channel_id: null, added: '0', is_adult: '0',
        category_id: map.get(c.cat || 'Uncategorized'), category_ids: [Number(map.get(c.cat || 'Uncategorized'))], custom_sid: '', tv_archive: 0, direct_source: '', tv_archive_duration: 0,
      })));
    }
    if (action === 'get_short_epg' || action === 'get_simple_data_table') return J({ epg_listings: [] });
    return J([]); // VOD and series are not offered yet
  }

  if (path === '/xmltv.php') return new Response('<?xml version="1.0" encoding="UTF-8"?>\n<tv generator-info-name="ArsTV"></tv>\n', { headers: { 'content-type': 'application/xml; charset=utf-8' } });

  let u, p, type, output;
  if (path === '/get.php') { u = q.get('username') || ''; p = q.get('password') || ''; type = q.get('type') || 'm3u_plus'; output = q.get('output') || ''; }
  const pm = /^\/playlist\/([^/]+)\/([^/]+)\/(m3u_plus|m3u)\/?$/i.exec(path);
  if (pm) { u = decodeURIComponent(pm[1]); p = decodeURIComponent(pm[2]); type = pm[3].toLowerCase(); output = q.get('output') || ''; }
  if (u !== undefined) {
    const r = await getLine(env, req, u, p);
    if (!r.ok) return T('Wrong username or password.', 401);
    if (r.status !== 'Active') return T('Line is ' + r.status.toLowerCase() + '.', 403);
    await logActivity(env, req, u, 'playlist');
    return playlist(url, r, u, p, type, output);
  }

  const lm = /^\/(?:live\/)?([^/]+)\/([^/]+)\/(\d+)(?:\.(ts|m3u8))?$/.exec(path);
  if (lm) {
    const u2 = decodeURIComponent(lm[1]), p2 = decodeURIComponent(lm[2]);
    const r = await getLine(env, req, u2, p2);
    if (!r.ok) return T('Wrong username or password.', 401);
    if (r.status !== 'Active') return T('Line is ' + r.status.toLowerCase() + '.', 403);
    const c = r.list.find(x => String(x.id) === lm[3]);
    if (!c) return T('Channel not found.', 404);
    await logActivity(env, req, u2, 'watch:' + c.id);
    return new Response(null, { status: 302, headers: { location: c.url, 'cache-control': 'no-store' } });
  }
  return null;
}
