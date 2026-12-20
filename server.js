// Сервер карти тривог: тримає токен alerts.in.ua, кешує дані, роздає застосунок
// і розсилає Web Push підписникам. Клієнти токена не бачать.
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import webpush from 'web-push';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const env = process.env;
export const CONFIG = {
  port: +env.PORT || 3000,
  token: env.ALERTS_TOKEN || '',
  upstream: env.UPSTREAM_URL || 'https://api.alerts.in.ua/v1/alerts/active.json',
  pollMs: Math.max(10, +env.POLL_SECONDS || 15) * 1000,
  targetsUrl: env.TARGETS_URL || '',
  targetsPollMs: Math.max(5, +env.TARGETS_POLL_SECONDS || 10) * 1000,
  dangerKm: +env.DANGER_RADIUS_KM || 50,
  dataDir: env.DATA_DIR || path.join(__dirname, 'data'),
  subject: env.VAPID_SUBJECT || 'mailto:admin@example.com',
};

const KYIV = 'м. Київ', CRIMEA = 'Автономна Республіка Крим';
const KYIV_POINT = [30.5234, 50.4501];
const OBLASTS = JSON.parse(fs.readFileSync(path.join(__dirname, 'data', 'oblasts.json'), 'utf8'));
export const REGIONS = [...Object.keys(OBLASTS), KYIV];
const short = (n) => (n === KYIV ? 'м. Київ' : n === CRIMEA ? 'Крим' : n.replace(' область', ''));

/* Типи загроз з alerts.in.ua. HIGH дають «підвищену небезпеку». */
const THREAT_UK = {
  drones: 'БпЛА', ballistic_missiles: 'Балістика', cruise_missiles: 'Крилаті ракети',
  unspecified_missiles: 'Ракети', tactic_aircraft_activity: 'Тактична авіація',
  strategic_aircraft_activity: 'Стратегічна авіація', mig31k_departure: 'Зліт МіГ-31К',
  guided_aerial_bombs: 'КАБи', air_defense: 'Працює ППО', unknown: 'Загроза',
};
const HIGH = new Set(['ballistic_missiles', 'cruise_missiles', 'unspecified_missiles', 'strategic_aircraft_activity', 'mig31k_departure']);

/* ---------- геометрія: відстань від точки до області ---------- */
function distKmToRing(lon, lat, ring) {
  const kx = 111.32 * Math.cos((lat * Math.PI) / 180), ky = 110.57;
  let inside = false, best = Infinity;
  for (let i = 0, j = ring.length - 1; i < ring.length; j = i++) {
    const [xi, yi] = ring[i], [xj, yj] = ring[j];
    if (yi > lat !== yj > lat && lon < ((xj - xi) * (lat - yi)) / (yj - yi) + xi) inside = !inside;
    const ax = (xj - lon) * kx, ay = (yj - lat) * ky, bx = (xi - lon) * kx, by = (yi - lat) * ky;
    const dx = bx - ax, dy = by - ay, l2 = dx * dx + dy * dy;
    const t = l2 ? Math.max(0, Math.min(1, -(ax * dx + ay * dy) / l2)) : 0;
    best = Math.min(best, Math.hypot(ax + t * dx, ay + t * dy));
  }
  return inside ? 0 : best;
}
function distKmToRegion(t, name) {
  if (name === KYIV) {
    const kx = 111.32 * Math.cos((t.lat * Math.PI) / 180);
    return Math.hypot((t.lon - KYIV_POINT[0]) * kx, (t.lat - KYIV_POINT[1]) * 110.57);
  }
  return distKmToRing(t.lon, t.lat, OBLASTS[name]);
}

/* ---------- нормалізація відповіді alerts.in.ua ---------- */
export function normalize(json, targets = [], dangerKm = CONFIG.dangerKm) {
  const acc = {};
  for (const a of (json && json.alerts) || []) {
    if (a.alert_type && a.alert_type !== 'air_raid') continue;
    if (a.finished_at) continue;
    let key = a.location_oblast;
    if (key === 'м. Севастополь') key = CRIMEA;
    if (!REGIONS.includes(key)) continue;
    const r = acc[key] || (acc[key] = { whole: false, since: a.started_at, raions: {}, threats: {} });
    if (key === KYIV || a.location_type === 'oblast') r.whole = true;
    else {
      const isRaion = a.location_type === 'raion';
      const rn = isRaion ? a.location_title : a.location_raion || a.location_title;
      const e = r.raions[rn] || (r.raions[rn] = { name: rn, whole: false, since: a.started_at, places: [] });
      if (isRaion) e.whole = true;
      else if (a.location_title && a.location_title !== rn) e.places.push(a.location_title);
      if (a.started_at && a.started_at < e.since) e.since = a.started_at;
    }
    if (a.started_at && (!r.since || a.started_at < r.since)) r.since = a.started_at;
    for (const t of a.threats || []) {
      if (t.finished_at) continue;
      const type = THREAT_UK[t.threat_type] ? t.threat_type : 'unknown';
      const e = r.threats[type] || (r.threats[type] = { type, label: THREAT_UK[type], high: HIGH.has(type), since: t.started_at });
      if (t.started_at && (!e.since || t.started_at < e.since)) e.since = t.started_at;
    }
  }
  // цілі поблизу областей
  const near = {};
  for (const t of targets) for (const n of REGIONS) if (distKmToRegion(t, n) <= dangerKm) (near[n] || (near[n] = [])).push(t.id);
  const regions = {};
  for (const n of new Set([...Object.keys(acc), ...Object.keys(near)])) {
    const r = acc[n];
    const threats = r ? Object.values(r.threats) : [];
    const nearIds = near[n] || [];
    const base = r ? (r.whole ? 2 : 1) : 0;
    const danger = threats.some((x) => x.high) || nearIds.length > 0;
    const risk = danger ? 3 : base;
    if (!risk) continue;
    regions[n] = {
      risk, since: r ? r.since : null, whole: !!(r && r.whole),
      raions: r ? Object.values(r.raions).sort((a, b) => a.name.localeCompare(b.name, 'uk')) : [],
      threats, near: nearIds,
    };
  }
  return regions;
}

/* ---------- події та повідомлення ---------- */
export function diff(prev, next) {
  const ev = [];
  for (const n of REGIONS) {
    const a = prev[n], b = next[n];
    const ra = a ? a.risk : 0, rb = b ? b.risk : 0;
    if (ra === rb && !(a && b)) continue;
    if (ra === 0 && rb > 0) ev.push({ type: rb === 3 ? 'danger' : 'start', n });
    else if (ra > 0 && rb === 0) ev.push({ type: 'end', n });
    else if (rb === 3 && ra < 3) ev.push({ type: 'danger', n });
    else if (ra > 0 && rb > 0) {
      const added = b.raions.filter((x) => !a.raions.some((y) => y.name === x.name)).map((x) => x.name);
      if (ra === 1 && rb === 2) ev.push({ type: 'whole', n });
      else if (added.length) ev.push({ type: 'raions', n, added });
    }
  }
  return ev;
}
export function message(ev, regions, dangerKm = CONFIG.dangerKm) {
  const r = regions[ev.n];
  const s = short(ev.n);
  const thr = r ? r.threats.map((t) => t.label).join(', ') : '';
  switch (ev.type) {
    case 'start': {
      const part = r && !r.whole && r.raions.length ? 'У частині області: ' + r.raions.map((x) => x.name).join(', ') : 'Прямуйте в укриття';
      return { title: 'Повітряна тривога: ' + s, body: thr ? part + '. ' + thr : part };
    }
    case 'danger': {
      const why = r && r.threats.some((t) => t.high) ? r.threats.filter((t) => t.high).map((t) => t.label).join(', ') : `Ціль поблизу (до ${dangerKm} км)`;
      return { title: 'Підвищена небезпека: ' + s, body: why + '. Негайно в укриття' };
    }
    case 'whole': return { title: 'Тривога в усій області: ' + s, body: 'Прямуйте в укриття' };
    case 'raions': return { title: 'Тривога поширилась: ' + s, body: 'Також: ' + ev.added.join(', ') };
    case 'end': return { title: 'Відбій тривоги: ' + s, body: '' };
    default: return { title: 'Тривога: ' + s, body: '' };
  }
}

/* ---------- стан ---------- */
const state = {
  version: 0, updatedAt: null, checkedAt: null,
  source: CONFIG.token ? 'init' : 'no-token',
  regions: {}, targets: [], targetsSource: CONFIG.targetsUrl ? 'init' : 'none',
  events: [],
};
let lastJson = null, lastMod = null, eventSeq = 0, hasBaseline = false;

function rebuild() {
  if (!lastJson) return;
  const next = normalize(lastJson, state.targets);
  const ev = hasBaseline ? diff(state.regions, next) : [];
  const changed = JSON.stringify(next) !== JSON.stringify(state.regions);
  state.regions = next;
  hasBaseline = true;
  trackEpisodes(next);
  const out = ev.map((e) => ({ id: ++eventSeq, ts: new Date().toISOString(), ...e, ...message(e, next) }));
  if (out.length) { state.events = [...state.events, ...out].slice(-40); }
  if (changed || out.length) state.version++;
  if (out.length) sendPush(out).catch((e) => console.error('push', e.message));
  const wake = ev.filter((e) => e.type === 'end').flatMap((e) => computeWakeActions(e.n));
  if (wake.length) runActions(wake).catch((e) => console.error('wake', e.message));
}

async function pollAlerts() {
  if (!CONFIG.token) return;
  let wait = CONFIG.pollMs;
  try {
    const headers = { Authorization: 'Bearer ' + CONFIG.token, 'User-Agent': 'ua-alerts-app/1.0' };
    if (lastMod && lastJson) headers['If-Modified-Since'] = lastMod;
    const res = await fetch(CONFIG.upstream, { headers, signal: AbortSignal.timeout(10000) });
    if (res.status === 304) { /* без змін */ }
    else if (res.ok) { lastJson = await res.json(); lastMod = res.headers.get('last-modified'); }
    else if (res.status === 401 || res.status === 403) { state.source = 'auth'; state.version++; console.error('alerts.in.ua:', res.status); wait = 5 * 60000; throw new Error('auth ' + res.status); }
    else if (res.status === 429) { wait = 90000; throw new Error('429'); }
    else throw new Error('HTTP ' + res.status);
    state.source = 'live';
    state.updatedAt = state.checkedAt = new Date().toISOString();
    rebuild();
    if (!state.version) state.version = 1;
  } catch (e) {
    if (state.source !== 'auth') state.source = lastJson ? 'stale' : 'error';
    state.version++;
    console.error('poll:', e.message);
  }
  setTimeout(pollAlerts, wait);
}

function cleanTargets(raw) {
  const arr = Array.isArray(raw) ? raw : raw && Array.isArray(raw.targets) ? raw.targets : [];
  const now = Date.now(), out = [];
  for (const t of arr.slice(0, 500)) {
    const lat = +t.lat, lon = +t.lon;
    if (!(lat > 43 && lat < 54 && lon > 21 && lon < 41)) continue;
    const ts = t.ts ? Date.parse(t.ts) : now;
    if (isNaN(ts) || now - ts > 15 * 60000) continue;
    out.push({ id: String(t.id ?? out.length), type: String(t.type || 'unknown').slice(0, 24), lat, lon, heading: isFinite(+t.heading) ? +t.heading : null, ts: new Date(ts).toISOString() });
  }
  return out;
}
async function pollTargets() {
  if (!CONFIG.targetsUrl) return;
  try {
    const res = await fetch(CONFIG.targetsUrl, { signal: AbortSignal.timeout(8000) });
    if (!res.ok) throw new Error('HTTP ' + res.status);
    state.targets = cleanTargets(await res.json());
    state.targetsSource = 'live';
  } catch (e) { state.targetsSource = 'error'; console.error('targets:', e.message); }
  const before = state.version;
  rebuild();
  if (state.version === before) state.version++; // позиції цілей змінюються постійно
  setTimeout(pollTargets, CONFIG.targetsPollMs);
}

/* ---------- Web Push ---------- */
fs.mkdirSync(CONFIG.dataDir, { recursive: true });
const vapidFile = path.join(CONFIG.dataDir, 'vapid.json');
let vapid = env.VAPID_PUBLIC_KEY && env.VAPID_PRIVATE_KEY ? { publicKey: env.VAPID_PUBLIC_KEY, privateKey: env.VAPID_PRIVATE_KEY } : null;
if (!vapid) {
  try { vapid = JSON.parse(fs.readFileSync(vapidFile, 'utf8')); } catch {}
}
if (!vapid) {
  vapid = webpush.generateVAPIDKeys();
  try { fs.writeFileSync(vapidFile, JSON.stringify(vapid)); } catch {}
  console.warn('Створено нові VAPID-ключі. Щоб підписки пережили перезапуск, задайте VAPID_PUBLIC_KEY і VAPID_PRIVATE_KEY.');
}
webpush.setVapidDetails(CONFIG.subject, vapid.publicKey, vapid.privateKey);

const subsFile = path.join(CONFIG.dataDir, 'subs.json');
const subs = new Map();
try { for (const s of JSON.parse(fs.readFileSync(subsFile, 'utf8'))) subs.set(s.subscription.endpoint, s); } catch {}
let saveTimer = null;
function saveSubs() {
  clearTimeout(saveTimer);
  saveTimer = setTimeout(() => {
    try { fs.writeFileSync(subsFile + '.tmp', JSON.stringify([...subs.values()])); fs.renameSync(subsFile + '.tmp', subsFile); } catch (e) { console.error('save subs', e.message); }
  }, 500);
}
async function pushTo(sub, payload) {
  try {
    await webpush.sendNotification(sub.subscription, JSON.stringify(payload), { TTL: payload.wake ? 900 : 120, urgency: 'high' });
  } catch (e) {
    if (e.statusCode === 404 || e.statusCode === 410 || e.statusCode === 400 || e.statusCode === 403) { subs.delete(sub.subscription.endpoint); saveSubs(); }
    else console.error('push', e.statusCode || e.message);
  }
}
/* ---------- історія тривог і статистика ---------- */
const DAY = 86400000;
const histFile = path.join(CONFIG.dataDir, 'history.json');
let hist = { since: new Date().toISOString(), episodes: [] };
try { const h = JSON.parse(fs.readFileSync(histFile, 'utf8')); if (h && Array.isArray(h.episodes) && h.since) hist = h; } catch {}
const openEp = {};
let histBaseline = false, histTimer = null;
function saveHist() {
  clearTimeout(histTimer);
  histTimer = setTimeout(() => {
    try { fs.writeFileSync(histFile + '.tmp', JSON.stringify(hist)); fs.renameSync(histFile + '.tmp', histFile); } catch (e) { console.error('save history', e.message); }
  }, 1000);
}
/* Рахуємо лише справжні тривоги (є since). Небезпека через ціль поблизу історію не псує. */
export function trackEpisodes(next, now = Date.now()) {
  if (!histBaseline) hist.episodes = hist.episodes.filter((ep) => ep.e !== null); // час відбою під час простою невідомий
  let changed = false;
  for (const n of REGIONS) {
    const r = next[n], active = r && r.since;
    if (active && !openEp[n]) {
      const s0 = Date.parse(r.since);
      const ep = { n, s: isNaN(s0) ? now : s0, e: null };
      hist.episodes.push(ep); openEp[n] = ep; changed = true;
    } else if (!active && openEp[n]) {
      openEp[n].e = now; delete openEp[n]; changed = true;
    }
  }
  histBaseline = true;
  if (changed) {
    const cutoff = now - 45 * DAY;
    hist.episodes = hist.episodes.filter((ep) => ep.s >= cutoff).slice(-4000);
    saveHist();
  }
}
const kyivHour = new Intl.DateTimeFormat('en-GB', { timeZone: 'Europe/Kyiv', hour: '2-digit', hour12: false });
export function buildStats(now = Date.now()) {
  const out = {}, from = now - 30 * DAY;
  for (const ep of hist.episodes) {
    const o = out[ep.n] || (out[ep.n] = { d: [], h: Array(24).fill(0), c: 0 });
    if (ep.s >= from) { o.h[+kyivHour.format(ep.s) % 24]++; o.c++; }
    if (ep.e !== null && ep.e - ep.s >= 120000) o.d.push(Math.round((ep.e - ep.s) / 60000));
  }
  for (const o of Object.values(out)) o.d = o.d.slice(-60);
  const observedDays = Math.min(30, Math.max(0, (now - Date.parse(hist.since)) / DAY));
  return { observedDays: +observedDays.toFixed(1), regions: out };
}

/* ---------- будильники: дзвінок після відбою ---------- */
const kyivFmt = new Intl.DateTimeFormat('en-GB', { timeZone: 'Europe/Kyiv', year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', weekday: 'short', hour12: false });
const WD = { Mon: 1, Tue: 2, Wed: 3, Thu: 4, Fri: 5, Sat: 6, Sun: 7 };
export function kyivParts(d) {
  const p = Object.fromEntries(kyivFmt.formatToParts(d).map((x) => [x.type, x.value]));
  return { date: `${p.year}-${p.month}-${p.day}`, min: (+p.hour % 24) * 60 + +p.minute, wd: WD[p.weekday] };
}
const wakePayload = (al, body) => ({ title: 'Час вставати', body, tag: 'alarm-' + al.id, wake: true });
/* Будильник спрацьовує в межах 5 хвилин після свого часу. Якщо в області тривога, чекаємо відбою. */
export function computeAlarmActions(now = new Date()) {
  const k = kyivParts(now), acts = [];
  for (const sub of subs.values()) {
    for (const al of sub.alarms || []) {
      if (!al.on || !al.days.includes(k.wd)) continue;
      const [h, m] = al.time.split(':').map(Number);
      const late = k.min - (h * 60 + m);
      if (late < 0 || late > 5) continue;
      sub.fired = sub.fired || {};
      if (sub.fired[al.id] === k.date) continue;
      sub.fired[al.id] = k.date;
      const r = state.regions[al.region];
      if (r && r.since) {
        sub.pending = sub.pending || {};
        sub.pending[al.id] = { region: al.region, at: now.getTime() };
        acts.push({ sub, payload: { title: 'Тривога триває: ' + short(al.region), body: 'Будильник спрацює після відбою.', tag: 'alarm-wait-' + al.id, silent: true } });
      } else acts.push({ sub, payload: wakePayload(al, 'Тривоги в області немає: ' + short(al.region) + '.') });
    }
    for (const [id, p] of Object.entries(sub.pending || {})) if (now.getTime() - p.at > 8 * 3600000) delete sub.pending[id];
  }
  return acts;
}
export function computeWakeActions(region, now = Date.now()) {
  const acts = [];
  for (const sub of subs.values()) {
    for (const [id, p] of Object.entries(sub.pending || {})) {
      if (p.region !== region) continue;
      delete sub.pending[id];
      const al = (sub.alarms || []).find((a) => a.id === id);
      if (al && now - p.at <= 8 * 3600000) acts.push({ sub, payload: wakePayload(al, 'Відбій тривоги: ' + short(region) + '. Можна вставати.') });
    }
  }
  return acts;
}
async function runActions(acts) {
  await Promise.all(acts.map((a) => pushTo(a.sub, a.payload)));
  if (acts.length) saveSubs();
}
const alarmTick = () => runActions(computeAlarmActions()).catch((e) => console.error('alarm', e.message));
export function cleanAlarms(list) {
  const clean = [];
  for (const a of (Array.isArray(list) ? list : []).slice(0, 5)) {
    const time = String((a && a.time) || '');
    if (!/^([01]\d|2[0-3]):[0-5]\d$/.test(time) || !REGIONS.includes(a.region)) continue;
    const days = [...new Set((Array.isArray(a.days) ? a.days : []).map(Number).filter((d) => d >= 1 && d <= 7))];
    if (!days.length) continue;
    const id = String(a.id || '').replace(/[^\w-]/g, '').slice(0, 20) || 'a' + clean.length;
    if (clean.some((c) => c.id === id)) continue;
    clean.push({ id, time, region: a.region, days, on: a.on !== false });
  }
  return clean;
}
export function applyAlarms(sub, clean, now = new Date()) {
  const old = new Map((sub.alarms || []).map((a) => [a.id, a]));
  const fired = {}, pending = {}, k = kyivParts(now);
  for (const a of clean) {
    const o = old.get(a.id);
    if (o && o.time === a.time && o.days.join() === a.days.join()) {
      if (sub.fired && sub.fired[a.id]) fired[a.id] = sub.fired[a.id];
      if (sub.pending && sub.pending[a.id] && o.region === a.region) pending[a.id] = sub.pending[a.id];
    }
    const [h, m] = a.time.split(':').map(Number), late = k.min - (h * 60 + m);
    if (late >= 0 && late <= 5 && a.days.includes(k.wd)) fired[a.id] = k.date; // збережено вже після часу: не дзвонити
  }
  sub.alarms = clean; sub.fired = fired; sub.pending = pending;
}

export async function sendPush(events) {
  const jobs = [];
  for (const sub of subs.values()) {
    let mine = events.filter((e) => sub.regions.includes(e.n));
    if (sub.onlyDanger) mine = mine.filter((e) => e.type === 'danger' || e.type === 'end');
    if (!mine.length) continue;
    let payload;
    if (mine.length === 1) payload = { title: mine[0].title, body: mine[0].body, tag: 'r-' + mine[0].n };
    else payload = { title: 'Зміни тривог: ' + mine.length, body: mine.map((e) => e.title).join('\n'), tag: 'multi' };
    jobs.push(pushTo(sub, payload));
  }
  await Promise.all(jobs);
}

/* ---------- HTTP ---------- */
const PUBLIC = path.join(__dirname, 'public');
const MIME = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.json': 'application/json', '.webmanifest': 'application/manifest+json', '.png': 'image/png', '.svg': 'image/svg+xml', '.ico': 'image/x-icon' };
const hits = new Map();
setInterval(() => hits.clear(), 60000).unref();
const limited = (ip, max) => { const n = (hits.get(ip) || 0) + 1; hits.set(ip, n); return n > max; };
const send = (res, code, body, headers = {}) => { res.writeHead(code, { 'X-Content-Type-Options': 'nosniff', ...headers }); res.end(body); };
const sendJson = (res, code, obj, headers = {}) => send(res, code, JSON.stringify(obj), { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-cache', ...headers });
function readBody(req, limit = 16384) {
  return new Promise((resolve, reject) => {
    let size = 0; const chunks = [];
    req.on('data', (c) => { size += c.length; if (size > limit) { reject(new Error('big')); req.destroy(); } else chunks.push(c); });
    req.on('end', () => { try { resolve(JSON.parse(Buffer.concat(chunks).toString() || '{}')); } catch (e) { reject(e); } });
    req.on('error', reject);
  });
}
const CSP = "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; manifest-src 'self'; worker-src 'self'; frame-ancestors 'none'";

export const server = http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url, 'http://x');
    const ip = (req.headers['x-forwarded-for'] || req.socket.remoteAddress || '').split(',')[0].trim();
    if (url.pathname === '/healthz') return send(res, 200, 'ok');
    if (url.pathname === '/api/state' && req.method === 'GET') {
      const etag = `W/"${state.version}-${state.source}"`;
      if (req.headers['if-none-match'] === etag) return send(res, 304, '', { ETag: etag, 'Cache-Control': 'no-cache' });
      const { events, ...rest } = state;
      return sendJson(res, 200, { ...rest, events, dangerKm: CONFIG.dangerKm, now: new Date().toISOString() }, { ETag: etag });
    }
    if (url.pathname === '/api/stats' && req.method === 'GET') return sendJson(res, 200, buildStats());
    if (url.pathname === '/api/alarms' && req.method === 'POST') {
      if (limited(ip, 40)) return sendJson(res, 429, { error: 'rate' });
      const b = await readBody(req);
      const sub = subs.get(b.endpoint);
      if (!sub) return sendJson(res, 404, { error: 'not subscribed' });
      const clean = cleanAlarms(b.alarms);
      applyAlarms(sub, clean);
      saveSubs();
      return sendJson(res, 200, { ok: true, alarms: clean });
    }
    if (url.pathname === '/api/push/key') return sendJson(res, 200, { key: vapid.publicKey });
    if (url.pathname === '/api/push/subscribe' && req.method === 'POST') {
      if (limited(ip, 30)) return sendJson(res, 429, { error: 'rate' });
      const b = await readBody(req);
      const s = b.subscription;
      if (!s || typeof s.endpoint !== 'string' || !s.endpoint.startsWith('https://') || s.endpoint.length > 1000 || !s.keys || typeof s.keys.p256dh !== 'string' || typeof s.keys.auth !== 'string') return sendJson(res, 400, { error: 'bad subscription' });
      if (!subs.has(s.endpoint) && subs.size >= 20000) return sendJson(res, 503, { error: 'full' });
      const regions = Array.isArray(b.regions) ? b.regions.filter((n) => REGIONS.includes(n)) : REGIONS;
      const old = subs.get(s.endpoint) || {};
      subs.set(s.endpoint, { subscription: { endpoint: s.endpoint, keys: { p256dh: s.keys.p256dh, auth: s.keys.auth } }, regions, onlyDanger: !!b.onlyDanger, updated: new Date().toISOString(), alarms: old.alarms || [], fired: old.fired || {}, pending: old.pending || {} });
      saveSubs();
      return sendJson(res, 200, { ok: true });
    }
    if (url.pathname === '/api/push/unsubscribe' && req.method === 'POST') {
      const b = await readBody(req);
      subs.delete(b.endpoint); saveSubs();
      return sendJson(res, 200, { ok: true });
    }
    if (url.pathname === '/api/push/test' && req.method === 'POST') {
      if (limited(ip, 5)) return sendJson(res, 429, { error: 'rate' });
      const b = await readBody(req);
      const sub = subs.get(b.endpoint);
      if (!sub) return sendJson(res, 404, { error: 'not subscribed' });
      await pushTo(sub, { title: 'Тестове сповіщення', body: 'Так виглядатиме тривога у вашій області.', tag: 'test' });
      return sendJson(res, 200, { ok: true });
    }
    if (req.method !== 'GET' && req.method !== 'HEAD') return send(res, 405, 'Method Not Allowed');
    let rel = decodeURIComponent(url.pathname);
    if (rel === '/') rel = '/index.html';
    const file = path.normalize(path.join(PUBLIC, rel));
    if (!file.startsWith(PUBLIC + path.sep)) return send(res, 403, 'Forbidden');
    fs.readFile(file, (err, buf) => {
      if (err) return send(res, 404, 'Not found');
      const ext = path.extname(file);
      send(res, 200, req.method === 'HEAD' ? '' : buf, {
        'Content-Type': MIME[ext] || 'application/octet-stream',
        'Cache-Control': file.endsWith('sw.js') || ext === '.html' ? 'no-cache' : 'public, max-age=300',
        'Content-Security-Policy': CSP, 'Referrer-Policy': 'no-referrer',
      });
    });
  } catch (e) {
    send(res, 400, 'Bad request');
  }
});

/* тестові хуки */
export const _internals = { state, subs, setUpstream(json) { lastJson = json; rebuild(); state.source = 'live'; state.updatedAt = new Date().toISOString(); state.version++; } };

if (!process.env.UA_ALERTS_NO_AUTOSTART) {
  server.listen(CONFIG.port, () => console.log(`Сервер тривог: http://localhost:${CONFIG.port} · токен ${CONFIG.token ? 'є' : 'НЕ ЗАДАНО (ALERTS_TOKEN)'} · підписок ${subs.size}`));
  pollAlerts();
  pollTargets();
  setInterval(alarmTick, 20000);
}
process.on('unhandledRejection', (e) => console.error('unhandled', e));
