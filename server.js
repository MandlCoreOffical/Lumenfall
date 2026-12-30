// Lumenfall server. No packages to install: run it with "node server.js".
//
//   /          the game, playable in the browser
//   /download  the game as one file, already connected to this server. Put this file in your GitHub release
//   /health    shows whether accounts work
//
// Settings (environment variables): UPSTASH_REDIS_REST_URL and UPSTASH_REDIS_REST_TOKEN. They may be the same as for
// other games: everything here is kept under names that start with "lf:". Render sets PORT and RENDER_EXTERNAL_URL itself.
// On your own computer, without those settings, accounts are kept in accounts.json next to this file.
'use strict';
const http = require('http'), crypto = require('crypto'), zlib = require('zlib'), fs = require('fs'), path = require('path');
const PORT = +process.env.PORT || 8080;

// ---------- the game ----------
const gameFile = path.join(__dirname, 'index.html');
const html = fs.existsSync(gameFile) ? fs.readFileSync(gameFile, 'utf8') : null;
const page = html && { raw: Buffer.from(html), gzip: zlib.gzipSync(html, { level: 9 }), tag: '"' + crypto.createHash('sha1').update(html).digest('hex').slice(0, 16) + '"' };
const connected = url => html.replace("const LF_SERVER = '';", () => `const LF_SERVER = '${url}';`);

// ---------- where accounts are kept ----------
const clean = s => String(s || '').trim().replace(/^["']|["']$/g, '');
const DB_URL = clean(process.env.UPSTASH_REDIS_REST_URL).replace(/\/+$/, ''), DB_KEY = clean(process.env.UPSTASH_REDIS_REST_TOKEN);
async function redis(...command) {
  const r = await fetch(DB_URL, { method: 'POST', headers: { Authorization: 'Bearer ' + DB_KEY, 'Content-Type': 'application/json' }, body: JSON.stringify(command), signal: AbortSignal.timeout(8000) });
  const j = await r.json().catch(() => ({}));
  if (!r.ok || j.error) throw new Error('database: ' + (j.error || r.status));
  return j.result;
}
const redisStore = {
  get: async (...k) => (await redis('MGET', ...k)).map(v => v ? JSON.parse(v) : null),
  add: async (k, v) => (await redis('SET', k, JSON.stringify(v), 'NX')) === 'OK',
  set: async (k, v) => { await redis('SET', k, JSON.stringify(v)); },
  del: async (...k) => { await redis('DEL', ...k); },
};
function fileStore() {
  const file = path.join(__dirname, 'accounts.json'), all = new Map(fs.existsSync(file) ? Object.entries(JSON.parse(fs.readFileSync(file, 'utf8'))) : []);
  const keep = () => { fs.writeFileSync(file + '.new', JSON.stringify(Object.fromEntries(all)), { mode: 0o600 }); fs.renameSync(file + '.new', file); };
  return {
    get: async (...k) => k.map(q => all.has(q) ? JSON.parse(all.get(q)) : null),
    add: async (k, v) => { if (all.has(k)) return false; all.set(k, JSON.stringify(v)); keep(); return true; },
    set: async (k, v) => { all.set(k, JSON.stringify(v)); keep(); },
    del: async (...k) => { k.forEach(q => all.delete(q)); keep(); },
  };
}
// Render's free plan wipes files whenever the server sleeps, so there accounts stay off until the database is set up
let db = null;
try { db = DB_URL && DB_KEY ? redisStore : process.env.RENDER ? null : fileStore(); } catch (e) { console.error('accounts.json cannot be read, so accounts are off:', e.message); }
if (!db) console.log('Accounts are OFF: add UPSTASH_REDIS_REST_URL and UPSTASH_REDIS_REST_TOKEN');
let health = { at: 0, state: null };
async function accountState() {
  if (!db) return 'off: add the two UPSTASH settings';
  if (db !== redisStore) return 'on (kept in a file)';
  if (!health.state || Date.now() - health.at > 30000) health = { at: Date.now(), state: redis('PING').then(() => 'on', () => 'NOT WORKING: check the two UPSTASH settings') };
  return health.state;
}
accountState().then(s => console.log('Accounts:', s));

// ---------- accounts ----------
// Passwords are never stored: only a salted scrypt hash, which cannot be turned back into the password. The same goes for sign-ins.
const SESSION = 365 * 864e5;                                  // ms a sign-in lasts
const sha = s => crypto.createHash('sha256').update(s).digest('hex');
class Refuse extends Error { constructor(status, text, more) { super(text); this.status = status; this.more = more; } }
const userKey = k => 'lf:user:' + k, saveKey = k => 'lf:save:' + k;
const nameOf = m => { const k = typeof m.name === 'string' ? m.name.trim().toLowerCase() : ''; return /^[a-z0-9_]{3,16}$/.test(k) ? k : ''; };

let line = Promise.resolve(), waiting = 0;                    // one password at a time, so the server never runs out of memory
function scramble(password, salt) {
  if (waiting > 20) throw new Refuse(503, 'The server is busy. Try again in a moment.');
  waiting++;
  const job = line.then(() => new Promise((ok, no) => crypto.scrypt(password, salt, 32, { N: 16384, r: 8, p: 1 }, (e, k) => e ? no(e) : ok(k))));
  line = job.then(() => waiting--, () => waiting--);
  return job;
}
const samePassword = async (u, password) => crypto.timingSafeEqual(await scramble(String(password || '').slice(0, 100), u ? u.salt : 'nobody'), Buffer.from(u ? u.hash : '0'.repeat(64), 'hex')) && !!u;
const goodPassword = (p, k) => {
  if (typeof p !== 'string' || p.length < 8 || p.length > 100) throw new Refuse(400, 'The password needs at least 8 characters.');
  if (p.toLowerCase() === k) throw new Refuse(400, 'The password cannot be the same as the username.');
};

const tries = new Map();                                      // how often something was tried in the last 15 minutes
setInterval(() => tries.clear(), 9e5).unref();
const tried = (k, max) => { if ((tries.get(k) || 0) >= max) throw new Refuse(429, 'Too many tries. Wait 15 minutes.'); };
const count = k => { if (tries.size < 50000 || tries.has(k)) tries.set(k, (tries.get(k) || 0) + 1); };

const locks = new Map();                                      // changes to one account wait for each other
function locked(k, fn) {
  const run = (locks.get(k) || Promise.resolve()).then(fn), end = run.catch(() => {});
  locks.set(k, end);
  end.then(() => { if (locks.get(k) === end) locks.delete(k); });
  return run;
}
function newKey(u) {
  const t = crypto.randomBytes(32).toString('hex');
  u.s = [...u.s.filter(q => q.at > Date.now() - SESSION), { h: sha(t), at: Date.now() }].slice(-10);
  return t;
}
async function signedIn(m) {                                  // -> [name, account, its saved journey]
  const k = nameOf(m), [u, save] = k ? await db.get(userKey(k), saveKey(k)) : [], h = sha(String(m.key));
  if (!u || !u.s.some(q => q.h === h && q.at > Date.now() - SESSION)) throw new Refuse(401, 'Please sign in again.');
  return [k, u, save, h];
}
const isId = v => typeof v === 'string' && /^[0-9a-f]{18}\.\d{1,9}$/.test(v);

const API = {
  async signup(m, ip) {
    const k = nameOf(m);
    if (!k) throw new Refuse(400, 'The username needs 3 to 16 letters, numbers or _.');
    goodPassword(m.password, k);
    tried('new ' + ip, 20);
    if ((await db.get(userKey(k)))[0]) throw new Refuse(409, 'That username is taken.');
    count('new ' + ip);
    const salt = crypto.randomBytes(16).toString('hex');
    const u = { name: m.name.trim(), salt, hash: (await scramble(m.password, salt)).toString('hex'), since: Date.now(), s: [] }, key = newKey(u);
    return locked(k, async () => { if (!await db.add(userKey(k), u)) throw new Refuse(409, 'That username is taken.'); return { name: u.name, key, save: null }; });
  },
  async signin(m, ip) {
    const k = nameOf(m), a = `in ${ip} ${k}`, b = 'in ' + ip, c = 'at ' + k;
    tried(a, 10); tried(b, 60); tried(c, 100);
    count(a); count(b); count(c);                             // counted before the slow part, so tries sent all at once count too
    const u = k ? (await db.get(userKey(k)))[0] : null, no = () => new Refuse(403, 'Wrong username or password.');
    if (!await samePassword(u, m.password)) throw no();
    tries.delete(a); for (const q of [b, c]) if (tries.has(q)) tries.set(q, tries.get(q) - 1);
    return locked(k, async () => {
      const [v, save] = await db.get(userKey(k), saveKey(k));
      if (!v || v.hash !== u.hash) throw no();
      const key = newKey(v); await db.set(userKey(k), v);
      return { name: v.name, key, save };
    });
  },
  load: async m => ({ save: (await signedIn(m))[2] }),
  // The new copy is only accepted by a computer that knows the copy it replaces, so nobody's progress is lost by surprise
  save: m => locked(nameOf(m), async () => {
    const [k, , now] = await signedIn(m);
    if (!isId(m.id) || typeof m.code !== 'string' || m.code.length > 300000 || !/^LUMENFALL-[0-9a-z]{1,8}-[A-Za-z0-9+/]+=*$/.test(m.code)) throw new Refuse(400, 'That is not a Lumenfall journey.');
    const known = !now || now.id === m.base || m.id.startsWith(m.pend + '.') && now.id.startsWith(m.pend + '.');
    if (!known) throw new Refuse(409, 'Your account has a different journey.', { save: now });
    if (now && now.id === m.id) return {};
    await db.set(saveKey(k), { id: m.id, at: Date.now(), code: m.code });
    return {};
  }),
  signout: m => locked(nameOf(m), async () => { const [k, u, , h] = await signedIn(m); u.s = u.s.filter(q => q.h !== h); await db.set(userKey(k), u); return {}; }),
  password: (m, ip) => locked(nameOf(m), async () => {
    const [k, u] = await signedIn(m), a = `pw ${ip} ${k}`;
    goodPassword(m.fresh, k); tried(a, 10); count(a);
    if (!await samePassword(u, m.password)) throw new Refuse(403, 'The old password is wrong.');
    u.salt = crypto.randomBytes(16).toString('hex'); u.hash = (await scramble(m.fresh, u.salt)).toString('hex'); u.s = []; // every other computer is signed out
    const key = newKey(u); await db.set(userKey(k), u); return { key };
  }),
  remove: (m, ip) => locked(nameOf(m), async () => {
    const [k, u] = await signedIn(m), a = `pw ${ip} ${k}`;
    tried(a, 10); count(a);
    if (!await samePassword(u, m.password)) throw new Refuse(403, 'The password is wrong.');
    await db.del(userKey(k), saveKey(k)); return {};
  }),
};

// The downloaded game runs from the player's own disk, so requests from anywhere are allowed. That is safe here:
// there are no cookies, and nothing works without the secret key the player got when signing in.
const ANY = { 'Access-Control-Allow-Origin': '*', 'Cache-Control': 'no-store' };
function api(req, res, name) {
  const answer = (status, o) => { if (res.headersSent) return; res.writeHead(status, { ...ANY, 'Content-Type': 'application/json' }); res.end(JSON.stringify(o)); };
  if (req.method !== 'POST' || !Object.hasOwn(API, name)) return answer(404, { error: 'Not found' });
  if (!db) return answer(503, { error: 'Accounts are not switched on yet on this server.' });
  const ip = String(req.headers['cf-connecting-ip'] || String(req.headers['x-forwarded-for'] || '').split(',')[0] || req.socket.remoteAddress).trim().slice(0, 60);
  let size = 0; const parts = [];
  req.on('error', () => {});
  req.on('data', d => { size += d.length; if (size > 400000) { answer(413, { error: 'Too big' }); req.destroy(); } else parts.push(d); });
  req.on('end', async () => {
    try {
      let m; try { m = JSON.parse(Buffer.concat(parts).toString()); } catch (e) { throw new Refuse(400, 'Not understood'); }
      if (!m || typeof m !== 'object') throw new Refuse(400, 'Not understood');
      answer(200, await API[name](m, ip));
    } catch (e) {
      if (e instanceof Refuse) return answer(e.status, { error: e.message, ...e.more });
      console.error('account error:', e.message);
      answer(503, { error: 'The accounts cannot be reached right now. Try again in a moment.' });
    }
  });
}

http.createServer(async (req, res) => {
  const url = req.url.split('?')[0], text = (status, t) => { res.writeHead(status, { 'Content-Type': 'text/plain; charset=utf-8' }); res.end(t); };
  if (url === '/health') { const accounts = await accountState(); res.writeHead(200, { ...ANY, 'Content-Type': 'application/json' }); return res.end(JSON.stringify({ game: 'lumenfall', accounts })); }
  if (url.startsWith('/api/')) return api(req, res, url.slice(5));
  if (req.method !== 'GET' && req.method !== 'HEAD') return text(405, 'Not allowed');
  if (url !== '/' && url !== '/index.html' && url !== '/download') return text(404, 'Not found');
    if (url !== '/download' && !/^https:\/\/mandlcore(offical)?\.github\.io(\/|$)/i.test(String(req.headers.referer || ''))) { res.writeHead(404, { 'Content-Type': 'text/plain', 'Cache-Control': 'no-store' }); return res.end('404 Not found'); }
  if (!html) return text(500, 'Upload index.html next to server.js, then deploy again.');
  const head = { 'Content-Type': 'text/html; charset=utf-8', 'X-Content-Type-Options': 'nosniff' };
  if (url === '/download') {
    const here = process.env.RENDER_EXTERNAL_URL || (req.headers['x-forwarded-proto'] || 'http').split(',')[0] + '://' + req.headers.host;
    if (!/^https?:\/\/[A-Za-z0-9.-]+(:\d+)?$/.test(here)) return text(400, 'Unknown address');
    res.writeHead(200, { ...head, 'Content-Disposition': 'attachment; filename="Lumenfall.html"', 'Cache-Control': 'no-store' });
    return res.end(req.method === 'HEAD' ? undefined : connected(here));
  }
  Object.assign(head, { 'Cache-Control': 'no-cache', ETag: page.tag, Vary: 'Accept-Encoding' });
  if (req.headers['if-none-match'] === page.tag) { res.writeHead(304, head); return res.end(); }
  const zip = /\bgzip\b/.test(String(req.headers['accept-encoding'] || '')), body = zip ? page.gzip : page.raw;
  if (zip) head['Content-Encoding'] = 'gzip';
  head['Content-Length'] = body.length;
  res.writeHead(200, head); res.end(req.method === 'HEAD' ? undefined : body);
}).listen(PORT, () => console.log('Lumenfall is ready on port ' + PORT));
