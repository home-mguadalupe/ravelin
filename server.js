// Ravelin: FortiGate fleet backups, inventory and security web UI - zero dependencies, run with `node server.js`.
const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const zlib = require('node:zlib');
const { pipeline } = require('node:stream');
const { promisify } = require('node:util');
const { testConnection } = require('./lib/fortigate');
const jobs = require('./lib/jobs');
const retention = require('./lib/retention');
const firewalls = require('./lib/firewalls');
const proxies = require('./lib/proxies');
const searches = require('./lib/searches');
const { search } = require('./lib/search');
const push = require('./lib/push');
const playbook = require('./lib/playbook');
const { compare, CHECKS } = require('./lib/audit');
const { auditFile, mitigationFor, policiesFor, findIp } = require('./lib/auditstore');
const { parseConditions, parseFilters, allIps } = require('./lib/criteria');
const { parseSkip } = require('./lib/ignore');
const ipalongside = require('./lib/ipalongside');
const traffic = require('./lib/traffic');
const compliance = require('./lib/compliance');
const cve = require('./lib/cve');
const threatfeeds = require('./lib/threatfeeds');
const plan = require('./lib/plan');
const auth = require('./lib/auth');
const agents = require('./lib/agents');
const agentapi = require('./lib/agentapi');
const webaddress = require('./lib/webaddress');
// Inventory DB is optional: only loaded when DATABASE_URL is set.
const inventory = process.env.DATABASE_URL ? require('./lib/inventory') : null;
const iplookup = process.env.DATABASE_URL ? require('./lib/iplookup') : null;
const routes = process.env.DATABASE_URL ? require('./lib/routes') : null;
const feedstore = process.env.DATABASE_URL ? require('./lib/feedstore') : null;
const usage = process.env.DATABASE_URL ? require('./lib/usage') : null;
const policydelete = process.env.DATABASE_URL ? require('./lib/policydelete') : null;

const PORT = Number(process.env.PORT) || 5555;
const BIND = process.env.BIND || '0.0.0.0';
// Writing to firewalls is opt-in, on top of the login.
const PUSH_ENABLED = process.env.ENABLE_PUSH === '1';
const DATA_DIR = path.join(__dirname, 'data');
const BACKUP_DIR = path.join(__dirname, 'backups');

// Both hold secrets (master key, device configs): owner-only access.
for (const dir of [DATA_DIR, BACKUP_DIR]) {
  fs.mkdirSync(dir, { recursive: true });
  fs.chmodSync(dir, 0o700);
}

// API keys and proxy passwords never leave the server, not even masked.
const publicView = ({ apiKey, apiKeyLast4, proxyPassword, ...fw }) => fw;

async function validateInput(b) {
  const host = String(b.host || '').trim();
  const apiKey = String(b.apiKey || '').trim();
  const port = Number(b.port) || 443;
  if (!/^[a-zA-Z0-9.\-:\[\]]+$/.test(host)) throw new Error('Invalid IP / hostname');
  if (!apiKey) throw new Error('API key is required');
  if (port < 1 || port > 65535) throw new Error('Invalid port');
  return { name: String(b.name || '').trim(), host, port, apiKey, verifyTls: !!b.verifyTls, ...await proxies.resolve(b) };
}

// Identifies the device a backup belongs to (hostname from its .meta.json sidecar, else the
// hostname prefix of the file name), its address and when it was taken.
// Kept in memory: neither changes once written, and most pages need them for every backup.
const known = new Map(); // file -> { device, host, mtime }
function backupDevice(file) {
  if (known.has(file)) return known.get(file);
  const full = path.join(BACKUP_DIR, file);
  let meta;
  try {
    meta = JSON.parse(fs.readFileSync(full.replace(/\.conf$/, '.meta.json'), 'utf8'));
  } catch {}
  const keep = !!meta; // without one, it may still come
  meta ||= {};
  const taken = meta.takenAt ? new Date(meta.takenAt) : null;
  // Names can have "_" too: the host is what follows the last one.
  const [, name, host] = retention.stemOf(file).match(/^(.*)_(.*)$/) || [null, retention.stemOf(file)];
  const b = {
    device: meta.hostname || name,
    host: meta.host || host,
    mtime: taken && !isNaN(taken) ? taken : fs.statSync(full).mtime,
  };
  if (keep) known.set(file, b);
  return b;
}

function backupFiles() {
  const files = fs.readdirSync(BACKUP_DIR).filter((f) => f.endsWith('.conf'));
  if (known.size > files.length) { // some were deleted
    const there = new Set(files);
    for (const f of known.keys()) if (!there.has(f)) known.delete(f);
  }
  return files;
}

// Backups grouped by device, newest first.
function backupsByDevice() {
  const byDevice = new Map();
  for (const f of backupFiles()) {
    const b = { file: f, ...backupDevice(f) };
    if (!byDevice.has(b.device)) byDevice.set(b.device, []);
    byDevice.get(b.device).push(b);
  }
  for (const all of byDevice.values()) all.sort((a, b) => b.mtime - a.mtime);
  return byDevice;
}

// The VDOMs of a VDOM category by the hostname of their device, [{ hostname, vdom }]; null without one.
async function categoryPlaces(category) {
  if (!category) return null;
  const list = await firewalls.list();
  const vdomsOf = (f) => Object.entries(f.vdomCategories).filter(([, names]) => names.some((n) => n.toLowerCase() === category)).map(([vdom]) => vdom);
  if (!list.some((f) => vdomsOf(f).length)) throw new Error(`Invalid VDOM category "${category}": there is none with this name`);
  return [...backupsByDevice()].flatMap(([device, [b]]) => list.filter((f) => f.host === b.host).flatMap(vdomsOf).map((vdom) => ({ hostname: String(device), vdom })));
}

agentapi.init({ backupsByDevice, backupDir: BACKUP_DIR, pushEnabled: PUSH_ENABLED });

// Every policy of the newest backup of each device, with its status and last use.
async function policyLists() {
  const byHost = new Map((await firewalls.list()).map((f) => [f.host, f.id]));
  const stored = usage ? await usage.latest() : new Map();
  const deleted = policydelete ? await policydelete.deletedAt() : new Map();
  const auto = jobs.status();
  const devices = [];
  for (const [device, all] of backupsByDevice()) {
    const b = all[0];
    const base = { file: b.file, takenAt: b.mtime, hostname: device };
    try {
      const { multiVdom, policies } = await policiesFor(path.join(BACKUP_DIR, b.file));
      const id = byHost.get(b.host);
      const use = stored.get(id);
      devices.push({
        ...base, multiVdom, firewallId: id || null,
        usage: { checkedAt: use?.checkedAt || null, errors: use?.errors || [], error: auto.usage[id]?.error || null, inList: !!id },
        // Those deleted since this backup are left out.
        policies: policies.filter((pol) => !(deleted.get(`${id}/${pol.vdom}/${pol.id}/${pol.uuid || ''}`) > b.mtime)).map((pol) => {
          const { uuid } = pol;
          const u = use?.policies.get(`${pol.vdom}/${pol.id}`);
          // The policy was replaced by another one with the same ID after this backup.
          if (!u || (uuid && u.uuid && uuid !== u.uuid)) return { ...pol, usage: null };
          return { ...pol, usage: { lastUsed: u.lastUsed, hits: u.hits, watchedSince: u.watchedSince, checkedAt: u.checkedAt } };
        }),
      });
    } catch (err) {
      devices.push({ ...base, error: err.message });
    }
  }
  devices.sort((a, b) => String(a.hostname).localeCompare(String(b.hostname)));
  return { auto, devices };
}

async function auditOrError(file) {
  try {
    return await auditFile(path.join(BACKUP_DIR, file));
  } catch (err) {
    return { error: err.message };
  }
}

// ---------- http helpers ----------
// Sent with every answer. The pages have their scripts and styles inline and load nothing from
// elsewhere; no other site may show them in a frame, where a click could be led astray.
const HEADERS = {
  'Content-Security-Policy': "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; "
    + "img-src 'self' data: blob:; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
  'X-Frame-Options': 'DENY',
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'same-origin',
  'Cache-Control': 'no-store', // unless the answer says otherwise
};

// Large inventory responses (tens of thousands of objects) are gzipped when `req` is given.
function send(res, status, data, req) {
  const body = JSON.stringify(data);
  const headers = { 'Content-Type': 'application/json' };
  if (req && body.length > 16384 && /\bgzip\b/.test(req.headers['accept-encoding'] || '')) {
    // Not gzipSync: everyone else would wait for it.
    zlib.gzip(body, (err, gz) => {
      if (err) return res.destroy();
      res.writeHead(status, { ...headers, 'Content-Encoding': 'gzip' });
      res.end(gz);
    });
    return;
  }
  res.writeHead(status, headers);
  res.end(body);
}

const MAX_BODY = 1e6;

function readJson(req) {
  return new Promise((resolve, reject) => {
    const parts = []; // joined before decoding: a letter can be split between two of them
    let size = 0;
    req.on('data', (c) => {
      size += c.length;
      if (size <= MAX_BODY) return parts.push(c);
      parts.length = 0; // the rest is read and dropped, so that the answer arrives
      reject(Object.assign(new Error('The request is too large'), { status: 413 }));
    });
    req.on('error', reject); // the client is gone
    req.on('end', () => {
      try {
        const raw = Buffer.concat(parts).toString('utf8');
        resolve(raw ? JSON.parse(raw) : {});
      } catch {
        reject(Object.assign(new Error('Invalid JSON body'), { status: 400 }));
      }
    });
  });
}

const COMPRESS = {
  br: (b) => promisify(zlib.brotliCompress)(b, { params: { [zlib.constants.BROTLI_PARAM_QUALITY]: 10 } }),
  gzip: promisify(zlib.gzip),
};
const pages = new Map(); // "<file> <encoding>" -> { mtimeMs, body: promise }

// A page, compressed only once for each version of its file.
async function pageBody(file, encoding) {
  const full = path.join(__dirname, 'public', file);
  const { mtimeMs } = await fs.promises.stat(full);
  const key = `${file} ${encoding}`;
  if (pages.get(key)?.mtimeMs !== mtimeMs) {
    const body = fs.promises.readFile(full).then((b) => (encoding ? COMPRESS[encoding](b) : b));
    pages.set(key, { mtimeMs, body });
    body.catch(() => pages.delete(key));
  }
  return pages.get(key).body;
}

// Browsers do not cache pages, so the back button never shows one after logging out.
async function sendPage(req, res, file) {
  const encoding = Object.keys(COMPRESS).find((e) => new RegExp(`\\b${e}\\b`).test(req.headers['accept-encoding'] || ''));
  const body = await pageBody(file, encoding);
  res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', Vary: 'Accept-Encoding', ...(encoding && { 'Content-Encoding': encoding }) });
  res.end(body);
}

// Sends a file as it is. pipeline() closes it when the client goes away in the middle, and a
// read error ends this answer only, not the server.
async function sendFile(res, full, headers) {
  const st = await fs.promises.stat(full).catch(() => null);
  if (!st?.isFile()) return send(res, 404, { error: 'Not found' });
  res.writeHead(200, { ...headers, 'Content-Length': st.size });
  // `end`: not what is added to the file meanwhile, which would not fit the length.
  pipeline(st.size ? fs.createReadStream(full, { end: st.size - 1 }) : [], res, () => {});
}

// The only static files, served without a login because the login page uses them.
// The font never changes under its name; the others are checked again after an hour.
const ASSETS = {
  '/assets/archivo.woff2': ['font/woff2', 'public, max-age=31536000, immutable'],
  '/assets/fort.svg': ['image/svg+xml', 'public, max-age=3600'],
  '/assets/auth.css': ['text/css; charset=utf-8', 'public, max-age=3600'],
};

const safeName = (s) => s.replace(/[^a-zA-Z0-9._-]/g, '_');

// ---------- routes ----------
// A push / delete body's { targets: [{ firewall: id, vdom }] } (or { firewalls: [ids], vdom }
// for one VDOM on each) as [{ fw, vdom }], without duplicates. null when a firewall is unknown.
async function pushTargets(b) {
  const raw = Array.isArray(b.targets) ? b.targets
    : (Array.isArray(b.firewalls) ? b.firewalls : []).map((firewall) => ({ firewall, vdom: b.vdom }));
  const seen = new Set();
  const wanted = raw.map((t) => ({ id: String(t?.firewall ?? ''), vdom: String(t?.vdom || 'root') }))
    .filter((t) => !seen.has(`${t.id}|${t.vdom}`) && seen.add(`${t.id}|${t.vdom}`));
  if (!wanted.length) throw new Error('Select at least one firewall and VDOM');
  const fwById = new Map();
  for (const id of new Set(wanted.map((t) => t.id))) {
    const fw = await firewalls.get(id);
    if (!fw) return null;
    fwById.set(id, fw);
  }
  return wanted.map((t) => ({ fw: fwById.get(t.id), vdom: t.vdom }));
}

async function handle(req, res) {
  const url = new URL(req.url, 'http://localhost');
  const p = url.pathname;
  const m = req.method;
  let match;

  if (m === 'GET' && Object.hasOwn(ASSETS, p)) {
    const [type, cache] = ASSETS[p];
    return sendFile(res, path.join(__dirname, 'public', p), { 'Content-Type': type, 'Cache-Control': cache });
  }

  // ---------- login ----------
  // Everything below the login routes needs a session.
  if (m !== 'GET' && m !== 'HEAD' && !auth.sameOrigin(req)) {
    return send(res, 403, { error: 'Cross-site request refused' });
  }

  // ---------- AI agents ----------
  // Their own API, with a token instead of a session. Neither works in place of the other.
  if (p.startsWith('/api/agent/')) return agentapi.handle(req, res, url, { send, readJson });

  // Answers an auth.js result: sets the session cookie, or sends its error.
  const authResult = (r, ok = { ok: true }) => {
    if (r.cookie) res.setHeader('Set-Cookie', r.cookie);
    if (r.retryAfter) res.setHeader('Retry-After', r.retryAfter);
    return r.error ? send(res, r.status, { error: r.error }) : send(res, 200, ok);
  };

  if (m === 'POST' && p === '/api/login') {
    const b = await readJson(req);
    return authResult(await auth.login(req, b.user, b.password));
  }

  if (m === 'POST' && p === '/api/logout') {
    res.setHeader('Set-Cookie', auth.logout(req));
    return send(res, 200, { ok: true });
  }

  // Whether the login form should mention the temporary login.
  if (m === 'GET' && p === '/api/login/info') {
    return send(res, 200, { firstStart: auth.setupPending() });
  }

  const user = auth.user(req);

  // The temporary login (no account yet) can only create the first admin.
  if (user?.role === 'setup') {
    if (m === 'GET' && p === '/setup') return sendPage(req, res, 'setup.html');
    if (m === 'POST' && p === '/api/setup') {
      const b = await readJson(req);
      const name = webaddress.normName(b.name); // a wrong one is refused before the account exists
      const r = await auth.setup(req, user, b.user, b.password);
      if (r.cookie && webaddress.managed) {
        // The account counts, also when this fails: Web address can set it later.
        await webaddress.save({ ...webaddress.fromHost(req), ...(name && { name }) })
          .catch((err) => console.error(`Web address: ${err.message}`));
      }
      return authResult(r);
    }
    if (m === 'GET' && p === '/api/webaddress') return send(res, 200, await webaddress.status(req));
    if (p.startsWith('/api/')) return send(res, 403, { error: 'Create your own admin account first: open /setup' });
    res.writeHead(302, { Location: '/setup' });
    return res.end();
  }

  if (m === 'GET' && (p === '/login' || p === '/setup')) {
    if (user) {
      res.writeHead(302, { Location: '/' });
      return res.end();
    }
    if (p === '/setup') {
      res.writeHead(302, { Location: '/login' });
      return res.end();
    }
    return sendPage(req, res, 'login.html');
  }

  if (!user) {
    if (p.startsWith('/api/')) return send(res, 401, { error: 'Not logged in' });
    // Pages send the browser to the login form, which comes back here afterwards.
    const next = p === '/' ? '' : `?next=${encodeURIComponent(p + url.search)}`;
    res.writeHead(302, { Location: `/login${next}` });
    return res.end();
  }

  if (!auth.allowed(user, m, p)) return send(res, 403, { error: 'Read-only account: ask an admin' });

  // ---------- accounts ----------
  if (m === 'GET' && p === '/api/me') {
    return send(res, 200, { ...user, minPassword: auth.MIN_PASSWORD });
  }

  if (m === 'POST' && p === '/api/me/password') {
    const b = await readJson(req);
    return authResult(await auth.changeOwnPassword(req, user, b.current, b.password));
  }

  if (m === 'GET' && p === '/api/users') {
    return send(res, 200, await auth.listUsers());
  }

  if (m === 'POST' && p === '/api/users') {
    const b = await readJson(req);
    return send(res, 201, await auth.addUser(b.user, b.role, b.password));
  }

  match = p.match(/^\/api\/users\/([^/]+)$/);
  if ((m === 'PATCH' || m === 'DELETE') && match) {
    const name = decodeURIComponent(match[1]);
    const r = m === 'PATCH' ? await auth.updateUser(user, name, await readJson(req)) : await auth.removeUser(user, name);
    if (m === 'DELETE' && r.ok) { // nothing is left for a later account with this name
      const gone = name.trim().toLowerCase();
      await searches.removeUser(gone);
      for (const a of agents.list()) if (a.createdBy === gone) agents.revoke(a.id, user.name);
    }
    return authResult(r, r.user || { ok: true });
  }

  // ---------- AI agents: tokens and requests (admins) ----------
  if (m === 'GET' && p === '/api/agents') {
    return send(res, 200, agentapi.overview(), req);
  }

  // Body: { name, access: read|objects|policies, firewalls: [ids], days }. The only answer with the token.
  if (m === 'POST' && p === '/api/agents') {
    const known = (await firewalls.list()).map((f) => f.id);
    return send(res, 201, agents.create(await readJson(req), known, user.name));
  }

  // The stop button. Body: { paused }.
  if (m === 'PUT' && p === '/api/agents/paused') {
    const { paused } = await readJson(req);
    if (typeof paused !== 'boolean') throw new Error('paused must be true or false');
    agents.pause(paused, user.name);
    return send(res, 200, { ok: true });
  }

  // Body: { digest, password } to approve what was shown, { note } to reject.
  match = p.match(/^\/api\/agents\/requests\/([\w-]+)\/(approve|reject)$/);
  if (m === 'POST' && match) {
    const b = await readJson(req);
    try {
      if (match[2] === 'reject') return send(res, 200, agentapi.reject(match[1], b.note, user.name));
      return send(res, 200, await agentapi.approve(match[1], b, user.name, () => auth.confirmPassword(req, user, b.password)));
    } catch (err) {
      return send(res, err.status || 400, { error: err.message, code: err.code });
    }
  }

  match = p.match(/^\/api\/agents\/([0-9a-f]+)$/);
  if (m === 'DELETE' && match) {
    return agents.revoke(match[1], user.name) ? send(res, 200, { ok: true }) : send(res, 404, { error: 'Agent not found' });
  }

  // ---------- web address and HTTPS ----------
  if (m === 'GET' && p === '/api/webaddress') {
    return send(res, 200, await webaddress.status(req));
  }

  // Body: { ip, name }; empty removes it.
  if (m === 'PUT' && p === '/api/webaddress') {
    await webaddress.save(await readJson(req));
    return send(res, 200, await webaddress.status(req));
  }

  // The CA certificate, for computers to trust. It is public: the key stays in Caddy.
  if (m === 'GET' && p === '/api/webaddress/ca.crt') {
    if (!webaddress.managed) return send(res, 404, { error: 'HTTPS is not managed by Ravelin here' });
    const pem = await webaddress.caCert();
    res.writeHead(200, { 'Content-Type': 'application/x-x509-ca-cert', 'Content-Disposition': 'attachment; filename="ravelin-ca.crt"' });
    return res.end(pem);
  }

  // ---------- saved searches (each user's own) ----------
  if (m === 'GET' && p === '/api/searches') {
    return send(res, 200, await searches.list(user.name));
  }

  // Body: { view: "iplookup" | "inventory", name, params }; the same name replaces it.
  if (m === 'POST' && p === '/api/searches') {
    return send(res, 200, await searches.save(user.name, await readJson(req)));
  }

  match = p.match(/^\/api\/searches\/([\w-]+)$/);
  if (m === 'DELETE' && match) {
    await searches.remove(user.name, match[1]);
    return send(res, 200, { ok: true });
  }

  if (m === 'GET' && (p === '/' || p === '/report' || p === '/deletions')) {
    return sendPage(req, res, { '/': 'index.html', '/report': 'report.html', '/deletions': 'deletions.html' }[p]);
  }

  if (m === 'GET' && p === '/api/firewalls') {
    return send(res, 200, (await firewalls.list()).map(publicView));
  }

  if (m === 'POST' && p === '/api/firewalls') {
    const body = await readJson(req);
    const fw = { id: crypto.randomUUID(), ...await validateInput(body) };
    if (!fw.name) {
      try {
        fw.name = (await testConnection(fw)).hostname;
      } catch {}
      if (!fw.name) Object.assign(fw, { name: fw.host, autoName: true });
    }
    const added = await firewalls.add(fw);
    if (body.saveProxy) await proxies.save(fw);
    return send(res, 201, publicView(added));
  }

  // Proxies saved for reuse, without their passwords.
  if (m === 'GET' && p === '/api/proxies') {
    return send(res, 200, await proxies.list());
  }

  match = p.match(/^\/api\/proxies\/([\w-]+)$/);
  if (m === 'DELETE' && match) {
    await proxies.remove(match[1]);
    return send(res, 200, { ok: true });
  }

  // VDOM categories are read with the firewalls (vdomCategories). Body: { name, was, vdoms:
  // [{ firewall: id, vdom }] }: these become the only VDOMs of the category. `was` is its name
  // until now, to change one that exists.
  if (m === 'PUT' && p === '/api/vdom-categories') {
    const b = await readJson(req);
    if (!Array.isArray(b.vdoms) || !b.vdoms.length) throw new Error('Tick at least one VDOM');
    await firewalls.setVdomCategory({ name: b.name, was: b.was, vdoms: b.vdoms.map((v) => ({ firewall: String(v?.firewall), vdom: push.vdomName(v?.vdom) })) });
    return send(res, 200, { ok: true });
  }

  match = p.match(/^\/api\/vdom-categories\/([^/]+)$/);
  if (m === 'DELETE' && match) {
    const name = decodeURIComponent(match[1]);
    await firewalls.setVdomCategory({ name, was: name, vdoms: [] });
    return send(res, 200, { ok: true });
  }

  if (m === 'GET' && p === '/api/categories') {
    return send(res, 200, await firewalls.categories());
  }

  // Test credentials before saving them.
  if (m === 'POST' && p === '/api/test') {
    return send(res, 200, await testConnection(await validateInput(await readJson(req))));
  }

  if (m === 'GET' && p === '/api/backups') {
    const files = backupFiles()
      .map((f) => {
        const st = fs.statSync(path.join(BACKUP_DIR, f));
        const { device, host } = backupDevice(f);
        return { file: f, size: st.size, date: st.mtime, device, host };
      })
      .sort((a, b) => b.date - a.date);
    return send(res, 200, files, req);
  }

  // Backups that need not be kept (see lib/retention.js). GET only lists them; POST { id } deletes
  // the ones in the list with that id.
  if (m === 'GET' && p === '/api/backups/cleanup') {
    return send(res, 200, await retention.plan(), req);
  }
  if (m === 'POST' && p === '/api/backups/cleanup') {
    const { id } = await readJson(req);
    if (typeof id !== 'string') return send(res, 400, { error: 'The id of the list to delete is required' });
    return send(res, 200, await retention.clean({ id, by: user.name }));
  }

  // Search inside backup files: ?q=&regex=1&case=1&in=<config path>&file=<one file>&after=<lines below>
  // &latest=1 searches only the newest backup of each device.
  if (m === 'GET' && p === '/api/search') {
    const q = url.searchParams;
    const only = q.get('file') ? path.basename(q.get('file')) : null;
    let files = backupFiles()
      .filter((f) => !only || f === only)
      .map((f) => ({ name: f, path: path.join(BACKUP_DIR, f), ...backupDevice(f) }))
      .sort((a, b) => b.mtime - a.mtime);
    if (q.get('latest') === '1') {
      const seen = new Set();
      files = files.filter((f) => !seen.has(f.device) && seen.add(f.device));
    }
    return send(res, 200, await search(files, q.get('q') || '', {
      regex: q.get('regex') === '1',
      caseSensitive: q.get('case') === '1',
      within: q.get('in') || '',
      after: Number(q.get('after')) || 0,
    }));
  }

  // Security audit of the newest backup of each device (or of one ?file=), plus the
  // security-relevant changes between its last ?history= (default 20) backups.
  if (m === 'GET' && p === '/api/audit') {
    const only = url.searchParams.get('file') ? path.basename(url.searchParams.get('file')) : null;
    const history = Math.min(100, Math.max(0, Number(url.searchParams.get('history') ?? 20) || 0));
    const run = (f) => auditOrError(f.file);
    const devices = [];
    for (const [device, all] of backupsByDevice()) {
      const start = only ? all.findIndex((f) => f.file === only) : 0;
      if (start === -1) continue;
      const files = all.slice(start, start + history + 1);
      const audits = await Promise.all(files.map(run));
      const { state, validUntil, ...latest } = audits[0];
      const changes = [];
      for (let i = 0; i + 1 < files.length; i++) {
        if (audits[i].error || audits[i + 1].error) continue;
        const c = compare(audits[i + 1], audits[i]);
        if (c.items.length || c.newFindings.length || c.resolvedFindings.length) {
          changes.push({ from: files[i + 1].mtime, to: files[i].mtime, fromFile: files[i + 1].file, toFile: files[i].file, ...c });
        }
      }
      devices.push({ file: files[0].file, takenAt: files[0].mtime, device: { hostname: device }, ...latest, changes, compared: files.length - 1 });
    }
    if (only && !devices.length) return send(res, 404, { error: 'Not found' });
    devices.sort((a, b) => String(a.device.hostname).localeCompare(String(b.device.hostname)));
    return send(res, 200, { checks: CHECKS, devices }, req);
  }

  // Compliance with a framework (?framework=cis|pci) of the newest backup of each device,
  // or of one ?file=.
  if (m === 'GET' && p === '/api/compliance') {
    const fwId = url.searchParams.get('framework') || 'cis';
    if (!compliance.FRAMEWORKS[fwId]) return send(res, 400, { error: `Unknown framework ${fwId}` });
    const only = url.searchParams.get('file') ? path.basename(url.searchParams.get('file')) : null;
    const devices = [];
    for (const [device, all] of backupsByDevice()) {
      const b = only ? all.find((f) => f.file === only) : all[0];
      if (!b) continue;
      const r = await auditOrError(b.file);
      const base = { file: b.file, takenAt: b.mtime, device: { ...(r.device || {}), hostname: device } };
      devices.push(r.error ? { ...base, error: r.error } : { ...base, ...compliance.evaluate(fwId, r) });
    }
    if (only && !devices.length) return send(res, 404, { error: 'Not found' });
    devices.sort((a, b) => String(a.device.hostname).localeCompare(String(b.device.hostname)));
    const { sections, ...meta } = compliance.FRAMEWORKS[fwId];
    return send(res, 200, { frameworks: compliance.frameworks(), framework: meta, checks: CHECKS, devices, generatedAt: new Date() }, req);
  }

  // What to do, most urgent first: the findings, CVEs and policy problems of the newest backup
  // of each device as one list of tasks. Uses the stored CVE list, never downloads it.
  if (m === 'GET' && p === '/api/plan') {
    const { db } = await cve.load({ cachedOnly: true });
    const lists = new Map((await policyLists()).devices.map((d) => [d.file, d.policies]));
    const devices = await Promise.all([...backupsByDevice()].map(async ([device, [b]]) => {
      const full = path.join(BACKUP_DIR, b.file);
      const base = { file: b.file, takenAt: b.mtime, hostname: device };
      try {
        const [audit, mitigation] = [await auditFile(full), await mitigationFor(full)];
        return { ...base, audit, mitigation, cves: db ? cve.forBackup(full, db.cves) : null, policies: lists.get(b.file) };
      } catch (err) {
        return { ...base, error: err.message };
      }
    }));
    devices.sort((a, b) => String(a.hostname).localeCompare(String(b.hostname)));
    return send(res, 200, {
      tasks: plan.build(devices),
      cveList: !!db,
      devices: devices.map(({ file, takenAt, hostname, error }) => ({ file, takenAt, hostname, error })),
    }, req);
  }

  // Risky firewall policies of the newest backup of each device and how to fix each one.
  if (m === 'GET' && p === '/api/mitigation') {
    const devices = [];
    for (const [device, all] of backupsByDevice()) {
      const b = all[0];
      const base = { file: b.file, takenAt: b.mtime, hostname: device };
      try {
        devices.push({ ...base, ...(await mitigationFor(path.join(BACKUP_DIR, b.file))) });
      } catch (err) {
        devices.push({ ...base, error: err.message });
      }
    }
    devices.sort((a, b) => String(a.hostname).localeCompare(String(b.hostname)));
    return send(res, 200, { devices }, req);
  }

  // Every firewall policy of the newest backup of each device, with its status and (with the
  // inventory database) when it was last used.
  if (m === 'GET' && p === '/api/policies') {
    const { auto, devices } = await policyLists();
    return send(res, 200, { storing: !!usage, canDelete: PUSH_ENABLED && !!policydelete, usageHours: auto.usageHours, devices }, req);
  }

  // Documentation of the policies deleted here (?batch= for one deletion).
  if (m === 'GET' && p === '/api/policies/deletions') {
    if (!policydelete) return send(res, 503, { error: 'Deletions are documented in the inventory database: set DATABASE_URL' });
    return send(res, 200, { deletions: await policydelete.list({ batch: url.searchParams.get('batch') }), generatedAt: new Date() }, req);
  }

  // Body: { firewall: id, category: disabled|expired|unused, days, reason, ticket, batch, policies: [{ vdom, id, uuid }] }.
  // Backs the firewall up, checks each policy again, documents it and deletes it.
  if (m === 'POST' && p === '/api/policies/delete') {
    if (!policydelete) return send(res, 503, { error: 'Deletions are documented in the inventory database: set DATABASE_URL' });
    if (!PUSH_ENABLED) return send(res, 403, { error: 'Changing firewalls is disabled. Start the server with ENABLE_PUSH=1 to enable it.' });
    const b = await readJson(req);
    const fw = await firewalls.get(String(b.firewall || ''));
    if (!fw) return send(res, 404, { error: 'Firewall not found' });
    return send(res, 200, await policydelete.remove(fw, b, user.name));
  }

  // Known CVEs of the FortiOS version in the newest backup of each device, and whether the
  // affected feature is in use there. ?refresh=1 downloads the CVE list again, ?cached=1
  // never downloads (used by the Overview, which must not wait for the internet).
  if (m === 'GET' && p === '/api/cves') {
    const q = url.searchParams;
    const { db, source } = await cve.load({ force: q.get('refresh') === '1', cachedOnly: q.get('cached') === '1' });
    const devices = [];
    for (const [device, all] of backupsByDevice()) {
      const b = all[0];
      const base = { file: b.file, takenAt: b.mtime, hostname: device };
      if (!db) { devices.push(base); continue; }
      try {
        devices.push({ ...base, ...cve.forBackup(path.join(BACKUP_DIR, b.file), db.cves) });
      } catch (err) {
        devices.push({ ...base, error: err.message });
      }
    }
    devices.sort((a, b) => String(a.hostname).localeCompare(String(b.hostname)));
    return send(res, 200, { source, devices }, req);
  }

  // Threat feeds (external connectors) in the newest backup of each device: where each one
  // is used and what looks wrong. `firewallId` is set when the device can be asked for
  // live status; `stored` is its newest stored status (with the inventory database).
  if (m === 'GET' && p === '/api/threatfeeds') {
    const byHost = new Map((await firewalls.list()).map((f) => [f.host, f.id]));
    const stored = feedstore ? await feedstore.latest([...byHost.values()]) : new Map();
    const devices = [];
    for (const [device, all] of backupsByDevice()) {
      const b = all[0];
      const base = { file: b.file, takenAt: b.mtime, hostname: device, firewallId: byHost.get(b.host) || null };
      try {
        const a = threatfeeds.forBackup(path.join(BACKUP_DIR, b.file));
        const last = stored.get(base.firewallId);
        // The database keeps single-VDOM feeds under "root"; the analysis has no scope for them.
        if (last && !a.device.multiVdom) last.feeds.forEach((f) => { if (f.scope === 'root') f.scope = null; });
        devices.push({ ...base, ...a, stored: last || null });
      } catch (err) {
        devices.push({ ...base, error: err.message });
      }
    }
    devices.sort((a, b) => String(a.hostname).localeCompare(String(b.hostname)));
    return send(res, 200, { issues: threatfeeds.ISSUES, storing: !!feedstore, feedsHours: jobs.status().feedsHours, devices }, req);
  }

  // Every setting of the newest backup of each device that has any of the IPs or networks in
  // the search (see parseConditions), however they are combined: &broader=1
  if (m === 'GET' && p === '/api/ip/places') {
    // A typing mistake is one error, not one per firewall.
    const ips = allIps(parseConditions(url.searchParams));
    if (!ips.length) return send(res, 200, { canChange: PUSH_ENABLED, ips, devices: [] }); // only ports
    const { vdom, vdomCategory, match: wanted } = parseFilters(url.searchParams);
    const places = await categoryPlaces(vdomCategory);
    const ignore = { vdom, match: wanted, skip: parseSkip(url.searchParams.get('skip')), noFeeds: url.searchParams.get('nofeeds') === '1' };
    const byHost = new Map((await firewalls.list()).map((f) => [f.host, f.id]));
    const only = new Set(url.searchParams.getAll('fw').filter(Boolean).map((h) => h.toLowerCase()));
    const chosen = [...backupsByDevice()].filter(([device]) => (!only.size || only.has(String(device).toLowerCase())) && (!places || places.some((x) => x.hostname === String(device))));
    const devices = await Promise.all(chosen.map(async ([device, [b]]) => {
      const base = { file: b.file, takenAt: b.mtime, hostname: device, firewallId: byHost.get(b.host) || null };
      try {
        return { ...base, ...(await findIp(path.join(BACKUP_DIR, b.file), ips, url.searchParams.get('broader') === '1',
          { ...ignore, vdoms: places && places.filter((x) => x.hostname === String(device)).map((x) => x.vdom.toLowerCase()) })) };
      } catch (err) {
        return { ...base, places: [], total: 0, error: err.message };
      }
    }));
    devices.sort((a, b) => String(a.hostname).localeCompare(String(b.hostname)));
    return send(res, 200, { canChange: PUSH_ENABLED, ips, devices }, req);
  }

  // Creates an address and adds it to the groups and policies that use an old one. Body:
  // { oldIp, newIp, name, comment, dryRun, targets: [{ firewall: id, vdom, places: [id] }] };
  // dryRun only reads, and returns the places that can be picked.
  if (m === 'POST' && p === '/api/ip/alongside') {
    const b = await readJson(req);
    if (!b.dryRun && !PUSH_ENABLED) return send(res, 403, { error: 'Changing firewalls is disabled. Start the server with ENABLE_PUSH=1 to enable it.' });
    const targets = await pushTargets(b);
    if (!targets) return send(res, 404, { error: 'Firewall not found' });
    const wanted = new Map((Array.isArray(b.targets) ? b.targets : []).map((t) => [`${t?.firewall}|${t?.vdom || 'root'}`, Array.isArray(t?.places) ? t.places.map(String) : []]));
    return send(res, 200, await ipalongside.run(targets.map((t) => ({ ...t, vdom: push.vdomName(t.vdom), places: [...new Set(wanted.get(`${t.fw.id}|${t.vdom}`) || [])] })), b, user.name));
  }

  // Which policy each connection hits in each VDOM, asked live. Changes nothing. Body:
  // { connections: [{ source, destination, protocol: tcp|udp|icmp, port }], targets: [{ firewall: id, vdom }] }
  if (m === 'POST' && p === '/api/traffic') {
    const b = await readJson(req);
    const targets = await pushTargets(b);
    if (!targets) return send(res, 404, { error: 'Firewall not found' });
    return send(res, 200, await traffic.checkAll(b.connections, targets));
  }

  if (p.startsWith('/api/inventory/') && !inventory) {
    return send(res, 503, { error: 'Inventory database not configured (set DATABASE_URL)' });
  }

  // IP / network lookup: address objects, and the policies that match the
  // conditions (see parseConditions).
  if (m === 'GET' && p === '/api/inventory/iplookup') {
    const q = url.searchParams;
    try {
      const filters = parseFilters(q);
      return send(res, 200, await iplookup.lookup(parseConditions(q), { filters, places: await categoryPlaces(filters.vdomCategory), hostnames: q.getAll('fw').filter(Boolean), all: q.get('all') === '1', includeAny: q.get('any') === '1', broader: q.get('broader') === '1',
        skip: parseSkip(q.get('skip')), noGroups: q.get('nogroups') === '1', noFeeds: q.get('nofeeds') === '1',
        skipServices: parseSkip(q.get('skipsvc')), noAnyPort: q.get('noanyport') === '1',
        broaderPorts: q.get('broadports') === '1' }), req);
    } catch (err) {
      if (/^(Enter an IP|Invalid)/.test(err.message)) return send(res, 400, { error: err.message });
      throw err;
    }
  }

  if (m === 'GET' && p === '/api/inventory/snapshots') {
    return send(res, 200, await inventory.listSnapshots());
  }

  // Correlation for one object: ?vdom=&name= (policy id / route seq for policies).
  match = p.match(/^\/api\/inventory\/snapshots\/(\d+)\/xref\/(\w+)$/);
  if (m === 'GET' && match) {
    const q = url.searchParams;
    return send(res, 200, await inventory.xref(Number(match[1]), match[2], q.get('vdom') || '', q.get('name') || ''), req);
  }

  match = p.match(/^\/api\/inventory\/snapshots\/(\d+)\/(\w+)$/);
  if (m === 'GET' && match) {
    return send(res, 200, await inventory.snapshotRows(Number(match[1]), match[2]), req);
  }

  // ---------- routing tables (stored in the inventory database) ----------
  if (p.startsWith('/api/routes') && !routes) {
    return send(res, 503, { error: 'Routing tables are stored in the inventory database: set DATABASE_URL' });
  }

  if (m === 'GET' && p === '/api/routes/snapshots') {
    return send(res, 200, await routes.listSnapshots(), req);
  }

  // Which route each firewall uses for an IP / network: ?q=&mode=best|covering|inside&all=1
  if (m === 'GET' && p === '/api/routes/lookup') {
    const q = url.searchParams;
    try {
      return send(res, 200, await routes.lookup(q.get('q'), { mode: q.get('mode') || 'best', all: q.get('all') === '1' }), req);
    } catch (err) {
      if (/^(Enter an IP|Invalid)/.test(err.message)) return send(res, 400, { error: err.message });
      throw err;
    }
  }

  // Routes of one pull: ?vdom=&type=&q=&limit=&format=csv
  match = p.match(/^\/api\/routes\/snapshots\/(\d+)$/);
  if (m === 'GET' && match) {
    const q = url.searchParams;
    const r = await routes.snapshotRoutes(Number(match[1]), {
      vdom: q.get('vdom'), type: q.get('type'), q: q.get('q'), limit: q.get('format') === 'csv' ? 50000 : q.get('limit'),
    });
    if (q.get('format') !== 'csv') return send(res, 200, r, req);
    const cols = ['vdom', 'ip_version', 'type', 'dst', 'gateway', 'interface', 'distance', 'metric', 'priority', 'vrf', 'tunnel', 'tunnel_parent', 'installed_at'];
    const cell = (v) => (v == null ? '' : v instanceof Date ? v.toISOString() : /[",\n]/.test(String(v)) ? `"${String(v).replace(/"/g, '""')}"` : String(v));
    const stamp = new Date(r.snapshot.taken_at).toISOString().replace(/[:.]/g, '-').slice(0, 19);
    res.writeHead(200, {
      'Content-Type': 'text/csv; charset=utf-8',
      'Content-Disposition': `attachment; filename="${safeName(r.snapshot.hostname)}_routes_${stamp}.csv"`,
    });
    return res.end([cols.join(','), ...r.routes.map((row) => cols.map((c) => cell(row[c])).join(','))].join('\n') + '\n');
  }
  if (m === 'DELETE' && match) {
    await routes.deleteSnapshot(Number(match[1]));
    return send(res, 200, { ok: true });
  }

  // Load an existing backup file into the inventory database.
  match = p.match(/^\/api\/backups\/([^/]+)\/ingest$/);
  if (m === 'POST' && match) {
    if (!inventory) return send(res, 503, { error: 'Inventory database not configured (set DATABASE_URL)' });
    const file = path.basename(decodeURIComponent(match[1]));
    const full = path.join(BACKUP_DIR, file);
    if (!file.endsWith('.conf') || !fs.existsSync(full)) return send(res, 404, { error: 'Not found' });
    return send(res, 200, await inventory.ingestFile(full));
  }

  match = p.match(/^\/api\/backups\/([^/]+)$/);
  if (m === 'GET' && match) {
    const file = path.basename(decodeURIComponent(match[1]));
    const full = path.join(BACKUP_DIR, file);
    if (!file.endsWith('.conf')) return send(res, 404, { error: 'Not found' });
    return sendFile(res, full, { 'Content-Type': 'text/plain', 'Content-Disposition': `attachment; filename="${file}"` });
  }

  // ---------- push configuration ----------
  // Automatic backups / routing-table refresh: intervals and last result per firewall.
  if (m === 'GET' && p === '/api/auto') {
    return send(res, 200, jobs.status());
  }

  if (m === 'GET' && p === '/api/push/status') {
    return send(res, 200, {
      enabled: PUSH_ENABLED,
      types: Object.fromEntries(Object.entries(push.TYPES).map(([k, t]) => [k, t.label])),
      global: Object.keys(push.TYPES).filter((k) => push.TYPES[k].global),
      noVdoms: Object.keys(push.TYPES).filter((k) => push.TYPES[k].globalScope),
      listable: Object.keys(push.TYPES).filter((k) => push.TYPES[k].read),
      appendable: Object.keys(push.TYPES).filter((k) => push.TYPES[k].list),
    });
  }

  if (m === 'GET' && p === '/api/push/history') {
    return send(res, 200, push.history(Number(url.searchParams.get('limit')) || 100));
  }

  // Body: { targets: [{ firewall: id, vdom }], type, name }. Deletes that entry from each.
  if (m === 'POST' && p === '/api/push/delete') {
    if (!PUSH_ENABLED) return send(res, 403, { error: 'Pushing is disabled. Start the server with ENABLE_PUSH=1 to enable it.' });
    const b = await readJson(req);
    const targets = await pushTargets(b);
    if (!targets) return send(res, 404, { error: 'Firewall not found' });
    return send(res, 200, { results: await push.remove(targets, b.type, b.name, user.name, b.scope) });
  }

  // Checks one object definition without touching a firewall (throws on invalid input).
  if (m === 'POST' && p === '/api/push/validate') {
    const b = await readJson(req);
    push.buildPayload(b.type, b.data);
    return send(res, 200, { ok: true });
  }

  // Body: { targets: [{ firewall: id, vdom }], type, data, update, dryRun, objects: [{ type, data }] }
  // (or { firewalls: [ids], vdom } for one VDOM on each). dryRun only reads from the devices.
  if (m === 'POST' && p === '/api/push') {
    const b = await readJson(req);
    if (!b.dryRun && !PUSH_ENABLED) return send(res, 403, { error: 'Pushing is disabled. Start the server with ENABLE_PUSH=1 to enable it.' });
    const targets = await pushTargets(b);
    if (!targets) return send(res, 404, { error: 'Firewall not found' });
    return send(res, 200, await push.push(targets, { type: b.type, scope: b.scope, data: b.data, update: b.update, append: b.append, dryRun: !!b.dryRun, objects: b.objects, by: user.name }));
  }

  // ---------- playbooks ----------
  if (m === 'GET' && p === '/api/playbooks') {
    return send(res, 200, playbook.list());
  }

  // Body: { source }. The same with an id replaces that playbook.
  if (m === 'POST' && p === '/api/playbooks') {
    return send(res, 201, playbook.save(null, (await readJson(req)).source));
  }

  // Body: { source, dryRun, checked }. dryRun only reads from the firewalls and returns `checked`,
  // which a run must send back: it only runs what was checked.
  if (m === 'POST' && p === '/api/playbooks/run') {
    const b = await readJson(req);
    if (!b.dryRun && !PUSH_ENABLED) return send(res, 403, { error: 'Changing firewalls is disabled. Start the server with ENABLE_PUSH=1 to enable it.' });
    return send(res, 200, await playbook.run(b.source, { list: await firewalls.list(), get: firewalls.get, dryRun: !!b.dryRun, checked: b.checked, by: user.name }), req);
  }

  // Body: { source, hosts, vdoms, type, scope, data, append, objects }: a push as tasks at the end
  // of the playbook in `source` (or of a new one). Returns its new text; nothing is saved.
  if (m === 'POST' && p === '/api/playbooks/add') {
    const { source, ...b } = await readJson(req);
    return send(res, 200, { source: playbook.addTasks(source, b) });
  }

  // What a playbook says, for the page: { source }. With an `op` it is changed first (see
  // playbook.edit). Returns { source, model }; nothing is saved.
  if (m === 'POST' && p === '/api/playbooks/edit') {
    const { source, ...b } = await readJson(req);
    return send(res, 200, b.op ? playbook.edit(source, b) : { source, model: playbook.describe(source) });
  }

  match = p.match(/^\/api\/playbooks\/([0-9a-f-]{36})$/);
  if (match) {
    if (m === 'GET') {
      const pb = playbook.get(match[1]);
      return pb ? send(res, 200, pb) : send(res, 404, { error: 'Playbook not found' });
    }
    if (m === 'PUT') return send(res, 200, playbook.save(match[1], (await readJson(req)).source));
    if (m === 'DELETE') {
      playbook.remove(match[1]);
      return send(res, 200, { ok: true });
    }
  }

  match = p.match(/^\/api\/firewalls\/([\w-]+)\/vdoms$/);
  if (m === 'GET' && match) {
    const fw = await firewalls.get(match[1]);
    if (!fw) return send(res, 404, { error: 'Firewall not found' });
    return send(res, 200, { vdoms: await push.vdoms(fw) });
  }

  // What the device (VDOM) has of a type today, read live, for editing.
  match = p.match(/^\/api\/firewalls\/([\w-]+)\/existing$/);
  if (m === 'GET' && match) {
    const fw = await firewalls.get(match[1]);
    if (!fw) return send(res, 404, { error: 'Firewall not found' });
    return send(res, 200, { items: await push.existing(fw, url.searchParams.get('type'), url.searchParams.get('vdom'), url.searchParams.get('scope')) });
  }

  // Object names on the device (interfaces, addresses, services, ...) for autocompletion.
  match = p.match(/^\/api\/firewalls\/([\w-]+)\/objects$/);
  if (m === 'GET' && match) {
    const fw = await firewalls.get(match[1]);
    if (!fw) return send(res, 404, { error: 'Firewall not found' });
    return send(res, 200, await push.suggestions(fw, url.searchParams.get('vdom')));
  }

  // What the device reports right now for each threat feed of its newest backup. With the
  // inventory database the status and entries are stored too (for IP lookup and history).
  match = p.match(/^\/api\/firewalls\/([\w-]+)\/threatfeeds$/);
  if (m === 'POST' && match) {
    const fw = await firewalls.get(match[1]);
    if (!fw) return send(res, 404, { error: 'Firewall not found' });
    if (feedstore) {
      const r = await feedstore.pull(fw);
      if (!r) return send(res, 404, { error: 'No backup of this firewall yet: back it up first' });
      return send(res, 200, r, req);
    }
    const b = [...backupsByDevice().values()].map((all) => all[0]).filter((x) => x.host === fw.host).sort((x, y) => y.mtime - x.mtime)[0];
    if (!b) return send(res, 404, { error: 'No backup of this firewall yet: back it up first' });
    const analysis = threatfeeds.forBackup(path.join(BACKUP_DIR, b.file));
    const vdoms = analysis.device.multiVdom ? await push.vdoms(fw) : ['root'];
    return send(res, 200, { file: b.file, ...(await threatfeeds.live(fw, analysis, vdoms)) }, req);
  }

  // Reads the live routing table of every VDOM and stores it in the database.
  match = p.match(/^\/api\/firewalls\/([\w-]+)\/routes$/);
  if (m === 'POST' && match) {
    if (!routes) return send(res, 503, { error: 'Routing tables are stored in the inventory database: set DATABASE_URL' });
    const fw = await firewalls.get(match[1]);
    if (!fw) return send(res, 404, { error: 'Firewall not found' });
    return send(res, 200, await jobs.pullRoutes(fw));
  }

  match = p.match(/^\/api\/firewalls\/([\w-]+)(?:\/(test|backup))?$/);
  if (match) {
    const [, id, action] = match;
    const fw = await firewalls.get(id);
    if (!fw) return send(res, 404, { error: 'Firewall not found' });

    if (m === 'PATCH' && !action) {
      const body = await readJson(req);
      const newProxy = body.proxy !== undefined || !!body.savedProxy;
      if (body.categories === undefined && !newProxy) throw new Error('Nothing to change: send categories, proxy or savedProxy');
      if (newProxy) {
        Object.assign(fw, await firewalls.setProxy(fw, await proxies.resolve(body)));
        if (body.saveProxy) await proxies.save(fw);
      }
      if (body.categories !== undefined) fw.categories = await firewalls.setCategories(id, body.categories);
      return send(res, 200, publicView(fw));
    }

    if (m === 'DELETE' && !action) {
      await firewalls.remove(id);
      return send(res, 200, { ok: true });
    }

    if (m === 'POST' && action === 'test') {
      const status = await testConnection(fw);
      await jobs.syncName(fw, status.hostname);
      return send(res, 200, status);
    }

    if (m === 'POST' && action === 'backup') {
      return send(res, 200, await jobs.backup(fw));
    }
  }

  send(res, 404, { error: 'Not found' });
}

// ---------- start and stop ----------
const changing = new Set(); // requests that may be changing something at this moment
let stopping = false;

const server = http.createServer((req, res) => {
  for (const [k, v] of Object.entries(HEADERS)) res.setHeader(k, v);
  if (stopping) {
    res.setHeader('Connection', 'close');
    return send(res, 503, { error: 'Ravelin is stopping: try again in a moment' });
  }
  const done = handle(req, res).catch((err) => {
    if (res.headersSent) return res.destroy(); // too late for an error message
    // What failed inside (the database, a file) is for the log, not for who is not logged in.
    if (!err.status && !auth.user(req)) {
      console.error(`${req.method} ${req.url.split('?')[0]} failed: ${err.message}`);
      return send(res, 500, { error: 'Something went wrong: an admin can find the reason in the server log' });
    }
    send(res, err.status || 400, { error: err.message });
  });
  if (req.method === 'GET' || req.method === 'HEAD') return;
  changing.add(done);
  done.finally(() => changing.delete(done));
});

// Finishes the pushes and backups people are waiting for before it stops. Docker ends the
// process after 10 s anyway (stop_grace_period); a second signal does it at once.
async function stop(signal) {
  if (stopping) process.exit(1);
  stopping = true;
  if (changing.size) console.log(`${signal}: finishing ${changing.size} request(s) first`);
  server.close();
  await Promise.all(changing);
  setTimeout(() => process.exit(0), 200); // for the last answers to leave
}
for (const signal of ['SIGTERM', 'SIGINT']) process.on(signal, stop);

firewalls
  .init()
  .then(() => proxies.init())
  .then(() => searches.init())
  .then(() => auth.init())
  .then(() => agents.init())
  .then(() =>
    server
      .listen(PORT, BIND, () => {
        console.log(`Ravelin on http://${BIND}:${PORT} (firewalls stored in ${firewalls.backend}, `
          + `config push ${PUSH_ENABLED ? 'ENABLED' : 'disabled - set ENABLE_PUSH=1 to enable'})`);
        jobs.start();
        webaddress.start();
        for (const encoding of Object.keys(COMPRESS)) pageBody('index.html', encoding).catch(() => {}); // ready for the first visit
        const a = jobs.status();
        console.log(`Automatic backups: ${a.backupHours ? `every ${a.backupHours} h` : 'off'}, `
          + `routing tables: ${a.routesHours ? `every ${a.routesHours} h` : 'off (needs DATABASE_URL)'}, `
          + `threat feeds: ${a.feedsHours ? `every ${a.feedsHours} h` : feedstore ? 'off' : 'off (needs DATABASE_URL)'}, `
          + `policy usage: ${a.usageHours ? `every ${a.usageHours} h` : usage ? 'off' : 'off (needs DATABASE_URL)'}, `
          + `backup cleanup: ${a.cleanupMode}`);
      })
  )
  .catch((err) => {
    console.error(`Startup failed: ${err.message}`);
    process.exit(1);
  });
