// The HTTP server: who may do what, password guessing, broken and aborted requests, and stopping.
// Runs on a copy in a temporary folder with a made-up firewall.
const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const nodeHttp = require('node:http');
const os = require('node:os');
const path = require('node:path');
const zlib = require('node:zlib');
const { spawn } = require('node:child_process');

const ROOT = path.join(__dirname, '..');
const PORT = 5606;
const BASE = `http://127.0.0.1:${PORT}`;
const PASSWORD = 'correct horse battery';
const WRONG = 'wrong horse battery';
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ravelin-server-test-'));
const backups = path.join(dir, 'backups');
let server, admin, fw;

// Each test has a client address of its own, so a lockout in one does not reach the others.
async function http(method, p, body, { cookie, from = '10.0.9.1', ...headers } = {}) {
  const res = await fetch(BASE + p, {
    method, redirect: 'manual', body: body && JSON.stringify(body),
    headers: { ...(body && { 'Content-Type': 'application/json' }), ...(cookie && { Cookie: cookie }), 'X-Forwarded-For': from, ...headers },
  });
  const text = await res.text();
  let json = null;
  try { json = JSON.parse(text); } catch {}
  return { status: res.status, json, text, headers: res.headers, cookie: res.headers.get('set-cookie')?.split(';')[0] };
}
const login = (user, password = PASSWORD, from) => http('POST', '/api/login', { user, password }, { from });
const asBoss = (method, p, body) => http(method, p, body, { cookie: admin });
async function newUser(user, role = 'viewer') {
  assert.equal((await asBoss('POST', '/api/users', { user, role, password: PASSWORD })).status, 201);
  return (await login(user)).cookie;
}
// A request written by hand: `fn` gets the ClientRequest.
const raw = (options, fn) => new Promise((resolve, reject) => {
  const req = nodeHttp.request({ port: PORT, host: '127.0.0.1', agent: false, ...options }, (res) => {
    const parts = [];
    res.on('data', (c) => parts.push(c)).on('end', () => resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(parts) })).on('error', reject);
  });
  req.on('error', reject);
  fn(req);
});
const until = async (ok) => { for (let i = 0; i < 100 && !(await ok()); i++) await new Promise((r) => setTimeout(r, 50)); };
const up = () => fetch(`${BASE}/api/login/info`).then(() => true, () => false);

async function start() {
  const env = { ...process.env, PORT, BIND: '127.0.0.1', TRUST_PROXY: '1', ENABLE_PUSH: '1', AUTO_BACKUP_HOURS: '0', CVE_REFRESH_HOURS: '0' };
  delete env.DATABASE_URL;
  server = spawn(process.execPath, ['server.js'], { cwd: dir, env, stdio: 'ignore' });
  await until(up);
}

before(async () => {
  for (const f of ['server.js', 'lib', 'public', 'package.json']) fs.cpSync(path.join(ROOT, f), path.join(dir, f), { recursive: true });
  fs.symlinkSync(process.env.TEST_NODE_MODULES || path.join(ROOT, 'node_modules'), path.join(dir, 'node_modules'));
  // The firewall of the tests, which takes a second for each write.
  fs.writeFileSync(path.join(dir, 'lib', 'fortigate.js'), fs.readFileSync(path.join(__dirname, 'fake-fortigate.js'), 'utf8')
    + "\nmodule.exports.request = async (fw, method, ...more) => { if (method !== 'GET') await new Promise((r) => setTimeout(r, 1000)); return request(fw, method, ...more); };\n");
  fs.writeFileSync(path.join(dir, 'fgt-a.json'), JSON.stringify({ writes: [], config: 'config system global\n    set hostname "fw"\nend\n', tables: {} }));
  await start();
  const { cookie } = await login('admin', 'admin');
  admin = (await http('POST', '/api/setup', { user: 'boss', password: PASSWORD }, { cookie })).cookie;
  fw = (await asBoss('POST', '/api/firewalls', { host: 'a', apiKey: 'very-secret-key' })).json.id;
});
after(() => { server?.kill('SIGKILL'); fs.rmSync(dir, { recursive: true, force: true }); });

test('nothing but the login works without a session', async () => {
  for (const p of ['/api/me', '/api/firewalls', '/api/backups', '/api/users', '/api/agents', '/api/webaddress', '/api/push/history']) {
    assert.equal((await http('GET', p)).status, 401, p);
  }
  for (const p of ['/', '/report', '/setup']) assert.equal((await http('GET', p)).status, 302, p);
});

test('a viewer reaches nothing of the admins', async () => {
  const cookie = await newUser('vic');
  for (const p of ['/api/users', '/api/agents', '/api/proxies', '/api/playbooks', `/api/firewalls/${fw}/existing`, `/api/firewalls/${fw}/objects`, `/api/firewalls/${fw}/vdoms`]) {
    assert.equal((await http('GET', p, undefined, { cookie })).status, 403, p);
  }
  for (const [m, p] of [['POST', '/api/users'], ['PATCH', '/api/users/vic'], ['POST', '/api/firewalls'], ['DELETE', `/api/firewalls/${fw}`],
    ['PATCH', `/api/firewalls/${fw}`], ['PUT', '/api/vdom-categories'], ['DELETE', '/api/vdom-categories/x'], ['POST', `/api/firewalls/${fw}/test`], ['POST', `/api/firewalls/${fw}/backup`],
    ['POST', '/api/push'], ['POST', '/api/push/delete'], ['POST', '/api/backups/cleanup'], ['PUT', '/api/webaddress'], ['POST', '/api/test'],
    ['PUT', '/api/agents/paused'], ['POST', '/api/agents/requests/x/approve'], ['POST', '/api/ip/alongside']]) {
    assert.equal((await http(m, p, {}, { cookie })).status, 403, `${m} ${p}`);
  }
  for (const c of [cookie, admin]) assert.ok(!(await http('GET', '/api/firewalls', undefined, { cookie: c })).text.includes('secret'));
});

test('downloads and assets stay in their folders', async () => {
  for (const p of ['/api/backups/..%2fdata%2fmaster.key', '/api/backups/..%2f..%2fserver.js', '/api/backups/%00.conf', '/assets/..%2findex.html', '/assets/archivo-LICENSE.txt']) {
    assert.equal((await raw({ path: p, headers: { Cookie: admin } }, (r) => r.end())).status, 404, p);
  }
});

test('requests from other sites are refused, and pages cannot be framed', async () => {
  for (const Origin of ['https://evil.example', 'null']) {
    assert.equal((await http('POST', '/api/logout', {}, { cookie: admin, Origin })).status, 403);
  }
  const page = await asBoss('GET', '/');
  assert.equal(page.headers.get('x-frame-options'), 'DENY');
  assert.match(page.headers.get('content-security-policy'), /frame-ancestors 'none'/);
  const api = await asBoss('GET', '/api/firewalls');
  assert.equal(api.headers.get('x-content-type-options'), 'nosniff');
  assert.equal(api.headers.get('cache-control'), 'no-store');
});

test('guessing a password in parallel stops after five', async () => {
  const from = '10.0.9.2';
  const all = await Promise.all(Array.from({ length: 30 }, () => login('boss', WRONG, from)));
  assert.equal(all.filter((r) => r.status === 401).length, 5);
  assert.equal((await login('boss', PASSWORD, from)).status, 429);
  assert.equal((await login('boss', PASSWORD, '10.0.9.3')).status, 200);
});

test('many people behind one address can log in at once', async () => {
  const all = await Promise.all(Array.from({ length: 12 }, () => login('boss', PASSWORD, '10.0.9.4')));
  assert.ok(all.every((r) => r.status === 200));
});

test('logging in to an own account does not clear guesses at another', async () => {
  await newUser('mallory');
  const from = '10.0.9.5';
  const guess = async () => (await login('boss', WRONG, from)).status;
  for (let i = 0; i < 4; i++) assert.equal(await guess(), 401);
  assert.equal((await login('mallory', PASSWORD, from)).status, 200);
  assert.equal(await guess(), 401);
  assert.equal(await guess(), 429);
  // One's own typing mistakes are forgotten.
  for (let round = 0; round < 2; round++) {
    for (let i = 0; i < 4; i++) assert.equal((await login('mallory', WRONG, '10.0.9.6')).status, 401);
    assert.equal((await login('mallory', PASSWORD, '10.0.9.6')).status, 200);
  }
});

test('a session cannot guess its password from many addresses', async () => {
  const cookie = await newUser('nina');
  const guess = async (i) => (await http('POST', '/api/me/password', { current: WRONG, password: 'another long one' }, { cookie, from: `10.0.8.${i}` })).status;
  const all = await Promise.all(Array.from({ length: 12 }, (_, i) => guess(i)));
  assert.equal(all.filter((s) => s === 403).length, 5);
  assert.equal(all.filter((s) => s === 429).length, 7);
});

test('a new role, password or a disabled account ends the sessions', async () => {
  const works = async (cookie) => (await http('GET', '/api/me', undefined, { cookie })).status === 200;
  for (const change of [{ role: 'admin' }, { password: 'another long one' }, { disabled: true }]) {
    const name = `w${Object.keys(change)[0]}`;
    const cookie = await newUser(name);
    assert.ok(await works(cookie));
    assert.equal((await asBoss('PATCH', `/api/users/${name}`, change)).status, 200);
    assert.ok(!(await works(cookie)), JSON.stringify(change));
  }
  const cookie = await newUser('own');
  const other = (await login('own')).cookie;
  assert.equal((await http('POST', '/api/me/password', { current: PASSWORD, password: 'another long one' }, { cookie })).status, 200);
  assert.ok(await works(cookie));
  assert.ok(!(await works(other)));
});

test('a login that is under way does not outlive a disabled account', async () => {
  await newUser('late');
  // One every few milliseconds, so that some are being checked while the account is disabled.
  const logins = [];
  const timer = setInterval(() => logins.push(login('late', PASSWORD, `10.0.7.${logins.length}`)), 3);
  await new Promise((r) => setTimeout(r, 150));
  await asBoss('PATCH', '/api/users/late', { disabled: true });
  clearInterval(timer);
  for (const { cookie } of await Promise.all(logins)) {
    if (cookie) assert.equal((await http('GET', '/api/me', undefined, { cookie })).status, 401);
  }
});

test('letters split between two packets arrive whole', async () => {
  const body = Buffer.from(JSON.stringify({ view: 'iplookup', name: 'Año', params: 'ip=10.0.0.1' }));
  const cut = body.indexOf(0xc3) + 1;
  await raw({ method: 'POST', path: '/api/searches', headers: { Cookie: admin, 'Content-Length': body.length } }, (req) => {
    req.write(body.subarray(0, cut));
    setTimeout(() => req.end(body.subarray(cut)), 100);
  });
  assert.match((await asBoss('GET', '/api/searches')).text, /Año/);
});

test('a body that is too large gets an answer', async () => {
  const r = await raw({ method: 'POST', path: '/api/login' }, (req) => req.end(Buffer.alloc(2e6, 'x')));
  assert.equal(r.status, 413);
});

test('a failure inside says nothing to who is not logged in', async () => {
  const file = path.join(dir, 'data', 'users.json');
  const saved = fs.readFileSync(file);
  fs.writeFileSync(file, '{');
  const r = await login('boss', PASSWORD, '10.0.9.7');
  fs.writeFileSync(file, saved);
  assert.equal(r.status, 500);
  assert.ok(!/users\.json|JSON/.test(r.text), r.text);
  assert.equal((await login('boss', PASSWORD, '10.0.9.7')).status, 200);
  const bad = await raw({ method: 'POST', path: '/api/login' }, (req) => req.end('{'));
  assert.equal(bad.status, 400);
  assert.match(String(bad.body), /Invalid JSON body/);
});

test('pages and lists are compressed', async () => {
  const plain = fs.readFileSync(path.join(ROOT, 'public', 'index.html'));
  const get = (encoding) => raw({ path: '/', headers: { Cookie: admin, 'Accept-Encoding': encoding } }, (r) => r.end());
  const [none, gzip, br] = [await get(''), await get('gzip'), await get('gzip, br')];
  assert.ok(none.body.equals(plain));
  assert.ok(zlib.gunzipSync(gzip.body).equals(plain));
  assert.ok(zlib.brotliDecompressSync(br.body).equals(plain));
  assert.equal(none.headers['cache-control'], 'no-store');
});

test('a backup that cannot be read does not stop the server', async () => {
  fs.mkdirSync(path.join(backups, 'odd_a_x.conf'));
  await asBoss('GET', '/api/backups/odd_a_x.conf').catch(() => {});
  fs.rmdirSync(path.join(backups, 'odd_a_x.conf'));
  await new Promise((r) => setTimeout(r, 100));
  assert.ok(await up());
});

test('aborted downloads do not leave files open', { skip: process.platform !== 'linux' }, async () => {
  const file = path.join(backups, 'big_a_x.conf');
  fs.writeFileSync(file, Buffer.alloc(20e6, 'x'));
  const open = () => fs.readdirSync(`/proc/${server.pid}/fd`).filter((f) => { try { return fs.readlinkSync(`/proc/${server.pid}/fd/${f}`) === file; } catch { return false; } }).length;
  for (let i = 0; i < 10; i++) {
    await new Promise((resolve) => {
      const req = nodeHttp.get({ port: PORT, host: '127.0.0.1', path: '/api/backups/big_a_x.conf', headers: { Cookie: admin }, agent: false }, (res) => res.once('data', () => { req.destroy(); resolve(); }));
      req.on('error', () => {});
    });
  }
  await until(() => !open());
  assert.equal(open(), 0);
  fs.rmSync(file);
});

test('stopping waits for a push', async () => {
  const pushed = asBoss('POST', '/api/push', { targets: [{ firewall: fw }], type: 'address', data: { name: 'host1', type: 'ipmask', subnet: '10.0.5.5' } });
  await new Promise((r) => setTimeout(r, 400));
  const ended = new Promise((resolve) => server.once('exit', (code) => resolve(code)));
  server.kill('SIGTERM');
  const r = await pushed;
  assert.equal(r.json.results[0].ok, true, r.text);
  assert.equal(await ended, 0);
  await start();
});
