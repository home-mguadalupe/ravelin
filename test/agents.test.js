// The AI agent API against a running server: what an agent can never do, and that an approval
// does what was shown. Runs on a copy in a temporary folder with a made-up firewall.
const { test, before, after, beforeEach } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawn } = require('node:child_process');

const ROOT = path.join(__dirname, '..');
const PORT = Number(process.env.TEST_PORT) || 5599;
const BASE = `http://127.0.0.1:${PORT}`;
const PASSWORD = 'correct horse battery';
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ravelin-test-'));
let server, cookie, fwA, fwB;

const n = (...names) => names.map((name) => ({ name }));
const address = (name, subnet) => ({ name, type: 'ipmask', subnet });
const service = (name, tcp) => ({ name, protocol: 'TCP/UDP/SCTP', 'tcp-portrange': tcp });
const CONFIG = `#config-version=FG100F-7.4.5-FW-build1-240101:opmode=0:vdom=0:user=ravelin
config system global
    set hostname "fw"
end
config firewall policy
    edit 1
        set name "web in"
        set srcintf "wan1"
        set dstintf "dmz"
        set action accept
        set srcaddr "all"
        set dstaddr "web"
        set schedule "always"
        set service "HTTPS"
    next
end
`;
const device = () => ({
  writes: [], config: CONFIG,
  tables: {
    'system/interface': [{ name: 'wan1', role: 'wan' }, { name: 'lan', role: 'lan' }, { name: 'dmz', role: 'dmz' }],
    'system/zone': [],
    'firewall/address': [address('all', '0.0.0.0 0.0.0.0'), address('web', '10.0.1.10 255.255.255.255'), address('lan-net', '10.0.0.0 255.255.255.0')],
    'firewall/addrgrp': [{ name: 'servers', member: n('web') }, { name: 'sneaky', member: n('all') }],
    'firewall.service/custom': [{ name: 'ALL', protocol: 'IP', 'protocol-number': 0 }, service('HTTPS', '443'), service('RDP', '3389'), service('web-ports', '443')],
    'firewall.service/group': [],
    'firewall.schedule/recurring': [{ name: 'always', day: 'sunday monday tuesday wednesday thursday friday saturday' }],
    'firewall/policy': [{ policyid: 1, name: 'web in', status: 'enable', action: 'accept', srcintf: n('wan1'), dstintf: n('dmz'), srcaddr: n('all'), dstaddr: n('web'), service: n('web-ports'), schedule: 'always' }],
  },
});
const file = (host) => path.join(dir, `fgt-${host}.json`);
const state = (host = 'a') => JSON.parse(fs.readFileSync(file(host), 'utf8'));
const change = (host, fn) => { const s = state(host); fn(s); fs.writeFileSync(file(host), JSON.stringify(s)); };

async function http(method, p, body, headers = {}) {
  const res = await fetch(BASE + p, { method, headers: { ...(body && { 'Content-Type': 'application/json' }), ...headers }, body: body && JSON.stringify(body), redirect: 'manual' });
  const text = await res.text();
  let json = null;
  try { json = JSON.parse(text); } catch {}
  return { status: res.status, json, headers: res.headers };
}
const admin = (method, p, body) => http(method, p, body, { Cookie: cookie });
const asAgent = (token) => (method, p, body, headers) => http(method, p, body, { Authorization: `Bearer ${token}`, ...headers });
let count = 0;
async function newAgent(access = 'policies', firewalls = [fwA]) {
  const r = await admin('POST', '/api/agents', { name: `agent ${++count}`, access, firewalls, days: 1 });
  assert.equal(r.status, 201, JSON.stringify(r.json));
  return { id: r.json.agent.id, token: r.json.token, call: asAgent(r.json.token) };
}
const policy = (more) => ({ name: 'new', srcintf: ['lan'], dstintf: ['dmz'], srcaddr: ['lan-net'], dstaddr: ['web'], service: ['HTTPS'], action: 'accept', schedule: 'always', logtraffic: 'all', status: true, nat: false, ...more });
const ask = (data, more) => ({ type: 'policy', mode: 'create', data, targets: [{ firewall: fwA }], reason: 'Needed for the test', ...more });
const addr = (more) => ask({ name: 'host1', type: 'ipmask', subnet: '10.0.5.5' }, { type: 'address', ...more });
const approve = (r, more) => admin('POST', `/api/agents/requests/${r.id}/approve`, { digest: find(r).digest, password: PASSWORD, ...more });
let shown;
const find = (r) => shown.find((x) => x.id === r.id);
const look = async () => { shown = (await admin('GET', '/api/agents')).json.requests; };

before(async () => {
  for (const f of ['server.js', 'lib', 'public', 'package.json']) fs.cpSync(path.join(ROOT, f), path.join(dir, f), { recursive: true });
  fs.symlinkSync(process.env.TEST_NODE_MODULES || path.join(ROOT, 'node_modules'), path.join(dir, 'node_modules'));
  fs.copyFileSync(path.join(__dirname, 'fake-fortigate.js'), path.join(dir, 'lib', 'fortigate.js'));
  for (const h of ['a', 'b']) fs.writeFileSync(file(h), JSON.stringify(device()));
  const env = { ...process.env, PORT, BIND: '127.0.0.1', ENABLE_PUSH: '1', AUTO_BACKUP_HOURS: '0', CVE_REFRESH_HOURS: '0' };
  delete env.DATABASE_URL;
  server = spawn(process.execPath, ['server.js'], { cwd: dir, env, stdio: ['ignore', 'ignore', 'inherit'] });
  for (let i = 0; i < 100; i++) {
    if (await fetch(`${BASE}/api/login/info`).then(() => true, () => false)) break;
    await new Promise((r) => setTimeout(r, 100));
  }
  cookie = (await http('POST', '/api/login', { user: 'admin', password: 'admin' })).headers.get('set-cookie').split(';')[0];
  cookie = (await http('POST', '/api/setup', { user: 'boss', password: PASSWORD }, { Cookie: cookie })).headers.get('set-cookie').split(';')[0];
  fwA = (await admin('POST', '/api/firewalls', { host: 'a', apiKey: 'k' })).json.id;
  fwB = (await admin('POST', '/api/firewalls', { host: 'b', apiKey: 'k' })).json.id;
  for (const id of [fwA, fwB]) assert.equal((await admin('POST', `/api/firewalls/${id}/backup`)).status, 200);
});
after(() => { server?.kill(); fs.rmSync(dir, { recursive: true, force: true }); });
beforeEach(() => { for (const h of ['a', 'b']) fs.writeFileSync(file(h), JSON.stringify(device())); });

test('a token works only in the agent API, and a session never does there', async () => {
  const a = await newAgent();
  assert.equal((await a.call('GET', '/api/agent/v1/')).status, 200);
  for (const [m, p] of [['GET', '/api/firewalls'], ['GET', '/api/agents'], ['POST', '/api/push'], ['GET', '/api/backups'], ['POST', '/api/agents/requests/x/approve']]) {
    assert.equal((await a.call(m, p, m === 'POST' ? {} : undefined)).status, 401, p);
  }
  assert.equal((await admin('GET', '/api/agent/v1/')).status, 401);
  assert.equal((await asAgent(`${a.token.slice(0, -1)}${a.token.endsWith('A') ? 'B' : 'A'}`)('GET', '/api/agent/v1/')).status, 401);
  assert.ok(!fs.readFileSync(path.join(dir, 'data', 'agents.json'), 'utf8').includes(a.token.split('_').slice(2).join('_')));
});

test('a viewer sees nothing about agents', async () => {
  await admin('POST', '/api/users', { user: 'eve', role: 'viewer', password: PASSWORD });
  const c = (await http('POST', '/api/login', { user: 'eve', password: PASSWORD })).headers.get('set-cookie').split(';')[0];
  assert.equal((await http('GET', '/api/agents', undefined, { Cookie: c })).status, 403);
  assert.equal((await http('PUT', '/api/agents/paused', { paused: true }, { Cookie: c })).status, 403);
});

test('a token only sees its firewalls', async () => {
  const a = await newAgent();
  assert.deepEqual((await a.call('GET', '/api/agent/v1/firewalls')).json.firewalls.map((f) => f.id), [fwA]);
  for (const p of ['policies', 'findings', 'find-ip', 'objects']) {
    const r = await a.call('GET', `/api/agent/v1/${p}?firewall=${fwB}${p === 'objects' ? '&type=address' : p === 'find-ip' ? '&ip=10.0.0.1' : ''}`);
    assert.equal(r.status, 404, p);
  }
  assert.equal((await a.call('POST', '/api/agent/v1/requests', addr({ targets: [{ firewall: fwB }] }))).status, 404);
  assert.equal((await a.call('GET', `/api/agent/v1/policies?firewall=${fwA}`)).json.items[0].name, 'web in');
  assert.equal((await a.call('GET', `/api/agent/v1/findings?firewall=${fwA}`)).status, 200);
  assert.equal((await a.call('GET', `/api/agent/v1/objects?firewall=${fwA}&type=address`)).json.total, 3);
});

test('access levels and types that are never possible', async () => {
  const reader = await newAgent('read');
  assert.equal((await reader.call('POST', '/api/agent/v1/requests', addr())).status, 404);
  const objects = await newAgent('objects');
  assert.equal((await objects.call('POST', '/api/agent/v1/requests', ask(policy()))).status, 403);
  const all = await newAgent();
  for (const type of ['admin', 'apiuser', 'feed']) {
    assert.equal((await all.call('POST', '/api/agent/v1/requests', ask({ name: 'x' }, { type }))).status, 400, type);
  }
});

test('mistakes in the input are errors, not guesses', async () => {
  const a = await newAgent();
  const bad = [ask(policy({ destination: ['web'] })), ask(policy({ status: 'enable' })), ask(policy({ nat: undefined })), ask(policy(), { force: true }), ask(policy(), { reason: 'x' }), ask(policy({ srcaddr: 'lan-net' }))];
  for (const b of bad) assert.equal((await a.call('POST', '/api/agent/v1/requests', b)).status, 400, JSON.stringify(b));
});

// Each one: what is asked for, and the rule that has to stop it.
const REFUSED = {
  'everywhere to everywhere': [() => ask(policy({ srcaddr: ['all'], dstaddr: ['all'] })), /everywhere to everywhere/],
  'the same, behind a group name': [() => ask(policy({ srcaddr: ['sneaky'], dstaddr: ['sneaky'] })), /everywhere to everywhere/],
  'every service': [() => ask(policy({ service: ['ALL'] })), /every service/],
  'every service, as a new object': [() => ask(policy({ service: ['mine'] }), { objects: [{ type: 'service', data: { name: 'mine', protocol: 'TCP/UDP/SCTP', 'tcp-portrange': '1-65535' } }] }), /every service/],
  'RDP from the internet': [() => ask(policy({ srcintf: ['wan1'], srcaddr: ['all'], service: ['RDP'] })), /3389/],
  'any interface to every address': [() => ask(policy({ srcintf: ['any'], dstintf: ['any'], dstaddr: ['all'] })), /any interface/],
  'any interface from every address': [() => ask(policy({ dstintf: ['any'], srcaddr: ['sneaky'] })), /any interface/],
  'no log': [() => ask(policy({ logtraffic: 'disable' })), /not be logged/],
  'a block of everything': [() => ask(policy({ action: 'deny', srcaddr: ['all'], dstaddr: ['all'], service: ['ALL'], nat: undefined })), /block all traffic/],
  'a name that does not exist': [() => ask(policy({ dstaddr: ['nope'] })), /"nope" does not exist/],
  'half the internet in an address': [() => addr({ data: { name: 'h', type: 'ipmask', subnet: '0.0.0.0/1' } }), /too many addresses/],
  'the same as a range': [() => addr({ data: { name: 'h', type: 'iprange', 'start-ip': '1.0.0.0', 'end-ip': '223.255.255.255' } }), /too many addresses/],
  'a change of "all"': [() => addr({ mode: 'update', data: { name: 'all', type: 'ipmask', subnet: '10.0.0.0/24' } }), /stands for everything/],
  '"all" into a group in use': [() => ask({ name: 'servers', member: ['all'] }, { type: 'addrgrp', mode: 'append' }), /too many addresses/],
  'RDP into a service an open policy uses': [() => ask({ name: 'web-ports', protocol: 'TCP/UDP/SCTP', 'tcp-portrange': '443 3389' }, { type: 'service', mode: 'update' }), /Policy 1 \(web in\).*3389/],
  'create over an existing one': [() => addr({ data: { name: 'web', type: 'ipmask', subnet: '10.9.9.9' } }), /already exists/],
};
for (const [what, [body, why]] of Object.entries(REFUSED)) {
  test(`refused: ${what}`, async () => {
    const a = await newAgent();
    const r = await a.call('POST', '/api/agent/v1/requests', body());
    assert.equal(r.status, 422, JSON.stringify(r.json));
    assert.match(r.json.targets[0].blocked.join('\n'), why);
    assert.equal((await a.call('GET', '/api/agent/v1/requests')).json.total, 0);
  });
}

test('any interface between known addresses is allowed, with a warning', async () => {
  const a = await newAgent();
  const r = await a.call('POST', '/api/agent/v1/requests', ask(policy({ srcintf: ['any'], dstintf: ['any'] })));
  assert.equal(r.status, 202, JSON.stringify(r.json));
  assert.match(r.json.targets[0].warnings.join('\n'), /any interface/);
});

test('a policy without a name: created, read back, and never twice', async () => {
  const a = await newAgent();
  for (const name of [undefined, '']) assert.equal((await a.call('POST', '/api/agent/v1/checks', { ...ask(policy({ name })), reason: undefined })).json.allowed, true);
  const body = ask(policy({ name: undefined }));
  const r = (await a.call('POST', '/api/agent/v1/requests', body)).json;
  const twin = (await a.call('POST', '/api/agent/v1/requests', ask(policy({ name: undefined, comments: 'again' })))).json;
  await look();
  const done = (await approve(r)).json;
  assert.equal(done.status, 'done', JSON.stringify(done));
  assert.equal(done.results[0].key, state().tables['firewall/policy'].at(-1).policyid);
  assert.equal((await approve(twin)).status, 409, 'one that was already waiting');
  const again = await a.call('POST', '/api/agent/v1/requests', body);
  assert.equal(again.status, 422);
  assert.match(again.json.targets[0].blocked.join(), /already does the same/);
  assert.equal(state().writes.length, 1);
  assert.equal((await a.call('POST', '/api/agent/v1/requests', { ...body, mode: 'update' })).status, 400);
});

test('a policy with a negated address is not judged, but refused', async () => {
  change('a', (s) => { s.tables['firewall/policy'][0]['srcaddr-negate'] = 'enable'; });
  const a = await newAgent();
  const r = await a.call('POST', '/api/agent/v1/checks', { ...ask(policy({ name: 'web in' }), { mode: 'update' }), reason: undefined });
  assert.match(r.json.targets[0].blocked.join(), /srcaddr-negate/);
});

test('from request to change: nothing before the approval, a backup first, checked after', async () => {
  const a = await newAgent();
  const body = ask(policy({ dstaddr: ['host1'] }), { objects: [{ type: 'address', data: { name: 'host1', type: 'ipmask', subnet: '10.0.5.5' } }] });
  const r = (await a.call('POST', '/api/agent/v1/requests', body)).json;
  assert.equal(r.status, 'pending');
  assert.ok(r.targets[0].objects[0].settings.includes('subnet: 10.0.5.5 255.255.255.255'), 'the admin sees what a new object is');
  assert.equal((await a.call('POST', '/api/agent/v1/requests', body)).json.id, r.id, 'asking twice is one request');
  assert.equal(state().writes.length, 0);
  await look();
  assert.equal((await approve(r, { password: 'wrong password' })).status, 403);
  assert.equal((await approve(r, { digest: 'other' })).status, 409);
  assert.equal(state().writes.length, 0);
  const done = await approve(r);
  assert.equal(done.json.status, 'done', JSON.stringify(done.json));
  assert.ok(fs.existsSync(path.join(dir, 'backups', done.json.results[0].backup)));
  assert.deepEqual(state().writes.map((w) => `${w.method} ${w.table}`), ['POST firewall/address', 'POST firewall/policy']);
  assert.equal((await approve(r)).status, 409, 'only once');
  assert.equal((await a.call('GET', `/api/agent/v1/requests/${r.id}`)).json.status, 'done');
  const log = (await admin('GET', '/api/push/history')).json[0];
  assert.match(log.by, /^boss \(asked for by agent/);
});

test('an approval is void when the firewall has changed since', async () => {
  const a = await newAgent();
  const r = (await a.call('POST', '/api/agent/v1/requests', ask(policy()))).json;
  await look();
  change('a', (s) => { s.tables['firewall/address'].find((x) => x.name === 'web').subnet = '0.0.0.0 0.0.0.0'; });
  const first = await approve(r);
  assert.equal(first.status, 409);
  assert.equal(state().writes.length, 0);
  assert.equal((await approve(r)).status, 409, 'the old digest is no longer good');
});

test('no backup, no change', async () => {
  const a = await newAgent();
  const r = (await a.call('POST', '/api/agent/v1/requests', addr())).json;
  await look();
  change('a', (s) => { s.failBackup = true; });
  assert.match((await approve(r)).json.error, /Nothing was changed/);
  assert.equal(state().writes.length, 0);
});

test('it stops at the first firewall that fails', async () => {
  const a = await newAgent('objects', [fwA, fwB]);
  const r = (await a.call('POST', '/api/agent/v1/requests', addr({ targets: [{ firewall: fwA }, { firewall: fwB }] }))).json;
  await look();
  change('a', (s) => { s.failWrites = true; });
  const x = (await approve(r)).json;
  assert.equal(x.status, 'failed');
  assert.equal(x.results[1].skipped, true);
  assert.equal(state('b').writes.length, 0);
});

test('an agent cannot see or cancel the requests of another', async () => {
  const a = await newAgent(), b = await newAgent();
  const r = (await a.call('POST', '/api/agent/v1/requests', addr())).json;
  assert.equal((await b.call('GET', `/api/agent/v1/requests/${r.id}`)).status, 404);
  assert.equal((await b.call('POST', `/api/agent/v1/requests/${r.id}/cancel`)).status, 404);
  assert.equal((await a.call('POST', `/api/agent/v1/requests/${r.id}/cancel`)).json.status, 'cancelled');
});

test('pausing stops everyone, revoking stops one and its requests', async () => {
  const a = await newAgent();
  const r = (await a.call('POST', '/api/agent/v1/requests', addr())).json;
  await look();
  await admin('PUT', '/api/agents/paused', { paused: true });
  assert.equal((await a.call('GET', '/api/agent/v1/')).status, 403);
  assert.equal((await approve(r)).status, 409);
  await admin('PUT', '/api/agents/paused', { paused: false });
  assert.equal((await admin('DELETE', `/api/agents/${a.id}`)).status, 200);
  assert.equal((await a.call('GET', '/api/agent/v1/')).status, 401);
  assert.equal((await approve(r)).status, 409);
  assert.equal(state().writes.length, 0);
});

test('a token dies with the admin rights of its creator', async () => {
  await admin('POST', '/api/users', { user: 'second', role: 'admin', password: PASSWORD });
  const c = (await http('POST', '/api/login', { user: 'second', password: PASSWORD })).headers.get('set-cookie').split(';')[0];
  const { token } = (await http('POST', '/api/agents', { name: 'of second', access: 'read', firewalls: [fwA], days: 1 }, { Cookie: c })).json;
  assert.equal((await asAgent(token)('GET', '/api/agent/v1/')).status, 200);
  await admin('PATCH', '/api/users/second', { role: 'viewer' });
  assert.equal((await asAgent(token)('GET', '/api/agent/v1/')).status, 401);
});

test('too many calls are refused', async () => {
  const a = await newAgent();
  let last;
  for (let i = 0; i < 61; i++) last = await a.call('GET', '/api/agent/v1/');
  assert.equal(last.status, 429);
  assert.ok(Number(last.headers.get('retry-after')) > 0);
});

test('MCP, with and without the handshake', async () => {
  const a = await newAgent();
  const old = (method, params, headers) => a.call('POST', '/api/agent/mcp', { jsonrpc: '2.0', id: 1, method, params }, headers);
  assert.equal((await old('initialize', { protocolVersion: '2025-06-18', capabilities: {} })).json.result.protocolVersion, '2025-06-18');
  assert.equal((await a.call('POST', '/api/agent/mcp', { jsonrpc: '2.0', method: 'notifications/initialized' })).status, 202);
  assert.ok((await old('tools/list')).json.result.tools.some((t) => t.name === 'request_change'));
  const refused = await old('tools/call', { name: 'check_change', arguments: { ...ask(policy({ service: ['ALL'] })), reason: undefined } });
  assert.equal(JSON.parse(refused.json.result.content[0].text).allowed, false);
  assert.equal((await old('tools/call', { name: 'list_policies', arguments: {} })).json.result.isError, true);
  assert.equal((await old('tools/call', { name: 'approve' })).json.error.code, -32602);

  const V = '2026-07-28';
  const now = (method, params, headers) => old(method, { ...params, _meta: { 'io.modelcontextprotocol/protocolVersion': V } },
    { 'MCP-Protocol-Version': V, 'Mcp-Method': method, ...(params?.name && { 'Mcp-Name': params.name }), ...headers });
  assert.ok((await now('server/discover')).json.result.supportedVersions.includes(V));
  const listed = (await now('tools/list')).json.result;
  assert.equal(listed.resultType, 'complete');
  assert.equal(listed.cacheScope, 'private');
  assert.equal((await now('tools/call', { name: 'about', arguments: {} })).json.result.isError, false);
  assert.equal((await now('tools/call', { name: 'about' }, { 'Mcp-Name': 'list_firewalls' })).json.error.code, -32020);
  assert.equal((await now('initialize')).status, 404);
  assert.equal((await old('tools/list', {}, { 'MCP-Protocol-Version': '1900-01-01' })).json.error.code, -32022);
  assert.equal((await a.call('GET', '/api/agent/mcp')).status, 405);
  assert.equal((await old('tools/list', {}, { Origin: 'http://evil.example' })).status, 403);
});
