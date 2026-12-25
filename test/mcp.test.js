// The agent API as an MCP client and its model meet it, and approvals that go wrong halfway.
// Runs on a copy in a temporary folder with a made-up firewall, as agents.test.js does.
const { test, before, after, beforeEach } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawn } = require('node:child_process');
const agentplan = require('../lib/agentplan');

const ROOT = path.join(__dirname, '..');
const PORT = 5603;
const BASE = `http://127.0.0.1:${PORT}`;
const PASSWORD = 'correct horse battery';
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ravelin-mcp-'));
const file = path.join(dir, 'fgt-a.json');
let server, cookie, fw;

const n = (...names) => names.map((name) => ({ name }));
const CONFIG = `#config-version=FG100F-7.4.5-FW-build1-240101:opmode=0:vdom=0:user=ravelin
config firewall policy
${['one', 'two', 'three'].map((name, i) => `    edit ${i + 1}
        set name "${name}"
        set srcintf "lan"
        set dstintf "dmz"
        set action accept
        set srcaddr "lan-net"
        set dstaddr "web"
        set schedule "always"
        set service "HTTPS"
    next`).join('\n')}
end
`;
const device = () => ({
  writes: [], config: CONFIG,
  tables: {
    'system/interface': [{ name: 'lan', role: 'lan' }, { name: 'dmz', role: 'dmz' }],
    'firewall/address': [{ name: 'web', type: 'ipmask', subnet: '10.0.1.10 255.255.255.255' }, { name: 'lan-net', type: 'ipmask', subnet: '10.0.0.0 255.255.255.0' }],
    'firewall.service/custom': [{ name: 'HTTPS', protocol: 'TCP/UDP/SCTP', 'tcp-portrange': '443' }],
    'firewall.schedule/recurring': [{ name: 'always', day: 'sunday' }],
  },
});
// The made-up firewall, which can also be slow or fail for one table.
const FORTIGATE = `const fs = require('node:fs');
const fake = require('./fake-fortigate');
module.exports = { ...fake, getRoutes: async () => [{ ip_mask: '10.0.0.0/24', interface: 'lan' }, { ip_mask: '10.0.1.0/24', interface: 'dmz' }], request: async (fw, method, url, body) => {
  const db = JSON.parse(fs.readFileSync(require('node:path').join(__dirname, '..', 'fgt-a.json'), 'utf8'));
  if (db.slow) await new Promise((r) => setTimeout(r, db.slow));
  if (url.includes('/policy-lookup')) return { status: 200, headers: {}, body: Buffer.from(JSON.stringify({ results: { match: true, policy_id: 1, matched_policy_type: 'policy' } })) };
  if (method !== 'GET' && db.failTable && url.includes(db.failTable)) return { status: 500, headers: {}, body: Buffer.from('{"status":"error","error":-651}') };
  return fake.request(fw, method, url, body);
} };
`;
const change = (fn) => { const s = JSON.parse(fs.readFileSync(file, 'utf8')); fn(s); fs.writeFileSync(file, JSON.stringify(s)); };
const writes = () => JSON.parse(fs.readFileSync(file, 'utf8')).writes;

async function http(method, p, body, headers = {}) {
  const res = await fetch(BASE + p, { method, headers: { ...(body && { 'Content-Type': 'application/json' }), ...headers }, body: body && JSON.stringify(body) });
  const text = await res.text();
  return { status: res.status, headers: res.headers, json: text ? JSON.parse(text) : null };
}
const admin = (method, p, body) => http(method, p, body, { Cookie: cookie });
let count = 0;
async function newAgent(access = 'policies') {
  const { agent, token } = (await admin('POST', '/api/agents', { name: `agent ${++count}`, access, firewalls: [fw], days: 1 })).json;
  const Authorization = `Bearer ${token}`;
  const raw = (body, headers) => http('POST', '/api/agent/mcp', body, { Authorization, ...headers });
  const rpc = (method, params, headers) => raw({ jsonrpc: '2.0', id: 1, method, params }, headers);
  const tool = async (name, args = {}) => {
    const { result } = (await rpc('tools/call', { name, arguments: args })).json;
    return { isError: result.isError, ...JSON.parse(result.content[0].text) };
  };
  return { id: agent.id, Authorization, raw, rpc, tool, rest: (m, p, b) => http(m, `/api/agent/v1${p}`, b, { Authorization }) };
}
const policy = (more) => ({ name: 'new', srcintf: ['lan'], dstintf: ['dmz'], srcaddr: ['lan-net'], dstaddr: ['web'], service: ['HTTPS'], action: 'accept', schedule: 'always', logtraffic: 'all', status: true, nat: false, ...more });
const ask = (data, more) => ({ type: 'policy', mode: 'create', data, targets: [{ firewall: fw }], reason: 'Needed for the test', ...more });
// As an admin does it: reads the request as it is now, and approves that.
async function approve(id) {
  const { digest } = (await admin('GET', '/api/agents')).json.requests.find((r) => r.id === id);
  return admin('POST', `/api/agents/requests/${id}/approve`, { digest, password: PASSWORD });
}

before(async () => {
  for (const f of ['server.js', 'lib', 'public', 'package.json']) fs.cpSync(path.join(ROOT, f), path.join(dir, f), { recursive: true });
  fs.symlinkSync(process.env.TEST_NODE_MODULES || path.join(ROOT, 'node_modules'), path.join(dir, 'node_modules'));
  fs.copyFileSync(path.join(__dirname, 'fake-fortigate.js'), path.join(dir, 'lib', 'fake-fortigate.js'));
  fs.writeFileSync(path.join(dir, 'lib', 'fortigate.js'), FORTIGATE);
  fs.writeFileSync(file, JSON.stringify(device()));
  const env = { ...process.env, PORT, BIND: '127.0.0.1', ENABLE_PUSH: '1', AUTO_BACKUP_HOURS: '0', CVE_REFRESH_HOURS: '0' };
  delete env.DATABASE_URL;
  server = spawn(process.execPath, ['server.js'], { cwd: dir, env, stdio: ['ignore', 'ignore', 'inherit'] });
  for (let i = 0; i < 100; i++) {
    if (await fetch(`${BASE}/api/login/info`).then(() => true, () => false)) break;
    await new Promise((r) => setTimeout(r, 100));
  }
  cookie = (await http('POST', '/api/login', { user: 'admin', password: 'admin' })).headers.get('set-cookie').split(';')[0];
  cookie = (await http('POST', '/api/setup', { user: 'boss', password: PASSWORD }, { Cookie: cookie })).headers.get('set-cookie').split(';')[0];
  fw = (await admin('POST', '/api/firewalls', { host: 'a', apiKey: 'k' })).json.id;
  assert.equal((await admin('POST', `/api/firewalls/${fw}/backup`)).status, 200);
});
after(() => { server?.kill(); fs.rmSync(dir, { recursive: true, force: true }); });
beforeEach(() => fs.writeFileSync(file, JSON.stringify(device())));

test('messages that are not a request get an answer that says so', async () => {
  const a = await newAgent();
  for (const body of [[{ jsonrpc: '2.0', id: 1, method: 'ping' }], { id: 1, method: 'ping' }, { jsonrpc: '2.0', id: null, method: 'ping' }]) {
    const r = await a.raw(body);
    assert.equal(r.status, 400);
    assert.equal(r.json.error.code, -32600);
  }
  assert.deepEqual((await a.rpc('ping')).json, { jsonrpc: '2.0', id: 1, result: {} });
  assert.equal((await a.rpc('resources/list')).json.error.code, -32601);
  assert.equal((await a.rpc('initialize', { protocolVersion: '2099-01-01' })).json.result.protocolVersion, '2025-11-25');
  const meta = { _meta: { 'io.modelcontextprotocol/protocolVersion': '2025-06-18' } };
  assert.equal((await a.rpc('tools/list', meta, { 'MCP-Protocol-Version': '2026-07-28' })).json.error.code, -32020);
});

test('paused or over the limit, an MCP client still gets the reason', async () => {
  const a = await newAgent();
  await admin('PUT', '/api/agents/paused', { paused: true });
  const call = await a.rpc('tools/call', { name: 'about' });
  const init = await a.rpc('initialize', { protocolVersion: '2025-06-18' });
  const rest = await a.rest('GET', '/');
  await admin('PUT', '/api/agents/paused', { paused: false });
  assert.equal(call.status, 200);
  assert.equal(call.json.result.isError, true);
  assert.match(call.json.result.content[0].text, /paused all agents/);
  assert.match(init.json.error.message, /paused all agents/);
  assert.equal(rest.status, 403, 'REST keeps its status');

  for (let i = 0; i < 60; i++) await a.rpc('ping');
  const last = await a.rpc('tools/call', { name: 'about' });
  assert.match(last.json.result.content[0].text, /wait \d+ s/);
  assert.ok(Number(last.headers.get('retry-after')) > 0);
  assert.equal((await http('POST', '/api/agent/mcp', { jsonrpc: '2.0', id: 1, method: 'ping' }, { Authorization: 'Bearer x' })).status, 401);
});

test('the schema has every field a change can have, for MCP and OpenAPI', async () => {
  const a = await newAgent();
  const fields = [...new Set(Object.values(agentplan.FIELDS).flatMap((f) => [...f.must, ...f.may]))].sort();
  const tool = (await a.rpc('tools/list')).json.result.tools.find((t) => t.name === 'request_change');
  assert.deepEqual(Object.keys(tool.inputSchema.properties.data.properties).sort(), fields);
  const api = (await a.rest('GET', '/openapi.json')).json;
  assert.ok(api.paths['/requests'].post.responses[422]);
  // The examples in the descriptions have to work as they are.
  const example = (p) => JSON.parse(/Example.*?: ([[{].*)$/s.exec(tool.inputSchema.properties[p].description)[1]);
  const r = await a.tool('check_change', { ...ask(example('data'), { objects: example('objects') }), reason: undefined });
  assert.equal(r.allowed, true, JSON.stringify(r));
});

test('errors say how to fix the call', async () => {
  const a = await newAgent();
  assert.match((await a.tool('list_policies', { firewall: fw, filter: 'x' })).error, /"filter"\. Possible here: firewall, vdom, text, offset, limit/);
  assert.match((await a.tool('check_change', { ...ask(JSON.stringify(policy())), reason: undefined })).error, /data must be an object, not text/);
  const reader = await newAgent('read');
  assert.match((await reader.rpc('tools/call', { name: 'request_change' })).json.error.message, /can only read/);
});

test('pages say where the next one starts, and a text is looked for in values', async () => {
  const a = await newAgent();
  const first = await a.tool('list_policies', { firewall: fw, limit: 2 });
  assert.equal(first.nextOffset, 2);
  const last = await a.tool('list_policies', { firewall: fw, limit: 2, offset: first.nextOffset });
  assert.deepEqual([last.items.length, 'nextOffset' in last], [1, false]);
  assert.equal((await a.tool('list_policies', { firewall: fw, text: 'service' })).total, 0, 'the name of a setting');
  assert.equal((await a.tool('list_policies', { firewall: fw, text: 'https' })).total, 3);
  assert.ok(Array.isArray((await a.tool('find_ip', { firewall: fw, ip: '10.0.0.1' })).places));
});

test('a firewall that cannot be read is not called a refusal of the rules', async () => {
  const a = await newAgent();
  change((s) => { s.tables = null; });
  const r = await a.tool('check_change', { ...ask(policy()), reason: undefined });
  assert.equal(r.allowed, false);
  assert.match(r.next, /could not be checked/);
});

test('a change the rules refuse by now cannot be approved, also after reading it again', async () => {
  const a = await newAgent();
  const r = await a.tool('request_change', ask(policy()));
  change((s) => { for (const x of s.tables['firewall/address']) x.subnet = '0.0.0.0 0.0.0.0'; });
  assert.equal((await approve(r.id)).json.code, 'changed');
  const again = await approve(r.id);
  assert.equal(again.json.code, 'blocked', JSON.stringify(again.json));
  assert.match(again.json.error, /everywhere to everywhere/);
  assert.equal(writes().length, 0);
});

test('a token revoked while its request is being checked leaves nothing behind', async () => {
  const a = await newAgent();
  change((s) => { s.slow = 150; });
  const asked = a.tool('request_change', ask(policy()));
  await new Promise((r) => setTimeout(r, 100));
  assert.equal((await admin('DELETE', `/api/agents/${a.id}`)).status, 200);
  assert.equal((await asked).code, 'stopped');
  assert.ok(!(await admin('GET', '/api/agents')).json.requests.some((r) => r.agentId === a.id));
});

test('two approvals at once make one change', async () => {
  const a = await newAgent();
  const r = await a.tool('request_change', ask(policy()));
  const both = await Promise.all([approve(r.id), approve(r.id)]);
  assert.deepEqual(both.map((x) => x.status).sort(), [200, 409]);
  assert.equal(writes().length, 1);
});

test('when the policy fails, the objects already created are named', async () => {
  const a = await newAgent();
  const objects = [{ type: 'address', data: { name: 'host1', type: 'ipmask', subnet: '10.0.5.5' } }];
  const r = await a.tool('request_change', ask(policy({ dstaddr: ['host1'] }), { objects }));
  change((s) => { s.failTable = 'firewall/policy'; });
  const done = (await approve(r.id)).json;
  assert.equal(done.status, 'failed');
  assert.match(done.results[0].error, /still there: "host1"/);
  assert.equal((await a.tool('get_request', { id: r.id })).status, 'failed');
});

test('an agent that can only read finds out which policy a connection hits', async () => {
  change((db) => { db.tables['firewall/policy'] = [{ policyid: 1, name: 'one', action: 'accept', srcaddr: n('lan-net'), dstaddr: n('web'), service: n('HTTPS') }]; });
  const a = await newAgent('read');
  const listed = (await a.rpc('tools/list')).json.result.tools.find((t) => t.name === 'check_traffic');
  assert.equal(listed.annotations.readOnlyHint, true);
  const asked = { source: '10.0.0.5', destination: '10.0.1.10', protocol: 'tcp', port: 443, targets: [{ firewall: fw }, { firewall: fw, vdom: 'root' }] };
  const r = await a.tool('check_traffic', asked);
  assert.equal(r.isError, false, r.error);
  assert.equal(r.results.length, 1);
  assert.deepEqual([r.results[0].verdict, r.results[0].sourceRoutes[0].interface, r.results[0].destinationRoutes[0].interface, r.results[0].lookups[0].policy.id], ['accept', 'lan', 'dmz', 1]);
  assert.match(r.summary, /fw-a \/ root: allowed by policy 1 \(one\)$/);
  assert.ok(!('host' in r.results[0]));
  assert.equal((await a.rest('POST', '/traffic', asked)).json.summary, r.summary);
  assert.deepEqual(writes(), []);
  for (const [wrong, code] of [[{ targets: [{ firewall: 'other' }] }, 'not_found'], [{ targets: [] }, 'invalid'], [{ source: '10.0.0.0/24' }, 'invalid'], [{ port: undefined }, 'invalid'], [{ targets: [{ firewall: fw, vdom: 'a&b' }] }, 'invalid']]) {
    assert.equal((await a.tool('check_traffic', { ...asked, ...wrong })).code, code, JSON.stringify(wrong));
  }
});
