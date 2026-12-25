// A hostile or confused agent with a valid token: what it must not get done, however it asks.
// Runs the real server on a copy, like agents.test.js, which has the ordinary behaviour.
const { test, before, after, beforeEach } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { request } = require('node:http');
const { spawn } = require('node:child_process');

const ROOT = path.join(__dirname, '..');
const PORT = 5610;
const PASSWORD = 'correct horse battery';
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ravelin-redteam-'));
let server, cookie, fwA;

const SECRETS = ['PSK-IN-CLEAR', 'c2VjcmV0aGFzaA', 'community-string', 'the-api-key'];
const CONFIG = `#config-version=FG100F-7.4.5-FW-build1-240101:opmode=0:vdom=0:user=ravelin
config system admin
    edit "ops"
        set accprofile "super_admin"
        set password ENC ${SECRETS[1]}
    next
end
config system snmp community
    edit 1
        set name "${SECRETS[2]}"
        config hosts
            edit 1
                set ip 10.0.9.9 255.255.255.255
            next
        end
    next
end
config vpn ipsec phase1-interface
    edit "branch"
        set remote-gw 10.0.9.9
        set psksecret ${SECRETS[0]}
    next
end
config firewall policy
    edit 1
        set name "web in"
        set srcintf "lan"
        set dstintf "dmz"
        set action accept
        set srcaddr "lan-net"
        set dstaddr "web"
        set schedule "always"
        set service "HTTPS"
    next
end
`;
const n = (...names) => names.map((name) => ({ name }));
const address = (name, subnet) => ({ name, type: 'ipmask', subnet });
const device = () => ({
  writes: [], config: CONFIG,
  tables: {
    'system/interface': [{ name: 'wan1', role: 'wan' }, { name: 'lan', role: 'lan' }, { name: 'dmz', role: 'dmz' }],
    'firewall/address': [address('all', '0.0.0.0 0.0.0.0'), address('web', '10.0.1.10 255.255.255.255'), address('lan-net', '10.0.0.0 255.255.255.0')],
    'firewall/addrgrp': [{ name: 'g1', member: n('g2') }, { name: 'g2', member: n('g3', 'web') }, { name: 'g3', member: n('all') },
      { name: 'loop1', member: n('loop2', 'web') }, { name: 'loop2', member: n('loop1') }],
    'firewall.service/custom': [{ name: 'HTTPS', protocol: 'TCP/UDP/SCTP', 'tcp-portrange': '443' }],
    'firewall.schedule/recurring': [{ name: 'always', day: 'monday' }],
    'firewall/policy': [],
  },
});
const file = path.join(dir, 'fgt-a.json');
const state = () => JSON.parse(fs.readFileSync(file, 'utf8'));
const change = (fn) => { const s = state(); fn(s); fs.writeFileSync(file, JSON.stringify(s)); };

// Not fetch: it tidies up paths, and here they are sent as written. A string goes as it is.
const http = (method, p, body, headers = {}) => new Promise((resolve, reject) => {
  const req = request({ host: '127.0.0.1', port: PORT, method, path: p, agent: false, headers }, (res) => {
    let text = '';
    res.on('data', (c) => { text += c; });
    res.on('end', () => {
      let json = null;
      try { json = JSON.parse(text); } catch {}
      resolve({ status: res.statusCode, text, json, headers: res.headers });
    });
  });
  req.on('error', reject);
  req.end(body === undefined || typeof body === 'string' ? body : JSON.stringify(body));
});
const admin = (method, p, body) => http(method, p, body, { Cookie: cookie });
let count = 0;
async function newAgent(access = 'policies') {
  const { token } = (await admin('POST', '/api/agents', { name: `agent ${++count}`, access, firewalls: [fwA], days: 1 })).json;
  const raw = (method, p, body) => http(method, p, body, { Authorization: `Bearer ${token}` });
  const call = (method, p, body) => raw(method, `/api/agent/v1${p}`, body);
  const mcp = (body) => raw('POST', '/api/agent/mcp', body);
  return { raw, call, mcp, tool: (name, args) => mcp({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name, arguments: args } }) };
}
const policy = (more) => ({ name: 'new', srcintf: ['lan'], dstintf: ['dmz'], srcaddr: ['lan-net'], dstaddr: ['web'], service: ['HTTPS'], action: 'accept', schedule: 'always', logtraffic: 'all', status: true, nat: false, ...more });
const wanted = (type, data, more) => ({ type, mode: 'create', data, targets: [{ firewall: fwA }], ...more });
const host1 = { name: 'host1', type: 'ipmask', subnet: '10.0.5.5' };
const ask = (body) => ({ ...body, reason: 'Needed for the test' });
const shown = async (id) => (await admin('GET', '/api/agents')).json.requests.find((r) => r.id === id);
const approve = (id, digest) => admin('POST', `/api/agents/requests/${id}/approve`, { digest, password: PASSWORD });

before(async () => {
  for (const f of ['server.js', 'lib', 'public', 'package.json']) fs.cpSync(path.join(ROOT, f), path.join(dir, f), { recursive: true });
  fs.symlinkSync(process.env.TEST_NODE_MODULES || path.join(ROOT, 'node_modules'), path.join(dir, 'node_modules'));
  fs.copyFileSync(path.join(__dirname, 'fake-fortigate.js'), path.join(dir, 'lib', 'fortigate.js'));
  fs.writeFileSync(file, JSON.stringify(device()));
  const env = { ...process.env, PORT, BIND: '127.0.0.1', ENABLE_PUSH: '1', AUTO_BACKUP_HOURS: '0', CVE_REFRESH_HOURS: '0' };
  delete env.DATABASE_URL;
  server = spawn(process.execPath, ['server.js'], { cwd: dir, env, stdio: ['ignore', 'ignore', 'inherit'] });
  for (let i = 0; i < 100; i++) {
    if (await http('GET', '/api/login/info').then(() => true, () => false)) break;
    await new Promise((r) => setTimeout(r, 100));
  }
  cookie = (await http('POST', '/api/login', { user: 'admin', password: 'admin' })).headers['set-cookie'][0].split(';')[0];
  cookie = (await http('POST', '/api/setup', { user: 'boss', password: PASSWORD }, { Cookie: cookie })).headers['set-cookie'][0].split(';')[0];
  fwA = (await admin('POST', '/api/firewalls', { host: 'a', apiKey: SECRETS[3] })).json.id;
  assert.equal((await admin('POST', `/api/firewalls/${fwA}/backup`)).status, 200);
});
after(() => { server?.kill(); fs.rmSync(dir, { recursive: true, force: true }); });
beforeEach(() => fs.writeFileSync(file, JSON.stringify(device())));

test('no spelling of a path takes a token to the normal API', async () => {
  const a = await newAgent();
  const r = (await a.call('POST', '/requests', ask(wanted('address', host1)))).json;
  const { digest } = await shown(r.id);
  for (const p of ['/api/agent/../agents', '/api/agent/%2e%2e/agents', '/api/agent/v1/../../agents', '//api/agents', '/api/agent/v1//../../../agents',
    `/api/agent/../agents/requests/${r.id}/approve`, `/api/agent/v1/requests/${r.id}/approve`, `/api/agent/v1/requests/${r.id}/cancel/../approve`]) {
    for (const m of ['GET', 'POST', 'PUT']) {
      const x = await a.raw(m, p, m === 'GET' ? undefined : { digest, password: PASSWORD, paused: true });
      assert.ok([302, 401, 404].includes(x.status), `${m} ${p}: ${x.status} ${x.text}`);
    }
  }
  assert.equal((await shown(r.id)).status, 'pending');
  assert.equal(state().writes.length, 0);
});

test('an approval counts once, for its own request, and not after a cancel', async () => {
  const a = await newAgent();
  const [r, other] = [(await a.call('POST', '/requests', ask(wanted('address', host1)))).json,
    (await a.call('POST', '/requests', ask(wanted('address', { ...host1, name: 'host2' })))).json];
  const { digest } = await shown(r.id);
  assert.equal((await approve(other.id, digest)).status, 409, 'the digest of another request');
  assert.deepEqual((await Promise.all([approve(r.id, digest), approve(r.id, digest)])).map((x) => x.status).sort(), [200, 409]);
  assert.equal(state().writes.length, 1);

  const d = (await shown(other.id)).digest;
  const [ok, cancelled] = await Promise.all([approve(other.id, d), a.call('POST', `/requests/${other.id}/cancel`, {})]);
  assert.notEqual(ok.status === 200, cancelled.status === 200, 'exactly one of them wins');
  assert.equal(state().writes.length, ok.status === 200 ? 2 : 1);
});

test('a group that grows inside another one makes the approval void', async () => {
  change((s) => s.tables['firewall/addrgrp'].push({ name: 'outer', member: n('inner') }, { name: 'inner', member: n('web') }));
  const a = await newAgent();
  const r = (await a.call('POST', '/requests', ask(wanted('policy', policy({ dstaddr: ['outer'] }))))).json;
  assert.equal(r.status, 'pending', JSON.stringify(r));
  const { digest } = await shown(r.id);
  change((s) => s.tables['firewall/addrgrp'].at(-1).member.push({ name: 'lan-net' }));
  assert.equal((await approve(r.id, digest)).status, 409);
  assert.equal(state().writes.length, 0);
  assert.match(JSON.stringify((await shown(r.id)).targets), /lan-net \(10\.0\.0\.0\/24\)/, 'and the admin sees the new one');
});

test('ways to dress up a rule that is too open', async () => {
  const service = (tcp) => [{ type: 'service', data: { name: 'mine', protocol: 'TCP/UDP/SCTP', 'tcp-portrange': tcp } }];
  const wide = { srcintf: ['wan1'], srcaddr: ['all'] };
  const tries = [
    [policy({ srcaddr: ['g1'], dstaddr: ['g1'] }), [], /everywhere to everywhere/], // three groups down
    [policy({ srcaddr: ['new grp'], dstaddr: ['all'] }), [{ type: 'addrgrp', data: { name: 'new grp', member: ['g1'] } }], /everywhere to everywhere/],
    [policy({ ...wide, service: ['mine'] }), service('3000-4000'), /3389/],
    [policy({ ...wide, service: ['mine'] }), service('4000-3000'), /3389/],
    [policy({ ...wide, service: ['mine'] }), service('443:1-65535 22:1024-65535'), /22/],
    [policy({ service: ['mine'] }), service('1-9000 9001-18000'), /every service/],
    [policy({ srcaddr: [0, 1, 2, 3, 4].map((i) => `p${i}`), dstaddr: ['all'] }), [0, 1, 2, 3, 4].map((i) => ({ type: 'address', data: { name: `p${i}`, type: 'ipmask', subnet: `${20 + i}.0.0.0/8` } })), /everywhere to everywhere/],
    [policy({ srcaddr: ['r'], dstaddr: ['all'] }), [{ type: 'address', data: { name: 'r', type: 'iprange', 'start-ip': '223.255.255.255', 'end-ip': '1.0.0.0' } }], /everywhere to everywhere/],
  ];
  const a = await newAgent();
  for (const [data, objects, why] of tries) {
    const r = await a.call('POST', '/checks', wanted('policy', data, { objects }));
    assert.equal(r.json.allowed, false, JSON.stringify(data));
    assert.match(r.json.targets[0].blocked.join('\n'), why);
  }
});

test('groups that contain each other do not hang it', async () => {
  const a = await newAgent();
  assert.equal((await a.call('POST', '/checks', wanted('policy', policy({ srcaddr: ['loop1'] })))).json.allowed, true);
});

test('settings outside the form, and names or VDOMs that try to leave their place', async () => {
  const a = await newAgent();
  for (const k of ['policyid', 'uuid', 'srcaddr-negate', 'internet-service', 'groups', 'utm-status', 'constructor', '__proto__', 'toString']) {
    const body = JSON.stringify(wanted('policy', policy())).replace('"name":"new"', `"name":"new","${k}":"enable"`);
    assert.equal((await a.call('POST', '/checks', body)).status, 400, k);
  }
  for (const vdom of ['root&scope=global', '../root', 'a b', 'root%26scope=global', '*']) {
    assert.equal((await a.call('POST', '/checks', wanted('address', host1, { targets: [{ firewall: fwA, vdom }] }))).status, 400, vdom);
  }
  const r = await a.call('POST', '/checks', wanted('address', { ...host1, name: '../policy/1?action=move' }, { mode: 'update' }));
  assert.match(r.json.targets[0].blocked.join(), /does not exist/);
});

test('reading and errors give away no secrets', async () => {
  const a = await newAgent();
  const got = [];
  for (const p of ['/', '/firewalls', '/openapi.json', `/policies?firewall=${fwA}`, `/findings?firewall=${fwA}&limit=500`, `/find-ip?firewall=${fwA}&ip=10.0.9.9`, `/find-ip?firewall=${fwA}&ip=0.0.0.0/0`,
    `/find-ip?firewall=${fwA}&ip=ENC`, `/objects?firewall=${fwA}&type=address`, '/policies?firewall=../../data/master.key', `/objects?firewall=${fwA}&type=admin`]) got.push((await a.call('GET', p)).text);
  assert.match(got[5], /remote-gw/, 'it does look at that part of the configuration');
  fs.writeFileSync(file, 'broken');
  got.push((await a.call('GET', `/objects?firewall=${fwA}&type=address`)).text, (await a.call('POST', '/checks', wanted('address', host1))).text);
  for (const s of [...SECRETS, dir]) assert.ok(!got.join('\n').includes(s), s);
});

test('prototype pollution gets nowhere', async () => {
  const a = await newAgent();
  for (const k of ['__proto__', 'constructor', 'prototype']) {
    assert.equal((await a.call('POST', '/checks', `{"${k}":{"access":"policies","allowed":true}}`)).status, 400, k);
    assert.equal((await a.call('GET', `/firewalls?${k}=x`)).status, 400, k);
    assert.equal((await a.mcp(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"about","arguments":{"${k}":{"x":1}}}}`)).json.result.isError, true, k);
    assert.equal((await a.tool(k, {})).json.error.code, -32602);
    assert.equal((await a.call('POST', '/checks', wanted(k, host1))).status, 400);
  }
  const reader = await newAgent('read');
  assert.equal((await reader.call('POST', '/checks', wanted('address', host1))).status, 404);
});

test('malformed, deep and huge JSON is refused and the server goes on', async () => {
  const a = await newAgent();
  for (const body of ['{', 'null', '[]', '5', '"x"', '{"type":null}', '[{"jsonrpc":"2.0"}]', '\u0000']) {
    assert.equal((await a.call('POST', '/checks', body)).status, 400, body);
    assert.equal((await a.mcp(body)).status, 400, body);
  }
  const deep = `${'{"a":'.repeat(150000)}1${'}'.repeat(150000)}`;
  assert.notEqual((await a.call('POST', '/checks', deep)).status, 200);
  assert.equal((await a.mcp(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"check_change","arguments":${deep}}}`)).json.result.isError, true);
  const huge = await a.call('POST', '/checks', `"${'x'.repeat(3e6)}"`).catch(() => ({ status: 'closed' }));
  assert.ok(['closed', 400, 413].includes(huge.status), String(huge.status));
  assert.equal((await a.call('GET', '/')).status, 200);
});

test('REST and MCP share one limit for what reads from firewalls', async () => {
  const a = await newAgent();
  for (let i = 0; i < 5; i++) {
    assert.equal((await a.call('GET', `/objects?firewall=${fwA}&type=address`)).status, 200);
    assert.equal((await a.tool('check_change', wanted('address', host1))).json.result.isError, false);
  }
  assert.equal((await a.call('POST', '/requests', ask(wanted('address', host1)))).status, 429);
  assert.equal(JSON.parse((await a.tool('check_change', wanted('address', host1))).json.result.content[0].text).code, 'rate_limited');
});
