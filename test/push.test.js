// What push.js, playbook.js, policydelete.js and jobs.js do when a firewall answers badly, late
// or not at all, and when two changes meet. Runs on a copy in a temporary folder.
const { test, after, beforeEach } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const ROOT = path.join(__dirname, '..');
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ravelin-push-'));
for (const d of ['lib', 'data', 'backups']) fs.mkdirSync(path.join(dir, d));
fs.cpSync(path.join(ROOT, 'lib'), path.join(dir, 'lib'), { recursive: true });
fs.copyFileSync(path.join(__dirname, 'fake-fortigate.js'), path.join(dir, 'lib', 'fake.js'));
fs.symlinkSync(process.env.TEST_NODE_MODULES || path.join(ROOT, 'node_modules'), path.join(dir, 'node_modules'));
delete process.env.DATABASE_URL;
after(() => fs.rmSync(dir, { recursive: true, force: true }));

const lib = (name) => path.join(dir, 'lib', name);
const stub = (name, exports) => { require.cache[lib(name)] = { id: lib(name), filename: lib(name), loaded: true, exports }; };
const real = require(lib('fortigate.js'));
const fake = require(lib('fake.js'));
// `answer(method, url, send)` can lose, change or delay what the firewall answers.
let answer = null;
const request = async (fw, method, url, body) => {
  await new Promise((r) => setImmediate(r));
  const send = () => fake.request(fw, method, url, body);
  return answer ? answer(method, url, send) : send();
};
let config;
stub('fortigate.js', { ...fake, request, backupConfig: async () => Buffer.from(config) });
const push = require(lib('push.js'));
const playbook = require(lib('playbook.js'));

const fw = { id: 'a', name: 'fw-a', host: '10.0.9.1', apiKey: 'k' };
const file = path.join(dir, `fgt-${fw.host}.json`);
const LOG = path.join(dir, 'data', 'push-log.jsonl');
const n = (...names) => names.map((name) => ({ name }));
const db = () => JSON.parse(fs.readFileSync(file, 'utf8'));
const policy = (policyid, name, more) => ({ policyid, name, uuid: `u${policyid}`, status: 'enable', schedule: 'always', ...more });
const RULE = { srcintf: 'lan', dstintf: 'dmz', srcaddr: 'web', dstaddr: 'web', service: 'HTTPS', action: 'accept', status: true };
const go = (type, data, more) => push.push([{ fw, vdom: 'root' }], { type, data, by: 'test', ...more }).then((r) => r.results[0]);
const html = (status) => ({ status, headers: {}, body: Buffer.from('<html>login</html>') });

beforeEach(() => {
  answer = null;
  config = '#config-version=X\nconfig system global\nend\n';
  fs.rmSync(LOG, { recursive: true, force: true });
  fs.writeFileSync(file, JSON.stringify({
    writes: [], realFilter: true,
    tables: {
      'firewall/address': [{ name: 'web', type: 'ipmask', subnet: '10.0.1.10 255.255.255.255' }, { name: 'db', type: 'ipmask', subnet: '10.0.1.11 255.255.255.255' }],
      'firewall/addrgrp': [{ name: 'servers', member: n('web') }],
      'firewall/policy': [policy(1, 'web'), policy(2, 'Mail'), policy(3, 'last')],
    },
  }));
});

test('a policy is only found by exactly its name', async () => {
  const comma = await go('policy', { ...RULE, name: 'web,internal' }, { update: true });
  assert.equal(comma.action, 'create');
  const upper = await go('policy', { ...RULE, name: 'mail' }, { update: true });
  assert.equal(upper.action, 'create');
  assert.deepEqual(db().tables['firewall/policy'].slice(0, 2), [policy(1, 'web'), policy(2, 'Mail')]);
  const again = await go('policy', { ...RULE, name: 'web,internal' }, { update: true });
  assert.equal(again.action, 'update');
});

test('a name that is a path never reaches the table itself', async () => {
  for (const name of ['.', '..']) {
    await assert.rejects(push.remove([{ fw, vdom: 'root' }], 'address', name, 'test'), /Name/);
    await assert.rejects(go('address', { name, subnet: '10.0.1.1' }), /Name/);
  }
  assert.equal(db().tables['firewall/address'].length, 2);
});

test('two changes to one group at the same time both stay', async () => {
  const [a, b] = await Promise.all(['db', 'mail'].map((m) => go('addrgrp', { name: 'servers', member: m }, { append: true })));
  assert.ok(a.ok && b.ok);
  assert.deepEqual(db().tables['firewall/addrgrp'][0].member, n('web', 'db', 'mail'));
});

test('members that could not be read are not overwritten', async () => {
  answer = (method, url, send) => (method === 'GET' && url.includes('|member') ? html(200) : send());
  const r = await go('addrgrp', { name: 'servers', member: 'db' }, { append: true });
  assert.equal(r.ok, false);
  assert.deepEqual(db().tables['firewall/addrgrp'][0].member, n('web'));
});

test('an answer that is not from FortiOS is not a success', async () => {
  answer = async (method, url, send) => (method === 'POST' ? html(200) : send());
  const r = await go('policy', { ...RULE });
  assert.equal(r.ok, false);
  assert.match(r.error, /may have been created/);
});

test('a gateway timeout after the write is checked, not sent again', async () => {
  answer = async (method, url, send) => { const r = await send(); return method === 'POST' ? html(504) : r; };
  const r = await go('address', { name: 'new', subnet: '10.0.1.12' });
  assert.equal(r.ok, true);
  assert.match(r.note, /has these settings/);
  assert.equal(db().writes.length, 1);
});

test('ports written another way count as the same', () => {
  assert.deepEqual(push.differences({ 'tcp-portrange': '443-443 80' }, { 'tcp-portrange': '80 443' }), []);
  assert.deepEqual(push.differences({ 'tcp-portrange': '443-444' }, { 'tcp-portrange': '443' }), ['tcp-portrange']);
});

test('groups are created after the groups they contain', async () => {
  const r = await go('policy', { ...RULE, name: 'p', srcaddr: 'outer' }, { objects: [
    { type: 'addrgrp', data: { name: 'outer', member: 'inner' } },
    { type: 'addrgrp', data: { name: 'inner', member: 'web' } },
  ] });
  assert.ok(r.ok);
  assert.deepEqual(db().writes.map((w) => w.body.name), ['inner', 'outer', 'p']);
});

test('a policy is not created when the one it goes before does not exist', async () => {
  for (const dryRun of [true, false]) {
    const r = await go('policy', { ...RULE, name: 'p', before: '77' }, { dryRun });
    assert.match(r.error, /Policy 77 does not exist/);
  }
  assert.equal(db().writes.length, 0);
  const ok = await go('policy', { ...RULE, name: 'p', before: '2' });
  assert.equal(ok.moved, 'moved before policy 2');
  assert.deepEqual(db().tables['firewall/policy'].map((p) => p.name), ['web', 'p', 'Mail', 'last']);
});

test('a password in the answer of the firewall is not shown or logged', async () => {
  answer = async (method, url, send) => (method === 'POST'
    ? { status: 500, headers: {}, body: Buffer.from(JSON.stringify({ status: 'error', cli_error: "value parse error before 'hunter2hunter2'" })) }
    : url.includes('format=vdom-mode') ? { status: 200, headers: {}, body: Buffer.from('{"results":{"vdom-mode":"no-vdom"}}') } : send());
  const r = await go('admin', { name: 'joe', accprofile: 'prof', password: 'hunter2hunter2' });
  assert.match(r.error, /value parse error/);
  assert.doesNotMatch(JSON.stringify(r) + fs.readFileSync(LOG, 'utf8'), /hunter2/);
});

test('a full disk does not hide what was changed', async () => {
  fs.mkdirSync(LOG);  // cannot be written
  const r = await go('address', { name: 'new', subnet: '10.0.1.12' });
  assert.equal(r.ok, true);
  assert.match(r.note, /push log/);
  const [d] = await push.remove([{ fw, vdom: 'root' }], 'address', 'new', 'test');
  assert.equal(d.ok, true);
});

test('a playbook checked under another firewall name is not run', async () => {
  const source = 'name: p\nhosts: all\ntasks:\n  - address: { name: "{{ firewall }}-net", subnet: 10.0.1.0/24 }\n';
  const opts = (name) => ({ list: [{ ...fw, name }], get: async () => ({ ...fw, name }), by: 'test' });
  const { checked } = await playbook.run(source, { ...opts('fw-a'), dryRun: true });
  await assert.rejects(playbook.run(source, { ...opts('fw-b'), checked }), /check it again/);
  assert.equal((await playbook.run(source, { ...opts('fw-a'), checked })).results[0].status, 'changed');
});

test('several FQDNs in one step are created, and the form can open them again', async () => {
  const many = [{ name: 'FQDN-app.example.com', fqdn: 'app.example.com' }, { name: 'FQDN-*.example.org', fqdn: '*.example.org' }];
  const start = playbook.edit('', { op: 'set', name: 'p', hosts: ['all'] }).source;
  const { source, model } = playbook.edit(start, { op: 'add', step: { type: 'address', state: 'present', data: { type: 'fqdn', comment: 'web' }, many } });
  assert.deepEqual(model.tasks[0].many, many);
  assert.equal(model.tasks[0].data.type, 'fqdn');
  const opts = { list: [fw], get: async () => fw, by: 'test' };
  const { checked } = await playbook.run(source, { ...opts, dryRun: true });
  assert.equal(db().writes.length, 0);
  await playbook.run(source, { ...opts, checked });
  assert.deepEqual(db().writes.map((w) => w.body), many.map((x) => ({ ...x, type: 'fqdn', comment: 'web' })));
  const again = await playbook.run(source, { ...opts, dryRun: true });
  assert.ok(again.results.every((r) => r.status === 'ok'), JSON.stringify(again.results));
  assert.throws(() => playbook.edit(start, { op: 'add', step: { type: 'address', data: { type: 'fqdn' }, many: [{ name: 'x', fqdn: 'https://a.com/' }] } }), /x: FQDN is invalid/);
});

test('the name prefix of several addresses is kept with the step', async () => {
  const add = (prefix, many, state = 'present') => playbook.edit('name: p\nhosts: all\ntasks: []\n', { op: 'add', step: { type: 'address', state, data: { type: 'fqdn' }, prefix, many } });
  const { source, model } = add('FQDN-', [{ name: 'a.com', fqdn: 'a.com' }, { name: 'FQDN-Mail', fqdn: 'b.com' }]);
  assert.equal(model.tasks[0].prefix, 'FQDN-');
  assert.deepEqual(model.tasks[0].many, [{ name: 'a.com', fqdn: 'a.com' }, { name: 'Mail', fqdn: 'b.com' }]);
  assert.deepEqual(model.tasks[0].makes, ['FQDN-a.com', 'FQDN-Mail']);
  const opts = { list: [fw], get: async () => fw, by: 'test' };
  const { checked } = await playbook.run(source, { ...opts, dryRun: true });
  await playbook.run(source, { ...opts, checked });
  assert.deepEqual(db().writes.map((w) => w.body.name), ['FQDN-a.com', 'FQDN-Mail']);
  // Saved again with another prefix, or with none.
  const step = { type: 'address', data: { type: 'fqdn' }, many: model.tasks[0].many };
  assert.deepEqual(playbook.edit(source, { op: 'replace', index: 0, step: { ...step, prefix: 'X-' } }).model.tasks[0].makes, ['X-a.com', 'X-Mail']);
  assert.equal(playbook.edit(source, { op: 'replace', index: 0, step }).model.tasks[0].prefix, '');
  assert.equal(add('{{ firewall }}-', step.many).model.tasks[0].prefix, '{{ firewall }}-');
  assert.deepEqual(add('FQDN-', [{ name: 'a.com' }], 'absent').model.tasks[0].makes, ['FQDN-a.com']);
});

// ---------- backups ----------
test('a backup that cannot be saved whole leaves no file', async (t) => {
  const jobs = require(lib('jobs.js'));
  const write = fs.writeFileSync;
  t.after(() => { fs.writeFileSync = write; });
  fs.writeFileSync = (f, data, o) => {
    if (!String(f).startsWith(jobs.BACKUP_DIR)) return write(f, data, o);
    write(f, String(data).slice(0, 20), o);
    throw new Error('ENOSPC');
  };
  await assert.rejects(jobs.backup(fw), /ENOSPC/);
  assert.deepEqual(fs.readdirSync(jobs.BACKUP_DIR), []);
  fs.writeFileSync = write;
  const { file: f } = await jobs.backup(fw);
  assert.deepEqual(fs.readdirSync(jobs.BACKUP_DIR).sort(), [f, f.replace(/\.conf$/, '.meta.json')]);
});

test('a configuration with only its first line is not a backup', () => {
  assert.equal(real.isConfig(Buffer.from('#config-version=X:user=a\n')), false);
  assert.equal(real.isConfig(Buffer.from(config)), true);
});

// ---------- deleting policies ----------
const BATCH = '00000000-0000-4000-8000-000000000001';
let failSql = () => false;
const records = [];
stub('usage.js', { pull: async () => {}, latest: async () => new Map() });
stub('auditstore.js', {
  auditFile: async () => {},
  policiesFor: async () => ({ multiVdom: false, policies: [1, 2, 3].map((id) => ({ vdom: 'root', id: String(id), uuid: `u${id}`, enabled: false, schedule: 'always', name: `p${id}` })) }),
  policyBlocks: async (f, list) => Object.fromEntries(list.map((p) => [`${p.vdom}/${p.id}`, [`edit ${p.id}`, 'next']])),
});
stub('db.js', { getPool: () => ({ query: async (sql, args) => {
  if (failSql(sql, args)) throw new Error('database is down');
  records.push([sql.trim().split(' ')[0], args]);
  return { rows: [{ id: records.length, at: new Date() }] };
} }) });
const deletePolicies = () => require(lib('policydelete.js')).remove(fw, { batch: BATCH, category: 'disabled', reason: 'old', policies: [1, 2, 3].map((id) => ({ vdom: 'root', id: String(id), uuid: `u${id}` })) }, 'test');
const allDisabled = () => { const d = db(); for (const p of d.tables['firewall/policy']) p.status = 'disable'; return d; };

test('a policy that changed after the backup is not deleted', async () => {
  const d = allDisabled();
  d.tables['firewall/policy'][1].status = 'enable';
  d.tables['firewall/policy'][2].uuid = 'other';
  fs.writeFileSync(file, JSON.stringify(d));
  const { results } = await deletePolicies();
  assert.deepEqual(results.map((r) => r.status), ['deleted', 'skipped', 'skipped']);
  assert.deepEqual(db().tables['firewall/policy'].map((p) => p.policyid), [2, 3]);
});

test('when the record of one fails, the answer still says which were deleted', async (t) => {
  t.after(() => { failSql = () => false; });
  fs.writeFileSync(file, JSON.stringify(allDisabled()));
  failSql = (sql, args) => /INSERT/.test(sql) && args[10] === '2';
  const { results } = await deletePolicies();
  assert.deepEqual(results.map((r) => r.status), ['deleted', 'skipped', 'skipped']);
  assert.match(results[1].error, /database is down/);
  assert.deepEqual(db().tables['firewall/policy'].map((p) => p.policyid), [2, 3]);
});
