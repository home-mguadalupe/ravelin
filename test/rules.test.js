// The safety rules for what an agent asks for (lib/agentplan.js), against a made-up firewall kept
// in memory. Only lib/fortigate.js is replaced.
const { test, beforeEach } = require('node:test');
const assert = require('node:assert/strict');
const Module = require('node:module');

const FORTIGATE = require.resolve('../lib/fortigate');
let db, calls;
const stub = new Module(FORTIGATE);
stub.loaded = true;
stub.exports = {
  async request(fw, method, url) {
    calls.push(`${method} ${url}`);
    assert.equal(method, 'GET', 'a plan never writes');
    const u = new URL(url, 'http://x');
    const parts = u.pathname.replace('/api/v2/cmdb/', '').split('/');
    const list = db[parts.slice(0, 2).join('/')] ?? [];
    const answer = (status, json) => ({ status, body: Buffer.from(JSON.stringify(json)) });
    if (list.oldVersion && /negate/.test(u.searchParams.get('format'))) return answer(500, {});
    if (list.status) return answer(list.status, {});
    if (!Array.isArray(list)) return answer(200, { results: list });
    const id = parts[1] === 'policy' ? 'policyid' : 'name';
    const key = parts[2] && decodeURIComponent(parts[2]);
    let found = key ? list.filter((e) => String(e[id]) === key) : list;
    // As in FortiOS, == does not look at upper and lower case.
    const name = /name==(.*)/.exec(u.searchParams.get('filter') || '')?.[1];
    if (name) found = found.filter((e) => e.name.toLowerCase() === name.toLowerCase());
    // Only the fields asked for, as the real one.
    const format = u.searchParams.get('format')?.split('|');
    if (format) found = found.map((e) => Object.fromEntries(Object.entries(e).filter(([k]) => format.includes(k))));
    return key && !found.length ? answer(404, {}) : answer(200, { results: found });
  },
};
require.cache[FORTIGATE] = stub;
const agentplan = require('../lib/agentplan');

const n = (...names) => names.map((name) => ({ name }));
const net = (name, subnet) => ({ name, type: 'ipmask', subnet });
const tcp = (name, ports) => ({ name, protocol: 'TCP/UDP/SCTP', 'tcp-portrange': ports });
const has = (more) => ({ policyid: 1, name: 'web in', status: 'enable', action: 'accept', srcintf: n('wan1'), dstintf: n('dmz'), srcaddr: n('all'), dstaddr: n('web'), service: n('web-ports'), schedule: 'always', ...more });

beforeEach(() => {
  calls = [];
  db = {
    'system/interface': [{ name: 'wan1', role: 'wan' }, { name: 'lan', role: 'lan' }, { name: 'dmz', role: 'dmz' }],
    'firewall/address': [net('all', '0.0.0.0 0.0.0.0'), net('web', '10.0.1.10 255.255.255.255'), net('lan-net', '10.0.0.0 255.255.255.0')],
    'firewall/addrgrp': [{ name: 'servers', member: n('web') }, { name: 'sneaky', member: n('all') }],
    'firewall.service/custom': [{ name: 'ALL', protocol: 'IP', 'protocol-number': 0 }, tcp('HTTPS', '443'), tcp('RDP', '3389'), tcp('SSH', '22'), tcp('web-ports', '443')],
    'firewall.service/group': [{ name: 'web-group', member: n('HTTPS') }],
    'firewall.schedule/recurring': [{ name: 'always', day: 'sunday monday tuesday wednesday thursday friday saturday' }],
    'firewall/policy': [has()],
  };
});

const TYPES = Object.keys(agentplan.FIELDS);
const policy = (more) => ({ name: 'new', srcintf: ['lan'], dstintf: ['dmz'], srcaddr: ['lan-net'], dstaddr: ['web'], service: ['HTTPS'], action: 'accept', schedule: 'always', logtraffic: 'all', status: true, nat: false, ...more });
const parse = (type, mode, data, more) => agentplan.parse({ firewalls: ['f1', 'f2'] }, TYPES, { type, mode, data, targets: [{ firewall: 'f1' }], ...more });
const plan = (...a) => agentplan.plan(parse(...a), async (id) => ({ id, name: id, host: id }));
const one = async (...a) => (await plan(...a)).targets[0];
const refused = async (why, ...a) => { const t = await one(...a); assert.match(t.blocked.join('\n'), why); return t; };
const fine = async (...a) => { const t = await one(...a); assert.deepEqual(t.blocked, []); return t; };
const obj = (type, data) => ({ type, data });
const host = (name, subnet) => obj('address', { name, type: 'ipmask', subnet });

test('nested and circular groups, and halves that add up', async () => {
  db['firewall/addrgrp'].push({ name: 'a', member: n('b') }, { name: 'b', member: n('a', 'sneaky') }, { name: 'halves', member: n('low', 'high') });
  db['firewall/address'].push(net('low', '0.0.0.0 128.0.0.0'), net('high', '128.0.0.0 128.0.0.0'));
  await refused(/every address/, 'policy', 'create', policy({ srcintf: ['any'], srcaddr: ['a'] }));
  await refused(/everywhere to everywhere/, 'policy', 'create', policy({ srcaddr: ['halves'], dstaddr: ['b'] }));
  await refused(/too many addresses/, 'addrgrp', 'create', { name: 'g', member: ['low'] });
  const eights = [1, 2, 3, 4, 5].map((i) => host(`n${i}`, `${i}0.0.0.0/8`));
  await refused(/too many addresses/, 'addrgrp', 'create', { name: 'g', member: eights.map((o) => o.data.name) }, { objects: eights });
});

test('a service by the protocol number of TCP or UDP is every port of it', async () => {
  for (const number of [6, 17]) {
    await refused(/too many ports/, 'service', 'create', { name: 'odd', protocol: 'IP', 'protocol-number': number });
    db['firewall.service/custom'].push({ name: `p${number}`, protocol: 'IP', 'protocol-number': number });
    await refused(/every service[^]*\(21, 22/, 'policy', 'create', policy({ srcaddr: ['all'], service: [`p${number}`] }));
  }
  await fine('service', 'create', { name: 'gre', protocol: 'IP', 'protocol-number': 47 });
});

test('port ranges: source ports, reversed, many small ones, and the protocol name of newer FortiOS', async () => {
  await refused(/\(21, 22, 23\)/, 'policy', 'create', policy({ srcaddr: ['all'], service: ['s'] }), { objects: [obj('service', { name: 's', protocol: 'TCP/UDP/SCTP', 'tcp-portrange': '30-20:1024-65535' })] });
  await refused(/too many ports/, 'service', 'create', { name: 's', protocol: 'TCP/UDP/SCTP', 'tcp-portrange': '1000-7000', 'udp-portrange': '1000-7000' });
  db['firewall.service/custom'].push({ name: 'new-all', protocol: 'TCP/UDP/UDP-Lite/SCTP', 'tcp-portrange': '1-65535' });
  await refused(/every service/, 'policy', 'create', policy({ service: ['new-all'] }));
});

test('wildcard addresses are measured by their mask', async () => {
  db['firewall/address'].push({ name: 'w-all', type: 'wildcard', wildcard: '0.0.0.0 0.0.0.0' }, { name: 'w-some', type: 'wildcard', wildcard: '10.0.0.1 255.0.255.255' });
  await refused(/every address/, 'policy', 'create', policy({ srcintf: ['any'], srcaddr: ['w-all'] }));
  const t = await fine('policy', 'create', policy({ srcaddr: ['w-some'] }));
  assert.ok(!t.warnings.some((w) => /Not known/.test(w)));
});

test('names that match almost any site are everywhere', async () => {
  for (const fqdn of ['*', '*.com', '*com', '*.*.com']) await refused(/too many addresses/, 'address', 'create', { name: 'x', type: 'fqdn', fqdn });
  await fine('address', 'create', { name: 'x', type: 'fqdn', fqdn: '*.example.com' });
  db['firewall/address'].push({ name: 'old', type: 'wildcard-fqdn', 'wildcard-fqdn': '*' });
  await refused(/every address/, 'policy', 'create', policy({ srcintf: ['any'], srcaddr: ['old'] }));
});

test('objects that come along meet the same rules, used or not', async () => {
  await refused(/"big".*too many addresses/, 'address', 'create', host('h', '10.0.5.5').data, { objects: [host('big', '0.0.0.0/0')] });
  await refused(/"s".*too many ports/, 'address', 'create', host('h', '10.0.5.5').data, { objects: [obj('service', { name: 's', protocol: 'IP', 'protocol-number': 0 })] });
  await refused(/"g".*"nope" does not exist/, 'address', 'create', host('h', '10.0.5.5').data, { objects: [obj('addrgrp', { name: 'g', member: ['nope'] })] });
  // Created in the order given, which would fail halfway.
  const g = (name, member) => obj('addrgrp', { name, member: [member] });
  await refused(/list "g2" before "g1"/, 'policy', 'create', policy({ dstaddr: ['g1'] }), { objects: [g('g1', 'g2'), g('g2', 'web')] });
  await fine('policy', 'create', policy({ dstaddr: ['g1'] }), { objects: [g('g2', 'h'), g('g1', 'g2'), host('h', '10.0.5.5')] });
});

test('a new object cannot take the name of another kind of object', async () => {
  // "sneaky" is a group with every address; judged as the new host, the policy would look small.
  await refused(/already the name of another/, 'policy', 'create', policy({ srcintf: ['any'], srcaddr: ['sneaky'] }), { objects: [host('sneaky', '10.0.5.5')] });
  await refused(/already the name of another/, 'addrgrp', 'create', { name: 'web', member: ['lan-net'] });
  await refused(/already the name of another/, 'policy', 'create', policy({ srcaddr: ['x'] }), { objects: [host('x', '10.0.5.5'), obj('addrgrp', { name: 'x', member: ['web'] })] });
  assert.throws(() => parse('address', 'create', host('x', '10.0.5.5').data, { objects: [host('x ', '10.0.5.6')] }), /defined twice/);
});

test('policies that use an object are judged with their negated, IPv6 and internet service sides', async () => {
  const addRdp = ['servicegrp', 'append', { name: 'web-group', member: ['RDP'] }];
  const using = (more) => { db['firewall/policy'] = [has({ service: n('web-group'), ...more })]; };
  using({ srcaddr: n('lan-net') });
  await fine(...addRdp);
  using({ srcaddr: n('lan-net'), 'srcaddr-negate': 'enable' });
  await refused(/Policy 1.*\(3389\)/, ...addRdp);
  using({ srcaddr: [], dstaddr: [], srcaddr6: n('all'), dstaddr6: n('web6') });
  await refused(/Policy 1.*\(3389\)/, ...addRdp);
  db['firewall/address6'] = [{ name: 'half6', type: 'ipprefix', ip6: '::/1' }, { name: 'lan6', type: 'ipprefix', ip6: 'fd00:1::/64' }];
  db['firewall/addrgrp6'] = [{ name: 'group6', member: n('half6') }];
  using({ srcaddr: [], dstaddr: [], srcaddr6: n('group6'), dstaddr6: n('web6') });
  await refused(/Policy 1.*\(3389\)/, ...addRdp);
  using({ srcaddr: [], dstaddr: [], srcaddr6: n('lan6'), dstaddr6: n('all') });
  await fine(...addRdp);
  using({ srcaddr: [], dstaddr: [], srcaddr6: n('lan6'), dstaddr6: n('web6'), 'srcaddr6-negate': 'enable' });
  await refused(/Policy 1.*\(3389\)/, ...addRdp);
  using({ srcaddr: [], 'internet-service-src': 'enable' });
  await fine(...addRdp);
  using({ action: 'ipsec' });
  await refused(/Policy 1.*\(3389\)/, ...addRdp);
});

test('an object that a policy uses negated cannot be changed, others of that policy can', async () => {
  db['firewall.service/group'].push({ name: 'never', member: n('RDP', 'SSH') });
  db['firewall/policy'] = [has({ srcaddr: n('lan-net'), service: n('never'), 'service-negate': 'enable' })];
  await refused(/Policy 1.*service-negate/, 'servicegrp', 'update', { name: 'never', member: ['SSH'] });
  await fine('servicegrp', 'update', { name: 'never', member: ['RDP', 'SSH'], comment: 'only a note' });
  await fine('address', 'update', host('web', '10.0.1.11').data);
  db['firewall/policy'] = [has({ srcaddr: n('servers'), dstaddr: n('lan-net'), 'srcaddr-negate': 'enable' })];
  await refused(/Policy 1.*srcaddr-negate/, 'address', 'update', host('web', '10.0.1.11').data);
  await fine('address', 'update', host('lan-net', '10.0.2.0/24').data);
});

test('every entry is listed, and the digest changes with any of them', async () => {
  const names = Array.from({ length: 35 }, (_, i) => `h${i}`);
  db['firewall/address'].push(...names.map((x, i) => net(x, `10.0.7.${i} 255.255.255.255`)));
  const was = await plan('policy', 'create', policy({ srcaddr: names }));
  assert.equal(was.targets[0].meaning.source.length, 35);
  db['firewall/address'].at(-1).subnet = '10.0.8.0 255.255.255.0';
  assert.notEqual((await plan('policy', 'create', policy({ srcaddr: names }))).digest, was.digest);
});

test('texts: length, hidden characters and masks with holes', async () => {
  const bad = (why, type, data, mode = 'create') => assert.throws(() => parse(type, mode, data), why);
  const h = host('h', '10.0.5.5').data;
  bad(/longer than 255/, 'address', { ...h, comment: 'x'.repeat(256) });
  bad(/longer than 1023/, 'policy', policy({ comments: 'x'.repeat(1024) }));
  bad(/longer than 8000/, 'service', { name: 's', protocol: 'TCP/UDP/SCTP', 'tcp-portrange': `${'0'.repeat(9000)}1` });
  bad(/longer than 255/, 'policy', policy({ srcaddr: [' '.repeat(300) + 'web'] }));
  parse('service', 'create', { name: 's', protocol: 'TCP/UDP/SCTP', 'tcp-portrange': Array.from({ length: 1000 }, (_, i) => 10000 + i).join(' ') });
  for (const x of ['web\u202etxt', '\u200b', 'a\nb']) {
    bad(/invisible/, 'address', { ...h, name: x });
    bad(/invisible/, 'address', { ...h, comment: x });
  }
  bad(/holes/, 'address', { ...h, subnet: '10.0.0.5 0.255.255.255' });
  for (const subnet of ['10.0.5.5', '10.0.0.0/23', '10.0.0.0 255.255.254.0']) parse('address', 'create', { ...h, subnet });
  // One that the firewall has can still be used and changed; one it does not have cannot.
  db['firewall/address'].push(net('od\u200bd', '10.0.1.12 255.255.255.255'));
  await fine('policy', 'create', policy({ dstaddr: ['od\u200bd'] }));
  await fine('address', 'update', host('od\u200bd', '10.0.1.13').data);
  await refused(/does not exist/, 'policy', 'create', policy({ dstaddr: ['we\u200bb'] }));
});

test('making a policy that already breaks a rule better is not refused, worse is', async () => {
  db['firewall.service/group'].push({ name: 'admin', member: n('RDP', 'SSH') });
  db['firewall.service/custom'].push(tcp('SMB', '445'));
  db['firewall/policy'] = [has({ service: n('admin') })];
  await fine('servicegrp', 'update', { name: 'admin', member: ['SSH'] });
  await refused(/\(445\)/, 'servicegrp', 'append', { name: 'admin', member: ['SMB'] });
});

test('exclusions of a group: shown, and the policies behind them found', async () => {
  db['firewall/addrgrp'].push({ name: 'lan-but-web', member: n('lan-net'), exclude: 'enable', 'exclude-member': n('web') });
  db['firewall/policy'] = [has({ srcaddr: n('lan-but-web'), dstaddr: n('lan-net') })];
  const t = await fine('address', 'update', host('web', '10.0.1.11').data);
  assert.deepEqual(t.usedBy.map((p) => p.id), [1]);
  assert.match((await fine('policy', 'create', policy({ srcaddr: ['lan-but-web'] }))).meaning.source.join(), /except web/);
});

test('a schedule in a schedule group: the policies behind it are found', async () => {
  db['firewall.schedule/recurring'].push({ name: 'work', day: 'monday', start: '08:00', end: '17:00' });
  db['firewall.schedule/group'] = [{ name: 'hours', member: n('work') }];
  db['firewall/policy'] = [has({ schedule: 'hours' })];
  const t = await fine('schedule', 'update', { name: 'work', day: ['monday'], start: '00:00', end: '23:59' });
  assert.deepEqual(t.usedBy.map((p) => p.id), [1]);
});

test('SD-WAN zones exist, and count as the internet side', async () => {
  db['system/sdwan'] = { zone: n('virtual-wan-link'), members: [{ interface: 'wan1', zone: 'virtual-wan-link' }] };
  await fine('policy', 'create', policy({ dstintf: ['virtual-wan-link'] }));
  assert.match((await fine('policy', 'create', policy({ srcintf: ['virtual-wan-link'] }))).warnings.join(), /internet side \(virtual-wan-link\)/);
  db['system/sdwan'] = { status: 404 };
  await refused(/Interface "virtual-wan-link" does not exist/, 'policy', 'create', policy({ dstintf: ['virtual-wan-link'] }));
});

test('names that differ in case or spaces', async () => {
  // The firewall finds "web in" for "WEB IN": the update would go to another policy.
  await refused(/"web in"/, 'policy', 'update', policy({ name: 'WEB IN' }));
  await refused(/"Web" does not exist.*there is "web"/, 'policy', 'create', policy({ dstaddr: ['Web'] }));
  await refused(/Interface "LAN" does not exist.*there is "lan"/, 'policy', 'create', policy({ srcintf: ['LAN'] }));
  assert.throws(() => parse('policy', 'create', policy(), { targets: [{ firewall: 'f1', vdom: 'global' }] }), /VDOM/);
  assert.equal(parse('policy', 'create', policy(), { targets: [{ firewall: 'f1' }, { firewall: 'f1', vdom: ' root' }] }).targets.length, 1);
});

test('append says that it also changes the comment', async () => {
  const t = await fine('addrgrp', 'append', { name: 'servers', member: ['lan-net'], comment: 'mine' });
  assert.deepEqual(t.changes.map((c) => c.field).sort(), ['comment', 'member']);
  assert.equal((await one('addrgrp', 'append', { name: 'servers', member: ['web'], comment: 'mine' })).action, 'same');
});

test('a nameless policy is not the same as one with negated addresses', async () => {
  const same = { name: '', srcintf: ['wan1'], srcaddr: ['all'], service: ['web-ports'] };
  await refused(/already does the same/, 'policy', 'create', policy(same));
  db['firewall/policy'] = [has({ 'dstaddr-negate': 'enable' })];
  await fine('policy', 'create', policy(same));
});

test('tables that cannot be read refuse the change', async () => {
  for (const table of ['firewall/address', 'firewall/addrgrp', 'firewall.service/custom', 'firewall/policy', 'system/interface']) {
    const was = db[table];
    db[table] = { status: 403 };
    await refused(/Could not be checked/, 'policy', 'create', policy());
    db[table] = was;
  }
});

test('a version that does not know all the fields of a policy asked for', async () => {
  db['firewall/policy'].oldVersion = true;
  await fine('policy', 'create', policy());
  await refused(/Policy 1/, 'service', 'update', { name: 'web-ports', protocol: 'TCP/UDP/SCTP', 'tcp-portrange': '22' });
});

test('no table is read twice in a plan, and the order of the targets is kept', async () => {
  const objects = Array.from({ length: 10 }, (_, i) => host(`h${i}`, `10.0.5.${i}`));
  await fine('addrgrp', 'create', { name: 'g', member: objects.map((o) => o.data.name) }, { objects });
  assert.equal(new Set(calls.map((c) => c.split('&')[0])).size, calls.length);
  assert.ok(calls.length <= 16, `${calls.length} reads`);
  const two = { targets: [{ firewall: 'f2' }, { firewall: 'f1' }, { firewall: 'f2', vdom: 'x' }] };
  assert.deepEqual((await plan('policy', 'create', policy(), two)).targets.map((t) => t.firewall + t.vdom), ['f2root', 'f1root', 'f2x']);
});
