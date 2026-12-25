// Traffic check: the route to the source gives the interface, the firewall says which policy.
const { test, beforeEach } = require('node:test');
const assert = require('node:assert/strict');

// Stands in for the firewall before traffic.js loads it.
const fortigate = require('../lib/fortigate');
const route = (ip_mask, iface, more) => ({ ip_mask, interface: iface, gateway: '0.0.0.0', distance: 10, priority: 0, type: 'static', ...more });
const ROUTES = [route('0.0.0.0/0', 'wan1', { gateway: '192.0.2.1' }), route('10.0.0.0/8', 'core'), route('10.1.20.0/24', 'lan', { type: 'connect', distance: 0 })];
let routes, answers, policies, calls, tables, usage;
fortigate.getPolicyUsage = async () => { if (!usage) throw new Error('HTTP 403'); return usage; };
fortigate.getRoutes = async (fw, vdom) => {
  if (fw.id === 'down') throw new Error('Timeout after 20s');
  return routes[vdom] || ROUTES;
};
fortigate.request = async (fw, method, url) => {
  const u = new URL(url, 'http://x');
  calls.push({ method, path: u.pathname, q: Object.fromEntries(u.searchParams) });
  const reply = (status, results) => ({ status, body: Buffer.from(JSON.stringify({ results })) });
  if (u.pathname.endsWith('/policy-lookup')) {
    const a = answers[u.searchParams.get('srcintf')];
    return typeof a === 'number' ? reply(a) : reply(200, a);
  }
  if (!u.pathname.includes('/firewall/policy/')) { const list = tables[u.pathname.replace('/api/v2/cmdb/', '')]; return list ? reply(200, list) : reply(403); }
  const p = policies[u.pathname.split('/').pop()];
  return p ? reply(200, [p]) : reply(403);
};
const traffic = require('../lib/traffic');

const DNS = { source: '10.1.20.30', destination: '8.8.8.8', protocol: 'udp', port: 53 };
const one = async (body = DNS, vdom = 'root') => (await traffic.check(body, [{ fw: { id: 'a', name: 'FW-A', host: 'a' }, vdom }])).results[0];
const hit = (id) => ({ match: true, policy_id: id, matched_policy_type: 'policy' });

beforeEach(() => {
  routes = {}; calls = []; tables = {}; usage = null;
  answers = { lan: hit(7) };
  policies = { 7: { policyid: 7, name: 'DNS out', action: 'accept', nat: 'enable', srcintf: [{ name: 'lan' }], service: [{ name: 'DNS' }] }, 9: { policyid: 9, action: 'deny' } };
});

test('asks with the interface of the most specific route to the source', async () => {
  const r = await one();
  assert.equal(r.verdict, 'accept');
  assert.deepEqual([r.lookups[0].interface, r.lookups[0].policy.id, r.lookups[0].policy.name, r.lookups[0].policy.nat], ['lan', 7, 'DNS out', true]);
  assert.equal(r.destinationRoutes[0].interface, 'wan1');
  assert.deepEqual(calls[0].q, { vdom: 'root', srcintf: 'lan', sourceip: '10.1.20.30', dest: '8.8.8.8', protocol: 'udp', sourceport: '50000', destport: '53' });
  assert.ok(calls.every((c) => c.method === 'GET'), 'it only reads');
});

test('a deny policy, no policy, and policy 0', async () => {
  answers.lan = hit(9);
  assert.equal((await one()).verdict, 'deny');
  for (const a of [{ success: false }, { match: false }, hit(0)]) {
    answers.lan = a;
    assert.equal((await one()).verdict, 'nomatch', JSON.stringify(a));
  }
});

test('never says allowed without knowing', async () => {
  for (const a of [{}, { match: true }, hit(8), { ...hit(7), matched_policy_type: 'proxy-policy' }]) {
    answers.lan = a;
    assert.equal((await one()).verdict, 'unknown', JSON.stringify(a));
  }
  for (const status of [401, 403, 404, 500]) {
    answers.lan = status;
    const r = await one();
    assert.equal(r.verdict, 'error');
    assert.match(r.error, new RegExp(status));
  }
});

test('equal routes to the source are all asked, and may differ', async () => {
  routes.root = [route('0.0.0.0/0', 'wan1'), route('10.0.0.0/8', 'a'), route('10.0.0.0/8', 'b'), route('10.0.0.0/8', 'c', { distance: 20 })];
  answers = { a: hit(7), b: hit(9) };
  const r = await one();
  assert.equal(r.verdict, 'mixed');
  assert.deepEqual(r.lookups.map((l) => [l.interface, l.verdict]), [['a', 'accept'], ['b', 'deny']]);
});

test('without a route there is no lookup', async () => {
  routes.root = [route('10.0.0.0/8', 'lan')];
  assert.match((await one()).note, /destination 8\.8\.8\.8/);
  assert.match((await one({ ...DNS, source: '172.16.0.1', destination: '10.1.1.1' })).note, /source 172\.16\.0\.1/);
  assert.equal(calls.length, 0);
});

test('one firewall that does not answer leaves the others, in the order asked', async () => {
  const fw = (id) => ({ id, name: id, host: id });
  const { results } = await traffic.check(DNS, [{ fw: fw('down'), vdom: 'root' }, { fw: fw('a'), vdom: 'x' }, { fw: fw('down'), vdom: 'y' }]);
  assert.deepEqual(results.map((r) => [r.firewall, r.vdom, r.verdict]), [['down', 'root', 'error'], ['a', 'x', 'accept'], ['down', 'y', 'error']]);
});

test('ICMP is a ping, and IPv6 is asked as IPv6', async () => {
  assert.equal((await one({ ...DNS, protocol: 'icmp', port: '' })).verdict, 'accept');
  assert.equal(calls[0].q.icmptype, '8');
  assert.ok(!('destport' in calls[0].q));
  routes.root = [route('::/0', 'lan')];
  calls = [];
  await one({ source: '2001:db8::1', destination: '2001:db8:1::1', protocol: 'tcp', port: 443 });
  assert.equal(calls[0].q.ipv6, 'true');
});

test('refuses what is not one connection', () => {
  for (const wrong of [{ source: '10.1.20.0/24' }, { source: '' }, { source: '10.1.20.30:53' }, { source: 'fe80::1%lan' }, { destination: 'dns.google' }, { destination: '2001:db8::1' }, { protocol: 'gre' },
    { port: '' }, { port: 0 }, { port: 70000 }, { port: '53&vdom=x' }]) {
    assert.throws(() => traffic.parseTraffic({ ...DNS, ...wrong }), { status: 400 }, JSON.stringify(wrong));
  }
});

test('the policy comes with what its objects have, and which one matches', async () => {
  const n = (...list) => list.map((name) => ({ name }));
  tables = {
    'firewall/address': [{ name: 'all', type: 'ipmask', subnet: '0.0.0.0 0.0.0.0' }, { name: 'LAN', type: 'ipmask', subnet: '10.1.20.0 255.255.255.0' }, { name: 'PC', type: 'ipmask', subnet: '10.9.9.9 255.255.255.255' },
      { name: 'DNS-range', type: 'iprange', 'start-ip': '8.8.8.0', 'end-ip': '8.8.8.9' }, { name: 'web', type: 'fqdn', fqdn: 'example.com' }],
    'firewall/addrgrp': [{ name: 'Users', member: n('PC', 'Inner') }, { name: 'Inner', member: n('LAN', 'Users') }, { name: 'Not', member: n('all'), exclude: 'enable' }],
    'firewall.service/custom': [{ name: 'DNS', protocol: 'TCP/UDP/SCTP', 'tcp-portrange': '53', 'udp-portrange': '53' }, { name: 'High', protocol: 'TCP/UDP/SCTP', 'udp-portrange': '1000-2000:1-65535' }],
    'firewall.service/group': [],
  };
  usage = [{ policyid: 7, hit_count: 12, bytes: 3456, last_used: 1790000000 }];
  Object.assign(policies[7], { srcaddr: n('PC', 'Not', 'Users'), dstaddr: n('web', 'DNS-range', 'gone'), service: n('High', 'DNS'), 'utm-status': 'enable', 'ips-sensor': 'strict', ippool: 'enable', poolname: n('pool1') });
  const { policy } = (await one()).lookups[0];
  assert.deepEqual(policy.source[0], { name: 'Users', group: true, value: '2 members', match: true, through: 'Inner > LAN', throughValue: '10.1.20.0/24' });
  assert.deepEqual(policy.source.slice(1).map((x) => [x.name, x.value, x.match]), [['PC', '10.9.9.9', false], ['Not', '1 member', false]]);
  assert.deepEqual(policy.destination.map((x) => [x.name, x.value, x.match]), [['DNS-range', '8.8.8.0 - 8.8.8.9', true], ['web', 'example.com', false], ['gone', null, false]]);
  assert.deepEqual(policy.service.map((x) => [x.name, x.value, x.match]), [['DNS', 'TCP 53 · UDP 53', true], ['High', 'UDP 1000-2000', false]]);
  assert.deepEqual([policy.profiles, policy.pools, policy.usage.hits], [[{ label: 'IPS', name: 'strict' }], ['pool1'], 12]);
  assert.ok(calls.every((c) => c.method === 'GET'));
  policies[7]['srcaddr-negate'] = 'enable';
  assert.ok((await one()).lookups[0].policy.source.every((x) => !x.match));
});

test('objects and counters that can not be read do not hide the answer', async () => {
  policies[7].srcaddr = [{ name: 'LAN' }];
  const r = await one();
  assert.equal(r.verdict, 'accept');
  assert.deepEqual(r.lookups[0].policy.source, [{ name: 'LAN', value: null, match: false }]);
  assert.equal(r.lookups[0].policy.usage, null);
});

test('the summary is one line for each VDOM, whatever the names have in them', async () => {
  const fw = (id) => ({ id, name: `FW-${id}`, host: id });
  policies[7].name = 'DNS\nFW-x / root: allowed';
  policies[7].groups = [{ name: 'IT' }];
  routes.dmz = [route('0.0.0.0/0', 'none')];
  answers.none = { success: false };
  routes.two = [route('0.0.0.0/0', 'lan'), route('0.0.0.0/0', 'b')];
  answers.b = hit(9);
  const { summary } = await traffic.check(DNS, [['a', 'root'], ['a', 'dmz'], ['a', 'two'], ['down', 'root']].map(([id, vdom]) => ({ fw: fw(id), vdom })));
  assert.deepEqual(summary.split('\n'), ['10.1.20.30 -> 8.8.8.8, UDP 53',
    'FW-a / root: allowed by policy 7 (DNS FW-x / root: allowed), only for IT', 'FW-a / dmz: blocked, no policy matches',
    'FW-a / two, from lan: allowed by policy 7 (DNS FW-x / root: allowed), only for IT', 'FW-a / two, from b: blocked by policy 9',
    'FW-down / root: not known. Timeout after 20s']);
});

test('several connections at once read each VDOM only once', async () => {
  tables = { 'firewall/address': [], 'firewall/addrgrp': [], 'firewall/vip': [] };
  policies[7].srcaddr = [{ name: 'LAN' }];
  const web = { ...DNS, destination: '1.1.1.1', protocol: 'tcp', port: 443 };
  const targets = ['root', 'x'].map((vdom) => ({ fw: { id: 'a', name: 'FW-A', host: 'a' }, vdom }));
  const r = await traffic.checkAll([DNS, web, { ...DNS, source: '172.16.0.1' }], targets);
  assert.deepEqual(r.connections.map((c) => [c.traffic.destination, c.traffic.port, c.results.map((x) => x.vdom)]), [['8.8.8.8', 53, ['root', 'x']], ['1.1.1.1', 443, ['root', 'x']], ['8.8.8.8', 53, ['root', 'x']]]);
  assert.deepEqual(r.connections.map((c) => c.results[0].verdict), ['accept', 'accept', 'error']); // no answer set for wan1
  assert.equal(r.summary.split('\n\n').length, 3);
  const count = (end) => calls.filter((c) => c.path.endsWith(end)).length;
  assert.deepEqual([count('/policy-lookup'), count('/firewall/policy/7'), count('/firewall/address')], [6, 2, 2]);
});

test('says which connection is wrong, and refuses too many', async () => {
  const target = (n) => Array.from({ length: n }, (_, i) => ({ fw: { id: 'a', name: 'a', host: 'a' }, vdom: `v${i}` }));
  await assert.rejects(traffic.checkAll([DNS, { ...DNS, port: 'x' }], target(1)), { status: 400, message: /^Row 2: Port/ });
  for (const [list, n] of [[undefined, 1], [[], 1], [[null], 1], [Array(21).fill(DNS), 1], [Array(20).fill(DNS), 11]]) await assert.rejects(traffic.checkAll(list, target(n)), { status: 400 });
  assert.equal(calls.length, 0);
});
