// Traffic check: which policy lets a connection through, or stops it, in each VDOM chosen.
// The firewall itself answers, live and read-only, as with `diagnose firewall iprope lookup`:
// the route back to the source gives the incoming interface, and the policy lookup of FortiOS
// says which policy a packet that comes in there would hit.
const net = require('node:net');
const { request, getRoutes } = require('./fortigate');
const { cmdb, vdomName } = require('./push');
const { parseNet } = require('./ipplaces');
const policyinfo = require('./policyinfo');

const MAX_TARGETS = 50;
const MAX_CONNECTIONS = 20;
const MAX_CHECKS = 200;       // connections x VDOMs
const MAX_INTERFACES = 8;     // equal routes to the source, each looked up
const PARALLEL = 4;           // firewalls at a time; the VDOMs of one go one after the other
const SOURCE_PORT = 50000;    // the lookup needs one; clients use a high port
const PROTOCOLS = ['tcp', 'udp', 'icmp'];

const bad = (message) => Object.assign(new Error(message), { status: 400 });

function oneIp(value, label) {
  const ip = String(value ?? '').trim();
  if (!net.isIP(ip) || ip.includes('%')) throw bad(`${label}: enter one IP address, e.g. 10.1.2.3`);
  const a = parseNet(ip);
  return { ip, v: a.v, n: a.lo };
}

// Body: { source, destination, protocol: tcp|udp|icmp, port }
function parseTraffic(b) {
  const source = oneIp(b.source, 'Source'), destination = oneIp(b.destination, 'Destination');
  if (source.v !== destination.v) throw bad('Source and destination must both be IPv4 or both IPv6');
  const protocol = String(b.protocol || '').toLowerCase();
  if (!PROTOCOLS.includes(protocol)) throw bad('Protocol must be TCP, UDP or ICMP');
  const text = String(b.port ?? '').trim();
  const port = protocol === 'icmp' ? null : Number(text);
  if (port !== null && (!/^\d{1,5}$/.test(text) || port < 1 || port > 65535)) throw bad('Port must be a number from 1 to 65535');
  return { source, destination, protocol, port, v: source.v };
}

// The routes in use for an IP: longest prefix, then lowest distance and priority. Several are ECMP.
// Each VRF has a table of its own.
function bestRoutes(routes, ip) {
  const byVrf = new Map();
  for (const r of routes) {
    let to;
    try { to = parseNet(r.ip_mask); } catch { continue; }
    if (to.v !== ip.v || ip.n < to.lo || ip.n > to.hi) continue;
    const vrf = Number(r.vrf) || 0;
    const rank = [Number(to.hi - to.lo), Number(r.distance) || 0, Number(r.priority) || 0];
    const best = byVrf.get(vrf);
    const order = best ? rank.map((x, i) => x - best.rank[i]).find((x) => x) || 0 : -1;
    if (order < 0) byVrf.set(vrf, { rank, routes: [r] });
    else if (!order) best.routes.push(r);
  }
  return [...byVrf].flatMap(([vrf, { routes: list }]) => list.map((r) => ({
    network: r.ip_mask, type: r.type || null, interface: r.interface || null, vrf,
    gateway: r.gateway && !/^(0\.0\.0\.0|::)$/.test(r.gateway) ? r.gateway : null,
  })));
}

const blackhole = (r) => !r.interface || /^(null|blackhole)$/i.test(r.interface);

async function policyLookup(fw, vdom, t, srcintf) {
  const q = new URLSearchParams({ vdom, srcintf, sourceip: t.source.ip, dest: t.destination.ip, protocol: t.protocol });
  if (t.v === 6) q.set('ipv6', 'true');
  if (t.protocol === 'icmp') { q.set('icmptype', t.v === 6 ? '128' : '8'); q.set('icmpcode', '0'); } // a ping
  else { q.set('sourceport', SOURCE_PORT); q.set('destport', t.port); }
  const res = await request(fw, 'GET', `/api/v2/monitor/firewall/policy-lookup?${q}`);
  if (res.status === 401) throw new Error('HTTP 401: Unauthorized - check the API key and trusted hosts');
  if (res.status === 403) throw new Error('HTTP 403: Forbidden - the API admin profile needs read access to Firewall policies (and to this VDOM)');
  if (res.status === 404) throw new Error('HTTP 404: this FortiOS version has no policy lookup in its API');
  if (res.status !== 200) throw new Error(`HTTP ${res.status}: the firewall did not accept the policy lookup`);
  let r;
  try { r = JSON.parse(res.body.toString('utf8')).results; } catch {}
  if (Array.isArray(r)) [r] = r;
  if (!r || typeof r !== 'object') throw new Error('Unexpected answer to the policy lookup');
  return r;
}

// The policy as the API gives it.
async function readPolicy(fw, vdom, id) {
  const r = await cmdb(fw, 'GET', `firewall/policy/${id}`, vdom);
  if (r.status !== 200) throw new Error(`HTTP ${r.status}`);
  const p = Array.isArray(r.json.results) ? r.json.results[0] : r.json.results;
  if (!p) throw new Error('no such policy');
  return { policyid: id, ...p };
}

// One incoming interface -> { interface, verdict, policy }. Verdicts:
//  accept, deny: by `policy`     nomatch: no policy, so the implicit deny     unknown: see `note`
async function lookupOn(fw, vdom, t, name, seen, live) {
  const r = await policyLookup(fw, vdom, t, name);
  const id = Number(r.policy_id);
  if (r.success === false || r.match === false || r.policy_id === 0 || r.policy_id === '0') return { interface: name, verdict: 'nomatch' };
  if (!Number.isInteger(id) || id < 0 || r.policy_id == null) return { interface: name, verdict: 'unknown', note: 'The firewall answered without a policy number.' };
  const type = r.matched_policy_type;
  if (type && type !== 'policy') return { interface: name, verdict: 'unknown', policy: { id }, note: `It matches ${id} of another kind of policy (${type}).` };
  try {
    if (!seen.has(id)) seen.set(id, await policyinfo.describe(await live.policy(id), t, live.table));
  } catch (err) {
    return { interface: name, verdict: 'unknown', policy: { id }, note: `It matches policy ${id}, which could not be read (${err.message}).` };
  }
  const policy = seen.get(id);
  return { interface: name, verdict: policy.action === 'deny' ? 'deny' : 'accept', policy };
}

// What is read of one VDOM, once for all the connections asked about.
function reader(fw, vdom) {
  const kept = new Map();
  const once = (key, read) => {
    if (!kept.has(key)) kept.set(key, read());
    return kept.get(key);
  };
  return {
    table: policyinfo.reader(fw, vdom),
    routes: (v) => once(`routes ${v}`, () => getRoutes(fw, vdom, v)),
    policy: (id) => once(`policy ${id}`, () => readPolicy(fw, vdom, id)),
    usage: () => once('usage', () => policyinfo.usageOf(fw, vdom).catch(() => null)),
  };
}

async function checkVdom(fw, vdom, t, live) {
  const routes = await live.routes(t.v);
  const back = bestRoutes(routes, t.source);
  // The way out is in the same VRF as the way in.
  const vrfs = new Set(back.map((r) => r.vrf));
  const out = bestRoutes(routes, t.destination).filter((r) => !vrfs.size || vrfs.has(r.vrf));
  const base = { sourceRoutes: back, destinationRoutes: out, lookups: [] };
  const from = [...new Set(back.filter((r) => !blackhole(r)).map((r) => r.interface))];
  if (!from.length) return { ...base, verdict: 'noroute', note: `No route to the source ${t.source.ip}, so its incoming interface is not known.` };
  if (!out.some((r) => !blackhole(r))) return { ...base, verdict: 'noroute', note: `No route to the destination ${t.destination.ip}.` };
  const seen = new Map();
  for (const name of from.slice(0, MAX_INTERFACES)) base.lookups.push(await lookupOn(fw, vdom, t, name, seen, live));
  // Only an extra: without the counters the answer is the same.
  if (seen.size) {
    const usage = await live.usage();
    for (const [id, p] of seen) p.usage = usage?.get(id) || null;
  }
  const verdicts = new Set(base.lookups.map((l) => l.verdict));
  return {
    ...base, verdict: verdicts.size === 1 ? [...verdicts][0] : 'mixed',
    ...(from.length > MAX_INTERFACES && { note: `Only ${MAX_INTERFACES} of ${from.length} incoming interfaces were checked.` }),
  };
}

// The answer as text, to paste in a ticket or a chat: one line for each VDOM.
function summary(t, results) {
  const words = (l, x) => {
    const p = l?.policy;
    const policy = p && `policy ${p.id}${p.name ? ` (${p.name})` : ''}`;
    switch (l?.verdict || x.verdict) {
      case 'accept': return `allowed by ${policy}${p.users.length ? `, only for ${p.users.join(', ')}` : ''}`;
      case 'deny': return `blocked by ${policy}`;
      case 'nomatch': return 'blocked, no policy matches';
      default: return `not known. ${l?.note || x.note || x.error || ''}`.trim();
    }
  };
  const lines = results.flatMap((x) => (x.lookups.length ? x.lookups : [null]).map((l) =>
    `${x.name} / ${x.vdom}${x.lookups.length > 1 ? `, from ${l.interface}` : ''}: ${words(l, x)}`));
  // A name from a firewall can't start a line of its own.
  return [`${t.source.ip} -> ${t.destination.ip}, ${t.protocol === 'icmp' ? 'ping' : `${t.protocol.toUpperCase()} ${t.port}`}`, ...lines]
    .map((line) => line.replace(/[^\P{C}]+/gu, ' ')).join('\n');
}

// bodies: the connections (see parseTraffic). targets: [{ fw, vdom }], for all of them. A target that
// fails has an `error`; the others are not affected.
async function checkAll(bodies, targets) {
  if (!Array.isArray(bodies) || !bodies.length) throw bad('Enter at least one connection');
  if (bodies.length > MAX_CONNECTIONS) throw bad(`Enter at most ${MAX_CONNECTIONS} connections`);
  const all = bodies.map((b, i) => {
    try { return parseTraffic(b || {}); } catch (err) { throw bodies.length > 1 ? bad(`Row ${i + 1}: ${err.message}`) : err; }
  });
  if (targets.length > MAX_TARGETS) throw bad(`Choose at most ${MAX_TARGETS} VDOMs`);
  if (all.length * targets.length > MAX_CHECKS) throw bad(`${all.length} connections in ${targets.length} VDOMs are too many at once: at most ${MAX_CHECKS} checks`);
  const list = targets.map(({ fw, vdom }) => ({ fw, vdom: vdomName(vdom) }));
  const results = all.map(() => new Array(list.length));
  const byFw = new Map();
  list.forEach((x, i) => byFw.set(x.fw.id, [...(byFw.get(x.fw.id) || []), i]));
  const queue = [...byFw.values()];
  await Promise.all(Array.from({ length: PARALLEL }, async () => {
    for (let mine; (mine = queue.shift());) {
      for (const i of mine) {
        const { fw, vdom } = list[i];
        const head = { firewall: fw.id, name: fw.name, host: fw.host, vdom };
        const live = reader(fw, vdom);
        for (const [n, t] of all.entries()) {
          try {
            results[n][i] = { ...head, ...(await checkVdom(fw, vdom, t, live)) };
          } catch (err) {
            results[n][i] = { ...head, verdict: 'error', error: err.message, lookups: [], sourceRoutes: [], destinationRoutes: [] };
          }
        }
      }
    }
  }));
  return {
    checkedAt: new Date(), summary: all.map((t, n) => summary(t, results[n])).join('\n\n'),
    connections: all.map((t, n) => ({
      traffic: { source: t.source.ip, destination: t.destination.ip, protocol: t.protocol, port: t.port }, results: results[n],
    })),
  };
}

async function check(body, targets) {
  const { connections: [one], ...r } = await checkAll([body], targets);
  return { ...r, ...one };
}

module.exports = { check, checkAll, parseTraffic, bestRoutes };
