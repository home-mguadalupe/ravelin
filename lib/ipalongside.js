// Adds a new address next to an old one: creates its address object and appends it to the
// groups and firewall policies that use the old address, which stays where it is. What uses
// the old address is read from the firewall itself, not from a backup.
const push = require('./push');
const { parseNet, sameNet } = require('./ipplaces');

const running = new Set(); // firewalls with a change under way

// Other tables that can use an address. They are only listed: a new peer in a VPN selector or
// a NAT rule is not something to add without looking at it.
const OTHERS = [
  ['router/policy', 'Policy route', ['srcaddr', 'dstaddr']],
  ['router/static', 'Static route', ['dstaddr']],
  ['firewall/local-in-policy', 'Local-in policy', ['srcaddr', 'dstaddr']],
  ['firewall/central-snat-map', 'Central SNAT', ['orig-addr', 'dst-addr']],
  ['firewall/security-policy', 'Security policy', ['srcaddr', 'dstaddr']],
  ['firewall/proxy-policy', 'Proxy policy', ['srcaddr', 'dstaddr']],
  ['firewall/shaping-policy', 'Traffic shaping policy', ['srcaddr', 'dstaddr']],
  ['firewall/DoS-policy', 'DoS policy', ['srcaddr', 'dstaddr']],
  ['vpn.ipsec/phase2-interface', 'IPsec phase 2', ['src-name', 'dst-name']],
  ['vpn.ssl/settings', 'SSL-VPN settings', ['source-address', 'tunnel-ip-pools']],
];

const namesIn = (v) => (Array.isArray(v) ? v.map((x) => String(x?.name ?? '')) : v ? [String(v)] : []).filter(Boolean);
const enabled = (v) => v === 'enable';

async function table(fw, vdom, path, format) {
  const r = await push.cmdb(fw, 'GET', path, vdom, { query: format ? `&format=${format}` : '' });
  if (r.status !== 200) throw Object.assign(push.cmdbError(r), { status: r.status });
  return Array.isArray(r.json.results) ? r.json.results : [r.json.results || {}];
}

// The network of an address object, or null for the kinds that have none (FQDN, geography...).
function netOf(e) {
  try {
    if (e.type === 'iprange') return parseNet(`${e['start-ip']}-${e['end-ip']}`);
    return !e.type || e.type === 'ipmask' ? parseNet(e.subnet) : null;
  } catch {
    return null;
  }
}

function parseInput(b) {
  const oldNet = parseNet(b.oldIp);
  const data = { type: 'ipmask', name: b.name, subnet: b.newIp, comment: b.comment };
  const { body } = push.buildPayload('address', data);
  const newNet = parseNet(body.subnet);
  if (sameNet(oldNet, newNet)) throw new Error('The new address is the same as the old one');
  return { oldNet, newNet, body };
}

// What has to change in one VDOM. Reads only.
async function plan(fw, vdom, { oldNet, newNet, body }) {
  const [addresses, groups, policies] = await Promise.all([
    table(fw, vdom, 'firewall/address', 'name|type|subnet|start-ip|end-ip|allow-routing'),
    table(fw, vdom, 'firewall/addrgrp'),
    table(fw, vdom, 'firewall/policy', 'policyid|name|status|action|srcintf|dstintf|srcaddr|dstaddr|srcaddr-negate|dstaddr-negate'),
  ]);
  const olds = addresses.filter((a) => sameNet(netOf(a), oldNet));
  if (!olds.length) throw new Error('No address object has exactly the old IP here (any more)');
  const old = new Set(olds.map((a) => a.name));
  const { name } = body;

  const same = addresses.find((a) => a.name === name);
  if (same && !sameNet(netOf(same), newNet)) throw new Error(`An address named "${name}" already exists with another value: choose another name`);
  if (groups.some((g) => g.name === name)) throw new Error(`An address group is already named "${name}": choose another name`);
  // A group used for routing only takes members that allow it.
  const create = same ? null : { ...body, ...(olds.some((a) => enabled(a['allow-routing'])) && { 'allow-routing': 'enable' }) };

  const uses = (v) => namesIn(v).some((n) => old.has(n));
  const place = (type, key, entry, fields, extra) => {
    const using = fields.filter((f) => uses(entry[f]));
    if (!using.length) return [];
    const missing = using.filter((f) => !namesIn(entry[f]).includes(name));
    return [{
      id: `${type}/${key}`, type, key, fields: using, already: !missing.length, ...extra,
      body: Object.fromEntries(missing.map((f) => [f, [...namesIn(entry[f]), name].map((n) => ({ name: n }))])),
    }];
  };
  // Whoever uses a group, directly or through other groups, gets the new address too.
  const policiesOf = (group) => {
    const all = new Set([group]);
    for (const n of all) for (const g of groups) if (namesIn(g.member).includes(n)) all.add(g.name);
    return policies.filter((p) => [...namesIn(p.srcaddr), ...namesIn(p.dstaddr)].some((n) => all.has(n))).map((p) => p.policyid);
  };
  const places = [
    ...groups.flatMap((g) => place('addrgrp', g.name, g, ['member'], { name: g.name, policies: policiesOf(g.name) })),
    ...policies.flatMap((p) => place('policy', p.policyid, p, ['srcaddr', 'dstaddr'], {
      name: p.name || '', action: p.action, disabled: p.status === 'disable',
      srcintf: namesIn(p.srcintf), dstintf: namesIn(p.dstintf),
      negated: ['srcaddr', 'dstaddr'].filter((f) => enabled(p[`${f}-negate`]) && uses(p[f])),
    })),
  ];

  const others = groups.filter((g) => uses(g['exclude-member'])).map((g) => ({ what: 'Address group, excluded members', key: g.name }));
  const unread = [];
  await Promise.all(OTHERS.map(async ([path, what, fields]) => {
    try {
      for (const e of await table(fw, vdom, path)) {
        if (fields.some((f) => uses(e[f]))) others.push({ what, key: String(e.policyid ?? e['seq-num'] ?? e.name ?? '') });
      }
    } catch (err) {
      if (err.status !== 404) unread.push(what); // 404: this FortiOS version does not have it
    }
  }));
  return { oldObjects: [...old], create, places, others, unread };
}

const publicPlace = ({ body, ...p }) => p;

// Sends one change. A firewall that applies it without answering is read back (push.js).
async function write(fw, vdom, type, key, method, path, body) {
  let r;
  try {
    r = await push.cmdb(fw, method, path, vdom, { body });
  } catch (err) {
    return void await push.confirmWrite(fw, type, vdom, key, body, err);
  }
  if (r.status !== 200 || r.json.status === 'error') throw push.cmdbError(r);
}

async function apply(fw, vdom, input, wanted, by) {
  const p = await plan(fw, vdom, input);
  const at = new Date().toISOString();
  const { name } = input.body;
  const log = (entry) => push.log({ at, firewallId: fw.id, firewall: fw.name, host: fw.host, vdom, by, ...entry });
  if (p.create) {
    try {
      await write(fw, vdom, 'address', name, 'POST', push.TYPES.address.path, p.create);
      log({ type: 'address', name, body: p.create, action: 'create', ok: true });
    } catch (err) {
      log({ type: 'address', name, body: p.create, action: 'create', ok: false, error: err.message });
      throw new Error(`The address "${name}" was not created, so nothing else was changed: ${err.message}`);
    }
  }
  const results = [];
  for (const id of wanted) {
    const place = p.places.find((x) => x.id === id);
    if (!place) {
      results.push({ id, status: 'skipped', error: 'It no longer uses the old address' });
      continue;
    }
    if (place.already) {
      results.push({ ...publicPlace(place), status: 'already' });
      continue;
    }
    const entry = { type: place.type, name: place.name || null, key: place.key, body: place.body, action: 'append', added: [name] };
    try {
      await write(fw, vdom, place.type, place.key, 'PUT', `${push.TYPES[place.type].path}/${encodeURIComponent(place.key)}`, place.body);
      log({ ...entry, ok: true });
      results.push({ ...publicPlace(place), status: 'added' });
    } catch (err) {
      log({ ...entry, ok: false, error: err.message });
      results.push({ ...publicPlace(place), status: 'failed', error: err.message });
    }
  }
  return { created: !!p.create, results };
}

// targets: [{ fw, vdom, places }], `places` being the ids of a plan to change (not for dryRun).
async function run(targets, b, by) {
  const input = parseInput(b);
  const dryRun = !!b.dryRun;
  if (!dryRun) {
    targets = targets.filter((t) => t.places.length);
    if (!targets.length) throw new Error('Select at least one group or policy');
  }
  const byFw = new Map();
  for (const t of targets) byFw.set(t.fw.id, [...(byFw.get(t.fw.id) || []), t]);
  if (!dryRun) {
    const busy = targets.find((t) => running.has(t.fw.id));
    if (busy) throw new Error(`${busy.fw.name} is already being changed: wait for that to finish`);
    for (const id of byFw.keys()) running.add(id);
  }
  // Firewalls at the same time, the VDOMs of one after each other.
  const lists = await Promise.all([...byFw].map(async ([id, list]) => {
    const out = [];
    try {
      for (const { fw, vdom, places } of list) {
        const base = { firewallId: fw.id, firewall: fw.name, host: fw.host, vdom };
        try {
          if (dryRun) {
            const p = await plan(fw, vdom, input);
            out.push({ ...base, ok: true, ...p, places: p.places.map(publicPlace) });
          } else {
            const r = await push.locked(fw, vdom, () => apply(fw, vdom, input, places, by));
            out.push({ ...base, ok: r.results.every((x) => x.status === 'added' || x.status === 'already'), ...r });
          }
        } catch (err) {
          out.push({ ...base, ok: false, error: err.message });
        }
      }
    } finally {
      if (!dryRun) running.delete(id);
    }
    return out;
  }));
  return { dryRun, name: input.body.name, results: lists.flat() };
}

module.exports = { run };
