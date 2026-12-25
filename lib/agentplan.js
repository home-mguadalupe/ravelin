// What a change asked for by an AI agent would really do, worked out from what the firewall has
// now, and the safety rules it must meet. Read-only.
//
// The rules look at what names stand for, not at the names: a policy to "Servers" is judged by
// the addresses in that group today. What cannot be read or does not exist is refused.
const crypto = require('node:crypto');
const push = require('./push');
const { fail } = require('./agents');

const MAX_TARGETS = 10;
const MAX_OBJECTS = 20;
const MAX_ADDRESSES = 2 ** 24;       // in one entry: a /8
const MAX_ADDRESSES_ALL = 2 ** 26;   // in all the entries of a group or policy
const MAX_PORTS = 10000;             // more than this in a service counts as "every port"
// Never open to every address: FTP, SSH, Telnet, RPC, NetBIOS, SMB, RDP and VNC.
const ADMIN_PORTS = [21, 22, 23, 135, 139, 445, 3389, 5900];
const MODES = ['create', 'update', 'append'];

// ---------- input ----------
// `must` have to be there even where the Push form has a default, so nothing is changed or left
// off without being said. An unknown field is an error, never ignored.
const FIELDS = {
  address: { must: ['name', 'type'], may: ['subnet', 'start-ip', 'end-ip', 'fqdn', 'associated-interface', 'comment'] },
  addrgrp: { must: ['name', 'member'], may: ['comment'], lists: ['member'] },
  service: { must: ['name', 'protocol'], may: ['tcp-portrange', 'udp-portrange', 'sctp-portrange', 'icmptype', 'protocol-number', 'category', 'comment'] },
  servicegrp: { must: ['name', 'member'], may: ['comment'], lists: ['member'] },
  schedule: { must: ['name', 'day', 'start', 'end'], may: [], lists: ['day'] },
  schedonce: { must: ['name', 'start', 'end'], may: [] },
  policy: {
    must: ['srcintf', 'dstintf', 'srcaddr', 'dstaddr', 'service', 'action', 'schedule', 'logtraffic', 'status'],
    may: ['name', 'nat', 'comments', 'before'],
    lists: ['srcintf', 'dstintf', 'srcaddr', 'dstaddr', 'service'], flags: ['status', 'nat'],
  },
};

// Longest text of a field, as FortiOS has it; ports leave room for a long list.
const maxText = (k) => (k === 'comments' ? 1023 : /portrange$/.test(k) ? 8000 : 255);
// Line breaks, invisible characters and marks that turn the text around: they hide what is asked.
const HIDDEN = /[\p{Cc}\p{Cf}]/u;

// `present`: the entry has to be on the firewall already, so its name may be an odd one.
function checkData(type, data, what, present) {
  const f = FIELDS[type];
  if (!data || typeof data !== 'object' || Array.isArray(data)) throw fail(400, 'invalid', `${what} must be an object`);
  for (const [k, v] of Object.entries(data)) {
    if (![...f.must, ...f.may].includes(k)) throw fail(400, 'invalid', `${what}: "${k.slice(0, 50)}" is not a field of ${type}. Its fields: ${[...f.must, ...f.may].join(', ')}`);
    const ok = f.lists?.includes(k) ? Array.isArray(v) && v.length <= 200 && v.every((x) => typeof x === 'string')
      : f.flags?.includes(k) ? typeof v === 'boolean' : typeof v === 'string' || Number.isInteger(v);
    if (!ok) throw fail(400, 'invalid', `${what}: "${k}" must be ${f.lists?.includes(k) ? 'a list of texts' : f.flags?.includes(k) ? 'true or false' : 'a text'}`);
    if ([v].flat().some((x) => String(x).length > maxText(k))) throw fail(400, 'invalid', `${what}: "${k}" is longer than ${maxText(k)} characters`);
    // Names of things the firewall has are looked up there, and refused when it has no such name.
    const lookedUp = f.lists?.includes(k) || (type === 'policy' && k === 'schedule') || (present && k === 'name');
    if (!lookedUp && HIDDEN.test(v)) throw fail(400, 'invalid', `${what}: "${k}" has line breaks or invisible characters`);
  }
  const missing = [...f.must, ...(type === 'policy' && data.action === 'accept' ? ['nat'] : [])].filter((k) => data[k] === undefined || data[k] === '');
  if (missing.length) throw fail(400, 'invalid', `${what}: ${missing.join(', ')} missing`);
  let body;
  try {
    ({ body } = push.buildPayload(type, data));
  } catch (err) {
    throw fail(400, 'invalid', `${what}: ${err.message}`);
  }
  // 0.255.255.255 has as many bits as a /24, and would be shown as one.
  if (body.subnet && !/^1*0*$/.test(body.subnet.split(' ')[1].split('.').map((o) => Number(o).toString(2).padStart(8, '0')).join(''))) {
    throw fail(400, 'invalid', `${what}: the subnet mask has holes: use one like 255.255.255.0 or /24`);
  }
}

// Checks what an agent sent: { type, mode, data, objects, targets }.
function parse(agent, types, b) {
  if (!types.includes(b.type)) {
    throw fail(403, 'not_allowed', types.length ? `This token can only ask for: ${types.join(', ')}` : 'This token can only read');
  }
  const mode = b.mode;
  if (!MODES.includes(mode)) throw fail(400, 'invalid', `mode must be ${MODES.join(', ')}`);
  if (mode === 'append' && !push.TYPES[b.type].list) throw fail(400, 'invalid', 'append only works with groups');
  checkData(b.type, b.data, 'data', mode !== 'create');
  // Without a name only a new policy makes sense: a present one is found by it.
  if (mode !== 'create' && !String(b.data.name ?? '').trim()) throw fail(400, 'invalid', `data: name missing. mode ${mode} finds the entry by its name; a policy without one cannot be changed here`);
  if (b.data.before !== undefined && mode !== 'create') throw fail(400, 'invalid', 'data: "before" only works with mode create');
  const objects = b.objects || [];
  if (objects.length > MAX_OBJECTS) throw fail(400, 'invalid', `At most ${MAX_OBJECTS} objects`);
  objects.forEach((o, i) => {
    if (!types.includes(o?.type) || o.type === 'policy') throw fail(400, 'invalid', `objects[${i}]: type must be address, addrgrp, service, servicegrp, schedule or schedonce`);
    checkData(o.type, o.data, `objects[${i}].data`);
  });
  const seen = new Set();
  for (const o of [b, ...objects]) {
    const key = `${o.type}|${String(o.data.name ?? '').trim()}`;
    if (seen.has(key)) throw fail(400, 'invalid', `"${o.data.name}" is defined twice`);
    seen.add(key);
  }
  const targets = [...new Map(b.targets.map((t) => {
    let vdom;
    // The same answer for one that does not exist and one this token may not see.
    if (!agent.firewalls.includes(t.firewall)) throw fail(404, 'not_found', `Firewall "${t.firewall}" not found: use an id from list_firewalls`);
    try { vdom = push.vdomName(t.vdom); } catch (err) { throw fail(400, 'invalid', err.message); }
    // To push.js this is the global scope, whose answers cover several VDOMs.
    if (vdom === 'global') throw fail(400, 'invalid', '"global" is not a VDOM');
    return [`${t.firewall}|${vdom}`, { firewall: t.firewall, vdom }];
  })).values()];
  if (!targets.length || targets.length > MAX_TARGETS) throw fail(400, 'invalid', `1-${MAX_TARGETS} targets`);
  return { type: b.type, mode, data: b.data, objects: objects.map(({ type, data }) => ({ type, data })), targets };
}

// ---------- what a firewall has now ----------
async function rows(fw, vdom, p, fields) {
  const r = await push.cmdb(fw, 'GET', p, vdom, { query: fields ? `&format=${fields}` : '' });
  if (r.status !== 200) throw push.cmdbError(r);
  return r.json.results || [];
}

const listOf = (v) => (Array.isArray(v) ? v.map((x) => x?.name).filter(Boolean) : []);
const RESOLVED = ['address', 'addrgrp', 'service', 'servicegrp'];
const POLICY = ['policyid', 'name', 'status', 'action', 'srcintf', 'dstintf', 'srcaddr', 'dstaddr', 'service', 'schedule',
  'srcaddr-negate', 'dstaddr-negate', 'service-negate', 'srcaddr6', 'dstaddr6', 'srcaddr6-negate', 'dstaddr6-negate',
  'internet-service', 'internet-service-negate', 'internet-service-src', 'internet-service-src-negate'].join('|');

// An entry of the firewall as the rules below look at it.
function readEntry(type, e) {
  const out = push.TYPES[type].read(e);
  if (type === 'address') Object.assign(out, { wildcard: e.wildcard, 'wildcard-fqdn': e['wildcard-fqdn'] });
  if (type === 'addrgrp' && e.exclude === 'enable') out.excluded = listOf(e['exclude-member']);
  return out;
}

// Everything is read once and whole: later questions are answered from here.
async function library(fw, vdom) {
  const optional = (p, fields, scope = vdom) => rows(fw, scope, p, fields).catch(() => []);
  const [interfaces, zones, sdwan, policies, vips, vipGroups, feeds, globalFeeds, recurring, onetime, schedgrps, ...lists] = await Promise.all([
    rows(fw, vdom, 'system/interface', 'name|role'),
    optional('system/zone', 'name|interface'),
    optional('system/sdwan', 'zone|members'),
    // Older versions do not have all these fields: should one refuse them, everything is read.
    rows(fw, vdom, 'firewall/policy', POLICY).catch(() => rows(fw, vdom, 'firewall/policy')),
    optional('firewall/vip', 'name'),
    optional('firewall/vipgrp', 'name'),
    optional(push.TYPES.feed.path, 'name|type'),
    optional(push.TYPES.feed.path, 'name|type', 'global'),
    optional('firewall.schedule/recurring', 'name'),
    optional('firewall.schedule/onetime', 'name'),
    optional('firewall.schedule/group', 'name|member'),
    ...RESOLVED.map((t) => rows(fw, vdom, push.TYPES[t].path)),
  ]);
  const wan = new Set(interfaces.filter((i) => i.role === 'wan').map((i) => i.name));
  for (const z of zones) if ((z.interface || []).some((i) => wan.has(i['interface-name'] || i.name))) wan.add(z.name);
  const sd = [sdwan].flat()[0] || {};
  for (const m of sd.members || []) if (wan.has(m.interface) && m.zone) wan.add(m.zone);
  const schedules = [recurring, onetime, schedgrps].map(listOf);
  const lib = {
    wan, policies, raw: {}, schedgrp: new Map(schedgrps.map((g) => [g.name, { name: g.name, member: listOf(g.member) }])),
    interfaces: [...listOf(zones), ...listOf(sd.zone), ...listOf(interfaces)],
    // Names that exist, but not how much they cover.
    others: { address: [vips, vipGroups, [...feeds, ...globalFeeds].filter((e) => e.type === 'address')].flatMap(listOf), service: [], schedule: schedules.flat() },
  };
  RESOLVED.forEach((t, i) => {
    lib.raw[t] = new Map(lists[i].map((e) => [e.name, e]));
    lib[t] = new Map(lists[i].map((e) => [e.name, readEntry(t, e)]));
  });
  // Only a service can change what a policy between IPv6 addresses does. "all" is known without asking.
  if (policies.some((p) => [...listOf(p.srcaddr6), ...listOf(p.dstaddr6)].some((x) => x !== 'all'))) {
    const [single, group] = await Promise.all([rows(fw, vdom, 'firewall/address6', 'name|type|ip6|start-ip|end-ip'), rows(fw, vdom, 'firewall/addrgrp6', 'name|member')]);
    lib.address6 = new Map(single.map((e) => [e.name, e]));
    lib.addrgrp6 = new Map(group.map((e) => [e.name, { name: e.name, member: listOf(e.member) }]));
  }
  return lib;
}

// The library as it would be with one more entry.
const withEntry = (lib, type, body) => (RESOLVED.includes(type) ? { ...lib, [type]: new Map(lib[type]).set(body.name, readEntry(type, body)) }
  : /^sched/.test(type) ? { ...lib, others: { ...lib.others, schedule: [...lib.others.schedule, body.name] } } : lib);

const FAMILY = (type) => (/^addr/.test(type) ? ['address', 'addrgrp'] : /^service/.test(type) ? ['service', 'servicegrp'] : ['schedule']);
const allNames = (lib, kind) => [...FAMILY(kind).flatMap((t) => [...lib[t]?.keys() || []]), ...lib.others[kind]];
// A name with other capitals is another name.
function notFound(name, list) {
  const near = list.find((x) => x.toLowerCase() === name.toLowerCase());
  return `"${name}" does not exist on this firewall, or Ravelin cannot read it${near ? `: there is "${near}", and capitals matter` : ''}`;
}

// ---------- what names stand for ----------
// The single entries behind some names, through nested groups. `opaque`: it exists, but how
// much it covers is not known (virtual IPs, threat feeds, FQDNs, countries…).
const LEAF = { address: addressLeaf, service: serviceLeaf, address6: address6Leaf };
const GROUP = { address: 'addrgrp', service: 'servicegrp', address6: 'addrgrp6' };
function leaves(lib, kind, names, seen = new Set()) {
  return names.flatMap((name) => {
    if (seen.has(name)) return [];
    seen.add(name);
    const single = lib[kind]?.get(name), group = lib[GROUP[kind]]?.get(name);
    if (single) return [LEAF[kind](single)];
    // What a group leaves out is said, but judged as if it were in.
    if (group) return [...leaves(lib, kind, group.member, seen), ...(group.excluded?.length ? [{ name: `except ${group.excluded.join(', ')}`, text: `left out of ${name}` }] : [])];
    if (kind === 'address6') return [{ name, text: 'IPv6 address', opaque: name !== 'all', wide: name === 'all' }];
    return [lib.others[kind].includes(name) ? { name, text: 'virtual IP or threat feed', opaque: true } : { name, text: 'not found', missing: true }];
  });
}

const ipNumber = (s) => String(s).split('.').reduce((n, o) => n * 256 + Number(o), 0);

function addressLeaf(e) {
  const of = (text, size) => ({ name: e.name, text, size, wide: size > MAX_ADDRESSES });
  if (e.type === 'ipmask') return of(e.subnet, 2 ** (32 - Number(e.subnet.split('/')[1] ?? 32)));
  if (e.type === 'iprange') return of(`${e['start-ip']}-${e['end-ip']}`, Math.abs(ipNumber(e['end-ip']) - ipNumber(e['start-ip'])) + 1);
  if (e.type === 'wildcard' && e.wildcard) {
    const free = String(e.wildcard).split(/\s+/)[1]?.split('.').reduce((n, o) => n + 8 - Number(o).toString(2).replaceAll('0', '').length, 0);
    return of(`wildcard ${e.wildcard}`, 2 ** (free ?? 0));
  }
  // "*.com", "*.*.com" and the like stand for almost anything.
  if (/fqdn$/.test(e.type)) {
    const fqdn = e.fqdn || e['wildcard-fqdn'] || '';
    return { name: e.name, text: fqdn || e.type, opaque: true, wide: fqdn.startsWith('*') && fqdn.split('.').filter((x) => !/^\**$/.test(x)).length < 2 };
  }
  return { name: e.name, text: e.type, opaque: true };
}

// The IPv6 internet is 2000::/3: anything larger than a /16 counts as all of it.
function address6Leaf(e) {
  if (e.type === 'iprange') return { name: e.name, text: `${e['start-ip']}-${e['end-ip']}`, wide: String(e['start-ip']).split(':')[0] !== String(e['end-ip']).split(':')[0] };
  if (e.ip6 && (e.type ?? 'ipprefix') === 'ipprefix') return { name: e.name, text: e.ip6, wide: Number(e.ip6.split('/')[1] ?? 128) < 16 };
  return { name: e.name, text: e.type, opaque: true };
}

// By protocol number, TCP is every TCP port.
const BY_NUMBER = { 6: 'tcp', 17: 'udp', 132: 'sctp' };

function serviceLeaf(e) {
  const ports = ['tcp', 'udp', 'sctp'].flatMap((p) => String(e[`${p}-portrange`] || '').split(/\s+/).filter(Boolean).map((t) => {
    const [a, b = a] = t.split(':')[0].split('-').map(Number);
    return { p, lo: Math.min(a, b), hi: Math.max(a, b) };
  }));
  // TCP/UDP/UDP-Lite/SCTP in newer versions.
  if (/^TCP\/UDP/.test(e.protocol)) {
    return { name: e.name, ports, text: ports.map((x) => `${x.p}/${x.lo}${x.hi === x.lo ? '' : `-${x.hi}`}`).join(' ') || 'no ports', wide: ports.reduce((n, x) => n + x.hi - x.lo + 1, 0) > MAX_PORTS };
  }
  const p = e.protocol === 'IP' && BY_NUMBER[Number(e['protocol-number'])];
  if (p) return { name: e.name, text: `every ${p.toUpperCase()} port`, ports: [{ p, lo: 0, hi: 65535 }], wide: true };
  if (e.protocol === 'IP') return { name: e.name, text: Number(e['protocol-number']) ? `IP protocol ${e['protocol-number']}` : 'every service', wide: !Number(e['protocol-number']) };
  if (/^ICMP/.test(e.protocol)) return { name: e.name, text: e.protocol };
  return { name: e.name, text: e.protocol || 'unknown', opaque: true };
}

const anywhere = (list) => list.some((l) => l.wide) || list.reduce((n, l) => n + (l.size || 0), 0) > MAX_ADDRESSES_ALL;
const everyPort = (list) => list.some((l) => l.wide) || list.reduce((n, l) => n + (l.ports || []).reduce((m, x) => m + x.hi - x.lo + 1, 0), 0) > MAX_PORTS;
// All of them, however many: the approval is for what is written here.
const describe = (list) => list.map((l) => (l.text === l.name ? l.name : `${l.name} (${l.text})`));

const reaches = (svc, port) => svc.some((s) => s.ports?.some((x) => port >= x.lo && port <= x.hi));
const openPorts = (ports) => (ports.length ? [`It would open administration or file sharing ports (${ports.join(', ')}) to every address`] : []);

// ---------- rules ----------
// p: { action, srcintf, dstintf, srcaddr, dstaddr, service } with lists of names. `sides`: what
// the addresses and services stand for, where that is not just what is behind the names. `open`: the
// administration ports open to every address, which are not in `blocked`.
function judgePolicy(p, lib, sides) {
  const blocked = [], warnings = [];
  const { src, dst, svc } = sides || { src: leaves(lib, 'address', p.srcaddr), dst: leaves(lib, 'address', p.dstaddr), svc: leaves(lib, 'service', p.service) };
  for (const [kind, list] of [['address', src], ['address', dst], ['service', svc]]) for (const l of list) if (l.missing) blocked.push(notFound(l.name, allNames(lib, kind)));
  const open = [];
  const srcAny = anywhere(src), dstAny = anywhere(dst), all = everyPort(svc);
  if (p.action === 'accept') {
    if (srcAny && dstAny) blocked.push('It would allow traffic from everywhere to everywhere');
    if (all) blocked.push('It would allow every service: list the ones needed');
    // Fine between known addresses; with every address on one side, only the interfaces limit it.
    if ([...p.srcintf, ...p.dstintf].includes('any')) {
      if (srcAny || dstAny) blocked.push('It would allow any interface together with every address: name the interfaces, or the addresses');
      else warnings.push('It works on any interface, the internet side included: only the addresses limit it');
    }
    if (srcAny) {
      open.push(...ADMIN_PORTS.filter((n) => reaches(svc, n)));
      if (!open.length) warnings.push('Any address can be the source');
    }
    if (dstAny) warnings.push('Any address can be the destination');
    const wan = p.srcintf.filter((i) => lib.wan.has(i));
    if (wan.length) warnings.push(`It lets traffic in from the internet side (${wan.join(', ')})`);
  } else {
    if (srcAny && dstAny && all) blocked.push('It would block all traffic');
    else warnings.push('It blocks traffic: anything that uses it now stops working');
  }
  const opaque = [...src, ...dst, ...svc].filter((l) => l.opaque && !l.wide);
  if (opaque.length) warnings.push(`Not known how much these cover: ${describe(opaque).join(', ')}`);
  return { blocked, warnings, open, meaning: { source: describe(src), destination: describe(dst), service: describe(svc) } };
}

const asPolicy = (e) => ({ action: e.action === 'deny' ? 'deny' : 'accept', ...Object.fromEntries(['srcintf', 'dstintf', 'srcaddr', 'dstaddr', 'service'].map((k) => [k, listOf(e[k])])) });
// Settings of a policy that this API cannot set, and that change what its names mean.
const oddSettings = (p) => Object.entries(p || {}).filter(([k, v]) => (/-negate$|^internet-service6?(-src)?$/.test(k) && v === 'enable') || (/^(src|dst)addr6$/.test(k) && v?.length)).map(([k]) => k);

// What is wrong with a policy of the firewall, those settings included: { blocked, open }.
function judgePresent(e, lib) {
  const p = asPolicy(e);
  if (!oddSettings(e).length) return judgePolicy(p, lib);
  const on = (k) => e[k] === 'enable';
  // All but some addresses is as good as all of them.
  const side = (kind, k, internet) => (on(internet) ? [{ name: internet, opaque: true, wide: on(`${internet}-negate`) }]
    // Before IPv6 had its own setting, this one was for both.
    : on(e[`${k}-negate`] === undefined ? `${k.replace('6', '')}-negate` : `${k}-negate`) ? [{ name: k, wide: true }] : leaves(lib, kind, listOf(e[k])));
  const svc = on('internet-service') ? [{ name: 'internet-service', opaque: true }]
    : on('service-negate') ? [{ name: 'service', wide: true, ports: [{ lo: 0, hi: 65535 }] }] : leaves(lib, 'service', p.service);
  // IPv4 and IPv6 are apart: "all" in one does not go with an address of the other.
  const found = [judgePolicy(p, lib, { src: side('address', 'srcaddr', 'internet-service-src'), dst: side('address', 'dstaddr', 'internet-service'), svc })];
  if (listOf(e.srcaddr6).length || listOf(e.dstaddr6).length) {
    found.push(judgePolicy(p, lib, { src: side('address6', 'srcaddr6'), dst: side('address6', 'dstaddr6'), svc }));
  }
  return { blocked: [...new Set(found.flatMap((j) => j.blocked))], open: ADMIN_PORTS.filter((n) => found.some((j) => j.open.includes(n))) };
}

// Policies with a name in them, directly or through groups. What a group leaves out counts too.
// `negated` of each: the fields in which it stands for everything else.
function usedIn(lib, type, name) {
  const names = new Set([name]);
  const groups = /^addr/.test(type) ? lib.addrgrp : /^service/.test(type) ? lib.servicegrp : lib.schedgrp;
  for (let n = 0; n !== names.size;) {
    n = names.size;
    for (const g of groups.values()) if ([...g.member, ...g.excluded || []].some((m) => names.has(m))) names.add(g.name);
  }
  const fields = /^addr/.test(type) ? ['srcaddr', 'dstaddr'] : /^service/.test(type) ? ['service'] : [];
  const uses = (p, f) => listOf(p[f]).some((x) => names.has(x));
  return lib.policies.filter((p) => (fields.length ? fields.some((f) => uses(p, f)) : names.has(p.schedule)))
    .map((policy) => ({ policy, negated: fields.filter((f) => policy[`${f}-negate`] === 'enable' && uses(policy, f)) }));
}

// What an address, service or group would be, and what is wrong with it.
function judgeObject(lib, type, name) {
  const [kind] = FAMILY(type);
  const after = leaves(lib, kind, [name]);
  const blocked = after.filter((l) => l.missing).map((l) => notFound(l.name, allNames(lib, kind)));
  if (kind === 'address' && anywhere(after)) blocked.push('It covers too many addresses: at most a /8 per entry, and four times that in a group');
  if (kind === 'service' && everyPort(after)) blocked.push(`It covers too many ports: at most ${MAX_PORTS}`);
  return { after, blocked };
}

const shown = (v) => (Array.isArray(v) ? v.map((x) => String(x?.name ?? x)) : v == null ? '' : v);

// ---------- one firewall and VDOM ----------
const SAME_POLICY = ['srcintf', 'dstintf', 'srcaddr', 'dstaddr', 'service', 'action', 'schedule'];

async function planOne(op, fw, vdom) {
  const { type, mode } = op;
  const t = push.TYPES[type];
  const { body, before } = push.buildPayload(type, op.data);
  const lib = await library(fw, vdom);
  const blocked = [], warnings = [];

  const entry = async (kind, b) => {
    if (RESOLVED.includes(kind)) return { key: lib.raw[kind].has(b.name) ? b.name : null, now: lib.raw[kind].get(b.name) || null };
    const key = await push.findExisting(fw, kind, vdom, b);
    if (key == null) return { key: null, now: null };
    const [now] = await rows(fw, vdom, `${push.TYPES[kind].path}/${encodeURIComponent(key)}`);
    if (!now) throw new Error(`"${b.name}" could not be read`);
    return { key, now };
  };
  // Of two objects with one name, the rules could look at the wrong one.
  const nameTaken = (l, kind, name) => (allNames(l, FAMILY(kind)[0]).includes(name) ? [`"${name}" is already the name of another kind of object: use another name`] : []);

  // Objects that come along are only created; one that exists has to be the same. Members come
  // before groups, as they will be created.
  const objects = [], isGroup = (o) => /grp$/.test(o.type);
  let libNew = lib;
  const bodies = [...op.objects.filter((o) => !isGroup(o)), ...op.objects.filter(isGroup)].map((o) => ({ type: o.type, body: push.buildPayload(o.type, o.data).body }));
  for (const [i, { type: kind, body: b }] of bodies.entries()) {
    const { now } = await entry(kind, b);
    const { label } = push.TYPES[kind];
    if (now && push.differences(b, now).length) blocked.push(`${label} "${b.name}" already exists with other settings (${push.differences(b, now).join(', ')}): use another name`);
    objects.push({ type: kind, name: b.name, action: now ? 'exists' : 'create', settings: Object.entries(b).filter(([k]) => k !== 'name').map(([k, v]) => `${k}: ${[shown(v)].flat().join(', ')}`) });
    if (now) continue;
    blocked.push(...nameTaken(libNew, kind, b.name));
    libNew = withEntry(libNew, kind, b);
    if (!RESOLVED.includes(kind)) continue;
    const later = bodies.slice(i + 1).find((o) => o.type === kind && listOf(b.member).includes(o.body.name) && !lib[kind].has(o.body.name));
    if (later) blocked.push(`Objects are created in order: list "${later.body.name}" before "${b.name}"`);
    else blocked.push(...judgeObject(libNew, kind, b.name).blocked.map((why) => `${label} "${b.name}": ${why}`));
  }

  const { key, now } = await entry(type, body);
  if (!now && type !== 'policy') blocked.push(...nameTaken(libNew, type, body.name));
  // To FortiOS, a policy whose name has other capitals can be the same one.
  const near = type === 'policy' && body.name && !now && lib.policies.find((p) => p.name?.toLowerCase() === body.name.toLowerCase());
  if (near) blocked.push(`Policy ${near.policyid} is called "${near.name}": ${mode === 'create' ? 'use another name' : 'write the name exactly like that'}`);
  // A name keeps a policy from being created twice; without one, its settings have to.
  if (type === 'policy' && !body.name) {
    const same = lib.policies.find((p) => !oddSettings(p).length && !push.differences(Object.fromEntries(SAME_POLICY.map((k) => [k, body[k]])), p).length);
    if (same) blocked.push(`Policy ${same.policyid}${same.name ? ` (${same.name})` : ''} already does the same${same.status === 'disable' ? ', but is turned off' : ''}`);
    warnings.push('It has no name: it can only be told apart by its ID');
  }
  if (mode === 'create' && now) blocked.push(`${t.label} "${body.name}" already exists: use mode update to change it`);
  if (mode !== 'create' && !now && !near) blocked.push(`${t.label} "${body.name}" does not exist: use mode create`);

  // What the entry will be, and what that changes.
  let result = { ...now, ...body };
  if (mode === 'append' && now) {
    const more = body[t.list].filter((m) => !listOf(now[t.list]).includes(m.name));
    // Without new members nothing is sent, not even the comment.
    result = more.length ? { ...result, [t.list]: [...now[t.list] || [], ...more] } : now;
  }
  const fields = !now ? Object.keys(body) : push.differences(Object.fromEntries(Object.keys(body).map((k) => [k, result[k]])), now);
  const changes = fields.map((k) => ({ field: k, ...(now && { from: shown(now[k]) }), to: shown(result[k]) }));

  const libAfter = withEntry(libNew, type, result);
  let meaning = null, usedBy = [];

  if (type === 'policy') {
    // Settings this API does not know would make the rules below judge something else.
    const odd = oddSettings(now);
    if (odd.length) blocked.push(`The policy uses settings that cannot be judged here (${odd.join(', ')}): change it in the Push page or on the firewall`);
    const j = judgePolicy(asPolicy(body), libNew);
    blocked.push(...j.blocked, ...openPorts(j.open));
    warnings.push(...j.warnings);
    meaning = j.meaning;
    for (const i of [...body.srcintf, ...body.dstintf]) if (i.name !== 'any' && !lib.interfaces.includes(i.name)) blocked.push(`Interface ${notFound(i.name, ['any', ...lib.interfaces])}`);
    if (!libNew.others.schedule.includes(body.schedule)) blocked.push(`Schedule ${notFound(body.schedule, libNew.others.schedule)}`);
    if (body.action === 'accept' && body.logtraffic === 'disable') blocked.push('It would not be logged: use logtraffic all or utm');
    if (body.status === 'disable') warnings.push(now?.status !== 'disable' && now ? 'It turns this policy off' : 'It is created turned off: nothing changes until someone enables it');
    if (before != null) {
      const next = lib.policies.find((p) => p.policyid === before);
      if (!next) blocked.push(`Policy ${before} does not exist, so nothing can go before it`);
      else {
        meaning.position = [`before policy ${before}${next.name ? ` (${next.name})` : ''}`];
        warnings.push('It goes above other policies and wins over them');
      }
    }
  } else if (RESOLVED.includes(type)) {
    const { after, blocked: wrong } = judgeObject(libAfter, type, body.name);
    blocked.push(...wrong);
    if (now && (/^addr/.test(type) ? anywhere : everyPort)(leaves(lib, FAMILY(type)[0], [body.name]))) blocked.push(`"${body.name}" stands for everything on this firewall and must not be changed`);
    const old = now && push.TYPES[type].read(now);
    if (old?.locked) blocked.push(old.locked);
    meaning = { contents: describe(after) };
  }

  // Policies that change with the object. One that would break a rule it meets today is refused.
  if (now && type !== 'policy') {
    const users = usedIn(lib, type, body.name);
    usedBy = users.map(({ policy: p }) => ({ id: p.policyid, name: p.name || '', action: p.action, enabled: p.status !== 'disable' }));
    if (users.length) warnings.push(`${users.length} ${users.length === 1 ? 'policy uses' : 'policies use'} it and will change too`);
    // A new comment changes no policy.
    if (RESOLVED.includes(type) && fields.some((k) => k !== 'comment')) {
      for (const { policy: p, negated } of users) {
        const had = judgePresent(p, lib), will = judgePresent(p, libAfter);
        // Fewer open ports than today is not a new problem.
        const worse = [...will.blocked.filter((why) => !had.blocked.includes(why)), ...openPorts(will.open.filter((n) => !had.open.includes(n)))];
        if (negated.length) worse.push(`it applies to everything but this (${negated.map((f) => `${f}-negate`).join(', ')}), which cannot be judged here: change it in the Push page or on the firewall`);
        for (const why of worse) blocked.push(`Policy ${p.policyid}${p.name ? ` (${p.name})` : ''}: ${why}`);
      }
    }
  }
  return { action: now && !changes.length ? 'same' : mode, key, changes, meaning, objects, usedBy, warnings: [...new Set(warnings)], blocked: [...new Set(blocked)] };
}

// The whole change. `digest` stands for the change and everything found on the firewalls, so an
// approval is only good for exactly what was shown.
async function plan(op, getFirewall) {
  const check = async ({ firewall, vdom }) => {
    const fw = await getFirewall(firewall);
    const base = { firewall, name: fw?.name || firewall, vdom };
    try {
      if (!fw) throw new Error('Firewall not found');
      return { ...base, ...(await planOne(op, fw, vdom)) };
    } catch (err) {
      return { ...base, action: 'error', changes: [], meaning: null, objects: [], usedBy: [], warnings: [], blocked: [`Could not be checked: ${err.message}`] };
    }
  };
  // Firewalls at the same time, the VDOMs of one after another.
  const last = new Map();
  const targets = await Promise.all(op.targets.map((t) => {
    const done = (last.get(t.firewall) || Promise.resolve()).then(() => check(t));
    last.set(t.firewall, done);
    return done;
  }));
  const digest = crypto.createHash('sha256').update(JSON.stringify([op, targets])).digest('hex');
  return { targets, digest, allowed: targets.every((t) => !t.blocked.length), nothing: targets.every((t) => t.action === 'same') };
}

// After a change: the settings that the firewall does not have as asked, [] when all is well.
// `id` is what the firewall called the entry, the only way to find a policy without a name.
async function verify(op, fw, vdom, id) {
  const { body } = push.buildPayload(op.type, op.data);
  const key = body.name ? await push.findExisting(fw, op.type, vdom, body) : id;
  if (key == null) return [body.name ? 'it does not exist' : 'the firewall did not say its ID'];
  const [now] = await rows(fw, vdom, `${push.TYPES[op.type].path}/${encodeURIComponent(key)}`);
  if (op.mode !== 'append') return push.differences(body, now);
  const { list } = push.TYPES[op.type];
  return listOf(body[list]).every((n) => listOf(now[list]).includes(n)) ? [] : [list];
}

module.exports = { FIELDS, MODES, MAX_TARGETS, MAX_OBJECTS, parse, plan, verify };
