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

function checkData(type, data, what) {
  const f = FIELDS[type];
  if (!data || typeof data !== 'object' || Array.isArray(data)) throw fail(400, 'invalid', `${what} must be an object`);
  for (const [k, v] of Object.entries(data)) {
    if (![...f.must, ...f.may].includes(k)) throw fail(400, 'invalid', `${what}: "${k}" is not a field of ${type}. Its fields: ${[...f.must, ...f.may].join(', ')}`);
    const ok = f.lists?.includes(k) ? Array.isArray(v) && v.length <= 200 && v.every((x) => typeof x === 'string')
      : f.flags?.includes(k) ? typeof v === 'boolean' : typeof v === 'string' || Number.isInteger(v);
    if (!ok) throw fail(400, 'invalid', `${what}: "${k}" must be ${f.lists?.includes(k) ? 'a list of texts' : f.flags?.includes(k) ? 'true or false' : 'a text'}`);
  }
  const missing = [...f.must, ...(type === 'policy' && data.action === 'accept' ? ['nat'] : [])].filter((k) => data[k] === undefined || data[k] === '');
  if (missing.length) throw fail(400, 'invalid', `${what}: ${missing.join(', ')} missing`);
  try {
    return push.buildPayload(type, data);
  } catch (err) {
    throw fail(400, 'invalid', `${what}: ${err.message}`);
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
  checkData(b.type, b.data, 'data');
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
    const key = `${o.type}|${o.data.name}`;
    if (seen.has(key)) throw fail(400, 'invalid', `"${o.data.name}" is defined twice`);
    seen.add(key);
  }
  const targets = [...new Map(b.targets.map((t) => {
    const vdom = t.vdom || 'root';
    // The same answer for one that does not exist and one this token may not see.
    if (!agent.firewalls.includes(t.firewall)) throw fail(404, 'not_found', `Firewall "${t.firewall}" not found: use an id from list_firewalls`);
    try { push.vdomName(vdom); } catch (err) { throw fail(400, 'invalid', err.message); }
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

async function library(fw, vdom) {
  const [known, interfaces, zones, policies, ...lists] = await Promise.all([
    push.suggestions(fw, vdom),
    rows(fw, vdom, 'system/interface', 'name|role'),
    rows(fw, vdom, 'system/zone', 'name|interface').catch(() => []),
    rows(fw, vdom, 'firewall/policy', 'policyid|name|status|action|srcintf|dstintf|srcaddr|dstaddr|service|schedule'),
    ...RESOLVED.map((t) => push.existing(fw, t, vdom)),
  ]);
  const wan = new Set(interfaces.filter((i) => i.role === 'wan').map((i) => i.name));
  for (const z of zones) if ((z.interface || []).some((i) => wan.has(i['interface-name'] || i.name))) wan.add(z.name);
  return { known, wan, policies,
    ...Object.fromEntries(RESOLVED.map((t, i) => [t, new Map(lists[i].map((e) => [e.name, e]))])) };
}

// The library as it would be with some more entries ({ type, body }).
function withEntries(lib, entries) {
  const out = { ...lib };
  for (const t of RESOLVED) out[t] = new Map(lib[t]);
  for (const { type, body } of entries) if (RESOLVED.includes(type)) out[type].set(body.name, push.TYPES[type].read(body));
  return out;
}

// ---------- what names stand for ----------
// The single entries behind some names, through nested groups. `opaque`: it exists, but how
// much it covers is not known (virtual IPs, threat feeds, FQDNs, countries…).
function leaves(lib, kind, names, seen = new Set()) {
  const [single, group, known] = kind === 'address' ? [lib.address, lib.addrgrp, lib.known.addresses] : [lib.service, lib.servicegrp, lib.known.services];
  return names.flatMap((name) => {
    if (seen.has(name)) return [];
    seen.add(name);
    if (single.has(name)) return [(kind === 'address' ? addressLeaf : serviceLeaf)(single.get(name))];
    if (group.has(name)) return leaves(lib, kind, group.get(name).member, seen);
    return [known.includes(name) ? { name, text: kind === 'address' ? 'virtual IP or threat feed' : 'service', opaque: true } : { name, text: 'not found', missing: true }];
  });
}

const ipNumber = (s) => String(s).split('.').reduce((n, o) => n * 256 + Number(o), 0);

function addressLeaf(e) {
  const of = (text, size) => ({ name: e.name, text, size, wide: size > MAX_ADDRESSES });
  if (e.type === 'ipmask') return of(e.subnet, 2 ** (32 - Number(e.subnet.split('/')[1] ?? 32)));
  if (e.type === 'iprange') return of(`${e['start-ip']}-${e['end-ip']}`, Math.abs(ipNumber(e['end-ip']) - ipNumber(e['start-ip'])) + 1);
  // "*.com" and the like stand for almost anything.
  if (e.type === 'fqdn') return { name: e.name, text: e.fqdn, opaque: true, wide: /^\*(\.?[^.]*)?$/.test(e.fqdn) };
  return { name: e.name, text: e.type, opaque: true };
}

function serviceLeaf(e) {
  const ports = ['tcp', 'udp', 'sctp'].flatMap((p) => String(e[`${p}-portrange`] || '').split(/\s+/).filter(Boolean).map((t) => {
    const [a, b = a] = t.split(':')[0].split('-').map(Number);
    return { p, lo: Math.min(a, b), hi: Math.max(a, b) };
  }));
  if (e.protocol === 'TCP/UDP/SCTP') {
    return { name: e.name, ports, text: ports.map((x) => `${x.p}/${x.lo}${x.hi === x.lo ? '' : `-${x.hi}`}`).join(' ') || 'no ports', wide: ports.reduce((n, x) => n + x.hi - x.lo + 1, 0) > MAX_PORTS };
  }
  if (e.protocol === 'IP') return { name: e.name, text: Number(e['protocol-number']) ? `IP protocol ${e['protocol-number']}` : 'every service', wide: !Number(e['protocol-number']) };
  if (/^ICMP/.test(e.protocol)) return { name: e.name, text: e.protocol };
  return { name: e.name, text: e.protocol || 'unknown', opaque: true };
}

const anywhere = (list) => list.some((l) => l.wide) || list.reduce((n, l) => n + (l.size || 0), 0) > MAX_ADDRESSES_ALL;
const everyPort = (list) => list.some((l) => l.wide) || list.reduce((n, l) => n + (l.ports || []).reduce((m, x) => m + x.hi - x.lo + 1, 0), 0) > MAX_PORTS;
const describe = (list) => {
  const text = list.map((l) => (l.text === l.name ? l.name : `${l.name} (${l.text})`));
  return text.length > 30 ? [...text.slice(0, 30), `and ${text.length - 30} more`] : text;
};

// ---------- rules ----------
// p: { action, srcintf, dstintf, srcaddr, dstaddr, service } with lists of names.
function judgePolicy(p, lib) {
  const blocked = [], warnings = [];
  const src = leaves(lib, 'address', p.srcaddr), dst = leaves(lib, 'address', p.dstaddr), svc = leaves(lib, 'service', p.service);
  for (const l of [...src, ...dst, ...svc]) if (l.missing) blocked.push(`"${l.name}" does not exist on this firewall, or Ravelin cannot read it`);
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
      const open = ADMIN_PORTS.filter((n) => svc.some((s) => s.ports?.some((x) => n >= x.lo && n <= x.hi)));
      if (open.length) blocked.push(`It would open administration or file sharing ports (${open.join(', ')}) to every address`);
      else warnings.push('Any address can be the source');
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
  return { blocked, warnings, meaning: { source: describe(src), destination: describe(dst), service: describe(svc) } };
}

const asPolicy = (e) => ({ action: e.action === 'accept' ? 'accept' : 'deny', ...Object.fromEntries(['srcintf', 'dstintf', 'srcaddr', 'dstaddr', 'service'].map((k) => [k, listOf(e[k])])) });

// Policies with a name in them, directly or through groups.
function usedIn(lib, type, name) {
  const names = new Set([name]);
  const groups = /^addr/.test(type) ? lib.addrgrp : /^service/.test(type) ? lib.servicegrp : new Map();
  for (let n = 0; n !== names.size;) {
    n = names.size;
    for (const g of groups.values()) if (g.member.some((m) => names.has(m))) names.add(g.name);
  }
  const fields = /^addr/.test(type) ? ['srcaddr', 'dstaddr'] : /^service/.test(type) ? ['service'] : [];
  return lib.policies.filter((p) => (fields.length ? fields.some((f) => listOf(p[f]).some((x) => names.has(x))) : p.schedule === name));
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
    const key = await push.findExisting(fw, kind, vdom, b);
    if (key == null) return { key: null, now: null };
    const [now] = await rows(fw, vdom, `${push.TYPES[kind].path}/${encodeURIComponent(key)}`);
    if (!now) throw new Error(`"${b.name}" could not be read`);
    return { key, now };
  };

  // Objects that come along are only created; one that exists has to be the same.
  const objects = [], added = [];
  for (const o of op.objects) {
    const b = push.buildPayload(o.type, o.data).body;
    const { now } = await entry(o.type, b);
    if (now && push.differences(b, now).length) blocked.push(`${push.TYPES[o.type].label} "${b.name}" already exists with other settings (${push.differences(b, now).join(', ')}): use another name`);
    objects.push({ type: o.type, name: b.name, action: now ? 'exists' : 'create', settings: Object.entries(b).filter(([k]) => k !== 'name').map(([k, v]) => `${k}: ${[shown(v)].flat().join(', ')}`) });
    if (!now) added.push({ type: o.type, body: b });
  }

  const { key, now } = await entry(type, body);
  // A name keeps a policy from being created twice; without one, its settings have to.
  if (type === 'policy' && !body.name) {
    const same = lib.policies.find((p) => !push.differences(Object.fromEntries(SAME_POLICY.map((k) => [k, body[k]])), p).length);
    if (same) blocked.push(`Policy ${same.policyid}${same.name ? ` (${same.name})` : ''} already does the same${same.status === 'disable' ? ', but is turned off' : ''}`);
    warnings.push('It has no name: it can only be told apart by its ID');
  }
  if (mode === 'create' && now) blocked.push(`${t.label} "${body.name}" already exists: use mode update to change it`);
  if (mode !== 'create' && !now) blocked.push(`${t.label} "${body.name}" does not exist: use mode create`);

  // What the entry will be, and what that changes.
  let result = { ...now, ...body };
  if (mode === 'append' && now) result = { ...now, [t.list]: [...now[t.list] || [], ...body[t.list].filter((m) => !listOf(now[t.list]).includes(m.name))] };
  const fields = !now ? Object.keys(body) : push.differences(mode === 'append' ? { [t.list]: result[t.list] } : body, now);
  const changes = fields.map((k) => ({ field: k, ...(now && { from: shown(now[k]) }), to: shown(result[k]) }));

  const libNew = withEntries(lib, added);
  const libAfter = withEntries(libNew, [{ type, body: result }]);
  let meaning = null, usedBy = [];

  if (type === 'policy') {
    // Settings this API does not know would make the rules below judge something else.
    const odd = Object.entries(now || {}).filter(([k, v]) => (/-negate$|^internet-service6?(-src)?$/.test(k) && v === 'enable') || (/^(src|dst)addr6$/.test(k) && v?.length)).map(([k]) => k);
    if (odd.length) blocked.push(`The policy uses settings that cannot be judged here (${odd.join(', ')}): change it in the Push page or on the firewall`);
    const j = judgePolicy(asPolicy(body), libNew);
    blocked.push(...j.blocked);
    warnings.push(...j.warnings);
    meaning = j.meaning;
    for (const i of [...body.srcintf, ...body.dstintf]) if (i.name !== 'any' && !lib.known.interfaces.includes(i.name)) blocked.push(`Interface "${i.name}" does not exist in this VDOM`);
    if (![...lib.known.schedules, ...added.filter((o) => /^sched/.test(o.type)).map((o) => o.body.name)].includes(body.schedule)) blocked.push(`Schedule "${body.schedule}" does not exist`);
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
    const kind = /^addr/.test(type) ? 'address' : 'service';
    const wide = kind === 'address' ? anywhere : everyPort;
    const after = leaves(libAfter, kind, [body.name]);
    for (const l of after) if (l.missing) blocked.push(`"${l.name}" does not exist on this firewall, or Ravelin cannot read it`);
    if (wide(after)) blocked.push(kind === 'address' ? 'It covers too many addresses: at most a /8 per entry' : `It covers too many ports: at most ${MAX_PORTS}`);
    if (now && wide(leaves(lib, kind, [body.name]))) blocked.push(`"${body.name}" stands for everything on this firewall and must not be changed`);
    const old = now && push.TYPES[type].read(now);
    if (old?.locked) blocked.push(old.locked);
    meaning = { contents: describe(after) };
  }

  // Policies that change with the object. One that would break a rule it meets today is refused.
  if (now && type !== 'policy') {
    const users = usedIn(lib, type, body.name);
    usedBy = users.map((p) => ({ id: p.policyid, name: p.name || '', action: p.action, enabled: p.status !== 'disable' }));
    if (users.length) warnings.push(`${users.length} ${users.length === 1 ? 'policy uses' : 'policies use'} it and will change too`);
    if (RESOLVED.includes(type)) {
      for (const p of users) {
        const had = judgePolicy(asPolicy(p), lib).blocked;
        for (const why of judgePolicy(asPolicy(p), libAfter).blocked) if (!had.includes(why)) blocked.push(`Policy ${p.policyid}${p.name ? ` (${p.name})` : ''}: ${why}`);
      }
    }
  }
  return { action: now && !changes.length ? 'same' : mode, key, changes, meaning, objects, usedBy, warnings: [...new Set(warnings)], blocked: [...new Set(blocked)] };
}

// The whole change. `digest` stands for the change and everything found on the firewalls, so an
// approval is only good for exactly what was shown.
async function plan(op, getFirewall) {
  const targets = [];
  for (const { firewall, vdom } of op.targets) {
    const fw = await getFirewall(firewall);
    const base = { firewall, name: fw?.name || firewall, vdom };
    try {
      if (!fw) throw new Error('Firewall not found');
      targets.push({ ...base, ...(await planOne(op, fw, vdom)) });
    } catch (err) {
      targets.push({ ...base, action: 'error', changes: [], meaning: null, objects: [], usedBy: [], warnings: [], blocked: [`Could not be checked: ${err.message}`] });
    }
  }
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
