// What a policy says, with the objects behind its names: the addresses and ports they have, and
// which of them has the connection asked about. Read live, for the traffic check.
const { getPolicyUsage } = require('./fortigate');
const { cmdb } = require('./push');
const { parseNet } = require('./ipplaces');

const PROFILES = [
  ['profile-group', 'Profile group'], ['av-profile', 'Antivirus'], ['webfilter-profile', 'Web filter'], ['dnsfilter-profile', 'DNS filter'],
  ['ips-sensor', 'IPS'], ['application-list', 'Application control'], ['file-filter-profile', 'File filter'], ['emailfilter-profile', 'Email filter'],
  ['dlp-profile', 'DLP'], ['dlp-sensor', 'DLP'], ['waf-profile', 'WAF'], ['voip-profile', 'VoIP'], ['ssl-ssh-profile', 'SSL inspection'],
];
const names = (v) => (Array.isArray(v) ? v.map((x) => x?.name ?? x?.id).filter((x) => x != null).map(String) : v ? [String(v)] : []);
const on = (v) => v === 'enable';
const words = (v) => String(v ?? '').split(/\s+/).filter(Boolean);

// Reads each table once, when first needed. One that can't be read leaves its objects without values.
function reader(fw, vdom) {
  const tables = new Map();
  return (path) => {
    if (!tables.has(path)) {
      tables.set(path, cmdb(fw, 'GET', path, vdom).then(
        (r) => new Map((r.status === 200 && Array.isArray(r.json.results) ? r.json.results : []).map((e) => [String(e.name), e])),
        () => new Map()));
    }
    return tables.get(path);
  };
}

// An address object -> { value, nets }. No nets when only the firewall knows what is in it.
function addressValue(e) {
  const type = e.type || (e.ip6 ? 'ipprefix' : 'ipmask');
  const net = (text) => { try { return [parseNet(text)]; } catch { return []; } };
  if (type === 'iprange') return { value: e['start-ip'] === e['end-ip'] ? e['start-ip'] : `${e['start-ip']} - ${e['end-ip']}`, nets: net(`${e['start-ip']}-${e['end-ip']}`) };
  if (type === 'ipmask' || type === 'ipprefix' || type === 'interface-subnet') {
    const text = String(e.ip6 || e.subnet || '');
    const nets = net(text);
    if (!nets.length) return { value: text, nets };
    const [ip] = text.split(/[ /]/);
    const size = nets[0].hi - nets[0].lo + 1n;
    const prefix = (nets[0].v === 4 ? 32 : 128) - (size.toString(2).length - 1);
    return { value: size === 1n ? ip : `${ip}/${prefix}`, nets };
  }
  if (type === 'fqdn') return { value: e.fqdn || '', nets: [] };
  if (type === 'geography') return { value: `Country ${e.country || ''}`.trim(), nets: [] };
  if (type === 'wildcard') return { value: String(e.wildcard || ''), nets: [] };
  return { value: type === 'dynamic' ? 'Dynamic' : type, nets: [] };
}

// The members of a group, through nested ones: { leaf, via }.
function* leaves(name, groups, via = [], seen = new Set()) {
  const g = groups.get(name);
  if (!g) { yield { leaf: name, via }; return; }
  if (seen.has(name)) return;
  seen.add(name);
  for (const m of names(g.member)) yield* leaves(m, groups, [...via, name], seen);
}

// `has` answers whether one plain object has what is looked for (undefined: it can't be told).
function entries(list, objects, groups, valueOf, has) {
  return list.map((name) => {
    if (!groups.has(name)) {
      const e = objects.get(name);
      return { name, value: e ? valueOf(e) : null, match: !!e && has(e) };
    }
    const all = [...leaves(name, groups)];
    // What a group leaves out can take the address away again.
    const hit = on(groups.get(name).exclude) ? null : all.find((x) => objects.has(x.leaf) && has(objects.get(x.leaf)));
    return {
      name, group: true, value: `${all.length} ${all.length === 1 ? 'member' : 'members'}`, match: !!hit,
      ...(hit && { through: [...hit.via.slice(1), hit.leaf].join(' > '), throughValue: valueOf(objects.get(hit.leaf)) }),
    };
  }).sort((a, b) => b.match - a.match);
}

async function addresses(table, list, ip) {
  if (!list.length) return [];
  const six = ip.v === 6 ? '6' : '';
  const [objects, groups, vips] = await Promise.all([table(`firewall/address${six}`), table(`firewall/addrgrp${six}`), table(`firewall/vip${six}`)]);
  const inNets = (nets) => nets.some((n) => n.v === ip.v && ip.n >= n.lo && ip.n <= n.hi);
  const known = new Map(objects);
  for (const [name, v] of vips) if (!known.has(name)) known.set(name, { ...v, isVip: true });
  const mapped = (v) => (Array.isArray(v.mappedip) ? v.mappedip.map((x) => x.range).join(', ') : v.mappedip || '');
  return entries(list, known, groups,
    (e) => (e.isVip ? `${e.extip} → ${mapped(e)}` : addressValue(e).value),
    (e) => {
      if (!e.isVip) return inNets(addressValue(e).nets);
      try { return inNets([parseNet(String(e.extip).replace(/\s/g, ''))]); } catch { return false; }
    });
}

function serviceValue(e) {
  const ports = ['tcp', 'udp', 'sctp'].flatMap((p) => {
    const list = words(e[`${p}-portrange`]).map((r) => r.split(':')[0]);
    return list.length ? [`${p.toUpperCase()} ${list.join(', ')}`] : [];
  });
  if (ports.length) return ports.join(' · ');
  if (/^ICMP/.test(e.protocol)) return `${e.protocol}${Number.isInteger(e.icmptype) ? ` type ${e.icmptype}` : ''}`;
  if (e.protocol === 'IP') return Number(e['protocol-number']) ? `IP protocol ${e['protocol-number']}` : 'Any';
  return e.protocol || '';
}
function serviceHas(e, t) {
  if (e.protocol === 'IP') return !Number(e['protocol-number']) || Number(e['protocol-number']) === { tcp: 6, udp: 17, icmp: t.v === 6 ? 58 : 1 }[t.protocol];
  if (t.protocol === 'icmp') return e.protocol === (t.v === 6 ? 'ICMP6' : 'ICMP') && (!Number.isInteger(e.icmptype) || e.icmptype === (t.v === 6 ? 128 : 8));
  return words(e[`${t.protocol}-portrange`]).some((r) => {
    const [lo, hi = lo] = r.split(':')[0].split('-').map(Number);
    return t.port >= lo && t.port <= hi;
  });
}

// `p`: the policy as the API gives it. `t`: the traffic (see traffic.js).
async function describe(p, t, table) {
  const six = t.v === 6 ? '6' : '';
  const isdb = (key) => (on(p[key]) ? ['name', 'group', 'custom', 'custom-group'].flatMap((k) => names(p[`${key}-${k}`])) : null);
  const plain = (list) => list.map((name) => ({ name, value: 'Internet service', match: false }));
  const toIsdb = isdb('internet-service'), fromIsdb = isdb('internet-service-src');
  const source = fromIsdb ? plain(fromIsdb) : await addresses(table, names(p[`srcaddr${six}`]), t.source);
  const destination = toIsdb ? plain(toIsdb) : await addresses(table, names(p[`dstaddr${six}`]), t.destination);
  const service = toIsdb ? [] : entries(names(p.service), await table('firewall.service/custom'), await table('firewall.service/group'), serviceValue, (e) => serviceHas(e, t));
  const negated = { source: on(p['srcaddr-negate']), destination: on(p['dstaddr-negate']), service: on(p['service-negate']) };
  // In a negated field an object that has the address is not why the policy matches.
  for (const [field, list] of Object.entries({ source, destination, service })) if (negated[field]) for (const x of list) x.match = false;
  return {
    id: Number(p.policyid), name: p.name || '', action: p.action || 'deny', status: p.status || 'enable', uuid: p.uuid || null,
    srcintf: names(p.srcintf), dstintf: names(p.dstintf), source, destination, service, negated,
    users: [...names(p.groups), ...names(p.users), ...names(p['fsso-groups'])],
    schedule: p.schedule || '', nat: on(p.nat), pools: on(p.ippool) ? names(p.poolname) : [], inspection: p['inspection-mode'] || '',
    log: p.logtraffic || '', logStart: on(p['logtraffic-start']), comments: p.comments || '',
    profiles: on(p['utm-status']) ? PROFILES.flatMap(([key, label]) => (p[key] ? [{ label, name: String(p[key]) }] : [])) : [],
  };
}

// Policy id -> its counters, since the firewall started or they were cleared.
async function usageOf(fw, vdom) {
  const at = (v) => (Number(v) > 1e9 ? new Date(Number(v) * 1000) : null);
  const n = (v) => (v == null || !Number.isFinite(Number(v)) ? null : Number(v));
  return new Map((await getPolicyUsage(fw, vdom)).map((p) => [Number(p.policyid), {
    lastUsed: at(p.last_used), firstUsed: at(p.first_used), hits: n(p.hit_count), bytes: n(p.bytes), sessions: n(p.active_sessions),
  }]));
}

module.exports = { reader, describe, usageOf };
