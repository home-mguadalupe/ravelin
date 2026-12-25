// What is typed in the IP lookup: lists of IPs, networks and ranges, and lists of ports.
const net = require('node:net');
const { parseNet } = require('./ipplaces');

const MAX_TERMS = 100;
// 255.255.255.0 is a netmask, 192.168.1.1 is not.
const isNetmask = (w) => net.isIPv4(w) && /^1+0*$/.test(w.split('.').map((o) => Number(o).toString(2).padStart(8, '0')).join(''));

// Splits "10.1.2.3, 10.2.0.0 255.255.0.0; 10.3.0.1 - 10.3.0.9" on commas, semicolons, spaces
// and lines. A netmask after an address belongs to it.
function words(text) {
  const out = [];
  for (const w of String(text ?? '').replace(/\s*([-/])\s*/g, '$1').split(/[\s,;]+/).filter(Boolean)) {
    const last = out.at(-1);
    if (isNetmask(w) && net.isIPv4(last ?? '')) out[out.length - 1] = `${last}/${w}`;
    else out.push(w);
  }
  return [...new Set(out)];
}

// BigInt -> address text, for PostgreSQL.
function ipText(v, n) {
  const [groups, bits] = v === 4 ? [4, 8n] : [8, 16n];
  const parts = [];
  for (let i = groups - 1; i >= 0; i--) parts.push(((n >> (BigInt(i) * bits)) & ((1n << bits) - 1n)).toString(v === 4 ? 10 : 16));
  return parts.join(v === 4 ? '.' : ':');
}

// [{ text, lo, hi }], lo and hi as text.
function parseIps(text) {
  return words(text).map((w) => {
    let a;
    try { a = parseNet(w); } catch { throw new Error(`Invalid IP or network "${w}": use e.g. 10.1.2.3, 10.1.2.0/24 or 10.1.2.3-10.1.2.9`); }
    return { text: w, lo: ipText(a.v, a.lo), hi: ipText(a.v, a.hi) };
  });
}

// "443", "8000-8100", "tcp/443" or "udp:53" -> [{ text, proto, lo, hi }]; proto null is any.
function parsePorts(text) {
  return words(text).map((w) => {
    const m = /^(?:(tcp|udp|sctp)[/:])?(\d{1,5})(?:-(\d{1,5}))?$/i.exec(w);
    const lo = Number(m?.[2]), hi = Number(m?.[3] ?? m?.[2]);
    if (!m || lo < 1 || hi > 65535 || hi < lo) throw new Error(`Invalid port "${w}": use e.g. 443, 8000-8100, tcp/443 or udp/53`);
    return { text: w.toLowerCase(), proto: m[1]?.toLowerCase() || null, lo, hi };
  });
}

const FIELDS = ['any', 'src', 'dst', 'port']; // any: an address as source or destination
const MAX_CONDITIONS = 20;

// The conditions of a search, from its URL parameters: [{ join, not, field, terms }].
//   c=src:10.1.2.3,10.1.2.4 & c=and:not:dst:172.16.0.10 & c=or:port:443
// or, joined all alike by op=and|or: q= (any), src=, dst=, port=.
function parseConditions(params) {
  const given = params.getAll('c').map((text) => {
    const m = /^(?:(and|or):)?(?:(not):)?([a-z]+):([^]*)$/.exec(text);
    if (!m || !FIELDS.includes(m[3])) throw new Error(`Invalid condition "${text}": use e.g. src:10.1.2.3, and:not:dst:10.1.2.4 or or:port:443`);
    return { join: m[1] || 'and', not: !!m[2], field: m[3], text: m[4] };
  });
  const list = given.length ? given
    : FIELDS.map((field) => ({ join: params.get('op') === 'or' ? 'or' : 'and', not: false, field, text: params.get(field === 'any' ? 'q' : field) }));
  const out = list.map(({ join, not, field, text }) => ({ join, not, field, terms: field === 'port' ? parsePorts(text) : parseIps(text) }))
    .filter((c) => c.terms.length);
  const n = out.reduce((sum, c) => sum + c.terms.length, 0);
  if (!n) throw new Error('Enter an IP or network, e.g. 10.1.2.3 or 10.1.2.0/24, or a port');
  if (n > MAX_TERMS) throw new Error(`Invalid search: ${n} IPs and ports, the most is ${MAX_TERMS}`);
  if (out.length > MAX_CONDITIONS) throw new Error(`Invalid search: ${out.length} conditions, the most is ${MAX_CONDITIONS}`);
  return out;
}

// What else the results must meet: { vdom, vdomCategory, action, status, match, text, withPolicies }, null when any.
function parseFilters(params) {
  const word = (k, values) => {
    const v = String(params.get(k) ?? '').trim().toLowerCase();
    if (v && values && !values.includes(v)) throw new Error(`Invalid ${k} "${v}": use ${values.join(', ')}`);
    return v || null;
  };
  // A VDOM, or "cat:<name>" for those of a VDOM category.
  const vdom = word('vdom');
  const category = vdom?.startsWith('cat:') ? vdom.slice(4).trim() : null;
  return { vdom: category ? null : vdom, vdomCategory: category, action: word('action', ['accept', 'deny']), status: word('status', ['enable', 'disable']),
    match: word('match', ['exact', 'inside', 'broader']), text: word('text'), withPolicies: params.get('withpol') === '1' };
}

// AND binds before OR, as usual: "a and b or c" is [[a, b], [c]], as positions in the list.
function groupsOf(conditions) {
  const groups = [];
  conditions.forEach((c, i) => { if (i && c.join === 'and') groups.at(-1).push(i); else groups.push([i]); });
  return groups;
}

// Every address looked for, once; not the ones to leave out.
const allIps = (conditions) => [...new Set(conditions.filter((c) => !c.not && c.field !== 'port').flatMap((c) => c.terms.map((x) => x.text)))];

module.exports = { parseConditions, parseFilters, groupsOf, allIps };
