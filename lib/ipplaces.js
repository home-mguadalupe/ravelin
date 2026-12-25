// Where an IP or network is written in a configuration: interfaces, VIPs, IP pools, static
// routes, VPN peers, DNS, syslog, trusted hosts, address objects... Every setting is looked at,
// so nothing depends on a list of known places. Runs in the audit worker.
const net = require('node:net');
const { parse } = require('./fgtparse');
const { parseHeader, splitVdoms, one } = require('./audit');
const { SECRET_KEY } = require('./extract');
const { isSkipped } = require('./ignore');

const MAX_ROWS = 500;

// ---------- addresses ----------
// Addresses are compared as numbers, as { v: 4 | 6, lo, hi, ip }; `ip` is the one written.
const v4num = (s) => s.split('.').reduce((n, o) => n * 256n + BigInt(o), 0n);

function v6num(s) {
  const [plain] = s.split('%');
  const text = plain.replace(/\d+\.\d+\.\d+\.\d+$/, (v4) => {
    const n = v4num(v4);
    return `${(n >> 16n).toString(16)}:${(n & 0xffffn).toString(16)}`;
  });
  const [head, tail] = text.split('::').map((p) => (p ? p.split(':') : []));
  const groups = tail ? [...head, ...Array(8 - head.length - tail.length).fill('0'), ...tail] : head;
  return groups.reduce((n, g) => (n << 16n) | BigInt(`0x${g}`), 0n);
}

function single(s) {
  const v = net.isIP(s);
  if (!v) return null;
  const n = v === 4 ? v4num(s) : v6num(s);
  return { v, lo: n, hi: n, ip: n };
}

function withPrefix(a, bits) {
  const max = a.v === 4 ? 32 : 128;
  if (!(bits >= 0 && bits <= max)) return null;
  const size = 1n << BigInt(max - bits);
  const lo = a.ip - (a.ip % size);
  return { ...a, lo, hi: lo + size - 1n };
}

// Prefix length of a netmask, or null when it is not one.
function maskBits(s) {
  if (!net.isIPv4(s)) return null;
  const bits = v4num(s).toString(2).padStart(32, '0');
  return /^1*0*$/.test(bits) ? bits.lastIndexOf('1') + 1 : null;
}

// "10.1.2.3", "10.1.2.0/24", "10.1.2.0/255.255.255.0", "10.1.2.3-10.1.2.9", "10.1.2.3:514",
// "https://10.1.2.3/list"; null when it is something else.
function parseWord(s) {
  const url = /^[a-z][a-z0-9+.-]*:\/\/(?:[^@/]*@)?(?:\[([^\]]+)\]|([^:/?#]+))/i.exec(s);
  if (url) return single(url[1] || url[2]);
  const [addr, mask, extra] = s.split('/');
  if (extra !== undefined) return null;
  if (mask !== undefined) {
    const a = single(addr);
    return a && withPrefix(a, /^\d+$/.test(mask) ? Number(mask) : maskBits(mask) ?? -1);
  }
  const [from, to, more] = s.split('-');
  if (to !== undefined) return more === undefined ? range(from, to) : null;
  return single(s) || single(/^([\d.]+):\d+$/.exec(s)?.[1] || '');
}

function range(from, to) {
  const a = single(from), b = single(to);
  return a && b && a.v === b.v && b.lo >= a.lo ? { v: a.v, lo: a.lo, hi: b.lo, ip: a.lo } : null;
}

// What someone types: any of the above, or "10.1.2.0 255.255.255.0".
function parseNet(q) {
  const text = String(q ?? '').trim().replace(/\s*\/\s*|\s+/, '/');
  const a = /^[a-z]+:\/\//i.test(text) ? null : parseWord(text);
  if (!a) throw new Error('Enter an IP or network, e.g. 10.1.2.3 or 10.1.2.0/24');
  return a;
}

const sameNet = (a, b) => !!a && !!b && a.v === b.v && a.lo === b.lo && a.hi === b.hi;

// ---------- index of one configuration ----------
const isAny = (a) => a.lo === 0n && (a.hi === 0n || a.hi === (a.v === 4 ? (1n << 32n) : (1n << 128n)) - 1n);

// Every address in the settings of one entry, as { key, value, a }.
function* found(settings) {
  for (const [key, values] of Object.entries(settings)) {
    if (SECRET_KEY.test(key) || values[0]?.startsWith('ENC ') || values[0] === 'ENC') continue;
    // A range in two settings: start-ip / end-ip, startip / endip, source-startip / source-endip.
    const pair = /^(.*)(start|end)(-?ip)$/.exec(key);
    if (pair) {
      const start = settings[`${pair[1]}start${pair[3]}`]?.[0], end = settings[`${pair[1]}end${pair[3]}`]?.[0];
      const r = start && end && range(start, end);
      if (r) {
        if (pair[2] === 'start' && !isAny(r)) yield { key: r.lo === r.hi ? key : `${key} / ${pair[1]}end${pair[3]}`, value: r.lo === r.hi ? start : `${start}-${end}`, a: r };
        continue;
      }
    }
    const words = values.flatMap((v) => v.split(/[\s,;]+/)).filter(Boolean);
    for (let i = 0; i < words.length; i++) {
      if (!/[.:]/.test(words[i])) continue;
      let a = parseWord(words[i]);
      let value = words[i];
      if (!a) continue;
      const bits = net.isIPv4(words[i]) && words[i + 1] ? maskBits(words[i + 1]) : null;
      // "10.0.0.1 0.0.0.0" is two values, "0.0.0.0 0.0.0.0" is everything.
      if (bits != null && (bits > 0 || a.ip === 0n)) {
        a = withPrefix(a, bits);
        value = `${words[i]}/${bits}`;
        i++;
      }
      // Unset values and netmasks on their own are not places where an address is configured.
      if (!isAny(a) && !/^255\./.test(value)) yield { key, value: value.replace(/\/\/[^@/]*@/, '//'), a };
    }
  }
}

function index(text) {
  const { header, root } = parse(text);
  const { multiVdom } = parseHeader(header);
  const { global, vdoms } = splitVdoms(root, multiVdom);
  const out = [];
  const add = (vdom, where, node) => {
    for (const f of found(node.settings)) out.push({ vdom, where, ...f });
    for (const c of node.configs) walk(vdom, [...where, c.path], c);
  };
  const walk = (vdom, where, config) => {
    add(vdom, where, config);
    for (const e of config.entries) {
      // Interfaces are global, but each one belongs to a VDOM.
      const own = where.length === 1 && where[0] === 'system interface' ? one(e, 'vdom') : null;
      add(own || vdom, [...where, e.name], e);
    }
  };
  if (multiVdom) for (const c of global.configs) if (c.path !== 'vdom' && c.path !== 'global') walk('global', [c.path], c);
  for (const { name, node } of vdoms) for (const c of node.configs) walk(name, [c.path], c);
  return out;
}

// exact: that address or network; inside: within the queried network; broader: contains it.
function relation({ a }, q) {
  if (a.v !== q.v || a.hi < q.lo || a.lo > q.hi) return null;
  if (sameNet(a, q)) return 'exact';
  // An interface with 10.1.2.1/24 has the address 10.1.2.1.
  if (q.lo === q.hi && a.ip === q.lo && a.ip !== a.lo) return 'exact';
  return a.lo >= q.lo && a.hi <= q.hi ? 'inside' : 'broader';
}

// Settings with any of the addresses in `queries`; `hits` are the ones each setting has.
// `skip` and `noFeeds` as in iplookup.js, `vdom` and `match` as in parseFilters (criteria.js);
// `vdoms`: only in these, in lower case.
function find(rows, queries, broader, { skip = [], noFeeds = false, vdom = null, vdoms = null, match: wanted = null } = {}) {
  const rank = { exact: 0, inside: 1, broader: 2 };
  const nets = queries.map((text) => ({ text, net: parseNet(text) }));
  const places = [];
  for (const r of rows) {
    if (vdom && r.vdom !== 'global' && r.vdom.toLowerCase() !== vdom) continue;
    if (vdoms && r.vdom !== 'global' && !vdoms.includes(r.vdom.toLowerCase())) continue;
    if (noFeeds && r.where[0] === 'system external-resource') continue;
    if (skip.length && /^(firewall address6?|system external-resource)$/.test(r.where[0]) && isSkipped(skip, String(r.where[1] ?? ''))) continue;
    const found = nets.map(({ text, net: q }) => ({ text, match: relation(r, q) })).filter((x) => x.match && (wanted ? x.match === wanted : broader || x.match !== 'broader'));
    if (!found.length) continue;
    const match = found.reduce((best, x) => (rank[x.match] < rank[best] ? x.match : best), 'broader');
    places.push({ vdom: r.vdom, where: r.where, key: r.key, value: r.value, match, hits: found.map((x) => x.text) });
  }
  places.sort((x, y) => rank[x.match] - rank[y.match]);
  return { places: places.slice(0, MAX_ROWS), total: places.length };
}

module.exports = { index, find, parseNet, sameNet };
