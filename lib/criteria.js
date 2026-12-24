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

// { q, src, dst, port } as typed. `q` is an address in any role.
function parseCriteria({ q, src, dst, port }) {
  const c = { any: parseIps(q), src: parseIps(src), dst: parseIps(dst), port: parsePorts(port) };
  const n = Object.values(c).reduce((sum, l) => sum + l.length, 0);
  if (!n) throw new Error('Enter an IP or network, e.g. 10.1.2.3 or 10.1.2.0/24, or a port');
  if (n > MAX_TERMS) throw new Error(`Invalid search: ${n} IPs and ports, the most is ${MAX_TERMS}`);
  return c;
}

// Every address typed, once.
const allIps = (c) => [...new Set([...c.any, ...c.src, ...c.dst].map((x) => x.text))];

module.exports = { parseCriteria, allIps };
