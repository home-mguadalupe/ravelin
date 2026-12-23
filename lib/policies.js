// Every firewall policy of a backup with its status (Policies tab), in evaluation order.
const { parse } = require('./fgtparse');
const { entriesOf, one, list, parseHeader, splitVdoms } = require('./audit');

// "HH:MM YYYY/MM/DD" on the firewall's clock -> epoch ms. Without a time zone name (old
// FortiOS versions number them) this server's zone is used.
function wallTime(text, timeZone) {
  const m = /^(\d+):(\d+) (\d+)\/(\d+)\/(\d+)$/.exec(text || '');
  if (!m) return null;
  const [hour, minute, year, month, day] = m.slice(1).map(Number);
  let fmt;
  try {
    fmt = new Intl.DateTimeFormat('en-US', { timeZone, hourCycle: 'h23', year: 'numeric', month: 'numeric', day: 'numeric', hour: 'numeric', minute: 'numeric' });
  } catch {
    return new Date(year, month - 1, day, hour, minute).getTime();
  }
  const wanted = Date.UTC(year, month - 1, day, hour, minute);
  const shownAt = (ms) => {
    const p = Object.fromEntries(fmt.formatToParts(ms).map((x) => [x.type, Number(x.value)]));
    return Date.UTC(p.year, p.month - 1, p.day, p.hour, p.minute);
  };
  // The second pass corrects a guess on the other side of a daylight saving change.
  let ms = wanted;
  for (let i = 0; i < 2; i++) ms += wanted - shownAt(ms);
  return ms;
}

// Schedule name -> when it ends for good (epoch ms). Only one-time schedules end, and groups
// in which every member does; any other schedule is not in the map.
function scheduleEnds(node, timeZone) {
  const ends = new Map();
  for (const s of entriesOf(node, 'firewall schedule onetime')) {
    const end = Number(one(s, 'end-utc')) * 1000 || wallTime(one(s, 'end'), timeZone);
    if (end) ends.set(s.name, end);
  }
  for (const g of entriesOf(node, 'firewall schedule group')) {
    const members = list(g, 'member').map((n) => ends.get(n));
    if (members.length && members.every(Boolean)) ends.set(g.name, Math.max(...members));
  }
  return ends;
}

function listPolicies(text) {
  const { header, root } = parse(text);
  const { multiVdom } = parseHeader(header);
  const { global, vdoms } = splitVdoms(root, multiVdom);
  const timeZone = one(global.configs.find((c) => c.path === 'system global'), 'timezone') || '';
  const policies = vdoms.flatMap(({ name: vdom, node }) => {
    const ends = scheduleEnds(node, timeZone);
    return entriesOf(node, 'firewall policy').map((p) => {
      const addr = (k) => [...list(p, k), ...list(p, `${k}6`)];
      return {
        vdom,
        id: p.name,
        uuid: one(p, 'uuid'),
        name: one(p, 'name'),
        // FortiOS leaves out settings that have their default value.
        enabled: one(p, 'status') !== 'disable',
        schedule: one(p, 'schedule') || 'always',
        // Not "expired or not": the result is cached and a schedule can end meanwhile.
        scheduleEnd: ends.get(one(p, 'schedule')) ?? null,
        action: one(p, 'action') || 'deny',
        srcintf: list(p, 'srcintf'),
        dstintf: list(p, 'dstintf'),
        srcaddr: [...addr('srcaddr'), ...list(p, 'internet-service-src-name')],
        dstaddr: [...addr('dstaddr'), ...list(p, 'internet-service-name')],
        service: list(p, 'service'),
        comments: one(p, 'comments'),
      };
    });
  });
  return { multiVdom, policies };
}

// The lines of some policies ([{ vdom, id }]) exactly as in the backup, "edit" to "next", by
// "<vdom>/<id>". Quoted values can span lines.
function policyBlocks(text, wanted) {
  const { header } = parse(text.slice(0, 4096));
  const { multiVdom } = parseHeader(header);
  const keys = new Set(wanted.map((w) => `${w.vdom}/${w.id}`));
  const out = {};
  const stack = [];
  let quoted = false;
  let current = null; // { key, depth, lines }
  for (const line of text.split(/\r?\n/)) {
    const wasQuoted = quoted;
    for (let i = 0; i < line.length; i++) {
      if (line[i] === '\\') i++;
      else if (line[i] === '"') quoted = !quoted;
    }
    if (wasQuoted) {
      current?.lines.push(line);
      continue;
    }
    const t = line.trim();
    const [, word, rest = ''] = /^(\S+)\s*(.*)$/.exec(t) || [];
    if (word === 'config') stack.push({ config: rest });
    if (word === 'edit') {
      stack.push({ edit: rest.replace(/^"(.*)"$/, '$1') });
      const inPolicies = stack.at(-2)?.config === 'firewall policy';
      const depth = stack.length;
      const vdom = multiVdom ? (depth === 4 && stack[0].config === 'vdom' ? stack[1].edit : null) : depth === 2 ? 'root' : null;
      const key = `${vdom}/${stack.at(-1).edit}`;
      if (inPolicies && vdom && keys.has(key)) current = { key, depth, lines: [] };
    }
    current?.lines.push(line.replace(/^ {0,8}/, (s) => s.slice(Math.min(s.length, multiVdom ? 4 : 0))));
    if (word === 'next' && stack.at(-1)?.edit != null) {
      if (current?.depth === stack.length) {
        out[current.key] = current.lines;
        current = null;
      }
      stack.pop();
    }
    if (word === 'end') {
      // As in fgtparse.js: a VDOM's "edit" is closed by "end" without a "next".
      if (stack.at(-1)?.edit != null && stack.length > 1) stack.pop();
      stack.pop();
    }
  }
  return out;
}

module.exports = { listPolicies, policyBlocks };
