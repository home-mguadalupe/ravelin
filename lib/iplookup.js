// IP / network lookup: address objects and threat feed entries matching IPs or subnets and the
// firewall policies using them, directly or through nested address groups. Policies can also be
// searched by conditions on source, destination and port, joined by AND / OR,
// each of which can be negated.
const net = require('node:net');
const { getPool } = require('./db');
const { groupsOf } = require('./criteria');
const { isSkipped } = require('./ignore');

const MAX_OBJECTS = 2000;       // per address searched, fewer when there are many
const MAX_OBJECTS_ALL = 10000;
const MAX_POLICIES = 5000;      // of those found without an address

// "10.1.2.3", "10.1.2.0/24", "10.1.2.0 255.255.255.0" -> "10.1.2.0/24" (CIDR text for inet).
function parseQuery(q) {
  q = String(q || '').trim();
  let [ip, mask] = q.split(/\s*\/\s*|\s+/);
  if (!net.isIPv4(ip) && !net.isIPv6(ip)) throw new Error('Enter an IP or network, e.g. 10.1.2.3 or 10.1.2.0/24');
  if (mask === undefined) return ip;
  if (net.isIPv4(mask)) {
    const bits = mask.split('.').reduce((a, o) => a * 256 + Number(o), 0).toString(2).padStart(32, '0');
    if (!/^1*0*$/.test(bits)) throw new Error('Invalid netmask');
    mask = bits.indexOf('0') === -1 ? 32 : bits.indexOf('0');
  }
  const max = net.isIPv4(ip) ? 32 : 128;
  if (!/^\d+$/.test(String(mask)) || Number(mask) > max) throw new Error('Invalid prefix length');
  return `${ip}/${mask}`;
}

// The objects of table `t` that overlap each address searched (q), at most $6 for each one,
// in the devices $7, the VDOM $8 and the "<device>|<vdom>" pairs $10 (null: all). `want` is the only kind of match that counts.
// exact: same network; inside: object lies within the address searched; broader: the rest.
const matching = (t, columns, from) => `
  WITH q AS (SELECT *, inet_merge(lo, hi) AS net FROM unnest($1::int[], $2::inet[], $3::inet[], $9::text[]) AS q(n, lo, hi, want)),
    snaps AS MATERIALIZED (${from.snaps})
  SELECT q.n, o.* FROM q CROSS JOIN LATERAL (
    SELECT ${columns}, m.match FROM ${from.table}
    CROSS JOIN LATERAL (SELECT coalesce(${t}.start_ip, host(network(${t}.subnet))::inet) AS lo,
      coalesce(${t}.end_ip, host(broadcast(${t}.subnet))::inet) AS hi) r
    CROSS JOIN LATERAL (SELECT CASE WHEN r.lo = q.lo AND r.hi = q.hi THEN 'exact'
      WHEN r.lo >= q.lo AND r.hi <= q.hi THEN 'inside' ELSE 'broader' END AS match) m
    WHERE (${t}.subnet && q.net OR (${t}.start_ip IS NOT NULL AND ${t}.start_ip <= q.hi AND ${t}.end_ip >= q.lo))
      AND r.lo <= q.hi AND r.hi >= q.lo
      AND ($8::text IS NULL OR lower(${t}.vdom) IN ($8, 'global'))
      AND ($10::text[] IS NULL OR s.device_id::text || '|' || lower(${t}.vdom) = ANY($10)) AND (q.want IS NULL OR m.match = q.want)
      AND (m.match <> 'broader' OR ($4::boolean AND ($5::boolean OR ${t}.subnet IS NULL OR masklen(${t}.subnet) > 0)))
    LIMIT $6) o`;

// Where the objects of `up` are used, one index lookup for each. As a plain join PostgreSQL can
// compare every object with every reference of its VDOM instead: it cannot tell how few rows
// snapshot, VDOM, name and kind leave together. OFFSET 0 keeps it from undoing this.
const usesOf = (sid) => `CROSS JOIN LATERAL (SELECT o.ref_id, o.ref_type, o.field FROM object_refs o
  WHERE o.snapshot_id = up.${sid} AND o.vdom = up.vdom AND o.name = up.name AND o.kind = up.kind OFFSET 0) r`;

const texts = (hits) => [...new Set(hits.map((h) => h.text))];
const RANK = { exact: 0, inside: 1, broader: 2 };

// One object per name, with every address searched that it matches.
function mergeHits(rows, terms) {
  const out = new Map();
  for (const { n, match, ...o } of rows) {
    const k = JSON.stringify([o.snapshot_id, o.vdom, o.kind, o.name, o.value]);
    if (!out.has(k)) out.set(k, { ...o, hits: [] });
    const obj = out.get(k);
    obj.hits.push({ ...terms[n], match });
  }
  return [...out.values()];
}

const POLICY = `p.seq, p.name AS policy_name, p.action, p.status, p.srcintf, p.dstintf, p.srcaddr, p.dstaddr,
  p.service, p.nat, p.comments, array_remove(ARRAY[
    CASE WHEN p.raw->>'srcaddr-negate' LIKE '%enable%' THEN 'srcaddr' END,
    CASE WHEN p.raw->>'dstaddr-negate' LIKE '%enable%' THEN 'dstaddr' END,
    CASE WHEN p.raw->>'service-negate' LIKE '%enable%' THEN 'service' END], NULL) AS negated`;

const keyOf = (p) => JSON.stringify([p.snapshot_id, p.vdom, p.ref_id]);

// The settings to show of some policies.
const settingsOf = async (db, policies) => (await db.query(`
  SELECT p.snapshot_id, p.vdom, p.policyid::text AS ref_id, ${POLICY}
  FROM unnest($1::int[], $2::text[], $3::int[]) AS k(sid, vdom, id)
  JOIN firewall_policies p ON p.snapshot_id = k.sid AND p.vdom = k.vdom AND p.policyid = k.id`,
[policies.map((p) => p.snapshot_id), policies.map((p) => p.vdom), policies.map((p) => Number(p.ref_id))])).rows;

// The services with a port and the groups they are in, of some snapshots. Those with a wider range
// than the one searched, such as ALL for port 21, only count with `broader`:
// "<snapshot>|<vdom>" -> Map(service or group name -> [{ origin, via, hits }]).
async function servicesFor(db, ports, snapshotIds, broader) {
  const { rows } = await db.query(`
    WITH RECURSIVE ports AS (SELECT * FROM unnest($1::int[], $2::text[], $3::int[], $4::int[]) AS t(n, proto, lo, hi)),
    ranges AS (
      SELECT s.snapshot_id, s.vdom, s.name, x.proto, split_part(split_part(x.r, ':', 1), '-', 1) AS lo,
        coalesce(nullif(split_part(split_part(x.r, ':', 1), '-', 2), ''), split_part(split_part(x.r, ':', 1), '-', 1)) AS hi
      FROM services s CROSS JOIN LATERAL (
        SELECT 'tcp' AS proto, unnest(s.tcp_portrange) AS r UNION ALL SELECT 'udp', unnest(s.udp_portrange)
        UNION ALL SELECT 'sctp', unnest(s.sctp_portrange)) x
      WHERE s.snapshot_id = ANY($5) AND s.protocol = 'TCP/UDP/SCTP'
      UNION ALL
      -- "IP" is every protocol, or the one with that number.
      SELECT s.snapshot_id, s.vdom, s.name, x.proto, '1', '65535'
      FROM services s JOIN (VALUES ('tcp', 6), ('udp', 17), ('sctp', 132)) x(proto, num)
        ON coalesce(s.protocol_number, 0) IN (0, x.num)
      WHERE s.snapshot_id = ANY($5) AND s.protocol IN ('IP', 'ALL')
    ),
    seed AS (
      SELECT r.snapshot_id, r.vdom, r.name, array_agg(DISTINCT p.n) AS hits
      FROM (SELECT * FROM ranges WHERE lo ~ '^\\d{1,5}$' AND hi ~ '^\\d{1,5}$') r
      JOIN ports p ON (p.proto IS NULL OR p.proto = r.proto) AND r.lo::int <= p.hi AND r.hi::int >= p.lo
        AND ($6::boolean OR (r.lo::int >= p.lo AND r.hi::int <= p.hi))
      GROUP BY 1, 2, 3
    ),
    up AS (
      SELECT snapshot_id, vdom, name, 'service' AS kind, name AS origin, ARRAY[]::text[] AS via, hits FROM seed
      UNION
      SELECT up.snapshot_id, up.vdom, r.ref_id, r.ref_type, up.origin, up.via || r.ref_id, up.hits
      FROM up ${usesOf('snapshot_id')}
      WHERE r.ref_type = 'servicegrp' AND r.ref_id <> ALL (up.via) AND cardinality(up.via) < 16
    )
    SELECT * FROM up`,
  [ports.map((_, i) => i), ports.map((p) => p.proto), ports.map((p) => p.lo), ports.map((p) => p.hi), snapshotIds, broader]);
  const out = new Map();
  for (const r of rows) {
    const k = `${r.snapshot_id}|${r.vdom}`;
    if (!out.has(k)) out.set(k, new Map());
    const names = out.get(k);
    if (!names.has(r.name)) names.set(r.name, []);
    names.get(r.name).push({ origin: r.origin, via: r.via.slice(0, -1), hits: r.hits.map((n) => ports[n]) });
  }
  return out;
}

// How a policy's services include the ports searched.
const serviceMatches = (p, services) => (p.service || []).flatMap((name) =>
  (services.get(`${p.snapshot_id}|${p.vdom}`)?.get(name) || []).map((s) => ({
    origin: s.origin, field: 'service', hits: s.hits, via: s.origin === name ? [] : [...s.via, name],
  })));

// What each of some policies has of the things to ignore: "<snapshot>|<vdom>|<id>" ->
// { names, services, empty }. `empty`: without them its source, destination or service has nothing left.
async function ignoredIn(db, policies, isIgnored) {
  const { rows } = await db.query(`
    SELECT p.snapshot_id, p.vdom, p.policyid::text AS ref_id, f.field, f.names, f.other,
      (SELECT json_object_agg(r.name, r.kind) FROM object_refs r WHERE r.snapshot_id = p.snapshot_id AND r.vdom = p.vdom
        AND r.ref_type = 'policy' AND r.ref_id = p.policyid::text AND r.field = f.field) AS kinds
    FROM unnest($1::int[], $2::text[], $3::int[]) AS k(sid, vdom, id)
    JOIN firewall_policies p ON p.snapshot_id = k.sid AND p.vdom = k.vdom AND p.policyid = k.id
    CROSS JOIN LATERAL (VALUES
      -- A negated field is everything except its objects, and an IPv6 address is one more.
      ('srcaddr', p.srcaddr, coalesce(p.raw->>'srcaddr-negate' LIKE '%enable%', false) OR p.raw->'srcaddr6' IS NOT NULL),
      ('dstaddr', p.dstaddr, coalesce(p.raw->>'dstaddr-negate' LIKE '%enable%', false) OR p.raw->'dstaddr6' IS NOT NULL),
      ('service', p.service, coalesce(p.raw->>'service-negate' LIKE '%enable%', false))
    ) AS f(field, names, other)`,
  [policies.map((p) => p.snapshot_id), policies.map((p) => p.vdom), policies.map((p) => Number(p.ref_id))]);
  const out = new Map();
  for (const r of rows) {
    const k = `${r.snapshot_id}|${r.vdom}|${r.ref_id}`;
    if (!out.has(k)) out.set(k, { names: new Set(), services: new Set(), empty: false });
    const list = r.names || [], gone = list.filter((n) => isIgnored(n, r.kinds?.[n], r));
    gone.forEach((n) => out.get(k)[r.field === 'service' ? 'services' : 'names'].add(n));
    if (list.length && gone.length === list.length && !r.other) out.get(k).empty = true;
  }
  return out;
}

// The services that are open to every port, such as ALL and ALL_TCP: "<snapshot>|<vdom>|<name>".
async function anyPortServices(db, snaps, only) {
  const { rows } = await db.query(`
    SELECT s.snapshot_id, s.vdom, s.name FROM services s
    WHERE s.snapshot_id IN (SELECT id FROM ${snaps} WHERE $1::int[] IS NULL OR device_id = ANY($1))
      AND ((s.protocol IN ('IP', 'ALL') AND coalesce(s.protocol_number, 0) = 0)
        OR (s.protocol = 'TCP/UDP/SCTP' AND EXISTS (
          SELECT 1 FROM unnest(s.tcp_portrange || s.udp_portrange || s.sctp_portrange) r WHERE r ~ '^[01]-65535(:|$)')))`, [only]);
  return new Set(rows.map((r) => `${r.snapshot_id}|${r.vdom}|${r.name}`));
}

// `conditions` as given by parseConditions (criteria.js).
// What to ignore counts as if it were not there: objects, groups and threat feeds by name
// (`skip`, see parseSkip), every address group (noGroups), every threat feed (noFeeds).
// Likewise services and service groups by name (`skipServices`) and those open to every port (noAnyPort).
// A policy with nothing else as its source, its destination or its service is left out too.
// Negated conditions still see them: what they leave out would come back.
// `hostnames`: only in those firewalls; none is all of them.
// `places`: only in these VDOMs, [{ hostname, vdom }]; null is all of them.
// `filters`: what else the results must meet, see parseFilters (criteria.js).
async function lookup(conditions, { hostnames = [], places = null, filters = {}, all = false, includeAny = false, broader = false, skip = [], noGroups = false, noFeeds = false, skipServices = [], noAnyPort = false, broaderPorts = false } = {}) {
  const { vdom = null, action, status, match: wantedMatch, text, withPolicies } = filters;
  if (wantedMatch === 'broader') broader = true;
  const ignored = new Set();
  const ignore = (name) => isSkipped(skip, name) && !!ignored.add(name);
  const groups = groupsOf(conditions);
  const db = getPool();
  const snaps = all ? 'snapshots' : 'latest_snapshots';
  let only = hostnames.length
    ? (await db.query('SELECT id FROM devices WHERE lower(hostname) = ANY($1)', [hostnames.map((h) => h.toLowerCase())])).rows.map((r) => r.id) : null;
  let pairs = null;  // "<device id>|<vdom>"
  if (places) {
    const { rows } = await db.query('SELECT id, lower(hostname) AS hostname FROM devices WHERE lower(hostname) = ANY($1)', [places.map((x) => x.hostname.toLowerCase())]);
    pairs = new Set(rows.flatMap((d) => places.filter((x) => x.hostname.toLowerCase() === d.hostname).map((x) => `${d.id}|${x.vdom.toLowerCase()}`)));
    only = rows.map((d) => d.id).filter((id) => !only || only.includes(id));
  }
  const anyPort = noAnyPort ? await anyPortServices(db, snaps, only) : new Set();
  const ignoreService = (key, name) => (anyPort.has(`${key}|${name}`) || isSkipped(skipServices, name)) && !!ignored.add(name);
  // Every value searched, with its field and the position of its condition.
  const values = conditions.flatMap(({ field, not, terms: list }, cond) => list.map((x) => ({ ...x, field, not, cond })));
  const terms = values.filter((x) => x.field !== 'port'), ports = values.filter((x) => x.field === 'port');
  const limit = Math.min(MAX_OBJECTS, Math.floor(MAX_OBJECTS_ALL / (terms.length || 1)));
  const params = [terms.map((_, i) => i), terms.map((x) => x.lo), terms.map((x) => x.hi), broader, includeAny, limit, only,
    vdom, terms.map((x) => (x.not ? null : wantedMatch || null)),
    pairs && [...pairs, ...only.map((id) => `${id}|global`)]];

  const addr = !terms.length ? [] : (await db.query(matching('a', `
      a.snapshot_id, a.vdom, a.name, 'address' AS kind, a.type,
        CASE WHEN a.type = 'iprange' THEN host(a.start_ip) || '-' || host(a.end_ip)
             ELSE host(a.subnet) || '/' || masklen(a.subnet) END AS value,
        a.interface, a.comment`,
  { snaps: `SELECT id, device_id FROM ${snaps} WHERE $7::int[] IS NULL OR device_id = ANY($7)`, table: 'addresses a JOIN snaps s ON s.id = a.snapshot_id' }), params)).rows;

  // Entries of the threat feeds stored by the newest feed pull of each device, tied to the
  // device's newest config snapshot (where the policies using the feed are).
  const feeds = !terms.length || (noFeeds && terms.every((x) => !x.not)) ? [] : (await db.query(matching('e', `
      s.id AS snapshot_id, e.vdom, e.name, 'external' AS kind, 'threat feed' AS type, e.entry AS value,
        NULL AS interface, NULL AS comment, s.taken_at AS pulled_at`,
  { snaps: `SELECT ls.id, ls.device_id, fp.id AS pull_id, fp.taken_at FROM latest_feed_pulls fp JOIN latest_snapshots ls ON ls.device_id = fp.device_id
      WHERE $7::int[] IS NULL OR ls.device_id = ANY($7)`,
    table: 'feed_entries e JOIN snaps s ON s.pull_id = e.pull_id AND e.valid' }), params)).rows;

  const objects = [...mergeHits(addr, terms), ...mergeHits(feeds, terms)]
    .map((o) => ((noFeeds && o.kind === 'external') || ignore(o.name) ? { ...o, hits: o.hits.filter((h) => h.not) } : o)).filter((o) => o.hits.length);
  // The ones to show: not those that only have an address to leave out.
  const shown = objects.map((o) => ({ ...o, hits: o.hits.filter((h) => !h.not) })).filter((o) => o.hits.length)
    .map((o) => ({ ...o, hits: texts(o.hits), match: o.hits.reduce((best, h) => (RANK[h.match] < RANK[best] ? h.match : best), 'broader') }));
  let truncated = [addr, feeds].some((rows) => {
    const n = new Map();
    for (const r of rows) n.set(r.n, (n.get(r.n) || 0) + 1);
    return [...n.values()].some((x) => x >= limit);
  });

  // Walk up through (nested) groups to every policy using the objects.
  let usedBy = [];
  if (objects.length) {
    // A global threat feed is used from every VDOM of the device.
    const global = objects.filter((o) => o.kind === 'external' && o.vdom === 'global');
    const { rows: vdoms } = global.length
      ? await db.query('SELECT snapshot_id, name FROM vdoms WHERE snapshot_id = ANY($1)', [[...new Set(global.map((o) => o.snapshot_id))]])
      : { rows: [] };
    const seeds = objects.flatMap((o) => (o.kind === 'external' && o.vdom === 'global'
      ? vdoms.filter((v) => v.snapshot_id === o.snapshot_id).map((v) => ({ ...o, vdom: v.name })) : [o]));
    // What was searched, per object: a threat feed has one object for each of its entries.
    const seedKey = (sid, vdom, kind, name) => JSON.stringify([sid, vdom, kind, name]);
    const hits = new Map();
    for (const o of seeds) {
      const k = seedKey(o.snapshot_id, o.vdom, o.kind, o.name);
      if (!hits.has(k)) hits.set(k, { o, hits: [] });
      hits.get(k).hits.push(...o.hits);
    }
    const seed = [...hits.values()].map((x) => x.o);
    const { rows } = await db.query(`
      WITH RECURSIVE up AS (
        SELECT sid, vdom, name, kind, name AS origin, kind AS origin_kind, ARRAY[]::text[] AS via
        FROM unnest($1::int[], $2::text[], $3::text[], $4::text[]) AS t(sid, vdom, name, kind)
        UNION
        SELECT up.sid, up.vdom, r.ref_id, r.ref_type, up.origin, up.origin_kind, up.via || r.ref_id
        FROM up ${usesOf('sid')}
        WHERE r.ref_type = 'addrgrp' AND r.ref_id <> ALL (up.via) AND cardinality(up.via) < 16
      )
      SELECT up.sid AS snapshot_id, up.vdom, up.origin, up.origin_kind, up.via, r.ref_type, r.ref_id, r.field
      FROM up ${usesOf('sid')}
      WHERE r.ref_type = 'policy'
      ORDER BY r.field DESC, up.origin COLLATE "C", up.via COLLATE "C"`,
    [seed.map((o) => o.snapshot_id), seed.map((o) => o.vdom), seed.map((o) => o.name), seed.map((o) => o.kind)]);
    // An address searched as source only counts in the source of a policy.
    const FIELD = { src: 'srcaddr', dst: 'dstaddr' };
    usedBy = rows.map(({ origin_kind: kind, ...u }) => ({ ...u,
      hits: hits.get(seedKey(u.snapshot_id, u.vdom, kind, u.origin)).hits.filter((h) => h.field === 'any' || FIELD[h.field] === u.field),
    })).map((u) => (u.via.length && (noGroups || u.via.some(ignore)) ? { ...u, hits: u.hits.filter((h) => h.not) } : u)).filter((u) => u.hits.length);
  }

  // One row per policy: merge the objects / fields through which it matches. Its settings are
  // read once, not with each of them: a big group brings the same policy many times.
  const pols = new Map();
  for (const { origin, via, field, hits, ...rest } of usedBy) {
    const k = keyOf(rest);
    if (!pols.has(k)) pols.set(k, { ...rest, matches: [], met: new Set() });
    const p = pols.get(k);
    hits.forEach((h) => p.met.add(h.cond));
    const wanted = hits.filter((h) => !h.not);
    if (wanted.length) p.matches.push({ origin, field, via, hits: texts(wanted) });
  }
  if (pols.size) for (const r of await settingsOf(db, [...pols.values()])) Object.assign(pols.get(keyOf(r)), r);
  // Conditions joined by AND without an address to look for (only ports, or things to leave
  // out) can be met by policies that use none of the objects found.
  const open = groups.filter((g) => g.every((i) => conditions[i].not || conditions[i].field === 'port'));
  const ids = !open.length ? [...new Set([...pols.values()].map((p) => p.snapshot_id))]
    : (await db.query(`SELECT id FROM ${snaps} WHERE $1::int[] IS NULL OR device_id = ANY($1)`, [only])).rows.map((r) => r.id);
  const services = ports.length && ids.length ? await servicesFor(db, ports, ids, broaderPorts) : new Map();
  if (skipServices.length || noAnyPort) {
    for (const [key, names] of services) {
      for (const [name, found] of names) {
        names.set(name, found.map((s) => ([s.origin, ...s.via, name].some((n) => ignoreService(key, n)) ? { ...s, hits: s.hits.filter((h) => h.not) } : s))
          .filter((s) => s.hits.length));
      }
    }
  }
  if (open.length) {
    // Policies with one of the ports are enough when each of those groups asks for a port.
    const asked = open.map((g) => g.filter((i) => !conditions[i].not));
    const byPort = asked.every((g) => g.length) && new Set(asked.flat());
    const keys = byPort && [...services].map(([k, names]) => ({ sid: Number(k.split('|')[0]), vdom: k.slice(k.indexOf('|') + 1),
      names: [...names].filter(([, found]) => found.some((s) => s.hits.some((h) => byPort.has(h.cond)))).map(([name]) => name) }));
    const { rows } = await db.query(`
      SELECT p.snapshot_id, p.vdom, p.policyid::text AS ref_id, p.seq, p.service, p.action, p.status FROM firewall_policies p ${keys
        ? 'JOIN jsonb_to_recordset($1::jsonb) AS k(sid int, vdom text, names text[]) ON p.snapshot_id = k.sid AND p.vdom = k.vdom AND p.service && k.names'
        : 'WHERE p.snapshot_id = ANY($1)'}`, [keys ? JSON.stringify(keys) : ids]);
    for (const p of rows) {
      const k = keyOf(p);
      if (!pols.has(k)) pols.set(k, { ...p, matches: [], met: new Set(), brief: true });
    }
  }
  if (ports.length) {
    for (const p of pols.values()) {
      for (const { hits, ...m } of serviceMatches(p, services)) {
        hits.forEach((h) => p.met.add(h.cond));
        const wanted = hits.filter((h) => !h.not);
        if (wanted.length) p.matches.push({ ...m, hits: texts(wanted) });
      }
    }
  }
  let policies = [...pols.values()].filter((p) => groups.some((g) => g.every((i) => p.met.has(i) !== conditions[i].not)))
    .sort((a, b) => a.snapshot_id - b.snapshot_id || (a.vdom < b.vdom ? -1 : a.vdom > b.vdom ? 1 : a.seq - b.seq));
  if (pairs) {
    const { rows } = await db.query('SELECT id, device_id FROM snapshots WHERE id = ANY($1)', [[...new Set(policies.map((p) => p.snapshot_id))]]);
    const device = new Map(rows.map((r) => [r.id, r.device_id]));
    policies = policies.filter((p) => pairs.has(`${device.get(p.snapshot_id)}|${p.vdom.toLowerCase()}`));
  }
  policies = policies.filter((p) => (!vdom || p.vdom.toLowerCase() === vdom) && (!action || (p.action || 'deny') === action)
    && (!status || (p.status || 'enable') === status));
  // Not in what is ignored, which counts as if it were not there.
  const hasText = (p) => !text || [p.ref_id, p.policy_name, p.comments, p.srcintf, p.dstintf, (p.service || []).filter((x) => !p.ignoredServices?.includes(x)), p.matches.map((m) => [m.origin, m.via]),
    [p.srcaddr, p.dstaddr].map((l) => (l || []).filter((x) => !p.ignored?.includes(x)))].flat(3).some((x) => x && String(x).toLowerCase().includes(text));
  let leftOut = 0;
  if (policies.length && (skip.length || noGroups || noFeeds || skipServices.length || noAnyPort)) {
    const found = await ignoredIn(db, policies, (name, kind, r) => (r.field === 'service' ? ignoreService(`${r.snapshot_id}|${r.vdom}`, name) : (noGroups && kind === 'addrgrp') || (noFeeds && kind === 'external') || ignore(name)));
    const of = (p) => found.get(`${p.snapshot_id}|${p.vdom}|${p.ref_id}`);
    const kept = policies.filter((p) => !of(p)?.empty);
    leftOut = policies.length - kept.length;
    policies = kept.map((p) => ({ ...p, ignored: [...of(p)?.names || []], ignoredServices: [...of(p)?.services || []] }));
  }
  // The rest of the settings of those read only in part, a batch at a time.
  const brief = policies.filter((p) => p.brief);
  const full = new Map();
  for (let i = 0; i < brief.length; i += MAX_POLICIES) {
    if (full.size >= MAX_POLICIES) { truncated = true; break; }
    const few = brief.slice(i, i + MAX_POLICIES);
    const known = new Map(few.map((p) => [keyOf(p), p]));
    for (const r of await settingsOf(db, few)) {
      const { matches, ignored: names, ignoredServices } = known.get(keyOf(r));
      const p = { ...r, ref_type: 'policy', matches, ignored: names, ignoredServices };
      if (hasText(p)) full.set(keyOf(p), p);
    }
  }
  policies = policies.map((p) => (p.brief ? full.get(keyOf(p)) : hasText(p) && p)).filter(Boolean);
  policies = policies.map(({ met, ...p }) => p);

  // Group everything per snapshot (device).
  const bySnap = new Map();
  const add = (kind) => ({ snapshot_id: id, ...r }) => {
    if (!bySnap.has(id)) bySnap.set(id, { objects: [], policies: [] });
    bySnap.get(id)[kind].push(r);
  };
  const withPolicy = withPolicies && new Set(policies.map((p) => p.snapshot_id));
  const listed = withPolicy ? shown.filter((o) => withPolicy.has(o.snapshot_id)) : shown;
  listed.forEach(add('objects'));
  policies.forEach(add('policies'));
  const { rows: meta } = bySnap.size ? await db.query(`
    SELECT s.id, s.backup_file, s.taken_at, d.hostname, d.model FROM snapshots s JOIN devices d ON d.id = s.device_id
    WHERE s.id = ANY($1) ORDER BY d.hostname, s.taken_at DESC`, [[...bySnap.keys()]]) : { rows: [] };
  const devices = meta.map((m) => ({
    snapshotId: m.id, hostname: m.hostname, model: m.model, backupFile: m.backup_file, takenAt: m.taken_at, ...bySnap.get(m.id),
  }));

  return {
    conditions: conditions.map(({ terms: list, ...c }) => ({ ...c, values: list.map((x) => x.text) })),
    hostnames, filters, ignored: [...ignored].sort(), leftOut, broader, broaderPorts, scope: all ? 'all' : 'latest', truncated,
    totals: { devices: devices.length, objects: listed.filter((o) => o.kind === 'address').length, feedEntries: listed.filter((o) => o.kind === 'external').length, policies: policies.length },
    devices,
  };
}

module.exports = { lookup, parseQuery };
