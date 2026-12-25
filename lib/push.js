// Creates / updates firewall objects over the FortiGate CMDB API: addresses, address
// groups, custom services, service groups, external connectors (threat feeds), policies,
// administrators and REST API administrators.
// Every push is appended to data/push-log.jsonl.
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const net = require('node:net');
const { request, backupConfig, testConnection } = require('./fortigate');
const { safeUrl, TYPES: FEED_TYPES } = require('./threatfeeds');

const LOG_FILE = path.join(__dirname, '..', 'data', 'push-log.jsonl');

// ---------- input helpers ----------
const str = (v) => String(v ?? '').trim();

function objName(v, what = 'Name') {
  const s = str(v);
  if (!s) throw new Error(`${what} is required`);
  if (s.length > 79) throw new Error(`${what} is longer than 79 characters`);
  if (/["\\]/.test(s)) throw new Error(`${what} must not contain " or \\`);
  // In a URL these mean the table itself: deleting ".." could empty it.
  if (s === '.' || s === '..') throw new Error(`${what} must not be "${s}"`);
  return s;
}

// Lists arrive as arrays (UI) or comma / newline separated strings. Names may contain spaces.
function names(v, what, required = true) {
  const list = (Array.isArray(v) ? v : str(v).split(/[,\n]/)).map(str).filter(Boolean);
  if (required && !list.length) throw new Error(`${what}: at least one entry is required`);
  return [...new Set(list)].map((name) => ({ name: objName(name, what) }));
}

const IPV4 = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/;

function ip(v, what) {
  const s = str(v);
  if (!IPV4.test(s)) throw new Error(`${what}: invalid IPv4 address "${s}"`);
  return s;
}

// "10.1.0.0/16", "10.1.0.0 255.255.0.0" or a bare host IP -> "10.1.0.0 255.255.0.0".
function subnet(v) {
  const [addr, mask = '32', extra] = str(v).split(/\s*\/\s*|\s+/);
  if (extra !== undefined) throw new Error(`Subnet: cannot parse "${str(v)}"`);
  ip(addr, 'Subnet');
  if (/^\d{1,2}$/.test(mask)) {
    const bits = Number(mask);
    if (bits > 32) throw new Error(`Subnet: invalid prefix length /${bits}`);
    const n = bits ? (~0 << (32 - bits)) >>> 0 : 0;
    return `${addr} ${[24, 16, 8, 0].map((s) => (n >>> s) & 255).join('.')}`;
  }
  ip(mask, 'Subnet mask');
  if (!/^1*0*$/.test(mask.split('.').map((o) => Number(o).toString(2).padStart(8, '0')).join(''))) throw new Error(`Subnet: the mask ${mask} has holes`);
  return `${addr} ${mask}`;
}

// "10.1.0.0 255.255.0.0" -> "10.1.0.0/16" (a host without "/32"); null for the unset 0.0.0.0.
function cidr(v) {
  const [addr, mask = '255.255.255.255'] = str(v).split(/\s+/);
  if (!IPV4.test(addr) || !IPV4.test(mask) || (addr === '0.0.0.0' && mask === '0.0.0.0')) return null;
  const bits = mask.split('.').reduce((n, o) => n + Number(o).toString(2).replaceAll('0', '').length, 0);
  return bits === 32 ? addr : `${addr}/${bits}`;
}

// A trusted host of a REST API administrator, which also takes IPv6.
function apiHost(v, i) {
  const s = str(v);
  if (!s.includes(':')) return { id: i + 1, type: 'ipv4-trusthost', 'ipv4-trusthost': network(subnet(s)) };
  const [addr, bits = '128', extra] = s.split('/');
  if (!net.isIPv6(addr) || !/^\d{1,3}$/.test(bits) || Number(bits) > 128 || extra !== undefined) throw new Error(`Trusted hosts: invalid IPv6 address "${s}"`);
  return { id: i + 1, type: 'ipv6-trusthost', 'ipv6-trusthost': `${addr.toLowerCase()}/${Number(bits)}` };
}
const apiHostValue = (h) => (h.type === 'ipv6-trusthost' ? str(h['ipv6-trusthost']) : network(str(h['ipv4-trusthost'])));

// "443 8080-8090 1000:2000" (dst[-dst][:src[-src]]), space or comma separated.
function portRange(v, what) {
  const tokens = str(v).split(/[\s,]+/).filter(Boolean);
  for (const t of tokens) {
    const m = t.match(/^(\d+)(?:-(\d+))?(?::(\d+)(?:-(\d+))?)?$/);
    if (!m || m.slice(1).some((p) => p !== undefined && (+p < 0 || +p > 65535))) {
      throw new Error(`${what}: invalid port range "${t}"`);
    }
  }
  return tokens.join(' ');
}

const pick = (v, allowed, what) => {
  const s = str(v) || allowed[0];
  if (!allowed.includes(s)) throw new Error(`${what} must be one of: ${allowed.join(', ')}`);
  return s;
};
const onOff = (v) => (v === true || v === 'enable' ? 'enable' : 'disable');
const withComment = (body, key, v) => (str(v) ? { ...body, [key]: str(v).slice(0, 1023) } : body);

const memberNames = (e) => (Array.isArray(e.member) ? e.member : []).map((m) => str(m?.name)).filter(Boolean);

function parsedUrl(s) {
  try {
    return new URL(s);
  } catch {
    return null;
  }
}
function userInUrl(s) {
  const { username } = parsedUrl(s);
  try {
    return decodeURIComponent(username);
  } catch {
    return username;
  }
}

const DAYS = ['sunday', 'monday', 'tuesday', 'wednesday', 'thursday', 'friday', 'saturday'];

// ---------- object types ----------
// path: CMDB table. key: the field identifying an entry (policies are matched by name).
// global: not per VDOM, pushed once per firewall. globalScope: a global type whose table also
// exists in every VDOM: requests name the global scope, or the caller asks for `scope: 'vdom'`
// to work with the entries of the VDOMs themselves.
// secret: body fields never logged or echoed.
// guard: checks an entry before an update or a delete. Throws when it must not be touched, and
// returns true for the account Ravelin itself uses.
// list: the member field an "append" push adds to instead of replacing.
// read: an entry of the device as form data, for listing and editing; `locked` says why an
// entry is shown but cannot be edited here (a kind of object this form does not cover).
const TYPES = {
  address: {
    label: 'Address',
    path: 'firewall/address',
    build(d) {
      const type = pick(d.type, ['ipmask', 'iprange', 'fqdn'], 'Type');
      let body = { name: objName(d.name), type };
      if (type === 'ipmask') body.subnet = subnet(d.subnet);
      if (type === 'iprange') Object.assign(body, { 'start-ip': ip(d['start-ip'], 'Start IP'), 'end-ip': ip(d['end-ip'], 'End IP') });
      if (type === 'fqdn') {
        body.fqdn = str(d.fqdn);
        if (!/^[a-zA-Z0-9*]([a-zA-Z0-9.*-]*[a-zA-Z0-9])?$/.test(body.fqdn)) throw new Error('FQDN is invalid');
      }
      if (str(d['associated-interface'])) body['associated-interface'] = objName(d['associated-interface'], 'Interface');
      return withComment(body, 'comment', d.comment);
    },
    read(e) {
      const type = str(e.type) || 'ipmask';
      return {
        name: str(e.name),
        type,
        subnet: type === 'ipmask' ? cidr(e.subnet) ?? '0.0.0.0/0' : '',
        'start-ip': str(e['start-ip']),
        'end-ip': str(e['end-ip']),
        fqdn: str(e.fqdn),
        'associated-interface': str(e['associated-interface']),
        comment: str(e.comment),
        ...(!['ipmask', 'iprange', 'fqdn'].includes(type) && { locked: `${type} addresses cannot be edited here` }),
      };
    },
  },
  addrgrp: {
    label: 'Address group',
    path: 'firewall/addrgrp',
    list: 'member',
    build: (d) => withComment({ name: objName(d.name), member: names(d.member, 'Members') }, 'comment', d.comment),
    read: (e) => ({ name: str(e.name), member: memberNames(e), comment: str(e.comment) }),
  },
  service: {
    label: 'Service',
    path: 'firewall.service/custom',
    build(d) {
      const protocol = pick(d.protocol, ['TCP/UDP/SCTP', 'ICMP', 'IP'], 'Protocol');
      let body = { name: objName(d.name), protocol };
      if (protocol === 'TCP/UDP/SCTP') {
        for (const p of ['tcp', 'udp', 'sctp']) {
          const r = portRange(d[`${p}-portrange`], `${p.toUpperCase()} ports`);
          if (r) body[`${p}-portrange`] = r;
        }
        if (!body['tcp-portrange'] && !body['udp-portrange'] && !body['sctp-portrange']) {
          throw new Error('Enter at least one TCP, UDP or SCTP port range');
        }
      }
      if (protocol === 'ICMP' && str(d.icmptype) !== '') {
        const t = Number(d.icmptype);
        if (!Number.isInteger(t) || t < 0 || t > 255) throw new Error('ICMP type must be 0-255');
        body.icmptype = t;
      }
      if (protocol === 'IP') {
        const n = Number(d['protocol-number']);
        if (!Number.isInteger(n) || n < 0 || n > 254) throw new Error('Protocol number must be 0-254');
        body['protocol-number'] = n;
      }
      if (str(d.category)) body.category = objName(d.category, 'Category');
      return withComment(body, 'comment', d.comment);
    },
    read(e) {
      const protocol = str(e.protocol);
      return {
        name: str(e.name),
        protocol,
        'tcp-portrange': str(e['tcp-portrange']),
        'udp-portrange': str(e['udp-portrange']),
        'sctp-portrange': str(e['sctp-portrange']),
        icmptype: e.icmptype === '' || e.icmptype == null ? '' : String(e.icmptype),
        'protocol-number': str(e['protocol-number']),
        category: str(e.category),
        comment: str(e.comment),
        ...(!['TCP/UDP/SCTP', 'ICMP', 'IP'].includes(protocol) && { locked: `${protocol || 'This'} services cannot be edited here` }),
      };
    },
  },
  servicegrp: {
    label: 'Service group',
    path: 'firewall.service/group',
    list: 'member',
    build: (d) => withComment({ name: objName(d.name), member: names(d.member, 'Members') }, 'comment', d.comment),
    read: (e) => ({ name: str(e.name), member: memberNames(e), comment: str(e.comment) }),
  },
  schedule: {
    label: 'Recurring schedule',
    path: 'firewall.schedule/recurring',
    build(d) {
      const picked = (Array.isArray(d.day) ? d.day : str(d.day).split(/[\s,]+/)).map((x) => str(x).toLowerCase()).filter(Boolean);
      const bad = picked.find((x) => !DAYS.includes(x));
      if (bad) throw new Error(`Days: unknown day "${bad}"`);
      if (!picked.length) throw new Error('Days: pick at least one day');
      const time = (v, what) => {
        const s = str(v) || '00:00';
        if (!/^([01]\d|2[0-3]):[0-5]\d$/.test(s)) throw new Error(`${what} must be HH:MM`);
        return s;
      };
      return { name: objName(d.name), day: DAYS.filter((x) => picked.includes(x)).join(' '), start: time(d.start, 'Start time'), end: time(d.end, 'Stop time') };
    },
    read: (e) => ({
      name: str(e.name),
      day: str(e.day).split(/\s+/).filter((x) => DAYS.includes(x)),
      start: str(e.start).slice(0, 5),
      end: str(e.end).slice(0, 5),
    }),
  },
  schedonce: {
    label: 'One-time schedule',
    path: 'firewall.schedule/onetime',
    build(d) {
      // "2026-11-17T08:30" (datetime-local) -> "08:30 2026/11/17".
      const at = (v, what) => {
        const m = str(v).match(/^(\d{4})-(\d\d)-(\d\d)[T ]([01]\d|2[0-3]):([0-5]\d)/);
        if (!m) throw new Error(`${what}: pick a date and time`);
        return { sort: m.slice(1).join(''), text: `${m[4]}:${m[5]} ${m[1]}/${m[2]}/${m[3]}` };
      };
      const start = at(d.start, 'Start');
      const end = at(d.end, 'End');
      if (end.sort <= start.sort) throw new Error('End must be after Start');
      return { name: objName(d.name), start: start.text, end: end.text };
    },
    // "08:30 2026/11/17" -> "2026-11-17T08:30".
    read(e) {
      const at = (v) => {
        const m = str(v).match(/^(\d\d):(\d\d) (\d{4})\/(\d\d)\/(\d\d)$/);
        return m ? `${m[3]}-${m[4]}-${m[5]}T${m[1]}:${m[2]}` : '';
      };
      return { name: str(e.name), start: at(e.start), end: at(e.end) };
    },
  },
  admin: {
    label: 'Administrator',
    path: 'system/admin',
    global: true,
    secret: ['password'],
    // ctx.vdoms: the VDOMs ticked for the firewall, which the administrator gets access to.
    build(d, ctx = {}) {
      const kind = pick(d.kind, ['local', 'remote'], 'Type');
      const name = objName(d.name, 'Username');
      if (name.length > 64 || /\s/.test(name)) throw new Error('Username: at most 64 characters, no spaces');
      const profile = objName(d.accprofile, 'Administrator profile');
      let body = { name, accprofile: profile };
      const password = String(d.password ?? '');
      if (password && password.length < 8) throw new Error('Password: at least 8 characters');
      if (password) body.password = password;
      if (kind === 'local') {
        Object.assign(body, { 'remote-auth': 'disable', 'force-password-change': onOff(d['force-password-change']) });
      } else {
        Object.assign(body, { 'remote-auth': 'enable', 'remote-group': objName(d['remote-group'], 'Remote user group'), wildcard: onOff(d.wildcard) });
        if (body.wildcard === 'enable') delete body.password;
      }
      // With one trusted host set, the unused slots are cleared so an update replaces the list.
      const hosts = str(d.trusthost).split(/[,;\n]+/).map(str).filter(Boolean);
      if (hosts.length > 10) throw new Error('Trusted hosts: at most 10');
      if (hosts.length) for (let i = 0; i < 10; i++) body[`trusthost${i + 1}`] = hosts[i] ? subnet(hosts[i]) : '0.0.0.0 0.0.0.0';
      if (!/^super_admin/.test(profile) && ctx.vdoms?.length) body.vdom = ctx.vdoms.map((v) => ({ name: v }));
      return withComment(body, 'comments', d.comments);
    },
    // An entry of the device as form data (the password cannot be read back).
    read(e) {
      const hosts = [];
      for (let i = 1; i <= 10; i++) if (cidr(e[`trusthost${i}`])) hosts.push(cidr(e[`trusthost${i}`]));
      return {
        name: str(e.name),
        kind: e['remote-auth'] === 'enable' ? 'remote' : 'local',
        'remote-group': str(e['remote-group']),
        wildcard: e.wildcard === 'enable',
        accprofile: str(e.accprofile),
        'force-password-change': e['force-password-change'] === 'enable',
        trusthost: hosts.join(', '),
        comments: str(e.comments),
        vdoms: (Array.isArray(e.vdom) ? e.vdom : []).map((v) => str(v?.name)).filter(Boolean),
      };
    },
    // Deleting the last full administrator would lock everyone out of the firewall.
    canDelete(name, list) {
      const me = list.find((a) => a.name === name);
      if (!me) throw new Error(`Administrator "${name}" does not exist here`);
      if (me.accprofile === 'super_admin' && !list.some((a) => a.name !== name && a.accprofile === 'super_admin')) {
        throw new Error(`"${name}" is the only super_admin account on this firewall, so it is not deleted`);
      }
    },
    // An update may leave the password as it is; a new account must get one.
    onCreate(body) {
      if (!body.password && body.wildcard !== 'enable') throw new Error(`Administrator "${body.name}" does not exist here yet: enter a password to create it`);
    },
  },
  apiuser: {
    label: 'API administrator',
    path: 'system/api-user',
    global: true,
    build(d, ctx = {}) {
      const name = objName(d.name, 'Username');
      if (name.length > 35) throw new Error('Username is longer than 35 characters');
      const profile = objName(d.accprofile, 'Administrator profile');
      const body = { name, accprofile: profile };
      // The list replaces the stored one. An empty one is not sent: an update must not open an
      // account to every address because the field was left empty.
      const hosts = str(d.trusthost).split(/[,;\n]+/).map(str).filter(Boolean);
      if (hosts.length) body.trusthost = hosts.map(apiHost);
      if (profile !== 'super_admin' && ctx.vdoms?.length) body.vdom = ctx.vdoms.map((v) => ({ name: v }));
      if (str(d.comments)) body.comments = str(d.comments).slice(0, 255);
      return body;
    },
    // The API key is never read.
    read(e) {
      const hosts = (Array.isArray(e.trusthost) ? e.trusthost : [])
        .map((h) => (h.type === 'ipv6-trusthost' ? str(h['ipv6-trusthost']).replace(/^::\/0$/, '') : cidr(h['ipv4-trusthost']))).filter(Boolean);
      return {
        name: str(e.name),
        accprofile: str(e.accprofile),
        trusthost: hosts.join(', '),
        comments: str(e.comments),
        vdoms: (Array.isArray(e.vdom) ? e.vdom : []).map((v) => str(v?.name)).filter(Boolean),
      };
    },
    // Without its own account, or with another key, Ravelin is locked out of the firewall. Its
    // settings can be edited, with a warning in the preview.
    async guard(fw, name, editOnly) {
      const own = await ownApiUser(fw) === name;
      if (own && !editOnly) throw new Error(`"${name}" is the account Ravelin itself uses on this firewall, so it is not deleted and its key is not replaced here: do it on the firewall`);
      return own;
    },
  },
  feed: {
    label: 'External connector',
    path: 'system/external-resource',
    global: true,
    globalScope: true,
    secret: ['password'],
    build(d) {
      const type = pick(d.type, Object.keys(FEED_TYPES), 'Type');
      const name = objName(d.name);
      if (name.length > 35) throw new Error('Name is longer than 35 characters');
      if (name === 'g-') throw new Error('Name: enter a name after g-');
      const resource = str(d.resource);
      if (!/^(https?|stix):\/\/[^\s"\\]+$/i.test(resource) || !parsedUrl(resource)) throw new Error('URL must start with http://, https:// or stix://, without spaces');
      if (resource.length > 511) throw new Error('URL is longer than 511 characters');
      if (safeUrl(resource).inUrl) throw new Error('URL: enter the username and password in their own fields, not in the URL');
      const rate = Number(str(d['refresh-rate']) || 5);
      if (!Number.isInteger(rate) || rate < 1 || rate > 43200) throw new Error('Refresh rate must be 1-43200 minutes');
      const body = { name, type, status: onOff(d.status), resource, 'refresh-rate': rate };
      if (type === 'category' || type === 'domain') {
        body.category = Number(d.category);
        if (!Number.isInteger(body.category) || body.category < 192 || body.category > 221) throw new Error('Category number must be 192-221');
      }
      body['server-identity-check'] = pick(d['server-identity-check'], ['full', 'basic', 'none'], 'Certificate check');
      body.username = str(d.username);
      if (body.username.length > 64) throw new Error('Username is longer than 64 characters');
      const password = String(d.password ?? '');
      if (password && !body.username) throw new Error('Username is required with a password');
      // Without a username the login is removed; without a password an update keeps the stored one.
      if (password || !body.username) body.password = password;
      body.comments = str(d.comments).slice(0, 255);
      return body;
    },
    // The stored password is never read; one inside the URL is left out.
    read(e) {
      const type = str(e.type) || 'category';
      const method = str(e['update-method']) || 'feed';
      const { url, inUrl } = safeUrl(str(e.resource));
      return {
        name: str(e.name),
        type,
        resource: url,
        category: Number(e.category) ? String(e.category) : '',
        'refresh-rate': str(e['refresh-rate']),
        'server-identity-check': str(e['server-identity-check']) || 'none',
        username: str(e.username) || (inUrl ? userInUrl(str(e.resource)) : ''),
        comments: str(e.comments),
        status: e.status !== 'disable',
        ...(!FEED_TYPES[type] ? { locked: `${type} connectors cannot be edited here` }
          : method !== 'feed' && { locked: 'Its entries are sent to the firewall, not downloaded: it cannot be edited here' }),
      };
    },
    onCreate(body, vdom) {
      // With VDOMs, FortiOS only takes a global feed whose name starts with g-.
      if (vdom === 'global' && !/^g-/.test(body.name)) throw new Error(`This firewall uses VDOMs: the name of a global connector must start with g- (g-${body.name})`);
      if (body.username && !body.password) throw new Error(`External connector "${body.name}" does not exist here yet: enter its password to create it`);
      for (const k of ['username', 'password']) if (!body[k]) delete body[k];
    },
    onUpdate(body, e) {
      const now = this.read(e);
      if (now.locked) throw new Error(now.locked);
      if (body.password || !body.username) return;
      if (safeUrl(str(e.resource)).inUrl) throw new Error('The URL on this firewall has the password in it: enter the password so it is not lost');
      if (!str(e.username)) throw new Error('This firewall has no login for it yet: enter the password');
    },
  },
  policy: {
    label: 'Policy',
    path: 'firewall/policy',
    build(d) {
      const action = pick(d.action, ['accept', 'deny'], 'Action');
      let body = {
        ...(str(d.name) && { name: objName(d.name) }),
        srcintf: names(d.srcintf, 'Incoming interface'),
        dstintf: names(d.dstintf, 'Outgoing interface'),
        srcaddr: names(d.srcaddr, 'Source'),
        dstaddr: names(d.dstaddr, 'Destination'),
        service: names(d.service, 'Service'),
        action,
        schedule: str(d.schedule) || 'always',
        logtraffic: pick(d.logtraffic, ['all', 'utm', 'disable'], 'Log traffic'),
        status: onOff(d.status),
      };
      if (action === 'accept') body.nat = onOff(d.nat);
      return withComment(body, 'comments', d.comments);
    },
  },
};

// Optional policy placement: move the new policy above this policy ID.
function placement(type, d) {
  if (type !== 'policy' || !str(d.before)) return null;
  const id = Number(d.before);
  if (!Number.isInteger(id) || id < 1) throw new Error('"Place before policy ID" must be a policy ID');
  return id;
}

// Whether a type goes once to each firewall (see `global` above) with the scope asked for.
const isGlobal = (t, scope) => !!t.global && !(t.globalScope && scope === 'vdom');

function buildPayload(type, data, ctx) {
  const t = TYPES[type];
  if (!t) throw new Error(`Unknown object type "${type}"`);
  return { path: t.path, body: t.build(data || {}, ctx), before: placement(type, data || {}) };
}

// The body without its secrets, for logs and for what goes back to the browser.
function redact(type, body) {
  const out = { ...body };
  for (const k of TYPES[type].secret || []) if (out[k]) out[k] = '********';
  return out;
}

function vdomName(v) {
  const s = str(v) || 'root';
  if (!/^[\w.-]{1,31}$/.test(s)) throw new Error('Invalid VDOM name');
  return s;
}

// ---------- FortiGate CMDB calls ----------
const ERRORS = {
  '-3': 'entry not found',
  '-5': 'an entry with this name already exists',
  '-651': 'invalid value (check object names, interfaces and ranges)',
};

// The JSON of an answer. "OK" or a gateway error without it (a login page, a proxy in between)
// does not say what was done, so it counts as no answer.
function answerOf(res) {
  try {
    return JSON.parse(res.body.toString('utf8')) || {};
  } catch {
    if (res.status === 200 || [502, 503, 504].includes(res.status)) throw new Error(`HTTP ${res.status} with an answer that is not from FortiOS`);
    return {};
  }
}

// `vdom` 'global' is the global scope of a firewall with VDOMs. It needs scope=global: FortiOS
// ignores global=1 without an error and works in the VDOM of the API admin (seen on 7.4.13).
async function cmdb(fw, method, p, vdom, { query = '', body } = {}) {
  const scope = vdom === 'global' ? 'scope=global' : `vdom=${encodeURIComponent(vdom)}`;
  const res = await request(fw, method, `/api/v2/cmdb/${p}?${scope}${query}`, body);
  let json = answerOf(res);
  if (Array.isArray(json)) json = json.find((x) => x?.status === 'error') || json[0] || {};
  // The CLI error can quote the value it did not like.
  if (body?.password && json.cli_error) json.cli_error = String(json.cli_error).replaceAll(body.password, '********');
  return { status: res.status, json };
}

// Where a global entry lives: the global scope, or root on a firewall without VDOMs.
async function globalScope(fw) {
  const r = await cmdb(fw, 'GET', 'system/global', 'root', { query: '&format=vdom-mode' });
  if (r.status !== 200) throw new Error(`Could not read whether it uses VDOMs: ${cmdbError(r).message}`);
  const g = Array.isArray(r.json.results) ? r.json.results[0] : r.json.results;
  return /^(multi|split)-vdom$/.test(g?.['vdom-mode']) ? 'global' : 'root';
}

function cmdbError(r) {
  if (r.status === 401) return new Error('HTTP 401: Unauthorized - check the API key and trusted hosts');
  if (r.status === 403) return new Error('HTTP 403: Forbidden - the API admin profile needs read-write access to this part of the configuration (Firewall for policies and objects, System for administrators, Security Fabric for external connectors) and to this VDOM');
  const j = r.json || {};
  const detail = j.cli_error || ERRORS[j.error] || (j.error != null ? `FortiOS error ${j.error}` : '');
  return new Error(`HTTP ${r.status}${detail ? `: ${String(detail).trim()}` : ''}`);
}

// ---------- changes without an answer ----------
// A firewall can apply a change and never answer (seen with administrators). The change is not
// sent again: what the firewall has now decides whether it worked.
const CONFIRM_TRIES = 3;
const CONFIRM_WAIT_MS = 2000;

// "10.0.67.0 255.255.254.0" -> "10.0.66.0 255.255.254.0", which is how FortiOS keeps it.
function network(v) {
  const [addr, mask, extra] = v.split(' ');
  if (extra !== undefined || !IPV4.test(addr) || !IPV4.test(mask || '')) return v;
  const m = mask.split('.');
  return `${addr.split('.').map((o, i) => o & m[i]).join('.')} ${mask}`;
}

// A setting in a form in which the pushed and the stored value can be compared.
function comparable(k, v) {
  if (Array.isArray(v)) return v.map((x) => (x?.type?.endsWith?.('-trusthost') ? apiHostValue(x) : str(x?.name ?? x))).sort().join('\n');
  if (k.endsWith('-portrange')) return str(v).split(/\s+/).map((t) => t.replace(/(^|:)(\d+)-\2(?=:|$)/g, '$1$2')).sort().join(' ');
  if (k === 'day') return str(v).split(/\s+/).sort().join(' ');
  return network(str(v));
}

// Names of the pushed settings that the entry on the firewall does not have.
const differences = (body, entry) => Object.keys(body).filter((k) => comparable(k, body[k]) !== comparable(k, entry[k]));

// After a change that got no answer (`err`): a note when the firewall has it, else an error
// that says what is known. `key` is the entry to read, or a function that finds it.
async function confirmWrite(fw, type, vdom, key, body, err) {
  const t = TYPES[type];
  const secrets = (t.secret || []).filter((k) => body[k]);
  const visible = Object.fromEntries(Object.entries(body).filter(([k]) => !secrets.includes(k)));
  let differ = null;
  for (let i = 0; i < CONFIRM_TRIES; i++) {
    if (i) await new Promise((r) => setTimeout(r, CONFIRM_WAIT_MS));
    try {
      const id = typeof key === 'function' ? await key() : key;
      const r = id == null ? { status: 404 } : await cmdb(fw, 'GET', `${t.path}/${encodeURIComponent(id)}`, vdom);
      const entry = r.status === 200 && r.json.results?.[0];
      if (!entry && r.status !== 404) continue;
      differ = entry ? differences(visible, entry) : ['it does not exist'];
      if (differ.length) continue;
      if (secrets.length) throw Object.assign(new Error(`The firewall did not answer (${err.message}). Its settings match what was pushed, but a password cannot be read back: check that the new one works.`), { final: true });
      return { key: id, note: `the firewall did not answer (${err.message}), but it has these settings` };
    } catch (e) {
      if (e.final) throw e;
    }
  }
  if (!differ) throw new Error(`The firewall did not answer (${err.message}) and could not be read afterwards: the change may have been applied, check it on the firewall`);
  throw new Error(`The firewall did not answer (${err.message}) and does not have the change (${differ.join(', ')})`);
}

// Returns the key (name / policy ID) of the existing entry, or null.
async function findExisting(fw, type, vdom, body) {
  const { path: p } = TYPES[type];
  if (type === 'policy') {
    if (!body.name) return null;
    // The filter ignores upper and lower case, and a comma in it means "or": it only makes the
    // list shorter, and is left out for a name it could misread.
    const filter = /^[\w .-]+$/.test(body.name) ? `&filter=name==${encodeURIComponent(body.name)}` : '';
    const r = await cmdb(fw, 'GET', p, vdom, { query: `${filter}&format=policyid|name` });
    if (r.status !== 200) throw cmdbError(r);
    return (r.json.results || []).find((x) => x.name === body.name)?.policyid ?? null;
  }
  const r = await cmdb(fw, 'GET', `${p}/${encodeURIComponent(body.name)}`, vdom, { query: '&format=name' });
  if (r.status === 404) return null;
  if (r.status !== 200) throw cmdbError(r);
  return r.json.results?.length ? body.name : null;
}

// The members a group has today, as [{ name }].
async function currentList(fw, type, vdom, name) {
  const { path: p, list } = TYPES[type];
  const r = await cmdb(fw, 'GET', `${p}/${encodeURIComponent(name)}`, vdom, { query: `&format=name|${list}` });
  if (r.status !== 200) throw cmdbError(r);
  // An update replaces the list, so one that was not read must not pass as an empty one.
  const have = r.json.results?.[0]?.[list];
  if (!Array.isArray(have)) throw new Error(`The members of "${name}" could not be read, so nothing was changed`);
  return have.map((m) => ({ name: m.name })).filter((m) => m.name);
}

// ---------- password of an existing administrator ----------
// FortiOS answers 403 to a normal update that carries the password of an existing account.
// It is changed with its own request, which needs the current password, or by deleting the
// account and creating it again.

// The settings a replaced account keeps, besides the ones in the form.
const ADMIN_KEEP = ['accprofile', 'vdom', 'comments', 'remote-auth', 'remote-group', 'wildcard', 'peer-auth', 'peer-group',
  'accprofile-override', 'vdom-override', 'schedule', 'two-factor', 'two-factor-authentication', 'two-factor-notification',
  'fortitoken', 'email-to', 'sms-server', 'sms-custom-server', 'sms-phone', 'guest-auth', 'guest-usergroups',
  'ssh-public-key1', 'ssh-public-key2', 'ssh-public-key3', 'ssh-certificate',
  ...Array.from({ length: 10 }, (_, i) => [`trusthost${i + 1}`, `ip6-trusthost${i + 1}`]).flat()];

const refused = (r) => r.status !== 200 || r.json.status === 'error';

async function monitor(fw, method, p, body) {
  const res = await request(fw, method, `/api/v2/monitor/system/${p}`, body);
  return { status: res.status, json: answerOf(res) };
}

// The open sessions of an administrator. FortiOS does not delete one who is logged in.
async function adminSessions(fw, name) {
  const r = await monitor(fw, 'GET', 'current-admins');
  if (refused(r) || !Array.isArray(r.json.results)) throw new Error(`The logged-in administrators could not be read (HTTP ${r.status})`);
  return r.json.results.filter((s) => s.admin === name);
}

async function closeSessions(fw, name) {
  const open = await adminSessions(fw, name);
  if (!open.length) return;
  const r = await monitor(fw, 'POST', 'disconnect-admins/select', { admins: open.map(({ id, method }) => ({ id, method })) });
  if (refused(r)) throw new Error(`"${name}" is logged in and the firewall refused to close its sessions (HTTP ${r.status}): log it out on the firewall and push again`);
}

async function changePassword(fw, name, oldPassword, password) {
  const send = (p) => monitor(fw, 'POST', p, { mkey: name, old_password: oldPassword, new_password: password });
  let r;
  try {
    r = await send('change-password/select');
    if (r.status === 404) r = await send('change-password');
  } catch (err) {
    throw new Error(`The firewall did not answer the password change (${err.message}): it may have been applied, check which password works. The other settings were not sent`);
  }
  const { results } = r.json;
  if (refused(r) || results === false || results?.status === 'error') {
    throw new Error(`The firewall refused the password change (HTTP ${r.status}): check the current password, or tick the option to replace the account. Nothing was changed`);
  }
}

// What would make the firewall refuse the new password, checked before the account is deleted.
async function checkPasswordPolicy(fw, vdom, password) {
  const r = await cmdb(fw, 'GET', 'system/password-policy', vdom);
  const p = Array.isArray(r.json.results) ? r.json.results[0] : r.json.results;
  if (r.status !== 200 || p?.status !== 'enable' || !/admin-password/.test(comparable('apply-to', p['apply-to'] ?? 'admin-password'))) return;
  const count = (re) => (password.match(re) || []).length;
  const missing = [
    ['minimum-length', password.length, 'characters'],
    ['min-lower-case-letter', count(/[a-z]/g), 'lower case letters'],
    ['min-upper-case-letter', count(/[A-Z]/g), 'upper case letters'],
    ['min-number', count(/\d/g), 'numbers'],
    ['min-non-alphanumeric', count(/[^A-Za-z0-9]/g), 'special characters'],
  ].filter(([k, have]) => have < Number(p[k] || 0)).map(([k, , what]) => `${p[k]} ${what}`);
  if (missing.length) throw new Error(`The password policy of the firewall asks for at least ${missing.join(', ')}. Nothing was changed`);
}

// Deletes the account and creates it again with the new password. Its settings are already
// updated, so what can still be refused is the deletion or the password.
async function replaceAdmin(fw, vdom, body) {
  const p = TYPES.admin.path;
  const { name } = body;
  const at = `${p}/${encodeURIComponent(name)}`;
  const kept = 'The settings were updated, but the account was not replaced and keeps its old password';
  const now = await cmdb(fw, 'GET', at, vdom).catch((err) => { throw new Error(`${kept}: ${err.message}`); });
  const entry = now.json.results?.[0];
  if (now.status !== 200 || !entry) throw new Error(`${kept}: ${cmdbError(now).message}`);
  const extra = {};
  const lost = [];
  for (const k of ADMIN_KEEP) {
    const v = entry[k];
    if (k in body || v == null || v === '' || (Array.isArray(v) && !v.length)) continue;
    if (/^"?ENC\b/.test(String(v))) lost.push(k);
    else extra[k] = Array.isArray(v) ? v.map((x) => ({ name: x.name })) : v;
  }
  try {
    await closeSessions(fw, name);
  } catch (err) {
    throw new Error(`${kept}: ${err.message}`);
  }
  try {
    let d;
    for (let i = 0; i < CONFIRM_TRIES; i++) {
      if (i) await new Promise((r) => setTimeout(r, CONFIRM_WAIT_MS));
      d = await cmdb(fw, 'DELETE', at, vdom);
      // A closed session can take a moment to go away.
      if (!refused(d) || !/is logged in/.test(d.json.cli_error || '')) break;
    }
    if (refused(d)) throw cmdbError(d);
  } catch (err) {
    // Also without an answer: only an account that is really gone is created again.
    const gone = await cmdb(fw, 'GET', at, vdom, { query: '&format=name' }).catch(() => null);
    if (!gone) throw new Error(`The firewall did not confirm that the account was deleted (${err.message}) and could not be read afterwards: check whether "${name}" still exists`);
    if (gone.status !== 404) throw new Error(`${kept}: ${err.message}`);
  }
  const create = async (b) => {
    let r;
    try {
      r = await cmdb(fw, 'POST', p, vdom, { body: b });
    } catch (err) {
      await confirmWrite(fw, 'admin', vdom, name, b, err).catch((e) => { throw new Error(`The account was deleted to replace it. ${e.message}`); });
      return null;
    }
    return refused(r) ? cmdbError(r) : null;
  };
  let failed = await create({ ...extra, ...body });
  if (failed) {
    // Better an account without its extra settings than none, but never one open to more addresses.
    const min = { ...Object.fromEntries(Object.entries(extra).filter(([k]) => k === 'vdom' || /trusthost/.test(k))), ...body };
    lost.push(...Object.keys(extra).filter((k) => !(k in min)));
    failed = await create(min);
  }
  if (failed) throw new Error(`The account "${name}" was DELETED and could not be created again: ${failed.message}. Correct it and push again to create it`);
  return `account replaced, with the new password${lost.length ? `. Not carried over, set them on the firewall: ${lost.join(', ')}` : ''}`;
}

// ---------- REST API administrators ----------
// The API administrator whose key Ravelin has for a firewall. FortiOS writes the user who asked
// for a backup in its first line. Kept per key, so the config is downloaded only once.
const ownUsers = new Map();

async function ownApiUser(fw) {
  const id = `${fw.host}|${fw.port || 443}|${crypto.createHash('sha256').update(String(fw.apiKey)).digest('hex')}`;
  if (!ownUsers.has(id)) {
    let user;
    try {
      user = (await backupConfig(fw)).toString('utf8', 0, 1024).split('\n')[0].match(/:user=([^:\r]+)/)?.[1];
    } catch (err) {
      throw new Error(`Could not check which API administrator Ravelin itself uses here, so nothing was changed: ${err.message}`);
    }
    if (!user) throw new Error('Could not check which API administrator Ravelin itself uses here, so nothing was changed');
    ownUsers.set(id, user);
  }
  return ownUsers.get(id);
}

// Makes a new API key, which replaces the one the account had. FortiOS shows it only here.
async function generateKey(fw, name) {
  let r;
  try {
    r = await monitor(fw, 'POST', 'api-user/generate-key', { 'api-user': name });
  } catch (err) {
    throw new Error(`the firewall did not answer the request for the API key (${err.message}). An earlier key may no longer work: push again with the option to replace the key`);
  }
  const key = r.json.results?.access_token;
  if (refused(r) || !key) throw new Error(`the API key could not be generated (${cmdbError(r).message}): push again with the option to replace the key`);
  return key;
}

// dryRun: only checks whether the object exists (read-only).
// append: for group types, an existing group keeps its members and gets the new ones added.
// skipSame: an update that would change nothing is not sent (action 'same'), and one that is
// sent says what differs (`changes`) and leaves a policy where it is in the list.
async function pushOne(fw, { type, vdom, payload, update, append, skipSame, dryRun, oldPassword, replace, newKey }) {
  const t = TYPES[type];
  const existing = await findExisting(fw, type, vdom, payload.body);
  const action = existing == null ? 'create' : append && t.list ? 'append' : update ? 'update' : 'conflict';
  if (action === 'create') t.onCreate?.(payload.body, vdom);
  const own = action === 'update' && await t.guard?.(fw, existing, !newKey);
  // A new API administrator always gets a key; an existing one only when asked for.
  const makeKey = type === 'apiuser' && (action === 'create' ? 'create' : action === 'update' && newKey && 'replace');
  let changes;
  if (action === 'update' && (t.onUpdate || skipSame)) {
    const now = await cmdb(fw, 'GET', `${payload.path}/${encodeURIComponent(existing)}`, vdom);
    if (now.status !== 200 || !now.json.results?.[0]) throw cmdbError(now);
    t.onUpdate?.(payload.body, now.json.results[0]);
    if (skipSame) {
      changes = differences(payload.body, now.json.results[0]);
      if (!changes.length) return { action: 'same', key: existing };
      payload = { ...payload, before: null };
    }
  }
  if (payload.before != null && action !== 'conflict') {
    const r = await cmdb(fw, 'GET', `${payload.path}/${payload.before}`, vdom, { query: '&format=policyid' });
    if (r.status !== 200 && r.status !== 404) throw cmdbError(r);
    if (r.status === 404 || !r.json.results?.length) throw new Error(`Policy ${payload.before} does not exist here, so nothing can go before it`);
  }
  let body = payload.body, added;
  if (action === 'append') {
    const have = await currentList(fw, type, vdom, existing);
    const known = new Set(have.map((m) => m.name));
    added = body[t.list].filter((m) => !known.has(m.name)).map((m) => m.name);
    body = { ...body, [t.list]: [...have, ...body[t.list].filter((m) => !known.has(m.name))] };
  }
  // The password of an existing administrator does not go with the other settings.
  let password, sessions;
  if (type === 'admin' && action === 'update' && body.password) {
    ({ password, ...body } = body);
    password = oldPassword ? 'change' : replace ? 'replace' : null;
    if (!password) throw new Error('FortiOS does not change the password of an existing account without the current one: enter the current password, or tick the option to replace the account');
    if (password === 'replace') {
      t.canDelete(existing, await listEntries(fw, type, vdom));
      await checkPasswordPolicy(fw, vdom, payload.body.password);
      sessions = (await adminSessions(fw, existing)).length;
    }
  }
  if (dryRun) return { action, existing, ...(changes && { changes }), ...(added && { added }), ...(password && { password }), ...(sessions && { sessions }), ...(makeKey && { newKey: makeKey }), ...(own && { own }) };
  if (action === 'conflict') {
    throw new Error(`${t.label} "${payload.body.name}" already exists${type === 'policy' ? ` (ID ${existing})` : ''} - tick the "Update … if it exists" option to overwrite it`);
  }

  let r, note, key = existing;
  if (action === 'append' && !added.length) return { action, key, added };
  if (password === 'change') await changePassword(fw, existing, oldPassword, payload.body.password);
  const changed = (err) => (password === 'change' ? new Error(`The password was changed, but the other settings were not: ${err.message}`) : err);
  try {
    if (action === 'update' || action === 'append') {
      r = await cmdb(fw, 'PUT', `${payload.path}/${encodeURIComponent(existing)}`, vdom, { body });
    } else {
      r = await cmdb(fw, 'POST', payload.path, vdom, { body: payload.body });
      key = r.json.mkey ?? payload.body.name;
    }
  } catch (err) {
    // A new policy without a name cannot be told apart from the others.
    if (existing == null && !body.name) throw new Error(`The firewall did not answer (${err.message}): the policy may have been created, check the end of its policy list before pushing again`);
    ({ key, note } = await confirmWrite(fw, type, vdom, existing ?? (() => findExisting(fw, type, vdom, body)), body, err).catch((e) => { throw changed(e); }));
  }
  if (r && refused(r)) throw changed(cmdbError(r));
  if (password === 'change') note = ['password changed', note].filter(Boolean).join('; ');
  if (password === 'replace') note = await replaceAdmin(fw, vdom, payload.body);

  if (own) {
    await testConnection(fw).catch((err) => {
      throw new Error(`The account was updated, but Ravelin can no longer use this firewall with it (${err.message}): correct its profile or trusted hosts on the firewall`);
    });
  }

  let apiKey;
  if (makeKey) {
    apiKey = await generateKey(fw, payload.body.name).catch((err) => {
      throw new Error(`The account was ${action === 'create' ? 'created' : 'updated'}, but ${err.message}`);
    });
  }

  let moved = null;
  if (payload.before != null && key != null && Number(key) !== payload.before) {
    const m = await cmdb(fw, 'PUT', `firewall/policy/${encodeURIComponent(key)}`, vdom, {
      query: `&action=move&before=${payload.before}`,
    }).catch((err) => ({ err }));
    const done = action === 'create' ? 'created' : 'updated';
    moved = m.err ? `${done}, but the firewall did not confirm the move (${m.err.message}): check its position` : m.status === 200 && m.json.status !== 'error'
      ? `moved before policy ${payload.before}`
      : `${done}, but moving it failed: ${cmdbError(m).message}`;
  }
  return { action, key, moved, ...(changes && { changes }), ...(added && { added }), ...(note && { note }), ...(makeKey && { newKey: makeKey, apiKey }) };
}

// Objects a policy (or group) needs that may not exist yet. They are created first, in this
// order (members before groups); the ones a target already has are used as they are.
const DEP_ORDER = ['address', 'service', 'schedule', 'schedonce', 'addrgrp', 'servicegrp'];

function buildDeps(objects) {
  const seen = new Set();
  const deps = (Array.isArray(objects) ? objects : []).map((o) => {
    if (!DEP_ORDER.includes(o?.type)) throw new Error('Only addresses, services, their groups and schedules can be created along the way');
    const payload = buildPayload(o.type, o.data);
    const key = `${payload.path}|${payload.body.name}`;
    if (seen.has(key)) throw new Error(`${TYPES[o.type].label} "${payload.body.name}" is defined twice`);
    seen.add(key);
    return { type: o.type, payload };
  }).sort((a, b) => DEP_ORDER.indexOf(a.type) - DEP_ORDER.indexOf(b.type));
  // A group goes after the new groups in it.
  const out = new Set();
  const add = (d, inside = []) => {
    if (inside.includes(d)) throw new Error(`${TYPES[d.type].label} "${d.payload.body.name}" contains itself`);
    for (const m of d.payload.body.member || []) {
      const group = deps.find((x) => x.type === d.type && x.payload.body.name === m.name);
      if (group) add(group, [...inside, d]);
    }
    out.add(d);
  };
  deps.forEach((d) => add(d));
  return [...out];
}

// Stops at the first failure: what comes after may depend on it.
async function pushDeps(fw, vdom, deps, dryRun) {
  const out = [];
  for (const { type, payload } of deps) {
    const item = { type, name: payload.body.name, body: payload.body };
    try {
      if (await findExisting(fw, type, vdom, payload.body) != null) item.action = 'exists';
      else {
        item.action = 'create';
        if (!dryRun) {
          const r = await cmdb(fw, 'POST', payload.path, vdom, { body: payload.body })
            .catch(async (err) => { await confirmWrite(fw, type, vdom, payload.body.name, payload.body, err); return null; });
          if (r && (r.status !== 200 || r.json.status === 'error')) throw cmdbError(r);
        }
      }
      item.ok = true;
    } catch (err) {
      item.ok = false;
      item.error = err.message;
    }
    out.push(item);
    if (!item.ok) break;
  }
  return out;
}

// ---------- one change at a time ----------
// Changes to the same VDOM wait for each other: adding to a group reads its members and writes
// them back, so two at once would lose one.
const waiting = new Map();
async function locked(fw, vdom, fn) {
  const key = `${String(fw.host).toLowerCase()}|${fw.port || 443}|${vdom}`;
  const mine = (waiting.get(key) || Promise.resolve()).then(fn);
  const settled = mine.catch(() => {});
  waiting.set(key, settled);
  try {
    return await mine;
  } finally {
    if (waiting.get(key) === settled) waiting.delete(key);
  }
}

// ---------- audit log ----------
// Runs after the change, so a failure (a full disk) must not hide what was done: it returns
// what to tell the user instead.
function log(entry) {
  try {
    fs.appendFileSync(LOG_FILE, JSON.stringify(entry) + '\n', { mode: 0o600 });
    return null;
  } catch (err) {
    console.error(`Push log: ${err.message}`);
    return `it could not be written to the push log (${err.message})`;
  }
}

function history(limit = 100) {
  let lines;
  try {
    lines = fs.readFileSync(LOG_FILE, 'utf8').trim().split('\n');
  } catch {
    return [];
  }
  return lines.slice(-limit).reverse().map((l) => {
    try {
      return JSON.parse(l);
    } catch {
      return null;
    }
  }).filter(Boolean);
}

// Pushes (or with dryRun, plans) one object to several firewall + VDOM targets in parallel.
// `objects` ({ type, data }) are created on each target before it, when they are missing.
// A global type (administrators, external connectors) goes once to each firewall, whatever
// VDOMs are ticked. `playbook`: name of the playbook it is part of, for the log.
async function push(targets, { type, scope, data, update, append, skipSame, dryRun, objects, by, playbook }) {
  const t = TYPES[type];
  if (!t) throw new Error(`Unknown object type "${type}"`);
  targets = targets.map(({ fw, vdom }) => ({ fw, vdom: vdomName(vdom) }));
  const once = isGlobal(t, scope);
  if (t.globalScope && !once && /^g-/.test(str(data?.name))) throw new Error('A name that starts with g- is global: choose the Global scope');
  if (once) {
    if (objects?.length) throw new Error(`${t.label}: no other objects can be created along the way`);
    const byFw = new Map();
    for (const { fw, vdom } of targets) {
      if (!byFw.has(fw.id)) byFw.set(fw.id, { fw, vdom: 'global', via: 'root', vdoms: [] });
      byFw.get(fw.id).vdoms.push(vdom);
    }
    targets = [...byFw.values()];
  }
  // Everything is validated before the first firewall is touched.
  targets = targets.map((x) => ({ ...x, payload: buildPayload(type, data, { vdoms: x.vdoms }) }));
  const deps = buildDeps(objects);
  const at = new Date().toISOString();
  const results = await Promise.all(targets.map(async ({ fw, vdom, via = vdom, payload }) => {
    const base = { firewallId: fw.id, firewall: fw.name, host: fw.host, vdom, by, ...(playbook && { playbook }) };
    let objs = [];
    let result;
    try {
      if (t.globalScope && once) base.vdom = via = await globalScope(fw);
      const work = async () => {
        objs = await pushDeps(fw, via, deps, dryRun);
        const failed = objs.find((o) => !o.ok);
        if (failed) throw new Error(`${TYPES[failed.type].label} "${failed.name}" failed, so the ${t.label.toLowerCase()} was not pushed: ${failed.error}`);
        return pushOne(fw, { type, vdom: via, payload, update: !!update, append: !!append, skipSame, dryRun, oldPassword: String(data?.['old-password'] ?? ''), replace: data?.replace === true, newKey: data?.['new-key'] === true });
      };
      result = { ...base, ok: true, ...(await (dryRun ? work() : locked(fw, via, work))) };
    } catch (err) {
      result = { ...base, ok: false, error: err.message };
    }
    const unchanged = skipSame && result.ok && (result.action === 'same' || (result.action === 'append' && !result.added.length));
    if (!dryRun && !unchanged) {
      for (const o of objs) {
        if (o.action === 'create') log({ at, type: o.type, name: o.name, body: o.body, ...base, ok: o.ok, action: 'create', ...(o.error && { error: o.error }) });
      }
      const { apiKey, ...logged } = result;  // a new API key only goes back to the user
      const lost = log({ at, type, name: payload.body.name ?? null, body: redact(type, payload.body), before: payload.before, ...logged });
      if (lost) result.note = [result.note, lost].filter(Boolean).join('; ');
    }
    return { ...result, objects: objs.map(({ body, ...o }) => o) };
  }));
  const shown = targets[0].payload;
  return { type, payload: { ...shown, body: redact(type, shown.body) }, objects: deps, results };
}

// What a firewall (VDOM) has of a type today, as form data, for editing (types with `read`
// only). Global types are read through root, or from the global scope (`globalScope`)
// unless `scope` is 'vdom': then what the VDOM has of its own, without the global entries.
async function listEntries(fw, type, vdom, scope) {
  const t = TYPES[type];
  if (!t?.read) throw new Error('Entries of this type cannot be listed');
  const read = async (where) => {
    const r = await cmdb(fw, 'GET', t.path, where);
    if (r.status !== 200) throw cmdbError(r);
    return r.json.results || [];
  };
  const shared = t.globalScope ? await globalScope(fw) : 'root';
  let list = await read(isGlobal(t, scope) ? shared : vdomName(vdom));
  if (t.globalScope && scope === 'vdom' && shared === 'global') {
    // A VDOM also lists the global entries.
    const global = new Set((await read(shared)).map((e) => e.name));
    list = list.filter((e) => !global.has(e.name));
  }
  return list.map((e) => t.read(e)).filter((d) => d.name);
}

// Names of the IP address feeds a VDOM can use like an address: the global ones and its own.
async function addressFeeds(fw, vdom) {
  const { path: p } = TYPES.feed;
  const read = (scope) => cmdb(fw, 'GET', p, scope).then((r) => (r.status === 200 ? r.json.results || [] : [])).catch(() => []);
  const [own, global] = await Promise.all([
    read(vdom),
    globalScope(fw).then((s) => (s === 'global' ? read(s) : [])).catch(() => []),
  ]);
  return [...new Set([...own, ...global].filter((e) => e.type === 'address').map((e) => e.name).filter(Boolean))];
}

// Whether a firewall (VDOM) has an entry with this name.
async function exists(fw, type, vdom, name, scope) {
  const t = TYPES[type];
  const where = !isGlobal(t, scope) ? vdomName(vdom) : t.globalScope ? await globalScope(fw) : 'root';
  return await findExisting(fw, type, where, { name }) != null;
}

// Deletes one entry (types with `read` only) from several firewall + VDOM targets. Every
// attempt is logged, with the user who made it (`by`).
async function remove(targets, type, name, by, scope, playbook) {
  const t = TYPES[type];
  if (!t?.read) throw new Error('Entries of this type cannot be deleted here');
  name = objName(name);
  const at = new Date().toISOString();
  const once = isGlobal(t, scope);
  if (once) targets = [...new Map(targets.map((x) => [x.fw.id, x])).values()];
  return Promise.all(targets.map(async ({ fw, vdom }) => {
    vdom = once ? 'root' : vdomName(vdom);
    const result = { firewallId: fw.id, firewall: fw.name, host: fw.host, vdom: once ? 'global' : vdom, action: 'delete', by, ...(playbook && { playbook }) };
    try {
      if (t.globalScope && once) result.vdom = vdom = await globalScope(fw);
      await locked(fw, vdom, async () => {
        t.canDelete?.(name, await listEntries(fw, type, vdom));
        await t.guard?.(fw, name);
        const r = await cmdb(fw, 'DELETE', `${t.path}/${encodeURIComponent(name)}`, vdom).catch(async (err) => {
          // No answer: it worked if the entry is gone.
          const now = await cmdb(fw, 'GET', `${t.path}/${encodeURIComponent(name)}`, vdom, { query: '&format=name' }).catch(() => null);
          if (now?.status === 404) return null;
          throw new Error(`The firewall did not answer (${err.message}) ${now?.status === 200 ? 'and still has it' : 'and could not be read afterwards: check it on the firewall'}`);
        });
        if (r && refused(r)) throw cmdbError(r);
      });
      result.ok = true;
    } catch (err) {
      Object.assign(result, { ok: false, error: err.message });
    }
    log({ at, type, name, ...result });
    return result;
  }));
}

// VDOM names of a firewall (["root"] when VDOMs are disabled).
async function vdoms(fw) {
  const r = await cmdb(fw, 'GET', 'system/vdom', 'root', { query: '&format=name' });
  if (r.status !== 200) throw cmdbError(r);
  const list = (r.json.results || []).map((x) => x.name).filter(Boolean);
  return list.length ? list : ['root'];
}

// Names that exist on the device, for autocompletion in the UI. Failures give empty lists.
async function suggestions(fw, vdom) {
  vdom = vdomName(vdom);
  const get = async (p) => {
    try {
      const r = await cmdb(fw, 'GET', p, vdom, { query: '&format=name' });
      return r.status === 200 ? (r.json.results || []).map((x) => x.name).filter(Boolean) : [];
    } catch {
      return [];
    }
  };
  const feedNames = addressFeeds(fw, vdom);
  const [intf, zones, addr, grp, vip, vipgrp, svc, svcgrp, sched, schedGrp, cat, schedOnce, prof, ugrp] = await Promise.all([
    'system/interface', 'system/zone', 'firewall/address', 'firewall/addrgrp', 'firewall/vip',
    'firewall/vipgrp', 'firewall.service/custom', 'firewall.service/group', 'firewall.schedule/recurring',
    'firewall.schedule/group', 'firewall.service/category', 'firewall.schedule/onetime', 'system/accprofile', 'user/group',
  ].map(get));
  const feeds = await feedNames;
  return {
    interfaces: [...zones, ...intf],
    addresses: [...grp, ...addr, ...vipgrp, ...vip, ...feeds],
    services: [...svcgrp, ...svc],
    schedules: [...sched, ...schedOnce, ...schedGrp],
    categories: cat,
    // The same names by kind, for the entry picker ("any" is not in the interface table).
    groups: {
      interfaces: [['Interface', ['any', ...intf]], ['Zone', zones]],
      addresses: [['Address', addr], ['Address Group', grp], ['Virtual IP', vip], ['Virtual IP Group', vipgrp], ['External Connector', feeds]],
      services: [['Service', svc], ['Service Group', svcgrp]],
      accprofiles: [['Administrator Profile', [...new Set(['super_admin', ...prof])]]],
      usergroups: [['User Group', ugrp]],
      schedules: [['Recurring Schedule', sched], ['One-Time Schedule', schedOnce], ['Schedule Group', schedGrp]],
    },
  };
}

module.exports = { TYPES, push, history, vdoms, suggestions, buildPayload, existing: listEntries, exists, remove, cmdb, cmdbError, confirmWrite, vdomName, log, locked, findExisting, differences };
