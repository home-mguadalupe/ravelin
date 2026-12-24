// Action plan: turns what the audit, the CVE check, the mitigation guide and the policy list
// found into one short list of tasks. A task is one thing to do, with every firewall that
// needs it and, where the commands are known, the commands ready to paste.
// Read-only guidance; nothing here touches a firewall.
const { CHECKS, SEVERITIES } = require('./audit');
const { cmp, fmt, ver } = require('./cve');

const UNUSED_DAYS = 90;
const IMPACTS = ['safe', 'review', 'risky'];

const q = (s) => `"${String(s).replace(/["\\]/g, '\\$&')}"`;
const worst = (sevs) => SEVERITIES.find((s) => sevs.includes(s)) || 'info';
const tierOf = (severity) => (['critical', 'high'].includes(severity) ? 'now' : severity === 'medium' ? 'next' : 'later');

// ---------- commands ----------
// A block is { scope: 'global' | 'vdom', path, lines }.
const inGlobal = (path, ...lines) => ({ scope: 'global', path, lines });
const inVdom = (path, ...lines) => ({ scope: 'vdom', path, lines });
const edit = (name, ...lines) => [`edit ${q(name)}`, ...lines, 'next'];
const setGlobal = (...lines) => () => inGlobal('system global', ...lines);

// Blocks -> CLI text. Neighbours in the same scope and table share one "config … end".
function render(blocks, multiVdom) {
  const scopes = [];
  for (const b of blocks) {
    const name = !multiVdom ? '' : b.scope === 'global' ? 'config global' : `config vdom\nedit ${b.vdom}`;
    let s = scopes.find((x) => x.name === name);
    if (!s) scopes.push(s = { name, tables: new Map() });
    if (!s.tables.has(b.path)) s.tables.set(b.path, []);
    s.tables.get(b.path).push(...b.lines);
  }
  const out = [];
  for (const { name, tables } of scopes) {
    if (name) out.push(...name.split('\n'));
    for (const [path, lines] of tables) {
      let depth = 1;
      out.push(`config ${path}`);
      for (const l of lines) {
        if (/^(next|end)$/.test(l)) depth--;
        out.push('    '.repeat(depth) + l);
        if (/^(edit|config) /.test(l)) depth++;
      }
      out.push('end');
    }
    if (name) out.push('end');
  }
  return out.join('\n');
}

// ---------- settings ----------
// What to do about each check that is not about one policy. `cli` returns the block for a
// finding, or null when the right change depends on the network; then `CHECKS[…].fix` is the
// guidance. A check that is missing here still becomes a task, with that guidance.
const LOCKOUT = 'You can lock yourself out. Keep a second session open (or console access) until you have logged in again.';
const SETTINGS = {
  'mgmt-on-wan': {
    title: 'Close administration on the internet side', impact: 'risky', unit: 'interface',
    before: ['If you manage the firewall through this interface, set up another way in first (VPN or an internal interface).', LOCKOUT, 'If FortiManager manages it through this interface, removing `fgfm` cuts that connection.'],
    cli: (f) => inGlobal('system interface', ...edit(f.object, `unselect allowaccess ${f.detail.replace(/ \(.*$/, '').replace(/,/g, '')}`)),
  },
  'mgmt-insecure-proto': {
    title: 'Turn off HTTP and Telnet administration', impact: 'review', unit: 'interface',
    before: ['Check that you can log in with HTTPS or SSH on the same interface.'],
    cli: (f) => inGlobal('system interface', ...edit(f.object, `unselect allowaccess ${f.detail.replace(/,/g, '')}`)),
  },
  'admin-trusthost': {
    title: 'Limit where administrators can log in from', impact: 'risky', unit: 'administrator',
    before: ['List the networks your administrators connect from.', LOCKOUT],
    cli: (f) => inGlobal('system admin', ...edit(f.object, 'set trusthost1 <management subnet> <mask>')),
  },
  'apiuser-trusthost': {
    title: 'Limit where API keys can be used from', impact: 'risky', unit: 'API user',
    before: ['Include the address of this Ravelin server, or it can no longer back the firewall up.', 'Include every other tool that uses the same API user.'],
    cli: (f) => inGlobal('system api-user', `edit ${q(f.object)}`, 'config trusthost', 'edit 1', 'set ipv4-trusthost <address> <mask>', 'next', 'end', 'next'),
  },
  'apiuser-superadmin': {
    title: 'Give API users only the access they need', impact: 'review', unit: 'API user',
    before: ['Create an access profile first: read-only is enough for backups; pushing changes needs read-write.'],
    cli: (f) => inGlobal('system api-user', ...edit(f.object, 'set accprofile <profile>')),
  },
  'admin-default-name': { title: 'Replace the default "admin" account', impact: 'review', unit: 'account', before: ['Log in with the new account before you delete the old one.', LOCKOUT] },
  'admin-no-mfa': { title: 'Require two-factor login for administrators', impact: 'review', unit: 'administrator', before: ['Each administrator needs a token, an email address or a phone number on their account first.', LOCKOUT] },
  'password-policy': {
    title: 'Require strong administrator passwords', impact: 'review',
    before: ['Administrators whose password is too short have to change it at the next login.'],
    cli: () => inGlobal('system password-policy', 'set status enable', 'set minimum-length 12'),
  },
  'password-policy-length': {
    title: 'Require at least 12 characters in administrator passwords', impact: 'review',
    before: ['Administrators whose password is too short have to change it at the next login.'],
    cli: () => inGlobal('system password-policy', 'set minimum-length 12'),
  },
  lockout: { title: 'Lock out repeated failed logins', impact: 'safe', cli: setGlobal('set admin-lockout-threshold 3', 'set admin-lockout-duration 300') },
  'admin-timeout': { title: 'Close idle administrator sessions', impact: 'safe', cli: setGlobal('set admintimeout 15') },
  maintainer: {
    title: 'Disable the maintainer account', impact: 'review',
    before: ['Without it, a lost admin password can mean a factory reset.', 'Newer FortiOS versions no longer have this account. If the CLI does not know the setting, there is nothing to do.'],
    cli: setGlobal('set admin-maintainer disable'),
  },
  'pre-login-banner': { title: 'Show a warning before login', impact: 'safe', cli: setGlobal('set pre-login-banner enable') },
  'post-login-banner': { title: 'Show a notice after login', impact: 'safe', cli: setGlobal('set post-login-banner enable') },
  'https-redirect': { title: 'Send HTTP administrators to HTTPS', impact: 'safe', cli: setGlobal('set admin-https-redirect enable') },
  'admin-default-ports': { title: 'Move administration off the default ports', impact: 'review', before: ['Tell the other administrators, and update the port of this firewall in Ravelin and other tools.'] },
  'admin-tls': {
    title: 'Allow only TLS 1.2 and 1.3 for administration', impact: 'review',
    before: ['Very old browsers and scripts can no longer connect.'], cli: setGlobal('set admin-https-ssl-versions tlsv1-2 tlsv1-3'),
  },
  'strong-crypto': { title: 'Turn on strong crypto', impact: 'review', before: ['Old SSH clients and scripts can stop connecting.'], cli: setGlobal('set strong-crypto enable') },
  'tls-static-keys': { title: 'Turn off static-key TLS ciphers', impact: 'review', before: ['Very old clients can stop connecting.'], cli: setGlobal('set ssl-static-key-ciphers disable') },
  'private-data-encryption': { title: 'Encrypt the secrets inside backups with your own key', impact: 'risky', before: ['Store the key somewhere safe: without it a backup cannot be restored.', 'In a cluster, both units need the same key.'] },
  'usb-auto-install': {
    title: 'Turn off automatic install from USB', impact: 'safe',
    cli: () => inGlobal('system auto-install', 'set auto-install-config disable', 'set auto-install-image disable'),
  },
  'fortiguard-updates': {
    title: 'Turn on automatic FortiGuard updates', impact: 'safe',
    cli: () => inGlobal('system autoupdate schedule', 'set status enable', 'set frequency automatic'),
  },
  ntp: { title: 'Turn on time synchronisation', impact: 'safe', cli: () => inGlobal('system ntp', 'set ntpsync enable') },
  'local-in-missing': { title: 'Limit who can reach the firewall itself', impact: 'risky', unit: 'VDOM', before: [LOCKOUT, 'List what must keep reaching the firewall: administration, VPN, BGP, monitoring.'] },
  'snmp-community': { title: 'Secure SNMP', impact: 'review', unit: 'community', before: ['Change the monitoring server at the same time, or it stops seeing the firewall.'] },
  'log-remote': {
    title: 'Send the logs to another server', impact: 'review',
    before: ['Check the log server has room and accepts logs from this firewall.', 'For FortiAnalyzer or FortiGate Cloud, use their own settings instead of these commands.'],
    cli: () => inGlobal('log syslogd setting', 'set status enable', 'set server <log server address>'),
  },
  'log-remote-encrypted': { title: 'Encrypt the logs on their way out', impact: 'review', unit: 'log server', before: ['The log server must accept TLS first, or the logs stop arriving.'] },
  'event-logging': { title: 'Turn on event logging', impact: 'safe' },
  asymroute: {
    title: 'Turn off asymmetric routing', impact: 'risky', unit: 'VDOM',
    before: ['Fix the routing first: traffic that comes back another way is dropped once this is off.'],
    cli: (f) => inVdom('system settings', ...(f.detail || 'asymroute').split(', ').map((k) => `set ${k} disable`)),
  },
  'antispoof-off': {
    title: 'Turn on the anti-spoofing check', impact: 'risky', unit: 'interface',
    before: ['Check the routes: traffic from networks not routed through the interface is dropped.'],
    cli: (f) => inGlobal('system interface', ...edit(f.object, 'set src-check enable')),
  },
  'intrazone-allow': {
    title: 'Block free traffic inside zones', impact: 'risky', unit: 'zone',
    before: ['Add policies for the traffic that must keep working between the interfaces of the zone.'],
    cli: (f) => inVdom('system zone', ...edit(f.object, 'set intrazone deny')),
  },
  'vip-risky-port': { title: 'Stop publishing risky services to the internet', impact: 'risky', unit: 'VIP', before: ['Find out who uses it, and give them VPN access first.'] },
  'vip-all-ports': { title: 'Publish only the ports each server needs', impact: 'risky', unit: 'VIP', before: ['Check in the logs which ports are really used.'] },
  'ipsec-weak': { title: 'Move IPsec tunnels to strong crypto', impact: 'risky', unit: 'tunnel', before: ['Change both ends at the same time: the tunnel goes down until they match.'] },
  'ipsec-aggressive': { title: 'Stop using IKEv1 aggressive mode', impact: 'risky', unit: 'tunnel', before: ['Change both ends at the same time: the tunnel goes down until they match.'] },
  'dialup-psk': { title: 'Stop sharing one key among VPN clients', impact: 'risky', unit: 'tunnel', before: ['Every client needs its new configuration before the change.'] },
  'vpn-user-no-mfa': { title: 'Require two-factor login for VPN users', impact: 'review', unit: 'user', before: ['Each user needs a token, an email address or a phone number on their account first.'] },
  'sslvpn-enabled': { title: 'Keep SSL-VPN patched, or move to IPsec', impact: 'risky', unit: 'VDOM' },
  'sslvpn-tls': {
    title: 'Allow only TLS 1.2 and later for SSL-VPN', impact: 'review', unit: 'VDOM', before: ['Very old VPN clients can no longer connect.'],
    cli: () => inVdom('vpn ssl settings', 'set ssl-min-proto-ver tls1-2'),
  },
  'sslvpn-webmode': {
    title: 'Turn off SSL-VPN web mode', impact: 'risky', unit: 'portal', before: ['Users who only use the web portal need FortiClient first.'],
    cli: (f) => inVdom('vpn ssl web portal', ...edit(f.object, 'set web-mode disable')),
  },
  'ldap-cleartext': { title: 'Encrypt the connection to LDAP', impact: 'risky', unit: 'server', before: ['Import the CA certificate of the LDAP server first, or logins fail.'] },
  'default-cert': { title: 'Replace the factory certificate', impact: 'review', unit: 'service' },
  'cert-expired': { title: 'Renew or delete expired certificates', impact: 'review', unit: 'certificate', before: ['Check where each one is used.'] },
  'cert-expiring': { title: 'Renew certificates about to expire', impact: 'review', unit: 'certificate' },
  'cert-weak': { title: 'Replace weak certificates', impact: 'review', unit: 'certificate' },
  'ha-heartbeat': { title: 'Protect the HA heartbeat', impact: 'risky', unit: 'cluster', before: ['Do it in a maintenance window: the cluster can renegotiate.'] },
  'ha-monitor': { title: 'Make the cluster fail over when a link goes down', impact: 'risky', unit: 'cluster', before: ['Monitor only interfaces that are up on both units, or the cluster fails over at once.'] },
  'dnsfilter-botnet': {
    title: 'Block botnet domains in the DNS filter', impact: 'review', unit: 'profile', before: ['Infected computers lose access to those domains: check the alerts afterwards.'],
    cli: (f) => inVdom('dnsfilter profile', ...edit(f.object, 'set block-botnet enable')),
  },
  'dnsfilter-nolog': {
    title: 'Log every DNS query', impact: 'review', unit: 'profile', before: ['It creates many more logs: check there is room.'],
    cli: (f) => inVdom('dnsfilter profile', ...edit(f.object, 'set log-all-domain enable')),
  },
};

// ---------- policies ----------
// The steps of mitigation.js, by `key`: what each one fixes and how it reads as a task.
// `batch`: the commands need no decision per policy, so they go together in one block.
const POLICY_TASKS = {
  disable: { title: 'Disable policies that never match', checks: ['policy-shadowed'], batch: true },
  log: { title: 'Turn on logging in policies', checks: ['policy-nolog'], batch: true },
  profiles: { title: 'Add security profiles to internet policies', checks: ['policy-wan-noprofile', 'policy-outbound-noprofile'] },
  scope: { title: 'Close policies that are too open', checks: ['policy-any-any', 'policy-wan-inbound-any', 'policy-service-all'] },
};
const POLICY_BEFORE = {
  disable: ['Check the hit count of each one: it should show no recent traffic.', 'If one of them should apply, move it above the broader policy instead (see its steps).'],
  log: ['Check there is room for the extra logs.'],
  profiles: ['Inspection can block traffic and uses CPU. Start with one policy, or with monitor-only profiles.'],
  scope: ['Look in the logs at what each policy really carries before you narrow it.', 'Go one policy at a time: traffic outside the new scope stops.'],
};

// A step of mitigation.js as a block, without the "config vdom" around it.
function blockOf(commands, vdom, multiVdom) {
  const [head, ...rest] = multiVdom ? commands.slice(2, -1) : commands;
  return { scope: 'vdom', vdom, path: head.replace(/^config /, ''), lines: rest.slice(0, -1) };
}

// ---------- firmware ----------
// The lowest release that has every fix published for this branch, and what it leaves open.
function upgradeFor(d) {
  const open = (d.cves?.cves || []).filter((c) => c.verdict !== 'not-exposed');
  const eos = (d.audit.findings || []).some((f) => f.check === 'firmware-eos');
  if (!open.length && !eos) return null;
  const v = ver(d.cves?.device?.version || d.audit.device.version);
  const max = (list) => list.reduce((a, b) => (!a || cmp(b, a) > 0 ? b : a), null);
  const same = open.filter((c) => c.fixedIn && v && c.fixedIn[0] === v[0] && c.fixedIn[1] === v[1]);
  const rest = open.filter((c) => !same.includes(c));
  return {
    open, eos, from: d.audit.device.version, same, rest,
    target: eos ? null : max(same.map((c) => c.fixedIn)),
    branch: max(rest.map((c) => c.fixedIn).filter(Boolean)),
  };
}

// ---------- plan ----------
// devices: [{ file, takenAt, hostname, error?, audit, mitigation, cves, policies }]; every
// part but `audit` can be missing. Tasks come most urgent first.
function build(devices, now = Date.now()) {
  const tasks = new Map();
  // Adds items of one firewall to a task, creating the task the first time.
  const add = (id, base, d, items, more = {}) => {
    if (!tasks.has(id)) tasks.set(id, { id, sevs: [], targets: [], ...base });
    const t = tasks.get(id);
    t.sevs.push(...items.map((i) => i.severity));
    t.targets.push({ file: d.file, hostname: d.hostname, severity: worst(items.map((i) => i.severity)), items: items.map(({ severity, ...i }) => i), ...more });
  };

  for (const d of devices) {
    if (d.error || !d.audit || d.audit.error) continue;
    const multi = d.mitigation?.multiVdom ?? (d.audit.device.vdoms || []).length > 1;
    const where = (vdom) => (multi && vdom ? vdom : null);
    const fw = encodeURIComponent(d.file);

    // Firmware: one upgrade closes many CVEs, so it is one task.
    const up = upgradeFor(d);
    if (up) {
      const exploited = up.open.filter((c) => c.kev).length;
      const sev = exploited ? 'critical' : worst([...up.open.map((c) => c.severity), ...(up.eos ? ['high'] : [])]);
      const to = up.target ? `${fmt(up.target)} or later` : up.branch ? `a newer branch, ${fmt(up.branch)} or later` : 'a newer, supported branch';
      const n = up.target ? up.same.length : up.open.length;
      add('upgrade', {
        kind: 'upgrade', title: 'Update FortiOS', impact: 'risky', unit: 'firewall',
        why: 'Known vulnerabilities in the installed version. Only the update removes them.',
        before: ['It restarts the firewall: plan a maintenance window.', 'Take a backup, and check the upgrade path on the Fortinet support site: some jumps need a step in between.'],
        guide: 'In the GUI: **System › Firmware**.',
      }, d, [{ severity: sev, label: `${up.from || 'unknown version'} → ${to}` }], {
        cves: n, exploited,
        note: up.target && up.rest.length ? `${up.rest.length} more CVE${up.rest.length === 1 ? ' is' : 's are'} not fixed in ${fmt(ver(up.from).slice(0, 2))}${up.branch ? `: that takes ${fmt(up.branch)} or later` : ': see the advisories'}.` : null,
        href: `#cves?fw=${fw}`,
      });
    }

    // Policies, by what has to be done to them.
    const covered = new Set();
    for (const [key, def] of Object.entries(POLICY_TASKS)) {
      const hits = (d.mitigation?.policies || []).flatMap((p) => {
        const step = p.steps.find((s) => s.key === key);
        const found = p.findings.filter((f) => def.checks.includes(f.check));
        if (!step || !found.length) return [];
        found.forEach((f) => covered.add(`${p.vdom}|${p.id}|${f.check}`));
        return [{ p, step, severity: worst(found.map((f) => f.severity)) }];
      });
      if (!hits.length) continue;
      const cli = (field) => render(hits.map(({ p, step }) => blockOf(step[field], p.vdom, multi)), multi);
      add(`policy-${key}`, {
        kind: 'policy', title: def.title, impact: hits[0].step.impact, unit: 'policy', before: POLICY_BEFORE[key],
        why: null, checks: new Set(), guide: def.batch ? null : 'Each policy needs its own decision. Open one to see its steps and commands.',
      }, d, hits.map(({ p, severity }) => ({
        severity, label: `#${p.id}${p.name ? ` ${p.name}` : ''}`, vdom: where(p.vdom), href: `#mitigation?fw=${fw}&q=${encodeURIComponent(p.name || `#${p.id}`)}`,
      })), def.batch ? { commands: cli('commands'), undo: cli('undo') } : {});
      for (const h of hits) for (const f of h.p.findings) if (def.checks.includes(f.check)) tasks.get(`policy-${key}`).checks.add(f.check);
    }

    // Everything else the audit found, by check.
    const byCheck = new Map();
    for (const f of d.audit.findings) {
      if (f.check === 'firmware-eos') continue;
      const id = String(f.object || '').match(/^#(\d+)/)?.[1];
      if (id && covered.has(`${f.vdom}|${id}|${f.check}`)) continue;
      if (!byCheck.has(f.check)) byCheck.set(f.check, []);
      byCheck.get(f.check).push(f);
    }
    for (const [check, found] of byCheck) {
      const s = SETTINGS[check] || {};
      const blocks = s.cli ? found.map((f) => ({ vdom: f.vdom, ...s.cli(f) })) : [];
      add(check, {
        kind: 'setting', title: s.title || CHECKS[check].title, impact: s.impact || 'review', unit: s.unit || null,
        why: CHECKS[check].why, before: s.before || [], guide: s.cli ? null : CHECKS[check].fix,
      }, d, found.map((f) => ({ severity: f.severity, label: f.object || f.vdom || '', vdom: f.object ? where(f.vdom) : null, detail: f.detail || null })),
      { commands: blocks.length ? render(blocks, multi) : null, href: `#security?fw=${fw}` });
    }

    // Policies that carry no traffic: nothing to protect, only noise to remove.
    const days = (p) => (new Date(p.usage.checkedAt) - new Date(p.usage.lastUsed || p.usage.watchedSince)) / 864e5;
    const dead = { '': [], expired: [], unused: [] };
    for (const p of d.policies || []) {
      if (!p.enabled) dead[''].push(p);
      else if (p.scheduleEnd != null && p.scheduleEnd < now) dead.expired.push(p);
      else if (p.usage && days(p) >= UNUSED_DAYS) dead.unused.push(p);
    }
    const LABEL = { '': 'disabled', expired: 'with an expired schedule', unused: `unused for ${UNUSED_DAYS} days` };
    const items = Object.entries(dead).filter(([, l]) => l.length).map(([st, l]) => ({
      severity: 'info', label: `${l.length} ${LABEL[st]}`, n: l.length, href: `#policies?${st ? `st=${st}&` : ''}fw=${fw}`,
    }));
    if (items.length) {
      add('cleanup', {
        kind: 'cleanup', title: 'Clean up policies that carry no traffic', impact: 'review', unit: 'policy',
        why: 'They protect nothing and make the rule base harder to read.',
        before: ['Ask the owner before you delete one: some are only needed now and then.'],
        guide: 'Open a list to see its policies, and to delete them where that is enabled.',
      }, d, items);
    }
  }

  const list = [...tasks.values()].map(({ sevs, checks, ...t }) => {
    const severity = worst(sevs);
    if (checks) {
      const main = [...checks].sort((a, b) => SEVERITIES.indexOf(CHECKS[a].severity) - SEVERITIES.indexOf(CHECKS[b].severity))[0];
      t.why = CHECKS[main].why;
    }
    t.targets.sort((a, b) => a.hostname.localeCompare(b.hostname));
    return { ...t, severity, tier: tierOf(severity) };
  });
  const affected = (t) => t.targets.reduce((n, x) => n + x.items.length, 0);
  list.sort((a, b) => SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity)
    || IMPACTS.indexOf(a.impact) - IMPACTS.indexOf(b.impact) || affected(b) - affected(a) || a.title.localeCompare(b.title));
  return list;
}

module.exports = { build, render };
