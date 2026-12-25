// Findings, CVE matching, threat feeds and backup retention, on made-up data.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const ROOT = path.join(__dirname, '..');
// Where `pg` is when the source has no node_modules; child processes inherit it.
if (process.env.TEST_NODE_MODULES) {
  process.env.NODE_PATH = process.env.TEST_NODE_MODULES;
  require('node:module')._initPaths();
}
const { audit } = require('../lib/audit');
const cve = require('../lib/cve');
const threatfeeds = require('../lib/threatfeeds');
const { choose, stemOf, tooMany } = require('../lib/retention');

// ---------- made-up configs ----------
const conf = (body, version = '7.4.8') => `#config-version=FG100F-${version}-FW-build1-240101:opmode=0:vdom=0:user=ravelin\n${body}\n`;
// `entries` as a Map keeps the order of numbered policies.
const table = (name, entries) => `config ${name}\n${[...(entries instanceof Map ? entries : Object.entries(entries))].map(([k, v]) => `edit "${k}"\n${v}\nnext`).join('\n')}\nend\n`;
const policy = ({ src = 'all', dst = 'all', service = 'HTTPS', from = 'lan', to = 'dmz', action = 'accept', more = '' } = {}) =>
  `set srcintf "${from}"\nset dstintf "${to}"\n${action === 'accept' ? 'set action accept\n' : ''}set srcaddr "${src}"\nset dstaddr "${dst}"\nset schedule "always"\nset service "${service}"\n${more}`;
const found = (text, check) => audit(text).findings.filter((f) => f.check === check).map((f) => f.object);
const shadowed = (policies, version, extra = '') => found(conf(extra + table('firewall policy', policies), version), 'policy-shadowed');

test('a shadowed policy is found, whatever its number', () => {
  assert.deepEqual(shadowed(new Map([[7, policy()], [3, policy({ src: 'h1' })], [4, policy({ service: 'SSH' })]])), ['#3']);
});

test('a policy that negates an address is not covered by one with the same address', () => {
  assert.deepEqual(shadowed({ 1: policy({ src: 'h1' }), 2: policy({ src: 'h1', more: 'set srcaddr-negate enable' }) }), []);
  assert.deepEqual(shadowed({ 1: policy(), 2: policy({ src: 'h1', more: 'set srcaddr-negate enable' }) }), ['#2']);
});

test('a policy limited by a ZTNA tag or IPv6 internet services does not cover others', () => {
  for (const more of ['set ztna-status enable\nset ztna-ems-tag "corp"', 'set internet-service6 enable', 'set reputation-minimum 3', 'set src-vendor-mac 5']) {
    assert.deepEqual(shadowed({ 1: policy({ more }), 2: policy({ src: 'h1' }) }), [], more);
  }
});

test('destination "all" covers a virtual IP only in a deny policy that matches them', () => {
  const vip = table('firewall vip', { web: 'set extip 10.0.9.9\nset mappedip "10.0.1.10"' });
  const under = (above, version) => shadowed({ 1: policy(above), 2: policy({ dst: 'web' }) }, version, vip);
  assert.deepEqual(under({}), []);
  assert.deepEqual(under({ action: 'deny' }, '7.2.3'), []);
  assert.deepEqual(under({ action: 'deny', more: 'set match-vip enable' }, '7.2.3'), ['#2']);
  assert.deepEqual(under({ action: 'deny' }, '7.2.10'), ['#2']);
  assert.deepEqual(under({ action: 'deny', more: 'set match-vip disable' }, '7.2.10'), []);
});

test('policies on zones and SD-WAN zones of internet interfaces are inbound or outbound', () => {
  const ifaces = table('system interface', { wan1: 'set role wan', port2: 'set role wan', lan: 'set role lan' });
  const zone = table('system zone', { outside: 'set interface "port2"', inside: 'set interface "lan"' });
  const sdwan = `config system sdwan\nset status enable\n${table('zone', { 'virtual-wan-link': '' })}${table('members', { 1: 'set interface "wan1"' })}end\n`;
  const text = conf(ifaces + zone + sdwan + table('firewall policy', {
    1: policy({ from: 'virtual-wan-link', to: 'inside' }), 2: policy({ from: 'outside', to: 'inside' }),
    3: policy({ from: 'inside', to: 'virtual-wan-link' }), 4: policy({ from: 'inside', to: 'dmz' }),
  }));
  assert.deepEqual(found(text, 'policy-wan-inbound-any'), ['#1', '#2']);
  assert.deepEqual(found(text, 'policy-wan-noprofile'), ['#1', '#2']);
  assert.deepEqual(found(text, 'policy-outbound-noprofile'), ['#3']);
});

test('administrative access over IPv6 or a secondary address counts', () => {
  const v6 = table('system interface', { wan1: 'set role wan\nset allowaccess ping\nconfig ipv6\nset ip6-allowaccess ping https\nend' });
  const second = table('system interface', { port1: `set ip 10.0.0.1 255.255.255.0\n${table('secondaryip', { 1: 'set ip 8.8.8.8 255.255.255.0\nset allowaccess ssh' })}` });
  assert.deepEqual(found(conf(v6), 'mgmt-on-wan'), ['wan1']);
  assert.deepEqual(found(conf(second), 'mgmt-on-wan'), ['port1']);
  assert.equal(cve.facts(conf(v6)).f.gui[0], 'HTTPS/HTTP administration on wan1');
});

test('any to any needs both ends of the same IP family', () => {
  const p = (src, dst6) => policy({ src, service: 'ALL', more: `set srcaddr6 "all"\nset dstaddr6 "${dst6}"` });
  assert.deepEqual(found(conf(table('firewall policy', { 1: p('h1', 'net6') })), 'policy-any-any'), []);
  assert.deepEqual(found(conf(table('firewall policy', { 1: p('h1', 'all') })), 'policy-any-any'), ['#1']);
});

test('releases out of support, and settings the release no longer has', (t) => {
  t.mock.timers.enable({ apis: ['Date'], now: new Date('2026-12-01') });
  const eos = (v) => found(conf('', v), 'firmware-eos').length;
  assert.deepEqual(['6.4.15', '7.0.17', '7.2.11', '7.6.4', '8.0.1'].map(eos), [1, 1, 1, 0, 0]);
  assert.equal(audit(conf('', '7.6.4')).validUntil, Date.parse('2030-01-26')); // worked out again when support ends
  assert.ok(audit('config system global\nend\n').notApplicable.includes('firmware-eos'));
  assert.deepEqual(['7.2.3', '7.2.4', '7.4.10'].map((v) => found(conf('', v), 'maintainer').length), [1, 0, 0]);
});

test('IPsec without encryption is weak', () => {
  assert.deepEqual(found(conf(table('vpn ipsec phase2-interface', { a: 'set proposal null-sha256', b: 'set proposal aes256gcm' })), 'ipsec-weak').length, 1);
});

test('a certificate with an unknown key type does not stop the audit', () => {
  const pem = `-----BEGIN CERTIFICATE-----
MIIBbzCCARWgAwIBAgIUURS5BnJ4jmhNplzoRCqSYH7IVewwCgYIKoZIzj0EAwIw
DDEKMAgGA1UEAwwBdDAgFw0yNjEyMjUwNTAyNDBaGA8yMDgxMDkyNzA1MDI0MFow
DDEKMAgGA1UEAwwBdDBZMBMGByqGSM49AgEGCCqGSM49AwF/A0IABJ21eFwHZMUj
dx2Eelcvqdm3JZoR1y7ScupVqVKFiagCRVOjfXT6t+jswbCxG07rN9VR8ZuePoTa
DsnL2izPY3ijUzBRMB0GA1UdDgQWBBSzXOWaSNU9LKL52+e127j64WLxPTAfBgNV
HSMEGDAWgBSzXOWaSNU9LKL52+e127j64WLxPTAPBgNVHRMBAf8EBTADAQH/MAoG
CCqGSM49BAMCA0gAMEUCIC0B9Mk26jJ4hAIEq+UzaWxtqRtl2uVzpiSM5sktwBSt
AiEArBqV5FIkq8tMhZBsj6OuHOyKJK9U3rLmgXNXr6OEg4A=
-----END CERTIFICATE-----`;
  assert.ok(audit(conf(table('vpn certificate remote', { odd: `set remote "${pem}"` }))).findings.length);
});

test('logging set up only inside a VDOM counts as remote logging', () => {
  const text = 'config log syslogd override-setting\nset status enable\nset server "10.0.0.5"\nend';
  assert.deepEqual(found(conf(text), 'log-remote'), []);
  assert.equal(found(conf(text), 'log-remote-encrypted').length, 1);
});

// ---------- CVEs ----------
const vendor = (...versions) => ({ id: 'CVE-2099-0001', descriptions: [], affected: [{ affectedData: [{ product: 'FortiOS', versions: versions.map((v) => ({ status: 'affected', ...v })) }] }] });
const text = (value) => ({ id: 'CVE-2099-0002', descriptions: [{ lang: 'en', value }] });
const nvd = (m, product = 'fortios') => ({ id: 'CVE-2099-0003', descriptions: [], configurations: [{ nodes: [{ cpeMatch: [{ vulnerable: true, criteria: `cpe:2.3:o:fortinet:${product}:*:*:*:*:*:*:*:*`, ...m }] }] }] });
const hits = (raw, ...versions) => versions.filter((v) => cve.slim(raw).ranges.some((r) => cve.inRange(cve.ver(v), r)));

test('versions compare as numbers and ranges keep their ends', () => {
  assert.deepEqual(hits(vendor({ version: '7.4.0', lessThanOrEqual: '7.4.9' }), '7.4.0', '7.4.9', '7.4.10'), ['7.4.0', '7.4.9']);
  assert.deepEqual(hits(vendor({ version: '7.4.0', lessThan: '7.4.10' }), '7.4.9', '7.4.10', '7.2.1'), ['7.4.9']);
  assert.deepEqual(hits(nvd({ versionStartExcluding: '7.4.3', versionEndExcluding: '7.4.10' }), '7.4.3', '7.4.4', '7.4.10'), ['7.4.4']);
  assert.deepEqual(hits(nvd({ versionStartIncluding: '7.4.0', versionEndExcluding: '7.4.10' }, 'fortiproxy'), '7.4.4'), []);
});

test('vendor ranges without a start or an end', () => {
  assert.deepEqual(hits(vendor({ version: '0', lessThanOrEqual: '7.0.5' }), '6.4.1', '7.0.5', '7.0.6'), ['6.4.1', '7.0.5']);
  assert.deepEqual(hits(vendor({ version: 'unspecified', lessThan: '7.0.5' }), '6.4.1', '7.0.5'), ['6.4.1']);
  assert.deepEqual(hits(vendor({ version: '7.4.2', lessThanOrEqual: '*' }), '7.4.1', '7.4.2', '7.6.0'), ['7.4.2', '7.6.0']);
});

test('ranges in the words of an advisory', () => {
  assert.deepEqual(hits(text('In FortiOS version 7.2.4 and below, version 7.0.11 and below, FortiProxy version 7.4.1 and below'), '7.2.4', '7.2.5', '7.0.11', '7.0.12', '7.4.1'), ['7.2.4', '7.0.11']);
  assert.deepEqual(hits(text('FortiOS 7.4.0 through 7.4.3, and 7.2.0 through 7.2.6 allows'), '7.4.3', '7.2.6', '7.2.7'), ['7.4.3', '7.2.6']);
  assert.deepEqual(hits(text('Fortinet FortiOS 5.0.x before 5.0.13 and 5.2.x before 5.2.4 allows'), '5.0.12', '5.0.13', '5.2.3', '5.2.4'), ['5.0.12', '5.2.3']);
  assert.deepEqual(hits(text('FortiOS 7.2 all versions, FortiOS 7.0.x and 6.4 all versions'), '7.2.20', '7.0.3', '6.4.1', '7.4.0'), ['7.2.20', '7.0.3', '6.4.1']);
});

test('no upgrade inside a branch that has no fix', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ravelin-cve-'));
  const file = path.join(dir, 'a.conf');
  fs.writeFileSync(file, conf('', '7.0.15'));
  const report = (raw) => cve.forBackup(file, [{ published: '', ...cve.slim(raw) }]).cves[0];
  try {
    const all = report({ ...vendor({ version: '7.0.0', lessThanOrEqual: '7.0.16' }), ...text('FortiOS 7.0 all versions') });
    assert.match(all.fix, /No fix listed for the 7\.0 branch/);
    assert.equal(all.fixedIn, null);
    const rest = report(vendor({ version: '7.0.0', lessThanOrEqual: '7.0.*' }));
    assert.match(rest.fix, /No fix listed for the 7\.0 branch/);
    assert.equal(rest.fixedIn, null);
    const fixed = report(vendor({ version: '7.0.0', lessThanOrEqual: '7.0.16' }));
    assert.deepEqual(fixed.fixedIn, [7, 0, 17]);
  } finally {
    fs.rmSync(dir, { recursive: true });
  }
});

// Runs `script`, which prints JSON, in a copy of lib/ with its own data/ and backups/, never the real ones.
function sandbox(script, files = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ravelin-audit-'));
  try {
    fs.cpSync(path.join(ROOT, 'lib'), path.join(dir, 'lib'), { recursive: true });
    for (const d of ['data', 'backups']) fs.mkdirSync(path.join(dir, d));
    for (const [f, content] of Object.entries(files)) fs.writeFileSync(path.join(dir, f), content);
    const modules = path.join(ROOT, 'node_modules');
    if (fs.existsSync(modules)) fs.symlinkSync(modules, path.join(dir, 'node_modules'));
    const env = { ...process.env, BACKUP_CLEANUP: 'on' };
    for (const k of Object.keys(env)) if (/^(BACKUP_KEEP_|CVE_|NVD_|DATABASE_URL)/.test(k)) delete env[k];
    const r = spawnSync(process.execPath, ['-e', `setInterval(() => {}, 1000); (async () => { ${script}\nprocess.exit(0); })()`], { cwd: dir, env, encoding: 'utf8', timeout: 30000 });
    assert.equal(r.status, 0, r.stderr);
    return JSON.parse(r.stdout.trim().split('\n').at(-1));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

test('an incomplete or empty CVE download never replaces the list', () => {
  const good = JSON.stringify({ fetchedAt: '2020-01-01T00:00:00Z', source: 'x', cves: [{ id: 'CVE-2099-1', ranges: [] }] });
  const run = (answer, cache = good) => sandbox(`
    const real = setTimeout; global.setTimeout = (f, ms, ...a) => real(f, ms > 1000 && ms < 60000 ? 0 : ms, ...a);
    global.fetch = async (url) => ({ ok: true, json: async () => (${answer})(Number(new URL(url).searchParams.get('startIndex'))) });
    const r = await require('./lib/cve').load();
    console.log(JSON.stringify({ n: r.db?.cves.length ?? null, id: r.db?.cves[0]?.id, error: r.source.error, disk: JSON.parse(require('fs').readFileSync('data/cve-cache.json')).cves?.[0]?.id }));`, { 'data/cve-cache.json': cache });
  const one = JSON.stringify({ cve: { ...vendor({ version: '7.4.0', lessThan: '7.4.3' }), id: 'CVE-2099-2' } });
  for (const answer of [
    '() => ({})',
    '() => ({ totalResults: 0, resultsPerPage: 0, vulnerabilities: [] })',
    `(at) => at ? { totalResults: 2, resultsPerPage: 0, vulnerabilities: [] } : { totalResults: 2, resultsPerPage: 1, vulnerabilities: [${one}] }`,
  ]) {
    const r = run(answer);
    assert.equal(r.id, 'CVE-2099-1', answer);
    assert.equal(r.disk, 'CVE-2099-1');
    assert.ok(r.error);
  }
  const complete = `() => ({ totalResults: 1, resultsPerPage: 1, vulnerabilities: [${one}] })`;
  assert.deepEqual(run(complete), { n: 1, id: 'CVE-2099-2', error: null, disk: 'CVE-2099-2' });
  assert.equal(run(complete, '{}').n, 1); // a damaged list is downloaded again
});

// ---------- threat feeds ----------
test('a feed reached through two groups is in both', () => {
  const r = threatfeeds.analyze(conf(table('system external-resource', { bad: 'set type address\nset resource "https://10.0.0.8/list"' })
    + table('firewall addrgrp', { top: 'set member "mid"', mid: 'set member "a" "b"', a: 'set member "c"', b: 'set member "c"', c: 'set member "bad"' })
    + table('firewall policy', { 1: policy({ src: 'b' }) })));
  assert.deepEqual(r.feeds[0].usedBy.groups.map((g) => g.name).sort(), ['a', 'b', 'c', 'mid', 'top']);
  assert.deepEqual(r.feeds[0].usedBy.policies.map((p) => p.id), ['1']);
});

test('odd feed entries do not break the rest', () => {
  const { ipColumns } = require('../lib/feedstore');
  const none = { subnet: null, start_ip: null, end_ip: null };
  assert.deepEqual(ipColumns('fe80::1%eth0'), none); // PostgreSQL refuses a zone, and with it the whole pull
  assert.deepEqual(ipColumns('10.0.0.0/8/9'), none);
  assert.equal(ipColumns(' 10.0.0.0/8 ').subnet, '10.0.0.0/8');
  const r = sandbox(`
    const m = require.resolve('./lib/fortigate');
    require.cache[m] = { id: m, filename: m, loaded: true, exports: { request: async () => ({ status: 200, body: Buffer.from(JSON.stringify({ results: { status: 'success', entries: [null, { entry: '10.0.0.1\\u0000', valid: true }, '10.0.0.2'] } })) }) } };
    const r = await require('./lib/threatfeeds').live({}, { feeds: [{ scope: null, name: 'x', type: 'address' }] }, ['root'], { full: true });
    console.log(JSON.stringify(r.feeds[0]));`);
  assert.equal(r.failed, undefined);
  assert.deepEqual(r.list.map((e) => e.entry), ['10.0.0.1', '10.0.0.2']);
});

// ---------- retention ----------
const HOUR = 36e5, DAY = 24 * HOUR;
const KEEP = { all: 7, daily: 90, weekly: 365, monthly: 1095 };

test('retention never deletes the newest backup, in any time zone or across clock changes', () => {
  // Runs once per zone, because a zone is fixed when Node starts.
  for (const TZ of ['UTC', 'America/New_York', 'Australia/Lord_Howe', 'Pacific/Kiritimati']) {
    const r = spawnSync(process.execPath, ['-e', `
      const { choose } = require('./lib/retention');
      const HOUR = 36e5, DAY = 24 * HOUR, keep = ${JSON.stringify(KEEP)};
      const now = Date.parse('2026-04-10T12:00:00Z');
      const files = [];
      for (let h = 0; h < 1300 * 24; h += 7) files.push({ file: 'a' + h, group: 'a', print: 'p' + h, takenAt: new Date(now - h * HOUR) });
      files.push({ file: 'only', group: 'b', print: 'x', takenAt: new Date(now - 5000 * DAY) });
      const gone = new Set(choose(files, { now, keep }).map((f) => f.file));
      const kept = files.filter((f) => !gone.has(f.file));
      const day = (d) => [d.getFullYear(), d.getMonth(), d.getDate()].join('-');
      const days = (list) => new Set(list.filter((f) => now - f.takenAt < 90 * DAY).map((f) => day(f.takenAt)));
      const daily = kept.filter((f) => f.group === 'a' && now - f.takenAt > 7 * DAY && now - f.takenAt <= 90 * DAY);
      console.log(JSON.stringify({ newest: !gone.has('a0') && !gone.has('only'), days: [days(files).size, days(kept).size],
        once: new Set(daily.map((f) => day(f.takenAt))).size === daily.length }));`], { cwd: ROOT, env: { ...process.env, TZ }, encoding: 'utf8' });
    assert.equal(r.status, 0, r.stderr);
    const { newest, days, once } = JSON.parse(r.stdout);
    assert.ok(newest, TZ);
    assert.equal(days[0], days[1], TZ);
    assert.ok(once, TZ);
  }
});

test('retention keeps what is needed, recent or unreadable', () => {
  const now = Date.now();
  const f = (file, days, print = 'same') => ({ file, group: 'a', print, takenAt: new Date(now - days * DAY) });
  const files = [f('old', 2000), f('needed', 1900), f('unreadable', 1800, null), f('mid', 3), f('hours', 0.5), f('new', 0.1)];
  assert.deepEqual(choose(files, { now, keep: KEEP, needed: new Set(['needed']) }).map((x) => [x.file, x.reason]), [['old', 'expired'], ['mid', 'duplicate']]);
});

test('an automatic cleanup stops when it would delete most of a small set', () => {
  assert.equal(tooMany(19, 20), true); // clock years ahead, one firewall
  assert.equal(tooMany(21, 100), true);
  assert.equal(tooMany(20, 100), false);
  assert.equal(tooMany(2, 120), false);
  assert.equal(tooMany(0, 0), false);
});

test('backups without details are told apart by their whole name', () => {
  assert.equal(stemOf('HQ_FW_A_10.0.0.1_2020-01-01T00-00-00.conf'), 'HQ_FW_A_10.0.0.1');
  assert.equal(stemOf('manual copy.conf'), 'manual copy.conf');
  const body = conf('config system global\nend').trim() + '\n';
  const files = {
    'backups/HQ_FW_A_10.0.0.1_2020-01-01T00-00-00.conf': body,
    'backups/HQ_FW_B_10.0.0.2_2020-02-01T00-00-00.conf': `${body}config system ntp\nend\n`,
    'backups/HQ_FW_B_10.0.0.2_2020-02-01T00-00-00.meta.json': 'null',
  };
  const r = sandbox(`
    const fs = require('fs');
    for (const f of fs.readdirSync('backups')) { const t = new Date(f.includes('FW_A') ? '2020-01-01' : '2020-02-01'); fs.utimesSync('backups/' + f, t, t); }
    const r = require('./lib/retention');
    const p = await r.plan();
    const done = await r.clean({ id: p.id });
    console.log(JSON.stringify({ remove: p.remove.length, deleted: done.deleted, left: fs.readdirSync('backups').filter((f) => f.endsWith('.conf')).length }));`, files);
  assert.deepEqual(r, { remove: 0, deleted: 0, left: 2 });
});

// ---------- worker ----------
test('a job that kills the audit worker fails, and the next one still runs', () => {
  const r = sandbox(`
    const fs = require('fs');
    fs.appendFileSync('lib/fingerprint.js', "\\nconst real = module.exports.fingerprint; module.exports.fingerprint = (t) => (t.includes('BOOM') ? process.exit(3) : real(t));");
    const s = require('./lib/auditstore');
    const all = await Promise.allSettled(['bad', 'good'].map((n) => s.fingerprintOf(require('path').resolve('backups', n + '.conf'))));
    console.log(JSON.stringify(all.map((x) => x.status)));`, { 'backups/bad.conf': 'BOOM', 'backups/good.conf': conf('config system global\nend') });
  assert.deepEqual(r, ['rejected', 'fulfilled']);
});
