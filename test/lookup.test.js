// Parsing and searching backups: slow regexes, quoted values, secrets.
const { test } = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const modules = process.env.TEST_NODE_MODULES;
if (modules) {
  process.env.NODE_PATH = modules;
  require('node:module').Module._initPaths();
}
const { search, scan, LIMITS } = require('../lib/search');
const { parse } = require('../lib/fgtparse');
const { extract } = require('../lib/extract');

const CONF = `#config-version=FG100F-7.4.12-FW-build2902-260505:opmode=0:vdom=0:user=admin
config system global
    set hostname "FW-TEST"
end
config system interface
    edit "wifi1"
        set ip 10.0.1.1 255.255.255.0
        set passphrase ENC AAAABBBB==
    next
end
config firewall address
    edit "${'a'.repeat(28)}!"
        set subnet 10.0.1.5 255.255.255.255
        set comment "a \\"b\\" \\\\
end
next"
    next
end
config vpn certificate local
    edit "cert"
        set password ENC CCCCDDDD==
        set private-key "-----BEGIN PRIVATE KEY-----
c2VjcmV0
-----END PRIVATE KEY-----"
    next
end
config vpn ipsec phase2-interface
    edit "p2"
        set src-subnet 10.0.1.5 255.255.255.0
        set dst-subnet 10.200.3.77 255.255.240.0
    next
end
`;

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ravelin-lookup-'));
const files = [{ name: 'fw.conf', path: path.join(dir, 'fw.conf') }];
fs.writeFileSync(files[0].path, CONF);
test.after(() => fs.rmSync(dir, { recursive: true, force: true }));

test('a search gives the same in a worker, and says what is wrong', async () => {
  for (const [q, options] of [['SUBNET'], ['SUBNET', { caseSensitive: true }], ['password <red'], ['edit "\\w+"', { regex: true, after: 2 }]]) {
    assert.deepEqual(await search(files, q, options), scan(files, q, options), q);
  }
  await assert.rejects(search(files, ''), /Search text is required/);
  await assert.rejects(search(files, '(', { regex: true }), /Invalid regex/);
});

test('a regex that never ends is stopped, without holding up the rest', { timeout: 30000 }, async (t) => {
  // Long enough to take years on any computer, and a shorter limit so that the test does not.
  const endless = [{ name: 'slow.conf', path: path.join(dir, 'slow.conf') }];
  fs.writeFileSync(endless[0].path, `config firewall address\n    edit "${'a'.repeat(60)}!"\n    next\nend\n`);
  const was = LIMITS.file;
  LIMITS.file = 700;
  let ticks = 0;
  const timer = setInterval(() => ticks++, 20);
  t.after(() => { clearInterval(timer); LIMITS.file = was; });
  const slow = Array.from({ length: 13 }, () => search(endless, '(a+)+$', { regex: true }).then(() => 'done', (e) => e.message));
  // More than two at once wait, and more than ten waiting are refused.
  assert.match(await slow[12], /Too many regex searches/);
  assert.equal((await search(files, 'subnet')).total, 3);
  for (const x of (await Promise.all(slow)).slice(0, 12)) assert.match(x, /takes too long/);
  assert.ok(ticks > 50, `this thread was held up: ${ticks} ticks`);
});

test('secrets are neither found nor shown', () => {
  for (const q of ['CCCCDDDD', 'c2VjcmV0', 'AAAABBBB']) assert.equal(scan(files, q).total, 0, q);
  for (const q of ['password <redacted>', 'REDACT']) assert.ok(scan(files, q).total > 0, q);
  // An ENC value is two words: under a name that does not tell, it was stored as it is.
  assert.equal(extract(CONF).interfaces[0].raw.passphrase, '<redacted>');
});

test('quoted values keep escapes and lines', () => {
  const [e] = parse(CONF).root.configs.find((c) => c.path === 'firewall address').entries;
  assert.equal(e.settings.comment[0], 'a "b" \\\nend\nnext');
  assert.equal(parse('set a "x\\"y" "" "é\\é"').root.settings.a.join('|'), 'x"y||éé');
});

test('a phase 2 subnet with host bits is stored as its network', () => {
  const [p2] = extract(CONF).phase2;
  assert.deepEqual([p2.src_subnet, p2.dst_subnet], ['10.0.1.0/24', '10.200.0.0/20']);
});
