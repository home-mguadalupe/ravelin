// The store of agents: what happens to tokens, requests and the log when the disk is full, a file
// is damaged or the clock moves. Runs lib/agents.js alone, on a copy in a temporary folder.
const { test, beforeEach, afterEach, mock } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

let dir, agents, owner, said;
const file = (name) => path.join(dir, 'data', name);
const saved = () => JSON.parse(fs.readFileSync(file('agents.json'), 'utf8'));
const load = () => {
  const lib = path.join(dir, 'lib', 'agents.js');
  delete require.cache[require.resolve(lib)];
  agents = require(lib);
  require(path.join(dir, 'lib', 'users.js')).getWithHash = () => owner();
  agents.init();
};
const create = (name = 'one') => agents.create({ name, access: 'policies', firewalls: ['f'], days: 1 }, ['f'], 'admin');
const enter = (token) => agents.authenticate({ headers: { authorization: `Bearer ${token}` } });
const add = (more) => agents.addRequest({ agentId: 'x', op: {}, ...more });
const diskFull = () => mock.method(fs, 'writeFileSync', () => { throw Object.assign(new Error('ENOSPC: no space left'), { code: 'ENOSPC' }); });
const code = (c) => (err) => err.code === c;

beforeEach(() => {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ravelin-tokens-'));
  for (const d of ['lib', 'data']) fs.mkdirSync(path.join(dir, d));
  fs.copyFileSync(path.join(__dirname, '..', 'lib', 'agents.js'), path.join(dir, 'lib', 'agents.js'));
  fs.writeFileSync(path.join(dir, 'lib', 'users.js'), 'module.exports = {};');
  owner = async () => ({ role: 'admin' });
  said = mock.method(console, 'error', () => {});
  load();
});
afterEach(() => {
  mock.restoreAll();
  fs.rmSync(dir, { recursive: true });
});

test('a token revoked while the disk is full stays revoked, and doing it again saves it', async () => {
  const { agent, token } = create();
  const full = diskFull();
  assert.throws(() => agents.revoke(agent.id, 'admin'), code('ENOSPC'));
  await assert.rejects(enter(token), code('token_revoked'));
  full.mock.restore();
  assert.equal(agents.revoke(agent.id, 'admin'), true);
  load();
  await assert.rejects(enter(token), code('token_revoked'));
});

test('what could not be saved did not happen', () => {
  const r = add();
  const full = diskFull();
  assert.throws(() => create(), code('ENOSPC'));
  assert.throws(() => add(), code('ENOSPC'));
  assert.throws(() => agents.setRequest(r, { status: 'running', decidedBy: 'admin' }), code('ENOSPC'));
  assert.throws(() => agents.pause(true, 'admin'), code('ENOSPC'));
  assert.equal(agents.paused(), true); // the stop button works anyway
  assert.throws(() => agents.pause(false, 'admin'), code('ENOSPC'));
  assert.equal(agents.paused(), true);
  full.mock.restore();
  assert.equal(agents.list().length, 0);
  assert.deepEqual(agents.requests(), [r]);
  assert.equal(r.status, 'pending');
  assert.ok(!('decidedBy' in r));
});

test('the result of a change is kept in memory when it cannot be saved', () => {
  const r = add();
  agents.setRequest(r, { status: 'running' });
  const full = diskFull();
  assert.throws(() => agents.setRequest(r, { status: 'done', results: [1] }), code('ENOSPC'));
  full.mock.restore();
  agents.pause(false, 'admin');
  assert.equal(saved().requests[0].status, 'done');
});

test('a full disk does not stop an agent that reads, and the log goes to the console', async () => {
  const { token } = create();
  diskFull();
  mock.method(fs, 'appendFileSync', () => { throw new Error('ENOSPC'); });
  await enter(token);
  agents.log({ call: 'find_ip' });
  assert.match(said.mock.calls.at(-1).arguments[0], /"call":"find_ip"/);
});

for (const [what, text] of [['half a file', '{"paused": false, "agents": ['], ['an empty file', ''], ['null', 'null'], ['no lists', '{"agents":{}}']]) {
  test(`damaged agents.json (${what}): Ravelin starts with no agents, paused, and keeps the file`, () => {
    fs.writeFileSync(file('agents.json'), text);
    load();
    assert.equal(agents.paused(), true);
    assert.deepEqual([agents.list(), agents.requests()], [[], []]);
    const kept = fs.readdirSync(path.join(dir, 'data')).find((f) => f.startsWith('agents.json.damaged-'));
    assert.equal(fs.readFileSync(file(kept), 'utf8'), text);
    assert.equal(agents.history()[0].call, 'agents.json was damaged');
    load();
    assert.equal(agents.paused(), true);
  });
}

test('a token without a readable end date has expired', async () => {
  const { token } = create();
  const s = saved();
  s.agents[0].expiresAt = 'soon';
  fs.writeFileSync(file('agents.json'), JSON.stringify(s));
  load();
  assert.equal(agents.list()[0].expired, true);
  await assert.rejects(enter(token), code('token_expired'));
});

test('a token revoked during the check does not get in, and a revoked or paused agent leaves no request', async () => {
  const { agent, token } = create();
  let go;
  owner = () => new Promise((resolve) => { go = resolve; });
  const entering = enter(token);
  agents.revoke(agent.id, 'admin');
  go({ role: 'admin' });
  await assert.rejects(entering, code('token_revoked'));
  assert.throws(() => add({ agentId: agent.id }), code('token_revoked'));
  agents.pause(true, 'admin');
  assert.throws(() => add(), code('paused'));
  assert.equal(agents.requests().length, 0);
});

test('the limit is per minute, also when the clock is set back', async () => {
  const { token } = create();
  let now = 1e6;
  mock.method(performance, 'now', () => now);
  for (let i = 0; i < agents.CALLS_PER_MINUTE; i++) await enter(token);
  mock.method(Date, 'now', () => 0);
  now += 59999.5;
  await assert.rejects(enter(token), (err) => err.code === 'rate_limited' && err.retryAfter === 1);
  now += 0.5;
  await enter(token);
});

test('over 500 requests, withdrawn ones go before what was done, and waiting ones never', () => {
  const done = add();
  agents.setRequest(done, { status: 'done' });
  const waiting = add();
  for (let i = 0; i < 510; i++) agents.setRequest(add(), { status: 'cancelled' });
  assert.equal(agents.requests().length, 500);
  assert.deepEqual(agents.requests().slice(0, 2), [done, waiting]);
});

test('the log: the newest lines, across a rotation, a long file and a line cut short', () => {
  const lines = (from, to, pad = '') => Array.from({ length: to - from }, (_, i) => `${JSON.stringify({ n: from + i, pad })}\n`).join('');
  fs.writeFileSync(file('agent-log.jsonl'), lines(0, 11000, 'ñ'.repeat(500))); // over 10 MB
  assert.deepEqual(agents.history(300).map((x) => x.n), Array.from({ length: 300 }, (_, i) => 10999 - i));
  agents.log({ n: 11000 });
  assert.ok(fs.statSync(file('agent-log.jsonl')).size < 1000);
  assert.deepEqual(agents.history(3).map((x) => x.n), [11000, 10999, 10998]);
  fs.appendFileSync(file('agent-log.jsonl'), '{"n":110');
  load();
  agents.log({ n: 11002 });
  assert.equal(agents.history(1)[0].n, 11002);
});
