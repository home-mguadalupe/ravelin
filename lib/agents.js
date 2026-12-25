// AI agents: their tokens, the changes they asked for, and the log of what they did.
// Stored in data/agents.json (tokens only as hashes) and data/agent-log.jsonl.
//
// An agent's token only works under /api/agent/ (see agentapi.js), and nothing there changes a
// firewall: an agent asks, and an admin approves in the web UI.
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const users = require('./users');

const FILE = path.join(__dirname, '..', 'data', 'agents.json');
const LOG_FILE = path.join(__dirname, '..', 'data', 'agent-log.jsonl');
const MAX_LOG_BYTES = 10e6;       // then it becomes agent-log.jsonl.1
const MAX_DAYS = 90;              // life of a token
const MAX_REQUESTS = 500;         // kept; the oldest ones that never reached an admin's decision go first
const REQUEST_HOURS = 24;         // a request nobody decides on expires
const CALLS_PER_MINUTE = 60;
const LIVE_PER_MINUTE = 10;       // calls that read from the firewalls themselves

// What a token can ask for, on top of reading.
const ACCESS = {
  read: { label: 'Only read', types: [] },
  objects: { label: 'Ask for objects', types: ['address', 'addrgrp', 'service', 'servicegrp', 'schedule', 'schedonce'] },
  policies: { label: 'Ask for objects and policies', types: ['address', 'addrgrp', 'service', 'servicegrp', 'schedule', 'schedonce', 'policy'] },
};

const fail = (status, code, message, extra) => Object.assign(new Error(message), { status, code, ...extra });

// ---------- storage ----------
let state = { paused: false, agents: [], requests: [] };

let unsaved = false; // the last save failed, so the file is behind

// Written to another file first, and to the disk before the rename: neither a crash nor a power
// cut leaves half a file.
function save() {
  unsaved = true;
  const fd = fs.openSync(`${FILE}.tmp`, 'w', 0o600);
  try {
    fs.writeFileSync(fd, JSON.stringify(state, null, 1));
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  fs.renameSync(`${FILE}.tmp`, FILE);
  unsaved = false;
}

// save(), or `undo` when it fails: what was answered with an error must not count.
function saveOr(undo) {
  try { save(); } catch (err) { undo(); throw err; }
}

// For what can wait until the next save: a full disk does not have to stop who only reads.
function saveLater() {
  try { save(); } catch (err) { console.error(`Cannot save ${FILE}: ${err.message}`); }
}

function init() {
  let text;
  try {
    text = fs.readFileSync(FILE, 'utf8');
  } catch (err) {
    if (err.code !== 'ENOENT') throw new Error(`Cannot read ${FILE}: ${err.message}`);
    return;
  }
  try {
    const s = JSON.parse(text);
    if (!Array.isArray(s?.agents) || !Array.isArray(s.requests)) throw new Error('it has no agents or requests');
    state = { ...state, ...s };
  } catch (err) {
    // The rest of Ravelin does not need this file. Without it no token works, which is safe.
    const kept = `${FILE}.damaged-${Date.now()}`;
    fs.renameSync(FILE, kept);
    state.paused = true;
    save();
    console.error(`${FILE} is damaged (${err.message}). It is now ${kept}; agents are paused and need new tokens`);
    log({ call: 'agents.json was damaged', ok: false, outcome: `Kept as ${path.basename(kept)}. Agents are paused and need new tokens` });
    return;
  }
  const cut = state.requests.filter((r) => r.status === 'running');
  for (const r of cut) {
    Object.assign(r, { status: 'failed', note: 'Ravelin stopped while it was being applied: check the firewalls and the push log' });
  }
  if (cut.length) save();
}

let torn = true; // the last line may be cut short, by a crash or a full disk

// Never throws: what it reports has already happened, and the caller has to finish it.
function log(entry) {
  const line = JSON.stringify({ at: new Date().toISOString(), ...entry }) + '\n';
  let size = 0;
  try {
    size = fs.statSync(LOG_FILE).size;
    if (size > MAX_LOG_BYTES) {
      fs.renameSync(LOG_FILE, `${LOG_FILE}.1`);
      size = 0;
    }
  } catch {}
  try {
    fs.appendFileSync(LOG_FILE, (torn && size ? '\n' : '') + line, { mode: 0o600 });
    torn = false;
  } catch (err) {
    torn = true;
    console.error(`Cannot write ${LOG_FILE}: ${err.message}. Not logged: ${line.trim()}`);
  }
}

// The last lines of a file, without reading all of it.
function tail(file, limit) {
  let fd;
  try { fd = fs.openSync(file, 'r'); } catch { return []; }
  try {
    const { size } = fs.fstatSync(fd);
    for (let want = 128e3; ; want *= 4) {
      const buf = Buffer.alloc(Math.min(want, size));
      const got = fs.readSync(fd, buf, 0, buf.length, size - buf.length);
      const lines = buf.toString('utf8', 0, got).split('\n').slice(want < size ? 1 : 0).filter(Boolean); // the first may be half a line
      if (want >= size || lines.length >= limit) return lines.slice(-limit);
    }
  } finally {
    fs.closeSync(fd);
  }
}

function history(limit = 100) {
  let lines = tail(LOG_FILE, limit);
  if (lines.length < limit) lines = [...tail(`${LOG_FILE}.1`, limit - lines.length), ...lines];
  return lines.reverse().flatMap((l) => { try { return [JSON.parse(l)]; } catch { return []; } });
}

// ---------- tokens ----------
const sha256 = (s) => crypto.createHash('sha256').update(s).digest();
const expired = (a) => !(Date.parse(a.expiresAt) > Date.now()); // also when the date makes no sense
const publicAgent = ({ hash, ...a }) => ({ ...a, expired: expired(a) });

// Returns the token, which is not stored and cannot be shown again.
function create({ name, access, firewalls, days }, known, by) {
  name = String(name ?? '').trim();
  if (!/^[\w][\w .@-]{0,39}$/.test(name)) throw new Error('Name: 1-40 letters, digits, spaces, ".", "_", "-" or "@"');
  if (state.agents.some((a) => !a.revokedAt && a.name.toLowerCase() === name.toLowerCase())) throw new Error(`There is already an agent called "${name}"`);
  if (!Object.hasOwn(ACCESS, access)) throw new Error(`Access must be ${Object.keys(ACCESS).join(', ')}`);
  const ids = [...new Set(Array.isArray(firewalls) ? firewalls.map(String) : [])];
  if (!ids.length) throw new Error('Tick at least one firewall');
  if (ids.some((id) => !known.includes(id))) throw new Error('Firewall not found');
  days = Number(days);
  if (!Number.isInteger(days) || days < 1 || days > MAX_DAYS) throw new Error(`The token can last 1-${MAX_DAYS} days`);
  const id = crypto.randomBytes(6).toString('hex');
  const secret = crypto.randomBytes(32).toString('base64url');
  const agent = { id, name, access, firewalls: ids, createdBy: by, createdAt: new Date().toISOString(),
    expiresAt: new Date(Date.now() + days * 864e5).toISOString(), lastUsedAt: null, revokedAt: null, hash: sha256(secret).toString('base64') };
  state.agents.push(agent);
  saveOr(() => state.agents.pop());
  log({ agent: name, agentId: id, call: 'token created', by });
  return { agent: publicAgent(agent), token: `rvl_${id}_${secret}` };
}

function revoke(id, by) {
  const a = state.agents.find((x) => x.id === id);
  if (!a) return false;
  // It stays revoked when the save fails, and doing it again saves it.
  if (!a.revokedAt || unsaved) {
    a.revokedAt ??= new Date().toISOString();
    for (const r of state.requests) {
      if (r.agentId === id && r.status === 'pending') Object.assign(r, { status: 'cancelled', decidedAt: a.revokedAt, note: 'The token was revoked' });
    }
    save();
    for (const kind of ['all', 'live']) calls.delete(`${id}|${kind}`);
    log({ agent: a.name, agentId: id, call: 'token revoked', by });
  }
  return true;
}

// The stop button: while paused no agent gets an answer and no request can be approved.
function pause(paused, by) {
  const was = state.paused;
  state.paused = !!paused;
  saveOr(() => { state.paused ||= was; }); // when in doubt, paused
  log({ call: state.paused ? 'all agents paused' : 'all agents resumed', by });
}

// "<agent>|<kind>" -> times of the last minute. Not the time of day: when that is set back, an
// agent would have to wait for as long.
const calls = new Map();

function limit(agent, kind, max) {
  const key = `${agent.id}|${kind}`;
  const now = performance.now();
  const recent = (calls.get(key) || []).filter((t) => t > now - 60000);
  if (recent.length >= max) {
    const wait = Math.ceil((recent[0] + 60000 - now) / 1000);
    throw fail(429, 'rate_limited', `At most ${max} ${kind === 'live' ? 'calls that read from firewalls' : 'calls'} per minute: wait ${wait} s`, { retryAfter: wait });
  }
  calls.set(key, [...recent, now]);
}
const limitLive = (agent) => limit(agent, 'live', LIVE_PER_MINUTE);

// The agent of a request, from "Authorization: Bearer rvl_…"; throws when it may not go on.
async function authenticate(req) {
  const [, id, secret] = /^Bearer rvl_([0-9a-f]{12})_([\w-]{43})$/i.exec(req.headers.authorization || '') || [];
  const a = id && state.agents.find((x) => x.id === id.toLowerCase());
  if (!a || !crypto.timingSafeEqual(sha256(secret), Buffer.from(a.hash, 'base64'))) {
    throw fail(401, 'unauthorized', 'A valid agent token is needed: "Authorization: Bearer rvl_…"');
  }
  // Looked up first: nothing may change between the checks and the answer.
  const owner = await users.getWithHash(a.createdBy);
  if (a.revokedAt) throw fail(401, 'token_revoked', 'This token was revoked');
  if (expired(a)) throw fail(401, 'token_expired', 'This token has expired: ask an admin for a new one');
  if (state.paused) throw fail(403, 'paused', 'An admin has paused all agents. Do not retry: ask them');
  // A token does not outlive the admin rights of whoever made it.
  if (!owner || owner.disabled || owner.role !== 'admin') throw fail(401, 'owner_gone', 'The admin who created this token no longer is one: ask for a new token');
  limit(a, 'all', CALLS_PER_MINUTE);
  // Written at most once a minute.
  if (!a.lastUsedAt || Math.abs(Date.now() - Date.parse(a.lastUsedAt)) > 60000) {
    a.lastUsedAt = new Date().toISOString();
    saveLater();
  }
  return publicAgent(a);
}

// ---------- requests ----------
// status: pending -> running -> done | failed, or rejected | cancelled | expired.
function requests() {
  const late = state.requests.filter((r) => r.status === 'pending' && Date.parse(r.expiresAt) < Date.now());
  for (const r of late) Object.assign(r, { status: 'expired', decidedAt: r.expiresAt });
  if (late.length) saveLater();
  return state.requests;
}

function addRequest(r) {
  // Checking a change takes seconds: the token may have been revoked or the agents paused meanwhile.
  if (state.agents.find((a) => a.id === r.agentId)?.revokedAt) throw fail(401, 'token_revoked', 'This token was revoked');
  if (state.paused) throw fail(403, 'paused', 'An admin has paused all agents. Do not retry: ask them');
  const now = Date.now();
  const rec = { id: crypto.randomUUID(), status: 'pending', at: new Date(now).toISOString(), expiresAt: new Date(now + REQUEST_HOURS * 3600e3).toISOString(), ...r };
  const was = state.requests;
  state.requests = [...was, rec];
  while (state.requests.length > MAX_REQUESTS) {
    // An agent that asks and withdraws all day does not push out what was done to the firewalls.
    let old = state.requests.findIndex((x) => ['cancelled', 'expired'].includes(x.status));
    if (old === -1) old = state.requests.findIndex((x) => !['pending', 'running'].includes(x.status));
    if (old === -1) break;
    state.requests.splice(old, 1);
  }
  saveOr(() => { state.requests = was; });
  return rec;
}

function setRequest(r, fields) {
  const was = { ...r };
  Object.assign(r, fields);
  // A decision that was not saved was not taken. The result of a running one is kept: the
  // firewalls have changed.
  saveOr(() => {
    if (was.status !== 'pending') return;
    for (const k of Object.keys(fields)) if (!(k in was)) delete r[k];
    Object.assign(r, was);
  });
}

module.exports = {
  ACCESS, MAX_DAYS, REQUEST_HOURS, CALLS_PER_MINUTE, LIVE_PER_MINUTE, fail,
  init, create, revoke, pause, authenticate, limitLive, requests, addRequest, setRequest, log, history,
  list: () => state.agents.map(publicAgent),
  paused: () => state.paused,
};
