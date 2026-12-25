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
const MAX_REQUESTS = 500;         // kept; the oldest decided ones go first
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

// Written to another file first, so a crash never leaves half a file.
function save() {
  fs.writeFileSync(`${FILE}.tmp`, JSON.stringify(state, null, 1), { mode: 0o600 });
  fs.renameSync(`${FILE}.tmp`, FILE);
}

function init() {
  try {
    state = { ...state, ...JSON.parse(fs.readFileSync(FILE, 'utf8')) };
  } catch (err) {
    if (err.code !== 'ENOENT') throw new Error(`Cannot read ${FILE}: ${err.message}`);
    return;
  }
  const cut = state.requests.filter((r) => r.status === 'running');
  for (const r of cut) {
    Object.assign(r, { status: 'failed', note: 'Ravelin stopped while it was being applied: check the firewalls and the push log' });
  }
  if (cut.length) save();
}

function log(entry) {
  try {
    if (fs.statSync(LOG_FILE).size > MAX_LOG_BYTES) fs.renameSync(LOG_FILE, `${LOG_FILE}.1`);
  } catch {}
  fs.appendFileSync(LOG_FILE, JSON.stringify({ at: new Date().toISOString(), ...entry }) + '\n', { mode: 0o600 });
}

function history(limit = 100) {
  let lines;
  try {
    lines = fs.readFileSync(LOG_FILE, 'utf8').trim().split('\n');
  } catch {
    return [];
  }
  return lines.slice(-limit).reverse().flatMap((l) => { try { return [JSON.parse(l)]; } catch { return []; } });
}

// ---------- tokens ----------
const sha256 = (s) => crypto.createHash('sha256').update(s).digest();
const publicAgent = ({ hash, ...a }) => ({ ...a, expired: Date.parse(a.expiresAt) < Date.now() });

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
  save();
  log({ agent: name, agentId: id, call: 'token created', by });
  return { agent: publicAgent(agent), token: `rvl_${id}_${secret}` };
}

function revoke(id, by) {
  const a = state.agents.find((x) => x.id === id);
  if (!a) return false;
  if (!a.revokedAt) {
    a.revokedAt = new Date().toISOString();
    for (const r of state.requests) {
      if (r.agentId === id && r.status === 'pending') Object.assign(r, { status: 'cancelled', decidedAt: a.revokedAt, note: 'The token was revoked' });
    }
    save();
    log({ agent: a.name, agentId: id, call: 'token revoked', by });
  }
  return true;
}

// The stop button: while paused no agent gets an answer and no request can be approved.
function pause(paused, by) {
  state.paused = !!paused;
  save();
  log({ call: state.paused ? 'all agents paused' : 'all agents resumed', by });
}

const calls = new Map(); // "<agent>|<kind>" -> times of the last minute

function limit(agent, kind, max) {
  const key = `${agent.id}|${kind}`;
  const recent = (calls.get(key) || []).filter((t) => t > Date.now() - 60000);
  if (recent.length >= max) {
    const wait = Math.ceil((recent[0] + 60000 - Date.now()) / 1000);
    throw fail(429, 'rate_limited', `At most ${max} ${kind === 'live' ? 'calls that read from firewalls' : 'calls'} per minute: wait ${wait} s`, { retryAfter: wait });
  }
  calls.set(key, [...recent, Date.now()]);
}
const limitLive = (agent) => limit(agent, 'live', LIVE_PER_MINUTE);

// The agent of a request, from "Authorization: Bearer rvl_…"; throws when it may not go on.
async function authenticate(req) {
  const [, id, secret] = /^Bearer rvl_([0-9a-f]{12})_([\w-]{43})$/i.exec(req.headers.authorization || '') || [];
  const a = id && state.agents.find((x) => x.id === id.toLowerCase());
  if (!a || !crypto.timingSafeEqual(sha256(secret), Buffer.from(a.hash, 'base64'))) {
    throw fail(401, 'unauthorized', 'A valid agent token is needed: "Authorization: Bearer rvl_…"');
  }
  if (a.revokedAt) throw fail(401, 'token_revoked', 'This token was revoked');
  if (Date.parse(a.expiresAt) < Date.now()) throw fail(401, 'token_expired', 'This token has expired: ask an admin for a new one');
  if (state.paused) throw fail(403, 'paused', 'An admin has paused all agents. Do not retry: ask them');
  // A token does not outlive the admin rights of whoever made it.
  const owner = await users.getWithHash(a.createdBy);
  if (!owner || owner.disabled || owner.role !== 'admin') throw fail(401, 'owner_gone', 'The admin who created this token no longer is one: ask for a new token');
  limit(a, 'all', CALLS_PER_MINUTE);
  // Written at most once a minute.
  if (!a.lastUsedAt || Date.now() - Date.parse(a.lastUsedAt) > 60000) {
    a.lastUsedAt = new Date().toISOString();
    save();
  }
  return publicAgent(a);
}

// ---------- requests ----------
// status: pending -> running -> done | failed, or rejected | cancelled | expired.
function requests() {
  const late = state.requests.filter((r) => r.status === 'pending' && Date.parse(r.expiresAt) < Date.now());
  for (const r of late) Object.assign(r, { status: 'expired', decidedAt: r.expiresAt });
  if (late.length) save();
  return state.requests;
}

function addRequest(r) {
  const now = Date.now();
  const rec = { id: crypto.randomUUID(), status: 'pending', at: new Date(now).toISOString(), expiresAt: new Date(now + REQUEST_HOURS * 3600e3).toISOString(), ...r };
  state.requests.push(rec);
  while (state.requests.length > MAX_REQUESTS) {
    const old = state.requests.findIndex((x) => !['pending', 'running'].includes(x.status));
    if (old === -1) break;
    state.requests.splice(old, 1);
  }
  save();
  return rec;
}

function setRequest(r, fields) {
  Object.assign(r, fields);
  save();
}

module.exports = {
  ACCESS, MAX_DAYS, REQUEST_HOURS, CALLS_PER_MINUTE, LIVE_PER_MINUTE, fail,
  init, create, revoke, pause, authenticate, limitLive, requests, addRequest, setRequest, log, history,
  list: () => state.agents.map(publicAgent),
  paused: () => state.paused,
};
