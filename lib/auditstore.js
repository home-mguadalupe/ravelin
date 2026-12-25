// Audits of backup files, worked out in a worker thread so that a big configuration never
// holds up the web server. Results are kept in memory and in data/audit-cache/, so each
// backup is audited once, also across restarts.
const fs = require('node:fs');
const path = require('node:path');
const { Worker } = require('node:worker_threads');

const MAX_CACHED = 2000;

// ---------- worker ----------
// One job at a time: if the worker dies (e.g. out of memory), only that job fails.
let worker = null;
let current = null;
const queue = [];

function finish(err, result) {
  const job = current;
  current = null;
  if (job) err ? job.reject(err) : job.resolve(result);
  next();
}

function start() {
  const w = new Worker(path.join(__dirname, 'auditworker.js'));
  w.on('message', ({ error, result }) => finish(error ? new Error(error) : null, result));
  const died = (err) => {
    if (worker !== w) return;
    worker = null;
    console.error(`Audit worker stopped: ${err.message}`);
    finish(err);
  };
  w.on('error', died);
  w.on('exit', (code) => died(new Error(`exit code ${code}`)));
  w.unref();
  return w;
}

function next() {
  if (current || !queue.length) return;
  current = queue.shift();
  try {
    worker ??= start();
    worker.postMessage(current.message);
  } catch (err) {
    finish(err);
  }
}

const run = (message) => new Promise((resolve, reject) => {
  queue.push({ message, resolve, reject });
  next();
});

// ---------- cache ----------
// Backup files never change once written; requests for the same one share its job.
function cached(cache, key, work) {
  const hit = cache.get(key);
  // An audit is out of date once one of its certificates starts to expire (see audit.js).
  if (hit && !(hit.validUntil && Date.now() > hit.validUntil)) return hit.promise;
  if (cache.size >= MAX_CACHED) cache.clear();
  const entry = { validUntil: null, promise: work() };
  cache.set(key, entry);
  entry.promise.then(
    (r) => { entry.validUntil = r.validUntil; },
    () => { if (cache.get(key) === entry) cache.delete(key); },
  );
  return entry.promise;
}

function keyOf(full) {
  const st = fs.statSync(full);
  return `${path.basename(full)}|${st.mtimeMs}|${st.size}`;
}

const audits = new Map();
const mitigations = new Map();
const policyLists = new Map();

async function auditFile(full) {
  const key = keyOf(full);
  return cached(audits, key, () => run({ kind: 'audit', full, key }));
}

// Risky policies of a backup and how to fix them (mitigation.js).
async function mitigationFor(full) {
  const result = await auditFile(full);
  return cached(mitigations, keyOf(full), () => run({ kind: 'mitigation', full, result }));
}

// Every policy of a backup, enabled or not (policies.js).
async function policiesFor(full) {
  return cached(policyLists, keyOf(full), () => run({ kind: 'policies', full }));
}

// The configuration text of some policies of a backup (policies.js).
const policyBlocks = (full, wanted) => run({ kind: 'policyblocks', full, wanted });

// Where a backup has any of some IPs or networks (ipplaces.js).
const findIp = async (full, queries, broader, ignore) => run({ kind: 'findip', full, key: keyOf(full), queries, broader, ignore });

// Same for backups of an unchanged configuration (fingerprint.js).
const fingerprintOf = (full) => run({ kind: 'fingerprint', full });

module.exports = { fingerprintOf, auditFile, mitigationFor, policiesFor, policyBlocks, findIp };
