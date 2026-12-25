// Worker thread of auditstore.js: audits backup files and keeps the results on disk.
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { parentPort } = require('node:worker_threads');
const { audit } = require('./audit');
const mitigation = require('./mitigation');
const { listPolicies, policyBlocks } = require('./policies');
const ipplaces = require('./ipplaces');
const { fingerprint } = require('./fingerprint');

const BACKUP_DIR = path.join(__dirname, '..', 'backups');
const CACHE_DIR = path.join(__dirname, '..', 'data', 'audit-cache');

// Results of another version of the checks are not reused.
const VERSION = crypto.createHash('sha256')
  .update(fs.readFileSync(path.join(__dirname, 'audit.js')))
  .update(fs.readFileSync(path.join(__dirname, 'fgtparse.js')))
  .digest('hex');

// Without the cache on disk everything still works, only slower after a restart.
let diskError = false;
function onDisk(work) {
  try {
    return work();
  } catch (err) {
    if (err.code !== 'ENOENT' && !diskError) {
      diskError = true;
      console.error(`Audit cache in ${CACHE_DIR} not usable: ${err.message}`);
    }
    return null;
  }
}

// Results of backups that were deleted are deleted too.
onDisk(() => {
  fs.mkdirSync(CACHE_DIR, { recursive: true, mode: 0o700 });
  for (const f of fs.readdirSync(CACHE_DIR)) {
    if (!fs.existsSync(path.join(BACKUP_DIR, f.replace(/\.json(\.tmp)?$/, '')))) fs.unlinkSync(path.join(CACHE_DIR, f));
  }
});

function auditFile({ full, key }) {
  const file = path.join(CACHE_DIR, `${path.basename(full)}.json`);
  const saved = onDisk(() => {
    try {
      return JSON.parse(fs.readFileSync(file, 'utf8'));
    } catch (err) {
      if (err instanceof SyntaxError) return null; // damaged: audited again
      throw err;
    }
  });
  if (saved && saved.version === VERSION && saved.key === key
    && !(saved.result.validUntil && Date.now() > saved.result.validUntil)) return saved.result;

  const result = audit(fs.readFileSync(full, 'utf8'));
  onDisk(() => {
    fs.writeFileSync(`${file}.tmp`, JSON.stringify({ version: VERSION, key, result }), { mode: 0o600 });
    fs.renameSync(`${file}.tmp`, file);
  });
  return result;
}

// The addresses in the newest backups, so that only the first lookup has to read them.
const MAX_INDEXES = 100;
const indexes = new Map();
function findIp({ full, key, queries, broader, ignore }) {
  if (!indexes.has(key)) {
    const rows = ipplaces.index(fs.readFileSync(full, 'utf8'));
    if (indexes.size >= MAX_INDEXES) indexes.delete(indexes.keys().next().value);
    indexes.set(key, rows);
  }
  return ipplaces.find(indexes.get(key), queries, broader, ignore);
}

parentPort.on('message', (job) => {
  try {
    const result = job.kind === 'audit' ? auditFile(job)
      : job.kind === 'fingerprint' ? fingerprint(fs.readFileSync(job.full, 'utf8'))
      : job.kind === 'policyblocks' ? policyBlocks(fs.readFileSync(job.full, 'utf8'), job.wanted)
      : job.kind === 'findip' ? findIp(job)
      : job.kind === 'policies' ? listPolicies(fs.readFileSync(job.full, 'utf8'))
      : mitigation.analyze(fs.readFileSync(job.full, 'utf8'), job.result);
    parentPort.postMessage({ result });
  } catch (err) {
    parentPort.postMessage({ error: err.message || String(err) });
  }
});
