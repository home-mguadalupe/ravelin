// Which backups to keep, and deleting the others together with their inventory snapshots.
//
// 1. Of consecutive backups with the same configuration, only the first (when it began) and
//    the last (the newest copy of it) are kept.
// 2. The others are thinned out as they get older: all, one per day, one per week, one per
//    month, none. The last one of each day, week or month stays.
//
// Never deleted: the newest backup of each firewall, those less than a day old, those taken
// before policies were deleted (their records point to them) and files that can't be read.
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { fingerprintOf } = require('./auditstore');
const { VERSION } = require('./fingerprint');
const { getPool } = require('./db');

const BACKUP_DIR = path.join(__dirname, '..', 'backups');
const DATA_DIR = path.join(__dirname, '..', 'data');
const CACHE_FILE = path.join(DATA_DIR, 'backup-fingerprints.json');
const LOG_FILE = path.join(DATA_DIR, 'backup-cleanup.jsonl');
const DAY_MS = 864e5;

// Without a valid choice nothing is deleted by itself.
const MODE = ['on', 'off'].includes(process.env.BACKUP_CLEANUP) ? process.env.BACKUP_CLEANUP : 'preview';
const days = (name, def, min) => {
  const v = process.env[name];
  const n = v === undefined || v.trim() === '' ? NaN : Number(v);
  return Math.max(min, Number.isFinite(n) && n >= 0 ? n : def);
};
const all = days('BACKUP_KEEP_ALL_DAYS', 7, 1);
const daily = days('BACKUP_KEEP_DAILY_DAYS', 90, all);
const weekly = days('BACKUP_KEEP_WEEKLY_DAYS', 365, daily);
const monthly = days('BACKUP_KEEP_MONTHLY_DAYS', 1095, weekly);
const KEEP = { all, daily, weekly, monthly };

// An automatic cleanup stops before deleting more than this because of age: that points to a
// wrong clock or setting. Repeated backups don't count, as their configuration is kept.
const MAX_AGED = 20;
const MAX_AGED_SHARE = 0.2;
// Few backups never reach MAX_AGED: for them, more than half.
const tooMany = (aged, total) => aged > total * MAX_AGED_SHARE && (aged > MAX_AGED || aged > total / 2);

// ---------- what to delete ----------
const pad = (n) => String(n).padStart(2, '0');
const dayOf = (d) => `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
const weekOf = (d) => dayOf(new Date(d.getFullYear(), d.getMonth(), d.getDate() - ((d.getDay() + 6) % 7))); // its Monday

function tierOf(takenAt, now, keep) {
  const age = (now - takenAt) / DAY_MS;
  if (age <= keep.all) return null;
  if (age <= keep.daily) return ['daily', dayOf(takenAt)];
  if (age <= keep.weekly) return ['weekly', weekOf(takenAt)];
  if (age <= keep.monthly) return ['monthly', dayOf(takenAt).slice(0, 7)];
  return ['expired', ''];
}

// files: [{ file, group, takenAt: Date, print }], print null when it can't be read.
// Returns [{ ...file, reason }]: duplicate, daily, weekly, monthly or expired.
function choose(files, { now = Date.now(), keep = KEEP, needed = new Set() } = {}) {
  const groups = new Map();
  for (const f of files) {
    if (!f.print) continue;
    if (!groups.has(f.group)) groups.set(f.group, []);
    groups.get(f.group).push(f);
  }
  const out = [];
  for (const list of groups.values()) {
    list.sort((a, b) => a.takenAt - b.takenAt || a.file.localeCompare(b.file));
    const newest = list.at(-1);
    const fixed = (f) => f === newest || now - f.takenAt < DAY_MS || needed.has(f.file);
    const left = list.filter((f, i) => {
      const repeated = i > 0 && i < list.length - 1 && list[i - 1].print === f.print && list[i + 1].print === f.print;
      if (!repeated || fixed(f)) return true;
      out.push({ ...f, reason: 'duplicate' });
      return false;
    });
    const seen = new Set();
    for (const f of left.reverse()) { // newest first, so the last one of each period stays
      const tier = tierOf(f.takenAt, now, keep);
      if (!tier) continue;
      const period = tier.join(' ');
      const extra = tier[0] === 'expired' || seen.has(period);
      seen.add(period);
      if (extra && !fixed(f)) out.push({ ...f, reason: tier[0] });
    }
  }
  return out.sort((a, b) => a.takenAt - b.takenAt || a.file.localeCompare(b.file));
}

// ---------- the backups there are ----------
// The "<name>_<host>" of a backup file; the whole name when it is not one of ours.
const stemOf = (file) => file.replace(/_\d{4}-\d\d-\d\dT[\d-]+\.conf$/, '');

let prints = null; // file -> { key, print }

function loadPrints() {
  try {
    const saved = JSON.parse(fs.readFileSync(CACHE_FILE, 'utf8'));
    if (saved.version === VERSION) return new Map(Object.entries(saved.files));
  } catch {} // missing or damaged: worked out again
  return new Map();
}

async function readFiles() {
  prints ??= loadPrints();
  const names = fs.readdirSync(BACKUP_DIR).filter((f) => f.endsWith('.conf'));
  const files = [];
  let changed = false;
  for (const file of names) {
    const full = path.join(BACKUP_DIR, file);
    try {
      const st = await fs.promises.stat(full);
      let meta = {};
      try {
        meta = JSON.parse(await fs.promises.readFile(full.replace(/\.conf$/, '.meta.json'), 'utf8')) || {};
      } catch {}
      const key = `${st.mtimeMs}|${st.size}`;
      let known = prints.get(file);
      if (known?.key !== key) {
        known = { key, print: await fingerprintOf(full).catch(() => null) };
        // Not remembered when it failed, so that it is tried again.
        if (known.print) { prints.set(file, known); changed = true; }
      }
      const taken = new Date(meta.takenAt ?? NaN);
      // Names can have "_" too: the host is what follows the last one.
      const [, name, host] = stemOf(file).match(/^(.*)_(.*)$/) || [null, stemOf(file), null];
      files.push({
        file, size: st.size, print: known.print, takenAt: isNaN(taken) ? st.mtime : taken,
        device: meta.hostname || name,
        // Two firewalls must never count as one. At worst one counts as two, which keeps more.
        group: JSON.stringify([meta.hostname || name, meta.host || host, meta.serial || null]),
      });
    } catch (err) {
      if (err.code !== 'ENOENT') throw err; // deleted meanwhile
    }
  }
  const present = new Set(names);
  for (const f of prints.keys()) if (!present.has(f)) { prints.delete(f); changed = true; }
  if (changed) {
    try {
      fs.writeFileSync(`${CACHE_FILE}.tmp`, JSON.stringify({ version: VERSION, files: Object.fromEntries(prints) }), { mode: 0o600 });
      fs.renameSync(`${CACHE_FILE}.tmp`, CACHE_FILE);
    } catch (err) {
      console.error(`Backup fingerprints not saved: ${err.message}`);
    }
  }
  return files;
}

// Backups the records of deleted policies point to. A database that can't be read fails the
// whole plan: without it there is no telling what is needed.
async function neededFiles() {
  if (!process.env.DATABASE_URL) return new Set();
  const { rows } = await getPool().query('SELECT DISTINCT backup_file FROM policy_deletions');
  return new Set(rows.map((r) => r.backup_file));
}

async function disk() {
  try {
    const s = await fs.promises.statfs(BACKUP_DIR);
    return { free: s.bavail * s.bsize, total: s.blocks * s.bsize, low: s.bavail < s.blocks * 0.1 };
  } catch {
    return null;
  }
}

// `id` names exactly this list of files, so that only what was seen gets deleted.
async function plan() {
  const files = await readFiles();
  const remove = choose(files, { needed: await neededFiles() });
  const aged = remove.filter((f) => f.reason !== 'duplicate').length;
  return {
    id: crypto.createHash('sha256').update(remove.map((f) => f.file).join('\n')).digest('hex').slice(0, 16),
    mode: MODE, keep: KEEP, total: files.length, unreadable: files.filter((f) => !f.print).map((f) => f.file),
    size: files.reduce((n, f) => n + f.size, 0), freed: remove.reduce((n, f) => n + f.size, 0),
    tooMany: tooMany(aged, files.length), aged, disk: await disk(),
    remove: remove.map(({ file, device, takenAt, size, reason }) => ({ file, device, takenAt, size, reason })),
  };
}

// ---------- deleting ----------
let running = false;

// `id` is the plan a person agreed to; without it this is the automatic cleanup.
async function clean({ id, by = 'automatic' } = {}) {
  if (running) throw new Error('A cleanup is already running');
  running = true;
  try {
    const p = await plan();
    if (id !== undefined && id !== p.id) throw new Error('The backups to delete have changed: check the list again');
    if (id === undefined && p.tooMany) {
      throw new Error(`Nothing was deleted: ${p.aged} of ${p.total} backups are due because of their age, more than expected. Check the server's date and the BACKUP_KEEP settings, then delete them from the Backups tab`);
    }
    const deleted = [];
    const errors = [];
    for (const { file, size } of p.remove) {
      const full = path.join(BACKUP_DIR, file);
      try {
        // The database first: if the file then stays, the next cleanup finds it again.
        if (process.env.DATABASE_URL) await getPool().query('DELETE FROM snapshots WHERE backup_file = $1', [file]);
        await fs.promises.rm(full, { force: true });
        await fs.promises.rm(full.replace(/\.conf$/, '.meta.json'), { force: true });
        await fs.promises.rm(path.join(DATA_DIR, 'audit-cache', `${file}.json`), { force: true });
        deleted.push({ file, size });
      } catch (err) {
        errors.push({ file, error: err.message });
      }
    }
    if (deleted.length || errors.length) {
      fs.appendFileSync(LOG_FILE, JSON.stringify({ at: new Date(), by, deleted: deleted.map((f) => f.file), errors }) + '\n', { mode: 0o600 });
      console.log(`Backup cleanup (${by}): ${deleted.length} deleted, ${errors.length} failed`);
    }
    return { deleted: deleted.length, freed: deleted.reduce((n, f) => n + f.size, 0), errors };
  } finally {
    running = false;
  }
}

module.exports = { MODE, KEEP, choose, tooMany, stemOf, plan, clean, disk };
