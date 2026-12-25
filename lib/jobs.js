// Backups and routing-table pulls, run from the UI and automatically on a schedule, so the
// inventory stays current without anyone clicking anything.
const fs = require('node:fs');
const path = require('node:path');
const { testConnection, backupConfig } = require('./fortigate');
const firewalls = require('./firewalls');
const { auditFile } = require('./auditstore');
const retention = require('./retention');

const BACKUP_DIR = path.join(__dirname, '..', 'backups');
const inventory = process.env.DATABASE_URL ? require('./inventory') : null;
const routes = process.env.DATABASE_URL ? require('./routes') : null;
const feedstore = process.env.DATABASE_URL ? require('./feedstore') : null;
const usage = process.env.DATABASE_URL ? require('./usage') : null;

// 0 turns a job off. Routes change far more often than config, so they refresh more often.
const hours = (v, def) => (v === undefined || v === '' ? def : Math.max(0, Number(v) || 0));
const BACKUP_HOURS = hours(process.env.AUTO_BACKUP_HOURS, 24);
const ROUTES_HOURS = routes ? hours(process.env.AUTO_ROUTES_HOURS, 1) : 0;
// Threat feed status and contents (needs the database too).
const FEEDS_HOURS = feedstore ? hours(process.env.AUTO_FEEDS_HOURS, 1) : 0;
// When each policy was last used. Often, because a restart of the firewall erases it there.
const USAGE_HOURS = usage ? hours(process.env.AUTO_USAGE_HOURS, 1) : 0;
const TICK_MS = 5 * 60 * 1000;
const RETRY_MS = 30 * 60 * 1000;  // a firewall that failed is retried after this, not every tick
const CLEANUP_MS = 24 * 60 * 60 * 1000;
const PARALLEL = 4;

const safeName = (s) => s.replace(/[^a-zA-Z0-9._-]/g, '_');

// Firewalls added without a name take the device hostname once it is reachable.
async function syncName(fw, hostname) {
  if (!fw.autoName || !hostname) return;
  fw.name = hostname;
  fw.autoName = false;
  await firewalls.rename(fw.id, fw.name);
}

async function pullRoutes(fw, status) {
  const r = await routes.pull(fw, status);
  await syncName(fw, r.hostname);
  return r;
}

// Saves the config, loads it into the inventory and stores the routing table next to it.
// Inventory and route failures don't fail the backup; they are reported in the result.
async function backup(fw) {
  // Device status gives the serial, which the config file itself does not contain.
  const status = await testConnection(fw);
  await syncName(fw, status.hostname);
  const config = await backupConfig(fw);
  const takenAt = new Date();
  const stamp = takenAt.toISOString().replace(/[:.]/g, '-').slice(0, 19);
  const file = `${safeName(fw.name)}_${safeName(fw.host)}_${stamp}.conf`;
  const full = path.join(BACKUP_DIR, file);
  const metaFile = full.replace(/\.conf$/, '.meta.json');
  const meta = { ...status, host: fw.host, firewallName: fw.name, takenAt };
  // Renamed when both are whole: half a file (a full disk) must not pass as the newest backup.
  try {
    fs.writeFileSync(`${full}.tmp`, config, { mode: 0o600 });
    fs.writeFileSync(metaFile, JSON.stringify(meta, null, 2), { mode: 0o600 });
    fs.renameSync(`${full}.tmp`, full);
  } catch (err) {
    for (const f of [`${full}.tmp`, metaFile]) fs.rmSync(f, { force: true });
    throw err;
  }
  auditFile(full).catch(() => {});  // in the background, so it is ready when someone looks

  let ingest = null;
  let routeResult = null;
  if (inventory) {
    try {
      ingest = await inventory.ingestFile(full);
    } catch (err) {
      ingest = { error: `Backup saved, but inventory ingest failed: ${err.message}` };
    }
    try {
      routeResult = await pullRoutes(fw, status);
    } catch (err) {
      routeResult = { error: `Routing table not saved: ${err.message}` };
    }
  }
  return { file, size: config.length, ingest, routes: routeResult };
}

// ---------- schedule ----------
// results: firewall id -> last automatic backup / routes run; feeds, usage: the same for threat feeds
// and policy usage, kept apart so that their failures never hold back a backup.
const state = { running: false, lastTick: null, results: {}, feeds: {}, usage: {}, cleanup: null, disk: null };

// Newest backup file of a firewall (files are named "<name>_<host>_<time>.conf").
function lastBackup(fw) {
  let newest = 0;
  for (const f of fs.readdirSync(BACKUP_DIR)) {
    if (f.endsWith('.conf') && f.includes(`_${safeName(fw.host)}_`)) {
      newest = Math.max(newest, fs.statSync(path.join(BACKUP_DIR, f)).mtimeMs);
    }
  }
  return newest;
}

// Deletes the backups that need not be kept, once a day (sooner after a failure).
async function cleanUp() {
  state.disk = await retention.disk();
  if (retention.MODE !== 'on') return;
  const last = state.cleanup;
  if (last && Date.now() - last.at < (last.ok ? CLEANUP_MS : RETRY_MS)) return;
  const at = new Date();
  try {
    const r = await retention.clean();
    const failed = r.errors.length ? `${r.errors.length} backups could not be deleted: ${r.errors[0].error}` : undefined;
    state.cleanup = { at, ok: !failed, deleted: r.deleted, error: failed };
  } catch (err) {
    state.cleanup = { at, ok: false, error: err.message };
  }
  if (state.cleanup.error) console.error(`Backup cleanup: ${state.cleanup.error}`);
}

async function tick() {
  if (state.running) return;
  state.running = true;
  state.lastTick = new Date();
  try {
    const now = Date.now();
    const pulled = ROUTES_HOURS ? await routes.lastPulls() : new Map();
    const fed = FEEDS_HOURS ? await feedstore.lastPulls() : new Map();
    const used = USAGE_HOURS ? await usage.lastPulls() : new Map();
    const due = [];
    const failedLately = (r) => r?.error && now - new Date(r.at) < RETRY_MS;
    for (const fw of await firewalls.list()) {
      if (!failedLately(state.results[fw.id])) {
        if (BACKUP_HOURS && now - lastBackup(fw) >= BACKUP_HOURS * 36e5) due.push([fw.id, 'backup']);
        else if (ROUTES_HOURS && now - (pulled.get(fw.id) || 0) >= ROUTES_HOURS * 36e5) due.push([fw.id, 'routes']);
      }
      if (FEEDS_HOURS && !failedLately(state.feeds[fw.id]) && now - (fed.get(fw.id) || 0) >= FEEDS_HOURS * 36e5) due.push([fw.id, 'feeds']);
      if (USAGE_HOURS && !failedLately(state.usage[fw.id]) && now - (used.get(fw.id) || 0) >= USAGE_HOURS * 36e5) due.push([fw.id, 'usage']);
    }
    await Promise.all(Array.from({ length: PARALLEL }, async () => {
      for (let job; (job = due.shift());) {
        const [id, kind] = job;
        const at = new Date();
        try {
          const fw = await firewalls.get(id);  // with the decrypted API key
          if (!fw) continue;
          if (kind === 'feeds') {
            const r = await feedstore.pull(fw);
            const failing = r ? r.feeds.filter((f) => f.failed || !f.ok).length : 0;
            state.feeds[id] = { at, ok: true, feeds: r ? r.feeds.length : 0, failing, warning: r ? undefined : 'no backup yet' };
            continue;
          }
          if (kind === 'usage') {
            await usage.pull(fw);
            state.usage[id] = { at, ok: true };
            continue;
          }
          const r = kind === 'backup' ? await backup(fw) : await pullRoutes(fw);
          const rt = kind === 'backup' ? r.routes : r;
          const warn = r.ingest?.error || rt?.error || (rt?.errors?.length
            ? 'routing table partly read: ' + rt.errors.map((e) => `${e.vdom} IPv${e.ipVersion}: ${e.error}`).join('; ') : null);
          state.results[id] = { kind, at, ok: true, warning: warn || undefined };
        } catch (err) {
          if (kind === 'feeds' || kind === 'usage') state[kind][id] = { at, ok: false, error: err.message };
          else state.results[id] = { kind, at, ok: false, error: err.message };
          console.error(`Automatic ${kind} of firewall ${id} failed: ${err.message}`);
        }
      }
    }));
    await cleanUp();
  } catch (err) {
    console.error(`Automatic run failed: ${err.message}`);
  } finally {
    state.running = false;
  }
}

function start() {
  if (!BACKUP_HOURS && !ROUTES_HOURS && !FEEDS_HOURS && !USAGE_HOURS && retention.MODE !== 'on') return;
  setTimeout(tick, 30 * 1000).unref();  // shortly after start, then every few minutes
  setInterval(tick, TICK_MS).unref();
}

const status = () => ({
  backupHours: BACKUP_HOURS, routesHours: ROUTES_HOURS, feedsHours: FEEDS_HOURS, usageHours: USAGE_HOURS, running: state.running,
  lastTick: state.lastTick, results: state.results, feeds: state.feeds, usage: state.usage,
  cleanup: state.cleanup, cleanupMode: retention.MODE, disk: state.disk,
});

module.exports = { backup, pullRoutes, syncName, start, status, BACKUP_DIR };
