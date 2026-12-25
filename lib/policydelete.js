// Deletes disabled, schedule-expired and unused firewall policies and documents each one in
// PostgreSQL (policy_deletions, see db/schema.sql): who, when, why, the evidence, and the CLI
// that puts the policy back. The record is written first: without it nothing is deleted.
const crypto = require('node:crypto');
const path = require('node:path');
const firewalls = require('./firewalls');
const jobs = require('./jobs');
const push = require('./push');
const usage = require('./usage');
const { policiesFor, policyBlocks } = require('./auditstore');
const { getPool } = require('./db');

const MAX_POLICIES = 200;
const UUID = /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i;
const CATEGORIES = ['disabled', 'expired', 'unused'];
const running = new Set(); // firewalls with a deletion under way

function parseInput(b) {
  const text = (v, max, what) => {
    const s = String(v ?? '').trim();
    if (s.length > max) throw new Error(`${what} is longer than ${max} characters`);
    return s;
  };
  if (!CATEGORIES.includes(b.category)) throw new Error('Only disabled, schedule-expired and unused policies can be deleted here');
  const days = Number(b.days);
  if (b.category === 'unused' && !(Number.isInteger(days) && days >= 1 && days <= 3650)) throw new Error('days must be between 1 and 3650');
  const reason = text(b.reason, 1000, 'The reason');
  if (!reason) throw new Error('Write down why these policies are deleted');
  if (b.batch && !UUID.test(b.batch)) throw new Error('Invalid batch');
  if (!Array.isArray(b.policies) || !b.policies.length) throw new Error('Select at least one policy');
  if (b.policies.length > MAX_POLICIES) throw new Error(`At most ${MAX_POLICIES} policies at a time`);
  const policies = new Map();
  for (const p of b.policies) {
    const vdom = String(p?.vdom ?? ''), id = String(p?.id ?? '');
    if (!/^[\w.-]{1,31}$/.test(vdom) || !/^[1-9]\d*$/.test(id)) throw new Error('Invalid policy');
    policies.set(`${vdom}/${id}`, { vdom, id, uuid: p.uuid ? String(p.uuid) : null });
  }
  return { category: b.category, days: b.category === 'unused' ? days : null, reason, ticket: text(b.ticket, 100, 'The ticket'), batch: b.batch || crypto.randomUUID(), policies: [...policies.values()] };
}

// Why a policy must stay after all, judged on what the firewall has now; null when it can go.
function objection(wanted, now, use, { category, days }) {
  if (!now) return 'It is no longer on the firewall';
  if ((wanted.uuid || null) !== (now.uuid || null)) return 'It was replaced by another policy with the same ID: reload the page';
  if (category === 'disabled') return now.enabled ? 'It has been enabled since' : null;
  if (category === 'expired') return now.scheduleEnd != null && now.scheduleEnd < Date.now() ? null : 'Its schedule has not expired (any more)';
  if (!use || (use.uuid && now.uuid && use.uuid !== now.uuid)) return 'Its usage is not known';
  const idle = (new Date(use.checkedAt) - new Date(use.lastUsed || use.watchedSince)) / 864e5;
  return idle >= days ? null : use.lastUsed ? `It was used ${new Date(use.lastUsed).toISOString()}` : `It has been watched for less than ${days} days`;
}

// CLI that recreates the policy where it was. New policies go to the end of the list, so it is
// moved before the next policy that stays. Restoring several in list order keeps their order.
function restoreCli({ multiVdom, vdom, id, block, next }) {
  const lines = ['config firewall policy', ...block, ...(next ? [`move ${id} before ${next}`] : []), 'end'];
  return (multiVdom ? ['config vdom', `edit ${vdom}`, ...lines, 'end'] : lines).join('\n');
}

// The same for a change made after the backup, asked right before the deletion.
async function changedSince(fw, vdom, id, was, category) {
  const r = await push.cmdb(fw, 'GET', `firewall/policy/${id}`, vdom, { query: '&format=policyid|uuid|status|schedule' });
  if (r.status !== 200 && r.status !== 404) throw push.cmdbError(r);
  const now = r.json.results?.[0];
  if (r.status === 404 || !now) return 'It is no longer on the firewall';
  if (was.uuid && now.uuid && was.uuid !== now.uuid) return 'It was replaced by another policy with the same ID: reload the page';
  if (category === 'disabled' && now.status === 'enable') return 'It has been enabled since';
  if (category === 'expired' && now.schedule && now.schedule !== was.schedule) return 'Its schedule was changed since';
  return null;
}

// true: the policy is gone; false: still there; null: could not be asked.
async function isGone(fw, vdom, id) {
  try {
    const r = await push.cmdb(fw, 'GET', `firewall/policy/${id}`, vdom, { query: '&format=policyid' });
    if (r.status === 404) return true;
    return r.status === 200 ? !r.json.results?.length : null;
  } catch {
    return null;
  }
}

async function removeOne(fw, { vdom, id }) {
  let error = null;
  try {
    const r = await push.cmdb(fw, 'DELETE', `firewall/policy/${id}`, vdom);
    if (r.status !== 200 || r.json.status === 'error') error = push.cmdbError(r).message;
  } catch (err) {
    error = err.message;
  }
  // The answer can get lost after the firewall did it, so the policy itself is what counts.
  const gone = await isGone(fw, vdom, id);
  if (gone) return { status: 'deleted', error: null };
  if (gone === false) return { status: 'failed', error: error || 'The firewall accepted the request but still has the policy' };
  return { status: 'unknown', error: `${error || 'The firewall accepted the request'}; could not check whether the policy is gone` };
}

// Deletes policies of one firewall. Returns { batch, backup, results: [{ vdom, id, status, error }] }.
async function remove(fw, input, by) {
  const req = parseInput(input);
  if (running.has(fw.id)) throw new Error('Policies of this firewall are already being deleted: wait for that to finish');
  running.add(fw.id);
  try {
    // The configuration as it is now: the check below, the restore commands and a full way back.
    let backup;
    try {
      backup = await jobs.backup(fw);
    } catch (err) {
      throw new Error(`Nothing was deleted, because the backup before it failed: ${err.message}`);
    }
    try {
      await usage.pull(fw);
    } catch (err) {
      if (req.category === 'unused') throw new Error(`Nothing was deleted, because the current usage could not be read: ${err.message}`);
    }
    const full = path.join(jobs.BACKUP_DIR, backup.file);
    const { multiVdom, policies } = await policiesFor(full);
    const used = (await usage.latest()).get(fw.id);
    const failedVdoms = new Set((used?.errors || []).map((e) => e.vdom));
    const byKey = new Map(policies.map((p) => [`${p.vdom}/${p.id}`, p]));

    const results = [];
    const accepted = [];
    for (const w of req.policies) {
      const now = byKey.get(`${w.vdom}/${w.id}`);
      const use = used?.policies.get(`${w.vdom}/${w.id}`) || null;
      const why = req.category === 'unused' && failedVdoms.has(w.vdom) ? 'The current usage of its VDOM could not be read' : objection(w, now, use, req);
      if (why) results.push({ vdom: w.vdom, id: w.id, status: 'skipped', error: why });
      else accepted.push({ ...w, now, use });
    }
    const going = new Set(accepted.map((a) => `${a.vdom}/${a.id}`));
    const blocks = accepted.length ? await policyBlocks(full, accepted.map(({ vdom, id }) => ({ vdom, id }))) : {};

    let stop = null;
    for (const a of accepted) {
      const key = `${a.vdom}/${a.id}`;
      const skip = (error) => results.push({ vdom: a.vdom, id: a.id, status: 'skipped', error });
      if (stop) { skip(stop); continue; }
      const inVdom = policies.filter((p) => p.vdom === a.vdom);
      const next = inVdom.slice(inVdom.indexOf(a.now) + 1).find((p) => !going.has(`${p.vdom}/${p.id}`));
      if (!blocks[key]) { skip('Its configuration was not found in the backup, so it could not be restored'); continue; }
      const cli = restoreCli({ multiVdom, vdom: a.vdom, id: a.id, block: blocks[key], next: next?.id });
      await push.locked(fw, a.vdom, async () => {
        const why = await changedSince(fw, a.vdom, a.id, a.now, req.category).catch((err) => `It could not be read before deleting it: ${err.message}`);
        if (why) return skip(why);
        let rec;
        try {
          ({ rows: [rec] } = await getPool().query(`
            INSERT INTO policy_deletions (batch, by_user, reason, ticket, category, idle_days, firewall_id, firewall, host,
              vdom, policyid, uuid, name, policy, usage, backup_file, restore_cli)
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17) RETURNING id, at`,
          [req.batch, by, req.reason, req.ticket, req.category, req.days, fw.id, fw.name, fw.host, a.vdom, a.id, a.now.uuid,
            a.now.name, JSON.stringify(a.now), a.use && JSON.stringify(a.use), backup.file, cli]));
        } catch (err) {
          // Not thrown: the ones before it are already deleted, and the answer has to say so.
          stop = `Not deleted, because the deletion could not be documented: ${err.message}`;
          return skip(stop);
        }
        const r = await removeOne(fw, a);
        push.log({ at: rec.at, type: 'policy', name: a.now.name, key: a.id, firewallId: fw.id, firewall: fw.name, host: fw.host,
          vdom: a.vdom, action: 'delete', by, ok: r.status === 'deleted', ...(r.error && { error: r.error }) });
        results.push({ vdom: a.vdom, id: a.id, ...r });
        await getPool().query('UPDATE policy_deletions SET status = $2, error = $3, finished_at = now() WHERE id = $1', [rec.id, r.status, r.error])
          .catch((err) => {
            console.error(`Record ${rec.id} of a policy deletion stays pending: ${err.message}`);
            stop = `Not deleted, because the record of the one before it could not be completed: ${err.message}`;
          });
      });
    }
    return { batch: req.batch, backup: backup.file, results };
  } finally {
    running.delete(fw.id);
  }
}

// The records, newest first; `batch` limits them to one deletion.
async function list({ batch } = {}) {
  if (batch && !UUID.test(batch)) throw new Error('Invalid batch');
  const { rows } = await getPool().query(`
    SELECT id, batch, at, finished_at AS "finishedAt", by_user AS "by", reason, ticket, category, idle_days AS "idleDays",
      firewall_id AS "firewallId", firewall, host, vdom, policyid AS "policyId", uuid, name, policy, usage,
      backup_file AS "backupFile", restore_cli AS "restoreCli", status, error
    FROM policy_deletions ${batch ? 'WHERE batch = $1' : ''} ORDER BY at DESC, id DESC`, batch ? [batch] : []);
  return rows;
}

// Policies deleted after their firewall's newest backup, which still has them:
// "<firewall id>/<vdom>/<policy id>/<uuid>" -> time of deletion.
async function deletedAt() {
  const { rows } = await getPool().query(`
    SELECT firewall_id, vdom, policyid, coalesce(uuid, '') AS uuid, max(finished_at) AS at
    FROM policy_deletions WHERE status = 'deleted' GROUP BY 1, 2, 3, 4`);
  return new Map(rows.map((r) => [`${r.firewall_id}/${r.vdom}/${r.policyid}/${r.uuid}`, new Date(r.at)]));
}

module.exports = { remove, list, deletedAt };
