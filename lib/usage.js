// When each firewall policy was last used, read live from the devices and kept in PostgreSQL
// (policy_usage / policy_usage_pulls, see db/schema.sql). A firewall forgets it when it
// restarts or its counters are cleared, so the newest use ever seen is what is stored.
const { testConnection, getPolicyUsage } = require('./fortigate');
const push = require('./push');
const { getPool, rollback } = require('./db');
const { upsertDevice } = require('./inventory');

// FortiOS leaves last_used out for a policy without traffic since its counters started.
const epoch = (v) => (Number(v) > 1e9 ? new Date(Number(v) * 1000) : null);

// Reads the counters of every VDOM and stores them. A VDOM that fails keeps what it had and is
// recorded in `errors`; if every one fails, nothing is saved.
async function pull(fw) {
  const status = await testConnection(fw);
  let vdoms;
  try {
    vdoms = await push.vdoms(fw);
  } catch {
    vdoms = ['root'];  // no access to the VDOM list: single-VDOM device, or a VDOM-scoped admin
  }
  const read = [];
  const errors = [];
  for (const vdom of vdoms) {
    try {
      // Policy 0 is the implicit deny at the end of the list.
      const policies = (await getPolicyUsage(fw, vdom)).filter((p) => Number(p.policyid) > 0);
      read.push({ vdom, policies });
    } catch (err) {
      errors.push({ vdom, error: err.message });
    }
  }
  if (!read.length) throw new Error(`Could not read the policy usage: ${errors[0].error}`);

  const client = await getPool().connect();
  try {
    await client.query('BEGIN');
    const deviceId = await upsertDevice(client, {
      serial: status.serial || null, hostname: status.hostname || fw.name, model: status.model || null,
    });
    for (const { vdom, policies } of read) {
      const ids = policies.map((p) => Number(p.policyid));
      // Another UUID under the same ID is a new policy: its history starts again.
      await client.query(`
        INSERT INTO policy_usage AS u (device_id, vdom, policyid, uuid, last_used, hit_count, bytes)
        SELECT $1::int, $2::text, * FROM unnest($3::int[], $4::text[], $5::timestamptz[], $6::numeric[], $7::numeric[])
        ON CONFLICT (device_id, vdom, policyid) DO UPDATE SET
          watched_since = CASE WHEN u.uuid IS DISTINCT FROM excluded.uuid THEN excluded.watched_since ELSE u.watched_since END,
          last_used = CASE WHEN u.uuid IS DISTINCT FROM excluded.uuid THEN excluded.last_used ELSE greatest(u.last_used, excluded.last_used) END,
          uuid = excluded.uuid, hit_count = excluded.hit_count, bytes = excluded.bytes, checked_at = excluded.checked_at`,
      [deviceId, vdom, ids, policies.map((p) => p.uuid || null), policies.map((p) => epoch(p.last_used)),
        policies.map((p) => Number(p.hit_count) || 0), policies.map((p) => Number(p.bytes) || 0)]);
      // Deleted policies go too, but not on an answer that is suspiciously empty.
      if (ids.length) await client.query('DELETE FROM policy_usage WHERE device_id = $1 AND vdom = $2 AND policyid <> ALL ($3::int[])', [deviceId, vdom, ids]);
    }
    await client.query(`
      INSERT INTO policy_usage_pulls (device_id, firewall_id, errors) VALUES ($1, $2, $3)
      ON CONFLICT (device_id) DO UPDATE SET firewall_id = excluded.firewall_id, errors = excluded.errors, taken_at = excluded.taken_at`,
    [deviceId, fw.id, JSON.stringify(errors)]);
    await client.query('COMMIT');
  } catch (err) {
    await rollback(client);
    throw err;
  } finally {
    client.release();
  }
  return { policies: read.reduce((n, r) => n + r.policies.length, 0), errors };
}

// Firewall id -> { checkedAt, errors, policies: "<vdom>/<policy id>" -> stored usage }.
async function latest() {
  const db = getPool();
  const [{ rows: pulls }, { rows }] = await Promise.all([
    db.query('SELECT DISTINCT ON (firewall_id) * FROM policy_usage_pulls ORDER BY firewall_id, taken_at DESC'),
    db.query('SELECT device_id, vdom, policyid, uuid, last_used, hit_count::float8 AS hits, watched_since, checked_at FROM policy_usage'),
  ]);
  const byDevice = new Map(pulls.map((p) => [p.device_id, { checkedAt: p.taken_at, errors: p.errors, policies: new Map() }]));
  for (const r of rows) {
    byDevice.get(r.device_id)?.policies.set(`${r.vdom}/${r.policyid}`, {
      uuid: r.uuid, lastUsed: r.last_used, hits: r.hits, watchedSince: r.watched_since, checkedAt: r.checked_at,
    });
  }
  return new Map(pulls.map((p) => [p.firewall_id, byDevice.get(p.device_id)]));
}

// Firewall id (web UI entry) -> time of its newest pull, for the scheduler.
async function lastPulls() {
  const { rows } = await getPool().query('SELECT firewall_id, max(taken_at) AS at FROM policy_usage_pulls GROUP BY firewall_id');
  return new Map(rows.map((r) => [r.firewall_id, new Date(r.at).getTime()]));
}

module.exports = { pull, latest, lastPulls };
