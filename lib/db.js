// Shared PostgreSQL pool. Only used when DATABASE_URL is set.
const fs = require('node:fs');
const path = require('node:path');
const { Pool } = require('pg');

let pool;

function createPool() {
  const p = new Pool({
    connectionString: process.env.DATABASE_URL,
    connectionTimeoutMillis: 15000, // fail instead of waiting forever for a connection
    keepAlive: true,                // notice connections dropped by a firewall or NAT on the way
    keepAliveInitialDelayMillis: 30000,
    // PostgreSQL would compile the queries with many counts for longer than they take to run.
    onConnect: (client) => client.query('SET jit = off').catch(() => {}),
  });
  // A lost connection (database restarted, network down) is replaced on the next query.
  // Without these handlers the error would end the process.
  p.on('error', (err) => console.error(`Database connection lost: ${err.message}`));
  p.on('connect', (client) => client.on('error', () => {})); // in use: its query fails as well
  return p;
}

const getPool = () => (pool ??= createPool());

// Undoes a failed transaction. On a lost connection there is nothing left to undo, and the
// error worth reporting is the one that came first.
const rollback = (client) => client.query('ROLLBACK').catch(() => {});

// db/schema.sql is idempotent, so applying it on every start keeps existing
// databases up to date (docker only runs it when the volume is first created).
async function ensureSchema() {
  await getPool().query(fs.readFileSync(path.join(__dirname, '..', 'db', 'schema.sql'), 'utf8'));
}

const closePool = () => pool?.end();

module.exports = { getPool, rollback, ensureSchema, closePool };
