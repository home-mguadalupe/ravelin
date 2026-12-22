// Saved firewalls. Stored in PostgreSQL when DATABASE_URL is set, otherwise in
// data/firewalls.json. Either way the API key is only kept encrypted (see secrets.js).
//
// Records returned by list() carry `apiKeyLast4` only; get() adds the decrypted `apiKey`.
const fs = require('node:fs');
const path = require('node:path');
const { encrypt, decrypt, getMasterKey } = require('./secrets');

const JSON_FILE = path.join(__dirname, '..', 'data', 'firewalls.json');

const sealKey = (id, apiKey) => ({ apiKeyEnc: encrypt(apiKey, id), apiKeyLast4: apiKey.slice(-4) });
const withKey = ({ apiKeyEnc, ...fw }) => ({ ...fw, apiKey: decrypt(apiKeyEnc, fw.id) });
const withoutKey = ({ apiKeyEnc, ...fw }) => fw;

// Older versions stored the key in plain text; encrypt those entries.
function readJson() {
  let list;
  try {
    list = JSON.parse(fs.readFileSync(JSON_FILE, 'utf8'));
  } catch {
    return [];
  }
  return list.map(({ apiKey, ...fw }) => ({ categories: [], ...fw, ...(apiKey && sealKey(fw.id, apiKey)) }));
}

// ---------- JSON file ----------
const jsonStore = {
  async init() {
    const list = readJson();
    if (list.length) this.save(list); // rewrites any legacy plain-text keys
  },
  save(list) {
    fs.writeFileSync(JSON_FILE, JSON.stringify(list, null, 2), { mode: 0o600 });
    fs.chmodSync(JSON_FILE, 0o600); // `mode` only applies when the file is created
  },
  async list() {
    return readJson().map(withoutKey);
  },
  async get(id) {
    const fw = readJson().find((f) => f.id === id);
    return fw && withKey(fw);
  },
  async add({ apiKey, ...fw }) {
    const rec = { ...fw, ...sealKey(fw.id, apiKey) };
    this.save([...readJson(), rec]);
    return withoutKey(rec);
  },
  async remove(id) {
    this.save(readJson().filter((f) => f.id !== id));
  },
  async rename(id, name) {
    this.save(readJson().map((f) => (f.id === id ? { ...f, name, autoName: false } : f)));
  },
  async setCategories(id, categories) {
    this.save(readJson().map((f) => (f.id === id ? { ...f, categories } : f)));
  },
};

// ---------- PostgreSQL ----------
const COLS = `id, name, auto_name AS "autoName", host, port, verify_tls AS "verifyTls",
  api_key_last4 AS "apiKeyLast4", categories`;

const pgStore = {
  async init() {
    const { getPool, rollback, ensureSchema } = require('./db');
    this.pool = getPool();
    await ensureSchema();
    // Move firewalls from a previous JSON-file setup into the database, then
    // delete the file so no copy of the keys is left outside the database.
    const legacy = readJson();
    if (!legacy.length) return;
    const client = await this.pool.connect();
    try {
      await client.query('BEGIN');
      for (const fw of legacy) await this.insert(client, fw);
      await client.query('COMMIT');
    } catch (err) {
      await rollback(client);
      throw err;
    } finally {
      client.release();
    }
    fs.unlinkSync(JSON_FILE);
    console.log(`Imported ${legacy.length} firewall(s) from ${JSON_FILE} into the database and removed the file.`);
  },
  insert(db, fw) {
    return db.query(
      `INSERT INTO firewalls (id, name, auto_name, host, port, verify_tls, api_key_enc, api_key_last4, categories)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) ON CONFLICT (id) DO NOTHING`,
      [fw.id, fw.name, !!fw.autoName, fw.host, fw.port, !!fw.verifyTls, fw.apiKeyEnc, fw.apiKeyLast4, fw.categories || []]
    );
  },
  async list() {
    return (await this.pool.query(`SELECT ${COLS} FROM firewalls ORDER BY lower(name)`)).rows;
  },
  async get(id) {
    const { rows } = await this.pool.query(
      `SELECT ${COLS}, api_key_enc AS "apiKeyEnc" FROM firewalls WHERE id::text = $1`, [id]
    );
    return rows[0] && withKey(rows[0]);
  },
  async add({ apiKey, ...fw }) {
    const rec = { ...fw, ...sealKey(fw.id, apiKey) };
    await this.insert(this.pool, rec);
    return withoutKey({ ...rec, autoName: !!rec.autoName });
  },
  async remove(id) {
    await this.pool.query('DELETE FROM firewalls WHERE id::text = $1', [id]);
  },
  async rename(id, name) {
    await this.pool.query('UPDATE firewalls SET name = $2, auto_name = false WHERE id::text = $1', [id, name]);
  },
  async setCategories(id, categories) {
    await this.pool.query('UPDATE firewalls SET categories = $2 WHERE id::text = $1', [id, categories]);
  },
};

const store = process.env.DATABASE_URL ? pgStore : jsonStore;

// ---------- categories ----------
// All names come from the users: a category exists for as long as a firewall has it.
const MAX_CATEGORIES = 20;
const MAX_CATEGORY_LENGTH = 40;

// The names in use, by their lower-case form: names that differ only in case are the same.
function categoryNames(list) {
  const names = new Map();
  for (const c of list.flatMap((f) => f.categories)) {
    if (!names.has(c.toLowerCase())) names.set(c.toLowerCase(), c);
  }
  return names;
}

async function categories() {
  return [...categoryNames(await store.list()).values()].sort((a, b) => a.localeCompare(b));
}

// Replaces the categories of a firewall; returns them as saved.
async function setCategories(id, input) {
  if (!Array.isArray(input) || input.some((c) => typeof c !== 'string')) throw new Error('categories must be a list of names');
  const known = categoryNames((await store.list()).filter((f) => f.id !== id));
  const picked = new Map();
  for (const raw of input) {
    const name = raw.trim().replace(/\s+/g, ' ');
    if (!name) throw new Error('A category needs a name');
    if (name.length > MAX_CATEGORY_LENGTH) throw new Error(`Category names can have at most ${MAX_CATEGORY_LENGTH} characters`);
    const key = name.toLowerCase();
    if (!picked.has(key)) picked.set(key, known.get(key) || name);
  }
  if (picked.size > MAX_CATEGORIES) throw new Error(`A firewall can have at most ${MAX_CATEGORIES} categories`);
  const result = [...picked.values()];
  await store.setCategories(id, result);
  return result;
}

// Fails at startup (not on first use) if the master key is missing or invalid.
async function init() {
  getMasterKey();
  await store.init();
}

module.exports = {
  init,
  list: () => store.list(),
  get: (id) => store.get(id),
  add: (fw) => store.add(fw),
  remove: (id) => store.remove(id),
  rename: (id, name) => store.rename(id, name),
  categories,
  setCategories,
  backend: process.env.DATABASE_URL ? 'database' : 'file',
};
