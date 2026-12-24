// Searches each user saved under a name (IP lookup and Inventory). Stored in PostgreSQL when
// DATABASE_URL is set, otherwise in data/searches.json. Only their owner sees them.
//
// `params` is the state of the view as in the page's address, so opening one is a link.
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');

const JSON_FILE = path.join(__dirname, '..', 'data', 'searches.json');
const VIEWS = ['iplookup', 'inventory'];
const MAX_PARAMS = 10000;
const MAX_PER_USER = 200;

// ---------- JSON file ----------
const jsonStore = {
  async init() {},
  read() {
    try {
      return JSON.parse(fs.readFileSync(JSON_FILE, 'utf8'));
    } catch (err) {
      if (err.code === 'ENOENT') return [];
      throw new Error(`Cannot read ${JSON_FILE}: ${err.message}`);
    }
  },
  write(list) {
    fs.writeFileSync(JSON_FILE, JSON.stringify(list, null, 2) + '\n', { mode: 0o600 });
    fs.chmodSync(JSON_FILE, 0o600); // `mode` only applies when the file is created
  },
  async list(user) {
    return this.read().filter((s) => s.user === user).map(({ user: _, ...s }) => s);
  },
  async put(user, rec) {
    this.write([...this.read().filter((s) => s.user !== user || s.view !== rec.view || s.name !== rec.name), { ...rec, user }]);
  },
  async remove(user, id) {
    this.write(this.read().filter((s) => s.user !== user || s.id !== id));
  },
  async removeUser(user) {
    const list = this.read();
    if (list.some((s) => s.user === user)) this.write(list.filter((s) => s.user !== user));
  },
};

// ---------- PostgreSQL ----------
const pgStore = {
  async init() {
    // The schema is already applied by firewalls.init(), which runs first.
    this.pool = require('./db').getPool();
    // Searches saved while running without a database move into it; the file is then removed.
    const legacy = jsonStore.read();
    if (!legacy.length) return;
    for (const { user, ...s } of legacy) await this.put(user, s);
    fs.unlinkSync(JSON_FILE);
    console.log(`Imported ${legacy.length} saved search(es) from ${JSON_FILE} into the database and removed the file.`);
  },
  async list(user) {
    return (await this.pool.query('SELECT id, view, name, params FROM saved_searches WHERE user_name = $1', [user])).rows;
  },
  async put(user, { id, view, name, params }) {
    await this.pool.query(
      `INSERT INTO saved_searches (id, user_name, view, name, params) VALUES ($1, $2, $3, $4, $5)
       ON CONFLICT (user_name, view, name) DO UPDATE SET params = EXCLUDED.params`, [id, user, view, name, params]);
  },
  async remove(user, id) {
    await this.pool.query('DELETE FROM saved_searches WHERE user_name = $1 AND id::text = $2', [user, id]);
  },
  async removeUser(user) {
    await this.pool.query('DELETE FROM saved_searches WHERE user_name = $1', [user]);
  },
};

const store = process.env.DATABASE_URL ? pgStore : jsonStore;

const list = async (user) => (await store.list(user)).sort((a, b) => a.name.localeCompare(b.name));

// The same name again, in the same view, replaces the search.
async function save(user, b) {
  const name = String(b.name ?? '').trim().replace(/\s+/g, ' ');
  if (!name || name.length > 80) throw new Error('Name: 1-80 characters');
  if (!VIEWS.includes(b.view)) throw new Error(`View must be ${VIEWS.join(' or ')}`);
  const params = String(new URLSearchParams(String(b.params ?? '')));
  if (!params || params.length > MAX_PARAMS) throw new Error(params ? 'This search is too long to save' : 'There is nothing to save');
  const mine = await store.list(user);
  if (mine.length >= MAX_PER_USER && !mine.some((s) => s.view === b.view && s.name === name)) {
    throw new Error(`You have ${MAX_PER_USER} saved searches, the most there can be: delete one first`);
  }
  await store.put(user, { id: crypto.randomUUID(), view: b.view, name, params });
  return list(user);
}

module.exports = {
  init: () => store.init(), list, save,
  remove: (user, id) => store.remove(user, id),
  removeUser: (user) => store.removeUser(user),
};
