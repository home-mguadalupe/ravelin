// Proxies saved to be reused on other firewalls. Stored in PostgreSQL when DATABASE_URL is
// set, otherwise in data/proxies.json. The password is only kept encrypted (see secrets.js).
//
// A firewall gets a copy of the settings, so removing or changing a saved proxy does not
// touch the firewalls that were set up with it.
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { parseProxy, sealProxy, openProxyPassword } = require('./firewalls');

const JSON_FILE = path.join(__dirname, '..', 'data', 'proxies.json');

const publicView = ({ id, proxy, proxyUser, proxyPassEnc }) => ({ id, proxy, proxyUser, hasPassword: !!proxyPassEnc });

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
  async list() {
    return this.read();
  },
  async put(rec) {
    this.write([...this.read().filter((p) => p.proxy !== rec.proxy || p.proxyUser !== rec.proxyUser), rec]);
  },
  async remove(id) {
    this.write(this.read().filter((p) => p.id !== id));
  },
};

// ---------- PostgreSQL ----------
const pgStore = {
  async init() {
    // The schema is already applied by firewalls.init(), which runs first.
    this.pool = require('./db').getPool();
    // Proxies saved while running without a database move into it; the file is then removed.
    const legacy = jsonStore.read();
    if (!legacy.length) return;
    for (const p of legacy) await this.put(p);
    fs.unlinkSync(JSON_FILE);
    console.log(`Imported ${legacy.length} saved proxy(s) from ${JSON_FILE} into the database and removed the file.`);
  },
  async list() {
    return (await this.pool.query(
      'SELECT id, proxy, proxy_user AS "proxyUser", proxy_pass_enc AS "proxyPassEnc" FROM saved_proxies'
    )).rows;
  },
  // The id changes along with the password, which is encrypted for that id.
  async put({ id, proxy, proxyUser, proxyPassEnc }) {
    await this.pool.query(
      `INSERT INTO saved_proxies (id, proxy, proxy_user, proxy_pass_enc) VALUES ($1, $2, $3, $4)
       ON CONFLICT (proxy, proxy_user) DO UPDATE SET id = EXCLUDED.id, proxy_pass_enc = EXCLUDED.proxy_pass_enc`,
      [id, proxy, proxyUser, proxyPassEnc]
    );
  },
  async remove(id) {
    await this.pool.query('DELETE FROM saved_proxies WHERE id::text = $1', [id]);
  },
};

const store = process.env.DATABASE_URL ? pgStore : jsonStore;

async function list() {
  return (await store.list()).map(publicView)
    .sort((a, b) => a.proxy.localeCompare(b.proxy) || a.proxyUser.localeCompare(b.proxyUser));
}

// Saves the proxy of a firewall (with its decrypted password). The same address and username
// again replaces the password.
async function save({ proxy, proxyUser, proxyPassword }) {
  if (!proxy) return;
  const id = crypto.randomUUID();
  await store.put({ id, ...sealProxy(id, { proxy, proxyUser, proxyPassword }) });
}

// The proxy settings of a request: those of the saved proxy `savedProxy` (an id), or the ones
// typed in. A saved password only ever goes with the address and username it was saved with.
async function resolve(input) {
  if (!input.savedProxy) return parseProxy(input);
  const rec = (await store.list()).find((p) => p.id === input.savedProxy);
  if (!rec) throw new Error('This saved proxy no longer exists: choose another one or enter it');
  return { proxy: rec.proxy, proxyUser: rec.proxyUser, proxyPassword: openProxyPassword(rec) };
}

module.exports = { init: () => store.init(), list, save, resolve, remove: (id) => store.remove(id) };
