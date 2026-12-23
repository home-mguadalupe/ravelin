// Saved firewalls. Stored in PostgreSQL when DATABASE_URL is set, otherwise in
// data/firewalls.json. Either way the API key is only kept encrypted (see secrets.js).
//
// Records returned by list() carry `apiKeyLast4` only; get() adds the decrypted `apiKey`.
// The password of a firewall's proxy is handled the same way: list() only tells whether there
// is one (`proxyHasPassword`), get() adds `proxyPassword`.
const fs = require('node:fs');
const path = require('node:path');
const { encrypt, decrypt, getMasterKey } = require('./secrets');

const JSON_FILE = path.join(__dirname, '..', 'data', 'firewalls.json');

const sealKey = (id, apiKey) => ({ apiKeyEnc: encrypt(apiKey, id), apiKeyLast4: apiKey.slice(-4) });
// Bound to more than the id, so the two encrypted values of a record can't be swapped.
const proxyBind = (id) => `${id}:proxy`;
const sealProxy = (id, { proxy, proxyUser, proxyPassword }) => ({
  proxy: proxy || '', proxyUser: proxyUser || '', proxyPassEnc: proxyPassword ? encrypt(proxyPassword, proxyBind(id)) : null,
});
const openProxyPassword = (rec) => (rec.proxyPassEnc ? decrypt(rec.proxyPassEnc, proxyBind(rec.id)) : '');
const seal = ({ apiKey, proxyPassword, ...fw }) => ({ ...fw, ...sealKey(fw.id, apiKey), ...sealProxy(fw.id, { ...fw, proxyPassword }) });
const withoutKey = ({ apiKeyEnc, proxyPassEnc, ...fw }) => ({ proxyHasPassword: !!proxyPassEnc, ...fw });
const withKey = (rec) => ({
  ...withoutKey(rec),
  apiKey: decrypt(rec.apiKeyEnc, rec.id),
  proxyPassword: openProxyPassword(rec),
});

// Older versions stored the key in plain text; encrypt those entries.
function readJson() {
  let list;
  try {
    list = JSON.parse(fs.readFileSync(JSON_FILE, 'utf8'));
  } catch {
    return [];
  }
  return list.map(({ apiKey, ...fw }) => ({ categories: [], proxy: '', proxyUser: '', ...fw, ...(apiKey && sealKey(fw.id, apiKey)) }));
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
  async add(fw) {
    const rec = seal(fw);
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
  async setProxy(id, sealed) {
    this.save(readJson().map((f) => (f.id === id ? { ...f, ...sealed } : f)));
  },
};

// ---------- PostgreSQL ----------
const COLS = `id, name, auto_name AS "autoName", host, port, verify_tls AS "verifyTls",
  api_key_last4 AS "apiKeyLast4", categories,
  proxy, proxy_user AS "proxyUser", proxy_pass_enc IS NOT NULL AS "proxyHasPassword"`;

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
      `INSERT INTO firewalls (id, name, auto_name, host, port, verify_tls, api_key_enc, api_key_last4, categories,
         proxy, proxy_user, proxy_pass_enc)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12) ON CONFLICT (id) DO NOTHING`,
      [fw.id, fw.name, !!fw.autoName, fw.host, fw.port, !!fw.verifyTls, fw.apiKeyEnc, fw.apiKeyLast4, fw.categories || [],
        fw.proxy || '', fw.proxyUser || '', fw.proxyPassEnc || null]
    );
  },
  async list() {
    return (await this.pool.query(`SELECT ${COLS} FROM firewalls ORDER BY lower(name)`)).rows;
  },
  async get(id) {
    const { rows } = await this.pool.query(
      `SELECT ${COLS}, api_key_enc AS "apiKeyEnc", proxy_pass_enc AS "proxyPassEnc" FROM firewalls WHERE id::text = $1`, [id]
    );
    return rows[0] && withKey(rows[0]);
  },
  async add(fw) {
    const rec = seal(fw);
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
  async setProxy(id, { proxy, proxyUser, proxyPassEnc }) {
    await this.pool.query('UPDATE firewalls SET proxy = $2, proxy_user = $3, proxy_pass_enc = $4 WHERE id::text = $1',
      [id, proxy, proxyUser, proxyPassEnc]);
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

// ---------- proxy ----------
// Validates the proxy settings sent by the browser. An empty `proxy` is a direct connection.
// The address is kept as http://host:port; a login given inside it is stored apart.
// `proxyPassword` is undefined when none was sent.
function parseProxy(input) {
  let raw = String(input.proxy ?? '').trim();
  if (!raw) return { proxy: '', proxyUser: '', proxyPassword: '' };
  if (!raw.includes('://')) raw = `http://${raw}`;
  let url, urlUser, urlPassword;
  try {
    url = new URL(raw);
    urlUser = decodeURIComponent(url.username);
    urlPassword = decodeURIComponent(url.password);
  } catch {
    throw new Error('Invalid proxy address: use http://host:port');
  }
  if (url.protocol !== 'http:') throw new Error('Only HTTP proxies are supported: use http://host:port');
  if (!url.hostname || url.pathname !== '/' || url.search || url.hash) throw new Error('Invalid proxy address: use http://host:port');
  const proxyUser = String(input.proxyUser ?? '').trim() || urlUser;
  if (proxyUser.includes(':')) throw new Error('The proxy username cannot contain ":"');
  const proxyPassword = input.proxyPassword ? String(input.proxyPassword) : urlPassword || undefined;
  if (!proxyUser && proxyPassword) throw new Error('The proxy password needs a username');
  return { proxy: `http://${url.hostname}:${url.port || 80}`, proxyUser, proxyPassword };
}

// Replaces the proxy of a firewall (a record from get()) with settings from parseProxy() or a
// saved proxy; returns them as saved, with the password only as `proxyPassword`. A
// password that is not sent stays as it is, but only for the same proxy and username: it must not end up at another proxy.
async function setProxy(fw, settings) {
  const next = { ...settings };
  if (next.proxyUser && next.proxyPassword === undefined && fw.proxyPassword) {
    if (next.proxy !== fw.proxy || next.proxyUser !== fw.proxyUser) {
      throw new Error('Enter the proxy password again: the proxy address or username changed');
    }
    next.proxyPassword = fw.proxyPassword;
  }
  const sealed = sealProxy(fw.id, next);
  await store.setProxy(fw.id, sealed);
  return { proxy: sealed.proxy, proxyUser: sealed.proxyUser, proxyPassword: next.proxyPassword || '', proxyHasPassword: !!sealed.proxyPassEnc };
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
  parseProxy,
  sealProxy,
  openProxyPassword,
  setProxy,
  backend: process.env.DATABASE_URL ? 'database' : 'file',
};
