// Stands in for lib/fortigate.js in the tests: a firewall kept in fgt-<host>.json.
const fs = require('node:fs');
const path = require('node:path');

const file = (fw) => path.join(__dirname, '..', `fgt-${fw.host}.json`);
const read = (fw) => JSON.parse(fs.readFileSync(file(fw), 'utf8'));

async function request(fw, method, url, body) {
  const db = read(fw);
  const u = new URL(url, 'http://x');
  const answer = (status, json = {}) => ({ status, headers: {}, body: Buffer.from(JSON.stringify(json)) });
  const parts = u.pathname.replace('/api/v2/cmdb/', '').split('/');
  const table = parts.slice(0, 2).join('/');
  const key = parts[2] && decodeURIComponent(parts[2]);
  if (u.pathname.startsWith('/api/v2/monitor/')) return answer(404);
  const id = table === 'firewall/policy' ? 'policyid' : 'name';
  const list = (db.tables[table] ??= []);
  if (method === 'GET') {
    let found = key ? list.filter((e) => String(e[id]) === key) : list;
    const name = /name==(.*)/.exec(u.searchParams.get('filter') || '')?.[1];
    // As FortiOS does it: a comma means "or", and upper and lower case are the same.
    if (name && db.realFilter) found = found.filter((e) => name.split(',').some((x, i) => (i && !x.startsWith('name==') ? false : x.replace(/^name==/, '').toLowerCase() === String(e.name).toLowerCase())));
    else if (name) found = found.filter((e) => e.name === name);
    return key && !found.length ? answer(404) : answer(200, { results: found });
  }
  db.writes.push({ method, table, key, body });
  if (db.failWrites) {
    fs.writeFileSync(file(fw), JSON.stringify(db));
    return answer(500, { status: 'error', error: -651 });
  }
  if (method === 'POST') list.push({ ...(id === 'policyid' && { policyid: 100 + list.length }), ...body });
  if (method === 'PUT' && !u.searchParams.get('action')) Object.assign(list.find((e) => String(e[id]) === key), body);
  if (method === 'PUT' && u.searchParams.get('action') === 'move') {
    const [moved] = list.splice(list.findIndex((e) => String(e[id]) === key), 1);
    const at = list.findIndex((e) => String(e[id]) === u.searchParams.get('before'));
    list.splice(at < 0 ? list.length : at, 0, moved);
  }
  // Without a key the whole table is deleted.
  if (method === 'DELETE') db.tables[table] = key ? list.filter((e) => String(e[id]) !== key) : [];
  fs.writeFileSync(file(fw), JSON.stringify(db));
  return answer(200, { status: 'success', mkey: key || list.at(-1)?.[id] });
}

async function backupConfig(fw) {
  const db = read(fw);
  if (db.failBackup) throw new Error('no space');
  return Buffer.from(db.config);
}

module.exports = {
  request, backupConfig,
  testConnection: async (fw) => ({ hostname: `fw-${fw.host}`, model: 'FortiGate', serial: `SN${fw.host}`, version: 'v7.4.5', build: 1 }),
  getRoutes: async () => [],
  getPolicyUsage: async () => [],
};
