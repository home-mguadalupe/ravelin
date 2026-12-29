// Playbooks: an ordered list of tasks, written in YAML, that brings several firewalls to the
// same state. Every task goes through push.js, so it is checked and logged like a push.
//
// A check only reads. A run does the same and changes what is not yet as described: an object
// that already matches is left alone, so a playbook can be run again at any time.
// Saved playbooks are files in data/playbooks/<id>.yml.
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const YAML = require('yaml');
const push = require('./push');

const DIR = path.join(__dirname, '..', 'data', 'playbooks');
const PARALLEL = 5;       // firewalls at a time
const MAX_STEPS = 2000;   // per firewall and VDOM, loops included

// ---------- tasks ----------
// Task keyword -> object type of push.js and its fields. text: one value; lists: names;
// flags: on / off. `defaults` are the ones of the Push form; `required` must be written down.
const MODULES = {
  address: { type: 'address', text: ['name', 'type', 'subnet', 'start-ip', 'end-ip', 'fqdn', 'associated-interface', 'comment'] },
  address_group: { type: 'addrgrp', text: ['name', 'comment'], lists: ['member'] },
  service: { type: 'service', text: ['name', 'protocol', 'tcp-portrange', 'udp-portrange', 'sctp-portrange', 'icmptype', 'protocol-number', 'category', 'comment'] },
  service_group: { type: 'servicegrp', text: ['name', 'comment'], lists: ['member'] },
  schedule: { type: 'schedule', text: ['name', 'start', 'end'], lists: ['day'] },
  onetime_schedule: { type: 'schedonce', text: ['name', 'start', 'end'] },
  external_connector: {
    type: 'feed', text: ['name', 'type', 'resource', 'category', 'refresh-rate', 'server-identity-check', 'username', 'comments'],
    flags: ['status'], defaults: { status: true }, required: ['type'],
  },
  policy: {
    type: 'policy', text: ['name', 'action', 'schedule', 'logtraffic', 'comments', 'before'],
    lists: ['srcintf', 'dstintf', 'srcaddr', 'dstaddr', 'service'], flags: ['nat', 'status'],
    defaults: { status: true, logtraffic: 'utm' }, required: ['action'],
  },
};
const MODULE_OF = Object.fromEntries(Object.entries(MODULES).map(([k, m]) => [m.type, k]));
const fieldsOf = (m) => [...m.text, ...(m.lists || []), ...(m.flags || [])];

const PLAY_KEYS = ['name', 'description', 'hosts', 'vdoms', 'vars', 'host_vars', 'tasks'];
const TASK_KEYS = ['name', 'state', 'scope', 'loop'];
const STATES = ['present', 'absent', 'append'];
const BUILT_IN = ['firewall', 'host', 'vdom', 'item'];

const isMap = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);
const isText = (v) => ['string', 'number', 'boolean'].includes(typeof v);
const same = (a, b) => String(a).trim().toLowerCase() === String(b).trim().toLowerCase();
const listOf = (v) => (v == null ? [] : Array.isArray(v) ? v : [v]);

function onlyKeys(obj, allowed, where) {
  const bad = Object.keys(obj).find((k) => !allowed.includes(k));
  if (bad !== undefined) throw new Error(`${where}: unknown setting "${bad}" (it can have: ${allowed.join(', ')})`);
}

// ---------- reading a playbook ----------
function document(source) {
  const doc = YAML.parseDocument(String(source ?? ''));
  if (doc.errors.length) throw new Error(`YAML: ${doc.errors[0].message.trim()}`);
  return doc;
}

function varsOf(v, where) {
  if (v == null) return {};
  if (!isMap(v)) throw new Error(`${where} must be a list of "name: value" lines`);
  for (const k of Object.keys(v)) {
    if (!/^[\w-]+$/.test(k)) throw new Error(`${where}: "${k}" is not a valid name (letters, digits, _ and -)`);
    if (BUILT_IN.includes(k)) throw new Error(`${where}: "${k}" is set by Ravelin, choose another name`);
  }
  return v;
}

function parseTask(t, i) {
  let where = `Task ${i + 1}`;
  if (!isMap(t)) throw new Error(`${where} must have an object to work on, such as "address:"`);
  if (t.name != null && !isText(t.name)) throw new Error(`${where}: "name" must be text`);
  if (t.name != null) where += ` (${t.name})`;
  onlyKeys(t, [...TASK_KEYS, ...Object.keys(MODULES)], where);
  const kinds = Object.keys(MODULES).filter((k) => k in t);
  if (kinds.length !== 1) throw new Error(`${where}: needs exactly one of ${Object.keys(MODULES).join(', ')}`);
  const [kind] = kinds;
  const mod = MODULES[kind];
  const data = t[kind];
  if (!isMap(data)) throw new Error(`${where}: "${kind}" needs its settings below it, indented`);
  if ('password' in data) throw new Error(`${where}: passwords are not kept in playbooks. Create the object with Push; a playbook can update it and leaves its password alone`);
  onlyKeys(data, fieldsOf(mod), `${where}: ${kind}`);
  const state = t.state ?? 'present';
  if (!STATES.includes(state)) throw new Error(`${where}: state must be ${STATES.join(', ')}`);
  if (state === 'append' && !push.TYPES[mod.type].list) throw new Error(`${where}: only groups can have state: append`);
  if (state === 'absent' && mod.type === 'policy') throw new Error(`${where}: policies are deleted in Policies, which backs up and documents each one`);
  if (t.scope != null && (mod.type !== 'feed' || !['global', 'vdom'].includes(t.scope))) throw new Error(`${where}: scope is only for external_connector, and must be global or vdom`);
  return {
    where, kind, type: mod.type, state, data, loop: t.loop,
    scope: t.scope === 'vdom' ? 'vdom' : undefined,
    once: mod.type === 'feed' && t.scope !== 'vdom',  // global: one time per firewall
    name: t.name == null ? null : String(t.name),
  };
}

// `vdoms`: names, all, or { category } for the VDOMs of a VDOM category.
function vdomList(v) {
  return listOf(v).flatMap((x) => {
    if (!isMap(x)) {
      if (!isText(x)) throw new Error('vdoms must be VDOM names, "category: name" or all');
      return [String(x)];
    }
    onlyKeys(x, ['category'], 'vdoms');
    const cats = listOf(x.category);
    if (!cats.length || !cats.every(isText)) throw new Error('vdoms: write the VDOM category after "category:"');
    return cats.map((category) => ({ category: String(category) }));
  });
}

// draft: also takes a playbook that has no tasks yet.
function parse(source, draft) {
  const p = document(source).toJS();
  if (!isMap(p)) throw new Error('A playbook needs at least name, hosts and tasks');
  onlyKeys(p, PLAY_KEYS, 'Playbook');
  if (!isText(p.name) || !String(p.name).trim()) throw new Error('The playbook needs a name');
  if (draft && p.tasks == null) p.tasks = [];
  if (!Array.isArray(p.tasks) || (!p.tasks.length && !draft)) throw new Error('The playbook has no tasks');
  const hostVars = p.host_vars ?? {};
  if (!isMap(hostVars)) throw new Error('host_vars must have firewall names, each with its variables below it');
  return {
    name: String(p.name).trim(),
    hosts: listOf(p.hosts),
    vdoms: p.vdoms == null ? ['root'] : vdomList(p.vdoms),
    vars: varsOf(p.vars, 'vars'),
    hostVars: Object.entries(hostVars).map(([fw, v]) => [fw, varsOf(v, `host_vars of ${fw}`)]),
    tasks: p.tasks.map(parseTask),
  };
}

// ---------- variables ----------
const VAR = /\{\{\s*([\w-]+(?:\.[\w-]+)*)\s*\}\}/g;
const ONE_VAR = /^\s*\{\{\s*([\w-]+(?:\.[\w-]+)*)\s*\}\}\s*$/;

function lookup(name, vars) {
  let v = vars;
  for (const k of name.split('.')) {
    if (v === null || typeof v !== 'object' || !Object.hasOwn(v, k)) throw new Error(`the variable "${name}" is not defined`);
    v = v[k];
  }
  if (v == null) throw new Error(`the variable "${name}" has no value`);
  return v;
}

// Replaces {{ name }} and {{ item.field }}. A value that is only a variable keeps its kind, so
// it can be a list. Variables can use other variables.
function render(v, vars, depth = 0) {
  if (depth > 10) throw new Error('the variables refer to each other in a circle');
  if (Array.isArray(v)) return v.flatMap((x) => {
    const r = render(x, vars, depth);
    return Array.isArray(r) && !Array.isArray(x) ? r : [r];  // a list variable as an entry adds its entries
  });
  if (isMap(v)) return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, render(x, vars, depth)]));
  if (typeof v !== 'string' || !v.includes('{{')) return v;
  const whole = v.match(ONE_VAR);
  if (whole) return render(lookup(whole[1], vars), vars, depth + 1);
  const out = v.replace(VAR, (_, name) => {
    const x = render(lookup(name, vars), vars, depth + 1);
    if (!isText(x)) throw new Error(`the variable "${name}" is a list, so it cannot be part of a text`);
    return String(x);
  });
  if (out.includes('{{')) throw new Error(`"${v}" has a {{ }} that cannot be read: only variable names go inside`);
  return out;
}

// The settings of a task as form data for push.js. YAML is less strict than a form, so the
// kind of every value is checked: a wrong one must not become an object nobody wanted.
function formData(task, raw) {
  const mod = MODULES[task.kind];
  const d = {};
  for (const [k, v] of Object.entries(raw)) {
    if (v == null) continue;  // "comment:" with nothing after it
    if (mod.lists?.includes(k)) {
      if (!listOf(v).every(isText)) throw new Error(`"${k}" must be a list of names. Put quotes around a value that starts with {{`);
      d[k] = Array.isArray(v) ? v.map(String) : String(v);
    } else if (mod.flags?.includes(k)) {
      if (![true, false, 'enable', 'disable'].includes(v)) throw new Error(`"${k}" must be true or false`);
      d[k] = v === true || v === 'enable';
    } else {
      if (!isText(v)) throw new Error(`"${k}" must be one value. Put quotes around a value that starts with {{`);
      d[k] = String(v);
    }
  }
  if (!String(d.name ?? '').trim()) throw new Error('"name" is required: it is how the object is found on the firewall');
  if (task.state === 'absent') return { name: d.name };
  for (const k of mod.required || []) if (!d[k]) throw new Error(`"${k}" is required`);
  if (task.kind === 'address' && !d.type) d.type = d.fqdn ? 'fqdn' : d['start-ip'] ? 'iprange' : 'ipmask';
  return { ...mod.defaults, ...d };
}

// The objects of one task on one target: one, or one per loop item.
function expand(task, vars) {
  try {
    let items = [undefined];
    if (task.loop !== undefined) {
      items = render(task.loop, vars);
      if (!Array.isArray(items)) throw new Error('loop must be a list');
    }
    return items.map((item) => {
      const data = formData(task, render(task.data, item === undefined ? vars : { ...vars, item }));
      const { name } = push.buildPayload(task.type, task.state === 'absent' ? { ...PLACEHOLDER[task.type], ...data } : data).body;
      if (task.type === 'feed' && task.scope === 'vdom' && /^g-/.test(name)) throw new Error('a name that starts with g- is global: remove "scope: vdom"');
      return { name, data };
    });
  } catch (err) {
    throw new Error(`${task.where}${vars.firewall ? ` on ${vars.firewall}` : ''}: ${err.message}`);
  }
}
// Only to have the name checked when the rest of the object does not matter.
const PLACEHOLDER = {
  address: { subnet: '0.0.0.0/0' }, addrgrp: { member: ['all'] }, service: { 'tcp-portrange': '1' }, servicegrp: { member: ['ALL'] },
  schedule: { day: ['monday'] }, schedonce: { start: '2000-01-01T00:00', end: '2000-01-02T00:00' }, feed: { type: 'address', resource: 'https://localhost/' },
};

// ---------- targets ----------
function findFirewall(name, list) {
  let found = list.filter((f) => same(f.name, name));
  if (!found.length) found = list.filter((f) => same(f.host, name));
  if (!found.length) throw new Error(`There is no firewall "${name}" in the Firewalls page`);
  if (found.length > 1) throw new Error(`${found.length} firewalls are called "${name}": use the address instead of the name`);
  return found[0];
}

// The firewalls named by `hosts`: names, addresses, "category: x" or all.
function hostsOf(play, list) {
  const out = new Map();
  for (const h of play.hosts) {
    let found;
    if (isMap(h)) {
      onlyKeys(h, ['category'], 'hosts');
      const cats = listOf(h.category);
      if (!cats.length || !cats.every(isText)) throw new Error('hosts: write the category after "category:"');
      found = list.filter((f) => cats.some((c) => (f.categories || []).some((x) => same(x, c))));
      if (!found.length) throw new Error(`hosts: no firewall has the category "${cats.join('", "')}"`);
    } else if (!isText(h)) throw new Error('hosts must be firewall names, "category: name" or all');
    else found = same(h, 'all') ? list : [findFirewall(h, list)];
    for (const f of found) out.set(f.id, f);
  }
  if (!out.size) throw new Error('hosts: say which firewalls to use (names, "category: name" or all)');
  return [...out.values()];
}

// Runs fn over the list, a few at a time.
async function pool(list, fn) {
  const out = [];
  let next = 0;
  await Promise.all(Array.from({ length: Math.min(PARALLEL, list.length) }, async () => {
    while (next < list.length) {
      const i = next++;
      out[i] = await fn(list[i]);
    }
  }));
  return out;
}

// The VDOMs of a firewall that have a VDOM category.
const inCategory = (fw, category) => Object.entries(fw.vdomCategories || {}).filter(([, names]) => names.some((n) => same(n, category))).map(([vdom]) => vdom);

// The VDOMs of a firewall the playbook works on: none when it only names VDOM categories that
// this firewall does not have. They are only read when there are others than root.
async function vdomsOf(play, fw) {
  const all = play.vdoms.some((v) => !isMap(v) && same(v, 'all'));
  const wanted = all ? [] : [...new Set(play.vdoms.flatMap((v) => (isMap(v) ? inCategory(fw, v.category) : [push.vdomName(v)])))];
  if (!all && !wanted.length) return [];
  if (!all && wanted.length === 1 && wanted[0] === 'root') return [{ vdom: 'root' }];
  try {
    const has = await push.vdoms(fw);
    return all ? has.map((vdom) => ({ vdom }))
      : wanted.map((vdom) => ({ vdom, ...(!has.includes(vdom) && { error: `this firewall has no VDOM "${vdom}"` }) }));
  } catch (err) {
    return (all ? ['all'] : wanted).map((vdom) => ({ vdom, error: `its VDOMs could not be read: ${err.message}` }));
  }
}

// ---------- check + run ----------
// One object on one firewall / VDOM. Returns { status: ok | changed | failed, action, detail }.
async function step(fw, vdom, task, { name, data }, { dryRun, by, playbook }) {
  const target = [{ fw, vdom }];
  try {
    if (task.state === 'absent') {
      if (!await push.exists(fw, task.type, vdom, name, task.scope)) return { status: 'ok', action: 'absent' };
      if (!dryRun) {
        const [r] = await push.remove(target, task.type, name, by, task.scope, playbook);
        if (!r.ok) throw new Error(r.error);
      }
      return { status: 'changed', action: 'delete' };
    }
    const { results: [r] } = await push.push(target, {
      type: task.type, scope: task.scope, data, update: true, append: task.state === 'append', skipSame: true, dryRun, by, playbook,
    });
    if (!r.ok) throw new Error(r.error);
    if (r.action === 'same' || (r.action === 'append' && !r.added.length)) return { status: 'ok', action: 'same' };
    const detail = [r.changes?.length && r.changes.join(', '), r.added?.join(', '), r.moved, r.note].filter(Boolean).join('; ');
    return { status: 'changed', action: r.action, ...(detail && { detail }) };
  } catch (err) {
    return { status: 'failed', detail: err.message };
  }
}

// `list` is firewalls.list(), `get` gives one with its key. Everything in the playbook is
// validated before the first change. `checked` is what the check returned: a run is refused when
// the playbook, or the firewalls it applies to, are no longer the ones that were checked.
async function run(source, { list, get, dryRun, checked, by }) {
  const play = parse(source);
  const hosts = hostsOf(play, list);
  // A category that was renamed or emptied must not pass as "nothing to do".
  for (const v of play.vdoms) {
    if (isMap(v) && !hosts.some((f) => inCategory(f, v.category).length)) throw new Error(`vdoms: no VDOM of these firewalls has the VDOM category "${v.category}"`);
  }
  const hostVars = new Map();
  for (const [name, vars] of play.hostVars) {
    const { id } = findFirewall(name, list);
    hostVars.set(id, { ...hostVars.get(id), ...vars });
  }
  const units = (await pool(hosts, async ({ id }) => {
    const fw = await get(id);
    if (!fw) throw new Error('A firewall was deleted in the meantime: check again');
    return { fw, targets: await vdomsOf(play, fw) };
  })).filter((u) => u.targets.length);
  if (!units.length) throw new Error('vdoms: say which VDOMs to use (names, "category: name" or all)');
  const digest = crypto.createHash('sha256')
    .update(JSON.stringify([String(source), units.map((u) => [u.fw.id, u.fw.name, u.fw.host, u.targets.map((t) => t.vdom)]).sort()])).digest('hex');
  if (!dryRun && checked !== digest) throw new Error('The playbook or its firewalls changed since the check: check it again');

  for (const { fw, targets } of units) {
    for (const t of targets) {
      const vars = { ...play.vars, ...hostVars.get(fw.id), firewall: fw.name, host: fw.host, vdom: t.vdom };
      t.steps = play.tasks.map((task) => expand(task, vars));
      if (t.steps.flat().length > MAX_STEPS) throw new Error(`The playbook has more than ${MAX_STEPS} objects for one firewall`);
    }
  }

  const results = [];  // { task, firewall, vdom, name, status, action, detail }
  await pool(units, async ({ fw, targets }) => {
    // Task by task over the VDOMs, so a global object is there before a VDOM needs it. After a
    // failure the rest is skipped there, since it may depend on it. A check goes on: it shows every problem.
    for (const t of targets) t.stopped = !!t.error;
    for (const [i, task] of play.tasks.entries()) {
      const where = task.once ? targets.filter((t) => !t.error).slice(0, 1) : targets;
      for (const t of where) {
        for (const obj of t.steps[i]) {
          const r = t.stopped ? { status: 'skipped' } : await step(fw, t.vdom, task, obj, { dryRun, by, playbook: play.name });
          if (r.status === 'failed' && !dryRun) for (const x of task.once ? targets : [t]) x.stopped = true;
          results.push({ task: i, firewallId: fw.id, vdom: task.once ? 'global' : t.vdom, on: t.vdom, name: obj.name, ...r });
        }
      }
    }
  });
  // The firewalls answer in any order: show them as the playbook lists them.
  const order = new Map(units.map((u, i) => [u.fw.id, i]));
  results.sort((a, b) => a.task - b.task || order.get(a.firewallId) - order.get(b.firewallId));
  const count = (fw, vdom) => {
    const mine = results.filter((r) => r.firewallId === fw.id && r.on === vdom);
    return Object.fromEntries(['ok', 'changed', 'failed', 'skipped'].map((s) => [s, mine.filter((r) => r.status === s).length]));
  };
  return {
    name: play.name, dryRun: !!dryRun, checked: digest,
    tasks: play.tasks.map((t) => ({ name: t.name || `${push.TYPES[t.type].label} ${t.data.name ?? ''}`.trim(), type: t.type, state: t.state })),
    targets: units.flatMap(({ fw, targets }) => targets.map((t) => ({ firewallId: fw.id, firewall: fw.name, host: fw.host, vdom: t.vdom, error: t.error, ...count(fw, t.vdom) }))),
    results: results.map(({ on, ...r }) => r),
  };
}

// ---------- editing without writing YAML ----------
// Fields that are a list to choose from, a switch or a clock in the form: a variable does not fit.
const CHOICES = ['type', 'protocol', 'action', 'logtraffic', 'server-identity-check', 'day', 'start', 'end'];
const hasVar = (v) => JSON.stringify(v ?? '').includes('{{');

// "Several" addresses in one step: a loop over { name, ip } or { name, fqdn }, which the form
// shows as lines. MANY: the key of an entry -> the setting of the address it fills.
const MANY = { ip: 'subnet', fqdn: 'fqdn' };
// The name can have a prefix before the variable, the same for all of them.
const MANY_NAME = '{{ item.name }}';
const prefixOf = (name) => (typeof name === 'string' ? name.match(/^((?:(?!\{\{\s*item\b).)*)\{\{\s*item\.name\s*\}\}$/)?.[1] : undefined);
function manyOf(t) {
  const is = (v, want) => typeof v === 'string' && v.replace(/\s/g, '') === want.replace(/\s/g, '');
  if (t.kind !== 'address' || !Array.isArray(t.loop) || prefixOf(t.data.name) === undefined) return null;
  const absent = t.state === 'absent';
  const key = absent ? (t.loop.some((x) => x?.fqdn !== undefined) ? 'fqdn' : 'ip')
    : Object.keys(MANY).find((k) => is(t.data[MANY[k]], `{{ item.${k} }}`));
  if (!key || Object.entries(MANY).some(([k, setting]) => (absent || k !== key) && setting in t.data)) return null;
  const ok = (x) => isMap(x) && isText(x.name) && (x[key] === undefined ? absent : isText(x[key])) && Object.keys(x).every((k) => k === 'name' || k === key);
  return t.loop.every(ok) ? t.loop.map((x) => ({ name: String(x.name), [key]: String(x[key] ?? '') })) : null;
}

// Names of the objects a task makes, as far as they are known without the variables.
function namesOf(t) {
  try {
    return (Array.isArray(t.loop) ? t.loop : [undefined]).map((item) => String(render(t.data.name, { item })));
  } catch {
    return [];
  }
}

// A task as data for the form. `form` is false when only the YAML can show it.
function formOf(t) {
  const mod = MODULES[t.kind];
  const data = t.state === 'absent' ? {} : { ...mod.defaults };
  let form = true;
  for (const [k, v] of Object.entries(t.data)) {
    if (v == null) continue;
    if (mod.lists?.includes(k)) {
      const sep = k === 'day' ? /[\s,]+/ : /[,\n]/;
      data[k] = (Array.isArray(v) ? v : hasVar(v) ? [v] : String(v).split(sep)).map((x) => String(isText(x) ? x : '').trim()).filter(Boolean);
    } else if (mod.flags?.includes(k)) {
      if (![true, false, 'enable', 'disable'].includes(v)) form = false;
      data[k] = v === true || v === 'enable';
    } else {
      if (!isText(v)) form = false;
      data[k] = String(v);
    }
    if (CHOICES.includes(k) && hasVar(v)) form = false;
  }
  if (t.kind === 'address' && t.state !== 'absent' && !data.type) data.type = data.fqdn ? 'fqdn' : data['start-ip'] ? 'iprange' : 'ipmask';
  const many = manyOf(t);
  return { name: t.name, type: t.type, state: t.state, scope: t.scope || 'global', loop: t.loop === undefined ? null : Array.isArray(t.loop) ? t.loop.length : String(t.loop), many, prefix: many ? prefixOf(t.data.name) : '', makes: namesOf(t), data, form };
}

function describe(source) {
  const p = parse(source, true);
  return {
    name: p.name, hosts: p.hosts, vdoms: p.vdoms, tasks: p.tasks.map(formOf),
    // value: null when it is not one value (a list), which only the YAML can show.
    vars: [...new Set([...Object.keys(p.vars), ...p.hostVars.flatMap(([, v]) => Object.keys(v))])].map((name) => {
      const one = (v) => (v === undefined || v === null ? '' : isText(v) ? String(v) : null);
      return { name, value: one(p.vars[name]), hosts: p.hostVars.filter(([, v]) => Object.hasOwn(v, name)).map(([host, v]) => ({ host, value: one(v[name]) })) };
    }),
  };
}

// What a form holds ({ type, state, scope, data, name, many, prefix }) as a task of a playbook. many:
// the { name, ip } or { name, fqdn } of several addresses, which share the other settings. prefix:
// goes before each of their names; one that already starts with it does not get it twice.
function taskOf(o) {
  const kind = MODULE_OF[o.type];
  if (!kind) throw new Error('Administrators cannot be in a playbook: their passwords and keys are not stored');
  if (o.data?.password) throw new Error('Passwords are not kept in playbooks. Push this one first; a playbook can update it later without the password');
  const mod = MODULES[kind];
  const state = o.state || (o.append && push.TYPES[o.type].list ? 'append' : 'present');
  let data = o.data || {};
  let loop;
  if (o.many) {
    if (o.type !== 'address') throw new Error('Only addresses can be entered several at a time');
    const key = data.type === 'fqdn' || listOf(o.many).some((x) => x?.fqdn !== undefined) ? 'fqdn' : 'ip';
    const prefix = String(o.prefix ?? '').trimStart();
    const short = (name) => (name.startsWith(prefix) && name.slice(prefix.length).trim() ? name.slice(prefix.length).trim() : name);
    loop = listOf(o.many).map((x) => ({ name: short(String(x?.name ?? '').trim()), ...(state !== 'absent' && { [key]: String(x?.[key] ?? '').trim() }) }));
    if (!loop.length) throw new Error('Enter at least one address');
    const seen = new Set();
    for (const { name, [key]: value } of loop) {
      if (!name) throw new Error('Every address needs a name');
      if (seen.has(name)) throw new Error(`"${name}" is there twice`);
      seen.add(name);
      if (state === 'absent' || hasVar([prefix, name, value])) continue;
      try {
        push.buildPayload('address', { ...data, name: prefix + name, type: key === 'fqdn' ? 'fqdn' : 'ipmask', [MANY[key]]: value });
      } catch (err) {
        throw new Error(`${prefix}${name}: ${err.message}`);
      }
    }
    data = { name: prefix + MANY_NAME, [MANY[key]]: `{{ item.${key} }}`, 'associated-interface': data['associated-interface'], comment: data.comment };
  }
  if (!String(data.name ?? '').trim()) throw new Error('Enter a name first: a playbook finds the object by it');
  // With variables in it, it can only be validated once they are known: in the check.
  if (state !== 'absent' && !hasVar(data)) push.buildPayload(o.type, data);
  const settings = {};
  for (const k of state === 'absent' ? ['name'] : fieldsOf(mod)) {
    const v = data[k];
    if (mod.flags?.includes(k) ? !!v === !!mod.defaults[k] : v == null || !v.length) continue;
    settings[k] = v;
  }
  const task = {
    ...(String(o.name ?? '').trim() && { name: String(o.name).trim() }),
    ...(state !== 'present' && { state }),
    ...(o.scope === 'vdom' && o.type === 'feed' && { scope: 'vdom' }),
    [kind]: settings,
    ...(loop && { loop }),
  };
  parseTask(task, 0);
  return task;
}

const NEW = 'name: New playbook\nhosts: []\ntasks: []\n';
// A task as YAML, with each entry of its loop on one line.
function taskNode(doc, task) {
  const node = doc.createNode(task);
  if (Array.isArray(task.loop)) for (const x of node.get('loop', true).items) x.flow = true;
  return node;
}
const text = (doc) => doc.toString({ lineWidth: 0 });

function editable(source) {
  const doc = document(String(source ?? '').trim() ? source : NEW);
  if (!YAML.isMap(doc.contents)) throw new Error('This is not a playbook yet: it needs name, hosts and tasks');
  if (!YAML.isSeq(doc.get('tasks', true))) doc.set('tasks', doc.createNode([]));
  const tasks = doc.get('tasks', true);
  if (!tasks.items.length) tasks.flow = false;
  return { doc, tasks };
}

// Changes the text of a playbook, keeping its comments. op:
//   set     name, hosts, vdoms: the ones that are sent
//   add     step (and `objects`, the new ones it uses, before it) at the end
//   replace step at `index`; its loop is kept, unless `many` is sent (null removes it)
//   var     variable `name` = `value`, on one firewall with `host`; `remove` deletes it
//   remove / move  step at `index` (to `to`)
function edit(source, { op, index, to, step, objects, ...b }) {
  const { doc, tasks } = editable(source);
  const at = Number(index);
  if (['replace', 'remove', 'move'].includes(op) && !(Number.isInteger(at) && tasks.items[at])) throw new Error('That step is no longer in the playbook');
  const before = (Array.isArray(objects) ? objects : []).map((o) => taskNode(doc, taskOf(o)));
  if (op === 'set') {
    if (b.name !== undefined) {
      if (!String(b.name).trim()) throw new Error('The playbook needs a name');
      doc.set('name', String(b.name).trim());
    }
    if (b.hosts !== undefined) doc.set('hosts', doc.createNode(listOf(b.hosts)));
    if (b.vdoms !== undefined) {
      const vdoms = vdomList(b.vdoms);
      if (!vdoms.length || (vdoms.length === 1 && vdoms[0] === 'root')) doc.delete('vdoms');
      else doc.set('vdoms', doc.createNode(vdoms));
    }
  } else if (op === 'add') {
    tasks.items.push(...before, taskNode(doc, taskOf(step)));
  } else if (op === 'replace') {
    const node = tasks.items[at];
    const task = taskOf(step);
    for (const k of ['name', 'state', 'scope', ...Object.keys(MODULES)]) {
      if (!(k in task)) node.delete(k);
      else if (isMap(task[k]) || node.get(k) !== task[k]) node.set(k, doc.createNode(task[k]));
    }
    if (task.loop) node.set('loop', taskNode(doc, task).get('loop', true));
    else if (step.many === null) node.delete('loop');
    tasks.items.splice(at, 0, ...before);
  } else if (op === 'remove') {
    tasks.items.splice(at, 1);
  } else if (op === 'move') {
    const target = Math.max(0, Math.min(tasks.items.length - 1, Number(to) || 0));
    tasks.items.splice(target, 0, ...tasks.items.splice(at, 1));
  } else if (op === 'var') {
    const name = String(b.name ?? '').trim();
    varsOf({ [name]: '' }, 'Variables');
    const map = (path) => {
      if (!YAML.isMap(doc.getIn(path, true))) doc.setIn(path, doc.createNode({}));
      const m = doc.getIn(path, true);
      if (!m.items.length) m.flow = false;
      return m;
    };
    const drop = (path) => {
      doc.deleteIn([...path, name]);
      if (!doc.getIn(path, true).items.length) doc.deleteIn(path);
    };
    const hosts = YAML.isMap(doc.get('host_vars', true)) ? doc.get('host_vars', true).items.map((x) => x.key.value ?? x.key) : [];
    if (b.host !== undefined) {
      const path = ['host_vars', hosts.find((h) => same(h, b.host)) ?? String(b.host)];
      if (!b.remove) {
        map(['host_vars']);
        map(path).set(name, String(b.value ?? ''));
      } else if (doc.hasIn([...path, name])) drop(path);
    } else if (!b.remove) map(['vars']).set(name, String(b.value ?? ''));
    else {
      if (doc.hasIn(['vars', name])) drop(['vars']);
      for (const h of hosts) if (doc.hasIn(['host_vars', h, name])) drop(['host_vars', h]);
    }
    if (YAML.isMap(doc.get('host_vars', true)) && !doc.get('host_vars', true).items.length) doc.delete('host_vars');
  } else throw new Error(`Unknown change "${op}"`);
  const out = text(doc);
  return { source: out, model: describe(out) };
}

// What the Push form holds as tasks at the end of a playbook, or as a new one.
function addTasks(source, { type, scope, data, append, objects, hosts, vdoms }) {
  const start = String(source ?? '').trim() ? source : edit(NEW, { op: 'set', hosts: listOf(hosts).map(String), vdoms }).source;
  return edit(start, { op: 'add', step: { type, scope, data, append }, objects }).source;
}

// ---------- saved playbooks ----------
const fileOf = (id) => {
  if (!/^[0-9a-f-]{36}$/.test(id)) throw new Error('Playbook not found');
  return path.join(DIR, `${id}.yml`);
};

// Only the name is needed to save, so an unfinished playbook can be kept.
function nameOf(source) {
  const p = document(source).toJS();
  if (!isMap(p) || !isText(p.name) || !String(p.name).trim()) throw new Error('The playbook needs a name: start it with "name: …"');
  return String(p.name).trim();
}

function get(id) {
  const file = fileOf(id);
  let source;
  try {
    source = fs.readFileSync(file, 'utf8');
  } catch (err) {
    if (err.code === 'ENOENT') return null;
    throw err;
  }
  let name = id;
  try { name = nameOf(source); } catch {}  // edited by hand on the server
  return { id, name, source, updatedAt: fs.statSync(file).mtime };
}

function list() {
  let files = [];
  try { files = fs.readdirSync(DIR); } catch (err) { if (err.code !== 'ENOENT') throw err; }
  return files.filter((f) => /^[0-9a-f-]{36}\.yml$/.test(f)).map((f) => get(f.slice(0, -4))).filter(Boolean)
    .map(({ source, ...p }) => p).sort((a, b) => a.name.localeCompare(b.name));
}

function save(id, source) {
  nameOf(source);
  fs.mkdirSync(DIR, { recursive: true, mode: 0o700 });
  const file = fileOf(id || crypto.randomUUID());
  if (id && !fs.existsSync(file)) throw new Error('This playbook was deleted: copy its text into a new one');
  // Written next to it and renamed, so a full disk never leaves half a playbook.
  fs.writeFileSync(`${file}.tmp`, String(source), { mode: 0o600 });
  fs.renameSync(`${file}.tmp`, file);
  return get(path.basename(file, '.yml'));
}

function remove(id) {
  fs.rmSync(fileOf(id), { force: true });
}

module.exports = { run, addTasks, edit, describe, parse, list, get, save, remove };
