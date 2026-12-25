// The addresses users open Ravelin at, and HTTPS for them.
//
// With Docker, Caddy sits in front of the app and serves HTTPS with certificates of its own
// CA. It is configured from here, through its admin API on a unix socket that only the two
// containers share (CADDY_ADMIN_SOCKET). Without that variable there is no Caddy to manage.
//
// Every address reaches the app, also one that is not set here: only its certificate would not
// match. So a wrong DNS name never locks anyone out.
const fs = require('node:fs');
const http = require('node:http');
const net = require('node:net');
const path = require('node:path');
const tls = require('node:tls');
const { X509Certificate } = require('node:crypto');

const JSON_FILE = path.join(__dirname, '..', 'data', 'webaddress.json');
const SOCKET = process.env.CADDY_ADMIN_SOCKET || '';
const UPSTREAM = process.env.CADDY_UPSTREAM || 'app:5555';
const CADDY_HOST = process.env.CADDY_HOST || 'caddy';
const HTTPS_PORT = Number(process.env.HTTPS_PORT) || 443;
const RETRY_MS = 5000;
// The certificate name before any address is set.
const FALLBACK_NAME = 'ravelin.internal';

const isLoopback = (h) => h === 'localhost' || h === '::1' || /^127\./.test(h);

function normIp(v) {
  const ip = String(v ?? '').trim().replace(/^\[(.*)\]$/, '$1').toLowerCase();
  if (ip && !net.isIP(ip)) throw new Error('Invalid IP address: use e.g. 10.0.0.5');
  return ip;
}

function normName(v) {
  const name = String(v ?? '').trim().toLowerCase().replace(/\.$/, '');
  if (!name) return '';
  const labels = name.split('.');
  if (name.length > 253 || !labels.every((l) => /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/.test(l)) || /^\d+$/.test(labels.at(-1))) {
    throw new Error('Invalid DNS name: use only the name, e.g. ravelin.example.lab');
  }
  return name;
}

function read() {
  try {
    const { ip, name } = JSON.parse(fs.readFileSync(JSON_FILE, 'utf8'));
    return { ip: normIp(ip), name: normName(name) };
  } catch (err) {
    if (err.code === 'ENOENT') return { ip: '', name: '' };
    throw new Error(`Cannot read ${JSON_FILE}: ${err.message}`);
  }
}

// The IP or name in a request's Host header, as { ip } or { name }; {} for localhost.
function fromHost(req) {
  try {
    const host = new URL(`http://${req.headers.host}`).hostname.replace(/^\[(.*)\]$/, '$1');
    if (isLoopback(host)) return {};
    return net.isIP(host) ? { ip: host } : { name: normName(host) };
  } catch {
    return {};
  }
}

// ---------- Caddy ----------
function caddyConfig({ ip, name }) {
  const names = [ip, name].filter(Boolean);
  if (!names.length) names.push(FALLBACK_NAME);
  const port = HTTPS_PORT === 443 ? '' : `:${HTTPS_PORT}`;
  return {
    apps: {
      http: {
        servers: {
          https: {
            listen: [':443'],
            protocols: ['h1', 'h2'],
            automatic_https: { disable: true },
            // Browsers send no server name when the address is an IP, and an unknown one for a
            // name that is not set here.
            tls_connection_policies: [{ default_sni: names[0], fallback_sni: names[0] }],
            routes: [{ handle: [{ handler: 'reverse_proxy', upstreams: [{ dial: UPSTREAM }] }] }],
          },
          http: {
            listen: [':80'],
            protocols: ['h1'],
            automatic_https: { disable: true },
            routes: [{ handle: [{
              handler: 'static_response',
              status_code: 308,
              headers: { Location: [`https://{http.request.host}${port}{http.request.uri}`] },
            }] }],
          },
        },
      },
      tls: {
        certificates: { automate: names },
        automation: { policies: [{ subjects: names, issuers: [{ module: 'internal' }] }] },
      },
      pki: { certificate_authorities: { local: { name: 'Ravelin', install_trust: false } } },
    },
  };
}

function caddy(method, url, body) {
  return new Promise((resolve, reject) => {
    const req = http.request({
      socketPath: SOCKET, method, path: url, timeout: 15000,
      headers: { Host: '127.0.0.1', ...(body && { 'Content-Type': 'application/json' }) },
    }, (res) => {
      let raw = '';
      res.setEncoding('utf8');
      res.on('data', (c) => { raw += c; });
      res.on('error', reject);
      res.on('end', () => {
        if (res.statusCode === 200) return resolve(raw && JSON.parse(raw));
        reject(new Error(`Caddy answered ${res.statusCode}: ${raw.trim().slice(0, 300)}`));
      });
    });
    req.on('timeout', () => req.destroy(new Error('Caddy did not answer')));
    req.on('error', reject);
    req.end(body && JSON.stringify(body));
  });
}

// Whether Caddy serves HTTPS with the certificate of `host` (an IP or a name).
function serves(host) {
  return new Promise((resolve) => {
    // Its CA is not one that Node trusts. Only the names in the certificate matter here.
    const s = tls.connect({ host: CADDY_HOST, port: 443, rejectUnauthorized: false, timeout: 2000,
      ...(!net.isIP(host) && { servername: host }) }, () => {
      const cert = s.getPeerX509Certificate();
      s.destroy();
      resolve(!!(net.isIP(host) ? cert?.checkIP(host) : cert?.checkHost(host)));
    });
    s.on('timeout', () => s.destroy());
    s.on('error', () => {});
    s.on('close', () => resolve(false));
  });
}

// Caddy answers before it has made the certificates, and refuses connections until then. Waiting
// for them keeps the browser from running into that right after a change.
async function apply() {
  const v = read();
  await caddy('POST', '/load', caddyConfig(v));
  const until = Date.now() + 5000;
  for (const host of [v.ip, v.name].filter(Boolean)) {
    while (!(await serves(host)) && Date.now() < until) await new Promise((r) => setTimeout(r, 50));
  }
}

// Configures Caddy, trying again until it is up.
async function start() {
  if (!SOCKET) return;
  for (let failed = false; ; failed = true) {
    try {
      await apply();
      const { ip, name } = read();
      console.log(`HTTPS is on for ${[ip, name].filter(Boolean).join(' and ') || 'any address (none is set yet, see Web address)'}`);
      return;
    } catch (err) {
      if (!failed) console.warn(`Cannot set up HTTPS yet, trying again every ${RETRY_MS / 1000} s: ${err.message}`);
      await new Promise((r) => setTimeout(r, RETRY_MS));
    }
  }
}

// ---------- for the UI ----------
async function save(b) {
  if (!SOCKET) throw new Error('HTTPS is not managed by Ravelin here: it runs without the Caddy of docker-compose.yml');
  const next = { ip: normIp(b.ip), name: normName(b.name) };
  const before = read();
  const write = (v) => fs.writeFileSync(JSON_FILE, JSON.stringify(v, null, 2) + '\n', { mode: 0o600 });
  write(next);
  try {
    await apply();
  } catch (err) {
    write(before); // Caddy keeps its last good configuration too
    throw new Error(`The address was not changed: ${err.message}`);
  }
  return next;
}

const caCert = async () => (await caddy('GET', '/pki/ca/local')).root_certificate;

// The set addresses, the one this request used, and the CA that signs the certificates.
async function status(req) {
  const out = { managed: !!SOCKET, ...read(), current: fromHost(req), port: HTTPS_PORT, ca: null };
  if (SOCKET) {
    try {
      const cert = new X509Certificate(await caCert());
      out.ca = { fingerprint: cert.fingerprint256, validTo: new Date(cert.validTo).toISOString() };
    } catch (err) {
      out.error = `Cannot reach Caddy: ${err.message}`;
    }
  }
  return out;
}

module.exports = { managed: !!SOCKET, start, save, status, caCert, fromHost, normName };
