// Minimal FortiGate REST API client (API key / Bearer token auth).
const http = require('node:http');
const https = require('node:https');

const TIMEOUT_MS = 20000;

// Opens a tunnel to the firewall through its HTTP proxy (CONNECT) and resolves with the socket.
// TLS to the firewall runs inside it, so the proxy only sees the address and encrypted data.
function openTunnel(fw) {
  const proxy = new URL(fw.proxy);
  const host = fw.host.replace(/^\[|\]$/g, '');
  const target = `${host.includes(':') ? `[${host}]` : host}:${fw.port || 443}`;
  const fail = (msg) => new Error(`Proxy ${proxy.host}: ${msg}`);
  return new Promise((resolve, reject) => {
    const req = http.request({
      host: proxy.hostname.replace(/^\[|\]$/g, ''),
      port: proxy.port || 80,
      method: 'CONNECT',
      path: target,
      agent: false,
      timeout: TIMEOUT_MS,
      headers: {
        Host: target,
        ...(fw.proxyUser && {
          'Proxy-Authorization': `Basic ${Buffer.from(`${fw.proxyUser}:${fw.proxyPassword || ''}`).toString('base64')}`,
        }),
      },
    });
    req.on('connect', (res, socket, head) => {
      if (res.statusCode >= 200 && res.statusCode < 300) {
        socket.setTimeout(0);  // from here on the request inside the tunnel has its own timeout
        if (head.length) socket.unshift(head);
        return resolve(socket);
      }
      socket.destroy();
      const hints = {
        403: `it does not allow connections to ${target}`,
        407: fw.proxyUser ? 'wrong proxy username or password' : 'it needs a username and password',
        502: `it cannot reach ${target}`,
        503: `it cannot reach ${target}`,
        504: `it cannot reach ${target}`,
      };
      reject(fail(`HTTP ${res.statusCode}: ${hints[res.statusCode] || res.statusMessage || 'connection refused'}`));
    });
    req.on('timeout', () => req.destroy(new Error(`Timeout after ${TIMEOUT_MS / 1000}s`)));
    req.on('error', (err) => reject(fail(err.message || err.code)));
    req.end();
  });
}

// Every request to a firewall goes through here: directly, or through its proxy when it has
// one. A proxy that fails is an error; it never falls back to a direct connection.
async function request(fw, method, path, body) {
  const socket = fw.proxy ? await openTunnel(fw) : null;
  return new Promise((resolve, reject) => {
    const payload = body ? JSON.stringify(body) : null;
    const req = https.request(
      {
        host: fw.host,
        port: fw.port || 443,
        method,
        path,
        // FortiGates usually ship with a self-signed certificate.
        rejectUnauthorized: !!fw.verifyTls,
        timeout: TIMEOUT_MS,
        ...(socket && { socket, agent: false }),
        headers: {
          Authorization: `Bearer ${fw.apiKey}`,
          Accept: '*/*',
          ...(payload && {
            'Content-Type': 'application/json',
            'Content-Length': Buffer.byteLength(payload),
          }),
        },
      },
      (res) => {
        const chunks = [];
        // Connection lost halfway through the answer: only reported here, not on `req`.
        res.on('error', reject);
        res.on('data', (c) => chunks.push(c));
        res.on('end', () =>
          resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks) })
        );
      }
    );
    req.on('timeout', () => req.destroy(new Error(`Timeout after ${TIMEOUT_MS / 1000}s`)));
    req.on('error', reject);
    if (payload) req.write(payload);
    req.end();
  });
}

function httpError(res) {
  const hints = {
    401: 'Unauthorized - check the API key and that this host is in the trusted hosts of the API admin',
    403: 'Forbidden - the API admin profile lacks permission (backup needs read access to System config)',
    404: 'Not found - endpoint not available on this FortiOS version',
    405: 'Method not allowed',
  };
  return new Error(`HTTP ${res.status}: ${hints[res.status] || res.body.toString('utf8').slice(0, 200)}`);
}

// Checks connectivity + credentials and returns basic device info.
async function testConnection(fw) {
  const res = await request(fw, 'GET', '/api/v2/monitor/system/status');
  if (res.status !== 200) throw httpError(res);
  let json;
  try {
    json = JSON.parse(res.body.toString('utf8'));
  } catch {
    throw new Error('Unexpected non-JSON response (is this a FortiGate?)');
  }
  const r = json.results || {};
  return {
    hostname: r.hostname,
    model: r.model_name ? `${r.model_name} ${r.model_number || ''}`.trim() : r.model,
    serial: json.serial,
    version: json.version,
    build: json.build,
  };
}

// More than its first line: a cut-off answer is no way back.
const isConfig = (buf) => buf.toString('utf8', 0, 64).startsWith('#config-version=') && buf.includes('\nconfig ') && buf.includes('\nend');

// Downloads the full (global) configuration as text.
// FortiOS <= 7.4 uses GET with query params; 7.6+ expects POST with a JSON body.
async function backupConfig(fw) {
  let res = await request(fw, 'GET', '/api/v2/monitor/system/config/backup?scope=global');
  if (res.status === 200 && isConfig(res.body)) return res.body;

  if (res.status !== 401 && res.status !== 403) {
    res = await request(fw, 'POST', '/api/v2/monitor/system/config/backup', {
      destination: 'file',
      scope: 'global',
    });
    if (res.status === 200 && isConfig(res.body)) return res.body;
  }

  if (res.status !== 200) throw httpError(res);
  throw new Error(`Response is not a FortiGate config: ${res.body.toString('utf8').slice(0, 200)}`);
}

// Active routing table of one VDOM (what `get router info routing-table all` shows),
// IPv4 or IPv6. Needs read access to Router in the API admin profile.
async function getRoutes(fw, vdom, ipVersion = 4) {
  const res = await request(fw, 'GET', `/api/v2/monitor/router/ipv${ipVersion === 6 ? 6 : 4}?vdom=${encodeURIComponent(vdom)}`);
  if (res.status === 403) {
    throw new Error('HTTP 403: Forbidden - the API admin profile needs read access to Router (and to this VDOM)');
  }
  if (res.status !== 200) throw httpError(res);
  let json;
  try {
    json = JSON.parse(res.body.toString('utf8'));
  } catch {
    throw new Error('Unexpected non-JSON response from the routing table');
  }
  return Array.isArray(json.results) ? json.results : [];
}

// Traffic counters of the firewall policies of one VDOM (hit_count, last_used, bytes...).
async function getPolicyUsage(fw, vdom) {
  const res = await request(fw, 'GET', `/api/v2/monitor/firewall/policy?vdom=${encodeURIComponent(vdom)}`);
  if (res.status === 403) {
    throw new Error('HTTP 403: Forbidden - the API admin profile needs read access to Firewall policies (and to this VDOM)');
  }
  if (res.status !== 200) throw httpError(res);
  let json;
  try {
    json = JSON.parse(res.body.toString('utf8'));
  } catch {
    throw new Error('Unexpected non-JSON response from the policy counters');
  }
  if (!Array.isArray(json.results)) throw new Error('The policy counters have no list of policies');
  return json.results;
}

module.exports = { request, testConnection, backupConfig, isConfig, getRoutes, getPolicyUsage };
