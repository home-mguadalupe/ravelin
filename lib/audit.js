// Security audit of a FortiOS backup: flags settings that weaken the firewall's own
// protection (management exposure, admin accounts, weak crypto, permissive policies, logging).
//
// Backups only contain settings that differ from the default, so a missing `set` means
// the FortiOS default applies; every check below is written with that in mind.
// Findings never contain secret values, only object names and setting names.
const { X509Certificate } = require('node:crypto');
const { parse } = require('./fgtparse');

const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];

// Every check the audit runs, so the UI can also list what passed.
const CHECKS = {
  'admin-trusthost': {
    severity: 'high', category: 'Administrators', title: 'Administrator without trusted hosts',
    why: 'The account can log in from any IP address that reaches a management interface.',
    fix: 'config system admin › edit <name> › set trusthost1 <mgmt subnet> <mask>',
  },
  'apiuser-trusthost': {
    severity: 'high', category: 'Administrators', title: 'REST API user without trusted hosts',
    why: 'Anyone holding the API key can use it from any IP address.',
    fix: 'config system api-user › edit <name> › config trusthost › edit 1 › set ipv4-trusthost <subnet> <mask>',
  },
  'apiuser-superadmin': {
    severity: 'medium', category: 'Administrators', title: 'REST API user with super_admin profile',
    why: 'A leaked API key gives full read-write control of the device.',
    fix: 'Give API users a dedicated profile with only the access they need (read-only for backups).',
  },
  'admin-default-name': {
    severity: 'medium', category: 'Administrators', title: 'Default "admin" account exists',
    why: 'The well-known account name is the first target of brute-force attempts.',
    fix: 'Create a named super-admin, then delete or rename "admin".',
  },
  'admin-no-mfa': {
    severity: 'medium', category: 'Administrators', title: 'Local administrator without two-factor authentication',
    why: 'A single stolen or guessed password is enough to log in.',
    fix: 'config system admin › edit <name> › set two-factor fortitoken|email|sms (or use remote auth with MFA).',
  },
  'password-policy': {
    severity: 'medium', category: 'Administrators', title: 'Administrator password policy disabled',
    why: 'Short or simple admin passwords are accepted and never expire.',
    fix: 'config system password-policy › set status enable › set minimum-length 12 …',
  },
  'lockout': {
    severity: 'low', category: 'Administrators', title: 'Weak login lockout',
    why: 'Many failed logins are allowed before the source IP is locked out, or the lockout is very short.',
    fix: 'config system global › set admin-lockout-threshold 3 › set admin-lockout-duration 300',
  },
  'admin-timeout': {
    severity: 'low', category: 'Administrators', title: 'Long admin idle timeout',
    why: 'Unattended admin sessions stay logged in for a long time.',
    fix: 'config system global › set admintimeout 15 (minutes or less)',
  },
  'local-in-missing': {
    severity: 'medium', category: 'Management access', title: 'No local-in policy',
    why: 'Traffic to the firewall itself (admin GUI/SSH, SSL-VPN, IKE, SNMP, BGP…) is only limited by interface allowaccess and trusted hosts.',
    fix: 'config firewall local-in-policy: allow management only from admin subnets and deny the rest on WAN interfaces.',
  },
  'mgmt-insecure-proto': {
    severity: 'high', category: 'Management access', title: 'Clear-text management protocol enabled',
    why: 'HTTP and Telnet send admin credentials unencrypted.',
    fix: 'config system interface › edit <port> › set allowaccess (remove http / telnet)',
  },
  'mgmt-on-wan': {
    severity: 'critical', category: 'Management access', title: 'Administrative access on an internet-facing interface',
    why: 'The admin GUI / SSH is reachable from the internet; most FortiOS mass exploits target exactly this.',
    fix: 'Remove https/ssh/http/telnet/snmp/fgfm from allowaccess on WAN interfaces; manage over a dedicated or VPN interface.',
  },
  'https-redirect': {
    severity: 'low', category: 'Management access', title: 'HTTP to HTTPS redirect disabled',
    why: 'Admins opening http:// may log in without TLS where HTTP access is allowed.',
    fix: 'config system global › set admin-https-redirect enable',
  },
  'admin-tls': {
    severity: 'medium', category: 'Crypto', title: 'Admin GUI allows old TLS versions',
    why: 'TLS 1.0 / 1.1 are deprecated and vulnerable to downgrade attacks.',
    fix: 'config system global › set admin-https-ssl-versions tlsv1-2 tlsv1-3',
  },
  'strong-crypto': {
    severity: 'medium', category: 'Crypto', title: 'Strong crypto disabled',
    why: 'Weak ciphers and hashes are accepted for HTTPS and SSH administration.',
    fix: 'config system global › set strong-crypto enable',
  },
  'maintainer': {
    severity: 'low', category: 'Administrators', title: 'Maintainer account enabled',
    why: 'Anyone with console access and the device serial can reset the admin password (default behaviour).',
    fix: 'config system global › set admin-maintainer disable (only where console access is not physically controlled).',
  },
  'private-data-encryption': {
    severity: 'low', category: 'Crypto', title: 'Private data encryption disabled',
    why: 'Secrets in config backups are encrypted with a fixed key shared by all FortiGates.',
    fix: 'config system global › set private-data-encryption enable (keep the key safe: it is needed to restore backups).',
  },
  'snmp-community': {
    severity: 'medium', category: 'Management access', title: 'Weak SNMP community',
    why: 'SNMP v1/v2c sends the community in clear text; "public"/"private" or an unrestricted host list lets anyone query the device.',
    fix: 'Use SNMPv3 with authentication + privacy, or restrict community hosts to the monitoring servers.',
  },
  'ipsec-weak': {
    severity: 'medium', category: 'VPN', title: 'IPsec tunnel with weak crypto',
    why: 'No encryption (null), DES, 3DES, MD5, SHA-1 or Diffie-Hellman groups 1/2/5 can be broken or are deprecated.',
    fix: 'Use AES-GCM or AES with SHA-256+ and DH group 14 or higher (19/20/21 preferred).',
  },
  'ipsec-aggressive': {
    severity: 'medium', category: 'VPN', title: 'IKEv1 aggressive mode with pre-shared key',
    why: 'Aggressive mode exposes a hash of the PSK that can be cracked offline.',
    fix: 'Use main mode or IKEv2, or certificate authentication.',
  },
  'sslvpn-tls': {
    severity: 'medium', category: 'VPN', title: 'SSL-VPN allows old TLS versions',
    why: 'TLS 1.0 / 1.1 are deprecated.',
    fix: 'config vpn ssl settings › set ssl-min-proto-ver tls1-2',
  },
  'sslvpn-enabled': {
    severity: 'info', category: 'VPN', title: 'SSL-VPN portal is enabled',
    why: 'The SSL-VPN web portal has been the target of several critical FortiOS vulnerabilities; it must be patched promptly.',
    fix: 'Keep firmware current, restrict source addresses / geo where possible, or move to IPsec (dial-up) VPN.',
  },
  'policy-any-any': {
    severity: 'high', category: 'Firewall policy', title: 'Accept policy from any source to any destination on all services',
    why: 'The policy allows every service between every address on its interfaces.',
    fix: 'Narrow source, destination and service to what is really needed.',
  },
  'policy-wan-inbound-any': {
    severity: 'high', category: 'Firewall policy', title: 'Inbound policy from the internet allows any source',
    why: 'Everything on the internet can reach the destination on the allowed services.',
    fix: 'Restrict the source (geo / known peers), the services, and apply IPS.',
  },
  'policy-nolog': {
    severity: 'low', category: 'Logging', title: 'Accept policy without traffic logging',
    why: 'Allowed connections through this policy leave no trace for incident response.',
    fix: 'config firewall policy › edit <id> › set logtraffic all (or utm)',
  },
  'vip-risky-port': {
    severity: 'high', category: 'Firewall policy', title: 'VIP publishes a high-risk service',
    why: 'RDP, SMB, Telnet, SSH, databases and similar services should not be published to the internet.',
    fix: 'Put the service behind VPN, or restrict the source in the policy using the VIP.',
  },
  'vip-all-ports': {
    severity: 'medium', category: 'Firewall policy', title: 'VIP forwards all ports',
    why: 'Without port forwarding, every port of the internal host is published (only the policy limits it).',
    fix: 'config firewall vip › edit <name> › set portforward enable › set extport / mappedport',
  },
  'log-remote': {
    severity: 'medium', category: 'Logging', title: 'No remote logging',
    why: 'Logs stay on the device only: they are lost on failure and can be erased by an attacker.',
    fix: 'Enable FortiAnalyzer, FortiGate Cloud or syslog (config log fortianalyzer|syslogd setting › set status enable).',
  },
  'ntp': {
    severity: 'low', category: 'Logging', title: 'NTP synchronisation disabled',
    why: 'Wrong clocks make log correlation and certificate checks unreliable.',
    fix: 'config system ntp › set ntpsync enable',
  },
  'asymroute': {
    severity: 'high', category: 'Firewall policy', title: 'Asymmetric routing enabled (stateful inspection off)',
    why: 'With asymroute enabled the VDOM stops tracking sessions: return traffic is allowed without a matching session and security profiles are skipped.',
    fix: 'config system settings › set asymroute disable (fix the routing instead)',
  },
  'policy-shadowed': {
    severity: 'medium', category: 'Firewall policy', title: 'Shadowed policy (never matched)',
    why: 'A policy above it already matches all of its traffic, so this policy never takes effect and may hide a wrong assumption about what is allowed or denied.',
    fix: 'Move the policy above the broader one, or delete it if it is no longer needed.',
  },
  'policy-wan-noprofile': {
    severity: 'medium', category: 'Firewall policy', title: 'Inbound policy from the internet without IPS',
    why: 'Published services are reachable from the internet without intrusion prevention, so exploit attempts against them are not inspected.',
    fix: 'config firewall policy › edit <id> › set utm-status enable › set ips-sensor <profile>',
  },
  'ha-heartbeat': {
    severity: 'low', category: 'High availability', title: 'HA heartbeat without authentication or encryption',
    why: 'Anyone on the heartbeat network can read or tamper with cluster synchronisation (including configuration).',
    fix: 'config system ha › set authentication enable › set encryption enable',
  },
  'ldap-cleartext': {
    severity: 'medium', category: 'Authentication', title: 'LDAP server without TLS',
    why: 'User and bind passwords are sent in clear text to the LDAP server.',
    fix: 'config user ldap › edit <name> › set secure ldaps (or starttls) › set ca-cert <CA>',
  },
  'vpn-user-no-mfa': {
    severity: 'medium', category: 'VPN', title: 'VPN user without two-factor authentication',
    why: 'A leaked or guessed password gives network access from anywhere; credential stuffing against VPN portals is common.',
    fix: 'config user local › edit <name> › set two-factor fortitoken|email|sms (or authenticate VPN users against an IdP with MFA).',
  },
  'dialup-psk': {
    severity: 'medium', category: 'VPN', title: 'Dial-up IPsec with pre-shared key',
    why: 'Every client shares one key; whoever has it (a former employee, a stolen laptop) can try to connect.',
    fix: 'Use certificates or EAP / XAuth with MFA for dial-up clients, and restrict peer IDs.',
  },
  'sslvpn-webmode': {
    severity: 'low', category: 'VPN', title: 'SSL-VPN web mode enabled',
    why: 'Web mode exposes more attack surface than tunnel mode and has been involved in several FortiOS vulnerabilities.',
    fix: 'config vpn ssl web portal › edit <portal> › set web-mode disable (use tunnel mode).',
  },
  'default-cert': {
    severity: 'low', category: 'Crypto', title: 'Factory / self-signed certificate in use',
    why: 'Users learn to click through certificate warnings, which makes man-in-the-middle attacks easy to miss.',
    fix: 'Install a certificate from a trusted CA: set admin-server-cert (system global) / servercert (vpn ssl settings).',
  },
  'cert-expired': {
    severity: 'medium', category: 'Crypto', title: 'Expired certificate',
    why: 'Services using it show warnings or fail; an expired CA can break VPN or SSL inspection.',
    fix: 'Renew the certificate and replace it where it is used, or delete it if unused.',
  },
  'cert-expiring': {
    severity: 'low', category: 'Crypto', title: 'Certificate expires within 30 days',
    why: 'Services using it will break or show warnings soon.',
    fix: 'Renew the certificate before it expires.',
  },
  'cert-weak': {
    severity: 'medium', category: 'Crypto', title: 'Weak certificate (SHA-1 / MD5 or short key)',
    why: 'SHA-1/MD5 signatures and RSA keys under 2048 bits can be forged or broken.',
    fix: 'Re-issue with SHA-256 or better and RSA 2048+ / ECDSA P-256+.',
  },
  'firmware-eos': {
    severity: 'high', category: 'Firmware', title: 'Firmware branch out of support',
    why: 'Fortinet no longer publishes security fixes for this FortiOS branch.',
    fix: 'Upgrade to a FortiOS branch that is still supported, following the upgrade path.',
  },
  'fortiguard-updates': {
    severity: 'medium', category: 'Firmware', title: 'Scheduled FortiGuard updates disabled',
    why: 'Antivirus, IPS and other signatures are not updated automatically, so new threats are not detected.',
    fix: 'config system autoupdate schedule › set status enable › set frequency automatic',
  },
  'pre-login-banner': {
    severity: 'low', category: 'Administrators', title: 'No pre-login banner',
    why: 'No warning that access is restricted and monitored is shown before login; many policies and legal frameworks require one.',
    fix: 'config system global › set pre-login-banner enable (edit the text under config system replacemsg admin pre_admin-disclaimer-text).',
  },
  'post-login-banner': {
    severity: 'info', category: 'Administrators', title: 'No post-login banner',
    why: 'Administrators do not have to acknowledge the acceptable-use notice after logging in.',
    fix: 'config system global › set post-login-banner enable',
  },
  'password-policy-length': {
    severity: 'low', category: 'Administrators', title: 'Admin passwords shorter than 12 characters allowed',
    why: 'The password policy accepts short admin passwords; PCI DSS 4.0 (8.3.6) requires at least 12 characters.',
    fix: 'config system password-policy › set minimum-length 12',
  },
  'admin-default-ports': {
    severity: 'info', category: 'Management access', title: 'Default admin ports in use',
    why: 'The admin GUI (443) and SSH (22) listen on the well-known ports that scanners probe first.',
    fix: 'config system global › set admin-sport <port> › set admin-ssh-port <port>',
  },
  'usb-auto-install': {
    severity: 'low', category: 'System hardening', title: 'USB auto-install enabled',
    why: 'Anyone with physical access can load a firmware image or configuration from a USB drive at boot.',
    fix: 'config system auto-install › set auto-install-config disable › set auto-install-image disable',
  },
  'tls-static-keys': {
    severity: 'low', category: 'Crypto', title: 'TLS static key ciphers allowed',
    why: 'Static RSA key exchange has no forward secrecy: a leaked private key decrypts recorded sessions.',
    fix: 'config system global › set ssl-static-key-ciphers disable',
  },
  'antispoof-off': {
    severity: 'medium', category: 'Firewall policy', title: 'Anti-spoofing (reverse path check) disabled',
    why: 'Packets with source addresses that are not routed through the interface are accepted, which allows spoofed traffic.',
    fix: 'config system interface › edit <port> › set src-check enable',
  },
  'intrazone-allow': {
    severity: 'medium', category: 'Firewall policy', title: 'Intra-zone traffic always allowed',
    why: 'Traffic between interfaces of the zone bypasses firewall policies, logging and security profiles.',
    fix: 'config system zone › edit <zone> › set intrazone deny (and add explicit policies).',
  },
  'policy-service-all': {
    severity: 'low', category: 'Firewall policy', title: 'Accept policy allows all services',
    why: 'The policy allows every port and protocol between its addresses, not only what the application needs.',
    fix: 'config firewall policy › edit <id> › set service <only the required services>',
  },
  'policy-outbound-noprofile': {
    severity: 'low', category: 'Security profiles', title: 'Internet-bound policy without security profiles',
    why: 'Traffic to the internet is not scanned for malware, malicious sites or command-and-control connections.',
    fix: 'config firewall policy › edit <id> › set utm-status enable › set av-profile / webfilter-profile / dnsfilter-profile / ips-sensor …',
  },
  'dnsfilter-botnet': {
    severity: 'low', category: 'Security profiles', title: 'DNS filter does not block botnet domains',
    why: 'Infected hosts can resolve known command-and-control domains.',
    fix: 'config dnsfilter profile › edit <name> › set block-botnet enable',
  },
  'dnsfilter-nolog': {
    severity: 'info', category: 'Security profiles', title: 'DNS filter does not log all queries',
    why: 'Only blocked DNS queries are logged, which leaves gaps for incident investigation.',
    fix: 'config dnsfilter profile › edit <name> › set log-all-domain enable',
  },
  'event-logging': {
    severity: 'low', category: 'Logging', title: 'Event logging disabled',
    why: 'System, admin and VPN events (logins, configuration changes) are not logged.',
    fix: 'config log eventfilter › set event enable',
  },
  'log-remote-encrypted': {
    severity: 'medium', category: 'Logging', title: 'Remote logging without encryption',
    why: 'Logs travel in clear text, so they can be read or altered on the way to the log server.',
    fix: 'Syslog: config log syslogd setting › set mode reliable › set enc-algorithm high. FortiAnalyzer: set enc-algorithm high.',
  },
  'ha-monitor': {
    severity: 'low', category: 'High availability', title: 'HA without monitored interfaces',
    why: 'The cluster does not fail over when a traffic interface goes down.',
    fix: 'config system ha › set monitor <port1> <port2> …',
  },
};

// ---------- helpers ----------
const findConfig = (node, path) => node.configs.find((c) => c.path === path);
const entriesOf = (node, path) => (findConfig(node, path) || { entries: [] }).entries;
const one = (e, k) => (e && e.settings[k] ? e.settings[k].join(' ') : null);
const list = (e, k) => (e && e.settings[k]) || [];

function parseHeader(header) {
  const kv = Object.fromEntries(
    header.flatMap((h) => h.split(':')).map((p) => p.split('=')).filter((p) => p.length === 2)
  );
  const m = (kv['config-version'] || '').match(/^([^-]+)-([\d.]+)-FW-build(\d+)/) || [];
  return { model: m[1] || null, version: m[2] || null, multiVdom: kv.vdom === '1' };
}

const ipNum = (ip) => ip.split('.').reduce((n, o) => n * 256 + Number(o), 0);
const inNet = (ip, net, bits) => Math.floor(ipNum(ip) / 2 ** (32 - bits)) === Math.floor(ipNum(net) / 2 ** (32 - bits));
const PRIVATE = [['10.0.0.0', 8], ['172.16.0.0', 12], ['192.168.0.0', 16], ['100.64.0.0', 10], ['169.254.0.0', 16], ['127.0.0.0', 8], ['0.0.0.0', 8]];
const isPublicIp = (ip) => /^\d+\.\d+\.\d+\.\d+$/.test(ip) && !PRIVATE.some(([n, b]) => inNet(ip, n, b));

// Is a FortiOS version at least X.Y.Z?
const atLeast = (version, wanted) => {
  const v = (version || '').split('.').map(Number);
  const i = wanted.findIndex((n, k) => (v[k] || 0) !== n);
  return i < 0 || (v[i] || 0) > wanted[i];
};
// Last day of support of each branch from 7.0 on; older ones have none left, newer ones are not judged.
const SUPPORT_ENDS = { '7.0': '2025-09-30', '7.2': '2026-09-30', '7.4': '2028-11-11', '7.6': '2030-01-25' };

// "0.0.0.0 0.0.0.0", "0.0.0.0/0" and "::/0" all mean "anywhere".
const isAnyNet = (v) => !v || /^0\.0\.0\.0(\s+0\.0\.0\.0|\/0)?$/.test(v.trim()) || /^::\/0$/.test(v.trim());

// The trusted hosts of an administrator that limit anything.
const trustedHosts = (admin) => Object.entries(admin.settings).filter(([k]) => /^(ip6-)?trusthost\d+$/.test(k))
  .map(([, v]) => v.join(' ')).filter((v) => !isAnyNet(v));

// What an interface answers to on its main, secondary and IPv6 addresses.
const accessOf = (i) => [...new Set([...list(i, 'allowaccess'),
  ...entriesOf(i, 'secondaryip').flatMap((s) => list(s, 'allowaccess')), ...list(findConfig(i, 'ipv6'), 'ip6-allowaccess')])];

// Why an interface counts as facing the internet, null when it does not.
function wanReason(i) {
  const mode = one(i, 'mode');
  if (one(i, 'role') === 'wan') return 'role wan';
  if (mode === 'dhcp' || mode === 'pppoe') return `mode ${mode}`;
  const ip = [i, ...entriesOf(i, 'secondaryip')].map((x) => (one(x, 'ip') || '').split(/[\s/]/)[0]).find(isPublicIp);
  return ip ? `public IP ${ip}` : null;
}

// Those interfaces and the zones of a VDOM they are in, SD-WAN zones included: policies name the zone.
function wanNames(node, wanIfaces) {
  const names = new Set(wanIfaces);
  for (const z of entriesOf(node, 'system zone')) if (list(z, 'interface').some((i) => wanIfaces.has(i))) names.add(z.name);
  for (const path of ['system sdwan', 'system virtual-wan-link']) {
    const sdwan = findConfig(node, path);
    for (const m of sdwan ? entriesOf(sdwan, 'members') : []) {
      if (wanIfaces.has(one(m, 'interface'))) names.add(one(m, 'zone') || 'virtual-wan-link');
    }
  }
  return names;
}

const MGMT = ['https', 'ssh', 'http', 'telnet', 'snmp', 'fgfm'];
const RISKY_PORTS = { 21: 'FTP', 22: 'SSH', 23: 'Telnet', 135: 'MS-RPC', 139: 'NetBIOS', 445: 'SMB', 1433: 'MS-SQL', 1521: 'Oracle', 3306: 'MySQL', 3389: 'RDP', 5432: 'PostgreSQL', 5900: 'VNC', 5985: 'WinRM', 5986: 'WinRM', 6379: 'Redis', 9200: 'Elasticsearch', 27017: 'MongoDB' };
const WEAK_ALGOS = /(^|-)(null|des|3des|md5|sha1)(-|$)/;
const WEAK_DH = new Set(['1', '2', '5']);
const DEFAULT_CERTS = new Set(['self-sign', 'Fortinet_Factory', 'Fortinet_GUI_Server']);
const DAY = 86400000;
const PROFILE_KEYS = ['profile-group', 'av-profile', 'webfilter-profile', 'dnsfilter-profile', 'ips-sensor', 'application-list'];

// DER OIDs of SHA-1 / MD5 signature algorithms (RSA and ECDSA).
const WEAK_SIG_OIDS = [
  Buffer.from('06092a864886f70d010105', 'hex'), // sha1WithRSAEncryption
  Buffer.from('06092a864886f70d010104', 'hex'), // md5WithRSAEncryption
  Buffer.from('06072a8648ce3d0401', 'hex'),     // ecdsa-with-SHA1
];

// Expiry, signature hash and key size of a PEM certificate stored in the config, and when
// the expiry result changes next (`until`, null when it does not).
function certIssues(pem, now) {
  let cert;
  let key;
  // Reading the key fails on its own when its algorithm is unknown.
  try { cert = new X509Certificate(pem); key = cert.publicKey; } catch { if (!cert) return null; }
  const out = [];
  const to = new Date(cert.validTo);
  if (to < now) out.push({ check: 'cert-expired', detail: `expired ${to.toISOString().slice(0, 10)}` });
  else if (to - now < 30 * DAY) out.push({ check: 'cert-expiring', detail: `expires ${to.toISOString().slice(0, 10)}` });
  const weak = [];
  if (WEAK_SIG_OIDS.some((oid) => cert.raw.includes(oid))) weak.push('SHA-1/MD5 signature');
  const bits = key?.asymmetricKeyDetails?.modulusLength;
  if (key?.asymmetricKeyType === 'rsa' && bits && bits < 2048) weak.push(`RSA ${bits} bit`);
  if (weak.length) out.push({ check: 'cert-weak', detail: weak.join(', ') });
  return { issues: out, until: [to - 30 * DAY, to.getTime()].find((t) => t >= now) ?? null };
}

// Fields that decide what a policy matches, with the value that matches everything.
const MATCH_FIELDS = { srcintf: 'any', dstintf: 'any', srcaddr: 'all', srcaddr6: 'all', dstaddr: 'all', dstaddr6: 'all', service: 'ALL' };

// Settings that limit a policy in ways that are not compared here.
const OTHER_LISTS = ['users', 'groups', 'fsso-groups', 'internet-service-name', 'internet-service-src-name',
  'ztna-ems-tag', 'ztna-ems-tag-secondary', 'ztna-geo-tag', 'src-vendor-mac'];
const OTHER_FLAGS = ['internet-service', 'internet-service-src', 'internet-service6', 'internet-service6-src', 'ztna-status',
  'srcaddr-negate', 'dstaddr-negate', 'srcaddr6-negate', 'dstaddr6-negate', 'service-negate'];

// What the shadowing check needs to know of a policy, read once. `vips` are the names of the
// virtual IPs and `version` the FortiOS version.
function matchOf(p, vips, version) {
  const m = { policy: p, list: {}, set: {}, any: {} };
  for (const [k, any] of Object.entries(MATCH_FIELDS)) {
    m.list[k] = list(p, k);
    m.set[k] = new Set(m.list[k]);
    m.any[k] = m.set[k].has(any);
  }
  m.isDst = one(p, 'internet-service') === 'enable';
  m.isSrc = one(p, 'internet-service-src') === 'enable';
  // "all" as destination takes the traffic of a virtual IP only in a deny policy with match-vip,
  // on by default since 7.2.4.
  m.isVip = [...m.list.dstaddr, ...m.list.dstaddr6].some((x) => vips.has(x));
  m.matchVip = (one(p, 'action') || 'deny') === 'deny'
    && (one(p, 'match-vip') || (atLeast(version, [7, 2, 4]) ? 'enable' : 'disable')) === 'enable';
  m.negated = new Set(Object.keys(MATCH_FIELDS).filter((k) => [k, k.replace('6', '')].some((x) => one(p, `${x}-negate`) === 'enable')));
  m.canCover = !OTHER_LISTS.some((k) => list(p, k).length) && !OTHER_FLAGS.some((k) => one(p, k) === 'enable')
    && !Number(one(p, 'reputation-minimum'))
    && (one(p, 'schedule') || 'always') === 'always';
  // Source / destination: whichever families the policy uses must be covered too.
  const has = (k) => m.list[k].length > 0;
  m.canBeCovered = !['internet-service6', 'internet-service6-src'].some((k) => one(p, k) === 'enable')
    && (has('srcaddr') || has('srcaddr6') || m.isSrc)
    && (m.isDst || has('dstaddr') || has('dstaddr6'));
  m.fields = ['srcintf', 'dstintf', ...['srcaddr', 'srcaddr6'].filter(has),
    ...(m.isDst ? [] : [...['dstaddr', 'dstaddr6'].filter(has), 'service'])];
  return m;
}

// Policy A matches everything policy B matches (by object name; no address arithmetic,
// so only clear-cut cases are reported).
function shadows(a, b) {
  if (b.isSrc && !a.any.srcaddr) return false;
  if (b.isDst && (!a.any.dstaddr || !(a.any.service || !a.list.service.length))) return false;
  if (b.isVip && !a.matchVip && !['dstaddr', 'dstaddr6'].every((k) => b.list[k].every((x) => a.set[k].has(x)))) return false;
  return b.fields.every((k) => a.any[k] || (!b.negated.has(k) && b.list[k].length > 0 && b.list[k].every((x) => a.set[k].has(x))));
}

// Every policy that an earlier one covers, as [policy, first policy that covers it].
// Comparing all pairs takes minutes with thousands of policies, so earlier policies are
// indexed by the values of each field: one that covers B has the wildcard or B's first value.
function shadowedPolicies(policies, vips, version) {
  const index = Object.fromEntries(Object.keys(MATCH_FIELDS).map((k) => [k, { any: [], by: new Map() }]));
  const none = [];
  const out = [];
  let at = 0;
  for (const b of policies.map((p) => matchOf(p, vips, version))) {
    b.at = at++;
    if (b.canBeCovered) {
      // The field with the fewest candidates; both lists are in policy order.
      let wild = none, same = none, fewest = Infinity;
      for (const k of b.fields) {
        const w = index[k].any, s = index[k].by.get(b.list[k][0]) || none;
        if (w.length + s.length < fewest) [wild, same, fewest] = [w, s, w.length + s.length];
      }
      for (let i = 0, j = 0; i < wild.length || j < same.length;) {
        const a = j >= same.length || (i < wild.length && wild[i].at < same[j].at) ? wild[i++] : same[j++];
        if (!shadows(a, b)) continue;
        out.push([b.policy, a.policy]);
        break;
      }
    }
    if (!b.canCover) continue;
    for (const k of Object.keys(MATCH_FIELDS)) {
      if (b.any[k]) { index[k].any.push(b); continue; }
      for (const v of b.set[k]) {
        if (!index[k].by.has(v)) index[k].by.set(v, []);
        index[k].by.get(v).push(b);
      }
    }
  }
  return out;
}

// The global scope and the VDOMs of a parsed config.
function splitVdoms(root, multiVdom) {
  if (!multiVdom) return { global: root, vdoms: [{ name: 'root', node: root }] };
  // VDOMs are declared in an empty `config vdom` block first and filled in a later one;
  // keep the block with content, but also VDOMs that have none.
  const byName = new Map();
  for (const c of root.configs.filter((c) => c.path === 'vdom')) {
    for (const e of c.entries) if (!byName.has(e.name) || e.configs.length) byName.set(e.name, e);
  }
  return { global: findConfig(root, 'global') || root, vdoms: [...byName].map(([name, node]) => ({ name, node })) };
}

// ---------- audit ----------
function audit(text) {
  const { header, root } = parse(text);
  const info = parseHeader(header);

  const { global, vdoms } = splitVdoms(root, info.multiVdom);

  const sysGlobal = findConfig(global, 'system global') || { settings: {}, configs: [], entries: [] };
  const g = (k) => one(sysGlobal, k);
  const findings = [];
  const add = (check, { vdom = null, object = null, detail = '' } = {}) => {
    const c = CHECKS[check];
    findings.push({ check, severity: c.severity, category: c.category, title: c.title, vdom, object, detail });
  };
  // Checks whose subject is absent from this config (no HA, no SSL-VPN, no VIPs…): they
  // neither pass nor fail, which matters for compliance scoring.
  const notApplicable = new Set();
  const na = (...checks) => checks.forEach((c) => notApplicable.add(c));
  const allNodes = [global, ...(info.multiVdom ? vdoms.map((v) => v.node) : [])];

  // ----- administrators -----
  const admins = entriesOf(global, 'system admin');
  for (const a of admins) {
    const profile = one(a, 'accprofile') || '';
    if (!trustedHosts(a).length) add('admin-trusthost', { object: a.name, detail: `profile ${profile || '(none)'}` });
    if (a.name === 'admin') add('admin-default-name', { object: a.name });
    const remote = one(a, 'remote-auth') === 'enable' || one(a, 'wildcard') === 'enable';
    const mfa = one(a, 'two-factor');
    if (!remote && (!mfa || mfa === 'disable')) add('admin-no-mfa', { object: a.name, detail: `profile ${profile || '(none)'}` });
  }

  if (!entriesOf(global, 'system api-user').length) na('apiuser-trusthost', 'apiuser-superadmin');
  for (const u of entriesOf(global, 'system api-user')) {
    const th = findConfig(u, 'trusthost');
    const hosts = th ? th.entries.map((e) => one(e, 'ipv4-trusthost') || one(e, 'ipv6-trusthost')).filter((v) => !isAnyNet(v)) : [];
    if (!hosts.length) add('apiuser-trusthost', { object: u.name, detail: `profile ${one(u, 'accprofile') || '(none)'}` });
    if (one(u, 'accprofile') === 'super_admin') add('apiuser-superadmin', { object: u.name });
  }

  const pw = findConfig(global, 'system password-policy');
  if (!pw || one(pw, 'status') !== 'enable') {
    add('password-policy');
    na('password-policy-length');
  } else {
    const len = Number(one(pw, 'minimum-length') || 8);
    if (len < 12) add('password-policy-length', { detail: `minimum length ${len}` });
  }

  const threshold = Number(g('admin-lockout-threshold') || 3);
  const duration = Number(g('admin-lockout-duration') || 60);
  if (threshold > 5 || duration < 60) add('lockout', { detail: `threshold ${threshold} attempts, lockout ${duration} s` });

  // PCI DSS 8.2.8 asks for 15 minutes at most (FortiOS default 5).
  const timeout = Number(g('admintimeout') || 5);
  if (timeout > 15) add('admin-timeout', { detail: `${timeout} minutes` });

  // The account is gone since 7.2.4.
  if (g('admin-maintainer') !== 'disable' && !atLeast(info.version, [7, 2, 4])) add('maintainer');
  if (g('pre-login-banner') !== 'enable') add('pre-login-banner');
  if (g('post-login-banner') !== 'enable') add('post-login-banner');
  const sport = g('admin-sport') || '443', sshPort = g('admin-ssh-port') || '22';
  if (sport === '443' || sshPort === '22') {
    add('admin-default-ports', { detail: [sport === '443' && 'HTTPS 443', sshPort === '22' && 'SSH 22'].filter(Boolean).join(', ') });
  }
  const autoInstall = findConfig(global, 'system auto-install');
  const usb = ['auto-install-config', 'auto-install-image'].filter((k) => one(autoInstall, k) !== 'disable');
  if (usb.length) add('usb-auto-install', { detail: usb.join(', ') });
  const au = findConfig(global, 'system autoupdate schedule');
  if (au && one(au, 'status') === 'disable') add('fortiguard-updates');

  // ----- global crypto / management settings -----
  if (g('admin-https-redirect') === 'disable') add('https-redirect');
  if (g('strong-crypto') === 'disable') add('strong-crypto');
  const tls = list(sysGlobal, 'admin-https-ssl-versions');
  const oldTls = tls.filter((v) => /tlsv1-[01]$|sslv3/.test(v));
  if (oldTls.length) add('admin-tls', { detail: oldTls.join(', ') });
  if (g('private-data-encryption') !== 'enable') add('private-data-encryption');
  if (g('ssl-static-key-ciphers') !== 'disable') add('tls-static-keys');

  // ----- interfaces: management exposure -----
  for (const i of entriesOf(global, 'system interface')) {
    if (one(i, 'src-check') === 'disable') add('antispoof-off', { vdom: one(i, 'vdom') || 'root', object: i.name });
    const access = accessOf(i);
    if (!access.length) continue;
    const wan = wanReason(i);
    const vdom = one(i, 'vdom') || 'root';
    const clear = access.filter((a) => a === 'http' || a === 'telnet');
    if (clear.length) add('mgmt-insecure-proto', { vdom, object: i.name, detail: clear.join(', ') });
    const mgmt = access.filter((a) => MGMT.includes(a));
    if (wan && mgmt.length) add('mgmt-on-wan', { vdom, object: i.name, detail: `${mgmt.join(', ')} (${wan})` });
  }

  // ----- SNMP -----
  if (!entriesOf(global, 'system snmp community').some((c) => one(c, 'status') !== 'disable')) na('snmp-community');
  for (const c of entriesOf(global, 'system snmp community')) {
    if (one(c, 'status') === 'disable') continue;
    const name = one(c, 'name') || '';
    const hosts = entriesOf(c, 'hosts').map((h) => one(h, 'ip')).filter((v) => !isAnyNet(v));
    const reasons = [];
    if (/^(public|private)$/i.test(name)) reasons.push(`community "${name}"`);
    if (!hosts.length) reasons.push('no host restriction');
    if (reasons.length) add('snmp-community', { object: name || c.name, detail: reasons.join(', ') });
  }

  // ----- logging / time -----
  const logOn = (p) => [global, ...vdoms.map((v) => v.node)].some((n) => {
    const s = findConfig(n, p);
    return s && one(s, 'status') === 'enable';
  });
  // A VDOM can have its own servers in an override-setting.
  const both = (names) => names.flatMap((n) => [`log ${n} setting`, `log ${n} override-setting`]);
  const syslog = both(['syslogd', 'syslogd2', 'syslogd3', 'syslogd4']);
  const analyzer = both(['fortianalyzer', 'fortianalyzer2', 'fortianalyzer3']);
  const remoteLog = [...analyzer, ...both(['fortianalyzer-cloud', 'fortiguard']), ...syslog].some(logOn);
  if (!remoteLog) {
    add('log-remote');
    na('log-remote-encrypted');
  }
  // Syslog is clear text unless enc-algorithm is set (default disable); FortiAnalyzer
  // defaults to high, so only an explicit low / disable is flagged.
  for (const n of allNodes) {
    for (const p of syslog) {
      const s = findConfig(n, p);
      if (s && one(s, 'status') === 'enable' && ['disable', null].includes(one(s, 'enc-algorithm'))) {
        add('log-remote-encrypted', { object: `${p.split(' ')[1]} ${one(s, 'server') || ''}`.trim(), detail: `mode ${one(s, 'mode') || 'udp'}, no encryption` });
      }
    }
    for (const p of analyzer) {
      const s = findConfig(n, p);
      if (s && one(s, 'status') === 'enable' && ['low', 'disable'].includes(one(s, 'enc-algorithm'))) {
        add('log-remote-encrypted', { object: `${p.split(' ')[1]} ${one(s, 'server') || ''}`.trim(), detail: `enc-algorithm ${one(s, 'enc-algorithm')}` });
      }
    }
  }
  if (allNodes.some((n) => one(findConfig(n, 'log eventfilter'), 'event') === 'disable')) add('event-logging');

  const ntp = findConfig(global, 'system ntp');
  if (ntp && one(ntp, 'ntpsync') === 'disable') add('ntp');

  // ----- firmware -----
  const now = new Date();
  let validUntil = null; // when support ends or the first certificate starts to expire or expires
  const supportEnds = SUPPORT_ENDS[(info.version || '').split('.').slice(0, 2).join('.')];
  if (!info.version) na('firmware-eos');
  else if (!atLeast(info.version, [7])) add('firmware-eos', { detail: `FortiOS ${info.version}` });
  else if (supportEnds) {
    const end = Date.parse(supportEnds) + DAY;
    if (now >= end) add('firmware-eos', { detail: `FortiOS ${info.version}, support ended ${supportEnds}` });
    else validUntil = end;
  }

  // ----- HA -----
  const ha = findConfig(global, 'system ha');
  if (ha && one(ha, 'mode') && one(ha, 'mode') !== 'standalone') {
    const off = ['authentication', 'encryption'].filter((k) => one(ha, k) !== 'enable');
    if (off.length) add('ha-heartbeat', { object: one(ha, 'group-name') || 'cluster', detail: `${off.join(' and ')} off (mode ${one(ha, 'mode')})` });
    if (!list(ha, 'monitor').length) add('ha-monitor', { object: one(ha, 'group-name') || 'cluster', detail: `mode ${one(ha, 'mode')}` });
  } else {
    na('ha-heartbeat', 'ha-monitor');
  }

  // ----- certificates -----
  const adminCert = g('admin-server-cert');
  if (!adminCert || DEFAULT_CERTS.has(adminCert)) add('default-cert', { object: 'admin GUI', detail: adminCert || 'default certificate' });
  let certsScanned = 0;
  // Single-VDOM configs: the global scope is the root VDOM, so it is scanned once.
  for (const [scope, node] of [[null, global], ...(info.multiVdom ? vdoms.map((v) => [v.name, v.node]) : [])]) {
    for (const [path, key] of [['vpn certificate local', 'certificate'], ['vpn certificate ca', 'ca'], ['vpn certificate remote', 'remote']]) {
      for (const c of entriesOf(node, path)) {
        const pem = one(c, key);
        if (!pem || !pem.includes('BEGIN CERTIFICATE')) continue;
        certsScanned++;
        const cert = certIssues(pem, now);
        if (!cert) continue;
        if (cert.until !== null) validUntil = Math.min(cert.until, validUntil ?? Infinity);
        for (const i of cert.issues) add(i.check, { vdom: scope, object: `${c.name} (${path.split(' ').pop()})`, detail: i.detail });
      }
    }
  }

  if (!certsScanned) na('cert-expired', 'cert-expiring', 'cert-weak');

  // ----- per VDOM -----
  const wanIfaces = new Set(entriesOf(global, 'system interface').filter(wanReason).map((i) => i.name));
  const sslvpnOn = new Set();
  let vpnUserCount = 0;

  for (const { name: vdom, node } of vdoms) {
    const lip = entriesOf(node, 'firewall local-in-policy');
    const lip6 = entriesOf(node, 'firewall local-in-policy6');
    const vdomIfaces = entriesOf(global, 'system interface').filter((i) => (one(i, 'vdom') || 'root') === vdom);
    if (!lip.length && !lip6.length && vdomIfaces.length) add('local-in-missing', { vdom });

    const settings = findConfig(node, 'system settings');
    if (settings && (one(settings, 'asymroute') === 'enable' || one(settings, 'asymroute6') === 'enable')) {
      add('asymroute', { vdom, detail: ['asymroute', 'asymroute6'].filter((k) => one(settings, k) === 'enable').join(', ') });
    }

    for (const z of entriesOf(node, 'system zone')) {
      if (one(z, 'intrazone') === 'allow') add('intrazone-allow', { vdom, object: z.name, detail: list(z, 'interface').join(', ') });
    }

    // block-botnet is treated as off unless set (the CIS benchmark asks to enable it explicitly).
    for (const d of entriesOf(node, 'dnsfilter profile')) {
      if (one(d, 'block-botnet') !== 'enable') add('dnsfilter-botnet', { vdom, object: d.name });
      if (one(d, 'log-all-domain') !== 'enable') add('dnsfilter-nolog', { vdom, object: d.name });
    }

    for (const l of entriesOf(node, 'user ldap')) {
      if (!['ldaps', 'starttls'].includes(one(l, 'secure'))) add('ldap-cleartext', { vdom, object: l.name, detail: `${one(l, 'server') || ''}:${one(l, 'port') || '389'}` });
    }

    // Users who can log in to a VPN: SSL-VPN authentication rules, SSL-VPN policies and
    // dial-up IPsec XAuth groups. Only local password users can be judged here.
    const localUsers = new Map(entriesOf(node, 'user local').map((u) => [u.name, u]));
    const groups = new Map(entriesOf(node, 'user group').map((u) => [u.name, list(u, 'member')]));
    const vpnUsers = new Map(); // user -> where it is used
    const addUsers = (names, via) => {
      const seen = new Set();
      const walk = (n, path) => {
        if (seen.has(n)) return;
        seen.add(n);
        if (groups.has(n)) groups.get(n).forEach((m) => walk(m, `${path} › ${n}`));
        else if (localUsers.has(n) && !vpnUsers.has(n)) vpnUsers.set(n, path);
      };
      names.forEach((n) => walk(n, via));
    };

    // IPsec
    for (const p1 of [...entriesOf(node, 'vpn ipsec phase1-interface'), ...entriesOf(node, 'vpn ipsec phase1')]) {
      if (one(p1, 'type') === 'dynamic') {
        if ((one(p1, 'authmethod') || 'psk') === 'psk') add('dialup-psk', { vdom, object: p1.name, detail: one(p1, 'xauthtype') && one(p1, 'xauthtype') !== 'disable' ? `with XAuth (${one(p1, 'authusrgrp') || 'no group'})` : 'no XAuth' });
        if (one(p1, 'authusrgrp')) addUsers([one(p1, 'authusrgrp')], `IPsec ${p1.name}`);
      }
      const prop = list(p1, 'proposal');
      const weak = prop.filter((p) => WEAK_ALGOS.test(p));
      const dh = list(p1, 'dhgrp').filter((d) => WEAK_DH.has(d));
      // Default proposals of older releases include SHA-1 and DH 5; only flag what is set explicitly.
      if (weak.length || dh.length) {
        add('ipsec-weak', { vdom, object: p1.name, detail: [weak.length && `phase1 ${weak.join(' ')}`, dh.length && `DH group ${dh.join(' ')}`].filter(Boolean).join(', ') });
      }
      const ike = one(p1, 'ike-version') || '1';
      const auth = one(p1, 'authmethod') || 'psk';
      if (ike === '1' && one(p1, 'mode') === 'aggressive' && auth === 'psk') add('ipsec-aggressive', { vdom, object: p1.name });
    }
    for (const p2 of [...entriesOf(node, 'vpn ipsec phase2-interface'), ...entriesOf(node, 'vpn ipsec phase2')]) {
      const weak = list(p2, 'proposal').filter((p) => WEAK_ALGOS.test(p));
      const dh = list(p2, 'dhgrp').filter((d) => WEAK_DH.has(d));
      if (weak.length || dh.length) {
        add('ipsec-weak', { vdom, object: `${one(p2, 'phase1name') || ''} › ${p2.name}`, detail: [weak.length && `phase2 ${weak.join(' ')}`, dh.length && `DH group ${dh.join(' ')}`].filter(Boolean).join(', ') });
      }
    }

    // SSL-VPN: enabled when it listens on at least one interface.
    const ssl = findConfig(node, 'vpn ssl settings');
    if (ssl && list(ssl, 'source-interface').length && one(ssl, 'status') !== 'disable') {
      sslvpnOn.add(vdom);
      add('sslvpn-enabled', { vdom, detail: `on ${list(ssl, 'source-interface').join(', ')}, port ${one(ssl, 'port') || '443'}` });
      const min = one(ssl, 'ssl-min-proto-ver');
      if (min && /tls1-[01]$/.test(min)) add('sslvpn-tls', { vdom, detail: `minimum ${min}` });
      const cert = one(ssl, 'servercert');
      if (!cert || DEFAULT_CERTS.has(cert)) add('default-cert', { vdom, object: 'SSL-VPN', detail: cert || 'Fortinet_Factory (default)' });

      // Portals actually handed out: the default portal and those of the authentication rules.
      const rules = entriesOf(ssl, 'authentication-rule');
      const used = new Set([one(ssl, 'default-portal'), ...rules.map((r) => one(r, 'portal'))].filter(Boolean));
      for (const portal of entriesOf(node, 'vpn ssl web portal')) {
        if (used.has(portal.name) && one(portal, 'web-mode') === 'enable') add('sslvpn-webmode', { vdom, object: portal.name });
      }
      for (const r of rules) addUsers([...list(r, 'groups'), ...list(r, 'users')], 'SSL-VPN rule');
    }

    // Policies
    const wan = wanNames(node, wanIfaces);
    const vips = new Set(['vip', 'vipgrp', 'vip6', 'vipgrp6'].flatMap((t) => entriesOf(node, `firewall ${t}`)).map((v) => v.name));
    const active = entriesOf(node, 'firewall policy').filter((p) => one(p, 'status') !== 'disable');
    const plabel = (p) => `#${p.name}${one(p, 'name') ? ` ${one(p, 'name')}` : ''}`;
    for (const [b, a] of shadowedPolicies(active, vips, info.version)) {
      add('policy-shadowed', { vdom, object: plabel(b), detail: `fully covered by ${plabel(a)} (${one(a, 'action') || 'deny'}) above it` });
    }
    for (const p of active) {
      if (list(p, 'srcintf').some((i) => /^ssl\./.test(i))) addUsers([...list(p, 'groups'), ...list(p, 'users')], `SSL-VPN policy #${p.name}`);
    }
    for (const p of active) {
      if (one(p, 'action') !== 'accept') continue;
      const src = list(p, 'srcaddr');
      const dst = list(p, 'dstaddr');
      const svc = list(p, 'service');
      const src6 = list(p, 'srcaddr6').includes('all');
      const srcAny = src.includes('all') || src6;
      const anyToAny = (src.includes('all') && dst.includes('all')) || (src6 && list(p, 'dstaddr6').includes('all'));
      const svcAll = svc.includes('ALL');
      const label = `#${p.name}${one(p, 'name') ? ` ${one(p, 'name')}` : ''}`;
      const path = `${list(p, 'srcintf').join(',')} → ${list(p, 'dstintf').join(',')}`;
      if (anyToAny && svcAll) add('policy-any-any', { vdom, object: label, detail: path });
      else if (svcAll) add('policy-service-all', { vdom, object: label, detail: `${path}, ${src.join(' ') || '-'} → ${dst.join(' ') || '-'}` });
      else if (srcAny && list(p, 'srcintf').some((i) => wan.has(i)) && list(p, 'internet-service-src').length === 0
        && one(p, 'internet-service-src') !== 'enable') {
        add('policy-wan-inbound-any', { vdom, object: label, detail: `${path}, services ${svc.join(' ') || '-'}` });
      }
      if (one(p, 'logtraffic') === 'disable') add('policy-nolog', { vdom, object: label, detail: path });
      const inbound = list(p, 'srcintf').some((i) => wan.has(i)) && !list(p, 'dstintf').some((i) => wan.has(i));
      if (inbound && !one(p, 'ips-sensor') && !one(p, 'profile-group')) add('policy-wan-noprofile', { vdom, object: label, detail: `${path}, services ${svc.join(' ') || '-'}` });
      const outbound = list(p, 'dstintf').some((i) => wan.has(i)) && !list(p, 'srcintf').some((i) => wan.has(i));
      if (outbound && !PROFILE_KEYS.some((k) => one(p, k))) add('policy-outbound-noprofile', { vdom, object: label, detail: path });
    }

    for (const [name, via] of vpnUsers) {
      const u = localUsers.get(name);
      if (one(u, 'status') === 'disable' || !['password', null].includes(one(u, 'type'))) continue;
      vpnUserCount++;
      const mfa = one(u, 'two-factor');
      if (!mfa || mfa === 'disable') add('vpn-user-no-mfa', { vdom, object: name, detail: `via ${via}` });
    }

    // VIPs
    for (const v of entriesOf(node, 'firewall vip')) {
      if (one(v, 'type') && one(v, 'type') !== 'static-nat') continue;
      const ext = one(v, 'extip') || '';
      if (one(v, 'portforward') !== 'enable') {
        add('vip-all-ports', { vdom, object: v.name, detail: `${ext} → ${one(v, 'mappedip') || ''}` });
        continue;
      }
      const [lo, hi = lo] = (one(v, 'extport') || '').split('-').map(Number);
      const mlo = Number((one(v, 'mappedport') || '').split('-')[0]);
      const hits = Object.entries(RISKY_PORTS).filter(([port]) => (port >= lo && port <= hi) || Number(port) === mlo);
      if (hits.length) add('vip-risky-port', { vdom, object: v.name, detail: `${ext}:${one(v, 'extport')} → ${one(v, 'mappedip') || ''}:${one(v, 'mappedport') || one(v, 'extport')} (${[...new Set(hits.map(([, n]) => n))].join(', ')})` });
    }
  }

  const anyVdom = (path) => vdoms.some((v) => entriesOf(v.node, path).length);
  const phase1 = [...vdoms.flatMap((v) => [...entriesOf(v.node, 'vpn ipsec phase1-interface'), ...entriesOf(v.node, 'vpn ipsec phase1')])];
  if (!phase1.length) na('ipsec-weak', 'ipsec-aggressive');
  if (!phase1.some((p1) => one(p1, 'type') === 'dynamic')) na('dialup-psk');
  if (!sslvpnOn.size) na('sslvpn-enabled', 'sslvpn-tls', 'sslvpn-webmode');
  if (!vpnUserCount) na('vpn-user-no-mfa');
  if (!anyVdom('user ldap')) na('ldap-cleartext');
  if (!anyVdom('system zone')) na('intrazone-allow');
  if (!anyVdom('dnsfilter profile')) na('dnsfilter-botnet', 'dnsfilter-nolog');
  if (!vdoms.some((v) => entriesOf(v.node, 'firewall vip').some((x) => !one(x, 'type') || one(x, 'type') === 'static-nat'))) na('vip-risky-port', 'vip-all-ports');
  if (!wanIfaces.size) na('mgmt-on-wan', 'policy-wan-inbound-any', 'policy-wan-noprofile', 'policy-outbound-noprofile');
  if (!anyVdom('firewall policy')) na('policy-any-any', 'policy-service-all', 'policy-nolog', 'policy-shadowed', 'policy-wan-inbound-any', 'policy-wan-noprofile', 'policy-outbound-noprofile');

  findings.sort((a, b) => SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity)
    || a.category.localeCompare(b.category) || a.title.localeCompare(b.title));
  const counts = Object.fromEntries(SEVERITIES.map((s) => [s, findings.filter((f) => f.severity === s).length]));
  const failed = new Set(findings.map((f) => f.check));
  return {
    device: { hostname: g('hostname'), model: info.model, version: info.version, vdoms: vdoms.map((v) => v.name), admins: admins.length },
    counts,
    findings,
    passed: Object.keys(CHECKS).filter((k) => !failed.has(k) && !notApplicable.has(k)),
    notApplicable: Object.keys(CHECKS).filter((k) => !failed.has(k) && notApplicable.has(k)),
    state: securityState({ global, vdoms, sysGlobal, wanIfaces }),
    validUntil,
  };
}

// ---------- change tracking ----------
// Global settings worth an alert when they change (secrets excluded).
const WATCHED_GLOBAL = ['admin-sport', 'admin-ssh-port', 'admin-https-redirect', 'admin-https-ssl-versions', 'admin-lockout-threshold',
  'admin-lockout-duration', 'admintimeout', 'admin-maintainer', 'admin-server-cert', 'strong-crypto', 'private-data-encryption',
  'admin-telnet', 'admin-restrict-local', 'usb-auto-install'];
const AREA_SEVERITY = {
  'Administrator': 'high', 'REST API user': 'high', 'Local-in policy': 'high', 'Interface access': 'medium',
  'Local user': 'medium', 'Global setting': 'medium', 'SNMP': 'medium', 'SSL-VPN': 'medium', 'VIP': 'medium',
  'Inbound policy': 'medium', 'IPsec tunnel': 'low', 'HA': 'low',
};

// Security-relevant objects of a config as { key: { area, vdom, object, values } }, where
// values are strings so two backups can be compared field by field.
function securityState({ global, vdoms, sysGlobal, wanIfaces }) {
  const state = {};
  const pick = (e, keys) => Object.fromEntries(keys.filter((k) => e.settings[k]).map((k) => [k, [...e.settings[k]].join(' ')]));
  const put = (area, vdom, object, values) => { state[`${area}|${vdom || ''}|${object}`] = { area, vdom, object, values }; };

  for (const a of entriesOf(global, 'system admin')) {
    const v = pick(a, ['accprofile', 'vdom', 'two-factor', 'remote-auth', 'remote-group', 'wildcard']);
    v['trusted hosts'] = trustedHosts(a).sort().join(', ') || 'any';
    put('Administrator', null, a.name, v);
  }
  for (const u of entriesOf(global, 'system api-user')) {
    const th = findConfig(u, 'trusthost');
    const hosts = th ? th.entries.map((e) => one(e, 'ipv4-trusthost') || one(e, 'ipv6-trusthost')).filter((x) => !isAnyNet(x)) : [];
    put('REST API user', null, u.name, { ...pick(u, ['accprofile', 'vdom', 'cors-allow-origin']), 'trusted hosts': hosts.sort().join(', ') || 'any' });
  }
  for (const i of entriesOf(global, 'system interface')) {
    const access = accessOf(i);
    if (!access.length) continue;
    put('Interface access', one(i, 'vdom') || 'root', i.name, { allowaccess: [...access].sort().join(' ') || 'none', ...(wanIfaces.has(i.name) ? { wan: 'yes' } : {}) });
  }
  const gv = pick(sysGlobal, WATCHED_GLOBAL);
  for (const k of WATCHED_GLOBAL) put('Global setting', null, k, { value: gv[k] || '(default)' });
  for (const c of entriesOf(global, 'system snmp community')) {
    put('SNMP', null, one(c, 'name') || c.name, { ...pick(c, ['status', 'query-v1-status', 'query-v2c-status']), hosts: entriesOf(c, 'hosts').map((h) => one(h, 'ip')).sort().join(', ') || 'any' });
  }
  const ha = findConfig(global, 'system ha');
  if (ha) put('HA', null, 'cluster', pick(ha, ['mode', 'authentication', 'encryption', 'hbdev', 'ha-mgmt-status']));

  for (const { name: vdom, node } of vdoms) {
    for (const p of [...entriesOf(node, 'firewall local-in-policy'), ...entriesOf(node, 'firewall local-in-policy6')]) {
      put('Local-in policy', vdom, `#${p.name}`, pick(p, ['intf', 'srcaddr', 'dstaddr', 'service', 'action', 'schedule', 'status', 'srcaddr-negate', 'dstaddr-negate', 'service-negate']));
    }
    for (const u of entriesOf(node, 'user local')) put('Local user', vdom, u.name, pick(u, ['type', 'status', 'two-factor', 'ldap-server', 'radius-server']));
    for (const v of entriesOf(node, 'firewall vip')) put('VIP', vdom, v.name, pick(v, ['type', 'extip', 'extintf', 'mappedip', 'portforward', 'protocol', 'extport', 'mappedport', 'src-filter']));
    const wan = wanNames(node, wanIfaces);
    for (const p of entriesOf(node, 'firewall policy')) {
      if (one(p, 'action') !== 'accept' || !list(p, 'srcintf').some((i) => wan.has(i))) continue;
      put('Inbound policy', vdom, `#${p.name}${one(p, 'name') ? ` ${one(p, 'name')}` : ''}`, pick(p, ['status', 'srcintf', 'dstintf', 'srcaddr', 'dstaddr', 'service', 'schedule', 'ips-sensor', 'av-profile', 'profile-group', 'logtraffic']));
    }
    const ssl = findConfig(node, 'vpn ssl settings');
    if (ssl) put('SSL-VPN', vdom, 'settings', pick(ssl, ['status', 'source-interface', 'source-address', 'source-address-negate', 'port', 'servercert', 'ssl-min-proto-ver', 'default-portal']));
    for (const p1 of [...entriesOf(node, 'vpn ipsec phase1-interface'), ...entriesOf(node, 'vpn ipsec phase1')]) {
      put('IPsec tunnel', vdom, p1.name, pick(p1, ['type', 'interface', 'remote-gw', 'ike-version', 'mode', 'authmethod', 'proposal', 'dhgrp', 'peertype', 'xauthtype', 'authusrgrp']));
    }
  }
  return state;
}

// Differences between two audits of the same device: what was added, removed or changed,
// plus findings that appeared or were resolved.
function compare(before, after) {
  const items = [];
  const a = before.state || {}, b = after.state || {};
  for (const key of new Set([...Object.keys(a), ...Object.keys(b)])) {
    const x = a[key], y = b[key];
    const ref = y || x;
    let severity = AREA_SEVERITY[ref.area] || 'low';
    const mgmtOnWan = (v) => v && v.wan && MGMT.filter((m) => v.allowaccess.split(' ').includes(m));
    if (!x) {
      if (ref.area === 'Interface access' && mgmtOnWan(y.values).length) severity = 'critical';
      items.push({ area: ref.area, vdom: ref.vdom, object: ref.object, kind: 'added', severity, fields: Object.entries(y.values).map(([field, v]) => ({ field, after: v })) });
      continue;
    }
    if (!y) {
      // Removing a protection is worse than removing an account.
      items.push({ area: ref.area, vdom: ref.vdom, object: ref.object, kind: 'removed', severity: ref.area === 'Local-in policy' ? 'high' : severity === 'high' ? 'medium' : severity, fields: [] });
      continue;
    }
    const fields = [...new Set([...Object.keys(x.values), ...Object.keys(y.values)])]
      .filter((f) => x.values[f] !== y.values[f])
      .map((f) => ({ field: f, before: x.values[f] ?? '(default)', after: y.values[f] ?? '(default)' }));
    if (!fields.length) continue;
    // Management access newly opened on an internet-facing interface.
    if (ref.area === 'Interface access' && mgmtOnWan(y.values).some((m) => !(mgmtOnWan(x.values) || []).includes(m))) severity = 'critical';
    if (fields.some((f) => f.field === 'trusted hosts' && f.after === 'any')) severity = 'critical';
    items.push({ area: ref.area, vdom: ref.vdom, object: ref.object, kind: 'changed', severity, fields });
  }
  const fkey = (f) => `${f.check}|${f.vdom || ''}|${f.object || ''}`;
  const had = new Set(before.findings.map(fkey)), has = new Set(after.findings.map(fkey));
  const strip = ({ check, severity, title, vdom, object, detail }) => ({ check, severity, title, vdom, object, detail });
  items.sort((p, q) => SEVERITIES.indexOf(p.severity) - SEVERITIES.indexOf(q.severity) || p.area.localeCompare(q.area));
  return {
    items,
    newFindings: after.findings.filter((f) => !had.has(fkey(f))).map(strip),
    resolvedFindings: before.findings.filter((f) => !has.has(fkey(f))).map(strip),
  };
}

module.exports = { audit, compare, CHECKS, SEVERITIES, entriesOf, one, list, parseHeader, splitVdoms, trustedHosts, accessOf };
