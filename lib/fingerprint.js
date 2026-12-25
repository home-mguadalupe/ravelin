// Fingerprint of a FortiOS backup: the same for two backups of an unchanged configuration.
// FortiOS encrypts every secret again for each backup, so encrypted values and private keys
// are left out. A new password alone therefore does not change the fingerprint; adding or
// removing one does.
const crypto = require('node:crypto');

// Fingerprints made by another version of these rules are not compared with new ones.
const VERSION = 1;

function fingerprint(text) {
  if (!text.startsWith('#config-version=')) throw new Error('Not a FortiGate configuration');
  // A backup that was cut off must not pass for a complete one.
  if (!/(^|\n)end\s*$/.test(text)) throw new Error('The configuration is not complete');
  const plain = text
    .replace(/\r/g, '')
    .replace(/^(#config-version=[^\n]*?):user=[^\n]*/, '$1') // who took the backup
    .replace(/^#conf_file_ver=.*$/m, '')
    .replace(/-----BEGIN ([A-Z ]*PRIVATE KEY)-----[\s\S]*?-----END \1-----/g, '<private key>')
    .replace(/\bENC [A-Za-z0-9+/=_-]+/g, 'ENC');
  return crypto.createHash('sha256').update(plain).digest('hex');
}

module.exports = { fingerprint, VERSION };
