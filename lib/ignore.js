// What an IP lookup ignores.
const MAX_NAMES = 100;

// Names of objects, groups or connectors to ignore, separated by commas: part of the name, whatever
// its case, spaces and punctuation ("fast track" is in "G-FastTrack"), or the whole name in quotes.
const plain = (s) => s.toLowerCase().replace(/[^\p{L}\p{N}]/gu, '');
function parseSkip(text) {
  const out = [...String(text ?? '').matchAll(/"([^"]+)"|[^,;"]+/g)]
    .map(([part, whole]) => (whole ? { whole: whole.toLowerCase() } : { part: plain(part) })).filter((x) => x.whole || x.part);
  if (out.length > MAX_NAMES) throw new Error(`Invalid search: ${out.length} names to ignore, the most is ${MAX_NAMES}`);
  return out;
}
const isSkipped = (skip, name) => skip.some((s) => (s.whole ? name.toLowerCase() === s.whole : plain(name).includes(s.part)));

module.exports = { parseSkip, isSkipped };
