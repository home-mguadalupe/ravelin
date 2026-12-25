// Worker thread of search.js: searches backup files, reporting each file it starts with.
const { parentPort } = require('node:worker_threads');
const { scan } = require('./search');

parentPort.on('message', ({ files, q, options }) => {
  try {
    parentPort.postMessage({ result: scan(files, q, options, () => parentPort.postMessage({})) });
  } catch (err) {
    parentPort.postMessage({ error: err.message || String(err) });
  }
});
