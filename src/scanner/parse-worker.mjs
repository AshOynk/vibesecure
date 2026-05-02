// src/scanner/parse-worker.mjs
// Worker thread for parallel file parsing — keeps content for security analysis

import { parentPort, workerData } from 'worker_threads';

const { files } = workerData;

const BATCH_SIZE = 100;

async function run() {
  const { parseFile } = await import('./parsers/registry.mjs');
  const batch = [];

  for (let i = 0; i < files.length; i++) {
    try {
      const result = await parseFile(files[i]);
      if (result) {
        // Strip AST to avoid structured clone issues — keep content and lines
        result.ast = null;
        batch.push(result);
      }
    } catch {
      // Skip files that fail to parse
    }

    if ((i + 1) % 50 === 0 || i === files.length - 1) {
      parentPort.postMessage({ type: 'progress', done: i + 1, total: files.length });
    }

    if (batch.length >= BATCH_SIZE) {
      parentPort.postMessage({ type: 'batch', results: batch.splice(0) });
    }
  }

  parentPort.postMessage({ type: 'done', results: batch });
}

run().catch(err => {
  parentPort.postMessage({ type: 'error', message: err.message });
});
