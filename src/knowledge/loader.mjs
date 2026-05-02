// src/knowledge/loader.mjs
// Framework knowledge loader — loads framework-specific security patterns

import { readFileSync, readdirSync, existsSync } from 'fs';
import { join, dirname } from 'path';
import { fileURLToPath } from 'url';

const __dirname = dirname(fileURLToPath(import.meta.url));

let loadedKnowledge = null;

/**
 * Load all framework knowledge files
 */
export function loadKnowledge() {
  if (loadedKnowledge) return loadedKnowledge;

  loadedKnowledge = { frameworks: {} };

  const fwDir = join(__dirname, 'frameworks');
  if (!existsSync(fwDir)) return loadedKnowledge;

  for (const file of readdirSync(fwDir).filter(f => f.endsWith('.json'))) {
    const name = file.replace('.json', '');
    try {
      loadedKnowledge.frameworks[name] = JSON.parse(readFileSync(join(fwDir, file), 'utf8'));
    } catch (e) {
      console.warn(`[knowledge] Failed to load: ${file}`, e.message);
    }
  }

  return loadedKnowledge;
}

/**
 * Get security patterns for a specific framework
 */
export function getFrameworkKnowledge(framework) {
  return loadedKnowledge?.frameworks[framework] || null;
}

/**
 * Get all framework knowledge
 */
export function getAllFrameworks() {
  return loadedKnowledge?.frameworks || {};
}
