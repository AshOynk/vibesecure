// src/license/storage.mjs
// License key storage in ~/.vibesecure/

import { existsSync, readFileSync, writeFileSync, mkdirSync } from 'fs';
import { join } from 'path';
import { homedir } from 'os';

const CONFIG_DIR = join(homedir(), '.vibesecure');
const LICENSE_FILE = join(CONFIG_DIR, 'license.json');

/**
 * Get stored license (if any)
 * @returns {{ key: string, activatedAt: string } | null}
 */
export function getLicense() {
  if (!existsSync(LICENSE_FILE)) return null;
  try {
    return JSON.parse(readFileSync(LICENSE_FILE, 'utf-8'));
  } catch {
    return null;
  }
}

/**
 * Store a license key
 */
export function setLicense(key) {
  if (!existsSync(CONFIG_DIR)) {
    mkdirSync(CONFIG_DIR, { recursive: true });
  }
  writeFileSync(LICENSE_FILE, JSON.stringify({
    key,
    activatedAt: new Date().toISOString(),
  }, null, 2));
}

/**
 * Remove stored license
 */
export function removeLicense() {
  if (existsSync(LICENSE_FILE)) {
    writeFileSync(LICENSE_FILE, '{}');
  }
}

/**
 * Check if a valid license is present
 */
export function hasLicense() {
  const license = getLicense();
  return license?.key?.length > 0;
}
