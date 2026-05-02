// src/rules/loader.mjs
// Singleton rule loader — reads all JSON rule files and precompiles regexes

import { readFileSync, readdirSync } from 'fs';
import { join, dirname } from 'path';
import { fileURLToPath } from 'url';

const __dirname = dirname(fileURLToPath(import.meta.url));

let loadedRules = null;

/**
 * Load all security rules from JSON files in this directory
 * Precompiles regex patterns for performance
 */
export function loadRules() {
  if (loadedRules) return loadedRules;

  loadedRules = [];

  const files = readdirSync(__dirname).filter(f => f.endsWith('.json'));

  for (const file of files) {
    try {
      const rule = JSON.parse(readFileSync(join(__dirname, file), 'utf8'));
      // Precompile regex patterns
      if (rule.patterns) {
        for (const pattern of rule.patterns) {
          if (pattern.match?.type === 'regex' && pattern.match.pattern) {
            try {
              pattern.match._compiled = new RegExp(pattern.match.pattern, pattern.match.flags || '');
            } catch {
              // Invalid regex — skip this pattern
              pattern.match._compiled = null;
            }
          }
          // Precompile exclude line patterns
          if (pattern.exclude?.line_patterns) {
            pattern.exclude._compiled_excludes = pattern.exclude.line_patterns
              .map(p => { try { return new RegExp(p, 'i'); } catch { return null; } })
              .filter(Boolean);
          }
          // Precompile framework variants
          if (pattern.framework_variants) {
            for (const variant of pattern.framework_variants) {
              if (variant.pattern) {
                try {
                  variant._compiled = new RegExp(variant.pattern, variant.flags || '');
                } catch {
                  variant._compiled = null;
                }
              }
            }
          }
        }
      }
      loadedRules.push(rule);
    } catch (e) {
      console.warn(`[rules] Failed to load: ${file}`, e.message);
    }
  }

  // Sort by severity: critical > high > medium > low
  const severityOrder = { critical: 0, high: 1, medium: 2, low: 3 };
  loadedRules.sort((a, b) => (severityOrder[a.severity] ?? 4) - (severityOrder[b.severity] ?? 4));

  return loadedRules;
}

/**
 * Get rules filtered by severity
 */
export function getRulesBySeverity(severity) {
  return (loadedRules || []).filter(r => r.severity === severity);
}

/**
 * Get a rule by ID
 */
export function getRuleById(id) {
  return (loadedRules || []).find(r => r.id === id);
}

/**
 * Reset cached rules (for testing)
 */
export function resetRules() {
  loadedRules = null;
}
