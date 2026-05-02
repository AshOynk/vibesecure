// src/rules/schema.mjs
// Rule JSON validation

const VALID_SEVERITIES = new Set(['critical', 'high', 'medium', 'low']);
const VALID_MATCH_TYPES = new Set(['regex', 'ast', 'entropy']);

/**
 * Validate a rule JSON object
 * @returns {{ valid: boolean, errors: string[] }}
 */
export function validateRule(rule) {
  const errors = [];

  if (!rule.id || typeof rule.id !== 'string') errors.push('Missing or invalid "id"');
  if (!rule.name || typeof rule.name !== 'string') errors.push('Missing or invalid "name"');
  if (!VALID_SEVERITIES.has(rule.severity)) errors.push(`Invalid severity: ${rule.severity}`);
  if (!rule.cwe) errors.push('Missing "cwe"');
  if (!rule.description) errors.push('Missing "description"');

  if (!Array.isArray(rule.patterns) || rule.patterns.length === 0) {
    errors.push('Missing or empty "patterns" array');
  } else {
    for (let i = 0; i < rule.patterns.length; i++) {
      const p = rule.patterns[i];
      if (!p.id) errors.push(`Pattern ${i}: missing "id"`);
      if (!p.match) errors.push(`Pattern ${i}: missing "match"`);
      if (p.match && !VALID_MATCH_TYPES.has(p.match.type)) {
        errors.push(`Pattern ${i}: invalid match type "${p.match.type}"`);
      }
    }
  }

  return { valid: errors.length === 0, errors };
}
