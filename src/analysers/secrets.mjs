// src/analysers/secrets.mjs
// Shannon entropy calculator for detecting high-randomness strings (likely secrets)

/**
 * Calculate Shannon entropy of a string (bits per character)
 * Higher entropy = more random = more likely to be a real secret
 *
 * Thresholds:
 *   < 3.0 — normal text / code
 *   3.0–4.0 — could be anything
 *   4.0–4.5 — suspicious
 *   4.5–5.0 — likely a secret
 *   > 5.0 — almost certainly a secret
 */
export function shannonEntropy(str) {
  if (!str || str.length === 0) return 0;

  const freq = {};
  for (const ch of str) {
    freq[ch] = (freq[ch] || 0) + 1;
  }

  let entropy = 0;
  const len = str.length;
  for (const count of Object.values(freq)) {
    const p = count / len;
    if (p > 0) {
      entropy -= p * Math.log2(p);
    }
  }

  return entropy;
}

/**
 * Extract potential secret strings from a line of code
 * Looks for quoted strings and assignment values
 */
export function extractSecretCandidates(line) {
  const candidates = [];

  // Match single-quoted strings: 'value'
  // Match double-quoted strings: "value"
  // Match backtick strings without interpolation: `value`
  const stringPattern = /(?:['"`])([A-Za-z0-9+/=_\-:.]{16,})(?:['"`])/g;
  let match;
  while ((match = stringPattern.exec(line)) !== null) {
    candidates.push(match[1]);
  }

  return candidates;
}

/**
 * Check if a line contains a high-entropy string in a secret context
 * (variable named key, secret, token, password, etc.)
 */
export function detectHighEntropySecret(line, threshold = 4.5) {
  // Must be in a "secret context" — assigned to a variable with a suspicious name
  const secretContext = /(?:api[_-]?key|secret|token|password|passwd|credentials|auth[_-]?key|private[_-]?key|access[_-]?key|signing[_-]?key|encryption[_-]?key)\s*[:=]/i;

  if (!secretContext.test(line)) return null;

  const candidates = extractSecretCandidates(line);
  for (const candidate of candidates) {
    // Skip known placeholders
    if (/^(xxx|placeholder|your[_-]?key|change[_-]?me|todo|example|test|dummy|fake|sample|replace)/i.test(candidate)) {
      continue;
    }
    // Skip env var references
    if (/^(process\.env|os\.environ|ENV\[|getenv)/i.test(candidate)) {
      continue;
    }

    const entropy = shannonEntropy(candidate);
    if (entropy >= threshold) {
      return {
        value: candidate.slice(0, 8) + '...' + candidate.slice(-4),
        entropy: Math.round(entropy * 100) / 100,
        length: candidate.length,
      };
    }
  }

  return null;
}
