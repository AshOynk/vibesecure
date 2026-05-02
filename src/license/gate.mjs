// src/license/gate.mjs
// Freemium output filter — scanner always runs fully,
// gate controls what detail the user sees

import { hasLicense } from './storage.mjs';

/**
 * Apply freemium gate to scan results
 * Free: counts + categories only
 * Paid: full findings with file:line, code snippets, fix suggestions
 */
export function applyGate(results) {
  const isPro = hasLicense();

  return {
    ...results,
    isPro,
    findings: isPro ? results.findings : redactFindings(results.findings),
  };
}

/**
 * Redact findings for free tier — keep summary info, strip file/line/code
 */
function redactFindings(findings) {
  return findings.map(f => ({
    ruleId: f.ruleId,
    ruleName: f.ruleName,
    severity: f.severity,
    cwe: f.cwe,
    cweName: f.cweName,
    owasp: f.owasp,
    description: f.description,
    // Redacted fields
    file: null,
    line: null,
    column: null,
    lineContent: null,
    matchedText: null,
    impact: null,
    fix: null,
    patternDescription: null,
    confidence: null,
    entropy: null,
    references: null,
  }));
}
