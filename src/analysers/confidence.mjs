// src/analysers/confidence.mjs
// Confidence scoring for findings — reduces false positives

/**
 * Calculate confidence score (0.0–1.0) for a finding
 * Takes base pattern confidence and adjusts based on context
 */
export function calculateConfidence(finding, fileContext, frameworks) {
  let score = finding.baseConfidence || 0.75;

  // Boost: finding is in an auth/security-critical file
  if (fileContext.isAuth || fileContext.isRoute) {
    score = Math.min(score + 0.1, 1.0);
  }

  // Reduce: finding is in a test file
  if (fileContext.isTest) {
    score = Math.max(score - 0.3, 0.1);
  }

  // Reduce: finding is in a migration file
  if (fileContext.isMigration) {
    score = Math.max(score - 0.2, 0.1);
  }

  // Boost: framework-specific pattern matched
  if (finding.frameworkMatch) {
    score = Math.min(score + 0.1, 1.0);
  }

  // Boost: multiple signals in same file (secrets + no env usage)
  if (finding.multipleSignals) {
    score = Math.min(score + 0.15, 1.0);
  }

  // Reduce: line contains potential false-positive indicators
  if (finding.hasMitigatingContext) {
    score = Math.max(score - 0.2, 0.1);
  }

  return Math.round(score * 100) / 100;
}

/**
 * Deduplicate findings — same rule + same file + same line = one finding
 */
export function deduplicateFindings(findings) {
  const seen = new Map();

  for (const finding of findings) {
    const key = `${finding.ruleId}:${finding.file}:${finding.line}`;
    const existing = seen.get(key);

    if (!existing || finding.confidence > existing.confidence) {
      seen.set(key, finding);
    }
  }

  return [...seen.values()];
}

/**
 * Sort findings by severity (critical first) then confidence (highest first)
 */
export function sortFindings(findings) {
  const severityOrder = { critical: 0, high: 1, medium: 2, low: 3 };

  return findings.sort((a, b) => {
    const sevDiff = (severityOrder[a.severity] ?? 4) - (severityOrder[b.severity] ?? 4);
    if (sevDiff !== 0) return sevDiff;
    return b.confidence - a.confidence;
  });
}
