// src/reporters/json.mjs
// JSON output reporter

/**
 * Render scan results as JSON string
 */
export function renderJSON(results) {
  // Strip internal fields
  const output = {
    ...results,
    findings: results.findings.map(f => {
      const { baseConfidence, frameworkMatch, hasMitigatingContext, multipleSignals, ...clean } = f;
      return clean;
    }),
  };

  delete output.isPro;
  return JSON.stringify(output, null, 2);
}
