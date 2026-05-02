// src/reporters/sarif.mjs
// SARIF 2.1.0 output for GitHub Code Scanning integration

const SARIF_SCHEMA = 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json';

const SEVERITY_TO_SARIF = {
  critical: 'error',
  high: 'error',
  medium: 'warning',
  low: 'note',
};

/**
 * Render scan results as SARIF 2.1.0 JSON
 */
export function renderSARIF(results) {
  const rules = {};
  const sarifResults = [];

  for (const finding of results.findings) {
    // Build rule entry
    if (!rules[finding.ruleId]) {
      rules[finding.ruleId] = {
        id: finding.ruleId,
        name: finding.ruleName,
        shortDescription: { text: finding.ruleName },
        fullDescription: { text: finding.description || finding.ruleName },
        helpUri: finding.references?.[0] || `https://cwe.mitre.org/data/definitions/${finding.cwe?.replace('CWE-', '')}.html`,
        properties: {
          tags: [finding.cwe, finding.owasp].filter(Boolean),
        },
      };

      if (finding.fix) {
        rules[finding.ruleId].help = { text: finding.fix };
      }
    }

    // Build result entry
    const result = {
      ruleId: finding.ruleId,
      level: SEVERITY_TO_SARIF[finding.severity] || 'warning',
      message: {
        text: finding.patternDescription || finding.description || finding.ruleName,
      },
      properties: {
        confidence: finding.confidence,
        severity: finding.severity,
      },
    };

    if (finding.file && finding.line) {
      result.locations = [{
        physicalLocation: {
          artifactLocation: {
            uri: finding.file,
            uriBaseId: '%SRCROOT%',
          },
          region: {
            startLine: finding.line,
            startColumn: finding.column || 1,
          },
        },
      }];
    }

    sarifResults.push(result);
  }

  const sarif = {
    $schema: SARIF_SCHEMA,
    version: '2.1.0',
    runs: [{
      tool: {
        driver: {
          name: 'VibeSecure',
          version: '0.1.0',
          informationUri: 'https://vibesecure.dev',
          rules: Object.values(rules),
        },
      },
      results: sarifResults,
    }],
  };

  return JSON.stringify(sarif, null, 2);
}
