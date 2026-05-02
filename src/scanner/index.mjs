// src/scanner/index.mjs
// 5-phase security scanning pipeline orchestrator
//
// DISCOVER (10%) → PARSE (25%) → ANALYSE (50%) → SCORE (10%) → REPORT (5%)

import { discoverFiles, detectFrameworks } from './discovery.mjs';
import { parseFile } from './parsers/registry.mjs';
import { loadRules } from '../rules/loader.mjs';
import { matchRules } from '../analysers/rule-matcher.mjs';
import { deduplicateFindings, sortFindings } from '../analysers/confidence.mjs';

/**
 * Run the full security scan pipeline
 * @param {string} projectPath — absolute path to project root
 * @param {Object} options
 * @param {Function} options.onProgress — progress callback
 * @param {number} options.minConfidence — minimum confidence threshold (0.0–1.0)
 * @param {string[]} options.severities — filter by severity levels
 * @param {string[]} options.exclude — additional glob patterns to exclude
 * @returns {Object} scan results
 */
export async function scan(projectPath, options = {}) {
  const onProgress = options.onProgress || (() => {});
  const minConfidence = options.minConfidence || 0;
  const severities = options.severities ? new Set(options.severities) : null;
  const startTime = Date.now();

  // ── Phase 1: DISCOVER (10%) ──────────────────────────────────
  onProgress({ phase: 'discover', percent: 0, message: 'Discovering files...' });

  const files = await discoverFiles(projectPath, {
    exclude: options.exclude,
    onProgress: (p) => onProgress({ phase: 'discover', percent: 5, message: p.message }),
  });

  const frameworks = detectFrameworks(projectPath);

  onProgress({ phase: 'discover', percent: 10, message: `Found ${files.length} files, ${frameworks.size} frameworks` });

  if (files.length === 0) {
    return createEmptyResult(projectPath, startTime);
  }

  // ── Phase 2: PARSE (25%) ─────────────────────────────────────
  onProgress({ phase: 'parse', percent: 10, message: 'Parsing files...' });

  const rules = loadRules();

  const parsed = [];
  for (let i = 0; i < files.length; i++) {
    try {
      const result = await parseFile(files[i]);
      if (result) {
        parsed.push(result);
      }
    } catch {
      // Skip unparseable files
    }

    if ((i + 1) % 50 === 0 || i === files.length - 1) {
      const pct = 10 + Math.round((i / files.length) * 25);
      onProgress({ phase: 'parse', percent: pct, message: `Parsed ${i + 1}/${files.length}` });
    }
  }

  // ── Phase 3: ANALYSE (50%) ───────────────────────────────────
  onProgress({ phase: 'analyse', percent: 35, message: 'Analysing for vulnerabilities...' });

  let allFindings = [];

  for (let i = 0; i < parsed.length; i++) {
    const findings = matchRules(parsed[i], rules, frameworks);
    allFindings.push(...findings);

    if ((i + 1) % 20 === 0 || i === parsed.length - 1) {
      const pct = 35 + Math.round((i / parsed.length) * 50);
      onProgress({ phase: 'analyse', percent: pct, message: `Analysed ${i + 1}/${parsed.length} files (${allFindings.length} findings)` });
    }
  }

  // ── Project-level mitigations ───────────────────────────────
  // Suppress CSRF findings if any server file has Origin/Referer header checking
  const hasProjectCsrf = parsed.some(p => {
    const content = p.content || '';
    return /(?:csrf|csurf|csrfProtection|xsrf)/.test(content) ||
      /req\.get\(\s*['"](?:origin|referer)['"]\s*\)/.test(content) ||
      /req\.headers\[['"](?:origin|referer)['"]\]/.test(content);
  });
  if (hasProjectCsrf) {
    allFindings = allFindings.filter(f => f.ruleId !== 'VS-008');
  }

  // ── Phase 4: SCORE (10%) ─────────────────────────────────────
  onProgress({ phase: 'score', percent: 85, message: 'Scoring and deduplicating...' });

  // Deduplicate
  allFindings = deduplicateFindings(allFindings);

  // Filter by minimum confidence
  if (minConfidence > 0) {
    allFindings = allFindings.filter(f => f.confidence >= minConfidence);
  }

  // Filter by severity
  if (severities) {
    allFindings = allFindings.filter(f => severities.has(f.severity));
  }

  // Sort
  allFindings = sortFindings(allFindings);

  // ── Phase 5: REPORT (5%) ─────────────────────────────────────
  onProgress({ phase: 'report', percent: 95, message: 'Generating report...' });

  const duration = Date.now() - startTime;

  const summary = buildSummary(allFindings, files, parsed, frameworks, duration);

  onProgress({ phase: 'done', percent: 100, message: `Scan complete: ${allFindings.length} issues found` });

  return {
    project: projectPath,
    scanDate: new Date().toISOString(),
    duration,
    summary,
    findings: allFindings,
    frameworks: [...frameworks],
    fileCount: files.length,
    parsedCount: parsed.length,
    rules: rules.map(r => ({ id: r.id, name: r.name, severity: r.severity, cwe: r.cwe })),
  };
}

function buildSummary(findings, files, parsed, frameworks, duration) {
  const bySeverity = { critical: 0, high: 0, medium: 0, low: 0 };
  const byCwe = {};
  const byFile = {};

  for (const f of findings) {
    bySeverity[f.severity] = (bySeverity[f.severity] || 0) + 1;

    const cweKey = `${f.cwe} ${f.cweName || f.ruleName}`;
    byCwe[cweKey] = (byCwe[cweKey] || 0) + 1;

    byFile[f.file] = (byFile[f.file] || 0) + 1;
  }

  // Top affected files
  const topFiles = Object.entries(byFile)
    .sort((a, b) => b[1] - a[1])
    .slice(0, 10)
    .map(([file, count]) => ({ file, count }));

  return {
    totalIssues: findings.length,
    bySeverity,
    byCwe,
    topFiles,
    filesScanned: files.length,
    filesParsed: parsed.length,
    frameworks: [...frameworks],
    durationMs: duration,
  };
}

function createEmptyResult(projectPath, startTime) {
  return {
    project: projectPath,
    scanDate: new Date().toISOString(),
    duration: Date.now() - startTime,
    summary: {
      totalIssues: 0,
      bySeverity: { critical: 0, high: 0, medium: 0, low: 0 },
      byCwe: {},
      topFiles: [],
      filesScanned: 0,
      filesParsed: 0,
      frameworks: [],
      durationMs: Date.now() - startTime,
    },
    findings: [],
    frameworks: [],
    fileCount: 0,
    parsedCount: 0,
    rules: [],
  };
}
