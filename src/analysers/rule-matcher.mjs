// src/analysers/rule-matcher.mjs
// Core engine: matches rules against parsed files using regex + AST + entropy

import { detectHighEntropySecret } from './secrets.mjs';
import { isComment, isTestFile, isExampleCode, isSupabaseFunction, getFileContext } from './context.mjs';
import { calculateConfidence } from './confidence.mjs';

/**
 * Match all rules against a single parsed file
 * @param {Object} parsedFile — from parser (has .content, .lines, .language, .file)
 * @param {Array} rules — loaded rule definitions with precompiled patterns
 * @param {Set} frameworks — detected project frameworks
 * @returns {Array} findings
 */
export function matchRules(parsedFile, rules, frameworks) {
  const findings = [];
  const { lines, language, file } = parsedFile;
  const relativePath = file.relativePath;
  const fileContext = getFileContext(relativePath);
  const fileIsTest = isTestFile(relativePath);
  const fileIsExample = isExampleCode(relativePath);
  const fileIsSupabaseFunction = isSupabaseFunction(relativePath);

  for (const rule of rules) {
    for (const pattern of rule.patterns) {
      // Skip patterns for other languages
      if (pattern.language !== 'all' && pattern.language !== language) continue;

      const matches = matchPattern(pattern, lines, language, relativePath, frameworks);

      for (const match of matches) {
        // Apply exclusions
        if (shouldExclude(pattern, match, language, fileIsTest)) continue;

        // Skip example/documentation code showing vulnerability samples
        if (fileIsExample) continue;

        // Skip CORS wildcard in Supabase edge functions (JWT auth, not cookies)
        if (fileIsSupabaseFunction && rule.id === 'VS-006') continue;

        const finding = {
          ruleId: rule.id,
          patternId: pattern.id,
          ruleName: rule.name,
          severity: rule.severity,
          cwe: rule.cwe,
          cweName: rule.cwe_name,
          owasp: rule.owasp,
          description: rule.description,
          impact: rule.impact,
          fix: rule.fix,
          references: rule.references,
          patternDescription: pattern.description,
          file: relativePath,
          line: match.line,
          column: match.column || 0,
          lineContent: match.lineContent,
          matchedText: match.matchedText,
          baseConfidence: pattern.confidence || 0.75,
          frameworkMatch: match.frameworkMatch || false,
          hasMitigatingContext: match.hasMitigatingContext || false,
          multipleSignals: false,
          entropy: match.entropy || null,
        };

        finding.confidence = calculateConfidence(finding, fileContext, frameworks);
        findings.push(finding);
      }
    }
  }

  // Mark multiple signals in same file
  const fileCounts = {};
  for (const f of findings) {
    fileCounts[f.file] = (fileCounts[f.file] || 0) + 1;
  }
  for (const f of findings) {
    if (fileCounts[f.file] > 2) {
      f.multipleSignals = true;
      f.confidence = Math.min(f.confidence + 0.1, 1.0);
      f.confidence = Math.round(f.confidence * 100) / 100;
    }
  }

  return findings;
}

/**
 * Match a single pattern against file lines
 */
function matchPattern(pattern, lines, language, relativePath, frameworks) {
  const matches = [];
  const matchType = pattern.match?.type;

  if (matchType === 'regex') {
    matchRegex(pattern, lines, language, matches);
  } else if (matchType === 'entropy') {
    matchEntropy(pattern, lines, language, matches);
  }
  // AST matching handled separately for specific rules

  // Check framework variants
  if (pattern.framework_variants && frameworks) {
    for (const variant of pattern.framework_variants) {
      if (frameworks.has(variant.framework) && variant._compiled) {
        matchRegexCompiled(variant._compiled, lines, language, matches, true);
      }
    }
  }

  return matches;
}

/**
 * Regex-based line-by-line matching
 */
function matchRegex(pattern, lines, language, matches) {
  const regex = pattern.match._compiled;
  if (!regex) return;

  matchRegexCompiled(regex, lines, language, matches, false);
}

function matchRegexCompiled(regex, lines, language, matches, isFrameworkMatch) {
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    // Reset regex lastIndex for global patterns
    regex.lastIndex = 0;
    const m = regex.exec(line);
    if (m) {
      // Build nearby context (2 lines before + current + 2 after) for richer exclusion checks
      const contextLines = [];
      for (let j = Math.max(0, i - 2); j <= Math.min(lines.length - 1, i + 2); j++) {
        contextLines.push(lines[j]);
      }
      matches.push({
        line: i + 1,
        column: m.index + 1,
        lineContent: line.trim(),
        nearbyContext: contextLines.join('\n'),
        matchedText: m[0],
        frameworkMatch: isFrameworkMatch,
        hasMitigatingContext: false,
      });
    }
  }
}

/**
 * Entropy-based matching for high-randomness strings
 */
function matchEntropy(pattern, lines, language, matches) {
  const threshold = pattern.match.threshold || 4.5;

  for (let i = 0; i < lines.length; i++) {
    const result = detectHighEntropySecret(lines[i], threshold);
    if (result) {
      matches.push({
        line: i + 1,
        column: 0,
        lineContent: lines[i].trim(),
        matchedText: result.value,
        entropy: result,
        hasMitigatingContext: false,
      });
    }
  }
}

/**
 * Check if a match should be excluded based on pattern rules
 */
function shouldExclude(pattern, match, language, fileIsTest) {
  const exclude = pattern.exclude;
  if (!exclude) return false;

  // Exclude matches in comments
  if (exclude.in_comment && isComment(match.lineContent, language)) {
    // Exception: security TODO rule WANTS comment matches
    if (!pattern.id?.includes('017')) return true;
  }

  // Exclude matches in test files (if rule says so)
  if (exclude.in_test_file && fileIsTest) return true;

  // Exclude lines matching any exclusion pattern (check both matching line and nearby context)
  if (exclude._compiled_excludes) {
    const textToCheck = match.nearbyContext || match.lineContent;
    for (const re of exclude._compiled_excludes) {
      if (re.test(match.lineContent) || re.test(textToCheck)) {
        return true;
      }
    }
  }

  return false;
}
