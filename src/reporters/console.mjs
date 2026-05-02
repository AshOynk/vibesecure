// src/reporters/console.mjs
// Terminal output — two modes: free (summary only) vs paid (full detail)

import chalk from 'chalk';

const SEVERITY_COLORS = {
  critical: chalk.bgRed.white.bold,
  high: chalk.red.bold,
  medium: chalk.yellow.bold,
  low: chalk.blue,
};

const SEVERITY_LABELS = {
  critical: 'CRITICAL',
  high: 'HIGH',
  medium: 'MEDIUM',
  low: 'LOW',
};

const BAR_CHAR = '\u2588';

/**
 * Render scan results to the terminal
 */
export function renderConsole(results) {
  const { summary, findings, isPro, frameworks, scanDate, duration } = results;

  console.log('');
  console.log(chalk.bold.cyan('  VibeSecure Security Scan'));
  console.log(chalk.dim('  ' + '\u2550'.repeat(40)));
  console.log('');

  if (summary.totalIssues === 0) {
    console.log(chalk.green.bold('  \u2714 No security issues found!'));
    console.log('');
    console.log(chalk.dim(`  Scanned ${summary.filesScanned} files in ${formatDuration(duration)}`));
    if (frameworks.length > 0) {
      console.log(chalk.dim(`  Frameworks: ${frameworks.join(', ')}`));
    }
    console.log('');
    return;
  }

  // Summary counts
  console.log(`  ${chalk.bold(summary.totalIssues)} security issues found across ${chalk.bold(countAffectedFiles(findings))} files`);
  console.log('');

  // Severity breakdown with bars
  const maxCount = Math.max(...Object.values(summary.bySeverity));
  for (const sev of ['critical', 'high', 'medium', 'low']) {
    const count = summary.bySeverity[sev] || 0;
    if (count === 0) continue;
    const barLen = Math.max(1, Math.round((count / maxCount) * 24));
    const bar = BAR_CHAR.repeat(barLen);
    const label = SEVERITY_LABELS[sev].padEnd(10);
    console.log(`    ${SEVERITY_COLORS[sev](label)} ${chalk.bold(String(count).padStart(3))}  ${SEVERITY_COLORS[sev](bar)}`);
  }
  console.log('');

  // Category breakdown (CWE)
  console.log(chalk.bold('  Categories'));
  const sortedCwe = Object.entries(summary.byCwe).sort((a, b) => b[1] - a[1]);
  for (const [cwe, count] of sortedCwe) {
    console.log(`    ${chalk.dim(cwe.padEnd(42))} ${chalk.bold(count)}`);
  }
  console.log('');

  if (!isPro) {
    // Free tier — show upgrade prompt
    renderFreeFooter(summary);
    return;
  }

  // Paid tier — show full findings
  renderFindings(findings);
  renderStats(summary, frameworks, duration);
}

function renderFindings(findings) {
  console.log(chalk.bold('  Findings'));
  console.log(chalk.dim('  ' + '\u2500'.repeat(40)));
  console.log('');

  for (const f of findings) {
    const sevLabel = SEVERITY_COLORS[f.severity](`[${SEVERITY_LABELS[f.severity]}]`);
    const conf = chalk.dim(`(${Math.round(f.confidence * 100)}%)`);

    console.log(`  ${sevLabel} ${chalk.bold(f.ruleName)} ${conf}`);
    console.log(`  ${chalk.dim(f.cwe)} ${chalk.dim(f.patternDescription || '')}`);
    console.log(`  ${chalk.cyan(f.file)}:${chalk.yellow(f.line)}`);

    if (f.lineContent) {
      const snippet = f.lineContent.length > 100
        ? f.lineContent.slice(0, 100) + '...'
        : f.lineContent;
      console.log(`  ${chalk.dim('>')} ${snippet}`);
    }

    if (f.entropy) {
      console.log(`  ${chalk.dim('entropy:')} ${f.entropy.entropy} bits (${f.entropy.length} chars)`);
    }

    if (f.impact) {
      console.log(`  ${chalk.dim('Impact:')} ${f.impact}`);
    }

    if (f.fix) {
      console.log(`  ${chalk.green('Fix:')} ${f.fix}`);
    }

    console.log('');
  }
}

function renderFreeFooter(summary) {
  console.log(chalk.dim('  ' + '\u2500'.repeat(40)));
  console.log('');
  console.log(`  ${chalk.yellow('Unlock file paths, code snippets, and fix')}`);
  console.log(`  ${chalk.yellow('suggestions with VibeSecure Pro.')}`);
  console.log('');
  console.log(`  ${chalk.cyan('vibesecure activate <key>')}`);
  console.log('');
}

function renderStats(summary, frameworks, duration) {
  console.log(chalk.dim('  ' + '\u2500'.repeat(40)));
  console.log(chalk.dim(`  Scanned ${summary.filesScanned} files in ${formatDuration(duration)}`));
  if (frameworks.length > 0) {
    console.log(chalk.dim(`  Frameworks: ${frameworks.join(', ')}`));
  }
  console.log('');
}

function formatDuration(ms) {
  if (ms < 1000) return `${ms}ms`;
  return `${(ms / 1000).toFixed(1)}s`;
}

function countAffectedFiles(findings) {
  const files = new Set();
  for (const f of findings) {
    if (f.file) files.add(f.file);
  }
  return files.size;
}
