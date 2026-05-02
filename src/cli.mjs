// src/cli.mjs
// Commander CLI — scan command + options

import { Command } from 'commander';
import { resolve } from 'path';
import chalk from 'chalk';
import { scan } from './scanner/index.mjs';
import { applyGate } from './license/gate.mjs';
import { setLicense, removeLicense, hasLicense } from './license/storage.mjs';
import { renderConsole } from './reporters/console.mjs';
import { renderJSON } from './reporters/json.mjs';
import { renderSARIF } from './reporters/sarif.mjs';

const program = new Command();

program
  .name('vibesecure')
  .description('Security scanner for vibe-coded apps')
  .version('0.1.0');

// ── scan command ──────────────────────────────────────
program
  .command('scan')
  .description('Scan a project for security vulnerabilities')
  .argument('[path]', 'Path to project (defaults to current directory)', '.')
  .option('-f, --format <format>', 'Output format: console, json, sarif', 'console')
  .option('--min-confidence <n>', 'Minimum confidence threshold (0.0–1.0)', parseFloat, 0)
  .option('--severity <levels>', 'Filter by severity (comma-separated: critical,high,medium,low)')
  .option('-o, --output <file>', 'Write output to file')
  .option('-q, --quiet', 'Suppress progress output')
  .option('--no-gate', 'Bypass freemium gate (show full output regardless of license)')
  .action(async (path, opts) => {
    const projectPath = resolve(path);
    const quiet = opts.quiet || opts.format !== 'console';

    if (!quiet) {
      console.log('');
      console.log(chalk.bold.cyan('  VibeSecure') + chalk.dim(' v0.1.0'));
      console.log(chalk.dim(`  Scanning ${projectPath}`));
      console.log('');
    }

    const severities = opts.severity ? opts.severity.split(',').map(s => s.trim()) : null;

    try {
      const results = await scan(projectPath, {
        minConfidence: opts.minConfidence,
        severities,
        onProgress: quiet ? undefined : (p) => {
          if (p.phase === 'done') return;
          process.stdout.write(`\r  ${chalk.dim(`[${p.percent || 0}%] ${p.message || ''}`.padEnd(60))}`);
        },
      });

      if (!quiet) {
        process.stdout.write('\r' + ' '.repeat(70) + '\r');
      }

      // Apply freemium gate (unless --no-gate)
      const gated = opts.gate === false ? { ...results, isPro: true } : applyGate(results);

      // Render output
      let output;
      switch (opts.format) {
        case 'json':
          output = renderJSON(gated);
          break;
        case 'sarif':
          output = renderSARIF(gated);
          break;
        default:
          renderConsole(gated);
          output = null;
          break;
      }

      if (output) {
        if (opts.output) {
          const { writeFileSync } = await import('fs');
          writeFileSync(opts.output, output);
          if (!quiet) console.log(chalk.green(`  Output written to ${opts.output}`));
        } else {
          console.log(output);
        }
      }

      // Exit with non-zero if critical/high issues found
      const criticalOrHigh = (results.summary.bySeverity.critical || 0) + (results.summary.bySeverity.high || 0);
      if (criticalOrHigh > 0) {
        process.exit(1);
      }
    } catch (err) {
      console.error(chalk.red(`\n  Error: ${err.message}`));
      if (process.env.DEBUG) console.error(err.stack);
      process.exit(2);
    }
  });

// ── activate command ──────────────────────────────────
program
  .command('activate')
  .description('Activate a VibeSecure Pro license key')
  .argument('<key>', 'License key')
  .action((key) => {
    setLicense(key);
    console.log(chalk.green('\n  License activated! Full scan details are now unlocked.\n'));
  });

// ── deactivate command ────────────────────────────────
program
  .command('deactivate')
  .description('Remove stored license key')
  .action(() => {
    removeLicense();
    console.log(chalk.yellow('\n  License removed.\n'));
  });

// ── status command ────────────────────────────────────
program
  .command('status')
  .description('Show license status')
  .action(() => {
    if (hasLicense()) {
      console.log(chalk.green('\n  VibeSecure Pro — active\n'));
    } else {
      console.log(chalk.yellow('\n  VibeSecure Free — activate with: vibesecure activate <key>\n'));
    }
  });

program.parse();
