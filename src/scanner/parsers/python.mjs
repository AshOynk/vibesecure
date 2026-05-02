// src/scanner/parsers/python.mjs
// Regex-based Python parser — adapted from Swynx
// For VibeSecure: retains full content + line text for security analysis

import { readFileSync, existsSync } from 'fs';

/**
 * Parse a Python file, returning content lines for security analysis
 */
export async function parsePython(file) {
  const filePath = file.path;
  const relativePath = file.relativePath;

  if (!existsSync(filePath)) return null;

  let content;
  try {
    content = readFileSync(filePath, 'utf-8');
  } catch {
    return null;
  }

  const lines = content.split('\n');
  const imports = [];
  const calls = [];

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const trimmed = line.trim();

    // Imports: import X / from X import Y
    const importMatch = trimmed.match(/^(?:from\s+([\w.]+)\s+)?import\s+(.+)/);
    if (importMatch) {
      imports.push({
        source: importMatch[1] || importMatch[2].split(',')[0].trim().split(' ')[0],
        line: i + 1,
      });
    }

    // Function calls: foo(...), foo.bar(...)
    const callMatches = trimmed.matchAll(/([\w.]+)\s*\(/g);
    for (const m of callMatches) {
      // Skip def/class/if/for/while/with/elif keywords
      if (/^(def|class|if|for|while|with|elif|return|print|assert|raise|except|lambda)$/.test(m[1])) continue;
      calls.push({
        name: m[1],
        line: i + 1,
      });
    }
  }

  return {
    file: { path: filePath, relativePath },
    content,
    lines,
    language: 'python',
    ast: null,
    imports,
    calls,
  };
}
