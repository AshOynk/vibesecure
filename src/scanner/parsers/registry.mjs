// src/scanner/parsers/registry.mjs
// 2-language parser dispatch

import { parseJavaScript } from './javascript.mjs';
import { parsePython } from './python.mjs';

const PARSERS = {
  javascript: parseJavaScript,
  python: parsePython,
};

/**
 * Parse a file using the appropriate language parser
 * Returns { file, content, lines, language, ast? }
 */
export async function parseFile(file) {
  const parser = PARSERS[file.language];
  if (!parser) return null;
  return parser(file);
}

export { parseJavaScript, parsePython };
