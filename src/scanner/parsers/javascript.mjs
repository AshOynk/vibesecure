// src/scanner/parsers/javascript.mjs
// Babel AST parser for JS/TS files — adapted from Swynx
// For VibeSecure: retains full content + line text for security analysis

import { readFileSync, existsSync } from 'fs';
import { parse } from '@babel/parser';
import _traverse from '@babel/traverse';

const traverse = _traverse.default || _traverse;

/**
 * Parse a JS/TS file, returning content lines + AST info for security analysis
 */
export async function parseJavaScript(file) {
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

  // Handle Vue/Svelte SFCs
  let scriptContent = content;
  let scriptLineOffset = 0;

  if (filePath.endsWith('.vue') || filePath.endsWith('.svelte')) {
    const scriptMatch = content.match(/<script(?:\s+[^>]*)?>([\s\S]*?)<\/script>/i);
    if (scriptMatch) {
      scriptContent = scriptMatch[1];
      const beforeScript = content.slice(0, scriptMatch.index);
      scriptLineOffset = (beforeScript.match(/\n/g) || []).length + 1;
    } else {
      return {
        file: { path: filePath, relativePath },
        content,
        lines,
        language: 'javascript',
        ast: null,
        imports: [],
        calls: [],
      };
    }
  }

  let ast = null;
  const imports = [];
  const calls = [];

  try {
    ast = parse(scriptContent, {
      sourceType: 'unambiguous',
      plugins: [
        'jsx',
        'typescript',
        'decorators-legacy',
        'classProperties',
        'classPrivateProperties',
        'classPrivateMethods',
        'exportDefaultFrom',
        'exportNamespaceFrom',
        'dynamicImport',
        'importMeta',
        'nullishCoalescingOperator',
        'optionalChaining',
        'topLevelAwait',
      ],
      errorRecovery: true,
    });

    traverse(ast, {
      ImportDeclaration(path) {
        imports.push({
          source: path.node.source.value,
          specifiers: path.node.specifiers.map(s => s.local?.name).filter(Boolean),
          line: (path.node.loc?.start?.line || 0) + scriptLineOffset,
        });
      },
      CallExpression(path) {
        const callee = path.node.callee;
        let name = null;

        if (callee.type === 'Identifier') {
          name = callee.name;
        } else if (callee.type === 'MemberExpression' && callee.property) {
          const obj = callee.object?.name || '';
          const prop = callee.property.name || callee.property.value || '';
          name = obj ? `${obj}.${prop}` : prop;
        }

        if (name) {
          calls.push({
            name,
            line: (path.node.loc?.start?.line || 0) + scriptLineOffset,
            args: path.node.arguments.length,
          });
        }
      },
    });
  } catch {
    // AST parse failed — still return content for regex-based analysis
  }

  return {
    file: { path: filePath, relativePath },
    content,
    lines,
    language: 'javascript',
    ast,
    imports,
    calls,
  };
}
