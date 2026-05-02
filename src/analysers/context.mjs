// src/analysers/context.mjs
// Framework detection and context-aware analysis

/**
 * Check if a line is inside a comment
 */
export function isComment(line, language) {
  const trimmed = line.trim();

  if (language === 'javascript') {
    return trimmed.startsWith('//') || trimmed.startsWith('*') || trimmed.startsWith('/*');
  }
  if (language === 'python') {
    return trimmed.startsWith('#');
  }
  return trimmed.startsWith('//') || trimmed.startsWith('#');
}

/**
 * Check if a file is a test file based on path
 */
export function isTestFile(relativePath) {
  return /(?:__tests__|__test__|\.test\.|\.spec\.|test_|_test\.|tests\/|test\/|spec\/|__mocks__)/i.test(relativePath);
}

/**
 * Check if a file is documentation/example code showing vulnerability samples
 */
export function isExampleCode(relativePath) {
  return /(?:example|demo|sample|tutorial|docs?\/|documentation|features\/.*security)/i.test(relativePath);
}

/**
 * Check if a file is a Supabase edge function (uses JWT auth, not cookies — CORS * is safe)
 */
export function isSupabaseFunction(relativePath) {
  return /supabase\/functions\//i.test(relativePath);
}

/**
 * Check if a file is likely a config/env example file
 */
export function isExampleConfig(relativePath) {
  return /(?:\.example|\.sample|\.template|\.dist|\.default)$/i.test(relativePath);
}

/**
 * Get security-relevant context about a file based on its path
 */
export function getFileContext(relativePath) {
  const context = {
    isTest: isTestFile(relativePath),
    isConfig: /(?:config|settings|\.env|\.rc)/i.test(relativePath),
    isRoute: /(?:routes?|api|controllers?|handlers?|endpoints?)/i.test(relativePath),
    isAuth: /(?:auth|login|signin|signup|register|session|passport)/i.test(relativePath),
    isMiddleware: /(?:middleware|interceptor)/i.test(relativePath),
    isModel: /(?:models?|schema|entities?|types?)/i.test(relativePath),
    isClient: /(?:client|frontend|public|static|pages|components)/i.test(relativePath),
    isServer: /(?:server|backend|api|routes)/i.test(relativePath),
    isMigration: /(?:migration|migrate|seed)/i.test(relativePath),
  };
  return context;
}

/**
 * Boost or reduce severity based on file context
 */
export function adjustSeverityForContext(baseSeverity, fileContext, patternId) {
  const severityOrder = ['low', 'medium', 'high', 'critical'];
  let idx = severityOrder.indexOf(baseSeverity);

  // Boost severity for auth-related files
  if (fileContext.isAuth && /(?:secret|auth|password|jwt)/i.test(patternId)) {
    idx = Math.min(idx + 1, 3);
  }

  // Boost severity for route/API files (public-facing)
  if (fileContext.isRoute && /(?:injection|xss|cors)/i.test(patternId)) {
    idx = Math.min(idx + 1, 3);
  }

  // Reduce severity for test files (still report but lower priority)
  if (fileContext.isTest) {
    idx = Math.max(idx - 1, 0);
  }

  // Reduce severity for example/sample configs
  if (fileContext.isConfig && /(?:example|sample|template)/i.test(patternId)) {
    idx = Math.max(idx - 2, 0);
  }

  return severityOrder[idx];
}
