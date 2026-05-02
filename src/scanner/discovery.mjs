// src/scanner/discovery.mjs
// File discovery for JS/TS + Python projects

import { statSync, existsSync, readFileSync } from 'fs';
import { join, extname } from 'path';
import { glob } from 'glob';

const DEFAULT_EXCLUDE = [
  '**/node_modules/**',
  '**/bower_components/**',
  '**/.git/**',
  '**/dist/**',
  '**/build/**',
  '**/coverage/**',
  '**/*.min.js',
  '**/*.min.css',
  '**/vendor/**',
  '**/third_party/**',
  '**/logs/**',
  '**/*.log',
  '**/tmp/**',
  '**/temp/**',
  '**/.cache/**',
  '**/__pycache__/**',
  '**/*.pyc',
  '**/*.pyo',
  '**/.pytest_cache/**',
  '**/.mypy_cache/**',
  '**/*.sqlite',
  '**/*.sqlite3',
  '**/*.db',
  '**/*.mp4',
  '**/*.mov',
  '**/*.zip',
  '**/*.tar',
  '**/*.gz',
  '**/*.rar',
  '**/*.png',
  '**/*.jpg',
  '**/*.jpeg',
  '**/*.gif',
  '**/*.svg',
  '**/*.webp',
  '**/*.ico',
  '**/*.woff',
  '**/*.woff2',
  '**/*.ttf',
  '**/*.eot',
  '**/__snapshots__/**',
  '**/public/assets/*.js',
  '**/public/assets/*.css',
  '**/.next/**',
  '**/.nuxt/**',
  '**/.output/**',
  '**/*-dist/**',
  '**/*_dist/**',
  '**/engine-dist/**',
];

const JS_EXTENSIONS = new Set(['.js', '.mjs', '.cjs', '.jsx', '.ts', '.mts', '.cts', '.tsx', '.vue', '.svelte']);
const PY_EXTENSIONS = new Set(['.py', '.pyi']);
const SCANNABLE = new Set([...JS_EXTENSIONS, ...PY_EXTENSIONS]);

/**
 * Discover all scannable files (JS/TS + Python) in a project
 */
export async function discoverFiles(projectPath, options = {}) {
  const exclude = options.exclude || DEFAULT_EXCLUDE;
  const include = options.include || ['**/*'];
  const onProgress = options.onProgress || (() => {});

  const files = [];

  onProgress({ phase: 'discover', current: 0, total: 0, message: 'Scanning directory...' });

  for (const pattern of include) {
    const matches = await glob(pattern, {
      cwd: projectPath,
      ignore: exclude,
      nodir: true,
      absolute: false,
    });

    const total = matches.length;
    let processed = 0;

    for (const match of matches) {
      const ext = extname(match).toLowerCase();
      if (!SCANNABLE.has(ext)) {
        processed++;
        continue;
      }

      const fullPath = join(projectPath, match);
      if (!existsSync(fullPath)) {
        processed++;
        continue;
      }

      try {
        const stats = statSync(fullPath);
        // Skip very large files (>2MB) — unlikely to be hand-written code
        if (stats.size > 2_097_152) {
          processed++;
          continue;
        }

        files.push({
          path: fullPath,
          relativePath: match,
          size: stats.size,
          ext,
          language: JS_EXTENSIONS.has(ext) ? 'javascript' : 'python',
        });
      } catch {
        // Skip files we can't stat
      }

      processed++;
      if (processed % 200 === 0 || processed === total) {
        onProgress({ phase: 'discover', current: processed, total, message: match });
        await new Promise(resolve => setImmediate(resolve));
      }
    }
  }

  return files;
}

/**
 * Categorise files by language
 */
export function categoriseFiles(files) {
  const categories = { javascript: [], python: [] };
  for (const file of files) {
    if (categories[file.language]) {
      categories[file.language].push(file);
    }
  }
  return categories;
}

/**
 * Detect project frameworks from package.json / requirements.txt etc.
 */
export function detectFrameworks(projectPath) {
  const frameworks = new Set();

  // Check package.json
  const pkgPath = join(projectPath, 'package.json');
  if (existsSync(pkgPath)) {
    try {
      const pkg = JSON.parse(readFileSync(pkgPath, 'utf-8'));
      const allDeps = {
        ...(pkg.dependencies || {}),
        ...(pkg.devDependencies || {}),
      };
      if (allDeps.express) frameworks.add('express');
      if (allDeps.next) frameworks.add('nextjs');
      if (allDeps.react) frameworks.add('react');
      if (allDeps.fastify) frameworks.add('fastify');
      if (allDeps.koa) frameworks.add('koa');
      if (allDeps.hapi || allDeps['@hapi/hapi']) frameworks.add('hapi');
      if (allDeps.helmet) frameworks.add('helmet');
      if (allDeps.prisma || allDeps['@prisma/client']) frameworks.add('prisma');
      if (allDeps.sequelize) frameworks.add('sequelize');
      if (allDeps.mongoose) frameworks.add('mongoose');
      if (allDeps.knex) frameworks.add('knex');
      if (allDeps.jsonwebtoken) frameworks.add('jwt');
      if (allDeps.passport) frameworks.add('passport');
      if (allDeps['express-rate-limit']) frameworks.add('rate-limit');
      if (allDeps.csurf || allDeps['csrf-csrf']) frameworks.add('csrf');
      if (allDeps.cors) frameworks.add('cors');
    } catch {}
  }

  // Check requirements.txt / pyproject.toml / setup.py
  const reqPath = join(projectPath, 'requirements.txt');
  if (existsSync(reqPath)) {
    try {
      const content = readFileSync(reqPath, 'utf-8').toLowerCase();
      if (content.includes('django')) frameworks.add('django');
      if (content.includes('flask')) frameworks.add('flask');
      if (content.includes('fastapi')) frameworks.add('fastapi');
      if (content.includes('sqlalchemy')) frameworks.add('sqlalchemy');
    } catch {}
  }

  const pyprojectPath = join(projectPath, 'pyproject.toml');
  if (existsSync(pyprojectPath)) {
    try {
      const content = readFileSync(pyprojectPath, 'utf-8').toLowerCase();
      if (content.includes('django')) frameworks.add('django');
      if (content.includes('flask')) frameworks.add('flask');
      if (content.includes('fastapi')) frameworks.add('fastapi');
    } catch {}
  }

  return frameworks;
}
