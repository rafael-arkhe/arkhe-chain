#!/usr/bin/env node
/**
 * G4 — Root layout dynamic-rendering AST checker (XSS-I76, XSS-I77).
 * Uses TypeScript's compiler API (`typescript`, zero new deps) to verify
 * that `app/layout.tsx` either exports `dynamic = 'force-dynamic'` or calls
 * `await headers()` inside its default export.
 */
import fs from 'node:fs';
import path from 'node:path';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const APP_ROOT = path.resolve(__dirname, '..');

function collectSearchRoots() {
  const roots = [];
  const seen = new Set();
  for (const start of [APP_ROOT, process.cwd()]) {
    let current = path.resolve(start);
    while (!seen.has(current)) {
      seen.add(current);
      roots.push(current);
      const parent = path.dirname(current);
      if (parent === current) break;
      current = parent;
    }
  }
  return roots;
}

function loadTypeScript() {
  const require = createRequire(import.meta.url);
  for (const base of collectSearchRoots()) {
    try {
      return require(require.resolve('typescript', { paths: [base] }));
    } catch {
      // try next path
    }
  }
  throw new Error('REJECTED_BUILD: typescript package not found');
}

export function checkRootLayoutSource(source, fileName = 'layout.tsx') {
  const ts = loadTypeScript();
  const sf = ts.createSourceFile(fileName, source, ts.ScriptTarget.Latest, true, ts.ScriptKind.TSX);

  let hasForceDynamic = false;
  let hasAwaitHeaders = false;

  function isDefaultExport(node) {
    return Array.isArray(node.modifiers)
      && node.modifiers.some(m => m.kind === ts.SyntaxKind.ExportKeyword)
      && node.modifiers.some(m => m.kind === ts.SyntaxKind.DefaultKeyword);
  }

  function hasExportKeyword(node) {
    return Array.isArray(node.modifiers)
      && node.modifiers.some(m => m.kind === ts.SyntaxKind.ExportKeyword);
  }

  function visitAwait(node) {
    if (ts.isAwaitExpression(node) && ts.isCallExpression(node.expression)) {
      const callee = node.expression.expression;
      if (ts.isIdentifier(callee) && callee.text === 'headers') {
        hasAwaitHeaders = true;
      }
    }
    ts.forEachChild(node, visitAwait);
  }

  function visit(node) {
    // 1. export const dynamic = 'force-dynamic'
    if (ts.isVariableStatement(node) && hasExportKeyword(node)) {
      for (const decl of node.declarationList.declarations) {
        if (
          ts.isIdentifier(decl.name)
          && decl.name.text === 'dynamic'
          && decl.initializer
          && ts.isStringLiteral(decl.initializer)
          && decl.initializer.text === 'force-dynamic'
        ) {
          hasForceDynamic = true;
        }
      }
    }

    // 2. export default async function RootLayout() { await headers(); }
    if (ts.isFunctionDeclaration(node) && isDefaultExport(node) && node.body) {
      visitAwait(node.body);
    }

    ts.forEachChild(node, visit);
  }

  visit(sf);

  if (hasForceDynamic || hasAwaitHeaders) {
    return { ok: true, hasForceDynamic, hasAwaitHeaders };
  }
  return {
    ok: false,
    code: 'REJECTED_STATIC_LAYOUT_NONCE_SKIP',
    hasForceDynamic,
    hasAwaitHeaders,
    message: 'Root layout must call await headers() or export dynamic = "force-dynamic".',
  };
}

if (process.argv[1]?.endsWith('check-root-layout-dynamic.mjs')) {
  const target = process.argv[2]
    ? path.resolve(process.argv[2])
    : path.join(APP_ROOT, 'app', 'layout.tsx');
  if (!fs.existsSync(target)) {
    console.error(`REJECTED_BUILD: layout file not found: ${target}`);
    process.exit(1);
  }
  const result = checkRootLayoutSource(fs.readFileSync(target, 'utf8'), path.basename(target));
  console.log(JSON.stringify(result, null, 2));
  if (!result.ok) process.exit(1);
}
