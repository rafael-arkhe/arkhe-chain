import assert from 'node:assert/strict';
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

const ROOT_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const APPS_DIR = path.join(ROOT_DIR, 'apps');

const IGNORED_DIRS = new Set(['node_modules', '.next', 'dist', 'build', '.git', 'test-results', 'playwright-report']);

const FORBIDDEN_PATTERNS = [
  {
    id: 'networkidle',
    regex: /\bnetworkidle\b/,
    reason: 'evite waitUntil/waitForLoadState("networkidle"); prefira domcontentloaded + waitFor() em locators acessíveis',
  },
  {
    id: 'waitForTimeout',
    regex: /\bwaitForTimeout\b/,
    reason: 'evite sleeps fixos (waitForTimeout); aguarde estado observável via waitFor() ou expect()',
  },
  {
    id: 'test.skip(',
    regex: /\btest\.skip\s*\(/,
    reason: 'test.skip( mascara regressões; remova ou resolva o teste em vez de pular',
  },
  {
    id: 'test.fixme(',
    regex: /\btest\.fixme\s*\(/,
    reason: 'test.fixme( mascara regressões; corrija o cenário em vez de adiar',
  },
  {
    id: 'cross-app-package-json',
    regex: /\.\.\/\.\.\/[^/]+\/package\.json/,
    reason: 'evite resolução cross-workspace via ../../<app>/package.json; declare a dependência no package.json do próprio app',
  },
];

function toPosixRelative(filePath) {
  return path.relative(ROOT_DIR, filePath).split(path.sep).join('/');
}

function isTargetPlaywrightFile(relPosixPath) {
  return (
    /^apps\/[^/]+(?:\/[^/]+)*\/e2e\/[^/]+\.spec\.[^/]+$/.test(relPosixPath) ||
    /^apps\/[^/]+(?:\/[^/]+)*\/tests\/[^/]+\.a11y\.test\.mjs$/.test(relPosixPath)
  );
}

function discoverPlaywrightFiles(dirPath, acc = []) {
  if (!existsSync(dirPath)) return acc;
  for (const entry of readdirSync(dirPath, { withFileTypes: true })) {
    if (entry.isDirectory()) {
      if (IGNORED_DIRS.has(entry.name)) continue;
      discoverPlaywrightFiles(path.join(dirPath, entry.name), acc);
      continue;
    }
    if (!entry.isFile()) continue;
    const fullPath = path.join(dirPath, entry.name);
    const relPosix = toPosixRelative(fullPath);
    if (isTargetPlaywrightFile(relPosix)) {
      acc.push({ fullPath, relPosix });
    }
  }
  return acc;
}

export function scanPlaywrightSource(source, fileLabel) {
  const violations = [];
  const lines = source.split(/\r?\n/);
  for (let idx = 0; idx < lines.length; idx += 1) {
    const line = lines[idx];
    for (const pattern of FORBIDDEN_PATTERNS) {
      if (pattern.regex.test(line)) {
        violations.push({
          file: fileLabel,
          line: idx + 1,
          rule: pattern.id,
          snippet: line.trim(),
          reason: pattern.reason,
        });
      }
    }
  }
  return violations;
}

test('detector de determinismo Playwright falha fechado para todos os padrões proibidos', () => {
  const cleanSource = [
    "await page.goto(`${origin}/`, { waitUntil: 'domcontentloaded' });",
    "await page.getByRole('heading', { level: 1 }).waitFor();",
  ].join('\n');
  assert.deepEqual(scanPlaywrightSource(cleanSource, 'clean.spec.ts'), []);

  const badSource = [
    "await page.goto(`${origin}/`, { waitUntil: 'networkidle' });",
    'await page.waitForTimeout(250);',
    "test.skip('flaky', async () => {});",
    "test.fixme('pendente', async () => {});",
    "createRequire(resolve(__dirname, '../../arkhe-enterprise/package.json'));",
  ].join('\n');
  const found = scanPlaywrightSource(badSource, 'bad.spec.ts');
  assert.deepEqual(
    found.map((item) => item.rule),
    ['networkidle', 'waitForTimeout', 'test.skip(', 'test.fixme(', 'cross-app-package-json'],
  );
  assert.deepEqual(
    found.map((item) => item.line),
    [1, 2, 3, 4, 5],
  );
});

function extractActiveYamlJobBlock(workflowYaml, jobName) {
  const escaped = jobName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const startMatch = workflowYaml.match(new RegExp(`^  ${escaped}:\\s*$`, 'm'));
  if (!startMatch || startMatch.index === undefined) return null;
  const afterStart = workflowYaml.slice(startMatch.index + startMatch[0].length);
  const nextJobMatch = afterStart.match(/\r?\n  [A-Za-z0-9_-]+:\s*(?:\r?\n|$)/);
  const rawBlock =
    nextJobMatch && nextJobMatch.index !== undefined
      ? afterStart.slice(0, nextJobMatch.index)
      : afterStart;
  return rawBlock
    .split(/\r?\n/)
    .filter((line) => !/^\s*#/.test(line))
    .join('\n');
}

test('contrato test:e2e:lint está acoplado em package.json, Makefile check-contracts e .github/workflows/ci.yml', () => {
  const pkgPath = path.join(ROOT_DIR, 'package.json');
  assert.ok(existsSync(pkgPath), 'package.json ausente na raiz');
  const pkg = JSON.parse(readFileSync(pkgPath, 'utf8'));
  assert.equal(
    pkg?.scripts?.['test:e2e:lint'],
    'node --test tests/playwright-determinism.test.mjs',
    'package.json deve declarar scripts["test:e2e:lint"] = "node --test tests/playwright-determinism.test.mjs"',
  );

  const makefilePath = path.join(ROOT_DIR, 'Makefile');
  assert.ok(existsSync(makefilePath), 'Makefile ausente na raiz');
  const makefile = readFileSync(makefilePath, 'utf8');
  const checkContractsBlock = makefile.match(/^check-contracts:[^\r\n]*\r?\n((?:\t[^\r\n]*(?:\r?\n|$))*)/m);
  assert.ok(checkContractsBlock, 'Makefile deve declarar alvo check-contracts');
  assert.match(
    checkContractsBlock[1],
    /\btest:e2e:lint\b/,
    'Makefile alvo check-contracts deve invocar test:e2e:lint',
  );

  const ciWorkflowPath = path.join(ROOT_DIR, '.github', 'workflows', 'ci.yml');
  assert.ok(existsSync(ciWorkflowPath), '.github/workflows/ci.yml ausente');
  const ciWorkflow = readFileSync(ciWorkflowPath, 'utf8');
  const surfacesBody = extractActiveYamlJobBlock(ciWorkflow, 'surfaces-and-wasm');
  assert.ok(surfacesBody, 'Job `surfaces-and-wasm` não encontrado em .github/workflows/ci.yml');
  assert.match(
    surfacesBody,
    /^[ \t]*-[ \t]+run:[ \t]+[^\r\n]*\brecord_gate\.py\s+e2e-determinism\s+--\s+pnpm\s+test:e2e:lint\b/m,
    'Job `surfaces-and-wasm` em .github/workflows/ci.yml deve invocar `record_gate.py e2e-determinism -- pnpm test:e2e:lint`',
  );

  const aggregatorBody = extractActiveYamlJobBlock(ciWorkflow, 'ci-evidence-gate');
  assert.ok(
    aggregatorBody,
    'Job agregador `ci-evidence-gate` não encontrado em .github/workflows/ci.yml',
  );
  assert.match(
    aggregatorBody,
    /^[ \t]*-[ \t]+surfaces-and-wasm\b/m,
    'Job agregador `ci-evidence-gate` em .github/workflows/ci.yml deve listar `surfaces-and-wasm` em `needs`',
  );

  const intraPkgPath = path.join(ROOT_DIR, 'apps', 'arkhe-intra', 'package.json');
  assert.ok(existsSync(intraPkgPath), 'apps/arkhe-intra/package.json ausente');
  const intraPkg = JSON.parse(readFileSync(intraPkgPath, 'utf8'));
  assert.match(
    intraPkg?.scripts?.test ?? '',
    /\btest:e2e:lint\b/,
    'apps/arkhe-intra/package.json deve invocar test:e2e:lint em scripts["test"]',
  );
  assert.match(
    intraPkg?.scripts?.['test:e2e'] ?? '',
    /\btest:e2e:lint\b/,
    'apps/arkhe-intra/package.json deve invocar test:e2e:lint em scripts["test:e2e"]',
  );

  const jsLintWorkflowPath = path.join(ROOT_DIR, '.github', 'workflows', 'js-lint.yml');
  assert.ok(existsSync(jsLintWorkflowPath), '.github/workflows/js-lint.yml ausente');
  const jsLintWorkflow = readFileSync(jsLintWorkflowPath, 'utf8');
  const intraTypecheckBody = extractActiveYamlJobBlock(jsLintWorkflow, 'intra-typecheck');
  assert.ok(intraTypecheckBody, 'Job `intra-typecheck` não encontrado em .github/workflows/js-lint.yml');
  assert.match(
    intraTypecheckBody,
    /^[ \t]*run:[ \t]+[^\r\n]*\bpnpm\s+test:e2e:lint\b/m,
    'Job `intra-typecheck` em .github/workflows/js-lint.yml deve invocar `pnpm test:e2e:lint`',
  );
});

test('suítes Playwright não usam networkidle, waitForTimeout, test.skip, test.fixme ou createRequire cross-app', () => {
  const files = discoverPlaywrightFiles(APPS_DIR).sort((a, b) => a.relPosix.localeCompare(b.relPosix));
  assert.ok(
    files.length > 0,
    'Nenhum arquivo Playwright encontrado em apps/**/e2e/*.spec.* ou apps/**/tests/*.a11y.test.mjs',
  );
  assert.ok(
    files.some((f) => f.relPosix === 'apps/arkhe-enterprise/tests/enterprise-axe.a11y.test.mjs'),
    'Guardrail deve incluir apps/arkhe-enterprise/tests/enterprise-axe.a11y.test.mjs na varredura',
  );

  const allViolations = [];
  for (const file of files) {
    const source = readFileSync(file.fullPath, 'utf8');
    allViolations.push(...scanPlaywrightSource(source, file.relPosix));
  }

  assert.equal(
    allViolations.length,
    0,
    `Padrões não determinísticos encontrados nas suítes Playwright (${allViolations.length} ocorrência(s)):\n` +
      allViolations
        .map((v) => `  - ${v.file}:${v.line} [${v.rule}]: ${v.snippet} (${v.reason})`)
        .join('\n'),
  );
});
