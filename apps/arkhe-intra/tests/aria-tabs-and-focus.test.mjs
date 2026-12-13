import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('..', import.meta.url));

test('credenciais/page.tsx adota ArkheTabList e ArkheTabPanel sem declaração duplicada de activeTab', () => {
  const source = readFileSync(join(root, 'app/credenciais/page.tsx'), 'utf8');
  const activeTabDecls = source.match(/\bconst\s+\[\s*activeTab\s*,/g) ?? [];
  assert.equal(activeTabDecls.length, 1, 'Deve existir exatamente uma declaração de estado activeTab');

  assert.match(source, /import\s*\{[^}]*ArkheTabList[^}]*ArkheTabPanel[^}]*\}\s*from\s*'@arkhe\/design-system'/);
  assert.match(source, /<ArkheTabList\b/);
  assert.match(source, /className="credential-tabs-bar"/);
  assert.match(source, /tabClassName="credential-tab"/);
  assert.match(source, /activeTabClassName="active"/);
  assert.match(source, /<ArkheTabPanel\s+id="api-keys">/);
  assert.match(source, /<ArkheTabPanel\s+id="human">/);
});

test('BenchModal usa useFocusRestoration de @arkhe/design-system para restaurar foco ao fechar', () => {
  const source = readFileSync(join(root, 'components/bench-modal.tsx'), 'utf8');
  assert.match(source, /import\s*\{[^}]*useFocusRestoration[^}]*\}\s*from\s*'@arkhe\/design-system'/);
  assert.match(source, /useFocusRestoration\(true\)/);
  assert.ok(source.includes('element?.showModal()'), 'BenchModal deve manter abertura via showModal()');
  assert.ok(source.includes('element?.close()'), 'BenchModal deve fechar o <dialog> no cleanup');
  assert.ok(source.includes('onCancel='), 'BenchModal deve tratar Escape via onCancel');
  assert.ok(source.includes('event.target === event.currentTarget'), 'BenchModal deve tratar clique no backdrop');
});

test('Shell gerencia focus trap e restauração de foco no drawer móvel apenas em viewports <= 1000px', () => {
  const source = readFileSync(join(root, 'components/shell.tsx'), 'utf8');
  assert.match(source, /useFocusRestoration/);
  assert.match(source, /useFocusTrap/);
  assert.match(source, /window\.matchMedia\('\(max-width: 1000px\)'\)/);
  assert.match(source, /const isMobileDrawerOpen = menuOpen && isMobileViewport;/);
  assert.match(source, /ref=\{mobileMenuButtonRef\}/);
  assert.match(source, /ref=\{sidebarRef\}/);
  assert.match(source, /useFocusTrap\(sidebarRef,\s*isMobileDrawerOpen/);
  assert.match(source, /useFocusRestoration\(isMobileDrawerOpen/);
  assert.match(source, /fallbackRef:\s*mobileMenuButtonRef/);
  assert.match(source, /onEscape:\s*\(\)\s*=>\s*closeMobileDrawer\(true\)/);
  assert.match(source, /onClick=\{\(\)\s*=>\s*closeMobileDrawer\(true\)\}/);
});
