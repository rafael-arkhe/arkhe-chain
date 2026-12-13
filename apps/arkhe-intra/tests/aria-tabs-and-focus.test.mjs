import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('..', import.meta.url));

test('Credentials page declares single activeTab state and implements roving tabIndex with Arrow/Home/End navigation', () => {
  const source = readFileSync(join(root, 'app/credenciais/page.tsx'), 'utf8');
  const activeTabDeclarations = source.match(/const \[activeTab, setActiveTab\]/g) ?? [];
  assert.equal(activeTabDeclarations.length, 1, 'credenciais/page.tsx must not duplicate activeTab state');

  assert.ok(source.includes('role="tablist"'), 'Credentials must render a tablist');
  assert.ok(source.includes("tabIndex={activeTab === 'human' ? 0 : -1}"), 'Human tab must use roving tabIndex');
  assert.ok(source.includes("tabIndex={activeTab === 'api-keys' ? 0 : -1}"), 'API keys tab must use roving tabIndex');
  assert.ok(source.includes("event.key === 'ArrowRight'"), 'Credentials tabs must handle ArrowRight');
  assert.ok(source.includes("event.key === 'ArrowLeft'"), 'Credentials tabs must handle ArrowLeft');
  assert.ok(source.includes("event.key === 'Home'"), 'Credentials tabs must handle Home');
  assert.ok(source.includes("event.key === 'End'"), 'Credentials tabs must handle End');
  assert.ok(source.includes('tabRefs.current[nextIndex]?.focus()'), 'Credentials tabs must move focus on keyboard navigation');
  assert.ok(source.includes('role="tabpanel" id="panel-human" aria-labelledby="tab-human"'), 'Human tabpanel must link to tab-human');
  assert.ok(source.includes('role="tabpanel" id="panel-api-keys" aria-labelledby="tab-api-keys"'), 'API keys tabpanel must link to tab-api-keys');
});

test('BenchModal captures trigger focus before showModal() and restores it during cleanup if connected', () => {
  const source = readFileSync(join(root, 'components/bench-modal.tsx'), 'utf8');
  const captureIdx = source.indexOf('previousFocus.current = document.activeElement instanceof HTMLElement ? document.activeElement : null;');
  const showModalIdx = source.indexOf('element.showModal()');
  assert.ok(captureIdx !== -1, 'BenchModal must capture document.activeElement in a ref');
  assert.ok(showModalIdx !== -1 && captureIdx < showModalIdx, 'BenchModal must capture focus before calling showModal()');
  assert.ok(source.includes('trigger.isConnected'), 'BenchModal must verify trigger.isConnected before restoring focus');
  assert.ok(source.includes('trigger.focus()'), 'BenchModal must restore focus to the trigger element during cleanup');
});

test('Shell manages mobile drawer focus (<=1000px), traps Tab/Shift+Tab, and restores toggle focus on Escape or backdrop click', () => {
  const source = readFileSync(join(root, 'components/shell.tsx'), 'utf8');
  assert.ok(source.includes("const MOBILE_DRAWER_MEDIA_QUERY = '(max-width: 1000px)';"), 'Shell must scope mobile focus trap to <=1000px');
  assert.ok(source.includes('ref={menuToggleRef}'), 'Shell must attach ref to mobile menu toggle button');
  assert.ok(source.includes('ref={sidebarRef} id="primary-sidebar"'), 'Shell must attach ref to #primary-sidebar');
  assert.ok(source.includes('(initialFocusables[0] ?? sidebar).focus()'), 'Shell must move focus into #primary-sidebar on mobile open');
  assert.ok(source.includes("event.key !== 'Tab' || !isMobileDrawerViewport()"), 'Shell must trap Tab only on mobile viewports');
  assert.ok(source.includes('if (event.shiftKey)'), 'Shell must handle Shift+Tab wrap-around');
  assert.ok(source.includes('menuToggleRef.current.focus()'), 'Shell must restore focus to the mobile menu toggle button');
  assert.ok(source.includes('closeMobileDrawer(true)'), 'Shell must restore focus on Escape and backdrop dismissal');
});
