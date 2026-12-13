import assert from 'node:assert/strict';
import test from 'node:test';
import { readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  ArkheTabList,
  ArkheTabPanel,
  FOCUSABLE_SELECTOR,
  getArkheTabId,
  getArkheTabPanelId,
  getFocusableElements,
  resolveFocusTrapTarget,
  resolveTabFocusIndex,
  resolveTabKeyTransition,
  restoreFocusIfConnected,
  useFocusRestoration,
  useFocusTrap,
} from '../dist/index.js';

const PKG_DIR = resolve(dirname(fileURLToPath(import.meta.url)), '..');

test('resolveTabFocusIndex navega ArrowRight, ArrowLeft, Home e End com wrap-around', () => {
  assert.equal(resolveTabFocusIndex(0, 'ArrowRight', 2), 1);
  assert.equal(resolveTabFocusIndex(1, 'ArrowRight', 2), 0);

  assert.equal(resolveTabFocusIndex(0, 'ArrowLeft', 2), 1);
  assert.equal(resolveTabFocusIndex(1, 'ArrowLeft', 2), 0);

  assert.equal(resolveTabFocusIndex(2, 'Home', 4), 0);
  assert.equal(resolveTabFocusIndex(0, 'End', 4), 3);

  assert.equal(resolveTabFocusIndex(0, 'ArrowDown', 3), -1);
  assert.equal(resolveTabFocusIndex(0, 'Enter', 3), -1);
  assert.equal(resolveTabFocusIndex(0, 'ArrowRight', 0), -1);
});

test('resolveTabKeyTransition retorna transição com preventDefault para teclas suportadas', () => {
  assert.deepEqual(resolveTabKeyTransition(0, 'ArrowRight', 3), {
    activeIndex: 1,
    preventDefault: true,
  });
  assert.deepEqual(resolveTabKeyTransition(0, 'ArrowLeft', 3), {
    activeIndex: 2,
    preventDefault: true,
  });
  assert.deepEqual(resolveTabKeyTransition(2, 'Home', 3), {
    activeIndex: 0,
    preventDefault: true,
  });
  assert.deepEqual(resolveTabKeyTransition(0, 'End', 3), {
    activeIndex: 2,
    preventDefault: true,
  });
  assert.equal(resolveTabKeyTransition(0, 'Tab', 3), null);
  assert.equal(resolveTabKeyTransition(0, 'Escape', 3), null);
});

test('getArkheTabId e getArkheTabPanelId geram IDs sincronizados com e sem prefixo', () => {
  assert.equal(getArkheTabId('human'), 'tab-human');
  assert.equal(getArkheTabPanelId('human'), 'panel-human');
  assert.equal(getArkheTabId('api-keys', 'cred'), 'cred-tab-api-keys');
  assert.equal(getArkheTabPanelId('api-keys', 'cred'), 'cred-panel-api-keys');
});

test('resolveFocusTrapTarget cicla Tab e Shift+Tab nas extremidades e recupera foco externo', () => {
  // Último elemento + Tab -> volta ao primeiro
  assert.equal(resolveFocusTrapTarget(2, false, 3), 0);
  // Primeiro elemento + Shift+Tab -> vai ao último
  assert.equal(resolveFocusTrapTarget(0, true, 3), 2);
  // Elementos intermediários deixam o navegador seguir ordem natural
  assert.equal(resolveFocusTrapTarget(1, false, 3), null);
  assert.equal(resolveFocusTrapTarget(1, true, 3), null);
  assert.equal(resolveFocusTrapTarget(0, false, 3), null);
  assert.equal(resolveFocusTrapTarget(2, true, 3), null);
  // Foco fora do contêiner é puxado para o início (Tab) ou fim (Shift+Tab)
  assert.equal(resolveFocusTrapTarget(-1, false, 3), 0);
  assert.equal(resolveFocusTrapTarget(-1, true, 3), 2);
  // Contêiner sem focáveis
  assert.equal(resolveFocusTrapTarget(0, false, 0), null);
});

test('restoreFocusIfConnected é seguro em SSR e só foca elementos conectados ao DOM', () => {
  // Em Node sem `document`, deve retornar false sem lançar exceção
  let focused = false;
  const fakeElement = {
    isConnected: true,
    focus() {
      focused = true;
    },
  };
  assert.equal(restoreFocusIfConnected(fakeElement), false);
  assert.equal(focused, false);

  // Com `document` simulado no escopo global
  const originalDocument = globalThis.document;
  globalThis.document = {};
  try {
    assert.equal(restoreFocusIfConnected(null), false);
    assert.equal(restoreFocusIfConnected({ isConnected: false, focus() { focused = true; } }), false);
    assert.equal(focused, false);

    assert.equal(restoreFocusIfConnected(fakeElement), true);
    assert.equal(focused, true);
  } finally {
    if (originalDocument === undefined) {
      delete globalThis.document;
    } else {
      globalThis.document = originalDocument;
    }
  }
});

test('getFocusableElements filtra elementos desabilitados, aria-hidden e tabindex negativo', () => {
  const validButton = {
    hasAttribute: () => false,
    getAttribute: () => null,
    tabIndex: 0,
  };
  const disabledButton = {
    hasAttribute: attr => attr === 'disabled',
    getAttribute: () => null,
    tabIndex: 0,
  };
  const hiddenLink = {
    hasAttribute: () => false,
    getAttribute: attr => (attr === 'aria-hidden' ? 'true' : null),
    tabIndex: 0,
  };
  const negativeTabIndex = {
    hasAttribute: () => false,
    getAttribute: () => null,
    tabIndex: -1,
  };

  const fakeContainer = {
    querySelectorAll(selector) {
      assert.equal(selector, FOCUSABLE_SELECTOR);
      return [validButton, disabledButton, hiddenLink, negativeTabIndex];
    },
  };

  assert.deepEqual(getFocusableElements(fakeContainer), [validButton]);
  assert.deepEqual(getFocusableElements(null), []);
});

test('design system exporta ArkheTabList, ArkheTabPanel, useFocusRestoration e useFocusTrap com contratos ARIA', () => {
  assert.equal(typeof ArkheTabList, 'function');
  assert.equal(typeof ArkheTabPanel, 'function');
  assert.equal(typeof useFocusRestoration, 'function');
  assert.equal(typeof useFocusTrap, 'function');

  const tabsSource = readFileSync(join(PKG_DIR, 'src', 'tabs.tsx'), 'utf8');
  assert.match(tabsSource, /role="tablist"/);
  assert.match(tabsSource, /role="tab"/);
  assert.match(tabsSource, /role="tabpanel"/);
  assert.match(tabsSource, /tabIndex=\{isSelected \? 0 : -1\}/);
  assert.match(tabsSource, /aria-selected=\{isSelected\}/);
  assert.match(tabsSource, /aria-controls=/);
  assert.match(tabsSource, /aria-labelledby=/);

  const focusSource = readFileSync(join(PKG_DIR, 'src', 'focus.ts'), 'utf8');
  assert.match(focusSource, /typeof document === 'undefined'/);
  assert.match(focusSource, /document\.activeElement/);
  assert.match(focusSource, /element\.isConnected/);
  assert.match(focusSource, /event\.key === 'Escape'/);
  assert.match(focusSource, /event\.key !== 'Tab'/);
});
