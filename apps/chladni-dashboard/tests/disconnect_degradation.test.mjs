import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import {
  StreamConnectionStateMachine,
  STREAM_STATES,
  DEFAULT_STALE_THRESHOLD_MS,
} from '../public/protocol.js';

const INDEX_HTML = readFileSync(new URL('../public/index.html', import.meta.url), 'utf8');
const PT_BR_JSON = JSON.parse(readFileSync(new URL('../public/i18n/pt-BR.json', import.meta.url), 'utf8'));
const CHART_IDS = [
  'mmr-canvas',
  'chladniCanvas',
  'phiSparkline',
  'dsaSparkline',
  'confSparkline',
  'latencySparkline',
];

function createClassList(initial = []) {
  const set = new Set(initial);
  return {
    add(...names) { names.forEach((n) => set.add(n)); },
    remove(...names) { names.forEach((n) => set.delete(n)); },
    toggle(name, force) {
      if (force === undefined) {
        if (set.has(name)) { set.delete(name); return false; }
        set.add(name); return true;
      }
      if (force) set.add(name);
      else set.delete(name);
      return Boolean(force);
    },
    contains(name) { return set.has(name); },
  };
}

function createFakeElement(tag, attrs = {}, parent = null) {
  const attributes = new Map(Object.entries(attrs));
  const listeners = new Map();
  const children = [];
  const dataset = {};
  for (const [k, v] of attributes.entries()) {
    if (k.startsWith('data-')) {
      const camel = k.slice(5).replace(/-([a-z])/g, (_, c) => c.toUpperCase());
      dataset[camel] = v;
    }
  }
  const el = {
    tagName: tag.toUpperCase(),
    id: attrs.id || '',
    className: attrs.class || '',
    classList: createClassList((attrs.class || '').split(/\s+/).filter(Boolean)),
    style: {},
    dataset,
    disabled: false,
    hidden: Object.prototype.hasOwnProperty.call(attrs, 'hidden'),
    textContent: '',
    innerHTML: '',
    clientWidth: 200,
    clientHeight: 100,
    width: 200,
    height: 100,
    scrollTop: 0,
    scrollHeight: 0,
    parentElement: parent,
    children,
    get firstElementChild() { return children[0] || null; },
    setAttribute(name, value) {
      const str = String(value);
      attributes.set(name, str);
      if (name.startsWith('data-')) {
        const camel = name.slice(5).replace(/-([a-z])/g, (_, c) => c.toUpperCase());
        dataset[camel] = str;
      }
    },
    getAttribute(name) {
      return attributes.has(name) ? attributes.get(name) : null;
    },
    appendChild(child) {
      child.parentElement = el;
      children.push(child);
      return child;
    },
    append(...nodes) {
      for (const n of nodes) {
        if (typeof n === 'object' && n !== null) this.appendChild(n);
      }
    },
    replaceChildren(...nodes) {
      children.length = 0;
      this.append(...nodes);
    },
    remove() {
      if (!el.parentElement) return;
      const idx = el.parentElement.children.indexOf(el);
      if (idx >= 0) el.parentElement.children.splice(idx, 1);
    },
    addEventListener(type, fn) {
      if (!listeners.has(type)) listeners.set(type, []);
      listeners.get(type).push(fn);
    },
    click() {
      if (el.disabled) return;
      for (const fn of listeners.get('click') || []) fn({ target: el, preventDefault() {} });
    },
    querySelector(sel) {
      if (sel === 'title') return children.find((c) => c.tagName === 'TITLE') || null;
      if (sel === 'span:last-child') return children[children.length - 1] || null;
      if (sel === 'pre') return children.find((c) => c.tagName === 'PRE') || null;
      return null;
    },
    querySelectorAll(sel) {
      if (sel === 'path') return children.filter((c) => c.tagName === 'PATH');
      return [];
    },
    closest(sel) {
      if (sel === '.card') {
        let cur = el;
        while (cur) {
          if (cur.classList.contains('card')) return cur;
          cur = cur.parentElement;
        }
      }
      return null;
    },
    getContext() {
      return {
        scale() {},
        clearRect() {},
        beginPath() {},
        arc() {},
        fill() {},
        stroke() {},
        moveTo() {},
        lineTo() {},
        createImageData(w, h) { return { data: new Uint8ClampedArray(w * h * 4) }; },
        putImageData() {},
      };
    },
  };
  if (parent) parent.appendChild(el);
  return el;
}

function parseAttributes(rawAttrs) {
  const attrs = {};
  for (const m of rawAttrs.matchAll(/([a-zA-Z0-9_-]+)(?:=(?:"([^"]*)"|'([^']*)'))?/g)) {
    attrs[m[1]] = m[2] ?? m[3] ?? '';
  }
  return attrs;
}

function createDashboardDomFromIndexHtml() {
  const byId = new Map();
  const controlButtons = [];
  const uiButtons = [];
  const docListeners = new Map();

  // Extract banner and chart elements directly from real index.html
  const bannerMatch = INDEX_HTML.match(/<div\s+id="degradationBanner"([^>]*)>/);
  assert.ok(bannerMatch, 'index.html must define #degradationBanner');
  const bannerAttrs = parseAttributes(`id="degradationBanner" ${bannerMatch[1]}`);
  const banner = createFakeElement('div', bannerAttrs);
  byId.set('degradationBanner', banner);
  byId.set('degradationBannerTitle', createFakeElement('strong', { id: 'degradationBannerTitle' }, banner));
  byId.set('degradationBannerDetail', createFakeElement('span', { id: 'degradationBannerDetail' }, banner));

  for (const id of CHART_IDS) {
    const tagMatch = INDEX_HTML.match(new RegExp(`<(canvas|svg)([^>]*id="${id}"[^>]*)>`));
    assert.ok(tagMatch, `index.html must define #${id}`);
    const card = createFakeElement('div', { class: 'card' });
    const attrs = parseAttributes(tagMatch[2]);
    const el = createFakeElement(tagMatch[1], attrs, card);
    if (tagMatch[1] === 'svg') {
      createFakeElement('title', {}, el);
      createFakeElement('path', { class: 'area' }, el);
      createFakeElement('path', {}, el);
    }
    byId.set(id, el);
  }

  for (const m of INDEX_HTML.matchAll(/<button([^>]*data-control="([^"]+)"[^>]*)>/g)) {
    const attrs = parseAttributes(m[1]);
    controlButtons.push(createFakeElement('button', attrs));
  }
  assert.ok(controlButtons.length > 0, 'index.html must contain [data-control] buttons');

  for (const m of INDEX_HTML.matchAll(/<button([^>]*data-ui="([^"]+)"[^>]*)>/g)) {
    const attrs = parseAttributes(m[1]);
    uiButtons.push(createFakeElement('button', attrs));
  }

  // Ensure failClosedIndicator has a span:last-child
  const failClosed = createFakeElement('div', { id: 'failClosedIndicator', class: 'fail-closed-indicator fail-closed' });
  createFakeElement('span', { class: 'dot' }, failClosed);
  createFakeElement('span', { class: 'indicator-text' }, failClosed);
  byId.set('failClosedIndicator', failClosed);

  const body = createFakeElement('body', { class: 'shortcuts-disabled' });
  const document = {
    body,
    getElementById(id) {
      if (!byId.has(id)) byId.set(id, createFakeElement('div', { id }));
      return byId.get(id);
    },
    querySelectorAll(sel) {
      if (sel === '[data-control]') return controlButtons;
      if (sel === '[data-ui]') return uiButtons;
      return [];
    },
    querySelector() { return null; },
    createElement(tag) { return createFakeElement(tag); },
    createDocumentFragment() {
      const frag = createFakeElement('fragment');
      return frag;
    },
    addEventListener(type, fn) {
      if (!docListeners.has(type)) docListeners.set(type, []);
      docListeners.get(type).push(fn);
    },
  };

  return { document, byId, controlButtons };
}

test('StreamConnectionStateMachine enforces pure transitions and tracks last valid frame metadata', () => {
  const initial = StreamConnectionStateMachine.createInitialState({ now: 1000, staleThresholdMs: 20000 });
  assert.equal(initial.state, STREAM_STATES.DISCONNECTED_DEGRADED);
  assert.equal(StreamConnectionStateMachine.isDegraded(initial), true);
  assert.equal(StreamConnectionStateMachine.canMutate(initial), false);
  assert.equal(initial.lastValidFrame, null);
  assert.ok(Object.isFrozen(initial));

  const connecting = StreamConnectionStateMachine.transition(initial, { type: 'CONNECT_START', now: 1100 });
  assert.equal(initial.state, STREAM_STATES.DISCONNECTED_DEGRADED, 'transition must not mutate input snapshot');
  assert.equal(connecting.state, STREAM_STATES.RECONNECTING);
  assert.equal(StreamConnectionStateMachine.canMutate(connecting), false);

  const opened = StreamConnectionStateMachine.transition(connecting, { type: 'SOCKET_OPEN', now: 1200, verified: false });
  assert.equal(opened.state, STREAM_STATES.RECONNECTING);
  assert.equal(opened.awaitingVerification, true);
  assert.equal(StreamConnectionStateMachine.canMutate(opened), false);

  const connected = StreamConnectionStateMachine.transition(opened, {
    type: 'FRAME_RECEIVED',
    now: 1300,
    frameType: 'signal',
    topic: '/signal/phi',
    metric: 'phiInterop',
    timestamp: '2026-12-19T12:00:00.000Z',
  });
  assert.equal(connected.state, STREAM_STATES.CONNECTED);
  assert.equal(StreamConnectionStateMachine.isDegraded(connected), false);
  assert.equal(StreamConnectionStateMachine.canMutate(connected), true);
  assert.deepEqual(connected.lastValidFrame, {
    receivedAt: 1300,
    frameType: 'signal',
    topic: '/signal/phi',
    metric: 'phiInterop',
    timestamp: '2026-12-19T12:00:00.000Z',
  });

  const stale = StreamConnectionStateMachine.transition(connected, {
    type: 'CHECK_FRESHNESS',
    now: 1300 + DEFAULT_STALE_THRESHOLD_MS + 1,
  });
  assert.equal(stale.state, STREAM_STATES.STALE);
  assert.equal(StreamConnectionStateMachine.isDegraded(stale), true);
  assert.equal(StreamConnectionStateMachine.canMutate(stale), false);
  assert.equal(stale.lastValidFrame.receivedAt, 1300);

  const closed = StreamConnectionStateMachine.transition(stale, { type: 'SOCKET_CLOSE', now: 25000, code: 1006 });
  assert.equal(closed.state, STREAM_STATES.DISCONNECTED_DEGRADED);
  assert.equal(closed.closeCode, 1006);
  assert.equal(closed.lastValidFrame.receivedAt, 1300);

  const retrying = StreamConnectionStateMachine.transition(closed, { type: 'SCHEDULE_RECONNECT', now: 25050, random: 1 });
  assert.equal(retrying.state, STREAM_STATES.RECONNECTING);
  assert.equal(retrying.reconnectAttempts, 1);
  assert.equal(retrying.nextRetryDelayMs, 1000);
});

test('renders_honest_degraded_state_and_stale_charts_on_disconnect', async (t) => {
  const { document, byId, controlButtons } = createDashboardDomFromIndexHtml();
  const windowListeners = new Map();
  const sockets = [];
  let nowMs = Date.parse('2026-12-19T15:00:00.000Z');
  let perfNowMs = 1000;
  let nextRafCallback = null;

  class MockWebSocket {
    static CONNECTING = 0;
    static OPEN = 1;
    static CLOSING = 2;
    static CLOSED = 3;

    constructor(url) {
      this.url = url;
      this.readyState = MockWebSocket.CONNECTING;
      this.sent = [];
      sockets.push(this);
    }

    send(payload) {
      this.sent.push(payload);
    }

    close(code = 1000) {
      this.readyState = MockWebSocket.CLOSED;
      if (this.onclose) this.onclose({ code });
    }

    simulateOpen() {
      this.readyState = MockWebSocket.OPEN;
      if (this.onopen) this.onopen({});
    }

    simulateMessage(obj) {
      if (this.onmessage) this.onmessage({ data: JSON.stringify(obj) });
    }

    simulateClose(code = 1006) {
      this.readyState = MockWebSocket.CLOSED;
      if (this.onclose) this.onclose({ code });
    }
  }

  const origGlobals = {
    document: globalThis.document,
    window: globalThis.window,
    location: globalThis.location,
    localStorage: globalThis.localStorage,
    WebSocket: globalThis.WebSocket,
    fetch: globalThis.fetch,
    requestAnimationFrame: globalThis.requestAnimationFrame,
    cancelAnimationFrame: globalThis.cancelAnimationFrame,
    DateNow: Date.now,
    perfNow: performance.now,
  };

  t.after(() => {
    for (const fn of windowListeners.get('pagehide') || []) fn();
    globalThis.document = origGlobals.document;
    globalThis.window = origGlobals.window;
    globalThis.location = origGlobals.location;
    globalThis.localStorage = origGlobals.localStorage;
    globalThis.WebSocket = origGlobals.WebSocket;
    globalThis.fetch = origGlobals.fetch;
    globalThis.requestAnimationFrame = origGlobals.requestAnimationFrame;
    globalThis.cancelAnimationFrame = origGlobals.cancelAnimationFrame;
    Date.now = origGlobals.DateNow;
    performance.now = origGlobals.perfNow;
  });

  Date.now = () => nowMs;
  performance.now = () => perfNowMs;
  globalThis.document = document;
  globalThis.window = {
    devicePixelRatio: 1,
    addEventListener(type, fn) {
      if (!windowListeners.has(type)) windowListeners.set(type, []);
      windowListeners.get(type).push(fn);
    },
  };
  globalThis.location = { hostname: '127.0.0.1', protocol: 'http:' };
  globalThis.localStorage = { getItem: () => null, setItem: () => {} };
  globalThis.WebSocket = MockWebSocket;
  globalThis.requestAnimationFrame = (cb) => { nextRafCallback = cb; return 1; };
  globalThis.cancelAnimationFrame = () => { nextRafCallback = null; };
  globalThis.fetch = async (url) => {
    if (String(url).includes('pt-BR.json')) {
      return { ok: true, json: async () => PT_BR_JSON };
    }
    return {
      ok: true,
      json: async () => ({
        deployment: 'preview',
        legacy: { status: 'reachable' },
        kernel: { status: 'healthy' },
      }),
    };
  };

  // Load real dashboard.js against the DOM fixture
  await import(`../public/dashboard.js?test=${Date.now()}_${Math.random()}`);
  await new Promise((resolve) => setTimeout(resolve, 20));

  const banner = byId.get('degradationBanner');
  const bannerTitle = byId.get('degradationBannerTitle');
  const bannerDetail = byId.get('degradationBannerDetail');

  // 1. Initial state before verified reconnection: degraded, stale charts, disabled controls
  assert.equal(banner.getAttribute('role'), 'status');
  assert.equal(banner.getAttribute('aria-live'), 'polite');
  assert.equal(banner.hidden, false);
  assert.equal(banner.getAttribute('data-degraded'), 'true');
  assert.match(bannerTitle.textContent, /DADOS CONGELADOS \/ DEGRADADO/);
  assert.ok(controlButtons.every((b) => b.disabled === true), 'controls must start disabled');
  for (const id of CHART_IDS) {
    const el = byId.get(id);
    assert.equal(el.getAttribute('data-stale'), 'true', `#${id} must start with data-stale="true"`);
    assert.match(el.getAttribute('aria-label') || '', /DADOS CONGELADOS \/ DEGRADADO/, `#${id} aria-label must announce degraded state`);
  }

  // 2. Socket opens, but NO valid frame received yet -> still unverified, controls stay disabled
  assert.equal(sockets.length, 1);
  const ws1 = sockets[0];
  ws1.simulateOpen();
  assert.equal(banner.hidden, false, 'banner must remain visible until first valid frame verifies stream');
  assert.ok(controlButtons.every((b) => b.disabled === true), 'controls must remain disabled until verified frame');

  // 3. Valid status + signal frames arrive -> verified connected state
  nowMs += 500;
  ws1.simulateMessage({ type: 'status', topics: [], chainValid: true });
  ws1.simulateMessage({
    type: 'signal',
    data: { source: 'sim', topic: '/signal/phi', metric: 'phiInterop', value: 0.88, timestamp: new Date(nowMs).toISOString() },
  });
  assert.equal(banner.hidden, true, 'banner must hide once connected and verified');
  assert.equal(banner.getAttribute('data-connection-state'), STREAM_STATES.CONNECTED);
  assert.equal(banner.getAttribute('data-degraded'), 'false');
  assert.ok(controlButtons.every((b) => b.disabled === false), 'controls must enable once verified connected');
  for (const id of CHART_IDS) {
    const el = byId.get(id);
    assert.equal(el.getAttribute('data-stale'), 'false', `#${id} must clear data-stale on verified frame`);
    assert.doesNotMatch(el.getAttribute('aria-label') || '', /DADOS CONGELADOS \/ DEGRADADO/);
  }

  // 4. Control works while connected
  const sentBeforeControl = ws1.sent.length;
  controlButtons[0].click();
  assert.equal(ws1.sent.length, sentBeforeControl + 1, 'control command should send while connected');

  // 5. Unexpected disconnect -> honest degradation banner, stale charts, disabled controls
  nowMs += 1000;
  ws1.simulateClose(1006);
  assert.equal(banner.hidden, false, 'degradation banner must be visible on disconnect');
  assert.equal(banner.getAttribute('data-degraded'), 'true');
  assert.match(bannerTitle.textContent, /DADOS CONGELADOS \/ DEGRADADO/);
  assert.match(bannerDetail.textContent, /Último quadro válido|Controles mutáveis desabilitados/);
  assert.ok(controlButtons.every((b) => b.disabled === true), 'controls must be disabled on disconnect');
  for (const id of CHART_IDS) {
    const el = byId.get(id);
    assert.equal(el.getAttribute('data-stale'), 'true', `#${id} must be marked data-stale="true" on disconnect`);
    assert.match(el.getAttribute('aria-label') || '', /DADOS CONGELADOS \/ DEGRADADO/, `#${id} must expose ARIA DADOS CONGELADOS / DEGRADADO`);
    assert.equal(el.parentElement.getAttribute('data-stale'), 'true', `#${id} card must reflect data-stale="true"`);
  }

  // Clicking a control while disconnected must not send anything
  const sentAfterDisconnect = ws1.sent.length;
  controlButtons[0].click();
  assert.equal(ws1.sent.length, sentAfterDisconnect);

  // 6. Freshness expiration -> stale state with honest degradation banner & stale charts
  ws1.simulateOpen();
  nowMs += 200;
  ws1.simulateMessage({ type: 'status', topics: [], chainValid: true });
  assert.equal(banner.hidden, true);
  assert.ok(controlButtons.every((b) => b.disabled === false));

  nowMs += DEFAULT_STALE_THRESHOLD_MS + 5000;
  perfNowMs += 1500;
  assert.equal(typeof nextRafCallback, 'function');
  nextRafCallback();

  assert.equal(banner.hidden, false, 'banner must appear when freshness deadline expires');
  assert.equal(banner.getAttribute('data-connection-state'), STREAM_STATES.STALE);
  assert.match(bannerDetail.textContent, /prazo de frescor expirado/i);
  assert.ok(controlButtons.every((b) => b.disabled === true), 'controls must be disabled when stream is stale');
  for (const id of CHART_IDS) {
    assert.equal(byId.get(id).getAttribute('data-stale'), 'true', `#${id} must be marked data-stale="true" when stale`);
  }
});
