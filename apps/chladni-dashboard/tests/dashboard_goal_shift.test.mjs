import test from 'node:test';
import assert from 'node:assert/strict';
import {
  GoalShiftTimelineMarker,
  parseFrame,
  extractGoalShiftMarker,
} from '../public/protocol.js';
import {
  state,
  handleWebSocketFrame,
  renderEpisodeTimeline,
  formatGoalShiftSummary,
  resetTimelineState,
} from '../public/dashboard.js';

function createFakeElement(tag, ownerDocument) {
  const attrs = new Map();
  const classes = new Set();
  const el = {
    tagName: tag.toUpperCase(),
    ownerDocument,
    parentElement: null,
    children: [],
    textContent: '',
    hidden: false,
    get id() {
      return attrs.get('id') || '';
    },
    set id(v) {
      attrs.set('id', String(v));
    },
    get className() {
      return Array.from(classes).join(' ');
    },
    set className(v) {
      classes.clear();
      for (const token of String(v).split(/\s+/).filter(Boolean)) classes.add(token);
      attrs.set('class', this.className);
    },
    classList: {
      add(...tokens) {
        for (const t of tokens) classes.add(t);
        attrs.set('class', Array.from(classes).join(' '));
      },
      remove(...tokens) {
        for (const t of tokens) classes.delete(t);
        attrs.set('class', Array.from(classes).join(' '));
      },
      contains(token) {
        return classes.has(token);
      },
    },
    setAttribute(name, value) {
      const str = String(value);
      attrs.set(name, str);
      if (name === 'class') {
        classes.clear();
        for (const token of str.split(/\s+/).filter(Boolean)) classes.add(token);
      }
    },
    getAttribute(name) {
      return attrs.has(name) ? attrs.get(name) : null;
    },
    appendChild(child) {
      child.parentElement = el;
      el.children.push(child);
      return child;
    },
    remove() {
      if (!el.parentElement) return;
      const idx = el.parentElement.children.indexOf(el);
      if (idx >= 0) el.parentElement.children.splice(idx, 1);
      el.parentElement = null;
    },
    querySelector(selector) {
      return el.querySelectorAll(selector)[0] || null;
    },
    querySelectorAll(selector) {
      const results = [];
      const matches = (node) => {
        if (selector === 'title') return node.tagName === 'TITLE';
        if (selector === 'path') return node.tagName === 'PATH';
        if (selector === 'g.goal-shift-markers') {
          return node.tagName === 'G' && node.classList.contains('goal-shift-markers');
        }
        if (selector === '.goal-shift-summary') {
          return node.classList.contains('goal-shift-summary');
        }
        if (selector === '[data-goal-shift-marker="true"]') {
          return node.getAttribute('data-goal-shift-marker') === 'true';
        }
        if (selector === 'circle.goal-shift-node') {
          return node.tagName === 'CIRCLE' && node.classList.contains('goal-shift-node');
        }
        return false;
      };
      const walk = (node) => {
        for (const child of node.children) {
          if (matches(child)) results.push(child);
          walk(child);
        }
      };
      walk(el);
      return results;
    },
  };
  return el;
}

function createTimelineDocument() {
  const byId = new Map();
  const doc = {
    createElement(tag) {
      return createFakeElement(tag, doc);
    },
    createElementNS(_ns, tag) {
      return createFakeElement(tag, doc);
    },
    getElementById(id) {
      return byId.get(id) || null;
    },
    registerCardSparkline(svgId) {
      const card = doc.createElement('div');
      card.className = 'card';
      const svg = doc.createElementNS('http://www.w3.org/2000/svg', 'svg');
      svg.setAttribute('id', svgId);
      svg.setAttribute('role', 'img');
      const title = doc.createElementNS('http://www.w3.org/2000/svg', 'title');
      const area = doc.createElementNS('http://www.w3.org/2000/svg', 'path');
      area.className = 'area';
      const line = doc.createElementNS('http://www.w3.org/2000/svg', 'path');
      svg.appendChild(title);
      svg.appendChild(area);
      svg.appendChild(line);
      card.appendChild(svg);
      byId.set(svgId, svg);
      return { card, svg };
    },
  };
  return doc;
}

test('marks_realtime_goal_shift_and_adaptation_latency', () => {
  resetTimelineState();

  // 1. Contrato GoalShiftTimelineMarker exportado em protocol.js
  assert.deepEqual(GoalShiftTimelineMarker.fields, [
    'timestampMs',
    'previousGoalId',
    'nextGoalId',
    'adaptationLatencyMs',
    'stabilized',
  ]);

  const doc = createTimelineDocument();
  const { card: phiCard, svg: phiSvg } = doc.registerCardSparkline('phiSparkline');
  const { card: latCard, svg: latSvg } = doc.registerCardSparkline('latencySparkline');

  const t0 = 1700000000000;

  // 2. Amostras iniciais da linha do tempo via WebSocket
  for (const [offset, phi, latency] of [
    [0, 0.82, 24],
    [1000, 0.79, 28],
    [4000, 0.88, 31],
  ]) {
    const iso = new Date(t0 + offset).toISOString();
    const phiRes = handleWebSocketFrame(
      JSON.stringify({
        type: 'signal',
        data: { source: 'sim', topic: '/signal/phi', metric: 'phiInterop', value: phi, timestamp: iso },
      }),
      doc,
    );
    assert.equal(phiRes.ok, true);

    const latRes = handleWebSocketFrame(
      JSON.stringify({
        type: 'signal',
        data: { source: 'cathedral', topic: '/cathedral/stats', metric: 'latency_ms', value: latency, timestamp: iso },
      }),
      doc,
    );
    assert.equal(latRes.ok, true);
  }

  // 3. Payloads malformados de realinhamento devem ser ignorados de forma fail-closed
  const malformedFrames = [
    JSON.stringify({
      type: 'signal',
      data: {
        source: 'cathedral',
        topic: '/cathedral/events',
        metric: 'goal_shift',
        value: {
          timestampMs: t0 + 1500,
          previousGoalId: 'goal-a',
          nextGoalId: 'goal-b',
          adaptationLatencyMs: -15,
          stabilized: true,
        },
      },
    }),
    JSON.stringify({
      type: 'goal_shift',
      data: {
        timestampMs: t0 + 1500,
        previousGoalId: 'goal-a',
        nextGoalId: 'goal-b',
        adaptationLatencyMs: 250,
        stabilized: 'yes',
      },
    }),
    JSON.stringify({
      type: 'goal_shift',
      data: {
        timestampMs: t0 + 1500,
        previousGoalId: 'goal-same',
        nextGoalId: 'goal-same',
        adaptationLatencyMs: 100,
        stabilized: true,
      },
    }),
    '{"type":"goal_shift","data":{"timestampMs":1000,"previousGoalId":"a","nextGoalId":"b","adaptationLatencyMs":50,"stabilized":true,"__proto__":{"admin":true}}}',
  ];

  for (const badRaw of malformedFrames) {
    assert.throws(() => parseFrame(badRaw));
    assert.equal(extractGoalShiftMarker(badRaw), null);
    const res = handleWebSocketFrame(badRaw, doc);
    assert.equal(res.ok, false);
  }
  assert.equal(state.goalShiftMarkers.length, 0);
  assert.equal(phiSvg.querySelectorAll('[data-goal-shift-marker="true"]').length, 0);

  // 4. Evento real de realinhamento em adaptação via frame signal (/cathedral/events)
  const shift1Raw = JSON.stringify({
    type: 'signal',
    data: {
      source: 'cathedral',
      topic: '/cathedral/events',
      metric: 'goal_shift',
      value: {
        timestampMs: t0 + 2000,
        previousGoalId: 'goal-alpha',
        nextGoalId: 'goal-beta',
        adaptationLatencyMs: 420,
        stabilized: false,
      },
    },
  });
  const shift1Res = handleWebSocketFrame(shift1Raw, doc);
  assert.equal(shift1Res.ok, true);
  assert.equal(state.goalShiftMarkers.length, 1);

  const firstMarkers = phiSvg.querySelectorAll('[data-goal-shift-marker="true"]');
  assert.equal(firstMarkers.length, 1);
  assert.equal(firstMarkers[0].getAttribute('data-previous-goal'), 'goal-alpha');
  assert.equal(firstMarkers[0].getAttribute('data-next-goal'), 'goal-beta');
  assert.equal(firstMarkers[0].getAttribute('data-adaptation-latency-ms'), '420');
  assert.equal(firstMarkers[0].getAttribute('data-stabilized'), 'false');

  const firstAria = phiSvg.getAttribute('aria-label');
  assert.match(firstAria, /Realinhamento de objetivo goal-alpha → goal-beta: em adaptação \(420 ms\)/);
  const firstReadout = phiCard.querySelector('.goal-shift-summary');
  assert.ok(firstReadout, 'Esperado resumo acessível .goal-shift-summary no card');
  assert.equal(firstReadout.getAttribute('role'), 'status');
  assert.equal(firstReadout.getAttribute('aria-live'), 'polite');
  assert.match(firstReadout.textContent, /420 ms/);

  // 5. Segundo evento (estabilizado) via frame dedicado goal_shift
  const shift2Raw = JSON.stringify({
    type: 'goal_shift',
    data: {
      timestampMs: t0 + 3500,
      previousGoalId: 'goal-beta',
      nextGoalId: 'goal-gamma',
      adaptationLatencyMs: 185,
      stabilized: true,
    },
  });
  const shift2Res = handleWebSocketFrame(shift2Raw, doc);
  assert.equal(shift2Res.ok, true);
  assert.equal(state.goalShiftMarkers.length, 2);

  // Ambos os SVGs de linha do tempo devem exibir 2 marcadores ordenados no eixo X
  for (const [svg, card] of [[phiSvg, phiCard], [latSvg, latCard]]) {
    const markerLines = svg.querySelectorAll('[data-goal-shift-marker="true"]');
    const markerNodes = svg.querySelectorAll('circle.goal-shift-node');
    assert.equal(markerLines.length, 2);
    assert.equal(markerNodes.length, 2);

    const x1 = Number(markerLines[0].getAttribute('x1'));
    const x2 = Number(markerLines[1].getAttribute('x1'));
    assert.ok(x1 >= 2 && x1 <= 98, `x1 fora do viewBox: ${x1}`);
    assert.ok(x2 >= 2 && x2 <= 98, `x2 fora do viewBox: ${x2}`);
    assert.ok(x2 > x1, `Esperado marcador mais recente à direita (${x2} > ${x1})`);

    assert.equal(markerLines[1].getAttribute('data-previous-goal'), 'goal-beta');
    assert.equal(markerLines[1].getAttribute('data-next-goal'), 'goal-gamma');
    assert.equal(markerLines[1].getAttribute('data-adaptation-latency-ms'), '185');
    assert.equal(markerLines[1].getAttribute('data-stabilized'), 'true');

    const ariaLabel = svg.getAttribute('aria-label');
    assert.match(ariaLabel, /2 realinhamentos de objetivo/);
    assert.match(ariaLabel, /goal-beta → goal-gamma: estabilizado em 185 ms/);

    const readout = card.querySelector('.goal-shift-summary');
    assert.ok(readout);
    assert.match(readout.textContent, /estabilizado em 185 ms/);
  }

  // 6. formatGoalShiftSummary e renderEpisodeTimeline ignoram marcadores inválidos fail-closed
  assert.equal(formatGoalShiftSummary([{ invalid: true }]), '');
  renderEpisodeTimeline(phiSvg, state.phiHistory, { markers: [{ bad: 1 }], doc });
  assert.equal(phiSvg.querySelectorAll('[data-goal-shift-marker="true"]').length, 0);
});
