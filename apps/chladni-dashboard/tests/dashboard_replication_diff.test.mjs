import test from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import {
  ReplicationDiffPanelState,
  DEFAULT_MAX_METRIC_DIVERGENCE,
  parseFrame,
} from '../public/protocol.js';
import {
  renderReplicationDiffPanel,
  updateReplicationDiff,
  getReplicationDiffState,
  handleReplicationSignal,
} from '../public/dashboard.js';

const require = createRequire(import.meta.url);
const { createDashboardServer } = require('../dashboard-http.cjs');

function createMockElement(tagName, ownerDocument) {
  const attributes = new Map();
  return {
    tagName: String(tagName).toUpperCase(),
    ownerDocument,
    id: '',
    className: '',
    textContent: '',
    children: [],
    setAttribute(name, value) {
      attributes.set(name, String(value));
    },
    getAttribute(name) {
      return attributes.has(name) ? attributes.get(name) : null;
    },
    appendChild(child) {
      this.children.push(child);
      return child;
    },
    replaceChildren(...nodes) {
      this.children = [...nodes];
    },
    querySelector(selector) {
      return findFirst(this, selector);
    },
    querySelectorAll(selector) {
      const acc = [];
      collectMatches(this, selector, acc);
      return acc;
    },
  };
}

function matchesSelector(node, selector) {
  if (!node) return false;
  if (selector.startsWith('#')) return node.id === selector.slice(1);
  if (selector.startsWith('.')) {
    return String(node.className || '').split(/\s+/).includes(selector.slice(1));
  }
  const attrMatch = /^([a-z0-9]+)?\[([a-z0-9-]+)="([^"]+)"\]$/i.exec(selector);
  if (attrMatch) {
    const [, tag, attr, val] = attrMatch;
    if (tag && node.tagName !== tag.toUpperCase()) return false;
    return node.getAttribute(attr) === val;
  }
  return node.tagName === selector.toUpperCase();
}

function findFirst(root, selector) {
  for (const child of root.children || []) {
    if (matchesSelector(child, selector)) return child;
    const nested = findFirst(child, selector);
    if (nested) return nested;
  }
  return null;
}

function collectMatches(root, selector, acc) {
  for (const child of root.children || []) {
    if (matchesSelector(child, selector)) acc.push(child);
    collectMatches(child, selector, acc);
  }
}

function flattenText(node) {
  if (!node) return '';
  const parts = [];
  if (node.textContent) parts.push(node.textContent);
  for (const child of node.children || []) {
    parts.push(flattenText(child));
  }
  return parts.join(' ').replace(/\s+/g, ' ').trim();
}

function createReplicationPanelHarness() {
  const byId = new Map();
  const doc = {
    createElement(tag) {
      return createMockElement(tag, doc);
    },
    getElementById(id) {
      return byId.get(id) || null;
    },
  };
  const panel = doc.createElement('div');
  panel.id = 'replicationDiffPanel';
  const badge = doc.createElement('span');
  badge.id = 'replicationCoiBadge';
  const body = doc.createElement('div');
  body.id = 'replicationDiffBody';
  panel.appendChild(badge);
  panel.appendChild(body);
  byId.set(panel.id, panel);
  byId.set(badge.id, badge);
  byId.set(body.id, body);
  return { doc, panel, badge, body };
}

test('displays_third_party_replication_diff_and_coi_badge', async (t) => {
  // 1. Contrato ReplicationDiffPanelState + validação de quadro WebSocket
  assert.equal(DEFAULT_MAX_METRIC_DIVERGENCE, 0.02);

  const originalRun = {
    runId: 'orig-local-01',
    source: 'arkhe-local',
    evaluator: 'lab-arkhe-interno',
    totalCostUsd: 1.25,
    computeTimeMs: 4200,
    seeds: [
      { seed: 'seed-42', metric: 'phiInterop', value: 0.812 },
      { seed: 'seed-137', metric: 'phiInterop', value: 0.845 },
    ],
  };

  const independentRunVerified = {
    runId: 'repl-thirdparty-09',
    source: 'auditor-externo-sp',
    evaluator: 'instituto-verificacao-independente',
    totalCostUsd: 1.5,
    computeTimeMs: 4650,
    seeds: [
      { seed: 'seed-42', metric: 'phiInterop', value: 0.820 }, // delta 0.008 <= 0.02
      { seed: 'seed-137', metric: 'phiInterop', value: 0.892 }, // delta 0.047 > 0.02 (violação)
    ],
    nonCoiDeclaration: {
      attested: true,
      verified: true,
      signer: 'auditor-externo-sp',
      statement: 'Sem vínculo financeiro ou operacional com o laboratório original.',
    },
  };

  const validFrame = parseFrame(JSON.stringify({
    type: 'signal',
    data: {
      source: 'replication-auditor',
      topic: '/arkhe/replication',
      metric: 'replication_diff',
      value: {
        originalRun,
        independentRun: independentRunVerified,
        maxMetricDivergence: 0.02,
      },
    },
  }));
  assert.equal(validFrame.data.metric, 'replication_diff');

  // Rejeição fail-closed de tipos forjados em nonCoiAttested
  assert.throws(() => parseFrame(JSON.stringify({
    type: 'signal',
    data: {
      source: 'attacker',
      topic: '/arkhe/replication',
      metric: 'replication_diff',
      value: { nonCoiAttested: 'true' },
    },
  })));

  // 2. Renderização lado a lado com destaque pt-BR de divergência acima de maxMetricDivergence, custo e selo não-COI verificado
  const harness = createReplicationPanelHarness();
  const stateVerified = updateReplicationDiff({
    originalRun,
    independentRun: independentRunVerified,
    maxMetricDivergence: 0.02,
  }, harness.panel);

  assert.ok(stateVerified instanceof ReplicationDiffPanelState);
  assert.equal(getReplicationDiffState(), stateVerified);
  assert.equal(stateVerified.nonCoiAttested, true);
  assert.equal(stateVerified.hasPolicyViolation, true);
  assert.equal(stateVerified.seedDivergences.length, 2);
  assert.equal(Math.abs(stateVerified.costDelta.deltaUsd - 0.25) < 1e-9, true);
  assert.equal(stateVerified.costDelta.deltaComputeMs, 450);

  // Colunas lado a lado (original vs replicação independente)
  const originalCol = harness.panel.querySelector('[data-run-role="original"]');
  const independentCol = harness.panel.querySelector('[data-run-role="independent"]');
  assert.ok(originalCol, 'Esperada coluna de execução original');
  assert.ok(independentCol, 'Esperada coluna de replicação independente');
  assert.match(flattenText(originalCol), /Execução Original \(Local\)/);
  assert.match(flattenText(originalCol), /orig-local-01/);
  assert.match(flattenText(independentCol), /Replicação Independente \(Terceiros\)/);
  assert.match(flattenText(independentCol), /repl-thirdparty-09/);

  // Destaque por seed acima de maxMetricDivergence em pt-BR
  const seed42Row = harness.panel.querySelector('tr[data-seed="seed-42"]');
  const seed137Row = harness.panel.querySelector('tr[data-seed="seed-137"]');
  assert.ok(seed42Row);
  assert.ok(seed137Row);
  assert.equal(seed42Row.getAttribute('data-policy-violation'), 'false');
  assert.match(flattenText(seed42Row), /Dentro da política/);
  assert.equal(seed137Row.getAttribute('data-policy-violation'), 'true');
  assert.ok(seed137Row.className.includes('divergence-exceeded'));
  assert.match(flattenText(seed137Row), /Acima do limiar/);

  const policySummary = harness.panel.querySelector('#replicationPolicySummary');
  assert.ok(policySummary);
  assert.equal(policySummary.getAttribute('data-policy-violation'), 'true');
  assert.match(policySummary.textContent, /1 seed\(s\) acima do limiar maxMetricDivergence \(0\.0200\)/);

  // Delta de custo computacional
  const costSummary = harness.panel.querySelector('#replicationCostSummary');
  assert.ok(costSummary);
  assert.match(costSummary.textContent, /Delta de custo computacional/);
  assert.match(costSummary.textContent, /\+US\$ 0\.2500/);
  assert.match(costSummary.textContent, /\+450 ms/);

  // Selo não-COI verificado
  assert.equal(harness.badge.getAttribute('data-coi-status'), 'verified');
  assert.equal(harness.badge.getAttribute('data-non-coi-attested'), 'true');
  assert.match(harness.badge.textContent, /Declaração não-COI verificada/);

  // 3. Fail-closed quando declaração de não-COI estiver AUSENTE
  const stateMissingCoi = new ReplicationDiffPanelState({
    originalRun,
    independentRun: {
      ...independentRunVerified,
      nonCoiDeclaration: null,
    },
  });
  assert.equal(stateMissingCoi.nonCoiAttested, false);
  renderReplicationDiffPanel(stateMissingCoi, harness.panel);
  assert.equal(harness.badge.getAttribute('data-coi-status'), 'missing');
  assert.equal(harness.badge.getAttribute('data-non-coi-attested'), 'false');
  assert.match(harness.badge.textContent, /Declaração não-COI ausente \(fail-closed\)/);

  // 4. Fail-closed quando declaração de não-COI estiver NÃO VERIFICADA
  const stateUnverifiedCoi = new ReplicationDiffPanelState({
    originalRun,
    independentRun: {
      ...independentRunVerified,
      nonCoiDeclaration: { attested: true, verified: false, signer: 'auditor-externo-sp' },
    },
  });
  assert.equal(stateUnverifiedCoi.nonCoiAttested, false);
  renderReplicationDiffPanel(stateUnverifiedCoi, harness.panel);
  assert.equal(harness.badge.getAttribute('data-coi-status'), 'unverified');
  assert.equal(harness.badge.getAttribute('data-non-coi-attested'), 'false');
  assert.match(harness.badge.textContent, /Declaração não-COI não verificada \(fail-closed\)/);

  // 5. Fail-closed quando avaliador da replicação for o mesmo da execução original (auto-aprovação circular)
  const stateCircular = ReplicationDiffPanelState.fromRuns(originalRun, {
    ...independentRunVerified,
    evaluator: originalRun.evaluator,
  });
  assert.equal(stateCircular.nonCoiAttested, false);
  renderReplicationDiffPanel(stateCircular, harness.panel);
  assert.equal(harness.badge.getAttribute('data-coi-status'), 'unverified');
  assert.match(harness.badge.textContent, /mesmo avaliador \(fail-closed\)/);

  // 6. Atualização incremental via sinal /arkhe/replication
  const updatedBySignal = handleReplicationSignal({
    topic: '/arkhe/replication',
    metric: 'replication_diff',
    value: { originalRun, independentRun: independentRunVerified, maxMetricDivergence: 0.02 },
  });
  assert.equal(updatedBySignal.nonCoiAttested, true);
  assert.equal(updatedBySignal.exceedingSeeds.length, 1);

  // 7. Integração HTTP: index.html e dashboard.js servidos com o comparador lado a lado
  const server = createDashboardServer();
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise((resolve) => server.close(resolve)));
  const url = `http://127.0.0.1:${server.address().port}`;

  const html = await (await fetch(url)).text();
  assert.match(html, /id="replicationDiffPanel"/);
  assert.match(html, /id="replicationCoiBadge"[^>]*data-coi-status="missing"/);
  assert.match(html, /Comparador de Replicação Independente/);
  assert.match(html, /Declaração não-COI ausente \(fail-closed\)/);

  const js = await (await fetch(`${url}/dashboard.js`)).text();
  assert.ok(js.includes('ReplicationDiffPanelState'));
  assert.ok(js.includes('renderReplicationDiffPanel'));
});
