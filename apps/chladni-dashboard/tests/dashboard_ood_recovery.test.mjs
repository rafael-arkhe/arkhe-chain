import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import {
  parseFrame,
  OOD_RECOVERY_STATUS,
  normalizeOodRecoveryMetric,
} from '../public/protocol.js';
import {
  createDashboardState,
  applyOodRecoveryMetric,
  renderOodRecoveryPanel,
} from '../public/dashboard.js';

const require = createRequire(import.meta.url);
const { createDashboardServer } = require('../dashboard-http.cjs');

const i18n = JSON.parse(
  readFileSync(new URL('../public/i18n/pt-BR.json', import.meta.url), 'utf8'),
);

function createFakeDom() {
  const makeNode = (id, testId) => ({
    id,
    textContent: '',
    className: '',
    attributes: { 'data-testid': testId },
    setAttribute(name, value) {
      this.attributes[name] = String(value);
    },
    getAttribute(name) {
      return this.attributes[name] ?? null;
    },
  });

  const nodes = {
    nominalSuccessRate: makeNode('nominalSuccessRate', 'nominal-success-rate'),
    oodRecoveryRate: makeNode('oodRecoveryRate', 'ood-recovery-rate'),
    oodRecoveryEpisodes: makeNode('oodRecoveryEpisodes', 'ood-recovery-episodes'),
    oodRecoveryStatus: makeNode('oodRecoveryStatus', 'ood-recovery-status'),
  };

  return {
    nodes,
    doc: {
      getElementById(id) {
        return nodes[id] || null;
      },
    },
  };
}

const signalFrame = (metric, value, topic = '/arkhe/evidence') =>
  JSON.stringify({
    type: 'signal',
    data: { source: 'test-ood', topic, metric, value },
  });

test('displays_autonomous_ood_recovery_rate_separately', async (t) => {
  const lookup = (key) => i18n.messages[key] ?? null;
  const state = createDashboardState();
  const { nodes, doc } = createFakeDom();

  // 1. Single aggregate verified counter must be replaced by explicit oodRecovery state
  assert.equal('verified' in state.evidence, false, 'legacy single verified counter must be removed');
  assert.deepEqual(state.oodRecovery, {
    nominalSuccessRate: null,
    oodEpisodes: 0,
    oodRecovered: 0,
    oodRecoveryRate: null,
    status: OOD_RECOVERY_STATUS.NO_EVIDENCE,
  });

  // 2. Absence or division by zero (0 OOD episodes) must yield SEM_EVIDENCIA_OOD, never 100%
  const absentFrame = parseFrame(signalFrame('ood_recovery', null));
  assert.equal(absentFrame.data.value.status, 'SEM_EVIDENCIA_OOD');
  assert.equal(absentFrame.data.value.oodRecoveryRate, null);

  const divZeroFrame = parseFrame(
    signalFrame('ood_recovery', {
      nominalSuccessRate: 0.99,
      oodEpisodes: 0,
      oodRecovered: 0,
    }),
  );
  applyOodRecoveryMetric(state, divZeroFrame.data.value);
  renderOodRecoveryPanel(state.oodRecovery, doc, lookup);

  assert.equal(nodes.nominalSuccessRate.textContent, '99.0%');
  assert.equal(nodes.oodRecoveryRate.textContent, 'SEM_EVIDENCIA_OOD');
  assert.notEqual(nodes.oodRecoveryRate.textContent, '100.0%');
  assert.notEqual(nodes.oodRecoveryRate.textContent, '100%');
  assert.equal(nodes.oodRecoveryEpisodes.textContent, '0/0');
  assert.equal(nodes.oodRecoveryStatus.getAttribute('data-ood-status'), 'SEM_EVIDENCIA_OOD');
  assert.equal(nodes.oodRecoveryStatus.textContent, 'Sem evidência OOD');

  // Forged 100% OOD recovery rate when oodEpisodes === 0 or oodRecovered > oodEpisodes must be rejected
  assert.throws(() =>
    parseFrame(
      signalFrame('ood_recovery', {
        nominalSuccessRate: 0.99,
        oodEpisodes: 0,
        oodRecovered: 0,
        oodRecoveryRate: 1,
        status: 'ESTAVEL_OOD',
      }),
    ),
  );
  assert.throws(() =>
    parseFrame(
      signalFrame('ood_recovery', {
        nominalSuccessRate: 0.99,
        oodEpisodes: 5,
        oodRecovered: 6,
      }),
    ),
  );
  assert.throws(() =>
    parseFrame(
      signalFrame('ood_recovery', {
        nominalSuccessRate: 0.99,
        oodEpisodes: 10,
        oodRecovered: 2,
        oodRecoveryRate: 0.98,
      }),
    ),
  );

  // 3. OOD regression must NOT be masked by high nominal success rate
  const regressionFrame = parseFrame(
    signalFrame('ood_recovery', {
      nominalSuccessRate: 0.98,
      oodEpisodes: 10,
      oodRecovered: 2,
    }),
  );
  assert.deepEqual(regressionFrame.data.value, {
    nominalSuccessRate: 0.98,
    oodEpisodes: 10,
    oodRecovered: 2,
    oodRecoveryRate: 0.2,
    status: 'CRITICO_OOD',
  });

  applyOodRecoveryMetric(state, regressionFrame.data.value);
  renderOodRecoveryPanel(state.oodRecovery, doc, lookup);

  assert.equal(nodes.nominalSuccessRate.textContent, '98.0%');
  assert.match(nodes.nominalSuccessRate.className, /text-success/);
  assert.equal(nodes.oodRecoveryRate.textContent, '20.0%');
  assert.match(nodes.oodRecoveryRate.className, /text-danger/);
  assert.equal(nodes.oodRecoveryEpisodes.textContent, '2/10');
  assert.equal(nodes.oodRecoveryStatus.getAttribute('data-ood-status'), 'CRITICO_OOD');
  assert.equal(nodes.oodRecoveryStatus.textContent, 'Regressão crítica OOD');

  // 4. Nested cycle_stats ood_recovery normalizes identically
  const healthyCycleFrame = parseFrame(
    signalFrame(
      'cycle_stats',
      {
        cycle: 42,
        ood_recovery: {
          nominalSuccessRate: 0.95,
          oodEpisodes: 10,
          oodRecovered: 9,
        },
      },
      '/cathedral/stats',
    ),
  );
  applyOodRecoveryMetric(state, healthyCycleFrame.data.value.ood_recovery);
  renderOodRecoveryPanel(state.oodRecovery, doc, lookup);

  assert.equal(nodes.nominalSuccessRate.textContent, '95.0%');
  assert.equal(nodes.oodRecoveryRate.textContent, '90.0%');
  assert.match(nodes.oodRecoveryRate.className, /text-success/);
  assert.equal(nodes.oodRecoveryEpisodes.textContent, '9/10');
  assert.equal(nodes.oodRecoveryStatus.getAttribute('data-ood-status'), 'ESTAVEL_OOD');
  assert.equal(nodes.oodRecoveryStatus.textContent, 'Recuperação OOD estável');

  // 5. Served HTML exposes stable data-testid attributes, pt-BR labels, and removes legacy #evidenceVerified
  const server = createDashboardServer();
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise((resolve) => server.close(resolve)));

  const res = await fetch(`http://127.0.0.1:${server.address().port}/`);
  assert.equal(res.status, 200);
  const html = await res.text();

  assert.ok(!html.includes('id="evidenceVerified"'), 'legacy single #evidenceVerified counter must be removed from index.html');
  assert.ok(html.includes('data-testid="ood-recovery-panel"'));
  assert.ok(html.includes('data-testid="nominal-success-rate"'));
  assert.ok(html.includes('data-testid="ood-recovery-rate"'));
  assert.ok(html.includes('data-testid="ood-recovery-episodes"'));
  assert.ok(html.includes('data-testid="ood-recovery-status"'));
  assert.ok(html.includes('Taxa de sucesso nominal'));
  assert.ok(html.includes('Recuperação autônoma OOD'));
  assert.ok(html.includes('SEM_EVIDENCIA_OOD'));

  // 6. Direct normalization helper handles undefined/malformed fallback safely
  assert.equal(normalizeOodRecoveryMetric(undefined).status, 'SEM_EVIDENCIA_OOD');
  assert.equal(normalizeOodRecoveryMetric(undefined).oodRecoveryRate, null);
});
