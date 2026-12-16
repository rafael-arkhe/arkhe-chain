import test from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { channels, gateLine, groupOf, groups, layerBody, layerLine, layers, limits, paneBody, proposalError, runScreen, screenByPath, screens, stores } from '../lib/bench.mjs';

const appRoot = fileURLToPath(new URL('..', import.meta.url));

test('a bancada segura o efeito e rejeita a decisão', () => {
  assert.equal(gateLine(false), 'Reject · regra em falta');
  assert.equal(gateLine(true), 'Reject · paragem de emergência');
  assert.match(paneBody('gate', true), /Nenhum processo recebe sinal/);
  assert.match(paneBody('effect', false), /Unmediated/);
  assert.equal(channels.every(([, release]) => release === 'Held'), true);
  assert.equal(proposalError('curta'), 'Escreva uma proposta entre 10 e 2000 caracteres.');
  assert.equal(proposalError('Acrescentar um teste de plano vazio.'), '');
  assert.equal(layerLine('preempt', false), 'NotImplemented');
  assert.match(layerBody('preempt', false), /Nenhum processo recebe sinal/);
  assert.equal(layerLine('eval', false), 'not scored');
  assert.match(layerBody('formal', false), /nenhum teorema foi aceite/);
  assert.equal(stores.every(([, release]) => release === 'Unavailable'), true);
  assert.deepEqual(limits.map(([id]) => id), ['preempt', 'resume', 'formal', 'eval']);
  assert.equal(layers.some(layer => layer.line === 'PASS'), false);
  assert.equal(paneBody('effect', false), layerBody('effect', false));
  assert.equal(screens.length, 13);
  assert.equal(screens.every(screen => runScreen(screen.id, false)?.releasesEffect === false), true);
  assert.equal(runScreen('gate', true)?.fields.find(([label]) => label === 'Decisão')?.[1], 'Reject');
  assert.equal(runScreen('gate', true)?.fields.find(([label]) => label === 'Sinal')?.[1], 'não');
  assert.equal(runScreen('effect', false)?.fields.filter(([, value]) => String(value).startsWith('Held')).length, 4);
  assert.equal(runScreen('resume', false)?.fields.find(([label]) => label === 'É evidência')?.[1], 'não');
  assert.equal(runScreen('consensus', false)?.fields.find(([label]) => label === 'É durabilidade')?.[1], 'não');
  assert.equal(runScreen('eval', false)?.fields.find(([label]) => label === 'Nota')?.[1], 'not scored');
  assert.equal(runScreen('formal', false)?.fields.find(([label]) => label === 'Teorema aceite')?.[1], 'não');
  assert.equal(runScreen('receipt', false)?.fields.find(([label]) => label === 'Lança processo')?.[1], 'não');
  assert.equal(runScreen('intent', false)?.fields.find(([label]) => label === 'WER')?.[1], 'não');
  assert.equal(screenByPath('ausente'), null);
  assert.equal(screenByPath('consenso')?.fn, 'lerConsenso');
  const grouped = groups.flatMap(group => group.ids);
  assert.equal(new Set(grouped).size, screens.length);
  assert.deepEqual(grouped.slice().sort(), screens.map(screen => screen.id).sort());
  assert.equal(groupOf('gate')?.title, 'Decisão');
  assert.equal(groupOf('consensus')?.title, 'Fora deste caminho');
});

test('runScreen mapeia estados reais do backend sem mascarar limites não implementados', () => {
  const passedRun = {
    id: '11111111-1111-4111-8111-111111111111',
    moduleId: 'arkhe-agent',
    objective: 'Acrescentar um teste de plano vazio em arkhe-agent.',
    state: 'passed',
    createdAt: '2026-12-13T12:00:00.000Z',
    testsPassed: 4,
    proposalDigest: '9f84c2e19f84c2e19f84c2e19f84c2e1',
    evidenceDigest: '7b12a0f47b12a0f47b12a0f47b12a0f4',
  };
  const previewPending = { configured: true, requestAvailable: true, state: 'AWAITING_REVIEW' };

  assert.equal(runScreen('policy', false, { run: passedRun, preview: previewPending })?.line, 'Aprovada em sandbox');
  assert.equal(runScreen('gate', false, { run: passedRun, preview: previewPending })?.line, 'Aguardando governança');
  assert.equal(runScreen('gate', true, { run: passedRun, preview: previewPending })?.line, 'Aguardando governança');
  const interruptedRun = { ...passedRun, state: 'interrupted', failure: 'halted-by-governance' };
  const interruptedGate = runScreen('gate', false, { run: interruptedRun, preview: previewPending });
  assert.equal(interruptedGate?.line, 'Reject · execução interrompida');
  assert.equal(interruptedGate?.fields.find(([label]) => label === 'Decisão')?.[1], 'Reject');
  assert.equal(interruptedGate?.fields.find(([label]) => label === 'Razão')?.[1], 'execução interrompida');
  assert.equal(runScreen('gate', true, { run: interruptedRun, preview: previewPending })?.line, 'Reject · execução interrompida');
  assert.match(runScreen('evidence', false, { run: passedRun, preview: previewPending })?.line ?? '', /^Gravada · 7b12a0f47b12/);
  assert.equal(runScreen('receipt', false, { run: passedRun, preview: previewPending })?.line, 'Por emitir');
  assert.equal(runScreen('preview', false, { run: passedRun, preview: previewPending })?.line, 'Qualificação pendente · pedido pronto');
  assert.equal(runScreen('effect', false, { run: passedRun, preview: previewPending })?.line, 'Held · Unmediated');

  // Unimplemented layers stay explicitly marked as backend-reported limits even on approved runs.
  const approvedRun = { ...passedRun, state: 'approved', review: { at: '2026-12-13T12:10:00.000Z' } };
  assert.equal(runScreen('policy', false, { run: approvedRun })?.line, 'Aprovada · exportação assinada');
  assert.equal(runScreen('receipt', false, { run: approvedRun })?.line, 'Emitido · revisão assinada');
  assert.equal(runScreen('preempt', false, { run: approvedRun })?.line, 'NotImplemented');
  assert.equal(runScreen('resume', false, { run: approvedRun })?.line, 'Unavailable · NotImplemented');
  assert.equal(runScreen('formal', false, { run: approvedRun })?.line, 'TLC por correr');
  assert.equal(runScreen('eval', false, { run: approvedRun })?.line, 'not scored');
  assert.equal(runScreen('consensus', false, { run: approvedRun })?.line, 'Fio PENDING');

  for (const state of ['generating', 'testing', 'passed', 'failed', 'approved', 'rejected']) {
    const run = { ...passedRun, state, failure: state === 'failed' ? 'sandbox-test-failed' : undefined };
    for (const screen of screens) {
      const result = runScreen(screen.id, false, { run, preview: { configured: false, state: 'NOT_CONFIGURED' } });
      assert.equal(result?.releasesEffect, false, `${screen.id} must never release effect in state ${state}`);
      assert.notEqual(result?.line, 'PASS', `${screen.id} must never return raw PASS in state ${state}`);
    }
  }
});

test('bancada exige governança, usa API real, sem estado local setStopped e sem link concorrente na barra lateral', () => {
  assert.equal(existsSync(join(appRoot, 'components/bench-modal.tsx')), false, 'BenchModal must be removed');

  const shellSrc = readFileSync(join(appRoot, 'components/shell.tsx'), 'utf8');
  assert.match(
    shellSrc,
    /\['\/desenvolvimento',\s*'Desenvolvimento Arkhe',\s*Sparkles,\s*true\]/,
    '/desenvolvimento must be ownerOnly in Shell',
  );
  assert.match(
    shellSrc,
    /\['\/avaliacoes',\s*'Avaliações de capacidade',\s*Fingerprint,\s*true\]/,
    '/avaliacoes must be ownerOnly in Shell',
  );
  assert.equal(
    /\['\/bancada',/.test(shellSrc),
    false,
    '/bancada must be removed from primary sidebar navigation in Shell',
  );

  const benchPage = readFileSync(join(appRoot, 'app/bancada/page.tsx'), 'utf8');
  const layerPage = readFileSync(join(appRoot, 'app/bancada/[camada]/page.tsx'), 'utf8');
  const devPage = readFileSync(join(appRoot, 'app/desenvolvimento/page.tsx'), 'utf8');
  const benchResult = readFileSync(join(appRoot, 'components/bench-result.tsx'), 'utf8');

  assert.equal(benchResult.includes("'pass'"), false, 'bench-result.tsx must not define a pass tone');
  for (const forbidden of [
    'opencode.ai',
    'cursor.com',
    'learn.chatgpt.com',
    'BenchModal',
    'Ver função',
    'Abrir função',
    'setStopped',
  ]) {
    assert.equal(benchPage.includes(forbidden), false, `/bancada must not contain ${forbidden}`);
    assert.equal(layerPage.includes(forbidden), false, `/bancada/[camada] must not contain ${forbidden}`);
  }
  assert.equal(benchPage.includes('<form'), false, '/bancada must not render a duplicate proposal form');
  assert.equal(benchPage.includes('submitProposal'), false, '/bancada must not include submitProposal');
  assert.match(benchPage, /api<DevelopmentOverview>\('development'\)/);
  assert.match(benchPage, /development\/runs\/\$\{runId\}\/halt/);
  assert.match(layerPage, /development\/runs\/\$\{runId\}\/halt/);
  assert.match(benchPage, /'\/preview'/);
  assert.match(benchPage, /\/desenvolvimento\?run=/);
  assert.match(benchPage, /Limites fora deste caminho/);
  assert.match(devPage, /\/bancada\?run=/);
  assert.match(benchPage, /user\.data\?\.role === 'owner'/);
  assert.match(layerPage, /user\.data\?\.role === 'owner'/);
});
