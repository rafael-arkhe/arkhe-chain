import test from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  buildBancadaRedirectUrl,
  channels,
  gateBody,
  gateLine,
  groupOf,
  groups,
  implementedLayerIds,
  implementedLayers,
  layerBody,
  layerLine,
  layers,
  limits,
  paneBody,
  proposalError,
  resolveImplementedLayerId,
  runScreen,
  screenByPath,
  screens,
  stores,
  unimplementedLayerIds,
  unimplementedLayers,
} from '../lib/bench.mjs';

const appRoot = fileURLToPath(new URL('..', import.meta.url));

test('a bancada segura o efeito, separa camadas implementadas de não implementadas e remove paragem local', () => {
  assert.equal(gateLine.length, 0, 'gateLine must not accept a client-only stopped parameter');
  assert.equal(gateBody.length, 0, 'gateBody must not accept a client-only stopped parameter');
  assert.equal(runScreen.length, 1, 'runScreen must accept (id, context) without a stopped parameter');
  assert.equal(gateLine(), 'Reject · regra ausente');
  assert.equal(gateBody(), 'O gate rejeita enquanto a razão não for RuleAllowed.');
  assert.match(paneBody('effect'), /Unmediated/);
  assert.equal(channels.every(([, release]) => release === 'Held'), true);
  assert.deepEqual(channels.map(([name]) => name), ['Rede', 'Arquivo', 'IPC local', 'Memória compartilhada']);
  assert.equal(proposalError('curta'), 'Escreva uma proposta entre 10 e 2000 caracteres.');
  assert.equal(proposalError('Acrescentar um teste de plano vazio.'), '');
  assert.equal(layerLine('preempt'), 'NotImplemented');
  assert.match(layerBody('preempt'), /Nenhum processo recebe sinal/);
  assert.equal(layerLine('eval'), 'not scored');
  assert.equal(layerLine('formal'), 'TLC não executado');
  assert.match(layerBody('formal'), /O TLC não foi executado e nenhum teorema foi aceito/);
  assert.equal(layerLine('preview'), 'Qualificação ausente');
  assert.match(layerBody('preview'), /O Podman só executa com qualificação assinada\./);
  assert.equal(stores.every(([, release]) => release === 'Unavailable'), true);
  assert.deepEqual(limits, [
    ['preempt', 'Preempção', 'NotImplemented'],
    ['resume', 'Retomada', 'Unavailable'],
    ['formal', 'Formal', 'TLC não executado'],
    ['eval', 'Avaliação', 'not scored'],
  ]);
  assert.equal(layers.some(layer => layer.line === 'PASS'), false);
  assert.equal(paneBody('effect'), layerBody('effect'));

  // Exact separation of the 8 backend-backed layers and 5 static unimplemented layers
  assert.deepEqual(implementedLayerIds, [
    'intent',
    'client',
    'policy',
    'gate',
    'evidence',
    'receipt',
    'effect',
    'preview',
  ]);
  assert.deepEqual(unimplementedLayerIds, [
    'preempt',
    'resume',
    'formal',
    'eval',
    'consensus',
  ]);
  assert.deepEqual(implementedLayers.map(layer => layer.id), implementedLayerIds);
  assert.deepEqual(unimplementedLayers.map(layer => layer.id), unimplementedLayerIds);
  assert.equal(implementedLayers.length, 8);
  assert.equal(unimplementedLayers.length, 5);
  assert.equal(screens.length, 13);
  assert.equal(
    implementedLayers.every(layer => !unimplementedLayerIds.includes(layer.id)),
    true,
  );

  // Layer resolution and redirect URL builder
  assert.equal(resolveImplementedLayerId('politica'), 'policy');
  assert.equal(resolveImplementedLayerId('gate'), 'gate');
  assert.equal(resolveImplementedLayerId('preempcao'), 'gate');
  assert.equal(resolveImplementedLayerId(''), 'gate');
  assert.equal(buildBancadaRedirectUrl(), '/desenvolvimento');
  assert.equal(buildBancadaRedirectUrl({ run: 'run-42' }), '/desenvolvimento?run=run-42');
  assert.equal(
    buildBancadaRedirectUrl({ camada: 'politica', run: 'run-42' }),
    '/desenvolvimento?run=run-42&layer=politica',
  );
  assert.equal(
    buildBancadaRedirectUrl({ camada: 'gate' }),
    '/desenvolvimento?layer=gate',
  );

  assert.equal(screens.every(screen => runScreen(screen.id)?.releasesEffect === false), true);
  assert.equal(runScreen('gate')?.fields.find(([label]) => label === 'Decisão')?.[1], 'Reject');
  assert.equal(runScreen('gate')?.fields.find(([label]) => label === 'Razão')?.[1], 'regra ausente');
  assert.equal(runScreen('gate')?.fields.find(([label]) => label === 'Sinal')?.[1], 'não');
  assert.equal(runScreen('effect')?.fields.filter(([, value]) => String(value).startsWith('Held')).length, 4);
  assert.equal(runScreen('resume')?.title, 'Retomada');
  assert.equal(runScreen('resume')?.fields.find(([label]) => label === 'É evidência')?.[1], 'não');
  assert.equal(runScreen('consensus')?.fields.find(([label]) => label === 'É durabilidade')?.[1], 'não');
  assert.equal(runScreen('eval')?.fields.find(([label]) => label === 'Nota')?.[1], 'not scored');
  assert.equal(runScreen('formal')?.fields.find(([label]) => label === 'TLC')?.[1], 'não executado');
  assert.equal(runScreen('formal')?.fields.find(([label]) => label === 'Teorema aceito')?.[1], 'não');
  assert.equal(runScreen('receipt')?.line, 'Pendente de emissão');
  assert.equal(runScreen('receipt')?.fields.find(([label]) => label === 'Lança processo')?.[1], 'não');
  assert.equal(runScreen('evidence')?.line, 'Pendente de gravação');
  assert.equal(runScreen('intent')?.line, 'Pendente de registro');
  assert.equal(runScreen('intent')?.fields.find(([label]) => label === 'WER')?.[1], 'não');
  assert.equal(screenByPath('ausente'), null);
  assert.equal(screenByPath('retoma')?.title, 'Retomada');
  assert.equal(screenByPath('consenso')?.fn, 'lerConsenso');
  const grouped = groups.flatMap(group => group.ids);
  assert.equal(new Set(grouped).size, screens.length);
  assert.deepEqual(grouped.slice().sort(), screens.map(screen => screen.id).sort());
  assert.equal(groupOf('gate')?.title, 'Decisão');
  assert.equal(groupOf('consensus')?.title, 'Fora deste caminho');

  const benchSrc = readFileSync(join(appRoot, 'lib/bench.mjs'), 'utf8');
  assert.equal(benchSrc.includes('paragem de emergência'), false, 'bench.mjs must not contain client-only emergency stop text');
  assert.equal(benchSrc.includes('stopped'), false, 'bench.mjs must not contain client-only stopped parameter');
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

  assert.equal(runScreen('policy', { run: passedRun, preview: previewPending })?.line, 'Aprovada em sandbox');
  assert.equal(runScreen('gate', { run: passedRun, preview: previewPending })?.line, 'Aguardando governança');
  const interruptedRun = { ...passedRun, state: 'interrupted', failure: 'halted-by-governance' };
  const interruptedGate = runScreen('gate', { run: interruptedRun, preview: previewPending });
  assert.equal(interruptedGate?.line, 'Reject · execução interrompida');
  assert.equal(interruptedGate?.fields.find(([label]) => label === 'Decisão')?.[1], 'Reject');
  assert.equal(interruptedGate?.fields.find(([label]) => label === 'Razão')?.[1], 'execução interrompida');
  assert.match(runScreen('evidence', { run: passedRun, preview: previewPending })?.line ?? '', /^Gravada · 7b12a0f47b12/);
  assert.equal(runScreen('receipt', { run: passedRun, preview: previewPending })?.line, 'Pendente de emissão');
  assert.equal(runScreen('preview', { run: passedRun, preview: previewPending })?.line, 'Qualificação pendente · pedido pronto');
  assert.equal(
    runScreen('preview', { run: passedRun, preview: { configured: false, state: 'NOT_CONFIGURED' } })?.line,
    'Qualificação ausente · supervisor não configurado',
  );
  assert.equal(runScreen('effect', { run: passedRun, preview: previewPending })?.line, 'Held · Unmediated');

  // Unimplemented layers stay explicitly marked as backend-reported limits even on approved runs.
  const approvedRun = { ...passedRun, state: 'approved', review: { at: '2026-12-13T12:10:00.000Z' } };
  assert.equal(runScreen('policy', { run: approvedRun })?.line, 'Aprovada · exportação assinada');
  assert.equal(runScreen('receipt', { run: approvedRun })?.line, 'Emitido · revisão assinada');
  assert.equal(runScreen('preempt', { run: approvedRun })?.line, 'NotImplemented');
  assert.equal(runScreen('resume', { run: approvedRun })?.line, 'Unavailable · NotImplemented');
  assert.equal(runScreen('formal', { run: approvedRun })?.line, 'TLC não executado');
  assert.equal(runScreen('eval', { run: approvedRun })?.line, 'not scored');
  assert.equal(runScreen('consensus', { run: approvedRun })?.line, 'Fio PENDING');

  // Compatibilidade de boundaryTone (reject / held / unavailable / pending / verified) com os textos pt-BR.
  const classifyBoundaryTone = line => {
    const lower = line.toLowerCase();
    if (lower.startsWith('reject') || lower.startsWith('deny')) return 'reject';
    if (lower.startsWith('held')) return 'held';
    if (lower.includes('unavailable') || lower.includes('notimplemented') || lower.includes('not scored')) {
      return 'unavailable';
    }
    if (
      lower.startsWith('aprovad') ||
      lower.startsWith('gravada') ||
      lower.startsWith('emitido') ||
      lower.startsWith('registrada')
    ) {
      return 'verified';
    }
    return 'pending';
  };
  assert.equal(classifyBoundaryTone(gateLine()), 'reject');
  assert.equal(classifyBoundaryTone(runScreen('effect')?.line ?? ''), 'held');
  assert.equal(classifyBoundaryTone(runScreen('resume')?.line ?? ''), 'unavailable');
  assert.equal(classifyBoundaryTone(runScreen('intent')?.line ?? ''), 'pending');
  assert.equal(classifyBoundaryTone(runScreen('evidence')?.line ?? ''), 'pending');
  assert.equal(classifyBoundaryTone(runScreen('receipt')?.line ?? ''), 'pending');
  assert.equal(classifyBoundaryTone(runScreen('formal')?.line ?? ''), 'pending');
  assert.equal(classifyBoundaryTone(runScreen('preview')?.line ?? ''), 'pending');
  assert.equal(
    classifyBoundaryTone(
      runScreen('preview', { run: passedRun, preview: { configured: false, state: 'NOT_CONFIGURED' } })?.line ?? '',
    ),
    'pending',
  );
  assert.equal(classifyBoundaryTone(runScreen('policy', { run: approvedRun })?.line ?? ''), 'verified');
  assert.equal(classifyBoundaryTone(runScreen('receipt', { run: approvedRun })?.line ?? ''), 'verified');

  for (const state of ['generating', 'testing', 'passed', 'failed', 'approved', 'rejected', 'interrupted']) {
    const run = { ...passedRun, state, failure: state === 'failed' ? 'sandbox-test-failed' : undefined };
    for (const screen of screens) {
      const result = runScreen(screen.id, { run, preview: { configured: false, state: 'NOT_CONFIGURED' } });
      assert.equal(result?.releasesEffect, false, `${screen.id} must never release effect in state ${state}`);
      assert.notEqual(result?.line, 'PASS', `${screen.id} must never return raw PASS in state ${state}`);
    }
  }
});

test('shell oculta Evolução de não-owners, remove /bancada e remove botão local Parar decisão', () => {
  assert.equal(existsSync(join(appRoot, 'components/bench-modal.tsx')), false, 'BenchModal must be removed');

  const shellSrc = readFileSync(join(appRoot, 'components/shell.tsx'), 'utf8');
  const typesSrc = readFileSync(join(appRoot, 'lib/types.ts'), 'utf8');
  assert.equal(shellSrc.includes("'/bancada'"), false, '/bancada must be removed from Shell sidebar');
  assert.match(
    typesSrc,
    /'\/desenvolvimento':\s*\{\s*href:\s*'\/desenvolvimento',\s*ownerOnly:\s*true\s*\}/,
    '/desenvolvimento must be ownerOnly in shared ROUTE_ACCESS',
  );
  assert.match(
    typesSrc,
    /'\/avaliacoes':\s*\{\s*href:\s*'\/avaliacoes',\s*ownerOnly:\s*true\s*\}/,
    '/avaliacoes must be ownerOnly in shared ROUTE_ACCESS',
  );
  assert.match(
    shellSrc,
    /canAccessRoute\(/,
    'Shell must derive link visibility from shared canAccessRoute',
  );
  assert.match(
    shellSrc,
    /if\s*\(visibleLinks\.length\s*===\s*0\)\s*return\s*null/,
    'Shell must hide empty sidebar sections for non-owners',
  );

  const benchPage = readFileSync(join(appRoot, 'app/bancada/page.tsx'), 'utf8');
  const layerPage = readFileSync(join(appRoot, 'app/bancada/[camada]/page.tsx'), 'utf8');
  const devPage = readFileSync(join(appRoot, 'app/desenvolvimento/page.tsx'), 'utf8');
  const benchResult = readFileSync(join(appRoot, 'components/bench-result.tsx'), 'utf8');

  assert.equal(benchResult.includes("'pass'"), false, 'bench-result.tsx must not define a pass tone');
  assert.equal(benchResult.includes('stopped'), false, 'bench-result.tsx must not accept a stopped prop');
  for (const [label, src] of [
    ['/bancada', benchPage],
    ['/bancada/[camada]', layerPage],
    ['/desenvolvimento', devPage],
  ]) {
    for (const forbidden of [
      'Parar decisão',
      'Retomar decisão',
      'setStopped',
      'opencode.ai',
      'cursor.com',
      'learn.chatgpt.com',
      'BenchModal',
      'Ver função',
      'Abrir função',
    ]) {
      assert.equal(src.includes(forbidden), false, `${label} must not contain ${forbidden}`);
    }
  }

  // /bancada and /bancada/[camada] must be thin redirect wrappers to /desenvolvimento
  assert.match(benchPage, /redirect\(/, '/bancada must redirect to /desenvolvimento');
  assert.match(benchPage, /buildBancadaRedirectUrl/, '/bancada must forward query params via buildBancadaRedirectUrl');
  assert.equal(benchPage.includes('useState(false)'), false, '/bancada must not keep local stop state');
  assert.match(layerPage, /redirect\(/, '/bancada/[camada] must redirect to /desenvolvimento');
  assert.match(layerPage, /buildBancadaRedirectUrl/, '/bancada/[camada] must forward run and layer params');
  assert.equal(layerPage.includes('useState(false)'), false, '/bancada/[camada] must not keep local stop state');

  // /desenvolvimento must sync ?run=, embed 8 active layers, collapse 5 unimplemented layers, and preserve owner gate + reject
  assert.match(devPage, /useSearchParams/, '/desenvolvimento must read ?run= and ?layer= from URL');
  assert.match(devPage, /params\.set\('run'/, '/desenvolvimento must sync selected run to ?run=<id>');
  assert.match(devPage, /implementedLayers\.map/, '/desenvolvimento must render the 8 backend-backed layers');
  assert.match(devPage, /unimplementedLayers\.map/, '/desenvolvimento must render the 5 unimplemented layers');
  assert.match(
    devPage,
    /<details className="development-unimplemented-disclosure">/,
    '/desenvolvimento must render unimplemented layers inside a collapsed <details> disclosure',
  );
  assert.ok(
    devPage.includes('Limites não implementados'),
    '/desenvolvimento must label the disclosure Limites não implementados',
  );
  assert.ok(
    devPage.includes('Interromper execução'),
    '/desenvolvimento must expose the persisted Interromper execução action',
  );
  assert.ok(
    devPage.includes("development/runs/' + effectiveSelected + '/halt"),
    '/desenvolvimento must wire Interromper execução to the backend halt endpoint',
  );
  assert.ok(
    devPage.includes('Rejeitar proposta'),
    '/desenvolvimento must keep the persisted Rejeitar proposta action',
  );
  assert.ok(
    devPage.includes("development/runs/' + effectiveSelected + '/reject"),
    '/desenvolvimento must wire Rejeitar proposta to the backend reject endpoint',
  );
  assert.match(devPage, /user\.data\?\.role === 'owner'/, '/desenvolvimento must preserve owner defense-in-depth check');
  assert.ok(
    devPage.includes('Esta bancada exige uma credencial de governança.'),
    '/desenvolvimento must display owner-only notice for direct visits',
  );

  const avaliacoesPage = readFileSync(join(appRoot, 'app/avaliacoes/page.tsx'), 'utf8');
  assert.match(
    avaliacoesPage,
    /const\s+accessState\s*=\s*resolveGovernanceAccessState\(\s*user\s*\)/,
    '/avaliacoes deve derivar o estado de acesso via resolveGovernanceAccessState(user)',
  );
  assert.match(
    avaliacoesPage,
    /const\s+owner\s*=\s*accessState\s*===\s*'ready'/,
    '/avaliacoes deve derivar acesso de owner a partir de accessState === \'ready\'',
  );
  assert.match(
    avaliacoesPage,
    /accessState\s*===\s*'forbidden'\s*\?\s*(?:<Notice>Esta avaliação exige uma credencial de governança\.<\/Notice>|<GovernanceAccessNotice\b)/,
    '/avaliacoes deve tratar explicitamente o estado forbidden impedindo renderização privilegiada para não-owners',
  );
});
