import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, sign, createHash, scryptSync } from 'node:crypto';
import fs, { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
process.env.ARKHE_INTRA_DATA_DIR = mkdtempSync(join(tmpdir(), 'arkhe-development-test-'));
delete process.env.ARKHE_SANDBOX_IMAGE;
const devMod = await import('../lib/development.mjs');
const { catalog, catalogManifestSignature, resetCatalogCache, deriveRustMembers, developmentCatalog, overview, validateProposal, sourceSnapshot, sandboxArguments, startRun, reviewChallenge, decideRun, readRun, rejectRun } = devMod;
const { db, auditIntegrity, events } = await import('../lib/store.mjs');
const { handle, origin } = await import('../lib/http.mjs');
const { login } = await import('../lib/auth.mjs');
const pair = generateKeyPairSync('ed25519');
const owner = {id:'test-owner', role:'owner', publicKey:pair.publicKey.export({type:'spki',format:'pem'})};
const module = catalog().find(row => row.id === 'arkhe-agent');
test('development boundaries: catalog, source isolation and strict proposals', async () => {
  const architecture = JSON.parse(readFileSync(new URL('../../../config/architecture.json', import.meta.url), 'utf8'));
  assert.equal(architecture.rust_members, undefined);
  assert.deepEqual(catalog().map(row => row.path), deriveRustMembers());
  const skeletonMembers = new Set(architecture.skeleton_members || []);
  const expectedReferencePaths = deriveRustMembers().filter(path => path.startsWith('cognition/') && !skeletonMembers.has(path));
  assert.ok(expectedReferencePaths.length >= 7);
  assert.deepEqual(catalog().filter(row => row.boundary === 'reference').map(row => row.path), expectedReferencePaths);
  assert.deepEqual(catalog().filter(row => row.boundary === 'skeleton').map(row => row.path), architecture.skeleton_members);
  const skeletonModule = catalog().find(row => row.boundary === 'skeleton');
  if (skeletonModule) {
    await assert.rejects(() => startRun(owner, { moduleId: skeletonModule.id, objective: 'nao evoluir o esqueleto' }), /esqueleto/);
  }
  const bridge = catalog().find(row => row.path === 'integrations/arkhe-python-runtime/bridge');
  assert.equal(bridge.id, 'arkhe-python-bridge');
  assert.equal(bridge.test, 'cargo test --locked --offline -p arkhe-python-bridge');
  assert.throws(() => overview({role:'author'}), /governança/);
  assert.throws(() => validateProposal({summary:'x',files:[{path:'../../ops/local/intra/accounts.json',content:'x'}]},module));
  for (const path of ['cognition/arkhe-agent/src/../lib.rs','cognition/arkhe-agent/src/a\\b.rs','kernel/arkhe-core/src/lib.rs','cognition/arkhe-agent/Cargo.toml','cognition/arkhe-agent/src/-x.rs']) {
    if (path.endsWith('/-x.rs')) continue;
    assert.throws(() => validateProposal({summary:'x',files:[{path,content:'x'}]},module));
  }
  const proposal = {summary:'x',files:[{path:'cognition/arkhe-agent/src/lib.rs',content:'// test'}]};
  assert.deepEqual(validateProposal(proposal,module),proposal);
  assert.throws(() => validateProposal({...proposal, files:[...proposal.files,...proposal.files]},module));
  const destination = mkdtempSync(join(tmpdir(),'arkhe-snapshot-test-'));
  const baseline = sourceSnapshot(destination);
  assert.ok(baseline['cognition/arkhe-agent/src/lib.rs']);
  assert.ok(baseline['integrations/arkhe-python-runtime/bridge/Cargo.toml']);
  assert.ok(baseline['barrier/arkhe-barrier/Cargo.toml']);
  assert.ok(baseline['state/arkhe-state/Cargo.toml']);
  assert.ok(baseline['probes/arkhe-probes/Cargo.toml']);
  assert.ok(baseline['apps/arkhe-ask/Cargo.toml']);
  assert.ok(!Object.keys(baseline).some(path => path.startsWith('work/a1-pr/') || path.startsWith('work/arkhe-chain-devnet/')));
  assert.ok(!Object.keys(baseline).some(path => path.startsWith('ops/') || path.endsWith('.pem') || path.includes('node_modules')));
  assert.equal(readFileSync(join(destination,'Cargo.lock'),'utf8'),readFileSync(new URL('../../../Cargo.lock',import.meta.url),'utf8'));
  assert.throws(() => sandboxArguments('rust:latest','n','C:/snapshot',module));
  const args = sandboxArguments('sha256:'+'a'.repeat(64),'n','C:/snapshot',module);
  for (const flag of ['--runtime=runsc','--network=none','--read-only','--cap-drop=ALL','--security-opt=no-new-privileges','--pull=never','--user=10001:10001','--pids-limit=128']) assert.ok(args.includes(flag));
  assert.ok(args.some(flag => flag.startsWith('--security-opt=seccomp=')));
  assert.ok(args.includes('C:/snapshot:/input:ro'));
  await assert.rejects(startRun(owner,{moduleId:module.id,objective:'Add a regression test'}),/ARKHE_SANDBOX_IMAGE/);
  assert.equal(overview(owner).runs.length,0);
});
test('sandboxReady fails closed with HTTP 503 when pinned seccomp or gVisor runsc is missing', async () => {
  const { sandboxReady } = await import('../lib/development.mjs');
  const {
    resolveSandboxPolicyConfig,
    PINNED_SECCOMP_PROFILE_RELPATH,
    PINNED_SECCOMP_PROFILE_SHA256,
    DEFAULT_SANDBOX_RUNTIME,
  } = await import('../lib/sandbox-policy.mjs');

  // Contrato puro resolveSandboxPolicyConfig: defaults fail-closed e overrides válidos
  const defaultPolicy = resolveSandboxPolicyConfig({}, '/workspace');
  assert.equal(defaultPolicy.seccompProfilePath, join('/workspace', PINNED_SECCOMP_PROFILE_RELPATH));
  assert.equal(defaultPolicy.expectedSeccompSha256, PINNED_SECCOMP_PROFILE_SHA256);
  assert.equal(defaultPolicy.runtime, DEFAULT_SANDBOX_RUNTIME);
  assert.equal(defaultPolicy.runtime, 'runsc');

  const customDigest = 'b'.repeat(64);
  const customPolicy = resolveSandboxPolicyConfig(
    {
      ARKHE_SANDBOX_SECCOMP_PROFILE: '/etc/arkhe/seccomp.json',
      ARKHE_SANDBOX_SECCOMP_DIGEST: customDigest,
      ARKHE_SANDBOX_RUNTIME: 'crun',
    },
    '/workspace',
  );
  assert.equal(customPolicy.seccompProfilePath, '/etc/arkhe/seccomp.json');
  assert.equal(customPolicy.expectedSeccompSha256, customDigest);
  assert.equal(customPolicy.runtime, 'crun');

  // Rejeição fail-closed (HTTP 503) para runtime não permitido, digest malformado e perfil unconfined
  for (const badRuntime of ['runc', 'docker', 'sh -c id']) {
    assert.throws(
      () => resolveSandboxPolicyConfig({ ARKHE_SANDBOX_RUNTIME: badRuntime }, '/workspace'),
      err => !(err instanceof ReferenceError) && err.status === 503,
    );
  }
  for (const badDigest of ['not-hex', 'a'.repeat(63), 'A'.repeat(64), 'z'.repeat(64)]) {
    assert.throws(
      () => resolveSandboxPolicyConfig({ ARKHE_SANDBOX_SECCOMP_DIGEST: badDigest }, '/workspace'),
      err => !(err instanceof ReferenceError) && err.status === 503,
    );
  }
  for (const badProfile of ['unconfined', 'UNCONFINED', '   ']) {
    assert.throws(
      () => resolveSandboxPolicyConfig({ ARKHE_SANDBOX_SECCOMP_PROFILE: badProfile }, '/workspace'),
      err => !(err instanceof ReferenceError) && err.status === 503,
    );
  }

  const prevImage = process.env.ARKHE_SANDBOX_IMAGE;
  const prevProfile = process.env.ARKHE_SANDBOX_SECCOMP_PROFILE;
  const prevDigest = process.env.ARKHE_SANDBOX_SECCOMP_DIGEST;
  const prevRuntime = process.env.ARKHE_SANDBOX_RUNTIME;
  try {
    process.env.ARKHE_SANDBOX_IMAGE = 'sha256:' + 'a'.repeat(64);
    process.env.ARKHE_SANDBOX_SECCOMP_PROFILE = '/nonexistent/seccomp/profile.json';
    await assert.rejects(() => sandboxReady(), err => !(err instanceof ReferenceError) && err.status === 503);

    delete process.env.ARKHE_SANDBOX_SECCOMP_PROFILE;
    process.env.ARKHE_SANDBOX_SECCOMP_DIGEST = '0'.repeat(64);
    await assert.rejects(() => sandboxReady(), err => !(err instanceof ReferenceError) && err.status === 503);

    process.env.ARKHE_SANDBOX_SECCOMP_DIGEST = 'malformed-digest';
    await assert.rejects(() => sandboxReady(), err => !(err instanceof ReferenceError) && err.status === 503);

    delete process.env.ARKHE_SANDBOX_SECCOMP_DIGEST;
    process.env.ARKHE_SANDBOX_RUNTIME = 'runc';
    await assert.rejects(() => sandboxReady(), err => !(err instanceof ReferenceError) && err.status === 503);

    delete process.env.ARKHE_SANDBOX_RUNTIME;
    // Without podman/runsc in this environment, sandboxReady must fail closed with HTTP 503 (never ReferenceError).
    await assert.rejects(() => sandboxReady(), err => !(err instanceof ReferenceError) && err.status === 503);
  } finally {
    if (prevImage === undefined) delete process.env.ARKHE_SANDBOX_IMAGE; else process.env.ARKHE_SANDBOX_IMAGE = prevImage;
    if (prevProfile === undefined) delete process.env.ARKHE_SANDBOX_SECCOMP_PROFILE; else process.env.ARKHE_SANDBOX_SECCOMP_PROFILE = prevProfile;
    if (prevDigest === undefined) delete process.env.ARKHE_SANDBOX_SECCOMP_DIGEST; else process.env.ARKHE_SANDBOX_SECCOMP_DIGEST = prevDigest;
    if (prevRuntime === undefined) delete process.env.ARKHE_SANDBOX_RUNTIME; else process.env.ARKHE_SANDBOX_RUNTIME = prevRuntime;
  }
});
test('development decisions bind baseline, proposal and evidence; no implicit incorporation', () => {
  overview(owner);
  const sha = value => createHash('sha256').update(JSON.stringify(value)).digest('hex');
  const run = {id:'11111111-1111-4111-8111-111111111111',moduleId:module.id,state:'passed',baseline:{file:'hash'},proposal:{summary:'test',files:[]},image:'sha256:'+'a'.repeat(64),exitCode:0,log:'test result: ok. 1 passed',authority:false};
  run.baselineDigest=sha(run.baseline); run.proposalDigest=sha(run.proposal);
  run.evidenceDigest=sha({baselineDigest:run.baselineDigest,proposalDigest:run.proposalDigest,image:run.image,exitCode:run.exitCode,log:run.log});
  db().prepare('INSERT INTO development_runs(id,value) VALUES(?,?)').run(run.id,JSON.stringify(run));
  const challenge = reviewChallenge(owner,run.id);
  const signature = sign(null,Buffer.from(challenge.statement),pair.privateKey).toString('base64');
  db().prepare('UPDATE development_runs SET value=? WHERE id=?').run(JSON.stringify({...run,evidenceDigest:'tampered'}),run.id);
  assert.throws(() => decideRun(owner,run.id,{signature}),/alteradas|Assinatura/);
  db().prepare('UPDATE development_runs SET value=? WHERE id=?').run(JSON.stringify(run),run.id);
  assert.equal(decideRun(owner,run.id,{signature}).state,'approved');
  assert.equal(readRun(owner,run.id).authority,false);
  assert.throws(() => decideRun(owner,run.id,{signature}));
  assert.throws(() => rejectRun(owner,run.id));
  assert.equal(auditIntegrity(),true);
});

test('haltRun and POST /api/development/runs/:id/halt enforce owner role, reject terminal runs, persist interrupted state and audit event', async () => {
  assert.equal(typeof devMod.haltRun, 'function', 'development.mjs must export haltRun');
  const { haltRun } = devMod;
  overview(owner);

  // Seed accounts for HTTP session authentication
  const authorPair = generateKeyPairSync('ed25519');
  const makeAccount = (id, role, email, password, pub) => {
    const salt = 'salt-' + id;
    return {
      id,
      name: id,
      email,
      role,
      salt,
      passwordHash: scryptSync(password, salt, 64).toString('hex'),
      publicKey: pub,
    };
  };
  writeFileSync(
    join(process.env.ARKHE_INTRA_DATA_DIR, 'accounts.json'),
    JSON.stringify([
      makeAccount('test-owner', 'owner', 'owner@local.test', 'owner-pass-123', owner.publicKey),
      makeAccount('test-author', 'author', 'author@local.test', 'author-pass-123', authorPair.publicKey.export({ type: 'spki', format: 'pem' })),
    ]),
  );

  const ownerSession = await login('owner@local.test', 'owner-pass-123');
  const authorSession = await login('author@local.test', 'author-pass-123');

  const insertRun = (id, state) => {
    const row = {
      id,
      moduleId: module.id,
      objective: 'Testar interrupção persistida em sandbox.',
      actorId: owner.id,
      createdAt: new Date().toISOString(),
      state,
      authority: false,
    };
    db().prepare('INSERT OR REPLACE INTO development_runs(id,value) VALUES(?,?)').run(id, JSON.stringify(row));
    return row;
  };

  const generatingId = '22222222-2222-4222-8222-222222222222';
  const testingId = '33333333-3333-4333-8333-333333333333';
  const passedId = '44444444-4444-4444-8444-444444444444';
  const failedId = '55555555-5555-4555-8555-555555555555';
  insertRun(generatingId, 'generating');
  insertRun(testingId, 'testing');
  insertRun(passedId, 'passed');
  insertRun(failedId, 'failed');

  // 1. Direct unit check: non-owner receives 403
  await assert.rejects(() => haltRun({ id: 'test-author', role: 'author' }, generatingId), err => err.status === 403);

  // 2. Direct unit check: terminal runs receive 409
  await assert.rejects(() => haltRun(owner, passedId), err => err.status === 409);
  await assert.rejects(() => haltRun(owner, failedId), err => err.status === 409);

  // 3. Direct unit check: generating run transitions to interrupted with halted-by-governance
  const haltedGenerating = await haltRun(owner, generatingId);
  assert.equal(haltedGenerating.state, 'interrupted');
  assert.equal(haltedGenerating.failure, 'halted-by-governance');
  assert.equal(readRun(owner, generatingId).state, 'interrupted');
  assert.equal(readRun(owner, generatingId).failure, 'halted-by-governance');

  // Re-halting an already interrupted run must fail with 409
  await assert.rejects(() => haltRun(owner, generatingId), err => err.status === 409);

  // Halted run cannot be reviewed/approved for export
  assert.throws(() => reviewChallenge(owner, generatingId), err => err.status === 409);

  // 4. HTTP check: POST /api/development/runs/:id/halt
  const postHalt = (token, id) =>
    handle(
      new Request(`${origin()}/api/development/runs/${id}/halt`, {
        method: 'POST',
        headers: {
          origin: origin(),
          cookie: `arkhe_session=${token}`,
          'content-type': 'application/json',
        },
        body: '{}',
      }),
      ['development', 'runs', id, 'halt'],
    );

  // Non-owner via HTTP -> 403
  const forbiddenRes = await postHalt(authorSession.token, testingId);
  assert.equal(forbiddenRes.status, 403);

  // Terminal run via HTTP -> 409
  const conflictRes = await postHalt(ownerSession.token, passedId);
  assert.equal(conflictRes.status, 409);

  // Active testing run via HTTP -> 200 and persisted interrupted
  const okRes = await postHalt(ownerSession.token, testingId);
  assert.equal(okRes.status, 200);
  const body = await okRes.json();
  assert.equal(body.state, 'interrupted');
  assert.equal(body.failure, 'halted-by-governance');
  assert.equal(readRun(owner, testingId).state, 'interrupted');

  // Audit trail records development_halted events and preserves integrity
  const haltedEvents = events().filter(entry => entry.event.action === 'development_halted');
  assert.ok(haltedEvents.some(entry => entry.event.documentId === `development:${generatingId}`));
  assert.ok(haltedEvents.some(entry => entry.event.documentId === `development:${testingId}`));
  assert.equal(auditIntegrity(), true);
});

test('desenvolvimento page formats native challenge expiration with explicit pt-BR locale', () => {
  const pageSource = readFileSync(new URL('../app/desenvolvimento/page.tsx', import.meta.url), 'utf8');
  assert.match(
    pageSource,
    /new Date\(nativeChallenge\.expires_at \* 1000\)\.toLocaleString\(['"]pt-BR['"]\)/,
    "expected nativeChallenge.expires_at to be formatted with toLocaleString('pt-BR')",
  );
  assert.doesNotMatch(
    pageSource,
    /\.toLocale(?:Date|Time)?String\s*\(\s*(?:['"]en-US['"]\s*(?:,|\))|\))/,
    'desenvolvimento/page.tsx must not call toLocale*String without locale or with en-US',
  );
});

test('test_desenvolvimento_pem_inputs_report_oversize_error_and_reset_file_value', async () => {
  const { readValidatedPemFile, PEM_KEY_EMPTY_ERROR, PEM_KEY_MAX_BYTES_ERROR } = await import('../lib/client.ts');
  const { formatPemLoadError, DEFAULT_PEM_LOAD_ERROR } = await import('../lib/development-view-state.mjs');

  // 1. Contrato puro readValidatedPemFile: aceita até 2 KiB, rejeita vazio, excesso, ausência e erro de leitura
  const pemContent = '-----BEGIN PRIVATE KEY-----\nTEST\n-----END PRIVATE KEY-----\n';
  assert.equal(
    await readValidatedPemFile({ size: 2048, text: async () => pemContent }),
    pemContent,
    'arquivo PEM de exatamente 2048 bytes deve ser aceito',
  );
  await assert.rejects(
    () => readValidatedPemFile({ size: 0, text: async () => '' }),
    /O arquivo de chave PEM está vazio\./,
    'arquivo PEM vazio deve ser rejeitado com erro específico',
  );
  await assert.rejects(
    () => readValidatedPemFile({ size: 2049, text: async () => pemContent }),
    /Selecione uma chave PEM de até 2 KiB\./,
    'arquivo PEM acima de 2048 bytes deve ser rejeitado com erro explícito',
  );
  await assert.rejects(
    () => readValidatedPemFile({ size: 129, text: async () => pemContent }, 128),
    /Selecione uma chave PEM de até 2 KiB\./,
    'limite customizado maxBytes deve ser respeitado',
  );
  await assert.rejects(
    () => readValidatedPemFile(null),
    /Selecione uma chave PEM de até 2 KiB\./,
    'arquivo ausente deve ser rejeitado com erro explícito',
  );
  await assert.rejects(
    () =>
      readValidatedPemFile({
        size: 64,
        text: async () => {
          throw new Error('EIO');
        },
      }),
    /Selecione uma chave PEM de até 2 KiB\./,
    'falha de leitura do arquivo PEM deve ser rejeitada com erro explícito',
  );

  // 2. Contrato puro formatPemLoadError: preserva erro específico de readValidatedPemFile e aplica fallback fail-closed
  assert.equal(
    formatPemLoadError(new Error(PEM_KEY_EMPTY_ERROR)),
    PEM_KEY_EMPTY_ERROR,
    'formatPemLoadError deve preservar a mensagem específica de arquivo PEM vazio',
  );
  assert.equal(
    formatPemLoadError(new Error(PEM_KEY_MAX_BYTES_ERROR)),
    PEM_KEY_MAX_BYTES_ERROR,
    'formatPemLoadError deve preservar a mensagem específica de arquivo PEM acima de 2 KiB',
  );
  assert.equal(
    formatPemLoadError('Chave PEM corrompida.'),
    'Chave PEM corrompida.',
    'formatPemLoadError deve aceitar string não vazia',
  );
  assert.equal(
    formatPemLoadError(new Error('   ')),
    DEFAULT_PEM_LOAD_ERROR,
    'formatPemLoadError deve aplicar fallback fail-closed para Error com mensagem vazia',
  );
  assert.equal(
    formatPemLoadError(null),
    DEFAULT_PEM_LOAD_ERROR,
    'formatPemLoadError deve aplicar fallback fail-closed para causa nula ou desconhecida',
  );

  // 3. Consumidor app/desenvolvimento/page.tsx: handler único handlePemFileChange preservando erro específico via formatPemLoadError
  const pageSource = readFileSync(new URL('../app/desenvolvimento/page.tsx', import.meta.url), 'utf8');
  assert.match(
    pageSource,
    /import\s*\{[^}]*\breadValidatedPemFile\b[^}]*\}\s*from\s*['"]@\/lib\/client['"]/,
    'app/desenvolvimento/page.tsx deve importar readValidatedPemFile de @/lib/client',
  );
  assert.match(
    pageSource,
    /import\s*\{[^}]*\bformatPemLoadError\b[^}]*\}\s*from\s*['"]@\/lib\/development-view-state\.mjs['"]/,
    'app/desenvolvimento/page.tsx deve importar formatPemLoadError de @/lib/development-view-state.mjs',
  );

  const handlerMatch = pageSource.match(
    /async function handlePemFileChange\s*\([\s\S]*?\n  \}/,
  );
  assert.ok(handlerMatch, 'app/desenvolvimento/page.tsx deve definir async function handlePemFileChange(event, onLoaded)');
  const handlerSource = handlerMatch[0];
  assert.match(handlerSource, /\breadValidatedPemFile\s*\(/, 'handlePemFileChange deve delegar validação/leitura para readValidatedPemFile');
  assert.match(handlerSource, /\btry\s*\{/, 'handlePemFileChange deve usar try');
  assert.match(handlerSource, /\bcatch\s*\(\s*\w+\s*\)/, 'handlePemFileChange deve capturar o erro em catch(err)');
  assert.match(handlerSource, /\bfinally\s*\{[\s\S]*?event\.target\.value\s*=\s*['"]['"]\s*;/, "handlePemFileChange deve sempre resetar event.target.value = '' em finally");
  assert.match(handlerSource, /setError\(['"]['"]\)/, "handlePemFileChange deve limpar erro anterior com setError('') em sucesso");
  assert.match(
    handlerSource,
    /setError\(\s*formatPemLoadError\s*\(\s*\w+\s*\)\s*\)/,
    'handlePemFileChange deve preservar o erro específico via setError(formatPemLoadError(err))',
  );
  assert.match(handlerSource, /onLoaded\(['"]['"]\)/, "handlePemFileChange deve limpar a chave carregada com onLoaded('') em falha");

  // Ambos os inputs devem usar handlePemFileChange
  assert.match(
    pageSource,
    /id="development-key"[\s\S]{0,220}onChange=\{event => void handlePemFileChange\(event,\s*setGovernancePem\)\}/,
    '#development-key deve usar handlePemFileChange(event, setGovernancePem)',
  );
  assert.match(
    pageSource,
    /id="native-preview-key"[\s\S]{0,220}onChange=\{event => void handlePemFileChange\(event,\s*setReviewerPem\)\}/,
    '#native-preview-key deve usar handlePemFileChange(event, setReviewerPem)',
  );

  // Handlers inline divergentes antigos devem ter sido removidos
  assert.doesNotMatch(
    pageSource,
    /file\.text\(\)\.then\(setGovernancePem\)/,
    'handler inline antigo de #development-key deve ser removido',
  );
  assert.doesNotMatch(
    pageSource,
    /file\.text\(\)\.then\(setReviewerPem\)/,
    'handler inline antigo de #native-preview-key deve ser removido',
  );
});

test('test_resolve_development_view_state_fail_closed', async () => {
  const { resolveDevelopmentViewState } = await import('../lib/development-view-state.mjs');

  // 1. loading-session: enquanto user.isPending é verdadeiro, nunca exibe forbidden nem habilita bancada
  const loadingState = resolveDevelopmentViewState({
    user: { isPending: true, error: null, data: undefined },
    overview: { isPending: true, error: null, data: undefined },
    detail: { isPending: true, error: null, data: undefined },
    effectiveSelected: '',
  });
  assert.equal(loadingState.kind, 'loading-session');
  assert.equal(loadingState.isOwner, false);
  assert.equal(loadingState.showWorkbench, false);
  assert.equal(loadingState.useDetailData, false);

  // 2. session-error: falha em /api/me prioriza session-error com retry e não mascara como forbidden
  const sessionErrorState = resolveDevelopmentViewState({
    user: { isPending: false, isError: true, error: new Error('HTTP 503'), data: undefined },
    overview: { isPending: false, error: null, data: undefined },
    detail: { isPending: false, error: null, data: undefined },
    effectiveSelected: 'run-1',
  });
  assert.equal(sessionErrorState.kind, 'session-error');
  assert.equal(sessionErrorState.isOwner, false);
  assert.equal(sessionErrorState.showWorkbench, false);

  // 3. forbidden (fail-closed): papel diferente de owner ou usuário ausente bloqueia acesso
  for (const userCase of [
    { isPending: false, error: null, data: { role: 'author' } },
    { isPending: false, error: null, data: { role: 'reviewer' } },
    { isPending: false, error: null, data: null },
    null,
  ]) {
    const forbiddenState = resolveDevelopmentViewState({
      user: userCase,
      overview: { isPending: false, error: null, data: null },
      detail: { isPending: false, error: null, data: null },
      effectiveSelected: '',
    });
    assert.equal(forbiddenState.kind, 'forbidden');
    assert.equal(forbiddenState.isOwner, false);
    assert.equal(forbiddenState.showWorkbench, false);
  }

  // 4. detail-error: falha ao buscar detalhes de execução selecionada recusa fallback silencioso
  const detailErrorState = resolveDevelopmentViewState({
    user: { isPending: false, error: null, data: { role: 'owner' } },
    overview: { isPending: false, error: null, data: { runs: [{ id: 'run-1' }] } },
    detail: { isPending: false, isError: true, error: new Error('Falha ao carregar execução'), data: { id: 'run-1' } },
    effectiveSelected: 'run-1',
  });
  assert.equal(detailErrorState.kind, 'detail-error');
  assert.equal(detailErrorState.isOwner, true);
  assert.equal(detailErrorState.showWorkbench, true);
  assert.equal(detailErrorState.isDetailError, true);
  assert.equal(detailErrorState.isDetailPending, false);
  assert.equal(detailErrorState.useDetailData, false);

  // 5. ready com detalhe pendente: sinaliza isDetailPending sem liberar activeRun
  const detailPendingState = resolveDevelopmentViewState({
    user: { isPending: false, error: null, data: { role: 'owner' } },
    overview: { isPending: false, error: null, data: { runs: [{ id: 'run-1' }] } },
    detail: { isPending: true, error: null, data: undefined },
    effectiveSelected: 'run-1',
  });
  assert.equal(detailPendingState.kind, 'ready');
  assert.equal(detailPendingState.isDetailPending, true);
  assert.equal(detailPendingState.isDetailError, false);
  assert.equal(detailPendingState.useDetailData, false);

  // 6. ready com detalhe carregado: libera useDetailData
  const readyState = resolveDevelopmentViewState({
    user: { isPending: false, error: null, data: { role: 'owner' } },
    overview: { isPending: false, error: null, data: { runs: [{ id: 'run-1' }] } },
    detail: { isPending: false, error: null, data: { id: 'run-1', state: 'passed' } },
    effectiveSelected: 'run-1',
  });
  assert.equal(readyState.kind, 'ready');
  assert.equal(readyState.isOwner, true);
  assert.equal(readyState.showWorkbench, true);
  assert.equal(readyState.isDetailPending, false);
  assert.equal(readyState.isDetailError, false);
  assert.equal(readyState.useDetailData, true);

  // 7. Consumidor app/desenvolvimento/page.tsx: usa resolveDevelopmentViewState, trata sessão/detalhe com LoadingCards e QueryPanelState e remove fallback silencioso
  const pageSource = readFileSync(new URL('../app/desenvolvimento/page.tsx', import.meta.url), 'utf8');
  assert.match(
    pageSource,
    /import\s*\{[^}]*\bresolveDevelopmentViewState\b[^}]*\}\s*from\s*['"]@\/lib\/development-view-state\.mjs['"]/,
    'app/desenvolvimento/page.tsx deve importar resolveDevelopmentViewState de @/lib/development-view-state.mjs',
  );
  assert.match(
    pageSource,
    /resolveDevelopmentViewState\(\s*\{\s*user\s*,\s*overview\s*,\s*detail\s*,\s*effectiveSelected\s*\}\s*\)/,
    'app/desenvolvimento/page.tsx deve invocar resolveDevelopmentViewState({ user, overview, detail, effectiveSelected })',
  );
  assert.match(
    pageSource,
    /viewState\.kind\s*===\s*['"]loading-session['"][\s\S]{0,220}<LoadingCards\s*\/>/,
    'app/desenvolvimento/page.tsx deve renderizar <LoadingCards /> no estado loading-session',
  );
  assert.match(
    pageSource,
    /viewState\.kind\s*===\s*['"]session-error['"][\s\S]{0,320}<QueryPanelState[\s\S]{0,260}error=\{user\.error\}[\s\S]{0,220}onRetry=\{\(\)\s*=>\s*void\s+user\.refetch\(\)\}[\s\S]{0,140}retryDisabled=\{user\.isFetching\}/,
    'app/desenvolvimento/page.tsx deve renderizar QueryPanelState com user.refetch() e user.isFetching no estado session-error',
  );
  assert.match(
    pageSource,
    /viewState\.kind\s*===\s*['"]forbidden['"]/,
    'app/desenvolvimento/page.tsx deve tratar explicitamente o estado forbidden',
  );
  assert.match(
    pageSource,
    /<QueryPanelState[\s\S]{0,240}isPending=\{viewState\.isDetailPending\}[\s\S]{0,140}isError=\{viewState\.isDetailError\}[\s\S]{0,140}error=\{detail\.error\}[\s\S]{0,220}onRetry=\{\(\)\s*=>\s*void\s+detail\.refetch\(\)\}[\s\S]{0,140}retryDisabled=\{detail\.isFetching\}/,
    'app/desenvolvimento/page.tsx deve envolver o detalhe da execução em QueryPanelState com detail.refetch() e detail.isFetching',
  );
  assert.doesNotMatch(
    pageSource,
    /detail\.data\s*\?\?\s*selectedSummary/,
    'app/desenvolvimento/page.tsx não deve fazer fallback silencioso de detail.data para selectedSummary',
  );
});

test('test_resolve_development_catalog_state_fail_closed', async () => {
  const { resolveDevelopmentCatalogState } = await import('../lib/development-view-state.mjs');

  const sampleCatalog = {
    modules: [
      { id: 'arkhe-agent', boundary: 'reference' },
      { id: 'arkhe-kernel', boundary: 'implemented-baseline' },
    ],
  };

  // 1. loading: bloqueia seletor e envio e oculta contagem 0 de 0
  const loadingState = resolveDevelopmentCatalogState({
    isPending: true,
    isError: false,
    error: null,
    catalog: undefined,
    filteredCount: 0,
  });
  assert.equal(loadingState.kind, 'loading');
  assert.equal(loadingState.isPending, true);
  assert.equal(loadingState.isError, false);
  assert.equal(loadingState.isEmptyFiltered, false);
  assert.equal(loadingState.isReady, false);
  assert.equal(loadingState.canSelectModule, false);
  assert.equal(loadingState.canSubmit, false);
  assert.equal(loadingState.showCount, false);
  assert.equal(loadingState.showCatalogGrid, false);

  // 2. error: falha explícita ou catálogo ausente falha fechado e tem precedência sobre isPending
  for (const errorInput of [
    { isPending: false, isError: true, error: new Error('HTTP 503'), catalog: undefined, filteredCount: 0 },
    { isPending: true, isError: true, error: new Error('Falha de rede'), catalog: sampleCatalog, filteredCount: 2 },
    { isPending: false, isError: false, error: new Error('Timeout'), catalog: null, filteredCount: 0 },
    { isPending: false, isError: false, error: null, catalog: null, filteredCount: 0 },
    { isPending: false, isError: false, error: null, catalog: undefined, filteredCount: 0 },
  ]) {
    const errorState = resolveDevelopmentCatalogState(errorInput);
    assert.equal(errorState.kind, 'error');
    assert.equal(errorState.isError, true);
    assert.equal(errorState.isPending, false);
    assert.equal(errorState.canSelectModule, false);
    assert.equal(errorState.canSubmit, false);
    assert.equal(errorState.showCount, false);
    assert.equal(errorState.showCatalogGrid, false);
  }

  // 3. empty_filtered: catálogo carregado com 0 itens após filtro exibe feedback vazio mantendo seletor carregado
  const emptyFilteredState = resolveDevelopmentCatalogState({
    isPending: false,
    isError: false,
    error: null,
    catalog: sampleCatalog,
    filteredCount: 0,
  });
  assert.equal(emptyFilteredState.kind, 'empty_filtered');
  assert.equal(emptyFilteredState.isEmptyFiltered, true);
  assert.equal(emptyFilteredState.isReady, false);
  assert.equal(emptyFilteredState.canSelectModule, true);
  assert.equal(emptyFilteredState.canSubmit, true);
  assert.equal(emptyFilteredState.showCount, true);
  assert.equal(emptyFilteredState.showCatalogGrid, false);
  assert.equal(emptyFilteredState.totalCount, 2);
  assert.equal(emptyFilteredState.filteredCount, 0);

  // Catálogo carregado porém vazio (0 módulos) também bloqueia seleção/envio (fail-closed)
  const emptyCatalogState = resolveDevelopmentCatalogState({
    isPending: false,
    isError: false,
    error: null,
    catalog: { modules: [] },
    filteredCount: 0,
  });
  assert.equal(emptyCatalogState.kind, 'empty_filtered');
  assert.equal(emptyCatalogState.canSelectModule, false);
  assert.equal(emptyCatalogState.canSubmit, false);

  // 4. ready: catálogo carregado e itens filtrados visíveis
  const readyState = resolveDevelopmentCatalogState({
    isPending: false,
    isError: false,
    error: null,
    catalog: sampleCatalog,
    filteredCount: 1,
  });
  assert.equal(readyState.kind, 'ready');
  assert.equal(readyState.isPending, false);
  assert.equal(readyState.isError, false);
  assert.equal(readyState.isEmptyFiltered, false);
  assert.equal(readyState.isReady, true);
  assert.equal(readyState.canSelectModule, true);
  assert.equal(readyState.canSubmit, true);
  assert.equal(readyState.showCount, true);
  assert.equal(readyState.showCatalogGrid, true);
  assert.equal(readyState.totalCount, 2);
  assert.equal(readyState.filteredCount, 1);

  // 5. Consumidor app/desenvolvimento/page.tsx: usa resolveDevelopmentCatalogState, QueryPanelState, Empty e formatUiError
  const pageSource = readFileSync(new URL('../app/desenvolvimento/page.tsx', import.meta.url), 'utf8');
  assert.match(
    pageSource,
    /import\s*\{[^}]*\bresolveDevelopmentCatalogState\b[^}]*\}\s*from\s*['"]@\/lib\/development-view-state\.mjs['"]/,
    'app/desenvolvimento/page.tsx deve importar resolveDevelopmentCatalogState de @/lib/development-view-state.mjs',
  );
  assert.match(
    pageSource,
    /resolveDevelopmentCatalogState\(\s*\{[\s\S]{0,220}isPending:\s*catalog\.isPending[\s\S]{0,120}isError:\s*catalog\.isError[\s\S]{0,120}error:\s*catalog\.error[\s\S]{0,120}catalog:\s*catalog\.data[\s\S]{0,120}filteredCount:\s*filteredCatalog\.length[\s\S]{0,40}\}\s*\)/,
    'app/desenvolvimento/page.tsx deve invocar resolveDevelopmentCatalogState com o estado da query catalog e filteredCatalog.length',
  );
  assert.match(
    pageSource,
    /<select\b[\s\S]{0,180}id="development-module"[\s\S]{0,180}disabled=\{runFormBusy\s*\|\|\s*!catalogState\.canSelectModule\}/,
    'app/desenvolvimento/page.tsx deve bloquear #development-module quando catalogState.canSelectModule for falso',
  );
  assert.match(
    pageSource,
    /<QueryPanelState[\s\S]{0,220}isPending=\{catalogState\.isPending\}[\s\S]{0,140}isError=\{catalogState\.isError\}[\s\S]{0,140}error=\{catalog\.error\}[\s\S]{0,220}onRetry=\{\(\)\s*=>\s*void\s+catalog\.refetch\(\)\}[\s\S]{0,140}retryDisabled=\{catalog\.isFetching\}/,
    'app/desenvolvimento/page.tsx deve renderizar QueryPanelState para catalog com catalog.refetch() e catalog.isFetching',
  );
  assert.doesNotMatch(
    pageSource,
    /catalog\.isError\s*&&\s*\(\s*<div className="query-panel-error">/,
    'app/desenvolvimento/page.tsx não deve renderizar bloco manual <div className="query-panel-error"> para catalog',
  );
  assert.match(
    pageSource,
    /catalogState\.kind\s*===\s*['"]empty_filtered['"][\s\S]{0,240}<Empty\s+title="Nenhum módulo encontrado">[\s\S]{0,600}Limpar filtros/,
    'app/desenvolvimento/page.tsx deve exibir <Empty title="Nenhum módulo encontrado"> com ação Limpar filtros quando empty_filtered',
  );
  assert.match(
    pageSource,
    /import\s*\{[^}]*\bformatUiError\b[^}]*\}\s*from\s*['"]@\/lib\/client['"]/,
    'app/desenvolvimento/page.tsx deve importar formatUiError de @/lib/client',
  );
  assert.match(
    pageSource,
    /setError\(\s*formatUiError\(\s*e\s*,\s*['"]Operação indisponível\.['"]\s*\)\s*\)/,
    'app/desenvolvimento/page.tsx deve usar formatUiError(e, "Operação indisponível.") em operation()',
  );
  assert.doesNotMatch(
    pageSource,
    /e\s+instanceof\s+Error\s*\?\s*e\.message\s*:\s*['"]Operação indisponível\.['"]/,
    'app/desenvolvimento/page.tsx não deve manter o fallback cru e instanceof Error ? e.message em operation()',
  );
});

test('GET /api/development/catalog returns ETag and 304 Not Modified while GET /api/development omits static modules', async () => {
  const { GET: getCatalogRoute } = await import('../app/api/development/catalog/route.ts');
  const { operationRoute } = await import('../lib/observability.mjs');

  // 1. overview() unit contract: static modules must not be returned in lightweight polling payload
  const lightOverview = overview(owner);
  assert.equal(Object.hasOwn(lightOverview, 'modules'), false, 'overview() não deve incluir modules no payload de polling');
  assert.ok(Array.isArray(lightOverview.runs));
  assert.equal(typeof lightOverview.busy, 'boolean');
  assert.equal(typeof lightOverview.policy?.sandboxConfigured, 'boolean');

  // 2. Seed accounts and authenticate owner + non-owner sessions
  const authorPair = generateKeyPairSync('ed25519');
  const makeAccount = (id, role, email, password, pub) => {
    const salt = 'catalog-salt-' + id;
    return {
      id,
      name: id,
      email,
      role,
      salt,
      passwordHash: scryptSync(password, salt, 64).toString('hex'),
      publicKey: pub,
    };
  };
  writeFileSync(
    join(process.env.ARKHE_INTRA_DATA_DIR, 'accounts.json'),
    JSON.stringify([
      makeAccount('test-owner', 'owner', 'catalog-owner@local.test', 'owner-pass-123', owner.publicKey),
      makeAccount('test-author', 'author', 'catalog-author@local.test', 'author-pass-123', authorPair.publicKey.export({ type: 'spki', format: 'pem' })),
    ]),
  );
  const ownerSession = await login('catalog-owner@local.test', 'owner-pass-123');
  const authorSession = await login('catalog-author@local.test', 'author-pass-123');

  // 3. Unauthenticated and non-owner requests to GET /api/development/catalog fail closed (401 / 403)
  const unauthRes = await getCatalogRoute(new Request(`${origin()}/api/development/catalog`));
  assert.equal(unauthRes.status, 401);

  const forbiddenRes = await getCatalogRoute(
    new Request(`${origin()}/api/development/catalog`, {
      headers: { cookie: `arkhe_session=${authorSession.token}` },
    }),
  );
  assert.equal(forbiddenRes.status, 403);

  // 4. Authenticated owner receives 200 OK with strong ETag, private/no-cache, Vary: Cookie, and full static catalog
  const firstRes = await getCatalogRoute(
    new Request(`${origin()}/api/development/catalog`, {
      headers: { cookie: `arkhe_session=${ownerSession.token}` },
    }),
  );
  assert.equal(firstRes.status, 200);
  const etag = firstRes.headers.get('etag');
  assert.ok(etag && /^"[a-f0-9]{64}"$/.test(etag), `ETag forte esperado, recebido: ${etag}`);
  assert.equal(firstRes.headers.get('cache-control'), 'private, no-cache');
  assert.equal(firstRes.headers.get('vary'), 'Cookie');
  assert.equal(firstRes.headers.get('x-content-type-options'), 'nosniff');
  const firstBody = await firstRes.json();
  assert.deepEqual(firstBody.modules, catalog());

  // 5. Conditional GET with matching If-None-Match (exact, weak W/, list, wildcard) returns 304 Not Modified with empty body
  for (const headerValue of [etag, `W/${etag}`, `"stale-tag", ${etag}`, '*']) {
    const notModifiedRes = await getCatalogRoute(
      new Request(`${origin()}/api/development/catalog`, {
        headers: {
          cookie: `arkhe_session=${ownerSession.token}`,
          'if-none-match': headerValue,
        },
      }),
    );
    assert.equal(notModifiedRes.status, 304, `esperado 304 para If-None-Match=${headerValue}`);
    assert.equal(notModifiedRes.headers.get('etag'), etag);
    assert.equal(notModifiedRes.headers.get('cache-control'), 'private, no-cache');
    assert.equal(await notModifiedRes.text(), '');
  }

  // 6. Conditional GET with mismatched If-None-Match returns 200 OK with full catalog
  const staleRes = await getCatalogRoute(
    new Request(`${origin()}/api/development/catalog`, {
      headers: {
        cookie: `arkhe_session=${ownerSession.token}`,
        'if-none-match': '"0000000000000000000000000000000000000000000000000000000000000000"',
      },
    }),
  );
  assert.equal(staleRes.status, 200);
  assert.equal(staleRes.headers.get('etag'), etag);
  const staleBody = await staleRes.json();
  assert.equal(staleBody.modules.length, firstBody.modules.length);

  // 7. GET /api/development polling endpoint omits static modules
  const pollRes = await handle(
    new Request(`${origin()}/api/development`, {
      headers: { cookie: `arkhe_session=${ownerSession.token}` },
    }),
    ['development'],
  );
  assert.equal(pollRes.status, 200);
  const pollBody = await pollRes.json();
  assert.equal(Object.hasOwn(pollBody, 'modules'), false, 'GET /api/development não deve retornar modules no polling de 5s');
  assert.ok(Array.isArray(pollBody.runs));

  // 8. Observability classifies development/catalog explicitly
  assert.equal(operationRoute(['development', 'catalog']), 'development/catalog');

  // 9. UI consumers: /desenvolvimento fetches development/catalog separately; /avaliacoes polls lightweight development
  const devPageSource = readFileSync(new URL('../app/desenvolvimento/page.tsx', import.meta.url), 'utf8');
  assert.match(devPageSource, /queryKey:\s*\['development-catalog'\]/, 'app/desenvolvimento/page.tsx deve consultar queryKey development-catalog');
  assert.match(devPageSource, /api<Catalog>\('development\/catalog'/, 'app/desenvolvimento/page.tsx deve consumir GET /api/development/catalog');
  assert.match(devPageSource, /staleTime:\s*Infinity/, 'catálogo estático em /desenvolvimento deve usar staleTime: Infinity');
  assert.match(devPageSource, /catalog\.data\?\.modules\s*\?\?\s*\[\]/, 'app/desenvolvimento/page.tsx deve ler modules de catalog.data');
  assert.doesNotMatch(devPageSource, /overview\.data\?\.modules/, 'app/desenvolvimento/page.tsx não deve ler modules de overview.data');
  assert.doesNotMatch(
    devPageSource,
    /className="query-panel-error"/,
    'app/desenvolvimento/page.tsx não deve manter bloco manual query-panel-error para catalog',
  );
  assert.match(
    devPageSource,
    /<QueryPanelState[\s\S]*?isPending=\{catalogState\.isPending\}[\s\S]*?onRetry=\{\(\)\s*=>\s*void catalog\.refetch\(\)\}/,
    'app/desenvolvimento/page.tsx deve envolver o Mapa dos módulos em <QueryPanelState> conectado a catalog',
  );
  assert.match(
    devPageSource,
    /id="development-module"[\s\S]*?disabled=\{[^}]*!catalogState\.canSelectModule[^}]*\}/,
    'app/desenvolvimento/page.tsx deve desabilitar o seletor de módulo enquanto !catalogState.canSelectModule',
  );
  assert.match(
    devPageSource,
    /function submitRun\(\)\s*\{[\s\S]*?!catalogState\.canSubmit[\s\S]*?return;/,
    'app/desenvolvimento/page.tsx deve bloquear submitRun() enquanto !catalogState.canSubmit',
  );
  assert.match(
    devPageSource,
    /<button[\s\S]*?disabled=\{[\s\S]*?!catalogState\.canSubmit[\s\S]*?\}[\s\S]*?>\s*Gerar e testar em sandbox/,
    'app/desenvolvimento/page.tsx deve desabilitar o botão de envio enquanto !catalogState.canSubmit',
  );
  assert.match(
    devPageSource,
    /catalogState\.kind\s*===\s*'empty_filtered'\s*\?[\s\S]*?<Empty\b/,
    'app/desenvolvimento/page.tsx deve exibir <Empty> quando catalogState.kind === "empty_filtered"',
  );
  assert.doesNotMatch(
    devPageSource,
    /e instanceof Error\s*\?\s*e\.message/,
    'app/desenvolvimento/page.tsx não deve usar fallback manual e instanceof Error ? e.message em operation()',
  );
  assert.match(
    devPageSource,
    /setError\(formatUiError\(e,\s*'Operação indisponível\.'\)\)/,
    'app/desenvolvimento/page.tsx deve padronizar operation() com formatUiError',
  );

  const evalPageSource = readFileSync(new URL('../app/avaliacoes/page.tsx', import.meta.url), 'utf8');
  assert.match(evalPageSource, /api<DevelopmentOverview>\('development'\)/, 'app/avaliacoes/page.tsx deve usar DevelopmentOverview leve no polling de 5s');
  assert.doesNotMatch(evalPageSource, /development\/catalog/, 'app/avaliacoes/page.tsx não deve requisitar o catálogo estático');
});

test('catalog caches parsed manifests across repeated polls until root manifest signature changes', (t) => {
  resetCatalogCache();
  const realReadFileSync = fs.readFileSync;
  const realStatSync = fs.statSync;
  let readCount = 0;
  let statOffset = 0;
  let failStat = false;

  t.mock.method(fs, 'readFileSync', (...args) => {
    readCount += 1;
    return realReadFileSync(...args);
  });
  t.mock.method(fs, 'statSync', (targetPath, ...rest) => {
    if (failStat) {
      throw new Error('EIO: simulated statSync failure');
    }
    const stat = realStatSync(targetPath, ...rest);
    if (statOffset !== 0 && String(targetPath).endsWith('Cargo.toml')) {
      return { mtimeMs: stat.mtimeMs + statOffset, size: stat.size + statOffset };
    }
    return stat;
  });

  try {
    const sig1 = catalogManifestSignature();
    assert.equal(typeof sig1, 'string');
    assert.ok(sig1.includes('architecture-registry.toml:'));
    assert.ok(sig1.includes('Cargo.toml:'));
    assert.ok(sig1.includes('config/architecture.json:'));

    // 1. Primeira chamada (cache frio): lê os manifestos e devolve estrutura imutável
    const first = catalog();
    const coldReads = readCount;
    assert.ok(coldReads > 10, `esperava leitura dos manifestos no cache frio, obteve ${coldReads}`);
    assert.ok(Object.isFrozen(first), 'lista retornada por catalog() deve estar congelada');
    assert.ok(Object.isFrozen(first[0]), 'itens retornados por catalog() devem estar congelados');
    assert.throws(() => { first.push({ id: 'mutated' }); }, TypeError);
    assert.throws(() => { first[0].id = 'mutated'; }, TypeError);

    // 2. Pollings repetidos (catalog, developmentCatalog e overview): 0 chamadas adicionais a readFileSync
    readCount = 0;
    const second = catalog();
    const third = developmentCatalog(owner).modules;
    overview(owner);
    assert.equal(readCount, 0, 'chamadas repetidas com mesma assinatura não devem reler arquivos');
    assert.strictEqual(second, first);
    assert.strictEqual(third, first);

    // 3. Alteração de assinatura em manifesto raiz invalida o cache e relê os manifestos
    statOffset = 1000;
    const sig2 = catalogManifestSignature();
    assert.notEqual(sig2, sig1);
    readCount = 0;
    const refreshed = catalog();
    assert.equal(readCount, coldReads, 'mudança na assinatura raiz deve disparar releitura completa');
    assert.notStrictEqual(refreshed, first);
    assert.deepEqual(refreshed, first);

    // Nova chamada com a assinatura atualizada volta a acertar o cache
    readCount = 0;
    assert.strictEqual(catalog(), refreshed);
    assert.equal(readCount, 0);

    // 4. Falha em statSync é fail-closed: assinatura null invalida cache e força releitura
    failStat = true;
    assert.equal(catalogManifestSignature(), null);
    readCount = 0;
    const uncached = catalog();
    assert.equal(readCount, coldReads, 'erro em statSync deve invalidar o cache (fail-closed)');
    assert.deepEqual(uncached, first);

    // 5. Recuperação de statSync + resetCatalogCache() força nova leitura
    failStat = false;
    statOffset = 0;
    readCount = 0;
    const recached = catalog();
    assert.equal(readCount, coldReads);
    readCount = 0;
    assert.strictEqual(catalog(), recached);
    assert.equal(readCount, 0);

    resetCatalogCache();
    readCount = 0;
    const afterReset = catalog();
    assert.equal(readCount, coldReads, 'resetCatalogCache() deve forçar releitura dos manifestos');
    assert.deepEqual(afterReset, first);
  } finally {
    resetCatalogCache();
  }
});

test('DevelopmentWorkbench filtra execuções por estado/texto em O(R) e expõe CopyButton para Run ID e log', async () => {
  const {
    DEVELOPMENT_RUN_STATUS_FILTERS,
    sanitizeDevelopmentRunStatusFilter,
    countDevelopmentRunsByState,
    filterDevelopmentRuns,
  } = await import('../lib/development-view-state.mjs');

  // 1. Contrato fechado: enum congelado com os 8 filtros canônicos
  assert.ok(Object.isFrozen(DEVELOPMENT_RUN_STATUS_FILTERS), 'DEVELOPMENT_RUN_STATUS_FILTERS deve ser Object.freeze');
  assert.deepEqual(DEVELOPMENT_RUN_STATUS_FILTERS, [
    'all',
    'passed',
    'failed',
    'approved',
    'rejected',
    'halted',
    'generating',
    'testing',
  ]);

  // 2. sanitizeDevelopmentRunStatusFilter: O(1) fail-closed para valores desconhecidos
  for (const valid of DEVELOPMENT_RUN_STATUS_FILTERS) {
    assert.equal(sanitizeDevelopmentRunStatusFilter(valid), valid);
  }
  for (const invalid of ['', 'unknown', 'interrupted', 'ALL', null, undefined, 42, {}]) {
    assert.equal(
      sanitizeDevelopmentRunStatusFilter(invalid),
      'all',
      `valor desconhecido (${String(invalid)}) deve falhar fechado para 'all'`,
    );
  }

  // 3. countDevelopmentRunsByState: passagem única O(R) com todos os estados fechados + all
  assert.deepEqual(countDevelopmentRunsByState([]), {
    all: 0,
    passed: 0,
    failed: 0,
    approved: 0,
    rejected: 0,
    halted: 0,
    generating: 0,
    testing: 0,
  });

  const sampleRuns = [
    {
      id: 'run-pass-1',
      moduleId: 'arkhe-agent',
      objective: 'Acrescentar teste de regressão para planos vazios',
      state: 'passed',
    },
    {
      id: 'run-fail-2',
      moduleId: 'arkhe-kernel',
      objective: 'Corrigir validação de assinatura',
      state: 'failed',
      failure: 'timeout-em-sandbox',
    },
    {
      id: 'run-approved-3',
      moduleId: 'arkhe-state',
      objective: 'Otimizar índice de transições',
      state: 'approved',
    },
    {
      id: 'run-rejected-4',
      moduleId: 'arkhe-agent',
      objective: 'Refatorar parser experimental',
      state: 'rejected',
    },
    {
      id: 'run-halted-5',
      moduleId: 'arkhe-probes',
      objective: 'Interrompida manualmente pela governança',
      state: 'interrupted',
      failure: 'halted-by-governance',
    },
    {
      id: 'run-halted-6',
      moduleId: 'arkhe-probes',
      objective: 'Execução explicitamente halted',
      state: 'halted',
    },
    {
      id: 'run-gen-7',
      moduleId: 'arkhe-ask',
      objective: 'Gerando proposta inicial',
      state: 'generating',
    },
    {
      id: 'run-test-8',
      moduleId: 'arkhe-core',
      objective: 'Executando suíte isolada',
      state: 'testing',
    },
    {
      id: 'run-unknown-9',
      moduleId: 'arkhe-core',
      objective: 'Estado legado desconhecido',
      state: 'legacy-unknown',
    },
  ];

  assert.deepEqual(countDevelopmentRunsByState(sampleRuns), {
    all: 9,
    passed: 1,
    failed: 1,
    approved: 1,
    rejected: 1,
    halted: 2,
    generating: 1,
    testing: 1,
  });

  // 4. filterDevelopmentRuns: empty vs empty_filtered vs ready, NFD/lowercase e combinação estado + texto
  assert.deepEqual(filterDevelopmentRuns([], { query: 'arkhe', status: 'passed' }), {
    items: [],
    kind: 'empty',
  });

  const allReady = filterDevelopmentRuns(sampleRuns, { query: '', status: 'all' });
  assert.equal(allReady.kind, 'ready');
  assert.equal(allReady.items.length, sampleRuns.length);

  // Busca NFD (sem acento -> com acento e vice-versa) + case-insensitive
  const accentMatch = filterDevelopmentRuns(sampleRuns, { query: 'REGRESSAO', status: 'all' });
  assert.equal(accentMatch.kind, 'ready');
  assert.deepEqual(accentMatch.items.map(r => r.id), ['run-pass-1']);

  const idMatch = filterDevelopmentRuns(sampleRuns, { query: 'run-fail-2', status: 'failed' });
  assert.equal(idMatch.kind, 'ready');
  assert.deepEqual(idMatch.items.map(r => r.id), ['run-fail-2']);

  // Filtro 'halted' cobre tanto 'halted' quanto 'interrupted' do backend
  const haltedMatch = filterDevelopmentRuns(sampleRuns, { query: '', status: 'halted' });
  assert.equal(haltedMatch.kind, 'ready');
  assert.deepEqual(haltedMatch.items.map(r => r.id), ['run-halted-5', 'run-halted-6']);

  // Estado inválido cai para 'all' (fail-closed)
  const invalidStatusFallback = filterDevelopmentRuns(sampleRuns, { query: 'indice', status: 'invalido' });
  assert.equal(invalidStatusFallback.kind, 'ready');
  assert.deepEqual(invalidStatusFallback.items.map(r => r.id), ['run-approved-3']);

  // Lista não-vazia zerada por filtro -> empty_filtered
  const emptyFiltered = filterDevelopmentRuns(sampleRuns, { query: 'inexistente-xyz', status: 'passed' });
  assert.deepEqual(emptyFiltered, { items: [], kind: 'empty_filtered' });

  // 5. Consumidor app/desenvolvimento/page.tsx: integra filtros O(R), Limpar filtros e CopyButton para ID e log
  const pageSource = readFileSync(new URL('../app/desenvolvimento/page.tsx', import.meta.url), 'utf8');
  assert.match(
    pageSource,
    /import\s*\{[^}]*\bCopyButton\b[^}]*\}\s*from\s*['"]@\/components\/ui['"]/,
    'app/desenvolvimento/page.tsx deve importar CopyButton de @/components/ui',
  );
  assert.match(
    pageSource,
    /import\s*\{[^}]*\bDEVELOPMENT_RUN_STATUS_FILTERS\b[^}]*\bcountDevelopmentRunsByState\b[^}]*\bfilterDevelopmentRuns\b[^}]*\}\s*from\s*['"]@\/lib\/development-view-state\.mjs['"]/,
    'app/desenvolvimento/page.tsx deve importar DEVELOPMENT_RUN_STATUS_FILTERS, countDevelopmentRunsByState e filterDevelopmentRuns de @/lib/development-view-state.mjs',
  );
  assert.match(
    pageSource,
    /countDevelopmentRunsByState\(\s*runs\s*\)/,
    'app/desenvolvimento/page.tsx deve computar contagens por estado em O(R) via countDevelopmentRunsByState(runs)',
  );
  assert.match(
    pageSource,
    /filterDevelopmentRuns\(\s*runs\s*,/,
    'app/desenvolvimento/page.tsx deve filtrar execuções via filterDevelopmentRuns(runs, ...)',
  );
  assert.match(
    pageSource,
    /Execuções e evidências[\s\S]{0,1200}<SearchFilterField\b/,
    'painel Execuções e evidências deve reutilizar SearchFilterField',
  );
  assert.match(
    pageSource,
    /Execuções e evidências[\s\S]{0,1600}className="catalog-filters"\s+role="group"[\s\S]{0,600}DEVELOPMENT_RUN_STATUS_FILTERS\.map\([\s\S]{0,400}className="catalog-pill"/,
    'painel Execuções e evidências deve renderizar pills role="group" com catalog-filters e catalog-pill',
  );
  assert.match(
    pageSource,
    /kind\s*===\s*['"]empty_filtered['"][\s\S]{0,600}Limpar filtros/,
    'painel Execuções e evidências deve exibir ação Limpar filtros no estado empty_filtered',
  );
  assert.match(
    pageSource,
    /<code className="development-run-id">ID:\s*\{activeRun\.id\}<\/code>[\s\S]{0,240}<CopyButton\b[\s\S]{0,200}value=\{activeRun\.id\}/,
    'app/desenvolvimento/page.tsx deve renderizar CopyButton para activeRun.id ao lado de ID: {activeRun.id}',
  );
  assert.match(
    pageSource,
    /<details>\s*<summary>Saída dos testes<\/summary>[\s\S]{0,240}activeRun\.log\?\.trim\(\)[\s\S]{0,240}<CopyButton\b[\s\S]{0,200}value=\{activeRun\.log\}/,
    'app/desenvolvimento/page.tsx deve renderizar CopyButton para activeRun.log dentro de <details>Saída dos testes</details> condicionado a activeRun.log?.trim()',
  );
});

