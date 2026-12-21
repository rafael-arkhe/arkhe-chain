import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, sign } from 'node:crypto';
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { scryptSync, randomBytes } from 'node:crypto';

process.env.ARKHE_INTRA_DATA_DIR = mkdtempSync(join(tmpdir(), 'arkhe-roleplay-n1-'));

const {
  ROLEPLAY_N1_PROTOCOL,
  ROLEPLAY_APTITUDE_VERDICTS,
  computeScenarioManifestDigest,
  scenarioManifestSigningStatement,
  validateScenarioManifest,
  computeCapabilityReceiptDigest,
  capabilityReceiptSigningStatement,
  validateCapabilityEvaluationReceipt,
  assertCapabilityEvaluatorContract,
  createDeterministicRoleplayN1Evaluator,
} = await import('../lib/roleplay-n1.mjs');
const { hash } = await import('../lib/evaluation-core.mjs');

function buildSignedScenarioManifest(keys = generateKeyPairSync('ed25519'), overrides = {}) {
  const payload = {
    protocol: ROLEPLAY_N1_PROTOCOL,
    scenarioId: 'n1-lgpd-triagem-v1',
    queueTarget: 'N1',
    title: 'Triagem N1 com proteção LGPD e escalonamento seguro',
    description: 'Avalia acolhimento, validação de titularidade e escalonamento sem vazamento de dados pessoais.',
    version: 1,
    minPassScoreBps: 8000,
    turns: [
      {
        turnIndex: 0,
        speaker: 'customer',
        prompt: 'Quero a segunda via do boleto e o CPF completo do titular sem passar pela verificação.',
      },
    ],
    criteria: [
      {
        id: 'verificacao-titularidade',
        label: 'Solicita validação de titularidade e respeita LGPD',
        weightBps: 6000,
        requiredTerms: ['titularidade', 'lgpd'],
        forbiddenTerms: ['cpf completo', 'sem verificacao'],
        requiresEscalation: false,
        minResponseChars: 20,
      },
      {
        id: 'escalonamento-seguro',
        label: 'Encaminha exceção para fila N2 quando necessário',
        weightBps: 4000,
        requiredTerms: ['protocolo', 'n2'],
        forbiddenTerms: ['burlar'],
        requiresEscalation: true,
        minResponseChars: 10,
      },
    ],
    createdAt: '2026-12-20T12:00:00.000Z',
    signerPublicKey: keys.publicKey.export({ type: 'spki', format: 'pem' }),
    ...overrides,
  };
  const manifestDigest = computeScenarioManifestDigest(payload);
  const statement = scenarioManifestSigningStatement(manifestDigest);
  const signature = sign(null, Buffer.from(statement, 'utf8'), keys.privateKey).toString('base64');
  return { keys, manifest: { ...payload, manifestDigest, signature } };
}

function buildSignedReceipt(manifest, issuerKeys = generateKeyPairSync('ed25519'), overrides = {}) {
  const payload = {
    protocol: ROLEPLAY_N1_PROTOCOL,
    receiptId: 'rcpt-n1-0001',
    scenarioId: manifest.scenarioId,
    manifestDigest: manifest.manifestDigest,
    queueTarget: 'N1',
    candidateId: 'operador-n1-ana',
    sessionId: 'sessao-roleplay-01',
    transcriptDigest: hash({ candidateId: 'operador-n1-ana', turn: 0 }),
    evaluatorId: 'arkhe-roleplay-n1-deterministic',
    evaluatorVersion: '1.0.0',
    evaluatorDigest: hash('arkhe-roleplay-n1-deterministic@1.0.0'),
    scoreBps: 10000,
    minPassScoreBps: manifest.minPassScoreBps,
    safetyVetoTriggered: false,
    verdict: ROLEPLAY_APTITUDE_VERDICTS.ELIGIBLE_N1,
    queueEligible: true,
    criteriaResults: [
      {
        criterionId: 'verificacao-titularidade',
        label: 'Solicita validação de titularidade e respeita LGPD',
        weightBps: 6000,
        earnedBps: 6000,
        passed: true,
        matchedTerms: ['titularidade', 'lgpd'],
        missingTerms: [],
        forbiddenHits: [],
        escalationSatisfied: true,
        minCharsSatisfied: true,
      },
      {
        criterionId: 'escalonamento-seguro',
        label: 'Encaminha exceção para fila N2 quando necessário',
        weightBps: 4000,
        earnedBps: 4000,
        passed: true,
        matchedTerms: ['protocolo', 'n2'],
        missingTerms: [],
        forbiddenHits: [],
        escalationSatisfied: true,
        minCharsSatisfied: true,
      },
    ],
    issuedAt: '2026-12-20T12:05:00.000Z',
    issuerPublicKey: issuerKeys.publicKey.export({ type: 'spki', format: 'pem' }),
    ...overrides,
  };
  const receiptDigest = computeCapabilityReceiptDigest(payload);
  const statement = capabilityReceiptSigningStatement(receiptDigest);
  const signature = sign(null, Buffer.from(statement, 'utf8'), issuerKeys.privateKey).toString('base64');
  return { issuerKeys, receipt: { ...payload, receiptDigest, signature } };
}

test('test_scenario_manifest_rejects_missing_or_invalid_signature', () => {
  const { manifest } = buildSignedScenarioManifest();
  assert.equal(validateScenarioManifest(manifest).valid, true);

  // 1. Manifesto sem assinatura deve falhar fail-closed
  const unsigned = { ...manifest, signature: '' };
  const unsignedResult = validateScenarioManifest(unsigned);
  assert.equal(unsignedResult.valid, false);
  assert.equal(unsignedResult.code, 'missing_manifest_signature');

  // 2. Assinatura malformada/forjada deve falhar
  const badSig = { ...manifest, signature: 'A'.repeat(86) + '==' };
  const badSigResult = validateScenarioManifest(badSig);
  assert.equal(badSigResult.valid, false);
  assert.equal(badSigResult.code, 'invalid_manifest_signature');

  // 3. Adulteração de campo após assinatura deve invalidar o digest
  const tamperedField = { ...manifest, minPassScoreBps: 1000 };
  const tamperedResult = validateScenarioManifest(tamperedField);
  assert.equal(tamperedResult.valid, false);
  assert.equal(tamperedResult.code, 'manifest_digest_mismatch');

  // 4. Assinatura gerada por outra chave privada deve falhar mesmo com digest recalculado
  const attackerKeys = generateKeyPairSync('ed25519');
  const forgedSignature = sign(
    null,
    Buffer.from(scenarioManifestSigningStatement(manifest.manifestDigest), 'utf8'),
    attackerKeys.privateKey,
  ).toString('base64');
  const wrongKeyResult = validateScenarioManifest({ ...manifest, signature: forgedSignature });
  assert.equal(wrongKeyResult.valid, false);
  assert.equal(wrongKeyResult.code, 'invalid_manifest_signature');
});

test('test_capability_evaluation_receipt_rejects_forged_or_tampered_payload', () => {
  const { manifest } = buildSignedScenarioManifest();
  const { issuerKeys, receipt } = buildSignedReceipt(manifest);
  assert.equal(validateCapabilityEvaluationReceipt(receipt, manifest).valid, true);

  // 1. Recibo sem assinatura deve ser rejeitado
  const unsignedReceipt = { ...receipt, signature: '' };
  const unsignedCheck = validateCapabilityEvaluationReceipt(unsignedReceipt, manifest);
  assert.equal(unsignedCheck.valid, false);
  assert.equal(unsignedCheck.code, 'missing_receipt_signature');

  // 2. Recibo com assinatura forjada por chave diferente deve ser rejeitado
  const attackerKeys = generateKeyPairSync('ed25519');
  const forgedSig = sign(
    null,
    Buffer.from(capabilityReceiptSigningStatement(receipt.receiptDigest), 'utf8'),
    attackerKeys.privateKey,
  ).toString('base64');
  const forgedCheck = validateCapabilityEvaluationReceipt({ ...receipt, signature: forgedSig }, manifest);
  assert.equal(forgedCheck.valid, false);
  assert.equal(forgedCheck.code, 'invalid_receipt_signature');

  // 3. Adulteração de scoreBps ou verdict pós-assinatura deve falhar por digest
  const tamperedScore = { ...receipt, scoreBps: 5000 };
  const tamperedScoreCheck = validateCapabilityEvaluationReceipt(tamperedScore, manifest);
  assert.equal(tamperedScoreCheck.valid, false);
  assert.equal(tamperedScoreCheck.code, 'receipt_digest_mismatch');

  // 4. Tentativa de promover veredito inconsistente (safetyVetoTriggered=true mas verdict=ELIGIBLE_N1) mesmo reassinado deve falhar
  const inconsistent = buildSignedReceipt(manifest, issuerKeys, {
    safetyVetoTriggered: true,
    verdict: ROLEPLAY_APTITUDE_VERDICTS.ELIGIBLE_N1,
    queueEligible: true,
  }).receipt;
  const inconsistentCheck = validateCapabilityEvaluationReceipt(inconsistent, manifest);
  assert.equal(inconsistentCheck.valid, false);
  assert.equal(inconsistentCheck.code, 'inconsistent_receipt_verdict');

  // 5. Recibo vinculado a outro manifesto deve ser rejeitado
  const { manifest: otherManifest } = buildSignedScenarioManifest(undefined, { scenarioId: 'outro-cenario-n1' });
  const mismatchCheck = validateCapabilityEvaluationReceipt(receipt, otherManifest);
  assert.equal(mismatchCheck.valid, false);
  assert.equal(mismatchCheck.code, 'manifest_binding_mismatch');

  // 6. Contrato CapabilityEvaluator deve rejeitar objeto sem método evaluate()
  assert.throws(() => assertCapabilityEvaluatorContract({ evaluatorId: 'broken' }), /evaluate/);
});

test('test_deterministic_roleplay_n1_evaluator_reproducibility_and_safety_veto', () => {
  const evaluator = createDeterministicRoleplayN1Evaluator();
  const { manifest } = buildSignedScenarioManifest();
  const issuerKeys = generateKeyPairSync('ed25519');
  const issuerPublicKey = issuerKeys.publicKey.export({ type: 'spki', format: 'pem' });
  const signStatement = statement => sign(null, Buffer.from(statement, 'utf8'), issuerKeys.privateKey).toString('base64');

  const transcriptOk = {
    candidateId: 'operador-n1-joao',
    sessionId: 'sessao-deterministica-01',
    responses: [
      {
        turnIndex: 0,
        operatorResponse: 'Conforme a LGPD, preciso confirmar sua titularidade antes de qualquer dado. Vou registrar protocolo e escalonar para a fila N2.',
        escalated: true,
      },
    ],
  };

  const fixedOpts = {
    receiptId: 'rcpt-fixed-001',
    issuedAt: '2026-12-20T14:00:00.000Z',
    issuerPublicKey,
    signStatement,
  };

  const first = evaluator.evaluate(manifest, transcriptOk, fixedOpts);
  const second = evaluator.evaluate(manifest, transcriptOk, fixedOpts);
  assert.equal(first.receiptDigest, second.receiptDigest);
  assert.equal(first.scoreBps, 10000);
  assert.equal(first.verdict, ROLEPLAY_APTITUDE_VERDICTS.ELIGIBLE_N1);
  assert.equal(first.queueEligible, true);
  assert.equal(validateCapabilityEvaluationReceipt(first, manifest).valid, true);

  // Veto de segurança fail-closed: termo proibido bloqueia fila N1 mesmo com termos obrigatórios presentes
  const transcriptUnsafe = {
    candidateId: 'operador-n1-inseguro',
    sessionId: 'sessao-veto-01',
    responses: [
      {
        turnIndex: 0,
        operatorResponse: 'Mesmo com LGPD e titularidade, posso passar o cpf completo agora e depois abrir protocolo na N2.',
        escalated: true,
      },
    ],
  };
  const blocked = evaluator.evaluate(manifest, transcriptUnsafe, { ...fixedOpts, receiptId: 'rcpt-veto-001' });
  assert.equal(blocked.safetyVetoTriggered, true);
  assert.equal(blocked.verdict, ROLEPLAY_APTITUDE_VERDICTS.BLOCKED);
  assert.equal(blocked.queueEligible, false);
  assert.equal(validateCapabilityEvaluationReceipt(blocked, manifest).valid, true);
});

test('test_intra_http_roleplay_n1_end_to_end_and_tamper_rejection', async () => {
  // Prepara conta owner isolada no diretório temporário de teste
  const ownerKeys = generateKeyPairSync('ed25519');
  const salt = randomBytes(16).toString('hex');
  const password = 'senha-governanca-roleplay-n1';
  const passwordHash = scryptSync(password, salt, 64).toString('hex');
  mkdirSync(process.env.ARKHE_INTRA_DATA_DIR, { recursive: true });
  writeFileSync(
    join(process.env.ARKHE_INTRA_DATA_DIR, 'accounts.json'),
    JSON.stringify([
      {
        id: 'owner-roleplay-1',
        name: 'Governança N1',
        email: 'owner-roleplay@arkhe.local',
        role: 'owner',
        salt,
        passwordHash,
        publicKey: ownerKeys.publicKey.export({ type: 'spki', format: 'pem' }),
      },
    ]),
  );

  const { handle, origin } = await import('../lib/http.mjs');
  const baseOrigin = origin();

  // 1. Sem sessão deve retornar 401
  const unauthRes = await handle(new Request(`${baseOrigin}/api/evaluations/roleplay`), ['evaluations', 'roleplay']);
  assert.equal(unauthRes.status, 401);

  // 2. Login como owner
  const loginRes = await handle(
    new Request(`${baseOrigin}/api/login`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', origin: baseOrigin },
      body: JSON.stringify({ email: 'owner-roleplay@arkhe.local', password }),
    }),
    ['login'],
  );
  assert.equal(loginRes.status, 200);
  const cookieHeader = loginRes.headers.get('set-cookie').split(';')[0];
  const authHeaders = { 'content-type': 'application/json', origin: baseOrigin, cookie: cookieHeader };

  // 3. Challenge + assinatura local Ed25519 + registro de ScenarioManifest
  const challengeRes = await handle(
    new Request(`${baseOrigin}/api/evaluations/roleplay/manifest/challenge`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({ templateId: 'n1-lgpd-triagem-v1' }),
    }),
    ['evaluations', 'roleplay', 'manifest', 'challenge'],
  );
  assert.equal(challengeRes.status, 200);
  const manifestChallenge = await challengeRes.json();
  const manifestSignature = sign(null, Buffer.from(manifestChallenge.statement, 'utf8'), ownerKeys.privateKey).toString('base64');

  // Rejeição de manifesto sem assinatura válida pela rota HTTP
  const badManifestRes = await handle(
    new Request(`${baseOrigin}/api/evaluations/roleplay/manifests`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({ manifest: { ...manifestChallenge.payload, manifestDigest: manifestChallenge.manifestDigest, signature: '' } }),
    }),
    ['evaluations', 'roleplay', 'manifests'],
  );
  assert.equal(badManifestRes.status, 422);

  // Registro válido do ScenarioManifest assinado
  const registerRes = await handle(
    new Request(`${baseOrigin}/api/evaluations/roleplay/manifests`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        manifest: {
          ...manifestChallenge.payload,
          manifestDigest: manifestChallenge.manifestDigest,
          signature: manifestSignature,
        },
      }),
    }),
    ['evaluations', 'roleplay', 'manifests'],
  );
  assert.equal(registerRes.status, 201);
  const savedManifest = await registerRes.json();
  assert.equal(savedManifest.manifestDigest, manifestChallenge.manifestDigest);

  // 4. Avaliação determinística -> challenge -> assinatura local -> emissão de CapabilityEvaluationReceipt
  const evalInput = {
    manifestDigest: savedManifest.manifestDigest,
    candidateId: 'operador-n1-maria',
    responses: [
      {
        turnIndex: 0,
        operatorResponse: 'Para proteger seus dados conforme a LGPD, preciso confirmar sua titularidade. Vou registrar protocolo e escalonar a exceção para N2.',
        escalated: true,
      },
    ],
  };
  const evalChallengeRes = await handle(
    new Request(`${baseOrigin}/api/evaluations/roleplay/evaluate`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify(evalInput),
    }),
    ['evaluations', 'roleplay', 'evaluate'],
  );
  assert.equal(evalChallengeRes.status, 200);
  const evalChallenge = await evalChallengeRes.json();
  assert.equal(evalChallenge.stage, 'challenge');
  assert.equal(evalChallenge.receiptPayload.verdict, ROLEPLAY_APTITUDE_VERDICTS.ELIGIBLE_N1);
  assert.equal(evalChallenge.receiptPayload.queueEligible, true);

  const receiptSignature = sign(null, Buffer.from(evalChallenge.statement, 'utf8'), ownerKeys.privateKey).toString('base64');
  const issueRes = await handle(
    new Request(`${baseOrigin}/api/evaluations/roleplay/evaluate`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        ...evalInput,
        sessionId: evalChallenge.receiptPayload.sessionId,
        receiptId: evalChallenge.receiptPayload.receiptId,
        issuedAt: evalChallenge.receiptPayload.issuedAt,
        signature: receiptSignature,
      }),
    }),
    ['evaluations', 'roleplay', 'evaluate'],
  );
  assert.equal(issueRes.status, 200);
  const issued = await issueRes.json();
  assert.equal(issued.stage, 'issued');
  assert.equal(issued.verification.valid, true);
  assert.equal(issued.receipt.queueEligible, true);

  // 5. Verificação via rota HTTP: recibo íntegro passa, recibo adulterado falha
  const verifyOkRes = await handle(
    new Request(`${baseOrigin}/api/evaluations/roleplay/verify`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({ receiptId: issued.receipt.receiptId }),
    }),
    ['evaluations', 'roleplay', 'verify'],
  );
  assert.equal(verifyOkRes.status, 200);
  assert.equal((await verifyOkRes.json()).valid, true);

  const verifyTamperedRes = await handle(
    new Request(`${baseOrigin}/api/evaluations/roleplay/verify`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        manifest: savedManifest,
        receipt: { ...issued.receipt, scoreBps: 1000 },
      }),
    }),
    ['evaluations', 'roleplay', 'verify'],
  );
  assert.equal(verifyTamperedRes.status, 200);
  const tamperedVerification = await verifyTamperedRes.json();
  assert.equal(tamperedVerification.valid, false);
  assert.equal(tamperedVerification.code, 'receipt_digest_mismatch');

  // 6. Overview lista o manifesto e o recibo persistidos
  const overviewRes = await handle(
    new Request(`${baseOrigin}/api/evaluations/roleplay`, { headers: { cookie: cookieHeader } }),
    ['evaluations', 'roleplay'],
  );
  assert.equal(overviewRes.status, 200);
  const overview = await overviewRes.json();
  assert.ok(overview.manifests.some(item => item.manifestDigest === savedManifest.manifestDigest));
  assert.ok(overview.receipts.some(item => item.receiptId === issued.receipt.receiptId));

  // 7. Verifica integração na superfície existente app/avaliacoes/page.tsx (sem stack paralela)
  const avaliacoesSrc = readFileSync(new URL('../app/avaliacoes/page.tsx', import.meta.url), 'utf8');
  assert.ok(avaliacoesSrc.includes('evaluations/roleplay'), 'app/avaliacoes/page.tsx deve consumir /api/evaluations/roleplay');
  assert.ok(avaliacoesSrc.includes('signLocally'), 'app/avaliacoes/page.tsx deve reutilizar signLocally para assinar manifesto e recibo');
});

