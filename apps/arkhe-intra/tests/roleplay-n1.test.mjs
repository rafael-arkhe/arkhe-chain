import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, sign } from 'node:crypto';
import {
  ROLEPLAY_N1_PROTOCOL,
  ROLEPLAY_APTITUDE_VERDICTS,
  computeScenarioManifestDigest,
  scenarioManifestSigningStatement,
  validateScenarioManifest,
  computeCapabilityReceiptDigest,
  capabilityReceiptSigningStatement,
  validateCapabilityEvaluationReceipt,
  assertCapabilityEvaluatorContract,
} from '../lib/roleplay-n1.mjs';
import { hash } from '../lib/evaluation-core.mjs';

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
