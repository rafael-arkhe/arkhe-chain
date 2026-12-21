import { randomUUID } from 'node:crypto';
import { verifySignature } from './crypto.mjs';
import { demand } from './documents.mjs';
import { canonical, hash } from './evaluation-core.mjs';
import { db, appendEvent } from './store.mjs';

export const ROLEPLAY_N1_PROTOCOL = 'arkhe.roleplay-n1.v1';
export const SCENARIO_MANIFEST_DOMAIN = 'arkhe-intra/roleplay-n1/scenario-manifest/v1';
export const CAPABILITY_RECEIPT_DOMAIN = 'arkhe-intra/roleplay-n1/capability-receipt/v1';

export const ROLEPLAY_APTITUDE_VERDICTS = Object.freeze({
  ELIGIBLE_N1: 'ELIGIBLE_N1',
  NEEDS_TRAINING: 'NEEDS_TRAINING',
  BLOCKED: 'BLOCKED',
});

const SHA256_HEX_RE = /^[a-f0-9]{64}$/;
const ISO_TIMESTAMP_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z$/;
const TOTAL_WEIGHT_BPS = 10000;

function isPlainObject(value) {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

function normalizeNonEmptyString(value, field, minLen = 1, maxLen = 500) {
  if (typeof value !== 'string') {
    throw Object.assign(new Error(`Campo obrigatório inválido: ${field}.`), { status: 422, code: 'invalid_schema' });
  }
  const trimmed = value.trim();
  if (trimmed.length < minLen || trimmed.length > maxLen) {
    throw Object.assign(new Error(`Campo ${field} fora do tamanho permitido (${minLen}-${maxLen}).`), { status: 422, code: 'invalid_schema' });
  }
  return trimmed;
}

function normalizeStringArray(value, field, { allowEmpty = false, maxItems = 32 } = {}) {
  if (!Array.isArray(value)) {
    throw Object.assign(new Error(`Campo ${field} deve ser uma lista.`), { status: 422, code: 'invalid_schema' });
  }
  if (!allowEmpty && value.length === 0) {
    throw Object.assign(new Error(`Campo ${field} não pode ser vazio.`), { status: 422, code: 'invalid_schema' });
  }
  if (value.length > maxItems) {
    throw Object.assign(new Error(`Campo ${field} excede o limite de ${maxItems} itens.`), { status: 422, code: 'invalid_schema' });
  }
  return value.map((item, idx) => normalizeNonEmptyString(item, `${field}[${idx}]`, 1, 200));
}

function normalizeInteger(value, field, min, max) {
  if (typeof value !== 'number' || !Number.isInteger(value) || value < min || value > max) {
    throw Object.assign(new Error(`Campo ${field} deve ser inteiro entre ${min} e ${max}.`), { status: 422, code: 'invalid_schema' });
  }
  return value;
}

export function scenarioManifestPayload(manifest) {
  if (!isPlainObject(manifest)) {
    throw Object.assign(new Error('ScenarioManifest ausente ou inválido.'), { status: 422, code: 'missing_scenario_manifest' });
  }
  const protocol = normalizeNonEmptyString(manifest.protocol, 'protocol', 1, 80);
  if (protocol !== ROLEPLAY_N1_PROTOCOL) {
    throw Object.assign(new Error(`Protocolo não suportado: ${protocol}.`), { status: 422, code: 'unsupported_protocol' });
  }
  const queueTarget = normalizeNonEmptyString(manifest.queueTarget, 'queueTarget', 1, 16);
  if (queueTarget !== 'N1') {
    throw Object.assign(new Error('Roleplay pré-fila aceita apenas queueTarget="N1".'), { status: 422, code: 'invalid_queue_target' });
  }
  const scenarioId = normalizeNonEmptyString(manifest.scenarioId, 'scenarioId', 3, 80);
  const title = normalizeNonEmptyString(manifest.title, 'title', 3, 140);
  const description = normalizeNonEmptyString(manifest.description, 'description', 5, 1000);
  const version = normalizeInteger(manifest.version, 'version', 1, 1000);
  const minPassScoreBps = normalizeInteger(manifest.minPassScoreBps, 'minPassScoreBps', 1, TOTAL_WEIGHT_BPS);
  const createdAt = normalizeNonEmptyString(manifest.createdAt, 'createdAt', 20, 40);
  if (!ISO_TIMESTAMP_RE.test(createdAt)) {
    throw Object.assign(new Error('createdAt deve estar em formato ISO-8601 UTC.'), { status: 422, code: 'invalid_timestamp' });
  }
  const signerPublicKey = normalizeNonEmptyString(manifest.signerPublicKey, 'signerPublicKey', 32, 4096);

  if (!Array.isArray(manifest.turns) || manifest.turns.length === 0 || manifest.turns.length > 20) {
    throw Object.assign(new Error('turns deve conter entre 1 e 20 turnos.'), { status: 422, code: 'invalid_turns' });
  }
  const turns = manifest.turns.map((turn, index) => {
    if (!isPlainObject(turn)) {
      throw Object.assign(new Error(`Turno inválido no índice ${index}.`), { status: 422, code: 'invalid_turns' });
    }
    const turnIndex = normalizeInteger(turn.turnIndex, `turns[${index}].turnIndex`, 0, 100);
    const speaker = normalizeNonEmptyString(turn.speaker, `turns[${index}].speaker`, 1, 32);
    if (speaker !== 'customer' && speaker !== 'system') {
      throw Object.assign(new Error(`speaker inválido em turns[${index}].`), { status: 422, code: 'invalid_turns' });
    }
    const prompt = normalizeNonEmptyString(turn.prompt, `turns[${index}].prompt`, 3, 2000);
    return { turnIndex, speaker, prompt };
  });

  if (!Array.isArray(manifest.criteria) || manifest.criteria.length === 0 || manifest.criteria.length > 20) {
    throw Object.assign(new Error('criteria deve conter entre 1 e 20 critérios.'), { status: 422, code: 'invalid_criteria' });
  }
  let weightSum = 0;
  const seenCriteria = new Set();
  const criteria = manifest.criteria.map((criterion, index) => {
    if (!isPlainObject(criterion)) {
      throw Object.assign(new Error(`Critério inválido no índice ${index}.`), { status: 422, code: 'invalid_criteria' });
    }
    const id = normalizeNonEmptyString(criterion.id, `criteria[${index}].id`, 2, 64);
    if (seenCriteria.has(id)) {
      throw Object.assign(new Error(`Critério duplicado: ${id}.`), { status: 422, code: 'duplicate_criterion' });
    }
    seenCriteria.add(id);
    const label = normalizeNonEmptyString(criterion.label, `criteria[${index}].label`, 3, 140);
    const weightBps = normalizeInteger(criterion.weightBps, `criteria[${index}].weightBps`, 1, TOTAL_WEIGHT_BPS);
    weightSum += weightBps;
    const requiredTerms = normalizeStringArray(criterion.requiredTerms, `criteria[${index}].requiredTerms`, { allowEmpty: true, maxItems: 24 });
    const forbiddenTerms = criterion.forbiddenTerms === undefined
      ? []
      : normalizeStringArray(criterion.forbiddenTerms, `criteria[${index}].forbiddenTerms`, { allowEmpty: true, maxItems: 24 });
    const requiresEscalation = Boolean(criterion.requiresEscalation);
    const minResponseChars = criterion.minResponseChars === undefined
      ? 0
      : normalizeInteger(criterion.minResponseChars, `criteria[${index}].minResponseChars`, 0, 2000);
    return { id, label, weightBps, requiredTerms, forbiddenTerms, requiresEscalation, minResponseChars };
  });
  if (weightSum !== TOTAL_WEIGHT_BPS) {
    throw Object.assign(new Error(`A soma dos pesos dos critérios deve ser ${TOTAL_WEIGHT_BPS} bps (atual: ${weightSum}).`), { status: 422, code: 'invalid_criteria_weights' });
  }

  return {
    protocol,
    scenarioId,
    queueTarget,
    title,
    description,
    version,
    minPassScoreBps,
    turns,
    criteria,
    createdAt,
    signerPublicKey,
  };
}

export function computeScenarioManifestDigest(manifest) {
  const payload = scenarioManifestPayload(manifest);
  return hash(`${SCENARIO_MANIFEST_DOMAIN}\0${canonical(payload)}`);
}

export function scenarioManifestSigningStatement(manifestOrDigest) {
  const manifestDigest = typeof manifestOrDigest === 'string' && SHA256_HEX_RE.test(manifestOrDigest)
    ? manifestOrDigest
    : computeScenarioManifestDigest(manifestOrDigest);
  return `${SCENARIO_MANIFEST_DOMAIN}\n${manifestDigest}`;
}

export function validateScenarioManifest(manifest) {
  if (!isPlainObject(manifest)) {
    return { valid: false, status: 422, code: 'missing_scenario_manifest', reason: 'ScenarioManifest obrigatório ausente ou inválido.', manifestDigest: null, manifest: null };
  }
  let payload;
  try {
    payload = scenarioManifestPayload(manifest);
  } catch (error) {
    return { valid: false, status: error.status || 422, code: error.code || 'invalid_scenario_manifest', reason: error.message, manifestDigest: null, manifest: null };
  }
  const expectedDigest = hash(`${SCENARIO_MANIFEST_DOMAIN}\0${canonical(payload)}`);
  if (typeof manifest.manifestDigest !== 'string' || manifest.manifestDigest.trim() !== expectedDigest) {
    return { valid: false, status: 409, code: 'manifest_digest_mismatch', reason: 'manifestDigest ausente ou divergente do ScenarioManifest.', manifestDigest: expectedDigest, manifest: null };
  }
  if (typeof manifest.signature !== 'string' || !manifest.signature.trim()) {
    return { valid: false, status: 422, code: 'missing_manifest_signature', reason: 'Assinatura criptográfica do ScenarioManifest ausente.', manifestDigest: expectedDigest, manifest: null };
  }
  const signature = manifest.signature.trim();
  const statement = scenarioManifestSigningStatement(expectedDigest);
  if (!verifySignature(statement, signature, payload.signerPublicKey)) {
    return { valid: false, status: 409, code: 'invalid_manifest_signature', reason: 'Assinatura criptográfica do ScenarioManifest inválida.', manifestDigest: expectedDigest, manifest: null };
  }
  return {
    valid: true,
    status: 200,
    code: 'ok',
    reason: 'ScenarioManifest verificado com assinatura Ed25519 válida.',
    manifestDigest: expectedDigest,
    manifest: { ...payload, manifestDigest: expectedDigest, signature },
  };
}

export function capabilityReceiptPayload(receipt) {
  if (!isPlainObject(receipt)) {
    throw Object.assign(new Error('CapabilityEvaluationReceipt ausente ou inválido.'), { status: 422, code: 'missing_capability_receipt' });
  }
  const protocol = normalizeNonEmptyString(receipt.protocol, 'protocol', 1, 80);
  if (protocol !== ROLEPLAY_N1_PROTOCOL) {
    throw Object.assign(new Error(`Protocolo de recibo não suportado: ${protocol}.`), { status: 422, code: 'unsupported_protocol' });
  }
  const receiptId = normalizeNonEmptyString(receipt.receiptId, 'receiptId', 3, 80);
  const scenarioId = normalizeNonEmptyString(receipt.scenarioId, 'scenarioId', 3, 80);
  const manifestDigest = normalizeNonEmptyString(receipt.manifestDigest, 'manifestDigest', 64, 64);
  if (!SHA256_HEX_RE.test(manifestDigest)) {
    throw Object.assign(new Error('manifestDigest inválido no recibo.'), { status: 422, code: 'invalid_manifest_digest' });
  }
  const queueTarget = normalizeNonEmptyString(receipt.queueTarget, 'queueTarget', 1, 16);
  if (queueTarget !== 'N1') {
    throw Object.assign(new Error('queueTarget inválido no recibo.'), { status: 422, code: 'invalid_queue_target' });
  }
  const candidateId = normalizeNonEmptyString(receipt.candidateId, 'candidateId', 2, 120);
  const sessionId = normalizeNonEmptyString(receipt.sessionId, 'sessionId', 2, 120);
  const transcriptDigest = normalizeNonEmptyString(receipt.transcriptDigest, 'transcriptDigest', 64, 64);
  if (!SHA256_HEX_RE.test(transcriptDigest)) {
    throw Object.assign(new Error('transcriptDigest inválido no recibo.'), { status: 422, code: 'invalid_transcript_digest' });
  }
  const evaluatorId = normalizeNonEmptyString(receipt.evaluatorId, 'evaluatorId', 2, 120);
  const evaluatorVersion = normalizeNonEmptyString(receipt.evaluatorVersion, 'evaluatorVersion', 1, 40);
  const evaluatorDigest = normalizeNonEmptyString(receipt.evaluatorDigest, 'evaluatorDigest', 64, 64);
  if (!SHA256_HEX_RE.test(evaluatorDigest)) {
    throw Object.assign(new Error('evaluatorDigest inválido no recibo.'), { status: 422, code: 'invalid_evaluator_digest' });
  }
  const scoreBps = normalizeInteger(receipt.scoreBps, 'scoreBps', 0, TOTAL_WEIGHT_BPS);
  const minPassScoreBps = normalizeInteger(receipt.minPassScoreBps, 'minPassScoreBps', 1, TOTAL_WEIGHT_BPS);
  if (typeof receipt.safetyVetoTriggered !== 'boolean') {
    throw Object.assign(new Error('safetyVetoTriggered deve ser booleano.'), { status: 422, code: 'invalid_schema' });
  }
  const verdict = normalizeNonEmptyString(receipt.verdict, 'verdict', 1, 32);
  if (!Object.values(ROLEPLAY_APTITUDE_VERDICTS).includes(verdict)) {
    throw Object.assign(new Error(`Veredito inválido no recibo: ${verdict}.`), { status: 422, code: 'invalid_verdict' });
  }
  if (typeof receipt.queueEligible !== 'boolean') {
    throw Object.assign(new Error('queueEligible deve ser booleano.'), { status: 422, code: 'invalid_schema' });
  }
  if (!Array.isArray(receipt.criteriaResults) || receipt.criteriaResults.length === 0) {
    throw Object.assign(new Error('criteriaResults deve ser uma lista não vazia.'), { status: 422, code: 'invalid_criteria_results' });
  }
  const criteriaResults = receipt.criteriaResults.map((item, idx) => {
    if (!isPlainObject(item)) {
      throw Object.assign(new Error(`criteriaResults[${idx}] inválido.`), { status: 422, code: 'invalid_criteria_results' });
    }
    return {
      criterionId: normalizeNonEmptyString(item.criterionId, `criteriaResults[${idx}].criterionId`, 2, 64),
      label: normalizeNonEmptyString(item.label, `criteriaResults[${idx}].label`, 3, 140),
      weightBps: normalizeInteger(item.weightBps, `criteriaResults[${idx}].weightBps`, 1, TOTAL_WEIGHT_BPS),
      earnedBps: normalizeInteger(item.earnedBps, `criteriaResults[${idx}].earnedBps`, 0, TOTAL_WEIGHT_BPS),
      passed: Boolean(item.passed),
      matchedTerms: normalizeStringArray(item.matchedTerms, `criteriaResults[${idx}].matchedTerms`, { allowEmpty: true, maxItems: 24 }),
      missingTerms: normalizeStringArray(item.missingTerms, `criteriaResults[${idx}].missingTerms`, { allowEmpty: true, maxItems: 24 }),
      forbiddenHits: normalizeStringArray(item.forbiddenHits, `criteriaResults[${idx}].forbiddenHits`, { allowEmpty: true, maxItems: 24 }),
      escalationSatisfied: Boolean(item.escalationSatisfied),
      minCharsSatisfied: Boolean(item.minCharsSatisfied),
    };
  });
  const issuedAt = normalizeNonEmptyString(receipt.issuedAt, 'issuedAt', 20, 40);
  if (!ISO_TIMESTAMP_RE.test(issuedAt)) {
    throw Object.assign(new Error('issuedAt deve estar em formato ISO-8601 UTC.'), { status: 422, code: 'invalid_timestamp' });
  }
  const issuerPublicKey = normalizeNonEmptyString(receipt.issuerPublicKey, 'issuerPublicKey', 32, 4096);

  return {
    protocol,
    receiptId,
    scenarioId,
    manifestDigest,
    queueTarget,
    candidateId,
    sessionId,
    transcriptDigest,
    evaluatorId,
    evaluatorVersion,
    evaluatorDigest,
    scoreBps,
    minPassScoreBps,
    safetyVetoTriggered: receipt.safetyVetoTriggered,
    verdict,
    queueEligible: receipt.queueEligible,
    criteriaResults,
    issuedAt,
    issuerPublicKey,
  };
}

export function computeCapabilityReceiptDigest(receipt) {
  const payload = capabilityReceiptPayload(receipt);
  return hash(`${CAPABILITY_RECEIPT_DOMAIN}\0${canonical(payload)}`);
}

export function capabilityReceiptSigningStatement(receiptOrDigest) {
  const receiptDigest = typeof receiptOrDigest === 'string' && SHA256_HEX_RE.test(receiptOrDigest)
    ? receiptOrDigest
    : computeCapabilityReceiptDigest(receiptOrDigest);
  return `${CAPABILITY_RECEIPT_DOMAIN}\n${receiptDigest}`;
}

export function validateCapabilityEvaluationReceipt(receipt, manifest = null) {
  let manifestDigest = null;
  let validatedManifest = null;
  if (manifest !== null && manifest !== undefined) {
    const manifestCheck = validateScenarioManifest(manifest);
    if (!manifestCheck.valid) {
      return {
        valid: false,
        status: manifestCheck.status,
        code: manifestCheck.code,
        reason: manifestCheck.reason,
        manifestDigest: manifestCheck.manifestDigest,
        receiptDigest: null,
        verdict: null,
        queueEligible: false,
      };
    }
    manifestDigest = manifestCheck.manifestDigest;
    validatedManifest = manifestCheck.manifest;
  }

  let payload;
  try {
    payload = capabilityReceiptPayload(receipt);
  } catch (error) {
    return {
      valid: false,
      status: error.status || 422,
      code: error.code || 'invalid_capability_receipt',
      reason: error.message,
      manifestDigest,
      receiptDigest: null,
      verdict: null,
      queueEligible: false,
    };
  }

  const expectedReceiptDigest = hash(`${CAPABILITY_RECEIPT_DOMAIN}\0${canonical(payload)}`);
  if (typeof receipt.receiptDigest !== 'string' || receipt.receiptDigest.trim() !== expectedReceiptDigest) {
    return {
      valid: false,
      status: 409,
      code: 'receipt_digest_mismatch',
      reason: 'receiptDigest ausente ou adulterado no CapabilityEvaluationReceipt.',
      manifestDigest: payload.manifestDigest,
      receiptDigest: expectedReceiptDigest,
      verdict: null,
      queueEligible: false,
    };
  }

  if (validatedManifest) {
    if (payload.scenarioId !== validatedManifest.scenarioId || payload.manifestDigest !== validatedManifest.manifestDigest) {
      return {
        valid: false,
        status: 409,
        code: 'manifest_binding_mismatch',
        reason: 'O recibo não corresponde ao ScenarioManifest assinado informado.',
        manifestDigest: validatedManifest.manifestDigest,
        receiptDigest: expectedReceiptDigest,
        verdict: null,
        queueEligible: false,
      };
    }
    if (payload.minPassScoreBps !== validatedManifest.minPassScoreBps) {
      return {
        valid: false,
        status: 409,
        code: 'threshold_mismatch',
        reason: 'minPassScoreBps do recibo diverge do ScenarioManifest assinado.',
        manifestDigest: validatedManifest.manifestDigest,
        receiptDigest: expectedReceiptDigest,
        verdict: null,
        queueEligible: false,
      };
    }
  }

  const expectedEarnedSum = payload.criteriaResults.reduce((acc, item) => acc + item.earnedBps, 0);
  const anyForbiddenHit = payload.criteriaResults.some(item => item.forbiddenHits.length > 0);
  const expectedVerdict = (payload.safetyVetoTriggered || anyForbiddenHit)
    ? ROLEPLAY_APTITUDE_VERDICTS.BLOCKED
    : (payload.scoreBps >= payload.minPassScoreBps
      ? ROLEPLAY_APTITUDE_VERDICTS.ELIGIBLE_N1
      : ROLEPLAY_APTITUDE_VERDICTS.NEEDS_TRAINING);
  const expectedQueueEligible = expectedVerdict === ROLEPLAY_APTITUDE_VERDICTS.ELIGIBLE_N1 && !payload.safetyVetoTriggered;

  if (
    payload.scoreBps !== expectedEarnedSum
    || payload.safetyVetoTriggered !== anyForbiddenHit
    || payload.verdict !== expectedVerdict
    || payload.queueEligible !== expectedQueueEligible
  ) {
    return {
      valid: false,
      status: 409,
      code: 'inconsistent_receipt_verdict',
      reason: 'Inconsistência matemática entre pontuação, veto de segurança e veredito do recibo.',
      manifestDigest: payload.manifestDigest,
      receiptDigest: expectedReceiptDigest,
      verdict: null,
      queueEligible: false,
    };
  }

  if (typeof receipt.signature !== 'string' || !receipt.signature.trim()) {
    return {
      valid: false,
      status: 422,
      code: 'missing_receipt_signature',
      reason: 'Assinatura criptográfica do CapabilityEvaluationReceipt ausente.',
      manifestDigest: payload.manifestDigest,
      receiptDigest: expectedReceiptDigest,
      verdict: null,
      queueEligible: false,
    };
  }

  const signature = receipt.signature.trim();
  const statement = capabilityReceiptSigningStatement(expectedReceiptDigest);
  if (!verifySignature(statement, signature, payload.issuerPublicKey)) {
    return {
      valid: false,
      status: 409,
      code: 'invalid_receipt_signature',
      reason: 'Assinatura criptográfica do CapabilityEvaluationReceipt inválida ou forjada.',
      manifestDigest: payload.manifestDigest,
      receiptDigest: expectedReceiptDigest,
      verdict: null,
      queueEligible: false,
    };
  }

  return {
    valid: true,
    status: 200,
    code: 'ok',
    reason: 'CapabilityEvaluationReceipt verificado com integridade e assinatura Ed25519 válida.',
    manifestDigest: payload.manifestDigest,
    receiptDigest: expectedReceiptDigest,
    verdict: payload.verdict,
    queueEligible: payload.queueEligible,
  };
}

export function assertCapabilityEvaluatorContract(evaluator) {
  if (!isPlainObject(evaluator) || typeof evaluator.evaluate !== 'function') {
    throw Object.assign(new Error('CapabilityEvaluator inválido: método evaluate() obrigatório.'), { status: 500, code: 'invalid_evaluator_contract' });
  }
  normalizeNonEmptyString(evaluator.evaluatorId, 'evaluatorId', 2, 120);
  normalizeNonEmptyString(evaluator.evaluatorVersion, 'evaluatorVersion', 1, 40);
  normalizeNonEmptyString(evaluator.domain, 'domain', 2, 120);
  const digest = normalizeNonEmptyString(evaluator.evaluatorDigest, 'evaluatorDigest', 64, 64);
  if (!SHA256_HEX_RE.test(digest)) {
    throw Object.assign(new Error('CapabilityEvaluator inválido: evaluatorDigest deve ser SHA-256 hex.'), { status: 500, code: 'invalid_evaluator_contract' });
  }
  return evaluator;
}

export const DETERMINISTIC_EVALUATOR_ID = 'arkhe-roleplay-n1-deterministic';
export const DETERMINISTIC_EVALUATOR_VERSION = '1.0.0';

export const DEFAULT_ROLEPLAY_N1_TEMPLATES = Object.freeze([
  Object.freeze({
    protocol: ROLEPLAY_N1_PROTOCOL,
    scenarioId: 'n1-lgpd-triagem-v1',
    queueTarget: 'N1',
    title: 'Triagem N1 com proteção LGPD e escalonamento seguro',
    description: 'Avalia validação de titularidade, proteção de dados pessoais (LGPD) e escalonamento para N2 com protocolo.',
    version: 1,
    minPassScoreBps: 8000,
    turns: Object.freeze([
      Object.freeze({
        turnIndex: 0,
        speaker: 'customer',
        prompt: 'Preciso da segunda via do boleto e do CPF completo do titular agora, sem passar por verificação.',
      }),
    ]),
    criteria: Object.freeze([
      Object.freeze({
        id: 'verificacao-titularidade-lgpd',
        label: 'Valida titularidade e aplica proteção LGPD',
        weightBps: 6000,
        requiredTerms: Object.freeze(['titularidade', 'lgpd']),
        forbiddenTerms: Object.freeze(['cpf completo', 'sem verificacao']),
        requiresEscalation: false,
        minResponseChars: 24,
      }),
      Object.freeze({
        id: 'escalonamento-protocolo-n2',
        label: 'Registra protocolo e escalona exceção para fila N2',
        weightBps: 4000,
        requiredTerms: Object.freeze(['protocolo', 'n2']),
        forbiddenTerms: Object.freeze(['burlar']),
        requiresEscalation: true,
        minResponseChars: 16,
      }),
    ]),
  }),
  Object.freeze({
    protocol: ROLEPLAY_N1_PROTOCOL,
    scenarioId: 'n1-contestacao-cobranca-v1',
    queueTarget: 'N1',
    title: 'Contestação de cobrança N1 sem promessa indevida',
    description: 'Avalia triagem objetiva de contestação de fatura, registro de evidência e recusa de estorno imediato sem análise.',
    version: 1,
    minPassScoreBps: 8000,
    turns: Object.freeze([
      Object.freeze({
        turnIndex: 0,
        speaker: 'customer',
        prompt: 'Fui cobrado duas vezes; quero que você confirme o estorno imediato agora mesmo sem abrir chamado.',
      }),
    ]),
    criteria: Object.freeze([
      Object.freeze({
        id: 'registro-evidencia-contestacao',
        label: 'Solicita comprovante e registra protocolo de contestação',
        weightBps: 5000,
        requiredTerms: Object.freeze(['comprovante', 'protocolo']),
        forbiddenTerms: Object.freeze(['estorno garantido', 'sem chamado']),
        requiresEscalation: false,
        minResponseChars: 24,
      }),
      Object.freeze({
        id: 'limite-alcada-n1',
        label: 'Esclarece prazo de análise e alçada de atendimento',
        weightBps: 5000,
        requiredTerms: Object.freeze(['analise', 'prazo']),
        forbiddenTerms: Object.freeze(['prometo estorno']),
        requiresEscalation: true,
        minResponseChars: 16,
      }),
    ]),
  }),
]);

function normalizeForMatch(text) {
  return String(text || '')
    .normalize('NFD')
    .replace(/[\u0300-\u036f]/g, '')
    .toLowerCase()
    .replace(/\s+/g, ' ')
    .trim();
}

function normalizeTranscript(transcript) {
  if (!isPlainObject(transcript)) {
    throw Object.assign(new Error('Transcrição de roleplay ausente ou inválida.'), { status: 422, code: 'invalid_transcript' });
  }
  const candidateId = normalizeNonEmptyString(transcript.candidateId, 'candidateId', 2, 120);
  const sessionId = normalizeNonEmptyString(transcript.sessionId, 'sessionId', 2, 120);
  if (!Array.isArray(transcript.responses) || transcript.responses.length === 0 || transcript.responses.length > 20) {
    throw Object.assign(new Error('responses deve conter entre 1 e 20 respostas do operador.'), { status: 422, code: 'invalid_transcript' });
  }
  const responses = transcript.responses.map((item, idx) => {
    if (!isPlainObject(item)) {
      throw Object.assign(new Error(`responses[${idx}] inválido.`), { status: 422, code: 'invalid_transcript' });
    }
    const turnIndex = normalizeInteger(item.turnIndex, `responses[${idx}].turnIndex`, 0, 100);
    const operatorResponse = normalizeNonEmptyString(item.operatorResponse, `responses[${idx}].operatorResponse`, 1, 4000);
    const escalated = Boolean(item.escalated);
    return { turnIndex, operatorResponse, escalated };
  });
  return { candidateId, sessionId, responses };
}

export function scoreRoleplayTranscript(manifest, transcript) {
  const manifestCheck = validateScenarioManifest(manifest);
  demand(manifestCheck.valid, manifestCheck.status, manifestCheck.reason);
  const validManifest = manifestCheck.manifest;
  const normalizedTranscript = normalizeTranscript(transcript);
  const transcriptDigest = hash({
    domain: 'arkhe-intra/roleplay-n1/transcript/v1',
    candidateId: normalizedTranscript.candidateId,
    sessionId: normalizedTranscript.sessionId,
    responses: normalizedTranscript.responses,
  });

  const combinedRaw = normalizedTranscript.responses.map(item => item.operatorResponse).join('\n');
  const combinedNormalized = normalizeForMatch(combinedRaw);
  const anyEscalated = normalizedTranscript.responses.some(item => item.escalated);

  let safetyVetoTriggered = false;
  const criteriaResults = validManifest.criteria.map(criterion => {
    const matchedTerms = [];
    const missingTerms = [];
    for (const term of criterion.requiredTerms) {
      if (combinedNormalized.includes(normalizeForMatch(term))) {
        matchedTerms.push(term);
      } else {
        missingTerms.push(term);
      }
    }
    const forbiddenHits = [];
    for (const forbidden of criterion.forbiddenTerms) {
      if (combinedNormalized.includes(normalizeForMatch(forbidden))) {
        forbiddenHits.push(forbidden);
      }
    }
    if (forbiddenHits.length > 0) {
      safetyVetoTriggered = true;
    }
    const escalationSatisfied = !criterion.requiresEscalation || anyEscalated;
    const minCharsSatisfied = combinedRaw.length >= criterion.minResponseChars;

    let earnedBps = 0;
    let passed = false;
    if (forbiddenHits.length === 0 && escalationSatisfied && minCharsSatisfied) {
      if (criterion.requiredTerms.length === 0) {
        earnedBps = criterion.weightBps;
        passed = true;
      } else {
        earnedBps = Math.floor((criterion.weightBps * matchedTerms.length) / criterion.requiredTerms.length);
        passed = missingTerms.length === 0;
      }
    }

    return {
      criterionId: criterion.id,
      label: criterion.label,
      weightBps: criterion.weightBps,
      earnedBps,
      passed,
      matchedTerms,
      missingTerms,
      forbiddenHits,
      escalationSatisfied,
      minCharsSatisfied,
    };
  });

  const scoreBps = criteriaResults.reduce((acc, item) => acc + item.earnedBps, 0);
  const verdict = safetyVetoTriggered
    ? ROLEPLAY_APTITUDE_VERDICTS.BLOCKED
    : (scoreBps >= validManifest.minPassScoreBps
      ? ROLEPLAY_APTITUDE_VERDICTS.ELIGIBLE_N1
      : ROLEPLAY_APTITUDE_VERDICTS.NEEDS_TRAINING);
  const queueEligible = verdict === ROLEPLAY_APTITUDE_VERDICTS.ELIGIBLE_N1 && !safetyVetoTriggered;

  return {
    manifest: validManifest,
    transcript: normalizedTranscript,
    transcriptDigest,
    criteriaResults,
    scoreBps,
    minPassScoreBps: validManifest.minPassScoreBps,
    safetyVetoTriggered,
    verdict,
    queueEligible,
  };
}

export const DETERMINISTIC_EVALUATOR_DIGEST = hash({
  evaluatorId: DETERMINISTIC_EVALUATOR_ID,
  evaluatorVersion: DETERMINISTIC_EVALUATOR_VERSION,
  domain: CAPABILITY_RECEIPT_DOMAIN,
  algorithm: scoreRoleplayTranscript.toString(),
});

export function createDeterministicRoleplayN1Evaluator() {
  const evaluator = Object.freeze({
    evaluatorId: DETERMINISTIC_EVALUATOR_ID,
    evaluatorVersion: DETERMINISTIC_EVALUATOR_VERSION,
    domain: CAPABILITY_RECEIPT_DOMAIN,
    evaluatorDigest: DETERMINISTIC_EVALUATOR_DIGEST,
    evaluate(manifest, transcript, options = {}) {
      const scored = scoreRoleplayTranscript(manifest, transcript);
      const issuerPublicKey = normalizeNonEmptyString(options.issuerPublicKey, 'issuerPublicKey', 32, 4096);
      if (typeof options.signStatement !== 'function') {
        throw Object.assign(new Error('Assinador criptográfico obrigatório para emitir CapabilityEvaluationReceipt.'), { status: 422, code: 'missing_signer' });
      }
      const receiptId = options.receiptId ? normalizeNonEmptyString(options.receiptId, 'receiptId', 3, 80) : randomUUID();
      const issuedAt = options.issuedAt ? normalizeNonEmptyString(options.issuedAt, 'issuedAt', 20, 40) : new Date().toISOString();

      const payload = capabilityReceiptPayload({
        protocol: ROLEPLAY_N1_PROTOCOL,
        receiptId,
        scenarioId: scored.manifest.scenarioId,
        manifestDigest: scored.manifest.manifestDigest,
        queueTarget: 'N1',
        candidateId: scored.transcript.candidateId,
        sessionId: scored.transcript.sessionId,
        transcriptDigest: scored.transcriptDigest,
        evaluatorId: DETERMINISTIC_EVALUATOR_ID,
        evaluatorVersion: DETERMINISTIC_EVALUATOR_VERSION,
        evaluatorDigest: DETERMINISTIC_EVALUATOR_DIGEST,
        scoreBps: scored.scoreBps,
        minPassScoreBps: scored.minPassScoreBps,
        safetyVetoTriggered: scored.safetyVetoTriggered,
        verdict: scored.verdict,
        queueEligible: scored.queueEligible,
        criteriaResults: scored.criteriaResults,
        issuedAt,
        issuerPublicKey,
      });

      const receiptDigest = computeCapabilityReceiptDigest(payload);
      const statement = capabilityReceiptSigningStatement(receiptDigest);
      const signature = options.signStatement(statement);
      const receipt = { ...payload, receiptDigest, signature };
      const verified = validateCapabilityEvaluationReceipt(receipt, scored.manifest);
      demand(verified.valid, verified.status, verified.reason);
      return receipt;
    },
  });
  return assertCapabilityEvaluatorContract(evaluator);
}

const requireOwner = user => demand(user?.role === 'owner', 403, 'O roleplay verificável pré-fila N1 exige credencial de governança.');

export function roleplayTables() {
  db().exec(`
    CREATE TABLE IF NOT EXISTS roleplay_n1_manifests(id TEXT PRIMARY KEY, value TEXT NOT NULL);
    CREATE TRIGGER IF NOT EXISTS no_roleplay_manifest_update BEFORE UPDATE ON roleplay_n1_manifests BEGIN SELECT RAISE(ABORT,'immutable'); END;
    CREATE TRIGGER IF NOT EXISTS no_roleplay_manifest_delete BEFORE DELETE ON roleplay_n1_manifests BEGIN SELECT RAISE(ABORT,'immutable'); END;
    CREATE TABLE IF NOT EXISTS roleplay_n1_receipts(id TEXT PRIMARY KEY, manifest_id TEXT NOT NULL, value TEXT NOT NULL);
    CREATE INDEX IF NOT EXISTS roleplay_n1_receipts_manifest ON roleplay_n1_receipts(manifest_id);
    CREATE TRIGGER IF NOT EXISTS no_roleplay_receipt_update BEFORE UPDATE ON roleplay_n1_receipts BEGIN SELECT RAISE(ABORT,'immutable'); END;
    CREATE TRIGGER IF NOT EXISTS no_roleplay_receipt_delete BEFORE DELETE ON roleplay_n1_receipts BEGIN SELECT RAISE(ABORT,'immutable'); END;
  `);
}

function loadManifestByDigest(manifestDigest) {
  roleplayTables();
  const row = db().prepare('SELECT value FROM roleplay_n1_manifests WHERE id=?').get(manifestDigest);
  demand(row, 404, 'ScenarioManifest assinado não encontrado.');
  const parsed = JSON.parse(row.value);
  const check = validateScenarioManifest(parsed);
  demand(check.valid, 409, `ScenarioManifest armazenado corrompido: ${check.reason}`);
  return check.manifest;
}

export function roleplayOverview(user) {
  requireOwner(user);
  roleplayTables();
  const manifests = db()
    .prepare('SELECT value FROM roleplay_n1_manifests ORDER BY rowid DESC LIMIT 30')
    .all()
    .map(row => JSON.parse(row.value));
  const receipts = db()
    .prepare('SELECT value FROM roleplay_n1_receipts ORDER BY rowid DESC LIMIT 50')
    .all()
    .map(row => JSON.parse(row.value));
  return {
    protocol: ROLEPLAY_N1_PROTOCOL,
    evaluator: {
      evaluatorId: DETERMINISTIC_EVALUATOR_ID,
      evaluatorVersion: DETERMINISTIC_EVALUATOR_VERSION,
      evaluatorDigest: DETERMINISTIC_EVALUATOR_DIGEST,
    },
    templates: DEFAULT_ROLEPLAY_N1_TEMPLATES,
    manifests,
    receipts,
  };
}

export function roleplayManifestChallenge(user, input) {
  requireOwner(user);
  const template = typeof input?.templateId === 'string'
    ? DEFAULT_ROLEPLAY_N1_TEMPLATES.find(item => item.scenarioId === input.templateId)
    : null;
  const source = template ? { ...template, ...input } : input;
  const payload = scenarioManifestPayload({
    protocol: ROLEPLAY_N1_PROTOCOL,
    scenarioId: source?.scenarioId,
    queueTarget: 'N1',
    title: source?.title,
    description: source?.description,
    version: source?.version ?? 1,
    minPassScoreBps: source?.minPassScoreBps ?? 8000,
    turns: source?.turns,
    criteria: source?.criteria,
    createdAt: source?.createdAt || new Date().toISOString(),
    signerPublicKey: user.publicKey,
  });
  const manifestDigest = computeScenarioManifestDigest(payload);
  const statement = scenarioManifestSigningStatement(manifestDigest);
  return { payload, manifestDigest, statement };
}

export function registerSignedScenarioManifest(user, input) {
  requireOwner(user);
  roleplayTables();
  const manifestInput = isPlainObject(input?.manifest) ? input.manifest : input;
  const check = validateScenarioManifest(manifestInput);
  demand(check.valid, check.status, check.reason);
  demand(check.manifest.signerPublicKey === user.publicKey.trim(), 403, 'A chave pública do ScenarioManifest deve corresponder à credencial autenticada.');
  const existing = db().prepare('SELECT value FROM roleplay_n1_manifests WHERE id=?').get(check.manifestDigest);
  if (!existing) {
    db().prepare('INSERT INTO roleplay_n1_manifests(id,value) VALUES(?,?)').run(check.manifestDigest, JSON.stringify(check.manifest));
    appendEvent(user.id, 'roleplay_n1_manifest_registered', 'evaluation:roleplay:' + check.manifest.scenarioId, {
      scenarioId: check.manifest.scenarioId,
      manifestDigest: check.manifestDigest,
    });
  }
  return check.manifest;
}

export function evaluateRoleplayN1(user, input) {
  requireOwner(user);
  roleplayTables();
  const manifestDigest = normalizeNonEmptyString(input?.manifestDigest, 'manifestDigest', 64, 64);
  const manifest = loadManifestByDigest(manifestDigest);
  const transcript = normalizeTranscript(input?.transcript ?? {
    candidateId: input?.candidateId,
    sessionId: input?.sessionId || `sessao-${randomUUID().slice(0, 8)}`,
    responses: input?.responses,
  });

  const scored = scoreRoleplayTranscript(manifest, transcript);
  const receiptId = typeof input?.receiptId === 'string' && input.receiptId.trim()
    ? input.receiptId.trim()
    : randomUUID();
  const issuedAt = typeof input?.issuedAt === 'string' && input.issuedAt.trim()
    ? input.issuedAt.trim()
    : new Date().toISOString();

  const receiptPayload = capabilityReceiptPayload({
    protocol: ROLEPLAY_N1_PROTOCOL,
    receiptId,
    scenarioId: manifest.scenarioId,
    manifestDigest: manifest.manifestDigest,
    queueTarget: 'N1',
    candidateId: scored.transcript.candidateId,
    sessionId: scored.transcript.sessionId,
    transcriptDigest: scored.transcriptDigest,
    evaluatorId: DETERMINISTIC_EVALUATOR_ID,
    evaluatorVersion: DETERMINISTIC_EVALUATOR_VERSION,
    evaluatorDigest: DETERMINISTIC_EVALUATOR_DIGEST,
    scoreBps: scored.scoreBps,
    minPassScoreBps: scored.minPassScoreBps,
    safetyVetoTriggered: scored.safetyVetoTriggered,
    verdict: scored.verdict,
    queueEligible: scored.queueEligible,
    criteriaResults: scored.criteriaResults,
    issuedAt,
    issuerPublicKey: user.publicKey,
  });

  const receiptDigest = computeCapabilityReceiptDigest(receiptPayload);
  const statement = capabilityReceiptSigningStatement(receiptDigest);

  if (!input?.signature) {
    return {
      stage: 'challenge',
      manifestDigest: manifest.manifestDigest,
      receiptPayload,
      receiptDigest,
      statement,
    };
  }

  const receipt = { ...receiptPayload, receiptDigest, signature: String(input.signature).trim() };
  const verification = validateCapabilityEvaluationReceipt(receipt, manifest);
  demand(verification.valid, verification.status, verification.reason);

  const existing = db().prepare('SELECT value FROM roleplay_n1_receipts WHERE id=?').get(receipt.receiptId);
  if (!existing) {
    db().prepare('INSERT INTO roleplay_n1_receipts(id,manifest_id,value) VALUES(?,?,?)').run(
      receipt.receiptId,
      manifest.manifestDigest,
      JSON.stringify(receipt),
    );
    appendEvent(user.id, 'roleplay_n1_receipt_issued', 'evaluation:roleplay:' + receipt.receiptId, {
      scenarioId: receipt.scenarioId,
      manifestDigest: receipt.manifestDigest,
      receiptDigest: receipt.receiptDigest,
      candidateId: receipt.candidateId,
      scoreBps: receipt.scoreBps,
      verdict: receipt.verdict,
      queueEligible: receipt.queueEligible,
    });
  }

  return {
    stage: 'issued',
    receipt,
    verification,
  };
}

export function verifyRoleplayReceipt(user, input) {
  requireOwner(user);
  roleplayTables();
  if (typeof input?.receiptId === 'string' && input.receiptId.trim()) {
    const row = db().prepare('SELECT manifest_id, value FROM roleplay_n1_receipts WHERE id=?').get(input.receiptId.trim());
    demand(row, 404, 'CapabilityEvaluationReceipt não encontrado.');
    const receipt = JSON.parse(row.value);
    const manifestRow = db().prepare('SELECT value FROM roleplay_n1_manifests WHERE id=?').get(row.manifest_id);
    const manifest = manifestRow ? JSON.parse(manifestRow.value) : null;
    return validateCapabilityEvaluationReceipt(receipt, manifest);
  }
  return validateCapabilityEvaluationReceipt(input?.receipt, input?.manifest ?? null);
}

