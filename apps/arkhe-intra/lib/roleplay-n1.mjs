import { verifySignature } from './crypto.mjs';
import { canonical, hash } from './evaluation-core.mjs';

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
