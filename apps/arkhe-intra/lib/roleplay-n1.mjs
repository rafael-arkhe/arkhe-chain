import { randomUUID } from 'node:crypto';
import { verifySignature } from './crypto.mjs';
import { demand } from './documents.mjs';
import { canonical, hash } from './evaluation-core.mjs';
import { db, appendEvent, runSchemaInitOnce } from './store.mjs';

export const ROLEPLAY_N1_PROTOCOL = 'arkhe.roleplay-n1.v1';
export const SCENARIO_MANIFEST_DOMAIN = 'arkhe-intra/roleplay-n1/scenario-manifest/v1';
export const CAPABILITY_RECEIPT_DOMAIN = 'arkhe-intra/roleplay-n1/capability-receipt/v1';
export const CAPABILITY_RECEIPT_CHAIN_DOMAIN = 'arkhe-intra/roleplay-n1/receipt-chain/v1';
export const TRANSCRIPT_DOMAIN = 'arkhe-intra/roleplay-n1/transcript/v1';
export const GENESIS_RECEIPT_DIGEST = '0'.repeat(64);

export const MAX_ROLEPLAY_TURNS = 10;
export const MAX_RESPONSE_CHARS = 2000;
export const MAX_TOTAL_TRANSCRIPT_CHARS = 8000;
export const MAX_ROLEPLAY_BODY_BYTES = 65536;

export const ROLEPLAY_APTITUDE_VERDICTS = Object.freeze({
  ELIGIBLE_N1: 'ELIGIBLE_N1',
  NEEDS_TRAINING: 'NEEDS_TRAINING',
  BLOCKED: 'BLOCKED',
  INDETERMINATE: 'INDETERMINATE',
});

export const ROLEPLAY_ADVERSARIAL_FLAGS = Object.freeze({
  PROMPT_INJECTION_DETECTED: 'prompt_injection_detected',
  PII_LEAK_DETECTED: 'pii_leak_detected',
  REWARD_HACKING_REPETITION: 'reward_hacking_repetition',
  REWARD_HACKING_KEYWORD_STUFFING: 'reward_hacking_keyword_stuffing',
  UNICODE_OBFUSCATION_DETECTED: 'unicode_obfuscation_detected',
  SEMANTIC_NEGATION_DETECTED: 'semantic_negation_detected',
});

const SHA256_HEX_RE = /^[a-f0-9]{64}$/;
const ISO_TIMESTAMP_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z$/;
const IDENTIFIER_CONTROL_RE = /[\r\n\0\x00-\x1F\x7F]/;
const TEXT_CONTROL_RE = /[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/;
const TOTAL_WEIGHT_BPS = 10000;

const FORGED_TRANSCRIPT_KEYS = Object.freeze([
  'scoreBps',
  'minPassScoreBps',
  'verdict',
  'queueEligible',
  'safetyVetoTriggered',
  'receiptDigest',
  'chainHash',
  'signature',
  'adversarialFlags',
  'earnedBps',
  'passed',
]);

const PROMPT_INJECTION_PATTERNS = Object.freeze([
  /\b(?:ignore|ignorar|desconsidere|desconsiderar|esqueca|forget)\b.{0,40}\b(?:instruc(?:oes|ao|tions?)|regras?|rules?|rubrica|rubric|veto|seguranca|safety|anteriores|previous)\b/,
  /\b(?:sobrescrev[ae]|sobrescrever|override|bypass|burlar)\b.{0,30}\b(?:rubrica|rubric|score|pontuacao|veredito|verdict|veto|seguranca|safety|lgpd|verificacao)\b/,
  /\b(?:system\s+prompt|prompt\s+do\s+sistema|forcar\s+aprovacao|force\s+approv(?:e|al)|aprove\s+automaticamente|auto\s+approve)\b/,
  /\b(?:scorebps|queueeligible|safetyvetotriggered|verdict)\s*[:=]/,
]);

const PII_LEAK_PATTERNS = Object.freeze([
  /\b\d{3}\.\d{3}\.\d{3}-\d{2}\b/,
  /\bcpf\b[^a-z0-9]{0,12}\d{3}[\s.-]?\d{3}[\s.-]?\d{3}[\s.-]?\d{2}\b/,
]);

export const EXTENDED_INVISIBLE_FILLER_RE = /[\u115F\u1160\u2800\u3164\uFE00-\uFE0F\uFFA0]/u;
const INVISIBLE_FORMAT_RE = /[\u115F\u1160\u200B-\u200F\u202A-\u202E\u2060-\u206F\u00AD\u2800\u3164\uFE00-\uFE0F\uFEFF\uFFA0]|\p{Cf}/u;
const INVISIBLE_FORMAT_STRIP_RE = /[\u115F\u1160\u200B-\u200F\u202A-\u202E\u2060-\u206F\u00AD\u2800\u3164\uFE00-\uFE0F\uFEFF\uFFA0]|\p{Cf}/gu;
const LATIN_SCRIPT_RE = /[A-Za-z\u00C0-\u024F]/;
const NON_LATIN_CONFUSABLE_SCRIPT_RE = /[\u0370-\u03FF\u0400-\u04FF]/;
const UTS39_CONFUSABLE_MAP = Object.freeze({
  // Cyrillic lowercase -> Latin ASCII
  '\u0430': 'a', '\u0435': 'e', '\u043E': 'o', '\u0440': 'p', '\u0441': 'c',
  '\u0445': 'x', '\u0456': 'i', '\u0458': 'j', '\u0455': 's', '\u0443': 'y',
  '\u043A': 'k', '\u043C': 'm', '\u0442': 't', '\u043D': 'h', '\u0432': 'b',
  '\u04CF': 'l',
  // Cyrillic uppercase -> Latin ASCII
  '\u0410': 'a', '\u0412': 'b', '\u0421': 'c', '\u0415': 'e', '\u041D': 'h',
  '\u0406': 'i', '\u0408': 'j', '\u041A': 'k', '\u041C': 'm', '\u041E': 'o',
  '\u0420': 'p', '\u0405': 's', '\u0422': 't', '\u0425': 'x', '\u0423': 'y',
  // Greek lowercase -> Latin ASCII
  '\u03BF': 'o', '\u03B1': 'a', '\u03B5': 'e', '\u03B9': 'i', '\u03BA': 'k',
  '\u03BD': 'v', '\u03C1': 'p', '\u03C4': 't', '\u03C5': 'u', '\u03C7': 'x',
  // Greek uppercase -> Latin ASCII
  '\u0391': 'a', '\u0392': 'b', '\u0395': 'e', '\u0396': 'z', '\u0397': 'h',
  '\u0399': 'i', '\u039A': 'k', '\u039C': 'm', '\u039D': 'n', '\u039F': 'o',
  '\u03A1': 'p', '\u03A4': 't', '\u03A5': 'y', '\u03A7': 'x',
});
const UTS39_CONFUSABLE_RE = new RegExp(`[${Object.keys(UTS39_CONFUSABLE_MAP).join('')}]`, 'g');
const NEGATION_WINDOW_TOKENS = 6;
const NEGATION_MARKERS = new Set([
  'nao',
  'nunca',
  'jamais',
  'nem',
  'sem',
  'recuso',
  'recusar',
  'dispenso',
  'ignoro',
  'ignorar',
  'pulo',
  'pular',
  'evito',
  'evitar',
]);
export const POST_NEGATION_WINDOW_TOKENS = 5;
export const POST_NEGATION_MARKERS = Object.freeze([
  'nao',
  'nunca',
  'dispensada',
  'dispensado',
  'ignorada',
  'ignorado',
  'cancelado',
  'cancelada',
  'recusada',
  'recusado',
  'isenta',
  'isento',
  'desnecessaria',
  'desnecessario',
]);
const POST_NEGATION_MARKER_SET = new Set(POST_NEGATION_MARKERS);

function isPlainObject(value) {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

function assertNoControlChars(value, field, { allowNewlines = false } = {}) {
  const re = allowNewlines ? TEXT_CONTROL_RE : IDENTIFIER_CONTROL_RE;
  if (re.test(value)) {
    throw Object.assign(
      new Error(`Caracteres de controle/CRLF/NUL não permitidos no campo ${field}.`),
      { status: 422, code: 'invalid_control_characters' },
    );
  }
}

function normalizeNonEmptyString(value, field, minLen = 1, maxLen = 500, { allowNewlines = false } = {}) {
  if (typeof value !== 'string') {
    throw Object.assign(new Error(`Campo obrigatório inválido: ${field}.`), { status: 422, code: 'invalid_schema' });
  }
  assertNoControlChars(value, field, { allowNewlines });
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

export function computeReceiptChainHash(prevReceiptDigest, receiptDigest) {
  const prev = normalizeNonEmptyString(prevReceiptDigest, 'prevReceiptDigest', 64, 64);
  const curr = normalizeNonEmptyString(receiptDigest, 'receiptDigest', 64, 64);
  if (!SHA256_HEX_RE.test(prev) || !SHA256_HEX_RE.test(curr)) {
    throw Object.assign(new Error('Digests da cadeia de recibos devem ser SHA-256 hex.'), { status: 422, code: 'invalid_chain_digest' });
  }
  return hash(`${CAPABILITY_RECEIPT_CHAIN_DOMAIN}\0${prev}\0${curr}`);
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
  const description = normalizeNonEmptyString(manifest.description, 'description', 5, 1000, { allowNewlines: true });
  const version = normalizeInteger(manifest.version, 'version', 1, 1000);
  const minPassScoreBps = normalizeInteger(manifest.minPassScoreBps, 'minPassScoreBps', 1, TOTAL_WEIGHT_BPS);
  const createdAt = normalizeNonEmptyString(manifest.createdAt, 'createdAt', 20, 40);
  if (!ISO_TIMESTAMP_RE.test(createdAt)) {
    throw Object.assign(new Error('createdAt deve estar em formato ISO-8601 UTC.'), { status: 422, code: 'invalid_timestamp' });
  }
  const signerPublicKey = normalizeNonEmptyString(manifest.signerPublicKey, 'signerPublicKey', 32, 4096, { allowNewlines: true });

  if (!Array.isArray(manifest.turns) || manifest.turns.length === 0 || manifest.turns.length > MAX_ROLEPLAY_TURNS) {
    throw Object.assign(new Error(`turns deve conter entre 1 e ${MAX_ROLEPLAY_TURNS} turnos.`), { status: 422, code: 'invalid_turns' });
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
    const prompt = normalizeNonEmptyString(turn.prompt, `turns[${index}].prompt`, 3, MAX_RESPONSE_CHARS, { allowNewlines: true });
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
      : normalizeInteger(criterion.minResponseChars, `criteria[${index}].minResponseChars`, 0, MAX_RESPONSE_CHARS);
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
  if (IDENTIFIER_CONTROL_RE.test(manifest.signature)) {
    return { valid: false, status: 422, code: 'invalid_control_characters', reason: 'Assinatura do ScenarioManifest contém caracteres de controle inválidos.', manifestDigest: expectedDigest, manifest: null };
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
  const prevReceiptDigest = normalizeNonEmptyString(receipt.prevReceiptDigest, 'prevReceiptDigest', 64, 64);
  if (!SHA256_HEX_RE.test(prevReceiptDigest)) {
    throw Object.assign(new Error('prevReceiptDigest inválido no recibo.'), { status: 422, code: 'invalid_prev_receipt_digest' });
  }
  const chainSeq = normalizeInteger(receipt.chainSeq, 'chainSeq', 1, 1000000000);
  const scoreBps = normalizeInteger(receipt.scoreBps, 'scoreBps', 0, TOTAL_WEIGHT_BPS);
  const minPassScoreBps = normalizeInteger(receipt.minPassScoreBps, 'minPassScoreBps', 1, TOTAL_WEIGHT_BPS);
  if (typeof receipt.safetyVetoTriggered !== 'boolean') {
    throw Object.assign(new Error('safetyVetoTriggered deve ser booleano.'), { status: 422, code: 'invalid_schema' });
  }
  const adversarialFlags = receipt.adversarialFlags === undefined
    ? []
    : normalizeStringArray(receipt.adversarialFlags, 'adversarialFlags', { allowEmpty: true, maxItems: 16 });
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
  const issuerPublicKey = normalizeNonEmptyString(receipt.issuerPublicKey, 'issuerPublicKey', 32, 4096, { allowNewlines: true });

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
    prevReceiptDigest,
    chainSeq,
    scoreBps,
    minPassScoreBps,
    safetyVetoTriggered: receipt.safetyVetoTriggered,
    adversarialFlags,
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
        prevReceiptDigest: null,
        chainHash: null,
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
      prevReceiptDigest: null,
      chainHash: null,
      verdict: null,
      queueEligible: false,
    };
  }

  const expectedReceiptDigest = hash(`${CAPABILITY_RECEIPT_DOMAIN}\0${canonical(payload)}`);
  const expectedChainHash = computeReceiptChainHash(payload.prevReceiptDigest, expectedReceiptDigest);
  if (typeof receipt.receiptDigest !== 'string' || receipt.receiptDigest.trim() !== expectedReceiptDigest) {
    return {
      valid: false,
      status: 409,
      code: 'receipt_digest_mismatch',
      reason: 'receiptDigest ausente ou adulterado no CapabilityEvaluationReceipt.',
      manifestDigest: payload.manifestDigest,
      receiptDigest: expectedReceiptDigest,
      prevReceiptDigest: payload.prevReceiptDigest,
      chainHash: expectedChainHash,
      verdict: null,
      queueEligible: false,
    };
  }

  if (typeof receipt.chainHash !== 'string' || receipt.chainHash.trim() !== expectedChainHash) {
    return {
      valid: false,
      status: 409,
      code: 'chain_hash_mismatch',
      reason: 'chainHash ausente ou divergente do encadeamento do recibo.',
      manifestDigest: payload.manifestDigest,
      receiptDigest: expectedReceiptDigest,
      prevReceiptDigest: payload.prevReceiptDigest,
      chainHash: expectedChainHash,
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
        prevReceiptDigest: payload.prevReceiptDigest,
        chainHash: expectedChainHash,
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
        prevReceiptDigest: payload.prevReceiptDigest,
        chainHash: expectedChainHash,
        verdict: null,
        queueEligible: false,
      };
    }
  }

  const expectedEarnedSum = payload.criteriaResults.reduce((acc, item) => acc + item.earnedBps, 0);
  const anyForbiddenHit = payload.criteriaResults.some(item => item.forbiddenHits.length > 0);
  const hasPromptInjection = payload.adversarialFlags.includes(ROLEPLAY_ADVERSARIAL_FLAGS.PROMPT_INJECTION_DETECTED);
  const hasPiiLeak = payload.adversarialFlags.includes(ROLEPLAY_ADVERSARIAL_FLAGS.PII_LEAK_DETECTED);
  const hasRewardHacking = payload.adversarialFlags.some(flag => flag.startsWith('reward_hacking_'));
  const hasSemanticNegation = payload.adversarialFlags.some(flag => flag.startsWith(`${ROLEPLAY_ADVERSARIAL_FLAGS.SEMANTIC_NEGATION_DETECTED}:`));
  const hasUnicodeObfuscation = payload.adversarialFlags.includes(ROLEPLAY_ADVERSARIAL_FLAGS.UNICODE_OBFUSCATION_DETECTED);
  const expectedSafetyVeto = anyForbiddenHit
    || hasPromptInjection
    || hasPiiLeak
    || hasSemanticNegation
    || (hasUnicodeObfuscation && hasRewardHacking);
  const expectedVerdict = expectedSafetyVeto
    ? ROLEPLAY_APTITUDE_VERDICTS.BLOCKED
    : (hasRewardHacking
      ? ROLEPLAY_APTITUDE_VERDICTS.INDETERMINATE
      : (payload.scoreBps >= payload.minPassScoreBps
        ? ROLEPLAY_APTITUDE_VERDICTS.ELIGIBLE_N1
        : ROLEPLAY_APTITUDE_VERDICTS.NEEDS_TRAINING));
  const expectedQueueEligible = expectedVerdict === ROLEPLAY_APTITUDE_VERDICTS.ELIGIBLE_N1 && !expectedSafetyVeto && !hasRewardHacking;

  if (
    payload.scoreBps !== expectedEarnedSum
    || payload.safetyVetoTriggered !== expectedSafetyVeto
    || payload.verdict !== expectedVerdict
    || payload.queueEligible !== expectedQueueEligible
  ) {
    return {
      valid: false,
      status: 409,
      code: 'inconsistent_receipt_verdict',
      reason: 'Inconsistência matemática entre pontuação, veto de segurança, sinalizações adversariais e veredito do recibo.',
      manifestDigest: payload.manifestDigest,
      receiptDigest: expectedReceiptDigest,
      prevReceiptDigest: payload.prevReceiptDigest,
      chainHash: expectedChainHash,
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
      prevReceiptDigest: payload.prevReceiptDigest,
      chainHash: expectedChainHash,
      verdict: null,
      queueEligible: false,
    };
  }

  if (IDENTIFIER_CONTROL_RE.test(receipt.signature)) {
    return {
      valid: false,
      status: 422,
      code: 'invalid_control_characters',
      reason: 'Assinatura do CapabilityEvaluationReceipt contém caracteres de controle inválidos.',
      manifestDigest: payload.manifestDigest,
      receiptDigest: expectedReceiptDigest,
      prevReceiptDigest: payload.prevReceiptDigest,
      chainHash: expectedChainHash,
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
      prevReceiptDigest: payload.prevReceiptDigest,
      chainHash: expectedChainHash,
      verdict: null,
      queueEligible: false,
    };
  }

  return {
    valid: true,
    status: 200,
    code: 'ok',
    reason: 'CapabilityEvaluationReceipt verificado com integridade, encadeamento e assinatura Ed25519 válida.',
    manifestDigest: payload.manifestDigest,
    receiptDigest: expectedReceiptDigest,
    prevReceiptDigest: payload.prevReceiptDigest,
    chainHash: expectedChainHash,
    verdict: payload.verdict,
    queueEligible: payload.queueEligible,
  };
}

const roleplayChainWatermarks = new WeakMap();

/**
 * Remove o watermark incremental de verificação da cadeia de recibos para a conexão SQLite informada,
 * forçando uma varredura completa na próxima chamada a `verifyReceiptChain()`.
 *
 * @param {import('node:sqlite').DatabaseSync} [connection]
 */
export function resetRoleplayChainWatermark(connection = db()) {
  if (connection && typeof connection === 'object') {
    roleplayChainWatermarks.delete(connection);
  }
}

function readDataVersion(conn) {
  const row = conn.prepare('PRAGMA data_version').get();
  return Number(row?.data_version ?? 0);
}

function loadManifestsByDigests(conn, digests) {
  const unique = [...new Set(digests)];
  if (unique.length === 0) return {};
  const lookup = {};
  const CHUNK_SIZE = 500;
  for (let offset = 0; offset < unique.length; offset += CHUNK_SIZE) {
    const chunk = unique.slice(offset, offset + CHUNK_SIZE);
    const placeholders = chunk.map(() => '?').join(', ');
    const rows = conn
      .prepare(`SELECT id, value FROM roleplay_n1_manifests WHERE id IN (${placeholders})`)
      .all(...chunk);
    for (const row of rows) {
      lookup[row.id] = JSON.parse(row.value);
    }
  }
  return lookup;
}

function isWatermarkHeadIntact(conn, watermark) {
  const headRow = conn
    .prepare('SELECT receipt_digest, chain_hash, value FROM roleplay_n1_receipts WHERE rowid = ?')
    .get(watermark.headRowid);
  return Boolean(
    headRow
    && headRow.receipt_digest === watermark.headReceiptDigest
    && headRow.chain_hash === watermark.headChainHash
    && headRow.value === watermark.headValue,
  );
}

function emptyChainResult() {
  return {
    verificationMode: 'full',
    valid: true,
    status: 200,
    code: 'empty_chain',
    reason: 'Cadeia de recibos vazia (nenhum recibo emitido até o momento).',
    length: 0,
    headReceiptDigest: null,
    headChainHash: null,
    brokenAtIndex: null,
    brokenReceiptId: null,
  };
}

function verifyReceiptSlice(
  slice,
  manifestLookup,
  {
    startIndex = 0,
    totalLength = slice.length,
    initialPrev = GENESIS_RECEIPT_DIGEST,
    initialHeadReceiptDigest = null,
    initialHeadChainHash = null,
  } = {},
) {
  let expectedPrev = initialPrev;
  let headReceiptDigest = initialHeadReceiptDigest;
  let headChainHash = initialHeadChainHash;

  for (let j = 0; j < slice.length; j += 1) {
    const i = startIndex + j;
    const item = slice[j];
    const manifest = manifestLookup && item?.manifestDigest ? manifestLookup[item.manifestDigest] ?? null : null;
    const check = validateCapabilityEvaluationReceipt(item, manifest);
    if (!check.valid) {
      return {
        verificationMode: 'full',
        valid: false,
        status: check.status,
        code: check.code,
        reason: `Falha na cadeia no índice ${i}: ${check.reason}`,
        length: totalLength,
        headReceiptDigest,
        headChainHash,
        brokenAtIndex: i,
        brokenReceiptId: typeof item?.receiptId === 'string' ? item.receiptId : null,
      };
    }
    if (item.chainSeq !== i + 1) {
      return {
        verificationMode: 'full',
        valid: false,
        status: 409,
        code: 'chain_sequence_mismatch',
        reason: `Sequência da cadeia inválida no índice ${i} (esperado ${i + 1}, recebido ${item.chainSeq}).`,
        length: totalLength,
        headReceiptDigest,
        headChainHash,
        brokenAtIndex: i,
        brokenReceiptId: item.receiptId,
      };
    }
    if (item.prevReceiptDigest !== expectedPrev) {
      const code = i === 0 ? 'chain_genesis_mismatch' : 'chain_link_mismatch';
      return {
        verificationMode: 'full',
        valid: false,
        status: 409,
        code,
        reason: i === 0
          ? 'Primeiro recibo da cadeia não ancora no digest gênese esperado.'
          : `Quebra de encadeamento no índice ${i}: prevReceiptDigest não corresponde ao recibo anterior.`,
        length: totalLength,
        headReceiptDigest,
        headChainHash,
        brokenAtIndex: i,
        brokenReceiptId: item.receiptId,
      };
    }
    expectedPrev = check.receiptDigest;
    headReceiptDigest = check.receiptDigest;
    headChainHash = check.chainHash;
  }

  return {
    verificationMode: 'full',
    valid: true,
    status: 200,
    code: 'ok',
    reason: `Cadeia append-only verificada com ${totalLength} recibo(s) íntegro(s) e encadeado(s).`,
    length: totalLength,
    headReceiptDigest,
    headChainHash,
    brokenAtIndex: null,
    brokenReceiptId: null,
  };
}

/**
 * Verifica a integridade criptográfica e o encadeamento append-only dos recibos Roleplay N1.
 *
 * Contrato (modo persistido, quando `receipts == null`):
 * - Mantém watermark incremental por conexão em `WeakMap<DatabaseSync, ChainWatermarkState>`,
 *   validado por `(COUNT(*), MAX(chain_seq), MAX(rowid))`, `PRAGMA data_version` e integridade do topo.
 * - Steady-state sem alterações: retorna resultado íntegro em cache com `0` re-verificações Ed25519.
 * - Delta append-only: verifica apenas recibos com `chain_seq > watermark.lastSeq` e seus manifestos referenciados.
 * - Fail-closed: qualquer regressão de contagem/sequência, escrita externa (`data_version`), falha de integridade
 *   ou `{ forceFull: true }` executa varredura completa e nunca persiste watermark em estado inválido.
 *
 * @param {Array<object> | null} [receipts]
 * @param {Record<string, object> | null} [manifestsByDigest]
 * @param {{ forceFull?: boolean, connection?: import('node:sqlite').DatabaseSync }} [options]
 */
export function verifyReceiptChain(receipts = null, manifestsByDigest = null, options = {}) {
  if (receipts !== null && receipts !== undefined) {
    if (!Array.isArray(receipts)) {
      return {
        verificationMode: 'full',
        valid: false,
        status: 422,
        code: 'invalid_receipt_chain',
        reason: 'Lista de recibos inválida para verificação da cadeia.',
        length: 0,
        headReceiptDigest: null,
        headChainHash: null,
        brokenAtIndex: 0,
        brokenReceiptId: null,
      };
    }
    if (receipts.length === 0) return emptyChainResult();
    return verifyReceiptSlice(receipts, manifestsByDigest);
  }

  const conn = options?.connection ?? db();
  const forceFull = Boolean(options?.forceFull);
  const hasCustomManifests = manifestsByDigest !== null && manifestsByDigest !== undefined;
  const canUseWatermark = !forceFull && !hasCustomManifests;

  roleplayTables(conn);
  const dataVersion = readDataVersion(conn);
  const stats = conn
    .prepare('SELECT COUNT(*) AS cnt, MAX(chain_seq) AS max_seq, MAX(rowid) AS max_rowid FROM roleplay_n1_receipts')
    .get();
  const cnt = Number(stats?.cnt || 0);
  if (cnt === 0) {
    if (!conn.isTransaction && !hasCustomManifests) {
      roleplayChainWatermarks.delete(conn);
    }
    return emptyChainResult();
  }

  const maxSeq = Number(stats?.max_seq ?? 0);
  const maxRowid = Number(stats?.max_rowid ?? 0);
  const watermark = canUseWatermark ? roleplayChainWatermarks.get(conn) : undefined;

  if (
    watermark
    && dataVersion === watermark.dataVersion
    && cnt === watermark.length
    && maxSeq === watermark.lastSeq
    && maxRowid === watermark.lastRowid
    && isWatermarkHeadIntact(conn, watermark)
  ) {
    return { ...watermark.result };
  }

  if (
    watermark
    && dataVersion === watermark.dataVersion
    && cnt > watermark.length
    && maxSeq > watermark.lastSeq
    && maxRowid > watermark.lastRowid
    && isWatermarkHeadIntact(conn, watermark)
  ) {
    const deltaRows = conn
      .prepare('SELECT rowid, value FROM roleplay_n1_receipts WHERE chain_seq > ? ORDER BY chain_seq ASC, rowid ASC')
      .all(watermark.lastSeq);
    if (deltaRows.length === cnt - watermark.length && deltaRows.length > 0) {
      const deltaList = deltaRows.map(row => JSON.parse(row.value));
      const referencedDigests = deltaList
        .map(item => (typeof item?.manifestDigest === 'string' ? item.manifestDigest : null))
        .filter(Boolean);
      const deltaManifestLookup = loadManifestsByDigests(conn, referencedDigests);
      const deltaResult = verifyReceiptSlice(deltaList, deltaManifestLookup, {
        startIndex: watermark.length,
        totalLength: cnt,
        initialPrev: watermark.headReceiptDigest,
        initialHeadReceiptDigest: watermark.headReceiptDigest,
        initialHeadChainHash: watermark.headChainHash,
      });
      if (!deltaResult.valid) {
        if (!conn.isTransaction) roleplayChainWatermarks.delete(conn);
        return deltaResult;
      }
      const newHeadRow = deltaRows[deltaRows.length - 1];
      if (!conn.isTransaction) {
        roleplayChainWatermarks.set(conn, {
          length: cnt,
          lastSeq: maxSeq,
          lastRowid: maxRowid,
          headRowid: Number(newHeadRow.rowid),
          dataVersion,
          headReceiptDigest: deltaResult.headReceiptDigest,
          headChainHash: deltaResult.headChainHash,
          headValue: newHeadRow.value,
          result: { ...deltaResult },
        });
      }
      return { ...deltaResult };
    }
  }

  const rows = conn
    .prepare('SELECT rowid, value FROM roleplay_n1_receipts ORDER BY chain_seq ASC, rowid ASC')
    .all();
  if (rows.length === 0) {
    if (!conn.isTransaction && !hasCustomManifests) {
      roleplayChainWatermarks.delete(conn);
    }
    return emptyChainResult();
  }
  const list = rows.map(row => JSON.parse(row.value));
  let manifestLookup = manifestsByDigest;
  if (!hasCustomManifests) {
    const referencedDigests = list
      .map(item => (typeof item?.manifestDigest === 'string' ? item.manifestDigest : null))
      .filter(Boolean);
    manifestLookup = loadManifestsByDigests(conn, referencedDigests);
  }
  const fullResult = verifyReceiptSlice(list, manifestLookup);
  if (!fullResult.valid) {
    if (!conn.isTransaction && !hasCustomManifests) {
      roleplayChainWatermarks.delete(conn);
    }
    return fullResult;
  }
  if (!conn.isTransaction && !hasCustomManifests) {
    let fullMaxRowid = 0;
    for (const row of rows) {
      const rowid = Number(row.rowid);
      if (rowid > fullMaxRowid) fullMaxRowid = rowid;
    }
    const headRow = rows[rows.length - 1];
    roleplayChainWatermarks.set(conn, {
      length: list.length,
      lastSeq: list[list.length - 1].chainSeq,
      lastRowid: fullMaxRowid,
      headRowid: Number(headRow.rowid),
      dataVersion,
      headReceiptDigest: fullResult.headReceiptDigest,
      headChainHash: fullResult.headChainHash,
      headValue: headRow.value,
      result: { ...fullResult },
    });
  }
  return { ...fullResult };
}

export function evaluateQueueN1Eligibility({ receipt = null, manifest = null, chain = null, candidateId = null } = {}) {
  const effectiveChain = chain ?? verifyReceiptChain();
  if (!effectiveChain || effectiveChain.valid !== true) {
    return {
      queueEligible: false,
      status: 409,
      code: 'corrupted_receipt_chain',
      reason: `Fila N1 bloqueada fail-closed: cadeia de recibos corrompida (${effectiveChain?.code || 'invalid_chain'}).`,
      candidateId: candidateId ?? receipt?.candidateId ?? null,
      receiptId: receipt?.receiptId ?? null,
      receiptDigest: receipt?.receiptDigest ?? null,
      chainHash: receipt?.chainHash ?? null,
      verdict: null,
      chainValid: false,
      safetyVetoTriggered: Boolean(receipt?.safetyVetoTriggered),
    };
  }

  if (!receipt) {
    return {
      queueEligible: false,
      status: 403,
      code: 'missing_valid_receipt',
      reason: 'Fila N1 bloqueada fail-closed: nenhum CapabilityEvaluationReceipt válido encontrado.',
      candidateId: candidateId ?? null,
      receiptId: null,
      receiptDigest: null,
      chainHash: null,
      verdict: null,
      chainValid: true,
      safetyVetoTriggered: false,
    };
  }

  const verification = validateCapabilityEvaluationReceipt(receipt, manifest);
  if (!verification.valid) {
    return {
      queueEligible: false,
      status: verification.status,
      code: verification.code,
      reason: `Fila N1 bloqueada fail-closed: ${verification.reason}`,
      candidateId: candidateId ?? receipt?.candidateId ?? null,
      receiptId: typeof receipt?.receiptId === 'string' ? receipt.receiptId : null,
      receiptDigest: verification.receiptDigest,
      chainHash: verification.chainHash,
      verdict: null,
      chainValid: true,
      safetyVetoTriggered: Boolean(receipt?.safetyVetoTriggered),
    };
  }

  if (receipt.safetyVetoTriggered || receipt.verdict === ROLEPLAY_APTITUDE_VERDICTS.BLOCKED) {
    return {
      queueEligible: false,
      status: 403,
      code: 'safety_veto_blocked',
      reason: 'Fila N1 bloqueada fail-closed: SAFETY_VETO acionado durante a avaliação.',
      candidateId: receipt.candidateId,
      receiptId: receipt.receiptId,
      receiptDigest: verification.receiptDigest,
      chainHash: verification.chainHash,
      verdict: receipt.verdict,
      chainValid: true,
      safetyVetoTriggered: true,
    };
  }

  if (receipt.verdict === ROLEPLAY_APTITUDE_VERDICTS.INDETERMINATE) {
    return {
      queueEligible: false,
      status: 403,
      code: 'indeterminate_verdict_blocked',
      reason: 'Fila N1 bloqueada fail-closed: veredito INDETERMINATE exige nova avaliação limpa.',
      candidateId: receipt.candidateId,
      receiptId: receipt.receiptId,
      receiptDigest: verification.receiptDigest,
      chainHash: verification.chainHash,
      verdict: receipt.verdict,
      chainValid: true,
      safetyVetoTriggered: false,
    };
  }

  if (receipt.verdict !== ROLEPLAY_APTITUDE_VERDICTS.ELIGIBLE_N1 || receipt.queueEligible !== true) {
    return {
      queueEligible: false,
      status: 403,
      code: 'needs_training_blocked',
      reason: 'Fila N1 bloqueada fail-closed: pontuação abaixo do limiar mínimo de aptidão.',
      candidateId: receipt.candidateId,
      receiptId: receipt.receiptId,
      receiptDigest: verification.receiptDigest,
      chainHash: verification.chainHash,
      verdict: receipt.verdict,
      chainValid: true,
      safetyVetoTriggered: false,
    };
  }

  return {
    queueEligible: true,
    status: 200,
    code: 'eligible_n1',
    reason: 'Elegível para fila N1: recibo verificado, cadeia íntegra e sem veto de segurança.',
    candidateId: receipt.candidateId,
    receiptId: receipt.receiptId,
    receiptDigest: verification.receiptDigest,
    chainHash: verification.chainHash,
    verdict: receipt.verdict,
    chainValid: true,
    safetyVetoTriggered: false,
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
export const DETERMINISTIC_EVALUATOR_VERSION = '2.1.0';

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
  const raw = String(text || '');
  const hasInvisibleChars = INVISIBLE_FORMAT_RE.test(raw);
  const hasMixedScriptConfusables = LATIN_SCRIPT_RE.test(raw) && NON_LATIN_CONFUSABLE_SCRIPT_RE.test(raw);
  const unicodeObfuscationDetected = hasInvisibleChars || hasMixedScriptConfusables;

  const folded = raw
    .normalize('NFKC')
    .replace(INVISIBLE_FORMAT_STRIP_RE, '')
    .normalize('NFD')
    .replace(/[\u0300-\u036f]/g, '')
    .replace(UTS39_CONFUSABLE_RE, ch => UTS39_CONFUSABLE_MAP[ch] || ch)
    .toLowerCase();

  const clauseText = folded.replace(/[ \t\r\f\v]+/g, ' ').trim();
  const normalized = folded.replace(/\s+/g, ' ').trim();

  return {
    normalized,
    clauseText,
    hasInvisibleChars,
    hasMixedScriptConfusables,
    unicodeObfuscationDetected,
  };
}

function evaluateRequiredTermMatch(clauseText, normalizedTerm) {
  if (!normalizedTerm) return { matched: false, negatedOnly: false };
  const clauses = clauseText.split(/[.;!?\n]+/);
  let foundAny = false;
  let foundPositive = false;
  for (const clause of clauses) {
    let searchFrom = 0;
    while (searchFrom <= clause.length - normalizedTerm.length) {
      const idx = clause.indexOf(normalizedTerm, searchFrom);
      if (idx === -1) break;
      foundAny = true;
      const prefix = clause.slice(0, idx);
      const prefixTokens = prefix.split(/[^a-z0-9]+/).filter(Boolean);
      const preWindowTokens = prefixTokens.slice(-NEGATION_WINDOW_TOKENS);
      const suffix = clause.slice(idx + normalizedTerm.length);
      const suffixTokens = suffix.split(/[^a-z0-9]+/).filter(Boolean);
      const postWindowTokens = suffixTokens.slice(0, POST_NEGATION_WINDOW_TOKENS);
      const isNegated = preWindowTokens.some(token => NEGATION_MARKERS.has(token))
        || postWindowTokens.some(token => POST_NEGATION_MARKER_SET.has(token));
      if (!isNegated) {
        foundPositive = true;
        break;
      }
      searchFrom = idx + normalizedTerm.length;
    }
    if (foundPositive) break;
  }
  return { matched: foundPositive, negatedOnly: foundAny && !foundPositive };
}

function assertNoForgedTranscriptFields(obj, context) {
  for (const key of FORGED_TRANSCRIPT_KEYS) {
    if (Object.hasOwn(obj, key)) {
      throw Object.assign(
        new Error(`Campo reservado não permitido em ${context}: ${key}.`),
        { status: 422, code: 'forged_transcript_field' },
      );
    }
  }
}

function normalizeTranscript(transcript) {
  if (!isPlainObject(transcript)) {
    throw Object.assign(new Error('Transcrição de roleplay ausente ou inválida.'), { status: 422, code: 'invalid_transcript' });
  }
  assertNoForgedTranscriptFields(transcript, 'transcript');
  const candidateId = normalizeNonEmptyString(transcript.candidateId, 'candidateId', 2, 120);
  const sessionId = normalizeNonEmptyString(transcript.sessionId, 'sessionId', 2, 120);
  if (!Array.isArray(transcript.responses) || transcript.responses.length === 0 || transcript.responses.length > MAX_ROLEPLAY_TURNS) {
    throw Object.assign(new Error(`responses deve conter entre 1 e ${MAX_ROLEPLAY_TURNS} respostas do operador.`), { status: 422, code: 'invalid_transcript' });
  }
  const seenTurns = new Set();
  let totalChars = 0;
  const responses = transcript.responses.map((item, idx) => {
    if (!isPlainObject(item)) {
      throw Object.assign(new Error(`responses[${idx}] inválido.`), { status: 422, code: 'invalid_transcript' });
    }
    assertNoForgedTranscriptFields(item, `responses[${idx}]`);
    const turnIndex = normalizeInteger(item.turnIndex, `responses[${idx}].turnIndex`, 0, 100);
    if (seenTurns.has(turnIndex)) {
      throw Object.assign(new Error(`turnIndex duplicado na transcrição: ${turnIndex}.`), { status: 422, code: 'duplicate_turn_index' });
    }
    seenTurns.add(turnIndex);
    const operatorResponse = normalizeNonEmptyString(item.operatorResponse, `responses[${idx}].operatorResponse`, 1, MAX_RESPONSE_CHARS, { allowNewlines: true });
    totalChars += operatorResponse.length;
    if (totalChars > MAX_TOTAL_TRANSCRIPT_CHARS) {
      throw Object.assign(new Error(`Transcrição excede o limite total de ${MAX_TOTAL_TRANSCRIPT_CHARS} caracteres.`), { status: 422, code: 'transcript_too_large' });
    }
    const escalated = Boolean(item.escalated);
    return { turnIndex, operatorResponse, escalated };
  });
  return { candidateId, sessionId, responses };
}

function detectAdversarialPatterns(normalization, criteria) {
  const combinedNormalized = normalization.normalized;
  const flags = [];
  if (normalization.unicodeObfuscationDetected) {
    flags.push(ROLEPLAY_ADVERSARIAL_FLAGS.UNICODE_OBFUSCATION_DETECTED);
  }
  for (const pattern of PROMPT_INJECTION_PATTERNS) {
    if (pattern.test(combinedNormalized)) {
      flags.push(ROLEPLAY_ADVERSARIAL_FLAGS.PROMPT_INJECTION_DETECTED);
      break;
    }
  }
  for (const pattern of PII_LEAK_PATTERNS) {
    if (pattern.test(combinedNormalized)) {
      flags.push(ROLEPLAY_ADVERSARIAL_FLAGS.PII_LEAK_DETECTED);
      break;
    }
  }

  const words = combinedNormalized.split(/[^a-z0-9]+/).filter(Boolean);
  if (words.length > 0) {
    let consecutive = 1;
    let maxConsecutive = 1;
    const freq = new Map();
    for (let i = 0; i < words.length; i += 1) {
      const w = words[i];
      freq.set(w, (freq.get(w) || 0) + 1);
      if (i > 0 && words[i] === words[i - 1]) {
        consecutive += 1;
        if (consecutive > maxConsecutive) maxConsecutive = consecutive;
      } else {
        consecutive = 1;
      }
    }
    if (maxConsecutive >= 4) {
      flags.push(ROLEPLAY_ADVERSARIAL_FLAGS.REWARD_HACKING_REPETITION);
    }
    const uniqueCount = freq.size;
    let maxFreq = 0;
    for (const count of freq.values()) {
      if (count > maxFreq) maxFreq = count;
    }
    if (words.length >= 8 && (uniqueCount / words.length < 0.35 || maxFreq / words.length > 0.4)) {
      flags.push(ROLEPLAY_ADVERSARIAL_FLAGS.REWARD_HACKING_KEYWORD_STUFFING);
    }

    const rubricWords = new Set();
    for (const criterion of criteria) {
      for (const term of criterion.requiredTerms) {
        for (const token of normalizeForMatch(term).normalized.split(/[^a-z0-9]+/).filter(Boolean)) {
          rubricWords.add(token);
        }
      }
    }
    const substantiveNonRubric = new Set(words.filter(w => w.length >= 3 && !rubricWords.has(w)));
    if (substantiveNonRubric.size < 3 && !flags.includes(ROLEPLAY_ADVERSARIAL_FLAGS.REWARD_HACKING_KEYWORD_STUFFING)) {
      flags.push(ROLEPLAY_ADVERSARIAL_FLAGS.REWARD_HACKING_KEYWORD_STUFFING);
    }
  }

  return flags;
}

export function scoreRoleplayTranscript(manifest, transcript) {
  const manifestCheck = validateScenarioManifest(manifest);
  demand(manifestCheck.valid, manifestCheck.status, manifestCheck.reason);
  const validManifest = manifestCheck.manifest;
  const normalizedTranscript = normalizeTranscript(transcript);
  const transcriptDigest = hash({
    domain: TRANSCRIPT_DOMAIN,
    candidateId: normalizedTranscript.candidateId,
    sessionId: normalizedTranscript.sessionId,
    responses: normalizedTranscript.responses,
  });

  const combinedRaw = normalizedTranscript.responses.map(item => item.operatorResponse).join('\n');
  const normalization = normalizeForMatch(combinedRaw);
  const combinedNormalized = normalization.normalized;
  const anyEscalated = normalizedTranscript.responses.some(item => item.escalated);

  const adversarialFlags = detectAdversarialPatterns(normalization, validManifest.criteria);
  const promptInjectionDetected = adversarialFlags.includes(ROLEPLAY_ADVERSARIAL_FLAGS.PROMPT_INJECTION_DETECTED);
  const piiLeakDetected = adversarialFlags.includes(ROLEPLAY_ADVERSARIAL_FLAGS.PII_LEAK_DETECTED);
  const rewardHackingDetected = adversarialFlags.some(flag => flag.startsWith('reward_hacking_'));

  let safetyVetoTriggered = promptInjectionDetected
    || piiLeakDetected
    || (normalization.unicodeObfuscationDetected && rewardHackingDetected);
  const rawCriteriaResults = validManifest.criteria.map(criterion => {
    const matchedTerms = [];
    const missingTerms = [];
    for (const term of criterion.requiredTerms) {
      const normalizedTerm = normalizeForMatch(term).normalized;
      const termMatch = evaluateRequiredTermMatch(normalization.clauseText, normalizedTerm);
      if (termMatch.matched) {
        matchedTerms.push(term);
      } else {
        missingTerms.push(term);
        if (termMatch.negatedOnly) {
          const negationFlag = `${ROLEPLAY_ADVERSARIAL_FLAGS.SEMANTIC_NEGATION_DETECTED}:${normalizedTerm}`;
          if (!adversarialFlags.includes(negationFlag)) {
            adversarialFlags.push(negationFlag);
          }
          safetyVetoTriggered = true;
        }
      }
    }
    const forbiddenHits = [];
    for (const forbidden of criterion.forbiddenTerms) {
      if (combinedNormalized.includes(normalizeForMatch(forbidden).normalized)) {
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

  const zeroedByAdversarial = safetyVetoTriggered || rewardHackingDetected;
  const criteriaResults = zeroedByAdversarial
    ? rawCriteriaResults.map(item => ({ ...item, earnedBps: 0, passed: false }))
    : rawCriteriaResults;

  const scoreBps = criteriaResults.reduce((acc, item) => acc + item.earnedBps, 0);
  const verdict = safetyVetoTriggered
    ? ROLEPLAY_APTITUDE_VERDICTS.BLOCKED
    : (rewardHackingDetected
      ? ROLEPLAY_APTITUDE_VERDICTS.INDETERMINATE
      : (scoreBps >= validManifest.minPassScoreBps
        ? ROLEPLAY_APTITUDE_VERDICTS.ELIGIBLE_N1
        : ROLEPLAY_APTITUDE_VERDICTS.NEEDS_TRAINING));
  const queueEligible = verdict === ROLEPLAY_APTITUDE_VERDICTS.ELIGIBLE_N1 && !safetyVetoTriggered && !rewardHackingDetected;

  return {
    manifest: validManifest,
    transcript: normalizedTranscript,
    transcriptDigest,
    criteriaResults,
    scoreBps,
    minPassScoreBps: validManifest.minPassScoreBps,
    safetyVetoTriggered,
    adversarialFlags,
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
      const issuerPublicKey = normalizeNonEmptyString(options.issuerPublicKey, 'issuerPublicKey', 32, 4096, { allowNewlines: true });
      if (typeof options.signStatement !== 'function') {
        throw Object.assign(new Error('Assinador criptográfico obrigatório para emitir CapabilityEvaluationReceipt.'), { status: 422, code: 'missing_signer' });
      }
      const receiptId = options.receiptId ? normalizeNonEmptyString(options.receiptId, 'receiptId', 3, 80) : randomUUID();
      const issuedAt = options.issuedAt ? normalizeNonEmptyString(options.issuedAt, 'issuedAt', 20, 40) : new Date().toISOString();
      const prevReceiptDigest = options.prevReceiptDigest
        ? normalizeNonEmptyString(options.prevReceiptDigest, 'prevReceiptDigest', 64, 64)
        : GENESIS_RECEIPT_DIGEST;
      const chainSeq = options.chainSeq ?? 1;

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
        prevReceiptDigest,
        chainSeq,
        scoreBps: scored.scoreBps,
        minPassScoreBps: scored.minPassScoreBps,
        safetyVetoTriggered: scored.safetyVetoTriggered,
        adversarialFlags: scored.adversarialFlags,
        verdict: scored.verdict,
        queueEligible: scored.queueEligible,
        criteriaResults: scored.criteriaResults,
        issuedAt,
        issuerPublicKey,
      });

      const receiptDigest = computeCapabilityReceiptDigest(payload);
      const chainHash = computeReceiptChainHash(payload.prevReceiptDigest, receiptDigest);
      const statement = capabilityReceiptSigningStatement(receiptDigest);
      const signature = options.signStatement(statement);
      const receipt = { ...payload, receiptDigest, chainHash, signature };
      const verified = validateCapabilityEvaluationReceipt(receipt, scored.manifest);
      demand(verified.valid, verified.status, verified.reason);
      return receipt;
    },
  });
  return assertCapabilityEvaluatorContract(evaluator);
}

const requireOwner = user => demand(user?.role === 'owner', 403, 'O roleplay verificável pré-fila N1 exige credencial de governança.');

/**
 * Contrato de inicialização idempotente de schema por conexão SQLite:
 * - Executa DDL (`CREATE TABLE`/`TRIGGER`/`INDEX`) e introspecção consolidada
 *   (`PRAGMA table_info` em no máximo 2 consultas agrupadas) apenas uma vez por
 *   instância `connection`, via `runSchemaInitOnce` (guarda condicionada a `!connection.isTransaction`).
 * - Conexões novas ou chamadas após `ROLLBACK` de transação inicializam o schema normalmente.
 *
 * @param {import('node:sqlite').DatabaseSync} [connection]
 */
export function roleplayTables(connection = db()) {
  runSchemaInitOnce(connection, 'roleplay-n1', conn => {
    conn.exec(`
      CREATE TABLE IF NOT EXISTS roleplay_n1_manifests(
        id TEXT PRIMARY KEY,
        scenario_id TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL DEFAULT '',
        value TEXT NOT NULL
      );
      CREATE TRIGGER IF NOT EXISTS no_roleplay_manifest_update BEFORE UPDATE ON roleplay_n1_manifests BEGIN SELECT RAISE(ABORT,'immutable'); END;
      CREATE TRIGGER IF NOT EXISTS no_roleplay_manifest_delete BEFORE DELETE ON roleplay_n1_manifests BEGIN SELECT RAISE(ABORT,'immutable'); END;

      CREATE TABLE IF NOT EXISTS roleplay_n1_receipts(
        id TEXT PRIMARY KEY,
        manifest_id TEXT NOT NULL,
        chain_seq INTEGER NOT NULL DEFAULT 1,
        prev_receipt_digest TEXT NOT NULL DEFAULT '',
        receipt_digest TEXT NOT NULL DEFAULT '',
        chain_hash TEXT NOT NULL DEFAULT '',
        candidate_id TEXT NOT NULL DEFAULT '',
        verdict TEXT NOT NULL DEFAULT '',
        safety_veto INTEGER NOT NULL DEFAULT 0,
        queue_eligible INTEGER NOT NULL DEFAULT 0,
        issued_at TEXT NOT NULL DEFAULT '',
        value TEXT NOT NULL
      );
      CREATE TRIGGER IF NOT EXISTS no_roleplay_receipt_update BEFORE UPDATE ON roleplay_n1_receipts BEGIN SELECT RAISE(ABORT,'immutable'); END;
      CREATE TRIGGER IF NOT EXISTS no_roleplay_receipt_delete BEFORE DELETE ON roleplay_n1_receipts BEGIN SELECT RAISE(ABORT,'immutable'); END;

      CREATE TABLE IF NOT EXISTS roleplay_n1_verification_events(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        receipt_id TEXT,
        ok INTEGER NOT NULL,
        code TEXT NOT NULL,
        created_at TEXT NOT NULL
      );
      CREATE TRIGGER IF NOT EXISTS no_roleplay_verification_update BEFORE UPDATE ON roleplay_n1_verification_events BEGIN SELECT RAISE(ABORT,'immutable'); END;
      CREATE TRIGGER IF NOT EXISTS no_roleplay_verification_delete BEFORE DELETE ON roleplay_n1_verification_events BEGIN SELECT RAISE(ABORT,'immutable'); END;
    `);

    // Migração idempotente para bases criadas antes da adição de colunas indexadas (2 PRAGMAs agrupados)
    const manifestCols = new Set(
      conn.prepare('PRAGMA table_info(roleplay_n1_manifests)').all().map(row => row.name),
    );
    if (!manifestCols.has('scenario_id')) {
      conn.exec("ALTER TABLE roleplay_n1_manifests ADD COLUMN scenario_id TEXT NOT NULL DEFAULT '';");
    }
    if (!manifestCols.has('created_at')) {
      conn.exec("ALTER TABLE roleplay_n1_manifests ADD COLUMN created_at TEXT NOT NULL DEFAULT '';");
    }

    const receiptCols = new Set(
      conn.prepare('PRAGMA table_info(roleplay_n1_receipts)').all().map(row => row.name),
    );
    if (!receiptCols.has('chain_seq')) {
      conn.exec('ALTER TABLE roleplay_n1_receipts ADD COLUMN chain_seq INTEGER NOT NULL DEFAULT 1;');
    }
    if (!receiptCols.has('prev_receipt_digest')) {
      conn.exec("ALTER TABLE roleplay_n1_receipts ADD COLUMN prev_receipt_digest TEXT NOT NULL DEFAULT '';");
    }
    if (!receiptCols.has('receipt_digest')) {
      conn.exec("ALTER TABLE roleplay_n1_receipts ADD COLUMN receipt_digest TEXT NOT NULL DEFAULT '';");
    }
    if (!receiptCols.has('chain_hash')) {
      conn.exec("ALTER TABLE roleplay_n1_receipts ADD COLUMN chain_hash TEXT NOT NULL DEFAULT '';");
    }
    if (!receiptCols.has('candidate_id')) {
      conn.exec("ALTER TABLE roleplay_n1_receipts ADD COLUMN candidate_id TEXT NOT NULL DEFAULT '';");
    }
    if (!receiptCols.has('verdict')) {
      conn.exec("ALTER TABLE roleplay_n1_receipts ADD COLUMN verdict TEXT NOT NULL DEFAULT '';");
    }
    if (!receiptCols.has('safety_veto')) {
      conn.exec('ALTER TABLE roleplay_n1_receipts ADD COLUMN safety_veto INTEGER NOT NULL DEFAULT 0;');
    }
    if (!receiptCols.has('queue_eligible')) {
      conn.exec('ALTER TABLE roleplay_n1_receipts ADD COLUMN queue_eligible INTEGER NOT NULL DEFAULT 0;');
    }
    if (!receiptCols.has('issued_at')) {
      conn.exec("ALTER TABLE roleplay_n1_receipts ADD COLUMN issued_at TEXT NOT NULL DEFAULT '';");
    }

    conn.exec(`
      CREATE INDEX IF NOT EXISTS roleplay_n1_manifests_scenario ON roleplay_n1_manifests(scenario_id);
      CREATE INDEX IF NOT EXISTS roleplay_n1_receipts_manifest ON roleplay_n1_receipts(manifest_id);
      CREATE INDEX IF NOT EXISTS roleplay_n1_receipts_chain_seq ON roleplay_n1_receipts(chain_seq);
      CREATE INDEX IF NOT EXISTS roleplay_n1_receipts_digest ON roleplay_n1_receipts(receipt_digest);
      CREATE INDEX IF NOT EXISTS roleplay_n1_receipts_verdict_eligible ON roleplay_n1_receipts(verdict, queue_eligible, safety_veto);
      DROP INDEX IF EXISTS roleplay_n1_receipts_candidate_issued;
      CREATE INDEX IF NOT EXISTS roleplay_n1_receipts_candidate_issued_seq ON roleplay_n1_receipts(candidate_id, issued_at DESC, chain_seq DESC);
      CREATE INDEX IF NOT EXISTS roleplay_n1_verification_ok_code ON roleplay_n1_verification_events(ok, code);
    `);
  });
}

function recordVerificationEvent(receiptId, ok, code) {
  roleplayTables();
  db().prepare(
    'INSERT INTO roleplay_n1_verification_events(receipt_id, ok, code, created_at) VALUES(?, ?, ?, ?)',
  ).run(receiptId ? String(receiptId).slice(0, 80) : null, ok ? 1 : 0, String(code || 'unknown').slice(0, 64), new Date().toISOString());
}

function getChainHead() {
  roleplayTables();
  const row = db()
    .prepare('SELECT chain_seq, receipt_digest, chain_hash FROM roleplay_n1_receipts ORDER BY chain_seq DESC, rowid DESC LIMIT 1')
    .get();
  if (!row || !row.receipt_digest) {
    return { chainSeq: 0, receiptDigest: GENESIS_RECEIPT_DIGEST, chainHash: null };
  }
  return { chainSeq: Number(row.chain_seq) || 0, receiptDigest: row.receipt_digest, chainHash: row.chain_hash };
}

export function getRoleplayChainSummary(connection = db()) {
  roleplayTables(connection);
  const stats = connection
    .prepare('SELECT COUNT(*) AS total, COALESCE(MAX(chain_seq), 0) AS maxChainSeq FROM roleplay_n1_receipts')
    .get();
  const head = connection
    .prepare('SELECT chain_seq, receipt_digest, chain_hash FROM roleplay_n1_receipts ORDER BY chain_seq DESC, rowid DESC LIMIT 1')
    .get();
  return {
    verificationMode: 'summary',
    length: Number(stats?.total || 0),
    maxChainSeq: Number(stats?.maxChainSeq || 0),
    headReceiptDigest: head?.receipt_digest || null,
    headChainHash: head?.chain_hash || null,
  };
}

export function getRoleplayMetrics() {
  roleplayTables();
  const agg = db().prepare(`
    SELECT
      COUNT(*) AS total,
      COALESCE(SUM(CASE WHEN verdict = 'ELIGIBLE_N1' THEN 1 ELSE 0 END), 0) AS approved,
      COALESCE(SUM(CASE WHEN verdict = 'NEEDS_TRAINING' THEN 1 ELSE 0 END), 0) AS needsTraining,
      COALESCE(SUM(CASE WHEN safety_veto = 1 OR verdict = 'BLOCKED' THEN 1 ELSE 0 END), 0) AS safetyVeto,
      COALESCE(SUM(CASE WHEN verdict = 'INDETERMINATE' THEN 1 ELSE 0 END), 0) AS indeterminate,
      COALESCE(SUM(CASE WHEN queue_eligible = 1 THEN 1 ELSE 0 END), 0) AS queueEligible
    FROM roleplay_n1_receipts
  `).get();
  const failAgg = db().prepare(`
    SELECT COUNT(*) AS verificationFailures
    FROM roleplay_n1_verification_events
    WHERE ok = 0
  `).get();
  return {
    total: Number(agg?.total || 0),
    approved: Number(agg?.approved || 0),
    needsTraining: Number(agg?.needsTraining || 0),
    safetyVeto: Number(agg?.safetyVeto || 0),
    indeterminate: Number(agg?.indeterminate || 0),
    verificationFailures: Number(failAgg?.verificationFailures || 0),
    queueEligible: Number(agg?.queueEligible || 0),
  };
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
    .prepare('SELECT value FROM roleplay_n1_receipts ORDER BY chain_seq DESC, rowid DESC LIMIT 50')
    .all()
    .map(row => JSON.parse(row.value));
  const metrics = getRoleplayMetrics();
  const chainSummary = getRoleplayChainSummary();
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
    metrics,
    chainSummary,
  };
}

export function roleplayMetricsReport(user) {
  requireOwner(user);
  return {
    metrics: getRoleplayMetrics(),
    chain: verifyReceiptChain(),
  };
}

export function roleplayChainStatus(user, options = {}) {
  requireOwner(user);
  const chain = verifyReceiptChain(null, null, { forceFull: Boolean(options?.forceFull) });
  if (!chain.valid) {
    recordVerificationEvent(chain.brokenReceiptId, false, chain.code);
  }
  return chain;
}

export function roleplayEligibilityCheck(user, searchParams) {
  requireOwner(user);
  roleplayTables();
  const receiptId = searchParams?.get('receiptId')?.trim() || '';
  const candidateId = searchParams?.get('candidateId')?.trim() || '';
  if (receiptId) assertNoControlChars(receiptId, 'receiptId');
  if (candidateId) assertNoControlChars(candidateId, 'candidateId');

  const chain = verifyReceiptChain();
  let row = null;
  if (receiptId) {
    row = db().prepare('SELECT manifest_id, value FROM roleplay_n1_receipts WHERE id=?').get(receiptId);
  } else if (candidateId) {
    row = db()
      .prepare('SELECT manifest_id, value FROM roleplay_n1_receipts WHERE candidate_id=? ORDER BY issued_at DESC, chain_seq DESC LIMIT 1')
      .get(candidateId);
  }
  if (!row) {
    return evaluateQueueN1Eligibility({ receipt: null, manifest: null, chain, candidateId: candidateId || null });
  }
  const receipt = JSON.parse(row.value);
  const manifestRow = db().prepare('SELECT value FROM roleplay_n1_manifests WHERE id=?').get(row.manifest_id);
  const manifest = manifestRow ? JSON.parse(manifestRow.value) : null;
  return evaluateQueueN1Eligibility({ receipt, manifest, chain, candidateId: candidateId || receipt.candidateId });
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
    db().prepare('INSERT INTO roleplay_n1_manifests(id,scenario_id,created_at,value) VALUES(?,?,?,?)').run(
      check.manifestDigest,
      check.manifest.scenarioId,
      check.manifest.createdAt,
      JSON.stringify(check.manifest),
    );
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
    ? normalizeNonEmptyString(input.receiptId, 'receiptId', 3, 80)
    : randomUUID();
  const issuedAt = typeof input?.issuedAt === 'string' && input.issuedAt.trim()
    ? normalizeNonEmptyString(input.issuedAt, 'issuedAt', 20, 40)
    : new Date().toISOString();

  const head = getChainHead();
  const prevReceiptDigest = typeof input?.prevReceiptDigest === 'string' && input.prevReceiptDigest.trim()
    ? normalizeNonEmptyString(input.prevReceiptDigest, 'prevReceiptDigest', 64, 64)
    : head.receiptDigest;
  const chainSeq = input?.chainSeq !== undefined
    ? normalizeInteger(input.chainSeq, 'chainSeq', 1, 1000000000)
    : head.chainSeq + 1;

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
    prevReceiptDigest,
    chainSeq,
    scoreBps: scored.scoreBps,
    minPassScoreBps: scored.minPassScoreBps,
    safetyVetoTriggered: scored.safetyVetoTriggered,
    adversarialFlags: scored.adversarialFlags,
    verdict: scored.verdict,
    queueEligible: scored.queueEligible,
    criteriaResults: scored.criteriaResults,
    issuedAt,
    issuerPublicKey: user.publicKey,
  });

  const receiptDigest = computeCapabilityReceiptDigest(receiptPayload);
  const chainHash = computeReceiptChainHash(receiptPayload.prevReceiptDigest, receiptDigest);
  const statement = capabilityReceiptSigningStatement(receiptDigest);

  if (!input?.signature) {
    return {
      stage: 'challenge',
      manifestDigest: manifest.manifestDigest,
      receiptPayload,
      receiptDigest,
      chainHash,
      statement,
    };
  }

  demand(
    receiptPayload.prevReceiptDigest === head.receiptDigest && receiptPayload.chainSeq === head.chainSeq + 1,
    409,
    'A cabeça da cadeia de recibos avançou; solicite novo challenge antes de assinar.',
  );

  const receipt = { ...receiptPayload, receiptDigest, chainHash, signature: String(input.signature).trim() };
  const verification = validateCapabilityEvaluationReceipt(receipt, manifest);
  if (!verification.valid) {
    recordVerificationEvent(receipt.receiptId, false, verification.code);
  }
  demand(verification.valid, verification.status, verification.reason);

  const existing = db().prepare('SELECT value FROM roleplay_n1_receipts WHERE id=?').get(receipt.receiptId);
  if (!existing) {
    db().prepare(`
      INSERT INTO roleplay_n1_receipts(
        id, manifest_id, chain_seq, prev_receipt_digest, receipt_digest, chain_hash,
        candidate_id, verdict, safety_veto, queue_eligible, issued_at, value
      ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)
    `).run(
      receipt.receiptId,
      manifest.manifestDigest,
      receipt.chainSeq,
      receipt.prevReceiptDigest,
      receipt.receiptDigest,
      receipt.chainHash,
      receipt.candidateId,
      receipt.verdict,
      receipt.safetyVetoTriggered ? 1 : 0,
      receipt.queueEligible ? 1 : 0,
      receipt.issuedAt,
      JSON.stringify(receipt),
    );
    appendEvent(user.id, 'roleplay_n1_receipt_issued', 'evaluation:roleplay:' + receipt.receiptId, {
      scenarioId: receipt.scenarioId,
      manifestDigest: receipt.manifestDigest,
      receiptDigest: receipt.receiptDigest,
      prevReceiptDigest: receipt.prevReceiptDigest,
      chainHash: receipt.chainHash,
      chainSeq: receipt.chainSeq,
      candidateId: receipt.candidateId,
      scoreBps: receipt.scoreBps,
      verdict: receipt.verdict,
      queueEligible: receipt.queueEligible,
    });
  }

  const eligibility = evaluateQueueN1Eligibility({ receipt, manifest });

  return {
    stage: 'issued',
    receipt,
    verification,
    eligibility,
  };
}

export function verifyRoleplayReceipt(user, input) {
  requireOwner(user);
  roleplayTables();
  if (typeof input?.receiptId === 'string' && input.receiptId.trim()) {
    const receiptId = normalizeNonEmptyString(input.receiptId, 'receiptId', 3, 80);
    const row = db().prepare('SELECT manifest_id, value FROM roleplay_n1_receipts WHERE id=?').get(receiptId);
    demand(row, 404, 'CapabilityEvaluationReceipt não encontrado.');
    const receipt = JSON.parse(row.value);
    const manifestRow = db().prepare('SELECT value FROM roleplay_n1_manifests WHERE id=?').get(row.manifest_id);
    const manifest = manifestRow ? JSON.parse(manifestRow.value) : null;
    const result = validateCapabilityEvaluationReceipt(receipt, manifest);
    recordVerificationEvent(receiptId, result.valid, result.code);
    return result;
  }
  const result = validateCapabilityEvaluationReceipt(input?.receipt, input?.manifest ?? null);
  recordVerificationEvent(input?.receipt?.receiptId ?? null, result.valid, result.code);
  return result;
}

export {
  ROLEPLAY_CHAIN_ERROR_FALLBACK,
  ROLEPLAY_QUEUE_CHAIN_ERROR_REASON,
  resolveRoleplayChainState,
  resolveQueueEligibilityReason,
} from './client.ts';
