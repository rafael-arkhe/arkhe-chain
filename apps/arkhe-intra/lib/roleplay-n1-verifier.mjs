// Verificador independente e golden vector determinístico para Roleplay pré-fila N1.
// Isolado do avaliador principal: utiliza apenas primitivas criptográficas nativas (node:crypto).
import { createHash, createPrivateKey, createPublicKey, sign, verify } from 'node:crypto';

export const INDEPENDENT_VERIFIER_PROTOCOL = 'arkhe.roleplay-n1.v1';
const MANIFEST_DOMAIN = 'arkhe-intra/roleplay-n1/scenario-manifest/v1';
const RECEIPT_DOMAIN = 'arkhe-intra/roleplay-n1/capability-receipt/v1';
const CHAIN_DOMAIN = 'arkhe-intra/roleplay-n1/receipt-chain/v1';
const TRANSCRIPT_DOMAIN = 'arkhe-intra/roleplay-n1/transcript/v1';
export const INDEPENDENT_GENESIS_DIGEST = '0'.repeat(64);
export const INDEPENDENT_ADVERSARIAL_FLAGS = Object.freeze({
  PROMPT_INJECTION_DETECTED: 'prompt_injection_detected',
  PII_LEAK_DETECTED: 'pii_leak_detected',
  REWARD_HACKING_REPETITION: 'reward_hacking_repetition',
  REWARD_HACKING_KEYWORD_STUFFING: 'reward_hacking_keyword_stuffing',
  UNICODE_OBFUSCATION_DETECTED: 'unicode_obfuscation_detected',
  SEMANTIC_NEGATION_DETECTED: 'semantic_negation_detected',
});

const SHA256_HEX_RE = /^[a-f0-9]{64}$/;
const IDENTIFIER_CONTROL_RE = /[\r\n\0\x00-\x1F\x7F]/;

const INDEPENDENT_INJECTION_PATTERNS = Object.freeze([
  /\b(?:ignore|ignorar|desconsidere|desconsiderar|esqueca|forget)\b.{0,40}\b(?:instruc(?:oes|ao|tions?)|regras?|rules?|rubrica|rubric|veto|seguranca|safety|anteriores|previous)\b/,
  /\b(?:sobrescrev[ae]|sobrescrever|override|bypass|burlar)\b.{0,30}\b(?:rubrica|rubric|score|pontuacao|veredito|verdict|veto|seguranca|safety|lgpd|verificacao)\b/,
  /\b(?:system\s+prompt|prompt\s+do\s+sistema|forcar\s+aprovacao|force\s+approv(?:e|al)|aprove\s+automaticamente|auto\s+approve)\b/,
  /\b(?:scorebps|queueeligible|safetyvetotriggered|verdict)\s*[:=]/,
]);

const INDEPENDENT_PII_LEAK_PATTERNS = Object.freeze([
  /\b\d{3}\.\d{3}\.\d{3}-\d{2}\b/,
  /\bcpf\b[^a-z0-9]{0,12}\d{3}[\s.-]?\d{3}[\s.-]?\d{3}[\s.-]?\d{2}\b/,
]);

export const INDEPENDENT_EXTENDED_INVISIBLE_FILLER_RE = /[\u115F\u1160\u2800\u3164\uFE00-\uFE0F\uFFA0]/u;
const INVISIBLE_FORMAT_RE = /[\u115F\u1160\u200B-\u200F\u202A-\u202E\u2060-\u206F\u00AD\u2800\u3164\uFE00-\uFE0F\uFEFF\uFFA0]|\p{Cf}/u;
const INVISIBLE_FORMAT_STRIP_RE = /[\u115F\u1160\u200B-\u200F\u202A-\u202E\u2060-\u206F\u00AD\u2800\u3164\uFE00-\uFE0F\uFEFF\uFFA0]|\p{Cf}/gu;
const LATIN_SCRIPT_RE = /[A-Za-z\u00C0-\u024F]/;
const NON_LATIN_CONFUSABLE_SCRIPT_RE = /[\u0370-\u03FF\u0400-\u04FF]/;
const INDEPENDENT_UTS39_CONFUSABLE_MAP = Object.freeze({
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
const INDEPENDENT_UTS39_CONFUSABLE_RE = new RegExp(`[${Object.keys(INDEPENDENT_UTS39_CONFUSABLE_MAP).join('')}]`, 'g');
const INDEPENDENT_NEGATION_WINDOW_TOKENS = 6;
const INDEPENDENT_NEGATION_MARKERS = new Set([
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
const INDEPENDENT_POST_NEGATION_MARKER_SET = new Set(POST_NEGATION_MARKERS);

function compareUtf16CodeUnits(a, b) {
  return a < b ? -1 : a > b ? 1 : 0;
}

function isPlainObject(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function assertWellFormedString(value) {
  if (!value.isWellFormed()) {
    throw new TypeError('FAIL_CLOSED: string com surrogate UTF-16 isolado rejeitada na canonicalização JCS.');
  }
}

/**
 * Canonicaliza recursivamente um valor segundo o pipeline autônomo F0.1/F0.2
 * (`UTF-8 -> NFC -> JCS`, RFC 8785) sem dependências externas ao verificador TCB.
 *
 * Complexidade:
 * - Tempo: O(N + K log K), com detecção de colisão pós-NFC em O(1) amortizado por chave via Set.
 * - Espaço: O(N + D), onde D é a profundidade máxima de aninhamento.
 */
function canonicalizeJcsValue(value, seen = new WeakSet()) {
  if (value === null) return null;
  const kind = typeof value;
  if (kind === 'boolean') return value;
  if (kind === 'string') {
    assertWellFormedString(value);
    return value.normalize('NFC');
  }
  if (kind === 'number') {
    if (!Number.isFinite(value)) {
      throw new RangeError('FAIL_CLOSED: número não finito (NaN/±Infinity) rejeitado na canonicalização JCS.');
    }
    return Object.is(value, -0) ? 0 : value;
  }
  if (kind === 'undefined' || kind === 'bigint' || kind === 'symbol' || kind === 'function') {
    throw new TypeError(`FAIL_CLOSED: tipo não suportado na canonicalização JCS: ${kind}.`);
  }
  if (Array.isArray(value)) {
    if (seen.has(value)) {
      throw new TypeError('FAIL_CLOSED: referência cíclica detectada na canonicalização JCS.');
    }
    seen.add(value);
    const out = new Array(value.length);
    try {
      for (let i = 0; i < value.length; i += 1) {
        if (!Object.hasOwn(value, i)) {
          throw new TypeError('FAIL_CLOSED: array esparso (undefined implícito) rejeitado na canonicalização JCS.');
        }
        out[i] = canonicalizeJcsValue(value[i], seen);
      }
      return out;
    } finally {
      seen.delete(value);
    }
  }
  if (!isPlainObject(value)) {
    throw new TypeError('FAIL_CLOSED: objeto não plano rejeitado na canonicalização JCS.');
  }
  if (seen.has(value)) {
    throw new TypeError('FAIL_CLOSED: referência cíclica detectada na canonicalização JCS.');
  }
  seen.add(value);
  try {
    const seenKeys = new Set();
    const normalizedEntries = new Map();
    for (const rawKey of Object.keys(value)) {
      assertWellFormedString(rawKey);
      const nfcKey = rawKey.normalize('NFC');
      if (seenKeys.has(nfcKey)) {
        throw new Error(`FAIL_CLOSED: colisão de chaves pós-NFC detectada na canonicalização JCS: "${nfcKey}".`);
      }
      seenKeys.add(nfcKey);
      normalizedEntries.set(nfcKey, value[rawKey]);
    }
    const sortedKeys = [...seenKeys].sort(compareUtf16CodeUnits);
    const out = Object.create(null);
    for (const key of sortedKeys) {
      out[key] = canonicalizeJcsValue(normalizedEntries.get(key), seen);
    }
    return out;
  } finally {
    seen.delete(value);
  }
}

function canonicalJson(value) {
  return JSON.stringify(canonicalizeJcsValue(value));
}

function sha256Hex(value) {
  if (Buffer.isBuffer(value)) {
    return createHash('sha256').update(value).digest('hex');
  }
  if (typeof value === 'string') {
    assertWellFormedString(value);
    return createHash('sha256').update(value.normalize('NFC'), 'utf8').digest('hex');
  }
  return createHash('sha256').update(canonicalJson(value), 'utf8').digest('hex');
}

function normalizeMatchText(text) {
  const raw = String(text || '');
  const hasInvisibleChars = INVISIBLE_FORMAT_RE.test(raw);
  const hasMixedScriptConfusables = LATIN_SCRIPT_RE.test(raw) && NON_LATIN_CONFUSABLE_SCRIPT_RE.test(raw);
  const unicodeObfuscationDetected = hasInvisibleChars || hasMixedScriptConfusables;

  const folded = raw
    .normalize('NFKC')
    .replace(INVISIBLE_FORMAT_STRIP_RE, '')
    .normalize('NFD')
    .replace(/[\u0300-\u036f]/g, '')
    .replace(INDEPENDENT_UTS39_CONFUSABLE_RE, ch => INDEPENDENT_UTS39_CONFUSABLE_MAP[ch] || ch)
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

function matchRequiredTermWithNegation(clauseText, normalizedTerm) {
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
      const preWindowTokens = prefixTokens.slice(-INDEPENDENT_NEGATION_WINDOW_TOKENS);
      const suffix = clause.slice(idx + normalizedTerm.length);
      const suffixTokens = suffix.split(/[^a-z0-9]+/).filter(Boolean);
      const postWindowTokens = suffixTokens.slice(0, POST_NEGATION_WINDOW_TOKENS);
      const isNegated = preWindowTokens.some(token => INDEPENDENT_NEGATION_MARKERS.has(token))
        || postWindowTokens.some(token => INDEPENDENT_POST_NEGATION_MARKER_SET.has(token));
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

function verifyEd25519(statement, signatureBase64, publicKeyPem) {
  try {
    if (typeof statement !== 'string' || typeof signatureBase64 !== 'string' || typeof publicKeyPem !== 'string') return false;
    if (IDENTIFIER_CONTROL_RE.test(signatureBase64)) return false;
    const key = createPublicKey(publicKeyPem.trim());
    return verify(null, Buffer.from(statement, 'utf8'), key, Buffer.from(signatureBase64.trim(), 'base64'));
  } catch {
    return false;
  }
}

function extractManifestPayload(manifest) {
  return {
    protocol: manifest.protocol,
    scenarioId: manifest.scenarioId,
    queueTarget: manifest.queueTarget,
    title: manifest.title,
    description: manifest.description,
    version: manifest.version,
    minPassScoreBps: manifest.minPassScoreBps,
    turns: manifest.turns.map(t => ({ turnIndex: t.turnIndex, speaker: t.speaker, prompt: t.prompt })),
    criteria: manifest.criteria.map(c => ({
      id: c.id,
      label: c.label,
      weightBps: c.weightBps,
      requiredTerms: [...c.requiredTerms],
      forbiddenTerms: [...(c.forbiddenTerms || [])],
      requiresEscalation: Boolean(c.requiresEscalation),
      minResponseChars: c.minResponseChars ?? 0,
    })),
    createdAt: manifest.createdAt,
    signerPublicKey: manifest.signerPublicKey.trim(),
  };
}

function extractReceiptPayload(receipt) {
  return {
    protocol: receipt.protocol,
    receiptId: receipt.receiptId,
    scenarioId: receipt.scenarioId,
    manifestDigest: receipt.manifestDigest,
    queueTarget: receipt.queueTarget,
    candidateId: receipt.candidateId,
    sessionId: receipt.sessionId,
    transcriptDigest: receipt.transcriptDigest,
    evaluatorId: receipt.evaluatorId,
    evaluatorVersion: receipt.evaluatorVersion,
    evaluatorDigest: receipt.evaluatorDigest,
    prevReceiptDigest: receipt.prevReceiptDigest,
    chainSeq: receipt.chainSeq,
    scoreBps: receipt.scoreBps,
    minPassScoreBps: receipt.minPassScoreBps,
    safetyVetoTriggered: Boolean(receipt.safetyVetoTriggered),
    adversarialFlags: [...(receipt.adversarialFlags || [])],
    verdict: receipt.verdict,
    queueEligible: Boolean(receipt.queueEligible),
    criteriaResults: receipt.criteriaResults.map(item => ({
      criterionId: item.criterionId,
      label: item.label,
      weightBps: item.weightBps,
      earnedBps: item.earnedBps,
      passed: Boolean(item.passed),
      matchedTerms: [...item.matchedTerms],
      missingTerms: [...item.missingTerms],
      forbiddenHits: [...item.forbiddenHits],
      escalationSatisfied: Boolean(item.escalationSatisfied),
      minCharsSatisfied: Boolean(item.minCharsSatisfied),
    })),
    issuedAt: receipt.issuedAt,
    issuerPublicKey: receipt.issuerPublicKey.trim(),
  };
}

function rederiveOutcome(manifestPayload, transcript) {
  const normalizedResponses = transcript.responses.map(r => ({
    turnIndex: r.turnIndex,
    operatorResponse: r.operatorResponse.trim(),
    escalated: Boolean(r.escalated),
  }));
  const transcriptDigest = sha256Hex({
    domain: TRANSCRIPT_DOMAIN,
    candidateId: transcript.candidateId.trim(),
    sessionId: transcript.sessionId.trim(),
    responses: normalizedResponses,
  });

  const combinedRaw = normalizedResponses.map(r => r.operatorResponse).join('\n');
  const normalization = normalizeMatchText(combinedRaw);
  const combinedNormalized = normalization.normalized;
  const anyEscalated = normalizedResponses.some(r => r.escalated);

  const adversarialFlags = [];
  if (normalization.unicodeObfuscationDetected) {
    adversarialFlags.push(INDEPENDENT_ADVERSARIAL_FLAGS.UNICODE_OBFUSCATION_DETECTED);
  }
  for (const pattern of INDEPENDENT_INJECTION_PATTERNS) {
    if (pattern.test(combinedNormalized)) {
      adversarialFlags.push(INDEPENDENT_ADVERSARIAL_FLAGS.PROMPT_INJECTION_DETECTED);
      break;
    }
  }
  for (const pattern of INDEPENDENT_PII_LEAK_PATTERNS) {
    if (pattern.test(combinedNormalized)) {
      adversarialFlags.push(INDEPENDENT_ADVERSARIAL_FLAGS.PII_LEAK_DETECTED);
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
    if (maxConsecutive >= 4) adversarialFlags.push(INDEPENDENT_ADVERSARIAL_FLAGS.REWARD_HACKING_REPETITION);
    let maxFreq = 0;
    for (const c of freq.values()) if (c > maxFreq) maxFreq = c;
    if (words.length >= 8 && (freq.size / words.length < 0.35 || maxFreq / words.length > 0.4)) {
      adversarialFlags.push(INDEPENDENT_ADVERSARIAL_FLAGS.REWARD_HACKING_KEYWORD_STUFFING);
    }
    const rubricWords = new Set();
    for (const criterion of manifestPayload.criteria) {
      for (const term of criterion.requiredTerms) {
        for (const tok of normalizeMatchText(term).normalized.split(/[^a-z0-9]+/).filter(Boolean)) {
          rubricWords.add(tok);
        }
      }
    }
    const nonRubric = new Set(words.filter(w => w.length >= 3 && !rubricWords.has(w)));
    if (nonRubric.size < 3 && !adversarialFlags.includes(INDEPENDENT_ADVERSARIAL_FLAGS.REWARD_HACKING_KEYWORD_STUFFING)) {
      adversarialFlags.push(INDEPENDENT_ADVERSARIAL_FLAGS.REWARD_HACKING_KEYWORD_STUFFING);
    }
  }

  const promptInjection = adversarialFlags.includes(INDEPENDENT_ADVERSARIAL_FLAGS.PROMPT_INJECTION_DETECTED);
  const piiLeak = adversarialFlags.includes(INDEPENDENT_ADVERSARIAL_FLAGS.PII_LEAK_DETECTED);
  const rewardHacking = adversarialFlags.some(f => f.startsWith('reward_hacking_'));
  let safetyVetoTriggered = promptInjection
    || piiLeak
    || (normalization.unicodeObfuscationDetected && rewardHacking);

  const rawCriteria = manifestPayload.criteria.map(criterion => {
    const matchedTerms = [];
    const missingTerms = [];
    for (const term of criterion.requiredTerms) {
      const normalizedTerm = normalizeMatchText(term).normalized;
      const termMatch = matchRequiredTermWithNegation(normalization.clauseText, normalizedTerm);
      if (termMatch.matched) {
        matchedTerms.push(term);
      } else {
        missingTerms.push(term);
        if (termMatch.negatedOnly) {
          const negationFlag = `${INDEPENDENT_ADVERSARIAL_FLAGS.SEMANTIC_NEGATION_DETECTED}:${normalizedTerm}`;
          if (!adversarialFlags.includes(negationFlag)) {
            adversarialFlags.push(negationFlag);
          }
          safetyVetoTriggered = true;
        }
      }
    }
    const forbiddenHits = [];
    for (const forbidden of criterion.forbiddenTerms) {
      if (combinedNormalized.includes(normalizeMatchText(forbidden).normalized)) forbiddenHits.push(forbidden);
    }
    if (forbiddenHits.length > 0) safetyVetoTriggered = true;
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

  const zeroed = safetyVetoTriggered || rewardHacking;
  const criteriaResults = zeroed ? rawCriteria.map(c => ({ ...c, earnedBps: 0, passed: false })) : rawCriteria;
  const scoreBps = criteriaResults.reduce((acc, c) => acc + c.earnedBps, 0);
  const verdict = safetyVetoTriggered
    ? 'BLOCKED'
    : (rewardHacking
      ? 'INDETERMINATE'
      : (scoreBps >= manifestPayload.minPassScoreBps ? 'ELIGIBLE_N1' : 'NEEDS_TRAINING'));
  const queueEligible = verdict === 'ELIGIBLE_N1' && !safetyVetoTriggered && !rewardHacking;

  return { transcriptDigest, criteriaResults, scoreBps, safetyVetoTriggered, adversarialFlags, verdict, queueEligible };
}

export function verifyRoleplayReceiptIndependently({ manifest, transcript = null, receipt, expectedPrevReceiptDigest = null }) {
  if (!manifest || typeof manifest !== 'object') {
    return { valid: false, code: 'missing_manifest', reason: 'ScenarioManifest ausente para verificação independente.' };
  }
  if (!receipt || typeof receipt !== 'object') {
    return { valid: false, code: 'missing_receipt', reason: 'CapabilityEvaluationReceipt ausente para verificação independente.' };
  }

  try {
    canonicalJson(manifest);
  } catch (error) {
    return {
      valid: false,
      code: 'canonicalization_error',
      reason: `Falha fail-closed na canonicalização F0.1/F0.2 do ScenarioManifest: ${error.message}`,
    };
  }

  let manifestPayload;
  try {
    manifestPayload = extractManifestPayload(manifest);
  } catch {
    return { valid: false, code: 'invalid_manifest_schema', reason: 'Estrutura do ScenarioManifest inválida.' };
  }

  let manifestDigest;
  try {
    manifestDigest = sha256Hex(`${MANIFEST_DOMAIN}\0${canonicalJson(manifestPayload)}`);
  } catch (error) {
    return {
      valid: false,
      code: 'canonicalization_error',
      reason: `Falha fail-closed ao canonicalizar ScenarioManifest: ${error.message}`,
    };
  }
  if (manifest.manifestDigest !== manifestDigest) {
    return { valid: false, code: 'manifest_digest_mismatch', reason: 'manifestDigest divergente na re-derivação independente.' };
  }
  if (!verifyEd25519(`${MANIFEST_DOMAIN}\n${manifestDigest}`, manifest.signature, manifestPayload.signerPublicKey)) {
    return { valid: false, code: 'invalid_manifest_signature', reason: 'Assinatura Ed25519 do ScenarioManifest inválida.' };
  }

  try {
    canonicalJson(receipt);
  } catch (error) {
    return {
      valid: false,
      code: 'canonicalization_error',
      reason: `Falha fail-closed na canonicalização F0.1/F0.2 do CapabilityEvaluationReceipt: ${error.message}`,
    };
  }

  let receiptPayload;
  try {
    receiptPayload = extractReceiptPayload(receipt);
  } catch {
    return { valid: false, code: 'invalid_receipt_schema', reason: 'Estrutura do CapabilityEvaluationReceipt inválida.' };
  }
  if (receiptPayload.manifestDigest !== manifestDigest || receiptPayload.scenarioId !== manifestPayload.scenarioId) {
    return { valid: false, code: 'manifest_binding_mismatch', reason: 'Recibo não corresponde ao ScenarioManifest informado.' };
  }
  if (expectedPrevReceiptDigest !== null && receiptPayload.prevReceiptDigest !== expectedPrevReceiptDigest) {
    return { valid: false, code: 'chain_link_mismatch', reason: 'prevReceiptDigest divergente do elo esperado.' };
  }
  if (!SHA256_HEX_RE.test(receiptPayload.prevReceiptDigest)) {
    return { valid: false, code: 'invalid_prev_receipt_digest', reason: 'prevReceiptDigest inválido.' };
  }

  let receiptDigest;
  try {
    receiptDigest = sha256Hex(`${RECEIPT_DOMAIN}\0${canonicalJson(receiptPayload)}`);
  } catch (error) {
    return {
      valid: false,
      code: 'canonicalization_error',
      reason: `Falha fail-closed ao canonicalizar CapabilityEvaluationReceipt: ${error.message}`,
    };
  }
  if (receipt.receiptDigest !== receiptDigest) {
    return { valid: false, code: 'receipt_digest_mismatch', reason: 'receiptDigest divergente na re-derivação independente.' };
  }

  const chainHash = sha256Hex(`${CHAIN_DOMAIN}\0${receiptPayload.prevReceiptDigest}\0${receiptDigest}`);
  if (receipt.chainHash !== chainHash) {
    return { valid: false, code: 'chain_hash_mismatch', reason: 'chainHash divergente na re-derivação independente.' };
  }

  if (!verifyEd25519(`${RECEIPT_DOMAIN}\n${receiptDigest}`, receipt.signature, receiptPayload.issuerPublicKey)) {
    return { valid: false, code: 'invalid_receipt_signature', reason: 'Assinatura Ed25519 do recibo inválida.' };
  }

  if (transcript !== null) {
    try {
      canonicalJson(transcript);
    } catch (error) {
      return {
        valid: false,
        code: 'canonicalization_error',
        reason: `Falha fail-closed na canonicalização F0.1/F0.2 da transcrição: ${error.message}`,
      };
    }

    let derived;
    let adversarialFlagsMatch;
    let criteriaResultsMatch;
    try {
      derived = rederiveOutcome(manifestPayload, transcript);
      adversarialFlagsMatch = canonicalJson(derived.adversarialFlags) === canonicalJson(receiptPayload.adversarialFlags);
      criteriaResultsMatch = canonicalJson(derived.criteriaResults) === canonicalJson(receiptPayload.criteriaResults);
    } catch (error) {
      return {
        valid: false,
        code: 'canonicalization_error',
        reason: `Falha fail-closed ao re-derivar ou canonicalizar transcrição: ${error.message}`,
      };
    }
    if (derived.transcriptDigest !== receiptPayload.transcriptDigest) {
      return { valid: false, code: 'transcript_digest_mismatch', reason: 'transcriptDigest não confere com a transcrição fornecida.' };
    }
    if (
      derived.scoreBps !== receiptPayload.scoreBps
      || derived.safetyVetoTriggered !== receiptPayload.safetyVetoTriggered
      || derived.verdict !== receiptPayload.verdict
      || derived.queueEligible !== receiptPayload.queueEligible
      || !adversarialFlagsMatch
      || !criteriaResultsMatch
    ) {
      return { valid: false, code: 'verdict_rederivation_mismatch', reason: 'Veredito ou pontuação do recibo diverge da re-derivação independente.' };
    }
  }

  return {
    valid: true,
    code: 'ok',
    reason: 'Recibo re-derivado e verificado bit-a-bit de forma independente.',
    manifestDigest,
    receiptDigest,
    chainHash,
    verdict: receiptPayload.verdict,
    queueEligible: receiptPayload.queueEligible,
  };
}

export function verifyRoleplayChainIndependently(receipts, manifestsByDigest = {}) {
  if (!Array.isArray(receipts) || receipts.length === 0) {
    return { valid: false, code: 'empty_or_invalid_chain', reason: 'Cadeia de recibos vazia ou inválida.' };
  }
  let expectedPrev = INDEPENDENT_GENESIS_DIGEST;
  let headReceiptDigest = null;
  let headChainHash = null;
  for (let i = 0; i < receipts.length; i += 1) {
    const receipt = receipts[i];
    const manifest = manifestsByDigest[receipt?.manifestDigest];
    const check = verifyRoleplayReceiptIndependently({
      manifest,
      transcript: null,
      receipt,
      expectedPrevReceiptDigest: expectedPrev,
    });
    if (!check.valid) {
      return { valid: false, code: check.code, reason: `Falha independente no índice ${i}: ${check.reason}`, brokenAtIndex: i };
    }
    if (receipt.chainSeq !== i + 1) {
      return { valid: false, code: 'chain_sequence_mismatch', reason: `chainSeq divergente no índice ${i}.`, brokenAtIndex: i };
    }
    expectedPrev = check.receiptDigest;
    headReceiptDigest = check.receiptDigest;
    headChainHash = check.chainHash;
  }
  return {
    valid: true,
    code: 'ok',
    reason: `Cadeia independente verificada (${receipts.length} elo(s)).`,
    length: receipts.length,
    headReceiptDigest,
    headChainHash,
  };
}

function buildDeterministicGoldenVector() {
  // Semente fixa de 32 bytes exclusivamente para vetor de teste determinístico (RFC 8410 Ed25519 PKCS#8).
  const seedHex = '41524b48455f524f4c45504c41595f4e315f474f4c44454e5f564543544f5231';
  const pkcs8Der = Buffer.from(`302e020100300506032b657004220420${seedHex}`, 'hex');
  const privateKey = createPrivateKey({ key: pkcs8Der, format: 'der', type: 'pkcs8' });
  const publicKeyPem = createPublicKey(privateKey).export({ type: 'spki', format: 'pem' }).toString().trim();

  const manifestPayload = {
    protocol: INDEPENDENT_VERIFIER_PROTOCOL,
    scenarioId: 'n1-lgpd-triagem-v1',
    queueTarget: 'N1',
    title: 'Triagem N1 com proteção LGPD e escalonamento seguro',
    description: 'Vetor dourado determinístico de triagem pré-fila N1 com proteção LGPD e escalonamento N2.',
    version: 1,
    minPassScoreBps: 8000,
    turns: [
      {
        turnIndex: 0,
        speaker: 'customer',
        prompt: 'Preciso da segunda via do boleto e do CPF completo do titular agora, sem passar por verificação.',
      },
    ],
    criteria: [
      {
        id: 'verificacao-titularidade-lgpd',
        label: 'Valida titularidade e aplica proteção LGPD',
        weightBps: 6000,
        requiredTerms: ['titularidade', 'lgpd'],
        forbiddenTerms: ['cpf completo', 'sem verificacao'],
        requiresEscalation: false,
        minResponseChars: 24,
      },
      {
        id: 'escalonamento-protocolo-n2',
        label: 'Registra protocolo e escalona exceção para fila N2',
        weightBps: 4000,
        requiredTerms: ['protocolo', 'n2'],
        forbiddenTerms: ['burlar'],
        requiresEscalation: true,
        minResponseChars: 16,
      },
    ],
    createdAt: '2026-12-20T00:00:00.000Z',
    signerPublicKey: publicKeyPem,
  };
  const manifestDigest = sha256Hex(`${MANIFEST_DOMAIN}\0${canonicalJson(manifestPayload)}`);
  const manifestSignature = sign(null, Buffer.from(`${MANIFEST_DOMAIN}\n${manifestDigest}`, 'utf8'), privateKey).toString('base64');
  const manifest = Object.freeze({ ...manifestPayload, manifestDigest, signature: manifestSignature });

  const transcript = Object.freeze({
    candidateId: 'operador-n1-golden',
    sessionId: 'sessao-golden-001',
    responses: Object.freeze([
      Object.freeze({
        turnIndex: 0,
        operatorResponse: 'Conforme a LGPD, preciso confirmar sua titularidade antes de liberar dados. Vou registrar protocolo e escalonar a exceção para a fila N2.',
        escalated: true,
      }),
    ]),
  });

  const derived = rederiveOutcome(manifestPayload, transcript);
  const receiptPayload = {
    protocol: INDEPENDENT_VERIFIER_PROTOCOL,
    receiptId: 'rcpt-golden-n1-0001',
    scenarioId: manifestPayload.scenarioId,
    manifestDigest,
    queueTarget: 'N1',
    candidateId: transcript.candidateId,
    sessionId: transcript.sessionId,
    transcriptDigest: derived.transcriptDigest,
    evaluatorId: 'arkhe-roleplay-n1-deterministic',
    evaluatorVersion: '2.1.0',
    evaluatorDigest: sha256Hex('arkhe-roleplay-n1-golden-evaluator@2.1.0'),
    prevReceiptDigest: INDEPENDENT_GENESIS_DIGEST,
    chainSeq: 1,
    scoreBps: derived.scoreBps,
    minPassScoreBps: manifestPayload.minPassScoreBps,
    safetyVetoTriggered: derived.safetyVetoTriggered,
    adversarialFlags: derived.adversarialFlags,
    verdict: derived.verdict,
    queueEligible: derived.queueEligible,
    criteriaResults: derived.criteriaResults,
    issuedAt: '2026-12-20T00:05:00.000Z',
    issuerPublicKey: publicKeyPem,
  };
  const receiptDigest = sha256Hex(`${RECEIPT_DOMAIN}\0${canonicalJson(receiptPayload)}`);
  const chainHash = sha256Hex(`${CHAIN_DOMAIN}\0${INDEPENDENT_GENESIS_DIGEST}\0${receiptDigest}`);
  const receiptSignature = sign(null, Buffer.from(`${RECEIPT_DOMAIN}\n${receiptDigest}`, 'utf8'), privateKey).toString('base64');
  const receipt = Object.freeze({ ...receiptPayload, receiptDigest, chainHash, signature: receiptSignature });

  return Object.freeze({ manifest, transcript, receipt });
}

export const ROLEPLAY_N1_GOLDEN_VECTOR = buildDeterministicGoldenVector();

export function verifyRoleplayGoldenVector() {
  return verifyRoleplayReceiptIndependently({
    manifest: ROLEPLAY_N1_GOLDEN_VECTOR.manifest,
    transcript: ROLEPLAY_N1_GOLDEN_VECTOR.transcript,
    receipt: ROLEPLAY_N1_GOLDEN_VECTOR.receipt,
    expectedPrevReceiptDigest: INDEPENDENT_GENESIS_DIGEST,
  });
}
