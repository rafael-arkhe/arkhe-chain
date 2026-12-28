import { createHash, createHmac, randomBytes } from 'node:crypto';

export const DAY_MS = 24 * 60 * 60 * 1000;
export const RETENTION_POLICY_VERSION = '1.0.0';
export const RETENTION_RECEIPT_DOMAIN = 'arkhe-intra/lgpd-retention-purge/v1';
export const DEFAULT_CSP_RETENTION_DAYS = 30;
export const DEFAULT_GOVTECH_RETENTION_DAYS = 180;
export const DEFAULT_INTRA_INVITATION_TTL_MS = 48 * 60 * 60 * 1000;
export const DEFAULT_INTRA_REQUEST_RETENTION_DAYS = 30;
export const DEFAULT_INTRA_ACCOUNT_ACTION_TTL_MS = 10 * 60 * 1000;
export const DEFAULT_INTRA_RECOVERY_GRANT_TTL_MS = 24 * 60 * 60 * 1000;
export const DEFAULT_INTRA_RECOVERY_REQUEST_RETENTION_DAYS = 7;
export const DEFAULT_INTRA_AUDIT_EXPORT_JOB_RETENTION_DAYS = 7;
export const DEFAULT_INTRA_AUTH_LOGIN_HISTORY_RETENTION_DAYS = 90;
export const DEFAULT_INTRA_SECURITY_ALERTS_RETENTION_DAYS = 90;
export const DEFAULT_INTRA_BILLING_OPERATIONAL_RETENTION_DAYS = 90;

export const PII_TOKENS = Object.freeze({
  cpf: '[REDACTED_CPF]',
  cnpj: '[REDACTED_CNPJ]',
  email: '[REDACTED_EMAIL]',
  phone: '[REDACTED_PHONE]',
});

/**
 * Conjunto fechado de chaves aceitas por `createRetentionPolicy()` (disciplina F0.1/F0.2).
 */
export const ALLOWED_RETENTION_POLICY_KEYS = Object.freeze([
  'id',
  'scope',
  'table',
  'column',
  'piiFields',
  'policyStatus',
  'strategy',
  'ttlMs',
  'retentionDays',
  'policyVersion',
  'legalBasis',
]);

/**
 * Conjunto fechado de chaves aceitas nas opções de `purgeExpiredIntraIdentityRecords()`.
 */
export const ALLOWED_INTRA_PURGE_OPTIONS_KEYS = Object.freeze([
  'retentionDays',
]);

/**
 * Conjunto fechado de chaves aceitas nas opções de `purgeExpiredBillingOperationalRecords()`.
 */
export const ALLOWED_BILLING_PURGE_OPTIONS_KEYS = Object.freeze([
  'nowMs',
  'retentionDays',
]);

/**
 * Conjunto fechado de chaves aceitas por `buildPurgeReceipt()` (disciplina F0.1/F0.2).
 */
export const ALLOWED_PURGE_RECEIPT_KEYS = Object.freeze([
  'scope',
  'policyStatus',
  'policyVersion',
  'nowMs',
  'cutoffMs',
  'cutoffDay',
  'tables',
]);

/**
 * Conjunto fechado de chaves aceitas em cada item de `tables` em `buildPurgeReceipt()`.
 */
export const ALLOWED_PURGE_TABLE_KEYS = Object.freeze([
  'table',
  'strategy',
  'deleted',
  'anonymized',
  'shredded',
]);

const VALID_POLICY_STATUSES = new Set(['enforced', 'proposed-not-enforced']);
const VALID_STRATEGIES = new Set(['delete', 'crypto-shred-anonymize']);
const SAFE_IDENTIFIER = /^[a-z_][a-z0-9_]*$/i;

function compareUtf16CodeUnits(a, b) {
  return a < b ? -1 : a > b ? 1 : 0;
}

function isPlainObject(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

/**
 * Valida fail-closed que uma string é UTF-16 bem-formada (conversível sem perdas para UTF-8),
 * rejeitando surrogates UTF-16 isolados (`U+D800..U+DFFF`) antes da normalização Unicode NFC
 * e serialização JCS (RFC 8785 / disciplina F0.1), impedindo substituição silenciosa por U+FFFD.
 *
 * Complexidade: $O(L)$ sobre o comprimento da string (com fast-path $O(1)$ para strings
 * ASCII/Latin1 no V8 via `String.prototype.isWellFormed()`).
 *
 * @param {unknown} value
 * @param {string} [context]
 * @returns {string}
 */
export function assertWellFormedUtf8String(value, context = 'string') {
  if (typeof value !== 'string') {
    throw new TypeError(`FAIL_CLOSED: valor não textual rejeitado em ${context}.`);
  }
  if (!value.isWellFormed()) {
    throw new RangeError(
      `FAIL_CLOSED: string malformada (surrogate UTF-16 isolado, UTF-8 inválido) rejeitada em ${context}.`,
    );
  }
  return value;
}

/**
 * Valida fail-closed que um objeto plano contém apenas chaves pertencentes ao conjunto
 * fechado `allowedKeys`, rejeita surrogates UTF-16 isolados e não apresenta colisões de
 * chaves após normalização Unicode NFC.
 *
 * @param {Record<string, unknown>} obj
 * @param {Iterable<string>} allowedKeys
 * @param {string} [context]
 * @returns {void}
 */
export function assertClosedKeys(obj, allowedKeys, context = 'objeto') {
  if (!isPlainObject(obj)) {
    throw new TypeError(`FAIL_CLOSED: entrada inválida para ${context}; esperado objeto plano.`);
  }
  if (!allowedKeys || typeof allowedKeys[Symbol.iterator] !== 'function') {
    throw new TypeError(`FAIL_CLOSED: conjunto de chaves permitidas inválido para ${context}.`);
  }
  const allowedSet = new Set();
  for (const key of allowedKeys) {
    if (typeof key !== 'string') {
      throw new TypeError(`FAIL_CLOSED: chave permitida não textual em ${context}.`);
    }
    allowedSet.add(assertWellFormedUtf8String(key, `${context}.allowedKeys`).normalize('NFC'));
  }
  const seenKeys = new Set();
  for (const rawKey of Object.keys(obj)) {
    const nfcKey = assertWellFormedUtf8String(rawKey, context).normalize('NFC');
    if (seenKeys.has(nfcKey)) {
      throw new Error(`FAIL_CLOSED: colisão de chaves pós-NFC detectada em ${context}: "${nfcKey}".`);
    }
    seenKeys.add(nfcKey);
    if (!allowedSet.has(nfcKey)) {
      throw new TypeError(`FAIL_CLOSED: chave desconhecida não permitida em ${context}: "${rawKey}".`);
    }
  }
}

/**
 * Canonicaliza recursivamente um valor segundo o pipeline `UTF-8 -> NFC -> JCS` (RFC 8785),
 * rejeitando fail-closed surrogates UTF-16 isolados (`U+D800..U+DFFF`), números não finitos
 * (`NaN`, `±Infinity`), tipos não-JSON (`undefined`, `bigint`, `symbol`, `function`),
 * referências cíclicas e colisões de chaves pós-NFC.
 *
 * @param {unknown} value
 * @param {WeakSet<object>} [seen]
 * @returns {unknown}
 */
export function canonicalizeJcsValue(value, seen = new WeakSet()) {
  if (value === null) return null;
  const kind = typeof value;
  if (kind === 'boolean') return value;
  if (kind === 'string') return assertWellFormedUtf8String(value, 'canonicalizeJcsValue').normalize('NFC');
  if (kind === 'number') {
    if (!Number.isFinite(value)) {
      throw new RangeError('FAIL_CLOSED: número não finito (NaN/Infinity) rejeitado na canonicalização JCS.');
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
    const normalizedEntries = new Map();
    for (const rawKey of Object.keys(value)) {
      const nfcKey = assertWellFormedUtf8String(rawKey, 'canonicalizeJcsValue.key').normalize('NFC');
      if (normalizedEntries.has(nfcKey)) {
        throw new Error(`FAIL_CLOSED: colisão de chaves pós-NFC detectada na canonicalização JCS: "${nfcKey}".`);
      }
      normalizedEntries.set(nfcKey, value[rawKey]);
    }
    const sortedKeys = [...normalizedEntries.keys()].sort(compareUtf16CodeUnits);
    const out = {};
    for (const key of sortedKeys) {
      out[key] = canonicalizeJcsValue(normalizedEntries.get(key), seen);
    }
    return out;
  } finally {
    seen.delete(value);
  }
}

const DEFAULT_SKIP_KEYS = new Set([
  'id',
  'caseId',
  'operationId',
  'digest',
  'hash',
  'previous',
  'sourceDigest',
  'proposalDigest',
  'policyDigest',
  'caseDigest',
  'signature',
  'publicKey',
  'statement',
  'subjectPseudonym',
  'keyMaterial',
  'createdAt',
  'updatedAt',
  'expiresAt',
  'anonymizedAt',
  'at',
]);

/**
 * @typedef {Object} RetentionPolicy
 * @property {string} id
 * @property {string} scope
 * @property {string} table
 * @property {string} [column]
 * @property {readonly string[]} [piiFields]
 * @property {'enforced' | 'proposed-not-enforced'} policyStatus
 * @property {'delete' | 'crypto-shred-anonymize'} strategy
 * @property {number} ttlMs
 * @property {number} retentionDays
 * @property {string} policyVersion
 * @property {string} legalBasis
 */

/**
 * @typedef {Object} RetentionTableResult
 * @property {string} table
 * @property {'delete' | 'crypto-shred-anonymize'} strategy
 * @property {number} deleted
 * @property {number} anonymized
 * @property {number} shredded
 */

/**
 * @typedef {Object} RetentionPurgeReceipt
 * @property {string} domain
 * @property {string} scope
 * @property {'enforced' | 'proposed-not-enforced'} policyStatus
 * @property {string} policyVersion
 * @property {number} executedAtMs
 * @property {string} executedAtIso
 * @property {number | null} cutoffMs
 * @property {string | null} cutoffDay
 * @property {RetentionTableResult[]} tables
 * @property {number} totalDeleted
 * @property {number} totalAnonymized
 * @property {number} totalShredded
 * @property {string} digest
 */

/**
 * @typedef {RetentionPurgeReceipt & { deletedByTable: Readonly<Record<string, number>> }} IntraIdentityPurgeReceipt
 */

/**
 * @typedef {Object} IntraIdentityPurgeOptions
 * @property {number | Record<string, number>} [retentionDays]
 */

/**
 * @typedef {RetentionPurgeReceipt & { deletedByTable: Readonly<Record<string, number>> }} IntraBillingOperationalPurgeReceipt
 */

/**
 * @typedef {Object} IntraBillingOperationalPurgeOptions
 * @property {number | string | Date} [nowMs]
 * @property {number | Record<string, number>} [retentionDays]
 */

/**
 * @typedef {Object} PiiRedactionResult
 * @property {string} text
 * @property {boolean} redacted
 * @property {{ cpf: number, cnpj: number, email: number, phone: number, total: number }} counts
 */

const PLACEHOLDER_VALUE_RE = /^(?:todo|tbd|fixme|placeholder|xxx|n\/a)$/i;

function assertNonPlaceholderString(value, fieldName, context) {
  if (typeof value !== 'string') {
    throw new TypeError(`FAIL_CLOSED: campo textual obrigatório inválido (${fieldName}) em ${context}.`);
  }
  const normalized = assertWellFormedUtf8String(value, `${context}.${fieldName}`).normalize('NFC').trim();
  if (!normalized || PLACEHOLDER_VALUE_RE.test(normalized)) {
    throw new RangeError(`FAIL_CLOSED: valor vazio ou placeholder rejeitado (${fieldName}) em ${context}.`);
  }
  return normalized;
}

function assertNonNegativeSafeInteger(entry, fieldName, context) {
  if (!Object.hasOwn(entry, fieldName)) {
    return 0;
  }
  const raw = entry[fieldName];
  if (typeof raw !== 'number' || !Number.isSafeInteger(raw) || raw < 0) {
    throw new RangeError(
      `FAIL_CLOSED: contador inválido (${fieldName}) em ${context}; esperado inteiro seguro não negativo.`,
    );
  }
  return Object.is(raw, -0) ? 0 : raw;
}

function serializeJcs(canonicalValue) {
  if (canonicalValue === null || typeof canonicalValue !== 'object') {
    return JSON.stringify(canonicalValue);
  }
  if (Array.isArray(canonicalValue)) {
    return `[${canonicalValue.map(serializeJcs).join(',')}]`;
  }
  const keys = Object.keys(canonicalValue).sort(compareUtf16CodeUnits);
  const parts = keys.map((key) => `${JSON.stringify(key)}:${serializeJcs(canonicalValue[key])}`);
  return `{${parts.join(',')}}`;
}

export function sha256Canonical(value) {
  const canonical = canonicalizeJcsValue(value);
  return createHash('sha256')
    .update(serializeJcs(canonical), 'utf8')
    .digest('hex');
}

export function normalizeNowMs(nowInput = Date.now()) {
  if (typeof nowInput === 'number') {
    if (!Number.isFinite(nowInput) || nowInput < 0) {
      throw new RangeError('Timestamp de referência inválido para retenção LGPD.');
    }
    return Math.trunc(nowInput);
  }
  if (typeof nowInput === 'string' && nowInput.trim()) {
    const parsed = Date.parse(nowInput);
    if (Number.isNaN(parsed)) {
      throw new RangeError('Data ISO inválida para retenção LGPD.');
    }
    return parsed;
  }
  if (nowInput instanceof Date) {
    const ms = nowInput.getTime();
    if (Number.isNaN(ms)) {
      throw new RangeError('Instância Date inválida para retenção LGPD.');
    }
    return ms;
  }
  throw new RangeError('Referência temporal inválida para retenção LGPD.');
}

/**
 * Cria e valida de forma fail-closed um contrato de política de retenção LGPD.
 *
 * @param {{
 *   id: string;
 *   scope: string;
 *   table: string;
 *   column?: string;
 *   piiFields?: string[];
 *   policyStatus?: 'enforced' | 'proposed-not-enforced';
 *   strategy?: 'delete' | 'crypto-shred-anonymize';
 *   ttlMs?: number;
 *   retentionDays?: number;
 *   policyVersion?: string;
 *   legalBasis?: string;
 * }} spec
 * @returns {Readonly<RetentionPolicy>}
 */
export function createRetentionPolicy(spec) {
  assertClosedKeys(spec, ALLOWED_RETENTION_POLICY_KEYS, 'createRetentionPolicy');

  const {
    id,
    scope,
    table,
    column,
    piiFields,
    policyStatus = 'enforced',
    strategy = 'delete',
    policyVersion = RETENTION_POLICY_VERSION,
    legalBasis = 'LGPD art. 15 e art. 16 (eliminação após término do tratamento)',
  } = spec;

  const normalizedId = assertNonPlaceholderString(id, 'id', 'createRetentionPolicy');
  const normalizedScope = assertNonPlaceholderString(scope, 'scope', 'createRetentionPolicy');
  if (typeof table !== 'string' || !SAFE_IDENTIFIER.test(table.normalize('NFC'))) {
    throw new TypeError('Nome de tabela inválido na política de retenção.');
  }
  const normalizedTable = table.normalize('NFC');
  let normalizedColumn;
  if (Object.hasOwn(spec, 'column') && column !== undefined) {
    if (typeof column !== 'string' || !SAFE_IDENTIFIER.test(column.normalize('NFC'))) {
      throw new TypeError('FAIL_CLOSED: Nome de coluna inválido na política de retenção.');
    }
    normalizedColumn = column.normalize('NFC');
  }
  let normalizedPiiFields;
  if (Object.hasOwn(spec, 'piiFields') && piiFields !== undefined) {
    if (!Array.isArray(piiFields) || piiFields.length === 0) {
      throw new TypeError('FAIL_CLOSED: piiFields deve ser um array não vazio de identificadores de coluna.');
    }
    const validatedFields = piiFields.map((field) => {
      if (typeof field !== 'string' || !SAFE_IDENTIFIER.test(field.normalize('NFC'))) {
        throw new TypeError(`FAIL_CLOSED: Campo PII inválido na política de retenção: ${String(field)}`);
      }
      return field.normalize('NFC');
    });
    normalizedPiiFields = Object.freeze(validatedFields);
  }
  if (!VALID_POLICY_STATUSES.has(policyStatus)) {
    throw new RangeError(`policyStatus inválido: ${policyStatus}`);
  }
  if (!VALID_STRATEGIES.has(strategy)) {
    throw new RangeError(`strategy inválida: ${strategy}`);
  }
  const normalizedPolicyVersion = assertNonPlaceholderString(
    policyVersion,
    'policyVersion',
    'createRetentionPolicy',
  );
  const normalizedLegalBasis = assertNonPlaceholderString(
    legalBasis,
    'legalBasis',
    'createRetentionPolicy',
  );

  const hasTtlMs = Object.hasOwn(spec, 'ttlMs') && spec.ttlMs !== undefined;
  const hasRetentionDays = Object.hasOwn(spec, 'retentionDays') && spec.retentionDays !== undefined;
  if (hasTtlMs && (typeof spec.ttlMs !== 'number' || !Number.isFinite(spec.ttlMs) || spec.ttlMs <= 0)) {
    throw new RangeError('FAIL_CLOSED: ttlMs deve ser um número finito positivo na política de retenção.');
  }
  if (
    hasRetentionDays &&
    (typeof spec.retentionDays !== 'number' || !Number.isFinite(spec.retentionDays) || spec.retentionDays <= 0)
  ) {
    throw new RangeError('FAIL_CLOSED: retentionDays deve ser um número finito positivo na política de retenção.');
  }

  let ttlMs = spec.ttlMs;
  let retentionDays = spec.retentionDays;
  if (hasTtlMs) {
    retentionDays = hasRetentionDays ? retentionDays : ttlMs / DAY_MS;
  } else if (hasRetentionDays) {
    ttlMs = Math.trunc(retentionDays * DAY_MS);
  } else {
    throw new RangeError('Informe ttlMs ou retentionDays positivo na política de retenção.');
  }

  return Object.freeze({
    id: normalizedId,
    scope: normalizedScope,
    table: normalizedTable,
    ...(normalizedColumn !== undefined ? { column: normalizedColumn } : {}),
    ...(normalizedPiiFields !== undefined ? { piiFields: normalizedPiiFields } : {}),
    policyStatus,
    strategy,
    ttlMs: Math.trunc(ttlMs),
    retentionDays,
    policyVersion: normalizedPolicyVersion,
    legalBasis: normalizedLegalBasis,
  });
}

/**
 * Constrói um recibo determinístico de descarte/anonimização LGPD com digest SHA-256.
 *
 * @param {{
 *   scope: string;
 *   policyStatus?: 'enforced' | 'proposed-not-enforced';
 *   policyVersion?: string;
 *   nowMs: number;
 *   cutoffMs?: number | null;
 *   cutoffDay?: string | null;
 *   tables: RetentionTableResult[];
 * }} input
 * @returns {Readonly<RetentionPurgeReceipt>}
 */
export function buildPurgeReceipt(input) {
  assertClosedKeys(input, ALLOWED_PURGE_RECEIPT_KEYS, 'buildPurgeReceipt');

  const scope = assertNonPlaceholderString(input.scope, 'scope', 'buildPurgeReceipt');
  const policyStatus = Object.hasOwn(input, 'policyStatus') && input.policyStatus !== undefined
    ? input.policyStatus
    : 'enforced';
  if (!VALID_POLICY_STATUSES.has(policyStatus)) {
    throw new RangeError(`FAIL_CLOSED: policyStatus inválido em buildPurgeReceipt: ${String(policyStatus)}`);
  }
  const policyVersion = Object.hasOwn(input, 'policyVersion') && input.policyVersion !== undefined
    ? assertNonPlaceholderString(input.policyVersion, 'policyVersion', 'buildPurgeReceipt')
    : RETENTION_POLICY_VERSION;

  const executedAtMs = normalizeNowMs(input.nowMs);
  const executedAtIso = new Date(executedAtMs).toISOString();

  let cutoffMs = null;
  if (Object.hasOwn(input, 'cutoffMs') && input.cutoffMs !== undefined && input.cutoffMs !== null) {
    if (typeof input.cutoffMs !== 'number' || !Number.isFinite(input.cutoffMs)) {
      throw new RangeError('FAIL_CLOSED: cutoffMs deve ser um número finito ou null em buildPurgeReceipt.');
    }
    cutoffMs = Object.is(input.cutoffMs, -0) ? 0 : input.cutoffMs;
  }

  let cutoffDay = null;
  if (Object.hasOwn(input, 'cutoffDay') && input.cutoffDay !== undefined && input.cutoffDay !== null) {
    cutoffDay = assertNonPlaceholderString(input.cutoffDay, 'cutoffDay', 'buildPurgeReceipt');
  }

  if (!Array.isArray(input.tables)) {
    throw new TypeError('FAIL_CLOSED: tables deve ser um array em buildPurgeReceipt.');
  }

  const normalizedTables = input.tables
    .map((entry) => {
      assertClosedKeys(entry, ALLOWED_PURGE_TABLE_KEYS, 'buildPurgeReceipt.tables');
      const table = assertNonPlaceholderString(entry.table, 'table', 'buildPurgeReceipt.tables');
      const strategy = Object.hasOwn(entry, 'strategy') && entry.strategy !== undefined ? entry.strategy : 'delete';
      if (!VALID_STRATEGIES.has(strategy)) {
        throw new RangeError(`FAIL_CLOSED: strategy inválida em buildPurgeReceipt.tables: ${String(strategy)}`);
      }
      return {
        table,
        strategy,
        deleted: assertNonNegativeSafeInteger(entry, 'deleted', 'buildPurgeReceipt.tables'),
        anonymized: assertNonNegativeSafeInteger(entry, 'anonymized', 'buildPurgeReceipt.tables'),
        shredded: assertNonNegativeSafeInteger(entry, 'shredded', 'buildPurgeReceipt.tables'),
      };
    })
    .sort((a, b) => compareUtf16CodeUnits(a.table, b.table));

  const totalDeleted = normalizedTables.reduce((sum, t) => sum + t.deleted, 0);
  const totalAnonymized = normalizedTables.reduce((sum, t) => sum + t.anonymized, 0);
  const totalShredded = normalizedTables.reduce((sum, t) => sum + t.shredded, 0);
  if (
    !Number.isSafeInteger(totalDeleted) ||
    !Number.isSafeInteger(totalAnonymized) ||
    !Number.isSafeInteger(totalShredded)
  ) {
    throw new RangeError('FAIL_CLOSED: soma de contadores excede inteiro seguro em buildPurgeReceipt.');
  }

  const payload = {
    domain: RETENTION_RECEIPT_DOMAIN,
    scope,
    policyStatus,
    policyVersion,
    executedAtMs,
    executedAtIso,
    cutoffMs,
    cutoffDay,
    tables: normalizedTables,
    totalDeleted,
    totalAnonymized,
    totalShredded,
  };

  return Object.freeze({
    ...payload,
    digest: sha256Canonical(payload),
  });
}

function isValidCpfDigits(digits) {
  if (!/^\d{11}$/.test(digits) || /^(\d)\1{10}$/.test(digits)) return false;
  let sum = 0;
  for (let i = 0; i < 9; i++) sum += Number(digits[i]) * (10 - i);
  let d1 = 11 - (sum % 11);
  if (d1 >= 10) d1 = 0;
  if (d1 !== Number(digits[9])) return false;
  sum = 0;
  for (let i = 0; i < 10; i++) sum += Number(digits[i]) * (11 - i);
  let d2 = 11 - (sum % 11);
  if (d2 >= 10) d2 = 0;
  return d2 === Number(digits[10]);
}

function isValidCnpjDigits(digits) {
  if (!/^\d{14}$/.test(digits) || /^(\d)\1{13}$/.test(digits)) return false;
  const calc = (slice, weights) => {
    const total = slice.split('').reduce((acc, ch, i) => acc + Number(ch) * weights[i], 0);
    const rem = total % 11;
    return rem < 2 ? 0 : 11 - rem;
  };
  const w1 = [5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2];
  const w2 = [6, 5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2];
  return (
    calc(digits.slice(0, 12), w1) === Number(digits[12]) &&
    calc(digits.slice(0, 13), w2) === Number(digits[13])
  );
}

const EMAIL_RE = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g;
const FORMATTED_CNPJ_RE = /\b[A-Za-z0-9]{2}\.[A-Za-z0-9]{3}\.[A-Za-z0-9]{3}\/[A-Za-z0-9]{4}-\d{2}\b/g;
const LABELED_RAW_CNPJ_RE = /(\bcnpj\b\s*[:#=-]?\s*)(\d{14})\b/gi;
const RAW_CNPJ_RE = /\b\d{14}\b/g;
const FORMATTED_CPF_RE = /\b\d{3}\.\d{3}\.\d{3}-\d{2}\b/g;
const LABELED_RAW_CPF_RE = /(\bcpf\b\s*[:#=-]?\s*)(\d{11})\b/gi;
const RAW_CPF_RE = /\b\d{11}\b/g;
const PHONE_RE = /(?:\+55\s?)?(?:\(\d{2}\)\s?|\b(?:[1-9][1-9])[\s.-])(?:9\d{4}|\d{4})[\s.-]?\d{4}\b|\+\d{1,3}[\s.-]?(?:\(\d{2,3}\)|\d{2,3})[\s.-]?\d{4,5}[\s.-]?\d{4}\b/g;

const PII_CATEGORIES = Object.freeze(['cpf', 'cnpj', 'email', 'phone']);
const VALID_PII_CATEGORIES = new Set(PII_CATEGORIES);
const UNICODE_FORMAT_RE = /\p{Cf}/gu;
const UNICODE_DASH_RE = /[\u2010-\u2015\u2212\uFE58\uFE63\uFF0D]/g;
const UNICODE_SPACE_RE = /[\u00A0\u1680\u2000-\u200A\u202F\u205F\u3000]/g;
const FULLWIDTH_ASCII_RE = /[\uFF01-\uFF5E]/g;

/**
 * Normaliza deterministicamente texto antes da varredura de PII (disciplina F0.1
 * `UTF-8 -> NFC` com invariante fail-closed contra ofuscação Unicode):
 * - normaliza para NFC;
 * - remove caracteres Unicode categoria `Cf` (incluindo `\u200B-\u200F`,
 *   `\u202A-\u202E`, `\u2060-\u206F`, `\uFEFF`, `\u00AD`);
 * - converte travessões Unicode (`\u2010-\u2015`, `\u2212`, `\uFE58`, `\uFE63`, `\uFF0D`) em `-`;
 * - converte espaços Unicode (`\u00A0`, `\u1680`, `\u2000-\u200A`, `\u202F`, `\u205F`, `\u3000`) em espaço ASCII;
 * - dobra dígitos e pontuação ASCII fullwidth (`\uFF01-\uFF5E`, incluindo `\uFF10-\uFF19`,
 *   `\uFF0E`, `\uFF0F`, `\uFF20`, `\uFF08`, `\uFF09`) via NFKC e recanonicaliza em NFC.
 *
 * Entradas não textuais ou vazias retornam string vazia (`''`) sem lançar exceção.
 *
 * @param {unknown} value
 * @returns {string}
 */
export function normalizeForPiiScan(value) {
  if (typeof value !== 'string' || value.length === 0) {
    return typeof value === 'string' ? value : '';
  }
  return value
    .normalize('NFC')
    .replace(UNICODE_FORMAT_RE, '')
    .replace(UNICODE_DASH_RE, '-')
    .replace(UNICODE_SPACE_RE, ' ')
    .replace(FULLWIDTH_ASCII_RE, (ch) => ch.normalize('NFKC'))
    .normalize('NFC');
}

/**
 * Verifica fail-closed se uma string contém PII explícito após normalização
 * determinística pré-scan (`normalizeForPiiScan`, F0.1 `UTF-8 -> NFC`).
 *
 * Por padrão verifica todas as categorias suportadas (`cpf`, `cnpj`, `email`, `phone`).
 * Opcionalmente aceita `{ categories }` com subconjunto explícito não vazio dessas
 * categorias, rejeitando fail-closed (`TypeError`) opções ou categorias inválidas.
 *
 * @param {unknown} value
 * @param {{ categories?: ReadonlyArray<'cpf' | 'cnpj' | 'email' | 'phone'> }} [options]
 * @returns {boolean}
 */
export function hasExplicitPii(value, options = {}) {
  if (options === null || typeof options !== 'object' || Array.isArray(options)) {
    throw new TypeError('FAIL_CLOSED: options deve ser um objeto em hasExplicitPii.');
  }
  const categories = options.categories;
  if (categories !== undefined) {
    if (!Array.isArray(categories) || categories.length === 0) {
      throw new TypeError('FAIL_CLOSED: categories deve ser um array não vazio em hasExplicitPii.');
    }
    for (const category of categories) {
      if (typeof category !== 'string' || !VALID_PII_CATEGORIES.has(category)) {
        throw new TypeError(`FAIL_CLOSED: categoria de PII inválida em hasExplicitPii: ${String(category)}`);
      }
    }
  }
  if (typeof value !== 'string' || value.length === 0) {
    return false;
  }
  const { counts } = redactPiiText(value);
  if (categories !== undefined) {
    return categories.some((category) => counts[category] > 0);
  }
  return counts.total > 0;
}

/**
 * Redige PII (e-mail, CNPJ, CPF e telefone) em texto livre antes da persistência.
 *
 * @param {string} input
 * @returns {PiiRedactionResult}
 */
export function redactPiiText(input) {
  if (typeof input !== 'string' || input.length === 0) {
    return {
      text: typeof input === 'string' ? input : '',
      redacted: false,
      counts: { cpf: 0, cnpj: 0, email: 0, phone: 0, total: 0 },
    };
  }

  const counts = { cpf: 0, cnpj: 0, email: 0, phone: 0, total: 0 };
  let text = normalizeForPiiScan(input);

  text = text.replace(EMAIL_RE, () => {
    counts.email += 1;
    return PII_TOKENS.email;
  });

  text = text.replace(FORMATTED_CNPJ_RE, () => {
    counts.cnpj += 1;
    return PII_TOKENS.cnpj;
  });

  text = text.replace(LABELED_RAW_CNPJ_RE, (_match, prefix) => {
    counts.cnpj += 1;
    return `${prefix}${PII_TOKENS.cnpj}`;
  });

  text = text.replace(RAW_CNPJ_RE, (match) => {
    if (!isValidCnpjDigits(match)) return match;
    counts.cnpj += 1;
    return PII_TOKENS.cnpj;
  });

  text = text.replace(FORMATTED_CPF_RE, () => {
    counts.cpf += 1;
    return PII_TOKENS.cpf;
  });

  text = text.replace(LABELED_RAW_CPF_RE, (_match, prefix) => {
    counts.cpf += 1;
    return `${prefix}${PII_TOKENS.cpf}`;
  });

  text = text.replace(RAW_CPF_RE, (match) => {
    if (!isValidCpfDigits(match)) return match;
    counts.cpf += 1;
    return PII_TOKENS.cpf;
  });

  text = text.replace(PHONE_RE, () => {
    counts.phone += 1;
    return PII_TOKENS.phone;
  });

  counts.total = counts.cpf + counts.cnpj + counts.email + counts.phone;
  return {
    text: counts.total > 0 ? text : input,
    redacted: counts.total > 0,
    counts,
  };
}

/**
 * Sanitiza recursivamente valores JSON-compatíveis redigindo PII em campos textuais,
 * preservando identificadores técnicos e digests criptográficos.
 *
 * @template T
 * @param {T} value
 * @param {{ skipKeys?: Set<string> }} [options]
 * @returns {T}
 */
export function redactPiiValue(value, options = {}) {
  const skipKeys = options.skipKeys ?? DEFAULT_SKIP_KEYS;
  if (typeof value === 'string') {
    return /** @type {T} */ (redactPiiText(value).text);
  }
  if (Array.isArray(value)) {
    return /** @type {T} */ (value.map((item) => redactPiiValue(item, { skipKeys })));
  }
  if (value && typeof value === 'object') {
    const out = {};
    for (const [key, entry] of Object.entries(value)) {
      if (skipKeys.has(key)) {
        out[key] = entry;
      } else {
        out[key] = redactPiiValue(entry, { skipKeys });
      }
    }
    return /** @type {T} */ (out);
  }
  return value;
}

/**
 * Gera material de chave aleatório (32 bytes hex) para crypto-shredding por titular/caso.
 *
 * @returns {string}
 */
export function generateSubjectKeyMaterial() {
  return randomBytes(32).toString('hex');
}

/**
 * Deriva pseudônimo determinístico para um titular vinculado a uma chave destrutível.
 *
 * @param {string} keyMaterialHex
 * @param {string} subjectId
 * @returns {string}
 */
export function deriveSubjectPseudonym(keyMaterialHex, subjectId) {
  if (typeof keyMaterialHex !== 'string' || !keyMaterialHex) {
    throw new TypeError('Material de chave obrigatório para pseudonimização.');
  }
  return `sub_${createHmac('sha256', Buffer.from(keyMaterialHex, 'hex'))
    .update(String(subjectId ?? ''))
    .digest('hex')
    .slice(0, 32)}`;
}

function tableExists(connection, tableName) {
  const row = connection
    .prepare("SELECT 1 AS ok FROM sqlite_master WHERE type='table' AND name=?")
    .get(tableName);
  return Boolean(row?.ok);
}

/**
 * Executa a purga unificada de registros expirados em tabelas SQLite segundo
 * especificações declarativas e emite um recibo determinístico de descarte.
 *
 * @param {import('node:sqlite').DatabaseSync} connection
 * @param {{
 *   scope: string;
 *   policyStatus?: 'enforced' | 'proposed-not-enforced';
 *   policyVersion?: string;
 *   nowMs?: number | string | Date;
 *   cutoffMs?: number | null;
 *   cutoffDay?: string | null;
 *   targets: Array<{
 *     table: string;
 *     strategy?: 'delete' | 'crypto-shred-anonymize';
 *     whereSql: string;
 *     params: unknown[];
 *     skipIfMissing?: boolean;
 *   }>;
 * }} spec
 * @returns {Readonly<RetentionPurgeReceipt>}
 */
export function purgeExpiredRecords(connection, spec) {
  if (!connection || typeof connection.prepare !== 'function') {
    throw new TypeError('Conexão SQLite válida é obrigatória para purgeExpiredRecords.');
  }
  if (!spec || typeof spec !== 'object' || !Array.isArray(spec.targets)) {
    throw new TypeError('Especificação de alvos obrigatória para purgeExpiredRecords.');
  }

  const nowMs = normalizeNowMs(spec.nowMs ?? Date.now());
  const manageTx = !connection.isTransaction;

  if (manageTx) connection.exec('BEGIN IMMEDIATE');
  try {
    const tableResults = [];
    for (const target of spec.targets) {
      if (typeof target.table !== 'string' || !SAFE_IDENTIFIER.test(target.table)) {
        throw new TypeError(`Nome de tabela inválido para purga: ${String(target.table)}`);
      }
      if (target.skipIfMissing && !tableExists(connection, target.table)) {
        tableResults.push({
          table: target.table,
          strategy: target.strategy ?? 'delete',
          deleted: 0,
          anonymized: 0,
          shredded: 0,
        });
        continue;
      }
      const result = connection
        .prepare(`DELETE FROM ${target.table} WHERE ${target.whereSql}`)
        .run(...(target.params ?? []));
      const changes = Number(result?.changes ?? 0);
      tableResults.push({
        table: target.table,
        strategy: target.strategy ?? 'delete',
        deleted: target.strategy === 'crypto-shred-anonymize' ? 0 : changes,
        anonymized: 0,
        shredded: target.strategy === 'crypto-shred-anonymize' ? changes : 0,
      });
    }

    if (manageTx) connection.exec('COMMIT');

    return buildPurgeReceipt({
      scope: spec.scope,
      policyStatus: spec.policyStatus ?? 'enforced',
      policyVersion: spec.policyVersion ?? RETENTION_POLICY_VERSION,
      nowMs,
      cutoffMs: spec.cutoffMs ?? nowMs,
      cutoffDay: spec.cutoffDay ?? null,
      tables: tableResults,
    });
  } catch (error) {
    if (manageTx && connection.isTransaction) {
      try {
        connection.exec('ROLLBACK');
      } catch {
        // ignora erro de rollback se a transação já foi encerrada
      }
    }
    throw error;
  }
}

export const INTRA_IDENTITY_RETENTION_POLICIES = Object.freeze([
  createRetentionPolicy({
    id: 'intra-credential-invitations-ttl',
    scope: 'intra-identity',
    table: 'credential_invitations',
    policyStatus: 'enforced',
    strategy: 'delete',
    ttlMs: DEFAULT_INTRA_INVITATION_TTL_MS,
  }),
  createRetentionPolicy({
    id: 'intra-credential-requests-ttl',
    scope: 'intra-identity',
    table: 'credential_requests',
    policyStatus: 'enforced',
    strategy: 'delete',
    retentionDays: DEFAULT_INTRA_REQUEST_RETENTION_DAYS,
  }),
  createRetentionPolicy({
    id: 'intra-account-actions-ttl',
    scope: 'intra-identity',
    table: 'account_actions',
    policyStatus: 'enforced',
    strategy: 'delete',
    ttlMs: DEFAULT_INTRA_ACCOUNT_ACTION_TTL_MS,
  }),
  createRetentionPolicy({
    id: 'intra-account-recovery-grants-ttl',
    scope: 'intra-identity',
    table: 'account_recovery_grants',
    policyStatus: 'enforced',
    strategy: 'delete',
    ttlMs: DEFAULT_INTRA_RECOVERY_GRANT_TTL_MS,
  }),
  createRetentionPolicy({
    id: 'intra-account-recovery-requests-ttl',
    scope: 'intra-identity',
    table: 'account_recovery_requests',
    policyStatus: 'enforced',
    strategy: 'delete',
    retentionDays: DEFAULT_INTRA_RECOVERY_REQUEST_RETENTION_DAYS,
  }),
  createRetentionPolicy({
    id: 'intra-audit-export-jobs-ttl',
    scope: 'intra-identity',
    table: 'audit_export_jobs',
    policyStatus: 'enforced',
    strategy: 'delete',
    retentionDays: DEFAULT_INTRA_AUDIT_EXPORT_JOB_RETENTION_DAYS,
  }),
  createRetentionPolicy({
    id: 'intra-auth-login-history-ttl',
    scope: 'intra-identity',
    table: 'auth_login_history',
    column: 'logged_in_at',
    policyStatus: 'enforced',
    strategy: 'delete',
    retentionDays: DEFAULT_INTRA_AUTH_LOGIN_HISTORY_RETENTION_DAYS,
    legalBasis: 'LGPD art. 15 e art. 16 (eliminação de histórico de login após término da janela de segurança)',
    piiFields: ['ip', 'user_agent', 'origin'],
  }),
  createRetentionPolicy({
    id: 'intra-security-alerts-ttl',
    scope: 'intra-identity',
    table: 'security_alerts',
    column: 'detected_at',
    policyStatus: 'enforced',
    strategy: 'delete',
    retentionDays: DEFAULT_INTRA_SECURITY_ALERTS_RETENTION_DAYS,
    legalBasis: 'LGPD art. 15 e art. 16 (eliminação de alertas de segurança com PII após término da janela de retenção)',
    piiFields: ['email', 'ip', 'user_agent', 'origin', 'metadata_json'],
  }),
]);

function resolveIntraRetentionOverrides(rawRetentionDays, policyByTable) {
  const overrides = new Map();
  if (rawRetentionDays === undefined) {
    return overrides;
  }
  if (typeof rawRetentionDays === 'number') {
    if (!Number.isFinite(rawRetentionDays) || rawRetentionDays <= 0) {
      throw new RangeError(
        'FAIL_CLOSED: retentionDays deve ser um número finito positivo em purgeExpiredIntraIdentityRecords.',
      );
    }
    const ttlMs = Math.trunc(rawRetentionDays * DAY_MS);
    overrides.set('auth_login_history', ttlMs);
    overrides.set('security_alerts', ttlMs);
    return overrides;
  }
  if (isPlainObject(rawRetentionDays)) {
    assertClosedKeys(
      rawRetentionDays,
      policyByTable.keys(),
      'purgeExpiredIntraIdentityRecords.options.retentionDays',
    );
    for (const [rawTable, days] of Object.entries(rawRetentionDays)) {
      if (typeof days !== 'number' || !Number.isFinite(days) || days <= 0) {
        throw new RangeError(
          `FAIL_CLOSED: retentionDays inválido para "${rawTable}" em purgeExpiredIntraIdentityRecords; esperado número finito positivo.`,
        );
      }
      overrides.set(rawTable.normalize('NFC'), Math.trunc(days * DAY_MS));
    }
    return overrides;
  }
  throw new RangeError(
    'FAIL_CLOSED: retentionDays deve ser um número finito positivo ou mapa por tabela em purgeExpiredIntraIdentityRecords.',
  );
}

/**
 * Expurga registros expirados das tabelas mutáveis de identidade, histórico de login,
 * alertas de segurança, recuperação e jobs de exportação de auditoria em `intra.sqlite`,
 * preservando `enrolled_accounts`, `account_lifecycle` e `events`.
 *
 * @param {import('node:sqlite').DatabaseSync} connection
 * @param {number | string | Date} [nowMs]
 * @param {IntraIdentityPurgeOptions} [options]
 * @returns {Readonly<IntraIdentityPurgeReceipt>}
 */
export function purgeExpiredIntraIdentityRecords(connection, nowMs = Date.now(), options = {}) {
  if (!connection || typeof connection.prepare !== 'function') {
    throw new TypeError('Conexão SQLite válida é obrigatória para purgeExpiredIntraIdentityRecords.');
  }
  const safeOptions = options === undefined ? {} : options;
  assertClosedKeys(safeOptions, ALLOWED_INTRA_PURGE_OPTIONS_KEYS, 'purgeExpiredIntraIdentityRecords.options');

  const now = normalizeNowMs(nowMs);
  const policyByTable = new Map(INTRA_IDENTITY_RETENTION_POLICIES.map((policy) => [policy.table, policy]));
  const ttlOverrides = resolveIntraRetentionOverrides(safeOptions.retentionDays, policyByTable);
  const requestTtlMs =
    ttlOverrides.get('credential_requests') ??
    policyByTable.get('credential_requests')?.ttlMs ??
    DEFAULT_INTRA_REQUEST_RETENTION_DAYS * DAY_MS;
  const auditExportJobTtlMs =
    ttlOverrides.get('audit_export_jobs') ??
    policyByTable.get('audit_export_jobs')?.ttlMs ??
    DEFAULT_INTRA_AUDIT_EXPORT_JOB_RETENTION_DAYS * DAY_MS;
  const authLoginHistoryTtlMs =
    ttlOverrides.get('auth_login_history') ??
    policyByTable.get('auth_login_history')?.ttlMs ??
    DEFAULT_INTRA_AUTH_LOGIN_HISTORY_RETENTION_DAYS * DAY_MS;
  const securityAlertsTtlMs =
    ttlOverrides.get('security_alerts') ??
    policyByTable.get('security_alerts')?.ttlMs ??
    DEFAULT_INTRA_SECURITY_ALERTS_RETENTION_DAYS * DAY_MS;
  const requestCutoffIso = new Date(Math.max(0, now - requestTtlMs)).toISOString();
  const auditExportJobCutoffMs = Math.max(0, now - auditExportJobTtlMs);
  const authLoginHistoryCutoffIso = new Date(Math.max(0, now - authLoginHistoryTtlMs)).toISOString();
  const securityAlertsCutoffIso = new Date(Math.max(0, now - securityAlertsTtlMs)).toISOString();

  const manageTx = !connection.isTransaction;
  if (manageTx) connection.exec('BEGIN IMMEDIATE');
  try {
    if (tableExists(connection, 'credential_invitations')) {
      connection
        .prepare(
          "UPDATE credential_invitations SET status = 'expired' WHERE status = 'pending' AND consumed_at IS NULL AND revoked_at IS NULL AND expires_at <= ?",
        )
        .run(now);
    }

    const receipt = purgeExpiredRecords(connection, {
      scope: 'intra-identity',
      policyStatus: 'enforced',
      policyVersion: RETENTION_POLICY_VERSION,
      nowMs: now,
      cutoffMs: now,
      targets: [
        {
          table: 'credential_requests',
          strategy: 'delete',
          whereSql:
            "status IN ('rejected','approved') AND (EXISTS (SELECT 1 FROM credential_invitations ci WHERE ci.id = credential_requests.invitation_id AND ci.expires_at <= ?) OR (reviewed_at <= ? OR (reviewed_at IS NULL AND created_at <= ?)))",
          params: [now, requestCutoffIso, requestCutoffIso],
          skipIfMissing: true,
        },
        {
          table: 'credential_invitations',
          strategy: 'delete',
          whereSql:
            "status IN ('expired','revoked','consumed') AND expires_at <= ? AND NOT EXISTS (SELECT 1 FROM credential_requests cr WHERE cr.invitation_id = credential_invitations.id)",
          params: [now],
          skipIfMissing: true,
        },
        {
          table: 'account_actions',
          strategy: 'delete',
          whereSql: 'expires <= ?',
          params: [now],
          skipIfMissing: true,
        },
        {
          table: 'account_recovery_requests',
          strategy: 'delete',
          whereSql:
            "(status < 'pending' OR status > 'pending') AND (NOT EXISTS (SELECT 1 FROM account_recovery_grants g WHERE g.id = account_recovery_requests.grant_id) OR EXISTS (SELECT 1 FROM account_recovery_grants g WHERE g.id = account_recovery_requests.grant_id AND g.expires <= ?))",
          params: [now],
          skipIfMissing: true,
        },
        {
          table: 'account_recovery_grants',
          strategy: 'delete',
          whereSql: 'expires <= ?',
          params: [now],
          skipIfMissing: true,
        },
        {
          table: 'audit_export_jobs',
          strategy: 'delete',
          whereSql: "status IN ('expired','failed','ready') AND expires_at <= ?",
          params: [auditExportJobCutoffMs],
          skipIfMissing: true,
        },
        {
          table: 'auth_login_history',
          strategy: 'delete',
          whereSql: 'logged_in_at < ?',
          params: [authLoginHistoryCutoffIso],
          skipIfMissing: true,
        },
        {
          table: 'security_alerts',
          strategy: 'delete',
          whereSql: 'detected_at < ?',
          params: [securityAlertsCutoffIso],
          skipIfMissing: true,
        },
      ],
    });

    if (manageTx) connection.exec('COMMIT');
    const deletedByTable = Object.freeze(
      Object.fromEntries(receipt.tables.map((entry) => [entry.table, entry.deleted])),
    );
    return Object.freeze({
      ...receipt,
      deletedByTable,
    });
  } catch (error) {
    if (manageTx && connection.isTransaction) {
      try {
        connection.exec('ROLLBACK');
      } catch {
        // ignora erro de rollback se a transação já foi encerrada
      }
    }
    throw error;
  }
}

/**
 * Políticas de retenção LGPD para as tabelas operacionais SQLite de faturamento em
 * `apps/arkhe-intra/lib/billing.mjs`.
 *
 * Preservação fiscal obrigatória: `billing_invoices`, `tenant_billing` e
 * `billing_usage_events` não integram este expurgo operacional curto.
 */
export const INTRA_BILLING_OPERATIONAL_RETENTION_POLICIES = Object.freeze([
  createRetentionPolicy({
    id: 'intra-billing-quota-alert-deliveries-ttl',
    scope: 'intra-billing-operational',
    table: 'billing_quota_alert_deliveries',
    column: 'triggered_at',
    piiFields: ['destination'],
    policyStatus: 'enforced',
    strategy: 'delete',
    retentionDays: DEFAULT_INTRA_BILLING_OPERATIONAL_RETENTION_DAYS,
    legalBasis:
      'LGPD art. 15 e art. 16 (eliminação de histórico de entregas de alertas de cota com PII após término da janela operacional)',
  }),
  createRetentionPolicy({
    id: 'intra-billing-events-ttl',
    scope: 'intra-billing-operational',
    table: 'billing_events',
    column: 'processed_at',
    policyStatus: 'enforced',
    strategy: 'delete',
    retentionDays: DEFAULT_INTRA_BILLING_OPERATIONAL_RETENTION_DAYS,
    legalBasis:
      'LGPD art. 15 e art. 16 (eliminação de log operacional de idempotência de webhooks de faturamento após janela operacional)',
  }),
  createRetentionPolicy({
    id: 'intra-billing-operations-ttl',
    scope: 'intra-billing-operational',
    table: 'billing_operations',
    column: 'created_at',
    piiFields: ['result'],
    policyStatus: 'enforced',
    strategy: 'delete',
    retentionDays: DEFAULT_INTRA_BILLING_OPERATIONAL_RETENTION_DAYS,
    legalBasis:
      'LGPD art. 15 e art. 16 (eliminação de registros operacionais temporários de faturamento após janela operacional)',
  }),
]);

function resolveBillingOperationalRetentionOverrides(rawRetentionDays, policyByTable) {
  const overrides = new Map();
  if (rawRetentionDays === undefined) {
    return overrides;
  }
  if (typeof rawRetentionDays === 'number') {
    if (!Number.isFinite(rawRetentionDays) || rawRetentionDays <= 0) {
      throw new RangeError(
        'FAIL_CLOSED: retentionDays deve ser um número finito positivo em purgeExpiredBillingOperationalRecords.',
      );
    }
    const ttlMs = Math.trunc(rawRetentionDays * DAY_MS);
    for (const tableName of policyByTable.keys()) {
      overrides.set(tableName, ttlMs);
    }
    return overrides;
  }
  if (isPlainObject(rawRetentionDays)) {
    assertClosedKeys(
      rawRetentionDays,
      policyByTable.keys(),
      'purgeExpiredBillingOperationalRecords.options.retentionDays',
    );
    for (const [rawTable, days] of Object.entries(rawRetentionDays)) {
      if (typeof days !== 'number' || !Number.isFinite(days) || days <= 0) {
        throw new RangeError(
          `FAIL_CLOSED: retentionDays inválido para "${rawTable}" em purgeExpiredBillingOperationalRecords; esperado número finito positivo.`,
        );
      }
      overrides.set(rawTable.normalize('NFC'), Math.trunc(days * DAY_MS));
    }
    return overrides;
  }
  throw new RangeError(
    'FAIL_CLOSED: retentionDays deve ser um número finito positivo ou mapa por tabela em purgeExpiredBillingOperationalRecords.',
  );
}

/**
 * Expurga registros operacionais expirados de faturamento em SQLite
 * (`billing_quota_alert_deliveries`, `billing_events` e `billing_operations`) com
 * recibo canônico `UTF-8 -> NFC -> JCS`, preservando integralmente as tabelas
 * fiscais/contratuais (`billing_invoices`, `tenant_billing` e `billing_usage_events`).
 *
 * Unidades de timestamp respeitadas conforme schema em `billing.mjs`:
 * - `billing_quota_alert_deliveries.triggered_at`: segundos Unix (`INTEGER`).
 * - `billing_events.processed_at`: milissegundos Unix (`INTEGER`).
 * - `billing_operations.created_at`: milissegundos Unix (`INTEGER`).
 *
 * @param {import('node:sqlite').DatabaseSync} connection
 * @param {IntraBillingOperationalPurgeOptions} [options]
 * @returns {Readonly<IntraBillingOperationalPurgeReceipt>}
 */
export function purgeExpiredBillingOperationalRecords(connection, options = {}) {
  if (!connection || typeof connection.prepare !== 'function') {
    throw new TypeError(
      'FAIL_CLOSED: Conexão SQLite válida é obrigatória para purgeExpiredBillingOperationalRecords.',
    );
  }
  const safeOptions = options === undefined ? {} : options;
  assertClosedKeys(
    safeOptions,
    ALLOWED_BILLING_PURGE_OPTIONS_KEYS,
    'purgeExpiredBillingOperationalRecords.options',
  );

  const hasNowMs = Object.hasOwn(safeOptions, 'nowMs') && safeOptions.nowMs !== undefined;
  const now = normalizeNowMs(hasNowMs ? safeOptions.nowMs : Date.now());
  const policyByTable = new Map(
    INTRA_BILLING_OPERATIONAL_RETENTION_POLICIES.map((policy) => [policy.table, policy]),
  );
  const ttlOverrides = resolveBillingOperationalRetentionOverrides(
    safeOptions.retentionDays,
    policyByTable,
  );

  const defaultTtlMs = DEFAULT_INTRA_BILLING_OPERATIONAL_RETENTION_DAYS * DAY_MS;
  const deliveriesTtlMs =
    ttlOverrides.get('billing_quota_alert_deliveries') ??
    policyByTable.get('billing_quota_alert_deliveries')?.ttlMs ??
    defaultTtlMs;
  const eventsTtlMs =
    ttlOverrides.get('billing_events') ??
    policyByTable.get('billing_events')?.ttlMs ??
    defaultTtlMs;
  const operationsTtlMs =
    ttlOverrides.get('billing_operations') ??
    policyByTable.get('billing_operations')?.ttlMs ??
    defaultTtlMs;

  const deliveriesCutoffMs = Math.max(0, now - deliveriesTtlMs);
  const deliveriesCutoffSec = Math.floor(deliveriesCutoffMs / 1000);
  const eventsCutoffMs = Math.max(0, now - eventsTtlMs);
  const operationsCutoffMs = Math.max(0, now - operationsTtlMs);
  const effectiveCutoffMs = Math.max(
    0,
    now - Math.min(deliveriesTtlMs, eventsTtlMs, operationsTtlMs),
  );
  const effectiveCutoffDay = new Date(effectiveCutoffMs).toISOString().slice(0, 10);

  const receipt = purgeExpiredRecords(connection, {
    scope: 'intra-billing-operational',
    policyStatus: 'enforced',
    policyVersion: RETENTION_POLICY_VERSION,
    nowMs: now,
    cutoffMs: effectiveCutoffMs,
    cutoffDay: effectiveCutoffDay,
    targets: [
      {
        table: 'billing_quota_alert_deliveries',
        strategy: 'delete',
        whereSql: 'triggered_at < ?',
        params: [deliveriesCutoffSec],
        skipIfMissing: true,
      },
      {
        table: 'billing_events',
        strategy: 'delete',
        whereSql: 'processed_at < ?',
        params: [eventsCutoffMs],
        skipIfMissing: true,
      },
      {
        table: 'billing_operations',
        strategy: 'delete',
        whereSql: 'created_at < ?',
        params: [operationsCutoffMs],
        skipIfMissing: true,
      },
    ],
  });

  const deletedByTable = Object.freeze(
    Object.fromEntries(receipt.tables.map((entry) => [entry.table, entry.deleted])),
  );
  return Object.freeze({
    ...receipt,
    deletedByTable,
  });
}
