/**
 * Contrato compartilhado de validação fail-closed para digests SHA-256 canônicos
 * (`sha256:<64 hex lowercase>`) e hexadecimais brutos (`<64 hex lowercase>`)
 * nos módulos de telemetria, avaliação, verificação E02 e governança do USF P7.
 *
 * Rejeita formatos inválidos e placeholders triviais uniformes
 * (ex.: `0000...`, `aaaa...`, `ffff...`, `sha256:0000...`).
 */

/** @type {RegExp} */
export const CANONICAL_SHA256_DIGEST_RE = /^sha256:[0-9a-f]{64}$/;

/** @type {RegExp} */
export const RAW_SHA256_HEX_RE = /^[0-9a-f]{64}$/;

/** @type {RegExp} */
const PLACEHOLDER_SHA256_DIGEST_RE = /^(?:sha256:)?([0-9a-f])\1{63}$/i;

/**
 * Indica se `value` corresponde a um digest SHA-256 placeholder trivial uniforme
 * (64 dígitos hexadecimais idênticos, com ou sem prefixo `sha256:`, ex.:
 * `0000...`, `aaaa...`, `ffff...`), em paridade com `isPlaceholderSha256Hex()`.
 *
 * @param {unknown} value
 * @returns {boolean}
 */
export function isPlaceholderSha256Digest(value) {
  return typeof value === 'string' && PLACEHOLDER_SHA256_DIGEST_RE.test(value.trim());
}

/**
 * Valida em modo fail-closed se `value` é um digest SHA-256 canônico
 * (`sha256:<64 hex lowercase>`) e não é um placeholder trivial uniforme.
 *
 * @param {unknown} value
 * @returns {value is string}
 */
export function isValidCanonicalSha256Digest(value) {
  if (typeof value !== 'string') return false;
  if (!CANONICAL_SHA256_DIGEST_RE.test(value)) return false;
  return !isPlaceholderSha256Digest(value);
}

/**
 * Valida em modo fail-closed se `value` é um digest SHA-256 hexadecimal bruto
 * (`<64 hex lowercase>`) e não é um placeholder trivial uniforme.
 *
 * @param {unknown} value
 * @returns {value is string}
 */
export function isValidRawSha256Hex(value) {
  if (typeof value !== 'string') return false;
  if (!RAW_SHA256_HEX_RE.test(value)) return false;
  return !isPlaceholderSha256Digest(value);
}
