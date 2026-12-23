// Web Crypto only: no network or application session.

export const MAX_BUNDLE_BYTES = 8 * 1024 * 1024;

export class OfflineVerifierError extends Error {
  constructor(message) {
    super(message);
    this.name = 'OfflineVerifierError';
  }
}

export function sanitizeVerifierError(_error) {
  throw new OfflineVerifierError('Não implementado.');
}

export async function verifyGovBundle(_bundle, _trustedCheckpoint, _cryptoApi = globalThis.crypto) {
  throw new OfflineVerifierError('Não implementado.');
}

/**
 * Validates and verifies a raw JSON text bundle against an independently held SHA-256 checkpoint.
 * @param {string} rawText
 * @param {string} [trustedCheckpoint]
 * @param {Crypto} [cryptoApi]
 */
export async function verifyOfflineBundleText(
  _rawText,
  _trustedCheckpoint,
  _cryptoApi = globalThis.crypto,
) {
  throw new OfflineVerifierError('Não implementado.');
}

export function initOfflineVerifier(_doc = typeof document !== 'undefined' ? document : null) {
  // Contract stub: wired in implementation commit.
}
