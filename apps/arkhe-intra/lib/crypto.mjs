import { createRequire } from 'node:module';
import { createPublicKey, verify } from 'node:crypto';
import { resolve } from 'node:path';
import { root } from './paths.mjs';
import { blake3Hex, createBlake3Hasher } from './pix-gateway-client.mjs';
const require = createRequire(import.meta.url);
let verifier;
export function digest(bytes) {
  if (verifier === undefined) {
    try {
      verifier = require(resolve(root, 'verification/crates/arkhe-verify-wasm/pkg/arkhe_verify_wasm.js'));
    } catch {
      verifier = null;
    }
  }
  return verifier ? verifier.blake3_hex(Buffer.from(bytes)) : blake3Hex(Buffer.from(bytes));
}
export function createDigestHasher() {
  return createBlake3Hasher();
}
// Versioned application envelope; not an AKG identity or a canonical CBOR WER.
export function contentBytes(document) {
  return JSON.stringify({ domain: 'arkhe-intra/document/v1', id: document.id, revision: document.revision, title: document.title, department: document.department, body: document.body, authorId: document.authorId });
}
export function statement(document, action, actorId, options = {}) {
  if (action === 'request_changes' || options?.reasonDigest) {
    return JSON.stringify({
      domain: 'arkhe-intra/transition/v2',
      documentId: document.id,
      revision: document.revision,
      digest: document.digest,
      previousState: document.state,
      action,
      actorId,
      reasonDigest: options.reasonDigest,
    });
  }
  return JSON.stringify({ domain: 'arkhe-intra/transition/v1', documentId: document.id, revision: document.revision, digest: document.digest, previousState: document.state, action, actorId });
}
const MAX_PUBLIC_KEY_CACHE_SIZE = 512;
const publicKeyCache = new Map();
let signatureVerifications = 0;

function parseEd25519PublicKey(publicKey) {
  if (typeof publicKey === 'string') {
    const cached = publicKeyCache.get(publicKey);
    if (cached) return cached;
    const key = createPublicKey(publicKey);
    if (key.asymmetricKeyType !== 'ed25519') return null;
    if (publicKeyCache.size >= MAX_PUBLIC_KEY_CACHE_SIZE) {
      publicKeyCache.delete(publicKeyCache.keys().next().value);
    }
    publicKeyCache.set(publicKey, key);
    return key;
  }
  const key = createPublicKey(publicKey);
  return key.asymmetricKeyType === 'ed25519' ? key : null;
}

export function verifySignatureCount() {
  return signatureVerifications;
}

export function verifySignature(bytes, signature, publicKey) {
  try {
    if (typeof signature !== 'string' || !/^[A-Za-z0-9+/]{86}==$/.test(signature)) return false;
    const key = parseEd25519PublicKey(publicKey);
    if (!key) return false;
    signatureVerifications += 1;
    return verify(null, Buffer.from(bytes), key, Buffer.from(signature, 'base64'));
  } catch { return false; }
}
