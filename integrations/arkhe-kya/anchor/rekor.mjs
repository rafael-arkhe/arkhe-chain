import { createPublicKey } from 'node:crypto';
import { createRequire } from 'node:module';
import { check, fields, sha256, checkpointBody } from './witness.mjs';

// Reuse the already installed/pinned official Sigstore SDK, not a new verifier.
const require = createRequire(new URL('../package.json', import.meta.url));
const { bundleFromJSON } = require('@sigstore/bundle');
const { TrustedRoot } = require('@sigstore/protobuf-specs');
const { Verifier, toSignedEntity, toTrustMaterial } = require('@sigstore/verify');
export const ANCHOR_PROFILE = 'arkhe-kya-rekor-experimental@1';
export const ANCHOR_HYBRID_PROFILE = 'arkhe-kya-rekor-pqc-hybrid@1';
export const PQC_ATTESTATION_SCHEMA = 'arkhe/pqc-sidecar-mldsa65/v1';
export const PQC_ATTESTATION_CONTEXT = 'AKG:REKOR-PQC-HYBRID:v1';
export const DEFAULT_PQC_CUTOFF_UNIX = 1_830_297_600;
export const ML_DSA_65_PK_BYTES = 1952;
export const ML_DSA_65_SIG_BYTES = 3309;
export const SUPPORTED_CLASSICAL_CURVES = new Set(['prime256v1', 'secp384r1']);

/** Payload canônico assinado pelo sidecar ML-DSA-65 vinculando commitment KYA e entrada Rekor. */
export function pqcCommitmentBytes(commitmentSha256, rekorLogId, rekorLogIndex) {
  check(/^[0-9a-f]{64}$/.test(commitmentSha256), 'PQC_COMMITMENT_INVALID');
  check(/^[0-9a-f]{64}$/.test(rekorLogId), 'PQC_LOG_ID_INVALID');
  check(/^(0|[1-9][0-9]*)$/.test(String(rekorLogIndex)), 'PQC_LOG_INDEX_INVALID');
  return Buffer.from(JSON.stringify([
    'arkhe/kya-rekor-pqc-hybrid-commitment/v1',
    commitmentSha256,
    rekorLogId,
    String(rekorLogIndex),
  ]));
}

export function commitmentBytes(checkpoint) {
  fields(checkpoint, ['profile', 'label', 'mmr_root', 'leaf_count']);
  check(checkpoint.profile === 'arkhe-kya-experimental@1' && checkpoint.label === 'synthetic-poc' &&
    /^[0-9a-f]{64}$/.test(checkpoint.mmr_root) && Number.isSafeInteger(checkpoint.leaf_count) &&
    checkpoint.leaf_count >= 1 && checkpoint.leaf_count <= 1_000_000, 'KYA_COMMITMENT_INVALID');
  return Buffer.from(JSON.stringify(['ARKHE:KYA:ANCHOR:v1', checkpoint.profile, checkpoint.label, checkpoint.mmr_root, checkpoint.leaf_count]));
}

function fieldsAllowOptional(value, required, optional = []) {
  check(value && typeof value === 'object' && !Array.isArray(value), 'ANCHOR_FIELDS_INVALID');
  const allowed = new Set([...required, ...optional]);
  const keys = Object.keys(value);
  check(required.every(k => Object.hasOwn(value, k)) && keys.every(k => allowed.has(k)), 'ANCHOR_FIELDS_INVALID');
}

function verifyKyaPqcSidecar(attestation, commitmentSha256, logIdHex, logIndex, policy, options) {
  fields(attestation, [
    'schema', 'algorithm', 'context', 'commitment_sha256',
    'rekor_log_id', 'rekor_log_index', 'public_key_b64', 'signature_b64',
  ]);
  check(attestation.schema === PQC_ATTESTATION_SCHEMA, 'PQC_SCHEMA_INVALID');
  check(attestation.algorithm === 'ML-DSA-65', 'PQC_ALGORITHM_INVALID');
  check(attestation.context === PQC_ATTESTATION_CONTEXT, 'PQC_CONTEXT_INVALID');
  check(attestation.commitment_sha256 === commitmentSha256, 'PQC_COMMITMENT_MISMATCH');
  check(attestation.rekor_log_id === logIdHex, 'PQC_LOG_ID_MISMATCH');
  check(String(attestation.rekor_log_index) === String(logIndex), 'PQC_LOG_INDEX_MISMATCH');
  check(typeof policy.pqcSignerPubKeySha256 === 'string' && /^[0-9a-f]{64}$/.test(policy.pqcSignerPubKeySha256), 'PQC_SIGNER_PIN_INVALID');
  const pkBytes = Buffer.from(attestation.public_key_b64, 'base64');
  const sigBytes = Buffer.from(attestation.signature_b64, 'base64');
  check(pkBytes.length === ML_DSA_65_PK_BYTES, 'PQC_PUBKEY_LENGTH_INVALID');
  check(sigBytes.length === ML_DSA_65_SIG_BYTES, 'PQC_SIGNATURE_LENGTH_INVALID');
  check(sha256(pkBytes) === policy.pqcSignerPubKeySha256, 'PQC_SIGNER_PIN_MISMATCH');
  const verifier = options?.verifyMlDsa65;
  check(typeof verifier === 'function', 'PQC_VERIFIER_UNAVAILABLE');
  const payload = pqcCommitmentBytes(commitmentSha256, logIdHex, logIndex);
  check(verifier(pkBytes, payload, sigBytes, Buffer.from(PQC_ATTESTATION_CONTEXT)) === true, 'PQC_SIGNATURE_INVALID');
}

export function verifyRekorAnchor(anchor, rootBytes, policy, options = {}) {
  fieldsAllowOptional(anchor, ['profile', 'checkpoint', 'signer_public_key', 'sigstore_bundle'], ['pqc_attestation']);
  check(anchor.profile === ANCHOR_PROFILE || anchor.profile === ANCHOR_HYBRID_PROFILE, 'ANCHOR_PROFILE_INVALID');
  check(Buffer.byteLength(JSON.stringify(anchor)) <= 1024 * 1024, 'ANCHOR_TOO_LARGE');
  fieldsAllowOptional(
    policy,
    ['trustedRootSha256', 'signerSpkiSha256', 'logBaseUrl', 'earliestSigningTime', 'latestSigningTime'],
    ['pqcMode', 'pqcCutoffUnix', 'pqcSignerPubKeySha256'],
  );
  if (policy.pqcMode !== undefined) {
    check(['legacy_allowed', 'hybrid_required', 'pqc_strict'].includes(policy.pqcMode), 'PQC_MODE_INVALID');
  }
  if (policy.pqcCutoffUnix !== undefined) {
    check(Number.isSafeInteger(policy.pqcCutoffUnix) && policy.pqcCutoffUnix >= 0 && policy.pqcCutoffUnix <= 8640000000000, 'PQC_CUTOFF_INVALID');
  }
  for (const pin of [policy.trustedRootSha256, policy.signerSpkiSha256]) check(/^[0-9a-f]{64}$/.test(pin), 'TRUST_PIN_INVALID');
  check(Number.isSafeInteger(policy.earliestSigningTime) && Number.isSafeInteger(policy.latestSigningTime) &&
    policy.earliestSigningTime >= 0 && policy.latestSigningTime >= policy.earliestSigningTime &&
    policy.latestSigningTime <= 8640000000000, 'SIGNING_WINDOW_INVALID');
  const base = new URL(policy.logBaseUrl);
  check(base.protocol === 'https:' && !base.username && !base.password && !base.search && !base.hash, 'LOG_URL_INVALID');
  check(Buffer.isBuffer(rootBytes) && rootBytes.length <= 1024 * 1024 && sha256(rootBytes) === policy.trustedRootSha256, 'TRUST_ROOT_MISMATCH');
  const artifact = commitmentBytes(anchor.checkpoint);
  check(typeof anchor.signer_public_key === 'string' && anchor.signer_public_key.length <= 4096, 'SIGNER_INVALID');
  const key = createPublicKey(anchor.signer_public_key);
  const classicalSupported = (key.asymmetricKeyType === 'ec' && SUPPORTED_CLASSICAL_CURVES.has(key.asymmetricKeyDetails.namedCurve))
    || key.asymmetricKeyType === 'ed25519';
  check(classicalSupported, 'SIGNER_ALGORITHM_INVALID');
  const der = key.export({ type: 'spki', format: 'der' });
  check(sha256(der) === policy.signerSpkiSha256, 'SIGNER_PIN_MISMATCH');
  const json = anchor.sigstore_bundle;
  check(json?.messageSignature && !json.dsseEnvelope && json.verificationMaterial?.publicKey, 'PUBLIC_KEY_BUNDLE_REQUIRED');
  const bundle = bundleFromJSON(json);
  check(bundle.content.$case === 'messageSignature' && bundle.verificationMaterial.content.$case === 'publicKey' &&
    bundle.verificationMaterial.content.publicKey.hint === policy.signerSpkiSha256, 'SIGNER_HINT_INVALID');
  const message = bundle.content.messageSignature;
  check(message.messageDigest.algorithm === 1 && Buffer.from(message.messageDigest.digest).toString('hex') === sha256(artifact), 'COMMITMENT_DIGEST_MISMATCH');
  const entries = bundle.verificationMaterial.tlogEntries;
  check(entries.length === 1 && !bundle.verificationMaterial.timestampVerificationData, 'SINGLE_REKOR_V1_ENTRY_REQUIRED');
  const entry = entries[0];
  check(entry.kindVersion.kind === 'hashedrekord' && entry.kindVersion.version === '0.0.1' &&
    entry.inclusionPromise?.signedEntryTimestamp?.length && entry.inclusionProof?.checkpoint?.envelope, 'REKOR_V1_PROOF_REQUIRED');
  const p = entry.inclusionProof;
  for (const value of [entry.logIndex, p.logIndex, p.treeSize, entry.integratedTime]) check(/^(0|[1-9][0-9]*)$/.test(value) && BigInt(value) <= BigInt(Number.MAX_SAFE_INTEGER), 'LOG_INTEGER_INVALID');
  check(BigInt(p.treeSize) > BigInt(p.logIndex) && p.hashes.length <= 64 && p.hashes.every(h => h.length === 32), 'INCLUSION_BOUNDS_INVALID');
  const cp = checkpointBody(p.checkpoint.envelope);
  check(cp.size === p.treeSize && Buffer.from(cp.hash, 'base64').equals(p.rootHash), 'CHECKPOINT_METADATA_MISMATCH');
  const time = Number(entry.integratedTime);
  check(time >= policy.earliestSigningTime && time <= policy.latestSigningTime, 'INTEGRATED_TIME_INVALID');
  const root = TrustedRoot.fromJSON(JSON.parse(rootBytes));
  const logs = root.tlogs.filter(log => Buffer.from(log.logId?.keyId ?? []).equals(entry.logId.keyId) && log.baseUrl === policy.logBaseUrl);
  check(logs.length > 0, 'LOG_NOT_TRUSTED');
  const body = JSON.parse(entry.canonicalizedBody.toString('utf8'));
  const bodyKey = createPublicKey(Buffer.from(body.spec.signature.publicKey.content, 'base64'));
  check(bodyKey.export({ type: 'spki', format: 'der' }).equals(der), 'REKOR_BODY_SIGNER_MISMATCH');
  new Verifier(toTrustMaterial({ ...root, tlogs: logs }, {
    [policy.signerSpkiSha256]: { rawBytes: der },
  }), { tlogThreshold: 1, timestampThreshold: 1 }).verify(toSignedEntity(bundle, artifact));

  const logIdHex = entry.logId.keyId.toString('hex');
  const pqcRequired = policy.pqcMode === 'pqc_strict'
    || policy.pqcMode === 'hybrid_required'
    || anchor.profile === ANCHOR_HYBRID_PROFILE
    || (policy.pqcCutoffUnix !== undefined && time >= policy.pqcCutoffUnix);
  const hasPqc = anchor.pqc_attestation !== undefined;
  if (hasPqc) {
    verifyKyaPqcSidecar(anchor.pqc_attestation, sha256(artifact), logIdHex, entry.logIndex, policy, options);
  } else if (pqcRequired) {
    throw new Error('PQC_HYBRID_ATTESTATION_REQUIRED');
  }

  return { profile: anchor.profile, pqc_hybrid_verified: hasPqc, commitment_sha256: sha256(artifact),
    checkpoint_envelope: p.checkpoint.envelope, log_id: logIdHex, tree_size: p.treeSize, integrated_time: time };
}
