import { readFileSync } from 'node:fs';
import { verify as ed25519Verify } from 'node:crypto';
import { pathToFileURL } from 'node:url';
import {
  CLUSTERS,
  MEMO,
  ed25519PublicKeyFromRaw,
  sha256,
  unbase58,
  verifyReceiptTxSignature,
  verifyTransactionSignatures,
} from './e01_solana_transport.mjs';
import {
  MAX_MEMO_BYTES,
  isHex64,
  isSignature,
  parseArtifact,
  parseDataset,
  parseMemo,
} from './e02_memo_commitment.mjs';
import { createMmr, loadNodeVerifier, wasmVerify, toWasmProof } from './e02_mmr.mjs';

const DEFAULT_CLUSTER = 'devnet';
const ALLOWED_CLUSTERS = new Set(Object.keys(CLUSTERS));
export const QUORUM_RECEIPT_SCHEMA = 'arkhe:e02:quorum-receipt:v1';
export const OBSERVATION_WARNING =
  'O verificador E02 exige assinatura Ed25519 válida na transação e AnchorAttestation assinada por quórum de testemunhas (k-de-n) emitida pelo arkhe-anchor-gateway. Recibos RPC isolados sem atestação autenticada são rejeitados por padrão.';
const wasm = loadNodeVerifier();
const blake3Hex = (bytes) => wasm.blake3_hex(bytes);
const mmr = createMmr(blake3Hex);
const LEAF_PREFIX = Buffer.from('AKG:E02:LEAF:v1\0', 'ascii');
const ANCHOR_ATTESTATION_DOMAIN = Buffer.from('AKG:ANCHOR:ATTESTATION:v1\0', 'ascii');
const ANCHOR_TIMESTAMP_PROOF_DOMAIN = Buffer.from('AKG:ANCHOR:TS-PROOF:v1\0', 'ascii');

function u64be(value) {
  const out = Buffer.alloc(8);
  out.writeBigUInt64BE(BigInt(value));
  return out;
}

export function timestampProofDigestHex(proof) {
  if (!proof || typeof proof !== 'object') return null;
  if (proof.kind === 'rfc3161_cms') {
    if (
      typeof proof.tsa_id !== 'string' ||
      !proof.tsa_id.trim() ||
      typeof proof.token_der_hex !== 'string' ||
      !proof.token_der_hex.trim() ||
      !Number.isSafeInteger(proof.gen_time) ||
      proof.gen_time <= 0 ||
      typeof proof.message_imprint_hex !== 'string' ||
      !isHex64(proof.message_imprint_hex)
    ) {
      return null;
    }
    return blake3Hex(
      Buffer.concat([
        ANCHOR_TIMESTAMP_PROOF_DOMAIN,
        Buffer.from('rfc3161_cms\0', 'ascii'),
        Buffer.from(proof.tsa_id, 'utf8'),
        Buffer.from([0]),
        u64be(proof.gen_time),
        Buffer.from(proof.message_imprint_hex, 'utf8'),
        Buffer.from([0]),
        Buffer.from(proof.token_der_hex, 'utf8'),
      ]),
    );
  }
  if (proof.kind === 'rekor') {
    if (
      typeof proof.log_id !== 'string' ||
      !proof.log_id.trim() ||
      !Number.isSafeInteger(proof.log_index) ||
      proof.log_index < 0 ||
      !Number.isSafeInteger(proof.integrated_time) ||
      proof.integrated_time <= 0 ||
      !isHex64(proof.inclusion_proof_digest_hex) ||
      !isHex64(proof.bundle_digest_hex)
    ) {
      return null;
    }
    return blake3Hex(
      Buffer.concat([
        ANCHOR_TIMESTAMP_PROOF_DOMAIN,
        Buffer.from('rekor\0', 'ascii'),
        Buffer.from(proof.log_id, 'utf8'),
        Buffer.from([0]),
        u64be(proof.log_index),
        u64be(proof.integrated_time),
        Buffer.from(proof.inclusion_proof_digest_hex, 'utf8'),
        Buffer.from([0]),
        Buffer.from(proof.bundle_digest_hex, 'utf8'),
      ]),
    );
  }
  return null;
}

export function anchorAttestationSigningDigest(attestation) {
  const timestampDigest = timestampProofDigestHex(attestation?.timestamp_proof);
  if (!timestampDigest) return null;
  const preimage = JSON.stringify({
    v: attestation.version,
    chain: attestation.chain,
    chain_id: attestation.chain_id,
    tx_id: attestation.tx_id,
    finalized_block_hash: attestation.finalized_block_hash,
    finalized_block_height: attestation.finalized_block_height,
    state_root_or_proof_digest: attestation.state_root_or_proof_digest,
    payload_digest: attestation.payload_digest,
    timestamp_digest: timestampDigest,
  });
  return Buffer.from(
    blake3Hex(Buffer.concat([ANCHOR_ATTESTATION_DOMAIN, Buffer.from(preimage, 'utf8')])),
    'hex',
  );
}

export function verifyAnchorAttestation(
  attestation,
  { witnessTrust, expectedCluster, expectedTxId, expectedSlot, expectedPayloadDigest } = {},
) {
  if (!attestation || typeof attestation !== 'object') {
    return { ok: false, reason: 'ATTESTATION_REQUIRED' };
  }
  if (
    !witnessTrust ||
    !Array.isArray(witnessTrust.witnessPublicKeys) ||
    witnessTrust.witnessPublicKeys.length < 2 ||
    !Number.isInteger(witnessTrust.threshold) ||
    witnessTrust.threshold < 2 ||
    witnessTrust.threshold > witnessTrust.witnessPublicKeys.length
  ) {
    return { ok: false, reason: 'WITNESS_TRUST_INVALID' };
  }
  if (attestation.version !== 1 || attestation.chain !== 'solana') {
    return { ok: false, reason: 'ATTESTATION_INVALID' };
  }
  if (expectedCluster && attestation.chain_id !== `solana:${expectedCluster}`) {
    return { ok: false, reason: 'ATTESTATION_CLUSTER_MISMATCH' };
  }
  if (expectedTxId && attestation.tx_id !== expectedTxId) {
    return { ok: false, reason: 'ATTESTATION_TX_MISMATCH' };
  }
  if (
    expectedSlot !== undefined &&
    attestation.finalized_block_height !== expectedSlot
  ) {
    return { ok: false, reason: 'ATTESTATION_SLOT_MISMATCH' };
  }
  if (
    typeof attestation.finalized_block_hash !== 'string' ||
    !attestation.finalized_block_hash.trim() ||
    !isHex64(attestation.state_root_or_proof_digest) ||
    !isHex64(attestation.payload_digest)
  ) {
    return { ok: false, reason: 'ATTESTATION_INVALID' };
  }
  if (expectedPayloadDigest && attestation.payload_digest !== expectedPayloadDigest) {
    return { ok: false, reason: 'ATTESTATION_PAYLOAD_MISMATCH' };
  }

  const signingDigest = anchorAttestationSigningDigest(attestation);
  if (!signingDigest) {
    return { ok: false, reason: 'ATTESTATION_TIMESTAMP_INVALID' };
  }
  const witnessMsg = Buffer.concat([ANCHOR_ATTESTATION_DOMAIN, signingDigest]);

  const pinnedSet = new Set(
    witnessTrust.witnessPublicKeys
      .filter((k) => typeof k === 'string' && isHex64(k.toLowerCase()))
      .map((k) => k.toLowerCase()),
  );
  if (pinnedSet.size < witnessTrust.threshold) {
    return { ok: false, reason: 'WITNESS_TRUST_INVALID' };
  }

  const seenValid = new Set();
  for (const sigEntry of attestation.witness_signatures ?? []) {
    if (
      !sigEntry ||
      typeof sigEntry.public_key_hex !== 'string' ||
      typeof sigEntry.signature_hex !== 'string'
    ) {
      continue;
    }
    const pkHex = sigEntry.public_key_hex.toLowerCase();
    if (!pinnedSet.has(pkHex) || seenValid.has(pkHex)) continue;
    if (!/^[0-9a-f]{128}$/i.test(sigEntry.signature_hex)) continue;
    try {
      const pubKey = ed25519PublicKeyFromRaw(Buffer.from(pkHex, 'hex'));
      const sigBytes = Buffer.from(sigEntry.signature_hex, 'hex');
      if (ed25519Verify(null, witnessMsg, pubKey, sigBytes)) {
        seenValid.add(pkHex);
      }
    } catch {
      // ignore invalid witness signature
    }
  }

  if (seenValid.size < witnessTrust.threshold) {
    return { ok: false, reason: 'ATTESTATION_QUORUM_FAILED' };
  }
  return {
    ok: true,
    verifiedWitnesses: seenValid.size,
    finalizedBlockHash: attestation.finalized_block_hash,
    signingDigestHex: signingDigest.toString('hex'),
  };
}

export function isQuorumBundle(candidate) {
  return Boolean(
    candidate
    && typeof candidate === 'object'
    && candidate.schema === QUORUM_RECEIPT_SCHEMA,
  );
}

export function verifyQuorumBundle(bundle, expectedSignature, expectedCluster, minQuorum = 2) {
  if (!isQuorumBundle(bundle)) {
    return { ok: false, error: 'UNAUTHENTICATED_RPC_RECEIPT' };
  }
  if (bundle.commitment !== 'finalized') {
    return { ok: false, error: 'NOT_FINALIZED' };
  }
  if (bundle.cluster !== expectedCluster) {
    return { ok: false, error: 'CLUSTER_NOT_ALLOWED' };
  }
  const receipt = bundle.receipt;
  if (!receipt || typeof receipt !== 'object' || !Number.isSafeInteger(receipt.slot)) {
    return { ok: false, error: 'RECEIPT_MISMATCH' };
  }
  const attestations = bundle.quorum_attestations;
  if (!Array.isArray(attestations) || attestations.length < minQuorum) {
    return { ok: false, error: 'UNAUTHENTICATED_RPC_RECEIPT' };
  }
  const expectedDigest = sha256(Buffer.from(JSON.stringify(receipt), 'utf8'));
  const distinctEndpoints = new Set();
  for (const att of attestations) {
    if (!att || typeof att !== 'object' || typeof att.endpoint !== 'string' || !att.endpoint.trim()) {
      return { ok: false, error: 'UNAUTHENTICATED_RPC_RECEIPT' };
    }
    if (att.confirmation_status !== 'finalized') {
      return { ok: false, error: 'NOT_FINALIZED' };
    }
    if (!Number.isSafeInteger(att.slot) || att.slot !== receipt.slot) {
      return { ok: false, error: 'QUORUM_SLOT_MISMATCH' };
    }
    if (att.signature !== expectedSignature) {
      return { ok: false, error: 'RECEIPT_MISMATCH' };
    }
    if (att.receipt_sha256 !== expectedDigest) {
      return { ok: false, error: 'QUORUM_RECEIPT_MISMATCH' };
    }
    distinctEndpoints.add(att.endpoint.trim());
  }
  if (distinctEndpoints.size < minQuorum) {
    return { ok: false, error: 'UNAUTHENTICATED_RPC_RECEIPT' };
  }
  return { ok: true, receipt, quorumCount: distinctEndpoints.size };
}

export function receiptFacts(receipt, signature, { verifySignatures = false } = {}) {
  if (!receipt || typeof receipt !== 'object') return { ok: false, error: 'RECEIPT_MISSING' };
  if (!receipt.meta || typeof receipt.meta !== 'object') return { ok: false, error: 'RECEIPT_MISSING' };
  if (receipt.meta.err !== null) return { ok: false, error: 'TX_FAILED' };
  if (!Number.isSafeInteger(receipt.slot)) return { ok: false, error: 'RECEIPT_MISMATCH' };
  const message = receipt.transaction?.message;
  const signatures = receipt.transaction?.signatures;
  if (!message || !Array.isArray(signatures) || signatures.length === 0) {
    return { ok: false, error: 'RECEIPT_MISMATCH' };
  }
  if (signatures[0] !== signature) return { ok: false, error: 'RECEIPT_MISMATCH' };
  if (message.header && message.header.numRequiredSignatures !== signatures.length) {
    return { ok: false, error: 'RECEIPT_MISMATCH' };
  }
  const keys = (message.accountKeys ?? []).map((key) =>
    typeof key === 'string' ? key : key?.pubkey,
  );
  if (keys.length < 2 || typeof keys[0] !== 'string') {
    return { ok: false, error: 'RECEIPT_MISMATCH' };
  }
  const instructions = message.instructions;
  if (!Array.isArray(instructions)) return { ok: false, error: 'RECEIPT_MISMATCH' };
  const memos = instructions.filter((ix) => {
    const program = ix?.programId ?? keys[ix?.programIdIndex];
    return program === MEMO;
  });
  if (memos.length === 0) return { ok: false, error: 'MEMO_MISSING' };
  if (memos.length > 1) return { ok: false, error: 'MEMO_MULTIPLE' };
  const data = memos[0].data;
  if (typeof data !== 'string') return { ok: false, error: 'MEMO_MALFORMED' };
  let bytes;
  try {
    bytes = unbase58(data);
  } catch {
    return { ok: false, error: 'MEMO_MALFORMED' };
  }
  if (bytes.length === 0 || bytes.length > MAX_MEMO_BYTES) {
    return { ok: false, error: 'MEMO_TOO_LARGE' };
  }
  if (verifySignatures) {
    const sigCheck = verifyTransactionSignatures(receipt);
    if (!sigCheck.ok) return { ok: false, error: sigCheck.error };
  } else if (!verifyReceiptTxSignature(receipt)) {
    return { ok: false, error: 'TX_SIGNATURE_INVALID' };
  }
  return { ok: true, slot: receipt.slot, payer: keys[0], bytes };
}

export function artifactFromLeaf(leaf) {
  if (leaf.length <= LEAF_PREFIX.length) return null;
  if (!leaf.subarray(0, LEAF_PREFIX.length).equals(LEAF_PREFIX)) return null;
  const artifact = parseArtifact(leaf.subarray(LEAF_PREFIX.length).toString('utf8'));
  if (!artifact.ok) return null;
  if (!artifact.leafBytes.equals(leaf)) return null;
  return artifact;
}

export function verifyReference(input = {}) {
  try {
    return verifyReferenceUnchecked(input);
  } catch {
    return {
      outcome: 'NOT_VERIFIABLE', reason: 'INVALID_INPUT',
      observed: { root: null, n: null, anchor_ref: null, anchor_slot: null, anchor_payer: null,
        cluster: DEFAULT_CLUSTER, dataset_digest: null, dataset_origin: null, provenance_kid: null,
        signed: false, attestation_verified: false, verified_witnesses: 0 },
      statement: 'Não verificável (INVALID_INPUT). Nenhuma afirmação foi confirmada.',
      observation_warning: OBSERVATION_WARNING,
    };
  }
}

function verifyReferenceUnchecked({
  signature,
  receipt,
  anchorReceipt,
  datasetText,
  cluster = DEFAULT_CLUSTER,
  datasetOrigin = '<memory>',
  expectedLeafCount,
  requireAuthenticatedQuorum = false,
  verifySignatures = false,
  minQuorum = 2,
  attestation,
  witnessTrust,
  allowUnauthenticatedSingleRpc = false,
}) {
  const observed = {
    root: null,
    n: null,
    anchor_ref: null,
    anchor_slot: null,
    anchor_payer: null,
    cluster,
    dataset_digest: null,
    dataset_origin: datasetOrigin,
    provenance_kid: null,
    signed: false,
    attestation_verified: false,
    verified_witnesses: 0,
  };
  const failure = (reason) => ({
    outcome: 'NOT_VERIFIABLE',
    reason,
    observed,
    statement: `Não verificável (${reason}). Nenhuma afirmação foi confirmada.`,
    observation_warning: OBSERVATION_WARNING,
  });

  if (!isSignature(signature)) return failure('INVALID_INPUT');
  if (!ALLOWED_CLUSTERS.has(cluster)) return failure('CLUSTER_NOT_ALLOWED');

  let refReceipt = receipt;
  let refHasQuorum = false;
  if (isQuorumBundle(receipt)) {
    const checked = verifyQuorumBundle(receipt, signature, cluster, minQuorum);
    if (!checked.ok) return failure(checked.error);
    refReceipt = checked.receipt;
    refHasQuorum = true;
  } else if (requireAuthenticatedQuorum) {
    return failure('UNAUTHENTICATED_RPC_RECEIPT');
  }

  const refFacts = receiptFacts(refReceipt, signature, {
    verifySignatures: verifySignatures || requireAuthenticatedQuorum || refHasQuorum,
  });
  if (!refFacts.ok) return failure(refFacts.error);

  const memo = parseMemo(refFacts.bytes);
  if (!memo.ok) return failure(memo.reason);
  if (memo.profile !== 'ref') return failure('MEMO_PROFILE_UNKNOWN');

  const datasetBytes = Buffer.isBuffer(datasetText)
    ? datasetText
    : Buffer.from(String(datasetText ?? ''), 'utf8');
  const parsedDataset = parseDataset(datasetBytes.toString('utf8'));
  if (!parsedDataset.ok) return failure('DATASET_INVALID');
  const dataset = parsedDataset.dataset;

  const matches = [];
  dataset.leaves.forEach((leaf, index) => {
    if (mmr.leafHash(leaf).toString('hex') === memo.fields.leafHash) matches.push(index);
  });
  if (matches.length === 0) return failure('LEAF_NOT_IN_DATASET');
  if (matches.length > 1) return failure('LEAF_AMBIGUOUS');
  const index = matches[0];

  if (expectedLeafCount !== undefined) {
    if (!Number.isInteger(expectedLeafCount) || expectedLeafCount < 1 || expectedLeafCount > 4096) return failure('INVALID_INPUT');
    if (dataset.n !== expectedLeafCount) return failure('EXPECTED_N_MISMATCH');
  }
  if (dataset.n !== memo.fields.n) return failure('N_MISMATCH');
  const built = mmr.build(dataset.leaves, index);
  const builtRoot = built.root.toString('hex');
  if (dataset.root !== builtRoot || builtRoot !== memo.fields.root) {
    return failure('ROOT_MISMATCH');
  }
  for (const supplied of dataset.proofs ?? []) {
    const expected = mmr.build(dataset.leaves, supplied.index).proof;
    if (toWasmProof(supplied.steps) !== toWasmProof(expected)) return failure('PROOF_INVALID');
  }
  if (!wasmVerify(dataset.leaves[index], dataset.n, built.proof, built.root)) {
    return failure('PROOF_INVALID');
  }

  const anchorRef = memo.fields.anchorRef;
  if (!anchorReceipt) return failure('ANCHOR_NOT_FOUND');

  let unwrappedAnchor = anchorReceipt;
  let anchorHasQuorum = false;
  if (isQuorumBundle(anchorReceipt)) {
    const checked = verifyQuorumBundle(anchorReceipt, anchorRef, cluster, minQuorum);
    if (!checked.ok) return failure(checked.error);
    unwrappedAnchor = checked.receipt;
    anchorHasQuorum = true;
  } else if (requireAuthenticatedQuorum) {
    return failure('UNAUTHENTICATED_RPC_RECEIPT');
  }

  const anchorFacts = receiptFacts(unwrappedAnchor, anchorRef, {
    verifySignatures: verifySignatures || requireAuthenticatedQuorum || anchorHasQuorum,
  });
  if (!anchorFacts.ok) {
    return failure(anchorFacts.error === 'RECEIPT_MISMATCH' ? 'ANCHOR_NOT_FOUND' : anchorFacts.error);
  }
  const anchorMemo = parseMemo(anchorFacts.bytes);
  if (!anchorMemo.ok) return failure(anchorMemo.reason);
  if (anchorMemo.profile !== 'anchor') return failure('MEMO_PROFILE_UNKNOWN');
  if (anchorMemo.fields.root !== memo.fields.root) return failure('ANCHOR_ROOT_MISMATCH');
  if (anchorMemo.fields.n !== memo.fields.n) return failure('ANCHOR_N_MISMATCH');

  const datasetDigest = blake3Hex(datasetBytes);
  if (anchorMemo.fields.datasetDigest !== datasetDigest) {
    return failure('ANCHOR_DATASET_MISMATCH');
  }

  // Exige AnchorAttestation assinada por quórum de testemunhas ou bundle de quórum multi-RPC por padrão (fail-closed).
  const quorumAuthenticated = refHasQuorum && anchorHasQuorum;
  if (!allowUnauthenticatedSingleRpc) {
    if (attestation) {
      const attResult = verifyAnchorAttestation(attestation, {
        witnessTrust,
        expectedCluster: cluster,
        expectedTxId: anchorRef,
        expectedSlot: anchorFacts.slot,
        expectedPayloadDigest: datasetDigest,
      });
      if (!attResult.ok) return failure(attResult.reason);
      observed.attestation_verified = true;
      observed.verified_witnesses = attResult.verifiedWitnesses;
    } else if (!quorumAuthenticated) {
      return failure('ATTESTATION_REQUIRED');
    }
  }

  const leaf = dataset.leaves[index];
  const artifact = artifactFromLeaf(leaf);
  if (!artifact) return failure('ARTIFACT_INVALID');
  if (blake3Hex(artifact.opIdPreimage) !== memo.fields.opId) return failure('OP_ID_MISMATCH');
  if (!artifact.inScope) return failure('LABEL_OUT_OF_SCOPE');

  observed.root = memo.fields.root;
  observed.n = memo.fields.n;
  observed.anchor_ref = anchorRef;
  observed.anchor_slot = anchorFacts.slot;
  observed.anchor_payer = anchorFacts.payer;
  observed.dataset_digest = datasetDigest;
  observed.provenance_kid = dataset.provenance?.kid ?? null;
  observed.signed = dataset.signed;

  return {
    outcome: 'VERIFIED',
    reason: null,
    observation_warning: OBSERVATION_WARNING,
    observed,
    statement:
      `O pagador da transação referenciou o artefato ${artifact.value.artifact}; ` +
      `${artifact.value.artifact} está incluído na root ${observed.root} (n=${observed.n}); ` +
      `a root foi publicada pelo pagador ${observed.anchor_payer} no slot ${observed.anchor_slot} (${cluster}); ` +
      'o dataset recomputa a root e a atestação de quórum foi verificada. Isto não prova quem produziu o artefato nem que ele é verdadeiro.',
  };
}

const USAGE = [
  'node scripts/e02_verify.mjs --receipt <ref.json> --anchor <anchor.json> --dataset <dataset.json>',
  '  [--attestation <attestation.json> --witness-trust <witness-trust.json>]',
  '  [--signature <base58>] [--cluster <devnet|testnet|mainnet-beta>] [--origin <path>] [--allow-unauthenticated-rpc]',
].join('\n');

function option(args, name) {
  const index = args.indexOf(name);
  if (index < 0 || index + 1 >= args.length) return undefined;
  return args[index + 1];
}

function readJson(path) {
  return JSON.parse(readFileSync(path, 'utf8'));
}

function main() {
  const args = process.argv.slice(2);
  if (args.length === 0 || args.includes('--help')) {
    console.log(USAGE);
    return;
  }
  const receiptPath = option(args, '--receipt');
  const anchorPath = option(args, '--anchor');
  const datasetPath = option(args, '--dataset');
  const attestationPath = option(args, '--attestation');
  const witnessTrustPath = option(args, '--witness-trust');
  if (!receiptPath || !anchorPath || !datasetPath) {
    console.error(USAGE);
    process.exitCode = 2;
    return;
  }
  const receipt = readJson(receiptPath);
  const rawReceipt = isQuorumBundle(receipt) ? receipt.receipt : receipt;
  const signature = option(args, '--signature') ?? rawReceipt?.transaction?.signatures?.[0];
  const allowUnauthenticatedRpc = args.includes('--allow-unauthenticated-rpc');
  const result = verifyReference({
    signature,
    receipt,
    anchorReceipt: readJson(anchorPath),
    datasetText: readFileSync(datasetPath),
    cluster: option(args, '--cluster') ?? DEFAULT_CLUSTER,
    datasetOrigin: option(args, '--origin') ?? datasetPath,
    attestation: attestationPath ? readJson(attestationPath) : undefined,
    witnessTrust: witnessTrustPath ? readJson(witnessTrustPath) : undefined,
    allowUnauthenticatedSingleRpc: allowUnauthenticatedRpc,
  });
  console.log(JSON.stringify(result, null, 2));
  process.exitCode = result.outcome === 'VERIFIED' ? 0 : 1;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main();
}
