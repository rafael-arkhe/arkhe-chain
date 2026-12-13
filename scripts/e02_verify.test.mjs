import { test } from 'node:test';
import assert from 'node:assert/strict';
import { sign } from 'node:crypto';
import { base58, MEMO, newSigner, publicAddress, transaction } from './e01_solana_transport.mjs';
import {
  MMR_PROFILE,
  encodeAnchor,
  encodeReference,
  parseArtifact,
} from './e02_memo_commitment.mjs';
import { createMmr, loadNodeVerifier } from './e02_mmr.mjs';
import { anchorAttestationSigningDigest, receiptFacts, verifyReference } from './e02_verify.mjs';

const wasm = loadNodeVerifier();
const blake3Hex = (bytes) => wasm.blake3_hex(bytes);
const mmr = createMmr(blake3Hex);
const hex = (char) => char.repeat(64);
const signer = newSigner();
const payer = publicAddress(signer);
const blockhash = base58(Buffer.alloc(32, 7));
const LEAF_PREFIX = Buffer.from('AKG:E02:LEAF:v1\0', 'ascii');

function artifact(name, label = 'synthetic-poc') {
  return {
    artifact: name,
    kind: name === 'run-c' ? 'gguf-supply-chain' : 'e01-run',
    label,
    producer: hex('1'),
    subject: hex('2'),
    v: 1,
  };
}

function signedReceipt(memoText, { slot = 9, err = null } = {}) {
  const tx = transaction(signer, blockhash, Buffer.from(memoText, 'ascii'));
  return {
    signature: tx.signature,
    receipt: {
      slot,
      meta: { err, fee: 5000 },
      transaction: {
        signatures: [tx.signature],
        message: {
          recentBlockhash: blockhash,
          accountKeys: [payer, MEMO],
          header: {
            numRequiredSignatures: 1,
            numReadonlySignedAccounts: 0,
            numReadonlyUnsignedAccounts: 1,
          },
          instructions: [
            {
              programIdIndex: 1,
              accounts: [0],
              data: base58(Buffer.from(memoText, 'ascii')),
            },
          ],
        },
      },
    },
  };
}

function buildAttestation({ cluster = 'devnet', txId, slot = 9, payloadDigest }) {
  const witnesses = [newSigner(), newSigner(), newSigner()];
  const witnessPublicKeys = witnesses.map((w) =>
    w.publicKey.export({ type: 'spki', format: 'der' }).subarray(-32).toString('hex'),
  );
  const attestation = {
    version: 1,
    chain: 'solana',
    chain_id: `solana:${cluster}`,
    tx_id: txId,
    finalized_block_hash: 'ab'.repeat(32),
    finalized_block_height: slot,
    state_root_or_proof_digest: 'cd'.repeat(32),
    payload_digest: payloadDigest,
    timestamp_proof: {
      kind: 'rfc3161_cms',
      tsa_id: 'tsa-verify-test',
      token_der_hex: '30820100',
      gen_time: 1700000000,
      message_imprint_hex: 'ef'.repeat(32),
    },
    witness_signatures: [],
  };
  const digest = anchorAttestationSigningDigest(attestation);
  const msg = Buffer.concat([Buffer.from('AKG:ANCHOR:ATTESTATION:v1\0', 'ascii'), digest]);
  attestation.witness_signatures = [0, 1].map((i) => ({
    public_key_hex: witnessPublicKeys[i],
    signature_hex: sign(null, msg, witnesses[i].privateKey).toString('hex'),
  }));
  return { attestation, witnessTrust: { witnessPublicKeys, threshold: 2 } };
}

function scenario({ label = 'synthetic-poc', extra = {} } = {}) {
  const items = ['run-a', 'run-b', 'run-c'].map((name) => parseArtifact(artifact(name, label)));
  const leaves = items.map((item) => item.leafBytes);
  const { root, proof } = mmr.build(leaves, 1);
  const rootHex = root.toString('hex');
  const datasetText = JSON.stringify({
    leaves: leaves.map((leaf) => leaf.toString('hex')),
    n: 3,
    profile: { digest: MMR_PROFILE.digest, id: MMR_PROFILE.id, version: 1 },
    root: rootHex,
    v: 1,
    ...extra,
  });
  const datasetDigest = blake3Hex(Buffer.from(datasetText, 'utf8'));
  const anchorMemo = encodeAnchor({ root: rootHex, n: 3, datasetDigest });
  const anchorSigned = signedReceipt(anchorMemo);
  const refMemo = encodeReference({
    opId: blake3Hex(items[1].opIdPreimage),
    leafHash: mmr.leafHash(leaves[1]).toString('hex'),
    root: rootHex,
    n: 3,
    anchorRef: anchorSigned.signature,
  });
  const refSigned = signedReceipt(refMemo);
  const { attestation, witnessTrust } = buildAttestation({
    txId: anchorSigned.signature,
    slot: 9,
    payloadDigest: datasetDigest,
  });
  return {
    items,
    leaves,
    root,
    proof,
    rootHex,
    datasetText,
    datasetDigest,
    refMemo,
    anchorMemo,
    anchorSig: anchorSigned.signature,
    refSig: refSigned.signature,
    anchorReceipt: anchorSigned.receipt,
    refReceipt: refSigned.receipt,
    attestation,
    witnessTrust,
  };
}

function receipt(signature, memos, { slot = 9, err = null } = {}) {
  const list = (Array.isArray(memos) ? memos : [memos]).map((text) => ({
    programIdIndex: 1,
    accounts: [0],
    data: base58(Buffer.from(text, 'ascii')),
  }));
  return {
    slot,
    meta: { err, fee: 5000 },
    transaction: {
      signatures: [signature],
      message: {
        recentBlockhash: blockhash,
        accountKeys: [payer, MEMO],
        header: {
          numRequiredSignatures: 1,
          numReadonlySignedAccounts: 0,
          numReadonlyUnsignedAccounts: 1,
        },
        instructions: list,
      },
    },
  };
}

function run(overrides = {}) {
  const state = scenario();
  return verifyReference({
    signature: state.refSig,
    receipt: state.refReceipt,
    anchorReceipt: state.anchorReceipt,
    datasetText: state.datasetText,
    attestation: state.attestation,
    witnessTrust: state.witnessTrust,
    ...overrides,
  });
}

test('a consistent reference, anchor, and witness attestation verify offline', () => {
  const state = scenario();
  const result = verifyReference({
    signature: state.refSig,
    receipt: state.refReceipt,
    anchorReceipt: state.anchorReceipt,
    datasetText: state.datasetText,
    attestation: state.attestation,
    witnessTrust: state.witnessTrust,
  });
  assert.equal(result.outcome, 'VERIFIED');
  assert.equal(result.reason, null);
  assert.equal(result.observed.attestation_verified, true);
  assert.equal(result.observed.verified_witnesses, 2);
  assert.equal(result.observed.root, state.rootHex);
  assert.equal(result.observed.n, 3);
  assert.equal(result.observed.anchor_ref, state.anchorSig);
  assert.equal(result.observed.anchor_slot, 9);
  assert.equal(result.observed.anchor_payer, payer);
  assert.equal(result.observed.cluster, 'devnet');
  assert.equal(result.observed.dataset_digest, state.datasetDigest);
  assert.equal(result.observed.signed, false);
  assert.equal(result.observed.provenance_kid, null);
  assert.match(result.statement, /run-b/);
  assert.match(result.statement, /não prova quem produziu/);
});

test('unauthenticated single-RPC receipts and forged signatures fail closed by default', () => {
  const state = scenario();
  assert.equal(
    verifyReference({
      signature: state.refSig,
      receipt: state.refReceipt,
      anchorReceipt: state.anchorReceipt,
      datasetText: state.datasetText,
    }).reason,
    'ATTESTATION_REQUIRED',
  );
  const shortQuorum = structuredClone(state.attestation);
  shortQuorum.witness_signatures.pop();
  assert.equal(
    verifyReference({
      signature: state.refSig,
      receipt: state.refReceipt,
      anchorReceipt: state.anchorReceipt,
      datasetText: state.datasetText,
      attestation: shortQuorum,
      witnessTrust: state.witnessTrust,
    }).reason,
    'ATTESTATION_QUORUM_FAILED',
  );
  const forged = structuredClone(state.refReceipt);
  forged.transaction.signatures = [base58(Buffer.alloc(64, 9))];
  assert.equal(
    verifyReference({
      signature: forged.transaction.signatures[0],
      receipt: forged,
      anchorReceipt: state.anchorReceipt,
      datasetText: state.datasetText,
      attestation: state.attestation,
      witnessTrust: state.witnessTrust,
    }).reason,
    'TX_SIGNATURE_INVALID',
  );
});

test('receipt decoding accepts jsonParsed account keys', () => {
  const state = scenario();
  const parsedReceipt = structuredClone(state.refReceipt);
  parsedReceipt.transaction.message.accountKeys = [{ pubkey: payer }, { pubkey: MEMO }];
  const facts = receiptFacts(parsedReceipt, state.refSig);
  assert.equal(facts.ok, true);
  assert.equal(facts.payer, payer);
  assert.equal(facts.slot, 9);
});

test('failed, missing and mismatched receipts fail closed', () => {
  const state = scenario();
  assert.equal(run({ receipt: receipt(state.refSig, state.refMemo, { err: { InstructionError: [0, 'x'] } }) }).reason, 'TX_FAILED');
  assert.equal(run({ receipt: receipt(state.refSig, []) }).reason, 'MEMO_MISSING');
  assert.equal(run({ receipt: receipt(state.refSig, [state.refMemo, state.refMemo]) }).reason, 'MEMO_MULTIPLE');
  assert.equal(run({ receipt: receipt(state.refSig, state.refMemo, { slot: 1.5 }) }).reason, 'RECEIPT_MISMATCH');
  const other = base58(Buffer.alloc(64, 6));
  assert.equal(run({ signature: other }).reason, 'RECEIPT_MISMATCH');
  assert.equal(run({ receipt: undefined }).reason, 'RECEIPT_MISSING');
  assert.equal(run({ signature: 'not-base58' }).reason, 'INVALID_INPUT');
  const hello = signedReceipt('hello');
  assert.equal(run({ signature: hello.signature, receipt: hello.receipt }).reason, 'MEMO_PROFILE_UNKNOWN');
});

test('devnet, testnet, and mainnet-beta are allowed; unknown clusters fail closed', () => {
  assert.equal(run({ cluster: 'localnet' }).reason, 'CLUSTER_NOT_ALLOWED');
  const state = scenario();
  for (const cluster of ['devnet', 'testnet', 'mainnet-beta']) {
    const att = buildAttestation({
      cluster,
      txId: state.anchorSig,
      slot: 9,
      payloadDigest: state.datasetDigest,
    });
    const ok = verifyReference({
      signature: state.refSig,
      receipt: state.refReceipt,
      anchorReceipt: state.anchorReceipt,
      datasetText: state.datasetText,
      cluster,
      attestation: att.attestation,
      witnessTrust: att.witnessTrust,
    });
    assert.equal(ok.outcome, 'VERIFIED');
    assert.equal(ok.observed.cluster, cluster);
  }
});

test('dataset and commitment mismatches map to distinct reasons', () => {
  const state = scenario();
  assert.equal(run({ datasetText: '{}' }).reason, 'DATASET_INVALID');
  const tamperedRoot = state.datasetText.replace(/"root":"[0-9a-f]{64}"/, `"root":"${hex('0')}"`);
  assert.equal(run({ datasetText: tamperedRoot }).reason, 'ROOT_MISMATCH');

  const wrongN = signedReceipt(encodeReference({
    opId: blake3Hex(state.items[1].opIdPreimage),
    leafHash: mmr.leafHash(state.leaves[1]).toString('hex'),
    root: state.rootHex,
    n: 4,
    anchorRef: state.anchorSig,
  }));
  assert.equal(run({ signature: wrongN.signature, receipt: wrongN.receipt }).reason, 'N_MISMATCH');

  const unknownLeaf = signedReceipt(encodeReference({
    opId: blake3Hex(state.items[1].opIdPreimage),
    leafHash: hex('f'),
    root: state.rootHex,
    n: 3,
    anchorRef: state.anchorSig,
  }));
  assert.equal(run({ signature: unknownLeaf.signature, receipt: unknownLeaf.receipt }).reason, 'LEAF_NOT_IN_DATASET');

  const wrongRoot = signedReceipt(encodeReference({
    opId: blake3Hex(state.items[1].opIdPreimage),
    leafHash: mmr.leafHash(state.leaves[1]).toString('hex'),
    root: hex('a'),
    n: 3,
    anchorRef: state.anchorSig,
  }));
  assert.equal(run({ signature: wrongRoot.signature, receipt: wrongRoot.receipt }).reason, 'ROOT_MISMATCH');

  const wrongOp = signedReceipt(encodeReference({
    opId: hex('f'),
    leafHash: mmr.leafHash(state.leaves[1]).toString('hex'),
    root: state.rootHex,
    n: 3,
    anchorRef: state.anchorSig,
  }));
  assert.equal(run({ signature: wrongOp.signature, receipt: wrongOp.receipt }).reason, 'OP_ID_MISMATCH');
});

test('duplicate leaves are ambiguous', () => {
  const state = scenario();
  const leaves = [state.leaves[0], state.leaves[1], state.leaves[1]];
  const rootHex = mmr.build(leaves, 1).root.toString('hex');
  const datasetText = JSON.stringify({
    leaves: leaves.map((leaf) => leaf.toString('hex')),
    n: 3,
    profile: { digest: MMR_PROFILE.digest, id: MMR_PROFILE.id, version: 1 },
    root: rootHex,
    v: 1,
  });
  const digest = blake3Hex(Buffer.from(datasetText, 'utf8'));
  const anc = signedReceipt(encodeAnchor({ root: rootHex, n: 3, datasetDigest: digest }));
  const ref = signedReceipt(encodeReference({
    opId: blake3Hex(state.items[1].opIdPreimage),
    leafHash: mmr.leafHash(state.leaves[1]).toString('hex'),
    root: rootHex,
    n: 3,
    anchorRef: anc.signature,
  }));
  const result = verifyReference({
    signature: ref.signature,
    receipt: ref.receipt,
    anchorReceipt: anc.receipt,
    datasetText,
  });
  assert.equal(result.reason, 'LEAF_AMBIGUOUS');
});

test('anchor mismatches are reported before the artifact claim', () => {
  const state = scenario();
  assert.equal(run({ anchorReceipt: undefined }).reason, 'ANCHOR_NOT_FOUND');
  const badRootAnc = signedReceipt(encodeAnchor({ root: hex('a'), n: 3, datasetDigest: state.datasetDigest }));
  const refBadRoot = signedReceipt(encodeReference({
    opId: blake3Hex(state.items[1].opIdPreimage),
    leafHash: mmr.leafHash(state.leaves[1]).toString('hex'),
    root: state.rootHex,
    n: 3,
    anchorRef: badRootAnc.signature,
  }));
  assert.equal(
    run({ signature: refBadRoot.signature, receipt: refBadRoot.receipt, anchorReceipt: badRootAnc.receipt }).reason,
    'ANCHOR_ROOT_MISMATCH',
  );
  const badNAnc = signedReceipt(encodeAnchor({ root: state.rootHex, n: 4, datasetDigest: state.datasetDigest }));
  const refBadN = signedReceipt(encodeReference({
    opId: blake3Hex(state.items[1].opIdPreimage),
    leafHash: mmr.leafHash(state.leaves[1]).toString('hex'),
    root: state.rootHex,
    n: 3,
    anchorRef: badNAnc.signature,
  }));
  assert.equal(
    run({ signature: refBadN.signature, receipt: refBadN.receipt, anchorReceipt: badNAnc.receipt }).reason,
    'ANCHOR_N_MISMATCH',
  );
  const badDigestAnc = signedReceipt(encodeAnchor({ root: state.rootHex, n: 3, datasetDigest: hex('b') }));
  const refBadDigest = signedReceipt(encodeReference({
    opId: blake3Hex(state.items[1].opIdPreimage),
    leafHash: mmr.leafHash(state.leaves[1]).toString('hex'),
    root: state.rootHex,
    n: 3,
    anchorRef: badDigestAnc.signature,
  }));
  assert.equal(
    run({ signature: refBadDigest.signature, receipt: refBadDigest.receipt, anchorReceipt: badDigestAnc.receipt }).reason,
    'ANCHOR_DATASET_MISMATCH',
  );
  assert.equal(
    run({ anchorReceipt: receipt(state.anchorSig, state.anchorMemo, { err: { InstructionError: [0, 'x'] } }) }).reason,
    'TX_FAILED',
  );
});

test('production artifacts parse but are out of scope for v1', () => {
  const state = scenario({ label: 'production' });
  const result = verifyReference({
    signature: state.refSig,
    receipt: state.refReceipt,
    anchorReceipt: state.anchorReceipt,
    datasetText: state.datasetText,
    attestation: state.attestation,
    witnessTrust: state.witnessTrust,
  });
  assert.equal(result.reason, 'LABEL_OUT_OF_SCOPE');
});

test('provenance is surfaced but does not change the commitment', () => {
  const unsigned = scenario();
  const signed = scenario({ extra: { provenance: { kid: 'arkhe-poc', sig: 'f'.repeat(128) } } });
  assert.notEqual(unsigned.datasetDigest, signed.datasetDigest);
  const result = verifyReference({
    signature: signed.refSig,
    receipt: signed.refReceipt,
    anchorReceipt: signed.anchorReceipt,
    datasetText: signed.datasetText,
    attestation: signed.attestation,
    witnessTrust: signed.witnessTrust,
  });
  assert.equal(result.outcome, 'VERIFIED');
  assert.equal(result.observed.signed, true);
  assert.equal(result.observed.provenance_kid, 'arkhe-poc');
});

test('non-canonical artifact bytes inside a valid leaf are rejected', () => {
  const source = artifact('run-a');
  const parsed = parseArtifact(source);
  const leaf = Buffer.concat([
    LEAF_PREFIX,
    Buffer.from(JSON.stringify(source, null, 1), 'utf8'),
  ]);
  const rootHex = mmr.build([leaf], 0).root.toString('hex');
  const datasetText = JSON.stringify({
    leaves: [leaf.toString('hex')],
    n: 1,
    profile: { digest: MMR_PROFILE.digest, id: MMR_PROFILE.id, version: 1 },
    root: rootHex,
    v: 1,
  });
  const digest = blake3Hex(Buffer.from(datasetText, 'utf8'));
  const anc = signedReceipt(encodeAnchor({ root: rootHex, n: 1, datasetDigest: digest }));
  const ref = signedReceipt(encodeReference({
    opId: blake3Hex(parsed.opIdPreimage),
    leafHash: mmr.leafHash(leaf).toString('hex'),
    root: rootHex,
    n: 1,
    anchorRef: anc.signature,
  }));
  const { attestation, witnessTrust } = buildAttestation({
    txId: anc.signature,
    slot: 9,
    payloadDigest: digest,
  });
  const result = verifyReference({
    signature: ref.signature,
    receipt: ref.receipt,
    anchorReceipt: anc.receipt,
    datasetText,
    attestation,
    witnessTrust,
  });
  assert.equal(result.reason, 'ARTIFACT_INVALID');
});

test('a negative result never claims verification', () => {
  const result = run({ datasetText: '{}' });
  assert.equal(result.outcome, 'NOT_VERIFIABLE');
  assert.match(result.statement, /^Não verificável \(DATASET_INVALID\)/);
});

test('strict quorum mode verifies Ed25519 signatures and multi-RPC finalized slot agreement', async () => {
  const { newSigner, publicAddress, sha256, transaction } = await import('./e01_solana_transport.mjs');
  const { QUORUM_RECEIPT_SCHEMA } = await import('./e02_verify.mjs');
  const signer = newSigner();
  const realPayer = publicAddress(signer);
  const blockhash = base58(Buffer.alloc(32, 7));
  const state = scenario();

  const anchorTx = transaction(signer, blockhash, Buffer.from(state.anchorMemo, 'ascii'));
  const refMemo = encodeReference({
    opId: blake3Hex(state.items[1].opIdPreimage),
    leafHash: mmr.leafHash(state.leaves[1]).toString('hex'),
    root: state.rootHex,
    n: 3,
    anchorRef: anchorTx.signature,
  });
  const refTx = transaction(signer, blockhash, Buffer.from(refMemo, 'ascii'));

  const mkSignedReceipt = (tx, memoText, slot) => ({
    slot,
    meta: { err: null, fee: 5000 },
    transaction: {
      signatures: [tx.signature],
      message: {
        recentBlockhash: blockhash,
        accountKeys: [realPayer, MEMO],
        header: { numRequiredSignatures: 1, numReadonlySignedAccounts: 0, numReadonlyUnsignedAccounts: 1 },
        instructions: [{ programIdIndex: 1, accounts: [0], data: base58(Buffer.from(memoText, 'ascii')) }],
      },
    },
  });
  const mkBundle = (rec, sig) => {
    const digest = sha256(Buffer.from(JSON.stringify(rec), 'utf8'));
    return {
      schema: QUORUM_RECEIPT_SCHEMA,
      cluster: 'mainnet-beta',
      commitment: 'finalized',
      quorum_threshold: 2,
      receipt: rec,
      quorum_attestations: [
        { endpoint: 'https://rpc-1.example.com', slot: rec.slot, confirmation_status: 'finalized', signature: sig, receipt_sha256: digest },
        { endpoint: 'https://rpc-2.example.com', slot: rec.slot, confirmation_status: 'finalized', signature: sig, receipt_sha256: digest },
      ],
    };
  };

  const anchorRec = mkSignedReceipt(anchorTx, state.anchorMemo, 500);
  const refRec = mkSignedReceipt(refTx, refMemo, 501);
  const anchorBundle = mkBundle(anchorRec, anchorTx.signature);
  const refBundle = mkBundle(refRec, refTx.signature);

  const ok = verifyReference({
    signature: refTx.signature,
    receipt: refBundle,
    anchorReceipt: anchorBundle,
    datasetText: state.datasetText,
    cluster: 'mainnet-beta',
    requireAuthenticatedQuorum: true,
  });
  assert.equal(ok.outcome, 'VERIFIED');

  // Unauthenticated single-RPC receipt rejected in strict mode.
  const singleRes = verifyReference({
    signature: refTx.signature,
    receipt: refRec,
    anchorReceipt: anchorRec,
    datasetText: state.datasetText,
    cluster: 'mainnet-beta',
    requireAuthenticatedQuorum: true,
  });
  assert.equal(singleRes.reason, 'UNAUTHENTICATED_RPC_RECEIPT');

  // Slot mismatch across RPC providers rejected.
  const badSlot = structuredClone(refBundle);
  badSlot.quorum_attestations[1].slot = 999;
  assert.equal(
    verifyReference({
      signature: refTx.signature,
      receipt: badSlot,
      anchorReceipt: anchorBundle,
      datasetText: state.datasetText,
      cluster: 'mainnet-beta',
      requireAuthenticatedQuorum: true,
    }).reason,
    'QUORUM_SLOT_MISMATCH',
  );

  // Confirmed-only (non-finalized) bundle rejected.
  const notFinalized = structuredClone(refBundle);
  notFinalized.quorum_attestations[0].confirmation_status = 'confirmed';
  assert.equal(
    verifyReference({
      signature: refTx.signature,
      receipt: notFinalized,
      anchorReceipt: anchorBundle,
      datasetText: state.datasetText,
      cluster: 'mainnet-beta',
      requireAuthenticatedQuorum: true,
    }).reason,
    'NOT_FINALIZED',
  );

  // Forged Ed25519 signature rejected.
  const forged = structuredClone(refRec);
  forged.transaction.message.recentBlockhash = base58(Buffer.alloc(32, 9));
  assert.equal(
    verifyReference({
      signature: refTx.signature,
      receipt: mkBundle(forged, refTx.signature),
      anchorReceipt: anchorBundle,
      datasetText: state.datasetText,
      cluster: 'mainnet-beta',
      requireAuthenticatedQuorum: true,
    }).reason,
    'SIGNATURE_INVALID',
  );
});
