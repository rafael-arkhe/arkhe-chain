import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';
import { root } from '../lib/paths.mjs';
import { E02InputError, normalizeRequest, verifyE02 } from '../lib/e02.mjs';
import { formatE02ReportJson, isCompleteE02Report } from '../lib/e02-report.mjs';
import {
  MAX_E02_UPLOAD_BYTES,
  validateE02UploadFile,
  verifyE02Browser,
  createMmr,
  isHex64,
  parseArtifact,
  parseDataset,
  parseMemo,
  unbase58,
  base58,
} from '../lib/e02-browser.mjs';

const require = createRequire(import.meta.url);
const wasm = require(resolve(root, 'verification/crates/arkhe-verify-wasm/pkg/arkhe_verify_wasm.js'));

const dir = fileURLToPath(new URL('../public/e02/fixtures/', import.meta.url));
const dataset = readFileSync(resolve(dir, 'dataset.json'), 'utf8');
const ref = JSON.parse(readFileSync(resolve(dir, 'ref.json'), 'utf8'));
const anchor = JSON.parse(readFileSync(resolve(dir, 'anchor.json'), 'utf8'));
const refText = readFileSync(resolve(dir, 'ref.json'), 'utf8');
const anchorText = readFileSync(resolve(dir, 'anchor.json'), 'utf8');

function browserVerify(overrides = {}) {
  return verifyE02Browser(
    { refText, anchorText, datasetText: dataset, ...overrides },
    wasm,
  );
}

test('the E02 fixture with real repo artifacts verifies', () => {
  const result = verifyE02({ dataset, ref: JSON.stringify(ref), anchor });
  assert.equal(result.outcome, 'VERIFIED');
  assert.equal(result.reason, null);
  assert.equal(result.observed.n, 2);
  assert.equal(result.observed.anchor_slot, 101);
  assert.equal(result.observed.signed, false);
  assert.match(result.statement, /stage10-gguf\/bundle\.json/);
  assert.match(result.statement, /não prova quem produziu/);
});

test('the browser WASM engine agrees with the server engine', () => {
  const server = verifyE02({ dataset, ref: JSON.stringify(ref), anchor });
  const browser = browserVerify();
  assert.equal(browser.outcome, 'VERIFIED');
  assert.deepEqual(browser, server);
});

const TAMPERED_NON_PLACEHOLDER_ROOT = '0123456789abcdef'.repeat(4);

test('a tampered root fails closed in both engines', () => {
  const tampered = dataset.replace(/"root": "[0-9a-f]{64}"/, `"root": "${TAMPERED_NON_PLACEHOLDER_ROOT}"`);
  const server = verifyE02({ dataset: tampered, ref, anchor });
  const browser = browserVerify({ datasetText: tampered });
  assert.equal(server.outcome, 'NOT_VERIFIABLE');
  assert.equal(server.reason, 'ROOT_MISMATCH');
  assert.deepEqual(browser, server);
});

test('the dataset digest binds the exact bytes in both engines', () => {
  const compact = JSON.stringify(JSON.parse(dataset));
  const server = verifyE02({ dataset: compact, ref, anchor });
  const browser = browserVerify({ datasetText: compact });
  assert.equal(server.reason, 'ANCHOR_DATASET_MISMATCH');
  assert.deepEqual(browser, server);
});

test('missing anchor and mismatched receipts stay verifiable failures', () => {
  assert.equal(verifyE02({ dataset, ref, anchor: null }).reason, 'ANCHOR_NOT_FOUND');
  const result = verifyE02({ dataset, ref, anchor, signature: '1'.repeat(64) });
  assert.equal(result.reason, 'RECEIPT_MISMATCH');
  assert.equal(browserVerify({ anchorText: null }).reason, 'ANCHOR_NOT_FOUND');
});

test('the browser engine fails closed without a verifier', () => {
  const result = verifyE02Browser({ refText, anchorText, datasetText: dataset }, null);
  assert.equal(result.outcome, 'NOT_VERIFIABLE');
  assert.equal(result.reason, 'VERIFIER_UNAVAILABLE');
});

test('request validation rejects malformed input', () => {
  assert.throws(() => normalizeRequest({}), E02InputError);
  assert.throws(() => normalizeRequest({ dataset: '{}' }), /Recibo de referência ausente/);
  assert.throws(() => normalizeRequest({ dataset: '{}', ref: 'not json' }), /inválido/);
  assert.throws(() => normalizeRequest({ dataset: '', ref }), /Dataset inválido/);
  assert.throws(() => normalizeRequest({ dataset: '{}', ref: [] }), /inválido/);
});

test('detailed browser result records actual stages and portable MMR path', () => {
  const detailed = browserVerify({ includeDetails: true });
  assert.equal(detailed.complete, true);
  assert.equal(detailed.aborted, null);
  assert.equal(detailed.checks.length, 9);
  assert.ok(detailed.checks.every(check => check.status === 'PASS'));
  assert.equal(detailed.proof_details.recomputed_root, detailed.observed.root);
  assert.equal(detailed.proof_details.recomputed_dataset_digest, detailed.observed.dataset_digest);
  assert.equal(detailed.proof_details.leaf_index, 0);
  assert.equal(detailed.proof_details.steps.length, 1);
  const { checks, proof_details, complete, aborted, ...verdict } = detailed;
  assert.deepEqual(verdict, browserVerify());
});

test('detailed failure never marks subsequent stages as passed', () => {
  const tampered = dataset.replace(/"root": "[0-9a-f]{64}"/, `"root": "${TAMPERED_NON_PLACEHOLDER_ROOT}"`);
  const result = browserVerify({ includeDetails: true, datasetText: tampered });
  assert.equal(result.reason, 'ROOT_MISMATCH');
  assert.equal(result.complete, false);
  assert.equal(result.aborted, 4);
  assert.deepEqual(result.checks.map(check => check.status),
    ['PASS', 'PASS', 'PASS', 'PASS', 'FAIL', 'NOT_RUN', 'NOT_RUN', 'NOT_RUN', 'NOT_RUN']);
  assert.equal(result.checks[4].reason, 'ROOT_MISMATCH');
  assert.equal(result.observed.root, null);
});

test('missing anchor and corrupt dataset bytes expose the exact failed stage', () => {
  const missing = browserVerify({ includeDetails: true, anchorText: null });
  assert.equal(missing.checks[6].status, 'FAIL');
  assert.equal(missing.checks[7].status, 'NOT_RUN');
  const modified = browserVerify({ includeDetails: true, datasetText: JSON.stringify(JSON.parse(dataset)) });
  assert.equal(modified.checks[7].reason, 'ANCHOR_DATASET_MISMATCH');
  assert.equal(modified.checks[8].status, 'NOT_RUN');
});

test('WASM inclusion rejection is reported as failure even with a coherent dataset', () => {
  const result = verifyE02Browser({ refText, anchorText, datasetText: dataset, includeDetails: true },
    { blake3_hex: wasm.blake3_hex, verify_mmr: () => false });
  assert.equal(result.outcome, 'NOT_VERIFIABLE');
  assert.equal(result.checks[5].reason, 'PROOF_INVALID');
  assert.equal(result.checks[6].status, 'NOT_RUN');
});


test('detailed report consumers reject incomplete or contradictory envelopes', () => {
  const valid = browserVerify({ includeDetails: true });
  assert.equal(isCompleteE02Report(valid), true);
  for (const patch of [ { complete: false }, { aborted: 5 }, { checks: valid.checks.slice(0, 5) },
    { reason: 'PROOF_INVALID' }, { checks: valid.checks.map((check, i) => i === 8 ? { ...check, status: 'NOT_RUN' } : check) } ]) {
    assert.equal(isCompleteE02Report({ ...valid, ...patch }), false);
  }
  assert.equal(isCompleteE02Report(browserVerify()), false);
  const unavailable = verifyE02Browser({ refText, anchorText, datasetText: dataset, includeDetails: true }, null);
  assert.equal(unavailable.complete, false);
  assert.equal(unavailable.aborted, 0);
});

const vectorsDir = resolve(root, 'verification/vectors/mmr');
for (const file of readdirSync(vectorsDir).filter(name => /^\d+-leaves\.json$/.test(name))) {
  test(`browser MMR matches frozen vector and WASM: ${file}`, () => {
    const vector = JSON.parse(readFileSync(resolve(vectorsDir, file), 'utf8'));
    const leaves = vector.input.leaves.map(hex => Buffer.from(hex, 'hex'));
    const mmr = createMmr(wasm.blake3_hex);
    const { root: built, peaks, hashes } = mmr.rootOf(leaves);
    assert.equal(Buffer.from(built).toString('hex'), vector.expected_output.root_hash_hex);
    for (const expected of vector.expected_output.proofs) {
      const proof = mmr.proofFor(peaks, hashes, expected.target_index, leaves.length);
      assert.deepEqual(proof.map(step => Buffer.from(step.hash).toString('hex')), expected.inclusion_proof_hashes);
      assert.deepEqual(proof.map(step => step.kind), expected.inclusion_proof_kinds);
      assert.deepEqual(proof.map(step => step.direction), expected.inclusion_proof_directions);
      const json = JSON.stringify(proof.map(step => ({ ...step, hash: Array.from(step.hash) })));
      assert.equal(wasm.verify_mmr(leaves[expected.target_index], leaves.length, json, built), true);
      const corrupted = Uint8Array.from(built); corrupted[0] ^= 1;
      assert.equal(wasm.verify_mmr(leaves[expected.target_index], leaves.length, json, corrupted), false);
    }
  });
}

test('E02 OperationId preimage is domain + kind + NUL + subject bytes; parameters rejected', () => {
  const artifact = JSON.parse(readFileSync(resolve(dir, 'artifacts/stage10-gguf.json'), 'utf8'));
  const parsed = parseArtifact(artifact);
  assert.equal(parsed.ok, true);
  assert.deepEqual(Buffer.from(parsed.opIdPreimage), Buffer.concat([
    Buffer.from('AKG:E02:OP:v1\0'), Buffer.from(artifact.kind), Buffer.from([0]), Buffer.from(artifact.subject, 'hex'),
  ]));
  assert.equal(parseArtifact({ ...artifact, parameters: {} }).ok, false);
});


function receiptWithCount(receipt, n) {
  const changed = structuredClone(receipt);
  const ix = changed.transaction.message.instructions[0];
  const memo = new TextDecoder().decode(unbase58(ix.data)).split(':');
  memo[memo[1] === 'REF' ? 6 : 4] = String(n);
  ix.data = base58(new TextEncoder().encode(memo.join(':')));
  return changed;
}

test('leaf count is bound to dataset leaves, REF memo and ANCHOR memo in both engines', () => {
  const alteredDataset = JSON.stringify({ ...JSON.parse(dataset), n: 1 });
  const scenarios = [
    { data: alteredDataset, reference: ref, anchoring: anchor, reason: 'DATASET_INVALID', stage: 2 },
    { data: dataset, reference: receiptWithCount(ref, 1), anchoring: anchor, reason: 'N_MISMATCH', stage: 4 },
    { data: dataset, reference: ref, anchoring: receiptWithCount(anchor, 1), reason: 'ANCHOR_N_MISMATCH', stage: 6 },
  ];
  for (const item of scenarios) {
    const result = browserVerify({ datasetText: item.data, refText: item.reference, anchorText: item.anchoring, includeDetails: true });
    assert.equal(result.reason, item.reason); assert.equal(result.complete, false); assert.equal(result.aborted, item.stage);
    assert.equal(verifyE02({ dataset: item.data, ref: item.reference, anchor: item.anchoring }).reason, item.reason);
  }
});

test('externally expected leaf count rejects even an internally coherent packet', () => {
  assert.equal(browserVerify({ expectedLeafCount: 2 }).outcome, 'VERIFIED');
  assert.equal(verifyE02({ dataset, ref, anchor, expectedLeafCount: 2 }).outcome, 'VERIFIED');
  const result = browserVerify({ expectedLeafCount: 1, includeDetails: true });
  assert.equal(result.reason, 'EXPECTED_N_MISMATCH'); assert.equal(result.aborted, 4); assert.equal(result.complete, false);
  assert.equal(verifyE02({ dataset, ref, anchor, expectedLeafCount: 1 }).reason, 'EXPECTED_N_MISMATCH');
  for (const invalid of [0, -1, 1.5, '2', 4097]) {
    assert.equal(browserVerify({ expectedLeafCount: invalid }).reason, 'INVALID_INPUT');
  }
});

test('validateE02UploadFile rejects empty and oversized files and accepts valid bounds', () => {
  assert.equal(MAX_E02_UPLOAD_BYTES, 262144);
  assert.deepEqual(validateE02UploadFile({ name: 'empty.json', size: 0 }), {
    ok: false,
    reason: 'empty',
  });
  assert.deepEqual(validateE02UploadFile({ name: 'neg.json', size: -1 }), {
    ok: false,
    reason: 'empty',
  });
  assert.deepEqual(validateE02UploadFile({ name: 'nan.json', size: Number.NaN }), {
    ok: false,
    reason: 'empty',
  });
  assert.deepEqual(validateE02UploadFile({ name: 'min.json', size: 1 }), { ok: true });
  assert.deepEqual(validateE02UploadFile({ name: 'max.json', size: 262144 }), { ok: true });
  assert.deepEqual(validateE02UploadFile({ name: 'huge.json', size: 262145 }), {
    ok: false,
    reason: 'tooLarge',
  });
});

test('E02Verifier validates uploads, clears slot state on validation/read errors, and defers Blob URL revocation', () => {
  const verifierPath = fileURLToPath(new URL('../components/e02-verifier.tsx', import.meta.url));
  const verifierSrc = readFileSync(verifierPath, 'utf8');
  const catalogPath = resolve(root, 'packages/i18n-pt-br/catalogs/e02.pt-br.json');
  const catalog = JSON.parse(readFileSync(catalogPath, 'utf8'));

  assert.ok(catalog['error.fileEmpty'], 'e02.pt-br.json deve definir error.fileEmpty');
  assert.ok(catalog['error.fileTooLarge'], 'e02.pt-br.json deve definir error.fileTooLarge');
  assert.ok(catalog['error.fileReadFailed'], 'e02.pt-br.json deve definir error.fileReadFailed');

  assert.match(verifierSrc, /validateE02UploadFile\(file\)/);
  assert.doesNotMatch(verifierSrc, /if\s*\(\s*file\.size\s*>\s*262144\s*\)/);

  const clearHelperMatch = verifierSrc.match(/  function\s+clearSlotOnError\([\s\S]*?\r?\n  \}/);
  assert.ok(clearHelperMatch, 'E02Verifier deve definir clearSlotOnError para limpar o slot em erro');
  const clearHelper = clearHelperMatch[0];
  assert.match(clearHelper, /setTexts\(\(current\)\s*=>\s*\(\{\s*\.\.\.current,\s*\[key\]:\s*''\s*\}\)\)/);
  assert.match(clearHelper, /setNames\(\(current\)\s*=>\s*\(\{\s*\.\.\.current,\s*\[key\]:\s*''\s*\}\)\)/);
  assert.match(clearHelper, /setResult\(null\)/);
  assert.match(clearHelper, /setDialogOpen\(false\)/);
  assert.match(clearHelper, /setIsDemo\(/);
  assert.match(clearHelper, /setError\(message\)/);

  const loadMatch = verifierSrc.match(/  async\s+function\s+load\([\s\S]*?\r?\n  \}/);
  assert.ok(loadMatch, 'E02Verifier deve definir load(key, file)');
  const loadBody = loadMatch[0];
  assert.match(loadBody, /if\s*\(!validation\.ok\)[\s\S]*clearSlotOnError\([\s\S]*t\('error\.fileEmpty'\)[\s\S]*t\('error\.fileTooLarge'\)/);
  assert.match(loadBody, /try\s*\{[\s\S]*await\s+file\.text\(\)[\s\S]*\}\s*catch\s*\{[\s\S]*clearSlotOnError\(key,\s*t\('error\.fileReadFailed'\)\)/);

  const downloadMatch = verifierSrc.match(/  function\s+download\(\)[\s\S]*?\r?\n  \}/);
  assert.ok(downloadMatch, 'E02Verifier deve definir download()');
  const downloadBody = downloadMatch[0];
  assert.match(verifierSrc, /from\s+['"]@arkhe\/offline-web-policy\/blob-download['"]/);
  assert.match(downloadBody, /triggerBlobDownload\(/);
  assert.doesNotMatch(downloadBody, /URL\.revokeObjectURL\(/);
});

test('formatE02ReportJson serializes engine, synthetic_demo, and all verdict fields deterministically', () => {
  const detailed = browserVerify({ includeDetails: true });
  const browserJson = formatE02ReportJson({ engine: 'browser-wasm', isDemo: true, result: detailed });
  assert.equal(
    browserJson,
    JSON.stringify({ engine: 'browser-wasm', synthetic_demo: true, ...detailed }, null, 2),
  );
  const parsed = JSON.parse(browserJson);
  assert.equal(parsed.engine, 'browser-wasm');
  assert.equal(parsed.synthetic_demo, true);
  for (const [key, value] of Object.entries(detailed)) {
    assert.deepEqual(parsed[key], value);
  }

  const serverResult = verifyE02({ dataset, ref: JSON.stringify(ref), anchor });
  const serverJson = formatE02ReportJson({ engine: 'server', isDemo: false, result: serverResult });
  assert.equal(
    serverJson,
    JSON.stringify({ engine: 'server', synthetic_demo: false, ...serverResult }, null, 2),
  );
  const parsedServer = JSON.parse(serverJson);
  assert.equal(parsedServer.engine, 'server');
  assert.equal(parsedServer.synthetic_demo, false);
  for (const [key, value] of Object.entries(serverResult)) {
    assert.deepEqual(parsedServer[key], value);
  }

  assert.equal(formatE02ReportJson({ engine: null, isDemo: false, result: null }), '');
});

test('E02Verifier unifies report JSON via formatE02ReportJson, exposes clearAll and CopyButton with pt-BR keys', () => {
  const verifierPath = fileURLToPath(new URL('../components/e02-verifier.tsx', import.meta.url));
  const verifierSrc = readFileSync(verifierPath, 'utf8');
  const catalogPath = resolve(root, 'packages/i18n-pt-br/catalogs/e02.pt-br.json');
  const catalog = JSON.parse(readFileSync(catalogPath, 'utf8'));

  const requiredKeys = [
    'actions.clear',
    'actions.copyReport',
    'actions.copyReportCopied',
    'actions.copyReportAriaLabel',
    'actions.copyReportCopiedAnnouncement',
    'actions.copyReportFailedAnnouncement',
  ];
  for (const key of requiredKeys) {
    assert.ok(catalog[key], `e02.pt-br.json deve definir ${key}`);
    assert.match(verifierSrc, new RegExp(`t\\(['"]${key.replace('.', '\\.')}['"]\\)`));
  }

  assert.match(verifierSrc, /import\s+\{\s*formatE02ReportJson\s*\}\s+from\s+['"]@\/lib\/e02-report\.mjs['"]/);
  assert.match(verifierSrc, /import\s+\{\s*CopyButton\s*\}\s+from\s+['"]\.\/copy-button['"]/);
  assert.match(verifierSrc, /formatE02ReportJson\(\{\s*engine,\s*isDemo,\s*result\s*\}\)/);
  assert.doesNotMatch(verifierSrc, /JSON\.stringify\(\{\s*engine,\s*synthetic_demo:\s*isDemo,\s*\.\.\.result\s*\}/);
  assert.doesNotMatch(verifierSrc, /JSON\.stringify\(result,\s*null,\s*2\)/);

  const clearAllMatch = verifierSrc.match(/  function\s+clearAll\(\)\s*\{[\s\S]*?\r?\n  \}/);
  assert.ok(clearAllMatch, 'E02Verifier deve definir clearAll() para resetar o formulário e o resultado');
  const clearAllBody = clearAllMatch[0];
  assert.match(clearAllBody, /setTexts\(EMPTY\)/);
  assert.match(clearAllBody, /setNames\(EMPTY\)/);
  assert.match(clearAllBody, /setExpectedCount\(''\)/);
  assert.match(clearAllBody, /setIsDemo\(false\)/);
  assert.match(clearAllBody, /setResult\(null\)/);
  assert.match(clearAllBody, /setEngine\(null\)/);
  assert.match(clearAllBody, /setDialogOpen\(false\)/);
  assert.match(clearAllBody, /setError\(''\)/);

  assert.match(verifierSrc, /onClick=\{clearAll\}/);
  assert.match(verifierSrc, /<CopyButton[\s\S]*?value=\{formattedReport\}/);
});

test('e02-browser rejeita digests SHA-256 placeholder triviais em modo fail-closed', () => {
  const placeholders = ['0'.repeat(64), 'a'.repeat(64), 'f'.repeat(64)];
  const artifact = JSON.parse(readFileSync(resolve(dir, 'artifacts/stage10-gguf.json'), 'utf8'));
  const validDataset = JSON.parse(dataset);
  const validHex = validDataset.root;

  assert.equal(isHex64(validHex), true);
  for (const placeholder of placeholders) {
    assert.equal(isHex64(placeholder), false, `isHex64 deve rejeitar placeholder ${placeholder.slice(0, 8)}...`);

    const badAnchorMemo = parseMemo(`ARKHE:ANCHOR:v1:${placeholder}:2:${validHex}`);
    assert.equal(badAnchorMemo.ok, false);
    assert.equal(badAnchorMemo.reason, 'MEMO_MALFORMED');
    assert.equal(badAnchorMemo.detail, 'root');

    const badDatasetDigestMemo = parseMemo(`ARKHE:ANCHOR:v1:${validHex}:2:${placeholder}`);
    assert.equal(badDatasetDigestMemo.ok, false);
    assert.equal(badDatasetDigestMemo.reason, 'MEMO_MALFORMED');
    assert.equal(badDatasetDigestMemo.detail, 'dataset_digest');

    const badProducer = parseArtifact({ ...artifact, producer: placeholder });
    assert.equal(badProducer.ok, false);
    assert.equal(badProducer.reason, 'ARTIFACT_INVALID');
    assert.equal(badProducer.detail, 'producer');

    const badSubject = parseArtifact({ ...artifact, subject: placeholder });
    assert.equal(badSubject.ok, false);
    assert.equal(badSubject.reason, 'ARTIFACT_INVALID');
    assert.equal(badSubject.detail, 'subject');

    const badDatasetRoot = parseDataset(JSON.stringify({ ...validDataset, root: placeholder }));
    assert.equal(badDatasetRoot.ok, false);
    assert.equal(badDatasetRoot.reason, 'DATASET_INVALID');
    assert.equal(badDatasetRoot.detail, 'root');

    const badDatasetProof = parseDataset(JSON.stringify({
      ...validDataset,
      proofs: [{ index: 0, steps: [{ kind: 'node', direction: 'right', hash: placeholder }] }],
    }));
    assert.equal(badDatasetProof.ok, false);
    assert.equal(badDatasetProof.reason, 'DATASET_INVALID');
    assert.equal(badDatasetProof.detail, 'proof_hash');
  }

  const placeholderRootDataset = dataset.replace(/"root": "[0-9a-f]{64}"/, `"root": "${'0'.repeat(64)}"`);
  const browserResult = browserVerify({ includeDetails: true, datasetText: placeholderRootDataset });
  assert.equal(browserResult.outcome, 'NOT_VERIFIABLE');
  assert.equal(browserResult.reason, 'DATASET_INVALID');
  assert.equal(browserResult.aborted, 2);
});
