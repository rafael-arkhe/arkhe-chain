import assert from 'node:assert/strict';
import test from 'node:test';
import { readFileSync, mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';
import { sha256, verifySigstoreDsse } from '../verify.mjs';

const fixture = (name) => readFileSync(new URL(`./fixtures/${name}`, import.meta.url));
const artifact = fixture('artifact.txt');
const root = fixture('trusted-root.public.json');
const messageBundle = JSON.parse(fixture('message.sigstore.json'));
const basePolicy = JSON.parse(fixture('policy.public.json'));

function dssePolicy(overrides = {}) {
  return {
    ...structuredClone(basePolicy),
    predicateType: 'https://slsa.dev/provenance/v1',
    expectedSubjectName: 'ghcr.io/rafael-arkhe/arkhe-provenance-mcp',
    ...overrides,
  };
}

function makeDsseBundle(statementOverrides = {}, bundleOverrides = {}) {
  const statement = {
    _type: 'https://in-toto.io/Statement/v1',
    subject: [
      {
        name: 'ghcr.io/rafael-arkhe/arkhe-provenance-mcp',
        digest: { sha256: sha256(artifact) },
      },
    ],
    predicateType: 'https://slsa.dev/provenance/v1',
    predicate: { buildDefinition: { buildType: 'https://actions.github.io/buildtypes/workflow/v1' } },
    ...statementOverrides,
  };
  const bundle = structuredClone(messageBundle);
  delete bundle.messageSignature;
  bundle.dsseEnvelope = {
    payloadType: 'application/vnd.in-toto+json',
    payload: Buffer.from(JSON.stringify(statement)).toString('base64'),
    signatures: [{ sig: Buffer.alloc(64, 1).toString('base64') }],
  };
  return { ...bundle, ...bundleOverrides };
}

test('DSSE policy requires exact predicateType and rejects unknown fields', () => {
  const missingPredicate = structuredClone(basePolicy);
  assert.throws(
    () => verifySigstoreDsse(artifact, makeDsseBundle(), root, missingPredicate),
    /unsupported or missing policy fields/,
  );
  assert.throws(
    () => verifySigstoreDsse(artifact, makeDsseBundle(), root, dssePolicy({ predicateType: '' })),
    /exact predicateType required/,
  );
  assert.throws(
    () => verifySigstoreDsse(artifact, makeDsseBundle(), root, dssePolicy({ expectedSubjectName: '' })),
    /exact expectedSubjectName required/,
  );
  assert.throws(
    () => verifySigstoreDsse(artifact, makeDsseBundle(), root, dssePolicy({ allowWildcard: true })),
    /unsupported or missing policy fields/,
  );
});

test('DSSE rejects messageSignature bundles, non-in-toto payloadType, and malformed JSON payload', () => {
  assert.throws(
    () => verifySigstoreDsse(artifact, structuredClone(messageBundle), root, dssePolicy()),
    /dsseEnvelope bundle required/,
  );
  const wrongPayloadType = makeDsseBundle();
  wrongPayloadType.dsseEnvelope.payloadType = 'text/plain';
  assert.throws(
    () => verifySigstoreDsse(artifact, wrongPayloadType, root, dssePolicy()),
    /unsupported DSSE payloadType/,
  );
  const badJson = makeDsseBundle();
  badJson.dsseEnvelope.payload = Buffer.from('{not-json').toString('base64');
  assert.throws(
    () => verifySigstoreDsse(artifact, badJson, root, dssePolicy()),
    /not valid JSON/,
  );
});

test('DSSE enforces in-toto statement _type, exact predicateType, subject digest and subject name binding', () => {
  assert.throws(
    () => verifySigstoreDsse(artifact, makeDsseBundle({ _type: 'https://evil.example/Statement' }), root, dssePolicy()),
    /unsupported in-toto statement _type/,
  );
  assert.throws(
    () => verifySigstoreDsse(artifact, makeDsseBundle({ predicateType: 'https://attacker.example/v1' }), root, dssePolicy()),
    /predicateType mismatch/,
  );
  assert.throws(
    () => verifySigstoreDsse(Buffer.from('tampered-artifact'), makeDsseBundle(), root, dssePolicy()),
    /subject does not bind artifact digest\/name/,
  );
  assert.throws(
    () => verifySigstoreDsse(`sha256:${'0'.repeat(64)}`, makeDsseBundle(), root, dssePolicy()),
    /subject does not bind artifact digest\/name/,
  );
  assert.throws(
    () => verifySigstoreDsse(
      artifact,
      makeDsseBundle(),
      root,
      dssePolicy({ expectedSubjectName: 'ghcr.io/other/repo' }),
    ),
    /subject does not bind artifact digest\/name/,
  );
});

test('DSSE rejects forged signature, missing Rekor inclusion proof, and invalid digest string', () => {
  assert.throws(
    () => verifySigstoreDsse('sha256:NOTHEX', makeDsseBundle(), root, dssePolicy()),
    /64-char sha256 hex/,
  );
  const noRekor = makeDsseBundle();
  noRekor.verificationMaterial.tlogEntries = [];
  assert.throws(
    () => verifySigstoreDsse(artifact, noRekor, root, dssePolicy()),
    /one to eight Rekor entries required/,
  );
  // Valid subject/predicate binding still fails cryptographic DSSE/Rekor verification
  // when the signature is not cryptographically valid for the DSSE envelope.
  assert.throws(
    () => verifySigstoreDsse(`sha256:${sha256(artifact)}`, makeDsseBundle(), root, dssePolicy()),
  );
});

test('CLI verify-dsse supports --digest and exits nonzero without stdout on verification failure', () => {
  const cli = fileURLToPath(new URL('../cli.mjs', import.meta.url));
  const denyNet = new URL('./deny-network.mjs', import.meta.url).href;
  const dir = mkdtempSync(join(tmpdir(), 'arkhe-dsse-cli-'));
  try {
    const bundlePath = join(dir, 'dsse.sigstore.json');
    const policyPath = join(dir, 'policy.dsse.json');
    const rootPath = fileURLToPath(new URL('./fixtures/trusted-root.public.json', import.meta.url));
    writeFileSync(bundlePath, JSON.stringify(makeDsseBundle()));
    writeFileSync(policyPath, JSON.stringify(dssePolicy()));

    const wrongDigest = spawnSync(
      process.execPath,
      [
        '--import', denyNet, cli, 'verify-dsse',
        '--digest', `sha256:${'f'.repeat(64)}`,
        '--bundle', bundlePath,
        '--trusted-root', rootPath,
        '--policy', policyPath,
      ],
      { encoding: 'utf8', timeout: 30000 },
    );
    assert.equal(wrongDigest.status, 1);
    assert.equal(wrongDigest.stdout, '');
    assert.match(wrongDigest.stderr, /subject does not bind artifact digest\/name/);

    const forgedSig = spawnSync(
      process.execPath,
      [
        '--import', denyNet, cli, 'verify-attestation',
        '--digest', `sha256:${sha256(artifact)}`,
        '--bundle', bundlePath,
        '--trusted-root', rootPath,
        '--policy', policyPath,
      ],
      { encoding: 'utf8', timeout: 30000 },
    );
    assert.equal(forgedSig.status, 1);
    assert.equal(forgedSig.stdout, '');
    assert.match(forgedSig.stderr, /Sigstore verification rejected/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
