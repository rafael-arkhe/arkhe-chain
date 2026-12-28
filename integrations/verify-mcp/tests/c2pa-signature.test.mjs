import test from "node:test";
import assert from "node:assert/strict";
import { createPrivateKey, createPublicKey, sign } from "node:crypto";
import { chmodSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  SIDECAR_TIMEOUT_MS,
  SidecarVerdictSchema,
  VerifyC2paSignatureInput,
  verifyC2paSignature,
  verifyC2paStandardSignature,
} from "../dist/tools/verify-c2pa-signature.js";

const keyModule = await import("../../../verification/crates/arkhe-verify-wasm/pkg/arkhe_verify_wasm.js");
const seed = Buffer.from("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60", "hex");
const privateKey = createPrivateKey({
  key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), seed]),
  format: "der",
  type: "pkcs8"
});
const publicKeyHex = Buffer.from(
  createPublicKey(privateKey).export({ format: "der", type: "spki" }).subarray(-32)
).toString("hex");
const profile = "arkhe-c2pa-claim-signature-v1";
const kid = "fixture-signer", issuer = "arkhe.test";

const claim = () => ({
  instanceID: "urn:arkhe:test", claim_generator_info: [], signature: "sha256", created_assertions: []
});

function envelope(claimValue, signerKid = kid, signerIssuer = issuer) {
  const payloadHex = keyModule.c2pa_claim_signing_payload(
    JSON.stringify(claimValue), signerKid, signerIssuer, "Ed25519"
  );
  const signatureHex = sign(null, Buffer.from(payloadHex, "hex"), privateKey).toString("hex");
  return { schema: 1, profile, claim: claimValue, signer: { kid: signerKid, issuer: signerIssuer, alg: "Ed25519" }, signature_hex: signatureHex };
}

const roots = (status = "active", key = publicKeyHex) => ({
  schema: 1, profile, roots: [{ kid, issuer, public_key_hex: key, status }]
});

test("valid Arkhe claim signature verifies without claiming C2PA or authority", async () => {
  const result = await verifyC2paSignature({ envelopeJson: JSON.stringify(envelope(claim())), trustRootsJson: JSON.stringify(roots()) });
  assert.equal(result.status, "SIGNATURE_VALID");
  assert.equal(result.signature_verified, true);
  assert.equal(result.trust_root_status, "ACTIVE");
  assert.equal(result.provenance_verification, "NOT_PERFORMED");
  assert.equal(result.c2pa_standard_validation, "NOT_PERFORMED");
  assert.equal(result.authority, false);
  assert.equal(Object.hasOwn(result, "valid"), false);
});

test("tampered claim, rogue key and revoked root cannot verify", async () => {
  const tampered = claim(); tampered.instanceID = "urn:arkhe:tampered";
  const replayed = envelope(claim());
  assert.equal((await verifyC2paSignature({
    envelopeJson: JSON.stringify({ ...replayed, claim: tampered }), trustRootsJson: JSON.stringify(roots())
  })).status, "SIGNATURE_INVALID");
  assert.equal((await verifyC2paSignature({
    envelopeJson: JSON.stringify(replayed), trustRootsJson: JSON.stringify(roots("active", "00".repeat(32)))
  })).status, "SIGNATURE_INVALID");
  assert.equal((await verifyC2paSignature({
    envelopeJson: JSON.stringify(replayed), trustRootsJson: JSON.stringify(roots("revoked"))
  })).status, "TRUST_ROOT_REJECTED");
});

test("malformed envelopes and oversized tool input are rejected", async () => {
  await assert.rejects(verifyC2paSignature({ envelopeJson: "{}", trustRootsJson: JSON.stringify(roots()) }));
  await assert.rejects(verifyC2paSignature({ envelopeJson: "{", trustRootsJson: JSON.stringify(roots()) }));
  await assert.rejects(verifyC2paSignature({
    envelopeJson: JSON.stringify(envelope(claim())), trustRootsJson: JSON.stringify(roots()), valid: true
  }));
  await assert.rejects(verifyC2paSignature({ envelopeJson: "x".repeat(65537), trustRootsJson: "{}" }));
});

test("standard C2PA COSE_Sign1 + X.509 vector verifies via WASM and rejects tampered COSE bytes", async () => {
  const vector = JSON.parse(
    readFileSync(new URL("../../../verification/vectors/c2pa/valid-minimal.json", import.meta.url), "utf8")
  );
  assert.equal(vector.status, "READY");
  const posEnv = JSON.stringify(vector.standard_cose_sign1.positive.envelope);
  const posRoots = JSON.stringify(vector.standard_cose_sign1.positive.trust_roots);

  const viaStandard = await verifyC2paStandardSignature({ envelopeJson: posEnv, trustRootsJson: posRoots });
  const viaDispatch = await verifyC2paSignature({ envelopeJson: posEnv, trustRootsJson: posRoots });
  for (const res of [viaStandard, viaDispatch]) {
    assert.equal(res.profile, "c2pa-cose-sign1-x509-v1");
    assert.equal(res.status, "SIGNATURE_VALID");
    assert.equal(res.signature_verified, true);
    assert.equal(res.c2pa_standard_validation, "COSE_SIGN1_X509_VERIFIED");
    assert.equal(res.provenance_verification, "OFFLINE_X509_CHAIN_VERIFIED");
    assert.equal(res.authority, false);
  }

  const negEnv = JSON.stringify({
    ...vector.standard_cose_sign1.positive.envelope,
    cose_sign1_hex: vector.standard_cose_sign1.negative.tampered_cose_sign1_hex
  });
  const negRes = await verifyC2paStandardSignature({ envelopeJson: negEnv, trustRootsJson: posRoots });
  assert.equal(negRes.status, "SIGNATURE_INVALID");
  assert.equal(negRes.signature_verified, false);
  assert.equal(negRes.c2pa_standard_validation, "FAILED");
  assert.equal(negRes.authority, false);
});

const SAMPLE_PEM = "-----BEGIN CERTIFICATE-----\nMIIBTESTCERTDATA\n-----END CERTIFICATE-----\n";
const SAMPLE_SIDE_INPUT = {
  assetBase64: Buffer.from("arkhe-test-asset").toString("base64"),
  assetMimeType: "image/png",
  trustAnchorsPem: SAMPLE_PEM,
};

function makeSidecarVerdict(overrides = {}) {
  return {
    schema: 1,
    profile: "arkhe-c2pa-sidecar-standard-v1",
    status: "C2PA_STANDARD_VALID",
    c2pa_standard_validation: "VALID",
    provenance_verification: "OFFLINE_X509_CHAIN_VERIFIED",
    asset_sha256: "a".repeat(64),
    trust_anchors_sha256: "b".repeat(64),
    claim_canonical_sha256: "c".repeat(64),
    manifest_label: "urn:c2pa:test",
    signer_subject: "CN=Arkhe Test",
    issuer: "CN=Arkhe Root",
    signature_algorithm: "ES256",
    trust_chain_valid: true,
    ocsp_network_disabled: true,
    vector_id: null,
    dsse_receipt: null,
    authority: false,
    findings: [],
    ...overrides,
  };
}

function createMockSidecar(dir, name, body) {
  const scriptPath = join(dir, name);
  writeFileSync(scriptPath, `#!${process.execPath}\n${body}\n`, "utf8");
  chmodSync(scriptPath, 0o700);
  return scriptPath;
}

async function withSidecarEnv(value, fn) {
  const prev = process.env.ARKHE_C2PA_SIDECAR_BIN;
  if (value === undefined) {
    delete process.env.ARKHE_C2PA_SIDECAR_BIN;
  } else {
    process.env.ARKHE_C2PA_SIDECAR_BIN = value;
  }
  try {
    return await fn();
  } finally {
    if (prev === undefined) {
      delete process.env.ARKHE_C2PA_SIDECAR_BIN;
    } else {
      process.env.ARKHE_C2PA_SIDECAR_BIN = prev;
    }
  }
}

test("test_verify_c2pa_rejects_caller_sidecar_path_and_enforces_5s_sla", async () => {
  // 1. Contrato de entrada não pode expor sidecarBinaryPath ao chamador.
  assert.equal(Object.hasOwn(VerifyC2paSignatureInput.shape, "sidecarBinaryPath"), false);
  await assert.rejects(
    verifyC2paSignature({
      ...SAMPLE_SIDE_INPUT,
      sidecarBinaryPath: "/bin/true",
    }),
  );

  // 2. Timeout do sidecar deve estar alinhado ao SLA de 5000ms do catálogo MCP.
  const blueprints = JSON.parse(
    readFileSync(new URL("../../../docs/architecture/connectors-blueprints.json", import.meta.url), "utf8"),
  );
  assert.equal(blueprints.connectors.mcp.sla.timeout_ms, 5000);
  assert.ok(SIDECAR_TIMEOUT_MS <= 5_000, `SIDECAR_TIMEOUT_MS (${SIDECAR_TIMEOUT_MS}) must be <= 5000`);

  // 3. Execução assíncrona deve respeitar o limite de 5s sem bloquear o event loop.
  const workDir = realpathSync(mkdtempSync(join(tmpdir(), "arkhe-c2pa-sla-")));
  try {
    const slowBin = createMockSidecar(
      workDir,
      "slow-sidecar.mjs",
      "setTimeout(() => process.exit(0), 20000);",
    );
    await withSidecarEnv(slowBin, async () => {
      let eventLoopTicks = 0;
      const timer = setInterval(() => {
        eventLoopTicks += 1;
      }, 100);
      const startedAt = Date.now();
      try {
        await assert.rejects(
          verifyC2paSignature(SAMPLE_SIDE_INPUT),
          /C2PA sidecar execution (timed out|failed)/,
        );
      } finally {
        clearInterval(timer);
      }
      const elapsedMs = Date.now() - startedAt;
      assert.ok(elapsedMs < 8_000, `sidecar timeout took ${elapsedMs}ms (expected ~5000ms SLA)`);
      assert.ok(eventLoopTicks > 0, "event loop was blocked during sidecar execution");
    });
  } finally {
    rmSync(workDir, { recursive: true, force: true });
  }
});

test("sidecar path from ARKHE_C2PA_SIDECAR_BIN rejects relative, missing, directory and symlink paths", async () => {
  const workDir = realpathSync(mkdtempSync(join(tmpdir(), "arkhe-c2pa-path-")));
  try {
    const realBin = createMockSidecar(
      workDir,
      "real-sidecar.mjs",
      `process.stdout.write(${JSON.stringify(JSON.stringify(makeSidecarVerdict()))});`,
    );
    const directSymlink = join(workDir, "symlink-sidecar.mjs");
    symlinkSync(realBin, directSymlink);

    const parentSymlink = join(workDir, "symlink-dir");
    symlinkSync(workDir, parentSymlink);
    const viaSymlinkedDir = join(parentSymlink, "real-sidecar.mjs");

    for (const invalidPath of [
      "relative/path/sidecar",
      join(workDir, "does-not-exist"),
      workDir,
      directSymlink,
      viaSymlinkedDir,
      `${workDir}/../${workDir.split("/").pop()}/real-sidecar.mjs`,
    ]) {
      await withSidecarEnv(invalidPath, async () => {
        await assert.rejects(verifyC2paSignature(SAMPLE_SIDE_INPUT));
      });
    }
  } finally {
    rmSync(workDir, { recursive: true, force: true });
  }
});

test("sidecar JSON output is strictly validated by SidecarVerdictSchema", async () => {
  const validVerdict = makeSidecarVerdict();
  assert.equal(SidecarVerdictSchema.parse(validVerdict).c2pa_standard_validation, "VALID");

  const workDir = realpathSync(mkdtempSync(join(tmpdir(), "arkhe-c2pa-verdict-")));
  try {
    // 1. Saída válida (exit 0)
    const okBin = createMockSidecar(
      workDir,
      "ok-sidecar.mjs",
      `process.stdout.write(${JSON.stringify(JSON.stringify(validVerdict))});`,
    );
    await withSidecarEnv(okBin, async () => {
      const res = await verifyC2paSignature(SAMPLE_SIDE_INPUT);
      assert.equal(res.c2pa_standard_validation, "VALID");
      assert.equal(res.trust_chain_valid, true);
      assert.equal(res.verification_scope, "STANDARD_C2PA_SIDECAR");
      assert.equal(res.authority, false);
    });

    // 2. Saída estruturada INVALID/UNTRUSTED com exit code 1
    const invalidVerdict = makeSidecarVerdict({
      status: "C2PA_STANDARD_UNTRUSTED",
      c2pa_standard_validation: "UNTRUSTED",
      provenance_verification: "FAILED",
      trust_chain_valid: false,
      findings: ["untrusted root"],
    });
    const exit1Bin = createMockSidecar(
      workDir,
      "exit1-sidecar.mjs",
      `process.stdout.write(${JSON.stringify(JSON.stringify(invalidVerdict))}); process.exit(1);`,
    );
    await withSidecarEnv(exit1Bin, async () => {
      const res = await verifyC2paSignature(SAMPLE_SIDE_INPUT);
      assert.equal(res.c2pa_standard_validation, "UNTRUSTED");
      assert.equal(res.trust_chain_valid, false);
      assert.equal(res.authority, false);
    });

    // 3. Rejeita autoridade forjada, campos extras, OCSP habilitado e JSON malformado
    const forgedOutputs = [
      JSON.stringify(makeSidecarVerdict({ authority: true })),
      JSON.stringify({ ...validVerdict, injected_field: "evil" }),
      JSON.stringify(makeSidecarVerdict({ ocsp_network_disabled: false })),
      JSON.stringify(makeSidecarVerdict({ c2pa_standard_validation: "FORGED" })),
      "{not-json",
    ];
    for (let i = 0; i < forgedOutputs.length; i += 1) {
      const badBin = createMockSidecar(
        workDir,
        `bad-sidecar-${i}.mjs`,
        `process.stdout.write(${JSON.stringify(forgedOutputs[i])});`,
      );
      await withSidecarEnv(badBin, async () => {
        await assert.rejects(verifyC2paSignature(SAMPLE_SIDE_INPUT));
      });
    }
  } finally {
    rmSync(workDir, { recursive: true, force: true });
  }
});

test("test_verify_c2pa_rejects_sidecar_binary_path_fail_closed", async () => {
  await assert.rejects(
    verifyC2paSignature({
      sidecarBinaryPath: "/bin/echo",
      assetBase64: "AAAA",
      assetMimeType: "image/png",
      trustAnchorsPem: "-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----",
    }),
  );
  await assert.rejects(
    verifyC2paSignature({
      envelopeJson: JSON.stringify(envelope(claim())),
      trustRootsJson: JSON.stringify(roots()),
      sidecarBinaryPath: "/bin/echo",
    }),
  );
});

test("test_verify_c2pa_sidecar_env_blocks_network_without_no_proxy_wildcard", async () => {
  const workDir = realpathSync(mkdtempSync(join(tmpdir(), "arkhe-c2pa-env-")));
  try {
    const verdictTemplate = makeSidecarVerdict();
    const envInspectorBin = createMockSidecar(
      workDir,
      "env-inspector-sidecar.mjs",
      `
const expectedSink = "http://127.0.0.1:1";
const proxyVars = ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"];
const envFindings = [
  "NO_PROXY=" + String(process.env.NO_PROXY),
  "no_proxy=" + String(process.env.no_proxy),
  ...proxyVars.map((k) => k + "=" + String(process.env[k])),
];
if (process.env.NO_PROXY !== "" || process.env.no_proxy !== "") {
  process.stderr.write("NO_PROXY wildcard or non-empty bypass detected: " + envFindings.join(","));
  process.exit(2);
}
for (const key of proxyVars) {
  if (process.env[key] !== expectedSink) {
    process.stderr.write("Missing or invalid proxy sink for " + key + "=" + String(process.env[key]));
    process.exit(2);
  }
}
const verdict = ${JSON.stringify(verdictTemplate)};
verdict.findings = envFindings;
process.stdout.write(JSON.stringify(verdict));
`,
    );

    await withSidecarEnv(envInspectorBin, async () => {
      const res = await verifyC2paSignature(SAMPLE_SIDE_INPUT);
      assert.equal(res.c2pa_standard_validation, "VALID");
      assert.deepEqual(res.findings, [
        "NO_PROXY=",
        "no_proxy=",
        "HTTP_PROXY=http://127.0.0.1:1",
        "HTTPS_PROXY=http://127.0.0.1:1",
        "ALL_PROXY=http://127.0.0.1:1",
        "http_proxy=http://127.0.0.1:1",
        "https_proxy=http://127.0.0.1:1",
        "all_proxy=http://127.0.0.1:1",
      ]);
    });
  } finally {
    rmSync(workDir, { recursive: true, force: true });
  }
});

test("test_verify_c2pa_sidecar_rejects_duplicate_and_nfc_colliding_json_keys", async () => {
  const workDir = realpathSync(mkdtempSync(join(tmpdir(), "arkhe-c2pa-strict-json-")));
  try {
    const baseJson = JSON.stringify(makeSidecarVerdict());
    // 1. Chave duplicada literal com segundo valor forjado
    const dupForgedLast = baseJson.replace(
      '"status":"C2PA_STANDARD_VALID"',
      '"status":"C2PA_STANDARD_VALID","status":"FORGED"',
    );
    // 2. Chave duplicada literal com segundo valor válido (JSON.parse aceitaria silenciosamente)
    const dupValidLast = baseJson.replace(
      '"status":"C2PA_STANDARD_VALID"',
      '"status":"FORGED","status":"C2PA_STANDARD_VALID"',
    );
    // 3. Colisão Unicode NFC ("caf\u00e9" vs "cafe\u0301")
    const nfcCollision = baseJson.replace(
      '"findings":[]',
      '"findings":[],"caf\\u00e9":"1","cafe\\u0301":"2"',
    );

    const malformedPayloads = [
      { name: "dup-forged-last.mjs", raw: dupForgedLast, pattern: /malformed JSON.*duplicada/i },
      { name: "dup-valid-last.mjs", raw: dupValidLast, pattern: /malformed JSON.*duplicada/i },
      { name: "nfc-collision.mjs", raw: nfcCollision, pattern: /malformed JSON.*NFC/i },
    ];

    for (const item of malformedPayloads) {
      const bin = createMockSidecar(
        workDir,
        item.name,
        `process.stdout.write(${JSON.stringify(item.raw)});`,
      );
      await withSidecarEnv(bin, async () => {
        await assert.rejects(verifyC2paSignature(SAMPLE_SIDE_INPUT), item.pattern);
      });
    }
  } finally {
    rmSync(workDir, { recursive: true, force: true });
  }
});
