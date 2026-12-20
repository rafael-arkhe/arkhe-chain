import test from "node:test";
import assert from "node:assert/strict";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);

const {
  loadWasmVerifier,
  WasmVerifierUnavailableError,
} = require("../dist/utils/wasm.js");
const { verifyAfirTool } = require("../dist/tools/verify-afir.js");

const SAMPLE_RECEIPT = JSON.stringify({
  version: 2,
  session_id: "sess-forged-01",
  sequence_number: 1,
  timestamp: 1770000000,
  nonce: new Array(16).fill(1),
  model_weights_cid: "bafk2-blake3-llama3",
  input_digest: new Array(32).fill(2),
  output_digest: new Array(32).fill(3),
  inference_root: new Array(32).fill(4),
  signer_public_key: { key_bytes: new Array(1952).fill(5) },
  signature: { sig_bytes: new Array(3309).fill(6) },
});

const SAMPLE_TRUSTED_KEYS = [{ key_bytes: new Array(1952).fill(5) }];

test("loadWasmVerifier falha de forma fechada quando módulo WASM real está ausente", async () => {
  await assert.rejects(
    async () => {
      await loadWasmVerifier({ modulePath: "/nonexistent/arkhe_mobile_verify.js" });
    },
    (err) => {
      assert.ok(err instanceof WasmVerifierUnavailableError);
      assert.match(err.message, /fail-closed/i);
      return true;
    }
  );
});

test("verifyAfirTool rejeita recibo forjado sem trustedKeys ou sem módulo WASM real", async () => {
  // Sem trustedKeys (chamada legada JSON-only): deve falhar fechado
  const noKeysRes = await verifyAfirTool(SAMPLE_RECEIPT);
  assert.equal(noKeysRes.valid, false);
  assert.ok(noKeysRes.error);

  // Com lista vazia de trustedKeys: deve falhar fechado
  const emptyKeysRes = await verifyAfirTool(SAMPLE_RECEIPT, {
    trustedKeys: [],
  });
  assert.equal(emptyKeysRes.valid, false);

  // Com trustedKeys válidas mas sem WASM real disponível: deve falhar fechado
  const noWasmRes = await verifyAfirTool(SAMPLE_RECEIPT, {
    trustedKeys: SAMPLE_TRUSTED_KEYS,
    wasmModulePath: "/nonexistent/arkhe_mobile_verify.js",
  });
  assert.equal(noWasmRes.valid, false);
  assert.match(noWasmRes.error ?? "", /fail-closed/i);
});

test("verifyAfirTool delega ao verificador WASM e aplica veredito criptográfico fail-closed", async () => {
  let calledWith = null;
  const rejectingWasm = {
    verify_bundle_json: () => JSON.stringify({ overall_valid: false }),
    verify_afir_receipt_json: (receiptJson, trustedKeysJson) => {
      calledWith = { receiptJson, trustedKeysJson };
      return JSON.stringify({
        valid: false,
        error: "Assinatura ML-DSA-65 inválida no recibo AFiR",
      });
    },
  };

  const rejected = await verifyAfirTool(SAMPLE_RECEIPT, {
    trustedKeys: SAMPLE_TRUSTED_KEYS,
    wasmVerifier: rejectingWasm,
  });
  assert.equal(rejected.valid, false);
  assert.match(rejected.error ?? "", /ML-DSA-65/);
  assert.equal(calledWith.receiptJson, SAMPLE_RECEIPT);
  assert.equal(calledWith.trustedKeysJson, JSON.stringify(SAMPLE_TRUSTED_KEYS));

  // Resposta malformada do WASM falha fechado
  const malformedWasm = {
    verify_bundle_json: () => JSON.stringify({ overall_valid: false }),
    verify_afir_receipt_json: () => JSON.stringify({ unexpected: true }),
  };
  const malformedRes = await verifyAfirTool(SAMPLE_RECEIPT, {
    trustedKeys: SAMPLE_TRUSTED_KEYS,
    wasmVerifier: malformedWasm,
  });
  assert.equal(malformedRes.valid, false);

  // Veredito positivo explícito do verificador WASM é propagado
  const acceptingWasm = {
    verify_bundle_json: () => JSON.stringify({ overall_valid: false }),
    verify_afir_receipt_json: () => JSON.stringify({ valid: true }),
  };
  const accepted = await verifyAfirTool(SAMPLE_RECEIPT, {
    trustedKeys: SAMPLE_TRUSTED_KEYS,
    wasmVerifier: acceptingWasm,
  });
  assert.deepEqual(accepted, { valid: true });
});
