import test from "node:test";
import assert from "node:assert/strict";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);

const {
  loadWasmVerifier,
  WasmVerifierUnavailableError,
} = require("../dist/utils/wasm.js");
const {
  parseStrictJsonF01,
  DuplicateJsonKeyError,
} = require("../dist/utils/strict-json.js");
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

test("parseStrictJsonF01 rejeita chaves duplicadas e colisões NFC em qualquer profundidade e aceita JSON válido", () => {
  assert.deepEqual(
    parseStrictJsonF01('{"a":1,"b":[{"a":2},{"a":3}],"c":{"a":"a"}}'),
    { a: 1, b: [{ a: 2 }, { a: 3 }], c: { a: "a" } }
  );

  // Chave duplicada na raiz
  assert.throws(
    () => parseStrictJsonF01('{"a":1,"a":2}'),
    (err) => err instanceof DuplicateJsonKeyError && err.key === "a"
  );

  // Chave duplicada em objeto aninhado dentro de array
  assert.throws(
    () => parseStrictJsonF01('{"items":[{"k":1,"k":2}]}'),
    (err) => err instanceof DuplicateJsonKeyError && err.key === "k"
  );

  // Chave duplicada equivalente após decodificação de escape Unicode
  assert.throws(
    () => parseStrictJsonF01('{"session_id":"x","\\u0073ession_id":"y"}'),
    (err) => err instanceof DuplicateJsonKeyError && err.key === "session_id"
  );

  // Colisão Unicode NFC ("café" composto vs decomposto)
  assert.throws(
    () => parseStrictJsonF01('{"caf\\u00e9":1,"cafe\\u0301":2}'),
    (err) => err instanceof DuplicateJsonKeyError
  );
});

test("verifyAfirTool aplica rejeição estrita F0.1 para chaves duplicadas, colisões NFC e payload malformado", async () => {
  let wasmCalled = false;
  const acceptingWasm = {
    verify_bundle_json: () => JSON.stringify({ overall_valid: false }),
    verify_afir_receipt_json: () => {
      wasmCalled = true;
      return JSON.stringify({ valid: true });
    },
  };

  // 1. Chave duplicada em receiptJson deve falhar fechado antes de invocar WASM
  const dupReceiptRoot = SAMPLE_RECEIPT.replace(
    '"session_id":"sess-forged-01"',
    '"session_id":"sess-evil","session_id":"sess-forged-01"'
  );
  const resDupReceipt = await verifyAfirTool(dupReceiptRoot, {
    trustedKeys: SAMPLE_TRUSTED_KEYS,
    wasmVerifier: acceptingWasm,
  });
  assert.equal(resDupReceipt.valid, false);
  assert.match(resDupReceipt.error ?? "", /F0\.1|duplicada/i);
  assert.equal(wasmCalled, false, "WASM não deve ser invocado com receiptJson contendo chave duplicada");

  // 2. Chave duplicada via escape Unicode no recibo AFiR
  const escapedDupReceipt = SAMPLE_RECEIPT.slice(0, -1) + ',"\\u0073ession_id":"sess-evil"}';
  const escapedRes = await verifyAfirTool(escapedDupReceipt, {
    trustedKeys: SAMPLE_TRUSTED_KEYS,
    wasmVerifier: acceptingWasm,
  });
  assert.equal(escapedRes.valid, false);
  assert.equal(wasmCalled, false);

  // 3. Colisão Unicode NFC de chaves ("café" composto vs decomposto) no recibo AFiR
  const nfcDupReceipt = SAMPLE_RECEIPT.slice(0, -1) + ',"caf\\u00e9":1,"cafe\\u0301":2}';
  const nfcRes = await verifyAfirTool(nfcDupReceipt, {
    trustedKeys: SAMPLE_TRUSTED_KEYS,
    wasmVerifier: acceptingWasm,
  });
  assert.equal(nfcRes.valid, false);
  assert.equal(wasmCalled, false);

  // 4. Chave duplicada aninhada em trustedKeysJson deve falhar fechado antes de invocar WASM
  const dupTrustedKeysJson = JSON.stringify(SAMPLE_TRUSTED_KEYS).replace(
    '"key_bytes":[',
    '"key_bytes":[0],"key_bytes":['
  );
  const resDupKeys = await verifyAfirTool(SAMPLE_RECEIPT, {
    trustedKeysJson: dupTrustedKeysJson,
    wasmVerifier: acceptingWasm,
  });
  assert.equal(resDupKeys.valid, false);
  assert.match(resDupKeys.error ?? "", /duplicada/i);
  assert.equal(wasmCalled, false, "WASM não deve ser invocado com trustedKeysJson contendo chave duplicada");

  // 5. Chave duplicada no veredito retornado pelo módulo WASM
  const dupVerdictWasm = {
    verify_bundle_json: () => JSON.stringify({ overall_valid: false }),
    verify_afir_receipt_json: () => '{"valid":false,"valid":true}',
  };
  const resDupVerdict = await verifyAfirTool(SAMPLE_RECEIPT, {
    trustedKeys: SAMPLE_TRUSTED_KEYS,
    wasmVerifier: dupVerdictWasm,
  });
  assert.equal(resDupVerdict.valid, false);
  assert.match(resDupVerdict.error ?? "", /duplicada/i);
});
