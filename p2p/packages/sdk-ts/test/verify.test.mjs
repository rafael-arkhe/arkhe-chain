import test from "node:test";
import assert from "node:assert/strict";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);

const {
  verifyOfflineBundleLocally,
  FailClosedVerificationError,
} = require("../dist/verify.js");

const SAMPLE_BUNDLE = {
  wer: {
    output_digest: "aa".repeat(32),
  },
  mmr_proof: {
    profile: "AKG-MMR-v2",
  },
  sealed_checkpoint: {
    distributed_sig: "forged-sig",
  },
  titan_m2_attestation_blob: [1, 2, 3],
};

const SAMPLE_TRUST_ROOT = {
  checkpoint_trust_root: {
    trusted_strongbox_pqc_keys: [{ key_bytes: [1, 2, 3] }],
    trusted_tee_ed25519_keys: [new Array(32).fill(7)],
  },
  trusted_afir_keys: [{ key_bytes: [4, 5, 6] }],
  require_afir_provenance: true,
};

test("verifyOfflineBundleLocally rejeita verificação sem trustRoot ou sem verificador WASM real (fail-closed)", () => {
  // Chamada legada apenas com bundle JSON-shaped não pode retornar overallValid: true
  assert.throws(
    () => verifyOfflineBundleLocally(SAMPLE_BUNDLE),
    (err) => {
      assert.ok(err instanceof FailClosedVerificationError);
      return true;
    }
  );

  // Mesmo com trustRoot, sem módulo WASM real deve falhar fechado
  assert.throws(
    () => verifyOfflineBundleLocally(SAMPLE_BUNDLE, SAMPLE_TRUST_ROOT),
    (err) => {
      assert.ok(err instanceof FailClosedVerificationError);
      assert.match(err.message, /fail-closed/i);
      return true;
    }
  );
});

test("verifyOfflineBundleLocally invoca verificador WASM e aplica relatório estrito", () => {
  let receivedArgs = null;
  const wasmVerifier = {
    verify_bundle_json: (bundleJson, trustRootJson) => {
      receivedArgs = { bundleJson, trustRootJson };
      return JSON.stringify({
        wer_hash: new Array(32).fill(0xab),
        mmr_inclusion_valid: true,
        checkpoint_signature_valid: false,
        afir_provenance_valid: false,
        hardware_binding_valid: true,
        tee_attestation_valid: true,
        zkml_proof_valid: true,
        overall_valid: false,
      });
    },
  };

  const report = verifyOfflineBundleLocally(
    SAMPLE_BUNDLE,
    SAMPLE_TRUST_ROOT,
    wasmVerifier
  );
  assert.equal(receivedArgs.bundleJson, JSON.stringify(SAMPLE_BUNDLE));
  assert.equal(receivedArgs.trustRootJson, JSON.stringify(SAMPLE_TRUST_ROOT));
  assert.equal(report.werHash, "ab".repeat(32));
  assert.equal(report.mmrInclusionValid, true);
  assert.equal(report.checkpointSignatureValid, false);
  assert.equal(report.afirProvenanceValid, false);
  assert.equal(report.hardwareBindingValid, true);
  assert.equal(report.overallValid, false);

  // Mesmo se um WASM defeituoso retornar overall_valid=true com afir_provenance_valid=false, overallValid deve ser false
  const inconsistentWasm = {
    verify_bundle_json: () =>
      JSON.stringify({
        wer_hash: "cc".repeat(32),
        mmr_inclusion_valid: true,
        checkpoint_signature_valid: true,
        afir_provenance_valid: false,
        hardware_binding_valid: true,
        overall_valid: true,
      }),
  };
  const strictReport = verifyOfflineBundleLocally(
    SAMPLE_BUNDLE,
    SAMPLE_TRUST_ROOT,
    inconsistentWasm
  );
  assert.equal(strictReport.overallValid, false);

  // Resposta JSON malformada ou incompleta deve lançar FailClosedVerificationError
  const malformedWasm = {
    verify_bundle_json: () => JSON.stringify({ overall_valid: true }),
  };
  assert.throws(
    () => verifyOfflineBundleLocally(SAMPLE_BUNDLE, SAMPLE_TRUST_ROOT, malformedWasm),
    FailClosedVerificationError
  );
});
