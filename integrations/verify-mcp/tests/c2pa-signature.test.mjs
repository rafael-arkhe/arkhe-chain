import test from "node:test";
import assert from "node:assert/strict";
import { createPrivateKey, createPublicKey, sign } from "node:crypto";
import { readFileSync } from "node:fs";
import { verifyC2paSignature, verifyC2paStandardSignature } from "../dist/tools/verify-c2pa-signature.js";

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

test("local-only Ed25519 profile is explicitly labeled LOCAL_ONLY_ED25519 and sidecar mode validates standard inputs", async () => {
  const local = await verifyC2paSignature({
    envelopeJson: JSON.stringify(envelope(claim())),
    trustRootsJson: JSON.stringify(roots()),
  });
  assert.equal(local.verification_scope, "LOCAL_ONLY_ED25519");
  assert.equal(local.c2pa_standard_validation, "NOT_PERFORMED");

  // Standard mode without sidecar binary path fails closed
  await assert.rejects(
    verifyC2paSignature({
      assetBase64: Buffer.from("not-a-jpeg").toString("base64"),
      assetMimeType: "image/jpeg",
      trustAnchorsPem: "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
    }),
    /sidecarBinaryPath/,
  );

  // Standard mode invoking the compiled native arkhe-c2pa-sidecar returns structured INVALID verdict for non-C2PA bytes
  const sidecarPath = new URL(
    "../../../verification/c2pa-sidecar/target/debug/arkhe-c2pa-sidecar",
    import.meta.url,
  );
  const { existsSync } = await import("node:fs");
  const { fileURLToPath } = await import("node:url");
  const binPath = fileURLToPath(sidecarPath);
  if (existsSync(binPath)) {
    const verdict = await verifyC2paSignature({
      assetBase64: Buffer.from("not-a-c2pa-asset").toString("base64"),
      assetMimeType: "image/jpeg",
      trustAnchorsPem: "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n",
      sidecarBinaryPath: binPath,
    });
    assert.equal(verdict.verification_scope, "STANDARD_C2PA_SIDECAR");
    assert.equal(verdict.c2pa_standard_validation, "INVALID");
    assert.equal(verdict.ocsp_network_disabled, true);
    assert.equal(verdict.authority, false);
  }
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
