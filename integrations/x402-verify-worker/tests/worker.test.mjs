import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import worker, { X402_RECEIPT_SCHEMA } from "../src/index.mjs";

const ENV = {
  PAY_TO: "0xd0Be1de143cCc379Ffc884ABB2184dE0Edb128D6",
};

test("rejeita requisição sem cabeçalho x-payment-receipt com HTTP 402 fail-closed", async () => {
  const req = new Request("https://verify.arkhe.local/x402");
  const res = await worker.fetch(req, ENV);
  assert.equal(res.status, 402);
  const body = await res.json();
  assert.equal(body.verified, false);
  assert.equal(body.authority, false);
});

test("aprova recibo x402 íntegro vinculado ao PAY_TO com authority false", async () => {
  const nonce = "a".repeat(32);
  const payloadSha = "b".repeat(64);
  const preimage = `${X402_RECEIPT_SCHEMA}|${ENV.PAY_TO.toLowerCase()}|${nonce}|${payloadSha}`;
  const commitment = createHash("sha256").update(preimage, "utf8").digest("hex");

  const req = new Request("https://verify.arkhe.local/x402", {
    headers: {
      "x-payment-receipt": JSON.stringify({
        schema: X402_RECEIPT_SCHEMA,
        pay_to: ENV.PAY_TO,
        nonce,
        payload_sha256: payloadSha,
        commitment_sha256: commitment,
      }),
    },
  });
  const res = await worker.fetch(req, ENV);
  assert.equal(res.status, 200);
  const body = await res.json();
  assert.equal(body.verified, true);
  assert.equal(body.authority, false);
  assert.equal(body.commitment_sha256, commitment);
});
