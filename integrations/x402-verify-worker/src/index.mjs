import { createHash, timingSafeEqual } from "node:crypto";

export const X402_RECEIPT_SCHEMA = "arkhe-x402-receipt/v1";

function jsonResponse(status, body) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
    },
  });
}

export function verifyX402ReceiptHeader(rawHeader, env) {
  if (!env || typeof env.PAY_TO !== "string" || !/^0x[0-9a-fA-F]{40}$/.test(env.PAY_TO)) {
    return { ok: false, status: 503, code: "WORKER_MISCONFIGURED_PAY_TO" };
  }
  if (typeof rawHeader !== "string" || rawHeader.trim().length === 0) {
    return { ok: false, status: 402, code: "PAYMENT_RECEIPT_REQUIRED" };
  }
  let receipt;
  try {
    receipt = JSON.parse(rawHeader);
  } catch {
    return { ok: false, status: 400, code: "INVALID_RECEIPT_JSON" };
  }
  if (!receipt || typeof receipt !== "object" || Array.isArray(receipt)) {
    return { ok: false, status: 400, code: "RECEIPT_NOT_OBJECT" };
  }
  if (receipt.schema !== X402_RECEIPT_SCHEMA) {
    return { ok: false, status: 400, code: "UNSUPPORTED_RECEIPT_SCHEMA" };
  }
  if (typeof receipt.pay_to !== "string" || receipt.pay_to.toLowerCase() !== env.PAY_TO.toLowerCase()) {
    return { ok: false, status: 402, code: "PAY_TO_MISMATCH" };
  }
  if (typeof receipt.nonce !== "string" || !/^[0-9a-f]{32,64}$/.test(receipt.nonce)) {
    return { ok: false, status: 400, code: "INVALID_NONCE" };
  }
  if (typeof receipt.payload_sha256 !== "string" || !/^[0-9a-f]{64}$/.test(receipt.payload_sha256)) {
    return { ok: false, status: 400, code: "INVALID_PAYLOAD_SHA256" };
  }
  if (typeof receipt.commitment_sha256 !== "string" || !/^[0-9a-f]{64}$/.test(receipt.commitment_sha256)) {
    return { ok: false, status: 400, code: "INVALID_COMMITMENT_SHA256" };
  }

  const canonicalPreimage = `${X402_RECEIPT_SCHEMA}|${receipt.pay_to.toLowerCase()}|${receipt.nonce}|${receipt.payload_sha256}`;
  const expectedHex = createHash("sha256").update(canonicalPreimage, "utf8").digest("hex");
  const matches = timingSafeEqual(
    Buffer.from(expectedHex, "hex"),
    Buffer.from(receipt.commitment_sha256, "hex"),
  );
  if (!matches) {
    return { ok: false, status: 402, code: "COMMITMENT_MISMATCH" };
  }

  return {
    ok: true,
    status: 200,
    code: "X402_RECEIPT_VERIFIED",
    commitment_sha256: expectedHex,
  };
}

export default {
  async fetch(request, env) {
    const header = request.headers.get("x-payment-receipt");
    const result = verifyX402ReceiptHeader(header, env);
    return jsonResponse(result.status, {
      verified: result.ok,
      authority: false,
      code: result.code,
      commitment_sha256: result.commitment_sha256 ?? null,
    });
  },
};
