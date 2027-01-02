import { createHash } from "node:crypto";

export function computeAttestationDigest({ actorId, payloadUtf8 }) {
  if (typeof actorId !== "string" || !actorId.trim() || typeof payloadUtf8 !== "string") {
    throw new Error("FAIL_CLOSED: parâmetros inválidos de atestação");
  }
  const digestHex = createHash("sha256")
    .update(`ARKHE:AGI_CODER:ATTEST:v1|${actorId.trim()}|${payloadUtf8}`, "utf8")
    .digest("hex");
  return { schema: "agi-coder-attestation/v1", authority: false, digest_sha256: digestHex };
}

export function evaluateTokenBudget({ limitTokens, consumedTokens, reservedTokens }) {
  for (const v of [limitTokens, consumedTokens, reservedTokens]) {
    if (!Number.isInteger(v) || v < 0) {
      throw new Error("FAIL_CLOSED: contadores de orçamento devem ser inteiros não negativos");
    }
  }
  const totalRequired = consumedTokens + reservedTokens;
  const withinBudget = totalRequired <= limitTokens;
  return {
    within_budget: withinBudget,
    remaining_tokens: withinBudget ? limitTokens - totalRequired : 0,
    authority: false,
  };
}
