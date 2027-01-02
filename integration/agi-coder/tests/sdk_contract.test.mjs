import test from "node:test";
import assert from "node:assert/strict";
import { computeAttestationDigest, evaluateTokenBudget } from "../src/index.mjs";

test("gera digest determinístico de atestação e valida orçamento fail-closed", () => {
  const att = computeAttestationDigest({ actorId: "coder-local", payloadUtf8: "patch-v1" });
  assert.equal(att.authority, false);
  assert.match(att.digest_sha256, /^[0-9a-f]{64}$/);

  const ok = evaluateTokenBudget({ limitTokens: 1000, consumedTokens: 600, reservedTokens: 100 });
  assert.equal(ok.within_budget, true);
  assert.equal(ok.remaining_tokens, 300);

  const over = evaluateTokenBudget({ limitTokens: 500, consumedTokens: 450, reservedTokens: 100 });
  assert.equal(over.within_budget, false);
  assert.equal(over.remaining_tokens, 0);
});
