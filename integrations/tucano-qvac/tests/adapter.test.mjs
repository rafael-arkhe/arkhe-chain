import test from "node:test";
import assert from "node:assert/strict";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { buildUnsignedQvacProposal, loadAndValidateQvacConfig } from "../src/adapter.mjs";

const here = dirname(fileURLToPath(import.meta.url));

test("valida config.json canônico do Tucano QVAC e emite proposta sem autoridade", () => {
  const cfg = loadAndValidateQvacConfig(resolve(here, "../config.json"));
  assert.equal(cfg.modelId, "arkhe-local");
  assert.match(cfg.qvacBlake3, /^[0-9a-f]{64}$/);

  const proposal = buildUnsignedQvacProposal({
    config: cfg,
    promptText: "Resuma o recibo.",
    outputText: "Proposta assistiva sujeita a revisão humana.",
  });
  assert.equal(proposal.authority, false);
  assert.equal(proposal.signed, false);
  assert.match(proposal.proposal_sha256, /^[0-9a-f]{64}$/);
});
