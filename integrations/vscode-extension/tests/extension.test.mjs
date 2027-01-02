import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { mapVerificationResultToDiagnostic } from "../src/extension.mjs";

const here = dirname(fileURLToPath(import.meta.url));

test("manifesto da extensão vincula verify-mcp via stdio com authority false", () => {
  const manifest = JSON.parse(readFileSync(resolve(here, "../extension-manifest.json"), "utf8"));
  assert.equal(manifest.authority, false);
  assert.equal(manifest.mcpBinding.transport, "stdio");
});

test("mapeia vereditos positivos e negativos para diagnósticos pt-BR fail-closed", () => {
  const ok = mapVerificationResultToDiagnostic({ status: "PROOF_VALID" });
  assert.equal(ok.severity, "information");
  assert.equal(ok.authority, false);

  const fail = mapVerificationResultToDiagnostic({ verified: false, reason: "DIGEST_MISMATCH" });
  assert.equal(fail.severity, "error");
  assert.equal(fail.authority, false);
});
