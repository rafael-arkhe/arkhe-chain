import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { resolve, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { validateAfirBundleEnvelope } from "../ui/app.mjs";

const here = dirname(fileURLToPath(import.meta.url));

test("HTML declara lang pt-BR e CSP sem rede externa", () => {
  const html = readFileSync(resolve(here, "../ui/index.html"), "utf8");
  assert.match(html, /<html lang="pt-BR">/);
  assert.match(html, /connect-src 'none'/);
});

test("validador de envelope UI opera em modo fail-closed com authority false", () => {
  const ok = validateAfirBundleEnvelope(
    JSON.stringify({
      schema: "arkhe-afir-bundle/v1",
      payload_blake3: "a".repeat(64),
    }),
  );
  assert.equal(ok.verified, true);
  assert.equal(ok.authority, false);

  const bad = validateAfirBundleEnvelope('{"schema":"invalido"}');
  assert.equal(bad.verified, false);
  assert.equal(bad.authority, false);
});
