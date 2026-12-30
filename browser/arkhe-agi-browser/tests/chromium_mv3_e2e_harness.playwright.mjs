/**
 * Suíte E2E real (Playwright: Chromium MV3) — Harness Chromium MV3 (Fase 1: Chromium Primeiro)
 *
 * Segregada do glob Node puro (`*.test.mjs`) para execução exclusiva no job
 * `playwright-e2e` de `.github/workflows/ci.yml`. Os 5 testes unitários puros
 * sem browser residem em `playwright_webext_harness_contract.test.mjs`.
 *
 * Verifica:
 * 1. Execução real em Chromium MV3 via `chromium.launchPersistentContext` + `--load-extension`,
 *    confirmando Service Worker ativo, round-trip de `chrome.storage.local`, rejeição
 *    fail-closed de comandos desconhecidos e renderização do Trust Monitor UI em `pt-BR`.
 * 2. Registro de evidência `TESTED` (`TESTED_IN_REAL_BROWSER`) com SHA-256 real somente para
 *    `chromium`, mantendo `firefox`, `edge` e `opera` travados em `SUPPORTED_BY_DOCUMENTATION`.
 */

import assert from "node:assert/strict";
import { test } from "node:test";

import {
  COMPATIBILITY_STATUS,
  CONTRACT_ID,
  DEFERRED_DOCUMENTATION_BROWSERS,
  EVIDENCE_BADGE,
  EXTENSION_ONLY_LIMITS,
  HARNESS_PHASE,
  runChromiumMv3E2eHarness,
} from "../chromium_mv3_e2e_harness.mjs";

test("E2E real Chromium MV3 (--load-extension) promove somente Chromium para TESTED e mantém Firefox/Edge/Opera em SUPPORTED_BY_DOCUMENTATION", async () => {
  const result = await runChromiumMv3E2eHarness();

  // 1. Evidência criptográfica real de execução em Chromium MV3
  assert.equal(result.evidence.contract_id, CONTRACT_ID);
  assert.equal(result.evidence.harness_phase, HARNESS_PHASE);
  assert.equal(result.evidence.browser, "chromium");
  assert.equal(result.evidence.launch_method, "chromium.launchPersistentContext");
  assert.ok(result.evidence.launch_flags.includes("--load-extension"));
  assert.equal(result.evidence.real_browser_verified, true);
  assert.equal(result.evidence.service_worker_active, true);
  assert.equal(result.evidence.storage_roundtrip_ok, true);
  assert.equal(result.evidence.popup_rendered_ok, true);
  assert.equal(result.evidence.fail_closed_probe_rejected, true);
  assert.equal(result.evidence.console_error_count, 0);
  assert.equal(result.evidence.page_error_count, 0);
  assert.equal(result.evidence.html_lang, "pt-BR");
  assert.match(result.evidence.extension_id, /^[a-p]{32}$/);
  assert.match(
    result.evidence.browser_execution_evidence_hash,
    /^[a-f0-9]{64}$/,
  );
  assert.equal(
    result.evidence.extension_only_limit_ids.length,
    EXTENSION_ONLY_LIMITS.length,
  );

  // 2. Matriz multi-navegador: somente Chromium em TESTED; Firefox/Edge/Opera em SUPPORTED_BY_DOCUMENTATION
  assert.deepEqual(result.matrix.tested_browsers, ["chromium"]);
  assert.deepEqual(result.matrix.documentation_only_browsers, [
    "firefox",
    "edge",
    "opera",
  ]);

  const chromium = result.matrix.browsers.chromium;
  assert.equal(chromium.evidence_status, EVIDENCE_BADGE.TESTED);
  assert.equal(
    chromium.compatibility_status,
    COMPATIBILITY_STATUS.TESTED_IN_REAL_BROWSER,
  );
  assert.equal(chromium.real_browser_verified, true);
  assert.equal(
    chromium.browser_execution_evidence_hash,
    result.evidence.browser_execution_evidence_hash,
  );
  assert.equal(chromium.deferred_to_next_pr, false);

  for (const deferred of DEFERRED_DOCUMENTATION_BROWSERS) {
    const entry = result.matrix.browsers[deferred];
    assert.equal(
      entry.evidence_status,
      EVIDENCE_BADGE.SUPPORTED_BY_DOCUMENTATION,
      `${deferred} deve permanecer em SUPPORTED_BY_DOCUMENTATION`,
    );
    assert.equal(
      entry.compatibility_status,
      COMPATIBILITY_STATUS.SUPPORTED_BY_DOCUMENTATION,
    );
    assert.equal(entry.real_browser_verified, false);
    assert.equal(entry.browser_execution_evidence_hash, null);
    assert.equal(entry.deferred_to_next_pr, true);
  }

  // 3. Manifesto promovido vincula somente Chromium e carrega hash real da execução
  assert.deepEqual(
    result.manifest.x_arkhe_metadata.supported_browsers,
    ["chromium"],
  );
  assert.equal(
    result.manifest.x_arkhe_metadata.compatibility_status,
    COMPATIBILITY_STATUS.TESTED_IN_REAL_BROWSER,
  );
  assert.equal(result.manifest.x_arkhe_metadata.real_browser_verified, true);
  assert.equal(
    result.manifest.x_arkhe_metadata.browser_execution_evidence_hash,
    result.evidence.browser_execution_evidence_hash,
  );
});
