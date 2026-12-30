/**
 * Suíte E2E e Adversarial — Harness Chromium MV3 (Fase 1: Chromium Primeiro)
 *
 * Verifica:
 * 1. Execução real em Chromium MV3 via `chromium.launchPersistentContext` + `--load-extension`,
 *    confirmando Service Worker ativo, round-trip de `chrome.storage.local`, rejeição
 *    fail-closed de comandos desconhecidos e renderização do Trust Monitor UI em `pt-BR`.
 * 2. Registro de evidência `TESTED` (`TESTED_IN_REAL_BROWSER`) com SHA-256 real somente para
 *    `chromium`, mantendo `firefox`, `edge` e `opera` travados em `SUPPORTED_BY_DOCUMENTATION`.
 * 3. Bloqueio fail-closed contra permissões proibidas, CSP insegura, alegação `TESTED` sem
 *    evidência SHA-256, promoção indevida de navegadores adiados e ausência de Playwright.
 */

import assert from "node:assert/strict";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { test } from "node:test";

import {
  COMPATIBILITY_STATUS,
  CONTRACT_ID,
  ChromiumMv3HarnessError,
  DEFERRED_DOCUMENTATION_BROWSERS,
  EVIDENCE_BADGE,
  EXTENSION_ONLY_LIMITS,
  HARNESS_PHASE,
  buildBrowserCompatibilityMatrix,
  buildChromiumMv3ExtensionManifest,
  materializeChromiumMv3Extension,
  resolveValidatedCompatibilityStatus,
  runChromiumMv3E2eHarness,
  validateBrowserCompatibilityMatrix,
  validateChromiumMv3Manifest,
} from "../chromium_mv3_e2e_harness.mjs";

const SAMPLE_VALID_SHA256 =
  "a7f4e9c1b2d304856791abcdef0123456789abcdef0123456789abcdef012345";
const SAMPLE_EXTENSION_ID = "abcdefghijklmnopabcdefghijklmnop";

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

test("fail-closed: rejeita permissões proibidas, host_permissions amplas, CSP insegura e alegação TESTED sem SHA-256", () => {
  assert.throws(
    () =>
      buildChromiumMv3ExtensionManifest({
        permissions: ["activeTab", "storage", "<all_urls>"],
      }),
    (err) =>
      err instanceof ChromiumMv3HarnessError &&
      err.code === "FAIL_CLOSED:INVALID_MANIFEST",
  );

  assert.throws(
    () =>
      buildChromiumMv3ExtensionManifest({
        permissions: ["activeTab", "storage", "cookies"],
      }),
    (err) =>
      err instanceof ChromiumMv3HarnessError &&
      err.code === "FAIL_CLOSED:INVALID_MANIFEST",
  );

  assert.throws(
    () =>
      buildChromiumMv3ExtensionManifest({
        hostPermissions: ["https://*/*"],
      }),
    (err) =>
      err instanceof ChromiumMv3HarnessError &&
      err.code === "FAIL_CLOSED:INVALID_MANIFEST",
  );

  assert.throws(
    () =>
      buildChromiumMv3ExtensionManifest({
        extensionPagesCsp: "script-src 'self' 'unsafe-eval'; object-src 'none';",
      }),
    (err) =>
      err instanceof ChromiumMv3HarnessError &&
      err.code === "FAIL_CLOSED:INVALID_MANIFEST",
  );

  assert.throws(
    () =>
      buildChromiumMv3ExtensionManifest({
        compatibilityStatus: COMPATIBILITY_STATUS.TESTED_IN_REAL_BROWSER,
        realBrowserVerified: false,
        browserExecutionEvidenceHash: null,
      }),
    (err) =>
      err instanceof ChromiumMv3HarnessError &&
      err.code === "FAIL_CLOSED:INVALID_MANIFEST",
  );

  const tampered = buildChromiumMv3ExtensionManifest();
  tampered.x_arkhe_metadata.compatibility_status = "TESTED";
  tampered.x_arkhe_metadata.real_browser_verified = true;
  tampered.x_arkhe_metadata.browser_execution_evidence_hash = "0".repeat(64);
  assert.throws(
    () => validateChromiumMv3Manifest(tampered),
    (err) =>
      err instanceof ChromiumMv3HarnessError &&
      err.code === "FAIL_CLOSED:INVALID_MANIFEST",
  );
});

test("fail-closed: proíbe promover Firefox, Edge ou Opera para TESTED na fase CHROMIUM_MV3_FIRST", () => {
  const validMatrix = buildBrowserCompatibilityMatrix({
    real_browser_verified: true,
    browser_execution_evidence_hash: SAMPLE_VALID_SHA256,
    extension_id: SAMPLE_EXTENSION_ID,
    chromium_version: "136.0.0.0",
    service_worker_active: true,
    storage_roundtrip_ok: true,
    popup_rendered_ok: true,
    fail_closed_probe_rejected: true,
    console_error_count: 0,
    page_error_count: 0,
  });

  for (const browser of DEFERRED_DOCUMENTATION_BROWSERS) {
    const forged = structuredClone(validMatrix);
    forged.browsers[browser].evidence_status = EVIDENCE_BADGE.TESTED;
    forged.browsers[browser].compatibility_status =
      COMPATIBILITY_STATUS.TESTED_IN_REAL_BROWSER;
    forged.browsers[browser].real_browser_verified = true;
    forged.browsers[browser].browser_execution_evidence_hash = SAMPLE_VALID_SHA256;

    assert.throws(
      () => validateBrowserCompatibilityMatrix(forged),
      (err) =>
        err instanceof ChromiumMv3HarnessError &&
        err.code === "FAIL_CLOSED:DEFERRED_BROWSER_CANNOT_CLAIM_TESTED",
      `Forjar TESTED em ${browser} deve falhar fechado`,
    );
  }
});

test("fail-closed: rejeita evidência Chromium incompleta ou com erros de console/página", () => {
  const baseEvidence = {
    real_browser_verified: true,
    browser_execution_evidence_hash: SAMPLE_VALID_SHA256,
    extension_id: SAMPLE_EXTENSION_ID,
    service_worker_active: true,
    storage_roundtrip_ok: true,
    popup_rendered_ok: true,
    fail_closed_probe_rejected: true,
    console_error_count: 0,
    page_error_count: 0,
  };

  for (const mutation of [
    { service_worker_active: false },
    { storage_roundtrip_ok: false },
    { popup_rendered_ok: false },
    { fail_closed_probe_rejected: false },
    { console_error_count: 1 },
    { page_error_count: 1 },
    { browser_execution_evidence_hash: "0".repeat(64) },
  ]) {
    assert.throws(
      () => buildBrowserCompatibilityMatrix({ ...baseEvidence, ...mutation }),
      (err) =>
        err instanceof ChromiumMv3HarnessError &&
        err.code === "FAIL_CLOSED:INCOMPLETE_CHROMIUM_EVIDENCE",
    );
  }
});

test("materialização da extensão MV3 gera artefatos determinísticos, pt-BR e sem scripts inline", async () => {
  const tempDir = await mkdtemp(path.join(os.tmpdir(), "arkhe-mv3-mat-test-"));
  try {
    const first = await materializeChromiumMv3Extension(tempDir);
    const second = await materializeChromiumMv3Extension(tempDir);
    assert.equal(first.manifestSha256, second.manifestSha256);
    assert.match(first.manifestSha256, /^[a-f0-9]{64}$/);
    assert.deepEqual(first.files, [
      "manifest.json",
      "background/service_worker.js",
      "ui/trust_monitor.html",
      "ui/trust_monitor.js",
    ]);

    const swSource = await readFile(
      path.join(tempDir, "background/service_worker.js"),
      "utf8",
    );
    assert.ok(
      !swSource.includes('compatibility_status: "TESTED_IN_REAL_BROWSER"'),
      "Service Worker deve inicializar em SUPPORTED_BY_DOCUMENTATION sem promoção estática",
    );
    assert.ok(swSource.includes("ARKHE_PROMOTE_CHROMIUM_EVIDENCE"));

    assert.equal(
      resolveValidatedCompatibilityStatus(false, SAMPLE_VALID_SHA256),
      COMPATIBILITY_STATUS.SUPPORTED_BY_DOCUMENTATION,
    );
    assert.equal(
      resolveValidatedCompatibilityStatus(true, "0".repeat(64)),
      COMPATIBILITY_STATUS.SUPPORTED_BY_DOCUMENTATION,
    );
    assert.equal(
      resolveValidatedCompatibilityStatus(true, SAMPLE_VALID_SHA256),
      COMPATIBILITY_STATUS.TESTED_IN_REAL_BROWSER,
    );

    const popupHtml = await readFile(
      path.join(tempDir, "ui/trust_monitor.html"),
      "utf8",
    );
    assert.ok(popupHtml.includes('<html lang="pt-BR">'));
    assert.ok(!/<script(?![^>]*\bsrc=)/i.test(popupHtml));
  } finally {
    await rm(tempDir, { recursive: true, force: true });
  }
});

test("fail-closed: ausência de Playwright lança FAIL_CLOSED:PLAYWRIGHT_UNAVAILABLE sem mock", async () => {
  await assert.rejects(
    () =>
      runChromiumMv3E2eHarness({
        playwrightModulePath: "/nonexistent/path/playwright-missing.mjs",
      }),
    (err) =>
      err instanceof ChromiumMv3HarnessError &&
      err.code === "FAIL_CLOSED:PLAYWRIGHT_UNAVAILABLE",
  );
});
