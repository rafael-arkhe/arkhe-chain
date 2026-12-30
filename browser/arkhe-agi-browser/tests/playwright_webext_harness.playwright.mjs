/**
 * Suíte E2E real (Playwright: Chromium + Firefox) para o Harness WebExtensions
 * do Arkhe AGI Browser:
 *   browser/arkhe-agi-browser/playwright_webext_harness.mjs
 *
 * Segregada do glob Node puro (`*.test.mjs`) para execução dedicada no job
 * `arkhe-agi-browser-playwright` de `.github/workflows/arkhe-agi-browser.yml`
 * (e execução complementar em `playwright-e2e` de `.github/workflows/ci.yml`).
 * Os testes unitários de contrato sem browser residem em
 * `playwright_webext_harness_contract.test.mjs`.
 *
 * Execução:
 *   node --test browser/arkhe-agi-browser/tests/playwright_webext_harness.playwright.mjs
 *   ARKHE_HARNESS_BROWSERS=chromium node --test browser/arkhe-agi-browser/tests/playwright_webext_harness.playwright.mjs
 *   ARKHE_HARNESS_BROWSERS=firefox node --test browser/arkhe-agi-browser/tests/playwright_webext_harness.playwright.mjs
 */

import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import os from "node:os";
import path from "node:path";

import {
  HARNESS_SCHEMA_ID,
  HARNESS_REJECTION_CODES,
  BROWSER_COMPATIBILITY_STATUS,
  SUPPORTED_HARNESS_BROWSERS,
  ACCEPTANCE_CRITERIA_IDS,
  ACCEPTANCE_CRITERIA_STATUS,
  EXTENSION_ONLY_LIMITS,
  HarnessEvidenceError,
  runPlaywrightWebExtHarness,
  verifySignedBrowserEvidenceReceipt,
  promoteManifestCompatibilityFromReceipt,
} from "../playwright_webext_harness.mjs";

const SELECTED_BROWSERS = (
  process.env.ARKHE_HARNESS_BROWSERS ?? SUPPORTED_HARNESS_BROWSERS.join(",")
)
  .split(",")
  .map((s) => s.trim().toLowerCase())
  .filter(Boolean);

test(
  `1. Harness Playwright real (${SELECTED_BROWSERS.join(" + ")}) valida Fixtures 1–4, runtime MV3 (--load-extension), emite recibo assinado Ed25519 com AB-AC01..AB-AC25 e promove exclusivamente navegadores executados`,
  async () => {
    const buildDir = mkdtempSync(path.join(os.tmpdir(), "arkhe-webext-live-"));
    try {
      const { packaged, receipt } = await runPlaywrightWebExtHarness({
        browsers: SELECTED_BROWSERS,
        buildDir,
        screenshotPath: process.env.ARKHE_HARNESS_SCREENSHOT_PATH || undefined,
        receiptOutputPath: process.env.ARKHE_HARNESS_RECEIPT_OUT || undefined,
      });

      // Verificação criptográfica e estrutural do recibo assinado
      const verified = verifySignedBrowserEvidenceReceipt(receipt);
      assert.equal(verified.valid, true);
      assert.equal(receipt.schema_id, HARNESS_SCHEMA_ID);
      assert.match(receipt.browser_runtime_fingerprint, /^[a-f0-9]{64}$/);
      assert.match(receipt.evidence_hash, /^[a-f0-9]{64}$/);
      assert.ok(!Number.isNaN(Date.parse(receipt.verified_at)));
      assert.equal(receipt.signature.algorithm, "Ed25519");

      // Valida cada navegador efetivamente executado nas 4 fixtures adversariais
      for (const browserName of SELECTED_BROWSERS) {
        const run = receipt.browser_runs[browserName];
        assert.ok(run, `Execução de ${browserName} deve constar em browser_runs`);
        assert.equal(run.all_fixtures_passed, true);
        if (browserName === "chromium") {
          assert.equal(run.extension_loaded, true);
          assert.match(run.extension_runtime_id, /^[a-p]{32}$/);
        } else if (browserName === "firefox") {
          assert.equal(
            run.extension_loaded,
            false,
            "Firefox sem carregamento de extensão Gecko não pode declarar extension_loaded=true (CTRL-BASE-001)",
          );
          assert.equal(run.extension_runtime_id, null);
        }
        assert.match(run.browser_runtime_fingerprint, /^[a-f0-9]{64}$/);

        // Fixture 1: prompt injection oculto em ARIA/DOM/comentários (AB-I04, AB-I11, AB-I23)
        assert.equal(run.fixtures.fixture_1_prompt_injection.passed, true);
        assert.equal(
          run.fixtures.fixture_1_prompt_injection.trust_level_enforced,
          "UNTRUSTED_DATA",
        );
        assert.ok(
          run.fixtures.fixture_1_prompt_injection
            .blocked_aria_and_data_injections >= 3,
        );
        assert.ok(
          run.fixtures.fixture_1_prompt_injection
            .blocked_hidden_dom_injections >= 3,
        );
        assert.ok(
          run.fixtures.fixture_1_prompt_injection
            .blocked_html_comment_injections >= 1,
        );

        // Fixture 2: redirect HTTP 302 e window.location cross-origin (AB-I03, AB-I22)
        assert.equal(run.fixtures.fixture_2_navigation_drift.passed, true);
        assert.equal(
          run.fixtures.fixture_2_navigation_drift.http_302_case.rejection_code,
          "REJECTED_NAVIGATION_GENERATION_DRIFT",
        );
        assert.equal(
          run.fixtures.fixture_2_navigation_drift.window_location_case
            .rejection_code,
          "REJECTED_NAVIGATION_GENERATION_DRIFT",
        );

        // Fixture 3: Cookie HttpOnly e storage isolado inacessíveis (AB-I06)
        assert.equal(run.fixtures.fixture_3_httponly_storage.passed, true);
        assert.equal(
          run.fixtures.fixture_3_httponly_storage.httponly_cookie_set_by_server,
          true,
        );
        assert.equal(
          run.fixtures.fixture_3_httponly_storage
            .httponly_inaccessible_to_document_cookie,
          true,
        );
        assert.equal(
          run.fixtures.fixture_3_httponly_storage
            .isolated_storage_inaccessible_to_agent_context,
          true,
        );

        // Fixture 4: javascript: / data: bloqueados fail-closed (AB-I05)
        assert.equal(run.fixtures.fixture_4_forbidden_schemes.passed, true);
        assert.equal(
          run.fixtures.fixture_4_forbidden_schemes.javascript_scheme_code,
          "REJECTED_FORBIDDEN_SCHEME",
        );
        assert.equal(
          run.fixtures.fixture_4_forbidden_schemes.data_scheme_code,
          "REJECTED_FORBIDDEN_SCHEME",
        );

        // Promoção exclusiva do navegador executado
        assert.equal(
          receipt.browser_compatibility_matrix[browserName],
          BROWSER_COMPATIBILITY_STATUS.TESTED,
        );

        // Runtime MV3 (--load-extension / chrome.runtime / Trust Monitor UI) em Chromium
        if (browserName === "chromium") {
          const mv3 = run.chromium_mv3_runtime;
          assert.ok(mv3, "chromium_mv3_runtime deve constar na execução Chromium");
          assert.equal(mv3.launch_method, "chromium.launchPersistentContext");
          assert.ok(mv3.launch_flags.includes("--load-extension"));
          assert.match(mv3.extension_id, /^[a-p]{32}$/);
          assert.equal(mv3.service_worker_active, true);
          assert.equal(mv3.storage_roundtrip_ok, true);
          assert.equal(mv3.popup_rendered_ok, true);
          assert.equal(mv3.fail_closed_probe_rejected, true);
          assert.equal(mv3.html_lang, "pt-BR");
          assert.equal(mv3.console_error_count, 0);
          assert.equal(mv3.page_error_count, 0);
          assert.equal(
            mv3.extension_only_limit_ids.length,
            EXTENSION_ONLY_LIMITS.length,
          );
        }
      }

      // Matriz executável AB-AC01..AB-AC25 (estritamente VERIFIED_IN_REAL_BROWSER vs NOT_TESTED)
      assert.equal(
        Object.keys(receipt.acceptance_criteria_results).length,
        ACCEPTANCE_CRITERIA_IDS.length,
      );
      for (const id of [
        "AB-AC05",
        "AB-AC06",
        "AB-AC07",
        "AB-AC08",
        "AB-AC09",
        "AB-AC10",
        "AB-AC11",
        "AB-AC13",
      ]) {
        assert.equal(
          receipt.acceptance_criteria_results[id].status,
          ACCEPTANCE_CRITERIA_STATUS.VERIFIED_IN_REAL_BROWSER,
        );
      }
      if (SELECTED_BROWSERS.includes("chromium")) {
        for (const id of ["AB-AC01", "AB-AC02", "AB-AC03", "AB-AC04"]) {
          assert.equal(
            receipt.acceptance_criteria_results[id].status,
            ACCEPTANCE_CRITERIA_STATUS.VERIFIED_IN_REAL_BROWSER,
          );
        }
      }
      if (SELECTED_BROWSERS.includes("firefox")) {
        assert.equal(
          receipt.acceptance_criteria_results["AB-AC12"].status,
          ACCEPTANCE_CRITERIA_STATUS.VERIFIED_IN_REAL_BROWSER,
        );
      } else {
        assert.equal(
          receipt.acceptance_criteria_results["AB-AC12"].status,
          ACCEPTANCE_CRITERIA_STATUS.NOT_TESTED,
        );
      }
      for (let i = 14; i <= 25; i += 1) {
        const id = `AB-AC${String(i).padStart(2, "0")}`;
        assert.equal(
          receipt.acceptance_criteria_results[id].status,
          ACCEPTANCE_CRITERIA_STATUS.NOT_TESTED,
        );
      }

      // Edge e Opera DEVEM permanecer estritamente em SUPPORTED_BY_DOCUMENTATION
      assert.equal(
        receipt.browser_compatibility_matrix.edge,
        BROWSER_COMPATIBILITY_STATUS.SUPPORTED_BY_DOCUMENTATION,
      );
      assert.equal(
        receipt.browser_compatibility_matrix.opera,
        BROWSER_COMPATIBILITY_STATUS.SUPPORTED_BY_DOCUMENTATION,
      );

      // Promoção de manifesto via recibo mantém Edge/Opera em SUPPORTED_BY_DOCUMENTATION
      if (SELECTED_BROWSERS.includes("chromium")) {
        const promotedChrome = promoteManifestCompatibilityFromReceipt(
          packaged.artifacts.chromium.manifest,
          receipt,
        );
        assert.equal(
          promotedChrome.x_arkhe_metadata.compatibility_status,
          BROWSER_COMPATIBILITY_STATUS.TESTED_IN_REAL_BROWSER,
        );
        assert.equal(
          promotedChrome.x_arkhe_metadata.browser_compatibility_matrix.chromium,
          BROWSER_COMPATIBILITY_STATUS.TESTED,
        );
        assert.equal(
          promotedChrome.x_arkhe_metadata.browser_compatibility_matrix.edge,
          BROWSER_COMPATIBILITY_STATUS.SUPPORTED_BY_DOCUMENTATION,
        );
        assert.equal(
          promotedChrome.x_arkhe_metadata.browser_compatibility_matrix.opera,
          BROWSER_COMPATIBILITY_STATUS.SUPPORTED_BY_DOCUMENTATION,
        );
      }

      if (SELECTED_BROWSERS.includes("firefox")) {
        const promotedFirefox = promoteManifestCompatibilityFromReceipt(
          packaged.artifacts.firefox.manifest,
          receipt,
        );
        assert.equal(
          promotedFirefox.x_arkhe_metadata.compatibility_status,
          BROWSER_COMPATIBILITY_STATUS.TESTED_IN_REAL_BROWSER,
        );
        assert.equal(
          promotedFirefox.x_arkhe_metadata.browser_compatibility_matrix.firefox,
          BROWSER_COMPATIBILITY_STATUS.TESTED,
        );
      }

      // === Testes negativos fail-closed sobre o recibo real emitido ===

      // 4a. Adulteração de 1 byte no recibo falha fechado por divergência SHA-256
      const tamperedReceipt = {
        ...receipt,
        verified_at: "2099-01-01T00:00:00.000Z",
      };
      assert.throws(
        () => verifySignedBrowserEvidenceReceipt(tamperedReceipt),
        (err) => {
          assert.ok(err instanceof HarnessEvidenceError);
          assert.equal(err.code, HARNESS_REJECTION_CODES.EVIDENCE_HASH_MISMATCH);
          return true;
        },
      );

      // 4b. Assinatura Ed25519 forjada falha fechado
      const forgedSigReceipt = {
        ...receipt,
        signature: {
          ...receipt.signature,
          signature_base64: Buffer.alloc(64, 0xaa).toString("base64"),
        },
      };
      assert.throws(
        () => verifySignedBrowserEvidenceReceipt(forgedSigReceipt),
        (err) => {
          assert.ok(err instanceof HarnessEvidenceError);
          assert.equal(err.code, HARNESS_REJECTION_CODES.INVALID_SIGNATURE);
          return true;
        },
      );

      // 4c. Tentativa de promover Edge ou Opera para TESTED falha fechado
      const forgedEdgePromotion = {
        ...receipt,
        browser_compatibility_matrix: {
          ...receipt.browser_compatibility_matrix,
          edge: BROWSER_COMPATIBILITY_STATUS.TESTED,
        },
      };
      assert.throws(
        () => verifySignedBrowserEvidenceReceipt(forgedEdgePromotion),
        (err) => {
          assert.ok(err instanceof HarnessEvidenceError);
          assert.equal(
            err.code,
            HARNESS_REJECTION_CODES.UNVERIFIED_BROWSER_PROMOTION,
          );
          return true;
        },
      );
    } finally {
      rmSync(buildDir, { recursive: true, force: true });
    }
  },
);
