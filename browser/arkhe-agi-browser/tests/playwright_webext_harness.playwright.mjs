/**
 * Suíte E2E real (Playwright: Chromium + Firefox) para o Harness WebExtensions
 * do Arkhe AGI Browser:
 *   browser/arkhe-agi-browser/playwright_webext_harness.mjs
 *
 * Segregada do glob Node puro (`*.test.mjs`) para execução exclusiva no job
 * `playwright-e2e` de `.github/workflows/ci.yml`. Os testes unitários de contrato
 * sem browser residem em `playwright_webext_harness_contract.test.mjs`.
 *
 * Execução:
<<<<<<<< HEAD:browser/arkhe-agi-browser/tests/playwright_webext_harness.playwright.test.mjs
 *   node --test browser/arkhe-agi-browser/tests/playwright_webext_harness.playwright.test.mjs
 *   ARKHE_HARNESS_BROWSERS=chromium node --test browser/arkhe-agi-browser/tests/playwright_webext_harness.playwright.test.mjs
 *   ARKHE_HARNESS_BROWSERS=firefox node --test browser/arkhe-agi-browser/tests/playwright_webext_harness.playwright.test.mjs
========
 *   node --test browser/arkhe-agi-browser/tests/playwright_webext_harness.playwright.mjs
 *   ARKHE_HARNESS_BROWSERS=chromium node --test browser/arkhe-agi-browser/tests/playwright_webext_harness.playwright.mjs
 *   ARKHE_HARNESS_BROWSERS=firefox node --test browser/arkhe-agi-browser/tests/playwright_webext_harness.playwright.mjs
>>>>>>>> origin/main:browser/arkhe-agi-browser/tests/playwright_webext_harness.playwright.mjs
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
  `1. Harness Playwright real (${SELECTED_BROWSERS.join(" + ")}) valida Fixtures 1–4, emite recibo assinado Ed25519 e promove exclusivamente navegadores executados`,
  async () => {
    const buildDir = mkdtempSync(path.join(os.tmpdir(), "arkhe-webext-live-"));
    try {
      const { packaged, receipt } = await runPlaywrightWebExtHarness({
        browsers: SELECTED_BROWSERS,
        buildDir,
        screenshotPath: process.env.ARKHE_HARNESS_SCREENSHOT_PATH || undefined,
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
        assert.equal(run.extension_loaded, true);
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
