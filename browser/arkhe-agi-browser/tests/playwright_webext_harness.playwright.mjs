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

import test, { after } from "node:test";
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

let sharedBuildDir = null;
let sharedHarnessPromise = null;
let harnessRunCount = 0;

function getSharedHarnessRun() {
  if (!sharedHarnessPromise) {
    sharedBuildDir = mkdtempSync(path.join(os.tmpdir(), "arkhe-webext-live-"));
    harnessRunCount += 1;
    sharedHarnessPromise = runPlaywrightWebExtHarness({
      browsers: SELECTED_BROWSERS,
      buildDir: sharedBuildDir,
      screenshotPath: process.env.ARKHE_HARNESS_SCREENSHOT_PATH || undefined,
      receiptOutputPath: process.env.ARKHE_HARNESS_RECEIPT_OUT || undefined,
    });
  }
  return sharedHarnessPromise;
}

after(() => {
  if (sharedBuildDir) {
    rmSync(sharedBuildDir, { recursive: true, force: true });
    sharedBuildDir = null;
  }
});

test(
  `1. Harness Playwright real (${SELECTED_BROWSERS.join(" + ")}) valida Fixtures 1–4, runtime MV3 (--load-extension), emite recibo assinado Ed25519 com AB-AC01..AB-AC25 e promove exclusivamente navegadores executados`,
  async () => {
    const { packaged, receipt } = await getSharedHarnessRun();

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
        assert.equal(typeof run.extension_loaded, "boolean");
        if (browserName === "chromium") {
          assert.equal(run.extension_loaded, true);
        }
        if (run.extension_loaded) {
          assert.ok(
            run.extension_evidence,
            `extension_evidence obrigatório quando extension_loaded=true (${browserName})`,
          );
          assert.equal(run.extension_evidence.verified_in_runtime, true);
          assert.equal(run.extension_evidence.manifest_version, 3);
          assert.ok(
            typeof run.extension_evidence.extension_id === "string" &&
              run.extension_evidence.extension_id.length > 0,
          );
          assert.equal(
            run.extension_runtime_id,
            run.extension_evidence.extension_id,
          );
          if (browserName === "chromium") {
            assert.match(run.extension_runtime_id, /^[a-p]{32}$/);
          }
        } else {
          assert.equal(run.extension_evidence, null);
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

        // AB-AC16: assinatura estrita Ed25519 sobre SHA-256(preimage), sem downgrade
        assert.equal(
          run.ab_ac16_tlv27_webcrypto?.webcrypto_algorithm,
          "Ed25519",
          `AB-AC16 em ${browserName} deve usar WebCrypto Ed25519 estrito`,
        );

        // Promoção exclusiva do navegador executado com extensão montada em runtime
        if (run.extension_loaded) {
          assert.equal(
            receipt.browser_compatibility_matrix[browserName],
            BROWSER_COMPATIBILITY_STATUS.TESTED,
          );
        } else {
          assert.equal(
            receipt.browser_compatibility_matrix[browserName],
            BROWSER_COMPATIBILITY_STATUS.SUPPORTED_BY_DOCUMENTATION,
          );
        }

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
        const ffLoaded = receipt.browser_runs.firefox?.extension_loaded === true;
        assert.equal(
          receipt.acceptance_criteria_results["AB-AC12"].status,
          ffLoaded
            ? ACCEPTANCE_CRITERIA_STATUS.VERIFIED_IN_REAL_BROWSER
            : ACCEPTANCE_CRITERIA_STATUS.NOT_TESTED,
        );
      } else {
        assert.equal(
          receipt.acceptance_criteria_results["AB-AC12"].status,
          ACCEPTANCE_CRITERIA_STATUS.NOT_TESTED,
        );
      }
      assert.equal(
        receipt.acceptance_criteria_results["AB-AC16"].status,
        ACCEPTANCE_CRITERIA_STATUS.VERIFIED_IN_REAL_BROWSER,
      );
      assert.equal(
        receipt.acceptance_criteria_results["AB-AC17"].status,
        SELECTED_BROWSERS.includes("chromium")
          ? ACCEPTANCE_CRITERIA_STATUS.VERIFIED_IN_REAL_BROWSER
          : ACCEPTANCE_CRITERIA_STATUS.NOT_TESTED,
      );
      for (const id of [
        "AB-AC14",
        "AB-AC15",
        "AB-AC18",
        "AB-AC19",
        "AB-AC20",
        "AB-AC21",
        "AB-AC22",
        "AB-AC23",
        "AB-AC24",
        "AB-AC25",
      ]) {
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
        if (receipt.browser_runs.firefox?.extension_loaded === true) {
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
        } else {
          assert.throws(
            () =>
              promoteManifestCompatibilityFromReceipt(
                packaged.artifacts.firefox.manifest,
                receipt,
              ),
            (err) =>
              err instanceof HarnessEvidenceError &&
              err.code === HARNESS_REJECTION_CODES.UNVERIFIED_BROWSER_PROMOTION,
          );
        }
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
  },
);

test("ab_ac16_tlv27_webcrypto_and_ab_ac17_sw_crash_recovery", async () => {
  const { receipt } = await getSharedHarnessRun();
  assert.equal(
    harnessRunCount,
    1,
    "runPlaywrightWebExtHarness deve ser executado exatamente uma vez por job (reutilizando o recibo)",
  );

  assert.equal(verifySignedBrowserEvidenceReceipt(receipt).valid, true);

  // AB-AC16: deve estar VERIFIED_IN_REAL_BROWSER (nunca NOT_TESTED) em todos os navegadores selecionados
  const ac16 = receipt.acceptance_criteria_results["AB-AC16"];
  assert.equal(
    ac16.status,
    ACCEPTANCE_CRITERIA_STATUS.VERIFIED_IN_REAL_BROWSER,
    "AB-AC16 não pode regredir para NOT_TESTED",
  );
  for (const browserName of SELECTED_BROWSERS) {
    assert.ok(
      ac16.verified_browsers.includes(browserName),
      `AB-AC16 deve incluir ${browserName} em verified_browsers`,
    );
    const runAc16 = receipt.browser_runs[browserName]?.ab_ac16_tlv27_webcrypto;
    assert.ok(runAc16, `ab_ac16_tlv27_webcrypto obrigatório em ${browserName}`);
    assert.equal(runAc16.passed, true);
    assert.equal(runAc16.field_count, 27);
    assert.equal(
      runAc16.canonical_preimage_sha256,
      runAc16.node_reference_sha256,
      "Digest TLV-27 no navegador deve coincidir byte-a-byte com absc_c14n_recovery.mjs",
    );
    assert.equal(
      runAc16.webcrypto_algorithm,
      "Ed25519",
      `AB-AC16 em ${browserName} deve usar WebCrypto Ed25519 estrito sem fallback`,
    );
    assert.equal(runAc16.signature_verified, true);
    assert.equal(runAc16.tampered_signature_rejected, true);
    assert.equal(runAc16.replay_rejected, true);
    assert.equal(runAc16.replay_rejection_code, "ABSC_REPLAY_DETECTED");
  }

  // AB-AC17: quando Chromium é executado, deve estar VERIFIED_IN_REAL_BROWSER com crash/restart real de SW MV3 + IndexedDB P0-01
  const ac17 = receipt.acceptance_criteria_results["AB-AC17"];
  if (SELECTED_BROWSERS.includes("chromium")) {
    assert.equal(
      ac17.status,
      ACCEPTANCE_CRITERIA_STATUS.VERIFIED_IN_REAL_BROWSER,
      "AB-AC17 não pode regredir para NOT_TESTED em Chromium MV3",
    );
    assert.deepEqual(ac17.verified_browsers, ["chromium"]);
    const runAc17 = receipt.browser_runs.chromium?.ab_ac17_sw_crash_recovery;
    assert.ok(runAc17, "ab_ac17_sw_crash_recovery obrigatório em Chromium");
    assert.equal(runAc17.passed, true);
    assert.equal(runAc17.storage_backend, "indexeddb");
    assert.equal(runAc17.pre_crash_state, "DISPATCHED");
    assert.equal(runAc17.sw_terminated_and_restarted, true);
    assert.notEqual(runAc17.sw_instance_id_before, runAc17.sw_instance_id_after);
    assert.equal(runAc17.recovered_state, "UNCONFIRMED");
    assert.equal(runAc17.blind_retry_rejected, true);
    assert.equal(
      runAc17.blind_retry_rejection_code,
      "ABSC_BLIND_RETRY_FORBIDDEN",
    );
  } else {
    assert.equal(ac17.status, ACCEPTANCE_CRITERIA_STATUS.NOT_TESTED);
  }
});
