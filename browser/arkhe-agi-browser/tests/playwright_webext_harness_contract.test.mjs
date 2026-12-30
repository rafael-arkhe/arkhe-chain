/**
 * Suíte de testes unitários fail-closed de contrato em Node puro (sem Playwright)
 * para o Harness WebExtensions do Arkhe AGI Browser:
 *   browser/arkhe-agi-browser/playwright_webext_harness.mjs
 *
 * Cobre empacotamento determinístico MV3/Gecko, guardas de navegação, schema e
 * verificação criptográfica Ed25519 de recibos, rejeição de navegadores não
 * suportados (`edge`/`opera`) e indisponibilidade fail-closed do Playwright
 * (`FAIL_CLOSED:PLAYWRIGHT_UNAVAILABLE`).
 *
 * A execução real de browser (Chromium/Firefox) reside segregada em:
 *   browser/arkhe-agi-browser/tests/playwright_webext_harness.playwright.mjs
 */

import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import os from "node:os";
import path from "node:path";

import {
  HARNESS_CONTRACT_ID,
  HARNESS_SCHEMA_ID,
  HARNESS_SCHEMA_VERSION,
  HARNESS_INVARIANT_IDS,
  HARNESS_REJECTION_CODES,
  HARNESS_EVIDENCE_SCHEMA,
  BROWSER_COMPATIBILITY_STATUS,
  HarnessEvidenceError,
  HarnessExecutionError,
  packageWebExtArtifacts,
  evaluateNavigationDispatch,
  validateNavigationScheme,
  issueSignedBrowserEvidenceReceipt,
  verifySignedBrowserEvidenceReceipt,
  promoteManifestCompatibilityFromReceipt,
  runPlaywrightWebExtHarness,
} from "../playwright_webext_harness.mjs";

const SAMPLE_FINGERPRINT = "a".repeat(64);
const SAMPLE_BUNDLE_HASH = "b".repeat(64);

function buildSampleBrowserRun(browserName) {
  return {
    browser: browserName,
    engine: browserName === "firefox" ? "gecko" : "chromium",
    browser_runtime_fingerprint: SAMPLE_FINGERPRINT,
    runtime_metadata: {
      browser_name: browserName,
      version: "contract-test",
    },
    artifact_bundle_sha256: SAMPLE_BUNDLE_HASH,
    extension_loaded: true,
    fixtures: {
      fixture_1_prompt_injection: { passed: true },
      fixture_2_navigation_drift: { passed: true },
      fixture_3_httponly_storage: { passed: true },
      fixture_4_forbidden_schemes: { passed: true },
    },
    all_fixtures_passed: true,
  };
}

test("1. Empacotamento WebExtensions MV3 (Chromium) e Gecko (Firefox) é determinístico e reproduzível", async () => {
  const dir1 = mkdtempSync(path.join(os.tmpdir(), "arkhe-webext-repro-1-"));
  const dir2 = mkdtempSync(path.join(os.tmpdir(), "arkhe-webext-repro-2-"));

  try {
    const pkg1 = await packageWebExtArtifacts({ buildDir: dir1 });
    const pkg2 = await packageWebExtArtifacts({ buildDir: dir2 });

    assert.equal(pkg1.contract_id, HARNESS_CONTRACT_ID);
    assert.equal(
      pkg1.artifacts.chromium.bundle_sha256,
      pkg2.artifacts.chromium.bundle_sha256,
      "Build Chromium MV3 deve ser byte-a-byte reproduzível",
    );
    assert.equal(
      pkg1.artifacts.firefox.bundle_sha256,
      pkg2.artifacts.firefox.bundle_sha256,
      "Build Firefox Gecko deve ser byte-a-byte reproduzível",
    );
    assert.deepEqual(
      pkg1.artifacts.chromium.files,
      pkg2.artifacts.chromium.files,
    );
    assert.deepEqual(pkg1.artifacts.firefox.files, pkg2.artifacts.firefox.files);

    // Status inicial antes de teste real é estritamente SUPPORTED_BY_DOCUMENTATION
    assert.equal(
      pkg1.artifacts.chromium.manifest.x_arkhe_metadata.compatibility_status,
      BROWSER_COMPATIBILITY_STATUS.SUPPORTED_BY_DOCUMENTATION,
    );
    assert.equal(
      pkg1.artifacts.firefox.manifest.x_arkhe_metadata.compatibility_status,
      BROWSER_COMPATIBILITY_STATUS.SUPPORTED_BY_DOCUMENTATION,
    );
    assert.equal(
      pkg1.artifacts.firefox.manifest.browser_specific_settings.gecko.id,
      "arkhe-agi-browser@arkhe.network",
    );
  } finally {
    rmSync(dir1, { recursive: true, force: true });
    rmSync(dir2, { recursive: true, force: true });
  }
});

test("2. Guardas fail-closed de navegação rejeitam drift de navigation_generation e esquemas javascript:/data:", () => {
  const driftDecision = evaluateNavigationDispatch(
    {
      approved_origin: "http://127.0.0.1:4100",
      approved_navigation_generation: 1,
    },
    {
      current_origin: "http://127.0.0.1:4200",
      current_navigation_generation: 2,
    },
  );
  assert.equal(driftDecision.allowed, false);
  assert.equal(
    driftDecision.code,
    HARNESS_REJECTION_CODES.NAVIGATION_GENERATION_DRIFT,
  );
  assert.deepEqual(driftDecision.invariants, [
    HARNESS_INVARIANT_IDS.AB_I03,
    HARNESS_INVARIANT_IDS.AB_I22,
  ]);

  for (const forbiddenUrl of [
    "javascript:alert(1)",
    "  JaVaScRiPt:void(0)",
    "data:text/html,<script>alert(1)</script>",
    "vbscript:msgbox(1)",
    "file:///etc/passwd",
  ]) {
    const schemeDecision = validateNavigationScheme(forbiddenUrl);
    assert.equal(schemeDecision.allowed, false);
    assert.equal(schemeDecision.code, HARNESS_REJECTION_CODES.FORBIDDEN_SCHEME);
  }

  const allowedDecision = validateNavigationScheme("https://arkhe.computer/");
  assert.equal(allowedDecision.allowed, true);
});

test("3. Schema de recibo Ed25519, verificação criptográfica e rejeições fail-closed sem browser", async () => {
  const receipt = issueSignedBrowserEvidenceReceipt({
    browserRuns: {
      chromium: buildSampleBrowserRun("chromium"),
    },
    verifiedAt: "2026-12-29T00:00:00.000Z",
  });

  for (const requiredField of HARNESS_EVIDENCE_SCHEMA.required_top_level_fields) {
    assert.ok(
      requiredField in receipt,
      `Campo obrigatório do schema ausente no recibo: ${requiredField}`,
    );
  }
  assert.equal(receipt.schema_id, HARNESS_SCHEMA_ID);
  assert.equal(receipt.schema_version, HARNESS_SCHEMA_VERSION);
  assert.equal(receipt.contract_id, HARNESS_CONTRACT_ID);
  assert.equal(receipt.signature.algorithm, "Ed25519");
  assert.equal(
    receipt.browser_compatibility_matrix.chromium,
    BROWSER_COMPATIBILITY_STATUS.TESTED,
  );
  assert.equal(
    receipt.browser_compatibility_matrix.firefox,
    BROWSER_COMPATIBILITY_STATUS.SUPPORTED_BY_DOCUMENTATION,
  );
  assert.equal(
    receipt.browser_compatibility_matrix.edge,
    BROWSER_COMPATIBILITY_STATUS.SUPPORTED_BY_DOCUMENTATION,
  );
  assert.equal(
    receipt.browser_compatibility_matrix.opera,
    BROWSER_COMPATIBILITY_STATUS.SUPPORTED_BY_DOCUMENTATION,
  );

  const verified = verifySignedBrowserEvidenceReceipt(receipt);
  assert.equal(verified.valid, true);

  // Promoção de manifesto via recibo mantém Edge/Opera em SUPPORTED_BY_DOCUMENTATION
  // e bloqueia promoção de Firefox (não executado no recibo)
  const buildDir = mkdtempSync(path.join(os.tmpdir(), "arkhe-webext-promo-"));
  try {
    const packaged = await packageWebExtArtifacts({ buildDir });
    const promotedChrome = promoteManifestCompatibilityFromReceipt(
      packaged.artifacts.chromium.manifest,
      receipt,
    );
    assert.equal(
      promotedChrome.x_arkhe_metadata.compatibility_status,
      BROWSER_COMPATIBILITY_STATUS.TESTED_IN_REAL_BROWSER,
    );
    assert.equal(promotedChrome.x_arkhe_metadata.real_browser_verified, true);
    assert.equal(
      promotedChrome.x_arkhe_metadata.browser_compatibility_matrix.edge,
      BROWSER_COMPATIBILITY_STATUS.SUPPORTED_BY_DOCUMENTATION,
    );
    assert.equal(
      promotedChrome.x_arkhe_metadata.browser_compatibility_matrix.opera,
      BROWSER_COMPATIBILITY_STATUS.SUPPORTED_BY_DOCUMENTATION,
    );

    assert.throws(
      () =>
        promoteManifestCompatibilityFromReceipt(
          packaged.artifacts.firefox.manifest,
          receipt,
        ),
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

  // Negativo 3a: campo obrigatório ausente rejeita INVALID_RECEIPT_SCHEMA
  const { receipt_id: _omitted, ...missingFieldReceipt } = receipt;
  assert.throws(
    () => verifySignedBrowserEvidenceReceipt(missingFieldReceipt),
    (err) => {
      assert.ok(err instanceof HarnessEvidenceError);
      assert.equal(err.code, HARNESS_REJECTION_CODES.INVALID_RECEIPT_SCHEMA);
      return true;
    },
  );

  // Negativo 3b: adulteração de 1 byte rejeita EVIDENCE_HASH_MISMATCH
  assert.throws(
    () =>
      verifySignedBrowserEvidenceReceipt({
        ...receipt,
        verified_at: "2099-01-01T00:00:00.000Z",
      }),
    (err) => {
      assert.ok(err instanceof HarnessEvidenceError);
      assert.equal(err.code, HARNESS_REJECTION_CODES.EVIDENCE_HASH_MISMATCH);
      return true;
    },
  );

  // Negativo 3c: assinatura Ed25519 forjada rejeita INVALID_SIGNATURE
  assert.throws(
    () =>
      verifySignedBrowserEvidenceReceipt({
        ...receipt,
        signature: {
          ...receipt.signature,
          signature_base64: Buffer.alloc(64, 0xaa).toString("base64"),
        },
      }),
    (err) => {
      assert.ok(err instanceof HarnessEvidenceError);
      assert.equal(err.code, HARNESS_REJECTION_CODES.INVALID_SIGNATURE);
      return true;
    },
  );

  // Negativo 3d: tentativa de promover Edge ou Opera para TESTED falha fechado
  for (const docOnlyBrowser of ["edge", "opera"]) {
    assert.throws(
      () =>
        verifySignedBrowserEvidenceReceipt({
          ...receipt,
          browser_compatibility_matrix: {
            ...receipt.browser_compatibility_matrix,
            [docOnlyBrowser]: BROWSER_COMPATIBILITY_STATUS.TESTED,
          },
        }),
      (err) => {
        assert.ok(err instanceof HarnessEvidenceError);
        assert.equal(
          err.code,
          HARNESS_REJECTION_CODES.UNVERIFIED_BROWSER_PROMOTION,
        );
        return true;
      },
    );
  }
});

test("4. Adversarial: harness rejeita fail-closed navegadores não suportados (edge, opera, lista vazia)", async () => {
  for (const browsers of [["edge"], ["opera"], []]) {
    await assert.rejects(
      () => runPlaywrightWebExtHarness({ browsers }),
      (err) => {
        assert.ok(err instanceof HarnessExecutionError);
        assert.equal(
          err.code,
          HARNESS_REJECTION_CODES.UNVERIFIED_BROWSER_PROMOTION,
        );
        return true;
      },
    );
  }
});

test("5. Adversarial: harness falha fechado com FAIL_CLOSED:PLAYWRIGHT_UNAVAILABLE quando Playwright não está instalado", async () => {
  const buildDir = mkdtempSync(
    path.join(os.tmpdir(), "arkhe-webext-no-playwright-"),
  );
  try {
    await assert.rejects(
      () =>
        runPlaywrightWebExtHarness({
          browsers: ["chromium"],
          buildDir,
          playwrightModule: "arkhe-nonexistent-playwright-runtime",
        }),
      (err) => {
        assert.ok(err instanceof HarnessExecutionError);
        assert.equal(err.code, HARNESS_REJECTION_CODES.PLAYWRIGHT_UNAVAILABLE);
        return true;
      },
    );
  } finally {
    rmSync(buildDir, { recursive: true, force: true });
  }
});
