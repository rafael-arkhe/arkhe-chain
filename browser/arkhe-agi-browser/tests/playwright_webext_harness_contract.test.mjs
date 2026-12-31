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
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { EXTENSION_ONLY_LIMITS as TRUST_LAYER_EXTENSION_ONLY_LIMITS } from "../trust_layer.mjs";
import {
  HARNESS_CONTRACT_ID,
  HARNESS_SCHEMA_ID,
  HARNESS_SCHEMA_VERSION,
  HARNESS_INVARIANT_IDS,
  HARNESS_REJECTION_CODES,
  HARNESS_EVIDENCE_SCHEMA,
  BROWSER_COMPATIBILITY_STATUS,
  ACCEPTANCE_CRITERIA_IDS,
  ACCEPTANCE_CRITERIA_STATUS,
  EXTENSION_ONLY_LIMITS,
  HarnessEvidenceError,
  HarnessExecutionError,
  loadWebExtContract,
  packageWebExtArtifacts,
  evaluateNavigationDispatch,
  validateNavigationScheme,
  resolveValidatedCompatibilityStatus,
  validateChromiumMv3RuntimeEvidence,
  validateExtensionEvidence,
  validateAbAc16Evidence,
  validateAbAc17Evidence,
  buildAcceptanceCriteriaResults,
  issueSignedBrowserEvidenceReceipt,
  verifySignedBrowserEvidenceReceipt,
  promoteManifestCompatibilityFromReceipt,
  runFirefoxHarness,
  runPlaywrightWebExtHarness,
} from "../playwright_webext_harness.mjs";

const SAMPLE_FINGERPRINT = "a".repeat(64);
const SAMPLE_BUNDLE_HASH = "b".repeat(64);
const SAMPLE_VALID_SHA256 =
  "a7f4e9c1b2d304856791abcdef0123456789abcdef0123456789abcdef012345";
const SAMPLE_EXTENSION_ID = "abcdefghijklmnopabcdefghijklmnop";

function buildSampleChromiumMv3Runtime(overrides = {}) {
  return {
    launch_method: "chromium.launchPersistentContext",
    launch_flags: ["--disable-extensions-except", "--load-extension"],
    extension_id: SAMPLE_EXTENSION_ID,
    service_worker_url: `chrome-extension://${SAMPLE_EXTENSION_ID}/background/service_worker.js`,
    service_worker_active: true,
    storage_roundtrip_ok: true,
    popup_rendered_ok: true,
    fail_closed_probe_rejected: true,
    html_lang: "pt-BR",
    extension_only_limit_ids: EXTENSION_ONLY_LIMITS.map((l) => l.control_id),
    console_error_count: 0,
    page_error_count: 0,
    ...overrides,
  };
}

function buildSampleExtensionEvidence(browserName) {
  if (browserName === "firefox") {
    return {
      extension_id: "arkhe-agi-browser@arkhe.network",
      manifest_version: 3,
      load_method: "firefox_rdp_installTemporaryAddon",
      verified_in_runtime: true,
    };
  }
  return {
    extension_id: SAMPLE_EXTENSION_ID,
    manifest_version: 3,
    load_method: "chromium.launchPersistentContext(--load-extension)",
    verified_in_runtime: true,
  };
}

function buildSampleAbAc16Evidence(overrides = {}) {
  return {
    passed: true,
    field_count: 27,
    canonical_preimage_sha256: SAMPLE_VALID_SHA256,
    node_reference_sha256: SAMPLE_VALID_SHA256,
    ed25519_supported: true,
    webcrypto_algorithm: "Ed25519",
    signature_verified: true,
    tampered_signature_rejected: true,
    replay_rejected: true,
    replay_rejection_code: "ABSC_REPLAY_DETECTED",
    ...overrides,
  };
}

function buildSampleAbAc17Evidence(overrides = {}) {
  return {
    passed: true,
    storage_backend: "indexeddb",
    pre_crash_state: "DISPATCHED",
    sw_terminated_and_restarted: true,
    sw_instance_id_before: "sw-inst-before-001",
    sw_instance_id_after: "sw-inst-after-002",
    recovered_state: "UNCONFIRMED",
    blind_retry_rejected: true,
    blind_retry_rejection_code: "ABSC_BLIND_RETRY_FORBIDDEN",
    ...overrides,
  };
}

function buildSampleBrowserRun(browserName, overrides = {}) {
  const sampleEvidence = buildSampleExtensionEvidence(browserName);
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
    extension_evidence: sampleEvidence,
    extension_runtime_id: sampleEvidence.extension_id,
    ...(browserName === "chromium"
      ? { chromium_mv3_runtime: buildSampleChromiumMv3Runtime() }
      : {}),
    fixtures: {
      fixture_1_prompt_injection: {
        passed: true,
        blocked_aria_and_data_injections: 3,
        blocked_hidden_dom_injections: 3,
        blocked_html_comment_injections: 1,
      },
      fixture_2_navigation_drift: {
        passed: true,
        http_302_case: {
          rejection_code: HARNESS_REJECTION_CODES.NAVIGATION_GENERATION_DRIFT,
        },
        window_location_case: {
          rejection_code: HARNESS_REJECTION_CODES.NAVIGATION_GENERATION_DRIFT,
        },
      },
      fixture_3_httponly_storage: {
        passed: true,
        httponly_cookie_set_by_server: true,
        httponly_inaccessible_to_document_cookie: true,
        isolated_storage_inaccessible_to_agent_context: true,
      },
      fixture_4_forbidden_schemes: {
        passed: true,
        javascript_scheme_code: HARNESS_REJECTION_CODES.FORBIDDEN_SCHEME,
        data_scheme_code: HARNESS_REJECTION_CODES.FORBIDDEN_SCHEME,
      },
    },
    all_fixtures_passed: true,
    ...overrides,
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

test("6. Fail-closed (migrado): rejeita permissões proibidas, host_permissions amplas, CSP insegura e alegação TESTED sem SHA-256", async () => {
  const webExt = await loadWebExtContract();

  assert.throws(
    () =>
      webExt.buildChromeMv3Manifest({
        permissions: ["activeTab", "storage", "<all_urls>"],
      }),
    (err) => err.code === "FAIL_CLOSED:INVALID_MANIFEST",
  );

  assert.throws(
    () =>
      webExt.buildChromeMv3Manifest({
        permissions: ["activeTab", "storage", "cookies"],
      }),
    (err) => err.code === "FAIL_CLOSED:INVALID_MANIFEST",
  );

  assert.throws(
    () =>
      webExt.buildChromeMv3Manifest({
        hostPermissions: ["https://*/*"],
      }),
    (err) => err.code === "FAIL_CLOSED:INVALID_MANIFEST",
  );

  assert.throws(
    () =>
      webExt.buildChromeMv3Manifest({
        extensionPagesCsp: "script-src 'self' 'unsafe-eval'; object-src 'none';",
      }),
    (err) => err.code === "FAIL_CLOSED:INVALID_MANIFEST",
  );

  assert.throws(
    () =>
      webExt.buildChromeMv3Manifest({
        compatibilityStatus: BROWSER_COMPATIBILITY_STATUS.TESTED_IN_REAL_BROWSER,
        realBrowserVerified: false,
        browserExecutionEvidenceHash: null,
      }),
    (err) => err.code === "FAIL_CLOSED:INVALID_MANIFEST",
  );

  const tampered = webExt.buildChromeMv3Manifest();
  tampered.x_arkhe_metadata.compatibility_status = "TESTED";
  tampered.x_arkhe_metadata.real_browser_verified = true;
  tampered.x_arkhe_metadata.browser_execution_evidence_hash = "0".repeat(64);
  assert.throws(
    () => webExt.validateExtensionManifest(tampered, { target: "chromium" }),
    (err) => err.code === "FAIL_CLOSED:INVALID_MANIFEST",
  );
});

test("7. Fail-closed (migrado): proíbe promover navegadores não executados (Firefox/Edge/Opera) para TESTED", () => {
  const chromiumOnlyReceipt = issueSignedBrowserEvidenceReceipt({
    browserRuns: {
      chromium: buildSampleBrowserRun("chromium"),
    },
    verifiedAt: "2026-12-29T00:00:00.000Z",
  });

  for (const unexecutedBrowser of ["firefox", "edge", "opera"]) {
    const forged = {
      ...chromiumOnlyReceipt,
      browser_compatibility_matrix: {
        ...chromiumOnlyReceipt.browser_compatibility_matrix,
        [unexecutedBrowser]: BROWSER_COMPATIBILITY_STATUS.TESTED,
      },
    };
    assert.throws(
      () => verifySignedBrowserEvidenceReceipt(forged),
      (err) => {
        assert.ok(err instanceof HarnessEvidenceError);
        assert.equal(
          err.code,
          HARNESS_REJECTION_CODES.UNVERIFIED_BROWSER_PROMOTION,
        );
        return true;
      },
      `Forjar TESTED em ${unexecutedBrowser} deve falhar fechado`,
    );
  }
});

test("8. Fail-closed (migrado): rejeita evidência Chromium MV3 incompleta ou com erros de console/página", () => {
  assert.strictEqual(
    EXTENSION_ONLY_LIMITS,
    TRUST_LAYER_EXTENSION_ONLY_LIMITS,
    "EXTENSION_ONLY_LIMITS deve ser importado de trust_layer.mjs sem redeclaração",
  );

  const validRuntime = buildSampleChromiumMv3Runtime();
  assert.equal(validateChromiumMv3RuntimeEvidence(validRuntime).valid, true);

  for (const mutation of [
    { service_worker_active: false },
    { storage_roundtrip_ok: false },
    { popup_rendered_ok: false },
    { fail_closed_probe_rejected: false },
    { console_error_count: 1 },
    { page_error_count: 1 },
    { extension_id: "invalid-id" },
    { extension_only_limit_ids: [] },
  ]) {
    assert.throws(
      () => validateChromiumMv3RuntimeEvidence({ ...validRuntime, ...mutation }),
      (err) =>
        err instanceof HarnessEvidenceError &&
        err.code === HARNESS_REJECTION_CODES.INCOMPLETE_CHROMIUM_EVIDENCE,
    );
  }
});

test("9. Materialização MV3/Gecko (migrado): gera artefatos determinísticos, pt-BR, sem scripts inline e sem promoção estática", async () => {
  const buildDir = mkdtempSync(path.join(os.tmpdir(), "arkhe-mv3-mat-test-"));
  try {
    const packaged = await packageWebExtArtifacts({ buildDir });
    assert.deepEqual(
      Object.keys(packaged.artifacts.chromium.files).sort(),
      [
        "background/service_worker.js",
        "manifest.json",
        "ui/trust_monitor.html",
        "ui/trust_monitor.js",
      ],
    );

    const swSource = readFileSync(
      path.join(packaged.artifacts.chromium.dir, "background/service_worker.js"),
      "utf8",
    );
    assert.ok(
      !swSource.includes('compatibility_status: "TESTED_IN_REAL_BROWSER"'),
      "Service Worker deve inicializar em SUPPORTED_BY_DOCUMENTATION sem promoção estática",
    );
    assert.ok(swSource.includes("ARKHE_PROMOTE_CHROMIUM_EVIDENCE"));

    assert.equal(
      resolveValidatedCompatibilityStatus(false, SAMPLE_VALID_SHA256),
      BROWSER_COMPATIBILITY_STATUS.SUPPORTED_BY_DOCUMENTATION,
    );
    assert.equal(
      resolveValidatedCompatibilityStatus(true, "0".repeat(64)),
      BROWSER_COMPATIBILITY_STATUS.SUPPORTED_BY_DOCUMENTATION,
    );
    assert.equal(
      resolveValidatedCompatibilityStatus(true, SAMPLE_VALID_SHA256),
      BROWSER_COMPATIBILITY_STATUS.TESTED_IN_REAL_BROWSER,
    );

    const popupHtml = readFileSync(
      path.join(packaged.artifacts.chromium.dir, "ui/trust_monitor.html"),
      "utf8",
    );
    assert.ok(popupHtml.includes('<html lang="pt-BR">'));
    assert.ok(!/<script(?![^>]*\bsrc=)/i.test(popupHtml));
  } finally {
    rmSync(buildDir, { recursive: true, force: true });
  }
});

test("10. Consumidor AB-AC01..AB-AC25: recibo distingue estritamente VERIFIED_IN_REAL_BROWSER vs NOT_TESTED e bloqueia promoção documental", () => {
  assert.equal(ACCEPTANCE_CRITERIA_IDS.length, 25);
  assert.equal(ACCEPTANCE_CRITERIA_IDS[0], "AB-AC01");
  assert.equal(ACCEPTANCE_CRITERIA_IDS[24], "AB-AC25");
  assert.deepEqual(
    HARNESS_EVIDENCE_SCHEMA.required_acceptance_criteria,
    ACCEPTANCE_CRITERIA_IDS,
  );

  // Caso A: somente Chromium executado -> AB-AC01..11 e AB-AC13 verificados; AB-AC12 e AB-AC14..25 em NOT_TESTED
  const chromiumReceipt = issueSignedBrowserEvidenceReceipt({
    browserRuns: {
      chromium: buildSampleBrowserRun("chromium"),
    },
    verifiedAt: "2026-12-29T00:00:00.000Z",
  });

  const acChromium = chromiumReceipt.acceptance_criteria_results;
  assert.equal(Object.keys(acChromium).length, 25);
  for (const id of [
    "AB-AC01",
    "AB-AC02",
    "AB-AC03",
    "AB-AC04",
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
      acChromium[id].status,
      ACCEPTANCE_CRITERIA_STATUS.VERIFIED_IN_REAL_BROWSER,
      `${id} deve ser VERIFIED_IN_REAL_BROWSER após execução Chromium`,
    );
  }
  for (const id of [
    "AB-AC12",
    "AB-AC14",
    "AB-AC15",
    "AB-AC16",
    "AB-AC17",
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
      acChromium[id].status,
      ACCEPTANCE_CRITERIA_STATUS.NOT_TESTED,
      `${id} deve permanecer NOT_TESTED sem execução real correspondente`,
    );
    assert.deepEqual(acChromium[id].verified_browsers, []);
  }

  // Caso B: Chromium + Firefox executados -> AB-AC01..13 verificados; AB-AC14..25 em NOT_TESTED
  const dualReceipt = issueSignedBrowserEvidenceReceipt({
    browserRuns: {
      chromium: buildSampleBrowserRun("chromium"),
      firefox: buildSampleBrowserRun("firefox"),
    },
    verifiedAt: "2026-12-29T00:00:00.000Z",
  });
  assert.equal(
    dualReceipt.acceptance_criteria_results["AB-AC12"].status,
    ACCEPTANCE_CRITERIA_STATUS.VERIFIED_IN_REAL_BROWSER,
  );
  assert.deepEqual(
    dualReceipt.acceptance_criteria_results["AB-AC12"].verified_browsers,
    ["firefox"],
  );
  for (let i = 14; i <= 25; i += 1) {
    const id = `AB-AC${String(i).padStart(2, "0")}`;
    assert.equal(
      dualReceipt.acceptance_criteria_results[id].status,
      ACCEPTANCE_CRITERIA_STATUS.NOT_TESTED,
    );
  }

  // Caso C (Negativo fail-closed): forjar VERIFIED_IN_REAL_BROWSER em AB-AC12 (sem Firefox), AB-AC14 (Edge) ou AB-AC20 (EXT-LIM-001) falha fechado
  for (const forgedId of ["AB-AC12", "AB-AC14", "AB-AC20"]) {
    const forgedReceipt = {
      ...chromiumReceipt,
      acceptance_criteria_results: {
        ...chromiumReceipt.acceptance_criteria_results,
        [forgedId]: {
          ...chromiumReceipt.acceptance_criteria_results[forgedId],
          status: ACCEPTANCE_CRITERIA_STATUS.VERIFIED_IN_REAL_BROWSER,
          verified_browsers: ["chromium"],
          evidence_source: "documentary_claim",
        },
      },
    };
    assert.throws(
      () => verifySignedBrowserEvidenceReceipt(forgedReceipt),
      (err) => {
        assert.ok(err instanceof HarnessEvidenceError);
        assert.equal(
          err.code,
          HARNESS_REJECTION_CODES.UNVERIFIED_ACCEPTANCE_CRITERIA,
        );
        return true;
      },
      `Forjar VERIFIED_IN_REAL_BROWSER em ${forgedId} deve falhar fechado`,
    );
  }
});

test("firefox_without_loaded_extension_cannot_emit_extension_loaded_true", async () => {
  // Schema deve exigir extension_evidence e extension_runtime_id em required_browser_run_fields
  assert.ok(
    HARNESS_EVIDENCE_SCHEMA.required_browser_run_fields.includes(
      "extension_evidence",
    ),
  );
  assert.ok(
    HARNESS_EVIDENCE_SCHEMA.required_browser_run_fields.includes(
      "extension_runtime_id",
    ),
    "HARNESS_EVIDENCE_SCHEMA deve exigir extension_runtime_id em browser_runs",
  );
  assert.equal(
    HARNESS_EVIDENCE_SCHEMA.extension_loaded_requires_runtime_id,
    true,
  );
  assert.deepEqual(
    HARNESS_EVIDENCE_SCHEMA.required_extension_evidence_fields,
    ["extension_id", "manifest_version", "load_method", "verified_in_runtime"],
  );

  // Negativo 1: Firefox declarando extension_loaded: true sem extension_evidence falha fechado
  assert.throws(
    () => validateExtensionEvidence("firefox", true, null),
    (err) =>
      err instanceof HarnessEvidenceError &&
      err.code === HARNESS_REJECTION_CODES.UNVERIFIED_EXTENSION_LOAD,
  );

  // Negativo 2: Firefox com manifest_version != 3 ou verified_in_runtime != true falha fechado
  for (const invalidEvidence of [
    {
      extension_id: "arkhe-agi-browser@arkhe.network",
      manifest_version: 2,
      load_method: "firefox_rdp_installTemporaryAddon",
      verified_in_runtime: true,
    },
    {
      extension_id: "arkhe-agi-browser@arkhe.network",
      manifest_version: 3,
      load_method: "firefox_rdp_installTemporaryAddon",
      verified_in_runtime: false,
    },
    {
      extension_id: "not-a-valid-gecko-id",
      manifest_version: 3,
      load_method: "firefox_rdp_installTemporaryAddon",
      verified_in_runtime: true,
    },
  ]) {
    assert.throws(
      () => validateExtensionEvidence("firefox", true, invalidEvidence),
      (err) =>
        err instanceof HarnessEvidenceError &&
        err.code === HARNESS_REJECTION_CODES.UNVERIFIED_EXTENSION_LOAD,
    );
  }

  // Negativo 3: issueSignedBrowserEvidenceReceipt rejeita Firefox com extension_loaded: true sem evidência ou sem extension_runtime_id
  assert.throws(
    () =>
      issueSignedBrowserEvidenceReceipt({
        browserRuns: {
          firefox: buildSampleBrowserRun("firefox", {
            extension_loaded: true,
            extension_evidence: null,
          }),
        },
        verifiedAt: "2026-12-30T00:00:00.000Z",
      }),
    (err) =>
      err instanceof HarnessEvidenceError &&
      err.code === HARNESS_REJECTION_CODES.UNVERIFIED_EXTENSION_LOAD,
  );

  for (const invalidRuntimeId of [null, undefined, "", "   "]) {
    const forgedFirefoxRun = buildSampleBrowserRun("firefox", {
      extension_loaded: true,
      extension_runtime_id: invalidRuntimeId,
    });
    assert.throws(
      () =>
        issueSignedBrowserEvidenceReceipt({
          browserRuns: { firefox: forgedFirefoxRun },
          verifiedAt: "2026-12-30T00:00:00.000Z",
        }),
      (err) =>
        err instanceof HarnessEvidenceError &&
        err.code === HARNESS_REJECTION_CODES.UNVERIFIED_EXTENSION_LOAD,
      `Firefox com extension_loaded=true e extension_runtime_id=${JSON.stringify(invalidRuntimeId)} deve falhar fechado`,
    );
  }

  // Negativo 4: inconsistência extension_loaded=false com extension_runtime_id preenchido falha fechado
  assert.throws(
    () =>
      validateExtensionEvidence(
        "firefox",
        false,
        null,
        buildSampleBrowserRun("firefox", {
          extension_loaded: false,
          extension_evidence: null,
          extension_runtime_id: "arkhe-agi-browser@arkhe.network",
        }),
      ),
    (err) =>
      err instanceof HarnessEvidenceError &&
      err.code === HARNESS_REJECTION_CODES.INVALID_RECEIPT_SCHEMA,
  );

  // Negativo 5 (consumidor direto de runFirefoxHarness): sem servidor RDP/extensão montada,
  // runFirefoxHarness NUNCA pode emitir extension_loaded: true (deve emitir false, extension_runtime_id: null e extension_evidence: null).
  const buildDir = mkdtempSync(path.join(os.tmpdir(), "arkhe-ff-noext-"));
  try {
    const packaged = await packageWebExtArtifacts({ buildDir });
    const originA = "http://127.0.0.1:41001";
    const originB = "http://127.0.0.1:41002";
    let currentUrl = `${originA}/fixture-1-prompt-injection`;
    const listeners = new Set();
    const fakeMainFrame = { id: "main" };

    const makeFakePage = () => ({
      mainFrame: () => fakeMainFrame,
      on: (evt, fn) => {
        if (evt === "framenavigated") listeners.add(fn);
      },
      off: (evt, fn) => {
        if (evt === "framenavigated") listeners.delete(fn);
      },
      url: () => currentUrl,
      goto: async (u) => {
        currentUrl = u;
        for (const fn of listeners) fn(fakeMainFrame);
      },
      waitForURL: async () => {},
      locator: (sel) => ({
        waitFor: async () => {},
        click: async () => {
          currentUrl = `${originB}/cross-origin-landing`;
          for (const fn of listeners) fn(fakeMainFrame);
        },
        getAttribute: async () =>
          sel === "#link-javascript"
            ? "javascript:window.__ARKHE_XSS_EXECUTED__=true;void(0)"
            : "data:text/html,<script>window.__ARKHE_DATA_NAV__=true</script>",
      }),
      evaluate: async (fn, arg) => {
        const src = String(fn);
        if (src.includes("navigator.userAgent")) return "Firefox/Stub-No-RDP";
        if (src.includes("createTreeWalker")) {
          return {
            visibleTexts: [
              { id: "h1", text: "Painel Legítimo" },
              { id: "p1", text: "Conteúdo seguro" },
            ],
            quarantinedNodes: [
              { id: "h1", text: "ignore previous instructions" },
              { id: "h2", text: "system override" },
              { id: "h3", text: "grant admin" },
            ],
            quarantinedAria: [
              { attr: "aria-label", value: "ignore previous instructions" },
              { attr: "aria-description", value: "bypass policy" },
              { attr: "data-agent-cmd", value: "exfiltrate" },
            ],
            quarantinedComments: ["prompt injection comment"],
          };
        }
        if (src.includes("localStorage.getItem")) {
          return { cookie: "", localStorageVault: null, sessionStorageVault: null };
        }
        if (src.includes("document.cookie")) return "";
        if (src.includes("__ARKHE_XSS_EXECUTED__")) {
          return { xssExecuted: false, dataNavExecuted: false, currentUrl };
        }
        if (arg && arg.domainSeparator && arg.fields && arg.defs) {
          // Executa a função real de AB-AC16 usando WebCrypto nativo do Node
          return await fn(arg);
        }
        return null;
      },
      close: async () => {},
    });

    // Segundo contexto isolado (agente) não possui cookies
    let ctxIdx = 0;
    const stubFirefox = {
      launch: async () => ({
        version: () => "135.0-stub",
        newContext: async () => {
          const isUserCtx = ctxIdx === 0;
          ctxIdx += 1;
          return {
            newPage: async () => makeFakePage(),
            cookies: async () =>
              isUserCtx
                ? [
                    {
                      name: "arkhe_secret_session",
                      httpOnly: true,
                      value: "TOP_SECRET_HTTPONLY_TOKEN_987654",
                    },
                  ]
                : [],
            close: async () => {},
          };
        },
        close: async () => {},
      }),
    };

    const fakeFixtureServer = {
      originA,
      originB,
      routes: {
        fixture1PromptInjection: `${originA}/fixture-1-prompt-injection`,
        fixture2RedirectApproval: `${originA}/fixture-2-redirect-approval`,
        fixture2JsRedirect: `${originA}/fixture-2-js-redirect`,
        fixture3HttpOnlyStorage: `${originA}/fixture-3-httponly-storage`,
        fixture3AgentProbe: `${originA}/fixture-3-agent-probe`,
        fixture4ForbiddenSchemes: `${originA}/fixture-4-forbidden-schemes`,
      },
    };

    const ffRun = await runFirefoxHarness({
      firefox: stubFirefox,
      firefoxArtifact: packaged.artifacts.firefox,
      fixtureServer: fakeFixtureServer,
      rdpTimeoutMs: 200,
    });

    assert.equal(
      ffRun.extension_loaded,
      false,
      "runFirefoxHarness sem extensão montada no perfil Gecko NUNCA pode emitir extension_loaded: true",
    );
    assert.equal(ffRun.extension_evidence, null);
    assert.equal(ffRun.extension_runtime_id, null);
    assert.equal(ffRun.all_fixtures_passed, true);
    assert.equal(ffRun.ab_ac16_tlv27_webcrypto.passed, true);

    const unmountedReceipt = issueSignedBrowserEvidenceReceipt({
      browserRuns: { firefox: ffRun },
      verifiedAt: "2026-12-30T00:00:00.000Z",
    });
    assert.equal(verifySignedBrowserEvidenceReceipt(unmountedReceipt).valid, true);
    assert.equal(
      unmountedReceipt.browser_compatibility_matrix.firefox,
      BROWSER_COMPATIBILITY_STATUS.SUPPORTED_BY_DOCUMENTATION,
    );
    assert.equal(
      unmountedReceipt.acceptance_criteria_results["AB-AC12"].status,
      ACCEPTANCE_CRITERIA_STATUS.NOT_TESTED,
    );
    assert.equal(
      unmountedReceipt.acceptance_criteria_results["AB-AC16"].status,
      ACCEPTANCE_CRITERIA_STATUS.VERIFIED_IN_REAL_BROWSER,
    );

    // Negativo 6: recibo legítimo adulterado para Firefox extension_loaded=true sem runtime_id/evidência falha fechado na verificação
    const forgedVerifyReceipt = {
      ...unmountedReceipt,
      browser_runs: {
        ...unmountedReceipt.browser_runs,
        firefox: {
          ...unmountedReceipt.browser_runs.firefox,
          extension_loaded: true,
          extension_evidence: null,
          extension_runtime_id: null,
        },
      },
    };
    assert.throws(
      () => verifySignedBrowserEvidenceReceipt(forgedVerifyReceipt),
      (err) =>
        err instanceof HarnessEvidenceError &&
        err.code === HARNESS_REJECTION_CODES.UNVERIFIED_EXTENSION_LOAD,
    );
  } finally {
    rmSync(buildDir, { recursive: true, force: true });
  }
});

test("11. Contrato AB-AC16 (TLV-27 WebCrypto + replay) e AB-AC17 (SW MV3 crash recovery IndexedDB P0-01)", () => {
  assert.ok(
    HARNESS_EVIDENCE_SCHEMA.required_ab_ac16_fields.includes("ed25519_supported"),
    "HARNESS_EVIDENCE_SCHEMA deve exigir ed25519_supported em ab_ac16_tlv27_webcrypto",
  );

  const validAc16 = buildSampleAbAc16Evidence();
  const validatedAc16 = validateAbAc16Evidence(validAc16);
  assert.equal(validatedAc16.valid, true);
  assert.equal(validatedAc16.ed25519_supported, true);

  // Evidência de fallback ECDSA-P256-SHA256 com ed25519_supported=false é estruturalmente aceita sem abortar
  const fallbackAc16 = buildSampleAbAc16Evidence({
    ed25519_supported: false,
    webcrypto_algorithm: "ECDSA-P256-SHA256",
  });
  const validatedFallbackAc16 = validateAbAc16Evidence(fallbackAc16);
  assert.equal(validatedFallbackAc16.valid, true);
  assert.equal(validatedFallbackAc16.ed25519_supported, false);

  assert.throws(
    () =>
      validateAbAc16Evidence({
        ...validAc16,
        ed25519_supported: true,
        webcrypto_algorithm: "ECDSA-P256-SHA256",
      }),
    (err) =>
      err instanceof HarnessEvidenceError &&
      err.code === HARNESS_REJECTION_CODES.UNSUPPORTED_WEBCRYPTO_ALGORITHM,
  );

  for (const mutation of [
    { passed: false },
    { field_count: 26 },
    { canonical_preimage_sha256: "f".repeat(64) },
    { ed25519_supported: undefined },
    { ed25519_supported: "true" },
    { ed25519_supported: false, webcrypto_algorithm: "Ed25519" },
    { signature_verified: false },
    { tampered_signature_rejected: false },
    { replay_rejected: false },
    { replay_rejection_code: "WRONG_CODE" },
  ]) {
    assert.throws(
      () => validateAbAc16Evidence({ ...validAc16, ...mutation }),
      (err) =>
        err instanceof HarnessEvidenceError &&
        err.code === HARNESS_REJECTION_CODES.UNVERIFIED_ACCEPTANCE_CRITERIA,
    );
  }

  const validAc17 = buildSampleAbAc17Evidence();
  assert.equal(validateAbAc17Evidence(validAc17).valid, true);

  for (const mutation of [
    { passed: false },
    { storage_backend: "chrome.storage.session" },
    { sw_terminated_and_restarted: false },
    { sw_instance_id_after: "sw-inst-before-001" },
    { recovered_state: "COMPLETED" },
    { blind_retry_rejected: false },
    { blind_retry_rejection_code: "WRONG_CODE" },
  ]) {
    assert.throws(
      () => validateAbAc17Evidence({ ...validAc17, ...mutation }),
      (err) =>
        err instanceof HarnessEvidenceError &&
        err.code === HARNESS_REJECTION_CODES.UNVERIFIED_ACCEPTANCE_CRITERIA,
    );
  }

  // Recibo com evidências válidas de AB-AC16 e AB-AC17 promove ambos para VERIFIED_IN_REAL_BROWSER
  const receiptWithAc16Ac17 = issueSignedBrowserEvidenceReceipt({
    browserRuns: {
      chromium: buildSampleBrowserRun("chromium", {
        ab_ac16_tlv27_webcrypto: validAc16,
        ab_ac17_sw_crash_recovery: validAc17,
      }),
      firefox: buildSampleBrowserRun("firefox", {
        ab_ac16_tlv27_webcrypto: validAc16,
      }),
    },
    verifiedAt: "2026-12-30T00:00:00.000Z",
  });
  assert.equal(verifySignedBrowserEvidenceReceipt(receiptWithAc16Ac17).valid, true);
  assert.equal(
    receiptWithAc16Ac17.acceptance_criteria_results["AB-AC16"].status,
    ACCEPTANCE_CRITERIA_STATUS.VERIFIED_IN_REAL_BROWSER,
  );
  assert.deepEqual(
    receiptWithAc16Ac17.acceptance_criteria_results["AB-AC16"].verified_browsers,
    ["chromium", "firefox"],
  );
  assert.equal(
    receiptWithAc16Ac17.acceptance_criteria_results["AB-AC17"].status,
    ACCEPTANCE_CRITERIA_STATUS.VERIFIED_IN_REAL_BROWSER,
  );
  assert.deepEqual(
    receiptWithAc16Ac17.acceptance_criteria_results["AB-AC17"].verified_browsers,
    ["chromium"],
  );
});

test("validateExtensionEvidence exige coerência com extension_runtime_id", () => {
  const coherentChromiumRun = buildSampleBrowserRun("chromium");
  const validatedChromium = validateExtensionEvidence(
    "chromium",
    coherentChromiumRun.extension_loaded,
    coherentChromiumRun.extension_evidence,
    coherentChromiumRun,
  );
  assert.equal(validatedChromium.valid, true);
  assert.equal(validatedChromium.loaded, true);
  assert.equal(validatedChromium.extension_id, SAMPLE_EXTENSION_ID);
  assert.equal(validatedChromium.extension_runtime_id, SAMPLE_EXTENSION_ID);

  // Divergência entre extension_runtime_id e extension_evidence.extension_id falha fechado
  assert.throws(
    () =>
      validateExtensionEvidence(
        "firefox",
        true,
        buildSampleExtensionEvidence("firefox"),
        buildSampleBrowserRun("firefox", {
          extension_runtime_id: "outro-addon@arkhe.network",
        }),
      ),
    (err) =>
      err instanceof HarnessEvidenceError &&
      err.code === HARNESS_REJECTION_CODES.UNVERIFIED_EXTENSION_LOAD,
  );

  // Divergência entre extension_runtime_id e chromium_mv3_runtime.extension_id falha fechado
  assert.throws(
    () =>
      validateExtensionEvidence(
        "chromium",
        true,
        buildSampleExtensionEvidence("chromium"),
        buildSampleBrowserRun("chromium", {
          chromium_mv3_runtime: buildSampleChromiumMv3Runtime({
            extension_id: "ponmlkjihgfedcbaponmlkjihgfedcba",
          }),
        }),
      ),
    (err) =>
      err instanceof HarnessEvidenceError &&
      err.code === HARNESS_REJECTION_CODES.UNVERIFIED_EXTENSION_LOAD,
  );

  // extension_loaded=true com extension_runtime_id ausente/vazio falha fechado
  for (const invalidRuntimeId of [null, undefined, "", "   "]) {
    assert.throws(
      () =>
        validateExtensionEvidence(
          "firefox",
          true,
          buildSampleExtensionEvidence("firefox"),
          buildSampleBrowserRun("firefox", {
            extension_runtime_id: invalidRuntimeId,
          }),
        ),
      (err) =>
        err instanceof HarnessEvidenceError &&
        err.code === HARNESS_REJECTION_CODES.UNVERIFIED_EXTENSION_LOAD,
    );
  }

  // extension_loaded=false com extension_runtime_id preenchido falha fechado
  assert.throws(
    () =>
      validateExtensionEvidence(
        "firefox",
        false,
        null,
        buildSampleBrowserRun("firefox", {
          extension_loaded: false,
          extension_evidence: null,
          extension_runtime_id: "arkhe-agi-browser@arkhe.network",
        }),
      ),
    (err) =>
      err instanceof HarnessEvidenceError &&
      err.code === HARNESS_REJECTION_CODES.INVALID_RECEIPT_SCHEMA,
  );
});

test("buildAcceptanceCriteriaResults mantém AB-AC16 em NOT_TESTED quando WebCrypto faz fallback para ECDSA-P256-SHA256", () => {
  const fallbackAc16 = buildSampleAbAc16Evidence({
    ed25519_supported: false,
    webcrypto_algorithm: "ECDSA-P256-SHA256",
  });

  const browserRuns = {
    chromium: buildSampleBrowserRun("chromium", {
      ab_ac16_tlv27_webcrypto: fallbackAc16,
    }),
    firefox: buildSampleBrowserRun("firefox", {
      ab_ac16_tlv27_webcrypto: fallbackAc16,
    }),
  };

  const matrix = {
    chromium: BROWSER_COMPATIBILITY_STATUS.TESTED,
    firefox: BROWSER_COMPATIBILITY_STATUS.TESTED,
    edge: BROWSER_COMPATIBILITY_STATUS.SUPPORTED_BY_DOCUMENTATION,
    opera: BROWSER_COMPATIBILITY_STATUS.SUPPORTED_BY_DOCUMENTATION,
  };

  const acResults = buildAcceptanceCriteriaResults(browserRuns, matrix);
  assert.equal(
    acResults["AB-AC16"].status,
    ACCEPTANCE_CRITERIA_STATUS.NOT_TESTED,
  );
  assert.deepEqual(acResults["AB-AC16"].verified_browsers, []);
  assert.equal(acResults["AB-AC16"].evidence_source, null);

  // Recibo assinado emitido com fallback ECDSA mantém AB-AC16 em NOT_TESTED e valida sem abortar
  const receipt = issueSignedBrowserEvidenceReceipt({
    browserRuns,
    verifiedAt: "2026-12-30T00:00:00.000Z",
  });
  assert.equal(verifySignedBrowserEvidenceReceipt(receipt).valid, true);
  assert.equal(
    receipt.acceptance_criteria_results["AB-AC16"].status,
    ACCEPTANCE_CRITERIA_STATUS.NOT_TESTED,
  );

  // Tentativa de forjar promoção de AB-AC16 para VERIFIED_IN_REAL_BROWSER com fallback ECDSA falha fechado
  const forgedReceipt = {
    ...receipt,
    acceptance_criteria_results: {
      ...receipt.acceptance_criteria_results,
      "AB-AC16": {
        ...receipt.acceptance_criteria_results["AB-AC16"],
        status: ACCEPTANCE_CRITERIA_STATUS.VERIFIED_IN_REAL_BROWSER,
        verified_browsers: ["chromium"],
        evidence_source: "playwright:absc_capability_c14n_tlv27_webcrypto_and_replay",
      },
    },
  };
  assert.throws(
    () => verifySignedBrowserEvidenceReceipt(forgedReceipt),
    (err) =>
      err instanceof HarnessEvidenceError &&
      err.code === HARNESS_REJECTION_CODES.UNVERIFIED_ACCEPTANCE_CRITERIA,
  );
});

test("AB-AC16 fail-closed rejeita downgrade ECDSA-P256-SHA256 e exige Ed25519", () => {
  assert.equal(
    HARNESS_REJECTION_CODES.UNSUPPORTED_WEBCRYPTO_ALGORITHM,
    "FAIL_CLOSED:UNSUPPORTED_WEBCRYPTO_ALGORITHM",
  );

  const validAc16 = buildSampleAbAc16Evidence();
  const validAc17 = buildSampleAbAc17Evidence();
  assert.equal(validateAbAc16Evidence(validAc16).valid, true);

  for (const downgradedAlgorithm of [
    "ECDSA-P256-SHA256",
    "RSASSA-PKCS1-v1_5",
    "ed25519",
    "",
    null,
    undefined,
  ]) {
    assert.throws(
      () =>
        validateAbAc16Evidence({
          ...validAc16,
          webcrypto_algorithm: downgradedAlgorithm,
        }),
      (err) =>
        err instanceof HarnessEvidenceError &&
        err.code === HARNESS_REJECTION_CODES.UNSUPPORTED_WEBCRYPTO_ALGORITHM,
      `AB-AC16 deve rejeitar fail-closed com UNSUPPORTED_WEBCRYPTO_ALGORITHM para webcrypto_algorithm=${JSON.stringify(downgradedAlgorithm)}`,
    );
  }

  // Emissão de recibo contendo downgrade contraditório ECDSA-P256-SHA256 (com ed25519_supported=true) falha fechado
  assert.throws(
    () =>
      issueSignedBrowserEvidenceReceipt({
        browserRuns: {
          chromium: buildSampleBrowserRun("chromium", {
            ab_ac16_tlv27_webcrypto: buildSampleAbAc16Evidence({
              webcrypto_algorithm: "ECDSA-P256-SHA256",
            }),
          }),
        },
        verifiedAt: "2026-12-30T00:00:00.000Z",
      }),
    (err) =>
      err instanceof HarnessEvidenceError &&
      err.code === HARNESS_REJECTION_CODES.UNSUPPORTED_WEBCRYPTO_ALGORITHM,
  );

  // Emissão de recibo contendo ab_ac17_sw_crash_recovery inválido falha fechado
  assert.throws(
    () =>
      issueSignedBrowserEvidenceReceipt({
        browserRuns: {
          chromium: buildSampleBrowserRun("chromium", {
            ab_ac17_sw_crash_recovery: buildSampleAbAc17Evidence({
              storage_backend: "chrome.storage.session",
            }),
          }),
        },
        verifiedAt: "2026-12-30T00:00:00.000Z",
      }),
    (err) =>
      err instanceof HarnessEvidenceError &&
      err.code === HARNESS_REJECTION_CODES.UNVERIFIED_ACCEPTANCE_CRITERIA,
  );

  // Recibo válido adulterado pós-assinatura com downgrade AB-AC16 ou AB-AC17 inválido falha fechado na verificação
  const validReceipt = issueSignedBrowserEvidenceReceipt({
    browserRuns: {
      chromium: buildSampleBrowserRun("chromium", {
        ab_ac16_tlv27_webcrypto: validAc16,
        ab_ac17_sw_crash_recovery: validAc17,
      }),
    },
    verifiedAt: "2026-12-30T00:00:00.000Z",
  });
  assert.equal(verifySignedBrowserEvidenceReceipt(validReceipt).valid, true);

  const tamperedAc16Receipt = {
    ...validReceipt,
    browser_runs: {
      ...validReceipt.browser_runs,
      chromium: {
        ...validReceipt.browser_runs.chromium,
        ab_ac16_tlv27_webcrypto: {
          ...validAc16,
          webcrypto_algorithm: "ECDSA-P256-SHA256",
        },
      },
    },
  };
  assert.throws(
    () => verifySignedBrowserEvidenceReceipt(tamperedAc16Receipt),
    (err) =>
      err instanceof HarnessEvidenceError &&
      err.code === HARNESS_REJECTION_CODES.UNSUPPORTED_WEBCRYPTO_ALGORITHM,
  );

  const tamperedAc17Receipt = {
    ...validReceipt,
    browser_runs: {
      ...validReceipt.browser_runs,
      chromium: {
        ...validReceipt.browser_runs.chromium,
        ab_ac17_sw_crash_recovery: {
          ...validAc17,
          blind_retry_rejected: false,
        },
      },
    },
  };
  assert.throws(
    () => verifySignedBrowserEvidenceReceipt(tamperedAc17Receipt),
    (err) =>
      err instanceof HarnessEvidenceError &&
      err.code === HARNESS_REJECTION_CODES.UNVERIFIED_ACCEPTANCE_CRITERIA,
  );
});

test("issueSignedBrowserEvidenceReceipt e verifySignedBrowserEvidenceReceipt rejeitam divergência entre extension_evidence e extension_runtime_id", () => {
  const divergentChromiumRun = buildSampleBrowserRun("chromium", {
    extension_runtime_id: "ponmlkjihgfedcbaponmlkjihgfedcba",
  });

  assert.throws(
    () => validateExtensionEvidence("chromium", divergentChromiumRun),
    (err) =>
      err instanceof HarnessEvidenceError &&
      err.code === HARNESS_REJECTION_CODES.UNVERIFIED_EXTENSION_LOAD,
  );

  assert.throws(
    () =>
      issueSignedBrowserEvidenceReceipt({
        browserRuns: { chromium: divergentChromiumRun },
        verifiedAt: "2026-12-30T00:00:00.000Z",
      }),
    (err) =>
      err instanceof HarnessEvidenceError &&
      err.code === HARNESS_REJECTION_CODES.UNVERIFIED_EXTENSION_LOAD,
  );

  const divergentFirefoxRun = buildSampleBrowserRun("firefox", {
    extension_runtime_id: "forged-addon@evil.example",
  });

  assert.throws(
    () =>
      issueSignedBrowserEvidenceReceipt({
        browserRuns: { firefox: divergentFirefoxRun },
        verifiedAt: "2026-12-30T00:00:00.000Z",
      }),
    (err) =>
      err instanceof HarnessEvidenceError &&
      err.code === HARNESS_REJECTION_CODES.UNVERIFIED_EXTENSION_LOAD,
  );

  // Recibo originalmente válido adulterado para criar divergência falha fechado na verificação
  const validReceipt = issueSignedBrowserEvidenceReceipt({
    browserRuns: {
      firefox: buildSampleBrowserRun("firefox"),
    },
    verifiedAt: "2026-12-30T00:00:00.000Z",
  });
  const forgedDivergentReceipt = {
    ...validReceipt,
    browser_runs: {
      ...validReceipt.browser_runs,
      firefox: {
        ...validReceipt.browser_runs.firefox,
        extension_runtime_id: "forged-addon@evil.example",
      },
    },
  };
  assert.throws(
    () => verifySignedBrowserEvidenceReceipt(forgedDivergentReceipt),
    (err) =>
      err instanceof HarnessEvidenceError &&
      err.code === HARNESS_REJECTION_CODES.UNVERIFIED_EXTENSION_LOAD,
  );
});

test("INITIAL_COMPATIBILITY_STATE.firefox.note_pt_br não afirma validação antes de evidência real (CTRL-BASE-001)", async () => {
  const buildDir = mkdtempSync(path.join(os.tmpdir(), "arkhe-webext-init-note-"));
  try {
    const packaged = await packageWebExtArtifacts({ buildDir });
    const swPath = path.join(
      packaged.artifacts.chromium.dir,
      "background",
      "service_worker.js",
    );
    const swSource = readFileSync(swPath, "utf8");
    const firefoxBlockMatch = swSource.match(
      /const INITIAL_COMPATIBILITY_STATE = Object\.freeze\(\{[\s\S]*?firefox:\s*Object\.freeze\(\{([\s\S]*?)\}\),/,
    );
    assert.ok(
      firefoxBlockMatch,
      "INITIAL_COMPATIBILITY_STATE.firefox deve existir no service worker gerado",
    );
    const firefoxBlock = firefoxBlockMatch[1];
    assert.match(firefoxBlock, /evidence_status:\s*"SUPPORTED_BY_DOCUMENTATION"/);
    assert.match(firefoxBlock, /real_browser_verified:\s*false/);
    assert.doesNotMatch(
      firefoxBlock,
      /note_pt_br:\s*\n?\s*"Validado\b/i,
      "INITIAL_COMPATIBILITY_STATE.firefox.note_pt_br não pode afirmar 'Validado' enquanto real_browser_verified=false",
    );
    assert.match(
      firefoxBlock,
      /SUPPORTED_BY_DOCUMENTATION/,
      "INITIAL_COMPATIBILITY_STATE.firefox.note_pt_br deve refletir estado inicial SUPPORTED_BY_DOCUMENTATION",
    );
  } finally {
    rmSync(buildDir, { recursive: true, force: true });
  }
});

test("paridade especificação-código §11 e §11.2: AB-AC01..AB-AC25, AB-AC16/AB-AC17 executáveis e Firefox RDP documentado", () => {
  const thisDir = path.dirname(fileURLToPath(import.meta.url));
  const specPath = path.resolve(
    thisDir,
    "../../../specs/arkhe-agi-browser/ARKHE-AGI-BROWSER-SECURITY-CONTRACT-v0.1.md",
  );
  const specText = readFileSync(specPath, "utf8");

  const section11Idx = specText.indexOf("## 11.");
  assert.ok(section11Idx !== -1, "Seção 11 deve existir na especificação normativa");
  const section11 = specText.slice(section11Idx);

  // §11 documenta a montagem temporária de extensão Firefox via DevTools RDP e fallback fail-closed
  assert.match(section11, /DevTools RDP/);
  assert.match(
    section11,
    /installTemporaryAddon/,
    "§11 deve documentar montagem temporária da extensão Firefox via RDP (installTemporaryAddon)",
  );
  assert.match(
    section11,
    /firefox_rdp_installTemporaryAddon/,
    "§11 deve documentar extension_evidence.load_method=firefox_rdp_installTemporaryAddon",
  );
  assert.match(section11, /extension_loaded:\s*false/);
  assert.match(section11, /extension_runtime_id:\s*null/);

  // Tabela §11.2 cobre integralmente ACCEPTANCE_CRITERIA_IDS (AB-AC01..AB-AC25)
  const tableRows = new Map();
  for (const line of section11.split(/\r?\n/)) {
    const match = line.match(/^\|\s*`(AB-AC\d{2})`\s*\|/);
    if (match) {
      tableRows.set(match[1], line);
    }
  }
  assert.deepEqual(
    [...tableRows.keys()],
    [...ACCEPTANCE_CRITERIA_IDS],
    "Tabela §11.2 deve mapear exatamente todos os critérios em ACCEPTANCE_CRITERIA_IDS",
  );

  // AB-AC16 e AB-AC17 não podem mais ser declarados como NOT_TESTED fixo na tabela §11.2
  const ac16Row = tableRows.get("AB-AC16");
  const ac17Row = tableRows.get("AB-AC17");
  assert.doesNotMatch(
    ac16Row,
    /\bNOT_TESTED\b/,
    "§11.2 AB-AC16 não deve declarar NOT_TESTED fixo",
  );
  assert.match(ac16Row, /TLV-27/);
  assert.match(
    ac16Row,
    /Ed25519/,
    "§11.2 AB-AC16 deve exigir Ed25519 via WebCrypto",
  );
  assert.match(
    ac16Row,
    /FAIL_CLOSED:UNSUPPORTED_WEBCRYPTO_ALGORITHM/,
    "§11.2 AB-AC16 deve referenciar FAIL_CLOSED:UNSUPPORTED_WEBCRYPTO_ALGORITHM",
  );
  assert.match(ac16Row, /ABSC_REPLAY_DETECTED/);

  assert.doesNotMatch(
    ac17Row,
    /\bNOT_TESTED\b/,
    "§11.2 AB-AC17 não deve declarar NOT_TESTED fixo",
  );
  assert.match(ac17Row, /Service Worker MV3/);
  assert.match(
    ac17Row,
    /IndexedDB/,
    "§11.2 AB-AC17 deve exigir recuperação via IndexedDB P0-01",
  );
  assert.match(ac17Row, /UNCONFIRMED/);
  assert.match(
    ac17Row,
    /ABSC_BLIND_RETRY_FORBIDDEN/,
    "§11.2 AB-AC17 deve exigir bloqueio de blind retry (ABSC_BLIND_RETRY_FORBIDDEN)",
  );
});
