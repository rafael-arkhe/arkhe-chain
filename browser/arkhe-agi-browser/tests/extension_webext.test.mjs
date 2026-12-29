/**
 * Suíte de testes consumidores e adversariais para:
 *   browser/arkhe-agi-browser/extension_webext.mjs
 *
 * Contratos verificados:
 * - ARKHE-AGI-BROWSER-SECURITY-CONTRACT-v0.1
 * - CTRL-BASE-001 (Documentary-to-Enforcement Separation)
 * - CTRL-I02..I04 (Evidência SHA-256 e bloqueio de verificação documental/mock/estática)
 * - CTRL-I08 (Trust Monitor UI — contagens separadas, badges pt-BR e proteção anti-XSS)
 *
 * Execução:
 *   node --test browser/arkhe-agi-browser/tests/extension_webext.test.mjs
 */

import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";

import {
  CONTRACT_ID,
  BASE_CONTROL_ID,
  TRUST_MONITOR_CONTROL_ID,
  COMPATIBILITY_STATUS,
  CONTROL_STATE,
  TRUST_MONITOR_BUCKET,
  AUDIT_STATE,
  EXECUTION_MODE,
  MINIMAL_EXTENSION_PERMISSIONS,
  EXTENSION_ONLY_LIMIT_IDS,
  ManifestValidationError,
  ExtensionScopeViolationError,
  TrustMonitorValidationError,
  buildChromeMv3Manifest,
  buildFirefoxWebExtManifest,
  validateExtensionManifest,
  getExtensionOnlyLimits,
  assertExtensionScopeTruth,
  validateControlRecordEvidence,
  buildTrustMonitorSnapshot,
  renderTrustMonitorHtml,
} from "../extension_webext.mjs";

const VALID_EVIDENCE_HASH = createHash("sha256")
  .update("arkhe-runtime-browser-evidence-v0.1")
  .digest("hex");

test("1. Manifestos WebExtensions MV3 (Chrome/Edge/Opera e Firefox Gecko) respeitam permissões mínimas e status documental", () => {
  const chromeManifest = buildChromeMv3Manifest();
  assert.equal(chromeManifest.manifest_version, 3);
  assert.deepEqual(chromeManifest.permissions, [...MINIMAL_EXTENSION_PERMISSIONS]);
  assert.deepEqual(chromeManifest.host_permissions, []);
  assert.equal(
    chromeManifest.background.service_worker,
    "background/service_worker.js",
  );
  assert.equal(
    chromeManifest.x_arkhe_metadata.compatibility_status,
    COMPATIBILITY_STATUS.SUPPORTED_BY_DOCUMENTATION,
  );
  assert.equal(chromeManifest.x_arkhe_metadata.contract_id, CONTRACT_ID);
  assert.deepEqual(chromeManifest.x_arkhe_metadata.supported_browsers, [
    "chrome",
    "edge",
    "opera",
  ]);

  const chromeValidation = validateExtensionManifest(chromeManifest, {
    target: "chromium",
  });
  assert.equal(chromeValidation.valid, true);
  assert.equal(
    chromeValidation.compatibility_status,
    "SUPPORTED_BY_DOCUMENTATION",
  );

  const firefoxManifest = buildFirefoxWebExtManifest();
  assert.equal(firefoxManifest.manifest_version, 3);
  assert.deepEqual(firefoxManifest.permissions, [...MINIMAL_EXTENSION_PERMISSIONS]);
  assert.equal(
    firefoxManifest.browser_specific_settings.gecko.id,
    "arkhe-agi-browser@arkhe.network",
  );
  assert.ok(firefoxManifest.browser_specific_settings.gecko.strict_min_version);
  assert.ok(Array.isArray(firefoxManifest.background.scripts));
  assert.equal(
    firefoxManifest.background.scripts[0],
    "background/service_worker.js",
  );
  assert.equal(
    firefoxManifest.x_arkhe_metadata.compatibility_status,
    COMPATIBILITY_STATUS.SUPPORTED_BY_DOCUMENTATION,
  );

  const firefoxValidation = validateExtensionManifest(firefoxManifest, {
    target: "firefox",
  });
  assert.equal(firefoxValidation.valid, true);
  assert.equal(firefoxValidation.target, "firefox");
});

test("2. Adversarial: rejeita fail-closed permissões amplas/perigosas (<all_urls>, cookies, debugger, wildcards) e CSP inseguro", () => {
  for (const forbiddenPerm of [
    "<all_urls>",
    "cookies",
    "debugger",
    "*://*/*",
    "https://*/*",
    "nativeMessaging",
  ]) {
    assert.throws(
      () =>
        buildChromeMv3Manifest({
          permissions: ["activeTab", "storage", forbiddenPerm],
        }),
      (err) => {
        assert.ok(err instanceof ManifestValidationError);
        assert.equal(err.code, "FAIL_CLOSED:INVALID_MANIFEST");
        return true;
      },
      `Deveria rejeitar permissão proibida: ${forbiddenPerm}`,
    );
  }

  assert.throws(
    () =>
      buildFirefoxWebExtManifest({
        hostPermissions: ["<all_urls>"],
      }),
    ManifestValidationError,
  );

  assert.throws(
    () =>
      buildChromeMv3Manifest({
        extensionPagesCsp: "script-src 'self' 'unsafe-eval';",
      }),
    ManifestValidationError,
  );
});

test("3. Adversarial: nunca permite compatibility_status TESTED sem evidência verificada de execução em navegador real", () => {
  assert.throws(
    () =>
      buildChromeMv3Manifest({
        compatibilityStatus: "TESTED",
      }),
    ManifestValidationError,
  );

  assert.throws(
    () =>
      buildFirefoxWebExtManifest({
        compatibilityStatus: COMPATIBILITY_STATUS.TESTED_IN_REAL_BROWSER,
        realBrowserVerified: true,
        browserExecutionEvidenceHash: "not-a-valid-sha256",
      }),
    ManifestValidationError,
  );

  // Com evidência SHA-256 válida e realBrowserVerified=true, permite TESTED_IN_REAL_BROWSER
  const verifiedManifest = buildChromeMv3Manifest({
    compatibilityStatus: COMPATIBILITY_STATUS.TESTED_IN_REAL_BROWSER,
    realBrowserVerified: true,
    browserExecutionEvidenceHash: VALID_EVIDENCE_HASH,
  });
  assert.equal(
    verifiedManifest.x_arkhe_metadata.compatibility_status,
    COMPATIBILITY_STATUS.TESTED_IN_REAL_BROWSER,
  );
});

test("4. CTRL-BASE-001: getExtensionOnlyLimits retorna exatamente 6 limites travados em NOT_ENFORCEABLE_IN_SCOPE e EXTERNAL_DEPENDENCY", () => {
  const limits = getExtensionOnlyLimits();
  assert.equal(limits.length, 6);
  assert.deepEqual(
    limits.map((l) => l.control_id),
    [...EXTENSION_ONLY_LIMIT_IDS],
  );

  for (const limit of limits) {
    assert.equal(limit.control_state, CONTROL_STATE.NOT_ENFORCEABLE_IN_SCOPE);
    assert.equal(limit.audit_state, AUDIT_STATE.EXTERNAL_DEPENDENCY);
    assert.equal(limit.scope_mode, EXECUTION_MODE.EXTENSION_ONLY);
    assert.equal(limit.normative_ref, BASE_CONTROL_ID);
    assert.equal(limit.evidence_hash, null);
    assert.ok(limit.title_pt_br.length > 5);
    assert.ok(limit.external_dependency_pt_br.length > 5);
  }

  const check = assertExtensionScopeTruth(limits);
  assert.equal(check.ok, true);
  assert.equal(check.checked_count, 6);
});

test("5. Adversarial CTRL-BASE-001: assertExtensionScopeTruth rejeita fail-closed qualquer promoção dos 6 limites em extension_only", () => {
  const limits = getExtensionOnlyLimits();

  for (const limit of limits) {
    const promotedToEnforced = {
      ...limit,
      control_state: CONTROL_STATE.ENFORCED_VERIFIED,
      audit_state: "VERIFIED_RUNTIME",
      evidence_hash: VALID_EVIDENCE_HASH,
      verification_method: "RUNTIME_E2E_VERIFIED",
    };

    assert.throws(
      () => assertExtensionScopeTruth([promotedToEnforced]),
      (err) => {
        assert.ok(err instanceof ExtensionScopeViolationError);
        assert.equal(err.code, "FAIL_CLOSED:EXTENSION_SCOPE_VIOLATION");
        return true;
      },
      `Deveria bloquear promoção de ${limit.control_id} para ENFORCED_VERIFIED`,
    );

    const forgedAuditState = {
      ...limit,
      audit_state: AUDIT_STATE.NOT_APPLICABLE,
    };
    assert.throws(
      () => assertExtensionScopeTruth([forgedAuditState]),
      ExtensionScopeViolationError,
    );
  }

  // Tentativa de bypass renomeando control_id mas mantendo a categoria protegida
  assert.throws(
    () =>
      assertExtensionScopeTruth([
        {
          control_id: "CTRL-FORGED-99",
          category: "hardware_hsm_custody",
          control_state: CONTROL_STATE.ENFORCED_VERIFIED,
          audit_state: "VERIFIED_RUNTIME",
        },
      ]),
    ExtensionScopeViolationError,
  );
});

test("6. CTRL-I02..I04: rejeita fail-closed ENFORCED_VERIFIED sem SHA-256 válido ou com verificação documental/mock/estática", () => {
  // Sem evidence_hash
  assert.throws(
    () =>
      validateControlRecordEvidence({
        control_id: "CTRL-DOM-01",
        title_pt_br: "Sanitização de DOM",
        control_state: CONTROL_STATE.ENFORCED_VERIFIED,
        verification_method: "RUNTIME_E2E_VERIFIED",
      }),
    (err) => {
      assert.ok(err instanceof TrustMonitorValidationError);
      assert.equal(err.code, "FAIL_CLOSED:MISSING_OR_INVALID_EVIDENCE_HASH");
      return true;
    },
  );

  // Hash todo zerado (dummy)
  assert.throws(
    () =>
      validateControlRecordEvidence({
        control_id: "CTRL-DOM-02",
        title_pt_br: "Hash zerado",
        control_state: CONTROL_STATE.ENFORCED_VERIFIED,
        evidence_hash: "0".repeat(64),
        verification_method: "RUNTIME_E2E_VERIFIED",
      }),
    TrustMonitorValidationError,
  );

  // Métodos proibidos: documental, mock, estático
  for (const forbiddenMethod of [
    "DOCUMENTARY",
    "DOCUMENTARY_ONLY",
    "MOCK",
    "MOCKED",
    "STATIC",
    "STATIC_ANALYSIS",
    "SELF_ATTESTED",
    "manual_claim",
  ]) {
    assert.throws(
      () =>
        buildTrustMonitorSnapshot([
          {
            control_id: "CTRL-DOM-03",
            title_pt_br: "Controle com método inválido",
            control_state: CONTROL_STATE.ENFORCED_VERIFIED,
            evidence_hash: VALID_EVIDENCE_HASH,
            verification_method: forbiddenMethod,
          },
        ]),
      (err) => {
        assert.ok(err instanceof TrustMonitorValidationError);
        assert.equal(err.code, "FAIL_CLOSED:FORBIDDEN_VERIFICATION_METHOD");
        return true;
      },
      `Deveria rejeitar verification_method=${forbiddenMethod}`,
    );
  }
});

test("7. CTRL-I08: buildTrustMonitorSnapshot separa estritamente counts, gera badges em pt-BR e proíbe agregação mista", () => {
  const records = [
    {
      control_id: "CTRL-WEB-01",
      title_pt_br: "Validação de permissões mínimas MV3",
      description_pt_br: "Garante activeTab e storage sem <all_urls>.",
      control_state: CONTROL_STATE.ENFORCED_VERIFIED,
      audit_state: "VERIFIED_RUNTIME",
      evidence_hash: VALID_EVIDENCE_HASH,
      verification_method: "RUNTIME_E2E_VERIFIED",
    },
    {
      control_id: "CTRL-WEB-02",
      title_pt_br: "Quarentena de abas suspeitas",
      description_pt_br: "Implementada localmente, aguardando teste E2E.",
      control_state: CONTROL_STATE.IMPLEMENTED_UNVERIFIED,
    },
    {
      control_id: "CTRL-WEB-03",
      title_pt_br: "Atestação remota de políticas",
      description_pt_br: "Especificada na arquitetura v0.1.",
      control_state: CONTROL_STATE.SPECIFIED,
    },
    {
      control_id: "CTRL-WEB-04",
      title_pt_br: "Isolamento avançado de contexto",
      description_pt_br: "Planejado para fase seguinte.",
      control_state: CONTROL_STATE.PLANNED,
    },
  ];

  const snapshot = buildTrustMonitorSnapshot(records);
  assert.equal(snapshot.contract_id, CONTRACT_ID);
  assert.equal(snapshot.control_id, TRUST_MONITOR_CONTROL_ID);
  assert.equal(snapshot.locale, "pt-BR");
  assert.match(snapshot.snapshot_sha256, /^[a-f0-9]{64}$/);

  // Contagens estritamente separadas — exatamente as 4 chaves canônicas, sem campo agregado
  assert.deepEqual(Object.keys(snapshot.counts).sort(), [
    "ENFORCED_VERIFIED",
    "IMPLEMENTED_UNVERIFIED",
    "NOT_ENFORCEABLE_IN_SCOPE",
    "SPECIFIED_OR_PLANNED",
  ]);
  assert.equal(snapshot.counts.ENFORCED_VERIFIED, 1);
  assert.equal(snapshot.counts.IMPLEMENTED_UNVERIFIED, 1);
  assert.equal(snapshot.counts.SPECIFIED_OR_PLANNED, 2);
  assert.equal(snapshot.counts.NOT_ENFORCEABLE_IN_SCOPE, 6);
  assert.equal("total" in snapshot.counts, false);
  assert.equal("total_controls" in snapshot.counts, false);

  // Badges tipados em pt-BR
  assert.equal(snapshot.badges.length, 4);
  const badgeLabels = Object.fromEntries(
    snapshot.badges.map((b) => [b.state, b.label_pt_br]),
  );
  assert.equal(badgeLabels.ENFORCED_VERIFIED, "Aplicado e Verificado");
  assert.equal(
    badgeLabels.IMPLEMENTED_UNVERIFIED,
    "Implementado (Não Verificado)",
  );
  assert.equal(badgeLabels.SPECIFIED_OR_PLANNED, "Especificado ou Planejado");
  assert.equal(
    badgeLabels.NOT_ENFORCEABLE_IN_SCOPE,
    "Não Aplicável no Escopo da Extensão",
  );
  assert.equal(snapshot.extension_only_limits.length, 6);
});

test("8. CTRL-I08 + Segurança XSS: renderTrustMonitorHtml escapa payloads maliciosos, declara lang='pt-BR' e exibe os 6 limites separados", () => {
  const xssPayload = `<script>alert("xss")</script><img src=x onerror='steal()'>`;
  const snapshot = buildTrustMonitorSnapshot([
    {
      control_id: "CTRL-XSS-01",
      title_pt_br: `Teste de escape ${xssPayload}`,
      description_pt_br: `Descrição com payload ${xssPayload}`,
      control_state: CONTROL_STATE.IMPLEMENTED_UNVERIFIED,
    },
    {
      control_id: "CTRL-VERIFIED-01",
      title_pt_br: "Assinatura de snapshot verificada",
      description_pt_br: "Validado em runtime.",
      control_state: CONTROL_STATE.ENFORCED_VERIFIED,
      audit_state: "VERIFIED_RUNTIME",
      evidence_hash: VALID_EVIDENCE_HASH,
      verification_method: "BROWSER_INTEGRATION_TEST",
    },
  ]);

  const html = renderTrustMonitorHtml(snapshot);

  // Cabeçalho pt-BR e CSP sem scripts inline
  assert.ok(html.includes('<html lang="pt-BR">'));
  assert.ok(
    html.includes("default-src 'none'; style-src 'unsafe-inline';"),
  );

  // Proteção anti-XSS: nenhuma tag <script> ou atributo onerror não escapado
  assert.equal(html.includes("<script>"), false);
  assert.equal(html.includes("<img src=x"), false);
  assert.ok(html.includes("&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;"));

  // Seções separadas para cada um dos 4 buckets do Trust Monitor (CTRL-I08)
  for (const bucket of Object.values(TRUST_MONITOR_BUCKET)) {
    assert.ok(
      html.includes(`data-control-state="${bucket}"`),
      `HTML deve conter seção dedicada para ${bucket}`,
    );
  }

  // Todos os 6 limites NOT_ENFORCEABLE_IN_SCOPE explicitamente listados
  for (const limitId of EXTENSION_ONLY_LIMIT_IDS) {
    assert.ok(
      html.includes(`data-control-id="${limitId}"`),
      `HTML deve listar explicitamente o limite ${limitId}`,
    );
  }
});

test("9. CTRL-BASE-001: paridade normativa dos 5 CONTROL_STATE, 4 AUDIT_STATE e preservação dos campos canônicos de ControlRecord", () => {
  // 5 estados canônicos em CONTROL_STATE
  assert.deepEqual(Object.values(CONTROL_STATE).sort(), [
    "ENFORCED_VERIFIED",
    "IMPLEMENTED_UNVERIFIED",
    "NOT_ENFORCEABLE_IN_SCOPE",
    "PLANNED",
    "SPECIFIED",
  ]);

  // 4 estados canônicos em AUDIT_STATE
  assert.deepEqual(Object.values(AUDIT_STATE).sort(), [
    "EXTERNAL_DEPENDENCY",
    "FAILED",
    "NOT_APPLICABLE",
    "NOT_TESTED",
  ]);

  // Todos os 5 CONTROL_STATE e 4 AUDIT_STATE canônicos passam na validação e preservam campos canônicos
  const canonicalRecords = [
    {
      control_id: "CTRL-CANON-01",
      title_pt_br: "Controle planejado",
      control_state: CONTROL_STATE.PLANNED,
      audit_state: AUDIT_STATE.NOT_TESTED,
      enforcement_layer: "browser_extension",
      code_location: "browser/arkhe-agi-browser/extension_webext.mjs:1",
      verified_at: null,
      limitations: ["Aguardando implementação inicial"],
    },
    {
      control_id: "CTRL-CANON-02",
      title_pt_br: "Controle especificado",
      control_state: CONTROL_STATE.SPECIFIED,
      audit_state: AUDIT_STATE.NOT_APPLICABLE,
      enforcement_layer: "browser_extension",
      code_location: "docs/browser/security-contract.md",
      verified_at: null,
      limitations: ["Apenas especificação normativa"],
    },
    {
      control_id: "CTRL-CANON-03",
      title_pt_br: "Controle implementado com falha de auditoria",
      control_state: CONTROL_STATE.IMPLEMENTED_UNVERIFIED,
      audit_state: AUDIT_STATE.FAILED,
      enforcement_layer: "browser_extension",
      code_location: "browser/arkhe-agi-browser/extension_webext.mjs:400",
      verified_at: null,
      limitations: ["Falha detectada no teste de regressão"],
    },
    {
      control_id: "CTRL-CANON-04",
      title_pt_br: "Controle aplicado e verificado sem audit_state explícito",
      control_state: CONTROL_STATE.ENFORCED_VERIFIED,
      evidence_hash: VALID_EVIDENCE_HASH,
      verification_method: "RUNTIME_E2E_VERIFIED",
      enforcement_layer: "browser_extension_mv3",
      code_location: "browser/arkhe-agi-browser/extension_webext.mjs:487",
      verified_at: "2026-12-29T12:00:00Z",
      limitations: [],
    },
    {
      control_id: "CTRL-CANON-05",
      title_pt_br: "Controle aplicado e verificado com audit_state canônico NOT_APPLICABLE",
      control_state: CONTROL_STATE.ENFORCED_VERIFIED,
      audit_state: AUDIT_STATE.NOT_APPLICABLE,
      evidence_hash: VALID_EVIDENCE_HASH,
      verification_method: "CRYPTOGRAPHIC_ATTESTATION",
    },
    {
      control_id: "CTRL-CANON-06",
      title_pt_br: "Controle fora do escopo da extensão",
      control_state: CONTROL_STATE.NOT_ENFORCEABLE_IN_SCOPE,
      audit_state: AUDIT_STATE.EXTERNAL_DEPENDENCY,
      enforcement_layer: "os_kernel",
      code_location: "external://kernel",
      verified_at: null,
      limitations: ["Requer suporte do kernel do SO"],
    },
    {
      control_id: "CTRL-LEGACY-ALIAS",
      title_pt_br: "Compatibilidade com alias legado SPECIFIED_OR_PLANNED",
      control_state: "SPECIFIED_OR_PLANNED",
    },
  ];

  const snapshot = buildTrustMonitorSnapshot(canonicalRecords, {
    includeDefaultExtensionLimits: false,
  });

  // SPECIFIED + PLANNED + alias legado SPECIFIED_OR_PLANNED agrupam no bucket SPECIFIED_OR_PLANNED
  assert.equal(snapshot.counts.ENFORCED_VERIFIED, 2);
  assert.equal(snapshot.counts.IMPLEMENTED_UNVERIFIED, 1);
  assert.equal(snapshot.counts.SPECIFIED_OR_PLANNED, 3);
  assert.equal(snapshot.counts.NOT_ENFORCEABLE_IN_SCOPE, 1);

  // Campos canônicos preservados no registro normalizado
  const enforced = snapshot.sections.ENFORCED_VERIFIED.find(
    (r) => r.control_id === "CTRL-CANON-04",
  );
  assert.equal(enforced.audit_state, null);
  assert.equal(enforced.enforcement_layer, "browser_extension_mv3");
  assert.equal(
    enforced.code_location,
    "browser/arkhe-agi-browser/extension_webext.mjs:487",
  );
  assert.equal(enforced.verified_at, "2026-12-29T12:00:00Z");
  assert.deepEqual(enforced.limitations, []);

  const planned = snapshot.sections.SPECIFIED_OR_PLANNED.find(
    (r) => r.control_id === "CTRL-CANON-01",
  );
  assert.equal(planned.control_state, CONTROL_STATE.PLANNED);
  assert.equal(planned.audit_state, AUDIT_STATE.NOT_TESTED);
  assert.deepEqual(planned.limitations, ["Aguardando implementação inicial"]);

  const legacy = snapshot.sections.SPECIFIED_OR_PLANNED.find(
    (r) => r.control_id === "CTRL-LEGACY-ALIAS",
  );
  assert.equal(legacy.control_state, CONTROL_STATE.SPECIFIED);
  assert.equal(legacy.audit_state, AUDIT_STATE.NOT_TESTED);
});

test("10. Adversarial CTRL-BASE-001: rejeita fail-closed ENFORCED_VERIFIED com audit_state FAILED ou NOT_TESTED e audit_state inválido", () => {
  for (const forbiddenAudit of [AUDIT_STATE.FAILED, AUDIT_STATE.NOT_TESTED]) {
    assert.throws(
      () =>
        validateControlRecordEvidence({
          control_id: "CTRL-ADV-AUDIT-01",
          title_pt_br: "Tentativa de promoção com auditoria falha/não testada",
          control_state: CONTROL_STATE.ENFORCED_VERIFIED,
          audit_state: forbiddenAudit,
          evidence_hash: VALID_EVIDENCE_HASH,
          verification_method: "RUNTIME_E2E_VERIFIED",
        }),
      (err) => {
        assert.ok(err instanceof TrustMonitorValidationError);
        assert.equal(err.code, "FAIL_CLOSED:INVALID_AUDIT_STATE");
        return true;
      },
      `ENFORCED_VERIFIED não pode aceitar audit_state=${forbiddenAudit}`,
    );
  }

  // Rejeita audit_state desconhecido
  assert.throws(
    () =>
      validateControlRecordEvidence({
        control_id: "CTRL-ADV-AUDIT-02",
        title_pt_br: "audit_state fora do contrato",
        control_state: CONTROL_STATE.PLANNED,
        audit_state: "UNKNOWN_STATE",
      }),
    (err) => {
      assert.ok(err instanceof TrustMonitorValidationError);
      assert.equal(err.code, "FAIL_CLOSED:INVALID_AUDIT_STATE");
      return true;
    },
  );

  // Rejeita VERIFIED_RUNTIME em estados não verificados
  assert.throws(
    () =>
      validateControlRecordEvidence({
        control_id: "CTRL-ADV-AUDIT-03",
        title_pt_br: "PLANNED alegando VERIFIED_RUNTIME",
        control_state: CONTROL_STATE.PLANNED,
        audit_state: "VERIFIED_RUNTIME",
      }),
    (err) => {
      assert.ok(err instanceof TrustMonitorValidationError);
      assert.equal(err.code, "FAIL_CLOSED:INVALID_AUDIT_STATE");
      return true;
    },
  );
});
