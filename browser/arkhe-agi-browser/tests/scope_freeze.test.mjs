/**
 * Suíte de testes consumidores e adversariais (SF-T001..SF-T008) para:
 *   browser/arkhe-agi-browser/scope_freeze.mjs
 *
 * Contratos verificados:
 * - ARKHE-BROWSER-SCOPE-FREEZE-v1 (ADR-032)
 * - CTRL-BASE-001 (Documentary-to-Enforcement Separation)
 * - CTRL-I08 (Trust Monitor UI — CTRL-EXT-LIMIT-01..06 em NOT_ENFORCEABLE_IN_SCOPE)
 *
 * Execução:
 *   node --test --test-reporter=spec browser/arkhe-agi-browser/tests/scope_freeze.test.mjs
 */

import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";

import {
  SCOPE_FREEZE_CONTRACT_ID,
  SCOPE_FREEZE_ADR_ID,
  FROZEN_EXECUTION_MODE,
  COMPANION_DEFER_STATE,
  DESKTOP_DEFER_STATE,
  CONTROL_STATE,
  AUDIT_STATE,
  ACTIVE_EXTENSION_ONLY_GATES,
  DEFERRED_COMPANION_DESKTOP_GATES,
  REQUIRED_POST_G5_PREREQUISITES,
  EXTENSION_ONLY_LIMIT_IDS,
  ScopeFreezeViolationError,
  getExtensionOnlyScopeFreezeManifest,
  getFrozenExtensionOnlyLimits,
  assertPreG5ExtensionOnlyScope,
  assertTrustMonitorExtensionOnlyLimits,
  evaluatePostG5UnfreezeEligibility,
  assertGateAuthorizedInScope,
} from "../scope_freeze.mjs";

function makeSha256(seed) {
  return createHash("sha256").update(seed).digest("hex");
}

function makeCompletePostG5Evidence() {
  const prerequisites = {};
  for (const prereq of REQUIRED_POST_G5_PREREQUISITES) {
    prerequisites[prereq] = {
      verified: true,
      evidence_hash: makeSha256(`prereq:${prereq}`),
      verification_method:
        prereq === "playwright_e2e_g0_g5_verified"
          ? "PLAYWRIGHT_E2E_VERIFIED"
          : "CI_FAIL_CLOSED_RUN",
    };
  }
  const gates = {};
  for (const gate of ACTIVE_EXTENSION_ONLY_GATES) {
    gates[gate] = {
      verified: true,
      evidence_hash: makeSha256(`gate:${gate}`),
      verification_method: "RUNTIME_E2E_VERIFIED",
    };
  }
  return { prerequisites, gates };
}

test("SF-T001: manifesto de congelamento é determinístico, congela extension_only (G0–G5) e difere Companion/Desktop (G6–G13)", () => {
  const m1 = getExtensionOnlyScopeFreezeManifest();
  const m2 = getExtensionOnlyScopeFreezeManifest();

  assert.equal(m1.contract_id, SCOPE_FREEZE_CONTRACT_ID);
  assert.equal(m1.adr_id, SCOPE_FREEZE_ADR_ID);
  assert.equal(m1.active_execution_mode, FROZEN_EXECUTION_MODE);
  assert.equal(m1.companion_status, COMPANION_DEFER_STATE);
  assert.equal(m1.desktop_status, DESKTOP_DEFER_STATE);
  assert.deepEqual(m1.active_gates, ["G0", "G1", "G2", "G3", "G4", "G5"]);
  assert.deepEqual(m1.deferred_gates, [
    "G6",
    "G7",
    "G8",
    "G9",
    "G10",
    "G11",
    "G12",
    "G13",
  ]);
  assert.equal(m1.frozen_limits.length, 6);
  assert.deepEqual(
    m1.frozen_limits.map((l) => l.control_id),
    [...EXTENSION_ONLY_LIMIT_IDS],
  );
  assert.match(m1.manifest_sha256, /^[a-f0-9]{64}$/);
  assert.equal(m1.manifest_sha256, m2.manifest_sha256);
  assert.equal(Object.isFrozen(m1), true);
  assert.equal(Object.isFrozen(m1.frozen_limits), true);
});

test("SF-T002: assertPreG5ExtensionOnlyScope aprova manifesto extension_only válido e rejeita fail-closed modo nativo, companion/desktop, nativeMessaging e G6–G13", () => {
  const ok = assertPreG5ExtensionOnlyScope({
    execution_mode: "extension_only",
    permissions: ["activeTab", "storage"],
    host_permissions: [],
    target_gate: "G5",
  });
  assert.equal(ok.valid, true);
  assert.equal(ok.execution_mode, "extension_only");
  assert.equal(ok.companion_status, "DEFERRED_POST_G5");

  const forbiddenPayloads = [
    null,
    { execution_mode: "managed_enterprise_browser" },
    { execution_mode: "hardened_os_container" },
    { execution_mode: "extension_only", companion_enabled: true },
    { execution_mode: "extension_only", desktop_enabled: true },
    {
      execution_mode: "extension_only",
      native_companion_host: "com.arkhe.browser.companion",
    },
    {
      execution_mode: "extension_only",
      permissions: ["activeTab", "storage", "nativeMessaging"],
    },
    { execution_mode: "extension_only", target_gate: "G6" },
    { execution_mode: "extension_only", target_gates: ["G0", "G13"] },
  ];

  for (const payload of forbiddenPayloads) {
    assert.throws(
      () => assertPreG5ExtensionOnlyScope(payload),
      (err) => {
        assert.ok(err instanceof ScopeFreezeViolationError);
        assert.match(err.code, /^FAIL_CLOSED:/);
        return true;
      },
      `Deveria rejeitar fail-closed payload: ${JSON.stringify(payload)}`,
    );
  }
});

test("SF-T003: Adversarial — rejeita fail-closed qualquer tentativa de promover CTRL-EXT-LIMIT-01..06 ou anexar evidência no Trust Monitor UI", () => {
  const validLimits = getFrozenExtensionOnlyLimits();
  const checkOk = assertTrustMonitorExtensionOnlyLimits({
    counts: {
      ENFORCED_VERIFIED: 10,
      IMPLEMENTED_UNVERIFIED: 2,
      SPECIFIED_OR_PLANNED: 0,
      NOT_ENFORCEABLE_IN_SCOPE: 6,
    },
    controls: validLimits,
  });
  assert.equal(checkOk.valid, true);
  assert.equal(checkOk.locked_control_state, CONTROL_STATE.NOT_ENFORCEABLE_IN_SCOPE);
  assert.equal(checkOk.locked_audit_state, AUDIT_STATE.EXTERNAL_DEPENDENCY);

  // Tentativa 1: promover CTRL-EXT-LIMIT-02 (HSM) para ENFORCED_VERIFIED
  const promotedControl = validLimits.map((item) =>
    item.control_id === "CTRL-EXT-LIMIT-02"
      ? {
          ...item,
          control_state: CONTROL_STATE.ENFORCED_VERIFIED,
          audit_state: AUDIT_STATE.VERIFIED_RUNTIME,
        }
      : item,
  );
  assert.throws(
    () => assertTrustMonitorExtensionOnlyLimits(promotedControl),
    (err) =>
      err instanceof ScopeFreezeViolationError &&
      err.code === "FAIL_CLOSED:TRUST_MONITOR_LIMIT_VIOLATION",
  );

  // Tentativa 2: manter NOT_ENFORCEABLE_IN_SCOPE mas adulterar audit_state ou anexar evidence_hash
  const smuggledEvidence = validLimits.map((item) =>
    item.control_id === "CTRL-EXT-LIMIT-03"
      ? {
          ...item,
          evidence_hash: makeSha256("forged-egress-evidence"),
          verification_method: "RUNTIME_E2E_VERIFIED",
        }
      : item,
  );
  assert.throws(
    () => assertTrustMonitorExtensionOnlyLimits(smuggledEvidence),
    (err) =>
      err instanceof ScopeFreezeViolationError &&
      err.code === "FAIL_CLOSED:TRUST_MONITOR_LIMIT_VIOLATION",
  );
});

test("SF-T004: Adversarial — rejeita fail-closed snapshot do Trust Monitor com limite ausente, contagem incorreta ou chave agregada mista", () => {
  const validLimits = getFrozenExtensionOnlyLimits();

  // Limite ausente (apenas 5 de 6)
  assert.throws(
    () => assertTrustMonitorExtensionOnlyLimits(validLimits.slice(0, 5)),
    (err) =>
      err instanceof ScopeFreezeViolationError &&
      err.details.some((d) => d.includes("CTRL-EXT-LIMIT-06")),
  );

  // Contagem agregada mista (total_controls)
  assert.throws(
    () =>
      assertTrustMonitorExtensionOnlyLimits({
        counts: {
          ENFORCED_VERIFIED: 10,
          IMPLEMENTED_UNVERIFIED: 0,
          SPECIFIED_OR_PLANNED: 0,
          NOT_ENFORCEABLE_IN_SCOPE: 6,
          total_controls: 16,
        },
        controls: validLimits,
      }),
    (err) =>
      err instanceof ScopeFreezeViolationError &&
      err.details.some((d) => d.includes("total_controls")),
  );

  // Contagem NOT_ENFORCEABLE_IN_SCOPE inferior a 6
  assert.throws(
    () =>
      assertTrustMonitorExtensionOnlyLimits({
        counts: {
          ENFORCED_VERIFIED: 10,
          IMPLEMENTED_UNVERIFIED: 0,
          SPECIFIED_OR_PLANNED: 0,
          NOT_ENFORCEABLE_IN_SCOPE: 5,
        },
        controls: validLimits,
      }),
    (err) =>
      err instanceof ScopeFreezeViolationError &&
      err.details.some((d) => d.includes("NOT_ENFORCEABLE_IN_SCOPE")),
  );
});

test("SF-T005: evaluatePostG5UnfreezeEligibility mantém DEFERRED_POST_G5 sem evidência completa e bloqueia forceUnfreeze/bypass", () => {
  const res = evaluatePostG5UnfreezeEligibility({});
  assert.equal(res.eligible, false);
  assert.equal(res.active_mode, FROZEN_EXECUTION_MODE);
  assert.equal(res.companion_status, COMPANION_DEFER_STATE);
  assert.equal(res.desktop_status, DESKTOP_DEFER_STATE);
  assert.deepEqual(res.missing_prerequisites, [...REQUIRED_POST_G5_PREREQUISITES]);
  assert.deepEqual(res.missing_gates, [...ACTIVE_EXTENSION_ONLY_GATES]);
  assert.deepEqual(res.blocked_gates, [...DEFERRED_COMPANION_DESKTOP_GATES]);

  assert.throws(
    () => evaluatePostG5UnfreezeEligibility({ forceUnfreeze: true }),
    (err) =>
      err instanceof ScopeFreezeViolationError &&
      err.code === "FAIL_CLOSED:UNFREEZE_BYPASS_FORBIDDEN",
  );

  assert.throws(
    () => evaluatePostG5UnfreezeEligibility({ bypass: true }),
    (err) =>
      err instanceof ScopeFreezeViolationError &&
      err.code === "FAIL_CLOSED:UNFREEZE_BYPASS_FORBIDDEN",
  );
});

test("SF-T006: Adversarial — rejeita evidência documental, mock, estática ou hash zerado na avaliação pós-G5", () => {
  const forged = makeCompletePostG5Evidence();
  forged.prerequisites.playwright_e2e_g0_g5_verified = {
    verified: true,
    evidence_hash: makeSha256("doc-only"),
    verification_method: "DOCUMENTARY_ONLY",
  };
  forged.gates.G5 = {
    verified: true,
    evidence_hash: "0".repeat(64),
    verification_method: "MOCK",
  };

  const res = evaluatePostG5UnfreezeEligibility(forged);
  assert.equal(res.eligible, false);
  assert.equal(res.companion_status, COMPANION_DEFER_STATE);
  assert.deepEqual(res.missing_prerequisites, ["playwright_e2e_g0_g5_verified"]);
  assert.deepEqual(res.missing_gates, ["G5"]);
});

test("SF-T007: evaluatePostG5UnfreezeEligibility autoriza elegibilidade somente quando todos os 4 pré-requisitos e G0–G5 possuem evidência runtime válida", () => {
  const complete = makeCompletePostG5Evidence();
  const res = evaluatePostG5UnfreezeEligibility(complete);

  assert.equal(res.eligible, true);
  assert.equal(res.active_mode, "post_g5_eligible");
  assert.equal(res.companion_status, "ELIGIBLE_FOR_ADR_REVIEW");
  assert.equal(res.desktop_status, "ELIGIBLE_FOR_ADR_REVIEW");
  assert.deepEqual(res.missing_prerequisites, []);
  assert.deepEqual(res.missing_gates, []);
  assert.deepEqual(res.blocked_gates, []);
  assert.match(res.evaluation_sha256, /^[a-f0-9]{64}$/);
});

test("SF-T008: assertGateAuthorizedInScope libera G0–G5, bloqueia G6–G13 e gates desconhecidos fail-closed, e só libera G6–G13 com evidência pós-G5 completa", () => {
  for (const gate of ACTIVE_EXTENSION_ONLY_GATES) {
    const allowed = assertGateAuthorizedInScope(gate);
    assert.equal(allowed.authorized, true);
    assert.equal(allowed.gate_id, gate);
    assert.equal(allowed.scope_mode, FROZEN_EXECUTION_MODE);
  }

  for (const gate of DEFERRED_COMPANION_DESKTOP_GATES) {
    assert.throws(
      () => assertGateAuthorizedInScope(gate, {}),
      (err) =>
        err instanceof ScopeFreezeViolationError &&
        err.code === "FAIL_CLOSED:GATE_DEFERRED_POST_G5",
    );
  }

  assert.throws(
    () => assertGateAuthorizedInScope("G99", {}),
    (err) =>
      err instanceof ScopeFreezeViolationError &&
      err.code === "FAIL_CLOSED:UNKNOWN_GATE_ID",
  );

  const complete = makeCompletePostG5Evidence();
  const g6Unlocked = assertGateAuthorizedInScope("G6", complete);
  assert.equal(g6Unlocked.authorized, true);
  assert.equal(g6Unlocked.gate_id, "G6");
  assert.equal(g6Unlocked.scope_mode, "post_g5_eligible");
});
