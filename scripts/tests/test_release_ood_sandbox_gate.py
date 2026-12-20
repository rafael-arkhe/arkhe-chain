"""Testes consumidores para exigência fail-closed de TargetSandboxOodEvidence no release gate."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
SCRIPTS_DIR = ROOT / "scripts"
TESTS_DIR = Path(__file__).resolve().parent
for _path in (str(SCRIPTS_DIR), str(TESTS_DIR)):
    if _path not in sys.path:
        sys.path.insert(0, _path)

import test_verify_release_evidence as base_fixtures  # noqa: E402
import verify_release_evidence as ev  # noqa: E402

VALID_OOD_SHA256 = "9c1185a5c5e9fc54612808977ee8f548b2258d31c8f92e4e4a3d5a5f2b1e0a77"


def _valid_ood_evidence(**overrides: Any) -> dict[str, Any]:
    data: dict[str, Any] = {
        "sandbox_backend": "firecracker-microvm",
        "ood_fault_scenarios_passed": 8,
        "autonomous_recovery_verified": True,
        "fallback_disabled": True,
        "evidence_sha256": VALID_OOD_SHA256,
    }
    data.update(overrides)
    return data


def _populate_non_podman_ga_bundles(ledger: Path) -> None:
    bundles = {
        "m1.json": base_fixtures._sign_bundle(
            base_fixtures._make_m1_payload(), signer_identity="auditor@acme.org"
        ),
        "m4.json": base_fixtures._sign_bundle(
            base_fixtures._make_m4_payload(), signer_identity="cfo@acme.org"
        ),
        "sf.json": base_fixtures._sign_bundle(
            base_fixtures._make_salesforce_payload(), signer_identity="ci@arkhe.org"
        ),
        "onprem.json": base_fixtures._sign_bundle(
            base_fixtures._make_onprem_payload(), signer_identity="ops@acme.org"
        ),
        "windows.json": base_fixtures._sign_bundle(
            base_fixtures._make_windows_payload(), signer_identity="ci@arkhe.org"
        ),
        "acal.json": base_fixtures._sign_bundle(
            base_fixtures._make_acal_payload(), signer_identity="ci@arkhe.org"
        ),
    }
    for filename, bundle in bundles.items():
        base_fixtures._write_signed_bundle(ledger, filename, bundle)


def test_release_gate_checks_ood_recovery_in_target_sandbox() -> None:
    """Portão de release falha fechado sem TargetSandboxOodEvidence válido e aprova quando verificado."""
    # 1. Contrato dataclass TargetSandboxOodEvidence expõe os 5 campos obrigatórios
    parsed_errors: list[dict[str, Any]] = []
    parsed = ev.validate_target_sandbox_ood_evidence(
        {ev.TARGET_SANDBOX_OOD_EVIDENCE_KEY: _valid_ood_evidence()},
        parsed_errors,
    )
    assert parsed_errors == [], f"Erros inesperados: {parsed_errors}"
    assert isinstance(parsed, ev.TargetSandboxOodEvidence)
    assert parsed.sandbox_backend == "firecracker-microvm"
    assert parsed.ood_fault_scenarios_passed == 8
    assert parsed.autonomous_recovery_verified is True
    assert parsed.fallback_disabled is True
    assert parsed.evidence_sha256 == VALID_OOD_SHA256

    # 2. Bundle sem target_sandbox_ood_evidence falha fechado com EVIDENCE_OOD_SANDBOX_RECOVERY_MISSING
    missing_payload = base_fixtures._make_podman_payload()
    del missing_payload[ev.TARGET_SANDBOX_OOD_EVIDENCE_KEY]
    missing_bundle = base_fixtures._sign_bundle(missing_payload, signer_identity="ops@acme.org")
    res_missing = ev.verify_evidence_bundle(missing_bundle)
    assert not res_missing["ok"]
    assert ev.EVIDENCE_OOD_SANDBOX_RECOVERY_MISSING in res_missing["error_codes"]

    # 3. Flags de dispensa em modo release são bloqueadas fail-closed
    waived_payload = dict(missing_payload)
    waived_payload["skip_ood_evidence"] = True
    waived_bundle = base_fixtures._sign_bundle(waived_payload, signer_identity="ops@acme.org")
    res_waived = ev.verify_evidence_bundle(waived_bundle)
    assert not res_waived["ok"]
    assert ev.EVIDENCE_OOD_SANDBOX_WAIVER_FORBIDDEN in res_waived["error_codes"]
    assert ev.EVIDENCE_OOD_SANDBOX_RECOVERY_MISSING in res_waived["error_codes"]

    # 4. Avaliação ponta a ponta de evaluate_release_train (Commercial GA) bloqueia sem evidência OOD
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        ledger = root / "evidence" / "release-ledger"
        ledger.mkdir(parents=True)
        _populate_non_podman_ga_bundles(ledger)

        base_fixtures._write_signed_bundle(ledger, "podman.json", missing_bundle)
        blocked_eval = ev.evaluate_release_train(
            root, release_tag="v0.2.0-rc.1", tier=ev.TIER_COMMERCIAL_GA
        )
        assert not blocked_eval["eligible_for_release"]
        assert "podman_runtime_containment" in blocked_eval["missing_gates"]
        assert ev.EVIDENCE_OOD_SANDBOX_RECOVERY_MISSING in blocked_eval["error_codes"]

        # 5. Substituir por bundle com TargetSandboxOodEvidence válido desbloqueia Commercial GA
        valid_podman = base_fixtures._sign_bundle(
            base_fixtures._make_podman_payload(
                target_sandbox_ood_evidence=_valid_ood_evidence(sandbox_backend="landlock-lsm")
            ),
            signer_identity="ops@acme.org",
        )
        base_fixtures._write_signed_bundle(ledger, "podman.json", valid_podman)
        passed_eval = ev.evaluate_release_train(
            root, release_tag="v0.2.0-rc.1", tier=ev.TIER_COMMERCIAL_GA
        )
        assert passed_eval["eligible_for_release"], f"Falha inesperada: {passed_eval}"
        assert passed_eval["missing_gates"] == []
        assert passed_eval["error_codes"] == []


class TargetSandboxOodReleaseGateTests(unittest.TestCase):
    def test_release_gate_checks_ood_recovery_in_target_sandbox(self) -> None:
        test_release_gate_checks_ood_recovery_in_target_sandbox()

    def test_rejects_invalid_ood_sandbox_fields_and_fallback_enabled(self) -> None:
        """Campos OOD inválidos, fallback habilitado ou digest zerado falham fechado."""
        cases: list[tuple[str, dict[str, Any], str]] = [
            (
                "backend-invalido",
                _valid_ood_evidence(sandbox_backend="host-unconfined"),
                ev.EVIDENCE_OOD_SANDBOX_BACKEND_INVALID,
            ),
            (
                "cenarios-zero",
                _valid_ood_evidence(ood_fault_scenarios_passed=0),
                ev.EVIDENCE_OOD_SANDBOX_SCENARIOS_INSUFFICIENT,
            ),
            (
                "cenarios-booleano",
                _valid_ood_evidence(ood_fault_scenarios_passed=True),
                ev.EVIDENCE_OOD_SANDBOX_SCENARIOS_INSUFFICIENT,
            ),
            (
                "recuperacao-nao-verificada",
                _valid_ood_evidence(autonomous_recovery_verified=False),
                ev.EVIDENCE_OOD_SANDBOX_RECOVERY_UNVERIFIED,
            ),
            (
                "fallback-habilitado",
                _valid_ood_evidence(fallback_disabled=False),
                ev.EVIDENCE_OOD_SANDBOX_FALLBACK_ENABLED,
            ),
            (
                "digest-zerado",
                _valid_ood_evidence(evidence_sha256="0" * 64),
                ev.EVIDENCE_ZERO_SHA256_FORBIDDEN,
            ),
            (
                "telemetria-observacional",
                _valid_ood_evidence(telemetry_only=True),
                ev.EVIDENCE_TELEMETRY_AS_PROOF_FORBIDDEN,
            ),
        ]
        for case_name, ood_evidence, expected_code in cases:
            with self.subTest(case=case_name):
                bundle = base_fixtures._sign_bundle(
                    base_fixtures._make_podman_payload(target_sandbox_ood_evidence=ood_evidence),
                    signer_identity="ops@acme.org",
                )
                res = ev.verify_evidence_bundle(bundle)
                self.assertFalse(res["ok"], msg=case_name)
                self.assertIn(
                    ev.EVIDENCE_OOD_SANDBOX_RECOVERY_MISSING, res["error_codes"], msg=case_name
                )
                self.assertIn(expected_code, res["error_codes"], msg=case_name)

    def test_accepts_all_approved_target_sandbox_backends(self) -> None:
        """Backends de sandbox alvo aprovados (Landlock, Firecracker, Podman rootless) passam."""
        for backend in ev.OOD_SANDBOX_ALLOWED_BACKENDS:
            with self.subTest(backend=backend):
                bundle = base_fixtures._sign_bundle(
                    base_fixtures._make_podman_payload(
                        target_sandbox_ood_evidence=_valid_ood_evidence(sandbox_backend=backend)
                    ),
                    signer_identity="ops@acme.org",
                )
                res = ev.verify_evidence_bundle(bundle)
                self.assertTrue(res["ok"], msg=f"{backend}: {res['errors']}")


if __name__ == "__main__":
    unittest.main()
