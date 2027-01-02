"""Testes consumidores e de integração para qualificação do sandbox alvo nos portões de release."""

from __future__ import annotations

import base64
import json
import shutil
import sys
import tempfile
import unicodedata
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
SCRIPTS_DIR = ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import check_release_gates as rg  # noqa: E402
import verify_release_evidence as ev  # noqa: E402

COMMIT_SHA = "cebf25e00ac253fb63615bc8073fb97ac382f1a7"
VALID_SHA256 = "75b5f3bf13bce601aacc851d4966eef6739d48c03ddffbed68babd62776ae812"


def _copy_minimal_repo(tmp: Path) -> Path:
    """Copia apenas os arquivos mínimos inspecionados por check_release_gates.py."""
    rel_files = [
        rg.CANONICAL_GATE0_VERIFIER_REL,
        rg.GATE0_TEMPLATE_REL,
        rg.PHASE_B_RESULTS_REL,
        rg.GATE0_WORKFLOW_REL,
        rg.PLATFORM_LIB_REL,
        rg.PLATFORM_BILLING_REL,
        rg.DESIGN_PARTNERS_REL,
        rg.SALESFORCE_ROOT_WORKFLOW_REL,
        rg.SALESFORCE_OPERATIONS_REL,
        rg.SALESFORCE_IMPLEMENTATION_REL,
        rg.ONPREM_PROFILE_REL,
        rg.ARKHE_VERIFY_RELEASE_WORKFLOW_REL,
        rg.WINDOWS_RELEASE_WORKFLOW_REL,
        ".github/workflows/reusable-windows-build-and-sign.yml",
        rg.WINDOWS_MSI_WORKFLOW_REL,
        rg.PODMAN_CONTAINMENT_WORKFLOW_REL,
        rg.PODMAN_PREPARE_SCRIPT_REL,
        rg.PODMAN_VERIFIER_SCRIPT_REL,
        rg.ACAL_EVIDENCE_SCHEMA_REL,
        rg.ACAL_AGENT_LIB_REL,
        rg.ACAL_EVAL_WORKER_REL,
        rg.AACA_EVIDENCE_SCHEMA_REL,
        *rg.AACA_REQUIRED_RUNTIME_MODULES,
        rg.EVIDENCE_VERIFIER_REL,
        "integrations/arkhe-crm-bridge/salesforce/package.json",
        "integrations/arkhe-crm-bridge/salesforce/scripts/check_metadata.py",
        "integrations/arkhe-crm-bridge/Cargo.toml",
        rg.ONPREM_REHEARSAL_SCRIPT_REL,
        "packaging/core/sdk/arkhe_l10n.py",
        rg.ONPREM_ALERTS_REL,
        rg.STATUS_MD_REL,
        rg.CLOSEOUT_MD_REL,
        rg.MANIFEST_REL,
    ]
    for rel in rel_files:
        src = ROOT / rel
        dst = tmp / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)
    return tmp


def _valid_landlock_qualification(**overrides: Any) -> dict[str, Any]:
    qual: dict[str, Any] = {
        "schema": rg.SANDBOX_QUALIFICATION_SCHEMA,
        "backend": "landlock-lsm",
        "target_environment": "production",
        "landlock_active": True,
        "landlock_abi_version": 4,
        "firecracker_active": False,
        "kvm_verified": False,
        "jailer_active": False,
        "permissive_fallback_allowed": False,
        "enforce_fail_closed": True,
        "fallback_mode": "none",
        "barrier_qualification_sha256": VALID_SHA256,
        "synthetic": False,
    }
    qual.update(overrides)
    return qual


def _valid_firecracker_qualification(**overrides: Any) -> dict[str, Any]:
    qual: dict[str, Any] = {
        "schema": rg.SANDBOX_QUALIFICATION_SCHEMA,
        "backend": "firecracker-microvm",
        "target_environment": "production",
        "landlock_active": False,
        "landlock_abi_version": None,
        "firecracker_active": True,
        "kvm_verified": True,
        "jailer_active": True,
        "permissive_fallback_allowed": False,
        "enforce_fail_closed": True,
        "fallback_mode": "none",
        "barrier_qualification_sha256": VALID_SHA256,
        "synthetic": False,
    }
    qual.update(overrides)
    return qual


def _sign_podman_bundle(
    cosign_bundle_path: str = "podman-bundle.json.sigstore.json",
    **overrides: Any,
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "schema": ev.SCHEMA_PODMAN,
        "authority": False,
        "gate": "podman_runtime_containment",
        "release_tag": "v0.2.0",
        "commit_sha": COMMIT_SHA,
        "ci_run_id": "99887768",
        "runner_os": "Linux 6.8 x86_64",
        "podman_version": "5.2.0",
        "oci_runtime": "crun",
        "rootless": True,
        "seccomp_profile_sha256": ev.PINNED_PODMAN_SECCOMP_SHA256,
        "vectors_total": 22,
        "vectors_passed": 22,
        "cleanup_confirmed": True,
        "runtime_verified": True,
        "synthetic": False,
        "verification_report_sha256": VALID_SHA256,
        "executed_at_utc": "2026-12-13T09:20:00Z",
        "target_sandbox_ood_evidence": {
            "sandbox_backend": "landlock-lsm",
            "ood_fault_scenarios_passed": 6,
            "autonomous_recovery_verified": True,
            "fallback_disabled": True,
            "evidence_sha256": VALID_SHA256,
        },
    }
    payload.update(overrides)
    digest = ev.compute_canonical_payload_sha256(payload)
    payload["signature"] = {
        "schema": ev.SIGNATURE_SCHEMA,
        "signature_scheme": "cosign-oidc-bundle-v0.3",
        "payload_sha256": digest,
        "signer_identity": "github-actions[bot]@users.noreply.github.com",
        "signed_at_utc": "2026-12-13T09:25:00Z",
        "git_commit": payload["commit_sha"],
        "workload_id": VALID_SHA256,
        "trusted_base_manifest_sha256": VALID_SHA256,
        "oidc_issuer": "https://token.actions.githubusercontent.com",
        "certificate_identity": "https://github.com/rafael-arkhe/arkhe-chain/.github/workflows/podman-containment-verify.yml@refs/tags/v0.2.0",
        "cosign_bundle_path": cosign_bundle_path,
    }
    return payload


def _write_signed_bundle(directory: Path, name: str, payload: dict[str, Any]) -> None:
    cosign_name = f"{name}.sigstore.json"
    statement = {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{"name": name, "digest": {"sha256": payload["signature"]["payload_sha256"]}}],
        "predicateType": "https://slsa.dev/provenance/v1",
        "predicate": {},
    }
    cosign = {
        "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
        "verificationMaterial": {"certificate": {"rawBytes": ""}},
        "dsseEnvelope": {
            "payloadType": "application/vnd.in-toto+json",
            "payload": base64.b64encode(json.dumps(statement).encode("utf-8")).decode("ascii"),
            "signatures": [],
        },
    }
    (directory / cosign_name).write_text(json.dumps(cosign), encoding="utf-8")
    (directory / name).write_text(json.dumps(payload), encoding="utf-8")


class TargetSandboxQualificationGateTests(unittest.TestCase):
    def test_bundle_without_sandbox_qualification_fails_release_gate(self) -> None:
        """Um bundle sem qualificação Landlock/Firecracker deve falhar o portão de release."""
        with tempfile.TemporaryDirectory() as td:
            repo = _copy_minimal_repo(Path(td))
            podman_dir = repo / rg.EVIDENCE_LEDGER_REL / "podman"
            podman_dir.mkdir(parents=True, exist_ok=True)

            bundle = _sign_podman_bundle(cosign_bundle_path="no-sandbox.json.sigstore.json")
            _write_signed_bundle(podman_dir, "no-sandbox.json", bundle)

            manifest = rg.build_release_gate_manifest(repo)
            gate = manifest["gates"]["podman_runtime_containment"]
            ga = manifest["release_tier"]["commercial_ga"]

            self.assertEqual(gate["external_evidence"]["status"], "OPEN")
            self.assertFalse(gate["external_evidence"]["runtime_verified"])
            self.assertEqual(gate["external_evidence"]["signed_evidence_bundles"], [])
            self.assertEqual(gate["overall_status"], "OPEN")
            self.assertIn("podman_runtime_containment", ga["external_evidence"]["blocking_gates"])
            self.assertFalse(ga["eligible"])

    def test_permissive_fallback_flags_fail_release_gate(self) -> None:
        """Qualquer fallback permissivo em produção deve ser rejeitado de forma fail-closed."""
        cases: list[tuple[str, dict[str, Any]]] = [
            (
                "permissive-allowed",
                {
                    rg.SANDBOX_QUALIFICATION_ENVELOPE_KEY: _valid_landlock_qualification(
                        permissive_fallback_allowed=True
                    )
                },
            ),
            (
                "fallback-mode-permissive",
                {
                    rg.SANDBOX_QUALIFICATION_ENVELOPE_KEY: _valid_firecracker_qualification(
                        fallback_mode="permissive"
                    )
                },
            ),
            (
                "fail-closed-disabled",
                {
                    rg.SANDBOX_QUALIFICATION_ENVELOPE_KEY: _valid_landlock_qualification(
                        enforce_fail_closed=False
                    )
                },
            ),
            (
                "top-level-dev-fallback",
                {
                    "allow_dev_fallback": True,
                    rg.SANDBOX_QUALIFICATION_ENVELOPE_KEY: _valid_landlock_qualification(),
                },
            ),
            (
                "nested-permissive-flag",
                {
                    rg.SANDBOX_QUALIFICATION_ENVELOPE_KEY: _valid_firecracker_qualification(
                        permissive_fallback=True
                    )
                },
            ),
        ]
        for case_name, overrides in cases:
            with self.subTest(case=case_name), tempfile.TemporaryDirectory() as td:
                repo = _copy_minimal_repo(Path(td))
                podman_dir = repo / rg.EVIDENCE_LEDGER_REL / "podman"
                podman_dir.mkdir(parents=True, exist_ok=True)

                filename = f"{case_name}.json"
                bundle = _sign_podman_bundle(
                    cosign_bundle_path=f"{filename}.sigstore.json", **overrides
                )
                _write_signed_bundle(podman_dir, filename, bundle)

                manifest = rg.build_release_gate_manifest(repo)
                gate = manifest["gates"]["podman_runtime_containment"]
                ga = manifest["release_tier"]["commercial_ga"]

                self.assertEqual(gate["overall_status"], "OPEN", msg=case_name)
                self.assertFalse(gate["external_evidence"]["runtime_verified"], msg=case_name)
                self.assertIn(
                    "podman_runtime_containment",
                    ga["external_evidence"]["blocking_gates"],
                    msg=case_name,
                )

    def test_inactive_or_unqualified_sandbox_fails_release_gate(self) -> None:
        """Sandbox inativo, ABI inferior a 4, KVM não verificado ou digest zerado devem falhar."""
        cases: list[tuple[str, dict[str, Any]]] = [
            ("backend-none", _valid_landlock_qualification(backend="none")),
            ("landlock-inactive", _valid_landlock_qualification(landlock_active=False)),
            ("landlock-abi-3", _valid_landlock_qualification(landlock_abi_version=3)),
            ("landlock-abi-bool", _valid_landlock_qualification(landlock_abi_version=True)),
            ("firecracker-inactive", _valid_firecracker_qualification(firecracker_active=False)),
            ("firecracker-no-kvm", _valid_firecracker_qualification(kvm_verified=False)),
            ("firecracker-no-jailer", _valid_firecracker_qualification(jailer_active=False)),
            (
                "zero-barrier-digest",
                _valid_landlock_qualification(barrier_qualification_sha256="0" * 64),
            ),
            ("staging-env", _valid_firecracker_qualification(target_environment="staging")),
            ("synthetic-qual", _valid_landlock_qualification(synthetic=True)),
        ]
        for case_name, qual in cases:
            with self.subTest(case=case_name), tempfile.TemporaryDirectory() as td:
                repo = _copy_minimal_repo(Path(td))
                podman_dir = repo / rg.EVIDENCE_LEDGER_REL / "podman"
                podman_dir.mkdir(parents=True, exist_ok=True)

                filename = f"{case_name}.json"
                bundle = _sign_podman_bundle(
                    cosign_bundle_path=f"{filename}.sigstore.json",
                    **{rg.SANDBOX_QUALIFICATION_ENVELOPE_KEY: qual},
                )
                _write_signed_bundle(podman_dir, filename, bundle)

                manifest = rg.build_release_gate_manifest(repo)
                gate = manifest["gates"]["podman_runtime_containment"]
                self.assertEqual(gate["overall_status"], "OPEN", msg=case_name)
                self.assertEqual(
                    gate["external_evidence"]["signed_evidence_bundles"], [], msg=case_name
                )

    def test_valid_landlock_qualification_closes_podman_gate(self) -> None:
        """Bundle assinado com Landlock LSM ABI >= 4 sem fallback permissivo fecha o portão."""
        with tempfile.TemporaryDirectory() as td:
            repo = _copy_minimal_repo(Path(td))
            podman_dir = repo / rg.EVIDENCE_LEDGER_REL / "podman"
            podman_dir.mkdir(parents=True, exist_ok=True)

            bundle = _sign_podman_bundle(
                cosign_bundle_path="valid-landlock.json.sigstore.json",
                **{rg.SANDBOX_QUALIFICATION_ENVELOPE_KEY: _valid_landlock_qualification()},
            )
            _write_signed_bundle(podman_dir, "valid-landlock.json", bundle)

            manifest = rg.build_release_gate_manifest(repo)
            gate = manifest["gates"]["podman_runtime_containment"]
            ga = manifest["release_tier"]["commercial_ga"]

            self.assertEqual(gate["external_evidence"]["status"], "CLOSED")
            self.assertTrue(gate["external_evidence"]["runtime_verified"])
            self.assertEqual(
                gate["external_evidence"]["signed_evidence_bundles"],
                ["evidence/release-ledger/podman/valid-landlock.json"],
            )
            self.assertEqual(gate["overall_status"], "CLOSED")
            self.assertNotIn(
                "podman_runtime_containment", ga["external_evidence"]["blocking_gates"]
            )

    def test_valid_firecracker_qualification_closes_podman_gate(self) -> None:
        """Bundle assinado com Firecracker (KVM + jailer) sem fallback permissivo fecha o portão."""
        with tempfile.TemporaryDirectory() as td:
            repo = _copy_minimal_repo(Path(td))
            podman_dir = repo / rg.EVIDENCE_LEDGER_REL / "podman"
            podman_dir.mkdir(parents=True, exist_ok=True)

            bundle = _sign_podman_bundle(
                cosign_bundle_path="valid-firecracker.json.sigstore.json",
                **{rg.SANDBOX_QUALIFICATION_ENVELOPE_KEY: _valid_firecracker_qualification()},
            )
            _write_signed_bundle(podman_dir, "valid-firecracker.json", bundle)

            manifest = rg.build_release_gate_manifest(repo)
            gate = manifest["gates"]["podman_runtime_containment"]
            ga = manifest["release_tier"]["commercial_ga"]

            self.assertEqual(gate["external_evidence"]["status"], "CLOSED")
            self.assertTrue(gate["external_evidence"]["runtime_verified"])
            self.assertEqual(
                gate["external_evidence"]["signed_evidence_bundles"],
                ["evidence/release-ledger/podman/valid-firecracker.json"],
            )
            self.assertEqual(gate["overall_status"], "CLOSED")
            self.assertNotIn(
                "podman_runtime_containment", ga["external_evidence"]["blocking_gates"]
            )

    def test_validate_target_sandbox_qualification_contract_error_codes(self) -> None:
        """Contrato TargetSandboxQualification emite códigos de erro determinísticos."""
        missing = rg.validate_target_sandbox_qualification({})
        self.assertFalse(missing.ok)
        self.assertIsNone(missing.qualification)
        self.assertIn(rg.ERR_SANDBOX_QUALIFICATION_MISSING, missing.error_codes)

        permissive = rg.validate_target_sandbox_qualification(
            {
                rg.SANDBOX_QUALIFICATION_ENVELOPE_KEY: _valid_landlock_qualification(
                    permissive_fallback_allowed=True
                )
            }
        )
        self.assertFalse(permissive.ok)
        self.assertIn(rg.ERR_SANDBOX_PERMISSIVE_FALLBACK_FORBIDDEN, permissive.error_codes)

        bad_abi = rg.validate_target_sandbox_qualification(
            {
                rg.SANDBOX_QUALIFICATION_ENVELOPE_KEY: _valid_landlock_qualification(
                    landlock_abi_version=2
                )
            }
        )
        self.assertFalse(bad_abi.ok)
        self.assertIn(rg.ERR_SANDBOX_LANDLOCK_ABI_UNSUPPORTED, bad_abi.error_codes)

        bad_fc = rg.validate_target_sandbox_qualification(
            {
                rg.SANDBOX_QUALIFICATION_ENVELOPE_KEY: _valid_firecracker_qualification(
                    kvm_verified=False
                )
            }
        )
        self.assertFalse(bad_fc.ok)
        self.assertIn(rg.ERR_SANDBOX_FIRECRACKER_KVM_UNVERIFIED, bad_fc.error_codes)

        valid = rg.validate_target_sandbox_qualification(
            {rg.SANDBOX_QUALIFICATION_ENVELOPE_KEY: _valid_landlock_qualification()}
        )
        self.assertTrue(valid.ok, msg=valid.errors)
        self.assertEqual(valid.error_codes, ())
        self.assertIsInstance(valid.qualification, rg.TargetSandboxQualification)
        assert valid.qualification is not None
        self.assertEqual(valid.qualification.backend, "landlock-lsm")
        self.assertFalse(valid.qualification.permissive_fallback_allowed)
        self.assertTrue(valid.qualification.enforce_fail_closed)

    def test_barrier_digest_with_trailing_newline_fails_closed(self) -> None:
        """Digest SHA-256 com '\\n' ou '\\r\\n' final deve falhar fechado e reutilizar ev.HEX64_RE."""
        self.assertIs(rg.HEX64_RE, ev.HEX64_RE)

        for suffix in ("\n", "\r\n"):
            with self.subTest(suffix=repr(suffix)):
                result = rg.validate_target_sandbox_qualification(
                    {
                        rg.SANDBOX_QUALIFICATION_ENVELOPE_KEY: _valid_landlock_qualification(
                            barrier_qualification_sha256=VALID_SHA256 + suffix
                        )
                    }
                )
                self.assertIs(result.ok, False)
                self.assertIsNone(result.qualification)
                self.assertIn(rg.ERR_SANDBOX_BARRIER_DIGEST_INVALID, result.error_codes)

        trailing_newline_digest = f"{VALID_SHA256}\n"
        with tempfile.TemporaryDirectory() as td:
            repo = _copy_minimal_repo(Path(td))
            podman_dir = repo / rg.EVIDENCE_LEDGER_REL / "podman"
            podman_dir.mkdir(parents=True, exist_ok=True)

            bundle = _sign_podman_bundle(
                cosign_bundle_path="trailing-newline-digest.json.sigstore.json",
                **{
                    rg.SANDBOX_QUALIFICATION_ENVELOPE_KEY: _valid_landlock_qualification(
                        barrier_qualification_sha256=trailing_newline_digest
                    )
                },
            )
            _write_signed_bundle(podman_dir, "trailing-newline-digest.json", bundle)

            manifest = rg.build_release_gate_manifest(repo)
            gate = manifest["gates"]["podman_runtime_containment"]
            self.assertEqual(gate["overall_status"], "OPEN")
            self.assertEqual(gate["external_evidence"]["signed_evidence_bundles"], [])


class EphemeralCodeInterpreterSandboxTests(unittest.TestCase):
    """Testes consumidores do executor REPL Python/SQL efêmero em `packaging/sandbox/`."""

    @staticmethod
    def _import_code_interpreter() -> Any:
        sandbox_dir = str(ROOT / "packaging" / "sandbox")
        if sandbox_dir not in sys.path:
            sys.path.insert(0, sandbox_dir)
        import code_interpreter  # type: ignore[import-not-found]

        return code_interpreter

    def test_reuses_export_sandbox_policy_and_fails_closed_in_production_without_landlock(
        self,
    ) -> None:
        """Reaproveita `scripts/export_sandbox_policy.mjs` e falha fechado sem Landlock/Firecracker."""
        ci = self._import_code_interpreter()
        policy = ci.load_exported_sandbox_policy(repo_root=ROOT)
        self.assertIn("--network=none", policy.arguments)
        self.assertIn("--read-only", policy.arguments)
        self.assertEqual(policy.seccomp_sha256, ci.PINNED_SECCOMP_PROFILE_SHA256)

        interpreter = ci.LandlockCodeInterpreter(
            exported_policy=policy,
            capability_probe=lambda: ci.KernelSandboxCapabilities(
                landlock_abi_version=None,
                landlock_supported=False,
                firecracker_available=False,
                linux_namespaces_supported=True,
            ),
        )
        prod_spec = ci.SandboxExecSpec(
            code="print(40 + 2)",
            language="python",
            target_environment="production",
        )
        self.assertEqual(prod_spec.required_capability, ci.CODE_INTERPRETER_PYTHON_CAPABILITY)
        with self.assertRaises(ci.SandboxUnavailableError):
            interpreter.execute(prod_spec)

        with self.assertRaises(ci.SandboxContractError):
            ci.SandboxExecSpec(code="print(1)", allow_network=True)
        with self.assertRaises(ci.SandboxContractError):
            ci.SandboxExecSpec(code="print(1)", read_only_fs=False)

    def test_code_interpreter_enforces_egress_fs_timeout_memory_and_sql(self) -> None:
        """Valida execução Python/SQL, bloqueio de egress, escrita FS, timeout e RLIMIT_AS."""
        ci = self._import_code_interpreter()
        interpreter = ci.LandlockCodeInterpreter(repo_root=ROOT)

        # 1. Python determinístico com recibo canônico.
        py_spec = ci.SandboxExecSpec(
            code="print(6 * 7)",
            language="python",
            target_environment="ci",
        )
        py_receipt = interpreter.execute(py_spec)
        self.assertEqual(py_receipt.exit_code, 0, msg=py_receipt.stderr)
        self.assertFalse(py_receipt.timed_out)
        self.assertEqual(py_receipt.stdout.strip(), "42")
        self.assertEqual(py_receipt.code_sha256, py_spec.code_sha256)
        self.assertEqual(py_receipt.stdout_sha256, ci.sha256_text(py_receipt.stdout))
        self.assertEqual(
            py_receipt.policy_digest_sha256, interpreter.exported_policy.policy_digest_sha256
        )

        # 2. SQL efêmero in-memory determinístico.
        sql_spec = ci.SandboxExecSpec(
            code="SELECT nome, total FROM contas ORDER BY total DESC;",
            language="sql",
            sql_schema_statements=(
                "CREATE TABLE contas (nome TEXT, total INTEGER);",
                "INSERT INTO contas VALUES ('alpha', 10), ('beta', 25);",
            ),
            target_environment="ci",
        )
        sql_receipt = interpreter.execute(sql_spec)
        self.assertEqual(sql_receipt.exit_code, 0, msg=sql_receipt.stderr)
        self.assertEqual(
            json.loads(sql_receipt.stdout),
            {"columns": ["nome", "total"], "rows": [["beta", 25], ["alpha", 10]]},
        )

        # 3. Egress bloqueado por CLONE_NEWNET.
        egress_spec = ci.SandboxExecSpec(
            code=(
                "import socket\n"
                "s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n"
                "s.settimeout(1.0)\n"
                "s.connect(('1.1.1.1', 80))\n"
            ),
            language="python",
            target_environment="ci",
        )
        egress_receipt = interpreter.execute(egress_spec)
        self.assertNotEqual(egress_receipt.exit_code, 0)
        self.assertIn("OSError", egress_receipt.stderr)

        # 4. Escrita em filesystem (workspace e /tmp) bloqueada em modo read-only.
        for path_expr in ("'escape.txt'", "'/tmp/arkhe_escape_test.txt'"):
            fs_spec = ci.SandboxExecSpec(
                code=f"open({path_expr}, 'w').write('forbidden')",
                language="python",
                target_environment="ci",
            )
            fs_receipt = interpreter.execute(fs_spec)
            self.assertNotEqual(fs_receipt.exit_code, 0, msg=path_expr)
            self.assertTrue(
                "PermissionError" in fs_receipt.stderr or "OSError" in fs_receipt.stderr,
                msg=fs_receipt.stderr,
            )

        # 5. Timeout rígido encerra loop infinito.
        timeout_spec = ci.SandboxExecSpec(
            code="import time\ntime.sleep(5)\n",
            language="python",
            timeout_seconds=0.4,
            target_environment="ci",
        )
        timeout_receipt = interpreter.execute(timeout_spec)
        self.assertTrue(timeout_receipt.timed_out)
        self.assertNotEqual(timeout_receipt.exit_code, 0)

        # 6. Limite de memória RLIMIT_AS bloqueia alocação excessiva.
        mem_spec = ci.SandboxExecSpec(
            code="buf = bytearray(256 * 1024 * 1024)\nprint(len(buf))\n",
            language="python",
            max_memory_bytes=128 * 1024 * 1024,
            target_environment="ci",
        )
        mem_receipt = interpreter.execute(mem_spec)
        self.assertNotEqual(mem_receipt.exit_code, 0)
        self.assertIn("MemoryError", mem_receipt.stderr)

    def test_firecracker_backend_fails_closed_without_real_runner_and_enforces_nfc_digest(
        self,
    ) -> None:
        """Garante fail-closed sem runner Firecracker real e equivalência NFC/NFD nos digests."""
        ci = self._import_code_interpreter()
        policy = ci.load_exported_sandbox_policy(repo_root=ROOT)
        fc_only_caps = lambda: ci.KernelSandboxCapabilities(  # noqa: E731
            landlock_abi_version=None,
            landlock_supported=False,
            firecracker_available=True,
            linux_namespaces_supported=True,
        )

        # (a) Sem firecracker_runner, produção e seleção explícita falham fechadas sem rodar no host.
        interpreter_no_runner = ci.LandlockCodeInterpreter(
            exported_policy=policy,
            capability_probe=fc_only_caps,
        )
        with mock.patch.object(
            ci.subprocess,
            "run",
            side_effect=AssertionError(
                "FAIL_CLOSED: fallback para subprocess.run no host proibido."
            ),
        ) as mock_subprocess_run:
            for env_name, backend_name in (
                ("production", "firecracker-microvm"),
                ("production", "auto"),
                ("ci", "firecracker-microvm"),
            ):
                spec = ci.SandboxExecSpec(
                    code="print('host-escape-forbidden')",
                    language="python",
                    isolation_backend=backend_name,
                    target_environment=env_name,
                )
                with self.assertRaises(ci.SandboxUnavailableError) as ctx:
                    interpreter_no_runner.execute(spec)
                self.assertIn("FAIL_CLOSED:", str(ctx.exception))
            mock_subprocess_run.assert_not_called()

        # Com firecracker_runner injetado, delega exclusivamente ao runner (sem subprocess.run).
        received_specs: list[Any] = []

        def fake_firecracker_runner(spec: Any) -> Any:
            received_specs.append(spec)
            stdout = "microvm-ok\n"
            stderr = ""
            return ci.SandboxExecReceipt(
                code_sha256=spec.code_sha256,
                stdout_sha256=ci.sha256_text(stdout),
                stderr_sha256=ci.sha256_text(stderr),
                limits=spec.limits_dict(),
                isolation_backend="firecracker-microvm",
                exit_code=0,
                timed_out=False,
                stdout=stdout,
                stderr=stderr,
                policy_digest_sha256=policy.policy_digest_sha256,
            )

        self.assertIsInstance(fake_firecracker_runner, ci.FirecrackerRunner)
        interpreter_with_runner = ci.LandlockCodeInterpreter(
            exported_policy=policy,
            capability_probe=fc_only_caps,
            firecracker_runner=fake_firecracker_runner,
        )
        fc_spec = ci.SandboxExecSpec(
            code="print('microvm')",
            language="python",
            isolation_backend="firecracker-microvm",
            target_environment="production",
        )
        with mock.patch.object(ci.subprocess, "run") as mock_subprocess_run:
            fc_receipt = interpreter_with_runner.execute(fc_spec)
            mock_subprocess_run.assert_not_called()
        self.assertEqual(len(received_specs), 1)
        self.assertEqual(fc_receipt.isolation_backend, "firecracker-microvm")
        self.assertEqual(fc_receipt.stdout, "microvm-ok\n")

        # (b) Normalização canônica UTF-8 -> NFC -> JCS para strings e chaves de dicionário.
        text_nfc = unicodedata.normalize("NFC", "Atenção")
        text_nfd = unicodedata.normalize("NFD", "Atenção")
        self.assertNotEqual(text_nfc, text_nfd)

        self.assertEqual(ci.sha256_text(text_nfc), ci.sha256_text(text_nfd))

        payload_nfc = {
            "schema": ci.SANDBOX_EXEC_RECEIPT_SCHEMA,
            "isolation_backend": "landlock-lsm",
            text_nfc: text_nfc,
            "nested": [text_nfc, {"chave": text_nfc}],
        }
        payload_nfd = {
            "schema": ci.SANDBOX_EXEC_RECEIPT_SCHEMA,
            "isolation_backend": "landlock-lsm",
            text_nfd: text_nfd,
            "nested": [text_nfd, {"chave": text_nfd}],
        }
        self.assertEqual(
            ci.canonical_json_dumps(payload_nfc),
            ci.canonical_json_dumps(payload_nfd),
        )
        self.assertEqual(
            ci.compute_sandbox_receipt_digest(payload_nfc),
            ci.compute_sandbox_receipt_digest(payload_nfd),
        )


if __name__ == "__main__":
    unittest.main()
