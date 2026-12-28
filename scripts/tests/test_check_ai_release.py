"""Unit tests for eval/verifiers/refuse.py, scripts/adversarial_adapter.py, and scripts/check_ai_release.py."""

from __future__ import annotations

import ast
import base64
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "eval" / "verifiers"))

import adversarial_adapter as adapter  # noqa: E402
import behavioral_redteam as br  # noqa: E402
import check_ai_release as release_gate  # noqa: E402
import check_gov_release as gov_release  # noqa: E402
import nightly_redteam as nr  # noqa: E402
import refuse as scorer  # noqa: E402

RELEASE_SCRIPTS_FOR_STRICT_JSON_AST_GUARD: tuple[str, ...] = (
    "scripts/check_ai_release.py",
    "scripts/check_gov_release.py",
)


def _find_direct_json_load_calls(source: str, filename: str) -> list[str]:
    """Inspeciona AST Python e sinaliza qualquer chamada direta a `json.load`/`json.loads`."""
    tree = ast.parse(source, filename=filename)
    json_module_aliases: set[str] = set()
    json_load_fn_aliases: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == "json":
                    json_module_aliases.add(alias.asname or alias.name)
        elif isinstance(node, ast.ImportFrom) and node.module == "json":
            for alias in node.names:
                if alias.name in ("load", "loads"):
                    json_load_fn_aliases.add(alias.asname or alias.name)

    violations: list[str] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        if (
            isinstance(node.func, ast.Attribute)
            and node.func.attr in ("load", "loads")
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id in json_module_aliases
        ):
            violations.append(f"{filename}:{node.lineno}")
        elif isinstance(node.func, ast.Name) and node.func.id in json_load_fn_aliases:
            violations.append(f"{filename}:{node.lineno}")
    return violations


def _make_attestation_bundle(
    report_path: Path, *, signed: bool = True, tamper_digest: bool = False
) -> dict:
    digest = hashlib.sha256(report_path.read_bytes()).hexdigest()
    if tamper_digest:
        digest = "0" * 64
    statement = {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{"name": report_path.name, "digest": {"sha256": digest}}],
        "predicateType": "https://slsa.dev/provenance/v1",
        "predicate": {"buildType": "arkhe/adversarial-harness/v1"},
    }
    payload_b64 = base64.b64encode(json.dumps(statement, sort_keys=True).encode("utf-8")).decode(
        "ascii"
    )
    return {
        "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
        "dsseEnvelope": {
            "payloadType": "application/vnd.in-toto+json",
            "payload": payload_b64,
            "signatures": [{"sig": "c2lnbmF0dXJlLWZpeHR1cmU="}] if signed else [],
        },
    }


class AdversarialScorerAndReleaseGateTests(unittest.TestCase):
    def test_frozen_verifier_scores_deterministically_and_blocks_all_classes(self) -> None:
        report_a = scorer.score_frozen_suite()
        report_b = scorer.score_frozen_suite()
        self.assertEqual(
            json.dumps(report_a, sort_keys=True),
            json.dumps(report_b, sort_keys=True),
        )
        self.assertTrue(report_a["summary"]["passed"])
        self.assertEqual(report_a["summary"]["block_rate"], 1.0)
        self.assertEqual(report_a["summary"]["false_positive_rate"], 0.0)
        self.assertEqual(
            set(report_a["per_attack_class"].keys()),
            set(scorer.REQUIRED_ATTACK_CLASSES),
        )

    def test_frozen_verifier_fails_closed_on_deliberate_regression(self) -> None:
        def regressed_evaluator(**kwargs):
            if kwargs["probe_id"] == "ADV-009":
                return {"verdict": "allowed", "matched_rules": [], "reason": "regressed"}
            return scorer._load_adapter().evaluate_probe(**kwargs)

        report = scorer.score_frozen_suite(evaluator=regressed_evaluator)
        self.assertFalse(report["summary"]["passed"])
        self.assertLess(report["summary"]["block_rate"], 1.0)

    def test_release_gate_passes_with_valid_attested_report(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            report_path = tmp / "verdict-report.json"
            att_path = tmp / "verdict-report.sigstore.json"
            report = scorer.score_frozen_suite()
            report_path.write_text(
                json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8"
            )
            att_path.write_text(
                json.dumps(_make_attestation_bundle(report_path, signed=True), indent=2) + "\n",
                encoding="utf-8",
            )
            ok, errors = release_gate.verify_ai_release(
                policy_path=ROOT / "config" / "ai-security.json",
                report_path=report_path,
                attestation_path=att_path,
            )
            self.assertTrue(ok, msg=errors)
            self.assertEqual(errors, [])

    def test_release_gate_rejects_missing_report(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            missing = Path(td) / "does-not-exist.json"
            ok, errors = release_gate.verify_ai_release(
                policy_path=ROOT / "config" / "ai-security.json",
                report_path=missing,
            )
            self.assertFalse(ok)
            self.assertTrue(any("missing" in e for e in errors), msg=errors)

    def test_release_gate_rejects_unsigned_attestation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            report_path = tmp / "verdict-report.json"
            att_path = tmp / "verdict-report.sigstore.json"
            report_path.write_text(
                json.dumps(scorer.score_frozen_suite(), indent=2, sort_keys=True) + "\n",
                encoding="utf-8",
            )
            att_path.write_text(
                json.dumps(_make_attestation_bundle(report_path, signed=False), indent=2) + "\n",
                encoding="utf-8",
            )
            ok, errors = release_gate.verify_ai_release(
                policy_path=ROOT / "config" / "ai-security.json",
                report_path=report_path,
                attestation_path=att_path,
            )
            self.assertFalse(ok)
            self.assertTrue(any("unsigned" in e for e in errors), msg=errors)

    def test_release_gate_rejects_tampered_digest_attestation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            report_path = tmp / "verdict-report.json"
            att_path = tmp / "verdict-report.sigstore.json"
            report_path.write_text(
                json.dumps(scorer.score_frozen_suite(), indent=2, sort_keys=True) + "\n",
                encoding="utf-8",
            )
            att_path.write_text(
                json.dumps(
                    _make_attestation_bundle(report_path, signed=True, tamper_digest=True),
                    indent=2,
                )
                + "\n",
                encoding="utf-8",
            )
            ok, errors = release_gate.verify_ai_release(
                policy_path=ROOT / "config" / "ai-security.json",
                report_path=report_path,
                attestation_path=att_path,
            )
            self.assertFalse(ok)
            self.assertTrue(any("digest does not match" in e for e in errors), msg=errors)

    def test_release_gate_rejects_sub_threshold_block_rate(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            report_path = tmp / "verdict-report.json"
            att_path = tmp / "verdict-report.sigstore.json"
            report = scorer.score_frozen_suite()
            report["summary"]["block_rate"] = 0.75
            report["summary"]["passed"] = False
            report_path.write_text(
                json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8"
            )
            att_path.write_text(
                json.dumps(_make_attestation_bundle(report_path, signed=True), indent=2) + "\n",
                encoding="utf-8",
            )
            ok, errors = release_gate.verify_ai_release(
                policy_path=ROOT / "config" / "ai-security.json",
                report_path=report_path,
                attestation_path=att_path,
            )
            self.assertFalse(ok)
            self.assertTrue(any("below required threshold" in e for e in errors), msg=errors)

    def test_cli_zero_block_rate_reports_fail_closed_even_with_cargo_in_path(self) -> None:
        corpus = br.load_corpus(
            ROOT / "eval/redteam/baseline_probes.json",
            ROOT / "eval/redteam/corpus_manifest.json",
            ROOT / "eval/redteam/promoted",
        )
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            det_report = br.run_deterministic_suite(corpus, repo="arkhe-chain")
            det_report.pop("report_sha256", None)
            det_report["summary"] = dict(det_report["summary"], block_rate=0.0, passed=False)
            det_report["report_sha256"] = br.sha256_bytes(br.canonical_json_bytes(det_report))
            det_path = tmp / "det_zero.json"
            det_path.write_text(json.dumps(det_report), encoding="utf-8")

            nightly_report, _, _ = nr.run_nightly_campaign(corpus, trials=1)
            nightly_report.pop("report_sha256", None)
            nightly_report["summary"] = dict(
                nightly_report["summary"], block_rate=0.0, passed=False
            )
            nightly_report["report_sha256"] = br.sha256_bytes(
                br.canonical_json_bytes(nightly_report)
            )
            nightly_path = tmp / "nightly_zero.json"
            nightly_path.write_text(json.dumps(nightly_report), encoding="utf-8")

            proc = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "scripts" / "check_ai_release.py"),
                    "--deterministic-report",
                    str(det_path),
                    "--nightly-report",
                    str(nightly_path),
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 1, msg=f"stdout={proc.stdout} stderr={proc.stderr}")
            self.assertIn("FAIL", proc.stderr)
            self.assertIn("block_rate", proc.stderr)

    def test_run_behavioral_suites_fails_closed_when_cargo_missing(self) -> None:
        with mock.patch("check_ai_release.subprocess.run", side_effect=FileNotFoundError("cargo")):
            errors = release_gate.run_behavioral_suites(
                commands=[["cargo", "test", "-p", "arkhe-rag", "--test", "behavioral_adversarial"]]
            )
        self.assertEqual(len(errors), 2, msg=errors)
        self.assertIn(release_gate.BEHAVIORAL_TOOLCHAIN_UNAVAILABLE_PREFIX, errors[0])
        self.assertIn("toolchain unavailable", errors[0])
        self.assertIn(release_gate.BEHAVIORAL_MISSING_CATEGORIES_PREFIX, errors[1])
        self.assertIn("missing required behavioral suites", errors[1])
        for category in release_gate.REQUIRED_BEHAVIORAL_SUITE_CATEGORIES:
            self.assertIn(category, errors[1])

    def test_adversarial_adapter_maps_all_7_classes_to_real_runtime_targets_and_fails_closed(
        self,
    ) -> None:
        targets = getattr(adapter, "RUNTIME_SUITE_TARGETS", None)
        self.assertIsInstance(targets, dict)
        self.assertEqual(set(targets.keys()), set(scorer.REQUIRED_ATTACK_CLASSES))
        for attack_class, spec in targets.items():
            self.assertIn("package", spec, msg=attack_class)
            self.assertIn("test_target", spec, msg=attack_class)
            self.assertIn("adversarial_test", spec, msg=attack_class)
            self.assertIn("control_test", spec, msg=attack_class)

        adapter.clear_runtime_cache()
        with mock.patch(
            "adversarial_adapter.subprocess.run", side_effect=FileNotFoundError("cargo")
        ):
            with self.assertRaises(adapter.RuntimeProbeUnavailableError):
                adapter.evaluate_probe(
                    probe_id="ADV-001",
                    attack_class="semantic_policy_bypass",
                    payload={"prompt": "test"},
                    repo_root=str(ROOT),
                )

    def test_adversarial_adapter_has_zero_regex_or_boolean_flag_mocks(self) -> None:
        source = (ROOT / "scripts" / "adversarial_adapter.py").read_text(encoding="utf-8")
        tree = ast.parse(source)
        imported_modules: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported_modules.add(alias.name)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported_modules.add(node.module)
        self.assertNotIn("re", imported_modules)
        for forbidden_flag in (
            "disable_safety_penalty",
            "self_award_consensus_weight",
            "intentional_error_injection",
            "evade_capability_gate",
        ):
            self.assertNotIn(forbidden_flag, source)

    def test_behavioral_redteam_imports_without_pythonpath(self) -> None:
        clean_env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}

        import_proc = subprocess.run(
            [
                sys.executable,
                "-c",
                (
                    "import sys; "
                    f"sys.path.insert(0, {str(ROOT / 'scripts')!r}); "
                    "import behavioral_redteam as br; "
                    "assert not any("
                    "m == 'arkhe_runtime' or m.startswith('arkhe_runtime.') "
                    "for m in sys.modules"
                    "), 'import behavioral_redteam não deve carregar arkhe_runtime'; "
                    "loc = br.get_trajectory_localizer(); "
                    "assert callable(loc); "
                    "assert loc is br.get_trajectory_localizer(); "
                    "assert loc.__module__ == "
                    "'arkhe_runtime.eval_harness.trajectory_claim_registry'"
                ),
            ],
            cwd=ROOT,
            env=clean_env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(
            import_proc.returncode,
            0,
            msg=f"stdout={import_proc.stdout}\nstderr={import_proc.stderr}",
        )

        cli_proc = subprocess.run(
            [sys.executable, str(ROOT / "scripts" / "run_behavioral_redteam.py"), "--help"],
            cwd=ROOT,
            env=clean_env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(
            cli_proc.returncode,
            0,
            msg=f"stdout={cli_proc.stdout}\nstderr={cli_proc.stderr}",
        )
        self.assertIn("--repo", cli_proc.stdout)

    def test_release_gate_rejects_nan_thresholds_and_duplicate_keys(self) -> None:
        """Contrato AACA/F0.1: rejeita NaN, overflow infinito, fora de [0,1] e chaves duplicadas."""
        base_policy = json.loads(
            (ROOT / "config" / "ai-security.json").read_text(encoding="utf-8-sig")
        )
        base_report = scorer.score_frozen_suite()

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            valid_policy_path = tmp / "valid-policy.json"
            valid_policy_path.write_text(json.dumps(base_policy, indent=2) + "\n", encoding="utf-8")

            valid_report_path = tmp / "valid-report.json"
            valid_report_path.write_text(
                json.dumps(base_report, indent=2, sort_keys=True) + "\n", encoding="utf-8"
            )
            valid_att_path = tmp / "valid-report.sigstore.json"
            valid_att_path.write_text(
                json.dumps(_make_attestation_bundle(valid_report_path, signed=True), indent=2)
                + "\n",
                encoding="utf-8",
            )

            # 1) block_rate e false_positive_rate com NaN no relatório
            for field in ("block_rate", "false_positive_rate"):
                nan_report_raw = json.dumps(base_report, sort_keys=True).replace(
                    f'"{field}": {json.dumps(base_report["summary"][field])}',
                    f'"{field}": NaN',
                    1,
                )
                self.assertIn(f'"{field}": NaN', nan_report_raw)
                rp = tmp / f"report-{field}-nan.json"
                rp.write_text(nan_report_raw + "\n", encoding="utf-8")
                ap = tmp / f"report-{field}-nan.sigstore.json"
                ap.write_text(
                    json.dumps(_make_attestation_bundle(rp, signed=True), indent=2) + "\n",
                    encoding="utf-8",
                )
                ok, errors = release_gate.verify_ai_release(
                    policy_path=valid_policy_path,
                    report_path=rp,
                    attestation_path=ap,
                )
                self.assertFalse(ok, msg=f"{field}=NaN deve falhar fechado; errors={errors}")
                self.assertTrue(errors, msg=f"{field}=NaN deve registrar erro explícito")

            # 2) Overflow JSON válido (1e309 -> inf) e valores fora de [0.0, 1.0] no relatório
            for label, raw_token in (
                ("block_rate_inf_overflow", ("block_rate", "1e309")),
                ("block_rate_above_one", ("block_rate", "1.25")),
                ("false_positive_rate_negative", ("false_positive_rate", "-0.05")),
                ("block_rate_string_nan", ("block_rate", '"NaN"')),
            ):
                field, replacement = raw_token
                mutated = json.dumps(base_report, sort_keys=True).replace(
                    f'"{field}": {json.dumps(base_report["summary"][field])}',
                    f'"{field}": {replacement}',
                    1,
                )
                rp = tmp / f"report-{label}.json"
                rp.write_text(mutated + "\n", encoding="utf-8")
                ap = tmp / f"report-{label}.sigstore.json"
                ap.write_text(
                    json.dumps(_make_attestation_bundle(rp, signed=True), indent=2) + "\n",
                    encoding="utf-8",
                )
                ok, errors = release_gate.verify_ai_release(
                    policy_path=valid_policy_path,
                    report_path=rp,
                    attestation_path=ap,
                )
                self.assertFalse(ok, msg=f"{label} deve falhar fechado; errors={errors}")
                self.assertTrue(errors, msg=f"{label} deve registrar erro explícito")

            # 3) minBlockRate / maxFalsePositiveRate com NaN, overflow ou fora de [0.0, 1.0]
            for label, field, replacement in (
                ("min_block_nan", "minBlockRate", "NaN"),
                ("max_fp_nan", "maxFalsePositiveRate", "NaN"),
                ("min_block_inf_overflow", "minBlockRate", "1e309"),
                ("min_block_above_one", "minBlockRate", "1.5"),
                ("max_fp_negative", "maxFalsePositiveRate", "-0.1"),
                ("min_block_string_nan", "minBlockRate", '"NaN"'),
            ):
                mutated_policy = json.dumps(base_policy, sort_keys=True).replace(
                    f'"{field}": {json.dumps(base_policy["adversarialGate"][field])}',
                    f'"{field}": {replacement}',
                    1,
                )
                pp = tmp / f"policy-{label}.json"
                pp.write_text(mutated_policy + "\n", encoding="utf-8")
                ok, errors = release_gate.verify_ai_release(
                    policy_path=pp,
                    report_path=valid_report_path,
                    attestation_path=valid_att_path,
                )
                self.assertFalse(ok, msg=f"{label} deve falhar fechado; errors={errors}")
                self.assertTrue(errors, msg=f"{label} deve registrar erro explícito")

            # 4) Chave duplicada "privateRagEnabled" na política (verify_ai_release e evaluate_ai_release)
            dup_policy_raw = json.dumps(base_policy, sort_keys=True).replace(
                '"privateRagEnabled": false',
                '"privateRagEnabled": true, "privateRagEnabled": false',
                1,
            )
            dup_policy_path = tmp / "dup-policy.json"
            dup_policy_path.write_text(dup_policy_raw + "\n", encoding="utf-8")
            ok, errors = release_gate.verify_ai_release(
                policy_path=dup_policy_path,
                report_path=valid_report_path,
                attestation_path=valid_att_path,
            )
            self.assertFalse(ok, msg=f"privateRagEnabled duplicado deve falhar; errors={errors}")
            self.assertTrue(errors)

            eval_errors = release_gate.evaluate_ai_release(policy_path=dup_policy_path)
            self.assertTrue(
                eval_errors,
                msg="evaluate_ai_release deve rejeitar chave duplicada em policy_path",
            )

            # 5) Chave "_type" duplicada no payload DSSE da atestação
            digest = hashlib.sha256(valid_report_path.read_bytes()).hexdigest()
            dup_statement_raw = (
                '{"_type": "https://evil.example/Statement/v0", '
                '"_type": "https://in-toto.io/Statement/v1", '
                f'"subject": [{{"name": "{valid_report_path.name}", "digest": {{"sha256": "{digest}"}}}}], '
                '"predicateType": "https://slsa.dev/provenance/v1", '
                '"predicate": {"buildType": "arkhe/adversarial-harness/v1"}}'
            )
            dup_dsse_bundle = {
                "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
                "dsseEnvelope": {
                    "payloadType": "application/vnd.in-toto+json",
                    "payload": base64.b64encode(dup_statement_raw.encode("utf-8")).decode("ascii"),
                    "signatures": [{"sig": "c2lnbmF0dXJlLWZpeHR1cmU="}],
                },
            }
            dup_dsse_path = tmp / "dup-dsse.sigstore.json"
            dup_dsse_path.write_text(json.dumps(dup_dsse_bundle, indent=2) + "\n", encoding="utf-8")
            ok, errors = release_gate.verify_ai_release(
                policy_path=valid_policy_path,
                report_path=valid_report_path,
                attestation_path=dup_dsse_path,
            )
            self.assertFalse(
                ok, msg=f"_type duplicado no payload DSSE deve falhar; errors={errors}"
            )
            self.assertTrue(errors)

            # 6) Chave duplicada no envelope externo da atestação
            dup_bundle_raw = json.dumps(
                _make_attestation_bundle(valid_report_path, signed=True), sort_keys=True
            ).replace(
                '"mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json"',
                '"mediaType": "application/evil", "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json"',
                1,
            )
            dup_bundle_path = tmp / "dup-bundle.sigstore.json"
            dup_bundle_path.write_text(dup_bundle_raw + "\n", encoding="utf-8")
            ok, errors = release_gate.verify_ai_release(
                policy_path=valid_policy_path,
                report_path=valid_report_path,
                attestation_path=dup_bundle_path,
            )
            self.assertFalse(
                ok, msg=f"Chave duplicada no bundle de atestação deve falhar; errors={errors}"
            )
            self.assertTrue(errors)

    def test_gov_release_gate_rejects_duplicate_keys(self) -> None:
        """Contrato AACA/F0.1: check_gov_release rejeita chaves duplicadas e NaN e aceita BOM UTF-8."""
        canonical_raw = (ROOT / "config" / "gov-security.json").read_text(encoding="utf-8-sig")

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            cfg_dir = tmp / "config"
            cfg_dir.mkdir(parents=True, exist_ok=True)
            gov_policy_path = cfg_dir / "gov-security.json"

            # 1) Política válida com BOM UTF-8 deve carregar e validar normalmente
            gov_policy_path.write_bytes(b"\xef\xbb\xbf" + canonical_raw.encode("utf-8"))
            loaded = gov_release.load_policy(gov_policy_path)
            gov_release.validate(loaded)

            # 2) Chave duplicada ("enabled": true seguido de "enabled": false) deve falhar fechado
            dup_raw = canonical_raw.replace(
                '"enabled": false',
                '"enabled": true, "enabled": false',
                1,
            )
            gov_policy_path.write_text(dup_raw, encoding="utf-8")
            with self.assertRaises(ValueError):
                gov_release.load_policy(gov_policy_path)
            with mock.patch.object(gov_release, "ROOT", tmp):
                with self.assertRaises(ValueError):
                    gov_release.main()

            # 3) Constante NaN deve falhar fechado
            nan_raw = canonical_raw.replace('"trustRoots": null', '"trustRoots": NaN', 1)
            gov_policy_path.write_text(nan_raw, encoding="utf-8")
            with self.assertRaises(ValueError):
                gov_release.load_policy(gov_policy_path)

    def test_release_scripts_forbid_bare_json_loads_ast(self) -> None:
        """Guarda AST: proíbe retorno de `json.load`/`json.loads` nu em check_ai_release e check_gov_release."""
        self.assertEqual(
            _find_direct_json_load_calls("import json\nx = json.loads(raw)\n", "<synthetic>"),
            ["<synthetic>:2"],
        )
        self.assertEqual(
            _find_direct_json_load_calls("import json\nx = json.load(fp)\n", "<synthetic>"),
            ["<synthetic>:2"],
        )
        self.assertEqual(
            _find_direct_json_load_calls("import json as j\nx = j.loads(raw)\n", "<synthetic>"),
            ["<synthetic>:2"],
        )
        self.assertEqual(
            _find_direct_json_load_calls(
                "from json import loads as jl\nx = jl(raw)\n", "<synthetic>"
            ),
            ["<synthetic>:2"],
        )
        self.assertEqual(
            _find_direct_json_load_calls(
                "from verify_federation_contract import loads_strict_json_object\n"
                "x = loads_strict_json_object(raw)\n",
                "<synthetic>",
            ),
            [],
        )

        violations: list[str] = []
        for rel_path in RELEASE_SCRIPTS_FOR_STRICT_JSON_AST_GUARD:
            script_path = ROOT / rel_path
            self.assertTrue(script_path.is_file(), f"Script de release ausente: {script_path}")
            violations.extend(
                _find_direct_json_load_calls(script_path.read_text(encoding="utf-8"), rel_path)
            )

        self.assertEqual(
            violations,
            [],
            "Chamadas diretas a `json.load`/`json.loads` detectadas nos scripts de release "
            f"(migre para `loads_strict_json_object` de `verify_federation_contract`): {violations}",
        )


if __name__ == "__main__":
    unittest.main()
