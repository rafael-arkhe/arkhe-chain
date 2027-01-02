import ast
import copy
import io
import json
import re
import subprocess
import sys
import tempfile
import tomllib
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import check_boundaries
import cognition_ci
from cognition_dependencies import audit_cognition_graph, parse_cargo_tree_packages


class CognitionDependenciesTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(__file__).resolve().parents[2]
        self.metadata = {
            "packages": [
                {
                    "id": "worker",
                    "name": "worker",
                    "version": "1",
                    "source": None,
                    "manifest_path": str(self.root / "cognition/worker/Cargo.toml"),
                },
                {
                    "id": "helper",
                    "name": "helper",
                    "version": "1",
                    "source": "registry+approved",
                    "manifest_path": "/cache/helper/Cargo.toml",
                },
            ],
            "resolve": {
                "nodes": [
                    {"id": "worker", "dependencies": ["helper"]},
                    {"id": "helper", "dependencies": []},
                ]
            },
        }
        self.approved = {
            "worker": {"version": "1", "source": None, "manifest": "cognition/worker/Cargo.toml"},
            "helper": {"version": "1", "source": "registry+approved"},
        }

    def audit(self):
        return audit_cognition_graph(self.metadata, self.approved, self.root)

    def test_approved_closure(self):
        self.assertEqual(self.audit(), [])

    def test_hidden_transitive_signer(self):
        self.metadata["packages"].append(
            {
                "id": "renamed-id",
                "name": "signer",
                "version": "1",
                "source": "registry+approved",
                "manifest_path": "/cache/signer/Cargo.toml",
            }
        )
        self.metadata["resolve"]["nodes"][1]["dependencies"] = ["renamed-id"]
        self.metadata["resolve"]["nodes"].append({"id": "renamed-id", "dependencies": []})
        self.assertIn("unapproved cognition dependency: signer", self.audit())

    def test_version_or_source_change(self):
        for field, value in [("version", "2"), ("source", "git+other")]:
            original = copy.deepcopy(self.metadata)
            self.metadata["packages"][1][field] = value
            self.assertTrue(self.audit())
            self.metadata = original

    def test_local_path_substitution(self):
        self.metadata["packages"][0]["manifest_path"] = str(
            self.root / "cognition/impostor/Cargo.toml"
        )
        self.assertTrue(self.audit())

    def test_multi_version_allowlist_entry(self):
        self.approved["helper"] = [
            {"version": "1", "source": "registry+approved"},
            {"version": "2", "source": "registry+approved"},
        ]
        self.assertEqual(self.audit(), [])
        self.metadata["packages"][1]["version"] = "2"
        self.assertEqual(self.audit(), [])
        self.metadata["packages"][1]["version"] = "3"
        self.assertIn("unapproved cognition dependency: helper", self.audit())

    def test_check_boundaries_reports_static_signing_and_lockfile_failures_together(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            (tmp_root / "Cargo.toml").write_text(
                '[workspace]\nmembers = ["cognition/mock-rag"]\n',
                encoding="utf-8",
            )
            (tmp_root / "cognition/mock-rag/src").mkdir(parents=True)
            (tmp_root / "cognition/mock-rag/Cargo.toml").write_text(
                '[package]\nname = "mock-rag"\nversion = "0.1.0"\n',
                encoding="utf-8",
            )
            (tmp_root / "cognition/mock-rag/src/lib.rs").write_text(
                "pub fn bad(_: SigningKey) {}\n",
                encoding="utf-8",
            )
            (tmp_root / "work/arkhe-work").mkdir(parents=True)
            (tmp_root / "work/arkhe-work/Cargo.toml").write_text(
                '[package]\nname = "arkhe-work"\nversion = "0.1.0"\n',
                encoding="utf-8",
            )

            err = subprocess.CalledProcessError(
                101,
                ["cargo", "metadata", "--format-version", "1", "--locked"],
                stderr="error: the lock file Cargo.lock needs to be updated but --locked was passed\n",
            )
            buf = io.StringIO()
            with (
                mock.patch.object(check_boundaries.subprocess, "check_output", side_effect=err),
                redirect_stdout(buf),
            ):
                rc = check_boundaries.main(tmp_root)

            output = buf.getvalue()
            self.assertEqual(rc, 1)
            self.assertIn("FAIL mock-rag: signing capability token SigningKey", output)
            self.assertIn(
                "FAIL lockfile-integrity: cargo metadata --locked failed (exit 101)", output
            )

    def test_check_boundaries_rejects_duplicate_keys_and_non_finite_allowlist_f01(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            (tmp_root / "Cargo.toml").write_text(
                '[workspace]\nmembers = ["cognition/worker"]\n',
                encoding="utf-8",
            )
            (tmp_root / "cognition/worker/src").mkdir(parents=True)
            (tmp_root / "cognition/worker/Cargo.toml").write_text(
                '[package]\nname = "worker"\nversion = "1.0.0"\n',
                encoding="utf-8",
            )
            (tmp_root / "cognition/worker/src/lib.rs").write_text(
                "pub fn ok() {}\n",
                encoding="utf-8",
            )
            (tmp_root / "work/arkhe-work").mkdir(parents=True)
            (tmp_root / "work/arkhe-work/Cargo.toml").write_text(
                '[package]\nname = "arkhe-work"\nversion = "0.1.0"\n',
                encoding="utf-8",
            )
            (tmp_root / "config").mkdir(parents=True)

            valid_metadata_json = json.dumps(
                {
                    "packages": [
                        {
                            "id": "worker",
                            "name": "worker",
                            "version": "1.0.0",
                            "source": None,
                            "manifest_path": str(tmp_root / "cognition/worker/Cargo.toml"),
                        },
                        {
                            "id": "arkhe-strict-json",
                            "name": "arkhe-strict-json",
                            "version": "0.1.0",
                            "source": None,
                            "manifest_path": str(tmp_root / "kernel/arkhe-strict-json/Cargo.toml"),
                        },
                    ],
                    "resolve": {
                        "nodes": [
                            {"id": "worker", "dependencies": ["arkhe-strict-json"]},
                            {"id": "arkhe-strict-json", "dependencies": []},
                        ]
                    },
                }
            )
            valid_tree_output = (
                "worker v1.0.0 (/tmp/cognition/worker)\n"
                "arkhe-strict-json v0.1.0 (/tmp/kernel/arkhe-strict-json)\n"
            )
            allowlist_path = tmp_root / "config/cognition-dependencies.json"

            def run_with_payloads(metadata_payload: str, allowlist_payload: str) -> list[str]:
                allowlist_path.write_text(allowlist_payload, encoding="utf-8")

                def fake_check_output(cmd, **_kwargs):
                    if cmd[:2] == ["cargo", "metadata"]:
                        return metadata_payload
                    if cmd[:2] == ["cargo", "tree"]:
                        return valid_tree_output
                    raise AssertionError(f"unexpected subprocess command: {cmd!r}")

                with mock.patch.object(
                    check_boundaries.subprocess, "check_output", side_effect=fake_check_output
                ):
                    return check_boundaries.check_boundaries(tmp_root)

            clean_allowlist = json.dumps(
                {
                    "worker": {
                        "version": "1.0.0",
                        "source": None,
                        "manifest": "cognition/worker/Cargo.toml",
                    },
                    "arkhe-strict-json": {
                        "version": "0.1.0",
                        "source": None,
                        "manifest": "kernel/arkhe-strict-json/Cargo.toml",
                    },
                }
            )
            self.assertEqual(run_with_payloads(valid_metadata_json, clean_allowlist), [])

            # 1. Duplicate key shadowing in config/cognition-dependencies.json must fail-closed.
            duplicate_key_allowlist = (
                "{\n"
                '  "worker": {"version": "1.0.0", "source": null, "manifest": "cognition/worker/Cargo.toml"},\n'
                '  "arkhe-strict-json": {"version": "9.9.9", "source": "git+evil", "manifest": "evil/Cargo.toml"},\n'
                '  "arkhe-strict-json": {"version": "0.1.0", "source": null, "manifest": "kernel/arkhe-strict-json/Cargo.toml"}\n'
                "}\n"
            )
            dup_errors = run_with_payloads(valid_metadata_json, duplicate_key_allowlist)
            self.assertTrue(
                dup_errors,
                "check_boundaries() must fail-closed on duplicate keys in config/cognition-dependencies.json",
            )
            self.assertTrue(
                any("strict-json-f01" in err and "jcs_duplicate_key" in err for err in dup_errors),
                f"expected strict-json-f01 duplicate-key failure, got: {dup_errors!r}",
            )

            # 2. Non-finite NaN constant in config/cognition-dependencies.json must fail-closed.
            nan_allowlist = (
                "{\n"
                '  "worker": {"version": "1.0.0", "source": null, "manifest": "cognition/worker/Cargo.toml", "score": NaN},\n'
                '  "arkhe-strict-json": {"version": "0.1.0", "source": null, "manifest": "kernel/arkhe-strict-json/Cargo.toml"}\n'
                "}\n"
            )
            nan_errors = run_with_payloads(valid_metadata_json, nan_allowlist)
            self.assertTrue(
                nan_errors,
                "check_boundaries() must fail-closed on non-finite NaN in config/cognition-dependencies.json",
            )
            self.assertTrue(
                any(
                    "strict-json-f01" in err and "invalid_jcs_non_finite_number" in err
                    for err in nan_errors
                ),
                f"expected strict-json-f01 non-finite failure, got: {nan_errors!r}",
            )

            # 3. Duplicate key in cargo metadata JSON must also fail-closed.
            duplicate_metadata_json = '{"packages": [], ' + valid_metadata_json[1:]
            meta_errors = run_with_payloads(duplicate_metadata_json, clean_allowlist)
            self.assertTrue(
                meta_errors,
                "check_boundaries() must fail-closed on duplicate keys in cargo metadata output",
            )
            self.assertTrue(
                any("strict-json-f01" in err and "jcs_duplicate_key" in err for err in meta_errors),
                f"expected strict-json-f01 cargo metadata failure, got: {meta_errors!r}",
            )

            # 4. Non-finite Infinity constant in cargo metadata JSON must also fail-closed.
            inf_metadata_json = valid_metadata_json[:-1] + ', "x_non_finite": Infinity}'
            inf_meta_errors = run_with_payloads(inf_metadata_json, clean_allowlist)
            self.assertTrue(
                inf_meta_errors,
                "check_boundaries() must fail-closed on non-finite Infinity in cargo metadata output",
            )
            self.assertTrue(
                any(
                    "strict-json-f01" in err and "invalid_jcs_non_finite_number" in err
                    for err in inf_meta_errors
                ),
                f"expected strict-json-f01 non-finite cargo metadata failure, got: {inf_meta_errors!r}",
            )

    def test_ignores_non_cognition_dev_dependencies(self):
        self.metadata["packages"].extend(
            [
                {
                    "id": "non-cog-dev",
                    "name": "tempfile",
                    "version": "3.27.0",
                    "source": "registry+approved",
                    "manifest_path": "/cache/tempfile/Cargo.toml",
                },
                {
                    "id": "cog-dev",
                    "name": "cog-dev-tool",
                    "version": "1",
                    "source": "registry+approved",
                    "manifest_path": "/cache/cog-dev-tool/Cargo.toml",
                },
            ]
        )
        self.metadata["resolve"]["nodes"] = [
            {
                "id": "worker",
                "dependencies": ["helper"],
                "deps": [
                    {
                        "name": "helper",
                        "pkg": "helper",
                        "dep_kinds": [{"kind": None, "target": None}],
                    }
                ],
            },
            {
                "id": "helper",
                "dependencies": ["non-cog-dev"],
                "deps": [
                    {
                        "name": "tempfile",
                        "pkg": "non-cog-dev",
                        "dep_kinds": [{"kind": "dev", "target": None}],
                    }
                ],
            },
            {"id": "non-cog-dev", "dependencies": [], "deps": []},
            {"id": "cog-dev", "dependencies": [], "deps": []},
        ]
        # Dev-only edge from a non-cognition crate must be ignored.
        self.assertEqual(self.audit(), [])

        # Dev-only edge directly on a cognition crate must still be audited.
        self.metadata["resolve"]["nodes"][0]["dependencies"].append("cog-dev")
        self.metadata["resolve"]["nodes"][0]["deps"].append(
            {
                "name": "cog_dev_tool",
                "pkg": "cog-dev",
                "dep_kinds": [{"kind": "dev", "target": None}],
            }
        )
        self.assertIn("unapproved cognition dependency: cog-dev-tool", self.audit())

    def test_filters_workspace_feature_unification_leakage(self):
        self.metadata["packages"].extend(
            [
                {
                    "id": "leaked-wasm",
                    "name": "wasm-bindgen",
                    "version": "0.2.126",
                    "source": "registry+approved",
                    "manifest_path": "/cache/wasm-bindgen/Cargo.toml",
                },
                {
                    "id": "active-alias",
                    "name": "arkhe-agi-lean-bridge",
                    "version": "0.1.0",
                    "source": "git+https://github.com/rafael-arkhe/arkhe?rev=37a2638c#37a2638c",
                    "manifest_path": "/cache/arkhe-agi-lean-bridge/Cargo.toml",
                },
            ]
        )
        self.metadata["resolve"]["nodes"][1]["dependencies"] = ["leaked-wasm", "active-alias"]
        self.metadata["resolve"]["nodes"].extend(
            [
                {"id": "leaked-wasm", "dependencies": []},
                {"id": "active-alias", "dependencies": []},
            ]
        )

        tree_output = "\n".join(
            [
                "worker v1 (/repo/cognition/worker)",
                "helper v1 (proc-macro)",
                "helper v1 (*)",
                "[dev-dependencies]",
                "arkhe-agi-lean-bridge v0.1.0 (https://github.com/rafael-arkhe/arkhe?rev=37a2638c#37a2638c)",
                "",
            ]
        )
        active = parse_cargo_tree_packages(tree_output)
        self.assertEqual(
            active,
            {
                ("worker", "1"),
                ("helper", "1"),
                ("arkhe-agi-lean-bridge", "0.1.0"),
            },
        )

        errors = audit_cognition_graph(
            self.metadata, self.approved, self.root, active_packages=active
        )
        self.assertNotIn("unapproved cognition dependency: wasm-bindgen", errors)
        self.assertIn("unapproved cognition dependency: arkhe-agi-lean-bridge", errors)

        # Approving the active package with a mismatched source must still fail.
        approved_with_wrong_source = copy.deepcopy(self.approved)
        approved_with_wrong_source["arkhe-agi-lean-bridge"] = {
            "version": "0.1.0",
            "source": "git+https://github.com/rafael-arkhe/arkhe?rev=deadbeef#deadbeef",
        }
        errors_wrong_source = audit_cognition_graph(
            self.metadata,
            approved_with_wrong_source,
            self.root,
            active_packages=active,
        )
        self.assertIn("unapproved cognition dependency: arkhe-agi-lean-bridge", errors_wrong_source)

    def test_repository_cognition_boundaries_pass(self):
        self.assertEqual(
            check_boundaries.check_boundaries(self.root),
            [],
            "nenhuma dependência resolvida no Cargo.lock para o fechamento de cognition/ "
            "pode ficar fora da allowlist config/cognition-dependencies.json",
        )

    def test_forbidden_barrier_and_crypto_crates_never_enter_cognition(self):
        forbidden = {"arkhe-barrier", "arkhe-safety-mcu", "x25519-dalek"}

        approved = json.loads(
            (self.root / "config/cognition-dependencies.json").read_text(encoding="utf-8")
        )
        self.assertEqual(
            forbidden & set(approved.keys()),
            set(),
            "forbidden barrier/crypto crates must never be listed in cognition-dependencies.json",
        )

        workspace = tomllib.loads((self.root / "Cargo.toml").read_text(encoding="utf-8"))[
            "workspace"
        ]
        cognition_crates = [
            tomllib.loads((self.root / member / "Cargo.toml").read_text(encoding="utf-8"))[
                "package"
            ]["name"]
            for member in sorted(workspace["members"])
            if member.startswith("cognition/")
        ]
        tree_cmd = [
            "cargo",
            "tree",
            "--locked",
            "-e",
            "normal,build,dev",
            "--prefix",
            "none",
            "--format",
            "{p}",
        ]
        for crate_name in cognition_crates:
            tree_cmd.extend(["-p", crate_name])
        raw_tree = subprocess.check_output(tree_cmd, cwd=self.root, text=True)
        closure_names = {name for name, _version in parse_cargo_tree_packages(raw_tree)}
        self.assertEqual(
            forbidden & closure_names,
            set(),
            "forbidden barrier/crypto crates must never appear in the cognition/ transitive closure",
        )

    @staticmethod
    def _extract_top_level_block(workflow_text: str, key: str) -> str:
        match = re.search(
            rf"^{re.escape(key)}:\n(.*?)(?=^[A-Za-z0-9_-]+:|\Z)",
            workflow_text,
            flags=re.MULTILINE | re.DOTALL,
        )
        return match.group(1) if match else ""

    @staticmethod
    def _extract_indented_block(block_text: str, key: str, indent: int = 2) -> str:
        prefix = " " * indent
        match = re.search(
            rf"^{prefix}{re.escape(key)}:[^\n]*\n(.*?)(?=^{prefix}[A-Za-z0-9_-]+:|\Z)",
            block_text,
            flags=re.MULTILINE | re.DOTALL,
        )
        return match.group(1) if match else ""

    def _assert_pull_request_triggers_on_cargo_lock(self, workflow_name: str, workflow_text: str):
        on_block = self._extract_top_level_block(workflow_text, "on")
        self.assertTrue(on_block, f"{workflow_name} must define an `on:` trigger block")
        self.assertRegex(
            on_block,
            r"(?m)^  pull_request:",
            f"{workflow_name} must trigger on pull_request events",
        )
        pr_block = self._extract_indented_block(on_block, "pull_request", indent=2)
        paths_block = self._extract_indented_block(pr_block, "paths", indent=4)
        if paths_block:
            self.assertRegex(
                paths_block,
                r"""(?m)^\s*-\s*['"]?Cargo\.lock['"]?\s*$""",
                f"{workflow_name} pull_request paths filter must include Cargo.lock",
            )
        paths_ignore_block = self._extract_indented_block(pr_block, "paths-ignore", indent=4)
        if paths_ignore_block:
            self.assertNotRegex(
                paths_ignore_block,
                r"""(?m)^\s*-\s*['"]?Cargo\.lock['"]?\s*$""",
                f"{workflow_name} pull_request paths-ignore must not exclude Cargo.lock",
            )

    def test_ci_workflows_trigger_cognition_boundaries_on_cargo_lock_changes(self):
        # 1. Unified CI workflow (.github/workflows/ci.yml) runs cognition-gates (dependencies)
        #    on every pull_request (including Dependabot Cargo.lock updates).
        ci_workflow = (self.root / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        self._assert_pull_request_triggers_on_cargo_lock(".github/workflows/ci.yml", ci_workflow)

        ci_jobs = self._extract_top_level_block(ci_workflow, "jobs")
        cognition_gates = self._extract_indented_block(ci_jobs, "cognition-gates", indent=2)
        self.assertIn("dependencies", cognition_gates)
        self.assertIn("scripts/cognition_ci.py gate", cognition_gates)

        dep_commands = [" ".join(cmd) for _name, cmd in cognition_ci.GATES["dependencies"]]
        self.assertTrue(
            any("scripts/check_boundaries.py" in cmd for cmd in dep_commands),
            "cognition_ci.GATES['dependencies'] must invoke scripts/check_boundaries.py",
        )
        self.assertTrue(
            any("test_cognition_dependencies.py" in cmd for cmd in dep_commands),
            "cognition_ci.GATES['dependencies'] must invoke test_cognition_dependencies.py",
        )

        # 2. Fast Cargo lockfile gate in .github/workflows/monorepo-ci.yml must also execute
        #    scripts/check_boundaries.py and scripts/tests/test_cognition_dependencies.py on
        #    any pull_request that touches Cargo.lock.
        monorepo_workflow = (self.root / ".github/workflows/monorepo-ci.yml").read_text(
            encoding="utf-8"
        )
        self._assert_pull_request_triggers_on_cargo_lock(
            ".github/workflows/monorepo-ci.yml", monorepo_workflow
        )

        monorepo_jobs = self._extract_top_level_block(monorepo_workflow, "jobs")
        metadata_gate = self._extract_indented_block(
            monorepo_jobs, "workspace-metadata-gate", indent=2
        )
        self.assertIn(
            "scripts/check_boundaries.py",
            metadata_gate,
            "monorepo-ci.yml workspace-metadata-gate must run scripts/check_boundaries.py",
        )
        self.assertIn(
            "scripts/tests/test_cognition_dependencies.py",
            metadata_gate,
            "monorepo-ci.yml workspace-metadata-gate must run scripts/tests/test_cognition_dependencies.py",
        )

        detect_changes = self._extract_indented_block(monorepo_jobs, "detect-changes", indent=2)
        self.assertIn(
            r"Cargo\.lock",
            detect_changes,
            "monorepo-ci.yml detect-changes must track Cargo.lock",
        )
        self.assertIn(
            r"config/cognition-dependencies\.json",
            detect_changes,
            "monorepo-ci.yml detect-changes must track config/cognition-dependencies.json",
        )

    def test_check_boundaries_ci_parity_with_precommit_and_agents(self):
        monorepo_workflow = (self.root / ".github/workflows/monorepo-ci.yml").read_text(
            encoding="utf-8"
        )
        self.assertIn(
            "scripts/check_boundaries.py",
            monorepo_workflow,
            "monorepo-ci.yml must invoke scripts/check_boundaries.py",
        )

        precommit_text = (self.root / ".pre-commit-config.yaml").read_text(encoding="utf-8")
        hook_match = re.search(
            r"(?ms)^(?P<indent>\s*)-\s+id:\s*check-boundaries\s*\n"
            r"(?P<body>.*?)(?=^(?P=indent)-\s+id:|^\s*-\s+repo:|\Z)",
            precommit_text,
        )
        self.assertIsNotNone(
            hook_match,
            ".pre-commit-config.yaml must register a check-boundaries hook for scripts/check_boundaries.py",
        )
        hook_body = hook_match.group("body")
        self.assertRegex(
            hook_body,
            r"(?m)^\s+entry:\s*python3 scripts/check_boundaries\.py\s*$",
            "check-boundaries pre-commit hook must invoke python3 scripts/check_boundaries.py",
        )
        self.assertRegex(
            hook_body,
            r"(?m)^\s+pass_filenames:\s*false\s*$",
            "check-boundaries pre-commit hook must set pass_filenames: false",
        )

        agents_text = (self.root / "AGENTS.md").read_text(encoding="utf-8")
        self.assertIn(
            "python3 scripts/check_boundaries.py",
            agents_text,
            "AGENTS.md must document python3 scripts/check_boundaries.py",
        )

    def test_arkhe_strict_json_and_verify_core_closure_within_allowlist(self):
        approved = json.loads(
            (self.root / "config/cognition-dependencies.json").read_text(encoding="utf-8")
        )
        self.assertEqual(
            approved.get("arkhe-strict-json"),
            {
                "manifest": "kernel/arkhe-strict-json/Cargo.toml",
                "source": None,
                "version": "0.1.0",
            },
            "arkhe-strict-json must be registered in config/cognition-dependencies.json",
        )

        # 1. arkhe-strict-json must not introduce signing, crypto, or barrier crates.
        forbidden_for_strict_json = {
            "arkhe-barrier",
            "arkhe-safety-mcu",
            "arkhe-wormgraph",
            "x25519-dalek",
            "ed25519-dalek",
            "ed25519",
            "ecdsa",
            "k256",
            "p256",
            "ring",
            "aws-lc-rs",
            "fips204",
        }
        raw_strict_tree = subprocess.check_output(
            [
                "cargo",
                "tree",
                "--locked",
                "-p",
                "arkhe-strict-json",
                "-e",
                "normal,build,dev",
                "--prefix",
                "none",
                "--format",
                "{p}",
            ],
            cwd=self.root,
            text=True,
        )
        strict_closure = parse_cargo_tree_packages(raw_strict_tree)
        strict_names = {name for name, _version in strict_closure}
        self.assertEqual(
            forbidden_for_strict_json & strict_names,
            set(),
            "arkhe-strict-json must never pull signing, crypto, or barrier crates",
        )

        strict_src = "\n".join(
            p.read_text(encoding="utf-8")
            for p in sorted((self.root / "kernel/arkhe-strict-json/src").rglob("*.rs"))
        )
        for token in ["SigningKey", "Keypair::sign", "ed25519_dalek::Signer"]:
            self.assertNotIn(
                token,
                strict_src,
                f"arkhe-strict-json source must not contain signing capability token {token}",
            )

        # 2. The normal+build transitive closure of arkhe-verify-core must include
        #    arkhe-strict-json, exclude forbidden barrier/crypto crates, and stay
        #    entirely within config/cognition-dependencies.json.
        raw_verify_tree = subprocess.check_output(
            [
                "cargo",
                "tree",
                "--locked",
                "-p",
                "arkhe-verify-core",
                "-e",
                "normal,build",
                "--prefix",
                "none",
                "--format",
                "{p}",
            ],
            cwd=self.root,
            text=True,
        )
        verify_closure = parse_cargo_tree_packages(raw_verify_tree)
        verify_names = {name for name, _version in verify_closure}
        self.assertIn(
            "arkhe-strict-json",
            verify_names,
            "arkhe-verify-core transitive closure must include arkhe-strict-json",
        )
        forbidden_for_verify = {
            "arkhe-barrier",
            "arkhe-safety-mcu",
            "arkhe-wormgraph",
            "x25519-dalek",
        }
        self.assertEqual(
            forbidden_for_verify & verify_names,
            set(),
            "arkhe-verify-core transitive closure must not introduce forbidden barrier/crypto crates",
        )

        unapproved: list[str] = []
        for pkg_name, pkg_version in sorted(verify_closure):
            entry = approved.get(pkg_name)
            entries = entry if isinstance(entry, list) else ([entry] if entry is not None else [])
            if not any(item.get("version") == pkg_version for item in entries):
                unapproved.append(f"{pkg_name}@{pkg_version}")
        self.assertEqual(
            unapproved,
            [],
            "arkhe-verify-core transitive closure must remain inside config/cognition-dependencies.json",
        )

    def _assert_pull_request_triggers_on_path_prefix(
        self, workflow_name: str, workflow_text: str, path_prefix: str
    ):
        on_block = self._extract_top_level_block(workflow_text, "on")
        self.assertTrue(on_block, f"{workflow_name} must define an `on:` trigger block")
        self.assertRegex(
            on_block,
            r"(?m)^  pull_request:",
            f"{workflow_name} must trigger on pull_request events",
        )
        pr_block = self._extract_indented_block(on_block, "pull_request", indent=2)
        paths_block = self._extract_indented_block(pr_block, "paths", indent=4)
        if paths_block:
            top_prefix = path_prefix.split("/", 1)[0] + "/"
            self.assertTrue(
                any(
                    candidate in paths_block
                    for candidate in (
                        path_prefix,
                        top_prefix,
                        f"{path_prefix}**",
                        f"{top_prefix}**",
                    )
                ),
                f"{workflow_name} pull_request paths filter must cover {path_prefix}",
            )
        paths_ignore_block = self._extract_indented_block(pr_block, "paths-ignore", indent=4)
        if paths_ignore_block:
            top_prefix = path_prefix.split("/", 1)[0] + "/"
            for candidate in (path_prefix, top_prefix):
                self.assertNotIn(
                    candidate,
                    paths_ignore_block,
                    f"{workflow_name} pull_request paths-ignore must not exclude {path_prefix}",
                )

    def test_ci_workflows_and_precommit_validate_boundaries_for_kernel_and_verification_crates(
        self,
    ):
        required_prefixes = ("kernel/", "verification/crates/")

        ci_workflow = (self.root / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        monorepo_workflow = (self.root / ".github/workflows/monorepo-ci.yml").read_text(
            encoding="utf-8"
        )
        for prefix in required_prefixes:
            self._assert_pull_request_triggers_on_path_prefix(
                ".github/workflows/ci.yml", ci_workflow, prefix
            )
            self._assert_pull_request_triggers_on_path_prefix(
                ".github/workflows/monorepo-ci.yml", monorepo_workflow, prefix
            )

        monorepo_jobs = self._extract_top_level_block(monorepo_workflow, "jobs")
        metadata_gate = self._extract_indented_block(
            monorepo_jobs, "workspace-metadata-gate", indent=2
        )
        self.assertNotRegex(
            metadata_gate,
            r"(?m)^    if:",
            "monorepo-ci.yml workspace-metadata-gate must run unconditionally on pull_request",
        )
        self.assertIn(
            "scripts/check_boundaries.py",
            metadata_gate,
            "monorepo-ci.yml workspace-metadata-gate must run scripts/check_boundaries.py",
        )

        detect_changes = self._extract_indented_block(monorepo_jobs, "detect-changes", indent=2)
        self.assertIn(
            "kernel/",
            detect_changes,
            "monorepo-ci.yml detect-changes must track kernel/ crates",
        )
        self.assertIn(
            "verification/",
            detect_changes,
            "monorepo-ci.yml detect-changes must track verification/ crates",
        )

        precommit_text = (self.root / ".pre-commit-config.yaml").read_text(encoding="utf-8")
        hook_match = re.search(
            r"(?ms)^(?P<indent>\s*)-\s+id:\s*check-boundaries\s*\n"
            r"(?P<body>.*?)(?=^(?P=indent)-\s+id:|^\s*-\s+repo:|\Z)",
            precommit_text,
        )
        self.assertIsNotNone(hook_match)
        files_match = re.search(
            r"""(?m)^\s+files:\s*['"](?P<pattern>.+?)['"]\s*$""",
            hook_match.group("body"),
        )
        self.assertIsNotNone(
            files_match,
            "check-boundaries pre-commit hook must declare a files regex",
        )
        files_pattern = files_match.group("pattern")
        self.assertIsNotNone(
            re.search(files_pattern, "kernel/arkhe-strict-json/Cargo.toml"),
            "check-boundaries pre-commit hook files regex must match kernel/ crates",
        )
        self.assertIsNotNone(
            re.search(files_pattern, "verification/crates/arkhe-verify-core/Cargo.toml"),
            "check-boundaries pre-commit hook files regex must match verification/crates/ crates",
        )

    def test_cognition_boundary_scripts_forbid_bare_json_loads(self):
        """Guarda AST: scripts de fronteira cognitiva não podem chamar json.loads/json.load nu."""
        target_scripts = [
            self.root / "scripts/check_boundaries.py",
            self.root / "scripts/cognition_dependencies.py",
        ]
        violations: list[str] = []

        for script_path in target_scripts:
            source = script_path.read_text(encoding="utf-8")
            tree = ast.parse(source, filename=str(script_path))
            rel = script_path.relative_to(self.root).as_posix()

            json_module_aliases: set[str] = {"json"}
            bare_loader_aliases: set[str] = set()

            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        if alias.name == "json":
                            json_module_aliases.add(alias.asname or alias.name)
                elif isinstance(node, ast.ImportFrom) and node.module == "json":
                    for alias in node.names:
                        if alias.name in {"loads", "load", "JSONDecoder"}:
                            bare_loader_aliases.add(alias.asname or alias.name)
                        elif alias.name == "*":
                            violations.append(f"{rel}:{node.lineno}: wildcard import from json")

            for node in ast.walk(tree):
                if not isinstance(node, ast.Call):
                    continue
                func = node.func
                if (
                    isinstance(func, ast.Attribute)
                    and func.attr in {"loads", "load", "JSONDecoder"}
                    and isinstance(func.value, ast.Name)
                    and func.value.id in json_module_aliases
                ):
                    violations.append(
                        f"{rel}:{node.lineno}: chamada nua {func.value.id}.{func.attr}()"
                    )
                elif isinstance(func, ast.Name) and func.id in bare_loader_aliases:
                    violations.append(f"{rel}:{node.lineno}: chamada nua {func.id}()")

        self.assertEqual(
            violations,
            [],
            "scripts de fronteira cognitiva devem usar loads_strict_json_object em vez de "
            f"json.loads/json.load nu: {violations}",
        )
