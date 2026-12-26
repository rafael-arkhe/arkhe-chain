"""Unit tests for scripts/check_workflow_permissions.py."""

from __future__ import annotations

import contextlib
import fnmatch
import io
import re
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parents[1]
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import check_workflow_permissions as cwp  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[2]


class WorkflowPermissionsAuditTests(unittest.TestCase):
    def _audit_yaml(self, content: str, filename: str = "sample.yml") -> list[cwp.Violation]:
        with tempfile.TemporaryDirectory() as tmpdir:
            wf_path = Path(tmpdir) / filename
            wf_path.write_text(content, encoding="utf-8")
            return cwp.audit_workflow_file(wf_path, display_path=filename)

    def test_cognition_attestation_pattern_passes(self) -> None:
        yaml_text = """
name: ci
on: [push, pull_request, workflow_dispatch]
permissions:
  contents: read
jobs:
  cognition-attestation:
    needs: [cognition-evidence]
    if: >-
      needs.cognition-evidence.result == 'success' &&
      (github.event_name == 'push' || github.event_name == 'workflow_dispatch') &&
      github.ref == format('refs/heads/{0}', github.event.repository.default_branch) &&
      (github.event.repository.private == false || vars.ARKHE_ATTESTATIONS_ENABLED == 'true')
    runs-on: ubuntu-latest
    permissions:
      contents: read
      actions: read
      id-token: write
      attestations: write
    steps:
      - run: echo "attest"
"""
        self.assertEqual(self._audit_yaml(yaml_text), [])

    def test_explicit_pull_request_exclusion_passes(self) -> None:
        yaml_text = """
name: security
on:
  push:
  pull_request:
permissions:
  contents: read
jobs:
  supply-chain:
    runs-on: ubuntu-latest
    permissions:
      contents: read
    steps:
      - run: echo "build"
  supply-chain-sign:
    needs: [supply-chain]
    if: github.event_name != 'pull_request' && (github.ref == 'refs/heads/main' || startsWith(github.ref, 'refs/tags/'))
    runs-on: ubuntu-latest
    permissions:
      contents: read
      id-token: write
    steps:
      - run: echo "sign"
"""
        self.assertEqual(self._audit_yaml(yaml_text), [])

    def test_non_pr_workflow_with_write_permissions_passes(self) -> None:
        yaml_text = """
name: release
on:
  push:
    tags: ["v*"]
permissions:
  contents: read
jobs:
  publish:
    runs-on: ubuntu-latest
    permissions:
      contents: write
      packages: write
    steps:
      - run: echo "publish"
"""
        self.assertEqual(self._audit_yaml(yaml_text), [])

    def test_missing_job_level_if_fails(self) -> None:
        yaml_text = """
name: insecure
on: [push, pull_request]
permissions:
  contents: read
jobs:
  supply-chain:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      id-token: write
    steps:
      - run: echo "oops"
"""
        violations = self._audit_yaml(yaml_text, "security.yml")
        self.assertEqual(len(violations), 1)
        self.assertEqual(violations[0].file, "security.yml")
        self.assertEqual(violations[0].job, "supply-chain")
        self.assertIn("id-token: write", violations[0].message)

    def test_same_repo_pr_allowlist_with_write_permissions_fails(self) -> None:
        yaml_text = """
name: salesforce-crm-bridge
on:
  pull_request:
  push:
  workflow_dispatch:
permissions:
  contents: read
jobs:
  sandbox:
    if: >-
      (github.event_name == 'workflow_dispatch' && inputs.run_sandbox) ||
      (github.event_name != 'workflow_dispatch' && (github.event_name != 'pull_request' || github.event.pull_request.head.repo.full_name == github.repository))
    runs-on: ubuntu-latest
    permissions:
      contents: read
      id-token: write
      attestations: write
    steps:
      - run: echo "sandbox"
"""
        violations = self._audit_yaml(yaml_text, "salesforce-crm-bridge.yml")
        self.assertEqual(len(violations), 1)
        self.assertEqual(violations[0].job, "sandbox")
        self.assertIn("attestations: write", violations[0].message)
        self.assertIn("id-token: write", violations[0].message)

    def test_top_level_write_permissions_inherited_by_job_fails(self) -> None:
        yaml_text = """
name: top-level-write
on: pull_request
permissions: write-all
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: echo "build"
"""
        violations = self._audit_yaml(yaml_text, "bad.yml")
        self.assertEqual(len(violations), 1)
        self.assertEqual(violations[0].job, "build")
        self.assertIn("write-all", violations[0].message)

    def test_malformed_yaml_fails_closed(self) -> None:
        yaml_text = "name: broken\non: [pull_request\njobs:\n  a: [\n"
        violations = self._audit_yaml(yaml_text, "broken.yml")
        self.assertEqual(len(violations), 1)
        self.assertIn("YAML parse error", violations[0].message)

    def test_unparseable_if_expression_fails_closed(self) -> None:
        yaml_text = """
name: bad-if
on: [pull_request, push]
permissions:
  contents: read
jobs:
  publish:
    if: "(github.event_name != 'pull_request'"
    runs-on: ubuntu-latest
    permissions:
      packages: write
    steps:
      - run: echo "publish"
"""
        violations = self._audit_yaml(yaml_text, "bad-if.yml")
        self.assertEqual(len(violations), 1)
        self.assertEqual(violations[0].job, "publish")

    def test_repository_workflows_pass_audit(self) -> None:
        workflows_dir = REPO_ROOT / ".github" / "workflows"
        violations = cwp.audit_workflows_dir(workflows_dir, repo_root=REPO_ROOT)
        self.assertEqual(
            violations,
            [],
            msg="\n".join(v.format() for v in violations),
        )

    def test_sbom_workflows_install_pinned_cargo_deny_and_cargo_sbom(self) -> None:
        sbom_script = (REPO_ROOT / "scripts" / "generate-sbom.sh").read_text(encoding="utf-8")
        sbom_match = re.search(
            r"cargo-sbom\s+(v[0-9.]+):\s*sha256=([0-9a-f]{64})",
            sbom_script,
        )
        deny_match = re.search(
            r"cargo-deny\s+([0-9.]+):\s*sha256=([0-9a-f]{64})",
            sbom_script,
        )
        self.assertIsNotNone(
            sbom_match, "scripts/generate-sbom.sh must document pinned cargo-sbom SHA-256"
        )
        self.assertIsNotNone(
            deny_match, "scripts/generate-sbom.sh must document pinned cargo-deny SHA-256"
        )
        assert sbom_match is not None and deny_match is not None

        sbom_version, sbom_sha256 = sbom_match.groups()
        deny_version, deny_sha256 = deny_match.groups()

        workflows_dir = REPO_ROOT / ".github" / "workflows"
        workflow_files = sorted(
            list(workflows_dir.glob("*.yml")) + list(workflows_dir.glob("*.yaml"))
        )
        checked_jobs: list[str] = []
        missing: list[str] = []

        for wf_path in workflow_files:
            doc = cwp.load_yaml_document(wf_path.read_text(encoding="utf-8")) or {}
            jobs = doc.get("jobs") or {}
            if not isinstance(jobs, dict):
                continue

            for job_name, job_cfg in jobs.items():
                if not isinstance(job_cfg, dict):
                    continue
                steps = job_cfg.get("steps") or []
                if not isinstance(steps, list):
                    continue

                for idx, step in enumerate(steps):
                    if not isinstance(step, dict):
                        continue
                    run_cmd = str(step.get("run") or "")
                    if "scripts/generate-sbom.sh" not in run_cmd:
                        continue

                    rel_wf = wf_path.relative_to(REPO_ROOT).as_posix()
                    job_ref = f"{rel_wf} [job: {job_name}]"
                    checked_jobs.append(job_ref)
                    prior_steps = [s for s in steps[:idx] if isinstance(s, dict)]

                    has_cargo_sbom = any(
                        sbom_version in str(s.get("run") or "")
                        and sbom_sha256 in str(s.get("run") or "")
                        and "sha256sum -c -" in str(s.get("run") or "")
                        for s in prior_steps
                    )
                    has_cargo_deny_binary = any(
                        deny_version in str(s.get("run") or "")
                        and deny_sha256 in str(s.get("run") or "")
                        and "sha256sum -c -" in str(s.get("run") or "")
                        for s in prior_steps
                    )
                    has_cargo_deny_action = False
                    for s in prior_steps:
                        uses_ref = str(s.get("uses") or "")
                        with_cfg = s.get("with")
                        if uses_ref.startswith("taiki-e/install-action@") and isinstance(
                            with_cfg, dict
                        ):
                            tools = [
                                t.strip()
                                for t in re.split(r"[,\s]+", str(with_cfg.get("tool") or ""))
                                if t.strip()
                            ]
                            if f"cargo-deny@{deny_version}" in tools:
                                has_cargo_deny_action = True
                                break

                    if not has_cargo_sbom:
                        missing.append(
                            f"{job_ref}: missing pinned cargo-sbom {sbom_version} "
                            f"(sha256={sbom_sha256}) before scripts/generate-sbom.sh"
                        )
                    if not (has_cargo_deny_binary or has_cargo_deny_action):
                        missing.append(
                            f"{job_ref}: missing pinned cargo-deny {deny_version} "
                            f"(sha256={deny_sha256} or taiki-e/install-action cargo-deny@{deny_version}) "
                            "before scripts/generate-sbom.sh"
                        )

        self.assertGreater(
            len(checked_jobs),
            0,
            "Expected at least one workflow job invoking scripts/generate-sbom.sh",
        )
        self.assertEqual(missing, [], msg="\n".join(missing))

    def test_internal_hub_action_and_reusable_pins_are_converged(self) -> None:
        workflows_dir = REPO_ROOT / ".github" / "workflows"
        workflow_files = sorted(
            list(workflows_dir.glob("*.yml")) + list(workflows_dir.glob("*.yaml"))
        )
        hub_prefix = "rafael-arkhe/arkhe/.github/"
        pin_pattern = re.compile(
            r"^(rafael-arkhe/arkhe/\.github/(?:actions|workflows)/[^@\s]+)@([0-9a-f]{40})$"
        )
        pins_by_target: dict[str, dict[str, list[str]]] = {}
        invalid_pins: list[str] = []

        def record_uses(uses_raw: object, location: str) -> None:
            if not isinstance(uses_raw, str):
                return
            uses_ref = uses_raw.strip()
            if not uses_ref.startswith(hub_prefix):
                return
            match = pin_pattern.match(uses_ref)
            if match is None:
                invalid_pins.append(f"{location}: non-SHA-40 Hub reference '{uses_ref}'")
                return
            target, sha = match.groups()
            pins_by_target.setdefault(target, {}).setdefault(sha, []).append(location)

        for wf_path in workflow_files:
            rel_wf = wf_path.relative_to(REPO_ROOT).as_posix()
            doc = cwp.load_yaml_document(wf_path.read_text(encoding="utf-8")) or {}
            jobs = doc.get("jobs") or {}
            if not isinstance(jobs, dict):
                continue

            for job_name, job_cfg in jobs.items():
                if not isinstance(job_cfg, dict):
                    continue
                record_uses(job_cfg.get("uses"), f"{rel_wf} [job: {job_name}]")
                steps = job_cfg.get("steps") or []
                if not isinstance(steps, list):
                    continue
                for idx, step in enumerate(steps, start=1):
                    if not isinstance(step, dict):
                        continue
                    record_uses(step.get("uses"), f"{rel_wf} [job: {job_name}, step: {idx}]")

        self.assertEqual(invalid_pins, [], msg="\n".join(invalid_pins))
        self.assertGreater(
            len(pins_by_target),
            0,
            "Expected at least one rafael-arkhe/arkhe/.github/{actions,workflows}/* reference",
        )

        divergent: list[str] = []
        for target, sha_map in sorted(pins_by_target.items()):
            if len(sha_map) > 1:
                details = "; ".join(
                    f"@{sha} ({len(locs)}x: {', '.join(locs[:3])}{'...' if len(locs) > 3 else ''})"
                    for sha, locs in sorted(sha_map.items())
                )
                divergent.append(f"{target}: {details}")

        self.assertEqual(
            divergent,
            [],
            msg="Divergent rafael-arkhe/arkhe Hub SHA-40 pins detected:\n" + "\n".join(divergent),
        )

    @staticmethod
    def _workflow_path_matches_pattern(rel_wf: str, pattern: str) -> bool:
        normalized = pattern.strip()
        while normalized.startswith("./"):
            normalized = normalized[2:]
        if not normalized:
            return False
        if normalized == rel_wf:
            return True
        if normalized.endswith("/**"):
            return rel_wf.startswith(normalized[:-2])
        return fnmatch.fnmatchcase(rel_wf, normalized)

    @classmethod
    def _find_missing_workflow_self_paths(cls, doc: dict[object, object], rel_wf: str) -> list[str]:
        on_block = doc.get("on")
        if on_block is None and True in doc:
            on_block = doc.get(True)
        if not isinstance(on_block, dict):
            return []

        missing: list[str] = []
        for trigger in ("push", "pull_request", "pull_request_target"):
            trigger_cfg = on_block.get(trigger)
            if not isinstance(trigger_cfg, dict):
                continue
            paths = trigger_cfg.get("paths")
            if not isinstance(paths, list):
                continue

            matched = False
            for raw_pattern in paths:
                if not isinstance(raw_pattern, str):
                    continue
                pattern = raw_pattern.strip()
                if not pattern:
                    continue
                if pattern.startswith("!"):
                    if cls._workflow_path_matches_pattern(rel_wf, pattern[1:]):
                        matched = False
                elif cls._workflow_path_matches_pattern(rel_wf, pattern):
                    matched = True

            if not matched:
                missing.append(
                    f"{rel_wf} [{trigger}.paths]: missing self-path '{rel_wf}' (paths={paths!r})"
                )
        return missing

    def test_path_filtered_workflows_include_self_path(self) -> None:
        # Synthetic negative checks: omitting the workflow self-path in push.paths or
        # pull_request.paths (or negating it) must fail immediately.
        missing_push_doc = cwp.load_yaml_document(
            """
name: synthetic-missing-push-self
on:
  pull_request:
    paths:
      - "packages/example/**"
      - ".github/workflows/synthetic.yml"
  push:
    branches: [main]
    paths:
      - "packages/example/**"
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - run: echo ok
"""
        )
        self.assertEqual(
            len(
                self._find_missing_workflow_self_paths(
                    missing_push_doc, ".github/workflows/synthetic.yml"
                )
            ),
            1,
        )

        missing_pr_doc = cwp.load_yaml_document(
            """
name: synthetic-missing-pr-self
on:
  pull_request:
    paths:
      - "packages/example/**"
  push:
    branches: [main]
    paths:
      - "packages/example/**"
      - ".github/workflows/synthetic.yml"
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - run: echo ok
"""
        )
        self.assertEqual(
            len(
                self._find_missing_workflow_self_paths(
                    missing_pr_doc, ".github/workflows/synthetic.yml"
                )
            ),
            1,
        )

        negated_self_doc = cwp.load_yaml_document(
            """
name: synthetic-negated-self
on:
  push:
    paths:
      - ".github/workflows/**"
      - "!.github/workflows/synthetic.yml"
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - run: echo ok
"""
        )
        self.assertEqual(
            len(
                self._find_missing_workflow_self_paths(
                    negated_self_doc, ".github/workflows/synthetic.yml"
                )
            ),
            1,
        )

        glob_self_doc = cwp.load_yaml_document(
            """
name: synthetic-glob-self
on:
  push:
    paths:
      - ".github/workflows/**"
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - run: echo ok
"""
        )
        self.assertEqual(
            self._find_missing_workflow_self_paths(
                glob_self_doc, ".github/workflows/synthetic.yml"
            ),
            [],
        )

        workflows_dir = REPO_ROOT / ".github" / "workflows"
        workflow_files = sorted(
            list(workflows_dir.glob("*.yml")) + list(workflows_dir.glob("*.yaml"))
        )
        self.assertGreater(len(workflow_files), 0)

        missing_self_paths: list[str] = []
        for wf_path in workflow_files:
            rel_wf = wf_path.relative_to(REPO_ROOT).as_posix()
            doc = cwp.load_yaml_document(wf_path.read_text(encoding="utf-8")) or {}
            if not isinstance(doc, dict):
                continue
            missing_self_paths.extend(self._find_missing_workflow_self_paths(doc, rel_wf))

        self.assertEqual(
            missing_self_paths,
            [],
            msg="Path-filtered workflows missing self-path in trigger paths:\n"
            + "\n".join(missing_self_paths),
        )

    @staticmethod
    def _audit_hub_caller_ref_parity(workflow_text: str, rel_path: str) -> tuple[int, list[str]]:
        """Validate that every Guardrail Hub reusable workflow caller matches uses:@<sha> to its ref input."""
        hub_workflow_prefix = "rafael-arkhe/arkhe/.github/workflows/"
        hub_workflow_sha_re = re.compile(
            r"^(rafael-arkhe/arkhe/\.github/workflows/[^@\s]+)@([0-9a-f]{40})$"
        )
        sha40_re = re.compile(r"^[0-9a-f]{40}$")
        ref_input_keys = ("guard_ref", "tools_ref", "hub_ref", "glossary_ref", "harness_ref")

        doc = cwp.load_yaml_document(workflow_text) or {}
        jobs = doc.get("jobs") or {}
        if not isinstance(jobs, dict):
            return 0, [f"{rel_path}: seção 'jobs' inválida"]

        checked_pairs = 0
        violations: list[str] = []

        for job_name, job_cfg in jobs.items():
            if not isinstance(job_cfg, dict):
                continue
            uses_raw = job_cfg.get("uses")
            if not isinstance(uses_raw, str):
                continue
            uses_ref = uses_raw.strip()
            if not uses_ref.startswith(hub_workflow_prefix):
                continue

            match = hub_workflow_sha_re.match(uses_ref)
            if match is None:
                violations.append(
                    f"{rel_path} [job: {job_name}]: referência do Hub não fixada em SHA-40 ('{uses_ref}')"
                )
                continue

            _target, uses_sha = match.groups()
            with_cfg = job_cfg.get("with")
            if not isinstance(with_cfg, dict):
                continue

            for key in ref_input_keys:
                if key not in with_cfg:
                    continue
                checked_pairs += 1
                raw_val = with_cfg.get(key)
                if not isinstance(raw_val, str) or not sha40_re.match(raw_val.strip()):
                    violations.append(
                        f"{rel_path} [job: {job_name}]: input '{key}' deve ser SHA-40 (obtido: {raw_val!r})"
                    )
                    continue
                ref_val = raw_val.strip()
                if ref_val != uses_sha:
                    violations.append(
                        f"{rel_path} [job: {job_name}]: divergência entre uses@{uses_sha} e {key}={ref_val}"
                    )

        return checked_pairs, violations

    def test_hub_reusable_caller_uses_matches_ref_inputs(self) -> None:
        workflows_dir = REPO_ROOT / ".github" / "workflows"
        workflow_files = sorted(
            list(workflows_dir.glob("*.yml")) + list(workflows_dir.glob("*.yaml"))
        )
        total_pairs = 0
        violations: list[str] = []
        for wf_path in workflow_files:
            rel_wf = wf_path.relative_to(REPO_ROOT).as_posix()
            pairs, wf_violations = self._audit_hub_caller_ref_parity(
                wf_path.read_text(encoding="utf-8"),
                rel_wf,
            )
            total_pairs += pairs
            violations.extend(wf_violations)

        self.assertGreater(
            total_pairs,
            0,
            "Esperado ao menos um caller do Guardrail Hub com input guard_ref/tools_ref/hub_ref.",
        )
        self.assertEqual(violations, [], msg="\n".join(violations))

    def test_hub_reusable_caller_divergent_guard_ref_fails(self) -> None:
        adversarial_yaml = """
name: CI Supply Chain Guard
on: [pull_request]
permissions:
  contents: read
jobs:
  supply-chain-guard:
    uses: rafael-arkhe/arkhe/.github/workflows/reusable-ci-supply-chain-guard.yml@9772ff843095f57b760c62e21a8f2f50b50f62d0
    with:
      guard_ref: a32075c1280c2286e04db67289cc027dd6e7800b
  workflow-lint:
    uses: rafael-arkhe/arkhe/.github/workflows/reusable-workflow-guard.yml@1111a4c3730df6df42d535daab04ddbcd3f0e5cb
    with:
      tools_ref: 9772ff843095f57b760c62e21a8f2f50b50f62d0
  guardrail-audit:
    uses: rafael-arkhe/arkhe/.github/workflows/reusable-guardrail-audit.yml@82d2ff76c551d7d1caf29adddf77fe1c1bdc9634
    with:
      hub_ref: main
"""
        pairs, violations = self._audit_hub_caller_ref_parity(
            adversarial_yaml,
            ".github/workflows/ci-supply-chain-guard.yml",
        )
        self.assertEqual(pairs, 3)
        self.assertEqual(len(violations), 3)
        self.assertIn("guard_ref=a32075c1280c2286e04db67289cc027dd6e7800b", violations[0])
        self.assertIn("tools_ref=9772ff843095f57b760c62e21a8f2f50b50f62d0", violations[1])
        self.assertIn("input 'hub_ref' deve ser SHA-40", violations[2])

    def test_missing_top_level_concurrency_fails_audit(self) -> None:
        missing_concurrency_yaml = """
name: Missing Concurrency
on:
  pull_request:
  workflow_dispatch:
permissions:
  contents: read
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - run: echo ok
"""
        missing_group_yaml = """
name: Missing Group
on:
  pull_request:
concurrency:
  cancel-in-progress: true
permissions:
  contents: read
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - run: echo ok
"""
        missing_cancel_yaml = """
name: Missing Cancel In Progress
on:
  pull_request:
concurrency:
  group: ${{ github.workflow }}-${{ github.ref }}
permissions:
  contents: read
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - run: echo ok
"""
        valid_concurrency_yaml = """
name: Valid Concurrency
on:
  pull_request:
  workflow_dispatch:
concurrency:
  group: ${{ github.workflow }}-${{ github.ref }}
  cancel-in-progress: ${{ github.event_name == 'pull_request' }}
permissions:
  contents: read
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - run: echo ok
"""
        valid_false_cancel_yaml = """
name: Release Concurrency
on:
  push:
    tags: ["v*"]
concurrency:
  group: ${{ github.workflow }}-${{ github.ref }}
  cancel-in-progress: false
permissions:
  contents: read
jobs:
  release:
    runs-on: ubuntu-latest
    steps:
      - run: echo release
"""
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_root = Path(tmpdir)

            # 1. Sem bloco concurrency de nível superior -> deve falhar no auditor e na CLI
            dir_missing = tmp_root / "missing"
            dir_missing.mkdir()
            wf_missing = dir_missing / "no-concurrency.yml"
            wf_missing.write_text(missing_concurrency_yaml, encoding="utf-8")
            violations = cwp.audit_workflows_dir(dir_missing, repo_root=tmp_root)
            self.assertTrue(
                any("missing-concurrency" in v.message for v in violations),
                msg=f"Esperava violação [missing-concurrency], obtido: {violations}",
            )
            stdout_buf, stderr_buf = io.StringIO(), io.StringIO()
            with (
                contextlib.redirect_stdout(stdout_buf),
                contextlib.redirect_stderr(stderr_buf),
            ):
                rc = cwp.main([str(wf_missing)])
            self.assertEqual(
                rc, 1, msg=f"Esperava RC=1 na CLI sem concurrency (stderr={stderr_buf.getvalue()})"
            )
            self.assertIn("missing-concurrency", stderr_buf.getvalue())

            # 2. Bloco concurrency sem campo group -> deve falhar
            dir_no_group = tmp_root / "no-group"
            dir_no_group.mkdir()
            (dir_no_group / "no-group.yml").write_text(missing_group_yaml, encoding="utf-8")
            group_violations = cwp.audit_workflows_dir(dir_no_group, repo_root=tmp_root)
            self.assertTrue(
                any("concurrency-missing-group" in v.message for v in group_violations),
                msg=f"Esperava violação [concurrency-missing-group], obtido: {group_violations}",
            )

            # 3. Bloco concurrency sem campo cancel-in-progress -> deve falhar
            dir_no_cancel = tmp_root / "no-cancel"
            dir_no_cancel.mkdir()
            (dir_no_cancel / "no-cancel.yml").write_text(missing_cancel_yaml, encoding="utf-8")
            cancel_violations = cwp.audit_workflows_dir(dir_no_cancel, repo_root=tmp_root)
            self.assertTrue(
                any(
                    "concurrency-missing-cancel-in-progress" in v.message for v in cancel_violations
                ),
                msg=f"Esperava violação [concurrency-missing-cancel-in-progress], obtido: {cancel_violations}",
            )

            # 4. Blocos concurrency válidos (expressão e booleano false) -> devem passar
            dir_valid = tmp_root / "valid"
            dir_valid.mkdir()
            wf_valid = dir_valid / "valid.yml"
            wf_valid.write_text(valid_concurrency_yaml, encoding="utf-8")
            (dir_valid / "release.yml").write_text(valid_false_cancel_yaml, encoding="utf-8")
            self.assertEqual(cwp.audit_workflows_dir(dir_valid, repo_root=tmp_root), [])
            stdout_buf, stderr_buf = io.StringIO(), io.StringIO()
            with (
                contextlib.redirect_stdout(stdout_buf),
                contextlib.redirect_stderr(stderr_buf),
            ):
                rc_valid = cwp.main([str(wf_valid)])
            self.assertEqual(rc_valid, 0, msg=stderr_buf.getvalue())


if __name__ == "__main__":
    unittest.main()
