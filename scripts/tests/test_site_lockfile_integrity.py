"""Testes de integridade do package-lock.json do site e gatilhos de CI para vendor/**."""

from __future__ import annotations

import base64
import hashlib
import json
import re
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SITE_LOCKFILE = REPO_ROOT / "site" / "package-lock.json"
PRECOMMIT_CONFIG = REPO_ROOT / ".pre-commit-config.yaml"
OFFLINE_WEB_POLICY_WORKFLOW = REPO_ROOT / ".github" / "workflows" / "offline-web-policy.yml"
PAGES_WORKFLOW = REPO_ROOT / ".github" / "workflows" / "pages.yml"
EXPECTED_PRECOMMIT_FILES_PATTERN = r"^(vendor/.*\.tgz|site/package-lock\.json)$"

SUPPORTED_SRI_ALGORITHMS = {
    "sha256": hashlib.sha256,
    "sha384": hashlib.sha384,
    "sha512": hashlib.sha512,
}


def compute_sri_hash(file_path: Path, algorithm: str = "sha512") -> str:
    """Calcula o hash SRI (<algoritmo>-<base64>) de um arquivo em disco."""
    hasher = SUPPORTED_SRI_ALGORITHMS[algorithm]()
    hasher.update(file_path.read_bytes())
    digest = base64.b64encode(hasher.digest()).decode("ascii")
    return f"{algorithm}-{digest}"


def find_site_tarball_integrity_errors(lockfile_path: Path) -> tuple[int, list[str]]:
    """Valida todas as entradas `file:*.tgz` de um package-lock.json contra os arquivos em disco."""
    lockfile_data = json.loads(lockfile_path.read_text(encoding="utf-8"))
    packages = lockfile_data.get("packages", {})
    if not isinstance(packages, dict):
        return 0, [f"{lockfile_path}: campo 'packages' ausente ou inválido"]

    checked = 0
    errors: list[str] = []
    lockfile_dir = lockfile_path.parent

    for pkg_key, entry in packages.items():
        if not isinstance(entry, dict):
            continue
        resolved = entry.get("resolved")
        if not isinstance(resolved, str):
            continue
        if not (resolved.startswith("file:") and resolved.endswith(".tgz")):
            continue

        checked += 1
        rel_tarball = resolved.removeprefix("file:")
        tarball_path = (lockfile_dir / rel_tarball).resolve()
        if not tarball_path.is_file():
            errors.append(
                f"{pkg_key}: tarball referenciado por {resolved!r} não encontrado em {tarball_path}"
            )
            continue

        recorded_integrity = entry.get("integrity")
        if not isinstance(recorded_integrity, str) or "-" not in recorded_integrity:
            expected = compute_sri_hash(tarball_path, "sha512")
            errors.append(
                f"{pkg_key}: campo 'integrity' ausente ou inválido para {resolved!r} "
                f"(esperado {expected})"
            )
            continue

        algorithm = recorded_integrity.split("-", 1)[0]
        if algorithm not in SUPPORTED_SRI_ALGORITHMS:
            errors.append(
                f"{pkg_key}: algoritmo SRI não suportado {algorithm!r} em {recorded_integrity!r}"
            )
            continue

        expected_integrity = compute_sri_hash(tarball_path, algorithm)
        if recorded_integrity != expected_integrity:
            errors.append(
                f"{pkg_key}: divergência de integridade para {resolved!r}: "
                f"lockfile={recorded_integrity} vs disco={expected_integrity}"
            )

    return checked, errors


def _strip_yaml_comment_and_quotes(raw_value: str) -> str:
    """Remove comentários inline fora de aspas e aspas simples/duplas externas."""
    value = raw_value.strip()
    if not value:
        return ""
    if value[0] in ("'", '"'):
        quote = value[0]
        end_idx = value.find(quote, 1)
        if end_idx != -1:
            return value[1:end_idx]
    if " #" in value:
        value = value.split(" #", 1)[0].strip()
    return value.strip("'\"")


def extract_workflow_trigger_paths(workflow_text: str) -> dict[str, list[str]]:
    """Extrai listas `paths:` sob `on.<evento>.paths` usando apenas a biblioteca padrão."""
    triggers: dict[str, list[str]] = {}
    in_on = False
    on_indent: int | None = None
    current_trigger: str | None = None
    trigger_indent: int | None = None
    in_paths = False
    paths_indent: int | None = None

    for raw_line in workflow_text.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))

        if not in_on:
            if indent == 0 and stripped in ("on:", "'on':", '"on":'):
                in_on = True
                on_indent = indent
            continue

        assert on_indent is not None
        if indent <= on_indent:
            break

        if in_paths:
            assert paths_indent is not None
            if indent > paths_indent and stripped.startswith("- "):
                item = _strip_yaml_comment_and_quotes(stripped[2:])
                if item and current_trigger is not None:
                    triggers.setdefault(current_trigger, []).append(item)
                continue
            if indent <= paths_indent:
                in_paths = False
                paths_indent = None

        if current_trigger is not None and trigger_indent is not None and indent <= trigger_indent:
            current_trigger = None
            trigger_indent = None

        if current_trigger is None:
            if ":" in stripped and not stripped.startswith("- "):
                key = stripped.split(":", 1)[0].strip("'\"")
                current_trigger = key
                trigger_indent = indent
                triggers.setdefault(current_trigger, [])
            continue

        assert trigger_indent is not None
        if indent > trigger_indent and stripped.startswith("paths:"):
            rest = stripped.split(":", 1)[1].strip()
            if rest.startswith("[") and rest.endswith("]"):
                inner = rest[1:-1]
                for part in inner.split(","):
                    item = _strip_yaml_comment_and_quotes(part)
                    if item:
                        triggers.setdefault(current_trigger, []).append(item)
            else:
                in_paths = True
                paths_indent = indent

    return triggers


def extract_precommit_local_hooks(precommit_text: str) -> dict[str, dict[str, str]]:
    """Extrai hooks declarados sob `- repo: local` em `.pre-commit-config.yaml` via stdlib."""
    hooks: dict[str, dict[str, str]] = {}
    in_local_repo = False
    repo_indent: int | None = None
    in_hooks = False
    hooks_indent: int | None = None
    current_hook_id: str | None = None

    for raw_line in precommit_text.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))

        if stripped.startswith("- repo:"):
            repo_value = _strip_yaml_comment_and_quotes(stripped[len("- repo:") :])
            in_local_repo = repo_value == "local"
            repo_indent = indent if in_local_repo else None
            in_hooks = False
            hooks_indent = None
            current_hook_id = None
            continue

        if not in_local_repo or repo_indent is None:
            continue

        if indent <= repo_indent and not stripped.startswith("- "):
            in_local_repo = False
            repo_indent = None
            in_hooks = False
            hooks_indent = None
            current_hook_id = None
            continue

        if not in_hooks:
            if stripped == "hooks:":
                in_hooks = True
                hooks_indent = indent
            continue

        assert hooks_indent is not None
        if indent <= hooks_indent:
            in_hooks = False
            hooks_indent = None
            current_hook_id = None
            continue

        if stripped.startswith("- id:"):
            hook_id = _strip_yaml_comment_and_quotes(stripped[len("- id:") :])
            if hook_id:
                current_hook_id = hook_id
                hooks[hook_id] = {}
            else:
                current_hook_id = None
            continue

        if current_hook_id is not None and ":" in stripped:
            key, raw_val = stripped.split(":", 1)
            hooks[current_hook_id][key.strip()] = _strip_yaml_comment_and_quotes(raw_val)

    return hooks


class SiteLockfileIntegrityTests(unittest.TestCase):
    def test_site_package_lock_tarball_hashes_match_disk(self) -> None:
        checked, errors = find_site_tarball_integrity_errors(SITE_LOCKFILE)
        self.assertGreater(
            checked,
            0,
            "Esperava-se ao menos uma entrada file:*.tgz em site/package-lock.json",
        )
        self.assertEqual(
            errors,
            [],
            "Divergências de integridade encontradas em site/package-lock.json:\n"
            + "\n".join(errors),
        )

    def test_site_workflows_watch_vendor_tarball_changes(self) -> None:
        offline_triggers = extract_workflow_trigger_paths(
            OFFLINE_WEB_POLICY_WORKFLOW.read_text(encoding="utf-8")
        )
        self.assertIn(
            "vendor/**",
            offline_triggers.get("pull_request", []),
            ".github/workflows/offline-web-policy.yml deve incluir 'vendor/**' em on.pull_request.paths",
        )
        self.assertIn(
            "vendor/**",
            offline_triggers.get("push", []),
            ".github/workflows/offline-web-policy.yml deve incluir 'vendor/**' em on.push.paths",
        )

        pages_triggers = extract_workflow_trigger_paths(PAGES_WORKFLOW.read_text(encoding="utf-8"))
        self.assertIn(
            "vendor/**",
            pages_triggers.get("push", []),
            ".github/workflows/pages.yml deve incluir 'vendor/**' em on.push.paths",
        )

    def test_precommit_enforces_site_lockfile_integrity(self) -> None:
        local_hooks = extract_precommit_local_hooks(PRECOMMIT_CONFIG.read_text(encoding="utf-8"))
        self.assertIn(
            "site-lockfile-integrity",
            local_hooks,
            ".pre-commit-config.yaml deve registrar o hook local 'site-lockfile-integrity'",
        )
        hook = local_hooks["site-lockfile-integrity"]
        self.assertIn(
            "scripts/tests/test_site_lockfile_integrity.py",
            hook.get("entry", ""),
            "Hook 'site-lockfile-integrity' deve executar scripts/tests/test_site_lockfile_integrity.py",
        )
        self.assertEqual(
            hook.get("language"),
            "system",
            "Hook 'site-lockfile-integrity' deve usar language: system",
        )
        self.assertEqual(
            hook.get("pass_filenames"),
            "false",
            "Hook 'site-lockfile-integrity' deve definir pass_filenames: false",
        )
        files_pattern = hook.get("files", "")
        self.assertEqual(
            files_pattern,
            EXPECTED_PRECOMMIT_FILES_PATTERN,
            f"Hook 'site-lockfile-integrity' deve monitorar {EXPECTED_PRECOMMIT_FILES_PATTERN!r}",
        )
        compiled = re.compile(files_pattern)
        self.assertRegex("vendor/arkhe-ui-0.1.0.tgz", compiled)
        self.assertRegex("site/package-lock.json", compiled)
        self.assertNotRegex("site/package.json", compiled)
        self.assertNotRegex("README.md", compiled)

    def test_detects_stale_tarball_integrity_and_missing_tarball(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            vendor_dir = root / "vendor"
            site_dir = root / "site"
            vendor_dir.mkdir()
            site_dir.mkdir()

            tarball = vendor_dir / "sample-0.1.0.tgz"
            tarball.write_bytes(b"tarball-bytes-v2")
            valid_sri = compute_sri_hash(tarball, "sha512")

            lockfile = site_dir / "package-lock.json"
            lockfile.write_text(
                json.dumps(
                    {
                        "packages": {
                            "node_modules/@arkhe/valid": {
                                "resolved": "file:../vendor/sample-0.1.0.tgz",
                                "integrity": valid_sri,
                            },
                            "node_modules/@arkhe/stale": {
                                "resolved": "file:../vendor/sample-0.1.0.tgz",
                                "integrity": "sha512-stalehash==",
                            },
                            "node_modules/@arkhe/missing": {
                                "resolved": "file:../vendor/missing-0.1.0.tgz",
                                "integrity": valid_sri,
                            },
                        }
                    }
                ),
                encoding="utf-8",
            )

            checked, errors = find_site_tarball_integrity_errors(lockfile)
            self.assertEqual(checked, 3)
            self.assertEqual(len(errors), 2)
            joined = "\n".join(errors)
            self.assertIn("node_modules/@arkhe/stale", joined)
            self.assertIn("node_modules/@arkhe/missing", joined)

    def test_extracts_workflow_trigger_paths_for_quotes_and_inline_lists(self) -> None:
        sample = """
name: Sample
on:
  pull_request:
    paths:
      - "site/**"
      - 'vendor/**'
  push:
    branches:
      - main
    paths: ["site/**", "vendor/**"]
jobs:
  build:
    runs-on: ubuntu-latest
""".lstrip()
        triggers = extract_workflow_trigger_paths(sample)
        self.assertEqual(triggers["pull_request"], ["site/**", "vendor/**"])
        self.assertEqual(triggers["push"], ["site/**", "vendor/**"])


if __name__ == "__main__":
    unittest.main()
