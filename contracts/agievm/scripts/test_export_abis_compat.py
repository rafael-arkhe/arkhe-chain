"""Testes consumidores fail-closed de compatibilidade retroativa ABI Solidity (`export_abis.py`)."""

from __future__ import annotations

import copy
import importlib.util
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

AGIEVM_SCRIPTS_DIR = Path(__file__).resolve().parent
AGIEVM_ABI_DIR = AGIEVM_SCRIPTS_DIR.parent / "abi"
AGI_N1_SCRIPT_PATH = AGIEVM_SCRIPTS_DIR.parents[1] / "agi-n1" / "scripts" / "export_abis.py"
AGI_N1_ABI_DIR = AGIEVM_SCRIPTS_DIR.parents[1] / "agi-n1" / "abi"
if str(AGIEVM_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(AGIEVM_SCRIPTS_DIR))

import export_abis as agievm_export  # noqa: E402


def _load_agi_n1_export_module():
    spec = importlib.util.spec_from_file_location("agi_n1_export_abis", AGI_N1_SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def _git(repo_dir: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(repo_dir), *args],
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout.strip()


def _load_abi(contract_name: str) -> list[dict]:
    payload = json.loads((AGIEVM_ABI_DIR / f"{contract_name}.json").read_text(encoding="utf-8"))
    return payload["abi"]


def test_removed_action_gate_signature_fails_gate() -> None:
    """Remoção de função canônica em `ActionGate.json` deve ser rejeitada em modo fail-closed."""
    base_abi = _load_abi("ActionGate")
    head_abi = copy.deepcopy(base_abi)

    removed_fn = None
    for idx, entry in enumerate(head_abi):
        if entry.get("type") == "function":
            removed_fn = head_abi.pop(idx)
            break
    assert removed_fn is not None, "ActionGate.json precisa expor ao menos uma função"

    diffs = agievm_export.diff_abi_compatibility("ActionGate", base_abi, head_abi)
    assert diffs, "remover função de ActionGate.json deve gerar AbiBreakingDiff"
    assert any(
        d.code == "ABI_FUNCTION_REMOVED"
        and d.contract == "ActionGate"
        and d.kind == "function"
        and d.signature.startswith(f"{removed_fn['name']}(")
        for d in diffs
    ), f"esperava ABI_FUNCTION_REMOVED para {removed_fn['name']}, obtido: {diffs}"


def test_additive_safety_plane_change_passes_gate() -> None:
    """Adição de nova função, evento ou erro em `SafetyPlane.json` é retrocompatível e deve passar."""
    base_abi = _load_abi("SafetyPlane")
    head_abi = copy.deepcopy(base_abi)
    head_abi.extend(
        [
            {
                "type": "function",
                "name": "getAuditWindowSeconds",
                "inputs": [{"name": "modelId", "type": "bytes32"}],
                "outputs": [{"name": "", "type": "uint64"}],
                "stateMutability": "view",
            },
            {
                "type": "event",
                "name": "AuditWindowUpdated",
                "inputs": [
                    {"name": "modelId", "type": "bytes32", "indexed": True},
                    {"name": "windowSeconds", "type": "uint64", "indexed": False},
                ],
                "anonymous": False,
            },
            {
                "type": "error",
                "name": "AuditWindowOutOfBounds",
                "inputs": [{"name": "requested", "type": "uint64"}],
            },
        ]
    )

    diffs = agievm_export.diff_abi_compatibility("SafetyPlane", base_abi, head_abi)
    assert diffs == [], f"mudança puramente aditiva em SafetyPlane não deveria falhar: {diffs}"


def test_changed_output_mutability_event_and_error_rejected() -> None:
    """Mutação de retorno, stateMutability, tópico de evento ou remoção de erro deve falhar."""
    base_abi = [
        {
            "type": "function",
            "name": "evaluate",
            "inputs": [
                {
                    "name": "req",
                    "type": "tuple",
                    "components": [
                        {"name": "modelId", "type": "bytes32"},
                        {"name": "nonce", "type": "uint64"},
                    ],
                }
            ],
            "outputs": [{"name": "allowed", "type": "bool"}],
            "stateMutability": "view",
        },
        {
            "type": "event",
            "name": "Evaluated",
            "inputs": [
                {"name": "modelId", "type": "bytes32", "indexed": True},
                {"name": "allowed", "type": "bool", "indexed": False},
            ],
            "anonymous": False,
        },
        {
            "type": "error",
            "name": "InvalidNonce",
            "inputs": [{"name": "nonce", "type": "uint64"}],
        },
    ]

    # 1. Alteração de tipo de saída + stateMutability
    mutated_fn = copy.deepcopy(base_abi)
    mutated_fn[0]["outputs"] = [{"name": "allowed", "type": "uint256"}]
    mutated_fn[0]["stateMutability"] = "nonpayable"
    fn_diffs = agievm_export.diff_abi_compatibility("ActionGate", base_abi, mutated_fn)
    fn_codes = {d.code for d in fn_diffs}
    assert "ABI_FUNCTION_OUTPUT_CHANGED" in fn_codes, fn_diffs
    assert "ABI_FUNCTION_MUTABILITY_CHANGED" in fn_codes, fn_diffs

    # 2. Alteração do flag `indexed` em evento
    mutated_event = copy.deepcopy(base_abi)
    mutated_event[1]["inputs"][0]["indexed"] = False
    ev_diffs = agievm_export.diff_abi_compatibility("ActionGate", base_abi, mutated_event)
    assert any(d.code == "ABI_EVENT_SIGNATURE_CHANGED" for d in ev_diffs), ev_diffs

    # 3. Remoção de erro customizado
    mutated_err = copy.deepcopy(base_abi)
    mutated_err.pop(2)
    err_diffs = agievm_export.diff_abi_compatibility("ActionGate", base_abi, mutated_err)
    assert any(d.code == "ABI_ERROR_REMOVED" for d in err_diffs), err_diffs


def test_check_breaking_against_git_ref_and_override() -> None:
    """Valida `--check-breaking <base_ref>` e `--allow-breaking` contra repositório git real (AGIEVM + AGI-N1)."""
    agi_n1_export = _load_agi_n1_export_module()

    with tempfile.TemporaryDirectory() as tmpdir:
        repo = Path(tmpdir) / "repo"
        agievm_abi_dir = repo / "contracts/agievm/abi"
        agi_n1_abi_dir = repo / "contracts/agi-n1/abi"
        agievm_abi_dir.mkdir(parents=True)
        agi_n1_abi_dir.mkdir(parents=True)

        for name in ("ActionGate.json", "SafetyPlane.json"):
            shutil.copy2(AGIEVM_ABI_DIR / name, agievm_abi_dir / name)
        shutil.copy2(AGI_N1_ABI_DIR / "SafetyPlane.json", agi_n1_abi_dir / "SafetyPlane.json")

        _git(repo, "init")
        _git(repo, "config", "user.name", "Arkhe Test")
        _git(repo, "config", "user.email", "test@arkhe.local")
        _git(repo, "add", ".")
        _git(repo, "commit", "-m", "chore: base ABIs")
        base_sha = _git(repo, "rev-parse", "HEAD")

        # 1. Sem alterações -> ok (exit 0) em ambos os módulos.
        rc, report = agievm_export.check_breaking_against_ref(
            base_sha, abi_dir=agievm_abi_dir, repo_root=repo
        )
        assert rc == 0 and report["status"] == "ok", report
        assert report["contracts_checked"] == 2

        rc_n1, report_n1 = agi_n1_export.check_breaking_against_ref(
            base_sha, abi_dir=agi_n1_abi_dir, repo_root=repo
        )
        assert rc_n1 == 0 and report_n1["status"] == "ok", report_n1

        # 2. Mudança aditiva em SafetyPlane.json -> passa (exit 0).
        sp_path = agievm_abi_dir / "SafetyPlane.json"
        sp_payload = json.loads(sp_path.read_text(encoding="utf-8"))
        sp_payload["abi"].append(
            {
                "type": "function",
                "name": "newAdditiveProbe",
                "inputs": [],
                "outputs": [{"name": "", "type": "bool"}],
                "stateMutability": "view",
            }
        )
        sp_path.write_text(json.dumps(sp_payload, indent=2) + "\n", encoding="utf-8")
        rc, report = agievm_export.check_breaking_against_ref(
            base_sha, abi_dir=agievm_abi_dir, repo_root=repo
        )
        assert rc == 0 and report["status"] == "ok", report

        # 3. Remoção de função em ActionGate.json -> falha (exit 1) sem --allow-breaking.
        ag_path = agievm_abi_dir / "ActionGate.json"
        ag_payload = json.loads(ag_path.read_text(encoding="utf-8"))
        for idx, entry in enumerate(ag_payload["abi"]):
            if entry.get("type") == "function":
                ag_payload["abi"].pop(idx)
                break
        ag_path.write_text(json.dumps(ag_payload, indent=2) + "\n", encoding="utf-8")

        rc, report = agievm_export.check_breaking_against_ref(
            base_sha, abi_dir=agievm_abi_dir, repo_root=repo
        )
        assert rc == 1 and report["status"] == "breaking_rejected", report
        assert any(
            item["code"] == "ABI_FUNCTION_REMOVED" and item["contract"] == "ActionGate"
            for item in report["breaking_changes"]
        ), report

        # 4. Com --allow-breaking (dispensa explícita) -> exit 0 com status breaking_allowed.
        rc_allow, report_allow = agievm_export.check_breaking_against_ref(
            base_sha, allow_breaking=True, abi_dir=agievm_abi_dir, repo_root=repo
        )
        assert rc_allow == 0 and report_allow["status"] == "breaking_allowed", report_allow

        # 5. Remoção do arquivo AGI-N1 SafetyPlane.json -> ABI_CONTRACT_REMOVED (exit 1).
        (agi_n1_abi_dir / "SafetyPlane.json").unlink()
        rc_n1_rm, report_n1_rm = agi_n1_export.check_breaking_against_ref(
            base_sha, abi_dir=agi_n1_abi_dir, repo_root=repo
        )
        assert rc_n1_rm == 1 and report_n1_rm["status"] == "breaking_rejected", report_n1_rm
        assert any(
            item["code"] == "ABI_CONTRACT_REMOVED" for item in report_n1_rm["breaking_changes"]
        ), report_n1_rm

        # 6. base_ref inexistente -> fail-closed (ABI_INVALID_BASE_REF, exit 1).
        rc_bad, report_bad = agievm_export.check_breaking_against_ref(
            "refs/heads/nonexistent-base-ref", abi_dir=agievm_abi_dir, repo_root=repo
        )
        assert rc_bad == 1 and report_bad["status"] == "breaking_rejected", report_bad
        assert report_bad["breaking_changes"][0]["code"] == "ABI_INVALID_BASE_REF", report_bad


def test_seams_manifest_matches_solidity_sources() -> None:
    """Valida em modo fail-closed que `manifest['seams']` reflete exatamente as fontes Solidity sem exigir `forge`."""
    manifest_path = AGIEVM_ABI_DIR / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert "seams" in manifest, f"seção `seams` ausente em {manifest_path}"

    expected_seams = agievm_export.build_seams_manifest()
    actual_seams = manifest["seams"]
    assert actual_seams == expected_seams, (
        "drift detectado em contracts/agievm/abi/manifest.json (`seams`): "
        f"manifest seams_sha256={actual_seams.get('seams_sha256')} != "
        f"solidity seams_sha256={expected_seams.get('seams_sha256')}"
    )


def test_rejects_duplicate_keys_nfc_collision_and_nan_in_abi_and_m4_config() -> None:
    """Rejeita chaves duplicadas, colisões NFC e NaN/Infinity em ABI JSON (AGIEVM + AGI-N1) e m4-fork-config."""
    agi_n1_export = _load_agi_n1_export_module()

    bad_abi_payloads = (
        ("duplicate_key", '{"abi": [{"name": "foo", "name": "bar", "type": "function"}]}'),
        ("nfc_collision", '{"abi": [{"caf\\u00e9": "a", "cafe\\u0301": "b", "type": "function"}]}'),
        ("non_finite_nan", '{"abi": [{"name": "foo", "score": NaN, "type": "function"}]}'),
        (
            "non_finite_infinity",
            '{"abi": [{"name": "foo", "score": Infinity, "type": "function"}]}',
        ),
    )

    for mod_name, mod in (("agievm", agievm_export), ("agi-n1", agi_n1_export)):
        for label, raw_json in bad_abi_payloads:
            try:
                mod._extract_abi_entries(raw_json, f"{mod_name}:{label}")
            except ValueError:
                pass
            else:
                raise AssertionError(
                    f"{mod_name}._extract_abi_entries deveria rejeitar {label} em modo fail-closed"
                )

        # Serialização estrita: allow_nan=False deve rejeitar float('nan').
        try:
            mod.canonical_abi_bytes([{"type": "function", "x": float("nan")}])
        except ValueError:
            pass
        else:
            raise AssertionError(
                f"{mod_name}.canonical_abi_bytes deveria rejeitar NaN (allow_nan=False)"
            )

    # Valida rejeição fail-closed em m4-fork-config.json (AGIEVM).
    bad_m4_payloads = (
        (
            "duplicate_key",
            '{"chain_id": 421614, "chain_id": 1, "pinned_block": 100, '
            '"chatevm_address": "0x1111111111111111111111111111111111111111"}',
        ),
        (
            "nfc_collision",
            '{"chain_id": 421614, "pinned_block": 100, '
            '"chatevm_address": "0x1111111111111111111111111111111111111111", '
            '"caf\\u00e9": 1, "cafe\\u0301": 2}',
        ),
        (
            "non_finite_nan",
            '{"chain_id": 421614, "pinned_block": NaN, '
            '"chatevm_address": "0x1111111111111111111111111111111111111111"}',
        ),
    )
    with tempfile.TemporaryDirectory() as tmpdir:
        m4_path = Path(tmpdir) / "m4-fork-config.json"
        for label, raw_json in bad_m4_payloads:
            m4_path.write_text(raw_json + "\n", encoding="utf-8")
            with mock.patch.object(agievm_export, "M4_FORK_CONFIG_PATH", m4_path):
                errors, data = agievm_export.validate_m4_fork_config()
            assert errors, f"validate_m4_fork_config deveria rejeitar {label}"
            assert data is None, f"validate_m4_fork_config deveria retornar data=None para {label}"


def test_git_subprocess_timeout_fails_closed() -> None:
    """Timeout em subprocesso `git` deve falhar fechado (ABI_INVALID_BASE_REF, exit 1) com timeout=30."""
    agi_n1_export = _load_agi_n1_export_module()

    with tempfile.TemporaryDirectory() as tmpdir:
        repo = Path(tmpdir) / "repo"
        agievm_abi_dir = repo / "contracts/agievm/abi"
        agi_n1_abi_dir = repo / "contracts/agi-n1/abi"
        agievm_abi_dir.mkdir(parents=True)
        agi_n1_abi_dir.mkdir(parents=True)

        shutil.copy2(AGIEVM_ABI_DIR / "ActionGate.json", agievm_abi_dir / "ActionGate.json")
        shutil.copy2(AGI_N1_ABI_DIR / "SafetyPlane.json", agi_n1_abi_dir / "SafetyPlane.json")

        _git(repo, "init")
        _git(repo, "config", "user.name", "Arkhe Test")
        _git(repo, "config", "user.email", "test@arkhe.local")
        _git(repo, "add", ".")
        _git(repo, "commit", "-m", "chore: base ABIs")
        base_sha = _git(repo, "rev-parse", "HEAD")

        real_run = subprocess.run

        for mod_name, mod, abi_dir in (
            ("agievm", agievm_export, agievm_abi_dir),
            ("agi-n1", agi_n1_export, agi_n1_abi_dir),
        ):
            for fail_subcmd in ("rev-parse", "ls-tree", "show"):
                seen_timeouts: list[object] = []

                def _make_timeout_runner(target_cmd: str, recorded: list[object]):
                    def _runner(cmd: list[str], *args: Any, **kwargs: Any) -> Any:
                        recorded.append(kwargs.get("timeout"))
                        if target_cmd in cmd:
                            raise subprocess.TimeoutExpired(cmd=cmd, timeout=30)
                        return real_run(cmd, *args, **kwargs)

                    return _runner

                with mock.patch.object(
                    mod.subprocess,
                    "run",
                    side_effect=_make_timeout_runner(fail_subcmd, seen_timeouts),
                ):
                    rc, report = mod.check_breaking_against_ref(
                        base_sha,
                        allow_breaking=True,
                        abi_dir=abi_dir,
                        repo_root=repo,
                    )
                assert rc == 1, (
                    f"{mod_name} ({fail_subcmd}) deveria retornar exit 1, obtido: {report}"
                )
                assert report["status"] == "breaking_rejected", (
                    f"{mod_name} ({fail_subcmd}) deveria retornar breaking_rejected: {report}"
                )
                assert any(
                    item["code"] == "ABI_INVALID_BASE_REF" for item in report["breaking_changes"]
                ), f"{mod_name} ({fail_subcmd}) deveria reportar ABI_INVALID_BASE_REF: {report}"
                assert seen_timeouts and all(t == 30 for t in seen_timeouts), (
                    f"{mod_name} ({fail_subcmd}) deveria passar timeout=30 em subprocess.run, "
                    f"obtido: {seen_timeouts}"
                )


class ExportAbisCompatTest(unittest.TestCase):
    def test_removed_action_gate_signature_fails_gate(self) -> None:
        test_removed_action_gate_signature_fails_gate()

    def test_additive_safety_plane_change_passes_gate(self) -> None:
        test_additive_safety_plane_change_passes_gate()

    def test_changed_output_mutability_event_and_error_rejected(self) -> None:
        test_changed_output_mutability_event_and_error_rejected()

    def test_check_breaking_against_git_ref_and_override(self) -> None:
        test_check_breaking_against_git_ref_and_override()

    def test_seams_manifest_matches_solidity_sources(self) -> None:
        test_seams_manifest_matches_solidity_sources()

    def test_rejects_duplicate_keys_nfc_collision_and_nan_in_abi_and_m4_config(self) -> None:
        test_rejects_duplicate_keys_nfc_collision_and_nan_in_abi_and_m4_config()

    def test_git_subprocess_timeout_fails_closed(self) -> None:
        test_git_subprocess_timeout_fails_closed()


if __name__ == "__main__":
    unittest.main()
