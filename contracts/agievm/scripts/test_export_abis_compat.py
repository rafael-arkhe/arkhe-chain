"""Testes consumidores fail-closed de compatibilidade retroativa ABI Solidity (`export_abis.py`)."""

from __future__ import annotations

import copy
import json
import sys
import unittest
from pathlib import Path

AGIEVM_SCRIPTS_DIR = Path(__file__).resolve().parent
AGIEVM_ABI_DIR = AGIEVM_SCRIPTS_DIR.parent / "abi"
if str(AGIEVM_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(AGIEVM_SCRIPTS_DIR))

import export_abis as agievm_export  # noqa: E402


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


class ExportAbisCompatTest(unittest.TestCase):
    def test_removed_action_gate_signature_fails_gate(self) -> None:
        test_removed_action_gate_signature_fails_gate()

    def test_additive_safety_plane_change_passes_gate(self) -> None:
        test_additive_safety_plane_change_passes_gate()

    def test_changed_output_mutability_event_and_error_rejected(self) -> None:
        test_changed_output_mutability_event_and_error_rejected()


if __name__ == "__main__":
    unittest.main()
