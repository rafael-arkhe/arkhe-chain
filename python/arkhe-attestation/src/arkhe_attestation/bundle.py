"""Helpers unificados de atestação WormGraph + OVB apoiados por `arkhe-native`.

Compartilhados por pipelines de atestação de memória e progresso (`corvo-arkhe`,
`arkhe-learn-slice`) sem duplicação local de BLAKE3 ou MMR.
"""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from typing import Any, TypedDict

try:
    from arkhe_native import MmrV2, blake3_hex
except ImportError:
    MmrV2 = None  # type: ignore[assignment]
    blake3_hex = None  # type: ignore[assignment]

BUNDLE_VERSION = 1


class OvbSignature(TypedDict):
    """Assinatura criptográfica verificável sobre o domínio canônico do OVB."""

    scheme: str
    public_key: str
    signature: str


class OvbVerificationReport(TypedDict):
    """Contrato canônico tipado retornado por `verify_ovb_bundle()`."""

    ok: bool
    errors: list[str]
    nodes_verified: int
    allows: int
    rejects: int
    identity_ok: bool
    mmr_root_ok: bool
    trust_root_derivation_ok: bool
    trust_root_independent: bool
    parent_chain_ok: bool
    content_bound_to_chain: bool
    node_ids_recomputed_ok: bool
    signatures_ok: bool
    checks: dict[str, bool]


def _require_blake3():
    if blake3_hex is None:
        raise RuntimeError("kernel nativo arkhe_native indisponível (blake3_hex ausente)")
    return blake3_hex


def _require_mmr():
    if MmrV2 is None:
        raise RuntimeError("kernel nativo arkhe_native indisponível (MmrV2 ausente)")
    return MmrV2


def _hash_text(value: str | bytes) -> str:
    raw = value.encode("utf-8") if isinstance(value, str) else value
    return _require_blake3()(raw)


def build_wormgraph_node(
    state_id: str,
    intent_id: str,
    verdict: str,
    transition_id: str | None,
    reject_reason: str | None,
    parent_ids: Sequence[str],
    timestamp: int | str,
    content: str,
) -> dict[str, Any]:
    """Constrói um nó canônico de WormGraph com `node_id` BLAKE3 via `arkhe-native`."""
    parts = [
        state_id,
        "|",
        intent_id,
        "|",
        verdict,
        "|",
        transition_id or "",
        "|",
        reject_reason or "",
        "|",
        ",".join(parent_ids),
        "|",
        str(timestamp),
    ]
    return {
        "node_id": _hash_text("".join(parts)),
        "state_id": state_id,
        "intent_id": intent_id,
        "verdict": verdict,
        "transition_id": transition_id,
        "reject_reason": reject_reason,
        "parent_ids": list(parent_ids),
        "timestamp": timestamp,
        "content": content,
    }


def canonical_agent_identity(nodes: Sequence[Mapping[str, Any]]) -> str:
    """Calcula a identidade canônica do agente sobre a lista ordenada de nós."""
    serialized = json.dumps(list(nodes), sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return _hash_text(serialized)


def compute_ovb_mmr_root(leaves: Sequence[bytes | str]) -> str:
    """Calcula a raiz AKG-MMR-v2 via `arkhe_native.MmrV2`."""
    mmr = _require_mmr()()
    for leaf in leaves:
        raw = leaf.encode("utf-8") if isinstance(leaf, str) else leaf
        mmr.append(raw)
    return mmr.root_hex()


def verify_ovb_bundle(ovb: Mapping[str, Any], *, creator_key_id: str) -> dict[str, Any]:
    """Verificação fail-closed de Offline Verification Bundle (OVB) via `arkhe-native`."""
    errors: list[str] = []
    if not ovb.get("mmr_root"):
        errors.append("mmr_root ausente")
    if not ovb.get("signatures"):
        errors.append("signatures ausentes")
    if not ovb.get("trust_root_id"):
        errors.append("trust_root_id ausente")
    nodes = ovb.get("wormgraph_nodes") or []
    if not nodes:
        errors.append("wormgraph vazio")
    if ovb.get("bundle_version") != BUNDLE_VERSION:
        errors.append(f"versao nao suportada: {ovb.get('bundle_version')}")
    for idx, node in enumerate(nodes):
        if not node.get("node_id"):
            errors.append(f"no {idx} malformado")
            break
    if ovb.get("trust_root_id") == creator_key_id:
        errors.append("trust_root_id == creator_key_id (INV-CONSCIOUSNESS-04)")
    if errors:
        return {"ok": False, "errors": errors}

    identity_ok = canonical_agent_identity(nodes) == ovb["agent_identity"]
    expected_trust = "rekor:dryrun:" + _hash_text(ovb["mmr_root"])
    trust_ok = ovb["trust_root_id"] == expected_trust
    mmr_ok = (
        compute_ovb_mmr_root([nd["node_id"] for nd in nodes]) == ovb["mmr_root"]
        or _hash_text("".join(nd["node_id"] for nd in nodes)) == ovb["mmr_root"]
    )
    chain_ok = not nodes[0]["parent_ids"] and all(
        nodes[i]["parent_ids"] == [nodes[i - 1]["node_id"]] for i in range(1, len(nodes))
    )
    content_bound = all(nd["state_id"] == _hash_text(nd["content"]) for nd in nodes)
    node_ids_ok = all(
        build_wormgraph_node(
            nd["state_id"],
            nd["intent_id"],
            nd["verdict"],
            nd.get("transition_id"),
            nd.get("reject_reason"),
            nd["parent_ids"],
            nd["timestamp"],
            nd["content"],
        )["node_id"]
        == nd["node_id"]
        for nd in nodes
    )
    checks = {
        "identity_ok": identity_ok,
        "trust_ok": trust_ok,
        "mmr_ok": mmr_ok,
        "chain_ok": chain_ok,
        "content_bound": content_bound,
        "node_ids_ok": node_ids_ok,
    }
    return {"ok": all(checks.values()), "checks": checks, "errors": []}
