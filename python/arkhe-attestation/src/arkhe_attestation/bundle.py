"""Helpers unificados de atestação WormGraph + OVB apoiados por `arkhe-native`.

Compartilhados por pipelines de atestação de memória e progresso (`corvo-arkhe`,
`arkhe-learn-slice`) sem duplicação local de BLAKE3 ou MMR.
"""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from typing import Any, TypedDict

try:
    from arkhe_native import (
        MmrV2,
        blake3_hex,
        derive_ed25519_public_key,
        sign_ed25519,
        sign_mldsa65,
        verify_ed25519,
        verify_mldsa65,
    )
except ImportError:
    MmrV2 = None  # type: ignore[assignment]
    blake3_hex = None  # type: ignore[assignment]
    derive_ed25519_public_key = None  # type: ignore[assignment]
    sign_ed25519 = None  # type: ignore[assignment]
    sign_mldsa65 = None  # type: ignore[assignment]
    verify_ed25519 = None  # type: ignore[assignment]
    verify_mldsa65 = None  # type: ignore[assignment]

BUNDLE_VERSION = 1
OVB_SIGNING_DOMAIN = "AKG:OVB:v1"
_SCHEME_ED25519 = "ed25519"
_SCHEME_MLDSA65 = "ml-dsa-65"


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


def _require_signature_kernel():
    if (
        verify_ed25519 is None
        or verify_mldsa65 is None
        or sign_ed25519 is None
        or sign_mldsa65 is None
        or derive_ed25519_public_key is None
    ):
        raise RuntimeError(
            "kernel nativo arkhe_native indisponível (verificadores de assinatura ausentes)"
        )
    return (
        derive_ed25519_public_key,
        sign_ed25519,
        sign_mldsa65,
        verify_ed25519,
        verify_mldsa65,
    )


def _normalize_scheme(scheme: str) -> str:
    normalized = scheme.strip().lower()
    if normalized == _SCHEME_ED25519:
        return _SCHEME_ED25519
    if normalized in (_SCHEME_MLDSA65, "mldsa65"):
        return _SCHEME_MLDSA65
    raise ValueError(f"esquema de assinatura OVB não suportado: {scheme!r}")


def _hash_text(value: str | bytes) -> str:
    raw = value.encode("utf-8") if isinstance(value, str) else value
    return _require_blake3()(raw)


def ovb_signing_message(
    agent_identity: str,
    mmr_root: str,
    trust_root_id: str,
) -> bytes:
    """Constrói o domínio canônico assinado de um OVB (`agent_identity || mmr_root || trust_root_id`)."""
    return f"{OVB_SIGNING_DOMAIN}|{agent_identity}|{mmr_root}|{trust_root_id}".encode()


def sign_ovb_bundle(
    agent_identity: str,
    mmr_root: str,
    trust_root_id: str,
    *,
    secret_key: bytes,
    public_key: bytes | None = None,
    scheme: str = _SCHEME_ED25519,
) -> OvbSignature:
    """Assina o domínio canônico do OVB via `arkhe-native` (Ed25519 ou ML-DSA-65)."""
    derive_ed_pk, sign_ed, sign_pq, _, _ = _require_signature_kernel()
    normalized = _normalize_scheme(scheme)
    message = ovb_signing_message(agent_identity, mmr_root, trust_root_id)
    if normalized == _SCHEME_ED25519:
        pk_bytes = derive_ed_pk(secret_key) if public_key is None else public_key
        sig_bytes = sign_ed(secret_key, message)
    else:
        if public_key is None:
            raise ValueError("public_key é obrigatório para assinaturas ml-dsa-65")
        pk_bytes = public_key
        sig_bytes = sign_pq(secret_key, message)
    return {
        "scheme": normalized,
        "public_key": pk_bytes.hex(),
        "signature": sig_bytes.hex(),
    }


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


def _parse_trusted_keys(trusted_keys: Sequence[bytes | str] | None) -> list[bytes] | None:
    if trusted_keys is None:
        return None
    parsed: list[bytes] = []
    for key in trusted_keys:
        if isinstance(key, bytes):
            parsed.append(key)
        elif isinstance(key, str):
            parsed.append(bytes.fromhex(key))
        else:
            raise TypeError(f"chave confiável inválida: {type(key).__name__}")
    return parsed


def _verify_ovb_signatures(
    signatures: Any,
    *,
    agent_identity: str,
    mmr_root: str,
    trust_root_id: str,
    trusted_keys: Sequence[bytes | str] | None = None,
) -> tuple[bool, list[str]]:
    """Valida criptograficamente todas as assinaturas do OVB (fail-closed)."""
    _, _, _, verify_ed, verify_pq = _require_signature_kernel()
    errors: list[str] = []
    if (
        not isinstance(signatures, Sequence)
        or isinstance(signatures, (str, bytes, bytearray))
        or len(signatures) == 0
    ):
        return False, ["signatures ausentes ou malformadas"]

    try:
        parsed_trusted = _parse_trusted_keys(trusted_keys)
    except (ValueError, TypeError) as exc:
        return False, [f"trusted_keys inválido: {exc}"]

    message = ovb_signing_message(agent_identity, mmr_root, trust_root_id)
    for idx, entry in enumerate(signatures):
        if not isinstance(entry, Mapping):
            errors.append(f"assinatura {idx} deve ser objeto estruturado OvbSignature")
            continue
        raw_scheme = entry.get("scheme")
        raw_pk = entry.get("public_key")
        raw_sig = entry.get("signature")
        if (
            not isinstance(raw_scheme, str)
            or not isinstance(raw_pk, str)
            or not isinstance(raw_sig, str)
            or not raw_scheme.strip()
            or not raw_pk.strip()
            or not raw_sig.strip()
        ):
            errors.append(f"assinatura {idx} incompleta")
            continue
        try:
            scheme = _normalize_scheme(raw_scheme)
            pk_bytes = bytes.fromhex(raw_pk)
            sig_bytes = bytes.fromhex(raw_sig)
        except ValueError as exc:
            errors.append(f"assinatura {idx} inválida: {exc}")
            continue

        allowed_keys = [pk_bytes] if parsed_trusted is None else parsed_trusted
        if scheme == _SCHEME_ED25519:
            valid = bool(verify_ed(pk_bytes, message, sig_bytes, allowed_keys))
        else:
            valid = bool(verify_pq(pk_bytes, message, sig_bytes, allowed_keys))
        if not valid:
            errors.append(f"assinatura {idx} ({scheme}) rejeitada na verificação criptográfica")

    return len(errors) == 0, errors


def verify_ovb_bundle(
    ovb: Mapping[str, Any],
    *,
    creator_key_id: str,
    trusted_keys: Sequence[bytes | str] | None = None,
) -> OvbVerificationReport:
    """Verificação fail-closed de Offline Verification Bundle (OVB) via `arkhe-native`."""
    errors: list[str] = []
    if not ovb.get("mmr_root"):
        errors.append("mmr_root ausente")
    if not ovb.get("agent_identity"):
        errors.append("agent_identity ausente")
    if not ovb.get("trust_root_id"):
        errors.append("trust_root_id ausente")
    nodes = ovb.get("wormgraph_nodes") or []
    if not isinstance(nodes, Sequence) or isinstance(nodes, (str, bytes, bytearray)) or not nodes:
        errors.append("wormgraph vazio")
        nodes = []
    if ovb.get("bundle_version") != BUNDLE_VERSION:
        errors.append(f"versao nao suportada: {ovb.get('bundle_version')}")
    for idx, node in enumerate(nodes):
        if not isinstance(node, Mapping) or not node.get("node_id"):
            errors.append(f"no {idx} malformado")
            break
    trust_root_independent = ovb.get("trust_root_id") != creator_key_id
    if not trust_root_independent:
        errors.append("trust_root_id == creator_key_id (INV-CONSCIOUSNESS-04)")
    if errors:
        early_checks = {
            "identity_ok": False,
            "mmr_root_ok": False,
            "trust_root_derivation_ok": False,
            "trust_root_independent": trust_root_independent,
            "parent_chain_ok": False,
            "content_bound_to_chain": False,
            "node_ids_recomputed_ok": False,
            "signatures_ok": False,
        }
        return {
            "ok": False,
            "errors": errors,
            "nodes_verified": 0,
            "allows": 0,
            "rejects": 0,
            "identity_ok": False,
            "mmr_root_ok": False,
            "trust_root_derivation_ok": False,
            "trust_root_independent": trust_root_independent,
            "parent_chain_ok": False,
            "content_bound_to_chain": False,
            "node_ids_recomputed_ok": False,
            "signatures_ok": False,
            "checks": early_checks,
        }

    identity_ok = canonical_agent_identity(nodes) == ovb["agent_identity"]
    expected_trust = "rekor:dryrun:" + _hash_text(ovb["mmr_root"])
    trust_root_derivation_ok = ovb["trust_root_id"] == expected_trust
    mmr_root_ok = compute_ovb_mmr_root([nd["node_id"] for nd in nodes]) == ovb["mmr_root"]
    parent_chain_ok = not nodes[0]["parent_ids"] and all(
        nodes[i]["parent_ids"] == [nodes[i - 1]["node_id"]] for i in range(1, len(nodes))
    )
    content_bound_to_chain = all(nd["state_id"] == _hash_text(nd["content"]) for nd in nodes)
    node_ids_recomputed_ok = all(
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
    signatures_ok, sig_errors = _verify_ovb_signatures(
        ovb.get("signatures"),
        agent_identity=ovb["agent_identity"],
        mmr_root=ovb["mmr_root"],
        trust_root_id=ovb["trust_root_id"],
        trusted_keys=trusted_keys,
    )
    errors.extend(sig_errors)

    allows = sum(1 for nd in nodes if nd.get("verdict") == "Allow")
    rejects = len(nodes) - allows
    checks = {
        "identity_ok": identity_ok,
        "mmr_root_ok": mmr_root_ok,
        "trust_root_derivation_ok": trust_root_derivation_ok,
        "trust_root_independent": trust_root_independent,
        "parent_chain_ok": parent_chain_ok,
        "content_bound_to_chain": content_bound_to_chain,
        "node_ids_recomputed_ok": node_ids_recomputed_ok,
        "signatures_ok": signatures_ok,
    }
    return {
        "ok": all(checks.values()) and not errors,
        "errors": errors,
        "nodes_verified": len(nodes),
        "allows": allows,
        "rejects": rejects,
        "identity_ok": identity_ok,
        "mmr_root_ok": mmr_root_ok,
        "trust_root_derivation_ok": trust_root_derivation_ok,
        "trust_root_independent": trust_root_independent,
        "parent_chain_ok": parent_chain_ok,
        "content_bound_to_chain": content_bound_to_chain,
        "node_ids_recomputed_ok": node_ids_recomputed_ok,
        "signatures_ok": signatures_ok,
        "checks": checks,
    }
