"""Helpers unificados de atestação WormGraph + OVB apoiados por `arkhe-native`.

Compartilhados por pipelines de atestação de memória e progresso (`corvo-arkhe`,
`arkhe-learn-slice`) sem duplicação local de BLAKE3 ou MMR.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from typing import Any, TypedDict

try:
    from arkhe_native import (
        MmrV2,
        blake3_hex,
        canonical_json_bytes,
        sign_ed25519,
        sign_mldsa65,
        verify_ed25519,
        verify_mldsa65,
    )
except ImportError:
    MmrV2 = None  # type: ignore[assignment]
    blake3_hex = None  # type: ignore[assignment]
    canonical_json_bytes = None  # type: ignore[assignment]
    sign_ed25519 = None  # type: ignore[assignment]
    sign_mldsa65 = None  # type: ignore[assignment]
    verify_ed25519 = None  # type: ignore[assignment]
    verify_mldsa65 = None  # type: ignore[assignment]

BUNDLE_VERSION = 1
DRYRUN_TRUST_ROOT_PREFIX = "rekor:dryrun:"
OVB_SIGNATURE_DOMAIN = b"AKG:OVB:SIG:v1\0"


class OvbSignature(TypedDict):
    """Assinatura criptográfica verificável sobre o domínio canônico do OVB."""

    algorithm: str
    public_key: str
    signature: str


class OvbVerificationReport(TypedDict):
    """Contrato estruturado de retorno de `verify_ovb_bundle()`."""

    ok: bool
    profile: str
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
    signature_ok: bool
    checks: dict[str, bool]
    errors: list[str]


def _require_blake3():
    if blake3_hex is None:
        raise RuntimeError("kernel nativo arkhe_native indisponível (blake3_hex ausente)")
    return blake3_hex


def _require_mmr():
    if MmrV2 is None:
        raise RuntimeError("kernel nativo arkhe_native indisponível (MmrV2 ausente)")
    return MmrV2


def _require_canonical_json():
    if canonical_json_bytes is None:
        raise RuntimeError("kernel nativo arkhe_native indisponível (canonical_json_bytes ausente)")
    return canonical_json_bytes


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
    """Calcula a identidade canônica do agente sobre a lista ordenada de nós via `arkhe-native`.

    Serializa o payload em JSON estrito conforme RFC 8259 via `canonical_json_bytes`,
    levantando `ValueError` para valores não finitos (`NaN`, `Infinity`, `-Infinity`).
    """
    serialized = _require_canonical_json()(list(nodes))
    return _hash_text(serialized)


def compute_ovb_mmr_root(leaves: Sequence[bytes | str]) -> str:
    """Calcula a raiz AKG-MMR-v2 via `arkhe_native.MmrV2`."""
    mmr = _require_mmr()()
    for leaf in leaves:
        raw = leaf.encode("utf-8") if isinstance(leaf, str) else leaf
        mmr.append(raw)
    return mmr.root_hex()


def ovb_signing_message(ovb: Mapping[str, Any]) -> bytes:
    """Constrói a mensagem canônica com separação de domínio para assinatura de OVB via `arkhe-native`.

    Serializa o payload em JSON estrito conforme RFC 8259 via `canonical_json_bytes`,
    levantando `ValueError` para valores não finitos (`NaN`, `Infinity`, `-Infinity`).
    """
    payload = _require_canonical_json()(
        {
            "bundle_version": ovb["bundle_version"],
            "agent_identity": ovb["agent_identity"],
            "mmr_root": ovb["mmr_root"],
            "trust_root_id": ovb["trust_root_id"],
        }
    )
    return OVB_SIGNATURE_DOMAIN + payload


def sign_ovb_bundle(
    ovb: Mapping[str, Any],
    *,
    algorithm: str,
    secret_key: bytes,
    public_key: bytes,
) -> OvbSignature:
    """Assina um OVB com `arkhe-native` (`ed25519` ou `ml-dsa-65`) e retorna entrada de assinatura."""
    alg = algorithm.strip().lower()
    msg = ovb_signing_message(ovb)
    if alg == "ed25519":
        if sign_ed25519 is None:
            raise RuntimeError("kernel nativo arkhe_native indisponível (sign_ed25519 ausente)")
        sig = sign_ed25519(secret_key, msg)
        norm_alg = "ed25519"
    elif alg in ("ml-dsa-65", "mldsa65"):
        if sign_mldsa65 is None:
            raise RuntimeError("kernel nativo arkhe_native indisponível (sign_mldsa65 ausente)")
        sig = sign_mldsa65(secret_key, msg)
        norm_alg = "ml-dsa-65"
    else:
        raise ValueError(f"algoritmo de assinatura OVB não suportado: {algorithm!r}")
    return {
        "algorithm": norm_alg,
        "public_key": public_key.hex(),
        "signature": sig.hex(),
    }


def _require_verify_ed25519():
    if verify_ed25519 is None:
        raise RuntimeError("kernel nativo arkhe_native indisponível (verify_ed25519 ausente)")
    return verify_ed25519


def _require_verify_mldsa65():
    if verify_mldsa65 is None:
        raise RuntimeError("kernel nativo arkhe_native indisponível (verify_mldsa65 ausente)")
    return verify_mldsa65


_HEX_RE = re.compile(r"[0-9a-fA-F]+")


def _decode_bytes_field(value: Any) -> bytes | None:
    if isinstance(value, bytes):
        return value
    if isinstance(value, str):
        if len(value) % 2 != 0 or _HEX_RE.fullmatch(value) is None:
            return None
        return bytes.fromhex(value)
    return None


def _normalize_trusted_keys(trusted_keys: Sequence[bytes] | None) -> list[bytes] | None:
    if trusted_keys is None:
        return None
    if isinstance(trusted_keys, (str, bytes, bytearray)) or not isinstance(trusted_keys, Sequence):
        return None
    normalized: list[bytes] = []
    for key in trusted_keys:
        if not isinstance(key, bytes) or len(key) == 0:
            return None
        normalized.append(key)
    return normalized if normalized else None


def _verify_cryptographic_signatures(
    ovb: Mapping[str, Any],
    signatures: Sequence[Any],
    trusted_keys: Sequence[bytes] | None,
) -> tuple[bool, list[str]]:
    keys = _normalize_trusted_keys(trusted_keys)
    if keys is None:
        return (
            False,
            ["trusted_keys ausente ou invalido para verificacao criptografica"],
        )

    msg = ovb_signing_message(ovb)
    sig_errors: list[str] = []
    for idx, entry in enumerate(signatures):
        if not isinstance(entry, Mapping):
            sig_errors.append(f"assinatura {idx} nao e estruturada/criptografica")
            continue
        alg_raw = entry.get("algorithm")
        if not isinstance(alg_raw, str):
            sig_errors.append(f"assinatura {idx} sem algoritmo valido")
            continue
        alg = alg_raw.strip().lower()
        pk_bytes = _decode_bytes_field(entry.get("public_key"))
        sig_bytes = _decode_bytes_field(entry.get("signature"))
        if not pk_bytes or not sig_bytes:
            sig_errors.append(f"assinatura {idx} com public_key ou signature invalidos")
            continue
        try:
            if alg == "ed25519":
                valid = bool(_require_verify_ed25519()(pk_bytes, msg, sig_bytes, keys))
            elif alg in ("ml-dsa-65", "mldsa65"):
                valid = bool(_require_verify_mldsa65()(pk_bytes, msg, sig_bytes, keys))
            else:
                sig_errors.append(f"assinatura {idx} com algoritmo nao suportado: {alg_raw}")
                continue
        except (ValueError, TypeError, OverflowError):
            sig_errors.append(f"assinatura {idx} falhou na verificacao nativa ({alg})")
            continue
        if not valid:
            sig_errors.append(
                f"assinatura {idx} criptograficamente invalida ou chave nao confiavel"
            )

    return (len(sig_errors) == 0, sig_errors)


def _empty_report(
    *,
    profile: str,
    trust_root_independent: bool,
    errors: list[str],
) -> OvbVerificationReport:
    checks = {
        "identity_ok": False,
        "trust_ok": False,
        "mmr_ok": False,
        "chain_ok": False,
        "content_bound": False,
        "node_ids_ok": False,
        "signature_ok": False,
    }
    return {
        "ok": False,
        "profile": profile,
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
        "signature_ok": False,
        "checks": checks,
        "errors": errors,
    }


def verify_ovb_bundle(
    ovb: Mapping[str, Any],
    *,
    creator_key_id: str,
    allow_unsigned_dryrun: bool = False,
    trusted_keys: Sequence[bytes] | None = None,
) -> OvbVerificationReport:
    """Verificação fail-closed de Offline Verification Bundle (OVB) via `arkhe-native`.

    Por padrão (`allow_unsigned_dryrun=False`), exige assinatura criptográfica real
    verificada via `arkhe-native` contra `trusted_keys`. Quando `trust_root_id` não
    começa com `rekor:dryrun:`, assinatura criptográfica via `arkhe-native` é sempre
    obrigatória independentemente de `allow_unsigned_dryrun`.
    """
    errors: list[str] = []
    if not ovb.get("mmr_root"):
        errors.append("mmr_root ausente")
    if not ovb.get("agent_identity"):
        errors.append("agent_identity ausente")

    raw_signatures = ovb.get("signatures")
    if (
        not isinstance(raw_signatures, Sequence)
        or isinstance(raw_signatures, (str, bytes, bytearray))
        or len(raw_signatures) == 0
    ):
        errors.append("signatures ausentes")
        signatures: Sequence[Any] = ()
    else:
        signatures = raw_signatures

    trust_root_id = ovb.get("trust_root_id")
    if not isinstance(trust_root_id, str) or not trust_root_id.strip():
        errors.append("trust_root_id ausente")
        is_dryrun = False
        profile = "invalid"
        trust_root_independent = False
    else:
        is_dryrun = trust_root_id.startswith(DRYRUN_TRUST_ROOT_PREFIX)
        profile = "dryrun" if is_dryrun else "production"
        trust_root_independent = trust_root_id != creator_key_id
        if not trust_root_independent:
            errors.append("trust_root_id == creator_key_id (INV-CONSCIOUSNESS-04)")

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
    if errors:
        return _empty_report(
            profile=profile,
            trust_root_independent=trust_root_independent,
            errors=errors,
        )

    identity_ok = canonical_agent_identity(nodes) == ovb["agent_identity"]
    if is_dryrun:
        expected_trust = DRYRUN_TRUST_ROOT_PREFIX + _hash_text(ovb["mmr_root"])
        trust_root_derivation_ok = trust_root_id == expected_trust
    else:
        trust_root_derivation_ok = trust_root_independent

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

    if is_dryrun and allow_unsigned_dryrun:
        signature_ok = all(
            (isinstance(sig, str) and bool(sig.strip())) or isinstance(sig, Mapping)
            for sig in signatures
        )
        if not signature_ok:
            errors.append("signatures invalidas em modo dryrun")
    else:
        signature_ok, sig_errors = _verify_cryptographic_signatures(ovb, signatures, trusted_keys)
        errors.extend(sig_errors)

    allows = sum(1 for nd in nodes if nd.get("verdict") == "Allow")
    rejects = len(nodes) - allows
    checks = {
        "identity_ok": identity_ok,
        "trust_ok": trust_root_derivation_ok,
        "mmr_ok": mmr_root_ok,
        "chain_ok": parent_chain_ok,
        "content_bound": content_bound_to_chain,
        "node_ids_ok": node_ids_recomputed_ok,
        "signature_ok": signature_ok,
    }
    ok = (
        identity_ok
        and trust_root_derivation_ok
        and trust_root_independent
        and mmr_root_ok
        and parent_chain_ok
        and content_bound_to_chain
        and node_ids_recomputed_ok
        and signature_ok
    )
    return {
        "ok": ok,
        "profile": profile,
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
        "signature_ok": signature_ok,
        "checks": checks,
        "errors": errors,
    }
