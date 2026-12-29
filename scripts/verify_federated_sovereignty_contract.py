#!/usr/bin/env python3
"""Verificador independente fail-closed de Soberania Federada (Domínio 7 — P-01..P-03, P-05).

Implementa contratos fechados sob a disciplina AACA/F0.1 (`UTF-8 -> NFC -> RFC 8785 JCS`)
utilizando exclusivamente a biblioteca padrão do Python e reutilizando
`loads_strict_json_object` de `scripts/verify_federation_contract.py`:

- P-01 (`SovereignIdentityBindingV1`): vínculo `W3C DID` (`did:key`/`did:web`/`did:arkhe`)
  a conta `ERC-4337` (`entryPoint`, `accountAddress`, `chainId`), recuperação social
  `k`-de-`n` com guardiões distintos (`2 <= threshold <= len(guardians)`) e chaves de
  sessão delegadas (`scope`, `not_before`, `expires_at`, revogáveis).
- P-02 (`CredibleExitCarBundleV1`): exportação `PDS + CAR` sem perda (`root_cid`,
  blocos com SHA-256/CID conferidos, contagem de registros idêntica entre origem e
  exportação) e transição assinada de `serviceEndpoint` com sequência monotônica.
- P-03 (`PortableEasAttestationV1`): atestação `EAS` portátil verificada de forma
  independente entre aplicações (`uid`, `schema_uid`, `attester`, `recipient_did`,
  `revocation_time`, `expiration_time`, assinatura e digest canônico).
- P-05 (`PluralPublicActionEnvelopeV1`): *context binding* social obrigatório
  (`plural_public_context_digest` SHA-256 hex de 64 caracteres) vinculado ao manifesto
  do contexto de origem para ações `vote` e `allocation`.
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import hmac
import json
import re
import sys
import time
import unicodedata
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

_SCRIPTS_DIR = str(Path(__file__).resolve().parent)
if _SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, _SCRIPTS_DIR)

from verify_federation_contract import (  # noqa: E402
    StrictJsonF01Error,
    canonicalize_nfc_jcs,
    canonicalize_nfc_jcs_bytes,
    loads_strict_json_object,
    sha256_nfc_jcs_json,
)

SCHEMA_VERSION_P01 = "arkhe.federated-sovereignty.identity-binding.v1"
SCHEMA_VERSION_P02 = "arkhe.federated-sovereignty.credible-exit-car.v1"
SCHEMA_VERSION_P03 = "arkhe.federated-sovereignty.portable-eas-attestation.v1"
SCHEMA_VERSION_P05_CONTEXT = "arkhe.federated-sovereignty.plural-public-context.v1"
SCHEMA_VERSION_P05_ACTION = "arkhe.federated-sovereignty.plural-public-action.v1"
SCHEMA_VERSION_BUNDLE = "arkhe.federated-sovereignty.bundle.v1"

SUPPORTED_SIGNATURE_ALGORITHM = "hmac-sha256-v1"
ALLOWED_PLURAL_PUBLIC_ACTION_TYPES: frozenset[str] = frozenset({"vote", "allocation"})

DOMAIN_P01_BINDING = b"ARKHE:SOVEREIGNTY:P01:IDENTITY_BINDING:v1\0"
DOMAIN_P02_CAR_MANIFEST = b"ARKHE:SOVEREIGNTY:P02:CAR_MANIFEST:v1\0"
DOMAIN_P02_ENDPOINT_TRANSITION = b"ARKHE:SOVEREIGNTY:P02:ENDPOINT_TRANSITION:v1\0"
DOMAIN_P03_EAS_UID = b"ARKHE:SOVEREIGNTY:P03:EAS_UID:v1\0"
DOMAIN_P03_EAS_CANONICAL = b"ARKHE:SOVEREIGNTY:P03:EAS_CANONICAL:v1\0"
DOMAIN_P03_EAS_SIG = b"ARKHE:SOVEREIGNTY:P03:EAS_SIG:v1\0"
DOMAIN_P05_CONTEXT_MANIFEST = b"ARKHE:SOVEREIGNTY:P05:CONTEXT_MANIFEST:v1\0"
DOMAIN_P05_ACTION_ENVELOPE = b"ARKHE:SOVEREIGNTY:P05:ACTION_ENVELOPE:v1\0"

SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_STRICT_LOWER_HEX: frozenset[str] = frozenset("0123456789abcdef")


def _decode_strict_lower_hex(raw: str) -> bytes:
    """Decodifica string hexadecimal estritamente minúscula, sem espaços e de comprimento par."""
    if (
        not isinstance(raw, str)
        or len(raw) == 0
        or len(raw) % 2 != 0
        or any(ch not in _STRICT_LOWER_HEX for ch in raw)
    ):
        raise ValueError("hexadecimal estrito minúsculo inválido")
    return bytes.fromhex(raw)


HEX32_0X_RE = re.compile(r"^0x[0-9a-f]{64}$")
EVM_ADDRESS_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
DID_RE = re.compile(r"^did:(key|web|arkhe):[A-Za-z0-9._:%-]+$")
CID_RE = re.compile(r"^(bafy|bafk|Qm)[A-Za-z0-9]{16,}$")
HTTPS_URL_RE = re.compile(r"^https://[A-Za-z0-9.-]+(?::[0-9]{1,5})?(?:/[^\s]*)?$")
PUBKEY_HEX_RE = re.compile(r"^(0x)?([0-9a-fA-F]{40}|[0-9a-fA-F]{64}|[0-9a-fA-F]{66})$")

ERC4337_ACCOUNT_REQUIRED_KEYS: frozenset[str] = frozenset(
    {"entryPoint", "accountAddress", "chainId"}
)
SOCIAL_RECOVERY_REQUIRED_KEYS: frozenset[str] = frozenset(
    {"threshold", "guardians", "timelock_seconds"}
)
SESSION_KEY_REQUIRED_KEYS: frozenset[str] = frozenset(
    {
        "key_id",
        "public_key_hex",
        "scope",
        "not_before",
        "expires_at",
        "revocable",
        "revoked",
    }
)
P01_REQUIRED_KEYS: frozenset[str] = frozenset(
    {
        "schema_version",
        "did",
        "erc4337_account",
        "social_recovery",
        "session_keys",
        "binding_digest",
    }
)

CAR_BLOCK_REQUIRED_KEYS: frozenset[str] = frozenset(
    {"cid", "sha256", "payload_hex", "record_count"}
)
SERVICE_ENDPOINT_TRANSITION_REQUIRED_KEYS: frozenset[str] = frozenset(
    {
        "did",
        "previous_endpoint",
        "new_endpoint",
        "previous_sequence",
        "sequence",
        "signed_at",
        "signature_algorithm",
        "signer_key_id",
        "signature_hex",
    }
)
P02_REQUIRED_KEYS: frozenset[str] = frozenset(
    {
        "schema_version",
        "did",
        "root_cid",
        "source_record_count",
        "exported_record_count",
        "blocks",
        "car_manifest_digest",
        "endpoint_transition",
    }
)

P03_REQUIRED_KEYS: frozenset[str] = frozenset(
    {
        "schema_version",
        "uid",
        "schema_uid",
        "attester",
        "recipient_did",
        "issued_at",
        "expiration_time",
        "revocation_time",
        "revocable",
        "ref_uid",
        "data",
        "canonical_digest",
        "signature_algorithm",
        "signature_hex",
    }
)

P05_CONTEXT_REQUIRED_KEYS: frozenset[str] = frozenset(
    {
        "schema_version",
        "context_id",
        "community_id",
        "governance_epoch",
        "rules_digest",
        "manifest_digest",
    }
)
P05_ACTION_REQUIRED_KEYS: frozenset[str] = frozenset(
    {
        "schema_version",
        "action_id",
        "action_type",
        "actor_did",
        "plural_public_context_digest",
        "payload",
        "submitted_at",
        "envelope_digest",
    }
)

BUNDLE_REQUIRED_KEYS: frozenset[str] = frozenset(
    {
        "schema_version",
        "p01_identity_binding",
        "p02_credible_exit",
        "p03_portable_attestation",
        "p05_context_manifest",
        "p05_action_envelope",
    }
)


@dataclass(frozen=True)
class Erc4337AccountV1:
    """Conta ERC-4337 vinculada ao DID soberano (P-01)."""

    entryPoint: str
    accountAddress: str
    chainId: int


@dataclass(frozen=True)
class SocialRecoveryPolicyV1:
    """Política de recuperação social k-de-n com guardiões distintos (P-01)."""

    threshold: int
    guardians: tuple[str, ...]
    timelock_seconds: int


@dataclass(frozen=True)
class DelegatedSessionKeyV1:
    """Chave de sessão delegada com escopo, janela temporal e revogabilidade (P-01)."""

    key_id: str
    public_key_hex: str
    scope: tuple[str, ...]
    not_before: int
    expires_at: int
    revocable: bool
    revoked: bool


@dataclass(frozen=True)
class SovereignIdentityBindingV1:
    """Contrato fechado P-01 vinculando W3C DID a conta ERC-4337, guardiões e sessões."""

    schema_version: str
    did: str
    erc4337_account: Erc4337AccountV1
    social_recovery: SocialRecoveryPolicyV1
    session_keys: tuple[DelegatedSessionKeyV1, ...]
    binding_digest: str


@dataclass(frozen=True)
class CarBlockV1:
    """Bloco endereçado por conteúdo de um arquivo CAR exportado do PDS (P-02)."""

    cid: str
    sha256: str
    payload_hex: str
    record_count: int


@dataclass(frozen=True)
class ServiceEndpointTransitionV1:
    """Transição assinada e monotônica de serviceEndpoint do DID (P-02)."""

    did: str
    previous_endpoint: str
    new_endpoint: str
    previous_sequence: int
    sequence: int
    signed_at: int
    signature_algorithm: str
    signer_key_id: str
    signature_hex: str


@dataclass(frozen=True)
class CredibleExitCarBundleV1:
    """Contrato fechado P-02 para saída crível PDS + CAR sem perda de registros."""

    schema_version: str
    did: str
    root_cid: str
    source_record_count: int
    exported_record_count: int
    blocks: tuple[CarBlockV1, ...]
    car_manifest_digest: str
    endpoint_transition: ServiceEndpointTransitionV1


@dataclass(frozen=True)
class PortableEasAttestationV1:
    """Contrato fechado P-03 para atestação EAS portátil verificável entre aplicações."""

    schema_version: str
    uid: str
    schema_uid: str
    attester: str
    recipient_did: str
    issued_at: int
    expiration_time: int
    revocation_time: int
    revocable: bool
    ref_uid: str
    data: Mapping[str, Any]
    canonical_digest: str
    signature_algorithm: str
    signature_hex: str


@dataclass(frozen=True)
class PluralPublicContextManifestV1:
    """Manifesto canônico do contexto de origem do Plural Public (P-05)."""

    schema_version: str
    context_id: str
    community_id: str
    governance_epoch: int
    rules_digest: str
    manifest_digest: str


@dataclass(frozen=True)
class PluralPublicActionEnvelopeV1:
    """Contrato fechado P-05 vinculando ações sociais (vote/allocation) ao contexto."""

    schema_version: str
    action_id: str
    action_type: str
    actor_did: str
    plural_public_context_digest: str
    payload: Mapping[str, Any]
    submitted_at: int
    envelope_digest: str


@dataclass(frozen=True)
class ContractVerificationResult:
    """Resultado determinístico fail-closed da verificação de um contrato."""

    contract_id: str
    ok: bool
    verdict: str
    errors: tuple[str, ...]
    canonical_digest: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "contract_id": self.contract_id,
            "ok": self.ok,
            "verdict": self.verdict,
            "errors": list(self.errors),
            "canonical_digest": self.canonical_digest,
        }


def compute_domain_jcs_sha256(domain: bytes, payload: Mapping[str, Any]) -> str:
    """Calcula SHA-256 hexadecimal com separador de domínio sobre JSON canônico NFC/JCS."""
    return hashlib.sha256(domain + canonicalize_nfc_jcs_bytes(payload)).hexdigest()


def compute_domain_jcs_hmac(key: bytes, domain: bytes, payload: Mapping[str, Any]) -> str:
    """Calcula HMAC-SHA256 hexadecimal com separador de domínio sobre JSON canônico NFC/JCS."""
    return hmac.new(key, domain + canonicalize_nfc_jcs_bytes(payload), hashlib.sha256).hexdigest()


def compute_p01_binding_digest(payload: Mapping[str, Any]) -> str:
    """Calcula o digest canônico do contrato P-01 excluindo `binding_digest`."""
    filtered = {k: v for k, v in payload.items() if k != "binding_digest"}
    return compute_domain_jcs_sha256(DOMAIN_P01_BINDING, filtered)


def compute_p02_car_manifest_digest(payload: Mapping[str, Any]) -> str:
    """Calcula o digest canônico do manifesto CAR de P-02."""
    blocks_raw = payload.get("blocks", [])
    block_summaries = [
        {
            "cid": block["cid"],
            "sha256": block["sha256"],
            "record_count": block["record_count"],
        }
        for block in blocks_raw
        if isinstance(block, Mapping)
    ]
    summary = {
        "schema_version": payload.get("schema_version"),
        "did": payload.get("did"),
        "root_cid": payload.get("root_cid"),
        "source_record_count": payload.get("source_record_count"),
        "exported_record_count": payload.get("exported_record_count"),
        "blocks": block_summaries,
    }
    return compute_domain_jcs_sha256(DOMAIN_P02_CAR_MANIFEST, summary)


def compute_p02_endpoint_signature(transition: Mapping[str, Any], signing_key: bytes) -> str:
    """Calcula a assinatura HMAC-SHA256 canônica da transição de serviceEndpoint (P-02)."""
    filtered = {k: v for k, v in transition.items() if k != "signature_hex"}
    return compute_domain_jcs_hmac(signing_key, DOMAIN_P02_ENDPOINT_TRANSITION, filtered)


def compute_p03_eas_uid(payload: Mapping[str, Any]) -> str:
    """Calcula o UID canônico prefixado por `0x` de uma atestação EAS portátil (P-03)."""
    uid_body = {
        "schema_uid": payload.get("schema_uid"),
        "attester": payload.get("attester"),
        "recipient_did": payload.get("recipient_did"),
        "issued_at": payload.get("issued_at"),
        "expiration_time": payload.get("expiration_time"),
        "revocable": payload.get("revocable"),
        "ref_uid": payload.get("ref_uid"),
        "data_digest": sha256_nfc_jcs_json(payload.get("data", {})),
    }
    return "0x" + compute_domain_jcs_sha256(DOMAIN_P03_EAS_UID, uid_body)


def compute_p03_canonical_digest(payload: Mapping[str, Any]) -> str:
    """Calcula o digest canônico da atestação EAS excluindo `canonical_digest` e `signature_hex`."""
    filtered = {k: v for k, v in payload.items() if k not in {"canonical_digest", "signature_hex"}}
    return compute_domain_jcs_sha256(DOMAIN_P03_EAS_CANONICAL, filtered)


def compute_p03_eas_signature(payload: Mapping[str, Any], attester_key: bytes) -> str:
    """Calcula a assinatura HMAC-SHA256 canônica da atestação EAS portátil (P-03)."""
    sig_body = {
        "uid": payload.get("uid"),
        "canonical_digest": payload.get("canonical_digest"),
        "attester": payload.get("attester"),
        "recipient_did": payload.get("recipient_did"),
    }
    return compute_domain_jcs_hmac(attester_key, DOMAIN_P03_EAS_SIG, sig_body)


def compute_p05_context_manifest_digest(manifest: Mapping[str, Any]) -> str:
    """Calcula o digest canônico do manifesto de contexto do Plural Public (P-05)."""
    filtered = {k: v for k, v in manifest.items() if k != "manifest_digest"}
    return compute_domain_jcs_sha256(DOMAIN_P05_CONTEXT_MANIFEST, filtered)


def compute_p05_action_envelope_digest(envelope: Mapping[str, Any]) -> str:
    """Calcula o digest canônico do envelope de ação social (P-05)."""
    filtered = {k: v for k, v in envelope.items() if k != "envelope_digest"}
    return compute_domain_jcs_sha256(DOMAIN_P05_ACTION_ENVELOPE, filtered)


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_non_empty_str(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _is_valid_did(value: Any) -> bool:
    return isinstance(value, str) and bool(DID_RE.match(value))


def _is_valid_evm_address(value: Any) -> bool:
    return isinstance(value, str) and bool(EVM_ADDRESS_RE.match(value))


def _is_valid_guardian(value: Any) -> bool:
    return _is_valid_did(value) or _is_valid_evm_address(value)


def _normalize_guardian_key(guardian: str) -> str:
    if _is_valid_evm_address(guardian):
        return guardian.lower()
    return unicodedata.normalize("NFC", guardian)


def _load_strict_mapping(
    payload_or_json: str | Mapping[str, Any],
    *,
    context: str,
) -> tuple[dict[str, Any] | None, list[str]]:
    """Carrega e valida um objeto JSON estrito AACA/F0.1 em modo fail-closed."""
    if isinstance(payload_or_json, str):
        try:
            doc = loads_strict_json_object(payload_or_json, context=context)
        except (StrictJsonF01Error, ValueError, TypeError) as exc:
            return None, [f"FAIL_CLOSED [{context}]: {exc}"]
        return doc, []

    if not isinstance(payload_or_json, Mapping):
        return None, [
            f"FAIL_CLOSED [{context}]: payload deve ser objeto JSON (dict) ou str JSON, "
            f"obtido {type(payload_or_json).__name__}"
        ]

    try:
        canonicalize_nfc_jcs_bytes(payload_or_json)
    except (ValueError, TypeError) as exc:
        return None, [f"FAIL_CLOSED [{context}]: violação AACA/F0.1 NFC/JCS: {exc}"]

    return dict(payload_or_json), []


def _check_closed_keys(
    obj: Mapping[str, Any],
    required_keys: frozenset[str],
    *,
    label: str,
) -> list[str]:
    """Enforça schema fechado AACA/F0.1 rejeitando chaves ausentes ou desconhecidas."""
    errors: list[str] = []
    actual_keys = set(obj.keys())
    missing = sorted(required_keys - actual_keys)
    unknown = sorted(actual_keys - required_keys)
    if missing:
        errors.append(
            f"FAIL_CLOSED [{label}]: campo(s) obrigatório(s) ausente(s): {', '.join(missing)}"
        )
    if unknown:
        errors.append(
            f"FAIL_CLOSED [{label}]: chave(s) desconhecida(s) proibida(s) pelo schema fechado "
            f"AACA/F0.1: {', '.join(unknown)}"
        )
    return errors


def _make_result(
    contract_id: str,
    errors: list[str],
    *,
    canonical_digest: str | None = None,
) -> ContractVerificationResult:
    ok = len(errors) == 0
    return ContractVerificationResult(
        contract_id=contract_id,
        ok=ok,
        verdict="PASS" if ok else "FAIL_CLOSED",
        errors=tuple(errors),
        canonical_digest=canonical_digest if ok else None,
    )


def verify_sovereign_identity_binding(
    payload_or_json: str | Mapping[str, Any],
    *,
    now_unix: int,
) -> ContractVerificationResult:
    """Verifica em modo fail-closed o contrato P-01 (`SovereignIdentityBindingV1`)."""
    doc, load_errors = _load_strict_mapping(payload_or_json, context="P-01")
    if doc is None:
        return _make_result("P-01", load_errors)

    errors: list[str] = []
    if not _is_strict_int(now_unix) or now_unix <= 0:
        errors.append("FAIL_CLOSED [P-01]: now_unix deve ser inteiro positivo")

    errors.extend(_check_closed_keys(doc, P01_REQUIRED_KEYS, label="P-01"))

    if doc.get("schema_version") != SCHEMA_VERSION_P01:
        errors.append(
            f"FAIL_CLOSED [P-01]: schema_version inválido (esperado {SCHEMA_VERSION_P01!r}, "
            f"obtido {doc.get('schema_version')!r})"
        )

    did = doc.get("did")
    if not _is_valid_did(did):
        errors.append(
            f"FAIL_CLOSED [P-01]: DID inválido (esperado did:key, did:web ou did:arkhe; obtido {did!r})"
        )

    # Conta ERC-4337
    account = doc.get("erc4337_account")
    if not isinstance(account, Mapping):
        errors.append("FAIL_CLOSED [P-01]: erc4337_account deve ser um objeto JSON")
    else:
        errors.extend(
            _check_closed_keys(account, ERC4337_ACCOUNT_REQUIRED_KEYS, label="P-01.erc4337_account")
        )
        entry_point = account.get("entryPoint")
        account_address = account.get("accountAddress")
        chain_id = account.get("chainId")
        if not _is_valid_evm_address(entry_point):
            errors.append(f"FAIL_CLOSED [P-01]: entryPoint ERC-4337 inválido: {entry_point!r}")
        if not _is_valid_evm_address(account_address):
            errors.append(
                f"FAIL_CLOSED [P-01]: accountAddress ERC-4337 inválido: {account_address!r}"
            )
        if (
            _is_valid_evm_address(entry_point)
            and _is_valid_evm_address(account_address)
            and entry_point.lower() == account_address.lower()
        ):
            errors.append(
                "FAIL_CLOSED [P-01]: accountAddress não pode ser idêntico ao entryPoint ERC-4337"
            )
        if not _is_strict_int(chain_id) or chain_id <= 0:
            errors.append(
                f"FAIL_CLOSED [P-01]: chainId ERC-4337 deve ser inteiro positivo (obtido {chain_id!r})"
            )

    # Política de recuperação social k-de-n
    recovery = doc.get("social_recovery")
    if not isinstance(recovery, Mapping):
        errors.append("FAIL_CLOSED [P-01]: social_recovery deve ser um objeto JSON")
    else:
        errors.extend(
            _check_closed_keys(
                recovery, SOCIAL_RECOVERY_REQUIRED_KEYS, label="P-01.social_recovery"
            )
        )
        threshold = recovery.get("threshold")
        guardians = recovery.get("guardians")
        timelock = recovery.get("timelock_seconds")

        if not _is_strict_int(timelock) or timelock < 0:
            errors.append(
                f"FAIL_CLOSED [P-01]: timelock_seconds deve ser inteiro >= 0 (obtido {timelock!r})"
            )

        if not isinstance(guardians, list) or len(guardians) < 2:
            errors.append(
                "FAIL_CLOSED [P-01]: guardians deve ser uma lista com ao menos 2 guardiões distintos"
            )
            guardian_count = 0
        else:
            seen_guardians: set[str] = set()
            guardian_count = len(guardians)
            for idx, guardian in enumerate(guardians):
                if not _is_valid_guardian(guardian):
                    errors.append(
                        f"FAIL_CLOSED [P-01]: guardião[{idx}] inválido (esperado W3C DID ou endereço EVM): {guardian!r}"
                    )
                    continue
                norm = _normalize_guardian_key(guardian)
                if norm in seen_guardians:
                    errors.append(
                        f"FAIL_CLOSED [P-01]: guardião duplicado proibido na recuperação social: {guardian!r}"
                    )
                seen_guardians.add(norm)
                if isinstance(did, str) and norm == _normalize_guardian_key(did):
                    errors.append(
                        "FAIL_CLOSED [P-01]: o próprio DID titular não pode figurar como guardião"
                    )

        if not _is_strict_int(threshold):
            errors.append(
                f"FAIL_CLOSED [P-01]: threshold de recuperação social deve ser inteiro (obtido {threshold!r})"
            )
        else:
            if threshold < 2:
                errors.append(
                    f"FAIL_CLOSED [P-01]: threshold de recuperação social deve ser >= 2 (obtido {threshold})"
                )
            if guardian_count > 0 and threshold > guardian_count:
                errors.append(
                    f"FAIL_CLOSED [P-01]: threshold ({threshold}) excede o número de guardiões ({guardian_count})"
                )

    # Chaves de sessão delegadas
    session_keys = doc.get("session_keys")
    if not isinstance(session_keys, list) or len(session_keys) == 0:
        errors.append("FAIL_CLOSED [P-01]: session_keys deve ser uma lista não vazia")
    else:
        seen_key_ids: set[str] = set()
        for idx, sk in enumerate(session_keys):
            label = f"P-01.session_keys[{idx}]"
            if not isinstance(sk, Mapping):
                errors.append(f"FAIL_CLOSED [{label}]: chave de sessão deve ser um objeto JSON")
                continue
            errors.extend(_check_closed_keys(sk, SESSION_KEY_REQUIRED_KEYS, label=label))

            key_id = sk.get("key_id")
            if not _is_non_empty_str(key_id):
                errors.append(f"FAIL_CLOSED [{label}]: key_id deve ser string não vazia")
            else:
                if key_id in seen_key_ids:
                    errors.append(f"FAIL_CLOSED [{label}]: key_id duplicado: {key_id!r}")
                seen_key_ids.add(key_id)

            pubkey = sk.get("public_key_hex")
            if not isinstance(pubkey, str) or not PUBKEY_HEX_RE.match(pubkey):
                errors.append(f"FAIL_CLOSED [{label}]: public_key_hex inválido: {pubkey!r}")

            scope = sk.get("scope")
            if (
                not isinstance(scope, list)
                or len(scope) == 0
                or not all(_is_non_empty_str(item) for item in scope)
            ):
                errors.append(
                    f"FAIL_CLOSED [{label}]: scope deve ser lista não vazia de strings não vazias"
                )
            elif len(scope) != len(set(scope)):
                errors.append(f"FAIL_CLOSED [{label}]: scope contém permissões duplicadas")

            not_before = sk.get("not_before")
            expires_at = sk.get("expires_at")
            if not _is_strict_int(not_before) or not_before < 0:
                errors.append(f"FAIL_CLOSED [{label}]: not_before deve ser inteiro >= 0")
            if not _is_strict_int(expires_at) or expires_at <= 0:
                errors.append(f"FAIL_CLOSED [{label}]: expires_at deve ser inteiro positivo")
            if _is_strict_int(not_before) and _is_strict_int(expires_at):
                if expires_at <= not_before:
                    errors.append(
                        f"FAIL_CLOSED [{label}]: expires_at ({expires_at}) deve ser maior que not_before ({not_before})"
                    )
                if _is_strict_int(now_unix) and now_unix < not_before:
                    errors.append(
                        f"FAIL_CLOSED [{label}]: chave de sessão ainda não válida (now_unix={now_unix} < not_before={not_before})"
                    )
                if _is_strict_int(now_unix) and now_unix >= expires_at:
                    errors.append(
                        f"FAIL_CLOSED [{label}]: chave de sessão expirada (now_unix={now_unix} >= expires_at={expires_at})"
                    )

            revocable = sk.get("revocable")
            if revocable is not True:
                errors.append(
                    f"FAIL_CLOSED [{label}]: chave de sessão delegada deve ser obrigatoriamente revogável (revocable=true)"
                )
            revoked = sk.get("revoked")
            if not isinstance(revoked, bool):
                errors.append(f"FAIL_CLOSED [{label}]: revoked deve ser booleano")
            elif revoked:
                errors.append(
                    f"FAIL_CLOSED [{label}]: chave de sessão revogada rejeitada em modo fail-closed"
                )

    # Digest canônico do vínculo P-01
    binding_digest = doc.get("binding_digest")
    computed_digest: str | None = None
    if not isinstance(binding_digest, str) or not SHA256_HEX_RE.match(binding_digest):
        errors.append(
            f"FAIL_CLOSED [P-01]: binding_digest deve ser SHA-256 hex minúsculo de 64 caracteres (obtido {binding_digest!r})"
        )
    elif not errors:
        computed_digest = compute_p01_binding_digest(doc)
        if not hmac.compare_digest(binding_digest, computed_digest):
            errors.append(
                f"FAIL_CLOSED [P-01]: binding_digest divergente (esperado {computed_digest}, obtido {binding_digest})"
            )

    return _make_result("P-01", errors, canonical_digest=computed_digest)


def verify_credible_exit_car_bundle(
    payload_or_json: str | Mapping[str, Any],
    *,
    signing_key: bytes,
) -> ContractVerificationResult:
    """Verifica em modo fail-closed o contrato P-02 (`CredibleExitCarBundleV1`)."""
    doc, load_errors = _load_strict_mapping(payload_or_json, context="P-02")
    if doc is None:
        return _make_result("P-02", load_errors)

    errors: list[str] = []
    if not isinstance(signing_key, (bytes, bytearray)) or len(signing_key) == 0:
        errors.append("FAIL_CLOSED [P-02]: signing_key não pode ser vazia")

    errors.extend(_check_closed_keys(doc, P02_REQUIRED_KEYS, label="P-02"))

    if doc.get("schema_version") != SCHEMA_VERSION_P02:
        errors.append(
            f"FAIL_CLOSED [P-02]: schema_version inválido (esperado {SCHEMA_VERSION_P02!r}, "
            f"obtido {doc.get('schema_version')!r})"
        )

    did = doc.get("did")
    if not _is_valid_did(did):
        errors.append(f"FAIL_CLOSED [P-02]: DID inválido: {did!r}")

    root_cid = doc.get("root_cid")
    if not isinstance(root_cid, str) or not CID_RE.match(root_cid):
        errors.append(f"FAIL_CLOSED [P-02]: root_cid inválido: {root_cid!r}")

    source_count = doc.get("source_record_count")
    exported_count = doc.get("exported_record_count")
    if not _is_strict_int(source_count) or source_count < 1:
        errors.append(
            f"FAIL_CLOSED [P-02]: source_record_count deve ser inteiro >= 1 (obtido {source_count!r})"
        )
    if not _is_strict_int(exported_count) or exported_count < 1:
        errors.append(
            f"FAIL_CLOSED [P-02]: exported_record_count deve ser inteiro >= 1 (obtido {exported_count!r})"
        )
    if (
        _is_strict_int(source_count)
        and _is_strict_int(exported_count)
        and source_count != exported_count
    ):
        errors.append(
            f"FAIL_CLOSED [P-02]: perda de registros na exportação PDS+CAR "
            f"(source_record_count={source_count} != exported_record_count={exported_count})"
        )

    # Blocos CAR
    blocks = doc.get("blocks")
    seen_cids: set[str] = set()
    total_block_records = 0
    if not isinstance(blocks, list) or len(blocks) == 0:
        errors.append("FAIL_CLOSED [P-02]: blocks deve ser uma lista não vazia de blocos CAR")
    else:
        for idx, block in enumerate(blocks):
            label = f"P-02.blocks[{idx}]"
            if not isinstance(block, Mapping):
                errors.append(f"FAIL_CLOSED [{label}]: bloco CAR deve ser um objeto JSON")
                continue
            errors.extend(_check_closed_keys(block, CAR_BLOCK_REQUIRED_KEYS, label=label))

            cid = block.get("cid")
            if not isinstance(cid, str) or not CID_RE.match(cid):
                errors.append(f"FAIL_CLOSED [{label}]: CID inválido: {cid!r}")
            elif cid in seen_cids:
                errors.append(f"FAIL_CLOSED [{label}]: CID duplicado no pacote CAR: {cid!r}")
            else:
                seen_cids.add(cid)

            declared_sha = block.get("sha256")
            payload_hex = block.get("payload_hex")
            if not isinstance(declared_sha, str) or not SHA256_HEX_RE.match(declared_sha):
                errors.append(
                    f"FAIL_CLOSED [{label}]: sha256 deve ser hex minúsculo de 64 caracteres"
                )
            if (
                not isinstance(payload_hex, str)
                or len(payload_hex) == 0
                or len(payload_hex) % 2 != 0
            ):
                errors.append(
                    f"FAIL_CLOSED [{label}]: payload_hex deve ser string hexadecimal não vazia de comprimento par"
                )
            else:
                try:
                    raw_bytes = _decode_strict_lower_hex(payload_hex)
                except ValueError:
                    errors.append(f"FAIL_CLOSED [{label}]: payload_hex contém hexadecimal inválido")
                else:
                    actual_sha = hashlib.sha256(raw_bytes).hexdigest()
                    if isinstance(declared_sha, str) and not hmac.compare_digest(
                        declared_sha, actual_sha
                    ):
                        errors.append(
                            f"FAIL_CLOSED [{label}]: digest SHA-256 adulterado no bloco CAR "
                            f"(esperado {actual_sha}, declarado {declared_sha})"
                        )

            rec_count = block.get("record_count")
            if not _is_strict_int(rec_count) or rec_count < 0:
                errors.append(f"FAIL_CLOSED [{label}]: record_count deve ser inteiro >= 0")
            else:
                total_block_records += rec_count

        if isinstance(root_cid, str) and CID_RE.match(root_cid) and root_cid not in seen_cids:
            errors.append(
                f"FAIL_CLOSED [P-02]: bloco raiz root_cid ({root_cid}) ausente na lista de blocos CAR"
            )
        if _is_strict_int(exported_count) and total_block_records != exported_count:
            errors.append(
                f"FAIL_CLOSED [P-02]: contagem de registros dos blocos ({total_block_records}) "
                f"diverge de exported_record_count ({exported_count}) — possível bloco faltante"
            )

    # Transição assinada de serviceEndpoint
    transition = doc.get("endpoint_transition")
    if not isinstance(transition, Mapping):
        errors.append("FAIL_CLOSED [P-02]: endpoint_transition deve ser um objeto JSON")
    else:
        errors.extend(
            _check_closed_keys(
                transition,
                SERVICE_ENDPOINT_TRANSITION_REQUIRED_KEYS,
                label="P-02.endpoint_transition",
            )
        )
        t_did = transition.get("did")
        if not _is_valid_did(t_did):
            errors.append(f"FAIL_CLOSED [P-02]: endpoint_transition.did inválido: {t_did!r}")
        elif isinstance(did, str) and t_did != did:
            errors.append(
                f"FAIL_CLOSED [P-02]: endpoint_transition.did ({t_did}) diverge do DID do pacote ({did})"
            )

        prev_ep = transition.get("previous_endpoint")
        new_ep = transition.get("new_endpoint")
        if not isinstance(prev_ep, str) or not HTTPS_URL_RE.match(prev_ep):
            errors.append(
                f"FAIL_CLOSED [P-02]: previous_endpoint deve ser URL HTTPS válida (obtido {prev_ep!r})"
            )
        if not isinstance(new_ep, str) or not HTTPS_URL_RE.match(new_ep):
            errors.append(
                f"FAIL_CLOSED [P-02]: new_endpoint deve ser URL HTTPS válida (obtido {new_ep!r})"
            )
        if isinstance(prev_ep, str) and isinstance(new_ep, str) and prev_ep == new_ep:
            errors.append("FAIL_CLOSED [P-02]: new_endpoint deve ser distinto de previous_endpoint")

        prev_seq = transition.get("previous_sequence")
        seq = transition.get("sequence")
        if not _is_strict_int(prev_seq) or prev_seq < 0:
            errors.append(
                f"FAIL_CLOSED [P-02]: previous_sequence deve ser inteiro >= 0 (obtido {prev_seq!r})"
            )
        if not _is_strict_int(seq) or seq <= 0:
            errors.append(
                f"FAIL_CLOSED [P-02]: sequence deve ser inteiro positivo (obtido {seq!r})"
            )
        if _is_strict_int(prev_seq) and _is_strict_int(seq) and seq <= prev_seq:
            errors.append(
                f"FAIL_CLOSED [P-02]: transição de serviceEndpoint não-monotônica "
                f"(sequence={seq} <= previous_sequence={prev_seq})"
            )

        signed_at = transition.get("signed_at")
        if not _is_strict_int(signed_at) or signed_at <= 0:
            errors.append("FAIL_CLOSED [P-02]: signed_at deve ser inteiro positivo")

        sig_alg = transition.get("signature_algorithm")
        if sig_alg != SUPPORTED_SIGNATURE_ALGORITHM:
            errors.append(
                f"FAIL_CLOSED [P-02]: signature_algorithm não suportado (esperado "
                f"{SUPPORTED_SIGNATURE_ALGORITHM!r}, obtido {sig_alg!r})"
            )

        if not _is_non_empty_str(transition.get("signer_key_id")):
            errors.append("FAIL_CLOSED [P-02]: signer_key_id deve ser string não vazia")

        sig_hex = transition.get("signature_hex")
        if not isinstance(sig_hex, str) or not SHA256_HEX_RE.match(sig_hex):
            errors.append(
                "FAIL_CLOSED [P-02]: signature_hex deve ser hex minúsculo de 64 caracteres"
            )
        elif isinstance(signing_key, (bytes, bytearray)) and len(signing_key) > 0:
            expected_sig = compute_p02_endpoint_signature(transition, bytes(signing_key))
            if not hmac.compare_digest(sig_hex, expected_sig):
                errors.append(
                    "FAIL_CLOSED [P-02]: assinatura inválida na transição de serviceEndpoint"
                )

    # Digest do manifesto CAR
    car_digest = doc.get("car_manifest_digest")
    computed_digest: str | None = None
    if not isinstance(car_digest, str) or not SHA256_HEX_RE.match(car_digest):
        errors.append(
            "FAIL_CLOSED [P-02]: car_manifest_digest deve ser SHA-256 hex minúsculo de 64 caracteres"
        )
    elif not errors:
        computed_digest = compute_p02_car_manifest_digest(doc)
        if not hmac.compare_digest(car_digest, computed_digest):
            errors.append(
                f"FAIL_CLOSED [P-02]: car_manifest_digest divergente "
                f"(esperado {computed_digest}, obtido {car_digest})"
            )

    return _make_result("P-02", errors, canonical_digest=computed_digest)


def verify_portable_eas_attestation(
    payload_or_json: str | Mapping[str, Any],
    *,
    attester_key: bytes,
    now_unix: int,
    expected_schema_uid: str | None = None,
    expected_recipient_did: str | None = None,
) -> ContractVerificationResult:
    """Verifica em modo fail-closed o contrato P-03 (`PortableEasAttestationV1`)."""
    doc, load_errors = _load_strict_mapping(payload_or_json, context="P-03")
    if doc is None:
        return _make_result("P-03", load_errors)

    errors: list[str] = []
    if not isinstance(attester_key, (bytes, bytearray)) or len(attester_key) == 0:
        errors.append("FAIL_CLOSED [P-03]: attester_key não pode ser vazia")
    if not _is_strict_int(now_unix) or now_unix <= 0:
        errors.append("FAIL_CLOSED [P-03]: now_unix deve ser inteiro positivo")

    errors.extend(_check_closed_keys(doc, P03_REQUIRED_KEYS, label="P-03"))

    if doc.get("schema_version") != SCHEMA_VERSION_P03:
        errors.append(
            f"FAIL_CLOSED [P-03]: schema_version inválido (esperado {SCHEMA_VERSION_P03!r}, "
            f"obtido {doc.get('schema_version')!r})"
        )

    uid = doc.get("uid")
    schema_uid = doc.get("schema_uid")
    ref_uid = doc.get("ref_uid")
    if not isinstance(uid, str) or not HEX32_0X_RE.match(uid):
        errors.append(f"FAIL_CLOSED [P-03]: uid EAS inválido (esperado 0x + 64 hex): {uid!r}")
    if not isinstance(schema_uid, str) or not HEX32_0X_RE.match(schema_uid):
        errors.append(f"FAIL_CLOSED [P-03]: schema_uid EAS inválido: {schema_uid!r}")
    if not isinstance(ref_uid, str) or not HEX32_0X_RE.match(ref_uid):
        errors.append(f"FAIL_CLOSED [P-03]: ref_uid EAS inválido: {ref_uid!r}")

    if expected_schema_uid is not None and schema_uid != expected_schema_uid:
        errors.append(
            f"FAIL_CLOSED [P-03]: schema_uid divergente do esperado "
            f"(esperado {expected_schema_uid}, obtido {schema_uid})"
        )

    attester = doc.get("attester")
    if not _is_valid_guardian(attester):
        errors.append(
            f"FAIL_CLOSED [P-03]: attester inválido (esperado endereço EVM ou W3C DID): {attester!r}"
        )

    recipient_did = doc.get("recipient_did")
    if not _is_valid_did(recipient_did):
        errors.append(f"FAIL_CLOSED [P-03]: recipient_did inválido: {recipient_did!r}")
    elif expected_recipient_did is not None and recipient_did != expected_recipient_did:
        errors.append(
            f"FAIL_CLOSED [P-03]: recipient_did divergente do esperado "
            f"(esperado {expected_recipient_did}, obtido {recipient_did})"
        )

    issued_at = doc.get("issued_at")
    expiration_time = doc.get("expiration_time")
    revocation_time = doc.get("revocation_time")
    revocable = doc.get("revocable")

    if not _is_strict_int(issued_at) or issued_at <= 0:
        errors.append("FAIL_CLOSED [P-03]: issued_at deve ser inteiro positivo")
    if not _is_strict_int(expiration_time) or expiration_time < 0:
        errors.append("FAIL_CLOSED [P-03]: expiration_time deve ser inteiro >= 0")
    if not _is_strict_int(revocation_time) or revocation_time < 0:
        errors.append("FAIL_CLOSED [P-03]: revocation_time deve ser inteiro >= 0")
    if not isinstance(revocable, bool):
        errors.append("FAIL_CLOSED [P-03]: revocable deve ser booleano")

    if _is_strict_int(expiration_time) and expiration_time > 0:
        if _is_strict_int(issued_at) and expiration_time <= issued_at:
            errors.append(
                f"FAIL_CLOSED [P-03]: expiration_time ({expiration_time}) deve ser maior que issued_at ({issued_at})"
            )
        if _is_strict_int(now_unix) and now_unix >= expiration_time:
            errors.append(
                f"FAIL_CLOSED [P-03]: atestação EAS expirada (now_unix={now_unix} >= expiration_time={expiration_time})"
            )

    if _is_strict_int(revocation_time) and revocation_time > 0:
        errors.append(
            f"FAIL_CLOSED [P-03]: atestação EAS revogada (revocation_time={revocation_time})"
        )
        if revocable is False:
            errors.append(
                "FAIL_CLOSED [P-03]: atestação marcada como não-revogável possui revocation_time > 0"
            )

    data = doc.get("data")
    if not isinstance(data, Mapping) or len(data) == 0:
        errors.append("FAIL_CLOSED [P-03]: data deve ser um objeto JSON não vazio")

    sig_alg = doc.get("signature_algorithm")
    if sig_alg != SUPPORTED_SIGNATURE_ALGORITHM:
        errors.append(
            f"FAIL_CLOSED [P-03]: signature_algorithm não suportado (esperado "
            f"{SUPPORTED_SIGNATURE_ALGORITHM!r}, obtido {sig_alg!r})"
        )

    canonical_digest = doc.get("canonical_digest")
    if not isinstance(canonical_digest, str) or not SHA256_HEX_RE.match(canonical_digest):
        errors.append(
            "FAIL_CLOSED [P-03]: canonical_digest deve ser SHA-256 hex minúsculo de 64 caracteres"
        )

    sig_hex = doc.get("signature_hex")
    if not isinstance(sig_hex, str) or not SHA256_HEX_RE.match(sig_hex):
        errors.append("FAIL_CLOSED [P-03]: signature_hex deve ser hex minúsculo de 64 caracteres")

    computed_digest: str | None = None
    if isinstance(data, Mapping) and len(data) > 0:
        expected_uid = compute_p03_eas_uid(doc)
        if isinstance(uid, str) and not hmac.compare_digest(uid, expected_uid):
            errors.append(
                f"FAIL_CLOSED [P-03]: uid EAS adulterado ou divergente (esperado {expected_uid}, obtido {uid})"
            )
        computed_digest = compute_p03_canonical_digest(doc)
        if isinstance(canonical_digest, str) and not hmac.compare_digest(
            canonical_digest, computed_digest
        ):
            errors.append(
                f"FAIL_CLOSED [P-03]: canonical_digest adulterado ou divergente "
                f"(esperado {computed_digest}, obtido {canonical_digest})"
            )
        if (
            isinstance(sig_hex, str)
            and SHA256_HEX_RE.match(sig_hex)
            and isinstance(attester_key, (bytes, bytearray))
            and len(attester_key) > 0
        ):
            expected_sig = compute_p03_eas_signature(doc, bytes(attester_key))
            if not hmac.compare_digest(sig_hex, expected_sig):
                errors.append("FAIL_CLOSED [P-03]: assinatura inválida na atestação EAS portátil")

    return _make_result("P-03", errors, canonical_digest=computed_digest)


def verify_plural_public_action_envelope(
    action_or_json: str | Mapping[str, Any],
    context_manifest_or_json: str | Mapping[str, Any],
) -> ContractVerificationResult:
    """Verifica em modo fail-closed o contrato P-05 (`PluralPublicActionEnvelopeV1`)."""
    action_doc, action_load_errors = _load_strict_mapping(action_or_json, context="P-05.action")
    if action_doc is None:
        return _make_result("P-05", action_load_errors)

    ctx_doc, ctx_load_errors = _load_strict_mapping(
        context_manifest_or_json, context="P-05.context_manifest"
    )
    if ctx_doc is None:
        return _make_result("P-05", ctx_load_errors)

    errors: list[str] = []

    # 1. Manifesto de contexto de origem
    errors.extend(
        _check_closed_keys(ctx_doc, P05_CONTEXT_REQUIRED_KEYS, label="P-05.context_manifest")
    )
    if ctx_doc.get("schema_version") != SCHEMA_VERSION_P05_CONTEXT:
        errors.append(
            f"FAIL_CLOSED [P-05.context_manifest]: schema_version inválido "
            f"(esperado {SCHEMA_VERSION_P05_CONTEXT!r}, obtido {ctx_doc.get('schema_version')!r})"
        )
    if not _is_non_empty_str(ctx_doc.get("context_id")):
        errors.append("FAIL_CLOSED [P-05.context_manifest]: context_id deve ser string não vazia")
    if not _is_non_empty_str(ctx_doc.get("community_id")):
        errors.append("FAIL_CLOSED [P-05.context_manifest]: community_id deve ser string não vazia")
    gov_epoch = ctx_doc.get("governance_epoch")
    if not _is_strict_int(gov_epoch) or gov_epoch < 1:
        errors.append("FAIL_CLOSED [P-05.context_manifest]: governance_epoch deve ser inteiro >= 1")
    rules_digest = ctx_doc.get("rules_digest")
    if not isinstance(rules_digest, str) or not SHA256_HEX_RE.match(rules_digest):
        errors.append(
            "FAIL_CLOSED [P-05.context_manifest]: rules_digest deve ser SHA-256 hex minúsculo de 64 caracteres"
        )

    ctx_manifest_digest = ctx_doc.get("manifest_digest")
    computed_ctx_digest = compute_p05_context_manifest_digest(ctx_doc)
    if not isinstance(ctx_manifest_digest, str) or not SHA256_HEX_RE.match(ctx_manifest_digest):
        errors.append(
            "FAIL_CLOSED [P-05.context_manifest]: manifest_digest deve ser SHA-256 hex minúsculo de 64 caracteres"
        )
    elif not hmac.compare_digest(ctx_manifest_digest, computed_ctx_digest):
        errors.append(
            f"FAIL_CLOSED [P-05.context_manifest]: manifest_digest adulterado ou divergente "
            f"(esperado {computed_ctx_digest}, obtido {ctx_manifest_digest})"
        )

    # 2. Envelope de ação social (vote / allocation)
    errors.extend(_check_closed_keys(action_doc, P05_ACTION_REQUIRED_KEYS, label="P-05.action"))
    if action_doc.get("schema_version") != SCHEMA_VERSION_P05_ACTION:
        errors.append(
            f"FAIL_CLOSED [P-05.action]: schema_version inválido "
            f"(esperado {SCHEMA_VERSION_P05_ACTION!r}, obtido {action_doc.get('schema_version')!r})"
        )
    if not _is_non_empty_str(action_doc.get("action_id")):
        errors.append("FAIL_CLOSED [P-05.action]: action_id deve ser string não vazia")

    action_type = action_doc.get("action_type")
    if action_type not in ALLOWED_PLURAL_PUBLIC_ACTION_TYPES:
        errors.append(
            f"FAIL_CLOSED [P-05.action]: action_type inválido (esperado 'vote' ou 'allocation', obtido {action_type!r})"
        )

    actor_did = action_doc.get("actor_did")
    if not _is_valid_did(actor_did):
        errors.append(f"FAIL_CLOSED [P-05.action]: actor_did inválido: {actor_did!r}")

    action_ctx_digest = action_doc.get("plural_public_context_digest")
    if not isinstance(action_ctx_digest, str) or not SHA256_HEX_RE.match(action_ctx_digest):
        errors.append(
            "FAIL_CLOSED [P-05.action]: plural_public_context_digest ausente ou inválido "
            "(exigido SHA-256 hex minúsculo de 64 caracteres)"
        )
    elif not hmac.compare_digest(action_ctx_digest, computed_ctx_digest):
        errors.append(
            f"FAIL_CLOSED [P-05.action]: plural_public_context_digest divergente do manifesto "
            f"de contexto de origem (esperado {computed_ctx_digest}, obtido {action_ctx_digest})"
        )

    action_payload = action_doc.get("payload")
    if not isinstance(action_payload, Mapping) or len(action_payload) == 0:
        errors.append("FAIL_CLOSED [P-05.action]: payload deve ser um objeto JSON não vazio")

    submitted_at = action_doc.get("submitted_at")
    if not _is_strict_int(submitted_at) or submitted_at <= 0:
        errors.append("FAIL_CLOSED [P-05.action]: submitted_at deve ser inteiro positivo")

    envelope_digest = action_doc.get("envelope_digest")
    computed_env_digest: str | None = None
    if not isinstance(envelope_digest, str) or not SHA256_HEX_RE.match(envelope_digest):
        errors.append(
            "FAIL_CLOSED [P-05.action]: envelope_digest deve ser SHA-256 hex minúsculo de 64 caracteres"
        )
    elif not errors:
        computed_env_digest = compute_p05_action_envelope_digest(action_doc)
        if not hmac.compare_digest(envelope_digest, computed_env_digest):
            errors.append(
                f"FAIL_CLOSED [P-05.action]: envelope_digest divergente "
                f"(esperado {computed_env_digest}, obtido {envelope_digest})"
            )

    return _make_result("P-05", errors, canonical_digest=computed_env_digest)


def verify_federated_sovereignty_bundle(
    bundle_or_json: str | Mapping[str, Any],
    *,
    p02_signing_key: bytes,
    p03_attester_key: bytes,
    now_unix: int,
) -> dict[str, Any]:
    """Verifica em modo fail-closed o pacote consolidado P-01..P-03 e P-05."""
    doc, load_errors = _load_strict_mapping(bundle_or_json, context="bundle")
    if doc is None:
        return {
            "schema_version": SCHEMA_VERSION_BUNDLE,
            "ok": False,
            "verdict": "FAIL_CLOSED",
            "errors": load_errors,
            "contracts": {},
        }

    bundle_errors: list[str] = []
    bundle_errors.extend(_check_closed_keys(doc, BUNDLE_REQUIRED_KEYS, label="bundle"))
    if doc.get("schema_version") != SCHEMA_VERSION_BUNDLE:
        bundle_errors.append(
            f"FAIL_CLOSED [bundle]: schema_version inválido (esperado {SCHEMA_VERSION_BUNDLE!r}, "
            f"obtido {doc.get('schema_version')!r})"
        )

    p01_res = verify_sovereign_identity_binding(
        doc.get("p01_identity_binding", {}), now_unix=now_unix
    )
    p02_res = verify_credible_exit_car_bundle(
        doc.get("p02_credible_exit", {}), signing_key=p02_signing_key
    )
    p03_res = verify_portable_eas_attestation(
        doc.get("p03_portable_attestation", {}),
        attester_key=p03_attester_key,
        now_unix=now_unix,
    )
    p05_res = verify_plural_public_action_envelope(
        doc.get("p05_action_envelope", {}),
        doc.get("p05_context_manifest", {}),
    )

    # Coerência cruzada de DID titular entre P-01, P-02, P-03 e P-05
    p01_doc = doc.get("p01_identity_binding")
    p02_doc = doc.get("p02_credible_exit")
    p03_doc = doc.get("p03_portable_attestation")
    p05_doc = doc.get("p05_action_envelope")
    if (
        isinstance(p01_doc, Mapping)
        and isinstance(p02_doc, Mapping)
        and isinstance(p03_doc, Mapping)
        and isinstance(p05_doc, Mapping)
    ):
        root_did = p01_doc.get("did")
        for label, peer_did in (
            ("P-02", p02_doc.get("did")),
            ("P-03", p03_doc.get("recipient_did")),
            ("P-05", p05_doc.get("actor_did")),
        ):
            if root_did != peer_did:
                bundle_errors.append(
                    f"FAIL_CLOSED [bundle]: divergência de DID titular entre P-01 ({root_did!r}) e {label} ({peer_did!r})"
                )

    all_ok = not bundle_errors and p01_res.ok and p02_res.ok and p03_res.ok and p05_res.ok
    return {
        "schema_version": SCHEMA_VERSION_BUNDLE,
        "ok": all_ok,
        "verdict": "PASS" if all_ok else "FAIL_CLOSED",
        "errors": bundle_errors,
        "contracts": {
            "P-01": p01_res.to_dict(),
            "P-02": p02_res.to_dict(),
            "P-03": p03_res.to_dict(),
            "P-05": p05_res.to_dict(),
        },
    }


def _build_self_check_fixtures() -> tuple[dict[str, Any], bytes, bytes, int]:
    now_unix = 1_760_000_000
    p02_key = b"arkhe-selfcheck-p02-endpoint-key-v1"
    p03_key = b"arkhe-selfcheck-p03-eas-attester-key-v1"
    did = "did:arkhe:selfcheck-sovereign-01"

    p01: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION_P01,
        "did": did,
        "erc4337_account": {
            "entryPoint": "0x5FF137D4b0FDCD49DcA30c7CF57E578a026d2789",
            "accountAddress": "0x1111111111111111111111111111111111111111",
            "chainId": 421614,
        },
        "social_recovery": {
            "threshold": 2,
            "guardians": [
                "did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH",
                "did:web:guardian.arkhe.example",
                "0x2222222222222222222222222222222222222222",
            ],
            "timelock_seconds": 86400,
        },
        "session_keys": [
            {
                "key_id": "sess-01",
                "public_key_hex": "0x" + "ab" * 32,
                "scope": ["vote", "allocation"],
                "not_before": now_unix - 600,
                "expires_at": now_unix + 3600,
                "revocable": True,
                "revoked": False,
            }
        ],
    }
    p01["binding_digest"] = compute_p01_binding_digest(p01)

    b0 = b'{"root":"pds-car-selfcheck"}'
    b1 = b'{"record":"rec-01"}'
    transition: dict[str, Any] = {
        "did": did,
        "previous_endpoint": "https://pds-origin.arkhe.example",
        "new_endpoint": "https://pds-exit.arkhe.example",
        "previous_sequence": 1,
        "sequence": 2,
        "signed_at": now_unix - 120,
        "signature_algorithm": SUPPORTED_SIGNATURE_ALGORITHM,
        "signer_key_id": f"{did}#key-1",
    }
    transition["signature_hex"] = compute_p02_endpoint_signature(transition, p02_key)
    p02: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION_P02,
        "did": did,
        "root_cid": "bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi",
        "source_record_count": 2,
        "exported_record_count": 2,
        "blocks": [
            {
                "cid": "bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi",
                "sha256": hashlib.sha256(b0).hexdigest(),
                "payload_hex": b0.hex(),
                "record_count": 1,
            },
            {
                "cid": "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku",
                "sha256": hashlib.sha256(b1).hexdigest(),
                "payload_hex": b1.hex(),
                "record_count": 1,
            },
        ],
        "endpoint_transition": transition,
    }
    p02["car_manifest_digest"] = compute_p02_car_manifest_digest(p02)

    p03: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION_P03,
        "schema_uid": "0x" + "11" * 32,
        "attester": "0x3333333333333333333333333333333333333333",
        "recipient_did": did,
        "issued_at": now_unix - 600,
        "expiration_time": now_unix + 86400,
        "revocation_time": 0,
        "revocable": True,
        "ref_uid": "0x" + "00" * 32,
        "data": {"tier": "steward", "score_bps": 9500},
        "signature_algorithm": SUPPORTED_SIGNATURE_ALGORITHM,
    }
    p03["uid"] = compute_p03_eas_uid(p03)
    p03["canonical_digest"] = compute_p03_canonical_digest(p03)
    p03["signature_hex"] = compute_p03_eas_signature(p03, p03_key)

    p05_ctx: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION_P05_CONTEXT,
        "context_id": "ctx-selfcheck-01",
        "community_id": "comm-arkhe",
        "governance_epoch": 3,
        "rules_digest": "d" * 64,
    }
    p05_ctx["manifest_digest"] = compute_p05_context_manifest_digest(p05_ctx)

    p05_act: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION_P05_ACTION,
        "action_id": "act-selfcheck-01",
        "action_type": "vote",
        "actor_did": did,
        "plural_public_context_digest": p05_ctx["manifest_digest"],
        "payload": {"proposal_id": "prop-1", "choice": "approve"},
        "submitted_at": now_unix - 10,
    }
    p05_act["envelope_digest"] = compute_p05_action_envelope_digest(p05_act)

    bundle = {
        "schema_version": SCHEMA_VERSION_BUNDLE,
        "p01_identity_binding": p01,
        "p02_credible_exit": p02,
        "p03_portable_attestation": p03,
        "p05_context_manifest": p05_ctx,
        "p05_action_envelope": p05_act,
    }
    return bundle, p02_key, p03_key, now_unix


def run_self_check() -> dict[str, Any]:
    """Executa a bateria determinística de autoverificação positiva e negativa (fail-closed)."""
    bundle, p02_key, p03_key, now_unix = _build_self_check_fixtures()
    positive_report = verify_federated_sovereignty_bundle(
        json.dumps(bundle, allow_nan=False),
        p02_signing_key=p02_key,
        p03_attester_key=p03_key,
        now_unix=now_unix,
    )

    probes: list[dict[str, Any]] = []

    def _record_probe(name: str, result: ContractVerificationResult) -> None:
        probes.append(
            {
                "probe": name,
                "rejected_fail_closed": (not result.ok and result.verdict == "FAIL_CLOSED"),
                "errors": list(result.errors),
            }
        )

    # Probe 1: P-01 guardião duplicado e threshold < 2
    bad_p01 = copy.deepcopy(bundle["p01_identity_binding"])
    bad_p01["social_recovery"]["threshold"] = 1
    bad_p01["social_recovery"]["guardians"][1] = bad_p01["social_recovery"]["guardians"][0]
    _record_probe(
        "p01_duplicate_guardian_and_low_threshold",
        verify_sovereign_identity_binding(bad_p01, now_unix=now_unix),
    )

    # Probe 2: P-01 chave de sessão expirada
    bad_p01_exp = copy.deepcopy(bundle["p01_identity_binding"])
    bad_p01_exp["session_keys"][0]["expires_at"] = now_unix - 1
    _record_probe(
        "p01_expired_session_key",
        verify_sovereign_identity_binding(bad_p01_exp, now_unix=now_unix),
    )

    # Probe 3: P-02 bloco adulterado / faltante
    bad_p02_car = copy.deepcopy(bundle["p02_credible_exit"])
    bad_p02_car["blocks"][1]["payload_hex"] = b"tampered".hex()
    _record_probe(
        "p02_tampered_car_block_digest",
        verify_credible_exit_car_bundle(bad_p02_car, signing_key=p02_key),
    )

    # Probe 4: P-02 serviceEndpoint não-monotônico
    bad_p02_seq = copy.deepcopy(bundle["p02_credible_exit"])
    bad_p02_seq["endpoint_transition"]["sequence"] = bad_p02_seq["endpoint_transition"][
        "previous_sequence"
    ]
    _record_probe(
        "p02_non_monotonic_endpoint_sequence",
        verify_credible_exit_car_bundle(bad_p02_seq, signing_key=p02_key),
    )

    # Probe 5: P-03 EAS revogada
    bad_p03_rev = copy.deepcopy(bundle["p03_portable_attestation"])
    bad_p03_rev["revocation_time"] = now_unix - 5
    _record_probe(
        "p03_revoked_eas_attestation",
        verify_portable_eas_attestation(bad_p03_rev, attester_key=p03_key, now_unix=now_unix),
    )

    # Probe 6: P-03 EAS expirada / assinatura adulterada
    bad_p03_exp = copy.deepcopy(bundle["p03_portable_attestation"])
    bad_p03_exp["expiration_time"] = now_unix - 1
    bad_p03_exp["signature_hex"] = "0" * 64
    _record_probe(
        "p03_expired_and_tampered_signature",
        verify_portable_eas_attestation(bad_p03_exp, attester_key=p03_key, now_unix=now_unix),
    )

    # Probe 7: P-05 ação sem plural_public_context_digest
    bad_p05_missing = copy.deepcopy(bundle["p05_action_envelope"])
    bad_p05_missing.pop("plural_public_context_digest")
    _record_probe(
        "p05_missing_context_digest",
        verify_plural_public_action_envelope(bad_p05_missing, bundle["p05_context_manifest"]),
    )

    # Probe 8: P-05 digest de outro contexto
    bad_p05_mismatch = copy.deepcopy(bundle["p05_action_envelope"])
    bad_p05_mismatch["plural_public_context_digest"] = "f" * 64
    _record_probe(
        "p05_mismatched_context_digest",
        verify_plural_public_action_envelope(bad_p05_mismatch, bundle["p05_context_manifest"]),
    )

    # Probe 9: AACA/F0.1 chave desconhecida
    bad_unknown = copy.deepcopy(bundle["p01_identity_binding"])
    bad_unknown["unknown_field"] = True
    _record_probe(
        "aaca_f01_unknown_key",
        verify_sovereign_identity_binding(
            json.dumps(bad_unknown, allow_nan=False), now_unix=now_unix
        ),
    )

    # Probe 10: AACA/F0.1 chave duplicada e NaN/1e309
    _record_probe(
        "aaca_f01_duplicate_key",
        verify_plural_public_action_envelope(
            '{"action_id":"1","action_id":"2"}', bundle["p05_context_manifest"]
        ),
    )
    _record_probe(
        "aaca_f01_non_finite_nan",
        verify_plural_public_action_envelope(
            '{"payload":{"v":NaN}}', bundle["p05_context_manifest"]
        ),
    )
    _record_probe(
        "aaca_f01_non_finite_overflow",
        verify_plural_public_action_envelope(
            '{"payload":{"v":1e309}}', bundle["p05_context_manifest"]
        ),
    )

    all_probes_passed = all(item["rejected_fail_closed"] for item in probes)
    overall_ok = bool(positive_report["ok"] and all_probes_passed)
    return {
        "schema_version": SCHEMA_VERSION_BUNDLE,
        "mode": "self-check",
        "ok": overall_ok,
        "verdict": "PASS" if overall_ok else "FAIL_CLOSED",
        "positive_bundle": positive_report,
        "negative_probes": probes,
    }


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Verificador independente fail-closed de Soberania Federada "
            "(Domínio 7 — P-01..P-03, P-05) sob disciplina AACA/F0.1 e RFC 8785 (JCS)."
        )
    )
    parser.add_argument(
        "--self-check",
        action="store_true",
        help="Executa a bateria determinística de autoverificação positiva e negativa (fail-closed).",
    )
    parser.add_argument(
        "--bundle",
        type=Path,
        default=None,
        help="Caminho para arquivo JSON contendo um pacote consolidado P-01..P-03, P-05.",
    )
    parser.add_argument(
        "--p02-key-hex",
        type=str,
        default="",
        help="Chave HMAC-SHA256 em hexadecimal para validar a transição de serviceEndpoint (P-02).",
    )
    parser.add_argument(
        "--p03-key-hex",
        type=str,
        default="",
        help="Chave HMAC-SHA256 em hexadecimal do emissor EAS para validar P-03.",
    )
    parser.add_argument(
        "--now-unix",
        type=int,
        default=None,
        help="Timestamp Unix determinístico para validação de expiração/revogação.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emite o relatório estruturado em JSON canônico.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Ponto de entrada CLI do verificador de Soberania Federada."""
    parser = _build_arg_parser()
    args = parser.parse_args(argv)

    if args.self_check:
        report = run_self_check()
    elif args.bundle is not None:
        if not args.bundle.is_file():
            error_report = {
                "ok": False,
                "verdict": "FAIL_CLOSED",
                "errors": [f"FAIL_CLOSED: arquivo de pacote não encontrado: {args.bundle}"],
            }
            if args.json:
                print(json.dumps(error_report, ensure_ascii=False, indent=2, allow_nan=False))
            else:
                print(error_report["errors"][0], file=sys.stderr)
            return 1
        try:
            p02_key = _decode_strict_lower_hex(args.p02_key_hex) if args.p02_key_hex else b""
            p03_key = _decode_strict_lower_hex(args.p03_key_hex) if args.p03_key_hex else b""
        except ValueError as exc:
            print(f"FAIL_CLOSED: chave hexadecimal inválida: {exc}", file=sys.stderr)
            return 1
        raw_text = args.bundle.read_text(encoding="utf-8")
        now_unix = int(time.time()) if args.now_unix is None else args.now_unix
        report = verify_federated_sovereignty_bundle(
            raw_text,
            p02_signing_key=p02_key,
            p03_attester_key=p03_key,
            now_unix=now_unix,
        )
    else:
        parser.print_help()
        return 2

    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2, allow_nan=False))
    else:
        status_label = "PASS" if report["ok"] else "FAIL_CLOSED"
        print(f"{status_label}: verificação de Soberania Federada (P-01..P-03, P-05)")
        if not report["ok"]:
            print(
                json.dumps(report, ensure_ascii=False, indent=2, allow_nan=False),
                file=sys.stderr,
            )
    return 0 if report["ok"] else 1


__all__ = [
    "ALLOWED_PLURAL_PUBLIC_ACTION_TYPES",
    "BUNDLE_REQUIRED_KEYS",
    "CAR_BLOCK_REQUIRED_KEYS",
    "CID_RE",
    "CarBlockV1",
    "ContractVerificationResult",
    "CredibleExitCarBundleV1",
    "DID_RE",
    "DelegatedSessionKeyV1",
    "ERC4337_ACCOUNT_REQUIRED_KEYS",
    "EVM_ADDRESS_RE",
    "Erc4337AccountV1",
    "HEX32_0X_RE",
    "HTTPS_URL_RE",
    "P01_REQUIRED_KEYS",
    "P02_REQUIRED_KEYS",
    "P03_REQUIRED_KEYS",
    "P05_ACTION_REQUIRED_KEYS",
    "P05_CONTEXT_REQUIRED_KEYS",
    "PUBKEY_HEX_RE",
    "PluralPublicActionEnvelopeV1",
    "PluralPublicContextManifestV1",
    "PortableEasAttestationV1",
    "SCHEMA_VERSION_BUNDLE",
    "SCHEMA_VERSION_P01",
    "SCHEMA_VERSION_P02",
    "SCHEMA_VERSION_P03",
    "SCHEMA_VERSION_P05_ACTION",
    "SCHEMA_VERSION_P05_CONTEXT",
    "SERVICE_ENDPOINT_TRANSITION_REQUIRED_KEYS",
    "SESSION_KEY_REQUIRED_KEYS",
    "SHA256_HEX_RE",
    "SOCIAL_RECOVERY_REQUIRED_KEYS",
    "SUPPORTED_SIGNATURE_ALGORITHM",
    "ServiceEndpointTransitionV1",
    "SocialRecoveryPolicyV1",
    "SovereignIdentityBindingV1",
    "StrictJsonF01Error",
    "canonicalize_nfc_jcs",
    "canonicalize_nfc_jcs_bytes",
    "compute_domain_jcs_hmac",
    "compute_domain_jcs_sha256",
    "compute_p01_binding_digest",
    "compute_p02_car_manifest_digest",
    "compute_p02_endpoint_signature",
    "compute_p03_canonical_digest",
    "compute_p03_eas_signature",
    "compute_p03_eas_uid",
    "compute_p05_action_envelope_digest",
    "compute_p05_context_manifest_digest",
    "loads_strict_json_object",
    "main",
    "run_self_check",
    "sha256_nfc_jcs_json",
    "verify_credible_exit_car_bundle",
    "verify_federated_sovereignty_bundle",
    "verify_plural_public_action_envelope",
    "verify_portable_eas_attestation",
    "verify_sovereign_identity_binding",
]


if __name__ == "__main__":
    raise SystemExit(main())
