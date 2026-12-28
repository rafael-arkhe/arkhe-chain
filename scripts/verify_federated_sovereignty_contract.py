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

import hashlib
import hmac
import re
import sys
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


def verify_sovereign_identity_binding(
    payload_or_json: str | Mapping[str, Any],
    *,
    now_unix: int,
) -> ContractVerificationResult:
    """Verifica em modo fail-closed o contrato P-01 (`SovereignIdentityBindingV1`)."""
    raise NotImplementedError("P-01 verification pending implementation in Commit 2")


def verify_credible_exit_car_bundle(
    payload_or_json: str | Mapping[str, Any],
    *,
    signing_key: bytes,
) -> ContractVerificationResult:
    """Verifica em modo fail-closed o contrato P-02 (`CredibleExitCarBundleV1`)."""
    raise NotImplementedError("P-02 verification pending implementation in Commit 2")


def verify_portable_eas_attestation(
    payload_or_json: str | Mapping[str, Any],
    *,
    attester_key: bytes,
    now_unix: int,
    expected_schema_uid: str | None = None,
    expected_recipient_did: str | None = None,
) -> ContractVerificationResult:
    """Verifica em modo fail-closed o contrato P-03 (`PortableEasAttestationV1`)."""
    raise NotImplementedError("P-03 verification pending implementation in Commit 2")


def verify_plural_public_action_envelope(
    action_or_json: str | Mapping[str, Any],
    context_manifest_or_json: str | Mapping[str, Any],
) -> ContractVerificationResult:
    """Verifica em modo fail-closed o contrato P-05 (`PluralPublicActionEnvelopeV1`)."""
    raise NotImplementedError("P-05 verification pending implementation in Commit 2")


def verify_federated_sovereignty_bundle(
    bundle_or_json: str | Mapping[str, Any],
    *,
    p02_signing_key: bytes,
    p03_attester_key: bytes,
    now_unix: int,
) -> dict[str, Any]:
    """Verifica em modo fail-closed o pacote consolidado P-01..P-03 e P-05."""
    raise NotImplementedError("Bundle verification pending implementation in Commit 2")


def run_self_check() -> dict[str, Any]:
    """Executa a bateria determinística de autoverificação positiva e negativa (fail-closed)."""
    raise NotImplementedError("Self-check pending implementation in Commit 2")


def main(argv: Sequence[str] | None = None) -> int:
    """Ponto de entrada CLI do verificador de Soberania Federada."""
    raise NotImplementedError("CLI pending implementation in Commit 2")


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
