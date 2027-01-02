#!/usr/bin/env python3
"""Biblioteca canônica de verificação keyless OIDC Sigstore (DSSE) para conformidade humanóide Arkhe.

Implementa verificação fail-closed de bundles Sigstore DSSE (Fulcio + Rekor + in-toto v1)
emitidos por GitHub Actions OIDC (`actions/attest`), validando:
  - cadeia de certificado X.509 efêmero (com raiz Fulcio opcional configurável);
  - extensões OIDC Fulcio (`issuer`, `SAN URI` do workflow, `source_repository_uri`,
    `source_repository_digest`, `source_repository_ref`, `runner_environment`);
  - assinatura criptográfica DSSE PAE (ECDSA, Ed25519 ou RSA) com a chave pública do certificado;
  - registro no log de transparência Rekor (`tlogEntries`) com `integratedTime` dentro da
    janela de validade do certificado efêmero e dentro do TTL configurado;
  - predicado in-toto v1 (`https://arkhe.io/attestations/humanoid-conformance/v1`).

Segurança: zero chaves privadas estáticas Ed25519 são usadas ou aceitas em modo keyless OIDC.
"""

from __future__ import annotations

import base64
import fnmatch
import hashlib
import json
import math
import os
import platform
import re
import subprocess
import unicodedata
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, NoReturn

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
from cryptography.x509.oid import NameOID, ObjectIdentifier

OIDC_POLICY_SCHEMA_VERSION = "humanoid-oidc-policy/v1"
IN_TOTO_STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
DSSE_IN_TOTO_PAYLOAD_TYPE = "application/vnd.in-toto+json"
CONFORMANCE_PREDICATE_TYPE = "https://arkhe.io/attestations/humanoid-conformance/v1"
SIGSTORE_BUNDLE_MEDIA_TYPE_V03 = "application/vnd.dev.sigstore.bundle.v0.3+json"
SUPPORTED_BUNDLE_MEDIA_TYPES = frozenset(
    {
        "application/vnd.dev.sigstore.bundle+json;version=0.1",
        "application/vnd.dev.sigstore.bundle+json;version=0.2",
        "application/vnd.dev.sigstore.bundle+json;version=0.3",
        "application/vnd.dev.sigstore.bundle.v0.3+json",
    }
)
LEGACY_ED25519_SCHEMA_VERSION = "humanoid-conformance-attestation/v1"

DEFAULT_OIDC_ISSUER = "https://token.actions.githubusercontent.com"
DEFAULT_MAX_ATTESTATION_AGE_SECONDS = 86_400  # 24 horas
DEFAULT_MAX_CLOCK_SKEW_SECONDS = 300  # 5 minutos

# OIDs oficiais do Fulcio para extensões OIDC GitHub Actions
OID_FULCIO_ISSUER_V1 = ObjectIdentifier("1.3.6.1.4.1.57264.1.1")
OID_FULCIO_GITHUB_WORKFLOW_SHA = ObjectIdentifier("1.3.6.1.4.1.57264.1.3")
OID_FULCIO_ISSUER_V2 = ObjectIdentifier("1.3.6.1.4.1.57264.1.8")
OID_FULCIO_BUILD_SIGNER_URI = ObjectIdentifier("1.3.6.1.4.1.57264.1.9")
OID_FULCIO_RUNNER_ENVIRONMENT = ObjectIdentifier("1.3.6.1.4.1.57264.1.11")
OID_FULCIO_SOURCE_REPOSITORY_URI = ObjectIdentifier("1.3.6.1.4.1.57264.1.12")
OID_FULCIO_SOURCE_REPOSITORY_DIGEST = ObjectIdentifier("1.3.6.1.4.1.57264.1.13")
OID_FULCIO_SOURCE_REPOSITORY_REF = ObjectIdentifier("1.3.6.1.4.1.57264.1.16")

HEX40_RE = re.compile(r"\A[0-9a-f]{40}\Z")
ISO_UTC_RE = re.compile(r"\A\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z\Z")


def _reject_non_finite_json_constant(token: str) -> NoReturn:
    """Rejeita em modo fail-closed constantes JSON não-finitas (`NaN`, `Infinity`, `-Infinity`)."""
    raise ValueError(
        f"FAIL_CLOSED: constante JSON não-finita proibida pela disciplina AACA/F0.1: {token}"
    )


def _parse_strict_finite_float(token: str) -> float:
    """Converte literal numérico JSON em `float`, rejeitando overflow IEEE-754 não-finito."""
    value = float(token)
    if not math.isfinite(value):
        raise ValueError(
            "FAIL_CLOSED: literal numérico JSON não-finito (overflow IEEE-754) "
            f"proibido pela disciplina AACA/F0.1: {token!r}"
        )
    return value


def _validate_decoded_json_utf8_iterative(root: Any) -> None:
    """Valida iterativamente que todas as strings decodificadas são UTF-8 válidas (sem surrogates)."""
    stack: list[Any] = [root]
    while stack:
        current = stack.pop()
        if isinstance(current, str):
            try:
                current.encode("utf-8", errors="strict")
            except UnicodeEncodeError as exc:
                raise ValueError(
                    "FAIL_CLOSED: string JSON decodificada com surrogate/UTF-8 inválido "
                    "proibida pela disciplina AACA/F0.1"
                ) from exc
        elif isinstance(current, dict):
            stack.extend(current.values())
        elif isinstance(current, list):
            stack.extend(current)


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Rejeita em modo fail-closed chaves JSON duplicadas (literais e colisões pós-NFC)."""
    result: dict[str, Any] = {}
    seen_nfc: set[str] = set()
    for key, value in pairs:
        try:
            key.encode("utf-8", errors="strict")
        except UnicodeEncodeError as exc:
            raise ValueError(
                "FAIL_CLOSED: chave JSON com UTF-8 inválido proibida pela disciplina AACA/F0.1"
            ) from exc
        nfc_key = unicodedata.normalize("NFC", key)
        if key in result:
            raise ValueError(
                f"FAIL_CLOSED: chave JSON duplicada proibida pela disciplina AACA/F0.1: {key!r}"
            )
        if nfc_key in seen_nfc:
            raise ValueError(
                "FAIL_CLOSED: colisão de chaves JSON após normalização NFC "
                f"proibida pela disciplina AACA/F0.1: {nfc_key!r}"
            )
        seen_nfc.add(nfc_key)
        result[key] = value
    return result


def loads_strict_json(raw_text: str) -> Any:
    """Desserializa JSON em modo estrito fail-closed (AACA/F0.1) usando apenas stdlib."""
    if not isinstance(raw_text, str):
        raise ValueError(
            "FAIL_CLOSED: entrada JSON estrita AACA/F0.1 deve ser str, "
            f"obtido {type(raw_text).__name__}"
        )
    try:
        raw_text.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise ValueError(
            "FAIL_CLOSED: entrada JSON com UTF-8 inválido proibida pela disciplina AACA/F0.1"
        ) from exc
    parsed = json.loads(
        raw_text,
        parse_constant=_reject_non_finite_json_constant,
        object_pairs_hook=_reject_duplicate_json_keys,
        parse_float=_parse_strict_finite_float,
    )
    _validate_decoded_json_utf8_iterative(parsed)
    return parsed


def utc_now_iso() -> str:
    """Retorna o timestamp UTC atual no formato ISO-8601 (`YYYY-MM-DDTHH:MM:SSZ`)."""
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_utc_iso(value: str) -> datetime:
    """Converte timestamp ISO-8601 UTC para `datetime` com fuso UTC."""
    if not isinstance(value, str) or not ISO_UTC_RE.match(value):
        raise ValueError(f"Timestamp UTC inválido (esperado YYYY-MM-DDTHH:MM:SSZ): {value!r}")
    return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)


def resolve_git_head_sha(repo_root: Path) -> str:
    """Obtém o commit SHA-1 exato de 40 caracteres do HEAD local ou de `GITHUB_SHA`."""
    for env_key in ("ARKHE_COMMIT_SHA", "GITHUB_SHA"):
        candidate = os.environ.get(env_key, "").strip().lower()
        if HEX40_RE.match(candidate):
            return candidate
    proc = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=repo_root,
        check=True,
        capture_output=True,
        text=True,
    )
    sha = proc.stdout.strip().lower()
    if not HEX40_RE.match(sha):
        raise RuntimeError(f"git rev-parse HEAD retornou SHA inválido: {sha!r}")
    return sha


def collect_runner_environment(
    hardware_profile: str | None = None,
    hil_verified: bool = False,
    vision_backend: str | None = None,
) -> dict[str, Any]:
    """Coleta metadados auditáveis do runner de CI ou bancada HIL."""
    detected_profile = hardware_profile or os.environ.get("ARKHE_HARDWARE_PROFILE")
    if not detected_profile:
        runner_name = os.environ.get("RUNNER_NAME", "").lower()
        if "orin" in runner_name or "jetson" in runner_name:
            detected_profile = "jetson-orin-hil"
        elif os.environ.get("GITHUB_ACTIONS") == "true":
            detected_profile = "github-hosted-ubuntu"
        else:
            detected_profile = "local-dev"

    env_meta: dict[str, Any] = {
        "runner_name": os.environ.get("RUNNER_NAME", platform.node()),
        "runner_os": os.environ.get("RUNNER_OS", platform.system()),
        "runner_arch": os.environ.get("RUNNER_ARCH", platform.machine()),
        "hardware_profile": detected_profile,
        "hil_verified": bool(hil_verified),
        "workflow": os.environ.get("GITHUB_WORKFLOW", "local"),
        "run_id": os.environ.get("GITHUB_RUN_ID", "local"),
        "run_attempt": os.environ.get("GITHUB_RUN_ATTEMPT", "1"),
    }
    if vision_backend:
        env_meta["vision_backend"] = vision_backend
    return env_meta


def dsse_pae(payload_type: str, payload: bytes) -> bytes:
    """Computa DSSE Pre-Authentication Encoding (PAE) conforme especificação DSSE v1."""
    pt_bytes = payload_type.encode("utf-8")
    return (
        b"DSSEv1 "
        + str(len(pt_bytes)).encode("ascii")
        + b" "
        + pt_bytes
        + b" "
        + str(len(payload)).encode("ascii")
        + b" "
        + payload
    )


def _encode_der_utf8_string(value: str) -> bytes:
    """Codifica uma string UTF-8 como ASN.1 DER UTF8String (tag 0x0c)."""
    raw = value.encode("utf-8")
    n = len(raw)
    if n < 0x80:
        length_bytes = bytes([n])
    else:
        len_octets = n.to_bytes((n.bit_length() + 7) // 8, "big")
        length_bytes = bytes([0x80 | len(len_octets)]) + len_octets
    return b"\x0c" + length_bytes + raw


def _decode_fulcio_ext_string(raw: bytes) -> str:
    """Decodifica extensão Fulcio v2 (ASN.1 DER UTF8String) ou v1 (UTF-8 cru)."""
    if len(raw) >= 2 and raw[0] == 0x0C:
        length_byte = raw[1]
        if length_byte < 0x80:
            length = length_byte
            start = 2
        else:
            num_len_bytes = length_byte & 0x7F
            if num_len_bytes == 0 or len(raw) < 2 + num_len_bytes:
                raise ValueError("Comprimento ASN.1 DER inválido em extensão Fulcio")
            length = int.from_bytes(raw[2 : 2 + num_len_bytes], "big")
            start = 2 + num_len_bytes
        if len(raw) == start + length:
            return raw[start : start + length].decode("utf-8")
    return raw.decode("utf-8")


def _get_unrecognized_ext_str(cert: x509.Certificate, oid: ObjectIdentifier) -> str | None:
    try:
        ext = cert.extensions.get_extension_for_oid(oid)
    except x509.ExtensionNotFound:
        return None
    val = ext.value
    if isinstance(val, x509.UnrecognizedExtension):
        return _decode_fulcio_ext_string(val.value)
    return None


def extract_fulcio_oidc_claims(cert: x509.Certificate) -> dict[str, Any]:
    """Extrai reivindicações OIDC GitHub Actions do certificado X.509 Fulcio."""
    san_uris: list[str] = []
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        san_uris = list(san.get_values_for_type(x509.UniformResourceIdentifier))
    except x509.ExtensionNotFound:
        san_uris = []

    issuer = _get_unrecognized_ext_str(cert, OID_FULCIO_ISSUER_V2) or _get_unrecognized_ext_str(
        cert, OID_FULCIO_ISSUER_V1
    )
    workflow_uri = (
        san_uris[0] if san_uris else _get_unrecognized_ext_str(cert, OID_FULCIO_BUILD_SIGNER_URI)
    )
    source_repo_uri = _get_unrecognized_ext_str(cert, OID_FULCIO_SOURCE_REPOSITORY_URI)
    source_repo_digest = _get_unrecognized_ext_str(
        cert, OID_FULCIO_SOURCE_REPOSITORY_DIGEST
    ) or _get_unrecognized_ext_str(cert, OID_FULCIO_GITHUB_WORKFLOW_SHA)
    source_repo_ref = _get_unrecognized_ext_str(cert, OID_FULCIO_SOURCE_REPOSITORY_REF)
    runner_env = _get_unrecognized_ext_str(cert, OID_FULCIO_RUNNER_ENVIRONMENT)

    return {
        "oidc_issuer": issuer,
        "workflow_uri": workflow_uri,
        "san_uris": san_uris,
        "source_repository_uri": source_repo_uri,
        "source_repository_digest": source_repo_digest.lower() if source_repo_digest else None,
        "source_repository_ref": source_repo_ref,
        "runner_environment": runner_env,
        "cert_not_before_utc": cert.not_valid_before_utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "cert_not_after_utc": cert.not_valid_after_utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
    }


def _verify_signature_with_cert(cert: x509.Certificate, sig_bytes: bytes, data: bytes) -> None:
    pub_key = cert.public_key()
    if isinstance(pub_key, ec.EllipticCurvePublicKey):
        curve_size = pub_key.curve.key_size
        hash_alg = hashes.SHA384() if curve_size >= 384 else hashes.SHA256()
        pub_key.verify(sig_bytes, data, ec.ECDSA(hash_alg))
    elif isinstance(pub_key, ed25519.Ed25519PublicKey):
        pub_key.verify(sig_bytes, data)
    elif isinstance(pub_key, rsa.RSAPublicKey):
        pub_key.verify(sig_bytes, data, padding.PKCS1v15(), hashes.SHA256())
    else:
        raise ValueError(
            f"Tipo de chave pública não suportado no certificado Fulcio: {type(pub_key).__name__}"
        )


def _verify_cert_signed_by_ca(leaf_cert: x509.Certificate, ca_cert: x509.Certificate) -> None:
    if leaf_cert.issuer != ca_cert.subject:
        raise ValueError("Emissor do certificado folha diverge do CA Fulcio confiável")
    ca_pub = ca_cert.public_key()
    if isinstance(ca_pub, ec.EllipticCurvePublicKey):
        sig_hash = leaf_cert.signature_hash_algorithm or hashes.SHA256()
        ca_pub.verify(
            leaf_cert.signature,
            leaf_cert.tbs_certificate_bytes,
            ec.ECDSA(sig_hash),
        )
    elif isinstance(ca_pub, ed25519.Ed25519PublicKey):
        ca_pub.verify(leaf_cert.signature, leaf_cert.tbs_certificate_bytes)
    elif isinstance(ca_pub, rsa.RSAPublicKey):
        sig_hash = leaf_cert.signature_hash_algorithm or hashes.SHA256()
        ca_pub.verify(
            leaf_cert.signature,
            leaf_cert.tbs_certificate_bytes,
            padding.PKCS1v15(),
            sig_hash,
        )
    else:
        raise ValueError(f"Tipo de chave CA não suportado: {type(ca_pub).__name__}")


def load_oidc_policy(path: Path) -> tuple[dict[str, Any], list[str]]:
    """Carrega e valida o registro de política OIDC (`humanoid-oidc-policy/v1`)."""
    if not path.exists():
        return {}, [f"Registro de política OIDC ausente: {path}"]
    try:
        raw = loads_strict_json(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return {}, [f"Registro de política OIDC corrompido ({path}): {exc}"]

    if not isinstance(raw, dict):
        return {}, [f"Registro de política OIDC deve ser objeto JSON: {path}"]

    errors: list[str] = []
    if raw.get("schema_version") != OIDC_POLICY_SCHEMA_VERSION:
        errors.append(
            f"schema_version inválido em {path.name}: esperado '{OIDC_POLICY_SCHEMA_VERSION}', "
            f"encontrado {raw.get('schema_version')!r}"
        )

    policies = raw.get("policies")
    if not isinstance(policies, dict) or not policies:
        errors.append(f"Registro de política OIDC sem entradas válidas em 'policies': {path}")
        return {}, errors

    return raw, errors


def _extract_leaf_certificate(verification_material: dict[str, Any]) -> x509.Certificate:
    raw_b64: str | None = None
    cert_obj = verification_material.get("certificate")
    if isinstance(cert_obj, dict) and isinstance(cert_obj.get("rawBytes"), str):
        raw_b64 = cert_obj["rawBytes"]
    else:
        chain = verification_material.get("x509CertificateChain")
        if isinstance(chain, dict):
            certs = chain.get("certificates")
            if isinstance(certs, list) and certs and isinstance(certs[0], dict):
                candidate = certs[0].get("rawBytes")
                if isinstance(candidate, str):
                    raw_b64 = candidate

    if not raw_b64:
        raise ValueError(
            "verificationMaterial sem certificado X.509 Fulcio em 'certificate' ou 'x509CertificateChain'"
        )

    der_bytes = base64.b64decode(raw_b64, validate=True)
    return x509.load_der_x509_certificate(der_bytes)


def verify_sigstore_conformance_bundle(
    bundle: dict[str, Any],
    oidc_policy: dict[str, Any],
    *,
    expected_repository: str,
    expected_component: str,
    max_age_seconds: int = DEFAULT_MAX_ATTESTATION_AGE_SECONDS,
    now_utc: datetime | None = None,
    max_clock_skew_seconds: int = DEFAULT_MAX_CLOCK_SKEW_SECONDS,
    require_hil_runner: bool = False,
) -> tuple[dict[str, Any] | None, dict[str, Any], list[str]]:
    """Valida um bundle Sigstore DSSE contra a política OIDC de conformidade humanóide.

    Retorna `(predicate, provenance_metadata, errors)`.
    Em modo fail-closed, qualquer violação retorna erros não vazios.
    """
    errors: list[str] = []
    provenance: dict[str, Any] = {}

    if not isinstance(bundle, dict):
        return None, provenance, ["Bundle Sigstore deve ser um objeto JSON"]

    # Rejeição explícita do formato legado Ed25519 estático
    if bundle.get("schema_version") == LEGACY_ED25519_SCHEMA_VERSION:
        return (
            None,
            provenance,
            [
                f"Formato legado estático Ed25519 '{LEGACY_ED25519_SCHEMA_VERSION}' aposentado e "
                "rejeitado; exige bundle keyless OIDC Sigstore DSSE"
            ],
        )

    media_type = bundle.get("mediaType")
    if media_type not in SUPPORTED_BUNDLE_MEDIA_TYPES:
        errors.append(
            f"mediaType Sigstore ausente ou inválido: {media_type!r} "
            f"(esperado um de {sorted(SUPPORTED_BUNDLE_MEDIA_TYPES)})"
        )
        return None, provenance, errors

    vm = bundle.get("verificationMaterial")
    dsse = bundle.get("dsseEnvelope")
    if not isinstance(vm, dict):
        errors.append("Bundle Sigstore sem objeto 'verificationMaterial'")
        return None, provenance, errors
    if not isinstance(dsse, dict):
        errors.append("Bundle Sigstore sem objeto 'dsseEnvelope'")
        return None, provenance, errors

    # 1. Certificado X.509 Fulcio + cadeia opcional de raiz confiável
    try:
        leaf_cert = _extract_leaf_certificate(vm)
    except Exception as exc:
        errors.append(f"Certificado X.509 Fulcio inválido no bundle: {exc}")
        return None, provenance, errors

    trusted_root_pem = oidc_policy.get("fulcio_root_ca_pem")
    if isinstance(trusted_root_pem, str) and trusted_root_pem.strip():
        try:
            ca_cert = x509.load_pem_x509_certificate(trusted_root_pem.encode("utf-8"))
            _verify_cert_signed_by_ca(leaf_cert, ca_cert)
        except Exception as exc:
            errors.append(f"Falha na verificação da cadeia CA Fulcio confiável: {exc}")

    # 2. Extração e validação de reivindicações OIDC contra a política
    try:
        claims = extract_fulcio_oidc_claims(leaf_cert)
    except Exception as exc:
        errors.append(f"Falha ao extrair extensões OIDC Fulcio do certificado: {exc}")
        return None, provenance, errors
    provenance.update(claims)

    expected_issuer = oidc_policy.get("oidc_issuer") or DEFAULT_OIDC_ISSUER
    actual_issuer = claims.get("oidc_issuer")
    if actual_issuer != expected_issuer:
        errors.append(
            f"OIDC issuer inválido no certificado Fulcio: esperado '{expected_issuer}', "
            f"encontrado {actual_issuer!r}"
        )

    policies = oidc_policy.get("policies")
    repo_policy = policies.get(expected_repository) if isinstance(policies, dict) else None
    if not isinstance(repo_policy, dict):
        errors.append(f"Repositório '{expected_repository}' não autorizado na política OIDC")
        return None, provenance, errors

    allowed_components = repo_policy.get("components")
    if isinstance(allowed_components, list) and expected_component not in allowed_components:
        errors.append(
            f"Componente '{expected_component}' não autorizado na política OIDC para '{expected_repository}'"
        )

    expected_repo_uri = (
        repo_policy.get("source_repository_uri") or f"https://github.com/{expected_repository}"
    )
    actual_repo_uri = claims.get("source_repository_uri")
    if actual_repo_uri != expected_repo_uri:
        errors.append(
            f"OIDC source_repository_uri divergente (possível fork não autorizado): "
            f"esperado '{expected_repo_uri}', encontrado {actual_repo_uri!r}"
        )

    workflow_uri = claims.get("workflow_uri")
    allowed_prefixes = repo_policy.get("allowed_workflow_uri_prefixes") or []
    if (
        not isinstance(workflow_uri, str)
        or not workflow_uri
        or not any(workflow_uri.startswith(prefix) for prefix in allowed_prefixes)
    ):
        errors.append(
            f"Identidade de workflow OIDC não autorizada: {workflow_uri!r} "
            f"(permitidos: {allowed_prefixes})"
        )

    source_ref = claims.get("source_repository_ref")
    allowed_refs = repo_policy.get("allowed_refs") or []
    if allowed_refs:
        if not isinstance(source_ref, str) or not any(
            fnmatch.fnmatch(source_ref, pattern) for pattern in allowed_refs
        ):
            errors.append(
                f"Branch/tag OIDC não autorizado: {source_ref!r} (permitidos: {allowed_refs})"
            )

    oidc_runner_env = claims.get("runner_environment")
    allowed_runners = repo_policy.get("allowed_runner_environments") or []
    if allowed_runners:
        if not isinstance(oidc_runner_env, str) or oidc_runner_env not in allowed_runners:
            errors.append(
                f"Runner OIDC não autorizado: {oidc_runner_env!r} (permitidos: {allowed_runners})"
            )

    if require_hil_runner:
        hil_runner_req = repo_policy.get("hil_required_runner_environment", "self-hosted")
        if oidc_runner_env != hil_runner_req:
            errors.append(
                f"Gate HIL exige runner OIDC '{hil_runner_req}', encontrado {oidc_runner_env!r}"
            )

    oidc_sha = claims.get("source_repository_digest")
    if not isinstance(oidc_sha, str) or not HEX40_RE.match(oidc_sha):
        errors.append(
            f"Certificado OIDC sem SHA-1 de 40 caracteres válido em source_repository_digest: {oidc_sha!r}"
        )

    # 3. Verificação do log de transparência Rekor (`tlogEntries`) e janela do certificado
    reference_now = now_utc or datetime.now(UTC)
    tlog_entries = vm.get("tlogEntries")
    if not isinstance(tlog_entries, list) or not tlog_entries:
        errors.append(
            "Bundle Sigstore sem entradas de log de transparência Rekor ('tlogEntries'); rejeitado fail-closed"
        )
    else:
        entry = tlog_entries[0]
        if not isinstance(entry, dict):
            errors.append("Entrada de log de transparência Rekor inválida (não é objeto)")
        else:
            has_proof = isinstance(entry.get("inclusionProof"), dict) and bool(
                entry["inclusionProof"].get("rootHash")
            )
            has_promise = isinstance(entry.get("inclusionPromise"), dict) and bool(
                entry["inclusionPromise"].get("signedEntryTimestamp")
            )
            if not (has_proof or has_promise):
                errors.append(
                    "Entrada Rekor sem 'inclusionProof' nem 'inclusionPromise' (SET); rejeitada fail-closed"
                )

            raw_integrated = entry.get("integratedTime")
            try:
                integrated_ts = int(raw_integrated)  # type: ignore[arg-type]
                if integrated_ts <= 0:
                    raise ValueError("integratedTime deve ser positivo")
                integrated_dt = datetime.fromtimestamp(integrated_ts, tz=UTC)
            except (TypeError, ValueError, OSError) as exc:
                errors.append(f"integratedTime inválido na entrada Rekor: {exc}")
            else:
                provenance["tlog_log_index"] = entry.get("logIndex")
                provenance["integrated_time_utc"] = integrated_dt.strftime("%Y-%m-%dT%H:%M:%SZ")

                if not (
                    leaf_cert.not_valid_before_utc <= integrated_dt <= leaf_cert.not_valid_after_utc
                ):
                    errors.append(
                        f"integratedTime Rekor ({provenance['integrated_time_utc']}) fora da janela de "
                        f"validade do certificado Fulcio "
                        f"[{claims['cert_not_before_utc']}, {claims['cert_not_after_utc']}]"
                    )

                tlog_age = (reference_now - integrated_dt).total_seconds()
                if tlog_age > max_age_seconds:
                    errors.append(
                        f"Atestação expirada no Rekor (idade={int(tlog_age)}s > TTL={max_age_seconds}s)"
                    )
                if tlog_age < -max_clock_skew_seconds:
                    errors.append(
                        f"Atestação Rekor com timestamp no futuro além do skew permitido "
                        f"({int(-tlog_age)}s > {max_clock_skew_seconds}s)"
                    )

    # 4. Verificação da assinatura criptográfica DSSE PAE
    payload_type = dsse.get("payloadType")
    if payload_type != DSSE_IN_TOTO_PAYLOAD_TYPE:
        errors.append(
            f"dsseEnvelope.payloadType inválido: esperado '{DSSE_IN_TOTO_PAYLOAD_TYPE}', "
            f"encontrado {payload_type!r}"
        )
        return None, provenance, errors

    payload_b64 = dsse.get("payload")
    if not isinstance(payload_b64, str) or not payload_b64.strip():
        errors.append("dsseEnvelope sem campo 'payload' em Base64")
        return None, provenance, errors

    try:
        payload_bytes = base64.b64decode(payload_b64, validate=True)
    except Exception as exc:
        errors.append(f"dsseEnvelope.payload Base64 inválido: {exc}")
        return None, provenance, errors

    signatures = dsse.get("signatures")
    if not isinstance(signatures, list) or not signatures:
        errors.append("dsseEnvelope sem assinaturas em 'signatures'")
        return None, provenance, errors

    sig_b64 = signatures[0].get("sig") if isinstance(signatures[0], dict) else None
    if not isinstance(sig_b64, str) or not sig_b64.strip():
        errors.append("dsseEnvelope.signatures[0] sem campo 'sig'")
        return None, provenance, errors

    try:
        sig_bytes = base64.b64decode(sig_b64, validate=True)
    except Exception as exc:
        errors.append(f"Assinatura DSSE Base64 inválida: {exc}")
        return None, provenance, errors

    pae_bytes = dsse_pae(payload_type, payload_bytes)
    try:
        _verify_signature_with_cert(leaf_cert, sig_bytes, pae_bytes)
    except InvalidSignature:
        errors.append("Assinatura DSSE Sigstore INVÁLIDA (possível adulteração de conteúdo)")
    except Exception as exc:
        errors.append(f"Erro ao verificar assinatura DSSE: {exc}")

    # 5. Decodificação do in-toto Statement v1 e validação do predicado
    try:
        statement = loads_strict_json(payload_bytes.decode("utf-8"))
    except Exception as exc:
        errors.append(f"Statement in-toto JSON inválido no payload DSSE: {exc}")
        return None, provenance, errors

    if not isinstance(statement, dict):
        errors.append("Statement in-toto deve ser objeto JSON")
        return None, provenance, errors

    if statement.get("_type") != IN_TOTO_STATEMENT_TYPE:
        errors.append(
            f"Statement in-toto _type inválido: esperado '{IN_TOTO_STATEMENT_TYPE}', "
            f"encontrado {statement.get('_type')!r}"
        )

    expected_predicate_type = oidc_policy.get("predicate_type") or CONFORMANCE_PREDICATE_TYPE
    if statement.get("predicateType") != expected_predicate_type:
        errors.append(
            f"Statement in-toto predicateType inválido: esperado '{expected_predicate_type}', "
            f"encontrado {statement.get('predicateType')!r}"
        )

    predicate = statement.get("predicate")
    if not isinstance(predicate, dict):
        errors.append("Statement in-toto sem objeto 'predicate'")
        return None, provenance, errors

    # Validação de TTL do predicado
    pred_ts = predicate.get("generated_at_utc")
    try:
        pred_dt = parse_utc_iso(pred_ts)  # type: ignore[arg-type]
    except ValueError as exc:
        errors.append(f"Timestamp do predicado inválido: {exc}")
    else:
        pred_age = (reference_now - pred_dt).total_seconds()
        if pred_age > max_age_seconds:
            errors.append(f"Atestação expirada (idade={int(pred_age)}s > TTL={max_age_seconds}s)")
        if pred_age < -max_clock_skew_seconds:
            errors.append(
                f"Atestação com timestamp no futuro além do skew permitido "
                f"({int(-pred_age)}s > {max_clock_skew_seconds}s)"
            )

    # Vínculo estrito entre reivindicações OIDC do certificado e target do predicado
    target = predicate.get("target")
    if not isinstance(target, dict):
        errors.append("Predicado de conformidade sem objeto 'target'")
    else:
        if target.get("repository") != expected_repository:
            errors.append(
                f"target.repository do predicado ({target.get('repository')!r}) diverge do esperado "
                f"('{expected_repository}')"
            )
        if target.get("component") != expected_component:
            errors.append(
                f"target.component do predicado ({target.get('component')!r}) diverge do esperado "
                f"('{expected_component}')"
            )
        pred_sha = target.get("commit_sha")
        if oidc_sha and pred_sha != oidc_sha:
            errors.append(
                f"target.commit_sha do predicado ({pred_sha!r}) diverge do SHA OIDC do certificado "
                f"({oidc_sha!r})"
            )

    return predicate, provenance, errors


def generate_test_fulcio_ca() -> tuple[ec.EllipticCurvePrivateKey, x509.Certificate, str]:
    """Gera uma CA raiz Fulcio efêmera (ECDSA P-256) exclusivamente para testes unitários/integração."""
    ca_key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Arkhe Test Fulcio Root CA")])
    now = datetime.now(UTC)
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=30))
        .not_valid_after(now + timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(ca_key, hashes.SHA256())
    )
    ca_pem = ca_cert.public_bytes(serialization.Encoding.PEM).decode("utf-8")
    return ca_key, ca_cert, ca_pem


def build_sigstore_bundle_for_testing(
    predicate: dict[str, Any],
    *,
    ca_key: ec.EllipticCurvePrivateKey,
    ca_cert: x509.Certificate,
    repository: str,
    commit_sha: str,
    workflow_uri: str,
    source_ref: str = "refs/heads/main",
    oidc_issuer: str = DEFAULT_OIDC_ISSUER,
    runner_environment: str = "github-hosted",
    integrated_time_utc: str | None = None,
    cert_not_before_utc: datetime | None = None,
    cert_not_after_utc: datetime | None = None,
    include_tlog: bool = True,
    subject_name: str = "conformance_report.json",
    predicate_type: str = CONFORMANCE_PREDICATE_TYPE,
) -> dict[str, Any]:
    """Constrói um bundle Sigstore DSSE criptograficamente válido para testes determinísticos."""
    leaf_key = ec.generate_private_key(ec.SECP256R1())
    integrated_dt = (
        parse_utc_iso(integrated_time_utc)
        if integrated_time_utc
        else parse_utc_iso(predicate.get("generated_at_utc", utc_now_iso()))
    )
    not_before = cert_not_before_utc or (integrated_dt - timedelta(minutes=5))
    not_after = cert_not_after_utc or (integrated_dt + timedelta(minutes=10))

    builder = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([]))
        .issuer_name(ca_cert.subject)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after)
        .add_extension(
            x509.SubjectAlternativeName([x509.UniformResourceIdentifier(workflow_uri)]),
            critical=True,
        )
        .add_extension(
            x509.UnrecognizedExtension(OID_FULCIO_ISSUER_V2, _encode_der_utf8_string(oidc_issuer)),
            critical=False,
        )
        .add_extension(
            x509.UnrecognizedExtension(
                OID_FULCIO_BUILD_SIGNER_URI, _encode_der_utf8_string(workflow_uri)
            ),
            critical=False,
        )
        .add_extension(
            x509.UnrecognizedExtension(
                OID_FULCIO_RUNNER_ENVIRONMENT, _encode_der_utf8_string(runner_environment)
            ),
            critical=False,
        )
        .add_extension(
            x509.UnrecognizedExtension(
                OID_FULCIO_SOURCE_REPOSITORY_URI,
                _encode_der_utf8_string(f"https://github.com/{repository}"),
            ),
            critical=False,
        )
        .add_extension(
            x509.UnrecognizedExtension(
                OID_FULCIO_SOURCE_REPOSITORY_DIGEST, _encode_der_utf8_string(commit_sha)
            ),
            critical=False,
        )
        .add_extension(
            x509.UnrecognizedExtension(
                OID_FULCIO_SOURCE_REPOSITORY_REF, _encode_der_utf8_string(source_ref)
            ),
            critical=False,
        )
    )
    leaf_cert = builder.sign(ca_key, hashes.SHA256())
    leaf_der = leaf_cert.public_bytes(serialization.Encoding.DER)

    canonical_predicate = json.dumps(
        predicate, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    ).encode("utf-8")
    predicate_sha256 = hashlib.sha256(canonical_predicate).hexdigest()

    statement = {
        "_type": IN_TOTO_STATEMENT_TYPE,
        "subject": [
            {
                "name": subject_name,
                "digest": {"sha256": predicate_sha256},
            }
        ],
        "predicateType": predicate_type,
        "predicate": predicate,
    }
    payload_bytes = json.dumps(
        statement, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    ).encode("utf-8")
    pae = dsse_pae(DSSE_IN_TOTO_PAYLOAD_TYPE, payload_bytes)
    sig_bytes = leaf_key.sign(pae, ec.ECDSA(hashes.SHA256()))

    tlog_entries: list[dict[str, Any]] = []
    if include_tlog:
        tlog_entries.append(
            {
                "logIndex": "100001",
                "logId": {"keyId": base64.b64encode(b"rekor-test-log-id").decode("ascii")},
                "kindVersion": {"kind": "dsse", "version": "0.0.1"},
                "integratedTime": str(int(integrated_dt.timestamp())),
                "inclusionPromise": {
                    "signedEntryTimestamp": base64.b64encode(b"test-rekor-set").decode("ascii")
                },
                "inclusionProof": {
                    "logIndex": "100001",
                    "rootHash": base64.b64encode(hashlib.sha256(sig_bytes).digest()).decode(
                        "ascii"
                    ),
                    "treeSize": "100002",
                    "hashes": [],
                },
            }
        )

    return {
        "mediaType": SIGSTORE_BUNDLE_MEDIA_TYPE_V03,
        "verificationMaterial": {
            "certificate": {
                "rawBytes": base64.b64encode(leaf_der).decode("ascii"),
            },
            "tlogEntries": tlog_entries,
        },
        "dsseEnvelope": {
            "payloadType": DSSE_IN_TOTO_PAYLOAD_TYPE,
            "payload": base64.b64encode(payload_bytes).decode("ascii"),
            "signatures": [
                {
                    "sig": base64.b64encode(sig_bytes).decode("ascii"),
                }
            ],
        },
    }
