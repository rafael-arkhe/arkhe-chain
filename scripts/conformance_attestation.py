#!/usr/bin/env python3
"""Biblioteca canônica de atestação Ed25519 para conformidade humanóide Arkhe.

Implementa o envelope `humanoid-conformance-attestation/v1` com separação de domínio
criptográfico (`ARKHE:HUMANOID:CONFORMANCE:ATTESTATION:v1\\0`), verificação de assinatura
Ed25519 contra chaves públicas confiáveis de CI, validação de TTL e captura de metadados
do ambiente de execução.

Segurança: chaves privadas Ed25519 NUNCA devem ser armazenadas em arquivos versionados;
devem ser fornecidas exclusivamente por segredos isolados de CI (OIDC/KMS/Secrets).
"""

from __future__ import annotations

import base64
import json
import os
import platform
import re
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

ATTESTATION_SCHEMA_VERSION = "humanoid-conformance-attestation/v1"
ATTESTATION_TYPE = "signed_component_conformance_envelope"
SIGNING_DOMAIN_PREFIX = b"ARKHE:HUMANOID:CONFORMANCE:ATTESTATION:v1\0"
SUPPORTED_ALGORITHM = "Ed25519"
DEFAULT_MAX_ATTESTATION_AGE_SECONDS = 86_400  # 24 horas
DEFAULT_MAX_CLOCK_SKEW_SECONDS = 300  # 5 minutos

HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
ISO_UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")


def utc_now_iso() -> str:
    """Retorna o timestamp UTC atual no formato ISO-8601 (`YYYY-MM-DDTHH:MM:SSZ`)."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_utc_iso(value: str) -> datetime:
    """Converte timestamp ISO-8601 UTC para `datetime` com fuso UTC."""
    if not isinstance(value, str) or not ISO_UTC_RE.match(value):
        raise ValueError(f"Timestamp UTC inválido (esperado YYYY-MM-DDTHH:MM:SSZ): {value!r}")
    return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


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


def canonical_signing_bytes(unsigned_envelope: dict[str, Any]) -> bytes:
    """Serializa o envelope sem o campo `signature` em JSON canônico com prefixo de domínio."""
    clone = {k: v for k, v in unsigned_envelope.items() if k != "signature"}
    canonical_json = json.dumps(
        clone,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    return SIGNING_DOMAIN_PREFIX + canonical_json


def load_private_key_from_env(
    pem_env: str = "HUMANOID_CONFORMANCE_SIGNING_KEY_PEM",
    seed_hex_env: str = "HUMANOID_CONFORMANCE_SIGNING_KEY_SEED_HEX",
    key_file_env: str = "HUMANOID_CONFORMANCE_SIGNING_KEY_FILE",
) -> Ed25519PrivateKey:
    """Carrega chave privada Ed25519 exclusivamente de variáveis de ambiente ou arquivo isolado."""
    pem_raw = os.environ.get(pem_env, "").strip()
    if pem_raw:
        key = serialization.load_pem_private_key(pem_raw.encode("utf-8"), password=None)
        if not isinstance(key, Ed25519PrivateKey):
            raise TypeError(f"{pem_env} não contém uma chave privada Ed25519")
        return key

    seed_hex = os.environ.get(seed_hex_env, "").strip()
    if seed_hex:
        seed_bytes = bytes.fromhex(seed_hex)
        if len(seed_bytes) != 32:
            raise ValueError(f"{seed_hex_env} deve conter exatamente 32 bytes (64 hex chars)")
        return Ed25519PrivateKey.from_private_bytes(seed_bytes)

    key_file = os.environ.get(key_file_env, "").strip()
    if key_file:
        content = Path(key_file).read_bytes()
        if b"BEGIN" in content:
            key = serialization.load_pem_private_key(content, password=None)
            if not isinstance(key, Ed25519PrivateKey):
                raise TypeError(f"{key_file} não contém uma chave privada Ed25519")
            return key
        seed_bytes = bytes.fromhex(content.decode("utf-8").strip())
        if len(seed_bytes) != 32:
            raise ValueError(f"{key_file} deve conter PEM ou seed Ed25519 de 32 bytes")
        return Ed25519PrivateKey.from_private_bytes(seed_bytes)

    raise RuntimeError(
        "Chave privada Ed25519 ausente no ambiente. Configure "
        f"{pem_env}, {seed_hex_env} ou {key_file_env} via segredo isolado de CI."
    )


def public_key_to_hex(public_key: Ed25519PublicKey) -> str:
    """Exporta chave pública Ed25519 em hexadecimal (32 bytes / 64 chars)."""
    raw = public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return raw.hex()


def load_public_key(entry: dict[str, Any]) -> Ed25519PublicKey:
    """Carrega chave pública Ed25519 a partir de entrada do registro de chaves confiáveis."""
    if "public_key_hex" in entry and isinstance(entry["public_key_hex"], str):
        raw = bytes.fromhex(entry["public_key_hex"].strip())
        if len(raw) != 32:
            raise ValueError("public_key_hex deve conter exatamente 32 bytes")
        if raw == bytes(32):
            raise ValueError(
                "public_key_hex zerado (placeholder não provisionado) é rejeitado em modo fail-closed"
            )
        return Ed25519PublicKey.from_public_bytes(raw)
    if "public_key_pem" in entry and isinstance(entry["public_key_pem"], str):
        key = serialization.load_pem_public_key(entry["public_key_pem"].encode("utf-8"))
        if not isinstance(key, Ed25519PublicKey):
            raise TypeError("public_key_pem não é uma chave pública Ed25519")
        return key
    raise ValueError("Entrada de chave confiável sem 'public_key_hex' nem 'public_key_pem'")


def sign_conformance_report(
    payload: dict[str, Any],
    *,
    repository: str,
    commit_sha: str,
    key_id: str,
    private_key: Ed25519PrivateKey,
    generated_at_utc: str | None = None,
    runner_environment: dict[str, Any] | None = None,
    repository_url: str | None = None,
) -> dict[str, Any]:
    """Cria e assina um envelope `humanoid-conformance-attestation/v1` com Ed25519."""
    if not HEX40_RE.match(commit_sha):
        raise ValueError(f"commit_sha inválido: {commit_sha!r}")
    if not repository.strip():
        raise ValueError("repository deve ser não vazio")
    if not key_id.strip():
        raise ValueError("key_id deve ser não vazio")

    timestamp = generated_at_utc or utc_now_iso()
    parse_utc_iso(timestamp)

    envelope: dict[str, Any] = {
        "schema_version": ATTESTATION_SCHEMA_VERSION,
        "attestation_type": ATTESTATION_TYPE,
        "algorithm": SUPPORTED_ALGORITHM,
        "key_id": key_id,
        "repository": repository,
        "repository_url": repository_url or f"https://github.com/{repository}",
        "commit_sha": commit_sha,
        "generated_at_utc": timestamp,
        "runner_environment": runner_environment or collect_runner_environment(),
        "payload": payload,
    }
    signing_bytes = canonical_signing_bytes(envelope)
    sig_bytes = private_key.sign(signing_bytes)
    envelope["signature"] = base64.b64encode(sig_bytes).decode("ascii")
    return envelope


def verify_conformance_envelope(
    envelope: dict[str, Any],
    trusted_keys: dict[str, dict[str, Any]],
    *,
    expected_repository: str | None = None,
    expected_component: str | None = None,
    max_age_seconds: int = DEFAULT_MAX_ATTESTATION_AGE_SECONDS,
    now_utc: datetime | None = None,
    max_clock_skew_seconds: int = DEFAULT_MAX_CLOCK_SKEW_SECONDS,
) -> list[str]:
    """Valida estrutura, assinatura Ed25519, autorização da chave e TTL de um envelope.

    Retorna lista de erros de validação (vazia quando totalmente válido).
    """
    errors: list[str] = []
    if not isinstance(envelope, dict):
        return ["Envelope de atestação deve ser um objeto JSON"]

    if envelope.get("schema_version") != ATTESTATION_SCHEMA_VERSION:
        errors.append(
            f"Envelope sem schema_version assinado '{ATTESTATION_SCHEMA_VERSION}' "
            f"(encontrado {envelope.get('schema_version')!r}; relatórios não assinados são rejeitados)"
        )
        return errors

    if envelope.get("attestation_type") != ATTESTATION_TYPE:
        errors.append(f"attestation_type inválido: {envelope.get('attestation_type')!r}")

    if envelope.get("algorithm") != SUPPORTED_ALGORITHM:
        errors.append(
            f"Algoritmo de assinatura inválido: esperado '{SUPPORTED_ALGORITHM}', "
            f"encontrado {envelope.get('algorithm')!r}"
        )

    key_id = envelope.get("key_id")
    if not isinstance(key_id, str) or not key_id.strip():
        errors.append("Envelope sem campo 'key_id' válido")
        return errors

    repo = envelope.get("repository")
    repo_url = envelope.get("repository_url")
    commit_sha = envelope.get("commit_sha")
    if not isinstance(repo, str) or not repo.strip():
        errors.append("Envelope sem campo 'repository' válido")
    if not isinstance(repo_url, str) or not repo_url.startswith("https://"):
        errors.append(f"Envelope com repository_url inválido: {repo_url!r}")
    if not isinstance(commit_sha, str) or not HEX40_RE.match(commit_sha):
        errors.append(f"Envelope com commit_sha inválido: {commit_sha!r}")

    if expected_repository and repo != expected_repository:
        errors.append(
            f"Repositório divergente no envelope: esperado '{expected_repository}', encontrado {repo!r}"
        )

    runner_env = envelope.get("runner_environment")
    if not isinstance(runner_env, dict) or not runner_env.get("hardware_profile"):
        errors.append("Envelope sem metadados válidos em 'runner_environment'")

    # Validação de TTL / expiração
    gen_ts_raw = envelope.get("generated_at_utc")
    try:
        gen_dt = parse_utc_iso(gen_ts_raw)  # type: ignore[arg-type]
    except ValueError as exc:
        errors.append(f"Timestamp de atestação inválido: {exc}")
    else:
        reference_now = now_utc or datetime.now(timezone.utc)
        age_seconds = (reference_now - gen_dt).total_seconds()
        if age_seconds > max_age_seconds:
            errors.append(
                f"Atestação expirada (idade={int(age_seconds)}s > TTL={max_age_seconds}s)"
            )
        if age_seconds < -max_clock_skew_seconds:
            errors.append(
                f"Atestação com timestamp no futuro além do skew permitido "
                f"({int(-age_seconds)}s > {max_clock_skew_seconds}s)"
            )

    # Validação de payload interno vs cabeçalho do envelope
    payload = envelope.get("payload")
    if not isinstance(payload, dict):
        errors.append("Envelope sem objeto 'payload'")
    else:
        target = payload.get("target")
        if isinstance(target, dict):
            if target.get("commit_sha") != commit_sha:
                errors.append(
                    f"commit_sha do payload ({target.get('commit_sha')!r}) diverge do envelope ({commit_sha!r})"
                )
            if target.get("repository") != repo:
                errors.append(
                    f"repository do payload ({target.get('repository')!r}) diverge do envelope ({repo!r})"
                )
            if expected_component and target.get("component") != expected_component:
                errors.append(
                    f"component do payload esperado '{expected_component}', encontrado {target.get('component')!r}"
                )

    # Verificação de chave confiável e assinatura Ed25519
    key_entry = trusted_keys.get(key_id)
    if not isinstance(key_entry, dict):
        errors.append(f"Chave de assinatura não confiável ou desconhecida: '{key_id}'")
        return errors

    key_status = key_entry.get("status")
    if key_status is not None and key_status != "active":
        errors.append(
            f"Chave '{key_id}' não está ativa para verificação (status={key_status!r}; esperado 'active')"
        )

    allowed_repos = key_entry.get("repositories")
    if isinstance(allowed_repos, list) and repo not in allowed_repos:
        errors.append(f"Chave '{key_id}' não autorizada para o repositório '{repo}'")

    allowed_components = key_entry.get("components")
    if (
        expected_component
        and isinstance(allowed_components, list)
        and expected_component not in allowed_components
    ):
        errors.append(f"Chave '{key_id}' não autorizada para o componente '{expected_component}'")

    sig_b64 = envelope.get("signature")
    if not isinstance(sig_b64, str) or not sig_b64.strip():
        errors.append("Envelope sem assinatura Ed25519 em 'signature'")
        return errors

    try:
        sig_bytes = base64.b64decode(sig_b64, validate=True)
        if len(sig_bytes) != 64:
            raise ValueError(f"tamanho de assinatura inválido ({len(sig_bytes)} != 64 bytes)")
        pub_key = load_public_key(key_entry)
    except Exception as exc:
        errors.append(f"Assinatura ou chave pública malformada para '{key_id}': {exc}")
        return errors

    try:
        pub_key.verify(sig_bytes, canonical_signing_bytes(envelope))
    except InvalidSignature:
        errors.append(
            f"Assinatura Ed25519 INVÁLIDA para '{key_id}' (possível adulteração de conteúdo)"
        )

    return errors
