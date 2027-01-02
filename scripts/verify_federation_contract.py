#!/usr/bin/env python3
"""Verify canonical Protobuf contract parity and federation invariants across arkhe and arkhe-chain."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import re
import subprocess
import sys
import tomllib
import unicodedata
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, NoReturn

CANONICAL_CHAIN_REPO_URL = "https://github.com/rafael-arkhe/arkhe-chain"
CANONICAL_PROTO_CRATE_RELPATH = "integrations/arkhe-federation-proto"
CANONICAL_PROTO_CONTRACT_PATHS: tuple[str, ...] = (
    "integrations/arkhe-federation-proto/proto",
    "integrations/arkhe-federation-proto/src",
)
CANONICAL_PROTO_MANIFEST_PATHS: tuple[str, ...] = (
    "integrations/arkhe-federation-proto/Cargo.toml",
)
PIN_DRIFT_REASON_PROTO_CONTRACT = "proto_contract_pin_drift"
PIN_DRIFT_REASON_MANIFEST = "manifest_dependency_pin_drift"
CANONICAL_PROTO_RELPATH = (
    "integrations/arkhe-federation-proto/proto/arkhe/federation/v1/federation.proto"
)
CANONICAL_BUF_YAML_RELPATH = "integrations/arkhe-federation-proto/buf.yaml"
CANONICAL_OOD_HARNESS_CONTRACT_RELPATH = "deploy/federation/ood-eval-harness-contract.v1.json"
QUADRATIC_OOD_HARNESS_CONTRACT_CANDIDATES: tuple[str, ...] = (
    "deploy/federation/ood-eval-harness-contract.v1.json",
    "spec/ood-eval-harness-contract.v1.json",
)
CANONICAL_OOD_HARNESS_SOURCE_RELPATH = (
    "cognition/arkhe-runtime/arkhe_runtime/cognitive_candidate_pipeline.py"
)
FEDERATED_VECTOR_MIRRORS: tuple[tuple[str, str, str], ...] = (
    (
        "acal_conformance",
        "cognition/conformance/acal_conformance_vectors.v1.json",
        "tests/vectors/acal_conformance_v1.json",
    ),
    (
        "afir_mldsa65",
        "tests/vectors/afir_mldsa65_v1.json",
        "tests/vectors/afir_mldsa65_v1.json",
    ),
    (
        "aaca_conformance",
        "tests/vectors/aaca_conformance_v1.json",
        "tests/vectors/aaca_conformance_v1.json",
    ),
    (
        "akg_federated_conformance",
        "tests/vectors/akg_federated_conformance_v1.json",
        "tests/vectors/akg_federated_conformance_v1.json",
    ),
    (
        "akg_unified",
        "tests/vectors/akg_unified_v1.json",
        "tests/vectors/akg_unified_v1.json",
    ),
)
HARNESS_CONTRACT_SCHEMA_VERSION = "arkhe.f3.unified-ood-harness.v1"
HARNESS_CONTRACT_PROTOCOL_VERSION = "arkhe.f3.cognitive-runtime-integration.v1"
HARNESS_CONTRACT_RUNNER_ID = "arkhe-unified-ood-harness-v1"
REQUIRED_OOD_HARNESS_CONTRACT_FIELDS: tuple[str, ...] = (
    "schema_version",
    "protocol_version",
    "runner_id",
    "shared_across_domains",
    "domain_specific_plugins_allowed",
    "required_record_fields",
    "harness_code_hash",
    "contract_digest",
)
REQUIRED_OOD_HARNESS_RECORD_FIELDS: tuple[str, ...] = (
    "contract_version",
    "runner_id",
    "harness_code_hash",
    "domains_evaluated",
    "domain_harness_hashes",
    "plugins_enabled",
    "domain_scaffolding_overrides",
    "execution_digest",
)
DEFAULT_MIN_CANONICAL_PROTO_SHA = "99f5102a51da721f136adef7b4166fd79172885d"
HEX_SHA_RE = re.compile(r"\A[0-9a-fA-F]{7,40}\Z")
SHA256_HEX_RE = re.compile(r"\A[0-9a-f]{64}\Z")
PROTO_BREAKING_SCHEMA_VERSION = "arkhe-proto-breaking-v1"
BREAKING_OVERRIDE_LABEL = "contract-breaking-approved"

STRICT_JSON_REASON_INVALID_INPUT = "invalid_strict_json_input"
STRICT_JSON_REASON_INVALID_UTF8 = "invalid_jcs_utf8_string"
STRICT_JSON_REASON_NON_FINITE = "invalid_jcs_non_finite_number"
STRICT_JSON_REASON_DUPLICATE_KEY = "jcs_duplicate_key"
STRICT_JSON_REASON_NFC_KEY_COLLISION = "jcs_nfc_key_collision"
STRICT_JSON_REASON_NON_OBJECT_ROOT = "non_object_json_root"


class StrictJsonF01Error(ValueError):
    """Erro determinístico fail-closed para violações do parser JSON estrito AACA/F0.1."""

    def __init__(self, message: str, *, reason: str) -> None:
        super().__init__(message)
        self.reason = reason


def _reject_non_finite_json_constant(token: str) -> NoReturn:
    """Rejeita em modo fail-closed constantes JSON não-finitas (`NaN`, `Infinity`, `-Infinity`)."""
    raise StrictJsonF01Error(
        f"FAIL_CLOSED: constante JSON não-finita proibida pela disciplina AACA/F0.1: {token}",
        reason=STRICT_JSON_REASON_NON_FINITE,
    )


def _parse_strict_finite_float(token: str) -> float:
    """Converte literal numérico JSON em `float` O(1), rejeitando overflow IEEE-754 para não-finito."""
    value = float(token)
    if not math.isfinite(value):
        raise StrictJsonF01Error(
            "FAIL_CLOSED: literal numérico JSON não-finito (overflow IEEE-754) "
            f"proibido pela disciplina AACA/F0.1: {token!r}",
            reason=STRICT_JSON_REASON_NON_FINITE,
        )
    return value


def _validate_decoded_json_utf8_iterative(root: Any) -> None:
    """Valida iterativamente em O(N) que todas as strings decodificadas são UTF-8 válidas (sem surrogates)."""
    stack: list[Any] = [root]
    while stack:
        current = stack.pop()
        if isinstance(current, str):
            try:
                current.encode("utf-8", errors="strict")
            except UnicodeEncodeError as exc:
                raise StrictJsonF01Error(
                    "FAIL_CLOSED: string JSON decodificada com surrogate/UTF-8 inválido "
                    "proibida pela disciplina AACA/F0.1",
                    reason=STRICT_JSON_REASON_INVALID_UTF8,
                ) from exc
        elif isinstance(current, dict):
            stack.extend(current.values())
        elif isinstance(current, list):
            stack.extend(current)


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Rejeita em modo fail-closed chaves JSON duplicadas (incluindo colisões pós-NFC)."""
    result: dict[str, Any] = {}
    seen_nfc: set[str] = set()
    for key, value in pairs:
        try:
            key.encode("utf-8", errors="strict")
        except UnicodeEncodeError as exc:
            raise StrictJsonF01Error(
                "FAIL_CLOSED: chave JSON com UTF-8 inválido proibida pela disciplina AACA/F0.1",
                reason=STRICT_JSON_REASON_INVALID_UTF8,
            ) from exc
        nfc_key = unicodedata.normalize("NFC", key)
        if key in result:
            raise StrictJsonF01Error(
                f"FAIL_CLOSED: chave JSON duplicada proibida pela disciplina AACA/F0.1: {key!r}",
                reason=STRICT_JSON_REASON_DUPLICATE_KEY,
            )
        if nfc_key in seen_nfc:
            raise StrictJsonF01Error(
                "FAIL_CLOSED: colisão de chaves JSON após normalização NFC "
                f"proibida pela disciplina AACA/F0.1: {nfc_key!r}",
                reason=STRICT_JSON_REASON_NFC_KEY_COLLISION,
            )
        seen_nfc.add(nfc_key)
        result[key] = value
    return result


def loads_strict_json(
    raw_text: str,
    *,
    parse_float: Callable[[str], Any] | None = None,
) -> Any:
    """Desserializa JSON em modo estrito fail-closed (AACA/F0.1).

    Rejeita UTF-8 inválido, surrogates isolados decodificados (validação iterativa O(N)),
    constantes não-finitas (`NaN`, `Infinity`, `-Infinity`), overflow numérico IEEE-754
    (`parse_float` finito O(1)) e chaves duplicadas em objetos JSON (incluindo colisões
    após normalização NFC).
    """
    if not isinstance(raw_text, str):
        raise StrictJsonF01Error(
            f"FAIL_CLOSED: entrada JSON estrita AACA/F0.1 deve ser str, obtido {type(raw_text).__name__}",
            reason=STRICT_JSON_REASON_INVALID_INPUT,
        )
    try:
        raw_text.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise StrictJsonF01Error(
            "FAIL_CLOSED: entrada JSON com UTF-8 inválido proibida pela disciplina AACA/F0.1",
            reason=STRICT_JSON_REASON_INVALID_UTF8,
        ) from exc

    if parse_float is None:
        effective_parse_float: Callable[[str], Any] = _parse_strict_finite_float
    else:

        def _checked_custom_parse_float(token: str) -> Any:
            value = parse_float(token)
            is_finite_fn = getattr(value, "is_finite", None)
            if isinstance(value, float) and not math.isfinite(value):
                raise StrictJsonF01Error(
                    "FAIL_CLOSED: literal numérico JSON não-finito proibido pela disciplina AACA/F0.1: "
                    f"{token!r}",
                    reason=STRICT_JSON_REASON_NON_FINITE,
                )
            if callable(is_finite_fn) and not is_finite_fn():
                raise StrictJsonF01Error(
                    "FAIL_CLOSED: literal numérico JSON não-finito proibido pela disciplina AACA/F0.1: "
                    f"{token!r}",
                    reason=STRICT_JSON_REASON_NON_FINITE,
                )
            return value

        effective_parse_float = _checked_custom_parse_float

    parsed = json.loads(
        raw_text,
        parse_constant=_reject_non_finite_json_constant,
        object_pairs_hook=_reject_duplicate_json_keys,
        parse_float=effective_parse_float,
    )
    _validate_decoded_json_utf8_iterative(parsed)
    return parsed


def loads_strict_json_object(
    raw_text: str,
    *,
    context: str = "JSON",
    parse_float: Callable[[str], Any] | None = None,
) -> dict[str, Any]:
    """Desserializa um objeto JSON em modo estrito fail-closed (AACA/F0.1).

    Rejeita UTF-8 inválido, surrogates isolados decodificados, `NaN`/`Infinity`,
    overflow numérico IEEE-754, chaves duplicadas (inclusive colisões pós-NFC)
    e payloads cuja raiz não seja um objeto JSON (`dict`).
    """
    parsed = loads_strict_json(raw_text, parse_float=parse_float)
    if not isinstance(parsed, dict):
        raise StrictJsonF01Error(
            f"FAIL_CLOSED: {context} deve conter um objeto JSON",
            reason=STRICT_JSON_REASON_NON_OBJECT_ROOT,
        )
    return parsed


def is_non_degenerate_sha256_hex(value: Any) -> bool:
    """Valida digest SHA-256 hexadecimal minúsculo de 64 caracteres não degenerado.

    Rejeita valores fora de `\\A[0-9a-f]{64}\\Z` (incluindo espaços e `\\n`/`\\r`)
    e digests compostos por um único caractere repetido (`len(set(value)) <= 1`,
    como `'0' * 64`, `'a' * 64` e `'f' * 64`).
    """
    if not isinstance(value, str) or SHA256_HEX_RE.fullmatch(value) is None:
        return False
    return len(set(value)) > 1


def validate_strict_repo_relative_path(raw_path: Any, repo_root: Path) -> tuple[bool, str]:
    """Valida caminho estrito relativo à raiz do repositório em modo fail-closed.

    Rejeita strings vazias, whitespace inicial/final (`raw != raw.strip()`),
    quebras de linha (`\\n`/`\\r`), caminhos absolutos, separador `\\\\`, `..`
    e qualquer resolução que escape de `repo_root`.

    Retorna `(True, raw_path)` quando válido ou `(False, reason)` em caso de rejeição.
    """
    if not isinstance(raw_path, str) or not raw_path.strip():
        return False, "empty"
    if raw_path != raw_path.strip() or "\n" in raw_path or "\r" in raw_path:
        return False, "whitespace_or_newline"
    if "\\" in raw_path or raw_path.startswith("/") or ":" in raw_path.split("/", 1)[0]:
        return False, "path_traversal"

    rel = Path(raw_path)
    if rel.is_absolute() or ".." in rel.parts:
        return False, "path_traversal"

    resolved_root = repo_root.resolve()
    candidate = (resolved_root / rel).resolve()
    if not candidate.is_relative_to(resolved_root):
        return False, "path_traversal"

    return True, raw_path


def canonicalize_nfc_jcs(value: Any) -> str:
    """Serializa valor JSON em forma canônica `UTF-8 -> NFC -> RFC 8785 (JCS)` (stdlib-only)."""
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError(
                f"FAIL_CLOSED: float não-finito proibido em JSON canônico AACA/F0.1: {value!r}"
            )
        if value == 0.0:
            return "0"
        if value.is_integer() and abs(value) < 1e21:
            return str(int(value))
        return repr(value)
    if isinstance(value, str):
        try:
            value.encode("utf-8", errors="strict")
        except UnicodeEncodeError as exc:
            raise ValueError(
                "FAIL_CLOSED: string com UTF-8 inválido proibida em JSON canônico AACA/F0.1"
            ) from exc
        return json.dumps(unicodedata.normalize("NFC", value), ensure_ascii=False, allow_nan=False)
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(canonicalize_nfc_jcs(item) for item in value) + "]"
    if isinstance(value, Mapping):
        normalized: dict[str, Any] = {}
        for k, v in value.items():
            if not isinstance(k, str):
                raise TypeError(f"Chave de objeto JCS deve ser str, obtido {type(k).__name__}")
            try:
                k.encode("utf-8", errors="strict")
            except UnicodeEncodeError as exc:
                raise ValueError(
                    "FAIL_CLOSED: chave com UTF-8 inválido proibida em JSON canônico AACA/F0.1"
                ) from exc
            nk = unicodedata.normalize("NFC", k)
            if nk in normalized:
                raise ValueError(f"FAIL_CLOSED: chave JSON duplicada após normalização NFC: {nk!r}")
            normalized[nk] = v
        sorted_keys = sorted(normalized, key=lambda key: key.encode("utf-16-be"))
        members = [
            f"{json.dumps(k, ensure_ascii=False, allow_nan=False)}:{canonicalize_nfc_jcs(normalized[k])}"
            for k in sorted_keys
        ]
        return "{" + ",".join(members) + "}"
    raise TypeError(f"Tipo não suportado em serialização NFC/JCS: {type(value).__name__}")


def canonicalize_nfc_jcs_bytes(payload: Any) -> bytes:
    """Serializa payload em bytes UTF-8 canônicos `UTF-8 -> NFC -> RFC 8785 (JCS)`."""
    return canonicalize_nfc_jcs(payload).encode("utf-8")


def sha256_nfc_jcs_json(payload: Any, *, prefix_0x: bool = False) -> str:
    """Calcula SHA-256 hexadecimal do JSON canônico AACA/F0.1 (`UTF-8 -> NFC -> RFC 8785 JCS`)."""
    digest = hashlib.sha256(canonicalize_nfc_jcs_bytes(payload)).hexdigest()
    return f"0x{digest}" if prefix_0x else digest


def _canonical_json_bytes(payload: object) -> bytes:
    """Serializa payload em JSON canônico `UTF-8 -> NFC -> RFC 8785 (JCS)` para cálculo de digest SHA-256."""
    return canonicalize_nfc_jcs_bytes(payload)


@dataclass(frozen=True)
class HarnessContractParity:
    """Regra de paridade fail-closed do contrato de harness único de avaliação OOD entre repositórios."""

    schema_version: str = HARNESS_CONTRACT_SCHEMA_VERSION
    protocol_version: str = HARNESS_CONTRACT_PROTOCOL_VERSION
    runner_id: str = HARNESS_CONTRACT_RUNNER_ID
    required_fields: tuple[str, ...] = REQUIRED_OOD_HARNESS_CONTRACT_FIELDS
    required_record_fields: tuple[str, ...] = REQUIRED_OOD_HARNESS_RECORD_FIELDS
    shared_across_domains: bool = True
    domain_specific_plugins_allowed: bool = False
    manifest_relpath: str = CANONICAL_OOD_HARNESS_CONTRACT_RELPATH
    peer_manifest_candidates: tuple[str, ...] = QUADRATIC_OOD_HARNESS_CONTRACT_CANDIDATES
    source_relpath: str = CANONICAL_OOD_HARNESS_SOURCE_RELPATH

    def __post_init__(self) -> None:
        if not self.schema_version.strip():
            raise ValueError("HarnessContractParity exige schema_version não vazio")
        if not self.protocol_version.strip():
            raise ValueError("HarnessContractParity exige protocol_version não vazio")
        if not self.runner_id.strip():
            raise ValueError("HarnessContractParity exige runner_id não vazio")
        if not self.required_fields:
            raise ValueError("HarnessContractParity exige required_fields não vazio")
        if not self.required_record_fields:
            raise ValueError("HarnessContractParity exige required_record_fields não vazio")

    def canonical_harness_code_hash(self) -> str:
        """Retorna o digest SHA-256 canônico idêntico ao `UnifiedOodHarnessRunner.canonical_default()`."""
        spec = {
            "contract_version": self.schema_version,
            "protocol_version": self.protocol_version,
            "runner_id": self.runner_id,
            "shared_across_domains": self.shared_across_domains,
            "domain_specific_plugins_allowed": self.domain_specific_plugins_allowed,
        }
        return hashlib.sha256(_canonical_json_bytes(spec)).hexdigest()

    def compute_contract_digest(self, payload: Mapping[str, object]) -> str:
        """Calcula o digest SHA-256 determinístico do manifesto de contrato (excluindo `contract_digest`)."""
        filtered = {key: value for key, value in payload.items() if key != "contract_digest"}
        return hashlib.sha256(_canonical_json_bytes(filtered)).hexdigest()

    def canonical_manifest_payload(self) -> dict[str, object]:
        """Gera o documento JSON canônico do contrato de harness único de avaliação OOD."""
        base: dict[str, object] = {
            "schema_version": self.schema_version,
            "protocol_version": self.protocol_version,
            "runner_id": self.runner_id,
            "shared_across_domains": self.shared_across_domains,
            "domain_specific_plugins_allowed": self.domain_specific_plugins_allowed,
            "required_record_fields": list(self.required_record_fields),
            "harness_code_hash": self.canonical_harness_code_hash(),
        }
        base["contract_digest"] = self.compute_contract_digest(base)
        return base

    def validate_contract_document(self, doc: object, *, label: str) -> list[str]:
        """Valida schema, campos obrigatórios, invariantes e digests de um documento de contrato."""
        errors: list[str] = []
        if not isinstance(doc, Mapping):
            return [f"[{label}] contrato de harness OOD deve ser um objeto JSON válido"]

        expected_keys = set(self.required_fields)
        actual_keys = set(doc.keys())
        missing = sorted(expected_keys - actual_keys)
        if missing:
            errors.append(
                f"[{label}] campo(s) obrigatório(s) ausente(s) no contrato de harness OOD: "
                f"{', '.join(missing)}"
            )
        unknown = sorted(actual_keys - expected_keys)
        if unknown:
            errors.append(
                f"[{label}] campo(s) desconhecido(s) no contrato de harness OOD: "
                f"{', '.join(unknown)}"
            )

        schema_ver = doc.get("schema_version")
        if schema_ver != self.schema_version:
            errors.append(
                f"[{label}] schema_version divergente no contrato de harness OOD: "
                f"esperado {self.schema_version!r}, obtido {schema_ver!r}"
            )

        proto_ver = doc.get("protocol_version")
        if proto_ver != self.protocol_version:
            errors.append(
                f"[{label}] protocol_version divergente no contrato de harness OOD: "
                f"esperado {self.protocol_version!r}, obtido {proto_ver!r}"
            )

        runner_id = doc.get("runner_id")
        if runner_id != self.runner_id:
            errors.append(
                f"[{label}] runner_id divergente no contrato de harness OOD: "
                f"esperado {self.runner_id!r}, obtido {runner_id!r}"
            )

        shared = doc.get("shared_across_domains")
        if not isinstance(shared, bool) or shared is not self.shared_across_domains:
            errors.append(
                f"[{label}] shared_across_domains inválido no contrato de harness OOD: "
                f"esperado {self.shared_across_domains!r}, obtido {shared!r}"
            )

        plugins_allowed = doc.get("domain_specific_plugins_allowed")
        if (
            not isinstance(plugins_allowed, bool)
            or plugins_allowed is not self.domain_specific_plugins_allowed
        ):
            errors.append(
                f"[{label}] domain_specific_plugins_allowed inválido no contrato de harness OOD: "
                f"esperado {self.domain_specific_plugins_allowed!r}, obtido {plugins_allowed!r}"
            )

        rec_fields = doc.get("required_record_fields")
        if not isinstance(rec_fields, list) or not all(
            isinstance(item, str) for item in rec_fields
        ):
            errors.append(
                f"[{label}] required_record_fields deve ser uma lista de strings no contrato de harness OOD"
            )
        else:
            if len(rec_fields) != len(set(rec_fields)):
                errors.append(
                    f"[{label}] required_record_fields contém campos duplicados no contrato de harness OOD"
                )
            expected_record_set = set(self.required_record_fields)
            actual_record_set = set(rec_fields)
            missing_rec = sorted(expected_record_set - actual_record_set)
            extra_rec = sorted(actual_record_set - expected_record_set)
            if missing_rec:
                errors.append(
                    f"[{label}] required_record_fields omite campo(s) obrigatório(s): "
                    f"{', '.join(missing_rec)}"
                )
            if extra_rec:
                errors.append(
                    f"[{label}] required_record_fields contém campo(s) divergente(s): "
                    f"{', '.join(extra_rec)}"
                )

        expected_code_hash = self.canonical_harness_code_hash()
        code_hash = doc.get("harness_code_hash")
        if not isinstance(code_hash, str) or not SHA256_HEX_RE.fullmatch(code_hash):
            errors.append(
                f"[{label}] harness_code_hash deve ser SHA-256 hexadecimal minúsculo de 64 caracteres "
                f"(obtido {code_hash!r})"
            )
        elif code_hash != expected_code_hash:
            errors.append(
                f"[{label}] harness_code_hash divergente no contrato de harness OOD: "
                f"esperado {expected_code_hash}, obtido {code_hash}"
            )

        contract_digest = doc.get("contract_digest")
        if not isinstance(contract_digest, str) or not SHA256_HEX_RE.fullmatch(contract_digest):
            errors.append(
                f"[{label}] contract_digest deve ser SHA-256 hexadecimal minúsculo de 64 caracteres "
                f"(obtido {contract_digest!r})"
            )
        else:
            computed_digest = self.compute_contract_digest(doc)
            if contract_digest != computed_digest:
                errors.append(
                    f"[{label}] contract_digest adulterado ou divergente no contrato de harness OOD: "
                    f"esperado {computed_digest}, obtido {contract_digest}"
                )

        return errors

    def validate_source_alignment(
        self,
        source_content: str,
        manifest_doc: Mapping[str, object],
        *,
        label: str,
    ) -> list[str]:
        """Valida alinhamento entre o código-fonte canônico do harness OOD e o manifesto federado."""
        errors: list[str] = []
        schema_ver = manifest_doc.get("schema_version")
        proto_ver = manifest_doc.get("protocol_version")
        runner_id = manifest_doc.get("runner_id")

        if (
            isinstance(schema_ver, str)
            and f'UNIFIED_OOD_HARNESS_CONTRACT_VERSION = "{schema_ver}"' not in source_content
        ):
            errors.append(
                f"[{label}] UNIFIED_OOD_HARNESS_CONTRACT_VERSION diverge do manifesto "
                f"(esperado {schema_ver!r})"
            )

        if (
            isinstance(proto_ver, str)
            and f'COGNITIVE_RUNTIME_INTEGRATION_VERSION = "{proto_ver}"' not in source_content
        ):
            errors.append(
                f"[{label}] COGNITIVE_RUNTIME_INTEGRATION_VERSION diverge do manifesto "
                f"(esperado {proto_ver!r})"
            )

        if isinstance(runner_id, str) and f'"{runner_id}"' not in source_content:
            errors.append(
                f"[{label}] runner_id {runner_id!r} não encontrado no código-fonte canônico do harness OOD"
            )

        record_match = re.search(
            r"class\s+OodHarnessExecutionRecord\b.*?(?=\n@dataclass|\nclass\s+|\Z)",
            source_content,
            flags=re.DOTALL,
        )
        if not record_match:
            errors.append(
                f"[{label}] classe obrigatória OodHarnessExecutionRecord ausente no código-fonte canônico"
            )
        else:
            record_block = record_match.group(0)
            for field_name in self.required_record_fields:
                if not re.search(
                    rf"^\s+{re.escape(field_name)}\s*:", record_block, flags=re.MULTILINE
                ):
                    errors.append(
                        f"[{label}] campo obrigatório '{field_name}' ausente em OodHarnessExecutionRecord"
                    )

        return errors

    def _load_manifest_file(
        self, path: Path, *, label: str
    ) -> tuple[dict[str, object] | None, list[str]]:
        if not path.is_file():
            return None, [f"[{label}] manifesto do contrato de harness OOD ausente: {path}"]
        try:
            raw = loads_strict_json_object(path.read_text(encoding="utf-8"), context=label)
        except (OSError, UnicodeDecodeError, ValueError) as exc:
            return None, [
                f"[{label}] falha ao ler/decodificar JSON do contrato de harness OOD ({path}): {exc}"
            ]
        return raw, []

    def _discover_peer_manifest(self, quadratic_dir: Path) -> Path | None:
        for relpath in self.peer_manifest_candidates:
            candidate = quadratic_dir / relpath
            if candidate.is_file():
                return candidate
        return None

    def _compare_contract_docs(
        self,
        canonical_doc: Mapping[str, object],
        peer_doc: Mapping[str, object],
        *,
        peer_label: str,
    ) -> list[str]:
        errors: list[str] = []
        for field_name in self.required_fields:
            if canonical_doc.get(field_name) != peer_doc.get(field_name):
                errors.append(
                    f"[{peer_label}] paridade violada para '{field_name}': "
                    f"arkhe-chain={canonical_doc.get(field_name)!r}, "
                    f"{peer_label}={peer_doc.get(field_name)!r}"
                )
        return errors

    def verify_vector_mirrors(
        self,
        chain_dir: Path,
        quadratic_dir: Path,
    ) -> tuple[list[str], dict[str, dict[str, object]]]:
        """Valida paridade SHA-256 byte a byte dos catálogos federados entre arkhe-chain e quadratic-agi."""
        errors: list[str] = []
        mirrors_report: dict[str, dict[str, object]] = {}

        for domain, chain_rel, quad_rel in FEDERATED_VECTOR_MIRRORS:
            chain_path = chain_dir / chain_rel
            quad_path = quadratic_dir / quad_rel
            chain_exists = chain_path.is_file()
            quad_exists = quad_path.is_file()
            if not chain_exists and not quad_exists:
                continue

            if not chain_exists:
                errors.append(
                    f"[{domain}] catálogo federado ausente em arkhe-chain: {chain_rel} "
                    f"(espelho presente em quadratic-agi/{quad_rel})"
                )
                mirrors_report[domain] = {
                    "match": False,
                    "chain_path": chain_rel,
                    "quadratic_path": quad_rel,
                    "chain_sha256": None,
                    "quadratic_sha256": hashlib.sha256(quad_path.read_bytes()).hexdigest(),
                }
                continue

            if not quad_exists:
                errors.append(
                    f"[{domain}] catálogo federado ausente em quadratic-agi: {quad_rel} "
                    f"(canônico presente em arkhe-chain/{chain_rel})"
                )
                mirrors_report[domain] = {
                    "match": False,
                    "chain_path": chain_rel,
                    "quadratic_path": quad_rel,
                    "chain_sha256": hashlib.sha256(chain_path.read_bytes()).hexdigest(),
                    "quadratic_sha256": None,
                }
                continue

            chain_sha = hashlib.sha256(chain_path.read_bytes()).hexdigest()
            quad_sha = hashlib.sha256(quad_path.read_bytes()).hexdigest()
            matched = chain_sha == quad_sha
            mirrors_report[domain] = {
                "match": matched,
                "chain_path": chain_rel,
                "quadratic_path": quad_rel,
                "chain_sha256": chain_sha,
                "quadratic_sha256": quad_sha,
            }
            if not matched:
                errors.append(
                    f"[{domain}] divergência SHA-256 no espelho federado: "
                    f"arkhe-chain/{chain_rel}={chain_sha} != "
                    f"quadratic-agi/{quad_rel}={quad_sha}"
                )

        return errors, mirrors_report

    def verify(
        self,
        chain_dir: Path,
        *,
        quadratic_dir: Path | None = None,
        federated_manifest_path: Path | None = None,
        require_peer_manifest: bool = False,
    ) -> tuple[list[str], dict[str, object]]:
        """Executa a checagem de paridade fail-closed entre `arkhe-chain` e `quadratic-agi`/manifesto federado."""
        resolved_chain = chain_dir.resolve()
        chain_manifest_path = resolved_chain / self.manifest_relpath
        errors: list[str] = []
        parity_targets: list[str] = ["arkhe-chain"]
        parity_mode = "federated_manifest"

        chain_doc, load_errors = self._load_manifest_file(
            chain_manifest_path,
            label=f"arkhe-chain/{self.manifest_relpath}",
        )
        errors.extend(load_errors)
        if chain_doc is not None:
            errors.extend(
                self.validate_contract_document(
                    chain_doc,
                    label=f"arkhe-chain/{self.manifest_relpath}",
                )
            )
            source_path = resolved_chain / self.source_relpath
            if source_path.is_file():
                errors.extend(
                    self.validate_source_alignment(
                        source_path.read_text(encoding="utf-8"),
                        chain_doc,
                        label=f"arkhe-chain/{self.source_relpath}",
                    )
                )

        peer_targets: list[tuple[str, Path]] = []
        vector_mirror_report: dict[str, dict[str, object]] = {}
        if quadratic_dir is not None:
            resolved_quad = quadratic_dir.resolve()
            discovered_peer = self._discover_peer_manifest(resolved_quad)
            if discovered_peer is not None:
                rel_label = discovered_peer.relative_to(resolved_quad).as_posix()
                peer_targets.append((f"quadratic-agi/{rel_label}", discovered_peer))
                parity_mode = "cross_repo"
            elif require_peer_manifest:
                expected_peer = resolved_quad / self.peer_manifest_candidates[0]
                errors.append(
                    f"[quadratic-agi] manifesto obrigatório do contrato de harness OOD ausente: {expected_peer}"
                )
            mirror_errors, vector_mirror_report = self.verify_vector_mirrors(
                resolved_chain,
                resolved_quad,
            )
            errors.extend(mirror_errors)

        if federated_manifest_path is not None:
            resolved_fed = federated_manifest_path.resolve()
            peer_targets.append((f"federated-manifest:{resolved_fed}", resolved_fed))
            if parity_mode != "cross_repo":
                parity_mode = "federated_manifest"

        for peer_label, peer_path in peer_targets:
            parity_targets.append(peer_label)
            peer_doc, peer_load_errors = self._load_manifest_file(peer_path, label=peer_label)
            errors.extend(peer_load_errors)
            if peer_doc is not None:
                errors.extend(self.validate_contract_document(peer_doc, label=peer_label))
                if chain_doc is not None:
                    errors.extend(
                        self._compare_contract_docs(chain_doc, peer_doc, peer_label=peer_label)
                    )

        report: dict[str, object] = {
            "status": "ok" if not errors else "failed",
            "schema_version": self.schema_version,
            "protocol_version": self.protocol_version,
            "runner_id": self.runner_id,
            "manifest_path": str(chain_manifest_path),
            "harness_code_hash": (
                chain_doc.get("harness_code_hash")
                if chain_doc is not None
                else self.canonical_harness_code_hash()
            ),
            "contract_digest": (
                chain_doc.get("contract_digest") if chain_doc is not None else None
            ),
            "required_fields_count": len(self.required_fields),
            "required_record_fields_count": len(self.required_record_fields),
            "parity_mode": parity_mode,
            "parity_targets": parity_targets,
        }
        if vector_mirror_report:
            report["vector_mirror_parity"] = vector_mirror_report
        return errors, report


@dataclass(frozen=True)
class FederationProtoConsumer:
    """Consumidor esperado do crate `arkhe-federation-proto` em um repositório satélite."""

    repo: str
    manifest_relpath: str

    @property
    def label(self) -> str:
        return f"{self.repo}/{self.manifest_relpath}"


DEFAULT_FEDERATION_PROTO_CONSUMERS: tuple[FederationProtoConsumer, ...] = (
    FederationProtoConsumer(
        repo="arkhe",
        manifest_relpath="safe-core-monorepo/crates/arkhe-federation-services/Cargo.toml",
    ),
    FederationProtoConsumer(
        repo="quadratic-agi",
        manifest_relpath="arkhe/crates/integration-tests/Cargo.toml",
    ),
    FederationProtoConsumer(
        repo="quadratic-agi",
        manifest_relpath="arkhe-jules/crates/arkhe-jules-daemon/Cargo.toml",
    ),
)


def resolve_canonical_proto_sha(
    chain_dir: Path,
    fallback_sha: str = DEFAULT_MIN_CANONICAL_PROTO_SHA,
    *,
    paths: tuple[str, ...] | None = None,
) -> str:
    """Resolve o commit canônico mais recente para `paths` (ou `integrations/arkhe-federation-proto`) em `arkhe-chain`."""
    target_paths = paths if paths else (CANONICAL_PROTO_CRATE_RELPATH,)
    try:
        proc = subprocess.run(
            [
                "git",
                "-C",
                str(chain_dir),
                "log",
                "-n",
                "1",
                "--format=%H",
                "--",
                *target_paths,
            ],
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError:
        return fallback_sha.lower()

    if proc.returncode == 0:
        candidate = proc.stdout.strip().lower()
        if HEX_SHA_RE.fullmatch(candidate):
            return candidate
    return fallback_sha.lower()


@dataclass(frozen=True)
class FederationProtoPinPolicy:
    """Contrato de política para convergência cross-repo de pins de `arkhe-federation-proto`."""

    expected_repo_url: str = CANONICAL_CHAIN_REPO_URL
    min_canonical_sha: str = DEFAULT_MIN_CANONICAL_PROTO_SHA
    consumers: tuple[FederationProtoConsumer, ...] = DEFAULT_FEDERATION_PROTO_CONSUMERS
    proto_contract_paths: tuple[str, ...] = CANONICAL_PROTO_CONTRACT_PATHS
    manifest_paths: tuple[str, ...] = CANONICAL_PROTO_MANIFEST_PATHS
    min_proto_contract_sha: str | None = None
    min_manifest_sha: str | None = None
    strict_manifest_pins: bool = True

    def __post_init__(self) -> None:
        if not HEX_SHA_RE.fullmatch(self.min_canonical_sha):
            raise ValueError(
                f"invalid min_canonical_sha in FederationProtoPinPolicy: {self.min_canonical_sha!r}"
            )
        if self.min_proto_contract_sha is not None and not HEX_SHA_RE.fullmatch(
            self.min_proto_contract_sha
        ):
            raise ValueError(
                "invalid min_proto_contract_sha in FederationProtoPinPolicy: "
                f"{self.min_proto_contract_sha!r}"
            )
        if self.min_manifest_sha is not None and not HEX_SHA_RE.fullmatch(self.min_manifest_sha):
            raise ValueError(
                f"invalid min_manifest_sha in FederationProtoPinPolicy: {self.min_manifest_sha!r}"
            )
        if not self.consumers:
            raise ValueError("FederationProtoPinPolicy requires at least one expected consumer")
        if not self.proto_contract_paths:
            raise ValueError("FederationProtoPinPolicy requires at least one proto_contract_paths entry")
        if not self.manifest_paths:
            raise ValueError("FederationProtoPinPolicy requires at least one manifest_paths entry")

    @property
    def effective_min_proto_contract_sha(self) -> str:
        return (self.min_proto_contract_sha or self.min_canonical_sha).lower()

    @property
    def effective_min_manifest_sha(self) -> str:
        return (self.min_manifest_sha or self.min_canonical_sha).lower()

    @classmethod
    def for_chain_repo(
        cls,
        chain_dir: Path,
        *,
        min_canonical_sha: str | None = None,
        consumers: tuple[FederationProtoConsumer, ...] = DEFAULT_FEDERATION_PROTO_CONSUMERS,
        proto_contract_paths: tuple[str, ...] = CANONICAL_PROTO_CONTRACT_PATHS,
        manifest_paths: tuple[str, ...] = CANONICAL_PROTO_MANIFEST_PATHS,
        strict_manifest_pins: bool = True,
    ) -> FederationProtoPinPolicy:
        if min_canonical_sha is not None:
            resolved_sha = min_canonical_sha.strip().lower()
            resolved_contract_sha = resolved_sha
            resolved_manifest_sha = resolved_sha
        else:
            resolved_sha = resolve_canonical_proto_sha(
                chain_dir,
                paths=(*proto_contract_paths, *manifest_paths),
            )
            resolved_contract_sha = resolve_canonical_proto_sha(
                chain_dir,
                fallback_sha=resolved_sha,
                paths=proto_contract_paths,
            )
            resolved_manifest_sha = resolve_canonical_proto_sha(
                chain_dir,
                fallback_sha=resolved_sha,
                paths=manifest_paths,
            )
        return cls(
            expected_repo_url=CANONICAL_CHAIN_REPO_URL,
            min_canonical_sha=resolved_sha,
            consumers=consumers,
            proto_contract_paths=proto_contract_paths,
            manifest_paths=manifest_paths,
            min_proto_contract_sha=resolved_contract_sha,
            min_manifest_sha=resolved_manifest_sha,
            strict_manifest_pins=strict_manifest_pins,
        )

    def consumers_for_repo(self, repo: str) -> tuple[FederationProtoConsumer, ...]:
        return tuple(consumer for consumer in self.consumers if consumer.repo == repo)


REQUIRED_MESSAGES = [
    "message AcalEpistemicAttestation",
    "message AuthorityToken",
    "message CommitCertificate",
    "message WorkloadIdentityBinding",
    "message WorkIntent",
    "message CognitiveProposal",
    "message FormalVerdict",
    "message EvidenceEnvelope",
    "message ExecutionReceipt",
    "message RegionalHubIdentity",
    "message CrossValidationAttestation",
    "message CoherenceReport",
    "message NetworkQuarantineOrder",
    "message QuarantineAck",
    "message CorrelatedAuditRecord",
    "message EffectVector",
    "message EmergentInvariantVerdict",
]

REQUIRED_WORKLOAD_IDENTITY_BINDING_FIELDS = [
    "string workload_id = 1;",
    "bytes binary_sha256 = 2;",
    "bytes trusted_base_manifest_digest = 3;",
    "string compiler_version = 4;",
]

REQUIRED_WORKLOAD_IDENTITY_BINDING_MESSAGES: tuple[str, ...] = (
    "CommitCertificate",
    "CrossValidationAttestation",
)

REQUIRED_ACAL_ATTESTATION_FIELDS = [
    "string tau_label = 1;",
    "string provenance = 2;",
    "bool ablation_integrity_ok = 3;",
    "uint64 calibration_error_e6 = 4;",
    "bytes attestation_digest = 5;",
]

REQUIRED_OOD_HOLD_STATE_VARIANTS: dict[str, int] = {
    "OOD_HOLD_STATE_UNSPECIFIED": 0,
    "OOD_HOLD_STATE_NOMINAL": 1,
    "OOD_HOLD_STATE_OOD_HOLD": 2,
    "OOD_HOLD_STATE_QUARANTINED": 3,
}

REQUIRED_OOD_HOLD_STATE_MESSAGES: tuple[str, ...] = (
    "CoherenceReport",
    "NetworkQuarantineOrder",
    "QuarantineAck",
)

FORBIDDEN_FREE_TEXT_HOLD_FIELD_RE = re.compile(
    r"\bstring\s+(ood_hold_state|hold_state|health_status)\s*=\s*\d+\s*;"
)

REQUIRED_SERVICES = [
    "service CognitionService",
    "service FormalVerificationService",
    "service EvidenceAnchorService",
    "service RuntimeOrchestrationService",
    "service FederationQuarantineService",
]


def _strip_proto_line_comments(content: str) -> str:
    return "\n".join(line.split("//", 1)[0] for line in content.splitlines())


def _strip_proto_comments(content: str) -> str:
    """Remove comentários `//` e `/* ... */` preservando quebras de linha."""
    out: list[str] = []
    i = 0
    n = len(content)
    in_string = False
    quote_char = ""
    while i < n:
        ch = content[i]
        if in_string:
            if ch == "\\" and i + 1 < n:
                out.append(content[i : i + 2])
                i += 2
                continue
            if ch == quote_char:
                in_string = False
            out.append(ch)
            i += 1
            continue
        if ch in ('"', "'"):
            in_string = True
            quote_char = ch
            out.append(ch)
            i += 1
            continue
        if content[i : i + 2] == "//":
            while i < n and content[i] != "\n":
                i += 1
            continue
        if content[i : i + 2] == "/*":
            i += 2
            while i + 1 < n and content[i : i + 2] != "*/":
                if content[i] == "\n":
                    out.append("\n")
                i += 1
            i += 2
            continue
        out.append(ch)
        i += 1
    return "".join(out)


@dataclass(frozen=True)
class ProtoBreakingDiff:
    """Divergência incompatível detectada entre o schema Protobuf base e o atual."""

    code: str
    symbol: str
    detail: str

    def to_dict(self) -> dict[str, str]:
        return {
            "code": self.code,
            "symbol": self.symbol,
            "detail": self.detail,
        }


@dataclass(frozen=True)
class ProtoField:
    """Definição estrutural de campo Protobuf para checagem WIRE_JSON."""

    name: str
    field_type: str
    label: str
    number: int


@dataclass(frozen=True)
class ProtoRpc:
    """Definição estrutural de método RPC Protobuf."""

    name: str
    request_type: str
    response_type: str
    client_streaming: bool = False
    server_streaming: bool = False


@dataclass(frozen=True)
class ProtoSchema:
    """Representação estrutural canônica de um arquivo `.proto`."""

    package: str
    messages: dict[str, dict[int, ProtoField]]
    enums: dict[str, dict[int, str]]
    services: dict[str, dict[str, ProtoRpc]]


_PROTO_PACKAGE_RE = re.compile(r"\A\s*package\s+([A-Za-z0-9_.]+)\s*;\s*\Z")
_PROTO_BLOCK_HEADER_RE = re.compile(
    r"\A(message|enum|service|oneof)\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{\Z"
)
_PROTO_ENUM_VALUE_RE = re.compile(r"\A([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(-?\d+)\s*(?:\[[^\]]*\])?\s*;\Z")
_PROTO_MAP_FIELD_RE = re.compile(
    r"\A(map\s*<\s*[^,>]+\s*,\s*[^>]+\s*>)\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(\d+)\s*(?:\[[^\]]*\])?\s*;\Z"
)
_PROTO_FIELD_RE = re.compile(
    r"\A(?:(repeated|optional|required)\s+)?([A-Za-z0-9_.]+)\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(\d+)\s*(?:\[[^\]]*\])?\s*;\Z"
)
_PROTO_RPC_RE = re.compile(
    r"\Arpc\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(\s*(stream\s+)?([A-Za-z0-9_.]+)\s*\)\s*"
    r"returns\s*\(\s*(stream\s+)?([A-Za-z0-9_.]+)\s*\)\s*(?:;|\{.*)\Z"
)


def parse_proto_schema(content: str) -> ProtoSchema:
    """Analisa um arquivo `.proto` em sua estrutura de pacotes, mensagens, enums e serviços."""
    cleaned = _strip_proto_comments(content)
    package = ""
    messages: dict[str, dict[int, ProtoField]] = {}
    enums: dict[str, dict[int, str]] = {}
    services: dict[str, dict[str, ProtoRpc]] = {}

    # Pilha de escopos: (kind, qualified_name)
    scope_stack: list[tuple[str, str]] = []

    def _current_message() -> str | None:
        for kind, qname in reversed(scope_stack):
            if kind == "message":
                return qname
            if kind != "oneof":
                return None
        return None

    def _enclosing_prefix() -> str:
        parts = [qname.split(".")[-1] for kind, qname in scope_stack if kind == "message"]
        return ".".join(parts)

    # Normaliza delimitadores `{` e `}` em linhas separadas para suportar declarações inline.
    normalized_lines: list[str] = []
    for raw_line in cleaned.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        # Se a linha contém `{` seguido de conteúdo (ex: `message Foo { int32 a = 1; }`), separa.
        buf = ""
        for ch in line:
            if ch == "{":
                buf += "{"
                normalized_lines.append(buf.strip())
                buf = ""
            elif ch == "}":
                if buf.strip():
                    normalized_lines.append(buf.strip())
                    buf = ""
                normalized_lines.append("}")
            else:
                buf += ch
        if buf.strip():
            normalized_lines.append(buf.strip())

    for line in normalized_lines:
        if line == "}":
            if scope_stack:
                scope_stack.pop()
            continue

        if not scope_stack:
            pkg_match = _PROTO_PACKAGE_RE.fullmatch(line)
            if pkg_match:
                package = pkg_match.group(1)
                continue

        block_match = _PROTO_BLOCK_HEADER_RE.fullmatch(line)
        if block_match:
            kind, name = block_match.group(1), block_match.group(2)
            if kind == "message":
                prefix = _enclosing_prefix()
                qname = f"{prefix}.{name}" if prefix else name
                messages.setdefault(qname, {})
                scope_stack.append(("message", qname))
            elif kind == "enum":
                prefix = _enclosing_prefix()
                qname = f"{prefix}.{name}" if prefix else name
                enums.setdefault(qname, {})
                scope_stack.append(("enum", qname))
            elif kind == "service":
                services.setdefault(name, {})
                scope_stack.append(("service", name))
            elif kind == "oneof":
                scope_stack.append(("oneof", name))
            continue

        if not scope_stack:
            continue

        current_kind, current_name = scope_stack[-1]
        if current_kind == "enum":
            if line.startswith(("option ", "reserved ")):
                continue
            enum_match = _PROTO_ENUM_VALUE_RE.fullmatch(line)
            if enum_match:
                variant_name, number_str = enum_match.group(1), enum_match.group(2)
                enums[current_name][int(number_str)] = variant_name
            continue

        if current_kind == "service":
            if line.startswith("option "):
                continue
            rpc_match = _PROTO_RPC_RE.fullmatch(line)
            if rpc_match:
                rpc_name = rpc_match.group(1)
                services[current_name][rpc_name] = ProtoRpc(
                    name=rpc_name,
                    request_type=rpc_match.group(3),
                    response_type=rpc_match.group(5),
                    client_streaming=bool(rpc_match.group(2)),
                    server_streaming=bool(rpc_match.group(4)),
                )
            continue

        msg_name = _current_message()
        if msg_name is not None:
            if line.startswith(("option ", "reserved ", "extensions ")):
                continue
            map_match = _PROTO_MAP_FIELD_RE.fullmatch(line)
            if map_match:
                raw_type = re.sub(r"\s+", "", map_match.group(1))
                field_name = map_match.group(2)
                number = int(map_match.group(3))
                messages[msg_name][number] = ProtoField(
                    name=field_name,
                    field_type=raw_type,
                    label="",
                    number=number,
                )
                continue
            field_match = _PROTO_FIELD_RE.fullmatch(line)
            if field_match:
                label = field_match.group(1) or ""
                field_type = field_match.group(2)
                field_name = field_match.group(3)
                number = int(field_match.group(4))
                messages[msg_name][number] = ProtoField(
                    name=field_name,
                    field_type=field_type,
                    label=label,
                    number=number,
                )

    return ProtoSchema(
        package=package,
        messages=messages,
        enums=enums,
        services=services,
    )


def diff_proto_compatibility(base_proto: str, head_proto: str) -> list[ProtoBreakingDiff]:
    """Compara dois schemas `.proto` (base vs head) sob regras WIRE_JSON fail-closed."""
    base = parse_proto_schema(base_proto)
    head = parse_proto_schema(head_proto)
    diffs: list[ProtoBreakingDiff] = []

    if base.package != head.package:
        diffs.append(
            ProtoBreakingDiff(
                code="PROTO_PACKAGE_CHANGED",
                symbol=base.package or "<empty>",
                detail=f"package Protobuf alterado: base={base.package!r} head={head.package!r}",
            )
        )

    for enum_name, base_variants in sorted(base.enums.items()):
        head_variants = head.enums.get(enum_name)
        if head_variants is None:
            diffs.append(
                ProtoBreakingDiff(
                    code="PROTO_ENUM_REMOVED",
                    symbol=enum_name,
                    detail=f"enum removido: {enum_name}",
                )
            )
            continue
        head_by_name = {vname: num for num, vname in head_variants.items()}
        for num, vname in sorted(base_variants.items()):
            if vname in head_by_name:
                if head_by_name[vname] != num:
                    diffs.append(
                        ProtoBreakingDiff(
                            code="PROTO_ENUM_VALUE_NUMBER_CHANGED",
                            symbol=f"{enum_name}.{vname}",
                            detail=(
                                f"tag numérico do enum {enum_name}.{vname} alterado: "
                                f"base={num} head={head_by_name[vname]}"
                            ),
                        )
                    )
            elif num in head_variants:
                diffs.append(
                    ProtoBreakingDiff(
                        code="PROTO_ENUM_VALUE_NAME_CHANGED",
                        symbol=f"{enum_name}.{vname}",
                        detail=(
                            f"nome da variante #{num} em {enum_name} alterado: "
                            f"base={vname} head={head_variants[num]}"
                        ),
                    )
                )
            else:
                diffs.append(
                    ProtoBreakingDiff(
                        code="PROTO_ENUM_VALUE_REMOVED",
                        symbol=f"{enum_name}.{vname}",
                        detail=f"variante de enum removida: {enum_name}.{vname} = {num}",
                    )
                )

    for msg_name, base_fields in sorted(base.messages.items()):
        head_fields = head.messages.get(msg_name)
        if head_fields is None:
            diffs.append(
                ProtoBreakingDiff(
                    code="PROTO_MESSAGE_REMOVED",
                    symbol=msg_name,
                    detail=f"mensagem removida: {msg_name}",
                )
            )
            continue
        head_by_name = {f.name: f for f in head_fields.values()}
        for num, base_field in sorted(base_fields.items()):
            same_name_head = head_by_name.get(base_field.name)
            if same_name_head is not None and same_name_head.number != num:
                diffs.append(
                    ProtoBreakingDiff(
                        code="PROTO_FIELD_TAG_CHANGED",
                        symbol=f"{msg_name}.{base_field.name}",
                        detail=(
                            f"número de tag alterado em {msg_name}.{base_field.name}: "
                            f"base={num} head={same_name_head.number}"
                        ),
                    )
                )
                continue
            head_field = head_fields.get(num)
            if head_field is None:
                diffs.append(
                    ProtoBreakingDiff(
                        code="PROTO_FIELD_REMOVED",
                        symbol=f"{msg_name}.{base_field.name}",
                        detail=f"campo removido em {msg_name}: {base_field.name} = {num}",
                    )
                )
                continue
            if head_field.name != base_field.name:
                diffs.append(
                    ProtoBreakingDiff(
                        code="PROTO_FIELD_NAME_CHANGED",
                        symbol=f"{msg_name}.{base_field.name}",
                        detail=(
                            f"nome do campo tag #{num} em {msg_name} alterado (quebra JSON): "
                            f"base={base_field.name} head={head_field.name}"
                        ),
                    )
                )
            if (
                head_field.field_type != base_field.field_type
                or head_field.label != base_field.label
            ):
                base_desc = f"{base_field.label} {base_field.field_type}".strip()
                head_desc = f"{head_field.label} {head_field.field_type}".strip()
                diffs.append(
                    ProtoBreakingDiff(
                        code="PROTO_FIELD_TYPE_CHANGED",
                        symbol=f"{msg_name}.{base_field.name}",
                        detail=(
                            f"tipo/cardinalidade do campo {msg_name}.{base_field.name} (#{num}) alterado: "
                            f"base={base_desc!r} head={head_desc!r}"
                        ),
                    )
                )

    for svc_name, base_rpcs in sorted(base.services.items()):
        head_rpcs = head.services.get(svc_name)
        if head_rpcs is None:
            diffs.append(
                ProtoBreakingDiff(
                    code="PROTO_SERVICE_REMOVED",
                    symbol=svc_name,
                    detail=f"serviço gRPC removido: {svc_name}",
                )
            )
            continue
        for rpc_name, base_rpc in sorted(base_rpcs.items()):
            head_rpc = head_rpcs.get(rpc_name)
            if head_rpc is None:
                diffs.append(
                    ProtoBreakingDiff(
                        code="PROTO_RPC_REMOVED",
                        symbol=f"{svc_name}.{rpc_name}",
                        detail=f"RPC removido em {svc_name}: {rpc_name}",
                    )
                )
                continue
            if head_rpc != base_rpc:
                diffs.append(
                    ProtoBreakingDiff(
                        code="PROTO_RPC_SIGNATURE_CHANGED",
                        symbol=f"{svc_name}.{rpc_name}",
                        detail=(
                            f"assinatura RPC alterada em {svc_name}.{rpc_name}: "
                            f"base=({base_rpc.request_type} -> {base_rpc.response_type}, "
                            f"stream={base_rpc.client_streaming}/{base_rpc.server_streaming}) "
                            f"head=({head_rpc.request_type} -> {head_rpc.response_type}, "
                            f"stream={head_rpc.client_streaming}/{head_rpc.server_streaming})"
                        ),
                    )
                )

    diffs.sort(key=lambda item: (item.symbol, item.code))
    return diffs


def check_proto_breaking_against_ref(
    chain_dir: Path,
    base_ref: str,
    *,
    allow_breaking: bool = False,
) -> tuple[int, dict[str, object]]:
    """Compara `federation.proto` atual contra `<base_ref>` via git sob regras WIRE_JSON."""
    resolved_chain = chain_dir.resolve()
    head_proto_path = resolved_chain / CANONICAL_PROTO_RELPATH
    buf_yaml_path = resolved_chain / CANONICAL_BUF_YAML_RELPATH

    if not head_proto_path.is_file():
        diff = ProtoBreakingDiff(
            code="PROTO_FILE_MISSING",
            symbol=CANONICAL_PROTO_RELPATH,
            detail=f"arquivo Protobuf canônico ausente: {head_proto_path}",
        )
        return 1, {
            "schema_version": PROTO_BREAKING_SCHEMA_VERSION,
            "status": "breaking_rejected",
            "base_ref": base_ref,
            "allow_breaking": allow_breaking,
            "buf_yaml_present": buf_yaml_path.is_file(),
            "breaking_changes": [diff.to_dict()],
        }

    if _git_rev_parse_commit(resolved_chain, base_ref) is None:
        diff = ProtoBreakingDiff(
            code="PROTO_INVALID_BASE_REF",
            symbol=base_ref,
            detail=f"base_ref inválido ou inacessível no git em {resolved_chain}: '{base_ref}'",
        )
        return 1, {
            "schema_version": PROTO_BREAKING_SCHEMA_VERSION,
            "status": "breaking_rejected",
            "base_ref": base_ref,
            "allow_breaking": allow_breaking,
            "buf_yaml_present": buf_yaml_path.is_file(),
            "breaking_changes": [diff.to_dict()],
        }

    show_proc = subprocess.run(
        ["git", "-C", str(resolved_chain), "show", f"{base_ref}:{CANONICAL_PROTO_RELPATH}"],
        capture_output=True,
        text=True,
        check=False,
    )
    if show_proc.returncode != 0:
        diff = ProtoBreakingDiff(
            code="PROTO_INVALID_BASE_REF",
            symbol=f"{base_ref}:{CANONICAL_PROTO_RELPATH}",
            detail=f"falha ao ler {base_ref}:{CANONICAL_PROTO_RELPATH}: {show_proc.stderr.strip()}",
        )
        return 1, {
            "schema_version": PROTO_BREAKING_SCHEMA_VERSION,
            "status": "breaking_rejected",
            "base_ref": base_ref,
            "allow_breaking": allow_breaking,
            "buf_yaml_present": buf_yaml_path.is_file(),
            "breaking_changes": [diff.to_dict()],
        }

    base_content = show_proc.stdout
    head_content = head_proto_path.read_text(encoding="utf-8")
    diffs = diff_proto_compatibility(base_content, head_content)

    if not diffs:
        status = "ok"
        rc = 0
    elif allow_breaking:
        status = "breaking_allowed"
        rc = 0
    else:
        status = "breaking_rejected"
        rc = 1

    return rc, {
        "schema_version": PROTO_BREAKING_SCHEMA_VERSION,
        "status": status,
        "base_ref": base_ref,
        "allow_breaking": allow_breaking,
        "buf_yaml_present": buf_yaml_path.is_file(),
        "proto_sha256": sha256_file(head_proto_path),
        "breaking_changes": [item.to_dict() for item in diffs],
    }


def validate_workload_identity_binding_contract(proto_content: str) -> list[str]:
    """Valida em modo fail-closed a definição e o vínculo obrigatório de `WorkloadIdentityBinding` nas provas L9."""
    errors: list[str] = []
    stripped = _strip_proto_line_comments(proto_content)

    binding_matches = re.findall(
        r"\bmessage\s+WorkloadIdentityBinding\s*\{([^}]*)\}",
        stripped,
        flags=re.DOTALL,
    )
    if not binding_matches:
        errors.append(
            "missing required canonical message 'message WorkloadIdentityBinding' in federation.proto"
        )
    elif len(binding_matches) > 1:
        errors.append("duplicate 'message WorkloadIdentityBinding' definition in federation.proto")
    else:
        binding_body = binding_matches[0]
        for field in REQUIRED_WORKLOAD_IDENTITY_BINDING_FIELDS:
            if field not in binding_body:
                errors.append(
                    f"missing required WorkloadIdentityBinding field '{field}' in federation.proto"
                )

    for msg_name in REQUIRED_WORKLOAD_IDENTITY_BINDING_MESSAGES:
        msg_match = re.search(
            rf"\bmessage\s+{re.escape(msg_name)}\s*\{{([^}}]*)\}}",
            stripped,
            flags=re.DOTALL,
        )
        if not msg_match:
            errors.append(
                f"missing required message '{msg_name}' for WorkloadIdentityBinding in federation.proto"
            )
            continue
        if not re.search(
            r"\bWorkloadIdentityBinding\s+workload_identity\s*=\s*\d+\s*;",
            msg_match.group(1),
        ):
            errors.append(
                f"message '{msg_name}' must embed required field "
                "'WorkloadIdentityBinding workload_identity' in federation.proto"
            )

    return errors


def validate_ood_hold_state_contract(
    proto_content: str,
    lib_rs_content: str | None = None,
) -> list[str]:
    """Valida em modo fail-closed a definição e propagação canônica de `enum OodHoldState`."""
    errors: list[str] = []
    stripped = _strip_proto_line_comments(proto_content)

    enum_matches = re.findall(r"\benum\s+OodHoldState\s*\{([^}]*)\}", stripped, flags=re.DOTALL)
    if not enum_matches:
        errors.append("missing required canonical enum 'enum OodHoldState' in federation.proto")
    elif len(enum_matches) > 1:
        errors.append("duplicate 'enum OodHoldState' definition in federation.proto")
    else:
        parsed_variants: dict[str, int] = {}
        for line in enum_matches[0].splitlines():
            line = line.strip()
            if not line:
                continue
            m = re.match(r"^([A-Z0-9_]+)\s*=\s*(\d+)\s*;$", line)
            if not m:
                errors.append(f"unrecognized entry in enum OodHoldState: '{line}'")
                continue
            name, tag_str = m.group(1), m.group(2)
            if name in parsed_variants:
                errors.append(f"duplicate variant '{name}' in enum OodHoldState")
            parsed_variants[name] = int(tag_str)

        for expected_name, expected_tag in REQUIRED_OOD_HOLD_STATE_VARIANTS.items():
            if expected_name not in parsed_variants:
                errors.append(
                    f"missing required OodHoldState variant '{expected_name} = {expected_tag};' in federation.proto"
                )
            elif parsed_variants[expected_name] != expected_tag:
                errors.append(
                    f"divergent OodHoldState variant tag for '{expected_name}': "
                    f"expected {expected_tag}, got {parsed_variants[expected_name]}"
                )
        for found_name in sorted(set(parsed_variants) - set(REQUIRED_OOD_HOLD_STATE_VARIANTS)):
            errors.append(f"unexpected divergent variant '{found_name}' in enum OodHoldState")

    for forbidden in FORBIDDEN_FREE_TEXT_HOLD_FIELD_RE.finditer(stripped):
        errors.append(
            f"free-text status field 'string {forbidden.group(1)}' is forbidden; "
            "use canonical 'OodHoldState ood_hold_state'"
        )

    for msg_name in REQUIRED_OOD_HOLD_STATE_MESSAGES:
        msg_match = re.search(
            rf"\bmessage\s+{re.escape(msg_name)}\s*\{{([^}}]*)\}}",
            stripped,
            flags=re.DOTALL,
        )
        if not msg_match:
            errors.append(
                f"missing required message '{msg_name}' for OodHoldState propagation in federation.proto"
            )
            continue
        if not re.search(r"\bOodHoldState\s+ood_hold_state\s*=\s*\d+\s*;", msg_match.group(1)):
            errors.append(
                f"message '{msg_name}' must embed typed field 'OodHoldState ood_hold_state' in federation.proto"
            )

    if lib_rs_content is not None:
        pb_start = re.search(r"pub\s+use\s+pb::\{", lib_rs_content)
        reexport_block = ""
        if pb_start is not None:
            depth = 1
            idx = pb_start.end()
            while idx < len(lib_rs_content) and depth > 0:
                ch = lib_rs_content[idx]
                if ch == "{":
                    depth += 1
                elif ch == "}":
                    depth -= 1
                idx += 1
            if depth == 0:
                reexport_block = lib_rs_content[pb_start.end() : idx - 1]
        if not reexport_block or not re.search(r"\bOodHoldState\b", reexport_block):
            errors.append(
                "OodHoldState must be re-exported from pb in integrations/arkhe-federation-proto/src/lib.rs"
            )

    return errors


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _normalize_repo_url(url: str) -> str:
    normalized = url.strip().rstrip("/")
    if normalized.endswith(".git"):
        normalized = normalized[:-4]
    return normalized


def _is_git_repo(repo_dir: Path) -> bool:
    try:
        proc = subprocess.run(
            ["git", "-C", str(repo_dir), "rev-parse", "--is-inside-work-tree"],
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError:
        return False
    return proc.returncode == 0 and proc.stdout.strip() == "true"


def _git_rev_parse_commit(repo_dir: Path, rev: str) -> str | None:
    try:
        proc = subprocess.run(
            ["git", "-C", str(repo_dir), "rev-parse", "--verify", f"{rev}^{{commit}}"],
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError:
        return None
    if proc.returncode != 0:
        return None
    resolved = proc.stdout.strip().lower()
    return resolved if HEX_SHA_RE.fullmatch(resolved) else None


def _git_is_ancestor(repo_dir: Path, ancestor_sha: str, descendant_sha: str) -> bool:
    try:
        proc = subprocess.run(
            [
                "git",
                "-C",
                str(repo_dir),
                "merge-base",
                "--is-ancestor",
                ancestor_sha,
                descendant_sha,
            ],
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError:
        return False
    return proc.returncode == 0


def _shas_equivalent_without_git(sha_a: str, sha_b: str) -> bool:
    a = sha_a.lower()
    b = sha_b.lower()
    if a == b:
        return True
    shorter, longer = (a, b) if len(a) <= len(b) else (b, a)
    return len(shorter) >= 7 and longer.startswith(shorter)


def extract_federation_proto_deps(cargo_toml: Path) -> list[tuple[str, object]]:
    """Extrai todas as declarações de `arkhe-federation-proto` em seções de dependências do Cargo.toml."""
    parsed = tomllib.loads(cargo_toml.read_text(encoding="utf-8"))
    found: list[tuple[str, object]] = []

    for section in ("dependencies", "dev-dependencies", "build-dependencies"):
        table = parsed.get(section)
        if isinstance(table, dict) and "arkhe-federation-proto" in table:
            found.append((section, table["arkhe-federation-proto"]))

    workspace = parsed.get("workspace")
    if isinstance(workspace, dict):
        ws_deps = workspace.get("dependencies")
        if isinstance(ws_deps, dict) and "arkhe-federation-proto" in ws_deps:
            found.append(("workspace.dependencies", ws_deps["arkhe-federation-proto"]))

    targets = parsed.get("target")
    if isinstance(targets, dict):
        for target_cfg, target_table in targets.items():
            if not isinstance(target_table, dict):
                continue
            for section in ("dependencies", "dev-dependencies", "build-dependencies"):
                deps = target_table.get(section)
                if isinstance(deps, dict) and "arkhe-federation-proto" in deps:
                    found.append((f"target.{target_cfg}.{section}", deps["arkhe-federation-proto"]))

    return found


_WORKSPACE_CONFLICTING_DEP_KEYS: tuple[str, ...] = (
    "git",
    "rev",
    "branch",
    "tag",
    "path",
    "version",
)


def _resolve_workspace_federation_proto_dep(
    *,
    manifest_path: Path,
    repo_name: str,
    repo_root: Path,
    section: str,
    spec: dict[str, Any],
    dep_id: str,
) -> tuple[dict[str, Any] | None, str | None, str | None]:
    """Resolve `arkhe-federation-proto = { workspace = true }` em modo fail-closed.

    Sobe a partir do diretório do manifesto até a raiz do repositório (`repo_root`) em busca
    do `Cargo.toml` mais próximo que declare `[workspace]`, extrai `[workspace.dependencies]`
    e rejeita herança inválida, ausente, aninhada ou conflitante.
    """
    workspace_flag = spec.get("workspace")
    if workspace_flag is not True:
        return (
            None,
            None,
            f"arkhe-federation-proto has invalid workspace inheritance in {dep_id}: {spec!r}",
        )

    if section == "workspace.dependencies":
        return (
            None,
            None,
            f"arkhe-federation-proto cannot inherit workspace = true inside [workspace.dependencies] in {dep_id}",
        )

    conflicting_keys = [key for key in _WORKSPACE_CONFLICTING_DEP_KEYS if key in spec]
    if conflicting_keys:
        return (
            None,
            None,
            f"arkhe-federation-proto cannot combine workspace = true with explicit keys "
            f"{conflicting_keys} in {dep_id}: {spec!r}",
        )

    resolved_repo_root = repo_root.resolve()
    resolved_manifest = manifest_path.resolve()
    try:
        resolved_manifest.relative_to(resolved_repo_root)
    except ValueError:
        return (
            None,
            None,
            f"manifest {manifest_path} escapes repository root {repo_root} while resolving {dep_id}",
        )

    current_dir = resolved_manifest.parent
    while True:
        candidate = current_dir / "Cargo.toml"
        if candidate.is_file():
            try:
                parsed = tomllib.loads(candidate.read_text(encoding="utf-8"))
            except Exception as exc:
                return (
                    None,
                    None,
                    f"invalid TOML in enclosing workspace manifest {candidate} while resolving {dep_id}: {exc}",
                )

            workspace_table = parsed.get("workspace")
            if isinstance(workspace_table, dict):
                rel_ws = candidate.relative_to(resolved_repo_root).as_posix()
                ws_label = f"{repo_name}/{rel_ws}[workspace.dependencies]"
                ws_deps = workspace_table.get("dependencies")
                if not isinstance(ws_deps, dict) or "arkhe-federation-proto" not in ws_deps:
                    return (
                        None,
                        None,
                        f"arkhe-federation-proto workspace inheritance failed in {dep_id}: "
                        f"missing from {ws_label} ([workspace.dependencies].arkhe-federation-proto)",
                    )
                ws_spec = ws_deps["arkhe-federation-proto"]
                if not isinstance(ws_spec, dict) or "workspace" in ws_spec:
                    return (
                        None,
                        None,
                        f"arkhe-federation-proto in {ws_label} (inherited by {dep_id}) "
                        f"must be an explicit git dependency table: {ws_spec!r}",
                    )
                return ws_spec, ws_label, None

        if current_dir == resolved_repo_root or current_dir.parent == current_dir:
            break
        current_dir = current_dir.parent

    return (
        None,
        None,
        f"arkhe-federation-proto workspace inheritance failed in {dep_id}: "
        f"no enclosing workspace Cargo.toml with [workspace] was found under {repo_root}",
    )


def validate_federation_proto_pins(
    repo_dirs: Mapping[str, Path],
    policy: FederationProtoPinPolicy,
    chain_dir: Path,
    *,
    warnings_out: list[str] | None = None,
) -> tuple[list[str], dict[str, str]]:
    """Valida convergência cross-repo e paridade de SHA canônico de `arkhe-federation-proto`."""
    errors: list[str] = []
    observed_pins: dict[str, str] = {}
    expected_url = _normalize_repo_url(policy.expected_repo_url)

    chain_is_git = _is_git_repo(chain_dir)
    canonical_full_sha = (
        _git_rev_parse_commit(chain_dir, policy.min_canonical_sha) if chain_is_git else None
    )
    contract_full_sha = (
        _git_rev_parse_commit(chain_dir, policy.effective_min_proto_contract_sha)
        if chain_is_git
        else None
    )
    manifest_full_sha = (
        _git_rev_parse_commit(chain_dir, policy.effective_min_manifest_sha)
        if chain_is_git
        else None
    )
    contract_sha = contract_full_sha or policy.effective_min_proto_contract_sha
    manifest_sha = manifest_full_sha or policy.effective_min_manifest_sha

    for consumer in policy.consumers:
        repo_root = repo_dirs.get(consumer.repo)
        if repo_root is None:
            continue

        manifest_path = repo_root / consumer.manifest_relpath
        if not manifest_path.is_file():
            errors.append(f"missing {consumer.label} Cargo.toml: {manifest_path}")
            continue

        try:
            deps = extract_federation_proto_deps(manifest_path)
        except Exception as exc:
            errors.append(f"invalid TOML in {consumer.label} ({manifest_path}): {exc}")
            continue

        if not deps:
            errors.append(
                f"arkhe-federation-proto dependency missing from {consumer.label} ({manifest_path})"
            )
            continue

        for section, spec in deps:
            dep_id = f"{consumer.label}[{section}]"
            if not isinstance(spec, dict):
                errors.append(
                    f"arkhe-federation-proto must be an inline/table git dependency in {dep_id}: {spec!r}"
                )
                continue

            resolved_spec: dict[str, Any] = spec
            spec_origin = dep_id
            if "workspace" in spec:
                ws_spec, ws_label, ws_error = _resolve_workspace_federation_proto_dep(
                    manifest_path=manifest_path,
                    repo_name=consumer.repo,
                    repo_root=repo_root,
                    section=section,
                    spec=spec,
                    dep_id=dep_id,
                )
                if ws_error is not None or ws_spec is None:
                    errors.append(
                        ws_error
                        or f"failed to resolve workspace inheritance for arkhe-federation-proto in {dep_id}"
                    )
                    continue
                resolved_spec = ws_spec
                if ws_label is not None:
                    spec_origin = f"{dep_id} (via {ws_label})"

            git_url = resolved_spec.get("git")
            if not isinstance(git_url, str) or _normalize_repo_url(git_url) != expected_url:
                errors.append(
                    f"arkhe-federation-proto must point to {policy.expected_repo_url} in {spec_origin}: {resolved_spec!r}"
                )

            raw_rev = resolved_spec.get("rev")
            if not isinstance(raw_rev, str) or not HEX_SHA_RE.fullmatch(raw_rev.strip()):
                errors.append(
                    f"arkhe-federation-proto must pin an explicit git commit SHA in {spec_origin}: {resolved_spec!r}"
                )
                continue

            pin_rev = raw_rev.strip().lower()
            resolved_pin = pin_rev
            if chain_is_git and canonical_full_sha is not None:
                resolved_commit = _git_rev_parse_commit(chain_dir, pin_rev)
                if resolved_commit is None:
                    errors.append(
                        f"arkhe-federation-proto rev '{pin_rev}' in {spec_origin} does not exist in {chain_dir}"
                    )
                    continue
                resolved_pin = resolved_commit
                effective_contract_sha = contract_full_sha or canonical_full_sha
                effective_manifest_sha = manifest_full_sha or canonical_full_sha
                if not _git_is_ancestor(chain_dir, effective_contract_sha, resolved_pin):
                    errors.append(
                        f"obsolete arkhe-federation-proto rev '{resolved_pin}' in {spec_origin}: "
                        f"reason={PIN_DRIFT_REASON_PROTO_CONTRACT}; "
                        f"must include canonical proto commit '{effective_contract_sha}'"
                    )
                elif not _git_is_ancestor(chain_dir, effective_manifest_sha, resolved_pin):
                    drift_msg = (
                        f"obsolete arkhe-federation-proto rev '{resolved_pin}' in {spec_origin}: "
                        f"reason={PIN_DRIFT_REASON_MANIFEST}; "
                        f"must include canonical proto commit '{effective_manifest_sha}'"
                    )
                    if policy.strict_manifest_pins:
                        errors.append(drift_msg)
                    elif warnings_out is not None:
                        warnings_out.append(drift_msg)
            else:
                if not _shas_equivalent_without_git(pin_rev, contract_sha):
                    errors.append(
                        f"obsolete or mismatched arkhe-federation-proto rev '{pin_rev}' in {spec_origin}: "
                        f"reason={PIN_DRIFT_REASON_PROTO_CONTRACT}; "
                        f"expected canonical proto commit '{contract_sha}'"
                    )
                elif not _shas_equivalent_without_git(pin_rev, manifest_sha):
                    drift_msg = (
                        f"obsolete or mismatched arkhe-federation-proto rev '{pin_rev}' in {spec_origin}: "
                        f"reason={PIN_DRIFT_REASON_MANIFEST}; "
                        f"expected canonical proto commit '{manifest_sha}'"
                    )
                    if policy.strict_manifest_pins:
                        errors.append(drift_msg)
                    elif warnings_out is not None:
                        warnings_out.append(drift_msg)

            observed_pins[dep_id] = resolved_pin

    if len(observed_pins) > 1:
        pins_list = list(observed_pins.items())
        first_label, first_sha = pins_list[0]
        divergent = False
        for _, other_sha in pins_list[1:]:
            if chain_is_git and canonical_full_sha is not None:
                if other_sha != first_sha:
                    divergent = True
                    break
            elif not _shas_equivalent_without_git(first_sha, other_sha):
                divergent = True
                break

        if divergent:
            summary = ", ".join(f"{label}={sha}" for label, sha in pins_list)
            errors.append(
                f"divergent arkhe-federation-proto pins across consumers (expected single converged SHA): {summary}"
            )

    return errors, observed_pins


def _discover_quadratic_agi_dir(arkhe_dir: Path, chain_dir: Path) -> Path | None:
    for base in (arkhe_dir.parent, chain_dir.parent):
        candidate = (base / "quadratic-agi").resolve()
        if candidate.is_dir():
            return candidate
    return None


def validate_federation_contract(
    chain_dir: Path,
    *,
    quadratic_dir: Path | None = None,
    federated_manifest_path: Path | None = None,
    harness_rule: HarnessContractParity | None = None,
    enforce_harness_parity: bool | None = None,
) -> tuple[list[str], dict[str, object] | None]:
    """Substitui a checagem parcial de protos pela validação completa (Protobuf + HarnessContractParity)."""
    errors: list[str] = []
    chain_proto = chain_dir / CANONICAL_PROTO_RELPATH
    chain_proto_lib_rs = chain_dir / "integrations/arkhe-federation-proto/src/lib.rs"

    if chain_proto.is_file():
        content = chain_proto.read_text(encoding="utf-8")
        for msg in REQUIRED_MESSAGES:
            if msg not in content:
                errors.append(f"missing required canonical message '{msg}' in federation.proto")
        for field in REQUIRED_ACAL_ATTESTATION_FIELDS:
            if field not in content:
                errors.append(
                    f"missing required AcalEpistemicAttestation field '{field}' in federation.proto"
                )
        if content.count("AcalEpistemicAttestation acal_attestation =") < 3:
            errors.append(
                "AcalEpistemicAttestation acal_attestation must be embedded in AuthorityToken, CoherenceReport, and CorrelatedAuditRecord"
            )
        for svc in REQUIRED_SERVICES:
            if svc not in content:
                errors.append(f"missing required canonical service '{svc}' in federation.proto")
        lib_rs_content = (
            chain_proto_lib_rs.read_text(encoding="utf-8") if chain_proto_lib_rs.is_file() else None
        )
        errors.extend(validate_ood_hold_state_contract(content, lib_rs_content))
        errors.extend(validate_workload_identity_binding_contract(content))

    rule = harness_rule or HarnessContractParity()
    should_check_harness = enforce_harness_parity
    if should_check_harness is None:
        has_chain_manifest = (chain_dir / rule.manifest_relpath).is_file()
        has_chain_source = (chain_dir / rule.source_relpath).is_file()
        has_peer_manifest = quadratic_dir is not None and any(
            (quadratic_dir / rel).is_file() for rel in rule.peer_manifest_candidates
        )
        should_check_harness = (
            has_chain_manifest
            or has_chain_source
            or has_peer_manifest
            or federated_manifest_path is not None
        )

    harness_report: dict[str, object] | None = None
    if should_check_harness:
        harness_errors, harness_report = rule.verify(
            chain_dir,
            quadratic_dir=quadratic_dir,
            federated_manifest_path=federated_manifest_path,
        )
        errors.extend(harness_errors)

    return errors, harness_report


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Verify canonical Protobuf contract parity, OOD eval harness contract parity, "
            "WIRE_JSON breaking-change compatibility, and cross-repo arkhe-federation-proto "
            "pin convergence across arkhe, arkhe-chain, and quadratic-agi."
        )
    )
    parser.add_argument(
        "arkhe_repo_dir",
        nargs="?",
        default=None,
        help=(
            "Path to local rafael-arkhe/arkhe checkout "
            "(optional when using --check-breaking or --check-harness-parity standalone)"
        ),
    )
    parser.add_argument(
        "arkhe_chain_repo_dir",
        nargs="?",
        default=None,
        help="Path to local rafael-arkhe/arkhe-chain checkout",
    )
    parser.add_argument(
        "quadratic_agi_repo_dir",
        nargs="?",
        default=None,
        help="Optional path to local rafael-arkhe/quadratic-agi checkout",
    )
    parser.add_argument(
        "--quadratic-agi-dir",
        dest="quadratic_agi_dir_flag",
        default=None,
        help="Explicit path to local rafael-arkhe/quadratic-agi checkout",
    )
    parser.add_argument(
        "--chain-dir",
        default=None,
        help=(
            "Path to local rafael-arkhe/arkhe-chain checkout "
            "(default: repository root when using standalone checks)"
        ),
    )
    parser.add_argument(
        "--min-canonical-sha",
        default=None,
        help="Override minimum canonical commit SHA for integrations/arkhe-federation-proto",
    )
    parser.add_argument(
        "--strict-manifest-pins",
        action=argparse.BooleanOptionalAction,
        default=True,
        help=(
            "Treat manifest/dependency-only pin drift in integrations/arkhe-federation-proto/Cargo.toml "
            "as a blocking error (default: enabled for release CI; pass --no-strict-manifest-pins "
            "to downgrade manifest-only drift to a warning while keeping proto/API contract drift blocking)."
        ),
    )
    parser.add_argument(
        "--harness-manifest",
        default=None,
        help="Optional path to an external/federated OOD eval harness contract JSON manifest to verify parity against.",
    )
    parser.add_argument(
        "--check-harness-parity",
        action="store_true",
        help="Run standalone HarnessContractParity validation on arkhe-chain and optional quadratic-agi/federated manifest.",
    )
    parser.add_argument(
        "--check-breaking",
        metavar="BASE_REF",
        default=None,
        help="Compare federation.proto against BASE_REF under WIRE_JSON breaking-change rules.",
    )
    parser.add_argument(
        "--allow-breaking",
        action="store_true",
        help=(
            "Explicit override for Protobuf breaking changes in --check-breaking "
            f"(triggered in CI only with PR label `{BREAKING_OVERRIDE_LABEL}`)."
        ),
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_arg_parser()
    args = parser.parse_args(argv)
    federated_manifest_path = (
        Path(args.harness_manifest).resolve() if args.harness_manifest is not None else None
    )

    if args.arkhe_repo_dir is None:
        if args.check_breaking is None and not args.check_harness_parity:
            parser.error(
                "arkhe_repo_dir and arkhe_chain_repo_dir are required unless "
                "--check-breaking or --check-harness-parity is specified"
            )
        default_chain_dir = Path(__file__).resolve().parent.parent
        chain_dir = Path(args.chain_dir or default_chain_dir).resolve()

        if args.check_harness_parity and args.check_breaking is None:
            explicit_quadratic = args.quadratic_agi_dir_flag or args.quadratic_agi_repo_dir
            quadratic_dir = (
                Path(explicit_quadratic).resolve() if explicit_quadratic is not None else None
            )
            rule = HarnessContractParity()
            harness_errors, harness_report = rule.verify(
                chain_dir,
                quadratic_dir=quadratic_dir,
                federated_manifest_path=federated_manifest_path,
            )
            print(json.dumps(harness_report, indent=2, sort_keys=True, allow_nan=False))
            if harness_errors:
                for err in harness_errors:
                    print(f"FAIL: {err}", file=sys.stderr)
                return 1
            return 0

        rc, report = check_proto_breaking_against_ref(
            chain_dir,
            args.check_breaking,
            allow_breaking=args.allow_breaking,
        )
        print(json.dumps(report, indent=2, sort_keys=True, allow_nan=False))
        if rc != 0:
            print(
                f"FAIL: quebra retroativa detectada em {CANONICAL_PROTO_RELPATH} contra {args.check_breaking} "
                f"(use --allow-breaking / label `{BREAKING_OVERRIDE_LABEL}` para dispensa explícita).",
                file=sys.stderr,
            )
        elif report["status"] == "breaking_allowed":
            print(
                f"AVISO: quebras em {CANONICAL_PROTO_RELPATH} dispensadas via --allow-breaking ({BREAKING_OVERRIDE_LABEL}).",
                file=sys.stderr,
            )
        return rc

    if args.arkhe_chain_repo_dir is None:
        parser.error("arkhe_chain_repo_dir is required when arkhe_repo_dir is provided")

    arkhe_dir = Path(args.arkhe_repo_dir).resolve()
    chain_dir = Path(args.chain_dir or args.arkhe_chain_repo_dir).resolve()
    explicit_quadratic = args.quadratic_agi_dir_flag or args.quadratic_agi_repo_dir
    quadratic_dir = (
        Path(explicit_quadratic).resolve()
        if explicit_quadratic is not None
        else _discover_quadratic_agi_dir(arkhe_dir, chain_dir)
    )

    chain_proto = (
        chain_dir / "integrations/arkhe-federation-proto/proto/arkhe/federation/v1/federation.proto"
    )

    errors: list[str] = []
    if not chain_proto.is_file():
        errors.append(f"missing canonical arkhe-chain proto: {chain_proto}")

    # Post-arkhe#553: ensure no duplicate federation.proto exists inside arkhe.
    duplicate_protos = list((arkhe_dir / "safe-core-monorepo").rglob("federation.proto"))
    for dup in duplicate_protos:
        errors.append(
            f"duplicate federation.proto found in arkhe (must live only in arkhe-chain): {dup}"
        )

    repo_dirs: dict[str, Path] = {"arkhe": arkhe_dir}
    if quadratic_dir is not None:
        if not quadratic_dir.is_dir():
            errors.append(f"missing quadratic-agi repository directory: {quadratic_dir}")
        else:
            repo_dirs["quadratic-agi"] = quadratic_dir

    pin_warnings: list[str] = []
    try:
        pin_policy = FederationProtoPinPolicy.for_chain_repo(
            chain_dir,
            min_canonical_sha=args.min_canonical_sha,
            strict_manifest_pins=args.strict_manifest_pins,
        )
    except ValueError as exc:
        errors.append(str(exc))
        observed_pins: dict[str, str] = {}
        min_canonical_sha = args.min_canonical_sha or DEFAULT_MIN_CANONICAL_PROTO_SHA
        min_proto_contract_sha = min_canonical_sha
        min_manifest_sha = min_canonical_sha
    else:
        pin_errors, observed_pins = validate_federation_proto_pins(
            repo_dirs=repo_dirs,
            policy=pin_policy,
            chain_dir=chain_dir,
            warnings_out=pin_warnings,
        )
        errors.extend(pin_errors)
        min_canonical_sha = pin_policy.min_canonical_sha
        min_proto_contract_sha = pin_policy.effective_min_proto_contract_sha
        min_manifest_sha = pin_policy.effective_min_manifest_sha

    contract_errors, harness_report = validate_federation_contract(
        chain_dir,
        quadratic_dir=repo_dirs.get("quadratic-agi"),
        federated_manifest_path=federated_manifest_path,
        enforce_harness_parity=True if args.check_harness_parity else None,
    )
    errors.extend(contract_errors)

    # Verify broken runtime-reference package has been removed from arkhe.
    orphan_pkg = arkhe_dir / "verification/arkhe-proof-release/runtime-reference"
    if orphan_pkg.exists():
        errors.append(f"broken orphan package still exists: {orphan_pkg}")

    # Verify source-manifest.json is valid JSON and no longer lists runtime-reference.
    manifest_path = arkhe_dir / "verification/arkhe-proof-release/source-manifest.json"
    if manifest_path.is_file():
        try:
            manifest = loads_strict_json_object(
                manifest_path.read_text(encoding="utf-8"),
                context="source-manifest.json",
            )
            for entry in manifest.get("files", []):
                if str(entry.get("path", "")).startswith("runtime-reference/"):
                    errors.append(
                        f"stale runtime-reference entry in source-manifest.json: {entry['path']}"
                    )
        except Exception as exc:
            errors.append(f"invalid source-manifest.json: {exc}")

    # Verify Docker Compose manifest exists.
    compose_path = chain_dir / "deploy/federation/docker-compose.yml"
    if not compose_path.is_file():
        errors.append(f"missing Docker Compose manifest: {compose_path}")

    breaking_report: dict[str, object] | None = None
    if args.check_breaking is not None:
        breaking_rc, breaking_report = check_proto_breaking_against_ref(
            chain_dir,
            args.check_breaking,
            allow_breaking=args.allow_breaking,
        )
        if breaking_rc != 0:
            for item in breaking_report.get("breaking_changes", []):
                if isinstance(item, dict):
                    errors.append(f"proto breaking ({item.get('code')}): {item.get('detail')}")

    for warn in pin_warnings:
        print(f"WARN: {warn}", file=sys.stderr)

    if errors:
        for err in errors:
            print(f"FAIL: {err}", file=sys.stderr)
        return 1

    output_payload: dict[str, object] = {
        "status": "ok",
        "proto_sha256": sha256_file(chain_proto),
        "required_messages": len(REQUIRED_MESSAGES),
        "required_services": len(REQUIRED_SERVICES),
        "ood_hold_state_variants": len(REQUIRED_OOD_HOLD_STATE_VARIANTS),
        "ood_hold_state_messages": len(REQUIRED_OOD_HOLD_STATE_MESSAGES),
        "workload_identity_binding_messages": len(REQUIRED_WORKLOAD_IDENTITY_BINDING_MESSAGES),
        "duplicate_arkhe_protos": 0,
        "orphan_runtime_reference_removed": True,
        "compose_manifest": str(compose_path),
        "min_canonical_proto_sha": min_canonical_sha,
        "min_canonical_proto_contract_sha": min_proto_contract_sha,
        "min_canonical_manifest_sha": min_manifest_sha,
        "strict_manifest_pins": args.strict_manifest_pins,
        "manifest_pin_warnings": pin_warnings,
        "pinned_proto_revs": observed_pins,
    }
    if harness_report is not None:
        output_payload["harness_contract_parity"] = harness_report
    if breaking_report is not None:
        output_payload["breaking_check"] = breaking_report
    print(json.dumps(output_payload, allow_nan=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
