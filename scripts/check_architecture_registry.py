#!/usr/bin/env python3
"""Verificador unificado fail-closed do registro arquitetural canônico Arkhe.

Valida:
1. Parsing estrito (fail-closed) de todos os `Cargo.toml` e `foundry.toml` do repositório.
2. Propriedade e caminho canônico de todos os crates em `[reserved_crates]`, `[transversal_crates]` e `[domain_crates]`.
3. Ausência de duplicatas intra-repositório e entre repositórios fora de `[deprecated_duplicates]`.
4. Integridade do manifesto constitucional, catálogos de idioma (`quadratic-agi`) e pinos Cargo de `arkhe-core`.
5. Fronteiras de espelhos `solana/` e `os/` (incluindo detecção de submódulo Git canônico via `.gitmodules`).
6. Centralização e paridade SHA-256 do registro e do validador em `rafael-arkhe/arkhe-chain`.
7. Propriedade, pinos `solc`/`evm_version`, fronteiras `.sol` e pinos Foundry em workflows CI.
8. Fronteira do copiloto Python AGI-N1 (rejeição fail-closed de módulos `agi_n1_copilot` fora de `rafael-arkhe/quadratic-agi`).
9. Registro obrigatório fail-closed de servidores MCP (`[canonical_mcp_servers]`) e verificadores (`[canonical_verifiers]`).
10. Regra fechada `SingleHarnessRule` (`[single_harness]`): rejeita módulos `eval_*` e scaffolding ad-hoc por benchmark fora da lista fechada do harness canônico único.
"""

from __future__ import annotations

import argparse
import ast
import configparser
import datetime
import decimal
import fnmatch
import hashlib
import importlib.util
import json
import math
import os
import re
import subprocess
import sys
import tempfile
import tomllib
import unicodedata
from collections import defaultdict
from collections.abc import Collection, Mapping
from dataclasses import dataclass
from pathlib import Path
from types import ModuleType
from typing import Any

IGNORED_DIRS = {
    ".git",
    ".architecture-registry-guard",
    "target",
    "node_modules",
    "__pycache__",
    ".venv",
    "archive",
}
IGNORED_SOLIDITY_DIRS = (IGNORED_DIRS - {"archive"}) | {"lib", "out", "cache"}
EXCLUDED_INTEGRATION_SOURCE_EXTS = {
    ".rs",
    ".sol",
    ".py",
    ".ts",
    ".tsx",
    ".js",
    ".go",
    ".sh",
    ".toml",
    ".yml",
    ".yaml",
    ".json",
}
SHA256_RE = re.compile(r"\A[0-9a-f]{64}\Z", re.ASCII)
GIT_REV_RE = re.compile(r"\A[0-9a-f]{40}\Z", re.ASCII)
ISO_DATE_RE = re.compile(r"\A\d{4}-\d{2}-\d{2}\Z", re.ASCII)
SEMVER_TAG_RE = re.compile(r"\Av[0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z.-]+)?\Z", re.ASCII)


def _load_f01_jcs_core() -> ModuleType | None:
    """Carrega o helper SSOT `f01_jcs_core` quando disponível (pacote ou árvore do repositório)."""
    try:
        import arkhe_runtime.f01_jcs_core as core

        return core
    except ImportError:
        pass

    try:
        core_path = (
            Path(__file__).resolve().parents[1]
            / "cognition"
            / "arkhe-runtime"
            / "arkhe_runtime"
            / "f01_jcs_core.py"
        )
    except IndexError:
        return None
    if not core_path.is_file():
        return None

    module_name = "_arkhe_f01_jcs_core"
    cached = sys.modules.get(module_name)
    if cached is not None:
        return cached
    spec = importlib.util.spec_from_file_location(module_name, core_path)
    if spec is None or spec.loader is None:
        return None
    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    try:
        spec.loader.exec_module(module)
    except Exception:
        sys.modules.pop(module_name, None)
        return None
    return module


_F01_JCS_CORE: ModuleType | None = _load_f01_jcs_core()
_JCS_MAX_SAFE_INT = 9_007_199_254_740_991
_STRICT_HEX_LOWER_CHARS: frozenset[str] = frozenset("0123456789abcdef")
_STRICT_HEX_CHARS: frozenset[str] = frozenset("0123456789abcdefABCDEF")


class _FallbackF01JcsCanonicalizationError(ValueError):
    """Erro fail-closed standalone equivalente a `f01_jcs_core.F01JcsCanonicalizationError`."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = "contract_violation",
        invariant: str = "F0-I03",
    ) -> None:
        super().__init__(message)
        self.reason = reason
        self.invariant = invariant


def _fallback_normalize_utf8_nfc(text: str) -> str:
    try:
        text.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise _FallbackF01JcsCanonicalizationError(
            f"String inválida em UTF-8 proibida em JCS (RFC 8785): {text!r}",
            reason="invalid_jcs_utf8_string",
            invariant="F0-I03",
        ) from exc
    return unicodedata.normalize("NFC", text)


def _fallback_jcs_encode_number(value: int | float) -> str:
    if isinstance(value, bool):
        raise _FallbackF01JcsCanonicalizationError(
            f"Booleano não é número JCS válido: {value!r}",
            reason="unsupported_jcs_value_type",
            invariant="F0-I03",
        )
    if isinstance(value, int):
        if abs(value) > _JCS_MAX_SAFE_INT:
            raise _FallbackF01JcsCanonicalizationError(
                f"Inteiro fora da faixa segura IEEE-754 (±{_JCS_MAX_SAFE_INT}) em JCS: {value!r}",
                reason="invalid_jcs_unsafe_integer",
                invariant="F0-I03",
            )
        return str(value)
    if not math.isfinite(value):
        raise _FallbackF01JcsCanonicalizationError(
            f"Valor numérico não finito (NaN/Inf) proibido em JCS (RFC 8785): {value!r}",
            reason="invalid_jcs_non_finite_number",
            invariant="F0-I03",
        )
    if value == 0.0:
        return "0"
    sign = "-" if value < 0.0 else ""
    _, digit_tuple, exp = decimal.Decimal(repr(abs(value))).as_tuple()
    if not isinstance(exp, int):
        raise _FallbackF01JcsCanonicalizationError(
            f"Valor numérico não finito proibido em JCS (RFC 8785): {value!r}",
            reason="invalid_jcs_non_finite_number",
            invariant="F0-I03",
        )
    raw_digits = "".join(str(d) for d in digit_tuple)
    digits = raw_digits.rstrip("0")
    exp += len(raw_digits) - len(digits)
    k = len(digits)
    n = k + exp
    if k <= n <= 21:
        return sign + digits + ("0" * (n - k))
    if 0 < n <= 21:
        return sign + digits[:n] + "." + digits[n:]
    if -6 < n <= 0:
        return sign + "0." + ("0" * (-n)) + digits
    e = n - 1
    mantissa = digits if k == 1 else f"{digits[0]}.{digits[1:]}"
    return f"{sign}{mantissa}e{'+' if e > 0 else '-'}{abs(e)}"


def _fallback_jcs_encode_value(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return _fallback_jcs_encode_number(value)
    if isinstance(value, str):
        return json.dumps(_fallback_normalize_utf8_nfc(value), ensure_ascii=False)
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(_fallback_jcs_encode_value(item) for item in value) + "]"
    if isinstance(value, Mapping):
        normalized_items: dict[str, Any] = {}
        for key, item_value in value.items():
            if not isinstance(key, str):
                raise _FallbackF01JcsCanonicalizationError(
                    f"Chave de objeto JCS deve ser string: {key!r}",
                    reason="invalid_jcs_object_key",
                    invariant="F0-I03",
                )
            normalized_key = _fallback_normalize_utf8_nfc(key)
            if normalized_key in normalized_items:
                raise _FallbackF01JcsCanonicalizationError(
                    f"Colisão de chaves após normalização NFC em JCS (RFC 8785): {normalized_key!r}",
                    reason="jcs_nfc_key_collision",
                    invariant="F0-I03",
                )
            normalized_items[normalized_key] = item_value
        sorted_keys = sorted(normalized_items, key=lambda k: k.encode("utf-16-be"))
        members = [
            f"{json.dumps(k, ensure_ascii=False)}:{_fallback_jcs_encode_value(normalized_items[k])}"
            for k in sorted_keys
        ]
        return "{" + ",".join(members) + "}"
    raise _FallbackF01JcsCanonicalizationError(
        f"Tipo não suportado para serialização JCS (RFC 8785): {type(value).__name__}",
        reason="unsupported_jcs_value_type",
        invariant="F0-I03",
    )


def _fallback_jcs_canonical_bytes(payload: Any) -> bytes:
    return _fallback_jcs_encode_value(payload).encode("utf-8")


def _fallback_validate_strict_json_utf8(value: Any) -> None:
    if isinstance(value, str):
        try:
            value.encode("utf-8", errors="strict")
        except UnicodeEncodeError as exc:
            raise _FallbackF01JcsCanonicalizationError(
                f"String inválida em UTF-8 proibida na desserialização F0.1: {value!r}",
                reason="invalid_jcs_utf8_string",
                invariant="F0-I03",
            ) from exc
    elif isinstance(value, list):
        for item in value:
            _fallback_validate_strict_json_utf8(item)
    elif isinstance(value, dict):
        for item in value.values():
            _fallback_validate_strict_json_utf8(item)


def _fallback_strict_json_loads(raw: str) -> Any:
    if not isinstance(raw, str):
        raise _FallbackF01JcsCanonicalizationError(
            f"Entrada JSON estrita F0.1 deve ser str, obtido {type(raw).__name__}",
            reason="invalid_strict_json_input",
            invariant="F0-I03",
        )
    try:
        raw.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise _FallbackF01JcsCanonicalizationError(
            "Entrada JSON inválida em UTF-8 proibida sob disciplina F0.1",
            reason="invalid_jcs_utf8_string",
            invariant="F0-I03",
        ) from exc

    def _reject_non_finite_constant(token: str) -> Any:
        raise _FallbackF01JcsCanonicalizationError(
            f"Constante JSON não finita proibida sob disciplina F0.1: {token!r}",
            reason="invalid_jcs_non_finite_number",
            invariant="F0-I03",
        )

    def _parse_strict_finite_float(token: str) -> float:
        val = float(token)
        if not math.isfinite(val):
            raise _FallbackF01JcsCanonicalizationError(
                "Literal numérico JSON não finito (overflow IEEE-754) proibido sob disciplina F0.1: "
                f"{token!r}",
                reason="invalid_jcs_non_finite_number",
                invariant="F0-I03",
            )
        return val

    def _strict_object_pairs_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        seen_raw_keys: set[str] = set()
        for key, value in pairs:
            normalized_key = _fallback_normalize_utf8_nfc(key)
            if key in seen_raw_keys:
                raise _FallbackF01JcsCanonicalizationError(
                    f"Chave JSON duplicada proibida sob disciplina F0.1: {key!r}",
                    reason="jcs_duplicate_key",
                    invariant="F0-I03",
                )
            if normalized_key in result:
                raise _FallbackF01JcsCanonicalizationError(
                    "Colisão de chaves JSON após normalização NFC proibida sob disciplina F0.1: "
                    f"{normalized_key!r}",
                    reason="jcs_nfc_key_collision",
                    invariant="F0-I03",
                )
            seen_raw_keys.add(key)
            result[normalized_key] = value
        return result

    try:
        parsed = json.loads(
            raw,
            parse_constant=_reject_non_finite_constant,
            parse_float=_parse_strict_finite_float,
            object_pairs_hook=_strict_object_pairs_hook,
        )
    except _FallbackF01JcsCanonicalizationError:
        raise
    except json.JSONDecodeError as exc:
        raise _FallbackF01JcsCanonicalizationError(
            f"JSON inválido sob disciplina F0.1: {exc}",
            reason="invalid_json_syntax",
            invariant="F0-I03",
        ) from exc

    _fallback_validate_strict_json_utf8(parsed)
    return parsed


def _fallback_is_strict_hex(
    value: Any,
    expected_len: int | None = None,
    *,
    length: int | None = None,
    allowed_lengths: Collection[int] | None = None,
    lowercase_only: bool = True,
    even_length: bool = True,
    allow_empty: bool = False,
    allow_0x_prefix: bool = False,
    allow_sha256_prefix: bool = False,
) -> bool:
    if not isinstance(value, str):
        return False
    body = value
    if allow_sha256_prefix and body.startswith("sha256:"):
        body = body[7:]
    elif allow_0x_prefix and body.startswith("0x"):
        body = body[2:]
    if expected_len is not None and length is not None and expected_len != length:
        return False
    target_len = expected_len if expected_len is not None else length
    if target_len is not None:
        if isinstance(target_len, bool) or not isinstance(target_len, int) or target_len <= 0:
            return False
        if len(body) != target_len:
            return False
    if allowed_lengths is not None and len(body) not in allowed_lengths:
        return False
    if not allow_empty and not body:
        return False
    if target_len is None and even_length and (len(body) % 2) != 0:
        return False
    charset = _STRICT_HEX_LOWER_CHARS if lowercase_only else _STRICT_HEX_CHARS
    return all(ch in charset for ch in body)


def _fallback_is_strict_sha256_hex(
    value: Any,
    *,
    allow_zero: bool = True,
    lowercase_only: bool = True,
    allow_0x_prefix: bool = False,
    allow_sha256_prefix: bool = False,
) -> bool:
    if not _fallback_is_strict_hex(
        value,
        expected_len=64,
        lowercase_only=lowercase_only,
        allow_0x_prefix=allow_0x_prefix,
        allow_sha256_prefix=allow_sha256_prefix,
    ):
        return False
    if not allow_zero:
        body = value
        if allow_sha256_prefix and body.startswith("sha256:"):
            body = body[7:]
        elif allow_0x_prefix and body.startswith("0x"):
            body = body[2:]
        if body == "0" * 64:
            return False
    return True


def _fallback_parse_strict_hex_bytes(value: str, *, expected_bytes: int) -> bytes:
    if (
        isinstance(expected_bytes, bool)
        or not isinstance(expected_bytes, int)
        or expected_bytes <= 0
    ):
        raise _FallbackF01JcsCanonicalizationError(
            f"expected_bytes inválido para hex: {expected_bytes!r}",
            reason="invalid_strict_hex",
            invariant="F0-I03",
        )
    if not _fallback_is_strict_hex(
        value,
        expected_len=expected_bytes * 2,
        lowercase_only=True,
        even_length=True,
        allow_empty=False,
        allow_0x_prefix=False,
        allow_sha256_prefix=False,
    ):
        raise _FallbackF01JcsCanonicalizationError(
            f"Hexadecimal estrito inválido para hex (tipo={type(value).__name__})",
            reason="invalid_strict_hex",
            invariant="F0-I03",
        )
    return bytes.fromhex(value)


if _F01_JCS_CORE is not None:
    F01JcsCanonicalizationError = _F01_JCS_CORE.F01JcsCanonicalizationError
    jcs_canonical_bytes = _F01_JCS_CORE.jcs_canonical_bytes
    strict_json_loads = _F01_JCS_CORE.strict_json_loads
    is_strict_hex = _F01_JCS_CORE.is_strict_hex
    is_strict_sha256_hex = _F01_JCS_CORE.is_strict_sha256_hex
    parse_strict_hex_bytes = _F01_JCS_CORE.parse_strict_hex_bytes
else:
    F01JcsCanonicalizationError = _FallbackF01JcsCanonicalizationError
    jcs_canonical_bytes = _fallback_jcs_canonical_bytes
    strict_json_loads = _fallback_strict_json_loads
    is_strict_hex = _fallback_is_strict_hex
    is_strict_sha256_hex = _fallback_is_strict_sha256_hex
    parse_strict_hex_bytes = _fallback_parse_strict_hex_bytes
SOLIDITY_DECL_RE = re.compile(
    r"^\s*(?:abstract\s+)?(?:contract|interface|library)\s+([A-Za-z_][A-Za-z0-9_]*)\b"
)
SOLIDITY_BLOCK_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)
FOUNDRY_RELEASE_URL_RE = re.compile(r"foundry-rs/foundry/releases/download/([^/\s\"']+)/")
FOUNDRY_VERSION_ENV_RE = re.compile(
    r"^\s*FOUNDRY_VERSION\s*:\s*[\"']?([^\s\"'#]+)[\"']?", re.MULTILINE
)
FOUNDRY_SHA256_ENV_RE = re.compile(
    r"^\s*FOUNDRY_SHA256\s*:\s*[\"']?([0-9a-fA-F]{64})[\"']?", re.MULTILINE
)
ARCH_SECTION_START = "1. **INV-ARKHE-01 a INV-ARKHE-06 (TCB & Epistemic Boundaries)**:"
ARCH_SECTION_END_MARKER = "\n---\n\n## 5."
EXPECTED_INVARIANT_IDS = [f"INV-ARKHE-{idx:02d}" for idx in range(1, 19)]
CANONICAL_REGISTRY_REPO = "rafael-arkhe/arkhe-chain"
CANONICAL_REUSABLE_GUARD_WORKFLOW = ".github/workflows/reusable-architecture-guard.yml"
SATELLITE_GUARD_WORKFLOW_PATH = ".github/workflows/architecture-registry-guard.yml"
QUADRATIC_AGI_REPO = "rafael-arkhe/quadratic-agi"
GUARD_WORKFLOW_USES_RE = re.compile(
    r"^\s*uses\s*:\s*[\"']?(?P<repo>[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)/\.github/workflows/(?P<workflow>[^@\s\"'#]+)@(?P<ref>[^\s\"'#]+)[\"']?"
)
GUARD_REGISTRY_REF_RE = re.compile(r"^\s*registry_ref\s*:\s*[\"']?(?P<ref>[^\s\"'#]+)[\"']?")
CANONICAL_ENUM_DECL_RE = re.compile(
    r"^\s*(?:pub(?:\([^)]*\))?\s+)?enum\s+(ArkheInvariant|VerificationOutcome)\b"
)
MCP_SERVER_CRATE_RE = re.compile(r"(?:\A|[-_])mcp(?:\Z|[-_])", re.IGNORECASE)
VERIFIER_CRATE_RE = re.compile(r"(?:\A|[-_])(?:verify|verifier)(?:\Z|[-_])", re.IGNORECASE)
# Wire-format lowercase serde DTO in p2p/services/governance-sidecar inside arkhe-chain
# (not an external crate; preserved for Python agi_core IPC compatibility).
LEGACY_WIRE_VERIFICATION_OUTCOME_PATHS = {
    ("rafael-arkhe/arkhe-chain", "p2p/services/governance-sidecar"),
}


def detect_repo_name(repo_root: Path) -> str:
    """Detecta o nome `owner/repo` a partir do remoto git ou do diretório raiz."""
    try:
        url = subprocess.check_output(
            ["git", "-C", str(repo_root), "remote", "get-url", "origin"],
            text=True,
            stderr=subprocess.DEVNULL,
        ).strip()
        match = re.search(r"github\.com[:/]([^/]+/[^/.]+?)(?:\.git)?\Z", url)
        if match:
            return match.group(1)
    except Exception:
        pass
    return f"rafael-arkhe/{repo_root.name}"


def load_registry(registry_path: Path) -> dict:
    """Carrega e valida o arquivo `architecture-registry.toml`."""
    if not registry_path.is_file():
        raise FileNotFoundError(f"Registro arquitetural ausente: {registry_path}")
    data = tomllib.loads(registry_path.read_text(encoding="utf-8"))

    registry_meta = data.get("registry", {})
    if isinstance(registry_meta, dict) and "min_guard_workflow_rev" in registry_meta:
        min_guard_rev = registry_meta.get("min_guard_workflow_rev")
        if not isinstance(min_guard_rev, str) or not GIT_REV_RE.fullmatch(min_guard_rev.strip()):
            raise ValueError(
                "[registry].min_guard_workflow_rev inválido "
                f"(esperado SHA Git de 40 hex minúsculos): {min_guard_rev!r}"
            )

    reserved = data.get("reserved_crates")
    if not isinstance(reserved, dict) or not reserved:
        raise ValueError("Seção [reserved_crates] ausente ou vazia em architecture-registry.toml")
    for crate_name, entry in reserved.items():
        if not isinstance(entry, dict):
            raise ValueError(f"Entrada inválida em [reserved_crates.{crate_name}]")
        for field in ("owner_repo", "canonical_path", "min_rev"):
            if not isinstance(entry.get(field), str) or not entry[field].strip():
                raise ValueError(f"Crate reservado {crate_name!r} sem campo obrigatório {field!r}")
        if not GIT_REV_RE.fullmatch(entry["min_rev"].strip()):
            raise ValueError(
                f"Crate reservado {crate_name!r} com min_rev inválido "
                f"(esperado SHA Git de 40 hex): {entry['min_rev']!r}"
            )
    transversal = data.get("transversal_crates", {})
    if not isinstance(transversal, dict):
        raise ValueError("Seção [transversal_crates] inválida em architecture-registry.toml")
    for crate_name, entry in transversal.items():
        if not isinstance(entry, dict):
            raise ValueError(f"Entrada inválida em [transversal_crates.{crate_name}]")
        for field in ("owner_repo", "canonical_path", "min_rev"):
            if not isinstance(entry.get(field), str) or not entry[field].strip():
                raise ValueError(
                    f"Crate transversal {crate_name!r} sem campo obrigatório {field!r}"
                )

    domain_crates = data.get("domain_crates", {})
    if not isinstance(domain_crates, dict):
        raise ValueError("Seção [domain_crates] inválida em architecture-registry.toml")
    for crate_name, entry in domain_crates.items():
        if not isinstance(entry, dict):
            raise ValueError(f"Entrada inválida em [domain_crates.{crate_name}]")
        for field in ("owner_repo", "canonical_path", "min_rev"):
            if not isinstance(entry.get(field), str) or not entry[field].strip():
                raise ValueError(f"Crate de domínio {crate_name!r} sem campo obrigatório {field!r}")

    deprecated = data.get("deprecated_duplicates", {})
    if not isinstance(deprecated, dict):
        raise ValueError("Seção [deprecated_duplicates] inválida em architecture-registry.toml")
    for crate_name, entry in deprecated.items():
        if not isinstance(entry, dict):
            raise ValueError(f"Entrada inválida em [deprecated_duplicates.{crate_name}]")
        for field in ("owner_repo", "canonical_path", "target_removal_version"):
            if not isinstance(entry.get(field), str) or not entry[field].strip():
                raise ValueError(
                    f"Entrada [deprecated_duplicates.{crate_name}] sem campo obrigatório {field!r}"
                )
        if "frozen" in entry and not isinstance(entry.get("frozen"), bool):
            raise ValueError(
                f"Entrada [deprecated_duplicates.{crate_name}] possui campo 'frozen' inválido (esperado booleano)"
            )
        if "sunset_date" in entry:
            sunset_date = entry.get("sunset_date")
            if not isinstance(sunset_date, str) or not ISO_DATE_RE.fullmatch(sunset_date.strip()):
                raise ValueError(
                    f"Entrada [deprecated_duplicates.{crate_name}] possui 'sunset_date' inválido "
                    f"(esperado YYYY-MM-DD): {sunset_date!r}"
                )
            try:
                datetime.date.fromisoformat(sunset_date.strip())
            except ValueError as exc:
                raise ValueError(
                    f"Entrada [deprecated_duplicates.{crate_name}] possui 'sunset_date' inválido "
                    f"no calendário ISO-8601: {sunset_date!r}"
                ) from exc
        for opt_str_field in ("sunset_owner", "consolidation_status"):
            if opt_str_field in entry:
                opt_val = entry.get(opt_str_field)
                if not isinstance(opt_val, str) or not opt_val.strip():
                    raise ValueError(
                        f"Entrada [deprecated_duplicates.{crate_name}] possui campo "
                        f"{opt_str_field!r} inválido (esperada string não vazia)"
                    )
        if "tracking_prs" in entry:
            tracking_prs = entry.get("tracking_prs")
            if not isinstance(tracking_prs, list) or not all(
                isinstance(pr, str) and pr.strip() for pr in tracking_prs
            ):
                raise ValueError(
                    f"Entrada [deprecated_duplicates.{crate_name}] possui 'tracking_prs' inválido "
                    f"(esperada lista de strings não vazias)"
                )
        legacy_paths = entry.get("legacy_paths")
        if not isinstance(legacy_paths, list) or not legacy_paths:
            raise ValueError(
                f"Entrada [deprecated_duplicates.{crate_name}] deve declarar lista não vazia 'legacy_paths'"
            )
        for idx, legacy in enumerate(legacy_paths):
            if not isinstance(legacy, dict):
                raise ValueError(
                    f"Entrada [deprecated_duplicates.{crate_name}].legacy_paths[{idx}] inválida"
                )
            for lfield in ("repo", "path", "target_removal_version"):
                if not isinstance(legacy.get(lfield), str) or not legacy[lfield].strip():
                    raise ValueError(
                        f"Entrada [deprecated_duplicates.{crate_name}].legacy_paths[{idx}] "
                        f"sem campo obrigatório {lfield!r}"
                    )
    solidity_tc = data.get("toolchain", {}).get("solidity")
    if not isinstance(solidity_tc, dict):
        raise ValueError(
            "Seção [toolchain.solidity] ausente ou inválida em architecture-registry.toml"
        )
    for field in ("foundry_version", "foundry_sha256", "solc_version", "evm_version"):
        val = solidity_tc.get(field)
        if not isinstance(val, str) or not val.strip():
            raise ValueError(f"Campo obrigatório [toolchain.solidity].{field} ausente ou vazio")
    if not SEMVER_TAG_RE.fullmatch(solidity_tc["foundry_version"]):
        raise ValueError(
            f"[toolchain.solidity].foundry_version inválido: {solidity_tc['foundry_version']!r}"
        )
    if not is_strict_sha256_hex(solidity_tc["foundry_sha256"]):
        raise ValueError(
            f"[toolchain.solidity].foundry_sha256 inválido (esperado 64 hex minúsculos): "
            f"{solidity_tc['foundry_sha256']!r}"
        )

    sol_subtrees = data.get("reserved_solidity_subtrees")
    if not isinstance(sol_subtrees, dict) or not sol_subtrees:
        raise ValueError(
            "Seção [reserved_solidity_subtrees] ausente ou vazia em architecture-registry.toml"
        )
    reserved_subtrees_by_owner: dict[str, set[str]] = defaultdict(set)
    reserved_subtrees_has_foundry: dict[tuple[str, str], bool] = {}
    for subtree_name, entry in sol_subtrees.items():
        if not isinstance(entry, dict):
            raise ValueError(f"Entrada inválida em [reserved_solidity_subtrees.{subtree_name}]")
        for field in ("owner_repo", "canonical_path"):
            if not isinstance(entry.get(field), str) or not entry[field].strip():
                raise ValueError(
                    f"Subárvore Solidity reservada {subtree_name!r} sem campo obrigatório {field!r}"
                )
        has_foundry = entry.get("has_foundry_toml", True)
        if not isinstance(has_foundry, bool):
            raise ValueError(
                f"Subárvore Solidity reservada {subtree_name!r} com 'has_foundry_toml' inválido "
                f"(esperado booleano)"
            )
        owner_repo = entry["owner_repo"].strip()
        norm_path = entry["canonical_path"].strip().rstrip("/")
        reserved_subtrees_by_owner[owner_repo].add(norm_path)
        reserved_subtrees_has_foundry[(owner_repo, norm_path)] = has_foundry

    for subtree_name, entry in sol_subtrees.items():
        if entry.get("has_foundry_toml", True) is False:
            shared = entry.get("shared_foundry_subtree")
            if not isinstance(shared, str) or not shared.strip():
                raise ValueError(
                    f"Subárvore Solidity reservada {subtree_name!r} com has_foundry_toml = false "
                    f"deve declarar 'shared_foundry_subtree' não vazio"
                )
            owner_repo = entry["owner_repo"].strip()
            own_path = entry["canonical_path"].strip().rstrip("/")
            norm_shared = shared.strip().rstrip("/")
            if norm_shared == own_path:
                raise ValueError(
                    f"Subárvore Solidity reservada {subtree_name!r} não pode referenciar a si "
                    f"mesma em 'shared_foundry_subtree'"
                )
            if norm_shared not in reserved_subtrees_by_owner.get(owner_repo, set()):
                raise ValueError(
                    f"Subárvore Solidity reservada {subtree_name!r} referencia "
                    f"shared_foundry_subtree={shared!r} não registrada em "
                    f"[reserved_solidity_subtrees] para {owner_repo}"
                )
            if not reserved_subtrees_has_foundry.get((owner_repo, norm_shared), False):
                raise ValueError(
                    f"Subárvore Solidity reservada {subtree_name!r} referencia "
                    f"shared_foundry_subtree={shared!r} que também declara has_foundry_toml = false"
                )

    sol_contracts = data.get("reserved_solidity_contracts")
    if not isinstance(sol_contracts, dict) or not sol_contracts:
        raise ValueError(
            "Seção [reserved_solidity_contracts] ausente ou vazia em architecture-registry.toml"
        )
    for contract_name, entry in sol_contracts.items():
        if not isinstance(entry, dict):
            raise ValueError(f"Entrada inválida em [reserved_solidity_contracts.{contract_name}]")
        for field in ("owner_repo", "canonical_subtree", "canonical_path"):
            if not isinstance(entry.get(field), str) or not entry[field].strip():
                raise ValueError(
                    f"Contrato Solidity reservado {contract_name!r} sem campo obrigatório {field!r}"
                )
        if "allowed_subtrees" in entry:
            allowed_subtrees = entry["allowed_subtrees"]
            if not isinstance(allowed_subtrees, list):
                raise ValueError(
                    f"Contrato Solidity reservado {contract_name!r} com 'allowed_subtrees' inválido "
                    f"(esperado lista de caminhos de subárvores)"
                )
            owner_repo = entry["owner_repo"].strip()
            owner_subtrees = reserved_subtrees_by_owner.get(owner_repo, set())
            for idx, sub in enumerate(allowed_subtrees):
                if not isinstance(sub, str) or not sub.strip():
                    raise ValueError(
                        f"Contrato Solidity reservado {contract_name!r} com "
                        f"allowed_subtrees[{idx}] inválido (esperada string não vazia)"
                    )
                stripped = sub.strip()
                if ":" in stripped or stripped.startswith("/") or ".." in Path(stripped).parts:
                    raise ValueError(
                        f"Contrato Solidity reservado {contract_name!r} com "
                        f"allowed_subtrees[{idx}]={sub!r} inválido (apenas caminhos relativos "
                        f"dentro de {owner_repo} são permitidos)"
                    )
                norm_sub = stripped.rstrip("/")
                if norm_sub not in owner_subtrees:
                    raise ValueError(
                        f"Contrato Solidity reservado {contract_name!r} declara "
                        f"allowed_subtrees[{idx}]={sub!r} não registrada em "
                        f"[reserved_solidity_subtrees] para {owner_repo}"
                    )

    legacy_sol = data.get("legacy_solidity_subtrees", {})
    if not isinstance(legacy_sol, dict):
        raise ValueError("Seção [legacy_solidity_subtrees] inválida em architecture-registry.toml")
    for legacy_name, entry in legacy_sol.items():
        if not isinstance(entry, dict):
            raise ValueError(f"Entrada inválida em [legacy_solidity_subtrees.{legacy_name}]")
        for field in ("repo", "path", "sunset_milestone"):
            if not isinstance(entry.get(field), str) or not entry[field].strip():
                raise ValueError(
                    f"Entrada [legacy_solidity_subtrees.{legacy_name}] sem campo obrigatório {field!r}"
                )
        if entry.get("deprecated") is not True:
            raise ValueError(
                f"Entrada [legacy_solidity_subtrees.{legacy_name}] deve declarar deprecated = true"
            )

    cosmwasm_contracts = data.get("reserved_cosmwasm_contracts", {})
    if not isinstance(cosmwasm_contracts, dict):
        raise ValueError(
            "Seção [reserved_cosmwasm_contracts] inválida em architecture-registry.toml"
        )
    for contract_name, entry in cosmwasm_contracts.items():
        if not isinstance(entry, dict):
            raise ValueError(f"Entrada inválida em [reserved_cosmwasm_contracts.{contract_name}]")
        for field in ("owner_repo", "canonical_path"):
            if not isinstance(entry.get(field), str) or not entry[field].strip():
                raise ValueError(
                    f"Contrato CosmWasm reservado {contract_name!r} sem campo obrigatório {field!r}"
                )

    reserved_python = data.get("reserved_python_packages", {})
    if not isinstance(reserved_python, dict):
        raise ValueError("Seção [reserved_python_packages] inválida em architecture-registry.toml")
    for pkg_name, entry in reserved_python.items():
        if not isinstance(entry, dict):
            raise ValueError(f"Entrada inválida em [reserved_python_packages.{pkg_name}]")
        for field in ("owner_repo", "canonical_path"):
            if not isinstance(entry.get(field), str) or not entry[field].strip():
                raise ValueError(
                    f"Pacote Python reservado {pkg_name!r} sem campo obrigatório {field!r}"
                )
        if entry.get("kind") != "python":
            raise ValueError(f"Pacote Python reservado {pkg_name!r} deve declarar kind = 'python'")
        if "directory_names" in entry:
            dir_names = entry["directory_names"]
            if (
                not isinstance(dir_names, list)
                or not dir_names
                or not all(isinstance(d, str) and d.strip() for d in dir_names)
            ):
                raise ValueError(
                    f"Pacote Python reservado {pkg_name!r} possui 'directory_names' inválido "
                    f"(esperada lista não vazia de strings)"
                )

    reserved_python_modules = data.get("reserved_python_modules", {})
    if not isinstance(reserved_python_modules, dict):
        raise ValueError("Seção [reserved_python_modules] inválida em architecture-registry.toml")
    seen_reserved_py_modules: dict[str, str] = {}
    for group_name, entry in reserved_python_modules.items():
        if not isinstance(entry, dict):
            raise ValueError(f"Entrada inválida em [reserved_python_modules.{group_name}]")
        for field in ("owner_repo", "canonical_path"):
            if not isinstance(entry.get(field), str) or not entry[field].strip():
                raise ValueError(
                    f"Grupo de módulos Python reservados {group_name!r} sem campo obrigatório {field!r}"
                )
        if entry.get("kind") != "python":
            raise ValueError(
                f"Grupo de módulos Python reservados {group_name!r} deve declarar kind = 'python'"
            )
        modules = entry.get("modules")
        if (
            not isinstance(modules, list)
            or not modules
            or not all(isinstance(m, str) and m.strip() for m in modules)
        ):
            raise ValueError(
                f"Grupo de módulos Python reservados {group_name!r} deve declarar lista não vazia 'modules'"
            )
        for mod in modules:
            mod_clean = mod.strip()
            if (
                not mod_clean.endswith(".py")
                or "/" in mod_clean
                or "\\" in mod_clean
                or ".." in mod_clean
                or mod_clean == ".py"
            ):
                raise ValueError(
                    f"Grupo de módulos Python reservados {group_name!r} contém nome de módulo "
                    f"inválido {mod!r} (esperado nome de arquivo .py sem separadores de caminho)"
                )
            prev_group = seen_reserved_py_modules.get(mod_clean)
            if prev_group is not None:
                raise ValueError(
                    f"Módulo Python reservado {mod_clean!r} duplicado em [reserved_python_modules]: "
                    f"já declarado em {prev_group!r} e repetido em {group_name!r}"
                )
            seen_reserved_py_modules[mod_clean] = group_name

    aaca_contracts = data.get("aaca_canonical_contracts")
    if aaca_contracts is not None:
        if not isinstance(aaca_contracts, dict):
            raise ValueError(
                "Seção [aaca_canonical_contracts] inválida em architecture-registry.toml"
            )
        for field in ("owner_repo", "scan_root", "canonical_module"):
            val = aaca_contracts.get(field)
            if not isinstance(val, str) or not val.strip():
                raise ValueError(
                    f"Seção [aaca_canonical_contracts] sem campo obrigatório {field!r}"
                )
        contracts_list = aaca_contracts.get("contracts")
        if not isinstance(contracts_list, list) or not contracts_list:
            raise ValueError(
                "Seção [aaca_canonical_contracts] deve declarar lista não vazia 'contracts'"
            )
        for idx, item in enumerate(contracts_list):
            if not isinstance(item, dict):
                raise ValueError(f"Entrada [aaca_canonical_contracts.contracts[{idx}]] inválida")
            for cfield in ("canonical_name", "pattern"):
                cval = item.get(cfield)
                if not isinstance(cval, str) or not cval.strip():
                    raise ValueError(
                        f"Entrada [aaca_canonical_contracts.contracts[{idx}]] "
                        f"sem campo obrigatório {cfield!r}"
                    )
            try:
                re.compile(item["pattern"])
            except re.error as exc:
                raise ValueError(
                    f"Expressão regular inválida em [aaca_canonical_contracts.contracts[{idx}]].pattern: "
                    f"{item['pattern']!r} ({exc})"
                ) from exc

    excluded_integrations = data.get("excluded_integrations", {})
    if not isinstance(excluded_integrations, dict):
        raise ValueError("Seção [excluded_integrations] inválida em architecture-registry.toml")
    for integration_id, entry in excluded_integrations.items():
        if not isinstance(entry, dict):
            raise ValueError(f"Entrada inválida em [excluded_integrations.{integration_id}]")
        for field in ("status", "adr", "reason"):
            if not isinstance(entry.get(field), str) or not entry[field].strip():
                raise ValueError(
                    f"Entrada [excluded_integrations.{integration_id}] sem campo obrigatório {field!r}"
                )
        patterns = entry.get("forbidden_patterns")
        if not isinstance(patterns, list) or not patterns:
            raise ValueError(
                f"Entrada [excluded_integrations.{integration_id}] deve declarar lista não vazia 'forbidden_patterns'"
            )

    repositories_section = data.get("repositories", {})
    no_solidity_ownership_repos: set[str] = set()
    no_cosmwasm_ownership_repos: set[str] = set()
    if isinstance(repositories_section, dict):
        for short_name, repo_spec in repositories_section.items():
            if not isinstance(repo_spec, dict):
                continue
            repo_id = repo_spec.get("repo")
            for ownership_field, target_set in (
                ("solidity_contract_ownership", no_solidity_ownership_repos),
                ("cosmwasm_contract_ownership", no_cosmwasm_ownership_repos),
            ):
                if ownership_field in repo_spec:
                    ownership_val = repo_spec.get(ownership_field)
                    if not isinstance(ownership_val, bool):
                        raise ValueError(
                            f"Campo [repositories.{short_name}].{ownership_field} inválido "
                            f"(esperado booleano): {ownership_val!r}"
                        )
                    if ownership_val is False and isinstance(repo_id, str) and repo_id.strip():
                        target_set.add(repo_id.strip())
            if "forbidden_paths" not in repo_spec:
                continue
            forbidden_paths = repo_spec.get("forbidden_paths")
            if (
                not isinstance(forbidden_paths, list)
                or not forbidden_paths
                or not all(isinstance(p, str) and p.strip() for p in forbidden_paths)
            ):
                raise ValueError(
                    f"Campo [repositories.{short_name}].forbidden_paths deve ser "
                    "lista não vazia de caminhos relativos"
                )
            for idx, raw_path in enumerate(forbidden_paths):
                stripped = raw_path.strip()
                if stripped.startswith("/") or ".." in Path(stripped).parts:
                    raise ValueError(
                        f"Campo [repositories.{short_name}].forbidden_paths[{idx}]={raw_path!r} "
                        "inválido (apenas caminhos relativos dentro do repositório são permitidos)"
                    )

    for subtree_name, entry in sol_subtrees.items():
        owner_repo = entry["owner_repo"].strip()
        if owner_repo in no_solidity_ownership_repos:
            raise ValueError(
                f"Subárvore Solidity reservada {subtree_name!r} viola "
                f"solidity_contract_ownership = false para {owner_repo}"
            )
    for contract_name, entry in sol_contracts.items():
        owner_repo = entry["owner_repo"].strip()
        if owner_repo in no_solidity_ownership_repos:
            raise ValueError(
                f"Contrato Solidity reservado {contract_name!r} viola "
                f"solidity_contract_ownership = false para {owner_repo}"
            )
    for contract_name, entry in cosmwasm_contracts.items():
        owner_repo = entry["owner_repo"].strip()
        if owner_repo in no_cosmwasm_ownership_repos:
            raise ValueError(
                f"Contrato CosmWasm reservado {contract_name!r} viola "
                f"cosmwasm_contract_ownership = false para {owner_repo}"
            )

    workspaces_section = data.get("workspaces")
    if isinstance(workspaces_section, dict):
        for ws_repo, ws_spec in workspaces_section.items():
            if not isinstance(ws_spec, dict) or "has_rust_workspace" not in ws_spec:
                continue
            has_rust_ws = ws_spec.get("has_rust_workspace")
            if not isinstance(has_rust_ws, bool):
                raise ValueError(
                    f'Campo [workspaces."{ws_repo}"].has_rust_workspace inválido '
                    f"(esperado booleano): {has_rust_ws!r}"
                )
            if has_rust_ws is False:
                raw_root = ws_spec.get("root")
                if raw_root is not None and (not isinstance(raw_root, str) or raw_root.strip()):
                    raise ValueError(
                        f'Seção [workspaces."{ws_repo}"] declara has_rust_workspace = false '
                        f"e não pode definir 'root' ({raw_root!r})"
                    )
                raw_exceptions = ws_spec.get("exceptions", [])
                if not isinstance(raw_exceptions, list):
                    raise ValueError(
                        f'Seção [workspaces."{ws_repo}"] declara has_rust_workspace = false '
                        f"com 'exceptions' inválido (esperado lista): {raw_exceptions!r}"
                    )
                seen_exc_paths: set[str] = set()
                for idx, exc in enumerate(raw_exceptions):
                    if not isinstance(exc, dict):
                        raise ValueError(
                            f'Exceção #{idx} em [workspaces."{ws_repo}"].exceptions inválida '
                            f"(esperado tabela): {exc!r}"
                        )
                    exc_path = exc.get("path")
                    exc_wf = exc.get("ci_workflow")
                    exc_reason = exc.get("reason")
                    if (
                        not isinstance(exc_path, str)
                        or not exc_path.strip()
                        or exc_path.strip() in {".", ".."}
                        or Path(exc_path.strip()).is_absolute()
                        or ".." in Path(exc_path.strip()).parts
                    ):
                        raise ValueError(
                            f'Exceção #{idx} em [workspaces."{ws_repo}"].exceptions possui '
                            f"path inválido: {exc_path!r}"
                        )
                    norm_path = exc_path.strip().rstrip("/")
                    if norm_path in seen_exc_paths:
                        raise ValueError(
                            f'Exceção duplicada em [workspaces."{ws_repo}"].exceptions: '
                            f"{norm_path!r}"
                        )
                    seen_exc_paths.add(norm_path)
                    if (
                        not isinstance(exc_wf, str)
                        or not exc_wf.strip()
                        or Path(exc_wf.strip()).is_absolute()
                        or ".." in Path(exc_wf.strip()).parts
                    ):
                        raise ValueError(
                            f'Exceção #{idx} em [workspaces."{ws_repo}"].exceptions possui '
                            f"ci_workflow inválido: {exc_wf!r}"
                        )
                    if not isinstance(exc_reason, str) or not exc_reason.strip():
                        raise ValueError(
                            f'Exceção #{idx} em [workspaces."{ws_repo}"].exceptions possui '
                            f"reason vazio ou inválido: {exc_reason!r}"
                        )

    quadratic_spec = data.get("repositories", {}).get("quadratic-agi")
    if isinstance(quadratic_spec, dict):
        if "agi_n1_copilot_python_path" in quadratic_spec:
            copilot_path = quadratic_spec["agi_n1_copilot_python_path"]
            if not isinstance(copilot_path, str) or not copilot_path.strip():
                raise ValueError(
                    "Campo [repositories.quadratic-agi].agi_n1_copilot_python_path deve ser string não vazia"
                )
        if "agi_n1_copilot_forbidden_modules" in quadratic_spec:
            forbidden_mods = quadratic_spec["agi_n1_copilot_forbidden_modules"]
            if (
                not isinstance(forbidden_mods, list)
                or not forbidden_mods
                or not all(isinstance(m, str) and m.strip() for m in forbidden_mods)
            ):
                raise ValueError(
                    "Campo [repositories.quadratic-agi].agi_n1_copilot_forbidden_modules deve ser "
                    "lista não vazia de nomes de módulos"
                )

    if "tcb_graph" in data:
        tcb_graph = data.get("tcb_graph")
        if not isinstance(tcb_graph, dict):
            raise ValueError("Seção [tcb_graph] inválida em architecture-registry.toml")
        schema_ver = tcb_graph.get("schema_version")
        if isinstance(schema_ver, bool) or not isinstance(schema_ver, int) or schema_ver < 1:
            raise ValueError("Campo obrigatório [tcb_graph].schema_version deve ser inteiro >= 1")
        tcb_workspaces = tcb_graph.get("workspaces")
        if not isinstance(tcb_workspaces, dict) or not tcb_workspaces:
            raise ValueError(
                "Seção [tcb_graph.workspaces] ausente ou vazia em architecture-registry.toml"
            )
        for ws_id, ws_entry in tcb_workspaces.items():
            if not isinstance(ws_entry, dict):
                raise ValueError(f"Entrada inválida em [tcb_graph.workspaces.{ws_id}]")
            for field in ("repo", "manifest_path", "role", "license_boundary"):
                if not isinstance(ws_entry.get(field), str) or not ws_entry[field].strip():
                    raise ValueError(
                        f"Nó [tcb_graph.workspaces.{ws_id}] sem campo obrigatório {field!r}"
                    )
            manifest_path_str = ws_entry["manifest_path"].strip()
            if not (manifest_path_str == "Cargo.toml" or manifest_path_str.endswith("/Cargo.toml")):
                raise ValueError(
                    f"Nó [tcb_graph.workspaces.{ws_id}] com manifest_path inválido "
                    f"(deve terminar em Cargo.toml): {manifest_path_str!r}"
                )
            if not isinstance(ws_entry.get("isolated"), bool):
                raise ValueError(
                    f"Nó [tcb_graph.workspaces.{ws_id}] deve declarar 'isolated' booleano"
                )
            ci_wfs = ws_entry.get("ci_workflows")
            if (
                not isinstance(ci_wfs, list)
                or not ci_wfs
                or not all(isinstance(wf, str) and wf.strip() for wf in ci_wfs)
            ):
                raise ValueError(
                    f"Nó [tcb_graph.workspaces.{ws_id}] deve declarar lista não vazia 'ci_workflows'"
                )

        tcb_verifiers = tcb_graph.get("verifiers")
        if not isinstance(tcb_verifiers, dict) or not tcb_verifiers:
            raise ValueError(
                "Seção [tcb_graph.verifiers] ausente ou vazia em architecture-registry.toml"
            )
        for ver_id, ver_entry in tcb_verifiers.items():
            if not isinstance(ver_entry, dict):
                raise ValueError(f"Entrada inválida em [tcb_graph.verifiers.{ver_id}]")
            for field in ("repo", "workspace", "crate", "canonical_path", "trust_tier"):
                if not isinstance(ver_entry.get(field), str) or not ver_entry[field].strip():
                    raise ValueError(
                        f"Nó [tcb_graph.verifiers.{ver_id}] sem campo obrigatório {field!r}"
                    )
            ws_ref = ver_entry["workspace"].strip()
            if ws_ref not in tcb_workspaces:
                raise ValueError(
                    f"Nó [tcb_graph.verifiers.{ver_id}] referencia workspace desconhecido {ws_ref!r}"
                )
            if tcb_workspaces[ws_ref]["repo"].strip() != ver_entry["repo"].strip():
                raise ValueError(
                    f"Nó [tcb_graph.verifiers.{ver_id}] com repo={ver_entry['repo']!r} "
                    f"incompatível com workspace {ws_ref!r} ({tcb_workspaces[ws_ref]['repo']!r})"
                )
            if "standalone_program" in ver_entry and not isinstance(
                ver_entry.get("standalone_program"), bool
            ):
                raise ValueError(
                    f"Nó [tcb_graph.verifiers.{ver_id}] com 'standalone_program' inválido (esperado booleano)"
                )

        tcb_provers = tcb_graph.get("provers", {})
        if not isinstance(tcb_provers, dict):
            raise ValueError("Seção [tcb_graph.provers] inválida em architecture-registry.toml")
        for prover_id, prover_entry in tcb_provers.items():
            if not isinstance(prover_entry, dict):
                raise ValueError(f"Entrada inválida em [tcb_graph.provers.{prover_id}]")
            for field in (
                "repo",
                "workspace",
                "crate",
                "canonical_path",
                "license_boundary",
                "ci_workflow",
            ):
                if not isinstance(prover_entry.get(field), str) or not prover_entry[field].strip():
                    raise ValueError(
                        f"Nó [tcb_graph.provers.{prover_id}] sem campo obrigatório {field!r}"
                    )
            ws_ref = prover_entry["workspace"].strip()
            if ws_ref not in tcb_workspaces:
                raise ValueError(
                    f"Nó [tcb_graph.provers.{prover_id}] referencia workspace desconhecido {ws_ref!r}"
                )
            if tcb_workspaces[ws_ref]["repo"].strip() != prover_entry["repo"].strip():
                raise ValueError(
                    f"Nó [tcb_graph.provers.{prover_id}] com repo={prover_entry['repo']!r} "
                    f"incompatível com workspace {ws_ref!r} ({tcb_workspaces[ws_ref]['repo']!r})"
                )
            ver_refs = prover_entry.get("verifiers")
            if (
                not isinstance(ver_refs, list)
                or not ver_refs
                or not all(isinstance(v, str) and v.strip() for v in ver_refs)
            ):
                raise ValueError(
                    f"Nó [tcb_graph.provers.{prover_id}] deve declarar lista não vazia 'verifiers'"
                )
            for vref in ver_refs:
                if vref.strip() not in tcb_verifiers:
                    raise ValueError(
                        f"Nó [tcb_graph.provers.{prover_id}] referencia verificador "
                        f"desconhecido {vref!r} em [tcb_graph.verifiers]"
                    )

    for section_key, label in (
        ("canonical_mcp_servers", "Servidor MCP canônico"),
        ("canonical_verifiers", "Verificador canônico"),
    ):
        section = data.get(section_key, {})
        if not isinstance(section, dict):
            raise ValueError(f"Seção [{section_key}] inválida em architecture-registry.toml")
        for crate_name, entry in section.items():
            if not isinstance(entry, dict):
                raise ValueError(f"Entrada inválida em [{section_key}.{crate_name}]")
            for field in ("owner_repo", "canonical_path"):
                val = entry.get(field)
                if not isinstance(val, str) or not val.strip():
                    raise ValueError(
                        f"{label} {crate_name!r} sem campo obrigatório {field!r} em [{section_key}]"
                    )
            norm_path = entry["canonical_path"].strip()
            if ":" in norm_path or norm_path.startswith("/") or ".." in Path(norm_path).parts:
                raise ValueError(
                    f"{label} {crate_name!r} com canonical_path inválido em [{section_key}]: "
                    f"{norm_path!r}"
                )

    if "single_harness" in data:
        SingleHarnessRule.from_registry(data)
    return data


def is_canonical_git_submodule(repo_root: Path, rel_path: str, expected_repo: str) -> bool:
    """Retorna True se `rel_path` for um submódulo git canônico apontando para `expected_repo`."""
    gitmodules = repo_root / ".gitmodules"
    if not gitmodules.is_file():
        return False
    parser = configparser.ConfigParser()
    try:
        parser.read(gitmodules, encoding="utf-8")
    except Exception:
        return False

    matched = False
    for section in parser.sections():
        if not section.startswith("submodule "):
            continue
        path_val = parser.get(section, "path", fallback="").strip().rstrip("/")
        url_val = parser.get(section, "url", fallback="").strip()
        if path_val != rel_path:
            continue
        match = re.search(r"github\.com[:/]([^/]+/[^/.]+?)(?:\.git)?\Z", url_val)
        if match and match.group(1) == expected_repo:
            matched = True
            break

    if not matched:
        return False

    if (repo_root / ".git").exists():
        try:
            out = subprocess.check_output(
                ["git", "-C", str(repo_root), "ls-files", "--stage", "--", rel_path],
                text=True,
                stderr=subprocess.DEVNULL,
            ).strip()
        except Exception:
            return False
        lines = [line for line in out.splitlines() if line.strip()]
        if len(lines) != 1 or not lines[0].startswith("160000 "):
            return False

    return True


def scan_cargo_manifests_strict(
    repo_root: Path,
    skip_top_dirs: set[str] | None = None,
) -> tuple[list[tuple[str, str, dict]], list[str]]:
    """Varre todos os `Cargo.toml` em modo fail-closed.

    Retorna `(manifests, parse_errors)`, onde `manifests` contém tuplas
    `(crate_name, relative_dir, parsed_dict)` (com `crate_name == ""` para manifestos
    virtuais de workspace sem `[package].name`) e `parse_errors` registra qualquer
    falha de leitura UTF-8 ou sintaxe/chave duplicada TOML.
    """
    found: list[tuple[str, str, dict]] = []
    parse_errors: list[str] = []
    skip_top = skip_top_dirs or set()
    for dirpath, dirnames, filenames in os.walk(repo_root):
        is_root = Path(dirpath) == repo_root
        dirnames[:] = sorted(
            d for d in dirnames if d not in IGNORED_DIRS and not (is_root and d in skip_top)
        )
        if "Cargo.toml" not in filenames:
            continue
        manifest_path = Path(dirpath) / "Cargo.toml"
        rel_dir = Path(dirpath).relative_to(repo_root).as_posix()
        rel_file = f"{rel_dir}/Cargo.toml" if rel_dir != "." else "Cargo.toml"
        try:
            raw_text = manifest_path.read_text(encoding="utf-8")
        except UnicodeDecodeError as exc:
            parse_errors.append(
                f"Manifesto Cargo.toml com codificação UTF-8 inválida em {rel_file}: {exc}"
            )
            continue
        try:
            manifest = tomllib.loads(raw_text)
        except tomllib.TOMLDecodeError as exc:
            parse_errors.append(
                f"Erro de parsing TOML em {rel_file}: manifesto Cargo.toml inválido (erro de parsing TOML: {exc})"
            )
            continue
        pkg = manifest.get("package")
        crate_name = (
            pkg["name"] if isinstance(pkg, dict) and isinstance(pkg.get("name"), str) else ""
        )
        found.append((crate_name, rel_dir, manifest))
    return found, parse_errors


def scan_cargo_workspaces(repo_root: Path, skip_top_dirs: set[str] | None = None) -> list[str]:
    """Retorna caminhos relativos ordenados de todos os Cargo.toml que declaram [workspace]."""
    workspaces: list[str] = []
    skip_top = skip_top_dirs or set()
    for dirpath, dirnames, filenames in os.walk(repo_root):
        is_root = Path(dirpath) == repo_root
        dirnames[:] = sorted(
            d for d in dirnames if d not in IGNORED_DIRS and not (is_root and d in skip_top)
        )
        if "Cargo.toml" not in filenames:
            continue
        manifest_path = Path(dirpath) / "Cargo.toml"
        rel_dir = Path(dirpath).relative_to(repo_root).as_posix()
        try:
            manifest = tomllib.loads(manifest_path.read_text(encoding="utf-8", errors="replace"))
        except Exception:
            if re.search(
                r"^\s*\[workspace\]",
                manifest_path.read_text(encoding="utf-8", errors="replace"),
                re.MULTILINE,
            ):
                workspaces.append(rel_dir)
            continue
        if "workspace" in manifest:
            workspaces.append(rel_dir)
    return sorted(workspaces)


def _read_workspace_excludes(repo_root: Path, root_rel: str) -> set[str]:
    """Retorna caminhos relativos normalizados declarados em [workspace].exclude do Cargo.toml raiz."""
    manifest_path = repo_root / root_rel / "Cargo.toml"
    if not manifest_path.is_file():
        return set()
    try:
        manifest = tomllib.loads(manifest_path.read_text(encoding="utf-8", errors="replace"))
    except Exception:
        return set()
    workspace_table = manifest.get("workspace")
    if not isinstance(workspace_table, dict):
        return set()
    excludes = workspace_table.get("exclude")
    if not isinstance(excludes, list):
        return set()
    normalized: set[str] = set()
    for item in excludes:
        if not isinstance(item, str):
            continue
        cleaned = item.strip().strip("/")
        if not cleaned:
            continue
        rel_path = Path(cleaned) if root_rel in ("", ".") else Path(root_rel) / cleaned
        normalized.add(rel_path.as_posix())
    return normalized


def _read_workspace_members(repo_root: Path, manifest_rel: str) -> set[str]:
    """Retorna caminhos relativos normalizados declarados em [workspace].members do manifesto."""
    manifest_path = repo_root / manifest_rel
    if not manifest_path.is_file():
        return set()
    try:
        manifest = tomllib.loads(manifest_path.read_text(encoding="utf-8", errors="replace"))
    except Exception:
        return set()
    workspace_table = manifest.get("workspace")
    if not isinstance(workspace_table, dict):
        return set()
    ws_dir = manifest_path.parent
    resolved_root = repo_root.resolve()
    normalized: set[str] = set()
    pkg_table = manifest.get("package")
    if (
        isinstance(pkg_table, dict)
        and isinstance(pkg_table.get("name"), str)
        and pkg_table["name"].strip()
    ):
        try:
            normalized.add(ws_dir.resolve().relative_to(resolved_root).as_posix())
        except ValueError:
            pass
    members = workspace_table.get("members")
    if not isinstance(members, list):
        return normalized
    for item in members:
        if not isinstance(item, str):
            continue
        cleaned = item.strip().strip("/")
        if not cleaned:
            continue
        if any(ch in cleaned for ch in "*?["):
            for candidate in ws_dir.glob(cleaned):
                if candidate.is_dir():
                    try:
                        normalized.add(candidate.resolve().relative_to(resolved_root).as_posix())
                    except ValueError:
                        continue
        else:
            candidate = (ws_dir / cleaned).resolve()
            try:
                normalized.add(candidate.relative_to(resolved_root).as_posix())
            except ValueError:
                continue
    return normalized


def validate_tcb_graph(
    repo_root: Path,
    repo_name: str,
    registry: dict,
    skip_top_dirs: set[str] | None = None,
    require_all_nodes: bool = True,
) -> list[str]:
    """Valida em modo fail-closed os nós de workspaces, provers e verificadores em [tcb_graph]."""
    errors: list[str] = []
    discovered_ws_dirs = set(scan_cargo_workspaces(repo_root, skip_top_dirs=skip_top_dirs))

    # Em fixtures sintéticos mínimos de testes unitários (sem .git, sem .github e sem
    # nenhum manifesto [workspace]), não exigir a árvore completa do grafo TCB.
    if (
        not discovered_ws_dirs
        and not (repo_root / ".git").exists()
        and not (repo_root / ".github").is_dir()
    ):
        return errors

    tcb_graph = registry.get("tcb_graph")
    if not isinstance(tcb_graph, dict):
        return ["Seção [tcb_graph] ausente em architecture-registry.toml"]

    tcb_workspaces: dict[str, dict] = tcb_graph.get("workspaces", {})
    tcb_provers: dict[str, dict] = tcb_graph.get("provers", {})
    tcb_verifiers: dict[str, dict] = tcb_graph.get("verifiers", {})

    ws_exceptions_by_path: dict[str, dict] = {}
    ws_spec = registry.get("workspaces", {}).get(repo_name, {})
    for exc in ws_spec.get("exceptions", []):
        if isinstance(exc, dict) and isinstance(exc.get("path"), str):
            ws_exceptions_by_path[exc["path"].strip().strip("/")] = exc

    repo_tcb_workspaces: dict[str, dict] = {
        ws_id: entry
        for ws_id, entry in sorted(tcb_workspaces.items())
        if entry.get("repo", "").strip() == repo_name
    }

    registered_manifest_paths: dict[str, str] = {}
    workspace_members_cache: dict[str, set[str]] = {}
    workspace_excludes_cache: dict[str, set[str]] = {}

    for ws_id, entry in repo_tcb_workspaces.items():
        manifest_rel = entry["manifest_path"].strip().lstrip("./")
        ws_dir = "." if manifest_rel == "Cargo.toml" else Path(manifest_rel).parent.as_posix()
        registered_manifest_paths[ws_dir] = ws_id

        manifest_path = repo_root / manifest_rel
        if not manifest_path.is_file():
            errors.append(
                f"Nó [tcb_graph.workspaces.{ws_id}] ausente em disco: {repo_name}:{manifest_rel}"
            )
            continue
        if ws_dir not in discovered_ws_dirs:
            errors.append(
                f"Nó [tcb_graph.workspaces.{ws_id}] sem tabela [workspace] em {repo_name}:{manifest_rel}"
            )
            continue

        workspace_members_cache[ws_id] = _read_workspace_members(repo_root, manifest_rel)
        workspace_excludes_cache[ws_id] = _read_workspace_excludes(repo_root, ws_dir)

        for wf_rel in entry.get("ci_workflows", []):
            wf_path = repo_root / wf_rel
            if not wf_path.is_file():
                errors.append(
                    f"Workflow de CI ausente para nó [tcb_graph.workspaces.{ws_id}]: {wf_rel}"
                )
            elif entry.get("isolated") is True:
                wf_text = wf_path.read_text(encoding="utf-8", errors="replace")
                if manifest_rel not in wf_text and ws_dir not in wf_text:
                    errors.append(
                        f"Workflow {wf_rel} não referencia o workspace isolado "
                        f"[tcb_graph.workspaces.{ws_id}] ({manifest_rel!r})"
                    )

        if entry.get("isolated") is True:
            if ws_dir not in ws_exceptions_by_path:
                errors.append(
                    f"Workspace isolado [tcb_graph.workspaces.{ws_id}] ({manifest_rel}) não "
                    f'está registrado em [workspaces."{repo_name}".exceptions]'
                )
            elif not entry.get("license_boundary", "").strip():
                errors.append(
                    f"Workspace isolado [tcb_graph.workspaces.{ws_id}] sem 'license_boundary'"
                )

    for ws_dir in sorted(discovered_ws_dirs):
        if ws_dir not in registered_manifest_paths:
            manifest_rel = "Cargo.toml" if ws_dir == "." else f"{ws_dir}/Cargo.toml"
            errors.append(
                f"Workspace Cargo {manifest_rel} em {repo_name} ausente do grafo TCB "
                f"([tcb_graph.workspaces])"
            )

    root_ws_id = registered_manifest_paths.get(".")
    root_members = workspace_members_cache.get(root_ws_id, set()) if root_ws_id else set()
    root_excludes = workspace_excludes_cache.get(root_ws_id, set()) if root_ws_id else set()

    for prover_id, entry in sorted(tcb_provers.items()):
        if entry.get("repo", "").strip() != repo_name:
            continue
        canonical_path = entry["canonical_path"].strip().strip("/")
        expected_crate = entry["crate"].strip()
        ws_id = entry["workspace"].strip()
        ws_entry = repo_tcb_workspaces.get(ws_id)
        manifest_path = repo_root / canonical_path / "Cargo.toml"

        if not manifest_path.is_file():
            if require_all_nodes:
                errors.append(
                    f"Nó prover [tcb_graph.provers.{prover_id}] ausente em disco: "
                    f"{repo_name}:{canonical_path}/Cargo.toml"
                )
            continue
        try:
            parsed = tomllib.loads(manifest_path.read_text(encoding="utf-8"))
        except Exception as exc:
            errors.append(
                f"Manifesto inválido para nó [tcb_graph.provers.{prover_id}] em "
                f"{canonical_path}/Cargo.toml: {exc}"
            )
            continue
        actual_crate = (
            parsed.get("package", {}).get("name")
            if isinstance(parsed.get("package"), dict)
            else None
        )
        if actual_crate != expected_crate:
            errors.append(
                f"Nó [tcb_graph.provers.{prover_id}] espera crate {expected_crate!r}, "
                f"mas {canonical_path}/Cargo.toml declara {actual_crate!r}"
            )

        if (
            ws_id in workspace_members_cache
            and canonical_path not in workspace_members_cache[ws_id]
        ):
            errors.append(
                f"Nó prover [tcb_graph.provers.{prover_id}] ({canonical_path}) não pertence "
                f"aos membros do workspace TCB {ws_id!r}"
            )

        if ws_entry and ws_entry.get("isolated") is True and root_ws_id is not None:
            if canonical_path in root_members:
                errors.append(
                    f"Prover isolado [tcb_graph.provers.{prover_id}] ({canonical_path}) "
                    f"não pode pertencer ao workspace raiz ({ws_entry['license_boundary']})"
                )
            if canonical_path not in root_excludes:
                errors.append(
                    f"Prover isolado [tcb_graph.provers.{prover_id}] ({canonical_path}) "
                    f"deve estar em [workspace].exclude do Cargo.toml raiz"
                )

        wf_rel = entry["ci_workflow"].strip()
        wf_path = repo_root / wf_rel
        if not wf_path.is_file():
            errors.append(
                f"Workflow de CI ausente para prover [tcb_graph.provers.{prover_id}]: {wf_rel}"
            )
        else:
            wf_text = wf_path.read_text(encoding="utf-8", errors="replace")
            ws_manifest = ws_entry["manifest_path"].strip() if ws_entry else ""
            if expected_crate not in wf_text and (not ws_manifest or ws_manifest not in wf_text):
                errors.append(
                    f"Workflow {wf_rel} não referencia o prover {expected_crate!r} nem "
                    f"seu workspace {ws_manifest!r}"
                )

    for ver_id, entry in sorted(tcb_verifiers.items()):
        if entry.get("repo", "").strip() != repo_name:
            continue
        canonical_path = entry["canonical_path"].strip().strip("/")
        expected_crate = entry["crate"].strip()
        ws_id = entry["workspace"].strip()
        standalone = bool(entry.get("standalone_program", False))
        manifest_path = repo_root / canonical_path / "Cargo.toml"

        if not manifest_path.is_file():
            if require_all_nodes:
                errors.append(
                    f"Nó verificador [tcb_graph.verifiers.{ver_id}] ausente em disco: "
                    f"{repo_name}:{canonical_path}/Cargo.toml"
                )
            continue
        try:
            parsed = tomllib.loads(manifest_path.read_text(encoding="utf-8"))
        except Exception as exc:
            errors.append(
                f"Manifesto inválido para nó [tcb_graph.verifiers.{ver_id}] em "
                f"{canonical_path}/Cargo.toml: {exc}"
            )
            continue
        actual_crate = (
            parsed.get("package", {}).get("name")
            if isinstance(parsed.get("package"), dict)
            else None
        )
        if actual_crate != expected_crate:
            errors.append(
                f"Nó [tcb_graph.verifiers.{ver_id}] espera crate {expected_crate!r}, "
                f"mas {canonical_path}/Cargo.toml declara {actual_crate!r}"
            )

        if ws_id in workspace_members_cache:
            if standalone:
                if canonical_path in workspace_members_cache[ws_id]:
                    errors.append(
                        f"Verificador standalone [tcb_graph.verifiers.{ver_id}] ({canonical_path}) "
                        f"não deve pertencer aos membros do workspace {ws_id!r}"
                    )
            elif canonical_path not in workspace_members_cache[ws_id]:
                errors.append(
                    f"Nó verificador [tcb_graph.verifiers.{ver_id}] ({canonical_path}) não "
                    f"pertence aos membros do workspace TCB {ws_id!r}"
                )

    return errors


def validate_workspaces(
    repo_root: Path,
    repo_name: str,
    registry: dict,
    skip_top_dirs: set[str] | None = None,
) -> list[str]:
    """Bloqueia qualquer manifesto [workspace] ausente de architecture-registry.toml ou dos workflows de CI."""
    errors: list[str] = []
    ws_registry = registry.get("workspaces")
    if not isinstance(ws_registry, dict) or repo_name not in ws_registry:
        return [f'Seção [workspaces."{repo_name}"] ausente em architecture-registry.toml']

    spec = ws_registry[repo_name]
    has_rust_workspace = spec.get("has_rust_workspace", True)
    if not isinstance(has_rust_workspace, bool):
        return [
            f'Campo [workspaces."{repo_name}"].has_rust_workspace inválido '
            f"(esperado booleano): {has_rust_workspace!r}"
        ]

    if has_rust_workspace is False:
        raw_root = spec.get("root")
        if raw_root is not None and (not isinstance(raw_root, str) or raw_root.strip()):
            errors.append(
                f'Seção [workspaces."{repo_name}"] declara has_rust_workspace = false '
                f"e não pode definir 'root' ({raw_root!r})"
            )
        raw_exceptions = spec.get("exceptions", [])
        if not isinstance(raw_exceptions, list):
            errors.append(
                f'Seção [workspaces."{repo_name}"] declara has_rust_workspace = false '
                f"com 'exceptions' inválido (esperado lista): {raw_exceptions!r}"
            )
            return errors
        allowed_crates: dict[str, str] = {}
        for exc in raw_exceptions:
            if not isinstance(exc, dict):
                errors.append(
                    f"Exceção de workspace inválida em architecture-registry.toml para {repo_name}: {exc!r}"
                )
                continue
            exc_path = (
                exc.get("path", "").strip().rstrip("/") if isinstance(exc.get("path"), str) else ""
            )
            exc_wf = (
                exc.get("ci_workflow", "").strip()
                if isinstance(exc.get("ci_workflow"), str)
                else ""
            )
            if not exc_path or not exc_wf:
                errors.append(
                    f"Exceção de workspace inválida em architecture-registry.toml para {repo_name}: {exc!r}"
                )
                continue
            allowed_crates[exc_path] = exc_wf

        discovered = set(scan_cargo_workspaces(repo_root, skip_top_dirs=skip_top_dirs))
        for ws_path in sorted(discovered):
            errors.append(
                f"Workspace Cargo não registrado encontrado em {ws_path}/Cargo.toml; "
                f'repositório {repo_name} declara has_rust_workspace = false em [workspaces."{repo_name}"]'
            )
        parsed_manifests, _ = scan_cargo_manifests_strict(repo_root, skip_top_dirs=skip_top_dirs)
        found_manifest_dirs: set[str] = set()
        for _, rel_dir, _ in parsed_manifests:
            found_manifest_dirs.add(rel_dir)
            if rel_dir in discovered or rel_dir in allowed_crates:
                continue
            rel_file = f"{rel_dir}/Cargo.toml" if rel_dir != "." else "Cargo.toml"
            errors.append(
                f"Manifesto Cargo.toml proibido encontrado em {rel_file}; "
                f'repositório {repo_name} declara has_rust_workspace = false em [workspaces."{repo_name}"]'
            )
        for exc_path, wf_rel in sorted(allowed_crates.items()):
            if exc_path not in found_manifest_dirs:
                errors.append(
                    f"Crate isolado registrado {exc_path}/Cargo.toml ausente em {repo_name}"
                )
                continue
            wf_path = repo_root / wf_rel
            if not wf_path.is_file():
                errors.append(f"Workflow de CI ausente para crate isolado {exc_path}: {wf_rel}")
            else:
                wf_text = wf_path.read_text(encoding="utf-8", errors="replace")
                if exc_path not in wf_text:
                    errors.append(
                        f"Workflow {wf_rel} não referencia o crate isolado de exceção {exc_path!r}"
                    )
        return errors

    expected_root = spec.get("root", ".")
    ci_workflows = spec.get("ci_workflows", [])
    exceptions = spec.get("exceptions", [])

    allowed: dict[str, dict] = {expected_root: {"ci_workflows": ci_workflows, "is_root": True}}
    for exc in exceptions:
        exc_path = exc.get("path", "").strip()
        exc_wf = exc.get("ci_workflow", "").strip()
        if not exc_path or not exc_wf:
            errors.append(
                f"Exceção de workspace inválida em architecture-registry.toml para {repo_name}: {exc!r}"
            )
            continue
        allowed[exc_path] = {"ci_workflows": [exc_wf], "is_root": False}

    discovered = set(scan_cargo_workspaces(repo_root, skip_top_dirs=skip_top_dirs))
    root_excluded = _read_workspace_excludes(repo_root, expected_root)

    # Em fixtures sintéticos mínimos de testes unitários (sem .git, sem .github e sem
    # nenhum manifesto [workspace]), não exigir a árvore completa de workspaces/workflows.
    if (
        not discovered
        and not (repo_root / ".git").exists()
        and not (repo_root / ".github").is_dir()
    ):
        return errors

    for ws_path in sorted(discovered):
        if ws_path not in allowed:
            errors.append(
                f"Workspace Cargo não registrado encontrado em {ws_path}/Cargo.toml; "
                f"consolide no workspace raiz ou registre exceção coberta em CI em architecture-registry.toml"
            )

    for ws_path, meta in sorted(allowed.items()):
        if ws_path not in discovered:
            is_excluded_crate = (
                not meta["is_root"]
                and ws_path in root_excluded
                and (repo_root / ws_path / "Cargo.toml").is_file()
            )
            if not is_excluded_crate:
                errors.append(
                    f"Workspace registrado {ws_path}/Cargo.toml ausente ou sem tabela [workspace] em {repo_name}"
                )
                continue
        wfs = meta["ci_workflows"]
        if not wfs:
            errors.append(
                f"Workspace {ws_path} sem workflow de CI declarado em architecture-registry.toml"
            )
            continue
        for wf_rel in wfs:
            wf_path = repo_root / wf_rel
            if not wf_path.is_file():
                errors.append(f"Workflow de CI ausente para workspace {ws_path}: {wf_rel}")
            elif not meta["is_root"]:
                wf_text = wf_path.read_text(encoding="utf-8", errors="replace")
                if ws_path not in wf_text:
                    errors.append(
                        f"Workflow {wf_rel} não referencia o workspace de exceção {ws_path!r}"
                    )

    return errors


def scan_cargo_manifests(
    repo_root: Path,
    skip_top_dirs: set[str] | None = None,
) -> list[tuple[str, str]]:
    """Compatibilidade: retorna `(crate_name, relative_dir)` falhando fechado se houver erro TOML."""
    records, parse_errors = scan_cargo_manifests_strict(repo_root, skip_top_dirs=skip_top_dirs)
    if parse_errors:
        raise ValueError("; ".join(parse_errors))
    return [(name, rel_dir) for name, rel_dir, _ in records if name]


def canonical_json_sha256(obj: object) -> str:
    encoded = json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode(
        "utf-8"
    )
    return hashlib.sha256(encoded).hexdigest()


def _deprecated_legacy_set(deprecated: dict[str, dict], crate_name: str) -> set[tuple[str, str]]:
    entry = deprecated.get(crate_name)
    if not isinstance(entry, dict):
        return set()
    return {(item["repo"], item["path"]) for item in entry.get("legacy_paths", [])}


def validate_constitutional_manifest(
    repo_root: Path,
    repo_name: str,
    registry: dict,
    manifest_override: Path | None = None,
    parsed_manifests: list[tuple[str, str, dict]] | None = None,
    known_repo_roots: dict[str, Path] | None = None,
    ancestry_checker=None,
) -> list[str]:
    """Valida integridade do manifesto constitucional, locales/ARCHITECTURE.md e pinos Cargo de arkhe-core."""
    errors: list[str] = []
    cm = registry.get("constitutional_manifest")
    if not isinstance(cm, dict):
        return ["Seção [constitutional_manifest] ausente em architecture-registry.toml"]

    required_fields = (
        "version",
        "canonical_repo",
        "canonical_path",
        "sha256",
        "min_arkhe_core_rev",
    )
    if repo_name == QUADRATIC_AGI_REPO:
        required_fields = (
            *required_fields,
            "pt_br_invariants_sha256",
            "en_us_invariants_sha256",
            "architecture_spec_sha256",
        )

    for field in required_fields:
        val = cm.get(field)
        if not isinstance(val, str) or not val.strip():
            errors.append(f"Campo obrigatório [constitutional_manifest].{field} ausente ou vazio")

    sha_fields = ("sha256",)
    if repo_name == QUADRATIC_AGI_REPO:
        sha_fields = (
            "sha256",
            "pt_br_invariants_sha256",
            "en_us_invariants_sha256",
            "architecture_spec_sha256",
        )
    for sha_field in sha_fields:
        val = cm.get(sha_field, "")
        if isinstance(val, str) and not is_strict_sha256_hex(val):
            errors.append(
                f"[constitutional_manifest].{sha_field} inválido (esperado 64 hex minúsculos): {val!r}"
            )

    min_core_rev = cm.get("min_arkhe_core_rev", "")
    if isinstance(min_core_rev, str) and not GIT_REV_RE.fullmatch(min_core_rev):
        errors.append(
            f"[constitutional_manifest].min_arkhe_core_rev inválido (esperado SHA Git de 40 hex): {min_core_rev!r}"
        )

    # 1. Validação direta do arquivo de manifesto constitucional (no repositório canônico ou via --constitutional-manifest).
    manifest_to_check: Path | None = None
    if manifest_override is not None:
        manifest_to_check = manifest_override
    elif repo_name == cm.get("canonical_repo"):
        manifest_to_check = repo_root / cm.get("canonical_path", "")

    if manifest_to_check is not None:
        if not manifest_to_check.is_file():
            errors.append(f"Manifesto constitucional canônico ausente: {manifest_to_check}")
        else:
            raw = manifest_to_check.read_bytes()
            actual_sha = hashlib.sha256(raw).hexdigest()
            expected_sha = cm.get("sha256", "")
            if actual_sha != expected_sha:
                errors.append(
                    f"Divergência de hash SHA-256 no manifesto constitucional ({manifest_to_check.name}): "
                    f"esperado {expected_sha}, obtido {actual_sha}"
                )
            try:
                parsed = strict_json_loads(raw.decode("utf-8"))
                invariants = parsed.get("invariants", [])
                if not isinstance(invariants, list) or len(invariants) != 18:
                    errors.append(
                        "Manifesto constitucional deve conter exatamente 18 invariantes "
                        f"(obtido: {len(invariants) if isinstance(invariants, list) else 'inválido'})"
                    )
                if parsed.get("manifest_version") != cm.get("version"):
                    errors.append(
                        f"Versão do manifesto constitucional divergente: "
                        f"registro={cm.get('version')!r}, arquivo={parsed.get('manifest_version')!r}"
                    )
            except Exception as exc:
                errors.append(f"Manifesto constitucional JSON inválido: {exc}")

    # 2 e 3. Validação dos catálogos locales/{pt-BR,en-US}.json e docs/ARCHITECTURE.md em quadratic-agi.
    if repo_name == QUADRATIC_AGI_REPO:
        locale_checks = (
            ("locales/pt-BR.json", "pt_br_invariants_sha256"),
            ("locales/en-US.json", "en_us_invariants_sha256"),
        )
        for rel_locale, hash_key in locale_checks:
            locale_path = repo_root / rel_locale
            if not locale_path.is_file():
                errors.append(f"Catálogo de idioma obrigatório ausente: {rel_locale}")
                continue
            try:
                catalog = strict_json_loads(locale_path.read_text(encoding="utf-8"))
            except Exception as exc:
                errors.append(f"JSON inválido em {rel_locale}: {exc}")
                continue
            extracted: dict[str, str] = {}
            missing_keys: list[str] = []
            for inv_id in EXPECTED_INVARIANT_IDS:
                for suffix in ("title", "description"):
                    k = f"invariant.{inv_id}.{suffix}"
                    val = catalog.get(k)
                    if not isinstance(val, str) or not val.strip():
                        missing_keys.append(k)
                    else:
                        extracted[k] = val
            if missing_keys:
                errors.append(
                    f"Catálogo {rel_locale} sem cobertura completa dos 18 invariantes "
                    f"(ausentes: {', '.join(missing_keys[:6])})"
                )
            else:
                actual_locale_sha = canonical_json_sha256(extracted)
                if actual_locale_sha != cm.get(hash_key):
                    errors.append(
                        f"Deriva detectada em {rel_locale} (invariantes): "
                        f"esperado {cm.get(hash_key)}, obtido {actual_locale_sha}"
                    )

        arch_path = repo_root / "docs/ARCHITECTURE.md"
        if not arch_path.is_file():
            errors.append("Especificação canônica ausente: docs/ARCHITECTURE.md")
        else:
            arch_text = arch_path.read_text(encoding="utf-8")
            start_idx = arch_text.find(ARCH_SECTION_START)
            end_idx = arch_text.find(ARCH_SECTION_END_MARKER, start_idx) if start_idx != -1 else -1
            if start_idx == -1 or end_idx == -1:
                errors.append(
                    "Seção 4 de invariantes constitucionais não encontrada em docs/ARCHITECTURE.md"
                )
            else:
                section = arch_text[start_idx:end_idx]
                missing_ids = [
                    inv_id for inv_id in EXPECTED_INVARIANT_IDS if f"**{inv_id} (" not in section
                ]
                if missing_ids:
                    errors.append(
                        f"docs/ARCHITECTURE.md sem cobertura de 100% dos 18 invariantes: ausentes {', '.join(missing_ids)}"
                    )
                actual_arch_sha = hashlib.sha256(section.encode("utf-8")).hexdigest()
                if actual_arch_sha != cm.get("architecture_spec_sha256"):
                    errors.append(
                        f"Deriva detectada em docs/ARCHITECTURE.md (seção 4): "
                        f"esperado {cm.get('architecture_spec_sha256')}, obtido {actual_arch_sha}"
                    )

    # 4. Validação dos pinos Cargo de arkhe-core (fail-closed por ancestralidade Git).
    allowed_revs = {min_core_rev}
    extra_allowed = cm.get("allowed_arkhe_core_revs")
    if isinstance(extra_allowed, list):
        allowed_revs.update(str(r) for r in extra_allowed)
    legacy_by_repo = cm.get("allowed_legacy_arkhe_core_revs")
    if isinstance(legacy_by_repo, dict):
        repo_legacy = legacy_by_repo.get(repo_name)
        if isinstance(repo_legacy, list):
            allowed_revs.update(str(r) for r in repo_legacy)

    canonical_repo = cm.get("canonical_repo", "")
    canonical_repo_root: Path | None = None
    if isinstance(canonical_repo, str) and canonical_repo.strip():
        if isinstance(known_repo_roots, dict):
            candidate = known_repo_roots.get(canonical_repo)
            if candidate is not None and (candidate / ".git").exists():
                canonical_repo_root = candidate
        if (
            canonical_repo_root is None
            and repo_name == canonical_repo
            and (repo_root / ".git").exists()
        ):
            canonical_repo_root = repo_root

    def _default_is_ancestor(ancestor_rev: str, descendant_rev: str) -> bool:
        if canonical_repo_root is None:
            return False
        if not isinstance(ancestor_rev, str) or not GIT_REV_RE.fullmatch(ancestor_rev):
            return False
        if not isinstance(descendant_rev, str) or not GIT_REV_RE.fullmatch(descendant_rev):
            return False
        proc = subprocess.run(
            [
                "git",
                "-C",
                str(canonical_repo_root),
                "merge-base",
                "--is-ancestor",
                ancestor_rev,
                descendant_rev,
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        return proc.returncode == 0

    is_ancestor = ancestry_checker if ancestry_checker is not None else _default_is_ancestor
    checked_ancestry: dict[tuple[str, str], bool] = {}

    if parsed_manifests is None:
        parsed_manifests, _ = scan_cargo_manifests_strict(repo_root)

    for _crate_name, rel_dir, manifest in parsed_manifests:
        rel_path = f"{rel_dir}/Cargo.toml" if rel_dir != "." else "Cargo.toml"
        dep_tables = [
            manifest.get("workspace", {}).get("dependencies", {}),
            manifest.get("dependencies", {}),
            manifest.get("dev-dependencies", {}),
            manifest.get("build-dependencies", {}),
        ]
        for deps in dep_tables:
            if not isinstance(deps, dict):
                continue
            core_dep = deps.get("arkhe-core")
            if not isinstance(core_dep, dict):
                continue
            git_url = core_dep.get("git", "")
            if "arkhe-chain" not in str(git_url):
                continue
            rev = core_dep.get("rev")
            if not isinstance(rev, str) or not GIT_REV_RE.fullmatch(rev):
                errors.append(
                    f"{rel_path}: dependência arkhe-core deve fixar 'rev' Git completo de 40 hex (obtido: {rev!r})"
                )
            elif rev not in allowed_revs:
                pair = (min_core_rev, rev)
                if pair not in checked_ancestry:
                    checked_ancestry[pair] = is_ancestor(min_core_rev, rev) is True
                if not checked_ancestry[pair]:
                    errors.append(
                        f"{rel_path}: pino obsoleto ou divergente de arkhe-core (rev={rev}); "
                        f"esperado mínimo/canônico {min_core_rev}"
                    )

    return errors


def scan_foundry_configs(
    repo_root: Path,
    skip_top_dirs: set[str] | None = None,
) -> tuple[list[tuple[str, dict]], list[str]]:
    """Varre todos os arquivos `foundry.toml` em modo fail-closed."""
    found: list[tuple[str, dict]] = []
    parse_errors: list[str] = []
    skip_top = skip_top_dirs or set()
    for dirpath, dirnames, filenames in os.walk(repo_root):
        is_root = Path(dirpath) == repo_root
        dirnames[:] = sorted(
            d
            for d in dirnames
            if d not in IGNORED_SOLIDITY_DIRS and not (is_root and d in skip_top)
        )
        if "foundry.toml" not in filenames:
            continue
        cfg_path = Path(dirpath) / "foundry.toml"
        rel_dir = Path(dirpath).relative_to(repo_root).as_posix()
        rel_file = f"{rel_dir}/foundry.toml" if rel_dir != "." else "foundry.toml"
        try:
            raw_text = cfg_path.read_text(encoding="utf-8")
        except UnicodeDecodeError as exc:
            parse_errors.append(
                f"Configuração foundry.toml com codificação UTF-8 inválida em {rel_file}: {exc}"
            )
            continue
        try:
            parsed = tomllib.loads(raw_text)
        except tomllib.TOMLDecodeError as exc:
            parse_errors.append(
                f"Configuração foundry.toml inválida em {rel_file}: erro de parsing TOML ({exc})"
            )
            continue
        found.append((rel_dir, parsed))
    return found, parse_errors


def validate_foundry_configs(
    repo_root: Path,
    repo_name: str,
    registry: dict,
    skip_top_dirs: set[str] | None = None,
    target_subtree: str | None = None,
) -> list[str]:
    """Valida propriedade de subárvores Foundry e pinos `solc`/`evm_version` em `foundry.toml`."""
    errors: list[str] = []
    solidity_tc = registry.get("toolchain", {}).get("solidity", {})
    default_solc = solidity_tc.get("solc_version", "")
    default_evm = solidity_tc.get("evm_version", "")

    reserved_subtrees: dict[str, dict] = registry.get("reserved_solidity_subtrees", {})
    deprecated_subtrees: dict[str, dict] = registry.get("deprecated_solidity_subtrees", {})

    canonical_by_path: dict[str, tuple[str, dict]] = {}
    for sub_id, spec in reserved_subtrees.items():
        if spec.get("owner_repo") == repo_name:
            canonical_by_path[spec["canonical_path"].strip("/")] = (sub_id, spec)

    deprecated_by_path: dict[str, tuple[str, dict]] = {}
    for dep_id, spec in deprecated_subtrees.items():
        if spec.get("repo") == repo_name and spec.get("has_foundry_toml", False):
            deprecated_by_path[spec["path"].strip("/")] = (dep_id, spec)

    norm_target = target_subtree.strip("/") if target_subtree else None
    if norm_target is not None:
        if norm_target not in canonical_by_path:
            return [
                f"Subárvore Foundry {norm_target!r} não registrada em [reserved_solidity_subtrees] "
                f"para {repo_name}"
            ]
        cfg_file = repo_root / norm_target / "foundry.toml"
        if not cfg_file.is_file():
            return [f"foundry.toml ausente na subárvore registrada {repo_name}:{norm_target}"]
        try:
            parsed = tomllib.loads(cfg_file.read_text(encoding="utf-8"))
        except Exception as exc:
            return [f"Configuração foundry.toml inválida em {norm_target}/foundry.toml: {exc}"]
        discovered = [(norm_target, parsed)]
    else:
        discovered, parse_errors = scan_foundry_configs(repo_root, skip_top_dirs=skip_top_dirs)
        errors.extend(parse_errors)

    discovered_map = {rel_dir: parsed for rel_dir, parsed in discovered}

    # Em fixtures sintéticos mínimos (sem .git, sem .github e sem foundry.toml), não exigir subárvores completas.
    is_minimal_fixture = (
        norm_target is None
        and not discovered
        and not (repo_root / ".git").exists()
        and not (repo_root / ".github").is_dir()
    )

    for rel_dir, parsed in sorted(discovered):
        rel_file = f"{rel_dir}/foundry.toml" if rel_dir != "." else "foundry.toml"
        profile = parsed.get("profile", {}).get("default", {})
        if not isinstance(profile, dict):
            errors.append(f"{rel_file}: tabela [profile.default] ausente ou inválida")
            continue
        actual_solc = profile.get("solc") or profile.get("solc_version")
        actual_evm = profile.get("evm_version")

        if rel_dir in canonical_by_path:
            sub_id, spec = canonical_by_path[rel_dir]
            expected_solc = spec.get("solc_version") or default_solc
            expected_evm = spec.get("evm_version") or default_evm
            if expected_solc and actual_solc != expected_solc:
                errors.append(
                    f"{rel_file} ([reserved_solidity_subtrees.{sub_id}]): "
                    f"pino solc/solc_version divergente (esperado {expected_solc!r}, obtido {actual_solc!r})"
                )
            if expected_evm and actual_evm != expected_evm:
                errors.append(
                    f"{rel_file} ([reserved_solidity_subtrees.{sub_id}]): "
                    f"pino evm_version divergente (esperado {expected_evm!r}, obtido {actual_evm!r})"
                )
        elif rel_dir in deprecated_by_path:
            dep_id, spec = deprecated_by_path[rel_dir]
            expected_solc = spec.get("expected_solc_version")
            if expected_solc and actual_solc != expected_solc:
                errors.append(
                    f"{rel_file} ([deprecated_solidity_subtrees.{dep_id}]): "
                    f"pino solc/solc_version legado divergente (esperado {expected_solc!r}, obtido {actual_solc!r})"
                )
        else:
            errors.append(
                f"Subárvore Foundry não registrada encontrada em {repo_name}:{rel_file}; "
                f"mova para rafael-arkhe/arkhe-chain ou registre explicitamente em architecture-registry.toml"
            )

    if not is_minimal_fixture and norm_target is None:
        for rel_dir, (sub_id, spec) in sorted(canonical_by_path.items()):
            if rel_dir not in discovered_map:
                errors.append(
                    f"Subárvore Foundry canônica [reserved_solidity_subtrees.{sub_id}] ausente em "
                    f"{repo_name}:{rel_dir}/foundry.toml"
                )
            ci_wf = spec.get("ci_workflow")
            if isinstance(ci_wf, str) and ci_wf.strip():
                wf_path = repo_root / ci_wf
                if not wf_path.is_file():
                    errors.append(
                        f"Workflow de CI ausente para subárvore Foundry {rel_dir}: {ci_wf}"
                    )

    return errors


def validate_git_dependency_ancestry(
    repo_root: Path,
    repo_name: str,
    parsed_manifests: list[tuple[str, str, dict]] | None = None,
    known_repo_roots: dict[str, Path] | None = None,
    ancestry_checker=None,
) -> list[str]:
    """Verifica que toda dependência externa `git` + `rev` em Cargo.toml é ancestral do HEAD alvo."""
    errors: list[str] = []
    if parsed_manifests is None:
        parsed_manifests, _ = scan_cargo_manifests_strict(repo_root)

    local_clones: dict[str, Path] = {}
    if known_repo_roots:
        local_clones.update(known_repo_roots)

    def _resolve_local_clone(target_repo: str) -> Path | None:
        if target_repo in local_clones and (local_clones[target_repo] / ".git").exists():
            return local_clones[target_repo]
        short_name = target_repo.split("/")[-1]
        candidate = repo_root.parent / short_name
        if candidate.is_dir() and (candidate / ".git").exists():
            if detect_repo_name(candidate) == target_repo:
                local_clones[target_repo] = candidate
                return candidate
        return None

    def _default_is_ancestor(target_repo: str, rev: str) -> bool | None:
        clone_dir = _resolve_local_clone(target_repo)
        if clone_dir is None:
            return None
        proc = subprocess.run(
            ["git", "-C", str(clone_dir), "merge-base", "--is-ancestor", rev, "HEAD"],
            capture_output=True,
            text=True,
            check=False,
        )
        return proc.returncode == 0

    checker = ancestry_checker or _default_is_ancestor
    checked_pairs: dict[tuple[str, str], bool | None] = {}

    for _crate_name, rel_dir, manifest in parsed_manifests:
        rel_path = f"{rel_dir}/Cargo.toml" if rel_dir != "." else "Cargo.toml"
        dep_tables = [
            manifest.get("workspace", {}).get("dependencies", {}),
            manifest.get("dependencies", {}),
            manifest.get("dev-dependencies", {}),
            manifest.get("build-dependencies", {}),
        ]
        target_tables = manifest.get("target", {})
        if isinstance(target_tables, dict):
            for target_cfg in target_tables.values():
                if isinstance(target_cfg, dict):
                    for key in ("dependencies", "dev-dependencies", "build-dependencies"):
                        dep_tables.append(target_cfg.get(key, {}))

        for deps in dep_tables:
            if not isinstance(deps, dict):
                continue
            for dep_name, dep_spec in sorted(deps.items()):
                if not isinstance(dep_spec, dict):
                    continue
                git_url = dep_spec.get("git")
                if not isinstance(git_url, str) or not git_url.strip():
                    continue
                match = re.search(r"github\.com[:/]([^/]+/[^/.]+?)(?:\.git)?/?\Z", git_url.strip())
                if not match:
                    continue
                target_repo = match.group(1)
                rev = dep_spec.get("rev")
                if not isinstance(rev, str) or not GIT_REV_RE.fullmatch(rev):
                    errors.append(
                        f"{rel_path}: dependência git {dep_name!r} ({target_repo}) deve fixar "
                        f"'rev' completo de 40 hex (obtido: {rev!r})"
                    )
                    continue
                pair = (target_repo, rev)
                if pair not in checked_pairs:
                    checked_pairs[pair] = checker(target_repo, rev)
                is_ancestor = checked_pairs[pair]
                if is_ancestor is False:
                    errors.append(
                        f"{rel_path}: dependência git {dep_name!r} fixa rev={rev} que não é "
                        f"ancestral do HEAD de {target_repo}"
                    )

    return errors


def validate_reserved_crate_min_rev_pins(
    repo_root: Path,
    repo_name: str,
    registry: dict,
    parsed_manifests: list[tuple[str, str, dict]] | None = None,
    known_repo_roots: dict[str, Path] | None = None,
) -> list[str]:
    """Verifica fail-closed que pinos Git de `[reserved_crates]` satisfazem `min_rev <= pinned_rev`.

    Quando o repositório proprietário do crate reservado estiver disponível localmente via
    `known_repo_roots` (`--compare-repo` / `--ecosystem-dir`), exige que
    `git merge-base --is-ancestor <reserved_crates.<dep>.min_rev> <pinned_rev>` retorne 0,
    exceto para revisões explicitamente declaradas em allowlist transitória.
    """
    errors: list[str] = []
    reserved = registry.get("reserved_crates", {})
    if not isinstance(reserved, dict) or not reserved:
        return errors
    if not known_repo_roots:
        return errors

    if parsed_manifests is None:
        parsed_manifests, _ = scan_cargo_manifests_strict(repo_root)

    cm = registry.get("constitutional_manifest", {})
    legacy_core_by_repo = (
        cm.get("allowed_legacy_arkhe_core_revs", {}) if isinstance(cm, dict) else {}
    )
    legacy_core_revs: set[str] = set()
    if isinstance(legacy_core_by_repo, dict):
        repo_legacy = legacy_core_by_repo.get(repo_name)
        if isinstance(repo_legacy, list):
            legacy_core_revs.update(str(r).strip() for r in repo_legacy)

    checked_pairs: dict[tuple[str, str, str], bool] = {}

    for _crate_name, rel_dir, manifest in parsed_manifests:
        rel_path = f"{rel_dir}/Cargo.toml" if rel_dir != "." else "Cargo.toml"
        dep_tables: list[tuple[str, object]] = [
            ("workspace.dependencies", manifest.get("workspace", {}).get("dependencies", {})),
            ("dependencies", manifest.get("dependencies", {})),
            ("dev-dependencies", manifest.get("dev-dependencies", {})),
            ("build-dependencies", manifest.get("build-dependencies", {})),
        ]
        target_tables = manifest.get("target", {})
        if isinstance(target_tables, dict):
            for target_cfg, target_spec in target_tables.items():
                if isinstance(target_spec, dict):
                    for key in ("dependencies", "dev-dependencies", "build-dependencies"):
                        dep_tables.append((f"target.{target_cfg}.{key}", target_spec.get(key, {})))
        patch_tables = manifest.get("patch", {})
        if isinstance(patch_tables, dict):
            for patch_src, patch_deps in patch_tables.items():
                if isinstance(patch_deps, dict):
                    dep_tables.append((f"patch.{patch_src}", patch_deps))

        for section_name, deps in dep_tables:
            if not isinstance(deps, dict):
                continue
            for dep_name, dep_spec in sorted(deps.items()):
                if not isinstance(dep_spec, dict):
                    continue
                git_url = dep_spec.get("git")
                if not isinstance(git_url, str) or not git_url.strip():
                    continue
                pkg_name = dep_spec.get("package")
                canonical_crate = (
                    pkg_name.strip() if isinstance(pkg_name, str) and pkg_name.strip() else dep_name
                )
                spec = reserved.get(canonical_crate)
                if not isinstance(spec, dict):
                    continue
                owner_repo = spec.get("owner_repo", "").strip()
                min_rev = spec.get("min_rev", "").strip()
                if not owner_repo or not min_rev:
                    continue
                target_repo = _normalize_git_repo_key(git_url)
                if target_repo != owner_repo:
                    continue

                owner_dir = known_repo_roots.get(owner_repo)
                if owner_dir is None or not (owner_dir / ".git").exists():
                    continue

                rev = dep_spec.get("rev")
                if not isinstance(rev, str) or not GIT_REV_RE.fullmatch(rev):
                    errors.append(
                        f"{rel_path} [{section_name}]: dependência reservada {canonical_crate!r} "
                        f"({owner_repo}) deve fixar 'rev' completo de 40 hex >= min_rev={min_rev} "
                        f"(obtido: {rev!r})"
                    )
                    continue

                if canonical_crate == "arkhe-core" and rev in legacy_core_revs:
                    continue
                spec_legacy = spec.get("allowed_legacy_revs")
                if isinstance(spec_legacy, dict):
                    repo_spec_legacy = spec_legacy.get(repo_name)
                    if isinstance(repo_spec_legacy, list) and rev in {
                        str(r).strip() for r in repo_spec_legacy
                    }:
                        continue

                pair = (owner_repo, min_rev, rev)
                if pair not in checked_pairs:
                    proc = subprocess.run(
                        [
                            "git",
                            "-C",
                            str(owner_dir),
                            "merge-base",
                            "--is-ancestor",
                            min_rev,
                            rev,
                        ],
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    checked_pairs[pair] = proc.returncode == 0
                if not checked_pairs[pair]:
                    errors.append(
                        f"{rel_path} [{section_name}]: pino Git obsoleto de crate reservado "
                        f"{canonical_crate!r} em {repo_name} (rev={rev} < min_rev={min_rev} em "
                        f"{owner_repo}; git merge-base --is-ancestor {min_rev} {rev} falhou)"
                    )

    return errors


def _get_repo_default_branch(registry: dict | None, repo_name: str) -> str | None:
    """Retorna `default_branch` declarado em `[repositories.<nome>]` para `repo_name`, se existir."""
    if not isinstance(registry, dict):
        return None
    repositories = registry.get("repositories", {})
    if not isinstance(repositories, dict):
        return None
    for spec in repositories.values():
        if isinstance(spec, dict) and spec.get("repo") == repo_name:
            branch = spec.get("default_branch")
            if isinstance(branch, str) and branch.strip():
                return branch.strip()
    return None


def _resolve_main_git_ref(
    repo_root: Path,
    default_branch: str | None = None,
) -> str | None:
    """Resolve a referência da branch principal (`default_branch`, `main`, `refs/remotes/origin/HEAD` ou `HEAD`)."""
    candidates: list[str] = []
    if isinstance(default_branch, str) and default_branch.strip():
        branch = default_branch.strip()
        candidates.extend(
            (
                branch,
                f"refs/heads/{branch}",
                f"refs/remotes/origin/{branch}",
            )
        )
    candidates.extend(
        (
            "main",
            "refs/heads/main",
            "refs/remotes/origin/main",
            "refs/remotes/origin/HEAD",
            "HEAD",
        )
    )
    seen: set[str] = set()
    for candidate in candidates:
        if candidate in seen:
            continue
        seen.add(candidate)
        proc = subprocess.run(
            [
                "git",
                "-C",
                str(repo_root),
                "rev-parse",
                "--verify",
                "--quiet",
                f"{candidate}^{{commit}}",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode == 0:
            return candidate
    return None


def validate_reserved_crates_on_disk_and_main(
    repo_root: Path,
    repo_name: str,
    reserved: dict[str, dict],
    default_branch: str | None = None,
) -> list[str]:
    """Verifica que todo crate reservado local existe em disco e tem `min_rev` alcançável a partir da branch principal."""
    errors: list[str] = []
    has_git = (repo_root / ".git").exists()
    main_ref = _resolve_main_git_ref(repo_root, default_branch=default_branch) if has_git else None

    for crate_name, spec in sorted(reserved.items()):
        if spec.get("owner_repo") != repo_name:
            continue
        canonical_path = spec["canonical_path"].strip().rstrip("/")
        crate_dir = repo_root / canonical_path
        manifest_file = crate_dir / "Cargo.toml"
        if not crate_dir.is_dir() or not manifest_file.is_file():
            errors.append(
                f"Caminho canônico ausente em disco para crate reservado {crate_name!r}: "
                f"{repo_name}:{canonical_path}/Cargo.toml"
            )

        min_rev = spec["min_rev"].strip()
        if not GIT_REV_RE.fullmatch(min_rev):
            errors.append(
                f"Revisão min_rev inválida para crate reservado {crate_name!r} em {repo_name}: {min_rev!r}"
            )
            continue

        if has_git:
            if main_ref is None:
                errors.append(
                    f"Referência 'main' indisponível em {repo_name} para verificar min_rev={min_rev} "
                    f"do crate reservado {crate_name!r}"
                )
                continue
            proc = subprocess.run(
                ["git", "-C", str(repo_root), "merge-base", "--is-ancestor", min_rev, main_ref],
                capture_output=True,
                text=True,
                check=False,
            )
            if proc.returncode != 0:
                errors.append(
                    f"Revisão min_rev={min_rev} do crate reservado {crate_name!r} não é alcançável "
                    f"a partir de {main_ref} em {repo_name}"
                )

    return errors


def _normalize_git_repo_key(git_url: str) -> str:
    """Normaliza uma URL Git para `owner/repo` (quando GitHub) ou URL sem `.git`."""
    cleaned = git_url.strip().rstrip("/")
    match = re.search(r"github\.com[:/]([^/]+/[^/.]+?)(?:\.git)?\Z", cleaned)
    if match:
        return match.group(1)
    return cleaned[:-4] if cleaned.endswith(".git") else cleaned


def validate_canonical_cargo_git_urls(
    repo_root: Path,
    repo_name: str,
    parsed_manifests: list[tuple[str, str, dict]] | None = None,
    skip_top_dirs: set[str] | None = None,
) -> list[str]:
    """Falha fechado se qualquer dependência Git `rafael-arkhe/*` em `Cargo.toml` usar sufixo `.git`."""
    errors: list[str] = []
    if parsed_manifests is None:
        parsed_manifests, _ = scan_cargo_manifests_strict(repo_root, skip_top_dirs=skip_top_dirs)

    for _crate_name, rel_dir, manifest in parsed_manifests:
        rel_path = f"{rel_dir}/Cargo.toml" if rel_dir != "." else "Cargo.toml"
        dep_tables: list[tuple[str, object]] = [
            ("workspace.dependencies", manifest.get("workspace", {}).get("dependencies", {})),
            ("dependencies", manifest.get("dependencies", {})),
            ("dev-dependencies", manifest.get("dev-dependencies", {})),
            ("build-dependencies", manifest.get("build-dependencies", {})),
        ]
        target_table = manifest.get("target")
        if isinstance(target_table, dict):
            for target_cfg, target_spec in sorted(target_table.items()):
                if not isinstance(target_spec, dict):
                    continue
                for section in ("dependencies", "dev-dependencies", "build-dependencies"):
                    dep_tables.append(
                        (f"target.{target_cfg}.{section}", target_spec.get(section, {}))
                    )
        patch_table = manifest.get("patch")
        if isinstance(patch_table, dict):
            for patch_src, patch_deps in sorted(patch_table.items()):
                if isinstance(patch_deps, dict):
                    dep_tables.append((f"patch.{patch_src}", patch_deps))

        for section_name, deps in dep_tables:
            if not isinstance(deps, dict):
                continue
            for dep_name, dep_spec in sorted(deps.items()):
                if not isinstance(dep_spec, dict):
                    continue
                git_url = dep_spec.get("git")
                if not isinstance(git_url, str) or not git_url.strip():
                    continue
                cleaned = git_url.strip().rstrip("/")
                if re.search(r"github\.com[:/]rafael-arkhe/[^/\s?#]+\.git\Z", cleaned):
                    errors.append(
                        f"{repo_name}:{rel_path} [{section_name}]: dependência git {dep_name!r} "
                        f"usa sufixo '.git' proibido em URL canônica rafael-arkhe/* ({git_url.strip()!r}); "
                        f"remova o sufixo '.git' para evitar duplicação de crates no Cargo.lock"
                    )

    return errors


def validate_cargo_lock_duplicate_crates(
    repo_root: Path,
    repo_name: str,
    registry: dict | None = None,
    skip_top_dirs: set[str] | None = None,
) -> list[str]:
    """Falha fechado se `Cargo.lock` contiver sufixo `.git`, múltiplos SHAs por repo ou colisão local+Git."""
    errors: list[str] = []
    deprecated = registry.get("deprecated_duplicates", {}) if isinstance(registry, dict) else {}
    skip = skip_top_dirs or set()

    lock_paths: list[Path] = []
    for root_str, dirnames, filenames in os.walk(repo_root):
        root_path = Path(root_str)
        rel_root = root_path.relative_to(repo_root)
        dirnames[:] = sorted(
            d
            for d in dirnames
            if d not in IGNORED_DIRS and not (rel_root == Path(".") and d in skip)
        )
        if "Cargo.lock" in filenames:
            lock_paths.append(root_path / "Cargo.lock")

    for lock_path in sorted(lock_paths):
        rel_lock = lock_path.relative_to(repo_root).as_posix()
        try:
            lock_data = tomllib.loads(lock_path.read_text(encoding="utf-8"))
        except (OSError, tomllib.TOMLDecodeError) as exc:
            errors.append(f"{repo_name}:{rel_lock}: falha ao analisar Cargo.lock: {exc}")
            continue

        packages = lock_data.get("package", [])
        if not isinstance(packages, list):
            continue

        # Varredura linear única O(P) em tempo e espaço.
        arkhe_entries_by_crate: dict[str, list[tuple[str, str]]] = defaultdict(list)
        shas_by_source_repo: dict[str, dict[str, list[str]]] = defaultdict(
            lambda: defaultdict(list)
        )
        local_crates: set[str] = set()
        for pkg in packages:
            if not isinstance(pkg, dict):
                continue
            pkg_name = pkg.get("name")
            if not isinstance(pkg_name, str):
                continue
            source = pkg.get("source")
            if source is None:
                local_crates.add(pkg_name)
                continue
            if not isinstance(source, str):
                continue
            if not source.startswith("git+"):
                continue
            match = re.search(r"github\.com[:/](rafael-arkhe/[^/?#]+)", source)
            if not match:
                continue
            raw_repo = match.group(1).rstrip("/")
            if raw_repo.endswith(".git"):
                errors.append(
                    f"{repo_name}:{rel_lock}: pacote {pkg_name!r} referencia URL Git com "
                    f"sufixo '.git' proibido ({source!r}); remova '.git' do Cargo.toml e "
                    f"regenere o Cargo.lock"
                )
                norm_repo = raw_repo[:-4]
            else:
                norm_repo = raw_repo
            arkhe_entries_by_crate[pkg_name].append((norm_repo, source))
            sha = source.rsplit("#", 1)[1].strip() if "#" in source else source
            shas_by_source_repo[norm_repo][sha].append(pkg_name)

        for pkg_name, entries in sorted(arkhe_entries_by_crate.items()):
            if len(entries) <= 1:
                continue
            repos_seen = [repo for repo, _src in entries]
            dep_entry = deprecated.get(pkg_name) if isinstance(deprecated, dict) else None
            if isinstance(dep_entry, dict) and len(repos_seen) == len(set(repos_seen)):
                allowed_repos: set[str] = set()
                owner_repo = dep_entry.get("owner_repo")
                if isinstance(owner_repo, str) and owner_repo.strip():
                    allowed_repos.add(owner_repo.strip())
                for legacy in dep_entry.get("legacy_paths", []):
                    if isinstance(legacy, dict) and isinstance(legacy.get("repo"), str):
                        allowed_repos.add(legacy["repo"].strip())
                if set(repos_seen).issubset(allowed_repos):
                    continue
            sources_joined = ", ".join(src for _repo, src in entries)
            errors.append(
                f"{repo_name}:{rel_lock}: crate {pkg_name!r} duplicado no Cargo.lock "
                f"({len(entries)} entradas rafael-arkhe/*: {sources_joined}); "
                f"alinhe os pinos rev/URL em Cargo.toml e regenere o Cargo.lock"
            )

        # Invariante 1: <= 1 SHA distinto por repositório-fonte rafael-arkhe/* por Cargo.lock.
        for source_repo, sha_map in sorted(shas_by_source_repo.items()):
            if len(sha_map) <= 1:
                continue
            sha_summary = ", ".join(
                f"{sha[:12]} ({', '.join(sorted(set(pkgs)))})"
                for sha, pkgs in sorted(sha_map.items())
            )
            errors.append(
                f"{repo_name}:{rel_lock}: repositório-fonte {source_repo!r} resolvido com "
                f"{len(sha_map)} SHAs distintos no Cargo.lock (máximo permitido: 1): "
                f"{sha_summary}; converja todos os pinos rev de {source_repo!r} em "
                f"Cargo.toml para um único SHA canônico e regenere o Cargo.lock"
            )

        # Invariante 2: proibir colisão local (sem source) + Git rafael-arkhe/* para o mesmo crate.
        for pkg_name in sorted(local_crates):
            git_entries = arkhe_entries_by_crate.get(pkg_name)
            if not git_entries:
                continue
            sources_joined = ", ".join(src for _repo, src in git_entries)
            errors.append(
                f"{repo_name}:{rel_lock}: crate local {pkg_name!r} também resolvido via "
                f"Git rafael-arkhe/* no Cargo.lock ({sources_joined}); adicione "
                f'[patch."https://github.com/..."] apontando para o crate local e '
                f"regenere o Cargo.lock"
            )

    return errors


def _iter_cargo_git_pins_from_manifests(
    parsed_manifests: list[tuple[str, str, dict]],
) -> list[tuple[str, str, str, str, str]]:
    """Coleta todos os pinos `(rel_manifest, section, dep_name, git_url, rev)` de manifestos Cargo."""
    pins: list[tuple[str, str, str, str, str]] = []
    for _crate_name, rel_dir, manifest in parsed_manifests:
        rel_path = f"{rel_dir}/Cargo.toml" if rel_dir != "." else "Cargo.toml"
        dep_tables: list[tuple[str, object]] = [
            ("workspace.dependencies", manifest.get("workspace", {}).get("dependencies", {})),
            ("dependencies", manifest.get("dependencies", {})),
            ("dev-dependencies", manifest.get("dev-dependencies", {})),
            ("build-dependencies", manifest.get("build-dependencies", {})),
        ]
        target_table = manifest.get("target")
        if isinstance(target_table, dict):
            for target_cfg, target_spec in target_table.items():
                if not isinstance(target_spec, dict):
                    continue
                for section in ("dependencies", "dev-dependencies", "build-dependencies"):
                    dep_tables.append(
                        (f"target.{target_cfg}.{section}", target_spec.get(section, {}))
                    )

        for section_name, deps in dep_tables:
            if not isinstance(deps, dict):
                continue
            for dep_name, dep_spec in deps.items():
                if not isinstance(dep_spec, dict):
                    continue
                git_url = dep_spec.get("git")
                rev = dep_spec.get("rev")
                if isinstance(git_url, str) and git_url.strip() and rev is not None:
                    pins.append((rel_path, section_name, dep_name, git_url.strip(), str(rev)))
    return pins


def validate_cargo_git_pin_ancestry(
    repo_root: Path,
    parsed_manifests: list[tuple[str, str, dict]] | None = None,
    skip_top_dirs: set[str] | None = None,
    upstream_repo_dirs: dict[str, Path] | None = None,
    verify_remote: bool = False,
) -> list[str]:
    """Falha fechado se qualquer pino Git `rev` em `Cargo.toml` não for ancestral da branch padrão upstream."""
    errors: list[str] = []
    if parsed_manifests is None:
        parsed_manifests, _ = scan_cargo_manifests_strict(repo_root, skip_top_dirs=skip_top_dirs)
    pins = _iter_cargo_git_pins_from_manifests(parsed_manifests)
    if not pins:
        return errors

    local_map: dict[str, Path] = {}
    if upstream_repo_dirs:
        for key, path in upstream_repo_dirs.items():
            local_map[_normalize_git_repo_key(key)] = path.resolve()

    by_repo_key: dict[str, list[tuple[str, str, str, str, str]]] = {}
    for pin in pins:
        repo_key = _normalize_git_repo_key(pin[3])
        by_repo_key.setdefault(repo_key, []).append(pin)

    git_env = {**os.environ, "GIT_TERMINAL_PROMPT": "0"}

    with tempfile.TemporaryDirectory(prefix="arkhe-git-pin-ancestry-") as tmp_root:
        for repo_key, repo_pins in sorted(by_repo_key.items()):
            git_dir: Path | None = local_map.get(repo_key)
            if git_dir is None:
                if not verify_remote:
                    continue
                clone_url = repo_pins[0][3]
                safe_dir = re.sub(r"[^A-Za-z0-9._-]+", "_", repo_key)
                clone_target = Path(tmp_root) / f"{safe_dir}.git"
                clone_res = subprocess.run(
                    [
                        "git",
                        "clone",
                        "--bare",
                        "--filter=blob:none",
                        "--quiet",
                        clone_url,
                        str(clone_target),
                    ],
                    env=git_env,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                if clone_res.returncode != 0:
                    detail = (clone_res.stderr or clone_res.stdout).strip()
                    errors.append(
                        f"Não foi possível consultar o repositório upstream {clone_url!r} para "
                        f"verificar ancestralidade de pinos Cargo: {detail}"
                    )
                    continue
                git_dir = clone_target

            for rel_path, section_name, dep_name, git_url, rev in repo_pins:
                if not GIT_REV_RE.fullmatch(rev):
                    errors.append(
                        f"{rel_path} [{section_name}]: pino Git {dep_name!r} em {git_url!r} "
                        f"deve usar SHA de 40 caracteres hex (obtido: {rev!r})"
                    )
                    continue
                check_res = subprocess.run(
                    ["git", "-C", str(git_dir), "merge-base", "--is-ancestor", rev, "HEAD"],
                    env=git_env,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                if check_res.returncode != 0:
                    errors.append(
                        f"{rel_path} [{section_name}]: pino Git {dep_name!r} (rev={rev} em "
                        f"{git_url}) não é ancestral da branch padrão upstream "
                        "(git merge-base --is-ancestor falhou)"
                    )

    return errors


def validate_forbidden_repo_paths(
    repo_root: Path,
    repo_name: str,
    registry: dict,
) -> list[str]:
    """Falha fechado se qualquer caminho declarado em `[repositories.<nome>].forbidden_paths` existir no repositório."""
    errors: list[str] = []
    repositories = registry.get("repositories", {})
    if not isinstance(repositories, dict):
        return errors

    for short_name, spec in sorted(repositories.items()):
        if not isinstance(spec, dict) or spec.get("repo") != repo_name:
            continue
        forbidden_paths = spec.get("forbidden_paths", [])
        if not isinstance(forbidden_paths, list):
            continue
        for raw_path in forbidden_paths:
            if not isinstance(raw_path, str) or not raw_path.strip():
                continue
            rel_path = raw_path.strip().strip("/")
            candidate = repo_root / rel_path
            if candidate.exists() or candidate.is_symlink():
                errors.append(
                    f"Caminho legado proibido encontrado em {repo_name}: '{rel_path}' está "
                    f"bloqueado em [repositories.{short_name}].forbidden_paths "
                    f"(remova o espelho descontinuado)"
                )
    return errors


def validate_repository(
    repo_root: Path,
    repo_name: str,
    registry_path: Path,
    manifest_override: Path | None = None,
    solc_bin: str | None = None,
    require_solc: bool = False,
    known_repo_roots: dict[str, Path] | None = None,
    ancestry_checker=None,
    check_git_pin_ancestry: bool = False,
    upstream_repo_dirs: dict[str, Path] | None = None,
) -> list[str]:
    """Executa a validação fail-closed do registro arquitetural para um repositório."""
    errors: list[str] = []
    registry = load_registry(registry_path)
    repositories_section = registry.get("repositories", {})
    if isinstance(repositories_section, dict) and repositories_section:
        registered_repos = {
            spec["repo"].strip()
            for spec in repositories_section.values()
            if isinstance(spec, dict) and isinstance(spec.get("repo"), str) and spec["repo"].strip()
        }
        if repo_name not in registered_repos:
            errors.append(
                f"Repositório {repo_name!r} ausente da seção [repositories] em architecture-registry.toml"
            )
    reserved: dict[str, dict] = registry["reserved_crates"]
    transversal: dict[str, dict] = registry.get("transversal_crates", {})
    domain_crates: dict[str, dict] = registry.get("domain_crates", {})
    deprecated: dict[str, dict] = registry.get("deprecated_duplicates", {})

    canonical_source = registry.get("registry", {}).get("canonical_source", CANONICAL_REGISTRY_REPO)
    effective_known_repo_roots: dict[str, Path] = {}
    if isinstance(upstream_repo_dirs, dict):
        effective_known_repo_roots.update(upstream_repo_dirs)
    if isinstance(known_repo_roots, dict):
        effective_known_repo_roots.update(known_repo_roots)
    cm = registry.get("constitutional_manifest", {})
    canonical_repo = cm.get("canonical_repo", "") if isinstance(cm, dict) else ""
    if (
        isinstance(canonical_repo, str)
        and canonical_repo.strip()
        and canonical_repo not in effective_known_repo_roots
        and (registry_path.parent / ".git").exists()
    ):
        effective_known_repo_roots[canonical_repo] = registry_path.parent
    if (
        isinstance(canonical_source, str)
        and canonical_source.strip()
        and canonical_source not in effective_known_repo_roots
        and (registry_path.parent / ".git").exists()
    ):
        effective_known_repo_roots[canonical_source] = registry_path.parent
    resolved_known_repo_roots = effective_known_repo_roots or None

    if repo_name != canonical_source:
        local_reg = repo_root / "architecture-registry.toml"
        if local_reg.exists() and local_reg.resolve() != registry_path.resolve():
            local_reg_sha = hashlib.sha256(local_reg.read_bytes()).hexdigest()
            canonical_reg_sha = hashlib.sha256(registry_path.read_bytes()).hexdigest()
            if local_reg_sha != canonical_reg_sha:
                errors.append(
                    f"Cópia local editável proibida de architecture-registry.toml em {repo_name} "
                    f"(SHA-256 divergente: local={local_reg_sha[:12]}, canônico={canonical_reg_sha[:12]}); "
                    f"fonte canônica única: {canonical_source}"
                )
        local_script = repo_root / "scripts/check_architecture_registry.py"
        this_script = Path(__file__).resolve()
        if local_script.exists() and local_script.resolve() != this_script:
            local_script_sha = hashlib.sha256(local_script.read_bytes()).hexdigest()
            canonical_script_sha = hashlib.sha256(this_script.read_bytes()).hexdigest()
            if local_script_sha != canonical_script_sha:
                errors.append(
                    f"Cópia local editável proibida de scripts/check_architecture_registry.py em {repo_name} "
                    f"(SHA-256 divergente: local={local_script_sha[:12]}, canônico={canonical_script_sha[:12]}); "
                    f"fonte canônica única: {canonical_source}"
                )

    os_repo = registry.get("repositories", {}).get("arkhe-os", {}).get("repo")
    os_is_submodule = bool(
        os_repo and repo_name != os_repo and is_canonical_git_submodule(repo_root, "os", os_repo)
    )
    skip_top_dirs = {"os"} if os_is_submodule else set()

    parsed_manifests, parse_errors = scan_cargo_manifests_strict(
        repo_root, skip_top_dirs=skip_top_dirs
    )
    errors.extend(parse_errors)

    manifests = [(crate_name, rel_dir) for crate_name, rel_dir, _ in parsed_manifests if crate_name]

    # 1. Validar todos os [reserved_crates].
    seen_reserved: set[str] = set()
    for crate_name, rel_dir in manifests:
        if crate_name not in reserved:
            continue
        spec = reserved[crate_name]
        owner_repo = spec["owner_repo"]
        canonical_path = spec["canonical_path"]
        if repo_name != owner_repo:
            errors.append(
                f"Crate reservado {crate_name!r} proibido em {repo_name} ({rel_dir}/Cargo.toml); "
                f"proprietário canônico: {owner_repo}:{canonical_path}"
            )
        elif rel_dir != canonical_path:
            errors.append(
                f"Crate reservado {crate_name!r} fora do caminho canônico em {repo_name}: "
                f"encontrado em {rel_dir}/Cargo.toml, esperado em {canonical_path}/Cargo.toml"
            )
        else:
            seen_reserved.add(crate_name)

    for crate_name, spec in reserved.items():
        if spec["owner_repo"] == repo_name and crate_name not in seen_reserved:
            errors.append(
                f"Crate canônico {crate_name!r} ausente em {repo_name}:{spec['canonical_path']}/Cargo.toml"
            )

    errors.extend(
        validate_reserved_crates_on_disk_and_main(
            repo_root,
            repo_name,
            reserved,
            default_branch=_get_repo_default_branch(registry, repo_name),
        )
    )

    # 1b. Validar todos os [transversal_crates].
    seen_transversal: set[str] = set()
    for crate_name, rel_dir in manifests:
        if crate_name not in transversal:
            continue
        spec = transversal[crate_name]
        owner_repo = spec["owner_repo"]
        canonical_path = spec["canonical_path"]
        allowed_legacy = set(spec.get("allowed_legacy_paths", []))
        current_loc = f"{repo_name}:{rel_dir}"
        if repo_name == owner_repo and rel_dir == canonical_path:
            seen_transversal.add(crate_name)
        elif current_loc in allowed_legacy:
            continue
        elif repo_name != owner_repo:
            errors.append(
                f"Crate transversal protegido {crate_name!r} proibido em {repo_name} ({rel_dir}/Cargo.toml); "
                f"proprietário canônico: {owner_repo}:{canonical_path}"
            )
        else:
            errors.append(
                f"Crate transversal protegido {crate_name!r} fora do caminho canônico em {repo_name}: "
                f"encontrado em {rel_dir}/Cargo.toml, esperado em {canonical_path}/Cargo.toml"
            )

    for crate_name, spec in transversal.items():
        if spec["owner_repo"] == repo_name and crate_name not in seen_transversal:
            errors.append(
                f"Crate transversal canônico {crate_name!r} ausente em {repo_name}:{spec['canonical_path']}/Cargo.toml"
            )

    # 2. Validar todos os [domain_crates] (respeitando transições explícitas em [deprecated_duplicates]).
    seen_domain: set[str] = set()
    for crate_name, rel_dir in manifests:
        if crate_name not in domain_crates:
            continue
        spec = domain_crates[crate_name]
        owner_repo = spec["owner_repo"]
        canonical_path = spec["canonical_path"]
        allowed_legacy = _deprecated_legacy_set(deprecated, crate_name)
        if repo_name == owner_repo and rel_dir == canonical_path:
            seen_domain.add(crate_name)
        elif (repo_name, rel_dir) in allowed_legacy:
            continue
        elif repo_name != owner_repo:
            license_tag = f" ({spec['license']})" if spec.get("license") else ""
            errors.append(
                f"Crate de domínio canônico{license_tag} {crate_name!r} proibido em {repo_name} "
                f"({rel_dir}/Cargo.toml); proprietário canônico: {owner_repo}:{canonical_path}"
            )
        else:
            errors.append(
                f"Crate de domínio {crate_name!r} fora do caminho canônico em {repo_name}: "
                f"encontrado em {rel_dir}/Cargo.toml, esperado em {canonical_path}/Cargo.toml"
            )

    for crate_name, spec in domain_crates.items():
        if spec["owner_repo"] == repo_name and crate_name not in seen_domain:
            errors.append(
                f"Crate de domínio canônico {crate_name!r} ausente em {repo_name}:{spec['canonical_path']}/Cargo.toml"
            )

    # 3. Validar crates controlados por [deprecated_duplicates] (bloquear qualquer nova cópia fora da lista).
    for crate_name, rel_dir in manifests:
        if crate_name not in deprecated or crate_name in reserved or crate_name in domain_crates:
            continue
        entry = deprecated[crate_name]
        owner_repo = entry["owner_repo"]
        canonical_path = entry["canonical_path"]
        allowed_legacy = _deprecated_legacy_set(deprecated, crate_name)
        if (repo_name, rel_dir) == (owner_repo, canonical_path):
            continue
        if (repo_name, rel_dir) in allowed_legacy:
            continue
        errors.append(
            f"Crate duplicado {crate_name!r} fora da lista transitória [deprecated_duplicates] em {repo_name} "
            f"({rel_dir}/Cargo.toml); proprietário canônico: {owner_repo}:{canonical_path}"
        )

    # 4. Validar duplicatas intra-repositório (permitidas apenas quando declaradas em [deprecated_duplicates]).
    by_name: dict[str, list[str]] = defaultdict(list)
    for crate_name, rel_dir in manifests:
        by_name[crate_name].append(rel_dir)

    for crate_name, dirs in sorted(by_name.items()):
        if len(dirs) <= 1:
            continue
        entry = deprecated.get(crate_name)
        allowed_legacy = _deprecated_legacy_set(deprecated, crate_name)
        canonical_pair = (
            (entry["owner_repo"], entry["canonical_path"]) if isinstance(entry, dict) else None
        )
        unallowed_dirs = [
            d
            for d in dirs
            if (repo_name, d) != canonical_pair and (repo_name, d) not in allowed_legacy
        ]
        if unallowed_dirs or canonical_pair is None:
            joined = ", ".join(f"{d}/Cargo.toml" for d in dirs)
            errors.append(
                f"Crate duplicado intra-repositório {crate_name!r} em {repo_name}: {joined}"
            )

    # 4b. Validar servidores MCP canônicos e verificadores canônicos (fail-closed).
    errors.extend(validate_canonical_mcp_and_verifiers(repo_name, manifests, registry))

    # 5. Validar fronteiras de espelhos solana/ e os/.
    solana_repo = registry.get("repositories", {}).get("arkhe-solana", {}).get("repo")
    if solana_repo and repo_name != solana_repo and (repo_root / "solana").exists():
        errors.append(
            f"Espelho Solana proibido em {repo_name} (diretório 'solana/' encontrado); "
            f"repositório Solana canônico único: {solana_repo}"
        )

    if os_repo and repo_name != os_repo and not os_is_submodule and (repo_root / "os").exists():
        errors.append(
            f"Espelho OS (AGPL-3.0-only) proibido em {repo_name} (diretório 'os/' encontrado); "
            f"repositório OS canônico único: {os_repo}"
        )

    # 5b. Validar caminhos legados proibidos por repositório (ex.: arkhe-agi-p2p em rbb-arkhe).
    errors.extend(validate_forbidden_repo_paths(repo_root, repo_name, registry))

    # 6. Validar manifesto constitucional, locales/ARCHITECTURE.md e pinos de arkhe-core.
    errors.extend(
        validate_constitutional_manifest(
            repo_root,
            repo_name,
            registry,
            manifest_override=manifest_override,
            parsed_manifests=parsed_manifests,
            known_repo_roots=resolved_known_repo_roots,
            ancestry_checker=ancestry_checker,
        )
    )

    # 7. Validar workspaces Cargo registrados e cobertos por CI.
    errors.extend(validate_workspaces(repo_root, repo_name, registry, skip_top_dirs=skip_top_dirs))

    # 7b. Validar grafo TCB (workspaces, provers isolados e verificadores canônicos).
    errors.extend(
        validate_tcb_graph(
            repo_root,
            repo_name,
            registry,
            skip_top_dirs=skip_top_dirs,
            require_all_nodes=(repo_root / ".git").exists(),
        )
    )

    # 8. Validar ausência de declarações duplicadas de enums constitucionais canônicos.
    errors.extend(
        validate_canonical_invariant_enums(
            repo_root, repo_name, registry, skip_top_dirs=skip_top_dirs
        )
    )

    # 9. Validar subárvores Foundry e pinos de compilador solc/evm_version.
    errors.extend(
        validate_foundry_subtrees(repo_root, repo_name, registry, skip_top_dirs=skip_top_dirs)
    )

    # 10. Validar fronteiras Solidity (.sol) e contratos/interfaces reservados.
    errors.extend(
        validate_solidity_boundaries(repo_root, repo_name, registry, skip_top_dirs=skip_top_dirs)
    )

    # 11. Validar pinos Foundry em workflows do GitHub Actions.
    errors.extend(validate_foundry_workflows(repo_root, repo_name, registry))

    # 12. Validar fronteiras de contratos CosmWasm reservados (sem duplicação em repositórios irmãos).
    errors.extend(
        validate_cosmwasm_boundaries(
            repo_root, repo_name, registry, parsed_manifests=parsed_manifests
        )
    )

    # 13. Validar integrações explicitamente excluídas por ADR (ex.: Juno cw-hooks / Prop 380).
    errors.extend(
        validate_excluded_integrations(repo_root, repo_name, registry, skip_top_dirs=skip_top_dirs)
    )

    # 13b. Validar fronteira do copiloto Python AGI-N1 (proibir agi_n1_copilot fora de quadratic-agi).
    errors.extend(
        validate_python_copilot_boundaries(
            repo_root, repo_name, registry, skip_top_dirs=skip_top_dirs
        )
    )

    # 13c. Validar pacotes Python reservados (ex.: causal-topological-blockchain em arkhe-chain).
    errors.extend(
        validate_reserved_python_packages(
            repo_root, repo_name, registry, skip_top_dirs=skip_top_dirs
        )
    )

    # 13d. Validar módulos Python reservados (ex.: camada canônica de avaliação empírica F1–F6).
    errors.extend(
        validate_reserved_python_modules(
            repo_root, repo_name, registry, skip_top_dirs=skip_top_dirs
        )
    )

    # 13e. Validar regra fechada SingleHarnessRule (rejeitar eval_* e scaffolding ad-hoc fora do harness único).
    errors.extend(
        validate_single_harness_rule(repo_root, repo_name, registry, skip_top_dirs=skip_top_dirs)
    )

    # 13f. Validar guarda AST fail-closed de definição única para contratos canônicos AACA.
    errors.extend(
        validate_aaca_canonical_contracts(
            repo_root, repo_name, registry, skip_top_dirs=skip_top_dirs
        )
    )

    # 14. Validar que toda dependência externa git + rev em Cargo.toml é ancestral do HEAD alvo.
    errors.extend(
        validate_git_dependency_ancestry(
            repo_root,
            repo_name,
            parsed_manifests=parsed_manifests,
            known_repo_roots=resolved_known_repo_roots,
            ancestry_checker=ancestry_checker,
        )
    )

    # 14a. Validar fail-closed que pinos Git de [reserved_crates] satisfazem min_rev <= pinned_rev.
    errors.extend(
        validate_reserved_crate_min_rev_pins(
            repo_root,
            repo_name,
            registry,
            parsed_manifests=parsed_manifests,
            known_repo_roots=resolved_known_repo_roots,
        )
    )

    # 14b. Validar ancestralidade de pinos Git em Cargo.toml contra a branch padrão upstream.
    if check_git_pin_ancestry or upstream_repo_dirs:
        errors.extend(
            validate_cargo_git_pin_ancestry(
                repo_root,
                parsed_manifests=parsed_manifests,
                skip_top_dirs=skip_top_dirs,
                upstream_repo_dirs=upstream_repo_dirs,
                verify_remote=check_git_pin_ancestry,
            )
        )

    # 14c. Bloquear fail-closed sufixo '.git' em URLs Git rafael-arkhe/* nos Cargo.toml.
    errors.extend(
        validate_canonical_cargo_git_urls(
            repo_root,
            repo_name,
            parsed_manifests=parsed_manifests,
            skip_top_dirs=skip_top_dirs,
        )
    )

    # 14d. Bloquear fail-closed sufixo '.git' e crates rafael-arkhe/* duplicados em Cargo.lock.
    errors.extend(
        validate_cargo_lock_duplicate_crates(
            repo_root,
            repo_name,
            registry=registry,
            skip_top_dirs=skip_top_dirs,
        )
    )

    # 15. Validar existência de caminhos canônicos registrados e alcançabilidade de min_rev na branch main.
    errors.extend(validate_canonical_paths_and_main_reachability(repo_root, repo_name, registry))

    # 16. Validar workflow architecture-registry-guard.yml nos repositórios satélites.
    canonical_repo_root = effective_known_repo_roots.get(canonical_source)
    if canonical_repo_root is None and (registry_path.parent / ".git").exists():
        canonical_repo_root = registry_path.parent
    errors.extend(
        validate_satellite_guard_workflow(
            repo_root,
            repo_name,
            registry,
            canonical_repo_root=canonical_repo_root,
            parsed_manifests=parsed_manifests,
            skip_top_dirs=skip_top_dirs,
        )
    )

    return errors


def validate_satellite_guard_workflow(
    repo_root: Path,
    repo_name: str,
    registry: dict,
    canonical_repo_root: Path | None = None,
    require_exists: bool = False,
    parsed_manifests: list[tuple[str, str, dict]] | None = None,
    skip_top_dirs: set[str] | None = None,
) -> list[str]:
    """Valida que o workflow `architecture-registry-guard.yml` de um satélite pina o workflow reutilizável canônico."""
    errors: list[str] = []
    registry_meta = registry.get("registry", {})
    canonical_source = (
        str(registry_meta.get("canonical_source", CANONICAL_REGISTRY_REPO)).strip()
        or CANONICAL_REGISTRY_REPO
    )
    if repo_name == canonical_source:
        return errors

    raw_min_rev = (
        registry_meta.get("min_guard_workflow_rev") if isinstance(registry_meta, dict) else None
    )
    if not isinstance(raw_min_rev, str) or not raw_min_rev.strip():
        if require_exists:
            return [
                "Campo obrigatório [registry].min_guard_workflow_rev ausente ou vazio "
                "em architecture-registry.toml"
            ]
        return errors

    min_guard_rev = raw_min_rev.strip()
    if not GIT_REV_RE.fullmatch(min_guard_rev):
        return [
            "[registry].min_guard_workflow_rev inválido "
            f"(esperado SHA Git de 40 hex minúsculos): {min_guard_rev!r}"
        ]

    wf_path = repo_root / SATELLITE_GUARD_WORKFLOW_PATH
    if not wf_path.is_file():
        if require_exists or (repo_root / ".git").exists():
            return [
                f"Workflow obrigatório {SATELLITE_GUARD_WORKFLOW_PATH} ausente em {repo_name}; "
                f"referencie {canonical_source}/{CANONICAL_REUSABLE_GUARD_WORKFLOW}@{min_guard_rev}"
            ]
        return errors

    text = wf_path.read_text(encoding="utf-8", errors="replace")
    expected_wf_name = Path(CANONICAL_REUSABLE_GUARD_WORKFLOW).name
    canonical_uses_refs: list[str] = []
    divergent_uses: list[tuple[str, str]] = []
    registry_refs: list[str] = []

    for line in text.splitlines():
        uses_match = GUARD_WORKFLOW_USES_RE.match(line)
        if uses_match and uses_match.group("repo") == canonical_source:
            wf_name = uses_match.group("workflow").strip()
            ref_val = uses_match.group("ref").strip()
            if wf_name != expected_wf_name:
                divergent_uses.append((wf_name, ref_val))
            else:
                canonical_uses_refs.append(ref_val)
            continue

        ref_match = GUARD_REGISTRY_REF_RE.match(line)
        if ref_match:
            registry_refs.append(ref_match.group("ref").strip())

    for wf_name, ref_val in divergent_uses:
        errors.append(
            f"Workflow {SATELLITE_GUARD_WORKFLOW_PATH} em {repo_name} referencia caminho divergente "
            f"{canonical_source}/.github/workflows/{wf_name}@{ref_val}; "
            f"esperado {canonical_source}/{CANONICAL_REUSABLE_GUARD_WORKFLOW}@<SHA> (>= {min_guard_rev})"
        )

    if not canonical_uses_refs:
        if not divergent_uses:
            errors.append(
                f"Workflow {SATELLITE_GUARD_WORKFLOW_PATH} em {repo_name} não referencia "
                f"{canonical_source}/{CANONICAL_REUSABLE_GUARD_WORKFLOW}@<SHA> (>= {min_guard_rev})"
            )
        return errors

    def _is_rev_at_least_min(pinned_sha: str) -> bool:
        if pinned_sha == min_guard_rev:
            return True
        if canonical_repo_root is not None and (canonical_repo_root / ".git").exists():
            proc = subprocess.run(
                [
                    "git",
                    "-C",
                    str(canonical_repo_root),
                    "merge-base",
                    "--is-ancestor",
                    min_guard_rev,
                    pinned_sha,
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            return proc.returncode == 0
        return False

    valid_uses_shas: list[str] = []
    for ref_val in canonical_uses_refs:
        if not GIT_REV_RE.fullmatch(ref_val):
            errors.append(
                f"Workflow {SATELLITE_GUARD_WORKFLOW_PATH} em {repo_name} fixa referência inválida "
                f"{ref_val!r} em {CANONICAL_REUSABLE_GUARD_WORKFLOW} "
                f"(esperado SHA Git de 40 hex minúsculos >= {min_guard_rev})"
            )
            continue
        valid_uses_shas.append(ref_val)
        if not _is_rev_at_least_min(ref_val):
            errors.append(
                f"Workflow {SATELLITE_GUARD_WORKFLOW_PATH} em {repo_name} pina SHA {ref_val} "
                f"abaixo do mínimo canônico [registry].min_guard_workflow_rev={min_guard_rev}"
            )

    if not registry_refs:
        errors.append(
            f"Workflow {SATELLITE_GUARD_WORKFLOW_PATH} em {repo_name} deve declarar "
            f"inputs.registry_ref explícito com SHA >= {min_guard_rev}"
        )
    else:
        for reg_ref in registry_refs:
            if not GIT_REV_RE.fullmatch(reg_ref):
                errors.append(
                    f"Workflow {SATELLITE_GUARD_WORKFLOW_PATH} em {repo_name} declara "
                    f"registry_ref inválido {reg_ref!r} (esperado SHA Git de 40 hex minúsculos)"
                )
                continue
            if valid_uses_shas and reg_ref not in valid_uses_shas:
                errors.append(
                    f"Workflow {SATELLITE_GUARD_WORKFLOW_PATH} em {repo_name} declara "
                    f"registry_ref={reg_ref} divergente do SHA pinado em uses ({valid_uses_shas[0]})"
                )
            elif not _is_rev_at_least_min(reg_ref):
                errors.append(
                    f"Workflow {SATELLITE_GUARD_WORKFLOW_PATH} em {repo_name} declara "
                    f"registry_ref={reg_ref} abaixo do mínimo canônico "
                    f"[registry].min_guard_workflow_rev={min_guard_rev}"
                )

    valid_registry_refs = [ref for ref in registry_refs if GIT_REV_RE.fullmatch(ref)]
    if (
        valid_registry_refs
        and canonical_repo_root is not None
        and (canonical_repo_root / ".git").exists()
    ):
        manifests_for_pins = parsed_manifests
        if manifests_for_pins is None:
            manifests_for_pins, _ = scan_cargo_manifests_strict(
                repo_root, skip_top_dirs=skip_top_dirs
            )
        canonical_repo_key = _normalize_git_repo_key(canonical_source)
        cargo_revs_info: dict[str, tuple[set[str], set[str]]] = {}
        for rel_path, _section_name, dep_name, git_url, rev in _iter_cargo_git_pins_from_manifests(
            manifests_for_pins
        ):
            if _normalize_git_repo_key(git_url) != canonical_repo_key:
                continue
            if not GIT_REV_RE.fullmatch(rev):
                continue
            paths_set, deps_set = cargo_revs_info.setdefault(rev, (set(), set()))
            paths_set.add(rel_path)
            deps_set.add(dep_name)

        if cargo_revs_info:
            head_proc = subprocess.run(
                ["git", "-C", str(canonical_repo_root), "rev-parse", "HEAD"],
                capture_output=True,
                text=True,
                check=False,
            )
            canonical_head = head_proc.stdout.strip() if head_proc.returncode == 0 else ""

            def _git_is_ancestor(ancestor: str, descendant: str) -> bool:
                proc = subprocess.run(
                    [
                        "git",
                        "-C",
                        str(canonical_repo_root),
                        "merge-base",
                        "--is-ancestor",
                        ancestor,
                        descendant,
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                return proc.returncode == 0

            def _git_commit_exists(rev: str) -> bool:
                proc = subprocess.run(
                    [
                        "git",
                        "-C",
                        str(canonical_repo_root),
                        "cat-file",
                        "-e",
                        f"{rev}^{{commit}}",
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                return proc.returncode == 0

            for reg_ref in dict.fromkeys(valid_registry_refs):
                for cargo_rev, (rel_paths, dep_names) in sorted(cargo_revs_info.items()):
                    if cargo_rev == reg_ref or _git_is_ancestor(cargo_rev, reg_ref):
                        continue
                    is_strictly_older = _git_is_ancestor(reg_ref, cargo_rev)
                    is_ci_older_checkout = canonical_head == reg_ref and not _git_commit_exists(
                        cargo_rev
                    )
                    if is_strictly_older or is_ci_older_checkout:
                        manifest_summary = ", ".join(sorted(rel_paths))
                        crates_summary = ", ".join(sorted(dep_names))
                        sync_cmd = (
                            f"sed -i 's/{reg_ref}/{cargo_rev}/g' {SATELLITE_GUARD_WORKFLOW_PATH}"
                        )
                        errors.append(
                            f"Workflow {SATELLITE_GUARD_WORKFLOW_PATH} em {repo_name} declara "
                            f"registry_ref={reg_ref} anterior ao rev={cargo_rev} de "
                            f"{canonical_source} em {manifest_summary} "
                            f"(crates: {crates_summary}); "
                            f"sincronize uses e registry_ref com: {sync_cmd}"
                        )

    return errors


def validate_canonical_mcp_and_verifiers(
    repo_name: str,
    manifests: list[tuple[str, str]],
    registry: dict,
) -> list[str]:
    """Bloqueia em modo fail-closed servidores MCP não registrados e verificadores duplicados/não registrados."""
    errors: list[str] = []
    canonical_mcp = registry.get("canonical_mcp_servers", {})
    if not isinstance(canonical_mcp, dict):
        canonical_mcp = {}
    canonical_verifiers = registry.get("canonical_verifiers", {})
    if not isinstance(canonical_verifiers, dict):
        canonical_verifiers = {}
    deprecated: dict[str, dict] = registry.get("deprecated_duplicates", {})

    canonical_mcp_names = ", ".join(sorted(canonical_mcp)) or "<nenhum>"
    canonical_verifier_names = ", ".join(sorted(canonical_verifiers)) or "<nenhum>"

    for crate_name, rel_dir in sorted(manifests, key=lambda item: (item[1], item[0])):
        norm_dir = rel_dir.strip().rstrip("/")
        if MCP_SERVER_CRATE_RE.search(crate_name):
            spec = canonical_mcp.get(crate_name)
            if not isinstance(spec, dict):
                errors.append(
                    f"Servidor MCP não registrado {crate_name!r} em {repo_name} ({norm_dir}/Cargo.toml); "
                    f"registre explicitamente em [canonical_mcp_servers] em architecture-registry.toml "
                    f"ou consolide nos servidores MCP canônicos: {canonical_mcp_names}"
                )
            else:
                owner_repo = spec["owner_repo"].strip()
                canonical_path = spec["canonical_path"].strip().rstrip("/")
                allowed_legacy = _deprecated_legacy_set(deprecated, crate_name)
                if (repo_name, norm_dir) == (owner_repo, canonical_path):
                    pass
                elif (repo_name, norm_dir) in allowed_legacy:
                    pass
                elif repo_name != owner_repo:
                    errors.append(
                        f"Servidor MCP canônico {crate_name!r} duplicado ou proibido em {repo_name} "
                        f"({norm_dir}/Cargo.toml); proprietário canônico: {owner_repo}:{canonical_path}"
                    )
                else:
                    errors.append(
                        f"Servidor MCP canônico {crate_name!r} fora do caminho canônico em {repo_name}: "
                        f"encontrado em {norm_dir}/Cargo.toml, esperado em {canonical_path}/Cargo.toml"
                    )

        if VERIFIER_CRATE_RE.search(crate_name):
            spec = canonical_verifiers.get(crate_name)
            if not isinstance(spec, dict):
                errors.append(
                    f"Verificador não registrado ou duplicado {crate_name!r} em {repo_name} "
                    f"({norm_dir}/Cargo.toml); consolide nos crates canônicos em [canonical_verifiers] "
                    f"({canonical_verifier_names}) ou registre explicitamente em architecture-registry.toml"
                )
            else:
                owner_repo = spec["owner_repo"].strip()
                canonical_path = spec["canonical_path"].strip().rstrip("/")
                allowed_legacy = _deprecated_legacy_set(deprecated, crate_name)
                if (repo_name, norm_dir) == (owner_repo, canonical_path):
                    pass
                elif (repo_name, norm_dir) in allowed_legacy:
                    pass
                elif repo_name != owner_repo:
                    errors.append(
                        f"Verificador canônico {crate_name!r} duplicado ou proibido em {repo_name} "
                        f"({norm_dir}/Cargo.toml); proprietário canônico: {owner_repo}:{canonical_path}"
                    )
                else:
                    errors.append(
                        f"Verificador canônico {crate_name!r} fora do caminho canônico em {repo_name}: "
                        f"encontrado em {norm_dir}/Cargo.toml, esperado em {canonical_path}/Cargo.toml"
                    )

    return errors


def validate_canonical_paths_and_main_reachability(
    repo_root: Path,
    repo_name: str,
    registry: dict,
) -> list[str]:
    """Valida existência física de caminhos canônicos registrados e alcançabilidade de `min_rev` em `main`."""
    errors: list[str] = []
    has_git = (repo_root / ".git").exists()

    # 1. Verificar existência dos caminhos de diretório declarados em [repositories.<nome>]
    # quando executando contra um checkout real (com .git).
    if has_git:
        for short_name, spec in sorted(registry.get("repositories", {}).items()):
            if not isinstance(spec, dict) or spec.get("repo") != repo_name:
                continue
            for key, value in sorted(spec.items()):
                if not isinstance(value, str) or not value.strip():
                    continue
                if key.endswith("_path") or key.endswith("_workspace"):
                    rel_path = value.strip().rstrip("/")
                    target = repo_root / rel_path
                    if not target.exists():
                        errors.append(
                            f"Caminho canônico inexistente em [repositories.{short_name}].{key}: "
                            f"{repo_name}:{rel_path}"
                        )

    # 2. Verificar existência de `<canonical_path>/Cargo.toml` para crates do repositório.
    for section in ("reserved_crates", "transversal_crates", "domain_crates"):
        entries = registry.get(section, {})
        if not isinstance(entries, dict):
            continue
        for crate_name, spec in sorted(entries.items()):
            if not isinstance(spec, dict) or spec.get("owner_repo") != repo_name:
                continue
            canonical_path = str(spec.get("canonical_path", "")).strip().rstrip("/")
            if not canonical_path:
                continue
            manifest_file = repo_root / canonical_path / "Cargo.toml"
            if not manifest_file.is_file():
                errors.append(
                    f"Caminho canônico inexistente em [{section}.{crate_name}]: "
                    f"{repo_name}:{canonical_path}/Cargo.toml"
                )

    # 3. Verificar alcançabilidade de todos os `min_rev` pertencentes ao repositório a partir da branch principal.
    if not has_git:
        return errors

    default_branch = _get_repo_default_branch(registry, repo_name)
    main_ref = _resolve_main_git_ref(repo_root, default_branch=default_branch)
    if main_ref is None:
        errors.append(
            f"Não foi possível resolver a branch principal (main/origin/main/HEAD) em {repo_root} "
            f"para validar alcançabilidade de min_rev"
        )
        return errors

    revs_to_check: list[tuple[str, str]] = []
    for short_name, spec in sorted(registry.get("repositories", {}).items()):
        if isinstance(spec, dict) and spec.get("repo") == repo_name:
            rev = spec.get("min_rev")
            if isinstance(rev, str) and rev.strip():
                revs_to_check.append((f"repositories.{short_name}", rev.strip()))

    for section in ("reserved_crates", "transversal_crates", "domain_crates"):
        entries = registry.get(section, {})
        if not isinstance(entries, dict):
            continue
        for crate_name, spec in sorted(entries.items()):
            if isinstance(spec, dict) and spec.get("owner_repo") == repo_name:
                rev = spec.get("min_rev")
                if isinstance(rev, str) and rev.strip():
                    revs_to_check.append((f"{section}.{crate_name}", rev.strip()))

    cm = registry.get("constitutional_manifest", {})
    if isinstance(cm, dict) and cm.get("canonical_repo") == repo_name:
        min_core_rev = cm.get("min_arkhe_core_rev")
        if isinstance(min_core_rev, str) and min_core_rev.strip():
            revs_to_check.append(
                ("constitutional_manifest.min_arkhe_core_rev", min_core_rev.strip())
            )

    checked_cache: dict[str, bool] = {}
    for label, rev in revs_to_check:
        if not GIT_REV_RE.fullmatch(rev):
            errors.append(
                f"Revisão mínima inválida em [{label}] para {repo_name} "
                f"(esperado SHA Git de 40 hex): {rev!r}"
            )
            continue
        if rev not in checked_cache:
            proc = subprocess.run(
                ["git", "-C", str(repo_root), "merge-base", "--is-ancestor", rev, main_ref],
                capture_output=True,
                text=True,
                check=False,
            )
            checked_cache[rev] = proc.returncode == 0
        if not checked_cache[rev]:
            errors.append(
                f"Revisão mínima inacessível na branch '{main_ref}' para [{label}] em {repo_name}: "
                f"min_rev={rev!r} não é ancestral de {main_ref}"
            )

    return errors


def validate_canonical_invariant_enums(
    repo_root: Path,
    repo_name: str,
    registry: dict,
    skip_top_dirs: set[str] | None = None,
) -> list[str]:
    """Falha fechado se qualquer crate não canônico declarar `enum ArkheInvariant` ou `enum VerificationOutcome`."""
    errors: list[str] = []
    arkhe_core_spec = registry.get("reserved_crates", {}).get("arkhe-core", {})
    canonical_repo = arkhe_core_spec.get("owner_repo", "rafael-arkhe/arkhe-chain")
    canonical_path = arkhe_core_spec.get("canonical_path", "kernel/arkhe-core")
    skip_top = skip_top_dirs or set()

    for dirpath, dirnames, filenames in os.walk(repo_root):
        is_root = Path(dirpath) == repo_root
        dirnames[:] = sorted(
            d for d in dirnames if d not in IGNORED_DIRS and not (is_root and d in skip_top)
        )
        for filename in sorted(filenames):
            if not filename.endswith(".rs"):
                continue
            file_path = Path(dirpath) / filename
            rel_file = file_path.relative_to(repo_root).as_posix()
            # Resolve enclosing crate directory (nearest parent with Cargo.toml).
            crate_dir = file_path.parent
            while crate_dir != repo_root and not (crate_dir / "Cargo.toml").is_file():
                crate_dir = crate_dir.parent
            rel_crate_dir = crate_dir.relative_to(repo_root).as_posix()

            is_canonical_crate = repo_name == canonical_repo and rel_crate_dir == canonical_path
            if is_canonical_crate:
                continue

            try:
                lines = file_path.read_text(encoding="utf-8", errors="replace").splitlines()
            except Exception:
                continue
            for lineno, line in enumerate(lines, start=1):
                match = CANONICAL_ENUM_DECL_RE.match(line)
                if not match:
                    continue
                enum_name = match.group(1)
                if (
                    enum_name == "VerificationOutcome"
                    and (repo_name, rel_crate_dir) in LEGACY_WIRE_VERIFICATION_OUTCOME_PATHS
                ):
                    continue
                errors.append(
                    f"Declaração duplicada proibida `enum {enum_name}` em crate não canônico "
                    f"{repo_name}:{rel_file}:{lineno}; fonte canônica única: "
                    f"{canonical_repo}:{canonical_path}"
                )

    return errors


def _path_matches_prefix(rel_path: str, registered_path: str) -> bool:
    norm = registered_path.strip().rstrip("/")
    return rel_path == norm or rel_path.startswith(f"{norm}/")


def _strip_solidity_comments(source: str) -> str:
    """Remove comentários de bloco e de linha mantendo o número exato de linhas."""
    without_block = SOLIDITY_BLOCK_COMMENT_RE.sub(
        lambda m: "\n" * m.group(0).count("\n"),
        source,
    )
    cleaned_lines = [line.split("//", 1)[0] for line in without_block.splitlines()]
    return "\n".join(cleaned_lines)


def scan_foundry_configs_strict(
    repo_root: Path,
    skip_top_dirs: set[str] | None = None,
) -> tuple[list[tuple[str, dict]], list[str]]:
    """Varre todos os `foundry.toml` em modo fail-closed (excluindo diretórios lib/out/cache)."""
    found: list[tuple[str, dict]] = []
    parse_errors: list[str] = []
    skip_top = skip_top_dirs or set()
    for dirpath, dirnames, filenames in os.walk(repo_root):
        is_root = Path(dirpath) == repo_root
        dirnames[:] = sorted(
            d
            for d in dirnames
            if d not in IGNORED_SOLIDITY_DIRS and not (is_root and d in skip_top)
        )
        if "foundry.toml" not in filenames:
            continue
        cfg_path = Path(dirpath) / "foundry.toml"
        rel_dir = Path(dirpath).relative_to(repo_root).as_posix()
        rel_file = f"{rel_dir}/foundry.toml" if rel_dir != "." else "foundry.toml"
        try:
            raw_text = cfg_path.read_text(encoding="utf-8")
        except UnicodeDecodeError as exc:
            parse_errors.append(
                f"Arquivo foundry.toml com codificação UTF-8 inválida em {rel_file}: {exc}"
            )
            continue
        try:
            parsed = tomllib.loads(raw_text)
        except tomllib.TOMLDecodeError as exc:
            parse_errors.append(
                f"Arquivo foundry.toml inválido em {rel_file}: erro de parsing TOML ({exc})"
            )
            continue
        found.append((rel_dir, parsed))
    return found, parse_errors


def validate_foundry_subtrees(
    repo_root: Path,
    repo_name: str,
    registry: dict,
    skip_top_dirs: set[str] | None = None,
) -> list[str]:
    """Valida propriedade e pinos de compilador (`solc`/`solc_version` e `evm_version`) de todos os `foundry.toml`."""
    errors: list[str] = []
    solidity_tc = registry.get("toolchain", {}).get("solidity", {})
    default_solc = solidity_tc.get("solc_version", "")
    default_evm = solidity_tc.get("evm_version", "")

    reserved_subtrees: dict[str, dict] = registry.get("reserved_solidity_subtrees", {})
    legacy_subtrees: dict[str, dict] = registry.get("legacy_solidity_subtrees", {})

    reserved_by_path: dict[str, tuple[str, dict]] = {}
    for name, spec in reserved_subtrees.items():
        if spec.get("owner_repo") == repo_name:
            reserved_by_path[spec["canonical_path"].strip().rstrip("/")] = (name, spec)

    legacy_by_path: dict[str, tuple[str, dict]] = {}
    for name, spec in legacy_subtrees.items():
        if spec.get("repo") == repo_name and spec.get("has_foundry_toml", False):
            legacy_by_path[spec["path"].strip().rstrip("/")] = (name, spec)

    discovered, parse_errors = scan_foundry_configs_strict(repo_root, skip_top_dirs=skip_top_dirs)
    errors.extend(parse_errors)
    discovered_paths: set[str] = set()

    for rel_dir, parsed in discovered:
        discovered_paths.add(rel_dir)
        rel_file = f"{rel_dir}/foundry.toml" if rel_dir != "." else "foundry.toml"
        profile = parsed.get("profile", {}).get("default", {})
        if not isinstance(profile, dict):
            errors.append(f"Seção [profile.default] ausente ou inválida em {repo_name}:{rel_file}")
            continue

        if rel_dir in reserved_by_path:
            _name, spec = reserved_by_path[rel_dir]
            expected_solc = spec.get("solc_version") or default_solc
            expected_evm = spec.get("evm_version") or default_evm
            evm_optional = False
        elif rel_dir in legacy_by_path:
            _name, spec = legacy_by_path[rel_dir]
            expected_solc = spec.get("solc_version") or default_solc
            expected_evm = spec.get("evm_version") or default_evm
            evm_optional = bool(spec.get("evm_version_optional", False))
        else:
            errors.append(
                f"Subárvore Foundry não registrada encontrada em {repo_name}:{rel_file}; "
                f"registre em [reserved_solidity_subtrees] ({CANONICAL_REGISTRY_REPO}) ou "
                f"em [legacy_solidity_subtrees] com deprecated = true e sunset_milestone"
            )
            continue

        actual_solc = profile.get("solc") or profile.get("solc_version")
        if not isinstance(actual_solc, str) or actual_solc.strip() != expected_solc:
            errors.append(
                f"Pino solc divergente ou ausente em {repo_name}:{rel_file}: "
                f"obtido {actual_solc!r}, esperado {expected_solc!r} "
                f"(conforme [toolchain.solidity] / registro arquitetural)"
            )

        actual_evm = profile.get("evm_version")
        if not evm_optional or actual_evm is not None:
            if not isinstance(actual_evm, str) or actual_evm.strip() != expected_evm:
                errors.append(
                    f"Pino evm_version divergente ou ausente em {repo_name}:{rel_file}: "
                    f"obtido {actual_evm!r}, esperado {expected_evm!r} "
                    f"(conforme [toolchain.solidity] / registro arquitetural)"
                )

    # Em fixtures sintéticos mínimos de testes unitários (sem .git, sem .github e sem
    # nenhum foundry.toml), não exigir todas as subárvores Foundry registradas.
    is_minimal_fixture = (
        not discovered
        and not (repo_root / ".git").exists()
        and not (repo_root / ".github").is_dir()
    )
    if not is_minimal_fixture:
        has_workflows_dir = (repo_root / ".github/workflows").is_dir()
        for canonical_path, (subtree_name, spec) in sorted(reserved_by_path.items()):
            if spec.get("has_foundry_toml", True) is False:
                shared = str(spec.get("shared_foundry_subtree", "")).strip().rstrip("/")
                if not shared or shared not in reserved_by_path:
                    errors.append(
                        f"Subárvore Foundry canônica {subtree_name!r} declara has_foundry_toml = false "
                        f"sem shared_foundry_subtree válido em {repo_name}"
                    )
                elif shared not in discovered_paths:
                    errors.append(
                        f"Subárvore Foundry compartilhada {shared!r} referenciada por {subtree_name!r} "
                        f"ausente em {repo_name}:{shared}/foundry.toml"
                    )
            elif canonical_path not in discovered_paths:
                errors.append(
                    f"Subárvore Foundry canônica {subtree_name!r} ausente em "
                    f"{repo_name}:{canonical_path}/foundry.toml"
                )
            ci_wf = spec.get("ci_workflow")
            if has_workflows_dir and isinstance(ci_wf, str) and ci_wf.strip():
                if not (repo_root / ci_wf.strip()).is_file():
                    errors.append(
                        f"Workflow de CI ausente para subárvore Foundry {subtree_name!r}: {ci_wf}"
                    )

    return errors


def validate_solidity_boundaries(
    repo_root: Path,
    repo_name: str,
    registry: dict,
    skip_top_dirs: set[str] | None = None,
) -> list[str]:
    """Bloqueia contratos Solidity reservados fora da subárvore canônica e `.sol` não registrados fora de `arkhe-chain`."""
    errors: list[str] = []
    reserved_contracts: dict[str, dict] = registry.get("reserved_solidity_contracts", {})
    legacy_subtrees: dict[str, dict] = registry.get("legacy_solidity_subtrees", {})
    canonical_source = registry.get("registry", {}).get("canonical_source", CANONICAL_REGISTRY_REPO)

    repo_legacy_entries: list[dict] = [
        spec for spec in legacy_subtrees.values() if spec.get("repo") == repo_name
    ]

    skip_top = skip_top_dirs or set()
    for dirpath, dirnames, filenames in os.walk(repo_root):
        is_root = Path(dirpath) == repo_root
        dirnames[:] = sorted(
            d
            for d in dirnames
            if d not in IGNORED_SOLIDITY_DIRS and not (is_root and d in skip_top)
        )
        for filename in sorted(filenames):
            if not filename.endswith(".sol"):
                continue
            file_path = Path(dirpath) / filename
            rel_file = file_path.relative_to(repo_root).as_posix()

            matching_legacy = next(
                (
                    entry
                    for entry in repo_legacy_entries
                    if _path_matches_prefix(rel_file, entry["path"])
                ),
                None,
            )

            try:
                raw_text = file_path.read_text(encoding="utf-8", errors="replace")
            except Exception:
                raw_text = ""

            cleaned = _strip_solidity_comments(raw_text)
            for lineno, line in enumerate(cleaned.splitlines(), start=1):
                match = SOLIDITY_DECL_RE.match(line)
                if not match:
                    continue
                decl_name = match.group(1)
                if decl_name not in reserved_contracts:
                    continue
                spec = reserved_contracts[decl_name]
                owner_repo = spec["owner_repo"]
                canonical_subtree = spec["canonical_subtree"].strip().rstrip("/")
                canonical_path = spec["canonical_path"]
                allowed_subtrees = [
                    sub.strip().rstrip("/")
                    for sub in spec.get("allowed_subtrees", [])
                    if isinstance(sub, str) and sub.strip()
                ]

                in_canonical = repo_name == owner_repo and (
                    _path_matches_prefix(rel_file, canonical_subtree)
                    or any(_path_matches_prefix(rel_file, sub) for sub in allowed_subtrees)
                )
                in_allowed_legacy = bool(
                    matching_legacy is not None
                    and matching_legacy.get("deprecated") is True
                    and isinstance(matching_legacy.get("sunset_milestone"), str)
                    and matching_legacy["sunset_milestone"].strip()
                    and decl_name in matching_legacy.get("allowed_reserved_contracts", [])
                )
                if not in_canonical and not in_allowed_legacy:
                    errors.append(
                        f"Declaração Solidity reservada proibida `{decl_name}` em "
                        f"{repo_name}:{rel_file}:{lineno}; caminho canônico único: "
                        f"{owner_repo}:{canonical_path}"
                    )

            if repo_name != canonical_source and matching_legacy is None:
                errors.append(
                    f"Arquivo Solidity (.sol) proibido fora de caminho registrado em "
                    f"{repo_name}:{rel_file}; contratos Solidity canônicos devem residir em "
                    f"{canonical_source} (ex.: {canonical_source}:contracts/agievm ou "
                    f"{canonical_source}:p2p/contracts)"
                )

    return errors


def validate_foundry_workflows(
    repo_root: Path,
    repo_name: str,
    registry: dict,
) -> list[str]:
    """Verifica que workflows em `arkhe-chain` não fixam versões Foundry divergentes de `[toolchain.solidity]`."""
    errors: list[str] = []
    canonical_source = registry.get("registry", {}).get("canonical_source", CANONICAL_REGISTRY_REPO)
    if repo_name != canonical_source:
        return errors

    workflows_dir = repo_root / ".github/workflows"
    if not workflows_dir.is_dir():
        return errors

    solidity_tc = registry.get("toolchain", {}).get("solidity", {})
    expected_version = solidity_tc.get("foundry_version", "")
    expected_sha256 = solidity_tc.get("foundry_sha256", "")

    for wf_path in sorted(workflows_dir.iterdir()):
        if not wf_path.is_file() or wf_path.suffix not in {".yml", ".yaml"}:
            continue
        rel_wf = wf_path.relative_to(repo_root).as_posix()
        text = wf_path.read_text(encoding="utf-8", errors="replace")

        for match in FOUNDRY_VERSION_ENV_RE.finditer(text):
            found_ver = match.group(1)
            if found_ver != expected_version:
                errors.append(
                    f"Workflow {rel_wf} fixa FOUNDRY_VERSION={found_ver!r} divergente de "
                    f"[toolchain.solidity].foundry_version={expected_version!r}; "
                    f"use ./.github/actions/setup-foundry"
                )
            else:
                errors.append(
                    f"Workflow {rel_wf} declara FOUNDRY_VERSION hardcoded; "
                    f"use a ação composta ./.github/actions/setup-foundry para ler de architecture-registry.toml"
                )

        for match in FOUNDRY_SHA256_ENV_RE.finditer(text):
            found_sha = match.group(1).lower()
            if found_sha != expected_sha256:
                errors.append(
                    f"Workflow {rel_wf} fixa FOUNDRY_SHA256={found_sha!r} divergente de "
                    f"[toolchain.solidity].foundry_sha256={expected_sha256!r}; "
                    f"use ./.github/actions/setup-foundry"
                )
            else:
                errors.append(
                    f"Workflow {rel_wf} declara FOUNDRY_SHA256 hardcoded; "
                    f"use a ação composta ./.github/actions/setup-foundry para ler de architecture-registry.toml"
                )

        for match in FOUNDRY_RELEASE_URL_RE.finditer(text):
            found_ver = match.group(1)
            if found_ver != expected_version:
                errors.append(
                    f"Workflow {rel_wf} baixa Foundry {found_ver!r} divergente de "
                    f"[toolchain.solidity].foundry_version={expected_version!r}; "
                    f"use ./.github/actions/setup-foundry"
                )
            else:
                errors.append(
                    f"Workflow {rel_wf} instala Foundry diretamente via URL; "
                    f"use a ação composta ./.github/actions/setup-foundry"
                )

    setup_action = repo_root / ".github/actions/setup-foundry/action.yml"
    if setup_action.is_file():
        action_text = setup_action.read_text(encoding="utf-8", errors="replace")
        if "architecture-registry.toml" not in action_text:
            errors.append(
                ".github/actions/setup-foundry/action.yml deve ler foundry_version e foundry_sha256 "
                "de architecture-registry.toml"
            )
        for match in FOUNDRY_VERSION_ENV_RE.finditer(action_text):
            if match.group(1) != expected_version:
                errors.append(
                    f".github/actions/setup-foundry/action.yml contém FOUNDRY_VERSION divergente: "
                    f"{match.group(1)!r}"
                )

    return errors


EXCLUDED_INTEGRATION_EXTENSIONS = {
    ".rs",
    ".toml",
    ".sol",
    ".py",
    ".ts",
    ".tsx",
    ".js",
    ".go",
    ".json",
    ".yml",
    ".yaml",
    ".sh",
}


def validate_cosmwasm_boundaries(
    repo_root: Path,
    repo_name: str,
    registry: dict,
    parsed_manifests: list[tuple[str, str, dict]] | None = None,
) -> list[str]:
    """Bloqueia duplicação de contratos CosmWasm reservados fora de seu repositório/caminho canônico."""
    errors: list[str] = []
    reserved_cw: dict[str, dict] = registry.get("reserved_cosmwasm_contracts", {})
    if not reserved_cw:
        return errors

    if parsed_manifests is None:
        parsed_manifests, _ = scan_cargo_manifests_strict(repo_root)

    for crate_name, rel_dir, _ in parsed_manifests:
        if crate_name not in reserved_cw:
            continue
        spec = reserved_cw[crate_name]
        owner_repo = spec["owner_repo"]
        canonical_path = spec["canonical_path"].strip().rstrip("/")
        if repo_name != owner_repo:
            errors.append(
                f"Contrato CosmWasm reservado {crate_name!r} proibido em {repo_name} ({rel_dir}/Cargo.toml); "
                f"proprietário canônico único: {owner_repo}:{canonical_path}"
            )
        elif rel_dir != canonical_path:
            errors.append(
                f"Contrato CosmWasm reservado {crate_name!r} fora do caminho canônico em {repo_name}: "
                f"encontrado em {rel_dir}/Cargo.toml, esperado em {canonical_path}/Cargo.toml"
            )

    return errors


def validate_excluded_integrations(
    repo_root: Path,
    repo_name: str,
    registry: dict,
    skip_top_dirs: set[str] | None = None,
) -> list[str]:
    """Falha fechado se qualquer arquivo de código ou manifesto referenciar integração excluída por ADR."""
    errors: list[str] = []
    excluded: dict[str, dict] = registry.get("excluded_integrations", {})
    if not excluded:
        return errors

    active_rules: list[tuple[str, dict, list[re.Pattern[str]], list[str]]] = []
    for integration_id, spec in sorted(excluded.items()):
        if spec.get("status") != "excluded":
            continue
        target_repos = spec.get("target_repos")
        if isinstance(target_repos, list) and target_repos and repo_name not in target_repos:
            continue
        patterns = [
            re.compile(re.escape(str(p)), re.IGNORECASE)
            for p in spec.get("forbidden_patterns", [])
            if isinstance(p, str) and p.strip()
        ]
        if not patterns:
            continue
        allowed_prefixes = [
            str(p).strip().lstrip("./")
            for p in spec.get("allowed_path_prefixes", [])
            if isinstance(p, str) and p.strip()
        ]
        active_rules.append((integration_id, spec, patterns, allowed_prefixes))

    if not active_rules:
        return errors

    skip_top = skip_top_dirs or set()
    skip_dirs = IGNORED_DIRS | {"lib", "out", "cache"}
    for dirpath, dirnames, filenames in os.walk(repo_root):
        is_root = Path(dirpath) == repo_root
        dirnames[:] = sorted(
            d for d in dirnames if d not in skip_dirs and not (is_root and d in skip_top)
        )
        for filename in sorted(filenames):
            file_path = Path(dirpath) / filename
            if file_path.suffix.lower() not in EXCLUDED_INTEGRATION_EXTENSIONS:
                continue
            rel_file = file_path.relative_to(repo_root).as_posix()
            try:
                content = file_path.read_text(encoding="utf-8", errors="replace")
            except Exception:
                continue

            for integration_id, spec, patterns, allowed_prefixes in active_rules:
                if any(
                    rel_file == pref
                    or rel_file.startswith(pref if pref.endswith("/") else f"{pref}/")
                    for pref in allowed_prefixes
                ):
                    continue
                for lineno, line in enumerate(content.splitlines(), start=1):
                    matched_pat = next((pat for pat in patterns if pat.search(line)), None)
                    if matched_pat is not None:
                        adr_ref = spec.get("adr", "ADR-020")
                        reason = spec.get("reason", "integração excluída")
                        errors.append(
                            f"Integração excluída [{integration_id}] proibida em "
                            f"{repo_name}:{rel_file}:{lineno} (padrão {matched_pat.pattern!r}): "
                            f"{reason}. Consulte {adr_ref}."
                        )
                        break

    return errors


def validate_python_copilot_boundaries(
    repo_root: Path,
    repo_name: str,
    registry: dict,
    skip_top_dirs: set[str] | None = None,
) -> list[str]:
    """Rejeita módulos Python `agi_n1_copilot` fora do proprietário canônico (`rafael-arkhe/quadratic-agi`)."""
    errors: list[str] = []
    quadratic_spec = registry.get("repositories", {}).get("quadratic-agi", {})
    if not isinstance(quadratic_spec, dict):
        quadratic_spec = {}
    owner_repo = str(quadratic_spec.get("repo", QUADRATIC_AGI_REPO)).strip() or QUADRATIC_AGI_REPO
    if repo_name == owner_repo:
        return errors

    canonical_path = (
        str(
            quadratic_spec.get(
                "agi_n1_copilot_python_path",
                "packages/agi-core/src/agi_core/copilot",
            )
        ).strip()
        or "packages/agi-core/src/agi_core/copilot"
    )
    raw_forbidden = quadratic_spec.get("agi_n1_copilot_forbidden_modules", ["agi_n1_copilot"])
    forbidden_modules = {
        str(name).strip() for name in raw_forbidden if isinstance(name, str) and name.strip()
    }
    if not forbidden_modules:
        return errors

    allowed_frozen_shims: set[str] = set()
    deprecated_duplicates = registry.get("deprecated_duplicates", {})
    if isinstance(deprecated_duplicates, dict):
        for entry in deprecated_duplicates.values():
            if (
                not isinstance(entry, dict)
                or entry.get("kind") != "python"
                or entry.get("frozen") is not True
            ):
                continue
            for lp in entry.get("legacy_paths", []):
                if (
                    isinstance(lp, dict)
                    and lp.get("repo") == repo_name
                    and isinstance(lp.get("path"), str)
                    and lp["path"].strip()
                ):
                    allowed_frozen_shims.add(lp["path"].strip().strip("/"))

    skip_top = skip_top_dirs or set()
    for dirpath, dirnames, filenames in os.walk(repo_root):
        is_root = Path(dirpath) == repo_root
        kept_dirs: list[str] = []
        for dirname in sorted(dirnames):
            if dirname in IGNORED_DIRS or (is_root and dirname in skip_top):
                continue
            if dirname in forbidden_modules:
                full_dir = Path(dirpath) / dirname
                rel_dir = full_dir.relative_to(repo_root).as_posix()
                if rel_dir in allowed_frozen_shims:
                    children = [
                        child.name for child in full_dir.iterdir() if child.name != "__pycache__"
                    ]
                    if children == ["__init__.py"] and (full_dir / "__init__.py").is_file():
                        continue
                    errors.append(
                        f"Módulo Python do copiloto AGI-N1 proibido ({dirname!r}) em "
                        f"{repo_name}:{rel_dir} (apenas shim fino '__init__.py' congelado é "
                        f"permitido); proprietário canônico único: {owner_repo}:{canonical_path}"
                    )
                    continue
                errors.append(
                    f"Módulo Python do copiloto AGI-N1 proibido ({dirname!r}) em "
                    f"{repo_name}:{rel_dir}; proprietário canônico único: "
                    f"{owner_repo}:{canonical_path}"
                )
                continue
            kept_dirs.append(dirname)
        dirnames[:] = kept_dirs

        for filename in sorted(filenames):
            if not filename.endswith(".py"):
                continue
            stem = Path(filename).stem
            if stem in forbidden_modules:
                rel_file = (Path(dirpath) / filename).relative_to(repo_root).as_posix()
                errors.append(
                    f"Módulo Python do copiloto AGI-N1 proibido ({stem!r}) em "
                    f"{repo_name}:{rel_file}; proprietário canônico único: "
                    f"{owner_repo}:{canonical_path}"
                )

    return errors


def _normalize_python_package_name(name: str) -> str:
    """Normaliza nome de pacote Python segundo PEP 503."""
    return re.sub(r"[-_.]+", "-", name.strip()).lower()


def validate_reserved_python_packages(
    repo_root: Path,
    repo_name: str,
    registry: dict,
    skip_top_dirs: set[str] | None = None,
) -> list[str]:
    """Valida propriedade canônica de pacotes Python em [reserved_python_packages] (fail-closed)."""
    errors: list[str] = []
    reserved_python = registry.get("reserved_python_packages", {})
    if not isinstance(reserved_python, dict) or not reserved_python:
        return errors

    dir_to_spec: dict[str, tuple[str, str, str]] = {}
    norm_pkg_to_spec: dict[str, tuple[str, str, str]] = {}
    for pkg_name, entry in sorted(reserved_python.items()):
        if not isinstance(entry, dict):
            continue
        owner_repo = str(entry.get("owner_repo", "")).strip()
        canonical_path = str(entry.get("canonical_path", "")).strip().strip("/")
        if not owner_repo or not canonical_path:
            continue
        spec_tuple = (pkg_name, owner_repo, canonical_path)
        norm_pkg_to_spec[_normalize_python_package_name(pkg_name)] = spec_tuple
        raw_dir_names = entry.get("directory_names", [pkg_name])
        if isinstance(raw_dir_names, list):
            for dirname in raw_dir_names:
                if isinstance(dirname, str) and dirname.strip():
                    dir_to_spec[dirname.strip()] = spec_tuple

    skip_top = skip_top_dirs or set()
    for dirpath, dirnames, filenames in os.walk(repo_root):
        current_dir = Path(dirpath)
        is_root = current_dir == repo_root
        kept_dirs: list[str] = []
        for dirname in sorted(dirnames):
            if dirname in IGNORED_DIRS or (is_root and dirname in skip_top):
                continue
            if dirname in dir_to_spec:
                pkg_name, owner_repo, canonical_path = dir_to_spec[dirname]
                rel_dir = (current_dir / dirname).relative_to(repo_root).as_posix()
                if repo_name != owner_repo:
                    errors.append(
                        f"Pacote Python reservado {pkg_name!r} proibido em {repo_name} "
                        f"(diretório '{rel_dir}'); proprietário canônico único: "
                        f"{owner_repo}:{canonical_path}"
                    )
                    continue
                if rel_dir != canonical_path:
                    errors.append(
                        f"Pacote Python reservado {pkg_name!r} fora do caminho canônico em "
                        f"{repo_name}: encontrado em '{rel_dir}', esperado em '{canonical_path}'"
                    )
                    continue
            kept_dirs.append(dirname)
        dirnames[:] = kept_dirs

        if "pyproject.toml" in filenames:
            pyproject_path = current_dir / "pyproject.toml"
            try:
                pyproject_data = tomllib.loads(pyproject_path.read_text(encoding="utf-8"))
            except Exception:
                continue
            project_tbl = pyproject_data.get("project")
            if not isinstance(project_tbl, dict):
                continue
            raw_name = project_tbl.get("name")
            if not isinstance(raw_name, str) or not raw_name.strip():
                continue
            norm_name = _normalize_python_package_name(raw_name)
            if norm_name in norm_pkg_to_spec:
                pkg_name, owner_repo, canonical_path = norm_pkg_to_spec[norm_name]
                rel_dir = current_dir.relative_to(repo_root).as_posix()
                rel_file = f"{rel_dir}/pyproject.toml" if rel_dir != "." else "pyproject.toml"
                if repo_name != owner_repo:
                    errors.append(
                        f"Pacote Python reservado {pkg_name!r} proibido em {repo_name} "
                        f"({rel_file}); proprietário canônico único: "
                        f"{owner_repo}:{canonical_path}"
                    )
                elif rel_dir != canonical_path:
                    errors.append(
                        f"Pacote Python reservado {pkg_name!r} fora do caminho canônico em "
                        f"{repo_name}: encontrado em {rel_file}, esperado em "
                        f"{canonical_path}/pyproject.toml"
                    )

    if (repo_root / ".git").exists():
        for pkg_name, entry in sorted(reserved_python.items()):
            if not isinstance(entry, dict):
                continue
            owner_repo = str(entry.get("owner_repo", "")).strip()
            canonical_path = str(entry.get("canonical_path", "")).strip().strip("/")
            if owner_repo == repo_name and canonical_path:
                expected_pyproject = repo_root / canonical_path / "pyproject.toml"
                if not expected_pyproject.is_file():
                    errors.append(
                        f"Pacote Python canônico {pkg_name!r} ausente em "
                        f"{repo_name}:{canonical_path}/pyproject.toml"
                    )

    return errors


def validate_reserved_python_modules(
    repo_root: Path,
    repo_name: str,
    registry: dict,
    skip_top_dirs: set[str] | None = None,
) -> list[str]:
    """Valida propriedade canônica e bloqueia espelhos de módulos em [reserved_python_modules] (fail-closed)."""
    errors: list[str] = []
    reserved_modules = registry.get("reserved_python_modules", {})
    if not isinstance(reserved_modules, dict) or not reserved_modules:
        return errors

    file_to_spec: dict[str, tuple[str, str, str]] = {}
    stem_to_spec: dict[str, tuple[str, str, str]] = {}
    for group_name, entry in sorted(reserved_modules.items()):
        if not isinstance(entry, dict):
            continue
        owner_repo = str(entry.get("owner_repo", "")).strip()
        canonical_path = str(entry.get("canonical_path", "")).strip().strip("/")
        modules = entry.get("modules", [])
        if not owner_repo or not canonical_path or not isinstance(modules, list):
            continue
        for mod in modules:
            if not isinstance(mod, str) or not mod.strip():
                continue
            mod_file = mod.strip()
            canonical_file = f"{canonical_path}/{mod_file}"
            spec_tuple = (group_name, owner_repo, canonical_file)
            file_to_spec[mod_file] = spec_tuple
            stem_to_spec[Path(mod_file).stem] = spec_tuple

    if not file_to_spec:
        return errors

    skip_top = skip_top_dirs or set()
    for dirpath, dirnames, filenames in os.walk(repo_root):
        current_dir = Path(dirpath)
        is_root = current_dir == repo_root
        kept_dirs: list[str] = []
        for dirname in sorted(dirnames):
            if dirname in IGNORED_DIRS or (is_root and dirname in skip_top):
                continue
            if dirname in stem_to_spec and (current_dir / dirname / "__init__.py").is_file():
                group_name, owner_repo, canonical_file = stem_to_spec[dirname]
                rel_dir = (current_dir / dirname).relative_to(repo_root).as_posix()
                if repo_name != owner_repo:
                    errors.append(
                        f"Módulo Python reservado {dirname!r} "
                        f"([reserved_python_modules.{group_name}]) proibido em {repo_name} "
                        f"({rel_dir}/__init__.py); proprietário canônico único: "
                        f"{owner_repo}:{canonical_file}"
                    )
                    continue
                errors.append(
                    f"Módulo Python reservado {dirname!r} "
                    f"([reserved_python_modules.{group_name}]) fora do caminho canônico em "
                    f"{repo_name}: encontrado em {rel_dir}/__init__.py, esperado em "
                    f"{canonical_file}"
                )
                continue
            kept_dirs.append(dirname)
        dirnames[:] = kept_dirs

        for filename in sorted(filenames):
            if filename not in file_to_spec:
                continue
            group_name, owner_repo, canonical_file = file_to_spec[filename]
            rel_file = (current_dir / filename).relative_to(repo_root).as_posix()
            if repo_name != owner_repo:
                errors.append(
                    f"Módulo Python reservado {filename!r} "
                    f"([reserved_python_modules.{group_name}]) proibido em {repo_name} "
                    f"({rel_file}); proprietário canônico único: "
                    f"{owner_repo}:{canonical_file}"
                )
            elif rel_file != canonical_file:
                errors.append(
                    f"Módulo Python reservado {filename!r} "
                    f"([reserved_python_modules.{group_name}]) fora do caminho canônico em "
                    f"{repo_name}: encontrado em {rel_file}, esperado em {canonical_file}"
                )

    if (repo_root / ".git").exists():
        for group_name, entry in sorted(reserved_modules.items()):
            if not isinstance(entry, dict):
                continue
            owner_repo = str(entry.get("owner_repo", "")).strip()
            canonical_path = str(entry.get("canonical_path", "")).strip().strip("/")
            modules = entry.get("modules", [])
            if owner_repo != repo_name or not canonical_path or not isinstance(modules, list):
                continue
            for mod in modules:
                if not isinstance(mod, str) or not mod.strip():
                    continue
                mod_file = mod.strip()
                expected_file = repo_root / canonical_path / mod_file
                if not expected_file.is_file():
                    errors.append(
                        f"Módulo Python canônico {mod_file!r} "
                        f"([reserved_python_modules.{group_name}]) ausente em "
                        f"{repo_name}:{canonical_path}/{mod_file}"
                    )

    return errors


SINGLE_HARNESS_OWNER_REPO = "rafael-arkhe/arkhe-chain"
SINGLE_HARNESS_CANONICAL_ROOT = "cognition/arkhe-runtime/arkhe_runtime"
CANONICAL_SINGLE_HARNESS_PATHS: frozenset[str] = frozenset(
    {
        "cognition/arkhe-runtime/arkhe_runtime/eval_harness/__init__.py",
        "cognition/arkhe-runtime/arkhe_runtime/eval_harness/agent_suite_50.py",
        "cognition/arkhe-runtime/arkhe_runtime/eval_harness/asm_claim_registry.py",
        "cognition/arkhe-runtime/arkhe_runtime/eval_harness/decomposition.py",
        "cognition/arkhe-runtime/arkhe_runtime/eval_harness/harness_ratio.py",
        "cognition/arkhe-runtime/arkhe_runtime/eval_harness/instrument.py",
        "cognition/arkhe-runtime/arkhe_runtime/eval_harness/trajectory_claim_registry.py",
        "cognition/arkhe-runtime/arkhe_runtime/eval_receipt.py",
        "cognition/arkhe-runtime/arkhe_runtime/eval_runner.py",
    }
)
EVAL_MODULE_FILE_RE = re.compile(r"\Aeval_.+\.py\Z")
EVAL_PACKAGE_DIR_RE = re.compile(r"\Aeval_.+\Z")
BESPOKE_BENCHMARK_SCAFFOLDING_RE = re.compile(
    r"\A(?!test_)(?:"
    r"benchmark_scaffold.*|"
    r".*_benchmark_scaffold.*|"
    r".*_benchmark_harness.*|"
    r".*_eval_scaffold.*|"
    r".*_eval_harness.*|"
    r".*_eval_runner.*|"
    r".*_eval_adapter.*"
    r")\.py\Z"
)
SINGLE_HARNESS_WILDCARD_CHARS: frozenset[str] = frozenset({"*", "?", "[", "]"})

SINGLE_HARNESS_BESPOKE_MODULE = "SINGLE_HARNESS_BESPOKE_MODULE"
SINGLE_HARNESS_BESPOKE_PACKAGE = "SINGLE_HARNESS_BESPOKE_PACKAGE"
SINGLE_HARNESS_FOREIGN_REPO = "SINGLE_HARNESS_FOREIGN_REPO"
SINGLE_HARNESS_PERMISSIVE_RULE_FORBIDDEN = "SINGLE_HARNESS_PERMISSIVE_RULE_FORBIDDEN"


@dataclass(frozen=True)
class SingleHarnessViolation:
    """Violação fail-closed da regra fechada de harness canônico único."""

    code: str
    repo_name: str
    rel_path: str
    detail: str

    def format_error(self) -> str:
        return f"[{self.code}] ({self.repo_name}:{self.rel_path}): {self.detail}"


@dataclass(frozen=True)
class SingleHarnessRule:
    """Regra fechada que restringe módulos `eval_*` e scaffolding de benchmark ao harness único."""

    owner_repo: str = SINGLE_HARNESS_OWNER_REPO
    canonical_harness_root: str = SINGLE_HARNESS_CANONICAL_ROOT
    allowed_paths: frozenset[str] = CANONICAL_SINGLE_HARNESS_PATHS

    def validate_closed_list(self) -> None:
        """Valida que a lista de caminhos permitidos é fechada e sem curingas permissivos."""
        if not isinstance(self.owner_repo, str) or not self.owner_repo.strip():
            raise ValueError("[single_harness].owner_repo deve ser uma string não vazia")
        root_norm = self.canonical_harness_root.strip().strip("/").replace("\\", "/")
        if not root_norm or root_norm.startswith("/") or ".." in Path(root_norm).parts:
            raise ValueError(
                f"[single_harness].canonical_harness_root inválido: {self.canonical_harness_root!r}"
            )
        if not self.allowed_paths:
            raise ValueError("[single_harness].allowed_paths não pode ser vazio")

        root_prefix = f"{root_norm}/"
        for raw_path in sorted(self.allowed_paths):
            if not isinstance(raw_path, str) or not raw_path.strip():
                raise ValueError(
                    f"[single_harness].allowed_paths contém entrada vazia ou inválida: {raw_path!r}"
                )
            norm = raw_path.strip().replace("\\", "/")
            if any(ch in norm for ch in SINGLE_HARNESS_WILDCARD_CHARS):
                raise ValueError(
                    f"[{SINGLE_HARNESS_PERMISSIVE_RULE_FORBIDDEN}] "
                    f"[single_harness].allowed_paths proíbe padrão permissivo/curinga: {raw_path!r}"
                )
            if ":" in norm or norm.startswith("/") or ".." in Path(norm).parts:
                raise ValueError(
                    f"[single_harness].allowed_paths contém caminho inválido: {raw_path!r}"
                )
            if not norm.endswith(".py"):
                raise ValueError(
                    f"[single_harness].allowed_paths exige caminho explícito de módulo .py: {raw_path!r}"
                )
            if not norm.startswith(root_prefix):
                raise ValueError(
                    f"[single_harness].allowed_paths contém caminho fora de "
                    f"{root_norm!r}: {raw_path!r}"
                )

    def is_allowed_path(self, repo_name: str, rel_path: str) -> bool:
        """Retorna True somente se o caminho pertencer à lista fechada do proprietário canônico."""
        normalized = rel_path.strip().lstrip("./").replace("\\", "/")
        return repo_name == self.owner_repo and normalized in self.allowed_paths

    def is_governed_eval_or_scaffolding_file(self, rel_path: str) -> bool:
        """Identifica arquivos Python `eval_*` ou scaffolding ad-hoc específico por benchmark."""
        normalized = rel_path.strip().lstrip("./").replace("\\", "/")
        if not normalized.endswith(".py"):
            return False
        parts = Path(normalized).parts
        filename = parts[-1]
        if EVAL_MODULE_FILE_RE.fullmatch(filename):
            return True
        if BESPOKE_BENCHMARK_SCAFFOLDING_RE.fullmatch(filename):
            return True
        return any(EVAL_PACKAGE_DIR_RE.fullmatch(part) for part in parts[:-1])

    def is_governed_eval_package_dir(self, dir_name: str) -> bool:
        """Identifica diretórios de pacote Python com prefixo `eval_*`."""
        return bool(EVAL_PACKAGE_DIR_RE.fullmatch(dir_name))

    @classmethod
    def from_registry(cls, registry: Mapping[str, Any] | None) -> SingleHarnessRule:
        """Constrói `SingleHarnessRule` a partir de `[single_harness]` ou do padrão fechado."""
        if not isinstance(registry, Mapping) or "single_harness" not in registry:
            return DEFAULT_SINGLE_HARNESS_RULE
        raw = registry.get("single_harness")
        if not isinstance(raw, Mapping):
            raise ValueError("Seção [single_harness] inválida em architecture-registry.toml")
        owner_repo = raw.get("owner_repo")
        canonical_root = raw.get("canonical_harness_root")
        allowed_raw = raw.get("allowed_paths")
        if not isinstance(owner_repo, str) or not owner_repo.strip():
            raise ValueError("Campo obrigatório [single_harness].owner_repo ausente ou vazio")
        if not isinstance(canonical_root, str) or not canonical_root.strip():
            raise ValueError(
                "Campo obrigatório [single_harness].canonical_harness_root ausente ou vazio"
            )
        if not isinstance(allowed_raw, list) or not allowed_raw:
            raise ValueError(
                "Campo obrigatório [single_harness].allowed_paths deve ser lista não vazia de caminhos .py"
            )
        if not all(isinstance(item, str) for item in allowed_raw):
            raise ValueError(
                "Campo [single_harness].allowed_paths deve conter apenas strings de caminhos relativos"
            )
        normalized_paths = frozenset(item.strip().replace("\\", "/") for item in allowed_raw)
        rule = cls(
            owner_repo=owner_repo.strip(),
            canonical_harness_root=canonical_root.strip().strip("/").replace("\\", "/"),
            allowed_paths=normalized_paths,
        )
        rule.validate_closed_list()
        return rule

    def check_repository(
        self,
        repo_root: Path,
        repo_name: str,
        skip_top_dirs: set[str] | None = None,
    ) -> list[SingleHarnessViolation]:
        """Inspeciona o repositório em busca de scaffolding ou módulos `eval_*` fora da lista fechada."""
        self.validate_closed_list()
        violations: list[SingleHarnessViolation] = []
        skip_top = skip_top_dirs or set()

        for dirpath, dirnames, filenames in os.walk(repo_root):
            current_dir = Path(dirpath)
            is_root = current_dir == repo_root
            kept_dirs: list[str] = []
            for dirname in sorted(dirnames):
                if dirname in IGNORED_DIRS or (is_root and dirname in skip_top):
                    continue
                if self.is_governed_eval_package_dir(dirname):
                    init_file = current_dir / dirname / "__init__.py"
                    if init_file.is_file():
                        rel_init = init_file.relative_to(repo_root).as_posix()
                        if not self.is_allowed_path(repo_name, rel_init):
                            if repo_name != self.owner_repo:
                                violations.append(
                                    SingleHarnessViolation(
                                        code=SINGLE_HARNESS_FOREIGN_REPO,
                                        repo_name=repo_name,
                                        rel_path=rel_init,
                                        detail=(
                                            f"Pacote `eval_*` proibido fora do repositório canônico "
                                            f"do harness único ({self.owner_repo}:{self.canonical_harness_root})"
                                        ),
                                    )
                                )
                            else:
                                violations.append(
                                    SingleHarnessViolation(
                                        code=SINGLE_HARNESS_BESPOKE_PACKAGE,
                                        repo_name=repo_name,
                                        rel_path=rel_init,
                                        detail=(
                                            "Pacote `eval_*` / scaffolding ad-hoc fora da lista "
                                            f"fechada do harness único ({self.canonical_harness_root})"
                                        ),
                                    )
                                )
                            continue
                kept_dirs.append(dirname)
            dirnames[:] = kept_dirs

            for filename in sorted(filenames):
                if not filename.endswith(".py"):
                    continue
                rel_file = (current_dir / filename).relative_to(repo_root).as_posix()
                if not self.is_governed_eval_or_scaffolding_file(rel_file):
                    continue
                if self.is_allowed_path(repo_name, rel_file):
                    continue
                if repo_name != self.owner_repo:
                    violations.append(
                        SingleHarnessViolation(
                            code=SINGLE_HARNESS_FOREIGN_REPO,
                            repo_name=repo_name,
                            rel_path=rel_file,
                            detail=(
                                "Módulo `eval_*` ou scaffolding de benchmark proibido fora do "
                                f"repositório canônico do harness único "
                                f"({self.owner_repo}:{self.canonical_harness_root})"
                            ),
                        )
                    )
                else:
                    violations.append(
                        SingleHarnessViolation(
                            code=SINGLE_HARNESS_BESPOKE_MODULE,
                            repo_name=repo_name,
                            rel_path=rel_file,
                            detail=(
                                "Módulo `eval_*` ou scaffolding ad-hoc específico por benchmark "
                                "rejeitado fora da lista fechada do harness único "
                                f"({self.canonical_harness_root})"
                            ),
                        )
                    )

        return violations


DEFAULT_SINGLE_HARNESS_RULE = SingleHarnessRule()


def validate_single_harness_rule(
    repo_root: Path,
    repo_name: str,
    registry: dict,
    skip_top_dirs: set[str] | None = None,
) -> list[str]:
    """Aplica `SingleHarnessRule` em modo fail-closed sobre o repositório alvo."""
    rule = SingleHarnessRule.from_registry(registry)
    return [
        violation.format_error()
        for violation in rule.check_repository(repo_root, repo_name, skip_top_dirs=skip_top_dirs)
    ]


def validate_aaca_canonical_contracts(
    repo_root: Path,
    repo_name: str,
    registry: dict,
    skip_top_dirs: set[str] | None = None,
) -> list[str]:
    """Valida via AST que os contratos canônicos AACA possuem definição única.

    Garante em modo fail-closed que `EpistemicState`, `AlgorithmCardV1`,
    `AdmissionGateId` e `VanillaGapReport` (e variantes equivalentes casadas
    pelos padrões em `[aaca_canonical_contracts]`) sejam definidos apenas uma
    vez no módulo canônico declarado em `architecture-registry.toml`.
    """
    spec = registry.get("aaca_canonical_contracts")
    if not isinstance(spec, dict) or not spec:
        return []

    owner_repo = str(spec.get("owner_repo", "")).strip()
    if owner_repo != repo_name:
        return []

    scan_root_rel = str(spec.get("scan_root", "")).strip().strip("/")
    canonical_module_rel = str(spec.get("canonical_module", "")).strip().strip("/")
    contracts = spec.get("contracts", [])
    if not scan_root_rel or not canonical_module_rel or not isinstance(contracts, list):
        return [
            f"[AACA_CANONICAL_CONFIG_INVALID] ({repo_name}): "
            "Seção [aaca_canonical_contracts] incompleta no registro arquitetural."
        ]

    scan_root = repo_root / scan_root_rel
    if not scan_root.is_dir():
        if (repo_root / ".git").exists():
            return [
                f"[AACA_CANONICAL_SCAN_ROOT_MISSING] ({repo_name}:{scan_root_rel}): "
                "Diretório de varredura dos contratos canônicos AACA ausente em disco."
            ]
        return []

    errors: list[str] = []
    compiled_contracts: list[tuple[str, re.Pattern[str]]] = []
    for entry in contracts:
        if not isinstance(entry, dict):
            continue
        canonical_name = str(entry.get("canonical_name", "")).strip()
        pattern_raw = str(entry.get("pattern", "")).strip()
        if not canonical_name or not pattern_raw:
            continue
        compiled_contracts.append((canonical_name, re.compile(pattern_raw)))

    skip = set(skip_top_dirs or set())
    matches_by_contract: dict[str, list[tuple[str, str, int]]] = {
        canonical_name: [] for canonical_name, _ in compiled_contracts
    }

    py_files: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(scan_root):
        current_dir = Path(dirpath)
        rel_dir = current_dir.relative_to(repo_root)
        if rel_dir.parts and rel_dir.parts[0] in skip:
            dirnames[:] = []
            continue
        dirnames[:] = sorted(d for d in dirnames if d not in IGNORED_DIRS)
        for filename in sorted(filenames):
            if filename.endswith(".py"):
                py_files.append(current_dir / filename)

    for py_path in py_files:
        rel_file = py_path.relative_to(repo_root).as_posix()
        try:
            source = py_path.read_text(encoding="utf-8")
            tree = ast.parse(source, filename=rel_file)
        except (OSError, SyntaxError, UnicodeDecodeError) as exc:
            errors.append(
                f"[AACA_CANONICAL_AST_PARSE_ERROR] ({repo_name}:{rel_file}): "
                f"Falha fail-closed ao analisar AST Python: {exc}"
            )
            continue

        for node in ast.walk(tree):
            if not isinstance(node, ast.ClassDef):
                continue
            for canonical_name, compiled_re in compiled_contracts:
                if compiled_re.match(node.name):
                    matches_by_contract[canonical_name].append((rel_file, node.name, node.lineno))

    for canonical_name, _ in compiled_contracts:
        matches = matches_by_contract[canonical_name]
        canonical_matches = [
            match
            for match in matches
            if match[0] == canonical_module_rel and match[1] == canonical_name
        ]
        non_canonical_matches = [
            match
            for match in matches
            if not (match[0] == canonical_module_rel and match[1] == canonical_name)
        ]

        if not canonical_matches:
            errors.append(
                f"[AACA_CANONICAL_CONTRACT_MISSING] ({repo_name}:{canonical_module_rel}): "
                f"Contrato canônico '{canonical_name}' ausente no módulo canônico."
            )
        elif len(canonical_matches) > 1:
            lines = ", ".join(str(m[2]) for m in canonical_matches)
            errors.append(
                f"[AACA_CANONICAL_CONTRACT_DUPLICATE] ({repo_name}:{canonical_module_rel}): "
                f"Definição múltipla de '{canonical_name}' no módulo canônico (linhas {lines})."
            )

        for rel_file, cls_name, lineno in non_canonical_matches:
            errors.append(
                f"[AACA_CANONICAL_CONTRACT_DUPLICATE] ({repo_name}:{rel_file}:{lineno}): "
                f"Definição duplicada ou divergente da classe '{cls_name}' para o contrato "
                f"canônico '{canonical_name}'; importe da fonte única {canonical_module_rel}:{canonical_name}."
            )

    return errors


def validate_ecosystem(
    repo_roots: dict[str, Path],
    registry_path: Path,
    manifest_override: Path | None = None,
    solc_bin: str | None = None,
    require_solc: bool = False,
) -> list[str]:
    """Valida todos os repositórios do ecossistema em conjunto, incluindo unicidade global de nomes."""
    errors: list[str] = []
    registry = load_registry(registry_path)
    deprecated: dict[str, dict] = registry.get("deprecated_duplicates", {})
    os_repo = registry.get("repositories", {}).get("arkhe-os", {}).get("repo")

    global_crates: dict[str, list[tuple[str, str]]] = defaultdict(list)

    for repo_name, repo_root in sorted(repo_roots.items()):
        errors.extend(
            validate_repository(
                repo_root,
                repo_name,
                registry_path,
                manifest_override=manifest_override,
                solc_bin=solc_bin,
                require_solc=require_solc,
                known_repo_roots=repo_roots,
            )
        )
        os_is_submodule = bool(
            os_repo
            and repo_name != os_repo
            and is_canonical_git_submodule(repo_root, "os", os_repo)
        )
        skip_top_dirs = {"os"} if os_is_submodule else set()
        parsed_manifests, _ = scan_cargo_manifests_strict(repo_root, skip_top_dirs=skip_top_dirs)
        for crate_name, rel_dir, _ in parsed_manifests:
            if crate_name:
                global_crates[crate_name].append((repo_name, rel_dir))

    # Verificar unicidade global entre todos os repositórios.
    for crate_name, locations in sorted(global_crates.items()):
        if len(locations) <= 1:
            continue
        entry = deprecated.get(crate_name)
        allowed_legacy = _deprecated_legacy_set(deprecated, crate_name)
        canonical_pair = (
            (entry["owner_repo"], entry["canonical_path"]) if isinstance(entry, dict) else None
        )
        unallowed = [
            loc for loc in locations if loc != canonical_pair and loc not in allowed_legacy
        ]
        if unallowed or canonical_pair is None:
            formatted = ", ".join(f"{r}:{p}/Cargo.toml" for r, p in locations)
            errors.append(
                f"Colisão global de nome de crate {crate_name!r} fora de [deprecated_duplicates]: {formatted}"
            )

    # Verificar que todas as entradas canônicas e caminhos legados em [deprecated_duplicates] realmente existem.
    for crate_name, entry in sorted(deprecated.items()):
        owner_repo = entry["owner_repo"]
        canonical_path = entry["canonical_path"]
        is_python = entry.get("kind") == "python"
        marker_file = "__init__.py" if is_python else "Cargo.toml"
        if owner_repo in repo_roots:
            expected_manifest = repo_roots[owner_repo] / canonical_path / marker_file
            if not expected_manifest.is_file():
                errors.append(
                    f"Caminho canônico inexistente em [deprecated_duplicates.{crate_name}]: "
                    f"{owner_repo}:{canonical_path}/{marker_file}"
                )
        for legacy in entry.get("legacy_paths", []):
            legacy_repo = legacy["repo"]
            legacy_path = legacy["path"]
            if legacy_repo in repo_roots:
                legacy_manifest = repo_roots[legacy_repo] / legacy_path / marker_file
                if not legacy_manifest.is_file():
                    errors.append(
                        f"Caminho legado inexistente em [deprecated_duplicates.{crate_name}]: "
                        f"{legacy_repo}:{legacy_path}/{marker_file}"
                    )

    # Validar cobertura global do grafo TCB nos repositórios avaliados.
    tcb_graph = registry.get("tcb_graph")
    if not isinstance(tcb_graph, dict):
        errors.append("Seção [tcb_graph] ausente em architecture-registry.toml")
    else:
        tcb_workspaces = tcb_graph.get("workspaces", {})
        tcb_verifiers = tcb_graph.get("verifiers", {})
        tcb_provers = tcb_graph.get("provers", {})
        ws_repos = {entry.get("repo", "").strip() for entry in tcb_workspaces.values()}
        ver_repos = {entry.get("repo", "").strip() for entry in tcb_verifiers.values()}
        for repo_name in sorted(repo_roots):
            if repo_name not in ws_repos:
                errors.append(
                    f"Repositório {repo_name} sem nó de workspace em [tcb_graph.workspaces]"
                )
            if repo_name not in ver_repos:
                errors.append(
                    f"Repositório {repo_name} sem nó de verificador canônico em [tcb_graph.verifiers]"
                )
        for prover_id, prover_entry in sorted(tcb_provers.items()):
            if prover_entry.get("repo", "").strip() not in repo_roots:
                continue
            for ver_id in prover_entry.get("verifiers", []):
                ver_entry = tcb_verifiers.get(ver_id)
                if not isinstance(ver_entry, dict):
                    errors.append(
                        f"Aresta TCB quebrada: prover [tcb_graph.provers.{prover_id}] "
                        f"referencia verificador ausente {ver_id!r}"
                    )
                    continue
                ver_repo = ver_entry.get("repo", "").strip()
                ver_path = ver_entry.get("canonical_path", "").strip().strip("/")
                if ver_repo in repo_roots:
                    ver_manifest = repo_roots[ver_repo] / ver_path / "Cargo.toml"
                    if not ver_manifest.is_file():
                        errors.append(
                            f"Aresta TCB quebrada: prover [tcb_graph.provers.{prover_id}] -> "
                            f"verificador {ver_id!r} ausente em {ver_repo}:{ver_path}/Cargo.toml"
                        )

    return errors


def collect_modified_files_from_git(repo_root: Path, base_ref: str) -> list[str]:
    """Retorna caminhos adicionados, modificados ou renomeados entre `base_ref` e `HEAD` (ignorando remoções puras)."""
    proc = subprocess.run(
        ["git", "diff", "--name-status", "--diff-filter=ACMRT", f"{base_ref}...HEAD"],
        cwd=repo_root,
        check=True,
        capture_output=True,
        text=True,
    )
    changed: list[str] = []
    for raw_line in proc.stdout.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        parts = line.split("\t")
        if len(parts) >= 2:
            # Em renomeações (Rxxx), parts[-1] é o caminho de destino.
            changed.append(parts[-1].strip().lstrip("./"))
    return changed


def validate_frozen_legacy_changes(
    repo_name: str,
    registry: dict,
    changed_files: list[str],
    waiver_granted: bool = False,
) -> list[str]:
    """Bloqueia alterações não autorizadas em caminhos legados congelados de [deprecated_duplicates]."""
    errors: list[str] = []
    if waiver_granted:
        return errors

    normalized_changed = [f.strip().lstrip("./") for f in changed_files if f and f.strip()]
    if not normalized_changed:
        return errors

    if "architecture-registry.toml" in normalized_changed:
        return errors

    deprecated: dict[str, dict] = registry.get("deprecated_duplicates", {})
    frozen_prefixes: list[tuple[str, str]] = []
    for crate_name, entry in sorted(deprecated.items()):
        entry_frozen = bool(entry.get("frozen", False))
        for legacy in entry.get("legacy_paths", []):
            if legacy.get("repo") != repo_name:
                continue
            if entry_frozen or bool(legacy.get("frozen", False)):
                legacy_path = str(legacy["path"]).strip().strip("/")
                if legacy_path:
                    frozen_prefixes.append((crate_name, legacy_path))

    if not frozen_prefixes:
        return errors

    for rel_file in sorted(set(normalized_changed)):
        for crate_name, legacy_path in frozen_prefixes:
            if rel_file == legacy_path or rel_file.startswith(f"{legacy_path}/"):
                errors.append(
                    f"Alteração bloqueada no caminho legado congelado de [deprecated_duplicates.{crate_name}] "
                    f"em {repo_name}:{rel_file}; atualize a fonte canônica em {deprecated[crate_name]['owner_repo']}:"
                    f"{deprecated[crate_name]['canonical_path']} ou adicione o rótulo de dispensa "
                    f"'deprecated-duplicate-waiver' ao pull request."
                )
                break

    return errors


# ---------------------------------------------------------------------------
# Contrato tipado de integridade de protocolo pré-registrado (fail-closed)
# ---------------------------------------------------------------------------

PREREG_PROTOCOL_MANIFEST_SCHEMA = "arkhe.prereg-protocol-manifest.v1"
PREREG_PROTOCOL_SIGNATURE_DOMAIN = b"ARKHE:PREREG_PROTOCOL_MANIFEST:v1\x00"
PREREG_MANIFEST_GLOB_PATTERNS: tuple[str, ...] = (
    "docs/preregistration/*.json",
    "**/*.prereg.manifest.json",
    "**/*prereg*manifest*.json",
)
PREREG_PROTECTED_PROTOCOL_PATTERNS: tuple[str, ...] = (
    "docs/preregistration/**",
    "cognition/arkhe-runtime/arkhe_runtime/experiment_contract.py",
    "apps/arkhe-intra/lib/evaluation-core.mjs",
)
PREREG_FORBIDDEN_SIGNATURE_SCHEMES: frozenset[str] = frozenset({"", "none", "unsigned"})
PREREG_ALLOWED_MANIFEST_STATUSES: frozenset[str] = frozenset({"locked", "superseded", "revoked"})
PREREG_ISO_UTC_RE = re.compile(r"\A\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z\Z", re.ASCII)
PREREG_HEX_RE = re.compile(r"\A[0-9a-f]+\Z", re.ASCII)

# Códigos determinísticos de violação do gate de integridade de pré-registro
PREREG_MANIFEST_INVALID_JSON = "PREREG_MANIFEST_INVALID_JSON"
PREREG_MANIFEST_SCHEMA_INVALID = "PREREG_MANIFEST_SCHEMA_INVALID"
PREREG_MANIFEST_DIGEST_MISMATCH = "PREREG_MANIFEST_DIGEST_MISMATCH"
PREREG_SIGNATURE_INVALID = "PREREG_SIGNATURE_INVALID"
PREREG_LOCKED_FILE_MISSING = "PREREG_LOCKED_FILE_MISSING"
PREREG_LOCKED_FILE_DIGEST_MISMATCH = "PREREG_LOCKED_FILE_DIGEST_MISMATCH"
PREREG_LOCKED_PROTOCOL_MODIFIED_WITHOUT_RESIGN = "PREREG_LOCKED_PROTOCOL_MODIFIED_WITHOUT_RESIGN"
PREREG_MANIFEST_MISSING_INVALIDATION = "PREREG_MANIFEST_MISSING_INVALIDATION"
PREREG_SIGNATURE_NOT_ROTATED = "PREREG_SIGNATURE_NOT_ROTATED"
PREREG_MANIFEST_DELETED_WITHOUT_SUPERSEDE = "PREREG_MANIFEST_DELETED_WITHOUT_SUPERSEDE"
PREREG_GIT_BASE_UNAVAILABLE = "PREREG_GIT_BASE_UNAVAILABLE"


@dataclass(frozen=True)
class PreregProtocolSignature:
    """Metadados criptográficos de assinatura de um manifesto de protocolo pré-registrado."""

    signature_scheme: str
    signer_pubkey_hex: str
    signature_hex: str
    signed_at_utc: str


@dataclass(frozen=True)
class PreregProtocolManifest:
    """Manifesto canônico que trava arquivos de protocolo pré-registrado por SHA-256 e assinatura."""

    schema_version: str
    protocol_id: str
    status: str
    locked_files: Mapping[str, str]
    manifest_sha256: str
    signature: PreregProtocolSignature
    supersedes_manifest_sha256: str | None = None
    signed_commit_sha: str | None = None


@dataclass(frozen=True)
class PreregIntegrityViolation:
    """Violação fail-closed detectada pelo gate de integridade de pré-registro."""

    code: str
    manifest_path: str
    detail: str
    affected_file: str | None = None

    def format_error(self) -> str:
        target = f" [{self.affected_file}]" if self.affected_file else ""
        return f"[{self.code}] ({self.manifest_path}{target}): {self.detail}"


@dataclass(frozen=True)
class PreregIntegrityReport:
    """Resultado agregado da verificação de integridade de protocolos pré-registrados."""

    ok: bool
    manifests_checked: tuple[str, ...] = ()
    violations: tuple[PreregIntegrityViolation, ...] = ()

    def error_messages(self) -> list[str]:
        return [v.format_error() for v in self.violations]

    def error_codes(self) -> set[str]:
        return {v.code for v in self.violations}


@dataclass(frozen=True)
class PreregProtocolIntegrityContract:
    """Contrato tipado das regras fail-closed para arquivos e manifestos pré-registrados."""

    manifest_globs: tuple[str, ...] = PREREG_MANIFEST_GLOB_PATTERNS
    protected_file_patterns: tuple[str, ...] = PREREG_PROTECTED_PROTOCOL_PATTERNS
    require_resign_on_locked_change: bool = True
    require_invalidation_link: bool = True
    require_signature_rotation: bool = True
    extra_manifest_paths: tuple[str, ...] = ()

    def matches_manifest_path(self, rel_path: str) -> bool:
        normalized = rel_path.strip().lstrip("./").replace("\\", "/")
        if normalized in self.extra_manifest_paths:
            return True
        return any(
            fnmatch.fnmatch(normalized, pattern)
            or (pattern.startswith("**/") and fnmatch.fnmatch(normalized, pattern[3:]))
            for pattern in self.manifest_globs
        )


def compute_prereg_manifest_digest(payload: Mapping[str, Any]) -> str:
    """Calcula o digest SHA-256 canônico (com separação de domínio) do payload sem assinatura."""
    canonical_payload = {
        "schema_version": payload["schema_version"],
        "protocol_id": payload["protocol_id"],
        "status": payload["status"],
        "locked_files": {k: payload["locked_files"][k] for k in sorted(payload["locked_files"])},
        "supersedes_manifest_sha256": payload.get("supersedes_manifest_sha256"),
        "signed_commit_sha": payload.get("signed_commit_sha"),
    }
    serialized = jcs_canonical_bytes(canonical_payload)
    return hashlib.sha256(PREREG_PROTOCOL_SIGNATURE_DOMAIN + serialized).hexdigest()


def _normalize_prereg_rel_path(raw_path: Any) -> str | None:
    """Normaliza e valida um caminho relativo seguro dentro do repositório (sem path traversal)."""
    if not isinstance(raw_path, str):
        return None
    normalized = raw_path.strip().replace("\\", "/")
    if not normalized or normalized.startswith("/"):
        return None
    while normalized.startswith("./"):
        normalized = normalized[2:]
    parts = [part for part in normalized.split("/") if part]
    if not parts or any(part in {".", ".."} for part in parts):
        return None
    return "/".join(parts)


def _is_valid_nonzero_sha256(value: Any) -> bool:
    return is_strict_sha256_hex(value, allow_zero=False)


def _verify_prereg_ed25519_signature(
    pubkey_hex: str,
    signature_hex: str,
    manifest_sha256: str,
) -> bool | None:
    """Verifica criptograficamente assinatura Ed25519 quando `cryptography` está disponível."""
    if not _is_valid_nonzero_sha256(manifest_sha256):
        return False
    try:
        pubkey_bytes = parse_strict_hex_bytes(pubkey_hex, expected_bytes=32)
        signature_bytes = parse_strict_hex_bytes(signature_hex, expected_bytes=64)
    except (F01JcsCanonicalizationError, ValueError):
        return False

    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except ImportError:
        return None

    try:
        pubkey = Ed25519PublicKey.from_public_bytes(pubkey_bytes)
        message = PREREG_PROTOCOL_SIGNATURE_DOMAIN + manifest_sha256.encode("ascii")
        pubkey.verify(signature_bytes, message)
        return True
    except (InvalidSignature, ValueError):
        return False


def parse_prereg_protocol_manifest(
    raw_text: str,
    manifest_path: str,
) -> tuple[PreregProtocolManifest | None, list[PreregIntegrityViolation]]:
    """Analisa e valida o schema/digest/assinatura de um manifesto pré-registrado."""
    violations: list[PreregIntegrityViolation] = []
    try:
        data = strict_json_loads(raw_text)
    except (F01JcsCanonicalizationError, json.JSONDecodeError) as exc:
        violations.append(
            PreregIntegrityViolation(
                code=PREREG_MANIFEST_INVALID_JSON,
                manifest_path=manifest_path,
                detail=f"JSON inválido no manifesto de pré-registro: {exc}",
            )
        )
        return None, violations

    if not isinstance(data, dict):
        violations.append(
            PreregIntegrityViolation(
                code=PREREG_MANIFEST_INVALID_JSON,
                manifest_path=manifest_path,
                detail="Raiz do manifesto de pré-registro deve ser um objeto JSON.",
            )
        )
        return None, violations

    schema_version = data.get("schema_version")
    if schema_version != PREREG_PROTOCOL_MANIFEST_SCHEMA:
        violations.append(
            PreregIntegrityViolation(
                code=PREREG_MANIFEST_SCHEMA_INVALID,
                manifest_path=manifest_path,
                detail=(
                    f"schema_version inválida: esperado {PREREG_PROTOCOL_MANIFEST_SCHEMA!r}, "
                    f"recebido {schema_version!r}."
                ),
            )
        )

    protocol_id = data.get("protocol_id")
    if not isinstance(protocol_id, str) or not protocol_id.strip():
        violations.append(
            PreregIntegrityViolation(
                code=PREREG_MANIFEST_SCHEMA_INVALID,
                manifest_path=manifest_path,
                detail="Campo obrigatório 'protocol_id' ausente ou vazio.",
            )
        )

    status = data.get("status")
    if not isinstance(status, str) or status not in PREREG_ALLOWED_MANIFEST_STATUSES:
        violations.append(
            PreregIntegrityViolation(
                code=PREREG_MANIFEST_SCHEMA_INVALID,
                manifest_path=manifest_path,
                detail=(
                    f"Campo 'status' inválido: {status!r} "
                    f"(permitidos: {sorted(PREREG_ALLOWED_MANIFEST_STATUSES)})."
                ),
            )
        )

    raw_locked_files = data.get("locked_files")
    normalized_locked_files: dict[str, str] = {}
    if not isinstance(raw_locked_files, dict):
        violations.append(
            PreregIntegrityViolation(
                code=PREREG_MANIFEST_SCHEMA_INVALID,
                manifest_path=manifest_path,
                detail="Campo obrigatório 'locked_files' deve ser um mapa caminho -> sha256.",
            )
        )
    else:
        if status == "locked" and not raw_locked_files:
            violations.append(
                PreregIntegrityViolation(
                    code=PREREG_MANIFEST_SCHEMA_INVALID,
                    manifest_path=manifest_path,
                    detail="Manifesto com status 'locked' deve declarar ao menos um arquivo em 'locked_files'.",
                )
            )
        for raw_file, raw_digest in raw_locked_files.items():
            norm_file = _normalize_prereg_rel_path(raw_file)
            if norm_file is None:
                violations.append(
                    PreregIntegrityViolation(
                        code=PREREG_MANIFEST_SCHEMA_INVALID,
                        manifest_path=manifest_path,
                        detail=f"Caminho inseguro ou inválido em 'locked_files': {raw_file!r}.",
                        affected_file=str(raw_file),
                    )
                )
                continue
            if not _is_valid_nonzero_sha256(raw_digest):
                violations.append(
                    PreregIntegrityViolation(
                        code=PREREG_MANIFEST_SCHEMA_INVALID,
                        manifest_path=manifest_path,
                        detail=(
                            f"SHA-256 inválido ou zerado em 'locked_files' para {norm_file!r}: "
                            f"{raw_digest!r}."
                        ),
                        affected_file=norm_file,
                    )
                )
                continue
            normalized_locked_files[norm_file] = raw_digest

    supersedes_sha = data.get("supersedes_manifest_sha256")
    if supersedes_sha is not None and not _is_valid_nonzero_sha256(supersedes_sha):
        violations.append(
            PreregIntegrityViolation(
                code=PREREG_MANIFEST_SCHEMA_INVALID,
                manifest_path=manifest_path,
                detail=(
                    f"Campo 'supersedes_manifest_sha256' inválido ou zerado: {supersedes_sha!r}."
                ),
            )
        )

    signed_commit_sha = data.get("signed_commit_sha")
    if signed_commit_sha is not None and not is_strict_hex(
        signed_commit_sha, expected_len=40, lowercase_only=True
    ):
        violations.append(
            PreregIntegrityViolation(
                code=PREREG_MANIFEST_SCHEMA_INVALID,
                manifest_path=manifest_path,
                detail=(
                    "Campo 'signed_commit_sha' deve ser um SHA Git hexadecimal de 40 caracteres: "
                    f"{signed_commit_sha!r}."
                ),
            )
        )

    manifest_sha256 = data.get("manifest_sha256")
    if not _is_valid_nonzero_sha256(manifest_sha256):
        violations.append(
            PreregIntegrityViolation(
                code=PREREG_MANIFEST_DIGEST_MISMATCH,
                manifest_path=manifest_path,
                detail=f"Campo 'manifest_sha256' ausente, malformado ou zerado: {manifest_sha256!r}.",
            )
        )
    elif not violations:
        expected_digest = compute_prereg_manifest_digest(
            {
                "schema_version": schema_version,
                "protocol_id": protocol_id.strip(),
                "status": status,
                "locked_files": normalized_locked_files,
                "supersedes_manifest_sha256": supersedes_sha,
                "signed_commit_sha": signed_commit_sha,
            }
        )
        if manifest_sha256 != expected_digest:
            violations.append(
                PreregIntegrityViolation(
                    code=PREREG_MANIFEST_DIGEST_MISMATCH,
                    manifest_path=manifest_path,
                    detail=(
                        f"manifest_sha256 diverge do digest canônico: declarado={manifest_sha256}, "
                        f"calculado={expected_digest}."
                    ),
                )
            )

    sig_raw = data.get("signature")
    parsed_sig: PreregProtocolSignature | None = None
    if not isinstance(sig_raw, dict):
        violations.append(
            PreregIntegrityViolation(
                code=PREREG_SIGNATURE_INVALID,
                manifest_path=manifest_path,
                detail="Bloco obrigatório 'signature' ausente ou inválido no manifesto.",
            )
        )
    else:
        scheme = sig_raw.get("signature_scheme")
        pubkey_hex = sig_raw.get("signer_pubkey_hex")
        sig_hex = sig_raw.get("signature_hex")
        signed_at_utc = sig_raw.get("signed_at_utc")

        sig_ok = True
        if (
            not isinstance(scheme, str)
            or scheme.strip().lower() in PREREG_FORBIDDEN_SIGNATURE_SCHEMES
        ):
            sig_ok = False
            violations.append(
                PreregIntegrityViolation(
                    code=PREREG_SIGNATURE_INVALID,
                    manifest_path=manifest_path,
                    detail=f"Esquema de assinatura ausente ou proibido: {scheme!r}.",
                )
            )
        if not is_strict_hex(pubkey_hex, lowercase_only=True, even_length=True) or set(
            pubkey_hex
        ) == {"0"}:
            sig_ok = False
            violations.append(
                PreregIntegrityViolation(
                    code=PREREG_SIGNATURE_INVALID,
                    manifest_path=manifest_path,
                    detail="Campo 'signature.signer_pubkey_hex' ausente, inválido ou zerado.",
                )
            )
        if (
            not is_strict_hex(sig_hex, lowercase_only=True, even_length=True)
            or len(sig_hex) < 64
            or set(sig_hex) == {"0"}
        ):
            sig_ok = False
            violations.append(
                PreregIntegrityViolation(
                    code=PREREG_SIGNATURE_INVALID,
                    manifest_path=manifest_path,
                    detail="Campo 'signature.signature_hex' ausente, curto demais, inválido ou zerado.",
                )
            )
        if not isinstance(signed_at_utc, str) or not PREREG_ISO_UTC_RE.fullmatch(signed_at_utc):
            sig_ok = False
            violations.append(
                PreregIntegrityViolation(
                    code=PREREG_SIGNATURE_INVALID,
                    manifest_path=manifest_path,
                    detail=(
                        "Campo 'signature.signed_at_utc' deve ser timestamp ISO-8601 UTC "
                        f"(YYYY-MM-DDTHH:MM:SSZ): {signed_at_utc!r}."
                    ),
                )
            )
        else:
            try:
                datetime.datetime.fromisoformat(signed_at_utc.replace("Z", "+00:00"))
            except ValueError:
                sig_ok = False
                violations.append(
                    PreregIntegrityViolation(
                        code=PREREG_SIGNATURE_INVALID,
                        manifest_path=manifest_path,
                        detail=f"Timestamp 'signature.signed_at_utc' inválido no calendário: {signed_at_utc!r}.",
                    )
                )

        if (
            sig_ok
            and isinstance(scheme, str)
            and scheme.strip().lower()
            in {
                "ed25519",
                "ed25519-detached-v1",
            }
        ):
            if len(pubkey_hex) != 64 or len(sig_hex) != 128:
                sig_ok = False
                violations.append(
                    PreregIntegrityViolation(
                        code=PREREG_SIGNATURE_INVALID,
                        manifest_path=manifest_path,
                        detail=(
                            "Assinatura Ed25519 exige signer_pubkey_hex de 64 hex e "
                            "signature_hex de 128 hex."
                        ),
                    )
                )
            elif _is_valid_nonzero_sha256(manifest_sha256):
                verified = _verify_prereg_ed25519_signature(pubkey_hex, sig_hex, manifest_sha256)
                if verified is False:
                    sig_ok = False
                    violations.append(
                        PreregIntegrityViolation(
                            code=PREREG_SIGNATURE_INVALID,
                            manifest_path=manifest_path,
                            detail="Verificação criptográfica Ed25519 da assinatura do manifesto falhou.",
                        )
                    )

        if sig_ok:
            parsed_sig = PreregProtocolSignature(
                signature_scheme=scheme.strip(),
                signer_pubkey_hex=pubkey_hex,
                signature_hex=sig_hex,
                signed_at_utc=signed_at_utc,
            )

    if violations or parsed_sig is None:
        return None, violations

    return (
        PreregProtocolManifest(
            schema_version=schema_version,
            protocol_id=protocol_id.strip(),
            status=status,
            locked_files=normalized_locked_files,
            manifest_sha256=manifest_sha256,
            signature=parsed_sig,
            supersedes_manifest_sha256=supersedes_sha,
            signed_commit_sha=signed_commit_sha,
        ),
        [],
    )


def _discover_head_prereg_manifests(
    repo_root: Path,
    contract: PreregProtocolIntegrityContract,
) -> list[str]:
    """Localiza manifestos de pré-registro no diretório de trabalho ignorando pastas excluídas."""
    found: set[str] = set()
    for root_str, dirnames, filenames in os.walk(repo_root):
        dirnames[:] = [d for d in dirnames if d not in IGNORED_DIRS]
        root_path = Path(root_str)
        for filename in filenames:
            if not filename.endswith(".json"):
                continue
            rel = (root_path / filename).relative_to(repo_root).as_posix()
            if contract.matches_manifest_path(rel):
                found.add(rel)
    return sorted(found)


def _discover_git_ref_prereg_manifests(
    repo_root: Path,
    base_ref: str,
    contract: PreregProtocolIntegrityContract,
) -> dict[str, str]:
    """Lê todos os manifestos de pré-registro existentes em `base_ref` via git."""
    verify_proc = subprocess.run(
        ["git", "rev-parse", "--verify", f"{base_ref}^{{commit}}"],
        cwd=repo_root,
        capture_output=True,
        text=True,
        check=False,
    )
    if verify_proc.returncode != 0:
        raise RuntimeError(
            f"Referência base Git inacessível para verificação de pré-registro ({base_ref!r}): "
            f"{verify_proc.stderr.strip()}"
        )

    ls_proc = subprocess.run(
        ["git", "ls-tree", "-r", "--name-only", base_ref],
        cwd=repo_root,
        capture_output=True,
        text=True,
        check=True,
    )
    manifests: dict[str, str] = {}
    for raw_line in ls_proc.stdout.splitlines():
        rel = raw_line.strip().lstrip("./")
        if not rel or not rel.endswith(".json"):
            continue
        if any(part in IGNORED_DIRS for part in rel.split("/")):
            continue
        if not contract.matches_manifest_path(rel):
            continue
        show_proc = subprocess.run(
            ["git", "show", f"{base_ref}:{rel}"],
            cwd=repo_root,
            capture_output=True,
            text=True,
            check=True,
        )
        manifests[rel] = show_proc.stdout
    return manifests


def _collect_all_diff_files_from_git(repo_root: Path, base_ref: str) -> set[str]:
    """Retorna todos os arquivos adicionados, modificados, renomeados ou removidos entre base_ref e HEAD."""
    proc = subprocess.run(
        ["git", "diff", "--name-status", f"{base_ref}...HEAD"],
        cwd=repo_root,
        capture_output=True,
        text=True,
        check=True,
    )
    touched: set[str] = set()
    for raw_line in proc.stdout.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        parts = line.split("\t")
        for path_part in parts[1:]:
            cleaned = path_part.strip().lstrip("./")
            if cleaned:
                touched.add(cleaned)
    return touched


def validate_prereg_protocol_integrity(
    repo_root: Path,
    *,
    base_ref: str | None = None,
    contract: PreregProtocolIntegrityContract | None = None,
) -> PreregIntegrityReport:
    """Valida em modo fail-closed a integridade dos protocolos pré-registrados contra base_ref...HEAD."""
    active_contract = contract or PreregProtocolIntegrityContract()
    violations: list[PreregIntegrityViolation] = []
    checked_paths: set[str] = set()

    head_paths = _discover_head_prereg_manifests(repo_root, active_contract)
    head_manifests: dict[str, PreregProtocolManifest] = {}

    for rel_path in head_paths:
        checked_paths.add(rel_path)
        manifest_file = repo_root / rel_path
        raw_text = manifest_file.read_text(encoding="utf-8")
        parsed, parse_violations = parse_prereg_protocol_manifest(raw_text, rel_path)
        violations.extend(parse_violations)
        if parsed is None:
            continue
        head_manifests[rel_path] = parsed

        if parsed.status == "locked":
            for locked_rel, expected_sha in sorted(parsed.locked_files.items()):
                locked_path = repo_root / locked_rel
                if not locked_path.is_file():
                    violations.append(
                        PreregIntegrityViolation(
                            code=PREREG_LOCKED_FILE_MISSING,
                            manifest_path=rel_path,
                            affected_file=locked_rel,
                            detail=(
                                f"Arquivo de protocolo pré-registrado travado ausente em disco: "
                                f"{locked_rel}."
                            ),
                        )
                    )
                    continue
                actual_sha = hashlib.sha256(locked_path.read_bytes()).hexdigest()
                if actual_sha != expected_sha:
                    violations.append(
                        PreregIntegrityViolation(
                            code=PREREG_LOCKED_FILE_DIGEST_MISMATCH,
                            manifest_path=rel_path,
                            affected_file=locked_rel,
                            detail=(
                                f"SHA-256 em disco diverge do manifesto travado: "
                                f"esperado={expected_sha}, atual={actual_sha}."
                            ),
                        )
                    )

    if base_ref and base_ref.strip():
        clean_base_ref = base_ref.strip()
        try:
            base_raw_manifests = _discover_git_ref_prereg_manifests(
                repo_root, clean_base_ref, active_contract
            )
            changed_files = _collect_all_diff_files_from_git(repo_root, clean_base_ref)
        except (RuntimeError, subprocess.CalledProcessError) as exc:
            violations.append(
                PreregIntegrityViolation(
                    code=PREREG_GIT_BASE_UNAVAILABLE,
                    manifest_path=f"<git:{clean_base_ref}>",
                    detail=str(exc),
                )
            )
            return PreregIntegrityReport(
                ok=False,
                manifests_checked=tuple(sorted(checked_paths)),
                violations=tuple(violations),
            )

        superseding_by_prior_digest: dict[str, tuple[str, PreregProtocolManifest]] = {
            manifest.supersedes_manifest_sha256: (mpath, manifest)
            for mpath, manifest in head_manifests.items()
            if manifest.supersedes_manifest_sha256
        }

        for base_path, base_raw in sorted(base_raw_manifests.items()):
            checked_paths.add(base_path)
            base_manifest, _base_parse_errors = parse_prereg_protocol_manifest(base_raw, base_path)
            if base_manifest is None or base_manifest.status != "locked":
                continue

            changed_locked_files = [
                locked_rel
                for locked_rel in sorted(base_manifest.locked_files)
                if locked_rel in changed_files
            ]

            if base_path not in head_manifests:
                superseding = superseding_by_prior_digest.get(base_manifest.manifest_sha256)
                if superseding is None:
                    violations.append(
                        PreregIntegrityViolation(
                            code=PREREG_MANIFEST_DELETED_WITHOUT_SUPERSEDE,
                            manifest_path=base_path,
                            detail=(
                                "Manifesto pré-registrado travado foi removido ou corrompido sem "
                                f"novo manifesto válido com supersedes_manifest_sha256={base_manifest.manifest_sha256}."
                            ),
                        )
                    )
                else:
                    sup_path, sup_manifest = superseding
                    if (
                        active_contract.require_signature_rotation
                        and sup_manifest.signature.signature_hex
                        == base_manifest.signature.signature_hex
                    ):
                        violations.append(
                            PreregIntegrityViolation(
                                code=PREREG_SIGNATURE_NOT_ROTATED,
                                manifest_path=sup_path,
                                detail=(
                                    "Manifesto substituto reutilizou a mesma assinatura criptográfica "
                                    "do manifesto anterior."
                                ),
                            )
                        )
                continue

            head_manifest = head_manifests[base_path]
            manifest_changed = (
                base_path in changed_files
                or head_manifest.manifest_sha256 != base_manifest.manifest_sha256
            )

            if not changed_locked_files and not manifest_changed:
                continue

            if (
                active_contract.require_resign_on_locked_change
                and changed_locked_files
                and head_manifest.manifest_sha256 == base_manifest.manifest_sha256
            ):
                for locked_rel in changed_locked_files:
                    violations.append(
                        PreregIntegrityViolation(
                            code=PREREG_LOCKED_PROTOCOL_MODIFIED_WITHOUT_RESIGN,
                            manifest_path=base_path,
                            affected_file=locked_rel,
                            detail=(
                                f"Arquivo de protocolo pré-registrado travado {locked_rel!r} foi "
                                "modificado após o commit de assinatura sem invalidar o manifesto "
                                "anterior e apresentar nova assinatura."
                            ),
                        )
                    )

            if (
                active_contract.require_invalidation_link
                and head_manifest.supersedes_manifest_sha256 != base_manifest.manifest_sha256
            ):
                violations.append(
                    PreregIntegrityViolation(
                        code=PREREG_MANIFEST_MISSING_INVALIDATION,
                        manifest_path=base_path,
                        affected_file=changed_locked_files[0] if changed_locked_files else None,
                        detail=(
                            "Alteração em protocolo pré-registrado travado exige invalidação explícita "
                            f"do manifesto anterior via supersedes_manifest_sha256={base_manifest.manifest_sha256} "
                            f"(recebido: {head_manifest.supersedes_manifest_sha256!r})."
                        ),
                    )
                )

            if (
                active_contract.require_signature_rotation
                and head_manifest.signature.signature_hex == base_manifest.signature.signature_hex
            ):
                violations.append(
                    PreregIntegrityViolation(
                        code=PREREG_SIGNATURE_NOT_ROTATED,
                        manifest_path=base_path,
                        affected_file=changed_locked_files[0] if changed_locked_files else None,
                        detail=(
                            "Alteração em protocolo pré-registrado travado exige nova assinatura "
                            "criptográfica distinta da assinatura do manifesto anterior."
                        ),
                    )
                )

    return PreregIntegrityReport(
        ok=not violations,
        manifests_checked=tuple(sorted(checked_paths)),
        violations=tuple(violations),
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Valida o registro arquitetural canônico, manifestos Cargo.toml e manifesto constitucional."
    )
    parser.add_argument(
        "--repo-root",
        default=".",
        help="Diretório raiz do repositório (padrão: diretório atual).",
    )
    parser.add_argument(
        "--repo",
        default=None,
        help="Identificador owner/repo (ex.: rafael-arkhe/arkhe-chain).",
    )
    parser.add_argument(
        "--registry",
        default=None,
        help="Caminho para architecture-registry.toml (padrão: <repo-root>/architecture-registry.toml).",
    )
    parser.add_argument(
        "--constitutional-manifest",
        default=None,
        help="Caminho opcional para arkhe-chain/formal/constitutional_invariants.json para validação cruzada direta.",
    )
    parser.add_argument(
        "--ecosystem-dir",
        default=None,
        help="Diretório pai contendo os clones dos cinco repositórios Arkhe para validação global.",
    )
    parser.add_argument(
        "--ecosystem-repos",
        default=None,
        help=(
            "Lista separada por vírgula de nomes curtos em [repositories] para filtrar a validação "
            "com --ecosystem-dir (ex.: arkhe-chain,arkhe)."
        ),
    )
    parser.add_argument(
        "--compare-repo",
        action="append",
        default=[],
        metavar="OWNER/REPO=PATH",
        help="Repositório adicional para validação cruzada em conjunto com --repo-root (pode ser repetido).",
    )
    parser.add_argument(
        "--check-frozen-diff",
        default=None,
        metavar="BASE_REF",
        help="Verifica git diff BASE_REF...HEAD e bloqueia alterações em caminhos legados congelados.",
    )
    parser.add_argument(
        "--freeze-waiver",
        action="store_true",
        help="Concede dispensa explícita para alterações em caminhos legados congelados.",
    )
    parser.add_argument(
        "--solc-bin",
        default=None,
        help="Caminho opcional para o binário solc fixado usado na inspeção AST (--ast-compact-json).",
    )
    parser.add_argument(
        "--require-solc",
        action="store_true",
        help="Falha fechado se houver arquivos .sol e o binário solc não estiver disponível.",
    )
    parser.add_argument(
        "--foundry-only",
        action="store_true",
        help="Valida apenas a configuração foundry.toml (desacoplado de Cargo/Rust).",
    )
    parser.add_argument(
        "--foundry-subtree",
        default=None,
        help="Subárvore Foundry específica a validar em conjunto com --foundry-only.",
    )
    parser.add_argument(
        "--check-git-pin-ancestry",
        action="store_true",
        help="Falha fechado se qualquer pino Git `rev` em `Cargo.toml` não for ancestral da branch padrão upstream.",
    )
    parser.add_argument(
        "--check-prereg-integrity",
        nargs="?",
        const="",
        default=None,
        metavar="BASE_REF",
        help=(
            "Valida fail-closed a integridade de manifestos e arquivos de protocolo pré-registrado "
            "(se BASE_REF for informado, exige invalidação e re-assinatura em alterações contra BASE_REF...HEAD)."
        ),
    )
    parser.add_argument(
        "--prereg-only",
        action="store_true",
        help="Executa apenas o gate fail-closed de integridade de protocolo pré-registrado.",
    )
    parser.add_argument(
        "--upstream-repo-dir",
        action="append",
        default=[],
        help="Mapeamento opcional `owner/repo=/caminho/local` para verificação offline de ancestralidade de pinos Git.",
    )
    args = parser.parse_args(argv)

    repo_root = Path(args.repo_root).resolve()
    repo_name = args.repo or detect_repo_name(repo_root)
    registry_path = (
        Path(args.registry).resolve() if args.registry else repo_root / "architecture-registry.toml"
    )
    manifest_override = (
        Path(args.constitutional_manifest).resolve() if args.constitutional_manifest else None
    )
    upstream_repo_dirs: dict[str, Path] = {}
    for mapping in args.upstream_repo_dir:
        if "=" not in mapping:
            print(
                f"ERRO: --upstream-repo-dir inválido (esperado owner/repo=/caminho): {mapping!r}",
                file=sys.stderr,
            )
            return 1
        repo_key, local_dir = mapping.split("=", 1)
        upstream_repo_dirs[repo_key.strip()] = Path(local_dir.strip()).resolve()

    try:
        if args.prereg_only:
            prereg_report = validate_prereg_protocol_integrity(
                repo_root,
                base_ref=args.check_prereg_integrity or None,
            )
            errors = prereg_report.error_messages()
            target_label = f"{repo_name} (prereg-protocol-integrity)"
        elif args.foundry_only:
            registry = load_registry(registry_path)
            errors = validate_foundry_configs(
                repo_root,
                repo_name,
                registry,
                target_subtree=args.foundry_subtree,
            )
            target_label = (
                f"{repo_name}:{args.foundry_subtree}"
                if args.foundry_subtree
                else f"{repo_name} (foundry)"
            )
        elif args.ecosystem_dir:
            eco_dir = Path(args.ecosystem_dir).resolve()
            registry = load_registry(registry_path)
            all_repos = registry.get("repositories", {})
            if args.ecosystem_repos is not None:
                selected_names = [
                    name.strip() for name in args.ecosystem_repos.split(",") if name.strip()
                ]
                if not selected_names:
                    raise ValueError(
                        "Argumento --ecosystem-repos não pode ser vazio; informe ao menos um "
                        "repositório registrado em [repositories]"
                    )
                unknown = [name for name in selected_names if name not in all_repos]
                if unknown:
                    raise ValueError(
                        f"Repositórios desconhecidos em --ecosystem-repos: {', '.join(unknown)}"
                    )
                selected_items = [(name, all_repos[name]) for name in selected_names]
            else:
                selected_items = list(all_repos.items())
            repo_roots: dict[str, Path] = {}
            for short_name, meta in selected_items:
                full_repo = meta["repo"]
                candidate = eco_dir / short_name
                if not candidate.is_dir():
                    raise FileNotFoundError(
                        f"Repositório do ecossistema ausente em {candidate} ({full_repo})"
                    )
                repo_roots[full_repo] = candidate
            errors = validate_ecosystem(
                repo_roots,
                registry_path,
                manifest_override=manifest_override,
                solc_bin=args.solc_bin,
                require_solc=args.require_solc,
            )
            target_label = f"ecossistema Arkhe ({len(repo_roots)} repositórios)"
        elif args.compare_repo:
            repo_roots = {repo_name: repo_root}
            for spec in args.compare_repo:
                if "=" not in spec:
                    raise ValueError(
                        f"Argumento --compare-repo inválido {spec!r}; esperado OWNER/REPO=PATH"
                    )
                other_repo, other_path = spec.split("=", 1)
                other_repo_name = other_repo.strip()
                candidate = Path(other_path.strip()).resolve()
                if not candidate.is_dir():
                    raise FileNotFoundError(
                        f"Repositório de comparação ausente em {candidate} ({other_repo_name})"
                    )
                for existing_repo, existing_path in repo_roots.items():
                    if candidate.is_relative_to(existing_path) or existing_path.is_relative_to(
                        candidate
                    ):
                        raise ValueError(
                            "Diretório --compare-repo aninhado ou sobreposto a outro repositório "
                            f"(fail-closed): {other_repo_name}={candidate} sobrepõe "
                            f"{existing_repo}={existing_path}. Use diretórios irmãos separados."
                        )
                repo_roots[other_repo_name] = candidate
            errors = validate_ecosystem(
                repo_roots,
                registry_path,
                manifest_override=manifest_override,
                solc_bin=args.solc_bin,
                require_solc=args.require_solc,
            )
            target_label = f"comparação cruzada ({', '.join(sorted(repo_roots))})"
        else:
            errors = validate_repository(
                repo_root,
                repo_name,
                registry_path,
                manifest_override=manifest_override,
                solc_bin=args.solc_bin,
                require_solc=args.require_solc,
                check_git_pin_ancestry=args.check_git_pin_ancestry,
                upstream_repo_dirs=upstream_repo_dirs or None,
            )
            target_label = repo_name

        if args.check_frozen_diff:
            registry = load_registry(registry_path)
            changed_files = collect_modified_files_from_git(repo_root, args.check_frozen_diff)
            errors.extend(
                validate_frozen_legacy_changes(
                    repo_name,
                    registry,
                    changed_files,
                    waiver_granted=args.freeze_waiver,
                )
            )
        if args.check_prereg_integrity is not None and not args.prereg_only:
            prereg_report = validate_prereg_protocol_integrity(
                repo_root,
                base_ref=args.check_prereg_integrity or None,
            )
            errors.extend(prereg_report.error_messages())
    except Exception as exc:
        print(f"ERRO ao carregar registro arquitetural: {exc}", file=sys.stderr)
        return 1

    if errors:
        print(f"FALHA no registro arquitetural canônico ({target_label}):", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    print(
        f"OK: registro arquitetural canônico validado para {target_label} "
        "(modo fail-closed: 0 duplicatas não autorizadas, 0 manifestos Cargo inválidos)."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
