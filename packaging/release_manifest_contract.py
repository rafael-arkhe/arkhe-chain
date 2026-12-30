"""Contrato canônico do Manifesto Único de Release (`arkhe-unified-release-manifest/v1`).

Define a matriz das 6 famílias de interface do ecossistema Arkhe, os campos
obrigatórios de checksum SHA-256 e smoke test, e a interface do verificador
em modo fail-closed.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
import unicodedata
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Protocol

UNIFIED_RELEASE_MANIFEST_SCHEMA = "arkhe-unified-release-manifest/v1"
UNIFIED_RELEASE_MANIFEST_VERSION = 1

INTERFACE_FAMILIES: tuple[str, ...] = (
    "web-ui",
    "desktop-mobile",
    "cli",
    "docker-compose",
    "api-http-grpc",
    "mcp-sdks",
)

SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}\Z")

FORBIDDEN_SECRET_FILENAMES = frozenset(
    {
        "credentials.json",
        "accounts.json",
        "intra.sqlite",
        ".env.local",
    }
)


@dataclass(frozen=True)
class ArtifactRecord:
    """Registro imutável de um artefato publicado com integridade SHA-256."""

    family: str
    name: str
    path: str
    platform: str
    kind: str
    bytes: int
    sha256: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class FamilySmokeResult:
    """Resultado obrigatório de smoke test por família de interface."""

    family: str
    status: str
    command: str
    details: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class UnifiedReleaseManifest:
    """Manifesto único de release cobrindo as 6 famílias de interface."""

    release_id: str
    version: str
    repository: str
    artifacts: list[ArtifactRecord]
    smoke_tests: dict[str, FamilySmokeResult]
    schema: str = UNIFIED_RELEASE_MANIFEST_SCHEMA
    schema_version: int = UNIFIED_RELEASE_MANIFEST_VERSION
    interface_families: tuple[str, ...] = field(default_factory=lambda: INTERFACE_FAMILIES)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": self.schema,
            "schema_version": self.schema_version,
            "release_id": self.release_id,
            "version": self.version,
            "repository": self.repository,
            "interface_families": list(self.interface_families),
            "artifacts": [item.to_dict() for item in self.artifacts],
            "smoke_tests": {
                family: result.to_dict() for family, result in sorted(self.smoke_tests.items())
            },
        }


class ReleaseManifestVerifier(Protocol):
    """Interface do verificador fail-closed do manifesto único de release."""

    def verify(
        self,
        manifest: dict[str, Any],
        root_dir: Path,
        *,
        require_families: tuple[str, ...] = INTERFACE_FAMILIES,
    ) -> dict[str, Any]: ...


def sha256_file(path: Path) -> str:
    """Calcula o digest SHA-256 real de um arquivo em streaming."""
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def is_forbidden_secret_file(path: Path) -> bool:
    """Retorna True se o arquivo indicar material secreto ou credencial local."""
    name = path.name
    if name in FORBIDDEN_SECRET_FILENAMES:
        return True
    if name.endswith((".private.pem", ".secret")) or ".secret." in name:
        return True
    return False


def write_sha256sums(
    manifest: dict[str, Any],
    manifest_path: Path,
    sums_path: Path,
) -> Path:
    """Grava `SHA256SUMS` compatível com `sha256sum --check --strict`."""
    lines = [
        f"{entry['sha256']}  {entry['path']}"
        for entry in sorted(manifest["artifacts"], key=lambda item: item["path"])
    ]
    lines.append(f"{sha256_file(manifest_path)}  {manifest_path.name}")
    sums_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return sums_path


def _validate_decoded_json_utf8(root: Any) -> None:
    """Rejeita surrogates UTF-16 isolados em chaves ou valores decodificados (F0.1)."""
    stack: list[Any] = [root]
    while stack:
        current = stack.pop()
        if isinstance(current, str):
            try:
                current.encode("utf-8", errors="strict")
            except UnicodeEncodeError as exc:
                raise ValueError(f"String JSON contém surrogate UTF-16 isolado: {exc}") from exc
        elif isinstance(current, dict):
            for key, value in current.items():
                stack.append(key)
                stack.append(value)
        elif isinstance(current, list):
            stack.extend(current)


def loads_strict_json_object(raw_text: str, *, context: str = "JSON") -> dict[str, Any]:
    """Desserializa um objeto JSON em modo estrito fail-closed (AACA/F0.1).

    Rejeita chaves duplicadas (incluindo colisões pós-NFC), constantes não finitas
    (`NaN`, `Infinity`, `-Infinity`), overflow IEEE-754, surrogates isolados e
    payloads cuja raiz não seja um objeto JSON (`dict`).
    """
    if not isinstance(raw_text, str):
        raise ValueError(f"Entrada inválida para {context}: esperado texto JSON.")

    def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        parsed: dict[str, Any] = {}
        seen_nfc: set[str] = set()
        for key, value in pairs:
            nfc_key = unicodedata.normalize("NFC", key)
            if key in parsed or nfc_key in seen_nfc:
                raise ValueError(f"Chave JSON duplicada em {context}: {key!r}")
            parsed[key] = value
            seen_nfc.add(nfc_key)
        return parsed

    def _reject_non_finite_constant(constant: str) -> Any:
        raise ValueError(f"Constante JSON não finita proibida em {context}: {constant}")

    def _parse_finite_float(token: str) -> float:
        value = float(token)
        if not math.isfinite(value):
            raise ValueError(f"Literal numérico JSON não finito proibido em {context}: {token!r}")
        return value

    try:
        parsed = json.loads(
            raw_text,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_non_finite_constant,
            parse_float=_parse_finite_float,
        )
    except json.JSONDecodeError as exc:
        raise ValueError(f"JSON inválido em {context}: {exc}") from exc

    if not isinstance(parsed, dict):
        raise ValueError(f"{context} deve conter um objeto JSON.")

    _validate_decoded_json_utf8(parsed)
    return parsed


def verify_sha256sums(sums_path: Path, root_dir: Path) -> dict[str, str]:
    """Verifica todas as linhas de `SHA256SUMS` em modo fail-closed."""
    if sums_path.is_symlink() or not sums_path.is_file():
        raise ValueError(f"Arquivo SHA256SUMS ausente: {sums_path}")
    resolved_root = root_dir.resolve()
    parsed: dict[str, str] = {}
    seen_targets: set[Path] = set()
    raw_lines = [
        line.strip() for line in sums_path.read_text(encoding="utf-8").splitlines() if line.strip()
    ]
    if not raw_lines:
        raise ValueError("SHA256SUMS está vazio.")
    for line in raw_lines:
        parts = line.split("  ", 1)
        if len(parts) != 2 or not SHA256_HEX_RE.fullmatch(parts[0]):
            raise ValueError(f"Linha inválida em SHA256SUMS: {line}")
        expected_hex, rel_path = parts
        if rel_path in parsed:
            raise ValueError(f"Entrada duplicada em SHA256SUMS: {rel_path}")
        target = (resolved_root / rel_path).resolve()
        if not target.is_relative_to(resolved_root) or not target.is_file():
            raise ValueError(f"Arquivo listado em SHA256SUMS ausente ou fora da raiz: {rel_path}")
        if target in seen_targets:
            raise ValueError(f"Entrada duplicada em SHA256SUMS: {rel_path}")
        actual_hex = sha256_file(target)
        if actual_hex != expected_hex:
            raise ValueError(
                f"SHA-256 divergente em {rel_path}: esperado {expected_hex}, obtido {actual_hex}"
            )
        parsed[rel_path] = expected_hex
        seen_targets.add(target)
    return parsed


def verify_unified_manifest(
    manifest: dict[str, Any],
    root_dir: Path,
    *,
    require_families: tuple[str, ...] = INTERFACE_FAMILIES,
    sums_path: Path | None = None,
) -> dict[str, Any]:
    """Valida o manifesto único de release e todos os artefatos em modo fail-closed."""
    if not isinstance(manifest, dict):
        raise ValueError("Manifesto deve ser um objeto JSON.")
    if manifest.get("schema") != UNIFIED_RELEASE_MANIFEST_SCHEMA:
        raise ValueError(
            f"Schema inválido: esperado {UNIFIED_RELEASE_MANIFEST_SCHEMA}, "
            f"obtido {manifest.get('schema')!r}"
        )
    schema_version = manifest.get("schema_version")
    if (
        isinstance(schema_version, bool)
        or not isinstance(schema_version, int)
        or schema_version != UNIFIED_RELEASE_MANIFEST_VERSION
    ):
        raise ValueError(f"Versão de schema inválida: {schema_version!r}")

    artifacts = manifest.get("artifacts")
    if not isinstance(artifacts, list) or not artifacts:
        raise ValueError("Manifesto não contém artefatos.")

    resolved_root = root_dir.resolve()
    families_seen: set[str] = set()
    seen_paths: set[str] = set()

    for entry in artifacts:
        if not isinstance(entry, dict):
            raise ValueError("Entrada de artefato malformada no manifesto.")
        family = entry.get("family")
        rel_path = entry.get("path")
        expected_sha = entry.get("sha256")
        expected_bytes = entry.get("bytes")
        if family not in INTERFACE_FAMILIES:
            raise ValueError(f"Família de interface desconhecida: {family!r}")
        if not isinstance(rel_path, str) or not rel_path or rel_path in seen_paths:
            raise ValueError(f"Caminho de artefato inválido ou duplicado: {rel_path!r}")
        if not isinstance(expected_sha, str) or not SHA256_HEX_RE.fullmatch(expected_sha):
            raise ValueError(f"SHA-256 inválido para {rel_path}: {expected_sha!r}")
        if (
            isinstance(expected_bytes, bool)
            or not isinstance(expected_bytes, int)
            or expected_bytes <= 0
        ):
            raise ValueError(f"Tamanho inválido para {rel_path}: {expected_bytes!r}")

        target = (resolved_root / rel_path).resolve()
        if not target.is_relative_to(resolved_root) or not target.is_file():
            raise ValueError(f"Artefato ausente no disco: {rel_path}")
        if is_forbidden_secret_file(target):
            raise ValueError(f"Arquivo secreto proibido no pacote: {rel_path}")

        actual_bytes = target.stat().st_size
        if actual_bytes != expected_bytes:
            raise ValueError(
                f"Tamanho divergente para {rel_path}: esperado {expected_bytes}, obtido {actual_bytes}"
            )
        actual_sha = sha256_file(target)
        if actual_sha != expected_sha:
            raise ValueError(
                f"SHA-256 divergente para {rel_path}: esperado {expected_sha}, obtido {actual_sha}"
            )

        seen_paths.add(rel_path)
        families_seen.add(family)

    missing_families = [fam for fam in require_families if fam not in families_seen]
    if missing_families:
        raise ValueError(
            f"Famílias de interface obrigatórias ausentes no manifesto: {', '.join(missing_families)}"
        )

    smoke_tests = manifest.get("smoke_tests")
    if not isinstance(smoke_tests, dict):
        raise ValueError("Campo smoke_tests obrigatório ausente no manifesto.")

    for family in require_families:
        result = smoke_tests.get(family)
        if not isinstance(result, dict) or result.get("status") != "pass":
            raise ValueError(f"Smoke test obrigatório ausente ou reprovado para família: {family}")

    if sums_path is not None:
        sums_map = verify_sha256sums(sums_path, resolved_root)
        for entry in artifacts:
            if sums_map.get(entry["path"]) != entry["sha256"]:
                raise ValueError(f"Divergência entre manifesto e SHA256SUMS para {entry['path']}")

    return {
        "status": "PASS",
        "schema": UNIFIED_RELEASE_MANIFEST_SCHEMA,
        "families_verified": sorted(families_seen),
        "artifacts_verified": len(artifacts),
    }


def load_unified_manifest(manifest_path: Path) -> dict[str, Any]:
    """Carrega um manifesto único de release JSON do disco em modo estrito (F0.1)."""
    if manifest_path.is_symlink() or not manifest_path.is_file():
        raise ValueError(f"Manifesto ausente ou inválido: {manifest_path}")
    try:
        raw_text = manifest_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise ValueError(f"Falha ao ler manifesto {manifest_path}: {exc}") from exc
    return loads_strict_json_object(raw_text, context=str(manifest_path))
