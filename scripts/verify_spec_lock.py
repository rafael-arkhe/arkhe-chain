#!/usr/bin/env python3
"""Validador fail-closed do manifesto canônico `humanoid-invariants-v1.json` e de `spec.lock.json`."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import re
import sys
import unicodedata
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, NoReturn

REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_MANIFEST_PATH = REPO_ROOT / "docs/humanoid/humanoid-invariants-v1.json"
DEFAULT_SPEC_PATH = REPO_ROOT / "docs/humanoid/architecture-spec-v1.md"
DEFAULT_SPEC_LOCK_RELPATH = Path("docs/humanoid/spec.lock.json")
CANONICAL_DOF_COUNT = 33
CANONICAL_UPPER_DOF_COUNT = 18
CANONICAL_LOWER_DOF_COUNT = 15
CANONICAL_ROOT_LINK = "base_link"
AXIS_UNIT_EPSILON = 1e-4
MANIFEST_SCHEMA_VERSION = "humanoid-invariants-manifest/v1"
SPEC_LOCK_SCHEMA_VERSION = "humanoid-spec-lock/v1"
REQUIRED_ADR_IDS: tuple[str, ...] = ("ADR-001",)
REQUIRED_TRACEABILITY_FIELDS: tuple[str, ...] = ("crate", "test_file", "test_fn", "status")
ALLOWED_TRACEABILITY_STATUSES: frozenset[str] = frozenset({"verified"})
ALLOWED_MANIFEST_KEYS: frozenset[str] = frozenset(
    {
        "schema_version",
        "spec_version",
        "canonical_repository",
        "document_path",
        "document_sha256",
        "sections",
        "invariants",
        "release_blockers",
        "traceability_graph",
    }
)
ALLOWED_TRACEABILITY_ENTRY_KEYS: frozenset[str] = frozenset(REQUIRED_TRACEABILITY_FIELDS)
ALLOWED_SPEC_LOCK_KEYS: frozenset[str] = frozenset(
    {
        "schema_version",
        "spec_version",
        "canonical_repository",
        "canonical_document_path",
        "canonical_manifest_path",
        "document_sha256",
        "aae_section_range",
        "aae_section_sha256",
        "kinematic_model_path",
        "kinematic_model_sha256",
    }
)


def _reject_non_finite_json_constant(token: str) -> NoReturn:
    """Rejeita em modo fail-closed constantes JSON não-finitas (`NaN`, `Infinity`, `-Infinity`)."""
    raise ValueError(f"FAIL_CLOSED: constante JSON não-finita proibida (AACA/F0.1): {token}")


def _parse_strict_finite_float(token: str) -> float:
    """Converte literal numérico JSON em `float` O(1), rejeitando overflow IEEE-754 para não-finito."""
    value = float(token)
    if not math.isfinite(value):
        raise ValueError(
            "FAIL_CLOSED: literal numérico JSON não-finito (overflow IEEE-754) "
            f"proibido (AACA/F0.1): {token!r}"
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
                raise ValueError(
                    "FAIL_CLOSED: string JSON decodificada com surrogate/UTF-8 inválido "
                    "proibida (AACA/F0.1)"
                ) from exc
        elif isinstance(current, dict):
            stack.extend(current.values())
        elif isinstance(current, list):
            stack.extend(current)


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Rejeita em modo fail-closed chaves duplicadas (incluindo colisões pós-NFC) e UTF-8 inválido."""
    result: dict[str, Any] = {}
    seen_nfc: set[str] = set()
    for key, value in pairs:
        try:
            key.encode("utf-8", errors="strict")
        except UnicodeEncodeError as exc:
            raise ValueError(
                "FAIL_CLOSED: chave JSON com surrogate/UTF-8 inválido proibida (AACA/F0.1)"
            ) from exc
        nfc_key = unicodedata.normalize("NFC", key)
        if key in result or nfc_key in seen_nfc:
            raise ValueError(f"FAIL_CLOSED: chave JSON duplicada proibida (AACA/F0.1): {key!r}")
        seen_nfc.add(nfc_key)
        result[key] = value
    return result


def load_strict_json(raw: str) -> Any:
    """Parser JSON fail-closed autônomo (AACA/F0.1): rejeita não-finitos, surrogates e chaves duplicadas."""
    try:
        raw.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise ValueError(
            "FAIL_CLOSED: entrada JSON com UTF-8 inválido proibida (AACA/F0.1)"
        ) from exc
    parsed = json.loads(
        raw,
        parse_constant=_reject_non_finite_json_constant,
        parse_float=_parse_strict_finite_float,
        object_pairs_hook=_reject_duplicate_json_keys,
    )
    _validate_decoded_json_utf8_iterative(parsed)
    return parsed


def _validate_allowed_keys(
    obj: dict[str, Any],
    allowed_keys: frozenset[str],
    context: str,
) -> None:
    """Enforça schema fechado (`additionalProperties: false`) em modo fail-closed."""
    unknown_keys = sorted(set(obj.keys()) - allowed_keys)
    if unknown_keys:
        raise RuntimeError(
            f"FAIL_CLOSED: chaves desconhecidas proibidas em {context} (AACA/F0.1): "
            + ", ".join(unknown_keys)
        )


def compute_spec_digests(
    spec_path: Path,
    start_line: int = 173,
    end_line: int = 183,
) -> tuple[str, str]:
    raw = spec_path.read_bytes()
    full_sha256 = hashlib.sha256(raw).hexdigest()
    lines = spec_path.read_text(encoding="utf-8").splitlines(keepends=True)
    if start_line < 1 or end_line > len(lines) or start_line > end_line:
        raise ValueError(
            f"FAIL_CLOSED: intervalo de linhas inválido ({start_line}..{end_line}) para {spec_path}"
        )
    section_bytes = "".join(lines[start_line - 1 : end_line]).encode("utf-8")
    section_sha256 = hashlib.sha256(section_bytes).hexdigest()
    return full_sha256, section_sha256


def verify_canonical_manifest(
    manifest_path: Path = DEFAULT_MANIFEST_PATH,
    spec_path: Path = DEFAULT_SPEC_PATH,
) -> dict[str, Any]:
    if not manifest_path.is_file():
        raise RuntimeError(f"FAIL_CLOSED: manifesto canônico ausente: {manifest_path}")
    if not spec_path.is_file():
        raise RuntimeError(f"FAIL_CLOSED: especificação canônica ausente: {spec_path}")

    try:
        manifest = load_strict_json(manifest_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise RuntimeError(f"FAIL_CLOSED: manifesto canônico corrompido: {exc}") from exc

    if not isinstance(manifest, dict):
        raise RuntimeError("FAIL_CLOSED: manifesto canônico deve ser um objeto JSON")
    _validate_allowed_keys(manifest, ALLOWED_MANIFEST_KEYS, "manifesto canônico")

    if manifest.get("schema_version") != MANIFEST_SCHEMA_VERSION:
        raise RuntimeError(
            f"FAIL_CLOSED: schema_version inválido no manifesto: {manifest.get('schema_version')!r}"
        )

    aae_meta = manifest.get("sections", {}).get("AAE-1..AAE-6")
    if not isinstance(aae_meta, dict):
        raise RuntimeError("FAIL_CLOSED: seção 'AAE-1..AAE-6' ausente no manifesto canônico")

    start_line = int(aae_meta.get("start_line", 173))
    end_line = int(aae_meta.get("end_line", 183))
    actual_full, actual_aae = compute_spec_digests(spec_path, start_line, end_line)

    if manifest.get("document_sha256") != actual_full:
        raise RuntimeError(
            "FAIL_CLOSED: divergência SHA-256 em docs/humanoid/architecture-spec-v1.md "
            f"(esperado={manifest.get('document_sha256')}, atual={actual_full})"
        )
    if aae_meta.get("sha256") != actual_aae:
        raise RuntimeError(
            "FAIL_CLOSED: divergência SHA-256 na seção AAE-1..AAE-6 "
            f"(L{start_line}-L{end_line}) (esperado={aae_meta.get('sha256')}, atual={actual_aae})"
        )
    return manifest


def required_traceability_ids(manifest: dict[str, Any]) -> list[str]:
    """Retorna a lista ordenada de IDs obrigatórios no grafo de rastreabilidade."""
    invariants = manifest.get("invariants")
    if not isinstance(invariants, dict) or not invariants:
        raise RuntimeError(
            "FAIL_CLOSED: seção 'invariants' ausente ou inválida no manifesto canônico"
        )
    ids: list[str] = []
    for group_name, group_ids in invariants.items():
        if not isinstance(group_ids, list) or not group_ids:
            raise RuntimeError(
                f"FAIL_CLOSED: grupo de invariantes inválido ou vazio no manifesto: {group_name!r}"
            )
        for inv_id in group_ids:
            if not isinstance(inv_id, str) or not inv_id.strip():
                raise RuntimeError(
                    f"FAIL_CLOSED: identificador de invariante inválido em {group_name!r}: {inv_id!r}"
                )
            ids.append(inv_id)
    for adr_id in REQUIRED_ADR_IDS:
        if adr_id not in ids:
            ids.append(adr_id)
    return ids


def _resolve_test_file(repo_root: Path, relative_test_file: str, inv_id: str) -> Path:
    """Resolve `test_file` dentro de `repo_root` em modo fail-closed (bloqueia path traversal)."""
    rel_path = Path(relative_test_file)
    if rel_path.is_absolute():
        raise RuntimeError(
            f"FAIL_CLOSED: caminho absoluto proibido em 'test_file' para {inv_id!r}: {relative_test_file!r}"
        )
    repo_root_resolved = repo_root.resolve()
    candidate = (repo_root_resolved / rel_path).resolve()
    if not candidate.is_relative_to(repo_root_resolved):
        raise RuntimeError(
            f"FAIL_CLOSED: 'test_file' escapa da raiz do repositório para {inv_id!r}: {relative_test_file!r}"
        )
    if not candidate.is_file():
        raise RuntimeError(
            f"FAIL_CLOSED: arquivo de teste ausente para {inv_id!r}: {relative_test_file}"
        )
    return candidate


def _source_defines_rust_fn(source_text: str, test_fn: str) -> bool:
    """Verifica se o arquivo-fonte define o símbolo Rust `fn <test_fn>` fora de comentários."""
    pattern = re.compile(
        rf"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+{re.escape(test_fn)}\s*(?:<[^>]*>)?\s*\(",
        re.MULTILINE,
    )
    return pattern.search(source_text) is not None


def validate_traceability_graph(
    manifest: dict[str, Any],
    repo_root: Path = REPO_ROOT,
    *,
    verify_files: bool = True,
) -> dict[str, dict[str, str]]:
    """Valida em modo fail-closed o schema `traceability_graph` e os testes reais no código-fonte."""
    graph = manifest.get("traceability_graph")
    if not isinstance(graph, dict):
        raise RuntimeError(
            "FAIL_CLOSED: seção 'traceability_graph' ausente ou inválida no manifesto canônico"
        )

    expected_ids = required_traceability_ids(manifest)
    missing_ids = [inv_id for inv_id in expected_ids if inv_id not in graph]
    if missing_ids:
        raise RuntimeError(
            "FAIL_CLOSED: invariantes sem mapeamento em 'traceability_graph': "
            + ", ".join(missing_ids)
        )

    source_cache: dict[Path, str] = {}
    validated: dict[str, dict[str, str]] = {}
    for inv_id in expected_ids:
        entry = graph[inv_id]
        if not isinstance(entry, dict):
            raise RuntimeError(
                f"FAIL_CLOSED: entrada de rastreabilidade inválida para {inv_id!r} (esperado objeto JSON)"
            )
        _validate_allowed_keys(
            entry,
            ALLOWED_TRACEABILITY_ENTRY_KEYS,
            f"traceability_graph[{inv_id!r}]",
        )
        normalized: dict[str, str] = {}
        for field in REQUIRED_TRACEABILITY_FIELDS:
            value = entry.get(field)
            if not isinstance(value, str) or not value.strip():
                raise RuntimeError(
                    f"FAIL_CLOSED: campo obrigatório {field!r} ausente ou vazio para {inv_id!r}"
                )
            normalized[field] = value.strip()
        if normalized["status"] not in ALLOWED_TRACEABILITY_STATUSES:
            raise RuntimeError(
                f"FAIL_CLOSED: status de rastreabilidade inválido para {inv_id!r}: "
                f"{normalized['status']!r} (esperado: {sorted(ALLOWED_TRACEABILITY_STATUSES)})"
            )
        if verify_files:
            test_path = _resolve_test_file(repo_root, normalized["test_file"], inv_id)
            source_text = source_cache.get(test_path)
            if source_text is None:
                try:
                    source_text = test_path.read_text(encoding="utf-8")
                except OSError as exc:
                    raise RuntimeError(
                        f"FAIL_CLOSED: falha ao ler arquivo de teste para {inv_id!r} ({test_path}): {exc}"
                    ) from exc
                source_cache[test_path] = source_text
            if not _source_defines_rust_fn(source_text, normalized["test_fn"]):
                raise RuntimeError(
                    f"FAIL_CLOSED: função de teste 'fn {normalized['test_fn']}' não encontrada em "
                    f"{normalized['test_file']} para {inv_id!r}"
                )
        validated[inv_id] = normalized

    return validated


def _parse_finite_float(raw: str | None, context: str, field: str) -> float:
    if raw is None or not raw.strip():
        raise RuntimeError(f"FAIL_CLOSED: campo numérico ausente em {context}.{field}")
    try:
        value = float(raw.strip())
    except ValueError as exc:
        raise RuntimeError(
            f"FAIL_CLOSED: valor numérico inválido em {context}.{field}: {raw!r}"
        ) from exc
    if not math.isfinite(value):
        raise RuntimeError(f"FAIL_CLOSED: valor não-finito em {context}.{field}: {raw!r}")
    return value


def _parse_finite_vec(raw: str | None, expected_len: int, context: str, field: str) -> list[float]:
    if raw is None or not raw.strip():
        raise RuntimeError(f"FAIL_CLOSED: vetor ausente em {context}.{field}")
    parts = raw.split()
    if len(parts) != expected_len:
        raise RuntimeError(
            f"FAIL_CLOSED: esperados {expected_len} valores em {context}.{field}, encontrados {len(parts)}"
        )
    return [_parse_finite_float(p, context, field) for p in parts]


def _load_canonical_joint_names(repo_root: Path | None) -> list[str] | None:
    """Extrai `CANONICAL_JOINT_ACTUATOR_IDS` de `arkhe-safety-core` quando disponível."""
    if repo_root is None:
        return None
    safety_core_path = repo_root / "kernel/arkhe-safety-core/src/lib.rs"
    if not safety_core_path.is_file():
        return None
    text = safety_core_path.read_text(encoding="utf-8")
    match = re.search(
        r"pub\s+const\s+CANONICAL_JOINT_ACTUATOR_IDS\s*:\s*\[&str;\s*DOF_COUNT\]\s*=\s*\[(.*?)\];",
        text,
        re.DOTALL,
    )
    if match is None:
        raise RuntimeError(
            "FAIL_CLOSED: não foi possível localizar CANONICAL_JOINT_ACTUATOR_IDS em arkhe-safety-core"
        )
    names = re.findall(r'"([a-z0-9_]+)"', match.group(1))
    if len(names) != CANONICAL_DOF_COUNT:
        raise RuntimeError(
            f"FAIL_CLOSED: CANONICAL_JOINT_ACTUATOR_IDS possui {len(names)} entradas (esperado {CANONICAL_DOF_COUNT})"
        )
    return names


def verify_kinematic_urdf_33dof(
    urdf_path: Path,
    *,
    expected_sha256: str | None = None,
    repo_root: Path | None = None,
) -> dict[str, Any]:
    """Valida em modo fail-closed o URDF canônico 33-DOF (massa, inércia, colisão e limites)."""
    if not urdf_path.is_file():
        raise RuntimeError(f"FAIL_CLOSED: modelo URDF 33-DOF ausente: {urdf_path}")

    raw_bytes = urdf_path.read_bytes()
    actual_sha256 = hashlib.sha256(raw_bytes).hexdigest()
    if expected_sha256 is not None and actual_sha256 != expected_sha256:
        raise RuntimeError(
            "FAIL_CLOSED: divergência SHA-256 no modelo cinemático URDF 33-DOF "
            f"(esperado={expected_sha256}, atual={actual_sha256})"
        )

    try:
        root = ET.fromstring(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, ET.ParseError) as exc:
        raise RuntimeError(f"FAIL_CLOSED: URDF 33-DOF malformado ({urdf_path}): {exc}") from exc

    if root.tag != "robot":
        raise RuntimeError(f"FAIL_CLOSED: elemento raiz URDF inválido: <{root.tag}>")

    if root.attrib.get("arkhe_dof_count") != str(CANONICAL_DOF_COUNT):
        raise RuntimeError(
            f"FAIL_CLOSED: arkhe_dof_count divergente no URDF: {root.attrib.get('arkhe_dof_count')!r}"
        )
    if root.attrib.get("arkhe_upper_dof") != str(CANONICAL_UPPER_DOF_COUNT):
        raise RuntimeError(
            f"FAIL_CLOSED: arkhe_upper_dof divergente no URDF: {root.attrib.get('arkhe_upper_dof')!r}"
        )
    if root.attrib.get("arkhe_lower_dof") != str(CANONICAL_LOWER_DOF_COUNT):
        raise RuntimeError(
            f"FAIL_CLOSED: arkhe_lower_dof divergente no URDF: {root.attrib.get('arkhe_lower_dof')!r}"
        )

    links: set[str] = set()
    for link_el in root.findall("link"):
        link_name = link_el.attrib.get("name", "").strip()
        if not link_name or link_name in links:
            raise RuntimeError(f"FAIL_CLOSED: elo URDF vazio ou duplicado: {link_name!r}")
        links.add(link_name)

        inertial_el = link_el.find("inertial")
        if inertial_el is None:
            raise RuntimeError(f"FAIL_CLOSED: bloco <inertial> ausente no elo {link_name!r}")
        mass_el = inertial_el.find("mass")
        mass_kg = _parse_finite_float(
            mass_el.attrib.get("value") if mass_el is not None else None,
            f"link.{link_name}",
            "mass",
        )
        if mass_kg <= 0.0:
            raise RuntimeError(
                f"FAIL_CLOSED: massa inválida (<= 0) no elo {link_name!r}: {mass_kg}"
            )

        inertia_el = inertial_el.find("inertia")
        if inertia_el is None:
            raise RuntimeError(f"FAIL_CLOSED: bloco <inertia> ausente no elo {link_name!r}")
        ixx = _parse_finite_float(inertia_el.attrib.get("ixx"), f"link.{link_name}", "ixx")
        ixy = _parse_finite_float(inertia_el.attrib.get("ixy"), f"link.{link_name}", "ixy")
        ixz = _parse_finite_float(inertia_el.attrib.get("ixz"), f"link.{link_name}", "ixz")
        iyy = _parse_finite_float(inertia_el.attrib.get("iyy"), f"link.{link_name}", "iyy")
        iyz = _parse_finite_float(inertia_el.attrib.get("iyz"), f"link.{link_name}", "iyz")
        izz = _parse_finite_float(inertia_el.attrib.get("izz"), f"link.{link_name}", "izz")
        if ixx <= 0.0 or iyy <= 0.0 or izz <= 0.0:
            raise RuntimeError(
                f"FAIL_CLOSED: diagonal de inércia <= 0 no elo {link_name!r}: ({ixx}, {iyy}, {izz})"
            )
        tol = 1e-9
        if ixx + iyy + tol < izz or ixx + izz + tol < iyy or iyy + izz + tol < ixx:
            raise RuntimeError(
                f"FAIL_CLOSED: desigualdade triangular violada na inércia do elo {link_name!r}"
            )
        m2 = ixx * iyy - ixy * ixy
        det = (
            ixx * (iyy * izz - iyz * iyz)
            - ixy * (ixy * izz - iyz * ixz)
            + ixz * (ixy * iyz - iyy * ixz)
        )
        if m2 <= 0.0 or det <= 0.0:
            raise RuntimeError(
                f"FAIL_CLOSED: tensor de inércia não positivo definido no elo {link_name!r}"
            )

        collision_el = link_el.find("collision")
        if collision_el is None:
            raise RuntimeError(f"FAIL_CLOSED: bloco <collision> ausente no elo {link_name!r}")
        geom_el = collision_el.find("geometry")
        if geom_el is None:
            raise RuntimeError(f"FAIL_CLOSED: bloco <geometry> ausente na colisão de {link_name!r}")
        box_el = geom_el.find("box")
        cyl_el = geom_el.find("cylinder")
        sph_el = geom_el.find("sphere")
        if box_el is not None:
            dims = _parse_finite_vec(box_el.attrib.get("size"), 3, f"link.{link_name}", "box.size")
            if any(d <= 0.0 for d in dims):
                raise RuntimeError(
                    f"FAIL_CLOSED: envoltório de colisão box inválido no elo {link_name!r}: {dims}"
                )
        elif cyl_el is not None:
            radius = _parse_finite_float(
                cyl_el.attrib.get("radius"), f"link.{link_name}", "cylinder.radius"
            )
            length = _parse_finite_float(
                cyl_el.attrib.get("length"), f"link.{link_name}", "cylinder.length"
            )
            if radius <= 0.0 or length <= 0.0:
                raise RuntimeError(
                    f"FAIL_CLOSED: envoltório de colisão cylinder inválido no elo {link_name!r}"
                )
        elif sph_el is not None:
            radius = _parse_finite_float(
                sph_el.attrib.get("radius"), f"link.{link_name}", "sphere.radius"
            )
            if radius <= 0.0:
                raise RuntimeError(
                    f"FAIL_CLOSED: envoltório de colisão sphere inválido no elo {link_name!r}"
                )
        else:
            raise RuntimeError(
                f"FAIL_CLOSED: primitiva geométrica de colisão ausente no elo {link_name!r}"
            )

    if CANONICAL_ROOT_LINK not in links:
        raise RuntimeError(f"FAIL_CLOSED: elo raiz obrigatório {CANONICAL_ROOT_LINK!r} ausente")

    joint_els = root.findall("joint")
    if len(joint_els) != CANONICAL_DOF_COUNT:
        raise RuntimeError(
            f"FAIL_CLOSED: contagem de DOF inválida no URDF: esperado {CANONICAL_DOF_COUNT}, encontrado {len(joint_els)}"
        )

    canonical_names = _load_canonical_joint_names(repo_root)
    seen_joints: set[str] = set()
    upper_count = 0
    lower_count = 0

    for idx, joint_el in enumerate(joint_els):
        jname = joint_el.attrib.get("name", "").strip()
        if not jname or jname in seen_joints:
            raise RuntimeError(f"FAIL_CLOSED: junta URDF vazia ou duplicada: {jname!r}")
        seen_joints.add(jname)

        if joint_el.attrib.get("type") != "revolute":
            raise RuntimeError(
                f"FAIL_CLOSED: tipo de junta inválido em {jname!r}: {joint_el.attrib.get('type')!r}"
            )
        if joint_el.attrib.get("arkhe_index") != str(idx):
            raise RuntimeError(
                f"FAIL_CLOSED: arkhe_index divergente na junta {jname!r}: "
                f"esperado {idx}, encontrado {joint_el.attrib.get('arkhe_index')!r}"
            )
        group = joint_el.attrib.get("arkhe_group")
        if group == "upper_body":
            upper_count += 1
        elif group == "lower_body":
            lower_count += 1
        else:
            raise RuntimeError(f"FAIL_CLOSED: arkhe_group inválido na junta {jname!r}: {group!r}")

        if canonical_names is not None and jname != canonical_names[idx]:
            raise RuntimeError(
                f"FAIL_CLOSED: nome de junta divergente no índice {idx}: "
                f"esperado {canonical_names[idx]!r}, encontrado {jname!r}"
            )

        parent_el = joint_el.find("parent")
        child_el = joint_el.find("child")
        parent_link = parent_el.attrib.get("link", "") if parent_el is not None else ""
        child_link = child_el.attrib.get("link", "") if child_el is not None else ""
        if parent_link not in links or child_link not in links or parent_link == child_link:
            raise RuntimeError(
                f"FAIL_CLOSED: referência de elos inválida na junta {jname!r}: "
                f"parent={parent_link!r}, child={child_link!r}"
            )

        axis_el = joint_el.find("axis")
        axis = _parse_finite_vec(
            axis_el.attrib.get("xyz") if axis_el is not None else None,
            3,
            f"joint.{jname}",
            "axis",
        )
        axis_norm = math.sqrt(axis[0] ** 2 + axis[1] ** 2 + axis[2] ** 2)
        if abs(axis_norm - 1.0) > AXIS_UNIT_EPSILON:
            raise RuntimeError(
                f"FAIL_CLOSED: eixo não-unitário na junta {jname!r}: {axis} (norma={axis_norm})"
            )

        limit_el = joint_el.find("limit")
        if limit_el is None:
            raise RuntimeError(f"FAIL_CLOSED: bloco <limit> ausente na junta {jname!r}")
        lower = _parse_finite_float(limit_el.attrib.get("lower"), f"joint.{jname}", "limit.lower")
        upper = _parse_finite_float(limit_el.attrib.get("upper"), f"joint.{jname}", "limit.upper")
        effort = _parse_finite_float(
            limit_el.attrib.get("effort"), f"joint.{jname}", "limit.effort"
        )
        velocity = _parse_finite_float(
            limit_el.attrib.get("velocity"), f"joint.{jname}", "limit.velocity"
        )
        if lower >= upper:
            raise RuntimeError(
                f"FAIL_CLOSED: faixa de posição inválida na junta {jname!r}: [{lower}, {upper}]"
            )
        if effort <= 0.0:
            raise RuntimeError(
                f"FAIL_CLOSED: limite de torque inválido na junta {jname!r}: {effort}"
            )
        if velocity <= 0.0:
            raise RuntimeError(
                f"FAIL_CLOSED: limite de velocidade inválido na junta {jname!r}: {velocity}"
            )

    if upper_count != CANONICAL_UPPER_DOF_COUNT or lower_count != CANONICAL_LOWER_DOF_COUNT:
        raise RuntimeError(
            f"FAIL_CLOSED: partição upper/lower inválida no URDF: "
            f"esperado {CANONICAL_UPPER_DOF_COUNT}/{CANONICAL_LOWER_DOF_COUNT}, "
            f"encontrado {upper_count}/{lower_count}"
        )

    return {
        "sha256": actual_sha256,
        "dof_count": len(joint_els),
        "upper_dof": upper_count,
        "lower_dof": lower_count,
        "link_count": len(links),
    }


def verify_satellite_spec_lock(
    lock_path: Path,
    manifest: dict[str, Any],
    *,
    repo_root: Path | None = None,
    verify_kinematic_model: bool = True,
) -> dict[str, Any]:
    if not lock_path.is_file():
        raise RuntimeError(f"FAIL_CLOSED: spec.lock.json ausente: {lock_path}")
    try:
        lock = load_strict_json(lock_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise RuntimeError(f"FAIL_CLOSED: spec.lock.json corrompido ({lock_path}): {exc}") from exc

    if not isinstance(lock, dict):
        raise RuntimeError("FAIL_CLOSED: spec.lock.json deve ser um objeto JSON")
    _validate_allowed_keys(lock, ALLOWED_SPEC_LOCK_KEYS, "spec.lock.json")
    if lock.get("schema_version") != SPEC_LOCK_SCHEMA_VERSION:
        raise RuntimeError(
            f"FAIL_CLOSED: schema_version inválido em spec.lock.json: {lock.get('schema_version')!r}"
        )
    if lock.get("canonical_repository") != manifest.get("canonical_repository"):
        raise RuntimeError(
            f"FAIL_CLOSED: canonical_repository divergente: {lock.get('canonical_repository')!r}"
        )
    if lock.get("canonical_document_path") != manifest.get("document_path"):
        raise RuntimeError(
            f"FAIL_CLOSED: canonical_document_path divergente: {lock.get('canonical_document_path')!r}"
        )
    if lock.get("document_sha256") != manifest.get("document_sha256"):
        raise RuntimeError(
            "FAIL_CLOSED: document_sha256 de spec.lock.json diverge do manifesto canônico "
            f"(lock={lock.get('document_sha256')}, canonico={manifest.get('document_sha256')})"
        )
    expected_aae = manifest["sections"]["AAE-1..AAE-6"]["sha256"]
    if lock.get("aae_section_sha256") != expected_aae:
        raise RuntimeError(
            "FAIL_CLOSED: aae_section_sha256 de spec.lock.json diverge do manifesto canônico "
            f"(lock={lock.get('aae_section_sha256')}, canonico={expected_aae})"
        )

    has_km_path = "kinematic_model_path" in lock
    has_km_sha = "kinematic_model_sha256" in lock
    if has_km_path != has_km_sha:
        raise RuntimeError(
            "FAIL_CLOSED: spec.lock.json deve declarar ambos kinematic_model_path e kinematic_model_sha256"
        )
    if has_km_path and verify_kinematic_model:
        km_rel = lock["kinematic_model_path"]
        km_sha = lock["kinematic_model_sha256"]
        if not isinstance(km_rel, str) or not km_rel.strip():
            raise RuntimeError("FAIL_CLOSED: kinematic_model_path inválido em spec.lock.json")
        if not isinstance(km_sha, str) or len(km_sha) != 64:
            raise RuntimeError("FAIL_CLOSED: kinematic_model_sha256 inválido em spec.lock.json")
        base_root = repo_root if repo_root is not None else REPO_ROOT
        urdf_path = _resolve_test_file(base_root, km_rel, "kinematic_model_33dof")
        verify_kinematic_urdf_33dof(urdf_path, expected_sha256=km_sha, repo_root=base_root)

    return lock


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Valida o manifesto canônico de invariantes humanoides e opcionalmente um spec.lock.json."
    )
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST_PATH)
    parser.add_argument("--spec", type=Path, default=DEFAULT_SPEC_PATH)
    parser.add_argument("--spec-lock", type=Path, default=None)
    parser.add_argument("--repo-root", type=Path, default=REPO_ROOT)
    args = parser.parse_args(argv)

    try:
        manifest = verify_canonical_manifest(args.manifest, args.spec)
        if args.spec_lock is not None:
            validate_traceability_graph(manifest, repo_root=args.repo_root, verify_files=False)
            verify_satellite_spec_lock(
                args.spec_lock,
                manifest,
                repo_root=args.repo_root,
                verify_kinematic_model=True,
            )
            print(
                f"OK: spec.lock.json ({args.spec_lock}) sincronizado com "
                f"{manifest['canonical_repository']}/{manifest['document_path']} "
                f"(sha256={manifest['document_sha256'][:12]})"
            )
        else:
            validated_graph = validate_traceability_graph(
                manifest, repo_root=args.repo_root, verify_files=True
            )
            canonical_lock = args.repo_root / DEFAULT_SPEC_LOCK_RELPATH
            kinematic_suffix = ""
            if canonical_lock.is_file():
                verify_satellite_spec_lock(
                    canonical_lock,
                    manifest,
                    repo_root=args.repo_root,
                    verify_kinematic_model=True,
                )
                kinematic_suffix = ", kinematic_33dof=ok"
            print(
                f"OK: manifesto canônico ({args.manifest}) verificado contra "
                f"{args.spec} (sha256={manifest['document_sha256'][:12]}, "
                f"traceability={len(validated_graph)}/{len(validated_graph)}{kinematic_suffix})"
            )
    except Exception as exc:
        print(str(exc), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
