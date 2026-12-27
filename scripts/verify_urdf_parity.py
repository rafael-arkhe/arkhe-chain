#!/usr/bin/env python3
"""Validador de paridade URDF (33 DOF) usando apenas a biblioteca padrão Python.

Compara o modelo cinemático versionado em `docs/humanoid/models/humanoid_33dof.urdf`
contra o mapa canônico de atuadores exportado em JSON pelo crate Rust
`arkhe-ethercat-types` (`ActuatorMap::humanoid_33dof()`).
"""

from __future__ import annotations

import argparse
import math
import subprocess
import sys
import xml.etree.ElementTree as ET
from collections import deque
from pathlib import Path
from typing import Any

_SCRIPTS_DIR = str(Path(__file__).resolve().parent)
if _SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, _SCRIPTS_DIR)

from verify_federation_contract import loads_strict_json_object  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_URDF_PATH = REPO_ROOT / "docs/humanoid/models/humanoid_33dof.urdf"
EXPECTED_DOF_COUNT = 33
EXPECTED_UPPER_DOF_COUNT = 18
EXPECTED_LOWER_DOF_COUNT = 15
LIMIT_TOLERANCE = 1e-6


def load_actuator_map_from_crate(repo_root: Path = REPO_ROOT) -> dict[str, Any]:
    """Executa o exemplo `export_humanoid_33dof --format json` e retorna o JSON decodificado."""
    cmd = [
        "cargo",
        "run",
        "--quiet",
        "--locked",
        "--manifest-path",
        str(repo_root / "Cargo.toml"),
        "-p",
        "arkhe-ethercat-types",
        "--example",
        "export_humanoid_33dof",
        "--",
        "--format",
        "json",
    ]
    proc = subprocess.run(
        cmd,
        cwd=repo_root,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            "falha ao exportar ActuatorMap JSON via arkhe-ethercat-types "
            f"(exit={proc.returncode}): {proc.stderr.strip()}"
        )
    return loads_strict_json_object(
        proc.stdout,
        context="JSON exportado por arkhe-ethercat-types",
    )


def _parse_float_attr(element: ET.Element, attr: str, context: str) -> float:
    raw = element.attrib.get(attr)
    if raw is None:
        raise ValueError(f"{context}: atributo obrigatório '{attr}' ausente")
    try:
        value = float(raw)
    except ValueError as exc:
        raise ValueError(f"{context}: atributo '{attr}' inválido ({raw!r})") from exc
    if not math.isfinite(value):
        raise ValueError(f"{context}: atributo '{attr}' não finito ({raw!r})")
    return value


def _parse_int_vec3(raw: str | None, context: str) -> list[int]:
    if raw is None:
        raise ValueError(f"{context}: atributo 'xyz' ausente")
    parts = raw.split()
    if len(parts) != 3:
        raise ValueError(f"{context}: vetor xyz deve ter 3 componentes, obtido {raw!r}")
    out: list[int] = []
    for part in parts:
        val = float(part)
        if not math.isfinite(val) or abs(val - round(val)) > 1e-6:
            raise ValueError(f"{context}: eixo inválido ({raw!r})")
        out.append(int(round(val)))
    return out


def verify_urdf_parity(
    urdf_path: Path,
    actuator_map: dict[str, Any],
    tolerance: float = LIMIT_TOLERANCE,
) -> list[str]:
    """Valida o arquivo URDF contra o JSON do `ActuatorMap` e retorna lista de erros."""
    errors: list[str] = []

    if not urdf_path.is_file():
        return [f"arquivo URDF não encontrado: {urdf_path}"]

    try:
        tree = ET.parse(urdf_path)
    except ET.ParseError as exc:
        return [f"XML URDF malformado em {urdf_path}: {exc}"]

    root = tree.getroot()
    if root.tag != "robot":
        return [f"elemento raiz URDF deve ser <robot>, encontrado <{root.tag}>"]

    if not root.attrib.get("name", "").strip():
        errors.append("elemento <robot> sem atributo 'name' válido")

    # Validar estrutura do JSON canônico.
    expected_root_link = actuator_map.get("root_link", "base_link")
    expected_joints = actuator_map.get("joints")
    if not isinstance(expected_joints, list):
        return ["JSON do ActuatorMap não contém lista 'joints'"]

    if len(expected_joints) != EXPECTED_DOF_COUNT:
        errors.append(
            f"ActuatorMap deve conter {EXPECTED_DOF_COUNT} juntas, encontrado {len(expected_joints)}"
        )

    upper_count = sum(1 for j in expected_joints if j.get("group") == "upper_body")
    lower_count = sum(1 for j in expected_joints if j.get("group") == "lower_body")
    if upper_count != EXPECTED_UPPER_DOF_COUNT or lower_count != EXPECTED_LOWER_DOF_COUNT:
        errors.append(
            f"contagem de grupos inválida no ActuatorMap: upper={upper_count}, lower={lower_count}"
        )

    # Coletar links do URDF.
    link_names: list[str] = []
    for link_el in root.findall("link"):
        name = link_el.attrib.get("name", "").strip()
        if not name:
            errors.append("elemento <link> sem atributo 'name'")
            continue
        link_names.append(name)

    link_set = set(link_names)
    if len(link_set) != len(link_names):
        errors.append("existem elementos <link> com nomes duplicados no URDF")

    if expected_root_link not in link_set:
        errors.append(f"link raiz canônico '{expected_root_link}' ausente no URDF")

    # Coletar juntas do URDF.
    urdf_joints: dict[str, ET.Element] = {}
    urdf_joint_order: list[str] = []
    for joint_el in root.findall("joint"):
        jname = joint_el.attrib.get("name", "").strip()
        if not jname:
            errors.append("elemento <joint> sem atributo 'name'")
            continue
        if jname in urdf_joints:
            errors.append(f"junta duplicada no URDF: '{jname}'")
            continue
        urdf_joints[jname] = joint_el
        urdf_joint_order.append(jname)

    if len(urdf_joints) != EXPECTED_DOF_COUNT:
        errors.append(
            f"URDF deve conter exatamente {EXPECTED_DOF_COUNT} juntas, encontrado {len(urdf_joints)}"
        )

    expected_names = [str(j["name"]) for j in expected_joints]
    if urdf_joint_order != expected_names:
        missing = sorted(set(expected_names) - set(urdf_joint_order))
        extra = sorted(set(urdf_joint_order) - set(expected_names))
        if missing:
            errors.append(f"juntas ausentes no URDF: {missing}")
        if extra:
            errors.append(f"juntas extras desconhecidas no URDF: {extra}")
        if not missing and not extra:
            errors.append("ordem das 33 juntas no URDF diverge da ordem canônica do ActuatorMap")

    # Validar topologia da árvore cinemática e limites de cada junta.
    children_by_parent: dict[str, list[str]] = {name: [] for name in link_set}
    parent_count: dict[str, int] = {name: 0 for name in link_set}

    for expected in expected_joints:
        jname = str(expected["name"])
        joint_el = urdf_joints.get(jname)
        if joint_el is None:
            continue

        jtype = joint_el.attrib.get("type")
        if jtype != "revolute":
            errors.append(f"junta '{jname}': tipo esperado 'revolute', encontrado {jtype!r}")

        parent_el = joint_el.find("parent")
        child_el = joint_el.find("child")
        parent_link = parent_el.attrib.get("link") if parent_el is not None else None
        child_link = child_el.attrib.get("link") if child_el is not None else None

        if parent_link != expected.get("parent_link"):
            errors.append(
                f"junta '{jname}': parent link esperado {expected.get('parent_link')!r}, "
                f"encontrado {parent_link!r}"
            )
        if child_link != expected.get("child_link"):
            errors.append(
                f"junta '{jname}': child link esperado {expected.get('child_link')!r}, "
                f"encontrado {child_link!r}"
            )

        if parent_link not in link_set:
            errors.append(f"junta '{jname}': parent link '{parent_link}' não declarado em <link>")
        if child_link not in link_set:
            errors.append(f"junta '{jname}': child link '{child_link}' não declarado em <link>")
        if parent_link in link_set and child_link in link_set:
            children_by_parent[parent_link].append(child_link)
            parent_count[child_link] += 1

        axis_el = joint_el.find("axis")
        if axis_el is None:
            errors.append(f"junta '{jname}': elemento <axis> ausente")
        else:
            try:
                axis_vec = _parse_int_vec3(axis_el.attrib.get("xyz"), f"junta '{jname}' <axis>")
                if axis_vec != expected.get("axis"):
                    errors.append(
                        f"junta '{jname}': eixo esperado {expected.get('axis')}, encontrado {axis_vec}"
                    )
            except ValueError as exc:
                errors.append(str(exc))

        limit_el = joint_el.find("limit")
        if limit_el is None:
            errors.append(f"junta '{jname}': elemento <limit> ausente")
            continue

        expected_limits = expected["limits"]
        checks = (
            ("lower", "min_position_rad"),
            ("upper", "max_position_rad"),
            ("velocity", "max_velocity_rad_s"),
            ("effort", "max_torque_nm"),
        )
        for urdf_attr, json_key in checks:
            try:
                actual_val = _parse_float_attr(limit_el, urdf_attr, f"junta '{jname}' <limit>")
            except ValueError as exc:
                errors.append(str(exc))
                continue
            expected_val = float(expected_limits[json_key])
            if not math.isclose(actual_val, expected_val, rel_tol=0.0, abs_tol=tolerance):
                errors.append(
                    f"junta '{jname}': limite '{urdf_attr}' divergente "
                    f"(urdf={actual_val:.6f}, actuator_map.{json_key}={expected_val:.6f})"
                )

    # Verificar árvore conectada e acíclica a partir de `expected_root_link`.
    if expected_root_link in link_set:
        if parent_count[expected_root_link] != 0:
            errors.append(
                f"link raiz '{expected_root_link}' não pode ter junta pai "
                f"(in-degree={parent_count[expected_root_link]})"
            )
        for link_name, count in parent_count.items():
            if link_name != expected_root_link and count != 1:
                errors.append(
                    f"link '{link_name}' deve ter exatamente 1 junta pai, encontrado {count}"
                )

        visited: set[str] = set()
        queue: deque[str] = deque([expected_root_link])
        while queue:
            current = queue.popleft()
            if current in visited:
                errors.append(f"ciclo detectado na árvore cinemática envolvendo '{current}'")
                continue
            visited.add(current)
            for child in children_by_parent.get(current, []):
                queue.append(child)

        unreachable = sorted(link_set - visited)
        if unreachable:
            errors.append(f"links desconectados da raiz '{expected_root_link}': {unreachable}")

    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verifica paridade entre docs/humanoid/models/humanoid_33dof.urdf e ActuatorMap::humanoid_33dof()."
    )
    parser.add_argument(
        "--urdf",
        type=Path,
        default=DEFAULT_URDF_PATH,
        help="Caminho para o arquivo URDF a validar.",
    )
    parser.add_argument(
        "--actuator-map-json",
        type=Path,
        default=None,
        help="Caminho opcional para JSON pré-exportado do ActuatorMap (padrão: exporta via cargo).",
    )
    args = parser.parse_args(argv)

    try:
        if args.actuator_map_json is not None:
            actuator_map = loads_strict_json_object(
                args.actuator_map_json.read_text(encoding="utf-8"),
                context=f"ActuatorMap JSON ({args.actuator_map_json})",
            )
        else:
            actuator_map = load_actuator_map_from_crate(REPO_ROOT)
    except ValueError as exc:
        message = str(exc)
        if not message.startswith("FAIL_CLOSED:"):
            message = f"FAIL_CLOSED: {message}"
        print(message, file=sys.stderr)
        return 1

    errors = verify_urdf_parity(args.urdf, actuator_map)
    if errors:
        for err in errors:
            print(f"FAIL_CLOSED: {err}", file=sys.stderr)
        return 1

    print(
        f"OK: paridade URDF 33 DOF verificada ({args.urdf.relative_to(REPO_ROOT) if args.urdf.is_relative_to(REPO_ROOT) else args.urdf})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
