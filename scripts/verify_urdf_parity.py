#!/usr/bin/env python3
"""Validador de paridade URDF/MJCF (33 DOF) usando apenas a biblioteca padrão Python.

Compara o modelo cinemático canônico versionado em `docs/humanoid/models/humanoid_33dof.urdf`
contra o mapa canônico de atuadores exportado em JSON pelo crate Rust
`arkhe-ethercat-types` (`ActuatorMap::humanoid_33dof()`) e contra as massas,
inércias diagonais e topologia de `docs/humanoid/models/humanoid_33dof.mjcf`.
"""

from __future__ import annotations

import argparse
import math
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

_SCRIPTS_DIR = str(Path(__file__).resolve().parent)
if _SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, _SCRIPTS_DIR)

from verify_federation_contract import loads_strict_json_object  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_URDF_PATH = REPO_ROOT / "docs/humanoid/models/humanoid_33dof.urdf"
DEFAULT_MJCF_PATH = REPO_ROOT / "docs/humanoid/models/humanoid_33dof.mjcf"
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


def _parse_float_vec3(raw: str | None, context: str) -> list[float]:
    if raw is None:
        raise ValueError(f"{context}: atributo vetorial ausente")
    parts = raw.split()
    if len(parts) != 3:
        raise ValueError(f"{context}: vetor deve ter 3 componentes, obtido {raw!r}")
    out: list[float] = []
    for part in parts:
        try:
            val = float(part)
        except ValueError as exc:
            raise ValueError(f"{context}: componente inválido ({raw!r})") from exc
        if not math.isfinite(val):
            raise ValueError(f"{context}: componente não finito ({raw!r})")
        out.append(val)
    return out


def verify_urdf_mjcf_inertial_parity(
    urdf_path: Path,
    mjcf_path: Path,
    tolerance: float = LIMIT_TOLERANCE,
) -> list[str]:
    """Valida paridade fail-closed de massa, inércia diagonal e topologia entre URDF e MJCF."""
    errors: list[str] = []

    if not urdf_path.is_file():
        return [f"arquivo URDF não encontrado: {urdf_path}"]
    if not mjcf_path.is_file():
        return [f"arquivo MJCF não encontrado: {mjcf_path}"]

    try:
        urdf_root = ET.parse(urdf_path).getroot()
    except ET.ParseError as exc:
        return [f"XML URDF malformado em {urdf_path}: {exc}"]

    try:
        mjcf_root = ET.parse(mjcf_path).getroot()
    except ET.ParseError as exc:
        return [f"XML MJCF malformado em {mjcf_path}: {exc}"]

    if mjcf_root.tag != "mujoco":
        return [f"elemento raiz MJCF deve ser <mujoco>, encontrado <{mjcf_root.tag}>"]

    urdf_inertials: dict[str, tuple[float, list[float]]] = {}
    for link_el in urdf_root.findall("link"):
        lname = link_el.attrib.get("name", "").strip()
        if not lname:
            continue
        inertial_el = link_el.find("inertial")
        if inertial_el is None:
            errors.append(f"URDF link '{lname}': elemento <inertial> ausente")
            continue
        mass_el = inertial_el.find("mass")
        inertia_el = inertial_el.find("inertia")
        if mass_el is None or inertia_el is None:
            errors.append(f"URDF link '{lname}': <mass> ou <inertia> ausente")
            continue
        try:
            mass = _parse_float_attr(mass_el, "value", f"URDF link '{lname}' <mass>")
            ixx = _parse_float_attr(inertia_el, "ixx", f"URDF link '{lname}' <inertia>")
            iyy = _parse_float_attr(inertia_el, "iyy", f"URDF link '{lname}' <inertia>")
            izz = _parse_float_attr(inertia_el, "izz", f"URDF link '{lname}' <inertia>")
        except ValueError as exc:
            errors.append(str(exc))
            continue
        if mass <= 0.0 or ixx <= 0.0 or iyy <= 0.0 or izz <= 0.0:
            errors.append(
                f"URDF link '{lname}': massa e inércia diagonal devem ser > 0 "
                f"(mass={mass}, diag=[{ixx}, {iyy}, {izz}])"
            )
        urdf_inertials[lname] = (mass, [ixx, iyy, izz])

    urdf_topo: dict[str, tuple[str, str]] = {}
    for joint_el in urdf_root.findall("joint"):
        jname = joint_el.attrib.get("name", "").strip()
        parent_el = joint_el.find("parent")
        child_el = joint_el.find("child")
        if jname and parent_el is not None and child_el is not None:
            urdf_topo[jname] = (
                parent_el.attrib.get("link", ""),
                child_el.attrib.get("link", ""),
            )

    worldbody = mjcf_root.find("worldbody")
    if worldbody is None:
        return errors + ["elemento <worldbody> ausente no MJCF"]

    mjcf_inertials: dict[str, tuple[float, list[float]]] = {}
    mjcf_topo: dict[str, tuple[str, str]] = {}

    def _walk_body(body_el: ET.Element, parent_name: str | None) -> None:
        bname = body_el.attrib.get("name", "").strip()
        if not bname:
            errors.append("MJCF elemento <body> sem atributo 'name'")
            return
        if bname in mjcf_inertials:
            errors.append(f"MJCF corpo duplicado: '{bname}'")
        inertial_el = body_el.find("inertial")
        if inertial_el is None:
            errors.append(f"MJCF corpo '{bname}': elemento <inertial> ausente")
        else:
            try:
                mass = _parse_float_attr(inertial_el, "mass", f"MJCF body '{bname}' <inertial>")
                if "diaginertia" in inertial_el.attrib:
                    diag = _parse_float_vec3(
                        inertial_el.attrib.get("diaginertia"),
                        f"MJCF body '{bname}' <inertial/@diaginertia>",
                    )
                elif "fullinertia" in inertial_el.attrib:
                    raw_full = (inertial_el.attrib.get("fullinertia") or "").strip().split()
                    if len(raw_full) != 6:
                        raise ValueError(
                            f"MJCF body '{bname}' <inertial/@fullinertia>: esperado vetor de 6 floats, obtido {raw_full!r}"
                        )
                    full_vals = tuple(float(tok) for tok in raw_full)
                    if any(not math.isfinite(v) for v in full_vals):
                        raise ValueError(
                            f"MJCF body '{bname}' <inertial/@fullinertia>: valor não finito em {raw_full!r}"
                        )
                    diag = (full_vals[0], full_vals[1], full_vals[2])
                else:
                    raise ValueError(
                        f"MJCF body '{bname}' <inertial>: atributo obrigatório 'diaginertia' ou 'fullinertia' ausente"
                    )
                if mass <= 0.0 or any(v <= 0.0 for v in diag):
                    errors.append(
                        f"MJCF corpo '{bname}': massa e inércia diagonal devem ser > 0 "
                        f"(mass={mass}, diag={diag})"
                    )
                mjcf_inertials[bname] = (mass, diag)
            except ValueError as exc:
                errors.append(str(exc))
        for joint_el in body_el.findall("joint"):
            jname = joint_el.attrib.get("name", "").strip()
            if jname and parent_name is not None:
                mjcf_topo[jname] = (parent_name, bname)
        for child_body in body_el.findall("body"):
            _walk_body(child_body, bname)

    for top_body in worldbody.findall("body"):
        _walk_body(top_body, None)

    for lname, (u_mass, u_diag) in urdf_inertials.items():
        mjcf_entry = mjcf_inertials.get(lname)
        if mjcf_entry is None:
            errors.append(f"link '{lname}' presente no URDF mas ausente no MJCF")
            continue
        m_mass, m_diag = mjcf_entry
        if not math.isclose(u_mass, m_mass, rel_tol=0.0, abs_tol=tolerance):
            errors.append(
                f"link '{lname}': massa divergente entre URDF ({u_mass:.6f}) e MJCF ({m_mass:.6f})"
            )
        for axis_name, u_val, m_val in zip(("ixx", "iyy", "izz"), u_diag, m_diag, strict=True):
            if not math.isclose(u_val, m_val, rel_tol=0.0, abs_tol=tolerance):
                errors.append(
                    f"link '{lname}': inércia '{axis_name}' divergente entre "
                    f"URDF ({u_val:.8f}) e MJCF ({m_val:.8f})"
                )

    extra_mjcf_links = sorted(set(mjcf_inertials) - set(urdf_inertials))
    if extra_mjcf_links:
        errors.append(f"corpos extras presentes no MJCF ausentes no URDF: {extra_mjcf_links}")

    for jname, (u_parent, u_child) in urdf_topo.items():
        m_edge = mjcf_topo.get(jname)
        if m_edge is None:
            errors.append(f"junta '{jname}' ausente no MJCF")
            continue
        if m_edge != (u_parent, u_child):
            errors.append(
                f"junta '{jname}': topologia divergente URDF ({u_parent} -> {u_child}) "
                f"!= MJCF ({m_edge[0]} -> {m_edge[1]})"
            )

    return errors


def verify_urdf_parity(
    urdf_path: Path,
    actuator_map: dict[str, Any],
    tolerance: float = LIMIT_TOLERANCE,
    mjcf_path: Path | None = None,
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

    # Verificar árvore conectada e acíclica a partir de `expected_root_link` em O(V + E) via DFS indexado.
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

        unique_links = list(dict.fromkeys(link_names))
        link_to_idx = {name: i for i, name in enumerate(unique_links)}
        adj: list[list[int]] = [[] for _ in unique_links]
        for parent_name, child_names in children_by_parent.items():
            p_idx = link_to_idx[parent_name]
            for child_name in child_names:
                adj[p_idx].append(link_to_idx[child_name])

        root_idx = link_to_idx[expected_root_link]
        color = [0] * len(unique_links)
        color[root_idx] = 1
        stack: list[tuple[int, int]] = [(root_idx, 0)]
        visited_count = 1
        while stack:
            node, edge_idx = stack.pop()
            if edge_idx < len(adj[node]):
                child_idx = adj[node][edge_idx]
                stack.append((node, edge_idx + 1))
                if color[child_idx] == 0:
                    color[child_idx] = 1
                    visited_count += 1
                    stack.append((child_idx, 0))
                else:
                    errors.append(
                        f"ciclo detectado na árvore cinemática envolvendo '{unique_links[child_idx]}'"
                    )
            else:
                color[node] = 2

        if visited_count != len(unique_links):
            unreachable = sorted(unique_links[i] for i, state in enumerate(color) if state == 0)
            errors.append(f"links desconectados da raiz '{expected_root_link}': {unreachable}")

    if mjcf_path is not None:
        errors.extend(verify_urdf_mjcf_inertial_parity(urdf_path, mjcf_path, tolerance=tolerance))

    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Verifica paridade entre docs/humanoid/models/humanoid_33dof.urdf, "
            "docs/humanoid/models/humanoid_33dof.mjcf e ActuatorMap::humanoid_33dof()."
        )
    )
    parser.add_argument(
        "--urdf",
        type=Path,
        default=DEFAULT_URDF_PATH,
        help="Caminho para o arquivo URDF a validar.",
    )
    parser.add_argument(
        "--mjcf",
        type=Path,
        default=DEFAULT_MJCF_PATH,
        help="Caminho para o arquivo MJCF a validar quanto à paridade de massa/inércia.",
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

    errors = verify_urdf_parity(args.urdf, actuator_map, mjcf_path=args.mjcf)
    if errors:
        for err in errors:
            print(f"FAIL_CLOSED: {err}", file=sys.stderr)
        return 1

    print(
        f"OK: paridade URDF/MJCF 33 DOF verificada ({args.urdf.relative_to(REPO_ROOT) if args.urdf.is_relative_to(REPO_ROOT) else args.urdf})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
