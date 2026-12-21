#!/usr/bin/env python3
"""Validador fail-closed contra exposição indevida de portas sensíveis.

Verifica manifestos Docker Compose e Kubernetes/Helm contra exposição de portas
sensíveis (bancos de dados, administração e red-flags) em interfaces públicas
(`0.0.0.0`, `::`, `*`, bind implícito, `hostPort`, `hostNetwork: true` ou
`Service` `LoadBalancer`/`NodePort`).

Funciona com `PyYAML` quando instalado e inclui fallback em stdlib Python para
ambientes mínimos sem dependências externas.
"""

from __future__ import annotations

import argparse
import copy
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

try:
    import yaml as _pyyaml  # type: ignore[import-untyped]
except ModuleNotFoundError:  # pragma: no cover - exercitado em ambientes sem PyYAML
    _pyyaml = None

SENSITIVE_PORTS: dict[int, str] = {
    23: "Telnet",
    445: "SMB",
    3389: "RDP",
    6379: "Redis",
    5432: "PostgreSQL",
    3306: "MySQL",
    27017: "MongoDB",
    2375: "Docker API",
    6443: "Kubernetes API",
    10250: "Kubelet",
}

LOOPBACK_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "::1", "[::1]"})

PUBLIC_K8S_SERVICE_TYPES: frozenset[str] = frozenset({"loadbalancer", "nodeport"})

K8S_WORKLOAD_KINDS: frozenset[str] = frozenset(
    {
        "Deployment",
        "StatefulSet",
        "DaemonSet",
        "Pod",
        "Job",
        "CronJob",
        "ReplicaSet",
    }
)

K8S_RELEVANT_KINDS: frozenset[str] = K8S_WORKLOAD_KINDS | {"Service"}

MANDATORY_TARGETS: tuple[str, ...] = (
    "docker-compose.yml",
    "ops/jobplan/docker-compose.yml",
    "ops/multicloud/charts/arkhe-service",
)

IGNORED_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".venv",
        "__pycache__",
        "node_modules",
        "target",
        "vendor",
        "dist",
        "build",
    }
)

COMPOSE_FILENAME_RE = re.compile(r"^(?:docker-compose|compose)(?:[._-].*)?\.ya?ml$", re.IGNORECASE)
ENV_VAR_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?:(:?[-?+])([^}]*))?\}")
HELM_VALUES_EXPR_RE = re.compile(r"\{\{-?\s*\.Values\.([A-Za-z0-9_.-]+)(?:\s*\|\s*[^}]*)?\s*-?\}\}")
HELM_CONTROL_LINE_RE = re.compile(
    r"^\s*\{\{-?\s*(?:if|else|end|with|range|define|template|include|\$|fail|required)\b.*\}\}\s*$"
)
HELM_ANY_EXPR_RE = re.compile(r"\{\{.*?\}\}")


@dataclass(frozen=True)
class Violation:
    file: str
    resource: str
    port: str
    reason: str

    def format(self) -> str:
        return f"{self.file} | recurso={self.resource} | porta={self.port} | {self.reason}"


# ---------------------------------------------------------------------------
# Parser YAML em stdlib Python (fallback quando PyYAML não está instalado)
# ---------------------------------------------------------------------------


def _strip_yaml_comment(line: str) -> str:
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_double:
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
            continue
        if ch == '"' and not in_single:
            in_double = not in_double
            continue
        if ch == "#" and not in_single and not in_double:
            if idx == 0 or line[idx - 1].isspace():
                return line[:idx].rstrip()
    return line.rstrip()


def _split_top_level(text: str, sep: str) -> list[str]:
    parts: list[str] = []
    buf: list[str] = []
    depth_sq = 0
    depth_cu = 0
    in_single = False
    in_double = False
    escaped = False
    for ch in text:
        if escaped:
            buf.append(ch)
            escaped = False
            continue
        if ch == "\\" and in_double:
            buf.append(ch)
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
            buf.append(ch)
            continue
        if ch == '"' and not in_single:
            in_double = not in_double
            buf.append(ch)
            continue
        if not in_single and not in_double:
            if ch == "[":
                depth_sq += 1
            elif ch == "]":
                depth_sq = max(0, depth_sq - 1)
            elif ch == "{":
                depth_cu += 1
            elif ch == "}":
                depth_cu = max(0, depth_cu - 1)
            elif ch == sep and depth_sq == 0 and depth_cu == 0:
                parts.append("".join(buf).strip())
                buf = []
                continue
        buf.append(ch)
    tail = "".join(buf).strip()
    if tail or parts:
        parts.append(tail)
    return parts


def _find_mapping_colon(text: str) -> int:
    in_single = False
    in_double = False
    escaped = False
    depth_sq = 0
    depth_cu = 0
    for idx, ch in enumerate(text):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_double:
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
            continue
        if ch == '"' and not in_single:
            in_double = not in_double
            continue
        if not in_single and not in_double:
            if ch == "[":
                depth_sq += 1
            elif ch == "]":
                depth_sq = max(0, depth_sq - 1)
            elif ch == "{":
                depth_cu += 1
            elif ch == "}":
                depth_cu = max(0, depth_cu - 1)
            elif ch == ":" and depth_sq == 0 and depth_cu == 0:
                if idx + 1 == len(text) or text[idx + 1].isspace():
                    return idx
    return -1


def _parse_scalar(raw: str) -> Any:
    val = raw.strip()
    if not val or val in {"null", "Null", "NULL", "~"}:
        return None
    if val.startswith("[") and val.endswith("]"):
        inner = val[1:-1].strip()
        if not inner:
            return []
        return [_parse_scalar(item) for item in _split_top_level(inner, ",") if item != ""]
    if val.startswith("{") and val.endswith("}"):
        inner = val[1:-1].strip()
        if not inner:
            return {}
        result: dict[str, Any] = {}
        for item in _split_top_level(inner, ","):
            if not item:
                continue
            colon = _find_mapping_colon(item)
            if colon == -1:
                continue
            k = str(_parse_scalar(item[:colon].strip()))
            v = _parse_scalar(item[colon + 1 :].strip())
            result[k] = v
        return result
    if (val.startswith('"') and val.endswith('"')) or (val.startswith("'") and val.endswith("'")):
        return val[1:-1]
    low = val.lower()
    if low == "true":
        return True
    if low == "false":
        return False
    if re.fullmatch(r"-?[0-9]+", val):
        try:
            return int(val)
        except ValueError:
            return val
    return val


def _stdlib_parse_yaml_doc(text: str) -> Any:
    raw_lines = text.splitlines()
    lines: list[tuple[int, str]] = []
    idx = 0
    while idx < len(raw_lines):
        raw = raw_lines[idx]
        cleaned = _strip_yaml_comment(raw)
        if not cleaned.strip():
            idx += 1
            continue
        indent = len(cleaned) - len(cleaned.lstrip(" "))
        stripped = cleaned.strip()
        # Ignora blocos escalares literais/dobrados (|, >, |-, >-) mantendo marcador simples
        if re.search(r":\s*[|>][+-]?\s*$", stripped) or stripped in {"|-", ">-", "|", ">"}:
            lines.append((indent, stripped))
            idx += 1
            while idx < len(raw_lines):
                nxt = raw_lines[idx]
                if not nxt.strip():
                    idx += 1
                    continue
                nxt_indent = len(nxt) - len(nxt.lstrip(" "))
                if nxt_indent <= indent:
                    break
                idx += 1
            continue
        lines.append((indent, stripped))
        idx += 1

    if not lines:
        return None

    def parse_block(pos: int, min_indent: int) -> tuple[Any, int]:
        if pos >= len(lines):
            return None, pos
        cur_indent, cur_text = lines[pos]
        if cur_indent < min_indent:
            return None, pos

        if cur_text == "-" or cur_text.startswith("- "):
            seq: list[Any] = []
            while pos < len(lines):
                ind, txt = lines[pos]
                if ind != cur_indent or not (txt == "-" or txt.startswith("- ")):
                    break
                rest = txt[1:].strip()
                pos += 1
                if not rest:
                    if pos < len(lines) and lines[pos][0] > cur_indent:
                        item, pos = parse_block(pos, cur_indent + 1)
                        seq.append(item)
                    else:
                        seq.append(None)
                else:
                    colon = _find_mapping_colon(rest)
                    if colon != -1 and not (rest.startswith("{") or rest.startswith("[")):
                        item_map: dict[str, Any] = {}
                        key = str(_parse_scalar(rest[:colon].strip()))
                        val_str = rest[colon + 1 :].strip()
                        if val_str and val_str not in {"|", ">", "|-", ">-"}:
                            item_map[key] = _parse_scalar(val_str)
                        elif pos < len(lines) and lines[pos][0] > cur_indent + 1:
                            val, pos = parse_block(pos, cur_indent + 2)
                            item_map[key] = val
                        else:
                            item_map[key] = ""
                        # Demais chaves alinhadas ao mesmo item de lista
                        while pos < len(lines) and lines[pos][0] > cur_indent:
                            sub_ind = lines[pos][0]
                            sub_txt = lines[pos][1]
                            sub_colon = _find_mapping_colon(sub_txt)
                            if sub_colon == -1:
                                break
                            sub_key = str(_parse_scalar(sub_txt[:sub_colon].strip()))
                            sub_val_str = sub_txt[sub_colon + 1 :].strip()
                            pos += 1
                            if sub_val_str and sub_val_str not in {"|", ">", "|-", ">-"}:
                                item_map[sub_key] = _parse_scalar(sub_val_str)
                            elif pos < len(lines) and lines[pos][0] > sub_ind:
                                sub_val, pos = parse_block(pos, sub_ind + 1)
                                item_map[sub_key] = sub_val
                            else:
                                item_map[sub_key] = None
                        seq.append(item_map)
                    else:
                        seq.append(_parse_scalar(rest))
            return seq, pos

        mapping: dict[str, Any] = {}
        while pos < len(lines):
            ind, txt = lines[pos]
            if ind < cur_indent:
                break
            if ind > cur_indent:
                # Linha inesperadamente mais indentada; avança sem travar
                pos += 1
                continue
            if txt == "-" or txt.startswith("- "):
                break
            colon = _find_mapping_colon(txt)
            if colon == -1:
                pos += 1
                continue
            key = str(_parse_scalar(txt[:colon].strip()))
            val_str = txt[colon + 1 :].strip()
            pos += 1
            if val_str and val_str not in {"|", ">", "|-", ">-"}:
                mapping[key] = _parse_scalar(val_str)
            elif val_str in {"|", ">", "|-", ">-"}:
                mapping[key] = ""
            elif pos < len(lines) and lines[pos][0] > cur_indent:
                val, pos = parse_block(pos, cur_indent + 1)
                mapping[key] = val
            else:
                mapping[key] = None
        return mapping, pos

    parsed, _ = parse_block(0, lines[0][0])
    return parsed


def load_yaml_documents(text: str, *, force_stdlib: bool = False) -> list[Any]:
    """Carrega um ou mais documentos YAML usando PyYAML ou fallback stdlib."""
    if _pyyaml is not None and not force_stdlib:
        try:
            docs = list(_pyyaml.safe_load_all(text))
            return [doc for doc in docs if doc is not None]
        except Exception:
            # Em templates sanitizados ou YAML parcial, tenta o fallback stdlib
            pass

    docs: list[Any] = []
    chunks = re.split(r"(?m)^---\s*$", text)
    for chunk in chunks:
        if not chunk.strip():
            continue
        parsed = _stdlib_parse_yaml_doc(chunk)
        if parsed is not None:
            docs.append(parsed)
    return docs


# ---------------------------------------------------------------------------
# Utilitários de parsing de portas e Docker Compose
# ---------------------------------------------------------------------------


def _resolve_env_defaults(raw: str) -> str:
    """Resolve expressões `${VAR:-default}` / `${VAR-default}` para seu valor padrão."""

    def repl(match: re.Match[str]) -> str:
        op = match.group(2)
        default = match.group(3)
        if op in {":-", "-"} and default is not None:
            return default
        # Sem default conhecido: preserva marcador simbólico (fail-closed)
        return match.group(0)

    return ENV_VAR_RE.sub(repl, raw)


def _split_compose_port_spec(spec: str) -> list[str]:
    """Divide uma especificação curta de porta do Compose por `:`, preservando `[...]` e `${...}`."""
    parts: list[str] = []
    buf: list[str] = []
    in_brackets = False
    brace_depth = 0
    idx = 0
    while idx < len(spec):
        ch = spec[idx]
        if ch == "[" and brace_depth == 0:
            in_brackets = True
            buf.append(ch)
        elif ch == "]" and brace_depth == 0:
            in_brackets = False
            buf.append(ch)
        elif ch == "$" and idx + 1 < len(spec) and spec[idx + 1] == "{":
            brace_depth += 1
            buf.append("${")
            idx += 2
            continue
        elif ch == "}" and brace_depth > 0:
            brace_depth -= 1
            buf.append(ch)
        elif ch == ":" and not in_brackets and brace_depth == 0:
            parts.append("".join(buf))
            buf = []
        else:
            buf.append(ch)
        idx += 1
    parts.append("".join(buf))
    return parts


def _extract_ports_from_token(token: Any) -> list[int]:
    """Extrai portas numéricas (incluindo faixas `start-end`) de um token de porta."""
    if token is None or isinstance(token, bool):
        return []
    if isinstance(token, int):
        return [token]
    text = _resolve_env_defaults(str(token).strip())
    # Remove sufixo de protocolo (/tcp, /udp, /sctp)
    text = text.split("/", 1)[0].strip()
    if not text:
        return []
    if re.fullmatch(r"[0-9]+", text):
        return [int(text)]
    range_match = re.fullmatch(r"([0-9]+)-([0-9]+)", text)
    if range_match:
        start, end = int(range_match.group(1)), int(range_match.group(2))
        if start <= end and (end - start) <= 65535:
            # Retorna as portas sensíveis contidas na faixa (ou extremos se nenhuma)
            hits = [p for p in SENSITIVE_PORTS if start <= p <= end]
            return hits if hits else [start, end]
    return []


def _is_loopback_host(host_ip: str | None) -> bool:
    if host_ip is None:
        return False
    resolved = _resolve_env_defaults(host_ip.strip()).strip().lower()
    return resolved in LOOPBACK_HOSTS


def _describe_host(host_ip: str | None) -> str:
    if host_ip is None or not host_ip.strip():
        return "0.0.0.0 (implícito/omitido)"
    resolved = _resolve_env_defaults(host_ip.strip())
    if resolved in {"0.0.0.0", "::", "[::]", "*"}:
        return f"{resolved} (wildcard)"
    return resolved


def parse_compose_port_entry(entry: Any) -> tuple[str | None, list[int], list[int]]:
    """Retorna `(host_ip, published_ports, target_ports)` para um item de `ports:` do Compose."""
    if isinstance(entry, dict):
        raw_host = entry.get("host_ip")
        host_ip = str(raw_host).strip() if raw_host is not None and str(raw_host).strip() else None
        published = _extract_ports_from_token(entry.get("published"))
        target = _extract_ports_from_token(entry.get("target"))
        return host_ip, published, target

    if isinstance(entry, int):
        return None, [], [entry]

    spec = str(entry).strip()
    if not spec:
        return None, [], []

    parts = _split_compose_port_spec(spec)
    if len(parts) == 1:
        return None, [], _extract_ports_from_token(parts[0])
    if len(parts) == 2:
        return None, _extract_ports_from_token(parts[0]), _extract_ports_from_token(parts[1])
    if len(parts) >= 3:
        host_ip = ":".join(parts[:-2]).strip() or None
        return (
            host_ip,
            _extract_ports_from_token(parts[-2]),
            _extract_ports_from_token(parts[-1]),
        )
    return None, [], []


def validate_compose_file(
    path: Path, rel_path: str, *, force_stdlib: bool = False
) -> list[Violation]:
    violations: list[Violation] = []
    text = path.read_text(encoding="utf-8")
    docs = load_yaml_documents(text, force_stdlib=force_stdlib)
    for doc in docs:
        if not isinstance(doc, dict):
            continue
        services = doc.get("services")
        if not isinstance(services, dict):
            continue
        for service_name, svc_cfg in services.items():
            if not isinstance(svc_cfg, dict):
                continue
            ports = svc_cfg.get("ports")
            if not isinstance(ports, list):
                continue
            for entry in ports:
                host_ip, published_ports, target_ports = parse_compose_port_entry(entry)
                if _is_loopback_host(host_ip):
                    continue
                sensitive_hits = sorted(
                    {p for p in (*published_ports, *target_ports) if p in SENSITIVE_PORTS}
                )
                for port in sensitive_hits:
                    label = SENSITIVE_PORTS[port]
                    host_desc = _describe_host(host_ip)
                    violations.append(
                        Violation(
                            file=rel_path,
                            resource=f"compose.service/{service_name}",
                            port=f"{port} ({label})",
                            reason=(
                                f"Exposição de porta sensível em Docker Compose fora de loopback "
                                f"(host={host_desc}, mapeamento={entry!r}); restrinja a 127.0.0.1/::1 "
                                f"ou use apenas 'expose:' em rede interna."
                            ),
                        )
                    )
    return violations


# ---------------------------------------------------------------------------
# Validação de Kubernetes e Helm
# ---------------------------------------------------------------------------


def _deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    merged = copy.deepcopy(base)
    for key, val in override.items():
        if isinstance(val, dict) and isinstance(merged.get(key), dict):
            merged[key] = _deep_merge(merged[key], val)
        else:
            merged[key] = copy.deepcopy(val)
    return merged


def _lookup_dotted(data: dict[str, Any], dotted_path: str) -> Any:
    cur: Any = data
    for part in dotted_path.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return None
    return cur


def _extract_pod_spec(doc: dict[str, Any]) -> dict[str, Any] | None:
    kind = str(doc.get("kind", ""))
    spec = doc.get("spec")
    if not isinstance(spec, dict):
        return None
    if kind == "Pod":
        return spec
    if kind == "CronJob":
        jt = spec.get("jobTemplate")
        if isinstance(jt, dict):
            jt_spec = jt.get("spec")
            if isinstance(jt_spec, dict):
                tpl = jt_spec.get("template")
                if isinstance(tpl, dict) and isinstance(tpl.get("spec"), dict):
                    return tpl["spec"]
        return None
    tpl = spec.get("template")
    if isinstance(tpl, dict) and isinstance(tpl.get("spec"), dict):
        return tpl["spec"]
    return None


def _collect_named_container_ports(docs: list[Any]) -> dict[str, set[int]]:
    named: dict[str, set[int]] = {}
    for doc in docs:
        if not isinstance(doc, dict) or str(doc.get("kind", "")) not in K8S_WORKLOAD_KINDS:
            continue
        pod_spec = _extract_pod_spec(doc)
        if not isinstance(pod_spec, dict):
            continue
        for key in ("containers", "initContainers", "ephemeralContainers"):
            containers = pod_spec.get(key)
            if not isinstance(containers, list):
                continue
            for container in containers:
                if not isinstance(container, dict):
                    continue
                ports = container.get("ports")
                if not isinstance(ports, list):
                    continue
                for p in ports:
                    if not isinstance(p, dict):
                        continue
                    pname = p.get("name")
                    cports = _extract_ports_from_token(p.get("containerPort"))
                    if isinstance(pname, str) and pname and cports:
                        named.setdefault(pname, set()).update(cports)
    return named


def validate_k8s_documents(
    docs: list[Any],
    rel_path: str,
    *,
    named_ports: dict[str, set[int]] | None = None,
) -> list[Violation]:
    violations: list[Violation] = []
    port_name_map = dict(named_ports or {})
    for name, ports in _collect_named_container_ports(docs).items():
        port_name_map.setdefault(name, set()).update(ports)

    for doc in docs:
        if not isinstance(doc, dict):
            continue
        kind = str(doc.get("kind", ""))
        if not kind:
            continue
        metadata = doc.get("metadata")
        res_name = (
            str(metadata.get("name", "<unnamed>")) if isinstance(metadata, dict) else "<unnamed>"
        )
        resource_id = f"k8s.{kind}/{res_name}"

        if kind in K8S_WORKLOAD_KINDS:
            pod_spec = _extract_pod_spec(doc)
            if isinstance(pod_spec, dict):
                if pod_spec.get("hostNetwork") is True:
                    violations.append(
                        Violation(
                            file=rel_path,
                            resource=resource_id,
                            port="hostNetwork",
                            reason=(
                                "Uso de 'hostNetwork: true' proibido (fail-closed): expõe "
                                "interfaces e portas do pod diretamente na rede do nó."
                            ),
                        )
                    )
                for key in ("containers", "initContainers", "ephemeralContainers"):
                    containers = pod_spec.get(key)
                    if not isinstance(containers, list):
                        continue
                    for container in containers:
                        if not isinstance(container, dict):
                            continue
                        cname = str(container.get("name", "<container>"))
                        cports = container.get("ports")
                        if not isinstance(cports, list):
                            continue
                        for port_def in cports:
                            if not isinstance(port_def, dict):
                                continue
                            raw_host_port = port_def.get("hostPort")
                            if raw_host_port is None or raw_host_port == "" or raw_host_port == 0:
                                continue
                            extracted = _extract_ports_from_token(raw_host_port)
                            if extracted:
                                for hp in extracted:
                                    label = SENSITIVE_PORTS.get(hp, "hostPort não autorizado")
                                    violations.append(
                                        Violation(
                                            file=rel_path,
                                            resource=f"{resource_id} (container={cname})",
                                            port=f"{hp} ({label})",
                                            reason=(
                                                f"Uso de 'hostPort: {hp}' proibido em manifesto "
                                                f"Kubernetes (expõe porta diretamente no nó)."
                                            ),
                                        )
                                    )
                            else:
                                violations.append(
                                    Violation(
                                        file=rel_path,
                                        resource=f"{resource_id} (container={cname})",
                                        port=str(raw_host_port),
                                        reason=(
                                            f"Uso de 'hostPort: {raw_host_port}' não autorizado em "
                                            f"manifesto Kubernetes."
                                        ),
                                    )
                                )

        if kind == "Service":
            spec = doc.get("spec")
            if not isinstance(spec, dict):
                continue
            svc_type = str(spec.get("type", "ClusterIP")).strip()
            if svc_type.lower() not in PUBLIC_K8S_SERVICE_TYPES:
                continue
            ports = spec.get("ports")
            if not isinstance(ports, list):
                continue
            for port_def in ports:
                if not isinstance(port_def, dict):
                    continue
                candidate_ports: set[int] = set()
                for field in ("port", "targetPort", "nodePort"):
                    val = port_def.get(field)
                    candidate_ports.update(_extract_ports_from_token(val))
                    if field == "targetPort" and isinstance(val, str) and val in port_name_map:
                        candidate_ports.update(port_name_map[val])
                for port in sorted(p for p in candidate_ports if p in SENSITIVE_PORTS):
                    label = SENSITIVE_PORTS[port]
                    violations.append(
                        Violation(
                            file=rel_path,
                            resource=resource_id,
                            port=f"{port} ({label})",
                            reason=(
                                f"Service Kubernetes do tipo '{svc_type}' expõe porta sensível "
                                f"{port} ({label}); utilize ClusterIP interno."
                            ),
                        )
                    )
    return violations


def _sanitize_helm_template(text: str, values: dict[str, Any]) -> str:
    """Substitui referências `.Values.*` conhecidas e remove diretivas Go-template para parsing YAML."""

    def replace_values(match: re.Match[str]) -> str:
        dotted = match.group(1)
        resolved = _lookup_dotted(values, dotted)
        if resolved is None:
            return "__HELM_EXPR__"
        if isinstance(resolved, bool):
            return "true" if resolved else "false"
        if isinstance(resolved, (int, float)):
            return str(resolved)
        if isinstance(resolved, str):
            return f'"{resolved}"' if resolved else '""'
        return "__HELM_EXPR__"

    sanitized_lines: list[str] = []
    for raw_line in text.splitlines():
        if HELM_CONTROL_LINE_RE.match(raw_line):
            continue
        line = HELM_VALUES_EXPR_RE.sub(replace_values, raw_line)
        # Substitui quaisquer expressões Go-template restantes por token seguro
        line = HELM_ANY_EXPR_RE.sub("__HELM_EXPR__", line)
        sanitized_lines.append(line)
    return "\n".join(sanitized_lines)


def _scan_raw_helm_red_flags(text: str, rel_path: str) -> list[Violation]:
    """Rede de segurança lexical em templates Helm contra hostNetwork/hostPort."""
    violations: list[Violation] = []
    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        stripped = _strip_yaml_comment(raw_line).strip()
        if not stripped:
            continue
        if re.search(r"\bhostNetwork\s*:\s*true\b", stripped, re.IGNORECASE):
            violations.append(
                Violation(
                    file=rel_path,
                    resource=f"helm.template:L{lineno}",
                    port="hostNetwork",
                    reason="Template Helm declara 'hostNetwork: true' (proibido, fail-closed).",
                )
            )
        hp_match = re.search(r"\bhostPort\s*:\s*([^,}\s#]+)", stripped)
        if hp_match:
            raw_val = hp_match.group(1).strip("\"'")
            if raw_val not in {"0", "null", "false", ""}:
                ports = _extract_ports_from_token(raw_val)
                if ports:
                    for hp in ports:
                        label = SENSITIVE_PORTS.get(hp, "hostPort não autorizado")
                        violations.append(
                            Violation(
                                file=rel_path,
                                resource=f"helm.template:L{lineno}",
                                port=f"{hp} ({label})",
                                reason=(
                                    f"Template Helm declara 'hostPort: {hp}' "
                                    f"(exposição direta no nó proibida)."
                                ),
                            )
                        )
                else:
                    violations.append(
                        Violation(
                            file=rel_path,
                            resource=f"helm.template:L{lineno}",
                            port=raw_val,
                            reason=f"Template Helm declara 'hostPort: {raw_val}' não autorizado.",
                        )
                    )
    return violations


def _validate_helm_values_dict(
    values: dict[str, Any], rel_path: str, prefix: str = ""
) -> list[Violation]:
    violations: list[Violation] = []

    def walk(node: Any, path_prefix: str) -> None:
        if isinstance(node, dict):
            if node.get("hostNetwork") is True:
                res = path_prefix or "values"
                violations.append(
                    Violation(
                        file=rel_path,
                        resource=f"helm.values/{res}",
                        port="hostNetwork",
                        reason="Values Helm habilita 'hostNetwork: true' (proibido, fail-closed).",
                    )
                )
            raw_hp = node.get("hostPort")
            if raw_hp is not None and raw_hp != "" and raw_hp != 0 and raw_hp is not False:
                res = path_prefix or "values"
                ports = _extract_ports_from_token(raw_hp)
                if ports:
                    for hp in ports:
                        label = SENSITIVE_PORTS.get(hp, "hostPort não autorizado")
                        violations.append(
                            Violation(
                                file=rel_path,
                                resource=f"helm.values/{res}",
                                port=f"{hp} ({label})",
                                reason=(
                                    f"Values Helm configura 'hostPort: {hp}' "
                                    f"(exposição direta no nó proibida)."
                                ),
                            )
                        )
                else:
                    violations.append(
                        Violation(
                            file=rel_path,
                            resource=f"helm.values/{res}",
                            port=str(raw_hp),
                            reason=f"Values Helm configura 'hostPort: {raw_hp}' não autorizado.",
                        )
                    )
            for k, v in node.items():
                next_prefix = f"{path_prefix}.{k}" if path_prefix else str(k)
                walk(v, next_prefix)
        elif isinstance(node, list):
            for idx, item in enumerate(node):
                walk(item, f"{path_prefix}[{idx}]")

    walk(values, prefix)

    # Verifica configuração de Service público (LoadBalancer / NodePort) em values*.yaml
    svc = values.get("service")
    if isinstance(svc, dict):
        svc_type = str(svc.get("type", "ClusterIP")).strip()
        if svc_type.lower() in PUBLIC_K8S_SERVICE_TYPES:
            candidate_ports: set[int] = set()
            for key in ("port", "targetPort", "nodePort"):
                candidate_ports.update(_extract_ports_from_token(svc.get(key)))
            if isinstance(svc.get("ports"), list):
                for item in svc["ports"]:
                    if isinstance(item, dict):
                        for key in ("port", "targetPort", "nodePort"):
                            candidate_ports.update(_extract_ports_from_token(item.get(key)))
                    else:
                        candidate_ports.update(_extract_ports_from_token(item))
            # Também considera porta principal do chart se referenciada por serviço público
            for top_key in ("port", "containerPort"):
                candidate_ports.update(_extract_ports_from_token(values.get(top_key)))
            for port in sorted(p for p in candidate_ports if p in SENSITIVE_PORTS):
                label = SENSITIVE_PORTS[port]
                violations.append(
                    Violation(
                        file=rel_path,
                        resource="helm.values/service",
                        port=f"{port} ({label})",
                        reason=(
                            f"Values Helm expõe porta sensível {port} ({label}) via Service "
                            f"'{svc_type}'; utilize ClusterIP interno."
                        ),
                    )
                )

    return violations


def validate_helm_chart(
    chart_dir: Path, root: Path, *, force_stdlib: bool = False
) -> tuple[list[str], list[Violation]]:
    checked_files: list[str] = []
    violations: list[Violation] = []

    base_values_path = chart_dir / "values.yaml"
    base_values: dict[str, Any] = {}
    if base_values_path.is_file():
        rel_base = str(base_values_path.relative_to(root))
        checked_files.append(rel_base)
        docs = load_yaml_documents(
            base_values_path.read_text(encoding="utf-8"), force_stdlib=force_stdlib
        )
        if docs and isinstance(docs[0], dict):
            base_values = docs[0]
            violations.extend(_validate_helm_values_dict(base_values, rel_base))

    value_overlays: list[tuple[str, dict[str, Any]]] = [("values.yaml", base_values)]
    for val_file in sorted(chart_dir.glob("values*.yaml")) + sorted(chart_dir.glob("values*.yml")):
        if val_file == base_values_path:
            continue
        rel_val = str(val_file.relative_to(root))
        checked_files.append(rel_val)
        docs = load_yaml_documents(val_file.read_text(encoding="utf-8"), force_stdlib=force_stdlib)
        overlay = docs[0] if docs and isinstance(docs[0], dict) else {}
        merged = _deep_merge(base_values, overlay)
        violations.extend(_validate_helm_values_dict(merged, rel_val))
        value_overlays.append((val_file.name, merged))

    templates_dir = chart_dir / "templates"
    if templates_dir.is_dir():
        template_files = sorted(
            p for p in templates_dir.rglob("*") if p.is_file() and p.suffix in {".yaml", ".yml"}
        )
        seen_template_violations: set[tuple[str, str, str, str]] = set()
        for tpl_file in template_files:
            rel_tpl = str(tpl_file.relative_to(root))
            checked_files.append(rel_tpl)
            raw_text = tpl_file.read_text(encoding="utf-8")

            # 1) Análise estrutural YAML para cada combinação de values*.yaml do chart
            structural_ports_seen: set[tuple[str, str]] = set()
            for _, merged_values in value_overlays:
                sanitized = _sanitize_helm_template(raw_text, merged_values)
                docs = load_yaml_documents(sanitized, force_stdlib=force_stdlib)
                for v in validate_k8s_documents(docs, rel_tpl):
                    key = (v.file, v.resource, v.port, v.reason)
                    if key not in seen_template_violations:
                        seen_template_violations.add(key)
                        structural_ports_seen.add((v.file, v.port))
                        violations.append(v)

            # 2) Rede de segurança lexical no template bruto (para casos que quebrem YAML)
            for v in _scan_raw_helm_red_flags(raw_text, rel_tpl):
                if (v.file, v.port) in structural_ports_seen:
                    continue
                key = (v.file, v.resource, v.port, v.reason)
                if key not in seen_template_violations:
                    seen_template_violations.add(key)
                    violations.append(v)

    return checked_files, violations


def _is_k8s_manifest_text(text: str) -> bool:
    has_api = bool(re.search(r"(?m)^apiVersion\s*:", text))
    has_kind = bool(
        re.search(
            r"(?m)^kind\s*:\s*(?:" + "|".join(sorted(K8S_RELEVANT_KINDS)) + r")\b",
            text,
        )
    )
    return has_api and has_kind


# ---------------------------------------------------------------------------
# Descoberta extensível e orquestração
# ---------------------------------------------------------------------------


def discover_targets(root: Path) -> tuple[list[Path], list[Path], list[Path]]:
    """Descobre `(compose_files, helm_charts, k8s_manifests)` sob `root`."""
    compose_files: list[Path] = []
    helm_charts: list[Path] = []
    k8s_manifests: list[Path] = []

    chart_dirs: set[Path] = set()

    def walk_dir(directory: Path) -> None:
        try:
            entries = sorted(directory.iterdir(), key=lambda p: p.name)
        except OSError:
            return
        for entry in entries:
            if entry.is_dir():
                if entry.name in IGNORED_DIRS:
                    continue
                if (entry / "Chart.yaml").is_file():
                    chart_dirs.add(entry)
                    helm_charts.append(entry)
                    continue
                walk_dir(entry)
            elif entry.is_file():
                if entry.suffix.lower() not in {".yml", ".yaml"}:
                    continue
                if COMPOSE_FILENAME_RE.match(entry.name):
                    compose_files.append(entry)
                    continue
                # Ignora arquivos dentro de .github/workflows (GitHub Actions não são K8s)
                rel_parts = entry.relative_to(root).parts
                if len(rel_parts) >= 2 and rel_parts[0] == ".github":
                    continue
                try:
                    content = entry.read_text(encoding="utf-8", errors="ignore")
                except OSError:
                    continue
                if _is_k8s_manifest_text(content):
                    k8s_manifests.append(entry)

    walk_dir(root)
    return compose_files, helm_charts, k8s_manifests


def validate_repository(
    root: Path,
    *,
    require_mandatory_targets: bool = False,
    force_stdlib: bool = False,
) -> tuple[list[str], list[Violation]]:
    root = root.resolve()
    checked_files: list[str] = []
    violations: list[Violation] = []

    if require_mandatory_targets:
        for rel_target in MANDATORY_TARGETS:
            target_path = root / rel_target
            if not target_path.exists():
                violations.append(
                    Violation(
                        file=rel_target,
                        resource="mandatory-target",
                        port="-",
                        reason=f"Alvo obrigatório ausente no repositório: {rel_target}",
                    )
                )

    compose_files, helm_charts, k8s_manifests = discover_targets(root)

    for compose_file in compose_files:
        rel = str(compose_file.relative_to(root))
        checked_files.append(rel)
        violations.extend(validate_compose_file(compose_file, rel, force_stdlib=force_stdlib))

    for chart_dir in helm_charts:
        chart_checked, chart_violations = validate_helm_chart(
            chart_dir, root, force_stdlib=force_stdlib
        )
        checked_files.extend(chart_checked)
        violations.extend(chart_violations)

    for k8s_file in k8s_manifests:
        rel = str(k8s_file.relative_to(root))
        checked_files.append(rel)
        text = k8s_file.read_text(encoding="utf-8")
        docs = load_yaml_documents(text, force_stdlib=force_stdlib)
        violations.extend(validate_k8s_documents(docs, rel))

    return sorted(set(checked_files)), violations


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Valida manifestos Docker Compose e Kubernetes/Helm contra exposição "
            "indevida de portas sensíveis e red flags em 0.0.0.0/wildcard."
        )
    )
    parser.add_argument(
        "--root",
        type=Path,
        default=Path(__file__).resolve().parents[1],
        help="Diretório raiz para descoberta de manifestos (padrão: raiz do repositório).",
    )
    parser.add_argument(
        "--require-mandatory-targets",
        action="store_true",
        help="Falha se algum dos alvos obrigatórios do repositório não existir.",
    )
    args = parser.parse_args(argv)

    default_root = Path(__file__).resolve().parents[1]
    require_mandatory = args.require_mandatory_targets or (args.root.resolve() == default_root)

    checked_files, violations = validate_repository(
        args.root, require_mandatory_targets=require_mandatory
    )

    if not checked_files and not violations:
        print(
            f"ERRO: nenhum manifesto Docker Compose ou Kubernetes/Helm encontrado em {args.root}",
            file=sys.stderr,
        )
        return 1

    if violations:
        print(
            f"FALHA: {len(violations)} violação(ões) de exposição de portas sensíveis encontrada(s):",
            file=sys.stderr,
        )
        for v in violations:
            print(f"  - {v.format()}", file=sys.stderr)
        return 1

    print(
        f"OK: {len(checked_files)} manifesto(s) verificado(s) sem exposição indevida de portas sensíveis."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
