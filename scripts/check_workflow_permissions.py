#!/usr/bin/env python3
"""Fail-closed least-privilege permission audit for GitHub Actions workflows.

Parses every YAML file under ``.github/workflows/`` and verifies that no job in a
``pull_request``-triggered (or ``pull_request_target``-triggered) workflow grants
write permissions without a job-level ``if`` guard that provably excludes pull
request execution.
"""

from __future__ import annotations

import argparse
import dataclasses
import re
import shlex
import sys
from pathlib import Path
from typing import Any

try:
    import yaml
except ModuleNotFoundError:  # pragma: no cover - exercised in stdlib-only environments
    yaml = None  # type: ignore[assignment]


class _StdlibYamlError(ValueError):
    """Raised when the stdlib YAML fallback encounters malformed syntax."""


def _strip_yaml_comment(text: str) -> str:
    in_single = False
    in_double = False
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == "'" and not in_double:
            if in_single and i + 1 < n and text[i + 1] == "'":
                i += 2
                continue
            in_single = not in_single
        elif ch == '"' and not in_single:
            if in_double and ch == "\\":
                i += 2
                continue
            in_double = not in_double
        elif ch == "\\" and in_double:
            i += 2
            continue
        elif ch == "#" and not in_single and not in_double:
            if i == 0 or text[i - 1].isspace():
                return text[:i].rstrip()
        i += 1
    if in_single or in_double:
        raise _StdlibYamlError(f"unterminated quoted string: {text!r}")
    return text.rstrip()


def _split_flow_items(inner: str) -> list[str]:
    items: list[str] = []
    buf: list[str] = []
    depth_sq = 0
    depth_cu = 0
    in_single = False
    in_double = False
    i = 0
    n = len(inner)
    while i < n:
        ch = inner[i]
        if ch == "'" and not in_double:
            if in_single and i + 1 < n and inner[i + 1] == "'":
                buf.append("''")
                i += 2
                continue
            in_single = not in_single
            buf.append(ch)
        elif ch == '"' and not in_single:
            in_double = not in_double
            buf.append(ch)
        elif ch == "\\" and in_double and i + 1 < n:
            buf.append(ch)
            buf.append(inner[i + 1])
            i += 2
            continue
        elif not in_single and not in_double:
            if ch == "[":
                depth_sq += 1
                buf.append(ch)
            elif ch == "]":
                depth_sq -= 1
                if depth_sq < 0:
                    raise _StdlibYamlError("unexpected ']' in flow collection")
                buf.append(ch)
            elif ch == "{":
                depth_cu += 1
                buf.append(ch)
            elif ch == "}":
                depth_cu -= 1
                if depth_cu < 0:
                    raise _StdlibYamlError("unexpected '}' in flow collection")
                buf.append(ch)
            elif ch == "," and depth_sq == 0 and depth_cu == 0:
                items.append("".join(buf).strip())
                buf = []
            else:
                buf.append(ch)
        else:
            buf.append(ch)
        i += 1
    if in_single or in_double or depth_sq != 0 or depth_cu != 0:
        raise _StdlibYamlError(f"unterminated flow collection: {inner!r}")
    tail = "".join(buf).strip()
    if tail:
        items.append(tail)
    return items


def _find_mapping_colon(text: str) -> int:
    in_single = False
    in_double = False
    depth_sq = 0
    depth_cu = 0
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == "'" and not in_double:
            if in_single and i + 1 < n and text[i + 1] == "'":
                i += 2
                continue
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "\\" and in_double:
            i += 2
            continue
        elif not in_single and not in_double:
            if ch == "[":
                depth_sq += 1
            elif ch == "]":
                depth_sq -= 1
            elif ch == "{":
                depth_cu += 1
            elif ch == "}":
                depth_cu -= 1
            elif ch == ":" and depth_sq == 0 and depth_cu == 0:
                if i + 1 == n or text[i + 1].isspace():
                    return i
        i += 1
    return -1


def _parse_scalar(raw: str) -> Any:
    val = raw.strip()
    if not val:
        return None
    if val.startswith("["):
        if not val.endswith("]"):
            raise _StdlibYamlError(f"unclosed flow sequence: {val!r}")
        inner = val[1:-1].strip()
        if not inner:
            return []
        return [_parse_scalar(item) for item in _split_flow_items(inner)]
    if val.startswith("{"):
        if not val.endswith("}"):
            raise _StdlibYamlError(f"unclosed flow mapping: {val!r}")
        inner = val[1:-1].strip()
        if not inner:
            return {}
        result: dict[str, Any] = {}
        for item in _split_flow_items(inner):
            colon = _find_mapping_colon(item)
            if colon < 0:
                raise _StdlibYamlError(f"invalid flow mapping entry: {item!r}")
            k = str(_parse_scalar(item[:colon]))
            v = _parse_scalar(item[colon + 1 :])
            result[k] = v
        return result
    if val.startswith("'") and val.endswith("'") and len(val) >= 2:
        return val[1:-1].replace("''", "'")
    if val.startswith('"') and val.endswith('"') and len(val) >= 2:
        return bytes(val[1:-1], "utf-8").decode("unicode_escape")
    if val.startswith("'") or val.startswith('"'):
        raise _StdlibYamlError(f"unterminated quoted scalar: {val!r}")
    lower = val.lower()
    if lower in ("null", "~"):
        return None
    if lower == "true":
        return True
    if lower == "false":
        return False
    return val


def _parse_yaml_stdlib(raw_text: str) -> Any:
    """Minimal fail-closed YAML subset parser for GitHub Actions workflow files."""
    lines = raw_text.splitlines()
    n = len(lines)

    def _next_meaningful(idx: int) -> int:
        while idx < n:
            stripped = lines[idx].strip()
            if not stripped or stripped.startswith("#") or stripped in ("---", "..."):
                idx += 1
                continue
            return idx
        return n

    def _indent_of(line: str) -> int:
        if "\t" in line[: len(line) - len(line.lstrip(" \t"))]:
            raise _StdlibYamlError("tabs are not allowed for YAML indentation")
        return len(line) - len(line.lstrip(" "))

    def _parse_block_scalar(idx: int, parent_indent: int, style: str) -> tuple[str, int]:
        folded = style.startswith(">")
        chomp = style[1:] if len(style) > 1 else ""
        content_lines: list[str] = []
        block_indent: int | None = None
        while idx < n:
            line = lines[idx]
            if not line.strip():
                content_lines.append("")
                idx += 1
                continue
            ind = _indent_of(line)
            if ind <= parent_indent:
                break
            if block_indent is None:
                block_indent = ind
            content_lines.append(line[min(ind, block_indent) :])
            idx += 1
        while content_lines and content_lines[-1] == "" and chomp == "-":
            content_lines.pop()
        if folded:
            text = " ".join(s.strip() for s in content_lines if s.strip())
        else:
            text = "\n".join(content_lines)
        if chomp != "-" and text and not text.endswith("\n"):
            text += "\n"
        return text, idx

    def _parse_node(idx: int, min_indent: int) -> tuple[Any, int]:
        idx = _next_meaningful(idx)
        if idx >= n:
            return None, idx
        ind = _indent_of(lines[idx])
        if ind < min_indent:
            return None, idx
        stripped = lines[idx].lstrip(" ")
        if stripped == "-" or stripped.startswith("- "):
            return _parse_sequence(idx, ind)
        return _parse_mapping(idx, ind)

    def _parse_sequence(idx: int, seq_indent: int) -> tuple[list[Any], int]:
        items: list[Any] = []
        while True:
            idx = _next_meaningful(idx)
            if idx >= n:
                break
            ind = _indent_of(lines[idx])
            if ind < seq_indent:
                break
            if ind > seq_indent:
                raise _StdlibYamlError(f"unexpected indentation in sequence at line {idx + 1}")
            stripped = lines[idx].lstrip(" ")
            if not (stripped == "-" or stripped.startswith("- ")):
                break
            rest = stripped[1:].lstrip(" ")
            rest = _strip_yaml_comment(rest)
            if not rest:
                val, idx = _parse_node(idx + 1, seq_indent + 1)
                items.append(val)
                continue
            colon = _find_mapping_colon(rest)
            if colon >= 0 and not rest.startswith(("[", "{", "'", '"')):
                # Inline mapping item inside sequence (e.g. `- uses: ...` / `- run: |`)
                item_indent = ind + 2
                key = str(_parse_scalar(rest[:colon]))
                val_part = rest[colon + 1 :].strip()
                item_map: dict[str, Any] = {}
                if val_part in ("|", "|-", "|+", ">", ">-", ">+"):
                    val, idx = _parse_block_scalar(idx + 1, ind, val_part)
                    item_map[key] = val
                elif not val_part:
                    val, idx = _parse_node(idx + 1, item_indent)
                    item_map[key] = val
                else:
                    item_map[key] = _parse_scalar(val_part)
                    idx += 1
                # Collect any sibling keys aligned with item_indent
                nxt = _next_meaningful(idx)
                if nxt < n and _indent_of(lines[nxt]) >= item_indent:
                    extra, idx = _parse_mapping(nxt, _indent_of(lines[nxt]))
                    if isinstance(extra, dict):
                        item_map.update(extra)
                items.append(item_map)
            else:
                if rest in ("|", "|-", "|+", ">", ">-", ">+"):
                    val, idx = _parse_block_scalar(idx + 1, ind, rest)
                    items.append(val)
                else:
                    items.append(_parse_scalar(rest))
                    idx += 1
        return items, idx

    def _parse_mapping(idx: int, map_indent: int) -> tuple[dict[str, Any], int]:
        mapping: dict[str, Any] = {}
        while True:
            idx = _next_meaningful(idx)
            if idx >= n:
                break
            ind = _indent_of(lines[idx])
            if ind < map_indent:
                break
            if ind > map_indent:
                raise _StdlibYamlError(f"unexpected indentation in mapping at line {idx + 1}")
            content = _strip_yaml_comment(lines[idx].lstrip(" "))
            if not content:
                idx += 1
                continue
            colon = _find_mapping_colon(content)
            if colon < 0:
                raise _StdlibYamlError(f"expected mapping key:value at line {idx + 1}: {content!r}")
            raw_key = content[:colon].strip()
            key_val = _parse_scalar(raw_key)
            key = str(key_val) if not isinstance(key_val, bool) else raw_key.strip("'\"")
            val_part = content[colon + 1 :].strip()
            if val_part in ("|", "|-", "|+", ">", ">-", ">+"):
                val, idx = _parse_block_scalar(idx + 1, map_indent, val_part)
                mapping[key] = val
            elif not val_part:
                nxt = _next_meaningful(idx + 1)
                if nxt < n and _indent_of(lines[nxt]) > map_indent:
                    val, idx = _parse_node(nxt, map_indent + 1)
                elif (
                    nxt < n
                    and _indent_of(lines[nxt]) == map_indent
                    and lines[nxt].lstrip(" ").startswith("-")
                ):
                    val, idx = _parse_sequence(nxt, map_indent)
                else:
                    val = None
                    idx += 1
                mapping[key] = val
            else:
                mapping[key] = _parse_scalar(val_part)
                idx += 1
        return mapping, idx

    first = _next_meaningful(0)
    if first >= n:
        return None
    doc, _ = _parse_node(first, _indent_of(lines[first]))
    return doc


def _load_yaml_document(raw_text: str) -> Any:
    if yaml is not None:
        return yaml.safe_load(raw_text)
    return _parse_yaml_stdlib(raw_text)


def load_yaml_document(raw_text: str) -> Any:
    """Carrega um documento YAML usando PyYAML quando disponível ou fallback stdlib fail-closed."""
    return _load_yaml_document(raw_text)


PR_TRIGGERS = ("pull_request", "pull_request_target")

CI_WORKFLOW_FILENAME = "ci.yml"
CI_AGGREGATOR_JOB_ID = "ci-evidence-gate"
CI_ALLOWED_AGGREGATOR_RESULT = "success"
CI_FORBIDDEN_AGGREGATOR_RESULTS: tuple[str, ...] = (
    "skipped",
    "neutral",
    "cancelled",
    "failure",
)
# Jobs obrigatórios de evidência em .github/workflows/ci.yml que devem concluir
# estritamente com result == 'success' no job agregador fail-closed.
CI_REQUIRED_EVIDENCE_JOBS: tuple[str, ...] = (
    "workspace-metadata-gate",
    "cognition-compile-gate",
    "kernel-and-contracts",
    "surfaces-and-wasm",
    "playwright-e2e",
    "p2p-acquisition",
    "pix-integration",
    "persistent-runtime",
    "cognition-gates",
    "cognition-evidence",
    "adversarial-harness",
    "ai-security",
    "ptbr-localization",
    "repo-hygiene",
    "postgres-wormgraph-runtime",
    "ask-postgres-kafka",
    "postgres-migration-matrix",
    "pre-commit-validate",
    "workflow-permissions-audit",
    "pnpm-lockfile-guard",
    "arkhe-rf-tests",
    "arkhe-rf-ml-quantum-tests",
    "openapi-contracts",
    "go-evidence-api",
)
# Jobs de atestação OIDC com permissões de escrita excluídos de pull_request.
CI_EXCLUDED_NON_PR_JOBS: tuple[str, ...] = (
    "cognition-attestation",
    "adversarial-attest",
)

# Contrato da política hermética para jobs de replicação e avaliação no CI
# (Eixo 2 — replicação independente sem vazamento de cache/rede/estado).
HERMETIC_REPLICATION_WORKFLOWS: tuple[str, ...] = (
    "reusable-architecture-guard.yml",
    "nightly-rag-eval.yml",
)
HERMETIC_FORBIDDEN_CACHE_ACTIONS: tuple[str, ...] = (
    "actions/cache",
    "actions/cache/restore",
    "actions/cache/save",
    "swatinem/rust-cache",
    "mozilla-actions/sccache-action",
    "rafael-arkhe/arkhe/.github/actions/setup-rust-ci",
)
HERMETIC_REQUIRED_CACHE_ISOLATION_ENV: tuple[tuple[str, str], ...] = (
    ("ARKHE_HERMETIC_CACHE_ISOLATION", "1"),
    ("PIP_NO_CACHE_DIR", "1"),
    ("UV_NO_CACHE", "1"),
    ("SCCACHE_DISABLE", "1"),
)
HERMETIC_REQUIRED_NO_NETWORK_ENV: tuple[tuple[str, str], ...] = (
    ("ARKHE_HERMETIC_NO_NETWORK", "1"),
    ("CARGO_NET_OFFLINE", "true"),
    ("PIP_NO_INDEX", "1"),
    ("UV_OFFLINE", "1"),
    ("HF_HUB_OFFLINE", "1"),
    ("TRANSFORMERS_OFFLINE", "1"),
    ("HTTP_PROXY", ""),
    ("HTTPS_PROXY", ""),
    ("ALL_PROXY", ""),
    ("NO_PROXY", "*"),
)
_SHA40_USES_RE = re.compile(r"^[^@\s]+@[0-9a-f]{40}$")
_HERMETIC_FORBIDDEN_NETWORK_CMD_RE = re.compile(
    r"(?:^|[;&|(\s])(?:curl|wget|aria2c|httpie)\b",
    re.MULTILINE,
)
_HERMETIC_CLEANUP_CMD_RE = re.compile(
    r"\brm\s+-[a-zA-Z]*r[a-zA-Z]*f\b|\brm\s+-[a-zA-Z]*f[a-zA-Z]*r\b"
)


@dataclasses.dataclass(frozen=True)
class HermeticReplicationPolicy:
    """Contrato declarativo de isolamento hermético para jobs de replicação/avaliação no CI."""

    forbidden_cache_actions: tuple[str, ...] = HERMETIC_FORBIDDEN_CACHE_ACTIONS
    required_cache_isolation_env: tuple[tuple[str, str], ...] = (
        HERMETIC_REQUIRED_CACHE_ISOLATION_ENV
    )
    required_no_network_env: tuple[tuple[str, str], ...] = HERMETIC_REQUIRED_NO_NETWORK_ENV
    require_ephemeral_cache_dir: bool = True
    require_cleanup_always: bool = True
    require_sha40_pins: bool = True
    forbid_continue_on_error: bool = True


DEFAULT_HERMETIC_REPLICATION_POLICY = HermeticReplicationPolicy()

REQUIRED_GATE_TRIGGERS: tuple[str, ...] = (
    "pull_request",
    "pull_request_target",
    "workflow_call",
)

P2P_ZK_CONTRACTS_WORKFLOW = "p2p-zk-contracts.yml"
LOCKED_INSTALL_WORKFLOWS: tuple[str, ...] = (P2P_ZK_CONTRACTS_WORKFLOW,)
_SHELL_ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=.*$")
_SHA256_CHECK_RE = re.compile(r"\bsha256sum\b[^\n]*(?:-c\b|--check\b)")
_LOCAL_SHELL_SCRIPT_RE = re.compile(
    r"""(?:^|[;&|(\s])(?:bash|sh)\s+["']?([A-Za-z0-9_./-]+\.sh)["']?"""
)
_DYNAMIC_LOCK_VAR_ASSIGN_RE = re.compile(
    r"""(?:^|[;\s])(?:(?:local|export|declare|typeset|readonly)\s+(?:-[A-Za-z]+\s+)*)?"""
    r"""([A-Za-z_][A-Za-z0-9_]*)\+?=\s*(?:\([^)]*(?:--locked|--frozen)[^)]*\)|[^\n;#]*(?:--locked|--frozen))"""
)
_SHELL_VAR_EXPANSION_RE = re.compile(
    r"^\$(?:\{([A-Za-z_][A-Za-z0-9_]*)(?:[^}]*)\}|([A-Za-z_][A-Za-z0-9_]*))$"
)
_LOCK_FLAG_VAR_NAME_RE = re.compile(r"(?:lock|frozen)", re.IGNORECASE)


@dataclasses.dataclass(frozen=True)
class RequiredGateNoContinueOnErrorRule:
    """Contrato fail-closed que proíbe `continue-on-error: true` em jobs/steps obrigatórios."""

    rule_id: str = "REQUIRED_GATE_NO_CONTINUE_ON_ERROR"
    required_triggers: tuple[str, ...] = REQUIRED_GATE_TRIGGERS
    forbid_dynamic_expressions: bool = True

    def is_required_gate_workflow(self, workflow_doc: dict[str, Any]) -> bool:
        """Retorna True se o workflow dispara em ao menos um gatilho obrigatório."""
        return bool(extract_triggers(workflow_doc, self.required_triggers))

    def is_required_gate_job(self, workflow_doc: dict[str, Any], job_def: dict[str, Any]) -> bool:
        """Retorna True se o job executa em ao menos um gatilho obrigatório do workflow."""
        active_triggers = extract_triggers(workflow_doc, self.required_triggers)
        if not active_triggers:
            return False
        job_if = job_def.get("if")
        return any(
            evaluate_if_for_event(job_if, trigger) is not False for trigger in active_triggers
        )

    def is_forbidden_continue_on_error(self, value: Any) -> bool:
        """Retorna True se `continue-on-error` puder mascarar falhas (true ou expressão dinâmica)."""
        if value is None:
            return False
        if isinstance(value, bool):
            return value
        if isinstance(value, str):
            stripped = value.strip()
            if not stripped:
                return False
            lowered = stripped.lower()
            if lowered == "false":
                return False
            if lowered == "true":
                return True
            if self.forbid_dynamic_expressions:
                inner = strip_gha_expression_wrapper(stripped).strip().lower()
                return inner != "false"
            return False
        return True

    def evaluate_workflow_doc(
        self,
        workflow_doc: dict[str, Any],
        *,
        display_path: str,
    ) -> list[Violation]:
        """Audita um documento YAML já carregado e retorna violações fail-closed."""
        if not isinstance(workflow_doc, dict):
            return [
                Violation(
                    display_path,
                    "",
                    f"FAIL_CLOSED [{self.rule_id}]: workflow root document must be a YAML mapping",
                )
            ]

        if not self.is_required_gate_workflow(workflow_doc):
            return []

        jobs = workflow_doc.get("jobs")
        if jobs is None:
            return []
        if not isinstance(jobs, dict):
            return [
                Violation(
                    display_path,
                    "",
                    f"FAIL_CLOSED [{self.rule_id}]: workflow 'jobs' field must be a YAML mapping",
                )
            ]

        violations: list[Violation] = []
        for job_name, job_def in jobs.items():
            job_id = str(job_name)
            if not isinstance(job_def, dict):
                violations.append(
                    Violation(
                        display_path,
                        job_id,
                        f"FAIL_CLOSED [{self.rule_id}]: job definition must be a YAML mapping",
                    )
                )
                continue

            if not self.is_required_gate_job(workflow_doc, job_def):
                continue

            if self.is_forbidden_continue_on_error(job_def.get("continue-on-error")):
                violations.append(
                    Violation(
                        display_path,
                        job_id,
                        f"FAIL_CLOSED [{self.rule_id}]: required gate job '{job_id}' must not set "
                        f"continue-on-error: {job_def.get('continue-on-error')!r}",
                    )
                )

            steps = job_def.get("steps")
            if isinstance(steps, list):
                for idx, step in enumerate(steps, start=1):
                    if not isinstance(step, dict):
                        continue
                    step_name = str(step.get("name") or f"step #{idx}")
                    if self.is_forbidden_continue_on_error(step.get("continue-on-error")):
                        violations.append(
                            Violation(
                                display_path,
                                job_id,
                                f"FAIL_CLOSED [{self.rule_id}]: required gate step '{step_name}' "
                                f"must not set continue-on-error: {step.get('continue-on-error')!r}",
                            )
                        )

        return violations

    def evaluate_file(
        self,
        path: Path,
        display_path: str | None = None,
    ) -> list[Violation]:
        """Lê e audita um arquivo de workflow YAML contra a regra fail-closed."""
        label = display_path or str(path)
        try:
            raw_text = path.read_text(encoding="utf-8")
        except OSError as exc:
            return [
                Violation(
                    label,
                    "",
                    f"FAIL_CLOSED [{self.rule_id}]: failed to read workflow file: {exc}",
                )
            ]

        yaml_exc_types: tuple[type[BaseException], ...] = (
            (_StdlibYamlError, yaml.YAMLError) if yaml is not None else (_StdlibYamlError,)
        )
        try:
            data = _load_yaml_document(raw_text)
        except yaml_exc_types as exc:
            return [
                Violation(
                    label,
                    "",
                    f"FAIL_CLOSED [{self.rule_id}]: YAML parse error: {exc}",
                )
            ]

        return self.evaluate_workflow_doc(data, display_path=label)


DEFAULT_REQUIRED_GATE_NO_CONTINUE_ON_ERROR_RULE = RequiredGateNoContinueOnErrorRule()


@dataclasses.dataclass(frozen=True)
class LockedInstallWorkflowRule:
    """Contrato fail-closed de dependências travadas para workflows de CI."""

    workflow_filename: str = P2P_ZK_CONTRACTS_WORKFLOW
    cargo_locked_subcommands: tuple[str, ...] = (
        "build",
        "check",
        "clippy",
        "test",
        "run",
        "bench",
        "doc",
        "metadata",
        "tree",
        "fetch",
        "install",
        "nextest",
    )
    cargo_exempt_subcommands: tuple[str, ...] = ("fmt",)
    cargo_required_flags: tuple[str, ...] = ("--locked", "--frozen")
    uv_sync_required_flags: tuple[str, ...] = ("--frozen", "--locked")
    uv_run_required_flags: tuple[str, ...] = ("--frozen", "--locked", "--no-sync")
    pnpm_install_required_flags: tuple[str, ...] = ("--frozen-lockfile",)
    yarn_install_required_flags: tuple[str, ...] = ("--frozen-lockfile", "--immutable")
    forbid_unlocked_pip_install: bool = True
    forbid_npm_install: bool = True
    require_sha256_for_downloads: bool = True
    require_static_guard_step: bool = True
    inspect_referenced_shell_scripts: bool = True
    forbid_conditional_lock_flag_expansion: bool = True


DEFAULT_LOCKED_INSTALL_WORKFLOW_RULE = LockedInstallWorkflowRule()

_NEEDS_RESULT_EXPR_RE = re.compile(r"^\$\{\{\s*needs\.([A-Za-z0-9_-]+)\.result\s*\}\}$")
_PERMISSIVE_SKIP_OR_NEUTRAL_RE = re.compile(
    r"""(?:\bskipped\b|\bneutral\b)\s*["']?\s*(?:\)|\]|&&|\|\|)"""
    r"""|(?:==|!=)\s*["'](?:skipped|neutral)["']""",
    re.IGNORECASE,
)

_EVENT_EQ_RE = re.compile(
    r"""^(?:
        github\.event_name\s*(==|!=)\s*'([^']*)'
        |
        '([^']*)'\s*(==|!=)\s*github\.event_name
    )$""",
    re.VERBOSE,
)


@dataclasses.dataclass(frozen=True)
class Violation:
    file: str
    job: str
    message: str

    def format(self) -> str:
        if self.job:
            return f"{self.file} [job: {self.job}]: {self.message}"
        return f"{self.file}: {self.message}"


class ExpressionSyntaxError(ValueError):
    """Raised when a GitHub Actions ``if`` expression cannot be parsed."""


def _tokenize_expr(expr: str) -> list[tuple[str, str]]:
    tokens: list[tuple[str, str]] = []
    i = 0
    n = len(expr)

    while i < n:
        ch = expr[i]
        if ch.isspace():
            i += 1
            continue
        if expr.startswith("&&", i):
            tokens.append(("AND", "&&"))
            i += 2
            continue
        if expr.startswith("||", i):
            tokens.append(("OR", "||"))
            i += 2
            continue
        if ch == "!" and not expr.startswith("!=", i):
            tokens.append(("NOT", "!"))
            i += 1
            continue
        if ch == "(":
            tokens.append(("LPAREN", "("))
            i += 1
            continue
        if ch == ")":
            tokens.append(("RPAREN", ")"))
            i += 1
            continue

        start = i
        in_quote = False
        paren_depth = 0
        while i < n:
            cur = expr[i]
            if in_quote:
                if cur == "'":
                    if i + 1 < n and expr[i + 1] == "'":
                        i += 2
                        continue
                    in_quote = False
                i += 1
                continue

            if cur == "'":
                in_quote = True
                i += 1
                continue
            if cur == "(":
                paren_depth += 1
                i += 1
                continue
            if cur == ")":
                if paren_depth == 0:
                    break
                paren_depth -= 1
                i += 1
                continue
            if paren_depth == 0 and (expr.startswith("&&", i) or expr.startswith("||", i)):
                break
            i += 1

        if in_quote or paren_depth != 0:
            raise ExpressionSyntaxError(f"Unbalanced quote or parenthesis in expression: {expr!r}")

        atom = expr[start:i].strip()
        if not atom:
            raise ExpressionSyntaxError(f"Empty atom in expression: {expr!r}")
        tokens.append(("ATOM", atom))

    return tokens


def _kleene_not(value: bool | None) -> bool | None:
    if value is None:
        return None
    return not value


def _kleene_and(left: bool | None, right: bool | None) -> bool | None:
    if left is False or right is False:
        return False
    if left is True and right is True:
        return True
    return None


def _kleene_or(left: bool | None, right: bool | None) -> bool | None:
    if left is True or right is True:
        return True
    if left is False and right is False:
        return False
    return None


def _eval_atom(atom: str, event_name: str) -> bool | None:
    lowered = atom.strip().lower()
    if lowered == "true":
        return True
    if lowered == "false":
        return False

    match = _EVENT_EQ_RE.match(atom.strip())
    if match:
        if match.group(1) is not None:
            op, expected = match.group(1), match.group(2)
        else:
            expected, op = match.group(3), match.group(4)
        is_equal = event_name == expected
        return is_equal if op == "==" else not is_equal

    return None


class _ExprParser:
    def __init__(self, tokens: list[tuple[str, str]], event_name: str) -> None:
        self._tokens = tokens
        self._pos = 0
        self._event_name = event_name

    def _peek(self) -> tuple[str, str] | None:
        if self._pos < len(self._tokens):
            return self._tokens[self._pos]
        return None

    def _consume(self, expected_kind: str | None = None) -> tuple[str, str]:
        tok = self._peek()
        if tok is None:
            raise ExpressionSyntaxError("Unexpected end of expression")
        if expected_kind is not None and tok[0] != expected_kind:
            raise ExpressionSyntaxError(f"Expected {expected_kind}, got {tok[0]}")
        self._pos += 1
        return tok

    def parse(self) -> bool | None:
        if not self._tokens:
            raise ExpressionSyntaxError("Empty expression")
        result = self._parse_or()
        if self._peek() is not None:
            raise ExpressionSyntaxError(f"Unexpected trailing token: {self._peek()}")
        return result

    def _parse_or(self) -> bool | None:
        val = self._parse_and()
        while (tok := self._peek()) is not None and tok[0] == "OR":
            self._consume("OR")
            val = _kleene_or(val, self._parse_and())
        return val

    def _parse_and(self) -> bool | None:
        val = self._parse_not()
        while (tok := self._peek()) is not None and tok[0] == "AND":
            self._consume("AND")
            val = _kleene_and(val, self._parse_not())
        return val

    def _parse_not(self) -> bool | None:
        if (tok := self._peek()) is not None and tok[0] == "NOT":
            self._consume("NOT")
            return _kleene_not(self._parse_not())
        return self._parse_primary()

    def _parse_primary(self) -> bool | None:
        tok = self._peek()
        if tok is None:
            raise ExpressionSyntaxError("Unexpected end of expression")
        if tok[0] == "LPAREN":
            self._consume("LPAREN")
            val = self._parse_or()
            self._consume("RPAREN")
            return val
        if tok[0] == "ATOM":
            self._consume("ATOM")
            return _eval_atom(tok[1], self._event_name)
        raise ExpressionSyntaxError(f"Unexpected token: {tok}")


def strip_gha_expression_wrapper(expr: str) -> str:
    text = expr.strip()
    if text.startswith("${{") and text.endswith("}}"):
        return text[3:-2].strip()
    return text


def evaluate_if_for_event(if_expr: Any, event_name: str) -> bool | None:
    """Evaluate a job-level ``if`` expression under a fixed ``github.event_name``.

    Returns ``False`` only if the expression provably evaluates to ``False`` for the
    given event, ``True`` if it provably evaluates to ``True``, or ``None`` if the
    result depends on runtime values or cannot be parsed (fail closed).
    """
    if if_expr is None:
        return True
    if isinstance(if_expr, bool):
        return if_expr
    if not isinstance(if_expr, str):
        return None

    cleaned = strip_gha_expression_wrapper(if_expr)
    if not cleaned:
        return None

    try:
        tokens = _tokenize_expr(cleaned)
        return _ExprParser(tokens, event_name).parse()
    except ExpressionSyntaxError:
        return None


def extract_triggers(workflow: dict[str, Any], target_triggers: tuple[str, ...]) -> list[str]:
    on_block = workflow.get("on") if "on" in workflow else workflow.get(True)
    triggers: list[str] = []
    if isinstance(on_block, str):
        if on_block in target_triggers:
            triggers.append(on_block)
    elif isinstance(on_block, list):
        for item in on_block:
            if isinstance(item, str) and item in target_triggers and item not in triggers:
                triggers.append(item)
    elif isinstance(on_block, dict):
        for key in on_block:
            if isinstance(key, str) and key in target_triggers and key not in triggers:
                triggers.append(key)
    return triggers


def extract_pr_triggers(workflow: dict[str, Any]) -> list[str]:
    return extract_triggers(workflow, PR_TRIGGERS)


def find_write_permissions(permissions: Any) -> list[str]:
    if permissions is None:
        return []
    if isinstance(permissions, str):
        if permissions.strip().lower() == "write-all":
            return ["write-all"]
        return []
    if isinstance(permissions, dict):
        writes: list[str] = []
        for scope, level in permissions.items():
            if isinstance(level, str) and level.strip().lower() == "write":
                writes.append(f"{scope}: write")
        return sorted(writes)
    return [f"invalid-permissions({permissions!r})"]


def audit_workflow_file(path: Path, display_path: str | None = None) -> list[Violation]:
    label = display_path or str(path)
    try:
        raw_text = path.read_text(encoding="utf-8")
    except OSError as exc:
        return [Violation(label, "", f"Failed to read workflow file: {exc}")]

    yaml_exc_types: tuple[type[BaseException], ...] = (
        (_StdlibYamlError, yaml.YAMLError) if yaml is not None else (_StdlibYamlError,)
    )
    try:
        data = _load_yaml_document(raw_text)
    except yaml_exc_types as exc:
        return [Violation(label, "", f"YAML parse error (fail-closed): {exc}")]

    if not isinstance(data, dict):
        return [Violation(label, "", "Workflow root document must be a YAML mapping (fail-closed)")]

    pr_triggers = extract_pr_triggers(data)
    if not pr_triggers:
        return []

    violations: list[Violation] = []
    top_permissions = data.get("permissions")
    top_writes = find_write_permissions(top_permissions)

    jobs = data.get("jobs")
    if jobs is None:
        if top_writes:
            violations.append(
                Violation(
                    label,
                    "",
                    f"Workflow triggered by {', '.join(pr_triggers)} declares top-level write permissions ({', '.join(top_writes)})",
                )
            )
        return violations

    if not isinstance(jobs, dict):
        return [Violation(label, "", "Workflow 'jobs' field must be a YAML mapping (fail-closed)")]

    for job_name, job_def in jobs.items():
        job_id = str(job_name)
        if not isinstance(job_def, dict):
            violations.append(
                Violation(label, job_id, "Job definition must be a YAML mapping (fail-closed)")
            )
            continue

        if "permissions" in job_def:
            effective_writes = find_write_permissions(job_def.get("permissions"))
        else:
            effective_writes = top_writes

        if not effective_writes:
            continue

        if_expr = job_def.get("if")
        unguarded_triggers = [
            trig for trig in pr_triggers if evaluate_if_for_event(if_expr, trig) is not False
        ]
        if unguarded_triggers:
            violations.append(
                Violation(
                    label,
                    job_id,
                    "Grants write permissions "
                    f"({', '.join(effective_writes)}) on {', '.join(unguarded_triggers)} "
                    f"without a job-level 'if' guard excluding pull request execution "
                    f"(if={if_expr!r})",
                )
            )

    return violations


def audit_workflow_concurrency(path: Path, display_path: str | None = None) -> list[Violation]:
    """Audita de forma fail-closed a presença de ``concurrency`` de nível superior no workflow."""
    label = display_path or str(path)
    try:
        raw_text = path.read_text(encoding="utf-8")
    except OSError as exc:
        return [Violation(label, "", f"Failed to read workflow file: {exc}")]

    if not raw_text.strip():
        return []

    yaml_exc_types: tuple[type[BaseException], ...] = (
        (_StdlibYamlError, yaml.YAMLError) if yaml is not None else (_StdlibYamlError,)
    )
    try:
        data = _load_yaml_document(raw_text)
    except yaml_exc_types as exc:
        return [Violation(label, "", f"YAML parse error (fail-closed): {exc}")]

    if not isinstance(data, dict):
        return [Violation(label, "", "Workflow root document must be a YAML mapping (fail-closed)")]

    concurrency = data.get("concurrency")
    if concurrency is None:
        return [
            Violation(
                label,
                "",
                "FAIL_CLOSED [missing-concurrency]: bloco 'concurrency' de nível superior ausente.",
            )
        ]

    if not isinstance(concurrency, dict):
        return [
            Violation(
                label,
                "",
                "FAIL_CLOSED [missing-concurrency]: bloco 'concurrency' de nível superior deve ser "
                "um mapeamento YAML com 'group' e 'cancel-in-progress'.",
            )
        ]

    violations: list[Violation] = []
    group = concurrency.get("group")
    if not isinstance(group, str) or not group.strip():
        violations.append(
            Violation(
                label,
                "",
                "FAIL_CLOSED [concurrency-missing-group]: bloco 'concurrency' sem campo 'group' "
                "não vazio.",
            )
        )

    cip = concurrency.get("cancel-in-progress")
    if (
        "cancel-in-progress" not in concurrency
        or cip is None
        or (isinstance(cip, str) and not cip.strip())
    ):
        violations.append(
            Violation(
                label,
                "",
                "FAIL_CLOSED [concurrency-missing-cancel-in-progress]: bloco 'concurrency' sem "
                "campo 'cancel-in-progress'.",
            )
        )

    return violations


def evaluate_ci_aggregator_results(
    needs_results: dict[str, str],
    required_jobs: tuple[str, ...] = CI_REQUIRED_EVIDENCE_JOBS,
) -> tuple[bool, list[str]]:
    """Avalia de forma fail-closed os resultados de ``needs`` contra o contrato do CI.

    Aceita exclusivamente ``result == 'success'`` para todos os jobs obrigatórios.
    Qualquer status ``skipped``, ``neutral``, ``cancelled``, ``failure``, vazio ou
    ausente reprova a agregação.
    """
    failures: list[str] = []
    for job_id in required_jobs:
        result = needs_results.get(job_id)
        if result != CI_ALLOWED_AGGREGATOR_RESULT:
            actual = result if result else "<missing>"
            failures.append(
                f"FAIL_CLOSED: required evidence job '{job_id}' returned '{actual}' "
                f"(expected '{CI_ALLOWED_AGGREGATOR_RESULT}'; "
                f"forbidden: {', '.join(CI_FORBIDDEN_AGGREGATOR_RESULTS)})"
            )
    return (len(failures) == 0), failures


def _normalize_needs(needs_value: Any) -> list[str]:
    if isinstance(needs_value, str):
        return [needs_value]
    if isinstance(needs_value, list):
        return [str(item) for item in needs_value]
    return []


def _extract_needs_env_mapping(step: dict[str, Any], job_env: Any) -> dict[str, str]:
    """Extrai mapa ``job_id -> env_var`` de expressões ``${{ needs.<job>.result }}``."""
    combined_env: dict[str, Any] = {}
    if isinstance(job_env, dict):
        combined_env.update(job_env)
    step_env = step.get("env")
    if isinstance(step_env, dict):
        combined_env.update(step_env)

    mapped: dict[str, str] = {}
    for var_name, raw_val in combined_env.items():
        if not isinstance(raw_val, str):
            continue
        match = _NEEDS_RESULT_EXPR_RE.match(raw_val.strip())
        if match:
            mapped[match.group(1)] = str(var_name)
    return mapped


def audit_ci_aggregator_fail_closed(path: Path, display_path: str | None = None) -> list[Violation]:
    """Audita o contrato fail-closed do job agregador em ``.github/workflows/ci.yml``."""
    label = display_path or str(path)
    try:
        raw_text = path.read_text(encoding="utf-8")
    except OSError as exc:
        return [Violation(label, CI_AGGREGATOR_JOB_ID, f"Failed to read workflow file: {exc}")]

    yaml_exc_types: tuple[type[BaseException], ...] = (
        (_StdlibYamlError, yaml.YAMLError) if yaml is not None else (_StdlibYamlError,)
    )
    try:
        data = _load_yaml_document(raw_text)
    except yaml_exc_types as exc:
        return [Violation(label, CI_AGGREGATOR_JOB_ID, f"YAML parse error (fail-closed): {exc}")]

    if not isinstance(data, dict):
        return [
            Violation(
                label,
                CI_AGGREGATOR_JOB_ID,
                "Workflow root document must be a YAML mapping (fail-closed)",
            )
        ]

    jobs = data.get("jobs")
    if not isinstance(jobs, dict):
        return [
            Violation(
                label,
                CI_AGGREGATOR_JOB_ID,
                "Workflow 'jobs' field must be a YAML mapping (fail-closed)",
            )
        ]

    violations: list[Violation] = []
    declared_jobs = {str(job_name) for job_name in jobs}
    known_jobs = (
        set(CI_REQUIRED_EVIDENCE_JOBS) | set(CI_EXCLUDED_NON_PR_JOBS) | {CI_AGGREGATOR_JOB_ID}
    )
    unaccounted_jobs = sorted(declared_jobs - known_jobs)
    if unaccounted_jobs:
        violations.append(
            Violation(
                label,
                CI_AGGREGATOR_JOB_ID,
                "Unaccounted CI job(s) missing from fail-closed aggregator contract: "
                + ", ".join(unaccounted_jobs),
            )
        )

    missing_required_defs = [j for j in CI_REQUIRED_EVIDENCE_JOBS if j not in declared_jobs]
    if missing_required_defs:
        violations.append(
            Violation(
                label,
                CI_AGGREGATOR_JOB_ID,
                "Contract required evidence job(s) not declared in workflow: "
                + ", ".join(missing_required_defs),
            )
        )

    agg_job = jobs.get(CI_AGGREGATOR_JOB_ID)
    if not isinstance(agg_job, dict):
        violations.append(
            Violation(
                label,
                CI_AGGREGATOR_JOB_ID,
                f"Missing required fail-closed aggregator job '{CI_AGGREGATOR_JOB_ID}'",
            )
        )
    else:
        agg_writes = find_write_permissions(agg_job.get("permissions"))
        if agg_writes:
            violations.append(
                Violation(
                    label,
                    CI_AGGREGATOR_JOB_ID,
                    f"Aggregator job must use least-privilege permissions (found: {', '.join(agg_writes)})",
                )
            )

        agg_if = strip_gha_expression_wrapper(str(agg_job.get("if") or ""))
        if agg_if != "always()":
            violations.append(
                Violation(
                    label,
                    CI_AGGREGATOR_JOB_ID,
                    "Aggregator job must declare `if: always()` so skipped/neutral/failed "
                    f"upstream gates execute the fail-closed guard instead of skipping (got: {agg_job.get('if')!r})",
                )
            )

        agg_needs = _normalize_needs(agg_job.get("needs"))
        missing_needs = [j for j in CI_REQUIRED_EVIDENCE_JOBS if j not in agg_needs]
        if missing_needs:
            violations.append(
                Violation(
                    label,
                    CI_AGGREGATOR_JOB_ID,
                    "Aggregator job 'needs' is missing required evidence job(s): "
                    + ", ".join(missing_needs),
                )
            )

        forbidden_needs = [j for j in CI_EXCLUDED_NON_PR_JOBS if j in agg_needs]
        if forbidden_needs:
            violations.append(
                Violation(
                    label,
                    CI_AGGREGATOR_JOB_ID,
                    "Aggregator job 'needs' must not depend on non-PR OIDC attestation job(s): "
                    + ", ".join(forbidden_needs),
                )
            )

        steps = agg_job.get("steps")
        guard_found = False
        if isinstance(steps, list):
            for step in steps:
                if not isinstance(step, dict):
                    continue
                run_script = str(step.get("run") or "")
                if not run_script:
                    continue
                mapped_env = _extract_needs_env_mapping(step, agg_job.get("env"))
                if all(job_id in mapped_env for job_id in CI_REQUIRED_EVIDENCE_JOBS):
                    if _PERMISSIVE_SKIP_OR_NEUTRAL_RE.search(run_script):
                        violations.append(
                            Violation(
                                label,
                                CI_AGGREGATOR_JOB_ID,
                                "Aggregator guard script must not accept 'skipped' or 'neutral' statuses",
                            )
                        )
                    elif '!= "success"' in run_script or "!= 'success'" in run_script:
                        guard_found = True
                    break

        if not guard_found:
            violations.append(
                Violation(
                    label,
                    CI_AGGREGATOR_JOB_ID,
                    "Aggregator job must contain a fail-closed guard step mapping every required "
                    "job's `${{ needs.<job>.result }}` via env and rejecting any status != 'success'",
                )
            )

    cog_job = jobs.get("cognition-evidence")
    if isinstance(cog_job, dict):
        cog_steps = cog_job.get("steps")
        cog_guard_found = False
        if isinstance(cog_steps, list):
            for step in cog_steps:
                if not isinstance(step, dict):
                    continue
                run_script = str(step.get("run") or "")
                if not run_script:
                    continue
                mapped_env = _extract_needs_env_mapping(step, cog_job.get("env"))
                if "cognition-gates" in mapped_env and (
                    '!= "success"' in run_script or "!= 'success'" in run_script
                ):
                    if _PERMISSIVE_SKIP_OR_NEUTRAL_RE.search(run_script):
                        violations.append(
                            Violation(
                                label,
                                "cognition-evidence",
                                "cognition-evidence guard step must not accept 'skipped' or 'neutral'",
                            )
                        )
                    else:
                        cog_guard_found = True
                    break
        if not cog_guard_found:
            violations.append(
                Violation(
                    label,
                    "cognition-evidence",
                    "cognition-evidence job uses `if: always()` and must include an explicit "
                    "fail-closed guard step enforcing `needs.cognition-gates.result == 'success'`",
                )
            )

    return violations


def _normalize_env_value(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def _merge_env_dicts(*envs: Any) -> dict[str, str]:
    merged: dict[str, str] = {}
    for env_block in envs:
        if not isinstance(env_block, dict):
            continue
        for key, raw_val in env_block.items():
            norm = _normalize_env_value(raw_val)
            if norm is not None:
                merged[str(key)] = norm
    return merged


def _is_continue_on_error_enabled(obj: dict[str, Any]) -> bool:
    return DEFAULT_REQUIRED_GATE_NO_CONTINUE_ON_ERROR_RULE.is_forbidden_continue_on_error(
        obj.get("continue-on-error")
    )


def audit_hermetic_replication_policy(
    path: Path,
    display_path: str | None = None,
    policy: HermeticReplicationPolicy = DEFAULT_HERMETIC_REPLICATION_POLICY,
) -> list[Violation]:
    """Audita de forma fail-closed o contrato hermético de jobs de replicação/avaliação.

    Exige simultaneamente:
    1. Proibição de compartilhamento de cache (sem actions/cache, rust-cache, sccache ou
       ``with.cache`` compartilhado) + variáveis explícitas de isolamento de cache e
       diretório efêmero por execução (``XDG_CACHE_HOME`` sob ``runner.temp``).
    2. Isolamento de rede / modo offline obrigatório na fase de avaliação (sem comandos
       de rede como ``curl``/``wget`` nos passos herméticos de avaliação).
    3. Limpeza determinística de ambiente (``if: always()`` sem ``continue-on-error``)
       removendo caches/temporários efêmeros.
    4. Higiene de CI: ``concurrency``, ``permissions`` sem escrita indevida, pinagem SHA-40
       e ausência de ``continue-on-error: true``.
    """
    label = display_path or str(path)
    try:
        raw_text = path.read_text(encoding="utf-8")
    except OSError as exc:
        return [Violation(label, "", f"FAIL_CLOSED: failed to read workflow file: {exc}")]

    yaml_exc_types: tuple[type[BaseException], ...] = (
        (_StdlibYamlError, yaml.YAMLError) if yaml is not None else (_StdlibYamlError,)
    )
    try:
        data = _load_yaml_document(raw_text)
    except yaml_exc_types as exc:
        return [Violation(label, "", f"FAIL_CLOSED: YAML parse error: {exc}")]

    if not isinstance(data, dict):
        return [Violation(label, "", "FAIL_CLOSED: workflow root document must be a YAML mapping")]

    violations: list[Violation] = []

    concurrency = data.get("concurrency")
    if not isinstance(concurrency, dict) or not str(concurrency.get("group") or "").strip():
        violations.append(
            Violation(
                label,
                "",
                "FAIL_CLOSED: hermetic replication workflow must declare top-level 'concurrency.group'",
            )
        )

    top_permissions = data.get("permissions")
    if top_permissions is None:
        violations.append(
            Violation(
                label,
                "",
                "FAIL_CLOSED: hermetic replication workflow must declare explicit minimal 'permissions'",
            )
        )
    else:
        top_writes = find_write_permissions(top_permissions)
        if top_writes:
            violations.append(
                Violation(
                    label,
                    "",
                    "FAIL_CLOSED: hermetic replication workflow must not declare top-level write permissions "
                    f"({', '.join(top_writes)})",
                )
            )

    jobs = data.get("jobs")
    if not isinstance(jobs, dict) or not jobs:
        violations.append(
            Violation(
                label,
                "",
                "FAIL_CLOSED: hermetic replication workflow must declare at least one job",
            )
        )
        return violations

    top_env = data.get("env")
    forbidden_cache_set = {a.lower() for a in policy.forbidden_cache_actions}

    for job_name, job_def in jobs.items():
        job_id = str(job_name)
        if not isinstance(job_def, dict):
            violations.append(
                Violation(label, job_id, "FAIL_CLOSED: job definition must be a YAML mapping")
            )
            continue

        if policy.forbid_continue_on_error and _is_continue_on_error_enabled(job_def):
            violations.append(
                Violation(
                    label,
                    job_id,
                    "FAIL_CLOSED: hermetic replication job must not set continue-on-error: true",
                )
            )

        job_writes = find_write_permissions(job_def.get("permissions"))
        if job_writes:
            violations.append(
                Violation(
                    label,
                    job_id,
                    "FAIL_CLOSED: hermetic replication job must use least-privilege permissions "
                    f"(found: {', '.join(job_writes)})",
                )
            )

        job_env = _merge_env_dicts(top_env, job_def.get("env"))

        # 1. Isolamento de cache no nível do job
        for req_key, req_val in policy.required_cache_isolation_env:
            actual = job_env.get(req_key)
            if actual != req_val:
                violations.append(
                    Violation(
                        label,
                        job_id,
                        f"FAIL_CLOSED: missing or invalid cache isolation env "
                        f"{req_key}={req_val!r} (got {actual!r})",
                    )
                )

        if policy.require_ephemeral_cache_dir and "XDG_CACHE_HOME" in job_env:
            xdg_cache = job_env.get("XDG_CACHE_HOME", "")
            if "runner.temp" not in xdg_cache or "hermetic" not in xdg_cache.lower():
                violations.append(
                    Violation(
                        label,
                        job_id,
                        "FAIL_CLOSED: job must isolate XDG_CACHE_HOME under runner.temp "
                        f"(e.g. '${{{{ runner.temp }}}}/hermetic-cache', got {xdg_cache!r})",
                    )
                )

        steps = job_def.get("steps")
        if not isinstance(steps, list) or not steps:
            violations.append(
                Violation(
                    label,
                    job_id,
                    "FAIL_CLOSED: hermetic replication job must declare executable 'steps'",
                )
            )
            continue

        offline_eval_steps = 0
        cleanup_steps = 0

        for idx, step in enumerate(steps, start=1):
            if not isinstance(step, dict):
                violations.append(
                    Violation(
                        label,
                        job_id,
                        f"FAIL_CLOSED: step #{idx} must be a YAML mapping",
                    )
                )
                continue

            step_name = str(step.get("name") or f"step #{idx}")

            if policy.forbid_continue_on_error and _is_continue_on_error_enabled(step):
                violations.append(
                    Violation(
                        label,
                        job_id,
                        f"FAIL_CLOSED: step '{step_name}' must not set continue-on-error: true",
                    )
                )

            uses_val = step.get("uses")
            if isinstance(uses_val, str) and uses_val.strip():
                uses_clean = uses_val.strip()
                action_base = uses_clean.split("@", 1)[0].strip().lower()
                if action_base in forbidden_cache_set:
                    violations.append(
                        Violation(
                            label,
                            job_id,
                            f"FAIL_CLOSED: shared cache action forbidden in hermetic replication job "
                            f"('{uses_clean}' in step '{step_name}')",
                        )
                    )
                if (
                    policy.require_sha40_pins
                    and not uses_clean.startswith("./")
                    and not _SHA40_USES_RE.match(uses_clean)
                ):
                    violations.append(
                        Violation(
                            label,
                            job_id,
                            f"FAIL_CLOSED: action '{uses_clean}' in step '{step_name}' must be pinned to a 40-char SHA",
                        )
                    )

            with_block = step.get("with")
            if isinstance(with_block, dict):
                cache_opt = with_block.get("cache")
                if cache_opt is not None and str(cache_opt).strip() not in ("", "false", "none"):
                    violations.append(
                        Violation(
                            label,
                            job_id,
                            f"FAIL_CLOSED: shared cache input 'with.cache={cache_opt!r}' is forbidden "
                            f"in step '{step_name}'",
                        )
                    )
                sccache_opt = with_block.get("enable-sccache")
                if sccache_opt is True or (
                    isinstance(sccache_opt, str) and sccache_opt.strip().lower() == "true"
                ):
                    violations.append(
                        Violation(
                            label,
                            job_id,
                            f"FAIL_CLOSED: shared sccache ('with.enable-sccache={sccache_opt!r}') is forbidden "
                            f"in step '{step_name}'",
                        )
                    )

            run_script = str(step.get("run") or "")
            step_env = _merge_env_dicts(job_env, step.get("env"))

            # 2. Verificação de isolamento de rede / offline nos passos de avaliação
            has_no_network_marker = step_env.get("ARKHE_HERMETIC_NO_NETWORK") == "1"
            if has_no_network_marker and run_script:
                if policy.require_ephemeral_cache_dir:
                    step_xdg = step_env.get("XDG_CACHE_HOME", "")
                    if "runner.temp" not in step_xdg or "hermetic" not in step_xdg.lower():
                        violations.append(
                            Violation(
                                label,
                                job_id,
                                f"FAIL_CLOSED: offline step '{step_name}' must isolate XDG_CACHE_HOME "
                                "under runner.temp (e.g. '${{ runner.temp }}/hermetic-cache', "
                                f"got {step_xdg!r})",
                            )
                        )
                missing_offline = [
                    f"{k}={v!r} (got {step_env.get(k)!r})"
                    for k, v in policy.required_no_network_env
                    if step_env.get(k) != v
                ]
                if missing_offline:
                    violations.append(
                        Violation(
                            label,
                            job_id,
                            f"FAIL_CLOSED: step '{step_name}' declares ARKHE_HERMETIC_NO_NETWORK=1 "
                            f"but misses required offline env: {', '.join(missing_offline)}",
                        )
                    )
                elif _HERMETIC_FORBIDDEN_NETWORK_CMD_RE.search(run_script):
                    violations.append(
                        Violation(
                            label,
                            job_id,
                            f"FAIL_CLOSED: offline evaluation step '{step_name}' must not invoke "
                            "network fetch tools (curl/wget/aria2c/httpie)",
                        )
                    )
                else:
                    offline_eval_steps += 1

            # 3. Verificação de limpeza determinística de ambiente (if: always())
            step_if = strip_gha_expression_wrapper(str(step.get("if") or ""))
            if (
                step_if == "always()"
                and run_script
                and _HERMETIC_CLEANUP_CMD_RE.search(run_script)
                and (
                    "hermetic" in run_script.lower()
                    or "xdg_cache_home" in run_script.lower()
                    or "runner_temp" in run_script.lower()
                )
            ):
                cleanup_steps += 1

        if offline_eval_steps == 0:
            violations.append(
                Violation(
                    label,
                    job_id,
                    "FAIL_CLOSED: hermetic replication job must execute evaluation in at least one "
                    "no-network/offline step declaring all required offline environment variables",
                )
            )

        if policy.require_cleanup_always and cleanup_steps == 0:
            violations.append(
                Violation(
                    label,
                    job_id,
                    "FAIL_CLOSED: hermetic replication job must include a deterministic environment "
                    "cleanup step with `if: always()` removing isolated hermetic cache/temp directories",
                )
            )

    return violations


def _join_shell_continuations(script: str) -> list[str]:
    joined: list[str] = []
    buf = ""
    for raw_line in script.splitlines():
        stripped = raw_line.strip()
        if not buf and (not stripped or stripped.startswith("#")):
            continue
        if stripped.endswith("\\"):
            buf += stripped[:-1] + " "
            continue
        buf += stripped
        if buf.strip():
            joined.append(buf.strip())
        buf = ""
    if buf.strip():
        joined.append(buf.strip())
    return joined


def _split_shell_commands(script: str) -> list[list[str]]:
    commands: list[list[str]] = []
    for line in _join_shell_continuations(script):
        segments = re.split(r"\s*(?:&&|\|\||;)\s*", line)
        for seg in segments:
            seg = seg.strip().lstrip("(").rstrip(")").strip()
            if not seg or seg.startswith("#"):
                continue
            try:
                tokens = shlex.split(seg, comments=True)
            except ValueError:
                tokens = seg.split()
            if tokens:
                commands.append(tokens)
    return commands


def _strip_command_wrappers(tokens: list[str]) -> list[str]:
    idx = 0
    n = len(tokens)
    while idx < n:
        tok = tokens[idx]
        if _SHELL_ENV_ASSIGN_RE.match(tok):
            idx += 1
            continue
        if tok in ("env", "sudo"):
            idx += 1
            continue
        if tok == "timeout" and idx + 1 < n:
            idx += 2
            continue
        break
    return tokens[idx:]


def _args_before_double_dash(tokens: list[str]) -> list[str]:
    try:
        sep = tokens.index("--")
    except ValueError:
        return tokens
    return tokens[:sep]


def _extract_js_subcommand(
    tokens: list[str], value_flags: tuple[str, ...]
) -> tuple[str | None, list[str]]:
    args = tokens[1:]
    idx = 0
    n = len(args)
    while idx < n:
        tok = args[idx]
        if tok in value_flags:
            idx += 2
            continue
        if tok.startswith("-"):
            idx += 1
            continue
        return tok, args[idx + 1 :]
    return None, []


def _extract_dynamic_lock_var_names(script: str) -> set[str]:
    """Extrai nomes de variáveis/arrays shell atribuídos a `--locked`/`--frozen`."""
    names: set[str] = set()
    for raw_line in script.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        for match in _DYNAMIC_LOCK_VAR_ASSIGN_RE.finditer(stripped):
            names.add(match.group(1))
    return names


def _find_conditional_lock_flag_tokens(
    sub_args: list[str],
    *,
    required_flags: tuple[str, ...],
    dynamic_lock_vars: set[str] | None = None,
) -> list[str]:
    """Identifica expansões condicionais/dinâmicas usadas no lugar de `--locked`/`--frozen` literal."""
    known_vars = dynamic_lock_vars or set()
    matched: list[str] = []
    for tok in sub_args:
        var_match = _SHELL_VAR_EXPANSION_RE.match(tok)
        if not var_match:
            continue
        var_name = var_match.group(1) or var_match.group(2) or ""
        if (
            var_name in known_vars
            or _LOCK_FLAG_VAR_NAME_RE.search(var_name)
            or any(flag in tok for flag in required_flags)
        ):
            if tok not in matched:
                matched.append(tok)
    return matched


def _format_missing_cargo_lock_error(
    *,
    context_label: str,
    cargo_cmd: str,
    sub_args: list[str],
    rule: LockedInstallWorkflowRule,
    dynamic_lock_vars: set[str] | None = None,
) -> str:
    required = " or ".join(rule.cargo_required_flags)
    if rule.forbid_conditional_lock_flag_expansion:
        dynamic_tokens = _find_conditional_lock_flag_tokens(
            sub_args,
            required_flags=rule.cargo_required_flags,
            dynamic_lock_vars=dynamic_lock_vars,
        )
        if dynamic_tokens:
            return (
                f"FAIL_CLOSED: {context_label} invokes '{cargo_cmd}' with conditional/dynamic "
                f"lock flag expansion ({', '.join(dynamic_tokens)}) instead of literal mandatory "
                f"{required}"
            )
    return f"FAIL_CLOSED: {context_label} invokes '{cargo_cmd}' without {required}"


def _audit_shell_command_tokens(
    tokens: list[str],
    rule: LockedInstallWorkflowRule,
    context_label: str,
    dynamic_lock_vars: set[str] | None = None,
) -> list[str]:
    cmd = _strip_command_wrappers(tokens)
    if not cmd:
        return []

    exe = Path(cmd[0]).name
    rest = cmd[1:]
    errors: list[str] = []

    if exe == "cargo":
        if rest and rest[0].startswith("+"):
            rest = rest[1:]
        if not rest:
            return []
        subcmd = rest[0]
        sub_args = _args_before_double_dash(rest[1:])
        if "--unlocked" in sub_args:
            errors.append(
                f"FAIL_CLOSED: {context_label} invokes 'cargo {subcmd}' with forbidden '--unlocked'"
            )
            return errors
        if subcmd in rule.cargo_exempt_subcommands:
            return []
        if subcmd == "prove":
            if sub_args and sub_args[0] == "build":
                if not any(flag in sub_args for flag in rule.cargo_required_flags):
                    errors.append(
                        _format_missing_cargo_lock_error(
                            context_label=context_label,
                            cargo_cmd="cargo prove build",
                            sub_args=sub_args[1:],
                            rule=rule,
                            dynamic_lock_vars=dynamic_lock_vars,
                        )
                    )
            return errors
        if subcmd in rule.cargo_locked_subcommands:
            if not any(flag in sub_args for flag in rule.cargo_required_flags):
                errors.append(
                    _format_missing_cargo_lock_error(
                        context_label=context_label,
                        cargo_cmd=f"cargo {subcmd}",
                        sub_args=sub_args,
                        rule=rule,
                        dynamic_lock_vars=dynamic_lock_vars,
                    )
                )
        return errors

    if exe == "uv":
        if not rest:
            return []
        subcmd = rest[0]
        sub_args = _args_before_double_dash(rest[1:])
        if subcmd == "sync":
            if not any(flag in sub_args for flag in rule.uv_sync_required_flags):
                errors.append(
                    f"FAIL_CLOSED: {context_label} invokes 'uv sync' without "
                    f"{' or '.join(rule.uv_sync_required_flags)}"
                )
        elif subcmd == "run":
            if not any(flag in sub_args for flag in rule.uv_run_required_flags):
                errors.append(
                    f"FAIL_CLOSED: {context_label} invokes 'uv run' without "
                    f"{' or '.join(rule.uv_run_required_flags)}"
                )
        elif subcmd == "pip" and len(rest) >= 2 and rest[1] == "install":
            if rule.forbid_unlocked_pip_install and "--require-hashes" not in sub_args:
                errors.append(
                    f"FAIL_CLOSED: {context_label} invokes 'uv pip install' without '--require-hashes'"
                )
        return errors

    if exe in ("pip", "pip3"):
        if rest and rest[0] == "install":
            if rule.forbid_unlocked_pip_install and "--require-hashes" not in rest[1:]:
                errors.append(
                    f"FAIL_CLOSED: {context_label} invokes '{exe} install' without '--require-hashes'"
                )
        return errors

    if (
        exe in ("python", "python3")
        and len(rest) >= 3
        and rest[0] == "-m"
        and rest[1] == "pip"
        and rest[2] == "install"
    ):
        if rule.forbid_unlocked_pip_install and "--require-hashes" not in rest[3:]:
            errors.append(
                f"FAIL_CLOSED: {context_label} invokes '{exe} -m pip install' without '--require-hashes'"
            )
        return errors

    if exe == "pnpm":
        subcmd, sub_args = _extract_js_subcommand(
            cmd, value_flags=("--dir", "-C", "--filter", "-F", "--config")
        )
        if subcmd in ("install", "i"):
            if not any(flag in sub_args for flag in rule.pnpm_install_required_flags):
                errors.append(
                    f"FAIL_CLOSED: {context_label} invokes 'pnpm {subcmd}' without "
                    f"{' or '.join(rule.pnpm_install_required_flags)}"
                )
        return errors

    if exe == "npm":
        subcmd, _ = _extract_js_subcommand(cmd, value_flags=("--prefix", "-C"))
        if rule.forbid_npm_install and subcmd in ("install", "i"):
            errors.append(
                f"FAIL_CLOSED: {context_label} invokes 'npm {subcmd}' instead of locked 'npm ci'"
            )
        return errors

    if exe == "yarn":
        subcmd, sub_args = _extract_js_subcommand(cmd, value_flags=("--cwd",))
        if subcmd in ("install", None):
            if not any(flag in sub_args for flag in rule.yarn_install_required_flags):
                errors.append(
                    f"FAIL_CLOSED: {context_label} invokes 'yarn' without "
                    f"{' or '.join(rule.yarn_install_required_flags)}"
                )
        return errors

    return errors


def _infer_repo_root(workflow_path: Path) -> Path | None:
    resolved = workflow_path.resolve()
    if resolved.parent.name == "workflows" and resolved.parent.parent.name == ".github":
        return resolved.parents[2]
    return None


def audit_locked_install_workflow(
    path: Path,
    display_path: str | None = None,
    rule: LockedInstallWorkflowRule = DEFAULT_LOCKED_INSTALL_WORKFLOW_RULE,
    repo_root: Path | None = None,
) -> list[Violation]:
    """Audita de forma fail-closed o contrato ``LockedInstallWorkflowRule`` em um workflow."""
    label = display_path or str(path)
    try:
        raw_text = path.read_text(encoding="utf-8")
    except OSError as exc:
        return [Violation(label, "", f"FAIL_CLOSED: failed to read workflow file: {exc}")]

    yaml_exc_types: tuple[type[BaseException], ...] = (
        (_StdlibYamlError, yaml.YAMLError) if yaml is not None else (_StdlibYamlError,)
    )
    try:
        data = _load_yaml_document(raw_text)
    except yaml_exc_types as exc:
        return [Violation(label, "", f"FAIL_CLOSED: YAML parse error: {exc}")]

    if not isinstance(data, dict):
        return [Violation(label, "", "FAIL_CLOSED: workflow root document must be a YAML mapping")]

    jobs = data.get("jobs")
    if not isinstance(jobs, dict) or not jobs:
        return [Violation(label, "", "FAIL_CLOSED: workflow must declare at least one job")]

    effective_root = repo_root if repo_root is not None else _infer_repo_root(path)
    violations: list[Violation] = []
    static_guard_found = False

    for job_name, job_def in jobs.items():
        job_id = str(job_name)
        if not isinstance(job_def, dict):
            violations.append(
                Violation(label, job_id, "FAIL_CLOSED: job definition must be a YAML mapping")
            )
            continue

        steps = job_def.get("steps")
        if not isinstance(steps, list):
            continue

        for idx, step in enumerate(steps, start=1):
            if not isinstance(step, dict):
                continue
            step_name = str(step.get("name") or f"step #{idx}")
            run_script = str(step.get("run") or "")
            if not run_script:
                continue

            if (
                "scripts/check_workflow_permissions.py" in run_script
                and not _is_continue_on_error_enabled(step)
                and not _is_continue_on_error_enabled(job_def)
            ):
                static_guard_found = True

            if (
                rule.require_sha256_for_downloads
                and _HERMETIC_FORBIDDEN_NETWORK_CMD_RE.search(run_script)
                and not _SHA256_CHECK_RE.search(run_script)
            ):
                violations.append(
                    Violation(
                        label,
                        job_id,
                        f"FAIL_CLOSED: step '{step_name}' downloads remote artifact without "
                        "SHA-256 verification ('sha256sum -c')",
                    )
                )

            step_dynamic_lock_vars = _extract_dynamic_lock_var_names(run_script)
            for cmd_tokens in _split_shell_commands(run_script):
                for err in _audit_shell_command_tokens(
                    cmd_tokens,
                    rule=rule,
                    context_label=f"step '{step_name}'",
                    dynamic_lock_vars=step_dynamic_lock_vars,
                ):
                    violations.append(Violation(label, job_id, err))

            if rule.inspect_referenced_shell_scripts and effective_root is not None:
                for match in _LOCAL_SHELL_SCRIPT_RE.finditer(run_script):
                    rel_script = match.group(1)
                    script_path = effective_root / rel_script
                    if not script_path.is_file():
                        violations.append(
                            Violation(
                                label,
                                job_id,
                                f"FAIL_CLOSED: step '{step_name}' references missing shell script "
                                f"'{rel_script}'",
                            )
                        )
                        continue
                    script_text = script_path.read_text(encoding="utf-8")
                    script_dynamic_lock_vars = _extract_dynamic_lock_var_names(script_text)
                    for cmd_tokens in _split_shell_commands(script_text):
                        for err in _audit_shell_command_tokens(
                            cmd_tokens,
                            rule=rule,
                            context_label=f"referenced script '{rel_script}' (from step '{step_name}')",
                            dynamic_lock_vars=script_dynamic_lock_vars,
                        ):
                            violations.append(Violation(label, job_id, err))

    if rule.require_static_guard_step and not static_guard_found:
        violations.append(
            Violation(
                label,
                "",
                "FAIL_CLOSED: workflow must execute static locked-dependency guard "
                "'python3 scripts/check_workflow_permissions.py' without continue-on-error",
            )
        )

    return violations


_RUNNER_OS_EXPR_RE = re.compile(r"\$\{\{\s*runner\.os\s*\}\}")
_HASH_FILES_CALL_RE = re.compile(r"hashFiles\(\s*([^)]+)\)", re.IGNORECASE)


def _parse_hash_files_paths(expression: str) -> list[str]:
    """Extrai literais de caminho dentro de ``hashFiles(...)`` em expressões GitHub Actions."""
    paths: list[str] = []
    for call_match in _HASH_FILES_CALL_RE.finditer(expression):
        inner = call_match.group(1)
        for token in re.finditer(r"'([^']+)'|\"([^\"]+)\"", inner):
            val = (token.group(1) or token.group(2) or "").strip()
            if val and val not in paths:
                paths.append(val)
    return paths


@dataclasses.dataclass(frozen=True)
class CacheKeyIsolationRule:
    """Contrato estático de isolamento de chaves de cache por ecossistema no CI.

    Cada regra exige que chaves de cache do ecossistema contenham:
    - ``${{ runner.os }}`` para isolar arquitetura/SO do runner;
    - marcador explícito de versão de toolchain (ex.: ``rust-1.100.1``, ``py3.12``, ``node-24``);
    - ``hashFiles(...)`` referenciando explicitamente o lockfile correspondente sem globs amplos;
    - ausência de ``restore-keys`` amplas sem ``hashFiles(...)`` do mesmo lockfile
      (impedindo restauração cruzada entre lockfiles distintos).
    """

    ecosystem: str
    lockfile_patterns: tuple[str, ...]
    toolchain_pattern: str
    require_runner_os: bool = True
    forbid_cross_lockfile_restore_keys: bool = True

    def _matches_lockfile(self, candidate: str) -> bool:
        normalized = candidate.strip().replace("\\", "/")
        return any(
            normalized == lockfile or normalized.endswith(f"/{lockfile}")
            for lockfile in self.lockfile_patterns
        )

    def _is_wildcard_lockfile(self, candidate: str) -> bool:
        normalized = candidate.strip().replace("\\", "/")
        if not any(ch in normalized for ch in ("*", "?", "[")):
            return False
        return any(lockfile in normalized for lockfile in self.lockfile_patterns)

    def validate_cache_key(
        self,
        key: str,
        *,
        expected_lockfile_prefix: str | None = None,
    ) -> list[str]:
        """Valida uma chave de cache contra esta regra e retorna a lista de violações."""
        errors: list[str] = []
        trimmed = key.strip()
        if not trimmed:
            return [f"cache key vazia para ecossistema '{self.ecosystem}'"]

        if self.require_runner_os and not _RUNNER_OS_EXPR_RE.search(trimmed):
            errors.append(
                f"chave de cache '{trimmed}' ({self.ecosystem}) deve incluir '${{{{ runner.os }}}}'"
            )

        if not re.search(self.toolchain_pattern, trimmed):
            errors.append(
                f"chave de cache '{trimmed}' ({self.ecosystem}) deve incluir versão explícita da "
                f"toolchain compatível com /{self.toolchain_pattern}/"
            )

        hash_paths = _parse_hash_files_paths(trimmed)
        if not hash_paths:
            errors.append(
                f"chave de cache '{trimmed}' ({self.ecosystem}) deve incluir hashFiles(...) do "
                f"lockfile ({', '.join(self.lockfile_patterns)})"
            )
            return errors

        wildcard_locks = [p for p in hash_paths if self._is_wildcard_lockfile(p)]
        if wildcard_locks:
            errors.append(
                f"chave de cache '{trimmed}' ({self.ecosystem}) usa glob amplo de lockfile "
                f"({wildcard_locks}), permitindo mistura entre lockfiles distintos"
            )

        matched_locks = [
            p for p in hash_paths if self._matches_lockfile(p) and not self._is_wildcard_lockfile(p)
        ]
        if not matched_locks:
            errors.append(
                f"chave de cache '{trimmed}' ({self.ecosystem}) não referencia lockfile esperado "
                f"({', '.join(self.lockfile_patterns)}) em hashFiles(...): encontrado {hash_paths}"
            )
        elif expected_lockfile_prefix:
            prefix = expected_lockfile_prefix.strip("/").replace("\\", "/")
            if not any(p.replace("\\", "/").startswith(f"{prefix}/") for p in matched_locks):
                errors.append(
                    f"chave de cache '{trimmed}' ({self.ecosystem}) deve referenciar o lockfile "
                    f"sob '{prefix}/' em hashFiles(...): encontrado {matched_locks}"
                )

        return errors

    def validate_restore_keys(
        self,
        restore_keys: Any,
        *,
        expected_lockfile_prefix: str | None = None,
    ) -> list[str]:
        """Rejeita ``restore-keys`` amplas sem ``hashFiles(...)`` do lockfile correspondente."""
        if not self.forbid_cross_lockfile_restore_keys or restore_keys is None:
            return []

        lines: list[str] = []
        if isinstance(restore_keys, str):
            lines = [line.strip() for line in restore_keys.splitlines() if line.strip()]
        elif isinstance(restore_keys, list):
            lines = [str(item).strip() for item in restore_keys if str(item).strip()]
        else:
            return [
                f"restore-keys com tipo inválido ({type(restore_keys).__name__}) para '{self.ecosystem}'"
            ]

        errors: list[str] = []
        for entry in lines:
            entry_errors = self.validate_cache_key(
                entry,
                expected_lockfile_prefix=expected_lockfile_prefix,
            )
            if entry_errors:
                errors.append(
                    f"restore-key ampla '{entry}' ({self.ecosystem}) permite restauração cruzada "
                    f"entre lockfiles distintos: {'; '.join(entry_errors)}"
                )
        return errors


CI_CACHE_KEY_ISOLATION_RULES: dict[str, CacheKeyIsolationRule] = {
    "cargo": CacheKeyIsolationRule(
        ecosystem="cargo",
        lockfile_patterns=("Cargo.lock",),
        toolchain_pattern=r"rust-\d+\.\d+(?:\.\d+)?",
    ),
    "uv": CacheKeyIsolationRule(
        ecosystem="uv",
        lockfile_patterns=("uv.lock",),
        toolchain_pattern=r"py(?:thon)?-?3\.\d+",
    ),
    "npm": CacheKeyIsolationRule(
        ecosystem="npm",
        lockfile_patterns=("package-lock.json",),
        toolchain_pattern=r"node-?\d+",
    ),
    "pnpm": CacheKeyIsolationRule(
        ecosystem="pnpm",
        lockfile_patterns=("pnpm-lock.yaml",),
        toolchain_pattern=r"node-?\d+",
    ),
}

CI_REQUIRED_CACHE_ECOSYSTEMS: tuple[str, ...] = ("cargo", "uv", "pnpm")


def _infer_cache_ecosystem(step: dict[str, Any]) -> str | None:
    """Infere o ecossistema de um passo ``actions/cache`` a partir de ``path`` e ``key``."""
    with_block = step.get("with")
    if not isinstance(with_block, dict):
        return None
    path_text = str(with_block.get("path") or "").lower()
    key_text = str(with_block.get("key") or "").lower()
    combined = f"{path_text}\n{key_text}"

    if (
        "uv.lock" in combined
        or ".cache/uv" in combined
        or "-uv-" in key_text
        or key_text.startswith("uv-")
    ):
        return "uv"
    if (
        "package-lock.json" in combined
        or "~/.npm" in combined
        or "/.npm" in combined
        or key_text.startswith("npm-")
    ):
        return "npm"
    if "pnpm-lock.yaml" in combined or "pnpm" in combined:
        return "pnpm"
    if (
        "cargo.lock" in combined
        or "wasm-verifier" in combined
        or ".cargo" in combined
        or key_text.startswith("cargo-")
    ):
        return "cargo"
    return None


def audit_ci_cache_isolation(
    path: Path,
    display_path: str | None = None,
    *,
    rules: dict[str, CacheKeyIsolationRule] | None = None,
) -> list[Violation]:
    """Audita o isolamento das chaves de cache (Cargo, uv, npm/pnpm) em ``ci.yml``.

    Fail-closed: rejeita chaves sem ``runner.os``, sem versão de toolchain, sem ``hashFiles(...)``
    do lockfile correspondente, com globs amplos de lockfile, ou com ``restore-keys`` que cruzem
    lockfiles distintos.
    """
    label = display_path or str(path)
    active_rules = rules or CI_CACHE_KEY_ISOLATION_RULES
    try:
        raw_text = path.read_text(encoding="utf-8")
    except OSError as exc:
        return [Violation(label, "", f"Failed to read workflow file: {exc}")]

    try:
        doc = _load_yaml_document(raw_text)
    except Exception as exc:
        return [Violation(label, "", f"Failed to parse workflow YAML (fail-closed): {exc}")]

    if not isinstance(doc, dict):
        return [Violation(label, "", "Workflow root must be a YAML mapping (fail-closed).")]

    jobs = doc.get("jobs")
    if not isinstance(jobs, dict):
        return [Violation(label, "", "Workflow has no valid 'jobs' mapping (fail-closed).")]

    violations: list[Violation] = []
    covered_ecosystems: set[str] = set()

    for job_id, job_def in jobs.items():
        if not isinstance(job_def, dict):
            continue
        steps = job_def.get("steps")
        if not isinstance(steps, list):
            continue

        for idx, step in enumerate(steps):
            if not isinstance(step, dict):
                continue
            uses = str(step.get("uses") or "").strip()
            if not uses:
                continue
            uses_lower = uses.lower()
            step_name = str(step.get("name") or f"step[{idx}]")
            with_block = step.get("with") if isinstance(step.get("with"), dict) else {}

            # 1. actions/cache
            if uses_lower.startswith("actions/cache@"):
                ecosystem = _infer_cache_ecosystem(step)
                if ecosystem is None or ecosystem not in active_rules:
                    violations.append(
                        Violation(
                            label,
                            str(job_id),
                            f"Passo '{step_name}' usa actions/cache sem ecossistema reconhecido "
                            "(cargo/uv/npm/pnpm) para validação de isolamento de lockfile.",
                        )
                    )
                    continue
                covered_ecosystems.add(ecosystem)
                rule = active_rules[ecosystem]
                key_val = str(with_block.get("key") or "")
                for err in rule.validate_cache_key(key_val):
                    violations.append(Violation(label, str(job_id), f"Passo '{step_name}': {err}"))
                for err in rule.validate_restore_keys(with_block.get("restore-keys")):
                    violations.append(Violation(label, str(job_id), f"Passo '{step_name}': {err}"))
                continue

            # 2. Swatinem/rust-cache
            if uses_lower.startswith("swatinem/rust-cache@"):
                covered_ecosystems.add("cargo")
                rule = active_rules["cargo"]
                key_val = str(with_block.get("key") or "")
                workspaces_val = str(with_block.get("workspaces") or "").strip()
                expected_prefix = (
                    workspaces_val if workspaces_val and workspaces_val.startswith(".") else None
                )
                for err in rule.validate_cache_key(
                    key_val,
                    expected_lockfile_prefix=expected_prefix,
                ):
                    violations.append(
                        Violation(
                            label,
                            str(job_id),
                            f"Passo '{step_name}' (Swatinem/rust-cache): {err}",
                        )
                    )
                continue

            # 3. rafael-arkhe/arkhe/.github/actions/setup-rust-ci
            if "/.github/actions/setup-rust-ci@" in uses_lower:
                enable_cache = str(with_block.get("enable-cache", "true")).strip().lower()
                if enable_cache == "false":
                    continue
                covered_ecosystems.add("cargo")
                rule = active_rules["cargo"]
                key_val = str(with_block.get("cache-key") or "")
                for err in rule.validate_cache_key(key_val):
                    violations.append(
                        Violation(
                            label,
                            str(job_id),
                            f"Passo '{step_name}' (setup-rust-ci): {err}",
                        )
                    )
                continue

            # 4. actions/setup-node with built-in cache: npm | pnpm
            if uses_lower.startswith("actions/setup-node@") and with_block.get("cache"):
                cache_kind = str(with_block.get("cache") or "").strip().lower()
                if cache_kind in active_rules:
                    covered_ecosystems.add(cache_kind)
                    rule = active_rules[cache_kind]
                    node_ver = str(with_block.get("node-version") or "").strip()
                    if not node_ver or not re.search(r"\d+", node_ver):
                        violations.append(
                            Violation(
                                label,
                                str(job_id),
                                f"Passo '{step_name}' (actions/setup-node cache={cache_kind}) "
                                "deve declarar 'node-version' explícito.",
                            )
                        )
                    dep_path = str(with_block.get("cache-dependency-path") or "").strip()
                    if not dep_path:
                        violations.append(
                            Violation(
                                label,
                                str(job_id),
                                f"Passo '{step_name}' (actions/setup-node cache={cache_kind}) "
                                f"deve declarar 'cache-dependency-path' explícito apontando para "
                                f"{', '.join(rule.lockfile_patterns)} para impedir mistura entre "
                                "lockfiles distintos.",
                            )
                        )
                    else:
                        dep_lines = [line.strip() for line in dep_path.splitlines() if line.strip()]
                        for dep_entry in dep_lines:
                            if rule._is_wildcard_lockfile(dep_entry) or "*" in dep_entry:
                                violations.append(
                                    Violation(
                                        label,
                                        str(job_id),
                                        f"Passo '{step_name}': cache-dependency-path '{dep_entry}' "
                                        "não pode usar curingas que cruzem lockfiles distintos.",
                                    )
                                )
                            elif not rule._matches_lockfile(dep_entry):
                                violations.append(
                                    Violation(
                                        label,
                                        str(job_id),
                                        f"Passo '{step_name}': cache-dependency-path '{dep_entry}' "
                                        f"não corresponde ao lockfile esperado "
                                        f"({', '.join(rule.lockfile_patterns)}).",
                                    )
                                )

    missing_ecosystems = [
        eco for eco in CI_REQUIRED_CACHE_ECOSYSTEMS if eco not in covered_ecosystems
    ]
    if missing_ecosystems:
        violations.append(
            Violation(
                label,
                "",
                "Workflow ci.yml não declara cache isolado para todos os ecossistemas obrigatórios "
                f"(ausentes: {', '.join(missing_ecosystems)}; encontrados: {sorted(covered_ecosystems)}).",
            )
        )

    return violations


def audit_workflows_dir(
    workflows_dir: Path,
    repo_root: Path | None = None,
    *,
    required_gates_only: bool = False,
) -> list[Violation]:
    if not workflows_dir.is_dir():
        return [
            Violation(
                str(workflows_dir),
                "",
                f"Workflows directory does not exist: {workflows_dir}",
            )
        ]

    files = sorted(
        p for p in workflows_dir.iterdir() if p.is_file() and p.suffix.lower() in (".yml", ".yaml")
    )
    if not files:
        return [
            Violation(
                str(workflows_dir),
                "",
                f"No workflow YAML files found under {workflows_dir}",
            )
        ]

    violations: list[Violation] = []
    for wf_path in files:
        display = str(wf_path)
        if repo_root is not None:
            try:
                display = wf_path.resolve().relative_to(repo_root.resolve()).as_posix()
            except ValueError:
                display = str(wf_path)
        violations.extend(
            DEFAULT_REQUIRED_GATE_NO_CONTINUE_ON_ERROR_RULE.evaluate_file(
                wf_path, display_path=display
            )
        )
        if required_gates_only:
            continue
        violations.extend(audit_workflow_file(wf_path, display_path=display))
        violations.extend(audit_workflow_concurrency(wf_path, display_path=display))
        if wf_path.name == CI_WORKFLOW_FILENAME:
            violations.extend(audit_ci_aggregator_fail_closed(wf_path, display_path=display))
            violations.extend(audit_ci_cache_isolation(wf_path, display_path=display))
        if wf_path.name in HERMETIC_REPLICATION_WORKFLOWS:
            violations.extend(audit_hermetic_replication_policy(wf_path, display_path=display))
        if wf_path.name in LOCKED_INSTALL_WORKFLOWS:
            violations.extend(
                audit_locked_install_workflow(
                    wf_path,
                    display_path=display,
                    repo_root=repo_root,
                )
            )
    return violations


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Audit GitHub Actions workflows to verify no pull_request-triggered job "
            "declares write permissions without a job-level pull_request exclusion, "
            "every workflow declares a top-level concurrency block, "
            "no required gate job/step sets continue-on-error: true, "
            "and that ci.yml enforces a fail-closed evidence aggregator contract."
        )
    )
    parser.add_argument(
        "--workflows-dir",
        type=Path,
        default=Path(".github/workflows"),
        help="Path to the .github/workflows directory (default: .github/workflows).",
    )
    parser.add_argument(
        "--required-gates-only",
        action="store_true",
        help=(
            "Run only RequiredGateNoContinueOnErrorRule (fail-closed ban on continue-on-error: true "
            "in required gate jobs/steps, safe for cross-repo reusable guards)."
        ),
    )
    parser.add_argument(
        "files",
        nargs="*",
        type=Path,
        help="Optional explicit workflow YAML files to audit instead of scanning --workflows-dir.",
    )
    args = parser.parse_args(argv)

    repo_root = Path.cwd()
    if args.files:
        violations: list[Violation] = []
        for file_path in args.files:
            violations.extend(
                DEFAULT_REQUIRED_GATE_NO_CONTINUE_ON_ERROR_RULE.evaluate_file(file_path)
            )
            if args.required_gates_only:
                continue
            violations.extend(audit_workflow_file(file_path))
            violations.extend(audit_workflow_concurrency(file_path))
            if file_path.name == CI_WORKFLOW_FILENAME:
                violations.extend(audit_ci_aggregator_fail_closed(file_path))
                violations.extend(audit_ci_cache_isolation(file_path))
            if file_path.name in HERMETIC_REPLICATION_WORKFLOWS:
                violations.extend(audit_hermetic_replication_policy(file_path))
            if file_path.name in LOCKED_INSTALL_WORKFLOWS:
                violations.extend(audit_locked_install_workflow(file_path, repo_root=repo_root))
        checked_desc = f"{len(args.files)} workflow file(s)"
    else:
        violations = audit_workflows_dir(
            args.workflows_dir,
            repo_root=repo_root,
            required_gates_only=args.required_gates_only,
        )
        checked_desc = str(args.workflows_dir)

    if violations:
        for violation in violations:
            print(f"ERROR: {violation.format()}", file=sys.stderr)
        print(
            f"FAILED: {len(violations)} workflow permission violation(s) detected in {checked_desc}.",
            file=sys.stderr,
        )
        return 1

    print(f"OK: workflow permissions audit passed with zero violations ({checked_desc}).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
