#!/usr/bin/env python3
"""Auditor automático de gargalos da fila de PRs nos 7 repositórios Arkhe.

Detecta e classifica gargalos operacionais de entrega:
- CONFLICTING: PR com conflito de merge (`dirty` / `CONFLICTING` / `mergeable=False`).
- STALE_GT_48H: PR sem atividade há mais de 48 horas (até 7 dias).
- STALE_GT_7D: PR sem atividade há mais de 168 horas (7 dias) — revisão de fechamento/rebase.
- CI_INFRA_BLOCKED: PR com job/check de CI bloqueado sem execução de etapas (`steps: []`).
- EMPTY_PR: PR aberto sem arquivos alterados (`changed_files == 0`).
- DUPLICATE_OPEN_PR: PR aberto duplicado de outro PR aberto no mesmo repositório (sobreposição de arquivos >= 60% ou prefixo normalizado de branch/título).
- SUPERSEDED_BY_MERGED_PR: PR aberto vazio (`changed_files == 0`) ou subsumido (>= 60%) por PR recém-mergeado.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Sequence
from dataclasses import asdict, dataclass, field, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

_MULTICLOUD_SCRIPTS_DIR = str(
    Path(__file__).resolve().parents[1] / "ops" / "multicloud" / "scripts"
)
if _MULTICLOUD_SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, _MULTICLOUD_SCRIPTS_DIR)

from strict_io import StrictParseError, strict_json_loads  # noqa: E402

# Limiares explícitos de SLA da fila de PRs
CONFLICT_ALERT_HOURS: int = 24
STALE_WARN_HOURS: int = 48
STALE_CRIT_HOURS: int = 168
CONFLICT_RATIO_WARN: float = 0.25
CONFLICT_RATIO_TARGET: float = 0.15
DUPLICATE_FILE_OVERLAP_THRESHOLD: float = 0.60
RECENT_MERGED_WINDOW_HOURS: int = 48

# Rótulo não destrutivo aplicado em PRs conflitantes (opt-in)
NEEDS_REBASE_LABEL: str = "needs-rebase"

# Estados canônicos de gargalo
BOTTLENECK_CONFLICTING: str = "CONFLICTING"
BOTTLENECK_STALE_GT_48H: str = "STALE_GT_48H"
BOTTLENECK_STALE_GT_7D: str = "STALE_GT_7D"
BOTTLENECK_CI_INFRA_BLOCKED: str = "CI_INFRA_BLOCKED"
BOTTLENECK_EMPTY_PR: str = "EMPTY_PR"
BOTTLENECK_DUPLICATE_OPEN_PR: str = "DUPLICATE_OPEN_PR"
BOTTLENECK_SUPERSEDED_BY_MERGED_PR: str = "SUPERSEDED_BY_MERGED_PR"

ALL_BOTTLENECK_STATES: tuple[str, ...] = (
    BOTTLENECK_CONFLICTING,
    BOTTLENECK_STALE_GT_48H,
    BOTTLENECK_STALE_GT_7D,
    BOTTLENECK_CI_INFRA_BLOCKED,
    BOTTLENECK_EMPTY_PR,
    BOTTLENECK_DUPLICATE_OPEN_PR,
    BOTTLENECK_SUPERSEDED_BY_MERGED_PR,
)

# Alertas de SLA
SLA_ALERT_CONFLICT_GT_24H: str = "CONFLICT_GT_24H"
SLA_ALERT_STALE_REVIEW_REQUIRED: str = "STALE_REVIEW_REQUIRED"
SLA_ALERT_CONFLICT_RATIO_EXCEEDED: str = "CONFLICT_RATIO_EXCEEDED"

# Contratos de chaves fechadas para parsing estrito F0.1 de snapshots offline
ALLOWED_SNAPSHOT_ROOT_KEYS: frozenset[str] = frozenset(
    {"prs", "repos", "merged_prs", "recent_merged_prs"}
)
SNAPSHOT_ROOT_ALLOWED_KEYS: frozenset[str] = ALLOWED_SNAPSHOT_ROOT_KEYS
SNAPSHOT_PR_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        "repo",
        "number",
        "state",
        "title",
        "html_url",
        "url",
        "author",
        "user",
        "created_at",
        "updated_at",
        "merged",
        "merged_at",
        "mergeable",
        "mergeable_state",
        "labels",
        "jobs",
        "check_runs",
        "ci_jobs",
        "files",
        "changed_file_paths",
        "changed_files",
        "head_ref",
        "branch",
        "head",
    }
)
SNAPSHOT_JOB_ALLOWED_KEYS: frozenset[str] = frozenset(
    {"id", "name", "status", "conclusion", "started_at", "completed_at", "steps"}
)


def _dumps_strict_json(payload: Any) -> str:
    """Serializa JSON em modo estrito rejeitando NaN/Infinity (allow_nan=False)."""
    return json.dumps(payload, indent=2, ensure_ascii=False, allow_nan=False)


def _validate_closed_keys(
    mapping: dict[str, Any],
    allowed: frozenset[str],
    *,
    context: str,
) -> None:
    """Rejeita chaves fora do contrato fechado para um objeto de snapshot."""
    unknown = sorted(set(mapping.keys()) - allowed)
    if unknown:
        raise ValueError(f"Chave(s) desconhecida(s) proibida(s) em {context}: {unknown}.")


# Os 9 repositórios do ecossistema Arkhe
DEFAULT_REPOS: tuple[str, ...] = (
    "rafael-arkhe/DataTablesSrc",
    "rafael-arkhe/LMCache",
    "rafael-arkhe/arkhe",
    "rafael-arkhe/arkhe-chain",
    "rafael-arkhe/arkhe-os",
    "rafael-arkhe/arkhe-solana",
    "rafael-arkhe/quadratic-agi",
    "rafael-arkhe/qvac",
    "rafael-arkhe/rbb-arkhe",
)

_NON_BLOCKING_CI_CONCLUSIONS: frozenset[str] = frozenset({"success", "skipped", "neutral"})
_CONFLICTING_MERGE_STATES: frozenset[str] = frozenset({"dirty", "conflicting"})
_RETRYABLE_HTTP_STATUS_CODES: frozenset[int] = frozenset({429, 502, 503, 504})
_MAX_RETRY_BACKOFF_SECONDS: float = 60.0
_MIN_BRANCH_PREFIX_LEN: int = 10
_MIN_TITLE_PREFIX_LEN: int = 16
_MIN_TITLE_PREFIX_TOKENS: int = 3
_BRANCH_UUID_RE = re.compile(r"-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_BRANCH_TRAILING_TOKEN_RE = re.compile(
    r"-(?:[a-z]{1,3}\d+[a-z0-9]*|[0-9a-f]{6,}|(?:v|retry|attempt|run)-?\d+|\d+)$"
)
_TITLE_LEADING_TAG_RE = re.compile(r"^(?:\[(?:wip|draft|retry|auto|bot)\]\s*)+")
_TITLE_TRAILING_ATTEMPT_RE = re.compile(
    r"(?:\s*[\(\[]\s*(?:retry|attempt|tentativa|v\d+)\s*\d*\s*[\)\]]"
    r"|\s*[-–—]\s*(?:retry|attempt|tentativa|v\d+)\s*\d*)+$"
)
_TITLE_NON_ALNUM_RE = re.compile(r"[^\w#]+")


@dataclass(frozen=True)
class PrQueueEntry:
    """Entrada classificada de um PR aberto na fila."""

    repo: str
    number: int
    title: str
    url: str
    author: str
    created_at: str
    updated_at: str
    age_hours: float
    inactive_hours: float
    mergeable_state: str
    labels: tuple[str, ...] = ()
    bottlenecks: tuple[str, ...] = ()
    sla_alerts: tuple[str, ...] = ()
    severity_score: int = 0
    recommended_action: str = "nenhuma"
    needs_rebase_label: bool = False
    changed_files: int | None = None
    duplicate_of: int | None = None
    superseded_by: tuple[int, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        """Serializa a entrada em dicionário JSON determinístico."""
        data = asdict(self)
        data["labels"] = list(self.labels)
        data["bottlenecks"] = list(self.bottlenecks)
        data["sla_alerts"] = list(self.sla_alerts)
        data["superseded_by"] = list(self.superseded_by)
        return data


@dataclass(frozen=True)
class RepoQueueSummary:
    """Resumo consolidado da fila de PRs para um repositório."""

    repo: str
    open_prs: int
    conflicting_prs: int
    stale_gt_48h_prs: int
    stale_gt_7d_prs: int
    ci_infra_blocked_prs: int
    conflict_ratio: float
    conflict_ratio_alert: bool
    empty_prs: int = 0
    duplicate_open_prs: int = 0
    superseded_prs: int = 0

    def to_dict(self) -> dict[str, Any]:
        """Serializa o resumo por repositório em dicionário JSON."""
        return asdict(self)


@dataclass(frozen=True)
class PrQueueReport:
    """Contrato canônico de saída do auditor de gargalos da fila de PRs."""

    generated_at: str
    repos: tuple[str, ...]
    total_open_prs: int
    total_conflicting_prs: int
    total_stale_gt_48h_prs: int
    total_stale_gt_7d_prs: int
    total_ci_infra_blocked_prs: int
    conflict_ratio: float
    conflict_ratio_alert: bool
    conflict_ratio_below_target: bool
    total_empty_prs: int = 0
    total_duplicate_open_prs: int = 0
    total_superseded_prs: int = 0
    sla_thresholds: dict[str, int | float] = field(
        default_factory=lambda: {
            "conflict_alert_hours": CONFLICT_ALERT_HOURS,
            "stale_warn_hours": STALE_WARN_HOURS,
            "stale_crit_hours": STALE_CRIT_HOURS,
            "conflict_ratio_warn": CONFLICT_RATIO_WARN,
            "conflict_ratio_target": CONFLICT_RATIO_TARGET,
            "duplicate_file_overlap_threshold": DUPLICATE_FILE_OVERLAP_THRESHOLD,
        }
    )
    repo_summaries: tuple[RepoQueueSummary, ...] = ()
    ranked_bottlenecks: tuple[PrQueueEntry, ...] = ()
    labeled_prs: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        """Serializa o relatório completo em dicionário JSON determinístico."""
        return {
            "generated_at": self.generated_at,
            "repos": list(self.repos),
            "total_open_prs": self.total_open_prs,
            "total_conflicting_prs": self.total_conflicting_prs,
            "total_stale_gt_48h_prs": self.total_stale_gt_48h_prs,
            "total_stale_gt_7d_prs": self.total_stale_gt_7d_prs,
            "total_ci_infra_blocked_prs": self.total_ci_infra_blocked_prs,
            "total_empty_prs": self.total_empty_prs,
            "total_duplicate_open_prs": self.total_duplicate_open_prs,
            "total_superseded_prs": self.total_superseded_prs,
            "conflict_ratio": self.conflict_ratio,
            "conflict_ratio_alert": self.conflict_ratio_alert,
            "conflict_ratio_below_target": self.conflict_ratio_below_target,
            "sla_thresholds": dict(self.sla_thresholds),
            "repo_summaries": [item.to_dict() for item in self.repo_summaries],
            "ranked_bottlenecks": [item.to_dict() for item in self.ranked_bottlenecks],
            "labeled_prs": list(self.labeled_prs),
        }


def _parse_iso_utc(raw: Any, *, field_name: str) -> datetime:
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError(f"Campo temporal obrigatório ausente ou inválido: {field_name}")
    normalized = raw.strip()
    if normalized.endswith("Z"):
        normalized = normalized[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(normalized)
    except ValueError as exc:
        raise ValueError(f"Timestamp ISO-8601 inválido em '{field_name}': {raw!r}") from exc
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def _format_iso_utc(dt: datetime) -> str:
    return dt.astimezone(UTC).isoformat().replace("+00:00", "Z")


def _extract_labels(raw_labels: Any) -> tuple[str, ...]:
    if not isinstance(raw_labels, list):
        return ()
    extracted: list[str] = []
    for item in raw_labels:
        if isinstance(item, str) and item.strip():
            extracted.append(item.strip())
        elif isinstance(item, dict):
            name = item.get("name")
            if isinstance(name, str) and name.strip():
                extracted.append(name.strip())
    return tuple(dict.fromkeys(extracted))


def _extract_author(pr_payload: dict[str, Any]) -> str:
    author = pr_payload.get("author")
    if isinstance(author, str) and author.strip():
        return author.strip()
    if isinstance(author, dict) and isinstance(author.get("login"), str):
        return author["login"].strip()
    user = pr_payload.get("user")
    if isinstance(user, dict) and isinstance(user.get("login"), str):
        return user["login"].strip()
    return "desconhecido"


def _normalize_mergeable_state(pr_payload: dict[str, Any]) -> str:
    raw_state = pr_payload.get("mergeable_state")
    if isinstance(raw_state, str) and raw_state.strip():
        return raw_state.strip().lower()
    mergeable = pr_payload.get("mergeable")
    if isinstance(mergeable, str) and mergeable.strip():
        return mergeable.strip().lower()
    if mergeable is False:
        return "conflicting"
    if mergeable is True:
        return "clean"
    return "unknown"


def _is_conflicting(pr_payload: dict[str, Any]) -> bool:
    mergeable = pr_payload.get("mergeable")
    if mergeable is False:
        return True
    if isinstance(mergeable, str) and mergeable.strip().lower() in _CONFLICTING_MERGE_STATES:
        return True
    raw_state = pr_payload.get("mergeable_state")
    if isinstance(raw_state, str) and raw_state.strip().lower() in _CONFLICTING_MERGE_STATES:
        return True
    return False


def _is_ci_infra_blocked(pr_payload: dict[str, Any]) -> bool:
    for key in ("jobs", "check_runs", "ci_jobs"):
        entries = pr_payload.get(key)
        if not isinstance(entries, list):
            continue
        for job in entries:
            if not isinstance(job, dict):
                continue
            steps = job.get("steps")
            if not isinstance(steps, list) or len(steps) > 0:
                continue
            conclusion = str(job.get("conclusion") or "").strip().lower()
            if conclusion not in _NON_BLOCKING_CI_CONCLUSIONS:
                return True
    return False


def _extract_changed_file_paths(pr_payload: dict[str, Any]) -> frozenset[str]:
    paths: list[str] = []
    for key in ("files", "changed_file_paths", "changed_files"):
        raw_files = pr_payload.get(key)
        if not isinstance(raw_files, list):
            continue
        for item in raw_files:
            if isinstance(item, str) and item.strip():
                paths.append(item.strip())
            elif isinstance(item, dict):
                filename = item.get("filename") or item.get("path")
                if isinstance(filename, str) and filename.strip():
                    paths.append(filename.strip())
    return frozenset(paths)


def _extract_changed_files(pr_payload: dict[str, Any]) -> int | None:
    raw = pr_payload.get("changed_files")
    if isinstance(raw, int) and not isinstance(raw, bool) and raw >= 0:
        return raw
    if isinstance(raw, list):
        return len(_extract_changed_file_paths(pr_payload))
    for key in ("files", "changed_file_paths"):
        raw_files = pr_payload.get(key)
        if isinstance(raw_files, list):
            return len(_extract_changed_file_paths(pr_payload))
    return None


def _extract_head_ref(pr_payload: dict[str, Any]) -> str:
    for key in ("head_ref", "branch"):
        raw = pr_payload.get(key)
        if isinstance(raw, str) and raw.strip():
            return raw.strip()
    head = pr_payload.get("head")
    if isinstance(head, dict):
        ref = head.get("ref")
        if isinstance(ref, str) and ref.strip():
            return ref.strip()
    return ""


def _normalize_branch_prefix(branch: str) -> str:
    normalized = branch.strip().lower()
    if not normalized:
        return ""
    normalized = _BRANCH_UUID_RE.sub("", normalized)
    while True:
        updated = _BRANCH_TRAILING_TOKEN_RE.sub("", normalized)
        if updated == normalized:
            break
        normalized = updated
    normalized = normalized.strip("-/_ ")
    if len(normalized) < _MIN_BRANCH_PREFIX_LEN:
        return ""
    return normalized


def _normalize_title_prefix(title: str) -> str:
    normalized = title.strip().lower()
    if not normalized:
        return ""
    normalized = _TITLE_LEADING_TAG_RE.sub("", normalized)
    normalized = _TITLE_TRAILING_ATTEMPT_RE.sub("", normalized)
    normalized = _TITLE_NON_ALNUM_RE.sub(" ", normalized).strip()
    if (
        len(normalized) < _MIN_TITLE_PREFIX_LEN
        or len(normalized.split()) < _MIN_TITLE_PREFIX_TOKENS
    ):
        return ""
    return normalized


def _file_overlap_score(
    paths_a: Sequence[str] | frozenset[str],
    paths_b: Sequence[str] | frozenset[str],
    *,
    directional: bool = False,
) -> float:
    """Calcula sobreposição (Jaccard/containment) entre dois conjuntos de caminhos."""
    set_a = set(paths_a)
    set_b = set(paths_b)
    if not set_a or not set_b:
        return 0.0
    intersection = len(set_a & set_b)
    if intersection == 0:
        return 0.0
    jaccard = intersection / len(set_a | set_b)
    if directional:
        containment = intersection / len(set_a)
    else:
        containment = intersection / min(len(set_a), len(set_b))
    return max(jaccard, containment)


def _is_duplicate_pair(
    *,
    files_a: frozenset[str],
    branch_a: str,
    title_a: str,
    files_b: frozenset[str],
    branch_b: str,
    title_b: str,
) -> bool:
    if _file_overlap_score(files_a, files_b, directional=False) >= DUPLICATE_FILE_OVERLAP_THRESHOLD:
        return True
    if branch_a and branch_b and branch_a == branch_b:
        return True
    if title_a and title_b and title_a == title_b:
        return True
    return False


def _is_merged_pr_payload(pr_payload: dict[str, Any]) -> bool:
    if pr_payload.get("merged") is True:
        return True
    merged_at = pr_payload.get("merged_at")
    return isinstance(merged_at, str) and bool(merged_at.strip())


def _is_closed_unmerged_pr_payload(pr_payload: dict[str, Any]) -> bool:
    state = str(pr_payload.get("state") or "").strip().lower()
    return state == "closed" and not _is_merged_pr_payload(pr_payload)


def _compute_severity_score(
    bottlenecks: tuple[str, ...],
    sla_alerts: tuple[str, ...],
) -> int:
    severity = 0
    if BOTTLENECK_CONFLICTING in bottlenecks:
        severity += 40
    if BOTTLENECK_STALE_GT_7D in bottlenecks:
        severity += 35
    if BOTTLENECK_SUPERSEDED_BY_MERGED_PR in bottlenecks:
        severity += 30
    if BOTTLENECK_CI_INFRA_BLOCKED in bottlenecks:
        severity += 25
    if BOTTLENECK_EMPTY_PR in bottlenecks:
        severity += 20
    if BOTTLENECK_DUPLICATE_OPEN_PR in bottlenecks:
        severity += 20
    if BOTTLENECK_STALE_GT_48H in bottlenecks:
        severity += 15
    if SLA_ALERT_CONFLICT_GT_24H in sla_alerts:
        severity += 10
    return severity


def _recommended_action(
    bottlenecks: tuple[str, ...],
    *,
    duplicate_of: int | None = None,
    superseded_by: tuple[int, ...] = (),
) -> str:
    has_superseded = BOTTLENECK_SUPERSEDED_BY_MERGED_PR in bottlenecks
    has_conflict = BOTTLENECK_CONFLICTING in bottlenecks
    has_7d = BOTTLENECK_STALE_GT_7D in bottlenecks
    has_ci = BOTTLENECK_CI_INFRA_BLOCKED in bottlenecks
    has_48h = BOTTLENECK_STALE_GT_48H in bottlenecks
    has_empty = BOTTLENECK_EMPTY_PR in bottlenecks
    has_duplicate = BOTTLENECK_DUPLICATE_OPEN_PR in bottlenecks

    dup_suffix = f" (duplicata de #{duplicate_of})" if duplicate_of is not None else ""

    if has_superseded:
        if superseded_by:
            refs = ", ".join(f"#{num}" for num in superseded_by)
            return f"fechar-subsumido (por {refs}){dup_suffix}"
        return f"fechar-subsumido (0 arquivos alterados){dup_suffix}"
    if has_conflict and has_7d:
        return f"revisao-fechamento-ou-rebase (aplicar needs-rebase){dup_suffix}"
    if has_7d:
        return f"revisao-fechamento-ou-rebase{dup_suffix}"
    if has_conflict:
        return f"rebase-necessario (aplicar needs-rebase){dup_suffix}"
    if has_empty:
        return f"fechar-pr-vazio (0 arquivos alterados){dup_suffix}"
    if has_duplicate:
        return f"fechar-ou-consolidar-duplicata{dup_suffix}"
    if has_ci:
        return f"verificar-infra-ci (steps vazio){dup_suffix}"
    if has_48h:
        return f"destravar-revisao (>48h sem atividade){dup_suffix}"
    return "nenhuma"


def classify_pr(pr_payload: dict[str, Any], *, now: datetime) -> PrQueueEntry:
    """Classifica um PR aberto quanto aos estados de gargalo e alertas de SLA."""
    if not isinstance(pr_payload, dict):
        raise ValueError("Cada entrada de PR deve ser um objeto JSON (dict).")

    repo = pr_payload.get("repo")
    if not isinstance(repo, str) or "/" not in repo.strip():
        raise ValueError(f"Campo 'repo' inválido no payload do PR: {repo!r}")
    repo = repo.strip()

    number = pr_payload.get("number")
    if not isinstance(number, int) or isinstance(number, bool) or number <= 0:
        raise ValueError(f"Campo 'number' inválido no payload do PR ({repo}): {number!r}")

    title = str(pr_payload.get("title") or f"PR #{number}").strip()
    url = str(
        pr_payload.get("html_url")
        or pr_payload.get("url")
        or f"https://github.com/{repo}/pull/{number}"
    ).strip()
    author = _extract_author(pr_payload)

    created_dt = _parse_iso_utc(pr_payload.get("created_at"), field_name="created_at")
    updated_raw = pr_payload.get("updated_at") or pr_payload.get("created_at")
    updated_dt = _parse_iso_utc(updated_raw, field_name="updated_at")
    now_utc = now.astimezone(UTC)

    age_hours = round(max(0.0, (now_utc - created_dt).total_seconds() / 3600.0), 2)
    inactive_hours = round(max(0.0, (now_utc - updated_dt).total_seconds() / 3600.0), 2)

    labels = _extract_labels(pr_payload.get("labels"))
    mergeable_state = _normalize_mergeable_state(pr_payload)
    changed_files = _extract_changed_files(pr_payload)

    bottlenecks_list: list[str] = []
    if _is_conflicting(pr_payload):
        bottlenecks_list.append(BOTTLENECK_CONFLICTING)
    if inactive_hours > STALE_CRIT_HOURS:
        bottlenecks_list.append(BOTTLENECK_STALE_GT_7D)
    elif inactive_hours > STALE_WARN_HOURS:
        bottlenecks_list.append(BOTTLENECK_STALE_GT_48H)
    if _is_ci_infra_blocked(pr_payload):
        bottlenecks_list.append(BOTTLENECK_CI_INFRA_BLOCKED)
    if changed_files == 0:
        bottlenecks_list.append(BOTTLENECK_EMPTY_PR)
        bottlenecks_list.append(BOTTLENECK_SUPERSEDED_BY_MERGED_PR)

    bottlenecks = tuple(bottlenecks_list)

    sla_alerts_list: list[str] = []
    if BOTTLENECK_CONFLICTING in bottlenecks and inactive_hours > CONFLICT_ALERT_HOURS:
        sla_alerts_list.append(SLA_ALERT_CONFLICT_GT_24H)
    if BOTTLENECK_STALE_GT_7D in bottlenecks:
        sla_alerts_list.append(SLA_ALERT_STALE_REVIEW_REQUIRED)
    sla_alerts = tuple(sla_alerts_list)

    severity = _compute_severity_score(bottlenecks, sla_alerts)
    needs_rebase = BOTTLENECK_CONFLICTING in bottlenecks and NEEDS_REBASE_LABEL not in labels

    return PrQueueEntry(
        repo=repo,
        number=number,
        title=title,
        url=url,
        author=author,
        created_at=_format_iso_utc(created_dt),
        updated_at=_format_iso_utc(updated_dt),
        age_hours=age_hours,
        inactive_hours=inactive_hours,
        mergeable_state=mergeable_state,
        labels=labels,
        bottlenecks=bottlenecks,
        sla_alerts=sla_alerts,
        severity_score=severity,
        recommended_action=_recommended_action(bottlenecks),
        needs_rebase_label=needs_rebase,
        changed_files=changed_files,
    )


def _extract_recent_merged_files_by_repo(
    merged_payloads: Sequence[dict[str, Any]],
    *,
    now_utc: datetime,
    merged_window_hours: int,
) -> dict[str, list[tuple[int, tuple[str, ...]]]]:
    by_repo: dict[str, list[tuple[int, tuple[str, ...]]]] = {}
    for payload in merged_payloads:
        if not isinstance(payload, dict) or _is_closed_unmerged_pr_payload(payload):
            continue
        repo = payload.get("repo")
        number = payload.get("number")
        if not isinstance(repo, str) or "/" not in repo.strip():
            continue
        if not isinstance(number, int) or isinstance(number, bool) or number <= 0:
            continue
        merged_at_raw = payload.get("merged_at")
        if merged_at_raw is not None:
            merged_dt = _parse_iso_utc(merged_at_raw, field_name="merged_at")
            elapsed_hours = max(0.0, (now_utc - merged_dt).total_seconds() / 3600.0)
            if merged_window_hours > 0 and elapsed_hours > merged_window_hours:
                continue
        elif payload.get("merged") is False:
            continue

        files = tuple(sorted(_extract_changed_file_paths(payload)))
        if not files:
            continue
        by_repo.setdefault(repo.strip(), []).append((number, files))
    return by_repo


def analyze_queue_snapshot(
    prs: Sequence[dict[str, Any]],
    *,
    repos: Sequence[str] = DEFAULT_REPOS,
    now: datetime | None = None,
    merged_prs: Sequence[dict[str, Any]] = (),
    merged_window_hours: int = RECENT_MERGED_WINDOW_HOURS,
) -> PrQueueReport:
    """Analisa um snapshot de PRs abertos e produz um PrQueueReport consolidado."""
    if not isinstance(prs, Sequence) or isinstance(prs, (str, bytes)):
        raise ValueError("O snapshot de PRs deve ser uma lista de objetos JSON.")
    if not isinstance(merged_prs, Sequence) or isinstance(merged_prs, (str, bytes)):
        raise ValueError("O campo 'merged_prs' deve ser uma lista de objetos JSON.")

    now_utc = (now or datetime.now(UTC)).astimezone(UTC)

    open_payloads: list[dict[str, Any]] = []
    combined_merged_payloads: list[dict[str, Any]] = list(merged_prs)
    for item in prs:
        if not isinstance(item, dict):
            raise ValueError("Cada entrada de PR deve ser um objeto JSON (dict).")
        if _is_merged_pr_payload(item):
            combined_merged_payloads.append(item)
        elif _is_closed_unmerged_pr_payload(item):
            continue
        else:
            open_payloads.append(item)

    entries = [classify_pr(pr, now=now_utc) for pr in open_payloads]
    pr_fingerprints: list[tuple[frozenset[str], str, str]] = [
        (
            _extract_changed_file_paths(pr),
            _normalize_branch_prefix(_extract_head_ref(pr)),
            _normalize_title_prefix(entry.title),
        )
        for pr, entry in zip(open_payloads, entries, strict=True)
    ]
    merged_by_repo = _extract_recent_merged_files_by_repo(
        combined_merged_payloads,
        now_utc=now_utc,
        merged_window_hours=merged_window_hours,
    )

    ordered_repos: list[str] = list(dict.fromkeys(r.strip() for r in repos if r.strip()))
    for entry in entries:
        if entry.repo not in ordered_repos:
            ordered_repos.append(entry.repo)

    indices_by_repo: dict[str, list[int]] = {repo: [] for repo in ordered_repos}
    for idx, entry in enumerate(entries):
        indices_by_repo[entry.repo].append(idx)

    for repo, repo_indices in indices_by_repo.items():
        repo_merged = merged_by_repo.get(repo, [])

        # 1) Detectar PRs abertos subsumidos por PRs recém-mergeados via índice invertido de arquivos
        merged_file_index: dict[str, list[int]] = {}
        for m_idx, (_merged_num, merged_files) in enumerate(repo_merged):
            for path in merged_files:
                merged_file_index.setdefault(path, []).append(m_idx)

        for idx in repo_indices:
            cand_files = pr_fingerprints[idx][0]
            if not cand_files or not merged_file_index:
                continue
            candidate_merged_indices: set[int] = set()
            for path in cand_files:
                matched_indices = merged_file_index.get(path)
                if matched_indices:
                    candidate_merged_indices.update(matched_indices)
            if not candidate_merged_indices:
                continue
            current = entries[idx]
            superseded_matches: list[int] = []
            for m_idx in candidate_merged_indices:
                merged_num, merged_files = repo_merged[m_idx]
                if merged_num == current.number:
                    continue
                score = _file_overlap_score(
                    cand_files,
                    merged_files,
                    directional=True,
                )
                if score >= DUPLICATE_FILE_OVERLAP_THRESHOLD:
                    superseded_matches.append(merged_num)
            if superseded_matches:
                superseded_by = tuple(sorted(set(superseded_matches)))
                updated_bottlenecks = (
                    current.bottlenecks
                    if BOTTLENECK_SUPERSEDED_BY_MERGED_PR in current.bottlenecks
                    else (*current.bottlenecks, BOTTLENECK_SUPERSEDED_BY_MERGED_PR)
                )
                entries[idx] = replace(
                    current,
                    bottlenecks=updated_bottlenecks,
                    severity_score=_compute_severity_score(updated_bottlenecks, current.sla_alerts),
                    superseded_by=superseded_by,
                    recommended_action=_recommended_action(
                        updated_bottlenecks,
                        duplicate_of=current.duplicate_of,
                        superseded_by=superseded_by,
                    ),
                )

        # 2) Detectar PRs duplicados abertos via índice invertido preservando PR canônico (menor número não vazio)
        sorted_indices = sorted(
            repo_indices,
            key=lambda i: (entries[i].changed_files == 0, entries[i].number),
        )
        canonicals: list[int] = []
        canon_file_index: dict[str, list[int]] = {}
        canon_branch_index: dict[str, list[int]] = {}
        canon_title_index: dict[tuple[str, ...], list[int]] = {}
        for idx in sorted_indices:
            cand_files, cand_branch, cand_title = pr_fingerprints[idx]
            cand_title_key = tuple(cand_title.split()) if cand_title else ()
            candidate_positions: set[int] = set()
            for path in cand_files:
                hits = canon_file_index.get(path)
                if hits:
                    candidate_positions.update(hits)
            if cand_branch:
                branch_hits = canon_branch_index.get(cand_branch)
                if branch_hits:
                    candidate_positions.update(branch_hits)
            if cand_title_key:
                title_hits = canon_title_index.get(cand_title_key)
                if title_hits:
                    candidate_positions.update(title_hits)

            matched_canonical: int | None = None
            for canon_pos in sorted(candidate_positions):
                canon_idx = canonicals[canon_pos]
                canon_files, canon_branch, canon_title = pr_fingerprints[canon_idx]
                if _is_duplicate_pair(
                    files_a=cand_files,
                    branch_a=cand_branch,
                    title_a=cand_title,
                    files_b=canon_files,
                    branch_b=canon_branch,
                    title_b=canon_title,
                ):
                    matched_canonical = entries[canon_idx].number
                    break
            if matched_canonical is not None:
                current = entries[idx]
                updated_bottlenecks = (
                    current.bottlenecks
                    if BOTTLENECK_DUPLICATE_OPEN_PR in current.bottlenecks
                    else (*current.bottlenecks, BOTTLENECK_DUPLICATE_OPEN_PR)
                )
                entries[idx] = replace(
                    current,
                    bottlenecks=updated_bottlenecks,
                    severity_score=_compute_severity_score(updated_bottlenecks, current.sla_alerts),
                    duplicate_of=matched_canonical,
                    recommended_action=_recommended_action(
                        updated_bottlenecks,
                        duplicate_of=matched_canonical,
                        superseded_by=current.superseded_by,
                    ),
                )
            else:
                canon_pos = len(canonicals)
                canonicals.append(idx)
                for path in cand_files:
                    canon_file_index.setdefault(path, []).append(canon_pos)
                if cand_branch:
                    canon_branch_index.setdefault(cand_branch, []).append(canon_pos)
                if cand_title_key:
                    canon_title_index.setdefault(cand_title_key, []).append(canon_pos)

    entries_by_repo: dict[str, list[PrQueueEntry]] = {repo: [] for repo in ordered_repos}
    for entry in entries:
        entries_by_repo[entry.repo].append(entry)

    repo_summaries: list[RepoQueueSummary] = []
    for repo in ordered_repos:
        repo_entries = entries_by_repo[repo]
        open_count = len(repo_entries)
        conflicting = sum(1 for e in repo_entries if BOTTLENECK_CONFLICTING in e.bottlenecks)
        stale_48h = sum(1 for e in repo_entries if BOTTLENECK_STALE_GT_48H in e.bottlenecks)
        stale_7d = sum(1 for e in repo_entries if BOTTLENECK_STALE_GT_7D in e.bottlenecks)
        ci_blocked = sum(1 for e in repo_entries if BOTTLENECK_CI_INFRA_BLOCKED in e.bottlenecks)
        empty_count = sum(1 for e in repo_entries if BOTTLENECK_EMPTY_PR in e.bottlenecks)
        duplicate_count = sum(
            1 for e in repo_entries if BOTTLENECK_DUPLICATE_OPEN_PR in e.bottlenecks
        )
        superseded = sum(
            1 for e in repo_entries if BOTTLENECK_SUPERSEDED_BY_MERGED_PR in e.bottlenecks
        )
        ratio = round(conflicting / open_count, 4) if open_count > 0 else 0.0
        repo_summaries.append(
            RepoQueueSummary(
                repo=repo,
                open_prs=open_count,
                conflicting_prs=conflicting,
                stale_gt_48h_prs=stale_48h,
                stale_gt_7d_prs=stale_7d,
                ci_infra_blocked_prs=ci_blocked,
                conflict_ratio=ratio,
                conflict_ratio_alert=ratio > CONFLICT_RATIO_WARN,
                empty_prs=empty_count,
                duplicate_open_prs=duplicate_count,
                superseded_prs=superseded,
            )
        )

    total_open = len(entries)
    total_conflicting = sum(1 for e in entries if BOTTLENECK_CONFLICTING in e.bottlenecks)
    total_stale_48h = sum(1 for e in entries if BOTTLENECK_STALE_GT_48H in e.bottlenecks)
    total_stale_7d = sum(1 for e in entries if BOTTLENECK_STALE_GT_7D in e.bottlenecks)
    total_ci_blocked = sum(1 for e in entries if BOTTLENECK_CI_INFRA_BLOCKED in e.bottlenecks)
    total_empty = sum(1 for e in entries if BOTTLENECK_EMPTY_PR in e.bottlenecks)
    total_duplicate = sum(1 for e in entries if BOTTLENECK_DUPLICATE_OPEN_PR in e.bottlenecks)
    total_superseded = sum(
        1 for e in entries if BOTTLENECK_SUPERSEDED_BY_MERGED_PR in e.bottlenecks
    )
    global_ratio = round(total_conflicting / total_open, 4) if total_open > 0 else 0.0

    blocked_entries = [e for e in entries if e.bottlenecks]
    blocked_entries.sort(
        key=lambda e: (-e.severity_score, -e.inactive_hours, e.repo, e.number),
    )

    return PrQueueReport(
        generated_at=_format_iso_utc(now_utc),
        repos=tuple(ordered_repos),
        total_open_prs=total_open,
        total_conflicting_prs=total_conflicting,
        total_stale_gt_48h_prs=total_stale_48h,
        total_stale_gt_7d_prs=total_stale_7d,
        total_ci_infra_blocked_prs=total_ci_blocked,
        conflict_ratio=global_ratio,
        conflict_ratio_alert=global_ratio > CONFLICT_RATIO_WARN,
        conflict_ratio_below_target=global_ratio < CONFLICT_RATIO_TARGET,
        total_empty_prs=total_empty,
        total_duplicate_open_prs=total_duplicate,
        total_superseded_prs=total_superseded,
        repo_summaries=tuple(repo_summaries),
        ranked_bottlenecks=tuple(blocked_entries),
    )


def _compute_retry_delay_seconds(
    attempt: int,
    backoff_base_seconds: float,
    headers: Any = None,
) -> float:
    """Calcula atraso de retry respeitando Retry-After com teto seguro."""
    if headers is not None and hasattr(headers, "get"):
        raw_retry_after = headers.get("Retry-After")
        if isinstance(raw_retry_after, str) and raw_retry_after.strip():
            try:
                parsed_delay = float(raw_retry_after.strip())
            except ValueError:
                parsed_delay = -1.0
            if parsed_delay >= 0.0:
                return min(parsed_delay, _MAX_RETRY_BACKOFF_SECONDS)
    return min(float(backoff_base_seconds) * (2**attempt), _MAX_RETRY_BACKOFF_SECONDS)


def _github_request_json(
    url: str,
    *,
    token: str | None = None,
    method: str = "GET",
    payload: dict[str, Any] | None = None,
    timeout_seconds: int = 20,
    max_retries: int = 3,
    backoff_base_seconds: float = 1.0,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> Any:
    if isinstance(max_retries, bool) or not isinstance(max_retries, int) or max_retries < 0:
        raise ValueError(f"max_retries deve ser inteiro >= 0 (recebido: {max_retries!r}).")
    if (
        isinstance(backoff_base_seconds, bool)
        or not isinstance(backoff_base_seconds, (int, float))
        or backoff_base_seconds < 0
    ):
        raise ValueError(
            f"backoff_base_seconds deve ser número >= 0 (recebido: {backoff_base_seconds!r})."
        )
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "arkhe-pr-queue-bottlenecks/1.0",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    data: bytes | None = None
    if payload is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(payload, allow_nan=False).encode("utf-8")

    request = urllib.request.Request(url, data=data, headers=headers, method=method)
    for attempt in range(max_retries + 1):
        try:
            with urllib.request.urlopen(request, timeout=timeout_seconds) as response:
                body = response.read().decode("utf-8")
                return strict_json_loads(body, source=url) if body else {}
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="replace")[:300]
            if exc.code in _RETRYABLE_HTTP_STATUS_CODES and attempt < max_retries:
                delay = _compute_retry_delay_seconds(attempt, backoff_base_seconds, exc.headers)
                sleep_fn(delay)
                continue
            raise RuntimeError(f"Erro HTTP {exc.code} ao consultar {url}: {detail}") from exc
        except urllib.error.URLError as exc:
            if attempt < max_retries:
                delay = _compute_retry_delay_seconds(attempt, backoff_base_seconds)
                sleep_fn(delay)
                continue
            raise RuntimeError(f"Falha de rede ao consultar {url}: {exc.reason}") from exc
    raise RuntimeError(f"Falha ao consultar {url} após {max_retries + 1} tentativas.")


def _fetch_pr_changed_files(
    base: str,
    repo: str,
    number: int,
    *,
    token: str | None = None,
    timeout_seconds: int = 20,
) -> list[str]:
    files_url = f"{base}/repos/{repo}/pulls/{number}/files?per_page=100"
    raw_files = _github_request_json(files_url, token=token, timeout_seconds=timeout_seconds)
    if not isinstance(raw_files, list):
        return []
    filenames: list[str] = []
    for item in raw_files:
        if isinstance(item, dict):
            filename = item.get("filename")
            if isinstance(filename, str) and filename.strip():
                filenames.append(filename.strip())
    return sorted(set(filenames))


def collect_github_queue(
    repos: Sequence[str] = DEFAULT_REPOS,
    *,
    token: str | None = None,
    api_base: str = "https://api.github.com",
    timeout_seconds: int = 20,
    merged_window_hours: int = RECENT_MERGED_WINDOW_HOURS,
    now: datetime | None = None,
    max_job_fetches: int = 50,
) -> list[dict[str, Any]]:
    """Coleta PRs abertos, arquivos alterados, jobs de CI e PRs recém-mergeados via GitHub REST API."""
    if (
        isinstance(max_job_fetches, bool)
        or not isinstance(max_job_fetches, int)
        or max_job_fetches < 0
    ):
        raise ValueError(f"max_job_fetches deve ser inteiro >= 0 (recebido: {max_job_fetches!r}).")
    base = api_base.rstrip("/")
    now_utc = (now or datetime.now(UTC)).astimezone(UTC)
    collected: list[dict[str, Any]] = []
    job_fetches = 0

    for repo in repos:
        pulls_url = f"{base}/repos/{repo}/pulls?state=open&per_page=100"
        pulls = _github_request_json(pulls_url, token=token, timeout_seconds=timeout_seconds)
        if not isinstance(pulls, list):
            raise RuntimeError(f"Resposta inesperada ao listar PRs abertos de {repo}.")

        for summary_pr in pulls:
            number = summary_pr["number"]
            detail_url = f"{base}/repos/{repo}/pulls/{number}"
            detail = _github_request_json(detail_url, token=token, timeout_seconds=timeout_seconds)
            changed_files_count = detail.get("changed_files")
            if isinstance(changed_files_count, int) and changed_files_count == 0:
                files_list: list[str] = []
            else:
                files_list = _fetch_pr_changed_files(
                    base,
                    repo,
                    number,
                    token=token,
                    timeout_seconds=timeout_seconds,
                )

            jobs: list[dict[str, Any]] = []
            head_sha = (detail.get("head") or {}).get("sha")
            if isinstance(head_sha, str) and head_sha and job_fetches < max_job_fetches:
                query = urllib.parse.urlencode({"head_sha": head_sha, "per_page": 20})
                runs_url = f"{base}/repos/{repo}/actions/runs?{query}"
                runs_resp = _github_request_json(
                    runs_url, token=token, timeout_seconds=timeout_seconds
                )
                for run in (runs_resp.get("workflow_runs") or [])[:5]:
                    if job_fetches >= max_job_fetches:
                        break
                    run_id = run.get("id")
                    if not run_id:
                        continue
                    job_fetches += 1
                    jobs_url = f"{base}/repos/{repo}/actions/runs/{run_id}/jobs?per_page=100"
                    jobs_resp = _github_request_json(
                        jobs_url, token=token, timeout_seconds=timeout_seconds
                    )
                    for job in jobs_resp.get("jobs") or []:
                        if isinstance(job, dict):
                            jobs.append(
                                {
                                    "name": job.get("name"),
                                    "status": job.get("status"),
                                    "conclusion": job.get("conclusion"),
                                    "steps": job.get("steps") or [],
                                }
                            )

            head_info = detail.get("head") or summary_pr.get("head") or {}
            head_ref = head_info.get("ref") if isinstance(head_info, dict) else None

            collected.append(
                {
                    "repo": repo,
                    "number": number,
                    "state": "open",
                    "title": detail.get("title") or summary_pr.get("title") or "",
                    "html_url": detail.get("html_url") or summary_pr.get("html_url") or "",
                    "user": detail.get("user") or summary_pr.get("user") or {},
                    "created_at": detail.get("created_at") or summary_pr.get("created_at"),
                    "updated_at": detail.get("updated_at") or summary_pr.get("updated_at"),
                    "mergeable": detail.get("mergeable"),
                    "mergeable_state": detail.get("mergeable_state"),
                    "labels": detail.get("labels") or summary_pr.get("labels") or [],
                    "head_ref": head_ref or "",
                    "changed_files": (
                        changed_files_count
                        if isinstance(changed_files_count, int)
                        and not isinstance(changed_files_count, bool)
                        else len(files_list)
                    ),
                    "files": files_list,
                    "jobs": jobs,
                }
            )

        closed_url = (
            f"{base}/repos/{repo}/pulls?state=closed&sort=updated&direction=desc&per_page=100"
        )
        closed_pulls = _github_request_json(
            closed_url, token=token, timeout_seconds=timeout_seconds
        )
        if isinstance(closed_pulls, list):
            for closed_pr in closed_pulls:
                if not isinstance(closed_pr, dict):
                    continue
                merged_at_raw = closed_pr.get("merged_at")
                if not isinstance(merged_at_raw, str) or not merged_at_raw.strip():
                    continue
                merged_dt = _parse_iso_utc(merged_at_raw, field_name="merged_at")
                elapsed_hours = max(0.0, (now_utc - merged_dt).total_seconds() / 3600.0)
                if merged_window_hours > 0 and elapsed_hours > merged_window_hours:
                    continue
                merged_number = closed_pr.get("number")
                if not isinstance(merged_number, int) or isinstance(merged_number, bool):
                    continue
                merged_files = _fetch_pr_changed_files(
                    base,
                    repo,
                    merged_number,
                    token=token,
                    timeout_seconds=timeout_seconds,
                )
                collected.append(
                    {
                        "repo": repo,
                        "number": merged_number,
                        "state": "closed",
                        "title": closed_pr.get("title") or "",
                        "html_url": closed_pr.get("html_url") or "",
                        "created_at": closed_pr.get("created_at"),
                        "updated_at": closed_pr.get("updated_at"),
                        "merged_at": merged_at_raw,
                        "files": merged_files,
                    }
                )

    return collected


def apply_needs_rebase_labels(
    report: PrQueueReport,
    *,
    token: str | None = None,
    api_base: str = "https://api.github.com",
    dry_run: bool = False,
    label_poster: Callable[[str, int, str], None] | None = None,
) -> list[str]:
    """Aplica o rótulo não destrutivo `needs-rebase` em PRs conflitantes sem o rótulo."""
    targets = [entry for entry in report.ranked_bottlenecks if entry.needs_rebase_label]
    if not targets:
        return []

    if not dry_run and label_poster is None and not token:
        raise ValueError(
            "GITHUB_TOKEN é obrigatório para aplicar rótulos não destrutivos (--apply-label)."
        )

    base = api_base.rstrip("/")
    applied: list[str] = []

    for entry in targets:
        ref = f"{entry.repo}#{entry.number}"
        if dry_run:
            applied.append(ref)
            continue
        if label_poster is not None:
            label_poster(entry.repo, entry.number, NEEDS_REBASE_LABEL)
        else:
            url = f"{base}/repos/{entry.repo}/issues/{entry.number}/labels"
            _github_request_json(
                url,
                token=token,
                method="POST",
                payload={"labels": [NEEDS_REBASE_LABEL]},
            )
        applied.append(ref)

    return applied


def render_markdown_summary(report: PrQueueReport) -> str:
    """Renderiza o relatório consolidado em Markdown (`pt-BR`) para o Step Summary."""
    ratio_pct = report.conflict_ratio * 100.0
    warn_pct = CONFLICT_RATIO_WARN * 100.0
    target_pct = CONFLICT_RATIO_TARGET * 100.0

    if report.conflict_ratio_alert:
        sla_status = f"ALERTA ({ratio_pct:.1f}% > {warn_pct:.0f}%)"
    elif report.conflict_ratio_below_target:
        sla_status = f"SAUDÁVEL ({ratio_pct:.1f}% < meta {target_pct:.0f}%)"
    else:
        sla_status = f"ATENÇÃO ({ratio_pct:.1f}% — meta < {target_pct:.0f}%)"

    lines: list[str] = [
        f"## Auditoria de Gargalos da Fila de PRs ({len(report.repos)} Repositórios Arkhe)",
        "",
        f"- **Gerado em (UTC):** `{report.generated_at}`",
        f"- **PRs abertos:** `{report.total_open_prs}`",
        (
            f"- **Conflitantes (`CONFLICTING`):** "
            f"`{report.total_conflicting_prs}/{report.total_open_prs}` ({ratio_pct:.1f}%) — **{sla_status}**"
        ),
        f"- **Inativos > 48h (`STALE_GT_48H`):** `{report.total_stale_gt_48h_prs}`",
        f"- **Inativos > 7d (`STALE_GT_7D`):** `{report.total_stale_gt_7d_prs}`",
        f"- **Bloqueados por infra de CI (`CI_INFRA_BLOCKED`):** `{report.total_ci_infra_blocked_prs}`",
        f"- **PRs vazios (`EMPTY_PR`, `changed_files == 0`):** `{report.total_empty_prs}`",
        f"- **PRs duplicados abertos (`DUPLICATE_OPEN_PR`):** `{report.total_duplicate_open_prs}`",
        (
            f"- **Subsumidos por PR mergeado ou vazios (`SUPERSEDED_BY_MERGED_PR`):** "
            f"`{report.total_superseded_prs}`"
        ),
        (
            f"- **Limiares de SLA:** conflito > `{CONFLICT_ALERT_HOURS}h` (alerta), "
            f"inatividade > `{STALE_WARN_HOURS}h` (aviso), > `{STALE_CRIT_HOURS}h` (revisão de fechamento/rebase), "
            f"sobreposição de arquivos >= `{DUPLICATE_FILE_OVERLAP_THRESHOLD * 100.0:.0f}%` (duplicação/subsunção), "
            f"taxa de conflito > `{warn_pct:.0f}%` (alerta) / meta `< {target_pct:.0f}%`."
        ),
        "",
        "### Resumo por Repositório",
        "",
        (
            "| Repositório | Abertos | Conflitantes | >48h | >7d | CI Infra (`steps: []`) | "
            "Vazios | Duplicados | Subsumidos | Taxa Conflito |"
        ),
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]

    for summary in report.repo_summaries:
        marker = " ⚠️" if summary.conflict_ratio_alert else ""
        lines.append(
            f"| `{summary.repo}` | {summary.open_prs} | {summary.conflicting_prs} | "
            f"{summary.stale_gt_48h_prs} | {summary.stale_gt_7d_prs} | "
            f"{summary.ci_infra_blocked_prs} | {summary.empty_prs} | "
            f"{summary.duplicate_open_prs} | {summary.superseded_prs} | "
            f"{summary.conflict_ratio * 100.0:.1f}%{marker} |"
        )

    lines.extend(["", "### Ranking de PRs Bloqueados", ""])
    if not report.ranked_bottlenecks:
        lines.append("Nenhum PR bloqueado detectado no snapshot atual.")
    else:
        lines.append(
            "| # | Repositório | PR | Gargalos | Inativo (h) | Alertas SLA | Ação Recomendada |"
        )
        lines.append("| ---: | --- | --- | --- | ---: | --- | --- |")
        for idx, entry in enumerate(report.ranked_bottlenecks, start=1):
            bottlenecks_str = ", ".join(entry.bottlenecks)
            alerts_str = ", ".join(entry.sla_alerts) if entry.sla_alerts else "—"
            lines.append(
                f"| {idx} | `{entry.repo}` | [#{entry.number}]({entry.url}) | "
                f"`{bottlenecks_str}` | {entry.inactive_hours:.1f} | "
                f"`{alerts_str}` | {entry.recommended_action} |"
            )

    if report.labeled_prs:
        lines.extend(
            [
                "",
                f"### Rótulo `{NEEDS_REBASE_LABEL}` Aplicado (Não Destrutivo)",
                "",
                ", ".join(f"`{ref}`" for ref in report.labeled_prs),
            ]
        )

    lines.append("")
    return "\n".join(lines)


def _validate_snapshot_pr_list(items: list[Any], *, context: str) -> None:
    for idx, item in enumerate(items):
        if not isinstance(item, dict):
            raise ValueError(f"{context}[{idx}] deve ser um objeto JSON (dict).")
        _validate_closed_keys(item, SNAPSHOT_PR_ALLOWED_KEYS, context=f"{context}[{idx}]")
        for job_key in ("jobs", "check_runs", "ci_jobs"):
            jobs = item.get(job_key)
            if isinstance(jobs, list):
                for j_idx, job in enumerate(jobs):
                    if isinstance(job, dict):
                        _validate_closed_keys(
                            job,
                            SNAPSHOT_JOB_ALLOWED_KEYS,
                            context=f"{context}[{idx}].{job_key}[{j_idx}]",
                        )


def _load_snapshot_file(
    path: Path,
) -> tuple[list[dict[str, Any]], list[str] | None, list[dict[str, Any]]]:
    try:
        raw = strict_json_loads(path.read_bytes(), source=str(path))
    except (OSError, StrictParseError) as exc:
        raise ValueError(f"Falha ao carregar snapshot JSON '{path}': {exc}") from exc

    if isinstance(raw, list):
        _validate_snapshot_pr_list(raw, context="snapshot")
        return raw, None, []
    if isinstance(raw, dict):
        _validate_closed_keys(raw, SNAPSHOT_ROOT_ALLOWED_KEYS, context="snapshot raiz")
        if not isinstance(raw.get("prs"), list):
            raise ValueError(
                "Formato de snapshot inválido: esperado lista de PRs ou objeto com chave 'prs'."
            )
        _validate_snapshot_pr_list(raw["prs"], context="prs")
        repos = raw.get("repos")
        parsed_repos = [str(r) for r in repos] if isinstance(repos, list) else None
        raw_merged = raw.get("merged_prs")
        if raw_merged is None:
            raw_merged = raw.get("recent_merged_prs", [])
        if not isinstance(raw_merged, list):
            raise ValueError("Formato de snapshot inválido: 'merged_prs' deve ser uma lista.")
        _validate_snapshot_pr_list(raw_merged, context="merged_prs")
        return raw["prs"], parsed_repos, raw_merged
    raise ValueError(
        "Formato de snapshot inválido: esperado lista de PRs ou objeto com chave 'prs'."
    )


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Auditor automático de gargalos da fila de PRs nos 7 repositórios Arkhe."
    )
    parser.add_argument(
        "--repos",
        nargs="+",
        default=None,
        help="Lista de repositórios no formato owner/repo (padrão: os 7 repositórios Arkhe).",
    )
    parser.add_argument(
        "--input-json",
        "--snapshot-json",
        dest="input_json",
        type=Path,
        default=None,
        help="Arquivo JSON de snapshot de fila de PRs para execução offline determinística.",
    )
    parser.add_argument(
        "--now",
        default=None,
        help="Timestamp UTC ISO-8601 de referência para cálculo de inatividade (ex.: 2026-12-21T01:41:00Z).",
    )
    parser.add_argument(
        "--output-json",
        type=Path,
        default=None,
        help="Caminho de saída para gravar o relatório JSON PrQueueReport.",
    )
    parser.add_argument(
        "--summary-md",
        type=Path,
        default=None,
        help="Caminho de saída para gravar o resumo consolidado em Markdown (ex.: $GITHUB_STEP_SUMMARY).",
    )
    parser.add_argument(
        "--apply-label",
        action="store_true",
        help="Aplica o rótulo não destrutivo 'needs-rebase' em PRs conflitantes sem o rótulo.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Simula a aplicação do rótulo 'needs-rebase' sem mutar PRs remotos.",
    )
    parser.add_argument(
        "--fail-on-sla-breach",
        action="store_true",
        help="Retorna código de saída 2 quando houver violação de SLA de conflito ou PR > 7 dias.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Ponto de entrada CLI do auditor de gargalos da fila de PRs."""
    parser = _build_arg_parser()
    args = parser.parse_args(argv)

    try:
        now = _parse_iso_utc(args.now, field_name="--now") if args.now else datetime.now(UTC)
        repos: Sequence[str] = args.repos if args.repos else DEFAULT_REPOS

        merged_prs: list[dict[str, Any]] = []
        if args.input_json is not None:
            prs, snapshot_repos, merged_prs = _load_snapshot_file(args.input_json)
            if args.repos is None and snapshot_repos:
                repos = snapshot_repos
        else:
            token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
            prs = collect_github_queue(repos=repos, token=token, now=now)

        report = analyze_queue_snapshot(prs, repos=repos, now=now, merged_prs=merged_prs)

        if args.apply_label:
            token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
            labeled = apply_needs_rebase_labels(report, token=token, dry_run=args.dry_run)
            report = replace(report, labeled_prs=tuple(labeled))

        report_json = _dumps_strict_json(report.to_dict())
        if args.output_json is not None:
            args.output_json.parent.mkdir(parents=True, exist_ok=True)
            args.output_json.write_text(report_json + "\n", encoding="utf-8")
        else:
            print(report_json)

        if args.summary_md is not None:
            args.summary_md.parent.mkdir(parents=True, exist_ok=True)
            markdown = render_markdown_summary(report)
            args.summary_md.write_text(markdown, encoding="utf-8")

        if args.fail_on_sla_breach and (
            report.conflict_ratio_alert
            or report.total_stale_gt_7d_prs > 0
            or any(SLA_ALERT_CONFLICT_GT_24H in e.sla_alerts for e in report.ranked_bottlenecks)
        ):
            return 2
        return 0
    except (ValueError, RuntimeError) as exc:
        print(f"ERRO: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
