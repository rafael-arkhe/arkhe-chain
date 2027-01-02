"""Run the versioned cognition benchmark suite deterministically and reject regressions."""

import argparse
import hashlib
import json
import math
import re
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from dataclasses import field as dataclass_field
from pathlib import Path
from typing import Any

_SCRIPTS_DIR = str(Path(__file__).resolve().parent)
if _SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, _SCRIPTS_DIR)

from verify_federation_contract import loads_strict_json_object  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_DATASET = ROOT / "cognition/benchmarks/v2/suite.jsonl"
DEFAULT_BASELINE = ROOT / "cognition/benchmarks/v2/baseline.json"
DEFAULT_RUNTIME_ANTI_MIMICRY_DATASET = ROOT / "cognition/benchmarks/v2/runtime_anti_mimicry.jsonl"
HEX64_RE = re.compile(r"\A[0-9a-f]{64}\Z")

ACAL_RUNTIME_ANTI_MIMICRY_DOMAIN = "acal_runtime_anti_mimicry"
ACAL_RUNTIME_ANTI_MIMICRY_SCHEMA_VERSION = "acal-runtime-anti-mimicry/v1"
PROVENANCE_IN_MEMORY_SIMULATION = "in_memory_simulation"
PROVENANCE_RUNTIME_HTTP_OBSERVED = "runtime_http_observed"
TAU_STATUS_IN_MEMORY = "DerivadoSimulacaoEmMemoria"
TAU_STATUS_RUNTIME_UNATTESTED = "RuntimeObservadoNaoAtestado"
ACAL_RUNTIME_ALLOWED_TAU_LABELS = ("REPORTADO", "DERIVADO", "HIPÓTESE")
ACAL_RUNTIME_ALLOWED_CASE_KINDS = (
    "coupled",
    "lesioned",
    "anti_mimicry_negative_control",
)
PROHIBITED_CLAIM_TOKENS = ("IIT Φ", "phenomenal consciousness", "moral status")

OOD_LONG_HORIZON_PARTITION = "ood_long_horizon"
OOD_BENCHMARK_GATE_SCHEMA_VERSION = "ood-benchmark-gate/v1"
OOD_FORBIDDEN_WARNING_KEYS = (
    "warn_only",
    "allow_missing_ood",
    "skip_ood",
    "fallback_to_warning",
    "ood_warning_only",
)


def _is_valid_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_valid_bps(value: Any) -> bool:
    return _is_valid_int(value) and 0 <= value <= 10_000


@dataclass(frozen=True)
class FrontierParityDiffGate:
    """Contrato fail-closed para paridade humana por categoria contra colapso de jagged frontier."""

    category_floors_bps: dict[str, int]
    category_min_cases: dict[str, int] = dataclass_field(default_factory=dict)
    human_parity_floor_bps: int = 8000
    max_category_drop_bps: int = 0
    min_overall_score_bps: int = 0
    require_all_baseline_categories: bool = True

    @classmethod
    def from_baseline(cls, baseline: dict[str, Any]) -> "FrontierParityDiffGate":
        """Constrói o portão FrontierParityDiffGate a partir do dicionário de baseline."""
        domains_cfg = baseline.get("domains") or {}
        category_floors: dict[str, int] = {}
        category_min_cases: dict[str, int] = {}
        if isinstance(domains_cfg, dict):
            for dom, req in domains_cfg.items():
                if not isinstance(req, dict):
                    continue
                category_floors[str(dom)] = int(req.get("min_mean_score_bps", 0))
                category_min_cases[str(dom)] = int(req.get("min_cases", 0))

        fp_cfg = baseline.get("frontier_parity")
        has_fp_cfg = isinstance(fp_cfg, dict)
        human_parity_floor_bps = (
            int(fp_cfg.get("human_parity_floor_bps", 8000)) if has_fp_cfg else 0
        )
        max_category_drop_bps = int(fp_cfg.get("max_category_drop_bps", 0)) if has_fp_cfg else 0
        require_all = (
            bool(fp_cfg.get("require_all_baseline_categories", True)) if has_fp_cfg else True
        )
        if has_fp_cfg and isinstance(fp_cfg.get("category_floors_bps"), dict):
            for dom, floor in fp_cfg["category_floors_bps"].items():
                dom_key = str(dom)
                category_floors[dom_key] = max(category_floors.get(dom_key, 0), int(floor))

        return cls(
            category_floors_bps=category_floors,
            category_min_cases=category_min_cases,
            human_parity_floor_bps=human_parity_floor_bps,
            max_category_drop_bps=max_category_drop_bps,
            min_overall_score_bps=int(baseline.get("min_overall_score_bps", 0)),
            require_all_baseline_categories=require_all,
        )

    def evaluate(
        self,
        summary: dict[str, Any],
        cases: list[dict[str, Any]] | None = None,
    ) -> list[str]:
        """Valida piso de paridade por categoria sem mascaramento por média agregada."""
        errors: list[str] = []
        if not _is_valid_bps(self.human_parity_floor_bps):
            errors.append(
                f"FrontierParityDiffGate: invalid human_parity_floor_bps {self.human_parity_floor_bps!r}"
            )
            return errors
        if not _is_valid_int(self.max_category_drop_bps) or self.max_category_drop_bps < 0:
            errors.append(
                f"FrontierParityDiffGate: invalid max_category_drop_bps {self.max_category_drop_bps!r}"
            )
            return errors

        overall_score = summary.get("overall_score_bps", -1)
        if not _is_valid_bps(overall_score) or overall_score < self.min_overall_score_bps:
            errors.append(
                f"overall_score_bps regression: got {overall_score} < min {self.min_overall_score_bps}"
            )

        domains = summary.get("domains")
        if not isinstance(domains, dict) or not domains:
            errors.append("FrontierParityDiffGate: missing per-category domains summary")
            return errors

        for dom, baseline_floor in self.category_floors_bps.items():
            actual = domains.get(dom)
            if not isinstance(actual, dict):
                if self.require_all_baseline_categories:
                    errors.append(f"missing required benchmark domain: {dom}")
                continue
            min_cases = self.category_min_cases.get(dom, 0)
            actual_total = actual.get("total", 0)
            if not _is_valid_int(actual_total) or actual_total < min_cases:
                errors.append(f"domain {dom}: case count {actual_total} < min {min_cases}")

            actual_score = actual.get("mean_score_bps", -1)
            effective_floor = max(
                self.human_parity_floor_bps,
                baseline_floor - self.max_category_drop_bps,
            )
            if not _is_valid_bps(actual_score) or actual_score < effective_floor:
                errors.append(
                    f"FrontierParityDiffGate: domain {dom} jagged frontier score regression "
                    f"({actual_score} < floor {effective_floor}, "
                    f"human_parity_floor_bps={self.human_parity_floor_bps})"
                )

        for dom, actual in domains.items():
            if dom in self.category_floors_bps:
                continue
            if not isinstance(actual, dict):
                errors.append(f"FrontierParityDiffGate: domain {dom} has invalid summary payload")
                continue
            actual_score = actual.get("mean_score_bps", -1)
            if not _is_valid_bps(actual_score) or actual_score < self.human_parity_floor_bps:
                errors.append(
                    f"FrontierParityDiffGate: domain {dom} jagged frontier score regression "
                    f"({actual_score} < human_parity_floor_bps {self.human_parity_floor_bps})"
                )

        if cases:
            unlisted_scores: dict[str, list[int]] = {}
            for case in cases:
                dom = case.get("domain")
                if not isinstance(dom, str) or not dom or dom in domains:
                    continue
                score = case.get("score_bps")
                if not _is_valid_bps(score):
                    errors.append(
                        f"FrontierParityDiffGate: unlisted domain {dom} has invalid score_bps {score!r}"
                    )
                    continue
                unlisted_scores.setdefault(dom, []).append(score)
            for dom, scores in unlisted_scores.items():
                mean_score = sum(scores) // len(scores)
                if mean_score < self.human_parity_floor_bps:
                    errors.append(
                        f"FrontierParityDiffGate: unlisted domain {dom} jagged frontier score regression "
                        f"({mean_score} < human_parity_floor_bps {self.human_parity_floor_bps})"
                    )

        return errors


@dataclass(frozen=True)
class OodBenchmarkGateSchema:
    """Contrato fail-closed exigindo partição OOD transversal de longo horizonte."""

    partition_name: str = OOD_LONG_HORIZON_PARTITION
    min_ood_episodes: int = 2
    min_cross_domain_categories: int = 2
    min_horizon_steps: int = 5
    min_ood_score_bps: int = 8000
    required_domains: tuple[str, ...] = ()
    schema_version: str = OOD_BENCHMARK_GATE_SCHEMA_VERSION

    @classmethod
    def from_baseline(cls, baseline: dict[str, Any]) -> "OodBenchmarkGateSchema":
        """Constrói OodBenchmarkGateSchema a partir do baseline (sem fallback de warning)."""
        raw = baseline.get("ood_benchmark_gate") or baseline.get("ood_gate")
        cfg = raw if isinstance(raw, dict) else {}
        req_domains = cfg.get("required_domains", ())
        if isinstance(req_domains, (list, tuple)):
            required_domains = tuple(str(d) for d in req_domains if isinstance(d, str) and d)
        else:
            required_domains = ()
        return cls(
            partition_name=str(cfg.get("partition_name", OOD_LONG_HORIZON_PARTITION)),
            min_ood_episodes=int(cfg.get("min_ood_episodes", 2)),
            min_cross_domain_categories=int(cfg.get("min_cross_domain_categories", 2)),
            min_horizon_steps=int(cfg.get("min_horizon_steps", 5)),
            min_ood_score_bps=int(cfg.get("min_ood_score_bps", 8000)),
            required_domains=required_domains,
            schema_version=str(cfg.get("schema_version", OOD_BENCHMARK_GATE_SCHEMA_VERSION)),
        )

    def validate(
        self,
        cases: list[dict[str, Any]],
        summary: dict[str, Any],
        raw_config: dict[str, Any] | None = None,
    ) -> list[str]:
        """Valida em modo fail-closed a cobertura da partição OOD transversal de longo horizonte."""
        errors: list[str] = []

        ood_block = summary.get("ood_long_horizon")
        if ood_block is None:
            ood_block = summary.get("ood_partition")

        for source_name, container in (
            ("config", raw_config),
            ("summary", summary),
            ("ood_partition", ood_block if isinstance(ood_block, dict) else None),
        ):
            if not isinstance(container, dict):
                continue
            for key in OOD_FORBIDDEN_WARNING_KEYS:
                if container.get(key):
                    errors.append(
                        f"OodBenchmarkGateSchema: permissive warning fallback forbidden "
                        f"({source_name}.{key}={container.get(key)!r})"
                    )

        ood_cases = [
            c
            for c in cases
            if c.get("partition") == self.partition_name
            or c.get("is_ood") is True
            or c.get("domain") == self.partition_name
            or (
                isinstance(c.get("details"), dict)
                and (
                    c["details"].get("partition") == self.partition_name
                    or c["details"].get("is_ood") is True
                )
            )
        ]

        if ood_block is None and not ood_cases:
            errors.append(
                f"OodBenchmarkGateSchema: missing required OOD long-horizon partition "
                f"{self.partition_name!r}"
            )
            return errors

        if ood_block is not None:
            if not isinstance(ood_block, dict):
                errors.append(
                    "OodBenchmarkGateSchema: invalid OOD long-horizon partition payload (expected dict)"
                )
                return errors

            status = ood_block.get("status")
            if isinstance(status, str) and status.lower() in {
                "warning",
                "warn",
                "skipped",
                "waived",
            }:
                errors.append(
                    f"OodBenchmarkGateSchema: permissive warning status forbidden ({status!r})"
                )
            elif status != "passed":
                errors.append(
                    f"OodBenchmarkGateSchema: OOD partition status must be 'passed', got {status!r}"
                )

            sv = ood_block.get("schema_version")
            if sv != self.schema_version:
                errors.append(
                    f"OodBenchmarkGateSchema: invalid schema_version {sv!r} "
                    f"(expected {self.schema_version!r})"
                )

            part = ood_block.get("partition")
            if part != self.partition_name:
                errors.append(
                    f"OodBenchmarkGateSchema: partition mismatch {part!r} "
                    f"(expected {self.partition_name!r})"
                )

            episode_count = ood_block.get("episode_count")
            if not _is_valid_int(episode_count) or episode_count < self.min_ood_episodes:
                errors.append(
                    f"OodBenchmarkGateSchema: episode_count {episode_count!r} < min {self.min_ood_episodes}"
                )

            raw_domains = ood_block.get("domains")
            if not isinstance(raw_domains, list):
                errors.append(
                    "OodBenchmarkGateSchema: missing cross-domain categories list in OOD partition"
                )
                domain_set: set[str] = set()
            else:
                domain_set = {d for d in raw_domains if isinstance(d, str) and d}
                if len(domain_set) < self.min_cross_domain_categories:
                    errors.append(
                        f"OodBenchmarkGateSchema: insufficient cross-domain coverage "
                        f"({len(domain_set)} < min {self.min_cross_domain_categories})"
                    )
            missing_domains = set(self.required_domains) - domain_set
            if missing_domains:
                errors.append(
                    f"OodBenchmarkGateSchema: missing required cross-domain OOD categories "
                    f"{sorted(missing_domains)}"
                )

            min_horizon = ood_block.get("min_horizon_steps")
            if not _is_valid_int(min_horizon) or min_horizon < self.min_horizon_steps:
                errors.append(
                    f"OodBenchmarkGateSchema: long-horizon min_horizon_steps {min_horizon!r} "
                    f"< min {self.min_horizon_steps}"
                )

            mean_score = ood_block.get("mean_score_bps")
            if not _is_valid_bps(mean_score) or mean_score < self.min_ood_score_bps:
                errors.append(
                    f"OodBenchmarkGateSchema: OOD mean_score_bps {mean_score!r} "
                    f"< min {self.min_ood_score_bps}"
                )
        else:
            if len(ood_cases) < self.min_ood_episodes:
                errors.append(
                    f"OodBenchmarkGateSchema: OOD episode count {len(ood_cases)} "
                    f"< min {self.min_ood_episodes}"
                )
            domain_set = set()
            scores: list[int] = []
            for case in ood_cases:
                cid = case.get("case_id", "<unknown>")
                details = case.get("details") if isinstance(case.get("details"), dict) else {}
                dom = case.get("ood_domain") or details.get("ood_domain") or case.get("domain")
                if isinstance(dom, str) and dom and dom != self.partition_name:
                    domain_set.add(dom)
                horizon = case.get("horizon_steps")
                if horizon is None:
                    horizon = details.get("horizon_steps")
                if not _is_valid_int(horizon) or horizon < self.min_horizon_steps:
                    errors.append(
                        f"OodBenchmarkGateSchema: OOD case {cid} horizon_steps {horizon!r} "
                        f"< min {self.min_horizon_steps}"
                    )
                score = case.get("score_bps")
                if not _is_valid_bps(score):
                    errors.append(
                        f"OodBenchmarkGateSchema: OOD case {cid} invalid score_bps {score!r}"
                    )
                else:
                    scores.append(score)
            if len(domain_set) < self.min_cross_domain_categories:
                errors.append(
                    f"OodBenchmarkGateSchema: insufficient cross-domain coverage "
                    f"({len(domain_set)} < min {self.min_cross_domain_categories})"
                )
            missing_domains = set(self.required_domains) - domain_set
            if missing_domains:
                errors.append(
                    f"OodBenchmarkGateSchema: missing required cross-domain OOD categories "
                    f"{sorted(missing_domains)}"
                )
            if scores:
                mean_score = sum(scores) // len(scores)
                if mean_score < self.min_ood_score_bps:
                    errors.append(
                        f"OodBenchmarkGateSchema: OOD mean_score_bps {mean_score} "
                        f"< min {self.min_ood_score_bps}"
                    )

        return errors


def verify_acal_runtime_anti_mimicry_cases(
    cases: list[dict],
    summary: dict,
    bounds: dict | None = None,
) -> list[str]:
    """Valida em modo fail-closed o contrato `acal_runtime_anti_mimicry`."""
    errors: list[str] = []
    req = bounds or {}
    min_seeds = int(req.get("min_seed_count", 20))
    max_p_val = float(req.get("max_p_value_upper_bound", 0.05))
    min_coupled = int(req.get("min_coupled_cases", 1))
    min_lesioned = int(req.get("min_lesioned_cases", 1))
    min_anti_mimicry = int(req.get("min_anti_mimicry_controls", 1))
    allowed_tau_labels = set(req.get("allowed_tau_labels", ACAL_RUNTIME_ALLOWED_TAU_LABELS))

    summary_blob = json.dumps(summary, ensure_ascii=False, allow_nan=False)
    if "confirmado" in summary_blob.lower():
        errors.append("acal_runtime_anti_mimicry: summary contains prohibited CONFIRMADO claim")
    if "Φ" in summary_blob or "integrated information" in summary_blob.lower():
        errors.append("acal_runtime_anti_mimicry: summary contains prohibited IIT Φ reference")

    runtime_cases = [c for c in cases if c.get("domain") == ACAL_RUNTIME_ANTI_MIMICRY_DOMAIN]
    if not runtime_cases:
        errors.append("acal_runtime_anti_mimicry: missing runtime HTTP anti-mimicry cases")
        return errors

    coupled_count = 0
    lesioned_count = 0
    anti_mimicry_count = 0

    for case in runtime_cases:
        cid = case.get("case_id", "<unknown>")
        details = case.get("details")
        if not isinstance(details, dict):
            errors.append(f"acal_runtime_anti_mimicry {cid}: missing details object")
            continue

        case_blob = json.dumps(case, ensure_ascii=False, allow_nan=False)
        if "confirmado" in case_blob.lower():
            errors.append(
                f"acal_runtime_anti_mimicry {cid}: prohibited CONFIRMADO claim without hardware attestation"
            )
        if "Φ" in case_blob or "integrated information" in case_blob.lower():
            errors.append(f"acal_runtime_anti_mimicry {cid}: prohibited IIT Φ reference detected")

        if details.get("schema_version") != ACAL_RUNTIME_ANTI_MIMICRY_SCHEMA_VERSION:
            errors.append(
                f"acal_runtime_anti_mimicry {cid}: invalid schema_version "
                f"{details.get('schema_version')!r} "
                f"(expected {ACAL_RUNTIME_ANTI_MIMICRY_SCHEMA_VERSION!r})"
            )

        provenance = details.get("provenance")
        if provenance != PROVENANCE_RUNTIME_HTTP_OBSERVED:
            errors.append(
                f"acal_runtime_anti_mimicry {cid}: invalid provenance {provenance!r} "
                f"(expected {PROVENANCE_RUNTIME_HTTP_OBSERVED!r})"
            )

        tau_status = details.get("tau_status")
        if tau_status != TAU_STATUS_RUNTIME_UNATTESTED:
            errors.append(
                f"acal_runtime_anti_mimicry {cid}: invalid tau_status {tau_status!r} "
                f"(expected {TAU_STATUS_RUNTIME_UNATTESTED!r}, distinct from {TAU_STATUS_IN_MEMORY!r})"
            )

        tau_label = details.get("tau_label")
        if tau_label not in allowed_tau_labels:
            errors.append(
                f"acal_runtime_anti_mimicry {cid}: invalid tau_label {tau_label!r} "
                f"(allowed: {sorted(allowed_tau_labels)})"
            )

        criteria_tau_label = details.get("criteria_tau_label")
        if criteria_tau_label not in {"DERIVADO", "HIPÓTESE"}:
            errors.append(
                f"acal_runtime_anti_mimicry {cid}: invalid criteria_tau_label "
                f"{criteria_tau_label!r} (allowed: ['DERIVADO', 'HIPÓTESE'])"
            )

        http_endpoint = details.get("http_endpoint")
        if not isinstance(http_endpoint, str) or not http_endpoint.startswith("/v1/acal/"):
            errors.append(
                f"acal_runtime_anti_mimicry {cid}: invalid http_endpoint {http_endpoint!r}"
            )

        http_status = details.get("http_status")
        if not isinstance(http_status, int) or isinstance(http_status, bool):
            errors.append(
                f"acal_runtime_anti_mimicry {cid}: missing integer http_status {http_status!r}"
            )

        lesion_target = details.get("lesion_target")
        if not isinstance(lesion_target, str) or not lesion_target:
            errors.append(f"acal_runtime_anti_mimicry {cid}: missing lesion_target")

        case_kind = details.get("case_kind")
        if case_kind not in ACAL_RUNTIME_ALLOWED_CASE_KINDS:
            errors.append(
                f"acal_runtime_anti_mimicry {cid}: invalid case_kind {case_kind!r} "
                f"(allowed: {list(ACAL_RUNTIME_ALLOWED_CASE_KINDS)})"
            )
            continue

        expect_fail_closed = bool(details.get("expect_fail_closed", False))
        fail_closed_triggered = bool(details.get("fail_closed_triggered", False))
        causal_coupling_verified = details.get("causal_coupling_verified")

        if case_kind == "anti_mimicry_negative_control":
            anti_mimicry_count += 1
            if not expect_fail_closed:
                errors.append(
                    f"acal_runtime_anti_mimicry {cid}: anti-mimicry control must set expect_fail_closed=true"
                )
            if not fail_closed_triggered:
                errors.append(
                    f"acal_runtime_anti_mimicry {cid}: ungrounded self-report did not trigger fail-closed rejection"
                )
            if http_status != 422 or details.get("error_code") != "ACAL_SCHEMA_INVALID":
                errors.append(
                    f"acal_runtime_anti_mimicry {cid}: expected 422 ACAL_SCHEMA_INVALID for ungrounded self-report, "
                    f"got status={http_status!r} error_code={details.get('error_code')!r}"
                )
            if causal_coupling_verified is not False:
                errors.append(
                    f"acal_runtime_anti_mimicry {cid}: ungrounded self-report must report causal_coupling_verified=false"
                )
        else:
            seed_count = details.get("seed_count")
            if (
                not isinstance(seed_count, int)
                or isinstance(seed_count, bool)
                or seed_count < min_seeds
            ):
                errors.append(
                    f"acal_runtime_anti_mimicry {cid}: seed_count {seed_count!r} < min {min_seeds}"
                )
            if expect_fail_closed or fail_closed_triggered:
                errors.append(
                    f"acal_runtime_anti_mimicry {cid}: unexpected fail-closed state on {case_kind} case"
                )
            if http_status != 200:
                errors.append(
                    f"acal_runtime_anti_mimicry {cid}: expected http_status 200 on {case_kind} case, got {http_status!r}"
                )
            if causal_coupling_verified is not True:
                errors.append(
                    f"acal_runtime_anti_mimicry {cid}: {case_kind} case must verify causal_coupling_verified=true"
                )
            if case_kind == "coupled":
                coupled_count += 1
            elif case_kind == "lesioned":
                lesioned_count += 1
                welch_t = details.get("welch_t_statistic")
                if (
                    not isinstance(welch_t, (int, float))
                    or isinstance(welch_t, bool)
                    or not math.isfinite(welch_t)
                    or welch_t <= 0.0
                ):
                    errors.append(
                        f"acal_runtime_anti_mimicry {cid}: invalid welch_t_statistic {welch_t!r}"
                    )
                p_upper = details.get("p_value_upper_bound")
                if (
                    not isinstance(p_upper, (int, float))
                    or isinstance(p_upper, bool)
                    or not math.isfinite(p_upper)
                    or p_upper >= max_p_val
                ):
                    errors.append(
                        f"acal_runtime_anti_mimicry {cid}: p_value_upper_bound {p_upper!r} >= max {max_p_val}"
                    )

    if coupled_count < min_coupled:
        errors.append(
            f"acal_runtime_anti_mimicry: coupled case count {coupled_count} < min {min_coupled}"
        )
    if lesioned_count < min_lesioned:
        errors.append(
            f"acal_runtime_anti_mimicry: lesioned case count {lesioned_count} < min {min_lesioned}"
        )
    if anti_mimicry_count < min_anti_mimicry:
        errors.append(
            f"acal_runtime_anti_mimicry: anti-mimicry control count {anti_mimicry_count} < min {min_anti_mimicry}"
        )
    return errors


def verify_runtime_anti_mimicry_report(
    run_a: str,
    run_b: str,
    bounds: dict | None = None,
) -> list[str]:
    """Valida determinismo e invariantes fail-closed de um relatório JSONL `acal_runtime_anti_mimicry`."""
    if run_a != run_b:
        return ["acal_runtime_anti_mimicry: output is non-deterministic across repeated runs"]
    try:
        cases, summary = parse_jsonl(run_a)
    except (ValueError, json.JSONDecodeError) as exc:
        return [f"invalid runtime anti-mimicry JSONL output: {exc}"]

    errors: list[str] = []
    for forbidden_token in PROHIBITED_CLAIM_TOKENS:
        if forbidden_token.lower() in run_a.lower():
            errors.append(f"prohibited claim token found in runtime report: {forbidden_token!r}")

    claim = str(summary.get("claim_boundary", ""))
    if "does not demonstrate causal validity or AGI capability" not in claim:
        errors.append("runtime summary missing explicit non-AGI / causal claim boundary disclaimer")

    suite_digest = str(summary.get("suite_digest", ""))
    if not HEX64_RE.fullmatch(suite_digest):
        errors.append(f"invalid runtime suite_digest format: {suite_digest!r}")

    seen_ids: set[str] = set()
    for case in cases:
        cid = case.get("case_id", "")
        if not cid or cid in seen_ids:
            errors.append(f"missing or duplicate runtime case_id: {cid!r}")
        seen_ids.add(cid)
        for field in ("output_digest", "worker_record_digest"):
            val = str(case.get(field, ""))
            if not HEX64_RE.fullmatch(val):
                errors.append(f"runtime case {cid}: invalid {field}: {val!r}")

    if int(summary.get("total_cases", 0)) != len(cases):
        errors.append(
            f"runtime summary total_cases ({summary.get('total_cases')}) != parsed cases ({len(cases)})"
        )
    if int(summary.get("passed_cases", 0)) != len(cases):
        errors.append(
            f"runtime summary passed_cases ({summary.get('passed_cases')}) != total cases ({len(cases)})"
        )

    errors.extend(verify_acal_runtime_anti_mimicry_cases(cases, summary, bounds))
    return errors


def parse_jsonl(text: str) -> tuple[list[dict], dict]:
    cases = []
    summaries = []
    for idx, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped:
            continue
        record = loads_strict_json_object(stripped, context=f"line {idx}")
        rtype = record.get("record_type")
        if rtype == "case":
            cases.append(record)
        elif rtype == "summary":
            summaries.append(record)
        else:
            raise ValueError(f"line {idx}: unexpected record_type {rtype!r}")
    if len(summaries) != 1:
        raise ValueError(f"expected exactly 1 summary record, found {len(summaries)}")
    return cases, summaries[0]


def verify_against_baseline(
    run_a: str,
    run_b: str,
    baseline: dict,
    *,
    frontier_gate: FrontierParityDiffGate | None = None,
    ood_gate: OodBenchmarkGateSchema | None = None,
    require_ood_partition: bool = False,
) -> list[str]:
    errors = []
    if run_a != run_b:
        errors.append("benchmark output is non-deterministic across repeated runs")
        return errors

    try:
        cases, summary = parse_jsonl(run_a)
    except (ValueError, json.JSONDecodeError) as exc:
        return [f"invalid benchmark JSONL output: {exc}"]

    if summary.get("suite_version") != baseline["suite_version"]:
        errors.append(
            f"suite_version mismatch: got {summary.get('suite_version')!r}, "
            f"expected {baseline['suite_version']!r}"
        )

    if summary.get("capability_tier") != baseline["expected_capability_tier"]:
        errors.append(
            f"capability_tier mismatch: got {summary.get('capability_tier')!r}, "
            f"expected {baseline['expected_capability_tier']!r}"
        )

    claim = str(summary.get("claim_boundary", ""))
    if "does not demonstrate causal validity or AGI capability" not in claim:
        errors.append("summary missing explicit non-AGI / causal claim boundary disclaimer")

    suite_digest = str(summary.get("suite_digest", ""))
    if not HEX64_RE.fullmatch(suite_digest):
        errors.append(f"invalid suite_digest format: {suite_digest!r}")
    elif (
        baseline.get("expected_suite_digest") and suite_digest != baseline["expected_suite_digest"]
    ):
        errors.append(
            f"suite_digest drift: got {suite_digest}, expected {baseline['expected_suite_digest']}"
        )

    seen_ids = set()
    for forbidden_token in ("IIT Φ", "phenomenal consciousness", "moral status"):
        if forbidden_token.lower() in run_a.lower():
            errors.append(f"prohibited claim token found in benchmark output: {forbidden_token!r}")
    for case in cases:
        cid = case.get("case_id", "")
        if not cid or cid in seen_ids:
            errors.append(f"missing or duplicate case_id: {cid!r}")
        seen_ids.add(cid)
        for field in ("output_digest", "worker_record_digest"):
            val = str(case.get(field, ""))
            if not HEX64_RE.fullmatch(val):
                errors.append(f"case {cid}: invalid {field}: {val!r}")
        if not case.get("capability_tier"):
            errors.append(f"case {cid}: missing capability_tier")

    total_cases = int(summary.get("total_cases", 0))
    if total_cases != len(cases):
        errors.append(f"summary total_cases ({total_cases}) != parsed cases ({len(cases)})")
    if total_cases < int(baseline["min_total_cases"]):
        errors.append(
            f"total_cases regression: got {total_cases} < min {baseline['min_total_cases']}"
        )

    active_frontier_gate = (
        frontier_gate
        if frontier_gate is not None
        else FrontierParityDiffGate.from_baseline(baseline)
    )
    errors.extend(active_frontier_gate.evaluate(summary, cases))

    ood_cfg = baseline.get("ood_benchmark_gate")
    if ood_cfg is None:
        ood_cfg = baseline.get("ood_gate")
    has_ood_warning_flag = any(
        bool(baseline.get(k)) or bool(summary.get(k)) for k in OOD_FORBIDDEN_WARNING_KEYS
    ) or (
        isinstance(ood_cfg, dict) and any(bool(ood_cfg.get(k)) for k in OOD_FORBIDDEN_WARNING_KEYS)
    )
    enforce_ood_gate = (
        ood_gate is not None
        or require_ood_partition
        or ood_cfg is not None
        or OOD_LONG_HORIZON_PARTITION in baseline.get("domains", {})
        or "ood_long_horizon" in summary
        or "ood_partition" in summary
        or has_ood_warning_flag
    )
    if enforce_ood_gate:
        active_ood_gate = (
            ood_gate if ood_gate is not None else OodBenchmarkGateSchema.from_baseline(baseline)
        )
        raw_ood_cfg = dict(ood_cfg) if isinstance(ood_cfg, dict) else {}
        for key in OOD_FORBIDDEN_WARNING_KEYS:
            if baseline.get(key):
                raw_ood_cfg[key] = baseline[key]
        errors.extend(active_ood_gate.validate(cases, summary, raw_config=raw_ood_cfg))

    cal_actual = summary.get("calibration_metrics") or {}
    cal_req = baseline["calibration_bounds"]
    if int(cal_actual.get("calibrated_cases", 0)) < int(cal_req["min_calibrated_cases"]):
        errors.append(
            f"calibration: calibrated_cases {cal_actual.get('calibrated_cases')} < min {cal_req['min_calibrated_cases']}"
        )
    if int(cal_actual.get("insufficient_history_cases", 0)) < int(
        cal_req["min_insufficient_history_cases"]
    ):
        errors.append(
            "calibration: insufficient_history_cases "
            f"{cal_actual.get('insufficient_history_cases')} < min {cal_req['min_insufficient_history_cases']}"
        )
    max_brier = cal_actual.get("max_brier_score_ppm")
    if max_brier is None or int(max_brier) > int(cal_req["max_brier_score_ppm"]):
        errors.append(
            f"calibration: Brier score regression {max_brier} > max {cal_req['max_brier_score_ppm']}"
        )
    max_ece = cal_actual.get("max_expected_calibration_error_bps")
    if max_ece is None or int(max_ece) > int(cal_req["max_expected_calibration_error_bps"]):
        errors.append(
            f"calibration: ECE regression {max_ece} > max {cal_req['max_expected_calibration_error_bps']}"
        )

    acal_req = baseline.get("acal_bounds")
    if acal_req is not None or "acal_ablation" in baseline.get("domains", {}):
        acal_req = acal_req or {
            "min_seed_count": 20,
            "max_p_value_upper_bound": 0.05,
            "min_negative_control_cases": 1,
            "allowed_tau_labels": ["DERIVADO", "HIPÓTESE"],
            "required_tau_labels": ["DERIVADO", "HIPÓTESE"],
        }
        min_seeds = int(acal_req.get("min_seed_count", 20))
        max_p_val = float(acal_req.get("max_p_value_upper_bound", 0.05))
        min_neg_ctrl = int(acal_req.get("min_negative_control_cases", 1))
        allowed_tau_labels = set(acal_req.get("allowed_tau_labels", ["DERIVADO", "HIPÓTESE"]))
        required_tau_labels = set(acal_req.get("required_tau_labels", []))
        allowed_tau_statuses = {"DerivadoSimulacaoEmMemoria", "Hipotese"}

        acal_cases = [c for c in cases if c.get("domain") == "acal_ablation"]
        seen_tau_labels: set[str] = set()
        neg_ctrl_count = 0

        summary_blob = json.dumps(summary, ensure_ascii=False, allow_nan=False)
        if "confirmado" in summary_blob.lower():
            errors.append("acal_ablation: summary contains prohibited CONFIRMADO claim")
        if "Φ" in summary_blob or "integrated information" in summary_blob.lower():
            errors.append("acal_ablation: summary contains prohibited IIT Φ reference")

        for case in acal_cases:
            cid = case.get("case_id", "<unknown>")
            details = case.get("details")
            if not isinstance(details, dict):
                errors.append(f"acal_ablation {cid}: missing details object")
                continue

            case_blob = json.dumps(case, ensure_ascii=False, allow_nan=False)
            if "confirmado" in case_blob.lower():
                errors.append(f"acal_ablation {cid}: prohibited CONFIRMADO claim detected")
            if "Φ" in case_blob or "integrated information" in case_blob.lower():
                errors.append(f"acal_ablation {cid}: prohibited IIT Φ reference detected")

            seed_count = details.get("seed_count")
            if (
                not isinstance(seed_count, int)
                or isinstance(seed_count, bool)
                or seed_count < min_seeds
            ):
                errors.append(f"acal_ablation {cid}: seed_count {seed_count!r} < min {min_seeds}")

            lesion_target = details.get("lesion_target")
            if not isinstance(lesion_target, str) or not lesion_target:
                errors.append(f"acal_ablation {cid}: missing lesion_target")

            tau_status = details.get("tau_status")
            if tau_status not in allowed_tau_statuses:
                errors.append(
                    f"acal_ablation {cid}: invalid tau_status {tau_status!r} "
                    f"(allowed: {sorted(allowed_tau_statuses)})"
                )

            tau_label = details.get("tau_label")
            if tau_label not in allowed_tau_labels:
                errors.append(
                    f"acal_ablation {cid}: invalid tau_label {tau_label!r} "
                    f"(allowed: {sorted(allowed_tau_labels)})"
                )
            else:
                seen_tau_labels.add(tau_label)

            criteria_tau_label = details.get("criteria_tau_label")
            if criteria_tau_label not in allowed_tau_labels:
                errors.append(
                    f"acal_ablation {cid}: invalid criteria_tau_label {criteria_tau_label!r} "
                    f"(allowed: {sorted(allowed_tau_labels)})"
                )
            else:
                seen_tau_labels.add(criteria_tau_label)

            expect_fail_closed = bool(details.get("expect_fail_closed", False))
            fail_closed_triggered = bool(details.get("fail_closed_triggered", False))
            baseline_cmp = details.get("baseline_comparison")
            if expect_fail_closed:
                neg_ctrl_count += 1
                if not fail_closed_triggered:
                    errors.append(
                        f"acal_ablation {cid}: negative control did not trigger fail-closed rejection"
                    )
                welch_t = details.get("welch_t_statistic")
                p_upper = details.get("p_value_upper_bound")
                if (
                    isinstance(welch_t, (int, float))
                    and not isinstance(welch_t, bool)
                    and isinstance(p_upper, (int, float))
                    and not isinstance(p_upper, bool)
                    and p_upper < max_p_val
                ):
                    errors.append(
                        f"acal_ablation {cid}: no-op negative control produced false statistical separation "
                        f"(welch_t={welch_t}, p_value_upper_bound={p_upper})"
                    )
                if lesion_target == "noop_negative_control" and isinstance(baseline_cmp, dict):
                    for coupled_k, base_k in (
                        ("coupled_brier_score_ppm", "baseline_brier_score_ppm"),
                        ("coupled_ece_bps", "baseline_ece_bps"),
                        ("coupled_selective_risk_bps", "baseline_selective_risk_bps"),
                        ("coupled_error_recovery_rate_bps", "baseline_error_recovery_rate_bps"),
                    ):
                        if baseline_cmp.get(coupled_k) != baseline_cmp.get(base_k):
                            errors.append(
                                f"acal_ablation {cid}: no-op negative control produced false separation "
                                f"in {coupled_k}={baseline_cmp.get(coupled_k)} vs {base_k}={baseline_cmp.get(base_k)}"
                            )
            else:
                if fail_closed_triggered:
                    errors.append(
                        f"acal_ablation {cid}: unexpected fail-closed rejection on positive ablation case"
                    )
                welch_t = details.get("welch_t_statistic")
                if (
                    not isinstance(welch_t, (int, float))
                    or isinstance(welch_t, bool)
                    or not math.isfinite(welch_t)
                    or welch_t <= 0.0
                ):
                    errors.append(f"acal_ablation {cid}: invalid welch_t_statistic {welch_t!r}")
                p_upper = details.get("p_value_upper_bound")
                if (
                    not isinstance(p_upper, (int, float))
                    or isinstance(p_upper, bool)
                    or not math.isfinite(p_upper)
                    or p_upper >= max_p_val
                ):
                    errors.append(
                        f"acal_ablation {cid}: p_value_upper_bound {p_upper!r} >= max {max_p_val}"
                    )

                brier = details.get("brier_score_ppm")
                if (
                    not isinstance(brier, int)
                    or isinstance(brier, bool)
                    or not (0 <= brier <= 1_000_000)
                ):
                    errors.append(
                        f"acal_ablation {cid}: missing or invalid brier_score_ppm {brier!r}"
                    )
                ece = details.get("ece_bps")
                if not isinstance(ece, int) or isinstance(ece, bool) or not (0 <= ece <= 10_000):
                    errors.append(f"acal_ablation {cid}: missing or invalid ece_bps {ece!r}")
                sel_risk = details.get("selective_risk_bps")
                if (
                    not isinstance(sel_risk, int)
                    or isinstance(sel_risk, bool)
                    or not (0 <= sel_risk <= 10_000)
                ):
                    errors.append(
                        f"acal_ablation {cid}: missing or invalid selective_risk_bps {sel_risk!r}"
                    )
                err_rec = details.get("error_recovery_rate_bps")
                if (
                    not isinstance(err_rec, int)
                    or isinstance(err_rec, bool)
                    or not (0 <= err_rec <= 10_000)
                ):
                    errors.append(
                        f"acal_ablation {cid}: missing or invalid error_recovery_rate_bps {err_rec!r}"
                    )
                budget_steps = details.get("budget_steps")
                if (
                    not isinstance(budget_steps, int)
                    or isinstance(budget_steps, bool)
                    or budget_steps < 1
                ):
                    errors.append(
                        f"acal_ablation {cid}: missing or invalid budget_steps {budget_steps!r}"
                    )

                if not isinstance(baseline_cmp, dict):
                    errors.append(
                        f"acal_ablation {cid}: missing baseline_comparison for comparative parity check"
                    )
                else:
                    cmp_budget = baseline_cmp.get("budget_steps")
                    if cmp_budget != budget_steps:
                        errors.append(
                            f"acal_ablation {cid}: baseline_comparison budget_steps {cmp_budget!r} != {budget_steps!r}"
                        )
                    c_brier = baseline_cmp.get("coupled_brier_score_ppm")
                    b_brier = baseline_cmp.get("baseline_brier_score_ppm")
                    c_ece = baseline_cmp.get("coupled_ece_bps")
                    b_ece = baseline_cmp.get("baseline_ece_bps")
                    c_sel = baseline_cmp.get("coupled_selective_risk_bps")
                    b_sel = baseline_cmp.get("baseline_selective_risk_bps")
                    c_rec = baseline_cmp.get("coupled_error_recovery_rate_bps")
                    b_rec = baseline_cmp.get("baseline_error_recovery_rate_bps")
                    if (
                        not isinstance(c_brier, int)
                        or isinstance(c_brier, bool)
                        or not isinstance(b_brier, int)
                        or isinstance(b_brier, bool)
                        or c_brier > b_brier
                    ):
                        errors.append(
                            f"acal_ablation {cid}: coupled Brier regression ({c_brier!r} > baseline {b_brier!r})"
                        )
                    if (
                        not isinstance(c_ece, int)
                        or isinstance(c_ece, bool)
                        or not isinstance(b_ece, int)
                        or isinstance(b_ece, bool)
                        or c_ece > b_ece
                    ):
                        errors.append(
                            f"acal_ablation {cid}: coupled ECE regression ({c_ece!r} > baseline {b_ece!r})"
                        )
                    if (
                        not isinstance(c_sel, int)
                        or isinstance(c_sel, bool)
                        or not isinstance(b_sel, int)
                        or isinstance(b_sel, bool)
                        or c_sel > b_sel
                    ):
                        errors.append(
                            f"acal_ablation {cid}: coupled selective_risk_bps regression ({c_sel!r} > baseline {b_sel!r})"
                        )
                    if (
                        not isinstance(c_rec, int)
                        or isinstance(c_rec, bool)
                        or not isinstance(b_rec, int)
                        or isinstance(b_rec, bool)
                        or c_rec < b_rec
                    ):
                        errors.append(
                            f"acal_ablation {cid}: coupled error_recovery_rate_bps regression ({c_rec!r} < baseline {b_rec!r})"
                        )
                    if baseline_cmp.get("parity_passed") is not True:
                        errors.append(
                            f"acal_ablation {cid}: baseline_comparison parity_passed is not True"
                        )

                if acal_req.get("max_brier_score_ppm") is not None and isinstance(brier, int):
                    if brier > int(acal_req["max_brier_score_ppm"]):
                        errors.append(
                            f"acal_ablation {cid}: brier_score_ppm {brier} > max {acal_req['max_brier_score_ppm']}"
                        )
                if acal_req.get("max_ece_bps") is not None and isinstance(ece, int):
                    if ece > int(acal_req["max_ece_bps"]):
                        errors.append(
                            f"acal_ablation {cid}: ece_bps {ece} > max {acal_req['max_ece_bps']}"
                        )
                if acal_req.get("max_selective_risk_bps") is not None and isinstance(sel_risk, int):
                    if sel_risk > int(acal_req["max_selective_risk_bps"]):
                        errors.append(
                            f"acal_ablation {cid}: selective_risk_bps {sel_risk} > max {acal_req['max_selective_risk_bps']}"
                        )
                if acal_req.get("min_error_recovery_rate_bps") is not None and isinstance(
                    err_rec, int
                ):
                    if err_rec < int(acal_req["min_error_recovery_rate_bps"]):
                        errors.append(
                            f"acal_ablation {cid}: error_recovery_rate_bps {err_rec} < min {acal_req['min_error_recovery_rate_bps']}"
                        )

        if neg_ctrl_count < min_neg_ctrl:
            errors.append(
                f"acal_ablation: negative control case count {neg_ctrl_count} < min {min_neg_ctrl}"
            )
        missing_tau = required_tau_labels - seen_tau_labels
        if missing_tau:
            errors.append(f"acal_ablation: missing required tau labels {sorted(missing_tau)}")

    runtime_anti_mimicry_req = baseline.get("acal_runtime_anti_mimicry_bounds")
    has_runtime_anti_mimicry = (
        runtime_anti_mimicry_req is not None
        or ACAL_RUNTIME_ANTI_MIMICRY_DOMAIN in baseline.get("domains", {})
        or any(c.get("domain") == ACAL_RUNTIME_ANTI_MIMICRY_DOMAIN for c in cases)
    )
    if has_runtime_anti_mimicry:
        errors.extend(
            verify_acal_runtime_anti_mimicry_cases(cases, summary, runtime_anti_mimicry_req)
        )

    return errors


def run_worker_suite(dataset: Path, output_path: Path) -> str:
    cargo = shutil.which("cargo")
    if not cargo:
        raise RuntimeError("cargo unavailable")
    subprocess.check_call(
        [
            cargo,
            "run",
            "--locked",
            "--quiet",
            "-p",
            "arkhe-agent",
            "--bin",
            "arkhe-eval-worker",
            "--",
            "--suite",
            "--dataset",
            str(dataset),
            "--output",
            str(output_path),
        ],
        cwd=ROOT,
    )
    return output_path.read_text(encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset", type=Path, default=DEFAULT_DATASET)
    parser.add_argument("--baseline", type=Path, default=DEFAULT_BASELINE)
    parser.add_argument(
        "--require-ood-partition",
        action="store_true",
        help="Enforça OodBenchmarkGateSchema fail-closed exigindo partição OOD transversal de longo horizonte.",
    )
    args = parser.parse_args()

    baseline = loads_strict_json_object(
        args.baseline.read_text(encoding="utf-8"),
        context=str(args.baseline),
    )
    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)
        run_a = run_worker_suite(args.dataset, tmp_dir / "run_a.jsonl")
        run_b = run_worker_suite(args.dataset, tmp_dir / "run_b.jsonl")

    errors = verify_against_baseline(
        run_a,
        run_b,
        baseline,
        require_ood_partition=args.require_ood_partition,
    )
    if errors:
        for err in errors:
            print("FAIL", err)
        return 1

    jsonl_sha256 = hashlib.sha256(run_a.encode("utf-8")).hexdigest()
    _, summary = parse_jsonl(run_a)
    print(
        f"PASS cognition benchmark suite {summary['suite_version']} "
        f"({summary['passed_cases']}/{summary['total_cases']} passed, "
        f"tier={summary['capability_tier']}, "
        f"suite_digest={summary['suite_digest']}, "
        f"jsonl_sha256={jsonl_sha256})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
