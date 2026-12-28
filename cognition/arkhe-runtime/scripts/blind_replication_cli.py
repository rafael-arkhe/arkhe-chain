#!/usr/bin/env python3
"""CLI hermético de empacotamento e verificação offline de replicação cega externa (Fase F6).

Exporta artefatos determinísticos `BlindReplicationPackage` em JSON canônico e
verifica offline, em modo fail-closed, integridade de hashes, isolamento de COI/TCB
e assinatura Ed25519 externa (`BlindReplicationAttestation`), preservando
estritamente `global_agi_validated = False` até demonstração empírica externa real.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

ARKHE_RUNTIME_ROOT = Path(__file__).resolve().parents[1]
if str(ARKHE_RUNTIME_ROOT) not in sys.path:
    sys.path.insert(0, str(ARKHE_RUNTIME_ROOT))

from arkhe_runtime.agi_eval_protocol import (  # noqa: E402
    AgiEvalProtocolError,
    ReplicationAttestation,
    ReplicationDivergenceReport,
    reconcile_independent_replication,
)
from arkhe_runtime.eval_receipt import (  # noqa: E402
    EvaluationReceiptError,
    EvaluatorKeyRegistry,
)
from arkhe_runtime.experiment_contract import (  # noqa: E402
    AcceptanceCriteria,
    ActorIdentity,
    CodeIdentity,
    DatasetIdentity,
    EnvironmentIdentity,
    ExperimentContractError,
    ExperimentManifest,
    ModelIdentity,
    OperationalLimits,
    PromptConfigIdentity,
    sha256_jcs_canonical,
    strict_json_loads,
)
from arkhe_runtime.independent_assurance import (  # noqa: E402
    AssurancePreconditionError,
    BlindReplicationAttestation,
    BlindReplicationPackage,
    BlindReplicationPackageVerificationResult,
    OfflineBlindReplicationPackageVerifier,
    build_blind_replication_package,
    deserialize_blind_replication_attestation,
    deserialize_blind_replication_package,
    serialize_blind_replication_package,
)
from arkhe_runtime.patchwork_audit import (  # noqa: E402
    ExecutionEvidenceReceipt,
    ExternalLevel4Attestation,
    PatchworkAuditError,
    PatchworkScorecardV2,
    build_default_execution_receipts,
    build_default_patchwork_scorecard_v2,
    load_aaca_bundles_file,
    load_execution_receipts_file,
    load_patchwork_evidence_manifest_file,
    verify_patchwork_scorecard_gate,
)

PATCHWORK_EXPORT_SCHEMA_VERSION = "arkhe.f6.patchwork-export.v1"
PATCHWORK_EXPORT_REQUIRED_FIELDS: tuple[str, ...] = (
    "bundle_digest",
    "exported",
    "global_agi_validated",
    "package_digest",
    "package_version",
    "schema_version",
    "scorecard_digest",
)

PATCHWORK_VERIFY_LEVEL4_SCHEMA_VERSION = "arkhe.f6.patchwork-level4-verify.v1"
PATCHWORK_VERIFY_LEVEL4_REQUIRED_FIELDS: tuple[str, ...] = (
    "bundle_digest",
    "computed_package_digest",
    "divergence_report",
    "evaluator_id",
    "global_agi_validated",
    "meets_patchwork_candidate_criteria",
    "package_digest",
    "passed",
    "reasons",
    "replication_id",
    "scorecard_digest",
    "verified_at",
)

DIVERGENCE_REPORT_REQUIRED_FIELDS: tuple[str, ...] = (
    "cost_divergences",
    "field_divergences",
    "independent_valid",
    "reasons",
    "reconciled",
    "replication_id",
    "report_digest",
    "seed_divergences",
    "seeds_compared",
)

DEFAULT_PATCHWORK_INTERNAL_ORGS: tuple[str, ...] = ("arkhe internal research",)
DEFAULT_PATCHWORK_CREATED_AT = 1_760_200_000
_KEY_REGISTRY_ALLOWED_FIELDS: frozenset[str] = frozenset({"trusted_pubkeys", "revoked_pubkeys"})
_INPUT_SPEC_ALLOWED_FIELDS: frozenset[str] = frozenset(
    {
        "bundle_digest",
        "cost_hash",
        "created_at",
        "dataset_id",
        "dependency_root_digest",
        "experiment_id",
        "global_agi_validated",
        "harness_hash",
        "internal_actor_ids",
        "internal_credential_ids",
        "internal_organizations",
        "internal_process_ids",
        "internal_pubkeys",
        "manifest_digest",
        "model_hash",
        "package_version",
        "seeds_hash",
    }
)


def _require_strict_optional_str(
    value: Any,
    *,
    field_name: str,
    label: str,
) -> str | None:
    """Exige estritamente `str | None` sem coerção implícita de primitivos (F0.2 fail-closed)."""
    if value is None:
        return None
    if not isinstance(value, str):
        raise AssurancePreconditionError(
            f"F6: campo '{field_name}' em {label} deve ser string (recebido {type(value).__name__}).",
            reason=f"invalid_{label}_{field_name}",
        )
    return value


def _require_strict_str_sequence(
    value: Any,
    *,
    field_name: str,
    label: str,
) -> tuple[str, ...]:
    """Exige sequência não-escalar contendo estritamente `str`, sem coerção ou descarte silencioso."""
    if not isinstance(value, Sequence) or isinstance(value, (str, bytes)):
        raise AssurancePreconditionError(
            f"F6: campo '{field_name}' em {label} deve ser lista de strings.",
            reason=f"invalid_{label}_{field_name}",
        )
    items: list[str] = []
    for item in value:
        if not isinstance(item, str):
            raise AssurancePreconditionError(
                f"F6: elemento inválido em '{field_name}' de {label}: "
                f"esperado string, recebido {type(item).__name__}.",
                reason=f"invalid_{label}_{field_name}",
            )
        if item.strip():
            items.append(item)
    return tuple(items)


def _require_strict_non_neg_int(
    value: Any,
    *,
    field_name: str,
    label: str,
) -> int:
    """Exige inteiro não negativo estrito, rejeitando booleanos e strings (F0.2 fail-closed)."""
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise AssurancePreconditionError(
            f"F6: campo '{field_name}' em {label} deve ser inteiro não negativo "
            f"(recebido {type(value).__name__}).",
            reason=f"invalid_{label}_{field_name}",
        )
    return value


def _sha256_label(label: str) -> str:
    return hashlib.sha256(label.encode("utf-8")).hexdigest()


def _load_json_object(path: Path, *, label: str) -> dict[str, Any]:
    try:
        raw = path.read_text(encoding="utf-8")
        parsed = strict_json_loads(raw)
    except (OSError, UnicodeDecodeError) as exc:
        raise AssurancePreconditionError(
            f"F6: falha ao ler {label} em '{path}': {exc}",
            reason=f"invalid_{label}_json",
        ) from exc
    except ExperimentContractError as exc:
        if exc.reason == "invalid_jcs_non_finite_number":
            raise AssurancePreconditionError(
                f"F6: constante JSON não finita rejeitada em modo fail-closed ({exc.reason}): {exc}",
                reason="non_finite_json_constant",
            ) from exc
        if exc.reason == "jcs_duplicate_key":
            raise AssurancePreconditionError(
                f"F6: chave JSON duplicada rejeitada em modo fail-closed ({exc.reason}): {exc}",
                reason="duplicate_json_key",
            ) from exc
        if exc.reason == "jcs_nfc_key_collision":
            raise AssurancePreconditionError(
                "F6: colisão de chaves JSON após normalização NFC rejeitada em modo fail-closed "
                f"({exc.reason}): {exc}",
                reason="nfc_colliding_json_key",
            ) from exc
        raise AssurancePreconditionError(
            f"F6: falha ao ler {label} em '{path}' ({exc.reason}): {exc}",
            reason=f"invalid_{label}_json",
        ) from exc
    if not isinstance(parsed, Mapping):
        raise AssurancePreconditionError(
            f"F6: {label} em '{path}' deve ser um objeto JSON.",
            reason=f"invalid_{label}_payload",
        )
    return dict(parsed)


def _load_key_registry(
    *,
    registry_path: Path | None,
    inline_pubkeys: Sequence[str],
    label: str,
) -> EvaluatorKeyRegistry | None:
    trusted: set[str] = {
        k.strip().lower()
        for k in _require_strict_str_sequence(
            inline_pubkeys,
            field_name="inline_pubkeys",
            label=label,
        )
    }
    revoked: set[str] = set()
    if registry_path is not None:
        data = _load_json_object(registry_path, label=label)
        unknown = sorted(str(key) for key in data.keys() if key not in _KEY_REGISTRY_ALLOWED_FIELDS)
        if unknown:
            raise AssurancePreconditionError(
                f"F6: campos desconhecidos rejeitados em {label}: {unknown}",
                reason="unknown_field",
            )
        raw_trusted = data.get("trusted_pubkeys", ())
        raw_revoked = data.get("revoked_pubkeys", ())
        trusted_items = _require_strict_str_sequence(
            raw_trusted,
            field_name="trusted_pubkeys",
            label=label,
        )
        revoked_items = _require_strict_str_sequence(
            raw_revoked,
            field_name="revoked_pubkeys",
            label=label,
        )
        trusted.update(k.strip().lower() for k in trusted_items)
        revoked.update(k.strip().lower() for k in revoked_items)
    if not trusted and not revoked:
        return None
    try:
        return EvaluatorKeyRegistry(
            trusted_pubkeys=frozenset(trusted),
            revoked_pubkeys=frozenset(revoked),
        )
    except EvaluationReceiptError as exc:
        raise AssurancePreconditionError(
            f"F6: registro de chaves inválido em {label} ({exc.reason}): {exc}",
            reason=exc.reason,
        ) from exc


def _sha256_canonical(payload: Any) -> str:
    return sha256_jcs_canonical(payload)


def build_patchwork_experiment_manifest(
    scorecard: PatchworkScorecardV2,
    *,
    created_at: int = DEFAULT_PATCHWORK_CREATED_AT,
) -> ExperimentManifest:
    """Constrói `ExperimentManifest` F1 determinístico ancorado no `PatchworkScorecardV2`."""
    evidence_entries = [
        {
            "item_id": item_id,
            "level": assessment.level,
            "evidence": [ref.to_dict() for ref in assessment.evidence],
        }
        for item_id, assessment in sorted(scorecard.items.items())
    ]
    harness_digest = _sha256_canonical(
        {
            "kind": "arkhe.patchwork.harness.v2",
            "schema_version": scorecard.schema_version,
            "evidence_entries": evidence_entries,
        }
    )
    model_digest = _sha256_label(
        f"arkhe:patchwork:model:{scorecard.schema_version}:{scorecard.scorecard_digest}"
    )
    prompt_digest = _sha256_label(
        f"arkhe:patchwork:prompt:{scorecard.schema_version}:{scorecard.scorecard_digest}"
    )
    config_digest = _sha256_canonical(
        {
            "dimension_scores": dict(scorecard.dimension_scores()),
            "schema_version": scorecard.schema_version,
        }
    )
    runtime_digest = _sha256_label(
        f"arkhe:patchwork:runtime:{scorecard.schema_version}:{harness_digest}"
    )
    hardware_digest = _sha256_label(f"arkhe:patchwork:hardware:{scorecard.schema_version}")

    manifest = ExperimentManifest(
        experiment_id=f"patchwork-v2-{scorecard.scorecard_digest[:12]}",
        model=ModelIdentity(
            model_id="arkhe-patchwork-v2-scorecard",
            model_digest=model_digest,
            version="2.0",
        ),
        code=CodeIdentity(
            repo="rafael-arkhe/arkhe-chain",
            commit_sha=scorecard.scorecard_digest[:40],
            code_digest=harness_digest,
        ),
        prompt_config=PromptConfigIdentity(
            prompt_digest=prompt_digest,
            config_digest=config_digest,
            tools=("blind_replication_cli", "patchwork_audit", "agi_eval_protocol"),
            parameters={"scorecard_schema_version": scorecard.schema_version},
        ),
        dataset=DatasetIdentity(
            dataset_id=scorecard.schema_version,
            dataset_digest=scorecard.scorecard_digest,
            split="patchwork_level4_audit",
            seeds=(20261222,),
        ),
        environment=EnvironmentIdentity(
            runtime_digest=runtime_digest,
            hardware_spec="deterministic-offline-verifier",
            hardware_digest=hardware_digest,
            limits=OperationalLimits(
                max_budget_usd=5.0,
                max_wall_time_secs=240.0,
                checkpoint_policy="mandatory_pre_promotion",
                rollback_policy="atomic_verifiable_to_frozen_baseline",
                authorization_scope=("offline-patchwork-audit",),
            ),
        ),
        executor=ActorIdentity(
            actor_id="patchwork-internal-executor",
            role="executor",
            version="2.0",
            credential_id="cred-patchwork-internal-executor",
            process_id="proc-patchwork-internal-executor",
        ),
        evaluator=ActorIdentity(
            actor_id="patchwork-internal-evaluator",
            role="evaluator",
            version="2.0",
            credential_id="cred-patchwork-internal-evaluator",
            process_id="proc-patchwork-internal-evaluator",
        ),
        criteria=AcceptanceCriteria(
            protocol_id=PATCHWORK_VERIFY_LEVEL4_SCHEMA_VERSION,
            protocol_version="2.0",
            approval_conditions=(
                "patchwork_scorecard_digest_match",
                "external_ed25519_coi_zero",
                "replication_divergence_reconciled",
            ),
            refutation_conditions=(
                "package_digest_mismatch",
                "third_party_coi_organization_collision",
                "replication_divergence_detected",
            ),
            declared_scope="bounded_patchwork_level4_audit_not_global_agi",
            allows_global_agi_claim=False,
            grants_execution_authority=False,
        ),
        created_at=created_at,
    )
    manifest.validate()
    return manifest


def build_patchwork_replication_package(
    scorecard: PatchworkScorecardV2,
    *,
    created_at: int = DEFAULT_PATCHWORK_CREATED_AT,
    internal_organizations: Sequence[str] = (),
    internal_actor_ids: Sequence[str] = (),
    internal_credential_ids: Sequence[str] = (),
    internal_process_ids: Sequence[str] = (),
    internal_pubkeys: Sequence[str] = (),
) -> BlindReplicationPackage:
    """Constrói `BlindReplicationPackage` determinístico vinculado ao `scorecard_digest`."""
    manifest = build_patchwork_experiment_manifest(scorecard, created_at=created_at)
    cost_hash = _sha256_canonical(
        {
            "kind": "arkhe.patchwork.cost.v2",
            "dimension_scores": dict(scorecard.dimension_scores()),
            "scorecard_digest": scorecard.scorecard_digest,
        }
    )
    merged_orgs = tuple(
        sorted(
            {
                *(org.strip().lower() for org in DEFAULT_PATCHWORK_INTERNAL_ORGS if org.strip()),
                *(org.strip().lower() for org in internal_organizations if org.strip()),
            }
        )
    )
    return build_blind_replication_package(
        manifest=manifest,
        cost_hash=cost_hash,
        bundle_digest=scorecard.scorecard_digest,
        experiment_id=manifest.experiment_id,
        dataset_id=scorecard.schema_version,
        internal_organizations=merged_orgs,
        internal_actor_ids=internal_actor_ids,
        internal_credential_ids=internal_credential_ids,
        internal_process_ids=internal_process_ids,
        internal_pubkeys=internal_pubkeys,
        created_at=created_at,
    )


def _serialize_divergence_report(report: ReplicationDivergenceReport) -> dict[str, Any]:
    return {
        "cost_divergences": [
            {
                "abs_delta": d.abs_delta,
                "dimension": d.dimension,
                "max_relative_tolerance": d.max_relative_tolerance,
                "reason": d.reason,
                "reference_value": d.reference_value,
                "relative_delta": d.relative_delta,
                "replicated_value": d.replicated_value,
            }
            for d in report.cost_divergences
        ],
        "field_divergences": [
            {
                "field_name": d.field_name,
                "reason": d.reason,
                "reference_value": d.reference_value,
                "replicated_value": d.replicated_value,
            }
            for d in report.field_divergences
        ],
        "independent_valid": bool(report.independent_valid),
        "reasons": list(report.reasons),
        "reconciled": bool(report.reconciled),
        "replication_id": report.replication_id,
        "report_digest": report.report_digest,
        "seed_divergences": [
            {
                "abs_delta": d.abs_delta,
                "metric": d.metric,
                "reason": d.reason,
                "reference_value": d.reference_value,
                "replicated_value": d.replicated_value,
                "seed": d.seed,
                "tolerance": d.tolerance,
            }
            for d in report.seed_divergences
        ],
        "seeds_compared": list(report.seeds_compared),
    }


def _empty_failed_divergence_report(
    *,
    reason: str,
    replication_id: str | None = None,
) -> dict[str, Any]:
    payload = {
        "cost_divergences": [],
        "field_divergences": [
            {
                "field_name": "replication",
                "reason": reason,
                "reference_value": "valid_patchwork_level4_audit",
                "replicated_value": None,
            }
        ],
        "independent_valid": False,
        "reasons": [reason],
        "reconciled": False,
        "replication_id": replication_id,
        "seed_divergences": [],
        "seeds_compared": [],
    }
    payload["report_digest"] = _sha256_canonical(payload)
    return payload


_NON_FINITE_METRIC_ERROR_REASON: str = "non_finite_json_constant"


def _coerce_finite_metric(val: Any, *, metric_name: str, label: str) -> float:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise AssurancePreconditionError(
            f"F6: métrica '{metric_name}' em {label} deve ser numérica.",
            reason=f"invalid_{label}_metric",
        )
    try:
        metric_value = float(val)
    except OverflowError as exc:
        raise AssurancePreconditionError(
            f"F6: métrica '{metric_name}' em {label} excede limite finito IEEE-754 "
            f"({_NON_FINITE_METRIC_ERROR_REASON}).",
            reason=_NON_FINITE_METRIC_ERROR_REASON,
        ) from exc
    if not math.isfinite(metric_value):
        raise AssurancePreconditionError(
            f"F6: métrica '{metric_name}' em {label} deve ser finita (não NaN/Infinity/-Infinity): {val!r}.",
            reason=_NON_FINITE_METRIC_ERROR_REASON,
        )
    return metric_value


def _load_seed_metrics_file(path: Path, *, label: str) -> dict[str, dict[str, float]]:
    """Carrega métricas por seed de arquivo JSON estrito, rejeitando valores não finitos.

    Contrato de erro local: rejeita literais numéricos não finitos (incluindo overflow
    IEEE-754 `1e309`/`-1e309`) com
    `AssurancePreconditionError(..., reason=_NON_FINITE_METRIC_ERROR_REASON)`.
    """
    data = _load_json_object(path, label=label)
    if not data:
        return {}
    if all(isinstance(v, (int, float)) and not isinstance(v, bool) for v in data.values()):
        return {
            "default": {
                str(k): _coerce_finite_metric(v, metric_name=str(k), label=label)
                for k, v in data.items()
            }
        }
    parsed: dict[str, dict[str, float]] = {}
    for seed_key, metrics in data.items():
        if not isinstance(metrics, Mapping):
            raise AssurancePreconditionError(
                f"F6: entrada '{seed_key}' em {label} deve ser mapeamento de métricas numéricas.",
                reason=f"invalid_{label}_payload",
            )
        seed_map: dict[str, float] = {}
        for metric_name, val in metrics.items():
            seed_map[str(metric_name)] = _coerce_finite_metric(
                val,
                metric_name=str(metric_name),
                label=label,
            )
        parsed[str(seed_key)] = seed_map
    return parsed


def _load_patchwork_scorecard_from_args(
    args: argparse.Namespace,
) -> tuple[PatchworkScorecardV2, tuple[ExecutionEvidenceReceipt, ...]]:
    """Carrega e verifica `PatchworkScorecardV2` e recibos via `verify_patchwork_scorecard_gate`."""
    receipts_manifest_arg = getattr(args, "receipts_manifest", None)
    execution_receipts_arg = getattr(args, "execution_receipts", None)
    aaca_bundles_arg = getattr(args, "aaca_bundles", None)
    if receipts_manifest_arg and execution_receipts_arg:
        raise PatchworkAuditError(
            "não combine --receipts-manifest e --execution-receipts na mesma execução",
            reason="conflicting_receipt_sources",
        )
    manifest = (
        load_patchwork_evidence_manifest_file(Path(receipts_manifest_arg))
        if receipts_manifest_arg
        else None
    )
    aaca_bundles = load_aaca_bundles_file(Path(aaca_bundles_arg)) if aaca_bundles_arg else None
    if manifest is not None:
        receipts = manifest.receipts
    elif execution_receipts_arg:
        receipts = load_execution_receipts_file(Path(execution_receipts_arg))
    else:
        receipts = build_default_execution_receipts()
    if not receipts:
        raise PatchworkAuditError(
            "lista de recibos de execução não pode estar vazia",
            reason="missing_or_unverified_execution_receipt",
        )
    repo_root_arg = getattr(args, "repo_root", None)
    effective_repo_root = (
        Path(repo_root_arg).resolve() if repo_root_arg else Path(__file__).resolve().parents[3]
    )
    if manifest is not None:
        scorecard = verify_patchwork_scorecard_gate(
            effective_repo_root,
            evidence_manifest=manifest,
            aaca_bundles_by_item=aaca_bundles,
        )
    else:
        scorecard = verify_patchwork_scorecard_gate(
            effective_repo_root,
            execution_receipts=receipts,
            aaca_bundles_by_item=aaca_bundles,
        )
    return scorecard, receipts


def export_patchwork_package_from_args(
    args: argparse.Namespace,
) -> tuple[BlindReplicationPackage, PatchworkScorecardV2, tuple[ExecutionEvidenceReceipt, ...]]:
    """Constrói `BlindReplicationPackage` determinístico ancorado no `PatchworkScorecardV2` e recibos SHA-256."""
    scorecard, receipts = _load_patchwork_scorecard_from_args(args)
    created_at = args.created_at if args.created_at is not None else DEFAULT_PATCHWORK_CREATED_AT
    package = build_patchwork_replication_package(
        scorecard,
        created_at=created_at,
        internal_organizations=args.internal_org or (),
        internal_actor_ids=args.internal_actor_id or (),
        internal_credential_ids=args.internal_credential_id or (),
        internal_process_ids=args.internal_process_id or (),
        internal_pubkeys=args.internal_pubkey or (),
    )
    return package, scorecard, receipts


def verify_patchwork_level4_from_args(args: argparse.Namespace) -> dict[str, Any]:
    """Executa verificação offline fail-closed de auditoria Patchwork nível 4 via CLI."""
    effective_now = args.now if args.now is not None else 0

    try:
        scorecard, _receipts = _load_patchwork_scorecard_from_args(args)
    except PatchworkAuditError as exc:
        return {
            "bundle_digest": "",
            "computed_package_digest": "",
            "dimension_scores": {},
            "divergence_report": _empty_failed_divergence_report(reason=exc.reason),
            "evaluator_id": None,
            "global_agi_validated": False,
            "meets_patchwork_candidate_criteria": False,
            "package_digest": "",
            "passed": False,
            "reasons": [exc.reason],
            "replication_id": None,
            "schema_version": PATCHWORK_VERIFY_LEVEL4_SCHEMA_VERSION,
            "scorecard_digest": "",
            "verified_at": effective_now,
        }

    scorecard_digest = scorecard.scorecard_digest
    candidate_criteria_met = scorecard.meets_patchwork_candidate_criteria()
    dimension_scores = dict(scorecard.dimension_scores())

    def _fail_report(
        *,
        reasons: Sequence[str],
        bundle_digest: str = "",
        package_digest: str = "",
        computed_package_digest: str = "",
        replication_id: str | None = None,
        evaluator_id: str | None = None,
        divergence_report: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        dedup = list(dict.fromkeys(reasons))
        primary_reason = dedup[0] if dedup else "patchwork_level4_verification_failed"
        return {
            "bundle_digest": bundle_digest,
            "computed_package_digest": computed_package_digest,
            "dimension_scores": dimension_scores,
            "divergence_report": (
                divergence_report
                if divergence_report is not None
                else _empty_failed_divergence_report(
                    reason=primary_reason,
                    replication_id=replication_id,
                )
            ),
            "evaluator_id": evaluator_id,
            "global_agi_validated": False,
            "meets_patchwork_candidate_criteria": candidate_criteria_met,
            "package_digest": package_digest,
            "passed": False,
            "reasons": dedup,
            "replication_id": replication_id,
            "schema_version": PATCHWORK_VERIFY_LEVEL4_SCHEMA_VERSION,
            "scorecard_digest": scorecard_digest,
            "verified_at": effective_now,
        }

    package_path = Path(args.package)
    try:
        raw_bytes = package_path.read_bytes()
    except OSError as exc:
        return _fail_report(reasons=(f"package_read_error:{exc.__class__.__name__}",))

    try:
        package = deserialize_blind_replication_package(raw_bytes)
    except AssurancePreconditionError as exc:
        return _fail_report(reasons=(exc.reason,))

    manifest = build_patchwork_experiment_manifest(scorecard, created_at=package.created_at)

    attestation: BlindReplicationAttestation | None = None
    if args.attestation is not None:
        try:
            att_data = _load_json_object(Path(args.attestation), label="attestation")
            attestation = deserialize_blind_replication_attestation(att_data)
        except AssurancePreconditionError as exc:
            return _fail_report(
                reasons=(exc.reason,),
                bundle_digest=package.bundle_digest,
                package_digest=package.package_digest,
                computed_package_digest=package.compute_digest(),
            )

    try:
        external_registry = _load_key_registry(
            registry_path=Path(args.external_registry) if args.external_registry else None,
            inline_pubkeys=args.external_pubkey or (),
            label="external_registry",
        )
        internal_registry = _load_key_registry(
            registry_path=Path(args.internal_registry) if args.internal_registry else None,
            inline_pubkeys=args.internal_pubkey or (),
            label="internal_registry",
        )
        ref_seed_metrics = (
            _load_seed_metrics_file(Path(args.reference_metrics), label="reference_metrics")
            if args.reference_metrics
            else None
        )
        rep_seed_metrics_override = (
            _load_seed_metrics_file(Path(args.replicated_metrics), label="replicated_metrics")
            if args.replicated_metrics
            else None
        )
    except AssurancePreconditionError as exc:
        return _fail_report(
            reasons=(exc.reason,),
            bundle_digest=package.bundle_digest,
            package_digest=package.package_digest,
            computed_package_digest=package.compute_digest(),
            replication_id=attestation.replication_id if attestation is not None else None,
            evaluator_id=attestation.evaluator.evaluator_id if attestation is not None else None,
        )

    combined_internal_orgs = tuple(
        sorted(
            {
                *(org.strip().lower() for org in DEFAULT_PATCHWORK_INTERNAL_ORGS if org.strip()),
                *(org.strip().lower() for org in (args.internal_org or ()) if org.strip()),
            }
        )
    )

    verifier = OfflineBlindReplicationPackageVerifier()
    pkg_result = verifier.verify_package(
        package,
        attestation=attestation,
        external_key_registry=external_registry,
        internal_key_registry=internal_registry,
        internal_organizations=combined_internal_orgs,
        expected_manifest_digest=manifest.artifact_digest(),
        expected_harness_hash=manifest.code.code_digest,
        coi_zero_certified=bool(args.coi_zero_certified),
        coi_disclosures=args.coi_disclosure or (),
        isolated_environment=bool(args.isolated_environment),
        now=args.now,
    )

    reasons: list[str] = list(pkg_result.reasons)

    if package.bundle_digest.strip().lower() != scorecard_digest:
        reasons.append("patchwork_scorecard_digest_mismatch")

    if attestation is not None:
        if attestation.replicated_bundle_digest.strip().lower() != scorecard_digest:
            reasons.append("attestation_scorecard_digest_mismatch")
        if external_registry is not None:
            level4_att = ExternalLevel4Attestation(
                attestation_id=attestation.replication_id,
                auditor_org=attestation.evaluator.organization,
                level=4,
                key_id=attestation.evaluator.pubkey_hex,
                replicated_scorecard_digest=attestation.replicated_bundle_digest,
                blind_replication_package=package,
                blind_replication_attestation=attestation,
                external_key_registry=external_registry,
                internal_key_registry=internal_registry,
                internal_organizations=combined_internal_orgs,
                coi_zero_certified=bool(args.coi_zero_certified),
                coi_disclosures=tuple(str(item) for item in (args.coi_disclosure or ())),
                isolated_environment=bool(args.isolated_environment),
                verified_at=args.now,
            )
            if not level4_att.is_valid_for(scorecard_digest, verifier=verifier, now=args.now):
                if not reasons:
                    reasons.append("external_level4_attestation_invalid")

    rep_attestation: ReplicationAttestation | None = None
    if attestation is not None:
        if rep_seed_metrics_override is not None:
            effective_rep_seeds: Mapping[int | str, Mapping[str, float]] = rep_seed_metrics_override
        elif ref_seed_metrics is not None:
            effective_rep_seeds = {"default": dict(attestation.replicated_metrics)}
        else:
            effective_rep_seeds = {}
        rep_attestation = ReplicationAttestation(
            replication_id=attestation.replication_id,
            external_evaluator_id=attestation.evaluator.evaluator_id,
            external_credential_id=attestation.evaluator.credential_id,
            external_process_id=attestation.evaluator.process_id,
            replicated_artifact_digest=attestation.replicated_artifact_digest,
            replicated_dependency_root_digest=attestation.replicated_dependency_root_digest,
            replicated_at=attestation.replicated_at,
            independent_external_f6_complete=bool(pkg_result.passed),
            replicated_seed_metrics=effective_rep_seeds,
            replicated_fields={
                "bundle_digest": attestation.replicated_bundle_digest.strip().lower(),
                "schema_version": package.dataset_id.strip(),
                "scorecard_digest": attestation.replicated_bundle_digest.strip().lower(),
            },
        )

    try:
        divergence = reconcile_independent_replication(
            manifest,
            rep_attestation,
            reference_seed_metrics=ref_seed_metrics,
            reference_fields={
                "bundle_digest": scorecard_digest,
                "schema_version": scorecard.schema_version,
                "scorecard_digest": scorecard_digest,
            },
            metric_abs_tolerance=args.metric_tolerance,
            cost_rel_tolerance=args.cost_tolerance,
        )
    except AgiEvalProtocolError as exc:
        return _fail_report(
            reasons=(*reasons, exc.reason),
            bundle_digest=package.bundle_digest,
            package_digest=package.package_digest,
            computed_package_digest=package.compute_digest(),
            replication_id=pkg_result.replication_id,
            evaluator_id=pkg_result.evaluator_id,
        )

    if not divergence.reconciled:
        reasons.append("replication_divergence_detected")
        reasons.extend(divergence.reasons)

    dedup_reasons = list(dict.fromkeys(reasons))
    passed = len(dedup_reasons) == 0 and bool(pkg_result.passed) and bool(divergence.reconciled)
    global_agi_validated = bool(passed and candidate_criteria_met)

    return {
        "bundle_digest": package.bundle_digest,
        "computed_package_digest": pkg_result.computed_package_digest,
        "dimension_scores": dimension_scores,
        "divergence_report": _serialize_divergence_report(divergence),
        "evaluator_id": pkg_result.evaluator_id,
        "global_agi_validated": global_agi_validated,
        "meets_patchwork_candidate_criteria": candidate_criteria_met,
        "package_digest": pkg_result.package_digest,
        "passed": passed,
        "reasons": dedup_reasons,
        "replication_id": pkg_result.replication_id,
        "schema_version": PATCHWORK_VERIFY_LEVEL4_SCHEMA_VERSION,
        "scorecard_digest": scorecard_digest,
        "verified_at": pkg_result.verified_at,
    }


def export_package_from_args(args: argparse.Namespace) -> BlindReplicationPackage:
    """Constrói `BlindReplicationPackage` determinístico a partir dos argumentos do CLI."""
    spec: dict[str, Any] = {}
    if args.demo_fixture:
        scorecard = build_default_patchwork_scorecard_v2()
        spec.update(build_patchwork_replication_package(scorecard).canonical_payload())
    if args.input_spec is not None:
        raw_input_spec = _load_json_object(Path(args.input_spec), label="input_spec")
        unknown = sorted(
            str(key) for key in raw_input_spec.keys() if key not in _INPUT_SPEC_ALLOWED_FIELDS
        )
        if unknown:
            raise AssurancePreconditionError(
                f"F6: campos desconhecidos rejeitados em input_spec: {unknown}",
                reason="unknown_field",
            )
        spec.update(raw_input_spec)

    if "global_agi_validated" in spec:
        raw_global = spec["global_agi_validated"]
        if not isinstance(raw_global, bool) or raw_global is not False:
            raise AssurancePreconditionError(
                "F6: campo 'global_agi_validated' em input_spec deve ser estritamente False.",
                reason="invalid_input_spec_global_agi_validated",
            )
    if "package_version" in spec:
        _require_strict_optional_str(
            spec["package_version"],
            field_name="package_version",
            label="input_spec",
        )

    def _pick_str(cli_val: str | None, key: str) -> str | None:
        spec_val = _require_strict_optional_str(
            spec.get(key),
            field_name=key,
            label="input_spec",
        )
        if cli_val is not None:
            return _require_strict_optional_str(cli_val, field_name=key, label="cli_args")
        return spec_val

    def _pick_list(cli_vals: Sequence[str] | None, key: str) -> list[str]:
        items: list[str] = []
        if key in spec:
            items.extend(
                _require_strict_str_sequence(
                    spec[key],
                    field_name=key,
                    label="input_spec",
                )
            )
        if cli_vals:
            items.extend(
                _require_strict_str_sequence(
                    cli_vals,
                    field_name=key,
                    label="cli_args",
                )
            )
        return items

    if "created_at" in spec:
        spec_created_at = _require_strict_non_neg_int(
            spec["created_at"],
            field_name="created_at",
            label="input_spec",
        )
    else:
        spec_created_at = 0
    created_at = (
        _require_strict_non_neg_int(
            args.created_at,
            field_name="created_at",
            label="cli_args",
        )
        if args.created_at is not None
        else spec_created_at
    )
    return build_blind_replication_package(
        manifest_digest=_pick_str(args.manifest_digest, "manifest_digest"),
        harness_hash=_pick_str(args.harness_hash, "harness_hash"),
        seeds_hash=_pick_str(args.seeds_hash, "seeds_hash"),
        cost_hash=_pick_str(args.cost_hash, "cost_hash"),
        model_hash=_pick_str(args.model_hash, "model_hash"),
        dependency_root_digest=_pick_str(args.dependency_root_digest, "dependency_root_digest"),
        bundle_digest=_pick_str(args.bundle_digest, "bundle_digest") or "",
        experiment_id=_pick_str(args.experiment_id, "experiment_id"),
        dataset_id=_pick_str(args.dataset_id, "dataset_id"),
        internal_organizations=_pick_list(args.internal_org, "internal_organizations"),
        internal_actor_ids=_pick_list(args.internal_actor_id, "internal_actor_ids"),
        internal_credential_ids=_pick_list(args.internal_credential_id, "internal_credential_ids"),
        internal_process_ids=_pick_list(args.internal_process_id, "internal_process_ids"),
        internal_pubkeys=_pick_list(args.internal_pubkey, "internal_pubkeys"),
        created_at=created_at,
    )


def verify_package_from_args(args: argparse.Namespace) -> BlindReplicationPackageVerificationResult:
    """Executa verificação offline fail-closed de `BlindReplicationPackage` via CLI."""
    package_path = Path(args.package)
    try:
        raw_bytes = package_path.read_bytes()
    except OSError as exc:
        return BlindReplicationPackageVerificationResult(
            passed=False,
            package_digest="",
            computed_package_digest="",
            replication_id=None,
            evaluator_id=None,
            reasons=(f"package_read_error:{exc.__class__.__name__}",),
            global_agi_validated=False,
            verified_at=args.now if args.now is not None else 0,
        )

    try:
        package = deserialize_blind_replication_package(raw_bytes)
    except AssurancePreconditionError as exc:
        return BlindReplicationPackageVerificationResult(
            passed=False,
            package_digest="",
            computed_package_digest="",
            replication_id=None,
            evaluator_id=None,
            reasons=(exc.reason,),
            global_agi_validated=False,
            verified_at=args.now if args.now is not None else 0,
        )

    attestation: BlindReplicationAttestation | None = None
    if args.attestation is not None:
        try:
            att_data = _load_json_object(Path(args.attestation), label="attestation")
            attestation = deserialize_blind_replication_attestation(att_data)
        except AssurancePreconditionError as exc:
            return BlindReplicationPackageVerificationResult(
                passed=False,
                package_digest=package.package_digest,
                computed_package_digest=package.compute_digest(),
                replication_id=None,
                evaluator_id=None,
                reasons=(exc.reason,),
                global_agi_validated=False,
                verified_at=args.now if args.now is not None else 0,
            )

    try:
        external_registry = _load_key_registry(
            registry_path=Path(args.external_registry) if args.external_registry else None,
            inline_pubkeys=args.external_pubkey or (),
            label="external_registry",
        )
        internal_registry = _load_key_registry(
            registry_path=Path(args.internal_registry) if args.internal_registry else None,
            inline_pubkeys=args.internal_pubkey or (),
            label="internal_registry",
        )
    except AssurancePreconditionError as exc:
        return BlindReplicationPackageVerificationResult(
            passed=False,
            package_digest=package.package_digest,
            computed_package_digest=package.compute_digest(),
            replication_id=attestation.replication_id if attestation is not None else None,
            evaluator_id=attestation.evaluator.evaluator_id if attestation is not None else None,
            reasons=(exc.reason,),
            global_agi_validated=False,
            verified_at=args.now if args.now is not None else 0,
        )

    verifier = OfflineBlindReplicationPackageVerifier()
    return verifier.verify_package(
        package,
        attestation=attestation,
        external_key_registry=external_registry,
        internal_key_registry=internal_registry,
        internal_organizations=args.internal_org or (),
        expected_manifest_digest=args.expected_manifest_digest,
        expected_harness_hash=args.expected_harness_hash,
        expected_seeds_hash=args.expected_seeds_hash,
        expected_cost_hash=args.expected_cost_hash,
        coi_zero_certified=bool(args.coi_zero_certified),
        coi_disclosures=args.coi_disclosure or (),
        isolated_environment=bool(args.isolated_environment),
        now=args.now,
    )


def build_parser() -> argparse.ArgumentParser:
    """Constrói o parser de argumentos do CLI hermético de replicação cega."""
    parser = argparse.ArgumentParser(
        prog="blind_replication_cli",
        description=(
            "CLI hermético de exportação e verificação offline fail-closed de "
            "BlindReplicationPackage (Fase F6)."
        ),
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    export_parser = subparsers.add_parser(
        "export",
        help="Exporta um BlindReplicationPackage determinístico em JSON canônico.",
    )
    export_parser.add_argument(
        "--output",
        type=str,
        default=None,
        help="Caminho de saída do pacote JSON (omite para imprimir o pacote em stdout).",
    )
    export_parser.add_argument(
        "--input-spec",
        type=str,
        default=None,
        help="Arquivo JSON de especificação com digests e metadados do experimento.",
    )
    export_parser.add_argument(
        "--demo-fixture",
        action="store_true",
        help="Usa fixture determinística autocontida para validação local do CLI.",
    )
    export_parser.add_argument("--manifest-digest", type=str, default=None)
    export_parser.add_argument("--harness-hash", type=str, default=None)
    export_parser.add_argument("--seeds-hash", type=str, default=None)
    export_parser.add_argument("--cost-hash", type=str, default=None)
    export_parser.add_argument("--model-hash", type=str, default=None)
    export_parser.add_argument("--dependency-root-digest", type=str, default=None)
    export_parser.add_argument("--bundle-digest", type=str, default=None)
    export_parser.add_argument("--experiment-id", type=str, default=None)
    export_parser.add_argument("--dataset-id", type=str, default=None)
    export_parser.add_argument("--internal-org", action="append", default=[])
    export_parser.add_argument("--internal-actor-id", action="append", default=[])
    export_parser.add_argument("--internal-credential-id", action="append", default=[])
    export_parser.add_argument("--internal-process-id", action="append", default=[])
    export_parser.add_argument("--internal-pubkey", action="append", default=[])
    export_parser.add_argument("--created-at", type=int, default=None)

    verify_parser = subparsers.add_parser(
        "verify",
        help="Verifica offline um BlindReplicationPackage e atestação Ed25519 externa.",
    )
    verify_parser.add_argument(
        "--package",
        type=str,
        required=True,
        help="Caminho do arquivo JSON do BlindReplicationPackage exportado.",
    )
    verify_parser.add_argument(
        "--attestation",
        type=str,
        default=None,
        help="Caminho do arquivo JSON da BlindReplicationAttestation assinada em Ed25519.",
    )
    verify_parser.add_argument(
        "--external-registry",
        type=str,
        default=None,
        help="Arquivo JSON com registro de chaves públicas externas confiáveis.",
    )
    verify_parser.add_argument(
        "--external-pubkey",
        action="append",
        default=[],
        help="Chave pública Ed25519 externa confiável (64 hex, repetível).",
    )
    verify_parser.add_argument(
        "--internal-registry",
        type=str,
        default=None,
        help="Arquivo JSON com registro de chaves públicas internas (isolamento de TCB).",
    )
    verify_parser.add_argument(
        "--internal-pubkey",
        action="append",
        default=[],
        help="Chave pública Ed25519 interna proibida na replicação externa (repetível).",
    )
    verify_parser.add_argument(
        "--internal-org",
        action="append",
        default=[],
        help="Organização interna proibida por conflito de interesse (COI, repetível).",
    )
    verify_parser.add_argument("--expected-manifest-digest", type=str, default=None)
    verify_parser.add_argument("--expected-harness-hash", type=str, default=None)
    verify_parser.add_argument("--expected-seeds-hash", type=str, default=None)
    verify_parser.add_argument("--expected-cost-hash", type=str, default=None)
    verify_parser.add_argument(
        "--coi-zero-certified",
        action="store_true",
        help="Declara certificação formal de COI zerado do replicador externo.",
    )
    verify_parser.add_argument(
        "--coi-disclosure",
        action="append",
        default=[],
        help="Divulgação de conflito de interesse (qualquer entrada bloqueia em modo fail-closed).",
    )
    verify_parser.add_argument(
        "--isolated-environment",
        action="store_true",
        help="Confirma execução em ambiente isolado para a replicação cega.",
    )
    verify_parser.add_argument(
        "--now",
        type=int,
        default=None,
        help="Timestamp Unix determinístico para validação da janela temporal.",
    )

    export_patchwork_parser = subparsers.add_parser(
        "export-patchwork",
        help=(
            "Exporta um BlindReplicationPackage determinístico ancorado no "
            "PatchworkScorecardV2.scorecard_digest do repositório."
        ),
    )
    export_patchwork_parser.add_argument(
        "--repo-root",
        type=str,
        default=None,
        help="Raiz do repositório para verificação executável das evidências do PatchworkScorecardV2.",
    )
    export_patchwork_parser.add_argument(
        "--output",
        type=str,
        default=None,
        help="Caminho de saída do pacote JSON (omite para imprimir o pacote em stdout).",
    )
    export_patchwork_parser.add_argument(
        "--execution-receipts",
        type=str,
        default=None,
        help="Arquivo JSON opcional contendo lista de ExecutionEvidenceReceipt verificáveis.",
    )
    export_patchwork_parser.add_argument(
        "--receipts-manifest",
        type=str,
        default=None,
        help=(
            "Arquivo JSON opcional contendo PatchworkEvidenceManifest F0.1 verificável "
            "(recibos SHA-256 e bundles AACA)."
        ),
    )
    export_patchwork_parser.add_argument(
        "--aaca-bundles",
        type=str,
        default=None,
        help="Arquivo JSON opcional mapeando item_id AACA -> {bundle, key_registry} verificáveis.",
    )
    export_patchwork_parser.add_argument("--created-at", type=int, default=None)
    export_patchwork_parser.add_argument("--internal-org", action="append", default=[])
    export_patchwork_parser.add_argument("--internal-actor-id", action="append", default=[])
    export_patchwork_parser.add_argument("--internal-credential-id", action="append", default=[])
    export_patchwork_parser.add_argument("--internal-process-id", action="append", default=[])
    export_patchwork_parser.add_argument("--internal-pubkey", action="append", default=[])

    verify_patchwork_parser = subparsers.add_parser(
        "verify-patchwork-level4",
        help=(
            "Verifica offline (fail-closed) um pacote Patchwork nível 4, validando "
            "scorecard_digest, COI=0, assinatura Ed25519 externa e ReplicationDivergenceReport."
        ),
    )
    verify_patchwork_parser.add_argument(
        "--package",
        type=str,
        required=True,
        help="Caminho do arquivo JSON do BlindReplicationPackage exportado via export-patchwork.",
    )
    verify_patchwork_parser.add_argument(
        "--repo-root",
        type=str,
        default=None,
        help="Raiz do repositório para reconstrução e verificação do PatchworkScorecardV2.",
    )
    verify_patchwork_parser.add_argument(
        "--execution-receipts",
        type=str,
        default=None,
        help="Arquivo JSON opcional contendo lista de ExecutionEvidenceReceipt verificáveis.",
    )
    verify_patchwork_parser.add_argument(
        "--receipts-manifest",
        type=str,
        default=None,
        help=(
            "Arquivo JSON opcional contendo PatchworkEvidenceManifest F0.1 verificável "
            "(recibos SHA-256 e bundles AACA)."
        ),
    )
    verify_patchwork_parser.add_argument(
        "--aaca-bundles",
        type=str,
        default=None,
        help="Arquivo JSON opcional mapeando item_id AACA -> {bundle, key_registry} verificáveis.",
    )
    verify_patchwork_parser.add_argument(
        "--attestation",
        type=str,
        default=None,
        help="Caminho do arquivo JSON da BlindReplicationAttestation assinada em Ed25519.",
    )
    verify_patchwork_parser.add_argument(
        "--external-registry",
        type=str,
        default=None,
        help="Arquivo JSON com registro de chaves públicas externas confiáveis.",
    )
    verify_patchwork_parser.add_argument(
        "--external-pubkey",
        action="append",
        default=[],
        help="Chave pública Ed25519 externa confiável (64 hex, repetível).",
    )
    verify_patchwork_parser.add_argument(
        "--internal-registry",
        type=str,
        default=None,
        help="Arquivo JSON com registro de chaves públicas internas (isolamento de TCB).",
    )
    verify_patchwork_parser.add_argument(
        "--internal-pubkey",
        action="append",
        default=[],
        help="Chave pública Ed25519 interna proibida na replicação externa (repetível).",
    )
    verify_patchwork_parser.add_argument(
        "--internal-org",
        action="append",
        default=[],
        help="Organização interna proibida por conflito de interesse (COI, repetível).",
    )
    verify_patchwork_parser.add_argument(
        "--reference-metrics",
        type=str,
        default=None,
        help="Arquivo JSON com métricas de referência por seed (ou mapa plano) para ReplicationDivergenceReport.",
    )
    verify_patchwork_parser.add_argument(
        "--replicated-metrics",
        type=str,
        default=None,
        help="Arquivo JSON com métricas replicadas por seed (ou mapa plano) para ReplicationDivergenceReport.",
    )
    verify_patchwork_parser.add_argument(
        "--metric-tolerance",
        type=float,
        default=1e-6,
        help="Tolerância absoluta máxima por métrica no ReplicationDivergenceReport.",
    )
    verify_patchwork_parser.add_argument(
        "--cost-tolerance",
        type=float,
        default=0.25,
        help="Tolerância relativa máxima de custo computacional no ReplicationDivergenceReport.",
    )
    verify_patchwork_parser.add_argument(
        "--coi-zero-certified",
        action="store_true",
        help="Declara certificação formal de COI zerado do replicador externo.",
    )
    verify_patchwork_parser.add_argument(
        "--coi-disclosure",
        action="append",
        default=[],
        help="Divulgação de conflito de interesse (qualquer entrada bloqueia em modo fail-closed).",
    )
    verify_patchwork_parser.add_argument(
        "--isolated-environment",
        action="store_true",
        help="Confirma execução em ambiente isolado para a replicação cega.",
    )
    verify_patchwork_parser.add_argument(
        "--now",
        type=int,
        default=None,
        help="Timestamp Unix determinístico para validação da janela temporal.",
    )

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Ponto de entrada do CLI hermético de replicação cega externa."""
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "export":
        try:
            package = export_package_from_args(args)
        except AssurancePreconditionError as exc:
            error_payload = {
                "exported": False,
                "global_agi_validated": False,
                "reason": exc.reason,
                "detail": str(exc),
            }
            print(json.dumps(error_payload, sort_keys=True, indent=2, ensure_ascii=False))
            return 1
        payload_bytes = serialize_blind_replication_package(package)
        if args.output is not None:
            out_path = Path(args.output)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_bytes(payload_bytes)
            summary = {
                "exported": True,
                "global_agi_validated": False,
                "output": str(out_path),
                "package_digest": package.package_digest,
                "package_version": package.package_version,
            }
            print(json.dumps(summary, sort_keys=True, indent=2, ensure_ascii=False))
        else:
            sys.stdout.write(payload_bytes.decode("utf-8"))
        return 0

    if args.command == "verify":
        result = verify_package_from_args(args)
        report = {
            "computed_package_digest": result.computed_package_digest,
            "evaluator_id": result.evaluator_id,
            "global_agi_validated": result.global_agi_validated,
            "package_digest": result.package_digest,
            "passed": result.passed,
            "reasons": list(result.reasons),
            "replication_id": result.replication_id,
            "verified_at": result.verified_at,
        }
        print(json.dumps(report, sort_keys=True, indent=2, ensure_ascii=False))
        return 0 if result.passed else 1

    if args.command == "export-patchwork":
        try:
            package, scorecard, receipts = export_patchwork_package_from_args(args)
        except (AssurancePreconditionError, PatchworkAuditError) as exc:
            error_payload = {
                "bundle_digest": "",
                "detail": str(exc),
                "exported": False,
                "global_agi_validated": False,
                "reason": exc.reason,
                "schema_version": PATCHWORK_EXPORT_SCHEMA_VERSION,
                "scorecard_digest": "",
            }
            print(json.dumps(error_payload, sort_keys=True, indent=2, ensure_ascii=False))
            return 1
        payload_bytes = serialize_blind_replication_package(package)
        if args.output is not None:
            out_path = Path(args.output)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_bytes(payload_bytes)
            summary = {
                "bundle_digest": package.bundle_digest,
                "dimension_scores": dict(scorecard.dimension_scores()),
                "execution_receipt_digests": [r.receipt_digest for r in receipts],
                "exported": True,
                "global_agi_validated": False,
                "meets_patchwork_candidate_criteria": scorecard.meets_patchwork_candidate_criteria(),
                "output": str(out_path),
                "package_digest": package.package_digest,
                "package_version": package.package_version,
                "schema_version": PATCHWORK_EXPORT_SCHEMA_VERSION,
                "scorecard_digest": scorecard.scorecard_digest,
            }
            print(json.dumps(summary, sort_keys=True, indent=2, ensure_ascii=False))
        else:
            sys.stdout.write(payload_bytes.decode("utf-8"))
        return 0

    if args.command == "verify-patchwork-level4":
        report = verify_patchwork_level4_from_args(args)
        print(json.dumps(report, sort_keys=True, indent=2, ensure_ascii=False))
        return 0 if report["passed"] else 1

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
