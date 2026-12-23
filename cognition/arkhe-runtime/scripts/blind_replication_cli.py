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
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

ARKHE_RUNTIME_ROOT = Path(__file__).resolve().parents[1]
if str(ARKHE_RUNTIME_ROOT) not in sys.path:
    sys.path.insert(0, str(ARKHE_RUNTIME_ROOT))

from arkhe_runtime.eval_receipt import EvaluatorKeyRegistry  # noqa: E402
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


def _sha256_label(label: str) -> str:
    return hashlib.sha256(label.encode("utf-8")).hexdigest()


def _load_json_object(path: Path, *, label: str) -> dict[str, Any]:
    try:
        raw = path.read_text(encoding="utf-8")
        parsed = json.loads(raw)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise AssurancePreconditionError(
            f"F6: falha ao ler {label} em '{path}': {exc}",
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
    trusted: set[str] = {k.strip().lower() for k in inline_pubkeys if k.strip()}
    revoked: set[str] = set()
    if registry_path is not None:
        data = _load_json_object(registry_path, label=label)
        raw_trusted = data.get("trusted_pubkeys", ())
        raw_revoked = data.get("revoked_pubkeys", ())
        if not isinstance(raw_trusted, Sequence) or isinstance(raw_trusted, (str, bytes)):
            raise AssurancePreconditionError(
                f"F6: 'trusted_pubkeys' inválido em {label}.",
                reason=f"invalid_{label}_trusted_pubkeys",
            )
        if not isinstance(raw_revoked, Sequence) or isinstance(raw_revoked, (str, bytes)):
            raise AssurancePreconditionError(
                f"F6: 'revoked_pubkeys' inválido em {label}.",
                reason=f"invalid_{label}_revoked_pubkeys",
            )
        trusted.update(str(k).strip().lower() for k in raw_trusted if str(k).strip())
        revoked.update(str(k).strip().lower() for k in raw_revoked if str(k).strip())
    if not trusted and not revoked:
        return None
    return EvaluatorKeyRegistry(
        trusted_pubkeys=frozenset(trusted),
        revoked_pubkeys=frozenset(revoked),
    )


def _build_demo_spec() -> dict[str, Any]:
    return {
        "bundle_digest": _sha256_label("arkhe:blind-replication:demo:bundle:v1"),
        "cost_hash": _sha256_label("arkhe:blind-replication:demo:cost:v1"),
        "created_at": 1_760_200_000,
        "dataset_id": "arkhe-blind-replication-demo-v1",
        "dependency_root_digest": _sha256_label("arkhe:blind-replication:demo:dep-root:v1"),
        "experiment_id": "exp-blind-replication-demo-001",
        "harness_hash": _sha256_label("arkhe:blind-replication:demo:harness:v1"),
        "internal_organizations": ["arkhe internal research"],
        "manifest_digest": _sha256_label("arkhe:blind-replication:demo:manifest:v1"),
        "model_hash": _sha256_label("arkhe:blind-replication:demo:model:v1"),
        "seeds_hash": _sha256_label("arkhe:blind-replication:demo:seeds:v1"),
    }


def export_package_from_args(args: argparse.Namespace) -> BlindReplicationPackage:
    """Constrói `BlindReplicationPackage` determinístico a partir dos argumentos do CLI."""
    spec: dict[str, Any] = {}
    if args.demo_fixture:
        spec.update(_build_demo_spec())
    if args.input_spec is not None:
        spec.update(_load_json_object(Path(args.input_spec), label="input_spec"))

    def _pick_str(cli_val: str | None, key: str) -> str | None:
        if cli_val is not None:
            return cli_val
        raw = spec.get(key)
        return str(raw) if raw is not None else None

    def _pick_list(cli_vals: Sequence[str] | None, key: str) -> list[str]:
        items: list[str] = []
        raw = spec.get(key, ())
        if isinstance(raw, Sequence) and not isinstance(raw, (str, bytes)):
            items.extend(str(item) for item in raw if str(item).strip())
        if cli_vals:
            items.extend(str(item) for item in cli_vals if str(item).strip())
        return items

    created_at = args.created_at if args.created_at is not None else int(spec.get("created_at", 0))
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
        raise NotImplementedError("export-patchwork contract stub (aguardando Commit 2)")

    if args.command == "verify-patchwork-level4":
        raise NotImplementedError("verify-patchwork-level4 contract stub (aguardando Commit 2)")

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
