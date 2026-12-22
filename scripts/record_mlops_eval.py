#!/usr/bin/env python3
"""Contrato CLI de ingestão MLOps pós-avaliação (`scripts/record_mlops_eval.py`).

Consome o `EvaluationReceipt` JSON produzido pelo `arkhe_runtime.eval_runner`,
registra a execução via `MlflowOrLocalTracker` e aplica o portão fail-closed
`evaluate_drift_envelope` sobre o `DriftEnvelope` configurado (`INV-ARKHE-MLOPS-01`).

Códigos de saída canônicos:
- `0` (`EXIT_OK`): recibo ingerido e veredito `DriftVerdictStatus.PASS`.
- `2` (`EXIT_DRIFT_REJECTED`): recibo ingerido e rejeitado fail-closed por `DriftEnvelope`.
- `1` (`EXIT_CONTRACT_ERROR`): erro de entrada, JSON inválido, adulteração ou violação de contrato.
"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
ARKHE_RUNTIME_DIR = REPO_ROOT / "cognition" / "arkhe-runtime"
if str(ARKHE_RUNTIME_DIR) not in sys.path:
    sys.path.insert(0, str(ARKHE_RUNTIME_DIR))

from arkhe_runtime.eval_receipt import EvaluationReceipt  # noqa: E402
from arkhe_runtime.mlops_tracking import (  # noqa: E402
    DriftCheckVerdict,
    DriftEnvelope,
    EvalRunRecord,
)

CLI_CONTRACT_VERSION = "arkhe.mlops.record-eval-cli.v1"
DEFAULT_EXPERIMENT_NAME = "arkhe-post-eval"
DEFAULT_MODEL_ID = "arkhe-runtime-checkpoint"

EXIT_OK = 0
EXIT_CONTRACT_ERROR = 1
EXIT_DRIFT_REJECTED = 2


def build_parser() -> argparse.ArgumentParser:
    """Constrói o parser CLI canônico (`--receipt`, `--envelope`, `--ledger`)."""
    parser = argparse.ArgumentParser(
        prog="record_mlops_eval.py",
        description=(
            "Ingere um EvaluationReceipt JSON produzido pelo eval_runner no "
            "MlflowOrLocalTracker e aplica o portão fail-closed de DriftEnvelope."
        ),
    )
    parser.add_argument(
        "--receipt",
        required=True,
        type=Path,
        help="Caminho do JSON de EvaluationReceipt (bruto ou wrapper do eval_runner).",
    )
    parser.add_argument(
        "--envelope",
        required=True,
        type=Path,
        help="Caminho do JSON de configuração do DriftEnvelope.",
    )
    parser.add_argument(
        "--ledger",
        required=True,
        type=Path,
        help="Caminho do ledger local JSONL (ou diretório) usado pelo MlflowOrLocalTracker.",
    )
    parser.add_argument(
        "--experiment-name",
        default=DEFAULT_EXPERIMENT_NAME,
        help=f"Nome do experimento MLOps (padrão: {DEFAULT_EXPERIMENT_NAME}).",
    )
    parser.add_argument(
        "--model-id",
        default=None,
        help="Identificador imutável do modelo avaliado.",
    )
    parser.add_argument(
        "--model-version",
        default=None,
        help="Versão imutável do modelo (aliases mutáveis como latest/prod são proibidos).",
    )
    parser.add_argument(
        "--commit-sha",
        default=None,
        help="Commit SHA (40 ou 64 hex) associado à execução de avaliação.",
    )
    parser.add_argument(
        "--dvc-config",
        type=Path,
        default=None,
        help="Caminho opcional de `.dvc/config` para vincular `dvc_manifest_sha256`.",
    )
    parser.add_argument(
        "--metrics-json",
        type=Path,
        default=None,
        help="Arquivo JSON opcional com métricas de serving/drift (ex.: latency_p99_ms, embedding_drift_psi).",
    )
    parser.add_argument(
        "--metric",
        action="append",
        default=[],
        metavar="CHAVE=VALOR",
        help="Sobrescrita/adição numérica de métrica no formato CHAVE=VALOR (repetível).",
    )
    parser.add_argument(
        "--trusted-pubkey",
        action="append",
        default=[],
        metavar="HEX64",
        help="Chave pública Ed25519 (64 hex) confiável para verificação criptográfica do recibo.",
    )
    parser.add_argument(
        "--verdict-out",
        type=Path,
        default=None,
        help="Caminho opcional de saída para persistir o DriftCheckVerdict canônico em JSON.",
    )
    parser.add_argument(
        "--tracking-uri",
        default=None,
        help="URI opcional do servidor MLflow (sobrepõe MLFLOW_TRACKING_URI).",
    )
    parser.add_argument(
        "--require-mlflow",
        action="store_true",
        help="Exige MLflow configurado e disponível em modo fail-closed.",
    )
    return parser


def load_drift_envelope(envelope_path: Path) -> DriftEnvelope:
    """Carrega e valida um `DriftEnvelope` JSON em modo fail-closed."""
    raise NotImplementedError("Contrato CLI declarado; implementação pendente no Commit 2.")


def build_eval_run_record_from_receipt(
    receipt: EvaluationReceipt,
    *,
    commit_sha: str,
    experiment_name: str = DEFAULT_EXPERIMENT_NAME,
    model_id: str = DEFAULT_MODEL_ID,
    model_version: str | None = None,
    extra_metrics: Mapping[str, float] | None = None,
    dvc_config_path: Path | None = None,
) -> EvalRunRecord:
    """Converte `EvaluationReceipt` verificado em `EvalRunRecord` canônico."""
    raise NotImplementedError("Contrato CLI declarado; implementação pendente no Commit 2.")


def ingest_eval_receipt(
    *,
    receipt_path: Path,
    envelope_path: Path,
    ledger_path: Path,
    experiment_name: str = DEFAULT_EXPERIMENT_NAME,
    model_id: str | None = None,
    model_version: str | None = None,
    commit_sha: str | None = None,
    dvc_config_path: Path | None = None,
    metrics_json_path: Path | None = None,
    metric_overrides: Sequence[str] = (),
    trusted_pubkeys: Sequence[str] = (),
    verdict_out_path: Path | None = None,
    tracking_uri: str | None = None,
    require_mlflow: bool = False,
    checked_at: int | None = None,
) -> tuple[str, DriftCheckVerdict]:
    """Executa ingestão pós-eval no `MlflowOrLocalTracker` e avaliação via `evaluate_drift_envelope`."""
    raise NotImplementedError("Contrato CLI declarado; implementação pendente no Commit 2.")


def main(argv: Sequence[str] | None = None) -> int:
    """Ponto de entrada CLI do contrato `record_mlops_eval.py`."""
    args = build_parser().parse_args(argv)
    try:
        ingest_eval_receipt(
            receipt_path=args.receipt,
            envelope_path=args.envelope,
            ledger_path=args.ledger,
            experiment_name=args.experiment_name,
            model_id=args.model_id,
            model_version=args.model_version,
            commit_sha=args.commit_sha,
            dvc_config_path=args.dvc_config,
            metrics_json_path=args.metrics_json,
            metric_overrides=args.metric,
            trusted_pubkeys=args.trusted_pubkey,
            verdict_out_path=args.verdict_out,
            tracking_uri=args.tracking_uri,
            require_mlflow=args.require_mlflow,
        )
    except NotImplementedError as exc:
        sys.stderr.write(f"FAIL_CLOSED: {exc}\n")
        return EXIT_CONTRACT_ERROR
    return EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())
