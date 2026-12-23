#!/usr/bin/env python3
"""Verificador reproduzível unificado do contrato Softspace² (`SS-I19`).

Consolida em um relatório JSON canônico e determinístico:
1. Avaliação fail-closed de congelamento da Phase 0 (`Phase0FreezeEvaluator`,
   25/25 ODs `FROZEN`);
2. Metadados de assinatura de manifesto via `scripts/source_manifest.py --emit-metadata`
   (`SS-I18`, rótulo `CLASSICAL_ED25519`);
3. Digests SHA-256 e verificação estrutural de
   `formal/spec/Softspace2KvLifecycle.{tla,cfg}` e
   `evidence/arkhe-wormgraph/src/akg_mmr.rs`;
4. Execução da suíte `cognition/arkhe-runtime/tests/test_softspace2_*.py`;
5. Artefato de governança compatível com `M7GovernanceGate.evaluate_claim()`,
   mantendo o estágio local em `TESTED`/`VERIFIED` e exigindo run independente
   verde de TLC/Kani para promoção a `INDEPENDENTLY_REPRODUCED`.
"""

from __future__ import annotations

import sys
from collections.abc import Mapping
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]

SCHEMA_VERSION = "arkhe.softspace2.contract-verification.v1"
INVARIANT_ID = "SS-I19"
REQUIRED_PHASE0_DECISIONS = 25

FORMAL_TLA_REL_PATH = "formal/spec/Softspace2KvLifecycle.tla"
FORMAL_CFG_REL_PATH = "formal/spec/Softspace2KvLifecycle.cfg"
KANI_MMR_REL_PATH = "evidence/arkhe-wormgraph/src/akg_mmr.rs"
FORMAL_ARTIFACT_REL_PATHS: tuple[str, ...] = (
    FORMAL_TLA_REL_PATH,
    FORMAL_CFG_REL_PATH,
    KANI_MMR_REL_PATH,
)

REQUIRED_TLA_SYMBOLS: tuple[str, ...] = (
    "AllocateHot",
    "PageOutToWarm",
    "PromoteToHot",
    "EvictBlock",
    "ZeroizeEvictedBlock",
    "SwitchTenant",
    "DecimalBudgetInvariant",
    "TenantEpochIsolation",
    "NoCrossTenantLeakage",
    "ZeroizedCleanInvariant",
)

REQUIRED_CFG_INVARIANTS: tuple[str, ...] = (
    "INVARIANT DecimalBudgetInvariant",
    "INVARIANT TenantEpochIsolation",
    "INVARIANT NoCrossTenantLeakage",
    "INVARIANT ZeroizedCleanInvariant",
)

REQUIRED_KANI_TOKENS: tuple[str, ...] = (
    "#[kani::proof]",
    "fn retraction_event_preserves_mmr_leaf_prefix_and_increments_len()",
    "len_before + 1",
)

REQUIRED_TOP_LEVEL_KEYS: tuple[str, ...] = (
    "schema_version",
    "invariant",
    "contract_id",
    "phase0",
    "source_manifest",
    "formal_artifacts",
    "test_suite",
    "m7_governance",
    "bundle_sha256",
)

CONTRACT_OUTPUT_SCHEMA: dict[str, Any] = {
    "schema_version": SCHEMA_VERSION,
    "invariant": INVARIANT_ID,
    "required_top_level_keys": list(REQUIRED_TOP_LEVEL_KEYS),
    "sections": {
        "phase0": [
            "contract_id",
            "contract_version",
            "contract_path",
            "contract_status",
            "promotion_allowed",
            "closed_count",
            "open_count",
            "missing_count",
            "total_decisions",
            "blocking_reasons",
            "freeze_manifest_sha256",
        ],
        "source_manifest": [
            "command",
            "manifest_root",
            "manifest_path",
            "manifest_identity_verified",
            "cli_returncode",
            "cli_error",
            "metadata",
            "signature_label_valid",
            "is_pqc",
            "label_reasons",
        ],
        "formal_artifacts": [
            "files",
            "formal_proof_bundle_sha256",
            "combined_sha256",
            "tla_invariants_present",
            "kani_harness_present",
            "missing_requirements",
        ],
        "test_suite": [
            "command",
            "files",
            "returncode",
            "passed",
            "passed_count",
            "failed_count",
            "skipped_count",
            "errors_count",
        ],
        "m7_governance": [
            "claimed_state",
            "effective_state",
            "allowed",
            "demoted",
            "independent_reproduction_eligible",
            "independent_reproduction_blocked_reason",
            "artifacts",
            "gate_decision",
        ],
    },
}


def build_contract_verification_bundle(
    *,
    repo_root: Path = ROOT,
    contract_path: Path | None = None,
    manifest_root: Path | None = None,
    independent_run_path: Path | None = None,
) -> dict[str, Any]:
    """Executa e consolida o relatório determinístico do contrato Softspace² (`SS-I19`)."""
    del repo_root, contract_path, manifest_root, independent_run_path
    raise NotImplementedError(
        "FAIL_CLOSED: implementação da coleta determinística SS-I19 pendente (Commit 2)."
    )


def build_m7_artifacts_from_bundle(bundle: Mapping[str, Any]) -> dict[Any, Any]:
    """Reconstrói o mapa `EvidenceState -> EvidenceArtifact` a partir do relatório JSON."""
    del bundle
    raise NotImplementedError(
        "FAIL_CLOSED: reconstrução de artefatos M7 a partir do relatório pendente (Commit 2)."
    )


def main(argv: list[str] | None = None) -> int:
    """Ponto de entrada CLI do verificador `SS-I19` (`--json` / `--strict`)."""
    del argv
    sys.stderr.write(
        "FAIL_CLOSED: CLI verify_softspace2_contract.py ainda não implementado (Commit 2).\n"
    )
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
