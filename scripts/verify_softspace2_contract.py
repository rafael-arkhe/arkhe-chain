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

Contrato de canonicalização (`F0-I03`): todo hash estruturado do bundle `SS-I19`
obedece estritamente à disciplina `UTF-8 -> NFC -> RFC 8785 JCS`, rejeitando em
modo fail-closed valores não finitos (`NaN`/`Inf`) e colisões de chave após NFC.

Pré-requisitos Python obrigatórios (fail-closed):
- `cryptography`: exigido por `cognition/arkhe-runtime/arkhe_runtime/episodic_memory.py`
  (`PiiMaskVault` / `AESGCM`);
- `numpy`: exigido por `cognition/arkhe-runtime/arkhe_runtime/orchestrator.py`, importado
  por `test_belief_state_retraction_tombstone_blocks_stale_premise_and_preserves_mmr`
  em `cognition/arkhe-runtime/tests/test_softspace2_persistence_continuity.py`
  (instale via `cognition/arkhe-runtime/pyproject.toml` ou `formal/requirements-proofs.lock`).
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tomllib
from collections.abc import Mapping
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
_SCRIPTS_DIR = str(Path(__file__).resolve().parent)
if _SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, _SCRIPTS_DIR)

from verify_federation_contract import loads_strict_json_object  # noqa: E402

SCHEMA_VERSION = "arkhe.softspace2.contract-verification.v1"
INVARIANT_ID = "SS-I19"
REQUIRED_PHASE0_DECISIONS = 25
REQUIRED_PYTHON_PREREQUISITES: tuple[str, ...] = ("cryptography", "numpy")

SOFTSPACE2_MANIFEST_SCOPE = "softspace2"
SOFTSPACE2_MANIFEST_REL_PATH = "docs/contracts/SOFTSPACE2-MANIFEST.sha256"
SOFTSPACE2_SCOPED_FILES: tuple[str, ...] = (
    "cognition/arkhe-runtime/arkhe_runtime/episodic_memory.py",
    "cognition/arkhe-runtime/arkhe_runtime/softspace2_governance.py",
    "cognition/arkhe-runtime/arkhe_runtime/softspace2_kv_lifecycle.py",
    "cognition/arkhe-runtime/arkhe_runtime/softspace2_phase0.py",
    "docs/contracts/SOFTSPACE2-CORE-CONTRACT.md",
    "evidence/arkhe-wormgraph/src/akg_mmr.rs",
    "formal/spec/Softspace2KvLifecycle.cfg",
    "formal/spec/Softspace2KvLifecycle.tla",
    "scripts/source_manifest.py",
    "scripts/verify_softspace2_contract.py",
)

ARCHITECTURE_REGISTRY_REL_PATH = "architecture-registry.toml"
SOFTSPACE2_CORE_CONTRACT_REL_PATH = "docs/contracts/SOFTSPACE2-CORE-CONTRACT.md"
SOFTSPACE2_REGISTRY_OWNER_REPO = "rafael-arkhe/arkhe-chain"
SOFTSPACE2_REGISTRY_CANONICAL_PATH = "cognition/arkhe-runtime/arkhe_runtime"
SOFTSPACE2_REGISTRY_REQUIRED_MODULES: tuple[str, ...] = (
    "softspace2_phase0.py",
    "softspace2_kv_lifecycle.py",
    "softspace2_governance.py",
)
SOFTSPACE2_REGISTRY_EVALUATOR_MODULE = "cognition/arkhe-runtime/arkhe_runtime/softspace2_phase0.py"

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
            "architecture_registry",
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
            "required_prerequisites",
            "missing_prerequisites",
            "prerequisite_error",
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

_LOCAL_INDEPENDENT_BLOCK_REASON = (
    "Execução local mantém o estágio em TESTED/VERIFIED; promoção a "
    "INDEPENDENTLY_REPRODUCED exige evidência verde independente de TLC e Kani "
    "(após normalização do billing do GitHub Actions)."
)

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_PASSED_RE = re.compile(r"(\d+)\s+passed")
_FAILED_RE = re.compile(r"(\d+)\s+failed")
_SKIPPED_RE = re.compile(r"(\d+)\s+skipped")
_ERRORS_RE = re.compile(r"(\d+)\s+errors?")


def _ensure_repo_import_paths(repo_root: Path) -> None:
    for candidate in (
        str(repo_root / "cognition" / "arkhe-runtime"),
        str(repo_root / "scripts"),
    ):
        if candidate not in sys.path:
            sys.path.insert(0, candidate)


def _canonical_json_bytes(payload: Mapping[str, Any]) -> bytes:
    """Serializa payload em bytes UTF-8 canônicos sob `UTF-8 -> NFC -> RFC 8785 JCS` (`F0-I03`)."""
    _ensure_repo_import_paths(ROOT)
    from arkhe_runtime.experiment_contract import jcs_canonical_bytes

    return jcs_canonical_bytes(payload)


def _canonical_sha256(payload: Mapping[str, Any]) -> str:
    """Computa SHA-256 canônico sob `UTF-8 -> NFC -> RFC 8785 JCS` (`F0-I03`)."""
    _ensure_repo_import_paths(ROOT)
    from arkhe_runtime.experiment_contract import sha256_jcs_canonical

    return sha256_jcs_canonical(payload)


def _rel_posix(path: Path, repo_root: Path) -> str:
    resolved = path.resolve()
    root_resolved = repo_root.resolve()
    try:
        rel = resolved.relative_to(root_resolved).as_posix()
        return rel if rel else "."
    except ValueError:
        return resolved.name


def _collect_phase0(repo_root: Path, contract_path: Path | None) -> dict[str, Any]:
    from arkhe_runtime.softspace2_phase0 import (
        Phase0FreezeEvaluator,
        default_contract_path,
        load_phase0_contract_decisions,
    )

    resolved_contract = default_contract_path() if contract_path is None else contract_path
    decisions = load_phase0_contract_decisions(resolved_contract)
    evaluation = Phase0FreezeEvaluator().evaluate(decisions)
    return {
        "contract_id": evaluation.contract_id,
        "contract_version": evaluation.contract_version,
        "contract_path": _rel_posix(resolved_contract, repo_root),
        "contract_status": evaluation.contract_status.value,
        "promotion_allowed": evaluation.promotion_allowed,
        "closed_count": len(evaluation.closed_decisions),
        "open_count": len(evaluation.open_decisions),
        "missing_count": len(evaluation.missing_decisions),
        "total_decisions": REQUIRED_PHASE0_DECISIONS,
        "blocking_reasons": list(evaluation.blocking_reasons),
        "freeze_manifest_sha256": evaluation.freeze_manifest_sha256,
    }


def _verify_architecture_registry_softspace2_sections(repo_root: Path) -> dict[str, Any]:
    """Valida fail-closed apenas as seções Softspace² em `architecture-registry.toml`.

    Verifica:
    1. `[reserved_python_modules.softspace2_core_contract]` lista os módulos canônicos
       Softspace² sob `cognition/arkhe-runtime/arkhe_runtime`;
    2. `[normative_contracts.SOFTSPACE2-CORE-CONTRACT]` declara o caminho canônico,
       o avaliador, `open_decisions_count == 25` e o `sha256` exato de
       `docs/contracts/SOFTSPACE2-CORE-CONTRACT.md`.

    Edições em seções não relacionadas do registro (ex.: `[single_harness]`) não
    invalidam o contrato Softspace².
    """
    import source_manifest as sm

    registry_path = repo_root / ARCHITECTURE_REGISTRY_REL_PATH
    contract_path = repo_root / SOFTSPACE2_CORE_CONTRACT_REL_PATH
    reasons: list[str] = []
    reserved_modules_valid = False
    normative_contract_valid = False
    declared_sha256: str | None = None
    actual_sha256: str | None = sm.digest(contract_path) if contract_path.is_file() else None
    if actual_sha256 is None:
        reasons.append(f"missing_normative_contract_file:{SOFTSPACE2_CORE_CONTRACT_REL_PATH}")

    if not registry_path.is_file():
        reasons.append(f"missing_architecture_registry:{ARCHITECTURE_REGISTRY_REL_PATH}")
        return {
            "registry_path": ARCHITECTURE_REGISTRY_REL_PATH,
            "verified": False,
            "reserved_modules_valid": False,
            "normative_contract_valid": False,
            "declared_contract_sha256": None,
            "actual_contract_sha256": actual_sha256,
            "reasons": sorted(reasons),
        }

    try:
        parsed = tomllib.loads(registry_path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as exc:
        reasons.append(f"architecture_registry_parse_error:{exc}")
        return {
            "registry_path": ARCHITECTURE_REGISTRY_REL_PATH,
            "verified": False,
            "reserved_modules_valid": False,
            "normative_contract_valid": False,
            "declared_contract_sha256": None,
            "actual_contract_sha256": actual_sha256,
            "reasons": sorted(reasons),
        }

    # 1. [reserved_python_modules.softspace2_core_contract]
    reserved_reasons: list[str] = []
    reserved_table = parsed.get("reserved_python_modules")
    softspace2_reserved = (
        reserved_table.get("softspace2_core_contract") if isinstance(reserved_table, dict) else None
    )
    if not isinstance(softspace2_reserved, dict):
        reserved_reasons.append("missing_section:reserved_python_modules.softspace2_core_contract")
    else:
        if softspace2_reserved.get("owner_repo") != SOFTSPACE2_REGISTRY_OWNER_REPO:
            reserved_reasons.append("invalid_reserved_owner_repo")
        if softspace2_reserved.get("canonical_path") != SOFTSPACE2_REGISTRY_CANONICAL_PATH:
            reserved_reasons.append("invalid_reserved_canonical_path")
        modules = softspace2_reserved.get("modules")
        if not isinstance(modules, list) or not all(isinstance(m, str) for m in modules):
            reserved_reasons.append("invalid_reserved_modules_list")
        else:
            missing_modules = [
                mod for mod in SOFTSPACE2_REGISTRY_REQUIRED_MODULES if mod not in modules
            ]
            for mod in missing_modules:
                reserved_reasons.append(f"missing_reserved_module:{mod}")
    reserved_modules_valid = len(reserved_reasons) == 0
    reasons.extend(reserved_reasons)

    # 2. [normative_contracts.SOFTSPACE2-CORE-CONTRACT]
    normative_reasons: list[str] = []
    normative_table = parsed.get("normative_contracts")
    softspace2_normative = (
        normative_table.get("SOFTSPACE2-CORE-CONTRACT")
        if isinstance(normative_table, dict)
        else None
    )
    if not isinstance(softspace2_normative, dict):
        normative_reasons.append("missing_section:normative_contracts.SOFTSPACE2-CORE-CONTRACT")
    else:
        if softspace2_normative.get("owner_repo") != SOFTSPACE2_REGISTRY_OWNER_REPO:
            normative_reasons.append("invalid_normative_owner_repo")
        if softspace2_normative.get("canonical_path") != SOFTSPACE2_CORE_CONTRACT_REL_PATH:
            normative_reasons.append("invalid_normative_canonical_path")
        if softspace2_normative.get("evaluator_module") != SOFTSPACE2_REGISTRY_EVALUATOR_MODULE:
            normative_reasons.append("invalid_normative_evaluator_module")
        od_count = softspace2_normative.get("open_decisions_count")
        if type(od_count) is not int or od_count != REQUIRED_PHASE0_DECISIONS:
            normative_reasons.append("invalid_normative_open_decisions_count")
        raw_sha256 = softspace2_normative.get("sha256")
        if isinstance(raw_sha256, str) and _SHA256_RE.match(raw_sha256):
            declared_sha256 = raw_sha256
        else:
            normative_reasons.append("invalid_normative_contract_sha256")
        if actual_sha256 is not None and declared_sha256 != actual_sha256:
            normative_reasons.append("normative_contract_sha256_mismatch")
    normative_contract_valid = len(normative_reasons) == 0 and actual_sha256 is not None
    reasons.extend(normative_reasons)

    return {
        "registry_path": ARCHITECTURE_REGISTRY_REL_PATH,
        "verified": len(reasons) == 0,
        "reserved_modules_valid": reserved_modules_valid,
        "normative_contract_valid": normative_contract_valid,
        "declared_contract_sha256": declared_sha256,
        "actual_contract_sha256": actual_sha256,
        "reasons": sorted(reasons),
    }


def _collect_source_manifest(repo_root: Path, manifest_root: Path | None) -> dict[str, Any]:
    import source_manifest as sm
    from arkhe_runtime.softspace2_governance import (
        ManifestSignatureMetadata,
        TamperEvidentManifestCheck,
    )

    script_path = repo_root / "scripts" / "source_manifest.py"
    cli_args = [sys.executable, str(script_path)]
    display_cmd = "python3 scripts/source_manifest.py"
    if manifest_root is None:
        target_root = repo_root
        manifest_file = repo_root / SOFTSPACE2_MANIFEST_REL_PATH
        cli_args.extend(["--scope", SOFTSPACE2_MANIFEST_SCOPE])
        display_cmd += f" --scope {SOFTSPACE2_MANIFEST_SCOPE}"
    else:
        target_root = manifest_root.resolve()
        manifest_file = target_root / "MANIFEST.sha256"
        cli_args.extend(["--root", str(target_root)])
        display_cmd += f" --root {_rel_posix(target_root, repo_root)}"
    cli_args.append("--emit-metadata")
    display_cmd += " --emit-metadata"

    proc = subprocess.run(
        cli_args,
        cwd=repo_root,
        capture_output=True,
        text=True,
        check=False,
    )

    cli_error: str | None = None
    metadata: dict[str, Any] | None = None
    manifest_identity_verified = proc.returncode == 0

    if manifest_identity_verified:
        try:
            metadata = loads_strict_json_object(
                proc.stdout,
                context="source_manifest --emit-metadata",
            )
        except ValueError as exc:
            manifest_identity_verified = False
            cli_error = f"invalid_source_manifest_json: {exc}"
    else:
        raw_err = (proc.stderr or proc.stdout).strip()
        lines = [line.strip() for line in raw_err.splitlines() if line.strip()]
        cli_error = lines[-1] if lines else f"source_manifest_exit_{proc.returncode}"
        if manifest_file.is_file():
            try:
                metadata = sm.build_manifest_signature_metadata(manifest_file)
            except ValueError as exc:
                cli_error = f"{cli_error}; {exc}"

    signature_label_valid = False
    is_pqc = False
    label_reasons: list[str] = []
    if metadata is not None:
        check = TamperEvidentManifestCheck()
        sig_meta = ManifestSignatureMetadata(
            signature_label=metadata.get("signature_label", ""),
            algorithm=metadata.get("algorithm", ""),
            claimed_pqc=bool(metadata.get("claimed_pqc", False)),
            manifest_digest_sha256=metadata.get("manifest_digest_sha256"),
        )
        parsed_label, parsed_is_pqc, reasons = check.verify_signature_label(sig_meta)
        signature_label_valid = parsed_label is not None and len(reasons) == 0
        is_pqc = parsed_is_pqc
        label_reasons = list(reasons)
    else:
        label_reasons = ["missing_source_manifest_metadata"]

    architecture_registry = _verify_architecture_registry_softspace2_sections(repo_root)

    return {
        "command": display_cmd,
        "manifest_root": _rel_posix(target_root, repo_root),
        "manifest_path": _rel_posix(manifest_file, repo_root),
        "manifest_identity_verified": manifest_identity_verified,
        "cli_returncode": proc.returncode,
        "cli_error": cli_error,
        "metadata": metadata,
        "signature_label_valid": signature_label_valid,
        "is_pqc": is_pqc,
        "label_reasons": label_reasons,
        "architecture_registry": architecture_registry,
    }


def _collect_formal_artifacts(repo_root: Path) -> dict[str, Any]:
    import source_manifest as sm

    files_info: dict[str, dict[str, Any]] = {}
    missing_requirements: list[str] = []

    for rel_path in FORMAL_ARTIFACT_REL_PATHS:
        full_path = repo_root / rel_path
        if full_path.is_file():
            files_info[rel_path] = {
                "exists": True,
                "bytes": full_path.stat().st_size,
                "sha256": sm.digest(full_path),
            }
        else:
            files_info[rel_path] = {
                "exists": False,
                "bytes": 0,
                "sha256": None,
            }
            missing_requirements.append(f"missing_file:{rel_path}")

    tla_path = repo_root / FORMAL_TLA_REL_PATH
    cfg_path = repo_root / FORMAL_CFG_REL_PATH
    kani_path = repo_root / KANI_MMR_REL_PATH

    tla_invariants_present = False
    if tla_path.is_file() and cfg_path.is_file():
        tla_src = tla_path.read_text(encoding="utf-8")
        cfg_src = cfg_path.read_text(encoding="utf-8")
        missing_tla = [sym for sym in REQUIRED_TLA_SYMBOLS if sym not in tla_src]
        missing_cfg = [inv for inv in REQUIRED_CFG_INVARIANTS if inv not in cfg_src]
        for sym in missing_tla:
            missing_requirements.append(f"missing_tla_symbol:{sym}")
        for inv in missing_cfg:
            missing_requirements.append(f"missing_cfg_invariant:{inv}")
        tla_invariants_present = not missing_tla and not missing_cfg

    kani_harness_present = False
    if kani_path.is_file():
        kani_src = kani_path.read_text(encoding="utf-8")
        missing_kani = [tok for tok in REQUIRED_KANI_TOKENS if tok not in kani_src]
        if "unimplemented!" in kani_src:
            missing_kani.append("forbidden_unimplemented_stub")
        for tok in missing_kani:
            missing_requirements.append(f"missing_kani_token:{tok}")
        kani_harness_present = not missing_kani

    formal_proof_bundle_sha256: str | None = None
    if tla_path.is_file() and cfg_path.is_file():
        proof_hasher = hashlib.sha256()
        for rel_label, file_path in (
            (f"{FORMAL_TLA_REL_PATH}\x00".encode(), tla_path),
            (f"{FORMAL_CFG_REL_PATH}\x00".encode(), cfg_path),
        ):
            proof_hasher.update(rel_label)
            proof_hasher.update(file_path.read_bytes())
        formal_proof_bundle_sha256 = proof_hasher.hexdigest()

    combined_sha256: str | None = None
    if all(files_info[rel]["exists"] for rel in FORMAL_ARTIFACT_REL_PATHS):
        combined_hasher = hashlib.sha256()
        for rel in FORMAL_ARTIFACT_REL_PATHS:
            combined_hasher.update(f"{rel}\x00".encode())
            combined_hasher.update((repo_root / rel).read_bytes())
        combined_sha256 = combined_hasher.hexdigest()

    return {
        "files": files_info,
        "formal_proof_bundle_sha256": formal_proof_bundle_sha256,
        "combined_sha256": combined_sha256,
        "tla_invariants_present": tla_invariants_present,
        "kani_harness_present": kani_harness_present,
        "missing_requirements": sorted(missing_requirements),
    }


def _resolve_pytest_invocation(repo_root: Path) -> tuple[list[str], dict[str, str]]:
    env = dict(os.environ)
    extra_paths = [
        str(repo_root / "cognition" / "arkhe-runtime"),
        str(repo_root / "python" / "arkhe-attestation" / "src"),
        str(repo_root / "python" / "arkhe-native" / "python"),
    ]

    if importlib.util.find_spec("pytest") is not None:
        cmd = [sys.executable, "-m", "pytest"]
    else:
        pytest_bin = shutil.which("pytest")
        if pytest_bin is not None:
            venv_site = (
                Path(pytest_bin).resolve().parents[1]
                / "lib"
                / f"python{sys.version_info.major}.{sys.version_info.minor}"
                / "site-packages"
            )
            if venv_site.is_dir():
                extra_paths.insert(0, str(venv_site))
                cmd = [sys.executable, "-m", "pytest"]
            else:
                cmd = [pytest_bin]
        else:
            cmd = [sys.executable, "-m", "pytest"]

    existing_pythonpath = env.get("PYTHONPATH", "")
    merged = extra_paths + ([existing_pythonpath] if existing_pythonpath else [])
    env["PYTHONPATH"] = os.pathsep.join(merged)
    return cmd, env


def _check_python_prerequisites(
    required: tuple[str, ...] = REQUIRED_PYTHON_PREREQUISITES,
) -> dict[str, Any]:
    """Verifica em modo fail-closed os pré-requisitos Python explícitos do verificador `SS-I19`."""
    missing = [pkg for pkg in required if importlib.util.find_spec(pkg) is None]
    error: str | None = None
    if missing:
        joined = ", ".join(missing)
        error = (
            f"Pré-requisito Python obrigatório ausente para SS-I19: {joined}. "
            "Instale as dependências de cognition/arkhe-runtime/pyproject.toml "
            "(incluindo numpy>=1.26) ou formal/requirements-proofs.lock."
        )
    return {
        "required": list(required),
        "missing": missing,
        "satisfied": len(missing) == 0,
        "error": error,
    }


def _collect_test_suite(repo_root: Path) -> dict[str, Any]:
    tests_dir = repo_root / "cognition" / "arkhe-runtime" / "tests"
    test_files = sorted(tests_dir.glob("test_softspace2_*.py"))
    rel_files = [_rel_posix(path, repo_root) for path in test_files]
    prereqs = _check_python_prerequisites()

    if not rel_files:
        return {
            "command": "pytest -q cognition/arkhe-runtime/tests/test_softspace2_*.py",
            "files": [],
            "returncode": 5,
            "passed": False,
            "passed_count": 0,
            "failed_count": 0,
            "skipped_count": 0,
            "errors_count": 1,
            "required_prerequisites": prereqs["required"],
            "missing_prerequisites": prereqs["missing"],
            "prerequisite_error": prereqs["error"],
        }

    if not prereqs["satisfied"]:
        return {
            "command": "pytest -q " + " ".join(rel_files),
            "files": rel_files,
            "returncode": 2,
            "passed": False,
            "passed_count": 0,
            "failed_count": 0,
            "skipped_count": 0,
            "errors_count": len(prereqs["missing"]),
            "required_prerequisites": prereqs["required"],
            "missing_prerequisites": prereqs["missing"],
            "prerequisite_error": prereqs["error"],
        }

    base_cmd, env = _resolve_pytest_invocation(repo_root)
    cmd = [
        *base_cmd,
        "-q",
        "--no-header",
        "-o",
        "cache_dir=/tmp/arkhe_softspace2_pytest_cache",
        *rel_files,
    ]
    proc = subprocess.run(
        cmd,
        cwd=repo_root,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )

    combined_output = f"{proc.stdout}\n{proc.stderr}"
    summary_line = ""
    for line in reversed(combined_output.splitlines()):
        stripped = line.strip()
        if stripped:
            summary_line = stripped
            break

    passed_match = _PASSED_RE.search(summary_line)
    failed_match = _FAILED_RE.search(summary_line)
    skipped_match = _SKIPPED_RE.search(summary_line)
    errors_match = _ERRORS_RE.search(summary_line)

    passed_count = int(passed_match.group(1)) if passed_match else 0
    failed_count = int(failed_match.group(1)) if failed_match else 0
    skipped_count = int(skipped_match.group(1)) if skipped_match else 0
    errors_count = int(errors_match.group(1)) if errors_match else 0

    passed = (
        proc.returncode == 0
        and failed_count == 0
        and errors_count == 0
        and skipped_count == 0
        and passed_count > 0
    )

    return {
        "command": "pytest -q " + " ".join(rel_files),
        "files": rel_files,
        "returncode": proc.returncode,
        "passed": passed,
        "passed_count": passed_count,
        "failed_count": failed_count,
        "skipped_count": skipped_count,
        "errors_count": errors_count,
        "required_prerequisites": prereqs["required"],
        "missing_prerequisites": prereqs["missing"],
        "prerequisite_error": prereqs["error"],
    }


def _validate_independent_run_evidence(
    independent_run_path: Path | None,
) -> tuple[dict[str, Any] | None, str | None]:
    if independent_run_path is None:
        return None, None
    if not independent_run_path.is_file():
        return None, f"independent_run_file_not_found: {independent_run_path}"
    try:
        payload = loads_strict_json_object(
            independent_run_path.read_text(encoding="utf-8"),
            context=str(independent_run_path),
        )
    except (OSError, ValueError) as exc:
        return None, f"invalid_independent_run_json: {exc}"

    external_verifier_id = payload.get("external_verifier_id")
    if not isinstance(external_verifier_id, str) or not external_verifier_id.strip():
        return None, "missing_external_verifier_id"
    if payload.get("tlc_passed") is not True:
        return None, "independent_tlc_run_not_passed"
    if payload.get("kani_passed") is not True:
        return None, "independent_kani_run_not_passed"
    if payload.get("assurance_status") != "VERIFIED_IN_PROTOCOL_SCOPE":
        return None, "independent_assurance_not_verified_in_protocol_scope"
    run_digest = payload.get("run_digest_sha256")
    if (
        not isinstance(run_digest, str)
        or not _SHA256_RE.match(run_digest)
        or run_digest == "0" * 64
    ):
        return None, "invalid_independent_run_digest_sha256"

    return {
        "external_verifier_id": external_verifier_id.strip(),
        "assurance_status": "VERIFIED_IN_PROTOCOL_SCOPE",
        "run_digest_sha256": run_digest,
        "reproducible_command": str(
            payload.get(
                "reproducible_command",
                "java -cp tla2tools.jar tlc2.TLC -config formal/spec/Softspace2KvLifecycle.cfg "
                "formal/spec/Softspace2KvLifecycle.tla && cargo kani -p arkhe-wormgraph",
            )
        ),
    }, None


def _serialize_artifact(artifact: Any) -> dict[str, Any]:
    return {
        "artifact_id": artifact.artifact_id,
        "stage": artifact.stage.value,
        "reproducible_command": artifact.reproducible_command,
        "artifact_sha256": artifact.artifact_sha256,
        "artifact_kind": artifact.artifact_kind.value,
        "external_verifier_id": artifact.external_verifier_id,
        "assurance_status": (
            artifact.assurance_status.value if artifact.assurance_status is not None else None
        ),
    }


def _build_m7_governance(
    *,
    phase0: Mapping[str, Any],
    source_manifest_section: Mapping[str, Any],
    formal_artifacts: Mapping[str, Any],
    test_suite: Mapping[str, Any],
    independent_run_path: Path | None,
) -> tuple[dict[str, Any], str | None]:
    from arkhe_runtime.experiment_contract import ArtifactKind
    from arkhe_runtime.independent_assurance import AssuranceGateStatus
    from arkhe_runtime.softspace2_governance import (
        EvidenceArtifact,
        EvidenceState,
        M7GovernanceGate,
    )

    artifacts: dict[EvidenceState, EvidenceArtifact] = {}
    claimed_state = EvidenceState.SPECIFIED

    all_formal_files_exist = all(
        formal_artifacts["files"][rel]["exists"] for rel in FORMAL_ARTIFACT_REL_PATHS
    )
    manifest_identity_verified = source_manifest_section["manifest_identity_verified"] is True
    arch_registry = source_manifest_section.get("architecture_registry")
    architecture_registry_verified = (
        isinstance(arch_registry, Mapping) and arch_registry.get("verified") is True
    )
    source_checked_ok = (
        phase0["contract_status"] == "FROZEN"
        and phase0["promotion_allowed"] is True
        and manifest_identity_verified
        and architecture_registry_verified
        and source_manifest_section["signature_label_valid"] is True
        and all_formal_files_exist
    )
    if source_checked_ok:
        artifacts[EvidenceState.SOURCE_CHECKED] = EvidenceArtifact(
            artifact_id="softspace2-ss-i19-source-checked",
            stage=EvidenceState.SOURCE_CHECKED,
            reproducible_command=str(source_manifest_section["command"]),
            artifact_sha256=_canonical_sha256(
                {
                    "phase0_freeze_manifest_sha256": phase0["freeze_manifest_sha256"],
                    "source_manifest_metadata": source_manifest_section["metadata"],
                }
            ),
            artifact_kind=ArtifactKind.MEASUREMENT,
        )
        claimed_state = EvidenceState.SOURCE_CHECKED

    implemented_ok = (
        claimed_state is EvidenceState.SOURCE_CHECKED
        and formal_artifacts["kani_harness_present"] is True
        and formal_artifacts["combined_sha256"] is not None
    )
    if implemented_ok:
        artifacts[EvidenceState.IMPLEMENTED] = EvidenceArtifact(
            artifact_id="softspace2-ss-i19-implemented",
            stage=EvidenceState.IMPLEMENTED,
            reproducible_command="python3 scripts/verify_softspace2_contract.py --json",
            artifact_sha256=str(formal_artifacts["combined_sha256"]),
            artifact_kind=ArtifactKind.MEASUREMENT,
        )
        claimed_state = EvidenceState.IMPLEMENTED

    missing_prerequisites = list(test_suite.get("missing_prerequisites") or [])
    tested_ok = (
        claimed_state is EvidenceState.IMPLEMENTED
        and test_suite["passed"] is True
        and not missing_prerequisites
    )
    if tested_ok:
        artifacts[EvidenceState.TESTED] = EvidenceArtifact(
            artifact_id="softspace2-ss-i19-tested",
            stage=EvidenceState.TESTED,
            reproducible_command=str(test_suite["command"]),
            artifact_sha256=_canonical_sha256(
                {
                    "files": test_suite["files"],
                    "passed_count": test_suite["passed_count"],
                    "failed_count": test_suite["failed_count"],
                    "skipped_count": test_suite["skipped_count"],
                    "errors_count": test_suite["errors_count"],
                    "formal_combined_sha256": formal_artifacts["combined_sha256"],
                }
            ),
            artifact_kind=ArtifactKind.MEASUREMENT,
        )
        claimed_state = EvidenceState.TESTED

    verified_ok = (
        claimed_state is EvidenceState.TESTED
        and formal_artifacts["tla_invariants_present"] is True
        and formal_artifacts["kani_harness_present"] is True
        and formal_artifacts["formal_proof_bundle_sha256"] is not None
    )
    if verified_ok:
        artifacts[EvidenceState.VERIFIED] = EvidenceArtifact(
            artifact_id="softspace2-ss-i19-verified",
            stage=EvidenceState.VERIFIED,
            reproducible_command="python3 scripts/verify_softspace2_contract.py --json --strict",
            artifact_sha256=str(formal_artifacts["formal_proof_bundle_sha256"]),
            artifact_kind=ArtifactKind.MEASUREMENT,
        )
        claimed_state = EvidenceState.VERIFIED

    indep_evidence, indep_error = _validate_independent_run_evidence(independent_run_path)
    independent_reproduction_eligible = False
    independent_blocked_reason: str | None = _LOCAL_INDEPENDENT_BLOCK_REASON

    if indep_error is not None:
        independent_blocked_reason = f"FAIL_CLOSED: {indep_error}"
    elif verified_ok and indep_evidence is not None:
        artifacts[EvidenceState.INDEPENDENTLY_REPRODUCED] = EvidenceArtifact(
            artifact_id="softspace2-ss-i19-independently-reproduced",
            stage=EvidenceState.INDEPENDENTLY_REPRODUCED,
            reproducible_command=indep_evidence["reproducible_command"],
            artifact_sha256=indep_evidence["run_digest_sha256"],
            artifact_kind=ArtifactKind.MEASUREMENT,
            external_verifier_id=indep_evidence["external_verifier_id"],
            assurance_status=AssuranceGateStatus(indep_evidence["assurance_status"]),
        )
        claimed_state = EvidenceState.INDEPENDENTLY_REPRODUCED
        independent_reproduction_eligible = True
        independent_blocked_reason = None

    gate = M7GovernanceGate()
    if not manifest_identity_verified or not architecture_registry_verified:
        fail_reasons: list[str] = []
        if not manifest_identity_verified:
            fail_reasons.append("source_manifest_identity_failed")
        if not architecture_registry_verified:
            fail_reasons.append("architecture_registry_softspace2_validation_failed")
        decision = gate._build_decision(
            allowed=False,
            previous_state=EvidenceState.SPECIFIED,
            requested_state=claimed_state,
            effective_state=EvidenceState.SPECIFIED,
            demoted=True,
            reasons=tuple(fail_reasons),
            invariants=("SS-I18", "SS-I19"),
            mitigations=("TM-18", "TM-19", "TM-20"),
        )
    else:
        decision = gate.evaluate_claim(claimed_state, artifacts=artifacts)

    m7_section = {
        "claimed_state": claimed_state.value,
        "effective_state": decision.effective_state.value,
        "allowed": decision.allowed,
        "demoted": decision.demoted,
        "independent_reproduction_eligible": independent_reproduction_eligible,
        "independent_reproduction_blocked_reason": independent_blocked_reason,
        "artifacts": {
            stage.value: _serialize_artifact(artifact) for stage, artifact in artifacts.items()
        },
        "gate_decision": {
            "allowed": decision.allowed,
            "previous_state": decision.previous_state.value,
            "requested_state": decision.requested_state.value,
            "effective_state": decision.effective_state.value,
            "demoted": decision.demoted,
            "reasons": list(decision.reasons),
            "invariants": list(decision.invariants),
            "mitigations": list(decision.mitigations),
            "receipt_digest": decision.receipt_digest,
            "schema_version": decision.schema_version,
        },
    }
    return m7_section, indep_error


def build_m7_artifacts_from_bundle(bundle: Mapping[str, Any]) -> dict[Any, Any]:
    """Reconstrói o mapa `EvidenceState -> EvidenceArtifact` a partir do relatório JSON."""
    _ensure_repo_import_paths(ROOT)
    from arkhe_runtime.experiment_contract import ArtifactKind
    from arkhe_runtime.independent_assurance import AssuranceGateStatus
    from arkhe_runtime.softspace2_governance import EvidenceArtifact, EvidenceState

    m7 = bundle["m7_governance"]
    return {
        EvidenceState(stage_name): EvidenceArtifact(
            artifact_id=art["artifact_id"],
            stage=EvidenceState(art["stage"]),
            reproducible_command=art["reproducible_command"],
            artifact_sha256=art["artifact_sha256"],
            artifact_kind=ArtifactKind(art["artifact_kind"]),
            external_verifier_id=art.get("external_verifier_id"),
            assurance_status=(
                AssuranceGateStatus(art["assurance_status"])
                if art.get("assurance_status") is not None
                else None
            ),
        )
        for stage_name, art in m7["artifacts"].items()
    }


def build_contract_verification_bundle(
    *,
    repo_root: Path = ROOT,
    contract_path: Path | None = None,
    manifest_root: Path | None = None,
    independent_run_path: Path | None = None,
) -> dict[str, Any]:
    """Executa e consolida o relatório determinístico do contrato Softspace² (`SS-I19`)."""
    resolved_root = repo_root.resolve()
    _ensure_repo_import_paths(resolved_root)

    phase0 = _collect_phase0(resolved_root, contract_path)
    source_manifest_section = _collect_source_manifest(resolved_root, manifest_root)
    formal_artifacts = _collect_formal_artifacts(resolved_root)
    test_suite = _collect_test_suite(resolved_root)
    m7_governance, _ = _build_m7_governance(
        phase0=phase0,
        source_manifest_section=source_manifest_section,
        formal_artifacts=formal_artifacts,
        test_suite=test_suite,
        independent_run_path=independent_run_path,
    )

    bundle_body: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "invariant": INVARIANT_ID,
        "contract_id": phase0["contract_id"],
        "phase0": phase0,
        "source_manifest": source_manifest_section,
        "formal_artifacts": formal_artifacts,
        "test_suite": test_suite,
        "m7_governance": m7_governance,
    }
    bundle_body["bundle_sha256"] = _canonical_sha256(bundle_body)
    return bundle_body


def _evaluate_exit_code(
    bundle: Mapping[str, Any],
    *,
    strict: bool,
    independent_run_requested: bool,
) -> int:
    phase0 = bundle["phase0"]
    sm_section = bundle["source_manifest"]
    formal = bundle["formal_artifacts"]
    suite = bundle["test_suite"]
    m7 = bundle["m7_governance"]

    arch_registry = sm_section.get("architecture_registry")
    architecture_registry_verified = (
        isinstance(arch_registry, Mapping) and arch_registry.get("verified") is True
    )

    missing_prerequisites = suite.get("missing_prerequisites") or []
    core_ok = (
        phase0["contract_status"] == "FROZEN"
        and phase0["promotion_allowed"] is True
        and sm_section["manifest_identity_verified"] is True
        and architecture_registry_verified
        and sm_section["signature_label_valid"] is True
        and formal["tla_invariants_present"] is True
        and formal["kani_harness_present"] is True
        and not missing_prerequisites
        and suite["passed"] is True
        and m7["allowed"] is True
        and m7["demoted"] is False
        and m7["effective_state"] in {"TESTED", "VERIFIED", "INDEPENDENTLY_REPRODUCED"}
    )
    if not core_ok:
        return 1

    if independent_run_requested and not m7["independent_reproduction_eligible"]:
        return 1

    if strict:
        if not sm_section["manifest_identity_verified"] or not architecture_registry_verified:
            return 1
        if m7["effective_state"] not in {"VERIFIED", "INDEPENDENTLY_REPRODUCED"}:
            return 1

    return 0


def main(argv: list[str] | None = None) -> int:
    """Ponto de entrada CLI do verificador `SS-I19` (`--json` / `--strict`)."""
    parser = argparse.ArgumentParser(
        description=(
            "Executa e consolida o relatório determinístico SS-I19 do contrato Softspace² "
            "compatível com M7GovernanceGate. Requer pré-requisitos Python explícitos "
            "(cryptography e numpy, exigido por test_softspace2_persistence_continuity.py "
            "via arkhe_runtime.orchestrator)."
        )
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emite o relatório canônico em JSON determinístico na saída padrão.",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help=(
            "Modo fail-closed estrito: exige integridade integral do MANIFEST.sha256, "
            "estágio VERIFIED (ou INDEPENDENTLY_REPRODUCED com evidência independente válida)."
        ),
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=None,
        help="Caminho opcional para gravar o relatório JSON canônico.",
    )
    parser.add_argument(
        "--manifest-root",
        type=Path,
        default=None,
        help="Diretório raiz opcional repassado para scripts/source_manifest.py --root.",
    )
    parser.add_argument(
        "--contract-path",
        type=Path,
        default=None,
        help="Caminho opcional para o documento normativo SOFTSPACE2-CORE-CONTRACT.md.",
    )
    parser.add_argument(
        "--independent-run-json",
        type=Path,
        default=None,
        help=(
            "Caminho opcional para evidência JSON de run independente verde de TLC/Kani "
            "para promoção a INDEPENDENTLY_REPRODUCED."
        ),
    )
    args = parser.parse_args(argv)

    bundle = build_contract_verification_bundle(
        repo_root=ROOT,
        contract_path=args.contract_path,
        manifest_root=args.manifest_root,
        independent_run_path=args.independent_run_json,
    )
    rendered = (
        json.dumps(bundle, indent=2, sort_keys=True, ensure_ascii=False, allow_nan=False) + "\n"
    )

    if args.out is not None:
        out_path = args.out.resolve()
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered, encoding="utf-8")

    if bundle["test_suite"].get("prerequisite_error"):
        sys.stderr.write(f"FAIL_CLOSED: {bundle['test_suite']['prerequisite_error']}\n")

    if args.json:
        sys.stdout.write(rendered)
    else:
        m7 = bundle["m7_governance"]
        p0 = bundle["phase0"]
        suite = bundle["test_suite"]
        sys.stdout.write(
            f"SS-I19 Softspace²: phase0={p0['contract_status']} "
            f"({p0['closed_count']}/{p0['total_decisions']}), "
            f"suite={suite['passed_count']} passed, "
            f"m7_state={m7['effective_state']}, "
            f"bundle_sha256={bundle['bundle_sha256']}\n"
        )

    return _evaluate_exit_code(
        bundle,
        strict=args.strict,
        independent_run_requested=args.independent_run_json is not None,
    )


if __name__ == "__main__":
    raise SystemExit(main())
