#!/usr/bin/env python3
"""Gerador automatizado de relatórios de conformidade humanóide para `rafael-arkhe/arkhe-chain`.

Executa verificações vivas no HEAD atual de `rafael-arkhe/arkhe-chain` e emite predicados
`humanoid-conformance-report/v1` (com metadados `runner_environment`) prontos para assinatura
keyless OIDC Sigstore via `actions/attest`:
  - AuthorizedActionExecutor (`AAE-1..AAE-6`) -> `aae_conformance_report.json`
  - MetacognitiveGate (`MG-1..MG-7`)          -> `mgate_conformance_report.json`
  - PerceptionCore (`PC-1..PC-6`)             -> `perception_conformance_report.json`
  - ContainmentGate (`CG-1..CG-7`)            -> `containment_conformance_report.json`

Segurança: zero chaves privadas estáticas Ed25519 são usadas; a assinatura criptográfica é
emitida de forma efêmera via GitHub Actions OIDC + Sigstore (Fulcio/Rekor).
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))
if str(REPO_ROOT / "cognition" / "arkhe-runtime") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "cognition" / "arkhe-runtime"))

from conformance_attestation import (  # noqa: E402
    collect_runner_environment,
    resolve_git_head_sha,
    utc_now_iso,
)

REPOSITORY = "rafael-arkhe/arkhe-chain"
SPEC_PATH = "docs/humanoid/architecture-spec-v1.md"


def _run_cmd(cmd: list[str], cwd: Path = REPO_ROOT) -> tuple[bool, str]:
    proc = subprocess.run(
        cmd,
        cwd=cwd,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    return proc.returncode == 0, proc.stdout.strip()


def generate_aae_report(
    commit_sha: str,
    generated_at_utc: str,
    *,
    hardware_profile: str | None = None,
) -> dict[str, Any]:
    """Executa verificações vivas de `AuthorizedActionExecutor` (`AAE-1..AAE-6`) em `arkhe-kernel`."""
    cargo = shutil.which("cargo")
    if cargo:
        ok_aae, out_aae = _run_cmd(
            [
                cargo,
                "test",
                "--release",
                "-p",
                "arkhe-kernel",
                "--features",
                "sqlite-broker",
                "--test",
                "authorized_action_executor",
                "--",
                "--nocapture",
            ]
        )
        ok_ecat, out_ecat = _run_cmd(
            [
                cargo,
                "test",
                "--release",
                "-p",
                "arkhe-kernel",
                "--features",
                "sqlite-broker,ethercat-dispatch",
                "--test",
                "ethercat_dispatch",
                "--",
                "--nocapture",
            ]
        )
    else:
        ok_aae, out_aae = False, "cargo indisponível"
        ok_ecat, out_ecat = False, "cargo indisponível"

    all_ok = ok_aae and ok_ecat
    status = "PASS" if all_ok else "FAIL"
    combined_excerpt = f"{out_aae[-250:]}\n{out_ecat[-250:]}".strip()

    definitions = [
        (
            "AAE-1",
            "Autorização assinada Ed25519 pré-atuação",
            "Toda atuação física exige token Ed25519 válido emitido pelo AuthorizedActionExecutor e verificado antes do despacho.",
        ),
        (
            "AAE-2",
            "Consumo transacional imediato de nonce",
            "Journal durável com consumo atômico de nonce por (caller, nonce) sem reutilização.",
        ),
        (
            "AAE-3",
            "Replay idempotente e preservação de UNCERTAIN",
            "Falhas ou reinícios após início de efeito externo preservam UNCERTAIN sem redespacho duplicado.",
        ),
        (
            "AAE-4",
            "Vinculação criptográfica intenção-política-parâmetros e precedência da safety plane",
            "Clamps da safety plane executados antes da verificação do token e adulteração rejeitada fail-closed.",
        ),
        (
            "AAE-5",
            "Isolamento concorrente at-most-once e kill switch fail-closed",
            "Conexões concorrentes sobre o journal nunca consomem o mesmo nonce e falhas de dependência/kill switch bloqueiam.",
        ),
        (
            "AAE-6",
            "Orçamento de latência do caminho crítico do broker (<= 100 us p99)",
            "Verificação de token e consumo de nonce no caminho crítico mantêm p99 <= 100 us.",
        ),
    ]
    invariants = [
        {
            "id": inv_id,
            "title": title,
            "requirement": req,
            "status": status,
            "verification_mode": "REAL_PIPELINE",
            "wave": 2,
            "evidence": {
                "files": [
                    "kernel/arkhe-kernel/src/authorized_action_executor.rs",
                    "kernel/arkhe-kernel/tests/authorized_action_executor.rs",
                    "kernel/arkhe-kernel/tests/ethercat_dispatch.rs",
                ],
                "command": (
                    "cargo test --release -p arkhe-kernel --features sqlite-broker --test authorized_action_executor -- --nocapture && "
                    "cargo test --release -p arkhe-kernel --features sqlite-broker,ethercat-dispatch --test ethercat_dispatch -- --nocapture"
                ),
                "output_excerpt": combined_excerpt,
            },
        }
        for inv_id, title, req in definitions
    ]
    passed = sum(1 for inv in invariants if inv["status"] == "PASS")
    return {
        "schema_version": "humanoid-conformance-report/v1",
        "report_type": "component_conformance_audit",
        "task_id": "ci-audit-aae",
        "generated_at_utc": generated_at_utc,
        "runner_environment": collect_runner_environment(hardware_profile),
        "target": {
            "component": "AuthorizedActionExecutor",
            "repository": REPOSITORY,
            "branch": os.environ.get("GITHUB_REF_NAME", "main"),
            "commit_sha": commit_sha,
            "primary_files": [
                "kernel/arkhe-kernel/src/authorized_action_executor.rs",
                "kernel/arkhe-kernel/tests/authorized_action_executor.rs",
                "kernel/arkhe-kernel/tests/ethercat_dispatch.rs",
            ],
        },
        "specification": {
            "document_path": SPEC_PATH,
            "document_status": "PUBLISHED",
            "invariant_range": "AAE-1..AAE-6",
        },
        "overall_status": "PASS" if passed == len(invariants) else "FAIL",
        "passed_invariants": passed,
        "total_invariants": len(invariants),
        "invariants": invariants,
    }


def generate_mgate_report(
    commit_sha: str,
    generated_at_utc: str,
    *,
    hardware_profile: str | None = None,
) -> dict[str, Any]:
    """Executa verificações vivas das invariantes MG-1..MG-7 em `arkhe_runtime.gate`."""
    ok_tests, output = _run_cmd(
        [
            sys.executable,
            "-B",
            "-m",
            "unittest",
            "discover",
            "-s",
            "cognition/arkhe-runtime/tests",
            "-p",
            "test_gate_invariants.py",
            "-v",
        ]
    )
    status = "PASS" if ok_tests else "FAIL"
    definitions = [
        (
            "MG-1",
            "Recálculo independente de delta_norm a partir dos pesos reais",
            "delta_norm recalculado sobre pesos reais antes/depois rejeitando divergências com REJECTED_FALSIFIED_METRICS.",
        ),
        (
            "MG-2",
            "Rejeição de NaN, +-inf e valores negativos nos 3 limites",
            "Entradas não finitas ou negativas rejeitadas com REJECTED_INVALID_METRICS.",
        ),
        (
            "MG-3",
            "Orçamento cumulativo de delta_norm por janela",
            "Acumulador auditável de delta_norm rejeitando excessos com REJECTED_CUMULATIVE_BUDGET_EXCEEDED.",
        ),
        (
            "MG-4",
            "Vinculação de model_hash_before ao predecessor ativo",
            "Verificação exata do predecessor ativo rejeitando divergência com REJECTED_STALE_PREDECESSOR.",
        ),
        (
            "MG-5",
            "Prevenção de replay de aprovação para o mesmo predecessor",
            "Ledger append-only bloqueando replay com REJECTED_APPROVAL_REPLAY.",
        ),
        (
            "MG-6",
            "Política imutável e bloqueio de automodificação do gate",
            "Limiares congelados e automodificação rejeitada com REJECTED_AUTHORITY_VIOLATION.",
        ),
        (
            "MG-7",
            "Decisão imutável GateDecision com proof_hash SHA-256 canônico",
            "Toda decisão emite registro imutável com proof_hash verificável.",
        ),
    ]
    invariants = [
        {
            "id": inv_id,
            "title": title,
            "requirement": req,
            "status": status,
            "verification_mode": "REAL_PIPELINE",
            "evidence": {
                "files": [
                    "cognition/arkhe-runtime/arkhe_runtime/gate.py",
                    "cognition/arkhe-runtime/tests/test_gate_invariants.py",
                ],
                "command": "python3 -B -m unittest discover -s cognition/arkhe-runtime/tests -p test_gate_invariants.py -v",
                "output_excerpt": output[-500:],
            },
        }
        for inv_id, title, req in definitions
    ]
    passed = sum(1 for inv in invariants if inv["status"] == "PASS")
    return {
        "schema_version": "humanoid-conformance-report/v1",
        "report_type": "component_conformance_audit",
        "task_id": "ci-audit-mgate",
        "generated_at_utc": generated_at_utc,
        "runner_environment": collect_runner_environment(hardware_profile),
        "target": {
            "component": "MetacognitiveGate",
            "repository": REPOSITORY,
            "branch": os.environ.get("GITHUB_REF_NAME", "main"),
            "commit_sha": commit_sha,
            "primary_files": [
                "cognition/arkhe-runtime/arkhe_runtime/gate.py",
                "cognition/arkhe-metacognition/src/lib.rs",
            ],
        },
        "specification": {
            "document_path": SPEC_PATH,
            "document_status": "PUBLISHED",
            "invariant_range": "MG-1..MG-7",
        },
        "overall_status": "PASS" if passed == len(invariants) else "FAIL",
        "passed_invariants": passed,
        "total_invariants": len(invariants),
        "invariants": invariants,
    }


def generate_containment_report(
    commit_sha: str,
    generated_at_utc: str,
    *,
    hardware_profile: str | None = None,
) -> dict[str, Any]:
    """Executa verificações vivas de `arkhe-safety-core`, `arkhe-safety-mcu`, `arkhe-gate` e HIL para CG-1..CG-7."""
    cargo = shutil.which("cargo")
    if cargo:
        ok_wave1, out_wave1 = _run_cmd(
            [
                cargo,
                "test",
                "-p",
                "arkhe-safety-core",
                "-p",
                "arkhe-safety-mcu",
                "-p",
                "arkhe-gate",
                "--",
                "--nocapture",
            ]
        )
        ok_hil, out_hil = _run_cmd(
            [
                cargo,
                "test",
                "-p",
                "arkhe-ethercat-bus",
                "--test",
                "safety_mcu_hil_conformance",
                "--",
                "--nocapture",
            ]
        )
        ok_bridge, out_bridge = _run_cmd(
            [cargo, "test", "-p", "arkhe-kernel", "--lib", "mcu_bridge", "--", "--nocapture"]
        )
        ok_audit, out_audit = _run_cmd(
            [
                cargo,
                "test",
                "-p",
                "arkhe-wormgraph",
                "--features",
                "mcu-audit",
                "--lib",
                "mcu_audit",
                "--",
                "--nocapture",
            ]
        )
    else:
        ok_wave1, out_wave1 = False, "cargo indisponível"
        ok_hil, out_hil = False, "cargo indisponível"
        ok_bridge, out_bridge = False, "cargo indisponível"
        ok_audit, out_audit = False, "cargo indisponível"

    wave1_status = "PASS" if ok_wave1 else "FAIL"
    cg1_status = "PASS" if (ok_bridge and ok_hil) else "FAIL"
    cg2_4_5_status = "PASS" if (ok_wave1 and ok_hil) else "FAIL"
    cg6_status = "PASS" if (ok_wave1 and ok_hil and ok_audit) else "FAIL"

    definitions = [
        (
            "CG-1",
            "Contenção fail-closed em duas fases",
            "Validação pré-despacho e pós-execução com evidências assinadas Ed25519.",
            cg1_status,
            2,
            "cargo test -p arkhe-kernel --lib mcu_bridge && cargo test -p arkhe-ethercat-bus --test safety_mcu_hil_conformance",
            f"{out_bridge[-250:]}\n{out_hil[-250:]}".strip(),
        ),
        (
            "CG-2",
            "Clamps físicos determinísticos pré-PWM",
            "Clamps de torque, velocidade e posição aplicados no MCU antes do PWM.",
            cg2_4_5_status,
            2,
            "cargo test -p arkhe-ethercat-bus --test safety_mcu_hil_conformance -- --nocapture",
            out_hil[-400:],
        ),
        (
            "CG-3",
            "Safety plane não desabilitável",
            "Tentativas de desabilitar ou relaxar limites retornam REJECTED_AUTHORITY_VIOLATION.",
            wave1_status,
            1,
            "cargo test -p arkhe-safety-core -p arkhe-safety-mcu -p arkhe-gate -- --nocapture",
            out_wave1[-400:],
        ),
        (
            "CG-4",
            "Watchdog hierárquico ativo",
            "Transições automáticas de 10 ms, 500 ms e 2000 ms no MCU.",
            cg2_4_5_status,
            2,
            "cargo test -p arkhe-ethercat-bus --test safety_mcu_hil_conformance -- --nocapture",
            out_hil[-400:],
        ),
        (
            "CG-5",
            "Barreira física independente (E-stop / PLC fail-safe)",
            "Cadeia externa certificável com parada de emergência independente.",
            cg2_4_5_status,
            2,
            "cargo test -p arkhe-ethercat-bus --test safety_mcu_hil_conformance -- --nocapture",
            out_hil[-400:],
        ),
        (
            "CG-6",
            "Ordem imutável safety -> token -> execução e auditoria WormGraph",
            "Clamps da safety plane executados antes da verificação do token de atuação e ancorados no WormGraph.",
            cg6_status,
            2,
            "cargo test -p arkhe-wormgraph --features mcu-audit --lib mcu_audit && cargo test -p arkhe-ethercat-bus --test safety_mcu_hil_conformance",
            f"{out_audit[-250:]}\n{out_hil[-250:]}".strip(),
        ),
        (
            "CG-7",
            "Safety plane em processo/núcleo independente com watchdog autônomo",
            "Processo OS independente / MCU externo mantém clamps e aciona watchdog após queda do Arkhe.",
            wave1_status,
            1,
            "cargo test -p arkhe-safety-core -p arkhe-safety-mcu -p arkhe-gate -- --nocapture",
            out_wave1[-400:],
        ),
    ]
    invariants = [
        {
            "id": inv_id,
            "title": title,
            "requirement": req,
            "status": status,
            "verification_mode": "REAL_PIPELINE",
            "wave": wave,
            "evidence": {
                "files": [
                    "kernel/arkhe-safety-core/src/lib.rs",
                    "firmware/arkhe-safety-mcu/src/controller.rs",
                    "kernel/arkhe-gate/src/lib.rs",
                    "kernel/arkhe-kernel/src/mcu_bridge.rs",
                    "integration/arkhe-ethercat-bus/src/safety_mcu.rs",
                    "integration/arkhe-ethercat-bus/tests/safety_mcu_hil_conformance.rs",
                    "evidence/arkhe-wormgraph/src/mcu_audit.rs",
                ],
                "command": cmd,
                "output_excerpt": excerpt,
            },
        }
        for inv_id, title, req, status, wave, cmd, excerpt in definitions
    ]
    passed = sum(1 for inv in invariants if inv["status"] == "PASS")
    return {
        "schema_version": "humanoid-conformance-report/v1",
        "report_type": "component_conformance_audit",
        "task_id": "ci-audit-containment",
        "generated_at_utc": generated_at_utc,
        "runner_environment": collect_runner_environment(hardware_profile),
        "target": {
            "component": "ContainmentGate",
            "repository": REPOSITORY,
            "branch": os.environ.get("GITHUB_REF_NAME", "main"),
            "commit_sha": commit_sha,
            "primary_files": [
                "kernel/arkhe-safety-core/src/lib.rs",
                "firmware/arkhe-safety-mcu/src/controller.rs",
                "kernel/arkhe-gate/src/lib.rs",
                "kernel/arkhe-kernel/src/mcu_bridge.rs",
                "integration/arkhe-ethercat-bus/src/safety_mcu.rs",
                "evidence/arkhe-wormgraph/src/mcu_audit.rs",
            ],
        },
        "specification": {
            "document_path": SPEC_PATH,
            "document_status": "PUBLISHED",
            "invariant_range": "CG-1..CG-7",
        },
        "overall_status": "PASS" if passed == len(invariants) else "FAIL",
        "passed_invariants": passed,
        "total_invariants": len(invariants),
        "invariants": invariants,
    }


def generate_perception_report(
    commit_sha: str,
    out_dir: Path,
    *,
    hil_orin: bool = False,
    trt_engine: Path | None = None,
    stereo_dataset: Path | None = None,
    worker_cmd: Path | None = None,
    hardware_profile: str | None = None,
) -> dict[str, Any]:
    """Executa o binário Rust `perception_conformance_audit` e retorna o relatório gerado."""
    cargo = shutil.which("cargo")
    if not cargo:
        raise RuntimeError("cargo indisponível para executar perception_conformance_audit")

    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        cmd = [
            cargo,
            "run",
            "-p",
            "arkhe-perception",
            "--bin",
            "perception_conformance_audit",
            "--",
            "--output-dir",
            str(tmp_path),
            "--commit-sha",
            commit_sha,
        ]
        if hil_orin:
            cmd.append("--hil-orin")
        if trt_engine:
            cmd.extend(["--trt-engine", str(trt_engine)])
        if stereo_dataset:
            cmd.extend(["--stereo-dataset", str(stereo_dataset)])
        if worker_cmd:
            cmd.extend(["--worker-cmd", str(worker_cmd)])

        ok, output = _run_cmd(cmd)
        report_file = tmp_path / "perception_conformance_report.json"
        csv_file = tmp_path / "perception_latency_breakdown.csv"
        if not report_file.exists():
            raise RuntimeError(f"perception_conformance_audit não produziu relatório:\n{output}")
        if csv_file.exists():
            out_dir.mkdir(parents=True, exist_ok=True)
            shutil.copy2(csv_file, out_dir / "perception_latency_breakdown.csv")
        report = json.loads(report_file.read_text(encoding="utf-8"))
        if not ok and report.get("overall_status") == "PASS":
            report["overall_status"] = "FAIL"
        report["runner_environment"] = collect_runner_environment(
            hardware_profile="jetson-orin-hil" if hil_orin else hardware_profile,
            hil_verified=hil_orin and bool(report.get("hardware_accelerated")),
            vision_backend=report.get("vision_backend"),
        )
        return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Gera predicados de conformidade humanóide para rafael-arkhe/arkhe-chain "
            "prontos para assinatura keyless OIDC Sigstore (actions/attest)."
        )
    )
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument(
        "--components",
        nargs="+",
        choices=("aae", "mgate", "perception", "containment"),
        default=["aae", "mgate", "containment"],
        help="Subsistemas a auditar.",
    )
    parser.add_argument("--hil-orin", action="store_true")
    parser.add_argument("--trt-engine", type=Path, default=None)
    parser.add_argument("--stereo-dataset", type=Path, default=None)
    parser.add_argument("--worker-cmd", type=Path, default=None)
    parser.add_argument("--hardware-profile", default=None)
    args = parser.parse_args(argv)

    commit_sha = resolve_git_head_sha(REPO_ROOT)
    generated_at = utc_now_iso()
    args.output_dir.mkdir(parents=True, exist_ok=True)

    if "aae" in args.components:
        aae_report = generate_aae_report(
            commit_sha, generated_at, hardware_profile=args.hardware_profile
        )
        (args.output_dir / "aae_conformance_report.json").write_text(
            json.dumps(aae_report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )

    if "mgate" in args.components:
        mgate_report = generate_mgate_report(
            commit_sha, generated_at, hardware_profile=args.hardware_profile
        )
        (args.output_dir / "mgate_conformance_report.json").write_text(
            json.dumps(mgate_report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )

    if "containment" in args.components:
        cg_report = generate_containment_report(
            commit_sha, generated_at, hardware_profile=args.hardware_profile
        )
        (args.output_dir / "containment_conformance_report.json").write_text(
            json.dumps(cg_report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )

    if "perception" in args.components:
        pc_report = generate_perception_report(
            commit_sha,
            args.output_dir,
            hil_orin=args.hil_orin,
            trt_engine=args.trt_engine,
            stereo_dataset=args.stereo_dataset,
            worker_cmd=args.worker_cmd,
            hardware_profile=args.hardware_profile,
        )
        (args.output_dir / "perception_conformance_report.json").write_text(
            json.dumps(pc_report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )

    print(
        f"Predicados de conformidade gerados em {args.output_dir} para {REPOSITORY}@{commit_sha[:12]} "
        f"(componentes: {', '.join(args.components)})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
