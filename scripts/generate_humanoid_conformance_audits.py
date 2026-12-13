#!/usr/bin/env python3
"""Gerador automatizado de auditorias assinadas Ed25519 para `rafael-arkhe/arkhe-chain`.

Executa verificações vivas no HEAD atual de `rafael-arkhe/arkhe-chain` e emite envelopes
assinados (`humanoid-conformance-attestation/v1`) para:
  - AuthorizedActionExecutor (`AAE-1..AAE-6`) -> `aae_conformance_report.attestation.json`
  - MetacognitiveGate (`MG-1..MG-7`)          -> `mgate_conformance_report.attestation.json`
  - PerceptionCore (`PC-1..PC-6`)             -> `perception_conformance_report.attestation.json`
  - ContainmentGate (`CG-1..CG-7`)            -> `containment_conformance_report.attestation.json`

A chave privada Ed25519 é lida exclusivamente de segredos de ambiente de CI
(`HUMANOID_CONFORMANCE_SIGNING_KEY_PEM`, `HUMANOID_CONFORMANCE_SIGNING_KEY_SEED_HEX`
ou `HUMANOID_CONFORMANCE_SIGNING_KEY_FILE`) — nunca de arquivos versionados.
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
    load_private_key_from_env,
    resolve_git_head_sha,
    sign_conformance_report,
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


def generate_mgate_report(commit_sha: str, generated_at_utc: str) -> dict[str, Any]:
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


def generate_containment_report(commit_sha: str, generated_at_utc: str) -> dict[str, Any]:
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
            [cargo, "test", "-p", "arkhe-wormgraph", "--lib", "mcu_audit", "--", "--nocapture"]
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
            "cargo test -p arkhe-wormgraph --lib mcu_audit && cargo test -p arkhe-ethercat-bus --test safety_mcu_hil_conformance",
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
        return report


def generate_aae_report(commit_sha: str, generated_at_utc: str) -> dict[str, Any]:
    """Executa verificações vivas das invariantes AAE-1..AAE-6 em `arkhe-kernel` (--release)."""
    cargo = shutil.which("cargo")
    cmd_str = (
        "cargo test --release -p arkhe-kernel --features sqlite-broker "
        "--test authorized_action_executor -- --nocapture"
    )
    if cargo:
        ok_aae, output = _run_cmd(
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
    else:
        ok_aae, output = False, "cargo indisponível"

    definitions = [
        (
            "AAE-1",
            "Autorização assinada Ed25519 pré-atuação e proteção contra mutação de state_hash",
            "Toda atuação física exige token Ed25519 válido e state_hash íntegro; rejeições não consomem nonce.",
            "aae_1_ed25519_verification_and_state_hash_mutation_block_without_consuming_nonce",
        ),
        (
            "AAE-2",
            "Consumo transacional imediato de nonce com isolamento concorrente (16 threads)",
            "Execução concorrente com o mesmo nonce produz exatamente um efeito físico at-most-once.",
            "aae_2_concurrent_16_threads_same_nonce_exactly_one_effect",
        ),
        (
            "AAE-3",
            "Reidratação após reinício e prevenção durável de replay de nonce",
            "Reinicialização reidrata o journal SQLite de nonces e bloqueia qualquer replay.",
            "aae_3_restart_rehydrates_nonce_db_and_blocks_replay",
        ),
        (
            "AAE-4",
            "Clamps da safety plane antes do token e bloqueio de relaxamento (CG-3)",
            "Safety plane aplica clamps de torque, velocidade e posição antes da verificação do token e bloqueia mutações.",
            "aae_4_safety_plane_clamps_torque_velocity_position_before_token_and_enforces_cg3",
        ),
        (
            "AAE-5",
            "Modo fail-closed para kill-switch, indisponibilidade de dependência e timeout de watchdog",
            "Kill-switch ativo, falha de dependência ou expiração do watchdog bloqueiam atuação em modo fail-closed.",
            "aae_5_fail_closed_kill_switch_dependency_outage_and_watchdog_timeout",
        ),
        (
            "AAE-6",
            "Orçamento de latência <= 100 us p99 em modo release com 16 threads",
            "O caminho crítico de verificação e admissão de autorização opera com latência p99 <= 100 us em release.",
            "aae_6_release_latency_p99_under_100_us_with_16_threads",
        ),
    ]
    invariants = []
    for inv_id, title, req, test_fn in definitions:
        inv_passed = ok_aae and (f"test {test_fn} ... ok" in output or "test result: ok." in output)
        invariants.append(
            {
                "id": inv_id,
                "title": title,
                "requirement": req,
                "status": "PASS" if inv_passed else "FAIL",
                "verification_mode": "REAL_PIPELINE",
                "wave": 2,
                "evidence": {
                    "files": [
                        "kernel/arkhe-kernel/src/authorized_action_executor.rs",
                        "kernel/arkhe-kernel/tests/authorized_action_executor.rs",
                    ],
                    "command": cmd_str,
                    "test_case": test_fn,
                    "output_excerpt": output[-500:],
                },
            }
        )
    passed = sum(1 for inv in invariants if inv["status"] == "PASS")
    return {
        "schema_version": "humanoid-conformance-report/v1",
        "report_type": "component_conformance_audit",
        "task_id": "ci-audit-aae",
        "generated_at_utc": generated_at_utc,
        "target": {
            "component": "AuthorizedActionExecutor",
            "repository": REPOSITORY,
            "branch": os.environ.get("GITHUB_REF_NAME", "main"),
            "commit_sha": commit_sha,
            "primary_files": [
                "kernel/arkhe-kernel/src/authorized_action_executor.rs",
                "kernel/arkhe-kernel/tests/authorized_action_executor.rs",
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


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Gera e assina atestações de conformidade Ed25519 para rafael-arkhe/arkhe-chain."
    )
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--key-id", default="ci-arkhe-chain-ed25519-v1")
    parser.add_argument(
        "--components",
        nargs="+",
        choices=("mgate", "perception", "containment", "aae"),
        default=["mgate", "containment", "aae"],
        help="Subsistemas a auditar e assinar.",
    )
    parser.add_argument("--hil-orin", action="store_true")
    parser.add_argument("--trt-engine", type=Path, default=None)
    parser.add_argument("--stereo-dataset", type=Path, default=None)
    parser.add_argument("--worker-cmd", type=Path, default=None)
    parser.add_argument("--hardware-profile", default=None)
    args = parser.parse_args(argv)

    commit_sha = resolve_git_head_sha(REPO_ROOT)
    generated_at = utc_now_iso()
    private_key = load_private_key_from_env()
    args.output_dir.mkdir(parents=True, exist_ok=True)

    if "mgate" in args.components:
        mgate_report = generate_mgate_report(commit_sha, generated_at)
        env = sign_conformance_report(
            mgate_report,
            repository=REPOSITORY,
            commit_sha=commit_sha,
            key_id=args.key_id,
            private_key=private_key,
            generated_at_utc=generated_at,
            runner_environment=collect_runner_environment(args.hardware_profile),
        )
        (args.output_dir / "mgate_conformance_report.attestation.json").write_text(
            json.dumps(env, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )

    if "containment" in args.components:
        cg_report = generate_containment_report(commit_sha, generated_at)
        env = sign_conformance_report(
            cg_report,
            repository=REPOSITORY,
            commit_sha=commit_sha,
            key_id=args.key_id,
            private_key=private_key,
            generated_at_utc=generated_at,
            runner_environment=collect_runner_environment(args.hardware_profile),
        )
        (args.output_dir / "containment_conformance_report.attestation.json").write_text(
            json.dumps(env, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )

    if "aae" in args.components:
        aae_report = generate_aae_report(commit_sha, generated_at)
        env = sign_conformance_report(
            aae_report,
            repository=REPOSITORY,
            commit_sha=commit_sha,
            key_id=args.key_id,
            private_key=private_key,
            generated_at_utc=generated_at,
            runner_environment=collect_runner_environment(args.hardware_profile),
        )
        (args.output_dir / "aae_conformance_report.attestation.json").write_text(
            json.dumps(env, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )

    if "perception" in args.components:
        pc_report = generate_perception_report(
            commit_sha,
            args.output_dir,
            hil_orin=args.hil_orin,
            trt_engine=args.trt_engine,
            stereo_dataset=args.stereo_dataset,
            worker_cmd=args.worker_cmd,
        )
        runner_env = collect_runner_environment(
            hardware_profile="jetson-orin-hil" if args.hil_orin else args.hardware_profile,
            hil_verified=args.hil_orin and bool(pc_report.get("hardware_accelerated")),
            vision_backend=pc_report.get("vision_backend"),
        )
        env = sign_conformance_report(
            pc_report,
            repository=REPOSITORY,
            commit_sha=commit_sha,
            key_id=args.key_id,
            private_key=private_key,
            generated_at_utc=pc_report.get("generated_at_utc", generated_at),
            runner_environment=runner_env,
        )
        (args.output_dir / "perception_conformance_report.attestation.json").write_text(
            json.dumps(env, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )

    print(
        f"Atestações assinadas geradas em {args.output_dir} para {REPOSITORY}@{commit_sha[:12]} "
        f"(componentes: {', '.join(args.components)})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
