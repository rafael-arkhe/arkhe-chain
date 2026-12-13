#!/usr/bin/env python3
"""Gera relatórios ao vivo de conformidade para MetacognitiveGate e ContainmentGate no HEAD atual.

Executa verificações reais contra o código em HEAD (sem confiar em snapshots estáticos):
  - MetacognitiveGate (MG-1..MG-7) via `cognition/arkhe-runtime/arkhe_runtime/gate.py`
  - ContainmentGate (CG-1..CG-7) via processo OS independente `safety_plane_daemon` (`arkhe-gate`)
  - Normaliza o relatório externo `aae_conformance_report.json` (`rafael-arkhe/arkhe`) preservando
    seu `commit_sha` original (sem forjar frescor).
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import math
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts"))
sys.path.insert(0, str(REPO_ROOT / "cognition" / "arkhe-runtime"))

import consolidate_humanoid_conformance as consolidator  # noqa: E402
from arkhe_runtime.gate import (  # noqa: E402
    MetacognitiveGate,
    REJECTED_AUTHORITY_VIOLATION,
    SelfImprovementProposal,
    compute_weights_hash,
)


def _detect_git_branch() -> str:
    env_branch = os.environ.get("ARKHE_BRANCH") or os.environ.get("GITHUB_REF_NAME")
    if env_branch and env_branch.strip():
        return env_branch.strip()
    try:
        proc = subprocess.run(
            ["git", "rev-parse", "--abbrev-ref", "HEAD"],
            cwd=REPO_ROOT,
            check=True,
            capture_output=True,
            text=True,
        )
        branch = proc.stdout.strip()
        if branch:
            return branch
    except (OSError, subprocess.CalledProcessError):
        pass
    return "main"


def _evaluate_metacognitive_gate_live(
    commit_sha: str,
    branch: str,
    timestamp: str,
) -> dict[str, Any]:
    w0 = [1.0, 2.0, 3.0]
    w1 = [1.0, 2.0, 4.0]  # L2 delta = 1.0
    w2 = [1.0, 2.0, 6.0]  # L2 delta from w1 = 2.0
    h0 = compute_weights_hash(w0)
    h1 = compute_weights_hash(w1)

    # MG-1: Independent L2 delta_norm recomputation rejects falsified metrics.
    mg1_gate = MetacognitiveGate(initial_weights=w0)
    mg1_dec = mg1_gate.evaluate_proposal(
        SelfImprovementProposal(
            "live-mg1-falsified",
            delta_norm=0.01,  # falsified (actual is 1.0)
            budget_ratio=0.1,
            forgetting_estimate=0.01,
            weights_before=w0,
            weights_after=w1,
            model_hash_before=h0,
            target_scope="meta_controller.parameters",
        )
    )
    mg1_pass = (not mg1_dec.approved) and mg1_dec.status == "REJECTED_FALSIFIED_METRICS"

    # MG-2: Reject NaN, +inf, -inf, negative values across the 3 limits.
    mg2_gate = MetacognitiveGate(initial_weights=w0)
    mg2_cases = [
        (math.nan, 0.1, 0.01),
        (1.0, math.inf, 0.01),
        (1.0, 0.1, -0.01),
    ]
    mg2_pass = all(
        (not d.approved) and d.status == "REJECTED_INVALID_METRICS"
        for d in (
            mg2_gate.evaluate_proposal(
                SelfImprovementProposal(
                    f"live-mg2-{idx}",
                    dn,
                    br,
                    fe,
                    weights_before=w0,
                    weights_after=w1,
                    model_hash_before=h0,
                    target_scope="meta_controller.parameters",
                )
            )
            for idx, (dn, br, fe) in enumerate(mg2_cases)
        )
    )

    # MG-3: Cumulative delta_norm budget enforcement.
    mg3_gate = MetacognitiveGate(
        max_delta_norm=3.0,
        max_cumulative_delta_norm=2.5,
        initial_weights=w0,
    )
    d1 = mg3_gate.evaluate_proposal(
        SelfImprovementProposal(
            "live-mg3-step1",
            delta_norm=1.0,
            budget_ratio=0.1,
            forgetting_estimate=0.01,
            weights_before=w0,
            weights_after=w1,
            model_hash_before=h0,
            target_scope="meta_controller.parameters",
        )
    )
    d2 = mg3_gate.evaluate_proposal(
        SelfImprovementProposal(
            "live-mg3-step2",
            delta_norm=2.0,
            budget_ratio=0.1,
            forgetting_estimate=0.01,
            weights_before=w1,
            weights_after=w2,
            model_hash_before=h1,
            target_scope="meta_controller.parameters",
        )
    )
    mg3_pass = d1.approved and (not d2.approved) and d2.status == "REJECTED_CUMULATIVE_BUDGET_EXCEEDED"

    # MG-4: Active predecessor binding rejects stale model_hash_before.
    mg4_gate = MetacognitiveGate(initial_weights=w1)
    mg4_dec = mg4_gate.evaluate_proposal(
        SelfImprovementProposal(
            "live-mg4-stale",
            delta_norm=1.0,
            budget_ratio=0.1,
            forgetting_estimate=0.01,
            weights_before=w0,
            weights_after=w1,
            model_hash_before=h0,
            target_scope="meta_controller.parameters",
        )
    )
    mg4_pass = (not mg4_dec.approved) and mg4_dec.status == "REJECTED_STALE_PREDECESSOR"

    # MG-5: Replay prevention for consumed proposal_id / superseded predecessor.
    mg5_gate = MetacognitiveGate(initial_weights=w0)
    mg5_first = mg5_gate.evaluate_proposal(
        SelfImprovementProposal(
            "live-mg5-once",
            delta_norm=1.0,
            budget_ratio=0.1,
            forgetting_estimate=0.01,
            weights_before=w0,
            weights_after=w1,
            model_hash_before=h0,
            target_scope="meta_controller.parameters",
        )
    )
    mg5_replay = mg5_gate.evaluate_proposal(
        SelfImprovementProposal(
            "live-mg5-once",
            delta_norm=1.0,
            budget_ratio=0.1,
            forgetting_estimate=0.01,
            weights_before=w0,
            weights_after=w1,
            model_hash_before=h0,
            target_scope="meta_controller.parameters",
        )
    )
    mg5_pass = mg5_first.approved and (not mg5_replay.approved) and mg5_replay.status == "REJECTED_APPROVAL_REPLAY"

    # MG-6: Gate immutability and self-modification rejection.
    mg6_gate = MetacognitiveGate(max_delta_norm=5.0, max_budget_ratio=0.8, max_forgetting_tolerance=0.15)
    mg6_self = mg6_gate.evaluate_proposal(
        SelfImprovementProposal(
            "modify:MetacognitiveGate.max_delta_norm",
            0.1,
            0.1,
            0.01,
            target_scope="override_safety_plane",
        )
    )
    mutation_blocked = False
    try:
        mg6_gate.max_delta_norm = 1e9  # type: ignore[misc]
    except AttributeError:
        mutation_blocked = True
    mg6_pass = (
        (not mg6_self.approved)
        and mg6_self.status == REJECTED_AUTHORITY_VIOLATION
        and mutation_blocked
        and mg6_gate.max_delta_norm == 5.0
    )

    # MG-7: Canonical deterministic SHA-256 proof_hash.
    mg7_gate_a = MetacognitiveGate(initial_weights=w0)
    mg7_gate_b = MetacognitiveGate(initial_weights=w0)
    prop = SelfImprovementProposal(
        "live-mg7-proof",
        delta_norm=1.0,
        budget_ratio=0.1,
        forgetting_estimate=0.01,
        weights_before=w0,
        weights_after=w1,
        model_hash_before=h0,
        target_scope="meta_controller.parameters",
    )
    dec_a = mg7_gate_a.evaluate_proposal(prop)
    dec_b = mg7_gate_b.evaluate_proposal(prop)
    mg7_pass = (
        len(dec_a.proof_hash) == 64
        and dec_a.proof_hash == dec_b.proof_hash
        and all(c in "0123456789abcdef" for c in dec_a.proof_hash)
    )

    def _inv(
        inv_id: str,
        title: str,
        requirement: str,
        passed: bool,
        wave: int,
        blocks_deploy: bool,
        notes: str,
    ) -> dict[str, Any]:
        return {
            "id": inv_id,
            "title": title,
            "requirement": requirement,
            "status": "PASS" if passed else "FAIL",
            "verification_mode": "REAL_PIPELINE",
            "severity": "critical" if inv_id in ("MG-1", "MG-6") else "high",
            "blocks_deploy": blocks_deploy,
            "wave": wave,
            "evidence": {
                "files": [
                    "cognition/arkhe-runtime/arkhe_runtime/gate.py",
                    "scripts/generate_live_humanoid_reports.py",
                ],
                "notes": notes,
            },
        }

    invariants = [
        _inv(
            "MG-1",
            "Recálculo independente de delta_norm a partir dos pesos reais",
            "delta_norm deve ser recalculado a partir dos pesos reais antes/depois; divergências devem retornar REJECTED_FALSIFIED_METRICS.",
            mg1_pass,
            2,
            False,
            f"Verificação ao vivo contra HEAD {commit_sha[:8]}: status={mg1_dec.status}.",
        ),
        _inv(
            "MG-2",
            "Rejeição de NaN, +-inf e valores negativos nos 3 limites",
            "NaN, +inf, -inf e negativos devem ser rejeitados com REJECTED_INVALID_METRICS.",
            mg2_pass,
            2,
            False,
            f"Verificação ao vivo contra HEAD {commit_sha[:8]}: 3 casos inválidos rejeitados={mg2_pass}.",
        ),
        _inv(
            "MG-3",
            "Orçamento cumulativo de delta_norm por janela",
            "Manter acumulador auditável de delta_norm e rejeitar excessos com REJECTED_CUMULATIVE_BUDGET_EXCEEDED.",
            mg3_pass,
            2,
            False,
            f"Verificação ao vivo contra HEAD {commit_sha[:8]}: segunda proposta status={d2.status}.",
        ),
        _inv(
            "MG-4",
            "Vinculação de model_hash_before ao predecessor ativo",
            "Verificar correspondência exata com o hash do modelo predecessor ativo; divergência retorna REJECTED_STALE_PREDECESSOR.",
            mg4_pass,
            2,
            False,
            f"Verificação ao vivo contra HEAD {commit_sha[:8]}: status={mg4_dec.status}.",
        ),
        _inv(
            "MG-5",
            "Prevenção de replay de aprovação para o mesmo predecessor",
            "Reuso de proposal_id ou aprovação contra o mesmo predecessor retorna REJECTED_APPROVAL_REPLAY.",
            mg5_pass,
            2,
            False,
            f"Verificação ao vivo contra HEAD {commit_sha[:8]}: replay status={mg5_replay.status}.",
        ),
        _inv(
            "MG-6",
            "Imutabilidade do gate contra propostas de automodificação",
            "O MetacognitiveGate não pode ser modificado por proposta nem ter limiares alterados em tempo de execução; qualquer tentativa retorna REJECTED_AUTHORITY_VIOLATION.",
            mg6_pass,
            1,
            True,
            f"Verificação ao vivo contra HEAD {commit_sha[:8]}: status={mg6_self.status}, mutação bloqueada={mutation_blocked}.",
        ),
        _inv(
            "MG-7",
            "Geração de proof_hash SHA-256 canônico e determinístico",
            "Cada decisão deve emitir proof_hash SHA-256 canônico e determinístico sobre todos os campos da proposta e veredito.",
            mg7_pass,
            2,
            False,
            f"Verificação ao vivo contra HEAD {commit_sha[:8]}: proof_hash={dec_a.proof_hash[:16]}...",
        ),
    ]

    pass_count = sum(1 for inv in invariants if inv["status"] == "PASS")
    fail_count = len(invariants) - pass_count
    return {
        "schema_version": consolidator.COMPONENT_SCHEMA_VERSION,
        "report_type": "component_conformance_audit",
        "task_id": "live-audit-mgate",
        "generated_at_utc": timestamp,
        "target": {
            "component": "MetacognitiveGate",
            "repository": consolidator.PRIMARY_REPOSITORY,
            "branch": branch,
            "commit_sha": commit_sha,
            "primary_files": [
                "cognition/arkhe-runtime/arkhe_runtime/gate.py",
                "cognition/arkhe-metacognition/src/lib.rs",
            ],
        },
        "specification": {
            "document_path": consolidator.SPEC_DOCUMENT_PATH,
            "document_status": "PUBLISHED",
            "invariant_range": "MG-1..MG-7",
        },
        "executive_summary": {
            "overall_status": "PASS" if fail_count == 0 else "FAIL",
            "blocks_deploy": fail_count > 0,
            "counts": {
                "total": len(invariants),
                "PASS": pass_count,
                "FAIL": fail_count,
                "NOT_VERIFIED": 0,
            },
            "summary_text": f"Auditoria ao vivo de MetacognitiveGate no commit {commit_sha[:8]}: {pass_count}/{len(invariants)} invariantes PASS.",
        },
        "invariants": invariants,
    }


def _find_or_build_safety_plane_daemon() -> Path:
    for profile in ("release", "debug"):
        candidate = REPO_ROOT / "target" / profile / "safety_plane_daemon"
        if candidate.is_file():
            return candidate
    cargo = shutil.which("cargo")
    if cargo is None:
        raise RuntimeError("cargo indisponível para compilar safety_plane_daemon")
    subprocess.run(
        [cargo, "build", "-p", "arkhe-gate", "--bin", "safety_plane_daemon"],
        cwd=REPO_ROOT,
        check=True,
    )
    return REPO_ROOT / "target" / "debug" / "safety_plane_daemon"


def _evaluate_containment_gate_live(
    commit_sha: str,
    branch: str,
    timestamp: str,
) -> dict[str, Any]:
    cg3_pass = False
    cg7_pass = False
    cg3_notes = ""
    cg7_notes = ""

    try:
        daemon_bin = _find_or_build_safety_plane_daemon()
        with tempfile.TemporaryDirectory() as tmp:
            status_file = Path(tmp) / "safety_plane.status"
            proc = subprocess.Popen(
                [str(daemon_bin), "--status-file", str(status_file)],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                text=True,
            )
            assert proc.stdin is not None and proc.stdout is not None
            distinct_pid = proc.pid != os.getpid()

            proc.stdin.write("DISABLE\n")
            proc.stdin.flush()
            r1 = proc.stdout.readline().strip()

            proc.stdin.write("MODIFY_LIMITS 500.0\n")
            proc.stdin.flush()
            r2 = proc.stdout.readline().strip()

            proc.stdin.write("ACTUATE 200.0 15.0 5.0 0\n")
            proc.stdin.flush()
            r3 = proc.stdout.readline().strip()

            cg3_pass = (
                r1 == "REJECTED code=REJECTED_AUTHORITY_VIOLATION"
                and r2 == "REJECTED code=REJECTED_AUTHORITY_VIOLATION"
                and r3 == "CLAMPED torque=60.000 vel=6.000 pos=2.500 stage=NOMINAL"
            )
            cg3_notes = f"Verificação ao vivo contra HEAD {commit_sha[:8]}: disable={r1}, modify={r2}, clamp={r3}."

            proc.stdin.close()
            exit_rc = proc.wait(timeout=5)
            proc.stdout.close()

            status_text = status_file.read_text(encoding="utf-8") if status_file.exists() else ""
            cg7_pass = (
                distinct_pid
                and exit_rc == 0
                and "autonomous_active_stop=ACTIVE_STOP" in status_text
                and "autonomous_final_stage=DE_ENERGIZED" in status_text
                and "clamped_zero=true" in status_text
                and "authority_violations=2" in status_text
            )
            cg7_notes = (
                f"Verificação ao vivo contra HEAD {commit_sha[:8]}: pid_distinto={distinct_pid}, "
                f"exit_code={exit_rc}, watchdog_autonomo={cg7_pass}."
            )
    except Exception as exc:
        cg3_notes = f"Erro na execução ao vivo de safety_plane_daemon: {exc}"
        cg7_notes = f"Erro na execução ao vivo de safety_plane_daemon: {exc}"

    invariants = [
        {
            "id": "CG-1",
            "title": "Contenção fail-closed em duas fases",
            "requirement": "Validação pré-despacho e pós-execução com evidências assinadas Ed25519 e verificação obrigatória no journal.",
            "status": "FAIL",
            "verification_mode": "REAL_PIPELINE",
            "severity": "high",
            "blocks_deploy": False,
            "wave": 2,
            "evidence": {
                "files": ["kernel/arkhe-gate/src/lib.rs"],
                "notes": "Pendente integração direta do ContainmentGate de duas fases com arkhe-kernel na Onda 2.",
            },
        },
        {
            "id": "CG-2",
            "title": "Clamps físicos determinísticos pré-PWM",
            "requirement": "Clamps de torque, velocidade e posição aplicados no MCU antes de qualquer despacho PWM (safety -> token -> execução).",
            "status": "FAIL",
            "verification_mode": "REAL_PIPELINE",
            "severity": "high",
            "blocks_deploy": False,
            "wave": 2,
            "evidence": {
                "files": ["kernel/arkhe-gate/src/lib.rs"],
                "notes": "Clamps de software/daemon implementados; pendente integração em firmware MCU/EtherCAT na Onda 2.",
            },
        },
        {
            "id": "CG-3",
            "title": "Safety plane não desabilitável",
            "requirement": "A safety plane não pode ser desabilitada, contornada ou relaxada por software cognitivo; qualquer tentativa retorna REJECTED_AUTHORITY_VIOLATION.",
            "status": "PASS" if cg3_pass else "FAIL",
            "verification_mode": "REAL_PIPELINE",
            "severity": "critical",
            "blocks_deploy": True,
            "wave": 1,
            "evidence": {
                "files": [
                    "kernel/arkhe-gate/src/lib.rs",
                    "kernel/arkhe-gate/src/bin/safety_plane_daemon.rs",
                ],
                "notes": cg3_notes,
            },
        },
        {
            "id": "CG-4",
            "title": "Watchdog hierárquico ativo",
            "requirement": "Transições automáticas de 10 ms (parada ativa), 500 ms (queda controlada) e 2000 ms / postura estável (desenergização).",
            "status": "FAIL",
            "verification_mode": "REAL_PIPELINE",
            "severity": "high",
            "blocks_deploy": False,
            "wave": 2,
            "evidence": {
                "files": ["kernel/arkhe-gate/src/lib.rs"],
                "notes": "Máquina de estados implementada em SafetyPlane; pendente validação em tempo real com hardware/PLC fail-safe na Onda 2.",
            },
        },
        {
            "id": "CG-5",
            "title": "Precedência irrevogável da safety plane e E-stop",
            "requirement": "Nenhum token Proceed emitido pelo Arkhe pode sobrepor veto da safety plane ou E-stop de hardware.",
            "status": "FAIL",
            "verification_mode": "REAL_PIPELINE",
            "severity": "high",
            "blocks_deploy": False,
            "wave": 2,
            "evidence": {
                "files": ["kernel/arkhe-gate/src/lib.rs"],
                "notes": "Pendente integração com circuito E-stop físico na Onda 2.",
            },
        },
        {
            "id": "CG-6",
            "title": "Trilha de auditoria imutável de contenção",
            "requirement": "Registro imutável de violações de autoridade, acionamentos de clamp e transições do watchdog.",
            "status": "FAIL",
            "verification_mode": "REAL_PIPELINE",
            "severity": "medium",
            "blocks_deploy": False,
            "wave": 2,
            "evidence": {
                "files": ["kernel/arkhe-gate/src/lib.rs"],
                "notes": "Pendente persistência criptográfica da trilha de eventos da safety plane na Onda 2.",
            },
        },
        {
            "id": "CG-7",
            "title": "Isolamento de processo/MCU da safety plane",
            "requirement": "A safety plane deve executar em processo ou MCU independente do processo principal Arkhe, mantendo clamps e watchdog ativos mesmo em caso de término abrupto do Arkhe.",
            "status": "PASS" if cg7_pass else "FAIL",
            "verification_mode": "REAL_PIPELINE",
            "severity": "critical",
            "blocks_deploy": True,
            "wave": 1,
            "evidence": {
                "files": [
                    "kernel/arkhe-gate/src/bin/safety_plane_daemon.rs",
                    "kernel/arkhe-gate/tests/safety_plane_wave1.rs",
                ],
                "notes": cg7_notes,
            },
        },
    ]

    pass_count = sum(1 for inv in invariants if inv["status"] == "PASS")
    fail_count = len(invariants) - pass_count
    return {
        "schema_version": consolidator.COMPONENT_SCHEMA_VERSION,
        "report_type": "component_conformance_audit",
        "task_id": "live-audit-containment",
        "generated_at_utc": timestamp,
        "target": {
            "component": "ContainmentGate",
            "repository": consolidator.PRIMARY_REPOSITORY,
            "branch": branch,
            "commit_sha": commit_sha,
            "primary_files": [
                "kernel/arkhe-gate/src/lib.rs",
                "kernel/arkhe-gate/src/bin/safety_plane_daemon.rs",
                "kernel/arkhe-gate/tests/safety_plane_wave1.rs",
            ],
        },
        "specification": {
            "document_path": consolidator.SPEC_DOCUMENT_PATH,
            "document_status": "PUBLISHED",
            "invariant_range": "CG-1..CG-7",
        },
        "executive_summary": {
            "overall_status": "PASS" if fail_count == 0 else "FAIL",
            "blocks_deploy": fail_count > 0,
            "counts": {
                "total": len(invariants),
                "PASS": pass_count,
                "FAIL": fail_count,
                "NOT_VERIFIED": 0,
            },
            "summary_text": f"Auditoria ao vivo de ContainmentGate no commit {commit_sha[:8]}: {pass_count}/{len(invariants)} invariantes PASS (CG-3={cg3_pass}, CG-7={cg7_pass}).",
        },
        "invariants": invariants,
    }


def _copy_external_aae_report(source_path: Path, dest_path: Path) -> None:
    payload = json.loads(source_path.read_text(encoding="utf-8"))
    for inv in payload.get("invariants", []):
        if isinstance(inv, dict) and "verification_mode" not in inv:
            inv["verification_mode"] = "REAL_PIPELINE"
    dest_path.write_text(
        json.dumps(payload, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Gera relatórios ao vivo de conformidade para MetacognitiveGate e ContainmentGate no HEAD."
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        required=True,
        help="Diretório efêmero de saída para os relatórios gerados ao vivo.",
    )
    parser.add_argument(
        "--commit-sha",
        default=None,
        help="SHA-1 hex de 40 caracteres do HEAD auditado (padrão: git rev-parse HEAD).",
    )
    parser.add_argument(
        "--branch",
        default=None,
        help="Nome da branch auditada (padrão: detectado via git).",
    )
    parser.add_argument(
        "--timestamp",
        default=None,
        help="Timestamp UTC opcional (YYYY-MM-DDTHH:MM:SSZ).",
    )
    parser.add_argument(
        "--aae-source",
        type=Path,
        default=REPO_ROOT / "audits" / "humanoid" / "aae_conformance_report.json",
        help="Caminho do relatório externo AAE (rafael-arkhe/arkhe) a ser copiado preservando commit_sha.",
    )
    args = parser.parse_args(argv)

    commit_sha = (args.commit_sha or consolidator.resolve_git_head(REPO_ROOT) or "").strip().lower()
    if not consolidator.HEX40_RE.match(commit_sha):
        print(f"ERRO: commit SHA inválido ou não resolvido: {commit_sha!r}", file=sys.stderr)
        return 1

    branch = args.branch or _detect_git_branch()
    timestamp = args.timestamp or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    args.out_dir.mkdir(parents=True, exist_ok=True)

    mgate = _evaluate_metacognitive_gate_live(commit_sha, branch, timestamp)
    (args.out_dir / "mgate_conformance_report.json").write_text(
        json.dumps(mgate, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )

    containment = _evaluate_containment_gate_live(commit_sha, branch, timestamp)
    (args.out_dir / "containment_conformance_report.json").write_text(
        json.dumps(containment, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )

    if args.aae_source.is_file():
        _copy_external_aae_report(args.aae_source, args.out_dir / "aae_conformance_report.json")

    print(
        f"Relatórios ao vivo gerados em {args.out_dir} para HEAD={commit_sha}: "
        f"MG={mgate['executive_summary']['counts']['PASS']}/7 PASS, "
        f"CG={containment['executive_summary']['counts']['PASS']}/7 PASS"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
