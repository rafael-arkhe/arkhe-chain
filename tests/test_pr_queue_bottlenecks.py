"""Testes de contrato e integração CLI para o auditor de gargalos da fila de PRs."""

from __future__ import annotations

import io
import json
import re
import subprocess
import sys
import tempfile
import time
import tomllib
import urllib.error
from datetime import UTC, datetime
from email.message import Message
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "pr_queue_bottlenecks.py"

sys.path.insert(0, str(ROOT))
from scripts import pr_queue_bottlenecks as auditor  # noqa: E402

SNAPSHOT_NOW = "2026-12-21T01:41:00Z"


def _run_cli(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SCRIPT), *args],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )


def _build_reference_21_pr_snapshot() -> dict[str, object]:
    """Constrói o snapshot real de 2026-12-21T01:41Z com 21 PRs nos 5 repositórios.

    - rafael-arkhe/arkhe: 8/8 CONFLICTING e STALE_GT_7D (abertos desde 2026-12-14)
    - rafael-arkhe/arkhe-chain: 5/6 CONFLICTING + 1 PR inativo > 48h (STALE_GT_48H)
    - rafael-arkhe/quadratic-agi: 1/1 CONFLICTING
    - rafael-arkhe/arkhe-os: 6/6 CI_INFRA_BLOCKED (steps: []) há > 26h
    - rafael-arkhe/rbb-arkhe: 0 PRs abertos
    """
    prs: list[dict[str, object]] = []

    for number in (501, 487, 486, 481, 479, 467, 458, 455):
        prs.append(
            {
                "repo": "rafael-arkhe/arkhe",
                "number": number,
                "title": f"PR legado #{number} em arkhe",
                "created_at": "2026-12-14T00:00:00Z",
                "updated_at": "2026-12-14T00:00:00Z",
                "mergeable_state": "dirty",
                "labels": [],
                "jobs": [
                    {
                        "name": "ci",
                        "status": "completed",
                        "conclusion": "success",
                        "steps": [{"name": "ok"}],
                    }
                ],
            }
        )

    for number in (1369, 1366, 1360, 1355, 1252):
        prs.append(
            {
                "repo": "rafael-arkhe/arkhe-chain",
                "number": number,
                "title": f"PR conflitante #{number} em arkhe-chain",
                "created_at": "2026-12-19T12:00:00Z",
                "updated_at": "2026-12-19T18:00:00Z",
                "mergeable_state": "dirty",
                "labels": [],
                "jobs": [],
            }
        )

    # 6º PR de arkhe-chain: sem conflito, porém sem atividade há > 48h (STALE_GT_48H)
    prs.append(
        {
            "repo": "rafael-arkhe/arkhe-chain",
            "number": 1350,
            "title": "PR aguardando revisão há 72h",
            "created_at": "2026-12-17T20:00:00Z",
            "updated_at": "2026-12-18T00:00:00Z",
            "mergeable_state": "clean",
            "labels": [],
            "jobs": [
                {
                    "name": "ci",
                    "status": "completed",
                    "conclusion": "success",
                    "steps": [{"name": "test"}],
                }
            ],
        }
    )

    prs.append(
        {
            "repo": "rafael-arkhe/quadratic-agi",
            "number": 568,
            "title": "PR conflitante #568 em quadratic-agi",
            "created_at": "2026-12-19T10:00:00Z",
            "updated_at": "2026-12-19T22:00:00Z",
            "mergeable": "CONFLICTING",
            "labels": [],
            "jobs": [],
        }
    )

    for number in (270, 269, 268, 267, 265, 263):
        prs.append(
            {
                "repo": "rafael-arkhe/arkhe-os",
                "number": number,
                "title": f"PR #{number} bloqueado por infra de CI",
                "created_at": "2026-12-19T20:00:00Z",
                "updated_at": "2026-12-19T22:00:00Z",
                "mergeable_state": "blocked",
                "labels": [],
                "jobs": [{"name": "rust-ci", "status": "queued", "conclusion": None, "steps": []}],
            }
        )

    return {
        "repos": list(auditor.DEFAULT_REPOS),
        "prs": prs,
    }


def test_queue_report_flags_conflicting_and_7d_stale_prs() -> None:
    """Valida via CLI a detecção dos 4 estados de gargalo sobre o snapshot real de 21 PRs."""
    with tempfile.TemporaryDirectory() as tmp_dir:
        tmp = Path(tmp_dir)
        snapshot_path = tmp / "snapshot.json"
        output_json = tmp / "report.json"
        summary_md = tmp / "summary.md"
        snapshot_path.write_text(
            json.dumps(_build_reference_21_pr_snapshot(), indent=2),
            encoding="utf-8",
        )

        result = _run_cli(
            "--input-json",
            str(snapshot_path),
            "--now",
            SNAPSHOT_NOW,
            "--output-json",
            str(output_json),
            "--summary-md",
            str(summary_md),
        )
        assert result.returncode == 0, f"CLI falhou: {result.stderr}"

        report = json.loads(output_json.read_text(encoding="utf-8"))
        assert report["total_open_prs"] == 21
        assert report["total_conflicting_prs"] == 14
        assert report["total_stale_gt_7d_prs"] == 8
        assert report["total_stale_gt_48h_prs"] == 1
        assert report["total_ci_infra_blocked_prs"] == 6
        assert report["conflict_ratio"] == round(14 / 21, 4)
        assert report["conflict_ratio_alert"] is True
        assert report["conflict_ratio_below_target"] is False

        assert report["sla_thresholds"]["stale_warn_hours"] == 48
        assert report["sla_thresholds"]["stale_crit_hours"] == 168
        assert report["sla_thresholds"]["conflict_ratio_warn"] == 0.25

        summaries_by_repo = {item["repo"]: item for item in report["repo_summaries"]}
        assert summaries_by_repo["rafael-arkhe/arkhe"]["conflicting_prs"] == 8
        assert summaries_by_repo["rafael-arkhe/arkhe"]["stale_gt_7d_prs"] == 8
        assert summaries_by_repo["rafael-arkhe/arkhe-chain"]["conflicting_prs"] == 5
        assert summaries_by_repo["rafael-arkhe/arkhe-chain"]["stale_gt_48h_prs"] == 1
        assert summaries_by_repo["rafael-arkhe/quadratic-agi"]["conflicting_prs"] == 1
        assert summaries_by_repo["rafael-arkhe/arkhe-os"]["ci_infra_blocked_prs"] == 6
        assert summaries_by_repo["rafael-arkhe/rbb-arkhe"]["open_prs"] == 0

        ranked = report["ranked_bottlenecks"]
        assert len(ranked) == 21
        top_eight = ranked[:8]
        assert all(item["repo"] == "rafael-arkhe/arkhe" for item in top_eight)
        assert all(
            {"CONFLICTING", "STALE_GT_7D"}.issubset(set(item["bottlenecks"])) for item in top_eight
        )
        assert all(
            {"CONFLICT_GT_24H", "STALE_REVIEW_REQUIRED"}.issubset(set(item["sla_alerts"]))
            for item in top_eight
        )

        markdown = summary_md.read_text(encoding="utf-8")
        assert "14/21" in markdown
        assert "CONFLICTING" in markdown
        assert "STALE_GT_7D" in markdown
        assert "CI_INFRA_BLOCKED" in markdown
        assert "STALE_GT_48H" in markdown


def test_sla_conflict_24h_alert_and_post_triage_target() -> None:
    """Confirma alerta de conflito > 24h e meta saudável (< 15%) após triagem."""
    now = datetime(2026, 12, 21, 1, 41, tzinfo=UTC)
    prs = [
        # 1 conflito recente (10h) -> sem alerta > 24h
        {
            "repo": "rafael-arkhe/arkhe-chain",
            "number": 2001,
            "title": "Conflito recente",
            "created_at": "2026-12-20T15:41:00Z",
            "updated_at": "2026-12-20T15:41:00Z",
            "mergeable_state": "dirty",
        },
        # 9 PRs saudáveis -> taxa de conflito 1/10 = 10% (< 15%)
        *[
            {
                "repo": "rafael-arkhe/arkhe-chain",
                "number": 2010 + i,
                "title": f"PR limpo #{i}",
                "created_at": "2026-12-20T20:00:00Z",
                "updated_at": "2026-12-20T22:00:00Z",
                "mergeable_state": "clean",
            }
            for i in range(9)
        ],
    ]

    report = auditor.analyze_queue_snapshot(prs, now=now)
    assert report.total_open_prs == 10
    assert report.total_conflicting_prs == 1
    assert report.conflict_ratio == 0.1
    assert report.conflict_ratio_alert is False
    assert report.conflict_ratio_below_target is True
    assert report.ranked_bottlenecks[0].sla_alerts == ()


def test_apply_needs_rebase_labels_is_non_destructive_and_skips_existing() -> None:
    """Aplica needs-rebase apenas em PRs conflitantes que ainda não possuem o rótulo."""
    now = datetime(2026, 12, 21, 1, 41, tzinfo=UTC)
    prs = [
        {
            "repo": "rafael-arkhe/arkhe-chain",
            "number": 101,
            "title": "Sem rótulo",
            "created_at": "2026-12-19T00:00:00Z",
            "updated_at": "2026-12-19T00:00:00Z",
            "mergeable_state": "dirty",
            "labels": [{"name": "backend"}],
        },
        {
            "repo": "rafael-arkhe/arkhe-chain",
            "number": 102,
            "title": "Já rotulado",
            "created_at": "2026-12-19T00:00:00Z",
            "updated_at": "2026-12-19T00:00:00Z",
            "mergeable_state": "dirty",
            "labels": [{"name": "needs-rebase"}],
        },
        {
            "repo": "rafael-arkhe/arkhe-chain",
            "number": 103,
            "title": "Limpo",
            "created_at": "2026-12-20T20:00:00Z",
            "updated_at": "2026-12-20T20:00:00Z",
            "mergeable_state": "clean",
            "labels": [],
        },
    ]

    report = auditor.analyze_queue_snapshot(prs, now=now)
    posted: list[tuple[str, int, str]] = []
    applied = auditor.apply_needs_rebase_labels(
        report,
        label_poster=lambda repo, number, label: posted.append((repo, number, label)),
    )

    assert applied == ["rafael-arkhe/arkhe-chain#101"]
    assert posted == [("rafael-arkhe/arkhe-chain", 101, "needs-rebase")]


def test_cli_fails_closed_on_malformed_snapshot() -> None:
    """Garante falha fechada (exit != 0) para snapshot JSON inválido."""
    with tempfile.TemporaryDirectory() as tmp_dir:
        bad_path = Path(tmp_dir) / "bad.json"
        bad_path.write_text('{"unexpected": true}', encoding="utf-8")
        result = _run_cli("--input-json", str(bad_path))
        assert result.returncode != 0
        assert "ERRO:" in result.stderr


def test_analyze_queue_detects_empty_and_duplicate_open_prs() -> None:
    """Valida detecção de PR vazio (changed_files == 0) e pares DUPLICATE_OPEN_PR."""
    now = datetime(2026, 12, 22, 12, 0, tzinfo=UTC)
    prs = [
        # PR vazio explícito (ex.: arkhe-chain#1677)
        {
            "repo": "rafael-arkhe/arkhe-chain",
            "number": 1677,
            "title": "chore(queue): branch vazia sem alteracoes",
            "head_ref": "chore/empty-pr-1677",
            "created_at": "2026-12-22T06:00:00Z",
            "updated_at": "2026-12-22T08:00:00Z",
            "mergeable_state": "clean",
            "changed_files": 0,
            "files": [],
        },
        # Par duplicado por sobreposição de arquivos >= 60% (3/4 = 75%)
        {
            "repo": "rafael-arkhe/arkhe-chain",
            "number": 1680,
            "title": "fix(agievm): endurecer verificacao de recibos",
            "head_ref": "fix/agievm-receipt-hardening",
            "created_at": "2026-12-22T07:00:00Z",
            "updated_at": "2026-12-22T09:00:00Z",
            "mergeable_state": "clean",
            "changed_files": 3,
            "files": [
                "contracts/agievm/src/ActionGate.sol",
                "contracts/agievm/src/ModelRegistry.sol",
                "contracts/agievm/test/ActionGate.t.sol",
            ],
        },
        {
            "repo": "rafael-arkhe/arkhe-chain",
            "number": 1684,
            "title": "feat(contracts): ajustar action gate e testes",
            "head_ref": "feat/contracts-action-gate-update",
            "created_at": "2026-12-22T08:00:00Z",
            "updated_at": "2026-12-22T10:00:00Z",
            "mergeable_state": "clean",
            "changed_files": 4,
            "files": [
                {"filename": "contracts/agievm/src/ActionGate.sol"},
                {"filename": "contracts/agievm/src/ModelRegistry.sol"},
                {"filename": "contracts/agievm/test/ActionGate.t.sol"},
                {"filename": "contracts/agievm/README.md"},
            ],
        },
        # Par duplicado por prefixo normalizado de branch (estilo stitch/jules)
        {
            "repo": "rafael-arkhe/arkhe-chain",
            "number": 1690,
            "title": "ci(guard): validar permissoes de workflow",
            "head": {
                "ref": "stitch/harden-workflow-permissions-aa1-16fe0200-9a8d-4fc2-90fa-cac273b05afe"
            },
            "created_at": "2026-12-22T08:30:00Z",
            "updated_at": "2026-12-22T10:30:00Z",
            "mergeable_state": "clean",
            "changed_files": 1,
            "files": [".github/workflows/ci.yml"],
        },
        {
            "repo": "rafael-arkhe/arkhe-chain",
            "number": 1691,
            "title": "ci(guard): reforcar permissoes minimas no ci",
            "head": {
                "ref": "stitch/harden-workflow-permissions-bb2-99ab1234-1122-3344-5566-abcdef123456"
            },
            "created_at": "2026-12-22T09:00:00Z",
            "updated_at": "2026-12-22T11:00:00Z",
            "mergeable_state": "clean",
            "changed_files": 1,
            "files": [".github/workflows/workflow-lint.yml"],
        },
        # Par duplicado por prefixo normalizado de título ([WIP] / retry)
        {
            "repo": "rafael-arkhe/arkhe",
            "number": 810,
            "title": "feat(runtime): adicionar auditoria de fila deterministica",
            "head_ref": "feat/runtime-queue-audit-primary",
            "created_at": "2026-12-22T07:00:00Z",
            "updated_at": "2026-12-22T10:00:00Z",
            "mergeable_state": "clean",
            "changed_files": 1,
            "files": ["crates/runtime/src/queue.rs"],
        },
        {
            "repo": "rafael-arkhe/arkhe",
            "number": 812,
            "title": "[WIP] feat(runtime): adicionar auditoria de fila deterministica (retry 2)",
            "head_ref": "feat/runtime-queue-audit-alt",
            "created_at": "2026-12-22T09:00:00Z",
            "updated_at": "2026-12-22T11:00:00Z",
            "mergeable_state": "clean",
            "changed_files": 1,
            "files": ["crates/runtime/src/other.rs"],
        },
        # PR não duplicado: sobreposição de arquivos < 60% (1/4 = 25%) e título/branch distintos
        {
            "repo": "rafael-arkhe/arkhe-chain",
            "number": 1695,
            "title": "docs(agievm): atualizar guia de deploy local",
            "head_ref": "docs/agievm-local-deploy-guide",
            "created_at": "2026-12-22T09:30:00Z",
            "updated_at": "2026-12-22T11:30:00Z",
            "mergeable_state": "clean",
            "changed_files": 2,
            "files": [
                "contracts/agievm/src/ActionGate.sol",
                "docs/AGIEVM-DEPLOY.md",
            ],
        },
        # PR em outro repositório com mesmos arquivos/título não deve ser duplicata cross-repo
        {
            "repo": "rafael-arkhe/quadratic-agi",
            "number": 700,
            "title": "fix(agievm): endurecer verificacao de recibos",
            "head_ref": "fix/agievm-receipt-hardening",
            "created_at": "2026-12-22T09:30:00Z",
            "updated_at": "2026-12-22T11:30:00Z",
            "mergeable_state": "clean",
            "changed_files": 3,
            "files": [
                "contracts/agievm/src/ActionGate.sol",
                "contracts/agievm/src/ModelRegistry.sol",
                "contracts/agievm/test/ActionGate.t.sol",
            ],
        },
    ]

    report = auditor.analyze_queue_snapshot(prs, now=now)
    assert report.total_open_prs == 9
    assert report.total_empty_prs == 1
    assert report.total_duplicate_open_prs == 3

    by_key = {(e.repo, e.number): e for e in report.ranked_bottlenecks}

    empty_entry = by_key[("rafael-arkhe/arkhe-chain", 1677)]
    assert empty_entry.changed_files == 0
    assert auditor.BOTTLENECK_EMPTY_PR in empty_entry.bottlenecks
    assert empty_entry.duplicate_of is None

    dup_files = by_key[("rafael-arkhe/arkhe-chain", 1684)]
    assert dup_files.changed_files == 4
    assert auditor.BOTTLENECK_DUPLICATE_OPEN_PR in dup_files.bottlenecks
    assert dup_files.duplicate_of == 1680

    dup_branch = by_key[("rafael-arkhe/arkhe-chain", 1691)]
    assert auditor.BOTTLENECK_DUPLICATE_OPEN_PR in dup_branch.bottlenecks
    assert dup_branch.duplicate_of == 1690

    dup_title = by_key[("rafael-arkhe/arkhe", 812)]
    assert auditor.BOTTLENECK_DUPLICATE_OPEN_PR in dup_title.bottlenecks
    assert dup_title.duplicate_of == 810

    # PRs canônicos, PR com <60% de sobreposição e PR em outro repo não devem ser marcados
    assert ("rafael-arkhe/arkhe-chain", 1680) not in by_key
    assert ("rafael-arkhe/arkhe-chain", 1690) not in by_key
    assert ("rafael-arkhe/arkhe", 810) not in by_key
    assert ("rafael-arkhe/arkhe-chain", 1695) not in by_key
    assert ("rafael-arkhe/quadratic-agi", 700) not in by_key

    summaries = {item.repo: item for item in report.repo_summaries}
    assert summaries["rafael-arkhe/arkhe-chain"].empty_prs == 1
    assert summaries["rafael-arkhe/arkhe-chain"].duplicate_open_prs == 2
    assert summaries["rafael-arkhe/arkhe"].duplicate_open_prs == 1
    assert summaries["rafael-arkhe/quadratic-agi"].duplicate_open_prs == 0

    payload = report.to_dict()
    assert payload["total_empty_prs"] == 1
    assert payload["total_duplicate_open_prs"] == 3
    assert payload["sla_thresholds"]["duplicate_file_overlap_threshold"] == 0.6

    markdown = auditor.render_markdown_summary(report)
    assert "EMPTY_PR" in markdown
    assert "DUPLICATE_OPEN_PR" in markdown
    assert "#1680" in markdown
    assert "#1690" in markdown
    assert "#810" in markdown


SNAPSHOT_30_NOW = "2026-12-22T19:04:00Z"


def _build_reference_30_pr_snapshot_2026_12_22() -> dict[str, object]:
    """Constrói o snapshot de contrato de 30 PRs de 2026-12-22T19:04Z nos 5 repositórios.

    Inclui:
    - PR vazio (changed_files == 0): arkhe-chain#1677 -> EMPTY_PR + SUPERSEDED_BY_MERGED_PR
    - 6 PRs abertos subsumidos por PRs recém-mergeados (>= 60%):
      arkhe-chain#1698 -> #1682, #1695 -> #1681, #1693 -> #1688, #1692 -> #1691,
      arkhe#800 -> #799, quadratic-agi#661 -> #660
    - 3 pares de PRs abertos duplicados (>= 60%, preservando o PR canônico de menor número):
      arkhe-chain#1702 -> #1694, #1703 -> #1700, arkhe#803 -> #802
    - 17 PRs abertos distintos sem duplicação/subsunção (total = 30 PRs abertos)
    """
    open_prs: list[dict[str, object]] = [
        # 1) PR vazio (changed_files == 0)
        {
            "repo": "rafael-arkhe/arkhe-chain",
            "number": 1677,
            "title": "PR vazio após rebase no main",
            "created_at": "2026-12-22T01:00:00Z",
            "updated_at": "2026-12-22T10:00:00Z",
            "mergeable_state": "clean",
            "changed_files": [],
        },
        # 2) Subsumidos por PRs recém-mergeados (arkhe-chain)
        {
            "repo": "rafael-arkhe/arkhe-chain",
            "number": 1698,
            "title": "Fix guardrails workflow #1698",
            "created_at": "2026-12-22T08:00:00Z",
            "updated_at": "2026-12-22T14:00:00Z",
            "mergeable_state": "dirty",
            "files": [
                {"filename": "scripts/check_workflow_permissions.py"},
                {"filename": "scripts/tests/test_check_workflow_permissions.py"},
            ],
        },
        {
            "repo": "rafael-arkhe/arkhe-chain",
            "number": 1695,
            "title": "Fix release gate check #1695",
            "created_at": "2026-12-22T07:00:00Z",
            "updated_at": "2026-12-22T13:00:00Z",
            "mergeable_state": "dirty",
            "files": [
                "scripts/check_release_gates.py",
                "tests/test_release_gates.py",
            ],
        },
        {
            "repo": "rafael-arkhe/arkhe-chain",
            "number": 1693,
            "title": "Sync architecture registry #1693",
            "created_at": "2026-12-22T06:00:00Z",
            "updated_at": "2026-12-22T12:00:00Z",
            "mergeable_state": "clean",
            "files": [
                "architecture-registry.toml",
                "scripts/check_architecture_registry.py",
                "tests/test_architecture_registry.py",
            ],
        },
        {
            "repo": "rafael-arkhe/arkhe-chain",
            "number": 1692,
            "title": "Update connector blueprints #1692",
            "created_at": "2026-12-22T05:00:00Z",
            "updated_at": "2026-12-22T11:00:00Z",
            "mergeable_state": "clean",
            "files": [
                "catalog/connector_blueprints.json",
                "tests/test_connector_blueprints_catalog.py",
            ],
        },
        # 3) Subsumidos em arkhe e quadratic-agi
        {
            "repo": "rafael-arkhe/arkhe",
            "number": 800,
            "title": "Ajustar ptbr_guard #800",
            "created_at": "2026-12-22T04:00:00Z",
            "updated_at": "2026-12-22T12:00:00Z",
            "mergeable_state": "dirty",
            "files": [
                "tools/scripts/ptbr_guard.py",
                "tools/scripts/tests/test_ptbr_guard.py",
            ],
        },
        {
            "repo": "rafael-arkhe/quadratic-agi",
            "number": 661,
            "title": "Corrigir verifier AGIEVM #661",
            "created_at": "2026-12-22T03:00:00Z",
            "updated_at": "2026-12-22T11:00:00Z",
            "mergeable_state": "dirty",
            "files": [
                "tools/agievm_verifier/src/agievm_verifier/verify_receipt.py",
                "tools/agievm_verifier/tests/test_verify_receipt.py",
            ],
        },
        # 4) Pares de PRs abertos duplicados (3 pares = 3 PRs canônicos + 3 duplicatas)
        {
            "repo": "rafael-arkhe/arkhe-chain",
            "number": 1702,
            "title": "Hardening WormGraph MMR (tentativa B)",
            "created_at": "2026-12-22T15:00:00Z",
            "updated_at": "2026-12-22T17:00:00Z",
            "mergeable_state": "clean",
            "files": [
                "crates/arkhe-wormgraph/src/mmr.rs",
                "crates/arkhe-wormgraph/tests/mmr_test.rs",
                "crates/arkhe-wormgraph/src/lib.rs",
            ],
        },
        {
            "repo": "rafael-arkhe/arkhe-chain",
            "number": 1694,
            "title": "Hardening WormGraph MMR (tentativa A)",
            "created_at": "2026-12-22T09:00:00Z",
            "updated_at": "2026-12-22T16:00:00Z",
            "mergeable_state": "clean",
            "files": [
                "crates/arkhe-wormgraph/src/mmr.rs",
                "crates/arkhe-wormgraph/tests/mmr_test.rs",
                "crates/arkhe-wormgraph/README.md",
            ],
        },
        {
            "repo": "rafael-arkhe/arkhe-chain",
            "number": 1703,
            "title": "Auditoria ABI ActionGate (tentativa B)",
            "created_at": "2026-12-22T15:30:00Z",
            "updated_at": "2026-12-22T18:00:00Z",
            "mergeable_state": "clean",
            "files": [
                "contracts/agievm/src/ActionGate.sol",
                "contracts/agievm/test/ActionGate.t.sol",
            ],
        },
        {
            "repo": "rafael-arkhe/arkhe-chain",
            "number": 1700,
            "title": "Auditoria ABI ActionGate (tentativa A)",
            "created_at": "2026-12-22T12:00:00Z",
            "updated_at": "2026-12-22T17:30:00Z",
            "mergeable_state": "clean",
            "files": [
                "contracts/agievm/src/ActionGate.sol",
                "contracts/agievm/test/ActionGate.t.sol",
            ],
        },
        {
            "repo": "rafael-arkhe/arkhe",
            "number": 803,
            "title": "Refatorar zeno_veto (tentativa B)",
            "created_at": "2026-12-22T14:00:00Z",
            "updated_at": "2026-12-22T18:10:00Z",
            "mergeable_state": "clean",
            "files": [
                "core/safety/zeno_veto.c",
                "core/safety/tests/test_zeno_veto.c",
            ],
        },
        {
            "repo": "rafael-arkhe/arkhe",
            "number": 802,
            "title": "Refatorar zeno_veto (tentativa A)",
            "created_at": "2026-12-22T13:00:00Z",
            "updated_at": "2026-12-22T18:05:00Z",
            "mergeable_state": "clean",
            "files": [
                "core/safety/zeno_veto.c",
                "core/safety/tests/test_zeno_veto.c",
            ],
        },
    ]

    # 5) 17 PRs abertos distintos sem duplicação ou subsunção (completando 30 PRs abertos)
    distinct_specs = [
        ("rafael-arkhe/arkhe-chain", 1710, "apps/melodic-lab/src/a.ts"),
        ("rafael-arkhe/arkhe-chain", 1711, "apps/preflight/src/b.ts"),
        ("rafael-arkhe/arkhe-chain", 1712, "apps/arkhe-intra/src/c.ts"),
        ("rafael-arkhe/arkhe-chain", 1713, "contracts/agi-n1/src/SafetyPlane.sol"),
        ("rafael-arkhe/arkhe-chain", 1714, "crates/arkhe-kernel/src/aae.rs"),
        ("rafael-arkhe/arkhe-chain", 1715, "python/arkhe-attestation/src/a.py"),
        ("rafael-arkhe/arkhe-chain", 1716, "ops/multicloud/terraform/main.tf"),
        ("rafael-arkhe/arkhe-chain", 1717, "docs/runbooks/queue.md"),
        ("rafael-arkhe/arkhe", 810, "arkhe-ui/src/app.tsx"),
        ("rafael-arkhe/arkhe", 811, "crates/arkhe-pqc-core/src/lib.rs"),
        ("rafael-arkhe/arkhe", 812, "tools/scripts/audit_guardrails.py"),
        ("rafael-arkhe/arkhe-os", 301, "crates/arkhe-os-wormgraph/src/lib.rs"),
        ("rafael-arkhe/arkhe-os", 302, "crates/arkhe-os-net/src/lib.rs"),
        ("rafael-arkhe/quadratic-agi", 670, "packages/agi-core/src/gate.py"),
        ("rafael-arkhe/quadratic-agi", 671, "packages/agi-n1-stages/src/stage1.py"),
        ("rafael-arkhe/rbb-arkhe", 120, "arkhe/protocol/src/custody.rs"),
        ("rafael-arkhe/rbb-arkhe", 121, "arkhe/python/reference_vectors.py"),
    ]
    for repo, number, path in distinct_specs:
        open_prs.append(
            {
                "repo": repo,
                "number": number,
                "title": f"PR distinto #{number}",
                "created_at": "2026-12-22T10:00:00Z",
                "updated_at": "2026-12-22T18:00:00Z",
                "mergeable_state": "clean",
                "files": [path],
            }
        )

    merged_prs: list[dict[str, object]] = [
        {
            "repo": "rafael-arkhe/arkhe-chain",
            "number": 1682,
            "state": "closed",
            "merged_at": "2026-12-22T12:00:00Z",
            "files": [
                "scripts/check_workflow_permissions.py",
                "scripts/tests/test_check_workflow_permissions.py",
                "AGENTS.md",
            ],
        },
        {
            "repo": "rafael-arkhe/arkhe-chain",
            "number": 1681,
            "state": "closed",
            "merged_at": "2026-12-22T11:30:00Z",
            "files": [
                "scripts/check_release_gates.py",
                "tests/test_release_gates.py",
            ],
        },
        {
            "repo": "rafael-arkhe/arkhe-chain",
            "number": 1688,
            "state": "closed",
            "merged_at": "2026-12-22T10:00:00Z",
            "files": [
                "architecture-registry.toml",
                "scripts/check_architecture_registry.py",
            ],
        },
        {
            "repo": "rafael-arkhe/arkhe-chain",
            "number": 1691,
            "state": "closed",
            "merged_at": "2026-12-22T09:00:00Z",
            "files": [
                "catalog/connector_blueprints.json",
                "tests/test_connector_blueprints_catalog.py",
            ],
        },
        {
            "repo": "rafael-arkhe/arkhe",
            "number": 799,
            "state": "closed",
            "merged_at": "2026-12-22T08:00:00Z",
            "files": [
                "tools/scripts/ptbr_guard.py",
                "tools/scripts/tests/test_ptbr_guard.py",
            ],
        },
        {
            "repo": "rafael-arkhe/quadratic-agi",
            "number": 660,
            "state": "closed",
            "merged_at": "2026-12-22T07:00:00Z",
            "files": [
                "tools/agievm_verifier/src/agievm_verifier/verify_receipt.py",
                "tools/agievm_verifier/tests/test_verify_receipt.py",
            ],
        },
        # PR mergeado fora da janela de 48h -> não deve subsumir PR #1717
        {
            "repo": "rafael-arkhe/arkhe-chain",
            "number": 1500,
            "state": "closed",
            "merged_at": "2026-12-18T00:00:00Z",
            "files": ["docs/runbooks/queue.md"],
        },
    ]

    return {
        "repos": list(auditor.DEFAULT_REPOS),
        "prs": open_prs,
        "merged_prs": merged_prs,
    }


def test_cli_and_analyzer_detect_duplicate_and_superseded_prs() -> None:
    """Valida via CLI (--snapshot-json) a detecção de duplicados, subsumidos e PRs vazios no snapshot de 30 PRs."""
    assert auditor.BOTTLENECK_EMPTY_PR == "EMPTY_PR"
    assert auditor.BOTTLENECK_DUPLICATE_OPEN_PR == "DUPLICATE_OPEN_PR"
    assert auditor.BOTTLENECK_SUPERSEDED_BY_MERGED_PR == "SUPERSEDED_BY_MERGED_PR"
    assert auditor.DUPLICATE_FILE_OVERLAP_THRESHOLD == 0.60
    assert auditor.BOTTLENECK_EMPTY_PR in auditor.ALL_BOTTLENECK_STATES
    assert auditor.BOTTLENECK_DUPLICATE_OPEN_PR in auditor.ALL_BOTTLENECK_STATES
    assert auditor.BOTTLENECK_SUPERSEDED_BY_MERGED_PR in auditor.ALL_BOTTLENECK_STATES

    snapshot = _build_reference_30_pr_snapshot_2026_12_22()
    assert len(snapshot["prs"]) == 30  # type: ignore[arg-type]

    with tempfile.TemporaryDirectory() as tmp_dir:
        tmp = Path(tmp_dir)
        snapshot_path = tmp / "snapshot_30_prs.json"
        output_json = tmp / "report.json"
        summary_md = tmp / "summary.md"
        snapshot_path.write_text(json.dumps(snapshot, indent=2), encoding="utf-8")

        result = _run_cli(
            "--snapshot-json",
            str(snapshot_path),
            "--now",
            SNAPSHOT_30_NOW,
            "--output-json",
            str(output_json),
            "--summary-md",
            str(summary_md),
        )
        assert result.returncode == 0, f"CLI falhou: {result.stderr}"

        report = json.loads(output_json.read_text(encoding="utf-8"))
        assert report["total_open_prs"] == 30
        assert report["total_empty_prs"] == 1
        assert report["total_superseded_prs"] == 7
        assert report["total_duplicate_open_prs"] == 3

        by_key = {(item["repo"], item["number"]): item for item in report["ranked_bottlenecks"]}

        # PR vazio (changed_files == 0)
        empty_pr = by_key[("rafael-arkhe/arkhe-chain", 1677)]
        assert "EMPTY_PR" in empty_pr["bottlenecks"]
        assert "SUPERSEDED_BY_MERGED_PR" in empty_pr["bottlenecks"]
        assert empty_pr["superseded_by"] == []
        assert "fechar-subsumido" in empty_pr["recommended_action"]

        # 6 PRs subsumidos por PRs recém-mergeados
        expected_superseded = {
            ("rafael-arkhe/arkhe-chain", 1698): [1682],
            ("rafael-arkhe/arkhe-chain", 1695): [1681],
            ("rafael-arkhe/arkhe-chain", 1693): [1688],
            ("rafael-arkhe/arkhe-chain", 1692): [1691],
            ("rafael-arkhe/arkhe", 800): [799],
            ("rafael-arkhe/quadratic-agi", 661): [660],
        }
        for key, merged_refs in expected_superseded.items():
            entry = by_key[key]
            assert "SUPERSEDED_BY_MERGED_PR" in entry["bottlenecks"]
            assert entry["superseded_by"] == merged_refs
            assert "fechar-subsumido" in entry["recommended_action"]

        # 3 pares de PRs abertos duplicados (preservando o PR canônico de menor número)
        expected_duplicates = {
            ("rafael-arkhe/arkhe-chain", 1702): 1694,
            ("rafael-arkhe/arkhe-chain", 1703): 1700,
            ("rafael-arkhe/arkhe", 803): 802,
        }
        for key, canonical_ref in expected_duplicates.items():
            entry = by_key[key]
            assert "DUPLICATE_OPEN_PR" in entry["bottlenecks"]
            assert entry["duplicate_of"] == canonical_ref
            assert "consolidar-duplicata" in entry["recommended_action"]

        # PRs canônicos não devem ser marcados como duplicados
        assert ("rafael-arkhe/arkhe-chain", 1694) not in by_key
        assert ("rafael-arkhe/arkhe-chain", 1700) not in by_key
        assert ("rafael-arkhe/arkhe", 802) not in by_key

        # PR #1717 não foi subsumido pelo PR #1500 (> 48h)
        assert ("rafael-arkhe/arkhe-chain", 1717) not in by_key

        summaries = {item["repo"]: item for item in report["repo_summaries"]}
        assert summaries["rafael-arkhe/arkhe-chain"]["empty_prs"] == 1
        assert summaries["rafael-arkhe/arkhe-chain"]["superseded_prs"] == 5
        assert summaries["rafael-arkhe/arkhe-chain"]["duplicate_open_prs"] == 2
        assert summaries["rafael-arkhe/arkhe"]["superseded_prs"] == 1
        assert summaries["rafael-arkhe/arkhe"]["duplicate_open_prs"] == 1
        assert summaries["rafael-arkhe/quadratic-agi"]["superseded_prs"] == 1
        assert summaries["rafael-arkhe/quadratic-agi"]["duplicate_open_prs"] == 0

        markdown = summary_md.read_text(encoding="utf-8")
        assert "EMPTY_PR" in markdown
        assert "DUPLICATE_OPEN_PR" in markdown
        assert "SUPERSEDED_BY_MERGED_PR" in markdown
        assert "fechar-subsumido" in markdown
        assert "consolidar-duplicata" in markdown


def test_overlap_threshold_and_cross_repo_negative_cases() -> None:
    """Garante ausência de falsos positivos abaixo de 60%, entre repositórios ou sem merge."""
    now = datetime(2026, 12, 22, 19, 4, tzinfo=UTC)
    open_prs = [
        # Sobreposição de 1/2 = 50% (< 60%) entre PR #10 e #11 -> NÃO duplicado
        {
            "repo": "rafael-arkhe/arkhe-chain",
            "number": 10,
            "title": "PR 10",
            "created_at": "2026-12-22T10:00:00Z",
            "updated_at": "2026-12-22T15:00:00Z",
            "mergeable_state": "clean",
            "files": ["shared.py", "only_10.py"],
        },
        {
            "repo": "rafael-arkhe/arkhe-chain",
            "number": 11,
            "title": "PR 11",
            "created_at": "2026-12-22T10:00:00Z",
            "updated_at": "2026-12-22T15:00:00Z",
            "mergeable_state": "clean",
            "files": ["shared.py", "only_11.py"],
        },
        # Mesmo caminho em outro repositório -> NÃO duplicado
        {
            "repo": "rafael-arkhe/arkhe",
            "number": 12,
            "title": "PR 12 em outro repo",
            "created_at": "2026-12-22T10:00:00Z",
            "updated_at": "2026-12-22T15:00:00Z",
            "mergeable_state": "clean",
            "files": ["shared.py", "only_10.py"],
        },
        # PR aberto com 4 arquivos vs PR mergeado que só alterou 1 (25% < 60%) -> NÃO subsumido
        {
            "repo": "rafael-arkhe/arkhe-chain",
            "number": 13,
            "title": "PR 13 amplo",
            "created_at": "2026-12-22T10:00:00Z",
            "updated_at": "2026-12-22T15:00:00Z",
            "mergeable_state": "clean",
            "files": ["a.py", "b.py", "c.py", "d.py"],
        },
    ]
    merged_prs = [
        {
            "repo": "rafael-arkhe/arkhe-chain",
            "number": 5,
            "state": "closed",
            "merged_at": "2026-12-22T12:00:00Z",
            "files": ["a.py"],
        },
        # PR fechado sem merge (merged_at=None) -> ignorado
        {
            "repo": "rafael-arkhe/arkhe-chain",
            "number": 6,
            "state": "closed",
            "merged_at": None,
            "files": ["shared.py", "only_10.py"],
        },
    ]

    report = auditor.analyze_queue_snapshot(open_prs, merged_prs=merged_prs, now=now)
    assert report.total_open_prs == 4
    assert report.total_duplicate_open_prs == 0
    assert report.total_superseded_prs == 0
    assert report.ranked_bottlenecks == ()


def test_collect_github_queue_fetches_files_and_recent_merged_prs(monkeypatch: object) -> None:
    """Valida coleta de arquivos alterados e PRs recém-mergeados (48h) em collect_github_queue."""
    now = datetime(2026, 12, 22, 19, 4, tzinfo=UTC)
    responses: dict[str, object] = {
        "https://api.github.com/repos/rafael-arkhe/arkhe-chain/pulls?state=open&per_page=100": [
            {
                "number": 1698,
                "title": "Open PR 1698",
                "html_url": "https://github.com/rafael-arkhe/arkhe-chain/pull/1698",
                "user": {"login": "bot"},
                "created_at": "2026-12-22T08:00:00Z",
                "updated_at": "2026-12-22T14:00:00Z",
                "labels": [],
            },
        ],
        "https://api.github.com/repos/rafael-arkhe/arkhe-chain/pulls/1698": {
            "number": 1698,
            "title": "Open PR 1698",
            "html_url": "https://github.com/rafael-arkhe/arkhe-chain/pull/1698",
            "user": {"login": "bot"},
            "created_at": "2026-12-22T08:00:00Z",
            "updated_at": "2026-12-22T14:00:00Z",
            "mergeable": True,
            "mergeable_state": "clean",
            "changed_files": 2,
            "labels": [],
            "head": {"sha": ""},
        },
        "https://api.github.com/repos/rafael-arkhe/arkhe-chain/pulls/1698/files?per_page=100": [
            {"filename": "scripts/pr_queue_bottlenecks.py"},
            {"filename": "tests/test_pr_queue_bottlenecks.py"},
        ],
        "https://api.github.com/repos/rafael-arkhe/arkhe-chain/pulls?state=closed&sort=updated&direction=desc&per_page=100": [
            {
                "number": 1682,
                "title": "Merged PR 1682",
                "html_url": "https://github.com/rafael-arkhe/arkhe-chain/pull/1682",
                "state": "closed",
                "merged_at": "2026-12-22T12:00:00Z",
                "created_at": "2026-12-22T06:00:00Z",
                "updated_at": "2026-12-22T12:00:00Z",
            },
            {
                "number": 1600,
                "title": "Closed without merge",
                "state": "closed",
                "merged_at": None,
                "created_at": "2026-12-22T01:00:00Z",
                "updated_at": "2026-12-22T12:00:00Z",
            },
            {
                "number": 1400,
                "title": "Old merged PR",
                "state": "closed",
                "merged_at": "2026-12-15T00:00:00Z",
                "created_at": "2026-12-14T00:00:00Z",
                "updated_at": "2026-12-15T00:00:00Z",
            },
        ],
        "https://api.github.com/repos/rafael-arkhe/arkhe-chain/pulls/1682/files?per_page=100": [
            {"filename": "scripts/pr_queue_bottlenecks.py"},
            {"filename": "tests/test_pr_queue_bottlenecks.py"},
        ],
    }

    def fake_request(url: str, **_kwargs: object) -> object:
        assert url in responses, f"URL inesperada: {url}"
        return responses[url]

    monkeypatch.setattr(auditor, "_github_request_json", fake_request)  # type: ignore[attr-defined]
    collected = auditor.collect_github_queue(
        repos=("rafael-arkhe/arkhe-chain",),
        token="test-token",
        now=now,
    )

    report = auditor.analyze_queue_snapshot(
        collected,
        repos=("rafael-arkhe/arkhe-chain",),
        now=now,
    )
    assert report.total_open_prs == 1
    assert report.total_superseded_prs == 1
    assert report.ranked_bottlenecks[0].number == 1698
    assert report.ranked_bottlenecks[0].superseded_by == (1682,)
    assert "SUPERSEDED_BY_MERGED_PR" in report.ranked_bottlenecks[0].bottlenecks


def test_default_repos_covers_architecture_registry_repositories() -> None:
    """Garante que DEFAULT_REPOS cobre todos os repositórios de architecture-registry.toml."""
    registry_path = ROOT / "architecture-registry.toml"
    registry = tomllib.loads(registry_path.read_text(encoding="utf-8"))
    registered_repos = {
        entry["repo"]
        for entry in registry.get("repositories", {}).values()
        if isinstance(entry, dict) and isinstance(entry.get("repo"), str)
    }

    assert "rafael-arkhe/arkhe-solana" in registered_repos
    assert len(auditor.DEFAULT_REPOS) == len(set(auditor.DEFAULT_REPOS))

    missing = registered_repos - set(auditor.DEFAULT_REPOS)
    assert not missing, (
        f"DEFAULT_REPOS omite repositórios registrados em architecture-registry.toml: "
        f"{sorted(missing)}"
    )

    report = auditor.analyze_queue_snapshot(
        [],
        now=datetime(2026, 12, 22, 19, 4, tzinfo=UTC),
    )
    summarized_repos = {summary.repo for summary in report.repo_summaries}
    assert "rafael-arkhe/arkhe-solana" in summarized_repos
    assert registered_repos.issubset(summarized_repos)


def test_default_repos_includes_connected_qvac_repository() -> None:
    """Garante que DEFAULT_REPOS e analyze_queue_snapshot incluem rafael-arkhe/qvac."""
    target_repo = "rafael-arkhe/qvac"

    assert target_repo in auditor.DEFAULT_REPOS
    assert len(auditor.DEFAULT_REPOS) == len(set(auditor.DEFAULT_REPOS))

    now = datetime(2026, 12, 25, 4, 42, tzinfo=UTC)
    empty_report = auditor.analyze_queue_snapshot([], now=now)
    empty_summarized_repos = {summary.repo for summary in empty_report.repo_summaries}
    assert target_repo in empty_summarized_repos

    report = auditor.analyze_queue_snapshot(
        [
            {
                "repo": target_repo,
                "number": 14,
                "title": "fix(registry-server): harden downloader",
                "url": f"https://github.com/{target_repo}/pull/14",
                "author": "rafael-arkhe",
                "created_at": "2026-12-24T20:00:00Z",
                "updated_at": "2026-12-24T21:00:00Z",
                "mergeable_state": "dirty",
                "labels": [],
                "jobs": [],
            }
        ],
        now=now,
    )
    summaries_by_repo = {summary.repo: summary for summary in report.repo_summaries}
    assert target_repo in summaries_by_repo
    assert summaries_by_repo[target_repo].open_prs == 1
    assert summaries_by_repo[target_repo].conflicting_prs == 1
    assert any(
        entry.repo == target_repo
        and entry.number == 14
        and auditor.BOTTLENECK_CONFLICTING in entry.bottlenecks
        for entry in report.ranked_bottlenecks
    )


def test_cli_rejects_duplicate_nfc_nan_and_unknown_keys_in_snapshot() -> None:
    """Consumidor CLI garante rejeição fail-closed AACA/F0.1 para duplicatas, NFC, NaN/Inf e chaves desconhecidas."""
    assert auditor.ALLOWED_SNAPSHOT_ROOT_KEYS == frozenset(
        {"prs", "repos", "merged_prs", "recent_merged_prs"}
    )
    assert auditor.SNAPSHOT_ROOT_ALLOWED_KEYS == auditor.ALLOWED_SNAPSHOT_ROOT_KEYS
    assert "repo" in auditor.SNAPSHOT_PR_ALLOWED_KEYS
    assert "steps" in auditor.SNAPSHOT_JOB_ALLOWED_KEYS

    invalid_cases: list[tuple[str, str]] = [
        (
            "duplicate_key",
            '{"prs": [], "prs": []}',
        ),
        (
            "nfc_collision",
            '{"prs": [{"repo": "rafael-arkhe/arkhe-chain", "number": 1, "title": "PR", '
            '"created_at": "2026-12-20T00:00:00Z", "updated_at": "2026-12-20T00:00:00Z", '
            '"caf\\u00e9": 1, "cafe\\u0301": 2}]}',
        ),
        (
            "nan_constant",
            '{"prs": [{"repo": "rafael-arkhe/arkhe-chain", "number": 1, "title": "PR", '
            '"created_at": "2026-12-20T00:00:00Z", "updated_at": "2026-12-20T00:00:00Z", '
            '"score": NaN}]}',
        ),
        (
            "infinity_constant",
            '{"prs": [{"repo": "rafael-arkhe/arkhe-chain", "number": 1, "title": "PR", '
            '"created_at": "2026-12-20T00:00:00Z", "updated_at": "2026-12-20T00:00:00Z", '
            '"score": Infinity}]}',
        ),
        (
            "unknown_root_key",
            '{"prs": [], "unexpected_root": true}',
        ),
        (
            "unknown_pr_key",
            '{"prs": [{"repo": "rafael-arkhe/arkhe-chain", "number": 1, '
            '"created_at": "2026-12-20T00:00:00Z", "unexpected_field": 123}]}',
        ),
    ]

    with tempfile.TemporaryDirectory() as tmp_dir:
        tmp = Path(tmp_dir)
        for case_name, raw_json in invalid_cases:
            snapshot_path = tmp / f"{case_name}.json"
            output_json = tmp / f"{case_name}_out.json"
            snapshot_path.write_text(raw_json, encoding="utf-8")

            result = _run_cli(
                "--input-json",
                str(snapshot_path),
                "--now",
                SNAPSHOT_NOW,
                "--output-json",
                str(output_json),
            )
            assert result.returncode != 0, (
                f"Caso inválido '{case_name}' deveria falhar em modo fail-closed "
                f"(stdout={result.stdout!r}, stderr={result.stderr!r})"
            )
            assert "ERRO:" in result.stderr, (
                f"CLI deve emitir 'ERRO:' em stderr para caso '{case_name}': {result.stderr}"
            )
            assert not output_json.exists(), (
                f"Relatório não deve ser gravado para snapshot inválido '{case_name}'"
            )

    # allow_nan=False na serialização JSON do relatório
    bad_report = auditor.PrQueueReport(
        generated_at=SNAPSHOT_NOW,
        repos=auditor.DEFAULT_REPOS,
        total_open_prs=0,
        total_conflicting_prs=0,
        total_stale_gt_48h_prs=0,
        total_stale_gt_7d_prs=0,
        total_ci_infra_blocked_prs=0,
        conflict_ratio=float("nan"),
        conflict_ratio_alert=False,
        conflict_ratio_below_target=True,
    )
    try:
        auditor._dumps_strict_json(bad_report.to_dict())
    except ValueError:
        pass
    else:
        raise AssertionError("Serialização JSON deve rejeitar NaN com allow_nan=False")


def test_render_markdown_summary_uses_dynamic_repo_count() -> None:
    """Garante que o cabeçalho Markdown interpola dinamicamente len(report.repos)."""
    now = datetime(2026, 12, 27, 12, 0, tzinfo=UTC)

    default_report = auditor.analyze_queue_snapshot([], now=now)
    default_md = auditor.render_markdown_summary(default_report)
    expected_default_header = (
        f"## Auditoria de Gargalos da Fila de PRs ({len(auditor.DEFAULT_REPOS)} Repositórios Arkhe)"
    )
    assert len(default_report.repos) == len(auditor.DEFAULT_REPOS)
    assert expected_default_header in default_md
    assert "5 Repositórios Arkhe" not in default_md

    subset_repos = ("rafael-arkhe/arkhe", "rafael-arkhe/arkhe-chain")
    subset_report = auditor.analyze_queue_snapshot([], repos=subset_repos, now=now)
    subset_md = auditor.render_markdown_summary(subset_report)
    assert "## Auditoria de Gargalos da Fila de PRs (2 Repositórios Arkhe)" in subset_md


def test_github_request_json_retries_transient_429_and_503_with_backoff(
    monkeypatch: object,
) -> None:
    """Valida retry/backoff exponencial em 429/503 com Retry-After e falha fail-closed ao esgotar."""

    class _FakeResponse:
        def __init__(self, payload: bytes) -> None:
            self._payload = payload

        def read(self) -> bytes:
            return self._payload

        def __enter__(self) -> _FakeResponse:
            return self

        def __exit__(self, *_args: object) -> None:
            return None

    def _make_http_error(
        code: int, body: bytes, retry_after: str | None = None
    ) -> urllib.error.HTTPError:
        headers = Message()
        if retry_after is not None:
            headers["Retry-After"] = retry_after
        return urllib.error.HTTPError(
            url="https://api.github.com/repos/rafael-arkhe/arkhe-chain/pulls",
            code=code,
            msg=f"HTTP {code}",
            hdrs=headers,
            fp=io.BytesIO(body),
        )

    # 1) 429 com Retry-After: 2 -> 503 com backoff exponencial -> 200 OK
    attempts = 0
    sleeps: list[float] = []

    def fake_urlopen_recover(_request: object, timeout: int = 20) -> _FakeResponse:
        nonlocal attempts
        _ = timeout
        attempts += 1
        if attempts == 1:
            raise _make_http_error(429, b'{"message": "rate limit"}', retry_after="2")
        if attempts == 2:
            raise _make_http_error(503, b'{"message": "service unavailable"}')
        return _FakeResponse(b'{"ok": true}')

    monkeypatch.setattr(auditor.urllib.request, "urlopen", fake_urlopen_recover)  # type: ignore[attr-defined]
    result = auditor._github_request_json(
        "https://api.github.com/repos/rafael-arkhe/arkhe-chain/pulls",
        max_retries=3,
        backoff_base_seconds=0.5,
        sleep_fn=sleeps.append,
    )
    assert result == {"ok": True}
    assert attempts == 3
    assert sleeps == [2.0, 1.0]

    # 2) Esgotamento de max_retries -> falha fail-closed com RuntimeError
    exhausted_attempts = 0
    exhausted_sleeps: list[float] = []

    def fake_urlopen_always_503(_request: object, timeout: int = 20) -> _FakeResponse:
        nonlocal exhausted_attempts
        _ = timeout
        exhausted_attempts += 1
        raise _make_http_error(503, b'{"message": "still down"}')

    monkeypatch.setattr(auditor.urllib.request, "urlopen", fake_urlopen_always_503)  # type: ignore[attr-defined]
    try:
        auditor._github_request_json(
            "https://api.github.com/repos/rafael-arkhe/arkhe-chain/pulls",
            max_retries=2,
            backoff_base_seconds=0.25,
            sleep_fn=exhausted_sleeps.append,
        )
    except RuntimeError as exc:
        assert "503" in str(exc)
    else:
        raise AssertionError("Deveria falhar em modo fail-closed após esgotar max_retries.")
    assert exhausted_attempts == 3
    assert exhausted_sleeps == [0.25, 0.5]

    # 3) Erro 404 não-transitório -> falha imediata sem retry/sleep
    non_retryable_attempts = 0
    non_retryable_sleeps: list[float] = []

    def fake_urlopen_404(_request: object, timeout: int = 20) -> _FakeResponse:
        nonlocal non_retryable_attempts
        _ = timeout
        non_retryable_attempts += 1
        raise _make_http_error(404, b'{"message": "not found"}')

    monkeypatch.setattr(auditor.urllib.request, "urlopen", fake_urlopen_404)  # type: ignore[attr-defined]
    try:
        auditor._github_request_json(
            "https://api.github.com/repos/rafael-arkhe/arkhe-chain/pulls/999999",
            max_retries=3,
            backoff_base_seconds=1.0,
            sleep_fn=non_retryable_sleeps.append,
        )
    except RuntimeError as exc:
        assert "404" in str(exc)
    else:
        raise AssertionError("Erro HTTP 404 deve falhar imediatamente sem retry.")
    assert non_retryable_attempts == 1
    assert non_retryable_sleeps == []


def test_collect_github_queue_enforces_max_job_fetches_budget(monkeypatch: object) -> None:
    """Garante validação fail-closed e teto max_job_fetches de chamadas /actions/runs/{id}/jobs."""
    now = datetime(2026, 12, 27, 12, 0, tzinfo=UTC)

    # Validação fail-closed para valores inválidos
    for invalid_budget in (-1, True):
        try:
            auditor.collect_github_queue(
                repos=("rafael-arkhe/arkhe-chain",),
                now=now,
                max_job_fetches=invalid_budget,  # type: ignore[arg-type]
            )
        except ValueError:
            pass
        else:
            raise AssertionError(
                f"max_job_fetches={invalid_budget!r} deveria lançar ValueError fail-closed."
            )

    job_fetch_urls: list[str] = []

    def fake_request(url: str, **_kwargs: object) -> object:
        if url.endswith("/pulls?state=open&per_page=100"):
            return [
                {
                    "number": pr_num,
                    "title": f"PR #{pr_num}",
                    "html_url": f"https://github.com/rafael-arkhe/arkhe-chain/pull/{pr_num}",
                    "user": {"login": "bot"},
                    "created_at": "2026-12-27T10:00:00Z",
                    "updated_at": "2026-12-27T11:00:00Z",
                    "labels": [],
                }
                for pr_num in (101, 102, 103)
            ]
        if "/pulls/" in url and "/files" not in url:
            pr_num = int(url.rsplit("/", 1)[-1])
            return {
                "number": pr_num,
                "title": f"PR #{pr_num}",
                "html_url": f"https://github.com/rafael-arkhe/arkhe-chain/pull/{pr_num}",
                "user": {"login": "bot"},
                "created_at": "2026-12-27T10:00:00Z",
                "updated_at": "2026-12-27T11:00:00Z",
                "mergeable": True,
                "mergeable_state": "clean",
                "changed_files": 0,
                "labels": [],
                "head": {"sha": f"sha-{pr_num}", "ref": f"feat/pr-{pr_num}"},
            }
        if "/actions/runs?" in url:
            return {
                "workflow_runs": [
                    {"id": 1001},
                    {"id": 1002},
                    {"id": 1003},
                ]
            }
        if "/actions/runs/" in url and "/jobs?" in url:
            job_fetch_urls.append(url)
            return {
                "jobs": [
                    {
                        "name": "ci",
                        "status": "completed",
                        "conclusion": "success",
                        "steps": [{"name": "ok"}],
                    }
                ]
            }
        if "state=closed" in url:
            return []
        raise AssertionError(f"URL inesperada: {url}")

    monkeypatch.setattr(auditor, "_github_request_json", fake_request)  # type: ignore[attr-defined]

    collected = auditor.collect_github_queue(
        repos=("rafael-arkhe/arkhe-chain",),
        token="test-token",
        now=now,
        max_job_fetches=4,
    )
    assert len(collected) == 3
    assert len(job_fetch_urls) == 4

    job_fetch_urls.clear()
    collected_zero = auditor.collect_github_queue(
        repos=("rafael-arkhe/arkhe-chain",),
        token="test-token",
        now=now,
        max_job_fetches=0,
    )
    assert len(collected_zero) == 3
    assert len(job_fetch_urls) == 0


def test_analyze_queue_snapshot_indexed_parity_and_linear_scaling(monkeypatch: object) -> None:
    """Verifica paridade exata de duplicados/subsumidos (ordem canônica) e escalabilidade linear em N=600."""
    now = datetime(2026, 12, 27, 12, 0, tzinfo=UTC)

    # 1) Paridade de ordem canônica quando um PR casa com múltiplos canônicos (menor number vence)
    parity_open = [
        {
            "repo": "rafael-arkhe/arkhe-chain",
            "number": 20,
            "title": "feat(queue): consolidar indice invertido deterministico",
            "head_ref": "stitch/queue-index-canonical-aa1-11111111-2222-3333-4444-555555555555",
            "created_at": "2026-12-27T08:00:00Z",
            "updated_at": "2026-12-27T10:00:00Z",
            "mergeable_state": "clean",
            "files": ["scripts/a.py", "scripts/b.py"],
        },
        {
            "repo": "rafael-arkhe/arkhe-chain",
            "number": 30,
            "title": "fix(other): ajuste independente de contrato",
            "head_ref": "fix/other-contract-update",
            "created_at": "2026-12-27T08:30:00Z",
            "updated_at": "2026-12-27T10:30:00Z",
            "mergeable_state": "clean",
            "files": ["scripts/c.py", "scripts/d.py"],
        },
        {
            "repo": "rafael-arkhe/arkhe-chain",
            "number": 40,
            "title": "fix(mixed): tenta casar com branch do #20 e arquivos do #30",
            "head_ref": "stitch/queue-index-canonical-bb2-aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
            "created_at": "2026-12-27T09:00:00Z",
            "updated_at": "2026-12-27T11:00:00Z",
            "mergeable_state": "clean",
            "files": ["scripts/c.py", "scripts/d.py"],
        },
        {
            "repo": "rafael-arkhe/arkhe-chain",
            "number": 50,
            "title": "feat(subsumed): alterado em PR mergeado recente",
            "head_ref": "feat/subsumed-pr-50",
            "created_at": "2026-12-27T09:30:00Z",
            "updated_at": "2026-12-27T11:30:00Z",
            "mergeable_state": "clean",
            "files": ["scripts/merged_only.py", "scripts/merged_helper.py"],
        },
    ]
    parity_merged = [
        {
            "repo": "rafael-arkhe/arkhe-chain",
            "number": 10,
            "state": "closed",
            "merged_at": "2026-12-27T09:00:00Z",
            "files": ["scripts/merged_only.py", "scripts/merged_helper.py", "README.md"],
        }
    ]
    parity_report = auditor.analyze_queue_snapshot(
        parity_open,
        repos=("rafael-arkhe/arkhe-chain",),
        merged_prs=parity_merged,
        now=now,
    )
    parity_by_num = {entry.number: entry for entry in parity_report.ranked_bottlenecks}
    assert parity_by_num[40].duplicate_of == 20
    assert auditor.BOTTLENECK_DUPLICATE_OPEN_PR in parity_by_num[40].bottlenecks
    assert parity_by_num[50].superseded_by == (10,)
    assert auditor.BOTTLENECK_SUPERSEDED_BY_MERGED_PR in parity_by_num[50].bottlenecks
    assert 20 not in parity_by_num
    assert 30 not in parity_by_num

    # 2) Escalabilidade linear em N=600 PRs abertos disjuntos + M=100 PRs mergeados disjuntos
    n_open = 600
    n_merged = 100
    disjoint_open = [
        {
            "repo": "rafael-arkhe/arkhe-chain",
            "number": 1000 + i,
            "title": f"feat(module-{i}): implementar rotina dedicada numero {i}",
            "head_ref": f"feat/module-branch-unique-{i:04d}-abc",
            "created_at": "2026-12-27T09:00:00Z",
            "updated_at": "2026-12-27T11:00:00Z",
            "mergeable_state": "clean",
            "files": [f"src/mod_{i}/file_a.py", f"src/mod_{i}/file_b.py"],
        }
        for i in range(n_open)
    ]
    disjoint_merged = [
        {
            "repo": "rafael-arkhe/arkhe-chain",
            "number": 500 + j,
            "state": "closed",
            "merged_at": "2026-12-27T09:00:00Z",
            "files": [f"merged/mod_{j}/file_a.py", f"merged/mod_{j}/file_b.py"],
        }
        for j in range(n_merged)
    ]

    dup_calls = 0
    overlap_calls = 0
    orig_is_dup = auditor._is_duplicate_pair
    orig_overlap = auditor._file_overlap_score

    def counted_is_dup(**kwargs: object) -> bool:
        nonlocal dup_calls
        dup_calls += 1
        return orig_is_dup(**kwargs)  # type: ignore[arg-type]

    def counted_overlap(*args: object, **kwargs: object) -> float:
        nonlocal overlap_calls
        overlap_calls += 1
        return orig_overlap(*args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(auditor, "_is_duplicate_pair", counted_is_dup)  # type: ignore[attr-defined]
    monkeypatch.setattr(auditor, "_file_overlap_score", counted_overlap)  # type: ignore[attr-defined]

    started = time.perf_counter()
    scale_report = auditor.analyze_queue_snapshot(
        disjoint_open,
        repos=("rafael-arkhe/arkhe-chain",),
        merged_prs=disjoint_merged,
        now=now,
    )
    elapsed_s = time.perf_counter() - started

    assert scale_report.total_open_prs == n_open
    assert scale_report.total_duplicate_open_prs == 0
    assert scale_report.total_superseded_prs == 0
    assert dup_calls == 0, f"Esperado 0 comparações de pares disjuntos, obtido {dup_calls}"
    assert overlap_calls == 0, f"Esperado 0 comparações de overlap disjunto, obtido {overlap_calls}"
    assert elapsed_s < 1.0, f"Escalabilidade linear violada para N={n_open}: {elapsed_s:.3f}s"


_DORA_USES_RE = re.compile(
    r"^[ \t]+uses:\s*rafael-arkhe/arkhe/\.github/workflows/reusable-dora-metrics\.yml@([0-9a-f]{40})\b",
    re.MULTILINE,
)
_DORA_HUB_REF_RE = re.compile(
    r"^[ \t]+hub_ref:\s*['\"]?([0-9a-f]{40})['\"]?\s*(?:#.*)?$",
    re.MULTILINE,
)
DENYLIST_DORA_SHAS = frozenset(
    {
        "da5bb1e39158a8cec5cb6ea2aff2dd05344d6c49",
        "aa95bcbe907f760b990cd5e2db96addb2f72449b",
        "455e57f2468cb7fea51671059a34c870baf2712c",
    }
)


def test_dora_workflow_pin_matches_hub_ref_and_excludes_buggy_revision() -> None:
    """Garante paridade intra-workflow (uses@SHA == hub_ref) e exclusão de SHAs DORA com viés."""
    workflow_path = ROOT / ".github" / "workflows" / "dora-metrics.yml"
    assert workflow_path.is_file(), f"Workflow ausente: {workflow_path}"
    content = workflow_path.read_text(encoding="utf-8")

    uses_match = _DORA_USES_RE.search(content)
    assert uses_match is not None, (
        "dora-metrics.yml deve fixar reusable-dora-metrics.yml por SHA hexadecimal completo de 40 caracteres."
    )
    hub_ref_match = _DORA_HUB_REF_RE.search(content)
    assert hub_ref_match is not None, (
        "dora-metrics.yml deve declarar with.hub_ref com SHA hexadecimal completo de 40 caracteres."
    )

    uses_sha = uses_match.group(1)
    hub_ref_sha = hub_ref_match.group(1)
    assert uses_sha == hub_ref_sha, (
        f"Drift detectado em dora-metrics.yml: uses@{uses_sha} != hub_ref={hub_ref_sha}"
    )
    assert uses_sha not in DENYLIST_DORA_SHAS, (
        f"dora-metrics.yml referencia SHA DORA obsoleto com viés multi-workflow: {uses_sha}"
    )
