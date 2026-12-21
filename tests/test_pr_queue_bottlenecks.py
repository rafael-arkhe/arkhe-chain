"""Testes de contrato e integração CLI para o auditor de gargalos da fila de PRs."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from datetime import UTC, datetime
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
