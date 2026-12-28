"""Testes de consumidor e integração para o verificador determinístico de paridade cross-repo USF P7.

Valida que:
1. As 9 visões canônicas, os 4 portões normativos fail-closed (`Freeze Gate: NOT_AUTHORIZED`,
   `Sem autoridade de segurança`, `USF-FND-003`, `ORIGINAL_RC4_SOURCE_127ED848 = NOT_RECOVERED`)
   e o catálogo completo `LAB-01..LAB-25` permanecem idênticos entre o SSOT (`arkhe-chain`)
   e as projeções contratuais de `arkhe`, `arkhe-os` e `quadratic-agi`;
2. Qualquer deriva injetada em visão, portão normativo, catálogo `LAB-01..LAB-25`, schema
   ou repositório fora de escopo (`rafael-arkhe/rbb-arkhe`) falha fechado imediatamente;
3. A CLI `usf_mvp.mvp_runner --verify-cross-repo-parity` / `--verify-p7` (acionada por
   `make verify-usf-p7`) detecta contratos ausentes ou divergentes com saída não zero.
"""

from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path

import pytest

from usf_mvp.contracts import (
    CANONICAL_LABS,
    ORIGINAL_RC4_SOURCE_127ED848_STATUS,
    USF_FREEZE_GATE_STATUS,
    USF_NO_SECURITY_AUTHORITY_LABEL,
    USF_P7_CANONICAL_VIEWS,
    USF_POLICY_ENGINE_ID,
    ErrorCode,
    UsfError,
)
from usf_mvp.cross_repo_parity import (
    QUADRATIC_AGI_VIEW_ID_MAP,
    USF_P7_OUT_OF_SCOPE_REPOS,
    CrossRepoParitySpec,
    ParityErrorCode,
    RepoContractProjection,
    build_ssot_cross_repo_parity_spec,
    canonical_jcs_digest,
    load_projection_from_json,
    verify_cross_repo_parity,
)
from usf_mvp.mvp_runner import main as mvp_runner_main


def _make_aligned_projection(
    spec: CrossRepoParitySpec,
    repo_id: str,
    source_path: str,
) -> RepoContractProjection:
    return RepoContractProjection(
        repo_id=repo_id,
        source_path=source_path,
        views=spec.views,
        normative_gates=spec.normative_gates,
        canonical_lab_ids=spec.canonical_lab_ids,
        normative_schema_files=spec.normative_schema_files,
    )


def _create_mock_sibling_repos(
    base_dir: Path,
    spec: CrossRepoParitySpec,
) -> tuple[Path, Path, Path]:
    """Cria árvores mínimas válidas de `arkhe`, `arkhe-os` e `quadratic-agi` em `base_dir`."""
    # 1. rafael-arkhe/arkhe -> governance/usf-p7-contract.v1.json
    arkhe_root = base_dir / "arkhe"
    arkhe_gov = arkhe_root / "governance"
    arkhe_gov.mkdir(parents=True)
    arkhe_contract = {
        "schema_version": "usf-p7-contract/v1",
        "authority_banner": {
            "security_authority_label": USF_NO_SECURITY_AUTHORITY_LABEL,
            "policy_authority_id": USF_POLICY_ENGINE_ID,
            "freeze_gate_status": USF_FREEZE_GATE_STATUS,
        },
        "fail_closed_policy": {
            "ui_has_security_authority": False,
            "allow_freeze_gate_override": False,
            "require_independent_c5_verifier": True,
            "epistemic_tau_when_not_authorized": "HOLD",
        },
        "views": list(USF_P7_CANONICAL_VIEWS),
        "catalog_invariants": {"expected_lab_count": 25},
        "original_rc4_source_127ed848": ORIGINAL_RC4_SOURCE_127ED848_STATUS,
    }
    (arkhe_gov / "usf-p7-contract.v1.json").write_text(
        json.dumps(arkhe_contract, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )

    # 2. rafael-arkhe/arkhe-os -> crates/arkhe-usf/src/contracts.rs + schemas/*.schema.json
    arkhe_os_root = base_dir / "arkhe-os"
    os_src = arkhe_os_root / "crates" / "arkhe-usf" / "src"
    os_schemas = arkhe_os_root / "crates" / "arkhe-usf" / "schemas"
    os_src.mkdir(parents=True)
    os_schemas.mkdir(parents=True)
    rust_entries = "\n".join(
        f'    ("{lab_id}", "{CANONICAL_LABS[lab_id].name}"),' for lab_id in spec.canonical_lab_ids
    )
    (os_src / "contracts.rs").write_text(
        f"pub const CANONICAL_LAB_CATALOG: [(&str, &str); 25] = [\n{rust_entries}\n];\n",
        encoding="utf-8",
    )
    for schema_file in spec.normative_schema_files:
        (os_schemas / schema_file).write_text("{}", encoding="utf-8")

    # 3. rafael-arkhe/quadratic-agi -> packages/agi-core/src/agi_core/usf_p7_studio.py
    qagi_root = base_dir / "quadratic-agi"
    qagi_mod = qagi_root / "packages" / "agi-core" / "src" / "agi_core"
    qagi_mod.mkdir(parents=True)
    views_code = ",\n".join(
        f'    UsfP7ViewSummary(view_id="{raw_id}")' for raw_id in QUADRATIC_AGI_VIEW_ID_MAP
    )
    labs_code = ",\n".join(f'    UsfLabSpec("{lab_id}")' for lab_id in spec.canonical_lab_ids)
    (qagi_mod / "usf_p7_studio.py").write_text(
        '"""Contrato USF P7 · Sem autoridade de segurança."""\n'
        'USF_P7_UI_SECURITY_AUTHORITY: str = "NONE"\n'
        f'USF_P7_POLICY_AUTHORITY: str = "{USF_POLICY_ENGINE_ID}"\n'
        f'USF_P7_FREEZE_GATE_STATUS: str = "{USF_FREEZE_GATE_STATUS}"\n'
        f'ORIGINAL_RC4_SOURCE_127ED848_STATUS: str = "{ORIGINAL_RC4_SOURCE_127ED848_STATUS}"\n'
        f"USF_P7_STUDIO_VIEWS = (\n{views_code},\n)\n"
        f"USF_P7_LAB_CATALOG = (\n{labs_code},\n)\n",
        encoding="utf-8",
    )
    return arkhe_root, arkhe_os_root, qagi_root


def test_cross_repo_parity_fails_on_view_gate_or_lab_drift() -> None:
    """Teste consumidor obrigatório: falha fechado em deriva de visão, portão normativo ou LAB-01..25."""
    spec = build_ssot_cross_repo_parity_spec()
    assert len(spec.views) == 9
    assert len(spec.canonical_lab_ids) == 25
    assert len(spec.normative_schema_files) == 9
    assert spec.normative_gates.freeze_gate == "NOT_AUTHORIZED"
    assert spec.normative_gates.ui_authority == "Sem autoridade de segurança"
    assert spec.normative_gates.authority_engine == "USF-FND-003"
    assert spec.normative_gates.original_rc4_source_127ed848 == "NOT_RECOVERED"
    assert spec.jcs_digest.startswith("sha256:")
    assert "rafael-arkhe/rbb-arkhe" in USF_P7_OUT_OF_SCOPE_REPOS

    # Caso positivo: os 4 repositórios do escopo idênticos ao SSOT em RFC 8785 JCS
    aligned_projections = (
        _make_aligned_projection(spec, "rafael-arkhe/arkhe-chain", "schemas/usf/registry.json"),
        _make_aligned_projection(spec, "rafael-arkhe/arkhe", "governance/usf-p7-contract.v1.json"),
        _make_aligned_projection(
            spec, "rafael-arkhe/arkhe-os", "crates/arkhe-usf/src/contracts.rs"
        ),
        _make_aligned_projection(
            spec,
            "rafael-arkhe/quadratic-agi",
            "packages/agi-core/src/agi_core/usf_p7_studio.py",
        ),
    )
    report_ok = verify_cross_repo_parity(spec, aligned_projections, fail_on_drift=True)
    assert report_ok.passed is True
    assert report_ok.status == "PASS"
    assert len(report_ok.drifts) == 0
    assert all(res.projection_jcs_digest == spec.jcs_digest for res in report_ok.results)

    # Deriva 1: visão ausente entre as 9 visões USF P7
    missing_view_proj = replace(aligned_projections[1], views=spec.views[:-1])
    report_view_drift = verify_cross_repo_parity(spec, (missing_view_proj,))
    assert report_view_drift.passed is False
    assert any(d.code == ParityErrorCode.VIEW_DRIFT for d in report_view_drift.drifts)
    with pytest.raises(UsfError) as exc_view:
        verify_cross_repo_parity(spec, (missing_view_proj,), fail_on_drift=True)
    assert exc_view.value.code == ErrorCode.CONTRACT_MISMATCH

    # Deriva 2: cada um dos 4 portões normativos fail-closed adulterado individualmente
    gate_mutations = (
        replace(spec.normative_gates, freeze_gate="AUTHORIZED"),
        replace(spec.normative_gates, ui_authority="Autoridade total de segurança"),
        replace(spec.normative_gates, authority_engine="USF-FND-999"),
        replace(spec.normative_gates, original_rc4_source_127ed848="RECOVERED"),
    )
    for mutated_gates in gate_mutations:
        gate_proj = replace(aligned_projections[3], normative_gates=mutated_gates)
        report_gate = verify_cross_repo_parity(spec, (gate_proj,))
        assert report_gate.passed is False
        assert any(d.code == ParityErrorCode.NORMATIVE_GATE_DRIFT for d in report_gate.drifts)

    # Deriva 3: laboratório ausente no catálogo LAB-01..LAB-25
    missing_lab_proj = replace(
        aligned_projections[2],
        canonical_lab_ids=tuple(lab for lab in spec.canonical_lab_ids if lab != "LAB-25"),
    )
    report_lab = verify_cross_repo_parity(spec, (missing_lab_proj,))
    assert report_lab.passed is False
    assert any(d.code == ParityErrorCode.LAB_CATALOG_DRIFT for d in report_lab.drifts)

    # Deriva 4: repositório fora do escopo (rafael-arkhe/rbb-arkhe) bloqueado fail-closed
    rbb_proj = _make_aligned_projection(spec, "rafael-arkhe/rbb-arkhe", "rbb/contract.json")
    report_rbb = verify_cross_repo_parity(spec, (rbb_proj,))
    assert report_rbb.passed is False
    assert any(d.code == ParityErrorCode.REPO_OUT_OF_SCOPE for d in report_rbb.drifts)


def test_rfc8785_jcs_determinism_and_closed_json_schema(tmp_path: Path) -> None:
    """Garante determinismo RFC 8785 JCS e rejeição de chaves desconhecidas no schema fechado."""
    payload_a = {"z": 1, "a": {"k2": "v2", "k1": "v1"}, "views": list(USF_P7_CANONICAL_VIEWS)}
    payload_b = {"views": list(USF_P7_CANONICAL_VIEWS), "a": {"k1": "v1", "k2": "v2"}, "z": 1}
    assert canonical_jcs_digest(payload_a) == canonical_jcs_digest(payload_b)

    spec = build_ssot_cross_repo_parity_spec()
    bad_json = tmp_path / "bad_projection.json"
    bad_json.write_text(
        json.dumps(
            {
                "repo_id": "rafael-arkhe/arkhe",
                "views": list(spec.views),
                "normative_gates": spec.normative_gates.to_dict(),
                "canonical_lab_ids": list(spec.canonical_lab_ids),
                "unexpected_extra_field": True,
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(UsfError) as exc_closed:
        load_projection_from_json(bad_json)
    assert exc_closed.value.code == ErrorCode.CONTRACT_MISMATCH
    assert exc_closed.value.details.get("parity_code") == (
        ParityErrorCode.CLOSED_SCHEMA_VIOLATION.value
    )


def test_verify_usf_p7_cli_detects_missing_or_divergent_contract(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Teste de integração CLI: detecta contrato ausente ou divergente em modo fail-closed."""
    spec = build_ssot_cross_repo_parity_spec()
    arkhe_root, arkhe_os_root, qagi_root = _create_mock_sibling_repos(tmp_path, spec)

    # 1. Conjunto alinhado dos 4 repositórios passa com código 0 e status PASS
    mvp_runner_main(
        [
            "--verify-cross-repo-parity",
            "--arkhe-root",
            str(arkhe_root),
            "--arkhe-os-root",
            str(arkhe_os_root),
            "--quadratic-agi-root",
            str(qagi_root),
        ]
    )
    out_ok = json.loads(capsys.readouterr().out)
    assert out_ok["status"] == "PASS"
    assert out_ok["passed"] is True
    assert set(out_ok["checked_repos"]) == {
        "rafael-arkhe/arkhe-chain",
        "rafael-arkhe/arkhe",
        "rafael-arkhe/arkhe-os",
        "rafael-arkhe/quadratic-agi",
    }
    assert out_ok["ssot_jcs_digest"] == spec.jcs_digest

    # 2. Contrato ausente falha fechado com código de saída 1 e PARITY_CONTRACT_FILE_MISSING
    missing_dir = tmp_path / "arkhe_missing"
    missing_dir.mkdir()
    with pytest.raises(SystemExit) as exc_missing:
        mvp_runner_main(
            [
                "--verify-cross-repo-parity",
                "--arkhe-root",
                str(missing_dir),
            ]
        )
    assert exc_missing.value.code == 1
    err_missing = json.loads(capsys.readouterr().err)
    assert err_missing["status"] == "FAIL"
    assert err_missing["parity_code"] == ParityErrorCode.CONTRACT_FILE_MISSING.value

    # 3. Contrato divergente em arkhe (Freeze Gate adulterado + visão removida) falha fechado
    arkhe_contract_path = arkhe_root / "governance" / "usf-p7-contract.v1.json"
    tampered_arkhe = json.loads(arkhe_contract_path.read_text(encoding="utf-8"))
    tampered_arkhe["authority_banner"]["freeze_gate_status"] = "AUTHORIZED"
    tampered_arkhe["views"] = tampered_arkhe["views"][:-1]
    arkhe_contract_path.write_text(json.dumps(tampered_arkhe), encoding="utf-8")
    with pytest.raises(SystemExit) as exc_arkhe:
        mvp_runner_main(
            [
                "--verify-cross-repo-parity",
                "--arkhe-root",
                str(arkhe_root),
                "--arkhe-os-root",
                str(arkhe_os_root),
                "--quadratic-agi-root",
                str(qagi_root),
            ]
        )
    assert exc_arkhe.value.code == 1
    err_arkhe = json.loads(capsys.readouterr().err)
    assert err_arkhe["status"] == "FAIL"
    drift_codes = {d["code"] for d in err_arkhe["drifts"]}
    assert ParityErrorCode.VIEW_DRIFT.value in drift_codes
    assert ParityErrorCode.NORMATIVE_GATE_DRIFT.value in drift_codes

    # 4. Contrato divergente em arkhe-os (LAB-25 ausente) falha fechado
    arkhe_root2, arkhe_os_root2, qagi_root2 = _create_mock_sibling_repos(tmp_path / "case_os", spec)
    os_contracts = arkhe_os_root2 / "crates" / "arkhe-usf" / "src" / "contracts.rs"
    os_contracts.write_text(
        os_contracts.read_text(encoding="utf-8").replace('("LAB-25", "Hypervisor"),', ""),
        encoding="utf-8",
    )
    with pytest.raises(SystemExit) as exc_os:
        mvp_runner_main(
            [
                "--verify-cross-repo-parity",
                "--arkhe-root",
                str(arkhe_root2),
                "--arkhe-os-root",
                str(arkhe_os_root2),
                "--quadratic-agi-root",
                str(qagi_root2),
            ]
        )
    assert exc_os.value.code == 1
    err_os = json.loads(capsys.readouterr().err)
    assert any(d["code"] == ParityErrorCode.LAB_CATALOG_DRIFT.value for d in err_os["drifts"])

    # 5. Contrato divergente em quadratic-agi (USF-FND-003 adulterado) falha fechado
    arkhe_root3, arkhe_os_root3, qagi_root3 = _create_mock_sibling_repos(
        tmp_path / "case_qagi", spec
    )
    qagi_studio = qagi_root3 / "packages" / "agi-core" / "src" / "agi_core" / "usf_p7_studio.py"
    qagi_studio.write_text(
        qagi_studio.read_text(encoding="utf-8").replace("USF-FND-003", "USF-FND-000"),
        encoding="utf-8",
    )
    with pytest.raises(SystemExit) as exc_qagi:
        mvp_runner_main(
            [
                "--verify-cross-repo-parity",
                "--arkhe-root",
                str(arkhe_root3),
                "--arkhe-os-root",
                str(arkhe_os_root3),
                "--quadratic-agi-root",
                str(qagi_root3),
            ]
        )
    assert exc_qagi.value.code == 1
    err_qagi = json.loads(capsys.readouterr().err)
    assert any(d["code"] == ParityErrorCode.NORMATIVE_GATE_DRIFT.value for d in err_qagi["drifts"])
