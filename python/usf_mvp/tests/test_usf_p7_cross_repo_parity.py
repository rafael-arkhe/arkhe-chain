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

import hashlib
import json
import shutil
import subprocess
import sys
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
    load_usf_schema_registry,
    strict_json_loads,
)
from usf_mvp.cross_repo_parity import (
    AGI_VERIFIABLE_CHECKLIST_BY_ID,
    AGI_VERIFIABLE_CHECKLIST_CATALOG,
    AGI_VERIFIABLE_CHECKLIST_ITEM_IDS,
    AGI_VERIFIABLE_DOMAIN_NAMES,
    AGI_VERIFIABLE_DOMAINS,
    AGI_VERIFIABLE_ITEMS_BY_DOMAIN,
    QUADRATIC_AGI_VIEW_ID_MAP,
    USF_FREEZE_GATE_O06_AUTHORIZED_STATUS,
    USF_FREEZE_GATE_O06_BLOCKED_STATUS,
    USF_P7_OUT_OF_SCOPE_REPOS,
    ChecklistItemEvidence,
    CrossRepoParitySpec,
    ParityErrorCode,
    RepoContractProjection,
    build_ssot_cross_repo_parity_spec,
    canonical_jcs_digest,
    evaluate_freeze_gate_o06,
    extract_arkhe_projection,
    load_projection_from_json,
    verify_cross_repo_parity,
    verify_workspace_cross_repo_parity,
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


def _make_full_o06_evidences() -> tuple[ChecklistItemEvidence, ...]:
    """Constrói evidências independentes válidas para todos os 48 itens (`F-01..O-06`)."""
    return tuple(
        ChecklistItemEvidence(
            item_id=item.item_id,
            domain=item.domain,
            status="VERIFIED",
            verifier_id="usf://verifier/INDEPENDENT/auditor-v1",
            producer_id="usf://runtime/PRODUCER/executor-v1",
            evidence_digest=canonical_jcs_digest(
                {"item_id": item.item_id, "domain": item.domain, "status": "VERIFIED"}
            ),
            independent_verified=True,
        )
        for item in AGI_VERIFIABLE_CHECKLIST_CATALOG
    )


def test_verifiable_checklist_catalog_48_items_8_domains() -> None:
    """Valida integridade estrutural do catálogo canônico de 48 itens / 8 domínios (`F-01..O-06`)."""
    spec = build_ssot_cross_repo_parity_spec()
    assert AGI_VERIFIABLE_DOMAINS == ("F", "E", "V", "R", "S", "G", "P", "O")
    assert len(AGI_VERIFIABLE_DOMAINS) == 8
    assert set(AGI_VERIFIABLE_DOMAIN_NAMES.keys()) == set(AGI_VERIFIABLE_DOMAINS)
    assert len(AGI_VERIFIABLE_CHECKLIST_CATALOG) == 48
    assert len(AGI_VERIFIABLE_CHECKLIST_BY_ID) == 48
    assert len(AGI_VERIFIABLE_CHECKLIST_ITEM_IDS) == 48
    assert AGI_VERIFIABLE_CHECKLIST_ITEM_IDS[0] == "F-01"
    assert AGI_VERIFIABLE_CHECKLIST_ITEM_IDS[-1] == "O-06"
    assert spec.verifiable_domains == AGI_VERIFIABLE_DOMAINS
    assert spec.verifiable_checklist_ids == AGI_VERIFIABLE_CHECKLIST_ITEM_IDS

    for domain in AGI_VERIFIABLE_DOMAINS:
        expected_ids = tuple(f"{domain}-0{idx}" for idx in range(1, 7))
        assert AGI_VERIFIABLE_ITEMS_BY_DOMAIN[domain] == expected_ids


def test_freeze_gate_o06_fail_closed_invariants(tmp_path: Path) -> None:
    """Trava O-06 permanece FREEZE_NOT_AUTHORIZED sem 48 evidências independentes e teste negativo."""
    # 1. Sem evidências -> FREEZE_NOT_AUTHORIZED e erro fail-closed
    empty_report = evaluate_freeze_gate_o06(())
    assert empty_report.gate_id == "O-06"
    assert empty_report.authorized is False
    assert empty_report.freeze_status == USF_FREEZE_GATE_O06_BLOCKED_STATUS
    assert empty_report.missing_domains == AGI_VERIFIABLE_DOMAINS
    assert len(empty_report.missing_item_ids) == 48
    with pytest.raises(UsfError) as exc_empty:
        evaluate_freeze_gate_o06((), fail_closed=True)
    assert exc_empty.value.code == ErrorCode.POLICY_DENIED
    assert exc_empty.value.details.get("parity_code") == (
        ParityErrorCode.FREEZE_GATE_O06_BLOCKED.value
    )

    full_evidences = _make_full_o06_evidences()

    # 2. 48 evidências válidas sem confirmação do teste negativo de remoção -> bloqueado
    no_neg_report = evaluate_freeze_gate_o06(
        full_evidences,
        negative_domain_removal_test_passed=False,
    )
    assert no_neg_report.authorized is False
    assert no_neg_report.freeze_status == USF_FREEZE_GATE_O06_BLOCKED_STATUS
    assert any(err.code == ParityErrorCode.FREEZE_GATE_O06_BLOCKED for err in no_neg_report.errors)

    # 3. Auto-atestação (V-02), digest inválido, status != VERIFIED, não independente, duplicado e desconhecido
    bad_variants = (
        replace(full_evidences[0], verifier_id=full_evidences[0].producer_id),
        replace(full_evidences[0], independent_verified=False),
        replace(full_evidences[0], evidence_digest="sha256:invalido"),
        replace(full_evidences[0], status="DECLARED"),
    )
    for bad_ev in bad_variants:
        mutated = (bad_ev, *full_evidences[1:])
        bad_report = evaluate_freeze_gate_o06(
            mutated,
            negative_domain_removal_test_passed=True,
        )
        assert bad_report.authorized is False
        assert bad_report.freeze_status == USF_FREEZE_GATE_O06_BLOCKED_STATUS
        assert "F-01" in bad_report.invalid_item_ids
        assert any(
            err.code == ParityErrorCode.CHECKLIST_EVIDENCE_INVALID for err in bad_report.errors
        )

    dup_report = evaluate_freeze_gate_o06(
        (*full_evidences, full_evidences[0]),
        negative_domain_removal_test_passed=True,
    )
    assert dup_report.authorized is False
    assert "F-01" in dup_report.invalid_item_ids

    unknown_ev = replace(full_evidences[0], item_id="Z-99", domain="Z")
    unknown_report = evaluate_freeze_gate_o06(
        (*full_evidences, unknown_ev),
        negative_domain_removal_test_passed=True,
    )
    assert unknown_report.authorized is False
    assert "Z-99" in unknown_report.invalid_item_ids

    # 4. 48 evidências independentes válidas + teste negativo confirmado -> FREEZE_AUTHORIZED
    ok_report = evaluate_freeze_gate_o06(
        full_evidences,
        negative_domain_removal_test_passed=True,
        fail_closed=True,
    )
    assert ok_report.authorized is True
    assert ok_report.freeze_status == USF_FREEZE_GATE_O06_AUTHORIZED_STATUS
    assert ok_report.verified_domains == AGI_VERIFIABLE_DOMAINS
    assert ok_report.missing_domains == ()
    assert len(ok_report.verified_item_ids) == 48
    assert ok_report.jcs_digest.startswith("sha256:")

    # 5. Integração com verify_workspace_cross_repo_parity(enforce_freeze_gate_o06=True)
    spec = build_ssot_cross_repo_parity_spec()
    arkhe_root, arkhe_os_root, qagi_root = _create_mock_sibling_repos(tmp_path / "o06_ws", spec)
    with pytest.raises(UsfError) as exc_ws_blocked:
        verify_workspace_cross_repo_parity(
            arkhe_root=arkhe_root,
            arkhe_os_root=arkhe_os_root,
            quadratic_agi_root=qagi_root,
            checklist_evidences=full_evidences[:-1],
            enforce_freeze_gate_o06=True,
            negative_domain_removal_test_passed=True,
        )
    assert exc_ws_blocked.value.code == ErrorCode.POLICY_DENIED

    ws_report = verify_workspace_cross_repo_parity(
        arkhe_root=arkhe_root,
        arkhe_os_root=arkhe_os_root,
        quadratic_agi_root=qagi_root,
        checklist_evidences=full_evidences,
        enforce_freeze_gate_o06=True,
        negative_domain_removal_test_passed=True,
    )
    assert ws_report.passed is True


@pytest.mark.parametrize(
    "bad_digest",
    [
        canonical_jcs_digest({"item_id": "F-01", "domain": "F", "status": "VERIFIED"}) + "\n",
        "sha256:" + "0" * 64,
        "sha256:" + "a" * 64,
        "sha256:" + "f" * 64,
    ],
)
def test_freeze_gate_o06_rejects_trailing_newline_and_uniform_placeholder_digests(
    bad_digest: str,
) -> None:
    """Trava O-06 (USF-I02) rejeita evidence_digest com '\\n' final ou placeholder uniforme."""
    full_evidences = _make_full_o06_evidences()
    mutated = (replace(full_evidences[0], evidence_digest=bad_digest), *full_evidences[1:])

    report = evaluate_freeze_gate_o06(
        mutated,
        negative_domain_removal_test_passed=True,
    )
    assert report.authorized is False
    assert report.freeze_status == USF_FREEZE_GATE_O06_BLOCKED_STATUS
    assert "F-01" in report.invalid_item_ids
    assert any(err.code == ParityErrorCode.CHECKLIST_EVIDENCE_INVALID for err in report.errors)

    with pytest.raises(UsfError) as exc_info:
        evaluate_freeze_gate_o06(
            mutated,
            negative_domain_removal_test_passed=True,
            fail_closed=True,
        )
    assert exc_info.value.code == ErrorCode.POLICY_DENIED


@pytest.mark.parametrize("removed_domain", AGI_VERIFIABLE_DOMAINS)
def test_freeze_gate_o06_fails_closed_when_any_domain_removed(removed_domain: str) -> None:
    """Teste negativo parametrizado O-06: remover qualquer um dos 8 domínios falha fechado."""
    full_evidences = _make_full_o06_evidences()
    expected_removed_items = set(AGI_VERIFIABLE_ITEMS_BY_DOMAIN[removed_domain])

    # Cenário A: remoção das evidências do domínio
    evidences_without_domain = tuple(ev for ev in full_evidences if ev.domain != removed_domain)
    report_missing_ev = evaluate_freeze_gate_o06(
        evidences_without_domain,
        negative_domain_removal_test_passed=True,
    )
    assert report_missing_ev.authorized is False
    assert report_missing_ev.freeze_status == USF_FREEZE_GATE_O06_BLOCKED_STATUS
    assert removed_domain in report_missing_ev.missing_domains
    assert removed_domain not in report_missing_ev.verified_domains
    assert expected_removed_items.issubset(set(report_missing_ev.missing_item_ids))
    assert any(
        err.code == ParityErrorCode.CHECKLIST_DOMAIN_MISSING
        and err.dimension == f"checklist.domain.{removed_domain}"
        for err in report_missing_ev.errors
    )
    with pytest.raises(UsfError) as exc_removed_ev:
        evaluate_freeze_gate_o06(
            evidences_without_domain,
            negative_domain_removal_test_passed=True,
            fail_closed=True,
        )
    assert exc_removed_ev.value.code == ErrorCode.POLICY_DENIED
    assert exc_removed_ev.value.details.get("parity_code") == (
        ParityErrorCode.FREEZE_GATE_O06_BLOCKED.value
    )

    # Cenário B: remoção do domínio do escopo avaliado (allowed_domains) mesmo com 48 evidências
    remaining_domains = tuple(d for d in AGI_VERIFIABLE_DOMAINS if d != removed_domain)
    report_removed_scope = evaluate_freeze_gate_o06(
        full_evidences,
        negative_domain_removal_test_passed=True,
        allowed_domains=remaining_domains,
    )
    assert report_removed_scope.authorized is False
    assert report_removed_scope.freeze_status == USF_FREEZE_GATE_O06_BLOCKED_STATUS
    assert removed_domain in report_removed_scope.missing_domains
    assert any(
        err.code == ParityErrorCode.CHECKLIST_DOMAIN_MISSING
        and err.dimension == f"checklist.domain.{removed_domain}"
        for err in report_removed_scope.errors
    )
    with pytest.raises(UsfError) as exc_removed_scope:
        evaluate_freeze_gate_o06(
            full_evidences,
            negative_domain_removal_test_passed=True,
            allowed_domains=remaining_domains,
            fail_closed=True,
        )
    assert exc_removed_scope.value.code == ErrorCode.POLICY_DENIED


@pytest.mark.parametrize(
    ("case_id", "raw_registry_json"),
    [
        (
            "duplicate_key",
            '{"network_fetch_allowed": false, "network_fetch_allowed": false, "schemas": []}',
        ),
        (
            "nfc_key_collision",
            '{"network_fetch_allowed": false, "schemas": [], "caf\\u00e9": 1, "cafe\\u0301": 2}',
        ),
        (
            "nan_constant",
            '{"network_fetch_allowed": false, "schemas": [], "metric": NaN}',
        ),
        (
            "infinity_constant",
            '{"network_fetch_allowed": false, "schemas": [], "metric": Infinity}',
        ),
        (
            "lone_surrogate",
            '{"network_fetch_allowed": false, "schemas": [], "label": "\\ud800"}',
        ),
    ],
)
def test_load_usf_schema_registry_rejects_non_strict_json_f01(
    tmp_path: Path,
    case_id: str,
    raw_registry_json: str,
) -> None:
    """F0.1: `load_usf_schema_registry` falha fechado para chaves duplicadas, NFC, NaN/Inf e surrogate."""
    schema_dir = tmp_path / f"registry_{case_id}"
    schema_dir.mkdir(parents=True)
    (schema_dir / "registry.json").write_text(raw_registry_json, encoding="utf-8")

    with pytest.raises(UsfError) as exc_info:
        load_usf_schema_registry(schema_dir)
    assert exc_info.value.code == ErrorCode.ARTIFACT_INTEGRITY_FAILURE


@pytest.mark.parametrize(
    ("case_id", "inject_fragment"),
    [
        ("duplicate_key", '"repo_id": "rafael-arkhe/arkhe", "repo_id": "rafael-arkhe/arkhe"'),
        ("nfc_key_collision", '"caf\\u00e9": 1, "cafe\\u0301": 2'),
        ("nan_constant", '"source_path": NaN'),
        ("infinity_constant", '"source_path": Infinity'),
        ("lone_surrogate", '"source_path": "\\ud800"'),
    ],
)
def test_load_projection_from_json_rejects_non_strict_json_f01(
    tmp_path: Path,
    case_id: str,
    inject_fragment: str,
) -> None:
    """F0.1: `load_projection_from_json` rejeita JSON não estrito com CONTRACT_PARSE_ERROR."""
    spec = build_ssot_cross_repo_parity_spec()
    base_fields = {
        "views": list(spec.views),
        "normative_gates": spec.normative_gates.to_dict(),
        "canonical_lab_ids": list(spec.canonical_lab_ids),
    }
    if case_id != "duplicate_key":
        base_fields["repo_id"] = "rafael-arkhe/arkhe"
    body = json.dumps(base_fields, ensure_ascii=False)
    raw_json = "{" + inject_fragment + ", " + body[1:]

    proj_path = tmp_path / f"projection_{case_id}.json"
    proj_path.write_text(raw_json, encoding="utf-8")

    with pytest.raises(UsfError) as exc_info:
        load_projection_from_json(proj_path)
    assert exc_info.value.code == ErrorCode.CONTRACT_MISMATCH
    assert exc_info.value.details.get("parity_code") == ParityErrorCode.CONTRACT_PARSE_ERROR.value


@pytest.mark.parametrize(
    ("case_id", "inject_fragment"),
    [
        (
            "duplicate_key",
            '"schema_version": "usf-p7-contract/v1", "schema_version": "usf-p7-contract/v1"',
        ),
        ("nfc_key_collision", '"caf\\u00e9": 1, "cafe\\u0301": 2'),
        ("nan_constant", '"extra_metric": NaN'),
        ("infinity_constant", '"extra_metric": Infinity'),
        ("lone_surrogate", '"extra_label": "\\ud800"'),
    ],
)
def test_extract_arkhe_projection_rejects_non_strict_json_f01(
    tmp_path: Path,
    case_id: str,
    inject_fragment: str,
) -> None:
    """F0.1: `extract_arkhe_projection` rejeita JSON não estrito em governance/usf-p7-contract.v1.json."""
    spec = build_ssot_cross_repo_parity_spec()
    arkhe_root, _, _ = _create_mock_sibling_repos(tmp_path / f"arkhe_{case_id}", spec)
    contract_path = arkhe_root / "governance" / "usf-p7-contract.v1.json"
    valid_text = contract_path.read_text(encoding="utf-8").strip()
    if case_id == "duplicate_key":
        # Remove schema_version from valid_text via dict and re-inject duplicate key
        valid_dict = json.loads(valid_text)
        valid_dict.pop("schema_version", None)
        valid_text = json.dumps(valid_dict, ensure_ascii=False)
    raw_json = "{" + inject_fragment + ", " + valid_text[1:]
    contract_path.write_text(raw_json, encoding="utf-8")

    with pytest.raises(UsfError) as exc_info:
        extract_arkhe_projection(arkhe_root, spec)
    assert exc_info.value.code == ErrorCode.CONTRACT_MISMATCH
    assert exc_info.value.details.get("parity_code") == ParityErrorCode.CONTRACT_PARSE_ERROR.value


def test_strict_json_loads_canonical_export_and_boundaries_reject_shadowing_and_non_finite(
    tmp_path: Path,
) -> None:
    """Testes negativos fail-closed: chaves duplicadas e NaN/Infinity nas fronteiras JSON."""
    import usf_mvp
    from usf_mvp import agi_checklist_o06

    # 1. Ponto canônico único em contracts.py, preservando re-exports sem duplicação
    assert usf_mvp.strict_json_loads is strict_json_loads
    assert agi_checklist_o06.strict_json_loads is strict_json_loads

    spec = build_ssot_cross_repo_parity_spec()
    views_json = json.dumps(list(spec.views))
    labs_json = json.dumps(list(spec.canonical_lab_ids))

    # 2. Fronteira cross_repo_parity.load_projection_from_json:
    #    chave duplicada sombreando freeze_gate e literais NaN/Infinity
    dup_projection = tmp_path / "dup_projection.json"
    dup_projection.write_text(
        (
            '{"repo_id": "rafael-arkhe/arkhe", '
            f'"views": {views_json}, '
            '"normative_gates": {'
            '"freeze_gate": "AUTHORIZED", '
            f'"freeze_gate": "{USF_FREEZE_GATE_STATUS}", '
            f'"ui_authority": "{USF_NO_SECURITY_AUTHORITY_LABEL}", '
            f'"authority_engine": "{USF_POLICY_ENGINE_ID}", '
            f'"original_rc4_source_127ed848": "{ORIGINAL_RC4_SOURCE_127ED848_STATUS}"'
            "}, "
            f'"canonical_lab_ids": {labs_json}}}'
        ),
        encoding="utf-8",
    )
    with pytest.raises(UsfError) as exc_dup_proj:
        load_projection_from_json(dup_projection)
    assert exc_dup_proj.value.code == ErrorCode.CONTRACT_MISMATCH
    assert exc_dup_proj.value.details.get("parity_code") == (
        ParityErrorCode.CONTRACT_PARSE_ERROR.value
    )

    for bad_num in ("NaN", "Infinity", "-Infinity"):
        nan_projection = tmp_path / f"nan_projection_{bad_num}.json"
        nan_projection.write_text(
            (
                '{"repo_id": "rafael-arkhe/arkhe", '
                f'"views": {views_json}, '
                '"normative_gates": {'
                f'"freeze_gate": "{USF_FREEZE_GATE_STATUS}", '
                f'"ui_authority": "{USF_NO_SECURITY_AUTHORITY_LABEL}", '
                f'"authority_engine": "{USF_POLICY_ENGINE_ID}", '
                f'"original_rc4_source_127ed848": "{ORIGINAL_RC4_SOURCE_127ED848_STATUS}"'
                "}, "
                f'"canonical_lab_ids": {labs_json}, '
                f'"schema_version": {bad_num}}}'
            ),
            encoding="utf-8",
        )
        with pytest.raises(UsfError) as exc_nan_proj:
            load_projection_from_json(nan_projection)
        assert exc_nan_proj.value.code == ErrorCode.CONTRACT_MISMATCH
        assert exc_nan_proj.value.details.get("parity_code") == (
            ParityErrorCode.CONTRACT_PARSE_ERROR.value
        )

    # 3. Fronteira cross_repo_parity.extract_arkhe_projection:
    #    chave duplicada sombreando freeze_gate_status e literais NaN/Infinity
    arkhe_dup_root = tmp_path / "arkhe_dup"
    (arkhe_dup_root / "governance").mkdir(parents=True)
    (arkhe_dup_root / "governance" / "usf-p7-contract.v1.json").write_text(
        (
            f'{{"views": {views_json}, '
            '"authority_banner": {'
            f'"security_authority_label": "{USF_NO_SECURITY_AUTHORITY_LABEL}", '
            '"freeze_gate_status": "AUTHORIZED", '
            f'"freeze_gate_status": "{USF_FREEZE_GATE_STATUS}"'
            "}, "
            '"fail_closed_policy": {'
            '"ui_has_security_authority": false, '
            '"allow_freeze_gate_override": false'
            "}, "
            f'"policy_engine_id": "{USF_POLICY_ENGINE_ID}", '
            f'"original_rc4_source_127ed848": "{ORIGINAL_RC4_SOURCE_127ED848_STATUS}", '
            f'"canonical_labs": {labs_json}}}'
        ),
        encoding="utf-8",
    )
    with pytest.raises(UsfError) as exc_dup_arkhe:
        extract_arkhe_projection(arkhe_dup_root, spec)
    assert exc_dup_arkhe.value.code == ErrorCode.CONTRACT_MISMATCH
    assert exc_dup_arkhe.value.details.get("parity_code") == (
        ParityErrorCode.CONTRACT_PARSE_ERROR.value
    )

    for bad_num in ("NaN", "Infinity"):
        arkhe_nan_root = tmp_path / f"arkhe_nan_{bad_num}"
        (arkhe_nan_root / "governance").mkdir(parents=True)
        (arkhe_nan_root / "governance" / "usf-p7-contract.v1.json").write_text(
            f'{{"views": {views_json}, "extra_metric": {bad_num}}}',
            encoding="utf-8",
        )
        with pytest.raises(UsfError) as exc_nan_arkhe:
            extract_arkhe_projection(arkhe_nan_root, spec)
        assert exc_nan_arkhe.value.code == ErrorCode.CONTRACT_MISMATCH
        assert exc_nan_arkhe.value.details.get("parity_code") == (
            ParityErrorCode.CONTRACT_PARSE_ERROR.value
        )

    # 4. Fronteira contracts.load_usf_schema_registry:
    #    chave duplicada sombreando network_fetch_allowed e literais NaN/Infinity
    reg_dup_dir = tmp_path / "reg_dup"
    reg_dup_dir.mkdir()
    (reg_dup_dir / "registry.json").write_text(
        '{"network_fetch_allowed": true, "network_fetch_allowed": false, "schemas": []}',
        encoding="utf-8",
    )
    with pytest.raises(UsfError) as exc_dup_reg:
        load_usf_schema_registry(reg_dup_dir)
    assert exc_dup_reg.value.code == ErrorCode.ARTIFACT_INTEGRITY_FAILURE

    for bad_num in ("NaN", "Infinity"):
        reg_nan_dir = tmp_path / f"reg_nan_{bad_num}"
        reg_nan_dir.mkdir()
        (reg_nan_dir / "registry.json").write_text(
            f'{{"network_fetch_allowed": false, "contract_schema_count": {bad_num}, "schemas": []}}',
            encoding="utf-8",
        )
        with pytest.raises(UsfError) as exc_nan_reg:
            load_usf_schema_registry(reg_nan_dir)
        assert exc_nan_reg.value.code == ErrorCode.ARTIFACT_INTEGRITY_FAILURE


def test_usf_i02_uniform_sha256_placeholder_guard_cross_repo_parity() -> None:
    """Regressão cross-repo USF-I02: rejeição uniforme de sha256:0000..., aaaa..., ffff..."""
    repo_root = Path(__file__).resolve().parents[3]
    uniform_placeholders = tuple(f"sha256:{digit * 64}" for digit in ("0", "a", "f"))
    valid_digest = "sha256:" + hashlib.sha256(b"usf-i02-cross-repo-parity-valid").hexdigest()

    # 1. arkhe-intra (`apps/arkhe-intra/lib/sha256-digest-guard.mjs`) — sempre presente no SSOT
    intra_guard = repo_root / "apps" / "arkhe-intra" / "lib" / "sha256-digest-guard.mjs"
    assert intra_guard.is_file(), f"Guarda USF-I02 ausente em arkhe-intra: {intra_guard}"
    intra_src = intra_guard.read_text(encoding="utf-8")
    assert "PLACEHOLDER_SHA256_DIGEST_RE" in intra_src
    assert "export function isPlaceholderSha256Digest" in intra_src
    assert "export function isValidCanonicalSha256Digest" in intra_src
    assert "export function isValidRawSha256Hex" in intra_src

    node_bin = shutil.which("node")
    if node_bin is not None:
        node_script = (
            "import assert from 'node:assert/strict';\n"
            f"import {{ isPlaceholderSha256Digest, isValidCanonicalSha256Digest, isValidRawSha256Hex }} from {json.dumps(intra_guard.as_uri())};\n"
            f"const placeholders = {json.dumps(list(uniform_placeholders))};\n"
            f"const valid = {json.dumps(valid_digest)};\n"
            "for (const p of placeholders) {\n"
            "  assert.equal(isPlaceholderSha256Digest(p), true, `esperado placeholder: ${p}`);\n"
            "  assert.equal(isValidCanonicalSha256Digest(p), false, `deve rejeitar canônico: ${p}`);\n"
            "  assert.equal(isValidRawSha256Hex(p.slice(7)), false, `deve rejeitar hex bruto: ${p}`);\n"
            "}\n"
            "assert.equal(isPlaceholderSha256Digest(valid), false);\n"
            "assert.equal(isValidCanonicalSha256Digest(valid), true);\n"
            "assert.equal(isValidRawSha256Hex(valid.slice(7)), true);\n"
        )
        proc_node = subprocess.run(
            [node_bin, "--input-type=module", "-e", node_script],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc_node.returncode == 0, (
            f"arkhe-intra sha256-digest-guard.mjs falhou paridade USF-I02: {proc_node.stderr}"
        )

    # 2. quadratic-agi (`packages/agi-core/src/agi_core/usf_p7_studio.py`) — quando checkout irmão existe
    qagi_src_dir = repo_root.parent / "quadratic-agi" / "packages" / "agi-core" / "src"
    qagi_studio = qagi_src_dir / "agi_core" / "usf_p7_studio.py"
    if qagi_studio.is_file():
        py_script = (
            "from agi_core.usf_p7_studio import (\n"
            "    USF_P7_BUNDLE_SCHEMA_VERSION,\n"
            "    UsfBundleDigestContract,\n"
            "    UsfBundleIntegrityError,\n"
            "    UsfP7ContractError,\n"
            "    _is_trivial_placeholder_sha256_hex,\n"
            "    _is_valid_sha256_prefixed_digest,\n"
            "    _normalize_sha256_hex,\n"
            ")\n"
            f"placeholders = {json.dumps(list(uniform_placeholders))}\n"
            f"valid = {json.dumps(valid_digest)}\n"
            "for p in placeholders:\n"
            "    assert _is_trivial_placeholder_sha256_hex(p) is True, p\n"
            "    assert _is_valid_sha256_prefixed_digest(p) is False, p\n"
            "    try:\n"
            "        _normalize_sha256_hex(p, field_name='digest', rule_id='USF-I02')\n"
            "        raise AssertionError(f'_normalize_sha256_hex aceitou {p}')\n"
            "    except UsfP7ContractError:\n"
            "        pass\n"
            "    try:\n"
            "        UsfBundleDigestContract(schema_version=USF_P7_BUNDLE_SCHEMA_VERSION, bundle_sha256=p)\n"
            "        raise AssertionError(f'UsfBundleDigestContract aceitou {p}')\n"
            "    except UsfBundleIntegrityError:\n"
            "        pass\n"
            "assert _is_trivial_placeholder_sha256_hex(valid) is False\n"
            "assert _is_valid_sha256_prefixed_digest(valid) is True\n"
            "assert _normalize_sha256_hex(valid, field_name='digest', rule_id='USF-I02') == valid[7:]\n"
            "UsfBundleDigestContract(schema_version=USF_P7_BUNDLE_SCHEMA_VERSION, bundle_sha256=valid)\n"
        )
        proc_qagi = subprocess.run(
            [sys.executable, "-c", py_script],
            env={"PYTHONPATH": str(qagi_src_dir)},
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc_qagi.returncode == 0, (
            f"quadratic-agi usf_p7_studio.py falhou paridade USF-I02: {proc_qagi.stderr}"
        )

    # 3. arkhe-os (`crates/arkhe-usf/src/contracts.rs`) — quando checkout irmão existe
    arkhe_os_contracts = (
        repo_root.parent / "arkhe-os" / "crates" / "arkhe-usf" / "src" / "contracts.rs"
    )
    if arkhe_os_contracts.is_file():
        rust_src = arkhe_os_contracts.read_text(encoding="utf-8")
        assert "enum Sha256DigestValidationError" in rust_src
        assert "TrivialPlaceholder" in rust_src
        assert "USF-I02" in rust_src
        assert "pub fn validate_sha256_digest" in rust_src
        assert "bytes.iter().all(|&b| b == first)" in rust_src
        assert "pub fn is_placeholder_sha256_digest" in rust_src
        assert "pub fn is_valid_sha256_digest" in rust_src


def test_freeze_gate_o06_rejects_trailing_newline_and_uniform_evidence_digests() -> None:
    """Trava O-06 rejeita fail-closed evidence_digest com newline final, maiúsculas ou hex uniforme."""
    full_evidences = _make_full_o06_evidences()
    valid_digest = full_evidences[0].evidence_digest

    bad_digests = (
        f"{valid_digest}\n",
        f"sha256:{'0' * 64}",
        f"sha256:{'a' * 64}",
        f"sha256:{'f' * 64}",
        valid_digest.upper(),
    )
    for bad_digest in bad_digests:
        mutated = (replace(full_evidences[0], evidence_digest=bad_digest), *full_evidences[1:])
        report = evaluate_freeze_gate_o06(
            mutated,
            negative_domain_removal_test_passed=True,
        )
        assert report.authorized is False, f"esperado bloqueio para {bad_digest!r}"
        assert report.freeze_status == USF_FREEZE_GATE_O06_BLOCKED_STATUS
        assert "F-01" in report.invalid_item_ids
        assert any(err.code == ParityErrorCode.CHECKLIST_EVIDENCE_INVALID for err in report.errors)
