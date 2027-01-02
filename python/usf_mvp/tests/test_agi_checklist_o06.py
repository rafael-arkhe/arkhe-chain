"""Testes fail-first e de contrato para a Checklist AGI Verificável (48 itens / trava O-06).

Valida:
1. Teste negativo parametrizado nos 8 domínios (`F`, `E`, `V`, `R`, `S`, `G`, `P`, `O`):
   remover qualquer domínio faz o verificador falhar fechado imediatamente;
2. Bloqueio da trava `O-06`: qualquer cobertura `< 48/48` (como `30/48`) retorna
   `freeze_gate = "FREEZE_NOT_AUTHORIZED"` e rejeita qualquer tentativa de override para
   `"AUTHORIZED"`;
3. Contrato fechado (`additionalProperties: false`), digest determinístico RFC 8785 JCS
   e desserialização estrita F0.1 via `strict_json_loads`;
4. Auditoria executável nos 4 repositórios (`arkhe-chain`, `arkhe`, `arkhe-os`,
   `quadratic-agi`) registrando explicitamente as lacunas abertas (`F-03`, `E-01`, `P-06`,
   `O-05`) e integração com `cross_repo_parity` e CLI `mvp_runner`.
"""

from __future__ import annotations

import ast
import json
import shutil
from pathlib import Path

import pytest

from usf_mvp.agi_checklist_o06 import (
    AGI_CHECKLIST_48_CATALOG,
    AGI_CHECKLIST_DOMAIN_IDS,
    AGI_CHECKLIST_DOMAIN_NAMES,
    AGI_CHECKLIST_ITEMS_BY_DOMAIN,
    AGI_CHECKLIST_TOTAL_ITEMS,
    ALLOWED_AGITB_SIGNAL_BUNDLE_KEYS,
    ALLOWED_AUDIT_PROOF_BUNDLE_KEYS,
    ALLOWED_EVIDENCE_SIGNATURES_OPTIONAL_KEYS,
    ALLOWED_EVIDENCE_SIGNATURES_REQUIRED_KEYS,
    ALLOWED_O05_REPRODUCTION_BUNDLE_KEYS,
    ALLOWED_O06_CHECKLIST_BUNDLE_KEYS,
    ALLOWED_XU_TGR_BUNDLE_KEYS,
    EXPLICIT_OPEN_GAP_ITEM_IDS,
    FREEZE_GATE_AUTHORIZED,
    FREEZE_GATE_NOT_AUTHORIZED,
    ChecklistErrorCode,
    ChecklistItemResult,
    DomainAuditResult,
    ItemEvidenceStatus,
    _is_canonical_non_placeholder_sha256,
    audit_workspace_agi_checklist_48,
    build_agi_checklist_48_report,
    build_audit_proof_bundle_v1,
    canonical_jcs_digest,
    load_closed_report_from_json,
    strict_json_loads,
    validate_audit_proof_bundle_v1,
    validate_closed_report_dict,
)
from usf_mvp.contracts import ErrorCode, UsfError
from usf_mvp.cross_repo_parity import verify_workspace_cross_repo_parity
from usf_mvp.external_reproduction_o05 import (
    O05_REPORT_SCHEMA_VERSION,
    ExternalReproductionReport,
    VerificationStatus,
)
from usf_mvp.mvp_runner import main as mvp_runner_main

_ARKHE_CHAIN_ROOT = Path(__file__).resolve().parents[3]

_ARKHE_CHAIN_PROBED_PATHS: tuple[str, ...] = (
    "cognition/arkhe-runtime/arkhe_runtime/agi_eval_protocol.py",
    "cognition/arkhe-runtime/arkhe_runtime/transfer_contract.py",
    "scripts/check_pt_br_locale.py",
    "cognition/arkhe-runtime/arkhe_runtime/xu_tgr_normative_generality.py",
    "cognition/arkhe-runtime/tests/test_xu_tgr_normative_generality.py",
    "cognition/arkhe-runtime/arkhe_runtime/metalearning.py",
    "cognition/arkhe-runtime/arkhe_runtime/planning.py",
    "cognition/arkhe-runtime/arkhe_runtime/autonomous_state_management.py",
    "python/usf_mvp/mvp_runner.py",
    "cognition/arkhe-runtime/arkhe_runtime/agitb_signal_benchmark.py",
    "cognition/arkhe-runtime/tests/test_agitb_signal_benchmark.py",
    "cognition/arkhe-runtime/arkhe_runtime/human_parity_runner.py",
    "python/usf_mvp/cross_repo_parity.py",
    "python/usf_mvp/rc4_canon_validator.py",
    "cognition/arkhe-runtime/arkhe_runtime/aaca_calibration_conformal.py",
    "cognition/arkhe-runtime/arkhe_runtime/trajectory_safety.py",
    "cognition/arkhe-runtime/arkhe_runtime/trajectory_risk_audit.py",
    "python/usf_mvp/rc4_wire_codec.py",
    "cognition/arkhe-runtime/arkhe_runtime/f01_jcs_core.py",
    "python/usf_mvp/rc4_semantic_gate.py",
    "python/usf_mvp/contracts.py",
    "cognition/arkhe-runtime/arkhe_runtime/eval_receipt.py",
    "cognition/arkhe-runtime/arkhe_runtime/attestation_bridge.py",
    "schemas/usf/registry.json",
    "python/usf_mvp/labs/lab02_database.py",
    "cognition/arkhe-runtime/arkhe_runtime/aaca_db_recovery_verifier.py",
    "contracts/agievm/src/ActionGate.sol",
    "cognition/arkhe-runtime/arkhe_runtime/gate.py",
    "kernel/arkhe-kernel/src/lib.rs",
    "cognition/arkhe-runtime/arkhe_runtime/operational_governance.py",
    "cognition/arkhe-runtime/arkhe_runtime/telemetry_scan.py",
    "cognition/arkhe-runtime/arkhe_runtime/broker_service.py",
    "cognition/arkhe-runtime/arkhe_runtime/alignment_faking.py",
    "scripts/behavioral_redteam.py",
    "cognition/arkhe-runtime/arkhe_runtime/jinja_ssti_guard.py",
    "cognition/arkhe-runtime/arkhe_runtime/unicode_adversarial.py",
    "orchestration/arkhe-broker-daemon/src/kill_switch.rs",
    "cognition/arkhe-runtime/arkhe_runtime/fleet_quarantine.py",
    "cognition/arkhe-runtime/arkhe_runtime/scalable_oversight.py",
    "scripts/check_nist_ai_rmf_matrix.py",
    "scripts/check_eu_ai_act_gpai.py",
    "scripts/audit_gate.py",
    "ops/runbooks/ir-playbooks.md",
    "integrations/arkhe-federation-proto/proto/arkhe/federation/v1/federation.proto",
    "cognition/arkhe-runtime/arkhe_runtime/portable_artifact_validator.py",
    "scripts/verify_federation_contract.py",
    "cognition/arkhe-runtime/arkhe_runtime/political_economy_observatory.py",
    "governance/arkhe-governance/src/plural_deliberation.rs",
    "governance/arkhe-governance/tests/plural_deliberation_coalition.rs",
    "ops/otel",
    "ops/prometheus",
    "scripts/check_release_gates.py",
    "scripts/verify_release_evidence.py",
    "cognition/arkhe-runtime/arkhe_runtime/cost_model.py",
    "ops/runbooks/slo-alerts.md",
    "python/usf_mvp/external_reproduction_o05.py",
    "python/usf_mvp/tests/test_external_reproduction_o05.py",
    "python/usf_mvp/agi_checklist_o06.py",
)

_NEW_PROBE_MUTATION_CASES: tuple[tuple[str, str, str, str], ...] = (
    (
        "E-01",
        "arkhe-chain",
        "cognition/arkhe-runtime/arkhe_runtime/agitb_signal_benchmark.py",
        "DeterministicAgitbSuiteEvaluator",
    ),
    (
        "F-03",
        "arkhe-chain",
        "cognition/arkhe-runtime/arkhe_runtime/xu_tgr_normative_generality.py",
        "StructuralNormativePolicy",
    ),
    (
        "O-05",
        "arkhe-chain",
        "python/usf_mvp/external_reproduction_o05.py",
        "verify_reproduction_bundle",
    ),
    (
        "P-06",
        "arkhe-chain",
        "governance/arkhe-governance/src/plural_deliberation.rs",
        "DataCoalitionPolicyResolver",
    ),
    (
        "P-06",
        "arkhe",
        "arkhe-allo/src/DataCoalitionTreasury.sol",
        "approveLicenseAndRelease",
    ),
    (
        "P-01",
        "arkhe",
        "arkhe-monorepo/packages/identity/src/sovereignty.rs",
        "Erc4337BindingVerifier",
    ),
    (
        "P-02",
        "arkhe",
        "arkhe-monorepo/packages/identity/src/sovereignty.rs",
        "CarPdsExitVerifier",
    ),
    (
        "P-03",
        "arkhe",
        "safe-core-monorepo/crates/arkhe-web3-security/contracts/src/FederatedIdentityVerifier.sol",
        "verifyAndRecordEasAttestation",
    ),
    (
        "P-04",
        "arkhe-chain",
        "governance/arkhe-governance/src/plural_deliberation.rs",
        "SignedPluralDeliberationAttestation",
    ),
    (
        "P-04",
        "arkhe",
        "arkhe-monorepo/packages/arkhe-reputation/src/governance.rs",
        "compute_bridging_metrics",
    ),
    (
        "P-04",
        "arkhe",
        "arkhe-monorepo/packages/arkhe-reputation/src/governance.rs",
        "issue_plural_deliberation_attestation",
    ),
    (
        "P-04",
        "arkhe",
        "arkhe-monorepo/packages/arkhe-reputation/src/governance.rs",
        "compute_dissent_log_hash",
    ),
)


def _create_isolated_4repo_workspace(base_dir: Path) -> tuple[Path, Path, Path, Path]:
    """Cria workspace isolado com arquivos reais de `arkhe-chain` e árvores irmãs válidas."""
    chain_root = base_dir / "arkhe-chain"
    chain_root.mkdir(parents=True)
    for rel_path in _ARKHE_CHAIN_PROBED_PATHS:
        src = _ARKHE_CHAIN_ROOT / rel_path
        dst = chain_root / rel_path
        if src.is_dir():
            dst.mkdir(parents=True, exist_ok=True)
        elif src.is_file():
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dst)

    arkhe_root = base_dir / "arkhe"
    arkhe_files: dict[str, str] = {
        "docs/GLOSSARIO-PT-BR.md": "# Glossário pt-BR\n",
        "governance/usf-p7-contract.v1.json": json.dumps(
            {"schema_version": "usf-p7-contract/v1"}, ensure_ascii=False
        ),
        "ARKHE-Documento-Mestre.md": "# Documento Mestre Arkhe\n",
        "arkhe-allo/src/DataCoalitionTreasury.sol": (
            "contract DataCoalitionTreasury {\n"
            "    function verifyAttestation() external pure returns (bool) { return true; }\n"
            "    function approveLicenseAndRelease() external {}\n"
            "}\n"
        ),
        "arkhe-allo/test/DataCoalitionTreasury.t.sol": (
            "contract DataCoalitionTreasuryTest {\n"
            "    function testCanonicalDigestMatchesRustGoldenVector() public {}\n"
            "}\n"
        ),
        "arkhe-monorepo/packages/arkhe-reputation/src/governance.rs": (
            "pub struct PluralDeliberationAttestation;\n"
            "pub fn compute_dissent_log_hash() {}\n"
            "pub fn compute_bridging_metrics() {}\n"
            "pub fn issue_plural_deliberation_attestation() {}\n"
        ),
        "arkhe-monorepo/packages/identity/src/sovereignty.rs": (
            "pub struct SocialRecoveryPolicy;\n"
            "pub struct Erc4337AccountBinding;\n"
            "pub struct Erc4337BindingVerifier;\n"
            "pub struct CarPdsExitBundle;\n"
            "pub struct CarPdsExitVerifier;\n"
            "pub fn compute_exit_digest() {}\n"
            "pub struct EasAttestationPayload;\n"
            "pub struct EasAttestationVerifier;\n"
            "pub fn compute_attestation_digest() {}\n"
        ),
        "arkhe-monorepo/packages/identity/tests/federated_sovereignty.rs": (
            "fn p01_erc4337_binding_accepts_valid_and_rejects_tampered_or_weak_recovery() {}\n"
            "fn p02_car_pds_exit_accepts_valid_and_rejects_corrupted_car_or_same_pds() {}\n"
            "fn p03_eas_attestation_accepts_valid_and_rejects_revoked_expired_or_self_attested() {}\n"
        ),
        "safe-core-monorepo/crates/arkhe-web3-security/contracts/src/FederatedIdentityVerifier.sol": (
            "contract FederatedIdentityVerifier {\n"
            "    function registerErc4337Binding() external {}\n"
            "    function verifyErc4337Binding() external pure returns (bool) { return true; }\n"
            "    function verifyAndRecordEasAttestation() external {}\n"
            "    function isEasAttestationValid() external pure returns (bool) { return true; }\n"
            "}\n"
        ),
    }
    for rel_path, content in arkhe_files.items():
        target = arkhe_root / rel_path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")

    arkhe_os_root = base_dir / "arkhe-os"
    (arkhe_os_root / "crates" / "arkhe-eval").mkdir(parents=True)
    (arkhe_os_root / "crates" / "arkhe-replay").mkdir(parents=True)
    (arkhe_os_root / "ARKHE_TECHNICAL_DOCUMENTATION.md").write_text(
        "# Arkhe OS Technical Docs\n", encoding="utf-8"
    )

    qagi_root = base_dir / "quadratic-agi"
    receipt_kernel = qagi_root / "packages" / "agi-core" / "src" / "agi_core" / "receipt_kernel.py"
    receipt_kernel.parent.mkdir(parents=True)
    receipt_kernel.write_text("# receipt kernel\n", encoding="utf-8")
    (qagi_root / "arkhe-jules" / "crates" / "arkhe-jules-safety-sidecar").mkdir(parents=True)
    (qagi_root / "arkhe-jules" / "crates" / "arkhe-jules-journal").mkdir(parents=True)
    (qagi_root / "arkhe-jules" / "crates" / "arkhe-jules-cost").mkdir(parents=True)

    return chain_root, arkhe_root, arkhe_os_root, qagi_root


def _make_synthetic_domains(
    *,
    verified_count: int = 48,
    drop_domain: str | None = None,
) -> list[DomainAuditResult]:
    """Constrói resultados sintéticos controlados para testes de contrato e trava O-06."""
    domains: list[DomainAuditResult] = []
    remaining_verified = verified_count
    for domain_id in AGI_CHECKLIST_DOMAIN_IDS:
        if domain_id == drop_domain:
            continue
        item_results: list[ChecklistItemResult] = []
        for item_id in AGI_CHECKLIST_ITEMS_BY_DOMAIN[domain_id]:
            spec = next(s for s in AGI_CHECKLIST_48_CATALOG if s.item_id == item_id)
            if remaining_verified > 0:
                status = ItemEvidenceStatus.VERIFIED
                remaining_verified -= 1
                gap_reason = None
            elif item_id == "O-06":
                status = ItemEvidenceStatus.BLOCKED_FAIL_CLOSED
                gap_reason = "Trava O-06 ativa enquanto cobertura < 48/48."
            else:
                status = ItemEvidenceStatus.OPEN_GAP
                gap_reason = f"Lacuna sintética aberta em {item_id}."
            item_results.append(
                ChecklistItemResult(
                    item_id=spec.item_id,
                    domain_id=spec.domain_id,
                    title=spec.title,
                    status=status,
                    evidence_repos=("rafael-arkhe/arkhe-chain",),
                    evidence_paths=("schemas/usf/registry.json",),
                    summary=f"Evidência sintética para {spec.item_id}.",
                    open_gap_reason=gap_reason,
                )
            )
        domains.append(
            DomainAuditResult(
                domain_id=domain_id,
                domain_name=AGI_CHECKLIST_DOMAIN_NAMES[domain_id],
                total_items=len(item_results),
                verified_items=sum(
                    1 for item in item_results if item.status == ItemEvidenceStatus.VERIFIED
                ),
                open_gap_items=sum(
                    1 for item in item_results if item.status == ItemEvidenceStatus.OPEN_GAP
                ),
                missing_items=0,
                blocked_items=sum(
                    1
                    for item in item_results
                    if item.status == ItemEvidenceStatus.BLOCKED_FAIL_CLOSED
                ),
                items=tuple(item_results),
            )
        )
    return domains


@pytest.mark.parametrize("removed_domain", AGI_CHECKLIST_DOMAIN_IDS)
def test_removing_any_of_8_domains_fails_closed_immediately(removed_domain: str) -> None:
    """Teste negativo obrigatório: remover qualquer um dos 8 domínios falha fechado."""
    incomplete_domains = _make_synthetic_domains(verified_count=42, drop_domain=removed_domain)

    with pytest.raises(UsfError) as exc_build:
        build_agi_checklist_48_report(
            incomplete_domains,
            checked_repos=("rafael-arkhe/arkhe-chain",),
        )
    assert exc_build.value.code == ErrorCode.CONTRACT_MISMATCH
    assert exc_build.value.details.get("checklist_code") == ChecklistErrorCode.DOMAIN_MISSING.value
    assert removed_domain in exc_build.value.details.get("missing_domains", [])

    # Também valida rejeição na desserialização de relatório JSON com domínio removido
    full_report = build_agi_checklist_48_report(
        _make_synthetic_domains(verified_count=30),
        checked_repos=("rafael-arkhe/arkhe-chain",),
    )
    tampered = full_report.to_dict()
    tampered["domains"] = [d for d in tampered["domains"] if d["domain_id"] != removed_domain]
    with pytest.raises(UsfError) as exc_json:
        validate_closed_report_dict(tampered)
    assert exc_json.value.code == ErrorCode.CONTRACT_MISMATCH
    assert exc_json.value.details.get("checklist_code") == ChecklistErrorCode.DOMAIN_MISSING.value


@pytest.mark.parametrize("verified_count", [0, 15, 30, 44, 47])
def test_o06_freeze_gate_blocks_under_48_and_rejects_authorized_override(
    verified_count: int,
) -> None:
    """Trava O-06: qualquer cobertura < 48/48 impõe FREEZE_NOT_AUTHORIZED e bloqueia override."""
    domains = _make_synthetic_domains(verified_count=verified_count)
    report = build_agi_checklist_48_report(
        domains,
        checked_repos=("rafael-arkhe/arkhe-chain",),
    )
    assert report.total_items == AGI_CHECKLIST_TOTAL_ITEMS
    assert report.verified_items == verified_count
    assert report.freeze_gate == FREEZE_GATE_NOT_AUTHORIZED

    # Tentativa direta de override para AUTHORIZED na construção deve falhar fechado
    with pytest.raises(UsfError) as exc_override:
        build_agi_checklist_48_report(
            domains,
            checked_repos=("rafael-arkhe/arkhe-chain",),
            requested_freeze_gate=FREEZE_GATE_AUTHORIZED,
        )
    assert exc_override.value.code == ErrorCode.POLICY_DENIED
    assert exc_override.value.details.get("checklist_code") == (
        ChecklistErrorCode.FREEZE_OVERRIDE_FORBIDDEN.value
    )

    # Tentativa de adulterar JSON fechado para AUTHORIZED também deve falhar fechado
    tampered = report.to_dict()
    tampered["freeze_gate"] = FREEZE_GATE_AUTHORIZED
    with pytest.raises(UsfError) as exc_json_override:
        validate_closed_report_dict(tampered)
    assert exc_json_override.value.code == ErrorCode.POLICY_DENIED
    assert exc_json_override.value.details.get("checklist_code") == (
        ChecklistErrorCode.FREEZE_OVERRIDE_FORBIDDEN.value
    )


def test_o06_allows_authorized_only_at_exact_48_of_48() -> None:
    """Somente 48/48 itens VERIFIED em todos os 8 domínios libera AUTHORIZED."""
    domains_48 = _make_synthetic_domains(verified_count=48)
    report = build_agi_checklist_48_report(
        domains_48,
        checked_repos=("rafael-arkhe/arkhe-chain",),
    )
    assert report.verified_items == 48
    assert report.freeze_gate == FREEZE_GATE_AUTHORIZED
    reloaded = load_closed_report_from_json(json.dumps(report.to_dict(), ensure_ascii=False))
    assert reloaded.report_jcs_digest == report.report_jcs_digest


def test_closed_schema_additional_properties_false_jcs_and_strict_json() -> None:
    """Garante additionalProperties: false, determinismo RFC 8785 JCS e strict_json_loads."""
    assert canonical_jcs_digest({"b": 2, "a": 1}) == canonical_jcs_digest({"a": 1, "b": 2})

    report = build_agi_checklist_48_report(
        _make_synthetic_domains(verified_count=30),
        checked_repos=("rafael-arkhe/arkhe-chain",),
    )
    with_extra_top = report.to_dict()
    with_extra_top["campo_extra_proibido"] = True
    with pytest.raises(UsfError) as exc_top:
        validate_closed_report_dict(with_extra_top)
    assert exc_top.value.code == ErrorCode.CONTRACT_MISMATCH
    assert exc_top.value.details.get("checklist_code") == (
        ChecklistErrorCode.CLOSED_SCHEMA_VIOLATION.value
    )

    with_extra_domain = report.to_dict()
    with_extra_domain["domains"][0]["extra_dom"] = 1
    with pytest.raises(UsfError) as exc_dom:
        validate_closed_report_dict(with_extra_domain)
    assert exc_dom.value.details.get("checklist_code") == (
        ChecklistErrorCode.CLOSED_SCHEMA_VIOLATION.value
    )

    with_extra_item = report.to_dict()
    with_extra_item["domains"][0]["items"][0]["extra_item"] = "x"
    with pytest.raises(UsfError) as exc_item:
        validate_closed_report_dict(with_extra_item)
    assert exc_item.value.details.get("checklist_code") == (
        ChecklistErrorCode.CLOSED_SCHEMA_VIOLATION.value
    )

    # strict_json_loads rejeita NaN e chaves duplicadas
    with pytest.raises(UsfError):
        strict_json_loads('{"valor": NaN}')
    with pytest.raises(UsfError):
        strict_json_loads('{"k": 1, "k": 2}')


def test_workspace_audit_48_items_wires_real_probes_and_enforces_o06() -> None:
    """Audita evidências reais no workspace: zero lacunas explícitas e trava O-06 exata."""
    assert EXPLICIT_OPEN_GAP_ITEM_IDS == ()

    report = audit_workspace_agi_checklist_48()
    assert report.total_items == 48
    assert len(report.domains) == 8
    assert tuple(d.domain_id for d in report.domains) == AGI_CHECKLIST_DOMAIN_IDS
    assert report.open_gaps == ()
    assert report.open_gap_items == 0
    assert report.partial_items == 0
    assert report.report_jcs_digest.startswith("sha256:")

    items_by_id = {item.item_id: item for domain in report.domains for item in domain.items}
    # Sondas locais de arkhe-chain recém-conectadas devem ser VERIFIED
    for local_item_id in ("E-01", "F-03", "O-05"):
        assert items_by_id[local_item_id].status == ItemEvidenceStatus.VERIFIED

    # Determinismo estrito entre duas execuções consecutivas
    report_second = audit_workspace_agi_checklist_48()
    assert report_second.report_jcs_digest == report.report_jcs_digest

    # Trava O-06 autoriza exclusivamente quando todos os 48 itens são VERIFIED
    o06_item = items_by_id["O-06"]
    if len(report.checked_repos) == 4:
        assert report.verified_items == 48
        assert report.missing_items == 0
        assert report.blocked_items == 0
        assert report.freeze_gate == FREEZE_GATE_AUTHORIZED
        assert o06_item.status == ItemEvidenceStatus.VERIFIED
    else:
        assert report.verified_items < 48
        assert report.missing_items > 0
        assert report.freeze_gate == FREEZE_GATE_NOT_AUTHORIZED
        assert o06_item.status == ItemEvidenceStatus.BLOCKED_FAIL_CLOSED


def test_isolated_4repo_workspace_reaches_48_of_48_and_fails_closed_without_arkhe(
    tmp_path: Path,
) -> None:
    """Workspace completo atinge 48/48 (AUTHORIZED); ausência de arkhe bloqueia P-01..P-04/P-06."""
    chain_root, arkhe_root, arkhe_os_root, qagi_root = _create_isolated_4repo_workspace(tmp_path)
    full_report = audit_workspace_agi_checklist_48(
        repo_root=chain_root,
        arkhe_root=arkhe_root,
        arkhe_os_root=arkhe_os_root,
        quadratic_agi_root=qagi_root,
        require_all_repos=True,
    )
    assert full_report.verified_items == 48
    assert full_report.partial_items == 0
    assert full_report.open_gap_items == 0
    assert full_report.missing_items == 0
    assert full_report.blocked_items == 0
    assert full_report.freeze_gate == FREEZE_GATE_AUTHORIZED

    items_by_id = {item.item_id: item for domain in full_report.domains for item in domain.items}
    assert items_by_id["O-06"].status == ItemEvidenceStatus.VERIFIED
    for wired_id in ("E-01", "F-03", "O-05", "P-01", "P-02", "P-03", "P-04", "P-06"):
        assert items_by_id[wired_id].status == ItemEvidenceStatus.VERIFIED

    # Sem checkout irmão de rafael-arkhe/arkhe, P-01..P-04 e P-06 não podem ser mascarados como VERIFIED
    no_arkhe_dir = tmp_path / "standalone_only"
    standalone_chain = no_arkhe_dir / "arkhe-chain"
    shutil.copytree(chain_root, standalone_chain)
    partial_report = audit_workspace_agi_checklist_48(
        repo_root=standalone_chain,
        arkhe_os_root=arkhe_os_root,
        quadratic_agi_root=qagi_root,
    )
    standalone_items = {
        item.item_id: item for domain in partial_report.domains for item in domain.items
    }
    for cross_repo_p in ("P-01", "P-02", "P-03", "P-04", "P-06"):
        assert standalone_items[cross_repo_p].status == ItemEvidenceStatus.MISSING
    assert partial_report.verified_items < 48
    assert standalone_items["O-06"].status == ItemEvidenceStatus.BLOCKED_FAIL_CLOSED
    assert partial_report.freeze_gate == FREEZE_GATE_NOT_AUTHORIZED


@pytest.mark.parametrize(
    ("item_id", "repo_key", "rel_path", "required_symbol"),
    _NEW_PROBE_MUTATION_CASES,
)
def test_removing_any_new_probe_file_or_symbol_fails_closed_and_locks_o06(
    tmp_path: Path,
    item_id: str,
    repo_key: str,
    rel_path: str,
    required_symbol: str,
) -> None:
    """Remover arquivo ou símbolo de qualquer nova sonda derruba <48/48 e trava O-06."""
    # Subcaso A: remoção do arquivo da sonda
    ws_file = tmp_path / "remove_file"
    chain_a, arkhe_a, os_a, qagi_a = _create_isolated_4repo_workspace(ws_file)
    repo_map_a = {"arkhe-chain": chain_a, "arkhe": arkhe_a}
    (repo_map_a[repo_key] / rel_path).unlink()

    report_file = audit_workspace_agi_checklist_48(
        repo_root=chain_a,
        arkhe_root=arkhe_a,
        arkhe_os_root=os_a,
        quadratic_agi_root=qagi_a,
        require_all_repos=True,
    )
    items_a = {item.item_id: item for domain in report_file.domains for item in domain.items}
    assert items_a[item_id].status == ItemEvidenceStatus.MISSING
    assert report_file.verified_items < 48
    assert items_a["O-06"].status == ItemEvidenceStatus.BLOCKED_FAIL_CLOSED
    assert report_file.freeze_gate == FREEZE_GATE_NOT_AUTHORIZED

    # Subcaso B: arquivo presente, mas símbolo obrigatório removido
    ws_sym = tmp_path / "remove_symbol"
    chain_b, arkhe_b, os_b, qagi_b = _create_isolated_4repo_workspace(ws_sym)
    repo_map_b = {"arkhe-chain": chain_b, "arkhe": arkhe_b}
    target_file = repo_map_b[repo_key] / rel_path
    original_text = target_file.read_text(encoding="utf-8")
    assert required_symbol in original_text
    target_file.write_text(
        original_text.replace(required_symbol, "SIMBOLO_REMOVIDO_TESTE"),
        encoding="utf-8",
    )

    report_sym = audit_workspace_agi_checklist_48(
        repo_root=chain_b,
        arkhe_root=arkhe_b,
        arkhe_os_root=os_b,
        quadratic_agi_root=qagi_b,
        require_all_repos=True,
    )
    items_b = {item.item_id: item for domain in report_sym.domains for item in domain.items}
    assert items_b[item_id].status == ItemEvidenceStatus.MISSING
    assert report_sym.verified_items < 48
    assert items_b["O-06"].status == ItemEvidenceStatus.BLOCKED_FAIL_CLOSED
    assert report_sym.freeze_gate == FREEZE_GATE_NOT_AUTHORIZED


def test_cross_repo_parity_and_cli_consume_agi_checklist_o06(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Valida integração no consumidor cross_repo_parity e na CLI --verify-agi-checklist-o06."""
    parity_report = verify_workspace_cross_repo_parity()
    assert parity_report.passed is True
    assert parity_report.agi_checklist_o06 is not None
    assert parity_report.agi_checklist_o06["total_items"] == 48
    assert parity_report.agi_checklist_o06["open_gaps"] == []
    expected_parity_gate = (
        FREEZE_GATE_AUTHORIZED
        if parity_report.agi_checklist_o06["verified_items"] == AGI_CHECKLIST_TOTAL_ITEMS
        else FREEZE_GATE_NOT_AUTHORIZED
    )
    assert parity_report.agi_checklist_o06["freeze_gate"] == expected_parity_gate

    mvp_runner_main(["--verify-agi-checklist-o06"])
    cli_payload = strict_json_loads(capsys.readouterr().out)
    validated = validate_closed_report_dict(cli_payload)
    assert validated.total_items == 48
    assert validated.open_gaps == ()
    expected_cli_gate = (
        FREEZE_GATE_AUTHORIZED
        if validated.verified_items == AGI_CHECKLIST_TOTAL_ITEMS
        else FREEZE_GATE_NOT_AUTHORIZED
    )
    assert validated.freeze_gate == expected_cli_gate


def test_p04_probe_requires_arkhe_governance_rs_and_rejects_social_py_false_positive(
    tmp_path: Path,
) -> None:
    """Sonda P-04 exige governance.rs com símbolos reais de bridging/dissenso; social.py não basta."""
    chain_root, arkhe_root, arkhe_os_root, qagi_root = _create_isolated_4repo_workspace(tmp_path)

    full_report = audit_workspace_agi_checklist_48(
        repo_root=chain_root,
        arkhe_root=arkhe_root,
        arkhe_os_root=arkhe_os_root,
        quadratic_agi_root=qagi_root,
        require_all_repos=True,
    )
    full_items = {item.item_id: item for domain in full_report.domains for item in domain.items}
    assert full_items["P-04"].status == ItemEvidenceStatus.VERIFIED
    assert full_items["P-04"].evidence_repos == (
        "rafael-arkhe/arkhe-chain",
        "rafael-arkhe/arkhe",
    )
    assert full_items["P-04"].evidence_paths == (
        "rafael-arkhe/arkhe-chain:governance/arkhe-governance/src/plural_deliberation.rs",
        "rafael-arkhe/arkhe:arkhe-monorepo/packages/arkhe-reputation/src/governance.rs",
    )

    # Mesmo com social.py presente em arkhe-chain, remover governance.rs derruba P-04 para MISSING.
    social_dst = chain_root / "cognition" / "arkhe-runtime" / "arkhe_runtime" / "social.py"
    social_dst.parent.mkdir(parents=True, exist_ok=True)
    social_dst.write_text("# social topology module (not P-04 Polis bridging)\n", encoding="utf-8")

    gov_file = (
        arkhe_root / "arkhe-monorepo" / "packages" / "arkhe-reputation" / "src" / "governance.rs"
    )
    gov_file.unlink()

    report = audit_workspace_agi_checklist_48(
        repo_root=chain_root,
        arkhe_root=arkhe_root,
        arkhe_os_root=arkhe_os_root,
        quadratic_agi_root=qagi_root,
        require_all_repos=True,
    )
    items = {item.item_id: item for domain in report.domains for item in domain.items}
    assert items["P-04"].status == ItemEvidenceStatus.MISSING
    assert all("social.py" not in path for path in items["P-04"].evidence_paths)
    assert all("governance.rs" not in path for path in items["P-04"].evidence_paths)
    assert items["O-06"].status == ItemEvidenceStatus.BLOCKED_FAIL_CLOSED
    assert report.freeze_gate == FREEZE_GATE_NOT_AUTHORIZED


def test_agi_checklist_o06_module_has_zero_assert_statements() -> None:
    """Garante zero nós `assert` em código produtivo (execução integral sob `python3 -O`)."""
    source_path = _ARKHE_CHAIN_ROOT / "python" / "usf_mvp" / "agi_checklist_o06.py"
    tree = ast.parse(source_path.read_text(encoding="utf-8"), filename=str(source_path))
    assert_lines = [node.lineno for node in ast.walk(tree) if isinstance(node, ast.Assert)]
    assert assert_lines == []


def test_audit_proof_bundle_v1_json_key_parity_and_fail_closed_invariants(
    tmp_path: Path,
) -> None:
    """Valida paridade de chaves JSON entre Python O-06/O-05 e contrato TypeScript AuditProofBundleV1."""
    chain_root, arkhe_root, arkhe_os_root, qagi_root = _create_isolated_4repo_workspace(tmp_path)
    o06_report = audit_workspace_agi_checklist_48(
        repo_root=chain_root,
        arkhe_root=arkhe_root,
        arkhe_os_root=arkhe_os_root,
        quadratic_agi_root=qagi_root,
        require_all_repos=True,
    )
    o06_dict = o06_report.to_o06_checklist_bundle_dict()
    assert set(o06_dict.keys()) == set(ALLOWED_O06_CHECKLIST_BUNDLE_KEYS)
    assert o06_dict["passed"] == 48
    assert o06_dict["total"] == 48
    assert o06_dict["verdict"] == "PASS"
    assert o06_dict["failing_ids"] == []

    o05_report = ExternalReproductionReport(
        schema_version=O05_REPORT_SCHEMA_VERSION,
        status=VerificationStatus.VERIFIED,
        failure_code=None,
        reason="Reprodução independente verificada.",
        bundle_id="bundle-o05-001",
        producer_id="produtor-arkhe",
        verifier_id="verificador-externo",
        payload_jcs_digest=canonical_jcs_digest({"bundle": "o05-payload"}),
        verified_artifacts_count=2,
        verified_verdicts_count=1,
        disk_artifacts_checked=True,
        reproduced_verdicts=(),
        report_jcs_digest=canonical_jcs_digest({"bundle": "o05-report"}),
    )
    o05_dict = o05_report.to_o05_reproduction_bundle_dict(independent_runs=3)
    assert set(o05_dict.keys()) == set(ALLOWED_O05_REPRODUCTION_BUNDLE_KEYS)
    assert o05_dict["independent_runs"] == 3
    assert o05_dict["verified"] is True

    agitb_signals = [
        {
            "signal_id": f"S{idx + 1:02d}",
            "name": f"Sinal AGITB {idx + 1}",
            "status": "PASS",
            "score": 0.92,
            "tau": "VERIFIED",
        }
        for idx in range(12)
    ]
    bundle = build_audit_proof_bundle_v1(
        o06_report=o06_report,
        o05_reproduction=o05_dict,
        agitb_signals=agitb_signals,
        xu_tgr={"normative_generality_score": 0.91, "tau": "VERIFIED"},
        ed25519_status="VERIFIED",
        ml_dsa_65_status="VERIFIED",
        c2pa_manifest_id="urn:c2pa:arkhe:manifest-o06-001",
        rekor_log_index=424242,
    )

    assert set(bundle.keys()) == set(ALLOWED_AUDIT_PROOF_BUNDLE_KEYS)
    assert set(bundle["o06_checklist"].keys()) == set(ALLOWED_O06_CHECKLIST_BUNDLE_KEYS)
    assert set(bundle["o05_reproduction"].keys()) == set(ALLOWED_O05_REPRODUCTION_BUNDLE_KEYS)
    assert len(bundle["agitb_signals"]) == 12
    assert set(bundle["agitb_signals"][0].keys()) == set(ALLOWED_AGITB_SIGNAL_BUNDLE_KEYS)
    assert set(bundle["xu_tgr"].keys()) == set(ALLOWED_XU_TGR_BUNDLE_KEYS)
    assert set(bundle["evidence_signatures"].keys()) == set(
        ALLOWED_EVIDENCE_SIGNATURES_REQUIRED_KEYS | ALLOWED_EVIDENCE_SIGNATURES_OPTIONAL_KEYS
    )

    # Paridade de chaves com o contrato TypeScript em apps/arkhe-intra/lib/usf-agi-contract.ts
    ts_contract_src = (
        _ARKHE_CHAIN_ROOT / "apps" / "arkhe-intra" / "lib" / "usf-agi-contract.ts"
    ).read_text(encoding="utf-8")
    for expected_key in (
        ALLOWED_AUDIT_PROOF_BUNDLE_KEYS
        | ALLOWED_O06_CHECKLIST_BUNDLE_KEYS
        | ALLOWED_O05_REPRODUCTION_BUNDLE_KEYS
        | ALLOWED_AGITB_SIGNAL_BUNDLE_KEYS
        | ALLOWED_XU_TGR_BUNDLE_KEYS
        | ALLOWED_EVIDENCE_SIGNATURES_REQUIRED_KEYS
        | ALLOWED_EVIDENCE_SIGNATURES_OPTIONAL_KEYS
    ):
        assert f"'{expected_key}'" in ts_contract_src or f"{expected_key}:" in ts_contract_src

    # Negativo fail-closed: passed < 48 com verdict="PASS" é rejeitado
    tampered_o06 = dict(bundle)
    tampered_o06["o06_checklist"] = {
        "passed": 47,
        "total": 48,
        "verdict": "PASS",
        "failing_ids": ["O-05"],
    }
    with pytest.raises(UsfError) as exc_info:
        validate_audit_proof_bundle_v1(tampered_o06)
    assert exc_info.value.code == ErrorCode.POLICY_DENIED

    # Negativo fail-closed: menos de 12 sinais AGITB é rejeitado
    tampered_agitb = dict(bundle)
    tampered_agitb["agitb_signals"] = agitb_signals[:11]
    with pytest.raises(UsfError) as exc_agitb:
        validate_audit_proof_bundle_v1(tampered_agitb)
    assert exc_agitb.value.code == ErrorCode.CONTRACT_MISMATCH


def test_audit_proof_bundle_v1_rejects_trailing_newline_and_uniform_sha256_digests(
    tmp_path: Path,
) -> None:
    """Rejeita fail-closed digests SHA-256 com newline final ou hex uniforme em AuditProofBundleV1."""
    chain_root, arkhe_root, arkhe_os_root, qagi_root = _create_isolated_4repo_workspace(tmp_path)
    o06_report = audit_workspace_agi_checklist_48(
        repo_root=chain_root,
        arkhe_root=arkhe_root,
        arkhe_os_root=arkhe_os_root,
        quadratic_agi_root=qagi_root,
        require_all_repos=True,
    )
    valid_o05_digest = canonical_jcs_digest({"bundle": "o05-strict-digest-test"})
    o05_dict = {
        "independent_runs": 2,
        "verified": True,
        "artifact_digest": valid_o05_digest,
    }
    agitb_signals = [
        {
            "signal_id": f"S{idx + 1:02d}",
            "name": f"Sinal AGITB {idx + 1}",
            "status": "PASS",
            "score": 0.92,
            "tau": "VERIFIED",
        }
        for idx in range(12)
    ]
    base_bundle = build_audit_proof_bundle_v1(
        o06_report=o06_report,
        o05_reproduction=o05_dict,
        agitb_signals=agitb_signals,
        xu_tgr={"normative_generality_score": 0.91, "tau": "VERIFIED"},
        ed25519_status="VERIFIED",
        ml_dsa_65_status="VERIFIED",
        c2pa_manifest_id="urn:c2pa:arkhe:manifest-o06-strict-001",
        rekor_log_index=424243,
    )
    valid_sig_digest = base_bundle["evidence_signatures"]["jcs_sha256"]

    bad_digests = (
        f"{valid_o05_digest}\n",
        f"sha256:{'0' * 64}",
        f"sha256:{'a' * 64}",
        f"sha256:{'f' * 64}",
    )
    for bad in bad_digests:
        tampered_o05 = dict(base_bundle)
        tampered_o05["o05_reproduction"] = {
            **base_bundle["o05_reproduction"],
            "artifact_digest": bad,
        }
        with pytest.raises(UsfError) as exc_o05:
            validate_audit_proof_bundle_v1(tampered_o05)
        assert exc_o05.value.code == ErrorCode.CONTRACT_MISMATCH

        tampered_sig = dict(base_bundle)
        tampered_sig["evidence_signatures"] = {
            **base_bundle["evidence_signatures"],
            "jcs_sha256": f"{valid_sig_digest}\n" if bad.endswith("\n") else bad,
        }
        with pytest.raises(UsfError) as exc_sig:
            validate_audit_proof_bundle_v1(tampered_sig)
        assert exc_sig.value.code == ErrorCode.CONTRACT_MISMATCH


def test_sha256_digest_validation_rejects_trailing_newline(tmp_path: Path) -> None:
    """Digests sha256:<64-hex> com '\\n' final são rejeitados em helper e em AuditProofBundleV1."""
    valid_digest = canonical_jcs_digest({"scope": "o06-trailing-newline-check"})
    assert _is_canonical_non_placeholder_sha256(valid_digest) is True
    assert _is_canonical_non_placeholder_sha256(f"{valid_digest}\n") is False
    assert _is_canonical_non_placeholder_sha256("sha256:" + "0" * 64) is False
    assert _is_canonical_non_placeholder_sha256("sha256:" + "0" * 64 + "\n") is False

    chain_root, arkhe_root, arkhe_os_root, qagi_root = _create_isolated_4repo_workspace(tmp_path)
    o06_report = audit_workspace_agi_checklist_48(
        repo_root=chain_root,
        arkhe_root=arkhe_root,
        arkhe_os_root=arkhe_os_root,
        quadratic_agi_root=qagi_root,
        require_all_repos=True,
    )
    agitb_signals = [
        {
            "signal_id": f"S{idx + 1:02d}",
            "name": f"Sinal AGITB {idx + 1}",
            "status": "PASS",
            "score": 0.92,
            "tau": "VERIFIED",
        }
        for idx in range(12)
    ]
    bundle = build_audit_proof_bundle_v1(
        o06_report=o06_report,
        o05_reproduction={
            "independent_runs": 2,
            "verified": True,
            "artifact_digest": valid_digest,
        },
        agitb_signals=agitb_signals,
        xu_tgr={"normative_generality_score": 0.91, "tau": "VERIFIED"},
        ed25519_status="VERIFIED",
        ml_dsa_65_status="VERIFIED",
        c2pa_manifest_id="urn:c2pa:arkhe:manifest-o06-nl-test",
        rekor_log_index=424243,
    )

    tampered_o05 = dict(bundle)
    tampered_o05["o05_reproduction"] = {
        **bundle["o05_reproduction"],
        "artifact_digest": f"{valid_digest}\n",
    }
    with pytest.raises(UsfError) as exc_o05:
        validate_audit_proof_bundle_v1(tampered_o05)
    assert exc_o05.value.code == ErrorCode.CONTRACT_MISMATCH

    tampered_sig = dict(bundle)
    tampered_sig["evidence_signatures"] = {
        **bundle["evidence_signatures"],
        "jcs_sha256": f"{bundle['evidence_signatures']['jcs_sha256']}\n",
    }
    with pytest.raises(UsfError) as exc_sig:
        validate_audit_proof_bundle_v1(tampered_sig)
    assert exc_sig.value.code == ErrorCode.CONTRACT_MISMATCH
