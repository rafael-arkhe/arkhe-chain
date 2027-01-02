"""Suíte de validação da arquitetura de segurança (Matriz Zero-Trust/PKI/KMS/PQC, template de PR e Threat Models STRIDE).

Compatível com `pytest` e `python -m unittest discover -s ops/multicloud/tests`.
Inclui testes contra os artefatos reais do repositório e testes negativos
(mutações em diretórios temporários) comprovando em modo fail-closed que:
- remover a matriz canônica Zero-Trust/PKI/KMS/PQC ou a seção de revisão arquitetural
  de segurança do `.github/PULL_REQUEST_TEMPLATE.md` faz a auditoria falhar;
- remover um threat model STRIDE, omitir uma categoria STRIDE ou referenciar
  controles/testes inexistentes faz o auditor falhar.
"""

from __future__ import annotations

import json
import re
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
SCRIPTS_DIR = str(ROOT / "ops/multicloud/scripts")
if SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, SCRIPTS_DIR)

import check_cloud_security_soc as soc  # noqa: E402
import check_stride_threat_models as stride  # noqa: E402
from strict_io import strict_json_loads  # noqa: E402


def _stage_security_architecture_tree(tmp_root: Path) -> Path:
    """Copia a matriz Zero-Trust, SECURITY-MODEL.md, manifesto de fronteiras, PULL_REQUEST_TEMPLATE.md e overlays cloud para um diretório temporário."""
    for rel in (
        soc.ZERO_TRUST_MATRIX_REL_PATH,
        soc.SECURITY_BOUNDARIES_MANIFEST_REL_PATH,
        soc.SECURITY_MODEL_REL_PATH,
        soc.PR_TEMPLATE_REL_PATH,
        *soc.CHART_CLOUD_VALUES_REL_PATHS,
    ):
        src = ROOT / rel
        dst = tmp_root / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        if src.is_file():
            shutil.copy2(src, dst)
    return tmp_root


def _write_synthetic_anchor(root: Path, ref: str) -> None:
    """Cria arquivo sintético mínimo contendo o símbolo exigido por uma âncora `caminho::simbolo`."""
    if "::" in ref:
        file_part, symbol = ref.split("::", 1)
    else:
        file_part, symbol = ref, ""
    target = root / file_part
    target.parent.mkdir(parents=True, exist_ok=True)
    existing = target.read_text(encoding="utf-8") if target.is_file() else ""
    if symbol and re.search(rf"\b{re.escape(symbol)}\b", existing) is None:
        target.write_text(f"{existing}# synthetic anchor\n{symbol} = True\n", encoding="utf-8")
    elif not target.is_file():
        target.write_text("# synthetic anchor\n", encoding="utf-8")


def _build_synthetic_repo(base: Path, *, quadratic_agi_root: Path | None = None) -> None:
    """Cria um repositório sintético mínimo válido com os 2 threat models STRIDE."""
    src_file = base / "src/control.py"
    src_file.parent.mkdir(parents=True, exist_ok=True)
    src_file.write_text("# synthetic control\ndef enforce() -> None:\n    pass\n", encoding="utf-8")

    test_file = base / "tests/test_control.py"
    test_file.parent.mkdir(parents=True, exist_ok=True)
    test_file.write_text(
        "# synthetic test\ndef test_enforce() -> None:\n    pass\n", encoding="utf-8"
    )

    manifest_src = ROOT / stride.SECURITY_BOUNDARIES_MANIFEST_REL_PATH
    manifest_dst = base / stride.SECURITY_BOUNDARIES_MANIFEST_REL_PATH
    manifest_dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(manifest_src, manifest_dst)
    local_anchors, external_anchors = stride.load_required_surface_anchors(base)

    for idx, rel_doc in enumerate(stride.REQUIRED_THREAT_MODELS, start=1):
        required_local = list(local_anchors.get(rel_doc, ()))
        for anchor in required_local:
            _write_synthetic_anchor(base, anchor)

        required_external = list(external_anchors.get(rel_doc, ()))
        if quadratic_agi_root is not None:
            for ext_anchor in required_external:
                if ext_anchor.startswith("quadratic-agi/"):
                    _write_synthetic_anchor(quadratic_agi_root, ext_anchor[len("quadratic-agi/") :])

        doc_path = base / rel_doc
        doc_path.parent.mkdir(parents=True, exist_ok=True)
        threats = [
            {
                "id": f"SYN-{idx}-{c_idx:02d}",
                "stride_category": category,
                "entry_point": "POST /synthetic",
                "mitigation_ref": (
                    ["src/control.py::enforce", *required_local]
                    if c_idx == 1
                    else ["src/control.py::enforce"]
                ),
                "verification_test": ["tests/test_control.py::test_enforce"],
                "residual_risk": "Risco residual sintético documentado.",
                "owner_role": "Engenharia de Segurança",
            }
            for c_idx, category in enumerate(stride.REQUIRED_STRIDE_CATEGORIES, start=1)
        ]
        payload: dict[str, object] = {
            "schema_version": stride.SCHEMA_VERSION,
            "surface": f"Superfície sintética {idx}",
            "assets": ["Ativo sintético A"],
            "trust_boundaries": ["Fronteira cliente -> serviço"],
            "threats": threats,
        }
        if required_external:
            payload["external_refs"] = required_external
        doc_path.write_text(
            f"# Threat Model Sintético {idx}\n\n"
            "```json stride-threat-model\n"
            f"{json.dumps(payload, ensure_ascii=False, indent=2)}\n"
            "```\n",
            encoding="utf-8",
        )


def _stage_real_repo_copy(dst: Path) -> Path:
    """Espelha o repositório real em diretório temporário com cópia mutável de `docs/security/`."""
    for entry in ROOT.iterdir():
        if entry.name == ".git":
            continue
        target = dst / entry.name
        if entry.name == "docs":
            (target / "security").mkdir(parents=True, exist_ok=True)
            for rel_doc in (
                *stride.REQUIRED_THREAT_MODELS,
                stride.SECURITY_BOUNDARIES_MANIFEST_REL_PATH,
                soc.ZERO_TRUST_MATRIX_REL_PATH,
            ):
                src_doc = ROOT / rel_doc
                dst_doc = dst / rel_doc
                dst_doc.parent.mkdir(parents=True, exist_ok=True)
                dst_doc.write_text(src_doc.read_text(encoding="utf-8"), encoding="utf-8")
        else:
            target.symlink_to(entry, target_is_directory=entry.is_dir())
    return dst


def test_missing_zero_trust_matrix_or_pr_template_fails_audit() -> None:
    """Remove a matriz ou a seção de segurança do PULL_REQUEST_TEMPLATE.md e comprova erro fail-closed."""
    # Caso 1: remoção da matriz canônica Zero-Trust/PKI/KMS/PQC
    with tempfile.TemporaryDirectory() as tmp:
        tmp_root = _stage_security_architecture_tree(Path(tmp))
        matrix_path = tmp_root / soc.ZERO_TRUST_MATRIX_REL_PATH
        if matrix_path.is_file():
            matrix_path.unlink()

        findings = soc.audit_zero_trust_matrix(tmp_root)
        codes = {f.code for f in findings}
        assert "ZERO_TRUST_MATRIX_MISSING" in codes, (
            f"Esperado erro fail-closed ZERO_TRUST_MATRIX_MISSING ao remover matriz, obtido: {findings}"
        )

    # Caso 2: remoção completa do .github/PULL_REQUEST_TEMPLATE.md
    with tempfile.TemporaryDirectory() as tmp:
        tmp_root = _stage_security_architecture_tree(Path(tmp))
        tpl_path = tmp_root / soc.PR_TEMPLATE_REL_PATH
        if tpl_path.is_file():
            tpl_path.unlink()

        findings = soc.audit_pr_security_template(tmp_root)
        codes = {f.code for f in findings}
        assert "PR_TEMPLATE_MISSING" in codes, (
            f"Esperado erro fail-closed PR_TEMPLATE_MISSING ao remover template de PR, obtido: {findings}"
        )

    # Caso 3: remoção da seção de Revisão Arquitetural de Segurança do PULL_REQUEST_TEMPLATE.md
    with tempfile.TemporaryDirectory() as tmp:
        tmp_root = _stage_security_architecture_tree(Path(tmp))
        tpl_path = tmp_root / soc.PR_TEMPLATE_REL_PATH
        tpl_path.parent.mkdir(parents=True, exist_ok=True)
        tpl_path.write_text(
            "## Resumo\n\nDescrição da mudança sem seção de segurança.\n",
            encoding="utf-8",
        )

        findings = soc.audit_pr_security_template(tmp_root)
        codes = {f.code for f in findings}
        assert "PR_TEMPLATE_SECURITY_SECTION_MISSING" in codes, (
            "Esperado erro fail-closed PR_TEMPLATE_SECURITY_SECTION_MISSING ao remover seção de "
            f"revisão arquitetural de segurança, obtido: {findings}"
        )


def test_deleting_stride_threat_model_or_dropping_category_fails_audit() -> None:
    """Teste negativo: remover um threat model ou uma categoria STRIDE deve falhar o auditor."""
    # Caso 1: remoção de um dos arquivos obrigatórios de threat model (cópia do repo real)
    with tempfile.TemporaryDirectory() as tmp:
        repo = _stage_real_repo_copy(Path(tmp))
        assert stride.run_stride_audit(repo) == []

        (repo / stride.REQUIRED_THREAT_MODELS[0]).unlink()
        findings = stride.run_stride_audit(repo)
        codes = {f.code for f in findings}
        assert "STRIDE_DOC_MISSING" in codes, f"Esperado STRIDE_DOC_MISSING, obtido: {findings}"
        assert stride.main(["--root", str(repo)]) == 1

    # Caso 2: remoção de uma categoria STRIDE (ex.: Elevation of Privilege) na cópia do repo real
    with tempfile.TemporaryDirectory() as tmp:
        repo = _stage_real_repo_copy(Path(tmp))
        target_doc = repo / stride.REQUIRED_THREAT_MODELS[1]
        text = target_doc.read_text(encoding="utf-8")
        match = stride.STRIDE_FENCE_RE.search(text)
        assert match is not None
        payload = json.loads(match.group(1))
        payload["threats"] = [
            t for t in payload["threats"] if t["stride_category"] != "Elevation of Privilege"
        ]
        mutated = (
            text[: match.start(1)]
            + json.dumps(payload, ensure_ascii=False, indent=2)
            + text[match.end(1) :]
        )
        target_doc.write_text(mutated, encoding="utf-8")

        findings = stride.run_stride_audit(repo)
        codes = {f.code for f in findings}
        assert "STRIDE_CATEGORY_MISSING" in codes, (
            f"Esperado STRIDE_CATEGORY_MISSING, obtido: {findings}"
        )
        assert stride.main(["--root", str(repo)]) == 1


def test_stride_audit_fails_on_broken_symbol_ref() -> None:
    """Teste consumidor fail-closed: arquivo existente com `::simbolo_inexistente` deve falhar com STRIDE_SYMBOL_NOT_FOUND."""
    with tempfile.TemporaryDirectory() as tmp:
        repo = Path(tmp)
        _build_synthetic_repo(repo)
        existing_rs = repo / "src/caminho_existente.rs"
        existing_rs.parent.mkdir(parents=True, exist_ok=True)
        existing_rs.write_text("pub fn simbolo_real() {}\n", encoding="utf-8")

        target_doc = repo / stride.REQUIRED_THREAT_MODELS[0]
        text = target_doc.read_text(encoding="utf-8")
        match = stride.STRIDE_FENCE_RE.search(text)
        assert match is not None
        payload = json.loads(match.group(1))
        payload["threats"][0]["mitigation_ref"] = ["src/caminho_existente.rs::simbolo_inexistente"]
        mutated = (
            text[: match.start(1)]
            + json.dumps(payload, ensure_ascii=False, indent=2)
            + text[match.end(1) :]
        )
        target_doc.write_text(mutated, encoding="utf-8")

        findings = stride.audit_stride_threat_models(repo)
        codes = {f.code for f in findings}
        assert stride.STRIDE_SYMBOL_NOT_FOUND in codes, (
            f"Esperado {stride.STRIDE_SYMBOL_NOT_FOUND} para símbolo ausente, obtido: {findings}"
        )
        assert stride.main(["--root", str(repo)]) == 1


def test_stride_audit_validates_external_refs_when_root_provided() -> None:
    """Valida `external_refs` prefixados com `quadratic-agi/` quando `--quadratic-agi-root` é informado."""
    with tempfile.TemporaryDirectory() as tmp:
        root_tmp = Path(tmp)
        repo = root_tmp / "arkhe-chain"
        qagi_root = root_tmp / "quadratic-agi"
        _build_synthetic_repo(repo, quadratic_agi_root=qagi_root)

        sidecar_ipc = qagi_root / "arkhe-jules/crates/arkhe-jules-safety-sidecar/src/ipc.rs"
        sidecar_ipc.parent.mkdir(parents=True, exist_ok=True)
        sidecar_ipc.write_text("pub fn validate_loopback_otlp_endpoint() {}\n", encoding="utf-8")

        target_doc = repo / stride.REQUIRED_THREAT_MODELS[0]
        text = target_doc.read_text(encoding="utf-8")
        match = stride.STRIDE_FENCE_RE.search(text)
        assert match is not None
        payload = json.loads(match.group(1))
        base_ext_refs = list(payload.get("external_refs", []))
        payload["external_refs"] = [
            *base_ext_refs,
            "quadratic-agi/arkhe-jules/crates/arkhe-jules-safety-sidecar/src/ipc.rs::validate_loopback_otlp_endpoint",
        ]
        target_doc.write_text(
            text[: match.start(1)]
            + json.dumps(payload, ensure_ascii=False, indent=2)
            + text[match.end(1) :],
            encoding="utf-8",
        )

        # Caso 1: external_ref válido passa com quadratic_agi_root informado
        assert stride.audit_stride_threat_models(repo, quadratic_agi_root=qagi_root) == []
        assert stride.main(["--root", str(repo), "--quadratic-agi-root", str(qagi_root)]) == 0

        # Caso 2: símbolo inexistente em external_ref falha com STRIDE_SYMBOL_NOT_FOUND
        payload["external_refs"] = [
            *base_ext_refs,
            "quadratic-agi/arkhe-jules/crates/arkhe-jules-safety-sidecar/src/ipc.rs::simbolo_inexistente",
        ]
        target_doc.write_text(
            text[: match.start(1)]
            + json.dumps(payload, ensure_ascii=False, indent=2)
            + text[match.end(1) :],
            encoding="utf-8",
        )
        # Sem --quadratic-agi-root, validação física de external_refs no checkout externo permanece opcional
        assert stride.audit_stride_threat_models(repo) == []

        findings_symbol = stride.audit_stride_threat_models(repo, quadratic_agi_root=qagi_root)
        codes_symbol = {f.code for f in findings_symbol}
        assert stride.STRIDE_SYMBOL_NOT_FOUND in codes_symbol, (
            f"Esperado {stride.STRIDE_SYMBOL_NOT_FOUND} em external_refs, obtido: {findings_symbol}"
        )
        assert stride.main(["--root", str(repo), "--quadratic-agi-root", str(qagi_root)]) == 1

        # Caso 3: arquivo inexistente em external_ref falha com STRIDE_EXTERNAL_REF_NOT_FOUND
        payload["external_refs"] = [
            *base_ext_refs,
            "quadratic-agi/arkhe-jules/crates/arkhe-jules-safety-sidecar/src/inexistente.rs",
        ]
        target_doc.write_text(
            text[: match.start(1)]
            + json.dumps(payload, ensure_ascii=False, indent=2)
            + text[match.end(1) :],
            encoding="utf-8",
        )
        findings_missing = stride.audit_stride_threat_models(repo, quadratic_agi_root=qagi_root)
        codes_missing = {f.code for f in findings_missing}
        assert stride.STRIDE_EXTERNAL_REF_NOT_FOUND in codes_missing, (
            f"Esperado {stride.STRIDE_EXTERNAL_REF_NOT_FOUND} em external_refs, obtido: {findings_missing}"
        )
        assert stride.main(["--root", str(repo), "--quadratic-agi-root", str(qagi_root)]) == 1


def test_stride_auditor_enforces_ring0_6_and_agentic_surfaces() -> None:
    """Regressão fail-closed: remover qualquer superfície Ring 0–6 ou agêntica faz o auditor retornar saída não-zero."""
    expected_local = {
        "integrations/arkhe-python-runtime/src/arkhe_serving_gateway/gateway.py::EgressDlpScanner",
        "integrations/arkhe-python-runtime/src/arkhe_serving_gateway/gateway.py::_TenantQuotaGuard",
        "cognition/arkhe-rag/src/retrieval.rs::TenantChaffGuard",
        "cognition/arkhe-rag/src/retrieval.rs::RetrievalSecurityContext",
        "cognition/arkhe-rag/src/lgpd_retention.rs::LgpdTombstoneStore",
        "cognition/arkhe-rag/src/lgpd_retention.rs::ChunkRetentionMetadata",
        "cognition/arkhe-runtime/arkhe_runtime/episodic_memory.py::evaluate_gov2_tripwires",
        "cognition/arkhe-runtime/arkhe_runtime/aaca_operational_seams.py::DefaultSeamS5ActionGateBinder",
        "cognition/arkhe-runtime/arkhe_runtime/operational_governance.py::AgiToAsiTransitionGate",
        "orchestration/arkhe-broker-daemon/src/temporal_guard.rs::DefaultTemporalReconciliationGuard",
        "cognition/arkhe-runtime/arkhe_runtime/patchwork_audit.py::ExternalLevel4Attestation",
        "p2p/services/hyperspace-node/src/keystore.rs::FileTransportKeyProvider",
        "p2p/services/hyperspace-node/src/bootstrap.rs::CommitteeManifest",
        "p2p/services/hyperspace-node/src/consensus.rs::open_with_key_providers_and_validators",
        "p2p/services/omninode/src/admission.rs::ReputationStakeAdmissionPolicy",
        "p2p/services/omninode/src/main.rs::OMNINODE_TRUSTED_AFIR_KEYS_HEX",
        "p2p/services/omninode/src/server.rs::parse_trusted_afir_keys_hex",
        "p2p/services/omninode/src/router_config.rs::OmniNodeRouterConfig",
        "orchestration/arkhe-runtime/src/federation_wal.rs::WalSeamS7AuthorityStore",
        "integration/arkhe-federation-proto/src/lib.rs::PersistentHubClientRegistry",
        "ops/multicloud/policies/kubernetes.rego::container_runs_as_non_root",
        "ops/multicloud/policies/terraform.rego::has_forbidden_cidr",
    }
    local_anchors, external_anchors = stride.load_required_surface_anchors(ROOT)
    registered_local = {anchor for anchors in local_anchors.values() for anchor in anchors}
    assert expected_local.issubset(registered_local), (
        f"Auditor STRIDE omitiu superfícies locais obrigatórias: {expected_local - registered_local}"
    )

    expected_external = {
        "quadratic-agi/packages/agi-core/src/agi_core/browser_dom.py::BrowserDomTool",
        "quadratic-agi/packages/agi-core/src/agi_core/code_interpreter.py::LandlockCodeInterpreter",
        "quadratic-agi/packages/agi-core/src/agi_core/langgraph_contract.py::CodeInterpreterLimits",
        "quadratic-agi/arkhe-jules/crates/arkhe-jules-kernel/src/desktop.rs::DesktopAction",
        "quadratic-agi/arkhe-jules/crates/arkhe-jules-kernel/src/desktop_mcp.rs::DesktopSandboxPolicy",
        "quadratic-agi/packages/agi-core/src/agi_core/runtime_client.py::VisionGatewayClient",
        "quadratic-agi/packages/agi-core/src/agi_core/langgraph_contract.py::GovernanceMandate",
        "quadratic-agi/packages/agi-n1-stages/src/agi_n1_stages/model_registry.py::AibomDocument",
        "quadratic-agi/packages/agi-n1-stages/src/agi_n1_stages/model_registry.py::verify_aibom_document",
        "quadratic-agi/packages/agi-core/src/agi_core/receipt_kernel.py::WorkloadAttestedReceipt",
        "quadratic-agi/packages/agi-core/src/agi_core/receipt_kernel.py::verify_workload_receipt",
        "quadratic-agi/packages/arkhe-juno-relayer/src/arkhe_juno_relayer/transport.py::_validate_rpc_url",
        "quadratic-agi/tools/agievm_verifier/src/agievm_verifier/rpc.py::_validate_rpc_url",
        "quadratic-agi/arkhe-jules/crates/arkhe-jules-daemon/src/l10_audit_store.rs::PersistedWorkloadIdentityBinding",
    }
    registered_external = {anchor for anchors in external_anchors.values() for anchor in anchors}
    assert expected_external.issubset(registered_external), (
        "Auditor STRIDE omitiu superfícies cross-repo obrigatórias: "
        f"{expected_external - registered_external}"
    )

    # 1. Remoção de cada âncora local obrigatória em `threats[*].mitigation_ref` deve falhar fechado.
    for rel_doc, anchors in local_anchors.items():
        for anchor in anchors:
            with tempfile.TemporaryDirectory() as tmp:
                repo = _stage_real_repo_copy(Path(tmp))
                target_doc = repo / rel_doc
                text = target_doc.read_text(encoding="utf-8")
                match = stride.STRIDE_FENCE_RE.search(text)
                assert match is not None
                payload = json.loads(match.group(1))
                for threat in payload["threats"]:
                    refs = threat.get("mitigation_ref")
                    if isinstance(refs, list):
                        remaining = [r for r in refs if r != anchor]
                        threat["mitigation_ref"] = (
                            remaining
                            if remaining
                            else ["ops/multicloud/scripts/check_stride_threat_models.py"]
                        )
                    elif refs == anchor:
                        threat["mitigation_ref"] = [
                            "ops/multicloud/scripts/check_stride_threat_models.py"
                        ]
                target_doc.write_text(
                    text[: match.start(1)]
                    + json.dumps(payload, ensure_ascii=False, indent=2)
                    + text[match.end(1) :],
                    encoding="utf-8",
                )

                findings = stride.run_stride_audit(repo)
                codes = {f.code for f in findings}
                assert stride.STRIDE_REQUIRED_SURFACE_MISSING in codes, (
                    f"Remover `{anchor}` de `{rel_doc}` deveria emitir "
                    f"{stride.STRIDE_REQUIRED_SURFACE_MISSING}, obtido: {findings}"
                )
                assert stride.main(["--root", str(repo)]) == 1

    # 2. Remoção de cada âncora cross-repo obrigatória em `external_refs` deve falhar fechado.
    for rel_doc, anchors in external_anchors.items():
        for anchor in anchors:
            with tempfile.TemporaryDirectory() as tmp:
                repo = _stage_real_repo_copy(Path(tmp))
                target_doc = repo / rel_doc
                text = target_doc.read_text(encoding="utf-8")
                match = stride.STRIDE_FENCE_RE.search(text)
                assert match is not None
                payload = json.loads(match.group(1))
                payload["external_refs"] = [
                    r for r in payload.get("external_refs", []) if r != anchor
                ]
                target_doc.write_text(
                    text[: match.start(1)]
                    + json.dumps(payload, ensure_ascii=False, indent=2)
                    + text[match.end(1) :],
                    encoding="utf-8",
                )

                findings = stride.run_stride_audit(repo)
                codes = {f.code for f in findings}
                assert stride.STRIDE_REQUIRED_EXTERNAL_SURFACE_MISSING in codes, (
                    f"Remover `{anchor}` de `external_refs` em `{rel_doc}` deveria emitir "
                    f"{stride.STRIDE_REQUIRED_EXTERNAL_SURFACE_MISSING}, obtido: {findings}"
                )
                assert stride.main(["--root", str(repo)]) == 1


def test_stride_anchors_cover_post_1954_cilium_s7_offline_verifier_and_quadratic_agi() -> None:
    """Regressão fail-closed: garante âncoras pós-#1954 (Cilium unificado, Seam S7 SLA, verificador offline, corrigibilidade e quadratic-agi)."""
    expected_local_by_doc: dict[str, tuple[str, ...]] = {
        "docs/security/THREAT-MODEL-API-RAG-HTTP.md": (
            "ops/multicloud/charts/arkhe-service/templates/cilium-network-policy.yaml",
            "ops/multicloud/charts/arkhe-service/templates/service-mesh-mtls.yaml",
            "scripts/verify_charge_receipt_v1_h5.py::verify_receipt_dict",
            "cognition/arkhe-runtime/arkhe_runtime/self_modification.py::DefaultCorrigibilityPostEvaluator",
        ),
        "docs/security/THREAT-MODEL-P2P-ONCHAIN-SIGNER.md": (
            "orchestration/arkhe-runtime/src/federation.rs::cascade_revoke_seam_s7_authorities",
            "orchestration/arkhe-runtime/src/federation.rs::SeamS7RevocationSlaExceeded",
        ),
    }
    local_anchors, external_anchors = stride.load_required_surface_anchors(ROOT)
    for rel_doc, anchors in expected_local_by_doc.items():
        registered = set(local_anchors.get(rel_doc, ()))
        missing = set(anchors) - registered
        assert not missing, (
            f"Manifesto[{rel_doc!r}] omitiu âncoras obrigatórias pós-#1954: {missing}"
        )

    expected_external_by_doc: dict[str, tuple[str, ...]] = {
        "docs/security/THREAT-MODEL-API-RAG-HTTP.md": (
            "quadratic-agi/packages/agi-core/src/agi_core/copilot/propose.py::ActionGateCopilotClient",
            "quadratic-agi/packages/agi-core/src/agi_core/copilot/effect_ledger.py::SqliteProposalEffectLedger",
        ),
        "docs/security/THREAT-MODEL-P2P-ONCHAIN-SIGNER.md": (
            "quadratic-agi/packages/arkhe-juno-relayer/src/arkhe_juno_relayer/juno_skill_mcp.py::HttpMcpTransport",
            "quadratic-agi/packages/arkhe-juno-relayer/src/arkhe_juno_relayer/uni7_client.py::UrllibUni7HttpTransport",
        ),
    }
    for rel_doc, anchors in expected_external_by_doc.items():
        registered = set(external_anchors.get(rel_doc, ()))
        missing = set(anchors) - registered
        assert not missing, (
            f"Manifesto[{rel_doc!r}] omitiu âncoras cross-repo obrigatórias: {missing}"
        )

    # 1. Repositório real deve passar integralmente na auditoria STRIDE.
    real_findings = stride.audit_stride_threat_models(ROOT)
    assert real_findings == [], (
        f"Auditoria STRIDE no repositório real falhou para âncoras pós-#1954: {real_findings}"
    )

    # 2. Teste negativo fail-closed: remover ou mutar cada nova âncora local deve falhar a auditoria.
    for rel_doc, anchors in expected_local_by_doc.items():
        for anchor in anchors:
            with tempfile.TemporaryDirectory() as tmp:
                repo = _stage_real_repo_copy(Path(tmp))
                target_doc = repo / rel_doc
                text = target_doc.read_text(encoding="utf-8")
                match = stride.STRIDE_FENCE_RE.search(text)
                assert match is not None
                payload = json.loads(match.group(1))
                for threat in payload["threats"]:
                    refs = threat.get("mitigation_ref")
                    if isinstance(refs, list):
                        remaining = [r for r in refs if r != anchor]
                        threat["mitigation_ref"] = (
                            remaining
                            if remaining
                            else ["ops/multicloud/scripts/check_stride_threat_models.py"]
                        )
                    elif refs == anchor:
                        threat["mitigation_ref"] = [
                            "ops/multicloud/scripts/check_stride_threat_models.py"
                        ]
                target_doc.write_text(
                    text[: match.start(1)]
                    + json.dumps(payload, ensure_ascii=False, indent=2)
                    + text[match.end(1) :],
                    encoding="utf-8",
                )

                findings = stride.audit_stride_threat_models(repo)
                codes = {f.code for f in findings}
                assert stride.STRIDE_REQUIRED_SURFACE_MISSING in codes, (
                    f"Remover `{anchor}` de `{rel_doc}` deveria emitir "
                    f"{stride.STRIDE_REQUIRED_SURFACE_MISSING}, obtido: {findings}"
                )
                assert stride.main(["--root", str(repo)]) == 1

    # 3. Teste negativo fail-closed: remover cada nova âncora externa de `quadratic-agi` deve falhar.
    for rel_doc, anchors in expected_external_by_doc.items():
        for anchor in anchors:
            with tempfile.TemporaryDirectory() as tmp:
                repo = _stage_real_repo_copy(Path(tmp))
                target_doc = repo / rel_doc
                text = target_doc.read_text(encoding="utf-8")
                match = stride.STRIDE_FENCE_RE.search(text)
                assert match is not None
                payload = json.loads(match.group(1))
                payload["external_refs"] = [
                    r for r in payload.get("external_refs", []) if r != anchor
                ]
                target_doc.write_text(
                    text[: match.start(1)]
                    + json.dumps(payload, ensure_ascii=False, indent=2)
                    + text[match.end(1) :],
                    encoding="utf-8",
                )

                findings = stride.audit_stride_threat_models(repo)
                codes = {f.code for f in findings}
                assert stride.STRIDE_REQUIRED_EXTERNAL_SURFACE_MISSING in codes, (
                    f"Remover `{anchor}` de `external_refs` em `{rel_doc}` deveria emitir "
                    f"{stride.STRIDE_REQUIRED_EXTERNAL_SURFACE_MISSING}, obtido: {findings}"
                )
                assert stride.main(["--root", str(repo)]) == 1


def _materialize_real_quadratic_agi_fixture(dst: Path) -> Path:
    """Materializa um checkout sintético de `quadratic-agi` contendo todas as `external_refs` reais."""
    for rel_doc in stride.REQUIRED_THREAT_MODELS:
        text = (ROOT / rel_doc).read_text(encoding="utf-8")
        match = stride.STRIDE_FENCE_RE.search(text)
        assert match is not None
        payload = json.loads(match.group(1))
        for ext_ref in payload.get("external_refs", []):
            if ext_ref.startswith("quadratic-agi/"):
                _write_synthetic_anchor(dst, ext_ref[len("quadratic-agi/") :])
    return dst


def test_stride_threat_models_audit_passes() -> None:
    """Verifica que o repositório real passa na auditoria STRIDE com e sem `--quadratic-agi-root`."""
    assert stride.audit_stride_threat_models(ROOT) == []
    assert stride.main(["--root", str(ROOT)]) == 0

    with tempfile.TemporaryDirectory() as tmp:
        qagi_fixture = _materialize_real_quadratic_agi_fixture(Path(tmp) / "quadratic-agi")
        assert stride.audit_stride_threat_models(ROOT, quadratic_agi_root=qagi_fixture) == []
        assert stride.main(["--root", str(ROOT), "--quadratic-agi-root", str(qagi_fixture)]) == 0

    for candidate in (Path("/tmp/repos/quadratic-agi"), ROOT.parent / "quadratic-agi"):
        if candidate.is_dir():
            assert stride.audit_stride_threat_models(ROOT, quadratic_agi_root=candidate) == []
            assert stride.main(["--root", str(ROOT), "--quadratic-agi-root", str(candidate)]) == 0


def test_stride_cross_repo_anchors_enforce_l10_audit_store_and_post_2105_surfaces() -> None:
    """Teste consumidor fail-closed: garante correção de `l10_audit_store.rs` e as 5 fronteiras pós-#2105."""
    obsolete_anchor = (
        "quadratic-agi/arkhe-jules/crates/arkhe-jules-daemon/src/"
        "l10_quarantine.rs::PersistedWorkloadIdentityBinding"
    )
    local_anchors, external_anchors = stride.load_required_surface_anchors(ROOT)
    all_registered_external = {
        anchor for anchors in external_anchors.values() for anchor in anchors
    }
    assert obsolete_anchor not in all_registered_external, (
        f"Âncora obsoleta `{obsolete_anchor}` não deve permanecer no manifesto de fronteiras."
    )
    p2p_doc_text = (ROOT / "docs/security/THREAT-MODEL-P2P-ONCHAIN-SIGNER.md").read_text(
        encoding="utf-8"
    )
    assert obsolete_anchor not in p2p_doc_text, (
        f"Âncora obsoleta `{obsolete_anchor}` não deve permanecer em THREAT-MODEL-P2P-ONCHAIN-SIGNER.md."
    )

    expected_local_by_doc: dict[str, tuple[str, ...]] = {
        "docs/security/THREAT-MODEL-API-RAG-HTTP.md": (
            "scripts/verify_photonic_receipt_v1_h5.py::verify_bundle_dict",
        ),
        "docs/security/THREAT-MODEL-P2P-ONCHAIN-SIGNER.md": (
            "p2p/crates/common/arkhe-tee/src/compute_attestation.rs::WindowClosingAlert",
            "p2p/crates/common/arkhe-tee/src/compute_attestation.rs::evaluate_window_closing_alert",
            "orchestration/arkhe-runtime/src/federation.rs::try_new_production",
            "orchestration/arkhe-runtime/src/federation.rs::with_local_workload_identity",
        ),
    }
    for rel_doc, anchors in expected_local_by_doc.items():
        registered = set(local_anchors.get(rel_doc, ()))
        missing = set(anchors) - registered
        assert not missing, (
            f"Manifesto[{rel_doc!r}] omitiu âncoras obrigatórias pós-#2105: {missing}"
        )

    expected_external_by_doc: dict[str, tuple[str, ...]] = {
        "docs/security/THREAT-MODEL-API-RAG-HTTP.md": (
            "quadratic-agi/packages/agi-n1-stages/src/agi_n1_stages/anti_pickle_guard.py::assert_not_pickle_artifact",
        ),
        "docs/security/THREAT-MODEL-P2P-ONCHAIN-SIGNER.md": (
            "quadratic-agi/arkhe-jules/crates/arkhe-jules-daemon/src/l10_audit_store.rs::PersistedWorkloadIdentityBinding",
            "quadratic-agi/arkhe-jules/crates/arkhe-jules-daemon/src/kms.rs::validate_kms_endpoint_url",
            "quadratic-agi/arkhe-jules/crates/arkhe-jules-client/src/lib.rs::validate_jules_base_url",
        ),
    }
    for rel_doc, anchors in expected_external_by_doc.items():
        registered = set(external_anchors.get(rel_doc, ()))
        missing = set(anchors) - registered
        assert not missing, (
            f"Manifesto[{rel_doc!r}] omitiu âncoras cross-repo obrigatórias: {missing}"
        )

    # 1. Caso positivo: auditoria completa com `--quadratic-agi-root` (fixture temporária espelhando as 4 âncoras externas)
    with tempfile.TemporaryDirectory() as tmp:
        qagi_fixture = _materialize_real_quadratic_agi_fixture(Path(tmp) / "quadratic-agi")
        assert stride.audit_stride_threat_models(ROOT, quadratic_agi_root=qagi_fixture) == []
        assert stride.main(["--root", str(ROOT), "--quadratic-agi-root", str(qagi_fixture)]) == 0

    # 2. Caso negativo fail-closed: remover qualquer símbolo externo no fixture `quadratic-agi` emite STRIDE_SYMBOL_NOT_FOUND
    for anchors in expected_external_by_doc.values():
        for ext_anchor in anchors:
            inner_ref = ext_anchor[len("quadratic-agi/") :]
            file_part, symbol = inner_ref.split("::", 1)
            with tempfile.TemporaryDirectory() as tmp:
                qagi_fixture = _materialize_real_quadratic_agi_fixture(Path(tmp) / "quadratic-agi")
                target_file = qagi_fixture / file_part
                target_file.write_text(
                    target_file.read_text(encoding="utf-8").replace(symbol, "removed_symbol"),
                    encoding="utf-8",
                )
                findings = stride.audit_stride_threat_models(ROOT, quadratic_agi_root=qagi_fixture)
                codes = {f.code for f in findings}
                assert stride.STRIDE_SYMBOL_NOT_FOUND in codes, (
                    f"Remover símbolo `{symbol}` de `{file_part}` deveria emitir "
                    f"{stride.STRIDE_SYMBOL_NOT_FOUND}, obtido: {findings}"
                )
                assert (
                    stride.main(["--root", str(ROOT), "--quadratic-agi-root", str(qagi_fixture)])
                    == 1
                )

    # 3. Caso negativo fail-closed: remover qualquer âncora local ou externa dos threat models falha fechado
    for rel_doc, anchors in expected_local_by_doc.items():
        for anchor in anchors:
            with tempfile.TemporaryDirectory() as tmp:
                repo = _stage_real_repo_copy(Path(tmp))
                target_doc = repo / rel_doc
                text = target_doc.read_text(encoding="utf-8")
                match = stride.STRIDE_FENCE_RE.search(text)
                assert match is not None
                payload = json.loads(match.group(1))
                for threat in payload["threats"]:
                    refs = threat.get("mitigation_ref")
                    if isinstance(refs, list):
                        remaining = [r for r in refs if r != anchor]
                        threat["mitigation_ref"] = (
                            remaining
                            if remaining
                            else ["ops/multicloud/scripts/check_stride_threat_models.py"]
                        )
                    elif refs == anchor:
                        threat["mitigation_ref"] = [
                            "ops/multicloud/scripts/check_stride_threat_models.py"
                        ]
                target_doc.write_text(
                    text[: match.start(1)]
                    + json.dumps(payload, ensure_ascii=False, indent=2)
                    + text[match.end(1) :],
                    encoding="utf-8",
                )

                findings = stride.audit_stride_threat_models(repo)
                codes = {f.code for f in findings}
                assert stride.STRIDE_REQUIRED_SURFACE_MISSING in codes, (
                    f"Remover `{anchor}` de `{rel_doc}` deveria emitir "
                    f"{stride.STRIDE_REQUIRED_SURFACE_MISSING}, obtido: {findings}"
                )
                assert stride.main(["--root", str(repo)]) == 1

    for rel_doc, anchors in expected_external_by_doc.items():
        for anchor in anchors:
            with tempfile.TemporaryDirectory() as tmp:
                repo = _stage_real_repo_copy(Path(tmp))
                target_doc = repo / rel_doc
                text = target_doc.read_text(encoding="utf-8")
                match = stride.STRIDE_FENCE_RE.search(text)
                assert match is not None
                payload = json.loads(match.group(1))
                payload["external_refs"] = [
                    r for r in payload.get("external_refs", []) if r != anchor
                ]
                target_doc.write_text(
                    text[: match.start(1)]
                    + json.dumps(payload, ensure_ascii=False, indent=2)
                    + text[match.end(1) :],
                    encoding="utf-8",
                )

                findings = stride.audit_stride_threat_models(repo)
                codes = {f.code for f in findings}
                assert stride.STRIDE_REQUIRED_EXTERNAL_SURFACE_MISSING in codes, (
                    f"Remover `{anchor}` de `external_refs` em `{rel_doc}` deveria emitir "
                    f"{stride.STRIDE_REQUIRED_EXTERNAL_SURFACE_MISSING}, obtido: {findings}"
                )
                assert stride.main(["--root", str(repo)]) == 1


def _stage_real_repo_with_mutated_file(dst: Path, rel_file: str, symbol: str) -> Path:
    """Espelha o repositório real substituindo apenas `rel_file` por cópia sem `symbol`."""
    rel_path = Path(rel_file)
    parts = rel_path.parts

    def _populate_level(src_dir: Path, dst_dir: Path, depth: int) -> None:
        dst_dir.mkdir(parents=True, exist_ok=True)
        for entry in src_dir.iterdir():
            if depth == 0 and entry.name == ".git":
                continue
            target = dst_dir / entry.name
            if entry.name == parts[depth]:
                if depth == len(parts) - 1:
                    content = entry.read_text(encoding="utf-8", errors="replace")
                    target.write_text(
                        content.replace(symbol, "removed_symbol_guardrail"),
                        encoding="utf-8",
                    )
                else:
                    _populate_level(entry, target, depth + 1)
            else:
                target.symlink_to(entry, target_is_directory=entry.is_dir())

    _populate_level(ROOT, dst, 0)
    return dst


def test_stride_anchors_cover_post_2263_strict_json_ipc_mtace_constitutional_and_qagi() -> None:
    """Teste consumidor fail-closed: garante as 8 fronteiras pós-#2263 (StrictJson, IPC, M-TACE, constitucional, SelfReference, PaymentChannel ML-DSA-65 e quadratic-agi)."""
    expected_local_by_doc: dict[str, tuple[str, ...]] = {
        "docs/security/THREAT-MODEL-API-RAG-HTTP.md": (
            "p2p/services/governance-sidecar/src/ipc.rs::SidecarIpcClient",
            "cognition/arkhe-runtime/arkhe_runtime/metacognition/gate.py::SelfReferenceEnvelope",
        ),
        "docs/security/THREAT-MODEL-P2P-ONCHAIN-SIGNER.md": (
            "p2p/services/l4-governance-gateway/src/http.rs::StrictJson",
            "p2p/crates/common/arkhe-p2p-core/src/canonical/mod.rs::from_strict_json_slice",
            "orchestration/arkhe-attestation-daemon/src/verifier.rs::IsolatedAttestationService",
            "kernel/arkhe-kernel/src/constitutional.rs::GovernanceGateVerifier",
            "p2p/crates/l1-distribution/arkhe-hyperspace-sdk/src/payment.rs::PaymentChannel",
        ),
    }
    local_anchors, external_anchors = stride.load_required_surface_anchors(ROOT)
    for rel_doc, anchors in expected_local_by_doc.items():
        registered = set(local_anchors.get(rel_doc, ()))
        missing = set(anchors) - registered
        assert not missing, (
            f"Manifesto[{rel_doc!r}] omitiu âncoras obrigatórias pós-#2263: {missing}"
        )

    expected_external_by_doc: dict[str, tuple[str, ...]] = {
        "docs/security/THREAT-MODEL-API-RAG-HTTP.md": (
            "quadratic-agi/packages/agi-core/src/agi_core/langgraph_contract.py::strict_json_loads",
            "quadratic-agi/packages/agi-n1-stages/src/agi_n1_stages/model_registry.py::ModelVersionRegistryClient",
        ),
        "docs/security/THREAT-MODEL-P2P-ONCHAIN-SIGNER.md": (
            "quadratic-agi/packages/arkhe-juno-relayer/src/arkhe_juno_relayer/juno_skill_codec.py::strict_json_loads",
        ),
    }
    for rel_doc, anchors in expected_external_by_doc.items():
        registered = set(external_anchors.get(rel_doc, ()))
        missing = set(anchors) - registered
        assert not missing, f"Manifesto[{rel_doc!r}] omitiu âncoras cross-repo pós-#2263: {missing}"

    # 1. Caso positivo: repositório real passa com e sem `--quadratic-agi-root`.
    real_findings = stride.audit_stride_threat_models(ROOT)
    assert real_findings == [], (
        f"Auditoria STRIDE no repositório real falhou para âncoras pós-#2263: {real_findings}"
    )
    assert stride.main(["--root", str(ROOT)]) == 0
    with tempfile.TemporaryDirectory() as tmp:
        qagi_fixture = _materialize_real_quadratic_agi_fixture(Path(tmp) / "quadratic-agi")
        assert stride.audit_stride_threat_models(ROOT, quadratic_agi_root=qagi_fixture) == []

    # 2. Teste negativo fail-closed: remover cada nova âncora local dos docs emite STRIDE_REQUIRED_SURFACE_MISSING.
    for rel_doc, anchors in expected_local_by_doc.items():
        for anchor in anchors:
            with tempfile.TemporaryDirectory() as tmp:
                repo = _stage_real_repo_copy(Path(tmp))
                target_doc = repo / rel_doc
                text = target_doc.read_text(encoding="utf-8")
                match = stride.STRIDE_FENCE_RE.search(text)
                assert match is not None
                payload = json.loads(match.group(1))
                for threat in payload["threats"]:
                    refs = threat.get("mitigation_ref")
                    if isinstance(refs, list):
                        remaining = [r for r in refs if r != anchor]
                        threat["mitigation_ref"] = (
                            remaining
                            if remaining
                            else ["ops/multicloud/scripts/check_stride_threat_models.py"]
                        )
                    elif refs == anchor:
                        threat["mitigation_ref"] = [
                            "ops/multicloud/scripts/check_stride_threat_models.py"
                        ]
                target_doc.write_text(
                    text[: match.start(1)]
                    + json.dumps(payload, ensure_ascii=False, indent=2)
                    + text[match.end(1) :],
                    encoding="utf-8",
                )

                findings = stride.audit_stride_threat_models(repo)
                codes = {f.code for f in findings}
                assert stride.STRIDE_REQUIRED_SURFACE_MISSING in codes, (
                    f"Remover `{anchor}` de `{rel_doc}` deveria emitir "
                    f"{stride.STRIDE_REQUIRED_SURFACE_MISSING}, obtido: {findings}"
                )
                assert stride.main(["--root", str(repo)]) == 1

    # 3. Teste negativo fail-closed: remover cada símbolo local no código emite STRIDE_SYMBOL_NOT_FOUND.
    for anchors in expected_local_by_doc.values():
        for anchor in anchors:
            file_part, symbol = anchor.split("::", 1)
            with tempfile.TemporaryDirectory() as tmp:
                repo = _stage_real_repo_with_mutated_file(Path(tmp), file_part, symbol)
                findings = stride.audit_stride_threat_models(repo)
                codes = {f.code for f in findings}
                assert stride.STRIDE_SYMBOL_NOT_FOUND in codes, (
                    f"Remover símbolo `{symbol}` de `{file_part}` deveria emitir "
                    f"{stride.STRIDE_SYMBOL_NOT_FOUND}, obtido: {findings}"
                )

    # 4. Teste negativo fail-closed: remover cada âncora externa dos docs emite STRIDE_REQUIRED_EXTERNAL_SURFACE_MISSING.
    for rel_doc, anchors in expected_external_by_doc.items():
        for anchor in anchors:
            with tempfile.TemporaryDirectory() as tmp:
                repo = _stage_real_repo_copy(Path(tmp))
                target_doc = repo / rel_doc
                text = target_doc.read_text(encoding="utf-8")
                match = stride.STRIDE_FENCE_RE.search(text)
                assert match is not None
                payload = json.loads(match.group(1))
                payload["external_refs"] = [
                    r for r in payload.get("external_refs", []) if r != anchor
                ]
                target_doc.write_text(
                    text[: match.start(1)]
                    + json.dumps(payload, ensure_ascii=False, indent=2)
                    + text[match.end(1) :],
                    encoding="utf-8",
                )

                findings = stride.audit_stride_threat_models(repo)
                codes = {f.code for f in findings}
                assert stride.STRIDE_REQUIRED_EXTERNAL_SURFACE_MISSING in codes, (
                    f"Remover `{anchor}` de `external_refs` em `{rel_doc}` deveria emitir "
                    f"{stride.STRIDE_REQUIRED_EXTERNAL_SURFACE_MISSING}, obtido: {findings}"
                )
                assert stride.main(["--root", str(repo)]) == 1

    # 5. Teste negativo fail-closed: remover cada símbolo externo no fixture `quadratic-agi` emite STRIDE_SYMBOL_NOT_FOUND.
    for anchors in expected_external_by_doc.values():
        for ext_anchor in anchors:
            inner_ref = ext_anchor[len("quadratic-agi/") :]
            file_part, symbol = inner_ref.split("::", 1)
            with tempfile.TemporaryDirectory() as tmp:
                qagi_fixture = _materialize_real_quadratic_agi_fixture(Path(tmp) / "quadratic-agi")
                target_file = qagi_fixture / file_part
                target_file.write_text(
                    target_file.read_text(encoding="utf-8").replace(symbol, "removed_symbol"),
                    encoding="utf-8",
                )
                findings = stride.audit_stride_threat_models(ROOT, quadratic_agi_root=qagi_fixture)
                codes = {f.code for f in findings}
                assert stride.STRIDE_SYMBOL_NOT_FOUND in codes, (
                    f"Remover símbolo `{symbol}` de `{file_part}` deveria emitir "
                    f"{stride.STRIDE_SYMBOL_NOT_FOUND}, obtido: {findings}"
                )


def test_pr_template_and_matrix_link_ir_playbooks() -> None:
    """Garante que PULL_REQUEST_TEMPLATE.md e ZERO-TRUST-PKI-PQC-MATRIX.md apontam IR para ir-playbooks.md."""
    pr_tpl_text = (ROOT / soc.PR_TEMPLATE_REL_PATH).read_text(encoding="utf-8")
    matrix_text = (ROOT / soc.ZERO_TRUST_MATRIX_REL_PATH).read_text(encoding="utf-8")

    assert "ops/runbooks/ir-playbooks.md" in pr_tpl_text, (
        ".github/PULL_REQUEST_TEMPLATE.md deve referenciar ops/runbooks/ir-playbooks.md para IR."
    )
    assert "ops/runbooks/slo-alerts.md" not in pr_tpl_text, (
        ".github/PULL_REQUEST_TEMPLATE.md não deve referenciar ops/runbooks/slo-alerts.md para IR."
    )
    assert "ops/runbooks/ir-playbooks.md" in matrix_text, (
        "docs/security/ZERO-TRUST-PKI-PQC-MATRIX.md deve referenciar ops/runbooks/ir-playbooks.md."
    )
    assert "ops/runbooks/slo-alerts.md" not in matrix_text, (
        "docs/security/ZERO-TRUST-PKI-PQC-MATRIX.md não deve referenciar ops/runbooks/slo-alerts.md para IR."
    )

    # Teste negativo fail-closed: reverter o link para slo-alerts.md deve falhar a auditoria
    with tempfile.TemporaryDirectory() as tmp:
        tmp_root = _stage_security_architecture_tree(Path(tmp))
        tpl_path = tmp_root / soc.PR_TEMPLATE_REL_PATH
        tpl_path.write_text(
            tpl_path.read_text(encoding="utf-8").replace(
                "ops/runbooks/ir-playbooks.md", "ops/runbooks/slo-alerts.md"
            ),
            encoding="utf-8",
        )
        findings = soc.audit_pr_security_template(tmp_root)
        codes = {f.code for f in findings}
        assert "PR_TEMPLATE_IR_PLAYBOOK_LINK_INVALID" in codes, (
            f"Reverter link de IR no PR template deveria falhar, obtido: {findings}"
        )

    with tempfile.TemporaryDirectory() as tmp:
        tmp_root = _stage_security_architecture_tree(Path(tmp))
        matrix_path = tmp_root / soc.ZERO_TRUST_MATRIX_REL_PATH
        matrix_path.write_text(
            matrix_path.read_text(encoding="utf-8").replace(
                "ops/runbooks/ir-playbooks.md", "ops/runbooks/slo-alerts.md"
            ),
            encoding="utf-8",
        )
        findings = soc.audit_zero_trust_matrix(tmp_root)
        codes = {f.code for f in findings}
        assert "ZERO_TRUST_MATRIX_IR_PLAYBOOK_LINK_INVALID" in codes, (
            f"Reverter link de IR na matriz Zero-Trust deveria falhar, obtido: {findings}"
        )


def test_zero_trust_matrix_mtls_drift_fails_audit() -> None:
    """Reintroduzir afirmação desatualizada de mTLS não implantado no chart falha com ZERO_TRUST_MATRIX_MTLS_DRIFT."""
    with tempfile.TemporaryDirectory() as tmp:
        tmp_root = _stage_security_architecture_tree(Path(tmp))
        matrix_path = tmp_root / soc.ZERO_TRUST_MATRIX_REL_PATH
        original = matrix_path.read_text(encoding="utf-8")
        stale_clause = (
            "Malha **SPIFFE/SPIRE + mTLS** leste-oeste entre pods ainda "
            "**não implantada** no chart `arkhe-service`."
        )
        if soc.ZERO_TRUST_MATRIX_STALE_MTLS_RE.search(
            soc._MARKDOWN_DECORATION_RE.sub("", original)
        ):
            mutated = original
        else:
            mutated = original.replace(
                "Data Plane HTTP/API",
                f"Data Plane HTTP/API | {stale_clause}",
                1,
            )
        matrix_path.write_text(mutated, encoding="utf-8")

        findings = soc.audit_zero_trust_matrix(tmp_root)
        codes = {f.code for f in findings}
        assert soc.ZERO_TRUST_MATRIX_MTLS_DRIFT in codes, (
            f"Esperado erro fail-closed {soc.ZERO_TRUST_MATRIX_MTLS_DRIFT} ao reintroduzir "
            f"afirmação desatualizada de mTLS no chart, obtido: {findings}"
        )

        # Se um overlay não declarar mtlsMode: STRICT, a deriva não deve disparar falsamente
        aws_values = tmp_root / soc.CHART_CLOUD_VALUES_REL_PATHS[0]
        aws_values.write_text(
            aws_values.read_text(encoding="utf-8").replace(
                "mtlsMode: STRICT", "mtlsMode: PERMISSIVE"
            ),
            encoding="utf-8",
        )
        findings_relaxed = soc.audit_zero_trust_matrix(tmp_root)
        codes_relaxed = {f.code for f in findings_relaxed}
        assert soc.ZERO_TRUST_MATRIX_MTLS_DRIFT not in codes_relaxed, (
            f"Não deveria emitir {soc.ZERO_TRUST_MATRIX_MTLS_DRIFT} quando overlay não usa STRICT: "
            f"{findings_relaxed}"
        )


class SecurityArchitectureTests(unittest.TestCase):
    def test_pr_template_and_matrix_link_ir_playbooks(self) -> None:
        test_pr_template_and_matrix_link_ir_playbooks()

    def test_zero_trust_matrix_mtls_drift_fails_audit(self) -> None:
        test_zero_trust_matrix_mtls_drift_fails_audit()

    def test_real_repository_passes_zero_trust_matrix_and_pr_template_audit(self) -> None:
        matrix_findings = soc.audit_zero_trust_matrix(ROOT)
        self.assertEqual(
            matrix_findings,
            [],
            f"Auditoria da matriz Zero-Trust/PKI/PQC encontrou violações: {matrix_findings}",
        )
        tpl_findings = soc.audit_pr_security_template(ROOT)
        self.assertEqual(
            tpl_findings,
            [],
            f"Auditoria do PULL_REQUEST_TEMPLATE.md encontrou violações: {tpl_findings}",
        )

    def test_missing_zero_trust_matrix_or_pr_template_fails_audit(self) -> None:
        test_missing_zero_trust_matrix_or_pr_template_fails_audit()

    def test_incomplete_zero_trust_matrix_fails_audit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = _stage_security_architecture_tree(Path(tmp))
            matrix_path = tmp_root / soc.ZERO_TRUST_MATRIX_REL_PATH
            matrix_path.parent.mkdir(parents=True, exist_ok=True)
            matrix_path.write_text(
                "# Matriz Incompleta\n\n| Fronteira |\n| --- |\n| Ingress Edge |\n",
                encoding="utf-8",
            )

            findings = soc.audit_zero_trust_matrix(tmp_root)
            codes = {f.code for f in findings}
            self.assertIn("ZERO_TRUST_MATRIX_COLUMN_MISSING", codes)
            self.assertIn("ZERO_TRUST_MATRIX_BOUNDARY_MISSING", codes)
            self.assertIn("ZERO_TRUST_MATRIX_REFERENCE_MISSING", codes)

    def test_security_model_missing_matrix_link_fails_audit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = _stage_security_architecture_tree(Path(tmp))
            sm_path = tmp_root / soc.SECURITY_MODEL_REL_PATH
            sm_path.parent.mkdir(parents=True, exist_ok=True)
            sm_path.write_text(
                "# Modelo de Segurança\n\nSem referência à matriz.\n", encoding="utf-8"
            )

            findings = soc.audit_zero_trust_matrix(tmp_root)
            codes = {f.code for f in findings}
            self.assertIn("SECURITY_MODEL_MATRIX_LINK_MISSING", codes)

    def test_pr_template_missing_required_checklist_items_fails_audit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = _stage_security_architecture_tree(Path(tmp))
            tpl_path = tmp_root / soc.PR_TEMPLATE_REL_PATH
            tpl_path.parent.mkdir(parents=True, exist_ok=True)
            tpl_path.write_text(
                "## Revisão Arquitetural de Segurança\n\n- [ ] Checklist genérico incompleto.\n",
                encoding="utf-8",
            )

            findings = soc.audit_pr_security_template(tmp_root)
            codes = {f.code for f in findings}
            self.assertIn("PR_TEMPLATE_SECURITY_ITEM_MISSING", codes)

    def test_real_repository_passes_stride_threat_model_audit(self) -> None:
        findings = stride.run_stride_audit(ROOT)
        self.assertEqual(
            findings,
            [],
            f"Auditoria STRIDE encontrou violações no repositório real: {findings}",
        )
        self.assertEqual(stride.main(["--root", str(ROOT)]), 0)

    def test_deleting_stride_threat_model_or_dropping_category_fails_audit(self) -> None:
        test_deleting_stride_threat_model_or_dropping_category_fails_audit()

    def test_stride_audit_fails_on_broken_symbol_ref(self) -> None:
        test_stride_audit_fails_on_broken_symbol_ref()

    def test_stride_audit_validates_external_refs_when_root_provided(self) -> None:
        test_stride_audit_validates_external_refs_when_root_provided()

    def test_stride_auditor_enforces_ring0_6_and_agentic_surfaces(self) -> None:
        test_stride_auditor_enforces_ring0_6_and_agentic_surfaces()

    def test_stride_anchors_cover_post_1954_cilium_s7_offline_verifier_and_quadratic_agi(
        self,
    ) -> None:
        test_stride_anchors_cover_post_1954_cilium_s7_offline_verifier_and_quadratic_agi()

    def test_stride_threat_models_audit_passes(self) -> None:
        test_stride_threat_models_audit_passes()

    def test_stride_cross_repo_anchors_enforce_l10_audit_store_and_post_2105_surfaces(
        self,
    ) -> None:
        test_stride_cross_repo_anchors_enforce_l10_audit_store_and_post_2105_surfaces()

    def test_stride_anchors_cover_post_2263_strict_json_ipc_mtace_constitutional_and_qagi(
        self,
    ) -> None:
        test_stride_anchors_cover_post_2263_strict_json_ipc_mtace_constitutional_and_qagi()

    def test_security_boundaries_manifest_matches_code_and_docs(self) -> None:
        test_security_boundaries_manifest_matches_code_and_docs()

    def test_missing_mitigation_or_verification_path_fails_audit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _build_synthetic_repo(repo)
            target_doc = repo / stride.REQUIRED_THREAT_MODELS[0]
            text = target_doc.read_text(encoding="utf-8")
            match = stride.STRIDE_FENCE_RE.search(text)
            self.assertIsNotNone(match)
            assert match is not None
            payload = json.loads(match.group(1))
            payload["threats"][0]["mitigation_ref"] = ["src/nao_existe.py"]
            payload["threats"][1]["verification_test"] = ["tests/test_inexistente.py"]
            mutated = (
                text[: match.start(1)]
                + json.dumps(payload, ensure_ascii=False, indent=2)
                + text[match.end(1) :]
            )
            target_doc.write_text(mutated, encoding="utf-8")

            findings = stride.run_stride_audit(repo)
            codes = {f.code for f in findings}
            self.assertIn("STRIDE_MITIGATION_REF_NOT_FOUND", codes)
            self.assertIn("STRIDE_VERIFICATION_TEST_NOT_FOUND", codes)

    def test_missing_required_schema_fields_fail_audit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _build_synthetic_repo(repo)
            target_doc = repo / stride.REQUIRED_THREAT_MODELS[0]
            text = target_doc.read_text(encoding="utf-8")
            match = stride.STRIDE_FENCE_RE.search(text)
            self.assertIsNotNone(match)
            assert match is not None
            payload = json.loads(match.group(1))
            payload.pop("trust_boundaries")
            payload["threats"][0].pop("owner_role")
            mutated = (
                text[: match.start(1)]
                + json.dumps(payload, ensure_ascii=False, indent=2)
                + text[match.end(1) :]
            )
            target_doc.write_text(mutated, encoding="utf-8")

            findings = stride.run_stride_audit(repo)
            codes = {f.code for f in findings}
            self.assertIn("STRIDE_FIELD_MISSING", codes)
            self.assertIn("STRIDE_THREAT_FIELD_MISSING", codes)

    def test_stride_auditor_rejects_duplicate_json_keys_and_nan(self) -> None:
        test_stride_auditor_rejects_duplicate_json_keys_and_nan()

    def test_stride_auditor_enforces_f4_m0_and_rust_h5_verifier_anchors(self) -> None:
        test_stride_auditor_enforces_f4_m0_and_rust_h5_verifier_anchors()

    def test_zero_trust_matrix_tracks_rust_h5_verifier_and_f4_m0_boundaries(self) -> None:
        test_zero_trust_matrix_tracks_rust_h5_verifier_and_f4_m0_boundaries()


def test_stride_auditor_rejects_duplicate_json_keys_and_nan() -> None:
    """Auditor STRIDE emite STRIDE_SCHEMA_INVALID_JSON para chave duplicada ou NaN no bloco JSON."""
    with tempfile.TemporaryDirectory(prefix="arkhe-stride-strict-") as tmp:
        repo = Path(tmp)
        _build_synthetic_repo(repo)
        target_doc = repo / stride.REQUIRED_THREAT_MODELS[0]
        original_text = target_doc.read_text(encoding="utf-8")
        match = stride.STRIDE_FENCE_RE.search(original_text)
        assert match is not None
        original_json = match.group(1)

        # 1. Chave duplicada no bloco JSON stride-threat-model
        dup_json = original_json.replace(
            '"surface":',
            '"surface": "shadowed-surface",\n  "surface":',
            1,
        )
        assert dup_json != original_json
        target_doc.write_text(
            original_text[: match.start(1)] + dup_json + original_text[match.end(1) :],
            encoding="utf-8",
        )
        findings_dup = stride.run_stride_audit(repo)
        codes_dup = {f.code for f in findings_dup}
        assert "STRIDE_SCHEMA_INVALID_JSON" in codes_dup, (
            f"Esperado STRIDE_SCHEMA_INVALID_JSON para chave duplicada, obtido: {findings_dup}"
        )

        # 2. Constante numérica não finita (NaN) no bloco JSON stride-threat-model
        nan_json = original_json.replace(
            '"schema_version":',
            '"cvss_score": NaN,\n  "schema_version":',
            1,
        )
        assert nan_json != original_json
        target_doc.write_text(
            original_text[: match.start(1)] + nan_json + original_text[match.end(1) :],
            encoding="utf-8",
        )
        findings_nan = stride.run_stride_audit(repo)
        codes_nan = {f.code for f in findings_nan}
        assert "STRIDE_SCHEMA_INVALID_JSON" in codes_nan, (
            f"Esperado STRIDE_SCHEMA_INVALID_JSON para NaN, obtido: {findings_nan}"
        )


def test_security_boundaries_manifest_matches_code_and_docs() -> None:
    """Teste consumidor fail-closed: garante manifesto declarativo `docs/security/security-boundaries.manifest.json` e as 10 novas fronteiras Ring 0–6."""
    # 1. Constantes hardcoded antigas devem ter sido removidas de check_stride_threat_models.py.
    assert not hasattr(stride, "REQUIRED_SURFACE_ANCHORS"), (
        "REQUIRED_SURFACE_ANCHORS hardcoded deve ser removido em favor de docs/security/security-boundaries.manifest.json."
    )
    assert not hasattr(stride, "REQUIRED_EXTERNAL_SURFACE_ANCHORS"), (
        "REQUIRED_EXTERNAL_SURFACE_ANCHORS hardcoded deve ser removido em favor de docs/security/security-boundaries.manifest.json."
    )

    manifest_path = ROOT / stride.SECURITY_BOUNDARIES_MANIFEST_REL_PATH
    assert manifest_path.is_file(), (
        f"Manifesto declarativo obrigatório ausente: {stride.SECURITY_BOUNDARIES_MANIFEST_REL_PATH}"
    )

    raw_manifest = manifest_path.read_text(encoding="utf-8")
    manifest = strict_json_loads(raw_manifest, source=stride.SECURITY_BOUNDARIES_MANIFEST_REL_PATH)
    assert isinstance(manifest, dict)
    assert manifest.get("schema_version") == "1.0"
    assert set(manifest.keys()) == set(stride.ALLOWED_MANIFEST_ROOT_KEYS)

    enums = manifest.get("enums")
    assert isinstance(enums, dict)
    assert set(enums.keys()) == set(stride.ALLOWED_MANIFEST_ENUM_KEYS)
    assert enums.get("ring") == [f"ring-{i}" for i in range(7)]
    assert enums.get("repo") == ["arkhe-chain", "quadratic-agi"]
    assert enums.get("surface") == list(stride.REQUIRED_THREAT_MODELS)
    assert enums.get("zero_trust_boundary") == list(soc.REQUIRED_ZERO_TRUST_BOUNDARIES)
    assert enums.get("symbol_kind") == [
        "function",
        "type",
        "constant",
        "rego_rule",
        "manifest_file",
    ]

    boundaries_list = manifest.get("boundaries")
    assert isinstance(boundaries_list, list) and boundaries_list
    boundary_ids = {entry["id"] for entry in boundaries_list if isinstance(entry, dict)}
    for expected_id in (
        "SB-075",
        "SB-076",
        "SB-077",
        "SB-078",
        "SB-079",
        "SB-080",
        "SB-081",
        "SB-082",
        "SB-083",
        "SB-084",
        "SB-085",
        "SB-086",
        "SB-087",
        "SB-088",
        "SB-089",
        "SB-090",
        "SB-091",
        "SB-092",
        "SB-093",
        "SB-094",
        "SB-095",
        "SB-096",
        "SB-097",
        "SB-098",
        "SB-099",
        "SB-100",
        "SB-101",
        "SB-102",
        "SB-103",
        "SB-104",
        "SB-105",
        "SB-106",
        "SB-107",
        "SB-108",
        "SB-109",
        "SB-110",
    ):
        assert expected_id in boundary_ids, (
            f"Manifesto deve conter a fronteira Ring 0–6 obrigatória `{expected_id}`."
        )
    for entry in boundaries_list:
        assert isinstance(entry, dict)
        assert set(entry.keys()) == set(stride.ALLOWED_MANIFEST_BOUNDARY_KEYS)

    expected_new_local_by_doc: dict[str, tuple[str, ...]] = {
        "docs/security/THREAT-MODEL-API-RAG-HTTP.md": (
            "verification/crates/photonic-h5-verifier/src/main.rs::verify_bundle_json_text",
            "orchestration/arkhe-broker-daemon/src/kill_switch.rs::KillSwitchController",
            "integration/arkhe-ethercat-types/src/ipc.rs::decode_json_line",
            "cognition/arkhe-runtime/arkhe_runtime/inner_probing.py::DeterministicInnerProbeEvaluator",
            "ops/multicloud/scripts/strict_io.py::strict_json_loads",
            "cognition/arkhe-metacognition/src/gate.rs::ConstitutionalEnforcementMode",
            "cognition/arkhe-runtime/arkhe_runtime/gate.py::ConstitutionalEnforcementMode",
            "cognition/arkhe-cognition-sdk/src/model_provider.rs::VerifiedModelPinConfig",
            "cognition/arkhe-runtime/arkhe_runtime/model_artifact_manifest.py::ModelArtifactManifest",
            "cognition/arkhe-runtime/arkhe_runtime/operational_governance.py::UnixSocketKillSwitchProvider",
            "kernel/arkhe-kernel/src/broker_sqlite.rs::GlobalKillSwitchState",
            "cognition/arkhe-runtime/arkhe_runtime/jinja_ssti_guard.py::validate_jinja_template",
            "evidence/arkhe-evidential-daemon/src/server.rs::read_bounded_ipc_line",
            "integration/arkhe-ethercat-bus/src/daemon.rs::read_bounded_ipc_line",
            "packaging/core/crates/arkhe-provenance-mcp/src/lib.rs::validate_mcp_mediation_request",
            "cognition/arkhe-runtime/arkhe_runtime/metacognition/graduated_response.py::AuthorityToken",
            "cognition/arkhe-runtime/arkhe_runtime/fleet_quarantine.py::HumanEscalationBudget",
            "orchestration/arkhe-broker-daemon/src/queue.rs::PersistentRiskLedger",
        ),
        "docs/security/THREAT-MODEL-P2P-ONCHAIN-SIGNER.md": (
            "governance/arkhe-governance/src/authority_snapshot.rs::GovernanceAuthoritySnapshot",
            "governance/arkhe-governance/src/policy_bundle.rs::GovernanceTrustRegistry",
            "governance/arkhe-governance/src/mandate.rs::mandate_within_constitution",
            "kernel/arkhe-core/src/workload_identity.rs::SessionIdentityBinding",
            "orchestration/arkhe-runtime/src/emergent_aggregator.rs::resume_chain_state",
            "ops/merge_gate/readonly_actiongate.py::evaluate_merge_gate",
            "kernel/arkhe-core/src/egress.rs::validate_rpc_or_http_endpoint",
            "orchestration/arkhe-lease-distributor/src/lib.rs::MAX_LEASE_HTTP_RESPONSE_BYTES",
            "cognition/arkhe-runtime/arkhe_runtime/ledger_v0616/crypto_and_locks_v0616.py::AuthorityTrustStore",
            "cognition/arkhe-runtime/arkhe_runtime/ledger_v0616/nca001_adapter.py::verify_v0617_sha256_manifest",
            "p2p/crates/common/arkhe-tee/src/collateral_cache.rs::validate_cache_key",
        ),
    }
    expected_new_external_by_doc: dict[str, tuple[str, ...]] = {
        "docs/security/THREAT-MODEL-API-RAG-HTTP.md": (
            "quadratic-agi/packages/agi-core/src/agi_core/graph_contract.py::from_dict",
            "quadratic-agi/packages/agi-core/src/agi_core/mcp_browser_sidecar.py::BrowserSandboxSidecarEngine",
            "quadratic-agi/packages/agi-core/src/agi_core/mcp_browser_client.py::McpBrowserSidecarClient",
            "quadratic-agi/packages/agi-core/src/agi_core/artifact_guard.py::validate_artifact_bytes",
        ),
        "docs/security/THREAT-MODEL-P2P-ONCHAIN-SIGNER.md": (
            "quadratic-agi/tools/agievm_verifier/src/agievm_verifier/rpc.py::JsonRpcClient",
            "quadratic-agi/arkhe-jules/crates/arkhe-jules-kernel/src/trust_root.rs::TrustRootManifest",
            "quadratic-agi/packages/agi-core/src/agi_core/release_manifest.py::verify_local_release_manifest",
            "quadratic-agi/packages/arkhe-juno-relayer/src/arkhe_juno_relayer/transport.py::validate_rpc_url",
            "quadratic-agi/scripts/check_agievm_abi_drift.py::check_parity",
        ),
    }

    assert stride.ALLOWED_MANIFEST_ROOT_KEYS == frozenset({"schema_version", "enums", "boundaries"})
    assert stride.ALLOWED_MANIFEST_ENUM_KEYS == frozenset(
        {"ring", "repo", "surface", "zero_trust_boundary", "symbol_kind"}
    )
    assert stride.ALLOWED_MANIFEST_BOUNDARY_KEYS == frozenset(
        {"id", "ring", "repo", "surface", "zero_trust_boundary", "path", "symbol", "symbol_kind"}
    )
    declared_ids = {
        entry["id"] for entry in manifest.get("boundaries", []) if isinstance(entry, dict)
    }
    expected_sb_ids = {f"SB-{num:03d}" for num in range(75, 119)}
    assert expected_sb_ids.issubset(declared_ids), (
        f"Manifesto omitiu IDs obrigatórios SB-075..SB-118: {sorted(expected_sb_ids - declared_ids)}"
    )

    local_anchors, external_anchors = stride.load_required_surface_anchors(ROOT)
    for rel_doc, anchors in expected_new_local_by_doc.items():
        registered = set(local_anchors.get(rel_doc, ()))
        missing = set(anchors) - registered
        assert not missing, (
            f"Manifesto[{rel_doc!r}] omitiu novas âncoras Ring 0–6 locais: {missing}"
        )
    for rel_doc, anchors in expected_new_external_by_doc.items():
        registered = set(external_anchors.get(rel_doc, ()))
        missing = set(anchors) - registered
        assert not missing, (
            f"Manifesto[{rel_doc!r}] omitiu novas âncoras Ring 0–6 cross-repo: {missing}"
        )

    # 2. Ambos os auditores (`check_stride_threat_models` e `check_cloud_security_soc`) passam no repo real.
    assert stride.audit_stride_threat_models(ROOT) == []
    assert soc.audit_security_boundaries_manifest(ROOT) == []
    assert soc.audit_zero_trust_matrix(ROOT) == []

    matrix_text = (ROOT / soc.ZERO_TRUST_MATRIX_REL_PATH).read_text(encoding="utf-8")
    assert "security-boundaries.manifest.json" in matrix_text
    for anchors in (*expected_new_local_by_doc.values(), *expected_new_external_by_doc.values()):
        for anchor in anchors:
            symbol = anchor.split("::", 1)[1]
            assert symbol in matrix_text, (
                f"ZERO-TRUST-PKI-PQC-MATRIX.md deve referenciar a nova fronteira Ring 0–6 `{symbol}`."
            )

    # 3. Negativo fail-closed: remover o manifesto faz ambos os auditores falharem.
    with tempfile.TemporaryDirectory() as tmp:
        repo = _stage_real_repo_copy(Path(tmp))
        (repo / stride.SECURITY_BOUNDARIES_MANIFEST_REL_PATH).unlink()

        stride_findings = stride.audit_stride_threat_models(repo)
        assert stride.SECURITY_BOUNDARIES_MANIFEST_MISSING in {f.code for f in stride_findings}, (
            f"Esperado {stride.SECURITY_BOUNDARIES_MANIFEST_MISSING}, obtido: {stride_findings}"
        )
        assert stride.main(["--root", str(repo)]) == 1

        soc_findings = soc.audit_security_boundaries_manifest(repo)
        assert soc.SECURITY_BOUNDARIES_MANIFEST_MISSING in {f.code for f in soc_findings}, (
            f"Esperado {soc.SECURITY_BOUNDARIES_MANIFEST_MISSING} no auditor SOC, obtido: {soc_findings}"
        )

    # 4. Negativo fail-closed: corromper o manifesto (chave duplicada, NaN, enum inválido, placeholder).
    corrupt_payloads: list[tuple[str, str, str]] = [
        (
            "duplicate_key",
            raw_manifest.replace(
                '"schema_version": "1.0",',
                '"schema_version": "1.0",\n  "schema_version": "1.0",',
                1,
            ),
            stride.SECURITY_BOUNDARIES_MANIFEST_INVALID_JSON,
        ),
        (
            "nan_constant",
            raw_manifest.replace(
                '"schema_version": "1.0",',
                '"schema_version": "1.0",\n  "score": NaN,',
                1,
            ),
            stride.SECURITY_BOUNDARIES_MANIFEST_INVALID_JSON,
        ),
        (
            "invalid_ring_enum",
            raw_manifest.replace('"ring": "ring-0"', '"ring": "ring-99"', 1),
            stride.SECURITY_BOUNDARIES_MANIFEST_SCHEMA_INVALID,
        ),
        (
            "placeholder_symbol",
            raw_manifest.replace('"symbol": "verify_bundle_json_text"', '"symbol": "TODO"', 1),
            stride.SECURITY_BOUNDARIES_MANIFEST_SCHEMA_INVALID,
        ),
        (
            "unknown_root_key",
            raw_manifest.replace(
                '"schema_version": "1.0",',
                '"schema_version": "1.0",\n  "extra_root_field": true,',
                1,
            ),
            stride.SECURITY_BOUNDARIES_MANIFEST_SCHEMA_INVALID,
        ),
        (
            "unknown_enum_key",
            raw_manifest.replace(
                '"enums": {',
                '"enums": {\n    "extra_enum": ["x"],',
                1,
            ),
            stride.SECURITY_BOUNDARIES_MANIFEST_SCHEMA_INVALID,
        ),
        (
            "unknown_boundary_entry_key",
            raw_manifest.replace(
                '"id": "SB-001",',
                '"id": "SB-001",\n      "extra_boundary_field": "forged",',
                1,
            ),
            stride.SECURITY_BOUNDARIES_MANIFEST_SCHEMA_INVALID,
        ),
    ]
    for label, mutated_text, expected_code in corrupt_payloads:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _stage_real_repo_copy(Path(tmp))
            (repo / stride.SECURITY_BOUNDARIES_MANIFEST_REL_PATH).write_text(
                mutated_text, encoding="utf-8"
            )
            stride_findings = stride.audit_stride_threat_models(repo)
            assert expected_code in {f.code for f in stride_findings}, (
                f"Mutação `{label}` deveria emitir {expected_code} no auditor STRIDE, obtido: {stride_findings}"
            )
            soc_findings = soc.audit_security_boundaries_manifest(repo)
            assert expected_code in {f.code for f in soc_findings}, (
                f"Mutação `{label}` deveria emitir {expected_code} no auditor SOC, obtido: {soc_findings}"
            )

    # 5. Negativo fail-closed: remover cada uma das 10 novas âncoras Ring 0–6 dos docs falha STRIDE.
    for rel_doc, anchors in expected_new_local_by_doc.items():
        for anchor in anchors:
            with tempfile.TemporaryDirectory() as tmp:
                repo = _stage_real_repo_copy(Path(tmp))
                target_doc = repo / rel_doc
                text = target_doc.read_text(encoding="utf-8")
                match = stride.STRIDE_FENCE_RE.search(text)
                assert match is not None
                payload = json.loads(match.group(1))
                for threat in payload["threats"]:
                    refs = threat.get("mitigation_ref")
                    if isinstance(refs, list):
                        remaining = [r for r in refs if r != anchor]
                        threat["mitigation_ref"] = (
                            remaining
                            if remaining
                            else ["ops/multicloud/scripts/check_stride_threat_models.py"]
                        )
                    elif refs == anchor:
                        threat["mitigation_ref"] = [
                            "ops/multicloud/scripts/check_stride_threat_models.py"
                        ]
                target_doc.write_text(
                    text[: match.start(1)]
                    + json.dumps(payload, ensure_ascii=False, indent=2)
                    + text[match.end(1) :],
                    encoding="utf-8",
                )
                findings = stride.audit_stride_threat_models(repo)
                assert stride.STRIDE_REQUIRED_SURFACE_MISSING in {f.code for f in findings}, (
                    f"Remover `{anchor}` de `{rel_doc}` deveria emitir "
                    f"{stride.STRIDE_REQUIRED_SURFACE_MISSING}, obtido: {findings}"
                )

    for rel_doc, anchors in expected_new_external_by_doc.items():
        for anchor in anchors:
            with tempfile.TemporaryDirectory() as tmp:
                repo = _stage_real_repo_copy(Path(tmp))
                target_doc = repo / rel_doc
                text = target_doc.read_text(encoding="utf-8")
                match = stride.STRIDE_FENCE_RE.search(text)
                assert match is not None
                payload = json.loads(match.group(1))
                payload["external_refs"] = [
                    r for r in payload.get("external_refs", []) if r != anchor
                ]
                target_doc.write_text(
                    text[: match.start(1)]
                    + json.dumps(payload, ensure_ascii=False, indent=2)
                    + text[match.end(1) :],
                    encoding="utf-8",
                )
                findings = stride.audit_stride_threat_models(repo)
                assert stride.STRIDE_REQUIRED_EXTERNAL_SURFACE_MISSING in {
                    f.code for f in findings
                }, (
                    f"Remover `{anchor}` de `external_refs` em `{rel_doc}` deveria emitir "
                    f"{stride.STRIDE_REQUIRED_EXTERNAL_SURFACE_MISSING}, obtido: {findings}"
                )

    # 6. Negativo fail-closed: remover símbolo no código local emite STRIDE_SYMBOL_NOT_FOUND.
    for anchors in expected_new_local_by_doc.values():
        for anchor in anchors:
            file_part, symbol = anchor.split("::", 1)
            with tempfile.TemporaryDirectory() as tmp:
                repo = _stage_real_repo_with_mutated_file(Path(tmp), file_part, symbol)
                findings = stride.audit_stride_threat_models(repo)
                assert stride.STRIDE_SYMBOL_NOT_FOUND in {f.code for f in findings}, (
                    f"Remover símbolo `{symbol}` de `{file_part}` deveria emitir "
                    f"{stride.STRIDE_SYMBOL_NOT_FOUND}, obtido: {findings}"
                )

    # 7. Negativo fail-closed: remover símbolo externo no fixture quadratic-agi emite STRIDE_SYMBOL_NOT_FOUND.
    for anchors in expected_new_external_by_doc.values():
        for ext_anchor in anchors:
            inner_ref = ext_anchor[len("quadratic-agi/") :]
            file_part, symbol = inner_ref.split("::", 1)
            with tempfile.TemporaryDirectory() as tmp:
                qagi_fixture = _materialize_real_quadratic_agi_fixture(Path(tmp) / "quadratic-agi")
                target_file = qagi_fixture / file_part
                target_file.write_text(
                    target_file.read_text(encoding="utf-8").replace(symbol, "removed_symbol"),
                    encoding="utf-8",
                )
                findings = stride.audit_stride_threat_models(ROOT, quadratic_agi_root=qagi_fixture)
                assert stride.STRIDE_SYMBOL_NOT_FOUND in {f.code for f in findings}, (
                    f"Remover símbolo `{symbol}` de `{file_part}` deveria emitir "
                    f"{stride.STRIDE_SYMBOL_NOT_FOUND}, obtido: {findings}"
                )


def test_stride_auditor_enforces_f4_m0_and_rust_h5_verifier_anchors() -> None:
    """Teste consumidor fail-closed: exige as 10 novas fronteiras Ring 0–6 (verificador Rust H5, F4 M0, EtherCAT IPC, inner_probing, strict_io, JsonRpcClient e graph_contract)."""
    expected_local_by_doc: dict[str, tuple[str, ...]] = {
        "docs/security/THREAT-MODEL-API-RAG-HTTP.md": (
            "verification/crates/photonic-h5-verifier/src/main.rs::verify_bundle_json_text",
            "orchestration/arkhe-broker-daemon/src/kill_switch.rs::KillSwitchController",
            "integration/arkhe-ethercat-types/src/ipc.rs::decode_json_line",
            "cognition/arkhe-runtime/arkhe_runtime/inner_probing.py::DeterministicInnerProbeEvaluator",
            "ops/multicloud/scripts/strict_io.py::strict_json_loads",
        ),
        "docs/security/THREAT-MODEL-P2P-ONCHAIN-SIGNER.md": (
            "governance/arkhe-governance/src/authority_snapshot.rs::GovernanceAuthoritySnapshot",
            "kernel/arkhe-core/src/workload_identity.rs::SessionIdentityBinding",
            "orchestration/arkhe-runtime/src/emergent_aggregator.rs::resume_chain_state",
        ),
    }
    expected_external_by_doc: dict[str, tuple[str, ...]] = {
        "docs/security/THREAT-MODEL-API-RAG-HTTP.md": (
            "quadratic-agi/packages/agi-core/src/agi_core/graph_contract.py::from_dict",
        ),
        "docs/security/THREAT-MODEL-P2P-ONCHAIN-SIGNER.md": (
            "quadratic-agi/tools/agievm_verifier/src/agievm_verifier/rpc.py::JsonRpcClient",
        ),
    }

    local_anchors, external_anchors = stride.load_required_surface_anchors(ROOT)
    for rel_doc, anchors in expected_local_by_doc.items():
        registered = set(local_anchors.get(rel_doc, ()))
        missing = set(anchors) - registered
        assert not missing, (
            f"Manifesto[{rel_doc!r}] omitiu âncoras obrigatórias Ring 0–6 (F4 M0 / H5 Rust): {missing}"
        )

    for rel_doc, anchors in expected_external_by_doc.items():
        registered = set(external_anchors.get(rel_doc, ()))
        missing = set(anchors) - registered
        assert not missing, (
            f"Manifesto[{rel_doc!r}] omitiu âncoras cross-repo obrigatórias: {missing}"
        )

    # 1. Caso positivo: repositório real passa integralmente com e sem `--quadratic-agi-root`.
    real_findings = stride.audit_stride_threat_models(ROOT)
    assert real_findings == [], (
        f"Auditoria STRIDE no repositório real falhou para âncoras F4 M0 / H5 Rust: {real_findings}"
    )
    assert stride.main(["--root", str(ROOT)]) == 0
    with tempfile.TemporaryDirectory() as tmp:
        qagi_fixture = _materialize_real_quadratic_agi_fixture(Path(tmp) / "quadratic-agi")
        assert stride.audit_stride_threat_models(ROOT, quadratic_agi_root=qagi_fixture) == []
        assert stride.main(["--root", str(ROOT), "--quadratic-agi-root", str(qagi_fixture)]) == 0

    # 2. Teste negativo fail-closed: remover qualquer uma das 8 âncoras locais dos blocos STRIDE falha.
    for rel_doc, anchors in expected_local_by_doc.items():
        for anchor in anchors:
            with tempfile.TemporaryDirectory() as tmp:
                repo = _stage_real_repo_copy(Path(tmp))
                target_doc = repo / rel_doc
                text = target_doc.read_text(encoding="utf-8")
                match = stride.STRIDE_FENCE_RE.search(text)
                assert match is not None
                payload = json.loads(match.group(1))
                for threat in payload["threats"]:
                    refs = threat.get("mitigation_ref")
                    if isinstance(refs, list):
                        remaining = [r for r in refs if r != anchor]
                        threat["mitigation_ref"] = (
                            remaining
                            if remaining
                            else ["ops/multicloud/scripts/check_stride_threat_models.py"]
                        )
                    elif refs == anchor:
                        threat["mitigation_ref"] = [
                            "ops/multicloud/scripts/check_stride_threat_models.py"
                        ]
                target_doc.write_text(
                    text[: match.start(1)]
                    + json.dumps(payload, ensure_ascii=False, indent=2)
                    + text[match.end(1) :],
                    encoding="utf-8",
                )

                findings = stride.audit_stride_threat_models(repo)
                codes = {f.code for f in findings}
                assert stride.STRIDE_REQUIRED_SURFACE_MISSING in codes, (
                    f"Remover `{anchor}` de `{rel_doc}` deveria emitir "
                    f"{stride.STRIDE_REQUIRED_SURFACE_MISSING}, obtido: {findings}"
                )
                assert stride.main(["--root", str(repo)]) == 1

    # 3. Teste negativo fail-closed: remover qualquer símbolo local no código emite STRIDE_SYMBOL_NOT_FOUND.
    for anchors in expected_local_by_doc.values():
        for anchor in anchors:
            file_part, symbol = anchor.split("::", 1)
            with tempfile.TemporaryDirectory() as tmp:
                repo = _stage_real_repo_with_mutated_file(Path(tmp), file_part, symbol)
                findings = stride.audit_stride_threat_models(repo)
                codes = {f.code for f in findings}
                assert stride.STRIDE_SYMBOL_NOT_FOUND in codes, (
                    f"Remover símbolo `{symbol}` de `{file_part}` deveria emitir "
                    f"{stride.STRIDE_SYMBOL_NOT_FOUND}, obtido: {findings}"
                )

    # 4. Teste negativo fail-closed: remover qualquer uma das 2 âncoras externas de `external_refs` falha.
    for rel_doc, anchors in expected_external_by_doc.items():
        for anchor in anchors:
            with tempfile.TemporaryDirectory() as tmp:
                repo = _stage_real_repo_copy(Path(tmp))
                target_doc = repo / rel_doc
                text = target_doc.read_text(encoding="utf-8")
                match = stride.STRIDE_FENCE_RE.search(text)
                assert match is not None
                payload = json.loads(match.group(1))
                payload["external_refs"] = [
                    r for r in payload.get("external_refs", []) if r != anchor
                ]
                target_doc.write_text(
                    text[: match.start(1)]
                    + json.dumps(payload, ensure_ascii=False, indent=2)
                    + text[match.end(1) :],
                    encoding="utf-8",
                )

                findings = stride.audit_stride_threat_models(repo)
                codes = {f.code for f in findings}
                assert stride.STRIDE_REQUIRED_EXTERNAL_SURFACE_MISSING in codes, (
                    f"Remover `{anchor}` de `external_refs` em `{rel_doc}` deveria emitir "
                    f"{stride.STRIDE_REQUIRED_EXTERNAL_SURFACE_MISSING}, obtido: {findings}"
                )
                assert stride.main(["--root", str(repo)]) == 1

    # 5. Teste negativo fail-closed: remover símbolo externo no fixture `quadratic-agi` emite STRIDE_SYMBOL_NOT_FOUND.
    for anchors in expected_external_by_doc.values():
        for ext_anchor in anchors:
            inner_ref = ext_anchor[len("quadratic-agi/") :]
            file_part, symbol = inner_ref.split("::", 1)
            with tempfile.TemporaryDirectory() as tmp:
                qagi_fixture = _materialize_real_quadratic_agi_fixture(Path(tmp) / "quadratic-agi")
                target_file = qagi_fixture / file_part
                target_file.write_text(
                    target_file.read_text(encoding="utf-8").replace(symbol, "removed_symbol"),
                    encoding="utf-8",
                )
                findings = stride.audit_stride_threat_models(ROOT, quadratic_agi_root=qagi_fixture)
                codes = {f.code for f in findings}
                assert stride.STRIDE_SYMBOL_NOT_FOUND in codes, (
                    f"Remover símbolo `{symbol}` de `{file_part}` deveria emitir "
                    f"{stride.STRIDE_SYMBOL_NOT_FOUND}, obtido: {findings}"
                )


def _extract_zero_trust_matrix_boundary_rows(matrix_text: str) -> dict[str, str]:
    """Extrai as linhas das 7 fronteiras críticas da tabela canônica de ZERO-TRUST-PKI-PQC-MATRIX.md."""
    rows: dict[str, str] = {}
    for line in matrix_text.splitlines():
        if not line.startswith("|"):
            continue
        for boundary in soc.REQUIRED_ZERO_TRUST_BOUNDARIES:
            if f"**{boundary}**" in line:
                rows[boundary] = line
    return rows


def test_zero_trust_matrix_tracks_rust_h5_verifier_and_f4_m0_boundaries() -> None:
    """Falha se ZERO-TRUST-PKI-PQC-MATRIX.md perder o mapeamento de fronteira para photonic-h5-verifier, GovernanceAuthoritySnapshot, SessionIdentityBinding ou KillSwitchController."""
    matrix_path = ROOT / soc.ZERO_TRUST_MATRIX_REL_PATH
    matrix_text = matrix_path.read_text(encoding="utf-8")
    boundary_rows = _extract_zero_trust_matrix_boundary_rows(matrix_text)

    required_boundary_tokens: tuple[tuple[str, tuple[str, ...]], ...] = (
        ("Evidence Plane & WormGraph", ("photonic-h5-verifier", "verify_bundle_json_text")),
        ("RAG & Cognition Boundary", ("GovernanceAuthoritySnapshot",)),
        ("IPC/Unix Socket & MCP", ("SessionIdentityBinding", "KillSwitchController")),
    )

    def _missing_tokens(text: str) -> list[str]:
        rows = _extract_zero_trust_matrix_boundary_rows(text)
        missing: list[str] = []
        for boundary, tokens in required_boundary_tokens:
            row = rows.get(boundary, "")
            for token in tokens:
                if token not in row:
                    missing.append(f"{boundary}::{token}")
        return missing

    assert _missing_tokens(matrix_text) == [], (
        "ZERO-TRUST-PKI-PQC-MATRIX.md omitiu mapeamentos obrigatórios de fronteira "
        f"(Rust H5 verifier / F4 M0): {_missing_tokens(matrix_text)}"
    )
    assert "scripts/verify_photonic_receipt_v1_h5.py::verify_bundle_dict" not in boundary_rows.get(
        "Evidence Plane & WormGraph", ""
    ), (
        "ZERO-TRUST-PKI-PQC-MATRIX.md não deve manter referência exclusivamente Python "
        "ao verificador H5 fotônico após migração para o verificador TCB Rust `photonic-h5-verifier`."
    )

    # Teste negativo fail-closed: remover qualquer uma das 4 fronteiras da matriz dispara detecção imediata.
    for token in (
        "photonic-h5-verifier",
        "GovernanceAuthoritySnapshot",
        "SessionIdentityBinding",
        "KillSwitchController",
    ):
        mutated = matrix_text.replace(token, "REMOVED_BOUNDARY_TOKEN")
        assert _missing_tokens(mutated), (
            f"Remover `{token}` de ZERO-TRUST-PKI-PQC-MATRIX.md deveria falhar o contrato de fronteiras."
        )


def test_stride_auditor_rejects_unknown_keys_f01() -> None:
    """Teste consumidor fail-closed: rejeita chaves desconhecidas na raiz e em `threats[]` dos blocos `stride-threat-model` (schema fechado F0.1)."""
    assert stride.STRIDE_UNKNOWN_FIELD == "STRIDE_UNKNOWN_FIELD"
    assert stride.ALLOWED_STRIDE_ROOT_KEYS == frozenset(
        {
            "schema_version",
            "surface",
            "assets",
            "trust_boundaries",
            "external_refs",
            "threats",
        }
    )
    assert stride.ALLOWED_STRIDE_THREAT_KEYS == frozenset(stride.REQUIRED_THREAT_FIELDS)

    # Caso 1: chave desconhecida na raiz do bloco JSON `stride-threat-model`
    with tempfile.TemporaryDirectory() as tmp:
        repo = Path(tmp)
        _build_synthetic_repo(repo)
        target_doc = repo / stride.REQUIRED_THREAT_MODELS[0]
        text = target_doc.read_text(encoding="utf-8")
        match = stride.STRIDE_FENCE_RE.search(text)
        assert match is not None
        payload = json.loads(match.group(1))
        payload["unexpected_root_field"] = "smuggled"
        target_doc.write_text(
            text[: match.start(1)]
            + json.dumps(payload, ensure_ascii=False, indent=2)
            + text[match.end(1) :],
            encoding="utf-8",
        )

        findings = stride.audit_stride_threat_models(repo)
        codes = {f.code for f in findings}
        assert stride.STRIDE_UNKNOWN_FIELD in codes, (
            f"Esperado {stride.STRIDE_UNKNOWN_FIELD} para chave desconhecida na raiz, obtido: {findings}"
        )
        assert stride.main(["--root", str(repo)]) == 1

    # Caso 2: chave desconhecida em um objeto de `threats[]`
    with tempfile.TemporaryDirectory() as tmp:
        repo = Path(tmp)
        _build_synthetic_repo(repo)
        target_doc = repo / stride.REQUIRED_THREAT_MODELS[1]
        text = target_doc.read_text(encoding="utf-8")
        match = stride.STRIDE_FENCE_RE.search(text)
        assert match is not None
        payload = json.loads(match.group(1))
        payload["threats"][0]["unexpected_threat_field"] = True
        target_doc.write_text(
            text[: match.start(1)]
            + json.dumps(payload, ensure_ascii=False, indent=2)
            + text[match.end(1) :],
            encoding="utf-8",
        )

        findings = stride.audit_stride_threat_models(repo)
        codes = {f.code for f in findings}
        assert stride.STRIDE_UNKNOWN_FIELD in codes, (
            f"Esperado {stride.STRIDE_UNKNOWN_FIELD} para chave desconhecida em threats[], obtido: {findings}"
        )
        assert stride.main(["--root", str(repo)]) == 1


def test_security_boundaries_manifest_covers_sb103_to_sb110() -> None:
    """Teste consumidor fail-closed: exige SB-103..SB-110 no manifesto, nos threat models STRIDE e na Matriz Zero-Trust."""
    manifest_path = ROOT / stride.SECURITY_BOUNDARIES_MANIFEST_REL_PATH
    manifest = strict_json_loads(manifest_path.read_bytes(), source=str(manifest_path))
    boundaries_by_id = {
        entry["id"]: entry
        for entry in manifest.get("boundaries", [])
        if isinstance(entry, dict) and isinstance(entry.get("id"), str)
    }

    expected_entries: dict[str, dict[str, str]] = {
        "SB-103": {
            "ring": "ring-6",
            "repo": "arkhe-chain",
            "surface": "docs/security/THREAT-MODEL-P2P-ONCHAIN-SIGNER.md",
            "zero_trust_boundary": "IPC/Unix Socket & MCP",
            "path": "orchestration/arkhe-runtime/src/fleet_quarantine.rs",
            "symbol": "QuarantineController",
            "symbol_kind": "type",
        },
        "SB-104": {
            "ring": "ring-5",
            "repo": "arkhe-chain",
            "surface": "docs/security/THREAT-MODEL-P2P-ONCHAIN-SIGNER.md",
            "zero_trust_boundary": "Evidence Plane & WormGraph",
            "path": "orchestration/arkhe-runtime/src/exec_dispatch.rs",
            "symbol": "load_outbox_file",
            "symbol_kind": "function",
        },
        "SB-105": {
            "ring": "ring-5",
            "repo": "arkhe-chain",
            "surface": "docs/security/THREAT-MODEL-P2P-ONCHAIN-SIGNER.md",
            "zero_trust_boundary": "Evidence Plane & WormGraph",
            "path": "evidence/arkhe-wormgraph/src/roster.rs",
            "symbol": "GovernanceRoster",
            "symbol_kind": "type",
        },
        "SB-106": {
            "ring": "ring-5",
            "repo": "arkhe-chain",
            "surface": "docs/security/THREAT-MODEL-P2P-ONCHAIN-SIGNER.md",
            "zero_trust_boundary": "P2P/Consensus & Signers",
            "path": "kernel/arkhe-chain/src/anchor.rs",
            "symbol": "PsbtSigner",
            "symbol_kind": "type",
        },
        "SB-107": {
            "ring": "ring-1",
            "repo": "arkhe-chain",
            "surface": "docs/security/THREAT-MODEL-P2P-ONCHAIN-SIGNER.md",
            "zero_trust_boundary": "P2P/Consensus & Signers",
            "path": "p2p/services/hyperspace-node/src/handshake.rs",
            "symbol": "IpConnectionLimiter",
            "symbol_kind": "type",
        },
        "SB-108": {
            "ring": "ring-5",
            "repo": "arkhe-chain",
            "surface": "docs/security/THREAT-MODEL-API-RAG-HTTP.md",
            "zero_trust_boundary": "Evidence Plane & WormGraph",
            "path": "cognition/arkhe-runtime/arkhe_runtime/rvf_rvqs_codec.py",
            "symbol": "validate_rvf_container",
            "symbol_kind": "function",
        },
        "SB-109": {
            "ring": "ring-2",
            "repo": "quadratic-agi",
            "surface": "docs/security/THREAT-MODEL-API-RAG-HTTP.md",
            "zero_trust_boundary": "IPC/Unix Socket & MCP",
            "path": "arkhe-jules/crates/arkhe-jules-daemon/src/service.rs",
            "symbol": "handle_reconcile_journal_hold",
            "symbol_kind": "function",
        },
        "SB-110": {
            "ring": "ring-2",
            "repo": "quadratic-agi",
            "surface": "docs/security/THREAT-MODEL-API-RAG-HTTP.md",
            "zero_trust_boundary": "RAG & Cognition Boundary",
            "path": "packages/agi-core/src/agi_core/langgraph_contract.py",
            "symbol": "triage_nested_payload",
            "symbol_kind": "function",
        },
    }

    # 1. Contrato no manifesto declarativo (SB-103..SB-110)
    for sb_id, expected in expected_entries.items():
        actual = boundaries_by_id.get(sb_id)
        assert actual is not None, (
            f"Manifesto omitiu a fronteira obrigatória `{sb_id}` ({expected['path']}::{expected['symbol']})."
        )
        for field, expected_val in expected.items():
            assert actual.get(field) == expected_val, (
                f"{sb_id}.{field} divergente: esperado `{expected_val}`, obtido `{actual.get(field)}`."
            )

    local_anchors, external_anchors = stride.load_required_surface_anchors(ROOT)
    expected_local_by_doc: dict[str, list[str]] = {doc: [] for doc in stride.REQUIRED_THREAT_MODELS}
    expected_external_by_doc: dict[str, list[str]] = {
        doc: [] for doc in stride.REQUIRED_THREAT_MODELS
    }
    for entry in expected_entries.values():
        ref = f"{entry['path']}::{entry['symbol']}"
        if entry["repo"] == "arkhe-chain":
            expected_local_by_doc[entry["surface"]].append(ref)
        else:
            expected_external_by_doc[entry["surface"]].append(f"quadratic-agi/{ref}")

    for rel_doc, anchors in expected_local_by_doc.items():
        missing = set(anchors) - set(local_anchors.get(rel_doc, ()))
        assert not missing, (
            f"Manifesto[{rel_doc!r}] omitiu âncoras locais SB-103..SB-110: {sorted(missing)}"
        )
    for rel_doc, anchors in expected_external_by_doc.items():
        missing = set(anchors) - set(external_anchors.get(rel_doc, ()))
        assert not missing, (
            f"Manifesto[{rel_doc!r}] omitiu âncoras cross-repo SB-103..SB-110: {sorted(missing)}"
        )

    # 2. Auditoria STRIDE e Matriz Zero-Trust passam no repositório real
    assert stride.audit_stride_threat_models(ROOT) == []
    assert soc.audit_security_boundaries_manifest(ROOT) == []
    assert soc.audit_zero_trust_matrix(ROOT) == []

    with tempfile.TemporaryDirectory() as tmp:
        qagi_fixture = _materialize_real_quadratic_agi_fixture(Path(tmp) / "quadratic-agi")
        assert stride.audit_stride_threat_models(ROOT, quadratic_agi_root=qagi_fixture) == []

    matrix_text = (ROOT / soc.ZERO_TRUST_MATRIX_REL_PATH).read_text(encoding="utf-8")
    boundary_rows = _extract_zero_trust_matrix_boundary_rows(matrix_text)
    for sb_id, entry in expected_entries.items():
        row = boundary_rows.get(entry["zero_trust_boundary"], "")
        assert entry["symbol"] in row, (
            f"ZERO-TRUST-PKI-PQC-MATRIX.md (linha `{entry['zero_trust_boundary']}`) "
            f"deve referenciar `{entry['symbol']}` ({sb_id})."
        )

    # 3. Negativo fail-closed: remover qualquer âncora local SB-103..SB-108 do threat model falha STRIDE
    for rel_doc, anchors in expected_local_by_doc.items():
        for anchor in anchors:
            with tempfile.TemporaryDirectory() as tmp:
                repo = _stage_real_repo_copy(Path(tmp))
                target_doc = repo / rel_doc
                text = target_doc.read_text(encoding="utf-8")
                match = stride.STRIDE_FENCE_RE.search(text)
                assert match is not None
                payload = json.loads(match.group(1))
                for threat in payload["threats"]:
                    refs = threat.get("mitigation_ref")
                    if isinstance(refs, list):
                        remaining = [r for r in refs if r != anchor]
                        threat["mitigation_ref"] = (
                            remaining
                            if remaining
                            else ["ops/multicloud/scripts/check_stride_threat_models.py"]
                        )
                    elif refs == anchor:
                        threat["mitigation_ref"] = [
                            "ops/multicloud/scripts/check_stride_threat_models.py"
                        ]
                target_doc.write_text(
                    text[: match.start(1)]
                    + json.dumps(payload, ensure_ascii=False, indent=2)
                    + text[match.end(1) :],
                    encoding="utf-8",
                )
                findings = stride.audit_stride_threat_models(repo)
                assert stride.STRIDE_REQUIRED_SURFACE_MISSING in {f.code for f in findings}, (
                    f"Remover `{anchor}` de `{rel_doc}` deveria emitir "
                    f"{stride.STRIDE_REQUIRED_SURFACE_MISSING}, obtido: {findings}"
                )

    # 4. Negativo fail-closed: remover qualquer âncora externa SB-109..SB-110 de external_refs falha STRIDE
    for rel_doc, anchors in expected_external_by_doc.items():
        for anchor in anchors:
            with tempfile.TemporaryDirectory() as tmp:
                repo = _stage_real_repo_copy(Path(tmp))
                target_doc = repo / rel_doc
                text = target_doc.read_text(encoding="utf-8")
                match = stride.STRIDE_FENCE_RE.search(text)
                assert match is not None
                payload = json.loads(match.group(1))
                payload["external_refs"] = [
                    r for r in payload.get("external_refs", []) if r != anchor
                ]
                target_doc.write_text(
                    text[: match.start(1)]
                    + json.dumps(payload, ensure_ascii=False, indent=2)
                    + text[match.end(1) :],
                    encoding="utf-8",
                )
                findings = stride.audit_stride_threat_models(repo)
                assert stride.STRIDE_REQUIRED_EXTERNAL_SURFACE_MISSING in {
                    f.code for f in findings
                }, (
                    f"Remover `{anchor}` de `external_refs` em `{rel_doc}` deveria emitir "
                    f"{stride.STRIDE_REQUIRED_EXTERNAL_SURFACE_MISSING}, obtido: {findings}"
                )

    # 5. Negativo fail-closed: remover símbolo local ou externo no código/fixture emite STRIDE_SYMBOL_NOT_FOUND
    for anchors in expected_local_by_doc.values():
        for anchor in anchors:
            file_part, symbol = anchor.split("::", 1)
            with tempfile.TemporaryDirectory() as tmp:
                repo = _stage_real_repo_with_mutated_file(Path(tmp), file_part, symbol)
                findings = stride.audit_stride_threat_models(repo)
                assert stride.STRIDE_SYMBOL_NOT_FOUND in {f.code for f in findings}, (
                    f"Remover símbolo `{symbol}` de `{file_part}` deveria emitir "
                    f"{stride.STRIDE_SYMBOL_NOT_FOUND}, obtido: {findings}"
                )

    for anchors in expected_external_by_doc.values():
        for ext_anchor in anchors:
            inner_ref = ext_anchor[len("quadratic-agi/") :]
            file_part, symbol = inner_ref.split("::", 1)
            with tempfile.TemporaryDirectory() as tmp:
                qagi_fixture = _materialize_real_quadratic_agi_fixture(Path(tmp) / "quadratic-agi")
                target_file = qagi_fixture / file_part
                target_file.write_text(
                    target_file.read_text(encoding="utf-8").replace(symbol, "removed_symbol"),
                    encoding="utf-8",
                )
                findings = stride.audit_stride_threat_models(ROOT, quadratic_agi_root=qagi_fixture)
                assert stride.STRIDE_SYMBOL_NOT_FOUND in {f.code for f in findings}, (
                    f"Remover símbolo `{symbol}` de `{file_part}` deveria emitir "
                    f"{stride.STRIDE_SYMBOL_NOT_FOUND}, obtido: {findings}"
                )


def test_security_boundaries_manifest_covers_sb111_to_sb118() -> None:
    """Teste consumidor fail-closed: exige migração de SB-099 e ancoragem de SB-111..SB-118 no manifesto, STRIDE e Matriz Zero-Trust."""
    manifest_path = ROOT / stride.SECURITY_BOUNDARIES_MANIFEST_REL_PATH
    manifest = strict_json_loads(manifest_path.read_bytes(), source=str(manifest_path))
    boundaries_by_id = {
        entry["id"]: entry
        for entry in manifest.get("boundaries", [])
        if isinstance(entry, dict) and isinstance(entry.get("id"), str)
    }

    # 1. Migração obrigatória de SB-099 (delete-first de ap2_payment.rs::ChannelRiskBudget)
    obsolete_sb099_ref = "orchestration/arkhe-broker-daemon/src/ap2_payment.rs::ChannelRiskBudget"
    manifest_text = manifest_path.read_text(encoding="utf-8")
    api_doc_text = (ROOT / "docs/security/THREAT-MODEL-API-RAG-HTTP.md").read_text(encoding="utf-8")
    matrix_text = (ROOT / soc.ZERO_TRUST_MATRIX_REL_PATH).read_text(encoding="utf-8")
    assert "ChannelRiskBudget" not in manifest_text, (
        "Referência obsoleta `ChannelRiskBudget` não deve permanecer em security-boundaries.manifest.json."
    )
    assert obsolete_sb099_ref not in api_doc_text and "ChannelRiskBudget" not in api_doc_text, (
        "Referência obsoleta `ap2_payment.rs::ChannelRiskBudget` não deve permanecer em THREAT-MODEL-API-RAG-HTTP.md."
    )
    assert obsolete_sb099_ref not in matrix_text and "ChannelRiskBudget" not in matrix_text, (
        "Referência obsoleta `ap2_payment.rs::ChannelRiskBudget` não deve permanecer em ZERO-TRUST-PKI-PQC-MATRIX.md."
    )

    expected_entries: dict[str, dict[str, str]] = {
        "SB-099": {
            "ring": "ring-2",
            "repo": "arkhe-chain",
            "surface": "docs/security/THREAT-MODEL-API-RAG-HTTP.md",
            "zero_trust_boundary": "RAG & Cognition Boundary",
            "path": "orchestration/arkhe-broker-daemon/src/queue.rs",
            "symbol": "PersistentRiskLedger",
            "symbol_kind": "type",
        },
        "SB-111": {
            "ring": "ring-5",
            "repo": "arkhe-chain",
            "surface": "docs/security/THREAT-MODEL-P2P-ONCHAIN-SIGNER.md",
            "zero_trust_boundary": "Evidence Plane & WormGraph",
            "path": "cognition/arkhe-runtime/arkhe_runtime/ledger_v0616/homologation.py",
            "symbol": "verify_g12_approval",
            "symbol_kind": "function",
        },
        "SB-112": {
            "ring": "ring-6",
            "repo": "arkhe-chain",
            "surface": "docs/security/THREAT-MODEL-API-RAG-HTTP.md",
            "zero_trust_boundary": "RAG & Cognition Boundary",
            "path": "cognition/arkhe-runtime/arkhe_runtime/scalable_oversight.py",
            "symbol": "EvaluatorKeyRegistry",
            "symbol_kind": "type",
        },
        "SB-113": {
            "ring": "ring-2",
            "repo": "arkhe-chain",
            "surface": "docs/security/THREAT-MODEL-API-RAG-HTTP.md",
            "zero_trust_boundary": "RAG & Cognition Boundary",
            "path": "cognition/arkhe-rag/src/citation.rs",
            "symbol": "SuspiciousUnicodeObfuscation",
            "symbol_kind": "type",
        },
        "SB-114": {
            "ring": "ring-6",
            "repo": "arkhe-chain",
            "surface": "docs/security/THREAT-MODEL-P2P-ONCHAIN-SIGNER.md",
            "zero_trust_boundary": "P2P/Consensus & Signers",
            "path": "p2p/services/governance-sidecar/src/quorum.rs",
            "symbol": "GovernanceEngine",
            "symbol_kind": "type",
        },
        "SB-115": {
            "ring": "ring-4",
            "repo": "arkhe-chain",
            "surface": "docs/security/THREAT-MODEL-API-RAG-HTTP.md",
            "zero_trust_boundary": "Data Plane HTTP/API",
            "path": "integration/arkhe-pix/crates/arkhe-pix-bcb-native/src/x509.rs",
            "symbol": "CrlOcspRevocationChecker",
            "symbol_kind": "type",
        },
        "SB-116": {
            "ring": "ring-1",
            "repo": "arkhe-chain",
            "surface": "docs/security/THREAT-MODEL-API-RAG-HTTP.md",
            "zero_trust_boundary": "IPC/Unix Socket & MCP",
            "path": "orchestration/arkhe-safety-daemon/src/sim_bridge.rs",
            "symbol": "SimBridgeSession",
            "symbol_kind": "type",
        },
        "SB-117": {
            "ring": "ring-4",
            "repo": "quadratic-agi",
            "surface": "docs/security/THREAT-MODEL-API-RAG-HTTP.md",
            "zero_trust_boundary": "Data Plane HTTP/API",
            "path": "arkhe-jules/crates/arkhe-jules-core/src/egress.rs",
            "symbol": "SafeEgressResolver",
            "symbol_kind": "type",
        },
        "SB-118": {
            "ring": "ring-2",
            "repo": "quadratic-agi",
            "surface": "docs/security/THREAT-MODEL-API-RAG-HTTP.md",
            "zero_trust_boundary": "RAG & Cognition Boundary",
            "path": "packages/agi-core/src/agi_core/multimodal_eval.py",
            "symbol": "MultimodalEvalHarness",
            "symbol_kind": "type",
        },
    }

    # 2. Contrato fechado F0.1 no manifesto declarativo (SB-099 atualizado e SB-111..SB-118)
    for sb_id, expected in expected_entries.items():
        actual = boundaries_by_id.get(sb_id)
        assert actual is not None, (
            f"Manifesto omitiu a fronteira obrigatória `{sb_id}` ({expected['path']}::{expected['symbol']})."
        )
        for field, expected_val in expected.items():
            assert actual.get(field) == expected_val, (
                f"{sb_id}.{field} divergente: esperado `{expected_val}`, obtido `{actual.get(field)}`."
            )

    local_anchors, external_anchors = stride.load_required_surface_anchors(ROOT)
    expected_local_by_doc: dict[str, list[str]] = {doc: [] for doc in stride.REQUIRED_THREAT_MODELS}
    expected_external_by_doc: dict[str, list[str]] = {
        doc: [] for doc in stride.REQUIRED_THREAT_MODELS
    }
    for entry in expected_entries.values():
        ref = f"{entry['path']}::{entry['symbol']}"
        if entry["repo"] == "arkhe-chain":
            expected_local_by_doc[entry["surface"]].append(ref)
        else:
            expected_external_by_doc[entry["surface"]].append(f"quadratic-agi/{ref}")

    for rel_doc, anchors in expected_local_by_doc.items():
        missing = set(anchors) - set(local_anchors.get(rel_doc, ()))
        assert not missing, (
            f"Manifesto[{rel_doc!r}] omitiu âncoras locais SB-099/SB-111..SB-116: {sorted(missing)}"
        )
    for rel_doc, anchors in expected_external_by_doc.items():
        missing = set(anchors) - set(external_anchors.get(rel_doc, ()))
        assert not missing, (
            f"Manifesto[{rel_doc!r}] omitiu âncoras cross-repo SB-117..SB-118: {sorted(missing)}"
        )

    # 3. Auditoria STRIDE e Matriz Zero-Trust passam no repositório real
    assert stride.audit_stride_threat_models(ROOT) == []
    assert soc.audit_security_boundaries_manifest(ROOT) == []
    assert soc.audit_zero_trust_matrix(ROOT) == []

    with tempfile.TemporaryDirectory() as tmp:
        qagi_fixture = _materialize_real_quadratic_agi_fixture(Path(tmp) / "quadratic-agi")
        assert stride.audit_stride_threat_models(ROOT, quadratic_agi_root=qagi_fixture) == []

    boundary_rows = _extract_zero_trust_matrix_boundary_rows(matrix_text)
    for sb_id, entry in expected_entries.items():
        row = boundary_rows.get(entry["zero_trust_boundary"], "")
        assert entry["symbol"] in row, (
            f"ZERO-TRUST-PKI-PQC-MATRIX.md (linha `{entry['zero_trust_boundary']}`) "
            f"deve referenciar `{entry['symbol']}` ({sb_id})."
        )

    # 4. Negativo fail-closed: remover qualquer âncora local (SB-099, SB-111..SB-116) do threat model falha STRIDE
    for rel_doc, anchors in expected_local_by_doc.items():
        for anchor in anchors:
            with tempfile.TemporaryDirectory() as tmp:
                repo = _stage_real_repo_copy(Path(tmp))
                target_doc = repo / rel_doc
                text = target_doc.read_text(encoding="utf-8")
                match = stride.STRIDE_FENCE_RE.search(text)
                assert match is not None
                payload = json.loads(match.group(1))
                for threat in payload["threats"]:
                    refs = threat.get("mitigation_ref")
                    if isinstance(refs, list):
                        remaining = [r for r in refs if r != anchor]
                        threat["mitigation_ref"] = (
                            remaining
                            if remaining
                            else ["ops/multicloud/scripts/check_stride_threat_models.py"]
                        )
                    elif refs == anchor:
                        threat["mitigation_ref"] = [
                            "ops/multicloud/scripts/check_stride_threat_models.py"
                        ]
                target_doc.write_text(
                    text[: match.start(1)]
                    + json.dumps(payload, ensure_ascii=False, indent=2)
                    + text[match.end(1) :],
                    encoding="utf-8",
                )
                findings = stride.audit_stride_threat_models(repo)
                assert stride.STRIDE_REQUIRED_SURFACE_MISSING in {f.code for f in findings}, (
                    f"Remover `{anchor}` de `{rel_doc}` deveria emitir "
                    f"{stride.STRIDE_REQUIRED_SURFACE_MISSING}, obtido: {findings}"
                )

    # 5. Negativo fail-closed: remover qualquer âncora externa (SB-117..SB-118) de external_refs falha STRIDE
    for rel_doc, anchors in expected_external_by_doc.items():
        for anchor in anchors:
            with tempfile.TemporaryDirectory() as tmp:
                repo = _stage_real_repo_copy(Path(tmp))
                target_doc = repo / rel_doc
                text = target_doc.read_text(encoding="utf-8")
                match = stride.STRIDE_FENCE_RE.search(text)
                assert match is not None
                payload = json.loads(match.group(1))
                payload["external_refs"] = [
                    r for r in payload.get("external_refs", []) if r != anchor
                ]
                target_doc.write_text(
                    text[: match.start(1)]
                    + json.dumps(payload, ensure_ascii=False, indent=2)
                    + text[match.end(1) :],
                    encoding="utf-8",
                )
                findings = stride.audit_stride_threat_models(repo)
                assert stride.STRIDE_REQUIRED_EXTERNAL_SURFACE_MISSING in {
                    f.code for f in findings
                }, (
                    f"Remover `{anchor}` de `external_refs` em `{rel_doc}` deveria emitir "
                    f"{stride.STRIDE_REQUIRED_EXTERNAL_SURFACE_MISSING}, obtido: {findings}"
                )

    # 6. Negativo fail-closed: remover símbolo local ou externo no código/fixture emite STRIDE_SYMBOL_NOT_FOUND
    for anchors in expected_local_by_doc.values():
        for anchor in anchors:
            file_part, symbol = anchor.split("::", 1)
            with tempfile.TemporaryDirectory() as tmp:
                repo = _stage_real_repo_with_mutated_file(Path(tmp), file_part, symbol)
                findings = stride.audit_stride_threat_models(repo)
                assert stride.STRIDE_SYMBOL_NOT_FOUND in {f.code for f in findings}, (
                    f"Remover símbolo `{symbol}` de `{file_part}` deveria emitir "
                    f"{stride.STRIDE_SYMBOL_NOT_FOUND}, obtido: {findings}"
                )

    for anchors in expected_external_by_doc.values():
        for ext_anchor in anchors:
            inner_ref = ext_anchor[len("quadratic-agi/") :]
            file_part, symbol = inner_ref.split("::", 1)
            with tempfile.TemporaryDirectory() as tmp:
                qagi_fixture = _materialize_real_quadratic_agi_fixture(Path(tmp) / "quadratic-agi")
                target_file = qagi_fixture / file_part
                target_file.write_text(
                    target_file.read_text(encoding="utf-8").replace(symbol, "removed_symbol"),
                    encoding="utf-8",
                )
                findings = stride.audit_stride_threat_models(ROOT, quadratic_agi_root=qagi_fixture)
                assert stride.STRIDE_SYMBOL_NOT_FOUND in {f.code for f in findings}, (
                    f"Remover símbolo `{symbol}` de `{file_part}` deveria emitir "
                    f"{stride.STRIDE_SYMBOL_NOT_FOUND}, obtido: {findings}"
                )


def test_stride_manifest_sb099_anchors_persistent_risk_ledger() -> None:
    """Contrato fail-first de SB-099: exige queue.rs::PersistentRiskLedger e rejeita símbolo obsoleto."""
    manifest_path = ROOT / stride.SECURITY_BOUNDARIES_MANIFEST_REL_PATH
    manifest = strict_json_loads(
        manifest_path.read_text(encoding="utf-8"),
        source=stride.SECURITY_BOUNDARIES_MANIFEST_REL_PATH,
    )
    boundaries_by_id = {
        entry["id"]: entry for entry in manifest.get("boundaries", []) if isinstance(entry, dict)
    }
    sb099 = boundaries_by_id.get("SB-099")
    assert sb099 is not None, "Manifesto deve conter a fronteira obrigatória `SB-099`."
    assert sb099 == {
        "id": "SB-099",
        "ring": "ring-2",
        "repo": "arkhe-chain",
        "surface": "docs/security/THREAT-MODEL-API-RAG-HTTP.md",
        "zero_trust_boundary": "RAG & Cognition Boundary",
        "path": "orchestration/arkhe-broker-daemon/src/queue.rs",
        "symbol": "PersistentRiskLedger",
        "symbol_kind": "type",
    }

    expected_ref = "orchestration/arkhe-broker-daemon/src/queue.rs::PersistentRiskLedger"
    obsolete_ref = "orchestration/arkhe-broker-daemon/src/ap2_payment.rs::ChannelRiskBudget"

    threat_model_text = (ROOT / "docs/security/THREAT-MODEL-API-RAG-HTTP.md").read_text(
        encoding="utf-8"
    )
    assert expected_ref in threat_model_text, (
        f"THREAT-MODEL-API-RAG-HTTP.md deve referenciar `{expected_ref}` em API-T-03."
    )
    assert obsolete_ref not in threat_model_text, (
        f"THREAT-MODEL-API-RAG-HTTP.md não deve conter a referência obsoleta `{obsolete_ref}`."
    )

    matrix_text = (ROOT / soc.ZERO_TRUST_MATRIX_REL_PATH).read_text(encoding="utf-8")
    boundary_rows = _extract_zero_trust_matrix_boundary_rows(matrix_text)
    rag_row = boundary_rows.get("RAG & Cognition Boundary", "")
    assert expected_ref in rag_row, (
        f"ZERO-TRUST-PKI-PQC-MATRIX.md (`RAG & Cognition Boundary`) deve referenciar `{expected_ref}`."
    )
    assert obsolete_ref not in rag_row, (
        f"ZERO-TRUST-PKI-PQC-MATRIX.md não deve conter a referência obsoleta `{obsolete_ref}`."
    )

    with tempfile.TemporaryDirectory() as tmp:
        repo = _stage_real_repo_with_mutated_file(
            Path(tmp),
            "orchestration/arkhe-broker-daemon/src/queue.rs",
            "PersistentRiskLedger",
        )
        findings = stride.audit_stride_threat_models(repo)
        assert stride.STRIDE_SYMBOL_NOT_FOUND in {f.code for f in findings}, (
            "Remover `PersistentRiskLedger` de `queue.rs` deveria emitir "
            f"{stride.STRIDE_SYMBOL_NOT_FOUND}, obtido: {findings}"
        )


def test_stride_threat_models_anchor_sb119_to_sb126() -> None:
    """Teste consumidor fail-closed: exige ancoragem de SB-119..SB-126 no manifesto, STRIDE e Matriz Zero-Trust."""
    manifest_path = ROOT / stride.SECURITY_BOUNDARIES_MANIFEST_REL_PATH
    manifest = strict_json_loads(
        manifest_path.read_text(encoding="utf-8"),
        source=stride.SECURITY_BOUNDARIES_MANIFEST_REL_PATH,
    )
    boundaries = manifest.get("boundaries", [])
    boundaries_by_id = {entry["id"]: entry for entry in boundaries if isinstance(entry, dict)}

    expected_entries: dict[str, dict[str, str]] = {
        "SB-119": {
            "ring": "ring-5",
            "repo": "arkhe-chain",
            "surface": "docs/security/THREAT-MODEL-P2P-ONCHAIN-SIGNER.md",
            "zero_trust_boundary": "P2P/Consensus & Signers",
            "path": "p2p/crates/common/arkhe-crypto/src/key_custody.rs",
            "symbol": "load_mldsa65_keypair_file",
            "symbol_kind": "function",
        },
        "SB-120": {
            "ring": "ring-5",
            "repo": "arkhe-chain",
            "surface": "docs/security/THREAT-MODEL-P2P-ONCHAIN-SIGNER.md",
            "zero_trust_boundary": "P2P/Consensus & Signers",
            "path": "kernel/arkhe-consensus-core/src/quorum_cert.rs",
            "symbol": "ValidatorSet",
            "symbol_kind": "type",
        },
        "SB-121": {
            "ring": "ring-4",
            "repo": "arkhe-chain",
            "surface": "docs/security/THREAT-MODEL-API-RAG-HTTP.md",
            "zero_trust_boundary": "Data Plane HTTP/API",
            "path": "apps/arkhe-ask/src/auth.rs",
            "symbol": "KeycloakAuth",
            "symbol_kind": "type",
        },
        "SB-122": {
            "ring": "ring-0",
            "repo": "arkhe-chain",
            "surface": "docs/security/THREAT-MODEL-P2P-ONCHAIN-SIGNER.md",
            "zero_trust_boundary": "Evidence Plane & WormGraph",
            "path": "kernel/arkhe-kernel/src/photonic_policy.rs",
            "symbol": "PhotonicPolicyBundleView",
            "symbol_kind": "type",
        },
        "SB-123": {
            "ring": "ring-2",
            "repo": "arkhe-chain",
            "surface": "docs/security/THREAT-MODEL-API-RAG-HTTP.md",
            "zero_trust_boundary": "RAG & Cognition Boundary",
            "path": "cognition/arkhe-runtime/arkhe_runtime/action_gate_client.py",
            "symbol": "ActionGateClient",
            "symbol_kind": "type",
        },
        "SB-124": {
            "ring": "ring-5",
            "repo": "quadratic-agi",
            "surface": "docs/security/THREAT-MODEL-P2P-ONCHAIN-SIGNER.md",
            "zero_trust_boundary": "Evidence Plane & WormGraph",
            "path": "arkhe-linux/verify/arkhe-verify-host/src/lib.rs",
            "symbol": "OfflineTrustRoot",
            "symbol_kind": "type",
        },
        "SB-125": {
            "ring": "ring-1",
            "repo": "quadratic-agi",
            "surface": "docs/security/THREAT-MODEL-API-RAG-HTTP.md",
            "zero_trust_boundary": "IPC/Unix Socket & MCP",
            "path": "arkhe-jules/crates/arkhe-jules-verifier/src/lib.rs",
            "symbol": "SandboxVerifierConfig",
            "symbol_kind": "type",
        },
        "SB-126": {
            "ring": "ring-0",
            "repo": "quadratic-agi",
            "surface": "docs/security/THREAT-MODEL-P2P-ONCHAIN-SIGNER.md",
            "zero_trust_boundary": "P2P/Consensus & Signers",
            "path": "arkhe/crates/arkhe-crypto/src/nonce_store.rs",
            "symbol": "FileNonceStore",
            "symbol_kind": "type",
        },
    }

    # 1. Contrato fechado F0.1 no manifesto declarativo (SB-119..SB-126)
    assert len(boundaries) >= 126, (
        f"Manifesto deve ancorar ao menos 126 fronteiras (SB-001..SB-126); obtido: {len(boundaries)}."
    )
    for sb_id, expected in expected_entries.items():
        actual = boundaries_by_id.get(sb_id)
        assert actual is not None, (
            f"Manifesto omitiu a fronteira obrigatória `{sb_id}` ({expected['path']}::{expected['symbol']})."
        )
        assert set(actual.keys()) == stride.ALLOWED_MANIFEST_BOUNDARY_KEYS, (
            f"{sb_id} violou schema fechado F0.1: chaves obtidas={sorted(actual.keys())}."
        )
        for field, expected_val in expected.items():
            assert actual.get(field) == expected_val, (
                f"{sb_id}.{field} divergente: esperado `{expected_val}`, obtido `{actual.get(field)}`."
            )

    local_anchors, external_anchors = stride.load_required_surface_anchors(ROOT)
    expected_local_by_doc: dict[str, list[str]] = {doc: [] for doc in stride.REQUIRED_THREAT_MODELS}
    expected_external_by_doc: dict[str, list[str]] = {
        doc: [] for doc in stride.REQUIRED_THREAT_MODELS
    }
    for entry in expected_entries.values():
        ref = f"{entry['path']}::{entry['symbol']}"
        if entry["repo"] == "arkhe-chain":
            expected_local_by_doc[entry["surface"]].append(ref)
        else:
            expected_external_by_doc[entry["surface"]].append(f"quadratic-agi/{ref}")

    for rel_doc, anchors in expected_local_by_doc.items():
        missing = set(anchors) - set(local_anchors.get(rel_doc, ()))
        assert not missing, (
            f"Manifesto[{rel_doc!r}] omitiu âncoras locais SB-119..SB-123: {sorted(missing)}"
        )
    for rel_doc, anchors in expected_external_by_doc.items():
        missing = set(anchors) - set(external_anchors.get(rel_doc, ()))
        assert not missing, (
            f"Manifesto[{rel_doc!r}] omitiu âncoras cross-repo SB-124..SB-126: {sorted(missing)}"
        )

    # 2. Auditoria STRIDE (exit 0), manifesto e Matriz Zero-Trust passam no repositório real
    assert stride.audit_stride_threat_models(ROOT) == []
    assert stride.main(["--root", str(ROOT)]) == 0
    assert soc.audit_security_boundaries_manifest(ROOT) == []
    assert soc.audit_zero_trust_matrix(ROOT) == []

    with tempfile.TemporaryDirectory() as tmp:
        qagi_fixture = _materialize_real_quadratic_agi_fixture(Path(tmp) / "quadratic-agi")
        assert stride.audit_stride_threat_models(ROOT, quadratic_agi_root=qagi_fixture) == []
        assert stride.main(["--root", str(ROOT), "--quadratic-agi-root", str(qagi_fixture)]) == 0

    for candidate in (Path("/tmp/repos/quadratic-agi"), ROOT.parent / "quadratic-agi"):
        if candidate.is_dir():
            assert stride.audit_stride_threat_models(ROOT, quadratic_agi_root=candidate) == []
            assert stride.main(["--root", str(ROOT), "--quadratic-agi-root", str(candidate)]) == 0

    matrix_text = (ROOT / soc.ZERO_TRUST_MATRIX_REL_PATH).read_text(encoding="utf-8")
    boundary_rows = _extract_zero_trust_matrix_boundary_rows(matrix_text)
    for sb_id, entry in expected_entries.items():
        row = boundary_rows.get(entry["zero_trust_boundary"], "")
        assert entry["symbol"] in row, (
            f"ZERO-TRUST-PKI-PQC-MATRIX.md (linha `{entry['zero_trust_boundary']}`) "
            f"deve referenciar `{entry['symbol']}` ({sb_id})."
        )

    # 3. Negativo fail-closed: remover qualquer âncora local (SB-119..SB-123) do threat model falha STRIDE
    for rel_doc, anchors in expected_local_by_doc.items():
        for anchor in anchors:
            with tempfile.TemporaryDirectory() as tmp:
                repo = _stage_real_repo_copy(Path(tmp))
                target_doc = repo / rel_doc
                text = target_doc.read_text(encoding="utf-8")
                match = stride.STRIDE_FENCE_RE.search(text)
                assert match is not None
                payload = json.loads(match.group(1))
                for threat in payload["threats"]:
                    refs = threat.get("mitigation_ref")
                    if isinstance(refs, list):
                        remaining = [r for r in refs if r != anchor]
                        threat["mitigation_ref"] = (
                            remaining
                            if remaining
                            else ["ops/multicloud/scripts/check_stride_threat_models.py"]
                        )
                    elif refs == anchor:
                        threat["mitigation_ref"] = [
                            "ops/multicloud/scripts/check_stride_threat_models.py"
                        ]
                target_doc.write_text(
                    text[: match.start(1)]
                    + json.dumps(payload, ensure_ascii=False, indent=2)
                    + text[match.end(1) :],
                    encoding="utf-8",
                )
                findings = stride.audit_stride_threat_models(repo)
                assert stride.STRIDE_REQUIRED_SURFACE_MISSING in {f.code for f in findings}, (
                    f"Remover `{anchor}` de `{rel_doc}` deveria emitir "
                    f"{stride.STRIDE_REQUIRED_SURFACE_MISSING}, obtido: {findings}"
                )
                assert stride.main(["--root", str(repo)]) == 1

    # 4. Negativo fail-closed: remover qualquer âncora externa (SB-124..SB-126) de external_refs falha STRIDE
    for rel_doc, anchors in expected_external_by_doc.items():
        for anchor in anchors:
            with tempfile.TemporaryDirectory() as tmp:
                repo = _stage_real_repo_copy(Path(tmp))
                target_doc = repo / rel_doc
                text = target_doc.read_text(encoding="utf-8")
                match = stride.STRIDE_FENCE_RE.search(text)
                assert match is not None
                payload = json.loads(match.group(1))
                payload["external_refs"] = [
                    r for r in payload.get("external_refs", []) if r != anchor
                ]
                target_doc.write_text(
                    text[: match.start(1)]
                    + json.dumps(payload, ensure_ascii=False, indent=2)
                    + text[match.end(1) :],
                    encoding="utf-8",
                )
                findings = stride.audit_stride_threat_models(repo)
                assert stride.STRIDE_REQUIRED_EXTERNAL_SURFACE_MISSING in {
                    f.code for f in findings
                }, (
                    f"Remover `{anchor}` de `external_refs` em `{rel_doc}` deveria emitir "
                    f"{stride.STRIDE_REQUIRED_EXTERNAL_SURFACE_MISSING}, obtido: {findings}"
                )
                assert stride.main(["--root", str(repo)]) == 1

    # 5. Negativo fail-closed: remover símbolo local ou externo no código/fixture emite STRIDE_SYMBOL_NOT_FOUND
    for anchors in expected_local_by_doc.values():
        for anchor in anchors:
            file_part, symbol = anchor.split("::", 1)
            with tempfile.TemporaryDirectory() as tmp:
                repo = _stage_real_repo_with_mutated_file(Path(tmp), file_part, symbol)
                findings = stride.audit_stride_threat_models(repo)
                assert stride.STRIDE_SYMBOL_NOT_FOUND in {f.code for f in findings}, (
                    f"Remover símbolo `{symbol}` de `{file_part}` deveria emitir "
                    f"{stride.STRIDE_SYMBOL_NOT_FOUND}, obtido: {findings}"
                )

    for anchors in expected_external_by_doc.values():
        for ext_anchor in anchors:
            inner_ref = ext_anchor[len("quadratic-agi/") :]
            file_part, symbol = inner_ref.split("::", 1)
            with tempfile.TemporaryDirectory() as tmp:
                qagi_fixture = _materialize_real_quadratic_agi_fixture(Path(tmp) / "quadratic-agi")
                target_file = qagi_fixture / file_part
                target_file.write_text(
                    target_file.read_text(encoding="utf-8").replace(symbol, "removed_symbol"),
                    encoding="utf-8",
                )
                findings = stride.audit_stride_threat_models(ROOT, quadratic_agi_root=qagi_fixture)
                assert stride.STRIDE_SYMBOL_NOT_FOUND in {f.code for f in findings}, (
                    f"Remover símbolo `{symbol}` de `{file_part}` deveria emitir "
                    f"{stride.STRIDE_SYMBOL_NOT_FOUND}, obtido: {findings}"
                )


def test_stride_threat_models_anchor_sb127_to_sb134() -> None:
    """Teste consumidor fail-first: exige ancoragem de SB-127..SB-134 e migração de SB-068 para juno_skill_codec.py."""
    manifest_path = ROOT / stride.SECURITY_BOUNDARIES_MANIFEST_REL_PATH
    manifest = strict_json_loads(
        manifest_path.read_text(encoding="utf-8"),
        source=stride.SECURITY_BOUNDARIES_MANIFEST_REL_PATH,
    )
    boundaries = manifest.get("boundaries", [])
    boundaries_by_id = {entry["id"]: entry for entry in boundaries if isinstance(entry, dict)}

    expected_sb068: dict[str, str] = {
        "ring": "ring-5",
        "repo": "quadratic-agi",
        "surface": "docs/security/THREAT-MODEL-P2P-ONCHAIN-SIGNER.md",
        "zero_trust_boundary": "IPC/Unix Socket & MCP",
        "path": "packages/arkhe-juno-relayer/src/arkhe_juno_relayer/juno_skill_codec.py",
        "symbol": "strict_json_loads",
        "symbol_kind": "function",
    }

    expected_entries: dict[str, dict[str, str]] = {
        "SB-127": {
            "ring": "ring-4",
            "repo": "arkhe-chain",
            "surface": "docs/security/THREAT-MODEL-API-RAG-HTTP.md",
            "zero_trust_boundary": "Data Plane HTTP/API",
            "path": "integration/arkhe-crm-bridge/receipt-receiver/receiver_security.py",
            "symbol": "validate_webhook_url",
            "symbol_kind": "function",
        },
        "SB-128": {
            "ring": "ring-0",
            "repo": "arkhe-chain",
            "surface": "docs/security/THREAT-MODEL-API-RAG-HTTP.md",
            "zero_trust_boundary": "RAG & Cognition Boundary",
            "path": "cognition/arkhe-cognition-sdk/src/lean_gate.rs",
            "symbol": "LeanInvariantGate",
            "symbol_kind": "type",
        },
        "SB-129": {
            "ring": "ring-0",
            "repo": "arkhe-chain",
            "surface": "docs/security/THREAT-MODEL-P2P-ONCHAIN-SIGNER.md",
            "zero_trust_boundary": "Evidence Plane & WormGraph",
            "path": "kernel/arkhe-kernel/src/lib.rs",
            "symbol": "ContainmentGate",
            "symbol_kind": "type",
        },
        "SB-130": {
            "ring": "ring-4",
            "repo": "arkhe-chain",
            "surface": "docs/security/THREAT-MODEL-API-RAG-HTTP.md",
            "zero_trust_boundary": "Data Plane HTTP/API",
            "path": "integration/arkhe-ollama/src/providers.rs",
            "symbol": "ReqwestHttpTransport",
            "symbol_kind": "type",
        },
        "SB-131": {
            "ring": "ring-2",
            "repo": "arkhe-chain",
            "surface": "docs/security/THREAT-MODEL-API-RAG-HTTP.md",
            "zero_trust_boundary": "RAG & Cognition Boundary",
            "path": "cognition/arkhe-runtime/arkhe_runtime/self_model_contracts.py",
            "symbol": "AblatableAcalSelfModel",
            "symbol_kind": "type",
        },
        "SB-132": {
            "ring": "ring-0",
            "repo": "quadratic-agi",
            "surface": "docs/security/THREAT-MODEL-P2P-ONCHAIN-SIGNER.md",
            "zero_trust_boundary": "P2P/Consensus & Signers",
            "path": "arkhe/crates/arkhe-crypto/src/challenge.rs",
            "symbol": "ChallengeIssuer",
            "symbol_kind": "type",
        },
        "SB-133": {
            "ring": "ring-5",
            "repo": "quadratic-agi",
            "surface": "docs/security/THREAT-MODEL-API-RAG-HTTP.md",
            "zero_trust_boundary": "Evidence Plane & WormGraph",
            "path": "packages/agi-core/src/agi_core/usf_p7_studio.py",
            "symbol": "UsfAcMatrixTelemetryV1",
            "symbol_kind": "type",
        },
        "SB-134": {
            "ring": "ring-5",
            "repo": "quadratic-agi",
            "surface": "docs/security/THREAT-MODEL-P2P-ONCHAIN-SIGNER.md",
            "zero_trust_boundary": "Evidence Plane & WormGraph",
            "path": "scripts/verify_agi_n1_receipts.py",
            "symbol": "assert_tcb_isolated",
            "symbol_kind": "function",
        },
    }

    # 1. Contrato fechado F0.1 no manifesto declarativo (SB-068 atualizado e SB-127..SB-134)
    assert len(boundaries) >= 134, (
        f"Manifesto deve ancorar ao menos 134 fronteiras (SB-001..SB-134); obtido: {len(boundaries)}."
    )

    actual_sb068 = boundaries_by_id.get("SB-068")
    assert actual_sb068 is not None, "Manifesto omitiu a fronteira obrigatória `SB-068`."
    assert set(actual_sb068.keys()) == stride.ALLOWED_MANIFEST_BOUNDARY_KEYS, (
        f"SB-068 violou schema fechado F0.1: chaves obtidas={sorted(actual_sb068.keys())}."
    )
    for field, expected_val in expected_sb068.items():
        assert actual_sb068.get(field) == expected_val, (
            f"SB-068.{field} divergente: esperado `{expected_val}`, obtido `{actual_sb068.get(field)}`."
        )

    obsolete_sb068_ref = (
        "quadratic-agi/packages/arkhe-juno-relayer/src/arkhe_juno_relayer/"
        "juno_skill_mcp.py::strict_json_loads"
    )
    p2p_doc_text = (ROOT / "docs/security/THREAT-MODEL-P2P-ONCHAIN-SIGNER.md").read_text(
        encoding="utf-8"
    )
    assert obsolete_sb068_ref not in p2p_doc_text, (
        f"THREAT-MODEL-P2P-ONCHAIN-SIGNER.md não deve manter âncora obsoleta `{obsolete_sb068_ref}`."
    )

    for sb_id, expected in expected_entries.items():
        actual = boundaries_by_id.get(sb_id)
        assert actual is not None, (
            f"Manifesto omitiu a fronteira obrigatória `{sb_id}` ({expected['path']}::{expected['symbol']})."
        )
        assert set(actual.keys()) == stride.ALLOWED_MANIFEST_BOUNDARY_KEYS, (
            f"{sb_id} violou schema fechado F0.1: chaves obtidas={sorted(actual.keys())}."
        )
        for field, expected_val in expected.items():
            assert actual.get(field) == expected_val, (
                f"{sb_id}.{field} divergente: esperado `{expected_val}`, obtido `{actual.get(field)}`."
            )

    local_anchors, external_anchors = stride.load_required_surface_anchors(ROOT)
    expected_local_by_doc: dict[str, list[str]] = {doc: [] for doc in stride.REQUIRED_THREAT_MODELS}
    expected_external_by_doc: dict[str, list[str]] = {
        doc: [] for doc in stride.REQUIRED_THREAT_MODELS
    }
    for entry in (expected_sb068, *expected_entries.values()):
        ref = f"{entry['path']}::{entry['symbol']}"
        if entry["repo"] == "arkhe-chain":
            expected_local_by_doc[entry["surface"]].append(ref)
        else:
            expected_external_by_doc[entry["surface"]].append(f"quadratic-agi/{ref}")

    for rel_doc, anchors in expected_local_by_doc.items():
        missing = set(anchors) - set(local_anchors.get(rel_doc, ()))
        assert not missing, (
            f"Manifesto[{rel_doc!r}] omitiu âncoras locais SB-127..SB-131: {sorted(missing)}"
        )
    for rel_doc, anchors in expected_external_by_doc.items():
        missing = set(anchors) - set(external_anchors.get(rel_doc, ()))
        assert not missing, (
            f"Manifesto[{rel_doc!r}] omitiu âncoras cross-repo SB-068/SB-132..SB-134: {sorted(missing)}"
        )

    # 2. Auditoria STRIDE (exit 0), manifesto e Matriz Zero-Trust passam no repositório real
    assert stride.audit_stride_threat_models(ROOT) == []
    assert stride.main(["--root", str(ROOT)]) == 0
    assert soc.audit_security_boundaries_manifest(ROOT) == []
    assert soc.audit_zero_trust_matrix(ROOT) == []

    with tempfile.TemporaryDirectory() as tmp:
        qagi_fixture = _materialize_real_quadratic_agi_fixture(Path(tmp) / "quadratic-agi")
        assert stride.audit_stride_threat_models(ROOT, quadratic_agi_root=qagi_fixture) == []
        assert stride.main(["--root", str(ROOT), "--quadratic-agi-root", str(qagi_fixture)]) == 0

    for candidate in (Path("/tmp/repos/quadratic-agi"), ROOT.parent / "quadratic-agi"):
        if candidate.is_dir():
            assert stride.audit_stride_threat_models(ROOT, quadratic_agi_root=candidate) == []
            assert stride.main(["--root", str(ROOT), "--quadratic-agi-root", str(candidate)]) == 0

    matrix_text = (ROOT / soc.ZERO_TRUST_MATRIX_REL_PATH).read_text(encoding="utf-8")
    assert obsolete_sb068_ref not in matrix_text, (
        f"ZERO-TRUST-PKI-PQC-MATRIX.md não deve manter referência obsoleta `{obsolete_sb068_ref}`."
    )
    boundary_rows = _extract_zero_trust_matrix_boundary_rows(matrix_text)
    ipc_row = boundary_rows.get("IPC/Unix Socket & MCP", "")
    assert "juno_skill_codec.py::strict_json_loads" in ipc_row, (
        "ZERO-TRUST-PKI-PQC-MATRIX.md (linha `IPC/Unix Socket & MCP`) "
        "deve referenciar `juno_skill_codec.py::strict_json_loads` (SB-068)."
    )
    for sb_id, entry in expected_entries.items():
        row = boundary_rows.get(entry["zero_trust_boundary"], "")
        assert entry["symbol"] in row, (
            f"ZERO-TRUST-PKI-PQC-MATRIX.md (linha `{entry['zero_trust_boundary']}`) "
            f"deve referenciar `{entry['symbol']}` ({sb_id})."
        )

    # 3. Negativo fail-closed: remover qualquer âncora local (SB-127..SB-131) do threat model falha STRIDE
    for rel_doc, anchors in expected_local_by_doc.items():
        for anchor in anchors:
            with tempfile.TemporaryDirectory() as tmp:
                repo = _stage_real_repo_copy(Path(tmp))
                target_doc = repo / rel_doc
                text = target_doc.read_text(encoding="utf-8")
                match = stride.STRIDE_FENCE_RE.search(text)
                assert match is not None
                payload = json.loads(match.group(1))
                for threat in payload["threats"]:
                    refs = threat.get("mitigation_ref")
                    if isinstance(refs, list):
                        remaining = [r for r in refs if r != anchor]
                        threat["mitigation_ref"] = (
                            remaining
                            if remaining
                            else ["ops/multicloud/scripts/check_stride_threat_models.py"]
                        )
                    elif refs == anchor:
                        threat["mitigation_ref"] = [
                            "ops/multicloud/scripts/check_stride_threat_models.py"
                        ]
                target_doc.write_text(
                    text[: match.start(1)]
                    + json.dumps(payload, ensure_ascii=False, indent=2)
                    + text[match.end(1) :],
                    encoding="utf-8",
                )
                findings = stride.audit_stride_threat_models(repo)
                assert stride.STRIDE_REQUIRED_SURFACE_MISSING in {f.code for f in findings}, (
                    f"Remover `{anchor}` de `{rel_doc}` deveria emitir "
                    f"{stride.STRIDE_REQUIRED_SURFACE_MISSING}, obtido: {findings}"
                )
                assert stride.main(["--root", str(repo)]) == 1

    # 4. Negativo fail-closed: remover qualquer âncora externa (SB-068, SB-132..SB-134) de external_refs falha STRIDE
    for rel_doc, anchors in expected_external_by_doc.items():
        for anchor in anchors:
            with tempfile.TemporaryDirectory() as tmp:
                repo = _stage_real_repo_copy(Path(tmp))
                target_doc = repo / rel_doc
                text = target_doc.read_text(encoding="utf-8")
                match = stride.STRIDE_FENCE_RE.search(text)
                assert match is not None
                payload = json.loads(match.group(1))
                payload["external_refs"] = [
                    r for r in payload.get("external_refs", []) if r != anchor
                ]
                target_doc.write_text(
                    text[: match.start(1)]
                    + json.dumps(payload, ensure_ascii=False, indent=2)
                    + text[match.end(1) :],
                    encoding="utf-8",
                )
                findings = stride.audit_stride_threat_models(repo)
                assert stride.STRIDE_REQUIRED_EXTERNAL_SURFACE_MISSING in {
                    f.code for f in findings
                }, (
                    f"Remover `{anchor}` de `external_refs` em `{rel_doc}` deveria emitir "
                    f"{stride.STRIDE_REQUIRED_EXTERNAL_SURFACE_MISSING}, obtido: {findings}"
                )
                assert stride.main(["--root", str(repo)]) == 1

    # 5. Negativo fail-closed: remover símbolo local ou externo no código/fixture emite STRIDE_SYMBOL_NOT_FOUND
    for anchors in expected_local_by_doc.values():
        for anchor in anchors:
            file_part, symbol = anchor.split("::", 1)
            with tempfile.TemporaryDirectory() as tmp:
                repo = _stage_real_repo_with_mutated_file(Path(tmp), file_part, symbol)
                findings = stride.audit_stride_threat_models(repo)
                assert stride.STRIDE_SYMBOL_NOT_FOUND in {f.code for f in findings}, (
                    f"Remover símbolo `{symbol}` de `{file_part}` deveria emitir "
                    f"{stride.STRIDE_SYMBOL_NOT_FOUND}, obtido: {findings}"
                )

    for anchors in expected_external_by_doc.values():
        for ext_anchor in anchors:
            inner_ref = ext_anchor[len("quadratic-agi/") :]
            file_part, symbol = inner_ref.split("::", 1)
            with tempfile.TemporaryDirectory() as tmp:
                qagi_fixture = _materialize_real_quadratic_agi_fixture(Path(tmp) / "quadratic-agi")
                target_file = qagi_fixture / file_part
                target_file.write_text(
                    target_file.read_text(encoding="utf-8").replace(symbol, "removed_symbol"),
                    encoding="utf-8",
                )
                findings = stride.audit_stride_threat_models(ROOT, quadratic_agi_root=qagi_fixture)
                assert stride.STRIDE_SYMBOL_NOT_FOUND in {f.code for f in findings}, (
                    f"Remover símbolo `{symbol}` de `{file_part}` deveria emitir "
                    f"{stride.STRIDE_SYMBOL_NOT_FOUND}, obtido: {findings}"
                )


def test_stride_threat_models_anchor_sb135_to_sb138() -> None:
    """Teste consumidor fail-closed: exige ancoragem local de SB-135..SB-138 no manifesto, STRIDE e Matriz Zero-Trust."""
    manifest_path = ROOT / stride.SECURITY_BOUNDARIES_MANIFEST_REL_PATH
    manifest = strict_json_loads(
        manifest_path.read_text(encoding="utf-8"),
        source=stride.SECURITY_BOUNDARIES_MANIFEST_REL_PATH,
    )
    boundaries = manifest.get("boundaries", [])
    boundaries_by_id = {entry["id"]: entry for entry in boundaries if isinstance(entry, dict)}

    expected_entries: dict[str, dict[str, str]] = {
        "SB-135": {
            "ring": "ring-5",
            "repo": "arkhe-chain",
            "surface": "docs/security/THREAT-MODEL-API-RAG-HTTP.md",
            "zero_trust_boundary": "Evidence Plane & WormGraph",
            "path": "ops/multicloud/scripts/ir_quarantine_forensics.py",
            "symbol": "verify_forensic_bundle",
            "symbol_kind": "function",
        },
        "SB-136": {
            "ring": "ring-2",
            "repo": "arkhe-chain",
            "surface": "docs/security/THREAT-MODEL-API-RAG-HTTP.md",
            "zero_trust_boundary": "RAG & Cognition Boundary",
            "path": "cognition/arkhe-runtime/arkhe_runtime/operational_governance.py",
            "symbol": "verify_capability_token",
            "symbol_kind": "function",
        },
        "SB-137": {
            "ring": "ring-5",
            "repo": "arkhe-chain",
            "surface": "docs/security/THREAT-MODEL-P2P-ONCHAIN-SIGNER.md",
            "zero_trust_boundary": "Evidence Plane & WormGraph",
            "path": "cognition/arkhe-runtime/arkhe_runtime/ledger_v0616/ledger_v0616.py",
            "symbol": "validate_anchor_entry_v0616",
            "symbol_kind": "function",
        },
        "SB-138": {
            "ring": "ring-6",
            "repo": "arkhe-chain",
            "surface": "docs/security/THREAT-MODEL-P2P-ONCHAIN-SIGNER.md",
            "zero_trust_boundary": "Data Plane HTTP/API",
            "path": "ops/multicloud/policies/kubernetes.rego",
            "symbol": "pod_has_valid_termination_grace_period",
            "symbol_kind": "rego_rule",
        },
    }

    # 1. Contrato fechado F0.1 no manifesto declarativo (SB-135..SB-138, single-repo arkhe-chain)
    assert len(boundaries) >= 138, (
        f"Manifesto deve ancorar ao menos 138 fronteiras (SB-001..SB-138); obtido: {len(boundaries)}."
    )

    for sb_id, expected in expected_entries.items():
        actual = boundaries_by_id.get(sb_id)
        assert actual is not None, (
            f"Manifesto omitiu a fronteira obrigatória `{sb_id}` ({expected['path']}::{expected['symbol']})."
        )
        assert set(actual.keys()) == stride.ALLOWED_MANIFEST_BOUNDARY_KEYS, (
            f"{sb_id} violou schema fechado F0.1: chaves obtidas={sorted(actual.keys())}."
        )
        for field, expected_val in expected.items():
            assert actual.get(field) == expected_val, (
                f"{sb_id}.{field} divergente: esperado `{expected_val}`, obtido `{actual.get(field)}`."
            )

    local_anchors, _ = stride.load_required_surface_anchors(ROOT)
    expected_local_by_doc: dict[str, list[str]] = {doc: [] for doc in stride.REQUIRED_THREAT_MODELS}
    for entry in expected_entries.values():
        ref = f"{entry['path']}::{entry['symbol']}"
        expected_local_by_doc[entry["surface"]].append(ref)

    for rel_doc, anchors in expected_local_by_doc.items():
        missing = set(anchors) - set(local_anchors.get(rel_doc, ()))
        assert not missing, (
            f"Manifesto[{rel_doc!r}] omitiu âncoras locais SB-135..SB-138: {sorted(missing)}"
        )

    # 2. Auditoria STRIDE (exit 0), manifesto e Matriz Zero-Trust passam sem checkout de quadratic-agi
    assert stride.audit_stride_threat_models(ROOT) == []
    assert stride.main(["--root", str(ROOT)]) == 0
    assert soc.audit_security_boundaries_manifest(ROOT) == []
    assert soc.audit_zero_trust_matrix(ROOT) == []

    matrix_text = (ROOT / soc.ZERO_TRUST_MATRIX_REL_PATH).read_text(encoding="utf-8")
    boundary_rows = _extract_zero_trust_matrix_boundary_rows(matrix_text)
    for sb_id, entry in expected_entries.items():
        row = boundary_rows.get(entry["zero_trust_boundary"], "")
        assert entry["symbol"] in row, (
            f"ZERO-TRUST-PKI-PQC-MATRIX.md (linha `{entry['zero_trust_boundary']}`) "
            f"deve referenciar `{entry['symbol']}` ({sb_id})."
        )

    # 3. Negativo fail-closed: remover qualquer âncora local (SB-135..SB-138) do threat model falha STRIDE
    for rel_doc, anchors in expected_local_by_doc.items():
        for anchor in anchors:
            with tempfile.TemporaryDirectory() as tmp:
                repo = _stage_real_repo_copy(Path(tmp))
                target_doc = repo / rel_doc
                text = target_doc.read_text(encoding="utf-8")
                match = stride.STRIDE_FENCE_RE.search(text)
                assert match is not None
                payload = json.loads(match.group(1))
                for threat in payload["threats"]:
                    refs = threat.get("mitigation_ref")
                    if isinstance(refs, list):
                        remaining = [r for r in refs if r != anchor]
                        threat["mitigation_ref"] = (
                            remaining
                            if remaining
                            else ["ops/multicloud/scripts/check_stride_threat_models.py"]
                        )
                    elif refs == anchor:
                        threat["mitigation_ref"] = [
                            "ops/multicloud/scripts/check_stride_threat_models.py"
                        ]
                target_doc.write_text(
                    text[: match.start(1)]
                    + json.dumps(payload, ensure_ascii=False, indent=2)
                    + text[match.end(1) :],
                    encoding="utf-8",
                )
                findings = stride.audit_stride_threat_models(repo)
                assert stride.STRIDE_REQUIRED_SURFACE_MISSING in {f.code for f in findings}, (
                    f"Remover `{anchor}` de `{rel_doc}` deveria emitir "
                    f"{stride.STRIDE_REQUIRED_SURFACE_MISSING}, obtido: {findings}"
                )
                assert stride.main(["--root", str(repo)]) == 1

    # 4. Negativo fail-closed: remover qualquer símbolo local de SB-135..SB-138 no código emite STRIDE_SYMBOL_NOT_FOUND
    for anchors in expected_local_by_doc.values():
        for anchor in anchors:
            file_part, symbol = anchor.split("::", 1)
            with tempfile.TemporaryDirectory() as tmp:
                repo = _stage_real_repo_with_mutated_file(Path(tmp), file_part, symbol)
                findings = stride.audit_stride_threat_models(repo)
                assert stride.STRIDE_SYMBOL_NOT_FOUND in {f.code for f in findings}, (
                    f"Remover símbolo `{symbol}` de `{file_part}` deveria emitir "
                    f"{stride.STRIDE_SYMBOL_NOT_FOUND}, obtido: {findings}"
                )


if __name__ == "__main__":
    unittest.main()
