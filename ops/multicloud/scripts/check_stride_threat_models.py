#!/usr/bin/env python3
"""Validador automatizado e fail-closed dos Threat Models STRIDE do Arkhe.

Audita mecanicamente os artefatos STRIDE canônicos em `docs/security/`:
1. Existência obrigatória dos dois threat models canônicos:
   - `docs/security/THREAT-MODEL-API-RAG-HTTP.md`
   - `docs/security/THREAT-MODEL-P2P-ONCHAIN-SIGNER.md`
2. Presença de bloco estruturado ````json stride-threat-model```` conforme o
   contrato de schema (`schema_version`, `surface`, `assets`, `trust_boundaries`,
   `threats[]` com `id`, `stride_category`, `entry_point`, `mitigation_ref`,
   `verification_test`, `residual_risk`, `owner_role`).
3. Cobertura completa das 6 categorias STRIDE em cada documento:
   `Spoofing`, `Tampering`, `Repudiation`, `Information Disclosure`,
   `Denial of Service` e `Elevation of Privilege`.
4. Existência física no repositório de todo caminho citado em `mitigation_ref`
   e `verification_test`, validando também a presença real do símbolo quando o
   sufixo `::simbolo` estiver presente (fail-closed com `STRIDE_SYMBOL_NOT_FOUND`).
5. Validação opcional de `external_refs` prefixados com `quadratic-agi/` quando
   `--quadratic-agi-root` for informado, aplicando a mesma regra de arquivo + `::simbolo`.
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import re
import sys
from pathlib import Path
from typing import Any

_SCRIPTS_DIR = str(Path(__file__).resolve().parent)
if _SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, _SCRIPTS_DIR)

from strict_io import StrictParseError, strict_json_loads  # noqa: E402

ROOT = Path(__file__).resolve().parents[3]
SCHEMA_VERSION = "1.0"
STRIDE_SYMBOL_NOT_FOUND = "STRIDE_SYMBOL_NOT_FOUND"
STRIDE_EXTERNAL_REF_NOT_FOUND = "STRIDE_EXTERNAL_REF_NOT_FOUND"
STRIDE_REQUIRED_SURFACE_MISSING = "STRIDE_REQUIRED_SURFACE_MISSING"
STRIDE_REQUIRED_EXTERNAL_SURFACE_MISSING = "STRIDE_REQUIRED_EXTERNAL_SURFACE_MISSING"

REQUIRED_THREAT_MODELS: tuple[str, ...] = (
    "docs/security/THREAT-MODEL-API-RAG-HTTP.md",
    "docs/security/THREAT-MODEL-P2P-ONCHAIN-SIGNER.md",
)

# Contrato canônico de superfícies Ring 0–6 e agênticas obrigatórias em `arkhe-chain`.
# Cada âncora deve constar em `threats[*].mitigation_ref` do threat model correspondente
# e existir fisicamente no repositório (caminho + `::simbolo`).
REQUIRED_SURFACE_ANCHORS: dict[str, tuple[str, ...]] = {
    "docs/security/THREAT-MODEL-API-RAG-HTTP.md": (
        "ops/multicloud/charts/arkhe-service/templates/cilium-network-policy.yaml",
        "ops/multicloud/charts/arkhe-service/templates/service-mesh-mtls.yaml",
        "scripts/verify_charge_receipt_v1_h5.py::verify_receipt_dict",
        "scripts/verify_photonic_receipt_v1_h5.py::verify_bundle_dict",
        "verification/crates/photonic-h5-verifier/src/main.rs::verify_bundle_json_text",
        "integrations/arkhe-python-runtime/src/arkhe_serving_gateway/gateway.py::EgressDlpScanner",
        "integrations/arkhe-python-runtime/src/arkhe_serving_gateway/gateway.py::_TenantQuotaGuard",
        "cognition/arkhe-rag/src/retrieval.rs::TenantChaffGuard",
        "cognition/arkhe-rag/src/retrieval.rs::RetrievalSecurityContext",
        "cognition/arkhe-rag/src/lgpd_retention.rs::LgpdTombstoneStore",
        "cognition/arkhe-rag/src/lgpd_retention.rs::ChunkRetentionMetadata",
        "cognition/arkhe-runtime/arkhe_runtime/episodic_memory.py::evaluate_gov2_tripwires",
        "cognition/arkhe-runtime/arkhe_runtime/aaca_operational_seams.py::DefaultSeamS5ActionGateBinder",
        "cognition/arkhe-runtime/arkhe_runtime/operational_governance.py::AgiToAsiTransitionGate",
        "cognition/arkhe-runtime/arkhe_runtime/self_modification.py::DefaultCorrigibilityPostEvaluator",
        "cognition/arkhe-runtime/arkhe_runtime/metacognition/gate.py::SelfReferenceEnvelope",
        "cognition/arkhe-runtime/arkhe_runtime/inner_probing.py::DeterministicInnerProbeEvaluator",
        "orchestration/arkhe-broker-daemon/src/temporal_guard.rs::DefaultTemporalReconciliationGuard",
        "orchestration/arkhe-broker-daemon/src/kill_switch.rs::KillSwitchController",
        "integration/arkhe-ethercat-types/src/ipc.rs::decode_json_line",
        "ops/multicloud/scripts/strict_io.py::strict_json_loads",
        "p2p/services/governance-sidecar/src/ipc.rs::SidecarIpcClient",
    ),
    "docs/security/THREAT-MODEL-P2P-ONCHAIN-SIGNER.md": (
        "cognition/arkhe-runtime/arkhe_runtime/patchwork_audit.py::ExternalLevel4Attestation",
        "p2p/crates/common/arkhe-p2p-core/src/canonical/mod.rs::from_strict_json_slice",
        "p2p/crates/common/arkhe-tee/src/compute_attestation.rs::WindowClosingAlert",
        "p2p/crates/common/arkhe-tee/src/compute_attestation.rs::evaluate_window_closing_alert",
        "p2p/crates/l1-distribution/arkhe-hyperspace-sdk/src/payment.rs::PaymentChannel",
        "p2p/services/hyperspace-node/src/keystore.rs::FileTransportKeyProvider",
        "p2p/services/hyperspace-node/src/bootstrap.rs::CommitteeManifest",
        "p2p/services/hyperspace-node/src/consensus.rs::open_with_key_providers_and_validators",
        "p2p/services/l4-governance-gateway/src/http.rs::StrictJson",
        "p2p/services/omninode/src/admission.rs::ReputationStakeAdmissionPolicy",
        "p2p/services/omninode/src/main.rs::OMNINODE_TRUSTED_AFIR_KEYS_HEX",
        "p2p/services/omninode/src/server.rs::parse_trusted_afir_keys_hex",
        "p2p/services/omninode/src/router_config.rs::OmniNodeRouterConfig",
        "orchestration/arkhe-attestation-daemon/src/verifier.rs::IsolatedAttestationService",
        "orchestration/arkhe-runtime/src/federation.rs::try_new_production",
        "orchestration/arkhe-runtime/src/federation.rs::with_local_workload_identity",
        "orchestration/arkhe-runtime/src/federation.rs::cascade_revoke_seam_s7_authorities",
        "orchestration/arkhe-runtime/src/federation.rs::SeamS7RevocationSlaExceeded",
        "orchestration/arkhe-runtime/src/federation_wal.rs::WalSeamS7AuthorityStore",
        "orchestration/arkhe-runtime/src/emergent_aggregator.rs::resume_chain_state",
        "integration/arkhe-federation-proto/src/lib.rs::PersistentHubClientRegistry",
        "governance/arkhe-governance/src/authority_snapshot.rs::GovernanceAuthoritySnapshot",
        "kernel/arkhe-core/src/workload_identity.rs::SessionIdentityBinding",
        "kernel/arkhe-kernel/src/constitutional.rs::GovernanceGateVerifier",
        "ops/multicloud/policies/kubernetes.rego::container_runs_as_non_root",
        "ops/multicloud/policies/terraform.rego::has_forbidden_cidr",
    ),
}

# Contrato canônico de superfícies cross-repo obrigatórias em `rafael-arkhe/quadratic-agi`.
# A presença em `external_refs` é sempre exigida em modo fail-closed; quando `--quadratic-agi-root`
# é informado, cada caminho e `::simbolo` também é validado fisicamente no checkout externo.
REQUIRED_EXTERNAL_SURFACE_ANCHORS: dict[str, tuple[str, ...]] = {
    "docs/security/THREAT-MODEL-API-RAG-HTTP.md": (
        "quadratic-agi/packages/agi-core/src/agi_core/browser_dom.py::BrowserDomTool",
        "quadratic-agi/packages/agi-core/src/agi_core/code_interpreter.py::LandlockCodeInterpreter",
        "quadratic-agi/packages/agi-core/src/agi_core/graph_contract.py::from_dict",
        "quadratic-agi/packages/agi-core/src/agi_core/langgraph_contract.py::CodeInterpreterLimits",
        "quadratic-agi/packages/agi-core/src/agi_core/langgraph_contract.py::strict_json_loads",
        "quadratic-agi/arkhe-jules/crates/arkhe-jules-kernel/src/desktop.rs::DesktopAction",
        "quadratic-agi/arkhe-jules/crates/arkhe-jules-kernel/src/desktop_mcp.rs::DesktopSandboxPolicy",
        "quadratic-agi/packages/agi-core/src/agi_core/runtime_client.py::VisionGatewayClient",
        "quadratic-agi/packages/agi-core/src/agi_core/langgraph_contract.py::GovernanceMandate",
        "quadratic-agi/packages/agi-core/src/agi_core/copilot/propose.py::ActionGateCopilotClient",
        "quadratic-agi/packages/agi-core/src/agi_core/copilot/effect_ledger.py::SqliteProposalEffectLedger",
        "quadratic-agi/packages/agi-n1-stages/src/agi_n1_stages/model_registry.py::AibomDocument",
        "quadratic-agi/packages/agi-n1-stages/src/agi_n1_stages/model_registry.py::ModelVersionRegistryClient",
        "quadratic-agi/packages/agi-n1-stages/src/agi_n1_stages/model_registry.py::verify_aibom_document",
        "quadratic-agi/packages/agi-n1-stages/src/agi_n1_stages/anti_pickle_guard.py::assert_not_pickle_artifact",
    ),
    "docs/security/THREAT-MODEL-P2P-ONCHAIN-SIGNER.md": (
        "quadratic-agi/packages/agi-core/src/agi_core/receipt_kernel.py::WorkloadAttestedReceipt",
        "quadratic-agi/packages/agi-core/src/agi_core/receipt_kernel.py::verify_workload_receipt",
        "quadratic-agi/packages/arkhe-juno-relayer/src/arkhe_juno_relayer/transport.py::_validate_rpc_url",
        "quadratic-agi/packages/arkhe-juno-relayer/src/arkhe_juno_relayer/juno_skill_mcp.py::HttpMcpTransport",
        "quadratic-agi/packages/arkhe-juno-relayer/src/arkhe_juno_relayer/juno_skill_mcp.py::strict_json_loads",
        "quadratic-agi/packages/arkhe-juno-relayer/src/arkhe_juno_relayer/uni7_client.py::UrllibUni7HttpTransport",
        "quadratic-agi/tools/agievm_verifier/src/agievm_verifier/rpc.py::_validate_rpc_url",
        "quadratic-agi/tools/agievm_verifier/src/agievm_verifier/rpc.py::JsonRpcClient",
        "quadratic-agi/arkhe-jules/crates/arkhe-jules-daemon/src/l10_audit_store.rs::PersistedWorkloadIdentityBinding",
        "quadratic-agi/arkhe-jules/crates/arkhe-jules-daemon/src/kms.rs::validate_kms_endpoint_url",
        "quadratic-agi/arkhe-jules/crates/arkhe-jules-client/src/lib.rs::validate_jules_base_url",
    ),
}

REQUIRED_STRIDE_CATEGORIES: tuple[str, ...] = (
    "Spoofing",
    "Tampering",
    "Repudiation",
    "Information Disclosure",
    "Denial of Service",
    "Elevation of Privilege",
)

REQUIRED_THREAT_FIELDS: tuple[str, ...] = (
    "id",
    "stride_category",
    "entry_point",
    "mitigation_ref",
    "verification_test",
    "residual_risk",
    "owner_role",
)

STRIDE_FENCE_RE = re.compile(
    r"```json\s+stride-threat-model[ \t]*\r?\n(.*?)\r?\n```",
    re.DOTALL,
)


@dataclasses.dataclass(frozen=True)
class Finding:
    code: str
    path: str
    message: str

    def to_dict(self) -> dict[str, str]:
        return {"code": self.code, "path": self.path, "message": self.message}


def _rel(path: Path, base: Path) -> str:
    try:
        return str(path.relative_to(base))
    except ValueError:
        return str(path)


def _normalize_ref_list(value: Any) -> list[str] | None:
    """Aceita string não vazia ou lista não vazia de strings não vazias."""
    if isinstance(value, str):
        cleaned = value.strip()
        return [cleaned] if cleaned else None
    if isinstance(value, list) and value:
        result: list[str] = []
        for item in value:
            if not isinstance(item, str) or not item.strip():
                return None
            result.append(item.strip())
        return result
    return None


def _validate_repo_ref(ref: str, repo_root: Path) -> tuple[bool, str, str | None]:
    """Valida que um caminho (e opcionalmente `::simbolo`) existe no repositório."""
    has_symbol = "::" in ref
    if has_symbol:
        file_part, symbol_part = ref.split("::", 1)
        file_part = file_part.strip()
        symbol = symbol_part.strip()
    else:
        file_part = ref.strip()
        symbol = ""

    if not file_part:
        return False, "referência vazia", None

    rel_path = Path(file_part)
    if rel_path.is_absolute() or file_part.startswith("/"):
        return False, f"caminho absoluto não permitido: `{ref}`", None
    if ".." in rel_path.parts:
        return False, f"path traversal (`..`) não permitido: `{ref}`", None

    resolved = repo_root / rel_path
    if not resolved.exists():
        return False, f"caminho inexistente no repositório: `{file_part}` (ref: `{ref}`)", None

    if has_symbol:
        if not symbol:
            return (
                False,
                f"símbolo vazio após `::` em `{ref}`",
                STRIDE_SYMBOL_NOT_FOUND,
            )
        if not resolved.is_file():
            return (
                False,
                f"caminho `{file_part}` não é um arquivo para validar o símbolo `{symbol}` (ref: `{ref}`)",
                STRIDE_SYMBOL_NOT_FOUND,
            )
        content = resolved.read_text(encoding="utf-8", errors="replace")
        if re.search(rf"\b{re.escape(symbol)}\b", content) is None:
            return (
                False,
                f"símbolo `{symbol}` não encontrado em `{file_part}` (ref: `{ref}`)",
                STRIDE_SYMBOL_NOT_FOUND,
            )

    return True, "", None


def audit_stride_threat_model(
    doc_path: Path,
    *,
    repo_root: Path = ROOT,
    quadratic_agi_root: Path | None = None,
) -> list[Finding]:
    """Audita um único documento de threat model STRIDE em modo fail-closed."""
    rel_doc = _rel(doc_path, repo_root)
    if not doc_path.is_file():
        return [
            Finding(
                code="STRIDE_DOC_MISSING",
                path=rel_doc,
                message=f"Documento obrigatório de threat model STRIDE ausente: `{rel_doc}`.",
            )
        ]

    text = doc_path.read_text(encoding="utf-8")
    matches = list(STRIDE_FENCE_RE.finditer(text))
    if not matches:
        return [
            Finding(
                code="STRIDE_SCHEMA_BLOCK_MISSING",
                path=rel_doc,
                message=(
                    "Bloco estruturado ```json stride-threat-model ... ``` ausente no documento."
                ),
            )
        ]
    if len(matches) > 1:
        return [
            Finding(
                code="STRIDE_SCHEMA_BLOCK_DUPLICATE",
                path=rel_doc,
                message=(
                    "Documento deve conter exatamente um bloco ```json stride-threat-model```."
                ),
            )
        ]

    try:
        payload = strict_json_loads(matches[0].group(1), source=rel_doc)
    except StrictParseError as exc:
        return [
            Finding(
                code="STRIDE_SCHEMA_INVALID_JSON",
                path=rel_doc,
                message=f"JSON inválido no bloco stride-threat-model: {exc}",
            )
        ]

    if not isinstance(payload, dict):
        return [
            Finding(
                code="STRIDE_SCHEMA_INVALID_ROOT",
                path=rel_doc,
                message="O bloco stride-threat-model deve ser um objeto JSON.",
            )
        ]

    findings: list[Finding] = []

    if payload.get("schema_version") != SCHEMA_VERSION:
        findings.append(
            Finding(
                code="STRIDE_SCHEMA_VERSION_INVALID",
                path=rel_doc,
                message=(
                    f"`schema_version` deve ser `{SCHEMA_VERSION}` "
                    f"(encontrado: `{payload.get('schema_version')}`)."
                ),
            )
        )

    surface = payload.get("surface")
    if not isinstance(surface, str) or not surface.strip():
        findings.append(
            Finding(
                code="STRIDE_FIELD_MISSING",
                path=rel_doc,
                message="Campo obrigatório `surface` ausente ou vazio.",
            )
        )

    for list_field in ("assets", "trust_boundaries"):
        items = payload.get(list_field)
        if (
            not isinstance(items, list)
            or not items
            or not all(isinstance(it, str) and it.strip() for it in items)
        ):
            findings.append(
                Finding(
                    code="STRIDE_FIELD_MISSING",
                    path=rel_doc,
                    message=(
                        f"Campo obrigatório `{list_field}` deve ser uma lista não vazia de strings."
                    ),
                )
            )

    threats = payload.get("threats")
    if not isinstance(threats, list) or not threats:
        findings.append(
            Finding(
                code="STRIDE_THREATS_EMPTY",
                path=rel_doc,
                message="Campo obrigatório `threats` deve ser uma lista não vazia.",
            )
        )
        return findings

    seen_ids: set[str] = set()
    covered_categories: set[str] = set()
    declared_mitigation_refs: set[str] = set()
    valid_categories = set(REQUIRED_STRIDE_CATEGORIES)

    for idx, threat in enumerate(threats):
        if not isinstance(threat, dict):
            findings.append(
                Finding(
                    code="STRIDE_THREAT_INVALID",
                    path=rel_doc,
                    message=f"threats[{idx}] deve ser um objeto JSON.",
                )
            )
            continue

        for req_field in REQUIRED_THREAT_FIELDS:
            if req_field not in threat:
                findings.append(
                    Finding(
                        code="STRIDE_THREAT_FIELD_MISSING",
                        path=rel_doc,
                        message=f"threats[{idx}] sem campo obrigatório `{req_field}`.",
                    )
                )

        threat_id = threat.get("id")
        if not isinstance(threat_id, str) or not threat_id.strip():
            findings.append(
                Finding(
                    code="STRIDE_THREAT_FIELD_MISSING",
                    path=rel_doc,
                    message=f"threats[{idx}].id deve ser uma string não vazia.",
                )
            )
            threat_label = f"threats[{idx}]"
        else:
            threat_label = threat_id.strip()
            if threat_label in seen_ids:
                findings.append(
                    Finding(
                        code="STRIDE_DUPLICATE_THREAT_ID",
                        path=rel_doc,
                        message=f"ID de ameaça duplicado: `{threat_label}`.",
                    )
                )
            seen_ids.add(threat_label)

        category = threat.get("stride_category")
        if not isinstance(category, str) or category not in valid_categories:
            findings.append(
                Finding(
                    code="STRIDE_CATEGORY_INVALID",
                    path=rel_doc,
                    message=(
                        f"{threat_label}: `stride_category` inválido (`{category}`). "
                        f"Esperado um de: {', '.join(REQUIRED_STRIDE_CATEGORIES)}."
                    ),
                )
            )
        else:
            covered_categories.add(category)

        for str_field in ("entry_point", "residual_risk", "owner_role"):
            val = threat.get(str_field)
            if not isinstance(val, str) or not val.strip():
                findings.append(
                    Finding(
                        code="STRIDE_THREAT_FIELD_MISSING",
                        path=rel_doc,
                        message=f"{threat_label}: campo `{str_field}` deve ser string não vazia.",
                    )
                )

        for ref_field, missing_code in (
            ("mitigation_ref", "STRIDE_MITIGATION_REF_NOT_FOUND"),
            ("verification_test", "STRIDE_VERIFICATION_TEST_NOT_FOUND"),
        ):
            refs = _normalize_ref_list(threat.get(ref_field))
            if refs is None:
                findings.append(
                    Finding(
                        code="STRIDE_THREAT_FIELD_MISSING",
                        path=rel_doc,
                        message=(
                            f"{threat_label}: campo `{ref_field}` deve ser string não vazia "
                            "ou lista não vazia de strings."
                        ),
                    )
                )
                continue
            for ref in refs:
                if ref_field == "mitigation_ref":
                    declared_mitigation_refs.add(ref)
                ok, reason, error_code = _validate_repo_ref(ref, repo_root)
                if not ok:
                    findings.append(
                        Finding(
                            code=error_code or missing_code,
                            path=rel_doc,
                            message=f"{threat_label}.{ref_field}: {reason}",
                        )
                    )

    for required_anchor in REQUIRED_SURFACE_ANCHORS.get(rel_doc, ()):
        if required_anchor not in declared_mitigation_refs:
            findings.append(
                Finding(
                    code=STRIDE_REQUIRED_SURFACE_MISSING,
                    path=rel_doc,
                    message=(
                        f"Superfície obrigatória ausente em `threats[*].mitigation_ref` de "
                        f"`{rel_doc}`: `{required_anchor}`."
                    ),
                )
            )

    declared_external_refs: set[str] = set()
    if "external_refs" in payload:
        raw_ext = payload.get("external_refs")
        if raw_ext != []:
            ext_refs = _normalize_ref_list(raw_ext)
            if ext_refs is None:
                findings.append(
                    Finding(
                        code="STRIDE_FIELD_MISSING",
                        path=rel_doc,
                        message="Campo `external_refs` deve ser uma lista de strings não vazias.",
                    )
                )
            else:
                declared_external_refs.update(ext_refs)
                if quadratic_agi_root is not None:
                    for ext_ref in ext_refs:
                        if not ext_ref.startswith("quadratic-agi/"):
                            continue
                        inner_ref = ext_ref[len("quadratic-agi/") :]
                        ok, reason, error_code = _validate_repo_ref(inner_ref, quadratic_agi_root)
                        if not ok:
                            findings.append(
                                Finding(
                                    code=error_code or STRIDE_EXTERNAL_REF_NOT_FOUND,
                                    path=rel_doc,
                                    message=f"external_refs (`{ext_ref}`): {reason}",
                                )
                            )

    for required_ext_anchor in REQUIRED_EXTERNAL_SURFACE_ANCHORS.get(rel_doc, ()):
        if required_ext_anchor not in declared_external_refs:
            findings.append(
                Finding(
                    code=STRIDE_REQUIRED_EXTERNAL_SURFACE_MISSING,
                    path=rel_doc,
                    message=(
                        f"Superfície cross-repo obrigatória ausente em `external_refs` de "
                        f"`{rel_doc}`: `{required_ext_anchor}`."
                    ),
                )
            )

    for category in REQUIRED_STRIDE_CATEGORIES:
        if category not in covered_categories:
            findings.append(
                Finding(
                    code="STRIDE_CATEGORY_MISSING",
                    path=rel_doc,
                    message=(f"Categoria STRIDE obrigatória ausente em `{rel_doc}`: `{category}`."),
                )
            )

    return findings


def audit_stride_threat_models(
    repo_root: Path = ROOT,
    *,
    quadratic_agi_root: Path | None = None,
) -> list[Finding]:
    """Audita todos os threat models STRIDE obrigatórios no repositório."""
    findings: list[Finding] = []
    for rel_path in REQUIRED_THREAT_MODELS:
        findings.extend(
            audit_stride_threat_model(
                repo_root / rel_path,
                repo_root=repo_root,
                quadratic_agi_root=quadratic_agi_root,
            )
        )
    return findings


def run_stride_audit(
    repo_root: Path = ROOT,
    *,
    quadratic_agi_root: Path | None = None,
) -> list[Finding]:
    """Alias retrocompatível para `audit_stride_threat_models`."""
    return audit_stride_threat_models(repo_root, quadratic_agi_root=quadratic_agi_root)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--root",
        type=Path,
        default=ROOT,
        help="Diretório raiz do repositório a auditar.",
    )
    parser.add_argument(
        "--quadratic-agi-root",
        type=Path,
        default=None,
        help=(
            "Diretório raiz opcional do repositório `rafael-arkhe/quadratic-agi` "
            "para validar `external_refs` prefixados com `quadratic-agi/`."
        ),
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emite resultado estruturado em JSON.",
    )
    args = parser.parse_args(argv)

    findings = audit_stride_threat_models(
        args.root,
        quadratic_agi_root=args.quadratic_agi_root,
    )
    if args.json:
        print(
            json.dumps(
                {
                    "ok": len(findings) == 0,
                    "count": len(findings),
                    "required_models": list(REQUIRED_THREAT_MODELS),
                    "required_categories": list(REQUIRED_STRIDE_CATEGORIES),
                    "findings": [f.to_dict() for f in findings],
                },
                ensure_ascii=False,
                indent=2,
            )
        )
    elif findings:
        for finding in findings:
            print(f"FAIL [{finding.code}] {finding.path}: {finding.message}", file=sys.stderr)
    else:
        print(
            "OK: Threat models STRIDE verificados "
            f"({len(REQUIRED_THREAT_MODELS)} artefatos canônicos, 6 categorias STRIDE, "
            "todas as referências de mitigação e testes existentes)."
        )
    return 1 if findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
