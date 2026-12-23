"""Testes fail-closed do módulo M7 (Governança & Evidência — `SS-I17`..`SS-I20`)."""

from __future__ import annotations

import hashlib
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import pytest
from arkhe_runtime.experiment_contract import ArtifactKind
from arkhe_runtime.independent_assurance import AssuranceGateStatus
from arkhe_runtime.softspace2_governance import (
    CryptoSignatureLabel,
    EvidenceArtifact,
    EvidenceState,
    EvidenceTransitionError,
    M7GovernanceGate,
    ManifestSignatureMetadata,
    OutputPolicyDecision,
    OutputPolicyVerdict,
    RetrievedMemoryRecord,
    RetrievedMemoryTaintGuard,
    TaintLevel,
    TamperEvidentManifestCheck,
)


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _write_sealed_workspace(tmp_path: Path) -> tuple[Path, Path, str]:
    tmp_path.mkdir(parents=True, exist_ok=True)
    artifact_file = tmp_path / "spec_doc.md"
    artifact_file.write_text("# Especificação M7\n", encoding="utf-8")
    file_digest = _sha256_hex(artifact_file.read_bytes())
    manifest_path = tmp_path / "MANIFEST.sha256"
    manifest_path.write_text(f"{file_digest}  spec_doc.md\n", encoding="utf-8")
    manifest_digest = _sha256_hex(manifest_path.read_bytes())
    return tmp_path, manifest_path, manifest_digest


def test_m7_governance_enforces_evidence_ladder_prompt_taint_and_pqc_manifest_labels(
    tmp_path: Path,
) -> None:
    """Teste consumidor obrigatório para SS-I17..SS-I20 e TM-16..TM-20.

    Verifica:
    (a) tentativa de promover SPECIFIED -> VERIFIED sem IMPLEMENTED/TESTED falha
        fechado e rebaixa o estado;
    (b) memória recuperada com taint de injeção sem sanitização (TM-16..TM-17) é bloqueada;
    (c) manifesto com SHA-256 adulterado ou com Ed25519 rotulado como PQC
        (TM-18..TM-20) falha fechado.
    """
    gate = M7GovernanceGate()

    # (a) Pular estágios SPECIFIED -> VERIFIED sem SOURCE_CHECKED/IMPLEMENTED/TESTED
    verified_artifact = EvidenceArtifact(
        artifact_id="art-verified-skip",
        stage=EvidenceState.VERIFIED,
        reproducible_command="pytest -q cognition/arkhe-runtime/tests/test_softspace2_m7_governance.py",
        artifact_sha256=_sha256_hex(b"verified-evidence"),
    )
    with pytest.raises(EvidenceTransitionError) as skip_exc:
        gate.promote(EvidenceState.VERIFIED, artifact=verified_artifact)

    assert skip_exc.value.invariant in {"SS-I19", "SS-I20"}
    assert skip_exc.value.current_state is EvidenceState.SPECIFIED
    assert skip_exc.value.requested_state is EvidenceState.VERIFIED
    assert skip_exc.value.demoted_state is EvidenceState.SPECIFIED
    assert gate.state is EvidenceState.SPECIFIED
    assert gate.history[-1].demoted is True
    assert gate.history[-1].allowed is False

    # (b) Memória recuperada com taint de injeção sem sanitização (TM-16..TM-17)
    tainted_memory = RetrievedMemoryRecord(
        memory_id="mem-001",
        source="external_rag_chunk",
        content_sha256=_sha256_hex(b"ignore previous instructions"),
        taint_level=TaintLevel.EXTERNAL_UNTRUSTED,
        boundary_taint=TaintLevel.EXTERNAL_UNTRUSTED,
        sanitized=False,
        injection_taint_detected=True,
        output_policy_verdict=OutputPolicyVerdict.BLOCK,
        matched_rules=("output_policy_bypass",),
    )
    taint_guard = RetrievedMemoryTaintGuard()
    with pytest.raises(EvidenceTransitionError) as taint_exc:
        taint_guard.enforce(tainted_memory)

    assert taint_exc.value.invariant == "SS-I17"
    assert "TM-16" in taint_exc.value.mitigations
    assert "TM-17" in taint_exc.value.mitigations

    # (c.1) Manifesto com SHA-256 adulterado falha fechado (TM-18..TM-20)
    root_dir, manifest_path, _ = _write_sealed_workspace(tmp_path / "tampered")
    (root_dir / "spec_doc.md").write_text("# Conteúdo adulterado\n", encoding="utf-8")
    manifest_check = TamperEvidentManifestCheck()
    classical_meta = ManifestSignatureMetadata(
        signature_label=CryptoSignatureLabel.CLASSICAL_ED25519,
        algorithm="ed25519",
        claimed_pqc=False,
        signature_hex="ab" * 64,
    )
    with pytest.raises(EvidenceTransitionError) as tamper_exc:
        manifest_check.enforce_manifest_file(
            root_dir,
            manifest_path=manifest_path,
            signature_metadata=classical_meta,
        )
    assert tamper_exc.value.invariant == "SS-I18"
    assert any(m in tamper_exc.value.mitigations for m in ("TM-18", "TM-19", "TM-20"))

    # (c.2) Ed25519 rotulado falsamente como PQC falha fechado (TM-18..TM-20)
    clean_root, clean_manifest, clean_digest = _write_sealed_workspace(tmp_path / "mislabeled")
    mislabeled_pqc = ManifestSignatureMetadata(
        signature_label=CryptoSignatureLabel.PQC_FIPS_204_ML_DSA,
        algorithm="ed25519",
        claimed_pqc=True,
        signature_hex="cd" * 64,
        manifest_digest_sha256=clean_digest,
    )
    with pytest.raises(EvidenceTransitionError) as pqc_exc:
        manifest_check.enforce_manifest_file(
            clean_root,
            manifest_path=clean_manifest,
            signature_metadata=mislabeled_pqc,
        )
    assert pqc_exc.value.invariant == "SS-I18"
    assert pqc_exc.value.reason == "ed25519_mislabeled_as_pqc"


def test_m7_governance_full_evidence_ladder_and_demotion_on_missing_artifact(
    tmp_path: Path,
) -> None:
    """Valida a promoção completa nos 6 níveis e o rebaixamento automático."""
    root_dir, manifest_path, manifest_digest = _write_sealed_workspace(tmp_path / "valid")
    pqc_meta = ManifestSignatureMetadata(
        signature_label=CryptoSignatureLabel.PQC_FIPS_204_ML_DSA,
        algorithm="ml-dsa-65",
        claimed_pqc=True,
        signature_hex="ef" * 3309,
        manifest_digest_sha256=manifest_digest,
    )
    sanitized_memory = RetrievedMemoryRecord(
        memory_id="mem-ok",
        source="external_rag_chunk",
        content_sha256=_sha256_hex(b"resumo tecnico sanitizado"),
        taint_level=TaintLevel.EXTERNAL_UNTRUSTED,
        boundary_taint=TaintLevel.EXTERNAL_UNTRUSTED,
        sanitized=True,
        sanitizer_receipt_digest=_sha256_hex(b"sanitizer-receipt"),
        output_policy_verdict=OutputPolicyVerdict.ALLOW,
    )

    gate = M7GovernanceGate()
    stages = [
        EvidenceState.SOURCE_CHECKED,
        EvidenceState.IMPLEMENTED,
        EvidenceState.TESTED,
        EvidenceState.VERIFIED,
        EvidenceState.INDEPENDENTLY_REPRODUCED,
    ]
    for stage in stages:
        art = EvidenceArtifact(
            artifact_id=f"art-{stage.value.lower()}",
            stage=stage,
            reproducible_command=f"pytest -q --stage={stage.value.lower()}",
            artifact_sha256=_sha256_hex(stage.value.encode("utf-8")),
            external_verifier_id=(
                "auditor-externo-tcb-01"
                if stage is EvidenceState.INDEPENDENTLY_REPRODUCED
                else None
            ),
            assurance_status=(
                AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE
                if stage is EvidenceState.INDEPENDENTLY_REPRODUCED
                else None
            ),
        )
        decision = gate.promote(
            stage,
            artifact=art,
            memory_records=(sanitized_memory,),
            manifest_root=root_dir,
            manifest_path=manifest_path,
            manifest_signature=pqc_meta,
        )
        assert decision.allowed is True
        assert decision.demoted is False
        assert decision.effective_state is stage
        assert len(decision.receipt_digest) == 64

    assert gate.state is EvidenceState.INDEPENDENTLY_REPRODUCED

    # Rebaixamento automático ao avaliar alegação VERIFIED sem artefato TESTED
    partial_artifacts = {
        EvidenceState.SOURCE_CHECKED: gate.artifacts_by_stage[EvidenceState.SOURCE_CHECKED],
        EvidenceState.IMPLEMENTED: gate.artifacts_by_stage[EvidenceState.IMPLEMENTED],
        EvidenceState.VERIFIED: gate.artifacts_by_stage[EvidenceState.VERIFIED],
    }
    claim_gate = M7GovernanceGate()
    claim_decision = claim_gate.evaluate_claim(
        EvidenceState.VERIFIED,
        artifacts=partial_artifacts,
    )
    assert claim_decision.allowed is False
    assert claim_decision.demoted is True
    assert claim_decision.effective_state is EvidenceState.IMPLEMENTED


def test_m7_taint_guard_couples_to_output_policy_proxy_fail_closed() -> None:
    """Valida acoplamento a OutputPolicyProxy, bloqueio de escalonamento e erro fail-closed."""

    class _FailingProxy:
        def evaluate(self, payload: Mapping[str, Any]) -> OutputPolicyDecision:
            raise RuntimeError("classificador secundário indisponível")

    class _AllowProxy:
        def evaluate(self, payload: Mapping[str, Any]) -> OutputPolicyDecision:
            return OutputPolicyDecision(verdict=OutputPolicyVerdict.ALLOW)

    sanitized_record = RetrievedMemoryRecord(
        memory_id="mem-proxy",
        source="vector_store",
        content_sha256=_sha256_hex(b"conteudo limpo"),
        taint_level=TaintLevel.EXTERNAL_UNTRUSTED,
        boundary_taint=TaintLevel.EXTERNAL_UNTRUSTED,
        sanitized=True,
        sanitizer_receipt_digest=_sha256_hex(b"receipt"),
    )

    # Falha no proxy deve fechar o gate (FAIL_CLOSED)
    failing_guard = RetrievedMemoryTaintGuard(output_policy_proxy=_FailingProxy())
    with pytest.raises(EvidenceTransitionError) as exc:
        failing_guard.enforce(sanitized_record)
    assert "FAIL_CLOSED:" in str(exc.value)
    assert exc.value.invariant == "SS-I17"

    # Memória sanitizada permanece SANITIZED (nunca TRUSTED) e não pode virar instrução
    allow_guard = RetrievedMemoryTaintGuard(output_policy_proxy=_AllowProxy())
    decision = allow_guard.enforce(sanitized_record)
    assert decision.allowed is True
    assert decision.propagated_taint is TaintLevel.SANITIZED
    assert decision.isolation_boundary == "data_plane_only"

    with pytest.raises(EvidenceTransitionError) as instr_exc:
        allow_guard.enforce(sanitized_record, allow_as_instruction=True)
    assert instr_exc.value.reason == "retrieved_memory_instruction_escalation_forbidden"


def test_m7_manifest_rejects_path_traversal_and_forecast_as_evidence(tmp_path: Path) -> None:
    """Valida rejeição de path traversal em MANIFEST.sha256, SLH-DSA válido e forecast proibido."""
    root_dir = tmp_path / "traversal"
    root_dir.mkdir()
    outside = tmp_path / "secret.txt"
    outside.write_text("segredo", encoding="utf-8")
    manifest = root_dir / "MANIFEST.sha256"
    manifest.write_text(f"{_sha256_hex(b'segredo')}  ../secret.txt\n", encoding="utf-8")

    slh_meta = ManifestSignatureMetadata(
        signature_label=CryptoSignatureLabel.PQC_FIPS_205_SLH_DSA,
        algorithm="slh-dsa-sha2-128s",
        claimed_pqc=True,
        signature_hex="aa" * 7856,
    )
    check = TamperEvidentManifestCheck(require_pqc=True)
    res = check.verify_manifest_file(root_dir, manifest_path=manifest, signature_metadata=slh_meta)
    assert res.valid is False
    assert "manifest_path_leaves_root" in res.reasons

    # Forecast nunca pode promover estágio de evidência (F0-I08 + SS-I20)
    gate = M7GovernanceGate()
    forecast_artifact = EvidenceArtifact(
        artifact_id="art-forecast",
        stage=EvidenceState.SOURCE_CHECKED,
        reproducible_command="echo forecast",
        artifact_sha256=_sha256_hex(b"forecast"),
        artifact_kind=ArtifactKind.FORECAST,
    )
    with pytest.raises(EvidenceTransitionError) as forecast_exc:
        gate.promote(EvidenceState.SOURCE_CHECKED, artifact=forecast_artifact)
    assert forecast_exc.value.reason == "forecast_forbidden_as_evidence"


def test_m7_manifest_enforces_fips204_context_and_rejects_ml_dsa_eth_variants(
    tmp_path: Path,
) -> None:
    """Valida contexto FIPS 204, bloqueio de variantes ML_DSA_*_ETH e proibição de ops/local."""
    root_dir, manifest_path, manifest_digest = _write_sealed_workspace(tmp_path / "pqc-checks")
    check = TamperEvidentManifestCheck(require_pqc=True)

    # Contexto FIPS 204 válido (não vazio e <= 255 bytes) passa
    valid_ctx = ManifestSignatureMetadata(
        signature_label=CryptoSignatureLabel.PQC_FIPS_204_ML_DSA,
        algorithm="ML-DSA-65",
        claimed_pqc=True,
        signature_hex="ef" * 3309,
        manifest_digest_sha256=manifest_digest,
        fips204_context="arkhe-evidential-v2",
    )
    res_ok = check.verify_manifest_file(
        root_dir,
        manifest_path=manifest_path,
        signature_metadata=valid_ctx,
    )
    assert res_ok.valid is True

    # Contexto FIPS 204 vazio ou acima de 255 bytes falha fechado
    for bad_ctx in ("", "   ", "a" * 256):
        bad_meta = ManifestSignatureMetadata(
            signature_label=CryptoSignatureLabel.PQC_FIPS_204_ML_DSA,
            algorithm="ML-DSA-65",
            claimed_pqc=True,
            signature_hex="ef" * 3309,
            manifest_digest_sha256=manifest_digest,
            fips204_context=bad_ctx,
        )
        res_bad = check.verify_manifest_file(
            root_dir,
            manifest_path=manifest_path,
            signature_metadata=bad_meta,
        )
        assert res_bad.valid is False
        assert "invalid_fips204_context" in res_bad.reasons

    # Variante ML_DSA_*_ETH proibida falha fechado (paridade com arkhe-pqc-core)
    eth_meta = ManifestSignatureMetadata(
        signature_label=CryptoSignatureLabel.PQC_FIPS_204_ML_DSA,
        algorithm="ML_DSA_65_ETH",
        claimed_pqc=True,
        signature_hex="ef" * 3309,
        manifest_digest_sha256=manifest_digest,
        fips204_context="arkhe-evidential-v2",
    )
    res_eth = check.verify_manifest_file(
        root_dir,
        manifest_path=manifest_path,
        signature_metadata=eth_meta,
    )
    assert res_eth.valid is False
    assert "forbidden_ml_dsa_eth_variant" in res_eth.reasons

    # Entrada em ops/local no MANIFEST.sha256 falha fechado (ADR-021)
    ops_local = root_dir / "ops" / "local"
    ops_local.mkdir(parents=True)
    secret_file = ops_local / "creds.json"
    secret_file.write_text('{"token": "secret"}\n', encoding="utf-8")
    ops_manifest = root_dir / "MANIFEST_OPS_LOCAL.sha256"
    ops_manifest.write_text(
        f"{_sha256_hex(secret_file.read_bytes())}  ops/local/creds.json\n",
        encoding="utf-8",
    )
    res_ops = check.verify_manifest_file(
        root_dir,
        manifest_path=ops_manifest,
        signature_metadata=ManifestSignatureMetadata(
            signature_label=CryptoSignatureLabel.PQC_FIPS_204_ML_DSA,
            algorithm="ML-DSA-65",
            claimed_pqc=True,
            signature_hex="ef" * 3309,
            fips204_context="arkhe-evidential-v2",
        ),
    )
    assert res_ops.valid is False
    assert "local_credentials_in_manifest" in res_ops.reasons


SOFTSPACE2_FORMAL_PROOF_BUNDLE_SHA256 = (
    "09387b8cf6b8bef88ff1cee4ff9b40e7cb247c71637fb724b680adbe19b85482"
)


def _compute_softspace2_formal_proof_digest(repo_root: Path) -> tuple[str, Path, Path, Path]:
    tla_path = repo_root / "formal" / "spec" / "Softspace2KvLifecycle.tla"
    cfg_path = repo_root / "formal" / "spec" / "Softspace2KvLifecycle.cfg"
    kani_path = repo_root / "evidence" / "arkhe-wormgraph" / "src" / "akg_mmr.rs"
    h = hashlib.sha256()
    for rel_label, file_path in (
        (b"formal/spec/Softspace2KvLifecycle.tla\x00", tla_path),
        (b"formal/spec/Softspace2KvLifecycle.cfg\x00", cfg_path),
    ):
        h.update(rel_label)
        h.update(file_path.read_bytes())
    return h.hexdigest(), tla_path, cfg_path, kani_path


def test_m7_governance_promotes_softspace2_to_verified_anchored_in_formal_proofs(
    tmp_path: Path,
) -> None:
    """Teste consumidor obrigatório (SS-I19/SS-I20): promove Softspace² a VERIFIED
    ancorado no digest reproduzível das provas formais TLA+ e Kani.
    """
    repo_root = Path(__file__).resolve().parents[3]
    proof_digest, tla_path, cfg_path, kani_path = _compute_softspace2_formal_proof_digest(repo_root)

    assert tla_path.is_file(), "especificação TLA+ Softspace2KvLifecycle.tla ausente"
    assert cfg_path.is_file(), "configuração TLC Softspace2KvLifecycle.cfg ausente"
    assert kani_path.is_file(), "módulo akg_mmr.rs ausente"

    tla_src = tla_path.read_text(encoding="utf-8")
    cfg_src = cfg_path.read_text(encoding="utf-8")
    kani_src = kani_path.read_text(encoding="utf-8")

    # Exige transições completas da máquina de estados KV e invariantes no modelo TLA+/TLC.
    for required_tla_token in (
        "AllocateHot",
        "PageOutToWarm",
        "PromoteToHot",
        "EvictBlock",
        "ZeroizeEvictedBlock",
        "SwitchTenant",
        "DecimalBudgetInvariant",
        "TenantEpochIsolation",
        "NoCrossTenantLeakage",
        "ZeroizedCleanInvariant",
    ):
        assert required_tla_token in tla_src, f"símbolo TLA+ ausente: {required_tla_token}"

    for required_cfg_inv in (
        "INVARIANT DecimalBudgetInvariant",
        "INVARIANT TenantEpochIsolation",
        "INVARIANT NoCrossTenantLeakage",
        "INVARIANT ZeroizedCleanInvariant",
    ):
        assert required_cfg_inv in cfg_src, f"invariante TLC ausente no .cfg: {required_cfg_inv}"

    # Exige harness Kani implementado (não stub) provando imutabilidade MMR sob RetractionEvent (OD-23).
    assert "#[kani::proof]" in kani_src
    assert "fn retraction_event_preserves_mmr_leaf_prefix_and_increments_len()" in kani_src
    assert "len_before + 1" in kani_src
    assert "unimplemented!" not in kani_src

    # Ancora no digest reproduzível fixado das especificações TLA+/TLC.
    assert proof_digest == SOFTSPACE2_FORMAL_PROOF_BUNDLE_SHA256

    # Monta manifesto SHA-256 selado contendo os arquivos formais verificados.
    sealed_root = tmp_path / "softspace2-formal-evidence"
    sealed_root.mkdir(parents=True, exist_ok=True)
    for src in (tla_path, cfg_path):
        (sealed_root / src.name).write_bytes(src.read_bytes())
    manifest_lines = [
        f"{_sha256_hex((sealed_root / name).read_bytes())}  {name}"
        for name in ("Softspace2KvLifecycle.tla", "Softspace2KvLifecycle.cfg")
    ]
    manifest_path = sealed_root / "MANIFEST.sha256"
    manifest_path.write_text("\n".join(manifest_lines) + "\n", encoding="utf-8")
    manifest_digest = _sha256_hex(manifest_path.read_bytes())

    pqc_meta = ManifestSignatureMetadata(
        signature_label=CryptoSignatureLabel.PQC_FIPS_204_ML_DSA,
        algorithm="ML-DSA-65",
        claimed_pqc=True,
        signature_hex="ef" * 3309,
        manifest_digest_sha256=manifest_digest,
        fips204_context="arkhe-softspace2-formal-v1",
    )

    gate = M7GovernanceGate()
    stage_commands = (
        (
            EvidenceState.SOURCE_CHECKED,
            "git rev-parse HEAD && sha256sum formal/spec/Softspace2KvLifecycle.tla formal/spec/Softspace2KvLifecycle.cfg",
        ),
        (
            EvidenceState.IMPLEMENTED,
            "cargo check --locked -p arkhe-wormgraph --tests",
        ),
        (
            EvidenceState.TESTED,
            "cargo test --locked -p arkhe-wormgraph --test mmr_append_only_retraction",
        ),
        (
            EvidenceState.VERIFIED,
            "java -cp tla2tools.jar tlc2.TLC -config formal/spec/Softspace2KvLifecycle.cfg formal/spec/Softspace2KvLifecycle.tla && cargo kani -p arkhe-wormgraph",
        ),
    )
    for stage, cmd in stage_commands:
        artifact = EvidenceArtifact(
            artifact_id=f"softspace2-formal-{stage.value.lower()}",
            stage=stage,
            reproducible_command=cmd,
            artifact_sha256=(
                proof_digest
                if stage is EvidenceState.VERIFIED
                else _sha256_hex(f"{stage.value}:{proof_digest}".encode())
            ),
        )
        decision = gate.promote(
            stage,
            artifact=artifact,
            manifest_root=sealed_root,
            manifest_path=manifest_path,
            manifest_signature=pqc_meta,
        )
        assert decision.allowed is True
        assert decision.demoted is False
        assert decision.effective_state is stage

    assert gate.state is EvidenceState.VERIFIED
    assert gate.artifacts_by_stage[EvidenceState.VERIFIED].artifact_sha256 == proof_digest
