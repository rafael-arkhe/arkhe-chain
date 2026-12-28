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


def test_m7_verifies_real_model_artifact_and_source_manifest_metadata(
    tmp_path: Path,
) -> None:
    """Teste consumidor obrigatório para rótulo SS-I18 nos dois produtores canônicos.

    Verifica ponta a ponta:
    1. `ModelArtifactManifest` emite `signature_label == "CLASSICAL_ED25519"` no
       payload assinado e no bloco de proveniência, passa por
       `TamperEvidentManifestCheck.verify_signature_label()` e rejeita fail-closed
       qualquer manifesto Ed25519 rotulado como PQC (`PQC_FIPS_204_ML_DSA` /
       `PQC_FIPS_205_SLH_DSA`).
    2. `scripts/source_manifest.py --emit-metadata` gera JSON compatível com
       `ManifestSignatureMetadata` consumido diretamente por
       `TamperEvidentManifestCheck.verify_manifest_file()`.
    """
    import json
    import subprocess
    import sys
    from dataclasses import replace

    from arkhe_runtime.eval_receipt import EvaluatorKeyRegistry, generate_evaluator_keypair
    from arkhe_runtime.model_artifact_manifest import (
        MODEL_ARTIFACT_SIGNATURE_LABEL,
        ModelArtifactManifest,
        ModelArtifactManifestError,
        PretrainingArchitectureMetadata,
        QatProfileMetadata,
        sign_model_artifact_manifest,
        verify_model_artifact_manifest,
    )

    assert MODEL_ARTIFACT_SIGNATURE_LABEL == CryptoSignatureLabel.CLASSICAL_ED25519.value

    # 1. Produtor canônico 1: ModelArtifactManifest (Ed25519 clássico)
    priv_hex, pub_hex = generate_evaluator_keypair()
    registry = EvaluatorKeyRegistry(trusted_pubkeys={pub_hex})

    base_manifest = ModelArtifactManifest(
        model_id="arkhe-bitllm-10m-ss-i18",
        model_version="2026.12.22-rc1",
        scale_tier="10M",
        architecture=PretrainingArchitectureMetadata(
            attention_type="GQA",
            qk_norm=True,
            rope_enabled=True,
            rope_theta=10000.0,
            d_model=256,
            n_layers=4,
            n_heads=4,
            n_kv_heads=2,
            ffn_hidden_dim=512,
            vocab_size=32000,
            max_seq_len=1024,
            total_params=10_000_000,
            active_params=10_000_000,
            mup_enabled=True,
        ),
        qat_profile=QatProfileMetadata(
            scheme="1.58-bit/BitLLM",
            weight_bits=1.58,
            quantization_levels=(-1, 0, 1),
            absmean_scaling=True,
            quantized_layer_count=4,
            quantized_params=9_000_000,
            export_digest="11" * 32,
        ),
        weights_sha256="22" * 32,
        dataset_manifest_blake3="33" * 32,
        mup_coordinate_digest="44" * 32,
        shard_report_digest="55" * 32,
        arch_contract_digest="66" * 32,
        tokenizer_digest="77" * 32,
        seed=42,
    )

    unsigned_payload = base_manifest.canonical_unsigned_payload()
    assert unsigned_payload["signature_label"] == MODEL_ARTIFACT_SIGNATURE_LABEL

    signed_manifest = sign_model_artifact_manifest(
        base_manifest,
        private_key_hex=priv_hex,
        signer_id="arkhe-ci-signer-01",
        signed_at=1_766_400_000,
    )
    assert signed_manifest.provenance is not None
    prov_dict = signed_manifest.provenance.to_canonical_dict()
    assert prov_dict["signature_label"] == MODEL_ARTIFACT_SIGNATURE_LABEL
    assert signed_manifest.to_dict()["signature_label"] == MODEL_ARTIFACT_SIGNATURE_LABEL

    verified_digest = verify_model_artifact_manifest(signed_manifest, key_registry=registry)
    assert verified_digest == prov_dict["manifest_digest"]

    # Consumo direto pelo verificador M7 (SS-I18)
    manifest_check = TamperEvidentManifestCheck()
    model_sig_meta = ManifestSignatureMetadata(
        signature_label=prov_dict["signature_label"],
        algorithm=prov_dict["algorithm"],
        claimed_pqc=False,
        signer_key_id=prov_dict["signer_id"],
        signature_hex=prov_dict["signature_hex"],
        pubkey_hex=prov_dict["signer_pubkey_hex"],
        manifest_digest_sha256=prov_dict["manifest_digest"],
    )
    parsed_label, is_pqc, label_reasons = manifest_check.verify_signature_label(model_sig_meta)
    assert parsed_label is CryptoSignatureLabel.CLASSICAL_ED25519
    assert is_pqc is False
    assert label_reasons == ()

    # Rejeição fail-closed: Ed25519 marcado como PQC (ML-DSA ou SLH-DSA)
    for pqc_label in (
        CryptoSignatureLabel.PQC_FIPS_204_ML_DSA,
        CryptoSignatureLabel.PQC_FIPS_205_SLH_DSA,
    ):
        mislabeled_manifest = replace(base_manifest, signature_label=pqc_label)
        with pytest.raises(ModelArtifactManifestError) as payload_exc:
            mislabeled_manifest.canonical_unsigned_payload()
        assert payload_exc.value.reason == "ed25519_mislabeled_as_pqc"

        with pytest.raises(ModelArtifactManifestError) as sign_exc:
            sign_model_artifact_manifest(
                mislabeled_manifest,
                private_key_hex=priv_hex,
                signer_id="arkhe-ci-signer-01",
                signed_at=1_766_400_000,
            )
        assert sign_exc.value.reason == "ed25519_mislabeled_as_pqc"

        mislabeled_prov = replace(signed_manifest.provenance, signature_label=pqc_label)
        tampered_signed = replace(signed_manifest, provenance=mislabeled_prov)
        with pytest.raises(ModelArtifactManifestError) as verify_exc:
            verify_model_artifact_manifest(tampered_signed, key_registry=registry)
        assert verify_exc.value.reason == "ed25519_mislabeled_as_pqc"

    # Rótulo desconhecido também falha fechado
    with pytest.raises(ModelArtifactManifestError) as unknown_exc:
        replace(base_manifest, signature_label="UNSUPPORTED_SCHEME").canonical_unsigned_payload()
    assert unknown_exc.value.reason == "invalid_signature_label"

    # 2. Produtor canônico 2: scripts/source_manifest.py --emit-metadata
    repo_root = Path(__file__).resolve().parents[3]
    source_manifest_script = repo_root / "scripts" / "source_manifest.py"
    workspace = tmp_path / "source-workspace"
    workspace.mkdir(parents=True)
    (workspace / "spec_doc.md").write_text("# Especificação canônica SS-I18\n", encoding="utf-8")
    metadata_path = tmp_path / "source_manifest_metadata.json"

    proc = subprocess.run(
        [
            sys.executable,
            str(source_manifest_script),
            "--root",
            str(workspace),
            "--write",
            "--emit-metadata",
            str(metadata_path),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"stderr={proc.stderr!r}, stdout={proc.stdout!r}"
    raw_metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
    assert set(raw_metadata.keys()) == {
        "manifest_digest_sha256",
        "signature_label",
        "algorithm",
        "claimed_pqc",
    }
    assert raw_metadata["signature_label"] == CryptoSignatureLabel.CLASSICAL_ED25519.value
    assert raw_metadata["algorithm"] == "ed25519"
    assert raw_metadata["claimed_pqc"] is False

    source_meta = ManifestSignatureMetadata(**raw_metadata)
    verify_result = manifest_check.verify_manifest_file(
        workspace,
        manifest_path=workspace / "MANIFEST.sha256",
        signature_metadata=source_meta,
    )
    assert verify_result.valid is True
    assert verify_result.files_checked == 1
    assert verify_result.signature_label is CryptoSignatureLabel.CLASSICAL_ED25519
    assert verify_result.is_pqc is False
    assert verify_result.manifest_sha256 == raw_metadata["manifest_digest_sha256"]

    # Adulteração após geração do manifesto deve falhar fechado no verificador M7
    (workspace / "spec_doc.md").write_text("# Adulterado\n", encoding="utf-8")
    tampered_result = manifest_check.verify_manifest_file(
        workspace,
        manifest_path=workspace / "MANIFEST.sha256",
        signature_metadata=source_meta,
    )
    assert tampered_result.valid is False

    # CLI deve rejeitar fail-closed Ed25519 rotulado como PQC
    bad_proc = subprocess.run(
        [
            sys.executable,
            str(source_manifest_script),
            "--root",
            str(workspace),
            "--write",
            "--emit-metadata",
            str(tmp_path / "bad_meta.json"),
            "--signature-label",
            CryptoSignatureLabel.PQC_FIPS_204_ML_DSA.value,
            "--algorithm",
            "ed25519",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert bad_proc.returncode != 0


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


def test_m7_receipt_digest_enforces_utf8_nfc_jcs_and_rejects_non_finite_and_nfc_collisions() -> (
    None
):
    """Exige disciplina `UTF-8 -> NFC -> RFC 8785 JCS` (`F0-I03`) no digest de recibo M7."""
    import unicodedata

    from arkhe_runtime.experiment_contract import ExperimentContractError, jcs_canonical_bytes
    from arkhe_runtime.softspace2_governance import (
        M7_EVIDENCE_RECEIPT_DOMAIN,
        _compute_m7_receipt_digest,
    )

    nfc_word = unicodedata.normalize("NFC", "Decisão")
    nfd_word = unicodedata.normalize("NFD", "Decisão")
    assert nfc_word != nfd_word

    # Equivalência NFC == NFD e paridade com jcs_canonical_bytes
    digest_nfc = _compute_m7_receipt_digest({"motivo": nfc_word, "score": 1})
    digest_nfd = _compute_m7_receipt_digest({"motivo": nfd_word, "score": 1})
    assert digest_nfc == digest_nfd
    expected_digest = hashlib.sha256(
        M7_EVIDENCE_RECEIPT_DOMAIN + jcs_canonical_bytes({"motivo": nfc_word, "score": 1})
    ).hexdigest()
    assert digest_nfd == expected_digest

    # Rejeição fail-closed de NaN / +Inf / -Inf
    for bad_value in (float("nan"), float("inf"), float("-inf")):
        with pytest.raises(ExperimentContractError):
            _compute_m7_receipt_digest({"metric": bad_value})

    # Rejeição fail-closed de colisão de chaves após normalização NFC
    nfc_key = unicodedata.normalize("NFC", "café")
    nfd_key = unicodedata.normalize("NFD", "café")
    assert nfc_key != nfd_key
    with pytest.raises(ExperimentContractError):
        _compute_m7_receipt_digest({nfc_key: 1, nfd_key: 2})


def test_softspace2_scoped_manifest_matches_repository_state() -> None:
    """Teste consumidor obrigatório (`SS-I18`/`SS-I19`): valida integridade do manifesto escopado.

    Invoca `scripts/source_manifest.py --scope softspace2 --emit-metadata` contra a raiz
    do repositório (apenas stdlib, sem `numpy`) e falha fechado com instrução explícita
    de resselagem caso qualquer um dos 10 arquivos de `SOFTSPACE2_SCOPED_FILES` divirja.
    """
    import json
    import subprocess
    import sys

    repo_root = Path(__file__).resolve().parents[3]
    source_manifest_script = repo_root / "scripts" / "source_manifest.py"
    manifest_path = repo_root / "docs" / "contracts" / "SOFTSPACE2-MANIFEST.sha256"

    assert source_manifest_script.is_file(), f"Script canônico ausente: {source_manifest_script}"
    assert manifest_path.is_file(), (
        "Manifesto escopado ausente: docs/contracts/SOFTSPACE2-MANIFEST.sha256. "
        "Execute: python3 scripts/source_manifest.py --scope softspace2 --write"
    )

    proc = subprocess.run(
        [
            sys.executable,
            str(source_manifest_script),
            "--scope",
            "softspace2",
            "--emit-metadata",
        ],
        cwd=repo_root,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout).strip()
        pytest.fail(
            "Drift detectado em docs/contracts/SOFTSPACE2-MANIFEST.sha256 "
            f"(exit={proc.returncode}): {detail}\n"
            "Resselar o manifesto escopado executando:\n"
            "  python3 scripts/source_manifest.py --scope softspace2 --write"
        )

    metadata = json.loads(proc.stdout)
    assert set(metadata.keys()) == {
        "manifest_digest_sha256",
        "signature_label",
        "algorithm",
        "claimed_pqc",
    }
    assert metadata["signature_label"] == CryptoSignatureLabel.CLASSICAL_ED25519.value
    assert metadata["algorithm"] == "ed25519"
    assert metadata["claimed_pqc"] is False
    assert metadata["manifest_digest_sha256"] == _sha256_hex(manifest_path.read_bytes())

    manifest_entries = [
        line for line in manifest_path.read_text(encoding="utf-8").splitlines() if line.strip()
    ]
    assert len(manifest_entries) == 10, (
        f"SOFTSPACE2-MANIFEST.sha256 deve conter exatamente 10 arquivos escopados, "
        f"encontrados: {len(manifest_entries)}"
    )


@pytest.mark.parametrize(
    "bad_hex64",
    [
        "aa" + (" " * 60) + "bb",
        "aa" + ("\t" * 60) + "bb",
        "aa" + ("\n" * 60) + "bb",
        "aa" + ("\r" * 60) + "bb",
    ],
)
def test_softspace2_governance_hex_validators_reject_internal_whitespace(bad_hex64: str) -> None:
    """Validadores hexadecimais de softspace2_governance devem rejeitar whitespace interno."""
    from arkhe_runtime.softspace2_governance import _is_valid_hex, _is_valid_sha256_hex

    assert _is_valid_sha256_hex(bad_hex64) is False
    assert _is_valid_hex(bad_hex64) is False
    assert _is_valid_hex("aa bb") is False
    assert _is_valid_hex("aa\tbb") is False
    assert _is_valid_hex("aa\nbb") is False
    assert _is_valid_sha256_hex("a" * 64) is True
    assert _is_valid_hex("deadBEEF") is True


def test_softspace2_m7_hex_validators_reject_whitespace_bypass() -> None:
    """Fail-closed: _is_valid_sha256_hex e _is_valid_hex rejeitam whitespace aceito por bytes.fromhex."""
    from arkhe_runtime.softspace2_governance import _is_valid_hex, _is_valid_sha256_hex

    assert _is_valid_sha256_hex("a" * 64) is True
    assert _is_valid_hex("deadBEEF0123") is True

    for bad_sha in (
        " " * 64,
        "a" * 30 + "  " + "b" * 32,
        "0" * 62 + "  ",
        "a" * 31 + "\t\n" + "b" * 31,
        "  " + "a" * 62,
    ):
        assert _is_valid_sha256_hex(bad_sha) is False, f"SHA-256 inválido aceito: {bad_sha!r}"

    for bad_hex in ("  ", "aa  bb", "aa\t\nbb", "  deadbeef", "deadbeef  "):
        assert _is_valid_hex(bad_hex) is False, f"Hex inválido aceito: {bad_hex!r}"
