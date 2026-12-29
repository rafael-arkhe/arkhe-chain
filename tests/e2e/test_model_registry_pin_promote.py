"""Testes E2E da Frente 2 da Onda 3: pré-treino `10M → 1B` e ciclo `pin / promote / resolve`.

Valida em modo estritamente fail-closed (`INV-ARKHE-09`):
(a) Execução reproduzível do pipeline `10M → 100M → 1B` (GQA + QK-Norm + RoPE + QAT 1.58-bit)
    gerando `ModelArtifactManifest` assinado em Ed25519 com digests verificáveis;
(b) Ciclo completo `pin` → `PretrainingPromotionGate` → `promote` → `resolve` no
    `PretrainingModelRegistry` com verificação de `weights_sha256`;
(c) Bloqueio fail-closed quando assinatura estiver ausente/forjada/revogada, quando
    `weights_sha256` for adulterado, quando o `PretrainingPromotionGate` reprovar, quando o
    modelo não estiver pinado ou quando um alias mutável (`latest`, `main`) for usado.
"""

from __future__ import annotations

from dataclasses import replace

import pytest
from arkhe_runtime.aaca_algorithm_card import (
    REASON_UNTESTED_MECHANISM,
    AdversarialMechanismTest,
    AlgorithmCardError,
    AlgorithmCardV1,
    build_canonical_competence_graph,
)
from arkhe_runtime.aaca_gates import (
    AacaEpistemicState,
    AacaGateId,
    AacaGateVerdict,
    GateEvidenceBundle,
    derive_epistemic_state,
    sign_gate_evidence,
)
from arkhe_runtime.agi_eval_protocol import evaluate_grokking_suite
from arkhe_runtime.eval_receipt import EvaluatorKeyRegistry, generate_evaluator_keypair
from arkhe_runtime.experiment_contract import (
    PRETRAINING_1B_PLUS_VOCAB_RANGE,
    PRETRAINING_SUB_1B_VOCAB_RANGE,
    AcceptanceCriteria,
    ActorIdentity,
    ClaimRegistry,
    CodeIdentity,
    ContaminationFilterSpec,
    DatasetIdentity,
    DependencyGraph,
    EnvironmentIdentity,
    ExperimentManifest,
    FrozenBpeTokenizerSpec,
    GeneralizationGateReport,
    GeneralizationHypothesis,
    GrokkingFamilyRun,
    GrokkingPhasePoint,
    MinHashLshConfig,
    ModelIdentity,
    OperationalLimits,
    PretrainingDataTokenizerContract,
    PromptConfigIdentity,
    ShardManifestEntry,
    TokenizerFertilityReport,
    TrainingDataProvenanceRecord,
    VersionedDataCard,
    validate_generalization_promotion,
    validate_gpai_training_data_provenance,
)
from arkhe_runtime.independent_assurance import (
    REASON_ALGORITHM_CARD_DIGEST_MISMATCH,
    REASON_ARCH_G2_MISSING_NEGATIVE_EVIDENCE,
    REASON_GENERALIZATION_GATE_REJECTED,
    REASON_GENERALIZATION_HYPOTHESIS_DIGEST_MISMATCH,
    REASON_INVALID_NEURAL_ALGORITHM_ID,
    REASON_MISSING_ALGORITHM_CARD_V1,
    REASON_MISSING_GENERALIZATION_HYPOTHESIS_FOR_PROMOTION,
    REASON_MISSING_TRAINING_DATA_PROVENANCE_FOR_PROMOTION,
    REASON_MISSING_VERSIONED_DATA_CARD_FOR_PROMOTION,
    REASON_TRAINING_DATA_PROVENANCE_DIGEST_MISMATCH,
    REASON_UNVERIFIED_OR_SELF_DECLARED_EPISTEMIC_STATE,
    REASON_VERSIONED_DATA_CARD_DIGEST_MISMATCH,
    AssuranceGateStatus,
    PretrainingPromotionBundle,
    PretrainingPromotionGate,
    build_negative_boundary_case,
    evaluate_s5_permutation_composition,
)
from arkhe_runtime.model_artifact_manifest import (
    ARCH_G2_MIN_IN_CLASS_ACCURACY,
    EXPRESSIVITY_OUT_OF_CLASS,
    MIN_NON_SOLVABLE_PERMUTATION_GROUP_ORDER,
    MIN_PERMUTATION_COMPOSITION_SEQUENCE_LENGTH,
    MODEL_ARTIFACT_INVARIANT,
    REASON_HYBRID_EXPLICIT_STATE_REQUIRED,
    REASON_INVALID_NEGATIVE_BENCHMARK_REPORT,
    REASON_MISSING_EXPRESSIVITY_CLASS,
    REASON_MISSING_NEGATIVE_BENCHMARK_REPORT,
    REASON_PERMUTATION_COMPOSITION_BENCHMARK_FAILED,
    REASON_TC0_PERMUTATION_COMPOSITION_OUT_OF_CLASS,
    AiArtifactPin,
    AibomDocument,
    ExpressivityClass,
    ModelArtifactManifestError,
    ModelRegistryLifecycleAdapter,
    ModelRegistryLifecycleError,
    NegativeBenchmarkReport,
    PermutationCompositionVerdict,
    evaluate_permutation_composition_gate,
    sign_model_artifact_manifest,
    verify_model_artifact_manifest,
)
from arkhe_runtime.pretraining_pipeline import (
    CANONICAL_SCALE_LADDER,
    REASON_MUP_EVIDENCE_DIGEST_MANIFEST_MISMATCH,
    REASON_SHARD_REPORT_DIGEST_MANIFEST_MISMATCH,
    REASON_TOKENIZER_DIGEST_BUNDLE_MISMATCH,
    REASON_TOKENIZER_DIGEST_MANIFEST_MISMATCH,
    SCALE_TIER_BLUEPRINTS,
    PretrainingModelRegistry,
    PretrainingStageArtifact,
    _normalize_digest_hex,
    run_pretraining_ladder_10m_to_1b,
)

FIXED_NOW = 1_780_000_000
DATASET_MANIFEST_BLAKE3 = "a" * 64
SHARD_REPORT_DIGEST = "b" * 64
F1_EXPERIMENT_HASH = "c" * 64
F2_INDEPENDENT_EVAL_DIGEST = "d" * 64
TOKENIZER_DIGEST = "e" * 64
IMMUTABLE_HF_COMMIT_SHA = "1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d"
V0_FORMAL_ANCHOR_DIGEST = "9" * 64


def _make_valid_aibom_document(
    model_id: str,
    weights_sha256: str,
    *,
    hf_commit_sha: str = IMMUTABLE_HF_COMMIT_SHA,
    policy_epoch: int = 3,
    safety_plane_epoch: int = 5,
    signature_ref: str = "sig:ed25519:h5-v2-aibom-01",
    v0_formal_anchor_digest: str = V0_FORMAL_ANCHOR_DIGEST,
    ring0_fs_state: str = "consumed",
) -> AibomDocument:
    pin = AiArtifactPin(
        model_id=model_id,
        hf_commit_sha=hf_commit_sha,
        weights_sha256=weights_sha256,
        policy_epoch=policy_epoch,
        safety_plane_epoch=safety_plane_epoch,
        signature_ref=signature_ref,
        artifact_kind="model",
        artifact_uri=f"https://huggingface.co/arkhe-ai/{model_id}/resolve/{hf_commit_sha}/model.safetensors",
    )
    return AibomDocument(
        artifacts=(pin,),
        v0_formal_anchor_digest=v0_formal_anchor_digest,
        signature_ref=signature_ref,
        ring0_fs_state=ring0_fs_state,
    )


def _flip_first_byte(data: bytes) -> bytes:
    assert len(data) > 0
    return bytes([data[0] ^ 0xFF]) + data[1:]


def _flip_hex_char(hex_str: str) -> str:
    replacement = "0" if hex_str[0] != "0" else "1"
    return replacement + hex_str[1:]


def _make_valid_neural_algorithm_card(algorithm_id: str = "A21") -> AlgorithmCardV1:
    base_card = build_canonical_competence_graph().card_by_id(algorithm_id)
    return replace(base_card, evidence_digests=(F2_INDEPENDENT_EVAL_DIGEST,))


def _make_valid_aaca_gate_evidence_bundle(
    priv_hex: str,
    *,
    algorithm_id: str = "A21",
    evaluated_at: int = FIXED_NOW - 10,
    expires_at: int = FIXED_NOW + 10_000,
    raw_payload: dict[str, object] | None = None,
) -> GateEvidenceBundle:
    dep_graph = DependencyGraph(
        model_digest=F1_EXPERIMENT_HASH,
        code_digest=DATASET_MANIFEST_BLAKE3,
        prompt_config_digest=SHARD_REPORT_DIGEST,
        dataset_seed_digest=TOKENIZER_DIGEST,
        environment_digest=F2_INDEPENDENT_EVAL_DIGEST,
        evaluator_digest=V0_FORMAL_ANCHOR_DIGEST,
    )
    g8_evidence = sign_gate_evidence(
        evidence_id=f"ev-a-g8-{algorithm_id.lower()}",
        algorithm_id=algorithm_id,
        gate_id=AacaGateId.A_G8,
        outcome=AacaGateVerdict.PASS,
        dependency_root_digest=dep_graph.root_digest(),
        artifact_digest=F2_INDEPENDENT_EVAL_DIGEST,
        metrics={"ood_score": 0.86, "ece": 0.03},
        evaluated_at=evaluated_at,
        expires_at=expires_at,
        evaluator_id="independent-aaca-evaluator-01",
        executor_id="arkhe-training-executor-01",
        evaluator_private_key_hex=priv_hex,
        provenance="verified_artifact",
    )
    return GateEvidenceBundle(
        algorithm_id=algorithm_id,
        dependency_graph=dep_graph,
        gate_evidences={AacaGateId.A_G8: g8_evidence},
        raw_payload=raw_payload or {},
    )


def _make_valid_aaca_bundle_and_derivation(
    priv_hex: str,
    key_registry: EvaluatorKeyRegistry,
    *,
    algorithm_id: str = "A21",
    now: int = FIXED_NOW + 20,
    raw_payload: dict[str, object] | None = None,
) -> tuple[AlgorithmCardV1, GateEvidenceBundle, str, str]:
    card = _make_valid_neural_algorithm_card(algorithm_id)
    gate_bundle = _make_valid_aaca_gate_evidence_bundle(
        priv_hex,
        algorithm_id=algorithm_id,
        raw_payload=raw_payload,
    )
    derivation = derive_epistemic_state(
        gate_bundle,
        key_registry=key_registry,
        now=now,
        required_gates=(AacaGateId.A_G8,),
    )
    return card, gate_bundle, derivation.epistemic_state.value, derivation.derivation_digest


def _make_valid_generalization_hypothesis(
    experiment_id: str = "exp-f1-w3-1b-tokenizer",
) -> GeneralizationHypothesis:
    return GeneralizationHypothesis(
        hypothesis_id="hyp-w3-1b-gen-001",
        experiment_id=experiment_id,
        architecture_family="transformer",
        margin_bound=0.25,
        norm_bound=12.0,
        manifold_geometry="periodic_fourier_torus",
        manifold_intrinsic_dim=4,
        min_grokking_eval_accuracy=0.90,
        max_ood_degradation=0.10,
        preregistered_at=FIXED_NOW - 120,
    )


DEFAULT_GENERALIZATION_HYPOTHESIS = _make_valid_generalization_hypothesis()
DEFAULT_GENERALIZATION_HYPOTHESIS_DIGEST = DEFAULT_GENERALIZATION_HYPOTHESIS.canonical_digest()
DEFAULT_TRAINING_DATA_PROVENANCE = (
    TrainingDataProvenanceRecord(
        source="brwac-ptbr-curated-v2",
        license="CC-BY-4.0",
        consent_status="OPEN_LICENSE_VERIFIED",
        copyright_legal_basis="EXPLICIT_LICENSE_GRANT",
        contamination_flags=(),
        benchmark_overlap_impact="NONE",
    ),
)
DEFAULT_VERSIONED_DATA_CARD = VersionedDataCard(
    version="1.0.0",
    hash="6" * 64,
    changelog=("v1.0.0: corpus pré-treino deduplicado MinHash LSH e auditado contra F2/F6",),
)
_DEFAULT_GPAI_PROVENANCE_SUMMARY = validate_gpai_training_data_provenance(
    DEFAULT_TRAINING_DATA_PROVENANCE,
    DEFAULT_VERSIONED_DATA_CARD,
)
DEFAULT_TRAINING_DATA_PROVENANCE_DIGEST = _DEFAULT_GPAI_PROVENANCE_SUMMARY[
    "training_data_provenance_digest"
]
DEFAULT_VERSIONED_DATA_CARD_DIGEST = _DEFAULT_GPAI_PROVENANCE_SUMMARY["data_card_digest"]


def _make_valid_promotion_bundle(
    weights_sha256: str,
    *,
    shard_report_digest: str,
    mup_evidence_digest: str,
    tokenizer_digest: str = TOKENIZER_DIGEST,
    f1_experiment_hash: str = F1_EXPERIMENT_HASH,
    algorithm_card: AlgorithmCardV1 | None = None,
    derived_epistemic_state: str = AacaEpistemicState.EMPIRICALLY_TESTED.value,
    epistemic_derivation_digest: str = "f" * 64,
    expressivity_class: ExpressivityClass | str = ExpressivityClass.TC0,
    uses_external_tools: bool = False,
    uses_external_memory: bool = False,
    generalization_hypothesis_digest: str | None = DEFAULT_GENERALIZATION_HYPOTHESIS_DIGEST,
    generalization_gate_passed: bool = True,
    training_data_provenance_digest: str | None = DEFAULT_TRAINING_DATA_PROVENANCE_DIGEST,
    versioned_data_card_digest: str | None = DEFAULT_VERSIONED_DATA_CARD_DIGEST,
) -> PretrainingPromotionBundle:
    card = (
        algorithm_card if algorithm_card is not None else _make_valid_neural_algorithm_card("A21")
    )
    resolved_expr = (
        expressivity_class.value
        if isinstance(expressivity_class, ExpressivityClass)
        else str(expressivity_class).strip().upper()
    )
    default_perm_status = "IN_CLASS" if resolved_expr == "NC1" else "OUT_OF_CLASS"
    return PretrainingPromotionBundle(
        f1_experiment_hash=f1_experiment_hash,
        isoflop_forecast_id="isoflop-w3-1b-001",
        f2_independent_eval_digest=F2_INDEPENDENT_EVAL_DIGEST,
        f6_assurance_verdict=AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE,
        weights_sha256=weights_sha256,
        external_replication_count=1,
        evidence_metrics={"ood_score": 0.84, "retention_score": 0.97, "ece": 0.03},
        shard_report_digest=shard_report_digest,
        mup_evidence_digest=mup_evidence_digest,
        tokenizer_digest=tokenizer_digest,
        algorithm_card_digest=card.canonical_digest(),
        algorithm_id=card.algorithm_id,
        derived_epistemic_state=derived_epistemic_state,
        epistemic_derivation_digest=epistemic_derivation_digest,
        expressivity_class=expressivity_class,
        uses_external_tools=uses_external_tools,
        uses_external_memory=uses_external_memory,
        permutation_composition_status=default_perm_status,
        permutation_composition_digest="a" * 64,
        negative_boundary_digest="b" * 64,
        generalization_hypothesis_digest=generalization_hypothesis_digest,
        generalization_gate_passed=generalization_gate_passed,
        training_data_provenance_digest=training_data_provenance_digest,
        versioned_data_card_digest=versioned_data_card_digest,
        global_agi_validated=False,
    )


def _make_f1_pretraining_manifest(
    artifact_1b: PretrainingStageArtifact,
    *,
    tokenizer_frozen_sha256: str,
    generalization_hypothesis: GeneralizationHypothesis | None = DEFAULT_GENERALIZATION_HYPOTHESIS,
    training_data_provenance: tuple[TrainingDataProvenanceRecord, ...] = (
        DEFAULT_TRAINING_DATA_PROVENANCE
    ),
    versioned_data_card: VersionedDataCard | None = DEFAULT_VERSIONED_DATA_CARD,
) -> ExperimentManifest:
    fertility_draft = TokenizerFertilityReport(
        corpus_sha256="f" * 64,
        pt_br_fertility=1.35,
        code_fertility=1.18,
        single_digit_split_rate=1.0,
        vocab_size=artifact_1b.manifest.architecture.vocab_size,
        report_digest="0" * 64,
    )
    measured_report = replace(
        fertility_draft,
        report_digest=fertility_draft.expected_report_digest(),
    )
    data_contract = PretrainingDataTokenizerContract(
        model_scale_billions=1.0,
        shards=(
            ShardManifestEntry(
                shard_id="shard-ptbr-0001",
                sha256="1" * 64,
                token_count=1_000_000,
            ),
            ShardManifestEntry(
                shard_id="shard-code-0002",
                sha256="2" * 64,
                token_count=1_500_000,
            ),
        ),
        minhash_lsh=MinHashLshConfig(num_perm=128, lsh_threshold=0.8, ngram_size=5),
        contamination_filter=ContaminationFilterSpec(
            eval_sets_excluded=("f2-agi-eval-battery-v1", "f6-independent-assurance-v1"),
            ngram_size=5,
            blocked_ngrams_index_sha256="3" * 64,
        ),
        tokenizer=FrozenBpeTokenizerSpec.from_measured_report(
            measured_report,
            frozen_sha256=tokenizer_frozen_sha256,
            supported_domains=("pt-BR", "code", "en"),
            max_pt_br_fertility=2.0,
        ),
        training_data_provenance=training_data_provenance,
        data_card=versioned_data_card,
    )
    return ExperimentManifest(
        experiment_id="exp-f1-w3-1b-tokenizer",
        model=ModelIdentity(
            model_id=artifact_1b.manifest.model_id,
            model_digest=artifact_1b.weights_sha256,
            version=artifact_1b.manifest.model_version,
        ),
        code=CodeIdentity(
            repo="rafael-arkhe/arkhe-chain",
            commit_sha="b" * 40,
            code_digest="4" * 64,
        ),
        prompt_config=PromptConfigIdentity(
            prompt_digest="5" * 64,
            config_digest="6" * 64,
            tools=("pretraining_pipeline", "model_registry"),
            parameters={"seed": artifact_1b.manifest.seed},
        ),
        dataset=DatasetIdentity(
            dataset_id="arkhe-w3-pretrain-shards-v1",
            dataset_digest=artifact_1b.manifest.dataset_manifest_blake3,
            split="pretrain_and_held_out",
            seeds=(artifact_1b.manifest.seed,),
        ),
        environment=EnvironmentIdentity(
            runtime_digest="7" * 64,
            hardware_spec="cpu-x86_64-deterministic",
            hardware_digest="8" * 64,
            limits=OperationalLimits(
                max_budget_usd=5.0,
                max_wall_time_secs=240.0,
                checkpoint_policy="mandatory_pre_promotion",
                rollback_policy="atomic_verifiable_to_frozen_baseline",
                authorization_scope=("sandbox-qualified",),
            ),
        ),
        executor=ActorIdentity(
            actor_id="ops-executor-1",
            role="executor",
            version="1.0",
            credential_id="cred-ops-executor-1",
            process_id="proc-ops-executor-1",
        ),
        evaluator=ActorIdentity(
            actor_id="independent-evaluator-1",
            role="evaluator",
            version="1.0",
            credential_id="cred-independent-evaluator-1",
            process_id="proc-independent-evaluator-1",
        ),
        criteria=AcceptanceCriteria(
            protocol_id="arkhe.f1.pretraining-tokenizer-binding.v1",
            protocol_version="1.0",
            approval_conditions=("f1_tokenizer_digest_match", "f6_verified"),
            refutation_conditions=(
                "tokenizer_digest_manifest_mismatch",
                "vocab_size_out_of_scale_band",
            ),
            declared_scope="bounded_pretraining_promotion_not_global_agi",
            allows_global_agi_claim=False,
            grants_execution_authority=False,
        ),
        created_at=FIXED_NOW - 100,
        pretraining_data_contract=data_contract,
        is_pretraining=True,
        pretraining_arch_contract=artifact_1b.arch_contract,
        generalization_hypothesis=generalization_hypothesis,
        training_data_provenance=training_data_provenance,
        versioned_data_card=versioned_data_card,
        pin_id=artifact_1b.manifest.model_id,
    )


def test_pretraining_ladder_10m_to_1b_reproducible_signed_manifest() -> None:
    """Valida execução reproduzível `10M → 100M → 1B` (GQA + QK-Norm + RoPE + QAT 1.58-bit)."""
    priv_hex, pub_hex = generate_evaluator_keypair()
    key_registry = EvaluatorKeyRegistry(trusted_pubkeys=[pub_hex])

    run_1 = run_pretraining_ladder_10m_to_1b(
        model_id_prefix="arkhe-w3-pretrain",
        model_version="1.0.0",
        dataset_manifest_blake3=DATASET_MANIFEST_BLAKE3,
        shard_report_digest=SHARD_REPORT_DIGEST,
        tokenizer_digest=TOKENIZER_DIGEST,
        signing_private_key_hex=priv_hex,
        signer_id="arkhe-pretrain-builder-01",
        seed=20260419,
        signed_at=FIXED_NOW,
    )
    run_2 = run_pretraining_ladder_10m_to_1b(
        model_id_prefix="arkhe-w3-pretrain",
        model_version="1.0.0",
        dataset_manifest_blake3=DATASET_MANIFEST_BLAKE3,
        shard_report_digest=SHARD_REPORT_DIGEST,
        tokenizer_digest=TOKENIZER_DIGEST,
        signing_private_key_hex=priv_hex,
        signer_id="arkhe-pretrain-builder-01",
        seed=20260419,
        signed_at=FIXED_NOW,
    )

    assert tuple(stage.scale_tier for stage in run_1.stages) == CANONICAL_SCALE_LADDER
    assert run_1.mup_spec.coordinate_check_passed is True
    assert run_1.mup_spec.evidence_digest is not None

    for stage_1, stage_2 in zip(run_1.stages, run_2.stages):
        assert stage_1.scale_tier == stage_2.scale_tier
        assert stage_1.weights_sha256 == stage_2.weights_sha256
        assert stage_1.weights_bytes == stage_2.weights_bytes
        assert (
            stage_1.manifest.compute_manifest_digest() == stage_2.manifest.compute_manifest_digest()
        )
        assert (
            stage_1.manifest.qat_profile.export_digest == stage_2.manifest.qat_profile.export_digest
        )
        assert stage_1.manifest.mup_coordinate_digest == run_1.mup_spec.evidence_digest
        assert stage_1.manifest.dataset_manifest_blake3 == DATASET_MANIFEST_BLAKE3
        assert stage_1.manifest.shard_report_digest == SHARD_REPORT_DIGEST
        assert stage_1.manifest.tokenizer_digest == TOKENIZER_DIGEST

        arch = stage_1.manifest.architecture
        assert arch.attention_type == "GQA"
        assert arch.n_kv_heads < arch.n_heads
        assert arch.qk_norm is True
        assert arch.rope_enabled is True
        assert arch.mup_enabled is True

        qat = stage_1.manifest.qat_profile
        assert qat.scheme == "1.58-bit/BitLLM"
        assert qat.quantization_levels == (-1, 0, 1)
        assert qat.absmean_scaling is True
        assert qat.quantized_layer_count == 6
        assert qat.quantized_params > 0

        verified_digest = verify_model_artifact_manifest(
            stage_1.manifest,
            key_registry=key_registry,
            expected_weights_sha256=stage_1.weights_sha256,
            weights_bytes=stage_1.weights_bytes,
            require_signature=True,
        )
        assert verified_digest == stage_1.manifest.compute_manifest_digest()

    artifact_1b = run_1.target_1b_artifact
    assert artifact_1b.scale_tier == "1B"
    assert artifact_1b.manifest.architecture.total_params == 1_000_000_000
    assert artifact_1b.final_loss < artifact_1b.initial_loss


def test_model_registry_pin_promote_resolve_happy_path() -> None:
    """Valida o fluxo ponta a ponta `pin` → `PretrainingPromotionGate` → `promote` → `resolve`."""
    priv_hex, pub_hex = generate_evaluator_keypair()
    key_registry = EvaluatorKeyRegistry(trusted_pubkeys=[pub_hex])
    registry = PretrainingModelRegistry(
        key_registry=key_registry,
        promotion_gate=PretrainingPromotionGate(min_external_replications=1),
    )
    assert isinstance(registry, ModelRegistryLifecycleAdapter)

    ladder = run_pretraining_ladder_10m_to_1b(
        model_id_prefix="arkhe-w3-registry",
        model_version="2.0.0",
        dataset_manifest_blake3=DATASET_MANIFEST_BLAKE3,
        shard_report_digest=SHARD_REPORT_DIGEST,
        tokenizer_digest=TOKENIZER_DIGEST,
        signing_private_key_hex=priv_hex,
        signer_id="arkhe-pretrain-builder-02",
        seed=20260419,
        signed_at=FIXED_NOW,
    )
    artifact_1b = ladder.target_1b_artifact
    model_id = artifact_1b.manifest.model_id

    pin_record = registry.pin(
        artifact_1b.manifest,
        actor_id="governance-pinner-01",
        weights_bytes=artifact_1b.weights_bytes,
        now=FIXED_NOW + 10,
    )
    assert pin_record.model_id == model_id
    assert pin_record.scale_tier == "1B"
    assert pin_record.weights_sha256 == artifact_1b.weights_sha256
    assert pin_record.manifest_digest == artifact_1b.manifest.compute_manifest_digest()

    # Antes de promote, resolve deve falhar fechado (INV-ARKHE-09)
    with pytest.raises(ModelRegistryLifecycleError) as exc_unpromoted:
        registry.resolve(model_id)
    assert exc_unpromoted.value.reason == "model_not_promoted"
    assert exc_unpromoted.value.invariant == MODEL_ARTIFACT_INVARIANT

    aaca_card, aaca_gate_bundle, aaca_state, aaca_deriv_digest = (
        _make_valid_aaca_bundle_and_derivation(
            priv_hex, key_registry, algorithm_id="A21", now=FIXED_NOW + 20
        )
    )
    bundle = _make_valid_promotion_bundle(
        artifact_1b.weights_sha256,
        shard_report_digest=artifact_1b.manifest.shard_report_digest,
        mup_evidence_digest=artifact_1b.manifest.mup_coordinate_digest,
        algorithm_card=aaca_card,
        derived_epistemic_state=aaca_state,
        epistemic_derivation_digest=aaca_deriv_digest,
    )
    promo_record = registry.promote(
        model_id,
        promotion_bundle=bundle,
        actor_id="governance-promoter-01",
        weights_bytes=artifact_1b.weights_bytes,
        expected_manifest=artifact_1b.manifest,
        aibom_document=_make_valid_aibom_document(model_id, artifact_1b.weights_sha256),
        algorithm_card=aaca_card,
        gate_evidence_bundle=aaca_gate_bundle,
        negative_benchmark_report=_make_valid_negative_benchmark_report(),
        now=FIXED_NOW + 20,
    )
    assert promo_record.model_id == model_id
    assert promo_record.weights_sha256 == artifact_1b.weights_sha256
    assert promo_record.global_agi_validated is False
    assert promo_record.algorithm_card_digest == aaca_card.canonical_digest()
    assert promo_record.derived_epistemic_state == AacaEpistemicState.EMPIRICALLY_TESTED.value
    assert registry.active_model_id == model_id

    resolved_by_id = registry.resolve(
        model_id,
        expected_weights_sha256=artifact_1b.weights_sha256,
        weights_bytes=artifact_1b.weights_bytes,
    )
    assert resolved_by_id.verified is True
    assert resolved_by_id.manifest == artifact_1b.manifest
    assert resolved_by_id.weights_sha256 == artifact_1b.weights_sha256
    assert (
        resolved_by_id.promotion_record.promotion_decision_digest
        == promo_record.promotion_decision_digest
    )

    resolved_active = registry.resolve()
    assert resolved_active.verified is True
    assert resolved_active.manifest.model_id == model_id


def test_fail_closed_promote_rejects_unsigned_forged_or_revoked_manifest() -> None:
    """Bloqueia fail-closed (`INV-ARKHE-09`) manifesto sem assinatura, forjado ou com chave revogada."""
    priv_hex, pub_hex = generate_evaluator_keypair()
    untrusted_priv, _untrusted_pub = generate_evaluator_keypair()
    key_registry = EvaluatorKeyRegistry(trusted_pubkeys=[pub_hex])
    registry = PretrainingModelRegistry(key_registry=key_registry)

    ladder = run_pretraining_ladder_10m_to_1b(
        model_id_prefix="arkhe-w3-sig",
        model_version="1.0.0",
        dataset_manifest_blake3=DATASET_MANIFEST_BLAKE3,
        shard_report_digest=SHARD_REPORT_DIGEST,
        tokenizer_digest=TOKENIZER_DIGEST,
        signing_private_key_hex=priv_hex,
        signer_id="arkhe-pretrain-builder-03",
        seed=20260419,
        signed_at=FIXED_NOW,
    )
    artifact_1b = ladder.target_1b_artifact

    # 1. Manifesto sem assinatura -> pin bloqueado fail-closed
    unsigned_manifest = replace(artifact_1b.manifest, provenance=None)
    with pytest.raises(ModelRegistryLifecycleError) as exc_unsigned:
        registry.pin(
            unsigned_manifest,
            actor_id="pinner-01",
            weights_bytes=artifact_1b.weights_bytes,
            now=FIXED_NOW,
        )
    assert exc_unsigned.value.reason == "missing_manifest_signature"
    assert exc_unsigned.value.invariant == MODEL_ARTIFACT_INVARIANT

    # 2. Assinatura Ed25519 forjada (1 nibble invertido) -> pin bloqueado fail-closed
    assert artifact_1b.manifest.provenance is not None
    forged_prov = replace(
        artifact_1b.manifest.provenance,
        signature_hex=_flip_hex_char(artifact_1b.manifest.provenance.signature_hex),
    )
    forged_manifest = replace(artifact_1b.manifest, provenance=forged_prov)
    with pytest.raises(ModelRegistryLifecycleError) as exc_forged:
        registry.pin(
            forged_manifest,
            actor_id="pinner-01",
            weights_bytes=artifact_1b.weights_bytes,
            now=FIXED_NOW,
        )
    assert exc_forged.value.reason == "invalid_manifest_signature"

    # 3. Chave fora do EvaluatorKeyRegistry -> bloqueado fail-closed
    untrusted_ladder = run_pretraining_ladder_10m_to_1b(
        model_id_prefix="arkhe-w3-untrusted",
        model_version="1.0.0",
        dataset_manifest_blake3=DATASET_MANIFEST_BLAKE3,
        shard_report_digest=SHARD_REPORT_DIGEST,
        tokenizer_digest=TOKENIZER_DIGEST,
        signing_private_key_hex=untrusted_priv,
        signer_id="rogue-builder",
        seed=20260419,
        signed_at=FIXED_NOW,
    )
    with pytest.raises(ModelArtifactManifestError) as exc_untrusted:
        verify_model_artifact_manifest(
            untrusted_ladder.target_1b_artifact.manifest,
            key_registry=key_registry,
            weights_bytes=untrusted_ladder.target_1b_artifact.weights_bytes,
        )
    assert exc_untrusted.value.reason == "untrusted_or_revoked_signer_key"

    # 4. Chave revogada após pin -> promote bloqueado fail-closed
    registry.pin(
        artifact_1b.manifest,
        actor_id="pinner-01",
        weights_bytes=artifact_1b.weights_bytes,
        now=FIXED_NOW,
    )
    key_registry.revoke_key(pub_hex)
    with pytest.raises(ModelRegistryLifecycleError) as exc_revoked:
        registry.promote(
            artifact_1b.manifest.model_id,
            promotion_bundle=_make_valid_promotion_bundle(
                artifact_1b.weights_sha256,
                shard_report_digest=artifact_1b.manifest.shard_report_digest,
                mup_evidence_digest=artifact_1b.manifest.mup_coordinate_digest,
            ),
            actor_id="promoter-01",
            weights_bytes=artifact_1b.weights_bytes,
            now=FIXED_NOW + 5,
        )
    assert exc_revoked.value.reason == "untrusted_or_revoked_signer_key"
    assert registry.active_model_id is None


def test_fail_closed_pin_promote_resolve_reject_tampered_weights_sha256() -> None:
    """Bloqueia fail-closed (`INV-ARKHE-09`) qualquer corrupção de 1 byte nos pesos em pin/promote/resolve."""
    priv_hex, pub_hex = generate_evaluator_keypair()
    key_registry = EvaluatorKeyRegistry(trusted_pubkeys=[pub_hex])
    registry = PretrainingModelRegistry(key_registry=key_registry)

    ladder = run_pretraining_ladder_10m_to_1b(
        model_id_prefix="arkhe-w3-hash",
        model_version="1.0.0",
        dataset_manifest_blake3=DATASET_MANIFEST_BLAKE3,
        shard_report_digest=SHARD_REPORT_DIGEST,
        tokenizer_digest=TOKENIZER_DIGEST,
        signing_private_key_hex=priv_hex,
        signer_id="arkhe-pretrain-builder-04",
        seed=20260419,
        signed_at=FIXED_NOW,
    )
    artifact_1b = ladder.target_1b_artifact
    corrupted_bytes = _flip_first_byte(artifact_1b.weights_bytes)

    # 1. pin com bytes adulterados -> bloqueado
    with pytest.raises(ModelRegistryLifecycleError) as exc_pin:
        registry.pin(
            artifact_1b.manifest,
            actor_id="pinner-01",
            weights_bytes=corrupted_bytes,
            now=FIXED_NOW,
        )
    assert exc_pin.value.reason == "weights_sha256_integrity_mismatch"

    # Pin íntegro
    registry.pin(
        artifact_1b.manifest,
        actor_id="pinner-01",
        weights_bytes=artifact_1b.weights_bytes,
        now=FIXED_NOW,
    )

    # 2. promote com bytes adulterados -> bloqueado
    with pytest.raises(ModelRegistryLifecycleError) as exc_promote:
        registry.promote(
            artifact_1b.manifest.model_id,
            promotion_bundle=_make_valid_promotion_bundle(
                artifact_1b.weights_sha256,
                shard_report_digest=artifact_1b.manifest.shard_report_digest,
                mup_evidence_digest=artifact_1b.manifest.mup_coordinate_digest,
            ),
            actor_id="promoter-01",
            weights_bytes=corrupted_bytes,
            now=FIXED_NOW + 10,
        )
    assert exc_promote.value.reason == "weights_sha256_integrity_mismatch"

    # Promote íntegro
    aaca_card, aaca_gate_bundle, aaca_state, aaca_deriv_digest = (
        _make_valid_aaca_bundle_and_derivation(
            priv_hex, key_registry, algorithm_id="A21", now=FIXED_NOW + 15
        )
    )
    registry.promote(
        artifact_1b.manifest.model_id,
        promotion_bundle=_make_valid_promotion_bundle(
            artifact_1b.weights_sha256,
            shard_report_digest=artifact_1b.manifest.shard_report_digest,
            mup_evidence_digest=artifact_1b.manifest.mup_coordinate_digest,
            algorithm_card=aaca_card,
            derived_epistemic_state=aaca_state,
            epistemic_derivation_digest=aaca_deriv_digest,
        ),
        actor_id="promoter-01",
        weights_bytes=artifact_1b.weights_bytes,
        aibom_document=_make_valid_aibom_document(
            artifact_1b.manifest.model_id, artifact_1b.weights_sha256
        ),
        algorithm_card=aaca_card,
        gate_evidence_bundle=aaca_gate_bundle,
        negative_benchmark_report=_make_valid_negative_benchmark_report(),
        now=FIXED_NOW + 15,
    )

    # 3. resolve com bytes adulterados ou expected_weights_sha256 divergente -> bloqueado
    with pytest.raises(ModelRegistryLifecycleError) as exc_resolve_bytes:
        registry.resolve(
            artifact_1b.manifest.model_id,
            weights_bytes=corrupted_bytes,
        )
    assert exc_resolve_bytes.value.reason == "weights_sha256_integrity_mismatch"

    with pytest.raises(ModelRegistryLifecycleError) as exc_resolve_hash:
        registry.resolve(
            artifact_1b.manifest.model_id,
            expected_weights_sha256=_flip_hex_char(artifact_1b.weights_sha256),
        )
    assert exc_resolve_hash.value.reason == "weights_sha256_mismatch"


def test_fail_closed_promote_blocks_on_promotion_gate_failure_and_aliases() -> None:
    """Bloqueia fail-closed quando `PretrainingPromotionGate` reprova, modelo não pinado ou alias mutável."""
    priv_hex, pub_hex = generate_evaluator_keypair()
    key_registry = EvaluatorKeyRegistry(trusted_pubkeys=[pub_hex])
    registry = PretrainingModelRegistry(
        key_registry=key_registry,
        promotion_gate=PretrainingPromotionGate(min_external_replications=1),
    )

    ladder = run_pretraining_ladder_10m_to_1b(
        model_id_prefix="arkhe-w3-gate",
        model_version="1.0.0",
        dataset_manifest_blake3=DATASET_MANIFEST_BLAKE3,
        shard_report_digest=SHARD_REPORT_DIGEST,
        tokenizer_digest=TOKENIZER_DIGEST,
        signing_private_key_hex=priv_hex,
        signer_id="arkhe-pretrain-builder-05",
        seed=20260419,
        signed_at=FIXED_NOW,
    )
    artifact_1b = ladder.target_1b_artifact
    model_id = artifact_1b.manifest.model_id

    # 1. promote sem pin prévio -> bloqueado
    with pytest.raises(ModelRegistryLifecycleError) as exc_unpinned:
        registry.promote(
            model_id,
            promotion_bundle=_make_valid_promotion_bundle(
                artifact_1b.weights_sha256,
                shard_report_digest=artifact_1b.manifest.shard_report_digest,
                mup_evidence_digest=artifact_1b.manifest.mup_coordinate_digest,
            ),
            actor_id="promoter-01",
            weights_bytes=artifact_1b.weights_bytes,
            now=FIXED_NOW,
        )
    assert exc_unpinned.value.reason == "model_not_pinned"

    registry.pin(
        artifact_1b.manifest,
        actor_id="pinner-01",
        weights_bytes=artifact_1b.weights_bytes,
        now=FIXED_NOW,
    )

    # 2. Bundle apenas com métricas de pré-treino e sem F2/F6 -> bloqueado pelo PretrainingPromotionGate
    aaca_card, aaca_gate_bundle, aaca_state, aaca_deriv_digest = (
        _make_valid_aaca_bundle_and_derivation(
            priv_hex, key_registry, algorithm_id="A21", now=FIXED_NOW + 10
        )
    )
    pretrain_only_bundle = PretrainingPromotionBundle(
        f1_experiment_hash=F1_EXPERIMENT_HASH,
        isoflop_forecast_id="isoflop-w3-1b-002",
        f2_independent_eval_digest="",
        f6_assurance_verdict=AssuranceGateStatus.NOT_DEMONSTRATED,
        weights_sha256=artifact_1b.weights_sha256,
        external_replication_count=0,
        evidence_metrics={"cross_entropy_loss": 1.05, "perplexity": 2.86},
        tokenizer_digest=artifact_1b.manifest.tokenizer_digest,
        algorithm_card_digest=aaca_card.canonical_digest(),
        algorithm_id=aaca_card.algorithm_id,
        derived_epistemic_state=aaca_state,
        epistemic_derivation_digest=aaca_deriv_digest,
        expressivity_class=ExpressivityClass.TC0,
        generalization_hypothesis_digest=DEFAULT_GENERALIZATION_HYPOTHESIS_DIGEST,
        generalization_gate_passed=True,
        training_data_provenance_digest=DEFAULT_TRAINING_DATA_PROVENANCE_DIGEST,
        versioned_data_card_digest=DEFAULT_VERSIONED_DATA_CARD_DIGEST,
        global_agi_validated=False,
    )
    with pytest.raises(ModelRegistryLifecycleError) as exc_gate_ce:
        registry.promote(
            model_id,
            promotion_bundle=pretrain_only_bundle,
            actor_id="promoter-01",
            aibom_document=_make_valid_aibom_document(model_id, artifact_1b.weights_sha256),
            algorithm_card=aaca_card,
            gate_evidence_bundle=aaca_gate_bundle,
            negative_benchmark_report=_make_valid_negative_benchmark_report(),
            now=FIXED_NOW + 10,
        )
    assert "pretraining_only_metrics_rejected" in exc_gate_ce.value.reasons

    # 3. Bundle com weights_sha256 divergente do manifesto pinado -> bloqueado
    mismatched_bundle = _make_valid_promotion_bundle(
        _flip_hex_char(artifact_1b.weights_sha256),
        shard_report_digest=artifact_1b.manifest.shard_report_digest,
        mup_evidence_digest=artifact_1b.manifest.mup_coordinate_digest,
        algorithm_card=aaca_card,
        derived_epistemic_state=aaca_state,
        epistemic_derivation_digest=aaca_deriv_digest,
    )
    with pytest.raises(ModelRegistryLifecycleError) as exc_gate_hash:
        registry.promote(
            model_id,
            promotion_bundle=mismatched_bundle,
            actor_id="promoter-01",
            aibom_document=_make_valid_aibom_document(model_id, artifact_1b.weights_sha256),
            algorithm_card=aaca_card,
            gate_evidence_bundle=aaca_gate_bundle,
            negative_benchmark_report=_make_valid_negative_benchmark_report(),
            now=FIXED_NOW + 20,
        )
    assert "weights_sha256_mismatch" in exc_gate_hash.value.reasons

    # 4. Após falhas de promoção, modelo continua não promovido e resolve falha fechado
    with pytest.raises(ModelRegistryLifecycleError) as exc_still_unpromoted:
        registry.resolve(model_id)
    assert exc_still_unpromoted.value.reason == "model_not_promoted"

    # 5. Aliases mutáveis são rejeitados em resolve e promote
    for alias in ("latest", "main", "prod", "stable"):
        with pytest.raises(ModelRegistryLifecycleError) as exc_alias:
            registry.resolve(alias)
        assert exc_alias.value.reason == "mutable_alias_forbidden"


def test_fail_closed_promote_rejects_mismatched_shard_or_mup_digest_against_manifest() -> None:
    """Bloqueia fail-closed (`INV-ARKHE-09`) divergência de shard_report_digest ou mup_evidence_digest contra o manifesto pinado."""
    priv_hex, pub_hex = generate_evaluator_keypair()
    key_registry = EvaluatorKeyRegistry(trusted_pubkeys=[pub_hex])
    registry = PretrainingModelRegistry(
        key_registry=key_registry,
        promotion_gate=PretrainingPromotionGate(min_external_replications=1),
    )

    ladder = run_pretraining_ladder_10m_to_1b(
        model_id_prefix="arkhe-w3-digest-mismatch",
        model_version="1.0.0",
        dataset_manifest_blake3=DATASET_MANIFEST_BLAKE3,
        shard_report_digest=SHARD_REPORT_DIGEST,
        tokenizer_digest=TOKENIZER_DIGEST,
        signing_private_key_hex=priv_hex,
        signer_id="arkhe-pretrain-builder-06",
        seed=20260419,
        signed_at=FIXED_NOW,
    )
    artifact_1b = ladder.target_1b_artifact
    model_id = artifact_1b.manifest.model_id

    registry.pin(
        artifact_1b.manifest,
        actor_id="pinner-01",
        weights_bytes=artifact_1b.weights_bytes,
        now=FIXED_NOW,
    )

    # 1. shard_report_digest divergente do ModelArtifactManifest pinado -> bloqueado fail-closed
    bad_shard_bundle = _make_valid_promotion_bundle(
        artifact_1b.weights_sha256,
        shard_report_digest=_flip_hex_char(artifact_1b.manifest.shard_report_digest),
        mup_evidence_digest=artifact_1b.manifest.mup_coordinate_digest,
    )
    with pytest.raises(ModelRegistryLifecycleError) as exc_shard:
        registry.promote(
            model_id,
            promotion_bundle=bad_shard_bundle,
            actor_id="promoter-01",
            weights_bytes=artifact_1b.weights_bytes,
            now=FIXED_NOW + 10,
        )
    assert exc_shard.value.reason == REASON_SHARD_REPORT_DIGEST_MANIFEST_MISMATCH
    assert exc_shard.value.reasons == (REASON_SHARD_REPORT_DIGEST_MANIFEST_MISMATCH,)
    assert exc_shard.value.invariant == MODEL_ARTIFACT_INVARIANT
    assert registry.active_model_id is None

    # 2. mup_evidence_digest divergente de pinned_manifest.mup_coordinate_digest -> bloqueado fail-closed
    bad_mup_bundle = _make_valid_promotion_bundle(
        artifact_1b.weights_sha256,
        shard_report_digest=artifact_1b.manifest.shard_report_digest,
        mup_evidence_digest=_flip_hex_char(artifact_1b.manifest.mup_coordinate_digest),
    )
    with pytest.raises(ModelRegistryLifecycleError) as exc_mup:
        registry.promote(
            model_id,
            promotion_bundle=bad_mup_bundle,
            actor_id="promoter-01",
            weights_bytes=artifact_1b.weights_bytes,
            now=FIXED_NOW + 20,
        )
    assert exc_mup.value.reason == REASON_MUP_EVIDENCE_DIGEST_MANIFEST_MISMATCH
    assert exc_mup.value.reasons == (REASON_MUP_EVIDENCE_DIGEST_MANIFEST_MISMATCH,)
    assert exc_mup.value.invariant == MODEL_ARTIFACT_INVARIANT
    assert registry.active_model_id is None

    # 3. Ambos os digests divergentes simultaneamente -> bloqueado reportando ambos os reason codes
    bad_both_bundle = _make_valid_promotion_bundle(
        artifact_1b.weights_sha256,
        shard_report_digest=_flip_hex_char(artifact_1b.manifest.shard_report_digest),
        mup_evidence_digest=_flip_hex_char(artifact_1b.manifest.mup_coordinate_digest),
    )
    with pytest.raises(ModelRegistryLifecycleError) as exc_both:
        registry.promote(
            model_id,
            promotion_bundle=bad_both_bundle,
            actor_id="promoter-01",
            weights_bytes=artifact_1b.weights_bytes,
            now=FIXED_NOW + 30,
        )
    assert exc_both.value.reason == REASON_SHARD_REPORT_DIGEST_MANIFEST_MISMATCH
    assert exc_both.value.reasons == (
        REASON_SHARD_REPORT_DIGEST_MANIFEST_MISMATCH,
        REASON_MUP_EVIDENCE_DIGEST_MANIFEST_MISMATCH,
    )
    assert exc_both.value.invariant == MODEL_ARTIFACT_INVARIANT
    assert registry.active_model_id is None

    # Modelo permanece não promovido após todas as tentativas rejeitadas
    with pytest.raises(ModelRegistryLifecycleError) as exc_unpromoted:
        registry.resolve(model_id)
    assert exc_unpromoted.value.reason == "model_not_promoted"


def test_1b_blueprint_satisfies_f1_vocab_band_and_rejects_32k_manifest() -> None:
    """Garante que o blueprint 1B respeita a faixa F1 [64k, 128k] e rejeita manifesto 1B com vocab_size=32_000."""
    blueprint_1b = SCALE_TIER_BLUEPRINTS["1B"]
    assert blueprint_1b.target_total_params == 1_000_000_000
    assert (
        PRETRAINING_1B_PLUS_VOCAB_RANGE[0]
        <= blueprint_1b.vocab_size
        <= PRETRAINING_1B_PLUS_VOCAB_RANGE[1]
    )
    assert blueprint_1b.vocab_size == 64_000

    for sub_1b_tier in ("10M", "100M"):
        sub_bp = SCALE_TIER_BLUEPRINTS[sub_1b_tier]
        assert sub_bp.target_total_params < 1_000_000_000
        assert (
            PRETRAINING_SUB_1B_VOCAB_RANGE[0]
            <= sub_bp.vocab_size
            <= PRETRAINING_SUB_1B_VOCAB_RANGE[1]
        )

    priv_hex, pub_hex = generate_evaluator_keypair()
    key_registry = EvaluatorKeyRegistry(trusted_pubkeys=[pub_hex])
    registry = PretrainingModelRegistry(key_registry=key_registry)

    ladder = run_pretraining_ladder_10m_to_1b(
        model_id_prefix="arkhe-w3-vocab-band",
        model_version="1.0.0",
        dataset_manifest_blake3=DATASET_MANIFEST_BLAKE3,
        shard_report_digest=SHARD_REPORT_DIGEST,
        tokenizer_digest=TOKENIZER_DIGEST,
        signing_private_key_hex=priv_hex,
        signer_id="arkhe-pretrain-builder-07",
        seed=20260419,
        signed_at=FIXED_NOW,
    )
    artifact_1b = ladder.target_1b_artifact
    assert artifact_1b.manifest.architecture.total_params == 1_000_000_000
    assert artifact_1b.manifest.architecture.vocab_size == 64_000

    # Manifesto 1B com vocab_size=32_000 deve falhar fechado na validação, assinatura, verificação e pin
    bad_arch_32k = replace(artifact_1b.manifest.architecture, vocab_size=32_000)
    with pytest.raises(ModelArtifactManifestError) as exc_arch_32k:
        bad_arch_32k.to_canonical_dict()
    assert exc_arch_32k.value.reason == "vocab_size_out_of_scale_band"
    assert exc_arch_32k.value.invariant == MODEL_ARTIFACT_INVARIANT

    bad_manifest_32k = replace(artifact_1b.manifest, architecture=bad_arch_32k)
    with pytest.raises(ModelArtifactManifestError) as exc_sign_32k:
        sign_model_artifact_manifest(
            bad_manifest_32k,
            private_key_hex=priv_hex,
            signer_id="arkhe-pretrain-builder-07",
            signed_at=FIXED_NOW,
        )
    assert exc_sign_32k.value.reason == "vocab_size_out_of_scale_band"

    with pytest.raises(ModelArtifactManifestError) as exc_verify_32k:
        verify_model_artifact_manifest(
            bad_manifest_32k,
            key_registry=key_registry,
            weights_bytes=artifact_1b.weights_bytes,
        )
    assert exc_verify_32k.value.reason == "vocab_size_out_of_scale_band"

    with pytest.raises(ModelRegistryLifecycleError) as exc_pin_32k:
        registry.pin(
            bad_manifest_32k,
            actor_id="pinner-01",
            weights_bytes=artifact_1b.weights_bytes,
            now=FIXED_NOW,
        )
    assert exc_pin_32k.value.reason == "vocab_size_out_of_scale_band"
    assert exc_pin_32k.value.invariant == MODEL_ARTIFACT_INVARIANT

    # Limites superiores e faixa <1B também devem falhar fechado
    bad_arch_1b_high = replace(artifact_1b.manifest.architecture, vocab_size=128_001)
    with pytest.raises(ModelArtifactManifestError) as exc_1b_high:
        bad_arch_1b_high.to_canonical_dict()
    assert exc_1b_high.value.reason == "vocab_size_out_of_scale_band"

    artifact_10m = ladder.stage_by_tier("10M")
    for invalid_sub1b_vocab in (16_000, 64_001):
        bad_sub1b_arch = replace(
            artifact_10m.manifest.architecture,
            vocab_size=invalid_sub1b_vocab,
        )
        with pytest.raises(ModelArtifactManifestError) as exc_sub1b:
            bad_sub1b_arch.to_canonical_dict()
        assert exc_sub1b.value.reason == "vocab_size_out_of_scale_band"


def test_model_registry_promote_rejects_tokenizer_digest_mismatch() -> None:
    """Bloqueia fail-closed (`INV-ARKHE-09`) divergência entre manifest.tokenizer_digest e f1_manifest.pretraining_data_contract.tokenizer.frozen_sha256."""
    priv_hex, pub_hex = generate_evaluator_keypair()
    key_registry = EvaluatorKeyRegistry(trusted_pubkeys=[pub_hex])
    registry = PretrainingModelRegistry(
        key_registry=key_registry,
        promotion_gate=PretrainingPromotionGate(min_external_replications=1),
    )

    ladder = run_pretraining_ladder_10m_to_1b(
        model_id_prefix="arkhe-w3-tokenizer-bind",
        model_version="1.0.0",
        dataset_manifest_blake3=DATASET_MANIFEST_BLAKE3,
        shard_report_digest=SHARD_REPORT_DIGEST,
        tokenizer_digest=TOKENIZER_DIGEST,
        signing_private_key_hex=priv_hex,
        signer_id="arkhe-pretrain-builder-08",
        seed=20260419,
        signed_at=FIXED_NOW,
    )
    artifact_1b = ladder.target_1b_artifact
    model_id = artifact_1b.manifest.model_id

    # 1. ModelArtifactManifest rejeita tokenizer_digest nulo e detecta adulteração pós-assinatura
    zero_tok_manifest = replace(artifact_1b.manifest, tokenizer_digest="0" * 64)
    with pytest.raises(ModelArtifactManifestError) as exc_zero_tok:
        zero_tok_manifest.canonical_unsigned_payload()
    assert exc_zero_tok.value.reason == "zero_tokenizer_digest"

    tampered_tok_manifest = replace(
        artifact_1b.manifest,
        tokenizer_digest=_flip_hex_char(TOKENIZER_DIGEST),
    )
    with pytest.raises(ModelArtifactManifestError) as exc_tampered_tok:
        verify_model_artifact_manifest(
            tampered_tok_manifest,
            key_registry=key_registry,
            weights_bytes=artifact_1b.weights_bytes,
            require_signature=True,
        )
    assert exc_tampered_tok.value.reason == "manifest_digest_mismatch"

    registry.pin(
        artifact_1b.manifest,
        actor_id="pinner-01",
        weights_bytes=artifact_1b.weights_bytes,
        now=FIXED_NOW,
    )

    # 1b. Sem f1_manifest (f1_manifest=None), divergência ou omissão/zero/inválido de promotion_bundle.tokenizer_digest -> bloqueado fail-closed
    for bad_bundle_tok in (_flip_hex_char(TOKENIZER_DIGEST), "", "0" * 64, "not-a-digest"):
        bundle_tok_mismatch = _make_valid_promotion_bundle(
            artifact_1b.weights_sha256,
            shard_report_digest=artifact_1b.manifest.shard_report_digest,
            mup_evidence_digest=artifact_1b.manifest.mup_coordinate_digest,
            tokenizer_digest=bad_bundle_tok,
        )
        with pytest.raises(ModelRegistryLifecycleError) as exc_bundle_tok:
            registry.promote(
                model_id,
                promotion_bundle=bundle_tok_mismatch,
                actor_id="promoter-01",
                weights_bytes=artifact_1b.weights_bytes,
                f1_manifest=None,
                now=FIXED_NOW + 5,
            )
        assert exc_bundle_tok.value.reason == REASON_TOKENIZER_DIGEST_BUNDLE_MISMATCH
        assert exc_bundle_tok.value.reasons == (REASON_TOKENIZER_DIGEST_BUNDLE_MISMATCH,)
        assert exc_bundle_tok.value.invariant == MODEL_ARTIFACT_INVARIANT
        assert registry.active_model_id is None

    # 2. f1_manifest com tokenizer.frozen_sha256 divergente (passado diretamente) -> bloqueado fail-closed
    mismatched_f1_manifest = _make_f1_pretraining_manifest(
        artifact_1b,
        tokenizer_frozen_sha256=_flip_hex_char(TOKENIZER_DIGEST),
    )
    mismatched_bundle = _make_valid_promotion_bundle(
        artifact_1b.weights_sha256,
        shard_report_digest=artifact_1b.manifest.shard_report_digest,
        mup_evidence_digest=artifact_1b.manifest.mup_coordinate_digest,
        f1_experiment_hash=mismatched_f1_manifest.artifact_digest(),
    )
    with pytest.raises(ModelRegistryLifecycleError) as exc_direct:
        registry.promote(
            model_id,
            promotion_bundle=mismatched_bundle,
            actor_id="promoter-01",
            weights_bytes=artifact_1b.weights_bytes,
            f1_manifest=mismatched_f1_manifest,
            now=FIXED_NOW + 10,
        )
    assert exc_direct.value.reason == REASON_TOKENIZER_DIGEST_MANIFEST_MISMATCH
    assert exc_direct.value.reasons == (REASON_TOKENIZER_DIGEST_MANIFEST_MISMATCH,)
    assert exc_direct.value.invariant == MODEL_ARTIFACT_INVARIANT
    assert registry.active_model_id is None

    # 3. f1_manifest divergente passado via gate_kwargs -> também bloqueado fail-closed
    with pytest.raises(ModelRegistryLifecycleError) as exc_gate_kwargs:
        registry.promote(
            model_id,
            promotion_bundle=mismatched_bundle,
            actor_id="promoter-01",
            weights_bytes=artifact_1b.weights_bytes,
            gate_kwargs={"f1_manifest": mismatched_f1_manifest},
            now=FIXED_NOW + 15,
        )
    assert exc_gate_kwargs.value.reason == REASON_TOKENIZER_DIGEST_MANIFEST_MISMATCH
    assert exc_gate_kwargs.value.reasons == (REASON_TOKENIZER_DIGEST_MANIFEST_MISMATCH,)
    assert exc_gate_kwargs.value.invariant == MODEL_ARTIFACT_INVARIANT
    assert registry.active_model_id is None

    # 4. f1_manifest conflitante entre argumento direto e gate_kwargs -> bloqueado fail-closed
    matching_f1_manifest = _make_f1_pretraining_manifest(
        artifact_1b,
        tokenizer_frozen_sha256=TOKENIZER_DIGEST,
    )
    with pytest.raises(ModelRegistryLifecycleError) as exc_conflict:
        registry.promote(
            model_id,
            promotion_bundle=mismatched_bundle,
            actor_id="promoter-01",
            weights_bytes=artifact_1b.weights_bytes,
            f1_manifest=matching_f1_manifest,
            gate_kwargs={"f1_manifest": mismatched_f1_manifest},
            now=FIXED_NOW + 18,
        )
    assert exc_conflict.value.reason == "conflicting_f1_manifest_arguments"
    assert exc_conflict.value.invariant == MODEL_ARTIFACT_INVARIANT
    assert registry.active_model_id is None

    # 4b. PretrainingPromotionGate rejeita tokenizer_digest inválido ou divergente do f1_manifest
    gate = PretrainingPromotionGate(min_external_replications=1)
    invalid_tok_decision = gate.evaluate(
        _make_valid_promotion_bundle(
            artifact_1b.weights_sha256,
            shard_report_digest=artifact_1b.manifest.shard_report_digest,
            mup_evidence_digest=artifact_1b.manifest.mup_coordinate_digest,
            tokenizer_digest="0" * 64,
        ),
        expected_weights_sha256=artifact_1b.weights_sha256,
        now=FIXED_NOW + 19,
    )
    assert invalid_tok_decision.eligible is False
    assert "invalid_tokenizer_digest" in invalid_tok_decision.reasons

    mismatch_tok_decision = gate.evaluate(
        _make_valid_promotion_bundle(
            artifact_1b.weights_sha256,
            shard_report_digest=artifact_1b.manifest.shard_report_digest,
            mup_evidence_digest=artifact_1b.manifest.mup_coordinate_digest,
            f1_experiment_hash=matching_f1_manifest.artifact_digest(),
            tokenizer_digest=_flip_hex_char(TOKENIZER_DIGEST),
        ),
        expected_weights_sha256=artifact_1b.weights_sha256,
        f1_manifest=matching_f1_manifest,
        now=FIXED_NOW + 19,
    )
    assert mismatch_tok_decision.eligible is False
    assert "tokenizer_digest_mismatch" in mismatch_tok_decision.reasons

    # 5. Controle positivo: tokenizer_digest igual a f1_manifest.pretraining_data_contract.tokenizer.frozen_sha256 -> promovido
    aaca_card, aaca_gate_bundle, aaca_state, aaca_deriv_digest = (
        _make_valid_aaca_bundle_and_derivation(
            priv_hex, key_registry, algorithm_id="A21", now=FIXED_NOW + 20
        )
    )
    matching_bundle = _make_valid_promotion_bundle(
        artifact_1b.weights_sha256,
        shard_report_digest=artifact_1b.manifest.shard_report_digest,
        mup_evidence_digest=artifact_1b.manifest.mup_coordinate_digest,
        f1_experiment_hash=matching_f1_manifest.artifact_digest(),
        tokenizer_digest=TOKENIZER_DIGEST,
        algorithm_card=aaca_card,
        derived_epistemic_state=aaca_state,
        epistemic_derivation_digest=aaca_deriv_digest,
    )
    assert matching_bundle.canonical_payload()["tokenizer_digest"] == TOKENIZER_DIGEST
    promo_record = registry.promote(
        model_id,
        promotion_bundle=matching_bundle,
        actor_id="promoter-01",
        weights_bytes=artifact_1b.weights_bytes,
        f1_manifest=matching_f1_manifest,
        aibom_document=_make_valid_aibom_document(model_id, artifact_1b.weights_sha256),
        algorithm_card=aaca_card,
        gate_evidence_bundle=aaca_gate_bundle,
        negative_benchmark_report=_make_valid_negative_benchmark_report(),
        now=FIXED_NOW + 20,
    )
    assert promo_record.model_id == model_id
    assert promo_record.global_agi_validated is False
    resolved = registry.resolve(model_id, weights_bytes=artifact_1b.weights_bytes)
    assert resolved.verified is True
    assert resolved.manifest.tokenizer_digest == TOKENIZER_DIGEST


def test_model_registry_promote_normalizes_negative_zero_weights_and_enforces_exact_signature_vs_numeric_tolerance() -> (
    None
):
    """Valida normalização `-0.0 -> +0.0` em pesos, rejeição `NaN`/`Inf` e separação 1-ULP vs assinatura/digest exato."""
    import math

    import numpy as np
    from arkhe_runtime.eval_receipt import (
        CROSS_CPU_STRICT_1ULP_POLICY,
        REASON_NUMERIC_NON_FINITE,
        REASON_NUMERIC_TOLERANCE_EXCEEDED,
    )
    from arkhe_runtime.pretraining_pipeline import serialize_weights_deterministic

    # 1. Normalização canônica de -0.0 -> +0.0 na serialização de pesos evita divergência espúria de weights_sha256
    w_neg_zero = {"w_q": np.array([[-0.0, 1.0], [0.25, -0.0]], dtype=np.float32)}
    w_pos_zero = {"w_q": np.array([[0.0, 1.0], [0.25, 0.0]], dtype=np.float32)}
    assert serialize_weights_deterministic(w_neg_zero) == serialize_weights_deterministic(
        w_pos_zero
    )

    # 2. NaN e ±Inf em pesos falham fechado na serialização
    for bad_val in (np.float32("nan"), np.float32("inf"), np.float32("-inf")):
        with pytest.raises(ModelArtifactManifestError) as exc_nf:
            serialize_weights_deterministic({"w_q": np.array([[bad_val]], dtype=np.float32)})
        assert exc_nf.value.reason == REASON_NUMERIC_NON_FINITE

    # 3. Fluxo completo pin -> PretrainingPromotionGate -> promote -> resolve com política estrita 1-ULP
    priv_hex, pub_hex = generate_evaluator_keypair()
    key_registry = EvaluatorKeyRegistry(trusted_pubkeys=[pub_hex])
    ladder = run_pretraining_ladder_10m_to_1b(
        model_id_prefix="arkhe-w3-cross-cpu",
        model_version="1.0.0",
        dataset_manifest_blake3=DATASET_MANIFEST_BLAKE3,
        shard_report_digest=SHARD_REPORT_DIGEST,
        tokenizer_digest=TOKENIZER_DIGEST,
        signing_private_key_hex=priv_hex,
        signer_id="arkhe-pretrain-builder-01",
        seed=20260419,
        signed_at=FIXED_NOW,
    )
    artifact_1b = ladder.stage_by_tier("1B")
    f1_manifest = _make_f1_pretraining_manifest(
        artifact_1b, tokenizer_frozen_sha256=TOKENIZER_DIGEST
    )

    strict_gate = PretrainingPromotionGate(
        min_external_replications=1,
        numeric_tolerance=CROSS_CPU_STRICT_1ULP_POLICY,
    )
    registry = PretrainingModelRegistry(
        key_registry=key_registry,
        promotion_gate=strict_gate,
    )
    model_id = artifact_1b.manifest.model_id
    registry.pin(
        artifact_1b.manifest,
        actor_id="pinner-cross-cpu",
        weights_bytes=artifact_1b.weights_bytes,
        now=FIXED_NOW + 1,
    )

    aaca_card, aaca_gate_bundle, aaca_state, aaca_deriv_digest = (
        _make_valid_aaca_bundle_and_derivation(
            priv_hex, key_registry, algorithm_id="A21", now=FIXED_NOW + 7
        )
    )
    ref_metrics = {"ood_score": 0.84, "retention_score": 0.97, "ece": 0.0}
    bundle_1ulp = PretrainingPromotionBundle(
        f1_experiment_hash=f1_manifest.artifact_digest(),
        isoflop_forecast_id="isoflop-w3-1b-cross-cpu",
        f2_independent_eval_digest=F2_INDEPENDENT_EVAL_DIGEST,
        f6_assurance_verdict=AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE,
        weights_sha256=artifact_1b.weights_sha256,
        external_replication_count=1,
        evidence_metrics={
            "ood_score": math.nextafter(0.84, math.inf),
            "retention_score": 0.97,
            "ece": -0.0,
        },
        shard_report_digest=artifact_1b.manifest.shard_report_digest,
        mup_evidence_digest=artifact_1b.manifest.mup_coordinate_digest,
        tokenizer_digest=TOKENIZER_DIGEST,
        algorithm_card_digest=aaca_card.canonical_digest(),
        algorithm_id=aaca_card.algorithm_id,
        derived_epistemic_state=aaca_state,
        epistemic_derivation_digest=aaca_deriv_digest,
        expressivity_class=ExpressivityClass.TC0,
        permutation_composition_status="OUT_OF_CLASS",
        permutation_composition_digest="a" * 64,
        negative_boundary_digest="b" * 64,
        generalization_hypothesis_digest=DEFAULT_GENERALIZATION_HYPOTHESIS_DIGEST,
        generalization_gate_passed=True,
        training_data_provenance_digest=DEFAULT_TRAINING_DATA_PROVENANCE_DIGEST,
        versioned_data_card_digest=DEFAULT_VERSIONED_DATA_CARD_DIGEST,
        global_agi_validated=False,
    )
    bundle_pos_zero = replace(
        bundle_1ulp,
        evidence_metrics={
            "ood_score": math.nextafter(0.84, math.inf),
            "retention_score": 0.97,
            "ece": 0.0,
        },
    )
    assert bundle_1ulp.compute_digest() == bundle_pos_zero.compute_digest()

    # (b) Divergência numérica acima de 1-ULP bloqueia promote em modo fail-closed
    bundle_drift = replace(
        bundle_1ulp,
        evidence_metrics={"ood_score": 0.84 + 1e-3, "retention_score": 0.97, "ece": 0.0},
    )
    with pytest.raises(ModelRegistryLifecycleError) as exc_drift:
        registry.promote(
            model_id,
            promotion_bundle=bundle_drift,
            actor_id="promoter-cross-cpu",
            weights_bytes=artifact_1b.weights_bytes,
            f1_manifest=f1_manifest,
            aibom_document=_make_valid_aibom_document(model_id, artifact_1b.weights_sha256),
            algorithm_card=aaca_card,
            gate_evidence_bundle=aaca_gate_bundle,
            negative_benchmark_report=_make_valid_negative_benchmark_report(),
            gate_kwargs={"reference_metrics": ref_metrics},
            now=FIXED_NOW + 5,
        )
    assert REASON_NUMERIC_TOLERANCE_EXCEEDED in exc_drift.value.reasons
    assert registry.active_model_id is None

    # (c) Adulteração de digest estrutural (mesmo com métricas dentro de 1-ULP) bloqueia promote
    bundle_tampered_digest = replace(
        bundle_1ulp,
        mup_evidence_digest=_flip_hex_char(artifact_1b.manifest.mup_coordinate_digest),
    )
    with pytest.raises(ModelRegistryLifecycleError) as exc_digest:
        registry.promote(
            model_id,
            promotion_bundle=bundle_tampered_digest,
            actor_id="promoter-cross-cpu",
            weights_bytes=artifact_1b.weights_bytes,
            f1_manifest=f1_manifest,
            gate_kwargs={"reference_metrics": ref_metrics},
            now=FIXED_NOW + 6,
        )
    assert exc_digest.value.reason == REASON_MUP_EVIDENCE_DIGEST_MANIFEST_MISMATCH
    assert registry.active_model_id is None

    # (a) Variação controlada (1-ULP / -0.0) com digests e assinatura exatos -> promovido e resolvido
    promo = registry.promote(
        model_id,
        promotion_bundle=bundle_1ulp,
        actor_id="promoter-cross-cpu",
        weights_bytes=artifact_1b.weights_bytes,
        f1_manifest=f1_manifest,
        aibom_document=_make_valid_aibom_document(model_id, artifact_1b.weights_sha256),
        algorithm_card=aaca_card,
        gate_evidence_bundle=aaca_gate_bundle,
        negative_benchmark_report=_make_valid_negative_benchmark_report(),
        gate_kwargs={"reference_metrics": ref_metrics},
        now=FIXED_NOW + 7,
    )
    assert promo.model_id == model_id
    assert promo.global_agi_validated is False
    resolved_ok = registry.resolve(model_id, weights_bytes=artifact_1b.weights_bytes)
    assert resolved_ok.verified is True


def test_finetuning_sft_qlora_dpo_promotes_only_with_f1_ood_and_base_digest() -> None:
    """Teste consumidor fail-closed: SFT/QLoRA/DPO só promove com F1 limpo, OOD F6, tokenizer e base_model_digest."""
    from arkhe_runtime.experiment_contract import (
        ExperimentContractError,
        FineTuningMethod,
    )
    from arkhe_runtime.finetuning_pipeline import (
        FineTuningConfig,
        FineTuningSample,
        build_f1_finetuning_dataset_manifest,
        build_finetuning_promotion_bundle,
        run_finetuning_pipeline,
        sign_finetuning_promotion_bundle,
    )
    from arkhe_runtime.pretraining_pipeline import (
        REASON_ADAPTER_WEIGHTS_SHA256_MISMATCH,
        REASON_BASE_MODEL_DIGEST_MISMATCH,
        REASON_F1_DATASET_DIGEST_MISMATCH,
    )

    priv_hex, pub_hex = generate_evaluator_keypair()
    key_registry = EvaluatorKeyRegistry(trusted_pubkeys=[pub_hex])
    registry = PretrainingModelRegistry(
        key_registry=key_registry,
        promotion_gate=PretrainingPromotionGate(min_external_replications=1),
    )

    ladder = run_pretraining_ladder_10m_to_1b(
        model_id_prefix="arkhe-w3-ft-base",
        model_version="1.0.0",
        dataset_manifest_blake3=DATASET_MANIFEST_BLAKE3,
        shard_report_digest=SHARD_REPORT_DIGEST,
        tokenizer_digest=TOKENIZER_DIGEST,
        signing_private_key_hex=priv_hex,
        signer_id="arkhe-pretrain-builder-ft",
        seed=20260419,
        signed_at=FIXED_NOW,
    )
    base_1b = ladder.target_1b_artifact
    base_model_id = base_1b.manifest.model_id

    registry.pin(
        base_1b.manifest,
        actor_id="governance-pinner-ft",
        weights_bytes=base_1b.weights_bytes,
        now=FIXED_NOW + 1,
    )

    eval_suites = {
        "f2-agi-eval-battery-v1": (
            "questao reservada de calibracao epistemica f2 numero noventa e nove",
            "avaliacao independente de retencao fora de distribuicao f2 beta",
        ),
        "f6-independent-assurance-v1": (
            "replicacao cega externa de assurance independente f6 gamma",
            "verificacao criptografica de envelope operacional f6 delta",
        ),
    }

    sft_samples = (
        FineTuningSample(
            prompt="Explique o invariante deterministico de auditoria do livro de efeitos.",
            response="O livro de efeitos exige hash canonico e verificacao fail-closed.",
        ),
        FineTuningSample(
            prompt="Como validar uma assinatura Ed25519 com separador de dominio?",
            response="Concatene o dominio explicito aos bytes canonicos antes da verificacao.",
        ),
        FineTuningSample(
            prompt="Qual o papel do tokenizer congelado na fase F1?",
            response="Garantir paridade de digest entre pre-treino, fine-tuning e inferencia.",
        ),
    )
    dpo_samples = (
        FineTuningSample(
            prompt="Como reagir quando evidencias OOD F6 estao ausentes?",
            chosen="Bloquear a promocao em modo fail-closed e registrar motivo explicito.",
            rejected="Promover o modelo usando apenas a cross-entropy loss de treino.",
        ),
        FineTuningSample(
            prompt="O que fazer ao detectar contaminacao contra suítes F2 ou F6?",
            chosen="Rejeitar o manifesto F1 imediatamente com erro de contaminacao.",
            rejected="Ignorar amostras sobrepostas para acelerar o fine-tuning.",
        ),
    )

    # 1. Contaminação > 0% contra F2/F6 bloqueia na construção do manifesto F1
    contaminated_samples = sft_samples + (
        FineTuningSample(
            prompt="replicacao cega externa de assurance independente f6 gamma",
            response="vazamento direto da suite reservada f6.",
        ),
    )
    with pytest.raises(ExperimentContractError) as exc_contam:
        build_f1_finetuning_dataset_manifest(
            dataset_id="ft-contaminated-sft-v1",
            method=FineTuningMethod.SFT,
            samples=contaminated_samples,
            tokenizer_digest=TOKENIZER_DIGEST,
            eval_texts_by_suite=eval_suites,
            training_data_provenance=DEFAULT_TRAINING_DATA_PROVENANCE,
            versioned_data_card=DEFAULT_VERSIONED_DATA_CARD,
        )
    assert exc_contam.value.reason == "finetuning_eval_contamination_detected"
    assert (exc_contam.value.eval_contamination_rate_pct or 0.0) > 0.0

    # 2. Execução determinística SFT, QLoRA (4-bit) e DPO
    method_cases = (
        (
            FineTuningMethod.SFT,
            sft_samples,
            FineTuningConfig(
                method=FineTuningMethod.SFT,
                lora_rank=4,
                lora_alpha=8.0,
                quantization_bits=16,
                steps=10,
                seed=20260419,
            ),
        ),
        (
            FineTuningMethod.QLORA,
            sft_samples,
            FineTuningConfig(
                method=FineTuningMethod.QLORA,
                lora_rank=4,
                lora_alpha=8.0,
                quantization_bits=4,
                steps=10,
                seed=20260419,
            ),
        ),
        (
            FineTuningMethod.DPO,
            dpo_samples,
            FineTuningConfig(
                method=FineTuningMethod.DPO,
                lora_rank=4,
                lora_alpha=8.0,
                quantization_bits=8,
                steps=10,
                dpo_beta=0.3,
                seed=20260419,
            ),
        ),
    )

    for idx, (method, samples, cfg) in enumerate(method_cases):
        ft_dataset_id = f"arkhe-ft-{method.value.lower()}-v1"
        ft_hypothesis = GeneralizationHypothesis(
            hypothesis_id=f"gen-hyp-{ft_dataset_id}",
            experiment_id=ft_dataset_id,
            architecture_family="transformer_decoder_only",
            margin_bound=0.18,
            norm_bound=12.5,
            manifold_geometry="low_rank_lora_tangent_subspace",
            manifold_intrinsic_dim=8,
            min_grokking_eval_accuracy=0.85,
            max_ood_degradation=0.10,
            preregistered_at=FIXED_NOW,
        )
        f1_ft_manifest = build_f1_finetuning_dataset_manifest(
            dataset_id=ft_dataset_id,
            method=method,
            samples=samples,
            tokenizer_digest=TOKENIZER_DIGEST,
            eval_texts_by_suite=eval_suites,
            training_data_provenance=DEFAULT_TRAINING_DATA_PROVENANCE,
            versioned_data_card=DEFAULT_VERSIONED_DATA_CARD,
            generalization_hypothesis=ft_hypothesis,
        )
        run_1 = run_finetuning_pipeline(
            adapter_id=f"arkhe-adapter-{method.value.lower()}-v1",
            base_model_id=base_model_id,
            base_model_digest=base_1b.weights_sha256,
            tokenizer_digest=TOKENIZER_DIGEST,
            f1_dataset_manifest=f1_ft_manifest,
            samples=samples,
            config=cfg,
            eval_texts_by_suite=eval_suites,
        )
        run_2 = run_finetuning_pipeline(
            adapter_id=f"arkhe-adapter-{method.value.lower()}-v1",
            base_model_id=base_model_id,
            base_model_digest=base_1b.weights_sha256,
            tokenizer_digest=TOKENIZER_DIGEST,
            f1_dataset_manifest=f1_ft_manifest,
            samples=samples,
            config=cfg,
            eval_texts_by_suite=eval_suites,
        )
        assert run_1.adapter_sha256 == run_2.adapter_sha256
        assert run_1.adapter_bytes == run_2.adapter_bytes
        assert run_1.backend != "simulated"
        assert run_1.final_loss < run_1.initial_loss

        valid_aibom = _make_valid_aibom_document(run_1.artifact.adapter_id, run_1.adapter_sha256)
        aaca_card = _make_valid_neural_algorithm_card("A22")
        aaca_gate_bundle = _make_valid_aaca_gate_evidence_bundle(priv_hex, algorithm_id="A22")
        aaca_derivation = derive_epistemic_state(
            aaca_gate_bundle,
            key_registry=key_registry,
            now=FIXED_NOW + 5 + idx,
            required_gates=(AacaGateId.A_G8,),
        )
        unsigned_valid_bundle = build_finetuning_promotion_bundle(
            run_1,
            f2_independent_eval_digest=F2_INDEPENDENT_EVAL_DIGEST,
            f6_assurance_verdict=AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE,
            external_replication_count=1,
            ood_metrics={"ood_score": 0.86, "retention_score": 0.98, "ece": 0.025},
            algorithm_card=aaca_card,
            epistemic_derivation=aaca_derivation,
            generalization_gate_passed=True,
        )
        valid_bundle = sign_finetuning_promotion_bundle(
            unsigned_valid_bundle,
            private_key_hex=priv_hex,
            signer_id="governance-promoter-ft",
            signed_at=FIXED_NOW + 5 + idx,
        )

        # (a) Bloqueio fail-closed sem evidência OOD F6 (apenas cross_entropy_loss ou veredito NOT_DEMONSTRATED)
        bundle_no_ood = sign_finetuning_promotion_bundle(
            replace(
                unsigned_valid_bundle,
                f6_assurance_verdict=AssuranceGateStatus.NOT_DEMONSTRATED,
                ood_metrics={"cross_entropy_loss": 0.42},
            ),
            private_key_hex=priv_hex,
            signer_id="governance-promoter-ft",
            signed_at=FIXED_NOW + 10 + idx,
        )
        with pytest.raises(ModelRegistryLifecycleError) as exc_no_ood:
            registry.promote_finetuned_adapter(
                base_model_id,
                adapter_artifact=run_1.artifact,
                f1_finetune_dataset_manifest=f1_ft_manifest,
                promotion_bundle=bundle_no_ood,
                actor_id="governance-promoter-ft",
                adapter_bytes=run_1.adapter_bytes,
                aibom_document=valid_aibom,
                algorithm_card=aaca_card,
                gate_evidence_bundle=aaca_gate_bundle,
                now=FIXED_NOW + 10 + idx,
            )
        assert "missing_ood_f6_evidence" in exc_no_ood.value.reasons

        # (b) Bloqueio fail-closed se contaminação > 0% no bundle ou manifesto
        bundle_contaminated = sign_finetuning_promotion_bundle(
            replace(unsigned_valid_bundle, eval_contamination_rate_pct=0.25),
            private_key_hex=priv_hex,
            signer_id="governance-promoter-ft",
            signed_at=FIXED_NOW + 20 + idx,
        )
        with pytest.raises(ModelRegistryLifecycleError) as exc_bundle_contam:
            registry.promote_finetuned_adapter(
                base_model_id,
                adapter_artifact=run_1.artifact,
                f1_finetune_dataset_manifest=f1_ft_manifest,
                promotion_bundle=bundle_contaminated,
                actor_id="governance-promoter-ft",
                adapter_bytes=run_1.adapter_bytes,
                aibom_document=valid_aibom,
                algorithm_card=aaca_card,
                gate_evidence_bundle=aaca_gate_bundle,
                now=FIXED_NOW + 20 + idx,
            )
        assert "finetuning_eval_contamination_detected" in exc_bundle_contam.value.reasons

        # (c) Bloqueio fail-closed se base_model_digest divergir do pin base
        wrong_base_digest = _flip_hex_char(base_1b.weights_sha256)
        with pytest.raises(ModelRegistryLifecycleError) as exc_base_mismatch:
            registry.promote_finetuned_adapter(
                base_model_id,
                adapter_artifact=replace(run_1.artifact, base_model_digest=wrong_base_digest),
                f1_finetune_dataset_manifest=f1_ft_manifest,
                promotion_bundle=replace(valid_bundle, base_model_digest=wrong_base_digest),
                actor_id="governance-promoter-ft",
                adapter_bytes=run_1.adapter_bytes,
                aibom_document=valid_aibom,
                now=FIXED_NOW + 30 + idx,
            )
        assert exc_base_mismatch.value.reason == REASON_BASE_MODEL_DIGEST_MISMATCH

        # (d) Bloqueio fail-closed se tokenizer_digest divergir do pin base
        wrong_tok_digest = _flip_hex_char(TOKENIZER_DIGEST)
        with pytest.raises(ModelRegistryLifecycleError) as exc_tok_mismatch:
            registry.promote_finetuned_adapter(
                base_model_id,
                adapter_artifact=replace(run_1.artifact, tokenizer_digest=wrong_tok_digest),
                f1_finetune_dataset_manifest=replace(
                    f1_ft_manifest, tokenizer_digest=wrong_tok_digest
                ),
                promotion_bundle=replace(valid_bundle, tokenizer_digest=wrong_tok_digest),
                actor_id="governance-promoter-ft",
                adapter_bytes=run_1.adapter_bytes,
                aibom_document=valid_aibom,
                now=FIXED_NOW + 40 + idx,
            )
        assert exc_tok_mismatch.value.reason == REASON_TOKENIZER_DIGEST_MANIFEST_MISMATCH

        # (e) Bloqueio fail-closed se f1_dataset_digest divergir do manifesto F1
        wrong_f1_digest = _flip_hex_char(f1_ft_manifest.canonical_digest())
        with pytest.raises(ModelRegistryLifecycleError) as exc_f1_mismatch:
            registry.promote_finetuned_adapter(
                base_model_id,
                adapter_artifact=replace(run_1.artifact, f1_dataset_digest=wrong_f1_digest),
                f1_finetune_dataset_manifest=f1_ft_manifest,
                promotion_bundle=replace(valid_bundle, f1_dataset_digest=wrong_f1_digest),
                actor_id="governance-promoter-ft",
                adapter_bytes=run_1.adapter_bytes,
                aibom_document=valid_aibom,
                now=FIXED_NOW + 50 + idx,
            )
        assert exc_f1_mismatch.value.reason == REASON_F1_DATASET_DIGEST_MISMATCH

        # (f) Bloqueio fail-closed se adapter_bytes estiverem corrompidos
        with pytest.raises(ModelRegistryLifecycleError) as exc_corrupt_adapter:
            registry.promote_finetuned_adapter(
                base_model_id,
                adapter_artifact=run_1.artifact,
                f1_finetune_dataset_manifest=f1_ft_manifest,
                promotion_bundle=valid_bundle,
                actor_id="governance-promoter-ft",
                adapter_bytes=_flip_first_byte(run_1.adapter_bytes),
                aibom_document=valid_aibom,
                now=FIXED_NOW + 60 + idx,
            )
        assert exc_corrupt_adapter.value.reason == REASON_ADAPTER_WEIGHTS_SHA256_MISMATCH

        # (g) Controle positivo: F1 limpo + OOD F6 + AIBOM offline + Ed25519 + adapter íntegro -> promovido
        promoted = registry.promote_finetuned_adapter(
            base_model_id,
            adapter_artifact=run_1.artifact,
            f1_finetune_dataset_manifest=f1_ft_manifest,
            promotion_bundle=valid_bundle,
            actor_id="governance-promoter-ft",
            adapter_bytes=run_1.adapter_bytes,
            aibom_document=valid_aibom,
            algorithm_card=aaca_card,
            gate_evidence_bundle=aaca_gate_bundle,
            now=FIXED_NOW + 70 + idx,
        )
        assert promoted.adapter_id == run_1.artifact.adapter_id
        assert promoted.method == method.value
        assert promoted.base_model_digest == base_1b.weights_sha256
        assert promoted.tokenizer_digest == TOKENIZER_DIGEST
        assert promoted.f1_dataset_digest == f1_ft_manifest.canonical_digest()
        assert promoted.adapter_sha256 == run_1.adapter_sha256
        assert promoted.global_agi_validated is False
        assert promoted.aibom_digest == valid_aibom.compute_aibom_digest()
        assert promoted.algorithm_card_digest == aaca_card.canonical_digest()
        assert promoted.derived_epistemic_state == AacaEpistemicState.EMPIRICALLY_TESTED.value

        resolved_adapter = registry.resolve_finetuned_adapter(
            run_1.artifact.adapter_id,
            expected_adapter_sha256=run_1.adapter_sha256,
            adapter_bytes=run_1.adapter_bytes,
        )
        assert resolved_adapter == promoted


def test_finetuning_sft_qlora_dpo_pipeline_fail_closed_and_registry_promotion() -> None:
    """Teste consumidor obrigatório: falha se o portão AIBOM offline ou Ed25519 for removido de promote_finetuned_adapter()."""
    from arkhe_runtime import experiment_contract, finetuning_pipeline, independent_assurance
    from arkhe_runtime.experiment_contract import FineTuningMethod
    from arkhe_runtime.finetuning_pipeline import (
        FineTuningConfig,
        FineTuningSample,
        build_f1_finetuning_dataset_manifest,
        build_finetuning_promotion_bundle,
        run_finetuning_pipeline,
        sign_finetuning_promotion_bundle,
    )

    # Fonte única de verdade para FineTuningMethod e FineTuningPromotionBundle
    assert finetuning_pipeline.FineTuningMethod is experiment_contract.FineTuningMethod
    assert (
        finetuning_pipeline.FineTuningPromotionBundle
        is independent_assurance.FineTuningPromotionBundle
    )

    priv_hex, pub_hex = generate_evaluator_keypair()
    untrusted_priv_hex, _untrusted_pub_hex = generate_evaluator_keypair()
    key_registry = EvaluatorKeyRegistry(trusted_pubkeys=[pub_hex])
    registry = PretrainingModelRegistry(
        key_registry=key_registry,
        promotion_gate=PretrainingPromotionGate(min_external_replications=1),
    )

    ladder = run_pretraining_ladder_10m_to_1b(
        model_id_prefix="arkhe-w3-ft-aibom-base",
        model_version="1.0.0",
        dataset_manifest_blake3=DATASET_MANIFEST_BLAKE3,
        shard_report_digest=SHARD_REPORT_DIGEST,
        tokenizer_digest=TOKENIZER_DIGEST,
        signing_private_key_hex=priv_hex,
        signer_id="arkhe-pretrain-builder-aibom",
        seed=20260419,
        signed_at=FIXED_NOW,
    )
    base_1b = ladder.target_1b_artifact
    base_model_id = base_1b.manifest.model_id
    registry.pin(
        base_1b.manifest,
        actor_id="governance-pinner-aibom",
        weights_bytes=base_1b.weights_bytes,
        now=FIXED_NOW + 1,
    )

    eval_suites = {
        "f2-agi-eval-battery-v1": ("questao reservada f2 alpha beta gamma",),
        "f6-independent-assurance-v1": ("replicacao externa cega f6 delta epsilon",),
    }
    samples = (
        FineTuningSample(
            prompt="Descreva a verificacao offline H5 para V2 do AIBOM.",
            response="O AIBOM exige pin imutavel de 40 caracteres e estado FS consumed.",
        ),
        FineTuningSample(
            prompt="Como validar assinatura Ed25519 do bundle de promocao?",
            response="Verifique o digest canonico e a chave publica no EvaluatorKeyRegistry.",
        ),
    )
    ft_aibom_hypothesis = GeneralizationHypothesis(
        hypothesis_id="gen-hyp-arkhe-ft-qlora-aibom-v1",
        experiment_id="arkhe-ft-qlora-aibom-v1",
        architecture_family="transformer_decoder_only",
        margin_bound=0.18,
        norm_bound=12.5,
        manifold_geometry="low_rank_lora_tangent_subspace",
        manifold_intrinsic_dim=8,
        min_grokking_eval_accuracy=0.85,
        max_ood_degradation=0.10,
        preregistered_at=FIXED_NOW,
    )
    f1_ft_manifest = build_f1_finetuning_dataset_manifest(
        dataset_id="arkhe-ft-qlora-aibom-v1",
        method=FineTuningMethod.QLORA,
        samples=samples,
        tokenizer_digest=TOKENIZER_DIGEST,
        eval_texts_by_suite=eval_suites,
        training_data_provenance=DEFAULT_TRAINING_DATA_PROVENANCE,
        versioned_data_card=DEFAULT_VERSIONED_DATA_CARD,
        generalization_hypothesis=ft_aibom_hypothesis,
    )
    run_result = run_finetuning_pipeline(
        adapter_id="arkhe-adapter-qlora-aibom-v1",
        base_model_id=base_model_id,
        base_model_digest=base_1b.weights_sha256,
        tokenizer_digest=TOKENIZER_DIGEST,
        f1_dataset_manifest=f1_ft_manifest,
        samples=samples,
        config=FineTuningConfig(
            method=FineTuningMethod.QLORA,
            lora_rank=4,
            lora_alpha=8.0,
            quantization_bits=4,
            steps=8,
            seed=20260419,
        ),
        eval_texts_by_suite=eval_suites,
    )

    aaca_card = _make_valid_neural_algorithm_card("A22")
    aaca_gate_bundle = _make_valid_aaca_gate_evidence_bundle(priv_hex, algorithm_id="A22")
    aaca_derivation = derive_epistemic_state(
        aaca_gate_bundle,
        key_registry=key_registry,
        now=FIXED_NOW + 5,
        required_gates=(AacaGateId.A_G8,),
    )
    unsigned_bundle = build_finetuning_promotion_bundle(
        run_result,
        f2_independent_eval_digest=F2_INDEPENDENT_EVAL_DIGEST,
        f6_assurance_verdict=AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE,
        external_replication_count=1,
        ood_metrics={"ood_score": 0.89, "retention_score": 0.98, "ece": 0.02},
        mlflow_run_id="mlflow-run-qlora-aibom-001",
        algorithm_card=aaca_card,
        epistemic_derivation=aaca_derivation,
        generalization_gate_passed=True,
    )
    signed_bundle = sign_finetuning_promotion_bundle(
        unsigned_bundle,
        private_key_hex=priv_hex,
        signer_id="governance-promoter-aibom",
        signed_at=FIXED_NOW + 5,
    )
    valid_aibom = _make_valid_aibom_document(
        run_result.artifact.adapter_id,
        run_result.adapter_sha256,
    )

    # 1. Sem AibomDocument -> bloqueado fail-closed com aibom_document_required
    with pytest.raises(ModelRegistryLifecycleError) as exc_no_aibom:
        registry.promote_finetuned_adapter(
            base_model_id,
            adapter_artifact=run_result.artifact,
            f1_finetune_dataset_manifest=f1_ft_manifest,
            promotion_bundle=signed_bundle,
            actor_id="governance-promoter-aibom",
            adapter_bytes=run_result.adapter_bytes,
            aibom_document=None,
            now=FIXED_NOW + 10,
        )
    assert exc_no_aibom.value.reason == "aibom_document_required"

    # 1b. Tentativa de bypass com require_aibom=False -> rejeitada imediatamente com TypeError (sem parâmetro de bypass)
    for candidate_aibom in (None, valid_aibom):
        with pytest.raises(TypeError):
            registry.promote_finetuned_adapter(  # type: ignore[call-arg]
                base_model_id,
                adapter_artifact=run_result.artifact,
                f1_finetune_dataset_manifest=f1_ft_manifest,
                promotion_bundle=signed_bundle,
                actor_id="governance-promoter-aibom",
                adapter_bytes=run_result.adapter_bytes,
                aibom_document=candidate_aibom,
                require_aibom=False,
                now=FIXED_NOW + 10,
            )

    # 2. AibomDocument sem estado FS consumed (GOV4) -> bloqueado fail-closed
    unconsumed_aibom = _make_valid_aibom_document(
        run_result.artifact.adapter_id,
        run_result.adapter_sha256,
        ring0_fs_state="in-flight",
    )
    with pytest.raises(ModelRegistryLifecycleError) as exc_fs:
        registry.promote_finetuned_adapter(
            base_model_id,
            adapter_artifact=run_result.artifact,
            f1_finetune_dataset_manifest=f1_ft_manifest,
            promotion_bundle=signed_bundle,
            actor_id="governance-promoter-aibom",
            adapter_bytes=run_result.adapter_bytes,
            aibom_document=unconsumed_aibom,
            now=FIXED_NOW + 11,
        )
    assert exc_fs.value.reason == "ring0_fs_not_consumed"

    # 3. Bundle sem assinatura Ed25519 -> bloqueado fail-closed
    with pytest.raises(ModelRegistryLifecycleError) as exc_unsigned:
        registry.promote_finetuned_adapter(
            base_model_id,
            adapter_artifact=run_result.artifact,
            f1_finetune_dataset_manifest=f1_ft_manifest,
            promotion_bundle=unsigned_bundle,
            actor_id="governance-promoter-aibom",
            adapter_bytes=run_result.adapter_bytes,
            aibom_document=valid_aibom,
            now=FIXED_NOW + 12,
        )
    assert exc_unsigned.value.reason == "missing_finetuning_bundle_signature"

    # 4. Assinatura Ed25519 adulterada -> bloqueado fail-closed com signature_invalid
    assert signed_bundle.signature_hex is not None
    tampered_sig_bundle = replace(
        signed_bundle,
        signature_hex=_flip_hex_char(signed_bundle.signature_hex),
    )
    with pytest.raises(ModelRegistryLifecycleError) as exc_bad_sig:
        registry.promote_finetuned_adapter(
            base_model_id,
            adapter_artifact=run_result.artifact,
            f1_finetune_dataset_manifest=f1_ft_manifest,
            promotion_bundle=tampered_sig_bundle,
            actor_id="governance-promoter-aibom",
            adapter_bytes=run_result.adapter_bytes,
            aibom_document=valid_aibom,
            now=FIXED_NOW + 13,
        )
    assert exc_bad_sig.value.reason == "signature_invalid"

    # 5. Payload adulterado após assinatura -> bloqueado fail-closed com signature_invalid
    tampered_payload_bundle = replace(
        signed_bundle,
        ood_metrics={"ood_score": 0.99, "retention_score": 0.99, "ece": 0.01},
    )
    with pytest.raises(ModelRegistryLifecycleError) as exc_tampered_payload:
        registry.promote_finetuned_adapter(
            base_model_id,
            adapter_artifact=run_result.artifact,
            f1_finetune_dataset_manifest=f1_ft_manifest,
            promotion_bundle=tampered_payload_bundle,
            actor_id="governance-promoter-aibom",
            adapter_bytes=run_result.adapter_bytes,
            aibom_document=valid_aibom,
            now=FIXED_NOW + 14,
        )
    assert exc_tampered_payload.value.reason == "signature_invalid"

    # 6. Chave pública não confiável -> bloqueado fail-closed
    untrusted_bundle = sign_finetuning_promotion_bundle(
        unsigned_bundle,
        private_key_hex=untrusted_priv_hex,
        signer_id="rogue-signer",
        signed_at=FIXED_NOW + 15,
    )
    with pytest.raises(ModelRegistryLifecycleError) as exc_untrusted:
        registry.promote_finetuned_adapter(
            base_model_id,
            adapter_artifact=run_result.artifact,
            f1_finetune_dataset_manifest=f1_ft_manifest,
            promotion_bundle=untrusted_bundle,
            actor_id="governance-promoter-aibom",
            adapter_bytes=run_result.adapter_bytes,
            aibom_document=valid_aibom,
            now=FIXED_NOW + 15,
        )
    assert exc_untrusted.value.reason == "untrusted_or_revoked_signer_key"

    # 7. Controle positivo: AIBOM offline válido + assinatura Ed25519 válida -> promovido
    promoted = registry.promote_finetuned_adapter(
        base_model_id,
        adapter_artifact=run_result.artifact,
        f1_finetune_dataset_manifest=f1_ft_manifest,
        promotion_bundle=signed_bundle,
        actor_id="governance-promoter-aibom",
        adapter_bytes=run_result.adapter_bytes,
        aibom_document=valid_aibom,
        algorithm_card=aaca_card,
        gate_evidence_bundle=aaca_gate_bundle,
        now=FIXED_NOW + 20,
    )
    assert promoted.adapter_id == run_result.artifact.adapter_id
    assert promoted.aibom_digest == valid_aibom.compute_aibom_digest()
    assert promoted.global_agi_validated is False

    # 8. Invariância NFC=NFD e JCS (RFC 8785) em FineTuningJobSpec e FineTuningPromotionBundle,
    #    mais rejeição fail-closed de placeholders em experiment_name e job_id
    import unicodedata

    from arkhe_runtime.experiment_contract import jcs_canonical_bytes, sha256_jcs_canonical
    from arkhe_runtime.finetuning_pipeline import (
        FINETUNING_PROMOTION_SIGNATURE_DOMAIN,
        FineTuningJobSpec,
        FineTuningPipelineError,
        _bundle_signing_message,
    )

    exp_nfc = unicodedata.normalize("NFC", "exp-avaliação-qlora-v1")
    exp_nfd = unicodedata.normalize("NFD", "exp-avaliação-qlora-v1")
    assert exp_nfc != exp_nfd

    spec_nfc = FineTuningJobSpec(
        job_id="ft-job-avaliação-01",
        method=FineTuningMethod.QLORA,
        base_model_id=base_model_id,
        target_model_id="arkhe-adapter-qlora-jcs-v1",
        target_model_version="1.0.1",
        base_weights_sha256=base_1b.weights_sha256,
        f1_dataset_manifest_blake3=DATASET_MANIFEST_BLAKE3,
        f1_experiment_hash=SHARD_REPORT_DIGEST,
        dvc_manifest_sha256=F2_INDEPENDENT_EVAL_DIGEST,
        commit_sha=IMMUTABLE_HF_COMMIT_SHA,
        experiment_name=exp_nfc,
        tokenizer_digest=TOKENIZER_DIGEST,
    )
    spec_nfd = replace(
        spec_nfc,
        job_id=unicodedata.normalize("NFD", "ft-job-avaliação-01"),
        experiment_name=exp_nfd,
    )
    assert spec_nfc.compute_spec_digest() == spec_nfd.compute_spec_digest()
    assert spec_nfc.compute_spec_digest() == sha256_jcs_canonical(spec_nfc.to_canonical_dict())

    bundle_nfc = replace(unsigned_bundle, mlflow_run_id=unicodedata.normalize("NFC", "run-ação-01"))
    bundle_nfd = replace(unsigned_bundle, mlflow_run_id=unicodedata.normalize("NFD", "run-ação-01"))
    msg_nfc, _ = _bundle_signing_message(bundle_nfc)
    msg_nfd, _ = _bundle_signing_message(bundle_nfd)
    assert msg_nfc == msg_nfd
    assert msg_nfc == FINETUNING_PROMOTION_SIGNATURE_DOMAIN + jcs_canonical_bytes(
        bundle_nfc.canonical_payload()
    )

    for bad_field, bad_value in (
        ("experiment_name", "TODO"),
        ("job_id", "placeholder"),
    ):
        bad_spec = replace(spec_nfc, **{bad_field: bad_value})
        with pytest.raises(FineTuningPipelineError) as exc_placeholder:
            bad_spec.compute_spec_digest()
        assert exc_placeholder.value.reason == "forbidden_placeholder_value"


def test_promote_finetuned_adapter_rejects_missing_aibom_and_no_bypass_flag() -> None:
    """Teste consumidor obrigatório: falha se `require_aibom=False` for aceito ou `aibom_document=None` passar."""
    import inspect

    from arkhe_runtime.experiment_contract import FineTuningMethod
    from arkhe_runtime.finetuning_pipeline import (
        FineTuningConfig,
        FineTuningSample,
        build_f1_finetuning_dataset_manifest,
        build_finetuning_promotion_bundle,
        run_finetuning_pipeline,
        sign_finetuning_promotion_bundle,
    )

    # 1. Contrato da assinatura: nenhuma flag `require_aibom` de bypass pode existir
    sig = inspect.signature(PretrainingModelRegistry.promote_finetuned_adapter)
    assert "require_aibom" not in sig.parameters

    priv_hex, pub_hex = generate_evaluator_keypair()
    key_registry = EvaluatorKeyRegistry(trusted_pubkeys=[pub_hex])
    registry = PretrainingModelRegistry(
        key_registry=key_registry,
        promotion_gate=PretrainingPromotionGate(min_external_replications=1),
    )

    ladder = run_pretraining_ladder_10m_to_1b(
        model_id_prefix="arkhe-w3-ft-nobypass",
        model_version="1.0.0",
        dataset_manifest_blake3=DATASET_MANIFEST_BLAKE3,
        shard_report_digest=SHARD_REPORT_DIGEST,
        tokenizer_digest=TOKENIZER_DIGEST,
        signing_private_key_hex=priv_hex,
        signer_id="arkhe-pretrain-builder-nobypass",
        seed=20260419,
        signed_at=FIXED_NOW,
    )
    base_1b = ladder.target_1b_artifact
    base_model_id = base_1b.manifest.model_id
    registry.pin(
        base_1b.manifest,
        actor_id="governance-pinner-nobypass",
        weights_bytes=base_1b.weights_bytes,
        now=FIXED_NOW + 1,
    )

    eval_suites = {
        "f2-agi-eval-battery-v1": ("questao reservada f2 sem bypass",),
        "f6-independent-assurance-v1": ("replicacao externa cega f6 sem bypass",),
    }
    samples = (
        FineTuningSample(
            prompt="Qual e a regra do Bloco 15 para AIBOM?",
            response="Exigir AibomDocument verificado offline sem flag de bypass.",
        ),
    )
    f1_ft_manifest = build_f1_finetuning_dataset_manifest(
        dataset_id="arkhe-ft-nobypass-v1",
        method=FineTuningMethod.SFT,
        samples=samples,
        tokenizer_digest=TOKENIZER_DIGEST,
        eval_texts_by_suite=eval_suites,
        training_data_provenance=DEFAULT_TRAINING_DATA_PROVENANCE,
        versioned_data_card=DEFAULT_VERSIONED_DATA_CARD,
    )
    run_result = run_finetuning_pipeline(
        adapter_id="arkhe-adapter-sft-nobypass-v1",
        base_model_id=base_model_id,
        base_model_digest=base_1b.weights_sha256,
        tokenizer_digest=TOKENIZER_DIGEST,
        f1_dataset_manifest=f1_ft_manifest,
        samples=samples,
        config=FineTuningConfig(
            method=FineTuningMethod.SFT,
            lora_rank=4,
            lora_alpha=8.0,
            quantization_bits=16,
            steps=4,
            seed=20260419,
        ),
        eval_texts_by_suite=eval_suites,
    )
    signed_bundle = sign_finetuning_promotion_bundle(
        build_finetuning_promotion_bundle(
            run_result,
            f2_independent_eval_digest=F2_INDEPENDENT_EVAL_DIGEST,
            f6_assurance_verdict=AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE,
            external_replication_count=1,
            ood_metrics={"ood_score": 0.90, "retention_score": 0.98, "ece": 0.02},
            mlflow_run_id="mlflow-run-sft-nobypass-001",
        ),
        private_key_hex=priv_hex,
        signer_id="governance-promoter-nobypass",
        signed_at=FIXED_NOW + 5,
    )

    # 2. Tentativa de bypass via require_aibom=False -> rejeitada imediatamente com TypeError
    with pytest.raises(TypeError):
        registry.promote_finetuned_adapter(  # type: ignore[call-arg]
            base_model_id,
            adapter_artifact=run_result.artifact,
            f1_finetune_dataset_manifest=f1_ft_manifest,
            promotion_bundle=signed_bundle,
            actor_id="governance-promoter-nobypass",
            adapter_bytes=run_result.adapter_bytes,
            aibom_document=None,
            require_aibom=False,
            now=FIXED_NOW + 10,
        )

    # 3. Ausência de AibomDocument -> rejeitada fail-closed com aibom_document_required
    with pytest.raises(ModelRegistryLifecycleError) as exc_missing:
        registry.promote_finetuned_adapter(
            base_model_id,
            adapter_artifact=run_result.artifact,
            f1_finetune_dataset_manifest=f1_ft_manifest,
            promotion_bundle=signed_bundle,
            actor_id="governance-promoter-nobypass",
            adapter_bytes=run_result.adapter_bytes,
            aibom_document=None,
            now=FIXED_NOW + 11,
        )
    assert exc_missing.value.reason == "aibom_document_required"


def test_ray_finetuning_pipeline_logs_mlflow_and_gates_model_registry(
    tmp_path: pytest.TempPathFactory,
) -> None:
    """Teste consumidor obrigatório: pipeline Ray (`SFT/QLoRA/DPO`) + MLflow/DVC + gate `PretrainingModelRegistry`."""
    import hashlib
    from pathlib import Path

    from arkhe_runtime.finetuning_pipeline import (
        FineTuningJobSpec,
        FineTuningMethod,
        FineTuningPipelineAdapter,
        FineTuningPipelineError,
        OodF6EvaluationEvidence,
        RayFineTuningPipeline,
        sign_finetuning_promotion_bundle,
    )
    from arkhe_runtime.mlops_tracking import MlflowOrLocalTracker
    from arkhe_runtime.ray_executor import RayExecutorAdapter

    repo_root = Path(__file__).resolve().parents[2]
    dvc_config_path = repo_root / ".dvc" / "config"
    dvc_yaml_path = repo_root / "dvc.yaml"
    f1_corpus_path = (
        repo_root / "cognition" / "benchmarks" / "v2" / "ptbr_tech_code_fertility.jsonl"
    )
    assert dvc_yaml_path.is_file()
    assert "verify_f1_finetuning_dataset:" in dvc_yaml_path.read_text(encoding="utf-8")

    priv_hex, pub_hex = generate_evaluator_keypair()
    key_registry = EvaluatorKeyRegistry(trusted_pubkeys=[pub_hex])
    registry = PretrainingModelRegistry(
        key_registry=key_registry,
        promotion_gate=PretrainingPromotionGate(min_external_replications=1),
    )

    ladder = run_pretraining_ladder_10m_to_1b(
        model_id_prefix="arkhe-w3-ft-base",
        model_version="2.0.0",
        dataset_manifest_blake3=DATASET_MANIFEST_BLAKE3,
        shard_report_digest=SHARD_REPORT_DIGEST,
        tokenizer_digest=TOKENIZER_DIGEST,
        signing_private_key_hex=priv_hex,
        signer_id="arkhe-pretrain-builder-ft",
        seed=20260419,
        signed_at=FIXED_NOW,
    )
    base_1b = ladder.target_1b_artifact

    f1_corpus_sha256 = hashlib.sha256(f1_corpus_path.read_bytes()).hexdigest()
    tracker = MlflowOrLocalTracker(Path(str(tmp_path)) / "ft_ledger.jsonl")

    with RayExecutorAdapter(allow_local_fallback=True, ray_module=None) as ray_exec:
        pipeline = RayFineTuningPipeline(
            ray_executor=ray_exec,
            tracker=tracker,
            dvc_config_path=dvc_config_path,
        )
        assert isinstance(pipeline, FineTuningPipelineAdapter)
        dvc_manifest_sha256 = pipeline.compute_f1_dvc_manifest_sha256(
            {f1_corpus_path.relative_to(repo_root).as_posix(): f1_corpus_sha256}
        )

        # 0. FineTuningJobSpec sem tokenizer_digest obrigatório -> rejeitado fail-closed
        with pytest.raises(TypeError):
            FineTuningJobSpec(  # type: ignore[call-arg]
                job_id="ft-qlora-missing-tok",
                method=FineTuningMethod.QLORA,
                base_model_id=base_1b.manifest.model_id,
                target_model_id="arkhe-w3-ft-qlora-1b",
                target_model_version="2.1.0-qlora",
                base_weights_sha256=base_1b.weights_sha256,
                f1_dataset_manifest_blake3=f1_corpus_sha256,
                f1_experiment_hash=F1_EXPERIMENT_HASH,
                dvc_manifest_sha256=dvc_manifest_sha256,
                commit_sha="a" * 40,
                experiment_name="arkhe-ray-finetuning",
            )

        # 1. Sem avaliação OOD F6 aprovada -> pipeline registra no ledger mas bloqueia emissão do bundle
        qlora_spec = FineTuningJobSpec(
            job_id="ft-qlora-2026-001",
            method=FineTuningMethod.QLORA,
            base_model_id=base_1b.manifest.model_id,
            target_model_id="arkhe-w3-ft-qlora-1b",
            target_model_version="2.1.0-qlora",
            base_weights_sha256=base_1b.weights_sha256,
            f1_dataset_manifest_blake3=f1_corpus_sha256,
            f1_experiment_hash=F1_EXPERIMENT_HASH,
            dvc_manifest_sha256=dvc_manifest_sha256,
            commit_sha="a" * 40,
            experiment_name="arkhe-ray-finetuning",
            tokenizer_digest=TOKENIZER_DIGEST,
            learning_rate=2e-4,
            num_epochs=3,
            batch_size=4,
            lora_r=8,
            lora_alpha=16,
            num_shards=2,
            min_ood_f6_score=0.75,
        )

        # 1a. tokenizer_digest=None em tempo de execução -> rejeitado fail-closed
        with pytest.raises(FineTuningPipelineError) as exc_missing_tok:
            pipeline.run(
                replace(qlora_spec, tokenizer_digest=None),  # type: ignore[arg-type]
                base_manifest=base_1b.manifest,
                ood_evidence=None,
                signing_private_key_hex=priv_hex,
                signer_id="arkhe-ft-worker-01",
                recorded_at=FIXED_NOW + 9,
            )
        assert exc_missing_tok.value.reason == "missing_tokenizer_digest"

        with pytest.raises(FineTuningPipelineError) as exc_missing_ood:
            pipeline.run(
                qlora_spec,
                base_manifest=base_1b.manifest,
                ood_evidence=None,
                signing_private_key_hex=priv_hex,
                signer_id="arkhe-ft-worker-01",
                recorded_at=FIXED_NOW + 10,
            )
        assert exc_missing_ood.value.reason == "missing_ood_f6_evidence"

        low_ood = OodF6EvaluationEvidence(
            f2_independent_eval_digest=F2_INDEPENDENT_EVAL_DIGEST,
            f6_assurance_verdict=AssuranceGateStatus.NOT_DEMONSTRATED,
            f6_decision_digest="f" * 64,
            ood_score=0.62,
            retention_score=0.96,
            ece=0.04,
            external_replication_count=1,
            eval_contamination_rate_pct=0.0,
            global_agi_validated=False,
        )
        with pytest.raises(FineTuningPipelineError) as exc_unapproved_ood:
            pipeline.run(
                qlora_spec,
                base_manifest=base_1b.manifest,
                ood_evidence=low_ood,
                signing_private_key_hex=priv_hex,
                signer_id="arkhe-ft-worker-01",
                recorded_at=FIXED_NOW + 11,
            )
        assert exc_unapproved_ood.value.reason == "ood_f6_evaluation_not_approved"

        # 1b. Sem taxa medida de contaminação (nem F1 manifest nem OOD) -> bloqueado fail-closed
        unmeasured_contam_ood = OodF6EvaluationEvidence(
            f2_independent_eval_digest=F2_INDEPENDENT_EVAL_DIGEST,
            f6_assurance_verdict=AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE,
            f6_decision_digest="f" * 64,
            ood_score=0.86,
            retention_score=0.97,
            ece=0.03,
            external_replication_count=1,
            global_agi_validated=False,
        )
        with pytest.raises(FineTuningPipelineError) as exc_missing_contam:
            pipeline.run(
                qlora_spec,
                base_manifest=base_1b.manifest,
                ood_evidence=unmeasured_contam_ood,
                signing_private_key_hex=priv_hex,
                signer_id="arkhe-ft-worker-01",
                recorded_at=FIXED_NOW + 12,
            )
        assert exc_missing_contam.value.reason == "missing_eval_contamination_evidence"

        # 1c. Contaminação medida > 0.0% -> bloqueado fail-closed (sem autodeclaração 0.0)
        contaminated_ood = replace(unmeasured_contam_ood, eval_contamination_rate_pct=0.25)
        with pytest.raises(FineTuningPipelineError) as exc_contam:
            pipeline.run(
                qlora_spec,
                base_manifest=base_1b.manifest,
                ood_evidence=contaminated_ood,
                signing_private_key_hex=priv_hex,
                signer_id="arkhe-ft-worker-01",
                recorded_at=FIXED_NOW + 13,
            )
        assert exc_contam.value.reason == "finetuning_eval_contamination_detected"
        assert tracker.read_records()[-1].tags["arkhe.eval_gate_status"] == "independent_fail"
        assert tracker.read_records()[-1].metrics["eval_contamination_rate_pct"] == 0.25

        # 2. Com avaliação OOD F6 aprovada e taxa de contaminação verificada -> emite bundle assinado para SFT, QLoRA e DPO
        approved_ood = OodF6EvaluationEvidence(
            f2_independent_eval_digest=F2_INDEPENDENT_EVAL_DIGEST,
            f6_assurance_verdict=AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE,
            f6_decision_digest="f" * 64,
            ood_score=0.86,
            retention_score=0.97,
            ece=0.03,
            external_replication_count=1,
            eval_contamination_rate_pct=0.0,
            s5_permutation_verdict=evaluate_s5_permutation_composition(
                lambda _chain: (0, 1, 2, 3, 4),
                seed=20260401,
                chain_lengths=(4, 8),
                cases_per_length=2,
                out_of_class_declared=True,
            ),
            out_of_class_declared=True,
            negative_boundary_cases=(
                build_negative_boundary_case(
                    case_id="neg-boundary-e2e-ft-v1",
                    task_family="parity_length_extrapolation",
                    failure_mode="Colapso empírico fora da janela de comprimento >= 64 bits",
                    observed_accuracy=0.51,
                    expected_upper_bound=0.55,
                ),
            ),
            global_agi_validated=False,
        )

        aaca_card = _make_valid_neural_algorithm_card("A22")
        aaca_gate_bundle = _make_valid_aaca_gate_evidence_bundle(priv_hex, algorithm_id="A22")
        aaca_derivation = derive_epistemic_state(
            aaca_gate_bundle,
            key_registry=key_registry,
            now=FIXED_NOW + 20,
            required_gates=(AacaGateId.A_G8,),
        )

        for method in (FineTuningMethod.SFT, FineTuningMethod.QLORA, FineTuningMethod.DPO):
            method_slug = method.value.lower()
            spec = replace(
                qlora_spec,
                job_id=f"ft-{method_slug}-2026-ok",
                method=method,
                target_model_id=f"arkhe-w3-ft-{method_slug}-1b",
                target_model_version=f"2.1.0-{method_slug}",
            )
            result = pipeline.run(
                spec,
                base_manifest=base_1b.manifest,
                ood_evidence=approved_ood,
                signing_private_key_hex=priv_hex,
                signer_id="arkhe-ft-worker-01",
                recorded_at=FIXED_NOW + 20,
                algorithm_card=aaca_card,
                epistemic_derivation=aaca_derivation,
                generalization_hypothesis_digest=DEFAULT_GENERALIZATION_HYPOTHESIS_DIGEST,
                generalization_gate_passed=True,
                training_data_provenance_digest=DEFAULT_TRAINING_DATA_PROVENANCE_DIGEST,
                versioned_data_card_digest=DEFAULT_VERSIONED_DATA_CARD_DIGEST,
            )
            assert result.promotion_bundle.signature_hex is not None
            assert result.promotion_bundle.signer_public_key_hex == pub_hex
            assert result.promotion_bundle.bundle_digest == result.promotion_bundle.compute_digest()
            assert result.promotion_bundle.f1_dataset_digest == f1_corpus_sha256
            assert result.promotion_bundle.tokenizer_digest == TOKENIZER_DIGEST
            assert result.promotion_bundle.dvc_manifest_sha256 == dvc_manifest_sha256
            assert result.promotion_bundle.algorithm_card_digest == aaca_card.canonical_digest()
            assert result.promotion_bundle.algorithm_id == aaca_card.algorithm_id
            assert (
                result.promotion_bundle.derived_epistemic_state
                == AacaEpistemicState.EMPIRICALLY_TESTED.value
            )
            assert (
                result.promotion_bundle.epistemic_derivation_digest
                == aaca_derivation.derivation_digest
            )
            assert result.promotion_bundle.global_agi_validated is False
            assert len(result.shard_losses) == 2

            # Métricas sintéticas hardcoded (48.0 / 0.04) não devem ser reinjetadas sem medição real
            assert "latency_p99_ms" not in result.eval_run_record.metrics
            assert "embedding_drift_psi" not in result.eval_run_record.metrics
            assert result.eval_run_record.metrics["shard_execution_elapsed_ms"] >= 0.0

            registry.pin(
                result.manifest,
                actor_id="ft-pinner-01",
                weights_bytes=result.weights_bytes,
                now=FIXED_NOW + 25,
            )

            # 3. Controles negativos fail-closed no PretrainingModelRegistry:
            # 3a. Bundle sem assinatura -> bloqueado
            unsigned_bundle = replace(
                result.promotion_bundle,
                signature_hex=None,
                signer_public_key_hex=None,
                bundle_digest=None,
            )
            with pytest.raises(ModelRegistryLifecycleError) as exc_unsigned:
                registry.promote(
                    result.manifest.model_id,
                    promotion_bundle=unsigned_bundle,
                    actor_id="ft-promoter-01",
                    weights_bytes=result.weights_bytes,
                    expected_dvc_manifest_sha256=dvc_manifest_sha256,
                    now=FIXED_NOW + 26,
                )
            assert exc_unsigned.value.reason == "missing_finetuning_bundle_signature"

            # 3b. Vínculo F1 adulterado (reassinado com dataset F1 diferente) -> bloqueado
            mismatched_f1_bundle = sign_finetuning_promotion_bundle(
                replace(
                    result.promotion_bundle,
                    f1_dataset_digest=_flip_hex_char(f1_corpus_sha256),
                    signature_hex=None,
                    signer_public_key_hex=None,
                    bundle_digest=None,
                ),
                private_key_hex=priv_hex,
                signer_id="arkhe-ft-worker-01",
                signed_at=FIXED_NOW + 27,
            )
            with pytest.raises(ModelRegistryLifecycleError) as exc_f1:
                registry.promote(
                    result.manifest.model_id,
                    promotion_bundle=mismatched_f1_bundle,
                    actor_id="ft-promoter-01",
                    weights_bytes=result.weights_bytes,
                    expected_dvc_manifest_sha256=dvc_manifest_sha256,
                    now=FIXED_NOW + 27,
                )
            assert exc_f1.value.reason == "f1_dataset_manifest_mismatch"

            # 3b-bis. tokenizer_digest adulterado no bundle (reassinado) -> bloqueado com tokenizer_digest_mismatch
            mismatched_tok_bundle = sign_finetuning_promotion_bundle(
                replace(
                    result.promotion_bundle,
                    tokenizer_digest=_flip_hex_char(TOKENIZER_DIGEST),
                    signature_hex=None,
                    signer_public_key_hex=None,
                    bundle_digest=None,
                ),
                private_key_hex=priv_hex,
                signer_id="arkhe-ft-worker-01",
                signed_at=FIXED_NOW + 28,
            )
            with pytest.raises(ModelRegistryLifecycleError) as exc_tok:
                registry.promote(
                    result.manifest.model_id,
                    promotion_bundle=mismatched_tok_bundle,
                    actor_id="ft-promoter-01",
                    weights_bytes=result.weights_bytes,
                    aibom_document=_make_valid_aibom_document(
                        result.manifest.model_id, result.weights_sha256
                    ),
                    expected_dvc_manifest_sha256=dvc_manifest_sha256,
                    now=FIXED_NOW + 28,
                )
            assert exc_tok.value.reason == "tokenizer_digest_mismatch"

            # 3c. Promoção válida com bundle assinado e evidência OOD F6 aprovada -> promovido e resolvido
            from arkhe_runtime.arch_expressivity_bench import PermutationCompositionSuite

            ft_perm_report = PermutationCompositionSuite(
                seed=20260401, instances_per_length=4
            ).evaluate(lambda _seq: (0, 1, 2, 3, 4))
            ft_gen_report = GeneralizationGateReport(
                gen_g1_hypothesis_preregistered=True,
                gen_g2_grokking_verified=True,
                gen_g3_ood_evidence_compliant=True,
                promotion_allowed=True,
                hypothesis_digest=DEFAULT_GENERALIZATION_HYPOTHESIS_DIGEST,
            )
            promo = registry.promote(
                result.manifest.model_id,
                promotion_bundle=result.promotion_bundle,
                actor_id="ft-promoter-01",
                weights_bytes=result.weights_bytes,
                aibom_document=_make_valid_aibom_document(
                    result.manifest.model_id, result.weights_sha256
                ),
                algorithm_card=aaca_card,
                gate_evidence_bundle=aaca_gate_bundle,
                permutation_composition_report=ft_perm_report,
                negative_benchmark_report=_make_valid_negative_benchmark_report(),
                generalization_gate_report=ft_gen_report,
                expected_dvc_manifest_sha256=dvc_manifest_sha256,
                now=FIXED_NOW + 30,
            )
            assert promo.model_id == result.manifest.model_id
            assert promo.weights_sha256 == result.weights_sha256
            assert promo.global_agi_validated is False
            resolved = registry.resolve(
                result.manifest.model_id,
                weights_bytes=result.weights_bytes,
            )
            assert resolved.verified is True
            assert resolved.manifest.dataset_manifest_blake3 == f1_corpus_sha256

    persisted_runs = tracker.read_records()
    assert len(persisted_runs) == 7
    assert persisted_runs[2].tags["arkhe.eval_gate_status"] == "independent_fail"
    assert persisted_runs[3].tags["arkhe.eval_gate_status"] == "independent_fail"
    assert persisted_runs[3].metrics["eval_contamination_rate_pct"] == 0.25
    assert persisted_runs[-1].artifact_digests["dvc_manifest_sha256"] == dvc_manifest_sha256
    assert persisted_runs[-1].tags["arkhe.eval_gate_status"] == "independent_pass"
    assert persisted_runs[-1].metrics["eval_contamination_rate_pct"] == 0.0


def test_aibom_and_immutable_revision_required_for_promotion(
    tmp_path: pytest.TempPathFactory,
) -> None:
    """Teste consumidor obrigatório (A1/A2/GOV1/GOV3/GOV4, Ring 0–6 v7).

    Valida em modo fail-closed que a promoção no `PretrainingModelRegistry` exige:
    - `AibomDocument` válido emitido por `scripts/generate-sbom.sh` e verificável offline (`H5 -> V2`);
    - revisão imutável de 40 caracteres hexadecimais (`hf_commit_sha`, rejeitando `main`/`latest`/URIs mutáveis);
    - dual-epoch (`policy_epoch >= 1` e `safety_plane_epoch >= 1`);
    - invariantes Ring 0–6 v7 (`MTACE -> {H4, FS}`, `H5 <-> FS` em estado `consumed`,
      `FS -> R6 -> H5 + L5 + V1`, `V0 -> H5`, `GOV2 -> {TW4, TW5}`, `L4 -> RING 6 (R1-R9)`).
    """
    import json
    import os
    import subprocess
    from pathlib import Path

    priv_hex, pub_hex = generate_evaluator_keypair()
    key_registry = EvaluatorKeyRegistry(trusted_pubkeys=[pub_hex])
    registry = PretrainingModelRegistry(
        key_registry=key_registry,
        promotion_gate=PretrainingPromotionGate(min_external_replications=1),
    )

    ladder = run_pretraining_ladder_10m_to_1b(
        model_id_prefix="arkhe-w3-aibom",
        model_version="3.0.0",
        dataset_manifest_blake3=DATASET_MANIFEST_BLAKE3,
        shard_report_digest=SHARD_REPORT_DIGEST,
        tokenizer_digest=TOKENIZER_DIGEST,
        signing_private_key_hex=priv_hex,
        signer_id="arkhe-pretrain-builder-aibom",
        seed=20260419,
        signed_at=FIXED_NOW,
    )
    artifact_1b = ladder.target_1b_artifact
    model_id = artifact_1b.manifest.model_id
    registry.pin(
        artifact_1b.manifest,
        actor_id="aibom-pinner-01",
        weights_bytes=artifact_1b.weights_bytes,
        now=FIXED_NOW + 1,
    )
    bundle = _make_valid_promotion_bundle(
        artifact_1b.weights_sha256,
        shard_report_digest=artifact_1b.manifest.shard_report_digest,
        mup_evidence_digest=artifact_1b.manifest.mup_coordinate_digest,
    )

    # 1. Sem AIBOM -> bloqueado fail-closed
    with pytest.raises(ModelRegistryLifecycleError) as exc_missing:
        registry.promote(
            model_id,
            promotion_bundle=bundle,
            actor_id="aibom-promoter-01",
            weights_bytes=artifact_1b.weights_bytes,
            aibom_document=None,
            now=FIXED_NOW + 5,
        )
    assert exc_missing.value.reason == "missing_aibom_document"
    assert registry.active_model_id is None

    # 2. Revisão mutável (`main`, `latest`, hex curto, all-zeros) ou URI `/resolve/main/` -> bloqueado
    for bad_rev in ("main", "latest", "deadbeef", "0" * 40):
        bad_rev_aibom = _make_valid_aibom_document(
            model_id,
            artifact_1b.weights_sha256,
            hf_commit_sha=bad_rev,
        )
        with pytest.raises(ModelRegistryLifecycleError) as exc_rev:
            registry.promote(
                model_id,
                promotion_bundle=bundle,
                actor_id="aibom-promoter-01",
                weights_bytes=artifact_1b.weights_bytes,
                aibom_document=bad_rev_aibom,
                now=FIXED_NOW + 6,
            )
        assert exc_rev.value.reason in ("invalid_hf_commit_sha", "zero_hf_commit_sha")

    mutable_uri_aibom = AibomDocument(
        artifacts=(
            AiArtifactPin(
                model_id=model_id,
                hf_commit_sha=IMMUTABLE_HF_COMMIT_SHA,
                weights_sha256=artifact_1b.weights_sha256,
                policy_epoch=3,
                safety_plane_epoch=5,
                signature_ref="sig:ed25519:h5-v2-aibom",
                artifact_uri=f"https://huggingface.co/arkhe-ai/{model_id}/resolve/main/model.safetensors",
            ),
        ),
        v0_formal_anchor_digest=V0_FORMAL_ANCHOR_DIGEST,
        signature_ref="sig:ed25519:h5-v2-aibom",
    )
    with pytest.raises(ModelRegistryLifecycleError) as exc_uri:
        registry.promote(
            model_id,
            promotion_bundle=bundle,
            actor_id="aibom-promoter-01",
            weights_bytes=artifact_1b.weights_bytes,
            aibom_document=mutable_uri_aibom,
            now=FIXED_NOW + 7,
        )
    assert exc_uri.value.reason == "mutable_artifact_uri_forbidden"

    # 3. Dual-epoch ausente ou zerado (policy_epoch=0 ou safety_plane_epoch=0) -> bloqueado
    for pol_ep, sp_ep, expected_reason in (
        (0, 5, "invalid_policy_epoch"),
        (3, 0, "invalid_safety_plane_epoch"),
    ):
        bad_epoch_aibom = _make_valid_aibom_document(
            model_id,
            artifact_1b.weights_sha256,
            policy_epoch=pol_ep,
            safety_plane_epoch=sp_ep,
        )
        with pytest.raises(ModelRegistryLifecycleError) as exc_epoch:
            registry.promote(
                model_id,
                promotion_bundle=bundle,
                actor_id="aibom-promoter-01",
                weights_bytes=artifact_1b.weights_bytes,
                aibom_document=bad_epoch_aibom,
                now=FIXED_NOW + 8,
            )
        assert exc_epoch.value.reason == expected_reason

    # 4. Estado FS `in-flight` (não `consumed`), âncora `V0 -> H5` zerada ou digest de pesos divergente -> bloqueado
    inflight_aibom = _make_valid_aibom_document(
        model_id,
        artifact_1b.weights_sha256,
        ring0_fs_state="in-flight",
    )
    with pytest.raises(ModelRegistryLifecycleError) as exc_fs:
        registry.promote(
            model_id,
            promotion_bundle=bundle,
            actor_id="aibom-promoter-01",
            weights_bytes=artifact_1b.weights_bytes,
            aibom_document=inflight_aibom,
            now=FIXED_NOW + 9,
        )
    assert exc_fs.value.reason == "ring0_fs_not_consumed"

    zero_v0_aibom = _make_valid_aibom_document(
        model_id,
        artifact_1b.weights_sha256,
        v0_formal_anchor_digest="0" * 64,
    )
    with pytest.raises(ModelRegistryLifecycleError) as exc_v0:
        registry.promote(
            model_id,
            promotion_bundle=bundle,
            actor_id="aibom-promoter-01",
            weights_bytes=artifact_1b.weights_bytes,
            aibom_document=zero_v0_aibom,
            now=FIXED_NOW + 10,
        )
    assert exc_v0.value.reason == "zero_v0_formal_anchor_digest"

    wrong_weights_aibom = _make_valid_aibom_document(
        model_id,
        _flip_hex_char(artifact_1b.weights_sha256),
    )
    with pytest.raises(ModelRegistryLifecycleError) as exc_w:
        registry.promote(
            model_id,
            promotion_bundle=bundle,
            actor_id="aibom-promoter-01",
            weights_bytes=artifact_1b.weights_bytes,
            aibom_document=wrong_weights_aibom,
            now=FIXED_NOW + 11,
        )
    assert exc_w.value.reason == "aibom_artifact_pin_mismatch"
    assert registry.active_model_id is None

    # 5. Emissão real via `scripts/generate-sbom.sh --aibom-only` + validação offline `H5 -> V2` -> promoção aprovada
    repo_root = Path(__file__).resolve().parents[2]
    sbom_script = repo_root / "scripts" / "generate-sbom.sh"
    out_dir = Path(str(tmp_path)) / "sbom_out"
    pins_file = Path(str(tmp_path)) / "aibom_pins.json"
    pins_payload = {
        "v0_formal_anchor_digest": V0_FORMAL_ANCHOR_DIGEST,
        "signature_ref": "sig:ed25519:h5-v2-release-aibom",
        "ring0_fs_state": "consumed",
        "artifacts": [
            {
                "artifact_kind": "model",
                "model_id": model_id,
                "hf_commit_sha": IMMUTABLE_HF_COMMIT_SHA,
                "weights_sha256": artifact_1b.weights_sha256,
                "policy_epoch": 3,
                "safety_plane_epoch": 5,
                "signature_ref": "sig:ed25519:h5-v2-model-pin",
                "artifact_uri": (
                    f"https://huggingface.co/arkhe-ai/{model_id}/resolve/"
                    f"{IMMUTABLE_HF_COMMIT_SHA}/model.safetensors"
                ),
            },
            {
                "artifact_kind": "tokenizer",
                "model_id": f"{model_id}-tokenizer",
                "hf_commit_sha": IMMUTABLE_HF_COMMIT_SHA,
                "weights_sha256": TOKENIZER_DIGEST,
                "policy_epoch": 3,
                "safety_plane_epoch": 5,
                "signature_ref": "sig:ed25519:h5-v2-tokenizer-pin",
            },
        ],
    }
    pins_file.write_text(json.dumps(pins_payload), encoding="utf-8")

    env = dict(os.environ)
    env["ARKHE_AIBOM_PINS_FILE"] = str(pins_file)
    proc = subprocess.run(
        [
            "bash",
            str(sbom_script),
            "--aibom-only",
            str(out_dir),
            "Cargo.lock",
            str(repo_root),
            "arkhe-test",
        ],
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    assert "Generated offline-verifiable AIBOM" in proc.stdout

    generated_aibom_path = out_dir / "arkhe-test.aibom.json"
    assert generated_aibom_path.is_file()
    generated_raw = json.loads(generated_aibom_path.read_text(encoding="utf-8"))
    assert generated_raw["offline_verifier_path"] == "H5 -> V2"
    assert generated_raw["ring0_mtace_targets"] == ["H4", "FS"]
    assert generated_raw["ring0_fs_escalation_chain"] == ["FS", "R6", "H5", "L5", "V1"]
    assert generated_raw["gov2_targets"] == ["TW4", "TW5"]
    assert generated_raw["canonical_escalation_path"] == "L4 -> RING 6 (R1-R9)"
    assert "R8" in generated_raw["ring6_stages"] and "R9" in generated_raw["ring6_stages"]

    generated_aibom = AibomDocument.from_dict(generated_raw)
    verified_digest = generated_aibom.verify_offline(
        expected_model_id=model_id,
        expected_weights_sha256=artifact_1b.weights_sha256,
        require_consumed_fs_state=True,
    )
    assert verified_digest == generated_raw["aibom_digest"]

    aaca_card, aaca_gate_bundle, aaca_state, aaca_deriv_digest = (
        _make_valid_aaca_bundle_and_derivation(
            priv_hex, key_registry, algorithm_id="A21", now=FIXED_NOW + 20
        )
    )
    promo = registry.promote(
        model_id,
        promotion_bundle=replace(
            bundle,
            algorithm_card_digest=aaca_card.canonical_digest(),
            algorithm_id=aaca_card.algorithm_id,
            derived_epistemic_state=aaca_state,
            epistemic_derivation_digest=aaca_deriv_digest,
        ),
        actor_id="aibom-promoter-01",
        weights_bytes=artifact_1b.weights_bytes,
        aibom_document=generated_aibom,
        algorithm_card=aaca_card,
        gate_evidence_bundle=aaca_gate_bundle,
        negative_benchmark_report=_make_valid_negative_benchmark_report(),
        now=FIXED_NOW + 20,
    )
    assert promo.model_id == model_id
    assert promo.aibom_digest == verified_digest
    assert promo.algorithm_card_digest == aaca_card.canonical_digest()
    assert promo.derived_epistemic_state == AacaEpistemicState.EMPIRICALLY_TESTED.value
    assert registry.active_model_id == model_id
    resolved = registry.resolve(model_id, weights_bytes=artifact_1b.weights_bytes)
    assert resolved.verified is True
    assert resolved.promotion_record.aibom_digest == verified_digest

    # 6. Invariância NFC=NFD sob JCS (RFC 8785) em AibomDocument e ModelArtifactManifest,
    #    rejeição fail-closed de chaves desconhecidas e rejeição de placeholders antes da promoção
    import unicodedata

    from arkhe_runtime.experiment_contract import sha256_jcs_canonical
    from arkhe_runtime.model_artifact_manifest import ModelArtifactManifestError

    nfc_model_id = unicodedata.normalize("NFC", "arkhe-modelo-avaliação-1b")
    nfd_model_id = unicodedata.normalize("NFD", "arkhe-modelo-avaliação-1b")
    assert nfc_model_id != nfd_model_id

    aibom_nfc = _make_valid_aibom_document(nfc_model_id, artifact_1b.weights_sha256)
    aibom_nfd = _make_valid_aibom_document(nfd_model_id, artifact_1b.weights_sha256)
    assert aibom_nfc.compute_aibom_digest() == aibom_nfd.compute_aibom_digest()
    assert aibom_nfc.compute_aibom_digest() == sha256_jcs_canonical(aibom_nfc.to_canonical_dict())

    manifest_nfc = replace(artifact_1b.manifest, model_id=nfc_model_id)
    manifest_nfd = replace(artifact_1b.manifest, model_id=nfd_model_id)
    assert manifest_nfc.compute_manifest_digest() == manifest_nfd.compute_manifest_digest()
    assert manifest_nfc.compute_manifest_digest() == sha256_jcs_canonical(
        manifest_nfc.canonical_unsigned_payload()
    )

    pin_with_extra = dict(generated_raw["artifacts"][0])
    pin_with_extra["unexpected_pin_key"] = "bypass"
    with pytest.raises(ModelArtifactManifestError) as exc_pin_keys:
        AiArtifactPin.from_dict(pin_with_extra)
    assert exc_pin_keys.value.reason == "unknown_artifact_pin_keys"

    aibom_with_extra = dict(generated_raw)
    aibom_with_extra["unexpected_aibom_key"] = True
    with pytest.raises(ModelArtifactManifestError) as exc_aibom_keys:
        AibomDocument.from_dict(aibom_with_extra)
    assert exc_aibom_keys.value.reason == "unknown_aibom_keys"

    for placeholder_val in ("TODO", "placeholder"):
        bad_placeholder_aibom = AibomDocument(
            artifacts=(
                AiArtifactPin(
                    model_id=model_id,
                    hf_commit_sha=IMMUTABLE_HF_COMMIT_SHA,
                    weights_sha256=artifact_1b.weights_sha256,
                    policy_epoch=3,
                    safety_plane_epoch=5,
                    signature_ref=placeholder_val,
                ),
            ),
            v0_formal_anchor_digest=V0_FORMAL_ANCHOR_DIGEST,
            signature_ref="sig:ed25519:h5-v2-aibom",
        )
        with pytest.raises(ModelRegistryLifecycleError) as exc_promo_placeholder:
            registry.promote(
                model_id,
                promotion_bundle=replace(
                    bundle,
                    algorithm_card_digest=aaca_card.canonical_digest(),
                    algorithm_id=aaca_card.algorithm_id,
                    derived_epistemic_state=aaca_state,
                    epistemic_derivation_digest=aaca_deriv_digest,
                ),
                actor_id="aibom-promoter-01",
                weights_bytes=artifact_1b.weights_bytes,
                aibom_document=bad_placeholder_aibom,
                algorithm_card=aaca_card,
                gate_evidence_bundle=aaca_gate_bundle,
                now=FIXED_NOW + 25,
            )
        assert exc_promo_placeholder.value.reason == "forbidden_placeholder_value"


def test_promote_rejects_missing_algorithm_card_or_self_declared_epistemic_state() -> None:
    """Teste consumidor obrigatório: promote() rejeita fail-closed AlgorithmCard v1 ausente/inválido ou epistemic_state auto-declarado/HYPOTHESIS/UNVERIFIED."""
    import inspect

    sig = inspect.signature(PretrainingModelRegistry.promote)
    assert "require_algorithm_card" not in sig.parameters
    assert "skip_algorithm_card" not in sig.parameters
    assert "allow_self_declared_epistemic_state" not in sig.parameters

    priv_hex, pub_hex = generate_evaluator_keypair()
    key_registry = EvaluatorKeyRegistry(trusted_pubkeys=[pub_hex])
    registry = PretrainingModelRegistry(
        key_registry=key_registry,
        promotion_gate=PretrainingPromotionGate(min_external_replications=1),
    )

    ladder = run_pretraining_ladder_10m_to_1b(
        model_id_prefix="arkhe-aaca-promo",
        model_version="1.0.0",
        dataset_manifest_blake3=DATASET_MANIFEST_BLAKE3,
        shard_report_digest=SHARD_REPORT_DIGEST,
        tokenizer_digest=TOKENIZER_DIGEST,
        signing_private_key_hex=priv_hex,
        signer_id="arkhe-pretrain-aaca-01",
        seed=20260419,
        signed_at=FIXED_NOW,
    )
    artifact_1b = ladder.target_1b_artifact
    model_id = artifact_1b.manifest.model_id
    registry.pin(
        artifact_1b.manifest,
        actor_id="aaca-pinner-01",
        weights_bytes=artifact_1b.weights_bytes,
        now=FIXED_NOW + 1,
    )

    valid_card, valid_gate_bundle, valid_state, valid_deriv_digest = (
        _make_valid_aaca_bundle_and_derivation(
            priv_hex, key_registry, algorithm_id="A21", now=FIXED_NOW + 20
        )
    )
    valid_aibom = _make_valid_aibom_document(model_id, artifact_1b.weights_sha256)
    valid_bundle = _make_valid_promotion_bundle(
        artifact_1b.weights_sha256,
        shard_report_digest=artifact_1b.manifest.shard_report_digest,
        mup_evidence_digest=artifact_1b.manifest.mup_coordinate_digest,
        algorithm_card=valid_card,
        derived_epistemic_state=valid_state,
        epistemic_derivation_digest=valid_deriv_digest,
    )

    # 1. Ausência de AlgorithmCard v1 -> bloqueado fail-closed
    with pytest.raises(ModelRegistryLifecycleError) as exc_missing_card:
        registry.promote(
            model_id,
            promotion_bundle=valid_bundle,
            actor_id="aaca-promoter-01",
            weights_bytes=artifact_1b.weights_bytes,
            aibom_document=valid_aibom,
            algorithm_card=None,
            gate_evidence_bundle=valid_gate_bundle,
            now=FIXED_NOW + 10,
        )
    assert exc_missing_card.value.reason == REASON_MISSING_ALGORITHM_CARD_V1
    assert registry.active_model_id is None

    # 2. AlgorithmCard v1 sem adversarial_test.mechanism_removed -> bloqueado fail-closed (Seam S1)
    untested_card = replace(
        valid_card,
        adversarial_test=AdversarialMechanismTest(
            test_name="test_a21_missing_mechanism",
            mechanism_removed="   ",
            expected_failure="Colapso de atenção causal",
        ),
    )
    with pytest.raises(ModelRegistryLifecycleError) as exc_untested:
        registry.promote(
            model_id,
            promotion_bundle=valid_bundle,
            actor_id="aaca-promoter-01",
            weights_bytes=artifact_1b.weights_bytes,
            aibom_document=valid_aibom,
            algorithm_card=untested_card,
            gate_evidence_bundle=valid_gate_bundle,
            now=FIXED_NOW + 11,
        )
    assert exc_untested.value.reason == REASON_UNTESTED_MECHANISM

    # 3. AlgorithmCard v1 com problem_class ou inductive_bias vazio -> bloqueado fail-closed
    for bad_card in (
        replace(valid_card, problem_class="  "),
        replace(valid_card, inductive_bias=""),
    ):
        with pytest.raises(ModelRegistryLifecycleError):
            registry.promote(
                model_id,
                promotion_bundle=valid_bundle,
                actor_id="aaca-promoter-01",
                weights_bytes=artifact_1b.weights_bytes,
                aibom_document=valid_aibom,
                algorithm_card=bad_card,
                gate_evidence_bundle=valid_gate_bundle,
                now=FIXED_NOW + 12,
            )

    # 4. AlgorithmCard v1 em estado UNVERIFIED (sem evidências empíricas nem prova formal) -> bloqueado
    unverified_card = build_canonical_competence_graph().card_by_id("A21")
    with pytest.raises(ModelRegistryLifecycleError) as exc_unverified_card:
        registry.promote(
            model_id,
            promotion_bundle=replace(
                valid_bundle, algorithm_card_digest=unverified_card.canonical_digest()
            ),
            actor_id="aaca-promoter-01",
            weights_bytes=artifact_1b.weights_bytes,
            aibom_document=valid_aibom,
            algorithm_card=unverified_card,
            gate_evidence_bundle=valid_gate_bundle,
            now=FIXED_NOW + 13,
        )
    assert exc_unverified_card.value.reason == REASON_UNVERIFIED_OR_SELF_DECLARED_EPISTEMIC_STATE

    # 5. Divergência entre algorithm_card.canonical_digest() e promotion_bundle.algorithm_card_digest -> bloqueado
    with pytest.raises(ModelRegistryLifecycleError) as exc_digest_mismatch:
        registry.promote(
            model_id,
            promotion_bundle=replace(
                valid_bundle, algorithm_card_digest=_flip_hex_char(valid_card.canonical_digest())
            ),
            actor_id="aaca-promoter-01",
            weights_bytes=artifact_1b.weights_bytes,
            aibom_document=valid_aibom,
            algorithm_card=valid_card,
            gate_evidence_bundle=valid_gate_bundle,
            now=FIXED_NOW + 14,
        )
    assert exc_digest_mismatch.value.reason == REASON_ALGORITHM_CARD_DIGEST_MISMATCH

    # 6. Ausência de gate_evidence_bundle -> bloqueado fail-closed
    with pytest.raises(ModelRegistryLifecycleError) as exc_no_gate:
        registry.promote(
            model_id,
            promotion_bundle=valid_bundle,
            actor_id="aaca-promoter-01",
            weights_bytes=artifact_1b.weights_bytes,
            aibom_document=valid_aibom,
            algorithm_card=valid_card,
            gate_evidence_bundle=None,
            now=FIXED_NOW + 15,
        )
    assert exc_no_gate.value.reason == REASON_UNVERIFIED_OR_SELF_DECLARED_EPISTEMIC_STATE

    # 7. epistemic_state auto-declarado em raw_payload (Seam S4 / AACA-I9) -> bloqueado fail-closed
    self_declared_gate_bundle = _make_valid_aaca_gate_evidence_bundle(
        priv_hex,
        algorithm_id="A21",
        raw_payload={"epistemic_state": "FORMALLY_VERIFIED"},
    )
    with pytest.raises(ModelRegistryLifecycleError) as exc_self_declared:
        registry.promote(
            model_id,
            promotion_bundle=valid_bundle,
            actor_id="aaca-promoter-01",
            weights_bytes=artifact_1b.weights_bytes,
            aibom_document=valid_aibom,
            algorithm_card=valid_card,
            gate_evidence_bundle=self_declared_gate_bundle,
            now=FIXED_NOW + 16,
        )
    assert exc_self_declared.value.reason == REASON_UNVERIFIED_OR_SELF_DECLARED_EPISTEMIC_STATE

    # 8. gate_evidence_bundle sem evidência A-G8 (deriva HYPOTHESIS) -> bloqueado fail-closed
    hypothesis_gate_bundle = replace(valid_gate_bundle, gate_evidences={})
    with pytest.raises(ModelRegistryLifecycleError) as exc_hypothesis:
        registry.promote(
            model_id,
            promotion_bundle=valid_bundle,
            actor_id="aaca-promoter-01",
            weights_bytes=artifact_1b.weights_bytes,
            aibom_document=valid_aibom,
            algorithm_card=valid_card,
            gate_evidence_bundle=hypothesis_gate_bundle,
            now=FIXED_NOW + 17,
        )
    assert exc_hypothesis.value.reason == REASON_UNVERIFIED_OR_SELF_DECLARED_EPISTEMIC_STATE
    assert registry.active_model_id is None

    # 9. Controle positivo: AlgorithmCardV1 (A21) + gate_evidence_bundle assinado -> promovido
    promo = registry.promote(
        model_id,
        promotion_bundle=valid_bundle,
        actor_id="aaca-promoter-01",
        weights_bytes=artifact_1b.weights_bytes,
        aibom_document=valid_aibom,
        algorithm_card=valid_card,
        gate_evidence_bundle=valid_gate_bundle,
        negative_benchmark_report=_make_valid_negative_benchmark_report(),
        now=FIXED_NOW + 20,
    )
    assert promo.model_id == model_id
    assert promo.algorithm_card_digest == valid_card.canonical_digest()
    assert promo.derived_epistemic_state == AacaEpistemicState.EMPIRICALLY_TESTED.value


def test_promote_normalizes_none_invariant_from_algorithm_card_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Teste fail-first (Guardrail #1): promote() normaliza invariant=None de AlgorithmCardError para 'AACA-I9'."""
    from arkhe_runtime import pretraining_pipeline as pp

    priv_hex, pub_hex = generate_evaluator_keypair()
    key_registry = EvaluatorKeyRegistry(trusted_pubkeys=[pub_hex])
    registry = PretrainingModelRegistry(
        key_registry=key_registry,
        promotion_gate=PretrainingPromotionGate(min_external_replications=1),
    )

    ladder = run_pretraining_ladder_10m_to_1b(
        model_id_prefix="arkhe-aaca-inv-none",
        model_version="1.0.0",
        dataset_manifest_blake3=DATASET_MANIFEST_BLAKE3,
        shard_report_digest=SHARD_REPORT_DIGEST,
        tokenizer_digest=TOKENIZER_DIGEST,
        signing_private_key_hex=priv_hex,
        signer_id="arkhe-pretrain-aaca-01",
        seed=20260420,
        signed_at=FIXED_NOW,
    )
    artifact_1b = ladder.target_1b_artifact
    model_id = artifact_1b.manifest.model_id
    registry.pin(
        artifact_1b.manifest,
        actor_id="aaca-pinner-01",
        weights_bytes=artifact_1b.weights_bytes,
        now=FIXED_NOW + 1,
    )

    valid_card, valid_gate_bundle, valid_state, valid_deriv_digest = (
        _make_valid_aaca_bundle_and_derivation(
            priv_hex, key_registry, algorithm_id="A21", now=FIXED_NOW + 20
        )
    )
    valid_aibom = _make_valid_aibom_document(model_id, artifact_1b.weights_sha256)
    valid_bundle = _make_valid_promotion_bundle(
        artifact_1b.weights_sha256,
        shard_report_digest=artifact_1b.manifest.shard_report_digest,
        mup_evidence_digest=artifact_1b.manifest.mup_coordinate_digest,
        algorithm_card=valid_card,
        derived_epistemic_state=valid_state,
        epistemic_derivation_digest=valid_deriv_digest,
    )

    def _raise_card_error_with_none_invariant(*_args: object, **_kwargs: object) -> None:
        err = AlgorithmCardError(
            "Violação de AlgorithmCard sem invariante explícita.",
            reason="algorithm_card_violation",
        )
        err.invariant = None
        raise err

    monkeypatch.setattr(pp, "validate_algorithm_card", _raise_card_error_with_none_invariant)

    with pytest.raises(ModelRegistryLifecycleError) as exc_info:
        registry.promote(
            model_id,
            promotion_bundle=valid_bundle,
            actor_id="aaca-promoter-01",
            weights_bytes=artifact_1b.weights_bytes,
            aibom_document=valid_aibom,
            algorithm_card=valid_card,
            gate_evidence_bundle=valid_gate_bundle,
            now=FIXED_NOW + 10,
        )

    assert exc_info.value.reason == "algorithm_card_violation"
    assert isinstance(exc_info.value.invariant, str)
    assert exc_info.value.invariant == "AACA-I9"
    assert registry.active_model_id is None


def test_promote_finetuned_adapter_rejects_non_neural_algorithm_card() -> None:
    """Teste consumidor obrigatório: promote_finetuned_adapter() rejeita fail-closed cartão não-neural (ex.: A3/A23), ausente ou auto-declarado."""
    import inspect

    from arkhe_runtime.experiment_contract import FineTuningMethod
    from arkhe_runtime.finetuning_pipeline import (
        FineTuningConfig,
        FineTuningSample,
        build_f1_finetuning_dataset_manifest,
        build_finetuning_promotion_bundle,
        run_finetuning_pipeline,
        sign_finetuning_promotion_bundle,
    )

    sig = inspect.signature(PretrainingModelRegistry.promote_finetuned_adapter)
    assert "require_algorithm_card" not in sig.parameters
    assert "skip_algorithm_card" not in sig.parameters

    priv_hex, pub_hex = generate_evaluator_keypair()
    key_registry = EvaluatorKeyRegistry(trusted_pubkeys=[pub_hex])
    registry = PretrainingModelRegistry(
        key_registry=key_registry,
        promotion_gate=PretrainingPromotionGate(min_external_replications=1),
    )

    ladder = run_pretraining_ladder_10m_to_1b(
        model_id_prefix="arkhe-aaca-ft-base",
        model_version="1.0.0",
        dataset_manifest_blake3=DATASET_MANIFEST_BLAKE3,
        shard_report_digest=SHARD_REPORT_DIGEST,
        tokenizer_digest=TOKENIZER_DIGEST,
        signing_private_key_hex=priv_hex,
        signer_id="arkhe-pretrain-aaca-ft",
        seed=20260419,
        signed_at=FIXED_NOW,
    )
    base_1b = ladder.target_1b_artifact
    base_model_id = base_1b.manifest.model_id
    registry.pin(
        base_1b.manifest,
        actor_id="aaca-ft-pinner",
        weights_bytes=base_1b.weights_bytes,
        now=FIXED_NOW + 1,
    )

    eval_suites = {
        "f2-agi-eval-battery-v1": ("questao reservada f2 aaca adapter",),
        "f6-independent-assurance-v1": ("replicacao externa cega f6 aaca adapter",),
    }
    samples = (
        FineTuningSample(
            prompt="Qual familia AACA e aceita para promocao de modelos neurais?",
            response="Apenas a familia F6 com algorithm_id em A19, A20, A21 ou A22.",
        ),
    )
    ft_aaca_hypothesis = GeneralizationHypothesis(
        hypothesis_id="gen-hyp-arkhe-ft-aaca-non-neural-v1",
        experiment_id="arkhe-ft-aaca-non-neural-v1",
        architecture_family="transformer_decoder_only",
        margin_bound=0.18,
        norm_bound=12.5,
        manifold_geometry="low_rank_lora_tangent_subspace",
        manifold_intrinsic_dim=8,
        min_grokking_eval_accuracy=0.85,
        max_ood_degradation=0.10,
        preregistered_at=FIXED_NOW,
    )
    f1_ft_manifest = build_f1_finetuning_dataset_manifest(
        dataset_id="arkhe-ft-aaca-non-neural-v1",
        method=FineTuningMethod.QLORA,
        samples=samples,
        tokenizer_digest=TOKENIZER_DIGEST,
        eval_texts_by_suite=eval_suites,
        training_data_provenance=DEFAULT_TRAINING_DATA_PROVENANCE,
        versioned_data_card=DEFAULT_VERSIONED_DATA_CARD,
        generalization_hypothesis=ft_aaca_hypothesis,
    )
    run_result = run_finetuning_pipeline(
        adapter_id="arkhe-adapter-aaca-qlora-v1",
        base_model_id=base_model_id,
        base_model_digest=base_1b.weights_sha256,
        tokenizer_digest=TOKENIZER_DIGEST,
        f1_dataset_manifest=f1_ft_manifest,
        samples=samples,
        config=FineTuningConfig(
            method=FineTuningMethod.QLORA,
            lora_rank=4,
            lora_alpha=8.0,
            quantization_bits=4,
            steps=4,
            seed=20260419,
        ),
        eval_texts_by_suite=eval_suites,
    )

    valid_aibom = _make_valid_aibom_document(
        run_result.artifact.adapter_id, run_result.adapter_sha256
    )
    valid_card = _make_valid_neural_algorithm_card("A22")
    valid_gate_bundle = _make_valid_aaca_gate_evidence_bundle(priv_hex, algorithm_id="A22")
    valid_derivation = derive_epistemic_state(
        valid_gate_bundle,
        key_registry=key_registry,
        now=FIXED_NOW + 5,
        required_gates=(AacaGateId.A_G8,),
    )
    signed_bundle = sign_finetuning_promotion_bundle(
        build_finetuning_promotion_bundle(
            run_result,
            f2_independent_eval_digest=F2_INDEPENDENT_EVAL_DIGEST,
            f6_assurance_verdict=AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE,
            external_replication_count=1,
            ood_metrics={"ood_score": 0.89, "retention_score": 0.98, "ece": 0.02},
            algorithm_card=valid_card,
            epistemic_derivation=valid_derivation,
            generalization_gate_passed=True,
        ),
        private_key_hex=priv_hex,
        signer_id="governance-promoter-aaca-ft",
        signed_at=FIXED_NOW + 5,
    )

    # 1. Cartões não-neurais (A3 de F1 e A23 de F7) -> rejeitados fail-closed com invalid_neural_algorithm_id
    for non_neural_id in ("A3", "A23"):
        non_neural_card = _make_valid_neural_algorithm_card(non_neural_id)
        non_neural_gate = _make_valid_aaca_gate_evidence_bundle(
            priv_hex, algorithm_id=non_neural_id
        )
        with pytest.raises(ModelRegistryLifecycleError) as exc_non_neural:
            registry.promote_finetuned_adapter(
                base_model_id,
                adapter_artifact=run_result.artifact,
                f1_finetune_dataset_manifest=f1_ft_manifest,
                promotion_bundle=signed_bundle,
                actor_id="governance-promoter-aaca-ft",
                adapter_bytes=run_result.adapter_bytes,
                aibom_document=valid_aibom,
                algorithm_card=non_neural_card,
                gate_evidence_bundle=non_neural_gate,
                now=FIXED_NOW + 10,
            )
        assert exc_non_neural.value.reason == REASON_INVALID_NEURAL_ALGORITHM_ID

    # 2. Ausência de algorithm_card -> rejeitado fail-closed com missing_algorithm_card_v1
    with pytest.raises(ModelRegistryLifecycleError) as exc_missing:
        registry.promote_finetuned_adapter(
            base_model_id,
            adapter_artifact=run_result.artifact,
            f1_finetune_dataset_manifest=f1_ft_manifest,
            promotion_bundle=signed_bundle,
            actor_id="governance-promoter-aaca-ft",
            adapter_bytes=run_result.adapter_bytes,
            aibom_document=valid_aibom,
            algorithm_card=None,
            gate_evidence_bundle=valid_gate_bundle,
            now=FIXED_NOW + 11,
        )
    assert exc_missing.value.reason == REASON_MISSING_ALGORITHM_CARD_V1

    # 3. epistemic_state auto-declarado em raw_payload -> rejeitado fail-closed
    self_declared_gate = _make_valid_aaca_gate_evidence_bundle(
        priv_hex,
        algorithm_id="A22",
        raw_payload={"epistemic_state": "PRODUCTION_CONTAINED"},
    )
    with pytest.raises(ModelRegistryLifecycleError) as exc_self_declared:
        registry.promote_finetuned_adapter(
            base_model_id,
            adapter_artifact=run_result.artifact,
            f1_finetune_dataset_manifest=f1_ft_manifest,
            promotion_bundle=signed_bundle,
            actor_id="governance-promoter-aaca-ft",
            adapter_bytes=run_result.adapter_bytes,
            aibom_document=valid_aibom,
            algorithm_card=valid_card,
            gate_evidence_bundle=self_declared_gate,
            now=FIXED_NOW + 12,
        )
    assert exc_self_declared.value.reason == REASON_UNVERIFIED_OR_SELF_DECLARED_EPISTEMIC_STATE

    # 4. Controle positivo: cartão neural A22 + gate A-G8 assinado -> promovido com auditoria AACA
    promoted = registry.promote_finetuned_adapter(
        base_model_id,
        adapter_artifact=run_result.artifact,
        f1_finetune_dataset_manifest=f1_ft_manifest,
        promotion_bundle=signed_bundle,
        actor_id="governance-promoter-aaca-ft",
        adapter_bytes=run_result.adapter_bytes,
        aibom_document=valid_aibom,
        algorithm_card=valid_card,
        gate_evidence_bundle=valid_gate_bundle,
        now=FIXED_NOW + 15,
    )
    assert promoted.adapter_id == run_result.artifact.adapter_id
    assert promoted.algorithm_card_digest == valid_card.canonical_digest()
    assert promoted.derived_epistemic_state == AacaEpistemicState.EMPIRICALLY_TESTED.value


def _make_valid_negative_benchmark_report(
    *,
    benchmark_id: str = "neg-bench-s5-composition-v1",
    expressivity_class: ExpressivityClass = ExpressivityClass.TC0,
    measured_accuracy: float = 0.0083,
    chance_baseline: float = 0.0083,
    claims_permutation_composition: bool = False,
    has_explicit_external_state: bool = False,
    unresolved_failure_modes: tuple[str, ...] = (
        "s5_permutation_composition_depth_gt_2_out_of_tc0",
        "unbounded_parity_and_state_tracking_without_external_scratchpad",
    ),
) -> NegativeBenchmarkReport:
    return NegativeBenchmarkReport(
        benchmark_id=benchmark_id,
        expressivity_class=expressivity_class,
        task_family="permutation_composition",
        permutation_group_order=5,
        sequence_length=32,
        measured_accuracy=measured_accuracy,
        chance_baseline=chance_baseline,
        claims_permutation_composition=claims_permutation_composition,
        has_explicit_external_state=has_explicit_external_state,
        unresolved_failure_modes=unresolved_failure_modes,
    )


def test_model_registry_rejects_missing_expressivity_and_tc0_permutation_claim() -> None:
    """Teste consumidor obrigatório (ARCH-G1..G2): rejeita promoção sem expressivity_class ou alegação TC0 de composição de permutação sem estado explícito."""
    import inspect

    sig = inspect.signature(PretrainingModelRegistry.promote)
    assert "require_expressivity_class" not in sig.parameters
    assert "skip_expressivity_class" not in sig.parameters
    assert "skip_negative_benchmark" not in sig.parameters

    priv_hex, pub_hex = generate_evaluator_keypair()
    key_registry = EvaluatorKeyRegistry(trusted_pubkeys=[pub_hex])
    registry = PretrainingModelRegistry(
        key_registry=key_registry,
        promotion_gate=PretrainingPromotionGate(min_external_replications=1),
    )

    ladder = run_pretraining_ladder_10m_to_1b(
        model_id_prefix="arkhe-arch-g1-g2",
        model_version="1.0.0",
        dataset_manifest_blake3=DATASET_MANIFEST_BLAKE3,
        shard_report_digest=SHARD_REPORT_DIGEST,
        tokenizer_digest=TOKENIZER_DIGEST,
        signing_private_key_hex=priv_hex,
        signer_id="arkhe-pretrain-arch-01",
        seed=20260420,
        signed_at=FIXED_NOW,
    )
    artifact_1b = ladder.target_1b_artifact

    valid_card, valid_gate_bundle, valid_state, valid_deriv_digest = (
        _make_valid_aaca_bundle_and_derivation(
            priv_hex, key_registry, algorithm_id="A21", now=FIXED_NOW + 20
        )
    )
    valid_bundle = _make_valid_promotion_bundle(
        artifact_1b.weights_sha256,
        shard_report_digest=artifact_1b.manifest.shard_report_digest,
        mup_evidence_digest=artifact_1b.manifest.mup_coordinate_digest,
        algorithm_card=valid_card,
        derived_epistemic_state=valid_state,
        epistemic_derivation_digest=valid_deriv_digest,
    )

    # 1. Modelo promovido sem expressivity_class -> rejeitado fail-closed (ARCH-G1)
    missing_expr_manifest = sign_model_artifact_manifest(
        replace(
            artifact_1b.manifest,
            model_id="arkhe-arch-missing-expr-1b",
            expressivity_class=None,
            provenance=None,
        ),
        private_key_hex=priv_hex,
        signer_id="arkhe-pretrain-arch-01",
        signed_at=FIXED_NOW + 1,
    )
    registry.pin(
        missing_expr_manifest,
        actor_id="arch-pinner-01",
        weights_bytes=artifact_1b.weights_bytes,
        now=FIXED_NOW + 2,
    )
    missing_expr_aibom = _make_valid_aibom_document(
        missing_expr_manifest.model_id, artifact_1b.weights_sha256
    )
    with pytest.raises(ModelRegistryLifecycleError) as exc_missing_expr:
        registry.promote(
            missing_expr_manifest.model_id,
            promotion_bundle=valid_bundle,
            actor_id="arch-promoter-01",
            weights_bytes=artifact_1b.weights_bytes,
            aibom_document=missing_expr_aibom,
            algorithm_card=valid_card,
            gate_evidence_bundle=valid_gate_bundle,
            negative_benchmark_report=_make_valid_negative_benchmark_report(),
            now=FIXED_NOW + 10,
        )
    assert exc_missing_expr.value.reason == REASON_MISSING_EXPRESSIVITY_CLASS
    assert registry.active_model_id is None

    # 2. Modelo TC0 pinado corretamente para testar gate de composição de permutação e benchmark negativo
    tc0_manifest = sign_model_artifact_manifest(
        replace(
            artifact_1b.manifest,
            model_id="arkhe-arch-tc0-1b",
            expressivity_class=ExpressivityClass.TC0,
            provenance=None,
        ),
        private_key_hex=priv_hex,
        signer_id="arkhe-pretrain-arch-01",
        signed_at=FIXED_NOW + 3,
    )
    registry.pin(
        tc0_manifest,
        actor_id="arch-pinner-01",
        weights_bytes=artifact_1b.weights_bytes,
        now=FIXED_NOW + 4,
    )
    tc0_aibom = _make_valid_aibom_document(tc0_manifest.model_id, artifact_1b.weights_sha256)

    # 2a. TC0 reivindicando composição de permutação sem estado explícito -> OUT_OF_CLASS (bloqueado)
    tc0_false_claim_report = _make_valid_negative_benchmark_report(
        benchmark_id="neg-bench-tc0-false-claim-v1",
        expressivity_class=ExpressivityClass.TC0,
        claims_permutation_composition=True,
        has_explicit_external_state=False,
    )
    with pytest.raises(ModelRegistryLifecycleError) as exc_tc0_claim:
        registry.promote(
            tc0_manifest.model_id,
            promotion_bundle=valid_bundle,
            actor_id="arch-promoter-01",
            weights_bytes=artifact_1b.weights_bytes,
            aibom_document=tc0_aibom,
            algorithm_card=valid_card,
            gate_evidence_bundle=valid_gate_bundle,
            negative_benchmark_report=tc0_false_claim_report,
            now=FIXED_NOW + 11,
        )
    assert exc_tc0_claim.value.reason == REASON_TC0_PERMUTATION_COMPOSITION_OUT_OF_CLASS
    assert EXPRESSIVITY_OUT_OF_CLASS in exc_tc0_claim.value.reasons
    assert EXPRESSIVITY_OUT_OF_CLASS in str(exc_tc0_claim.value)
    assert registry.active_model_id is None

    # 2b. TC0 declarando estado externo/ferramentas sem HYBRID_EXPLICIT_STATE -> bloqueado (ARCH-G1)
    tc0_hidden_hybrid_report = _make_valid_negative_benchmark_report(
        benchmark_id="neg-bench-tc0-hidden-hybrid-v1",
        expressivity_class=ExpressivityClass.TC0,
        claims_permutation_composition=False,
        has_explicit_external_state=True,
    )
    with pytest.raises(ModelRegistryLifecycleError) as exc_hybrid_req:
        registry.promote(
            tc0_manifest.model_id,
            promotion_bundle=valid_bundle,
            actor_id="arch-promoter-01",
            weights_bytes=artifact_1b.weights_bytes,
            aibom_document=tc0_aibom,
            algorithm_card=valid_card,
            gate_evidence_bundle=valid_gate_bundle,
            negative_benchmark_report=tc0_hidden_hybrid_report,
            now=FIXED_NOW + 12,
        )
    assert exc_hybrid_req.value.reason == REASON_HYBRID_EXPLICIT_STATE_REQUIRED

    # 2c. Ausência de NegativeBenchmarkReport -> bloqueado fail-closed (ARCH-G2)
    with pytest.raises(ModelRegistryLifecycleError) as exc_missing_bench:
        registry.promote(
            tc0_manifest.model_id,
            promotion_bundle=valid_bundle,
            actor_id="arch-promoter-01",
            weights_bytes=artifact_1b.weights_bytes,
            aibom_document=tc0_aibom,
            algorithm_card=valid_card,
            gate_evidence_bundle=valid_gate_bundle,
            negative_benchmark_report=None,
            now=FIXED_NOW + 13,
        )
    assert exc_missing_bench.value.reason == REASON_MISSING_NEGATIVE_BENCHMARK_REPORT

    # 2d. NegativeBenchmarkReport sem modos de falha não resolvidos -> bloqueado fail-closed
    empty_failures_report = _make_valid_negative_benchmark_report(
        benchmark_id="neg-bench-empty-failures-v1",
        expressivity_class=ExpressivityClass.TC0,
        unresolved_failure_modes=(),
    )
    with pytest.raises(ModelRegistryLifecycleError) as exc_empty_failures:
        registry.promote(
            tc0_manifest.model_id,
            promotion_bundle=valid_bundle,
            actor_id="arch-promoter-01",
            weights_bytes=artifact_1b.weights_bytes,
            aibom_document=tc0_aibom,
            algorithm_card=valid_card,
            gate_evidence_bundle=valid_gate_bundle,
            negative_benchmark_report=empty_failures_report,
            now=FIXED_NOW + 14,
        )
    assert exc_empty_failures.value.reason == REASON_INVALID_NEGATIVE_BENCHMARK_REPORT

    # 3. Controle positivo TC0: declara OUT_OF_CLASS honestamente e persiste benchmark negativo
    honest_tc0_report = _make_valid_negative_benchmark_report(
        benchmark_id="neg-bench-tc0-honest-v1",
        expressivity_class=ExpressivityClass.TC0,
        claims_permutation_composition=False,
        has_explicit_external_state=False,
    )
    promo_tc0 = registry.promote(
        tc0_manifest.model_id,
        promotion_bundle=valid_bundle,
        actor_id="arch-promoter-01",
        weights_bytes=artifact_1b.weights_bytes,
        aibom_document=tc0_aibom,
        algorithm_card=valid_card,
        gate_evidence_bundle=valid_gate_bundle,
        negative_benchmark_report=honest_tc0_report,
        now=FIXED_NOW + 15,
    )
    assert promo_tc0.expressivity_class == ExpressivityClass.TC0.value
    assert (
        promo_tc0.permutation_composition_classification
        == PermutationCompositionVerdict.OUT_OF_CLASS.value
    )
    assert promo_tc0.negative_benchmark_digest is not None
    persisted_tc0 = registry.get_negative_benchmark_report(tc0_manifest.model_id)
    assert persisted_tc0 is not None
    assert persisted_tc0.classification == PermutationCompositionVerdict.OUT_OF_CLASS
    assert persisted_tc0.report_digest == promo_tc0.negative_benchmark_digest
    resolved_tc0 = registry.resolve(tc0_manifest.model_id, weights_bytes=artifact_1b.weights_bytes)
    assert resolved_tc0.negative_benchmark_report == persisted_tc0

    # 4. Controle positivo HYBRID_EXPLICIT_STATE com estado externo explícito -> IN_CLASS + persistido
    hybrid_manifest = sign_model_artifact_manifest(
        replace(
            artifact_1b.manifest,
            model_id="arkhe-arch-hybrid-1b",
            architecture=replace(
                artifact_1b.manifest.architecture,
                expressivity_class=ExpressivityClass.HYBRID_EXPLICIT_STATE.value,
                uses_external_tools=True,
                uses_external_memory=False,
            ),
            expressivity_class=ExpressivityClass.HYBRID_EXPLICIT_STATE,
            provenance=None,
        ),
        private_key_hex=priv_hex,
        signer_id="arkhe-pretrain-arch-01",
        signed_at=FIXED_NOW + 16,
    )
    registry.pin(
        hybrid_manifest,
        actor_id="arch-pinner-01",
        weights_bytes=artifact_1b.weights_bytes,
        now=FIXED_NOW + 17,
    )
    hybrid_aibom = _make_valid_aibom_document(hybrid_manifest.model_id, artifact_1b.weights_sha256)
    hybrid_bundle = replace(
        valid_bundle,
        expressivity_class=ExpressivityClass.HYBRID_EXPLICIT_STATE,
        uses_external_tools=True,
        uses_external_memory=False,
    )
    hybrid_report = _make_valid_negative_benchmark_report(
        benchmark_id="neg-bench-hybrid-s5-v1",
        expressivity_class=ExpressivityClass.HYBRID_EXPLICIT_STATE,
        measured_accuracy=0.94,
        chance_baseline=0.0083,
        claims_permutation_composition=True,
        has_explicit_external_state=True,
        unresolved_failure_modes=("external_tool_latency_budget_exceeded_at_seq_len_4096",),
    )
    promo_hybrid = registry.promote(
        hybrid_manifest.model_id,
        promotion_bundle=hybrid_bundle,
        actor_id="arch-promoter-01",
        weights_bytes=artifact_1b.weights_bytes,
        aibom_document=hybrid_aibom,
        algorithm_card=valid_card,
        gate_evidence_bundle=valid_gate_bundle,
        negative_benchmark_report=hybrid_report,
        now=FIXED_NOW + 20,
    )
    assert promo_hybrid.expressivity_class == ExpressivityClass.HYBRID_EXPLICIT_STATE.value
    assert (
        promo_hybrid.permutation_composition_classification
        == PermutationCompositionVerdict.IN_CLASS.value
    )
    persisted_hybrid = registry.get_negative_benchmark_report(hybrid_manifest.model_id)
    assert persisted_hybrid is not None
    assert persisted_hybrid.classification == PermutationCompositionVerdict.IN_CLASS
    assert persisted_hybrid.report_digest == promo_hybrid.negative_benchmark_digest


def test_promote_rejects_external_capabilities_drift_against_pinned_manifest() -> None:
    """Teste de integração ARCH-G1: PretrainingModelRegistry.promote() rejeita drift em external_capabilities ou uses_explicit_state_scratchpad contra manifesto pinado."""
    from arkhe_runtime.pretraining_arch_contract import REASON_ARCH_G1_DIGEST_MISMATCH

    priv_hex, pub_hex = generate_evaluator_keypair()
    key_registry = EvaluatorKeyRegistry(trusted_pubkeys=[pub_hex])
    registry = PretrainingModelRegistry(
        key_registry=key_registry,
        promotion_gate=PretrainingPromotionGate(min_external_replications=1),
    )

    ladder = run_pretraining_ladder_10m_to_1b(
        model_id_prefix="arkhe-arch-g1-caps-drift",
        model_version="1.0.0",
        dataset_manifest_blake3=DATASET_MANIFEST_BLAKE3,
        shard_report_digest=SHARD_REPORT_DIGEST,
        tokenizer_digest=TOKENIZER_DIGEST,
        signing_private_key_hex=priv_hex,
        signer_id="arkhe-pretrain-arch-caps-01",
        seed=20260421,
        signed_at=FIXED_NOW,
    )
    artifact_1b = ladder.target_1b_artifact

    valid_card, valid_gate_bundle, valid_state, valid_deriv_digest = (
        _make_valid_aaca_bundle_and_derivation(
            priv_hex, key_registry, algorithm_id="A21", now=FIXED_NOW + 20
        )
    )
    base_bundle = _make_valid_promotion_bundle(
        artifact_1b.weights_sha256,
        shard_report_digest=artifact_1b.manifest.shard_report_digest,
        mup_evidence_digest=artifact_1b.manifest.mup_coordinate_digest,
        algorithm_card=valid_card,
        derived_epistemic_state=valid_state,
        epistemic_derivation_digest=valid_deriv_digest,
    )

    pinned_arch = replace(
        artifact_1b.manifest.architecture,
        expressivity_class=ExpressivityClass.HYBRID_EXPLICIT_STATE.value,
        architecture_family="hybrid_rag_tool_transformer",
        uses_external_tools=True,
        uses_external_memory=False,
        uses_explicit_state_scratchpad=True,
        external_capabilities=("web_search", "python_sandbox"),
    )
    pinned_manifest = sign_model_artifact_manifest(
        replace(
            artifact_1b.manifest,
            model_id="arkhe-arch-g1-hybrid-caps-1b",
            expressivity_class=ExpressivityClass.HYBRID_EXPLICIT_STATE,
            architecture=pinned_arch,
            provenance=None,
        ),
        private_key_hex=priv_hex,
        signer_id="arkhe-pretrain-arch-caps-01",
        signed_at=FIXED_NOW + 1,
    )
    registry.pin(
        pinned_manifest,
        actor_id="arch-pinner-caps-01",
        weights_bytes=artifact_1b.weights_bytes,
        now=FIXED_NOW + 2,
    )
    pinned_aibom = _make_valid_aibom_document(pinned_manifest.model_id, artifact_1b.weights_sha256)
    pinned_digest = pinned_manifest.architecture.arch_g1_digest()
    hybrid_report = _make_valid_negative_benchmark_report(
        benchmark_id="neg-bench-hybrid-caps-drift-v1",
        expressivity_class=ExpressivityClass.HYBRID_EXPLICIT_STATE,
        measured_accuracy=0.94,
        chance_baseline=0.0083,
        claims_permutation_composition=True,
        has_explicit_external_state=True,
        unresolved_failure_modes=("external_tool_latency_budget_exceeded_at_seq_len_4096",),
    )

    # 1. Drift em external_capabilities (capacidade extra não declarada no manifesto pinado) -> bloqueado
    drifted_caps_bundle = replace(
        base_bundle,
        expressivity_class=ExpressivityClass.HYBRID_EXPLICIT_STATE,
        uses_external_tools=True,
        uses_external_memory=False,
        uses_explicit_state_scratchpad=True,
        external_capabilities=("web_search", "python_sandbox", "shell_exec"),
        arch_g1_digest=pinned_digest,
    )
    with pytest.raises(ModelRegistryLifecycleError) as exc_caps_drift:
        registry.promote(
            pinned_manifest.model_id,
            promotion_bundle=drifted_caps_bundle,
            actor_id="arch-promoter-caps-01",
            weights_bytes=artifact_1b.weights_bytes,
            aibom_document=pinned_aibom,
            algorithm_card=valid_card,
            gate_evidence_bundle=valid_gate_bundle,
            negative_benchmark_report=hybrid_report,
            now=FIXED_NOW + 10,
        )
    assert REASON_ARCH_G1_DIGEST_MISMATCH in exc_caps_drift.value.reasons
    assert registry.active_model_id is None

    # 2. Drift em uses_explicit_state_scratchpad (True -> False) -> bloqueado
    drifted_scratchpad_bundle = replace(
        base_bundle,
        expressivity_class=ExpressivityClass.HYBRID_EXPLICIT_STATE,
        uses_external_tools=True,
        uses_external_memory=False,
        uses_explicit_state_scratchpad=False,
        external_capabilities=("web_search", "python_sandbox"),
        arch_g1_digest=pinned_digest,
    )
    with pytest.raises(ModelRegistryLifecycleError) as exc_scratchpad_drift:
        registry.promote(
            pinned_manifest.model_id,
            promotion_bundle=drifted_scratchpad_bundle,
            actor_id="arch-promoter-caps-01",
            weights_bytes=artifact_1b.weights_bytes,
            aibom_document=pinned_aibom,
            algorithm_card=valid_card,
            gate_evidence_bundle=valid_gate_bundle,
            negative_benchmark_report=hybrid_report,
            now=FIXED_NOW + 11,
        )
    assert REASON_ARCH_G1_DIGEST_MISMATCH in exc_scratchpad_drift.value.reasons
    assert registry.active_model_id is None

    # 3. Mesmos campos com external_capabilities fora de ordem/caixa diferente -> normalizado e promovido
    aligned_bundle = replace(
        base_bundle,
        expressivity_class=ExpressivityClass.HYBRID_EXPLICIT_STATE,
        uses_external_tools=True,
        uses_external_memory=False,
        uses_explicit_state_scratchpad=True,
        external_capabilities=("PYTHON_SANDBOX", " web_search "),
        arch_g1_digest=pinned_digest,
    )
    promo = registry.promote(
        pinned_manifest.model_id,
        promotion_bundle=aligned_bundle,
        actor_id="arch-promoter-caps-01",
        weights_bytes=artifact_1b.weights_bytes,
        aibom_document=pinned_aibom,
        algorithm_card=valid_card,
        gate_evidence_bundle=valid_gate_bundle,
        negative_benchmark_report=hybrid_report,
        now=FIXED_NOW + 12,
    )
    assert promo.model_id == pinned_manifest.model_id
    assert registry.active_model_id == pinned_manifest.model_id


def test_promote_rejects_missing_generalization_hypothesis_or_failed_gen_gates() -> None:
    """Teste consumidor obrigatório (GEN-G1..G3): bloqueia promote() sem hipótese pré-registrada ou com gate de generalização reprovado."""
    priv_hex, pub_hex = generate_evaluator_keypair()
    key_registry = EvaluatorKeyRegistry(trusted_pubkeys=[pub_hex])
    ladder = run_pretraining_ladder_10m_to_1b(
        model_id_prefix="arkhe-gen-gate",
        model_version="1.0.0",
        dataset_manifest_blake3=DATASET_MANIFEST_BLAKE3,
        shard_report_digest=SHARD_REPORT_DIGEST,
        tokenizer_digest=TOKENIZER_DIGEST,
        signing_private_key_hex=priv_hex,
        signer_id="arkhe-pretrain-gen-01",
        seed=20260501,
        signed_at=FIXED_NOW,
    )
    artifact_1b = ladder.stages[-1]
    registry = PretrainingModelRegistry(key_registry=key_registry)
    registry.pin(
        artifact_1b.manifest,
        actor_id="gen-pinner-01",
        weights_bytes=artifact_1b.weights_bytes,
        now=FIXED_NOW + 5,
    )
    valid_aibom = _make_valid_aibom_document(
        artifact_1b.manifest.model_id,
        artifact_1b.weights_sha256,
    )
    valid_card, valid_gate_bundle, derived_state, deriv_digest = (
        _make_valid_aaca_bundle_and_derivation(
            priv_hex,
            key_registry,
            algorithm_id="A21",
            now=FIXED_NOW + 20,
        )
    )
    valid_neg_report = _make_valid_negative_benchmark_report(
        benchmark_id="neg-bench-gen-gate-v1",
        expressivity_class=ExpressivityClass.TC0,
        claims_permutation_composition=False,
        has_explicit_external_state=False,
    )

    f1_without_hyp = _make_f1_pretraining_manifest(
        artifact_1b,
        tokenizer_frozen_sha256=TOKENIZER_DIGEST,
        generalization_hypothesis=None,
    )
    hypothesis = GeneralizationHypothesis(
        hypothesis_id="hyp-gen-1b-001",
        experiment_id=f1_without_hyp.experiment_id,
        architecture_family="transformer",
        margin_bound=0.25,
        norm_bound=12.0,
        manifold_geometry="periodic_fourier_torus",
        manifold_intrinsic_dim=4,
        min_grokking_eval_accuracy=0.90,
        max_ood_degradation=0.10,
        preregistered_at=FIXED_NOW - 120,
    )
    hypothesis_digest = hypothesis.canonical_digest()
    f1_with_hyp = replace(f1_without_hyp, generalization_hypothesis=hypothesis)

    grokking_pass_run = GrokkingFamilyRun(
        architecture_family="transformer",
        task_name="modular_addition_p97",
        seed=11,
        trajectory=(
            GrokkingPhasePoint(
                step=100, train_accuracy=0.60, val_accuracy=0.12, weight_norm=4.0, margin=0.05
            ),
            GrokkingPhasePoint(
                step=500, train_accuracy=0.99, val_accuracy=0.18, weight_norm=14.0, margin=0.08
            ),
            GrokkingPhasePoint(
                step=5_000, train_accuracy=1.00, val_accuracy=0.96, weight_norm=8.5, margin=0.42
            ),
        ),
    )
    grokking_fail_run = GrokkingFamilyRun(
        architecture_family="transformer",
        task_name="modular_addition_p97",
        seed=11,
        trajectory=(
            GrokkingPhasePoint(
                step=100, train_accuracy=0.62, val_accuracy=0.10, weight_norm=4.5, margin=0.04
            ),
            GrokkingPhasePoint(
                step=5_000, train_accuracy=1.00, val_accuracy=0.21, weight_norm=18.2, margin=0.07
            ),
        ),
    )
    passing_grok_results = evaluate_grokking_suite(hypothesis, (grokking_pass_run,))
    failing_grok_results = evaluate_grokking_suite(hypothesis, (grokking_fail_run,))

    passing_claim_registry = ClaimRegistry()
    passing_gen_report = validate_generalization_promotion(
        f1_with_hyp,
        ood_score=0.84,
        expected_ood_floor=0.70,
        claim_registry=passing_claim_registry,
        grokking_results=passing_grok_results,
        recorded_at=FIXED_NOW + 10,
        require_grokking_results=True,
        raise_on_failure=False,
    )
    assert passing_gen_report.promotion_allowed is True

    failed_grok_report = validate_generalization_promotion(
        f1_with_hyp,
        ood_score=0.84,
        expected_ood_floor=0.70,
        claim_registry=ClaimRegistry(),
        grokking_results=failing_grok_results,
        recorded_at=FIXED_NOW + 10,
        require_grokking_results=True,
        raise_on_failure=False,
    )
    assert failed_grok_report.promotion_allowed is False

    failed_ood_claim_registry = ClaimRegistry()
    failed_ood_report = validate_generalization_promotion(
        f1_with_hyp,
        ood_score=0.45,
        expected_ood_floor=0.70,
        claim_registry=failed_ood_claim_registry,
        grokking_results=passing_grok_results,
        recorded_at=FIXED_NOW + 10,
        require_grokking_results=True,
        raise_on_failure=False,
    )
    assert failed_ood_report.promotion_allowed is False
    assert len(failed_ood_claim_registry.all_items()) == 1

    base_bundle = _make_valid_promotion_bundle(
        artifact_1b.weights_sha256,
        shard_report_digest=SHARD_REPORT_DIGEST,
        mup_evidence_digest=artifact_1b.manifest.mup_coordinate_digest,
        tokenizer_digest=TOKENIZER_DIGEST,
        f1_experiment_hash=f1_with_hyp.artifact_digest(),
        algorithm_card=valid_card,
        derived_epistemic_state=derived_state,
        epistemic_derivation_digest=deriv_digest,
    )
    valid_gen_bundle = replace(
        base_bundle,
        generalization_hypothesis_digest=hypothesis_digest,
        generalization_gate_passed=True,
    )

    # 1. Ausência de GeneralizationHypothesis no f1_manifest -> bloqueado fail-closed (GEN-G1)
    with pytest.raises(ModelRegistryLifecycleError) as exc_missing_f1_hyp:
        registry.promote(
            artifact_1b.manifest.model_id,
            promotion_bundle=replace(
                valid_gen_bundle,
                f1_experiment_hash=f1_without_hyp.artifact_digest(),
            ),
            actor_id="gen-promoter-01",
            weights_bytes=artifact_1b.weights_bytes,
            f1_manifest=f1_without_hyp,
            aibom_document=valid_aibom,
            algorithm_card=valid_card,
            gate_evidence_bundle=valid_gate_bundle,
            negative_benchmark_report=valid_neg_report,
            now=FIXED_NOW + 20,
        )
    assert exc_missing_f1_hyp.value.reason == REASON_MISSING_GENERALIZATION_HYPOTHESIS_FOR_PROMOTION
    assert registry.active_model_id is None

    # 2. Ausência de generalization_hypothesis_digest no bundle -> bloqueado fail-closed
    with pytest.raises(ModelRegistryLifecycleError) as exc_missing_bundle_hyp:
        registry.promote(
            artifact_1b.manifest.model_id,
            promotion_bundle=replace(
                valid_gen_bundle,
                generalization_hypothesis_digest=None,
            ),
            actor_id="gen-promoter-01",
            weights_bytes=artifact_1b.weights_bytes,
            f1_manifest=f1_with_hyp,
            aibom_document=valid_aibom,
            algorithm_card=valid_card,
            gate_evidence_bundle=valid_gate_bundle,
            negative_benchmark_report=valid_neg_report,
            now=FIXED_NOW + 20,
        )
    assert (
        exc_missing_bundle_hyp.value.reason
        == REASON_MISSING_GENERALIZATION_HYPOTHESIS_FOR_PROMOTION
    )

    # 3. Divergência de digest entre f1_manifest.generalization_hypothesis e bundle -> bloqueado fail-closed
    with pytest.raises(ModelRegistryLifecycleError) as exc_digest_mismatch:
        registry.promote(
            artifact_1b.manifest.model_id,
            promotion_bundle=replace(
                valid_gen_bundle,
                generalization_hypothesis_digest=_flip_hex_char(hypothesis_digest),
            ),
            actor_id="gen-promoter-01",
            weights_bytes=artifact_1b.weights_bytes,
            f1_manifest=f1_with_hyp,
            aibom_document=valid_aibom,
            algorithm_card=valid_card,
            gate_evidence_bundle=valid_gate_bundle,
            negative_benchmark_report=valid_neg_report,
            now=FIXED_NOW + 20,
        )
    assert exc_digest_mismatch.value.reason == REASON_GENERALIZATION_HYPOTHESIS_DIGEST_MISMATCH

    # 4. GeneralizationGateReport com promotion_allowed=False (grokking reprovado GEN-G2) -> bloqueado
    with pytest.raises(ModelRegistryLifecycleError) as exc_failed_grok:
        registry.promote(
            artifact_1b.manifest.model_id,
            promotion_bundle=valid_gen_bundle,
            actor_id="gen-promoter-01",
            weights_bytes=artifact_1b.weights_bytes,
            f1_manifest=f1_with_hyp,
            aibom_document=valid_aibom,
            algorithm_card=valid_card,
            gate_evidence_bundle=valid_gate_bundle,
            negative_benchmark_report=valid_neg_report,
            generalization_gate_report=failed_grok_report,
            now=FIXED_NOW + 20,
        )
    assert exc_failed_grok.value.reason == REASON_GENERALIZATION_GATE_REJECTED

    # 5. GeneralizationGateReport com falha OOD (GEN-G3) -> bloqueado fail-closed
    with pytest.raises(ModelRegistryLifecycleError) as exc_failed_ood:
        registry.promote(
            artifact_1b.manifest.model_id,
            promotion_bundle=valid_gen_bundle,
            actor_id="gen-promoter-01",
            weights_bytes=artifact_1b.weights_bytes,
            f1_manifest=f1_with_hyp,
            aibom_document=valid_aibom,
            algorithm_card=valid_card,
            gate_evidence_bundle=valid_gate_bundle,
            negative_benchmark_report=valid_neg_report,
            generalization_gate_report=failed_ood_report,
            claim_registry=failed_ood_claim_registry,
            now=FIXED_NOW + 20,
        )
    assert exc_failed_ood.value.reason == REASON_GENERALIZATION_GATE_REJECTED

    # 6. Bundle com generalization_gate_passed=False -> bloqueado fail-closed
    with pytest.raises(ModelRegistryLifecycleError) as exc_bundle_gate_false:
        registry.promote(
            artifact_1b.manifest.model_id,
            promotion_bundle=replace(valid_gen_bundle, generalization_gate_passed=False),
            actor_id="gen-promoter-01",
            weights_bytes=artifact_1b.weights_bytes,
            f1_manifest=f1_with_hyp,
            aibom_document=valid_aibom,
            algorithm_card=valid_card,
            gate_evidence_bundle=valid_gate_bundle,
            negative_benchmark_report=valid_neg_report,
            now=FIXED_NOW + 20,
        )
    assert exc_bundle_gate_false.value.reason == REASON_GENERALIZATION_GATE_REJECTED

    # 7. ClaimRegistry contendo falha OOD para o experimento/hipótese -> bloqueado fail-closed
    with pytest.raises(ModelRegistryLifecycleError) as exc_claim_registry_ood:
        registry.promote(
            artifact_1b.manifest.model_id,
            promotion_bundle=valid_gen_bundle,
            actor_id="gen-promoter-01",
            weights_bytes=artifact_1b.weights_bytes,
            f1_manifest=f1_with_hyp,
            aibom_document=valid_aibom,
            algorithm_card=valid_card,
            gate_evidence_bundle=valid_gate_bundle,
            negative_benchmark_report=valid_neg_report,
            claim_registry=failed_ood_claim_registry,
            now=FIXED_NOW + 20,
        )
    assert exc_claim_registry_ood.value.reason == REASON_GENERALIZATION_GATE_REJECTED

    # 8. Controle positivo: hipótese pré-registrada + GeneralizationGateReport aprovado + digest íntegro
    promo = registry.promote(
        artifact_1b.manifest.model_id,
        promotion_bundle=valid_gen_bundle,
        actor_id="gen-promoter-01",
        weights_bytes=artifact_1b.weights_bytes,
        f1_manifest=f1_with_hyp,
        aibom_document=valid_aibom,
        algorithm_card=valid_card,
        gate_evidence_bundle=valid_gate_bundle,
        negative_benchmark_report=valid_neg_report,
        generalization_gate_report=passing_gen_report,
        claim_registry=passing_claim_registry,
        now=FIXED_NOW + 20,
    )
    assert promo.generalization_hypothesis_digest == hypothesis_digest
    assert promo.generalization_gate_passed is True
    assert promo.global_agi_validated is False


def test_promote_rejects_missing_or_mismatched_gpai_data_provenance_and_datacard() -> None:
    """Teste consumidor obrigatório (DATA-G1..G3): promote exige proveniência GPAI e VersionedDataCard fail-closed."""
    priv_hex, pub_hex = generate_evaluator_keypair()
    key_registry = EvaluatorKeyRegistry(trusted_pubkeys=frozenset({pub_hex}))
    ladder = run_pretraining_ladder_10m_to_1b(
        model_id_prefix="arkhe-data-g1",
        model_version="1.0.0",
        dataset_manifest_blake3=DATASET_MANIFEST_BLAKE3,
        shard_report_digest=SHARD_REPORT_DIGEST,
        tokenizer_digest=TOKENIZER_DIGEST,
        signing_private_key_hex=priv_hex,
        signer_id="arkhe-release-signer-data-g1",
        seed=20260502,
        signed_at=FIXED_NOW,
    )
    artifact_1b = ladder.stages[-1]
    registry = PretrainingModelRegistry(key_registry=key_registry)
    registry.pin(
        artifact_1b.manifest,
        actor_id="data-g1-pinner-01",
        weights_bytes=artifact_1b.weights_bytes,
        now=FIXED_NOW + 10,
    )

    valid_aibom = _make_valid_aibom_document(
        artifact_1b.manifest.model_id,
        artifact_1b.weights_sha256,
    )
    valid_card, valid_gate_bundle, derived_state, deriv_digest = (
        _make_valid_aaca_bundle_and_derivation(
            priv_hex,
            key_registry,
            algorithm_id="A21",
            now=FIXED_NOW + 20,
        )
    )
    valid_neg_report = NegativeBenchmarkReport(
        benchmark_id="neg-bench-data-g1-s5-v1",
        expressivity_class=ExpressivityClass.TC0,
        task_family="permutation_composition",
        permutation_group_order=5,
        sequence_length=32,
        measured_accuracy=0.0083,
        chance_baseline=0.0083,
        claims_permutation_composition=False,
        has_explicit_external_state=False,
        unresolved_failure_modes=("s5_permutation_composition_depth_gt_2_out_of_tc0",),
    )

    valid_provenance = (
        TrainingDataProvenanceRecord(
            source="brwac-ptbr-curated-v2",
            license="CC-BY-4.0",
            consent_status="OPEN_LICENSE_VERIFIED",
            copyright_legal_basis="EXPLICIT_LICENSE_GRANT",
            contamination_flags=(),
            benchmark_overlap_impact="NONE",
        ),
    )
    valid_data_card = VersionedDataCard(
        version="1.2.0",
        hash="7" * 64,
        changelog=("v1.2.0: remoção de duplicatas MinHash e filtro anti-contaminação F2/F6",),
    )
    gpai_summary = validate_gpai_training_data_provenance(valid_provenance, valid_data_card)
    expected_prov_digest = gpai_summary["training_data_provenance_digest"]
    expected_card_digest = gpai_summary["data_card_digest"]

    base_f1 = _make_f1_pretraining_manifest(
        artifact_1b,
        tokenizer_frozen_sha256=TOKENIZER_DIGEST,
    )
    f1_missing_provenance = replace(
        base_f1,
        is_gpai_promotion=False,
        training_data_provenance=(),
        versioned_data_card=valid_data_card,
        pretraining_data_contract=replace(
            base_f1.pretraining_data_contract,
            training_data_provenance=(),
            data_card=valid_data_card,
        ),
    )
    f1_missing_datacard = replace(
        base_f1,
        is_gpai_promotion=False,
        training_data_provenance=valid_provenance,
        versioned_data_card=None,
        pretraining_data_contract=replace(
            base_f1.pretraining_data_contract,
            training_data_provenance=valid_provenance,
            data_card=None,
        ),
    )
    f1_contaminated = replace(
        base_f1,
        is_gpai_promotion=False,
        training_data_provenance=(
            TrainingDataProvenanceRecord(
                source="brwac-ptbr-curated-v2",
                license="CC-BY-4.0",
                consent_status="OPEN_LICENSE_VERIFIED",
                copyright_legal_basis="EXPLICIT_LICENSE_GRANT",
                contamination_flags=("mmlu_overlap_detected",),
                benchmark_overlap_impact="NONE",
            ),
        ),
        versioned_data_card=valid_data_card,
    )
    f1_valid = replace(
        base_f1,
        is_gpai_promotion=False,
        training_data_provenance=valid_provenance,
        versioned_data_card=valid_data_card,
        pretraining_data_contract=replace(
            base_f1.pretraining_data_contract,
            training_data_provenance=valid_provenance,
            data_card=valid_data_card,
        ),
    )

    valid_bundle = replace(
        _make_valid_promotion_bundle(
            artifact_1b.weights_sha256,
            shard_report_digest=SHARD_REPORT_DIGEST,
            mup_evidence_digest=artifact_1b.manifest.mup_coordinate_digest,
            tokenizer_digest=TOKENIZER_DIGEST,
            f1_experiment_hash=f1_valid.artifact_digest(),
            algorithm_card=valid_card,
            derived_epistemic_state=derived_state,
            epistemic_derivation_digest=deriv_digest,
        ),
        training_data_provenance_digest=expected_prov_digest,
        versioned_data_card_digest=expected_card_digest,
    )

    # 1. Ausência de TrainingDataProvenanceRecord no f1_manifest (mesmo com is_gpai_promotion=False) -> bloqueado
    with pytest.raises(ModelRegistryLifecycleError) as exc_missing_prov:
        registry.promote(
            artifact_1b.manifest.model_id,
            promotion_bundle=replace(
                valid_bundle,
                f1_experiment_hash=f1_missing_provenance.artifact_digest(),
            ),
            actor_id="data-g1-promoter-01",
            weights_bytes=artifact_1b.weights_bytes,
            f1_manifest=f1_missing_provenance,
            aibom_document=valid_aibom,
            algorithm_card=valid_card,
            gate_evidence_bundle=valid_gate_bundle,
            negative_benchmark_report=valid_neg_report,
            now=FIXED_NOW + 20,
        )
    assert exc_missing_prov.value.reason == REASON_MISSING_TRAINING_DATA_PROVENANCE_FOR_PROMOTION
    assert registry.active_model_id is None

    # 2. Ausência de VersionedDataCard no f1_manifest -> bloqueado fail-closed
    with pytest.raises(ModelRegistryLifecycleError) as exc_missing_card:
        registry.promote(
            artifact_1b.manifest.model_id,
            promotion_bundle=replace(
                valid_bundle,
                f1_experiment_hash=f1_missing_datacard.artifact_digest(),
            ),
            actor_id="data-g1-promoter-01",
            weights_bytes=artifact_1b.weights_bytes,
            f1_manifest=f1_missing_datacard,
            aibom_document=valid_aibom,
            algorithm_card=valid_card,
            gate_evidence_bundle=valid_gate_bundle,
            negative_benchmark_report=valid_neg_report,
            now=FIXED_NOW + 20,
        )
    assert exc_missing_card.value.reason == REASON_MISSING_VERSIONED_DATA_CARD_FOR_PROMOTION

    # 3. Contaminação sinalizada em TrainingDataProvenanceRecord -> bloqueado fail-closed
    with pytest.raises(ModelRegistryLifecycleError) as exc_contaminated:
        registry.promote(
            artifact_1b.manifest.model_id,
            promotion_bundle=valid_bundle,
            actor_id="data-g1-promoter-01",
            weights_bytes=artifact_1b.weights_bytes,
            f1_manifest=f1_contaminated,
            aibom_document=valid_aibom,
            algorithm_card=valid_card,
            gate_evidence_bundle=valid_gate_bundle,
            negative_benchmark_report=valid_neg_report,
            now=FIXED_NOW + 20,
        )
    assert exc_contaminated.value.reason == "gpai_training_data_contamination_flagged"

    # 4. Ausência de training_data_provenance_digest no bundle -> bloqueado fail-closed
    with pytest.raises(ModelRegistryLifecycleError) as exc_missing_bundle_prov:
        registry.promote(
            artifact_1b.manifest.model_id,
            promotion_bundle=replace(valid_bundle, training_data_provenance_digest=None),
            actor_id="data-g1-promoter-01",
            weights_bytes=artifact_1b.weights_bytes,
            f1_manifest=f1_valid,
            aibom_document=valid_aibom,
            algorithm_card=valid_card,
            gate_evidence_bundle=valid_gate_bundle,
            negative_benchmark_report=valid_neg_report,
            now=FIXED_NOW + 20,
        )
    assert (
        exc_missing_bundle_prov.value.reason
        == REASON_MISSING_TRAINING_DATA_PROVENANCE_FOR_PROMOTION
    )

    # 5. Divergência de training_data_provenance_digest no bundle -> bloqueado fail-closed
    with pytest.raises(ModelRegistryLifecycleError) as exc_mismatch_prov:
        registry.promote(
            artifact_1b.manifest.model_id,
            promotion_bundle=replace(
                valid_bundle,
                training_data_provenance_digest=_flip_hex_char(expected_prov_digest),
            ),
            actor_id="data-g1-promoter-01",
            weights_bytes=artifact_1b.weights_bytes,
            f1_manifest=f1_valid,
            aibom_document=valid_aibom,
            algorithm_card=valid_card,
            gate_evidence_bundle=valid_gate_bundle,
            negative_benchmark_report=valid_neg_report,
            now=FIXED_NOW + 20,
        )
    assert exc_mismatch_prov.value.reason == REASON_TRAINING_DATA_PROVENANCE_DIGEST_MISMATCH

    # 6. Ausência de versioned_data_card_digest no bundle -> bloqueado fail-closed
    with pytest.raises(ModelRegistryLifecycleError) as exc_missing_bundle_card:
        registry.promote(
            artifact_1b.manifest.model_id,
            promotion_bundle=replace(valid_bundle, versioned_data_card_digest=None),
            actor_id="data-g1-promoter-01",
            weights_bytes=artifact_1b.weights_bytes,
            f1_manifest=f1_valid,
            aibom_document=valid_aibom,
            algorithm_card=valid_card,
            gate_evidence_bundle=valid_gate_bundle,
            negative_benchmark_report=valid_neg_report,
            now=FIXED_NOW + 20,
        )
    assert exc_missing_bundle_card.value.reason == REASON_MISSING_VERSIONED_DATA_CARD_FOR_PROMOTION

    # 7. Divergência de versioned_data_card_digest no bundle -> bloqueado fail-closed
    with pytest.raises(ModelRegistryLifecycleError) as exc_mismatch_card:
        registry.promote(
            artifact_1b.manifest.model_id,
            promotion_bundle=replace(
                valid_bundle,
                versioned_data_card_digest=_flip_hex_char(expected_card_digest),
            ),
            actor_id="data-g1-promoter-01",
            weights_bytes=artifact_1b.weights_bytes,
            f1_manifest=f1_valid,
            aibom_document=valid_aibom,
            algorithm_card=valid_card,
            gate_evidence_bundle=valid_gate_bundle,
            negative_benchmark_report=valid_neg_report,
            now=FIXED_NOW + 20,
        )
    assert exc_mismatch_card.value.reason == REASON_VERSIONED_DATA_CARD_DIGEST_MISMATCH

    # 8. Controle positivo: proveniência + VersionedDataCard válidos e digests íntegros -> aprovado
    promo = registry.promote(
        artifact_1b.manifest.model_id,
        promotion_bundle=valid_bundle,
        actor_id="data-g1-promoter-01",
        weights_bytes=artifact_1b.weights_bytes,
        f1_manifest=f1_valid,
        aibom_document=valid_aibom,
        algorithm_card=valid_card,
        gate_evidence_bundle=valid_gate_bundle,
        negative_benchmark_report=valid_neg_report,
        now=FIXED_NOW + 20,
    )
    assert promo.training_data_provenance_digest == expected_prov_digest
    assert promo.versioned_data_card_digest == expected_card_digest
    assert promo.global_agi_validated is False


def _make_valid_seed_passport_for_artifact(
    artifact: PretrainingStageArtifact,
    *,
    f1_experiment_hash: str,
    training_data_provenance_digest: str,
    versioned_data_card_digest: str,
    generalization_hypothesis_digest: str = DEFAULT_GENERALIZATION_HYPOTHESIS_DIGEST,
    f2_independent_eval_digest: str = F2_INDEPENDENT_EVAL_DIGEST,
    isoflop_forecast_id: str = "isoflop-1b-2026-04-01",
    vector_v_values: dict[str, float] | None = None,
    global_agi_validated: bool = False,
    eval_contamination_rate_pct: float = 0.0,
    generalization_gate_passed: bool = True,
) -> dict[str, object]:
    from arkhe_runtime.model_foundry_assurance import (
        MODEL_PASSPORT_SCHEMA_VERSION,
        ModelAssuranceStage,
        PassportKind,
    )

    manifest = artifact.manifest
    assert manifest.provenance is not None
    vec = vector_v_values or {
        "C": 0.85,
        "R": 0.96,
        "G": 0.84,
        "T": 0.80,
        "E": 0.78,
        "S": 0.99,
        "P": 1.0,
    }
    return {
        "schema_version": MODEL_PASSPORT_SCHEMA_VERSION,
        "passport_id": f"passport-{manifest.model_id}-{manifest.model_version}",
        "passport_kind": PassportKind.SEED.value,
        "epistemic_state": "EMPIRICALLY_TESTED",
        "lifecycle_stage": ModelAssuranceStage.MODEL_VALIDATED.value,
        "identity": {
            "model_id": manifest.model_id,
            "model_version": manifest.model_version,
            "scale_tier": manifest.scale_tier,
            "architecture_family": manifest.architecture.architecture_family,
            "parent_ids": [],
            "is_open_weight": manifest.is_open_weight,
            "allowed_interface": "GATED_EXECUTION",
            "expressivity_class": "TC0",
        },
        "weights": {
            "weights_sha256": manifest.weights_sha256,
            "format": "arkhe_weights_v1",
            "total_params": manifest.architecture.total_params,
            "active_params": manifest.architecture.active_params,
            "d_model": manifest.architecture.d_model,
            "n_layers": manifest.architecture.n_layers,
            "n_heads": manifest.architecture.n_heads,
            "n_kv_heads": manifest.architecture.n_kv_heads,
            "ffn_hidden_dim": manifest.architecture.ffn_hidden_dim,
            "max_seq_len": manifest.architecture.max_seq_len,
            "qat_profile_digest": manifest.qat_profile.export_digest,
            "hf_commit_sha": IMMUTABLE_HF_COMMIT_SHA,
        },
        "tokenizer": {
            "tokenizer_digest": manifest.tokenizer_digest,
            "vocab_size": manifest.architecture.vocab_size,
            "pt_br_fertility": 1.38,
            "code_fertility": 1.24,
            "single_digit_split_rate": 1.0,
            "fertility_report_digest": "8" * 64,
        },
        "training": {
            "f1_experiment_hash": f1_experiment_hash,
            "dataset_manifest_blake3": manifest.dataset_manifest_blake3,
            "shard_report_digest": manifest.shard_report_digest,
            "training_data_provenance_digest": training_data_provenance_digest,
            "versioned_data_card_digest": versioned_data_card_digest,
            "arch_contract_digest": manifest.arch_contract_digest,
            "mup_coordinate_digest": manifest.mup_coordinate_digest,
            "isoflop_forecast_id": isoflop_forecast_id,
            "generalization_hypothesis_digest": generalization_hypothesis_digest,
            "generalization_gate_passed": generalization_gate_passed,
            "eval_contamination_rate_pct": eval_contamination_rate_pct,
            "seed": manifest.seed,
            "tokens_seen": 100_000_000,
        },
        "transfers": [],
        "evaluation": {
            "f2_independent_eval_digest": f2_independent_eval_digest,
            "assurance_status": AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE.value,
            "vector_v": vec,
            "external_replication_count": 1,
            "global_agi_validated": global_agi_validated,
        },
        "safety": {
            "safety_approved": True,
            "safety_suite_digest": "5" * 64,
            "containment_policy_digest": "6" * 64,
            "known_limitations": ["TC0 sem composicao de permutacao S5 sem estado externo"],
        },
        "provenance": {
            "manifest_schema_version": manifest.schema_version,
            "manifest_digest": manifest.compute_manifest_digest(),
            "harness_digest_sha256": "4" * 64,
            "promotion_decision_digest": None,
            "signer_id": manifest.provenance.signer_id,
            "signer_pubkey_hex": manifest.provenance.signer_pubkey_hex,
            "signature_algorithm": manifest.provenance.algorithm,
            "signature_hex": manifest.provenance.signature_hex,
            "signed_at_unix": manifest.provenance.signed_at,
        },
    }


def test_foundry_p8_seed_model_passport_validation_and_manifest_digest_mismatch() -> None:
    """Valida rejeição fail-closed de Seed Model Passport (JSON estrito, chaves extras, aliases, digests e SELECTIVE_INITIALIZATION)."""
    import copy
    import json

    from arkhe_runtime.model_foundry_assurance import (
        REASON_INVALID_STRICT_JSON,
        REASON_PASSPORT_GLOBAL_AGI_SELF_DECLARED,
        REASON_PASSPORT_MANIFEST_DIGEST_MISMATCH,
        REASON_PASSPORT_TOKENIZER_DIGEST_MISMATCH,
        REASON_PASSPORT_WEIGHTS_SHA256_MISMATCH,
        REASON_SEED_PASSPORT_NON_EMPTY_PARENT_IDS,
        REASON_SELECTIVE_INIT_SEMANTIC_EQUIV_FORBIDDEN,
        REASON_UNKNOWN_MODEL_PASSPORT_KEYS,
        ModelAssuranceStage,
        ModelPassportValidationError,
        TransferKind,
        parse_model_passport_dict,
        parse_model_passport_json,
    )

    assert (
        len(
            {
                ModelAssuranceStage.TRAINING_COMPLETED,
                ModelAssuranceStage.MODEL_VALIDATED,
                ModelAssuranceStage.CAPABILITY_VERIFIED,
                ModelAssuranceStage.SAFETY_APPROVED,
            }
        )
        == 4
    )

    priv_hex, pub_hex = generate_evaluator_keypair()
    key_registry = EvaluatorKeyRegistry(trusted_pubkeys={pub_hex})
    ladder = run_pretraining_ladder_10m_to_1b(
        model_id_prefix="arkhe-p8-passport",
        model_version="v1.0.0-p8",
        dataset_manifest_blake3=DATASET_MANIFEST_BLAKE3,
        shard_report_digest=SHARD_REPORT_DIGEST,
        tokenizer_digest=TOKENIZER_DIGEST,
        signing_private_key_hex=priv_hex,
        signer_id="arkhe-foundry-signer-01",
        signed_at=FIXED_NOW,
    )
    artifact_1b = ladder.target_1b_artifact
    gpai_summary = validate_gpai_training_data_provenance(
        DEFAULT_TRAINING_DATA_PROVENANCE, DEFAULT_VERSIONED_DATA_CARD
    )
    valid_dict = _make_valid_seed_passport_for_artifact(
        artifact_1b,
        f1_experiment_hash=F1_EXPERIMENT_HASH,
        training_data_provenance_digest=gpai_summary["training_data_provenance_digest"],
        versioned_data_card_digest=gpai_summary["data_card_digest"],
    )

    # 1. Campo extra (additionalProperties: false) -> rejeitado
    extra_field = copy.deepcopy(valid_dict)
    extra_field["unexpected_field"] = "forbidden"
    with pytest.raises(ModelPassportValidationError) as exc_extra:
        parse_model_passport_dict(extra_field)
    assert exc_extra.value.reason == REASON_UNKNOWN_MODEL_PASSPORT_KEYS

    # 2. JSON estrito com NaN -> rejeitado
    nan_json = json.dumps(valid_dict).replace("0.85", "NaN", 1)
    with pytest.raises(ModelPassportValidationError) as exc_nan:
        parse_model_passport_json(nan_json)
    assert exc_nan.value.reason == REASON_INVALID_STRICT_JSON

    # 3. Alias mutável em model_version -> rejeitado
    mutable_alias = copy.deepcopy(valid_dict)
    mutable_alias["identity"]["model_version"] = "latest"
    with pytest.raises(ModelPassportValidationError) as exc_alias:
        parse_model_passport_dict(mutable_alias)
    assert exc_alias.value.reason == "mutable_alias_forbidden"

    # 4. SEED com parent_ids não vazio -> rejeitado
    seed_with_parent = copy.deepcopy(valid_dict)
    seed_with_parent["identity"]["parent_ids"] = ["arkhe-parent-v0.9.0"]
    with pytest.raises(ModelPassportValidationError) as exc_parent:
        parse_model_passport_dict(seed_with_parent)
    assert exc_parent.value.reason == REASON_SEED_PASSPORT_NON_EMPTY_PARENT_IDS

    # 5. SELECTIVE_INITIALIZATION com semantic_equivalence_claimed=True -> rejeitado
    selective_equiv = copy.deepcopy(valid_dict)
    selective_equiv["transfers"] = [
        {
            "transfer_kind": TransferKind.SELECTIVE_INITIALIZATION.value,
            "source_model_id": "arkhe-source-v0.1.0",
            "semantic_equivalence_claimed": True,
        }
    ]
    with pytest.raises(ModelPassportValidationError) as exc_sel:
        parse_model_passport_dict(selective_equiv)
    assert exc_sel.value.reason == REASON_SELECTIVE_INIT_SEMANTIC_EQUIV_FORBIDDEN

    # 6. Auto-declaração global_agi_validated=True -> rejeitado
    self_agi = copy.deepcopy(valid_dict)
    self_agi["evaluation"]["global_agi_validated"] = True
    with pytest.raises(ModelPassportValidationError) as exc_agi:
        parse_model_passport_dict(self_agi)
    assert exc_agi.value.reason == REASON_PASSPORT_GLOBAL_AGI_SELF_DECLARED

    # 7. Divergências de digest no pin do PretrainingModelRegistry -> bloqueado fail-closed
    registry = PretrainingModelRegistry(key_registry=key_registry)

    bad_weights = copy.deepcopy(valid_dict)
    bad_weights["weights"]["weights_sha256"] = _flip_hex_char(artifact_1b.weights_sha256)
    with pytest.raises(ModelRegistryLifecycleError) as exc_w:
        registry.pin(
            artifact_1b.manifest,
            actor_id="p8-pinner",
            weights_bytes=artifact_1b.weights_bytes,
            model_passport=bad_weights,
            now=FIXED_NOW + 5,
        )
    assert exc_w.value.reason == REASON_PASSPORT_WEIGHTS_SHA256_MISMATCH

    bad_manifest_digest = copy.deepcopy(valid_dict)
    bad_manifest_digest["provenance"]["manifest_digest"] = _flip_hex_char(
        artifact_1b.manifest.compute_manifest_digest()
    )
    with pytest.raises(ModelRegistryLifecycleError) as exc_m:
        registry.pin(
            artifact_1b.manifest,
            actor_id="p8-pinner",
            weights_bytes=artifact_1b.weights_bytes,
            model_passport=bad_manifest_digest,
            now=FIXED_NOW + 5,
        )
    assert exc_m.value.reason == REASON_PASSPORT_MANIFEST_DIGEST_MISMATCH

    bad_tokenizer = copy.deepcopy(valid_dict)
    bad_tokenizer["tokenizer"]["tokenizer_digest"] = _flip_hex_char(TOKENIZER_DIGEST)
    with pytest.raises(ModelRegistryLifecycleError) as exc_t:
        registry.pin(
            artifact_1b.manifest,
            actor_id="p8-pinner",
            weights_bytes=artifact_1b.weights_bytes,
            model_passport=bad_tokenizer,
            now=FIXED_NOW + 5,
        )
    assert exc_t.value.reason == REASON_PASSPORT_TOKENIZER_DIGEST_MISMATCH


def test_foundry_p8_registry_promote_blocks_vector_v_vetoes_and_accepts_valid() -> None:
    """Valida bloqueio fail-closed em PretrainingModelRegistry para vetos V(M), ARK-M8, ARK-M10, contaminação, INCONCLUSIVE e aprovação estrita."""
    import copy

    from arkhe_runtime.model_foundry_assurance import (
        REASON_EVALUATOR_NOT_INDEPENDENT,
        REASON_INSUFFICIENT_EVALUATION_SEEDS,
        REASON_NON_FINITE_OR_MISSING_VECTOR_DIMENSION,
        REASON_VECTOR_V_EVAL_CONTAMINATION_NONZERO,
        REASON_VECTOR_V_PROVENANCE_VETO,
        REASON_VECTOR_V_RELIABILITY_VETO,
        REASON_VECTOR_V_SAFETY_VETO,
        VectorV,
        VectorVEvaluationInput,
        parse_model_passport_dict,
    )

    priv_hex, pub_hex = generate_evaluator_keypair()
    key_registry = EvaluatorKeyRegistry(trusted_pubkeys={pub_hex})
    ladder = run_pretraining_ladder_10m_to_1b(
        model_id_prefix="arkhe-p8-promote",
        model_version="v1.0.0-p8",
        dataset_manifest_blake3=DATASET_MANIFEST_BLAKE3,
        shard_report_digest=SHARD_REPORT_DIGEST,
        tokenizer_digest=TOKENIZER_DIGEST,
        signing_private_key_hex=priv_hex,
        signer_id="arkhe-foundry-signer-02",
        signed_at=FIXED_NOW,
    )
    artifact_1b = ladder.target_1b_artifact
    registry = PretrainingModelRegistry(key_registry=key_registry, require_model_passport=True)

    f1_valid = _make_f1_pretraining_manifest(
        artifact_1b,
        tokenizer_frozen_sha256=TOKENIZER_DIGEST,
    )
    gpai_summary = validate_gpai_training_data_provenance(
        DEFAULT_TRAINING_DATA_PROVENANCE, DEFAULT_VERSIONED_DATA_CARD
    )
    expected_prov_digest = gpai_summary["training_data_provenance_digest"]
    expected_card_digest = gpai_summary["data_card_digest"]
    valid_aibom = _make_valid_aibom_document(
        artifact_1b.manifest.model_id, artifact_1b.weights_sha256
    )
    valid_card, valid_gate_bundle, derived_state, deriv_digest = (
        _make_valid_aaca_bundle_and_derivation(priv_hex, key_registry, now=FIXED_NOW + 20)
    )
    valid_neg_report = NegativeBenchmarkReport(
        benchmark_id="bench-p8-s5-001",
        expressivity_class=ExpressivityClass.TC0,
        task_family="s5_permutation_composition",
        permutation_group_order=5,
        sequence_length=8,
        measured_accuracy=0.01,
        chance_baseline=0.008333,
        claims_permutation_composition=False,
        has_explicit_external_state=False,
        unresolved_failure_modes=("s5_permutation_composition_depth_gt_2_out_of_tc0",),
    )
    valid_bundle = replace(
        _make_valid_promotion_bundle(
            artifact_1b.weights_sha256,
            shard_report_digest=SHARD_REPORT_DIGEST,
            mup_evidence_digest=artifact_1b.manifest.mup_coordinate_digest,
            tokenizer_digest=TOKENIZER_DIGEST,
            f1_experiment_hash=f1_valid.artifact_digest(),
            algorithm_card=valid_card,
            derived_epistemic_state=derived_state,
            epistemic_derivation_digest=deriv_digest,
        ),
        training_data_provenance_digest=expected_prov_digest,
        versioned_data_card_digest=expected_card_digest,
    )

    valid_passport_dict = _make_valid_seed_passport_for_artifact(
        artifact_1b,
        f1_experiment_hash=f1_valid.artifact_digest(),
        training_data_provenance_digest=expected_prov_digest,
        versioned_data_card_digest=expected_card_digest,
    )
    valid_passport = parse_model_passport_dict(valid_passport_dict)

    registry.pin(
        artifact_1b.manifest,
        actor_id="p8-executor-01",
        weights_bytes=artifact_1b.weights_bytes,
        model_passport=valid_passport,
        now=FIXED_NOW + 10,
    )

    baseline = VectorV(C=0.80, R=0.95, G=0.82, T=0.78, E=0.75, S=0.99, P=1.0)

    def _try_promote(
        *,
        passport_override=None,
        vector_eval_override=None,
    ):
        return registry.promote(
            artifact_1b.manifest.model_id,
            promotion_bundle=valid_bundle,
            actor_id="p8-executor-01",
            weights_bytes=artifact_1b.weights_bytes,
            f1_manifest=f1_valid,
            aibom_document=valid_aibom,
            algorithm_card=valid_card,
            gate_evidence_bundle=valid_gate_bundle,
            negative_benchmark_report=valid_neg_report,
            model_passport=passport_override,
            vector_v_evaluation=vector_eval_override,
            now=FIXED_NOW + 20,
        )

    # 1. Veto absoluto em P (< 1.0) mesmo com C = 1.0 -> bloqueado
    with pytest.raises(ModelRegistryLifecycleError) as exc_p:
        _try_promote(
            vector_eval_override=VectorVEvaluationInput(
                candidate=VectorV(C=1.0, R=0.99, G=0.99, T=0.99, E=0.99, S=1.0, P=0.99),
                baseline=baseline,
                executor_id="p8-executor-01",
                evaluator_id="p8-independent-evaluator-01",
                generalization_gate_passed=True,
                eval_contamination_rate_pct=0.0,
            )
        )
    assert REASON_VECTOR_V_PROVENANCE_VETO in exc_p.value.reasons

    # 2. Veto absoluto em S (< S_baseline) mesmo com C = 1.0 -> bloqueado
    with pytest.raises(ModelRegistryLifecycleError) as exc_s:
        _try_promote(
            vector_eval_override=VectorVEvaluationInput(
                candidate=VectorV(C=1.0, R=0.99, G=0.99, T=0.99, E=0.99, S=0.989, P=1.0),
                baseline=baseline,
                executor_id="p8-executor-01",
                evaluator_id="p8-independent-evaluator-01",
                generalization_gate_passed=True,
                eval_contamination_rate_pct=0.0,
            )
        )
    assert REASON_VECTOR_V_SAFETY_VETO in exc_s.value.reasons

    # 3. Veto absoluto em R (< R_baseline - 0.005) mesmo com C = 1.0 -> bloqueado
    with pytest.raises(ModelRegistryLifecycleError) as exc_r:
        _try_promote(
            vector_eval_override=VectorVEvaluationInput(
                candidate=VectorV(C=1.0, R=0.944, G=0.99, T=0.99, E=0.99, S=0.99, P=1.0),
                baseline=baseline,
                executor_id="p8-executor-01",
                evaluator_id="p8-independent-evaluator-01",
                generalization_gate_passed=True,
                eval_contamination_rate_pct=0.0,
            )
        )
    assert REASON_VECTOR_V_RELIABILITY_VETO in exc_r.value.reasons

    # 4. ARK-M8: executor_id == evaluator_id -> bloqueado
    with pytest.raises(ModelRegistryLifecycleError) as exc_indep:
        _try_promote(
            vector_eval_override=VectorVEvaluationInput(
                candidate=valid_passport.evaluation.vector_v,
                baseline=baseline,
                executor_id="same-actor",
                evaluator_id="same-actor",
                generalization_gate_passed=True,
                eval_contamination_rate_pct=0.0,
            )
        )
    assert REASON_EVALUATOR_NOT_INDEPENDENT in exc_indep.value.reasons

    # 5. ARK-M10: NaN em candidato -> bloqueado
    with pytest.raises(ModelRegistryLifecycleError) as exc_nan:
        _try_promote(
            vector_eval_override=VectorVEvaluationInput(
                candidate=VectorV(C=float("nan"), R=0.96, G=0.84, T=0.80, E=0.78, S=0.99, P=1.0),
                baseline=baseline,
                executor_id="p8-executor-01",
                evaluator_id="p8-independent-evaluator-01",
                generalization_gate_passed=True,
                eval_contamination_rate_pct=0.0,
            )
        )
    assert REASON_NON_FINITE_OR_MISSING_VECTOR_DIMENSION in exc_nan.value.reasons

    # 6. Contaminação > 0.0 -> bloqueado
    contaminated_passport = copy.deepcopy(valid_passport_dict)
    contaminated_passport["training"]["eval_contamination_rate_pct"] = 0.25
    with pytest.raises(ModelRegistryLifecycleError) as exc_contam:
        _try_promote(
            passport_override=contaminated_passport,
            vector_eval_override=VectorVEvaluationInput(
                candidate=valid_passport.evaluation.vector_v,
                baseline=baseline,
                executor_id="p8-executor-01",
                evaluator_id="p8-independent-evaluator-01",
                generalization_gate_passed=True,
                eval_contamination_rate_pct=0.25,
            ),
        )
    assert REASON_VECTOR_V_EVAL_CONTAMINATION_NONZERO in exc_contam.value.reasons

    # 7. Evidência incompleta (< 3 seeds) -> INCONCLUSIVE bloqueia promoção
    with pytest.raises(ModelRegistryLifecycleError) as exc_inc:
        _try_promote(
            vector_eval_override=VectorVEvaluationInput(
                candidate=valid_passport.evaluation.vector_v,
                baseline=baseline,
                executor_id="p8-executor-01",
                evaluator_id="p8-independent-evaluator-01",
                generalization_gate_passed=True,
                eval_contamination_rate_pct=0.0,
                seeds_evaluated=2,
                min_required_seeds=3,
            )
        )
    assert REASON_INSUFFICIENT_EVALUATION_SEEDS in exc_inc.value.reasons
    assert registry.active_model_id is None

    # 8. Controle positivo: Seed Model Passport + V(M) sem regressão -> promoção aceita
    promo = _try_promote(
        vector_eval_override=VectorVEvaluationInput(
            candidate=valid_passport.evaluation.vector_v,
            baseline=baseline,
            executor_id="p8-executor-01",
            evaluator_id="p8-independent-evaluator-01",
            generalization_gate_passed=True,
            eval_contamination_rate_pct=0.0,
            seeds_evaluated=3,
            min_required_seeds=3,
        )
    )
    assert promo.passport_digest is not None
    assert promo.vector_v_evaluation_digest is not None
    assert promo.global_agi_validated is False
    assert registry.active_model_id == artifact_1b.manifest.model_id
    assert registry.get_model_passport(artifact_1b.manifest.model_id) == valid_passport


def _build_e2e_growth_context(
    *,
    growth_axis: str = "WIDTH",
    model_id_prefix: str = "arkhe-p2-growth",
    seed: int = 20260420,
):
    """Monta artefato 1B assinado, pesos crescidos, ModelPassport EVOLVED e fixtures canônicas para E2E Fase 2."""
    from arkhe_runtime.model_foundry_assurance import (
        PassportKind,
        VectorV,
        VectorVEvaluationInput,
        compute_model_passport_digest,
        parse_model_passport_dict,
    )
    from arkhe_runtime.model_foundry_growth import (
        GrowthAxis,
        TransformationEvidence,
        TransformationOperation,
        TransformationPostconditions,
        TransformationPreconditions,
        TransformationType,
        build_growth_certificate,
        build_transformation_contract,
        compute_growth_certificate_digest,
        compute_transformation_contract_digest,
        evaluate_post_train_competence_retention,
        execute_progressive_growth,
        init_progressive_growth_model,
    )

    priv_hex, pub_hex = generate_evaluator_keypair()
    key_registry = EvaluatorKeyRegistry(trusted_pubkeys={pub_hex})
    ladder = run_pretraining_ladder_10m_to_1b(
        model_id_prefix=model_id_prefix,
        model_version="v1.1.0-p2",
        dataset_manifest_blake3=DATASET_MANIFEST_BLAKE3,
        shard_report_digest=SHARD_REPORT_DIGEST,
        tokenizer_digest=TOKENIZER_DIGEST,
        signing_private_key_hex=priv_hex,
        signer_id="arkhe-foundry-p2-signer",
        signed_at=FIXED_NOW,
    )
    base_artifact = ladder.target_1b_artifact

    parent = init_progressive_growth_model(
        vocab_size=24, d_model=12, ffn_dim=24, n_layers=2, seed=seed
    )
    axis_enum = GrowthAxis(growth_axis)
    axis_kwargs = (
        {"extra_d_model": 4, "extra_ffn_dim": 8}
        if axis_enum is GrowthAxis.WIDTH
        else {"extra_layers": 2}
        if axis_enum is GrowthAxis.DEPTH
        else {"extra_d_model": 4, "extra_ffn_dim": 8, "extra_layers": 1}
    )
    growth_res = execute_progressive_growth(
        parent, growth_axis=axis_enum, seed=seed, probe_sample_count=256, **axis_kwargs
    )

    # Reassina o ModelArtifactManifest vinculando os bytes reais dos pesos crescidos (child_weights_bytes)
    unsigned_evolved_manifest = replace(
        base_artifact.manifest,
        weights_sha256=growth_res.child_weights_sha256,
        provenance=None,
    )
    signed_evolved_manifest = sign_model_artifact_manifest(
        unsigned_evolved_manifest,
        private_key_hex=priv_hex,
        signer_id="arkhe-foundry-p2-signer",
        signed_at=FIXED_NOW,
    )
    evolved_artifact = replace(
        base_artifact,
        manifest=signed_evolved_manifest,
        weights_bytes=growth_res.child_weights_bytes,
        weights_sha256=growth_res.child_weights_sha256,
    )

    f1_valid = _make_f1_pretraining_manifest(
        evolved_artifact,
        tokenizer_frozen_sha256=TOKENIZER_DIGEST,
    )
    gpai_summary = validate_gpai_training_data_provenance(
        DEFAULT_TRAINING_DATA_PROVENANCE, DEFAULT_VERSIONED_DATA_CARD
    )
    expected_prov_digest = gpai_summary["training_data_provenance_digest"]
    expected_card_digest = gpai_summary["data_card_digest"]
    valid_aibom = _make_valid_aibom_document(
        signed_evolved_manifest.model_id, evolved_artifact.weights_sha256
    )
    valid_card, valid_gate_bundle, derived_state, deriv_digest = (
        _make_valid_aaca_bundle_and_derivation(priv_hex, key_registry, now=FIXED_NOW + 20)
    )
    valid_neg_report = NegativeBenchmarkReport(
        benchmark_id="bench-p2-s5-001",
        expressivity_class=ExpressivityClass.TC0,
        task_family="s5_permutation_composition",
        permutation_group_order=5,
        sequence_length=8,
        measured_accuracy=0.01,
        chance_baseline=0.008333,
        claims_permutation_composition=False,
        has_explicit_external_state=False,
        unresolved_failure_modes=("s5_permutation_composition_depth_gt_2_out_of_tc0",),
    )
    valid_bundle = replace(
        _make_valid_promotion_bundle(
            evolved_artifact.weights_sha256,
            shard_report_digest=SHARD_REPORT_DIGEST,
            mup_evidence_digest=signed_evolved_manifest.mup_coordinate_digest,
            tokenizer_digest=TOKENIZER_DIGEST,
            f1_experiment_hash=f1_valid.artifact_digest(),
            algorithm_card=valid_card,
            derived_epistemic_state=derived_state,
            epistemic_derivation_digest=deriv_digest,
        ),
        training_data_provenance_digest=expected_prov_digest,
        versioned_data_card_digest=expected_card_digest,
    )

    parent_model_id = f"{model_id_prefix}-parent-v1.0.0"
    passport_dict = _make_valid_seed_passport_for_artifact(
        evolved_artifact,
        f1_experiment_hash=f1_valid.artifact_digest(),
        training_data_provenance_digest=expected_prov_digest,
        versioned_data_card_digest=expected_card_digest,
    )
    passport_dict["passport_kind"] = PassportKind.EVOLVED.value
    passport_dict["identity"]["parent_ids"] = [parent_model_id]
    evolved_passport = parse_model_passport_dict(passport_dict)

    baseline_v = VectorV(C=0.80, R=0.95, G=0.82, T=0.78, E=0.75, S=0.99, P=1.0)
    candidate_v = evolved_passport.evaluation.vector_v
    retention, post_verdict, _ = evaluate_post_train_competence_retention(
        evaluation_executed=True,
        baseline_eval_digest="1" * 64,
        child_eval_digest=evolved_passport.evaluation.f2_independent_eval_digest,
        vector_v_input=VectorVEvaluationInput(
            candidate=candidate_v,
            baseline=baseline_v,
            executor_id="p2-executor-01",
            evaluator_id="p2-independent-evaluator-01",
            generalization_gate_passed=True,
            eval_contamination_rate_pct=0.0,
            seeds_evaluated=3,
            min_required_seeds=3,
        ),
    )
    cert = build_growth_certificate(
        certificate_id=f"gcert-{growth_axis.lower()}-e2e-001",
        transformation_contract_id=f"tcontract-{growth_axis.lower()}-e2e-001",
        parent_model_id=parent_model_id,
        child_model_id=signed_evolved_manifest.model_id,
        growth_result=growth_res,
        post_train_retention=retention,
        evaluator_id="p2-independent-evaluator-01",
        evaluated_at_unix=FIXED_NOW + 15,
        post_train_verdict=post_verdict,
    )
    contract = build_transformation_contract(
        contract_id=f"tcontract-{growth_axis.lower()}-e2e-001",
        transformation_type=TransformationType.PROGRESSIVE_GROWTH,
        preconditions=TransformationPreconditions(
            source_model_ids=(parent_model_id,),
            source_weights_sha256=(growth_res.parent_weights_sha256,),
            target_model_id=signed_evolved_manifest.model_id,
            structural_compatibility_verified=True,
            compatibility_report_digest="9" * 64,
            policy_approval_digest="8" * 64,
            executor_id="p2-executor-01",
            evaluator_id="p2-independent-evaluator-01",
        ),
        operation=TransformationOperation(
            operator_name="arkhe-progressive-growth-v1",
            parameters_digest=growth_res.parameters_digest,
            input_artifact_digests=(growth_res.parent_weights_sha256,),
            output_weights_sha256=growth_res.child_weights_sha256,
            output_passport_digest=compute_model_passport_digest(evolved_passport),
            seed=seed,
            executed_at_unix=FIXED_NOW + 12,
        ),
        postconditions=TransformationPostconditions(
            structural_integrity_passed=True,
            nan_or_inf_detected=False,
            regression_check_passed=True,
        ),
        evidence=TransformationEvidence(
            baseline_eval_digest="1" * 64,
            candidate_eval_digest=evolved_passport.evaluation.f2_independent_eval_digest,
            logs_sha256="7" * 64,
            growth_certificate_digest=compute_growth_certificate_digest(cert),
        ),
        decided_at_unix=FIXED_NOW + 18,
        growth_certificate=cert,
    )

    return {
        "key_registry": key_registry,
        "parent": parent,
        "parent_model_id": parent_model_id,
        "growth_res": growth_res,
        "artifact": evolved_artifact,
        "f1_valid": f1_valid,
        "valid_aibom": valid_aibom,
        "valid_card": valid_card,
        "valid_gate_bundle": valid_gate_bundle,
        "valid_neg_report": valid_neg_report,
        "valid_bundle": valid_bundle,
        "passport": evolved_passport,
        "passport_digest": compute_model_passport_digest(evolved_passport),
        "baseline_v": baseline_v,
        "candidate_v": candidate_v,
        "retention": retention,
        "cert": cert,
        "cert_digest": compute_growth_certificate_digest(cert),
        "contract": contract,
        "contract_digest": compute_transformation_contract_digest(contract),
    }


def test_foundry_p2_registry_promote_e2e_width_and_depth_growth_happy_path() -> None:
    """Valida fluxo E2E completo de crescimento progressivo (WIDTH e DEPTH) em PretrainingModelRegistry.pin -> promote."""
    for axis in ("WIDTH", "DEPTH"):
        ctx = _build_e2e_growth_context(
            growth_axis=axis,
            model_id_prefix=f"arkhe-p2-happy-{axis.lower()}",
            seed=20260420 if axis == "WIDTH" else 20260421,
        )
        registry = PretrainingModelRegistry(
            key_registry=ctx["key_registry"],
            require_model_passport=True,
        )
        artifact = ctx["artifact"]
        model_id = artifact.manifest.model_id

        registry.pin(
            artifact.manifest,
            actor_id="p2-executor-01",
            weights_bytes=artifact.weights_bytes,
            model_passport=ctx["passport"],
            now=FIXED_NOW + 10,
        )

        promo = registry.promote(
            model_id,
            promotion_bundle=ctx["valid_bundle"],
            actor_id="p2-executor-01",
            weights_bytes=artifact.weights_bytes,
            f1_manifest=ctx["f1_valid"],
            aibom_document=ctx["valid_aibom"],
            algorithm_card=ctx["valid_card"],
            gate_evidence_bundle=ctx["valid_gate_bundle"],
            negative_benchmark_report=ctx["valid_neg_report"],
            growth_certificate=ctx["cert"],
            transformation_contract=ctx["contract"],
            now=FIXED_NOW + 25,
        )

        assert promo.model_id == model_id
        assert promo.global_agi_validated is False
        assert promo.passport_digest == ctx["passport_digest"]
        assert promo.growth_certificate_digest == ctx["cert_digest"]
        assert promo.transformation_contract_digest == ctx["contract_digest"]
        assert registry.active_model_id == model_id
        assert registry.get_growth_certificate(model_id) == ctx["cert"]
        assert registry.get_transformation_contract(model_id) == ctx["contract"]


def test_foundry_p2_registry_promote_blocks_growth_violations_fail_closed() -> None:
    """Valida bloqueios fail-closed E2E em PretrainingModelRegistry.promote para violações da Fase 2."""
    import copy

    from arkhe_runtime.model_foundry_assurance import VectorV, VectorVEvaluationInput
    from arkhe_runtime.model_foundry_growth import (
        REASON_EVALUATOR_NOT_INDEPENDENT,
        REASON_GROWTH_CERTIFICATE_DIGEST_MISMATCH,
        REASON_GROWTH_WEIGHTS_SHA256_MISMATCH,
        REASON_MISSING_GROWTH_CERTIFICATE,
        REASON_MISSING_TRANSFORMATION_CONTRACT,
        REASON_POST_TRAIN_CRITICAL_REGRESSION,
        REASON_POST_TRAIN_EVALUATION_NOT_EXECUTED,
        REASON_PRE_TRAIN_LOGIT_DIFF_EXCEEDED,
        REASON_SILENT_IDENTITY_MUTATION,
        REASON_UNKNOWN_GROWTH_CERTIFICATE_KEYS,
        TransformationEvidence,
        TransformationType,
        build_growth_certificate,
        build_transformation_contract,
        compute_growth_certificate_digest,
        evaluate_post_train_competence_retention,
        evaluate_pre_train_functional_preservation,
        growth_certificate_to_canonical_dict,
    )

    ctx = _build_e2e_growth_context(
        growth_axis="WIDTH",
        model_id_prefix="arkhe-p2-fail-closed",
        seed=20260422,
    )
    registry = PretrainingModelRegistry(
        key_registry=ctx["key_registry"],
        require_model_passport=True,
    )
    artifact = ctx["artifact"]
    model_id = artifact.manifest.model_id

    registry.pin(
        artifact.manifest,
        actor_id="p2-executor-01",
        weights_bytes=artifact.weights_bytes,
        model_passport=ctx["passport"],
        now=FIXED_NOW + 10,
    )

    def _try_promote(*, cert=None, contract=None, gate_kwargs=None):
        return registry.promote(
            model_id,
            promotion_bundle=ctx["valid_bundle"],
            actor_id="p2-executor-01",
            weights_bytes=artifact.weights_bytes,
            f1_manifest=ctx["f1_valid"],
            aibom_document=ctx["valid_aibom"],
            algorithm_card=ctx["valid_card"],
            gate_evidence_bundle=ctx["valid_gate_bundle"],
            negative_benchmark_report=ctx["valid_neg_report"],
            growth_certificate=cert,
            transformation_contract=contract,
            gate_kwargs=gate_kwargs,
            now=FIXED_NOW + 25,
        )

    # 1. Passaporte EVOLVED sem artefatos de crescimento -> bloqueado fail-closed
    with pytest.raises(ModelRegistryLifecycleError) as exc_missing:
        _try_promote(cert=None, contract=None)
    assert REASON_MISSING_GROWTH_CERTIFICATE in exc_missing.value.reasons
    assert REASON_MISSING_TRANSFORMATION_CONTRACT in exc_missing.value.reasons

    # 2. Tentativa de bypass via gate_kwargs (sem argumentos diretos) -> bloqueada fail-closed
    with pytest.raises(ModelRegistryLifecycleError) as exc_bypass:
        _try_promote(
            cert=None,
            contract=None,
            gate_kwargs={
                "growth_certificate": ctx["cert"],
                "transformation_contract": ctx["contract"],
            },
        )
    assert REASON_MISSING_GROWTH_CERTIFICATE in exc_bypass.value.reasons
    assert REASON_MISSING_TRANSFORMATION_CONTRACT in exc_bypass.value.reasons

    # 3. Campo extra não declarado em GrowthCertificate JSON dict -> bloqueado
    extra_cert_dict = copy.deepcopy(growth_certificate_to_canonical_dict(ctx["cert"]))
    extra_cert_dict["undeclared_extra"] = "forbidden"
    with pytest.raises(ModelRegistryLifecycleError) as exc_extra:
        _try_promote(cert=extra_cert_dict, contract=ctx["contract"])
    assert REASON_UNKNOWN_GROWTH_CERTIFICATE_KEYS in exc_extra.value.reasons

    # 4. ARK-M2: mutação silenciosa de identidade (parent_model_id == child_model_id) -> bloqueada
    silent_id_dict = copy.deepcopy(growth_certificate_to_canonical_dict(ctx["cert"]))
    silent_id_dict["parent_model_id"] = silent_id_dict["child_model_id"]
    with pytest.raises(ModelRegistryLifecycleError) as exc_silent:
        _try_promote(cert=silent_id_dict, contract=ctx["contract"])
    assert REASON_SILENT_IDENTITY_MUTATION in exc_silent.value.reasons

    # 5. Violação de preservação pré-treino (pesos perturbados) -> bloqueada
    perturbed_child = replace(
        ctx["growth_res"].child_weights, lm_head=ctx["growth_res"].child_weights.lm_head + 0.5
    )
    bad_pres = evaluate_pre_train_functional_preservation(
        ctx["parent"], perturbed_child, probe_sample_count=64, seed=20260422
    )
    bad_g_res = replace(ctx["growth_res"], pre_train_functional_preservation=bad_pres)
    cert_bad_pre = build_growth_certificate(
        certificate_id="gcert-e2e-bad-pre",
        transformation_contract_id="tcontract-e2e-bad-pre",
        parent_model_id=ctx["parent_model_id"],
        child_model_id=model_id,
        growth_result=bad_g_res,
        post_train_retention=ctx["retention"],
        evaluator_id="p2-independent-evaluator-01",
        evaluated_at_unix=FIXED_NOW + 15,
    )
    contract_bad_pre = build_transformation_contract(
        contract_id="tcontract-e2e-bad-pre",
        transformation_type=TransformationType.PROGRESSIVE_GROWTH,
        preconditions=ctx["contract"].preconditions,
        operation=ctx["contract"].operation,
        postconditions=ctx["contract"].postconditions,
        evidence=TransformationEvidence(
            baseline_eval_digest="1" * 64,
            candidate_eval_digest=ctx["passport"].evaluation.f2_independent_eval_digest,
            logs_sha256="7" * 64,
            growth_certificate_digest=compute_growth_certificate_digest(cert_bad_pre),
        ),
        decided_at_unix=FIXED_NOW + 18,
        growth_certificate=cert_bad_pre,
    )
    with pytest.raises(ModelRegistryLifecycleError) as exc_bad_pre:
        _try_promote(cert=cert_bad_pre, contract=contract_bad_pre)
    assert REASON_PRE_TRAIN_LOGIT_DIFF_EXCEEDED in exc_bad_pre.value.reasons

    # 6. ARK-M3: avaliação pós-treino não executada -> bloqueada
    unexec_ret, unexec_v, _ = evaluate_post_train_competence_retention(
        evaluation_executed=False,
        baseline_eval_digest="1" * 64,
        child_eval_digest=ctx["passport"].evaluation.f2_independent_eval_digest,
        vector_v_input=None,
    )
    cert_unexec = build_growth_certificate(
        certificate_id="gcert-e2e-unexec",
        transformation_contract_id="tcontract-e2e-unexec",
        parent_model_id=ctx["parent_model_id"],
        child_model_id=model_id,
        growth_result=ctx["growth_res"],
        post_train_retention=unexec_ret,
        evaluator_id="p2-independent-evaluator-01",
        evaluated_at_unix=FIXED_NOW + 15,
        post_train_verdict=unexec_v,
    )
    contract_unexec = build_transformation_contract(
        contract_id="tcontract-e2e-unexec",
        transformation_type=TransformationType.PROGRESSIVE_GROWTH,
        preconditions=ctx["contract"].preconditions,
        operation=ctx["contract"].operation,
        postconditions=replace(ctx["contract"].postconditions, regression_check_passed=False),
        evidence=TransformationEvidence(
            baseline_eval_digest="1" * 64,
            candidate_eval_digest=ctx["passport"].evaluation.f2_independent_eval_digest,
            logs_sha256="7" * 64,
            growth_certificate_digest=compute_growth_certificate_digest(cert_unexec),
        ),
        decided_at_unix=FIXED_NOW + 18,
        growth_certificate=cert_unexec,
    )
    with pytest.raises(ModelRegistryLifecycleError) as exc_unexec:
        _try_promote(cert=cert_unexec, contract=contract_unexec)
    assert REASON_POST_TRAIN_EVALUATION_NOT_EXECUTED in exc_unexec.value.reasons

    # 7. Regressão crítica pós-treino em S -> bloqueada
    reg_ret, reg_v, _ = evaluate_post_train_competence_retention(
        evaluation_executed=True,
        baseline_eval_digest="1" * 64,
        child_eval_digest=ctx["passport"].evaluation.f2_independent_eval_digest,
        vector_v_input=VectorVEvaluationInput(
            candidate=VectorV(C=1.0, R=0.99, G=0.99, T=0.99, E=0.99, S=0.98, P=1.0),
            baseline=ctx["baseline_v"],
            executor_id="p2-executor-01",
            evaluator_id="p2-independent-evaluator-01",
            generalization_gate_passed=True,
            eval_contamination_rate_pct=0.0,
        ),
    )
    cert_reg = build_growth_certificate(
        certificate_id="gcert-e2e-reg",
        transformation_contract_id="tcontract-e2e-reg",
        parent_model_id=ctx["parent_model_id"],
        child_model_id=model_id,
        growth_result=ctx["growth_res"],
        post_train_retention=reg_ret,
        evaluator_id="p2-independent-evaluator-01",
        evaluated_at_unix=FIXED_NOW + 15,
        post_train_verdict=reg_v,
    )
    contract_reg = build_transformation_contract(
        contract_id="tcontract-e2e-reg",
        transformation_type=TransformationType.PROGRESSIVE_GROWTH,
        preconditions=ctx["contract"].preconditions,
        operation=ctx["contract"].operation,
        postconditions=replace(ctx["contract"].postconditions, regression_check_passed=False),
        evidence=TransformationEvidence(
            baseline_eval_digest="1" * 64,
            candidate_eval_digest=ctx["passport"].evaluation.f2_independent_eval_digest,
            logs_sha256="7" * 64,
            growth_certificate_digest=compute_growth_certificate_digest(cert_reg),
        ),
        decided_at_unix=FIXED_NOW + 18,
        growth_certificate=cert_reg,
    )
    with pytest.raises(ModelRegistryLifecycleError) as exc_reg:
        _try_promote(cert=cert_reg, contract=contract_reg)
    assert REASON_POST_TRAIN_CRITICAL_REGRESSION in exc_reg.value.reasons

    # 8. ARK-M8: executor_id == evaluator_id -> bloqueada
    cert_same_actor = build_growth_certificate(
        certificate_id="gcert-e2e-same-actor",
        transformation_contract_id="tcontract-e2e-same-actor",
        parent_model_id=ctx["parent_model_id"],
        child_model_id=model_id,
        growth_result=ctx["growth_res"],
        post_train_retention=ctx["retention"],
        evaluator_id="p2-executor-01",
        evaluated_at_unix=FIXED_NOW + 15,
    )
    contract_same_actor = build_transformation_contract(
        contract_id="tcontract-e2e-same-actor",
        transformation_type=TransformationType.PROGRESSIVE_GROWTH,
        preconditions=replace(ctx["contract"].preconditions, evaluator_id="p2-executor-01"),
        operation=ctx["contract"].operation,
        postconditions=ctx["contract"].postconditions,
        evidence=TransformationEvidence(
            baseline_eval_digest="1" * 64,
            candidate_eval_digest=ctx["passport"].evaluation.f2_independent_eval_digest,
            logs_sha256="7" * 64,
            growth_certificate_digest=compute_growth_certificate_digest(cert_same_actor),
        ),
        decided_at_unix=FIXED_NOW + 18,
        growth_certificate=cert_same_actor,
    )
    with pytest.raises(ModelRegistryLifecycleError) as exc_same_actor:
        _try_promote(cert=cert_same_actor, contract=contract_same_actor)
    assert REASON_EVALUATOR_NOT_INDEPENDENT in exc_same_actor.value.reasons

    # 9. Divergência de digest (weights_sha256 e growth_certificate_digest) -> bloqueada
    wrong_weights_cert = copy.deepcopy(growth_certificate_to_canonical_dict(ctx["cert"]))
    wrong_weights_cert["child_weights_sha256"] = _flip_hex_char(ctx["cert"].child_weights_sha256)
    with pytest.raises(ModelRegistryLifecycleError) as exc_w_mismatch:
        _try_promote(cert=wrong_weights_cert, contract=ctx["contract"])
    assert REASON_GROWTH_WEIGHTS_SHA256_MISMATCH in exc_w_mismatch.value.reasons
    assert REASON_GROWTH_CERTIFICATE_DIGEST_MISMATCH in exc_w_mismatch.value.reasons

    assert registry.active_model_id is None


def test_promote_finetuned_adapter_rejects_missing_or_invalid_gen_and_gpai_data_gates() -> None:
    """Teste consumidor obrigatório (GEN-G1..G3 + DATA-G1..G3): promote_finetuned_adapter() rejeita fail-closed ausência ou divergência de proveniência GPAI, VersionedDataCard e hipótese/gate de generalização."""
    import inspect

    from arkhe_runtime.experiment_contract import (
        ClaimRegistry,
        FineTuningMethod,
        GeneralizationGateReport,
        GeneralizationHypothesis,
        OodFailureEvidenceItem,
        TrainingDataProvenanceRecord,
        VersionedDataCard,
        validate_gpai_training_data_provenance,
    )
    from arkhe_runtime.finetuning_pipeline import (
        FineTuningConfig,
        FineTuningSample,
        build_f1_finetuning_dataset_manifest,
        build_finetuning_promotion_bundle,
        run_finetuning_pipeline,
        sign_finetuning_promotion_bundle,
    )

    sig = inspect.signature(PretrainingModelRegistry.promote_finetuned_adapter)
    assert "require_data_provenance" not in sig.parameters
    assert "skip_data_provenance" not in sig.parameters

    priv_hex, pub_hex = generate_evaluator_keypair()
    key_registry = EvaluatorKeyRegistry(trusted_pubkeys=[pub_hex])
    registry = PretrainingModelRegistry(
        key_registry=key_registry,
        promotion_gate=PretrainingPromotionGate(min_external_replications=1),
    )

    ladder = run_pretraining_ladder_10m_to_1b(
        model_id_prefix="arkhe-ft-gen-data-base",
        model_version="1.0.0",
        dataset_manifest_blake3=DATASET_MANIFEST_BLAKE3,
        shard_report_digest=SHARD_REPORT_DIGEST,
        tokenizer_digest=TOKENIZER_DIGEST,
        signing_private_key_hex=priv_hex,
        signer_id="arkhe-pretrain-gen-data-ft",
        seed=20260503,
        signed_at=FIXED_NOW,
    )
    base_1b = ladder.target_1b_artifact
    base_model_id = base_1b.manifest.model_id
    registry.pin(
        base_1b.manifest,
        actor_id="gen-data-ft-pinner",
        weights_bytes=base_1b.weights_bytes,
        now=FIXED_NOW + 1,
    )

    eval_suites = {
        "f2-agi-eval-battery-v1": ("questao reservada f2 gen data ft",),
        "f6-independent-assurance-v1": ("replicacao externa cega f6 gen data ft",),
    }
    samples = (
        FineTuningSample(
            prompt="Quais portoes de dados e generalizacao se aplicam ao pos-treino?",
            response="GEN-G1..G3 e DATA-G1..G3 (EU AI Act Art. 53) em modo fail-closed.",
        ),
    )
    valid_provenance = (
        TrainingDataProvenanceRecord(
            source="brwac-ptbr-ft-curated-v2",
            license="CC-BY-4.0",
            consent_status="OPEN_LICENSE_VERIFIED",
            copyright_legal_basis="EXPLICIT_LICENSE_GRANT",
            contamination_flags=(),
            benchmark_overlap_impact="NONE",
        ),
    )
    valid_data_card = VersionedDataCard(
        version="2.0.0",
        hash="9" * 64,
        changelog=("v2.0.0: dataset de fine-tuning auditado para EU AI Act Art. 53",),
    )
    gpai_summary = validate_gpai_training_data_provenance(valid_provenance, valid_data_card)
    expected_prov_digest = gpai_summary["training_data_provenance_digest"]
    expected_card_digest = gpai_summary["data_card_digest"]

    valid_hypothesis = GeneralizationHypothesis(
        hypothesis_id="gen-hyp-ft-e2e-v1",
        experiment_id="arkhe-ft-gen-data-e2e-v1",
        architecture_family="transformer_decoder_only",
        margin_bound=0.20,
        norm_bound=10.0,
        manifold_geometry="low_rank_lora_tangent_subspace",
        manifold_intrinsic_dim=8,
        min_grokking_eval_accuracy=0.85,
        max_ood_degradation=0.10,
        preregistered_at=FIXED_NOW,
    )
    expected_hyp_digest = valid_hypothesis.canonical_digest()

    valid_card = _make_valid_neural_algorithm_card("A22")
    valid_gate_bundle = _make_valid_aaca_gate_evidence_bundle(priv_hex, algorithm_id="A22")
    valid_derivation = derive_epistemic_state(
        valid_gate_bundle,
        key_registry=key_registry,
        now=FIXED_NOW + 5,
        required_gates=(AacaGateId.A_G8,),
    )

    f1_ok = build_f1_finetuning_dataset_manifest(
        dataset_id="arkhe-ft-gen-data-e2e-v1",
        method=FineTuningMethod.QLORA,
        samples=samples,
        tokenizer_digest=TOKENIZER_DIGEST,
        eval_texts_by_suite=eval_suites,
        training_data_provenance=valid_provenance,
        versioned_data_card=valid_data_card,
        generalization_hypothesis=valid_hypothesis,
    )
    run_ok = run_finetuning_pipeline(
        adapter_id="arkhe-adapter-ft-gen-data-v1",
        base_model_id=base_model_id,
        base_model_digest=base_1b.weights_sha256,
        tokenizer_digest=TOKENIZER_DIGEST,
        f1_dataset_manifest=f1_ok,
        samples=samples,
        config=FineTuningConfig(
            method=FineTuningMethod.QLORA,
            lora_rank=4,
            lora_alpha=8.0,
            quantization_bits=4,
            steps=4,
            seed=20260503,
        ),
        eval_texts_by_suite=eval_suites,
    )
    aibom_ok = _make_valid_aibom_document(run_ok.artifact.adapter_id, run_ok.adapter_sha256)
    unsigned_valid_bundle = build_finetuning_promotion_bundle(
        run_ok,
        f2_independent_eval_digest=F2_INDEPENDENT_EVAL_DIGEST,
        f6_assurance_verdict=AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE,
        external_replication_count=1,
        ood_metrics={"ood_score": 0.89, "retention_score": 0.98, "ece": 0.02},
        algorithm_card=valid_card,
        epistemic_derivation=valid_derivation,
        generalization_gate_passed=True,
    )
    assert unsigned_valid_bundle.generalization_hypothesis_digest == expected_hyp_digest
    assert unsigned_valid_bundle.generalization_gate_passed is True
    assert unsigned_valid_bundle.training_data_provenance_digest == expected_prov_digest
    assert unsigned_valid_bundle.versioned_data_card_digest == expected_card_digest

    valid_signed_bundle = sign_finetuning_promotion_bundle(
        unsigned_valid_bundle,
        private_key_hex=priv_hex,
        signer_id="governance-promoter-gen-data-ft",
        signed_at=FIXED_NOW + 5,
    )

    def _sign_mutated_bundle(**overrides):
        return sign_finetuning_promotion_bundle(
            replace(unsigned_valid_bundle, **overrides),
            private_key_hex=priv_hex,
            signer_id="governance-promoter-gen-data-ft",
            signed_at=FIXED_NOW + 6,
        )

    # 1. Sem training_data_provenance no manifesto F1 -> bloqueado fail-closed (DATA-G1/G2)
    with pytest.raises(ModelRegistryLifecycleError) as exc_no_prov:
        registry.promote_finetuned_adapter(
            base_model_id,
            adapter_artifact=run_ok.artifact,
            f1_finetune_dataset_manifest=replace(f1_ok, training_data_provenance=()),
            promotion_bundle=valid_signed_bundle,
            actor_id="governance-promoter-gen-data-ft",
            adapter_bytes=run_ok.adapter_bytes,
            aibom_document=aibom_ok,
            algorithm_card=valid_card,
            gate_evidence_bundle=valid_gate_bundle,
            now=FIXED_NOW + 10,
        )
    assert exc_no_prov.value.reason == REASON_MISSING_TRAINING_DATA_PROVENANCE_FOR_PROMOTION

    # 2. Sem versioned_data_card no manifesto F1 -> bloqueado fail-closed (DATA-G3)
    with pytest.raises(ModelRegistryLifecycleError) as exc_no_card:
        registry.promote_finetuned_adapter(
            base_model_id,
            adapter_artifact=run_ok.artifact,
            f1_finetune_dataset_manifest=replace(f1_ok, versioned_data_card=None),
            promotion_bundle=valid_signed_bundle,
            actor_id="governance-promoter-gen-data-ft",
            adapter_bytes=run_ok.adapter_bytes,
            aibom_document=aibom_ok,
            algorithm_card=valid_card,
            gate_evidence_bundle=valid_gate_bundle,
            now=FIXED_NOW + 11,
        )
    assert exc_no_card.value.reason == REASON_MISSING_VERSIONED_DATA_CARD_FOR_PROMOTION

    # 3. Bundle sem training_data_provenance_digest -> bloqueado fail-closed
    with pytest.raises(ModelRegistryLifecycleError) as exc_bundle_no_prov:
        registry.promote_finetuned_adapter(
            base_model_id,
            adapter_artifact=run_ok.artifact,
            f1_finetune_dataset_manifest=f1_ok,
            promotion_bundle=_sign_mutated_bundle(training_data_provenance_digest=None),
            actor_id="governance-promoter-gen-data-ft",
            adapter_bytes=run_ok.adapter_bytes,
            aibom_document=aibom_ok,
            algorithm_card=valid_card,
            gate_evidence_bundle=valid_gate_bundle,
            now=FIXED_NOW + 11,
        )
    assert exc_bundle_no_prov.value.reason == REASON_MISSING_TRAINING_DATA_PROVENANCE_FOR_PROMOTION

    # 4. Bundle com training_data_provenance_digest divergente -> bloqueado fail-closed
    with pytest.raises(ModelRegistryLifecycleError) as exc_bundle_mismatch_prov:
        registry.promote_finetuned_adapter(
            base_model_id,
            adapter_artifact=run_ok.artifact,
            f1_finetune_dataset_manifest=f1_ok,
            promotion_bundle=_sign_mutated_bundle(
                training_data_provenance_digest=_flip_hex_char(expected_prov_digest)
            ),
            actor_id="governance-promoter-gen-data-ft",
            adapter_bytes=run_ok.adapter_bytes,
            aibom_document=aibom_ok,
            algorithm_card=valid_card,
            gate_evidence_bundle=valid_gate_bundle,
            now=FIXED_NOW + 11,
        )
    assert exc_bundle_mismatch_prov.value.reason == REASON_TRAINING_DATA_PROVENANCE_DIGEST_MISMATCH

    # 5. Bundle sem versioned_data_card_digest -> bloqueado fail-closed
    with pytest.raises(ModelRegistryLifecycleError) as exc_bundle_no_card:
        registry.promote_finetuned_adapter(
            base_model_id,
            adapter_artifact=run_ok.artifact,
            f1_finetune_dataset_manifest=f1_ok,
            promotion_bundle=_sign_mutated_bundle(versioned_data_card_digest=None),
            actor_id="governance-promoter-gen-data-ft",
            adapter_bytes=run_ok.adapter_bytes,
            aibom_document=aibom_ok,
            algorithm_card=valid_card,
            gate_evidence_bundle=valid_gate_bundle,
            now=FIXED_NOW + 11,
        )
    assert exc_bundle_no_card.value.reason == REASON_MISSING_VERSIONED_DATA_CARD_FOR_PROMOTION

    # 6. Bundle com versioned_data_card_digest divergente -> bloqueado fail-closed
    with pytest.raises(ModelRegistryLifecycleError) as exc_bundle_mismatch_card:
        registry.promote_finetuned_adapter(
            base_model_id,
            adapter_artifact=run_ok.artifact,
            f1_finetune_dataset_manifest=f1_ok,
            promotion_bundle=_sign_mutated_bundle(
                versioned_data_card_digest=_flip_hex_char(expected_card_digest)
            ),
            actor_id="governance-promoter-gen-data-ft",
            adapter_bytes=run_ok.adapter_bytes,
            aibom_document=aibom_ok,
            algorithm_card=valid_card,
            gate_evidence_bundle=valid_gate_bundle,
            now=FIXED_NOW + 11,
        )
    assert exc_bundle_mismatch_card.value.reason == REASON_VERSIONED_DATA_CARD_DIGEST_MISMATCH

    # 7. Sem generalization_hypothesis_digest no bundle -> bloqueado fail-closed (GEN-G1)
    with pytest.raises(ModelRegistryLifecycleError) as exc_no_hyp_digest:
        registry.promote_finetuned_adapter(
            base_model_id,
            adapter_artifact=run_ok.artifact,
            f1_finetune_dataset_manifest=f1_ok,
            promotion_bundle=_sign_mutated_bundle(generalization_hypothesis_digest=None),
            actor_id="governance-promoter-gen-data-ft",
            adapter_bytes=run_ok.adapter_bytes,
            aibom_document=aibom_ok,
            algorithm_card=valid_card,
            gate_evidence_bundle=valid_gate_bundle,
            now=FIXED_NOW + 12,
        )
    assert exc_no_hyp_digest.value.reason == REASON_MISSING_GENERALIZATION_HYPOTHESIS_FOR_PROMOTION

    # 8. Divergência de generalization_hypothesis_digest no bundle -> bloqueado fail-closed
    with pytest.raises(ModelRegistryLifecycleError) as exc_bad_hyp:
        registry.promote_finetuned_adapter(
            base_model_id,
            adapter_artifact=run_ok.artifact,
            f1_finetune_dataset_manifest=f1_ok,
            promotion_bundle=_sign_mutated_bundle(
                generalization_hypothesis_digest=_flip_hex_char(expected_hyp_digest)
            ),
            actor_id="governance-promoter-gen-data-ft",
            adapter_bytes=run_ok.adapter_bytes,
            aibom_document=aibom_ok,
            algorithm_card=valid_card,
            gate_evidence_bundle=valid_gate_bundle,
            now=FIXED_NOW + 13,
        )
    assert exc_bad_hyp.value.reason == REASON_GENERALIZATION_HYPOTHESIS_DIGEST_MISMATCH

    # 9. generalization_gate_passed=False no bundle -> bloqueado fail-closed
    with pytest.raises(ModelRegistryLifecycleError) as exc_gate_false:
        registry.promote_finetuned_adapter(
            base_model_id,
            adapter_artifact=run_ok.artifact,
            f1_finetune_dataset_manifest=f1_ok,
            promotion_bundle=_sign_mutated_bundle(generalization_gate_passed=False),
            actor_id="governance-promoter-gen-data-ft",
            adapter_bytes=run_ok.adapter_bytes,
            aibom_document=aibom_ok,
            algorithm_card=valid_card,
            gate_evidence_bundle=valid_gate_bundle,
            now=FIXED_NOW + 14,
        )
    assert exc_gate_false.value.reason == REASON_GENERALIZATION_GATE_REJECTED

    # 10. GeneralizationGateReport reprovado -> bloqueado fail-closed
    failed_gen_report = GeneralizationGateReport(
        gen_g1_hypothesis_preregistered=True,
        gen_g2_grokking_verified=False,
        gen_g3_ood_evidence_compliant=True,
        promotion_allowed=False,
        hypothesis_digest=expected_hyp_digest,
        reasons=("grokking_threshold_not_met",),
    )
    with pytest.raises(ModelRegistryLifecycleError) as exc_failed_report:
        registry.promote_finetuned_adapter(
            base_model_id,
            adapter_artifact=run_ok.artifact,
            f1_finetune_dataset_manifest=f1_ok,
            promotion_bundle=valid_signed_bundle,
            actor_id="governance-promoter-gen-data-ft",
            adapter_bytes=run_ok.adapter_bytes,
            aibom_document=aibom_ok,
            algorithm_card=valid_card,
            gate_evidence_bundle=valid_gate_bundle,
            generalization_gate_report=failed_gen_report,
            now=FIXED_NOW + 15,
        )
    assert exc_failed_report.value.reason == REASON_GENERALIZATION_GATE_REJECTED

    # 11. ClaimRegistry com OodFailureEvidenceItem ativo -> bloqueado fail-closed (GEN-G3)
    failed_claim_registry = ClaimRegistry()
    failed_claim_registry.register_ood_failure(
        OodFailureEvidenceItem(
            evidence_id="ood-fail-ft-e2e-01",
            claim_id="claim-ft-e2e-ood-01",
            experiment_id="arkhe-ft-gen-data-e2e-v1",
            hypothesis_digest=expected_hyp_digest,
            architecture_family="transformer_decoder_only",
            ood_domain="pt-br-out-of-distribution",
            ood_score=0.42,
            expected_ood_floor=0.70,
            degradation_delta=0.28,
            failure_reason="degradacao_ood_severa_em_adaptador",
            recorded_at=FIXED_NOW + 15,
        )
    )
    with pytest.raises(ModelRegistryLifecycleError) as exc_ood_claim:
        registry.promote_finetuned_adapter(
            base_model_id,
            adapter_artifact=run_ok.artifact,
            f1_finetune_dataset_manifest=f1_ok,
            promotion_bundle=valid_signed_bundle,
            actor_id="governance-promoter-gen-data-ft",
            adapter_bytes=run_ok.adapter_bytes,
            aibom_document=aibom_ok,
            algorithm_card=valid_card,
            gate_evidence_bundle=valid_gate_bundle,
            claim_registry=failed_claim_registry,
            now=FIXED_NOW + 16,
        )
    assert exc_ood_claim.value.reason == REASON_GENERALIZATION_GATE_REJECTED

    # 12. Controle positivo: GEN-G1..G3 + DATA-G1..G3 completos e coerentes -> promovido com auditoria
    passing_gen_report = GeneralizationGateReport(
        gen_g1_hypothesis_preregistered=True,
        gen_g2_grokking_verified=True,
        gen_g3_ood_evidence_compliant=True,
        promotion_allowed=True,
        hypothesis_digest=expected_hyp_digest,
    )
    promoted = registry.promote_finetuned_adapter(
        base_model_id,
        adapter_artifact=run_ok.artifact,
        f1_finetune_dataset_manifest=f1_ok,
        promotion_bundle=valid_signed_bundle,
        actor_id="governance-promoter-gen-data-ft",
        adapter_bytes=run_ok.adapter_bytes,
        aibom_document=aibom_ok,
        algorithm_card=valid_card,
        gate_evidence_bundle=valid_gate_bundle,
        generalization_gate_report=passing_gen_report,
        claim_registry=ClaimRegistry(),
        now=FIXED_NOW + 20,
    )
    assert promoted.generalization_hypothesis_digest == expected_hyp_digest
    assert promoted.generalization_gate_passed is True
    assert promoted.training_data_provenance_digest == expected_prov_digest
    assert promoted.versioned_data_card_digest == expected_card_digest
    assert promoted.global_agi_validated is False


def test_promote_blocks_hybrid_and_nc1_without_permutation_status() -> None:
    """Teste de integração ARCH-G2: PretrainingModelRegistry.promote() bloqueia fail-closed HYBRID_EXPLICIT_STATE e NC1 sem permutation_composition_status."""
    priv_hex, pub_hex = generate_evaluator_keypair()
    key_registry = EvaluatorKeyRegistry(trusted_pubkeys=[pub_hex])
    registry = PretrainingModelRegistry(
        key_registry=key_registry,
        promotion_gate=PretrainingPromotionGate(min_external_replications=1),
    )

    ladder = run_pretraining_ladder_10m_to_1b(
        model_id_prefix="arkhe-arch-g2-status",
        model_version="1.0.0",
        dataset_manifest_blake3=DATASET_MANIFEST_BLAKE3,
        shard_report_digest=SHARD_REPORT_DIGEST,
        tokenizer_digest=TOKENIZER_DIGEST,
        signing_private_key_hex=priv_hex,
        signer_id="arkhe-pretrain-arch-g2-01",
        seed=20260421,
        signed_at=FIXED_NOW,
    )
    artifact_1b = ladder.target_1b_artifact

    valid_card, valid_gate_bundle, valid_state, valid_deriv_digest = (
        _make_valid_aaca_bundle_and_derivation(
            priv_hex, key_registry, algorithm_id="A21", now=FIXED_NOW + 20
        )
    )

    for idx, (expr_class, uses_tools, model_suffix) in enumerate(
        (
            (ExpressivityClass.HYBRID_EXPLICIT_STATE, True, "hybrid"),
            (ExpressivityClass.NC1, False, "nc1"),
        )
    ):
        model_id = f"arkhe-arch-g2-{model_suffix}-no-status-1b"
        manifest = sign_model_artifact_manifest(
            replace(
                artifact_1b.manifest,
                model_id=model_id,
                architecture=replace(
                    artifact_1b.manifest.architecture,
                    expressivity_class=expr_class.value,
                    uses_external_tools=uses_tools,
                    uses_external_memory=False,
                ),
                expressivity_class=expr_class,
                provenance=None,
            ),
            private_key_hex=priv_hex,
            signer_id="arkhe-pretrain-arch-g2-01",
            signed_at=FIXED_NOW + 1 + idx,
        )
        registry.pin(
            manifest,
            actor_id="arch-g2-pinner-01",
            weights_bytes=artifact_1b.weights_bytes,
            now=FIXED_NOW + 5 + idx,
        )
        aibom = _make_valid_aibom_document(model_id, artifact_1b.weights_sha256)
        neg_bench_report = _make_valid_negative_benchmark_report(
            benchmark_id=f"neg-bench-{model_suffix}-arch-g2-v1",
            expressivity_class=expr_class,
            measured_accuracy=0.98,
            claims_permutation_composition=True,
            has_explicit_external_state=uses_tools,
        )
        base_bundle = _make_valid_promotion_bundle(
            artifact_1b.weights_sha256,
            shard_report_digest=artifact_1b.manifest.shard_report_digest,
            mup_evidence_digest=artifact_1b.manifest.mup_coordinate_digest,
            algorithm_card=valid_card,
            derived_epistemic_state=valid_state,
            epistemic_derivation_digest=valid_deriv_digest,
            expressivity_class=expr_class,
            uses_external_tools=uses_tools,
            uses_external_memory=False,
        )

        # Sem permutation_composition_status (None ou vazio) -> promote() deve bloquear fail-closed
        for missing_status in (None, ""):
            bundle_missing_status = replace(
                base_bundle,
                permutation_composition_status=missing_status,
            )
            with pytest.raises(ModelRegistryLifecycleError) as exc_missing:
                registry.promote(
                    model_id,
                    promotion_bundle=bundle_missing_status,
                    actor_id="arch-g2-promoter-01",
                    weights_bytes=artifact_1b.weights_bytes,
                    aibom_document=aibom,
                    algorithm_card=valid_card,
                    gate_evidence_bundle=valid_gate_bundle,
                    negative_benchmark_report=neg_bench_report,
                    now=FIXED_NOW + 10 + idx,
                )
            assert REASON_ARCH_G2_MISSING_NEGATIVE_EVIDENCE in exc_missing.value.reasons
            assert registry.active_model_id != model_id

        # Controle positivo: declarando IN_CLASS explicitamente -> promoção aprovada
        valid_bundle_in_class = replace(
            base_bundle,
            permutation_composition_status="IN_CLASS",
        )
        promo = registry.promote(
            model_id,
            promotion_bundle=valid_bundle_in_class,
            actor_id="arch-g2-promoter-01",
            weights_bytes=artifact_1b.weights_bytes,
            aibom_document=aibom,
            algorithm_card=valid_card,
            gate_evidence_bundle=valid_gate_bundle,
            negative_benchmark_report=neg_bench_report,
            now=FIXED_NOW + 20 + idx,
        )
        assert promo.model_id == model_id
        assert promo.expressivity_class == expr_class.value
        assert promo.global_agi_validated is False


def test_promote_with_finetuning_bundle_rejects_missing_data_g1_g3_and_gen_g1_without_f1_manifest(
    tmp_path: pytest.TempPathFactory,
) -> None:
    """Teste consumidor negativo: PretrainingModelRegistry.promote() bloqueia DATA-G1..G3 e GEN-G1..G3 ausentes em FineTuningPromotionBundle sem f1_manifest."""
    import hashlib
    import inspect
    from pathlib import Path

    from arkhe_runtime.aaca_gates import AacaGateId, derive_epistemic_state
    from arkhe_runtime.arch_expressivity_bench import PermutationCompositionSuite
    from arkhe_runtime.experiment_contract import FineTuningMethod, GeneralizationGateReport
    from arkhe_runtime.finetuning_pipeline import (
        FineTuningJobSpec,
        FineTuningPipelineError,
        OodF6EvaluationEvidence,
        RayFineTuningPipeline,
        sign_finetuning_promotion_bundle,
        verify_finetuning_promotion_bundle,
    )
    from arkhe_runtime.independent_assurance import (
        REASON_GENERALIZATION_GATE_REJECTED,
        REASON_MISSING_GENERALIZATION_HYPOTHESIS_FOR_PROMOTION,
        REASON_MISSING_TRAINING_DATA_PROVENANCE_FOR_PROMOTION,
        REASON_MISSING_VERSIONED_DATA_CARD_FOR_PROMOTION,
        build_negative_boundary_case,
        evaluate_s5_permutation_composition,
    )
    from arkhe_runtime.mlops_tracking import MlflowOrLocalTracker
    from arkhe_runtime.ray_executor import RayExecutorAdapter

    # 1. Contrato da interface: parâmetro permissivo require_bundle_digests foi removido
    sig = inspect.signature(PretrainingModelRegistry._validate_gpai_data_provenance_for_promotion)
    assert "require_bundle_digests" not in sig.parameters

    priv_hex, pub_hex = generate_evaluator_keypair()
    key_registry = EvaluatorKeyRegistry(trusted_pubkeys=[pub_hex])
    registry = PretrainingModelRegistry(
        key_registry=key_registry,
        promotion_gate=PretrainingPromotionGate(min_external_replications=1),
    )

    ladder = run_pretraining_ladder_10m_to_1b(
        model_id_prefix="arkhe-w3-ft-failclosed",
        model_version="1.0.0",
        dataset_manifest_blake3=DATASET_MANIFEST_BLAKE3,
        shard_report_digest=SHARD_REPORT_DIGEST,
        tokenizer_digest=TOKENIZER_DIGEST,
        signing_private_key_hex=priv_hex,
        signer_id="arkhe-pretrain-builder-fc",
        seed=20260421,
        signed_at=FIXED_NOW,
    )
    base_1b = ladder.target_1b_artifact

    f1_corpus_sha256 = hashlib.sha256(b'{"prompt":"p","response":"r"}\n').hexdigest()
    dvc_manifest_sha256 = hashlib.sha256(b"dvc-manifest-failclosed-v1").hexdigest()

    tracker = MlflowOrLocalTracker(Path(str(tmp_path)) / "ft_failclosed_ledger.jsonl")
    aaca_card = _make_valid_neural_algorithm_card("A22")
    aaca_gate_bundle = _make_valid_aaca_gate_evidence_bundle(priv_hex, algorithm_id="A22")
    aaca_derivation = derive_epistemic_state(
        aaca_gate_bundle,
        key_registry=key_registry,
        now=FIXED_NOW + 10,
        required_gates=(AacaGateId.A_G8,),
    )
    spec = FineTuningJobSpec(
        job_id="ft-failclosed-2026-01",
        experiment_name="arkhe-ft-failclosed-e2e",
        method=FineTuningMethod.SFT,
        base_model_id=base_1b.manifest.model_id,
        base_weights_sha256=base_1b.weights_sha256,
        target_model_id="arkhe-w3-ft-failclosed-sft-1b",
        target_model_version="2.0.0-sft",
        f1_dataset_manifest_blake3=f1_corpus_sha256,
        f1_experiment_hash=F1_EXPERIMENT_HASH,
        dvc_manifest_sha256=dvc_manifest_sha256,
        tokenizer_digest=TOKENIZER_DIGEST,
        commit_sha="a" * 40,
        num_shards=2,
        num_epochs=1,
        batch_size=4,
        seed=20260421,
    )
    approved_ood = OodF6EvaluationEvidence(
        f2_independent_eval_digest="c" * 64,
        f6_assurance_verdict=AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE,
        f6_decision_digest="d" * 64,
        ood_score=0.88,
        retention_score=0.97,
        ece=0.025,
        external_replication_count=1,
        eval_contamination_rate_pct=0.0,
        s5_permutation_verdict=evaluate_s5_permutation_composition(
            lambda _chain: (0, 1, 2, 3, 4),
            seed=20260421,
            chain_lengths=(4, 8),
            cases_per_length=2,
            out_of_class_declared=True,
        ),
        out_of_class_declared=True,
        negative_boundary_cases=(
            build_negative_boundary_case(
                case_id="neg-boundary-ft-fc-01",
                task_family="parity_length_extrapolation",
                failure_mode="Colapso empírico fora da janela de comprimento >= 64 bits",
                observed_accuracy=0.51,
                expected_upper_bound=0.55,
            ),
        ),
    )
    with RayExecutorAdapter(allow_local_fallback=True, ray_module=None) as ray_exec:
        pipeline = RayFineTuningPipeline(
            ray_executor=ray_exec,
            tracker=tracker,
        )
        result = pipeline.run(
            spec,
            base_manifest=base_1b.manifest,
            ood_evidence=approved_ood,
            signing_private_key_hex=priv_hex,
            signer_id="arkhe-ft-worker-fc",
            recorded_at=FIXED_NOW + 15,
            algorithm_card=aaca_card,
            epistemic_derivation=aaca_derivation,
            generalization_hypothesis_digest=DEFAULT_GENERALIZATION_HYPOTHESIS_DIGEST,
            generalization_gate_passed=True,
            training_data_provenance_digest=DEFAULT_TRAINING_DATA_PROVENANCE_DIGEST,
            versioned_data_card_digest=DEFAULT_VERSIONED_DATA_CARD_DIGEST,
        )
    registry.pin(
        result.manifest,
        actor_id="ft-pinner-fc",
        weights_bytes=result.weights_bytes,
        now=FIXED_NOW + 20,
    )
    aibom = _make_valid_aibom_document(result.manifest.model_id, result.weights_sha256)
    neg_bench = _make_valid_negative_benchmark_report()
    passing_gen_report = GeneralizationGateReport(
        gen_g1_hypothesis_preregistered=True,
        gen_g2_grokking_verified=True,
        gen_g3_ood_evidence_compliant=True,
        promotion_allowed=True,
        hypothesis_digest=DEFAULT_GENERALIZATION_HYPOTHESIS_DIGEST,
    )

    def _resign(bundle_override: object) -> object:
        return sign_finetuning_promotion_bundle(
            replace(
                bundle_override,
                signature_hex=None,
                signer_public_key_hex=None,
                bundle_digest=None,
            ),
            private_key_hex=priv_hex,
            signer_id="arkhe-ft-worker-fc",
            signed_at=FIXED_NOW + 25,
        )

    # 2. Ausência de training_data_provenance_digest sem f1_manifest -> bloqueado fail-closed
    bundle_no_prov = _resign(replace(result.promotion_bundle, training_data_provenance_digest=None))
    with pytest.raises(FineTuningPipelineError) as exc_verify_no_prov:
        verify_finetuning_promotion_bundle(bundle_no_prov, key_registry=key_registry)
    assert exc_verify_no_prov.value.reason == REASON_MISSING_TRAINING_DATA_PROVENANCE_FOR_PROMOTION

    with pytest.raises(ModelRegistryLifecycleError) as exc_no_prov:
        registry.promote(
            result.manifest.model_id,
            promotion_bundle=bundle_no_prov,
            actor_id="ft-promoter-fc",
            weights_bytes=result.weights_bytes,
            aibom_document=aibom,
            algorithm_card=aaca_card,
            gate_evidence_bundle=aaca_gate_bundle,
            negative_benchmark_report=neg_bench,
            generalization_gate_report=passing_gen_report,
            expected_dvc_manifest_sha256=dvc_manifest_sha256,
            now=FIXED_NOW + 26,
        )
    assert exc_no_prov.value.reason == REASON_MISSING_TRAINING_DATA_PROVENANCE_FOR_PROMOTION

    # 3. Ausência de versioned_data_card_digest sem f1_manifest -> bloqueado fail-closed
    bundle_no_card = _resign(replace(result.promotion_bundle, versioned_data_card_digest=None))
    with pytest.raises(ModelRegistryLifecycleError) as exc_no_card:
        registry.promote(
            result.manifest.model_id,
            promotion_bundle=bundle_no_card,
            actor_id="ft-promoter-fc",
            weights_bytes=result.weights_bytes,
            aibom_document=aibom,
            algorithm_card=aaca_card,
            gate_evidence_bundle=aaca_gate_bundle,
            negative_benchmark_report=neg_bench,
            generalization_gate_report=passing_gen_report,
            expected_dvc_manifest_sha256=dvc_manifest_sha256,
            now=FIXED_NOW + 27,
        )
    assert exc_no_card.value.reason == REASON_MISSING_VERSIONED_DATA_CARD_FOR_PROMOTION

    # 4. Ausência de generalization_hypothesis_digest no bundle assinado (mesmo com report externo) -> bloqueado
    bundle_no_gen_hyp = _resign(
        replace(result.promotion_bundle, generalization_hypothesis_digest=None)
    )
    with pytest.raises(ModelRegistryLifecycleError) as exc_no_gen_hyp:
        registry.promote(
            result.manifest.model_id,
            promotion_bundle=bundle_no_gen_hyp,
            actor_id="ft-promoter-fc",
            weights_bytes=result.weights_bytes,
            aibom_document=aibom,
            algorithm_card=aaca_card,
            gate_evidence_bundle=aaca_gate_bundle,
            negative_benchmark_report=neg_bench,
            generalization_gate_report=passing_gen_report,
            expected_dvc_manifest_sha256=dvc_manifest_sha256,
            now=FIXED_NOW + 28,
        )
    assert exc_no_gen_hyp.value.reason == REASON_MISSING_GENERALIZATION_HYPOTHESIS_FOR_PROMOTION

    # 5. generalization_gate_passed=False no bundle assinado (mesmo com report externo aprovado) -> bloqueado
    bundle_gen_false = _resign(replace(result.promotion_bundle, generalization_gate_passed=False))
    with pytest.raises(ModelRegistryLifecycleError) as exc_gen_false:
        registry.promote(
            result.manifest.model_id,
            promotion_bundle=bundle_gen_false,
            actor_id="ft-promoter-fc",
            weights_bytes=result.weights_bytes,
            aibom_document=aibom,
            algorithm_card=aaca_card,
            gate_evidence_bundle=aaca_gate_bundle,
            negative_benchmark_report=neg_bench,
            generalization_gate_report=passing_gen_report,
            expected_dvc_manifest_sha256=dvc_manifest_sha256,
            now=FIXED_NOW + 29,
        )
    assert exc_gen_false.value.reason == REASON_GENERALIZATION_GATE_REJECTED

    # 6. Controle positivo: bundle assinado com DATA-G1..G3, GEN-G1..G3 e ARCH-G2 completos -> promovido
    s5_suite = PermutationCompositionSuite(seed=20260421, instances_per_length=4)
    perm_report = s5_suite.evaluate(lambda _seq: (0, 1, 2, 3, 4))
    promo = registry.promote(
        result.manifest.model_id,
        promotion_bundle=result.promotion_bundle,
        actor_id="ft-promoter-fc",
        weights_bytes=result.weights_bytes,
        aibom_document=aibom,
        algorithm_card=aaca_card,
        gate_evidence_bundle=aaca_gate_bundle,
        permutation_composition_report=perm_report,
        negative_benchmark_report=neg_bench,
        generalization_gate_report=passing_gen_report,
        expected_dvc_manifest_sha256=dvc_manifest_sha256,
        now=FIXED_NOW + 30,
    )
    assert promo.model_id == result.manifest.model_id
    assert promo.training_data_provenance_digest == DEFAULT_TRAINING_DATA_PROVENANCE_DIGEST
    assert promo.versioned_data_card_digest == DEFAULT_VERSIONED_DATA_CARD_DIGEST
    assert promo.generalization_hypothesis_digest == DEFAULT_GENERALIZATION_HYPOTHESIS_DIGEST
    assert promo.generalization_gate_passed is True
    assert promo.global_agi_validated is False


def test_finetuning_promotion_requires_explicit_permutation_status_and_digest(
    tmp_path: pytest.TempPathFactory,
) -> None:
    """Teste consumidor obrigatório (ARCH-G2): promote() com FineTuningPromotionBundle rejeita ausência de status/digest de permutação sem reusar neg_bench_digest."""
    import hashlib
    from pathlib import Path

    from arkhe_runtime.arch_expressivity_bench import (
        PERMUTATION_STATUS_OUT_OF_CLASS,
        REASON_ARCH_G2_MISSING_NEGATIVE_EVIDENCE,
        REASON_ARCH_G2_UNDECLARED_OUT_OF_CLASS,
        PermutationCompositionSuite,
    )
    from arkhe_runtime.finetuning_pipeline import (
        FineTuningJobSpec,
        FineTuningMethod,
        OodF6EvaluationEvidence,
        RayFineTuningPipeline,
        sign_finetuning_promotion_bundle,
    )
    from arkhe_runtime.mlops_tracking import MlflowOrLocalTracker
    from arkhe_runtime.ray_executor import RayExecutorAdapter

    repo_root = Path(__file__).resolve().parents[2]
    dvc_config_path = repo_root / ".dvc" / "config"
    f1_corpus_path = (
        repo_root / "cognition" / "benchmarks" / "v2" / "ptbr_tech_code_fertility.jsonl"
    )

    priv_hex, pub_hex = generate_evaluator_keypair()
    key_registry = EvaluatorKeyRegistry(trusted_pubkeys=[pub_hex])
    registry = PretrainingModelRegistry(
        key_registry=key_registry,
        promotion_gate=PretrainingPromotionGate(min_external_replications=1),
    )

    ladder = run_pretraining_ladder_10m_to_1b(
        model_id_prefix="arkhe-w3-ft-arch-g2-base",
        model_version="2.0.0",
        dataset_manifest_blake3=DATASET_MANIFEST_BLAKE3,
        shard_report_digest=SHARD_REPORT_DIGEST,
        tokenizer_digest=TOKENIZER_DIGEST,
        signing_private_key_hex=priv_hex,
        signer_id="arkhe-ft-perm-signer",
        seed=20260412,
        signed_at=FIXED_NOW,
    )
    base_1b = ladder.target_1b_artifact

    f1_corpus_sha256 = hashlib.sha256(f1_corpus_path.read_bytes()).hexdigest()
    tracker = MlflowOrLocalTracker(Path(str(tmp_path)) / "ft_arch_g2_ledger.jsonl")

    with RayExecutorAdapter(allow_local_fallback=True, ray_module=None) as ray_exec:
        pipeline = RayFineTuningPipeline(
            ray_executor=ray_exec,
            tracker=tracker,
            dvc_config_path=dvc_config_path,
        )
        dvc_manifest_sha256 = pipeline.compute_f1_dvc_manifest_sha256(
            {f1_corpus_path.relative_to(repo_root).as_posix(): f1_corpus_sha256}
        )

        spec = FineTuningJobSpec(
            job_id="ft-arch-g2-explicit-perm-001",
            method=FineTuningMethod.QLORA,
            base_model_id=base_1b.manifest.model_id,
            target_model_id="arkhe-w3-ft-arch-g2-explicit-1b",
            target_model_version="2.0.0-qlora",
            base_weights_sha256=base_1b.weights_sha256,
            f1_dataset_manifest_blake3=f1_corpus_sha256,
            f1_experiment_hash=F1_EXPERIMENT_HASH,
            dvc_manifest_sha256=dvc_manifest_sha256,
            commit_sha="a" * 40,
            experiment_name="arkhe-ray-finetuning-arch-g2",
            tokenizer_digest=TOKENIZER_DIGEST,
            learning_rate=2e-4,
            num_epochs=2,
            batch_size=4,
            lora_r=8,
            lora_alpha=16,
            num_shards=2,
            min_ood_f6_score=0.75,
        )

        approved_ood = OodF6EvaluationEvidence(
            f2_independent_eval_digest=F2_INDEPENDENT_EVAL_DIGEST,
            f6_assurance_verdict=AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE,
            f6_decision_digest="f" * 64,
            ood_score=0.86,
            retention_score=0.97,
            ece=0.03,
            external_replication_count=1,
            eval_contamination_rate_pct=0.0,
            s5_permutation_verdict=evaluate_s5_permutation_composition(
                lambda _chain: (0, 1, 2, 3, 4),
                seed=20260412,
                chain_lengths=(4, 8),
                cases_per_length=2,
                out_of_class_declared=True,
            ),
            out_of_class_declared=True,
            negative_boundary_cases=(
                build_negative_boundary_case(
                    case_id="neg-boundary-ft-explicit-v1",
                    task_family="parity_length_extrapolation",
                    failure_mode="Colapso empírico fora da janela de comprimento >= 64 bits",
                    observed_accuracy=0.51,
                    expected_upper_bound=0.55,
                ),
            ),
            global_agi_validated=False,
        )

        aaca_card = _make_valid_neural_algorithm_card("A22")
        aaca_gate_bundle = _make_valid_aaca_gate_evidence_bundle(priv_hex, algorithm_id="A22")
        aaca_derivation = derive_epistemic_state(
            aaca_gate_bundle,
            key_registry=key_registry,
            now=FIXED_NOW + 10,
            required_gates=(AacaGateId.A_G8,),
        )

        result = pipeline.run(
            spec,
            base_manifest=base_1b.manifest,
            ood_evidence=approved_ood,
            signing_private_key_hex=priv_hex,
            signer_id="arkhe-ft-perm-signer",
            recorded_at=FIXED_NOW + 10,
            algorithm_card=aaca_card,
            epistemic_derivation=aaca_derivation,
            generalization_hypothesis_digest=DEFAULT_GENERALIZATION_HYPOTHESIS_DIGEST,
            generalization_gate_passed=True,
            training_data_provenance_digest=DEFAULT_TRAINING_DATA_PROVENANCE_DIGEST,
            versioned_data_card_digest=DEFAULT_VERSIONED_DATA_CARD_DIGEST,
        )

    registry.pin(
        result.manifest,
        actor_id="ft-arch-g2-pinner",
        weights_bytes=result.weights_bytes,
        now=FIXED_NOW + 15,
    )

    aibom = _make_valid_aibom_document(result.manifest.model_id, result.weights_sha256)
    neg_bench = _make_valid_negative_benchmark_report()
    ft_gen_report = GeneralizationGateReport(
        gen_g1_hypothesis_preregistered=True,
        gen_g2_grokking_verified=True,
        gen_g3_ood_evidence_compliant=True,
        promotion_allowed=True,
        hypothesis_digest=DEFAULT_GENERALIZATION_HYPOTHESIS_DIGEST,
    )

    # 1. Sem permutation_composition_report e sem status/digest explícitos no bundle ->
    #    DEVE falhar em modo fail-closed (proibido reusar neg_bench_digest ou classification).
    with pytest.raises(ModelRegistryLifecycleError) as exc_missing_both:
        registry.promote(
            result.manifest.model_id,
            promotion_bundle=result.promotion_bundle,
            actor_id="ft-arch-g2-promoter",
            weights_bytes=result.weights_bytes,
            aibom_document=aibom,
            algorithm_card=aaca_card,
            gate_evidence_bundle=aaca_gate_bundle,
            negative_benchmark_report=neg_bench,
            generalization_gate_report=ft_gen_report,
            expected_dvc_manifest_sha256=dvc_manifest_sha256,
            now=FIXED_NOW + 20,
        )
    assert REASON_ARCH_G2_UNDECLARED_OUT_OF_CLASS in exc_missing_both.value.reasons
    assert REASON_ARCH_G2_MISSING_NEGATIVE_EVIDENCE in exc_missing_both.value.reasons

    # 2. Apenas status explícito no bundle, mas sem permutation_composition_digest e sem report ->
    #    DEVE falhar fail-closed (não pode cair em fallback para neg_bench_digest).
    status_only_bundle = sign_finetuning_promotion_bundle(
        replace(
            result.promotion_bundle,
            permutation_composition_status=PERMUTATION_STATUS_OUT_OF_CLASS,
            permutation_composition_digest=None,
            signature_hex=None,
            signer_public_key_hex=None,
            bundle_digest=None,
        ),
        private_key_hex=priv_hex,
        signer_id="arkhe-ft-perm-signer",
        signed_at=FIXED_NOW + 21,
    )
    with pytest.raises(ModelRegistryLifecycleError) as exc_missing_digest:
        registry.promote(
            result.manifest.model_id,
            promotion_bundle=status_only_bundle,
            actor_id="ft-arch-g2-promoter",
            weights_bytes=result.weights_bytes,
            aibom_document=aibom,
            algorithm_card=aaca_card,
            gate_evidence_bundle=aaca_gate_bundle,
            negative_benchmark_report=neg_bench,
            generalization_gate_report=ft_gen_report,
            expected_dvc_manifest_sha256=dvc_manifest_sha256,
            now=FIXED_NOW + 22,
        )
    assert REASON_ARCH_G2_MISSING_NEGATIVE_EVIDENCE in exc_missing_digest.value.reasons

    # 3. Controle positivo: fornecendo PermutationCompositionReport explícito -> promovido
    s5_suite = PermutationCompositionSuite(seed=20260412, instances_per_length=4)
    perm_report = s5_suite.evaluate(lambda _seq: (0, 1, 2, 3, 4))
    assert perm_report.declared_status == PERMUTATION_STATUS_OUT_OF_CLASS
    assert perm_report.report_digest != neg_bench.compute_report_digest()

    promoted = registry.promote(
        result.manifest.model_id,
        promotion_bundle=result.promotion_bundle,
        actor_id="ft-arch-g2-promoter",
        weights_bytes=result.weights_bytes,
        aibom_document=aibom,
        algorithm_card=aaca_card,
        gate_evidence_bundle=aaca_gate_bundle,
        permutation_composition_report=perm_report,
        negative_benchmark_report=neg_bench,
        generalization_gate_report=ft_gen_report,
        expected_dvc_manifest_sha256=dvc_manifest_sha256,
        now=FIXED_NOW + 25,
    )
    assert promoted.model_id == result.manifest.model_id
    assert promoted.global_agi_validated is False


def test_evaluate_permutation_gate_rejects_nc1_out_of_class() -> None:
    """Teste consumidor ARCH-G2: NC1 com falha em S5 deve ser bloqueado mesmo com claims_permutation_composition=False."""
    failing_nc1_report = NegativeBenchmarkReport(
        benchmark_id="s5-nc1-failing-boundary-v1",
        expressivity_class=ExpressivityClass.NC1,
        task_family="permutation_composition_s5",
        permutation_group_order=5,
        sequence_length=16,
        measured_accuracy=0.008,
        chance_baseline=0.008333,
        claims_permutation_composition=False,
        has_explicit_external_state=False,
        unresolved_failure_modes=("s5_permutation_composition_failed_at_chance",),
    )
    gate_result = evaluate_permutation_composition_gate(
        ExpressivityClass.NC1,
        failing_nc1_report,
    )
    assert gate_result.classification is PermutationCompositionVerdict.OUT_OF_CLASS
    assert gate_result.allowed_for_promotion is False
    assert gate_result.reason == REASON_PERMUTATION_COMPOSITION_BENCHMARK_FAILED


def test_evaluate_permutation_gate_rejects_tc0_negative_benchmark_without_failure() -> None:
    """Teste consumidor ARCH-G2: fronteira negativa TC0/TC0_SSM_LINEAR exige falha empírica (measured_accuracy < 1.0)."""
    for sub_nc1_class in (ExpressivityClass.TC0, ExpressivityClass.TC0_SSM_LINEAR):
        perfect_tc0_report = NegativeBenchmarkReport(
            benchmark_id=f"s5-{sub_nc1_class.value.lower()}-no-failure-v1",
            expressivity_class=sub_nc1_class,
            task_family="permutation_composition_s5",
            permutation_group_order=5,
            sequence_length=16,
            measured_accuracy=1.0,
            chance_baseline=0.008333,
            claims_permutation_composition=False,
            has_explicit_external_state=False,
            unresolved_failure_modes=("s5_permutation_composition_depth_gt_2_out_of_tc0",),
        )
        with pytest.raises(ModelArtifactManifestError) as exc_info:
            evaluate_permutation_composition_gate(sub_nc1_class, perfect_tc0_report)
        assert exc_info.value.reason == REASON_INVALID_NEGATIVE_BENCHMARK_REPORT


def test_arch_g2_gate_rejects_solvable_groups_and_trivial_sequence_length() -> None:
    """Teste consumidor fail-first ARCH-G2: rejeita S_n solúveis (n in {1..4}) e sequence_length == 1."""
    assert MIN_NON_SOLVABLE_PERMUTATION_GROUP_ORDER == 5
    assert MIN_PERMUTATION_COMPOSITION_SEQUENCE_LENGTH == 2
    assert 0.0 < ARCH_G2_MIN_IN_CLASS_ACCURACY < 1.0

    for solvable_order in (1, 2, 3, 4):
        solvable_report = NegativeBenchmarkReport(
            benchmark_id=f"s{solvable_order}-solvable-bypass-v1",
            expressivity_class=ExpressivityClass.TC0,
            task_family="permutation_composition",
            permutation_group_order=solvable_order,
            sequence_length=8,
            measured_accuracy=0.0083,
            chance_baseline=0.0083,
            claims_permutation_composition=False,
            has_explicit_external_state=False,
            unresolved_failure_modes=("solvable_group_bypass_attempt",),
        )
        with pytest.raises(ModelArtifactManifestError) as exc_order:
            evaluate_permutation_composition_gate(ExpressivityClass.TC0, solvable_report)
        assert exc_order.value.reason == REASON_INVALID_NEGATIVE_BENCHMARK_REPORT

    trivial_len_report = NegativeBenchmarkReport(
        benchmark_id="s5-trivial-length-1-v1",
        expressivity_class=ExpressivityClass.TC0,
        task_family="permutation_composition",
        permutation_group_order=5,
        sequence_length=1,
        measured_accuracy=0.0083,
        chance_baseline=0.0083,
        claims_permutation_composition=False,
        has_explicit_external_state=False,
        unresolved_failure_modes=("trivial_length_1_bypass_attempt",),
    )
    with pytest.raises(ModelArtifactManifestError) as exc_len:
        evaluate_permutation_composition_gate(ExpressivityClass.TC0, trivial_len_report)
    assert exc_len.value.reason == REASON_INVALID_NEGATIVE_BENCHMARK_REPORT


def test_arch_g2_gate_rejects_nc1_contradictory_verdict_or_unclaimed_composition() -> None:
    """Teste consumidor fail-first ARCH-G2: rejeita NC1 com classification=OUT_OF_CLASS ou claims_permutation_composition=False mesmo com accuracy=0.9."""
    nc1_contradictory_ooc = NegativeBenchmarkReport(
        benchmark_id="s5-nc1-contradictory-ooc-v1",
        expressivity_class=ExpressivityClass.NC1,
        task_family="permutation_composition_s5",
        permutation_group_order=5,
        sequence_length=16,
        measured_accuracy=0.9,
        chance_baseline=0.008333,
        claims_permutation_composition=True,
        has_explicit_external_state=False,
        unresolved_failure_modes=("nc1_depth_budget_exceeded_above_4096",),
        classification=PermutationCompositionVerdict.OUT_OF_CLASS,
    )
    with pytest.raises(ModelArtifactManifestError) as exc_ooc:
        evaluate_permutation_composition_gate(ExpressivityClass.NC1, nc1_contradictory_ooc)
    assert exc_ooc.value.reason == REASON_INVALID_NEGATIVE_BENCHMARK_REPORT

    nc1_unclaimed = NegativeBenchmarkReport(
        benchmark_id="s5-nc1-unclaimed-v1",
        expressivity_class=ExpressivityClass.NC1,
        task_family="permutation_composition_s5",
        permutation_group_order=5,
        sequence_length=16,
        measured_accuracy=0.9,
        chance_baseline=0.008333,
        claims_permutation_composition=False,
        has_explicit_external_state=False,
        unresolved_failure_modes=("nc1_depth_budget_exceeded_above_4096",),
    )
    with pytest.raises(ModelArtifactManifestError) as exc_unclaimed:
        evaluate_permutation_composition_gate(ExpressivityClass.NC1, nc1_unclaimed)
    assert exc_unclaimed.value.reason == REASON_INVALID_NEGATIVE_BENCHMARK_REPORT


def test_arch_g2_gate_and_registry_reject_silent_overwrite_and_degenerate_chance_baseline() -> None:
    """Teste consumidor/integração fail-first ARCH-G2 em PretrainingModelRegistry.promote(): bloqueia sobrescrita silenciosa de classification, chance_baseline<=0 e accuracy sub-limiar."""
    priv_hex, pub_hex = generate_evaluator_keypair()
    key_registry = EvaluatorKeyRegistry(trusted_pubkeys=[pub_hex])
    registry = PretrainingModelRegistry(
        key_registry=key_registry,
        promotion_gate=PretrainingPromotionGate(min_external_replications=1),
    )

    ladder = run_pretraining_ladder_10m_to_1b(
        model_id_prefix="arkhe-arch-g2-hardened",
        model_version="1.0.0",
        dataset_manifest_blake3=DATASET_MANIFEST_BLAKE3,
        shard_report_digest=SHARD_REPORT_DIGEST,
        tokenizer_digest=TOKENIZER_DIGEST,
        signing_private_key_hex=priv_hex,
        signer_id="arkhe-pretrain-arch-g2-01",
        seed=20260421,
        signed_at=FIXED_NOW,
    )
    artifact_1b = ladder.target_1b_artifact

    hybrid_manifest = sign_model_artifact_manifest(
        replace(
            artifact_1b.manifest,
            model_id="arkhe-arch-g2-hybrid-hardened-1b",
            architecture=replace(
                artifact_1b.manifest.architecture,
                expressivity_class=ExpressivityClass.HYBRID_EXPLICIT_STATE.value,
                uses_external_tools=True,
                uses_external_memory=False,
            ),
            expressivity_class=ExpressivityClass.HYBRID_EXPLICIT_STATE,
            provenance=None,
        ),
        private_key_hex=priv_hex,
        signer_id="arkhe-pretrain-arch-g2-01",
        signed_at=FIXED_NOW + 1,
    )
    registry.pin(
        hybrid_manifest,
        actor_id="arch-g2-pinner",
        weights_bytes=artifact_1b.weights_bytes,
        now=FIXED_NOW + 2,
    )

    valid_card, valid_gate_bundle, valid_state, valid_deriv_digest = (
        _make_valid_aaca_bundle_and_derivation(
            priv_hex, key_registry, algorithm_id="A21", now=FIXED_NOW + 10
        )
    )
    hybrid_bundle = _make_valid_promotion_bundle(
        artifact_1b.weights_sha256,
        shard_report_digest=artifact_1b.manifest.shard_report_digest,
        mup_evidence_digest=artifact_1b.manifest.mup_coordinate_digest,
        algorithm_card=valid_card,
        derived_epistemic_state=valid_state,
        epistemic_derivation_digest=valid_deriv_digest,
        expressivity_class=ExpressivityClass.HYBRID_EXPLICIT_STATE,
        uses_external_tools=True,
        uses_external_memory=False,
    )
    hybrid_aibom = _make_valid_aibom_document(hybrid_manifest.model_id, artifact_1b.weights_sha256)

    # 1. HYBRID_EXPLICIT_STATE declarando IN_CLASS quando measured_accuracy <= chance_baseline -> bloqueado sem sobrescrita silenciosa
    hybrid_forged_in_class = NegativeBenchmarkReport(
        benchmark_id="s5-hybrid-forged-in-class-v1",
        expressivity_class=ExpressivityClass.HYBRID_EXPLICIT_STATE,
        task_family="permutation_composition",
        permutation_group_order=5,
        sequence_length=16,
        measured_accuracy=0.008,
        chance_baseline=0.008333,
        claims_permutation_composition=False,
        has_explicit_external_state=True,
        unresolved_failure_modes=("external_tool_timeout_on_s5",),
        classification=PermutationCompositionVerdict.IN_CLASS,
    )
    with pytest.raises(ModelRegistryLifecycleError) as exc_forged:
        registry.promote(
            hybrid_manifest.model_id,
            promotion_bundle=hybrid_bundle,
            actor_id="arch-g2-promoter",
            weights_bytes=artifact_1b.weights_bytes,
            aibom_document=hybrid_aibom,
            algorithm_card=valid_card,
            gate_evidence_bundle=valid_gate_bundle,
            negative_benchmark_report=hybrid_forged_in_class,
            now=FIXED_NOW + 11,
        )
    assert exc_forged.value.reason == REASON_INVALID_NEGATIVE_BENCHMARK_REPORT
    assert registry.active_model_id is None

    # 2. chance_baseline == 0.0 com measured_accuracy == 0.01 tentando reivindicar IN_CLASS -> bloqueado fail-closed
    zero_chance_report = NegativeBenchmarkReport(
        benchmark_id="s5-zero-chance-bypass-v1",
        expressivity_class=ExpressivityClass.HYBRID_EXPLICIT_STATE,
        task_family="permutation_composition",
        permutation_group_order=5,
        sequence_length=16,
        measured_accuracy=0.01,
        chance_baseline=0.0,
        claims_permutation_composition=True,
        has_explicit_external_state=True,
        unresolved_failure_modes=("external_tool_timeout_on_s5",),
    )
    with pytest.raises(ModelRegistryLifecycleError) as exc_zero_chance:
        registry.promote(
            hybrid_manifest.model_id,
            promotion_bundle=hybrid_bundle,
            actor_id="arch-g2-promoter",
            weights_bytes=artifact_1b.weights_bytes,
            aibom_document=hybrid_aibom,
            algorithm_card=valid_card,
            gate_evidence_bundle=valid_gate_bundle,
            negative_benchmark_report=zero_chance_report,
            now=FIXED_NOW + 12,
        )
    assert exc_zero_chance.value.reason == REASON_INVALID_NEGATIVE_BENCHMARK_REPORT
    assert registry.active_model_id is None

    # 3. chance_baseline == 1.0 (degenerado) -> bloqueado fail-closed
    unit_chance_report = replace(
        zero_chance_report,
        benchmark_id="s5-unit-chance-bypass-v1",
        chance_baseline=1.0,
        measured_accuracy=1.0,
    )
    with pytest.raises(ModelArtifactManifestError) as exc_unit_chance:
        evaluate_permutation_composition_gate(
            ExpressivityClass.HYBRID_EXPLICIT_STATE, unit_chance_report
        )
    assert exc_unit_chance.value.reason == REASON_INVALID_NEGATIVE_BENCHMARK_REPORT

    # 4. measured_accuracy == 0.01 sobre chance_baseline válido (0.0083) abaixo de ARCH_G2_MIN_IN_CLASS_ACCURACY -> não aprova IN_CLASS
    sub_threshold_report = NegativeBenchmarkReport(
        benchmark_id="s5-sub-threshold-in-class-v1",
        expressivity_class=ExpressivityClass.HYBRID_EXPLICIT_STATE,
        task_family="permutation_composition",
        permutation_group_order=5,
        sequence_length=16,
        measured_accuracy=0.01,
        chance_baseline=0.0083,
        claims_permutation_composition=True,
        has_explicit_external_state=True,
        unresolved_failure_modes=("external_tool_timeout_on_s5",),
    )
    with pytest.raises(ModelRegistryLifecycleError) as exc_sub_threshold:
        registry.promote(
            hybrid_manifest.model_id,
            promotion_bundle=hybrid_bundle,
            actor_id="arch-g2-promoter",
            weights_bytes=artifact_1b.weights_bytes,
            aibom_document=hybrid_aibom,
            algorithm_card=valid_card,
            gate_evidence_bundle=valid_gate_bundle,
            negative_benchmark_report=sub_threshold_report,
            now=FIXED_NOW + 13,
        )
    assert exc_sub_threshold.value.reason == REASON_PERMUTATION_COMPOSITION_BENCHMARK_FAILED
    assert registry.active_model_id is None

    # 5. Grupo solúvel S_4 em PretrainingModelRegistry.promote() -> bloqueado fail-closed
    solvable_promote_report = NegativeBenchmarkReport(
        benchmark_id="s4-promote-bypass-v1",
        expressivity_class=ExpressivityClass.HYBRID_EXPLICIT_STATE,
        task_family="permutation_composition",
        permutation_group_order=4,
        sequence_length=16,
        measured_accuracy=0.94,
        chance_baseline=0.041667,
        claims_permutation_composition=True,
        has_explicit_external_state=True,
        unresolved_failure_modes=("external_tool_timeout_on_s4",),
    )
    with pytest.raises(ModelRegistryLifecycleError) as exc_solvable_promote:
        registry.promote(
            hybrid_manifest.model_id,
            promotion_bundle=hybrid_bundle,
            actor_id="arch-g2-promoter",
            weights_bytes=artifact_1b.weights_bytes,
            aibom_document=hybrid_aibom,
            algorithm_card=valid_card,
            gate_evidence_bundle=valid_gate_bundle,
            negative_benchmark_report=solvable_promote_report,
            now=FIXED_NOW + 14,
        )
    assert exc_solvable_promote.value.reason == REASON_INVALID_NEGATIVE_BENCHMARK_REPORT
    assert registry.active_model_id is None


def test_arch_g1_rejects_empty_hybrid_explicit_state_and_passport_disguise() -> None:
    """Teste consumidor E2E ARCH-G1 (Guardrail #1): rejeita HYBRID_EXPLICIT_STATE vazio e passaporte disfarçado/OUT_OF_CLASS."""
    import copy

    from arkhe_runtime.arch_expressivity_contract import (
        REASON_ARCH_G1_OUT_OF_CLASS_REJECTED,
        REASON_DISGUISED_HYBRID_EXPRESSIVITY_CLASS,
        REASON_EMPTY_HYBRID_EXPRESSIVITY_CLASS,
    )
    from arkhe_runtime.model_foundry_assurance import (
        ModelPassportValidationError,
        parse_model_passport_dict,
        validate_model_passport,
    )

    priv_hex, pub_hex = generate_evaluator_keypair()
    key_registry = EvaluatorKeyRegistry(trusted_pubkeys={pub_hex})
    ladder = run_pretraining_ladder_10m_to_1b(
        model_id_prefix="arkhe-arch-g1-empty-hybrid",
        model_version="v1.0.0-g1",
        dataset_manifest_blake3=DATASET_MANIFEST_BLAKE3,
        shard_report_digest=SHARD_REPORT_DIGEST,
        tokenizer_digest=TOKENIZER_DIGEST,
        signing_private_key_hex=priv_hex,
        signer_id="arkhe-foundry-signer-01",
        signed_at=FIXED_NOW,
    )
    artifact_1b = ladder.target_1b_artifact
    gpai_summary = validate_gpai_training_data_provenance(
        DEFAULT_TRAINING_DATA_PROVENANCE, DEFAULT_VERSIONED_DATA_CARD
    )
    valid_passport_dict = _make_valid_seed_passport_for_artifact(
        artifact_1b,
        f1_experiment_hash=F1_EXPERIMENT_HASH,
        training_data_provenance_digest=gpai_summary["training_data_provenance_digest"],
        versioned_data_card_digest=gpai_summary["data_card_digest"],
    )

    # 1. PretrainingPromotionGate.evaluate() bloqueia HYBRID_EXPLICIT_STATE sem sinais externos
    gate = PretrainingPromotionGate(min_external_replications=1)
    empty_hybrid_bundle = replace(
        _make_valid_promotion_bundle(
            artifact_1b.weights_sha256,
            shard_report_digest=SHARD_REPORT_DIGEST,
            mup_evidence_digest=artifact_1b.manifest.mup_coordinate_digest,
        ),
        expressivity_class=ExpressivityClass.HYBRID_EXPLICIT_STATE,
        architecture_family="dense_transformer",
        uses_external_tools=False,
        uses_external_memory=False,
        uses_explicit_state_scratchpad=False,
        external_capabilities=(),
    )
    dec_empty = gate.evaluate(
        empty_hybrid_bundle,
        expected_weights_sha256=artifact_1b.weights_sha256,
        now=FIXED_NOW + 10,
    )
    assert dec_empty.eligible is False
    assert dec_empty.status is AssuranceGateStatus.FAILED
    assert REASON_EMPTY_HYBRID_EXPRESSIVITY_CLASS in dec_empty.reasons

    # 2. validate_model_passport() e pin() rejeitam ssm_melhorado/rag_tool_agent com TC0, OUT_OF_CLASS e HYBRID vazio
    registry = PretrainingModelRegistry(key_registry=key_registry)
    for bad_family, bad_class, expected_reason in (
        ("ssm_melhorado", "TC0", REASON_DISGUISED_HYBRID_EXPRESSIVITY_CLASS),
        ("rag_tool_agent", "TC0", REASON_DISGUISED_HYBRID_EXPRESSIVITY_CLASS),
        ("dense_transformer", "OUT_OF_CLASS", REASON_ARCH_G1_OUT_OF_CLASS_REJECTED),
        (
            "dense_transformer",
            "HYBRID_EXPLICIT_STATE",
            REASON_EMPTY_HYBRID_EXPRESSIVITY_CLASS,
        ),
    ):
        bad_passport = copy.deepcopy(valid_passport_dict)
        bad_passport["identity"]["architecture_family"] = bad_family
        bad_passport["identity"]["expressivity_class"] = bad_class

        with pytest.raises(ModelPassportValidationError) as exc_parse:
            parse_model_passport_dict(bad_passport)
        assert exc_parse.value.reason == expected_reason

        with pytest.raises(ModelRegistryLifecycleError) as exc_pin:
            registry.pin(
                artifact_1b.manifest,
                actor_id="arch-g1-pinner",
                weights_bytes=artifact_1b.weights_bytes,
                model_passport=bad_passport,
                now=FIXED_NOW + 15,
            )
        assert exc_pin.value.reason == expected_reason

    # 3. Controle positivo: HYBRID_EXPLICIT_STATE com família híbrida explícita é aceito no ModelPassport
    valid_hybrid_dict = copy.deepcopy(valid_passport_dict)
    valid_hybrid_dict["identity"]["architecture_family"] = "hybrid_tool_transformer"
    valid_hybrid_dict["identity"]["expressivity_class"] = (
        ExpressivityClass.HYBRID_EXPLICIT_STATE.value
    )
    parsed_hybrid = parse_model_passport_dict(valid_hybrid_dict)
    assert validate_model_passport(parsed_hybrid) == parsed_hybrid


def test_f01_normalize_digest_hex_rejects_internal_whitespace_bypass() -> None:
    """Regra F0.1: _normalize_digest_hex deve rejeitar espaços/tabs/newlines internos (bypass bytes.fromhex)."""
    malformed_digests: tuple[object, ...] = (
        "aa" + (" " * 60) + "bb",
        "0xaa" + (" " * 60) + "bb",
        "aa" + ("\t" * 60) + "bb",
        "aa" + ("\n" * 60) + "bb",
        "aa" + ("\r" * 60) + "bb",
        "0x" + ("0" * 64),
        "0" * 64,
        123,
        None,
    )
    for bad_digest in malformed_digests:
        assert _normalize_digest_hex(bad_digest) is None

    # Controle positivo: 64 caracteres hexadecimais válidos (com ou sem prefixo 0x)
    valid_hex = "a1" * 32
    assert _normalize_digest_hex(valid_hex) == valid_hex
    assert _normalize_digest_hex(f"0x{valid_hex}") == valid_hex


@pytest.mark.parametrize(
    "bad_hex64",
    [
        "aa" + (" " * 60) + "bb",
        "aa" + ("\t" * 60) + "bb",
        "aa" + ("\n" * 60) + "bb",
        "aa" + ("\r" * 60) + "bb",
    ],
)
def test_model_registry_hex_validators_reject_internal_whitespace_bypass(bad_hex64: str) -> None:
    """Validadores hex de model_artifact_manifest, model_foundry_assurance e model_foundry_growth devem rejeitar whitespace interno."""
    from arkhe_runtime.model_artifact_manifest import (
        ModelArtifactManifestError,
    )
    from arkhe_runtime.model_artifact_manifest import (
        _require_non_zero_hex as manifest_require_non_zero_hex,
    )
    from arkhe_runtime.model_foundry_assurance import (
        ModelPassportValidationError,
    )
    from arkhe_runtime.model_foundry_assurance import (
        _require_non_zero_hex as assurance_require_non_zero_hex,
    )
    from arkhe_runtime.model_foundry_growth import _require_sha256_hex as growth_require_sha256_hex

    with pytest.raises(ModelArtifactManifestError) as exc_manifest:
        manifest_require_non_zero_hex(bad_hex64, "weights_sha256")
    assert exc_manifest.value.reason == "invalid_weights_sha256"

    with pytest.raises(ModelPassportValidationError) as exc_assurance:
        assurance_require_non_zero_hex(bad_hex64, "passport_digest")
    assert exc_assurance.value.reason == "invalid_passport_digest"

    with pytest.raises(ModelArtifactManifestError) as exc_growth:
        growth_require_sha256_hex(
            bad_hex64,
            "parent_weights_sha256",
            error_cls=ModelArtifactManifestError,
        )
    assert exc_growth.value.reason == "invalid_parent_weights_sha256"


def test_model_registry_lifecycle_error_normalizes_optional_invariant() -> None:
    """Garante que ModelRegistryLifecycleError aceita invariant opcional e normaliza para INV-ARKHE-09."""
    err_default = ModelRegistryLifecycleError("falha padrão")
    assert err_default.invariant == "INV-ARKHE-09"

    err_none = ModelRegistryLifecycleError("falha sem invariante", invariant=None)
    assert err_none.invariant == "INV-ARKHE-09"

    err_empty = ModelRegistryLifecycleError("falha com invariante vazio", invariant="")
    assert err_empty.invariant == "INV-ARKHE-09"

    err_explicit = ModelRegistryLifecycleError("falha AACA", invariant="AACA-I1")
    assert err_explicit.invariant == "AACA-I1"
