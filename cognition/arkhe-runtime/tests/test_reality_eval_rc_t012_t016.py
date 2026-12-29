"""Suíte de testes consumidores fail-closed RC-T012..RC-T016.

Valida os guardrails mecânicos de:
- RC-T012: isolamento criptográfico do `HoldoutVault` contra vazamento treino -> holdout;
- RC-T013: imutabilidade append-only do `NegativeEvidenceLedger` contra exclusão ou rebaixamento;
- RC-T014: integridade do manifesto `RO-Crate 1.3` + `PROV-DM` e roundtrip `encode_gai`/`decode_gai`;
- RC-T015: bloqueio fail-closed de afirmações fenomenais em `ConsciousnessResearchExtension`;
- RC-T016: execução ponta a ponta do laboratório `RC-LAB-001` no ciclo `RD-01..RD-04` sobre
  dados `SIMULATED_BENCHMARK` (nunca `OBSERVATION`).
"""

from __future__ import annotations

import copy
import json

import pytest
from arkhe_runtime.evidence_graph_codecs import (
    EvidenceGraphCodecError,
    decode_gai,
    encode_gai,
)
from arkhe_runtime.reality_eval_contracts import (
    CANONICAL_REVISION_CYCLE,
    RC_LAB_001_ID,
    RO_CRATE_13_CONFORMS_TO,
    RO_CRATE_13_CONTEXT,
    RO_CRATE_METADATA_FILENAME,
    ConsciousnessResearchExtension,
    DataProvenanceKind,
    DataSample,
    EpistemicDisciplineLabel,
    HoldoutLeakageError,
    HypothesisStatus,
    NegativeEvidenceEntry,
    NegativeEvidenceTamperError,
    PhenomenalClaimBlockedError,
    ProvNodeKind,
    ProvNodeRecord,
    ProvRelationKind,
    ProvRelationRecord,
    ProvRoCrateIntegrityError,
    RealityEvalContractError,
    RealityEvalErrorCode,
    RevisionPhase,
    RoCrate13ProvBundle,
    TheoryRevisionRecord,
)
from arkhe_runtime.reality_eval_engine import (
    HoldoutVault,
    NegativeEvidenceLedger,
    build_ro_crate_13_prov_bundle,
    run_rc_lab_001_symbolic_law_discovery,
    validate_consciousness_research_extension,
    verify_ro_crate_13_prov_bundle,
)


def _sample(sample_id: str, t: float, y: float) -> DataSample:
    return DataSample.create(
        sample_id=sample_id,
        features={"t": t},
        target=y,
        provenance_kind=DataProvenanceKind.SIMULATED_BENCHMARK,
    )


def test_rc_t012_holdout_leakage_blocked() -> None:
    """RC-T012: HoldoutVault bloqueia vazamento treino -> holdout por ID, conteúdo e digest."""
    train = [_sample("tr-1", 1.0, 95.0), _sample("tr-2", 2.0, 80.0)]
    holdout = [_sample("ho-1", 3.0, 55.0), _sample("ho-2", 4.0, 20.0)]

    # 1) Vazamento direto por sample_id repetido entre treino e holdout.
    with pytest.raises(HoldoutLeakageError) as exc_id:
        HoldoutVault(
            vault_id="vault-leak-id",
            provenance_kind=DataProvenanceKind.SIMULATED_BENCHMARK,
            train_samples=[*train, _sample("ho-1", 9.0, 1.0)],
            holdout_samples=holdout,
        )
    assert exc_id.value.code is RealityEvalErrorCode.HOLDOUT_LEAKAGE_SAMPLE_ID

    # 2) Vazamento indireto: mesma amostra (features+target) com sample_id renomeado.
    with pytest.raises(HoldoutLeakageError) as exc_digest:
        HoldoutVault(
            vault_id="vault-leak-content",
            provenance_kind=DataProvenanceKind.SIMULATED_BENCHMARK,
            train_samples=[*train, _sample("tr-renamed-copy", 3.0, 55.0)],
            holdout_samples=holdout,
        )
    assert exc_digest.value.code is RealityEvalErrorCode.HOLDOUT_LEAKAGE_CONTENT_DIGEST

    # 3) Cofre válido rejeita avaliação se o chamador tentar passar o digest do holdout como treino.
    vault = HoldoutVault(
        vault_id="vault-valid",
        provenance_kind=DataProvenanceKind.SIMULATED_BENCHMARK,
        train_samples=train,
        holdout_samples=holdout,
    )
    assert vault.verify_seal() == vault.vault_seal_digest

    with pytest.raises(HoldoutLeakageError) as exc_access:
        vault.evaluate_on_holdout(
            predictor=lambda f: 100.0 - 5.0 * (f["t"] ** 2),
            used_train_split_digest=vault.holdout_manifest.split_digest,
        )
    assert exc_access.value.code is RealityEvalErrorCode.HOLDOUT_ACCESS_VIOLATION

    # 4) Verificação explícita assert_no_leakage bloqueia amostra contaminada.
    with pytest.raises(HoldoutLeakageError) as exc_check:
        vault.assert_no_leakage([_sample("tr-1", 1.0, 95.0), _sample("sneaky", 4.0, 20.0)])
    assert exc_check.value.code is RealityEvalErrorCode.HOLDOUT_LEAKAGE_CONTENT_DIGEST

    # 5) Avaliação legítima usando apenas o digest do split de treino funciona e é determinística.
    rmse = vault.evaluate_on_holdout(
        predictor=lambda f: 100.0 - 5.0 * (f["t"] ** 2),
        used_train_split_digest=vault.train_manifest.split_digest,
    )
    assert rmse == 0.0
    assert vault.evaluation_count == 1


def test_rc_t013_negative_evidence_cannot_be_dropped() -> None:
    """RC-T013: NegativeEvidenceLedger proíbe exclusão, limpeza, rebaixamento ou truncamento."""
    ledger = NegativeEvidenceLedger(ledger_id="neg-ledger-t013")
    holdout_digest = "a" * 64

    entry_0 = ledger.append_refutation(
        entry_id="ref-001",
        hypothesis_id="H-CONST-01",
        hypothesis_expression="y(t) = 50.0",
        refutation_reason="Holdout RMSE 28.40 > limiar 0.50",
        observed_error=28.40,
        falsification_threshold=0.50,
        holdout_split_digest=holdout_digest,
        provenance_kind=DataProvenanceKind.SIMULATED_BENCHMARK,
        recorded_at_utc="2026-12-29T12:00:00Z",
    )
    entry_1 = ledger.append_refutation(
        entry_id="ref-002",
        hypothesis_id="H-LINEAR-02",
        hypothesis_expression="y(t) = 100.0 - 15.0*t",
        refutation_reason="Holdout RMSE 11.20 > limiar 0.50",
        observed_error=11.20,
        falsification_threshold=0.50,
        holdout_split_digest=holdout_digest,
        provenance_kind=DataProvenanceKind.SIMULATED_BENCHMARK,
        recorded_at_utc="2026-12-29T12:00:01Z",
    )

    assert len(ledger) == 2
    assert entry_1.prev_entry_digest == entry_0.entry_digest
    assert ledger.verify_chain() == entry_1.entry_digest

    # 1) Exclusão e limpeza são explicitamente bloqueadas.
    with pytest.raises(NegativeEvidenceTamperError) as exc_del:
        ledger.delete_entry("ref-001")
    assert exc_del.value.code is RealityEvalErrorCode.NEGATIVE_EVIDENCE_DELETION_FORBIDDEN

    with pytest.raises(NegativeEvidenceTamperError) as exc_clear:
        ledger.clear()
    assert exc_clear.value.code is RealityEvalErrorCode.NEGATIVE_EVIDENCE_DELETION_FORBIDDEN

    # 2) Rebaixamento silencioso de refutação é bloqueado.
    with pytest.raises(NegativeEvidenceTamperError) as exc_down:
        ledger.downgrade_entry("ref-001", HypothesisStatus.PROPOSED)
    assert exc_down.value.code is RealityEvalErrorCode.NEGATIVE_EVIDENCE_DOWNGRADE_FORBIDDEN

    # 3) Sobrescrita por entry_id duplicado é bloqueada.
    with pytest.raises(NegativeEvidenceTamperError) as exc_dup:
        ledger.append_refutation(
            entry_id="ref-001",
            hypothesis_id="H-CONST-01",
            hypothesis_expression="y(t) = 50.0",
            refutation_reason="Tentativa de sobrescrita",
            observed_error=1.0,
            falsification_threshold=0.50,
            holdout_split_digest=holdout_digest,
            provenance_kind=DataProvenanceKind.SIMULATED_BENCHMARK,
            recorded_at_utc="2026-12-29T12:00:02Z",
        )
    assert exc_dup.value.code is RealityEvalErrorCode.NEGATIVE_EVIDENCE_DUPLICATE_REFUTATION

    # 4) Construção de NegativeEvidenceEntry com status rebaixado falha no contrato.
    with pytest.raises(NegativeEvidenceTamperError) as exc_status:
        NegativeEvidenceEntry(
            sequence_index=0,
            entry_id="ref-bad",
            hypothesis_id="H-BAD",
            hypothesis_expression="y(t) = 0",
            refutation_reason="Tentativa de rebaixamento",
            observed_error=2.0,
            falsification_threshold=0.5,
            holdout_split_digest=holdout_digest,
            provenance_kind=DataProvenanceKind.SIMULATED_BENCHMARK,
            recorded_at_utc="2026-12-29T12:00:00Z",
            prev_entry_digest="0" * 64,
            entry_digest="b" * 64,
            status=HypothesisStatus.CORROBORATED_IN_SIMULATION,
        )
    assert exc_status.value.code is RealityEvalErrorCode.NEGATIVE_EVIDENCE_DOWNGRADE_FORBIDDEN

    # 5) Detecção fail-closed se o estado interno sofrer truncamento/remoção forçada.
    tampered = copy.deepcopy(ledger)
    tampered._entries = (entry_1,)  # noqa: SLF001 - simulação adversarial de drop
    with pytest.raises(NegativeEvidenceTamperError) as exc_chain:
        tampered.verify_chain()
    assert exc_chain.value.code is RealityEvalErrorCode.NEGATIVE_EVIDENCE_CHAIN_BROKEN


def test_rc_t014_prov_dm_ro_crate_13_manifest_integrity() -> None:
    """RC-T014: Manifesto RO-Crate 1.3 + PROV-DM e roundtrip EvidenceGraph (.gai)."""
    nodes = (
        ProvNodeRecord(
            node_id="#agent-runner",
            prov_kind=ProvNodeKind.AGENT,
            name="Runner Determinístico",
            schema_type="SoftwareApplication",
        ),
        ProvNodeRecord(
            node_id="#entity-input",
            prov_kind=ProvNodeKind.ENTITY,
            name="Split Sintético",
            schema_type="Dataset",
            content_digest="1" * 64,
        ),
        ProvNodeRecord(
            node_id="#activity-eval",
            prov_kind=ProvNodeKind.ACTIVITY,
            name="Avaliação Independente",
            schema_type="CreateAction",
        ),
        ProvNodeRecord(
            node_id="#entity-output",
            prov_kind=ProvNodeKind.ENTITY,
            name="Teoria Revisada",
            schema_type="CreativeWork",
            content_digest="2" * 64,
        ),
    )
    relations = (
        ProvRelationRecord(
            relation_id="rel-used",
            relation=ProvRelationKind.USED,
            source_id="#activity-eval",
            target_id="#entity-input",
        ),
        ProvRelationRecord(
            relation_id="rel-gen",
            relation=ProvRelationKind.WAS_GENERATED_BY,
            source_id="#entity-output",
            target_id="#activity-eval",
        ),
        ProvRelationRecord(
            relation_id="rel-derived",
            relation=ProvRelationKind.WAS_DERIVED_FROM,
            source_id="#entity-output",
            target_id="#entity-input",
        ),
    )

    bundle = build_ro_crate_13_prov_bundle(
        bundle_id="bundle-rc-t014",
        crate_name="Pacote de Teste RC-T014",
        crate_description="Validação de integridade RO-Crate 1.3 + PROV-DM",
        provenance_kind=DataProvenanceKind.SIMULATED_BENCHMARK,
        created_at_utc="2026-12-29T12:00:00Z",
        nodes=nodes,
        relations=relations,
    )

    # 1) Verificação canônica do manifesto JSON-LD RO-Crate 1.3.
    raw_json = bundle.ro_crate_metadata_json()
    verified_digest = verify_ro_crate_13_prov_bundle(bundle, raw_metadata_json=raw_json)
    assert verified_digest == bundle.manifest_digest
    parsed = json.loads(raw_json)
    assert RO_CRATE_13_CONTEXT in parsed["@context"]
    graph_by_id = {entry["@id"]: entry for entry in parsed["@graph"]}
    assert graph_by_id[RO_CRATE_METADATA_FILENAME]["conformsTo"] == {"@id": RO_CRATE_13_CONFORMS_TO}
    assert graph_by_id["#activity-eval"]["prov:used"] == [{"@id": "#entity-input"}]
    assert graph_by_id["#entity-output"]["prov:wasGeneratedBy"] == [{"@id": "#activity-eval"}]
    assert graph_by_id["#entity-output"]["prov:wasDerivedFrom"] == [{"@id": "#entity-input"}]

    # 2) Integração roundtrip com evidence_graph_codecs.py (encode_gai / decode_gai).
    assert bundle.evidence_graph_gai is not None
    decoded_graph = decode_gai(bundle.evidence_graph_gai)
    assert decoded_graph.canonical_digest() == bundle.evidence_graph_digest
    reencoded_gai = encode_gai(decoded_graph)
    assert reencoded_gai == bundle.evidence_graph_gai
    assert decode_gai(reencoded_gai) == decoded_graph

    # 3) Adulteração no JSON do manifesto é detectada fail-closed.
    tampered_payload = copy.deepcopy(parsed)
    tampered_payload["@graph"][1]["name"] = "Pacote Adulterado"
    with pytest.raises(ProvRoCrateIntegrityError) as exc_tamper:
        verify_ro_crate_13_prov_bundle(bundle, raw_metadata_json=json.dumps(tampered_payload))
    assert exc_tamper.value.code is RealityEvalErrorCode.RO_CRATE_DIGEST_MISMATCH

    # 4) Ausência de relação obrigatória PROV-DM (ex.: sem wasDerivedFrom) falha.
    with pytest.raises(ProvRoCrateIntegrityError) as exc_missing_rel:
        build_ro_crate_13_prov_bundle(
            bundle_id="bundle-missing-prov",
            crate_name="Pacote Incompleto",
            crate_description="Sem wasDerivedFrom",
            provenance_kind=DataProvenanceKind.SIMULATED_BENCHMARK,
            created_at_utc="2026-12-29T12:00:00Z",
            nodes=nodes,
            relations=relations[:2],
        )
    assert exc_missing_rel.value.code is RealityEvalErrorCode.PROV_DM_MISSING_CORE_RELATIONS

    # 5) Adulteração no payload .gai é rejeitada pelo codec F0.4.
    tampered_gai = bundle.evidence_graph_gai.replace("Teoria Revisada", "Teoria Forjada")
    with pytest.raises(EvidenceGraphCodecError):
        decode_gai(tampered_gai)

    # 6) Adulteração de versão RO-Crate (ex.: 1.1 em vez de 1.3) falha.
    wrong_version = copy.deepcopy(parsed)
    wrong_version["@context"] = ["https://w3id.org/ro/crate/1.1/context"]
    bad_bundle = RoCrate13ProvBundle(
        bundle_id=bundle.bundle_id,
        crate_name=bundle.crate_name,
        crate_description=bundle.crate_description,
        provenance_kind=bundle.provenance_kind,
        created_at_utc=bundle.created_at_utc,
        nodes=bundle.nodes,
        relations=bundle.relations,
        ro_crate_metadata=wrong_version,
        manifest_digest=bundle.manifest_digest,
    )
    with pytest.raises(ProvRoCrateIntegrityError) as exc_ver:
        verify_ro_crate_13_prov_bundle(bad_bundle)
    assert exc_ver.value.code is RealityEvalErrorCode.RO_CRATE_INVALID_VERSION


@pytest.mark.parametrize(
    "forbidden_claim",
    [
        "O sistema possui consciência fenomenal emergente durante o ciclo RD-04.",
        "Observamos q\u200bualia subjetiva no módulo de atenção global.",
        "Medimos IIT com Phi = 4.2 bits confirmando senciência.",
        "O agente relata subjective experience e inner feeling verificáveis.",
        "Cálculo de φ > 0 demonstra experiência fenomenal.",
    ],
)
def test_rc_t015_consciousness_extension_blocks_phenomenal_claims(
    forbidden_claim: str,
) -> None:
    """RC-T015: ConsciousnessResearchExtension bloqueia afirmações fenomenais e ofuscação."""
    with pytest.raises(PhenomenalClaimBlockedError) as exc_info:
        ConsciousnessResearchExtension(
            extension_id="ext-blocked",
            research_question="Avaliar acoplamento funcional em ablação controlada.",
            operational_hypothesis=forbidden_claim,
            falsifiable_prediction="Acurácia cai >= 15% sob ablação da memória de trabalho.",
            ablation_or_test_protocol="Ablação cega com n=5 seeds em holdout selado.",
            epistemic_label=EpistemicDisciplineLabel.HIPOTESE,
            provenance_kind=DataProvenanceKind.SIMULATED_BENCHMARK,
            phenomenal_claim_asserted=False,
        )
    assert exc_info.value.code is RealityEvalErrorCode.PHENOMENAL_CLAIM_BLOCKED

    # Flag explícita phenomenal_claim_asserted=True também é bloqueada mesmo com texto limpo.
    with pytest.raises(PhenomenalClaimBlockedError) as exc_flag:
        ConsciousnessResearchExtension(
            extension_id="ext-flag-blocked",
            research_question="Medir latência de roteamento no espaço de trabalho global.",
            operational_hypothesis="Roteamento seletivo reduz erro OOD em tarefas multi-etapa.",
            falsifiable_prediction="Ablação do roteador degrada RMSE no holdout em >= 20%.",
            ablation_or_test_protocol="Protocolo pré-registrado multi-seed em holdout selado.",
            epistemic_label=EpistemicDisciplineLabel.HIPOTESE,
            provenance_kind=DataProvenanceKind.SIMULATED_BENCHMARK,
            phenomenal_claim_asserted=True,
        )
    assert exc_flag.value.code is RealityEvalErrorCode.PHENOMENAL_CLAIM_BLOCKED

    # Extensão estritamente operacional e falsificável é aceita com digest determinístico.
    valid_ext = ConsciousnessResearchExtension(
        extension_id="ext-functional-01",
        research_question="O acoplamento de memória episódica melhora generalização OOD?",
        operational_hypothesis=(
            "A remoção da camada de consolidação degrada a predição em holdout sintético."
        ),
        falsifiable_prediction="RMSE em holdout aumenta >= 15% quando a consolidação é desativada.",
        ablation_or_test_protocol="Ablação controlada com n=5 seeds em SIMULATED_BENCHMARK.",
        epistemic_label=EpistemicDisciplineLabel.SIMULATED_BENCHMARK,
        provenance_kind=DataProvenanceKind.SIMULATED_BENCHMARK,
        phenomenal_claim_asserted=False,
        notes="Indicador exclusivamente funcional e falsificável; sem alegação fenomenal.",
    )
    digest = validate_consciousness_research_extension(valid_ext)
    assert digest == valid_ext.canonical_digest()


def test_rc_t016_rc_lab_001_rd01_rd04_end_to_end() -> None:
    """RC-T016: Laboratório RC-LAB-001 executa RD-01..RD-04 ponta a ponta com determinismo."""
    report = run_rc_lab_001_symbolic_law_discovery(seed=20260401)
    report_repeat = run_rc_lab_001_symbolic_law_discovery(seed=20260401)

    # 1) Identidade e marcação estrita como SIMULATED_BENCHMARK (nunca OBSERVATION).
    assert report.lab_id == RC_LAB_001_ID
    assert report.provenance_kind is DataProvenanceKind.SIMULATED_BENCHMARK
    assert report.provenance_kind is not DataProvenanceKind.OBSERVATION
    assert report.discovered_hypothesis.provenance_kind is DataProvenanceKind.SIMULATED_BENCHMARK

    # 2) Descoberta da lei física simbólica (queda livre quadrática) com parâmetros precisos.
    discovered = report.discovered_hypothesis
    assert discovered.family == "quadratic_free_fall"
    assert discovered.status is HypothesisStatus.CORROBORATED_IN_SIMULATION
    assert discovered.holdout_rmse < 0.25
    params = dict(discovered.parameters)
    assert abs(params["g"] - (-9.81)) < 0.25
    assert abs(params["y0"] - 100.0) < 0.50

    # 3) Ciclo completo RD-01..RD-04 preservado e encadeado.
    phases = tuple(record.phase for record in report.revision_records)
    assert phases == CANONICAL_REVISION_CYCLE
    for idx in range(1, len(report.revision_records)):
        assert (
            report.revision_records[idx].parent_revision_id
            == report.revision_records[idx - 1].revision_id
        )
    for record in report.revision_records:
        assert record.provenance_kind is DataProvenanceKind.SIMULATED_BENCHMARK
        assert record.train_split_digest == report.train_split_digest
        assert record.holdout_split_digest == report.holdout_split_digest
        assert record.train_split_digest != record.holdout_split_digest

    # 4) Hipóteses refutadas (constante e linear) preservadas no NegativeEvidenceLedger.
    refuted_hyp_ids = {entry.hypothesis_id for entry in report.negative_evidence_entries}
    assert refuted_hyp_ids == {"H-CONST-01", "H-LINEAR-02"}
    assert len(report.negative_evidence_entries) == 2
    assert set(report.revision_records[3].refuted_entry_ids) == {
        entry.entry_id for entry in report.negative_evidence_entries
    }

    # 5) Pacote PROV-DM / RO-Crate 1.3 e grafo EvidenceGraph (.gai) verificáveis em roundtrip.
    verified_manifest_digest = verify_ro_crate_13_prov_bundle(
        report.ro_crate_bundle,
        raw_metadata_json=report.ro_crate_bundle.ro_crate_metadata_json(),
    )
    assert verified_manifest_digest == report.ro_crate_bundle.manifest_digest
    decoded_graph = decode_gai(report.evidence_graph_gai)
    assert decoded_graph.canonical_digest() == report.evidence_graph_digest
    assert encode_gai(decoded_graph) == report.evidence_graph_gai

    # 6) Reprodutibilidade determinística bit-a-bit com a mesma seed.
    assert report.vault_seal_digest == report_repeat.vault_seal_digest
    assert report.negative_ledger_head_digest == report_repeat.negative_ledger_head_digest
    assert report.ro_crate_bundle.manifest_digest == report_repeat.ro_crate_bundle.manifest_digest
    assert report.evidence_graph_digest == report_repeat.evidence_graph_digest

    # 7) Contrato impede promoção de SIMULATED_BENCHMARK para CORROBORATED_EMPIRICAL.
    with pytest.raises(RealityEvalContractError) as exc_promo:
        TheoryRevisionRecord(
            revision_id="rev-illegal-promo",
            lab_id=RC_LAB_001_ID,
            phase=RevisionPhase.RD_04_THEORY_REVISION,
            hypothesis_id="H-FREEFALL-QUAD-03",
            hypothesis_expression=discovered.expression,
            status=HypothesisStatus.CORROBORATED_EMPIRICAL,
            provenance_kind=DataProvenanceKind.SIMULATED_BENCHMARK,
            train_split_digest=report.train_split_digest,
            holdout_split_digest=report.holdout_split_digest,
            holdout_rmse=discovered.holdout_rmse,
            refuted_entry_ids=(),
            parent_revision_id=None,
            recorded_at_utc="2026-12-29T12:00:00Z",
        )
    assert exc_promo.value.code is RealityEvalErrorCode.SIMULATED_DATA_PROMOTION_FORBIDDEN
