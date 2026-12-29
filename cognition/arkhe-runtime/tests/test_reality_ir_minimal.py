"""Testes consumidores e negativos do slice mínimo Reality IR (`RC-M03` + `RC-M06`).

Cobre obrigatoriamente:
- `RC-T003` (`RC-I03`): bloqueio *fail-closed* de *epistemic laundering* e separação
  estrita entre validade de execução, validade matemática e validade empírica;
- `RC-T006` (`RC-I06`): round-trip canônico determinístico via `f01_jcs_core.py`
  (`UTF-8 -> NFC -> RFC 8785 JCS -> SHA-256`), equivalência NFD/NFC e bloqueio de
  transformações divergentes ou aproximações não autorizadas.
"""

from __future__ import annotations

import json
import unicodedata
from typing import Any

import pytest
from arkhe_runtime.f01_jcs_core import (
    JCS_MAX_SAFE_INT,
    jcs_canonical_bytes,
    sha256_jcs_canonical,
)
from arkhe_runtime.reality_ir_contracts import (
    REALITY_IR_CANONICALIZATION_PROFILE,
    REALITY_IR_CORE_DOMAIN,
    REALITY_IR_SCHEMA_VERSION,
    EpistemicCategory,
    EpistemicLaunderingError,
    EpistemicNode,
    EpistemicStatus,
    PlaneValidity,
    ProvenanceRecord,
    RealityIRCanonicalizationError,
    RealityIRDocument,
    SemanticContract,
    SemanticPreservationError,
    SourceKind,
    TransformationContract,
    ValidationSeparation,
)
from arkhe_runtime.reality_ir_parser import (
    canonicalize_reality_ir,
    parse_epistemic_node,
    parse_reality_ir_document,
    parse_reality_ir_json,
    promote_epistemic_status,
    propose_epistemic_classification,
    reality_ir_digest,
    transition_epistemic_category,
    verify_semantic_preservation,
)


def _sample_observation_node(*, node_id: str = "obs-001") -> EpistemicNode:
    return EpistemicNode(
        node_id=node_id,
        category=EpistemicCategory.OBSERVATION,
        status=EpistemicStatus.PROPOSED,
        scope="lab-pendulum-v1",
        payload={"period_s": 2.006, "label": "medição_pêndulo"},
        provenance=ProvenanceRecord(
            origin_id="sensor-optical-gate-01",
            source_kind=SourceKind.INSTRUMENT_MEASUREMENT,
            acquisition_method="optical_photogate_v2",
            actor_id="ingest-service-a",
        ),
        validation=ValidationSeparation(
            execution_validity=PlaneValidity.VALID,
            mathematical_validity=PlaneValidity.UNASSESSED,
            empirical_validity=PlaneValidity.UNASSESSED,
        ),
    )


def _sample_hypothesis_node(*, node_id: str = "hyp-001") -> EpistemicNode:
    return propose_epistemic_classification(
        node_id=node_id,
        proposed_category=EpistemicCategory.HYPOTHESIS,
        scope="lab-pendulum-v1",
        payload={"formula": "T = 2 * pi * sqrt(L / g)", "regime": "small_angle"},
        origin_id="hyp-gen-run-42",
        source_kind=SourceKind.HYPOTHESIS_GENERATOR,
        acquisition_method="symbolic_regression_v1",
        actor_id="generator-agent-1",
        parent_ids=("obs-001",),
        justification="Proposta candidata derivada de obs-001.",
    )


def _sample_document() -> RealityIRDocument:
    return RealityIRDocument(
        schema_version=REALITY_IR_SCHEMA_VERSION,
        model_id="pendulum-minimal-model",
        model_version="0.1.0",
        domain=REALITY_IR_CORE_DOMAIN,
        scope="lab-pendulum-v1",
        nodes=(_sample_observation_node(), _sample_hypothesis_node()),
        semantic_contract=SemanticContract(
            contract_id="rc-core-exact-v1",
            canonicalization=REALITY_IR_CANONICALIZATION_PROFILE,
            preserved_invariants=("RC-I03", "RC-I06"),
            equivalence_class="CANONICAL_AST_EXACT",
            allow_approximation=False,
        ),
    )


# =============================================================================
# RC-T003 — Anti-Epistemic Laundering & Separação de Validades (RC-I03)
# =============================================================================


def test_rc_t003_blocks_epistemic_laundering() -> None:
    """RC-T003: bloqueia qualquer tentativa de *epistemic laundering* sob `RC-I03`."""
    # 1. Hipótese gerada por modelo nunca pode ser promovida a OBSERVATION.
    hyp = _sample_hypothesis_node()
    with pytest.raises(EpistemicLaunderingError) as exc_hyp:
        transition_epistemic_category(
            hyp,
            EpistemicCategory.OBSERVATION,
            justification="Tentativa indevida de tratar hipótese como observação.",
            actor_id="curator-1",
        )
    assert exc_hyp.value.invariant == "RC-I03"
    assert exc_hyp.value.reason == "category_laundering_to_observation"

    # 2. UNKNOWN não pode sofrer promoção silenciosa para OBSERVATION.
    unknown_node = propose_epistemic_classification(
        node_id="unk-001",
        proposed_category=EpistemicCategory.UNKNOWN,
        scope="lab-pendulum-v1",
        payload={"note": "sinal não classificado"},
        origin_id="raw-stream-7",
        source_kind=SourceKind.UNKNOWN,
        acquisition_method="unverified_import",
        actor_id="parser-rc-m03",
    )
    with pytest.raises(EpistemicLaunderingError) as exc_unk:
        transition_epistemic_category(
            unknown_node,
            EpistemicCategory.OBSERVATION,
            justification="Promoção silenciosa de UNKNOWN para OBSERVATION.",
            actor_id="parser-rc-m03",
        )
    assert exc_unk.value.invariant == "RC-I03"

    # 3. Dado sintético / de gerador rotulado diretamente como OBSERVATION é bloqueado.
    with pytest.raises(EpistemicLaunderingError) as exc_synth:
        propose_epistemic_classification(
            node_id="obs-fake-001",
            proposed_category=EpistemicCategory.OBSERVATION,
            scope="lab-pendulum-v1",
            payload={"period_s": 2.0},
            origin_id="sim-run-9",
            source_kind=SourceKind.SIMULATION,
            acquisition_method="rk4_simulator",
            actor_id="sim-worker",
        )
    assert exc_synth.value.invariant == "RC-I03"
    assert exc_synth.value.reason == "silent_promotion_to_observation_blocked"

    # 4. Separação de validades (RC-I03): execution_validity=VALID + mathematical_validity=VALID
    #    NÃO pode promover hipótese para SUPPORTED_WITHIN_SCOPE com empirical_validity != VALID.
    with pytest.raises(EpistemicLaunderingError) as exc_val:
        promote_epistemic_status(
            hyp,
            EpistemicStatus.SUPPORTED_WITHIN_SCOPE,
            validation=ValidationSeparation(
                execution_validity=PlaneValidity.VALID,
                mathematical_validity=PlaneValidity.VALID,
                empirical_validity=PlaneValidity.UNASSESSED,
            ),
            verifier_id="independent-eval-1",
            justification="Simulação executou e equação é dimensionalmente consistente.",
            independent_evidence_id="ev-001",
        )
    assert exc_val.value.invariant == "RC-I03"
    assert exc_val.value.reason == "validation_plane_conflation"

    # 5. Campo livre `truth=true` no payload ou no nó é bloqueado *fail-closed*.
    with pytest.raises(EpistemicLaunderingError) as exc_truth:
        parse_epistemic_node(
            {
                "node_id": "hyp-truth-001",
                "category": "HYPOTHESIS",
                "status": "PROPOSED",
                "scope": "lab-pendulum-v1",
                "payload": {"formula": "F=ma", "truth": True},
                "provenance": {
                    "origin_id": "gen-1",
                    "source_kind": "HYPOTHESIS_GENERATOR",
                    "acquisition_method": "llm_proposal",
                    "actor_id": "gen-actor",
                },
            }
        )
    assert exc_truth.value.invariant == "RC-I03"
    assert exc_truth.value.reason == "forbidden_free_truth_field"


def test_rc_t003_blocks_self_approval_and_contradicted_reversion() -> None:
    """Garante bloqueio de auto-aprovação e preservação de contradições (`RC-I03`)."""
    hyp = _sample_hypothesis_node()

    # Auto-aprovação pelo mesmo ator gerador deve falhar mesmo com validade empírica VALID.
    with pytest.raises(EpistemicLaunderingError) as exc_self:
        promote_epistemic_status(
            hyp,
            EpistemicStatus.SUPPORTED_WITHIN_SCOPE,
            validation=ValidationSeparation(
                execution_validity=PlaneValidity.VALID,
                mathematical_validity=PlaneValidity.VALID,
                empirical_validity=PlaneValidity.VALID,
            ),
            verifier_id=hyp.provenance.actor_id,
            justification="Auto-aprovação indevida.",
            independent_evidence_id="ev-999",
        )
    assert exc_self.value.invariant == "RC-I03"
    assert exc_self.value.reason == "self_approval_blocked"

    # Promoção legítima com verificador independente e evidência empírica independente passa.
    supported = promote_epistemic_status(
        hyp,
        EpistemicStatus.SUPPORTED_WITHIN_SCOPE,
        validation=ValidationSeparation(
            execution_validity=PlaneValidity.VALID,
            mathematical_validity=PlaneValidity.VALID,
            empirical_validity=PlaneValidity.VALID,
        ),
        verifier_id="independent-eval-2",
        justification="Validado contra holdout independente.",
        independent_evidence_id="ev-holdout-2026-01",
    )
    assert supported.status is EpistemicStatus.SUPPORTED_WITHIN_SCOPE
    assert supported.validation.empirical_validity is PlaneValidity.VALID

    # Nó marcado como CONTRADICTED não pode voltar para SUPPORTED_WITHIN_SCOPE sem nova evidência.
    contradicted = promote_epistemic_status(
        hyp,
        EpistemicStatus.CONTRADICTED,
        validation=ValidationSeparation(
            execution_validity=PlaneValidity.VALID,
            mathematical_validity=PlaneValidity.VALID,
            empirical_validity=PlaneValidity.INVALID,
        ),
        verifier_id="independent-eval-3",
        justification="Refutado em regime de grandes ângulos.",
        independent_evidence_id="ev-refutation-01",
    )
    with pytest.raises(EpistemicLaunderingError) as exc_rev:
        promote_epistemic_status(
            contradicted,
            EpistemicStatus.SUPPORTED_WITHIN_SCOPE,
            validation=ValidationSeparation(
                execution_validity=PlaneValidity.VALID,
                mathematical_validity=PlaneValidity.VALID,
                empirical_validity=PlaneValidity.VALID,
            ),
            verifier_id="independent-eval-4",
            justification="Tentativa de reverter contradição reutilizando evidência antiga.",
            independent_evidence_id="ev-refutation-01",
        )
    assert exc_rev.value.invariant == "RC-I03"
    assert exc_rev.value.reason == "contradicted_reversion_without_new_evidence"


def test_rc_t003_inference_requires_premises() -> None:
    """Inferência sem premissas em `provenance.parent_ids` deve ser bloqueada."""
    with pytest.raises(EpistemicLaunderingError) as exc_inf:
        propose_epistemic_classification(
            node_id="inf-001",
            proposed_category=EpistemicCategory.INFERENCE,
            scope="lab-pendulum-v1",
            payload={"derived_g": 9.81},
            origin_id="solver-1",
            source_kind=SourceKind.MODEL_GENERATOR,
            acquisition_method="bayesian_fit_v1",
            actor_id="inference-engine",
            parent_ids=(),
        )
    assert exc_inf.value.invariant == "RC-I03"
    assert exc_inf.value.reason == "inference_missing_premises"


# =============================================================================
# RC-T006 — Canonicalização JCS via f01_jcs_core.py & Preservação Semântica (RC-I06)
# =============================================================================


def test_rc_t006_canonical_roundtrip() -> None:
    """RC-T006: round-trip canônico JCS determinístico via `f01_jcs_core.py` e bloqueio de divergência."""
    doc = _sample_document()

    # 1. Bytes canônicos e digest devem coincidir exatamente com `f01_jcs_core.py`.
    canonical_bytes = canonicalize_reality_ir(doc)
    digest = reality_ir_digest(doc)
    assert canonical_bytes == jcs_canonical_bytes(doc.to_canonical_dict())
    assert digest == sha256_jcs_canonical(doc.to_canonical_dict())
    assert len(digest) == 64

    # 2. Round-trip JSON -> RealityIRDocument -> JCS preserva bytes e SHA-256 idênticos.
    reparsed = parse_reality_ir_json(canonical_bytes.decode("utf-8"))
    assert reparsed == doc
    assert canonicalize_reality_ir(reparsed) == canonical_bytes
    assert reality_ir_digest(reparsed) == digest

    # 3. Verificação de preservação semântica (RC-I06) aceita round-trip exato.
    verified_digest = verify_semantic_preservation(
        doc,
        reparsed,
        TransformationContract(
            transformation_id="rc-t006-roundtrip",
            declared_equivalence_class="CANONICAL_AST_EXACT",
            allows_approximation=False,
            justification="Round-trip canônico JCS sem alteração semântica.",
        ),
    )
    assert verified_digest == digest

    # 4. Equivalência de reordenação de chaves e normalização Unicode NFD vs NFC.
    raw_dict: dict[str, Any] = doc.to_canonical_dict()
    reordered_nfd: dict[str, Any] = {
        "semantic_contract": raw_dict["semantic_contract"],
        "scope": unicodedata.normalize("NFD", raw_dict["scope"]),
        "nodes": [
            {
                **node,
                "payload": {
                    unicodedata.normalize("NFD", k): (
                        unicodedata.normalize("NFD", v) if isinstance(v, str) else v
                    )
                    for k, v in reversed(list(node["payload"].items()))
                },
            }
            for node in raw_dict["nodes"]
        ],
        "domain": raw_dict["domain"],
        "model_version": raw_dict["model_version"],
        "model_id": raw_dict["model_id"],
        "schema_version": raw_dict["schema_version"],
    }
    raw_json_nfd = json.dumps(reordered_nfd, ensure_ascii=False, indent=2)
    parsed_nfd = parse_reality_ir_json(raw_json_nfd)
    assert canonicalize_reality_ir(parsed_nfd) == canonical_bytes
    assert reality_ir_digest(parsed_nfd) == digest

    # 5. Transformação divergente (ex.: alteração silenciosa de valor observável no payload)
    #    deve ser bloqueada *fail-closed* sob `RC-I06`.
    tampered_dict = doc.to_canonical_dict()
    tampered_dict["nodes"][0]["payload"]["period_s"] = 2.007
    tampered_doc = parse_reality_ir_document(tampered_dict)
    with pytest.raises(SemanticPreservationError) as exc_div:
        verify_semantic_preservation(
            doc,
            tampered_doc,
            TransformationContract(
                transformation_id="rc-t006-divergent-pass",
                declared_equivalence_class="CANONICAL_AST_EXACT",
                allows_approximation=False,
                justification="Transformação que alterou observável silenciosamente.",
            ),
        )
    assert exc_div.value.invariant == "RC-I06"
    assert exc_div.value.reason == "divergent_transformation_blocked"


def test_rc_t006_rejects_undeclared_approximation_and_strict_jcs_violations() -> None:
    """Bloqueia aproximação não autorizada e violações estritas F0.1 JCS (`RC-I06`)."""
    doc = _sample_document()

    # Aproximação não autorizada pelo SemanticContract de origem é rejeitada.
    with pytest.raises(SemanticPreservationError) as exc_approx:
        verify_semantic_preservation(
            doc,
            doc,
            TransformationContract(
                transformation_id="rc-t006-approx",
                declared_equivalence_class="CANONICAL_AST_EXACT",
                allows_approximation=True,
                justification="Tentativa de aproximação sem permissão contratual.",
            ),
        )
    assert exc_approx.value.invariant == "RC-I06"
    assert exc_approx.value.reason == "undeclared_or_unauthorized_approximation"

    # Constante não finita (NaN) no JSON bruto é bloqueada via `f01_jcs_core.strict_json_loads`.
    raw_with_nan = canonicalize_reality_ir(doc).decode("utf-8").replace("2.006", "NaN")
    with pytest.raises(RealityIRCanonicalizationError) as exc_nan:
        parse_reality_ir_json(raw_with_nan)
    assert exc_nan.value.invariant == "RC-I06"
    assert exc_nan.value.reason == "invalid_jcs_non_finite_number"

    # Chave duplicada no JSON bruto é bloqueada *fail-closed*.
    dup_json = '{"model_id":"a","model_id":"b"}'
    with pytest.raises(RealityIRCanonicalizationError) as exc_dup:
        parse_reality_ir_json(dup_json)
    assert exc_dup.value.invariant == "RC-I06"
    assert exc_dup.value.reason == "jcs_duplicate_key"

    # Inteiro fora da faixa segura IEEE-754 é bloqueado na canonicalização JCS.
    unsafe_dict = doc.to_canonical_dict()
    unsafe_dict["nodes"][0]["payload"]["unsafe_int"] = JCS_MAX_SAFE_INT + 1
    with pytest.raises(RealityIRCanonicalizationError) as exc_int:
        parse_reality_ir_document(unsafe_dict)
    assert exc_int.value.invariant == "RC-I06"
    assert exc_int.value.reason == "invalid_jcs_unsafe_integer"

    # Campo desconhecido no documento é bloqueado sob esquema fechado.
    unknown_field_dict = doc.to_canonical_dict()
    unknown_field_dict["extra_untracked_field"] = "forbidden"
    with pytest.raises(RealityIRCanonicalizationError) as exc_extra:
        parse_reality_ir_document(unknown_field_dict)
    assert exc_extra.value.invariant == "RC-I06"
    assert exc_extra.value.reason == "unknown_schema_field"
