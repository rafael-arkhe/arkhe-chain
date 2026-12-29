"""Testes consumidores e negativos para `AlgorithmCard v1` e `CompetenceGraph` A1–A23 (AACA)."""

from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path

import pytest
from arkhe_runtime.aaca_algorithm_card import (
    ALGORITHM_CARD_SCHEMA_VERSION,
    CANONICAL_ALGORITHM_IDS,
    REASON_GATE_INFERENCE,
    REASON_UNLABELED_CLAIM,
    REASON_UNTESTED_MECHANISM,
    AdmissionGateId,
    AdversarialMechanismTest,
    AlgorithmCardError,
    AlgorithmCardV1,
    AlgorithmCardValidator,
    AlgorithmFamily,
    CompetenceGraph,
    CompetenceGraphError,
    CompetenceGraphVerifier,
    EpistemicState,
    ImpossibilityBound,
    ImpossibilityBoundKind,
    UntestedMechanismError,
    build_canonical_competence_graph,
    validate_algorithm_card,
    verify_claimed_epistemic_state,
    verify_competence_graph,
)
from arkhe_runtime.eval_receipt import (
    EvaluationReceiptError,
    EvaluatorKeyRegistry,
    canonical_json_bytes,
    generate_evaluator_keypair,
    sha256_canonical,
)
from arkhe_runtime.experiment_contract import (
    AcceptanceCriteria,
    ActorIdentity,
    CodeIdentity,
    DatasetIdentity,
    EnvironmentIdentity,
    EvaluationOutcome,
    ExperimentContractError,
    ExperimentManifest,
    ModelIdentity,
    OperationalLimits,
    PromptConfigIdentity,
    TaskRecord,
    TaskState,
    evaluate_task_completion,
    invalidate_on_dependency_change,
    jcs_canonical_bytes,
    sha256_jcs_canonical,
    sign_measurement,
    transition_task_state,
)

HEX_A = "a" * 64
HEX_B = "b" * 64
HEX_C = "c" * 64
HEX_D = "d" * 64
HEX_E = "e" * 64
HEX_F = "f" * 64
HEX_1 = "1" * 64
HEX_2 = "2" * 64
COMMIT_SHA = "32cd05002751cf426329ffdff26543ef39eba796"


def _build_manifest_with_card(
    card: AlgorithmCardV1 | None,
    *,
    eval_pub_hex: str,
    exec_pub_hex: str,
) -> tuple[ExperimentManifest, TaskRecord]:
    manifest = ExperimentManifest(
        experiment_id="exp-aaca-card-v1-001",
        model=ModelIdentity(model_id="arkhe-a3-logistic", model_digest=HEX_A, version="1.0.0"),
        code=CodeIdentity(
            repo="rafael-arkhe/arkhe-chain",
            commit_sha=COMMIT_SHA,
            code_digest=HEX_B,
        ),
        prompt_config=PromptConfigIdentity(
            prompt_digest=HEX_C,
            config_digest=HEX_D,
            tools=("evaluate",),
            parameters={"seed": 42},
        ),
        dataset=DatasetIdentity(
            dataset_id="arkhe-aaca-heldout-v1",
            dataset_digest=HEX_E,
            split="heldout",
            seeds=(20261223,),
        ),
        environment=EnvironmentIdentity(
            runtime_digest=HEX_F,
            hardware_spec="x86_64-linux-cpu",
            hardware_digest=HEX_1,
            limits=OperationalLimits(
                max_budget_usd=5.0,
                max_wall_time_secs=120.0,
                checkpoint_policy="immutable-sha256",
                rollback_policy="verified-baseline-only",
                authorization_scope=("eval.read_only",),
            ),
        ),
        executor=ActorIdentity(
            actor_id="executor-aaca-01",
            role="executor",
            version="1.0.0",
            credential_id=exec_pub_hex,
            process_id="proc-exec-01",
        ),
        evaluator=ActorIdentity(
            actor_id="evaluator-aaca-01",
            role="evaluator",
            version="1.0.0",
            credential_id=eval_pub_hex,
            process_id="proc-eval-01",
        ),
        criteria=AcceptanceCriteria(
            protocol_id="arkhe-aaca-g2-protocol",
            protocol_version="1.0.0",
            approval_conditions=("ece<=0.05", "conformal_coverage>=0.90"),
            refutation_conditions=("ece>0.05",),
            declared_scope="bounded_algorithm_competence",
            allows_global_agi_claim=False,
            grants_execution_authority=False,
        ),
        created_at=1_760_000_000,
        algorithm_card=card,
    )
    task = TaskRecord(
        task_id="task-aaca-001",
        experiment_id=manifest.experiment_id,
        manifest=manifest,
        state=TaskState.OPEN,
    )
    return manifest, task


def _valid_a3_card() -> AlgorithmCardV1:
    return build_canonical_competence_graph().card_by_id("A3")


def test_experiment_contract_rejects_unverified_algorithm_card_and_missing_mechanism_removed() -> (
    None
):
    """Guardrail 1: ExperimentManifest rejeita fail-closed cartão sem mechanism_removed, invariante ou bound."""
    _, eval_pub = generate_evaluator_keypair()
    _, exec_pub = generate_evaluator_keypair()
    valid_card = _valid_a3_card()

    # 1. Cartão válido passa na validação e aparece no manifesto canônico + digest
    valid_manifest, _ = _build_manifest_with_card(
        valid_card, eval_pub_hex=eval_pub, exec_pub_hex=exec_pub
    )
    valid_manifest.validate()
    canonical_manifest = valid_manifest.to_canonical_dict()
    assert canonical_manifest["algorithm_card"]["schema_version"] == ALGORITHM_CARD_SCHEMA_VERSION
    assert canonical_manifest["algorithm_card_digest"] == valid_card.canonical_digest()
    assert valid_card.canonical_bytes() == canonical_json_bytes(valid_card.to_canonical_dict())
    assert valid_card.canonical_digest() == sha256_canonical(valid_card.to_canonical_dict())
    assert len(valid_card.jcs_digest()) == 64

    # 2. Ausência de mechanism_removed falha fechado com UntestedMechanismError (Seam S1)
    missing_mech_card = replace(
        valid_card,
        adversarial_test=AdversarialMechanismTest(
            test_name="test_a3_empty_mech",
            mechanism_removed="   ",
            expected_failure="Divergência de pesos",
        ),
    )
    bad_mech_manifest, _ = _build_manifest_with_card(
        missing_mech_card, eval_pub_hex=eval_pub, exec_pub_hex=exec_pub
    )
    with pytest.raises(UntestedMechanismError) as exc_mech:
        bad_mech_manifest.validate()
    assert exc_mech.value.reason == REASON_UNTESTED_MECHANISM
    assert exc_mech.value.invariant == "AACA-I2"

    # 3. Ausência de invariant_derivation falha fechado
    missing_inv_card = replace(valid_card, invariant_derivation="")
    bad_inv_manifest, _ = _build_manifest_with_card(
        missing_inv_card, eval_pub_hex=eval_pub, exec_pub_hex=exec_pub
    )
    with pytest.raises(AlgorithmCardError) as exc_inv:
        bad_inv_manifest.validate()
    assert exc_inv.value.reason == "missing_invariant_derivation"
    assert exc_inv.value.invariant == "AACA-I1"

    # 4. Ausência ou tipo inválido de impossibility_bound falha fechado
    bad_bound_card = replace(
        valid_card,
        impossibility_bound=ImpossibilityBound(
            kind="INVALID_BOUND",  # type: ignore[arg-type]
            statement="Qualquer",
            sample_complexity_condition="n >= 1",
        ),
    )
    bad_bound_manifest, _ = _build_manifest_with_card(
        bad_bound_card, eval_pub_hex=eval_pub, exec_pub_hex=exec_pub
    )
    with pytest.raises(AlgorithmCardError) as exc_bound:
        bad_bound_manifest.validate()
    assert exc_bound.value.reason == "invalid_impossibility_bound_kind"
    assert exc_bound.value.invariant == "AACA-I3"

    # 5. Cartão não tipado (ex.: dict cru) no ExperimentManifest falha fechado
    raw_dict_manifest, _ = _build_manifest_with_card(
        {"algorithm_id": "A3"},  # type: ignore[arg-type]
        eval_pub_hex=eval_pub,
        exec_pub_hex=exec_pub,
    )
    with pytest.raises(AlgorithmCardError) as exc_type:
        raw_dict_manifest.validate()
    assert exc_type.value.reason == "invalid_algorithm_card_type"

    # 6. Gate incompatível rejeitado por proibição de inferência entre gates (AACA-I12)
    wrong_gate_card = replace(valid_card, admission_gate=AdmissionGateId.A_G1)
    wrong_gate_manifest, _ = _build_manifest_with_card(
        wrong_gate_card, eval_pub_hex=eval_pub, exec_pub_hex=exec_pub
    )
    with pytest.raises(AlgorithmCardError) as exc_gate:
        wrong_gate_manifest.validate()
    assert exc_gate.value.reason == REASON_GATE_INFERENCE
    assert exc_gate.value.invariant == "AACA-I12"


def test_algorithm_card_change_triggers_transitive_invalidation_in_experiment_contract() -> None:
    """Alterar qualquer campo do AlgorithmCardV1 altera DependencyGraph.code_digest e invalida vereditos."""
    eval_priv, eval_pub = generate_evaluator_keypair()
    _, exec_pub = generate_evaluator_keypair()
    registry = EvaluatorKeyRegistry(trusted_pubkeys=[eval_pub])
    base_card = _valid_a3_card()
    base_manifest, task = _build_manifest_with_card(
        base_card, eval_pub_hex=eval_pub, exec_pub_hex=exec_pub
    )

    task = transition_task_state(task, TaskState.IN_PROGRESS)
    task = transition_task_state(task, TaskState.AWAITING_EVIDENCE)
    meas = sign_measurement(
        measurement_id="m-a3-pass",
        task_id=task.task_id,
        manifest=base_manifest,
        metrics={"ece": 0.02, "conformal_coverage": 0.94},
        outcome=EvaluationOutcome.PASS,
        measured_at=1_760_000_100,
        expires_at=1_760_001_000,
        receipt_hash=HEX_2,
        evaluator_private_key_hex=eval_priv,
    )
    verdict = evaluate_task_completion(
        task, measurements=[meas], key_registry=registry, now=1_760_000_200
    )
    validated_task = transition_task_state(
        task, TaskState.VALIDATED, verdict=verdict, now=1_760_000_200
    )
    assert validated_task.state is TaskState.VALIDATED

    mutated_card = replace(
        base_card,
        impossibility_bound=replace(base_card.impossibility_bound, min_samples_n=256),
    )
    mutated_manifest = replace(base_manifest, algorithm_card=mutated_card)
    updated_tasks, invalidated = invalidate_on_dependency_change(
        [validated_task], mutated_manifest, now=1_760_000_300
    )
    assert invalidated == {validated_task.task_id: ("code_digest",)}
    assert updated_tasks[0].state is TaskState.AWAITING_EVIDENCE


def test_canonical_competence_graph_covers_a1_to_a23_acyclic_and_binds_dependency_graph() -> None:
    """Grafo canônico cobre A1..A23 (F1..F7), é acíclico determinístico e ancora-se em DependencyGraph."""
    assert isinstance(validate_algorithm_card, AlgorithmCardValidator)
    assert isinstance(verify_competence_graph, CompetenceGraphVerifier)

    graph = build_canonical_competence_graph()
    assert len(graph.cards) == 23
    assert tuple(sorted((c.algorithm_id for c in graph.cards), key=lambda x: int(x[1:]))) == (
        CANONICAL_ALGORITHM_IDS
    )
    assert {c.family for c in graph.cards} == set(AlgorithmFamily)

    topo = verify_competence_graph(graph, require_full_catalog=True)
    assert len(topo) == 23
    assert set(topo) == set(CANONICAL_ALGORITHM_IDS)

    pos = {aid: idx for idx, aid in enumerate(topo)}
    for src, dst in graph.edges:
        assert pos[src] < pos[dst]

    # Determinismo de serialização e ancoragem em DependencyGraph
    _, eval_pub = generate_evaluator_keypair()
    _, exec_pub = generate_evaluator_keypair()
    manifest, _ = _build_manifest_with_card(
        graph.card_by_id("A3"), eval_pub_hex=eval_pub, exec_pub_hex=exec_pub
    )
    dep_graph = manifest.dependency_graph()
    binding_1 = graph.bind_dependency_graph(dep_graph)
    binding_2 = graph.bind_dependency_graph(dep_graph)
    assert binding_1 == binding_2
    assert len(binding_1) == 64
    assert len(graph.jcs_digest()) == 64


def test_competence_graph_rejects_cycles_self_loops_and_incomplete_catalog() -> None:
    """CompetenceGraph rejeita fail-closed ciclos, auto-laços, arestas órfãs e catálogo incompleto."""
    graph = build_canonical_competence_graph()

    # 1. Ciclo explícito (A23 -> A1 fecha ciclo)
    cyclic_graph = replace(graph, edges=graph.edges + (("A23", "A1"),))
    with pytest.raises(CompetenceGraphError) as exc_cycle:
        verify_competence_graph(cyclic_graph, require_full_catalog=True)
    assert exc_cycle.value.reason == "cycle_detected_in_competence_graph"

    # 2. Auto-laço
    self_loop_graph = replace(graph, edges=graph.edges + (("A3", "A3"),))
    with pytest.raises(CompetenceGraphError) as exc_self:
        verify_competence_graph(self_loop_graph, require_full_catalog=True)
    assert exc_self.value.reason == "self_loop_detected"

    # 3. Catálogo incompleto (faltando A23)
    partial_graph = CompetenceGraph(
        cards=tuple(c for c in graph.cards if c.algorithm_id != "A23"),
        edges=tuple((s, d) for s, d in graph.edges if s != "A23" and d != "A23"),
    )
    with pytest.raises(CompetenceGraphError) as exc_incomplete:
        verify_competence_graph(partial_graph, require_full_catalog=True)
    assert exc_incomplete.value.reason == "incomplete_algorithm_catalog"


def test_epistemic_state_derived_from_artifacts_rejects_unlabeled_claim() -> None:
    """epistemic_state é derivado de artefatos; declarar FORMALLY_VERIFIED sem prova é rejeitado."""
    base_card = _valid_a3_card()
    assert base_card.derived_epistemic_state() is EpistemicState.UNVERIFIED
    assert verify_claimed_epistemic_state(base_card, EpistemicState.UNVERIFIED) is (
        EpistemicState.UNVERIFIED
    )

    with pytest.raises(AlgorithmCardError) as exc_unlabeled:
        verify_claimed_epistemic_state(base_card, EpistemicState.FORMALLY_VERIFIED)
    assert exc_unlabeled.value.reason == REASON_UNLABELED_CLAIM
    assert exc_unlabeled.value.invariant == "AACA-I9"

    empirical_card = replace(base_card, evidence_digests=(HEX_A,))
    assert empirical_card.derived_epistemic_state() is EpistemicState.EMPIRICALLY_VALIDATED
    assert verify_claimed_epistemic_state(empirical_card, EpistemicState.EMPIRICALLY_VALIDATED) is (
        EpistemicState.EMPIRICALLY_VALIDATED
    )

    formal_card = replace(base_card, evidence_digests=(HEX_A,), formal_proof_digest=HEX_B)
    assert formal_card.derived_epistemic_state() is EpistemicState.FORMALLY_VERIFIED
    assert verify_claimed_epistemic_state(formal_card, EpistemicState.FORMALLY_VERIFIED) is (
        EpistemicState.FORMALLY_VERIFIED
    )

    # Todos os tipos de ImpossibilityBound são aceitos quando bem formados
    for kind in ImpossibilityBoundKind:
        card_k = replace(
            base_card,
            impossibility_bound=ImpossibilityBound(
                kind=kind,
                statement=f"Limite {kind.value} verificado",
                sample_complexity_condition="n >= 100",
                min_samples_n=100,
            ),
        )
        assert validate_algorithm_card(card_k) is card_k


def test_eval_receipt_canonical_enforces_f01_nfc_jcs_parity_and_rejects_nfc_collision() -> None:
    """Guardrail F0.1: eval_receipt delega para NFC + JCS (RFC 8785) e rejeita colisão NFC."""
    payload_nfc = {"k": "caf\u00e9"}
    payload_nfd = {"k": "cafe\u0301"}

    assert payload_nfc["k"] != payload_nfd["k"]
    assert canonical_json_bytes(payload_nfc) == canonical_json_bytes(payload_nfd)
    assert canonical_json_bytes(payload_nfc) == jcs_canonical_bytes(payload_nfc)
    assert sha256_canonical(payload_nfc) == sha256_canonical(payload_nfd)
    assert sha256_canonical(payload_nfc) == sha256_jcs_canonical(payload_nfc)

    # Normalização -0.0 -> 0.0 e rejeição fail-closed de NaN/Inf permanecem preservadas.
    assert canonical_json_bytes({"z": -0.0}) == canonical_json_bytes({"z": 0.0})
    with pytest.raises(EvaluationReceiptError):
        canonical_json_bytes({"bad": float("nan")})
    with pytest.raises(EvaluationReceiptError):
        canonical_json_bytes({"bad": float("inf")})

    # Colisão de chaves após normalização NFC deve falhar fechado (F0-I03).
    colliding = {"caf\u00e9": 1, "cafe\u0301": 2}
    with pytest.raises(ExperimentContractError) as exc_bytes:
        canonical_json_bytes(colliding)
    assert exc_bytes.value.reason == "jcs_nfc_key_collision"
    with pytest.raises(ExperimentContractError) as exc_hash:
        sha256_canonical(colliding)
    assert exc_hash.value.reason == "jcs_nfc_key_collision"


def test_eval_receipt_canonical_parity_with_aaca_conformance_v1_vectors() -> None:
    """Guarda anti-drift: qualquer mudança em eval_receipt.canonical_json_bytes() falha se divergir de aaca_conformance_v1.json."""
    vectors_path = (
        Path(__file__).resolve().parents[3] / "tests" / "vectors" / "aaca_conformance_v1.json"
    )
    assert vectors_path.is_file(), f"Vetor dourado AACA ausente: {vectors_path}"
    doc = json.loads(vectors_path.read_text(encoding="utf-8"))
    card_vec = doc["algorithm_card_v1"]

    graph = build_canonical_competence_graph()
    a3_card = graph.card_by_id("A3")

    assert a3_card.canonical_digest() == card_vec["a3_canonical_digest"]
    assert sha256_canonical(a3_card.to_canonical_dict()) == card_vec["a3_canonical_digest"]
    assert graph.canonical_digest() == card_vec["competence_graph_digest"]


def test_aaca_algorithm_card_sha256_hex_rejects_whitespace_bypass() -> None:
    """Guardrail #1: _require_sha256_hex e AlgorithmCardV1 rejeitam whitespace aceito por bytes.fromhex."""
    from arkhe_runtime.aaca_algorithm_card import _require_sha256_hex

    base_card = build_canonical_competence_graph().card_by_id("A3")
    whitespace_digests = (
        "aa" + (" " * 60) + "bb",
        "aa" + ("\t" * 60) + "bb",
        "aa" + ("\n" * 60) + "bb",
        "aa" + ("\r" * 60) + "bb",
        " " + ("a" * 62) + " ",
        " " * 64,
        "AB" * 32,
        "0" * 64,
    )
    for bad in whitespace_digests:
        with pytest.raises(AlgorithmCardError) as exc_direct:
            _require_sha256_hex(bad, "formal_proof_digest")
        assert exc_direct.value.reason == "invalid_formal_proof_digest"

        with pytest.raises(AlgorithmCardError) as exc_card:
            validate_algorithm_card(replace(base_card, formal_proof_digest=bad))
        assert exc_card.value.reason == "invalid_formal_proof_digest"

        with pytest.raises(AlgorithmCardError) as exc_derived:
            replace(base_card, formal_proof_digest=bad).derived_epistemic_state()
        assert exc_derived.value.reason == "invalid_formal_proof_digest"

        with pytest.raises(AlgorithmCardError) as exc_ev:
            validate_algorithm_card(replace(base_card, evidence_digests=(bad,)))
        assert exc_ev.value.reason == "invalid_evidence_digests"

    valid_digest = "a" * 64
    assert _require_sha256_hex(valid_digest, "formal_proof_digest") == valid_digest


@pytest.mark.parametrize(
    "bad_hex64",
    [
        "a" * 30 + "  " + "b" * 32,
        "a" * 30 + "\t\t" + "b" * 32,
        "a" * 30 + "\n\n" + "b" * 32,
        "0x" + "a" * 62,
        "A" * 64,
        "g" * 64,
    ],
    ids=[
        "internal_spaces",
        "internal_tabs",
        "internal_newlines",
        "0x_prefix",
        "uppercase_hex",
        "non_hex_chars",
    ],
)
def test_aaca_algorithm_card_rejects_whitespace_hex_digests(bad_hex64: str) -> None:
    """Fail-closed F0.1: AlgorithmCardV1 rejeita whitespace ASCII, prefixo 0x, maiúsculas e não-hex em digests."""
    assert len(bad_hex64) == 64
    base_card = _valid_a3_card()

    bad_evidence_card = replace(base_card, evidence_digests=(bad_hex64,))
    with pytest.raises(AlgorithmCardError) as exc_evidence:
        validate_algorithm_card(bad_evidence_card)
    assert exc_evidence.value.reason == "invalid_evidence_digests"
    assert exc_evidence.value.invariant == "AACA-I9"

    bad_proof_card = replace(
        base_card,
        evidence_digests=(HEX_A,),
        formal_proof_digest=bad_hex64,
    )
    with pytest.raises(AlgorithmCardError) as exc_proof:
        validate_algorithm_card(bad_proof_card)
    assert exc_proof.value.reason == "invalid_formal_proof_digest"
    assert exc_proof.value.invariant == "AACA-I9"
