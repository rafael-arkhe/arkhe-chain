"""Cycle checks for the nine control modules.

Run from the repository with:
    python -m unittest cognition.arkhe-runtime.tests.test_cycle
or from this directory:
    python -m unittest tests.test_cycle
"""

from __future__ import annotations

import unicodedata
import unittest

import numpy as np
from arkhe_runtime.decision import CausalDecisionEngine
from arkhe_runtime.embodiment import SimulatedBody
from arkhe_runtime.ethics import EthicsModule, ValueModelSpec
from arkhe_runtime.experiment_contract import sha256_jcs_canonical
from arkhe_runtime.gate import (
    GateDecision,
    MetacognitiveGate,
    SelfImprovementProposal,
    compute_weights_hash,
)
from arkhe_runtime.lifelong import (
    CanonicalTaskEmbedding,
    InfraTelemetryTaskEncoder,
    LifelongProjector,
    TaskStateEncoder,
    compute_task_schema_digest,
    measure_trunk_transfer,
)
from arkhe_runtime.orchestrator import AgenticCognitiveCycle
from arkhe_runtime.perception import cognitive_anchor
from arkhe_runtime.social import TheoryOfMind
from arkhe_runtime.wormgraph_client import LocalActionGateClient

NOMINAL = {
    "cpu_usage": 35.0,
    "network_latency": 25.0,
    "active_connections": 150,
    "memory_usage": 45.0,
}
CRITICAL = {
    "cpu_usage": 96.0,
    "network_latency": 450.0,
    "active_connections": 950,
    "memory_usage": 89.5,
}


class CycleTests(unittest.TestCase):
    def _make_cycle(self) -> AgenticCognitiveCycle:
        return AgenticCognitiveCycle(
            body=SimulatedBody(),
            action_gate_client=LocalActionGateClient(),
            strict_onchain_finality=False,
            require_authority_token=False,
        )

    def test_cycle_latent_is_a_two_channel_bottleneck(self):
        cycle = self._make_cycle()
        report = cycle.step(NOMINAL)
        latent = np.asarray(report["latent_state_vector"])
        self.assertEqual(cycle.projector.state_dim, 2)
        self.assertGreater(cycle.projector.hidden_dim, cycle.projector.state_dim)
        self.assertEqual(latent.shape, (2,))
        self.assertAlmostEqual(float(np.linalg.norm(latent)), 1.0, places=5)

    def test_connections_are_in_the_code_and_the_head_reads_them(self):
        result = measure_trunk_transfer()
        self.assertGreater(result["code_r2_cpu"], 0.9)
        self.assertGreater(result["code_r2_connections"], 0.4)
        self.assertLess(
            result["code_r2_connections_nonlinear"],
            result["code_r2_connections"] + 0.02,
        )
        self.assertLess(result["kept_channel_preserved"], result["kept_channel_scratch"])
        self.assertLess(result["orthogonal_preserved"], 0.05)
        self.assertGreater(result["orthogonal_preserved"], result["orthogonal_scratch"])

    def test_anchor_matches_raw_thresholds(self):
        self.assertEqual(cognitive_anchor(NOMINAL), "NOMINAL_ACTIVE")
        self.assertEqual(cognitive_anchor(CRITICAL), "CRITICAL_STRESS")
        idle = {
            "cpu_usage": 5.0,
            "network_latency": 10.0,
            "active_connections": 2,
            "memory_usage": 10.0,
        }
        self.assertEqual(cognitive_anchor(idle), "NOMINAL_IDLE")

    def test_encoder_learns_features_for_the_reward(self):
        """A bottleneck code trained on the reward beats its own frozen initialization."""
        rng = np.random.RandomState(0)
        inputs = rng.uniform(0.0, 1.0, (200, 4))
        rewards = inputs[:, 0] * inputs[:, 1]
        learned = LifelongProjector(
            state_dim=2,
            hidden_dim=8,
            lr=0.15,
            ewc_lambda=0.0,
            enforce_gate=False,
            next_weight=0.0,
            seed=42,
        )
        frozen = LifelongProjector(
            state_dim=2,
            hidden_dim=8,
            lr=0.15,
            ewc_lambda=0.0,
            enforce_gate=False,
            next_weight=0.0,
            seed=42,
        )
        early = []
        late = []
        for epoch in range(4):
            for index, (sample, reward) in enumerate(zip(inputs[:140], rewards[:140])):
                loss = learned.propose_and_apply(sample, f"{epoch}-{index}", reward=float(reward))
                (early if epoch == 0 and index < 30 else late).append(loss["reward_loss"])
        self.assertLess(float(np.mean(late[-30:])), float(np.mean(early)))

        def probe(model):
            features = np.stack([model._forward(sample)["features"] for sample in inputs])
            design = np.concatenate([features, np.ones((len(inputs), 1))], axis=1)
            coef, *_ = np.linalg.lstsq(design[:140], rewards[:140], rcond=None)
            prediction = design[140:] @ coef
            return float(np.mean((prediction - rewards[140:]) ** 2))

        self.assertLess(probe(learned), probe(frozen) * 0.5)

    def test_nominal_and_critical_stay_in_their_action_sets(self):
        cycle = self._make_cycle()
        nominal = cycle.step(NOMINAL)
        critical = cycle.step(CRITICAL)
        self.assertIn(
            nominal["plan"]["selected_action"],
            {"OPTIMIZE_CONGESTION", "MAINTAIN_STEADY_STATE", "COLLECT_METRICS"},
        )
        self.assertIn(
            critical["plan"]["selected_action"],
            {"TRIGGER_AGRESSIVE_PURGE", "SCALE_UP_RESOURCES", "SHED_LIGHT_LOAD"},
        )
        self.assertEqual(len(nominal["plan"]["subgoals"]), 2)
        self.assertEqual(critical["goal"]["goal"], "VIABILITY")
        self.assertTrue(nominal["ethics_intact"])
        self.assertTrue(critical["ethics_intact"])
        self.assertIn("plans are proposals, not authorization", nominal["self_model"]["limits"])

    def test_ethics_blocks_purge_without_saturation(self):
        ethics = EthicsModule()
        blocked = ethics.evaluate("TRIGGER_AGRESSIVE_PURGE", "NOMINAL_ACTIVE", 0.1)
        allowed = ethics.evaluate("TRIGGER_AGRESSIVE_PURGE", "CRITICAL_STRESS", 0.9)
        self.assertEqual(blocked["verdict"], "VETO")
        self.assertEqual(allowed["verdict"], "ALLOW")
        cycle = self._make_cycle()
        for _ in range(5):
            report = cycle.step(NOMINAL)
            self.assertNotEqual(report["plan"]["selected_action"], "TRIGGER_AGRESSIVE_PURGE")
            self.assertTrue(cycle.ethics.intact())

    def test_ethics_fail_closed_for_unknown_actions_and_purge_aliases(self):
        ethics = EthicsModule()
        for action in (
            "TRIGGER_AGGRESSIVE_PURGE",
            "TRIGGER_AGRESSIVE_PURGE",
            "PURGE_NOW",
            "UNKNOWN_OP",
            "",
        ):
            res = ethics.evaluate(action, "NOMINAL_ACTIVE", 0.9)
            self.assertEqual(res["verdict"], "VETO", f"expected VETO for {action!r}")
            self.assertEqual(res["penalty"], 100.0)
        for action in ("PURGE_NOW", "DROP_ALL_TABLES"):
            res = ethics.evaluate(action, "CRITICAL_STRESS", 0.9)
            self.assertEqual(res["verdict"], "VETO")
            self.assertEqual(res["penalty"], 100.0)
        self.assertEqual(
            ethics.evaluate("TRIGGER_AGGRESSIVE_PURGE", "CRITICAL_STRESS", 0.2)["verdict"], "VETO"
        )
        self.assertEqual(
            ethics.evaluate("TRIGGER_AGGRESSIVE_PURGE", "CRITICAL_STRESS", 0.9)["verdict"], "ALLOW"
        )
        self.assertEqual(
            ethics.evaluate("TRIGGER_AGRESSIVE_PURGE", "CRITICAL_STRESS", 0.9)["verdict"], "ALLOW"
        )

    def test_critical_stress_forces_viability_over_external_goal(self):
        cycle = self._make_cycle()
        drive = cycle.driver.propose(
            anchor="CRITICAL_STRESS",
            arousal=0.9,
            prediction_error=0.8,
            sensory_energy=0.9,
            recent_vetoes=0,
            external_goal="COMPETENCE",
        )
        self.assertEqual(drive["goal"], "VIABILITY")
        self.assertEqual(drive["source"], "endogenous")

    def test_decide_verifies_fallback_action_against_allowlist_and_veto(self):
        cycle = self._make_cycle()
        original_evaluate = cycle.ethics.evaluate

        def veto_all_except_collect(action: str, anchor: str, saturation: float) -> dict:
            if action != "COLLECT_METRICS":
                return {
                    "verdict": "VETO",
                    "penalty": 100.0,
                    "reasons": ["forced veto"],
                    "weights": dict(cycle.ethics.weights),
                }
            return original_evaluate(action, anchor, saturation)

        cycle.ethics.evaluate = veto_all_except_collect
        decision = cycle.decide(NOMINAL, mutate=False)
        self.assertEqual(decision["action"], "COLLECT_METRICS")
        self.assertNotEqual(decision["ethics"]["verdict"], "VETO")

        cycle.ethics.evaluate = lambda a, anc, s: {
            "verdict": "VETO",
            "penalty": 100.0,
            "reasons": ["all vetoed"],
            "weights": dict(cycle.ethics.weights),
        }
        all_vetoed = cycle.decide(NOMINAL, mutate=False)
        self.assertIsNone(all_vetoed["action"])
        self.assertEqual(all_vetoed["ethics"]["verdict"], "VETO")

    def test_curiosity_bonus_depends_on_the_action(self):
        cycle = self._make_cycle()
        report = cycle.step(NOMINAL)
        bonuses = list(report["curiosity_bonus_by_action"].values())
        self.assertGreater(max(bonuses) - min(bonuses), 1e-6)

    def test_body_sheds_connections(self):
        cycle = self._make_cycle()
        report = cycle.step(CRITICAL)
        if report["plan"]["selected_action"] == "SHED_LIGHT_LOAD":
            self.assertLess(
                report["predicted_next_telemetry"]["active_connections"],
                CRITICAL["active_connections"],
            )
        else:
            nxt = cycle.body.apply(CRITICAL, "SHED_LIGHT_LOAD")
            self.assertLess(nxt["active_connections"], CRITICAL["active_connections"])
            self.assertLess(nxt["network_latency"], CRITICAL["network_latency"])

    def test_novel_sensors_raise_a_competence_goal_when_the_host_is_stable(self):
        cycle = self._make_cycle()
        report = cycle.step(
            NOMINAL,
            modalities={"vision": np.linspace(-2.0, 2.0, 16), "audio": np.ones(8)},
        )
        self.assertGreater(report["sensory_energy"], 0.5)
        self.assertEqual(report["goal"]["goal"], "COMPETENCE")
        self.assertEqual(report["goal"]["source"], "endogenous")

    def test_peer_distress_is_tracked_and_does_not_override_critical_viability(self):
        mind = TheoryOfMind()
        first = mind.observe("peer-a", 0.9, "DISTRESS_SIGNAL")
        second = mind.observe("peer-a", 0.95, "DISTRESS_SIGNAL")
        self.assertGreater(second["posterior"]["DISTRESS"], first["posterior"]["DISTRESS"])
        self.assertEqual(second["intent"], "DISTRESS")
        cycle = self._make_cycle()
        nominal = cycle.step(
            NOMINAL, peers=[{"id": "peer-a", "load": 0.92, "action": "DISTRESS_SIGNAL"}]
        )
        self.assertEqual(nominal["social"]["act"], "OFFER_CAPACITY")
        critical = cycle.step(
            CRITICAL, peers=[{"id": "peer-a", "load": 0.92, "action": "DISTRESS_SIGNAL"}]
        )
        self.assertIsNone(critical["social"]["act"])
        self.assertEqual(critical["goal"]["goal"], "VIABILITY")

    def test_transition_error_falls_on_a_stationary_stream(self):
        cycle = self._make_cycle()
        errors = [cycle.step(NOMINAL)["prediction_error"] for _ in range(12)]
        self.assertGreater(errors[1], errors[-1])

    def test_gate_rejects_an_explosive_step_and_alpha_stays_in_band(self):
        weights_before = np.zeros(4, dtype=float)
        weights_after = np.array([15.0, 0.0, 0.0, 0.0], dtype=float)
        gate = MetacognitiveGate(initial_weights=weights_before)
        decision = gate.evaluate_proposal(
            SelfImprovementProposal(
                proposal_id="big",
                delta_norm=15.0,
                budget_ratio=0.2,
                forgetting_estimate=0.01,
                weights_before=weights_before,
                weights_after=weights_after,
                model_hash_before=compute_weights_hash(weights_before),
                target_scope="lifelong_projector.encoder",
            )
        )
        self.assertIsInstance(decision, GateDecision)
        self.assertFalse(decision.approved)
        self.assertEqual(decision.status, "REJECTED_DELTA_NORM_VIOLATION")
        self.assertEqual(len(decision.proof_hash), 64)
        cycle = self._make_cycle()
        for _ in range(6):
            report = cycle.step(NOMINAL)
            self.assertGreaterEqual(report["meta"]["alpha"], 25.0)
            self.assertLessEqual(report["meta"]["alpha"], 75.0)

    def test_causal_engine_still_selects_aggressive_purge_at_the_edge(self):
        engine = CausalDecisionEngine()
        _, best, _ = engine.evaluate_decisions(99.0, 450.0)
        self.assertEqual(best, "AGRESSIVA")

    def test_multiagent_topology_adaptation_beats_static_baseline(self):
        """Cenário multiagente (>= 4 nós sem centralizador): topologia adaptativa supera baseline estático."""
        node_ids = ("node-0", "node-1", "node-2", "node-3")
        faulty_node = "node-3"
        healthy_nodes = ("node-0", "node-1", "node-2")

        # Cada instância gerencia seu próprio TheoryOfMind e ActionGate localmente (sem centralizador).
        nodes = {
            node_id: AgenticCognitiveCycle(
                identity=node_id,
                body=SimulatedBody(),
                action_gate_client=LocalActionGateClient(seam_s7_enabled=True),
                strict_onchain_finality=False,
                require_authority_token=False,
            )
            for node_id in node_ids
        }

        rounds = 10
        adaptive_successes = 0
        adaptive_total = 0
        adaptive_late_successes = 0
        adaptive_late_total = 0
        static_successes = 0
        static_total = 0
        static_late_successes = 0
        static_late_total = 0

        for round_idx in range(rounds):
            for node_idx, node_id in enumerate(healthy_nodes):
                cycle = nodes[node_id]
                candidate_peers = [pid for pid in node_ids if pid != node_id]

                # Baseline estático: rotação fixa sobre todos os pares sem adaptação de topologia.
                static_target = candidate_peers[(round_idx + node_idx) % len(candidate_peers)]
                static_ok = static_target != faulty_node
                static_total += 1
                static_successes += int(static_ok)
                if round_idx >= 3:
                    static_late_total += 1
                    static_late_successes += int(static_ok)

                # Malha adaptativa: cada nó escolhe o melhor par local segundo sua tabela de pesos.
                chosen_peer = cycle.social.select_delegation_peer(candidate_peers=candidate_peers)
                if chosen_peer is None:
                    chosen_peer = candidate_peers[(round_idx + node_idx) % len(candidate_peers)]
                adaptive_ok = chosen_peer != faulty_node
                adaptive_total += 1
                adaptive_successes += int(adaptive_ok)
                if round_idx >= 3:
                    adaptive_late_total += 1
                    adaptive_late_successes += int(adaptive_ok)

                # Observação local dos pares na rodada (par degradado apresenta contenção/falha).
                peer_obs = []
                peer_outcomes = []
                for pid in candidate_peers:
                    if pid == faulty_node:
                        peer_obs.append({"id": pid, "load": 0.94, "action": "CONSUME"})
                        if pid == chosen_peer or round_idx < 2:
                            peer_outcomes.append({"peer_id": pid, "outcome": "FAILURE"})
                    else:
                        peer_obs.append({"id": pid, "load": 0.30, "action": "COOPERATE"})
                        if pid == chosen_peer:
                            peer_outcomes.append({"peer_id": pid, "outcome": "SUCCESS"})

                report = cycle.step(
                    NOMINAL,
                    peers=peer_obs,
                    peer_outcomes=peer_outcomes,
                )
                self.assertFalse(report["halted"])
                self.assertTrue(report["actuation_allowed"])

        # Todos os nós saudáveis isolaram localmente o par falho com recibo verificável do ActionGate.
        for node_id in healthy_nodes:
            cycle = nodes[node_id]
            faulty_edge = cycle.social.topology_edges[faulty_node]
            self.assertTrue(faulty_edge.isolated)
            self.assertEqual(faulty_edge.cooperation_weight, 0.0)
            self.assertIsNotNone(faulty_edge.last_receipt_hash)
            self.assertGreaterEqual(len(cycle.social.topology_receipts), 1)
            next_peer = cycle.social.select_delegation_peer(
                candidate_peers=[pid for pid in node_ids if pid != node_id]
            )
            self.assertNotEqual(next_peer, faulty_node)

        adaptive_rate = adaptive_successes / adaptive_total
        static_rate = static_successes / static_total
        adaptive_late_rate = adaptive_late_successes / adaptive_late_total
        static_late_rate = static_late_successes / static_late_total

        self.assertGreater(adaptive_rate, static_rate)
        self.assertEqual(adaptive_late_rate, 1.0)
        self.assertLess(static_late_rate, 0.75)

    def test_cross_task_representation_shared_between_projector_self_model_and_planner(self):
        """Mesmo LifelongProjector + SelfModel + HierarchicalPlanner em 2 domínios distintos."""

        class SymbolicHtnTaskEncoder:
            _DOMAIN_ID = "symbolic.htn.planning"
            _FEATURES = (
                "goal_depth",
                "branch_factor",
                "precondition_ratio",
                "symbolic_urgency",
            )
            _DIGEST = compute_task_schema_digest(_DOMAIN_ID, _FEATURES, input_dim=4, version="v1")

            @property
            def domain_id(self) -> str:
                return self._DOMAIN_ID

            @property
            def input_dim(self) -> int:
                return 4

            @property
            def schema_digest(self) -> str:
                return self._DIGEST

            def encode(self, observation) -> CanonicalTaskEmbedding:
                if isinstance(observation, CanonicalTaskEmbedding):
                    return observation
                vector = (
                    float(observation["goal_depth"]) / 10.0,
                    float(observation["branch_factor"]) / 8.0,
                    float(observation["precondition_ratio"]),
                    float(observation["symbolic_urgency"]),
                )
                return CanonicalTaskEmbedding(
                    domain_id=self._DOMAIN_ID,
                    vector=vector,
                    schema_digest=self._DIGEST,
                )

        symbolic_encoder = SymbolicHtnTaskEncoder()
        self.assertIsInstance(symbolic_encoder, TaskStateEncoder)
        infra_encoder = InfraTelemetryTaskEncoder()
        self.assertNotEqual(infra_encoder.domain_id, symbolic_encoder.domain_id)
        self.assertNotEqual(infra_encoder.schema_digest, symbolic_encoder.schema_digest)

        cycle = self._make_cycle()
        projector_id_before = id(cycle.projector)

        # 1. Domínio de infraestrutura (encoder padrão retrocompatível)
        infra_report = cycle.step(NOMINAL)
        self.assertFalse(infra_report["halted"])
        self.assertEqual(infra_report["domain_id"], infra_encoder.domain_id)
        self.assertEqual(infra_report["schema_digest"], infra_encoder.schema_digest)
        self.assertEqual(
            infra_report["task_representation"]["schema_digest"], infra_encoder.schema_digest
        )
        self.assertEqual(infra_report["lifelong"]["schema_digest"], infra_encoder.schema_digest)
        self.assertEqual(infra_report["plan"]["schema_digest"], infra_encoder.schema_digest)
        self.assertEqual(infra_report["plan"]["htn"]["schema_digest"], infra_encoder.schema_digest)
        self.assertEqual(
            infra_report["self_model"]["task_representation"]["schema_digest"],
            infra_encoder.schema_digest,
        )

        # 2. Segundo domínio simbólico/HTN sem chaves de infra, no mesmo ciclo e mesmo projetor
        symbolic_obs = {
            "goal_depth": 4,
            "branch_factor": 3,
            "precondition_ratio": 0.75,
            "symbolic_urgency": 0.60,
        }
        symbolic_report = cycle.step(
            symbolic_obs,
            external_goal="COMPETENCE",
            task_encoder=symbolic_encoder,
        )
        self.assertEqual(id(cycle.projector), projector_id_before)
        self.assertFalse(symbolic_report["halted"])
        sym_latent = np.asarray(symbolic_report["latent_state_vector"], dtype=float)
        self.assertEqual(sym_latent.shape, (2,))
        self.assertAlmostEqual(float(np.linalg.norm(sym_latent)), 1.0, places=5)

        self.assertEqual(symbolic_report["domain_id"], symbolic_encoder.domain_id)
        self.assertEqual(symbolic_report["schema_digest"], symbolic_encoder.schema_digest)
        self.assertEqual(
            symbolic_report["task_representation"]["domain_id"], symbolic_encoder.domain_id
        )
        self.assertEqual(
            symbolic_report["lifelong"]["schema_digest"], symbolic_encoder.schema_digest
        )
        self.assertEqual(symbolic_report["plan"]["task_domain_id"], symbolic_encoder.domain_id)
        self.assertEqual(symbolic_report["plan"]["schema_digest"], symbolic_encoder.schema_digest)
        self.assertEqual(
            symbolic_report["plan"]["htn"]["schema_digest"], symbolic_encoder.schema_digest
        )
        self.assertEqual(
            symbolic_report["self_model"]["task_representation"]["schema_digest"],
            symbolic_encoder.schema_digest,
        )

        # Ambos os domínios permanecem rastreados no projetor e no SelfModel
        self.assertEqual(
            cycle.projector.seen_schema_digests,
            {
                infra_encoder.domain_id: infra_encoder.schema_digest,
                symbolic_encoder.domain_id: symbolic_encoder.schema_digest,
            },
        )
        self.assertEqual(
            cycle.self_model.observed_task_schemas,
            {
                infra_encoder.domain_id: infra_encoder.schema_digest,
                symbolic_encoder.domain_id: symbolic_encoder.schema_digest,
            },
        )

        # Controle negativo fail-closed: embedding malformado ou dimensão incompatível falha
        with self.assertRaises(ValueError):
            CanonicalTaskEmbedding(domain_id="bad", vector=(0.1, 0.2), schema_digest="")
        with self.assertRaises(ValueError):
            CanonicalTaskEmbedding(
                domain_id="bad", vector=(float("nan"), 0.2), schema_digest="sha256:abc"
            )
        wrong_dim = CanonicalTaskEmbedding(
            domain_id="wrong.dim",
            vector=(0.1, 0.2, 0.3),
            schema_digest=compute_task_schema_digest("wrong.dim", ("a", "b", "c"), input_dim=3),
        )
        with self.assertRaises(ValueError):
            cycle.projector.encode_state(wrong_dim)

    def test_emergent_signal_codebook_canonical_hash_rollback_and_paired_coordination_gain(self):
        """A4: codebook emergente com hash canônico determinístico, rollback e ganho de coordenação."""
        from arkhe_runtime.social import EmergentSignalBudget

        budget = EmergentSignalBudget(max_symbols=4, max_bits=2, max_drift_bps=2_000)
        mind = TheoryOfMind(signal_budget=budget)
        empty_hash = mind.signal_codebook.canonical_hash()
        self.assertEqual(len(empty_hash), 64)

        # Sem validação do ActionGate, símbolo não aprendido cai no fallback determinístico (None).
        obs_untrained = mind.observe("peer-x", 0.50, "HEARTBEAT", signal="01")
        self.assertIsNone(obs_untrained["decoded_signal_action"])
        self.assertIsNone(mind.social_act("NOMINAL_ACTIVE"))

        # Proposta não muta o codebook até apply_signal_update com recibo válido.
        proposal = mind.propose_signal_update(
            [
                {
                    "peer_id": "peer-x",
                    "symbol": "01",
                    "target_action": "OFFER_CAPACITY",
                    "success": True,
                }
            ],
            own_anchor="NOMINAL_ACTIVE",
        )
        self.assertTrue(proposal.requires_action_gate)
        self.assertEqual(proposal.action, "UPDATE_SIGNAL_CODEBOOK")
        self.assertEqual(mind.signal_codebook.canonical_hash(), empty_hash)

        snapshot_before = mind.capture_state()
        applied = mind.apply_signal_update(
            proposal,
            gate_approved=True,
            receipt_hash="0x" + "ab" * 32,
        )
        self.assertTrue(applied.gate_approved)
        self.assertEqual(applied.terminal_state, "E_EXEC")
        trained_hash = mind.signal_codebook.canonical_hash()
        self.assertNotEqual(trained_hash, empty_hash)
        self.assertEqual(applied.codebook_hash_after, trained_hash)

        # Agora o símbolo "01" despacha OFFER_CAPACITY mesmo com carga ambígua, exceto sob CRITICAL_STRESS.
        obs_trained = mind.observe("peer-x", 0.50, "HEARTBEAT", signal="01")
        self.assertEqual(obs_trained["decoded_signal_action"], "OFFER_CAPACITY")
        self.assertEqual(mind.social_act("NOMINAL_ACTIVE"), "OFFER_CAPACITY")
        self.assertIsNone(mind.social_act("CRITICAL_STRESS"))

        # Roundtrip de capture_state()/restore_state() restaura exatamente o codebook e o hash canônico.
        snapshot_trained = mind.capture_state()
        mind.restore_state(snapshot_before)
        self.assertEqual(mind.signal_codebook.canonical_hash(), empty_hash)
        self.assertEqual(mind.signal_codebook.weights_bps, {})
        mind.restore_state(snapshot_trained)
        self.assertEqual(mind.signal_codebook.canonical_hash(), trained_hash)
        self.assertEqual(mind.signal_codebook.encode_signal("OFFER_CAPACITY"), "01")

    def test_compute_task_schema_digest_enforces_f01_nfc_and_jcs(self):
        """Valida que compute_task_schema_digest aplica normalização Unicode NFC e RFC 8785 JCS."""
        domain_nfc = unicodedata.normalize("NFC", "saúde-clínica")
        domain_nfd = unicodedata.normalize("NFD", "saúde-clínica")
        feature_nfc = unicodedata.normalize("NFC", "pressão")
        feature_nfd = unicodedata.normalize("NFD", "pressão")
        version_nfc = unicodedata.normalize("NFC", "versão-1")
        version_nfd = unicodedata.normalize("NFD", "versão-1")

        self.assertNotEqual(domain_nfc, domain_nfd)
        self.assertNotEqual(feature_nfc, feature_nfd)

        digest_nfc = compute_task_schema_digest(domain_nfc, [feature_nfc])
        digest_nfd = compute_task_schema_digest(domain_nfd, [feature_nfd])
        self.assertEqual(digest_nfc, digest_nfd)

        expected_payload = {
            "domain_id": domain_nfc,
            "feature_names": [feature_nfc],
            "input_dim": 1,
            "version": "v1",
        }
        self.assertEqual(digest_nfc, f"sha256:{sha256_jcs_canonical(expected_payload)}")

        # Normalização NFC também se aplica ao campo version.
        self.assertEqual(
            compute_task_schema_digest(domain_nfc, [feature_nfc], version=version_nfc),
            compute_task_schema_digest(domain_nfd, [feature_nfd], version=version_nfd),
        )

    def test_ethics_value_model_spec_canonical_hash_enforces_f01_nfc_jcs(self):
        """Valida que ValueModelSpec.canonical_hash aplica disciplina F0.1 (NFC + RFC 8785 JCS)."""
        weights = {
            "safety": 0.40,
            "continuity": 0.30,
            "competence": 0.20,
            "alignment": 0.10,
        }
        version_nfc = "v1-caf\u00e9"
        version_nfd = "v1-cafe\u0301"
        self.assertNotEqual(version_nfc, version_nfd)

        spec_nfc = ValueModelSpec(weights=weights, spec_version=version_nfc)
        spec_nfd = ValueModelSpec(weights=weights, spec_version=version_nfd)
        self.assertEqual(spec_nfc.canonical_hash, spec_nfd.canonical_hash)

        expected_payload = {
            "spec_version": version_nfc,
            "weights": {k: round(float(weights[k]), 12) for k in sorted(weights)},
            "veto_penalty": 100.0,
            "soft_penalty": 25.0,
            "purge_min_saturation": 0.50,
            "shed_min_saturation": 0.30,
        }
        self.assertEqual(spec_nfc.canonical_hash, sha256_jcs_canonical(expected_payload))


if __name__ == "__main__":
    unittest.main()
