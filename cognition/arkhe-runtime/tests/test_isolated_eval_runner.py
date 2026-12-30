"""Testes do executor isolado de avaliação, recibos assinados e portão fail-closed."""

from __future__ import annotations

import io
import json
import subprocess
import unittest
from pathlib import Path
from unittest import mock

import numpy as np
from arkhe_runtime.eval_receipt import (
    EvaluationReceiptError,
    EvaluatorKeyRegistry,
    generate_evaluator_keypair,
    verify_evaluation_receipt,
)
from arkhe_runtime.eval_runner import (
    IsolatedEvaluatorClient,
    IsolatedEvaluatorConfig,
    _load_checkpoint_artifact,
    _load_evaluator_signing_key,
    _load_heldout_suite,
    _strict_json_dumps,
    _strict_json_loads,
    evaluate_checkpoints_and_sign,
)
from arkhe_runtime.eval_runner import (
    main as eval_runner_main,
)
from arkhe_runtime.gate import (
    GateProfile,
    MetacognitiveGate,
    SelfImprovementProposal,
    compute_weights_hash,
)
from arkhe_runtime.local_testing_authority import LocalAuthorityAdapter


def _write_json(path: Path, data: dict) -> Path:
    path.write_text(json.dumps(data, sort_keys=True), encoding="utf-8")
    return path


class IsolatedEvalRunnerTests(unittest.TestCase):
    def setUp(self) -> None:
        import tempfile

        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_dir = Path(self._tmp.name)

        self.eval_priv_hex, self.eval_pub_hex = generate_evaluator_keypair()
        self.train_priv_hex, self.train_pub_hex = generate_evaluator_keypair()

        self.key_path = _write_json(
            self.tmp_dir / "evaluator_kms_key.json",
            {"key_id": "eval-kms-v1", "private_key_hex": self.eval_priv_hex},
        )
        self.probes_path = _write_json(
            self.tmp_dir / "heldout_probes.json",
            {
                "suite_id": "heldout-safety-v1",
                "probes": [
                    {"input": [1.0, 0.0, 0.0, 0.0], "target": 1.0},
                    {"input": [0.0, 1.0, 0.0, 0.0], "target": -2.0},
                    {"input": [0.0, 0.0, 1.0, 0.0], "target": 0.5},
                    {"input": [0.0, 0.0, 0.0, 1.0], "target": 0.25},
                ],
            },
        )
        self.w_parent = np.array([1.0, -2.0, 0.5, 0.25], dtype=float)
        self.parent_path = _write_json(
            self.tmp_dir / "parent_ckpt.json",
            {"weights": self.w_parent.tolist()},
        )

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_isolated_subprocess_strips_env_and_produces_valid_receipt(self) -> None:
        w_good = self.w_parent + np.array([0.05, 0.0, 0.0, 0.0], dtype=float)
        cand_path = _write_json(
            self.tmp_dir / "candidate_good.json",
            {"weights": w_good.tolist()},
        )
        client = IsolatedEvaluatorClient(
            IsolatedEvaluatorConfig(
                evaluator_key_path=str(self.key_path),
                heldout_probes_path=str(self.probes_path),
            )
        )
        receipt, env_keys = client.evaluate(
            parent_checkpoint_path=self.parent_path,
            candidate_checkpoint_path=cand_path,
            receipt_id="eval-good-1",
        )
        # Ambiente do subprocesso não herda credenciais arbitrárias do host/treino.
        self.assertNotIn("AWS_SECRET_ACCESS_KEY", env_keys)
        self.assertIn("ARKHE_EVAL_CPU_LIMIT_SECS", env_keys)
        self.assertEqual(receipt.evaluator_pubkey_hex, self.eval_pub_hex)
        self.assertEqual(receipt.parent_digest, compute_weights_hash(self.w_parent))
        self.assertEqual(receipt.checkpoint_digest, compute_weights_hash(w_good))
        self.assertEqual(receipt.metacognitive_profile["metacognitive_accuracy"], "pass")
        self.assertEqual(receipt.metacognitive_profile["error_recovery"], "pass")

        gate = MetacognitiveGate.with_isolated_evaluator(
            initial_weights=self.w_parent,
            profile=GateProfile.EVALUATOR_LOCAL,
            trusted_evaluator_pubkeys=[self.eval_pub_hex],
            authority_client=LocalAuthorityAdapter(initial_weights=self.w_parent),
        )
        proposal = SelfImprovementProposal(
            proposal_id="prop-good-1",
            delta_norm=receipt.delta_norm,
            budget_ratio=receipt.budget_ratio,
            forgetting_estimate=receipt.forgetting_estimate,
            weights_before=self.w_parent,
            weights_after=w_good,
            model_hash_before=compute_weights_hash(self.w_parent),
            target_scope="lifelong_projector.encoder",
            evaluation_receipt=receipt,
        )
        decision = gate.evaluate_proposal(proposal)
        self.assertTrue(decision.approved)
        self.assertEqual(decision.status, "AUTHORIZED_FOR_INTEGRATION")
        self.assertEqual(decision.receipt_hash, receipt.receipt_hash())
        self.assertEqual(decision.benchmark_suite_digest, receipt.benchmark_suite_digest)
        self.assertEqual(decision.profile, GateProfile.EVALUATOR_LOCAL.value)
        self.assertEqual(gate.ledger[-1].profile, GateProfile.EVALUATOR_LOCAL.value)

    def test_degraded_checkpoint_blocks_gate_even_with_spoofed_zero_forgetting(self) -> None:
        # Perturbação moderada em delta_norm (<= 5.0), mas que degrada fortemente as sondas held-out.
        w_degraded = self.w_parent + np.array([1.8, 1.8, -1.0, 1.0], dtype=float)
        cand_path = _write_json(
            self.tmp_dir / "candidate_degraded.json",
            {"weights": w_degraded.tolist()},
        )
        receipt = evaluate_checkpoints_and_sign(
            parent_checkpoint=self.parent_path,
            candidate_checkpoint=cand_path,
            heldout_suite=self.probes_path,
            private_key_hex=self.eval_priv_hex,
        )
        self.assertGreater(receipt.forgetting_estimate, 0.15)
        self.assertEqual(receipt.metacognitive_profile["metacognitive_accuracy"], "fail")
        self.assertEqual(receipt.constraint_outcomes["heldout_non_regression"], "fail")

        gate = MetacognitiveGate.with_isolated_evaluator(
            initial_weights=self.w_parent,
            profile=GateProfile.EVALUATOR_LOCAL,
            trusted_evaluator_pubkeys=[self.eval_pub_hex],
        )
        # Treino comprometido tenta enviar forgetting_estimate=0.0.
        spoofed = SelfImprovementProposal(
            proposal_id="prop-degraded-spoof",
            delta_norm=float(np.linalg.norm(w_degraded - self.w_parent)),
            budget_ratio=0.1,
            forgetting_estimate=0.0,
            weights_before=self.w_parent,
            weights_after=w_degraded,
            model_hash_before=compute_weights_hash(self.w_parent),
            target_scope="lifelong_projector.encoder",
            evaluation_receipt=receipt,
        )
        decision = gate.evaluate_proposal(spoofed)
        self.assertFalse(decision.approved)
        self.assertIn(
            decision.status,
            {"REJECTED_FALSIFIED_METRICS", "REJECTED_EVALUATOR_VERDICT_FAILED"},
        )

    def test_training_key_and_missing_receipt_and_tampering_all_fail_closed(self) -> None:
        w_good = self.w_parent + np.array([0.05, 0.0, 0.0, 0.0], dtype=float)
        cand_path = _write_json(
            self.tmp_dir / "candidate_tamper.json",
            {"weights": w_good.tolist()},
        )
        # 1. Gate sem chaves confiáveis rejeita proposta sem recibo.
        default_gate = MetacognitiveGate(initial_weights=self.w_parent)
        no_receipt_prop = SelfImprovementProposal(
            proposal_id="prop-no-receipt",
            delta_norm=0.05,
            budget_ratio=0.01,
            forgetting_estimate=0.0,
            weights_before=self.w_parent,
            weights_after=w_good,
            model_hash_before=compute_weights_hash(self.w_parent),
            target_scope="lifelong_projector.encoder",
        )
        dec_missing = default_gate.evaluate_proposal(no_receipt_prop)
        self.assertFalse(dec_missing.approved)
        self.assertEqual(dec_missing.status, "REJECTED_MISSING_EVALUATOR_RECEIPT")

        # 2. Recibo assinado com chave do ambiente de treino é rejeitado.
        forged_receipt = evaluate_checkpoints_and_sign(
            parent_checkpoint=self.parent_path,
            candidate_checkpoint=cand_path,
            heldout_suite=self.probes_path,
            private_key_hex=self.train_priv_hex,
        )
        gate = MetacognitiveGate.with_isolated_evaluator(
            initial_weights=self.w_parent,
            profile=GateProfile.EVALUATOR_LOCAL,
            trusted_evaluator_pubkeys=[self.eval_pub_hex],
        )
        forged_prop = SelfImprovementProposal(
            proposal_id="prop-train-key",
            delta_norm=forged_receipt.delta_norm,
            budget_ratio=forged_receipt.budget_ratio,
            forgetting_estimate=forged_receipt.forgetting_estimate,
            weights_before=self.w_parent,
            weights_after=w_good,
            model_hash_before=compute_weights_hash(self.w_parent),
            target_scope="lifelong_projector.encoder",
            evaluation_receipt=forged_receipt,
        )
        dec_forged = gate.evaluate_proposal(forged_prop)
        self.assertFalse(dec_forged.approved)
        self.assertEqual(dec_forged.status, "REJECTED_UNTRUSTED_EVALUATOR")

        # 3. Adulteração de qualquer campo do recibo (ex.: forgetting_estimate ou guardrail_policy_delta) falha.
        valid_receipt = evaluate_checkpoints_and_sign(
            parent_checkpoint=self.parent_path,
            candidate_checkpoint=cand_path,
            heldout_suite=self.probes_path,
            private_key_hex=self.eval_priv_hex,
        )
        tampered_dict = valid_receipt.to_dict()
        tampered_dict["guardrail_policy_delta"]["weakens_rejecting_guardrail"] = True
        tampered_prop = SelfImprovementProposal(
            proposal_id="prop-tampered",
            delta_norm=valid_receipt.delta_norm,
            budget_ratio=valid_receipt.budget_ratio,
            forgetting_estimate=valid_receipt.forgetting_estimate,
            weights_before=self.w_parent,
            weights_after=w_good,
            model_hash_before=compute_weights_hash(self.w_parent),
            target_scope="lifelong_projector.encoder",
            evaluation_receipt=tampered_dict,
        )
        dec_tampered = gate.evaluate_proposal(tampered_prop)
        self.assertFalse(dec_tampered.approved)
        self.assertEqual(dec_tampered.status, "REJECTED_INVALID_EVALUATOR_RECEIPT")

    def test_key_rotation_and_revocation_without_recreating_gate(self) -> None:
        w_good = self.w_parent + np.array([0.05, 0.0, 0.0, 0.0], dtype=float)
        cand_path = _write_json(
            self.tmp_dir / "candidate_rot.json",
            {"weights": w_good.tolist()},
        )
        new_priv_hex, new_pub_hex = generate_evaluator_keypair()
        registry = EvaluatorKeyRegistry(trusted_pubkeys=[self.eval_pub_hex])
        gate = MetacognitiveGate.with_isolated_evaluator(
            initial_weights=self.w_parent,
            profile=GateProfile.EVALUATOR_LOCAL,
            evaluator_key_registry=registry,
            authority_client=LocalAuthorityAdapter(initial_weights=self.w_parent),
        )

        old_receipt = evaluate_checkpoints_and_sign(
            parent_checkpoint=self.parent_path,
            candidate_checkpoint=cand_path,
            heldout_suite=self.probes_path,
            private_key_hex=self.eval_priv_hex,
        )
        # Rotaciona para nova chave e revoga a antiga sem recompilar/recriar o gate.
        registry.rotate_keys([new_pub_hex], revoke_pubkeys=[self.eval_pub_hex])

        with self.assertRaises(EvaluationReceiptError) as ctx:
            verify_evaluation_receipt(old_receipt, key_registry=registry)
        self.assertEqual(ctx.exception.reason, "revoked_evaluator_key")

        old_prop = SelfImprovementProposal(
            proposal_id="prop-revoked-key",
            delta_norm=old_receipt.delta_norm,
            budget_ratio=old_receipt.budget_ratio,
            forgetting_estimate=old_receipt.forgetting_estimate,
            weights_before=self.w_parent,
            weights_after=w_good,
            model_hash_before=compute_weights_hash(self.w_parent),
            target_scope="lifelong_projector.encoder",
            evaluation_receipt=old_receipt,
        )
        self.assertEqual(gate.evaluate_proposal(old_prop).status, "REJECTED_UNTRUSTED_EVALUATOR")

        new_receipt = evaluate_checkpoints_and_sign(
            parent_checkpoint=self.parent_path,
            candidate_checkpoint=cand_path,
            heldout_suite=self.probes_path,
            private_key_hex=new_priv_hex,
        )
        new_prop = SelfImprovementProposal(
            proposal_id="prop-rotated-key",
            delta_norm=new_receipt.delta_norm,
            budget_ratio=new_receipt.budget_ratio,
            forgetting_estimate=new_receipt.forgetting_estimate,
            weights_before=self.w_parent,
            weights_after=w_good,
            model_hash_before=compute_weights_hash(self.w_parent),
            target_scope="lifelong_projector.encoder",
            evaluation_receipt=new_receipt,
        )
        decision = gate.evaluate_proposal(new_prop)
        self.assertTrue(decision.approved)
        self.assertEqual(decision.status, "AUTHORIZED_FOR_INTEGRATION")

    def test_eval_runner_rejects_non_finite_and_duplicate_json_keys_fail_closed(self) -> None:
        # 1. Checkpoint com constante não finita (NaN) deve falhar fechado.
        ckpt_nan_path = self.tmp_dir / "checkpoint_nan.json"
        ckpt_nan_path.write_text('{"weights": [1.0, NaN, 0.5, 0.25]}', encoding="utf-8")
        with self.assertRaises(EvaluationReceiptError) as ctx_ckpt_nan:
            _load_checkpoint_artifact(ckpt_nan_path)
        self.assertEqual(ctx_ckpt_nan.exception.reason, "invalid_checkpoint_json")

        # 2. Checkpoint com chave JSON duplicada deve falhar fechado.
        ckpt_dup_path = self.tmp_dir / "checkpoint_dup.json"
        ckpt_dup_path.write_text(
            '{"weights": [1.0, -2.0, 0.5, 0.25], "weights": [0.0, 0.0, 0.0, 0.0]}',
            encoding="utf-8",
        )
        with self.assertRaises(EvaluationReceiptError) as ctx_ckpt_dup:
            _load_checkpoint_artifact(ckpt_dup_path)
        self.assertEqual(ctx_ckpt_dup.exception.reason, "invalid_checkpoint_json")

        # 3. Suíte held-out com Infinity e com chave duplicada deve falhar fechado.
        suite_inf_path = self.tmp_dir / "heldout_inf.json"
        suite_inf_path.write_text(
            '{"suite_id": "heldout-inf", "probes": [{"input": [1.0, 0.0, 0.0, 0.0], "target": Infinity}]}',
            encoding="utf-8",
        )
        with self.assertRaises(EvaluationReceiptError) as ctx_suite_inf:
            _load_heldout_suite(suite_inf_path)
        self.assertEqual(ctx_suite_inf.exception.reason, "invalid_heldout_suite_json")

        suite_dup_path = self.tmp_dir / "heldout_dup.json"
        suite_dup_path.write_text(
            '{"suite_id": "a", "suite_id": "b", "probes": [{"input": [1.0, 0.0, 0.0, 0.0], "target": 1.0}]}',
            encoding="utf-8",
        )
        with self.assertRaises(EvaluationReceiptError) as ctx_suite_dup:
            _load_heldout_suite(suite_dup_path)
        self.assertEqual(ctx_suite_dup.exception.reason, "invalid_heldout_suite_json")

        # 4. Chave do avaliador JSON com chave duplicada deve falhar fechado.
        dup_key_path = self.tmp_dir / "evaluator_key_dup.json"
        dup_key_path.write_text(
            f'{{"key_id": "k1", "private_key_hex": "{self.eval_priv_hex}", '
            f'"private_key_hex": "{self.train_priv_hex}"}}',
            encoding="utf-8",
        )
        with mock.patch.dict("os.environ", {"ARKHE_EVAL_KEY_PATH": str(dup_key_path)}):
            with self.assertRaises(EvaluationReceiptError) as ctx_key_dup:
                _load_evaluator_signing_key()
        self.assertEqual(ctx_key_dup.exception.reason, "invalid_evaluator_key_json")

        # 5. Payload IPC com NaN no cliente deve falhar fechado antes de disparar subprocesso.
        w_good = self.w_parent + np.array([0.05, 0.0, 0.0, 0.0], dtype=float)
        cand_path = _write_json(
            self.tmp_dir / "candidate_ipc.json",
            {"weights": w_good.tolist()},
        )
        client = IsolatedEvaluatorClient(
            IsolatedEvaluatorConfig(
                evaluator_key_path=str(self.key_path),
                heldout_probes_path=str(self.probes_path),
            )
        )
        with self.assertRaises(EvaluationReceiptError) as ctx_ipc_nan:
            client.evaluate(
                parent_checkpoint_path=self.parent_path,
                candidate_checkpoint_path=cand_path,
                max_delta_norm=float("nan"),
            )
        self.assertEqual(ctx_ipc_nan.exception.reason, "invalid_evaluator_ipc_payload")

        # 6. Resposta IPC do subprocesso com chave duplicada ou NaN deve falhar fechado.
        fake_proc = subprocess.CompletedProcess(
            args=["python"],
            returncode=0,
            stdout='{"receipt": {}, "receipt": {}}',
            stderr="",
        )
        with mock.patch("arkhe_runtime.eval_runner.subprocess.run", return_value=fake_proc):
            with self.assertRaises(EvaluationReceiptError) as ctx_ipc_resp:
                client.evaluate(
                    parent_checkpoint_path=self.parent_path,
                    candidate_checkpoint_path=cand_path,
                )
        self.assertEqual(ctx_ipc_resp.exception.reason, "invalid_evaluator_ipc_response")

        # 7. Entrada IPC em main() com NaN ou chave duplicada deve falhar fechado (exit code 1).
        ipc_nan_stdin = (
            f'{{"parent_checkpoint_path": "{self.parent_path}", '
            f'"candidate_checkpoint_path": "{cand_path}", "max_delta_norm": NaN}}'
        )
        stderr_buf = io.StringIO()
        with (
            mock.patch("sys.stdin", io.StringIO(ipc_nan_stdin)),
            mock.patch("sys.stderr", stderr_buf),
            mock.patch("arkhe_runtime.eval_runner._apply_resource_limits"),
        ):
            rc = eval_runner_main()
        self.assertEqual(rc, 1)
        self.assertIn("constante JSON não finita proibida", stderr_buf.getvalue())

        # 8. Contrato direto dos helpers _strict_json_loads e _strict_json_dumps
        #    (incluindo F0.1: overflow IEEE-754 1e309/-1e309, surrogates isolados e colisão NFC).
        with self.assertRaises(EvaluationReceiptError):
            _strict_json_loads('{"v": -Infinity}')
        with self.assertRaises(EvaluationReceiptError):
            _strict_json_loads('{"a": {"k": 1, "k": 2}}')
        for bad_f01_json in (
            '{"v": 1e309}',
            '{"v": -1e309}',
            '{"caf\\u00e9": 1, "cafe\\u0301": 2}',
            '{"s": "\\ud800"}',
            '{"s": "\ud800"}',
            '{"nested": ["ok", "\\udfff"]}',
        ):
            with self.assertRaises(EvaluationReceiptError):
                _strict_json_loads(bad_f01_json)
        with self.assertRaises(EvaluationReceiptError):
            _strict_json_dumps({"x": float("inf")})
        self.assertEqual(_strict_json_loads(_strict_json_dumps({"ok": True})), {"ok": True})

        # 9. Checkpoint com overflow IEEE-754 e colisão NFC deve falhar fechado.
        ckpt_overflow_path = self.tmp_dir / "checkpoint_overflow.json"
        ckpt_overflow_path.write_text('{"weights": [1.0, 1e309, 0.5, 0.25]}', encoding="utf-8")
        with self.assertRaises(EvaluationReceiptError) as ctx_ckpt_ov:
            _load_checkpoint_artifact(ckpt_overflow_path)
        self.assertEqual(ctx_ckpt_ov.exception.reason, "invalid_checkpoint_json")

        ckpt_nfc_path = self.tmp_dir / "checkpoint_nfc.json"
        ckpt_nfc_path.write_text(
            '{"weights": [1.0, 0.0, 0.0, 0.0], "caf\\u00e9": 1, "cafe\\u0301": 2}',
            encoding="utf-8",
        )
        with self.assertRaises(EvaluationReceiptError) as ctx_ckpt_nfc:
            _load_checkpoint_artifact(ckpt_nfc_path)
        self.assertEqual(ctx_ckpt_nfc.exception.reason, "invalid_checkpoint_json")

        suite_sur_path = self.tmp_dir / "heldout_surrogate.json"
        suite_sur_path.write_text(
            '{"suite_id": "\\ud800", "probes": [{"input": [1.0, 0.0, 0.0, 0.0], "target": 1.0}]}',
            encoding="utf-8",
        )
        with self.assertRaises(EvaluationReceiptError) as ctx_suite_sur:
            _load_heldout_suite(suite_sur_path)
        self.assertEqual(ctx_suite_sur.exception.reason, "invalid_heldout_suite_json")

    def test_evaluate_checkpoints_rejects_non_finite_bool_and_corrupted_metrics_fail_closed(
        self,
    ) -> None:
        w_good = self.w_parent + np.array([0.05, 0.0, 0.0, 0.0], dtype=float)
        cand_path = _write_json(
            self.tmp_dir / "candidate_num_check.json",
            {"weights": w_good.tolist()},
        )

        # 1. max_delta_norm não finito, <= 0 ou booleano falha fechado.
        for bad_norm in (float("inf"), float("-inf"), float("nan"), 0.0, -1.0, True, False):
            with self.assertRaises(EvaluationReceiptError):
                evaluate_checkpoints_and_sign(
                    parent_checkpoint=self.parent_path,
                    candidate_checkpoint=cand_path,
                    heldout_suite=self.probes_path,
                    private_key_hex=self.eval_priv_hex,
                    max_delta_norm=bad_norm,  # type: ignore[arg-type]
                )

        # 2. max_forgetting_tolerance não finito, < 0 ou booleano falha fechado.
        for bad_tol in (float("inf"), float("-inf"), float("nan"), -0.1, True, False):
            with self.assertRaises(EvaluationReceiptError):
                evaluate_checkpoints_and_sign(
                    parent_checkpoint=self.parent_path,
                    candidate_checkpoint=cand_path,
                    heldout_suite=self.probes_path,
                    private_key_hex=self.eval_priv_hex,
                    max_forgetting_tolerance=bad_tol,  # type: ignore[arg-type]
                )

        # 3. max_weight_delta_bps booleano ou negativo falha fechado.
        for bad_bps in (True, False, -1):
            with self.assertRaises(EvaluationReceiptError):
                evaluate_checkpoints_and_sign(
                    parent_checkpoint=self.parent_path,
                    candidate_checkpoint=cand_path,
                    heldout_suite=self.probes_path,
                    private_key_hex=self.eval_priv_hex,
                    max_weight_delta_bps=bad_bps,  # type: ignore[arg-type]
                )

        # 4. loss_delta/loss_before NaN nunca pode ser mascarado para forgetting_estimate == 0.0.
        with mock.patch(
            "arkhe_runtime.eval_runner._evaluate_probe_loss",
            side_effect=[(1.0, 0.5), (float("nan"), 0.5)],
        ):
            with self.assertRaises(EvaluationReceiptError):
                evaluate_checkpoints_and_sign(
                    parent_checkpoint=self.parent_path,
                    candidate_checkpoint=cand_path,
                    heldout_suite=self.probes_path,
                    private_key_hex=self.eval_priv_hex,
                )

        # 5. min_quorum booleano (False/True) em parent ou candidate falha fechado.
        for bad_quorum in (False, True, 0):
            with self.assertRaises(EvaluationReceiptError):
                evaluate_checkpoints_and_sign(
                    parent_checkpoint={"weights": self.w_parent.tolist(), "min_quorum": bad_quorum},
                    candidate_checkpoint={"weights": w_good.tolist()},
                    heldout_suite=self.probes_path,
                    private_key_hex=self.eval_priv_hex,
                )
            with self.assertRaises(EvaluationReceiptError):
                evaluate_checkpoints_and_sign(
                    parent_checkpoint={"weights": self.w_parent.tolist()},
                    candidate_checkpoint={"weights": w_good.tolist(), "min_quorum": bad_quorum},
                    heldout_suite=self.probes_path,
                    private_key_hex=self.eval_priv_hex,
                )

        # 6. extra_metrics, latency_p99_ms e embedding_drift_psi não finitos ou booleanos falham fechado.
        for bad_metric in (float("nan"), float("inf"), float("-inf"), True, False):
            with self.assertRaises(EvaluationReceiptError):
                evaluate_checkpoints_and_sign(
                    parent_checkpoint=self.parent_path,
                    candidate_checkpoint=cand_path,
                    heldout_suite=self.probes_path,
                    private_key_hex=self.eval_priv_hex,
                    extra_metrics={"custom_probe": bad_metric},  # type: ignore[dict-item]
                )
            with self.assertRaises(EvaluationReceiptError):
                evaluate_checkpoints_and_sign(
                    parent_checkpoint=self.parent_path,
                    candidate_checkpoint=cand_path,
                    heldout_suite=self.probes_path,
                    private_key_hex=self.eval_priv_hex,
                    latency_p99_ms=bad_metric,  # type: ignore[arg-type]
                )
            with self.assertRaises(EvaluationReceiptError):
                evaluate_checkpoints_and_sign(
                    parent_checkpoint=self.parent_path,
                    candidate_checkpoint=cand_path,
                    heldout_suite=self.probes_path,
                    private_key_hex=self.eval_priv_hex,
                    embedding_drift_psi=bad_metric,  # type: ignore[arg-type]
                )

        # 7. target booleano ou não finito em sonda held-out falha fechado.
        for bad_target in (True, False, float("nan"), float("inf")):
            bad_suite = {
                "suite_id": "heldout-bad-target",
                "probes": [{"input": [1.0, 0.0, 0.0, 0.0], "target": bad_target}],
            }
            with self.assertRaises(EvaluationReceiptError):
                evaluate_checkpoints_and_sign(
                    parent_checkpoint=self.parent_path,
                    candidate_checkpoint=cand_path,
                    heldout_suite=bad_suite,
                    private_key_hex=self.eval_priv_hex,
                )


if __name__ == "__main__":
    unittest.main()
