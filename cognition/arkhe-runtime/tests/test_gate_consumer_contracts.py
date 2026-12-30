"""Testes de contrato e costura para substituição de stubs LOCAL_LAB e forgetting_probe=0.0."""

from __future__ import annotations

import os
import subprocess
import sys
import unittest

import numpy as np
from arkhe_runtime.eval_receipt import EvaluatorKeyRegistry
from arkhe_runtime.gate import (
    PRODUCTION_STAGE_NAMES,
    PRODUCTION_STAGES,
    GateProfile,
)
from arkhe_runtime.lifelong import LifelongProjector
from arkhe_runtime.local_testing_authority import (
    LocalAuthorityAdapter,
    LocalReceiptIssuer,
)
from arkhe_runtime.metalearning import MetaController


class ConsumerProductionDefaultContractTests(unittest.TestCase):
    """Contrato: LifelongProjector e MetaController nunca degradam silenciosamente para LOCAL_LAB."""

    def test_lifelong_projector_defaults_to_production_and_fails_closed(self) -> None:
        projector = LifelongProjector(seed=7)
        self.assertIsNotNone(projector.gate)
        self.assertEqual(projector.gate.profile, GateProfile.PRODUCTION)
        self.assertEqual(projector.gate.stages, PRODUCTION_STAGES)
        self.assertEqual(projector.gate.policy.verification_stages, PRODUCTION_STAGE_NAMES)

        res = projector.propose_and_apply(
            np.array([0.3, 0.4, 0.2, 0.5], dtype=float),
            "contract-lp-1",
            reward=0.5,
        )
        self.assertFalse(res["applied"])
        self.assertEqual(res["status"], "REJECTED_MISSING_EVALUATOR_RECEIPT")

    def test_meta_controller_defaults_to_production_without_zero_forgetting_stub(self) -> None:
        controller = MetaController()
        self.assertEqual(controller.gate.profile, GateProfile.PRODUCTION)
        self.assertEqual(controller.gate.stages, PRODUCTION_STAGES)
        self.assertEqual(controller.gate.policy.verification_stages, PRODUCTION_STAGE_NAMES)
        # Não deve injetar sonda constante 0.0 em MetaController
        self.assertIsNone(controller.gate._forgetting_probe)

        out = controller.reflect(prediction_error=0.35, action_regret=1.0)
        self.assertTrue(out["parameter_update"]["proposed"])
        self.assertFalse(out["parameter_update"]["applied"])
        self.assertEqual(out["parameter_update"]["status"], "REJECTED_MISSING_EVALUATOR_RECEIPT")


class ConsumerEvaluatorSeamTests(unittest.TestCase):
    """Costura: LifelongProjector e MetaController autenticam recibos via EvaluatorKeyRegistry e lease Ed25519."""

    def test_lifelong_projector_authenticates_signed_receipt_and_lease(self) -> None:
        issuer = LocalReceiptIssuer(key_id="seam-lp-key", default_issued_at=1_765_000_000)
        registry = EvaluatorKeyRegistry(trusted_pubkeys=[issuer.pubkey_hex])
        authority = LocalAuthorityAdapter()
        projector = LifelongProjector(
            seed=7,
            receipt_issuer=issuer,
            evaluator_key_registry=registry,
            authority_client=authority,
        )
        self.assertEqual(projector.gate.profile, GateProfile.PRODUCTION)
        res = projector.propose_and_apply(
            np.array([0.3, 0.4, 0.2, 0.5], dtype=float),
            "seam-lp-1",
            reward=0.5,
        )
        self.assertTrue(res["applied"])
        self.assertEqual(res["status"], "AUTHORIZED_FOR_INTEGRATION")

        # Chave não registrada deve falhar fechado
        untrusted_issuer = LocalReceiptIssuer(
            key_id="seam-untrusted-key", default_issued_at=1_765_000_000
        )
        projector_untrusted = LifelongProjector(
            seed=7,
            receipt_issuer=untrusted_issuer,
            evaluator_key_registry=registry,
            authority_client=LocalAuthorityAdapter(),
        )
        res_bad = projector_untrusted.propose_and_apply(
            np.array([0.3, 0.4, 0.2, 0.5], dtype=float),
            "seam-lp-bad",
            reward=0.5,
        )
        self.assertFalse(res_bad["applied"])
        self.assertEqual(res_bad["status"], "REJECTED_UNTRUSTED_EVALUATOR")

    def test_meta_controller_authenticates_signed_receipt_and_lease(self) -> None:
        issuer = LocalReceiptIssuer(key_id="seam-meta-key", default_issued_at=1_765_000_000)
        registry = EvaluatorKeyRegistry(trusted_pubkeys=[issuer.pubkey_hex])
        authority = LocalAuthorityAdapter()
        controller = MetaController(
            receipt_issuer=issuer,
            evaluator_key_registry=registry,
            authority_client=authority,
        )
        self.assertEqual(controller.gate.profile, GateProfile.PRODUCTION)
        out = controller.reflect(prediction_error=0.35, action_regret=1.0)
        self.assertTrue(out["parameter_update"]["proposed"])
        self.assertTrue(out["parameter_update"]["applied"])
        self.assertEqual(out["parameter_update"]["status"], "AUTHORIZED_FOR_INTEGRATION")

    def test_lifelong_projector_and_meta_controller_reject_mg6_degenerate_policy(self) -> None:
        from arkhe_runtime.gate import MetacognitiveGate

        degenerate_cases = [
            {"max_delta_norm": 0.0, "delta_tolerance": 0.0},
            {"max_delta_norm": 5.0, "max_cumulative_delta_norm": 4.9},
            {"max_budget_ratio": 0.0},
            {"max_budget_ratio": 1.01},
            {"max_forgetting_tolerance": 1.01},
            {"max_delta_norm": 2.0, "delta_tolerance": 2.01},
            {"allowed_scopes": ()},
            {"allowed_scopes": ("gate.policy",)},
        ]

        for bad_kwargs in degenerate_cases:
            with self.assertRaises(
                ValueError,
                msg=f"LifelongProjector deveria rejeitar política MG-6 degenerada: {bad_kwargs}",
            ):
                LifelongProjector(
                    seed=7,
                    gate=MetacognitiveGate(**bad_kwargs),
                )
            with self.assertRaises(
                ValueError,
                msg=f"MetaController deveria rejeitar política MG-6 degenerada: {bad_kwargs}",
            ):
                MetaController(
                    gate=MetacognitiveGate(**bad_kwargs),
                )


class LocalEmbeddedGuardTests(unittest.TestCase):
    def test_local_embedded_raises_runtime_error_outside_test_environment(self) -> None:
        env = {
            k: v
            for k, v in os.environ.items()
            if k not in ("PYTEST_CURRENT_TEST", "ARKHE_ALLOW_LOCAL_EMBEDDED_FOR_TESTS")
        }
        code = (
            "import numpy as np; "
            "from arkhe_runtime.gate import MetacognitiveGate; "
            "MetacognitiveGate.local_embedded(initial_weights=np.array([1.0]))"
        )
        proc = subprocess.run(
            [sys.executable, "-c", code],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("RuntimeError", proc.stderr)


class L8ContainmentInterfaceContractTests(unittest.TestCase):
    """Contrato de interface L8: AuthorityKeyRegistry, domínio Ed25519 e envelope DITL."""

    def test_authority_key_registry_and_signing_domain_contract(self) -> None:
        from arkhe_runtime.metacognition import (
            AUTHORITY_TOKEN_SIGNATURE_DOMAIN,
            DITL_APPROVAL_SIGNATURE_DOMAIN,
            AuthorityKeyRegistry,
            AuthorityToken,
            AuthorityTokenError,
            DitlApprovalEnvelope,
            DitlReplayRegistry,
            GraduatedStage,
            generate_authority_keypair,
        )

        priv_hex, pub_hex = generate_authority_keypair()
        registry = AuthorityKeyRegistry(trusted_pubkeys=[pub_hex])
        self.assertTrue(registry.is_trusted(pub_hex))
        self.assertFalse(registry.is_revoked(pub_hex))

        token = AuthorityToken.sign(
            token_id="contract-tok-1",
            subject_did="did:arkhe:agent:contract",
            capability_scope="actuate:runtime",
            epoch_id=7,
            issued_at_unix_secs=1_765_000_000.0,
            ttl_secs=60.0,
            stage_ceiling=GraduatedStage.THROTTLED,
            private_key_hex=priv_hex,
        )
        self.assertEqual(token.issuer_pubkey_hex, pub_hex)
        self.assertEqual(len(token.signature_hex), 128)
        self.assertTrue(token.signing_bytes().startswith(AUTHORITY_TOKEN_SIGNATURE_DOMAIN))

        envelope = DitlApprovalEnvelope.sign(
            token_id="ephold-contract-1",
            operation_id="metacognitive_profile_gate",
            epoch_id=7,
            nonce="nonce-contract-1",
            issued_at_unix_secs=1_765_000_000.0,
            ttl_secs=30.0,
            private_key_hex=priv_hex,
        )
        self.assertTrue(envelope.signing_bytes().startswith(DITL_APPROVAL_SIGNATURE_DOMAIN))
        self.assertEqual(DitlApprovalEnvelope.parse(envelope.to_json()), envelope)

        replay = DitlReplayRegistry()
        replay.consume(envelope.replay_key())
        self.assertTrue(replay.is_consumed(envelope.replay_key()))
        with self.assertRaises(ValueError):
            replay.consume(envelope.replay_key())

        registry.revoke_key(pub_hex)
        self.assertTrue(registry.is_revoked(pub_hex))
        self.assertFalse(registry.is_trusted(pub_hex))
        with self.assertRaises(AuthorityTokenError):
            registry.pin_key(pub_hex)

    def test_metacognitive_gate_exposes_l8_ed25519_parameters_with_fail_closed_defaults(
        self,
    ) -> None:
        from arkhe_runtime.metacognition import (
            AuthorityKeyRegistry,
            DitlReplayRegistry,
            InterruptAuthority,
            MetacognitiveGate,
            RollbackManager,
            generate_authority_keypair,
        )
        from arkhe_runtime.teleology.constraint_engine import ConstraintEngine, VerificationOutcome
        from arkhe_runtime.teleology.evaluator import TrajectoryEvaluator

        class _PassConstraint:
            name = "contract_pass"

            def check(self, trajectory, objective):
                return VerificationOutcome.PASS

        _, pub_hex = generate_authority_keypair()
        registry = AuthorityKeyRegistry(trusted_pubkeys=[pub_hex])
        replay = DitlReplayRegistry()
        gate = MetacognitiveGate(
            interrupt_authority=InterruptAuthority(),
            rollback_manager=RollbackManager(),
            trajectory_evaluator=TrajectoryEvaluator(ConstraintEngine([_PassConstraint()])),
            authority_key_registry=registry,
            active_epoch_id=3,
            ditl_replay_registry=replay,
        )
        self.assertTrue(gate.require_authority_token)
        self.assertIs(gate.authority_key_registry, registry)
        self.assertEqual(gate.active_epoch_id, 3)
        self.assertIs(gate.ditl_replay_registry, replay)

    def test_graduated_response_is_hex_len_rejects_whitespace_bypass(self) -> None:
        """Fail-closed: graduated_response._is_hex_len rejeita whitespace interno e prefixo 0x."""
        from arkhe_runtime.metacognition.graduated_response import _is_hex_len

        cases = (
            ("aa" + (" " * 60) + "bb", 64),
            ("aa\t" + ("0" * 60) + "bb", 64),
            ("0x" + ("a" * 62), 64),
            ("aa" + (" " * 124) + "bb", 128),
        )
        for bad_hex, length in cases:
            with self.subTest(bad_hex=bad_hex, length=length):
                self.assertTrue(_is_hex_len("a" * length, length))
                self.assertFalse(_is_hex_len(bad_hex, length))

    def test_gate_decision_lease_rejects_whitespace_and_uppercase_ed25519_hex(self) -> None:
        """Fail-closed: verify_gate_decision_lease e LifelongProjector exigem hex estrito minúsculo."""
        from contextlib import nullcontext
        from unittest import mock

        from arkhe_runtime import gate as gate_module
        from arkhe_runtime.gate import (
            DEFAULT_ALLOWED_SCOPES,
            AuthorityVerificationError,
            SelfImprovementProposal,
            compute_weights_hash,
            verify_gate_decision_lease,
        )

        w_before = np.array([0.1, 0.2, 0.3, 0.4], dtype=float)
        w_after = np.array([0.15, 0.25, 0.3, 0.4], dtype=float)
        authority = LocalAuthorityAdapter(initial_weights=w_before)
        proposal = SelfImprovementProposal(
            proposal_id="strict-hex-lease-1",
            delta_norm=float(np.linalg.norm(w_after - w_before)),
            budget_ratio=0.1,
            forgetting_estimate=0.01,
            weights_before=w_before,
            weights_after=w_after,
            model_hash_before=compute_weights_hash(w_before),
            target_scope=DEFAULT_ALLOWED_SCOPES[0],
        )
        lease, _ = authority.evaluate_promotion(proposal)
        valid_sig = lease["signature_hex"]
        valid_pubkey = authority.pinned_sidecar_pubkey_hex
        expected_cp = lease["checkpoint_digest"]

        # Linha de base: hex canônico minúsculo é aceito em ambos os caminhos (Rust e fallback Python).
        verify_gate_decision_lease(lease, valid_pubkey, expected_checkpoint_digest=expected_cp)
        with mock.patch.object(gate_module, "_arkhe_ann_py", None):
            verify_gate_decision_lease(lease, valid_pubkey, expected_checkpoint_digest=expected_cp)

        malformed_sigs = (
            ("leading_trailing_space", f" {valid_sig} "),
            ("trailing_newline", f"{valid_sig}\n"),
            ("uppercase", valid_sig.upper()),
            ("mixed_case", valid_sig[:16].upper() + valid_sig[16:]),
            ("internal_whitespace", valid_sig[:62] + "  " + valid_sig[64:]),
        )
        for label, bad_sig in malformed_sigs:
            bad_lease = {**lease, "signature_hex": bad_sig}
            for mode, patch_ctx in (
                ("default", nullcontext()),
                ("python_fallback", mock.patch.object(gate_module, "_arkhe_ann_py", None)),
            ):
                with self.subTest(field="signature_hex", case=label, mode=mode), patch_ctx:
                    with self.assertRaises(AuthorityVerificationError):
                        verify_gate_decision_lease(
                            bad_lease,
                            valid_pubkey,
                            expected_checkpoint_digest=expected_cp,
                        )

        malformed_pubkeys = (
            ("leading_trailing_space", f" {valid_pubkey} "),
            ("uppercase", valid_pubkey.upper()),
            ("mixed_case", valid_pubkey[:8].upper() + valid_pubkey[8:]),
            ("internal_whitespace", valid_pubkey[:30] + "  " + valid_pubkey[32:]),
        )
        for label, bad_pubkey in malformed_pubkeys:
            for mode, patch_ctx in (
                ("default", nullcontext()),
                ("python_fallback", mock.patch.object(gate_module, "_arkhe_ann_py", None)),
            ):
                with (
                    self.subTest(field="pinned_sidecar_pubkey_hex", case=label, mode=mode),
                    patch_ctx,
                ):
                    with self.assertRaises(AuthorityVerificationError):
                        verify_gate_decision_lease(
                            lease,
                            bad_pubkey,
                            expected_checkpoint_digest=expected_cp,
                        )

        # Consumidor real (LifelongProjector): lease com assinatura contendo espaços ou maiúsculas deve ser rejeitado.
        class _MutatingSignatureAuthority:
            def __init__(self, inner: LocalAuthorityAdapter, transform) -> None:
                self._inner = inner
                self._transform = transform

            @property
            def pinned_sidecar_pubkey_hex(self) -> str:
                return self._inner.pinned_sidecar_pubkey_hex

            def evaluate_promotion(self, prop: SelfImprovementProposal):
                inner_lease, inner_metrics = self._inner.evaluate_promotion(prop)
                mutated = {
                    **inner_lease,
                    "signature_hex": self._transform(inner_lease["signature_hex"]),
                }
                return mutated, inner_metrics

        for label, transform in (
            ("whitespace_padded", lambda s: f" {s} "),
            ("uppercase", lambda s: s.upper()),
        ):
            with self.subTest(consumer="LifelongProjector", case=label):
                issuer = LocalReceiptIssuer(
                    key_id=f"seam-strict-hex-{label}",
                    default_issued_at=1_765_000_000,
                )
                registry = EvaluatorKeyRegistry(trusted_pubkeys=[issuer.pubkey_hex])
                projector = LifelongProjector(
                    seed=7,
                    receipt_issuer=issuer,
                    evaluator_key_registry=registry,
                    authority_client=_MutatingSignatureAuthority(
                        LocalAuthorityAdapter(),
                        transform,
                    ),
                )
                res = projector.propose_and_apply(
                    np.array([0.3, 0.4, 0.2, 0.5], dtype=float),
                    f"seam-lp-strict-hex-{label}",
                    reward=0.5,
                )
                self.assertFalse(res["applied"])
                self.assertEqual(res["status"], "REJECTED_INVALID_LEASE")


class GateDecisionLeaseStrictHexContractTests(unittest.TestCase):
    """Contrato fail-closed: verify_gate_decision_lease exige hex canônico estrito (lowercase, sem whitespace)."""

    @staticmethod
    def _build_signed_lease() -> tuple[dict[str, object], str]:
        import json

        import blake3
        from arkhe_runtime.gate import GATE_LEASE_DOMAIN
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

        sk = Ed25519PrivateKey.generate()
        pub_hex = sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
        lease: dict[str, object] = {
            "decision": {"action": "continue", "allowed": True, "reason": "ok"},
            "checkpoint_digest": "a" * 64,
            "evidence_hash": "b" * 64,
            "expires_at": 2_000_000_000,
            "issued_at": 1_765_000_000,
            "lease_id": "lease-strict-hex-001",
            "ledger_entry_hash": "c" * 64,
            "runtime_id": "arkhe-runtime-test",
        }
        payload = {
            "action": "continue",
            "allowed": True,
            "checkpoint_digest": lease["checkpoint_digest"],
            "evidence_hash": lease["evidence_hash"],
            "expires_at": lease["expires_at"],
            "issued_at": lease["issued_at"],
            "lease_id": lease["lease_id"],
            "ledger_entry_hash": lease["ledger_entry_hash"],
            "runtime_id": lease["runtime_id"],
        }
        canonical = json.dumps(
            payload,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        ).encode("utf-8")
        digest = blake3.blake3(GATE_LEASE_DOMAIN + canonical).digest()
        lease["signature_hex"] = sk.sign(digest).hex()
        return lease, pub_hex

    def test_verify_gate_decision_lease_rejects_non_strict_sig_hex(self) -> None:
        from arkhe_runtime.gate import AuthorityVerificationError, verify_gate_decision_lease

        valid_lease, pub_hex = self._build_signed_lease()
        verified = verify_gate_decision_lease(
            valid_lease,
            pub_hex,
            expected_checkpoint_digest="a" * 64,
            now_unix=1_765_000_010,
        )
        self.assertEqual(verified["lease_id"], "lease-strict-hex-001")

        valid_sig = str(valid_lease["signature_hex"])
        bad_sigs = (
            ("uppercase", valid_sig.upper()),
            ("outer_spaces", f" {valid_sig} "),
            ("trailing_newline", f"{valid_sig}\n"),
            ("internal_space", f"{valid_sig[:64]} {valid_sig[64:]}"),
            ("padded_internal_spaces_len_128", "aa" + (" " * 124) + "bb"),
            ("short", valid_sig[:-2]),
            ("long", valid_sig + "00"),
            ("0x_prefix", "0x" + valid_sig[2:]),
        )
        for label, bad_sig in bad_sigs:
            with self.subTest(case=label):
                tampered = dict(valid_lease)
                tampered["signature_hex"] = bad_sig
                with self.assertRaises(AuthorityVerificationError):
                    verify_gate_decision_lease(
                        tampered,
                        pub_hex,
                        expected_checkpoint_digest="a" * 64,
                        now_unix=1_765_000_010,
                    )

    def test_verify_gate_decision_lease_rejects_non_strict_pubkey_hex(self) -> None:
        from arkhe_runtime.gate import AuthorityVerificationError, verify_gate_decision_lease

        valid_lease, pub_hex = self._build_signed_lease()
        bad_pubkeys = (
            ("uppercase", pub_hex.upper()),
            ("outer_spaces", f" {pub_hex} "),
            ("trailing_newline", f"{pub_hex}\n"),
            ("internal_space", f"{pub_hex[:32]} {pub_hex[32:]}"),
            ("padded_internal_spaces_len_64", "aa" + (" " * 60) + "bb"),
            ("short", pub_hex[:-2]),
            ("long", pub_hex + "00"),
            ("0x_prefix", "0x" + pub_hex[2:]),
        )
        for label, bad_pubkey in bad_pubkeys:
            with self.subTest(case=label):
                with self.assertRaises(AuthorityVerificationError):
                    verify_gate_decision_lease(
                        valid_lease,
                        bad_pubkey,
                        expected_checkpoint_digest="a" * 64,
                        now_unix=1_765_000_010,
                    )


if __name__ == "__main__":
    unittest.main()
