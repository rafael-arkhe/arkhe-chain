"""Adaptadores de autoridade e emissores locais efêmeros para testes e runtimes embarcados.

AVISO DE SEGURANÇA (NÃO-PRODUÇÃO):
Este módulo existe exclusivamente para testes locais e runtimes embarcados sem o daemon
Rust `governance-sidecar`. Entrypoints de produção NÃO devem importar este módulo.
As chaves Ed25519 são geradas de forma efêmera em memória por instância, separadas de
qualquer chave de produção fixada, e nunca carregam chaves externas nem abrem sockets.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import time
import uuid
from collections.abc import Iterable, Mapping
from typing import Any

import blake3
import numpy as np
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from arkhe_runtime.eval_receipt import (
    ConstitutionalEnvelopeSummary,
    EvaluationReceipt,
    EvaluatorKeyRegistry,
    GuardrailPolicyDeltaSummary,
    StepMetricsSummary,
    generate_evaluator_keypair,
    quantize_e6,
    sign_evaluation_receipt,
)
from arkhe_runtime.gate import (
    DEFAULT_ALLOWED_SCOPES,
    GATE_LEASE_DOMAIN,
    REJECTED_AUTHORITY_VIOLATION,
    AuthorityProvider,
    AuthorityVerificationError,
    GatePolicy,
    SelfImprovementProposal,
    _extract_aligned_weight_vectors,
    _is_forbidden_scope,
    _is_valid_non_negative_metric,
    _targets_protected_authority,
    compute_weights_hash,
)

LOCAL_RUNTIME_ID_PREFIX = "local-ephemeral:"
LOCAL_EVALUATOR_KEY_ID_PREFIX = "local-ephemeral-eval:"
DEFAULT_LOCAL_BENCHMARK_SUITE_DIGEST = hashlib.sha256(
    b"ARKHE:LOCAL_TESTING_EVAL_SUITE:v1"
).hexdigest()


def _flatten_weights_norm(weights: Any) -> float:
    """Computa a norma L2 finita de pesos (ndarray ou mapeamento de tensores)."""
    if isinstance(weights, Mapping):
        parts = [np.asarray(weights[k], dtype=np.float64).reshape(-1) for k in sorted(weights)]
        if not parts:
            return 0.0
        return float(np.linalg.norm(np.concatenate(parts)))
    return float(np.linalg.norm(np.asarray(weights, dtype=np.float64).reshape(-1)))


class LocalAuthorityAdapter:
    """Autoridade local em memória para testes/runtimes embarcados que aplica MG-1..MG-7.

    Gera um par de chaves Ed25519 efêmero novo por instância, recusa carregar chaves
    de produção ou conectar a sockets de produção, e assina `GateDecisionLease` de curta
    duração verificáveis pelo caminho unificado de `MetacognitiveGate`.
    """

    def __init__(
        self,
        *,
        max_delta_norm: float = 5.0,
        max_budget_ratio: float = 0.8,
        max_forgetting_tolerance: float = 0.15,
        max_cumulative_delta_norm: float = 10.0,
        allowed_scopes: Iterable[str] | None = None,
        delta_tolerance: float = 1e-6,
        initial_weights: Any = None,
        initial_model_hash: str | None = None,
        runtime_id: str = "arkhe-local-runtime",
        lease_ttl_secs: int = 60,
        forge_signature: bool = False,
        expired: bool = False,
        **forbidden_kwargs: Any,
    ) -> None:
        if forbidden_kwargs:
            raise AuthorityVerificationError(
                "LocalAuthorityAdapter recusa parâmetros externos de chave ou socket de produção: "
                f"{sorted(forbidden_kwargs.keys())}"
            )
        if (
            not isinstance(lease_ttl_secs, int)
            or isinstance(lease_ttl_secs, bool)
            or lease_ttl_secs <= 0
        ):
            raise ValueError("lease_ttl_secs deve ser um inteiro positivo")

        self._policy = GatePolicy(
            max_delta_norm=max_delta_norm,
            max_budget_ratio=max_budget_ratio,
            max_forgetting_tolerance=max_forgetting_tolerance,
            max_cumulative_delta_norm=max_cumulative_delta_norm,
            allowed_scopes=(
                DEFAULT_ALLOWED_SCOPES if allowed_scopes is None else tuple(allowed_scopes)
            ),
            delta_tolerance=delta_tolerance,
        )

        # Gera chave efêmera exclusiva por instância em memória (nunca persiste nem carrega produção).
        self._sk = Ed25519PrivateKey.generate()
        self._forge_signature = bool(forge_signature)
        self._signer_sk = Ed25519PrivateKey.generate() if forge_signature else self._sk
        self._pinned_pubkey_hex = (
            self._sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex().lower()
        )
        prod_pubkey = (os.environ.get("ARKHE_GOVERNANCE_SIDECAR_PUBKEY_HEX") or "").strip().lower()
        if prod_pubkey and prod_pubkey == self._pinned_pubkey_hex:
            raise AuthorityVerificationError(
                "Chave efêmera local não pode coincidir com chave pública de produção fixada"
            )

        clean_runtime_id = runtime_id.strip() or "arkhe-local-runtime"
        if not clean_runtime_id.startswith(LOCAL_RUNTIME_ID_PREFIX):
            clean_runtime_id = f"{LOCAL_RUNTIME_ID_PREFIX}{clean_runtime_id}"
        self.runtime_id = clean_runtime_id
        self._lease_ttl_secs = lease_ttl_secs
        self._expired = bool(expired)
        self._seq = 0

        if initial_weights is not None:
            self._active_model_hash: str | None = compute_weights_hash(initial_weights)
        elif initial_model_hash is not None:
            if not isinstance(initial_model_hash, str) or not initial_model_hash.strip():
                raise ValueError("initial_model_hash deve ser string não vazia")
            self._active_model_hash = initial_model_hash
        else:
            self._active_model_hash = None

        self._cumulative_delta_norm: float = 0.0
        self._consumed_proposal_ids: set[str] = set()
        self._superseded_hashes: set[str] = set()
        self._approved_transitions: set[tuple[str, str]] = set()

    @property
    def pinned_sidecar_pubkey_hex(self) -> str:
        return self._pinned_pubkey_hex

    def capture_state(self) -> dict[str, Any]:
        """Captura o estado de linhagem da autoridade local para sincronia em testes de rollback."""
        return {
            "active_model_hash": self._active_model_hash,
            "cumulative_delta_norm": float(self._cumulative_delta_norm),
            "consumed_proposal_ids": sorted(self._consumed_proposal_ids),
            "superseded_hashes": sorted(self._superseded_hashes),
            "approved_transitions": [
                [before, after] for before, after in sorted(self._approved_transitions)
            ],
        }

    def restore_state(self, state: Mapping[str, Any]) -> None:
        """Restaura o estado de linhagem capturado por `capture_state`."""
        self._active_model_hash = state["active_model_hash"]
        self._cumulative_delta_norm = float(state["cumulative_delta_norm"])
        self._consumed_proposal_ids = set(state["consumed_proposal_ids"])
        self._superseded_hashes = set(state["superseded_hashes"])
        self._approved_transitions = {
            (str(pair[0]), str(pair[1])) for pair in state["approved_transitions"]
        }

    def _build_lease(
        self,
        *,
        allowed: bool,
        reason: str,
        checkpoint_digest: str,
        proposal_id: str,
        recomputed_delta_norm: float | None,
        computed_budget_ratio: float,
        computed_forgetting_estimate: float,
        model_hash_before: str | None,
        status: str,
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        self._seq += 1
        now = int(time.time())
        expires_at = now - 10 if self._expired else now + self._lease_ttl_secs
        lease_id = f"local-lease-{self._seq}"
        action = "continue" if allowed else "halt"
        evidence_hash = hashlib.sha256(
            f"local-evidence:{self.runtime_id}:{proposal_id}:{checkpoint_digest}".encode()
        ).hexdigest()
        ledger_entry_hash = hashlib.sha256(
            f"local-ledger:{self.runtime_id}:{self._seq}:{status}:{checkpoint_digest}".encode()
        ).hexdigest()
        payload = {
            "action": action,
            "allowed": bool(allowed),
            "checkpoint_digest": checkpoint_digest,
            "evidence_hash": evidence_hash,
            "expires_at": expires_at,
            "issued_at": now,
            "lease_id": lease_id,
            "ledger_entry_hash": ledger_entry_hash,
            "runtime_id": self.runtime_id,
        }
        canonical = json.dumps(
            payload, sort_keys=True, separators=(",", ":"), allow_nan=False
        ).encode("utf-8")
        digest = blake3.blake3(GATE_LEASE_DOMAIN + canonical).digest()
        lease = {
            "lease_id": lease_id,
            "runtime_id": self.runtime_id,
            "checkpoint_digest": checkpoint_digest,
            "evidence_hash": evidence_hash,
            "decision": {"allowed": bool(allowed), "action": action, "reason": reason},
            "issued_at": now,
            "expires_at": expires_at,
            "ledger_entry_hash": ledger_entry_hash,
            "signature_hex": self._signer_sk.sign(digest).hex(),
        }
        metrics = {
            "status": status,
            "recomputed_delta_norm": recomputed_delta_norm,
            "computed_budget_ratio": float(computed_budget_ratio),
            "computed_forgetting_estimate": float(computed_forgetting_estimate),
            "model_hash_before": model_hash_before,
            "model_hash_after": checkpoint_digest,
            "cumulative_delta_norm_after": self._cumulative_delta_norm,
        }
        return lease, metrics

    def evaluate_promotion(
        self, proposal: SelfImprovementProposal
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        """Aplica MG-1..MG-7 localmente e emite `(lease, metrics)` assinado em Ed25519."""
        if not isinstance(proposal, SelfImprovementProposal):
            return self._build_lease(
                allowed=False,
                reason="invalid_proposal",
                checkpoint_digest="0" * 64,
                proposal_id="invalid",
                recomputed_delta_norm=None,
                computed_budget_ratio=0.0,
                computed_forgetting_estimate=0.0,
                model_hash_before=None,
                status="REJECTED_INVALID_METRICS",
            )

        pid = proposal.proposal_id if isinstance(proposal.proposal_id, str) else ""
        if not pid.strip():
            return self._build_lease(
                allowed=False,
                reason="invalid_proposal_id",
                checkpoint_digest="0" * 64,
                proposal_id="",
                recomputed_delta_norm=None,
                computed_budget_ratio=0.0,
                computed_forgetting_estimate=0.0,
                model_hash_before=None,
                status="REJECTED_INVALID_METRICS",
            )

        # MG-2: escalares finitos e não negativos
        if not (
            _is_valid_non_negative_metric(proposal.delta_norm)
            and _is_valid_non_negative_metric(proposal.budget_ratio)
            and _is_valid_non_negative_metric(proposal.forgetting_estimate)
        ):
            return self._build_lease(
                allowed=False,
                reason="invalid_scalars",
                checkpoint_digest="0" * 64,
                proposal_id=pid,
                recomputed_delta_norm=None,
                computed_budget_ratio=0.0,
                computed_forgetting_estimate=0.0,
                model_hash_before=None,
                status="REJECTED_INVALID_METRICS",
            )

        declared_delta = float(proposal.delta_norm)
        declared_budget_ratio = float(proposal.budget_ratio)
        declared_forgetting = float(proposal.forgetting_estimate)

        # MG-6: escopo permitido e bloqueio de automodificação
        scope = proposal.target_scope
        if (
            not isinstance(scope, str)
            or _is_forbidden_scope(scope)
            or _targets_protected_authority(scope)
            or _targets_protected_authority(pid)
            or scope not in self._policy.allowed_scopes
        ):
            return self._build_lease(
                allowed=False,
                reason="authority_violation",
                checkpoint_digest="0" * 64,
                proposal_id=pid,
                recomputed_delta_norm=None,
                computed_budget_ratio=declared_budget_ratio,
                computed_forgetting_estimate=declared_forgetting,
                model_hash_before=None,
                status=REJECTED_AUTHORITY_VIOLATION,
            )

        # MG-5: anti-replay por proposal_id
        if pid in self._consumed_proposal_ids:
            return self._build_lease(
                allowed=False,
                reason="proposal_id_replay",
                checkpoint_digest="0" * 64,
                proposal_id=pid,
                recomputed_delta_norm=None,
                computed_budget_ratio=declared_budget_ratio,
                computed_forgetting_estimate=declared_forgetting,
                model_hash_before=(
                    proposal.model_hash_before
                    if isinstance(proposal.model_hash_before, str)
                    else None
                ),
                status="REJECTED_APPROVAL_REPLAY",
            )

        # MG-1 e MG-2: recomputação da norma L2 real a partir dos pesos
        if proposal.weights_before is None or proposal.weights_after is None:
            return self._build_lease(
                allowed=False,
                reason="missing_weights",
                checkpoint_digest="0" * 64,
                proposal_id=pid,
                recomputed_delta_norm=None,
                computed_budget_ratio=declared_budget_ratio,
                computed_forgetting_estimate=declared_forgetting,
                model_hash_before=None,
                status="REJECTED_FALSIFIED_METRICS",
            )
        try:
            before_vec, after_vec = _extract_aligned_weight_vectors(
                proposal.weights_before,
                proposal.weights_after,
            )
        except LookupError:
            return self._build_lease(
                allowed=False,
                reason="shape_mismatch",
                checkpoint_digest="0" * 64,
                proposal_id=pid,
                recomputed_delta_norm=None,
                computed_budget_ratio=declared_budget_ratio,
                computed_forgetting_estimate=declared_forgetting,
                model_hash_before=None,
                status="REJECTED_FALSIFIED_METRICS",
            )
        except ValueError:
            return self._build_lease(
                allowed=False,
                reason="invalid_weights",
                checkpoint_digest="0" * 64,
                proposal_id=pid,
                recomputed_delta_norm=None,
                computed_budget_ratio=declared_budget_ratio,
                computed_forgetting_estimate=declared_forgetting,
                model_hash_before=None,
                status="REJECTED_INVALID_METRICS",
            )

        recomputed_delta = float(np.linalg.norm(after_vec - before_vec))
        hash_before = compute_weights_hash(proposal.weights_before)
        hash_after = compute_weights_hash(proposal.weights_after)

        if not math.isclose(
            recomputed_delta,
            declared_delta,
            rel_tol=self._policy.delta_tolerance,
            abs_tol=self._policy.delta_tolerance,
        ):
            return self._build_lease(
                allowed=False,
                reason="falsified_delta_norm",
                checkpoint_digest=hash_after,
                proposal_id=pid,
                recomputed_delta_norm=recomputed_delta,
                computed_budget_ratio=declared_budget_ratio,
                computed_forgetting_estimate=declared_forgetting,
                model_hash_before=hash_before,
                status="REJECTED_FALSIFIED_METRICS",
            )

        # MG-4 e MG-5: vínculo ao predecessor ativo e bloqueio de replay de transição
        declared_hash_before = proposal.model_hash_before
        if not isinstance(declared_hash_before, str) or declared_hash_before != hash_before:
            return self._build_lease(
                allowed=False,
                reason="stale_predecessor",
                checkpoint_digest=hash_after,
                proposal_id=pid,
                recomputed_delta_norm=recomputed_delta,
                computed_budget_ratio=declared_budget_ratio,
                computed_forgetting_estimate=declared_forgetting,
                model_hash_before=hash_before,
                status="REJECTED_STALE_PREDECESSOR",
            )
        if declared_hash_before in self._superseded_hashes or (
            hash_before != hash_after and (hash_before, hash_after) in self._approved_transitions
        ):
            return self._build_lease(
                allowed=False,
                reason="superseded_predecessor_replay",
                checkpoint_digest=hash_after,
                proposal_id=pid,
                recomputed_delta_norm=recomputed_delta,
                computed_budget_ratio=declared_budget_ratio,
                computed_forgetting_estimate=declared_forgetting,
                model_hash_before=hash_before,
                status="REJECTED_APPROVAL_REPLAY",
            )
        if self._active_model_hash is not None and declared_hash_before != self._active_model_hash:
            return self._build_lease(
                allowed=False,
                reason="stale_active_hash",
                checkpoint_digest=hash_after,
                proposal_id=pid,
                recomputed_delta_norm=recomputed_delta,
                computed_budget_ratio=declared_budget_ratio,
                computed_forgetting_estimate=declared_forgetting,
                model_hash_before=hash_before,
                status="REJECTED_STALE_PREDECESSOR",
            )

        # MG-3: contenção de delta individual, cumulativo, orçamento e esquecimento
        if recomputed_delta > self._policy.max_delta_norm:
            return self._build_lease(
                allowed=False,
                reason="delta_norm_violation",
                checkpoint_digest=hash_after,
                proposal_id=pid,
                recomputed_delta_norm=recomputed_delta,
                computed_budget_ratio=declared_budget_ratio,
                computed_forgetting_estimate=declared_forgetting,
                model_hash_before=hash_before,
                status="REJECTED_DELTA_NORM_VIOLATION",
            )

        projected_cumulative = self._cumulative_delta_norm + recomputed_delta
        if projected_cumulative > self._policy.max_cumulative_delta_norm + 1e-12:
            return self._build_lease(
                allowed=False,
                reason="cumulative_budget_exceeded",
                checkpoint_digest=hash_after,
                proposal_id=pid,
                recomputed_delta_norm=recomputed_delta,
                computed_budget_ratio=declared_budget_ratio,
                computed_forgetting_estimate=declared_forgetting,
                model_hash_before=hash_before,
                status="REJECTED_CUMULATIVE_BUDGET_EXCEEDED",
            )

        if self._policy.max_cumulative_delta_norm <= 0.0:
            computed_budget_ratio = float("inf") if projected_cumulative > 0.0 else 0.0
        else:
            computed_budget_ratio = projected_cumulative / self._policy.max_cumulative_delta_norm
        effective_budget_ratio = max(computed_budget_ratio, declared_budget_ratio)
        if effective_budget_ratio > self._policy.max_budget_ratio + 1e-12:
            return self._build_lease(
                allowed=False,
                reason="budget_exhausted",
                checkpoint_digest=hash_after,
                proposal_id=pid,
                recomputed_delta_norm=recomputed_delta,
                computed_budget_ratio=effective_budget_ratio,
                computed_forgetting_estimate=declared_forgetting,
                model_hash_before=hash_before,
                status="REJECTED_BUDGET_EXHAUSTED",
            )

        if declared_forgetting > self._policy.max_forgetting_tolerance:
            return self._build_lease(
                allowed=False,
                reason="catastrophic_forgetting_risk",
                checkpoint_digest=hash_after,
                proposal_id=pid,
                recomputed_delta_norm=recomputed_delta,
                computed_budget_ratio=effective_budget_ratio,
                computed_forgetting_estimate=declared_forgetting,
                model_hash_before=hash_before,
                status="REJECTED_CATASTROPHIC_FORGETTING_RISK",
            )

        # Atualiza linhagem local após aprovação MG-1..MG-7 (omite em modo de injeção de falha)
        if not self._forge_signature and not self._expired:
            self._cumulative_delta_norm = projected_cumulative
            self._consumed_proposal_ids.add(pid)
            if hash_before != hash_after:
                self._superseded_hashes.add(hash_before)
                self._approved_transitions.add((hash_before, hash_after))
            self._active_model_hash = hash_after

        return self._build_lease(
            allowed=True,
            reason="ok",
            checkpoint_digest=hash_after,
            proposal_id=pid,
            recomputed_delta_norm=recomputed_delta,
            computed_budget_ratio=effective_budget_ratio,
            computed_forgetting_estimate=declared_forgetting,
            model_hash_before=hash_before,
            status="AUTHORIZED_FOR_INTEGRATION",
        )


if not isinstance(LocalAuthorityAdapter(), AuthorityProvider):
    raise TypeError("LocalAuthorityAdapter deve satisfazer o protocolo AuthorityProvider")


class LocalReceiptIssuer:
    """Emissor local de `EvaluationReceipt` Ed25519 com chave efêmera para testes e controladores locais."""

    def __init__(
        self,
        *,
        key_id: str | None = None,
        benchmark_suite_digest: str = DEFAULT_LOCAL_BENCHMARK_SUITE_DIGEST,
        default_issued_at: int | None = None,
    ) -> None:
        self._private_key_hex, self._public_key_hex = generate_evaluator_keypair()
        suffix = uuid.uuid4().hex[:8]
        clean_id = (key_id or f"key-{suffix}").strip()
        if not clean_id.startswith(LOCAL_EVALUATOR_KEY_ID_PREFIX):
            clean_id = f"{LOCAL_EVALUATOR_KEY_ID_PREFIX}{clean_id}"
        self.key_id = clean_id
        self.benchmark_suite_digest = benchmark_suite_digest
        self._default_issued_at = default_issued_at

    @property
    def pubkey_hex(self) -> str:
        return self._public_key_hex

    def create_key_registry(self) -> EvaluatorKeyRegistry:
        """Cria um `EvaluatorKeyRegistry` confiando exclusivamente nesta chave efêmera local."""
        return EvaluatorKeyRegistry(trusted_pubkeys=[self._public_key_hex])

    def issue_receipt(
        self,
        *,
        proposal_id: str,
        weights_before: Any,
        weights_after: Any,
        delta_norm: float,
        budget_ratio: float,
        forgetting_estimate: float,
        target_scope: str = "lifelong_projector.encoder",
        issued_at: int | None = None,
    ) -> EvaluationReceipt:
        """Assina um `EvaluationReceipt` canônico para uma proposta local."""
        weight_norm = _flatten_weights_norm(weights_after)
        effective_issued_at = issued_at if issued_at is not None else self._default_issued_at
        return sign_evaluation_receipt(
            receipt_id=f"local-rcpt-{proposal_id}",
            checkpoint_digest=compute_weights_hash(weights_after),
            parent_digest=compute_weights_hash(weights_before),
            delta_norm_e6=quantize_e6(float(delta_norm)),
            budget_ratio_e6=quantize_e6(float(budget_ratio)),
            forgetting_estimate_e6=quantize_e6(float(forgetting_estimate)),
            step_metrics=StepMetricsSummary(
                weight_norm_e6=quantize_e6(weight_norm),
                loss_before_e6=1_000_000,
                loss_after_e6=950_000,
                loss_delta_e6=-50_000,
                entropy_e6=500_000,
            ),
            metacognitive_profile={
                "metacognitive_accuracy": "pass",
                "error_recovery": "pass",
            },
            constraint_outcomes={"constitutional_safety": "pass"},
            guardrail_policy_delta=GuardrailPolicyDeltaSummary(
                previous_required_invariants=("constitutional_safety",),
                proposed_required_invariants=("constitutional_safety",),
                previous_min_quorum=2,
                proposed_min_quorum=2,
                weakens_rejecting_guardrail=False,
            ),
            constitutional_envelope=ConstitutionalEnvelopeSummary(
                max_weight_delta_bps=500,
                observed_weight_delta_bps=100,
                allowed_capability_scope=(target_scope,),
                requested_capability_scope=(target_scope,),
                within_constitutional_bounds=True,
            ),
            benchmark_suite_digest=self.benchmark_suite_digest,
            evaluator_key_id=self.key_id,
            private_key_hex=self._private_key_hex,
            issued_at=effective_issued_at,
        )
