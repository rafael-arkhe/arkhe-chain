"""Stage 0 mock backend, SOP retriever, and signed CopilotModel."""

from __future__ import annotations

import uuid

from .crypto import PROPOSAL_DOMAIN, KeyPair, canonical_json_bytes, sign_bytes, utc_now_iso
from .schemas import ContextFact, ContextState, EvidenceItem, PlanStep, Proposal, ToolCall


class MockBackend:
    """Deterministic backend enrichment (DPG) producing provenance-tagged ContextFacts."""

    def get_order(self, order_id: str, *, omit_source: bool = False) -> list[ContextFact]:
        now = utc_now_iso()
        source = "" if omit_source else "oms-core"
        return [
            ContextFact(
                key="order_status",
                value="DELAYED",
                source=source,
                timestamp=now,
                source_version="oms-v2.4",
            ),
            ContextFact(
                key="delay_days",
                value=4,
                source=source,
                timestamp=now,
                source_version="oms-v2.4",
            ),
            ContextFact(
                key="is_promise_breached",
                value=True,
                source=source,
                timestamp=now,
                source_version="oms-v2.4",
            ),
            ContextFact(
                key="eligible_for_cancellation",
                value=True,
                source=source,
                timestamp=now,
                source_version="oms-v2.4",
            ),
            ContextFact(
                key="order_id",
                value=order_id,
                source=source,
                timestamp=now,
                source_version="oms-v2.4",
            ),
        ]


class MockSOPRetriever:
    """Mock hybrid retriever returning versioned SOP EvidenceItems."""

    def retrieve(
        self,
        intent: str,
        *,
        include_approved: bool = True,
        source_version: str = "2026.1",
    ) -> list[EvidenceItem]:
        if not include_approved:
            return []
        if intent == "DELIVERY_DELAY":
            return [
                EvidenceItem(
                    content="Pedidos com is_promise_breached=true e delay_days >= 3 sao elegiveis para cancelamento ou reenvio prioritario.",
                    source_id="sop-atendimento-atraso",
                    source_version=source_version,
                    retrieval_channel="HYBRID",
                    relevance_score=0.94,
                    excerpt="Elegivel para cancelamento ou reenvio prioritario quando atraso >= 3 dias.",
                )
            ]
        return [
            EvidenceItem(
                content="Procedimento padrao de atendimento N1 com revisao humana obrigatoria.",
                source_id="sop-geral-n1",
                source_version=source_version,
                retrieval_channel="BM25",
                relevance_score=0.82,
                excerpt="Seguir fluxo padrao N1 com evidencia obrigatoria.",
            )
        ]


class CopilotModel:
    """Mock N1 copilot that proposes (never executes) and cryptographically signs Proposals."""

    def __init__(self, name: str, version: str, keypair: KeyPair) -> None:
        self.name = name
        self.version = version
        self._keypair = keypair

    @property
    def public_key_hex(self) -> str:
        return self._keypair.public_key_hex

    @property
    def signature_scheme(self) -> str:
        return self._keypair.scheme

    @staticmethod
    def compute_risk_score(context: ContextState) -> float:
        if not context.risk_signals:
            return 0.12
        severity_weights = {"LOW": 0.2, "MEDIUM": 0.5, "HIGH": 0.85}
        return max(severity_weights.get(sig.severity, 0.5) for sig in context.risk_signals)

    def propose(
        self,
        context: ContextState,
        evidence: list[EvidenceItem],
        *,
        policy_id: str,
        policy_version: str,
        action_type: str | None = None,
        tool: ToolCall | None = None,
        plan: list[PlanStep] | None = None,
        draft_override: str | None = None,
        evidence_refs_override: list[str] | None = None,
        risk_score_override: float | None = None,
        inference_proof: dict[str, Any] | None = None,
    ) -> Proposal:
        risk_score = (
            risk_score_override
            if risk_score_override is not None
            else self.compute_risk_score(context)
        )
        evidence_refs = (
            list(evidence_refs_override)
            if evidence_refs_override is not None
            else [item.source_id for item in evidence]
        )

        chosen_action = action_type
        if chosen_action is None:
            if tool is not None:
                chosen_action = "TOOL_CALL"
            elif plan is not None:
                chosen_action = "PLAN"
            elif risk_score > 0.7 or not evidence_refs:
                chosen_action = "ESCALATE"
            elif risk_score >= 0.3:
                chosen_action = "PLAN"
            else:
                chosen_action = "REPLY"

        if draft_override is not None:
            draft = draft_override
        elif chosen_action == "ESCALATE":
            draft = "Recomendacao de escalonamento para especialista humano devido ao risco ou falta de evidencia."
        else:
            facts_summary = ", ".join(f"{f.key}={f.value}" for f in context.context_facts[:3])
            draft = f"Proposta de resposta baseada em [{facts_summary}]."

        chosen_plan = list(plan) if plan is not None else []
        if chosen_action == "PLAN" and not chosen_plan:
            chosen_plan = [
                PlanStep(
                    step_id="step-1",
                    description="Confirmar elegibilidade e apresentar opcoes ao cliente.",
                    action_type="REPLY",
                    requires_human_approval=True,
                )
            ]

        proposal = Proposal(
            proposal_id=str(uuid.uuid4()),
            action_type=chosen_action,
            draft=draft,
            tool=tool,
            plan=chosen_plan,
            evidence_refs=evidence_refs,
            risk_score=risk_score,
            policy_id=policy_id,
            policy_version=policy_version,
            model_name=self.name,
            model_version=self.version,
            context_hash=context.context_hash(),
            signature_scheme=self._keypair.scheme,
            inference_proof=inference_proof,
        )
        proposal.signature = sign_bytes(
            self._keypair,
            PROPOSAL_DOMAIN + canonical_json_bytes(proposal.signing_payload()),
        )
        return proposal
