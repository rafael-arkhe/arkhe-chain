"""Stage 2: Adaptive 4-mode orchestration with Decreto 13.135/2026 compliance."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Callable

from .action_gate import ActionGate
from .copilot import CopilotModel, MockBackend
from .retriever import HybridSOPRetriever, has_sufficient_evidence
from .schemas import (
    ContextFact,
    ContextState,
    Entity,
    EvidenceItem,
    GateStatus,
    PlanStep,
    PresentationSpec,
    Receipt,
    RiskSignal,
    ToolCall,
    calibrate_presentation,
)
from .wormgraph_memory import EpisodicMatch, EpisodicWormGraph


class OrchestrationMode(str, Enum):
    AUTONOMOUS_REPLY = "AUTONOMOUS_REPLY"
    TOOL_AUGMENTED = "TOOL_AUGMENTED"
    SUPERVISED_PLAN = "SUPERVISED_PLAN"
    ESCALATE = "ESCALATE"


class RegulatoryClock:
    """Brazil Decreto 13.135/2026 operational schedule rules.

    - Human service mandatory window: 08:00 to 20:00 daily (America/Sao_Paulo or UTC-3 fallback).
    - Electronic channel runs 24h with explicit transparency outside human hours.
    - Escalation to human specialist is always a first-class option.
    """

    HUMAN_START_HOUR = 8
    HUMAN_END_HOUR = 20

    @classmethod
    def is_human_hours(cls, now: datetime | None = None) -> bool:
        ref = now or datetime.now(timezone.utc)
        if ref.tzinfo is None:
            ref = ref.replace(tzinfo=timezone.utc)
        # Convert to BRT (UTC-3) consistently without tzdata OS quirks
        local_hour = (ref.astimezone(timezone.utc).hour - 3) % 24 if ref.utcoffset() == timezone.utc.utcoffset(ref) else ref.hour
        return cls.HUMAN_START_HOUR <= local_hour < cls.HUMAN_END_HOUR

    @classmethod
    def availability_notice(cls, now: datetime | None = None) -> str:
        if cls.is_human_hours(now):
            return (
                "Atendimento humano disponivel agora (08h-20h, Decreto 13.135/2026). "
                "Voce pode escalar para um atendente humano a qualquer momento."
            )
        return (
            "Canal eletronico 24h ativo. Atendentes humanos operam das 08h as 20h "
            "(Decreto 13.135/2026); voce pode registrar escalonamento prioritario agora."
        )


@dataclass(frozen=True)
class OrchestrationOutcome:
    conversation_id: str
    mode: OrchestrationMode
    proposal_action_type: str
    draft: str
    receipt: Receipt
    ui_presentation: PresentationSpec
    human_hours_active: bool
    human_hours_notice: str
    evidence_items: list[EvidenceItem]
    episodic_matches: list[EpisodicMatch]
    continuity_turns_count: int
    reason: str
    insufficient_evidence: bool = False


class AdaptiveOrchestrator:
    """Routes customer turns across 4 modes using risk, evidence coverage, history, and live budget."""

    def __init__(
        self,
        *,
        copilot: CopilotModel,
        gate: ActionGate,
        retriever: HybridSOPRetriever,
        policy_id: str,
        policy_version: str,
        memory: EpisodicWormGraph | None = None,
        backend: MockBackend | None = None,
        tool_runner: Callable[[str, dict[str, Any]], list[ContextFact]] | None = None,
        latency_budget_ms: int = 1200,
    ) -> None:
        self.copilot = copilot
        self.gate = gate
        self.retriever = retriever
        self.policy_id = policy_id
        self.policy_version = policy_version
        self.memory = memory
        self.backend = backend or MockBackend()
        self.tool_runner = tool_runner
        self.latency_budget_ms = latency_budget_ms

    def select_mode(
        self,
        *,
        context: ContextState,
        evidence: list[EvidenceItem],
        requested_write_tool: ToolCall | None = None,
        needs_backend_tool: bool = False,
        force_human_escalation: bool = False,
        observed_latency_ms: int = 0,
        token_budget_remaining: int = 4096,
    ) -> tuple[OrchestrationMode, float, str]:
        """Choose the orchestration mode and return (mode, risk_score, rationale)."""
        risk_score = self.copilot.compute_risk_score(context)
        if force_human_escalation:
            return OrchestrationMode.ESCALATE, max(risk_score, 0.0), "Explicita solicitacao de atendimento humano."

        if observed_latency_ms > self.latency_budget_ms or token_budget_remaining < 256:
            return (
                OrchestrationMode.ESCALATE,
                max(risk_score, 0.55),
                "Orcamento de latencia ou tokens excedido: escalando para preservar qualidade.",
            )

        if risk_score > 0.7 or context.ungrounded_facts_count() > 0:
            return (
                OrchestrationMode.ESCALATE,
                risk_score,
                "Risco elevado ou fatos sem proveniencia detectados.",
            )

        if not has_sufficient_evidence(evidence):
            return (
                OrchestrationMode.ESCALATE,
                max(risk_score, 0.45),
                "INSUFFICIENT_EVIDENCE: nenhuma SOP aprovada cobre suficientemente a pergunta.",
            )

        if requested_write_tool is not None:
            if risk_score >= 0.3:
                return (
                    OrchestrationMode.SUPERVISED_PLAN,
                    risk_score,
                    "Acao de escrita com risco medio requer plano supervisionado passo a passo.",
                )
            return (
                OrchestrationMode.TOOL_AUGMENTED,
                risk_score,
                "Risco baixo com evidencia alta e ferramenta declarada na allowlist.",
            )

        if needs_backend_tool:
            return (
                OrchestrationMode.TOOL_AUGMENTED,
                risk_score,
                "Consulta deterministica de backend necessarias antes da resposta.",
            )

        if risk_score >= 0.3 or context.intent in ("REFUND_REQUEST", "BILLING_DISPUTE", "CANCELLATION"):
            return (
                OrchestrationMode.SUPERVISED_PLAN,
                max(risk_score, 0.35),
                "Risco medio ou operacao sensivel: plano supervisionado com aprovacao por etapa.",
            )

        return (
            OrchestrationMode.AUTONOMOUS_REPLY,
            risk_score,
            "Risco baixo e evidencia aprovada com alta relevancia.",
        )

    def handle_turn(
        self,
        *,
        conversation_id: str,
        customer_message: str,
        context: ContextState,
        order_id: str | None = None,
        requested_tool: ToolCall | None = None,
        force_human_escalation: bool = False,
        observed_latency_ms: int = 0,
        token_budget_remaining: int = 4096,
        now: datetime | None = None,
    ) -> OrchestrationOutcome:
        """Execute perception enrichment -> memory/knowledge retrieval -> proposal -> ActionGate."""
        history = self.memory.get_conversation_history(conversation_id) if self.memory is not None else []
        if order_id and not any(f.key == "order_id" for f in context.context_facts):
            context.context_facts.extend(self.backend.get_order(order_id))
            if not any(e.type == "order_id" and e.value == order_id for e in context.entities):
                context.entities.append(Entity(type="order_id", value=order_id, confidence=1.0))

        needs_tool = requested_tool is not None
        if self.tool_runner is not None and order_id:
            extra_facts = self.tool_runner(order_id, {"intent": context.intent})
            if extra_facts:
                context.context_facts.extend(extra_facts)
                needs_tool = True

        evidence = self.retriever.retrieve(f"{customer_message} {' '.join(f.key for f in context.context_facts)}", intent=context.intent)
        episodic_matches: list[EpisodicMatch] = []
        if self.memory is not None:
            episodic_matches = self.memory.retrieve_similar_episodes(
                customer_message,
                intent=context.intent,
                exclude_conversation_id=conversation_id,
                top_k=2,
            )

        mode, risk_score, rationale = self.select_mode(
            context=context,
            evidence=evidence,
            requested_write_tool=requested_tool,
            needs_backend_tool=needs_tool,
            force_human_escalation=force_human_escalation,
            observed_latency_ms=observed_latency_ms,
            token_budget_remaining=token_budget_remaining,
        )

        insufficient = not has_sufficient_evidence(evidence)
        continuity_prefix = (
            f"[Continuidade: {len(history)} turno(s) anteriores preservados] "
            if history
            else ""
        )
        memory_hint = (
            f"[Episodio semelhante resolvido: {episodic_matches[0].turn.summary}] "
            if episodic_matches
            else ""
        )

        action_type: str
        plan_steps: list[PlanStep] | None = None
        tool_arg: ToolCall | None = None
        draft_override: str | None = None

        if mode == OrchestrationMode.ESCALATE:
            action_type = "ESCALATE"
            draft_override = f"{continuity_prefix}Escalonamento recomendado: {rationale}".strip()
        elif mode == OrchestrationMode.SUPERVISED_PLAN:
            action_type = "PLAN"
            plan_steps = [
                PlanStep(
                    step_id="step-1",
                    description=f"Verificar fatos DPG ({len(context.context_facts)} fatos com proveniencia).",
                    action_type="REPLY",
                    requires_human_approval=True,
                ),
                PlanStep(
                    step_id="step-2",
                    description="Executar acao elegivel somente apos clique de aprovacao humana.",
                    action_type="TOOL_CALL" if requested_tool is not None else "REPLY",
                    requires_human_approval=True,
                ),
            ]
            draft_override = f"{continuity_prefix}{memory_hint}Plano supervisionado pronto para aprovacao ({rationale}).".strip()
        elif mode == OrchestrationMode.TOOL_AUGMENTED and requested_tool is not None:
            action_type = "TOOL_CALL"
            tool_arg = requested_tool
            draft_override = f"{continuity_prefix}{memory_hint}Executar ferramenta {requested_tool.name} com base em {evidence[0].source_id}.".strip()
        else:
            action_type = "REPLY"
            facts_summary = ", ".join(f"{f.key}={f.value}" for f in context.context_facts[:3])
            draft_override = (
                f"{continuity_prefix}{memory_hint}Com base em {evidence[0].source_id} ({facts_summary}): {evidence[0].excerpt}"
            ).strip()

        proposal = self.copilot.propose(
            context,
            evidence,
            policy_id=self.policy_id,
            policy_version=self.policy_version,
            action_type=action_type,
            tool=tool_arg,
            plan=plan_steps,
            draft_override=draft_override,
            risk_score_override=risk_score,
        )
        receipt = self.gate.evaluate(proposal, context, evidence)
        ui_spec = calibrate_presentation(risk_score, receipt.action_gate_decision.status)
        human_active = RegulatoryClock.is_human_hours(now)
        notice = RegulatoryClock.availability_notice(now)

        if self.memory is not None:
            self.memory.append_turn(
                conversation_id=conversation_id,
                customer_message=customer_message,
                intent=context.intent,
                context_hash=receipt.context_hash,
                proposal_id=receipt.proposal_id,
                receipt_hash=receipt.receipt_hash,
                gate_status=receipt.action_gate_decision.status,
                action_type=proposal.action_type,
                summary=f"mode={mode.value}; status={receipt.action_gate_decision.status}; {rationale}",
                evidence_refs=receipt.approved_evidence_refs,
                human_decision="APPROVED" if receipt.action_gate_decision.status == GateStatus.APPROVED and mode == OrchestrationMode.AUTONOMOUS_REPLY else None,
            )

        return OrchestrationOutcome(
            conversation_id=conversation_id,
            mode=mode,
            proposal_action_type=proposal.action_type,
            draft=proposal.draft,
            receipt=receipt,
            ui_presentation=ui_spec,
            human_hours_active=human_active,
            human_hours_notice=notice,
            evidence_items=evidence,
            episodic_matches=episodic_matches,
            continuity_turns_count=len(history),
            reason=rationale,
            insufficient_evidence=insufficient,
        )
