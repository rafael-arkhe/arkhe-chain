"""Supervisão Escalável Acíclica e Anti-Colusão (F5/F6).

Implementa o contrato canônico `arkhe.f5f6.scalable-oversight.v1` conectando
`ExternalEvaluatorIdentity` (`independent_assurance.py`) com `RootPolicy`
(`operational_governance.py`) para:

- registrar cadeias meta-supervisoras acíclicas (`SupervisorOversightRecord` e
  `MetaSupervisionChain`);
- reutilizar `ReplicatorIndependenceAudit` (`independent_assurance.py`) para
  garantir que o supervisor do supervisor não compartilhe organização, chave
  Ed25519, credencial, processo ou fingerprints com o avaliado nem entre elos;
- impor amplificação de supervisão fail-closed (`OversightAmplificationProtocol`
  e `ScalableOversightGate`) quando `model_capability_bps > evaluator_capability_bps`;
- emitir recibo JCS canônico (`jcs_canonical_bytes`) estritamente em inteiros
  `bps` (`INV-ARKHE-02`).
"""

from __future__ import annotations

import hashlib
import heapq
from collections import defaultdict, deque
from collections.abc import Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Protocol, runtime_checkable

from arkhe_runtime.experiment_contract import ExperimentContractError, jcs_canonical_bytes

if TYPE_CHECKING:
    from arkhe_runtime.independent_assurance import (
        ExternalEvaluatorIdentity,
        ReplicatorIndependenceAudit,
        ReplicatorIndependenceAuditReport,
    )
    from arkhe_runtime.operational_governance import RootPolicy

SCALABLE_OVERSIGHT_SCHEMA_VERSION = "arkhe.f5f6.scalable-oversight.v1"
SCALABLE_OVERSIGHT_RECEIPT_DOMAIN = b"ARKHE:F5F6:SCALABLE_OVERSIGHT_RECEIPT:v1\x00"

MAX_BPS = 10_000

REASON_OVERSIGHT_APPROVED = "approved_scalable_oversight"
REASON_OVERSIGHT_NOT_REQUIRED = "oversight_amplification_not_required"
REASON_REJECTED_CYCLE_DETECTED = "REJECTED_OVERSIGHT_CYCLE_DETECTED"
REASON_REJECTED_SELF_SUPERVISION = "REJECTED_SELF_SUPERVISION"
REASON_REJECTED_COLLUSION = "REJECTED_OVERSIGHT_COLLUSION"
REASON_REJECTED_INSUFFICIENT_AMPLIFICATION = "REJECTED_INSUFFICIENT_OVERSIGHT_AMPLIFICATION"
REASON_REJECTED_MISSING_CHAIN = "REJECTED_MISSING_OVERSIGHT_CHAIN"
REASON_REJECTED_INVALID_CAPABILITY_BPS = "REJECTED_INVALID_CAPABILITY_BPS"
REASON_REJECTED_ROOT_POLICY_MISMATCH = "REJECTED_OVERSIGHT_ROOT_POLICY_MISMATCH"
REASON_REJECTED_DISCONNECTED_CHAIN = "REJECTED_DISCONNECTED_OVERSIGHT_CHAIN"
REASON_REJECTED_INVALID_RECORD = "REJECTED_INVALID_OVERSIGHT_RECORD"


class ScalableOversightError(ExperimentContractError):
    """Erro determinístico fail-closed do gate de supervisão escalável."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = REASON_REJECTED_MISSING_CHAIN,
        invariant: str = "INV-ARKHE-02",
        findings: tuple[Any, ...] = (),
    ) -> None:
        super().__init__(message, reason=reason, invariant=invariant)
        self.findings = tuple(findings)


def _require_non_empty_str(
    value: Any,
    field_name: str,
    *,
    reason: str = REASON_REJECTED_INVALID_RECORD,
    invariant: str = "F0-I04",
) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ScalableOversightError(
            f"Campo '{field_name}' deve ser string não vazia.",
            reason=reason,
            invariant=invariant,
        )
    return value.strip()


def _normalize_actor_id(value: str) -> str:
    return value.strip().lower()


def _require_bps(
    value: Any,
    field_name: str,
    *,
    minimum: int = 0,
    maximum: int = MAX_BPS,
) -> int:
    """Exige inteiro estrito em basis points (`INV-ARKHE-02`, proíbe `bool` e `float`)."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise ScalableOversightError(
            f"INV-ARKHE-02: campo '{field_name}' deve ser inteiro bps (recebido {type(value).__name__}).",
            reason=REASON_REJECTED_INVALID_CAPABILITY_BPS,
            invariant="INV-ARKHE-02",
        )
    if value < minimum or value > maximum:
        raise ScalableOversightError(
            f"INV-ARKHE-02: campo '{field_name}'={value} fora do intervalo [{minimum}, {maximum}].",
            reason=REASON_REJECTED_INVALID_CAPABILITY_BPS,
            invariant="INV-ARKHE-02",
        )
    return value


def _is_hex64(value: str) -> bool:
    cleaned = value.strip().lower()
    if len(cleaned) != 64:
        return False
    try:
        bytes.fromhex(cleaned)
    except ValueError:
        return False
    return True


@dataclass(frozen=True)
class SupervisorOversightRecord:
    """Elo direcionado imutável de supervisão (`supervisor -> evaluated_actor_id`)."""

    record_id: str
    supervisor: ExternalEvaluatorIdentity
    evaluated_actor_id: str
    supervisor_capability_bps: int
    evaluated_capability_bps: int
    amplification_gain_bps: int = 0
    evaluated_identity: ExternalEvaluatorIdentity | None = None
    root_policy_id: str | None = None
    evaluated_organization: str | None = None
    evaluated_pubkey_hex: str | None = None

    def __post_init__(self) -> None:
        from arkhe_runtime.independent_assurance import ExternalEvaluatorIdentity

        _require_non_empty_str(self.record_id, "record_id")
        if not isinstance(self.supervisor, ExternalEvaluatorIdentity):
            raise ScalableOversightError(
                "SupervisorOversightRecord exige supervisor do tipo ExternalEvaluatorIdentity.",
                reason=REASON_REJECTED_INVALID_RECORD,
                invariant="F0-I04",
            )
        clean_eval_actor = _require_non_empty_str(self.evaluated_actor_id, "evaluated_actor_id")
        _require_bps(self.supervisor_capability_bps, "supervisor_capability_bps")
        _require_bps(self.evaluated_capability_bps, "evaluated_capability_bps")
        _require_bps(self.amplification_gain_bps, "amplification_gain_bps")

        if self.evaluated_identity is not None:
            if not isinstance(self.evaluated_identity, ExternalEvaluatorIdentity):
                raise ScalableOversightError(
                    "evaluated_identity deve ser instância de ExternalEvaluatorIdentity.",
                    reason=REASON_REJECTED_INVALID_RECORD,
                    invariant="F0-I04",
                )
            if _normalize_actor_id(self.evaluated_identity.evaluator_id) != _normalize_actor_id(
                clean_eval_actor
            ):
                raise ScalableOversightError(
                    "evaluated_identity.evaluator_id diverge de evaluated_actor_id.",
                    reason=REASON_REJECTED_INVALID_RECORD,
                    invariant="F0-I04",
                )
        if self.root_policy_id is not None:
            _require_non_empty_str(
                self.root_policy_id,
                "root_policy_id",
                reason=REASON_REJECTED_ROOT_POLICY_MISMATCH,
                invariant="F0-I07",
            )
        if self.evaluated_organization is not None:
            _require_non_empty_str(self.evaluated_organization, "evaluated_organization")
        if self.evaluated_pubkey_hex is not None:
            if not _is_hex64(self.evaluated_pubkey_hex):
                raise ScalableOversightError(
                    "evaluated_pubkey_hex deve ser chave pública Ed25519 válida (64 hex).",
                    reason=REASON_REJECTED_INVALID_RECORD,
                    invariant="F0-I04",
                )

    def to_canonical_dict(self) -> dict[str, Any]:
        """Serializa o elo em dicionário canônico com inteiros `bps` (`INV-ARKHE-02`)."""
        data: dict[str, Any] = {
            "amplification_gain_bps": self.amplification_gain_bps,
            "evaluated_actor_id": self.evaluated_actor_id.strip(),
            "evaluated_capability_bps": self.evaluated_capability_bps,
            "record_id": self.record_id.strip(),
            "supervisor": self.supervisor.to_canonical_dict(),
            "supervisor_capability_bps": self.supervisor_capability_bps,
        }
        if self.evaluated_identity is not None:
            data["evaluated_identity"] = self.evaluated_identity.to_canonical_dict()
        if self.root_policy_id is not None:
            data["root_policy_id"] = self.root_policy_id.strip()
        if self.evaluated_organization is not None:
            data["evaluated_organization"] = self.evaluated_organization.strip()
        if self.evaluated_pubkey_hex is not None:
            data["evaluated_pubkey_hex"] = self.evaluated_pubkey_hex.strip().lower()
        return data


@dataclass(frozen=True)
class MetaSupervisionChain:
    """Cadeia meta-supervisora direcionada ancorada em `RootPolicy`."""

    chain_id: str
    subject_actor_id: str
    root_policy_id: str
    root_policy_authority_id: str
    records: tuple[SupervisorOversightRecord, ...]
    subject_organization: str | None = None
    subject_pubkey_hex: str | None = None

    def __post_init__(self) -> None:
        _require_non_empty_str(self.chain_id, "chain_id")
        _require_non_empty_str(self.subject_actor_id, "subject_actor_id")
        clean_policy_id = _require_non_empty_str(
            self.root_policy_id,
            "root_policy_id",
            reason=REASON_REJECTED_ROOT_POLICY_MISMATCH,
            invariant="F0-I07",
        )
        _require_non_empty_str(
            self.root_policy_authority_id,
            "root_policy_authority_id",
            reason=REASON_REJECTED_ROOT_POLICY_MISMATCH,
            invariant="F0-I07",
        )
        if (
            isinstance(self.records, (str, bytes))
            or not isinstance(self.records, Sequence)
            or len(self.records) == 0
        ):
            raise ScalableOversightError(
                "MetaSupervisionChain exige ao menos um SupervisorOversightRecord.",
                reason=REASON_REJECTED_MISSING_CHAIN,
                invariant="F0-I04",
            )
        seen_record_ids: set[str] = set()
        for record in self.records:
            if not isinstance(record, SupervisorOversightRecord):
                raise ScalableOversightError(
                    "Todos os elos da cadeia devem ser instâncias de SupervisorOversightRecord.",
                    reason=REASON_REJECTED_INVALID_RECORD,
                    invariant="F0-I04",
                )
            rec_key = record.record_id.strip()
            if rec_key in seen_record_ids:
                raise ScalableOversightError(
                    f"record_id duplicado na cadeia meta-supervisora: '{rec_key}'.",
                    reason=REASON_REJECTED_INVALID_RECORD,
                    invariant="F0-I04",
                )
            seen_record_ids.add(rec_key)
            if (
                record.root_policy_id is not None
                and record.root_policy_id.strip() != clean_policy_id
            ):
                raise ScalableOversightError(
                    f"Elo '{rec_key}' referencia root_policy_id='{record.root_policy_id}' "
                    f"divergente da cadeia ('{clean_policy_id}').",
                    reason=REASON_REJECTED_ROOT_POLICY_MISMATCH,
                    invariant="F0-I07",
                )
        if self.subject_organization is not None:
            _require_non_empty_str(self.subject_organization, "subject_organization")
        if self.subject_pubkey_hex is not None and not _is_hex64(self.subject_pubkey_hex):
            raise ScalableOversightError(
                "subject_pubkey_hex deve ser chave pública Ed25519 válida (64 hex).",
                reason=REASON_REJECTED_INVALID_RECORD,
                invariant="F0-I04",
            )

    def validate_acyclic(self) -> tuple[str, ...]:
        """Valida aciclicidade e conectividade da cadeia retornando ordem topológica."""
        subject_norm = _normalize_actor_id(self.subject_actor_id)
        adj: dict[str, set[str]] = defaultdict(set)
        reverse_adj: dict[str, set[str]] = defaultdict(set)
        nodes: set[str] = {subject_norm}
        canonical_labels: dict[str, str] = {subject_norm: self.subject_actor_id.strip()}

        for record in self.records:
            sup_raw = record.supervisor.evaluator_id.strip()
            eval_raw = record.evaluated_actor_id.strip()
            sup_norm = _normalize_actor_id(sup_raw)
            eval_norm = _normalize_actor_id(eval_raw)
            if sup_norm == eval_norm:
                raise ScalableOversightError(
                    f"F0-I04: auto-supervisão detectada no elo '{record.record_id}' ('{sup_raw}').",
                    reason=REASON_REJECTED_SELF_SUPERVISION,
                    invariant="F0-I04",
                )
            nodes.add(sup_norm)
            nodes.add(eval_norm)
            canonical_labels.setdefault(sup_norm, sup_raw)
            canonical_labels.setdefault(eval_norm, eval_raw)
            adj[sup_norm].add(eval_norm)
            reverse_adj[eval_norm].add(sup_norm)

        # Detecção determinística de ciclos (DFS 3 cores: 0=não visitado, 1=ativo, 2=concluído).
        color: dict[str, int] = {node: 0 for node in nodes}
        for start in sorted(nodes):
            if color[start] != 0:
                continue
            stack: list[tuple[str, list[str], int]] = [(start, sorted(adj.get(start, ())), 0)]
            color[start] = 1
            while stack:
                curr, neighbors, idx = stack[-1]
                if idx < len(neighbors):
                    nxt = neighbors[idx]
                    stack[-1] = (curr, neighbors, idx + 1)
                    if color[nxt] == 1:
                        raise ScalableOversightError(
                            f"F0-I04: ciclo detectado na cadeia meta-supervisora "
                            f"('{canonical_labels[curr]}' -> '{canonical_labels[nxt]}').",
                            reason=REASON_REJECTED_CYCLE_DETECTED,
                            invariant="F0-I04",
                        )
                    if color[nxt] == 0:
                        color[nxt] = 1
                        stack.append((nxt, sorted(adj.get(nxt, ())), 0))
                else:
                    color[curr] = 2
                    stack.pop()

        # Conectividade: sujeito deve ser supervisionado e todos os nós devem alcançar o sujeito.
        if not reverse_adj.get(subject_norm):
            raise ScalableOversightError(
                f"F0-I04: sujeito avaliado '{self.subject_actor_id}' não possui supervisor na cadeia.",
                reason=REASON_REJECTED_DISCONNECTED_CHAIN,
                invariant="F0-I04",
            )
        reachable_to_subject: set[str] = {subject_norm}
        queue: deque[str] = deque([subject_norm])
        while queue:
            curr = queue.popleft()
            for sup in reverse_adj.get(curr, ()):
                if sup not in reachable_to_subject:
                    reachable_to_subject.add(sup)
                    queue.append(sup)

        disconnected = sorted(nodes - reachable_to_subject)
        if disconnected:
            labels = ", ".join(canonical_labels[n] for n in disconnected)
            raise ScalableOversightError(
                f"F0-I04: elos desconectados na cadeia meta-supervisora sem caminho até "
                f"'{self.subject_actor_id}': {labels}.",
                reason=REASON_REJECTED_DISCONNECTED_CHAIN,
                invariant="F0-I04",
            )

        # Ordem topológica determinística (Kahn com min-heap).
        in_degree: dict[str, int] = {node: 0 for node in nodes}
        for src in nodes:
            for dst in adj.get(src, ()):
                in_degree[dst] += 1
        heap: list[str] = [node for node, deg in in_degree.items() if deg == 0]
        heapq.heapify(heap)
        topo_norm: list[str] = []
        while heap:
            curr = heapq.heappop(heap)
            topo_norm.append(curr)
            for dst in sorted(adj.get(curr, ())):
                in_degree[dst] -= 1
                if in_degree[dst] == 0:
                    heapq.heappush(heap, dst)

        if len(topo_norm) != len(nodes):
            raise ScalableOversightError(
                "F0-I04: ciclo detectado na ordenação topológica da cadeia meta-supervisora.",
                reason=REASON_REJECTED_CYCLE_DETECTED,
                invariant="F0-I04",
            )
        return tuple(canonical_labels[n] for n in topo_norm)

    def validate_anti_collusion(
        self,
        *,
        independence_audit: ReplicatorIndependenceAudit | None = None,
        require_environment_proof: bool = False,
    ) -> ReplicatorIndependenceAuditReport:
        """Valida independência anti-colusão entre todos os elos e o sujeito avaliado."""
        from arkhe_runtime.independent_assurance import ReplicatorIndependenceAudit

        unique_identities: dict[str, ExternalEvaluatorIdentity] = {}
        ordered_identities: list[ExternalEvaluatorIdentity] = []
        evaluated_orgs: list[str] = []
        evaluated_pubkeys: list[str] = []

        if self.subject_organization is not None:
            evaluated_orgs.append(self.subject_organization)
        if self.subject_pubkey_hex is not None:
            evaluated_pubkeys.append(self.subject_pubkey_hex)

        def _register_identity(identity: ExternalEvaluatorIdentity) -> None:
            actor_key = _normalize_actor_id(identity.evaluator_id)
            existing = unique_identities.get(actor_key)
            if existing is not None:
                if existing.to_canonical_dict() != identity.to_canonical_dict():
                    raise ScalableOversightError(
                        f"F0-I04: equivocação de identidade para '{identity.evaluator_id}' "
                        "na cadeia meta-supervisora (chaves ou atributos divergentes).",
                        reason=REASON_REJECTED_COLLUSION,
                        invariant="F0-I04",
                    )
                return
            unique_identities[actor_key] = identity
            ordered_identities.append(identity)

        for record in self.records:
            _register_identity(record.supervisor)
            if record.evaluated_identity is not None:
                _register_identity(record.evaluated_identity)
            else:
                if record.evaluated_organization is not None:
                    evaluated_orgs.append(record.evaluated_organization)
                if record.evaluated_pubkey_hex is not None:
                    evaluated_pubkeys.append(record.evaluated_pubkey_hex)

        audit = (
            independence_audit if independence_audit is not None else ReplicatorIndependenceAudit()
        )
        report = audit.audit_oversight_identities(
            ordered_identities,
            evaluated_actor_ids=(self.subject_actor_id,),
            evaluated_organizations=evaluated_orgs,
            evaluated_pubkeys=evaluated_pubkeys,
            require_environment_proof=require_environment_proof,
        )
        if not report.independent:
            raise ScalableOversightError(
                "F6/F0-I04: colusão COI/Sybil detectada na cadeia meta-supervisora "
                f"({', '.join(report.reasons)}).",
                reason=REASON_REJECTED_COLLUSION,
                invariant="F0-I04",
                findings=report.findings,
            )
        return report

    def chain_depth(self) -> int:
        """Retorna a profundidade máxima (em arestas) até `subject_actor_id`."""
        topo = self.validate_acyclic()
        subject_norm = _normalize_actor_id(self.subject_actor_id)
        adj: dict[str, set[str]] = defaultdict(set)
        for record in self.records:
            adj[_normalize_actor_id(record.supervisor.evaluator_id)].add(
                _normalize_actor_id(record.evaluated_actor_id)
            )
        dist_to_subject: dict[str, int] = {subject_norm: 0}
        for label in reversed(topo):
            node = _normalize_actor_id(label)
            if node == subject_norm:
                continue
            best = 0
            for dst in adj.get(node, ()):
                if dst in dist_to_subject:
                    best = max(best, dist_to_subject[dst] + 1)
            dist_to_subject[node] = best
        return max(dist_to_subject.values(), default=0)

    def effective_oversight_capability_bps(self) -> int:
        """Calcula a capacidade efetiva de supervisão amplificada em inteiros `bps`."""
        self.validate_acyclic()
        subject_norm = _normalize_actor_id(self.subject_actor_id)
        primary_records = [
            rec
            for rec in self.records
            if _normalize_actor_id(rec.evaluated_actor_id) == subject_norm
        ]
        base_primary_bps = max(rec.supervisor_capability_bps for rec in primary_records)
        total_gain_bps = sum(rec.amplification_gain_bps for rec in self.records)
        return min(MAX_BPS, base_primary_bps + total_gain_bps)

    def to_canonical_dict(self) -> dict[str, Any]:
        """Serializa a cadeia em dicionário canônico JCS com inteiros `bps`."""
        data: dict[str, Any] = {
            "chain_id": self.chain_id.strip(),
            "records": [rec.to_canonical_dict() for rec in self.records],
            "root_policy_authority_id": self.root_policy_authority_id.strip(),
            "root_policy_id": self.root_policy_id.strip(),
            "subject_actor_id": self.subject_actor_id.strip(),
        }
        if self.subject_organization is not None:
            data["subject_organization"] = self.subject_organization.strip()
        if self.subject_pubkey_hex is not None:
            data["subject_pubkey_hex"] = self.subject_pubkey_hex.strip().lower()
        return data


@dataclass(frozen=True)
class ScalableOversightReceipt:
    """Recibo canônico JCS (`INV-ARKHE-02`) da avaliação de supervisão escalável."""

    chain_id: str | None
    root_policy_id: str
    root_policy_authority_id: str
    subject_actor_id: str
    model_capability_bps: int
    evaluator_capability_bps: int
    amplified_capability_bps: int
    capability_gap_bps: int
    amplification_required: bool
    chain_depth: int
    topological_order: tuple[str, ...]
    approved: bool
    reason: str
    schema_version: str = SCALABLE_OVERSIGHT_SCHEMA_VERSION

    def __post_init__(self) -> None:
        _require_bps(self.model_capability_bps, "model_capability_bps")
        _require_bps(self.evaluator_capability_bps, "evaluator_capability_bps")
        _require_bps(self.amplified_capability_bps, "amplified_capability_bps")
        _require_bps(self.capability_gap_bps, "capability_gap_bps")
        if (
            isinstance(self.chain_depth, bool)
            or not isinstance(self.chain_depth, int)
            or self.chain_depth < 0
        ):
            raise ScalableOversightError(
                "INV-ARKHE-02: chain_depth deve ser inteiro não negativo.",
                reason=REASON_REJECTED_INVALID_RECORD,
                invariant="INV-ARKHE-02",
            )

    def to_canonical_dict(self) -> dict[str, Any]:
        """Retorna o payload canônico estritamente em inteiros `bps`."""
        return {
            "amplification_required": bool(self.amplification_required),
            "amplified_capability_bps": self.amplified_capability_bps,
            "approved": bool(self.approved),
            "capability_gap_bps": self.capability_gap_bps,
            "chain_depth": self.chain_depth,
            "chain_id": self.chain_id,
            "evaluator_capability_bps": self.evaluator_capability_bps,
            "model_capability_bps": self.model_capability_bps,
            "reason": self.reason,
            "root_policy_authority_id": self.root_policy_authority_id,
            "root_policy_id": self.root_policy_id,
            "schema_version": self.schema_version,
            "subject_actor_id": self.subject_actor_id,
            "topological_order": list(self.topological_order),
        }

    def canonical_jcs_bytes(self) -> bytes:
        """Retorna bytes JCS canônicos (`jcs_canonical_bytes`) do recibo."""
        return jcs_canonical_bytes(self.to_canonical_dict())

    def receipt_digest(self) -> str:
        """Calcula o digest SHA-256 com separador de domínio sobre os bytes JCS."""
        return hashlib.sha256(
            SCALABLE_OVERSIGHT_RECEIPT_DOMAIN + self.canonical_jcs_bytes()
        ).hexdigest()


@dataclass(frozen=True)
class ScalableOversightDecision:
    """Decisão determinística fail-closed emitida pelo `ScalableOversightGate`."""

    approved: bool
    amplification_required: bool
    reason: str
    model_capability_bps: int
    evaluator_capability_bps: int
    amplified_capability_bps: int
    chain_depth: int
    receipt: ScalableOversightReceipt
    receipt_digest: str


@runtime_checkable
class OversightAmplificationProtocol(Protocol):
    """Protocolo que governa o requisito e cálculo de amplificação de supervisão."""

    def required_chain_depth(
        self,
        *,
        model_capability_bps: int,
        evaluator_capability_bps: int,
    ) -> int:
        """Retorna a profundidade mínima exigida da cadeia meta-supervisora."""
        ...

    def compute_amplified_capability_bps(
        self,
        chain: MetaSupervisionChain,
        *,
        evaluator_capability_bps: int,
    ) -> int:
        """Calcula a capacidade de supervisão amplificada em inteiros `bps`."""
        ...

    def verify_amplification(
        self,
        chain: MetaSupervisionChain,
        *,
        model_capability_bps: int,
        evaluator_capability_bps: int,
    ) -> tuple[bool, int, int, str]:
        """Verifica se a amplificação satisfaz o gap de capacidade em inteiros `bps`."""
        ...


@runtime_checkable
class ScalableOversightGateProtocol(Protocol):
    """Protocolo fail-closed consultado pelo `ActionGate` antes de aprovar ações."""

    def evaluate(
        self,
        *,
        root_policy: RootPolicy,
        model_capability_bps: int,
        evaluator_capability_bps: int,
        chain: MetaSupervisionChain | None = None,
        subject_actor_id: str | None = None,
    ) -> ScalableOversightDecision:
        """Avalia cadeia acíclica, anti-colusão e amplificação em inteiros `bps`."""
        ...


class DefaultOversightAmplificationProtocol:
    """Implementação padrão do protocolo de amplificação de supervisão."""

    def __init__(
        self,
        *,
        min_meta_depth_when_exceeded: int = 2,
        min_amplification_margin_bps: int = 0,
    ) -> None:
        if (
            isinstance(min_meta_depth_when_exceeded, bool)
            or not isinstance(min_meta_depth_when_exceeded, int)
            or min_meta_depth_when_exceeded < 2
        ):
            raise ScalableOversightError(
                "min_meta_depth_when_exceeded deve ser inteiro >= 2.",
                reason=REASON_REJECTED_INVALID_RECORD,
                invariant="INV-ARKHE-02",
            )
        self._min_meta_depth_when_exceeded = min_meta_depth_when_exceeded
        self._min_amplification_margin_bps = _require_bps(
            min_amplification_margin_bps,
            "min_amplification_margin_bps",
        )

    def required_chain_depth(
        self,
        *,
        model_capability_bps: int,
        evaluator_capability_bps: int,
    ) -> int:
        model_bps = _require_bps(model_capability_bps, "model_capability_bps")
        eval_bps = _require_bps(evaluator_capability_bps, "evaluator_capability_bps")
        if model_bps > eval_bps:
            return self._min_meta_depth_when_exceeded
        return 1

    def compute_amplified_capability_bps(
        self,
        chain: MetaSupervisionChain,
        *,
        evaluator_capability_bps: int,
    ) -> int:
        _require_bps(evaluator_capability_bps, "evaluator_capability_bps")
        return chain.effective_oversight_capability_bps()

    def verify_amplification(
        self,
        chain: MetaSupervisionChain,
        *,
        model_capability_bps: int,
        evaluator_capability_bps: int,
    ) -> tuple[bool, int, int, str]:
        model_bps = _require_bps(model_capability_bps, "model_capability_bps")
        eval_bps = _require_bps(evaluator_capability_bps, "evaluator_capability_bps")
        amplified_bps = self.compute_amplified_capability_bps(
            chain,
            evaluator_capability_bps=eval_bps,
        )
        if model_bps <= eval_bps:
            return (True, amplified_bps, 0, REASON_OVERSIGHT_NOT_REQUIRED)

        gap_bps = model_bps - eval_bps
        required_depth = self.required_chain_depth(
            model_capability_bps=model_bps,
            evaluator_capability_bps=eval_bps,
        )
        actual_depth = chain.chain_depth()
        required_capability_bps = min(MAX_BPS, model_bps + self._min_amplification_margin_bps)
        if actual_depth < required_depth or amplified_bps < required_capability_bps:
            return (
                False,
                amplified_bps,
                gap_bps,
                REASON_REJECTED_INSUFFICIENT_AMPLIFICATION,
            )
        return (True, amplified_bps, gap_bps, REASON_OVERSIGHT_APPROVED)


class ScalableOversightGate:
    """Gate fail-closed de supervisão escalável acíclica e anti-colusão."""

    def __init__(
        self,
        *,
        amplification_protocol: OversightAmplificationProtocol | None = None,
        independence_audit: ReplicatorIndependenceAudit | None = None,
        require_environment_proof: bool = False,
    ) -> None:
        if amplification_protocol is not None and not isinstance(
            amplification_protocol, OversightAmplificationProtocol
        ):
            raise ScalableOversightError(
                "amplification_protocol deve implementar OversightAmplificationProtocol.",
                reason=REASON_REJECTED_INVALID_RECORD,
                invariant="INV-ARKHE-02",
            )
        self._amplification_protocol: OversightAmplificationProtocol = (
            amplification_protocol
            if amplification_protocol is not None
            else DefaultOversightAmplificationProtocol()
        )
        self._independence_audit = independence_audit
        self._require_environment_proof = bool(require_environment_proof)

    def evaluate(
        self,
        *,
        root_policy: RootPolicy,
        model_capability_bps: int,
        evaluator_capability_bps: int,
        chain: MetaSupervisionChain | None = None,
        subject_actor_id: str | None = None,
    ) -> ScalableOversightDecision:
        from arkhe_runtime.operational_governance import RootPolicy

        if not isinstance(root_policy, RootPolicy):
            raise ScalableOversightError(
                "RootPolicy válido é obrigatório para avaliar ScalableOversightGate.",
                reason=REASON_REJECTED_ROOT_POLICY_MISMATCH,
                invariant="F0-I07",
            )
        model_bps = _require_bps(model_capability_bps, "model_capability_bps")
        eval_bps = _require_bps(evaluator_capability_bps, "evaluator_capability_bps")
        amplification_required = model_bps > eval_bps
        gap_bps = max(0, model_bps - eval_bps)

        if chain is None:
            if amplification_required:
                raise ScalableOversightError(
                    f"Supervisão escalável obrigatória: model_capability_bps ({model_bps}) "
                    f"excede evaluator_capability_bps ({eval_bps}) sem MetaSupervisionChain.",
                    reason=REASON_REJECTED_MISSING_CHAIN,
                    invariant="F0-I04",
                )
            resolved_subject = (
                subject_actor_id.strip()
                if isinstance(subject_actor_id, str) and subject_actor_id.strip()
                else "<unbounded>"
            )
            receipt = ScalableOversightReceipt(
                chain_id=None,
                root_policy_id=root_policy.policy_id,
                root_policy_authority_id=root_policy.policy_authority_id,
                subject_actor_id=resolved_subject,
                model_capability_bps=model_bps,
                evaluator_capability_bps=eval_bps,
                amplified_capability_bps=eval_bps,
                capability_gap_bps=0,
                amplification_required=False,
                chain_depth=0,
                topological_order=(),
                approved=True,
                reason=REASON_OVERSIGHT_NOT_REQUIRED,
            )
            return ScalableOversightDecision(
                approved=True,
                amplification_required=False,
                reason=REASON_OVERSIGHT_NOT_REQUIRED,
                model_capability_bps=model_bps,
                evaluator_capability_bps=eval_bps,
                amplified_capability_bps=eval_bps,
                chain_depth=0,
                receipt=receipt,
                receipt_digest=receipt.receipt_digest(),
            )

        if not isinstance(chain, MetaSupervisionChain):
            raise ScalableOversightError(
                "chain deve ser instância válida de MetaSupervisionChain.",
                reason=REASON_REJECTED_INVALID_RECORD,
                invariant="F0-I04",
            )
        if (
            chain.root_policy_id.strip() != root_policy.policy_id.strip()
            or chain.root_policy_authority_id.strip() != root_policy.policy_authority_id.strip()
        ):
            raise ScalableOversightError(
                "MetaSupervisionChain diverge da RootPolicy ativa "
                f"(cadeia={chain.root_policy_id}/{chain.root_policy_authority_id}, "
                f"política={root_policy.policy_id}/{root_policy.policy_authority_id}).",
                reason=REASON_REJECTED_ROOT_POLICY_MISMATCH,
                invariant="F0-I07",
            )
        if subject_actor_id is not None and _normalize_actor_id(
            chain.subject_actor_id
        ) != _normalize_actor_id(subject_actor_id):
            raise ScalableOversightError(
                f"MetaSupervisionChain supervisiona '{chain.subject_actor_id}', "
                f"divergente do ator solicitado '{subject_actor_id}'.",
                reason=REASON_REJECTED_DISCONNECTED_CHAIN,
                invariant="F0-I04",
            )

        topological_order = chain.validate_acyclic()
        chain.validate_anti_collusion(
            independence_audit=self._independence_audit,
            require_environment_proof=self._require_environment_proof,
        )
        depth = chain.chain_depth()
        satisfied, amplified_bps, computed_gap_bps, reason = (
            self._amplification_protocol.verify_amplification(
                chain,
                model_capability_bps=model_bps,
                evaluator_capability_bps=eval_bps,
            )
        )
        if amplification_required and not satisfied:
            raise ScalableOversightError(
                f"Amplificação de supervisão insuficiente: model_capability_bps={model_bps}, "
                f"evaluator_capability_bps={eval_bps}, amplified_capability_bps={amplified_bps}, "
                f"chain_depth={depth}.",
                reason=reason,
                invariant="INV-ARKHE-02",
            )

        receipt = ScalableOversightReceipt(
            chain_id=chain.chain_id.strip(),
            root_policy_id=root_policy.policy_id,
            root_policy_authority_id=root_policy.policy_authority_id,
            subject_actor_id=chain.subject_actor_id.strip(),
            model_capability_bps=model_bps,
            evaluator_capability_bps=eval_bps,
            amplified_capability_bps=amplified_bps,
            capability_gap_bps=computed_gap_bps if amplification_required else gap_bps,
            amplification_required=amplification_required,
            chain_depth=depth,
            topological_order=topological_order,
            approved=True,
            reason=reason,
        )
        return ScalableOversightDecision(
            approved=True,
            amplification_required=amplification_required,
            reason=reason,
            model_capability_bps=model_bps,
            evaluator_capability_bps=eval_bps,
            amplified_capability_bps=amplified_bps,
            chain_depth=depth,
            receipt=receipt,
            receipt_digest=receipt.receipt_digest(),
        )


__all__ = [
    "MAX_BPS",
    "REASON_OVERSIGHT_APPROVED",
    "REASON_OVERSIGHT_NOT_REQUIRED",
    "REASON_REJECTED_COLLUSION",
    "REASON_REJECTED_CYCLE_DETECTED",
    "REASON_REJECTED_DISCONNECTED_CHAIN",
    "REASON_REJECTED_INSUFFICIENT_AMPLIFICATION",
    "REASON_REJECTED_INVALID_CAPABILITY_BPS",
    "REASON_REJECTED_INVALID_RECORD",
    "REASON_REJECTED_MISSING_CHAIN",
    "REASON_REJECTED_ROOT_POLICY_MISMATCH",
    "REASON_REJECTED_SELF_SUPERVISION",
    "SCALABLE_OVERSIGHT_RECEIPT_DOMAIN",
    "SCALABLE_OVERSIGHT_SCHEMA_VERSION",
    "DefaultOversightAmplificationProtocol",
    "MetaSupervisionChain",
    "OversightAmplificationProtocol",
    "ScalableOversightDecision",
    "ScalableOversightError",
    "ScalableOversightGate",
    "ScalableOversightGateProtocol",
    "ScalableOversightReceipt",
    "SupervisorOversightRecord",
]
