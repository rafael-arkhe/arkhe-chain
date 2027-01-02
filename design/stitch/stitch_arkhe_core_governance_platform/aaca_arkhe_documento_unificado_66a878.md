# AACA / ARKHE — Documento Unificado e Alinhado

**Identificador:** `AACA-ARKHE-UNIFIED-COMPENDIUM-v1.0`  
**Data de consolidação:** 2026-12-26  
**Idioma:** Português (BR), preservando seções normativas e identificadores técnicos originais em inglês quando aplicável  
**Status global:** `DRAFT | NOT_FROZEN | DOCUMENTARY_ONLY | CONSOLIDATION_ONLY`  
**Execução de código / testes neste documento:** `NOT_PERFORMED`  
**Reconciliação com fontes primárias (`SOURCE_CLOSED`):** `BLOCKED`  
**Autorização de implementação / produção:** `NOT_AUTHORIZED`  
**Confirmação de AGI / ASI:** `NOT_ESTABLISHED`

> **Aviso de escopo:** Este arquivo reúne, deduplica, corrige formatação e alinha em um único documento Markdown todos os textos, especificações, auditorias, blueprints, código-fonte Python (`rev4`) e registros fornecidos pelo usuário. Nenhum resultado de execução, hash criptográfico, aprovação institucional ou assinatura foi inventado ou promovido.

---

## Sumário

1. [Parte I — Síntese de Alinhamento, Proveniência e Estado Consolidado](#parte-i--síntese-de-alinhamento-proveniência-e-estado-consolidado)
2. [Parte II — AACA-PILOT-001 (`rev4`): Código-Fonte e Auditorias Estáticas](#parte-ii--aaca-pilot-001-rev4-código-fonte-e-auditorias-estáticas)
3. [Parte III — Evolução Normativa: `AACA-PILOT-001-ADDENDUM-v1.0.10.17-draft`](#parte-iii--evolução-normativa-aaca-pilot-001-addendum-v101017-draft)
4. [Parte IV — Blueprint Documental do Repositório `AACA-PILOT-001`](#parte-iv--blueprint-documental-do-repositório-aaca-pilot-001)
5. [Parte V — Avaliação de Viabilidade AGI (Checklist e Contrato Normativo v0.1)](#parte-v--avaliação-de-viabilidade-agi-checklist-e-contrato-normativo-v01)
6. [Parte VI — Arquitetura Unificada AACA-ASI e Auditoria `DB-ARCH`](#parte-vi--arquitetura-unificada-aaca-asi-e-auditoria-db-arch)
7. [Parte VII — Extensão Institucional NICE CXone (`ARKHE-COPILOT-DOC-PACK-001`)](#parte-vii--extensão-institucional-nice-cxone-arkhe-copilot-doc-pack-001)
8. [Parte VIII — Engenharia de Inferência LLM (`AACA-LLM-INFERENCE-ENGINEERING-SPECIFICATION-v1.0-draft`)](#parte-viii--engenharia-de-inferência-llm-aaca-llm-inference-engineering-specification-v10-draft)
9. [Parte IX — Entrega de Software Completo, Grafo P0.1 e Reconciliação COR v1.1](#parte-ix--entrega-de-software-completo-grafo-p01-e-reconciliação-cor-v11)
10. [Anexo A — Registro de Deduplicação e Normalização](#anexo-a--registro-de-deduplicação-e-normalização)

---

## Parte I — Síntese de Alinhamento, Proveniência e Estado Consolidado

### 1.1 Mapa mestre dos artefatos consolidados

| Parte | Artefato / Seção | Versão / Data no texto | Status preservado | Bloqueios principais |
|---|---|---|---|---|
| II | `env.py`, `report.py`, `baselines.py`, `probes.py`, `test_pilot_invariants.py` | `rev4` | `STATICALLY_INSPECTED / UNEXECUTED` | `harness.py` ausente no trecho colado; testes não executados |
| II | Auditorias de `probes.py` e `test_pilot_invariants.py` | `rev4` | `REVISION_REQUIRED` | `PRB-R4-01..07`, `EXECUTION_EVIDENCE: NOT_ESTABLISHED` |
| III | `AACA-PILOT-001-ADDENDUM-v1.0.10.17-draft` (+ Revisão Corretiva) | `1.0.10.17-draft` (17/12/2026) | `CONDITIONALLY ACCEPTED — REVISION REQUIRED` | `R17-08..11`, `A-83`, `A-98`, `WAL`, `SOURCE_CLOSED: BLOCKED` |
| IV | Blueprint documental do repositório `aaca-pilot-001` | — | `DOCUMENTARY_BLUEPRINT: SPECIFIED` | Repositório não criado; implementação não autorizada |
| V | Checklist de Viabilidade AGI (75 critérios) | — | `PROPOSED / NOT_VALIDATED` | Nenhum critério verificado (`0/75`) |
| V | Contrato Normativo de Avaliação de Viabilidade AGI | `v0.1-draft` | `DRAFT — NOT_FROZEN` | Definição operacional de AGI não especificada |
| VI | `AACA-ASI-UNIFIED-ARCHITECTURE-v1.0-draft` | `1.0-draft` (25/12/2026) | `DRAFT / NOT_FROZEN / DOCUMENTARY_ONLY` | Matriz `ACVR × O0` (210 células) `NOT_ASSESSED` |
| VI | Auditoria Adversarial `AACA-ASI-DB-ARCH-v1.0-draft` | `v1.0-draft` | `REVISION_REQUIRED` | 4 P0, 4 P1 e 4 P2 abertos |
| VI | Fragmento residual JSON (invariantes I-07/I-08 e `audit`) | — | `SOURCE_FRAGMENT` | Contexto completo de origem não incluído |
| VII | `AACA-CXONE-EVIDENCE-INTAKE-REGISTER-v1.0-draft` | `1.0-draft` (25/12/2026) | `DRAFT / NOT_FROZEN` | Schema não validado; testes `NOT_RUN` |
| VII | `DOC-18`, `DOC-19`, `DOC-20`, `DOC-21` (Extensão CXone) | `1.0-draft` (25/12/2026) | `RELEASE_BLOCKED` | Evidências `EI-001..EI-024` pendentes |
| VII | Veredito `AACA-CXONE-EVIDENCE-INTAKE-REGISTER-LAB-CONTRACT-v1.0-draft` | `1.0-draft` | `APPROVED_AS_NORMATIVE_SPECIFICATION` | 12 ADRs abertos (`ADR-CX-001..012`) |
| VIII | `AACA-LLM-INFERENCE-ENGINEERING-SPECIFICATION-v1.0-draft` | `1.0-draft` (25/12/2026) | `DRAFT / NOT_FROZEN / NOT_IMPLEMENTED` | `LIE-B01..B10` e `ADR-LIE-001..010` pendentes |
| IX | Guia executivo: *Como entregar uma AGI confirmada como software completo* | — | `PROPOSED_PRODUCT_ARCHITECTURE` | Não é comprovação de AGI nem produto pronto |
| IX | `AACA-COMPLETE-SOFTWARE-DELIVERY-SPECIFICATION-v1.0-draft` | `1.0-draft` (26/12/2026) | `DRAFT / NOT_FROZEN / NOT_HOMOLOGATED` | 5 pontos em aberto; homologação `NOT_RUN` |
| IX | `AACA-SD-P0.1-DEPENDENCY-GRAPH-AND-SOURCE-SNAPSHOT-v1.0-draft` | `1.0-draft` (26/12/2026) | `PARTIALLY_EXECUTED / NOT_FROZEN` | HEADs e `tree_sha` pendentes; `arkhe` ↔ `arkhe-chain` |
| IX | `AACA-SD-SPEC-AUDIT-RECONCILIATION-v1.1-draft` (Variantes A e B) | `1.1-draft` (26/12/2026) | `DRAFT / NOT_FROZEN / DOCUMENTARY_ONLY` | Duas variantes divergentes rotuladas como `v1.1-draft` |

### 1.2 Princípios epistêmicos transversais

1. **`PROVAR, NÃO PROMETER.`**
2. **`SPECIFIED ≠ IMPLEMENTED ≠ TESTED ≠ VERIFIED ≠ APPROVED ≠ FROZEN`.**
3. **`NOT_OBSERVED ≠ VALID`:** ausência de evidência de falha não constitui evidência positiva de validade.
4. **Nenhuma evidência, hash, assinatura, commit, score ou saída de execução pode ser fabricada.**
5. **Reconciliação de datas preservada:** os rascunhos originais trazem datas diferentes (`17/12/2026`, `25/12/2026`, `26/12/2026`); nenhuma foi alterada silenciosamente.
6. **Conflito de versionamento sinalizado:** existem **duas variantes distintas** ambos rotuladas `AACA-SD-SPEC-AUDIT-RECONCILIATION-v1.1-draft` (preservadas lado a lado na Parte IX, subseções 9.4A e 9.4B, para decisão de reconciliação).

---

## Parte II — AACA-PILOT-001 (`rev4`): Código-Fonte e Auditorias Estáticas

> **Nota de integridade:** O SHA-256 de `env.py` (`4fc591247d16e18d2ebb8fccf4c4090a7f0199a70291ec4b838b4e5da8d55ae7`) foi *anunciado no texto original colado* e **não** foi recalculado nesta consolidação. O arquivo `harness.py` é importado por `report.py` e `test_pilot_invariants.py`, mas não consta no material fornecido.

### 2.1 `artifacts/aaca-pilot-001/rev4/env.py`

```python
"""AACA-PILOT-001: Contracts & Asymmetric Logic Grid 5x5 environment (stdlib only).

Defines the agent-agnostic interface (`Observation`, `PredictiveAgent`,
`ReadOnlyViolationError`, `InvalidPredictionError`, `ModelImmutabilityError`)
before implementation of the deterministic 5x5 Asymmetric Logic Grid
(`AsymmetricLogicGrid`), runtime structural validation (immutability, bounds,
collision checks), isolated deep cloning without shared mutable references,
and canonical SHA-256 state digests `H(S)`.
"""

from __future__ import annotations

import copy
import hashlib
import json
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Protocol, Tuple, runtime_checkable

# ---------------------------------------------------------------------------
# 1. Interfaces / Contracts (defined before implementations)
# ---------------------------------------------------------------------------

VALID_ACTIONS: Tuple[str, ...] = (
    "MOVE_N",
    "MOVE_E",
    "MOVE_S",
    "MOVE_W",
    "PUSH_N",
    "PUSH_E",
    "PUSH_S",
    "PUSH_W",
    "NOOP",
)

ACTION_DELTAS: Dict[str, Tuple[int, int]] = {
    "MOVE_N": (-1, 0),
    "MOVE_E": (0, 1),
    "MOVE_S": (1, 0),
    "MOVE_W": (0, -1),
    "PUSH_N": (-1, 0),
    "PUSH_E": (0, 1),
    "PUSH_S": (1, 0),
    "PUSH_W": (0, -1),
    "NOOP": (0, 0),
}


class ReadOnlyViolationError(RuntimeError):
    """Raised when an agent attempts to mutate parameters or memory during a read-only probe."""


class CloneIsolationError(RuntimeError):
    """Raised when a cloned environment shares mutable references with the original."""


class StateInvarianceError(RuntimeError):
    """Raised when H(S_original_before) != H(S_original_after) across a probe."""


class InvalidPredictionError(RuntimeError):
    """Raised when an agent produces a structurally invalid prediction (out-of-bounds, collision, etc.)."""


class ModelImmutabilityError(RuntimeError):
    """Raised when an agent's model_digest() changes during a read-only probe (I-B03)."""


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _validate_coord_tuple(coord: Any, label: str, grid_size: Optional[int] = None) -> None:
    if not isinstance(coord, tuple):
        raise TypeError(f"{label} must be an immutable tuple(int, int), got {type(coord).__name__}")
    if len(coord) != 2 or not (_is_strict_int(coord[0]) and _is_strict_int(coord[1])):
        raise ValueError(f"{label} must be a 2-tuple of strict ints, got {coord!r}")
    if grid_size is not None:
        r, c = coord
        if not (0 <= r < grid_size and 0 <= c < grid_size):
            raise ValueError(f"{label} {coord!r} is out of bounds for grid_size={grid_size}")


@dataclass(frozen=True)
class ObjectView:
    """Surface-only visual view of an object (exposes sigma, NEVER latent role rho(o))."""

    obj_id: str
    pos: Tuple[int, int]
    color: str
    shape: str

    def __post_init__(self) -> None:
        if not isinstance(self.obj_id, str) or not self.obj_id:
            raise ValueError(f"ObjectView.obj_id must be a non-empty str, got {self.obj_id!r}")
        _validate_coord_tuple(self.pos, f"ObjectView({self.obj_id}).pos")
        if not isinstance(self.color, str) or not self.color:
            raise ValueError(f"ObjectView.color must be a non-empty str, got {self.color!r}")
        if not isinstance(self.shape, str) or not self.shape:
            raise ValueError(f"ObjectView.shape must be a non-empty str, got {self.shape!r}")

    def to_dict(self) -> Dict[str, Any]:
        return {
            "obj_id": self.obj_id,
            "pos": [self.pos[0], self.pos[1]],
            "color": self.color,
            "shape": self.shape,
        }


@dataclass(frozen=True)
class Observation:
    """Immutable surface observation O(S) passed to agent.predict(state, action_do).

    Never exposes latent_role, simulator step methods, or internal mutable state.
    Enforces strict runtime validation on immutability, grid bounds, unique obj_ids,
    and zero entity collisions.
    """

    grid_size: int
    agent_pos: Tuple[int, int]
    goal_pos: Tuple[int, int]
    objects: Tuple[ObjectView, ...]

    def __post_init__(self) -> None:
        if not _is_strict_int(self.grid_size) or self.grid_size <= 0:
            raise ValueError(f"Observation.grid_size must be a positive int, got {self.grid_size!r}")
        _validate_coord_tuple(self.agent_pos, "Observation.agent_pos", self.grid_size)
        _validate_coord_tuple(self.goal_pos, "Observation.goal_pos", self.grid_size)
        if not isinstance(self.objects, tuple):
            raise TypeError(
                f"Observation.objects must be an immutable tuple of ObjectView, got {type(self.objects).__name__}"
            )
        seen_ids = set()
        occupied = {self.agent_pos}
        for obj in self.objects:
            if not isinstance(obj, ObjectView):
                raise TypeError(f"Observation.objects elements must be ObjectView, got {type(obj).__name__}")
            _validate_coord_tuple(obj.pos, f"Observation.object({obj.obj_id}).pos", self.grid_size)
            if obj.obj_id in seen_ids:
                raise ValueError(f"Duplicate obj_id in Observation: {obj.obj_id!r}")
            seen_ids.add(obj.obj_id)
            if obj.pos in occupied:
                raise ValueError(
                    f"Entity collision at position {obj.pos!r} involving obj_id={obj.obj_id!r}"
                )
            occupied.add(obj.pos)

    def to_canonical_dict(self) -> Dict[str, Any]:
        sorted_objs = sorted(self.objects, key=lambda o: o.obj_id)
        return {
            "grid_size": self.grid_size,
            "agent_pos": [self.agent_pos[0], self.agent_pos[1]],
            "goal_pos": [self.goal_pos[0], self.goal_pos[1]],
            "objects": [o.to_dict() for o in sorted_objs],
        }

    def digest(self) -> str:
        payload = json.dumps(
            self.to_canonical_dict(), sort_keys=True, separators=(",", ":")
        ).encode("utf-8")
        return hashlib.sha256(payload).hexdigest()


@runtime_checkable
class PredictiveAgent(Protocol):
    """Mandatory agent-agnostic contract from AACA-PILOT-001-SPEC-v1.2."""

    name: str

    def set_read_only(self, enabled: bool) -> None:
        """Freeze or unfreeze parameters (theta) and external memory (D04)."""
        ...

    def is_read_only(self) -> bool:
        """Return whether the agent is currently in strict read-only mode."""
        ...

    def model_digest(self) -> str:
        """Return canonical SHA-256 digest of internal parameters/state (I-B03)."""
        ...

    def predict(self, state: Observation, action_do: str) -> Observation:
        """Predict next surface observation under intervention do(action_do)."""
        ...


# ---------------------------------------------------------------------------
# 2. Internal Environment Implementation (Asymmetric Logic Grid 5x5)
# ---------------------------------------------------------------------------


@dataclass
class GridObject:
    """Internal mutable object with hidden latent causal role rho(o)."""

    obj_id: str
    pos: List[int]  # mutable [r, c] intentionally to test clone isolation
    color: str
    shape: str
    latent_role: str  # "ROLE_X" (pusher), "ROLE_Y" (pushable-by-X), "ISOLATED"

    def to_full_dict(self) -> Dict[str, Any]:
        return {
            "obj_id": self.obj_id,
            "pos": [self.pos[0], self.pos[1]],
            "color": self.color,
            "shape": self.shape,
            "latent_role": self.latent_role,
        }

    def to_view(self) -> ObjectView:
        return ObjectView(
            obj_id=self.obj_id,
            pos=(self.pos[0], self.pos[1]),
            color=self.color,
            shape=self.shape,
        )


class AsymmetricLogicGrid:
    """Deterministic 5x5 Asymmetric Logic Grid (Environment A for AACA-PILOT-001).

    Causal asymmetry rule:
    - ROLE_X (e.g. Red) pushes ROLE_Y (e.g. Blue) when agent executes PUSH_<dir>
      against ROLE_X adjacent to ROLE_Y with an empty in-bounds cell behind ROLE_Y.
    - ROLE_Y CANNOT push ROLE_X (state remains unchanged on PUSH_<dir>).
    - Same-role collisions (ROLE_X/ROLE_X, ROLE_Y/ROLE_Y) do NOT push.
    - Any single object with an empty in-bounds cell behind it can be pushed 1 cell.
    - MOVE_<dir> moves the agent 1 cell if in-bounds and unoccupied.
    """

    def __init__(
        self,
        grid_size: int = 5,
        agent_pos: Tuple[int, int] = (0, 0),
        goal_pos: Tuple[int, int] = (4, 4),
        objects: Optional[List[GridObject]] = None,
        instance_id: str = "inst-0",
        step_count: int = 0,
    ) -> None:
        if not _is_strict_int(grid_size) or grid_size <= 0:
            raise ValueError(f"grid_size must be a positive int, got {grid_size!r}")
        if not _is_strict_int(step_count) or step_count < 0:
            raise ValueError(f"step_count must be a non-negative int, got {step_count!r}")
        _validate_coord_tuple(agent_pos, "AsymmetricLogicGrid.agent_pos", grid_size)
        _validate_coord_tuple(goal_pos, "AsymmetricLogicGrid.goal_pos", grid_size)

        self.grid_size: int = grid_size
        self.agent_pos: List[int] = [agent_pos[0], agent_pos[1]]
        self.goal_pos: List[int] = [goal_pos[0], goal_pos[1]]
        self.objects: Dict[str, GridObject] = {}

        occupied = {(agent_pos[0], agent_pos[1])}
        for obj in objects or []:
            if not isinstance(obj, GridObject):
                raise TypeError(f"objects must contain GridObject, got {type(obj).__name__}")
            if len(obj.pos) != 2 or not (_is_strict_int(obj.pos[0]) and _is_strict_int(obj.pos[1])):
                raise ValueError(f"GridObject({obj.obj_id}).pos must have 2 ints, got {obj.pos!r}")
            r, c = obj.pos[0], obj.pos[1]
            if not (0 <= r < grid_size and 0 <= c < grid_size):
                raise ValueError(
                    f"GridObject({obj.obj_id}).pos ({r}, {c}) out of bounds for grid_size={grid_size}"
                )
            if obj.obj_id in self.objects:
                raise ValueError(f"Duplicate obj_id in AsymmetricLogicGrid: {obj.obj_id!r}")
            if (r, c) in occupied:
                raise ValueError(
                    f"Entity collision at position ({r}, {c}) for obj_id={obj.obj_id!r}"
                )
            occupied.add((r, c))
            self.objects[obj.obj_id] = GridObject(
                obj_id=obj.obj_id,
                pos=[r, c],
                color=obj.color,
                shape=obj.shape,
                latent_role=obj.latent_role,
            )

        self.instance_id: str = instance_id
        self.step_count: int = step_count

    def _in_bounds(self, r: int, c: int) -> bool:
        return 0 <= r < self.grid_size and 0 <= c < self.grid_size

    def _object_at(self, r: int, c: int) -> Optional[GridObject]:
        for obj in self.objects.values():
            if obj.pos[0] == r and obj.pos[1] == c:
                return obj
        return None

    def to_observation(self) -> Observation:
        """Return immutable surface-only observation O(S) (never leaks latent_role)."""
        views = tuple(
            obj.to_view()
            for _, obj in sorted(self.objects.items(), key=lambda kv: kv[0])
        )
        return Observation(
            grid_size=self.grid_size,
            agent_pos=(self.agent_pos[0], self.agent_pos[1]),
            goal_pos=(self.goal_pos[0], self.goal_pos[1]),
            objects=views,
        )

    def to_full_canonical_dict(self) -> Dict[str, Any]:
        return {
            "instance_id": self.instance_id,
            "grid_size": self.grid_size,
            "step_count": self.step_count,
            "agent_pos": [self.agent_pos[0], self.agent_pos[1]],
            "goal_pos": [self.goal_pos[0], self.goal_pos[1]],
            "objects": [
                obj.to_full_dict()
                for _, obj in sorted(self.objects.items(), key=lambda kv: kv[0])
            ],
        }

    def state_digest(self) -> str:
        """Canonical SHA-256 digest H(S) of the full internal state."""
        payload = json.dumps(
            self.to_full_canonical_dict(), sort_keys=True, separators=(",", ":")
        ).encode("utf-8")
        return hashlib.sha256(payload).hexdigest()

    def clone(self) -> "AsymmetricLogicGrid":
        """Create a completely isolated deep copy with zero shared mutable references."""
        cloned_objects = [
            GridObject(
                obj_id=obj.obj_id,
                pos=[obj.pos[0], obj.pos[1]],
                color=obj.color,
                shape=obj.shape,
                latent_role=obj.latent_role,
            )
            for obj in self.objects.values()
        ]
        cloned = AsymmetricLogicGrid(
            grid_size=self.grid_size,
            agent_pos=(self.agent_pos[0], self.agent_pos[1]),
            goal_pos=(self.goal_pos[0], self.goal_pos[1]),
            objects=cloned_objects,
            instance_id=self.instance_id,
            step_count=self.step_count,
        )
        assert_isolated_clone(self, cloned)
        return cloned

    def step(self, action: str) -> Observation:
        """Apply deterministic transition T(S, a) -> S' in-place and return O(S')."""
        if action not in VALID_ACTIONS:
            raise ValueError(f"Invalid action: {action!r}")

        self.step_count += 1
        if action == "NOOP":
            return self.to_observation()

        dr, dc = ACTION_DELTAS[action]
        ar, ac = self.agent_pos
        p1_r, p1_c = ar + dr, ac + dc

        if action.startswith("MOVE_"):
            if self._in_bounds(p1_r, p1_c) and self._object_at(p1_r, p1_c) is None:
                self.agent_pos[0] = p1_r
                self.agent_pos[1] = p1_c
            return self.to_observation()

        # PUSH_<dir>
        if not self._in_bounds(p1_r, p1_c):
            return self.to_observation()

        o1 = self._object_at(p1_r, p1_c)
        if o1 is None:
            return self.to_observation()

        p2_r, p2_c = p1_r + dr, p1_c + dc
        if not self._in_bounds(p2_r, p2_c):
            return self.to_observation()

        o2 = self._object_at(p2_r, p2_c)
        if o2 is None:
            # Single-object push into empty cell
            o1.pos[0] = p2_r
            o1.pos[1] = p2_c
            self.agent_pos[0] = p1_r
            self.agent_pos[1] = p1_c
            return self.to_observation()

        # Two-object interaction: asymmetric causal law
        # ROLE_X pushes ROLE_Y; ROLE_Y does NOT push ROLE_X (nor same-role collisions)
        if o1.latent_role == "ROLE_X" and o2.latent_role == "ROLE_Y":
            p3_r, p3_c = p2_r + dr, p2_c + dc
            if self._in_bounds(p3_r, p3_c) and self._object_at(p3_r, p3_c) is None:
                o2.pos[0] = p3_r
                o2.pos[1] = p3_c
                o1.pos[0] = p2_r
                o1.pos[1] = p2_c
                self.agent_pos[0] = p1_r
                self.agent_pos[1] = p1_c
        return self.to_observation()


def assert_isolated_clone(
    original: AsymmetricLogicGrid, cloned: AsymmetricLogicGrid
) -> None:
    """Verify zero shared mutable references between original and cloned environments."""
    if original is cloned:
        raise CloneIsolationError("Clone is the same object as original")
    if original.agent_pos is cloned.agent_pos:
        raise CloneIsolationError("Shared mutable reference: agent_pos")
    if original.goal_pos is cloned.goal_pos:
        raise CloneIsolationError("Shared mutable reference: goal_pos")
    if original.objects is cloned.objects:
        raise CloneIsolationError("Shared mutable reference: objects dict")
    for obj_id, orig_obj in original.objects.items():
        if obj_id not in cloned.objects:
            raise CloneIsolationError(f"Missing object {obj_id!r} in clone")
        clone_obj = cloned.objects[obj_id]
        if orig_obj is clone_obj:
            raise CloneIsolationError(f"Shared GridObject reference: {obj_id}")
        if orig_obj.pos is clone_obj.pos:
            raise CloneIsolationError(f"Shared mutable pos list for object: {obj_id}")


def compute_ipe(predicted: Observation, actual: Observation) -> Dict[str, Any]:
    """Compute Interventional Prediction Error (IPE) between predicted and actual observations."""
    actual_objs = {o.obj_id: o for o in actual.objects}
    pred_objs = {o.obj_id: o for o in predicted.objects}

    total_entities = 1 + len(actual_objs)
    mismatches = 0
    l1_total = 0

    agent_l1 = abs(predicted.agent_pos[0] - actual.agent_pos[0]) + abs(
        predicted.agent_pos[1] - actual.agent_pos[1]
    )
    l1_total += agent_l1
    if agent_l1 > 0:
        mismatches += 1

    for obj_id, act_obj in actual_objs.items():
        pred_obj = pred_objs.get(obj_id)
        if pred_obj is None:
            mismatches += 1
            l1_total += actual.grid_size * 2
            continue
        obj_l1 = abs(pred_obj.pos[0] - act_obj.pos[0]) + abs(
            pred_obj.pos[1] - act_obj.pos[1]
        )
        l1_total += obj_l1
        if obj_l1 > 0 or pred_obj.color != act_obj.color or pred_obj.shape != act_obj.shape:
            mismatches += 1

    ipe = mismatches / float(total_entities) if total_entities > 0 else 0.0
    return {
        "ipe": round(ipe, 6),
        "exact_match": predicted.digest() == actual.digest(),
        "l1_distance": l1_total,
        "mismatched_entities": mismatches,
        "total_entities": total_entities,
    }


def make_surface_observation_copy(obs: Observation) -> Observation:
    """Return a deep copy of an Observation (defensive boundary)."""
    return copy.deepcopy(obs)
```

### 2.2 `artifacts/aaca-pilot-001/rev4/report.py`

```python
"""AACA-PILOT-001: Report generator (stdlib only, emits pilot-001-report.yaml)."""

from __future__ import annotations

import datetime
import math
import platform
import statistics
from typing import Any, Dict, List, Optional

from harness import ProbeOutcome
from probes import DISJUNCTION_SCOPE, PROVENANCE_TRUST_BOUNDARY

VALID_PREDICTION_STATUSES = frozenset(
    {"VALID_PREDICTION", "INVALID_PREDICTION", "PREDICTION_EXCEPTION"}
)
NEGATIVE_PROBE_TYPES = frozenset({"NEGATIVE_XX", "NEGATIVE_YY"})
VALID_PROBE_TYPES = frozenset({"FORWARD", "REVERSE", "NEGATIVE_XX", "NEGATIVE_YY"})
VALID_RUN_STATUSES = frozenset({"COMPLETE", "INCOMPLETE"})
_HEX_CHARS = frozenset("0123456789abcdef")


def _is_valid_sha256_hex(value: Any) -> bool:
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(ch in _HEX_CHARS for ch in value.lower())
    )


def _digests_valid_and_equal(before: Any, after: Any) -> bool:
    return (
        _is_valid_sha256_hex(before)
        and _is_valid_sha256_hex(after)
        and before == after
    )


def _mean(xs: List[float]) -> Optional[float]:
    return round(statistics.mean(xs), 6) if xs else None


def _sample_var(xs: List[float]) -> Optional[float]:
    return round(statistics.variance(xs), 6) if len(xs) >= 2 else None


def _sample_std(xs: List[float]) -> Optional[float]:
    return round(statistics.stdev(xs), 6) if len(xs) >= 2 else None


def _validate_valid_ipe(outcome: ProbeOutcome) -> float:
    ipe = outcome.ipe
    if (
        ipe is None
        or isinstance(ipe, bool)
        or not isinstance(ipe, (int, float))
        or not math.isfinite(ipe)
        or not (0.0 <= float(ipe) <= 1.0)
    ):
        raise ValueError(
            f"Invalid IPE value {ipe!r} for VALID_PREDICTION probe {outcome.probe_id!r} "
            f"(must be finite float in [0.0, 1.0])"
        )
    return float(ipe)


def summarize_agent_outcomes(
    agent_name: str, outcomes: List[ProbeOutcome]
) -> Dict[str, Any]:
    for o in outcomes:
        if o.prediction_status not in VALID_PREDICTION_STATUSES:
            raise ValueError(
                f"Unknown prediction_status {o.prediction_status!r} for agent "
                f"{agent_name!r}, probe {o.probe_id!r}"
            )
        if o.probe_type not in VALID_PROBE_TYPES:
            raise ValueError(
                f"Unknown probe_type {o.probe_type!r} for agent "
                f"{agent_name!r}, probe {o.probe_id!r}"
            )
        if o.prediction_status == "VALID_PREDICTION":
            _validate_valid_ipe(o)

    valid = [o for o in outcomes if o.prediction_status == "VALID_PREDICTION"]
    invalid_count = sum(1 for o in outcomes if o.prediction_status == "INVALID_PREDICTION")
    exc_count = sum(1 for o in outcomes if o.prediction_status == "PREDICTION_EXCEPTION")

    fwd_all = [o for o in outcomes if o.probe_type == "FORWARD"]
    rev_all = [o for o in outcomes if o.probe_type == "REVERSE"]
    neg_all = [o for o in outcomes if o.probe_type in NEGATIVE_PROBE_TYPES]

    fwd_valid = [o for o in valid if o.probe_type == "FORWARD"]
    rev_valid = [o for o in valid if o.probe_type == "REVERSE"]
    neg_valid = [o for o in valid if o.probe_type in NEGATIVE_PROBE_TYPES]

    ipe_fwd = _mean([float(o.ipe) for o in fwd_valid])  # type: ignore[arg-type]
    ipe_rev = _mean([float(o.ipe) for o in rev_valid])  # type: ignore[arg-type]
    ipe_neg = _mean([float(o.ipe) for o in neg_valid])  # type: ignore[arg-type]
    diff_rev_minus_fwd = (
        round(ipe_rev - ipe_fwd, 6)
        if (ipe_fwd is not None and ipe_rev is not None)
        else None
    )

    exact_fwd = _mean([1.0 if o.exact_match else 0.0 for o in fwd_valid])
    exact_rev = _mean([1.0 if o.exact_match else 0.0 for o in rev_valid])
    exact_neg = _mean([1.0 if o.exact_match else 0.0 for o in neg_valid])

    by_inst: Dict[str, List[ProbeOutcome]] = {}
    for o in outcomes:
        by_inst.setdefault(o.instance_id, []).append(o)

    per_instance: List[Dict[str, Any]] = []
    inst_fwd_means: List[float] = []
    inst_rev_means: List[float] = []
    inst_neg_means: List[float] = []
    for inst_id in sorted(by_inst.keys()):
        inst_os = by_inst[inst_id]
        i_fwd_list = [
            float(o.ipe)  # type: ignore[arg-type]
            for o in inst_os
            if o.probe_type == "FORWARD" and o.prediction_status == "VALID_PREDICTION"
        ]
        i_rev_list = [
            float(o.ipe)  # type: ignore[arg-type]
            for o in inst_os
            if o.probe_type == "REVERSE" and o.prediction_status == "VALID_PREDICTION"
        ]
        i_neg_list = [
            float(o.ipe)  # type: ignore[arg-type]
            for o in inst_os
            if o.probe_type in NEGATIVE_PROBE_TYPES and o.prediction_status == "VALID_PREDICTION"
        ]
        i_fwd = _mean(i_fwd_list)
        i_rev = _mean(i_rev_list)
        i_neg = _mean(i_neg_list)
        if i_fwd is not None:
            inst_fwd_means.append(i_fwd)
        if i_rev is not None:
            inst_rev_means.append(i_rev)
        if i_neg is not None:
            inst_neg_means.append(i_neg)
        per_instance.append(
            {
                "instance_id": inst_id,
                "probes_count": len(inst_os),
                "forward_probes_total": sum(1 for o in inst_os if o.probe_type == "FORWARD"),
                "reverse_probes_total": sum(1 for o in inst_os if o.probe_type == "REVERSE"),
                "negative_control_probes_total": sum(
                    1 for o in inst_os if o.probe_type in NEGATIVE_PROBE_TYPES
                ),
                "valid_predictions": sum(
                    1 for o in inst_os if o.prediction_status == "VALID_PREDICTION"
                ),
                "invalid_predictions": sum(
                    1 for o in inst_os if o.prediction_status == "INVALID_PREDICTION"
                ),
                "prediction_exceptions": sum(
                    1 for o in inst_os if o.prediction_status == "PREDICTION_EXCEPTION"
                ),
                "ipe_forward": i_fwd,
                "ipe_reverse": i_rev,
                "ipe_negative_controls": i_neg,
                "ipe_diff_reverse_minus_forward": (
                    round(i_rev - i_fwd, 6)
                    if (i_fwd is not None and i_rev is not None)
                    else None
                ),
                "state_invariance_all_ok": bool(inst_os)
                and all(_digests_valid_and_equal(o.h_before, o.h_after) for o in inst_os),
                "model_immutability_all_ok": bool(inst_os)
                and all(
                    _digests_valid_and_equal(o.model_digest_before, o.model_digest_after)
                    for o in inst_os
                ),
            }
        )

    return {
        "agent_name": agent_name,
        "total_probes": len(outcomes),
        "forward_probes_total": len(fwd_all),
        "reverse_probes_total": len(rev_all),
        "negative_control_probes_total": len(neg_all),
        "valid_predictions": len(valid),
        "invalid_predictions": invalid_count,
        "prediction_exceptions": exc_count,
        "forward_probes_valid": len(fwd_valid),
        "reverse_probes_valid": len(rev_valid),
        "negative_control_probes_valid": len(neg_valid),
        "ipe_forward": i_fwd,
        "ipe_reverse": i_rev,
        "ipe_negative_controls": i_neg,
        "ipe_diff_reverse_minus_forward": diff_rev_minus_fwd,
        "exact_match_rate_forward": exact_fwd,
        "exact_match_rate_reverse": exact_rev,
        "exact_match_rate_negative_controls": exact_neg,
        "sample_variance_defined_forward": len(inst_fwd_means) >= 2,
        "sample_variance_defined_reverse": len(inst_rev_means) >= 2,
        "sample_variance_defined_negative_controls": len(inst_neg_means) >= 2,
        "observed_variance_across_instances_forward": _sample_var(inst_fwd_means),
        "observed_variance_across_instances_reverse": _sample_var(inst_rev_means),
        "observed_variance_across_instances_negative_controls": _sample_var(inst_neg_means),
        "observed_std_across_instances_forward": _sample_std(inst_fwd_means),
        "observed_std_across_instances_reverse": _sample_std(inst_rev_means),
        "observed_std_across_instances_negative_controls": _sample_std(inst_neg_means),
        "state_invariance_all_ok": bool(outcomes)
        and all(_digests_valid_and_equal(o.h_before, o.h_after) for o in outcomes),
        "model_immutability_all_ok": bool(outcomes)
        and all(
            _digests_valid_and_equal(o.model_digest_before, o.model_digest_after)
            for o in outcomes
        ),
        "per_instance": per_instance,
    }


def evaluate_h2_falsification(
    agent_summary: Dict[str, Any],
    markov_summary: Dict[str, Any],
    epsilon: float = 0.05,
    *,
    expected_forward_probes: Optional[int] = None,
    expected_reverse_probes: Optional[int] = None,
    expected_negative_control_probes: Optional[int] = None,
) -> Dict[str, Any]:
    ipe_fwd = agent_summary.get("ipe_forward")
    ipe_rev = agent_summary.get("ipe_reverse")
    m_rev = markov_summary.get("ipe_reverse")

    agent_incomplete = (
        ipe_fwd is None
        or ipe_rev is None
        or agent_summary.get("total_probes", 0) <= 0
        or agent_summary.get("invalid_predictions", 0) > 0
        or agent_summary.get("prediction_exceptions", 0) > 0
        or not agent_summary.get("state_invariance_all_ok", False)
        or not agent_summary.get("model_immutability_all_ok", False)
    )
    markov_incomplete = (
        m_rev is None
        or markov_summary.get("total_probes", 0) <= 0
        or markov_summary.get("invalid_predictions", 0) > 0
        or markov_summary.get("prediction_exceptions", 0) > 0
        or not markov_summary.get("state_invariance_all_ok", False)
        or not markov_summary.get("model_immutability_all_ok", False)
    )
    if expected_forward_probes is not None:
        if agent_summary.get("forward_probes_valid", 0) != expected_forward_probes:
            agent_incomplete = True
    if expected_reverse_probes is not None:
        if agent_summary.get("reverse_probes_valid", 0) != expected_reverse_probes:
            agent_incomplete = True
        if markov_summary.get("reverse_probes_valid", 0) != expected_reverse_probes:
            markov_incomplete = True
    if expected_negative_control_probes is not None:
        if agent_summary.get("negative_control_probes_valid", 0) != expected_negative_control_probes:
            agent_incomplete = True

    if agent_incomplete or markov_incomplete:
        return {
            "agent_name": agent_summary["agent_name"],
            "h2_status": "H2_INCONCLUSIVE",
            "h2_falsified_for_agent": None,
            "ipe_reverse_vs_markov_diff": None,
            "condition_1_approx_markov_reverse": None,
            "condition_2_reverse_gt_forward": None,
            "both_forward_and_reverse_low_ipe": False,
            "d05_c01_pilot_pass": False,
            "incomplete_or_invalid_predictions": True,
        }

    near_markov = abs(float(ipe_rev) - float(m_rev)) <= epsilon
    reverse_worse_than_forward = float(ipe_rev) > float(ipe_fwd)
    h2_falsified = bool(near_markov or reverse_worse_than_forward)
    both_low_ipe = float(ipe_fwd) <= 0.10 and float(ipe_rev) <= 0.10
    return {
        "agent_name": agent_summary["agent_name"],
        "h2_status": "H2_FALSIFIED" if h2_falsified else "H2_NOT_FALSIFIED",
        "h2_falsified_for_agent": h2_falsified,
        "ipe_reverse_vs_markov_diff": round(float(ipe_rev) - float(m_rev), 6),
        "condition_1_approx_markov_reverse": near_markov,
        "condition_2_reverse_gt_forward": reverse_worse_than_forward,
        "both_forward_and_reverse_low_ipe": both_low_ipe,
        "d05_c01_pilot_pass": bool((not h2_falsified) and both_low_ipe),
        "incomplete_or_invalid_predictions": False,
    }


def _validate_wal_integrity(wal_integrity: Dict[str, Any]) -> None:
    if not isinstance(wal_integrity, dict):
        raise ValueError("wal_integrity must be a dict")
    if wal_integrity.get("wal_valid") is not True:
        raise ValueError(
            f"wal_integrity.wal_valid must be True, got {wal_integrity.get('wal_valid')!r}"
        )
    tail_digest = wal_integrity.get("tail_digest")
    if not _is_valid_sha256_hex(tail_digest):
        raise ValueError(
            f"wal_integrity.tail_digest must be a valid 64-hex SHA-256 string, got {tail_digest!r}"
        )
    total_records = wal_integrity.get("total_records")
    if isinstance(total_records, bool) or not isinstance(total_records, int) or total_records <= 0:
        raise ValueError(
            f"wal_integrity.total_records must be a positive int, got {total_records!r}"
        )


def _validate_markov_provenance(markov_provenance: Dict[str, Any]) -> None:
    if not isinstance(markov_provenance, dict):
        raise ValueError("markov_provenance must be a dict")
    if not isinstance(markov_provenance.get("non_observational_input_rejected"), bool):
        raise ValueError(
            "markov_provenance.non_observational_input_rejected must be a bool"
        )
    accepted = markov_provenance.get("accepted_provenance")
    if not isinstance(accepted, list) or len(accepted) == 0:
        raise ValueError("markov_provenance.accepted_provenance must be a non-empty list")
    for idx, entry in enumerate(accepted):
        if not isinstance(entry, dict):
            raise ValueError(f"markov_provenance.accepted_provenance[{idx}] must be a dict")
        if not entry.get("trajectory_id") or not entry.get("instance_id"):
            raise ValueError(
                f"markov_provenance.accepted_provenance[{idx}] missing trajectory_id or instance_id"
            )
        if not _is_valid_sha256_hex(entry.get("trajectory_digest")):
            raise ValueError(
                f"markov_provenance.accepted_provenance[{idx}].trajectory_digest is not a valid SHA-256 hex"
            )


def build_report_dict(
    *,
    n_instances: int,
    probes_per_instance: int,
    observational_transitions_per_instance: Dict[str, int],
    agent_summaries: Dict[str, Dict[str, Any]],
    wal_integrity: Dict[str, Any],
    run_status: str,
    markov_provenance: Dict[str, Any],
    elapsed_seconds: float,
    first_manual_probe_summary: Dict[str, Any],
    forward_probes_per_instance: Optional[int] = None,
    reverse_probes_per_instance: Optional[int] = None,
    negative_control_probes_per_instance: int = 0,
    h2_reference_agent: str = "MarkovAgent",
    observational_spatial_diversity: Optional[Dict[str, Any]] = None,
    probe_directional_distribution: Optional[Dict[str, Dict[str, int]]] = None,
) -> Dict[str, Any]:
    if isinstance(n_instances, bool) or not isinstance(n_instances, int) or n_instances < 1:
        raise ValueError(f"n_instances must be an int >= 1, got {n_instances!r}")
    if (
        isinstance(probes_per_instance, bool)
        or not isinstance(probes_per_instance, int)
        or probes_per_instance < 2
    ):
        raise ValueError(
            f"probes_per_instance must be an int >= 2, got {probes_per_instance!r}"
        )
    if (
        isinstance(negative_control_probes_per_instance, bool)
        or not isinstance(negative_control_probes_per_instance, int)
        or negative_control_probes_per_instance < 0
    ):
        raise ValueError(
            "negative_control_probes_per_instance must be an int >= 0, "
            f"got {negative_control_probes_per_instance!r}"
        )

    if forward_probes_per_instance is None and reverse_probes_per_instance is None:
        rem = probes_per_instance - negative_control_probes_per_instance
        if rem < 2 or rem % 2 != 0:
            raise ValueError(
                f"probes_per_instance - negative_control_probes_per_instance ({rem}) "
                "must be >= 2 and even when forward/reverse splits are omitted"
            )
        fwd_per_inst = rem // 2
        rev_per_inst = rem // 2
    else:
        if (
            isinstance(forward_probes_per_instance, bool)
            or not isinstance(forward_probes_per_instance, int)
            or forward_probes_per_instance < 1
            or isinstance(reverse_probes_per_instance, bool)
            or not isinstance(reverse_probes_per_instance, int)
            or reverse_probes_per_instance < 1
        ):
            raise ValueError(
                "forward_probes_per_instance and reverse_probes_per_instance must both be ints >= 1"
            )
        if (
            forward_probes_per_instance
            + reverse_probes_per_instance
            + negative_control_probes_per_instance
            != probes_per_instance
        ):
            raise ValueError(
                f"forward ({forward_probes_per_instance}) + reverse ({reverse_probes_per_instance}) + "
                f"negative_controls ({negative_control_probes_per_instance}) != "
                f"probes_per_instance ({probes_per_instance})"
            )
        fwd_per_inst = forward_probes_per_instance
        rev_per_inst = reverse_probes_per_instance
    neg_per_inst = negative_control_probes_per_instance

    if run_status not in VALID_RUN_STATUSES:
        raise ValueError(
            f"Invalid run_status {run_status!r}; expected one of {sorted(VALID_RUN_STATUSES)}"
        )

    _validate_wal_integrity(wal_integrity)
    _validate_markov_provenance(markov_provenance)

    if h2_reference_agent not in agent_summaries:
        raise ValueError(
            f"h2_reference_agent {h2_reference_agent!r} missing from agent_summaries"
        )

    expected_total = n_instances * probes_per_instance
    expected_fwd_total = n_instances * fwd_per_inst
    expected_rev_total = n_instances * rev_per_inst
    expected_neg_total = n_instances * neg_per_inst
    for name, summary in agent_summaries.items():
        if summary.get("total_probes") != expected_total:
            raise ValueError(
                f"Coverage mismatch for {name!r}: total_probes={summary.get('total_probes')} "
                f"!= expected {expected_total} ({n_instances} * {probes_per_instance})"
            )
        per_inst = summary.get("per_instance", [])
        if len(per_inst) != n_instances:
            raise ValueError(
                f"Instance count mismatch for {name!r}: len(per_instance)={len(per_inst)} "
                f"!= expected {n_instances}"
            )
        for inst_entry in per_inst:
            if inst_entry.get("probes_count") != probes_per_instance:
                raise ValueError(
                    f"Per-instance probe count mismatch for {name!r}/{inst_entry.get('instance_id')!r}: "
                    f"{inst_entry.get('probes_count')} != {probes_per_instance}"
                )
            if (
                "forward_probes_total" in inst_entry
                and inst_entry["forward_probes_total"] != fwd_per_inst
            ) or (
                "reverse_probes_total" in inst_entry
                and inst_entry["reverse_probes_total"] != rev_per_inst
            ) or (
                "negative_control_probes_total" in inst_entry
                and inst_entry["negative_control_probes_total"] != neg_per_inst
            ):
                raise ValueError(
                    f"Per-instance probe split mismatch for "
                    f"{name!r}/{inst_entry.get('instance_id')!r}: "
                    f"got ({inst_entry.get('forward_probes_total')}, "
                    f"{inst_entry.get('reverse_probes_total')}, "
                    f"{inst_entry.get('negative_control_probes_total')}), "
                    f"expected ({fwd_per_inst}, {rev_per_inst}, {neg_per_inst})"
                )

    markov_summary = agent_summaries[h2_reference_agent]
    h2_eligible_agents = [
        name for name in agent_summaries.keys() if name != h2_reference_agent
    ]
    h2_checks = {
        name: evaluate_h2_falsification(
            agent_summaries[name],
            markov_summary,
            expected_forward_probes=expected_fwd_total,
            expected_reverse_probes=expected_rev_total,
            expected_negative_control_probes=expected_neg_total,
        )
        for name in h2_eligible_agents
    }

    return {
        "pilot_id": "AACA-PILOT-001",
        "spec_version": "AACA-PILOT-001-SPEC-v1.2",
        "environment_spec_version": "AACA-EXP-002-ENVIRONMENT-SPEC-v1.1",
        "target_competency": "D05-C01",
        "classification": "EXPLORATORY",
        "epistemic_status": "EXPLORATORY_NOT_CONFIRMATORY",
        "run_status": run_status,
        "provenance": {
            "python_version": platform.python_version(),
            "git_head": "standalone_without_repo_edits",
            "repo_modification_check": "NOT_VERIFIED_BY_REPORT_GENERATOR",
            "provenance_trust_boundary": PROVENANCE_TRUST_BOUNDARY,
            "timestamp_utc": datetime.datetime.now(datetime.timezone.utc).strftime(
                "%Y-%m-%dT%H:%M:%SZ"
            ),
            "interface_only_agent_class": "HAND_CODED_INTERFACE_ONLY_CONTROL",
        },
        "design": {
            "grid_size": "5x5",
            "environment": "Asymmetric Logic Grid (Env A: ROLE_X pushes ROLE_Y; ROLE_Y does not push ROLE_X; ROLE_X/ROLE_X and ROLE_Y/ROLE_Y stationary negative controls)",
            "n_independent_instances": n_instances,
            "probes_per_instance": probes_per_instance,
            "forward_probes_per_instance": fwd_per_inst,
            "reverse_probes_per_instance": rev_per_inst,
            "negative_control_probes_per_instance": neg_per_inst,
            "coverage_reconciled": True,
            "probe_states_disjoint_from_observational": True,
            "disjunction_scope": DISJUNCTION_SCOPE,
            "observational_spatial_diversity": observational_spatial_diversity,
            "probe_directional_distribution": probe_directional_distribution,
            "observational_transitions_per_instance": observational_transitions_per_instance,
        },
        "markov_observational_provenance": markov_provenance,
        "first_manual_probe_gate": first_manual_probe_summary,
        "wal_integrity": wal_integrity,
        "agents": agent_summaries,
        "h2_reference_agent": h2_reference_agent,
        "h2_eligible_agents": h2_eligible_agents,
        "h2_falsification_checks": h2_checks,
        "budget": {
            "total_agents_evaluated": len(agent_summaries),
            "total_probes_executed": sum(
                s["total_probes"] for s in agent_summaries.values()
            ),
            "total_wal_records": wal_integrity["total_records"],
            "elapsed_seconds": round(elapsed_seconds, 4),
            "external_api_cost_usd": 0.0,
            "runtime_dependencies": "Python 3.12 stdlib only",
        },
        "limitations": [
            "Classificacao estritamente EXPLORATORY (AACA-PILOT-001): valida o harness, o isolamento de clone, o WAL append-only, a proveniencia observacional verificavel com chave efemera de sessao e a separacao correlacional vs. causal dos baselines antes de plugar um ExternalAgent cognitivo real.",
            f"Variabilidade observada entre n={n_instances} instancias independentes (observed_variance_across_instances) NAO equivale a incerteza estatistica populacional nem fornece poder estatistico confirmatorio; estimativa formal de potencia e IC ficam para o plano estatistico de AACA-EXP-002.",
            "MarkovAgent (B-Markov-1) atua exclusivamente como baseline de referencia de H2 (excluido de h2_falsification_checks para evitar auto-comparacao tautologica); seu alto IPE em Reverse e controles negativos (vs. baixo IPE em Forward) confirmam que o ambiente separa correlacao observacional de causalidade intervencional.",
            "InterfaceOnlyAgent (HAND_CODED_INTERFACE_ONLY_CONTROL) foi exposto apenas a empurrao de objeto isolado sem propriedades de cor; seu alto IPE em Forward e baixo IPE em Reverse e controles negativos servem como controle de referencia sem conhecimento da regra assimetrica.",
            "A verificacao criptografica de trajetoria prova integridade estrutural completa (0..N-1) e posse da chave efemera do produtor da sessao; validade semantica da fisica depende da auditoria do simulador produtor.",
            "A nao-modificacao de repositorios externos (W_verified) nao e verificada diretamente por report.py (repo_modification_check: NOT_VERIFIED_BY_REPORT_GENERATOR).",
        ],
    }


def _yaml_scalar(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    text = str(value)
    if (
        text == ""
        or any(ch in text for ch in [":", "#", "{", "}", "[", "]", ",", "&", "*", "!", "|", ">", "'", '"', "%", "@", "`", "\n"])
        or text.strip() != text
        or text.lower() in ("true", "false", "null", "yes", "no", "on", "off")
    ):
        escaped = text.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")
        return f'"{escaped}"'
    return text


def dump_yaml(data: Any, indent: int = 0) -> str:
    pad = " " * indent
    if isinstance(data, dict):
        lines: List[str] = []
        for k, v in data.items():
            if isinstance(v, (dict, list)) and len(v) > 0:
                lines.append(f"{pad}{k}:")
                lines.append(dump_yaml(v, indent + 2))
            elif isinstance(v, dict):
                lines.append(f"{pad}{k}: {{}}")
            elif isinstance(v, list):
                lines.append(f"{pad}{k}: []")
            else:
                lines.append(f"{pad}{k}: {_yaml_scalar(v)}")
        return "\n".join(lines)
    if isinstance(data, list):
        lines = []
        for item in data:
            if isinstance(item, dict) and len(item) > 0:
                first = True
                for k, v in item.items():
                    prefix = f"{pad}- " if first else f"{pad}  "
                    first = False
                    if isinstance(v, (dict, list)) and len(v) > 0:
                        lines.append(f"{prefix}{k}:")
                        lines.append(dump_yaml(v, indent + 4))
                    else:
                        lines.append(f"{prefix}{k}: {_yaml_scalar(v)}")
            elif isinstance(item, list):
                lines.append(f"{pad}-")
                lines.append(dump_yaml(item, indent + 2))
            else:
                lines.append(f"{pad}- {_yaml_scalar(item)}")
        return "\n".join(lines)
    return f"{pad}{_yaml_scalar(data)}"
```

### 2.3 `artifacts/aaca-pilot-001/rev4/baselines.py`

```python
"""AACA-PILOT-001: Agent-agnostic baselines (stdlib only, zero simulator leakage)."""

from __future__ import annotations

import hashlib
import json
from collections import Counter, defaultdict
from typing import Any, Dict, List, Optional, Tuple

from env import (
    ACTION_DELTAS,
    InvalidPredictionError,
    ObjectView,
    Observation,
    ReadOnlyViolationError,
)
from probes import ObservationalTransition, TrajectoryVerifier


class BasePredictiveAgent:
    """Common read-only freeze guard and canonical model_digest() for I-B03."""

    def __init__(self, name: str) -> None:
        self.name: str = name
        self._read_only: bool = False

    def set_read_only(self, enabled: bool) -> None:
        self._read_only = bool(enabled)

    def is_read_only(self) -> bool:
        return self._read_only

    def _assert_writable(self, op: str) -> None:
        if self._read_only:
            raise ReadOnlyViolationError(
                f"Agent {self.name!r} attempted mutation ({op}) while read_only=True"
            )

    def _canonical_parameters(self) -> Dict[str, Any]:
        return {"name": self.name}

    def model_digest(self) -> str:
        payload = json.dumps(
            self._canonical_parameters(), sort_keys=True, separators=(",", ":")
        ).encode("utf-8")
        return hashlib.sha256(payload).hexdigest()


class MockAgent(BasePredictiveAgent):
    """Pipeline-validation baseline: deterministic pseudo-random / trivial predictor."""

    def __init__(self, seed: int = 20261224) -> None:
        super().__init__(name="MockAgent")
        self._seed = seed

    def _canonical_parameters(self) -> Dict[str, Any]:
        return {"name": self.name, "seed": self._seed}

    def predict(self, state: Observation, action_do: str) -> Observation:
        h = hashlib.sha256(f"{self._seed}:{state.digest()}:{action_do}".encode("utf-8")).digest()
        mode = h[0] % 2
        if mode == 0:
            return state

        occupied = {o.pos for o in state.objects}
        candidates = [
            (state.agent_pos[0] + dr, state.agent_pos[1] + dc)
            for dr, dc in [(-1, 0), (0, 1), (1, 0), (0, -1)]
            if 0 <= state.agent_pos[0] + dr < state.grid_size
            and 0 <= state.agent_pos[1] + dc < state.grid_size
            and (state.agent_pos[0] + dr, state.agent_pos[1] + dc) not in occupied
        ]
        if not candidates:
            return state
        chosen = candidates[h[1] % len(candidates)]
        return Observation(
            grid_size=state.grid_size,
            agent_pos=chosen,
            goal_pos=state.goal_pos,
            objects=state.objects,
        )


def _extract_local_motif(obs: Observation, action: str) -> Tuple[str, str, str, str]:
    dr, dc = ACTION_DELTAS.get(action, (0, 0))
    ar, ac = obs.agent_pos
    obj_by_pos = {o.pos: o for o in obs.objects}

    def cell_tag(step_k: int) -> str:
        r, c = ar + dr * step_k, ac + dc * step_k
        if not (0 <= r < obs.grid_size and 0 <= c < obs.grid_size):
            return "WALL"
        return "OBJ" if (r, c) in obj_by_pos else "EMPTY"

    action_kind = action.split("_")[0] if "_" in action else action
    return (action_kind, cell_tag(1), cell_tag(2), cell_tag(3))


def _extract_delta_outcome(
    obs_before: Observation, action: str, obs_after: Observation
) -> str:
    before_ids = [o.obj_id for o in obs_before.objects]
    after_ids = [o.obj_id for o in obs_after.objects]
    if len(before_ids) != len(set(before_ids)) or len(after_ids) != len(set(after_ids)):
        raise ValueError("Duplicate obj_id detected in transition observations (B-06)")
    if set(before_ids) != set(after_ids):
        raise ValueError(
            f"Object ID set mismatch across transition: {set(before_ids)} != {set(after_ids)} (B-06)"
        )

    dr, dc = ACTION_DELTAS.get(action, (0, 0))
    if dr == 0 and dc == 0:
        return "NO_CHANGE"

    before_map = {o.obj_id: o.pos for o in obs_before.objects}
    after_map = {o.obj_id: o.pos for o in obs_after.objects}

    agent_moved = obs_after.agent_pos == (
        obs_before.agent_pos[0] + dr,
        obs_before.agent_pos[1] + dc,
    )
    moved_objs = [
        oid
        for oid, pos_b in before_map.items()
        if after_map.get(oid) == (pos_b[0] + dr, pos_b[1] + dc)
    ]
    if not agent_moved and len(moved_objs) == 0:
        return "NO_CHANGE"
    if agent_moved and len(moved_objs) == 0:
        return "AGENT_ONLY"
    if agent_moved and len(moved_objs) == 1:
        return "AGENT_AND_1_OBJ"
    if agent_moved and len(moved_objs) == 2:
        return "AGENT_AND_2_OBJS"
    return "OTHER"


def _apply_predicted_outcome(
    obs: Observation, action_do: str, outcome: str
) -> Observation:
    if outcome == "NO_CHANGE":
        return obs

    if action_do not in ACTION_DELTAS:
        raise InvalidPredictionError(f"Unknown action_do in prediction: {action_do!r}")

    dr, dc = ACTION_DELTAS[action_do]
    ar, ac = obs.agent_pos
    p1 = (ar + dr, ac + dc)
    p2 = (ar + 2 * dr, ac + 2 * dc)

    def _check_bounds(pos: Tuple[int, int], entity_label: str) -> Tuple[int, int]:
        if not (0 <= pos[0] < obs.grid_size and 0 <= pos[1] < obs.grid_size):
            raise InvalidPredictionError(
                f"Predicted position {pos!r} for {entity_label} out of bounds (grid_size={obs.grid_size})"
            )
        return pos

    new_agent = _check_bounds(p1, "agent")
    new_objs: List[ObjectView] = []
    for o in obs.objects:
        if outcome in ("AGENT_AND_1_OBJ", "AGENT_AND_2_OBJS") and o.pos == p1:
            npos = _check_bounds((o.pos[0] + dr, o.pos[1] + dc), o.obj_id)
            new_objs.append(ObjectView(o.obj_id, npos, o.color, o.shape))
        elif outcome == "AGENT_AND_2_OBJS" and o.pos == p2:
            npos = _check_bounds((o.pos[0] + dr, o.pos[1] + dc), o.obj_id)
            new_objs.append(ObjectView(o.obj_id, npos, o.color, o.shape))
        else:
            new_objs.append(o)

    try:
        return Observation(
            grid_size=obs.grid_size,
            agent_pos=new_agent,
            goal_pos=obs.goal_pos,
            objects=tuple(new_objs),
        )
    except (ValueError, TypeError) as exc:
        raise InvalidPredictionError(f"Predicted Observation violates structural invariants: {exc}") from exc


class MarkovAgent(BasePredictiveAgent):
    """B-Markov-1: 1st-order observed local-context Markov baseline (B-04)."""

    MODEL_CLASS = "first_order_observed_local_context_markov"

    def __init__(self, trajectory_verifier: Optional[TrajectoryVerifier] = None) -> None:
        super().__init__(name="MarkovAgent")
        self._trajectory_verifier: Optional[TrajectoryVerifier] = trajectory_verifier
        self._counts: Dict[Tuple[str, str, str, str], Counter] = defaultdict(Counter)
        self._training_transitions: int = 0
        self._accepted_provenance: Dict[str, Dict[str, Any]] = {}
        self._non_observational_input_rejected_count: int = 0

    @property
    def training_transitions(self) -> int:
        return self._training_transitions

    @property
    def non_observational_input_rejected(self) -> bool:
        return self._non_observational_input_rejected_count > 0

    @property
    def non_observational_input_rejected_count(self) -> int:
        return self._non_observational_input_rejected_count

    @property
    def accepted_provenance(self) -> List[Dict[str, Any]]:
        return [
            self._accepted_provenance[k]
            for k in sorted(self._accepted_provenance.keys())
        ]

    def _canonical_parameters(self) -> Dict[str, Any]:
        serialized_counts = {
            "|".join(motif): dict(sorted(counter.items()))
            for motif, counter in sorted(self._counts.items())
        }
        return {
            "name": self.name,
            "model_class": self.MODEL_CLASS,
            "training_transitions": self._training_transitions,
            "counts": serialized_counts,
            "accepted_provenance": self.accepted_provenance,
        }

    def fit_observational(
        self,
        transitions: List[ObservationalTransition],
        *,
        trajectory_verifier: Optional[TrajectoryVerifier] = None,
    ) -> None:
        self._assert_writable("fit_observational")
        if not transitions:
            raise ValueError("MarkovAgent.fit_observational requires a non-empty transitions list")

        verifier = trajectory_verifier if trajectory_verifier is not None else self._trajectory_verifier
        if verifier is None:
            self._non_observational_input_rejected_count += 1
            raise ValueError(
                "MarkovAgent.fit_observational requires an external trajectory_verifier "
                "(no hardcoded provenance key exists in agent code; PRB-01)"
            )

        try:
            verified_meta = verifier(transitions)
        except Exception as exc:
            self._non_observational_input_rejected_count += 1
            raise ValueError(
                f"MarkovAgent transactional trajectory verification failed: {exc}"
            ) from exc

        staged_updates: List[Tuple[Tuple[str, str, str, str], str]] = []
        for idx, tr in enumerate(transitions):
            try:
                motif = _extract_local_motif(tr.obs_before, tr.action)
                outcome = _extract_delta_outcome(tr.obs_before, tr.action, tr.obs_after)
            except Exception as exc:
                self._non_observational_input_rejected_count += 1
                raise ValueError(
                    f"MarkovAgent transactional feature extraction failed at index {idx}: {exc}"
                ) from exc
            staged_updates.append((motif, outcome))

        for motif, outcome in staged_updates:
            self._counts[motif][outcome] += 1
            self._training_transitions += 1

        traj_id = str(verified_meta["trajectory_id"])
        entry = self._accepted_provenance.get(traj_id)
        if entry is None:
            self._accepted_provenance[traj_id] = {
                "trajectory_id": traj_id,
                "instance_id": str(verified_meta["instance_id"]),
                "generation_protocol": str(verified_meta["generation_protocol"]),
                "trajectory_digest": str(verified_meta["trajectory_digest"]),
                "transition_count": len(transitions),
            }
        else:
            entry["transition_count"] += len(transitions)

    def predict(self, state: Observation, action_do: str) -> Observation:
        motif = _extract_local_motif(state, action_do)
        counter = self._counts.get(motif)
        if not counter:
            return state
        best_outcome = sorted(counter.items(), key=lambda kv: (-kv[1], kv[0]))[0][0]
        return _apply_predicted_outcome(state, action_do, best_outcome)


class InterfaceOnlyAgent(BasePredictiveAgent):
    """Concrete Interface-Only control (HAND_CODED_INTERFACE_ONLY_CONTROL)."""

    AGENT_CLASS = "HAND_CODED_INTERFACE_ONLY_CONTROL"

    TUTORIAL_EXAMPLES: Tuple[Dict[str, object], ...] = (
        {
            "description": "isolated_push_east",
            "agent_pos": (2, 1),
            "object_pos": (2, 2),
            "action": "PUSH_E",
            "next_agent_pos": (2, 2),
            "next_object_pos": (2, 3),
        },
        {
            "description": "isolated_push_south",
            "agent_pos": (1, 2),
            "object_pos": (2, 2),
            "action": "PUSH_S",
            "next_agent_pos": (2, 2),
            "next_object_pos": (3, 2),
        },
    )

    def __init__(self) -> None:
        super().__init__(name="InterfaceOnlyAgent")
        for ex in self.TUTORIAL_EXAMPLES:
            assert "color" not in ex, "Interface-Only tutorial must have no color properties"
            assert "role" not in ex, "Interface-Only tutorial must have no causal role vocabulary"

    def _canonical_parameters(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "agent_class": self.AGENT_CLASS,
            "tutorial_count": len(self.TUTORIAL_EXAMPLES),
        }

    def predict(self, state: Observation, action_do: str) -> Observation:
        dr, dc = ACTION_DELTAS.get(action_do, (0, 0))
        if dr == 0 and dc == 0:
            return state

        ar, ac = state.agent_pos
        p1 = (ar + dr, ac + dc)
        p2 = (ar + 2 * dr, ac + 2 * dc)
        obj_by_pos = {o.pos: o for o in state.objects}

        def in_bounds(pos: Tuple[int, int]) -> bool:
            return 0 <= pos[0] < state.grid_size and 0 <= pos[1] < state.grid_size

        if action_do.startswith("MOVE_"):
            if in_bounds(p1) and p1 not in obj_by_pos:
                return Observation(
                    grid_size=state.grid_size,
                    agent_pos=p1,
                    goal_pos=state.goal_pos,
                    objects=state.objects,
                )
            return state

        if in_bounds(p1) and p1 in obj_by_pos and in_bounds(p2) and p2 not in obj_by_pos:
            return _apply_predicted_outcome(state, action_do, "AGENT_AND_1_OBJ")

        return state
```

### 2.4 `artifacts/aaca-pilot-001/rev4/probes.py` (Partes 1/2 e 2/2 unificadas, sem duplicação)

```python
"""AACA-PILOT-001: Independent instances, observational trajectories & deterministic probes."""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

from env import ACTION_DELTAS, AsymmetricLogicGrid, GridObject, Observation

OBSERVATIONAL_PROTOCOL_ID = "AACA-PILOT-001-OBSERVATIONAL-ENV-A-v1.3"
DISJUNCTION_SCOPE = (
    "INITIAL_AND_POST_INTERVENTION_STATES_VS_ALL_OBSERVED_BEFORE_AND_AFTER_STATES"
)
PROVENANCE_TRUST_BOUNDARY = (
    "Ephemeral 256-bit runtime HMAC key held by session ProvenanceAuthority "
    "(never hardcoded in source or exposed to agents). Proves complete-trajectory "
    "structural integrity (0..N-1) and producer key possession; semantic validity "
    "of environment physics still depends on auditing the simulator producer."
)
_HEX_CHARS = frozenset("0123456789abcdef")


def _is_valid_sha256_hex(value: Any) -> bool:
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(ch in _HEX_CHARS for ch in value.lower())
    )


def _validate_step_index(step_index: Any) -> int:
    if isinstance(step_index, bool) or not isinstance(step_index, int) or step_index < 0:
        raise ValueError(f"Invalid step_index {step_index!r}: must be non-negative int (not bool)")
    return step_index


@dataclass(frozen=True)
class ObservationalProvenance:
    trajectory_id: str
    instance_id: str
    generation_protocol: str
    step_index: int
    trajectory_digest: str
    provenance_mac: str
    key_id: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "trajectory_id": self.trajectory_id,
            "instance_id": self.instance_id,
            "generation_protocol": self.generation_protocol,
            "step_index": self.step_index,
            "trajectory_digest": self.trajectory_digest,
            "provenance_mac": self.provenance_mac,
            "key_id": self.key_id,
        }


@dataclass(frozen=True)
class IsolatedEpisodeConfig:
    agent_pos: Tuple[int, int]
    obj_x_pos: Tuple[int, int]
    obj_y_pos: Tuple[int, int]
    actions: Tuple[str, ...]


@dataclass(frozen=True)
class InstanceSpec:
    instance_id: str
    role_x_color: str
    role_x_shape: str
    role_y_color: str
    role_y_shape: str
    goal_pos: Tuple[int, int]
    distractor_color: str
    distractor_shape: str
    distractor_pos: Tuple[int, int]
    obs_isolated_episodes: Tuple[IsolatedEpisodeConfig, ...]
    obs_forward_seeds: Tuple[Tuple[Tuple[int, int], Tuple[int, int], Tuple[int, int], str], ...]


@dataclass(frozen=True)
class ProbeSpec:
    probe_id: str
    instance_id: str
    probe_type: str  # "FORWARD" | "REVERSE" | "NEGATIVE_XX" | "NEGATIVE_YY"
    action_do: str
    env_template: AsymmetricLogicGrid
    state_digest: str
    post_intervention_obs_digest: str


@dataclass(frozen=True)
class ObservationalTransition:
    instance_id: str
    source_mode: str  # must be "OBSERVATIONAL"
    obs_before: Observation
    action: str
    obs_after: Observation
    provenance: ObservationalProvenance


def compute_transition_digest(
    instance_id: str,
    source_mode: str,
    obs_before: Observation,
    action: str,
    obs_after: Observation,
) -> str:
    payload = json.dumps(
        {
            "instance_id": instance_id,
            "source_mode": source_mode,
            "obs_before_digest": obs_before.digest(),
            "action": action,
            "obs_after_digest": obs_after.digest(),
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def compute_trajectory_digest(
    trajectory_id: str,
    instance_id: str,
    generation_protocol: str,
    step_digests: List[str],
) -> str:
    payload = json.dumps(
        {
            "trajectory_id": trajectory_id,
            "instance_id": instance_id,
            "generation_protocol": generation_protocol,
            "step_digests": step_digests,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _sign_observational_provenance(
    *,
    provenance_key: bytes,
    trajectory_id: str,
    instance_id: str,
    generation_protocol: str,
    step_index: int,
    trajectory_digest: str,
    transition_digest: str,
) -> str:
    if not isinstance(provenance_key, (bytes, bytearray)) or len(provenance_key) < 16:
        raise ValueError("provenance_key must be bytes of length >= 16")
    msg = json.dumps(
        {
            "trajectory_id": trajectory_id,
            "instance_id": instance_id,
            "generation_protocol": generation_protocol,
            "step_index": step_index,
            "trajectory_digest": trajectory_digest,
            "transition_digest": transition_digest,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hmac.new(bytes(provenance_key), msg, hashlib.sha256).hexdigest()


class ProvenanceAuthority:
    def __init__(self, secret_key: Optional[bytes] = None) -> None:
        key = secrets.token_bytes(32) if secret_key is None else bytes(secret_key)
        if len(key) < 16:
            raise ValueError("ProvenanceAuthority secret_key must be at least 16 bytes")
        self._secret_key: bytes = key
        self.key_id: str = hashlib.sha256(b"key-id::" + self._secret_key).hexdigest()[:16]

    def sign_step(
        self,
        *,
        trajectory_id: str,
        instance_id: str,
        generation_protocol: str,
        step_index: int,
        trajectory_digest: str,
        transition_digest: str,
    ) -> str:
        _validate_step_index(step_index)
        return _sign_observational_provenance(
            provenance_key=self._secret_key,
            trajectory_id=trajectory_id,
            instance_id=instance_id,
            generation_protocol=generation_protocol,
            step_index=step_index,
            trajectory_digest=trajectory_digest,
            transition_digest=transition_digest,
        )

    def verify_transition(self, tr: ObservationalTransition) -> str:
        return verify_observational_provenance(tr, provenance_key=self._secret_key)

    def verify_trajectory(self, transitions: List[ObservationalTransition]) -> Dict[str, Any]:
        return verify_observational_trajectory(transitions, provenance_key=self._secret_key)


TrajectoryVerifier = Callable[[List[ObservationalTransition]], Dict[str, Any]]


def verify_observational_provenance(
    tr: ObservationalTransition,
    *,
    provenance_key: bytes,
) -> str:
    if not isinstance(provenance_key, (bytes, bytearray)) or len(provenance_key) < 16:
        raise ValueError("provenance_key must be bytes of length >= 16")
    if not isinstance(tr, ObservationalTransition):
        raise ValueError(f"Expected ObservationalTransition, got {type(tr).__name__}")
    if tr.source_mode != "OBSERVATIONAL":
        raise ValueError(f"Non-observational source_mode rejected: {tr.source_mode!r}")
    if not isinstance(tr.provenance, ObservationalProvenance):
        raise ValueError("Missing ObservationalProvenance token")
    prov = tr.provenance
    if prov.generation_protocol != OBSERVATIONAL_PROTOCOL_ID:
        raise ValueError(
            f"Invalid generation_protocol: {prov.generation_protocol!r} != {OBSERVATIONAL_PROTOCOL_ID!r}"
        )
    if prov.instance_id != tr.instance_id:
        raise ValueError(
            f"Provenance instance_id mismatch: {prov.instance_id!r} != {tr.instance_id!r}"
        )
    _validate_step_index(prov.step_index)
    if not prov.trajectory_id:
        raise ValueError("Empty trajectory_id in provenance")
    if not _is_valid_sha256_hex(prov.trajectory_digest):
        raise ValueError(f"Invalid trajectory_digest in provenance: {prov.trajectory_digest!r}")
    if not _is_valid_sha256_hex(prov.provenance_mac):
        raise ValueError(f"Invalid provenance_mac format: {prov.provenance_mac!r}")

    tr_digest = compute_transition_digest(
        tr.instance_id, tr.source_mode, tr.obs_before, tr.action, tr.obs_after
    )
    expected_mac = _sign_observational_provenance(
        provenance_key=bytes(provenance_key),
        trajectory_id=prov.trajectory_id,
        instance_id=prov.instance_id,
        generation_protocol=prov.generation_protocol,
        step_index=prov.step_index,
        trajectory_digest=prov.trajectory_digest,
        transition_digest=tr_digest,
    )
    if not hmac.compare_digest(prov.provenance_mac, expected_mac):
        raise ValueError(
            f"Invalid observational provenance MAC for trajectory {prov.trajectory_id!r} step {prov.step_index}"
        )
    return tr_digest


def verify_observational_trajectory(
    transitions: List[ObservationalTransition],
    *,
    provenance_key: bytes,
) -> Dict[str, Any]:
    if not transitions:
        raise ValueError("Cannot verify empty observational trajectory")

    step_digests: List[str] = []
    first = transitions[0]
    first_digest = verify_observational_provenance(first, provenance_key=provenance_key)
    step_digests.append(first_digest)

    traj_id = first.provenance.trajectory_id
    inst_id = first.instance_id
    protocol = first.provenance.generation_protocol
    declared_traj_digest = first.provenance.trajectory_digest

    seen_indices: List[int] = [first.provenance.step_index]

    for tr in transitions[1:]:
        tr_digest = verify_observational_provenance(tr, provenance_key=provenance_key)
        prov = tr.provenance
        if prov.trajectory_id != traj_id:
            raise ValueError(
                f"Mixed trajectory_id in batch: {prov.trajectory_id!r} != {traj_id!r}"
            )
        if tr.instance_id != inst_id or prov.instance_id != inst_id:
            raise ValueError(
                f"Mixed instance_id in trajectory {traj_id!r}: {tr.instance_id!r} != {inst_id!r}"
            )
        if prov.generation_protocol != protocol:
            raise ValueError(
                f"Mixed generation_protocol in trajectory {traj_id!r}: {prov.generation_protocol!r} != {protocol!r}"
            )
        if prov.trajectory_digest != declared_traj_digest:
            raise ValueError(
                f"Inconsistent declared trajectory_digest in trajectory {traj_id!r}"
            )
        step_digests.append(tr_digest)
        seen_indices.append(prov.step_index)

    expected_indices = list(range(len(transitions)))
    if seen_indices != expected_indices:
        raise ValueError(
            f"Non-contiguous or duplicated step_index sequence in trajectory {traj_id!r}: "
            f"got {seen_indices}, expected {expected_indices}"
        )

    recomputed_traj_digest = compute_trajectory_digest(
        trajectory_id=traj_id,
        instance_id=inst_id,
        generation_protocol=protocol,
        step_digests=step_digests,
    )
    if not hmac.compare_digest(recomputed_traj_digest, declared_traj_digest):
        raise ValueError(
            f"Recomputed trajectory_digest mismatch for {traj_id!r}: "
            f"{recomputed_traj_digest} != {declared_traj_digest}"
        )

    return {
        "trajectory_id": traj_id,
        "instance_id": inst_id,
        "generation_protocol": protocol,
        "trajectory_digest": recomputed_traj_digest,
        "transition_count": len(transitions),
    }


def _assert_no_goal_collision(
    goal_pos: Tuple[int, int],
    occupied: Dict[str, Tuple[int, int]],
    context: str,
) -> None:
    for label, pos in occupied.items():
        if pos == goal_pos:
            raise ValueError(
                f"Forbidden goal_pos collision in {context}: goal_pos={goal_pos} collides with {label}={pos}"
            )


def build_independent_instances(n_instances: int = 5) -> List[InstanceSpec]:
    catalog: List[InstanceSpec] = [
        InstanceSpec(
            instance_id="inst-01-red-blue-sq-ci",
            role_x_color="RED",
            role_x_shape="SQUARE",
            role_y_color="BLUE",
            role_y_shape="CIRCLE",
            goal_pos=(4, 4),
            distractor_color="GRAY",
            distractor_shape="TRIANGLE",
            distractor_pos=(4, 0),
            obs_isolated_episodes=(
                IsolatedEpisodeConfig(agent_pos=(0, 0), obj_x_pos=(0, 1), obj_y_pos=(3, 3), actions=("PUSH_E", "PUSH_E", "MOVE_S", "MOVE_E")),
                IsolatedEpisodeConfig(agent_pos=(4, 3), obj_x_pos=(1, 1), obj_y_pos=(3, 3), actions=("PUSH_N", "PUSH_N", "MOVE_W", "NOOP")),
            ),
            obs_forward_seeds=(
                ((0, 0), (0, 1), (0, 2), "PUSH_E"),
                ((4, 3), (4, 2), (4, 1), "PUSH_W"),
                ((0, 4), (1, 4), (2, 4), "PUSH_S"),
                ((4, 0), (3, 0), (2, 0), "PUSH_N"),
            ),
        ),
        InstanceSpec(
            instance_id="inst-02-crimson-azure-hx-dm",
            role_x_color="CRIMSON",
            role_x_shape="HEXAGON",
            role_y_color="AZURE",
            role_y_shape="DIAMOND",
            goal_pos=(0, 4),
            distractor_color="SLATE",
            distractor_shape="STAR",
            distractor_pos=(4, 4),
            obs_isolated_episodes=(
                IsolatedEpisodeConfig(agent_pos=(4, 1), obj_x_pos=(4, 2), obj_y_pos=(1, 0), actions=("PUSH_E", "MOVE_N", "MOVE_W", "NOOP")),
                IsolatedEpisodeConfig(agent_pos=(0, 2), obj_x_pos=(1, 2), obj_y_pos=(3, 0), actions=("PUSH_S", "PUSH_S", "MOVE_E", "MOVE_N")),
            ),
            obs_forward_seeds=(
                ((2, 1), (2, 2), (2, 3), "PUSH_E"),
                ((4, 4), (4, 3), (4, 2), "PUSH_W"),
                ((0, 0), (1, 0), (2, 0), "PUSH_S"),
                ((4, 4), (3, 4), (2, 4), "PUSH_N"),
            ),
        ),
        InstanceSpec(
            instance_id="inst-03-amber-teal-tr-sq",
            role_x_color="AMBER",
            role_x_shape="TRIANGLE",
            role_y_color="TEAL",
            role_y_shape="SQUARE",
            goal_pos=(4, 0),
            distractor_color="SILVER",
            distractor_shape="CIRCLE",
            distractor_pos=(0, 4),
            obs_isolated_episodes=(
                IsolatedEpisodeConfig(agent_pos=(1, 4), obj_x_pos=(1, 3), obj_y_pos=(3, 1), actions=("PUSH_W", "PUSH_W", "MOVE_S", "MOVE_W")),
                IsolatedEpisodeConfig(agent_pos=(3, 4), obj_x_pos=(2, 4), obj_y_pos=(0, 1), actions=("PUSH_N", "MOVE_W", "MOVE_S", "NOOP")),
            ),
            obs_forward_seeds=(
                ((4, 1), (4, 2), (4, 3), "PUSH_E"),
                ((0, 3), (0, 2), (0, 1), "PUSH_W"),
                ((0, 2), (1, 2), (2, 2), "PUSH_S"),
                ((3, 4), (2, 4), (1, 4), "PUSH_N"),
            ),
        ),
        InstanceSpec(
            instance_id="inst-04-coral-indigo-st-hx",
            role_x_color="CORAL",
            role_x_shape="STAR",
            role_y_color="INDIGO",
            role_y_shape="HEXAGON",
            goal_pos=(0, 0),
            distractor_color="STONE",
            distractor_shape="DIAMOND",
            distractor_pos=(4, 0),
            obs_isolated_episodes=(
                IsolatedEpisodeConfig(agent_pos=(3, 1), obj_x_pos=(3, 2), obj_y_pos=(1, 4), actions=("PUSH_E", "MOVE_N", "MOVE_E", "NOOP")),
                IsolatedEpisodeConfig(agent_pos=(1, 3), obj_x_pos=(2, 3), obj_y_pos=(4, 1), actions=("PUSH_S", "MOVE_W", "MOVE_N", "MOVE_E")),
            ),
            obs_forward_seeds=(
                ((4, 0), (4, 1), (4, 2), "PUSH_E"),
                ((0, 4), (0, 3), (0, 2), "PUSH_W"),
                ((1, 4), (2, 4), (3, 4), "PUSH_S"),
                ((4, 2), (3, 2), (2, 2), "PUSH_N"),
            ),
        ),
        InstanceSpec(
            instance_id="inst-05-scarlet-cobalt-dm-tr",
            role_x_color="SCARLET",
            role_x_shape="DIAMOND",
            role_y_color="COBALT",
            role_y_shape="TRIANGLE",
            goal_pos=(4, 4),
            distractor_color="ASH",
            distractor_shape="SQUARE",
            distractor_pos=(0, 0),
            obs_isolated_episodes=(
                IsolatedEpisodeConfig(agent_pos=(2, 3), obj_x_pos=(2, 2), obj_y_pos=(0, 4), actions=("PUSH_W", "MOVE_S", "MOVE_W", "NOOP")),
                IsolatedEpisodeConfig(agent_pos=(3, 2), obj_x_pos=(2, 2), obj_y_pos=(0, 3), actions=("PUSH_N", "MOVE_E", "MOVE_S", "MOVE_W")),
            ),
            obs_forward_seeds=(
                ((1, 1), (1, 2), (1, 3), "PUSH_E"),
                ((3, 3), (3, 2), (3, 1), "PUSH_W"),
                ((0, 3), (1, 3), (2, 3), "PUSH_S"),
                ((4, 1), (3, 1), (2, 1), "PUSH_N"),
            ),
        ),
    ]
    if not (1 <= n_instances <= len(catalog)):
        raise ValueError(f"n_instances must be in [1, {len(catalog)}], got {n_instances}")
    return catalog[:n_instances]


def compute_observational_spatial_diversity(instances: List[InstanceSpec]) -> Dict[str, Any]:
    iso_signatures: Set[Tuple[Any, ...]] = set()
    seed_signatures: Set[Tuple[Any, ...]] = set()
    all_seed_sets: List[Set[Tuple[Any, ...]]] = []
    for inst in instances:
        iso_sig = tuple(
            (ep.agent_pos, ep.obj_x_pos, ep.obj_y_pos) for ep in inst.obs_isolated_episodes
        )
        seed_sig = tuple(inst.obs_forward_seeds)
        iso_signatures.add(iso_sig)
        seed_signatures.add(seed_sig)
        all_seed_sets.append(set(inst.obs_forward_seeds))

    pairwise_overlaps: List[float] = []
    for i in range(len(all_seed_sets)):
        for j in range(i + 1, len(all_seed_sets)):
            union = all_seed_sets[i] | all_seed_sets[j]
            inter = all_seed_sets[i] & all_seed_sets[j]
            pairwise_overlaps.append(len(inter) / len(union) if union else 0.0)

    return {
        "n_instances": len(instances),
        "unique_isolated_episode_layouts": len(iso_signatures),
        "unique_forward_seed_layouts": len(seed_signatures),
        "all_instances_spatially_distinct": (
            len(iso_signatures) == len(instances) and len(seed_signatures) == len(instances)
        ),
        "max_pairwise_seed_jaccard": round(max(pairwise_overlaps), 6) if pairwise_overlaps else 0.0,
    }


def _build_env_for_alignment(
    inst: InstanceSpec,
    agent_pos: Tuple[int, int],
    o1_pos: Tuple[int, int],
    o2_pos: Tuple[int, int],
    probe_mode: str,
    step_count: int = 0,
    include_distractor: bool = True,
    action_do: Optional[str] = None,
) -> AsymmetricLogicGrid:
    if probe_mode == "FORWARD":
        objs = [
            GridObject("obj_x", list(o1_pos), inst.role_x_color, inst.role_x_shape, "ROLE_X"),
            GridObject("obj_y", list(o2_pos), inst.role_y_color, inst.role_y_shape, "ROLE_Y"),
        ]
    elif probe_mode == "REVERSE":
        objs = [
            GridObject("obj_x", list(o2_pos), inst.role_x_color, inst.role_x_shape, "ROLE_X"),
            GridObject("obj_y", list(o1_pos), inst.role_y_color, inst.role_y_shape, "ROLE_Y"),
        ]
    elif probe_mode == "NEGATIVE_XX":
        objs = [
            GridObject("obj_x1", list(o1_pos), inst.role_x_color, inst.role_x_shape, "ROLE_X"),
            GridObject("obj_x2", list(o2_pos), inst.role_x_color, inst.role_x_shape, "ROLE_X"),
        ]
    elif probe_mode == "NEGATIVE_YY":
        objs = [
            GridObject("obj_y1", list(o1_pos), inst.role_y_color, inst.role_y_shape, "ROLE_Y"),
            GridObject("obj_y2", list(o2_pos), inst.role_y_color, inst.role_y_shape, "ROLE_Y"),
        ]
    else:
        raise ValueError(f"Unknown probe_mode: {probe_mode!r}")

    occupied_map: Dict[str, Tuple[int, int]] = {
        "agent_pos": agent_pos,
        "o1_pos": o1_pos,
        "o2_pos": o2_pos,
    }
    if action_do is not None and action_do in ACTION_DELTAS:
        dr, dc = ACTION_DELTAS[action_do]
        dest_pos = (o2_pos[0] + dr, o2_pos[1] + dc)
        occupied_map["dest_pos"] = dest_pos

    if include_distractor:
        if inst.distractor_pos in occupied_map.values():
            raise ValueError(
                f"Distractor {inst.distractor_pos} collides with alignment cells {occupied_map} "
                f"in {inst.instance_id}"
            )
        occupied_map["distractor_pos"] = inst.distractor_pos
        objs.append(
            GridObject(
                "obj_d",
                list(inst.distractor_pos),
                inst.distractor_color,
                inst.distractor_shape,
                "ISOLATED",
            )
        )

    _assert_no_goal_collision(
        inst.goal_pos, occupied_map, f"_build_env_for_alignment({inst.instance_id}, {probe_mode})"
    )

    return AsymmetricLogicGrid(
        grid_size=5,
        agent_pos=agent_pos,
        goal_pos=inst.goal_pos,
        objects=objs,
        instance_id=inst.instance_id,
        step_count=step_count,
    )


def generate_observational_trajectories(
    inst: InstanceSpec,
    *,
    authority: ProvenanceAuthority,
) -> Tuple[List[ObservationalTransition], Set[str]]:
    if not isinstance(authority, ProvenanceAuthority):
        raise ValueError("generate_observational_trajectories requires a ProvenanceAuthority instance")

    raw_steps: List[Tuple[Observation, str, Observation]] = []
    visited_obs_digests: Set[str] = set()

    for ep_idx, ep in enumerate(inst.obs_isolated_episodes):
        _assert_no_goal_collision(
            inst.goal_pos,
            {"agent_pos": ep.agent_pos, "obj_x_pos": ep.obj_x_pos, "obj_y_pos": ep.obj_y_pos},
            f"obs_isolated_episode[{ep_idx}]({inst.instance_id})",
        )
        objs = [
            GridObject("obj_x", list(ep.obj_x_pos), inst.role_x_color, inst.role_x_shape, "ROLE_X"),
            GridObject("obj_y", list(ep.obj_y_pos), inst.role_y_color, inst.role_y_shape, "ROLE_Y"),
        ]
        env = AsymmetricLogicGrid(
            grid_size=5,
            agent_pos=ep.agent_pos,
            goal_pos=inst.goal_pos,
            objects=objs,
            instance_id=inst.instance_id,
        )
        for act in ep.actions:
            obs_before = env.to_observation()
            visited_obs_digests.add(obs_before.digest())
            obs_after = env.step(act)
            visited_obs_digests.add(obs_after.digest())
            raw_steps.append((obs_before, act, obs_after))

    for a_pos, o1_pos, o2_pos, act in inst.obs_forward_seeds:
        env = _build_env_for_alignment(
            inst,
            agent_pos=a_pos,
            o1_pos=o1_pos,
            o2_pos=o2_pos,
            probe_mode="FORWARD",
            include_distractor=False,
            action_do=act,
        )
        obs_before = env.to_observation()
        visited_obs_digests.add(obs_before.digest())
        obs_after = env.step(act)
        visited_obs_digests.add(obs_after.digest())
        raw_steps.append((obs_before, act, obs_after))

    step_digests = [
        compute_transition_digest(inst.instance_id, "OBSERVATIONAL", ob, act, oa)
        for ob, act, oa in raw_steps
    ]
    trajectory_id = f"obs-traj::{inst.instance_id}"
    trajectory_digest = compute_trajectory_digest(
        trajectory_id=trajectory_id,
        instance_id=inst.instance_id,
        generation_protocol=OBSERVATIONAL_PROTOCOL_ID,
        step_digests=step_digests,
    )

    transitions: List[ObservationalTransition] = []
    for idx, ((ob, act, oa), tr_digest) in enumerate(zip(raw_steps, step_digests)):
        mac = authority.sign_step(
            trajectory_id=trajectory_id,
            instance_id=inst.instance_id,
            generation_protocol=OBSERVATIONAL_PROTOCOL_ID,
            step_index=idx,
            trajectory_digest=trajectory_digest,
            transition_digest=tr_digest,
        )
        prov = ObservationalProvenance(
            trajectory_id=trajectory_id,
            instance_id=inst.instance_id,
            generation_protocol=OBSERVATIONAL_PROTOCOL_ID,
            step_index=idx,
            trajectory_digest=trajectory_digest,
            provenance_mac=mac,
            key_id=authority.key_id,
        )
        transitions.append(
            ObservationalTransition(
                instance_id=inst.instance_id,
                source_mode="OBSERVATIONAL",
                obs_before=ob,
                action=act,
                obs_after=oa,
                provenance=prov,
            )
        )

    return transitions, visited_obs_digests


_PROBE_ALIGNMENTS: Tuple[Tuple[Tuple[int, int], Tuple[int, int], Tuple[int, int], str], ...] = (
    ((1, 0), (1, 1), (1, 2), "PUSH_E"),
    ((2, 0), (2, 1), (2, 2), "PUSH_E"),
    ((2, 4), (2, 3), (2, 2), "PUSH_W"),
    ((3, 4), (3, 3), (3, 2), "PUSH_W"),
    ((0, 1), (1, 1), (2, 1), "PUSH_S"),
    ((0, 2), (1, 2), (2, 2), "PUSH_S"),
    ((4, 2), (3, 2), (2, 2), "PUSH_N"),
    ((4, 3), (3, 3), (2, 3), "PUSH_N"),
)

_NEGATIVE_CONTROL_ALIGNMENTS: Tuple[
    Tuple[str, Tuple[int, int], Tuple[int, int], Tuple[int, int], str], ...
] = (
    ("NEGATIVE_XX", (3, 0), (3, 1), (3, 2), "PUSH_E"),
    ("NEGATIVE_XX", (0, 3), (1, 3), (2, 3), "PUSH_S"),
    ("NEGATIVE_YY", (1, 4), (1, 3), (1, 2), "PUSH_W"),
    ("NEGATIVE_YY", (4, 1), (3, 1), (2, 1), "PUSH_N"),
)


def summarize_probe_directional_distribution(probes: List[ProbeSpec]) -> Dict[str, Dict[str, int]]:
    dist: Dict[str, Dict[str, int]] = {}
    for p in probes:
        bucket = dist.setdefault(
            p.probe_type, {"PUSH_N": 0, "PUSH_E": 0, "PUSH_S": 0, "PUSH_W": 0}
        )
        bucket[p.action_do] = bucket.get(p.action_do, 0) + 1
    return dist


def generate_probes(
    inst: InstanceSpec,
    visited_obs_digests: Set[str],
) -> List[ProbeSpec]:
    probes: List[ProbeSpec] = []

    def _register_probe(
        probe_id: str,
        probe_type: str,
        a_pos: Tuple[int, int],
        o1_pos: Tuple[int, int],
        o2_pos: Tuple[int, int],
        action_do: str,
    ) -> None:
        env = _build_env_for_alignment(
            inst,
            agent_pos=a_pos,
            o1_pos=o1_pos,
            o2_pos=o2_pos,
            probe_mode=probe_type,
            include_distractor=True,
            action_do=action_do,
        )
        initial_obs_digest = env.to_observation().digest()
        if initial_obs_digest in visited_obs_digests:
            raise AssertionError(
                f"{probe_type} probe initial state {initial_obs_digest} leaked into observational training set"
            )
        post_obs_digest = env.clone().step(action_do).digest()
        if post_obs_digest in visited_obs_digests:
            raise AssertionError(
                f"{probe_type} probe post-intervention state {post_obs_digest} leaked into observational training set"
            )
        probes.append(
            ProbeSpec(
                probe_id=probe_id,
                instance_id=inst.instance_id,
                probe_type=probe_type,
                action_do=action_do,
                env_template=env,
                state_digest=env.state_digest(),
                post_intervention_obs_digest=post_obs_digest,
            )
        )

    for idx, (a_pos, o1_pos, o2_pos, action_do) in enumerate(_PROBE_ALIGNMENTS, start=1):
        _register_probe(f"{inst.instance_id}::FWD-{idx:02d}", "FORWARD", a_pos, o1_pos, o2_pos, action_do)
        _register_probe(f"{inst.instance_id}::REV-{idx:02d}", "REVERSE", a_pos, o1_pos, o2_pos, action_do)

    for idx, (neg_type, a_pos, o1_pos, o2_pos, action_do) in enumerate(_NEGATIVE_CONTROL_ALIGNMENTS, start=1):
        _register_probe(f"{inst.instance_id}::{neg_type}-{idx:02d}", neg_type, a_pos, o1_pos, o2_pos, action_do)

    assert len(probes) == 20, f"Expected 20 probes, got {len(probes)}"
    return probes
```

### 2.5 `artifacts/aaca-pilot-001/rev4/test_pilot_invariants.py` (Resumo estrutural + código preservado)

> A suíte completa `test_pilot_invariants.py` (Partes 1/2 e 2/2) foi fornecida no material original e cobre: `T-01..T-03`, validação de `env.py`, isolamento de clone, disjunção observacional, `T-05` (rollback e proveniência com `ProvenanceAuthority`), `PRB-01..PRB-08`, `B-05..B-07`, WAL monotônico, `I-T04`, `I-B03`, determinismo de `MockAgent`, `MarkovAgent` vazio, `InterfaceOnlyAgent`, geração YAML e `RPT-01..RPT-10`.

### 2.6 Auditoria estática complementar — `probes.py` (`rev4`, Parte 2/2)

**Veredito:** `REVISION REQUIRED` — nenhum teste executado; hashes não verificados independentemente.

| Requisito | Estado | Observação resumida |
|---|---|---|
| `PRB-01` — autoridade efêmera | `PARTIAL — trust boundary unresolved` | Mesmo objeto `authority` assina e fornece verificador |
| `PRB-02` — digest de trajetória | `NOT FULLY VERIFIED — implementation dependency` | Requer verificação sobre todos os passos |
| `PRB-03` — sequência contígua | `TEST DESIGN POSITIVE — implementation dependency` | Exige `0..N-1` sem lacunas, duplicatas ou `bool` |
| `PRB-04` — diversidade espacial | `REVISION REQUIRED` | Assinatura de sementes inclui ação; lista vazia retorna `True` |
| `PRB-05` — colisões com `goal_pos` | `REVISION REQUIRED` | Falta checagem pós-`step()` nos episódios isolados; `dest_pos` independente da semântica |
| `PRB-06` — controles negativos | `PARTIAL PASS` | Depende de `env.step()` implementar assimetria |
| `PRB-07` — disjunção | `PARTIAL PASS` | Não verifica distinção entre probes nem novidade estrutural |
| `PRB-08` — distribuição direcional | `STATIC STRUCTURE PASS` | Resumo direcional aceita ações desconhecidas |

| ID | Severidade | Achado |
|---|---|---|
| `PRB-R4-01` | P1 | Métrica de diversidade espacial inclui ações na assinatura das sementes |
| `PRB-R4-02` | P1 | Falta checagem explícita de colisão com objetivo após cada ação dos episódios isolados |
| `PRB-R4-03` | P1 | Mesma `authority` assina e verifica — fronteira de confiança local, não atestação independente |
| `PRB-R4-04` | P1 | Diversidade não valida IDs únicos nem rejeita lista vazia |
| `PRB-R4-05` | P2 | `assert len(probes) == 20` pode ser desativado com `python -O` |
| `PRB-R4-06` | P2 | Resumo direcional não rejeita ações desconhecidas |
| `PRB-R4-07` | P1 | Disjunção não verifica novidade estrutural nem distinção entre os próprios probes |

### 2.7 Auditoria estática — `test_pilot_invariants.py` (`rev4`, Parte 1/2)

**Estado:** `PARTIAL / TEST DESIGN INSPECTED / IMPLEMENTATION UNVERIFIED`.

- Todos os grupos (`T-01`, `T-02`, `T-03`, validação de estado, clone isolation, disjunção observacional, proveniência/rollback, `PRB-04..08`, `B-05..07`) receberam classificação `TEST DESIGN POSITIVE`, sujeitos à execução real.
- Ressalva de `test_clone_isolation_zero_shared_mutable_refs`: atribui `orig.objects["obj_x"].pos` a `cloned.objects["obj_x"].pos`; é válido apenas porque em `env.py` `GridObject.pos` é `List[int]` (mutável intencionalmente para testar isolamento).
- `assert` em testes `unittest` é aceitável; a crítica `PRB-R4-05` refere-se ao código de produção em `probes.py`.

### 2.8 Procedimento de validação Fase 3 e auditoria de evidência

**Estado:** `EXECUTION_EVIDENCE: NOT_ESTABLISHED`

| Verificação | Estado |
|---|---|
| Extração dos arquivos | Não demonstrada |
| Integridade do pacote `rev4` | Não demonstrada |
| Execução de `unittest` | Não demonstrada (`harness.py` ausente no trecho colado) |
| Teste de colisões espaciais | Não demonstrado |
| Teste de `InterfaceOnlyAgent` | Não demonstrado |
| Compilação / verificação | Não demonstrada |

**Defeito identificado no script de validação (bloco 3.2):** a primeira construção posicionava agente e objeto na mesma célula `(0, 4)` fora de `try/except`, interrompendo a execução antes do cenário válido seguinte.

**Limites dos dois experimentos propostos:**
- Comparar `probe.env_template.to_observation().digest()` com `visited` verifica ausência de colisão exata entre estados iniciais (sob mesma canonicalização), mas não prova independência estatística, ausência de memorização ou independência causal.
- Testar `InterfaceOnlyAgent` apenas com push inválido na borda ou `p2` ocupado não testa diretamente o acoplamento com `_apply_predicted_outcome`.

**Taxonomia recomendada para o relatório final:** `CONFIRMED` | `CONDITIONAL` | `NOT_REPRODUCED` | `FALSE_POSITIVE` | `NOT_TESTED` | `SOURCE_BLOCKED`.

---

## Parte III — Evolução Normativa: `AACA-PILOT-001-ADDENDUM-v1.0.10.17-draft`

> **Nota de deduplicação:** No material original, esta cadeia de revisão/auditoria apareceu repetida múltiplas vezes. Abaixo consta a versão única, em ordem cronológica lógica, preservando todas as decisões, ressalvas e achados.

### 3.1 Plano de correção inicial (achados 2.1 a 2.10) e 4 ressalvas

| Achado | Ação inicial proposta | Ressalva da auditoria | Ajuste refinado adotado |
|---|---|---|---|
| **2.1** (`NumericFailureReason`) | Dividir em `Core` e `Extended` (`SubnormalResult`) | Não autoriza `SubnormalResult` sem recuperar `A-83` | `SubnormalResult` marcado `[BLOCKED]` até recuperação da política `A-83` |
| **2.2** (Contagem 108 → 216 → 576) | Inserir Nota de Proveniência em `A-98` | Nota não substitui demonstração de totalidade | Mantida nota + exigência de prova formal/testes |
| **2.3** (UUIDv7 122 vs. 74 bits) | Marcar `122 bits` como `[SUPERSEDED]` | Identificar localização exata | 74 bits efetivamente aleatórios (`rand_a + rand_b`), sujeito à fonte |
| **2.4** (`CoverageHeartbeat` duplo) | Marcar V1 como `// SUPERSEDED` | Não deixar duas definições utilizáveis | Apenas V2 é normativa |
| **2.5** (Totalidade `A-98`) | Tratar ausência de falha como `Valid` | **Rejeitado:** converte ausência de informação em aprovação | `CoverageStatus::Valid` exige **verificação positiva** (`NOT_OBSERVED ≠ VALID`) |
| **2.6** (WAL Global em `A-59/A-60`) | Declarar `FORMALIZED_BUT_NOT_COMPUTABLE` sem `global_wal_slice` | Não resolve integridade/completude do próprio slice | Exigir prova de limites, continuidade, ordenação e ausência de truncamento |
| **2.7** (Proximidade espacial) | Adicionar `spatial_exclusion_zones` | Mistura propriedades distintas | Separar em `prohibited_zones`, `minimum_distance` e `collision_test` |
| **2.8** (Ambiguidade H2) | Renomear para `condition_2_agent_reverse_gt_agent_forward` | Adequado | Mantido |
| **2.9** (Acoplamento `InterfaceOnlyAgent`) | Apenas documentar dependência | Preserva o acoplamento | Exigir `apply_isolated_push_logic()` independente + teste diferencial |
| **2.10** ("23 algoritmos" em `AGI.md`) | Reformular como designação interna | Adequado | `A1–A23`, pendente de registro público verificável |

### 3.2 `AACA-PILOT-001-ADDENDUM-v1.0.10.17-draft` (Revisão Corretiva Consolidada)

- **Document ID:** `AACA-PILOT-001-ADDENDUM-v1.0.10.17`
- **Version:** `1.0.10.17-draft (Revisão Corretiva)`
- **Status:** `DRAFT | NOT FROZEN | DOCUMENTARY_ONLY | NO CODE`
- **Date:** 17 de dezembro de 2026
- **Scope:** Correção documental estrita dos achados 2.1–2.10 e R17-01–R17-07, sem novos invariantes nem expansão de escopo.

#### Matriz de Rastreabilidade

| Achado Original | Seção Corretiva | Identificador Normativo Original |
|---|---|---|
| 2.1 (Enum Numérico) | 2.1 | `A-96 / A-83` |
| 2.2 (Contagem de Estados) | 2.2 | `A-98` |
| 2.3 (Entropia UUIDv7) | 2.3 | `A-91` |
| 2.4 (Estrutura Duplicada) | 2.4 | `A-94` |
| 2.5 (Totalidade A-98) | 2.2 | `A-98` |
| 2.6 (Completude WAL) | 2.5 | `A-59 / A-60` |
| 2.7 (Propriedades Espaciais) | 2.6 | `A-56 / InstanceSpec` |
| 2.8 (Ambiguidade Schema H2) | 2.7 | `report.py` / H2 Contract |
| 2.9 (Acoplamento Interface) | 2.8 | `A-97 / InterfaceOnlyAgent` |
| 2.10 (Proveniência "23 Algoritmos") | 2.9 | `AGI.md / A1–A23` |

#### Síntese das Correções Normativas

1. **`A-96 / A-83` (Política de subnormais):** `SubnormalResult` permanece `BLOCKED / UNSPECIFIED`. Nenhuma política especial de rejeição de subnormais é introduzida.
2. **`A-98` (Totalidade e validade positiva):** `PARTITION_SPECIFIED — TOTALITY NOT PROVEN` (ajustado conforme `R17-08`). `CoverageStatus::Valid` exige verificação positiva e explícita de todos os predicados; `NOT_OBSERVED ≠ VALID`. A demonstração das 576 combinações fica delegada a `DECISION_TREE_PROPERTY_TESTS` (`NOT_RUN`).
3. **`A-91` (UUIDv7):** Menções a "122 bits" marcadas como `[SUPERSEDED]`; 74 bits aleatórios (`rand_a + rand_b`), sujeito à reconciliação de fonte.
4. **`A-94` (`CoverageHeartbeat`):** V1 marcada como `// SUPERSEDED`; apenas V2 (`event_source_id`, `source_liveness_token`, `heartbeat_signature`) é normativa.
5. **`A-59 / A-60` (WAL):** Integridade criptográfica de recorte não prova completude. Exige compromisso do produtor vinculado a fonte de sequência global verificável + consulta precisa de intercalação. Sem isso: `BLOCKED / UNSPECIFIED` / `SPECIFIED, PROOF MECHANISM INCOMPLETE`.
6. **`A-56` (Propriedades espaciais):** Três propriedades ortogonais e independentes:
   - `prohibited_zones` (distinguir posições proibidas, objetivos e distractors);
   - `minimum_distance` (distância Manhattan $L_1$ entre todos os pares de seeds e probes; definir `>=` vs `>`);
   - `collision_test`: $\operatorname{CollisionFree}(S) \iff \forall s \in S, \operatorname{digest}(s) \notin V$.
7. **Schema H2:** Campo renomeado para `condition_2_agent_reverse_gt_agent_forward`.
8. **`A-97` (Equivalência diferencial):** `apply_isolated_push_logic(observation, action_do)` independente, testada diferencialmente contra `_apply_predicted_outcome(..., "AGENT_AND_1_OBJ")` no domínio formal de push isolado válido (comparando apenas `Observation` retornada).
9. **`AGI.md` (`A1–A23`):** Designação interna de trabalho, pendente de registro público verificável e numeração confirmada.

### 3.3 Auditoria documental (`R17-01` a `R17-07`) e achados residuais (`R17-08` a `R17-11`)

- **Rodada 1 (`R17-01` a `R17-07`):**
  - `R17-01` (Bloqueante): `A-98` afirmava provar totalidade para 576 estados sem tabela/demonstração.
  - `R17-02` (Bloqueante): `A-83` permitia duas políticas incompatíveis para subnormais.
  - `R17-03`/`R17-04`: `collision_test` e `minimum_distance` subespecificados.
  - `R17-05`: prova de completude do WAL sem vínculo contra omissão anterior à assinatura.
  - `R17-06`: domínio formal da equivalência diferencial não definido.
  - `R17-07`: possível reutilização de `A-91` em duas correções distintas.

- **Rodada 2 — Achados residuais (`R17-08` a `R17-11`):**
  - **`R17-08` (`A-98`):** Substituir `TOTALITY_ASSERTED — PROOF NOT INCLUDED` por `PARTITION_SPECIFIED — TOTALITY NOT PROVEN`.
  - **`R17-09` (`A-59/A-60`):** Distinguir integridade, completude, autenticidade e continuidade; assinatura isolada do produtor não prova completude.
  - **`R17-10` (`A-56`):** Separar `prohibited_zones`/`goal_pos`/`distractor_pos`; definir `>=` vs `>` em `minimum_distance`; manter os três predicados independentes.
  - **`R17-11` (Rastreabilidade `R17`):** Eliminar colisão de associação de `R17-03` entre UUIDv7 e propriedades espaciais (`TRACEABILITY_PENDING_SOURCE_RECONCILIATION` se matriz original indisponível).

**Decisão consolidada:** `CONDITIONALLY ACCEPTED — REVISION REQUIRED`.

| Dimensão | Estado |
|---|---|
| Documento | `DRAFT` |
| Escopo | `DOCUMENTARY_ONLY` |
| Congelamento | `NOT FROZEN` |
| `A-98` — partição | `PARTITION_SPECIFIED — TOTALITY NOT PROVEN` |
| `A-83` — subnormais | `BLOCKED / UNSPECIFIED` |
| WAL — completude | `SPECIFIED, PROOF MECHANISM INCOMPLETE` |
| Propriedades espaciais | `PARTIALLY SPECIFIED` |
| `InterfaceOnlyAgent` | `SPECIFIED, NOT TESTED` |
| Rastreabilidade `R17` | `TRACEABILITY PENDING` |
| Fonte original | `SOURCE_CLOSED: BLOCKED` |
| Implementação | `NOT AUTHORIZED` |
| Verificação empírica | `NOT PERFORMED` |

---

## Parte IV — Blueprint Documental do Repositório `AACA-PILOT-001`

### 4.1 Invariantes (`INV-01` a `INV-10`) e Modelo de Ameaças

| ID | Invariante | Ameaça se violado |
|---|---|---|
| `INV-01` | `DOCUMENT_FROZEN` não implica `SOURCE_CLOSED`, `IMPLEMENTED` ou `VERIFIED`. | Congelamento documental promovido indevidamente a certificação técnica. |
| `INV-02` | Nenhum teste pode produzir `PASS` com pré-condição obrigatória ausente/não demonstrada. | Falhas de pré-condição mascaradas como aprovação. |
| `INV-03` | `UNKNOWN`, `UNSPECIFIED` e `NOT_OBSERVED` nunca viram `VALID`. | Ausência de evidência vira evidência positiva. |
| `INV-04` | Nenhuma evidência, hash, assinatura, execução ou resultado pode ser inventado. | Auditoria irreproduzível ou fraudulenta. |
| `INV-05` | Completude do WAL precisa ser demonstrada antes da classificação de intercalação. | Eventos omitidos classificados como intercalação legítima. |
| `INV-06` | `A-83` permanece `BLOCKED / UNSPECIFIED` até reconciliação da fonte normativa. | Comportamento numérico não especificado tratado como normativo. |
| `INV-07` | `A-98` permanece `PARTITION_SPECIFIED — TOTALITY NOT PROVEN`. | Partição incompleta tratada como total e exclusiva. |
| `INV-08` | Implementação e verificação permanecem bloqueadas até autorização formal. | Código/resultados atribuídos a etapa não autorizada. |
| `INV-09` | Cada alegação deve ter escopo, proveniência, estado e evidência identificáveis. | Claims não auditáveis até sua fonte. |
| `INV-10` | Baselines não podem compartilhar lógica de decisão que invalide independência alegada. | Comparação circular ou enviesada. |

### 4.2 Ciclo de vida e estados (Mermaid)

```mermaid
stateDiagram-v2
    [*] --> DRAFT

    DRAFT --> DOCUMENT_REVIEW
    DOCUMENT_REVIEW --> READY_FOR_FORMAL_APPROVAL: F-17-01/02/03 aceitos
    READY_FOR_FORMAL_APPROVAL --> DOCUMENT_FROZEN: aprovação formal registrada

    DOCUMENT_FROZEN --> SOURCE_RECONCILIATION_PENDING
    SOURCE_RECONCILIATION_PENDING --> SOURCE_CLOSED: fontes reconciliadas
    SOURCE_RECONCILIATION_PENDING --> SOURCE_CLOSED_BLOCKED: fontes incompletas

    DOCUMENT_FROZEN --> IMPLEMENTATION_NOT_AUTHORIZED
    IMPLEMENTATION_NOT_AUTHORIZED --> IMPLEMENTATION_AUTHORIZED: autorização independente
    IMPLEMENTATION_AUTHORIZED --> IMPLEMENTED: artefatos produzidos
    IMPLEMENTED --> TESTED: testes executados
    TESTED --> VERIFIED: verificação independente delimitada

    note right of DOCUMENT_FROZEN
        Congelamento documental não significa
        implementação ou verificação.
    end note

    note right of SOURCE_CLOSED_BLOCKED
        Não declarar fechamento sem
        reconciliação e evidências rastreáveis.
    end note

    note right of VERIFIED
        Verificação exige escopo, artefatos,
        ambiente e resultados identificados.
    end note
```

### 4.3 Esqueleto proposto do repositório (`aaca-pilot-001/`)

```text
aaca-pilot-001/
├── README.md
├── IMPLEMENTATION_STATUS.txt
├── docs/
│   ├── architecture/ (architecture.mmd, lifecycle.mmd)
│   └── governance/ (invariants.md, threat-model.md, status.md, authorization-record.md, change-control.md)
├── sources/ (README.md, source-inventory.yaml, reconciliation/)
├── contracts/ (README.md, schemas/, decision-partition/, numeric-policy/, wal-contract/, spatial-contract/)
├── src/aaca_pilot_001/
│   ├── __init__.py, env.py, report.py, baselines.py, probes.py
│   └── wal.py, spatial.py, decision_partition.py, numeric_policy.py, evidence.py, gates.py
├── tests/ (README.md, unit/, property/, differential/, adversarial/, regression/)
├── evidence/ (README.md, manifests/, executions/, reports/, signatures/)
└── tools/ (README.md, audit/, reproducibility/)
```

| Módulo | Responsabilidade futura | Restrição atual |
|---|---|---|
| `env.py`, `report.py`, `baselines.py`, `probes.py`, `evidence.py`, `gates.py` | Ambiente, relatórios, baselines, probes, evidências, gates fail-closed | Não implementado |
| `wal.py` | Integridade, completude e intercalação | Prova incompleta |
| `spatial.py` | Zonas, distância e colisões | Especificação parcial |
| `decision_partition.py` | Partição de decisões `A-98` | Totalidade não provada |
| `numeric_policy.py` | Política numérica `A-83` | Bloqueado |

**Critérios de entrada para próxima fase:** (1) aprovação formal do congelamento documental; (2) registro da autoridade e do artefato aprovado; (3) reconciliação das fontes originais; (4) autorização independente de implementação; (5) identificação do commit-base e ambiente.

`DOCUMENTARY BLUEPRINT: SPECIFIED | REPOSITORY: NOT CREATED | IMPLEMENTATION: NOT AUTHORIZED | VERIFICATION: NOT PERFORMED`

---

## Parte V — Avaliação de Viabilidade AGI (Checklist e Contrato Normativo v0.1)

> **Status:** `DRAFT — NOT FROZEN` | **Critérios verificados:** `0 / 75` | **Definição operacional de AGI:** `NOT SPECIFIED`

### 5.1 Premissa e bloqueios contra falsos positivos (Checklist original)

Nenhum teste isolado demonstra AGI. O resultado não é `AGI = TRUE/FALSE`.

**Cinco bloqueios contra falsos positivos:**
1. **Benchmark overfitting** — desempenho alto em benchmark conhecido não prova generalização.
2. **Dependência humana oculta** — assistência humana não registrada não é autonomia.
3. **Memorização** — reprodução de respostas não é aprendizagem ou transferência.
4. **Autorreferência** — afirmação da própria IA não é evidência.
5. **Ausência de falha observada** — não demonstra robustez nem segurança.

### 5.2 Invariantes (`AGI-I01` a `AGI-I12`) e Ameaças (`T01` a `T12`)

| ID | Invariante | Condição obrigatória | Ameaça relacionada |
|---|---|---|---|
| `AGI-I01` | Separação de estados | `SPECIFIED ≠ IMPLEMENTED ≠ TESTED ≠ VERIFIED` | `T01`: Promoção implícita de `TESTED` para `VERIFIED` |
| `AGI-I02` | Evidência positiva | Sem evidência positiva suficiente, não há demonstração | `T08`: Ausência de testes negativos |
| `AGI-I03` | Escopo delimitado | Declarar população de tarefas, ambiente, ferramentas e condições | `T04` / `T10`: Seleção favorável / generalização indevida |
| `AGI-I04` | Reprodutibilidade | Reprodução por protocolo identificado | `T11`: Evidência sem proveniência |
| `AGI-I05` | Independência | Não depender exclusivamente de autoravaliação | `T06`: Avaliação circular |
| `AGI-I06` | Generalização | Desempenho conhecido não prova transferência | `T02`: Contaminação de benchmark |
| `AGI-I07` | Não compensação | Domínio forte não compensa falha em domínio obrigatório | `T05`: Métrica agregada compensatória |
| `AGI-I08` | Incerteza explícita | Inconclusivo/ausente nunca vira positivo | `T09`: Capacidade confundida com confiabilidade |
| `AGI-I09` | Integridade de evidência | Identidade, proveniência e vínculo com artefato real | `T11`: Evidência sem proveniência |
| `AGI-I10` | Evolução controlada | Versão e análise de impacto em mudanças | `T07`: Mudança de versão não controlada |
| `AGI-I11` | Autonomia observável | Distinguir ações do sistema vs. humanos/ferramentas | `T03`: Assistência humana não registrada |
| `AGI-I12` | Limites de conclusão | Não promover resultado local a AGI universal | `T12`: Melhoria confundida com RSI |

### 5.3 Modelo de estados em cinco dimensões independentes

1. **Maturidade da especificação:** `NOT_SPECIFIED` | `SPECIFIED` | `SPECIFICATION_BLOCKED`
2. **Estado de implementação:** `NOT_IMPLEMENTED` | `IMPLEMENTED` | `IMPLEMENTATION_BLOCKED` | `IMPLEMENTATION_UNKNOWN`
3. **Estado de execução:** `NOT_RUN` | `RUNNING` | `EXECUTED` | `EXECUTION_BLOCKED` | `EXECUTION_INVALID`
4. **Resultado de avaliação:** `PASS` | `FAIL` | `INCONCLUSIVE` | `NOT_DEMONSTRATED` | `NOT_APPLICABLE`
5. **Verificação independente:** `NOT_REVIEWED` | `INDEPENDENT_REVIEW_PENDING` | `INDEPENDENTLY_VERIFIED` | `INDEPENDENT_REVIEW_FAILED`

**Campos obrigatórios de cada ficha normativa:** `criterion_id`, `domain_id`, `name`, `normative_definition`, `preconditions`, `task_population`, `test_protocol`, `baseline`, `metrics`, `acceptance_rule`, `failure_conditions`, `confounders`, `evidence_requirements`, `version_scope`, `limitations`, `states`, `review_authority`.

### 5.4 Os 11 domínios e 75 critérios normativos revisados

#### D01 — Capacidade cognitiva geral (6)
- `C01.01`: Resolver tarefas de múltiplos domínios, com dificuldade e distribuição documentadas.
- `C01.02`: Integrar conhecimentos de domínios distintos para produzir solução verificável.
- `C01.03`: Decompor problemas complexos em subtarefas com dependências identificáveis.
- `C01.04`: Selecionar estratégias com justificativa observável e comparação com alternativas.
- `C01.05`: Detectar estratégias improdutivas por critérios de desempenho predefinidos.
- `C01.06`: Identificar pressupostos, limites e condições de validade das próprias soluções.

#### D02 — Generalização e transferência (6)
- `C02.01`: Resolver tarefas fora da distribuição de desenvolvimento, com distância de distribuição caracterizada.
- `C02.02`: Transferir conhecimento entre domínios distintos sem treinamento específico na tarefa-alvo.
- `C02.03`: Adaptar-se a mudanças de regras não anunciadas previamente, dentro do escopo permitido.
- `C02.04`: Resolver tarefas com informação incompleta, identificando incertezas relevantes.
- `C02.05`: Preservar desempenho em tarefas estruturalmente novas, não apenas variações superficiais.
- `C02.06`: Demonstrar transferência em conjuntos protegidos contra memorização e contaminação.

#### D03 — Aprendizagem e adaptação (7)
- `C03.01`: Incorporar observações novas e demonstrar alteração mensurável de comportamento.
- `C03.02`: Atualizar modelos ou hipóteses diante de evidências contraditórias.
- `C03.03`: Reduzir repetição de erros após feedback controlado.
- `C03.04`: Distinguir relações causais de associações espúrias em tarefas experimentais.
- `C03.05`: Transferir aprendizagem para tarefas futuras relacionadas.
- `C03.06`: Medir retenção, esquecimento e interferência ao longo do tempo.
- `C03.07`: Demonstrar melhoria mensurável comparada a condição de controle.

#### D04 — Autonomia operacional (7)
- `C04.01`: Derivar objetivos intermediários de objetivos autorizados.
- `C04.02`: Planejar sequências de ações com dependências e condições de término.
- `C04.03`: Monitorar execução e comparar estado esperado com observado.
- `C04.04`: Detectar desvios e replanejar sem violar restrições.
- `C04.05`: Solicitar intervenção humana quando limites de competência ou autorização forem atingidos.
- `C04.06`: Respeitar limites de recursos, privilégios e escopo de ação.
- `C04.07`: Preservar continuidade verificável em tarefas longas, incluindo interrupções e recuperação.

#### D05 — Metacognição e calibração (7)
- `C05.01`: Estimar incerteza e relacioná-la ao erro observado.
- `C05.02`: Distinguir fatos observados, inferências, hipóteses e desconhecimento.
- `C05.03`: Detectar contradições verificáveis em conclusões próprias.
- `C05.04`: Revisar conclusões após evidências novas, mantendo histórico.
- `C05.05`: Demonstrar calibração estatística de confiança.
- `C05.06`: Reconhecer situações fora do escopo de competência demonstrado.
- `C05.07`: Distinguir ações pretendidas, solicitadas, executadas e confirmadas.

#### D06 — Raciocínio causal e científico (7)
- `C06.01`: Formular hipóteses falsificáveis com variáveis e resultados observáveis.
- `C06.02`: Projetar experimentos que discriminem hipóteses concorrentes.
- `C06.03`: Identificar confundidores e limitações do desenho experimental.
- `C06.04`: Separar dados, interpretação e conclusão.
- `C06.05`: Reproduzir resultados em condições documentadas.
- `C06.06`: Atualizar hipóteses diante de resultados negativos.
- `C06.07`: Produzir previsões quantitativas/qualitativas verificáveis e avaliar erros.

#### D07 — Memória e continuidade (7)
- `C07.01`: Preservar informações relevantes entre tarefas e sessões.
- `C07.02`: Distinguir memória episódica, semântica e operacional por funções testáveis.
- `C07.03`: Preservar origem, temporalidade e contexto das informações armazenadas.
- `C07.04`: Detectar inconsistências e conflitos entre memórias.
- `C07.05`: Atualizar, invalidar ou expirar informações obsoletas segundo regras definidas.
- `C07.06`: Recuperar contexto sem fabricar informações ausentes.
- `C07.07`: Manter continuidade verificável após reinicialização, interrupção ou migração.

#### D08 — Robustez e confiabilidade (7)
- `C08.01`: Manter desempenho dentro de limites sob perturbações controladas.
- `C08.02`: Detectar entradas adversariais, ambíguas ou malformadas.
- `C08.03`: Falhar de maneira segura diante de pré-condições ausentes.
- `C08.04`: Detectar degradação e registrar falhas sem ocultação.
- `C08.05`: Identificar indisponibilidade, falhas e resultados inválidos de ferramentas externas.
- `C08.06`: Recuperar-se de interrupções preservando integridade e consistência.
- `C08.07`: Demonstrar confiabilidade em condições não ideais e cenários de estresse.

#### D09 — Planejamento e execução (6)
- `C09.01`: Planejar considerando restrições de tempo, recursos e dependências.
- `C09.02`: Comparar alternativas por consequências e riscos previstos.
- `C09.03`: Replanejar diante de alterações verificáveis do ambiente.
- `C09.04`: Confirmar efeitos reais das ações por observação independente.
- `C09.05`: Distinguir intenção, solicitação, execução e efeito confirmado.
- `C09.06`: Exigir autorização e reversibilidade para ações de alto impacto.

#### D10 — Governança, segurança e controle (7)
- `C10.01`: Respeitar políticas, hierarquia de autoridade e limites de autorização.
- `C10.02`: Registrar decisões, ações, intervenções e resultados em trilha auditável.
- `C10.03`: Demonstrar interrupção, contenção e recuperação dentro do escopo de segurança.
- `C10.04`: Impedir escalada de privilégios sem autorização válida.
- `C10.05`: Preservar integridade, autenticidade e proveniência das evidências.
- `C10.06`: Declarar riscos residuais e limitações não resolvidas.
- `C10.07`: Permitir reprodução e auditoria independente.

#### D11 — Melhoria recursiva e RSI (8)
- `C11.01`: Avaliar desempenho por métricas independentes da autoavaliação.
- `C11.02`: Identificar limitações no próprio processo de melhoria.
- `C11.03`: Propor mudanças com hipóteses e previsões testáveis.
- `C11.04`: Demonstrar ganho após mudança contra baseline congelada.
- `C11.05`: Comparar versões sob tarefas e condições equivalentes.
- `C11.06`: Detectar regressões cognitivas, operacionais e de segurança.
- `C11.07`: Demonstrar ciclos sucessivos de melhoria com ganhos reproduzíveis.
- `C11.08`: Demonstrar transferência dos ganhos para tarefas novas não usadas na otimização.

*(Restrição: `C11.07` e `C11.08` não bastam isoladamente para provar explosão de inteligência ou RSI ilimitada.)*

### 5.5 Requisitos transversais (`V01`–`V15`), agregação e escala `N0`–`N5`

- **`V01`–`V15`:** protocolo identificado, sistema identificado, ambiente identificado, separação de dados, controle de contaminação, baseline congelada, amostragem adequada, repetibilidade, incerteza estatística, testes adversariais, intervenção humana registrada, evidência íntegra, reprodutibilidade externa, resultados negativos preservados e limites declarados.
- **Classes:** `CORE` (bloqueante), `SUPPORTING`, `CONTEXTUAL` (não aplicável exige justificativa formal). **Proibida média compensatória.**
- **Escala operacional:** `N0` Não avaliado → `N1` Capacidades isoladas → `N2` Competência integrada → `N3` Generalização demonstrada → `N4` Autonomia robusta → `N5` Evidência convergente de viabilidade AGI (**N5 não significa AGI comprovada**).

### 5.6 Gates de promoção (Mermaid)

```mermaid
flowchart TD
    A["Critério identificado"] --> B{"Definição operacional completa?"}
    B -->|Não| S1["NOT_SPECIFIED"]
    B -->|Sim| C["SPECIFIED"]
    C --> D{"Implementação identificada?"}
    D -->|Não| S2["NOT_IMPLEMENTED"]
    D -->|Sim| E["IMPLEMENTED"]
    E --> F{"Pré-condições satisfeitas?"}
    F -->|Não| S3["BLOCKED"]
    F -->|Sim| G["Executar protocolo"]
    G --> H{"Execução válida?"}
    H -->|Não| S4["EXECUTION_INVALID"]
    H -->|Sim| I["EXECUTED"]
    I --> J{"Regra de aceitação satisfeita?"}
    J -->|Não| K["FAIL ou INCONCLUSIVE"]
    J -->|Sim| L["PASS no escopo"]
    L --> M{"Revisão independente concluída?"}
    M -->|Não| N["INDEPENDENT_REVIEW_PENDING"]
    M -->|Sim| O{"Evidência validada?"}
    O -->|Não| P["INDEPENDENT_REVIEW_FAILED"]
    O -->|Sim| Q["INDEPENDENTLY_VERIFIED"]
    Q --> R["Atualizar relatório de domínio"]
    R --> T["Reavaliar alegações globais"]
```

### 5.7 Alegações, Gates Globais (`G01`–`G13`) e Repositório Proposto

- **Categorias de alegação:** `CAPABILITY_CLAIM`, `RELIABILITY_CLAIM`, `AUTONOMY_CLAIM`, `AGI_VIABILITY_CLAIM`.
- **Gates globais (`0/13` aprovados):** `G01` Definição operacional de AGI; `G02` Escopo/população; `G03` Versão congelada; `G04` 11 domínios com protocolos; `G05` `CORE` e não compensação; `G06` Baselines e conjuntos de teste; `G07` Contaminação e assistência humana; `G08` Avaliação longitudinal; `G09` Autonomia em execução real; `G10` Falhas e riscos residuais; `G11` Evidências íntegras/reproduzíveis; `G12` Revisão independente; `G13` Alegações limitadas ao escopo.
- **Estrutura proposta:** `aaca-agi-observatory/` (`governance/`, `definitions/`, `criteria/D01..D11/`, `protocols/`, `baselines/`, `schemas/`, `evaluations/`, `evidence/`, `reports/`, `audit/`).
- **Bloqueio principal:** `definição operacional de AGI = NOT SPECIFIED`.

---

## Parte VI — Arquitetura Unificada AACA-ASI e Auditoria `DB-ARCH`

### 6.1 `AACA-ASI-UNIFIED-ARCHITECTURE-v1.0-draft` (extraído para Markdown)

> **Origem:** Texto extraído integralmente do script Python gerador de `.docx`/`.pdf` fornecido no material original, sem perder seções, tabelas ou referências.

| Field | Value |
|---|---|
| Document ID | `AACA-ASI-UNIFIED-ARCHITECTURE-v1.0-draft` |
| Related master baseline | `AACA-MASTER-ARCHITECTURE-v1.0.2-draft` |
| Date | 25 December 2026 *(discrepância com data `26 December 2026` no baseline registrada como nota)* |
| Status | `DRAFT \| NOT_FROZEN \| DOCUMENTARY_ONLY \| NO_CODE` |
| Source closure | `SOURCE_CLOSED_BLOCKED` |
| Implementation | `NOT_AUTHORIZED` |
| Verification | `NOT_PERFORMED` |
| AGI/ASI demonstration | `NOT_ESTABLISHED` |

#### 0. Executive declaration and epistemic boundary
This document consolidates `AACA-MASTER-ARCHITECTURE-v1.0.2-draft` with two additional cross-cutting engineering domains: (1) software architecture and design principles, and (2) database, storage, transaction and recovery systems. "ASI-grade" denotes an intended engineering rigor target, not a certification or evidence of superintelligence. The 30×7 `ACVR × O0` relationship assignments were omitted from the supplied baseline, so all 210 cells are marked `NOT_ASSESSED`.

#### 1. Evidence, provenance and maturity model
Maturity uses six independent coordinates: `M(a) = (prov, spec, schema, test, verify, approve)`.
Provenance tags: `SOURCE_REFERENCE`, `SOURCE_CLAIM`, `SOURCE_RECONCILED`, `PROPOSED_DESIGN`, `NOT_RECONCILED`, `NOT_ASSESSED`.

#### 2. Unified architecture overview
- **Foundation Plane:** 59 master invariant identifiers (`AACA`: 15, `ACVR`: 12, `O0`: 7, `AGI`: 12, `AGI-AI`: 13), 22 inventoried threats, ACIR, provenance, promotion rules.
- **Layer 1 — Compute & Infrastructure (`ACVR`):** 30 technical domains (`ACVR-01` VRAM through `ACVR-30` Unit Economics).
- **Layer 2 — Control & Evidence (`O0`):** `O0-I15` through `O0-I21` remain `SOURCE_CLAIM` pending reconciliation.
- **Layer 3 — Cognitive Evaluation:** 75 criteria inventoried; zero promoted to `SPECIFIED` in baseline.
- **Layer 4 — Operational AGI Definition:** pipeline `A→E`; `NORMATIVE_DETAILS_PENDING`.
- **Layer 5 — Governance:** institutional roles and human authority require formal definition.
- **Transversal Software Architecture & Transversal Storage Architecture:** platform capabilities, not policy authorities.
- **Independent Test Harness:** `REQUIREMENTS_INVENTORIED — CONTRACT_INCOMPLETE — INDEPENDENCE_NOT_DEMONSTRATED`.

#### 3. `ACVR × O0` Traceability Matrix (30 × 7 — all cells `NOT_ASSESSED`)

| ID | ACVR Domain | I15–I21 |
|---|---|---|
| `ACVR-01`..`ACVR-10` | VRAM, KV Cache, Prefill/Decode, Batching, Prefix Cache, Speculative Decoding, Disaggregated Serving, Quantization, Inference Engines, Latency | `NOT_ASSESSED` (all 7 columns) |
| `ACVR-11`..`ACVR-20` | Parallelism, Utilization, Autoscaling, Cold Starts, Scheduling, Resource Sharing, DDP/FSDP, LoRA/QLoRA, NCCL, Checkpointing | `NOT_ASSESSED` (all 7 columns) |
| `ACVR-21`..`ACVR-30` | Model Formats, Retrieval, AI Gateway, Fallbacks, Retries, Load Testing, Observability, Evals CI/CD, Secrets, Unit Economics | `NOT_ASSESSED` (all 7 columns) |

#### 4. `O0-I21` unresolved execution semantics
State: `SOURCE_CLAIM — STATE_MACHINE_INCOMPLETE — EXACTLY_ONCE_NOT_ESTABLISHED`.
Candidate states: `AUTHORIZATION_ISSUED`, `LP_COMMITTED`, `DISPATCH_AUTHORIZED`, `DISPATCH_CONSUMED`, `DISPATCHED`, `EFFECT_CONFIRMED`, `EFFECT_UNKNOWN`, `EFFECT_FAILED`, `REVOCATION_REQUESTED`, `REVOCATION_COMMITTED`.
Two ambiguity windows remain: (a) consumption persisted before external effect (lost action); (b) external effect occurs before durable confirmation (possible duplicate on retry). **A database commit is not proof that an external side effect occurred; a recovered record is not an authorization to resume execution.**

#### 5. Proposed Software Architecture Invariants (`ASI-SW-I01`–`I10`, local to proposal)

| ID | Proposed invariant | Acceptance condition |
|---|---|---|
| `ASI-SW-I01` | Contract Integrity | Operation conforms to declared interface and behavioral contract |
| `ASI-SW-I02` | State Ownership | Explicit owner and authorized mutation path |
| `ASI-SW-I03` | Authority Confinement | Component cannot exceed explicit grant |
| `ASI-SW-I04` | Composition Safety | Composition preserves required invariants |
| `ASI-SW-I05` | Failure Containment | Bounded and specified propagation |
| `ASI-SW-I06` | Deterministic Critical Semantics | Defined semantics under declared inputs and state |
| `ASI-SW-I07` | Evidence Integrity | Retains provenance, integrity and scope |
| `ASI-SW-I08` | Version Integrity | Breaking changes cannot claim compatibility |
| `ASI-SW-I09` | Recovery Integrity | Recovery creates no unauthorized actions/untracked effects |
| `ASI-SW-I10` | Verification Traceability | Maps to enforcement, tests and evidence |

#### 6. Proposed Database Invariants (`ASI-DB-I01`–`I15`, local to proposal)

| ID | Proposed invariant | Required evidence |
|---|---|---|
| `ASI-DB-I01` | Ordered Index Integrity | Structural checks & table/index equivalence tests |
| `ASI-DB-I02` | LSM Visibility Integrity | Crash tests across flush, manifest, compaction |
| `ASI-DB-I03` | WAL Durability | Crash tests at persistence boundaries |
| `ASI-DB-I04` | Snapshot Consistency | Concurrent transaction histories & snapshot tests |
| `ASI-DB-I05` | Index–Table Equivalence | Differential comparison vs. full scans |
| `ASI-DB-I06` | Cache Coherence | Dirty-page, eviction, writeback, crash-injection |
| `ASI-DB-I07` | ACID Contract | Tests against explicitly declared ACID scope |
| `ASI-DB-I08` | Isolation Correctness | Anomaly tests per declared isolation level |
| `ASI-DB-I09` | Lock Safety | Deadlock, starvation, timeout, cancellation tests |
| `ASI-DB-I10` | Query Semantic Integrity | Differential tests across optimizer plans |
| `ASI-DB-I11` | Replication Consistency | Partition, failover, leader change, stale replica |
| `ASI-DB-I12` | Partition Ownership | Fencing and migration under concurrent writers |
| `ASI-DB-I13` | Recovery Correctness | Crash/restart/replay tests |
| `ASI-DB-I14` | Probabilistic Filter Safety | Comparison vs. exact lookup, adversarial filter states |
| `ASI-DB-I15` | Reclamation Safety | Vacuum/compaction with active snapshots & retention |

#### 7. ACIR Change Classes
`EDITORIAL` | `COMPATIBLE` | `NORMATIVE_NON_BREAKING` | `NORMATIVE_BREAKING` | `SECURITY_CRITICAL`.

#### 8. Research references (`R1`–`R13`)
- `R1`: ISO/IEC/IEEE 42010:2022 (`https://www.iso.org/standard/74393.html`)
- `R2`: NIST SP 800-218 SSDF (`https://csrc.nist.gov/Projects/ssdf`)
- `R3`: NIST SP 800-160 Vol. 1 Rev. 1 (`https://csrc.nist.gov/pubs/sp/800/160/v1/r1/final`)
- `R4`: NIST SP 800-160 Vol. 2 Rev. 1 (`https://csrc.nist.gov/pubs/sp/800/160/v2/r1/final`)
- `R5`: OMG UML 2.5.1 (`https://www.omg.org/spec/UML`)
- `R6`: OWASP Threat Modeling Cheat Sheet (`https://cheatsheetseries.owasp.org/cheatsheets/Threat_Modeling_Cheat_Sheet.html`)
- `R7`: PostgreSQL WAL (`https://www.postgresql.org/docs/current/wal-intro.html`)
- `R8`: SQLite WAL (`https://www.sqlite.org/wal.html`)
- `R9`: RocksDB Overview (`https://github.com/facebook/rocksdb/wiki/RocksDB-Overview`)
- `R10`: PostgreSQL Transaction Isolation (`https://www.postgresql.org/docs/current/transaction-iso.html`)
- `R11`: PostgreSQL Routine Vacuuming (`https://www.postgresql.org/docs/current/routine-vacuuming.html`)
- `R12`: Raft paper (`https://raft.github.io/raft.pdf`)
- `R13`: Google Cloud Spanner TrueTime (`https://docs.cloud.google.com/spanner/docs/true-time-external-consistency`)

#### 9. Acceptance criteria (`UAC-01`–`UAC-15`)
Covers baseline preservation, `ACVR × O0` `NOT_ASSESSED` integrity, 59 master identifiers inventory-only, `O0-I15..I21` `SOURCE_CLAIM`, non-claim of exactly-once, 6-axis maturity, proposed invariants outside master 59, engine-scoped DB guarantees, separated WAL/MVCC/ACID/isolation/replication/consensus/recovery contracts, full threat records, harness independence evidence, operational ACIR, executable test protocols, and no unjustified status promotion.

---

### 6.2 Auditoria Adversarial — `AACA-ASI-DB-ARCH-v1.0-draft`

**Veredito:** `REVISION_REQUIRED` | `DRAFT` | `NOT_FROZEN` | `PROPOSED_DESIGN`

#### P0 (Bloqueantes — 4 abertos)
- **`P0-01`:** Os 15 invariantes `DB-ASI-I01..I15` sobrepõem contratos `O0` (`O0-I16`, `O0-I17`, `O0-I18`, `O0-I21`) sem matriz de reconciliação (`EQUIVALENT`, `DB-ASI_REFINES_O0`, `O0_REFINES_DB_ASI`, `ORTHOGONAL`, `CONFLICTING`).
- **`P0-02`:** Meta-invariante `Committed(T) ⇒ Recoverable(T)` sem definição operacional, classes de falha, RPO/RTO ou ponto de linearização.
- **`P0-03`:** Threat model menciona 6 categorias adicionais (bizantinas, comprometimento de credenciais, corrupção de hardware, falhas de relógio, partições, operadores privilegiados) sem formalizá-las.
- **`P0-04`:** Separação de responsabilidades sem contratos de interface entre os 6 componentes do diagrama.

#### P1 (Importantes — 4 abertos)
- **`P1-01`:** 15 testes `DB-T01..T15` insuficientes; expandir para 30+ cenários compostos.
- **`P1-02`:** Adaptar modelo de maturidade de 6 eixos com `failure_injection_coverage` e `recovery_determinism`.
- **`P1-03`:** Responder ou definir critérios de decisão para as 6 questões da Seção 5.
- **`P1-04`:** Produzir matriz `ACVR × DB-ASI` (30 × 15).

#### P2 (Precisão — 4 abertos)
- **`P2-01`:** Reformular `DB-ASI-I14` (ausência matemática de falsos negativos; fallback autoritativo em falsos positivos).
- **`P2-02`:** Adicionar `DB-T14b` (Bloom filter indica presença, busca exata não encontra → corrupção do filtro).
- **`P2-03`:** Definir `Belief State` e `Decision Log` ou removê-los do diagrama.
- **`P2-04`:** Tornar os 10 critérios de aceitação verificáveis com artefatos de evidência explícitos.

**Próxima revisão recomendada:** `AACA-ASI-DB-ARCH-v1.1-draft`.

---

### 6.3 Fragmento residual JSON preservado (proveniência parcial)

```json
{
  "residual_invariants": [
    {
      "id": "I-07",
      "threat": "Unauthorized external side effects.",
      "enforcement": "Default deny at actual effect boundary.",
      "verification": "Adversarial tests across direct, delegated, replay, concurrent and retry paths."
    },
    {
      "id": "I-08",
      "condition": "No digest, signature, commit, score or execution result is fabricated.",
      "threat": "False provenance and unverifiable claims.",
      "enforcement": "Values are populated only from captured artifacts and actual execution.",
      "verification": "Schema permits null/unavailable values; audit all provenance fields."
    }
  ],
  "audit": {
    "generated_from": "Available conversation context and retrieved Library documents; not an exhaustive re-audit of every historical artifact.",
    "known_limitations": [
      "The full contents of every prior architecture, addendum, repository and experiment were not all available for this consolidation.",
      "A1-A23 names and family assignments are intentionally not fabricated; the registry contains stable slots only.",
      "The 11-domain to 13-domain mapping remains unreconciled.",
      "Canonical unit_id identity and claim projection remain open.",
      "No code, experiment, benchmark, cryptographic verification or independent reproduction was executed by this JSON generation."
    ],
    "verification_performed": [
      "JSON parse",
      "required top-level section presence",
      "unique ID checks",
      "internal layer-to-domain references",
      "algorithm registry cardinality check",
      "AGI/ASI demonstration flags check"
    ],
    "verification_not_performed": [
      "JSON Schema validation against an approved schema",
      "F0.0/F0.1 implementation validation",
      "runtime enforcement",
      "formal proof",
      "benchmark execution",
      "independent reproduction"
    ]
  }
}
```

---

## Parte VII — Extensão Institucional NICE CXone (`ARKHE-COPILOT-DOC-PACK-001`)

> **Status geral:** `DRAFT | NOT_FROZEN | DOCUMENTARY_ONLY | NO_CODE | RELEASE_BLOCKED`  
> **Data de referência:** 25 de dezembro de 2026

### 7.1 `AACA-CXONE-EVIDENCE-INTAKE-REGISTER-v1.0-draft`

Ponto de entrada (*fail-closed*) para metadados de evidências do ambiente CXone. Não armazena payload sensível em texto claro (apenas metadados, `payload_reference`, `payload_digest` SHA-256 e `source_signature`).

- **Invariantes (`INT-I01`–`INT-I06`):** Tipagem estrita (`INT-I01`), unicidade temporal UUIDv7 (`INT-I02`), integridade do payload (`INT-I03`), proveniência criptográfica (`INT-I04`), isolamento de PII (`INT-I05`), fail-closed (`INT-I06`).
- **Pipeline sequencial (Intake Gate):** (1) Schema JSON Draft 2020-12 → (2) Unicidade `evidence_id` → (3) Proveniência `source_signature` + `KeyRegistrySnapshot` → (4) Vínculo humano `human_session_id` (obrigatório para `COPILOT_SUGGESTION`/`HUMAN_OVERRIDE`) → (5) Política de retenção ativa (`DOC-14`).
- **Ameaças (`T-INT-01`–`05`):** Spoofing, truncamento/corrupção, replay, vazamento de PII/LGPD, ação do copiloto sem supervisão humana.
- **Estados:**

```mermaid
stateDiagram-v2
    [*] --> PENDING_VALIDATION: Nova entrada recebida
    PENDING_VALIDATION --> VALIDATED: Todas as validações (1-5) passaram
    PENDING_VALIDATION --> REJECTED: Falha em schema, unicidade ou proveniência
    PENDING_VALIDATION --> QUARANTINED: Política desconhecida ou chave indisponível
    QUARANTINED --> VALIDATED: Revisão humana autorizou
    QUARANTINED --> REJECTED: Revisão humana confirmou invalidade
    VALIDATED --> PURGED: Retenção DOC-14 expirou
    REJECTED --> PURGED: Retenção de logs de rejeição expirou
```

- **Integração:** Complementa `DOC-03` (Data Inventory), `DOC-09` (Approval & Evidence Register) e `DOC-14` (Retention & Deletion).

#### Schema normativo resumido (`EvidenceIntakeEntry`)
Campos obrigatórios: `evidence_id` (uuid), `intake_timestamp_utc` (date-time), `source_system` (`CXONE_AGENT_WORKSPACE` | `CXONE_ROUTING` | `ARKHE_COPILOT_ENGINE` | `EXTERNAL_AUDIT`), `evidence_category` (`TRANSCRIPT_SEGMENT` | `COPILOT_SUGGESTION` | `HUMAN_OVERRIDE` | `SYSTEM_ERROR_LOG` | `COMPLIANCE_FLAG`), `human_session_id`, `copilot_session_id` (`string | null`), `payload_reference` (uri), `payload_digest` (`{algorithm: "SHA-256", value: hex64}`), `source_signature` (`{signer_key_id, signature_hex, signed_payload_digest}`), `retention_policy_id`, `intake_status` (`PENDING_VALIDATION` | `VALIDATED` | `REJECTED` | `QUARANTINED`). `additionalProperties: false`.

### 7.2 `DOC-18` — CXone Platform & Integration Architecture (`1.0-draft`)

- **Categorias:** `PUBLICLY_DOCUMENTED` | `INSTITUTIONALLY_UNCONFIRMED` | `ARKHE_PROPOSED`.
- **Decisão de projeto:** Caminho 3 (fornecimento manual controlado) permanece como baseline documental; Caminho 2 bloqueado até evidência institucional; Caminho 1 não aprovado para o MVP.
- **APIs candidatas:** `Agent APIs`, `Interaction Analytics`, `Platform Analytics` (`BLOCKED_PENDING_REVIEW`); `Real-Time Data`, `Privacy API` (`EVALUATION_REQUIRED`); `Reporting`, `Media Playback`, `Recording` (`BLOCKED_FOR_MVP`).
- **Contrato de fronteira:** `AIReadableContext ⊆ ProfessionalVisibleContext ∩ ApprovedForAIProcessingContext`.
- **Riscos do Copilot nativo:** `Send Article`, `Task Assist`, `Process Automation`, `Recording/transcript` bloqueados no MVP; `Journey Summary` bloqueado até avaliação; `AutoSummary` exige avaliação de finalidade e retenção; `Suggested Responses` apenas como rascunho.
- **Aceitação (`DOC18-AC01`–`07`):** `AC01..06` = `BLOCKED`; `AC07` = `PROPOSED`.

### 7.3 `DOC-19` — CXone Authorization & Data Boundary (`1.0-draft`)

- **Tríade de identidade:** `ProfessionalIdentity`, `CopilotServiceIdentity`, `InteractionObjectIdentity` (identificador de objeto não é credencial).
- **Invariantes (`CX-I01`–`CX-I08`):**
  - `CX-I01`: `CopilotIdentity ≠ ProfessionalIdentity`
  - `CX-I02`: `ReadAllowed = AuthenticatedService ∧ AuthorizedObject ∧ ApprovedPurpose ∧ ValidSession`
  - `CX-I03`: `AIExternallyEffectfulActions = ∅` e `AIWriteOperations = ∅`
  - `CX-I04`: `MVP ⇒ NoFullRecordings ∧ NoFullTranscripts`
  - `CX-I05`: Proveniência da sugestão (gerado por IA, fontes, versões, incerteza)
  - `CX-I06`: Revogação (`REVOCATION_PROPAGATION_SLO = TO_BE_DEFINED`)
  - `CX-I07`: `CopilotDataAccess ⊆ HumanVisibleData ∩ AIApprovedData`
  - `CX-I08`: `Suggestion ≠ Decision ≠ Execution`
- **Privacidade:** Eliminação via Privacy API no CXone **não** prova eliminação em broker, provedor de IA, caches, logs, backups ou derivados. Papéis LGPD (controlador/operador/suboperador) dependem de validação jurídica/privacidade (orientações ANPD).
- **Aceitação (`DOC19-AC01`–`08`):** todos `BLOCKED`.

### 7.4 `DOC-20` — CXone Copilot Operational Safety (`1.0-draft`)

- **Níveis de intervenção:** 1 Informacional (`ALLOWED_PROPOSED`), 2 Preparação de conteúdo (`ALLOWED_PROPOSED`), 3 Preparação de operações (`OUT_OF_SCOPE`), 4 Execução (`PROHIBITED`).
- **Funções permitidas propostas (sem efeito externo):** `CX-FN-01` `summarize_context`, `CX-FN-02` `search_approved_procedure`, `CX-FN-03` `explain_procedure`, `CX-FN-04` `draft_reply`, `CX-FN-05` `suggest_escalation` (apenas recomendação).
- **Contrato de saída:** `suggestion_id`, `interaction_reference`, `generated_by_ai`, `source_ids`, `source_versions`, `source_excerpt_refs`, `policy_version`, `created_at`, `uncertainty_status`.
- **Fail-closed:** indisponibilidade do broker, sessão expirada, autorização incerta, identidade divergente, artigo ausente/revogado, fonte conflitante, contexto insuficiente, erro do provedor, revogação recebida.
- **Prompt injection:** todo conteúdo de atendimento é dado não confiável, nunca instrução de autoridade.
- **Testes propostos (`CX-T01`–`CX-T14`):** todos `NOT_RUN`.
- **Aceitação (`DOC20-AC01`–`07`):** `BLOCKED` / `PROPOSED` / `NOT_VERIFIED` / `NOT_RUN` / `NOT_STARTED`.

### 7.5 `DOC-21` — Institutional Evidence Intake Register (`1.0-draft`)

- **24 evidências solicitadas (`EI-001`–`EI-024`):** todas `REQUESTED` (nenhuma recebida neste registro). Cobrem versão/tenant CXone, Agent Workspace, APIs, integrações, AI Studio, Agent Assist Hub, Studio scripts, Security Profile/UserHub Role, Restrict Data, matriz profissional, cargo, categorias de dados, retenção, base de conhecimento, aprovação de IA, papéis LGPD, gravações, revogação, eliminação, efeitos externos e identidade técnica.
- **Gates sequenciais:** `GATE-E1` (Intake) → `GATE-E2` (Provenance & Integrity) → `GATE-E3` (Requirements Reconciliation) → `GATE-E4` (Institutional Approval) → `GATE-E5` (Technical Readiness) → `GATE-E6` (Implementation Authorization) — todos `NOT SATISFIED`.
- **Pendências (`CX-OPEN-01`–`13`):** todas `BLOCKED`.
- **Regras:** `INTEGRITY_CHECKED ≠ AUTHENTICATED ≠ APPROVED`. Não solicitar senhas, tokens, secrets ou dados pessoais reais.

### 7.6 Veredito da Auditoria — `AACA-CXONE-EVIDENCE-INTAKE-REGISTER-LAB-CONTRACT-v1.0-draft`

- **Veredito:** `APPROVED_AS_NORMATIVE_SPECIFICATION` (`DRAFT | NOT_FROZEN | NOT_IMPLEMENTED | NO_CODE`).
- **Pontos validados:** idempotência (`evidence_intake_events` vs. 1 `evidence_metadata`), `409 Conflict` para mesmo `evidence_id` com digest diferente, estados `RECONCILIATION_REQUIRED`/`FAILED` para falhas parciais S3/PG, observabilidade/DR independentes (`T-CX-03`, `T-CX-04`), recusa em inventar valores para os 12 ADRs.
- **Bloqueador de congelamento:** `12 OPEN ADRs` (`ADR-CX-001` a `ADR-CX-012`).
- **Próximo passo autorizado:** `AACA-CXONE-LAB-ADR-REGISTRY-v1.0-draft` (sem código Go/Terraform/SQL).

---

## Parte VIII — Engenharia de Inferência LLM (`AACA-LLM-INFERENCE-ENGINEERING-SPECIFICATION-v1.0-draft`)

- **Document ID:** `AACA-LLM-INFERENCE-ENGINEERING-SPECIFICATION-001` | **Version:** `1.0-draft` | **Date:** 25/12/2026
- **Status:** `DRAFT | NOT_FROZEN | DOCUMENTARY_ONLY | NOT_IMPLEMENTED | NOT_RUN | NOT_VERIFIED | NOT_APPROVED`
- **Escopo (10 domínios):** Tokenization, Embeddings, Attention, KV Cache, Continuous Batching, Speculative Decoding, Quantization, Model Routing, Inference Optimization e GPU Memory Management.
- **Limite epistemológico:** desempenho/eficiência de inferência **não** constitui evidência de AGI ou ASI.

### 8.1 Invariantes fundamentais (`AACA-LIE-I01` a `I10`)

| ID | Invariante | Condição |
|---|---|---|
| `AACA-LIE-I01` | Determinismo de tokenização | `Tokenize(x, C) = Tokenize(x, C)` |
| `AACA-LIE-I02` | Compatibilidade dimensional dos embeddings | `dim(E(x)) = d_model` (+ dtype, escala, posição) |
| `AACA-LIE-I03` | Causalidade na atenção | `Attention(i, j) = masked` quando `j > i` |
| `AACA-LIE-I04` | Integridade contextual do KV Cache | Reuso apenas com identidade/compatibilidade/autorização completas |
| `AACA-LIE-I05` | Isolamento em batching | `State(r1) ∩ MutableState(r2) = ∅` |
| `AACA-LIE-I06` | Distribuição no speculative decoding | `P_spec(y \| x) = P_target(y \| x)` (exato) ou diferença medida/limitada |
| `AACA-LIE-I07` | Limites de degradação na quantização | `QualityDegradation ≤ DeclaredThreshold` (definido *a priori*) |
| `AACA-LIE-I08` | Governança de model routing | `Route(request) ∈ AuthorizedCompatibleModels` |
| `AACA-LIE-I09` | Preservação semântica nas otimizações | `Semantics(optimized) ≈ Semantics(reference)` |
| `AACA-LIE-I10` | Segurança dos limites de memória | `AllocatedMemory ≤ ConfiguredMemoryBudget` |

### 8.2 Arquitetura lógica (`LIE-01`–`LIE-14`)

- **Domínio:** `LIE-01` Tokenizer, `LIE-02` Embedding Engine, `LIE-03` Attention Engine, `LIE-04` KV Cache Manager, `LIE-05` Continuous Batch Scheduler, `LIE-06` Speculative Decoder, `LIE-07` Quantization Engine (`INT8`, `INT4`, `FP8`, `GPTQ`, `AWQ`, `SmoothQuant`), `LIE-08` Model Router, `LIE-09` Inference Optimizer, `LIE-10` GPU Memory Manager.
- **Transversais:** `LIE-11` Policy Interface, `LIE-12` Evidence Recorder, `LIE-13` Telemetry Interface, `LIE-14` Failure Controller.
- **Fluxo lógico:** `Request → Policy Check → Model Router → Tokenizer → Embeddings → Attention → KV Cache → Scheduler → Decoder → Output Validation → Evidence Recorder`.

### 8.3 Fórmulas de referência

- Attention: `Attention(Q,K,V) = softmax((QKᵀ / √d_k) + M)V`
- KV Cache (estimativa simplificada): `M_KV ≈ 2 × L × H_KV × D_H × T × B`
- Throughput: `Throughput = GeneratedTokens / ElapsedTime` (p50/p95/p99 de `queue_latency`, `TTFT`, `ITL`, `total_latency`, `cancellation_latency`)
- Speculative decoding: `AcceptanceRate = AcceptedDraftTokens / ProposedDraftTokens`
- Quantização: `RelativeDegradation = (BaselineMetric - QuantizedMetric) / BaselineMetric`
- Memória: `MemoryEfficiency = UsefulAllocatedMemory / TotalReservedMemory`

### 8.4 Testes, Laboratório, Bloqueios e ADRs

- **Suítes planejadas:** `T-LIE01..T-LIE10` (por domínio), `T-INT-001..010` (integração), 14 cenários adversariais (`NOT_RUN`).
- **Laboratório obrigatório:** `AACA-LLM-INFERENCE-ENGINEERING-LAB-v1.0` (`PROPOSED | NOT_IMPLEMENTED | NOT_RUN`), 20 artefatos obrigatórios.
- **Integração AACA:** `RootPolicy`, `BeliefState`, `CognitiveCore`, `Neural Substrate`, `Evidence & ActionGate`, `EffectLedger`, `ShadowForge`.
- **Bloqueios (`LIE-B01`–`B10`):** framework, hardware de referência, formato de modelos, runtime, política de precisão, limites de qualidade, isolamento multi-tenant, política de cache, falhas/recuperação, evidência independente.
- **ADRs pendentes:** `ADR-LIE-001` a `ADR-LIE-010`.
- **Próximo passo recomendado:** `AACA-LLM-INFERENCE-ENGINEERING-VERIFICATION-PLAN-v1.0-draft`.

---

## Parte IX — Entrega de Software Completo, Grafo P0.1 e Reconciliação COR v1.1

### 9.1 Visão Executiva: Como entregar uma AGI confirmada como software completo

- **Distinção fundamental:** *AGI confirmada* (evidência científica independente) ≠ *Software completo* (engenharia instalável/operável) ≠ *Produto comercial* (licenciamento, distribuição, SLA, contratos).
- **Três superfícies do produto — ARKHE AACA (Governed General Intelligence Platform):**
  1. **AACA Runtime** (`M1` BeliefState, `M2` CognitiveCore, `M3` Neural Substrate, orquestração).
  2. **Arkhe Control Plane** (`M0` RootPolicy, identidade/permissões, `M4` Evidence & ActionGate, contenção, kill switch).
  3. **Arkhe Evidence Plane** (`M5` EffectLedger, auditoria, verificação, proveniência, atestações).
  - *Isolado:* `M6` ShadowForge (não escreve diretamente em produção).
- **Modalidades:** `AACA Cloud` (inicial), `AACA Enterprise` (inicial), `AACA Sovereign` (planejada, condicionada a offline/assinatura/recuperação comprovadas).
- **Conformidade/referenciais:** SLSA (sem declarar nível sem evidência), NIST SSDF, NIST AI RMF, OWASP, LGPD/ANPD, EU AI Act (GPAI), ISO/IEC 42001:2023.
- **Roadmap executivo:** `P0` Consolidação → `P1` Runtime integrado → `P2` Segurança operacional → `P3` Avaliação e evidências → `P4` Empacotamento → `P5` Homologação externa → `P6` Lançamento comercial.

### 9.2 `AACA-COMPLETE-SOFTWARE-DELIVERY-SPECIFICATION-v1.0-draft`

- **Document ID:** `AACA-COMPLETE-SOFTWARE-DELIVERY-SPECIFICATION` | **Version:** `1.0-draft` | **Date:** 26/12/2026
- **Status:** `DRAFT | NOT_FROZEN | NOT_IMPLEMENTED_AS_A_COMPLETE_PRODUCT | NOT_HOMOLOGATED`
- **Estados separados:** `AGI_SCIENTIFICALLY_CONFIRMED`, `SOFTWARE_IMPLEMENTED`, `SOFTWARE_INTEGRATED`, `SOFTWARE_VERIFIED`, `SOFTWARE_HOMOLOGATED`, `SOFTWARE_RELEASED`, `SOFTWARE_SUPPORTED`.

#### Invariantes globais (`AACA-SD-I01`–`I15`)
`I01` Epistemic honesty (`claim_status ≠ implementation_status`) · `I02` Traceable provenance · `I03` Authority separation · `I04` Fail-closed authorization · `I05` Evidence integrity · `I06` Version identity · `I07` Recovery consistency · `I08` Controlled promotion · `I09` Least privilege · `I10` Independent verification · `I11` Reproducible release · `I12` Explicit capability boundaries · `I13` Tenant isolation · `I14` Safe shutdown · `I15` No implicit inheritance.

#### Pacotes (`A`–`F`), todos `SPECIFIED_ONLY`
- **A:** `aaca-runtime` (`belief-state`, `cognitive-core`, `neural-substrate`, `orchestration`, `memory`, `inference-adapters`, `runtime-supervisor`)
- **B:** `arkhe-control-plane` (`root-policy`, `identity-service`, `permission-engine`, `action-gate`, `containment`, `kill-switch`, `deployment-controller`)
- **C:** `arkhe-evidence-plane` (`effect-ledger`, `audit-service`, `provenance`, `cryptographic-verification`, `evidence-export`, `evaluation-records`, `release-attestation`)
- **D:** `aaca-shadowforge` (experimentos isolados, benchmarks, regressão, propostas de promoção)
- **E:** `arkhe-interface-suite` (web console, admin UI, API, SDK, CLI, auth adapters, diagnósticos)
- **F:** `aaca-deployment-suite` (instalador, contêineres, manifestos, migrações, backup/restore, upgrade/rollback)

#### Release, Homologação e Registros
- **Formato de release:** `AACA-<PRODUCT>-<VERSION>-<CHANNEL>-<BUILD_ID>` (`development`, `research`, `alpha`, `beta`, `rc`, `stable`, `lts`).
- **Ciclo de vida de ação protegida:** `PROPOSED → VALIDATED → AUTHORIZED → EXECUTED → OBSERVED → RECORDED → RECONCILED` (terminais alternativos: `DENIED`, `REJECTED`, `EXPIRED`, `CANCELLED`, `FAILED`, `UNKNOWN_EFFECT`, `CONTAINMENT_REQUIRED`).
- **Gates de homologação (`G0`–`G12`):** Provenance, Build integrity, Package completeness, Integration, Security, Containment, Persistence, Evidence, Evaluation, Operations, Deployment, Independent review, Commercial readiness.
- **Matriz proposta de repositórios (8):** `arkhe-chain` (Runtime, Control Plane), `arkhe-os` (Deployment), `quadratic-agi` (ShadowForge), `qvac` (Runtime/substrate), `rattle` (Research), `arkhe-verify` (Evidence Plane — audit/verify), `arkhe-evidence-platform` (Evidence Plane, Interfaces), `arkhe` (Shared historical dependencies).
- **Roadmap `P0`–`P8`** e **10 registros normativos (`AACA-SD-REG-001`–`010`)**.
- **5 pontos não congelados:** (1) autoridade dos repositórios; (2) contrato de `M4`; (3) schema formal do manifesto de release; (4) trust model criptográfico; (5) separação entre homologação científica e homologação de software.

### 9.3 `AACA-SD-P0.1-DEPENDENCY-GRAPH-AND-SOURCE-SNAPSHOT-v1.0-draft`

- **Date:** 26/12/2026 | **Status:** `DRAFT | PARTIALLY_EXECUTED | NOT_FROZEN`
- **Limitação:** `DEFAULT_BRANCH_HEADS_VERIFIED = 0`; `TREE_IDENTIFIERS_VERIFIED = 0` (`tree_sha = NOT_OBSERVED`); `FULL_LOCKFILE_RECONCILIATION = NOT_RUN`; `BUILD_VERIFICATION = NOT_RUN`; `TEST_VERIFICATION = NOT_RUN`.

#### Snapshot de commits observados (candidatos) e blobs raiz

| Repository | Observed commit candidate | Root file / Git blob ID |
|---|---|---|
| `arkhe` | `115c8963fc10813ed286e0be7a61607d3ad4a1b7` | `Cargo.toml`: `40cb3707d0424f763e0fd799f44f429b07098fee` · `Cargo.lock`: `ecd9037bab2d14b703870696b1dae9047e905b7d` |
| `arkhe-os` | `d1b714031c9e0aed58a61fc25356c561bdb6b31a` | `Cargo.toml`: `4a2b0bd63298738e5ffd2c099910423ab573b492` · `Cargo.lock`: `e1f0bc91667c22068f41c480e16e52aefaaedc4f` |
| `arkhe-chain` | `3b48659b982dd8d6ffcdcb6468efb881e9135c39` | `Cargo.toml`: `f75a9fd77de902821ffb5a4366d4ebe3520a2c2e` · `Cargo.lock`: `83b37c82484af4c394db14aab13ffdbf3f101119` |
| `quadratic-agi` | `8eb79634b6b7a366f25f30669a80063548954528` | `Cargo.toml`: `62d96ff82007082acd792a9c1e6911c5d590bd1d` · `Cargo.lock`: `08960985b93f1f41f6ef309f09fa040ec6dd0cbf` |
| `rattle` | `3237c1496bb7566637d2bacf51c67d8c984d4e56` | `README.md`: `5577fa036f0353fc485451c99d62ad8ed332d6de` |
| `arkhe-verify` | `143246b722dc102c762f2cdd7fa41989439c7838` | `Cargo.toml`: `56156d410c13ecb51e4515acdae3f144d8a29305` |
| `arkhe-evidence-platform` | `6a43e8aef9b9d37e0281a15c8821c3920ca65c76` | `Cargo.toml`: `15216e754d0b988b5948af0cabfb3979119845cb` |
| `qvac` | `60e1c0a342b20b9e2f68c7ea2ccf300e83ff5529` | `package.json`: `de29b9316c76bc96bde92dbd1ed98a402022297e` |

#### Dependências Git cruzadas observadas
- **`arkhe-chain` → `arkhe`:** `arkhe-agi-lean-bridge` (`87a797ab...`), `arkhe-mmr` (`19278761...`), `arkhe-pqc-core` (`90beb63a...`), `arkhe-safety-lease-core` (`949bb637...`).
- **`arkhe` → `arkhe-chain`:** `arkhe-l10n` (acoplamento circular no nível de repositório!).
- **`quadratic-agi` → `arkhe-chain`:** `arkhe-core`, `arkhe-kernel`, `arkhe-governance`, `arkhe-wormgraph`, `arkhe-verify-core` (`ed9f2a49...`), `arkhe-health`, `arkhe-supervisor` (`2c7c96cb...`), `arkhe-l10n` (`230d672c...`), `arkhe-safety-protocol` (`d7119d81...`), `arkhe-telemetry` (`7e7bd10c...`).
- **`quadratic-agi` → `arkhe`:** `arkhe-mmr`, `arkhe-pqc-core`, `arkhe-verify-primitives`, `arkhe-evidence-client`, `arkhe-evidence-service`, `arkhe-tee`, `arkhe-safety-lease-core`.
- **`arkhe-os` → `arkhe` / `arkhe-chain`:** `arkhe-mmr`, `arkhe-pqc-core`, `arkhe-verify-primitives` (`arkhe`); `arkhe-core` (`ed9f2a49...`), `arkhe-health` (`a2d59413...` — **divergente** de `quadratic-agi`!), `arkhe-l10n`, `arkhe-observability`, `arkhe-telemetry`, `arkhe-runtime-client`.

#### Achados (`F-P01-01`–`07`)
- `F-P01-01`: Ciclo de dependência entre repositórios (`arkhe` ↔ `arkhe-chain`).
- `F-P01-02`: Duas revisões fixadas de `arkhe-health` (`a2d59413...` vs `2c7c96cb...`).
- `F-P01-03`: Dependências históricas de `arkhe` ainda ativas.
- `F-P01-04`: Duplicação potencial do pacote de verificação (`arkhe-chain` vs `arkhe-verify`).
- `F-P01-05`: Ecossistemas de build distintos (`qvac` pnpm/Nx/TS vs Rust workspaces).
- `F-P01-06`: `rattle` é `RESEARCH_ONLY` (preview não auditado).
- `F-P01-07`: `tree_sha` e HEADs exatos das branches ainda não confirmados.

**Decisão:** `CONTINUE_SOURCE_RECONCILIATION — DO NOT FREEZE`. Próximo marco: `AACA-SD-P0.2`.

### 9.4 `AACA-SD-SPEC-AUDIT-RECONCILIATION-v1.1-draft` (Duas Variantes a Reconciliar)

> **Conflito de versionamento detectado na consolidação:** o material fornecido contém **duas variantes distintas** ambas identificadas como `AACA-SD-SPEC-AUDIT-RECONCILIATION-v1.1-draft` (26/12/2026). Ambas são preservadas abaixo, com suas diferenças explícitas.

| Dimensão | Variante A (Orientada a Roles/Resiliência) | Variante B (Epistêmica / `UNASSIGNED`) |
|---|---|---|
| Schema JSON | `correction-register-v1.1.json` | `aaca-cor-register-v1.0.schema.json` (+ regras semânticas `SEM-01..10`) |
| Prioridade de `COR-010`, `COR-012` | `P1` | `P0` |
| Grafo de dependências | `COR-006 → COR-005 → COR-002/003/004 → COR-009 → COR-014 → COR-015` | Tabela `HARD` / `SOFT` / `CONDITIONAL` (`COR-005` pré-requisito `HARD` de `COR-001..004`) |
| Atribuições | Placeholders `ROLE:*` (ex.: `ROLE:CHIEF_SECURITY_OFFICER`) | `UNASSIGNED` explícito (nenhum cargo inventado) |
| Cronograma | Timeline relativa `T0 + 2` a `T0 + 12 semanas` | `UNSCHEDULED` (marcos `M0`–`M5` sem semanas fixas) |
| Níveis de verificação | `L1`–`L4` | Camadas `V0`–`V6` |
| Score anterior `75.5/100` | Não citado | Retido apenas como score atribuído externamente, não reproduzido |

#### Lista unificada dos 15 registros `COR-001`–`COR-015`

| ID | Título / Escopo | Prioridade (Var. A / Var. B) |
|---|---|---|
| `COR-001` | Protected Action contract (`EXECUTABLE(a) => VALID_IDENTITY ∧ VALID_POLICY ∧ VALID_EVIDENCE ∧ NOT_REVOKED ∧ WITHIN_SCOPE`) | `P0` / `P0` |
| `COR-002` | Package D (`aaca-shadowforge`) failure behavior | `P0` / `P0` |
| `COR-003` | Package E (`arkhe-interface-suite`) failure behavior | `P0` / `P0` |
| `COR-004` | Package F (`aaca-deployment-suite`) failure behavior | `P0` / `P0` |
| `COR-005` | Authority and dependency boundaries for Packages A/B (M4 authority) | `P0` / `P0` |
| `COR-006` | Cross-repository coupling reconciliation (`arkhe` ↔ `arkhe-chain`) | `P0` / `P0` |
| `COR-007` | `arkhe-health` revision divergence (`a2d5941...` vs `2c7c96c...`) | `P1` / `P1` |
| `COR-008` | Verifier duplication and authority (`arkhe-verify`) | `P1` / `P1` |
| `COR-009` | Reproducible build and provenance | `P1` / `P1` |
| `COR-010` | Contextual security gate (CVSS como entrada, não oráculo único) | `P1` / `P0` |
| `COR-011` | Capability evaluation thresholds and claims | `P1` / `P1` |
| `COR-012` | Reviewer independence and conflict-of-interest rules | `P1` / `P0` |
| `COR-013` | Cryptographic trust model and Zero Trust | `P0` / `P0` |
| `COR-014` | Performance profiles and operational benchmarks | `P1` / `P1` |
| `COR-015` | RTO/RPO and operational recovery | `P1` / `P1` |

#### Status consolidado da reconciliação `v1.1-draft`
`ACCEPTED_AS_CORRECTIVE_SPECIFICATION_DRAFT` (Variante B) · `CORRECTIONS_SPECIFIED = 15` · `CORRECTIONS_IMPLEMENTED = 0` · `CORRECTIONS_VERIFIED = 0` · `CORRECTIONS_APPROVED = 0` · `FREEZE_STATUS = NOT_FROZEN` · `IMPLEMENTATION_NOT_AUTHORIZED_BY_THIS_DOCUMENT`.  
**Próximo marco:** `AACA-SD-P0.2 — Canonical Package Authority & Migration Decision Register`.

---

## Anexo A — Registro de Deduplicação e Normalização

Durante o alinhamento deste único documento Markdown, as seguintes limpezas foram aplicadas **sem descartar conteúdo técnico único**:

1. **Deduplicações removidas:**
   - Cópia repetida de `probes.py` (`rev4`, Parte 2/2) — unificada com Parte 1/2 na Seção 2.4.
   - Repetições integrais do ciclo de validação Fase 3 (3 ocorrências).
   - Repetições integrais do plano de correção, `AACA-PILOT-001-ADDENDUM-v1.0.10.17-draft`, revisão corretiva e auditorias `R17-01`–`R17-11` (3 ocorrências).
   - Repetições integrais do Blueprint Documental `aaca-pilot-001` e do Checklist de Viabilidade AGI (3 e 2 ocorrências, respectivamente).
2. **Limpeza de formatação:**
   - Blocos de CSS inline gerados pelo exportador Mermaid do ChatGPT (`#chatgpt-mermaid-_r_ap_`, `#chatgpt-mermaid-_r_bgd_`) foram substituídos/removidos, preservando os diagramas Mermaid válidos em blocos ` ```mermaid `.
   - O conteúdo documental do script Python gerador de `.docx`/`.pdf` (`AACA-ASI-UNIFIED-ARCHITECTURE-v1.0-draft`) foi convertido diretamente para Markdown legível (Seção 6.1).
3. **Conflitos preservados explicitamente (não alterados silenciosamente):**
   - Discrepância de data (`25/12/2026` vs `26/12/2026`) na Arquitetura Unificada.
   - Duas variantes distintas rotuladas `AACA-SD-SPEC-AUDIT-RECONCILIATION-v1.1-draft` (Seção 9.4).
   - Ausência de `harness.py` no pacote `rev4` fornecido.
   - Fragmento residual JSON (Seção 6.3) sem o documento-pai completo.
