"""Adaptador fino de fronteira entre `ActionGateClient` e o Reality Compiler canônico.

Delega integralmente a lógica do Reality Compiler para a implementação canônica única em
`python/reality_compiler/` (`reality_compiler.compiler_engine.ExecutionEngine`,
`ActionGateAuthorization` e `CANONICAL_RC_CATALOG`), preservando bloqueio fail-closed
(`RC-I11`/`RC-AC20`) sem duplicar contratos ou arbitrar verdade científica.
"""

from __future__ import annotations

import hashlib
import sys
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from arkhe_runtime.action_gate_client import TERMINAL_STATE_E_EXEC, ActionGateClient


def _ensure_canonical_reality_compiler_on_path() -> None:
    """Garante resolução determinística de `python/reality_compiler/` no monorepo."""
    try:
        import reality_compiler.compiler_engine  # noqa: F401

        return
    except ModuleNotFoundError:
        python_root = Path(__file__).resolve().parents[3] / "python"
        if (python_root / "reality_compiler").is_dir():
            root_str = str(python_root)
            if root_str not in sys.path:
                sys.path.insert(0, root_str)


_ensure_canonical_reality_compiler_on_path()

from reality_compiler.compiler_engine import (  # noqa: E402
    ActionGateAuthorization,
    ExecutionEngine,
    ExecutionMode,
    ExecutionResult,
    ModelSpec,
    UnauthorizedPhysicalExecutionError,
)
from reality_compiler.ir_contracts import (  # noqa: E402
    CANONICAL_RC_CATALOG,
    ActionGateRealityAdapterProtocol,
)

CANONICAL_ENGINE_MODULE = ExecutionEngine.__module__


class RealityCompilerAdapterError(RuntimeError):
    """Erro fail-closed da fronteira `ActionGate` -> Reality Compiler canônico (`RC-I11`)."""


@dataclass(frozen=True)
class ActionGateRealityBridgeResult:
    """Resultado auditável da execução física delegada ao Reality Compiler canônico."""

    execution_result: ExecutionResult
    action_gate_receipt_hash: str
    action_gate_terminal_state: str
    canonical_engine_module: str


class ActionGateRealityCompilerAdapter:
    """Adaptador fino que conecta `ActionGateClient` ao `ExecutionEngine` canônico (`RC-M10`)."""

    def __init__(
        self,
        *,
        action_gate_client: ActionGateClient | None,
        signing_secret: str | None = None,
        authorization_ttl_seconds: int = 300,
    ) -> None:
        if authorization_ttl_seconds <= 0:
            raise ValueError("authorization_ttl_seconds deve ser positivo.")
        self._action_gate_client = action_gate_client
        self._signing_secret = signing_secret
        self._authorization_ttl_seconds = authorization_ttl_seconds
        self._engine = ExecutionEngine(signing_secret=signing_secret)

    @property
    def canonical_engine_module(self) -> str:
        return CANONICAL_ENGINE_MODULE

    @property
    def canonical_catalog(self) -> Mapping[str, Mapping[str, Any]]:
        return CANONICAL_RC_CATALOG

    @property
    def engine(self) -> ExecutionEngine:
        return self._engine

    def authorize_and_execute(
        self,
        *,
        model_id: str,
        model_name: str,
        expression: str,
        inputs: Sequence[float],
        action: str,
        goal: str,
        anchor: str,
        required_scope: str,
        telemetry: Mapping[str, Any] | None = None,
        step_index: int = 0,
        physical_executor: Callable[[ModelSpec, Sequence[float]], Sequence[tuple[float, float]]]
        | None = None,
        now_utc: datetime | None = None,
    ) -> ActionGateRealityBridgeResult:
        """Autoriza via `ActionGateClient` e executa no `ExecutionEngine` canônico (fail-closed)."""
        if self._action_gate_client is None:
            raise RealityCompilerAdapterError(
                "FAIL_CLOSED (RC-I11/RC-AC20): ActionGateClient ausente para execução física."
            )

        receipt = self._action_gate_client.execute_action(
            action=action,
            goal=goal,
            anchor=anchor,
            telemetry=dict(telemetry or {}),
            step_index=step_index,
            action_scope=required_scope,
        )
        terminal_state = getattr(receipt, "terminal_state", "")
        receipt_hash = getattr(receipt, "receipt_hash", "")
        seam_s7_approved = getattr(receipt, "seam_s7_approved", False)
        approved = getattr(receipt, "approved", False)

        if (
            not approved
            or not seam_s7_approved
            or terminal_state != TERMINAL_STATE_E_EXEC
            or not isinstance(receipt_hash, str)
            or not receipt_hash.strip()
            or set(receipt_hash.lower().removeprefix("0x")) == {"0"}
        ):
            raise RealityCompilerAdapterError(
                "FAIL_CLOSED (RC-I11/RC-AC20): ActionGate negou ou não finalizou "
                f"autorização E_EXEC para '{action}' (terminal_state={terminal_state!r})."
            )

        current_time = now_utc.astimezone(UTC) if now_utc is not None else datetime.now(UTC)
        expires_at = (
            (current_time + timedelta(seconds=self._authorization_ttl_seconds))
            .isoformat()
            .replace("+00:00", "Z")
        )
        token_id = f"ag-{hashlib.sha256(receipt_hash.encode('utf-8')).hexdigest()[:16]}"
        approved_by = f"action_gate:{receipt_hash}"
        signature_sha256 = self._engine.compute_authorization_signature(
            token_id=token_id,
            scope=required_scope,
            expires_at_utc=expires_at,
            approved_by=approved_by,
            signing_secret=self._signing_secret,
        )
        authorization = ActionGateAuthorization(
            token_id=token_id,
            scope=required_scope,
            expires_at_utc=expires_at,
            signature_sha256=signature_sha256,
            approved_by=approved_by,
        )
        model_spec = ModelSpec(
            model_id=model_id,
            name=model_name,
            expression=expression,
        )
        try:
            exec_result = self._engine.execute(
                model_spec,
                inputs,
                ExecutionMode.AUTHORIZED_PHYSICAL_EXECUTION,
                authorization=authorization,
                required_scope=required_scope,
                now_utc=current_time,
                physical_executor=physical_executor,
            )
        except UnauthorizedPhysicalExecutionError as exc:
            raise RealityCompilerAdapterError(str(exc)) from exc

        return ActionGateRealityBridgeResult(
            execution_result=exec_result,
            action_gate_receipt_hash=receipt_hash,
            action_gate_terminal_state=terminal_state,
            canonical_engine_module=self.canonical_engine_module,
        )


__all__ = [
    "CANONICAL_ENGINE_MODULE",
    "ActionGateRealityAdapterProtocol",
    "ActionGateRealityBridgeResult",
    "ActionGateRealityCompilerAdapter",
    "RealityCompilerAdapterError",
]
