import copy
import hashlib
import hmac
import json
from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Callable, Dict, Optional

from ..registry import Registry, RestorableLayer


def _freeze_value(value: Any) -> Any:
    """Recursively freezes mappings and sequences into immutable containers."""
    if isinstance(value, Mapping):
        return MappingProxyType({k: _freeze_value(v) for k, v in value.items()})
    if isinstance(value, (list, tuple)):
        return tuple(_freeze_value(item) for item in value)
    return value


def _thaw_value(value: Any) -> Any:
    """Recursively converts frozen mappings and sequences back to mutable containers."""
    if isinstance(value, Mapping):
        return {k: _thaw_value(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_thaw_value(item) for item in value]
    return copy.deepcopy(value)


def _compute_digest(state_id: str, layer_states: Mapping[str, Any]) -> str:
    """Computes a deterministic SHA-256 hex digest over canonical JSON."""
    payload = {
        "state_id": state_id,
        "layer_states": _thaw_value(layer_states),
    }
    canonical = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class Checkpoint:
    """Represents an immutable, hash-verified saved state across different layers."""

    state_id: str
    layer_states: Mapping[str, Any]
    digest: str = ""

    def __post_init__(self) -> None:
        if not isinstance(self.layer_states, Mapping):
            raise TypeError("Checkpoint layer_states must be a mapping.")
        expected_digest = _compute_digest(self.state_id, self.layer_states)
        frozen_states = _freeze_value(self.layer_states)
        object.__setattr__(self, "layer_states", frozen_states)
        if not self.digest:
            object.__setattr__(self, "digest", expected_digest)

    def verify(self) -> bool:
        """Verifies that the stored SHA-256 digest matches state_id and layer_states."""
        if not isinstance(self.digest, str):
            return False
        try:
            expected_digest = _compute_digest(self.state_id, self.layer_states)
        except (TypeError, ValueError):
            return False
        return hmac.compare_digest(self.digest, expected_digest)


class RollbackManager:
    """
    Manages state reversal (checkpoints) to ensure consistent, verifiable,
    transactional recovery across all cognitive layers when an interrupt occurs.
    """

    def __init__(
        self,
        restore_hooks: Optional[Dict[str, Callable[[Any], None]]] = None,
        registry: Optional[Registry] = None,
        capture_hooks: Optional[Dict[str, Callable[[], Any]]] = None,
    ):
        self._checkpoints: Dict[str, Checkpoint] = {}
        self._current_state_id: Optional[str] = None
        self._registry: Optional[Registry] = registry
        self._restore_hooks: Dict[str, Callable[[Any], None]] = {}
        self._capture_hooks: Dict[str, Callable[[], Any]] = {}
        if restore_hooks:
            for layer_name, callback in restore_hooks.items():
                self.register_restore_hook(layer_name, callback)
        if capture_hooks:
            for layer_name, callback in capture_hooks.items():
                self.register_capture_hook(layer_name, callback)

    @property
    def checkpoints(self) -> Mapping[str, Checkpoint]:
        """Read-only view of stored checkpoints."""
        return MappingProxyType(self._checkpoints)

    @property
    def current_state_id(self) -> Optional[str]:
        """Identifier of the most recently saved or verified restored checkpoint."""
        return self._current_state_id

    def register_restore_hook(
        self, layer_name: str, callback: Callable[[Any], None]
    ) -> None:
        """
        Registers a restore callback for a specific layer.
        The callback receives a deep copy of the layer's saved state on rollback.
        """
        if not callable(callback):
            raise TypeError(f"Restore hook for layer '{layer_name}' must be callable.")
        self._restore_hooks[layer_name] = callback

    def register_capture_hook(
        self, layer_name: str, callback: Callable[[], Any]
    ) -> None:
        """
        Registers a live-state capture callback for a specific layer.
        """
        if not callable(callback):
            raise TypeError(f"Capture hook for layer '{layer_name}' must be callable.")
        self._capture_hooks[layer_name] = callback

    def register_layer_hooks(
        self,
        layer_name: str,
        capture: Callable[[], Any],
        restore: Callable[[Any], None],
    ) -> None:
        """Registers both capture and restore hooks for a specific layer."""
        self.register_capture_hook(layer_name, capture)
        self.register_restore_hook(layer_name, restore)

    def _resolve_layer_handlers(
        self, layer_names: Any
    ) -> list[tuple[str, Callable[[], Any], Callable[[Any], None]]]:
        """
        Validates complete capture/restore coverage for every checkpointed layer.
        Each layer must be backed by a RestorableLayer in Registry or by a
        registered (capture, restore) hook pair. Raises ValueError otherwise.
        """
        handlers: list[tuple[str, Callable[[], Any], Callable[[Any], None]]] = []
        for layer_name in layer_names:
            plugin = None
            if self._registry is not None and self._registry.has_plugin(layer_name):
                candidate = self._registry.resolve(layer_name)
                if not isinstance(candidate, RestorableLayer):
                    raise ValueError(
                        f"Registered plugin '{layer_name}' does not implement RestorableLayer."
                    )
                plugin = candidate

            capture_hook = self._capture_hooks.get(layer_name)
            restore_hook = self._restore_hooks.get(layer_name)

            if plugin is not None:
                capture_fn = capture_hook if capture_hook is not None else plugin.capture_state
                if restore_hook is not None:
                    def _combined_restore(
                        state: Any,
                        _plugin: RestorableLayer = plugin,
                        _hook: Callable[[Any], None] = restore_hook,
                    ) -> None:
                        _plugin.restore_state(copy.deepcopy(state))
                        _hook(copy.deepcopy(state))
                    restore_fn: Callable[[Any], None] = _combined_restore
                else:
                    restore_fn = plugin.restore_state
                handlers.append((layer_name, capture_fn, restore_fn))
            elif capture_hook is not None and restore_hook is not None:
                handlers.append((layer_name, capture_hook, restore_hook))
            else:
                raise ValueError(
                    f"Layer '{layer_name}' is missing from Registry (as RestorableLayer) "
                    "and lacks a complete (capture, restore) hook pair."
                )
        return handlers

    def save_checkpoint(self, state_id: str, layer_states: Dict[str, Any]) -> None:
        """
        Saves an immutable, hash-verified checkpoint of all layers after verifying
        complete capture/restore coverage.
        Raises ValueError if state_id already exists or any layer lacks coverage.
        Raises TypeError if layer_states is not a mapping or contains non-JSON-serializable values.
        """
        if state_id in self._checkpoints:
            raise ValueError(f"Checkpoint '{state_id}' already exists.")
        if not isinstance(layer_states, Mapping):
            raise TypeError("Checkpoint layer_states must be a mapping.")
        if not layer_states:
            raise ValueError("Checkpoint layer_states must not be empty.")

        self._resolve_layer_handlers(layer_states.keys())

        checkpoint = Checkpoint(state_id=state_id, layer_states=layer_states)
        self._checkpoints[state_id] = checkpoint
        self._current_state_id = state_id

    def rollback(self, state_id: str) -> Checkpoint:
        """
        Two-phase transactional rollback:
        1. Verifies checkpoint integrity, validates coverage of all layers, and
           captures live pre-rollback state before mutating any layer.
        2. Restores all layers with isolated deep copies. Compensates back to
           pre-rollback state if any layer raises or if post-restore live-state
           SHA-256 digest verification fails.
        """
        if state_id not in self._checkpoints:
            raise ValueError(f"Checkpoint '{state_id}' not found.")

        checkpoint = self._checkpoints[state_id]
        if checkpoint.state_id != state_id or not checkpoint.verify():
            raise ValueError(
                f"Checkpoint '{state_id}' failed integrity verification."
            )

        restorable_states = _thaw_value(checkpoint.layer_states)

        # Phase 1: Validate all targets and snapshot live pre-rollback state without mutation.
        handlers = self._resolve_layer_handlers(restorable_states.keys())
        pre_rollback_states: Dict[str, Any] = {}
        for layer_name, capture_fn, _ in handlers:
            pre_rollback_states[layer_name] = copy.deepcopy(capture_fn())

        def _compensate(applied: list[tuple[str, Callable[[Any], None]]]) -> list[str]:
            comp_errors: list[str] = []
            for comp_name, comp_restore in reversed(applied):
                try:
                    comp_restore(copy.deepcopy(pre_rollback_states[comp_name]))
                except Exception as comp_exc:
                    comp_errors.append(f"{comp_name}: {comp_exc}")
            return comp_errors

        # Phase 2: Restore all layers with compensation on mid-restore errors.
        applied: list[tuple[str, Callable[[Any], None]]] = []
        for layer_name, _, restore_fn in handlers:
            try:
                restore_fn(copy.deepcopy(restorable_states[layer_name]))
            except Exception as exc:
                comp_errors = _compensate(applied)
                if comp_errors:
                    raise RuntimeError(
                        f"Rollback of layer '{layer_name}' failed ({exc}) and "
                        f"compensation errors occurred: {'; '.join(comp_errors)}"
                    ) from exc
                raise
            applied.append((layer_name, restore_fn))

        # Post-restore live-state digest verification.
        try:
            post_restore_states = {
                layer_name: capture_fn() for layer_name, capture_fn, _ in handlers
            }
            post_digest = _compute_digest(state_id, post_restore_states)
        except Exception as exc:
            comp_errors = _compensate(applied)
            suffix = f" (compensation errors: {'; '.join(comp_errors)})" if comp_errors else ""
            raise ValueError(
                f"Post-restore live-state capture/digest failed for checkpoint '{state_id}': {exc}{suffix}"
            ) from exc

        if not hmac.compare_digest(post_digest, checkpoint.digest):
            comp_errors = _compensate(applied)
            suffix = f" (compensation errors: {'; '.join(comp_errors)})" if comp_errors else ""
            raise ValueError(
                f"Post-restore digest verification failed for checkpoint '{state_id}'.{suffix}"
            )

        self._current_state_id = state_id
        return Checkpoint(
            state_id=checkpoint.state_id,
            layer_states=_thaw_value(checkpoint.layer_states),
            digest=checkpoint.digest,
        )
