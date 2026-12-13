"""Read-only CheckpointHandle client adapter backed by SQLite WAL / Rust coordinator.

Eliminates mutable in-process Python checkpoint storage:
- Python callers receive only immutable opaque `CheckpointHandle` tokens.
- Complete layer coverage is enforced BEFORE any live layer mutates.
- Post-restore live states are captured and digest-verified; uncompensated
  split-brain failures engage the persisted L2 kill switch fail-closed.
"""

from __future__ import annotations

import atexit
import copy
import hashlib
import hmac
import json
import math
import os
import sqlite3
import tempfile
import threading
import time
import warnings
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Any, Callable, Dict, NoReturn, Optional

from ..registry import Registry, RestorableLayer
try:
    import blake3 as _blake3  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover - stdlib-only environments
    _blake3 = None

_DOMAIN_CHECKPOINT = b"AKG:COGNITIVE:CHECKPOINT:v1\0"
_DOMAIN_LAYER_STATE = b"AKG:COGNITIVE:LAYER-STATE:v1\0"
_DOMAIN_HANDLE = b"AKG:COGNITIVE:CHECKPOINT:HANDLE:v1\0"


class RollbackVerificationError(ValueError):
    """Raised when rollback coverage, integrity, or post-restore verification fails."""


class KillSwitchEngagedError(RollbackVerificationError):
    """Raised when the persisted L2 kill switch is engaged (e.g. uncompensated split-brain)."""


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


def _canonical_json_bytes(value: Any) -> bytes:
    """Serializes value to canonical UTF-8 JSON (strictly rejecting NaN/Inf)."""
    return json.dumps(
        _thaw_value(value),
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")


def _diagnostic_canonicalize(value: Any) -> Any:
    """Converts value into a canonical JSON-safe structure tagging NaN/Inf values."""
    if value is None or isinstance(value, (bool, int, str)):
        return value
    if isinstance(value, float):
        if math.isnan(value):
            return {"__float__": "NaN"}
        if math.isinf(value):
            return {"__float__": "Infinity" if value > 0 else "-Infinity"}
        if value == 0.0:
            return 0.0
        return value
    if isinstance(value, Mapping):
        return {
            str(key): _diagnostic_canonicalize(val)
            for key, val in sorted(value.items(), key=lambda item: str(item[0]))
        }
    if isinstance(value, (list, tuple)):
        return [_diagnostic_canonicalize(item) for item in value]
    try:
        return {"__repr__": f"{type(value).__qualname__}:{repr(value)}"}
    except Exception:
        return {"__type__": type(value).__qualname__}


def _compute_diagnostic_live_digest(layer_states: Mapping[str, Any]) -> str:
    """Computes a diagnostic canonical digest over live layer states containing NaN/Inf."""
    payload = json.dumps(
        _diagnostic_canonicalize(layer_states),
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")
    return _domain_hash(_DOMAIN_LAYER_STATE, payload)


def _domain_hash(domain: bytes, payload: bytes) -> str:
    if _blake3 is not None:
        return f"blake3:{_blake3.blake3(domain + payload).hexdigest()}"
    return f"sha256:{hashlib.sha256(domain + payload).hexdigest()}"


def _compute_digest(state_id: str, layer_states: Mapping[str, Any]) -> str:
    """Computes a deterministic canonical digest over state_id and layer_states."""
    payload = _canonical_json_bytes(
        {
            "checkpoint_id": state_id,
            "layer_states": _thaw_value(layer_states),
        }
    )
    return _domain_hash(_DOMAIN_CHECKPOINT, payload)


def _compute_live_digest(layer_states: Mapping[str, Any]) -> str:
    """Computes a deterministic canonical digest over live layer states."""
    return _domain_hash(_DOMAIN_LAYER_STATE, _canonical_json_bytes(layer_states))


def _compute_handle_token(state_id: str, payload_digest: str) -> str:
    payload = _canonical_json_bytes(
        {
            "checkpoint_id": state_id,
            "payload_digest": payload_digest,
        }
    )
    digest_hex = _domain_hash(_DOMAIN_HANDLE, payload).split(":", 1)[1]
    return f"chk:{digest_hex}"


@dataclass(frozen=True)
class CheckpointHandle:
    """Immutable, opaque read-only checkpoint token backed by the Rust/WAL store.

    Contains no mutable layer state payloads.
    """

    state_id: str
    handle_token: str
    digest: str
    layer_names: tuple[str, ...]

    @property
    def checkpoint_id(self) -> str:
        return self.state_id


@dataclass(frozen=True)
class Checkpoint:
    """Immutable value snapshot retained for compatibility with read-only inspection."""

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
        """Verifies that the stored digest matches state_id and layer_states."""
        if not isinstance(self.digest, str):
            return False
        try:
            expected_digest = _compute_digest(self.state_id, self.layer_states)
        except (TypeError, ValueError):
            return False
        return hmac.compare_digest(self.digest, expected_digest)


class _SqliteWalCheckpointBackend:
    """SQLite WAL checkpoint store matching `arkhe-kernel::governed_execution` schema."""

    def __init__(self, db_path: Optional[Path] = None) -> None:
        self._owns_temp = db_path is None
        if db_path is None:
            fd, raw_path = tempfile.mkstemp(prefix="arkhe_cp_", suffix=".sqlite")
            os.close(fd)
            self._db_path = Path(raw_path)
            atexit.register(self._cleanup_temp)
        else:
            self._db_path = Path(db_path)
            self._db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _cleanup_temp(self) -> None:
        if not self._owns_temp:
            return
        for suffix in ("", "-wal", "-shm"):
            p = Path(f"{self._db_path}{suffix}")
            try:
                if p.exists():
                    p.unlink()
            except OSError:
                pass

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self._db_path), timeout=5.0, isolation_level=None)
        conn.execute("PRAGMA journal_mode = WAL;")
        conn.execute("PRAGMA synchronous = FULL;")
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS cognitive_checkpoints (
                    checkpoint_id TEXT PRIMARY KEY,
                    handle_token TEXT UNIQUE NOT NULL,
                    layer_names_json TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    payload_digest TEXT NOT NULL,
                    live_state_digest TEXT NOT NULL,
                    created_at INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS cognitive_checkpoint_active (
                    id INTEGER PRIMARY KEY CHECK(id = 1),
                    active_checkpoint_id TEXT,
                    active_handle_token TEXT,
                    active_digest TEXT,
                    updated_at INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS cognitive_rollback_journal (
                    rollback_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    target_checkpoint_id TEXT NOT NULL,
                    target_digest TEXT NOT NULL,
                    target_live_digest TEXT NOT NULL,
                    previous_checkpoint_id TEXT,
                    phase TEXT NOT NULL CHECK(phase IN ('PREPARED', 'COMMITTED', 'COMPENSATED', 'HALTED_SPLIT_BRAIN')),
                    observed_live_digest TEXT,
                    error_reason TEXT,
                    recorded_at INTEGER NOT NULL
                );
                CREATE UNIQUE INDEX IF NOT EXISTS idx_cognitive_rollback_single_prepared
                ON cognitive_rollback_journal(phase)
                WHERE phase = 'PREPARED';
                CREATE TABLE IF NOT EXISTS broker_kill_switch_audit (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    epoch INTEGER NOT NULL,
                    engaged INTEGER NOT NULL CHECK(engaged IN (0, 1)),
                    operator TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    updated_at_ns INTEGER NOT NULL
                );
                """
            )
            conn.execute("BEGIN IMMEDIATE;")
            try:
                row = conn.execute(
                    "SELECT 1 FROM sqlite_master WHERE type='table' AND name='broker_global_kill_switch'"
                ).fetchone()
                if row is None:
                    conn.execute(
                        """
                        CREATE TABLE broker_global_kill_switch (
                            id INTEGER PRIMARY KEY CHECK(id = 1),
                            engaged INTEGER NOT NULL CHECK(engaged IN (0, 1)),
                            reason TEXT NOT NULL DEFAULT '',
                            updated_by TEXT NOT NULL DEFAULT '',
                            updated_at_ns INTEGER NOT NULL DEFAULT 0,
                            epoch INTEGER NOT NULL DEFAULT 0
                        )
                        """
                    )
                    conn.execute(
                        """
                        INSERT INTO broker_global_kill_switch(id, engaged, reason, updated_by, updated_at_ns, epoch)
                        VALUES(1, 0, '', '', 0, 0)
                        """
                    )
                active_row = conn.execute(
                    "SELECT id FROM cognitive_checkpoint_active WHERE id = 1"
                ).fetchone()
                if active_row is None:
                    conn.execute(
                        """
                        INSERT INTO cognitive_checkpoint_active(id, active_checkpoint_id, active_handle_token, active_digest, updated_at)
                        VALUES(1, NULL, NULL, NULL, 0)
                        """
                    )
                conn.execute("COMMIT;")
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK;")
                raise

    @property
    def db_path(self) -> Path:
        return self._db_path

    def _assert_kill_switch_disengaged(self, conn: sqlite3.Connection) -> None:
        row = conn.execute(
            "SELECT engaged, reason FROM broker_global_kill_switch WHERE id = 1"
        ).fetchone()
        if row is None:
            raise KillSwitchEngagedError("L2 kill switch singleton row missing (fail-closed).")
        engaged, reason = row
        if engaged == 0:
            return
        if engaged == 1:
            raise KillSwitchEngagedError(f"L2 kill switch engaged: {reason}")
        raise KillSwitchEngagedError(f"L2 kill switch state corrupted: {engaged!r}")

    def kill_switch_engaged(self) -> bool:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT engaged FROM broker_global_kill_switch WHERE id = 1"
            ).fetchone()
            return row is None or row[0] != 0

    def engage_kill_switch(self, operator: str, reason: str) -> int:
        now_ns = time.time_ns()
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE;")
            try:
                row = conn.execute(
                    "SELECT engaged, epoch FROM broker_global_kill_switch WHERE id = 1"
                ).fetchone()
                if row is None:
                    raise KillSwitchEngagedError("L2 kill switch singleton unavailable.")
                next_epoch = int(row[1]) + 1
                conn.execute(
                    """
                    UPDATE broker_global_kill_switch
                    SET engaged = 1, reason = ?, updated_by = ?, updated_at_ns = ?, epoch = ?
                    WHERE id = 1
                    """,
                    (reason, operator, now_ns, next_epoch),
                )
                conn.execute(
                    """
                    INSERT INTO broker_kill_switch_audit(epoch, engaged, operator, reason, updated_at_ns)
                    VALUES(?, 1, ?, ?, ?)
                    """,
                    (next_epoch, operator, reason, now_ns),
                )
                conn.execute("COMMIT;")
                return next_epoch
            except Exception:
                conn.execute("ROLLBACK;")
                raise

    def active_state_id(self) -> Optional[str]:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT active_checkpoint_id FROM cognitive_checkpoint_active WHERE id = 1"
            ).fetchone()
            return row[0] if row is not None else None

    def list_handles(self) -> Dict[str, CheckpointHandle]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT checkpoint_id, handle_token, payload_digest, layer_names_json FROM cognitive_checkpoints"
            ).fetchall()
        out: Dict[str, CheckpointHandle] = {}
        for cp_id, token, digest, names_json in rows:
            names = tuple(json.loads(names_json))
            out[cp_id] = CheckpointHandle(
                state_id=cp_id,
                handle_token=token,
                digest=digest,
                layer_names=names,
            )
        return out

    def save_checkpoint(
        self, state_id: str, layer_states: Mapping[str, Any]
    ) -> CheckpointHandle:
        if not isinstance(state_id, str) or not state_id.strip():
            raise ValueError("state_id must be a non-empty string.")
        if not isinstance(layer_states, Mapping) or len(layer_states) == 0:
            raise TypeError("layer_states must be a non-empty mapping.")
        thawed = _thaw_value(layer_states)
        canonical_payload = _canonical_json_bytes(thawed).decode("utf-8")
        payload_digest = _compute_digest(state_id, thawed)
        live_digest = _compute_live_digest(thawed)
        handle_token = _compute_handle_token(state_id, payload_digest)
        layer_names = tuple(sorted(thawed.keys()))
        now = int(time.time())

        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE;")
            try:
                self._assert_kill_switch_disengaged(conn)
                existing = conn.execute(
                    "SELECT 1 FROM cognitive_checkpoints WHERE checkpoint_id = ?",
                    (state_id,),
                ).fetchone()
                if existing is not None:
                    raise ValueError(f"Checkpoint '{state_id}' already exists.")
                conn.execute(
                    """
                    INSERT INTO cognitive_checkpoints
                    (checkpoint_id, handle_token, layer_names_json, payload_json, payload_digest, live_state_digest, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        state_id,
                        handle_token,
                        json.dumps(list(layer_names)),
                        canonical_payload,
                        payload_digest,
                        live_digest,
                        now,
                    ),
                )
                conn.execute(
                    """
                    UPDATE cognitive_checkpoint_active
                    SET active_checkpoint_id = ?, active_handle_token = ?, active_digest = ?, updated_at = ?
                    WHERE id = 1
                    """,
                    (state_id, handle_token, payload_digest, now),
                )
                conn.execute("COMMIT;")
            except Exception:
                conn.execute("ROLLBACK;")
                raise

        return CheckpointHandle(
            state_id=state_id,
            handle_token=handle_token,
            digest=payload_digest,
            layer_names=layer_names,
        )

    def prepare_rollback(
        self, state_id: str, available_layers: set[str]
    ) -> tuple[int, CheckpointHandle, Dict[str, Any], str]:
        now = int(time.time())
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE;")
            try:
                self._assert_kill_switch_disengaged(conn)
                row = conn.execute(
                    """
                    SELECT handle_token, layer_names_json, payload_json, payload_digest, live_state_digest
                    FROM cognitive_checkpoints WHERE checkpoint_id = ?
                    """,
                    (state_id,),
                ).fetchone()
                if row is None:
                    raise ValueError(f"Checkpoint '{state_id}' not found.")
                handle_token, names_json, payload_json, stored_digest, stored_live_digest = row
                layer_states = json.loads(payload_json)
                expected_digest = _compute_digest(state_id, layer_states)
                expected_live_digest = _compute_live_digest(layer_states)
                expected_token = _compute_handle_token(state_id, expected_digest)
                if (
                    not hmac.compare_digest(stored_digest, expected_digest)
                    or not hmac.compare_digest(stored_live_digest, expected_live_digest)
                    or not hmac.compare_digest(handle_token, expected_token)
                ):
                    raise RollbackVerificationError(
                        f"Checkpoint '{state_id}' failed integrity verification."
                    )

                layer_names = tuple(json.loads(names_json))
                missing = sorted(name for name in layer_names if name not in available_layers)
                if missing:
                    raise KeyError(
                        f"Incomplete layer coverage before restore for checkpoint '{state_id}'; "
                        f"missing layers: {missing}"
                    )

                active_prepared = conn.execute(
                    "SELECT rollback_id FROM cognitive_rollback_journal WHERE phase = 'PREPARED' LIMIT 1"
                ).fetchone()
                if active_prepared is not None:
                    raise RollbackVerificationError(
                        f"Concurrent rollback already in PREPARED phase (rollback_id={active_prepared[0]})."
                    )

                prev_row = conn.execute(
                    "SELECT active_checkpoint_id FROM cognitive_checkpoint_active WHERE id = 1"
                ).fetchone()
                prev_id = prev_row[0] if prev_row is not None else None
                try:
                    cur = conn.execute(
                        """
                        INSERT INTO cognitive_rollback_journal
                        (target_checkpoint_id, target_digest, target_live_digest, previous_checkpoint_id, phase, recorded_at)
                        VALUES (?, ?, ?, ?, 'PREPARED', ?)
                        """,
                        (state_id, stored_digest, stored_live_digest, prev_id, now),
                    )
                except sqlite3.IntegrityError as exc:
                    raise RollbackVerificationError(
                        f"Concurrent rollback already in PREPARED phase: {exc}"
                    ) from exc
                rollback_id = int(cur.lastrowid)
                conn.execute("COMMIT;")
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK;")
                raise

        handle = CheckpointHandle(
            state_id=state_id,
            handle_token=handle_token,
            digest=stored_digest,
            layer_names=layer_names,
        )
        return rollback_id, handle, layer_states, stored_live_digest

    def commit_rollback(
        self, rollback_id: int, handle: CheckpointHandle, observed_live_digest: str
    ) -> None:
        now = int(time.time())
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE;")
            try:
                self._assert_kill_switch_disengaged(conn)
                cur = conn.execute(
                    """
                    UPDATE cognitive_rollback_journal
                    SET phase = 'COMMITTED', observed_live_digest = ?, recorded_at = ?
                    WHERE rollback_id = ? AND phase = 'PREPARED'
                    """,
                    (observed_live_digest, now, rollback_id),
                )
                if cur.rowcount != 1:
                    raise RollbackVerificationError(
                        f"Cannot commit rollback {rollback_id}: expected 1 PREPARED journal row, "
                        f"updated {cur.rowcount}."
                    )
                conn.execute(
                    """
                    UPDATE cognitive_checkpoint_active
                    SET active_checkpoint_id = ?, active_handle_token = ?, active_digest = ?, updated_at = ?
                    WHERE id = 1
                    """,
                    (handle.state_id, handle.handle_token, handle.digest, now),
                )
                conn.execute("COMMIT;")
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK;")
                raise

    def record_rollback_failure(
        self,
        rollback_id: int,
        phase: str,
        reason: str,
        *,
        observed_live_digest: Optional[str] = None,
    ) -> None:
        now = int(time.time())
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE;")
            try:
                conn.execute(
                    """
                    UPDATE cognitive_rollback_journal
                    SET phase = ?, error_reason = ?, observed_live_digest = COALESCE(?, observed_live_digest), recorded_at = ?
                    WHERE rollback_id = ?
                    """,
                    (phase, reason, observed_live_digest, now, rollback_id),
                )
                conn.execute("COMMIT;")
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK;")
                raise


class RollbackManager:
    """Thin client adapter holding read-only `CheckpointHandle` tokens backed by SQLite WAL.

    Python callers cannot mutate stored checkpoint payloads or active state identifiers.
    """

    def __init__(
        self,
        restore_hooks: Optional[Dict[str, Callable[[Any], None]]] = None,
        registry: Optional[Registry] = None,
        capture_hooks: Optional[Dict[str, Callable[[], Any]]] = None,
        *,
        db_path: Optional[str | Path] = None,
    ):
        self._backend = _SqliteWalCheckpointBackend(Path(db_path) if db_path is not None else None)
        self._lock = threading.RLock()
        self._registry: Optional[Registry] = registry
        self._restore_hooks: Dict[str, Callable[[Any], None]] = {}
        self._capture_hooks: Dict[str, Callable[[], Any]] = {}
        self._lock = threading.RLock()
        self._active_rollback_state_id: Optional[str] = None
        if capture_hooks:
            for layer_name, callback in capture_hooks.items():
                self.register_capture_hook(layer_name, callback)
        if restore_hooks:
            for layer_name, callback in restore_hooks.items():
                paired_capture = (
                    capture_hooks.get(layer_name)
                    if capture_hooks and layer_name in capture_hooks
                    else None
                )
                self.register_restore_hook(
                    layer_name, callback, capture_callback=paired_capture
                )

    @property
    def current_state_id(self) -> Optional[str]:
        """Read-only active checkpoint identifier persisted in SQLite WAL."""
        return self._backend.active_state_id()

    @property
    def handles(self) -> Mapping[str, CheckpointHandle]:
        """Read-only view of opaque CheckpointHandle tokens."""
        return MappingProxyType(self._backend.list_handles())

    @property
    def kill_switch_engaged(self) -> bool:
        """Read-only view of the persisted L2 kill switch status."""
        return self._backend.kill_switch_engaged()

    @property
    def db_path(self) -> Path:
        return self._backend.db_path

    @property
    def active_rollback_state_id(self) -> Optional[str]:
        """Read-only checkpoint state_id currently being restored, if any."""
        return self._active_rollback_state_id

    def _has_registry_restorable(self, layer_name: str) -> bool:
        if self._registry is None or not self._registry.has_layer(layer_name):
            return False
        return isinstance(self._registry.resolve(layer_name), RestorableLayer)

    def register_restore_hook(
        self,
        layer_name: str,
        callback: Callable[[Any], None],
        *,
        capture_callback: Optional[Callable[[], Any]] = None,
    ) -> None:
        """Registers a restore callback paired with a capture callback (or RestorableLayer)."""
        if not callable(callback):
            raise TypeError(f"Restore hook for layer '{layer_name}' must be callable.")
        with self._lock:
            if capture_callback is not None:
                self.register_capture_hook(layer_name, capture_callback)
            else:
                has_capture = (
                    layer_name in self._capture_hooks
                    or self._has_registry_restorable(layer_name)
                )
                if not has_capture:
                    raise RollbackVerificationError(
                        f"Restore hook for layer '{layer_name}' requires a paired "
                        "capture_callback or a RestorableLayer registered in Registry."
                    )
                warnings.warn(
                    f"Calling register_restore_hook('{layer_name}', ...) without "
                    "capture_callback is deprecated; pass capture_callback or register "
                    "a RestorableLayer in Registry.",
                    DeprecationWarning,
                    stacklevel=2,
                )
            self._restore_hooks[layer_name] = callback

    def register_capture_hook(
        self, layer_name: str, callback: Callable[[], Any]
    ) -> None:
        """Registers a live-state capture callback for post-restore digest verification."""
        if not callable(callback):
            raise TypeError(f"Capture hook for layer '{layer_name}' must be callable.")
        with self._lock:
            self._capture_hooks[layer_name] = callback

    def register_layer_hooks(
        self,
        layer_name: str,
        capture: Callable[[], Any],
        restore: Callable[[Any], None],
    ) -> None:
        """Registers both capture and restore hooks for a specific layer."""
        with self._lock:
            self.register_restore_hook(layer_name, restore, capture_callback=capture)

    def save_checkpoint(
        self, state_id: str, layer_states: Mapping[str, Any]
    ) -> CheckpointHandle:
        """Persists an immutable checkpoint in SQLite WAL and returns a read-only handle."""
        if not isinstance(state_id, str) or not state_id.strip():
            raise ValueError("state_id must be a non-empty string.")
        if not isinstance(layer_states, Mapping):
            raise TypeError("layer_states must be a mapping.")
        if not layer_states:
            raise ValueError("layer_states must not be empty.")
        with self._lock:
            self._resolve_layer_handlers(tuple(sorted(layer_states.keys())))
            return self._backend.save_checkpoint(state_id, layer_states)

    def _resolve_layer_handlers(
        self, layer_names: tuple[str, ...]
    ) -> tuple[list[tuple[str, RestorableLayer]], list[tuple[str, Callable[[Any], None]]]]:
        """Validates complete paired capture+restore coverage BEFORE any layer mutates."""
        registry_targets: list[tuple[str, RestorableLayer]] = []
        hook_targets: list[tuple[str, Callable[[Any], None]]] = []
        missing: list[str] = []
        missing_capture: list[str] = []

        for layer_name in layer_names:
            has_restorable = False
            covered = False
            has_capture = False
            if self._registry is not None and self._registry.has_layer(layer_name):
                plugin = self._registry.resolve(layer_name)
                if not isinstance(plugin, RestorableLayer):
                    raise TypeError(
                        f"Plugin '{layer_name}' does not implement RestorableLayer "
                        "(must implement capture_state and restore_state)."
                    )
                registry_targets.append((layer_name, plugin))
                has_restorable = True
                covered = True
                has_capture = True
            hook = self._restore_hooks.get(layer_name)
            if hook is not None:
                hook_targets.append((layer_name, hook))
                covered = True
                if layer_name in self._capture_hooks:
                    has_capture = True
            if not covered:
                missing.append(layer_name)
            elif not has_capture:
                missing_capture.append(layer_name)

        if missing:
            raise RollbackVerificationError(
                f"Cannot restore checkpoint: layer(s) {sorted(missing)} missing from Registry "
                "(as RestorableLayer) and lack restore hooks."
            )
        if missing_capture:
            raise RollbackVerificationError(
                f"Cannot restore checkpoint: layer(s) {sorted(missing_capture)} lack capture "
                "support (RestorableLayer plugin or registered capture_hook) required for "
                "post-restore digest verification."
            )
        return registry_targets, hook_targets

    def _capture_live_states(
        self,
        layer_names: tuple[str, ...],
        registry_targets: list[tuple[str, RestorableLayer]],
    ) -> tuple[Dict[str, Any], bool]:
        """Captures live state for every layer that supports capture_state/capture_hooks."""
        captured: Dict[str, Any] = {}
        reg_map = dict(registry_targets)
        complete = True
        for layer_name in layer_names:
            if layer_name in reg_map:
                captured[layer_name] = copy.deepcopy(reg_map[layer_name].capture_state())
            elif layer_name in self._capture_hooks:
                captured[layer_name] = copy.deepcopy(self._capture_hooks[layer_name]())
            else:
                complete = False
        return captured, complete

    def rollback(self, state_id: str) -> CheckpointHandle:
        """Executes a verified two-phase rollback and returns the read-only CheckpointHandle.

        - Serializes concurrent threads via RLock and enforces SQLite single-flight PREPARED lease.
        - Enforces complete paired capture+restore coverage BEFORE any layer mutates.
        - Supports diagnostic pre-restore hashing when live state contains NaN/Inf.
        - Verifies post-restore live-state digest against the stored checkpoint digest.
        - On mid-restore exception or digest mismatch, attempts compensation to pre-restore
          live state and engages the persisted L2 kill switch if live state remains inconsistent.
        """
        with self._lock:
            available_layers: set[str] = set()
            if self._registry is not None:
                for lname in self._registry.layer_names():
                    plugin = self._registry.resolve(lname)
                    if isinstance(plugin, RestorableLayer):
                        available_layers.add(lname)
            for lname in self._restore_hooks.keys():
                if lname in self._capture_hooks or lname in available_layers:
                    available_layers.add(lname)

            # Validate coverage and RestorableLayer conformance deterministically before mutation.
            handles = self._backend.list_handles()
            if state_id in handles:
                self._resolve_layer_handlers(handles[state_id].layer_names)

            rollback_id, handle, target_states, expected_live_digest = (
                self._backend.prepare_rollback(state_id, available_layers)
            )
            registry_targets, hook_targets = self._resolve_layer_handlers(handle.layer_names)

            pre_live: Dict[str, Any] = {}
            pre_complete = False
            pre_digest: Optional[str] = None
            pre_diagnostic_digest: Optional[str] = None
            pre_is_strict = False
            try:
                pre_live, pre_complete = self._capture_live_states(
                    handle.layer_names, registry_targets
                )
                if pre_complete:
                    try:
                        pre_digest = _compute_live_digest(pre_live)
                        pre_is_strict = True
                    except ValueError:
                        pre_diagnostic_digest = _compute_diagnostic_live_digest(pre_live)
            except Exception:
                pre_live = {}
                pre_complete = False
                pre_digest = None
                pre_diagnostic_digest = None
                pre_is_strict = False

            mutated_registry: list[tuple[str, RestorableLayer]] = []
            mutated_hooks: list[tuple[str, Callable[[Any], None]]] = []

            def _compensate(reason: str) -> NoReturn:
                comp_ok = False
                if pre_complete and pre_is_strict and pre_digest is not None:
                    try:
                        for lname, plugin in mutated_registry:
                            plugin.restore_state(copy.deepcopy(pre_live[lname]))
                        for lname, hook in mutated_hooks:
                            if lname in pre_live:
                                hook(copy.deepcopy(pre_live[lname]))
                        post_comp, post_comp_complete = self._capture_live_states(
                            handle.layer_names, registry_targets
                        )
                        if post_comp_complete and hmac.compare_digest(
                            _compute_live_digest(post_comp), pre_digest
                        ):
                            comp_ok = True
                    except Exception:
                        comp_ok = False
                if comp_ok:
                    self._backend.record_rollback_failure(rollback_id, "COMPENSATED", reason)
                    raise RollbackVerificationError(
                        f"Rollback to '{state_id}' failed ({reason}); pre-restore state compensated."
                    )
                diag_suffix = (
                    f" pre_restore_diagnostic_digest={pre_diagnostic_digest}"
                    if pre_diagnostic_digest is not None
                    else ""
                )
                epoch = self._backend.engage_kill_switch(
                    "arkhe-runtime:rollback-adapter",
                    f"uncompensated_split_brain:{state_id}:{reason}{diag_suffix}",
                )
                self._backend.record_rollback_failure(
                    rollback_id,
                    "HALTED_SPLIT_BRAIN",
                    f"kill_switch_epoch={epoch}: {reason}{diag_suffix}",
                    observed_live_digest=pre_diagnostic_digest,
                )
                raise KillSwitchEngagedError(
                    f"Rollback to '{state_id}' left inconsistent state ({reason}{diag_suffix}); "
                    f"persisted L2 kill switch engaged (epoch={epoch})."
                )

            self._active_rollback_state_id = state_id
            try:
                try:
                    for lname, plugin in registry_targets:
                        mutated_registry.append((lname, plugin))
                        plugin.restore_state(copy.deepcopy(target_states[lname]))
                    for lname, hook in hook_targets:
                        mutated_hooks.append((lname, hook))
                        hook(copy.deepcopy(target_states[lname]))
                except Exception as exc:
                    _compensate(f"mid-restore exception: {exc}")

                try:
                    post_live, post_complete = self._capture_live_states(
                        handle.layer_names, registry_targets
                    )
                except Exception as exc:
                    _compensate(f"Post-restore live state capture failed: {exc}")

                if not post_complete:
                    _compensate(
                        "Post-restore live-state capture incomplete; refusing unverified commit."
                    )
                try:
                    observed_digest = _compute_live_digest(post_live)
                except ValueError as exc:
                    _compensate(f"Post-restore live state contains non-finite values: {exc}")
                except Exception as exc:
                    _compensate(f"Post-restore digest computation failed: {exc}")

                if not hmac.compare_digest(observed_digest, expected_live_digest):
                    _compensate(
                        f"Post-restore digest verification failed: expected {expected_live_digest}, "
                        f"observed {observed_digest}"
                    )

                try:
                    self._backend.commit_rollback(rollback_id, handle, observed_digest)
                except KillSwitchEngagedError as exc:
                    self._backend.record_rollback_failure(
                        rollback_id, "HALTED_SPLIT_BRAIN", str(exc)
                    )
                    raise
            finally:
                self._active_rollback_state_id = None
            return handle
