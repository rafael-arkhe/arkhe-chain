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
import uuid
import warnings
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Any, NoReturn

from ..registry import Registry, RestorableLayer

try:
    import blake3 as _blake3  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover - stdlib-only environments
    _blake3 = None

_DOMAIN_CHECKPOINT = b"AKG:COGNITIVE:CHECKPOINT:v1\0"
_DOMAIN_CHECKPOINT_V2 = b"AKG:COGNITIVE:CHECKPOINT:v2\0"
_DOMAIN_LAYER_STATE = b"AKG:COGNITIVE:LAYER-STATE:v1\0"
_DOMAIN_HANDLE = b"AKG:COGNITIVE:CHECKPOINT:HANDLE:v1\0"

_DEFAULT_LEASE_TTL_SECONDS = 30
_CHECKPOINT_SCHEMA_V1 = 1
_CHECKPOINT_SCHEMA_V2 = 2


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
    """Computes a deterministic canonical v1 digest over state_id and layer_states."""
    payload = _canonical_json_bytes(
        {
            "checkpoint_id": state_id,
            "layer_states": _thaw_value(layer_states),
        }
    )
    return _domain_hash(_DOMAIN_CHECKPOINT, payload)


def _compute_digest_v2(
    state_id: str,
    layer_names: Sequence[str],
    layer_states: Mapping[str, Any],
) -> str:
    """Computes a deterministic v2 authenticated digest over checkpoint_id, layer_names, and layer_states."""
    payload = _canonical_json_bytes(
        {
            "checkpoint_id": state_id,
            "layer_names": sorted(layer_names),
            "layer_states": _thaw_value(layer_states),
        }
    )
    return _domain_hash(_DOMAIN_CHECKPOINT_V2, payload)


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


def _parse_payload_layer_states(
    state_id: str, payload_json: Any
) -> tuple[dict[str, Any], tuple[str, ...]]:
    """Parses payload_json and verifies it is a non-empty JSON object with string keys."""
    try:
        layer_states = json.loads(payload_json)
    except (TypeError, ValueError) as exc:
        raise RollbackVerificationError(
            f"Checkpoint '{state_id}' has malformed payload_json: {exc}"
        ) from exc

    if (
        not isinstance(layer_states, dict)
        or len(layer_states) == 0
        or not all(isinstance(k, str) for k in layer_states.keys())
    ):
        raise RollbackVerificationError(
            f"Checkpoint '{state_id}' payload_json must be a non-empty JSON object with string keys."
        )

    return layer_states, tuple(sorted(layer_states.keys()))


def _validate_layer_names_metadata(
    state_id: str, names_json: Any, canonical_names: tuple[str, ...]
) -> None:
    """Verifies layer_names_json is a list of strings matching canonical payload keys."""
    try:
        parsed_names = json.loads(names_json)
    except (TypeError, ValueError) as exc:
        raise RollbackVerificationError(
            f"Checkpoint '{state_id}' has malformed layer_names_json: {exc}"
        ) from exc

    expected_names = list(canonical_names)
    if (
        not isinstance(parsed_names, list)
        or not all(isinstance(name, str) for name in parsed_names)
        or parsed_names != expected_names
    ):
        raise RollbackVerificationError(
            f"Checkpoint '{state_id}' layer_names_json mismatch: "
            f"metadata={parsed_names!r}, payload_keys={expected_names!r}."
        )


def _parse_and_validate_checkpoint_layers(
    state_id: str, payload_json: Any, names_json: Any
) -> tuple[dict[str, Any], tuple[str, ...]]:
    """Parses payload_json and validates layer_names_json against canonical sorted keys."""
    layer_states, canonical_names = _parse_payload_layer_states(state_id, payload_json)
    _validate_layer_names_metadata(state_id, names_json, canonical_names)
    return layer_states, canonical_names


def _verify_checkpoint_row(
    state_id: str,
    handle_token: str,
    names_json: str,
    payload_json: str,
    stored_digest: str,
    stored_live_digest: str,
    schema_version: int,
) -> tuple[tuple[str, ...], dict[str, Any]]:
    """Cryptographically verifies a checkpoint row (v2 envelope or legacy v1 dual-verification)."""
    try:
        parsed_names = json.loads(names_json)
        layer_states = json.loads(payload_json)
    except (json.JSONDecodeError, TypeError, ValueError) as exc:
        raise RollbackVerificationError(
            f"Checkpoint '{state_id}' failed integrity verification: malformed JSON."
        ) from exc

    if (
        not isinstance(parsed_names, list)
        or not all(isinstance(name, str) for name in parsed_names)
        or not isinstance(layer_states, dict)
    ):
        raise RollbackVerificationError(
            f"Checkpoint '{state_id}' failed integrity verification: invalid metadata structure."
        )

    canonical_names = sorted(set(parsed_names))
    if parsed_names != canonical_names:
        raise RollbackVerificationError(
            f"Checkpoint '{state_id}' failed integrity verification: non-canonical layer_names_json."
        )

    try:
        expected_live_digest = _compute_live_digest(layer_states)
    except (TypeError, ValueError) as exc:
        raise RollbackVerificationError(
            f"Checkpoint '{state_id}' failed integrity verification: invalid live payload."
        ) from exc

    if schema_version == _CHECKPOINT_SCHEMA_V2:
        try:
            expected_digest = _compute_digest_v2(state_id, parsed_names, layer_states)
        except (TypeError, ValueError) as exc:
            raise RollbackVerificationError(
                f"Checkpoint '{state_id}' failed integrity verification: invalid v2 payload."
            ) from exc
    elif schema_version == _CHECKPOINT_SCHEMA_V1:
        try:
            expected_digest = _compute_digest(state_id, layer_states)
        except (TypeError, ValueError) as exc:
            raise RollbackVerificationError(
                f"Checkpoint '{state_id}' failed integrity verification: invalid v1 payload."
            ) from exc
    else:
        raise RollbackVerificationError(
            f"Checkpoint '{state_id}' failed integrity verification: "
            f"unsupported schema_version={schema_version!r}."
        )

    expected_token = _compute_handle_token(state_id, expected_digest)
    if (
        not isinstance(stored_digest, str)
        or not isinstance(stored_live_digest, str)
        or not isinstance(handle_token, str)
        or not hmac.compare_digest(stored_digest, expected_digest)
        or not hmac.compare_digest(stored_live_digest, expected_live_digest)
        or not hmac.compare_digest(handle_token, expected_token)
    ):
        raise RollbackVerificationError(f"Checkpoint '{state_id}' failed integrity verification.")

    # Enforce metadata/payload key parity for both v2 and legacy v1 rows.
    if parsed_names != sorted(layer_states.keys()):
        raise RollbackVerificationError(
            f"Checkpoint '{state_id}' failed integrity verification: "
            "layer_names_json does not match payload_json keys."
        )

    return tuple(parsed_names), layer_states


def _generate_owner_id() -> str:
    """Generates a process-scoped unique owner identifier for rollback lease fencing."""
    return f"pid:{os.getpid()}:{uuid.uuid4().hex}"


def _is_dead_local_process(owner_id: str) -> bool:
    """Returns True if owner_id embeds a local PID that no longer exists."""
    if not isinstance(owner_id, str) or not owner_id.startswith("pid:"):
        return False
    parts = owner_id.split(":", 2)
    if len(parts) < 2:
        return False
    try:
        pid = int(parts[1])
    except ValueError:
        return False
    if pid <= 0 or pid == os.getpid():
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return True
    except PermissionError:
        return False
    except OSError:
        return False
    return False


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

    def __init__(
        self,
        db_path: Path | None = None,
        *,
        owner_id: str | None = None,
        lease_ttl_seconds: int = _DEFAULT_LEASE_TTL_SECONDS,
        live_state_capturer: Callable[[tuple[str, ...]], tuple[dict[str, Any], bool]] | None = None,
    ) -> None:
        if owner_id is not None and (not isinstance(owner_id, str) or not owner_id.strip()):
            raise ValueError("owner_id must be a non-empty string.")
        if (
            isinstance(lease_ttl_seconds, bool)
            or not isinstance(lease_ttl_seconds, int)
            or lease_ttl_seconds <= 0
        ):
            raise ValueError("lease_ttl_seconds must be a positive integer.")
        self._owner_id = owner_id if owner_id is not None else _generate_owner_id()
        self._lease_ttl_seconds = lease_ttl_seconds
        self._live_state_capturer = live_state_capturer
        self._prepared_epochs: dict[int, int] = {}
        self._in_flight_rollback_id: int | None = None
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

    @property
    def owner_id(self) -> str:
        return self._owner_id

    @property
    def lease_ttl_seconds(self) -> int:
        return self._lease_ttl_seconds

    def set_in_flight_rollback(self, rollback_id: int | None) -> None:
        self._in_flight_rollback_id = rollback_id

    def get_prepared_epoch(self, rollback_id: int) -> int | None:
        return self._prepared_epochs.get(rollback_id)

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
                    created_at INTEGER NOT NULL,
                    schema_version INTEGER NOT NULL DEFAULT 1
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
                    recorded_at INTEGER NOT NULL,
                    owner_id TEXT NOT NULL DEFAULT '',
                    fencing_epoch INTEGER NOT NULL DEFAULT 0,
                    lease_expires_at INTEGER NOT NULL DEFAULT 0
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
                # Idempotent schema migrations for existing SQLite WAL files.
                cp_cols = {
                    row[1]
                    for row in conn.execute("PRAGMA table_info(cognitive_checkpoints)").fetchall()
                }
                if "schema_version" not in cp_cols:
                    conn.execute(
                        "ALTER TABLE cognitive_checkpoints "
                        "ADD COLUMN schema_version INTEGER NOT NULL DEFAULT 1"
                    )

                journal_cols = {
                    row[1]
                    for row in conn.execute(
                        "PRAGMA table_info(cognitive_rollback_journal)"
                    ).fetchall()
                }
                if "owner_id" not in journal_cols:
                    conn.execute(
                        "ALTER TABLE cognitive_rollback_journal "
                        "ADD COLUMN owner_id TEXT NOT NULL DEFAULT ''"
                    )
                if "fencing_epoch" not in journal_cols:
                    conn.execute(
                        "ALTER TABLE cognitive_rollback_journal "
                        "ADD COLUMN fencing_epoch INTEGER NOT NULL DEFAULT 0"
                    )
                if "lease_expires_at" not in journal_cols:
                    conn.execute(
                        "ALTER TABLE cognitive_rollback_journal "
                        "ADD COLUMN lease_expires_at INTEGER NOT NULL DEFAULT 0"
                    )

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

    def _assert_no_prepared_rollback(self, conn: sqlite3.Connection) -> None:
        active_prepared = conn.execute(
            "SELECT rollback_id FROM cognitive_rollback_journal WHERE phase = 'PREPARED' LIMIT 1"
        ).fetchone()
        if active_prepared is not None:
            raise RollbackVerificationError(
                "Cannot proceed while rollback is in PREPARED phase "
                f"(rollback_id={active_prepared[0]})."
            )

    def has_prepared_rollback(self) -> bool:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT 1 FROM cognitive_rollback_journal WHERE phase = 'PREPARED' LIMIT 1"
            ).fetchone()
            return row is not None

    def is_persisted_kill_switch_engaged(self) -> bool:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT engaged FROM broker_global_kill_switch WHERE id = 1"
            ).fetchone()
            return row is None or row[0] != 0

    def kill_switch_engaged(self) -> bool:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT engaged FROM broker_global_kill_switch WHERE id = 1"
            ).fetchone()
            return row is None or row[0] != 0

    def _engage_kill_switch_in_tx(
        self, conn: sqlite3.Connection, operator: str, reason: str, now_ns: int
    ) -> int:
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
        return next_epoch

    def engage_kill_switch(self, operator: str, reason: str) -> int:
        now_ns = time.time_ns()
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE;")
            try:
                next_epoch = self._engage_kill_switch_in_tx(conn, operator, reason, now_ns)
                conn.execute("COMMIT;")
                return next_epoch
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK;")
                raise

    def active_state_id(self) -> str | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT active_checkpoint_id FROM cognitive_checkpoint_active WHERE id = 1"
            ).fetchone()
            return row[0] if row is not None else None

    def get_verified_handle(self, state_id: str) -> CheckpointHandle | None:
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT handle_token, layer_names_json, payload_json, payload_digest, live_state_digest, schema_version
                FROM cognitive_checkpoints WHERE checkpoint_id = ?
                """,
                (state_id,),
            ).fetchone()
        if row is None:
            return None
        token, names_json, payload_json, digest, live_digest, schema_version = row
        layer_names, _layer_states = _verify_checkpoint_row(
            state_id,
            token,
            names_json,
            payload_json,
            digest,
            live_digest,
            schema_version,
        )
        return CheckpointHandle(
            state_id=state_id,
            handle_token=token,
            digest=digest,
            layer_names=layer_names,
        )

    def list_handles(self) -> dict[str, CheckpointHandle]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT checkpoint_id, handle_token, payload_digest, layer_names_json, payload_json "
                "FROM cognitive_checkpoints"
            ).fetchall()
        out: dict[str, CheckpointHandle] = {}
        for cp_id, token, digest, names_json, payload_json in rows:
            _layer_states, names = _parse_and_validate_checkpoint_layers(
                cp_id, payload_json, names_json
            )
            out[cp_id] = CheckpointHandle(
                state_id=cp_id,
                handle_token=token,
                digest=digest,
                layer_names=names,
            )
        return out

    def save_checkpoint(self, state_id: str, layer_states: Mapping[str, Any]) -> CheckpointHandle:
        if not isinstance(state_id, str) or not state_id.strip():
            raise ValueError("state_id must be a non-empty string.")
        if not isinstance(layer_states, Mapping) or len(layer_states) == 0:
            raise TypeError("layer_states must be a non-empty mapping.")
        thawed = _thaw_value(layer_states)
        layer_names = tuple(sorted(thawed.keys()))
        canonical_payload = _canonical_json_bytes(thawed).decode("utf-8")
        payload_digest = _compute_digest_v2(state_id, layer_names, thawed)
        live_digest = _compute_live_digest(thawed)
        handle_token = _compute_handle_token(state_id, payload_digest)
        now = int(time.time())

        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE;")
            try:
                self._assert_kill_switch_disengaged(conn)
                self._assert_no_prepared_rollback(conn)
                existing = conn.execute(
                    "SELECT 1 FROM cognitive_checkpoints WHERE checkpoint_id = ?",
                    (state_id,),
                ).fetchone()
                if existing is not None:
                    raise ValueError(f"Checkpoint '{state_id}' already exists.")
                conn.execute(
                    """
                    INSERT INTO cognitive_checkpoints
                    (checkpoint_id, handle_token, layer_names_json, payload_json, payload_digest, live_state_digest, created_at, schema_version)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        state_id,
                        handle_token,
                        json.dumps(list(layer_names)),
                        canonical_payload,
                        payload_digest,
                        live_digest,
                        now,
                        _CHECKPOINT_SCHEMA_V2,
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
                if conn.in_transaction:
                    conn.execute("ROLLBACK;")
                raise

        return CheckpointHandle(
            state_id=state_id,
            handle_token=handle_token,
            digest=payload_digest,
            layer_names=layer_names,
        )

    def _is_lease_stale(
        self,
        rollback_id: int,
        row_owner_id: str,
        lease_expires_at: int,
        now: int,
    ) -> bool:
        if row_owner_id == self._owner_id and self._in_flight_rollback_id == rollback_id:
            return False
        if int(lease_expires_at) <= now:
            return True
        if row_owner_id != self._owner_id and _is_dead_local_process(row_owner_id):
            return True
        return False

    def _load_verified_checkpoint_in_conn(
        self, conn: sqlite3.Connection, state_id: str
    ) -> tuple[CheckpointHandle, dict[str, Any], str] | None:
        row = conn.execute(
            """
            SELECT handle_token, layer_names_json, payload_json, payload_digest, live_state_digest, schema_version
            FROM cognitive_checkpoints WHERE checkpoint_id = ?
            """,
            (state_id,),
        ).fetchone()
        if row is None:
            return None
        token, names_json, payload_json, stored_digest, stored_live_digest, schema_version = row
        layer_names, layer_states = _verify_checkpoint_row(
            state_id,
            token,
            names_json,
            payload_json,
            stored_digest,
            stored_live_digest,
            schema_version,
        )
        handle = CheckpointHandle(
            state_id=state_id,
            handle_token=token,
            digest=stored_digest,
            layer_names=layer_names,
        )
        return handle, layer_states, stored_live_digest

    def recover_stale_lease(
        self,
        live_state_capturer: Callable[[tuple[str, ...]], tuple[dict[str, Any], bool]] | None = None,
    ) -> str | None:
        """Atomically fences and reconciles an expired or dead-owner PREPARED rollback lease.

        Returns the resulting terminal phase ('COMMITTED', 'COMPENSATED', or
        'HALTED_SPLIT_BRAIN'), or None if no stale PREPARED lease existed.
        """
        capturer = live_state_capturer or self._live_state_capturer
        now = int(time.time())

        # Step 1: Atomically detect and fence the stale PREPARED lease inside BEGIN IMMEDIATE.
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE;")
            try:
                row = conn.execute(
                    """
                    SELECT rollback_id, target_checkpoint_id, target_digest, target_live_digest,
                           previous_checkpoint_id, owner_id, fencing_epoch, lease_expires_at
                    FROM cognitive_rollback_journal
                    WHERE phase = 'PREPARED'
                    LIMIT 1
                    """
                ).fetchone()
                if row is None:
                    conn.execute("COMMIT;")
                    return None

                (
                    rollback_id,
                    target_checkpoint_id,
                    target_digest,
                    target_live_digest,
                    previous_checkpoint_id,
                    old_owner_id,
                    old_epoch,
                    old_expires_at,
                ) = row

                if not self._is_lease_stale(rollback_id, old_owner_id, old_expires_at, now):
                    conn.execute("COMMIT;")
                    return None

                new_epoch = int(old_epoch) + 1
                new_expires_at = now + self._lease_ttl_seconds
                cur = conn.execute(
                    """
                    UPDATE cognitive_rollback_journal
                    SET owner_id = ?, fencing_epoch = ?, lease_expires_at = ?, recorded_at = ?
                    WHERE rollback_id = ? AND owner_id = ? AND fencing_epoch = ? AND phase = 'PREPARED'
                    """,
                    (
                        self._owner_id,
                        new_epoch,
                        new_expires_at,
                        now,
                        rollback_id,
                        old_owner_id,
                        old_epoch,
                    ),
                )
                if cur.rowcount != 1:
                    conn.execute("COMMIT;")
                    return None

                # Load verified target and previous checkpoints while holding the snapshot.
                target_loaded = None
                target_err: str | None = None
                try:
                    target_loaded = self._load_verified_checkpoint_in_conn(
                        conn, target_checkpoint_id
                    )
                except RollbackVerificationError as exc:
                    target_err = str(exc)

                prev_loaded = None
                if previous_checkpoint_id is not None:
                    try:
                        prev_loaded = self._load_verified_checkpoint_in_conn(
                            conn, previous_checkpoint_id
                        )
                    except RollbackVerificationError:
                        prev_loaded = None

                conn.execute("COMMIT;")
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK;")
                raise

        # Step 2: Inspect live layer states outside the SQLite write lock.
        observed_live_digest: str | None = None
        matched_phase: str | None = None
        reason = ""

        def _capture_digest(layer_names: tuple[str, ...]) -> tuple[str | None, str | None]:
            if capturer is None:
                return None, "no live state capturer available"
            try:
                live_states, complete = capturer(layer_names)
            except Exception as exc:
                return None, f"live state capture raised: {exc}"
            if not complete:
                return None, "incomplete live state capture"
            try:
                return _compute_live_digest(live_states), None
            except Exception as exc:
                try:
                    diag = _compute_diagnostic_live_digest(live_states)
                    return diag, f"non-canonical live state ({exc})"
                except Exception:
                    return None, f"digest computation failed: {exc}"

        captured_cache: dict[tuple[str, ...], tuple[str | None, str | None]] = {}

        if target_loaded is not None:
            target_handle, _target_states, _loaded_live_digest = target_loaded
            if hmac.compare_digest(target_handle.digest, target_digest) and hmac.compare_digest(
                _loaded_live_digest, target_live_digest
            ):
                t_digest, t_err = _capture_digest(target_handle.layer_names)
                captured_cache[target_handle.layer_names] = (t_digest, t_err)
                observed_live_digest = t_digest
                if (
                    t_err is None
                    and t_digest is not None
                    and hmac.compare_digest(t_digest, target_live_digest)
                ):
                    matched_phase = "COMMITTED"
                else:
                    reason = t_err or (
                        f"live digest {t_digest} != target_live_digest {target_live_digest}"
                    )
            else:
                reason = "target checkpoint digest mismatch against journal record"
        else:
            reason = target_err or f"target checkpoint '{target_checkpoint_id}' unavailable"

        if matched_phase is None and prev_loaded is not None:
            prev_handle, _prev_states, prev_live_digest = prev_loaded
            if prev_handle.layer_names in captured_cache:
                p_digest, p_err = captured_cache[prev_handle.layer_names]
            else:
                p_digest, p_err = _capture_digest(prev_handle.layer_names)
            if observed_live_digest is None:
                observed_live_digest = p_digest
            if (
                p_err is None
                and p_digest is not None
                and hmac.compare_digest(p_digest, prev_live_digest)
            ):
                matched_phase = "COMPENSATED"
                observed_live_digest = p_digest
                reason = (
                    f"Recovered stale PREPARED lease (previous owner={old_owner_id}, "
                    f"old_epoch={old_epoch}): live state matches previous checkpoint "
                    f"'{previous_checkpoint_id}'."
                )

        # Step 3: Finalize the fenced row atomically.
        if (
            matched_phase == "COMMITTED"
            and target_loaded is not None
            and observed_live_digest is not None
        ):
            target_handle = target_loaded[0]
            try:
                self.commit_rollback(
                    rollback_id,
                    target_handle,
                    observed_live_digest,
                    owner_id=self._owner_id,
                    fencing_epoch=new_epoch,
                )
                return "COMMITTED"
            except KillSwitchEngagedError as exc:
                reason = f"kill switch already engaged during recovery: {exc}"
                matched_phase = None

        if matched_phase == "COMPENSATED":
            updated = self.record_rollback_failure(
                rollback_id,
                "COMPENSATED",
                reason,
                observed_live_digest=observed_live_digest,
                owner_id=self._owner_id,
                fencing_epoch=new_epoch,
            )
            if updated == 1:
                return "COMPENSATED"
            reason = (
                f"fencing conflict while recording COMPENSATED recovery "
                f"(updated={updated}, owner_id={self._owner_id}, "
                f"fencing_epoch={new_epoch}): {reason}"
            )

        # Unverified or split-brain live state -> engage persisted L2 kill switch fail-closed.
        split_reason = (
            f"stale_prepared_lease_split_brain:rollback_id={rollback_id}:"
            f"target={target_checkpoint_id}:old_owner={old_owner_id}:{reason}"
        )
        ks_epoch = self.engage_kill_switch("arkhe-runtime:rollback-recovery", split_reason)
        self.record_rollback_failure(
            rollback_id,
            "HALTED_SPLIT_BRAIN",
            f"kill_switch_epoch={ks_epoch}: {split_reason}",
            observed_live_digest=observed_live_digest,
            owner_id=self._owner_id,
            fencing_epoch=new_epoch,
        )
        return "HALTED_SPLIT_BRAIN"

    def prepare_rollback(
        self,
        state_id: str,
        available_layers: set[str],
        *,
        owner_id: str | None = None,
        lease_ttl_seconds: int | None = None,
        live_state_capturer: Callable[[tuple[str, ...]], tuple[dict[str, Any], bool]] | None = None,
    ) -> tuple[int, CheckpointHandle, dict[str, Any], str]:
        eff_owner_id = owner_id if owner_id is not None else self._owner_id
        eff_ttl = lease_ttl_seconds if lease_ttl_seconds is not None else self._lease_ttl_seconds

        # Attempt fenced recovery of any expired or dead-owner PREPARED lease before preparing.
        self.recover_stale_lease(live_state_capturer=live_state_capturer)

        now = int(time.time())
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE;")
            try:
                self._assert_kill_switch_disengaged(conn)
                row = conn.execute(
                    """
                    SELECT handle_token, layer_names_json, payload_json, payload_digest, live_state_digest, schema_version
                    FROM cognitive_checkpoints WHERE checkpoint_id = ?
                    """,
                    (state_id,),
                ).fetchone()
                if row is None:
                    raise ValueError(f"Checkpoint '{state_id}' not found.")
                (
                    handle_token,
                    names_json,
                    payload_json,
                    stored_digest,
                    stored_live_digest,
                    schema_version,
                ) = row

                # Cryptographic verification MUST execute before coverage checks.
                layer_names, layer_states = _verify_checkpoint_row(
                    state_id,
                    handle_token,
                    names_json,
                    payload_json,
                    stored_digest,
                    stored_live_digest,
                    schema_version,
                )
                missing = sorted(name for name in layer_names if name not in available_layers)
                if missing:
                    raise KeyError(
                        f"Incomplete layer coverage before restore for checkpoint '{state_id}'; "
                        f"missing layers: {missing}"
                    )

                active_prepared = conn.execute(
                    """
                    SELECT rollback_id, owner_id, fencing_epoch, lease_expires_at
                    FROM cognitive_rollback_journal
                    WHERE phase = 'PREPARED'
                    LIMIT 1
                    """
                ).fetchone()
                if active_prepared is not None:
                    raise RollbackVerificationError(
                        f"Concurrent rollback already in PREPARED phase "
                        f"(rollback_id={active_prepared[0]}, owner_id={active_prepared[1]}, "
                        f"fencing_epoch={active_prepared[2]})."
                    )

                epoch_row = conn.execute(
                    "SELECT COALESCE(MAX(fencing_epoch), 0) FROM cognitive_rollback_journal"
                ).fetchone()
                fencing_epoch = int(epoch_row[0]) + 1 if epoch_row is not None else 1
                lease_expires_at = now + eff_ttl

                prev_row = conn.execute(
                    "SELECT active_checkpoint_id FROM cognitive_checkpoint_active WHERE id = 1"
                ).fetchone()
                prev_id = prev_row[0] if prev_row is not None else None
                try:
                    cur = conn.execute(
                        """
                        INSERT INTO cognitive_rollback_journal
                        (target_checkpoint_id, target_digest, target_live_digest, previous_checkpoint_id,
                         phase, recorded_at, owner_id, fencing_epoch, lease_expires_at)
                        VALUES (?, ?, ?, ?, 'PREPARED', ?, ?, ?, ?)
                        """,
                        (
                            state_id,
                            stored_digest,
                            stored_live_digest,
                            prev_id,
                            now,
                            eff_owner_id,
                            fencing_epoch,
                            lease_expires_at,
                        ),
                    )
                except sqlite3.IntegrityError as exc:
                    raise RollbackVerificationError(
                        f"Concurrent rollback already in PREPARED phase: {exc}"
                    ) from exc
                rollback_id = int(cur.lastrowid)
                self._prepared_epochs[rollback_id] = fencing_epoch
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
        self,
        rollback_id: int,
        handle: CheckpointHandle,
        observed_live_digest: str,
        *,
        owner_id: str | None = None,
        fencing_epoch: int | None = None,
    ) -> None:
        eff_owner_id = owner_id if owner_id is not None else self._owner_id
        eff_epoch = (
            fencing_epoch if fencing_epoch is not None else self._prepared_epochs.get(rollback_id)
        )
        if eff_epoch is None:
            raise RollbackVerificationError(
                f"Cannot commit rollback {rollback_id}: missing fencing_epoch for owner '{eff_owner_id}'."
            )
        now = int(time.time())
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE;")
            try:
                self._assert_kill_switch_disengaged(conn)
                cur = conn.execute(
                    """
                    UPDATE cognitive_rollback_journal
                    SET phase = 'COMMITTED', observed_live_digest = ?, recorded_at = ?
                    WHERE rollback_id = ? AND owner_id = ? AND fencing_epoch = ? AND phase = 'PREPARED'
                    """,
                    (observed_live_digest, now, rollback_id, eff_owner_id, eff_epoch),
                )
                if cur.rowcount != 1:
                    raise RollbackVerificationError(
                        f"Cannot commit rollback {rollback_id}: expected 1 PREPARED journal row "
                        f"for owner_id={eff_owner_id!r}, fencing_epoch={eff_epoch}, "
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
        observed_live_digest: str | None = None,
        owner_id: str | None = None,
        fencing_epoch: int | None = None,
    ) -> int:
        eff_owner_id = owner_id if owner_id is not None else self._owner_id
        eff_epoch = (
            fencing_epoch if fencing_epoch is not None else self._prepared_epochs.get(rollback_id)
        )
        now = int(time.time())
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE;")
            try:
                if eff_epoch is not None:
                    cur = conn.execute(
                        """
                        UPDATE cognitive_rollback_journal
                        SET phase = ?, error_reason = ?, observed_live_digest = COALESCE(?, observed_live_digest), recorded_at = ?
                        WHERE rollback_id = ? AND owner_id = ? AND fencing_epoch = ? AND phase = 'PREPARED'
                        """,
                        (
                            phase,
                            reason,
                            observed_live_digest,
                            now,
                            rollback_id,
                            eff_owner_id,
                            eff_epoch,
                        ),
                    )
                else:
                    cur = conn.execute(
                        """
                        UPDATE cognitive_rollback_journal
                        SET phase = ?, error_reason = ?, observed_live_digest = COALESCE(?, observed_live_digest), recorded_at = ?
                        WHERE rollback_id = ? AND owner_id = ? AND phase = 'PREPARED'
                        """,
                        (phase, reason, observed_live_digest, now, rollback_id, eff_owner_id),
                    )
                updated = int(cur.rowcount)
                conn.execute("COMMIT;")
                return updated
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK;")
                raise

    def _load_verified_checkpoint_row(
        self, conn: sqlite3.Connection, state_id: str
    ) -> tuple[str, str, str, tuple[str, ...]] | None:
        """Loads and verifies a checkpoint row, returning (handle_token, payload_digest, live_state_digest, layer_names) or None."""
        row = conn.execute(
            """
            SELECT handle_token, layer_names_json, payload_json, payload_digest, live_state_digest, schema_version
            FROM cognitive_checkpoints WHERE checkpoint_id = ?
            """,
            (state_id,),
        ).fetchone()
        if row is None:
            return None
        (
            handle_token,
            names_json,
            payload_json,
            stored_digest,
            stored_live_digest,
            schema_version,
        ) = row
        try:
            layer_names, _layer_states = _verify_checkpoint_row(
                state_id,
                handle_token,
                names_json,
                payload_json,
                stored_digest,
                stored_live_digest,
                schema_version,
            )
        except Exception:
            return None
        return handle_token, stored_digest, stored_live_digest, layer_names

    def get_prepared_rollback(self) -> dict[str, Any] | None:
        """Returns metadata for the active PREPARED journal row, or None if none exists."""
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT rollback_id, target_checkpoint_id, target_digest, target_live_digest, previous_checkpoint_id
                FROM cognitive_rollback_journal
                WHERE phase = 'PREPARED'
                LIMIT 1
                """
            ).fetchone()
            if row is None:
                return None
            rollback_id, target_id, target_digest, target_live_digest, prev_id = row
            target_info = self._load_verified_checkpoint_row(conn, target_id)
            prev_info = (
                self._load_verified_checkpoint_row(conn, prev_id) if prev_id is not None else None
            )
        return {
            "rollback_id": int(rollback_id),
            "target_checkpoint_id": target_id,
            "target_digest": target_digest,
            "target_live_digest": target_live_digest,
            "previous_checkpoint_id": prev_id,
            "target_layer_names": target_info[3] if target_info is not None else None,
            "previous_layer_names": prev_info[3] if prev_info is not None else None,
        }

    def reconcile_prepared_rollback(
        self,
        observed_live_digest: str | None,
        *,
        previous_observed_live_digest: str | None = None,
        reason: str | None = None,
        operator: str = "arkhe-runtime:rollback-reconciler",
    ) -> str | None:
        """Reconciles an orphaned PREPARED rollback row atomically.

        Returns:
            None if no PREPARED row exists, otherwise the resolved journal phase:
            'COMMITTED', 'COMPENSATED', or 'HALTED_SPLIT_BRAIN'.
        """
        now = int(time.time())
        now_ns = time.time_ns()
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE;")
            try:
                row = conn.execute(
                    """
                    SELECT rollback_id, target_checkpoint_id, target_digest, target_live_digest,
                           previous_checkpoint_id, owner_id, fencing_epoch, lease_expires_at
                    FROM cognitive_rollback_journal
                    WHERE phase = 'PREPARED'
                    LIMIT 1
                    """
                ).fetchone()
                if row is None:
                    conn.execute("COMMIT;")
                    return None

                (
                    rollback_id,
                    target_id,
                    target_digest,
                    target_live_digest,
                    prev_id,
                    row_owner_id,
                    row_epoch,
                    row_expires_at,
                ) = row

                is_same_owner = row_owner_id == self._owner_id
                is_in_flight = is_same_owner and self._in_flight_rollback_id == rollback_id
                is_stale = self._is_lease_stale(rollback_id, row_owner_id, row_expires_at, now)
                if is_in_flight or (not is_same_owner and not is_stale):
                    raise RollbackVerificationError(
                        f"Cannot reconcile active unexpired PREPARED lease "
                        f"(rollback_id={rollback_id}, owner_id={row_owner_id!r}, "
                        f"fencing_epoch={row_epoch}, lease_expires_at={row_expires_at})."
                    )

                effective_owner_id = row_owner_id
                effective_epoch = int(row_epoch)
                if not is_same_owner or is_stale:
                    new_epoch = effective_epoch + 1
                    new_expires_at = now + self._lease_ttl_seconds
                    fence_cur = conn.execute(
                        """
                        UPDATE cognitive_rollback_journal
                        SET owner_id = ?, fencing_epoch = ?, lease_expires_at = ?, recorded_at = ?
                        WHERE rollback_id = ? AND owner_id = ? AND fencing_epoch = ? AND phase = 'PREPARED'
                        """,
                        (
                            self._owner_id,
                            new_epoch,
                            new_expires_at,
                            now,
                            rollback_id,
                            row_owner_id,
                            row_epoch,
                        ),
                    )
                    if fence_cur.rowcount != 1:
                        raise RollbackVerificationError(
                            f"Failed to fence PREPARED lease {rollback_id} "
                            f"(owner_id={row_owner_id!r}, fencing_epoch={row_epoch}, "
                            f"updated={fence_cur.rowcount})."
                        )
                    effective_owner_id = self._owner_id
                    effective_epoch = new_epoch

                ks_row = conn.execute(
                    "SELECT engaged FROM broker_global_kill_switch WHERE id = 1"
                ).fetchone()
                ks_already_engaged = ks_row is None or ks_row[0] != 0
                if ks_already_engaged:
                    halt_reason = reason or "reconciliation_halted_kill_switch_already_engaged"
                    cur = conn.execute(
                        """
                        UPDATE cognitive_rollback_journal
                        SET phase = 'HALTED_SPLIT_BRAIN',
                            observed_live_digest = COALESCE(?, observed_live_digest),
                            error_reason = ?,
                            recorded_at = ?
                        WHERE rollback_id = ? AND owner_id = ? AND fencing_epoch = ? AND phase = 'PREPARED'
                        """,
                        (
                            observed_live_digest,
                            halt_reason,
                            now,
                            rollback_id,
                            effective_owner_id,
                            effective_epoch,
                        ),
                    )
                    if cur.rowcount != 1:
                        raise RollbackVerificationError(
                            f"Fencing conflict while halting PREPARED lease {rollback_id} "
                            f"(owner_id={effective_owner_id!r}, fencing_epoch={effective_epoch})."
                        )
                    conn.execute("COMMIT;")
                    return "HALTED_SPLIT_BRAIN"

                if isinstance(observed_live_digest, str) and hmac.compare_digest(
                    observed_live_digest, target_live_digest
                ):
                    target_info = self._load_verified_checkpoint_row(conn, target_id)
                    if (
                        target_info is not None
                        and hmac.compare_digest(target_info[1], target_digest)
                        and hmac.compare_digest(target_info[2], target_live_digest)
                    ):
                        handle_token = target_info[0]
                        cur = conn.execute(
                            """
                            UPDATE cognitive_rollback_journal
                            SET phase = 'COMMITTED',
                                observed_live_digest = ?,
                                error_reason = NULL,
                                recorded_at = ?
                            WHERE rollback_id = ? AND owner_id = ? AND fencing_epoch = ? AND phase = 'PREPARED'
                            """,
                            (
                                observed_live_digest,
                                now,
                                rollback_id,
                                effective_owner_id,
                                effective_epoch,
                            ),
                        )
                        if cur.rowcount != 1:
                            raise RollbackVerificationError(
                                f"Fencing conflict while committing PREPARED lease {rollback_id} "
                                f"(owner_id={effective_owner_id!r}, fencing_epoch={effective_epoch})."
                            )
                        conn.execute(
                            """
                            UPDATE cognitive_checkpoint_active
                            SET active_checkpoint_id = ?, active_handle_token = ?, active_digest = ?, updated_at = ?
                            WHERE id = 1
                            """,
                            (target_id, handle_token, target_digest, now),
                        )
                        conn.execute("COMMIT;")
                        return "COMMITTED"

                prev_candidate = (
                    previous_observed_live_digest
                    if previous_observed_live_digest is not None
                    else observed_live_digest
                )
                if prev_id is not None and isinstance(prev_candidate, str):
                    prev_info = self._load_verified_checkpoint_row(conn, prev_id)
                    if prev_info is not None and hmac.compare_digest(prev_candidate, prev_info[2]):
                        comp_reason = reason or "reconciled_to_previous_checkpoint"
                        cur = conn.execute(
                            """
                            UPDATE cognitive_rollback_journal
                            SET phase = 'COMPENSATED',
                                observed_live_digest = ?,
                                error_reason = ?,
                                recorded_at = ?
                            WHERE rollback_id = ? AND owner_id = ? AND fencing_epoch = ? AND phase = 'PREPARED'
                            """,
                            (
                                prev_candidate,
                                comp_reason,
                                now,
                                rollback_id,
                                effective_owner_id,
                                effective_epoch,
                            ),
                        )
                        if cur.rowcount != 1:
                            raise RollbackVerificationError(
                                f"Fencing conflict while compensating PREPARED lease {rollback_id} "
                                f"(owner_id={effective_owner_id!r}, fencing_epoch={effective_epoch})."
                            )
                        conn.execute("COMMIT;")
                        return "COMPENSATED"

                mismatch_reason = reason or (
                    f"reconciliation_digest_mismatch:{target_id}:observed={observed_live_digest!r}"
                )
                epoch = self._engage_kill_switch_in_tx(
                    conn,
                    operator,
                    f"reconcile_split_brain:{target_id}:{mismatch_reason}",
                    now_ns,
                )
                cur = conn.execute(
                    """
                    UPDATE cognitive_rollback_journal
                    SET phase = 'HALTED_SPLIT_BRAIN',
                        observed_live_digest = COALESCE(?, observed_live_digest),
                        error_reason = ?,
                        recorded_at = ?
                    WHERE rollback_id = ? AND owner_id = ? AND fencing_epoch = ? AND phase = 'PREPARED'
                    """,
                    (
                        observed_live_digest,
                        f"kill_switch_epoch={epoch}: {mismatch_reason}",
                        now,
                        rollback_id,
                        effective_owner_id,
                        effective_epoch,
                    ),
                )
                if cur.rowcount != 1:
                    raise RollbackVerificationError(
                        f"Fencing conflict while marking split-brain PREPARED lease {rollback_id} "
                        f"(owner_id={effective_owner_id!r}, fencing_epoch={effective_epoch})."
                    )
                conn.execute("COMMIT;")
                return "HALTED_SPLIT_BRAIN"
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
        restore_hooks: dict[str, Callable[[Any], None]] | None = None,
        registry: Registry | None = None,
        capture_hooks: dict[str, Callable[[], Any]] | None = None,
        *,
        db_path: str | Path | None = None,
        owner_id: str | None = None,
        lease_ttl_seconds: int = _DEFAULT_LEASE_TTL_SECONDS,
    ):
        self._lock = threading.RLock()
        self._registry: Registry | None = registry
        self._restore_hooks: dict[str, Callable[[Any], None]] = {}
        self._capture_hooks: dict[str, Callable[[], Any]] = {}
        self._active_rollback_state_id: str | None = None
        self._backend = _SqliteWalCheckpointBackend(
            Path(db_path) if db_path is not None else None,
            owner_id=owner_id,
            lease_ttl_seconds=lease_ttl_seconds,
            live_state_capturer=self._capture_live_states_for_recovery,
        )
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
                self.register_restore_hook(layer_name, callback, capture_callback=paired_capture)
        if self._registry is not None or self._capture_hooks:
            self.recover_stale_lease()

    @property
    def owner_id(self) -> str:
        """Unique owner identifier assigned to this RollbackManager instance."""
        return self._backend.owner_id

    @property
    def lease_ttl_seconds(self) -> int:
        """Configured rollback lease TTL in seconds."""
        return self._backend.lease_ttl_seconds

    @property
    def has_prepared_lease(self) -> bool:
        """Returns True if an unreconciled PREPARED rollback lease exists in SQLite WAL."""
        return self._backend.has_prepared_rollback()

    @property
    def current_state_id(self) -> str | None:
        """Read-only active checkpoint identifier persisted in SQLite WAL."""
        return self._backend.active_state_id()

    @property
    def handles(self) -> Mapping[str, CheckpointHandle]:
        """Read-only view of opaque CheckpointHandle tokens."""
        return MappingProxyType(self._backend.list_handles())

    @property
    def kill_switch_engaged(self) -> bool:
        """Read-only view of the persisted L2 kill switch status in broker_global_kill_switch."""
        return self._backend.kill_switch_engaged()

    @property
    def has_prepared_rollback(self) -> bool:
        """Read-only indicator of whether an unreconciled PREPARED rollback lease exists."""
        return self._backend.has_prepared_rollback()

    @property
    def db_path(self) -> Path:
        return self._backend.db_path

    @property
    def active_rollback_state_id(self) -> str | None:
        """Read-only checkpoint state_id currently being restored, if any."""
        return self._active_rollback_state_id

    def _capture_live_states_for_recovery(
        self, layer_names: tuple[str, ...]
    ) -> tuple[dict[str, Any], bool]:
        """Captures live state across registered RestorableLayers and capture_hooks."""
        captured: dict[str, Any] = {}
        complete = True
        for layer_name in layer_names:
            if self._registry is not None and self._registry.has_layer(layer_name):
                plugin = self._registry.resolve(layer_name)
                if isinstance(plugin, RestorableLayer):
                    captured[layer_name] = copy.deepcopy(plugin.capture_state())
                    continue
            if layer_name in self._capture_hooks:
                captured[layer_name] = copy.deepcopy(self._capture_hooks[layer_name]())
            else:
                complete = False
        return captured, complete

    def recover_stale_lease(self) -> str | None:
        """Fences and reconciles any expired or dead-owner PREPARED rollback lease."""
        with self._lock:
            return self._backend.recover_stale_lease(
                live_state_capturer=self._capture_live_states_for_recovery
            )

    def _has_registry_restorable(self, layer_name: str) -> bool:
        if self._registry is None or not self._registry.has_layer(layer_name):
            return False
        return isinstance(self._registry.resolve(layer_name), RestorableLayer)

    def register_restore_hook(
        self,
        layer_name: str,
        callback: Callable[[Any], None],
        *,
        capture_callback: Callable[[], Any] | None = None,
    ) -> None:
        """Registers a restore callback paired with a capture callback (or RestorableLayer)."""
        if not callable(callback):
            raise TypeError(f"Restore hook for layer '{layer_name}' must be callable.")
        with self._lock:
            if capture_callback is not None:
                self.register_capture_hook(layer_name, capture_callback)
            else:
                has_capture = layer_name in self._capture_hooks or self._has_registry_restorable(
                    layer_name
                )
                if not has_capture:
                    raise RollbackVerificationError(
                        f"Restore hook for layer '{layer_name}' requires a paired "
                        "capture_callback or a RestorableLayer registered in Registry."
                    )
                warnings.warn(
                    f"Calling register_restore_hook('{layer_name}', ...) without "
                    "capture_callback is deprecated; pass capture_callback or register "
                    "a RestorableLayer in Registry before save_checkpoint()/rollback().",
                    DeprecationWarning,
                    stacklevel=2,
                )
            self._restore_hooks[layer_name] = callback

    def register_capture_hook(self, layer_name: str, callback: Callable[[], Any]) -> None:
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

    def save_checkpoint(self, state_id: str, layer_states: Mapping[str, Any]) -> CheckpointHandle:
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
        """Validates complete layer coverage (restore and capture) BEFORE any layer mutates."""
        registry_targets: list[tuple[str, RestorableLayer]] = []
        hook_targets: list[tuple[str, Callable[[Any], None]]] = []
        missing: list[str] = []
        missing_capture: list[str] = []

        for layer_name in layer_names:
            has_restorable = False
            covered = False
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
            hook = self._restore_hooks.get(layer_name)
            if hook is not None:
                hook_targets.append((layer_name, hook))
                covered = True
            if not covered:
                missing.append(layer_name)
            elif not has_restorable and layer_name not in self._capture_hooks:
                missing_capture.append(layer_name)

        if missing:
            raise RollbackVerificationError(
                f"Cannot restore checkpoint: layer(s) {sorted(missing)} missing from Registry "
                "(as RestorableLayer) and lack restore hooks."
            )
        if missing_capture:
            raise RollbackVerificationError(
                f"Cannot verify checkpoint: layer(s) {sorted(missing_capture)} lack a "
                "RestorableLayer plugin or registered capture_hook."
            )
        return registry_targets, hook_targets

    def _capture_live_states(
        self,
        layer_names: tuple[str, ...],
        registry_targets: list[tuple[str, RestorableLayer]],
    ) -> tuple[dict[str, Any], bool]:
        """Captures live state for every layer that supports capture_state/capture_hooks."""
        captured: dict[str, Any] = {}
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

    def reconcile_prepared_rollback(self) -> str | None:
        """Reconciles an orphaned PREPARED rollback row against live layer state.

        Returns None if no PREPARED row exists, otherwise returns the resolved
        journal phase: 'COMMITTED', 'COMPENSATED', or 'HALTED_SPLIT_BRAIN'.
        """
        with self._lock:
            prepared = self._backend.get_prepared_rollback()
            if prepared is None:
                return None

            target_layer_names: tuple[str, ...] | None = prepared["target_layer_names"]
            prev_layer_names: tuple[str, ...] | None = prepared["previous_layer_names"]

            observed_live_digest: str | None = None
            previous_observed_live_digest: str | None = None
            capture_error: str | None = None

            if target_layer_names is None:
                capture_error = (
                    f"Target checkpoint '{prepared['target_checkpoint_id']}' missing or failed "
                    "integrity verification during reconciliation."
                )
            else:
                try:
                    registry_targets, _hook_targets = self._resolve_layer_handlers(
                        target_layer_names
                    )
                    live_states, complete = self._capture_live_states(
                        target_layer_names, registry_targets
                    )
                    if not complete:
                        capture_error = "Live state capture incomplete during reconciliation."
                    else:
                        observed_live_digest = _compute_live_digest(live_states)
                except Exception as exc:
                    capture_error = f"Live state capture/digest failed during reconciliation: {exc}"

            if prev_layer_names is not None and prev_layer_names != target_layer_names:
                try:
                    prev_registry_targets, _prev_hook_targets = self._resolve_layer_handlers(
                        prev_layer_names
                    )
                    prev_live_states, prev_complete = self._capture_live_states(
                        prev_layer_names, prev_registry_targets
                    )
                    if prev_complete:
                        previous_observed_live_digest = _compute_live_digest(prev_live_states)
                except Exception:
                    previous_observed_live_digest = None

            return self._backend.reconcile_prepared_rollback(
                observed_live_digest,
                previous_observed_live_digest=previous_observed_live_digest,
                reason=capture_error,
            )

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
            self.recover_stale_lease()

            available_layers: set[str] = set(self._restore_hooks.keys()) & set(
                self._capture_hooks.keys()
            )
            if self._registry is not None:
                for lname in self._registry.layer_names():
                    plugin = self._registry.resolve(lname)
                    if isinstance(plugin, RestorableLayer):
                        available_layers.add(lname)

            # Cryptographically verify target checkpoint before checking layer coverage.
            verified_handle = self._backend.get_verified_handle(state_id)
            if verified_handle is not None:
                self._resolve_layer_handlers(verified_handle.layer_names)

            rollback_id, handle, target_states, expected_live_digest = (
                self._backend.prepare_rollback(
                    state_id,
                    available_layers,
                    owner_id=self.owner_id,
                    lease_ttl_seconds=self.lease_ttl_seconds,
                    live_state_capturer=self._capture_live_states_for_recovery,
                )
            )
            fencing_epoch = self._backend.get_prepared_epoch(rollback_id)
            self._active_rollback_state_id = state_id
            self._backend.set_in_flight_rollback(rollback_id)
            try:
                registry_targets, hook_targets = self._resolve_layer_handlers(handle.layer_names)

                pre_live: dict[str, Any] = {}
                pre_complete = False
                pre_digest: str | None = None
                try:
                    pre_live, pre_complete = self._capture_live_states(
                        handle.layer_names, registry_targets
                    )
                    if pre_complete:
                        pre_digest = _compute_live_digest(pre_live)
                except Exception:
                    pre_live = {}
                    pre_complete = False
                    pre_digest = None

                mutated_registry: list[tuple[str, RestorableLayer]] = []
                mutated_hooks: list[tuple[str, Callable[[Any], None]]] = []

                def _compensate(reason: str) -> NoReturn:
                    comp_ok = False
                    if pre_complete and pre_digest is not None:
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
                        updated = self._backend.record_rollback_failure(
                            rollback_id,
                            "COMPENSATED",
                            reason,
                            owner_id=self.owner_id,
                            fencing_epoch=fencing_epoch,
                        )
                        if updated != 1:
                            epoch = self._backend.engage_kill_switch(
                                "arkhe-runtime:rollback-adapter",
                                f"rollback_fencing_conflict:{state_id}:rollback_id={rollback_id}:{reason}",
                            )
                            raise KillSwitchEngagedError(
                                f"Rollback to '{state_id}' lost fencing ownership during compensation "
                                f"(updated={updated}, reason={reason}); persisted L2 kill switch engaged "
                                f"(epoch={epoch})."
                            )
                        if self._backend.is_persisted_kill_switch_engaged():
                            raise KillSwitchEngagedError(
                                f"Rollback to '{state_id}' failed ({reason}); "
                                "persisted L2 kill switch is engaged."
                            )
                        raise RollbackVerificationError(
                            f"Rollback to '{state_id}' failed ({reason}); pre-restore state compensated."
                        )
                    epoch = self._backend.engage_kill_switch(
                        "arkhe-runtime:rollback-adapter",
                        f"uncompensated_split_brain:{state_id}:{reason}",
                    )
                    self._backend.record_rollback_failure(
                        rollback_id,
                        "HALTED_SPLIT_BRAIN",
                        f"kill_switch_epoch={epoch}: {reason}",
                        owner_id=self.owner_id,
                        fencing_epoch=fencing_epoch,
                    )
                    raise KillSwitchEngagedError(
                        f"Rollback to '{state_id}' left inconsistent state ({reason}); "
                        f"persisted L2 kill switch engaged (epoch={epoch})."
                    )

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
                        "Post-restore live state capture incomplete: one or more layers lack capture hooks."
                    )

                try:
                    observed_digest = _compute_live_digest(post_live)
                except Exception as exc:
                    _compensate(f"Post-restore digest computation failed: {exc}")

                if not hmac.compare_digest(observed_digest, expected_live_digest):
                    _compensate(
                        f"Post-restore digest verification failed: expected {expected_live_digest}, "
                        f"observed {observed_digest}"
                    )

                try:
                    self._backend.commit_rollback(
                        rollback_id,
                        handle,
                        observed_digest,
                        owner_id=self.owner_id,
                        fencing_epoch=fencing_epoch,
                    )
                except KillSwitchEngagedError as exc:
                    self._backend.record_rollback_failure(
                        rollback_id,
                        "HALTED_SPLIT_BRAIN",
                        f"commit_rollback rejected by kill switch: {exc}",
                        observed_live_digest=observed_digest,
                        owner_id=self.owner_id,
                        fencing_epoch=fencing_epoch,
                    )
                    raise
                except Exception as exc:
                    _compensate(f"commit_rollback failed: {exc}")
                return handle
            finally:
                self._backend.set_in_flight_rollback(None)
                self._active_rollback_state_id = None
