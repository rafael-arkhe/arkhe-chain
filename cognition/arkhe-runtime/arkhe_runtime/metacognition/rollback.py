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
import math
import os
import sqlite3
import struct
import tempfile
import threading
import time
import uuid
import warnings
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Any, NoReturn, Protocol, runtime_checkable

from arkhe_runtime.experiment_contract import (
    ExperimentContractError,
    jcs_canonical_bytes,
    strict_json_loads,
)

from ..registry import Registry, RestorableLayer

try:
    import fcntl as _fcntl
except ImportError:  # pragma: no cover - non-POSIX platforms
    _fcntl = None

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
MAX_STATE_DEPTH = 64

# Layout binário canônico de 64 bytes compartilhado com `arkhe-kernel::kill_switch_shm`.
_KS_SHM_MAGIC = b"ARKHKS01"
_KS_SHM_VERSION = 1
_KS_SHM_PAGE_BYTES = 64
_KS_SHM_DISENGAGED = 0
_KS_SHM_ENGAGED = 1
_KS_SHM_UNAVAILABLE = 2
_KS_SHM_PATH_ENV = "ARKHE_KILL_SWITCH_SHM_PATH"


def _build_crc32c_table() -> tuple[int, ...]:
    table: list[int] = []
    for i in range(256):
        crc = i
        for _ in range(8):
            if crc & 1:
                crc = (crc >> 1) ^ 0x82F63B78
            else:
                crc >>= 1
        table.append(crc)
    return tuple(table)


_CRC32C_TABLE = _build_crc32c_table()


def _crc32c(data: bytes) -> int:
    crc = 0xFFFFFFFF
    for byte in data:
        crc = (crc >> 8) ^ _CRC32C_TABLE[(crc ^ byte) & 0xFF]
    return (~crc) & 0xFFFFFFFF


def _encode_ks_shm_page(state: int, epoch: int, updated_at_ns: int) -> bytes:
    buf = bytearray(_KS_SHM_PAGE_BYTES)
    buf[0:8] = _KS_SHM_MAGIC
    struct.pack_into("<I", buf, 8, _KS_SHM_VERSION)
    buf[12] = state & 0xFF
    struct.pack_into("<Q", buf, 16, epoch)
    struct.pack_into("<q", buf, 24, updated_at_ns)
    checksum = _crc32c(bytes(buf[0:60]))
    struct.pack_into("<I", buf, 60, checksum)
    return bytes(buf)


def _decode_ks_shm_page(raw: bytes) -> tuple[int, int, int]:
    if len(raw) != _KS_SHM_PAGE_BYTES:
        raise OSError("página compartilhada do kill switch truncada (< 64 bytes)")
    if raw[0:8] != _KS_SHM_MAGIC:
        raise OSError("magic inválido na página compartilhada do kill switch")
    version = struct.unpack_from("<I", raw, 8)[0]
    if version != _KS_SHM_VERSION:
        raise OSError(f"versão não suportada na página compartilhada do kill switch: {version}")
    stored_crc = struct.unpack_from("<I", raw, 60)[0]
    if stored_crc != _crc32c(raw[0:60]):
        raise OSError("checksum CRC32C inválido na página compartilhada do kill switch")
    state = raw[12]
    if state > _KS_SHM_UNAVAILABLE:
        raise OSError(f"estado inválido na página compartilhada do kill switch: {state}")
    epoch = struct.unpack_from("<Q", raw, 16)[0]
    updated_at_ns = struct.unpack_from("<q", raw, 24)[0]
    return state, epoch, updated_at_ns


def _pwrite_all(fd: int, data: bytes, offset: int = 0) -> None:
    written = 0
    total = len(data)
    while written < total:
        n = os.pwrite(fd, data[written:], offset + written)
        if n <= 0:
            raise OSError("escrita incompleta na página compartilhada do kill switch")
        written += n


def _sync_kill_switch_shm_engaged(shm_path: Path, sqlite_epoch: int, now_ns: int) -> int:
    """Grava `KS_SHM_ENGAGED` na página SHM de 64 bytes com incremento monotônico sob `flock`."""
    shm_path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(shm_path), os.O_RDWR | os.O_CREAT, 0o600)
    locked = False
    try:
        if _fcntl is not None:
            _fcntl.flock(fd, _fcntl.LOCK_EX)
            locked = True
        size = os.fstat(fd).st_size
        if size == 0:
            target_epoch = max(int(sqlite_epoch), 1)
        elif size < _KS_SHM_PAGE_BYTES:
            raise OSError("página compartilhada do kill switch truncada (< 64 bytes)")
        else:
            raw = os.pread(fd, _KS_SHM_PAGE_BYTES, 0)
            _existing_state, existing_epoch, _ = _decode_ks_shm_page(raw)
            target_epoch = (
                int(sqlite_epoch) if int(sqlite_epoch) > existing_epoch else existing_epoch + 1
            )
        page = _encode_ks_shm_page(_KS_SHM_ENGAGED, target_epoch, int(now_ns))
        _pwrite_all(fd, page, 0)
        if hasattr(os, "fdatasync"):
            os.fdatasync(fd)
        else:
            os.fsync(fd)
        return target_epoch
    finally:
        if locked and _fcntl is not None:
            _fcntl.flock(fd, _fcntl.LOCK_UN)
        os.close(fd)


def _read_kill_switch_shm(shm_path: Path) -> tuple[int, int, int] | None:
    """Lê e valida a página SHM de 64 bytes (magic, versão, estado e CRC32C).

    Retorna ``None`` se o arquivo SHM ainda não existir; lança ``OSError``
    em qualquer erro de leitura, truncamento ou corrupção (fail-closed).
    """
    try:
        fd = os.open(str(shm_path), os.O_RDONLY)
    except FileNotFoundError:
        return None
    try:
        last_exc: OSError | None = None
        for _ in range(3):
            size = os.fstat(fd).st_size
            if size < _KS_SHM_PAGE_BYTES:
                last_exc = OSError("página compartilhada do kill switch truncada (< 64 bytes)")
                continue
            raw = os.pread(fd, _KS_SHM_PAGE_BYTES, 0)
            try:
                return _decode_ks_shm_page(raw)
            except OSError as exc:
                last_exc = exc
        assert last_exc is not None
        raise last_exc
    finally:
        os.close(fd)


def _reconcile_kill_switch_status(
    conn: sqlite3.Connection, shm_path: Path | None
) -> tuple[bool, str]:
    """Reconcilia o estado do kill switch L2 entre SQLite e página SHM (fail-closed)."""
    row = conn.execute(
        "SELECT engaged, reason, epoch FROM broker_global_kill_switch WHERE id = 1"
    ).fetchone()
    if row is None:
        return True, "L2 kill switch singleton row missing (fail-closed)."
    engaged, reason, raw_epoch = row
    if engaged == 1:
        return True, f"L2 kill switch engaged: {reason}"
    if engaged != 0:
        return True, f"L2 kill switch state corrupted: {engaged!r}"
    if isinstance(raw_epoch, bool) or not isinstance(raw_epoch, int) or raw_epoch < 0:
        return True, f"L2 kill switch epoch corrupted: {raw_epoch!r}"
    if shm_path is not None:
        try:
            shm_result = _read_kill_switch_shm(shm_path)
        except OSError as exc:
            return True, f"L2 kill switch SHM unavailable or corrupted (fail-closed): {exc}"
        if shm_result is not None:
            shm_state, shm_epoch, _updated_at_ns = shm_result
            if shm_epoch >= raw_epoch:
                if shm_state == _KS_SHM_ENGAGED:
                    return (
                        True,
                        f"L2 kill switch engaged in SHM "
                        f"(shm_epoch={shm_epoch}, sqlite_epoch={raw_epoch}).",
                    )
                if shm_state != _KS_SHM_DISENGAGED:
                    return (
                        True,
                        f"L2 kill switch SHM unavailable "
                        f"(state={shm_state}, shm_epoch={shm_epoch}, sqlite_epoch={raw_epoch}).",
                    )
    return False, ""


class RollbackVerificationError(ValueError):
    """Raised when rollback coverage, integrity, or post-restore verification fails."""


class KillSwitchEngagedError(RollbackVerificationError):
    """Raised when the persisted L2 kill switch is engaged (e.g. uncompensated split-brain)."""


class CheckpointIntegrityError(RollbackVerificationError):
    """Raised fail-closed when cross-run WAL checkpoint verification or hydration fails."""


class StateRecursionError(RollbackVerificationError):
    """Erro tipado fail-closed para ciclos de referência ou profundidade excessiva de estado."""


class CyclicStateReferenceError(StateRecursionError):
    """Erro tipado fail-closed quando um ciclo de referência é detectado no estado."""


class StateDepthExceededError(StateRecursionError):
    """Erro tipado fail-closed quando o aninhamento de estado excede `MAX_STATE_DEPTH`."""


@dataclass(frozen=True)
class ContainmentStatus:
    """Atomic snapshot of L2 kill switch and PREPARED rollback lease containment state."""

    kill_switch_engaged: bool
    has_prepared_lease: bool
    prepared_rollback_id: int | None = None
    prepared_owner_id: str | None = None
    prepared_fencing_epoch: int | None = None

    @property
    def blocked(self) -> bool:
        return bool(self.kill_switch_engaged or self.has_prepared_lease)


def _freeze_value(
    value: Any,
    *,
    max_depth: int = MAX_STATE_DEPTH,
    _depth: int = 0,
    _active_ids: set[int] | None = None,
) -> Any:
    """Congela recursivamente mappings/sequências com detecção determinística de ciclos e profundidade."""
    if _depth > max_depth:
        raise StateDepthExceededError(
            f"Profundidade de estado excedeu o limite máximo MAX_STATE_DEPTH={max_depth} ao congelar."
        )
    if isinstance(value, (Mapping, list, tuple)):
        active = _active_ids if _active_ids is not None else set()
        obj_id = id(value)
        if obj_id in active:
            raise CyclicStateReferenceError(
                f"Referência cíclica detectada ao congelar estado ({type(value).__qualname__})."
            )
        active.add(obj_id)
        try:
            if isinstance(value, Mapping):
                return MappingProxyType(
                    {
                        k: _freeze_value(
                            v,
                            max_depth=max_depth,
                            _depth=_depth + 1,
                            _active_ids=active,
                        )
                        for k, v in value.items()
                    }
                )
            return tuple(
                _freeze_value(
                    item,
                    max_depth=max_depth,
                    _depth=_depth + 1,
                    _active_ids=active,
                )
                for item in value
            )
        finally:
            active.discard(obj_id)
    return value


def _thaw_value(
    value: Any,
    *,
    max_depth: int = MAX_STATE_DEPTH,
    _depth: int = 0,
    _active_ids: set[int] | None = None,
) -> Any:
    """Descongela recursivamente mappings/sequências com guarda fail-closed contra ciclos e profundidade."""
    if _depth > max_depth:
        raise StateDepthExceededError(
            f"Profundidade de estado excedeu o limite máximo MAX_STATE_DEPTH={max_depth} ao descongelar."
        )
    if isinstance(value, (Mapping, list, tuple)):
        active = _active_ids if _active_ids is not None else set()
        obj_id = id(value)
        if obj_id in active:
            raise CyclicStateReferenceError(
                f"Referência cíclica detectada ao serializar/descongelar estado ({type(value).__qualname__})."
            )
        active.add(obj_id)
        try:
            if isinstance(value, Mapping):
                return {
                    k: _thaw_value(
                        v,
                        max_depth=max_depth,
                        _depth=_depth + 1,
                        _active_ids=active,
                    )
                    for k, v in value.items()
                }
            return [
                _thaw_value(
                    item,
                    max_depth=max_depth,
                    _depth=_depth + 1,
                    _active_ids=active,
                )
                for item in value
            ]
        finally:
            active.discard(obj_id)
    try:
        return copy.deepcopy(value)
    except RecursionError as exc:
        raise StateRecursionError(
            f"Recursão excessiva detectada ao copiar valor do tipo {type(value).__qualname__}."
        ) from exc


def _canonical_json_bytes(value: Any, *, max_depth: int = MAX_STATE_DEPTH) -> bytes:
    """Serializa valor segundo o contrato F0.1 (`UTF-8 -> NFC -> RFC 8785 JCS`).

    Rejeita fail-closed `NaN`/`Inf`, UTF-8 inválido, colisões de chave após
    normalização NFC, tipos não suportados, referências cíclicas e aninhamento
    acima de `max_depth`, normalizando `-0.0 -> 0` e ordenando chaves por
    unidades de código `UTF-16-BE`.
    """
    thawed = _thaw_value(value, max_depth=max_depth)
    try:
        return jcs_canonical_bytes(thawed)
    except ExperimentContractError as exc:
        if exc.reason == "unsupported_jcs_value_type":
            raise TypeError(str(exc)) from exc
        raise


def _diagnostic_canonicalize(
    value: Any,
    *,
    max_depth: int = MAX_STATE_DEPTH,
    _depth: int = 0,
    _path: str = "$",
    _active_paths: dict[int, str] | None = None,
) -> Any:
    """Converte valor em estrutura JSON diagnóstica marcando NaN/Inf, ciclos e profundidade sem RecursionError."""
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
    if _depth > max_depth:
        return {"__depth_exceeded__": max_depth}
    if isinstance(value, (Mapping, list, tuple)):
        active = _active_paths if _active_paths is not None else {}
        obj_id = id(value)
        if obj_id in active:
            return {"__cycle__": active[obj_id]}
        active[obj_id] = _path
        try:
            if isinstance(value, Mapping):
                return {
                    str(key): _diagnostic_canonicalize(
                        val,
                        max_depth=max_depth,
                        _depth=_depth + 1,
                        _path=f"{_path}.{key}",
                        _active_paths=active,
                    )
                    for key, val in sorted(value.items(), key=lambda item: str(item[0]))
                }
            return [
                _diagnostic_canonicalize(
                    item,
                    max_depth=max_depth,
                    _depth=_depth + 1,
                    _path=f"{_path}[{idx}]",
                    _active_paths=active,
                )
                for idx, item in enumerate(value)
            ]
        finally:
            active.pop(obj_id, None)
    try:
        return {"__repr__": f"{type(value).__qualname__}:{repr(value)}"}
    except Exception:
        return {"__type__": type(value).__qualname__}


def _compute_diagnostic_live_digest(layer_states: Mapping[str, Any]) -> str:
    """Computa digest diagnóstico canônico F0.1 (`UTF-8 -> NFC -> RFC 8785 JCS`) sobre estados vivos com NaN/Inf/ciclos."""
    payload = jcs_canonical_bytes(_diagnostic_canonicalize(layer_states))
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
        },
        max_depth=MAX_STATE_DEPTH + 1,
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
        },
        max_depth=MAX_STATE_DEPTH + 1,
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
        layer_states = strict_json_loads(payload_json)
    except (ExperimentContractError, TypeError, ValueError) as exc:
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
        parsed_names = strict_json_loads(names_json)
    except (ExperimentContractError, TypeError, ValueError) as exc:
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
        parsed_names = strict_json_loads(names_json)
        layer_states = strict_json_loads(payload_json)
    except (ExperimentContractError, TypeError, ValueError) as exc:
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


@runtime_checkable
class CrossRunCheckpointStore(Protocol):
    """Protocolo canônico para persistência e hidratação cross-run de checkpoints WAL."""

    @property
    def db_path(self) -> Path: ...

    @property
    def current_state_id(self) -> str | None: ...

    @property
    def handles(self) -> Mapping[str, CheckpointHandle]: ...

    def save_checkpoint(
        self, state_id: str, layer_states: Mapping[str, Any]
    ) -> CheckpointHandle: ...

    def rollback(self, state_id: str) -> CheckpointHandle: ...

    def latest_verified_handle(self) -> CheckpointHandle | None: ...

    def hydrate_from_checkpoint(
        self,
        state_id: str | None = None,
        *,
        expected_layers: Sequence[str] | None = None,
    ) -> CheckpointHandle: ...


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


class _RollbackLeaseCoordinator:
    """Single fenced state machine for all PREPARED rollback lease SQL transitions."""

    def containment_status(
        self, conn: sqlite3.Connection, shm_path: Path | None = None
    ) -> ContainmentStatus:
        """Reads L2 kill switch (SQLite + SHM) and active PREPARED lease atomically."""
        ks_engaged, _reason = _reconcile_kill_switch_status(conn, shm_path)
        prep_row = conn.execute(
            """
            SELECT rollback_id, owner_id, fencing_epoch
            FROM cognitive_rollback_journal
            WHERE phase = 'PREPARED'
            LIMIT 1
            """
        ).fetchone()
        if prep_row is None:
            return ContainmentStatus(
                kill_switch_engaged=ks_engaged,
                has_prepared_lease=False,
            )
        return ContainmentStatus(
            kill_switch_engaged=ks_engaged,
            has_prepared_lease=True,
            prepared_rollback_id=int(prep_row[0]),
            prepared_owner_id=str(prep_row[1]),
            prepared_fencing_epoch=int(prep_row[2]),
        )

    def prepare(
        self,
        conn: sqlite3.Connection,
        *,
        state_id: str,
        stored_digest: str,
        stored_live_digest: str,
        prev_id: str | None,
        owner_id: str,
        lease_ttl_seconds: int,
        now: int,
    ) -> tuple[int, int]:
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
        lease_expires_at = now + lease_ttl_seconds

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
                    owner_id,
                    fencing_epoch,
                    lease_expires_at,
                ),
            )
        except sqlite3.IntegrityError as exc:
            raise RollbackVerificationError(
                f"Concurrent rollback already in PREPARED phase: {exc}"
            ) from exc
        return int(cur.lastrowid), fencing_epoch

    def fence_prepared(
        self,
        conn: sqlite3.Connection,
        *,
        caller_owner_id: str,
        caller_in_flight_rollback_id: int | None,
        lease_ttl_seconds: int,
        now: int,
        allow_own_unattached: bool = False,
        reject_live_other_owner: bool = False,
    ) -> dict[str, Any] | None:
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

        in_flight_here = (
            old_owner_id == caller_owner_id and caller_in_flight_rollback_id == rollback_id
        )
        if in_flight_here:
            if reject_live_other_owner:
                raise RollbackVerificationError(
                    f"Cannot reconcile active in-flight PREPARED rollback lease "
                    f"(rollback_id={rollback_id}, owner_id={old_owner_id!r}, "
                    f"fencing_epoch={old_epoch})."
                )
            return None

        is_expired = int(old_expires_at) <= now
        is_dead_other = old_owner_id != caller_owner_id and _is_dead_local_process(old_owner_id)
        is_own_unattached = allow_own_unattached and old_owner_id == caller_owner_id
        if not (is_expired or is_dead_other or is_own_unattached):
            if reject_live_other_owner:
                raise RollbackVerificationError(
                    f"Cannot reconcile active PREPARED rollback lease "
                    f"(rollback_id={rollback_id}) owned by live worker "
                    f"{old_owner_id!r} (fencing_epoch={old_epoch})."
                )
            return None

        new_epoch = int(old_epoch) + 1
        new_expires_at = now + lease_ttl_seconds
        cur = conn.execute(
            """
            UPDATE cognitive_rollback_journal
            SET owner_id = ?, fencing_epoch = ?, lease_expires_at = ?, recorded_at = ?
            WHERE rollback_id = ? AND owner_id = ? AND fencing_epoch = ? AND phase = 'PREPARED'
            """,
            (
                caller_owner_id,
                new_epoch,
                new_expires_at,
                now,
                rollback_id,
                old_owner_id,
                old_epoch,
            ),
        )
        if cur.rowcount != 1:
            return None

        return {
            "rollback_id": int(rollback_id),
            "target_checkpoint_id": target_checkpoint_id,
            "target_digest": target_digest,
            "target_live_digest": target_live_digest,
            "previous_checkpoint_id": previous_checkpoint_id,
            "old_owner_id": old_owner_id,
            "old_epoch": int(old_epoch),
            "new_epoch": new_epoch,
        }

    def transition_prepared(
        self,
        conn: sqlite3.Connection,
        rollback_id: int,
        target_phase: str,
        *,
        owner_id: str,
        fencing_epoch: int,
        observed_live_digest: str | None = None,
        error_reason: str | None = None,
        now: int | None = None,
    ) -> int:
        if not isinstance(owner_id, str) or not owner_id.strip():
            raise RollbackVerificationError(
                f"Cannot transition rollback {rollback_id}: invalid owner_id {owner_id!r}."
            )
        if isinstance(fencing_epoch, bool) or not isinstance(fencing_epoch, int):
            raise RollbackVerificationError(
                f"Cannot transition rollback {rollback_id}: missing fencing_epoch for owner {owner_id!r}."
            )
        ts = int(time.time()) if now is None else now
        cur = conn.execute(
            """
            UPDATE cognitive_rollback_journal
            SET phase = ?,
                error_reason = ?,
                observed_live_digest = COALESCE(?, observed_live_digest),
                recorded_at = ?
            WHERE rollback_id = ? AND owner_id = ? AND fencing_epoch = ? AND phase = 'PREPARED'
            """,
            (
                target_phase,
                error_reason,
                observed_live_digest,
                ts,
                rollback_id,
                owner_id,
                fencing_epoch,
            ),
        )
        return int(cur.rowcount)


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
        self._coordinator = _RollbackLeaseCoordinator()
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
        for suffix in ("", "-wal", "-shm", ".kill-switch-shm"):
            p = Path(f"{self._db_path}{suffix}")
            try:
                if p.exists():
                    p.unlink()
            except OSError:
                pass

    def _resolve_kill_switch_shm_path(self) -> Path:
        env_path = os.environ.get(_KS_SHM_PATH_ENV, "").strip()
        if env_path:
            return Path(env_path)
        return Path(f"{self._db_path}.kill-switch-shm")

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
        ks_engaged, reason = _reconcile_kill_switch_status(
            conn, self._resolve_kill_switch_shm_path()
        )
        if ks_engaged:
            raise KillSwitchEngagedError(reason)

    def _assert_no_prepared_rollback(self, conn: sqlite3.Connection) -> None:
        active_prepared = conn.execute(
            "SELECT rollback_id FROM cognitive_rollback_journal WHERE phase = 'PREPARED' LIMIT 1"
        ).fetchone()
        if active_prepared is not None:
            raise RollbackVerificationError(
                "Cannot proceed while rollback is in PREPARED phase "
                f"(rollback_id={active_prepared[0]})."
            )

    def containment_status(self) -> ContainmentStatus:
        """Reads kill switch and PREPARED lease state in a single SQLite read transaction."""
        with self._connect() as conn:
            conn.execute("BEGIN DEFERRED;")
            try:
                status = self._coordinator.containment_status(
                    conn, shm_path=self._resolve_kill_switch_shm_path()
                )
                conn.execute("COMMIT;")
                return status
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK;")
                raise

    def has_prepared_lease(self) -> bool:
        return self.containment_status().has_prepared_lease

    def has_prepared_rollback(self) -> bool:
        return self.containment_status().has_prepared_lease

    def is_persisted_kill_switch_engaged(self) -> bool:
        return self.containment_status().kill_switch_engaged

    def kill_switch_engaged(self) -> bool:
        return self.containment_status().kill_switch_engaged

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
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK;")
                raise
        _sync_kill_switch_shm_engaged(self._resolve_kill_switch_shm_path(), next_epoch, now_ns)
        return next_epoch

    def active_state_id(self) -> str | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT active_checkpoint_id FROM cognitive_checkpoint_active WHERE id = 1"
            ).fetchone()
            return row[0] if row is not None else None

    def latest_verified_handle(self) -> CheckpointHandle | None:
        """Retorna o `CheckpointHandle` ativo/mais recente verificado por digest, ou `None`."""
        with self._connect() as conn:
            active_row = conn.execute(
                """
                SELECT active_checkpoint_id, active_handle_token, active_digest
                FROM cognitive_checkpoint_active
                WHERE id = 1
                """
            ).fetchone()
            target_id: str | None = None
            expected_active_token: str | None = None
            expected_active_digest: str | None = None
            if active_row is not None and active_row[0] is not None:
                target_id = str(active_row[0])
                expected_active_token = None if active_row[1] is None else str(active_row[1])
                expected_active_digest = None if active_row[2] is None else str(active_row[2])
            else:
                latest_row = conn.execute(
                    """
                    SELECT checkpoint_id
                    FROM cognitive_checkpoints
                    ORDER BY created_at DESC, rowid DESC
                    LIMIT 1
                    """
                ).fetchone()
                if latest_row is None:
                    return None
                target_id = str(latest_row[0])

            loaded = self._load_verified_checkpoint_in_conn(conn, target_id)
            if loaded is None:
                raise CheckpointIntegrityError(
                    f"Active checkpoint '{target_id}' missing from cognitive_checkpoints."
                )
            handle, _layer_states, _live_digest = loaded
            if expected_active_token is not None and not hmac.compare_digest(
                expected_active_token, handle.handle_token
            ):
                raise CheckpointIntegrityError(
                    f"Active checkpoint '{target_id}' handle_token mismatch."
                )
            if expected_active_digest is not None and not hmac.compare_digest(
                expected_active_digest, handle.digest
            ):
                raise CheckpointIntegrityError(
                    f"Active checkpoint '{target_id}' digest mismatch against active pointer."
                )
            return handle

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
                        jcs_canonical_bytes(list(layer_names)).decode("utf-8"),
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
        *,
        allow_own_unattached: bool = False,
        reject_live_other_owner: bool = False,
        operator: str = "arkhe-runtime:rollback-recovery",
    ) -> str | None:
        """Atomically fences and reconciles an expired or dead-owner PREPARED rollback lease.

        Returns the resulting terminal phase ('COMMITTED', 'COMPENSATED', or
        'HALTED_SPLIT_BRAIN'), or None if no eligible PREPARED lease existed.
        """
        capturer = live_state_capturer or self._live_state_capturer
        now = int(time.time())

        # Step 1: Atomically detect and fence the PREPARED lease inside BEGIN IMMEDIATE.
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE;")
            try:
                fenced = self._coordinator.fence_prepared(
                    conn,
                    caller_owner_id=self._owner_id,
                    caller_in_flight_rollback_id=self._in_flight_rollback_id,
                    lease_ttl_seconds=self._lease_ttl_seconds,
                    now=now,
                    allow_own_unattached=allow_own_unattached,
                    reject_live_other_owner=reject_live_other_owner,
                )
                if fenced is None:
                    conn.execute("COMMIT;")
                    return None

                rollback_id = fenced["rollback_id"]
                target_checkpoint_id = fenced["target_checkpoint_id"]
                target_digest = fenced["target_digest"]
                target_live_digest = fenced["target_live_digest"]
                previous_checkpoint_id = fenced["previous_checkpoint_id"]
                old_owner_id = fenced["old_owner_id"]
                old_epoch = fenced["old_epoch"]
                new_epoch = fenced["new_epoch"]
                self._prepared_epochs[rollback_id] = new_epoch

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
            except RollbackVerificationError as exc:
                ks_epoch = self.engage_kill_switch(
                    operator,
                    f"fencing_mismatch_during_recovery_commit:rollback_id={rollback_id}:{exc}",
                )
                raise KillSwitchEngagedError(
                    f"Rollback recovery lost fencing ownership on commit ({exc}); "
                    f"persisted L2 kill switch engaged (epoch={ks_epoch})."
                ) from exc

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
        ks_epoch = self.engage_kill_switch(operator, split_reason)
        updated = self.record_rollback_failure(
            rollback_id,
            "HALTED_SPLIT_BRAIN",
            f"kill_switch_epoch={ks_epoch}: {split_reason}",
            observed_live_digest=observed_live_digest,
            owner_id=self._owner_id,
            fencing_epoch=new_epoch,
        )
        if updated != 1:
            raise KillSwitchEngagedError(
                f"Rollback recovery lost fencing ownership while recording split-brain "
                f"(updated={updated}); persisted L2 kill switch engaged (epoch={ks_epoch})."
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

                prev_row = conn.execute(
                    "SELECT active_checkpoint_id FROM cognitive_checkpoint_active WHERE id = 1"
                ).fetchone()
                prev_id = prev_row[0] if prev_row is not None else None
                rollback_id, fencing_epoch = self._coordinator.prepare(
                    conn,
                    state_id=state_id,
                    stored_digest=stored_digest,
                    stored_live_digest=stored_live_digest,
                    prev_id=prev_id,
                    owner_id=eff_owner_id,
                    lease_ttl_seconds=eff_ttl,
                    now=now,
                )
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
                updated = self._coordinator.transition_prepared(
                    conn,
                    rollback_id,
                    "COMMITTED",
                    owner_id=eff_owner_id,
                    fencing_epoch=eff_epoch,
                    observed_live_digest=observed_live_digest,
                    error_reason=None,
                    now=now,
                )
                if updated != 1:
                    raise RollbackVerificationError(
                        f"Cannot commit rollback {rollback_id}: expected 1 PREPARED journal row "
                        f"for owner_id={eff_owner_id!r}, fencing_epoch={eff_epoch}, "
                        f"updated {updated}."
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
        if eff_epoch is None:
            raise RollbackVerificationError(
                f"Cannot record rollback failure for {rollback_id}: "
                f"missing fencing_epoch for owner '{eff_owner_id}'."
            )
        now = int(time.time())
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE;")
            try:
                updated = self._coordinator.transition_prepared(
                    conn,
                    rollback_id,
                    phase,
                    owner_id=eff_owner_id,
                    fencing_epoch=eff_epoch,
                    observed_live_digest=observed_live_digest,
                    error_reason=reason,
                    now=now,
                )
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
        live_state_capturer: Callable[[tuple[str, ...]], tuple[dict[str, Any], bool]] | None = None,
        *,
        operator: str = "arkhe-runtime:rollback-reconciler",
    ) -> str | None:
        """Reconciles an orphaned PREPARED rollback row through the unified fenced recovery path."""
        return self.recover_stale_lease(
            live_state_capturer=live_state_capturer,
            allow_own_unattached=True,
            reject_live_other_owner=True,
            operator=operator,
        )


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

    def containment_status(self) -> ContainmentStatus:
        """Atomically reads both L2 kill switch and active PREPARED lease state."""
        return self._backend.containment_status()

    @property
    def has_prepared_lease(self) -> bool:
        """Returns True if an unreconciled PREPARED rollback lease exists in SQLite WAL."""
        return self._backend.containment_status().has_prepared_lease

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

    def _capture_single_layer_state(
        self,
        layer_name: str,
        plugin: RestorableLayer | None,
    ) -> tuple[Any, bool]:
        """Captures live state from Registry and/or capture_hook, failing closed on divergence."""
        has_hook = layer_name in self._capture_hooks
        if plugin is not None and has_hook:
            reg_state = copy.deepcopy(plugin.capture_state())
            hook_state = copy.deepcopy(self._capture_hooks[layer_name]())
            reg_digest = _compute_live_digest({layer_name: reg_state})
            hook_digest = _compute_live_digest({layer_name: hook_state})
            if not hmac.compare_digest(reg_digest, hook_digest):
                raise RollbackVerificationError(
                    f"Live state divergence between Registry and capture_hook for layer "
                    f"'{layer_name}': registry={reg_digest}, hook={hook_digest}"
                )
            return reg_state, True
        if plugin is not None:
            return copy.deepcopy(plugin.capture_state()), True
        if has_hook:
            return copy.deepcopy(self._capture_hooks[layer_name]()), True
        return None, False

    def _capture_live_states_for_recovery(
        self, layer_names: tuple[str, ...]
    ) -> tuple[dict[str, Any], bool]:
        """Captures live state across registered RestorableLayers and capture_hooks."""
        captured: dict[str, Any] = {}
        complete = True
        for layer_name in layer_names:
            plugin: RestorableLayer | None = None
            if self._registry is not None and self._registry.has_layer(layer_name):
                resolved = self._registry.resolve(layer_name)
                if isinstance(resolved, RestorableLayer):
                    plugin = resolved
            state, found = self._capture_single_layer_state(layer_name, plugin)
            if found:
                captured[layer_name] = state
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

    def latest_verified_handle(self) -> CheckpointHandle | None:
        """Retorna o `CheckpointHandle` ativo/mais recente verificado por digest, ou `None`."""
        with self._lock:
            try:
                return self._backend.latest_verified_handle()
            except CheckpointIntegrityError:
                raise
            except (
                sqlite3.Error,
                OSError,
                RollbackVerificationError,
                ValueError,
                KeyError,
                TypeError,
            ) as exc:
                raise CheckpointIntegrityError(
                    f"Failed to read verified checkpoint handle from WAL store: {exc}"
                ) from exc

    def hydrate_from_checkpoint(
        self,
        state_id: str | None = None,
        *,
        expected_layers: Sequence[str] | None = None,
    ) -> CheckpointHandle:
        """Restaura cross-run todas as camadas registradas com verificação de digest fail-closed."""
        with self._lock:
            try:
                status = self._backend.containment_status()
            except Exception as exc:
                raise CheckpointIntegrityError(
                    f"Failed to read WAL containment status during hydration: {exc}"
                ) from exc

            if status.kill_switch_engaged:
                raise CheckpointIntegrityError(
                    "Cannot hydrate cross-run checkpoint while persisted L2 kill switch is engaged."
                )

            try:
                if state_id is None:
                    handle = self._backend.latest_verified_handle()
                    if handle is None:
                        raise CheckpointIntegrityError(
                            "No persisted checkpoint found in WAL store."
                        )
                else:
                    if not isinstance(state_id, str) or not state_id.strip():
                        raise CheckpointIntegrityError("state_id must be a non-empty string.")
                    handle = self._backend.get_verified_handle(state_id)
                    if handle is None:
                        raise CheckpointIntegrityError(
                            f"Checkpoint '{state_id}' not found in WAL store."
                        )
            except CheckpointIntegrityError:
                raise
            except (
                sqlite3.Error,
                OSError,
                RollbackVerificationError,
                ValueError,
                KeyError,
                TypeError,
            ) as exc:
                raise CheckpointIntegrityError(
                    f"Cross-run checkpoint verification failed: {exc}"
                ) from exc

            if expected_layers is not None:
                expected_set = set(expected_layers)
                missing = sorted(expected_set - set(handle.layer_names))
                if missing:
                    raise CheckpointIntegrityError(
                        f"Checkpoint '{handle.state_id}' missing required layers: {missing}"
                    )

            try:
                return self.rollback(handle.state_id)
            except CheckpointIntegrityError:
                raise
            except (
                sqlite3.Error,
                OSError,
                RollbackVerificationError,
                ValueError,
                KeyError,
                TypeError,
            ) as exc:
                raise CheckpointIntegrityError(
                    f"Cross-run checkpoint hydration failed for '{handle.state_id}': {exc}"
                ) from exc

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
        """Captures and cross-validates live state for Registry plugins and capture_hooks."""
        captured: dict[str, Any] = {}
        reg_map = dict(registry_targets)
        complete = True
        for layer_name in layer_names:
            state, found = self._capture_single_layer_state(layer_name, reg_map.get(layer_name))
            if found:
                captured[layer_name] = state
            else:
                complete = False
        return captured, complete

    def reconcile_prepared_rollback(self) -> str | None:
        """Reconciles an orphaned PREPARED rollback row against live layer state.

        Returns None if no PREPARED row exists, otherwise returns the resolved
        journal phase: 'COMMITTED', 'COMPENSATED', or 'HALTED_SPLIT_BRAIN'.
        """
        with self._lock:
            return self._backend.reconcile_prepared_rollback(
                live_state_capturer=self._capture_live_states_for_recovery,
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
                                f"fencing_mismatch_during_compensation:{state_id}:"
                                f"rollback_id={rollback_id}:updated={updated}:{reason}",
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
