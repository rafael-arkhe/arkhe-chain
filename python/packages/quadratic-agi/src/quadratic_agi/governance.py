"""Governança RSI local via `arkhe_ann_py` e ponte IPC cognitiva do `arkhe-chain`.

Substitui a dependência arquivada `agi-core` por:
- Verificação criptográfica de pacotes RSI via `arkhe_ann_py.verify_rsi_evidence_bundle_with_policy`.
- Consulta read-only isolada ao contrato IPC JSON stdin/stdout de
  `arkhe_runtime.bridge_worker` (sem sockets de rede nem credenciais de host).
- Delegação de checkpoints e rollback ao coordenador Rust/SQLite WAL via tokens
  imutáveis `CheckpointHandle` (sem armazenamento mutável de checkpoints em Python).
"""

from __future__ import annotations

import atexit
import base64
import copy
import hashlib
import hmac
import inspect
import ipaddress
import json
import math
import os
import sqlite3
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from enum import Enum
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

import blake3

from .policy import NON_PRODUCTION_TAG, VerificationPolicy

try:
    import arkhe_ann_py  # type: ignore[import-not-found]

    HAS_ARKHE_ANN_PY = True
except ImportError:  # pragma: no cover - ambiente sem extensão PyO3 compilada
    arkhe_ann_py = None
    HAS_ARKHE_ANN_PY = False

_DOMAIN_CHECKPOINT = b"AKG:COGNITIVE:CHECKPOINT:v1\0"
_DOMAIN_LAYER_STATE = b"AKG:COGNITIVE:LAYER-STATE:v1\0"
_DOMAIN_HANDLE = b"AKG:COGNITIVE:CHECKPOINT:HANDLE:v1\0"


class VerificationOutcome(str, Enum):
    """Resultado de verificação metacognitiva ou teleológica."""

    PASS = "pass"
    FAIL = "fail"
    INCONCLUSIVE = "inconclusive"


@dataclass(frozen=True)
class MetacognitiveProfile:
    """Perfil metacognitivo avaliado pelo portão de governança."""

    metacognitive_accuracy: VerificationOutcome = VerificationOutcome.PASS
    error_recovery: VerificationOutcome = VerificationOutcome.PASS


class GovernanceError(RuntimeError):
    """Erro fail-closed de governança, verificação RSI ou ponte IPC."""


class GovernanceLeaseError(GovernanceError):
    """Alias compatível para falhas de aprovação de portão de governança."""


def canonical_json_bytes(obj: Any) -> bytes:
    """Serializa um objeto em JSON canônico UTF-8 compatível com Rust `serde_json`."""
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")


def blake3_hex(data: bytes) -> str:
    """Retorna o resumo BLAKE3 hexadecimal (64 caracteres)."""
    return blake3.blake3(data).hexdigest()


@dataclass(frozen=True)
class CheckpointHandle:
    """Token opaco e imutável de checkpoint emitido pelo coordenador Rust/WAL.

    Não expõe payloads mutáveis nem permite alteração de estado em Python.
    """

    checkpoint_id: str
    handle_token: str
    digest: str
    layer_names: tuple[str, ...]


@runtime_checkable
class CheckpointCoordinator(Protocol):
    """Protocolo do coordenador Rust/WAL para delegação de rollback."""

    def rollback(self, checkpoint_id: str) -> CheckpointHandle:
        """Solicita ao coordenador Rust/WAL a restauração verificada do checkpoint."""
        ...


class RustCheckpointCoordinatorClient:
    """Cliente fino que delega checkpoints e rollback ao store SQLite WAL do arkhe-kernel.

    Mantém apenas tokens opacos `CheckpointHandle` em Python; toda persistência,
    verificação de integridade BLAKE3 e estado do kill switch L2 residem em SQLite WAL.
    """

    def __init__(
        self,
        *,
        db_path: str | Path | None = None,
        restore_hooks: Mapping[str, Callable[[Any], None]] | None = None,
        capture_hooks: Mapping[str, Callable[[], Any]] | None = None,
    ) -> None:
        self._owns_temp = db_path is None
        if db_path is None:
            tmp_dir = Path(tempfile.mkdtemp(prefix="quadratic_agi_wal_"))
            self._db_path = tmp_dir / "checkpoints.sqlite"
            atexit.register(self._cleanup_temp, tmp_dir)
        else:
            self._db_path = Path(db_path)
            self._db_path.parent.mkdir(parents=True, exist_ok=True)
        self._restore_hooks: dict[str, Callable[[Any], None]] = dict(restore_hooks or {})
        self._capture_hooks: dict[str, Callable[[], Any]] = dict(capture_hooks or {})
        self._init_schema()

    @staticmethod
    def _cleanup_temp(tmp_dir: Path) -> None:
        try:
            for child in tmp_dir.iterdir():
                child.unlink(missing_ok=True)
            tmp_dir.rmdir()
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
                CREATE TABLE IF NOT EXISTS broker_global_kill_switch (
                    id INTEGER PRIMARY KEY CHECK(id = 1),
                    engaged INTEGER NOT NULL CHECK(engaged IN (0, 1)),
                    reason TEXT NOT NULL DEFAULT '',
                    updated_by TEXT NOT NULL DEFAULT '',
                    updated_at_ns INTEGER NOT NULL DEFAULT 0,
                    epoch INTEGER NOT NULL DEFAULT 0
                );
                """
            )
            conn.execute("BEGIN IMMEDIATE;")
            try:
                if (
                    conn.execute(
                        "SELECT 1 FROM cognitive_checkpoint_active WHERE id = 1"
                    ).fetchone()
                    is None
                ):
                    conn.execute(
                        "INSERT INTO cognitive_checkpoint_active(id, active_checkpoint_id, active_handle_token, active_digest, updated_at) VALUES(1, NULL, NULL, NULL, 0)"
                    )
                if (
                    conn.execute("SELECT 1 FROM broker_global_kill_switch WHERE id = 1").fetchone()
                    is None
                ):
                    conn.execute(
                        "INSERT INTO broker_global_kill_switch(id, engaged, reason, updated_by, updated_at_ns, epoch) VALUES(1, 0, '', '', 0, 0)"
                    )
                conn.execute("COMMIT;")
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK;")
                raise

    @property
    def active_checkpoint_id(self) -> str | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT active_checkpoint_id FROM cognitive_checkpoint_active WHERE id = 1"
            ).fetchone()
            return None if row is None else row[0]

    def register_layer(
        self,
        layer_name: str,
        restore_hook: Callable[[Any], None],
        capture_hook: Callable[[], Any] | None = None,
    ) -> None:
        if not callable(restore_hook):
            raise TypeError(f"restore_hook para camada '{layer_name}' deve ser chamável.")
        self._restore_hooks[layer_name] = restore_hook
        if capture_hook is not None:
            if not callable(capture_hook):
                raise TypeError(f"capture_hook para camada '{layer_name}' deve ser chamável.")
            self._capture_hooks[layer_name] = capture_hook

    def save_checkpoint(
        self, checkpoint_id: str, layer_states: Mapping[str, Any]
    ) -> CheckpointHandle:
        if not isinstance(checkpoint_id, str) or not checkpoint_id.strip():
            raise GovernanceError("checkpoint_id deve ser uma string não vazia.")
        if not isinstance(layer_states, Mapping) or not layer_states:
            raise GovernanceError("layer_states deve ser um mapeamento não vazio.")

        layer_names = tuple(sorted(layer_states.keys()))
        payload_bytes = canonical_json_bytes(dict(layer_states))
        payload_digest = f"blake3:{blake3_hex(_DOMAIN_CHECKPOINT + canonical_json_bytes({'checkpoint_id': checkpoint_id, 'layer_states': dict(layer_states)}))}"
        live_digest = f"blake3:{blake3_hex(_DOMAIN_LAYER_STATE + payload_bytes)}"
        handle_token = f"chk:{blake3_hex(_DOMAIN_HANDLE + canonical_json_bytes({'checkpoint_id': checkpoint_id, 'payload_digest': payload_digest}))}"
        now = int(time.time())

        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE;")
            try:
                ks = conn.execute(
                    "SELECT engaged, reason FROM broker_global_kill_switch WHERE id = 1"
                ).fetchone()
                if ks is None or ks[0] != 0:
                    raise GovernanceError(
                        f"L2 kill switch ativo: {ks[1] if ks else 'indisponível'}"
                    )
                if (
                    conn.execute(
                        "SELECT 1 FROM cognitive_checkpoints WHERE checkpoint_id = ?",
                        (checkpoint_id,),
                    ).fetchone()
                    is not None
                ):
                    raise GovernanceError(f"Checkpoint '{checkpoint_id}' já existe.")
                conn.execute(
                    """
                    INSERT INTO cognitive_checkpoints(
                        checkpoint_id, handle_token, layer_names_json,
                        payload_json, payload_digest, live_state_digest, created_at
                    ) VALUES(?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        checkpoint_id,
                        handle_token,
                        json.dumps(list(layer_names)),
                        payload_bytes.decode("utf-8"),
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
                    (checkpoint_id, handle_token, payload_digest, now),
                )
                conn.execute("COMMIT;")
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK;")
                raise

        return CheckpointHandle(
            checkpoint_id=checkpoint_id,
            handle_token=handle_token,
            digest=payload_digest,
            layer_names=layer_names,
        )

    def rollback(self, checkpoint_id: str) -> CheckpointHandle:
        with self._connect() as conn:
            ks = conn.execute(
                "SELECT engaged, reason FROM broker_global_kill_switch WHERE id = 1"
            ).fetchone()
            if ks is None or ks[0] != 0:
                raise GovernanceError(f"L2 kill switch ativo: {ks[1] if ks else 'indisponível'}")
            row = conn.execute(
                """
                SELECT handle_token, layer_names_json, payload_json, payload_digest, live_state_digest
                FROM cognitive_checkpoints WHERE checkpoint_id = ?
                """,
                (checkpoint_id,),
            ).fetchone()
            if row is None:
                raise GovernanceError(f"Checkpoint desconhecido para rollback: {checkpoint_id}")
            handle_token, layer_names_json, payload_json, payload_digest, live_digest = row

        layer_names = tuple(json.loads(layer_names_json))
        target_states = json.loads(payload_json)
        recomputed = f"blake3:{blake3_hex(_DOMAIN_CHECKPOINT + canonical_json_bytes({'checkpoint_id': checkpoint_id, 'layer_states': target_states}))}"
        if not hmac.compare_digest(recomputed, payload_digest):
            raise GovernanceError(f"Checkpoint corrompido: {checkpoint_id}")

        missing = [lname for lname in layer_names if lname not in self._restore_hooks]
        if missing:
            raise GovernanceError(
                f"Cobertura de restauração incompleta para checkpoint '{checkpoint_id}': camadas ausentes {missing}"
            )

        for lname in layer_names:
            self._restore_hooks[lname](copy.deepcopy(target_states[lname]))

        if all(lname in self._capture_hooks for lname in layer_names):
            observed = {lname: self._capture_hooks[lname]() for lname in layer_names}
            observed_digest = (
                f"blake3:{blake3_hex(_DOMAIN_LAYER_STATE + canonical_json_bytes(observed))}"
            )
            if not hmac.compare_digest(observed_digest, live_digest):
                with self._connect() as conn:
                    conn.execute("BEGIN IMMEDIATE;")
                    conn.execute(
                        "UPDATE broker_global_kill_switch SET engaged = 1, reason = ?, updated_by = ?, epoch = epoch + 1 WHERE id = 1",
                        (
                            f"post_restore_digest_mismatch:{checkpoint_id}",
                            "quadratic-agi:coordinator",
                        ),
                    )
                    conn.execute("COMMIT;")
                raise GovernanceError(
                    f"Falha de verificação pós-rollback para '{checkpoint_id}'; L2 kill switch ativado."
                )

        now = int(time.time())
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE;")
            conn.execute(
                """
                UPDATE cognitive_checkpoint_active
                SET active_checkpoint_id = ?, active_handle_token = ?, active_digest = ?, updated_at = ?
                WHERE id = 1
                """,
                (checkpoint_id, handle_token, payload_digest, now),
            )
            conn.execute("COMMIT;")

        return CheckpointHandle(
            checkpoint_id=checkpoint_id,
            handle_token=handle_token,
            digest=payload_digest,
            layer_names=layer_names,
        )


@dataclass(frozen=True)
class CognitionBridgeConfig:
    """Configuração do cliente IPC JSON stdin/stdout para `arkhe_runtime.bridge_worker`."""

    runtime_id: str = "quadratic-agi"
    runtime_url: str | None = None
    delegation_key: str | None = None
    actor: str | None = None
    python_bin: str = sys.executable
    runtime_dir: str | None = None
    worker_module: str = "arkhe_runtime.bridge_worker"
    wall_timeout_secs: float = 5.0
    cpu_limit_secs: int = 2
    policy: VerificationPolicy = field(default_factory=VerificationPolicy.strict)
    trusted_nostr_pubkeys: tuple[str, ...] = ()
    policy_ceiling: Any = None
    allow_deterministic_fallback: bool | None = None
    max_prediction_error: float | None = None
    blocked_anchors: tuple[str, ...] | None = None
    blocked_actions: tuple[str, ...] = (
        "SHED_LIGHT_LOAD",
        "TRIGGER_AGRESSIVE_PURGE",
        "SCALE_UP_RESOURCES",
    )
    allowed_actions: tuple[str, ...] = (
        "MAINTAIN_STEADY_STATE",
        "OPTIMIZE_CONGESTION",
        "COLLECT_METRICS",
    )

    def __post_init__(self) -> None:
        effective_policy = self.policy
        effective_allow_fallback = (
            effective_policy.allow_deterministic_fallback
            if self.allow_deterministic_fallback is None
            else bool(self.allow_deterministic_fallback)
        )
        effective_max_error = (
            effective_policy.max_prediction_error
            if self.max_prediction_error is None
            else float(self.max_prediction_error)
        )
        effective_blocked_anchors = (
            effective_policy.blocked_anchors
            if self.blocked_anchors is None
            else tuple(self.blocked_anchors)
        )

        if (
            effective_allow_fallback != effective_policy.allow_deterministic_fallback
            or effective_max_error != effective_policy.max_prediction_error
            or effective_blocked_anchors != effective_policy.blocked_anchors
        ):
            effective_policy = replace(
                effective_policy,
                allow_deterministic_fallback=effective_allow_fallback,
                max_prediction_error=effective_max_error,
                blocked_anchors=effective_blocked_anchors,
            )

        if isinstance(self.trusted_nostr_pubkeys, (str, bytes, bytearray)):
            raise ValueError(
                "trusted_nostr_pubkeys deve ser uma sequência de chaves hexadecimais, não string isolada."
            )
        normalized_trusted_pubkeys = tuple(str(k) for k in self.trusted_nostr_pubkeys)

        object.__setattr__(self, "policy", effective_policy)
        object.__setattr__(self, "trusted_nostr_pubkeys", normalized_trusted_pubkeys)
        object.__setattr__(self, "allow_deterministic_fallback", effective_allow_fallback)
        object.__setattr__(self, "max_prediction_error", effective_max_error)
        object.__setattr__(self, "blocked_anchors", effective_blocked_anchors)

    @classmethod
    def from_env(
        cls,
        runtime_id: str = "quadratic-agi",
        *,
        policy: VerificationPolicy | None = None,
    ) -> CognitionBridgeConfig:
        base_policy = policy if policy is not None else VerificationPolicy.strict()
        runtime_dir = os.environ.get("ARKHE_RUNTIME_DIR") or None
        raw_allow_fallback = os.environ.get("ARKHE_BRIDGE_ALLOW_FALLBACK")
        if raw_allow_fallback is not None and raw_allow_fallback.strip():
            allow_fallback = raw_allow_fallback.strip().lower() in {"1", "true", "yes", "on"}
        else:
            allow_fallback = base_policy.allow_deterministic_fallback

        raw_max_error = os.environ.get("ARKHE_BRIDGE_MAX_PREDICTION_ERROR")
        if raw_max_error is not None and raw_max_error.strip():
            max_prediction_error = float(raw_max_error)
        else:
            max_prediction_error = base_policy.max_prediction_error

        raw_trusted_pubkeys = os.environ.get("ARKHE_TRUSTED_NOSTR_PUBKEYS")
        trusted_nostr_pubkeys = (
            _parse_trusted_pubkeys_csv(raw_trusted_pubkeys)
            if raw_trusted_pubkeys is not None
            else ()
        )

        return cls(
            runtime_id=runtime_id,
            runtime_url=os.environ.get("ARKHE_RUNTIME_URL") or None,
            delegation_key=os.environ.get("ARKHE_RUNTIME_DELEGATION_KEY") or None,
            actor=os.environ.get("ARKHE_RUNTIME_ACTOR") or runtime_id,
            python_bin=os.environ.get("ARKHE_PYTHON_BIN", sys.executable),
            runtime_dir=runtime_dir,
            wall_timeout_secs=float(os.environ.get("ARKHE_BRIDGE_TIMEOUT_SECS", "5.0")),
            cpu_limit_secs=max(1, int(os.environ.get("ARKHE_BRIDGE_CPU_LIMIT_SECS", "2"))),
            policy=base_policy,
            trusted_nostr_pubkeys=trusted_nostr_pubkeys,
            allow_deterministic_fallback=allow_fallback,
            max_prediction_error=max_prediction_error,
        )


@dataclass(frozen=True)
class CognitiveDecision:
    """Resposta normalizada do contrato IPC `arkhe_runtime.bridge_worker`."""

    anchor: str
    action: str
    saturation: float
    goal: str
    prediction_error: float
    horizon: int
    env_keys_seen: Sequence[str] = field(default_factory=tuple)
    fallback_used: bool = False
    l4_gate_allowed: bool = True


@dataclass(frozen=True)
class GateVerificationResult:
    """Resultado consolidado da verificação de governança via `arkhe_ann_py` + ponte IPC."""

    allowed: bool
    checkpoint_digest: str
    accumulator_hash: str
    winding_index: int
    cognitive_decision: CognitiveDecision
    lease_id: str
    ledger_entry_hash: str
    policy_digest: str = ""


def _is_non_production_evidence_bundle(bundle: Mapping[str, Any] | str) -> bool:
    """Detecta marcação explícita de artefato não produtivo em pacotes RSI."""
    data: Any = bundle
    if isinstance(bundle, str):
        try:
            data = json.loads(bundle)
        except Exception:
            return False
    if not isinstance(data, Mapping):
        return False
    if data.get("non_production") is True:
        return True
    nostr_event = data.get("nostr_event")
    if isinstance(nostr_event, Mapping):
        tags = nostr_event.get("tags")
        if isinstance(tags, Sequence) and not isinstance(tags, (str, bytes, bytearray)):
            for tag in tags:
                if (
                    isinstance(tag, Sequence)
                    and not isinstance(tag, (str, bytes, bytearray))
                    and len(tag) >= 2
                ):
                    key = str(tag[0]).strip().lower()
                    val = str(tag[1]).strip().lower()
                    if key == NON_PRODUCTION_TAG[0] and val == NON_PRODUCTION_TAG[1]:
                        return True
                    if key == "policy_profile" and val != "strict":
                        return True
    return False


_LOWERCASE_HEX_CHARS = frozenset("0123456789abcdef")
_POLICY_CEILING_FIELDS = (
    "max_weight_norm_fp",
    "max_loss_delta_fp",
    "min_entropy_fp",
    "max_entropy_fp",
)


def _is_valid_nostr_pubkey_hex(value: Any) -> bool:
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(ch in _LOWERCASE_HEX_CHARS for ch in value)
    )


def _parse_trusted_pubkeys_csv(raw: str) -> tuple[str, ...]:
    """Analisa `ARKHE_TRUSTED_NOSTR_PUBKEYS` em formato CSV preservando entradas vazias internas."""
    if not raw.strip():
        return ()
    return tuple(part.strip() for part in raw.split(","))


def _validate_trusted_pubkeys(pubkeys: Sequence[str] | None) -> tuple[str, ...]:
    """Valida em modo fail-closed a lista de chaves públicas Nostr confiáveis (hex 64 minúsculo)."""
    if pubkeys is None or isinstance(pubkeys, (str, bytes, bytearray)):
        raise GovernanceLeaseError(
            "trusted_pubkeys obrigatório ausente ou inválido; forneça uma sequência não vazia de "
            "chaves hexadecimais de 64 caracteres minúsculos ou configure ARKHE_TRUSTED_NOSTR_PUBKEYS."
        )
    if not isinstance(pubkeys, Sequence):
        raise GovernanceLeaseError(
            "trusted_pubkeys deve ser uma sequência de chaves hexadecimais de 64 caracteres minúsculos."
        )

    validated: list[str] = []
    seen: set[str] = set()
    for item in pubkeys:
        if not isinstance(item, str):
            raise GovernanceLeaseError(
                f"Chave em trusted_pubkeys inválida ({type(item).__name__}); esperado hex de 64 caracteres minúsculos."
            )
        cleaned = item.strip()
        if not _is_valid_nostr_pubkey_hex(cleaned):
            raise GovernanceLeaseError(
                f"Chave em trusted_pubkeys malformada ({item!r}); esperado hexadecimal de 64 caracteres minúsculos."
            )
        if cleaned not in seen:
            seen.add(cleaned)
            validated.append(cleaned)

    if not validated:
        raise GovernanceLeaseError(
            "Lista trusted_pubkeys vazia rejeitada em modo fail-closed; configure "
            "ARKHE_TRUSTED_NOSTR_PUBKEYS ou passe trusted_pubkeys explicitamente."
        )
    return tuple(validated)


def _resolve_trusted_pubkeys(
    trusted_pubkeys: Sequence[str] | None,
    bridge_config: CognitionBridgeConfig | None,
) -> tuple[str, ...]:
    """Resolve `trusted_pubkeys` a partir do argumento, `bridge_config` ou `ARKHE_TRUSTED_NOSTR_PUBKEYS`."""
    if trusted_pubkeys is not None:
        return _validate_trusted_pubkeys(trusted_pubkeys)
    if bridge_config is not None and bridge_config.trusted_nostr_pubkeys:
        return _validate_trusted_pubkeys(bridge_config.trusted_nostr_pubkeys)
    raw_env = os.environ.get("ARKHE_TRUSTED_NOSTR_PUBKEYS")
    if raw_env is None or not raw_env.strip():
        raise GovernanceLeaseError(
            "Lista trusted_pubkeys ausente ou vazia; forneça trusted_pubkeys, "
            "CognitionBridgeConfig.trusted_nostr_pubkeys ou ARKHE_TRUSTED_NOSTR_PUBKEYS."
        )
    return _validate_trusted_pubkeys(_parse_trusted_pubkeys_csv(raw_env))


def _serialize_policy_ceiling_for_ipc(policy_ceiling: Any) -> dict[str, int] | None:
    """Serializa `policy_ceiling` para o contrato JSON IPC do `bridge_worker`."""
    if policy_ceiling is None:
        return None
    if isinstance(policy_ceiling, Mapping):
        result: dict[str, int] = {}
        for field_name in _POLICY_CEILING_FIELDS:
            if field_name not in policy_ceiling:
                raise GovernanceLeaseError(
                    f"policy_ceiling inválido: campo obrigatório ausente '{field_name}'."
                )
            value = policy_ceiling[field_name]
            if isinstance(value, bool) or not isinstance(value, int):
                raise GovernanceLeaseError(
                    f"policy_ceiling inválido: campo '{field_name}' deve ser inteiro."
                )
            result[field_name] = int(value)
        return result
    if all(hasattr(policy_ceiling, attr) for attr in _POLICY_CEILING_FIELDS):
        result = {}
        for field_name in _POLICY_CEILING_FIELDS:
            value = getattr(policy_ceiling, field_name)
            if isinstance(value, bool) or not isinstance(value, int):
                raise GovernanceLeaseError(
                    f"policy_ceiling inválido: atributo '{field_name}' deve ser inteiro."
                )
            result[field_name] = int(value)
        return result
    raise GovernanceLeaseError(
        "Objeto policy_ceiling inválido para delegação de verificação RSI via bridge_worker IPC."
    )


def _normalize_policy_ceiling_for_local(policy_ceiling: Any, ann_module: Any) -> Any:
    """Normaliza `policy_ceiling` (Mapping ou `ConvergenceBounds`) para `arkhe_ann_py` local."""
    if policy_ceiling is None:
        return None
    bounds_cls = getattr(ann_module, "ConvergenceBounds", None)
    if bounds_cls is not None and isinstance(policy_ceiling, bounds_cls):
        return policy_ceiling
    serialized = _serialize_policy_ceiling_for_ipc(policy_ceiling)
    if serialized is None:
        return None
    if bounds_cls is None:
        raise GovernanceLeaseError(
            "Módulo arkhe_ann_py não expõe ConvergenceBounds para aplicar policy_ceiling."
        )
    try:
        return bounds_cls(
            max_weight_norm_fp=serialized["max_weight_norm_fp"],
            max_loss_delta_fp=serialized["max_loss_delta_fp"],
            min_entropy_fp=serialized["min_entropy_fp"],
            max_entropy_fp=serialized["max_entropy_fp"],
        )
    except Exception as exc:
        raise GovernanceLeaseError(
            f"policy_ceiling rejeitado por arkhe_ann_py.ConvergenceBounds: {exc}"
        ) from exc


def _verify_rsi_evidence_via_ipc(
    bundle: Mapping[str, Any] | str,
    *,
    trusted_pubkeys: Sequence[str],
    policy_ceiling: Any = None,
    config: CognitionBridgeConfig,
) -> dict[str, Any]:
    """Delega a verificação criptográfica RSI ao `arkhe_runtime.bridge_worker` em subprocesso isolado."""
    validated_pubkeys = _validate_trusted_pubkeys(trusted_pubkeys)
    if not config.runtime_dir or not Path(config.runtime_dir).is_dir():
        raise GovernanceLeaseError(
            "Extensão PyO3 `arkhe_ann_py` indisponível e diretório `arkhe-runtime` não configurado; "
            "compile `rafael-arkhe/arkhe-chain/p2p/crates/l4-governance/arkhe-ann-py` ou configure `ARKHE_RUNTIME_DIR`."
        )

    if isinstance(bundle, str):
        bundle_payload: Any = bundle
    elif isinstance(bundle, Mapping):
        bundle_payload = dict(bundle)
    else:
        raise GovernanceLeaseError(
            "Pacote de evidências RSI deve ser um mapeamento JSON ou string."
        )

    payload: dict[str, Any] = {
        "op": "verify_rsi_evidence",
        "bundle": bundle_payload,
        "trusted_pubkeys": list(validated_pubkeys),
    }
    serialized_ceiling = _serialize_policy_ceiling_for_ipc(policy_ceiling)
    if serialized_ceiling is not None:
        payload["policy_ceiling"] = serialized_ceiling

    # Ambiente estritamente limpo (sem credenciais de host, chaves ou URLs de banco)
    isolated_env = {
        "PYTHONPATH": str(config.runtime_dir),
        "ARKHE_BRIDGE_CPU_LIMIT_SECS": str(config.cpu_limit_secs),
        "PYTHONNOUSERSITE": "1",
    }

    try:
        proc = subprocess.run(
            [config.python_bin, "-s", "-m", config.worker_module],
            input=json.dumps(payload, sort_keys=True),
            capture_output=True,
            text=True,
            env=isolated_env,
            timeout=config.wall_timeout_secs,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise GovernanceLeaseError(
            f"Falha ao executar verificador RSI via bridge_worker IPC: {exc}"
        ) from exc

    if proc.returncode != 0:
        raise GovernanceLeaseError(
            f"Verificação RSI via bridge_worker IPC falhou (código {proc.returncode}): "
            f"{proc.stderr.strip()}"
        )

    try:
        data = json.loads(proc.stdout)
        if not isinstance(data, Mapping):
            raise ValueError("resposta IPC não é objeto JSON")
        if data.get("verified") is not True:
            raise ValueError("resposta IPC sem confirmação explícita verified=True")
        accumulator_hash = data.get("accumulator_hash")
        winding_index = data.get("winding_index")
        invariant_roots_count = data.get("invariant_roots_count")
        if not isinstance(accumulator_hash, str) or not accumulator_hash:
            raise ValueError("accumulator_hash ausente ou inválido na resposta IPC")
        if not isinstance(winding_index, int) or isinstance(winding_index, bool):
            raise ValueError("winding_index ausente ou inválido na resposta IPC")
        if not isinstance(invariant_roots_count, int) or isinstance(invariant_roots_count, bool):
            raise ValueError("invariant_roots_count ausente ou inválido na resposta IPC")
    except Exception as exc:
        raise GovernanceLeaseError(
            f"Resposta IPC inválida do verificador RSI no bridge_worker: {exc}"
        ) from exc

    return {
        "accumulator_hash": accumulator_hash,
        "winding_index": winding_index,
        "invariant_roots_count": invariant_roots_count,
    }


def verify_rsi_evidence(
    bundle: Mapping[str, Any] | str,
    *,
    trusted_pubkeys: Sequence[str] | None = None,
    policy_ceiling: Any = None,
    bounds: Any = None,
    bridge_config: CognitionBridgeConfig | None = None,
) -> dict[str, Any]:
    """Verifica um pacote RSI via `arkhe_ann_py` local ou delegação IPC ao `bridge_worker`.

    Exige `trusted_pubkeys` explícitas (via argumento, `bridge_config.trusted_nostr_pubkeys`
    ou `ARKHE_TRUSTED_NOSTR_PUBKEYS`) e falha de forma fechada caso a lista esteja ausente,
    vazia ou malformada, ou caso nem `arkhe_ann_py` nem `ARKHE_RUNTIME_DIR` estejam
    disponíveis ou o verificador canônico em `arkhe-chain` rejeite o pacote.
    """
    if bounds is not None:
        raise GovernanceLeaseError(
            "Parâmetro legado 'bounds' não é aceito sem teto de política; "
            "utilize 'policy_ceiling' explícito."
        )
    resolved_pubkeys = _resolve_trusted_pubkeys(trusted_pubkeys, bridge_config)
    effective_policy_ceiling = (
        policy_ceiling
        if policy_ceiling is not None
        else (bridge_config.policy_ceiling if bridge_config is not None else None)
    )
    if HAS_ARKHE_ANN_PY and arkhe_ann_py is not None:
        bundle_json = (
            bundle
            if isinstance(bundle, str)
            else json.dumps(bundle, sort_keys=True, separators=(",", ":"))
        )
        py_ceiling = _normalize_policy_ceiling_for_local(effective_policy_ceiling, arkhe_ann_py)
        try:
            state = arkhe_ann_py.verify_rsi_evidence_bundle_with_policy(
                bundle_json,
                list(resolved_pubkeys),
                policy_ceiling=py_ceiling,
            )
        except Exception as exc:
            raise GovernanceLeaseError(f"Verificação RSI falhou em arkhe_ann_py: {exc}") from exc

        return {
            "accumulator_hash": str(state.accumulator_hash_hex),
            "winding_index": int(state.winding_index),
            "invariant_roots_count": len(state.invariant_roots),
        }

    cfg = bridge_config if bridge_config is not None else CognitionBridgeConfig.from_env()
    if cfg.runtime_dir and Path(cfg.runtime_dir).is_dir():
        return _verify_rsi_evidence_via_ipc(
            bundle,
            trusted_pubkeys=resolved_pubkeys,
            policy_ceiling=effective_policy_ceiling,
            config=cfg,
        )

    raise GovernanceLeaseError(
        "Extensão PyO3 `arkhe_ann_py` indisponível e `ARKHE_RUNTIME_DIR` não configurado; "
        "compile `rafael-arkhe/arkhe-chain/p2p/crates/l4-governance/arkhe-ann-py` ou configure `ARKHE_RUNTIME_DIR`."
    )


def _deterministic_fallback_decision(
    telemetry: Mapping[str, float],
    external_goal: str | None = None,
) -> CognitiveDecision:
    cpu = float(telemetry.get("cpu_usage", 0.0))
    latency = float(telemetry.get("network_latency", 0.0))
    if cpu > 85.0 or latency > 400.0:
        anchor = "CRITICAL_STRESS"
        action = "SHED_LIGHT_LOAD"
    elif cpu < 15.0 and latency < 50.0:
        anchor = "NOMINAL_IDLE"
        action = "MAINTAIN_STEADY_STATE"
    else:
        anchor = "NOMINAL_ACTIVE"
        action = "MAINTAIN_STEADY_STATE"
    return CognitiveDecision(
        anchor=anchor,
        action=action,
        saturation=min(1.0, max(0.0, cpu / 100.0)),
        goal=external_goal or "MAINTAIN_STABILITY",
        prediction_error=float("nan"),
        horizon=1,
        env_keys_seen=(),
        fallback_used=True,
    )


class CognitionBridgeClient:
    """Cliente IPC isolado para `arkhe_runtime.bridge_worker` (JSON stdin/stdout) + `arkhe_ann_py`."""

    def __init__(
        self,
        config: CognitionBridgeConfig | None = None,
        *,
        policy: VerificationPolicy | None = None,
        runtime_bridge: RuntimeBridge | None = None,
    ) -> None:
        if config is None:
            self.config = CognitionBridgeConfig.from_env(policy=policy)
        elif policy is not None:
            self.config = replace(
                config,
                policy=policy,
                allow_deterministic_fallback=policy.allow_deterministic_fallback,
                max_prediction_error=policy.max_prediction_error,
                blocked_anchors=policy.blocked_anchors,
            )
        else:
            self.config = config
        if runtime_bridge is not None:
            self._runtime_bridge: RuntimeBridge | None = runtime_bridge
        elif self.config.runtime_url:
            if not self.config.delegation_key or not self.config.delegation_key.strip():
                raise GovernanceError(
                    "FAIL_CLOSED: `delegation_key` (ARKHE_RUNTIME_DELEGATION_KEY) é obrigatória "
                    "quando `runtime_url` está configurada."
                )
            self._runtime_bridge = HttpRuntimeBridge(
                base_url=self.config.runtime_url,
                delegation_key=self.config.delegation_key,
                actor=self.config.actor or self.config.runtime_id,
                timeout_secs=self.config.wall_timeout_secs,
            )
        else:
            self._runtime_bridge = None
        self._seq = 0

    @property
    def policy(self) -> VerificationPolicy:
        """Retorna a política de verificação efetiva aplicada por este cliente."""
        return self.config.policy

    def handoff_cognition(
        self,
        *,
        goal: str,
        context: Mapping[str, Any] | None = None,
        capability: str = "analyze",
        actor: str | None = None,
    ) -> dict[str, Any]:
        """Envia handoff cognitivo para `/v1/cognition/handoff` no arkhe-runtime."""
        if self._runtime_bridge is None:
            raise GovernanceError(
                "FAIL_CLOSED: `HttpRuntimeBridge` não configurado; configure `runtime_url` e "
                "`delegation_key` (ou forneça `runtime_bridge`) para handoff cognitivo."
            )
        worker_record: dict[str, Any] = {
            "goal": goal,
            "capability": capability,
            "context": dict(context) if context is not None else {},
            "runtime_id": self.config.runtime_id,
        }
        return self._runtime_bridge.submit_cognition_handoff(
            worker_record,
            actor=actor or self.config.actor or self.config.runtime_id,
        )

    def _decision_from_runtime_payload(
        self,
        data: Mapping[str, Any],
        *,
        external_goal: str | None,
    ) -> CognitiveDecision:
        l4_gate = data.get("l4_gate")
        if isinstance(l4_gate, Mapping):
            l4_gate_allowed = bool(l4_gate.get("allowed", False))
        elif "accepted" in data:
            l4_gate_allowed = bool(data.get("accepted"))
        else:
            l4_gate_allowed = False
        return CognitiveDecision(
            anchor=str(data.get("anchor", "NOMINAL_ACTIVE")),
            action=str(data.get("action", "MAINTAIN_STEADY_STATE")),
            saturation=float(data.get("saturation", 0.0)),
            goal=str(data.get("goal") or external_goal or "MAINTAIN_STABILITY"),
            prediction_error=float(data.get("prediction_error", 0.0)),
            horizon=int(data.get("horizon", 1)),
            env_keys_seen=tuple(str(k) for k in data.get("env_keys_seen", [])),
            fallback_used=False,
            l4_gate_allowed=l4_gate_allowed,
        )

    def query_cognition(
        self,
        telemetry: Mapping[str, float],
        *,
        external_goal: str | None = None,
    ) -> CognitiveDecision:
        """Consulta cognição via `HttpRuntimeBridge` (`/v1/work`) ou worker legado em testes."""
        normalized_telemetry = {
            "cpu_usage": float(telemetry.get("cpu_usage", 0.0)),
            "network_latency": float(telemetry.get("network_latency", 0.0)),
            "active_connections": float(telemetry.get("active_connections", 0.0)),
            "memory_usage": float(telemetry.get("memory_usage", 0.0)),
        }

        if self._runtime_bridge is not None:
            try:
                data = self._runtime_bridge.submit_work(
                    normalized_telemetry,
                    external_goal=external_goal or f"verify:{self.config.runtime_id}",
                    capability="simulate",
                    actor=self.config.actor or self.config.runtime_id,
                )
                return self._decision_from_runtime_payload(data, external_goal=external_goal)
            except Exception as exc:
                if self.config.allow_deterministic_fallback:
                    return _deterministic_fallback_decision(normalized_telemetry, external_goal)
                if isinstance(exc, GovernanceError):
                    raise
                raise GovernanceError(f"Falha ao consultar arkhe-runtime HTTP: {exc}") from exc

        allow_test_subprocess = os.environ.get(
            "ARKHE_ALLOW_TEST_SUBPROCESS_WORKER", ""
        ).strip().lower() in {"1", "true", "yes"}
        if not allow_test_subprocess:
            if self.config.allow_deterministic_fallback:
                return _deterministic_fallback_decision(normalized_telemetry, external_goal)
            raise GovernanceError(
                "FAIL_CLOSED: `HttpRuntimeBridge` não configurado (`ARKHE_RUNTIME_URL` e "
                "`ARKHE_RUNTIME_DELEGATION_KEY` obrigatórios em produção; o subprocesso legado "
                "`bridge_worker` é restrito a testes via `ARKHE_ALLOW_TEST_SUBPROCESS_WORKER=1`)."
            )

        payload = {
            "telemetry": normalized_telemetry,
            "external_goal": external_goal,
        }

        if not self.config.runtime_dir or not Path(self.config.runtime_dir).is_dir():
            if self.config.allow_deterministic_fallback:
                return _deterministic_fallback_decision(normalized_telemetry, external_goal)
            raise GovernanceError(
                "Diretório `arkhe-runtime` não configurado para ponte cognitiva IPC."
            )

        # Ambiente estritamente limpo (sem credenciais de host, chaves ou URLs de banco)
        isolated_env = {
            "PYTHONPATH": str(self.config.runtime_dir),
            "ARKHE_BRIDGE_CPU_LIMIT_SECS": str(self.config.cpu_limit_secs),
            "PYTHONNOUSERSITE": "1",
        }

        try:
            proc = subprocess.run(
                [self.config.python_bin, "-s", "-m", self.config.worker_module],
                input=json.dumps(payload, sort_keys=True),
                capture_output=True,
                text=True,
                env=isolated_env,
                timeout=self.config.wall_timeout_secs,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            if self.config.allow_deterministic_fallback:
                return _deterministic_fallback_decision(normalized_telemetry, external_goal)
            raise GovernanceError(f"Falha ao executar bridge_worker IPC: {exc}") from exc

        if proc.returncode != 0:
            if self.config.allow_deterministic_fallback:
                return _deterministic_fallback_decision(normalized_telemetry, external_goal)
            raise GovernanceError(
                f"bridge_worker retornou código {proc.returncode}: {proc.stderr.strip()}"
            )

        try:
            data = json.loads(proc.stdout)
            if not isinstance(data, dict):
                raise ValueError("resposta IPC não é objeto JSON")
            l4_gate = data.get("l4_gate")
            l4_gate_allowed = (
                bool(l4_gate.get("allowed", False)) if isinstance(l4_gate, Mapping) else False
            )
            return CognitiveDecision(
                anchor=str(data["anchor"]),
                action=str(data["action"]),
                saturation=float(data["saturation"]),
                goal=str(data["goal"]),
                prediction_error=float(data["prediction_error"]),
                horizon=int(data["horizon"]),
                env_keys_seen=tuple(str(k) for k in data.get("env_keys_seen", [])),
                fallback_used=False,
                l4_gate_allowed=l4_gate_allowed,
            )
        except Exception as exc:
            if self.config.allow_deterministic_fallback:
                return _deterministic_fallback_decision(normalized_telemetry, external_goal)
            raise GovernanceError(f"Resposta IPC inválida do bridge_worker: {exc}") from exc

    def verify_and_gate(
        self,
        *,
        checkpoint_digest: str,
        profile: MetacognitiveProfile,
        constraint_outcomes: Mapping[str, VerificationOutcome],
        evidence_bundle: Mapping[str, Any],
        trusted_pubkeys: Sequence[str] | None = None,
        policy_ceiling: Any = None,
        rollback_coordinator: CheckpointCoordinator | None = None,
        checkpoint_id: str | None = None,
        telemetry: Mapping[str, float] | None = None,
        external_goal: str | None = None,
    ) -> GateVerificationResult:
        """Executa o portão fail-closed: perfil + restrições + `arkhe_ann_py` + `bridge_worker`."""

        def _fail(reason: str) -> None:
            if rollback_coordinator is not None and checkpoint_id:
                try:
                    rollback_coordinator.rollback(checkpoint_id)
                except Exception as rollback_exc:
                    raise GovernanceLeaseError(
                        f"{reason} (falha ao delegar rollback para '{checkpoint_id}': {rollback_exc})"
                    ) from rollback_exc
            raise GovernanceLeaseError(reason)

        if (
            profile.metacognitive_accuracy != VerificationOutcome.PASS
            or profile.error_recovery != VerificationOutcome.PASS
        ):
            _fail(
                f"Perfil metacognitivo rejeitado: accuracy={profile.metacognitive_accuracy.value}, "
                f"recovery={profile.error_recovery.value}"
            )

        if not isinstance(constraint_outcomes, Mapping) or not constraint_outcomes:
            _fail("Mapa constraint_outcomes vazio ou inválido rejeitado em modo fail-closed.")

        for cname, outcome in constraint_outcomes.items():
            if not isinstance(outcome, VerificationOutcome) or outcome != VerificationOutcome.PASS:
                outcome_repr = (
                    outcome.value if isinstance(outcome, VerificationOutcome) else repr(outcome)
                )
                _fail(f"Restrição teleológica rejeitada: {cname}={outcome_repr}")

        if self.config.policy.is_production and _is_non_production_evidence_bundle(evidence_bundle):
            _fail(
                "Pacote de evidências marcado como não produtivo rejeitado pela política estrita."
            )

        try:
            sig_params = inspect.signature(verify_rsi_evidence).parameters
            verify_kwargs: dict[str, Any] = {}
            if "trusted_pubkeys" in sig_params:
                verify_kwargs["trusted_pubkeys"] = (
                    trusted_pubkeys
                    if trusted_pubkeys is not None
                    else (self.config.trusted_nostr_pubkeys or None)
                )
            if "policy_ceiling" in sig_params:
                verify_kwargs["policy_ceiling"] = (
                    policy_ceiling if policy_ceiling is not None else self.config.policy_ceiling
                )
            if "bridge_config" in sig_params:
                verify_kwargs["bridge_config"] = self.config
            verified = verify_rsi_evidence(evidence_bundle, **verify_kwargs)
        except GovernanceError as exc:
            _fail(str(exc))
            raise  # pragma: no cover

        try:
            decision = self.query_cognition(
                telemetry
                or {
                    "cpu_usage": 20.0,
                    "network_latency": 10.0,
                    "active_connections": 1.0,
                    "memory_usage": 25.0,
                },
                external_goal=external_goal or f"verify:{self.config.runtime_id}",
            )
        except GovernanceError as exc:
            _fail(str(exc))
            raise  # pragma: no cover

        if decision.fallback_used and not self.config.policy.allow_deterministic_fallback:
            _fail(
                "Decisão cognitiva degradada por fallback rejeitada pela política "
                "(allow_deterministic_fallback=False)."
            )

        if not decision.l4_gate_allowed:
            _fail("Portão L4 da ponte cognitiva rejeitou ou interrompeu a decisão.")

        if decision.anchor in self.config.blocked_anchors:
            _fail(f"Âncora cognitiva bloqueada pelo portão de governança: {decision.anchor}")

        if decision.action in self.config.blocked_actions:
            _fail(f"Ação cognitiva bloqueada pelo portão de governança: {decision.action}")

        if not self.config.policy.is_action_allowed(decision.action):
            _fail(
                f"Ação cognitiva fora de allowed_cognitive_actions: {decision.action} "
                f"(permitidas: {', '.join(self.config.policy.allowed_cognitive_actions)})"
            )

        max_error = self.config.policy.max_prediction_error
        if not math.isfinite(max_error) or max_error < 0.0:
            _fail(f"Limite max_prediction_error inválido: {max_error}")

        if (
            not math.isfinite(decision.prediction_error)
            or decision.prediction_error < 0.0
            or decision.prediction_error > max_error
        ):
            _fail(
                f"Erro de predição cognitiva fora dos limites seguros: "
                f"prediction_error={decision.prediction_error}, "
                f"max_prediction_error={max_error}"
            )

        self._seq += 1
        lease_id = f"gate-{self.config.runtime_id}-{self._seq}"
        policy_digest = self.config.policy.digest()
        ledger_entry_hash = blake3_hex(
            canonical_json_bytes(
                {
                    "accumulator_hash": verified["accumulator_hash"],
                    "action": decision.action,
                    "anchor": decision.anchor,
                    "checkpoint_digest": checkpoint_digest,
                    "lease_id": lease_id,
                    "policy_digest": policy_digest,
                    "runtime_id": self.config.runtime_id,
                }
            )
        )
        return GateVerificationResult(
            allowed=True,
            checkpoint_digest=checkpoint_digest,
            accumulator_hash=verified["accumulator_hash"],
            winding_index=verified["winding_index"],
            cognitive_decision=decision,
            lease_id=lease_id,
            ledger_entry_hash=ledger_entry_hash,
            policy_digest=policy_digest,
        )


RUNTIME_TOKEN_AUDIENCE = "arkhe-runtime"
RUNTIME_DEFAULT_ISSUER = "quadratic-agi"
RUNTIME_DEFAULT_SCOPE = "work:submit evidence:read"
DEFAULT_DELEGATED_TOKEN_TTL_SECS = 60


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(encoded: str) -> bytes:
    pad = "=" * (-len(encoded) % 4)
    return base64.urlsafe_b64decode(encoded + pad)


def sign_delegated_runtime_token(
    *,
    tenant_id: str,
    signing_key: bytes,
    issuer: str = RUNTIME_DEFAULT_ISSUER,
    scope: str = RUNTIME_DEFAULT_SCOPE,
    ttl_secs: int = DEFAULT_DELEGATED_TOKEN_TTL_SECS,
    now_unix: int | None = None,
) -> str:
    """Assina um token delegado `v1.<b64>.<sig>` com HMAC-SHA256 compatível com `arkhe-runtime`."""
    if not signing_key or not signing_key.strip():
        raise GovernanceError("FAIL_CLOSED: chave de delegação HMAC-SHA256 vazia.")
    actor = tenant_id.strip()
    if not actor:
        raise GovernanceError("FAIL_CLOSED: tenant_id/actor vazio para token delegado.")
    if ttl_secs <= 0:
        raise GovernanceError("FAIL_CLOSED: ttl_secs deve ser positivo.")
    now = int(time.time()) if now_unix is None else int(now_unix)
    claims = {
        "tenant_id": actor,
        "iss": issuer,
        "aud": RUNTIME_TOKEN_AUDIENCE,
        "scope": scope,
        "iat": now,
        "exp": now + ttl_secs,
        "jti": str(uuid.uuid4()),
    }
    payload_b64 = _b64url_encode(
        json.dumps(claims, separators=(",", ":"), sort_keys=True).encode("utf-8")
    )
    signing_input = f"v1.{payload_b64}"
    sig = hmac.new(signing_key, signing_input.encode("ascii"), hashlib.sha256).digest()
    return f"{signing_input}.{_b64url_encode(sig)}"


def verify_delegated_runtime_token(
    token: str,
    signing_key: bytes,
    *,
    now_unix: int | None = None,
) -> dict[str, Any]:
    """Verifica assinatura HMAC-SHA256, audiência e expiração de um token delegado `v1.<b64>.<sig>`."""
    if not signing_key:
        raise GovernanceError("FAIL_CLOSED: chave de delegação não configurada.")
    parts = token.strip().split(".")
    if len(parts) != 3 or parts[0] != "v1" or not parts[1] or not parts[2]:
        raise GovernanceError("FAIL_CLOSED: formato de token delegado inválido.")
    signing_input = f"v1.{parts[1]}"
    expected_sig = hmac.new(signing_key, signing_input.encode("ascii"), hashlib.sha256).digest()
    try:
        provided_sig = _b64url_decode(parts[2])
    except Exception as exc:
        raise GovernanceError("FAIL_CLOSED: assinatura base64 inválida.") from exc
    if not hmac.compare_digest(expected_sig, provided_sig):
        raise GovernanceError("FAIL_CLOSED: assinatura HMAC-SHA256 inválida.")
    try:
        claims = json.loads(_b64url_decode(parts[1]).decode("utf-8"))
    except Exception as exc:
        raise GovernanceError("FAIL_CLOSED: claims JSON inválidos.") from exc
    if not isinstance(claims, dict):
        raise GovernanceError("FAIL_CLOSED: claims inválidos.")
    now = int(time.time()) if now_unix is None else int(now_unix)
    tenant = str(claims.get("tenant_id", "")).strip()
    aud = claims.get("aud")
    iat = claims.get("iat")
    exp = claims.get("exp")
    if (
        not tenant
        or aud != RUNTIME_TOKEN_AUDIENCE
        or not isinstance(iat, int)
        or not isinstance(exp, int)
        or exp <= now
        or exp <= iat
    ):
        raise GovernanceError("FAIL_CLOSED: token delegado expirado ou com claims inválidos.")
    return claims


@runtime_checkable
class RuntimeBridge(Protocol):
    """Contrato de transporte fail-closed para submeter trabalho e handoffs ao `arkhe-runtime`."""

    def submit_work(
        self,
        telemetry: Mapping[str, float],
        *,
        external_goal: str | None = None,
        capability: str = "simulate",
        actor: str | None = None,
    ) -> dict[str, Any]:
        """Submete um `ProposedWork` a `POST /v1/work`."""
        ...

    def submit_cognition_handoff(
        self,
        worker_record: Mapping[str, Any],
        *,
        actor: str | None = None,
    ) -> dict[str, Any]:
        """Submete um `WorkerExecutionRecord` a `POST /v1/cognition/handoff`."""
        ...


MAX_RUNTIME_RESPONSE_BYTES: int = 2 * 1024 * 1024
_LINK_LOCAL_V4 = ipaddress.ip_network("169.254.0.0/16")
_LINK_LOCAL_V6 = ipaddress.ip_network("fe80::/10")
_BLOCKED_METADATA_HOSTS = frozenset({"metadata.google.internal", "metadata.goog"})


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Handler HTTP fail-closed que bloqueia redirecionamentos 3xx sem vazar credenciais."""

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> None:
        raise urllib.error.HTTPError(
            req.full_url,
            code,
            f"Redirecionamento HTTP {code} bloqueado (fail-closed)",
            headers,
            fp,
        )


def _read_bounded_response(
    stream: Any,
    *,
    max_bytes: int = MAX_RUNTIME_RESPONSE_BYTES,
    allow_truncate: bool = False,
) -> bytes:
    """Lê no máximo ``max_bytes`` de um stream HTTP, falhando fechado se exceder o limite."""
    raw = stream.read(max_bytes + 1)
    if len(raw) > max_bytes:
        if allow_truncate:
            return raw[:max_bytes]
        raise GovernanceError(
            f"FAIL_CLOSED: resposta do arkhe-runtime excedeu o limite de {max_bytes} bytes."
        )
    return raw


def validate_runtime_base_url(base_url: str) -> str:
    """Valida e normaliza a URL base do `arkhe-runtime` em modo fail-closed."""
    if not isinstance(base_url, str):
        raise GovernanceError("FAIL_CLOSED: base_url do arkhe-runtime inválida ou vazia.")
    cleaned = base_url.strip().rstrip("/")
    if not cleaned or any(ch.isspace() or ord(ch) < 32 for ch in cleaned):
        raise GovernanceError("FAIL_CLOSED: base_url do arkhe-runtime inválida ou vazia.")

    parsed = urllib.parse.urlsplit(cleaned)
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"}:
        raise GovernanceError(
            "FAIL_CLOSED: esquema de URL não permitido para arkhe-runtime "
            "(somente https:// ou http:// em loopback)."
        )
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise GovernanceError(
            "FAIL_CLOSED: credenciais embutidas na URL do arkhe-runtime são proibidas."
        )
    if parsed.query or parsed.fragment:
        raise GovernanceError(
            "FAIL_CLOSED: base_url do arkhe-runtime não pode conter query ou fragmento."
        )
    try:
        _ = parsed.port
    except ValueError as exc:
        raise GovernanceError("FAIL_CLOSED: porta inválida na URL do arkhe-runtime.") from exc

    hostname = (parsed.hostname or "").rstrip(".").lower()
    if not hostname:
        raise GovernanceError("FAIL_CLOSED: host ausente na URL do arkhe-runtime.")
    if hostname in _BLOCKED_METADATA_HOSTS or hostname.endswith(".metadata.google.internal"):
        raise GovernanceError("FAIL_CLOSED: host de metadados bloqueado na URL do arkhe-runtime.")

    host_for_ip = hostname.split("%", 1)[0]
    try:
        ip_obj = ipaddress.ip_address(host_for_ip)
    except ValueError:
        is_loopback = hostname == "localhost"
    else:
        if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
            ip_obj = ip_obj.ipv4_mapped
        if (
            (isinstance(ip_obj, ipaddress.IPv4Address) and ip_obj in _LINK_LOCAL_V4)
            or (isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj in _LINK_LOCAL_V6)
            or ip_obj.is_link_local
        ):
            raise GovernanceError(
                "FAIL_CLOSED: endereço link-local/metadados bloqueado na URL do arkhe-runtime."
            )
        is_loopback = ip_obj.is_loopback

    if scheme == "http" and not is_loopback:
        raise GovernanceError(
            "FAIL_CLOSED: HTTP sem TLS é permitido apenas em loopback (localhost/127.0.0.0/8/::1)."
        )
    return cleaned


class HttpRuntimeBridge:
    """Adaptador HTTP fail-closed apontando para `/v1/work` e `/v1/cognition/handoff` do `arkhe-runtime`."""

    def __init__(
        self,
        base_url: str,
        *,
        delegation_key: bytes | str | None = None,
        static_dev_token: str | None = None,
        actor: str = "quadratic-agi",
        timeout_secs: float = 10.0,
    ) -> None:
        self.base_url = validate_runtime_base_url(base_url)
        if isinstance(delegation_key, str):
            delegation_bytes = delegation_key.strip().encode("utf-8")
        elif delegation_key is not None:
            delegation_bytes = bytes(delegation_key)
        else:
            delegation_bytes = b""
        self._delegation_key = delegation_bytes if delegation_bytes else None
        self._static_dev_token = (
            static_dev_token.strip() if static_dev_token and static_dev_token.strip() else None
        )
        self.actor = actor.strip() or "quadratic-agi"
        self.timeout_secs = float(timeout_secs)

    def _authorization_header(self, actor: str) -> str:
        if self._delegation_key is not None:
            token = sign_delegated_runtime_token(
                tenant_id=actor,
                signing_key=self._delegation_key,
            )
            return f"Bearer {token}"
        if self._static_dev_token is not None:
            return f"Bearer {self._static_dev_token}"
        raise GovernanceError(
            "FAIL_CLOSED: nenhuma credencial configurada (ARKHE_RUNTIME_DELEGATION_KEY requerida)."
        )

    def _post_json(self, path: str, body: Mapping[str, Any], *, actor: str) -> dict[str, Any]:
        base_url = validate_runtime_base_url(self.base_url)
        url = f"{base_url}{path}"
        data = json.dumps(body, sort_keys=True).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=data,
            method="POST",
            headers={
                "Content-Type": "application/json",
                "Accept": "application/json",
                "Authorization": self._authorization_header(actor),
            },
        )
        opener = urllib.request.build_opener(_NoRedirectHandler())
        try:
            with opener.open(req, timeout=self.timeout_secs) as resp:
                status = getattr(resp, "status", 200)
                raw = _read_bounded_response(
                    resp,
                    max_bytes=MAX_RUNTIME_RESPONSE_BYTES,
                ).decode("utf-8")
        except urllib.error.HTTPError as exc:
            try:
                if exc.fp is not None:
                    detail = _read_bounded_response(
                        exc.fp,
                        max_bytes=MAX_RUNTIME_RESPONSE_BYTES,
                        allow_truncate=True,
                    ).decode("utf-8", errors="replace")
                else:
                    detail = str(exc)
            finally:
                exc.close()
            raise GovernanceError(
                f"FAIL_CLOSED: arkhe-runtime retornou HTTP {exc.code} em {path}: {detail}"
            ) from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise GovernanceError(
                f"FAIL_CLOSED: arkhe-runtime indisponível em {url}: {exc}"
            ) from exc
        except UnicodeDecodeError as exc:
            raise GovernanceError(
                f"FAIL_CLOSED: resposta UTF-8 inválida do arkhe-runtime em {path}: {exc}"
            ) from exc
        if status < 200 or status >= 300:
            raise GovernanceError(f"FAIL_CLOSED: arkhe-runtime retornou HTTP {status} em {path}")
        try:
            parsed = json.loads(raw)
        except Exception as exc:
            raise GovernanceError(
                f"FAIL_CLOSED: resposta JSON inválida do arkhe-runtime em {path}: {exc}"
            ) from exc
        if not isinstance(parsed, dict):
            raise GovernanceError(
                f"FAIL_CLOSED: resposta do arkhe-runtime em {path} não é objeto JSON."
            )
        return parsed

    @staticmethod
    def _blake3_bytes(domain: bytes, payload: bytes) -> list[int]:
        return list(blake3.blake3(domain + payload).digest())

    def submit_work(
        self,
        telemetry: Mapping[str, float],
        *,
        external_goal: str | None = None,
        capability: str = "simulate",
        actor: str | None = None,
    ) -> dict[str, Any]:
        effective_actor = (actor or self.actor).strip() or self.actor
        now = int(time.time())
        prompt = external_goal or f"governance:{effective_actor}"
        target = self._blake3_bytes(b"AKG:CLIENT:TARGET:v1\0", f"{capability}|default".encode())
        params_digest = self._blake3_bytes(b"AKG:CLIENT:PARAMS:v1\0", prompt.encode("utf-8"))
        req_id = self._blake3_bytes(
            b"AKG:REQUEST:v1\0",
            f"{effective_actor}|{capability}|{prompt}|{now}".encode(),
        )
        intent_type_map = {
            "publish": "Publish",
            "simulate": "Simulate",
            "query": "QueryKnowledgeBase",
            "triage": "TriageReport",
            "implement": "Implement",
            "release_software": "ReleaseSoftware",
        }
        intent_type = intent_type_map.get(capability.strip().lower(), "Simulate")
        payload = {
            "intent": {
                "requested_by": effective_actor,
                "intent_type": intent_type,
                "target": target,
                "parameters_digest": params_digest,
                "context": [],
                "context_refs": [],
                "request_identity": req_id,
                "claimed_created_at": now,
            },
            "telemetry": {
                "cpu_usage": float(telemetry.get("cpu_usage", 25.0)),
                "network_latency": float(telemetry.get("network_latency", 15.0)),
                "active_connections": float(telemetry.get("active_connections", 1.0)),
                "memory_usage": float(telemetry.get("memory_usage", 30.0)),
                "external_goal": prompt,
            },
        }
        return self._post_json("/v1/work", payload, actor=effective_actor)

    def submit_cognition_handoff(
        self,
        worker_record: Mapping[str, Any],
        *,
        actor: str | None = None,
    ) -> dict[str, Any]:
        effective_actor = (actor or self.actor).strip() or self.actor
        return self._post_json(
            "/v1/cognition/handoff",
            {"worker_record": dict(worker_record)},
            actor=effective_actor,
        )
