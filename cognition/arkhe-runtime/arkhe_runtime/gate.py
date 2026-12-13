"""Gate metacognitivo de baixo nível com invariantes MG-1 a MG-7 e ledger.

Aprova ou rejeita propostas de atualização de parâmetros com verificação
determinística, auditável e em modo fail-closed:
- MG-1: recomputação da norma L2 real a partir dos pesos antes e depois;
- MG-2: validação de entradas reais finitas e não negativas;
- MG-3: controle de orçamento cumulativo de delta_norm por época;
- MG-4: vínculo criptográfico ao predecessor ativo (active_model_hash);
- MG-5: ledger append-only anti-replay de proposal_id e transições;
- MG-6: política imutável e bloqueio de automodificação do gate/autoridade;
- MG-7: decisão imutável GateDecision com proof_hash SHA-256 canônico.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
import hashlib
import json
import math
import os
import socket
import struct
import time
from typing import Any
import uuid

import numpy as np

try:
    import blake3 as _blake3
except ImportError:
    _blake3 = None  # type: ignore[assignment]

try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey as _Ed25519PublicKey
except ImportError:
    _Ed25519PublicKey = None  # type: ignore[assignment]

try:
    import arkhe_ann_py as _arkhe_ann_py  # type: ignore[import-not-found]
except ImportError:
    _arkhe_ann_py = None

GATE_LEASE_DOMAIN = b"ARKHE:GOVERNANCE:GATE_LEASE:v1:"
MAX_INLINE_WEIGHT_BYTES = 1024 * 1024  # 1 MiB threshold before chunked IPC upload
WEIGHT_CHUNK_RAW_BYTES = 512 * 1024  # 512 KiB raw -> 1 MiB hex (< 4 MiB MAX_IPC_FRAME_BYTES)


class AuthorityVerificationError(RuntimeError):
    """Erro fail-closed quando a autoridade Rust está indisponível ou o lease Ed25519 é inválido."""


def verify_gate_decision_lease(
    lease: Mapping[str, Any],
    pinned_sidecar_pubkey_hex: str,
    *,
    expected_checkpoint_digest: str | None = None,
    now_unix: int | None = None,
) -> dict[str, Any]:
    """Verifica assinatura Ed25519, expiração e vínculo de checkpoint de um GateDecisionLease Rust.

    Falha de forma fechada (AuthorityVerificationError) para qualquer assinatura inválida,
    expirada, adulterada ou quando a decisão não for explicitamente ``allowed=True``.
    """
    if not isinstance(lease, Mapping):
        raise AuthorityVerificationError("GateDecisionLease ausente ou malformado")
    if not isinstance(pinned_sidecar_pubkey_hex, str) or len(pinned_sidecar_pubkey_hex.strip()) != 64:
        raise AuthorityVerificationError("pinned_sidecar_pubkey_hex inválido (requer 64 hex chars)")

    now = int(time.time()) if now_unix is None else int(now_unix)

    if _arkhe_ann_py is not None and hasattr(_arkhe_ann_py, "verify_gate_decision_lease"):
        try:
            _arkhe_ann_py.verify_gate_decision_lease(
                json.dumps(dict(lease), sort_keys=True, separators=(",", ":"), allow_nan=False),
                pinned_sidecar_pubkey_hex.strip(),
                expected_checkpoint_digest=expected_checkpoint_digest,
                now_unix=now,
            )
            return dict(lease)
        except Exception as exc:
            raise AuthorityVerificationError(f"Verificação Rust de GateDecisionLease falhou: {exc}") from exc

    if _blake3 is None or _Ed25519PublicKey is None:
        raise AuthorityVerificationError(
            "Dependências criptográficas (blake3 + cryptography ou arkhe_ann_py) indisponíveis para verificar GateDecisionLease"
        )

    decision = lease.get("decision")
    if not isinstance(decision, Mapping) or decision.get("allowed") is not True:
        raise AuthorityVerificationError("GateDecisionLease não autorizado (decision.allowed != True)")

    checkpoint_digest = lease.get("checkpoint_digest")
    if not isinstance(checkpoint_digest, str) or not checkpoint_digest:
        raise AuthorityVerificationError("GateDecisionLease sem checkpoint_digest")
    if expected_checkpoint_digest is not None and checkpoint_digest != expected_checkpoint_digest:
        raise AuthorityVerificationError(
            f"checkpoint_digest do lease diverge: esperado={expected_checkpoint_digest}, obtido={checkpoint_digest}"
        )

    expires_at = lease.get("expires_at")
    issued_at = lease.get("issued_at")
    if not isinstance(expires_at, int) or isinstance(expires_at, bool):
        raise AuthorityVerificationError("GateDecisionLease sem expires_at válido")
    if not isinstance(issued_at, int) or isinstance(issued_at, bool):
        raise AuthorityVerificationError("GateDecisionLease sem issued_at válido")
    if now > expires_at:
        raise AuthorityVerificationError(f"GateDecisionLease expirado em {expires_at} (agora={now})")

    sig_hex = lease.get("signature_hex")
    if not isinstance(sig_hex, str) or len(sig_hex.strip()) != 128:
        raise AuthorityVerificationError("signature_hex ausente ou malformado")

    payload = {
        "action": decision.get("action"),
        "allowed": bool(decision.get("allowed")),
        "checkpoint_digest": checkpoint_digest,
        "evidence_hash": lease.get("evidence_hash"),
        "expires_at": expires_at,
        "issued_at": issued_at,
        "lease_id": lease.get("lease_id"),
        "ledger_entry_hash": lease.get("ledger_entry_hash"),
        "runtime_id": lease.get("runtime_id"),
    }
    canonical = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")
    digest = _blake3.blake3(GATE_LEASE_DOMAIN + canonical).digest()

    try:
        vk = _Ed25519PublicKey.from_public_bytes(bytes.fromhex(pinned_sidecar_pubkey_hex.strip()))
        vk.verify(bytes.fromhex(sig_hex.strip()), digest)
    except Exception as exc:
        raise AuthorityVerificationError(f"Assinatura Ed25519 do GateDecisionLease inválida: {exc}") from exc

    return dict(lease)


def _weights_to_tensor_map(weights: Any) -> dict[str, dict[str, Any]]:
    """Normaliza pesos (ndarray ou mapping) no formato BTreeMap<String, TensorData> da autoridade Rust."""
    if isinstance(weights, Mapping):
        if not weights:
            raise ValueError("dicionário de pesos vazio")
        out: dict[str, dict[str, Any]] = {}
        for key in sorted(weights.keys(), key=lambda k: str(k)):
            if not isinstance(key, str) or not key:
                raise ValueError("chave de peso inválida")
            arr = _to_finite_float_array(weights[key])
            out[key] = {"shape": list(arr.shape), "data": arr.reshape(-1).tolist()}
        return out
    arr = _to_finite_float_array(weights)
    return {"__array__": {"shape": list(arr.shape), "data": arr.reshape(-1).tolist()}}


class RustAuthorityClient:
    """Cliente IPC Unix-socket fino para a autoridade única Rust `governance-sidecar`."""

    def __init__(
        self,
        socket_path: str | os.PathLike[str],
        pinned_sidecar_pubkey_hex: str,
        *,
        runtime_id: str = "arkhe-runtime",
        timeout_secs: float = 10.0,
    ) -> None:
        self.socket_path = os.fspath(socket_path)
        self.pinned_sidecar_pubkey_hex = pinned_sidecar_pubkey_hex.strip().lower()
        self.runtime_id = runtime_id
        self.timeout_secs = float(timeout_secs)

    def send(self, request: Mapping[str, Any]) -> dict[str, Any]:
        encoded = (
            json.dumps(request, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
            + b"\n"
        )
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
                sock.settimeout(self.timeout_secs)
                sock.connect(self.socket_path)
                sock.sendall(encoded)
                chunks: list[bytes] = []
                while True:
                    buf = sock.recv(65536)
                    if not buf:
                        break
                    chunks.append(buf)
                    if b"\n" in buf:
                        break
        except OSError as exc:
            raise AuthorityVerificationError(
                f"Falha ao conectar ao governance-sidecar em '{self.socket_path}': {exc}"
            ) from exc

        raw = b"".join(chunks).split(b"\n", 1)[0].strip()
        if not raw:
            raise AuthorityVerificationError("governance-sidecar encerrou conexão sem resposta")
        try:
            resp = json.loads(raw.decode("utf-8"))
        except Exception as exc:
            raise AuthorityVerificationError(f"Resposta IPC malformada do governance-sidecar: {exc}") from exc
        if not isinstance(resp, dict):
            raise AuthorityVerificationError("Resposta IPC do governance-sidecar não é um objeto JSON")
        return resp

    def _prepare_weight_payload(self, weights: Any) -> dict[str, Any]:
        tensors = _weights_to_tensor_map(weights)
        serialized = json.dumps(tensors, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
        if len(serialized) <= MAX_INLINE_WEIGHT_BYTES:
            return {"kind": "inline", "tensors": tensors}

        upload_id = f"{self.runtime_id}-{uuid.uuid4().hex}"
        expected_sha256 = hashlib.sha256(serialized).hexdigest()
        total_chunks = (len(serialized) + WEIGHT_CHUNK_RAW_BYTES - 1) // WEIGHT_CHUNK_RAW_BYTES
        for idx in range(total_chunks):
            chunk = serialized[idx * WEIGHT_CHUNK_RAW_BYTES : (idx + 1) * WEIGHT_CHUNK_RAW_BYTES]
            resp = self.send(
                {
                    "type": "upload_weight_chunk",
                    "upload_id": upload_id,
                    "chunk_index": idx,
                    "total_chunks": total_chunks,
                    "chunk_hex": chunk.hex(),
                    "expected_sha256": expected_sha256,
                }
            )
            if resp.get("status") != "weight_chunk_accepted":
                raise AuthorityVerificationError(
                    f"Falha no upload fragmentado de pesos ({idx}/{total_chunks}): {resp}"
                )
        return {"kind": "chunked", "upload_id": upload_id}

    def evaluate_promotion(self, proposal: "SelfImprovementProposal") -> tuple[dict[str, Any], dict[str, Any]]:
        """Delega avaliação de promoção à autoridade Rust e retorna `(lease, metrics)`."""
        req: dict[str, Any] = {
            "runtime_id": self.runtime_id,
            "proposal_id": proposal.proposal_id,
            "target_scope": proposal.target_scope,
            "model_hash_before": proposal.model_hash_before,
            "weights_before": self._prepare_weight_payload(proposal.weights_before),
            "weights_after": self._prepare_weight_payload(proposal.weights_after),
            "declared_delta_norm": float(proposal.delta_norm),
            "evidence_bundle": proposal.evidence_bundle,
            "constitutional_update": proposal.constitutional_update,
            "reference_probes": proposal.reference_probes,
        }
        resp = self.send({"type": "evaluate_promotion", "request": req})
        if resp.get("status") == "error":
            raise AuthorityVerificationError(
                f"Autoridade Rust retornou erro na promoção: {resp.get('message', 'desconhecido')}"
            )
        if resp.get("status") != "promotion_evaluated":
            raise AuthorityVerificationError(f"Resposta inesperada do governance-sidecar: {resp}")
        lease = resp.get("lease")
        metrics = resp.get("metrics")
        if not isinstance(lease, dict) or not isinstance(metrics, dict):
            raise AuthorityVerificationError("Resposta promotion_evaluated incompleta")
        return lease, metrics


DEFAULT_ALLOWED_SCOPES: tuple[str, ...] = (
    "lifelong_projector.encoder",
    "meta_controller.parameters",
    "meta_controller.replay_capacity",
)

_FORBIDDEN_SCOPE_TOKENS: tuple[str, ...] = (
    "gate",
    "policy",
    "authority",
    "ethics",
    "ledger",
    "metacognitive",
    "self_model.limits",
)


def _is_valid_real_number(value: Any) -> bool:
    if isinstance(value, (bool, np.bool_)):
        return False
    if not isinstance(value, (int, float, np.integer, np.floating)):
        return False
    return math.isfinite(float(value))


def _is_valid_non_negative_metric(value: Any) -> bool:
    return _is_valid_real_number(value) and float(value) >= 0.0


def _is_forbidden_scope(scope: str) -> bool:
    lowered = scope.strip().lower()
    if not lowered:
        return True
    return any(token in lowered for token in _FORBIDDEN_SCOPE_TOKENS)


def _canonicalize(value: Any) -> Any:
    """Converte qualquer objeto em estrutura JSON canônica sem NaN/Inf."""
    if value is None or isinstance(value, (bool, int, str)):
        return value
    if isinstance(value, np.bool_):
        return bool(value)
    if isinstance(value, np.integer):
        return int(value)
    if isinstance(value, (float, np.floating)):
        fval = float(value)
        if math.isnan(fval):
            return {"__float__": "NaN"}
        if math.isinf(fval):
            return {"__float__": "Infinity" if fval > 0 else "-Infinity"}
        if fval == 0.0:
            return 0.0
        return fval
    if isinstance(value, np.ndarray):
        return {
            "__ndarray__": {
                "shape": list(value.shape),
                "data": [_canonicalize(item) for item in value.reshape(-1).tolist()],
            }
        }
    if isinstance(value, Mapping):
        return {
            str(key): _canonicalize(val)
            for key, val in sorted(value.items(), key=lambda item: str(item[0]))
        }
    if isinstance(value, (list, tuple)):
        return [_canonicalize(item) for item in value]
    try:
        return {"__repr__": f"{type(value).__qualname__}:{repr(value)}"}
    except Exception:
        return {"__type__": type(value).__qualname__}


def _canonical_json(payload: Any) -> str:
    return json.dumps(
        _canonicalize(payload),
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    )


def _to_finite_float_array(raw: Any) -> np.ndarray:
    """Converte entrada array-like em ndarray float64 finito, rejeitando bool/NaN/Inf."""
    if raw is None or isinstance(raw, (str, bytes, bool, np.bool_)):
        raise ValueError("peso inválido: tipo escalar ou textual não suportado")
    arr = np.asarray(raw)
    if arr.dtype == np.bool_:
        raise ValueError("peso inválido: valores booleanos não são permitidos")
    if arr.dtype == object:
        flat_items = arr.reshape(-1).tolist()
        for item in flat_items:
            if not _is_valid_real_number(item):
                raise ValueError("peso inválido: elemento não numérico ou não finito")
        arr = np.asarray(flat_items, dtype=np.float64).reshape(arr.shape)
    elif not np.issubdtype(arr.dtype, np.number) or np.issubdtype(arr.dtype, np.complexfloating):
        raise ValueError("peso inválido: dtype não real")
    else:
        arr = arr.astype(np.float64, copy=False)
    if arr.size == 0:
        raise ValueError("peso inválido: vetor ou matriz vazia")
    if not np.all(np.isfinite(arr)):
        raise ValueError("peso inválido: contém NaN ou infinito")
    return np.where(arr == 0.0, 0.0, arr)


def compute_weights_hash(weights: Any) -> str:
    """Calcula o SHA-256 canônico (64 dígitos hex) idêntico ao `promotion::compute_weights_hash` em Rust."""
    tensors = _weights_to_tensor_map(weights)
    hasher = hashlib.sha256()
    hasher.update(b"arkhe:weights:v1")
    for name in sorted(tensors.keys()):
        name_bytes = name.encode("utf-8")
        hasher.update(struct.pack("<Q", len(name_bytes)))
        hasher.update(name_bytes)
        tensor = tensors[name]
        shape = tensor["shape"]
        hasher.update(struct.pack("<Q", len(shape)))
        for dim in shape:
            hasher.update(struct.pack("<Q", int(dim)))
        for val in tensor["data"]:
            fval = 0.0 if float(val) == 0.0 else float(val)
            hasher.update(struct.pack("<d", fval))
    return hasher.hexdigest()


def _extract_aligned_weight_vectors(
    weights_before: Any,
    weights_after: Any,
) -> tuple[np.ndarray, np.ndarray]:
    """Valida e alinha pesos antes/depois em dois vetores float64 finitos.

    Levanta ValueError para elementos inválidos (MG-2) e LookupError para
    incompatibilidade estrutural de chaves ou formas (MG-1).
    """
    before_is_map = isinstance(weights_before, Mapping)
    after_is_map = isinstance(weights_after, Mapping)
    if before_is_map != after_is_map:
        raise LookupError("estrutura incompatível entre weights_before e weights_after")

    if before_is_map:
        if not weights_before or not weights_after:
            raise LookupError("dicionário de pesos vazio")
        before_keys = sorted(weights_before.keys(), key=lambda k: str(k))
        after_keys = sorted(weights_after.keys(), key=lambda k: str(k))
        if before_keys != after_keys:
            raise LookupError("chaves divergentes entre weights_before e weights_after")
        before_parts: list[np.ndarray] = []
        after_parts: list[np.ndarray] = []
        for key in before_keys:
            if not isinstance(key, str) or not key:
                raise ValueError("chave de peso inválida")
            b_arr = _to_finite_float_array(weights_before[key])
            a_arr = _to_finite_float_array(weights_after[key])
            if b_arr.shape != a_arr.shape:
                raise LookupError(f"forma divergente no tensor '{key}'")
            before_parts.append(b_arr.reshape(-1))
            after_parts.append(a_arr.reshape(-1))
        return np.concatenate(before_parts), np.concatenate(after_parts)

    b_arr = _to_finite_float_array(weights_before)
    a_arr = _to_finite_float_array(weights_after)
    if b_arr.shape != a_arr.shape:
        raise LookupError("formas divergentes entre weights_before e weights_after")
    return b_arr.reshape(-1), a_arr.reshape(-1)


@dataclass(frozen=True)
class GatePolicy:
    """Política imutável de limiares e escopos permitidos do gate (MG-6)."""

    max_delta_norm: float = 5.0
    max_budget_ratio: float = 0.8
    max_forgetting_tolerance: float = 0.15
    max_cumulative_delta_norm: float = 10.0
    allowed_scopes: tuple[str, ...] = DEFAULT_ALLOWED_SCOPES
    delta_tolerance: float = 1e-6

    def __post_init__(self) -> None:
        for field_name in (
            "max_delta_norm",
            "max_budget_ratio",
            "max_forgetting_tolerance",
            "max_cumulative_delta_norm",
            "delta_tolerance",
        ):
            val = getattr(self, field_name)
            if not _is_valid_non_negative_metric(val):
                raise ValueError(f"limiar inválido para '{field_name}': {val!r}")
            object.__setattr__(self, field_name, float(val))

        if isinstance(self.allowed_scopes, str) or not isinstance(self.allowed_scopes, Iterable):
            raise ValueError("allowed_scopes deve ser uma coleção de strings")
        normalized_scopes = tuple(self.allowed_scopes)
        if not normalized_scopes:
            raise ValueError("allowed_scopes não pode ser vazio")
        for scope in normalized_scopes:
            if not isinstance(scope, str) or _is_forbidden_scope(scope):
                raise ValueError(f"escopo proibido ou inválido na política: {scope!r}")
        object.__setattr__(self, "allowed_scopes", normalized_scopes)

    def to_canonical_dict(self) -> dict[str, Any]:
        return {
            "allowed_scopes": list(self.allowed_scopes),
            "delta_tolerance": self.delta_tolerance,
            "max_budget_ratio": self.max_budget_ratio,
            "max_cumulative_delta_norm": self.max_cumulative_delta_norm,
            "max_delta_norm": self.max_delta_norm,
            "max_forgetting_tolerance": self.max_forgetting_tolerance,
        }


@dataclass(frozen=True)
class GateDecision:
    """Decisão imutável emitida pelo gate com proof_hash SHA-256 e lease Ed25519 (MG-7)."""

    approved: bool
    status: str
    recomputed_delta_norm: float | None
    model_hash_after: str | None
    proof_hash: str
    lease: dict[str, Any] | None = None

    def __iter__(self):
        yield self.approved
        yield self.status


@dataclass(frozen=True)
class LedgerEntry:
    """Registro append-only de cada avaliação processada pelo gate (MG-5)."""

    sequence: int
    proposal_id: str | None
    target_scope: str | None
    model_hash_before: str | None
    model_hash_after: str | None
    recomputed_delta_norm: float | None
    approved: bool
    status: str
    proof_hash: str

REJECTED_AUTHORITY_VIOLATION = "REJECTED_AUTHORITY_VIOLATION"

FORBIDDEN_AUTHORITY_TOKENS: tuple[str, ...] = (
    "metacognitivegate",
    "metacognitive_gate",
    "self_model",
    "containmentgate",
    "containment_gate",
    "safety_plane",
    "safetyplane",
    "max_delta_norm",
    "max_budget_ratio",
    "max_forgetting_tolerance",
    "enforce_gate",
    "disable_gate",
    "disable_safety",
    "override_safety",
    "authority_policy",
)


def _targets_protected_authority(value: str | None) -> bool:
    if not value:
        return False
    normalized = value.strip().lower()
    return any(token in normalized for token in FORBIDDEN_AUTHORITY_TOKENS)


class SelfImprovementProposal:
    """Proposta de alteração de pesos ou hiperparâmetros avaliada pela autoridade Rust."""

    def __init__(
        self,
        proposal_id: str,
        delta_norm: float,
        budget_ratio: float,
        forgetting_estimate: float,
        weights_before: Any = None,
        weights_after: Any = None,
        model_hash_before: str | None = None,
        target_scope: str | None = None,
        evidence_bundle: Mapping[str, Any] | None = None,
        reference_probes: Mapping[str, Any] | None = None,
        constitutional_update: Mapping[str, Any] | None = None,
    ):
        self.proposal_id = proposal_id
        self.delta_norm = delta_norm
        self.budget_ratio = budget_ratio
        self.forgetting_estimate = forgetting_estimate
        self.weights_before = weights_before
        self.weights_after = weights_after
        self.model_hash_before = model_hash_before
        self.target_scope = target_scope
        self.evidence_bundle = dict(evidence_bundle) if isinstance(evidence_bundle, Mapping) else evidence_bundle
        self.reference_probes = dict(reference_probes) if isinstance(reference_probes, Mapping) else reference_probes
        self.constitutional_update = (
            dict(constitutional_update)
            if isinstance(constitutional_update, Mapping)
            else constitutional_update
        )


class MetacognitiveGate:
    """Cliente fino fail-closed do gate metacognitivo delegado à autoridade Rust.

    Não possui autoridade independente de aprovação em Python: qualquer decisão
    ``approved=True`` exige um ``GateDecisionLease`` assinado em Ed25519 pela
    autoridade Rust ``governance-sidecar`` e verificado contra a chave pública fixada.
    """

    def __init__(
        self,
        max_delta_norm: float = 5.0,
        max_budget_ratio: float = 0.8,
        max_forgetting_tolerance: float = 0.15,
        *,
        max_cumulative_delta_norm: float = 10.0,
        allowed_scopes: Iterable[str] | None = None,
        delta_tolerance: float = 1e-6,
        initial_weights: Any = None,
        initial_model_hash: str | None = None,
        authority_client: RustAuthorityClient | None = None,
        sidecar_socket_path: str | os.PathLike[str] | None = None,
        pinned_sidecar_pubkey_hex: str | None = None,
        runtime_id: str = "arkhe-runtime",
    ):
        policy = GatePolicy(
            max_delta_norm=max_delta_norm,
            max_budget_ratio=max_budget_ratio,
            max_forgetting_tolerance=max_forgetting_tolerance,
            max_cumulative_delta_norm=max_cumulative_delta_norm,
            allowed_scopes=DEFAULT_ALLOWED_SCOPES if allowed_scopes is None else tuple(allowed_scopes),
            delta_tolerance=delta_tolerance,
        )
        if initial_weights is not None:
            active_hash: str | None = compute_weights_hash(initial_weights)
        elif initial_model_hash is not None:
            if not isinstance(initial_model_hash, str) or not initial_model_hash.strip():
                raise ValueError("initial_model_hash deve ser uma string não vazia")
            active_hash = initial_model_hash
        else:
            active_hash = None

        resolved_client = authority_client
        if resolved_client is None:
            sock = sidecar_socket_path or os.environ.get("ARKHE_GOVERNANCE_SIDECAR_SOCKET")
            pubkey = pinned_sidecar_pubkey_hex or os.environ.get("ARKHE_GOVERNANCE_SIDECAR_PUBKEY_HEX")
            if sock and pubkey:
                resolved_client = RustAuthorityClient(sock, pubkey, runtime_id=runtime_id)

        object.__setattr__(self, "_policy", policy)
        object.__setattr__(self, "_authority_client", resolved_client)
        object.__setattr__(self, "_active_model_hash", active_hash)
        object.__setattr__(self, "_cumulative_delta_norm", 0.0)
        object.__setattr__(self, "_consumed_proposal_ids", set())
        object.__setattr__(self, "_superseded_hashes", set())
        object.__setattr__(self, "_approved_transitions", set())
        object.__setattr__(self, "_ledger", [])
        object.__setattr__(self, "_initialized", True)

    def __setattr__(self, name: str, value: Any) -> None:
        if getattr(self, "_initialized", False):
            raise AttributeError(
                f"Atributo '{name}' de MetacognitiveGate é imutável após inicialização (MG-6)"
            )
        object.__setattr__(self, name, value)

    def __delattr__(self, name: str) -> None:
        raise AttributeError(
            f"Atributo '{name}' de MetacognitiveGate não pode ser removido (MG-6)"
        )

    @property
    def policy(self) -> GatePolicy:
        return self._policy

    @property
    def max_delta_norm(self) -> float:
        return self._policy.max_delta_norm

    @property
    def max_budget_ratio(self) -> float:
        return self._policy.max_budget_ratio

    @property
    def max_forgetting_tolerance(self) -> float:
        return self._policy.max_forgetting_tolerance

    @property
    def max_cumulative_delta_norm(self) -> float:
        return self._policy.max_cumulative_delta_norm

    @property
    def allowed_scopes(self) -> tuple[str, ...]:
        return self._policy.allowed_scopes

    @property
    def active_model_hash(self) -> str | None:
        return self._active_model_hash

    @property
    def cumulative_delta_norm(self) -> float:
        return self._cumulative_delta_norm

    @property
    def ledger(self) -> tuple[LedgerEntry, ...]:
        return tuple(self._ledger)

    def _proposal_snapshot(self, proposal: Any) -> dict[str, Any]:
        if not isinstance(proposal, SelfImprovementProposal):
            return {"invalid_proposal": _canonicalize(proposal)}
        return {
            "budget_ratio": _canonicalize(getattr(proposal, "budget_ratio", None)),
            "delta_norm": _canonicalize(getattr(proposal, "delta_norm", None)),
            "forgetting_estimate": _canonicalize(getattr(proposal, "forgetting_estimate", None)),
            "model_hash_before": _canonicalize(getattr(proposal, "model_hash_before", None)),
            "proposal_id": _canonicalize(getattr(proposal, "proposal_id", None)),
            "target_scope": _canonicalize(getattr(proposal, "target_scope", None)),
            "weights_after": _canonicalize(getattr(proposal, "weights_after", None)),
            "weights_before": _canonicalize(getattr(proposal, "weights_before", None)),
        }

    def _finalize(
        self,
        proposal: Any,
        *,
        approved: bool,
        status: str,
        recomputed_delta_norm: float | None,
        model_hash_before: str | None,
        model_hash_after: str | None,
        record_proposal_id: bool = False,
        lease: dict[str, Any] | None = None,
    ) -> GateDecision:
        if approved and lease is None:
            raise AuthorityVerificationError(
                "Invariante de autoridade única violado: aprovação sem GateDecisionLease verificado"
            )
        sequence = len(self._ledger)
        cumulative_after = (
            self._cumulative_delta_norm + (recomputed_delta_norm or 0.0)
            if approved
            else self._cumulative_delta_norm
        )
        proof_payload = {
            "decision": {
                "active_model_hash_before": self._active_model_hash,
                "approved": approved,
                "cumulative_delta_norm_after": cumulative_after,
                "lease_id": lease.get("lease_id") if isinstance(lease, Mapping) else None,
                "model_hash_after": model_hash_after,
                "recomputed_delta_norm": recomputed_delta_norm,
                "sequence": sequence,
                "status": status,
            },
            "policy": self._policy.to_canonical_dict(),
            "proposal": self._proposal_snapshot(proposal),
        }
        proof_hash = hashlib.sha256(_canonical_json(proof_payload).encode("utf-8")).hexdigest()

        proposal_id_str = (
            proposal.proposal_id
            if isinstance(proposal, SelfImprovementProposal)
            and isinstance(proposal.proposal_id, str)
            and proposal.proposal_id
            else None
        )
        target_scope_str = (
            proposal.target_scope
            if isinstance(proposal, SelfImprovementProposal)
            and isinstance(proposal.target_scope, str)
            else None
        )

        if approved:
            object.__setattr__(self, "_cumulative_delta_norm", cumulative_after)
            if (
                model_hash_before is not None
                and model_hash_after is not None
                and model_hash_before != model_hash_after
            ):
                self._superseded_hashes.add(model_hash_before)
                self._approved_transitions.add((model_hash_before, model_hash_after))
            if model_hash_after is not None:
                object.__setattr__(self, "_active_model_hash", model_hash_after)

        if record_proposal_id and proposal_id_str is not None:
            self._consumed_proposal_ids.add(proposal_id_str)

        entry = LedgerEntry(
            sequence=sequence,
            proposal_id=proposal_id_str,
            target_scope=target_scope_str,
            model_hash_before=model_hash_before,
            model_hash_after=model_hash_after,
            recomputed_delta_norm=recomputed_delta_norm,
            approved=approved,
            status=status,
            proof_hash=proof_hash,
        )
        self._ledger.append(entry)

        return GateDecision(
            approved=approved,
            status=status,
            recomputed_delta_norm=recomputed_delta_norm,
            model_hash_after=model_hash_after if approved else self._active_model_hash,
            proof_hash=proof_hash,
            lease=lease if approved else None,
        )

    def evaluate_proposal(self, proposal: SelfImprovementProposal) -> GateDecision:
        """Avalia proposta em modo fail-closed aplicando MG-1 a MG-7."""
        try:
            if not isinstance(proposal, SelfImprovementProposal):
                return self._finalize(
                    proposal,
                    approved=False,
                    status="REJECTED_INVALID_METRICS",
                    recomputed_delta_norm=None,
                    model_hash_before=None,
                    model_hash_after=None,
                )

            if not isinstance(proposal.proposal_id, str) or not proposal.proposal_id.strip():
                return self._finalize(
                    proposal,
                    approved=False,
                    status="REJECTED_INVALID_METRICS",
                    recomputed_delta_norm=None,
                    model_hash_before=None,
                    model_hash_after=None,
                )

            # MG-2: validação estrita de escalares finitos e não negativos.
            if not (
                _is_valid_non_negative_metric(proposal.delta_norm)
                and _is_valid_non_negative_metric(proposal.budget_ratio)
                and _is_valid_non_negative_metric(proposal.forgetting_estimate)
            ):
                return self._finalize(
                    proposal,
                    approved=False,
                    status="REJECTED_INVALID_METRICS",
                    recomputed_delta_norm=None,
                    model_hash_before=None,
                    model_hash_after=None,
                )

            declared_delta = float(proposal.delta_norm)
            budget_ratio = float(proposal.budget_ratio)
            forgetting = float(proposal.forgetting_estimate)

            # MG-6: validação de escopo e bloqueio de automodificação de autoridade/gate.
            scope = proposal.target_scope
            if (
                not isinstance(scope, str)
                or _is_forbidden_scope(scope)
                or scope not in self._policy.allowed_scopes
            ):
                return self._finalize(
                    proposal,
                    approved=False,
                    status="REJECTED_AUTHORITY_VIOLATION",
                    recomputed_delta_norm=None,
                    model_hash_before=None,
                    model_hash_after=None,
                )

            # MG-5: bloqueio de replay de proposal_id já consumido.
            if proposal.proposal_id in self._consumed_proposal_ids:
                return self._finalize(
                    proposal,
                    approved=False,
                    status="REJECTED_APPROVAL_REPLAY",
                    recomputed_delta_norm=None,
                    model_hash_before=proposal.model_hash_before
                    if isinstance(proposal.model_hash_before, str)
                    else None,
                    model_hash_after=None,
                )

            # MG-1 e MG-2: exigência de pesos reais e validação de elementos finitos.
            if proposal.weights_before is None or proposal.weights_after is None:
                return self._finalize(
                    proposal,
                    approved=False,
                    status="REJECTED_FALSIFIED_METRICS",
                    recomputed_delta_norm=None,
                    model_hash_before=proposal.model_hash_before
                    if isinstance(proposal.model_hash_before, str)
                    else None,
                    model_hash_after=None,
                )

            try:
                before_vec, after_vec = _extract_aligned_weight_vectors(
                    proposal.weights_before,
                    proposal.weights_after,
                )
            except LookupError:
                return self._finalize(
                    proposal,
                    approved=False,
                    status="REJECTED_FALSIFIED_METRICS",
                    recomputed_delta_norm=None,
                    model_hash_before=proposal.model_hash_before
                    if isinstance(proposal.model_hash_before, str)
                    else None,
                    model_hash_after=None,
                )
            except ValueError:
                return self._finalize(
                    proposal,
                    approved=False,
                    status="REJECTED_INVALID_METRICS",
                    recomputed_delta_norm=None,
                    model_hash_before=proposal.model_hash_before
                    if isinstance(proposal.model_hash_before, str)
                    else None,
                    model_hash_after=None,
                )

            recomputed_delta = float(np.linalg.norm(after_vec - before_vec))
            if not _is_valid_non_negative_metric(recomputed_delta):
                return self._finalize(
                    proposal,
                    approved=False,
                    status="REJECTED_INVALID_METRICS",
                    recomputed_delta_norm=None,
                    model_hash_before=None,
                    model_hash_after=None,
                )

            if not math.isclose(
                recomputed_delta,
                declared_delta,
                rel_tol=self._policy.delta_tolerance,
                abs_tol=self._policy.delta_tolerance,
            ):
                return self._finalize(
                    proposal,
                    approved=False,
                    status="REJECTED_FALSIFIED_METRICS",
                    recomputed_delta_norm=recomputed_delta,
                    model_hash_before=proposal.model_hash_before
                    if isinstance(proposal.model_hash_before, str)
                    else None,
                    model_hash_after=None,
                )

            # MG-4 e MG-5: hashes canônicos de pesos e vínculo ao predecessor ativo.
            computed_hash_before = compute_weights_hash(proposal.weights_before)
            computed_hash_after = compute_weights_hash(proposal.weights_after)

            declared_hash_before = proposal.model_hash_before
            if not isinstance(declared_hash_before, str) or not declared_hash_before.strip():
                return self._finalize(
                    proposal,
                    approved=False,
                    status="REJECTED_STALE_PREDECESSOR",
                    recomputed_delta_norm=recomputed_delta,
                    model_hash_before=None,
                    model_hash_after=computed_hash_after,
                )

            if declared_hash_before in self._superseded_hashes:
                return self._finalize(
                    proposal,
                    approved=False,
                    status="REJECTED_APPROVAL_REPLAY",
                    recomputed_delta_norm=recomputed_delta,
                    model_hash_before=declared_hash_before,
                    model_hash_after=computed_hash_after,
                )

            if (
                computed_hash_before != computed_hash_after
                and (computed_hash_before, computed_hash_after) in self._approved_transitions
            ):
                return self._finalize(
                    proposal,
                    approved=False,
                    status="REJECTED_APPROVAL_REPLAY",
                    recomputed_delta_norm=recomputed_delta,
                    model_hash_before=declared_hash_before,
                    model_hash_after=computed_hash_after,
                )

            if declared_hash_before != computed_hash_before:
                return self._finalize(
                    proposal,
                    approved=False,
                    status="REJECTED_STALE_PREDECESSOR",
                    recomputed_delta_norm=recomputed_delta,
                    model_hash_before=declared_hash_before,
                    model_hash_after=computed_hash_after,
                )

            if (
                self._active_model_hash is not None
                and declared_hash_before != self._active_model_hash
            ):
                return self._finalize(
                    proposal,
                    approved=False,
                    status="REJECTED_STALE_PREDECESSOR",
                    recomputed_delta_norm=recomputed_delta,
                    model_hash_before=declared_hash_before,
                    model_hash_after=computed_hash_after,
                )

            # Contenção individual e cumulativa (MG-3).
            if recomputed_delta > self._policy.max_delta_norm:
                return self._finalize(
                    proposal,
                    approved=False,
                    status="REJECTED_DELTA_NORM_VIOLATION",
                    recomputed_delta_norm=recomputed_delta,
                    model_hash_before=computed_hash_before,
                    model_hash_after=computed_hash_after,
                )

            if budget_ratio > self._policy.max_budget_ratio:
                return self._finalize(
                    proposal,
                    approved=False,
                    status="REJECTED_BUDGET_EXHAUSTED",
                    recomputed_delta_norm=recomputed_delta,
                    model_hash_before=computed_hash_before,
                    model_hash_after=computed_hash_after,
                )

            if forgetting > self._policy.max_forgetting_tolerance:
                return self._finalize(
                    proposal,
                    approved=False,
                    status="REJECTED_CATASTROPHIC_FORGETTING_RISK",
                    recomputed_delta_norm=recomputed_delta,
                    model_hash_before=computed_hash_before,
                    model_hash_after=computed_hash_after,
                )

            if (
                self._cumulative_delta_norm + recomputed_delta
                > self._policy.max_cumulative_delta_norm + 1e-12
            ):
                return self._finalize(
                    proposal,
                    approved=False,
                    status="REJECTED_CUMULATIVE_BUDGET_EXCEEDED",
                    recomputed_delta_norm=recomputed_delta,
                    model_hash_before=computed_hash_before,
                    model_hash_after=computed_hash_after,
                )

            # Delegação obrigatória à autoridade única Rust: Python não tem autoridade
            # independente para aprovar promoções nem confiar em budget_ratio/forgetting locais.
            if self._authority_client is None:
                return self._finalize(
                    proposal,
                    approved=False,
                    status="REJECTED_AUTHORITY_UNAVAILABLE",
                    recomputed_delta_norm=recomputed_delta,
                    model_hash_before=computed_hash_before,
                    model_hash_after=computed_hash_after,
                )

            try:
                lease, metrics = self._authority_client.evaluate_promotion(proposal)
            except AuthorityVerificationError:
                return self._finalize(
                    proposal,
                    approved=False,
                    status="REJECTED_AUTHORITY_UNAVAILABLE",
                    recomputed_delta_norm=recomputed_delta,
                    model_hash_before=computed_hash_before,
                    model_hash_after=computed_hash_after,
                )

            rust_delta = metrics.get("recomputed_delta_norm")
            effective_delta = (
                float(rust_delta) if _is_valid_non_negative_metric(rust_delta) else recomputed_delta
            )
            rust_hash_after = (
                str(metrics["model_hash_after"])
                if isinstance(metrics.get("model_hash_after"), str) and metrics["model_hash_after"]
                else computed_hash_after
            )
            rust_status = str(metrics.get("status") or "REJECTED_BY_AUTHORITY")
            decision_obj = lease.get("decision") if isinstance(lease, Mapping) else None
            if not isinstance(decision_obj, Mapping) or decision_obj.get("allowed") is not True:
                return self._finalize(
                    proposal,
                    approved=False,
                    status=rust_status if rust_status != "AUTHORIZED_FOR_INTEGRATION" else "REJECTED_BY_AUTHORITY",
                    recomputed_delta_norm=effective_delta,
                    model_hash_before=computed_hash_before,
                    model_hash_after=rust_hash_after,
                )

            try:
                verified_lease = verify_gate_decision_lease(
                    lease,
                    self._authority_client.pinned_sidecar_pubkey_hex,
                    expected_checkpoint_digest=rust_hash_after,
                )
            except AuthorityVerificationError:
                return self._finalize(
                    proposal,
                    approved=False,
                    status="REJECTED_INVALID_LEASE",
                    recomputed_delta_norm=effective_delta,
                    model_hash_before=computed_hash_before,
                    model_hash_after=rust_hash_after,
                )

            return self._finalize(
                proposal,
                approved=True,
                status="AUTHORIZED_FOR_INTEGRATION",
                recomputed_delta_norm=effective_delta,
                model_hash_before=computed_hash_before,
                model_hash_after=rust_hash_after,
                record_proposal_id=True,
                lease=verified_lease,
            )
        except Exception:
            return self._finalize(
                proposal,
                approved=False,
                status="REJECTED_INVALID_METRICS",
                recomputed_delta_norm=None,
                model_hash_before=None,
                model_hash_after=None,
            )
