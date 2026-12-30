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

import hashlib
import hmac
import json
import math
import os
import socket
import struct
import sys
import time
import uuid
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from enum import Enum
from typing import Any, Protocol, runtime_checkable

import numpy as np

try:
    import blake3 as _blake3
except ImportError:
    _blake3 = None  # type: ignore[assignment]

try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PublicKey as _Ed25519PublicKey,
    )
except ImportError:
    _Ed25519PublicKey = None  # type: ignore[assignment]

try:
    import arkhe_ann_py as _arkhe_ann_py  # type: ignore[import-not-found]
except ImportError:
    _arkhe_ann_py = None

import arkhe_native as _rust_gate
from arkhe_native import (
    DEFAULT_ALLOWED_SCOPES,
    FORBIDDEN_AUTHORITY_TOKENS,
    REJECTED_AUTHORITY_VIOLATION,
)

from arkhe_runtime.eval_receipt import (
    EvaluationReceipt,
    EvaluationReceiptError,
    EvaluatorKeyRegistry,
    verify_evaluation_receipt,
)
from arkhe_runtime.experiment_contract import strict_json_loads
from arkhe_runtime.f01_jcs_core import is_strict_hex
from arkhe_runtime.operational_governance import (
    Camada0ConstitutionAnchor,
    PhiCBoundaryVerdict,
    evaluate_phi_c_boundary,
)

GATE_LEASE_DOMAIN = b"ARKHE:GOVERNANCE:GATE_LEASE:v1:"
MAX_INLINE_WEIGHT_BYTES = 1024 * 1024  # 1 MiB threshold before chunked IPC upload
WEIGHT_CHUNK_RAW_BYTES = 512 * 1024  # 512 KiB raw -> 1 MiB hex (< 4 MiB MAX_IPC_FRAME_BYTES)


@runtime_checkable
class AuthorityProvider(Protocol):
    """Protocolo explícito de autoridade para avaliação de promoção e emissão de GateDecisionLease."""

    @property
    def pinned_sidecar_pubkey_hex(self) -> str: ...

    def evaluate_promotion(
        self, proposal: SelfImprovementProposal
    ) -> tuple[dict[str, Any], dict[str, Any]]: ...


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
    if not isinstance(pinned_sidecar_pubkey_hex, str) or not is_strict_hex(
        pinned_sidecar_pubkey_hex, expected_len=64
    ):
        raise AuthorityVerificationError("pinned_sidecar_pubkey_hex inválido (requer 64 hex chars)")

    sig_hex = lease.get("signature_hex")
    if not isinstance(sig_hex, str) or not is_strict_hex(sig_hex, expected_len=128):
        raise AuthorityVerificationError("signature_hex ausente ou malformado")

    now = int(time.time()) if now_unix is None else int(now_unix)

    if _arkhe_ann_py is not None and hasattr(_arkhe_ann_py, "verify_gate_decision_lease"):
        try:
            _arkhe_ann_py.verify_gate_decision_lease(
                json.dumps(dict(lease), sort_keys=True, separators=(",", ":"), allow_nan=False),
                pinned_sidecar_pubkey_hex,
                expected_checkpoint_digest=expected_checkpoint_digest,
                now_unix=now,
            )
            return dict(lease)
        except Exception as exc:
            raise AuthorityVerificationError(
                f"Verificação Rust de GateDecisionLease falhou: {exc}"
            ) from exc

    if _blake3 is None or _Ed25519PublicKey is None:
        raise AuthorityVerificationError(
            "Dependências criptográficas (blake3 + cryptography ou arkhe_ann_py) indisponíveis para verificar GateDecisionLease"
        )

    decision = lease.get("decision")
    if not isinstance(decision, Mapping) or decision.get("allowed") is not True:
        raise AuthorityVerificationError(
            "GateDecisionLease não autorizado (decision.allowed != True)"
        )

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
        raise AuthorityVerificationError(
            f"GateDecisionLease expirado em {expires_at} (agora={now})"
        )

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
        vk = _Ed25519PublicKey.from_public_bytes(bytes.fromhex(pinned_sidecar_pubkey_hex))
        vk.verify(bytes.fromhex(sig_hex), digest)
    except Exception as exc:
        raise AuthorityVerificationError(
            f"Assinatura Ed25519 do GateDecisionLease inválida: {exc}"
        ) from exc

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
        """Envia requisição JSON-line ao `governance-sidecar` e decodifica a resposta sob disciplina F0.1.

        Contrato fail-closed (`F0-I03` / `UTF-8 -> NFC -> JCS`):
        - Rejeita respostas IPC com chaves JSON duplicadas, colisões após normalização NFC,
          constantes numéricas não finitas (`NaN`, `Infinity`, `-Infinity`) ou UTF-8 inválido,
          convertendo a violação em `AuthorityVerificationError`.
        """
        encoded = (
            json.dumps(request, sort_keys=True, separators=(",", ":"), allow_nan=False).encode(
                "utf-8"
            )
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
            resp = strict_json_loads(raw.decode("utf-8"))
        except Exception as exc:
            raise AuthorityVerificationError(
                f"Resposta IPC malformada do governance-sidecar: {exc}"
            ) from exc
        if not isinstance(resp, dict):
            raise AuthorityVerificationError(
                "Resposta IPC do governance-sidecar não é um objeto JSON"
            )
        return resp

    def _prepare_weight_payload(self, weights: Any) -> dict[str, Any]:
        tensors = _weights_to_tensor_map(weights)
        serialized = json.dumps(
            tensors, sort_keys=True, separators=(",", ":"), allow_nan=False
        ).encode("utf-8")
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

    def evaluate_promotion(
        self, proposal: SelfImprovementProposal
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        """Delega avaliação de promoção à autoridade Rust e retorna `(lease, metrics)`."""
        phi_c_value: float | None = (
            float(proposal.phi_c)
            if proposal.phi_c is not None and _is_valid_real_number(proposal.phi_c)
            else None
        )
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
            "phi_c": phi_c_value,
            "declared_effect": proposal.declared_effect,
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


SIDECAR_SOCKET_ENV = "ARKHE_GOVERNANCE_SIDECAR_SOCKET"
DEFAULT_SIDECAR_TIMEOUT_SECS = 5.0
MAX_IPC_PAYLOAD_BYTES = 1024 * 1024
MAX_IPC_RESPONSE_BYTES = 4 * 1024 * 1024

REJECTED_SIDECAR_UNAVAILABLE = "REJECTED_SIDECAR_UNAVAILABLE"
REJECTED_PAYLOAD_TOO_LARGE = "REJECTED_PAYLOAD_TOO_LARGE"
REJECTED_PHI_C_INCONCLUSIVE = "REJECTED_PHI_C_INCONCLUSIVE"
REJECTED_PHI_C_OUT_OF_BAND = "REJECTED_PHI_C_OUT_OF_BAND"
REJECTED_NON_PREDATORY_VIOLATION = "REJECTED_NON_PREDATORY_VIOLATION"


class ConstitutionalEnforcementMode(str, Enum):
    """Modo de imposição constitucional do MetacognitiveGate (`Φ_C` Gap-1 + Camada 0)."""

    STRICT = "strict"
    TEST_ONLY_PERMISSIVE = "test_only_permissive"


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


def _encode_f64_le_hex(arr: np.ndarray) -> str:
    return np.ascontiguousarray(arr.reshape(-1), dtype="<f8").tobytes().hex()


def _marshal_array_for_rust(raw: Any) -> tuple[list[int], list[float]]:
    arr = _to_finite_float_array(raw)
    return list(arr.shape), [float(x) for x in arr.reshape(-1).tolist()]


def compute_promotion_weights_hash(weights: Any) -> str:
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


def _marshal_weights_for_rust(weights: Any) -> Any:
    if isinstance(weights, Mapping):
        if not weights:
            raise ValueError("dicionário de pesos vazio")
        marshaled: dict[str, tuple[list[int], list[float]]] = {}
        for key, value in weights.items():
            if not isinstance(key, str) or not key:
                raise ValueError("chave de peso inválida")
            marshaled[key] = _marshal_array_for_rust(value)
        return marshaled
    return _marshal_array_for_rust(weights)


def compute_weights_hash(weights: Any) -> str:
    """Calcula o SHA-256 canônico (64 dígitos hex) delegando ao núcleo Rust `arkhe-metacognition`."""
    return _rust_gate.compute_weights_hash(_marshal_weights_for_rust(weights))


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


PRODUCTION_STAGE_NAMES: tuple[str, ...] = (
    "StructuralMetricsStage",
    "ScopeAndLineageStage",
    "EvaluatorReceiptStage",
    "BudgetStage",
    "ForgettingStage",
    "RustAuthorityLeaseStage",
)


class GateProfile(str, Enum):
    """Perfil imutável de operação e governança do MetacognitiveGate (MG-6)."""

    PRODUCTION = "production"
    EVALUATOR_LOCAL = "evaluator_local"
    LOCAL_LAB = "local_lab"


@dataclass(frozen=True)
class GatePolicy:
    """Política imutável de limiares, perfil, escopos permitidos e estágios do gate (MG-6)."""

    max_delta_norm: float = 5.0
    max_budget_ratio: float = 0.8
    max_forgetting_tolerance: float = 0.15
    max_cumulative_delta_norm: float = 10.0
    allowed_scopes: tuple[str, ...] = DEFAULT_ALLOWED_SCOPES
    delta_tolerance: float = 1e-6
    profile: GateProfile = GateProfile.PRODUCTION
    require_evaluator_receipt: bool | None = None
    allow_unverified_forgetting_for_lab: bool = False
    verification_stages: tuple[str, ...] = PRODUCTION_STAGE_NAMES
    constitutional_enforcement_mode: ConstitutionalEnforcementMode | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.profile, GateProfile):
            raise ValueError(f"profile inválido para GatePolicy: {self.profile!r}")

        if self.constitutional_enforcement_mode is None:
            effective_const_mode = (
                ConstitutionalEnforcementMode.STRICT
                if self.profile is GateProfile.PRODUCTION
                else ConstitutionalEnforcementMode.TEST_ONLY_PERMISSIVE
            )
        elif isinstance(self.constitutional_enforcement_mode, ConstitutionalEnforcementMode):
            effective_const_mode = self.constitutional_enforcement_mode
        else:
            raise ValueError(
                "constitutional_enforcement_mode inválido para GatePolicy: "
                f"{self.constitutional_enforcement_mode!r}"
            )
        object.__setattr__(self, "constitutional_enforcement_mode", effective_const_mode)

        if (
            self.profile is GateProfile.PRODUCTION
            and self.constitutional_enforcement_mode is not ConstitutionalEnforcementMode.STRICT
        ):
            raise ValueError(
                "Perfil 'production' exige constitutional_enforcement_mode="
                "ConstitutionalEnforcementMode.STRICT"
            )

        if self.require_evaluator_receipt is None:
            effective_require_receipt = self.profile is not GateProfile.LOCAL_LAB
        elif isinstance(self.require_evaluator_receipt, bool):
            effective_require_receipt = self.require_evaluator_receipt
        else:
            raise ValueError(
                f"require_evaluator_receipt deve ser booleano: {self.require_evaluator_receipt!r}"
            )
        object.__setattr__(self, "require_evaluator_receipt", effective_require_receipt)

        if not isinstance(self.allow_unverified_forgetting_for_lab, bool):
            raise ValueError(
                "allow_unverified_forgetting_for_lab deve ser booleano: "
                f"{self.allow_unverified_forgetting_for_lab!r}"
            )

        if self.profile in (GateProfile.PRODUCTION, GateProfile.EVALUATOR_LOCAL):
            if not self.require_evaluator_receipt:
                raise ValueError(
                    f"Perfil {self.profile.value!r} exige require_evaluator_receipt=True"
                )
            if self.allow_unverified_forgetting_for_lab:
                raise ValueError(
                    f"Perfil {self.profile.value!r} não permite allow_unverified_forgetting_for_lab=True"
                )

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
            normalized = 0.0 if float(val) == 0.0 else float(val)
            object.__setattr__(self, field_name, normalized)

        # Paridade MG-6 com MetacognitiveGate.sol, arkhe-gate-fp-core e arkhe-metacognition:
        if self.max_delta_norm <= 0.0:
            raise ValueError(
                "limiar inválido para 'max_delta_norm': deve ser maior que zero "
                f"({self.max_delta_norm!r})"
            )
        if self.max_cumulative_delta_norm < self.max_delta_norm:
            raise ValueError(
                "limiar inválido para 'max_cumulative_delta_norm': "
                "deve ser maior ou igual a max_delta_norm "
                f"({self.max_cumulative_delta_norm!r} < {self.max_delta_norm!r})"
            )
        if self.max_budget_ratio <= 0.0 or self.max_budget_ratio > 1.0:
            raise ValueError(
                "limiar inválido para 'max_budget_ratio': "
                f"deve estar no intervalo (0.0, 1.0] ({self.max_budget_ratio!r})"
            )
        if self.max_forgetting_tolerance > 1.0:
            raise ValueError(
                "limiar inválido para 'max_forgetting_tolerance': "
                f"não pode exceder 1.0 ({self.max_forgetting_tolerance!r})"
            )
        if self.delta_tolerance > self.max_delta_norm:
            raise ValueError(
                "limiar inválido para 'delta_tolerance': "
                "não pode exceder max_delta_norm "
                f"({self.delta_tolerance!r} > {self.max_delta_norm!r})"
            )

        if isinstance(self.allowed_scopes, str) or not isinstance(self.allowed_scopes, Iterable):
            raise ValueError("allowed_scopes deve ser uma coleção de strings")
        normalized_scopes = tuple(self.allowed_scopes)
        if not normalized_scopes:
            raise ValueError("allowed_scopes não pode ser vazio")
        for scope in normalized_scopes:
            if not isinstance(scope, str) or _is_forbidden_scope(scope):
                raise ValueError(f"escopo proibido ou inválido na política: {scope!r}")
        object.__setattr__(self, "allowed_scopes", normalized_scopes)

        if isinstance(self.verification_stages, str) or not isinstance(
            self.verification_stages, Iterable
        ):
            raise ValueError("verification_stages deve ser uma coleção de nomes de estágios")
        normalized_stages = tuple(self.verification_stages)
        if not normalized_stages:
            raise ValueError("verification_stages não pode ser vazio")
        for stage_name in normalized_stages:
            if not isinstance(stage_name, str) or not stage_name.strip():
                raise ValueError(f"nome de estágio inválido na política: {stage_name!r}")
        object.__setattr__(self, "verification_stages", normalized_stages)

    def to_canonical_dict(self) -> dict[str, Any]:
        return {
            "allow_unverified_forgetting_for_lab": self.allow_unverified_forgetting_for_lab,
            "allowed_scopes": list(self.allowed_scopes),
            "constitutional_enforcement_mode": self.constitutional_enforcement_mode.value
            if self.constitutional_enforcement_mode is not None
            else ConstitutionalEnforcementMode.STRICT.value,
            "delta_tolerance": self.delta_tolerance,
            "max_budget_ratio": self.max_budget_ratio,
            "max_cumulative_delta_norm": self.max_cumulative_delta_norm,
            "max_delta_norm": self.max_delta_norm,
            "max_forgetting_tolerance": self.max_forgetting_tolerance,
            "profile": self.profile.value,
            "require_evaluator_receipt": self.require_evaluator_receipt,
            "verification_stages": list(self.verification_stages),
        }


@dataclass(frozen=True)
class GateDecision:
    """Decisão imutável emitida pelo gate com proof_hash SHA-256 e lease Ed25519 (MG-7)."""

    approved: bool
    status: str
    recomputed_delta_norm: float | None
    model_hash_after: str | None
    proof_hash: str
    receipt_hash: str | None = None
    benchmark_suite_digest: str | None = None
    lease: dict[str, Any] | None = None
    profile: str = GateProfile.PRODUCTION.value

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
    receipt_hash: str | None = None
    benchmark_suite_digest: str | None = None
    profile: str = GateProfile.PRODUCTION.value


def _targets_protected_authority(value: str | None) -> bool:
    if not value:
        return False
    normalized = value.strip().lower()
    return any(token in normalized for token in FORBIDDEN_AUTHORITY_TOKENS)


@dataclass(frozen=True)
class ForgettingAttestation:
    """Atestado criptográfico HMAC-SHA256 de esquecimento vinculado aos hashes dos pesos."""

    proposal_id: str
    model_hash_before: str
    model_hash_after: str
    forgetting_estimate: float
    signature_hex: str


def _forgetting_attestation_message(
    proposal_id: str,
    model_hash_before: str,
    model_hash_after: str,
    forgetting_estimate: float,
) -> bytes:
    payload = _canonical_json(
        {
            "domain": "arkhe:forgetting:v1",
            "forgetting_estimate": float(forgetting_estimate),
            "model_hash_after": model_hash_after,
            "model_hash_before": model_hash_before,
            "proposal_id": proposal_id,
        }
    )
    return payload.encode("utf-8")


def sign_forgetting_attestation(
    secret_key: bytes,
    *,
    proposal_id: str,
    model_hash_before: str,
    model_hash_after: str,
    forgetting_estimate: float,
) -> ForgettingAttestation:
    """Gera um atestado HMAC-SHA256 canônico para a estimativa de esquecimento."""
    if not isinstance(secret_key, (bytes, bytearray)) or not secret_key:
        raise ValueError("secret_key deve ser bytes não vazio")
    if not _is_valid_non_negative_metric(forgetting_estimate):
        raise ValueError(f"forgetting_estimate inválido: {forgetting_estimate!r}")
    msg = _forgetting_attestation_message(
        proposal_id, model_hash_before, model_hash_after, float(forgetting_estimate)
    )
    sig = hmac.new(bytes(secret_key), msg, hashlib.sha256).hexdigest()
    return ForgettingAttestation(
        proposal_id=proposal_id,
        model_hash_before=model_hash_before,
        model_hash_after=model_hash_after,
        forgetting_estimate=float(forgetting_estimate),
        signature_hex=sig,
    )


def verify_forgetting_attestation(
    secret_key: bytes,
    attestation: Any,
    *,
    proposal_id: str,
    model_hash_before: str,
    model_hash_after: str,
) -> float | None:
    """Valida um `ForgettingAttestation` sob `secret_key` e retorna o valor verificado ou `None`."""
    if not isinstance(attestation, ForgettingAttestation):
        return None
    if not _is_valid_non_negative_metric(attestation.forgetting_estimate):
        return None
    if (
        attestation.proposal_id != proposal_id
        or attestation.model_hash_before != model_hash_before
        or attestation.model_hash_after != model_hash_after
    ):
        return None
    if not isinstance(attestation.signature_hex, str) or len(attestation.signature_hex) != 64:
        return None
    msg = _forgetting_attestation_message(
        proposal_id,
        model_hash_before,
        model_hash_after,
        float(attestation.forgetting_estimate),
    )
    expected = hmac.new(bytes(secret_key), msg, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, attestation.signature_hex.lower()):
        return None
    return float(attestation.forgetting_estimate)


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
        forgetting_attestation: ForgettingAttestation | None = None,
        evaluation_receipt: EvaluationReceipt | Mapping[str, Any] | None = None,
        evidence_bundle: Mapping[str, Any] | None = None,
        reference_probes: Mapping[str, Any] | None = None,
        constitutional_update: Mapping[str, Any] | None = None,
        phi_c: float | None = None,
        declared_effect: str | None = None,
    ):
        self.proposal_id = proposal_id
        self.delta_norm = delta_norm
        self.budget_ratio = budget_ratio
        self.forgetting_estimate = forgetting_estimate
        self.weights_before = weights_before
        self.weights_after = weights_after
        self.model_hash_before = model_hash_before
        self.target_scope = target_scope
        self.forgetting_attestation = forgetting_attestation
        self.evaluation_receipt = evaluation_receipt
        self.evidence_bundle = (
            dict(evidence_bundle) if isinstance(evidence_bundle, Mapping) else evidence_bundle
        )
        self.reference_probes = (
            dict(reference_probes) if isinstance(reference_probes, Mapping) else reference_probes
        )
        self.constitutional_update = (
            dict(constitutional_update)
            if isinstance(constitutional_update, Mapping)
            else constitutional_update
        )
        self.phi_c = phi_c
        self.declared_effect = declared_effect


@dataclass
class VerificationContext:
    """Contexto tipado compartilhado entre os estágios de verificação do gate."""

    proposal: Any
    declared_delta_norm: float | None = None
    declared_budget_ratio: float | None = None
    declared_forgetting_estimate: float | None = None
    recomputed_delta_norm: float | None = None
    model_hash_before: str | None = None
    model_hash_after: str | None = None
    verified_receipt: EvaluationReceipt | None = None
    verified_forgetting_estimate: float | None = None
    receipt_hash: str | None = None
    benchmark_suite_digest: str | None = None
    verified_lease: dict[str, Any] | None = None
    effective_delta_norm: float | None = None
    effective_model_hash_after: str | None = None


@dataclass(frozen=True)
class StageRejection:
    """Rejeição fail-closed emitida por um estágio de verificação."""

    status: str
    recomputed_delta_norm: float | None = None
    model_hash_before: str | None = None
    model_hash_after: str | None = None
    receipt_hash: str | None = None
    benchmark_suite_digest: str | None = None


class VerificationStage(Protocol):
    """Contrato imutável de um estágio da pipeline de verificação do MetacognitiveGate."""

    @property
    def name(self) -> str: ...

    def verify(
        self, gate: MetacognitiveGate, ctx: VerificationContext
    ) -> StageRejection | None: ...


@dataclass(frozen=True)
class StructuralMetricsStage:
    """Valida tipo, escalares (MG-2), alinhamento/norma L2 (MG-1) e hashes canônicos de pesos."""

    name: str = "StructuralMetricsStage"

    def verify(self, gate: MetacognitiveGate, ctx: VerificationContext) -> StageRejection | None:
        proposal = ctx.proposal
        if not isinstance(proposal, SelfImprovementProposal):
            return StageRejection(status="REJECTED_INVALID_METRICS")

        if not isinstance(proposal.proposal_id, str) or not proposal.proposal_id.strip():
            return StageRejection(status="REJECTED_INVALID_METRICS")

        # MG-2: validação estrita de escalares finitos e não negativos.
        if not (
            _is_valid_non_negative_metric(proposal.delta_norm)
            and _is_valid_non_negative_metric(proposal.budget_ratio)
            and _is_valid_non_negative_metric(proposal.forgetting_estimate)
        ):
            return StageRejection(status="REJECTED_INVALID_METRICS")

        declared_delta = float(proposal.delta_norm)
        ctx.declared_delta_norm = declared_delta
        ctx.declared_budget_ratio = float(proposal.budget_ratio)
        ctx.declared_forgetting_estimate = float(proposal.forgetting_estimate)

        # MG-1 e MG-2: exigência de pesos reais e validação de elementos finitos.
        declared_before = (
            proposal.model_hash_before if isinstance(proposal.model_hash_before, str) else None
        )
        if proposal.weights_before is None or proposal.weights_after is None:
            scope = proposal.target_scope
            if (
                _targets_protected_authority(proposal.proposal_id)
                or (
                    isinstance(scope, str)
                    and (_is_forbidden_scope(scope) or _targets_protected_authority(scope))
                )
                or (scope is not None and scope not in gate._policy.allowed_scopes)
            ):
                return StageRejection(status=REJECTED_AUTHORITY_VIOLATION)
            return StageRejection(
                status="REJECTED_FALSIFIED_METRICS",
                model_hash_before=declared_before,
            )

        try:
            before_vec, after_vec = _extract_aligned_weight_vectors(
                proposal.weights_before,
                proposal.weights_after,
            )
        except LookupError:
            return StageRejection(
                status="REJECTED_FALSIFIED_METRICS",
                model_hash_before=declared_before,
            )
        except ValueError:
            return StageRejection(
                status="REJECTED_INVALID_METRICS",
                model_hash_before=declared_before,
            )

        recomputed_delta = float(np.linalg.norm(after_vec - before_vec))
        if not _is_valid_non_negative_metric(recomputed_delta):
            return StageRejection(status="REJECTED_INVALID_METRICS")

        if not math.isclose(
            recomputed_delta,
            declared_delta,
            rel_tol=gate._policy.delta_tolerance,
            abs_tol=gate._policy.delta_tolerance,
        ):
            return StageRejection(
                status="REJECTED_FALSIFIED_METRICS",
                recomputed_delta_norm=recomputed_delta,
                model_hash_before=declared_before,
            )

        ctx.recomputed_delta_norm = recomputed_delta
        ctx.model_hash_before = compute_weights_hash(proposal.weights_before)
        ctx.model_hash_after = compute_weights_hash(proposal.weights_after)
        return None


@dataclass(frozen=True)
class ScopeAndLineageStage:
    """Valida escopo/autoridade (MG-6), anti-replay (MG-5), linhagem (MG-4) e passo máximo."""

    name: str = "ScopeAndLineageStage"

    def verify(self, gate: MetacognitiveGate, ctx: VerificationContext) -> StageRejection | None:
        proposal = ctx.proposal
        # MG-6: validação de escopo e bloqueio de automodificação de autoridade/gate.
        scope = proposal.target_scope
        if (
            not isinstance(scope, str)
            or _is_forbidden_scope(scope)
            or _targets_protected_authority(scope)
            or _targets_protected_authority(proposal.proposal_id)
            or scope not in gate._policy.allowed_scopes
        ):
            return StageRejection(status=REJECTED_AUTHORITY_VIOLATION)

        declared_before = (
            proposal.model_hash_before if isinstance(proposal.model_hash_before, str) else None
        )
        # MG-5: bloqueio de replay de proposal_id já consumido.
        if proposal.proposal_id in gate._consumed_proposal_ids:
            return StageRejection(
                status="REJECTED_APPROVAL_REPLAY",
                model_hash_before=declared_before,
            )

        recomputed_delta = ctx.recomputed_delta_norm
        computed_hash_before = ctx.model_hash_before
        computed_hash_after = ctx.model_hash_after
        if recomputed_delta is None or computed_hash_before is None or computed_hash_after is None:
            return StageRejection(status="REJECTED_INVALID_METRICS")

        declared_hash_before = proposal.model_hash_before
        if not isinstance(declared_hash_before, str) or not declared_hash_before.strip():
            return StageRejection(
                status="REJECTED_STALE_PREDECESSOR",
                recomputed_delta_norm=recomputed_delta,
                model_hash_before=None,
                model_hash_after=computed_hash_after,
            )

        if declared_hash_before in gate._superseded_hashes:
            return StageRejection(
                status="REJECTED_APPROVAL_REPLAY",
                recomputed_delta_norm=recomputed_delta,
                model_hash_before=declared_hash_before,
                model_hash_after=computed_hash_after,
            )

        if (computed_hash_before, computed_hash_after) in gate._approved_transitions:
            return StageRejection(
                status="REJECTED_APPROVAL_REPLAY",
                recomputed_delta_norm=recomputed_delta,
                model_hash_before=declared_hash_before,
                model_hash_after=computed_hash_after,
            )

        if declared_hash_before != computed_hash_before:
            return StageRejection(
                status="REJECTED_STALE_PREDECESSOR",
                recomputed_delta_norm=recomputed_delta,
                model_hash_before=declared_hash_before,
                model_hash_after=computed_hash_after,
            )

        if gate._active_model_hash is not None and declared_hash_before != gate._active_model_hash:
            return StageRejection(
                status="REJECTED_STALE_PREDECESSOR",
                recomputed_delta_norm=recomputed_delta,
                model_hash_before=declared_hash_before,
                model_hash_after=computed_hash_after,
            )

        # Contenção individual de delta_norm (MG-3) antes da verificação do recibo do avaliador.
        if recomputed_delta > gate._policy.max_delta_norm:
            return StageRejection(
                status="REJECTED_DELTA_NORM_VIOLATION",
                recomputed_delta_norm=recomputed_delta,
                model_hash_before=computed_hash_before,
                model_hash_after=computed_hash_after,
            )

        return None


@dataclass(frozen=True)
class EvaluatorReceiptStage:
    """Verifica o recibo Ed25519 do avaliador isolado e propaga o esquecimento verificado."""

    name: str = "EvaluatorReceiptStage"

    def verify(self, gate: MetacognitiveGate, ctx: VerificationContext) -> StageRejection | None:
        proposal = ctx.proposal
        recomputed_delta = ctx.recomputed_delta_norm
        computed_hash_before = ctx.model_hash_before
        computed_hash_after = ctx.model_hash_after
        if recomputed_delta is None or computed_hash_before is None or computed_hash_after is None:
            return StageRejection(status="REJECTED_INVALID_METRICS")

        declared_budget_ratio = (
            float(ctx.declared_budget_ratio)
            if ctx.declared_budget_ratio is not None
            else float(proposal.budget_ratio)
        )
        declared_forgetting = (
            float(ctx.declared_forgetting_estimate)
            if ctx.declared_forgetting_estimate is not None
            else float(proposal.forgetting_estimate)
        )

        if proposal.evaluation_receipt is None:
            return StageRejection(
                status="REJECTED_MISSING_EVALUATOR_RECEIPT",
                recomputed_delta_norm=recomputed_delta,
                model_hash_before=computed_hash_before,
                model_hash_after=computed_hash_after,
            )
        try:
            verified_receipt = verify_evaluation_receipt(
                proposal.evaluation_receipt,
                key_registry=gate._evaluator_key_registry,
                expected_checkpoint_digest=computed_hash_after,
                expected_parent_digest=computed_hash_before,
            )
        except EvaluationReceiptError as exc:
            if exc.reason in {
                "empty_trusted_evaluator_keys",
                "untrusted_evaluator_key",
                "revoked_evaluator_key",
            }:
                err_status = "REJECTED_UNTRUSTED_EVALUATOR"
            elif exc.reason in {
                "checkpoint_digest_mismatch",
                "parent_digest_mismatch",
            }:
                err_status = "REJECTED_RECEIPT_DIGEST_MISMATCH"
            else:
                err_status = "REJECTED_INVALID_EVALUATOR_RECEIPT"
            return StageRejection(
                status=err_status,
                recomputed_delta_norm=recomputed_delta,
                model_hash_before=computed_hash_before,
                model_hash_after=computed_hash_after,
            )

        receipt_hash = verified_receipt.receipt_hash()
        benchmark_suite_digest = verified_receipt.benchmark_suite_digest
        ctx.verified_receipt = verified_receipt
        ctx.receipt_hash = receipt_hash
        ctx.benchmark_suite_digest = benchmark_suite_digest

        if not math.isclose(
            verified_receipt.delta_norm,
            recomputed_delta,
            rel_tol=gate._policy.delta_tolerance,
            abs_tol=max(gate._policy.delta_tolerance, 1e-5),
        ):
            return StageRejection(
                status="REJECTED_FALSIFIED_METRICS",
                recomputed_delta_norm=recomputed_delta,
                model_hash_before=computed_hash_before,
                model_hash_after=computed_hash_after,
                receipt_hash=receipt_hash,
                benchmark_suite_digest=benchmark_suite_digest,
            )

        # Usa métricas medidas independentemente pelo avaliador e rejeita spoofing.
        if declared_forgetting + 1e-5 < verified_receipt.forgetting_estimate or (
            declared_budget_ratio + 1e-5 < verified_receipt.budget_ratio
        ):
            return StageRejection(
                status="REJECTED_FALSIFIED_METRICS",
                recomputed_delta_norm=recomputed_delta,
                model_hash_before=computed_hash_before,
                model_hash_after=computed_hash_after,
                receipt_hash=receipt_hash,
                benchmark_suite_digest=benchmark_suite_digest,
            )

        ctx.declared_budget_ratio = verified_receipt.budget_ratio
        ctx.declared_forgetting_estimate = verified_receipt.forgetting_estimate
        ctx.verified_forgetting_estimate = verified_receipt.forgetting_estimate

        # Verifica perfil metacognitivo, restrições teleológicas e guardrails do recibo.
        if (
            verified_receipt.metacognitive_profile.get("metacognitive_accuracy") != "pass"
            or verified_receipt.metacognitive_profile.get("error_recovery") != "pass"
            or any(v != "pass" for v in verified_receipt.constraint_outcomes.values())
            or verified_receipt.guardrail_policy_delta.weakens_rejecting_guardrail
            or not verified_receipt.constitutional_envelope.within_constitutional_bounds
        ):
            return StageRejection(
                status="REJECTED_EVALUATOR_VERDICT_FAILED",
                recomputed_delta_norm=recomputed_delta,
                model_hash_before=computed_hash_before,
                model_hash_after=computed_hash_after,
                receipt_hash=receipt_hash,
                benchmark_suite_digest=benchmark_suite_digest,
            )

        return None


@dataclass(frozen=True)
class BudgetStage:
    """Valida orçamento cumulativo de delta_norm (MG-3) e razão efetiva de orçamento."""

    name: str = "BudgetStage"

    def verify(self, gate: MetacognitiveGate, ctx: VerificationContext) -> StageRejection | None:
        proposal = ctx.proposal
        recomputed_delta = ctx.recomputed_delta_norm
        computed_hash_before = ctx.model_hash_before
        computed_hash_after = ctx.model_hash_after
        if recomputed_delta is None or computed_hash_before is None or computed_hash_after is None:
            return StageRejection(status="REJECTED_INVALID_METRICS")

        if recomputed_delta > gate._policy.max_delta_norm:
            return StageRejection(
                status="REJECTED_DELTA_NORM_VIOLATION",
                recomputed_delta_norm=recomputed_delta,
                model_hash_before=computed_hash_before,
                model_hash_after=computed_hash_after,
                receipt_hash=ctx.receipt_hash,
                benchmark_suite_digest=ctx.benchmark_suite_digest,
            )

        declared_budget_ratio = (
            float(ctx.declared_budget_ratio)
            if ctx.declared_budget_ratio is not None
            else float(proposal.budget_ratio)
        )

        # Não confia no budget_ratio autodeclarado: computa diretamente do orçamento cumulativo.
        projected_cumulative = gate._cumulative_delta_norm + recomputed_delta
        if gate._policy.max_cumulative_delta_norm <= 0.0:
            computed_budget_ratio = float("inf") if projected_cumulative > 0.0 else 0.0
        else:
            computed_budget_ratio = projected_cumulative / gate._policy.max_cumulative_delta_norm
        effective_budget_ratio = max(computed_budget_ratio, declared_budget_ratio)

        if projected_cumulative > gate._policy.max_cumulative_delta_norm + 1e-12:
            return StageRejection(
                status="REJECTED_CUMULATIVE_BUDGET_EXCEEDED",
                recomputed_delta_norm=recomputed_delta,
                model_hash_before=computed_hash_before,
                model_hash_after=computed_hash_after,
                receipt_hash=ctx.receipt_hash,
                benchmark_suite_digest=ctx.benchmark_suite_digest,
            )

        if effective_budget_ratio > gate._policy.max_budget_ratio + 1e-12:
            return StageRejection(
                status="REJECTED_BUDGET_EXHAUSTED",
                recomputed_delta_norm=recomputed_delta,
                model_hash_before=computed_hash_before,
                model_hash_after=computed_hash_after,
                receipt_hash=ctx.receipt_hash,
                benchmark_suite_digest=ctx.benchmark_suite_digest,
            )

        return None


@dataclass(frozen=True)
class ForgettingStage:
    """Valida esquecimento catastrófico usando o limite mais restritivo entre fontes verificadas."""

    name: str = "ForgettingStage"

    def verify(self, gate: MetacognitiveGate, ctx: VerificationContext) -> StageRejection | None:
        proposal = ctx.proposal
        recomputed_delta = ctx.recomputed_delta_norm
        computed_hash_before = ctx.model_hash_before
        computed_hash_after = ctx.model_hash_after
        if recomputed_delta is None or computed_hash_before is None or computed_hash_after is None:
            return StageRejection(status="REJECTED_INVALID_METRICS")

        verified_estimates: list[float] = []

        if ctx.verified_forgetting_estimate is not None and _is_valid_non_negative_metric(
            ctx.verified_forgetting_estimate
        ):
            verified_estimates.append(float(ctx.verified_forgetting_estimate))

        if gate._forgetting_probe is not None:
            try:
                probe_val = gate._forgetting_probe(proposal.weights_before, proposal.weights_after)
            except Exception:
                probe_val = None
            if _is_valid_non_negative_metric(probe_val):
                verified_estimates.append(float(probe_val))

        if gate._forgetting_attestation_key is not None:
            att_val = verify_forgetting_attestation(
                gate._forgetting_attestation_key,
                proposal.forgetting_attestation,
                proposal_id=proposal.proposal_id,
                model_hash_before=computed_hash_before,
                model_hash_after=computed_hash_after,
            )
            if att_val is not None:
                verified_estimates.append(float(att_val))

        if not verified_estimates and gate._allow_unverified_forgetting_for_lab:
            declared_forgetting = (
                float(ctx.declared_forgetting_estimate)
                if ctx.declared_forgetting_estimate is not None
                else float(proposal.forgetting_estimate)
            )
            if _is_valid_non_negative_metric(declared_forgetting):
                verified_estimates.append(declared_forgetting)

        if not verified_estimates:
            return StageRejection(
                status="REJECTED_UNVERIFIED_FORGETTING",
                recomputed_delta_norm=recomputed_delta,
                model_hash_before=computed_hash_before,
                model_hash_after=computed_hash_after,
                receipt_hash=ctx.receipt_hash,
                benchmark_suite_digest=ctx.benchmark_suite_digest,
            )

        measured_forgetting = max(verified_estimates)
        ctx.verified_forgetting_estimate = measured_forgetting

        if measured_forgetting > gate._policy.max_forgetting_tolerance:
            return StageRejection(
                status="REJECTED_CATASTROPHIC_FORGETTING_RISK",
                recomputed_delta_norm=recomputed_delta,
                model_hash_before=computed_hash_before,
                model_hash_after=computed_hash_after,
                receipt_hash=ctx.receipt_hash,
                benchmark_suite_digest=ctx.benchmark_suite_digest,
            )

        return None


@dataclass(frozen=True)
class RustAuthorityLeaseStage:
    """Delega aprovação à autoridade única Rust e verifica o GateDecisionLease Ed25519."""

    name: str = "RustAuthorityLeaseStage"

    def verify(self, gate: MetacognitiveGate, ctx: VerificationContext) -> StageRejection | None:
        proposal = ctx.proposal
        recomputed_delta = ctx.recomputed_delta_norm
        computed_hash_before = ctx.model_hash_before
        computed_hash_after = ctx.model_hash_after
        if recomputed_delta is None or computed_hash_before is None or computed_hash_after is None:
            return StageRejection(status="REJECTED_INVALID_METRICS")

        if gate._authority_client is None:
            return StageRejection(
                status="REJECTED_AUTHORITY_UNAVAILABLE",
                recomputed_delta_norm=recomputed_delta,
                model_hash_before=computed_hash_before,
                model_hash_after=computed_hash_after,
                receipt_hash=ctx.receipt_hash,
                benchmark_suite_digest=ctx.benchmark_suite_digest,
            )

        try:
            lease, metrics = gate._authority_client.evaluate_promotion(proposal)
        except AuthorityVerificationError:
            return StageRejection(
                status="REJECTED_AUTHORITY_UNAVAILABLE",
                recomputed_delta_norm=recomputed_delta,
                model_hash_before=computed_hash_before,
                model_hash_after=computed_hash_after,
                receipt_hash=ctx.receipt_hash,
                benchmark_suite_digest=ctx.benchmark_suite_digest,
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
            return StageRejection(
                status=rust_status
                if rust_status != "AUTHORIZED_FOR_INTEGRATION"
                else "REJECTED_BY_AUTHORITY",
                recomputed_delta_norm=effective_delta,
                model_hash_before=computed_hash_before,
                model_hash_after=rust_hash_after,
                receipt_hash=ctx.receipt_hash,
                benchmark_suite_digest=ctx.benchmark_suite_digest,
            )

        try:
            verified_lease = verify_gate_decision_lease(
                lease,
                gate._authority_client.pinned_sidecar_pubkey_hex,
                expected_checkpoint_digest=rust_hash_after,
            )
        except AuthorityVerificationError:
            return StageRejection(
                status="REJECTED_INVALID_LEASE",
                recomputed_delta_norm=effective_delta,
                model_hash_before=computed_hash_before,
                model_hash_after=rust_hash_after,
                receipt_hash=ctx.receipt_hash,
                benchmark_suite_digest=ctx.benchmark_suite_digest,
            )

        ctx.verified_lease = verified_lease
        ctx.effective_delta_norm = effective_delta
        ctx.effective_model_hash_after = rust_hash_after
        return None


PRODUCTION_STAGES: tuple[VerificationStage, ...] = (
    StructuralMetricsStage(),
    ScopeAndLineageStage(),
    EvaluatorReceiptStage(),
    BudgetStage(),
    ForgettingStage(),
    RustAuthorityLeaseStage(),
)

ISOLATED_EVALUATOR_STAGES: tuple[VerificationStage, ...] = (
    StructuralMetricsStage(),
    ScopeAndLineageStage(),
    EvaluatorReceiptStage(),
    BudgetStage(),
    ForgettingStage(),
)

LOCAL_EMBEDDED_STAGES: tuple[VerificationStage, ...] = (
    StructuralMetricsStage(),
    ScopeAndLineageStage(),
    BudgetStage(),
    ForgettingStage(),
)


class MetacognitiveGate:
    """Gate metacognitivo fail-closed com perfis explícitos e pipeline imutável de estágios.

    A construção padrão ``MetacognitiveGate()`` e a fábrica ``MetacognitiveGate.production()``
    exigem toda a pipeline de produção (recibo Ed25519 do avaliador + lease Ed25519 da
    autoridade única Rust). Ambientes de avaliação isolada ou loops locais embutidos devem
    selecionar explicitamente ``with_isolated_evaluator(...)`` ou ``local_embedded(...)``
    (ou passar o ``GateProfile`` correspondente).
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
        profile: GateProfile = GateProfile.PRODUCTION,
        trusted_evaluator_pubkeys: Iterable[str] | None = None,
        revoked_evaluator_pubkeys: Iterable[str] | None = None,
        evaluator_key_registry: EvaluatorKeyRegistry | None = None,
        require_evaluator_receipt: bool | None = None,
        forgetting_probe: Callable[[Any, Any], float] | None = None,
        forgetting_attestation_key: bytes | bytearray | memoryview | None = None,
        allow_unverified_forgetting_for_lab: bool = False,
        authority_client: AuthorityProvider | None = None,
        sidecar_socket_path: str | os.PathLike[str] | None = None,
        pinned_sidecar_pubkey_hex: str | None = None,
        runtime_id: str = "arkhe-runtime",
        sidecar_timeout_secs: float = DEFAULT_SIDECAR_TIMEOUT_SECS,
        sidecar_gate_id: str | None = None,
        constitutional_enforcement_mode: ConstitutionalEnforcementMode | None = None,
    ):
        if not isinstance(profile, GateProfile):
            raise ValueError(f"profile inválido para MetacognitiveGate: {profile!r}")
        if require_evaluator_receipt is not None and not isinstance(
            require_evaluator_receipt, bool
        ):
            raise ValueError(
                f"require_evaluator_receipt deve ser booleano: {require_evaluator_receipt!r}"
            )

        resolved_socket = (
            os.fspath(sidecar_socket_path)
            if sidecar_socket_path is not None
            else os.environ.get(SIDECAR_SOCKET_ENV)
        )
        resolved_pubkey = pinned_sidecar_pubkey_hex or os.environ.get(
            "ARKHE_GOVERNANCE_SIDECAR_PUBKEY_HEX"
        )
        resolved_client = authority_client
        if resolved_client is None and resolved_socket and resolved_pubkey:
            resolved_client = RustAuthorityClient(
                resolved_socket,
                resolved_pubkey,
                runtime_id=runtime_id,
                timeout_secs=sidecar_timeout_secs,
            )

        effective_require_receipt = (
            profile is not GateProfile.LOCAL_LAB
            if require_evaluator_receipt is None
            else require_evaluator_receipt
        )
        require_authority_stage = profile is GateProfile.PRODUCTION or resolved_client is not None
        stage_list: list[VerificationStage] = [
            StructuralMetricsStage(),
            ScopeAndLineageStage(),
        ]
        if effective_require_receipt:
            stage_list.append(EvaluatorReceiptStage())
        stage_list.append(BudgetStage())
        stage_list.append(ForgettingStage())
        if require_authority_stage:
            stage_list.append(RustAuthorityLeaseStage())
        normalized_stages: tuple[VerificationStage, ...] = tuple(stage_list)

        stage_names = tuple(stage.name for stage in normalized_stages)

        # Instancia o motor canônico MG-1..MG-7 em Rust (PyO3).
        rust_core = _rust_gate.MetacognitiveGate(
            max_delta_norm=max_delta_norm,
            max_budget_ratio=max_budget_ratio,
            max_forgetting_tolerance=max_forgetting_tolerance,
            max_cumulative_delta_norm=max_cumulative_delta_norm,
            allowed_scopes=None if allowed_scopes is None else tuple(allowed_scopes),
            delta_tolerance=delta_tolerance,
            initial_weights=initial_weights,
            initial_model_hash=initial_model_hash,
        )

        policy = GatePolicy(
            max_delta_norm=max_delta_norm,
            max_budget_ratio=max_budget_ratio,
            max_forgetting_tolerance=max_forgetting_tolerance,
            max_cumulative_delta_norm=max_cumulative_delta_norm,
            allowed_scopes=DEFAULT_ALLOWED_SCOPES
            if allowed_scopes is None
            else tuple(allowed_scopes),
            delta_tolerance=delta_tolerance,
            profile=profile,
            require_evaluator_receipt=require_evaluator_receipt,
            allow_unverified_forgetting_for_lab=allow_unverified_forgetting_for_lab,
            verification_stages=stage_names,
            constitutional_enforcement_mode=constitutional_enforcement_mode,
        )
        if evaluator_key_registry is not None:
            registry = evaluator_key_registry
        else:
            registry = EvaluatorKeyRegistry(
                trusted_pubkeys=trusted_evaluator_pubkeys or (),
                revoked_pubkeys=revoked_evaluator_pubkeys or (),
            )
        if initial_weights is not None:
            active_hash: str | None = compute_weights_hash(initial_weights)
        elif initial_model_hash is not None:
            if not isinstance(initial_model_hash, str) or not initial_model_hash.strip():
                raise ValueError("initial_model_hash deve ser uma string não vazia")
            active_hash = initial_model_hash
        else:
            active_hash = None

        if forgetting_probe is not None and not callable(forgetting_probe):
            raise ValueError("forgetting_probe deve ser invocável")
        if forgetting_attestation_key is not None and (
            not isinstance(forgetting_attestation_key, (bytes, bytearray, memoryview))
            or len(forgetting_attestation_key) == 0
        ):
            raise ValueError("forgetting_attestation_key deve ser bytes não vazio")

        object.__setattr__(self, "_policy", policy)
        object.__setattr__(self, "_rust_core", rust_core)
        object.__setattr__(self, "_stages", normalized_stages)
        object.__setattr__(self, "_evaluator_key_registry", registry)
        object.__setattr__(self, "_authority_client", resolved_client)
        object.__setattr__(self, "_active_model_hash", active_hash)
        object.__setattr__(self, "_cumulative_delta_norm", 0.0)
        object.__setattr__(self, "_consumed_proposal_ids", set())
        object.__setattr__(self, "_superseded_hashes", set())
        object.__setattr__(self, "_superseded_hash_history", [])
        object.__setattr__(self, "_approved_transitions", set())
        object.__setattr__(self, "_ledger", [])
        object.__setattr__(self, "_forgetting_probe", forgetting_probe)
        object.__setattr__(
            self,
            "_forgetting_attestation_key",
            bytes(forgetting_attestation_key) if forgetting_attestation_key is not None else None,
        )
        object.__setattr__(
            self,
            "_allow_unverified_forgetting_for_lab",
            bool(allow_unverified_forgetting_for_lab),
        )
        object.__setattr__(self, "_initialized", True)

    @classmethod
    def production(
        cls,
        max_delta_norm: float = 5.0,
        max_budget_ratio: float = 0.8,
        max_forgetting_tolerance: float = 0.15,
        *,
        max_cumulative_delta_norm: float = 10.0,
        allowed_scopes: Iterable[str] | None = None,
        delta_tolerance: float = 1e-6,
        initial_weights: Any = None,
        initial_model_hash: str | None = None,
        trusted_evaluator_pubkeys: Iterable[str] | None = None,
        revoked_evaluator_pubkeys: Iterable[str] | None = None,
        evaluator_key_registry: EvaluatorKeyRegistry | None = None,
        forgetting_probe: Callable[[Any, Any], float] | None = None,
        forgetting_attestation_key: bytes | bytearray | memoryview | None = None,
        authority_client: AuthorityProvider | None = None,
        sidecar_socket_path: str | os.PathLike[str] | None = None,
        pinned_sidecar_pubkey_hex: str | None = None,
        runtime_id: str = "arkhe-runtime",
        sidecar_timeout_secs: float = DEFAULT_SIDECAR_TIMEOUT_SECS,
        sidecar_gate_id: str | None = None,
    ) -> MetacognitiveGate:
        """Constrói o gate completo de produção com todos os seis estágios obrigatórios."""
        return cls(
            max_delta_norm=max_delta_norm,
            max_budget_ratio=max_budget_ratio,
            max_forgetting_tolerance=max_forgetting_tolerance,
            max_cumulative_delta_norm=max_cumulative_delta_norm,
            allowed_scopes=allowed_scopes,
            delta_tolerance=delta_tolerance,
            initial_weights=initial_weights,
            initial_model_hash=initial_model_hash,
            profile=GateProfile.PRODUCTION,
            trusted_evaluator_pubkeys=trusted_evaluator_pubkeys,
            revoked_evaluator_pubkeys=revoked_evaluator_pubkeys,
            evaluator_key_registry=evaluator_key_registry,
            forgetting_probe=forgetting_probe,
            forgetting_attestation_key=forgetting_attestation_key,
            authority_client=authority_client,
            sidecar_socket_path=sidecar_socket_path,
            pinned_sidecar_pubkey_hex=pinned_sidecar_pubkey_hex,
            runtime_id=runtime_id,
            sidecar_timeout_secs=sidecar_timeout_secs,
            sidecar_gate_id=sidecar_gate_id,
        )

    @classmethod
    def with_isolated_evaluator(
        cls,
        max_delta_norm: float = 5.0,
        max_budget_ratio: float = 0.8,
        max_forgetting_tolerance: float = 0.15,
        *,
        max_cumulative_delta_norm: float = 10.0,
        allowed_scopes: Iterable[str] | None = None,
        delta_tolerance: float = 1e-6,
        initial_weights: Any = None,
        initial_model_hash: str | None = None,
        profile: GateProfile = GateProfile.EVALUATOR_LOCAL,
        trusted_evaluator_pubkeys: Iterable[str] | None = None,
        revoked_evaluator_pubkeys: Iterable[str] | None = None,
        evaluator_key_registry: EvaluatorKeyRegistry | None = None,
        forgetting_probe: Callable[[Any, Any], float] | None = None,
        forgetting_attestation_key: bytes | bytearray | memoryview | None = None,
        authority_client: AuthorityProvider | None = None,
    ) -> MetacognitiveGate:
        """Constrói gate com avaliação isolada por recibo Ed25519 (omite RustAuthorityLeaseStage quando sem authority_client)."""
        return cls(
            max_delta_norm=max_delta_norm,
            max_budget_ratio=max_budget_ratio,
            max_forgetting_tolerance=max_forgetting_tolerance,
            max_cumulative_delta_norm=max_cumulative_delta_norm,
            allowed_scopes=allowed_scopes,
            delta_tolerance=delta_tolerance,
            initial_weights=initial_weights,
            initial_model_hash=initial_model_hash,
            profile=profile,
            trusted_evaluator_pubkeys=trusted_evaluator_pubkeys,
            revoked_evaluator_pubkeys=revoked_evaluator_pubkeys,
            evaluator_key_registry=evaluator_key_registry,
            forgetting_probe=forgetting_probe,
            forgetting_attestation_key=forgetting_attestation_key,
            authority_client=authority_client,
        )

    @classmethod
    def local_embedded(
        cls,
        max_delta_norm: float = 5.0,
        max_budget_ratio: float = 0.8,
        max_forgetting_tolerance: float = 0.15,
        *,
        max_cumulative_delta_norm: float = 10.0,
        allowed_scopes: Iterable[str] | None = None,
        delta_tolerance: float = 1e-6,
        initial_weights: Any = None,
        initial_model_hash: str | None = None,
        profile: GateProfile = GateProfile.LOCAL_LAB,
        forgetting_probe: Callable[[Any, Any], float] | None = None,
        forgetting_attestation_key: bytes | bytearray | memoryview | None = None,
        allow_unverified_forgetting_for_lab: bool = False,
        authority_client: AuthorityProvider | None = None,
    ) -> MetacognitiveGate:
        """Constrói gate local embutido exclusivamente para testes (MG-1..MG-7).

        Falha fechado com ``RuntimeError`` fora de ambientes de teste (pytest/unittest
        ou ``ARKHE_ALLOW_LOCAL_EMBEDDED_FOR_TESTS=1``).
        """
        in_test_env = (
            os.environ.get("ARKHE_ALLOW_LOCAL_EMBEDDED_FOR_TESTS") == "1"
            or bool(os.environ.get("PYTEST_CURRENT_TEST"))
            or "pytest" in sys.modules
            or any("unittest" in arg for arg in sys.argv)
        )
        if not in_test_env:
            raise RuntimeError(
                "MetacognitiveGate.local_embedded() é restrito a ambientes de teste; "
                "use MetacognitiveGate.production() em produção."
            )
        return cls(
            max_delta_norm=max_delta_norm,
            max_budget_ratio=max_budget_ratio,
            max_forgetting_tolerance=max_forgetting_tolerance,
            max_cumulative_delta_norm=max_cumulative_delta_norm,
            allowed_scopes=allowed_scopes,
            delta_tolerance=delta_tolerance,
            initial_weights=initial_weights,
            initial_model_hash=initial_model_hash,
            profile=profile,
            forgetting_probe=forgetting_probe,
            forgetting_attestation_key=forgetting_attestation_key,
            allow_unverified_forgetting_for_lab=allow_unverified_forgetting_for_lab,
            authority_client=authority_client,
        )

    def __setattr__(self, name: str, value: Any) -> None:
        if getattr(self, "_initialized", False):
            raise AttributeError(
                f"Atributo '{name}' de MetacognitiveGate é imutável após inicialização (MG-6)"
            )
        object.__setattr__(self, name, value)

    def __delattr__(self, name: str) -> None:
        raise AttributeError(f"Atributo '{name}' de MetacognitiveGate não pode ser removido (MG-6)")

    @property
    def policy(self) -> GatePolicy:
        return self._policy

    @property
    def stages(self) -> tuple[VerificationStage, ...]:
        return self._stages

    @property
    def profile(self) -> GateProfile:
        return self._policy.profile

    @property
    def constitutional_enforcement_mode(self) -> ConstitutionalEnforcementMode:
        assert self._policy.constitutional_enforcement_mode is not None
        return self._policy.constitutional_enforcement_mode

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

    @property
    def evaluator_key_registry(self) -> EvaluatorKeyRegistry:
        return self._evaluator_key_registry

    def capture_state(self) -> dict[str, Any]:
        """Captura o estado mutável de linhagem do gate sem expor ou alterar _policy (MG-6)."""
        return {
            "active_model_hash": self._active_model_hash,
            "cumulative_delta_norm": float(self._cumulative_delta_norm),
            "consumed_proposal_ids": sorted(self._consumed_proposal_ids),
            "superseded_hashes": sorted(self._superseded_hashes),
            "approved_transitions": [
                [before, after] for before, after in sorted(self._approved_transitions)
            ],
            "ledger": [
                {
                    "sequence": int(entry.sequence),
                    "proposal_id": entry.proposal_id,
                    "target_scope": entry.target_scope,
                    "model_hash_before": entry.model_hash_before,
                    "model_hash_after": entry.model_hash_after,
                    "recomputed_delta_norm": (
                        None
                        if entry.recomputed_delta_norm is None
                        else float(entry.recomputed_delta_norm)
                    ),
                    "approved": bool(entry.approved),
                    "status": entry.status,
                    "proof_hash": entry.proof_hash,
                    "receipt_hash": entry.receipt_hash,
                    "benchmark_suite_digest": entry.benchmark_suite_digest,
                    "profile": entry.profile,
                }
                for entry in self._ledger
            ],
        }

    def restore_state(self, state: Mapping[str, Any]) -> None:
        """Restaura o estado mutável de linhagem do gate preservando _policy imutável (MG-6)."""
        if not isinstance(state, Mapping):
            raise TypeError("state deve ser um mapeamento")
        if any(
            key in state
            for key in ("policy", "_policy", "profile", "_profile", "stages", "_stages")
        ):
            raise AttributeError(
                "Política, perfil e estágios de MetacognitiveGate são imutáveis após inicialização (MG-6)"
            )

        active_hash = state["active_model_hash"]
        if active_hash is not None and (
            not isinstance(active_hash, str) or not active_hash.strip()
        ):
            raise ValueError("active_model_hash inválido no estado restaurado")

        cumulative_raw = state["cumulative_delta_norm"]
        if not _is_valid_non_negative_metric(cumulative_raw):
            raise ValueError("cumulative_delta_norm inválido no estado restaurado")
        cumulative_delta_norm = float(cumulative_raw)

        raw_consumed = state["consumed_proposal_ids"]
        if isinstance(raw_consumed, (str, bytes)) or not isinstance(raw_consumed, Iterable):
            raise ValueError("consumed_proposal_ids inválido no estado restaurado")
        consumed_proposal_ids: set[str] = set()
        for pid in raw_consumed:
            if not isinstance(pid, str) or not pid:
                raise ValueError("proposal_id inválido em consumed_proposal_ids")
            consumed_proposal_ids.add(pid)

        raw_superseded = state["superseded_hashes"]
        if isinstance(raw_superseded, (str, bytes)) or not isinstance(raw_superseded, Iterable):
            raise ValueError("superseded_hashes inválido no estado restaurado")
        superseded_hashes: set[str] = set()
        for h in raw_superseded:
            if not isinstance(h, str) or not h:
                raise ValueError("hash inválido em superseded_hashes")
            superseded_hashes.add(h)

        raw_transitions = state["approved_transitions"]
        if isinstance(raw_transitions, (str, bytes)) or not isinstance(raw_transitions, Iterable):
            raise ValueError("approved_transitions inválido no estado restaurado")
        approved_transitions: set[tuple[str, str]] = set()
        for pair in raw_transitions:
            if (
                isinstance(pair, (str, bytes))
                or not isinstance(pair, (list, tuple))
                or len(pair) != 2
                or not isinstance(pair[0], str)
                or not isinstance(pair[1], str)
            ):
                raise ValueError("transição inválida em approved_transitions")
            approved_transitions.add((pair[0], pair[1]))

        raw_ledger = state["ledger"]
        if isinstance(raw_ledger, (str, bytes)) or not isinstance(raw_ledger, Iterable):
            raise ValueError("ledger inválido no estado restaurado")
        restored_ledger: list[LedgerEntry] = []
        approved_delta_sum = 0.0
        for idx, item in enumerate(raw_ledger):
            if isinstance(item, LedgerEntry):
                entry = item
            else:
                if not isinstance(item, Mapping):
                    raise ValueError("entrada inválida no ledger restaurado")
                seq = item["sequence"]
                if isinstance(seq, bool) or not isinstance(seq, int):
                    raise ValueError("sequence inválido no ledger restaurado")
                recomputed = item["recomputed_delta_norm"]
                if recomputed is not None:
                    if not _is_valid_non_negative_metric(recomputed):
                        raise ValueError("recomputed_delta_norm inválido no ledger restaurado")
                    recomputed = float(recomputed)
                if not isinstance(item["approved"], bool):
                    raise ValueError("approved inválido no ledger restaurado")
                if not isinstance(item["status"], str) or not isinstance(item["proof_hash"], str):
                    raise ValueError("status/proof_hash inválido no ledger restaurado")
                entry = LedgerEntry(
                    sequence=seq,
                    proposal_id=item["proposal_id"],
                    target_scope=item["target_scope"],
                    model_hash_before=item["model_hash_before"],
                    model_hash_after=item["model_hash_after"],
                    recomputed_delta_norm=recomputed,
                    approved=item["approved"],
                    status=item["status"],
                    proof_hash=item["proof_hash"],
                    receipt_hash=item.get("receipt_hash"),
                    benchmark_suite_digest=item.get("benchmark_suite_digest"),
                    profile=str(item.get("profile", self._policy.profile.value)),
                )
            if entry.sequence != idx:
                raise ValueError("sequência de ledger inconsistente no estado restaurado")
            if not entry.status.strip():
                raise ValueError("status vazio no ledger restaurado")
            if not _is_valid_sha256_hex(entry.proof_hash):
                raise ValueError("proof_hash inválido no ledger restaurado")
            if entry.approved and entry.status != "ROLLBACK":
                if entry.recomputed_delta_norm is None or not _is_valid_non_negative_metric(
                    entry.recomputed_delta_norm
                ):
                    raise ValueError("entrada aprovada sem recomputed_delta_norm no ledger")
                approved_delta_sum += float(entry.recomputed_delta_norm)
                if entry.proposal_id is not None and entry.proposal_id not in consumed_proposal_ids:
                    raise ValueError("proposal_id aprovado ausente em consumed_proposal_ids")
                if (
                    entry.model_hash_before is not None
                    and entry.model_hash_after is not None
                    and (entry.model_hash_before, entry.model_hash_after)
                    not in approved_transitions
                ):
                    raise ValueError("transição aprovada ausente em approved_transitions")
            restored_ledger.append(entry)

        if restored_ledger and cumulative_delta_norm + 1e-9 < approved_delta_sum:
            raise ValueError("cumulative_delta_norm menor que a soma de deltas aprovados no ledger")

        rust_snapshot = {
            "active_model_hash": active_hash,
            "cumulative_delta_norm": cumulative_delta_norm,
            "consumed_proposal_ids": sorted(consumed_proposal_ids),
            "superseded_hashes": sorted(superseded_hashes),
            "approved_transitions": [[b, a] for b, a in sorted(approved_transitions)],
            "ledger": [
                {
                    "sequence": e.sequence,
                    "proposal_id": e.proposal_id,
                    "target_scope": e.target_scope,
                    "model_hash_before": e.model_hash_before,
                    "model_hash_after": e.model_hash_after,
                    "recomputed_delta_norm": e.recomputed_delta_norm,
                    "approved": e.approved,
                    "status": e.status,
                    "proof_hash": e.proof_hash,
                }
                for e in restored_ledger
            ],
        }
        self._rust_core.restore_state(rust_snapshot)

        object.__setattr__(self, "_active_model_hash", active_hash)
        object.__setattr__(self, "_cumulative_delta_norm", cumulative_delta_norm)
        object.__setattr__(self, "_consumed_proposal_ids", consumed_proposal_ids)
        object.__setattr__(self, "_superseded_hashes", superseded_hashes)
        object.__setattr__(self, "_approved_transitions", approved_transitions)
        object.__setattr__(self, "_ledger", restored_ledger)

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
        receipt_hash: str | None = None,
        benchmark_suite_digest: str | None = None,
        lease: Mapping[str, Any] | None = None,
    ) -> GateDecision:
        if (
            approved
            and lease is None
            and (
                self._policy.profile is GateProfile.PRODUCTION or self._authority_client is not None
            )
        ):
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
                "benchmark_suite_digest": benchmark_suite_digest,
                "cumulative_delta_norm_after": cumulative_after,
                "lease_id": lease.get("lease_id") if isinstance(lease, Mapping) else None,
                "model_hash_after": model_hash_after,
                "receipt_hash": receipt_hash,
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
            if model_hash_before is not None and model_hash_after is not None:
                if model_hash_before != model_hash_after:
                    if model_hash_before not in self._superseded_hashes:
                        self._superseded_hash_history.append(model_hash_before)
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
            receipt_hash=receipt_hash,
            benchmark_suite_digest=benchmark_suite_digest,
            profile=self._policy.profile.value,
        )
        self._ledger.append(entry)

        return GateDecision(
            approved=approved,
            status=status,
            recomputed_delta_norm=recomputed_delta_norm,
            model_hash_after=model_hash_after if approved else self._active_model_hash,
            proof_hash=proof_hash,
            receipt_hash=receipt_hash,
            benchmark_suite_digest=benchmark_suite_digest,
            lease=dict(lease) if isinstance(lease, Mapping) else None,
            profile=self._policy.profile.value,
        )

    def record_rollback(
        self,
        target_model_hash: str | None,
        target_cumulative_delta_norm: float,
        checkpoint_id: str,
    ) -> LedgerEntry:
        """Registra época de rollback append-only no ledger (MG-5/MG-6/MG-7).

        Mantém todo o histórico anterior imutável no ledger, sincroniza
        `_active_model_hash` e `_cumulative_delta_norm` com o checkpoint
        restaurado e remove de `_superseded_hashes` apenas os hashes
        substituídos a partir da época restaurada.
        """
        if target_model_hash is not None and (
            not isinstance(target_model_hash, str) or not target_model_hash.strip()
        ):
            raise ValueError("target_model_hash deve ser None ou string não vazia")
        if not _is_valid_non_negative_metric(target_cumulative_delta_norm):
            raise ValueError(
                f"target_cumulative_delta_norm inválido: {target_cumulative_delta_norm!r}"
            )
        target_cum = float(target_cumulative_delta_norm)
        if target_cum > self._policy.max_cumulative_delta_norm + 1e-12:
            raise ValueError(
                "target_cumulative_delta_norm excede max_cumulative_delta_norm da política"
            )
        if not isinstance(checkpoint_id, str) or not checkpoint_id.strip():
            raise ValueError("checkpoint_id deve ser uma string não vazia")

        sequence = len(self._ledger)
        previous_hash = self._active_model_hash
        proof_payload = {
            "decision": {
                "active_model_hash_before": previous_hash,
                "approved": True,
                "cumulative_delta_norm_after": target_cum,
                "model_hash_after": target_model_hash,
                "recomputed_delta_norm": 0.0,
                "sequence": sequence,
                "status": "ROLLBACK",
            },
            "policy": self._policy.to_canonical_dict(),
            "rollback": {
                "checkpoint_id": checkpoint_id,
                "target_cumulative_delta_norm": target_cum,
                "target_model_hash": target_model_hash,
            },
        }
        proof_hash = hashlib.sha256(_canonical_json(proof_payload).encode("utf-8")).hexdigest()

        if target_model_hash is not None and target_model_hash in self._superseded_hash_history:
            idx = self._superseded_hash_history.index(target_model_hash)
            removed = self._superseded_hash_history[idx:]
            del self._superseded_hash_history[idx:]
            for h in removed:
                self._superseded_hashes.discard(h)

        object.__setattr__(self, "_active_model_hash", target_model_hash)
        object.__setattr__(self, "_cumulative_delta_norm", target_cum)

        entry = LedgerEntry(
            sequence=sequence,
            proposal_id=f"rollback:{checkpoint_id}",
            target_scope="rollback",
            model_hash_before=previous_hash,
            model_hash_after=target_model_hash,
            recomputed_delta_norm=0.0,
            approved=True,
            status="ROLLBACK",
            proof_hash=proof_hash,
            profile=self._policy.profile.value,
        )
        self._ledger.append(entry)
        self._rust_core.restore_state(
            {
                "active_model_hash": self._active_model_hash,
                "cumulative_delta_norm": self._cumulative_delta_norm,
                "consumed_proposal_ids": sorted(self._consumed_proposal_ids),
                "superseded_hashes": sorted(self._superseded_hashes),
                "approved_transitions": [[b, a] for b, a in sorted(self._approved_transitions)],
                "ledger": [
                    {
                        "sequence": e.sequence,
                        "proposal_id": e.proposal_id,
                        "target_scope": e.target_scope,
                        "model_hash_before": e.model_hash_before,
                        "model_hash_after": e.model_hash_after,
                        "recomputed_delta_norm": e.recomputed_delta_norm,
                        "approved": e.approved,
                        "status": e.status,
                        "proof_hash": e.proof_hash,
                    }
                    for e in self._ledger
                ],
            }
        )
        return entry

    def _resolve_constitutional_signals(
        self, proposal: SelfImprovementProposal
    ) -> tuple[float | None, str | None]:
        resolved_phi_c: float | None = proposal.phi_c
        resolved_declared_effect: str | None = proposal.declared_effect
        if isinstance(proposal.constitutional_update, Mapping):
            if resolved_phi_c is None and "phi_c" in proposal.constitutional_update:
                resolved_phi_c = proposal.constitutional_update.get("phi_c")
            if (
                resolved_declared_effect is None
                and "declared_effect" in proposal.constitutional_update
            ):
                resolved_declared_effect = proposal.constitutional_update.get("declared_effect")
        return resolved_phi_c, resolved_declared_effect

    def _verify_strict_constitutional_boundary(
        self,
        proposal: SelfImprovementProposal,
        ctx: VerificationContext,
        resolved_phi_c: float | None,
        resolved_declared_effect: str | None,
    ) -> GateDecision | None:
        if self._policy.constitutional_enforcement_mode is not ConstitutionalEnforcementMode.STRICT:
            return None

        phi_verdict = evaluate_phi_c_boundary(resolved_phi_c)
        if phi_verdict is PhiCBoundaryVerdict.FAIL:
            return self._finalize(
                proposal,
                approved=False,
                status=REJECTED_PHI_C_OUT_OF_BAND,
                recomputed_delta_norm=ctx.recomputed_delta_norm,
                model_hash_before=ctx.model_hash_before,
                model_hash_after=None,
                receipt_hash=ctx.receipt_hash,
                benchmark_suite_digest=ctx.benchmark_suite_digest,
            )
        if phi_verdict is not PhiCBoundaryVerdict.PASS:
            return self._finalize(
                proposal,
                approved=False,
                status=REJECTED_PHI_C_INCONCLUSIVE,
                recomputed_delta_norm=ctx.recomputed_delta_norm,
                model_hash_before=ctx.model_hash_before,
                model_hash_after=None,
                receipt_hash=ctx.receipt_hash,
                benchmark_suite_digest=ctx.benchmark_suite_digest,
            )
        if not isinstance(resolved_declared_effect, str):
            return self._finalize(
                proposal,
                approved=False,
                status=REJECTED_PHI_C_INCONCLUSIVE,
                recomputed_delta_norm=ctx.recomputed_delta_norm,
                model_hash_before=ctx.model_hash_before,
                model_hash_after=None,
                receipt_hash=ctx.receipt_hash,
                benchmark_suite_digest=ctx.benchmark_suite_digest,
            )
        try:
            anchor = Camada0ConstitutionAnchor.load_canonical()
            non_predatory = anchor.check_non_predatory(
                resolved_declared_effect,
                proposal.target_scope,
            )
        except Exception:
            return self._finalize(
                proposal,
                approved=False,
                status=REJECTED_PHI_C_INCONCLUSIVE,
                recomputed_delta_norm=ctx.recomputed_delta_norm,
                model_hash_before=ctx.model_hash_before,
                model_hash_after=None,
                receipt_hash=ctx.receipt_hash,
                benchmark_suite_digest=ctx.benchmark_suite_digest,
            )
        if non_predatory.verdict is PhiCBoundaryVerdict.FAIL:
            return self._finalize(
                proposal,
                approved=False,
                status=REJECTED_NON_PREDATORY_VIOLATION,
                recomputed_delta_norm=ctx.recomputed_delta_norm,
                model_hash_before=ctx.model_hash_before,
                model_hash_after=None,
                receipt_hash=ctx.receipt_hash,
                benchmark_suite_digest=ctx.benchmark_suite_digest,
            )
        if non_predatory.verdict is not PhiCBoundaryVerdict.PASS:
            return self._finalize(
                proposal,
                approved=False,
                status=REJECTED_PHI_C_INCONCLUSIVE,
                recomputed_delta_norm=ctx.recomputed_delta_norm,
                model_hash_before=ctx.model_hash_before,
                model_hash_after=None,
                receipt_hash=ctx.receipt_hash,
                benchmark_suite_digest=ctx.benchmark_suite_digest,
            )
        return None

    def evaluate_proposal(self, proposal: SelfImprovementProposal) -> GateDecision:
        """Avalia proposta em modo fail-closed delegando MG-1..MG-7 ao núcleo canônico Rust."""
        try:
            ctx = VerificationContext(proposal=proposal)
            constitutional_checked = False
            resolved_phi_c: float | None = None
            resolved_declared_effect: str | None = None
            for stage in self._stages:
                if stage.name == "RustAuthorityLeaseStage" and not constitutional_checked:
                    resolved_phi_c, resolved_declared_effect = self._resolve_constitutional_signals(
                        proposal
                    )
                    const_rejection = self._verify_strict_constitutional_boundary(
                        proposal, ctx, resolved_phi_c, resolved_declared_effect
                    )
                    constitutional_checked = True
                    if const_rejection is not None:
                        return const_rejection
                rejection = stage.verify(self, ctx)
                if rejection is not None:
                    return self._finalize(
                        proposal,
                        approved=False,
                        status=rejection.status,
                        recomputed_delta_norm=rejection.recomputed_delta_norm,
                        model_hash_before=rejection.model_hash_before,
                        model_hash_after=rejection.model_hash_after,
                        receipt_hash=rejection.receipt_hash,
                        benchmark_suite_digest=rejection.benchmark_suite_digest,
                    )

            if not constitutional_checked:
                resolved_phi_c, resolved_declared_effect = self._resolve_constitutional_signals(
                    proposal
                )
                const_rejection = self._verify_strict_constitutional_boundary(
                    proposal, ctx, resolved_phi_c, resolved_declared_effect
                )
                if const_rejection is not None:
                    return const_rejection

            # Delega validação canônica MG-1..MG-7, Φ_C Gap-1, Camada 0 e commit de linhagem ao núcleo Rust (PyO3).
            if (
                self._policy.constitutional_enforcement_mode is ConstitutionalEnforcementMode.STRICT
                and hasattr(self._rust_core, "evaluate_proposal_constitutional")
                and isinstance(resolved_declared_effect, str)
            ):
                rust_decision = self._rust_core.evaluate_proposal_constitutional(
                    proposal_id=proposal.proposal_id,
                    delta_norm=float(proposal.delta_norm),
                    budget_ratio=float(proposal.budget_ratio),
                    forgetting_estimate=float(proposal.forgetting_estimate),
                    phi_c=float(resolved_phi_c) if resolved_phi_c is not None else None,
                    declared_effect=resolved_declared_effect,
                    weights_before=proposal.weights_before,
                    weights_after=proposal.weights_after,
                    model_hash_before=proposal.model_hash_before,
                    target_scope=proposal.target_scope,
                    verified_forgetting_estimate=ctx.verified_forgetting_estimate,
                )
            else:
                rust_decision = self._rust_core.evaluate_proposal(
                    proposal_id=proposal.proposal_id,
                    delta_norm=float(proposal.delta_norm),
                    budget_ratio=float(proposal.budget_ratio),
                    forgetting_estimate=float(proposal.forgetting_estimate),
                    weights_before=proposal.weights_before,
                    weights_after=proposal.weights_after,
                    model_hash_before=proposal.model_hash_before,
                    target_scope=proposal.target_scope,
                    verified_forgetting_estimate=ctx.verified_forgetting_estimate,
                    phi_c=resolved_phi_c,
                    declared_effect=resolved_declared_effect,
                )
            if not rust_decision.approved:
                return self._finalize(
                    proposal,
                    approved=False,
                    status=rust_decision.status,
                    recomputed_delta_norm=rust_decision.recomputed_delta_norm,
                    model_hash_before=ctx.model_hash_before,
                    model_hash_after=rust_decision.model_hash_after,
                    receipt_hash=ctx.receipt_hash,
                    benchmark_suite_digest=ctx.benchmark_suite_digest,
                )

            effective_delta = (
                ctx.effective_delta_norm
                if ctx.effective_delta_norm is not None
                else rust_decision.recomputed_delta_norm
            )
            effective_hash_after = (
                ctx.effective_model_hash_after
                if ctx.effective_model_hash_after is not None
                else rust_decision.model_hash_after
            )
            return self._finalize(
                proposal,
                approved=True,
                status="AUTHORIZED_FOR_INTEGRATION",
                recomputed_delta_norm=effective_delta,
                model_hash_before=ctx.model_hash_before,
                model_hash_after=effective_hash_after,
                record_proposal_id=True,
                receipt_hash=ctx.receipt_hash,
                benchmark_suite_digest=ctx.benchmark_suite_digest,
                lease=ctx.verified_lease,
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


def _is_valid_sha256_hex(value: Any) -> bool:
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(ch in "0123456789abcdef" for ch in value)
    )
