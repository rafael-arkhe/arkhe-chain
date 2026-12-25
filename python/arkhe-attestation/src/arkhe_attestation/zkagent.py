"""Contrato e implementação fail-closed do formato `.zkagent` vinculado a AFiR e AKG-MMR-v2.

Define o schema `ZkAgentEnvelope`, o resultado estruturado `ZkAgentVerificationResult`,
o protocolo `SnarkProofBackend`, a interface abstrata `ZkAgentVerifier`, o empacotador
`.zkagent` determinístico e o verificador fail-closed `DefaultZkAgentVerifier`,
unificados ao contrato wire canônico de `verification/crates/arkhe-verify-core/src/zkagent.rs`
(`ARKHE:ZKAGENT:v1` + JSON canônico + BLAKE3 + `ProofSchemeId` / `SnarkScheme`) e
reutilizando diretamente a camada MMR existente (`compute_ovb_mmr_root` via
`arkhe_native.MmrV2`) em `arkhe_attestation`.
"""

from __future__ import annotations

import hmac
import json
import struct
from abc import ABC, abstractmethod
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

from .bundle import compute_ovb_mmr_root
from .co_attestation import REJECTED_UNSUPPORTED_PROOF_SCHEME, ProofSchemeId
from .contract import _require_native

ZKAGENT_FORMAT_VERSION = 1
ZKAGENT_ENVELOPE_SCHEMA = "arkhe-zkagent/v1"
ZKAGENT_MAGIC = b"ARKHE:ZKAGENT:v1"
ZKAGENT_ENVELOPE_MAX_BYTES = 8 * 1024 * 1024
ZKAGENT_MAX_PROOF_BYTES = 4 * 1024 * 1024
ZKAGENT_RECEIPT_ID_DOMAIN = b"ARKHE:ZKAGENT:RECEIPT_ID:v1\x00"
ZKAGENT_MMR_LEAF_DOMAIN = b"ARKHE:ZKAGENT:MMR_LEAF:v1\x00"
ZKAGENT_STATEMENT_DOMAIN = b"ARKHE:ZKAGENT:STATEMENT:v1\x00"
ZKAGENT_BINDING_DOMAIN = ZKAGENT_STATEMENT_DOMAIN
ZKAGENT_PACKAGE_EXTENSION = ".zkagent"

SUPPORTED_ZKAGENT_PROOF_SCHEMES: frozenset[str] = frozenset(
    {
        ProofSchemeId.BN254_GROTH16.value,
        ProofSchemeId.BLS12_381_GROTH16.value,
        ProofSchemeId.PQ_STARK_HASH.value,
    }
)

ZKAGENT_APPROVED = "APPROVED"
REJECTED_INVALID_ENVELOPE = "REJECTED_INVALID_ENVELOPE"
REJECTED_EMPTY_PROOF = "REJECTED_EMPTY_PROOF"
REJECTED_MISSING_VERIFYING_KEY = "REJECTED_MISSING_VERIFYING_KEY"
REJECTED_UNKNOWN_VERIFYING_KEY = "REJECTED_UNKNOWN_VERIFYING_KEY"
REJECTED_INVALID_AFIR_RECEIPT_ID = "REJECTED_INVALID_AFIR_RECEIPT_ID"
REJECTED_INVALID_MMR_ROOT = "REJECTED_INVALID_MMR_ROOT"
REJECTED_MISSING_MMR_ANCHOR = "REJECTED_MISSING_MMR_ANCHOR"
REJECTED_AFIR_MMR_BINDING_MISMATCH = "REJECTED_AFIR_MMR_BINDING_MISMATCH"
REJECTED_MISSING_SNARK_BACKEND = "REJECTED_MISSING_SNARK_BACKEND"
REJECTED_INVALID_SNARK_PROOF = "REJECTED_INVALID_SNARK_PROOF"
REJECTED_SECRET_LEAKAGE = "REJECTED_SECRET_LEAKAGE"

_HEX_CHARS = frozenset("0123456789abcdefABCDEF")
_U8_MAX = 0xFF
_U64_MAX = (1 << 64) - 1
_ENVELOPE_REQUIRED_FIELDS: frozenset[str] = frozenset(
    {
        "schema",
        "version",
        "metadata",
        "io_commitments",
        "afir_mmr",
        "snark",
    }
)
_METADATA_REQUIRED_FIELDS: frozenset[str] = frozenset(
    {
        "agent_id",
        "session_id",
        "sequence_number",
        "model_weights_cid",
        "executed_at_unix_secs",
        "policy_digest",
        "trace_digest",
    }
)
_IO_COMMITMENTS_REQUIRED_FIELDS: frozenset[str] = frozenset(
    {
        "input_digest",
        "output_digest",
        "state_before_digest",
        "state_after_digest",
    }
)
_AFIR_MMR_REQUIRED_FIELDS: frozenset[str] = frozenset(
    {
        "receipt_id",
        "afir_receipt",
        "mmr_root",
        "mmr_leaf_hash",
        "mmr_inclusion_proof",
    }
)
_AFIR_RECEIPT_REQUIRED_FIELDS: frozenset[str] = frozenset(
    {
        "version",
        "session_id",
        "sequence_number",
        "timestamp",
        "nonce",
        "model_weights_cid",
        "input_digest",
        "output_digest",
        "inference_root",
        "signer_public_key",
        "signature",
    }
)
_MMR_INCLUSION_PROOF_REQUIRED_FIELDS: frozenset[str] = frozenset(
    {
        "profile",
        "leaf_index",
        "total_leaves",
        "hashes",
        "directions",
    }
)
_SNARK_REQUIRED_FIELDS: frozenset[str] = frozenset(
    {
        "scheme",
        "verifying_key_id",
        "verifying_key_digest",
        "public_inputs_digest",
        "proof_bytes",
    }
)


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"FAIL_CLOSED: chave JSON duplicada detectada: {key!r}")
        obj[key] = value
    return obj


def _reject_non_finite_json_constant(constant: str) -> Any:
    raise ValueError(f"FAIL_CLOSED: constante JSON não finita não permitida: {constant!r}")


def _strict_json_loads(raw_text: str) -> Any:
    """Decodificação JSON estrita (F0.1): rejeita chaves duplicadas em qualquer nível e NaN/Infinity."""
    try:
        return json.loads(
            raw_text,
            object_pairs_hook=_reject_duplicate_json_keys,
            parse_constant=_reject_non_finite_json_constant,
        )
    except json.JSONDecodeError as exc:
        raise ValueError(f"FAIL_CLOSED: payload JSON .zkagent inválido: {exc}") from exc


class ZkAgentSecretLeakageError(ValueError):
    """Erro disparado quando material secreto privado é detectado em um pacote `.zkagent`."""


def blake3_digest_hex(data: bytes) -> str:
    """Calcula o digest BLAKE3 de 32 bytes em hexadecimal minúsculo via `arkhe-native`."""
    return str(_require_native().blake3_hex(data))


def _length_prefixed(data: bytes) -> bytes:
    return struct.pack(">Q", len(data)) + data


def _require_digest_bytes(raw: bytes | str, field_name: str) -> bytes:
    if isinstance(raw, str):
        if not _is_valid_hex_digest(raw):
            raise ValueError(f"FAIL_CLOSED: `{field_name}` deve ser digest BLAKE3 hex de 64 chars")
        return bytes.fromhex(raw)
    if isinstance(raw, (bytes, bytearray)) and len(raw) == 32 and any(b != 0 for b in raw):
        return bytes(raw)
    raise ValueError(f"FAIL_CLOSED: `{field_name}` deve ter exatamente 32 bytes não nulos")


def _canonical_json_bytes(value: Any) -> bytes:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def _is_uint(value: Any, max_value: int) -> bool:
    return not isinstance(value, bool) and isinstance(value, int) and 0 <= value <= max_value


def _validate_exact_keys(
    data: Any,
    required: frozenset[str],
    label: str,
) -> Mapping[str, Any]:
    if not isinstance(data, Mapping):
        raise ValueError(f"FAIL_CLOSED: {label} deve ser um objeto JSON")
    keys = set(data.keys())
    missing = sorted(required - keys)
    if missing:
        raise ValueError(
            f"FAIL_CLOSED: campos obrigatórios ausentes em {label}: {', '.join(missing)}"
        )
    extra = sorted(keys - required)
    if extra:
        raise ValueError(f"FAIL_CLOSED: campos desconhecidos em {label}: {', '.join(extra)}")
    return data


def _parse_byte_list(
    value: Any,
    *,
    field_name: str,
    exact_len: int | None = None,
    max_len: int | None = None,
) -> bytes:
    if not isinstance(value, list):
        raise ValueError(f"FAIL_CLOSED: campo '{field_name}' deve ser lista de bytes [0..255]")
    if exact_len is not None and len(value) != exact_len:
        raise ValueError(f"FAIL_CLOSED: campo '{field_name}' deve ter exatamente {exact_len} bytes")
    if max_len is not None and len(value) > max_len:
        raise ValueError(
            f"FAIL_CLOSED: campo '{field_name}' excede limite máximo ({len(value)} > {max_len})"
        )
    for item in value:
        if not _is_uint(item, _U8_MAX):
            raise ValueError(
                f"FAIL_CLOSED: campo '{field_name}' contém valor fora do intervalo de byte [0..255]"
            )
    return bytes(value)


def _validate_agent_execution_metadata(metadata: Any) -> dict[str, Any]:
    mapping = _validate_exact_keys(metadata, _METADATA_REQUIRED_FIELDS, "AgentExecutionMetadata")
    for field_name in ("agent_id", "session_id", "model_weights_cid"):
        val = mapping[field_name]
        if not isinstance(val, str) or not val.strip():
            raise ValueError(f"FAIL_CLOSED: campo '{field_name}' deve ser string não vazia")
    if not _is_uint(mapping["sequence_number"], _U64_MAX):
        raise ValueError("FAIL_CLOSED: campo 'sequence_number' deve ser inteiro u64")
    if (
        not _is_uint(mapping["executed_at_unix_secs"], _U64_MAX)
        or mapping["executed_at_unix_secs"] == 0
    ):
        raise ValueError("FAIL_CLOSED: campo 'executed_at_unix_secs' deve ser inteiro u64 positivo")
    policy_bytes = _parse_byte_list(
        mapping["policy_digest"], field_name="policy_digest", exact_len=32
    )
    trace_bytes = _parse_byte_list(mapping["trace_digest"], field_name="trace_digest", exact_len=32)
    return {
        "agent_id": mapping["agent_id"],
        "session_id": mapping["session_id"],
        "sequence_number": mapping["sequence_number"],
        "model_weights_cid": mapping["model_weights_cid"],
        "executed_at_unix_secs": mapping["executed_at_unix_secs"],
        "policy_digest": list(policy_bytes),
        "trace_digest": list(trace_bytes),
    }


def _validate_afir_receipt(receipt: Any) -> dict[str, Any]:
    mapping = _validate_exact_keys(receipt, _AFIR_RECEIPT_REQUIRED_FIELDS, "AfirV2Receipt")
    if not _is_uint(mapping["version"], _U8_MAX):
        raise ValueError("FAIL_CLOSED: afir_receipt.version deve ser inteiro u8")
    for field_name in ("session_id", "model_weights_cid"):
        if not isinstance(mapping[field_name], str):
            raise ValueError(f"FAIL_CLOSED: afir_receipt.{field_name} deve ser string")
    for field_name in ("sequence_number", "timestamp"):
        if not _is_uint(mapping[field_name], _U64_MAX):
            raise ValueError(f"FAIL_CLOSED: afir_receipt.{field_name} deve ser inteiro u64")
    nonce = _parse_byte_list(mapping["nonce"], field_name="afir_receipt.nonce", exact_len=16)
    input_d = _parse_byte_list(
        mapping["input_digest"], field_name="afir_receipt.input_digest", exact_len=32
    )
    output_d = _parse_byte_list(
        mapping["output_digest"], field_name="afir_receipt.output_digest", exact_len=32
    )
    inf_root = _parse_byte_list(
        mapping["inference_root"], field_name="afir_receipt.inference_root", exact_len=32
    )
    signer_pk = _parse_byte_list(
        mapping["signer_public_key"], field_name="afir_receipt.signer_public_key"
    )
    signature = _parse_byte_list(mapping["signature"], field_name="afir_receipt.signature")
    return {
        "version": mapping["version"],
        "session_id": mapping["session_id"],
        "sequence_number": mapping["sequence_number"],
        "timestamp": mapping["timestamp"],
        "nonce": list(nonce),
        "model_weights_cid": mapping["model_weights_cid"],
        "input_digest": list(input_d),
        "output_digest": list(output_d),
        "inference_root": list(inf_root),
        "signer_public_key": list(signer_pk),
        "signature": list(signature),
    }


def _validate_mmr_inclusion_proof(proof: Any) -> dict[str, Any]:
    mapping = _validate_exact_keys(proof, _MMR_INCLUSION_PROOF_REQUIRED_FIELDS, "InclusionProof")
    if not isinstance(mapping["profile"], str) or not mapping["profile"].strip():
        raise ValueError("FAIL_CLOSED: mmr_inclusion_proof.profile deve ser string não vazia")
    for field_name in ("leaf_index", "total_leaves"):
        if not _is_uint(mapping[field_name], _U64_MAX):
            raise ValueError(f"FAIL_CLOSED: mmr_inclusion_proof.{field_name} deve ser inteiro u64")
    raw_hashes = mapping["hashes"]
    if not isinstance(raw_hashes, list):
        raise ValueError("FAIL_CLOSED: mmr_inclusion_proof.hashes deve ser lista")
    normalized_hashes = [
        list(_parse_byte_list(h, field_name="mmr_inclusion_proof.hashes[]", exact_len=32))
        for h in raw_hashes
    ]
    raw_directions = mapping["directions"]
    if not isinstance(raw_directions, list) or any(not isinstance(d, str) for d in raw_directions):
        raise ValueError("FAIL_CLOSED: mmr_inclusion_proof.directions deve ser lista de strings")
    return {
        "profile": mapping["profile"],
        "leaf_index": mapping["leaf_index"],
        "total_leaves": mapping["total_leaves"],
        "hashes": normalized_hashes,
        "directions": list(raw_directions),
    }


def _is_valid_hex_digest(raw: object) -> bool:
    if not isinstance(raw, str) or not raw or raw != raw.strip():
        return False
    if len(raw) != 64 or any(ch not in _HEX_CHARS for ch in raw):
        return False
    return any(b != 0 for b in bytes.fromhex(raw))


def _contains_secret_material(obj: Any) -> bool:
    if isinstance(obj, Mapping):
        for key, value in obj.items():
            if isinstance(key, str) and key == "seed_hex":
                return True
            if _contains_secret_material(key) or _contains_secret_material(value):
                return True
        return False
    if isinstance(obj, (list, tuple, set)):
        return any(_contains_secret_material(item) for item in obj)
    if isinstance(obj, str):
        return "arkhe-secret/v1" in obj or '"seed_hex"' in obj
    return False


def _validate_execution_metadata(metadata: Any) -> bool:
    try:
        validated = _validate_agent_execution_metadata(metadata)
        _canonical_json_bytes(validated)
    except (TypeError, ValueError):
        return False
    return True


def _normalize_leaf_hex(leaf: bytes | str) -> str:
    if isinstance(leaf, bytes):
        return leaf.decode("utf-8", errors="ignore").lower()
    return leaf.lower()


def compute_zkagent_statement_digest(
    *,
    agent_id: str,
    session_id: str,
    sequence_number: int,
    model_weights_cid: str,
    executed_at_unix_secs: int,
    policy_digest: bytes | str,
    trace_digest: bytes | str,
    input_digest: bytes | str,
    output_digest: bytes | str,
    state_before_digest: bytes | str,
    state_after_digest: bytes | str,
    receipt_id: bytes | str,
    mmr_root: bytes | str,
    inference_root: bytes | str,
    proof_scheme: ProofSchemeId | str,
    verifying_key_id: str,
    verifying_key_digest: bytes | str,
) -> str:
    """Calcula o digest BLAKE3 canônico da declaração SNARK idêntico a `arkhe_verify_core::zkagent`."""
    scheme_str = (
        proof_scheme.value if isinstance(proof_scheme, ProofSchemeId) else str(proof_scheme)
    )
    if scheme_str not in SUPPORTED_ZKAGENT_PROOF_SCHEMES:
        raise ValueError(f"FAIL_CLOSED: proof_scheme não suportado: {scheme_str!r}")
    if sequence_number < 0 or executed_at_unix_secs <= 0:
        raise ValueError("FAIL_CLOSED: sequence_number ou executed_at_unix_secs inválido")

    buf = bytearray()
    buf += ZKAGENT_STATEMENT_DOMAIN
    buf += bytes([ZKAGENT_FORMAT_VERSION])
    buf += _length_prefixed(agent_id.encode("utf-8"))
    buf += _length_prefixed(session_id.encode("utf-8"))
    buf += struct.pack(">Q", sequence_number)
    buf += _length_prefixed(model_weights_cid.encode("utf-8"))
    buf += struct.pack(">Q", executed_at_unix_secs)
    buf += _require_digest_bytes(policy_digest, "policy_digest")
    buf += _require_digest_bytes(trace_digest, "trace_digest")
    buf += _require_digest_bytes(input_digest, "input_digest")
    buf += _require_digest_bytes(output_digest, "output_digest")
    buf += _require_digest_bytes(state_before_digest, "state_before_digest")
    buf += _require_digest_bytes(state_after_digest, "state_after_digest")
    buf += _require_digest_bytes(receipt_id, "receipt_id")
    buf += _require_digest_bytes(mmr_root, "mmr_root")
    buf += _require_digest_bytes(inference_root, "inference_root")
    buf += _length_prefixed(scheme_str.encode("utf-8"))
    buf += _length_prefixed(verifying_key_id.encode("utf-8"))
    buf += _require_digest_bytes(verifying_key_digest, "verifying_key_digest")
    return blake3_digest_hex(bytes(buf))


def compute_zkagent_binding_digest(
    *,
    execution_metadata: Mapping[str, Any],
    input_digest: str,
    output_digest: str,
    proof_scheme: str,
    verifying_key_id: str,
    afir_receipt_id: str,
    mmr_root: str,
    schema: str = ZKAGENT_ENVELOPE_SCHEMA,
    version: int = ZKAGENT_FORMAT_VERSION,
) -> str:
    """Deriva o digest BLAKE3 canônico vinculando execução, esquema, VK, AFiR e MMR."""
    payload = _canonical_json_bytes(
        {
            "schema": schema,
            "version": version,
            "execution_metadata": dict(execution_metadata),
            "input_digest": input_digest.lower(),
            "output_digest": output_digest.lower(),
            "proof_scheme": proof_scheme,
            "verifying_key_id": verifying_key_id,
            "afir_receipt_id": afir_receipt_id.lower(),
            "mmr_root": mmr_root.lower(),
        }
    )
    return blake3_digest_hex(ZKAGENT_BINDING_DOMAIN + payload)


@dataclass(frozen=True)
class ZkAgentEnvelope:
    """Envelope canônico `.zkagent` unificado ao `ZkAgentPackage` de `arkhe-verify-core`."""

    execution_metadata: dict[str, Any]
    input_digest: str
    output_digest: str
    proof_scheme: str
    verifying_key_id: str
    proof_bytes: bytes
    afir_receipt_id: str
    mmr_root: str
    binding_digest: str
    schema: str = ZKAGENT_ENVELOPE_SCHEMA
    version: int = ZKAGENT_FORMAT_VERSION
    state_before_digest: str = ""
    state_after_digest: str = ""
    afir_receipt: dict[str, Any] = field(default_factory=dict)
    mmr_leaf_hash: str = ""
    mmr_inclusion_proof: dict[str, Any] = field(default_factory=dict)
    verifying_key_digest: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serializa o envelope no schema wire canônico `ZkAgentPackage` (6 chaves aninhadas)."""
        metadata = _validate_agent_execution_metadata(self.execution_metadata)
        afir_receipt = _validate_afir_receipt(self.afir_receipt)
        mmr_inclusion_proof = _validate_mmr_inclusion_proof(self.mmr_inclusion_proof)
        return {
            "schema": self.schema,
            "version": self.version,
            "metadata": metadata,
            "io_commitments": {
                "input_digest": list(_require_digest_bytes(self.input_digest, "input_digest")),
                "output_digest": list(_require_digest_bytes(self.output_digest, "output_digest")),
                "state_before_digest": list(
                    _require_digest_bytes(self.state_before_digest, "state_before_digest")
                ),
                "state_after_digest": list(
                    _require_digest_bytes(self.state_after_digest, "state_after_digest")
                ),
            },
            "afir_mmr": {
                "receipt_id": list(_require_digest_bytes(self.afir_receipt_id, "receipt_id")),
                "afir_receipt": afir_receipt,
                "mmr_root": list(_require_digest_bytes(self.mmr_root, "mmr_root")),
                "mmr_leaf_hash": list(_require_digest_bytes(self.mmr_leaf_hash, "mmr_leaf_hash")),
                "mmr_inclusion_proof": mmr_inclusion_proof,
            },
            "snark": {
                "scheme": self.proof_scheme,
                "verifying_key_id": self.verifying_key_id,
                "verifying_key_digest": list(
                    _require_digest_bytes(self.verifying_key_digest, "verifying_key_digest")
                ),
                "public_inputs_digest": list(
                    _require_digest_bytes(self.binding_digest, "public_inputs_digest")
                ),
                "proof_bytes": list(self.proof_bytes),
            },
        }

    @classmethod
    def from_dict(cls, data: Any) -> ZkAgentEnvelope:
        """Desserializa um dicionário JSON `ZkAgentPackage` com validação estrutural estrita."""
        top = _validate_exact_keys(data, _ENVELOPE_REQUIRED_FIELDS, "ZkAgentEnvelope")

        schema = top["schema"]
        if not isinstance(schema, str) or schema != ZKAGENT_ENVELOPE_SCHEMA:
            raise ValueError(f"FAIL_CLOSED: schema .zkagent não suportado: {schema!r}")

        version = top["version"]
        if (
            isinstance(version, bool)
            or not isinstance(version, int)
            or version != ZKAGENT_FORMAT_VERSION
        ):
            raise ValueError(f"FAIL_CLOSED: versão .zkagent não suportada: {version!r}")

        metadata = _validate_agent_execution_metadata(top["metadata"])

        io_commitments = _validate_exact_keys(
            top["io_commitments"], _IO_COMMITMENTS_REQUIRED_FIELDS, "AgentIoCommitments"
        )
        input_digest = _parse_byte_list(
            io_commitments["input_digest"], field_name="io_commitments.input_digest", exact_len=32
        ).hex()
        output_digest = _parse_byte_list(
            io_commitments["output_digest"],
            field_name="io_commitments.output_digest",
            exact_len=32,
        ).hex()
        state_before_digest = _parse_byte_list(
            io_commitments["state_before_digest"],
            field_name="io_commitments.state_before_digest",
            exact_len=32,
        ).hex()
        state_after_digest = _parse_byte_list(
            io_commitments["state_after_digest"],
            field_name="io_commitments.state_after_digest",
            exact_len=32,
        ).hex()

        afir_mmr = _validate_exact_keys(
            top["afir_mmr"], _AFIR_MMR_REQUIRED_FIELDS, "AfirMmrBinding"
        )
        afir_receipt_id = _parse_byte_list(
            afir_mmr["receipt_id"], field_name="afir_mmr.receipt_id", exact_len=32
        ).hex()
        afir_receipt = _validate_afir_receipt(afir_mmr["afir_receipt"])
        mmr_root = _parse_byte_list(
            afir_mmr["mmr_root"], field_name="afir_mmr.mmr_root", exact_len=32
        ).hex()
        mmr_leaf_hash = _parse_byte_list(
            afir_mmr["mmr_leaf_hash"], field_name="afir_mmr.mmr_leaf_hash", exact_len=32
        ).hex()
        mmr_inclusion_proof = _validate_mmr_inclusion_proof(afir_mmr["mmr_inclusion_proof"])

        snark = _validate_exact_keys(top["snark"], _SNARK_REQUIRED_FIELDS, "SnarkProofEnvelope")
        proof_scheme = snark["scheme"]
        verifying_key_id = snark["verifying_key_id"]
        if not isinstance(proof_scheme, str):
            raise ValueError("FAIL_CLOSED: campo 'snark.scheme' deve ser string")
        if not isinstance(verifying_key_id, str):
            raise ValueError("FAIL_CLOSED: campo 'snark.verifying_key_id' deve ser string")
        verifying_key_digest = _parse_byte_list(
            snark["verifying_key_digest"],
            field_name="snark.verifying_key_digest",
            exact_len=32,
        ).hex()
        binding_digest = _parse_byte_list(
            snark["public_inputs_digest"],
            field_name="snark.public_inputs_digest",
            exact_len=32,
        ).hex()
        proof_bytes = _parse_byte_list(
            snark["proof_bytes"],
            field_name="snark.proof_bytes",
            max_len=ZKAGENT_MAX_PROOF_BYTES,
        )
        if not proof_bytes:
            raise ValueError("FAIL_CLOSED: snark.proof_bytes deve ser não vazio")

        return cls(
            schema=schema,
            version=version,
            execution_metadata=metadata,
            input_digest=input_digest,
            output_digest=output_digest,
            proof_scheme=proof_scheme,
            verifying_key_id=verifying_key_id,
            proof_bytes=proof_bytes,
            afir_receipt_id=afir_receipt_id,
            mmr_root=mmr_root,
            binding_digest=binding_digest,
            state_before_digest=state_before_digest,
            state_after_digest=state_after_digest,
            afir_receipt=afir_receipt,
            mmr_leaf_hash=mmr_leaf_hash,
            mmr_inclusion_proof=mmr_inclusion_proof,
            verifying_key_digest=verifying_key_digest,
        )


@dataclass(frozen=True)
class ZkAgentVerificationResult:
    """Resultado estruturado da verificação fail-closed de um envelope `.zkagent`."""

    allowed: bool
    reason: str
    checks: dict[str, bool] = field(default_factory=dict)
    envelope_binding_digest: str = ""


@runtime_checkable
class SnarkProofBackend(Protocol):
    """Protocolo de backend criptográfico para verificação de provas SNARK."""

    def verify_snark(
        self,
        *,
        proof_scheme: str,
        verifying_key_id: str,
        verifying_key: bytes,
        public_inputs_digest: bytes,
        proof_bytes: bytes,
    ) -> bool:
        """Verifica a prova SNARK contra a chave de verificação e o digest público vinculado."""
        ...


class ZkAgentVerifier(ABC):
    """Interface abstrata de verificador fail-closed para envelopes `.zkagent`."""

    @abstractmethod
    def verify(
        self,
        envelope: ZkAgentEnvelope,
        *,
        expected_mmr_root: str | None = None,
        mmr_leaves: Sequence[bytes | str] | None = None,
        expected_afir_receipt_id: str | None = None,
    ) -> ZkAgentVerificationResult:
        """Valida estrutura, vínculo AFiR/MMR e prova SNARK em modo fail-closed."""


def package_zkagent_envelope(
    *,
    execution_metadata: Mapping[str, Any],
    proof_scheme: ProofSchemeId | str,
    verifying_key_id: str,
    proof_bytes: bytes,
    afir_receipt_id: str,
    input_payload: bytes | None = None,
    output_payload: bytes | None = None,
    input_digest: str | None = None,
    output_digest: str | None = None,
    mmr_leaves: Sequence[bytes | str] | None = None,
    mmr_root: str | None = None,
    state_before_digest: str | None = None,
    state_after_digest: str | None = None,
    afir_receipt: Mapping[str, Any] | None = None,
    mmr_leaf_hash: str | None = None,
    mmr_inclusion_proof: Mapping[str, Any] | None = None,
    verifying_key_digest: str | None = None,
) -> ZkAgentEnvelope:
    """Empacota uma execução verificável em `ZkAgentEnvelope` reutilizando `compute_ovb_mmr_root`."""
    if _contains_secret_material(execution_metadata):
        raise ZkAgentSecretLeakageError(
            "FAIL_CLOSED: segredo privado detectado em execution_metadata"
        )
    if not _validate_execution_metadata(execution_metadata):
        raise ValueError(
            "FAIL_CLOSED: execution_metadata deve cumprir o schema canônico AgentExecutionMetadata"
        )
    canonical_metadata = _validate_agent_execution_metadata(execution_metadata)

    resolved_input_digest = (
        blake3_digest_hex(input_payload) if input_payload is not None else (input_digest or "")
    ).lower()
    resolved_output_digest = (
        blake3_digest_hex(output_payload) if output_payload is not None else (output_digest or "")
    ).lower()
    if not _is_valid_hex_digest(resolved_input_digest):
        raise ValueError("FAIL_CLOSED: input_digest inválido ou ausente")
    if not _is_valid_hex_digest(resolved_output_digest):
        raise ValueError("FAIL_CLOSED: output_digest inválido ou ausente")

    scheme_str = (
        proof_scheme.value if isinstance(proof_scheme, ProofSchemeId) else str(proof_scheme)
    )
    if scheme_str not in SUPPORTED_ZKAGENT_PROOF_SCHEMES:
        raise ValueError(f"FAIL_CLOSED: proof_scheme não suportado: {scheme_str!r}")

    if (
        not isinstance(verifying_key_id, str)
        or not verifying_key_id.strip()
        or verifying_key_id != verifying_key_id.strip()
    ):
        raise ValueError("FAIL_CLOSED: verifying_key_id ausente ou inválido")

    if not isinstance(proof_bytes, bytes) or not proof_bytes or all(b == 0 for b in proof_bytes):
        raise ValueError("FAIL_CLOSED: proof_bytes deve ser não vazio e não nulo")
    if len(proof_bytes) > ZKAGENT_MAX_PROOF_BYTES:
        raise ValueError(
            f"FAIL_CLOSED: proof_bytes excede limite máximo ({len(proof_bytes)} > {ZKAGENT_MAX_PROOF_BYTES})"
        )

    if not _is_valid_hex_digest(afir_receipt_id):
        raise ValueError("FAIL_CLOSED: afir_receipt_id deve ser hexadecimal de 64 caracteres")
    normalized_afir_id = afir_receipt_id.lower()

    if mmr_leaves is not None:
        if len(mmr_leaves) == 0:
            raise ValueError("FAIL_CLOSED: mmr_leaves não pode ser vazio")
        leaf_set = {_normalize_leaf_hex(leaf) for leaf in mmr_leaves}
        if normalized_afir_id not in leaf_set:
            raise ValueError("FAIL_CLOSED: afir_receipt_id ausente nas folhas MMR fornecidas")
        computed_mmr_root = compute_ovb_mmr_root(mmr_leaves).lower()
        if mmr_root is not None and not hmac.compare_digest(computed_mmr_root, mmr_root.lower()):
            raise ValueError(
                "FAIL_CLOSED: mmr_root fornecido diverge da raiz AKG-MMR-v2 recomputada"
            )
        resolved_mmr_root = computed_mmr_root
    elif mmr_root is not None:
        if not _is_valid_hex_digest(mmr_root):
            raise ValueError("FAIL_CLOSED: mmr_root deve ser hexadecimal de 64 caracteres")
        resolved_mmr_root = mmr_root.lower()
    else:
        raise ValueError("FAIL_CLOSED: mmr_leaves ou mmr_root obrigatório para empacotar .zkagent")

    resolved_state_before = (
        state_before_digest.lower()
        if state_before_digest is not None
        else blake3_digest_hex(
            b"ARKHE:ZKAGENT:STATE_BEFORE:v1\x00" + bytes.fromhex(resolved_input_digest)
        )
    )
    resolved_state_after = (
        state_after_digest.lower()
        if state_after_digest is not None
        else blake3_digest_hex(
            b"ARKHE:ZKAGENT:STATE_AFTER:v1\x00" + bytes.fromhex(resolved_output_digest)
        )
    )
    resolved_vk_digest = (
        verifying_key_digest.lower()
        if verifying_key_digest is not None
        else blake3_digest_hex(verifying_key_id.encode("utf-8"))
    )
    resolved_mmr_leaf_hash = (
        mmr_leaf_hash.lower()
        if mmr_leaf_hash is not None
        else blake3_digest_hex(ZKAGENT_MMR_LEAF_DOMAIN + bytes.fromhex(normalized_afir_id))
    )
    if afir_receipt is not None:
        resolved_afir_receipt = _validate_afir_receipt(afir_receipt)
    else:
        nonce_bytes = bytes.fromhex(
            blake3_digest_hex(b"ARKHE:ZKAGENT:NONCE:v1\x00" + bytes.fromhex(normalized_afir_id))
        )[:16]
        inference_root_bytes = bytes.fromhex(
            blake3_digest_hex(
                b"ARKHE:ZKAGENT:INFERENCE_ROOT:v1\x00" + bytes.fromhex(normalized_afir_id)
            )
        )
        resolved_afir_receipt = {
            "version": 2,
            "session_id": canonical_metadata["session_id"],
            "sequence_number": canonical_metadata["sequence_number"],
            "timestamp": canonical_metadata["executed_at_unix_secs"],
            "nonce": list(nonce_bytes),
            "model_weights_cid": canonical_metadata["model_weights_cid"],
            "input_digest": list(bytes.fromhex(resolved_input_digest)),
            "output_digest": list(bytes.fromhex(resolved_output_digest)),
            "inference_root": list(inference_root_bytes),
            "signer_public_key": [],
            "signature": [],
        }
    if mmr_inclusion_proof is not None:
        resolved_mmr_proof = _validate_mmr_inclusion_proof(mmr_inclusion_proof)
    else:
        total_leaves = len(mmr_leaves) if mmr_leaves is not None else 1
        resolved_mmr_proof = {
            "profile": "AKG-MMR-v2",
            "leaf_index": 0,
            "total_leaves": total_leaves,
            "hashes": [],
            "directions": [],
        }

    binding_digest = compute_zkagent_binding_digest(
        execution_metadata=canonical_metadata,
        input_digest=resolved_input_digest,
        output_digest=resolved_output_digest,
        proof_scheme=scheme_str,
        verifying_key_id=verifying_key_id,
        afir_receipt_id=normalized_afir_id,
        mmr_root=resolved_mmr_root,
    )
    return ZkAgentEnvelope(
        execution_metadata=canonical_metadata,
        input_digest=resolved_input_digest,
        output_digest=resolved_output_digest,
        proof_scheme=scheme_str,
        verifying_key_id=verifying_key_id,
        proof_bytes=proof_bytes,
        afir_receipt_id=normalized_afir_id,
        mmr_root=resolved_mmr_root,
        binding_digest=binding_digest,
        state_before_digest=resolved_state_before,
        state_after_digest=resolved_state_after,
        afir_receipt=resolved_afir_receipt,
        mmr_leaf_hash=resolved_mmr_leaf_hash,
        mmr_inclusion_proof=resolved_mmr_proof,
        verifying_key_digest=resolved_vk_digest,
    )


def encode_zkagent_bytes(envelope: ZkAgentEnvelope) -> bytes:
    """Codifica um `ZkAgentEnvelope` no formato wire canônico (`ARKHE:ZKAGENT:v1` + JSON)."""
    if _contains_secret_material(envelope.execution_metadata):
        raise ZkAgentSecretLeakageError(
            "FAIL_CLOSED: segredo privado detectado ao codificar pacote .zkagent"
        )
    if not envelope.proof_bytes or all(b == 0 for b in envelope.proof_bytes):
        raise ValueError("FAIL_CLOSED: proof_bytes vazio ou nulo ao codificar pacote .zkagent")
    if len(envelope.proof_bytes) > ZKAGENT_MAX_PROOF_BYTES:
        raise ValueError(
            f"FAIL_CLOSED: proof_bytes excede limite máximo ({len(envelope.proof_bytes)} > {ZKAGENT_MAX_PROOF_BYTES})"
        )

    envelope_bytes = _canonical_json_bytes(envelope.to_dict())
    wire = ZKAGENT_MAGIC + envelope_bytes
    if len(wire) > ZKAGENT_ENVELOPE_MAX_BYTES:
        raise ValueError(
            f"FAIL_CLOSED: envelope .zkagent excede limite máximo ({len(wire)} > {ZKAGENT_ENVELOPE_MAX_BYTES})"
        )
    return wire


def decode_zkagent_bytes(data: bytes) -> ZkAgentEnvelope:
    """Decodifica e valida em modo fail-closed um envelope wire `.zkagent` (`ARKHE:ZKAGENT:v1`)."""
    if not isinstance(data, (bytes, bytearray)):
        raise ValueError("FAIL_CLOSED: entrada .zkagent deve ser bytes")
    raw = bytes(data)
    if len(raw) > ZKAGENT_ENVELOPE_MAX_BYTES:
        raise ValueError(
            f"FAIL_CLOSED: envelope .zkagent excede limite máximo ({len(raw)} > {ZKAGENT_ENVELOPE_MAX_BYTES})"
        )
    if not raw.startswith(ZKAGENT_MAGIC):
        raise ValueError("FAIL_CLOSED: cabeçalho mágico `.zkagent` inválido")

    envelope_text = raw[len(ZKAGENT_MAGIC) :].decode("utf-8")
    if "arkhe-secret/v1" in envelope_text or '"seed_hex"' in envelope_text:
        raise ZkAgentSecretLeakageError(
            "FAIL_CLOSED: segredo privado detectado no payload do pacote .zkagent"
        )

    parsed = _strict_json_loads(envelope_text)

    if _contains_secret_material(parsed):
        raise ZkAgentSecretLeakageError(
            "FAIL_CLOSED: segredo privado detectado no conteúdo do pacote .zkagent"
        )

    return ZkAgentEnvelope.from_dict(parsed)


def write_zkagent_package(envelope: ZkAgentEnvelope, path: Path) -> Path:
    """Grava um pacote `.zkagent` determinístico no formato canônico `ARKHE:ZKAGENT:v1` + JSON."""
    wire = encode_zkagent_bytes(envelope)
    out_path = Path(path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(wire)
    return out_path


def read_zkagent_package(path: Path) -> ZkAgentEnvelope:
    """Lê e valida a integridade estrutural de um pacote `.zkagent` (`ARKHE:ZKAGENT:v1`) em modo fail-closed."""
    pkg_path = Path(path)
    if not pkg_path.is_file():
        raise ValueError(f"FAIL_CLOSED: arquivo .zkagent não encontrado: {pkg_path}")
    return decode_zkagent_bytes(pkg_path.read_bytes())


class DefaultZkAgentVerifier(ZkAgentVerifier):
    """Verificador fail-closed para envelopes e pacotes `.zkagent` vinculados a AFiR/MMR."""

    def __init__(
        self,
        *,
        verifying_keys: Mapping[str, bytes],
        snark_backend: SnarkProofBackend | None,
        supported_schemes: frozenset[str] = SUPPORTED_ZKAGENT_PROOF_SCHEMES,
    ) -> None:
        self._verifying_keys: dict[str, bytes] = {
            key_id: bytes(key_bytes)
            for key_id, key_bytes in verifying_keys.items()
            if isinstance(key_id, str)
            and key_id.strip()
            and isinstance(key_bytes, (bytes, bytearray))
            and len(key_bytes) > 0
        }
        self._snark_backend = snark_backend
        self._supported_schemes = frozenset(supported_schemes)

    def verify(
        self,
        envelope: ZkAgentEnvelope,
        *,
        expected_mmr_root: str | None = None,
        mmr_leaves: Sequence[bytes | str] | None = None,
        expected_afir_receipt_id: str | None = None,
    ) -> ZkAgentVerificationResult:
        """Valida estrutura, não-vazio, esquema, VK, vínculo AFiR/MMR e prova SNARK."""
        checks: dict[str, bool] = {
            "structure_ok": False,
            "no_secret_leakage": False,
            "proof_non_empty": False,
            "proof_scheme_supported": False,
            "verifying_key_present": False,
            "verifying_key_trusted": False,
            "afir_receipt_id_valid": False,
            "mmr_root_valid": False,
            "binding_digest_ok": False,
            "afir_mmr_binding_ok": False,
            "snark_proof_ok": False,
        }

        if not isinstance(envelope, ZkAgentEnvelope):
            return ZkAgentVerificationResult(False, REJECTED_INVALID_ENVELOPE, checks)

        if _contains_secret_material(envelope.execution_metadata):
            return ZkAgentVerificationResult(False, REJECTED_SECRET_LEAKAGE, checks)
        checks["no_secret_leakage"] = True

        structure_ok = (
            envelope.schema == ZKAGENT_ENVELOPE_SCHEMA
            and not isinstance(envelope.version, bool)
            and envelope.version == ZKAGENT_FORMAT_VERSION
            and _validate_execution_metadata(envelope.execution_metadata)
            and _is_valid_hex_digest(envelope.input_digest)
            and _is_valid_hex_digest(envelope.output_digest)
            and _is_valid_hex_digest(envelope.binding_digest)
        )
        checks["structure_ok"] = structure_ok
        if not structure_ok:
            return ZkAgentVerificationResult(False, REJECTED_INVALID_ENVELOPE, checks)

        proof_non_empty = (
            isinstance(envelope.proof_bytes, bytes)
            and 0 < len(envelope.proof_bytes) <= ZKAGENT_MAX_PROOF_BYTES
            and any(b != 0 for b in envelope.proof_bytes)
        )
        checks["proof_non_empty"] = proof_non_empty
        if not proof_non_empty:
            return ZkAgentVerificationResult(False, REJECTED_EMPTY_PROOF, checks)

        scheme_ok = (
            isinstance(envelope.proof_scheme, str)
            and envelope.proof_scheme in self._supported_schemes
        )
        checks["proof_scheme_supported"] = scheme_ok
        if not scheme_ok:
            return ZkAgentVerificationResult(False, REJECTED_UNSUPPORTED_PROOF_SCHEME, checks)

        vk_present = (
            isinstance(envelope.verifying_key_id, str)
            and bool(envelope.verifying_key_id.strip())
            and envelope.verifying_key_id == envelope.verifying_key_id.strip()
        )
        checks["verifying_key_present"] = vk_present
        if not vk_present:
            return ZkAgentVerificationResult(False, REJECTED_MISSING_VERIFYING_KEY, checks)

        verifying_key = self._verifying_keys.get(envelope.verifying_key_id)
        checks["verifying_key_trusted"] = verifying_key is not None
        if verifying_key is None:
            return ZkAgentVerificationResult(False, REJECTED_UNKNOWN_VERIFYING_KEY, checks)

        afir_valid = _is_valid_hex_digest(envelope.afir_receipt_id)
        checks["afir_receipt_id_valid"] = afir_valid
        if not afir_valid:
            return ZkAgentVerificationResult(False, REJECTED_INVALID_AFIR_RECEIPT_ID, checks)

        mmr_valid = _is_valid_hex_digest(envelope.mmr_root)
        checks["mmr_root_valid"] = mmr_valid
        if not mmr_valid:
            return ZkAgentVerificationResult(False, REJECTED_INVALID_MMR_ROOT, checks)

        expected_binding = compute_zkagent_binding_digest(
            schema=envelope.schema,
            version=envelope.version,
            execution_metadata=envelope.execution_metadata,
            input_digest=envelope.input_digest,
            output_digest=envelope.output_digest,
            proof_scheme=envelope.proof_scheme,
            verifying_key_id=envelope.verifying_key_id,
            afir_receipt_id=envelope.afir_receipt_id,
            mmr_root=envelope.mmr_root,
        )
        binding_ok = hmac.compare_digest(envelope.binding_digest.lower(), expected_binding)
        checks["binding_digest_ok"] = binding_ok
        if not binding_ok:
            return ZkAgentVerificationResult(
                False,
                REJECTED_AFIR_MMR_BINDING_MISMATCH,
                checks,
                envelope_binding_digest=expected_binding,
            )

        if mmr_leaves is None and expected_mmr_root is None:
            return ZkAgentVerificationResult(
                False,
                REJECTED_MISSING_MMR_ANCHOR,
                checks,
                envelope_binding_digest=expected_binding,
            )

        afir_lower = envelope.afir_receipt_id.lower()
        mmr_lower = envelope.mmr_root.lower()

        if expected_afir_receipt_id is not None:
            if not _is_valid_hex_digest(expected_afir_receipt_id) or not hmac.compare_digest(
                afir_lower, expected_afir_receipt_id.lower()
            ):
                return ZkAgentVerificationResult(
                    False,
                    REJECTED_AFIR_MMR_BINDING_MISMATCH,
                    checks,
                    envelope_binding_digest=expected_binding,
                )

        if mmr_leaves is not None:
            if len(mmr_leaves) == 0:
                return ZkAgentVerificationResult(
                    False,
                    REJECTED_AFIR_MMR_BINDING_MISMATCH,
                    checks,
                    envelope_binding_digest=expected_binding,
                )
            leaf_set = {_normalize_leaf_hex(leaf) for leaf in mmr_leaves}
            if afir_lower not in leaf_set:
                return ZkAgentVerificationResult(
                    False,
                    REJECTED_AFIR_MMR_BINDING_MISMATCH,
                    checks,
                    envelope_binding_digest=expected_binding,
                )
            computed_mmr_root = compute_ovb_mmr_root(mmr_leaves).lower()
            if not hmac.compare_digest(mmr_lower, computed_mmr_root):
                return ZkAgentVerificationResult(
                    False,
                    REJECTED_AFIR_MMR_BINDING_MISMATCH,
                    checks,
                    envelope_binding_digest=expected_binding,
                )
            if expected_mmr_root is not None and not hmac.compare_digest(
                computed_mmr_root, expected_mmr_root.lower()
            ):
                return ZkAgentVerificationResult(
                    False,
                    REJECTED_AFIR_MMR_BINDING_MISMATCH,
                    checks,
                    envelope_binding_digest=expected_binding,
                )
        elif expected_mmr_root is not None:
            if not _is_valid_hex_digest(expected_mmr_root) or not hmac.compare_digest(
                mmr_lower, expected_mmr_root.lower()
            ):
                return ZkAgentVerificationResult(
                    False,
                    REJECTED_AFIR_MMR_BINDING_MISMATCH,
                    checks,
                    envelope_binding_digest=expected_binding,
                )

        checks["afir_mmr_binding_ok"] = True

        if self._snark_backend is None:
            return ZkAgentVerificationResult(
                False,
                REJECTED_MISSING_SNARK_BACKEND,
                checks,
                envelope_binding_digest=expected_binding,
            )

        try:
            snark_ok = (
                self._snark_backend.verify_snark(
                    proof_scheme=envelope.proof_scheme,
                    verifying_key_id=envelope.verifying_key_id,
                    verifying_key=verifying_key,
                    public_inputs_digest=bytes.fromhex(expected_binding),
                    proof_bytes=envelope.proof_bytes,
                )
                is True
            )
        except Exception:
            snark_ok = False

        checks["snark_proof_ok"] = snark_ok
        if not snark_ok:
            return ZkAgentVerificationResult(
                False,
                REJECTED_INVALID_SNARK_PROOF,
                checks,
                envelope_binding_digest=expected_binding,
            )

        return ZkAgentVerificationResult(
            True,
            ZKAGENT_APPROVED,
            checks,
            envelope_binding_digest=expected_binding,
        )

    def verify_package(
        self,
        path: Path,
        *,
        expected_mmr_root: str | None = None,
        mmr_leaves: Sequence[bytes | str] | None = None,
        expected_afir_receipt_id: str | None = None,
    ) -> ZkAgentVerificationResult:
        """Lê um arquivo `.zkagent` e executa verificação fail-closed completa."""
        try:
            envelope = read_zkagent_package(path)
        except ZkAgentSecretLeakageError:
            return ZkAgentVerificationResult(
                False,
                REJECTED_SECRET_LEAKAGE,
                {"no_secret_leakage": False},
            )
        except (ValueError, OSError, UnicodeDecodeError):
            return ZkAgentVerificationResult(
                False,
                REJECTED_INVALID_ENVELOPE,
                {"structure_ok": False},
            )

        return self.verify(
            envelope,
            expected_mmr_root=expected_mmr_root,
            mmr_leaves=mmr_leaves,
            expected_afir_receipt_id=expected_afir_receipt_id,
        )


__all__ = [
    "DefaultZkAgentVerifier",
    "REJECTED_AFIR_MMR_BINDING_MISMATCH",
    "REJECTED_EMPTY_PROOF",
    "REJECTED_INVALID_AFIR_RECEIPT_ID",
    "REJECTED_INVALID_ENVELOPE",
    "REJECTED_INVALID_MMR_ROOT",
    "REJECTED_INVALID_SNARK_PROOF",
    "REJECTED_MISSING_MMR_ANCHOR",
    "REJECTED_MISSING_SNARK_BACKEND",
    "REJECTED_MISSING_VERIFYING_KEY",
    "REJECTED_SECRET_LEAKAGE",
    "REJECTED_UNKNOWN_VERIFYING_KEY",
    "REJECTED_UNSUPPORTED_PROOF_SCHEME",
    "SUPPORTED_ZKAGENT_PROOF_SCHEMES",
    "ZKAGENT_APPROVED",
    "ZKAGENT_BINDING_DOMAIN",
    "ZKAGENT_ENVELOPE_MAX_BYTES",
    "ZKAGENT_ENVELOPE_SCHEMA",
    "ZKAGENT_FORMAT_VERSION",
    "ZKAGENT_MAGIC",
    "ZKAGENT_MAX_PROOF_BYTES",
    "ZKAGENT_MMR_LEAF_DOMAIN",
    "ZKAGENT_PACKAGE_EXTENSION",
    "ZKAGENT_RECEIPT_ID_DOMAIN",
    "ZKAGENT_STATEMENT_DOMAIN",
    "SnarkProofBackend",
    "ZkAgentEnvelope",
    "ZkAgentSecretLeakageError",
    "ZkAgentVerificationResult",
    "ZkAgentVerifier",
    "blake3_digest_hex",
    "compute_zkagent_binding_digest",
    "compute_zkagent_statement_digest",
    "decode_zkagent_bytes",
    "encode_zkagent_bytes",
    "package_zkagent_envelope",
    "read_zkagent_package",
    "write_zkagent_package",
]
