"""Contratos imutáveis e enumeração de erros fail-closed para contêineres `.rvf` e `.rvqs`.

Define a interface canônica de empacotamento portátil de evidências da Fase F1 em
`rafael-arkhe/arkhe-chain`, integrando:
- Manifesto F1 (`arkhe_runtime.experiment_contract.ExperimentManifest`);
- Cadeia de recibos AFiR/MMR (`AnchoredReceipt` / `compute_mmr_root`);
- Verificador offline em WebAssembly (`verification/artifacts/arkhe_verify_invariants.wasm`)
  ancorado por digest SHA-256;
- Cabeçalho binário fixo de 64 bytes `RvqsHeader` (`RVQS\\x00\\x01`, versão, flags,
  tamanho do payload, bytes reservados zerados e SHA-256 de 32 bytes).
"""

from __future__ import annotations

import struct
from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from types import MappingProxyType
from typing import Any, Protocol, runtime_checkable

RVF_SCHEMA_VERSION: str = "arkhe.rvf.container.v1"
RVF_FORMAT_TAG: str = "RVF"

RVQS_MAGIC: bytes = b"RVQS\x00\x01"
RVQS_VERSION_V1: int = 1
RVQS_SUPPORTED_VERSIONS: frozenset[int] = frozenset({RVQS_VERSION_V1})
RVQS_HEADER_SIZE: int = 64
RVQS_RESERVED_SIZE: int = 12
RVQS_SHA256_SIZE: int = 32
RVQS_HEADER_STRUCT_FORMAT: str = ">6sHIQ12s32s"

RVQS_FLAG_OFFLINE_WASM_VERIFIER: int = 0x0000_0001
RVQS_FLAG_AFIR_MMR_CHAIN: int = 0x0000_0002
RVQS_FLAG_F1_MANIFEST: int = 0x0000_0004
RVQS_REQUIRED_FLAGS_V1: int = (
    RVQS_FLAG_OFFLINE_WASM_VERIFIER | RVQS_FLAG_AFIR_MMR_CHAIN | RVQS_FLAG_F1_MANIFEST
)
RVQS_KNOWN_FLAGS_MASK: int = RVQS_REQUIRED_FLAGS_V1

WASM_BINARY_MAGIC: bytes = b"\x00asm"
DEFAULT_OFFLINE_WASM_REL_PATH: str = "verification/artifacts/arkhe_verify_invariants.wasm"
DEFAULT_OFFLINE_WASM_MANIFEST_REL_PATH: str = (
    "verification/artifacts/arkhe_verify_invariants.sha256.json"
)
REPO_ROOT_PATH: Path = Path(__file__).resolve().parents[3]
DEFAULT_OFFLINE_WASM_PATH: Path = REPO_ROOT_PATH / DEFAULT_OFFLINE_WASM_REL_PATH
DEFAULT_OFFLINE_WASM_MANIFEST_PATH: Path = REPO_ROOT_PATH / DEFAULT_OFFLINE_WASM_MANIFEST_REL_PATH

assert struct.calcsize(RVQS_HEADER_STRUCT_FORMAT) == RVQS_HEADER_SIZE


class RvfRvqsErrorCode(str, Enum):
    """Códigos determinísticos de rejeição fail-closed para `.rvf` e `.rvqs`."""

    INVALID_MAGIC = "invalid_magic"
    UNSUPPORTED_VERSION = "unsupported_version"
    INVALID_HEADER_SIZE = "invalid_header_size"
    UNKNOWN_FLAGS = "unknown_flags"
    INVALID_FLAGS = "invalid_flags"
    NON_ZERO_RESERVED = "non_zero_reserved"
    PAYLOAD_TRUNCATED = "payload_truncated"
    PAYLOAD_TRAILING_BYTES = "payload_trailing_bytes"
    PAYLOAD_SIZE_MISMATCH = "payload_size_mismatch"
    PAYLOAD_SHA256_MISMATCH = "payload_sha256_mismatch"
    INVALID_CONTAINER_ENCODING = "invalid_container_encoding"
    UNSUPPORTED_SCHEMA_VERSION = "unsupported_schema_version"
    MISSING_F1_MANIFEST = "missing_f1_manifest"
    INVALID_F1_MANIFEST = "invalid_f1_manifest"
    F1_MANIFEST_DIGEST_MISMATCH = "f1_manifest_digest_mismatch"
    MISSING_AFIR_MMR_RECEIPTS = "missing_afir_mmr_receipts"
    INVALID_AFIR_MMR_RECEIPT = "invalid_afir_mmr_receipt"
    MMR_ROOT_MISMATCH = "mmr_root_mismatch"
    MISSING_WASM_VERIFIER = "missing_wasm_verifier"
    INVALID_WASM_BINARY = "invalid_wasm_binary"
    WASM_DIGEST_MISMATCH = "wasm_digest_mismatch"
    CONTAINER_DIGEST_MISMATCH = "container_digest_mismatch"
    IO_ERROR = "io_error"


class RvfRvqsContractError(ValueError):
    """Exceção fail-closed disparada em qualquer violação de contrato `.rvf`/`.rvqs`."""

    def __init__(
        self,
        message: str,
        *,
        code: RvfRvqsErrorCode,
        details: Mapping[str, Any] | None = None,
    ) -> None:
        super().__init__(f"FAIL_CLOSED:{code.value}: {message}")
        self.code = code
        self.reason = code.value
        self.details: Mapping[str, Any] = (
            MappingProxyType(dict(details)) if details else MappingProxyType({})
        )


def _require_non_empty_text(value: Any, field_name: str, code: RvfRvqsErrorCode) -> str:
    if not isinstance(value, str) or not value.strip():
        raise RvfRvqsContractError(
            f"Campo obrigatório '{field_name}' ausente ou vazio.",
            code=code,
            details={"field": field_name},
        )
    return value.strip()


def _require_strict_non_neg_int(value: Any, field_name: str, code: RvfRvqsErrorCode) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise RvfRvqsContractError(
            f"Campo inteiro não negativo '{field_name}' inválido: {value!r}.",
            code=code,
            details={"field": field_name},
        )
    return int(value)


def _require_hex64(value: Any, field_name: str, code: RvfRvqsErrorCode) -> str:
    if not isinstance(value, str) or len(value) != 64 or value != value.lower():
        raise RvfRvqsContractError(
            f"Campo '{field_name}' deve ser digest hexadecimal minúsculo de 64 caracteres.",
            code=code,
            details={"field": field_name},
        )
    try:
        bytes.fromhex(value)
    except ValueError as exc:
        raise RvfRvqsContractError(
            f"Campo '{field_name}' contém caracteres hexadecimais inválidos.",
            code=code,
            details={"field": field_name},
        ) from exc
    return value


def _require_bytes32_hex(
    value: Any,
    field_name: str,
    code: RvfRvqsErrorCode,
    *,
    allow_zero: bool = True,
) -> str:
    if not isinstance(value, str):
        raise RvfRvqsContractError(
            f"Campo bytes32 '{field_name}' deve ser string hexadecimal.",
            code=code,
            details={"field": field_name},
        )
    raw = value.strip().lower()
    if raw.startswith("0x"):
        raw = raw[2:]
    if len(raw) != 64:
        raise RvfRvqsContractError(
            f"Campo bytes32 '{field_name}' exige exatamente 64 caracteres hexadecimais.",
            code=code,
            details={"field": field_name, "length": len(raw)},
        )
    try:
        bytes.fromhex(raw)
    except ValueError as exc:
        raise RvfRvqsContractError(
            f"Campo bytes32 '{field_name}' contém bytes hexadecimais inválidos.",
            code=code,
            details={"field": field_name},
        ) from exc
    if not allow_zero and raw == ("00" * 32):
        raise RvfRvqsContractError(
            f"Campo bytes32 '{field_name}' não pode ser totalmente nulo.",
            code=code,
            details={"field": field_name},
        )
    return "0x" + raw


@dataclass(frozen=True)
class RvqsHeader:
    """Cabeçalho binário fixo de 64 bytes do formato `.rvqs`.

    Layout big-endian (`>6sHIQ12s32s`, 64 bytes exatos):
    - `magic` (6 bytes): `b"RVQS\\x00\\x01"`
    - `version` (2 bytes, `uint16`): versão do formato (`1`)
    - `flags` (4 bytes, `uint32`): bitmask de seções obrigatórias presentes
    - `payload_length` (8 bytes, `uint64`): tamanho exato em bytes do payload `.rvf`
    - `reserved` (12 bytes): reservado para extensões futuras (deve ser `b"\\x00" * 12`)
    - `payload_sha256` (32 bytes): digest SHA-256 binário do payload `.rvf`
    """

    magic: bytes = RVQS_MAGIC
    version: int = RVQS_VERSION_V1
    flags: int = RVQS_REQUIRED_FLAGS_V1
    payload_length: int = 0
    payload_sha256: bytes = b""
    reserved: bytes = b"\x00" * RVQS_RESERVED_SIZE

    def __post_init__(self) -> None:
        self.validate()

    @property
    def payload_sha256_hex(self) -> str:
        """Retorna o digest SHA-256 do payload em hexadecimal minúsculo (64 caracteres)."""
        return self.payload_sha256.hex()

    def validate(self) -> None:
        """Valida de forma fail-closed todos os campos do cabeçalho de 64 bytes."""
        if not isinstance(self.magic, bytes) or self.magic != RVQS_MAGIC:
            raise RvfRvqsContractError(
                f"Magic inválido no cabeçalho RVQS: esperado {RVQS_MAGIC!r}, obtido {self.magic!r}.",
                code=RvfRvqsErrorCode.INVALID_MAGIC,
            )
        if (
            isinstance(self.version, bool)
            or not isinstance(self.version, int)
            or self.version not in RVQS_SUPPORTED_VERSIONS
        ):
            raise RvfRvqsContractError(
                f"Versão RVQS não suportada: {self.version!r}.",
                code=RvfRvqsErrorCode.UNSUPPORTED_VERSION,
                details={"version": self.version},
            )
        if isinstance(self.flags, bool) or not isinstance(self.flags, int) or self.flags < 0:
            raise RvfRvqsContractError(
                f"Campo flags RVQS inválido: {self.flags!r}.",
                code=RvfRvqsErrorCode.INVALID_FLAGS,
            )
        if self.flags > 0xFFFF_FFFF or (self.flags & ~RVQS_KNOWN_FLAGS_MASK) != 0:
            raise RvfRvqsContractError(
                f"Flags desconhecidas no cabeçalho RVQS: 0x{self.flags:08x}.",
                code=RvfRvqsErrorCode.UNKNOWN_FLAGS,
                details={"flags": self.flags},
            )
        if (self.flags & RVQS_REQUIRED_FLAGS_V1) != RVQS_REQUIRED_FLAGS_V1:
            raise RvfRvqsContractError(
                "Flags obrigatórias ausentes no cabeçalho RVQS v1 "
                f"(obtido=0x{self.flags:08x}, exigido=0x{RVQS_REQUIRED_FLAGS_V1:08x}).",
                code=RvfRvqsErrorCode.INVALID_FLAGS,
                details={"flags": self.flags, "required_flags": RVQS_REQUIRED_FLAGS_V1},
            )
        if (
            isinstance(self.payload_length, bool)
            or not isinstance(self.payload_length, int)
            or self.payload_length <= 0
            or self.payload_length > 0xFFFF_FFFF_FFFF_FFFF
        ):
            raise RvfRvqsContractError(
                f"payload_length inválido no cabeçalho RVQS: {self.payload_length!r}.",
                code=RvfRvqsErrorCode.PAYLOAD_SIZE_MISMATCH,
                details={"payload_length": self.payload_length},
            )
        if (
            not isinstance(self.reserved, bytes)
            or len(self.reserved) != RVQS_RESERVED_SIZE
            or any(byte != 0 for byte in self.reserved)
        ):
            raise RvfRvqsContractError(
                "Bytes reservados do cabeçalho RVQS devem ser exatamente 12 bytes zerados.",
                code=RvfRvqsErrorCode.NON_ZERO_RESERVED,
            )
        if (
            not isinstance(self.payload_sha256, bytes)
            or len(self.payload_sha256) != RVQS_SHA256_SIZE
        ):
            raise RvfRvqsContractError(
                "payload_sha256 no cabeçalho RVQS deve conter exatamente 32 bytes.",
                code=RvfRvqsErrorCode.PAYLOAD_SHA256_MISMATCH,
            )


@dataclass(frozen=True)
class RvfAfirMmrReceiptEntry:
    """Entrada imutável e normalizada de recibo AFiR/MMR dentro do contêiner `.rvf`."""

    receipt_hash: str
    parent_hash: str
    mmr_root: str
    sequence: int
    kind: str = "ActionGateReceipt"
    payload_digest: str | None = None
    signature_scheme: str | None = None

    def __post_init__(self) -> None:
        receipt_hash = _require_bytes32_hex(
            self.receipt_hash,
            "receipt_hash",
            RvfRvqsErrorCode.INVALID_AFIR_MMR_RECEIPT,
            allow_zero=False,
        )
        parent_hash = _require_bytes32_hex(
            self.parent_hash,
            "parent_hash",
            RvfRvqsErrorCode.INVALID_AFIR_MMR_RECEIPT,
            allow_zero=True,
        )
        mmr_root = _require_bytes32_hex(
            self.mmr_root,
            "mmr_root",
            RvfRvqsErrorCode.INVALID_AFIR_MMR_RECEIPT,
            allow_zero=False,
        )
        sequence = _require_strict_non_neg_int(
            self.sequence,
            "sequence",
            RvfRvqsErrorCode.INVALID_AFIR_MMR_RECEIPT,
        )
        kind = _require_non_empty_text(
            self.kind,
            "kind",
            RvfRvqsErrorCode.INVALID_AFIR_MMR_RECEIPT,
        )
        payload_digest = (
            _require_hex64(
                self.payload_digest,
                "payload_digest",
                RvfRvqsErrorCode.INVALID_AFIR_MMR_RECEIPT,
            )
            if self.payload_digest is not None
            else None
        )
        signature_scheme = (
            _require_non_empty_text(
                self.signature_scheme,
                "signature_scheme",
                RvfRvqsErrorCode.INVALID_AFIR_MMR_RECEIPT,
            )
            if self.signature_scheme is not None
            else None
        )
        object.__setattr__(self, "receipt_hash", receipt_hash)
        object.__setattr__(self, "parent_hash", parent_hash)
        object.__setattr__(self, "mmr_root", mmr_root)
        object.__setattr__(self, "sequence", sequence)
        object.__setattr__(self, "kind", kind)
        object.__setattr__(self, "payload_digest", payload_digest)
        object.__setattr__(self, "signature_scheme", signature_scheme)

    def to_canonical_dict(self) -> dict[str, Any]:
        """Serializa o recibo AFiR/MMR em dicionário canônico determinístico."""
        data: dict[str, Any] = {
            "kind": self.kind,
            "mmr_root": self.mmr_root,
            "parent_hash": self.parent_hash,
            "receipt_hash": self.receipt_hash,
            "sequence": self.sequence,
        }
        if self.payload_digest is not None:
            data["payload_digest"] = self.payload_digest
        if self.signature_scheme is not None:
            data["signature_scheme"] = self.signature_scheme
        return data


@dataclass(frozen=True)
class RvfWasmVerifierSection:
    """Seção obrigatória do verificador offline `.wasm` e seu digest SHA-256."""

    artifact_path: str
    sha256: str
    wasm_bytes: bytes
    abi_version: int | None = None
    trusted_base_sha256: str | None = None

    def __post_init__(self) -> None:
        artifact_path = _require_non_empty_text(
            self.artifact_path,
            "artifact_path",
            RvfRvqsErrorCode.MISSING_WASM_VERIFIER,
        )
        sha256 = _require_hex64(
            self.sha256,
            "wasm_verifier.sha256",
            RvfRvqsErrorCode.WASM_DIGEST_MISMATCH,
        )
        if not isinstance(self.wasm_bytes, bytes) or len(self.wasm_bytes) < len(WASM_BINARY_MAGIC):
            raise RvfRvqsContractError(
                "Payload binário do verificador .wasm ausente ou menor que 4 bytes.",
                code=RvfRvqsErrorCode.INVALID_WASM_BINARY,
            )
        if not self.wasm_bytes.startswith(WASM_BINARY_MAGIC):
            raise RvfRvqsContractError(
                "Binário .wasm inválido: magia WebAssembly '\\x00asm' ausente.",
                code=RvfRvqsErrorCode.INVALID_WASM_BINARY,
            )
        abi_version = (
            _require_strict_non_neg_int(
                self.abi_version,
                "abi_version",
                RvfRvqsErrorCode.INVALID_WASM_BINARY,
            )
            if self.abi_version is not None
            else None
        )
        trusted_base_sha256 = (
            _require_hex64(
                self.trusted_base_sha256,
                "trusted_base_sha256",
                RvfRvqsErrorCode.WASM_DIGEST_MISMATCH,
            )
            if self.trusted_base_sha256 is not None
            else None
        )
        object.__setattr__(self, "artifact_path", artifact_path)
        object.__setattr__(self, "sha256", sha256)
        object.__setattr__(self, "abi_version", abi_version)
        object.__setattr__(self, "trusted_base_sha256", trusted_base_sha256)

    def to_canonical_metadata_dict(self) -> dict[str, Any]:
        """Serializa metadados determinísticos do verificador `.wasm` (sem bytes brutos)."""
        data: dict[str, Any] = {
            "artifact_path": self.artifact_path,
            "sha256": self.sha256,
            "wasm_size_bytes": len(self.wasm_bytes),
        }
        if self.abi_version is not None:
            data["abi_version"] = self.abi_version
        if self.trusted_base_sha256 is not None:
            data["trusted_base_sha256"] = self.trusted_base_sha256
        return data


@dataclass(frozen=True)
class RvfContainerContract:
    """Contrato imutável do contêiner portátil `.rvf`.

    Exige de forma fail-closed as três seções obrigatórias:
    1. Manifesto canônico F1 (`f1_manifest` + `f1_manifest_digest`);
    2. Recibos AFiR/MMR encadeados (`afir_mmr_receipts` + `mmr_root`);
    3. Verificador offline `.wasm` (`wasm_verifier` com payload binário e SHA-256).
    """

    container_id: str
    f1_manifest: Mapping[str, Any]
    f1_manifest_digest: str
    afir_mmr_receipts: tuple[RvfAfirMmrReceiptEntry, ...]
    mmr_root: str
    wasm_verifier: RvfWasmVerifierSection
    created_at: int
    schema_version: str = RVF_SCHEMA_VERSION
    metadata: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.schema_version != RVF_SCHEMA_VERSION:
            raise RvfRvqsContractError(
                f"schema_version .rvf não suportada: {self.schema_version!r}.",
                code=RvfRvqsErrorCode.UNSUPPORTED_SCHEMA_VERSION,
                details={"schema_version": self.schema_version},
            )
        container_id = _require_non_empty_text(
            self.container_id,
            "container_id",
            RvfRvqsErrorCode.INVALID_CONTAINER_ENCODING,
        )
        if not isinstance(self.f1_manifest, Mapping) or not self.f1_manifest:
            raise RvfRvqsContractError(
                "Seção obrigatória 'f1_manifest' ausente ou vazia no contêiner .rvf.",
                code=RvfRvqsErrorCode.MISSING_F1_MANIFEST,
            )
        f1_manifest_digest = _require_hex64(
            self.f1_manifest_digest,
            "f1_manifest_digest",
            RvfRvqsErrorCode.F1_MANIFEST_DIGEST_MISMATCH,
        )
        if (
            not isinstance(self.afir_mmr_receipts, tuple)
            or not self.afir_mmr_receipts
            or not all(isinstance(r, RvfAfirMmrReceiptEntry) for r in self.afir_mmr_receipts)
        ):
            raise RvfRvqsContractError(
                "Seção obrigatória 'afir_mmr_receipts' deve ser tupla não vazia de RvfAfirMmrReceiptEntry.",
                code=RvfRvqsErrorCode.MISSING_AFIR_MMR_RECEIPTS,
            )
        mmr_root = _require_bytes32_hex(
            self.mmr_root,
            "mmr_root",
            RvfRvqsErrorCode.MMR_ROOT_MISMATCH,
            allow_zero=False,
        )
        if not isinstance(self.wasm_verifier, RvfWasmVerifierSection):
            raise RvfRvqsContractError(
                "Seção obrigatória 'wasm_verifier' ausente ou inválida no contêiner .rvf.",
                code=RvfRvqsErrorCode.MISSING_WASM_VERIFIER,
            )
        created_at = _require_strict_non_neg_int(
            self.created_at,
            "created_at",
            RvfRvqsErrorCode.INVALID_CONTAINER_ENCODING,
        )
        if not isinstance(self.metadata, Mapping):
            raise RvfRvqsContractError(
                "Campo 'metadata' do contêiner .rvf deve ser um mapeamento.",
                code=RvfRvqsErrorCode.INVALID_CONTAINER_ENCODING,
            )
        object.__setattr__(self, "container_id", container_id)
        object.__setattr__(self, "f1_manifest", MappingProxyType(dict(self.f1_manifest)))
        object.__setattr__(self, "f1_manifest_digest", f1_manifest_digest)
        object.__setattr__(self, "mmr_root", mmr_root)
        object.__setattr__(self, "created_at", created_at)
        object.__setattr__(self, "metadata", MappingProxyType(dict(self.metadata)))


@runtime_checkable
class RvfRvqsCodecProtocol(Protocol):
    """Protocolo canônico de empacotamento, leitura e validação fail-closed `.rvf`/`.rvqs`."""

    def encode_rvqs_header(self, header: RvqsHeader) -> bytes: ...

    def decode_rvqs_header(self, raw: bytes) -> RvqsHeader: ...

    def pack_rvf(self, contract: RvfContainerContract) -> bytes: ...

    def unpack_rvf(
        self,
        raw: bytes,
        *,
        expected_wasm_sha256: str | None = None,
    ) -> RvfContainerContract: ...

    def pack_rvqs(
        self,
        contract: RvfContainerContract,
        *,
        flags: int = RVQS_REQUIRED_FLAGS_V1,
    ) -> bytes: ...

    def unpack_rvqs(
        self,
        raw: bytes,
        *,
        expected_wasm_sha256: str | None = None,
    ) -> tuple[RvqsHeader, RvfContainerContract]: ...
