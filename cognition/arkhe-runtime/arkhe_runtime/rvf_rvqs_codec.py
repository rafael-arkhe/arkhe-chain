"""Codecs determinísticos e validação fail-closed para contêineres `.rvf` e `.rvqs`.

Integra o manifesto canônico da Fase F1 (`arkhe_runtime.experiment_contract`),
a cadeia de recibos AFiR/MMR (`arkhe_runtime.episodic_memory` / `wormgraph_client`)
e o verificador offline `verification/artifacts/arkhe_verify_invariants.wasm`.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import struct
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from arkhe_runtime.episodic_memory import (
    ZERO_BYTES32_HEX,
    AnchoredReceipt,
    _normalize_hex32,
    compute_mmr_root,
    keccak256,
)
from arkhe_runtime.eval_receipt import canonical_json_bytes, sha256_canonical
from arkhe_runtime.experiment_contract import (
    EXPERIMENT_CONTRACT_SCHEMA_VERSION,
    ExperimentContractError,
    ExperimentManifest,
    strict_json_loads,
)
from arkhe_runtime.rvf_rvqs_contract import (
    DEFAULT_OFFLINE_WASM_MANIFEST_PATH,
    DEFAULT_OFFLINE_WASM_PATH,
    DEFAULT_OFFLINE_WASM_REL_PATH,
    REPO_ROOT_PATH,
    RVF_FORMAT_TAG,
    RVF_SCHEMA_VERSION,
    RVQS_HEADER_SIZE,
    RVQS_HEADER_STRUCT_FORMAT,
    RVQS_MAGIC,
    RVQS_REQUIRED_FLAGS_V1,
    RVQS_RESERVED_SIZE,
    RVQS_VERSION_V1,
    RvfAfirMmrReceiptEntry,
    RvfContainerContract,
    RvfRvqsContractError,
    RvfRvqsErrorCode,
    RvfWasmVerifierSection,
    RvqsHeader,
)
from arkhe_runtime.wormgraph_client import AnchoredEpisode

_REQUIRED_F1_MANIFEST_KEYS: tuple[str, ...] = (
    "code",
    "created_at",
    "criteria",
    "dataset",
    "dependency_graph",
    "dependency_root_digest",
    "environment",
    "evaluator",
    "executor",
    "experiment_id",
    "model",
    "prompt_config",
    "schema_version",
)

_ALLOWED_RVF_ROOT_KEYS: frozenset[str] = frozenset(
    {
        "afir_mmr_receipts",
        "container_digest",
        "container_id",
        "created_at",
        "f1_manifest",
        "f1_manifest_digest",
        "format",
        "metadata",
        "mmr_root",
        "schema_version",
        "wasm_verifier",
    }
)

_ALLOWED_AFIR_RECEIPT_KEYS: frozenset[str] = frozenset(
    {
        "kind",
        "mmr_root",
        "parent_hash",
        "payload_digest",
        "receipt_hash",
        "sequence",
        "signature_scheme",
    }
)

_ALLOWED_WASM_VERIFIER_KEYS: frozenset[str] = frozenset(
    {
        "abi_version",
        "artifact_path",
        "sha256",
        "trusted_base_sha256",
        "wasm_base64",
        "wasm_size_bytes",
    }
)


def _as_bytes(raw: bytes | bytearray | memoryview, *, field_name: str) -> bytes:
    if isinstance(raw, bytes):
        return raw
    if isinstance(raw, (bytearray, memoryview)):
        return bytes(raw)
    raise RvfRvqsContractError(
        f"Entrada '{field_name}' deve ser bytes, recebido {type(raw).__name__}.",
        code=RvfRvqsErrorCode.INVALID_CONTAINER_ENCODING,
    )


def _require_hex64_value(value: Any, *, field_name: str, code: RvfRvqsErrorCode) -> str:
    if not isinstance(value, str) or len(value) != 64 or value != value.lower():
        raise RvfRvqsContractError(
            f"Campo '{field_name}' exige digest hexadecimal minúsculo de 64 caracteres.",
            code=code,
            details={"field": field_name},
        )
    try:
        bytes.fromhex(value)
    except ValueError as exc:
        raise RvfRvqsContractError(
            f"Campo '{field_name}' contém hexadecimal inválido.",
            code=code,
            details={"field": field_name},
        ) from exc
    return value


def encode_rvqs_header(header: RvqsHeader) -> bytes:
    """Codifica `RvqsHeader` no formato binário fixo big-endian de 64 bytes."""
    if not isinstance(header, RvqsHeader):
        raise RvfRvqsContractError(
            f"Esperado RvqsHeader, recebido {type(header).__name__}.",
            code=RvfRvqsErrorCode.INVALID_HEADER_SIZE,
        )
    header.validate()
    encoded = struct.pack(
        RVQS_HEADER_STRUCT_FORMAT,
        header.magic,
        header.version,
        header.flags,
        header.payload_length,
        header.reserved,
        header.payload_sha256,
    )
    if len(encoded) != RVQS_HEADER_SIZE:  # pragma: no cover - garantido por struct.calcsize
        raise RvfRvqsContractError(
            f"Cabeçalho RVQS codificado com tamanho inesperado: {len(encoded)} bytes.",
            code=RvfRvqsErrorCode.INVALID_HEADER_SIZE,
        )
    return encoded


def decode_rvqs_header(raw: bytes | bytearray | memoryview) -> RvqsHeader:
    """Decodifica e valida de forma fail-closed exatamente 64 bytes de `RvqsHeader`."""
    data = _as_bytes(raw, field_name="rvqs_header")
    if len(data) != RVQS_HEADER_SIZE:
        raise RvfRvqsContractError(
            f"Cabeçalho RVQS exige exatamente {RVQS_HEADER_SIZE} bytes, recebido {len(data)}.",
            code=RvfRvqsErrorCode.INVALID_HEADER_SIZE,
            details={"expected_bytes": RVQS_HEADER_SIZE, "actual_bytes": len(data)},
        )
    magic, version, flags, payload_length, reserved, payload_sha256 = struct.unpack(
        RVQS_HEADER_STRUCT_FORMAT,
        data,
    )
    return RvqsHeader(
        magic=magic,
        version=version,
        flags=flags,
        payload_length=payload_length,
        payload_sha256=payload_sha256,
        reserved=reserved,
    )


def validate_f1_manifest_section(
    f1_manifest: Mapping[str, Any],
    f1_manifest_digest: str,
) -> str:
    """Valida a estrutura e o digest SHA-256 canônico da seção de manifesto F1."""
    if not isinstance(f1_manifest, Mapping) or not f1_manifest:
        raise RvfRvqsContractError(
            "Manifesto F1 ausente ou vazio no contêiner .rvf.",
            code=RvfRvqsErrorCode.MISSING_F1_MANIFEST,
        )
    missing_keys = [key for key in _REQUIRED_F1_MANIFEST_KEYS if key not in f1_manifest]
    if missing_keys:
        raise RvfRvqsContractError(
            f"Manifesto F1 incompleto: campos obrigatórios ausentes {missing_keys}.",
            code=RvfRvqsErrorCode.INVALID_F1_MANIFEST,
            details={"missing_keys": missing_keys},
        )
    if f1_manifest.get("schema_version") != EXPERIMENT_CONTRACT_SCHEMA_VERSION:
        raise RvfRvqsContractError(
            "Manifesto F1 com schema_version não suportada: "
            f"{f1_manifest.get('schema_version')!r}.",
            code=RvfRvqsErrorCode.INVALID_F1_MANIFEST,
        )
    experiment_id = f1_manifest.get("experiment_id")
    if not isinstance(experiment_id, str) or not experiment_id.strip():
        raise RvfRvqsContractError(
            "Manifesto F1 exige experiment_id não vazio.",
            code=RvfRvqsErrorCode.INVALID_F1_MANIFEST,
        )
    _require_hex64_value(
        f1_manifest.get("dependency_root_digest"),
        field_name="f1_manifest.dependency_root_digest",
        code=RvfRvqsErrorCode.INVALID_F1_MANIFEST,
    )
    expected_digest = _require_hex64_value(
        f1_manifest_digest,
        field_name="f1_manifest_digest",
        code=RvfRvqsErrorCode.F1_MANIFEST_DIGEST_MISMATCH,
    )
    try:
        observed_digest = sha256_canonical(dict(f1_manifest))
    except Exception as exc:
        raise RvfRvqsContractError(
            f"Falha ao calcular digest canônico do manifesto F1: {exc}",
            code=RvfRvqsErrorCode.INVALID_F1_MANIFEST,
        ) from exc
    if not hmac.compare_digest(observed_digest, expected_digest):
        raise RvfRvqsContractError(
            "Digest SHA-256 do manifesto F1 divergente "
            f"(esperado={expected_digest}, observado={observed_digest}).",
            code=RvfRvqsErrorCode.F1_MANIFEST_DIGEST_MISMATCH,
            details={"expected": expected_digest, "observed": observed_digest},
        )
    return observed_digest


def validate_afir_mmr_section(
    receipts: Sequence[RvfAfirMmrReceiptEntry],
    expected_mmr_root: str,
) -> str:
    """Valida encadeamento de recibos AFiR/MMR e recomputa a raiz MMR determinística."""
    if not receipts:
        raise RvfRvqsContractError(
            "Seção de recibos AFiR/MMR vazia no contêiner .rvf.",
            code=RvfRvqsErrorCode.MISSING_AFIR_MMR_RECEIPTS,
        )
    peaks: dict[int, bytes] = {}
    max_height = 0
    running_root = ZERO_BYTES32_HEX
    previous_receipt_hash: str | None = None
    previous_sequence: int | None = None
    for idx, entry in enumerate(receipts):
        if not isinstance(entry, RvfAfirMmrReceiptEntry):
            raise RvfRvqsContractError(
                f"Recibo AFiR/MMR inválido no índice {idx}: {type(entry).__name__}.",
                code=RvfRvqsErrorCode.INVALID_AFIR_MMR_RECEIPT,
            )
        if previous_sequence is not None and entry.sequence <= previous_sequence:
            raise RvfRvqsContractError(
                "Sequência de recibos AFiR/MMR deve ser estritamente crescente "
                f"(índice={idx}, anterior={previous_sequence}, atual={entry.sequence}).",
                code=RvfRvqsErrorCode.INVALID_AFIR_MMR_RECEIPT,
            )
        if previous_receipt_hash is not None and not hmac.compare_digest(
            entry.parent_hash,
            previous_receipt_hash,
        ):
            raise RvfRvqsContractError(
                "Quebra de encadeamento parent_hash nos recibos AFiR/MMR "
                f"(índice={idx}, esperado={previous_receipt_hash}, obtido={entry.parent_hash}).",
                code=RvfRvqsErrorCode.INVALID_AFIR_MMR_RECEIPT,
            )
        node = bytes.fromhex(_normalize_hex32(entry.receipt_hash)[2:])
        height = 0
        leaf_idx = idx
        while (leaf_idx & 1) == 1:
            left_peak = peaks.pop(height)
            node = keccak256(left_peak + node)
            leaf_idx >>= 1
            height += 1
        peaks[height] = node
        if height > max_height:
            max_height = height

        root_bytes = b""
        for h in range(max_height, -1, -1):
            peak = peaks.get(h)
            if peak is not None:
                root_bytes = peak if not root_bytes else keccak256(root_bytes + peak)
        running_root = "0x" + (root_bytes.hex() if root_bytes else ("00" * 32))
        if not hmac.compare_digest(entry.mmr_root, running_root):
            raise RvfRvqsContractError(
                "Raiz MMR divergente no recibo AFiR/MMR "
                f"(índice={idx}, esperado={running_root}, obtido={entry.mmr_root}).",
                code=RvfRvqsErrorCode.MMR_ROOT_MISMATCH,
                details={"index": idx, "expected": running_root, "observed": entry.mmr_root},
            )
        previous_receipt_hash = entry.receipt_hash
        previous_sequence = entry.sequence

    recomputed_root = running_root
    normalized_expected = expected_mmr_root.strip().lower()
    if not normalized_expected.startswith("0x"):
        normalized_expected = "0x" + normalized_expected
    if not hmac.compare_digest(recomputed_root, normalized_expected):
        raise RvfRvqsContractError(
            "Raiz MMR do contêiner .rvf diverge da recomputação dos recibos AFiR/MMR "
            f"(esperado={normalized_expected}, recomputado={recomputed_root}).",
            code=RvfRvqsErrorCode.MMR_ROOT_MISMATCH,
            details={"expected": normalized_expected, "recomputed": recomputed_root},
        )
    return recomputed_root


def validate_wasm_verifier_section(
    section: RvfWasmVerifierSection,
    *,
    expected_wasm_sha256: str | None = None,
) -> str:
    """Valida a integridade binária e o digest SHA-256 do verificador `.wasm` offline."""
    if not isinstance(section, RvfWasmVerifierSection):
        raise RvfRvqsContractError(
            "Seção obrigatória do verificador .wasm ausente ou inválida.",
            code=RvfRvqsErrorCode.MISSING_WASM_VERIFIER,
        )
    observed_sha256 = hashlib.sha256(section.wasm_bytes).hexdigest()
    if not hmac.compare_digest(observed_sha256, section.sha256):
        raise RvfRvqsContractError(
            "Digest SHA-256 do payload .wasm diverge do declarado "
            f"(declarado={section.sha256}, observado={observed_sha256}).",
            code=RvfRvqsErrorCode.WASM_DIGEST_MISMATCH,
            details={"declared": section.sha256, "observed": observed_sha256},
        )
    if expected_wasm_sha256 is not None:
        pinned = _require_hex64_value(
            expected_wasm_sha256,
            field_name="expected_wasm_sha256",
            code=RvfRvqsErrorCode.WASM_DIGEST_MISMATCH,
        )
        if not hmac.compare_digest(observed_sha256, pinned):
            raise RvfRvqsContractError(
                "Digest SHA-256 do verificador .wasm diverge do pin esperado "
                f"(esperado={pinned}, observado={observed_sha256}).",
                code=RvfRvqsErrorCode.WASM_DIGEST_MISMATCH,
                details={"expected": pinned, "observed": observed_sha256},
            )
    return observed_sha256


def _canonical_rvf_body(contract: RvfContainerContract) -> dict[str, Any]:
    """Monta o corpo JSON canônico (sem `container_digest`) de um `RvfContainerContract`."""
    wasm_section = contract.wasm_verifier.to_canonical_metadata_dict()
    wasm_section["wasm_base64"] = base64.b64encode(contract.wasm_verifier.wasm_bytes).decode(
        "ascii"
    )
    return {
        "afir_mmr_receipts": [entry.to_canonical_dict() for entry in contract.afir_mmr_receipts],
        "container_id": contract.container_id,
        "created_at": contract.created_at,
        "f1_manifest": dict(contract.f1_manifest),
        "f1_manifest_digest": contract.f1_manifest_digest,
        "format": RVF_FORMAT_TAG,
        "metadata": dict(contract.metadata),
        "mmr_root": contract.mmr_root,
        "schema_version": contract.schema_version,
        "wasm_verifier": wasm_section,
    }


def validate_rvf_container(
    contract: RvfContainerContract,
    *,
    expected_wasm_sha256: str | None = None,
) -> str:
    """Valida todas as seções obrigatórias do contêiner `.rvf` e retorna `container_digest`."""
    if not isinstance(contract, RvfContainerContract):
        raise RvfRvqsContractError(
            f"Esperado RvfContainerContract, recebido {type(contract).__name__}.",
            code=RvfRvqsErrorCode.INVALID_CONTAINER_ENCODING,
        )
    validate_f1_manifest_section(contract.f1_manifest, contract.f1_manifest_digest)
    validate_afir_mmr_section(contract.afir_mmr_receipts, contract.mmr_root)
    validate_wasm_verifier_section(
        contract.wasm_verifier,
        expected_wasm_sha256=expected_wasm_sha256,
    )
    body = _canonical_rvf_body(contract)
    try:
        return sha256_canonical(body)
    except Exception as exc:
        raise RvfRvqsContractError(
            f"Falha na canonicalização do contêiner .rvf: {exc}",
            code=RvfRvqsErrorCode.INVALID_CONTAINER_ENCODING,
        ) from exc


def pack_rvf(contract: RvfContainerContract) -> bytes:
    """Empacota `RvfContainerContract` em bytes `.rvf` canônicos e determinísticos."""
    container_digest = validate_rvf_container(contract)
    envelope = _canonical_rvf_body(contract)
    envelope["container_digest"] = container_digest
    try:
        return canonical_json_bytes(envelope)
    except Exception as exc:
        raise RvfRvqsContractError(
            f"Falha ao serializar contêiner .rvf em JSON canônico: {exc}",
            code=RvfRvqsErrorCode.INVALID_CONTAINER_ENCODING,
        ) from exc


def _parse_afir_mmr_entries(raw_entries: Any) -> tuple[RvfAfirMmrReceiptEntry, ...]:
    if not isinstance(raw_entries, list) or not raw_entries:
        raise RvfRvqsContractError(
            "Seção 'afir_mmr_receipts' ausente ou vazia no contêiner .rvf.",
            code=RvfRvqsErrorCode.MISSING_AFIR_MMR_RECEIPTS,
        )
    entries: list[RvfAfirMmrReceiptEntry] = []
    for idx, item in enumerate(raw_entries):
        if not isinstance(item, Mapping):
            raise RvfRvqsContractError(
                f"Recibo AFiR/MMR no índice {idx} deve ser objeto JSON.",
                code=RvfRvqsErrorCode.INVALID_AFIR_MMR_RECEIPT,
            )
        unknown_keys = sorted(set(item) - _ALLOWED_AFIR_RECEIPT_KEYS)
        if unknown_keys:
            raise RvfRvqsContractError(
                f"Chaves desconhecidas no recibo AFiR/MMR no índice {idx}: {unknown_keys}.",
                code=RvfRvqsErrorCode.INVALID_AFIR_MMR_RECEIPT,
                details={"index": idx, "unknown_keys": unknown_keys},
            )
        entries.append(
            RvfAfirMmrReceiptEntry(
                receipt_hash=item.get("receipt_hash"),  # type: ignore[arg-type]
                parent_hash=item.get("parent_hash"),  # type: ignore[arg-type]
                mmr_root=item.get("mmr_root"),  # type: ignore[arg-type]
                sequence=item.get("sequence"),  # type: ignore[arg-type]
                kind=item.get("kind", "ActionGateReceipt"),  # type: ignore[arg-type]
                payload_digest=item.get("payload_digest"),
                signature_scheme=item.get("signature_scheme"),
            )
        )
    return tuple(entries)


def _parse_wasm_verifier_section(raw_wasm: Any) -> RvfWasmVerifierSection:
    if not isinstance(raw_wasm, Mapping) or not raw_wasm:
        raise RvfRvqsContractError(
            "Seção obrigatória 'wasm_verifier' ausente no contêiner .rvf.",
            code=RvfRvqsErrorCode.MISSING_WASM_VERIFIER,
        )
    unknown_keys = sorted(set(raw_wasm) - _ALLOWED_WASM_VERIFIER_KEYS)
    if unknown_keys:
        raise RvfRvqsContractError(
            f"Chaves desconhecidas na seção wasm_verifier: {unknown_keys}.",
            code=RvfRvqsErrorCode.INVALID_WASM_BINARY,
            details={"unknown_keys": unknown_keys},
        )
    raw_b64 = raw_wasm.get("wasm_base64")
    if not isinstance(raw_b64, str) or not raw_b64:
        raise RvfRvqsContractError(
            "Payload 'wasm_base64' ausente na seção wasm_verifier.",
            code=RvfRvqsErrorCode.MISSING_WASM_VERIFIER,
        )
    try:
        wasm_bytes = base64.b64decode(raw_b64.encode("ascii"), validate=True)
    except (UnicodeEncodeError, binascii.Error, ValueError) as exc:
        raise RvfRvqsContractError(
            f"Codificação base64 inválida em wasm_verifier.wasm_base64: {exc}",
            code=RvfRvqsErrorCode.INVALID_WASM_BINARY,
        ) from exc
    if base64.b64encode(wasm_bytes).decode("ascii") != raw_b64:
        raise RvfRvqsContractError(
            "Codificação base64 não canônica em wasm_verifier.wasm_base64.",
            code=RvfRvqsErrorCode.INVALID_WASM_BINARY,
        )
    declared_size = raw_wasm.get("wasm_size_bytes")
    if (
        isinstance(declared_size, bool)
        or not isinstance(declared_size, int)
        or declared_size != len(wasm_bytes)
    ):
        raise RvfRvqsContractError(
            "wasm_size_bytes diverge do tamanho real do payload .wasm "
            f"(declarado={declared_size!r}, real={len(wasm_bytes)}).",
            code=RvfRvqsErrorCode.INVALID_WASM_BINARY,
        )
    return RvfWasmVerifierSection(
        artifact_path=raw_wasm.get("artifact_path"),  # type: ignore[arg-type]
        sha256=raw_wasm.get("sha256"),  # type: ignore[arg-type]
        wasm_bytes=wasm_bytes,
        abi_version=raw_wasm.get("abi_version"),
        trusted_base_sha256=raw_wasm.get("trusted_base_sha256"),
    )


def unpack_rvf(
    raw: bytes | bytearray | memoryview,
    *,
    expected_wasm_sha256: str | None = None,
) -> RvfContainerContract:
    """Lê e valida de forma fail-closed bytes `.rvf`, retornando `RvfContainerContract`."""
    data = _as_bytes(raw, field_name="rvf_bytes")
    if not data:
        raise RvfRvqsContractError(
            "Payload .rvf vazio.",
            code=RvfRvqsErrorCode.PAYLOAD_TRUNCATED,
        )
    try:
        decoded_text = data.decode("utf-8", errors="strict")
        parsed = strict_json_loads(decoded_text)
    except (UnicodeDecodeError, ExperimentContractError, ValueError) as exc:
        raise RvfRvqsContractError(
            f"Contêiner .rvf não é JSON UTF-8 estrito válido: {exc}",
            code=RvfRvqsErrorCode.INVALID_CONTAINER_ENCODING,
        ) from exc
    if not isinstance(parsed, dict):
        raise RvfRvqsContractError(
            "Contêiner .rvf deve ser um objeto JSON na raiz.",
            code=RvfRvqsErrorCode.INVALID_CONTAINER_ENCODING,
        )
    if parsed.get("format") != RVF_FORMAT_TAG:
        raise RvfRvqsContractError(
            f"Tag de formato .rvf inválida: {parsed.get('format')!r}.",
            code=RvfRvqsErrorCode.INVALID_MAGIC,
        )
    if parsed.get("schema_version") != RVF_SCHEMA_VERSION:
        raise RvfRvqsContractError(
            f"schema_version .rvf não suportada: {parsed.get('schema_version')!r}.",
            code=RvfRvqsErrorCode.UNSUPPORTED_SCHEMA_VERSION,
        )
    unknown_root_keys = sorted(set(parsed) - _ALLOWED_RVF_ROOT_KEYS)
    if unknown_root_keys:
        raise RvfRvqsContractError(
            f"Chaves desconhecidas na raiz do contêiner .rvf: {unknown_root_keys}.",
            code=RvfRvqsErrorCode.INVALID_CONTAINER_ENCODING,
            details={"unknown_keys": unknown_root_keys},
        )

    f1_manifest = parsed.get("f1_manifest")
    if not isinstance(f1_manifest, Mapping) or not f1_manifest:
        raise RvfRvqsContractError(
            "Seção obrigatória 'f1_manifest' ausente no contêiner .rvf.",
            code=RvfRvqsErrorCode.MISSING_F1_MANIFEST,
        )
    receipts = _parse_afir_mmr_entries(parsed.get("afir_mmr_receipts"))
    wasm_verifier = _parse_wasm_verifier_section(parsed.get("wasm_verifier"))

    metadata = parsed.get("metadata", {})
    if not isinstance(metadata, Mapping):
        raise RvfRvqsContractError(
            "Campo 'metadata' do contêiner .rvf deve ser um objeto JSON.",
            code=RvfRvqsErrorCode.INVALID_CONTAINER_ENCODING,
        )

    contract = RvfContainerContract(
        container_id=parsed.get("container_id"),  # type: ignore[arg-type]
        f1_manifest=f1_manifest,
        f1_manifest_digest=parsed.get("f1_manifest_digest"),  # type: ignore[arg-type]
        afir_mmr_receipts=receipts,
        mmr_root=parsed.get("mmr_root"),  # type: ignore[arg-type]
        wasm_verifier=wasm_verifier,
        created_at=parsed.get("created_at"),  # type: ignore[arg-type]
        schema_version=parsed["schema_version"],
        metadata=metadata,
    )

    recomputed_container_digest = validate_rvf_container(
        contract,
        expected_wasm_sha256=expected_wasm_sha256,
    )
    declared_container_digest = _require_hex64_value(
        parsed.get("container_digest"),
        field_name="container_digest",
        code=RvfRvqsErrorCode.CONTAINER_DIGEST_MISMATCH,
    )
    if not hmac.compare_digest(recomputed_container_digest, declared_container_digest):
        raise RvfRvqsContractError(
            "container_digest do contêiner .rvf divergente "
            f"(declarado={declared_container_digest}, recomputado={recomputed_container_digest}).",
            code=RvfRvqsErrorCode.CONTAINER_DIGEST_MISMATCH,
            details={
                "declared": declared_container_digest,
                "recomputed": recomputed_container_digest,
            },
        )
    return contract


def pack_rvqs(
    contract: RvfContainerContract,
    *,
    flags: int = RVQS_REQUIRED_FLAGS_V1,
) -> bytes:
    """Empacota `RvfContainerContract` em envelope binário `.rvqs` (cabeçalho 64B + payload `.rvf`)."""
    payload = pack_rvf(contract)
    payload_sha256 = hashlib.sha256(payload).digest()
    header = RvqsHeader(
        magic=RVQS_MAGIC,
        version=RVQS_VERSION_V1,
        flags=flags,
        payload_length=len(payload),
        payload_sha256=payload_sha256,
        reserved=b"\x00" * RVQS_RESERVED_SIZE,
    )
    return encode_rvqs_header(header) + payload


def unpack_rvqs(
    raw: bytes | bytearray | memoryview,
    *,
    expected_wasm_sha256: str | None = None,
) -> tuple[RvqsHeader, RvfContainerContract]:
    """Decodifica e valida de forma fail-closed um contêiner binário `.rvqs`."""
    data = _as_bytes(raw, field_name="rvqs_bytes")
    if len(data) < RVQS_HEADER_SIZE:
        raise RvfRvqsContractError(
            f"Contêiner .rvqs truncado: esperados ao menos {RVQS_HEADER_SIZE} bytes de cabeçalho, "
            f"recebido {len(data)}.",
            code=RvfRvqsErrorCode.PAYLOAD_TRUNCATED,
            details={"expected_min_bytes": RVQS_HEADER_SIZE, "actual_bytes": len(data)},
        )
    header = decode_rvqs_header(data[:RVQS_HEADER_SIZE])
    payload = data[RVQS_HEADER_SIZE:]
    if len(payload) < header.payload_length:
        raise RvfRvqsContractError(
            "Payload .rvqs truncado "
            f"(esperado={header.payload_length} bytes, recebido={len(payload)} bytes).",
            code=RvfRvqsErrorCode.PAYLOAD_TRUNCATED,
            details={"expected_bytes": header.payload_length, "actual_bytes": len(payload)},
        )
    if len(payload) > header.payload_length:
        raise RvfRvqsContractError(
            "Bytes excedentes após o payload .rvqs "
            f"(esperado={header.payload_length} bytes, recebido={len(payload)} bytes).",
            code=RvfRvqsErrorCode.PAYLOAD_TRAILING_BYTES,
            details={"expected_bytes": header.payload_length, "actual_bytes": len(payload)},
        )
    observed_sha256 = hashlib.sha256(payload).digest()
    if not hmac.compare_digest(observed_sha256, header.payload_sha256):
        raise RvfRvqsContractError(
            "Digest SHA-256 do payload .rvqs diverge do cabeçalho de 64 bytes "
            f"(esperado={header.payload_sha256_hex}, observado={observed_sha256.hex()}).",
            code=RvfRvqsErrorCode.PAYLOAD_SHA256_MISMATCH,
            details={
                "expected": header.payload_sha256_hex,
                "observed": observed_sha256.hex(),
            },
        )
    contract = unpack_rvf(payload, expected_wasm_sha256=expected_wasm_sha256)
    return header, contract


def receipt_entry_from_anchored_receipt(
    receipt: AnchoredReceipt,
    *,
    kind: str = "ActionGateReceipt",
    signature_scheme: str | None = "evm-anchor",
) -> RvfAfirMmrReceiptEntry:
    """Converte um `AnchoredReceipt` canônico de `episodic_memory` em `RvfAfirMmrReceiptEntry`."""
    payload_digest = sha256_canonical(
        {
            "chat_seed": receipt.chat_seed,
            "model_id": receipt.model_id,
            "outcome": receipt.outcome,
            "parent_hash": receipt.parent_hash,
            "receipt_hash": receipt.receipt_hash,
            "sequence": receipt.sequence,
        }
    )
    return RvfAfirMmrReceiptEntry(
        receipt_hash=receipt.receipt_hash,
        parent_hash=receipt.parent_hash,
        mmr_root=receipt.mmr_root,
        sequence=receipt.sequence,
        kind=kind,
        payload_digest=payload_digest,
        signature_scheme=signature_scheme,
    )


def receipt_entry_from_anchored_episode(
    episode: AnchoredEpisode,
    *,
    sequence: int,
    parent_hash: str | None = None,
    signature_scheme: str | None = "wormgraph-mmr",
) -> RvfAfirMmrReceiptEntry:
    """Converte um `AnchoredEpisode` do `wormgraph_client` em `RvfAfirMmrReceiptEntry`."""
    if not episode.mmr_root:
        raise RvfRvqsContractError(
            "AnchoredEpisode sem mmr_root não pode compor contêiner .rvf.",
            code=RvfRvqsErrorCode.INVALID_AFIR_MMR_RECEIPT,
        )
    resolved_parent = (
        parent_hash
        if parent_hash is not None
        else (episode.causal_parents[0] if episode.causal_parents else ZERO_BYTES32_HEX)
    )
    return RvfAfirMmrReceiptEntry(
        receipt_hash=episode.record_hash,
        parent_hash=resolved_parent,
        mmr_root=episode.mmr_root,
        sequence=sequence,
        kind=episode.kind,
        signature_scheme=signature_scheme,
    )


def load_offline_wasm_verifier(
    wasm_path: Path = DEFAULT_OFFLINE_WASM_PATH,
    *,
    manifest_path: Path | None = DEFAULT_OFFLINE_WASM_MANIFEST_PATH,
    expected_sha256: str | None = None,
) -> RvfWasmVerifierSection:
    """Carrega `arkhe_verify_invariants.wasm` do disco e valida seu SHA-256 em modo fail-closed."""
    try:
        wasm_bytes = wasm_path.read_bytes()
    except OSError as exc:
        raise RvfRvqsContractError(
            f"Falha ao ler artefato .wasm offline em '{wasm_path}': {exc}",
            code=RvfRvqsErrorCode.MISSING_WASM_VERIFIER,
        ) from exc

    observed_sha256 = hashlib.sha256(wasm_bytes).hexdigest()
    abi_version: int | None = None
    trusted_base_sha256: str | None = None
    pinned_sha256: str | None = expected_sha256

    if manifest_path is not None and manifest_path.exists():
        try:
            manifest_data = strict_json_loads(manifest_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, ExperimentContractError, ValueError) as exc:
            raise RvfRvqsContractError(
                f"Falha ao ler manifesto SHA-256 do verificador .wasm '{manifest_path}': {exc}",
                code=RvfRvqsErrorCode.WASM_DIGEST_MISMATCH,
            ) from exc
        if isinstance(manifest_data, Mapping):
            manifest_sha = manifest_data.get("sha256")
            if isinstance(manifest_sha, str) and pinned_sha256 is None:
                pinned_sha256 = manifest_sha
            raw_abi = manifest_data.get("abi_version")
            if isinstance(raw_abi, int) and not isinstance(raw_abi, bool):
                abi_version = raw_abi
            raw_tb = manifest_data.get("trusted_base_sha256")
            if isinstance(raw_tb, str):
                trusted_base_sha256 = raw_tb

    try:
        rel_path = wasm_path.resolve().relative_to(REPO_ROOT_PATH.resolve()).as_posix()
    except ValueError:
        rel_path = DEFAULT_OFFLINE_WASM_REL_PATH

    section = RvfWasmVerifierSection(
        artifact_path=rel_path,
        sha256=observed_sha256,
        wasm_bytes=wasm_bytes,
        abi_version=abi_version,
        trusted_base_sha256=trusted_base_sha256,
    )
    validate_wasm_verifier_section(section, expected_wasm_sha256=pinned_sha256)
    return section


def build_rvf_container_from_artifacts(
    *,
    container_id: str,
    manifest: ExperimentManifest,
    receipts: Sequence[RvfAfirMmrReceiptEntry | AnchoredReceipt | AnchoredEpisode],
    created_at: int,
    wasm_path: Path = DEFAULT_OFFLINE_WASM_PATH,
    wasm_manifest_path: Path | None = DEFAULT_OFFLINE_WASM_MANIFEST_PATH,
    expected_wasm_sha256: str | None = None,
    metadata: Mapping[str, Any] | None = None,
) -> RvfContainerContract:
    """Constrói e valida `RvfContainerContract` a partir de manifesto F1, recibos AFiR/MMR e `.wasm`."""
    if not isinstance(manifest, ExperimentManifest):
        raise RvfRvqsContractError(
            f"Manifesto F1 inválido: esperado ExperimentManifest, recebido {type(manifest).__name__}.",
            code=RvfRvqsErrorCode.INVALID_F1_MANIFEST,
        )
    try:
        canonical_manifest = manifest.to_canonical_dict()
        manifest_digest = manifest.artifact_digest()
    except ExperimentContractError as exc:
        raise RvfRvqsContractError(
            f"Manifesto F1 reprovado na validação canônica: {exc}",
            code=RvfRvqsErrorCode.INVALID_F1_MANIFEST,
        ) from exc

    if not receipts:
        raise RvfRvqsContractError(
            "É obrigatório fornecer ao menos um recibo AFiR/MMR.",
            code=RvfRvqsErrorCode.MISSING_AFIR_MMR_RECEIPTS,
        )

    normalized_receipts: list[RvfAfirMmrReceiptEntry] = []
    for idx, item in enumerate(receipts):
        if isinstance(item, RvfAfirMmrReceiptEntry):
            normalized_receipts.append(item)
        elif isinstance(item, AnchoredReceipt):
            normalized_receipts.append(receipt_entry_from_anchored_receipt(item))
        elif isinstance(item, AnchoredEpisode):
            prev_hash = (
                normalized_receipts[-1].receipt_hash if normalized_receipts else ZERO_BYTES32_HEX
            )
            normalized_receipts.append(
                receipt_entry_from_anchored_episode(item, sequence=idx, parent_hash=prev_hash)
            )
        else:
            raise RvfRvqsContractError(
                f"Tipo de recibo AFiR/MMR não suportado no índice {idx}: {type(item).__name__}.",
                code=RvfRvqsErrorCode.INVALID_AFIR_MMR_RECEIPT,
            )

    mmr_root = compute_mmr_root([entry.receipt_hash for entry in normalized_receipts])
    wasm_section = load_offline_wasm_verifier(
        wasm_path,
        manifest_path=wasm_manifest_path,
        expected_sha256=expected_wasm_sha256,
    )
    contract = RvfContainerContract(
        container_id=container_id,
        f1_manifest=canonical_manifest,
        f1_manifest_digest=manifest_digest,
        afir_mmr_receipts=tuple(normalized_receipts),
        mmr_root=mmr_root,
        wasm_verifier=wasm_section,
        created_at=created_at,
        metadata=metadata or {},
    )
    validate_rvf_container(contract, expected_wasm_sha256=expected_wasm_sha256)
    return contract


def write_rvf(path: Path, contract: RvfContainerContract) -> bytes:
    """Grava contêiner `.rvf` determinístico em disco e retorna os bytes gravados."""
    payload = pack_rvf(contract)
    try:
        path.write_bytes(payload)
    except OSError as exc:
        raise RvfRvqsContractError(
            f"Falha ao gravar arquivo .rvf em '{path}': {exc}",
            code=RvfRvqsErrorCode.IO_ERROR,
        ) from exc
    return payload


def read_rvf(
    path: Path,
    *,
    expected_wasm_sha256: str | None = None,
) -> RvfContainerContract:
    """Lê e valida fail-closed um arquivo `.rvf` do disco."""
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise RvfRvqsContractError(
            f"Falha ao ler arquivo .rvf em '{path}': {exc}",
            code=RvfRvqsErrorCode.IO_ERROR,
        ) from exc
    return unpack_rvf(raw, expected_wasm_sha256=expected_wasm_sha256)


def write_rvqs(
    path: Path,
    contract: RvfContainerContract,
    *,
    flags: int = RVQS_REQUIRED_FLAGS_V1,
) -> bytes:
    """Grava contêiner binário `.rvqs` determinístico em disco e retorna os bytes gravados."""
    payload = pack_rvqs(contract, flags=flags)
    try:
        path.write_bytes(payload)
    except OSError as exc:
        raise RvfRvqsContractError(
            f"Falha ao gravar arquivo .rvqs em '{path}': {exc}",
            code=RvfRvqsErrorCode.IO_ERROR,
        ) from exc
    return payload


def read_rvqs(
    path: Path,
    *,
    expected_wasm_sha256: str | None = None,
) -> tuple[RvqsHeader, RvfContainerContract]:
    """Lê e valida fail-closed um arquivo `.rvqs` do disco."""
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise RvfRvqsContractError(
            f"Falha ao ler arquivo .rvqs em '{path}': {exc}",
            code=RvfRvqsErrorCode.IO_ERROR,
        ) from exc
    return unpack_rvqs(raw, expected_wasm_sha256=expected_wasm_sha256)


class RvfRvqsCodec:
    """Implementação canônica de `RvfRvqsCodecProtocol` para contêineres `.rvf` e `.rvqs`."""

    def encode_rvqs_header(self, header: RvqsHeader) -> bytes:
        return encode_rvqs_header(header)

    def decode_rvqs_header(self, raw: bytes) -> RvqsHeader:
        return decode_rvqs_header(raw)

    def pack_rvf(self, contract: RvfContainerContract) -> bytes:
        return pack_rvf(contract)

    def unpack_rvf(
        self,
        raw: bytes,
        *,
        expected_wasm_sha256: str | None = None,
    ) -> RvfContainerContract:
        return unpack_rvf(raw, expected_wasm_sha256=expected_wasm_sha256)

    def pack_rvqs(
        self,
        contract: RvfContainerContract,
        *,
        flags: int = RVQS_REQUIRED_FLAGS_V1,
    ) -> bytes:
        return pack_rvqs(contract, flags=flags)

    def unpack_rvqs(
        self,
        raw: bytes,
        *,
        expected_wasm_sha256: str | None = None,
    ) -> tuple[RvqsHeader, RvfContainerContract]:
        return unpack_rvqs(raw, expected_wasm_sha256=expected_wasm_sha256)
