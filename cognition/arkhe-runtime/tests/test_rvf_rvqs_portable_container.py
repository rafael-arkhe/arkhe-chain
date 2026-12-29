"""Testes consumidores e negativos fail-closed para contratos e codecs `.rvf` e `.rvqs`."""

from __future__ import annotations

import ast
import base64
import hashlib
import json
from pathlib import Path
from typing import Any

import pytest
from arkhe_runtime import episodic_memory, rvf_rvqs_codec
from arkhe_runtime.episodic_memory import (
    ZERO_BYTES32_HEX,
    AnchoredReceipt,
    compute_mmr_root,
    keccak256,
)
from arkhe_runtime.eval_receipt import canonical_json_bytes, sha256_canonical
from arkhe_runtime.experiment_contract import (
    AcceptanceCriteria,
    ActorIdentity,
    CodeIdentity,
    DatasetIdentity,
    EnvironmentIdentity,
    ExperimentManifest,
    ModelIdentity,
    OperationalLimits,
    PromptConfigIdentity,
)
from arkhe_runtime.rvf_rvqs_codec import (
    RvfRvqsCodec,
    build_rvf_container_from_artifacts,
    decode_rvqs_header,
    encode_rvqs_header,
    load_offline_wasm_verifier,
    pack_rvf,
    pack_rvqs,
    read_rvf,
    read_rvqs,
    unpack_rvf,
    unpack_rvqs,
    validate_afir_mmr_section,
    validate_f1_manifest_section,
    validate_rvf_container,
    write_rvf,
    write_rvqs,
)
from arkhe_runtime.rvf_rvqs_contract import (
    DEFAULT_OFFLINE_WASM_MANIFEST_PATH,
    DEFAULT_OFFLINE_WASM_PATH,
    RVQS_HEADER_SIZE,
    RVQS_MAGIC,
    RVQS_REQUIRED_FLAGS_V1,
    RVQS_VERSION_V1,
    RvfAfirMmrReceiptEntry,
    RvfContainerContract,
    RvfRvqsCodecProtocol,
    RvfRvqsContractError,
    RvfRvqsErrorCode,
    RvfWasmVerifierSection,
    RvqsHeader,
)

HEX_A = "a" * 64
HEX_B = "b" * 64
HEX_C = "c" * 64
HEX_D = "d" * 64
HEX_E = "e" * 64
HEX_F = "f" * 64
COMMIT_SHA = "076c780db7a89c1234567890abcdef1234567890"


def _build_f1_manifest() -> ExperimentManifest:
    executor = ActorIdentity(
        actor_id="executor-worker-rvf-01",
        role="executor",
        version="1.0.0",
        credential_id=HEX_A,
        process_id="sandbox-exec-rvf-01",
    )
    evaluator = ActorIdentity(
        actor_id="isolated-evaluator-rvf-01",
        role="evaluator",
        version="1.0.0",
        credential_id=HEX_B,
        process_id="host-eval-rvf-99",
    )
    return ExperimentManifest(
        experiment_id="exp-f1-rvf-rvqs-001",
        model=ModelIdentity(
            model_id="arkhe-model-f1-v1",
            model_digest=HEX_C,
            version="0.1.0",
        ),
        code=CodeIdentity(
            repo="rafael-arkhe/arkhe-chain",
            commit_sha=COMMIT_SHA,
            code_digest=HEX_D,
        ),
        prompt_config=PromptConfigIdentity(
            prompt_digest=HEX_E,
            config_digest=HEX_F,
            tools=("read", "verify"),
            parameters={"temperature": 0.0, "max_tokens": 512},
        ),
        dataset=DatasetIdentity(
            dataset_id="bench-f1-portable-v1",
            dataset_digest=HEX_A,
            split="heldout",
            seeds=(20261212, 20261213),
        ),
        environment=EnvironmentIdentity(
            runtime_digest=HEX_B,
            hardware_spec="x86_64-linux-cpu-8c-16g",
            hardware_digest=HEX_C,
            limits=OperationalLimits(
                max_budget_usd=5.0,
                max_wall_time_secs=120.0,
                checkpoint_policy="immutable-sha256",
                rollback_policy="verified-baseline-only",
                authorization_scope=("eval.read_only",),
            ),
        ),
        executor=executor,
        evaluator=evaluator,
        criteria=AcceptanceCriteria(
            protocol_id="arkhe-f1-rvf-rvqs-eval",
            protocol_version="1.0.0",
            approval_conditions=("heldout_score>=0.80", "zero_regression_on_retention"),
            refutation_conditions=("heldout_score<0.80", "forgetting_estimate>0.15"),
            declared_scope="bounded_technical_task",
            allows_global_agi_claim=False,
            grants_execution_authority=False,
        ),
        created_at=1_766_500_000,
    )


def _build_afir_mmr_receipts() -> list[AnchoredReceipt]:
    r1_hash = "0x" + hashlib.sha256(b"afir-receipt-1").hexdigest()
    r2_hash = "0x" + hashlib.sha256(b"afir-receipt-2").hexdigest()
    mmr_1 = compute_mmr_root([r1_hash])
    mmr_2 = compute_mmr_root([r1_hash, r2_hash])
    return [
        AnchoredReceipt(
            receipt_hash=r1_hash,
            parent_hash=ZERO_BYTES32_HEX,
            model_id="0x" + HEX_C,
            chat_seed="0x" + HEX_E,
            sequence=1,
            mmr_root=mmr_1,
            outcome="APPROVED",
        ),
        AnchoredReceipt(
            receipt_hash=r2_hash,
            parent_hash=r1_hash,
            model_id="0x" + HEX_C,
            chat_seed="0x" + HEX_E,
            sequence=2,
            mmr_root=mmr_2,
            outcome="APPROVED",
        ),
    ]


def _flip_hex_char(digest_hex: str) -> str:
    replacement = "0" if digest_hex[0] != "0" else "1"
    return replacement + digest_hex[1:]


def _repack_rvf_envelope_with_recomputed_container_digest(payload: dict[str, Any]) -> bytes:
    body = {k: v for k, v in payload.items() if k != "container_digest"}
    body["container_digest"] = sha256_canonical(body)
    return canonical_json_bytes(body)


def test_rvf_rvqs_portable_container_fail_closed_consumer() -> None:
    """Teste consumidor fail-closed: bundle F1 + AFiR/MMR + .wasm real e adulteração de 1 byte."""
    assert DEFAULT_OFFLINE_WASM_PATH.exists(), (
        f"Artefato .wasm obrigatório ausente: {DEFAULT_OFFLINE_WASM_PATH}"
    )
    assert DEFAULT_OFFLINE_WASM_MANIFEST_PATH.exists(), (
        f"Manifesto SHA-256 obrigatório ausente: {DEFAULT_OFFLINE_WASM_MANIFEST_PATH}"
    )

    pinned_wasm_sha256 = json.loads(DEFAULT_OFFLINE_WASM_MANIFEST_PATH.read_text(encoding="utf-8"))[
        "sha256"
    ]
    real_wasm_bytes = DEFAULT_OFFLINE_WASM_PATH.read_bytes()
    assert hashlib.sha256(real_wasm_bytes).hexdigest() == pinned_wasm_sha256

    manifest = _build_f1_manifest()
    receipts = _build_afir_mmr_receipts()

    codec = RvfRvqsCodec()
    assert isinstance(codec, RvfRvqsCodecProtocol)

    contract = build_rvf_container_from_artifacts(
        container_id="rvf-bundle-f1-real-001",
        manifest=manifest,
        receipts=receipts,
        created_at=1_766_500_123,
        wasm_path=DEFAULT_OFFLINE_WASM_PATH,
        wasm_manifest_path=DEFAULT_OFFLINE_WASM_MANIFEST_PATH,
        expected_wasm_sha256=pinned_wasm_sha256,
        metadata={"profile": "portable-offline-verifier"},
    )

    # Determinismo estrito byte a byte em .rvf e .rvqs
    rvf_bytes_a = codec.pack_rvf(contract)
    rvf_bytes_b = codec.pack_rvf(contract)
    assert rvf_bytes_a == rvf_bytes_b

    rvqs_bytes_a = codec.pack_rvqs(contract)
    rvqs_bytes_b = codec.pack_rvqs(contract)
    assert rvqs_bytes_a == rvqs_bytes_b
    assert len(rvqs_bytes_a) == RVQS_HEADER_SIZE + len(rvf_bytes_a)
    assert rvqs_bytes_a[:6] == RVQS_MAGIC

    # Round-trip positivo com validação de todas as seções obrigatórias
    unpacked_rvf = codec.unpack_rvf(rvf_bytes_a, expected_wasm_sha256=pinned_wasm_sha256)
    assert unpacked_rvf.container_id == contract.container_id
    assert unpacked_rvf.f1_manifest_digest == manifest.artifact_digest()
    assert unpacked_rvf.mmr_root == receipts[-1].mmr_root
    assert len(unpacked_rvf.afir_mmr_receipts) == 2
    assert unpacked_rvf.wasm_verifier.sha256 == pinned_wasm_sha256
    assert unpacked_rvf.wasm_verifier.wasm_bytes == real_wasm_bytes

    header, unpacked_from_rvqs = codec.unpack_rvqs(
        rvqs_bytes_a,
        expected_wasm_sha256=pinned_wasm_sha256,
    )
    assert header.magic == RVQS_MAGIC
    assert header.version == RVQS_VERSION_V1
    assert header.flags == RVQS_REQUIRED_FLAGS_V1
    assert header.payload_length == len(rvf_bytes_a)
    assert header.payload_sha256 == hashlib.sha256(rvf_bytes_a).digest()
    assert unpacked_from_rvqs == unpacked_rvf

    # Adulteração de 1 byte em CADA UM dos 64 bytes do cabeçalho RvqsHeader deve falhar fechado
    for byte_offset in range(RVQS_HEADER_SIZE):
        tampered = bytearray(rvqs_bytes_a)
        tampered[byte_offset] ^= 0x01
        with pytest.raises(RvfRvqsContractError) as exc_info:
            codec.unpack_rvqs(bytes(tampered), expected_wasm_sha256=pinned_wasm_sha256)
        assert exc_info.value.code in {
            RvfRvqsErrorCode.INVALID_MAGIC,
            RvfRvqsErrorCode.UNSUPPORTED_VERSION,
            RvfRvqsErrorCode.UNKNOWN_FLAGS,
            RvfRvqsErrorCode.INVALID_FLAGS,
            RvfRvqsErrorCode.PAYLOAD_TRUNCATED,
            RvfRvqsErrorCode.PAYLOAD_TRAILING_BYTES,
            RvfRvqsErrorCode.PAYLOAD_SIZE_MISMATCH,
            RvfRvqsErrorCode.NON_ZERO_RESERVED,
            RvfRvqsErrorCode.PAYLOAD_SHA256_MISMATCH,
        }

    # Adulteração de 1 byte no digest do .wasm (no JSON .rvf com container_digest recomputado)
    rvf_obj = json.loads(rvf_bytes_a.decode("utf-8"))
    rvf_obj["wasm_verifier"]["sha256"] = _flip_hex_char(rvf_obj["wasm_verifier"]["sha256"])
    tampered_rvf_digest = _repack_rvf_envelope_with_recomputed_container_digest(rvf_obj)
    with pytest.raises(RvfRvqsContractError) as wasm_digest_exc:
        codec.unpack_rvf(tampered_rvf_digest)
    assert wasm_digest_exc.value.code is RvfRvqsErrorCode.WASM_DIGEST_MISMATCH

    # Adulteração de 1 byte no payload binário .wasm com digest declarado original
    tampered_wasm_bytes = bytearray(real_wasm_bytes)
    tampered_wasm_bytes[-1] ^= 0x01
    rvf_obj_bin = json.loads(rvf_bytes_a.decode("utf-8"))
    rvf_obj_bin["wasm_verifier"]["wasm_base64"] = base64.b64encode(
        bytes(tampered_wasm_bytes)
    ).decode("ascii")
    tampered_rvf_bin = _repack_rvf_envelope_with_recomputed_container_digest(rvf_obj_bin)
    with pytest.raises(RvfRvqsContractError) as wasm_bin_exc:
        codec.unpack_rvf(tampered_rvf_bin)
    assert wasm_bin_exc.value.code is RvfRvqsErrorCode.WASM_DIGEST_MISMATCH

    # Adulteração de 1 caractere no pin expected_wasm_sha256 rejeita mesmo contêiner íntegro
    with pytest.raises(RvfRvqsContractError) as pin_exc:
        codec.unpack_rvqs(rvqs_bytes_a, expected_wasm_sha256=_flip_hex_char(pinned_wasm_sha256))
    assert pin_exc.value.code is RvfRvqsErrorCode.WASM_DIGEST_MISMATCH


def test_rvqs_rejects_invalid_magic_and_unsupported_version() -> None:
    contract = build_rvf_container_from_artifacts(
        container_id="rvf-neg-header-001",
        manifest=_build_f1_manifest(),
        receipts=_build_afir_mmr_receipts(),
        created_at=1_766_500_200,
    )
    rvqs_bytes = pack_rvqs(contract)

    bad_magic = b"NOPE\x00\x01" + rvqs_bytes[6:]
    with pytest.raises(RvfRvqsContractError) as magic_exc:
        unpack_rvqs(bad_magic)
    assert magic_exc.value.code is RvfRvqsErrorCode.INVALID_MAGIC

    bad_version = bytearray(rvqs_bytes)
    bad_version[6:8] = (2).to_bytes(2, "big")
    with pytest.raises(RvfRvqsContractError) as version_exc:
        unpack_rvqs(bytes(bad_version))
    assert version_exc.value.code is RvfRvqsErrorCode.UNSUPPORTED_VERSION


def test_rvqs_rejects_truncation_trailing_bytes_and_sha256_mismatch() -> None:
    contract = build_rvf_container_from_artifacts(
        container_id="rvf-neg-framing-001",
        manifest=_build_f1_manifest(),
        receipts=_build_afir_mmr_receipts(),
        created_at=1_766_500_201,
    )
    rvqs_bytes = pack_rvqs(contract)

    with pytest.raises(RvfRvqsContractError) as short_header_exc:
        decode_rvqs_header(rvqs_bytes[:63])
    assert short_header_exc.value.code is RvfRvqsErrorCode.INVALID_HEADER_SIZE

    with pytest.raises(RvfRvqsContractError) as trunc_header_exc:
        unpack_rvqs(rvqs_bytes[:32])
    assert trunc_header_exc.value.code is RvfRvqsErrorCode.PAYLOAD_TRUNCATED

    with pytest.raises(RvfRvqsContractError) as trunc_payload_exc:
        unpack_rvqs(rvqs_bytes[:-1])
    assert trunc_payload_exc.value.code is RvfRvqsErrorCode.PAYLOAD_TRUNCATED

    with pytest.raises(RvfRvqsContractError) as trailing_exc:
        unpack_rvqs(rvqs_bytes + b"\x00")
    assert trailing_exc.value.code is RvfRvqsErrorCode.PAYLOAD_TRAILING_BYTES

    tampered_payload = bytearray(rvqs_bytes)
    tampered_payload[-1] ^= 0x01
    with pytest.raises(RvfRvqsContractError) as sha_exc:
        unpack_rvqs(bytes(tampered_payload))
    assert sha_exc.value.code is RvfRvqsErrorCode.PAYLOAD_SHA256_MISMATCH

    # Cabeçalho válido isolado deve ter exatamente 64 bytes
    header = decode_rvqs_header(rvqs_bytes[:RVQS_HEADER_SIZE])
    assert len(encode_rvqs_header(header)) == RVQS_HEADER_SIZE


def test_rvf_rejects_missing_f1_manifest_afir_mmr_and_wasm_sections() -> None:
    contract = build_rvf_container_from_artifacts(
        container_id="rvf-neg-sections-001",
        manifest=_build_f1_manifest(),
        receipts=_build_afir_mmr_receipts(),
        created_at=1_766_500_202,
    )
    rvf_bytes = pack_rvf(contract)
    base_obj = json.loads(rvf_bytes.decode("utf-8"))

    # Ausência de manifesto F1
    no_f1 = dict(base_obj)
    del no_f1["f1_manifest"]
    with pytest.raises(RvfRvqsContractError) as no_f1_exc:
        unpack_rvf(_repack_rvf_envelope_with_recomputed_container_digest(no_f1))
    assert no_f1_exc.value.code is RvfRvqsErrorCode.MISSING_F1_MANIFEST

    # Digest do manifesto F1 divergente
    bad_f1_digest = dict(base_obj)
    bad_f1_digest["f1_manifest_digest"] = _flip_hex_char(base_obj["f1_manifest_digest"])
    with pytest.raises(RvfRvqsContractError) as bad_f1_exc:
        unpack_rvf(_repack_rvf_envelope_with_recomputed_container_digest(bad_f1_digest))
    assert bad_f1_exc.value.code is RvfRvqsErrorCode.F1_MANIFEST_DIGEST_MISMATCH

    # Ausência de recibos AFiR/MMR
    no_receipts = dict(base_obj)
    no_receipts["afir_mmr_receipts"] = []
    with pytest.raises(RvfRvqsContractError) as no_rec_exc:
        unpack_rvf(_repack_rvf_envelope_with_recomputed_container_digest(no_receipts))
    assert no_rec_exc.value.code is RvfRvqsErrorCode.MISSING_AFIR_MMR_RECEIPTS

    # MMR root divergente
    bad_mmr = dict(base_obj)
    bad_mmr["mmr_root"] = "0x" + _flip_hex_char(base_obj["mmr_root"][2:])
    with pytest.raises(RvfRvqsContractError) as bad_mmr_exc:
        unpack_rvf(_repack_rvf_envelope_with_recomputed_container_digest(bad_mmr))
    assert bad_mmr_exc.value.code is RvfRvqsErrorCode.MMR_ROOT_MISMATCH

    # Ausência de seção .wasm
    no_wasm = dict(base_obj)
    del no_wasm["wasm_verifier"]
    with pytest.raises(RvfRvqsContractError) as no_wasm_exc:
        unpack_rvf(_repack_rvf_envelope_with_recomputed_container_digest(no_wasm))
    assert no_wasm_exc.value.code is RvfRvqsErrorCode.MISSING_WASM_VERIFIER

    # Binário .wasm sem magia WebAssembly \x00asm
    with pytest.raises(RvfRvqsContractError) as bad_wasm_exc:
        RvfWasmVerifierSection(
            artifact_path="verification/artifacts/arkhe_verify_invariants.wasm",
            sha256=hashlib.sha256(b"NOT_WASM_BINARY").hexdigest(),
            wasm_bytes=b"NOT_WASM_BINARY",
        )
    assert bad_wasm_exc.value.code is RvfRvqsErrorCode.INVALID_WASM_BINARY


def test_rvf_and_rvqs_disk_roundtrip_and_io_fail_closed(tmp_path: Path) -> None:
    contract = build_rvf_container_from_artifacts(
        container_id="rvf-disk-roundtrip-001",
        manifest=_build_f1_manifest(),
        receipts=_build_afir_mmr_receipts(),
        created_at=1_766_500_203,
    )
    expected_digest = validate_rvf_container(contract)
    assert len(expected_digest) == 64

    rvf_file = tmp_path / "bundle.rvf"
    rvqs_file = tmp_path / "bundle.rvqs"

    write_rvf(rvf_file, contract)
    write_rvqs(rvqs_file, contract)

    assert read_rvf(rvf_file) == contract
    header, loaded_contract = read_rvqs(rvqs_file)
    assert isinstance(header, RvqsHeader)
    assert isinstance(loaded_contract, RvfContainerContract)
    assert isinstance(loaded_contract.afir_mmr_receipts[0], RvfAfirMmrReceiptEntry)
    assert loaded_contract == contract

    with pytest.raises(RvfRvqsContractError) as missing_rvf_exc:
        read_rvf(tmp_path / "missing.rvf")
    assert missing_rvf_exc.value.code is RvfRvqsErrorCode.IO_ERROR

    with pytest.raises(RvfRvqsContractError) as missing_rvqs_exc:
        read_rvqs(tmp_path / "missing.rvqs")
    assert missing_rvqs_exc.value.code is RvfRvqsErrorCode.IO_ERROR


def _wrap_rvf_payload_as_rvqs(rvf_payload: bytes) -> bytes:
    header = RvqsHeader(
        magic=RVQS_MAGIC,
        version=RVQS_VERSION_V1,
        flags=RVQS_REQUIRED_FLAGS_V1,
        payload_length=len(rvf_payload),
        payload_sha256=hashlib.sha256(rvf_payload).digest(),
    )
    return encode_rvqs_header(header) + rvf_payload


def test_rvf_rvqs_rejects_unknown_smuggled_keys_duplicate_json_keys_and_non_finite_constants(
    tmp_path: Path,
) -> None:
    """Rejeita fail-closed chaves extras contrabandeadas, duplicatas JSON, colisões NFC e NaN/Infinity."""
    contract = build_rvf_container_from_artifacts(
        container_id="rvf-neg-smuggling-001",
        manifest=_build_f1_manifest(),
        receipts=_build_afir_mmr_receipts(),
        created_at=1_766_500_300,
    )
    rvf_bytes = pack_rvf(contract)
    base_obj = json.loads(rvf_bytes.decode("utf-8"))

    # 1. Chave desconhecida contrabandeada na raiz .rvf (mantendo container_digest original válido)
    smuggled_root = json.loads(rvf_bytes.decode("utf-8"))
    smuggled_root["smuggled_root_field"] = "unexpected"
    smuggled_root_rvf = canonical_json_bytes(smuggled_root)
    with pytest.raises(RvfRvqsContractError) as root_rvf_exc:
        unpack_rvf(smuggled_root_rvf)
    assert root_rvf_exc.value.code is RvfRvqsErrorCode.INVALID_CONTAINER_ENCODING

    with pytest.raises(RvfRvqsContractError) as root_rvqs_exc:
        unpack_rvqs(_wrap_rvf_payload_as_rvqs(smuggled_root_rvf))
    assert root_rvqs_exc.value.code is RvfRvqsErrorCode.INVALID_CONTAINER_ENCODING

    # 2. Chave desconhecida contrabandeada em afir_mmr_receipts[0] (via unpack_rvf e unpack_rvqs)
    smuggled_receipt = json.loads(rvf_bytes.decode("utf-8"))
    smuggled_receipt["afir_mmr_receipts"][0]["smuggled_receipt_field"] = "unexpected"
    smuggled_receipt_rvf = canonical_json_bytes(smuggled_receipt)
    with pytest.raises(RvfRvqsContractError) as rec_rvf_exc:
        unpack_rvf(smuggled_receipt_rvf)
    assert rec_rvf_exc.value.code is RvfRvqsErrorCode.INVALID_AFIR_MMR_RECEIPT

    with pytest.raises(RvfRvqsContractError) as rec_rvqs_exc:
        unpack_rvqs(_wrap_rvf_payload_as_rvqs(smuggled_receipt_rvf))
    assert rec_rvqs_exc.value.code is RvfRvqsErrorCode.INVALID_AFIR_MMR_RECEIPT

    # 3. Chave desconhecida contrabandeada em wasm_verifier (via unpack_rvf e unpack_rvqs)
    smuggled_wasm = json.loads(rvf_bytes.decode("utf-8"))
    smuggled_wasm["wasm_verifier"]["smuggled_wasm_field"] = "unexpected"
    smuggled_wasm_rvf = canonical_json_bytes(smuggled_wasm)
    with pytest.raises(RvfRvqsContractError) as wasm_rvf_exc:
        unpack_rvf(smuggled_wasm_rvf)
    assert wasm_rvf_exc.value.code is RvfRvqsErrorCode.INVALID_WASM_BINARY

    with pytest.raises(RvfRvqsContractError) as wasm_rvqs_exc:
        unpack_rvqs(_wrap_rvf_payload_as_rvqs(smuggled_wasm_rvf))
    assert wasm_rvqs_exc.value.code is RvfRvqsErrorCode.INVALID_WASM_BINARY

    # 4. Chave JSON duplicada em .rvf (via unpack_rvf e unpack_rvqs)
    rvf_text = rvf_bytes.decode("utf-8")
    dup_rvf = rvf_text.replace(
        '"container_id":"rvf-neg-smuggling-001"',
        '"container_id":"shadow-id","container_id":"rvf-neg-smuggling-001"',
        1,
    ).encode("utf-8")
    with pytest.raises(RvfRvqsContractError) as dup_rvf_exc:
        unpack_rvf(dup_rvf)
    assert dup_rvf_exc.value.code is RvfRvqsErrorCode.INVALID_CONTAINER_ENCODING

    with pytest.raises(RvfRvqsContractError) as dup_rvqs_exc:
        unpack_rvqs(_wrap_rvf_payload_as_rvqs(dup_rvf))
    assert dup_rvqs_exc.value.code is RvfRvqsErrorCode.INVALID_CONTAINER_ENCODING

    # 5. Colisão de chaves Unicode NFC em .rvf
    nfc_rvf = rvf_text.replace(
        '"metadata":{}',
        '"metadata":{"caf\\u00e9":1,"cafe\\u0301":2}',
        1,
    ).encode("utf-8")
    with pytest.raises(RvfRvqsContractError) as nfc_rvf_exc:
        unpack_rvf(nfc_rvf)
    assert nfc_rvf_exc.value.code is RvfRvqsErrorCode.INVALID_CONTAINER_ENCODING

    # 6. Constantes não-finitas (NaN e Infinity) em .rvf
    for token in ("NaN", "Infinity", "-Infinity"):
        non_finite_rvf = rvf_text.replace(
            '"metadata":{}',
            f'"metadata":{{"score":{token}}}',
            1,
        ).encode("utf-8")
        with pytest.raises(RvfRvqsContractError) as nf_exc:
            unpack_rvf(non_finite_rvf)
        assert nf_exc.value.code is RvfRvqsErrorCode.INVALID_CONTAINER_ENCODING

    # 7. Chave JSON duplicada, colisão NFC e NaN/Infinity no manifesto .wasm
    real_wasm_sha = base_obj["wasm_verifier"]["sha256"]
    bad_manifests = [
        f'{{"sha256":"{real_wasm_sha}","sha256":"{real_wasm_sha}"}}',
        f'{{"sha256":"{real_wasm_sha}","caf\\u00e9":1,"cafe\\u0301":2}}',
        f'{{"sha256":"{real_wasm_sha}","abi_version":NaN}}',
        f'{{"sha256":"{real_wasm_sha}","abi_version":Infinity}}',
    ]
    for idx, manifest_raw in enumerate(bad_manifests):
        manifest_file = tmp_path / f"bad_wasm_manifest_{idx}.json"
        manifest_file.write_text(manifest_raw, encoding="utf-8")
        with pytest.raises(RvfRvqsContractError) as manifest_exc:
            load_offline_wasm_verifier(
                DEFAULT_OFFLINE_WASM_PATH,
                manifest_path=manifest_file,
            )
        assert manifest_exc.value.code is RvfRvqsErrorCode.WASM_DIGEST_MISMATCH


def test_validate_afir_mmr_section_scales_linearly_without_quadratic_recomputation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Valida paridade bit-a-bit da MMR incremental contra compute_mmr_root sem recomputação O(N²)."""
    num_receipts = 200
    receipt_hashes = [
        "0x" + hashlib.sha256(f"afir-scale-receipt-{i}".encode()).hexdigest()
        for i in range(num_receipts)
    ]

    # Constrói as raízes esperadas de forma incremental e confere paridade bit-a-bit com compute_mmr_root
    peaks: dict[int, bytes] = {}
    max_height = 0
    entries: list[RvfAfirMmrReceiptEntry] = []
    previous_hash = ZERO_BYTES32_HEX
    for idx, receipt_hash in enumerate(receipt_hashes):
        node = bytes.fromhex(receipt_hash[2:])
        height = 0
        leaf_idx = idx
        while (leaf_idx & 1) == 1:
            node = keccak256(peaks.pop(height) + node)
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
        running_root = "0x" + root_bytes.hex()
        entries.append(
            RvfAfirMmrReceiptEntry(
                receipt_hash=receipt_hash,
                parent_hash=previous_hash,
                mmr_root=running_root,
                sequence=idx + 1,
            )
        )
        previous_hash = receipt_hash

    for prefix_len in (1, 2, 3, 4, 7, 8, 15, 16, 31, 32, 63, 64, 127, 128, 199, num_receipts):
        expected_prefix_root = compute_mmr_root(receipt_hashes[:prefix_len])
        assert entries[prefix_len - 1].mmr_root == expected_prefix_root

    expected_final_root = compute_mmr_root(receipt_hashes)
    assert entries[-1].mmr_root == expected_final_root

    # Instrumenta chamadas para impedir regressão O(N²) (201 chamadas / ~20.099 keccak256)
    compute_mmr_root_calls = 0
    keccak_calls = 0
    orig_compute_mmr_root = rvf_rvqs_codec.compute_mmr_root
    orig_keccak256 = episodic_memory.keccak256

    def _counting_compute_mmr_root(hashes: Any) -> str:
        nonlocal compute_mmr_root_calls
        compute_mmr_root_calls += 1
        return orig_compute_mmr_root(hashes)

    def _counting_keccak256(data: bytes) -> bytes:
        nonlocal keccak_calls
        keccak_calls += 1
        return orig_keccak256(data)

    monkeypatch.setattr(rvf_rvqs_codec, "compute_mmr_root", _counting_compute_mmr_root)
    monkeypatch.setattr(episodic_memory, "keccak256", _counting_keccak256)
    if hasattr(rvf_rvqs_codec, "keccak256"):
        monkeypatch.setattr(rvf_rvqs_codec, "keccak256", _counting_keccak256)

    recomputed = validate_afir_mmr_section(entries, expected_final_root)
    assert recomputed == expected_final_root
    assert compute_mmr_root_calls == 0
    assert 0 < keccak_calls < 2_000

    # Confirma que adulteração em raiz intermediária ainda falha fechado
    tampered_entries = list(entries)
    tampered_entries[150] = RvfAfirMmrReceiptEntry(
        receipt_hash=entries[150].receipt_hash,
        parent_hash=entries[150].parent_hash,
        mmr_root="0x" + _flip_hex_char(entries[150].mmr_root[2:]),
        sequence=entries[150].sequence,
    )
    with pytest.raises(RvfRvqsContractError) as tampered_exc:
        validate_afir_mmr_section(tampered_entries, expected_final_root)
    assert tampered_exc.value.code is RvfRvqsErrorCode.MMR_ROOT_MISMATCH


@pytest.mark.parametrize(
    "bad_hex64",
    [
        "aa" + (" " * 60) + "bb",
        "aa" + ("\t" * 60) + "bb",
        "aa" + ("\n" * 60) + "bb",
        "0x" + "aa" + (" " * 60) + "bb",
    ],
)
def test_rvf_rvqs_hex_validators_reject_internal_whitespace(bad_hex64: str) -> None:
    """Validadores hex de rvf_rvqs_contract e rvf_rvqs_codec devem rejeitar whitespace interno."""
    from arkhe_runtime.rvf_rvqs_codec import _require_hex64_value
    from arkhe_runtime.rvf_rvqs_contract import _require_bytes32_hex, _require_hex64

    with pytest.raises(RvfRvqsContractError):
        _require_hex64(bad_hex64, "digest", RvfRvqsErrorCode.INVALID_CONTAINER_ENCODING)

    with pytest.raises(RvfRvqsContractError):
        _require_bytes32_hex(bad_hex64, "receipt_hash", RvfRvqsErrorCode.INVALID_CONTAINER_ENCODING)

    with pytest.raises(RvfRvqsContractError):
        _require_hex64_value(
            bad_hex64, field_name="digest", code=RvfRvqsErrorCode.INVALID_CONTAINER_ENCODING
        )


@pytest.mark.parametrize(
    ("whitespace_label", "whitespace_hex64"),
    [
        ("space", "aa" + (" " * 60) + "bb"),
        ("tab", "aa" + ("\t" * 60) + "bb"),
        ("newline", "aa" + ("\n" * 60) + "bb"),
    ],
)
def test_rvf_rvqs_rejects_internal_ascii_whitespace_in_hex_digests(
    whitespace_label: str,
    whitespace_hex64: str,
) -> None:
    """Rejeita fail-closed digests hexadecimais de 64 chars com whitespace ASCII interno."""
    del whitespace_label
    valid_bytes32 = "0x" + HEX_A
    valid_wasm_bytes = b"\x00asm\x01\x00\x00\x00"
    valid_wasm_sha = hashlib.sha256(valid_wasm_bytes).hexdigest()

    # 1. RvfAfirMmrReceiptEntry: _require_bytes32_hex (receipt_hash, parent_hash, mmr_root) e _require_hex64 (payload_digest)
    with pytest.raises(RvfRvqsContractError) as receipt_hash_exc:
        RvfAfirMmrReceiptEntry(
            receipt_hash="0x" + whitespace_hex64,
            parent_hash=ZERO_BYTES32_HEX,
            mmr_root=valid_bytes32,
            sequence=1,
        )
    assert receipt_hash_exc.value.code is RvfRvqsErrorCode.INVALID_AFIR_MMR_RECEIPT

    with pytest.raises(RvfRvqsContractError) as parent_hash_exc:
        RvfAfirMmrReceiptEntry(
            receipt_hash=valid_bytes32,
            parent_hash="0x" + whitespace_hex64,
            mmr_root=valid_bytes32,
            sequence=1,
        )
    assert parent_hash_exc.value.code is RvfRvqsErrorCode.INVALID_AFIR_MMR_RECEIPT

    with pytest.raises(RvfRvqsContractError) as mmr_root_exc:
        RvfAfirMmrReceiptEntry(
            receipt_hash=valid_bytes32,
            parent_hash=ZERO_BYTES32_HEX,
            mmr_root="0x" + whitespace_hex64,
            sequence=1,
        )
    assert mmr_root_exc.value.code is RvfRvqsErrorCode.INVALID_AFIR_MMR_RECEIPT

    with pytest.raises(RvfRvqsContractError) as payload_digest_exc:
        RvfAfirMmrReceiptEntry(
            receipt_hash=valid_bytes32,
            parent_hash=ZERO_BYTES32_HEX,
            mmr_root=valid_bytes32,
            sequence=1,
            payload_digest=whitespace_hex64,
        )
    assert payload_digest_exc.value.code is RvfRvqsErrorCode.INVALID_AFIR_MMR_RECEIPT

    # 2. RvfWasmVerifierSection: _require_hex64 (sha256 e trusted_base_sha256)
    with pytest.raises(RvfRvqsContractError) as wasm_sha_exc:
        RvfWasmVerifierSection(
            artifact_path="verification/artifacts/arkhe_verify_invariants.wasm",
            sha256=whitespace_hex64,
            wasm_bytes=valid_wasm_bytes,
        )
    assert wasm_sha_exc.value.code is RvfRvqsErrorCode.WASM_DIGEST_MISMATCH

    with pytest.raises(RvfRvqsContractError) as trusted_base_exc:
        RvfWasmVerifierSection(
            artifact_path="verification/artifacts/arkhe_verify_invariants.wasm",
            sha256=valid_wasm_sha,
            wasm_bytes=valid_wasm_bytes,
            trusted_base_sha256=whitespace_hex64,
        )
    assert trusted_base_exc.value.code is RvfRvqsErrorCode.WASM_DIGEST_MISMATCH

    # 3. rvf_rvqs_codec._require_hex64_value diretamente
    with pytest.raises(RvfRvqsContractError) as codec_helper_exc:
        rvf_rvqs_codec._require_hex64_value(
            whitespace_hex64,
            field_name="f1_manifest.dependency_root_digest",
            code=RvfRvqsErrorCode.INVALID_F1_MANIFEST,
        )
    assert codec_helper_exc.value.code is RvfRvqsErrorCode.INVALID_F1_MANIFEST

    # 4. validate_rvf_container com dependency_root_digest adulterado por whitespace ASCII interno
    base_contract = build_rvf_container_from_artifacts(
        container_id="rvf-neg-whitespace-hex-001",
        manifest=_build_f1_manifest(),
        receipts=_build_afir_mmr_receipts(),
        created_at=1_766_500_400,
    )
    tampered_f1_manifest = dict(base_contract.f1_manifest)
    tampered_f1_manifest["dependency_root_digest"] = whitespace_hex64
    tampered_contract = RvfContainerContract(
        container_id=base_contract.container_id,
        f1_manifest=tampered_f1_manifest,
        f1_manifest_digest=sha256_canonical(tampered_f1_manifest),
        afir_mmr_receipts=base_contract.afir_mmr_receipts,
        mmr_root=base_contract.mmr_root,
        wasm_verifier=base_contract.wasm_verifier,
        created_at=base_contract.created_at,
        schema_version=base_contract.schema_version,
        metadata=base_contract.metadata,
    )
    with pytest.raises(RvfRvqsContractError) as container_exc:
        validate_rvf_container(tampered_contract)
    assert container_exc.value.code is RvfRvqsErrorCode.INVALID_F1_MANIFEST


@pytest.mark.parametrize(
    "bad_hex",
    [
        "aa" + (" " * 60) + "bb",
        "aa\t" + ("0" * 60) + "bb",
        "0x" + ("a" * 62),
    ],
)
def test_rvf_rvqs_hex_validators_reject_whitespace_bypass(bad_hex: str) -> None:
    """Fail-closed: validadores hex de rvf_rvqs_contract e rvf_rvqs_codec rejeitam whitespace interno."""
    from arkhe_runtime.rvf_rvqs_codec import _require_hex64_value
    from arkhe_runtime.rvf_rvqs_contract import _require_bytes32_hex, _require_hex64

    code = RvfRvqsErrorCode.INVALID_CONTAINER_ENCODING
    assert _require_hex64("a" * 64, "digest", code) == "a" * 64
    assert _require_bytes32_hex("0x" + ("b" * 64), "root", code) == "0x" + ("b" * 64)
    assert _require_hex64_value("c" * 64, field_name="digest", code=code) == "c" * 64

    with pytest.raises(RvfRvqsContractError):
        _require_hex64(bad_hex, "digest", code)

    with pytest.raises(RvfRvqsContractError):
        _require_bytes32_hex(bad_hex, "root", code)

    with pytest.raises(RvfRvqsContractError):
        _require_bytes32_hex(
            "0x" + bad_hex if not bad_hex.startswith("0x") else bad_hex,
            "root",
            code,
        )

    with pytest.raises(RvfRvqsContractError):
        _require_hex64_value(bad_hex, field_name="digest", code=code)


def test_rvf_rvqs_rejects_whitespace_hex_bypass_fail_closed() -> None:
    """Rejeita fail-closed digests hex com whitespace interno/externo aceitos por bytes.fromhex()."""
    whitespace_hex64 = "aa" + (" " * 60) + "bb"
    assert len(whitespace_hex64) == 64
    whitespace_variants = (
        whitespace_hex64,
        "aa" + ("\t" * 60) + "bb",
        "aa" + ("\n" * 60) + "bb",
        "aa" + ("\r" * 60) + "bb",
        "aa" + ("\v" * 60) + "bb",
        "aa" + ("\f" * 60) + "bb",
        " " + ("a" * 62) + " ",
    )

    valid_receipt_hash = "0x" + HEX_A
    valid_mmr_root = compute_mmr_root([valid_receipt_hash])

    # 1. RvfAfirMmrReceiptEntry.__post_init__ (receipt_hash, parent_hash, mmr_root, payload_digest)
    for bad_hex in whitespace_variants:
        for bad_bytes32 in (bad_hex, "0x" + bad_hex):
            with pytest.raises(RvfRvqsContractError) as receipt_exc:
                RvfAfirMmrReceiptEntry(
                    receipt_hash=bad_bytes32,
                    parent_hash=ZERO_BYTES32_HEX,
                    mmr_root=valid_mmr_root,
                    sequence=1,
                )
            assert receipt_exc.value.code is RvfRvqsErrorCode.INVALID_AFIR_MMR_RECEIPT

            with pytest.raises(RvfRvqsContractError) as parent_exc:
                RvfAfirMmrReceiptEntry(
                    receipt_hash=valid_receipt_hash,
                    parent_hash=bad_bytes32,
                    mmr_root=valid_mmr_root,
                    sequence=1,
                )
            assert parent_exc.value.code is RvfRvqsErrorCode.INVALID_AFIR_MMR_RECEIPT

            with pytest.raises(RvfRvqsContractError) as mmr_exc:
                RvfAfirMmrReceiptEntry(
                    receipt_hash=valid_receipt_hash,
                    parent_hash=ZERO_BYTES32_HEX,
                    mmr_root=bad_bytes32,
                    sequence=1,
                )
            assert mmr_exc.value.code is RvfRvqsErrorCode.INVALID_AFIR_MMR_RECEIPT

        with pytest.raises(RvfRvqsContractError) as payload_exc:
            RvfAfirMmrReceiptEntry(
                receipt_hash=valid_receipt_hash,
                parent_hash=ZERO_BYTES32_HEX,
                mmr_root=valid_mmr_root,
                sequence=1,
                payload_digest=bad_hex,
            )
        assert payload_exc.value.code is RvfRvqsErrorCode.INVALID_AFIR_MMR_RECEIPT

    # Whitespace externo em bytes32 também deve falhar fechado
    for padded_bytes32 in (f"  0x{HEX_A}  ", f"\n0x{HEX_A}\t"):
        with pytest.raises(RvfRvqsContractError) as padded_exc:
            RvfAfirMmrReceiptEntry(
                receipt_hash=padded_bytes32,
                parent_hash=ZERO_BYTES32_HEX,
                mmr_root=valid_mmr_root,
                sequence=1,
            )
        assert padded_exc.value.code is RvfRvqsErrorCode.INVALID_AFIR_MMR_RECEIPT

    # 2. RvfWasmVerifierSection.__post_init__ (sha256 e trusted_base_sha256)
    real_wasm_bytes = DEFAULT_OFFLINE_WASM_PATH.read_bytes()
    real_wasm_sha256 = hashlib.sha256(real_wasm_bytes).hexdigest()
    with pytest.raises(RvfRvqsContractError) as wasm_sha_exc:
        RvfWasmVerifierSection(
            artifact_path="verification/artifacts/arkhe_verify_invariants.wasm",
            sha256=whitespace_hex64,
            wasm_bytes=real_wasm_bytes,
        )
    assert wasm_sha_exc.value.code is RvfRvqsErrorCode.WASM_DIGEST_MISMATCH

    with pytest.raises(RvfRvqsContractError) as wasm_tb_exc:
        RvfWasmVerifierSection(
            artifact_path="verification/artifacts/arkhe_verify_invariants.wasm",
            sha256=real_wasm_sha256,
            wasm_bytes=real_wasm_bytes,
            trusted_base_sha256=whitespace_hex64,
        )
    assert wasm_tb_exc.value.code is RvfRvqsErrorCode.WASM_DIGEST_MISMATCH

    # 3. RvfContainerContract.__post_init__ (f1_manifest_digest e mmr_root)
    manifest = _build_f1_manifest()
    canonical_manifest = manifest.to_canonical_dict()
    valid_entry = RvfAfirMmrReceiptEntry(
        receipt_hash=valid_receipt_hash,
        parent_hash=ZERO_BYTES32_HEX,
        mmr_root=valid_mmr_root,
        sequence=1,
    )
    valid_wasm = load_offline_wasm_verifier(
        DEFAULT_OFFLINE_WASM_PATH,
        manifest_path=DEFAULT_OFFLINE_WASM_MANIFEST_PATH,
    )
    with pytest.raises(RvfRvqsContractError) as f1_digest_exc:
        RvfContainerContract(
            container_id="rvf-neg-ws-hex-001",
            f1_manifest=canonical_manifest,
            f1_manifest_digest=whitespace_hex64,
            afir_mmr_receipts=(valid_entry,),
            mmr_root=valid_mmr_root,
            wasm_verifier=valid_wasm,
            created_at=1_766_500_400,
        )
    assert f1_digest_exc.value.code is RvfRvqsErrorCode.F1_MANIFEST_DIGEST_MISMATCH

    with pytest.raises(RvfRvqsContractError) as contract_mmr_exc:
        RvfContainerContract(
            container_id="rvf-neg-ws-hex-002",
            f1_manifest=canonical_manifest,
            f1_manifest_digest=manifest.artifact_digest(),
            afir_mmr_receipts=(valid_entry,),
            mmr_root="0x" + whitespace_hex64,
            wasm_verifier=valid_wasm,
            created_at=1_766_500_401,
        )
    assert contract_mmr_exc.value.code is RvfRvqsErrorCode.MMR_ROOT_MISMATCH

    # 4. rvf_rvqs_codec._require_hex64_value e pontos de entrada públicos do codec
    for bad_hex in whitespace_variants:
        with pytest.raises(RvfRvqsContractError) as codec_hex_exc:
            rvf_rvqs_codec._require_hex64_value(
                bad_hex,
                field_name="container_digest",
                code=RvfRvqsErrorCode.CONTAINER_DIGEST_MISMATCH,
            )
        assert codec_hex_exc.value.code is RvfRvqsErrorCode.CONTAINER_DIGEST_MISMATCH

    bad_manifest = dict(canonical_manifest)
    bad_manifest["dependency_root_digest"] = whitespace_hex64
    with pytest.raises(RvfRvqsContractError) as dep_root_exc:
        validate_f1_manifest_section(bad_manifest, sha256_canonical(bad_manifest))
    assert dep_root_exc.value.code is RvfRvqsErrorCode.INVALID_F1_MANIFEST

    valid_contract = build_rvf_container_from_artifacts(
        container_id="rvf-neg-ws-hex-003",
        manifest=manifest,
        receipts=_build_afir_mmr_receipts(),
        created_at=1_766_500_402,
    )
    valid_rvf_bytes = pack_rvf(valid_contract)
    with pytest.raises(RvfRvqsContractError) as pin_ws_exc:
        unpack_rvf(valid_rvf_bytes, expected_wasm_sha256=whitespace_hex64)
    assert pin_ws_exc.value.code is RvfRvqsErrorCode.WASM_DIGEST_MISMATCH

    tampered_container_digest = json.loads(valid_rvf_bytes.decode("utf-8"))
    tampered_container_digest["container_digest"] = whitespace_hex64
    with pytest.raises(RvfRvqsContractError) as container_ws_exc:
        unpack_rvf(canonical_json_bytes(tampered_container_digest))
    assert container_ws_exc.value.code is RvfRvqsErrorCode.CONTAINER_DIGEST_MISMATCH


def test_pretraining_serving_and_rvf_hex_validators_ast_forbids_bytes_fromhex() -> None:
    """Guarda AST: `_require_hex*` e `_require_bytes32*` de pré-treino, serving e RVF/RVQS não chamam `bytes.fromhex()`."""
    runtime_dir = Path(__file__).resolve().parents[1] / "arkhe_runtime"
    target_modules = (
        runtime_dir / "pretraining_arch_contract.py",
        runtime_dir / "pretraining_mup_runner.py",
        runtime_dir / "pretraining_pipeline.py",
        runtime_dir / "pretraining_shard_verifier.py",
        runtime_dir / "training_dynamics_contract.py",
        runtime_dir / "isoflop_proxy_runner.py",
        runtime_dir / "isoflop_scaling_fitter.py",
        runtime_dir / "mup_coordinate_check.py",
        runtime_dir / "serving_optimization_contract.py",
        runtime_dir / "inference_envelope.py",
        runtime_dir / "rvf_rvqs_contract.py",
        runtime_dir / "rvf_rvqs_codec.py",
    )

    checked_validators: set[tuple[str, str]] = set()
    rvf_strict_hex_calls: dict[tuple[str, str], bool] = {}
    violations: list[str] = []

    for module_path in target_modules:
        assert module_path.exists(), f"Módulo esperado ausente para auditoria AST: {module_path}"
        tree = ast.parse(module_path.read_text(encoding="utf-8"), filename=str(module_path))
        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            if not node.name.startswith(("_require_hex", "_require_bytes32")):
                continue
            key = (module_path.name, node.name)
            checked_validators.add(key)

            uses_strict_hex = False
            for subnode in ast.walk(node):
                if not isinstance(subnode, ast.Call):
                    continue
                func = subnode.func
                if (
                    isinstance(func, ast.Attribute)
                    and func.attr == "fromhex"
                    and isinstance(func.value, ast.Name)
                    and func.value.id in {"bytes", "bytearray"}
                ):
                    violations.append(
                        f"{module_path.name}:{subnode.lineno} em {node.name}() chama {func.value.id}.fromhex()"
                    )
                if isinstance(func, ast.Name) and func.id == "is_strict_hex":
                    uses_strict_hex = True
                elif isinstance(func, ast.Attribute) and func.attr == "is_strict_hex":
                    uses_strict_hex = True

            if module_path.name in {"rvf_rvqs_contract.py", "rvf_rvqs_codec.py"}:
                rvf_strict_hex_calls[key] = uses_strict_hex

    expected_validators = {
        ("pretraining_arch_contract.py", "_require_hex64"),
        ("training_dynamics_contract.py", "_require_hex64"),
        ("rvf_rvqs_contract.py", "_require_hex64"),
        ("rvf_rvqs_contract.py", "_require_bytes32_hex"),
        ("rvf_rvqs_codec.py", "_require_hex64_value"),
    }
    assert expected_validators <= checked_validators, (
        f"Validadores esperados ausentes na inspeção AST: {sorted(expected_validators - checked_validators)}"
    )
    assert not violations, "Chamadas proibidas a bytes.fromhex() detectadas:\n" + "\n".join(
        violations
    )
    for key in (
        ("rvf_rvqs_contract.py", "_require_hex64"),
        ("rvf_rvqs_contract.py", "_require_bytes32_hex"),
        ("rvf_rvqs_codec.py", "_require_hex64_value"),
    ):
        assert rvf_strict_hex_calls.get(key) is True, (
            f"{key[0]}:{key[1]} deve delegar validação hexadecimal para f01_jcs_core.is_strict_hex"
        )
