"""Testes de regressão de consumidor para guarda fail-closed anti-pickle em `arkhe_runtime`."""

from __future__ import annotations

import json
import os
import pickle
import struct
from pathlib import Path

import pytest
from arkhe_runtime.anti_pickle_guard import (
    UnsafePickleArtifactError,
    assert_not_pickle_artifact,
    assert_not_pickle_file,
)
from arkhe_runtime.model_artifact_manifest import (
    AiArtifactPin,
    compute_weights_sha256,
)


class _ExploitPayload:
    def __reduce__(self) -> tuple[object, tuple[str]]:
        return (os.system, ("echo should-never-execute",))


def test_model_loaders_reject_pickle_extension_and_disguised_magic_bytes(
    tmp_path: Path,
) -> None:
    """Teste consumidor que falha ao remover o controle anti-pickle de `model_artifact_manifest`."""
    # 1. Extensões `.pkl` / `.pickle` rejeitadas no manifesto e no pin AIBOM.
    for ext in (".pkl", ".pickle"):
        bad_path = tmp_path / f"weights{ext}"
        bad_path.write_bytes(b"non-pickle-bytes")
        with pytest.raises(UnsafePickleArtifactError, match="FAIL_CLOSED"):
            assert_not_pickle_file(bad_path)
        with pytest.raises(UnsafePickleArtifactError, match="FAIL_CLOSED"):
            compute_weights_sha256(b"non-pickle-bytes", artifact_path=bad_path)

        pin = AiArtifactPin(
            model_id="arkhe-10m-v1",
            hf_commit_sha="a" * 40,
            weights_sha256="b" * 64,
            policy_epoch=1,
            safety_plane_epoch=1,
            signature_ref="sig:ed25519:v1",
            artifact_uri=f"https://huggingface.co/arkhe/model/resolve/{'a' * 40}/model{ext}",
        )
        with pytest.raises(UnsafePickleArtifactError, match="FAIL_CLOSED"):
            pin.to_canonical_dict()

    # 2. Payloads pickle (protocolos 0–5) renomeados como `.bin` / `.pt` rejeitados fail-closed.
    for proto in range(6):
        exploit_bytes = pickle.dumps(_ExploitPayload(), protocol=proto)
        benign_bytes = pickle.dumps({"weights": [1, 2, 3]}, protocol=proto)
        for disguised in (f"model_p{proto}.bin", f"model_p{proto}.pt"):
            disguised_path = tmp_path / disguised
            disguised_path.write_bytes(exploit_bytes)
            with pytest.raises(UnsafePickleArtifactError, match="FAIL_CLOSED"):
                assert_not_pickle_file(disguised_path)
            with pytest.raises(UnsafePickleArtifactError, match="FAIL_CLOSED"):
                compute_weights_sha256(exploit_bytes, artifact_path=disguised_path)
            with pytest.raises(UnsafePickleArtifactError, match="FAIL_CLOSED"):
                compute_weights_sha256(benign_bytes, artifact_path=disguised_path)
            with pytest.raises(UnsafePickleArtifactError, match="FAIL_CLOSED"):
                compute_weights_sha256(exploit_bytes)

    # 3. Controle positivo: safetensors válido (incluindo borda len=640 -> 0x80 0x02) é aceito.
    st_hdr = json.dumps({"w": {"dtype": "F32", "shape": [1], "data_offsets": [0, 4]}}).encode()
    st_bytes = struct.pack("<Q", len(st_hdr)) + st_hdr + b"\x00\x00\x00\x00"
    digest = compute_weights_sha256(st_bytes, artifact_path=tmp_path / "model.safetensors")
    assert len(digest) == 64

    edge_hdr = ("{" + '"k":"' + "a" * (640 - 8) + '"}').encode("utf-8")
    assert len(edge_hdr) == 640
    assert_not_pickle_artifact("edge.safetensors", struct.pack("<Q", len(edge_hdr)) + edge_hdr)

    valid_pin = AiArtifactPin(
        model_id="arkhe-10m-v1",
        hf_commit_sha="a" * 40,
        weights_sha256=digest,
        policy_epoch=1,
        safety_plane_epoch=1,
        signature_ref="sig:ed25519:v1",
        artifact_uri=f"https://huggingface.co/arkhe/model/resolve/{'a' * 40}/model.safetensors",
    )
    assert valid_pin.to_canonical_dict()["weights_sha256"] == digest
