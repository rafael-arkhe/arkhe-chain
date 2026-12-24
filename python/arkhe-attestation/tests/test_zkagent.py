"""Testes consumidores e negativos fail-closed para o envelope `.zkagent` vinculado a AFiR/MMR."""

from __future__ import annotations

import hashlib
import hmac
import json
import zipfile
from dataclasses import replace
from pathlib import Path

import pytest
from arkhe_attestation import (
    REJECTED_AFIR_MMR_BINDING_MISMATCH,
    REJECTED_EMPTY_PROOF,
    REJECTED_INVALID_ENVELOPE,
    REJECTED_INVALID_SNARK_PROOF,
    REJECTED_MISSING_MMR_ANCHOR,
    REJECTED_MISSING_SNARK_BACKEND,
    REJECTED_MISSING_VERIFYING_KEY,
    REJECTED_SECRET_LEAKAGE,
    REJECTED_UNKNOWN_VERIFYING_KEY,
    REJECTED_UNSUPPORTED_PROOF_SCHEME,
    ZKAGENT_APPROVED,
    DefaultZkAgentVerifier,
    ProofSchemeId,
    ZkAgentEnvelope,
    ZkAgentSecretLeakageError,
    compute_ovb_mmr_root,
    compute_zkagent_binding_digest,
    package_zkagent_envelope,
    read_zkagent_package,
    write_zkagent_package,
)

SCHEME_VECTORS_PATH = (
    Path(__file__).resolve().parents[3] / "circuits" / "schemes" / "test_vectors.json"
)


class _DeterministicSnarkBackend:
    """Backend SNARK determinístico baseado em HMAC-SHA256 sobre (esquema, VK, digest público).

    Permite testar o fluxo completo de verificação criptográfica de prova vinculada ao
    `binding_digest` (incluindo `afir_receipt_id` e `mmr_root`) e rejeitar qualquer
    adulteração de `proof_bytes`, `verifying_key` ou `public_inputs_digest`.
    """

    def __init__(self, expected_proof_prefix: bytes) -> None:
        self._expected_proof_prefix = expected_proof_prefix

    def build_proof(
        self,
        *,
        proof_scheme: str,
        verifying_key: bytes,
        public_inputs_digest: bytes,
    ) -> bytes:
        tag = hmac.new(
            verifying_key,
            proof_scheme.encode("utf-8") + public_inputs_digest,
            hashlib.sha256,
        ).digest()
        return self._expected_proof_prefix + tag

    def verify_snark(
        self,
        *,
        proof_scheme: str,
        verifying_key_id: str,
        verifying_key: bytes,
        public_inputs_digest: bytes,
        proof_bytes: bytes,
    ) -> bool:
        del verifying_key_id
        expected = self.build_proof(
            proof_scheme=proof_scheme,
            verifying_key=verifying_key,
            public_inputs_digest=public_inputs_digest,
        )
        return hmac.compare_digest(proof_bytes, expected)


class _ExplodingSnarkBackend:
    """Backend que lança exceção inesperada para confirmar comportamento fail-closed."""

    def verify_snark(
        self,
        *,
        proof_scheme: str,
        verifying_key_id: str,
        verifying_key: bytes,
        public_inputs_digest: bytes,
        proof_bytes: bytes,
    ) -> bool:
        del proof_scheme, verifying_key_id, verifying_key, public_inputs_digest, proof_bytes
        raise RuntimeError("falha interna do verificador SNARK")


def _load_bn254_vector() -> tuple[bytes, bytes]:
    data = json.loads(SCHEME_VECTORS_PATH.read_text(encoding="utf-8"))
    for vec in data["vectors"]:
        if vec["proof_scheme_id"] == ProofSchemeId.BN254_GROTH16.value:
            return (
                bytes.fromhex(vec["proof_bytes_hex"]),
                bytes.fromhex(vec["verifying_key_cosmwasm_hex"]),
            )
    raise AssertionError("vetor BN254 Groth16 ausente em circuits/schemes/test_vectors.json")


def _build_valid_envelope_and_context() -> tuple[
    ZkAgentEnvelope,
    DefaultZkAgentVerifier,
    list[str],
    str,
    str,
]:
    groth16_proof_prefix, vk_bytes = _load_bn254_vector()
    vk_id = "vk:bn254:groth16:agent-exec:v1"
    afir_receipt_id = hashlib.sha256(b'ARKHE-RECEIPT-V1\n{"action":"exec-1"}').hexdigest()
    mmr_leaves = [
        hashlib.sha256(b'ARKHE-RECEIPT-V1\n{"action":"exec-0"}').hexdigest(),
        afir_receipt_id,
    ]
    mmr_root = compute_ovb_mmr_root(mmr_leaves)

    metadata = {
        "agent_id": "agent-fiduciario-01",
        "model_id": "arkhe-llm-v2",
        "runtime_version": "0.1.0",
        "executed_at_secs": 1_800_000_000,
    }
    input_payload = b'{"prompt":"auditar recibo AFiR"}'
    output_payload = b'{"verdict":"PASS","receipt_bound":true}'

    binding_digest = compute_zkagent_binding_digest(
        execution_metadata=metadata,
        input_sha256=hashlib.sha256(input_payload).hexdigest(),
        output_sha256=hashlib.sha256(output_payload).hexdigest(),
        proof_scheme=ProofSchemeId.BN254_GROTH16.value,
        verifying_key_id=vk_id,
        afir_receipt_id=afir_receipt_id,
        mmr_root=mmr_root,
    )
    backend = _DeterministicSnarkBackend(groth16_proof_prefix)
    proof_bytes = backend.build_proof(
        proof_scheme=ProofSchemeId.BN254_GROTH16.value,
        verifying_key=vk_bytes,
        public_inputs_digest=bytes.fromhex(binding_digest),
    )

    envelope = package_zkagent_envelope(
        execution_metadata=metadata,
        input_payload=input_payload,
        output_payload=output_payload,
        proof_scheme=ProofSchemeId.BN254_GROTH16,
        verifying_key_id=vk_id,
        proof_bytes=proof_bytes,
        afir_receipt_id=afir_receipt_id,
        mmr_leaves=mmr_leaves,
    )
    verifier = DefaultZkAgentVerifier(
        verifying_keys={vk_id: vk_bytes},
        snark_backend=backend,
    )
    return envelope, verifier, mmr_leaves, mmr_root, afir_receipt_id


def test_zkagent_package_verifies_snark_and_afir_mmr_binding_fail_closed(tmp_path: Path) -> None:
    """Teste consumidor principal: empacota `.zkagent`, verifica SNARK + AFiR/MMR e rejeita adulterações."""
    envelope, verifier, mmr_leaves, mmr_root, afir_receipt_id = _build_valid_envelope_and_context()

    # 1. Caminho feliz ponta a ponta via arquivo `.zkagent` em disco.
    pkg_path = tmp_path / "execucao-agente.zkagent"
    write_zkagent_package(envelope, pkg_path)
    loaded = read_zkagent_package(pkg_path)
    assert loaded == envelope

    ok_result = verifier.verify_package(
        pkg_path,
        mmr_leaves=mmr_leaves,
        expected_mmr_root=mmr_root,
        expected_afir_receipt_id=afir_receipt_id,
    )
    assert ok_result.allowed is True
    assert ok_result.reason == ZKAGENT_APPROVED
    assert all(ok_result.checks.values())

    # 2. Caso negativo: prova SNARK adulterada (1 bit invertido) -> rejeitado fail-closed.
    tampered_proof = bytearray(envelope.proof_bytes)
    tampered_proof[-1] ^= 0x01
    tampered_env = replace(envelope, proof_bytes=bytes(tampered_proof))
    tampered_res = verifier.verify(
        tampered_env,
        mmr_leaves=mmr_leaves,
        expected_afir_receipt_id=afir_receipt_id,
    )
    assert tampered_res.allowed is False
    assert tampered_res.reason == REJECTED_INVALID_SNARK_PROOF
    assert tampered_res.checks["snark_proof_ok"] is False

    # 3. Caso negativo: `mmr_root` divergente (tanto no envelope quanto na âncora esperada).
    divergent_root = "f" * 64
    divergent_mmr_res = verifier.verify(
        envelope,
        expected_mmr_root=divergent_root,
        expected_afir_receipt_id=afir_receipt_id,
    )
    assert divergent_mmr_res.allowed is False
    assert divergent_mmr_res.reason == REJECTED_AFIR_MMR_BINDING_MISMATCH
    assert divergent_mmr_res.checks["afir_mmr_binding_ok"] is False

    # Mesmo recomputando `binding_digest` com `mmr_root` forjado, falha contra as folhas MMR reais.
    forged_binding = compute_zkagent_binding_digest(
        execution_metadata=envelope.execution_metadata,
        input_sha256=envelope.input_sha256,
        output_sha256=envelope.output_sha256,
        proof_scheme=envelope.proof_scheme,
        verifying_key_id=envelope.verifying_key_id,
        afir_receipt_id=envelope.afir_receipt_id,
        mmr_root=divergent_root,
    )
    forged_mmr_env = replace(envelope, mmr_root=divergent_root, binding_digest=forged_binding)
    forged_mmr_res = verifier.verify(
        forged_mmr_env,
        mmr_leaves=mmr_leaves,
        expected_afir_receipt_id=afir_receipt_id,
    )
    assert forged_mmr_res.allowed is False
    assert forged_mmr_res.reason == REJECTED_AFIR_MMR_BINDING_MISMATCH

    # 4. Caso negativo: `verifying_key_id` ausente (vazio) e desconhecido.
    missing_vk_env = replace(envelope, verifying_key_id="")
    missing_vk_res = verifier.verify(
        missing_vk_env,
        mmr_leaves=mmr_leaves,
        expected_afir_receipt_id=afir_receipt_id,
    )
    assert missing_vk_res.allowed is False
    assert missing_vk_res.reason == REJECTED_MISSING_VERIFYING_KEY
    assert missing_vk_res.checks["verifying_key_present"] is False

    unknown_vk_env = replace(envelope, verifying_key_id="vk:nao-registrada:v99")
    unknown_vk_res = verifier.verify(
        unknown_vk_env,
        mmr_leaves=mmr_leaves,
        expected_afir_receipt_id=afir_receipt_id,
    )
    assert unknown_vk_res.allowed is False
    assert unknown_vk_res.reason == REJECTED_UNKNOWN_VERIFYING_KEY
    assert unknown_vk_res.checks["verifying_key_trusted"] is False


def test_zkagent_verifier_rejects_unsupported_scheme_missing_anchor_and_backend_errors() -> None:
    """Valida rejeição fail-closed para esquema não suportado, ausência de âncora e falha de backend."""
    envelope, verifier, mmr_leaves, mmr_root, afir_receipt_id = _build_valid_envelope_and_context()

    # Esquema não suportado.
    bad_scheme_env = replace(envelope, proof_scheme="PROOF_SCHEME_PLONK_EXPERIMENTAL")
    bad_scheme_res = verifier.verify(bad_scheme_env, mmr_leaves=mmr_leaves)
    assert bad_scheme_res.allowed is False
    assert bad_scheme_res.reason == REJECTED_UNSUPPORTED_PROOF_SCHEME

    # Prova vazia e prova zerada.
    for empty_proof in (b"", b"\x00" * 32):
        res = verifier.verify(replace(envelope, proof_bytes=empty_proof), mmr_leaves=mmr_leaves)
        assert res.allowed is False
        assert res.reason == REJECTED_EMPTY_PROOF

    # Sem âncora MMR (nem `expected_mmr_root` nem `mmr_leaves`) -> falha fechado.
    no_anchor_res = verifier.verify(envelope)
    assert no_anchor_res.allowed is False
    assert no_anchor_res.reason == REJECTED_MISSING_MMR_ANCHOR

    # Recibo AFiR ausente nas folhas MMR -> falha fechado.
    unrelated_leaves = [hashlib.sha256(b"outra-folha").hexdigest()]
    unrelated_root = compute_ovb_mmr_root(unrelated_leaves)
    rebound_digest = compute_zkagent_binding_digest(
        execution_metadata=envelope.execution_metadata,
        input_sha256=envelope.input_sha256,
        output_sha256=envelope.output_sha256,
        proof_scheme=envelope.proof_scheme,
        verifying_key_id=envelope.verifying_key_id,
        afir_receipt_id=afir_receipt_id,
        mmr_root=unrelated_root,
    )
    unanchored_afir_env = replace(
        envelope,
        mmr_root=unrelated_root,
        binding_digest=rebound_digest,
    )
    unanchored_res = verifier.verify(unanchored_afir_env, mmr_leaves=unrelated_leaves)
    assert unanchored_res.allowed is False
    assert unanchored_res.reason == REJECTED_AFIR_MMR_BINDING_MISMATCH

    # Backend SNARK ausente -> falha fechado.
    _, vk_bytes = _load_bn254_vector()
    no_backend_verifier = DefaultZkAgentVerifier(
        verifying_keys={envelope.verifying_key_id: vk_bytes},
        snark_backend=None,
    )
    no_backend_res = no_backend_verifier.verify(envelope, expected_mmr_root=mmr_root)
    assert no_backend_res.allowed is False
    assert no_backend_res.reason == REJECTED_MISSING_SNARK_BACKEND

    # Exceção no backend SNARK -> falha fechado sem vazar exceção.
    exploding_verifier = DefaultZkAgentVerifier(
        verifying_keys={envelope.verifying_key_id: vk_bytes},
        snark_backend=_ExplodingSnarkBackend(),
    )
    exploding_res = exploding_verifier.verify(envelope, expected_mmr_root=mmr_root)
    assert exploding_res.allowed is False
    assert exploding_res.reason == REJECTED_INVALID_SNARK_PROOF


def test_zkagent_archive_integrity_and_zero_secret_leakage(tmp_path: Path) -> None:
    """Valida checksums SHA256SUMS do arquivo `.zkagent`, bloqueio de adulteração e zero segredos."""
    envelope, verifier, mmr_leaves, mmr_root, afir_receipt_id = _build_valid_envelope_and_context()

    # Vazamento de segredo privado deve ser bloqueado no empacotamento e na verificação.
    with pytest.raises(ZkAgentSecretLeakageError):
        package_zkagent_envelope(
            execution_metadata={"agent_id": "a1", "seed_hex": "deadbeef" * 8},
            input_payload=b"in",
            output_payload=b"out",
            proof_scheme=ProofSchemeId.BN254_GROTH16,
            verifying_key_id=envelope.verifying_key_id,
            proof_bytes=envelope.proof_bytes,
            afir_receipt_id=afir_receipt_id,
            mmr_leaves=mmr_leaves,
        )

    leaked_env = replace(
        envelope,
        execution_metadata={"agent_id": "a1", "schema_hint": "arkhe-secret/v1"},
    )
    leaked_res = verifier.verify(leaked_env, expected_mmr_root=mmr_root)
    assert leaked_res.allowed is False
    assert leaked_res.reason == REJECTED_SECRET_LEAKAGE

    # Pacote `.zkagent` com `proof.bin` corrompido (sem atualizar SHA256SUMS) falha fechado.
    pkg_path = tmp_path / "adulterado.zkagent"
    write_zkagent_package(envelope, pkg_path)
    tampered_pkg = tmp_path / "adulterado-checksum.zkagent"
    with (
        zipfile.ZipFile(pkg_path, "r") as zin,
        zipfile.ZipFile(tampered_pkg, "w", compression=zipfile.ZIP_DEFLATED) as zout,
    ):
        for name in zin.namelist():
            data = zin.read(name)
            if name == "proof.bin":
                data = data[:-1] + bytes([data[-1] ^ 0xFF])
            zout.writestr(name, data)

    corrupted_res = verifier.verify_package(tampered_pkg, mmr_leaves=mmr_leaves)
    assert corrupted_res.allowed is False
    assert corrupted_res.reason == REJECTED_INVALID_ENVELOPE

    # Round-trip JSON canônico preserva igualdade estrutural.
    assert ZkAgentEnvelope.from_dict(envelope.to_dict()) == envelope
