"""Testes consumidores e negativos fail-closed para o envelope `.zkagent` vinculado a AFiR/MMR."""

from __future__ import annotations

import hashlib
import hmac
import json
import re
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
    SUPPORTED_ZKAGENT_PROOF_SCHEMES,
    ZKAGENT_APPROVED,
    ZKAGENT_ENVELOPE_MAX_BYTES,
    ZKAGENT_ENVELOPE_SCHEMA,
    ZKAGENT_FORMAT_VERSION,
    ZKAGENT_MAGIC,
    ZKAGENT_MAX_PROOF_BYTES,
    ZKAGENT_MMR_LEAF_DOMAIN,
    ZKAGENT_RECEIPT_ID_DOMAIN,
    ZKAGENT_STATEMENT_DOMAIN,
    DefaultZkAgentVerifier,
    ProofSchemeId,
    ZkAgentEnvelope,
    ZkAgentSecretLeakageError,
    blake3_digest_hex,
    compute_ovb_mmr_root,
    compute_zkagent_binding_digest,
    compute_zkagent_statement_digest,
    decode_zkagent_bytes,
    encode_zkagent_bytes,
    package_zkagent_envelope,
    read_zkagent_package,
    write_zkagent_package,
)
from arkhe_attestation.zkagent import _strict_json_loads

REPO_ROOT = Path(__file__).resolve().parents[3]
SCHEME_VECTORS_PATH = REPO_ROOT / "circuits" / "schemes" / "test_vectors.json"
RUST_ZKAGENT_RS_PATH = (
    REPO_ROOT / "verification" / "crates" / "arkhe-verify-core" / "src" / "zkagent.rs"
)
GOLDEN_WIRE_FIXTURE_PATH = Path(__file__).resolve().parent / "fixtures" / "zkagent_wire_v1.json"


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
    afir_receipt_id = blake3_digest_hex(b'ARKHE-RECEIPT-V1\n{"action":"exec-1"}')
    mmr_leaves = [
        blake3_digest_hex(b'ARKHE-RECEIPT-V1\n{"action":"exec-0"}'),
        afir_receipt_id,
    ]
    mmr_root = compute_ovb_mmr_root(mmr_leaves)

    metadata = {
        "agent_id": "agent-fiduciario-01",
        "session_id": "sess-cross-lang-001",
        "sequence_number": 7,
        "model_weights_cid": "bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi",
        "executed_at_unix_secs": 1_800_000_000,
        "policy_digest": [0x11] * 32,
        "trace_digest": [0x22] * 32,
    }
    input_payload = b'{"prompt":"auditar recibo AFiR"}'
    output_payload = b'{"verdict":"PASS","receipt_bound":true}'

    binding_digest = compute_zkagent_binding_digest(
        execution_metadata=metadata,
        input_digest=blake3_digest_hex(input_payload),
        output_digest=blake3_digest_hex(output_payload),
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
        input_digest=envelope.input_digest,
        output_digest=envelope.output_digest,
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
    unrelated_leaves = [blake3_digest_hex(b"outra-folha")]
    unrelated_root = compute_ovb_mmr_root(unrelated_leaves)
    rebound_digest = compute_zkagent_binding_digest(
        execution_metadata=envelope.execution_metadata,
        input_digest=envelope.input_digest,
        output_digest=envelope.output_digest,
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

    # Pacote `.zkagent` no formato legado ZIP (sem cabeçalho mágico ARKHE:ZKAGENT:v1) falha fechado.
    legacy_zip_pkg = tmp_path / "legado-zip.zkagent"
    with zipfile.ZipFile(legacy_zip_pkg, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("envelope.json", json.dumps(envelope.to_dict()))
    legacy_res = verifier.verify_package(legacy_zip_pkg, mmr_leaves=mmr_leaves)
    assert legacy_res.allowed is False
    assert legacy_res.reason == REJECTED_INVALID_ENVELOPE

    # Pacote `.zkagent` com payload JSON truncado/corrompido falha fechado.
    pkg_path = tmp_path / "adulterado.zkagent"
    write_zkagent_package(envelope, pkg_path)
    raw_wire = pkg_path.read_bytes()
    assert raw_wire.startswith(ZKAGENT_MAGIC)
    tampered_pkg = tmp_path / "adulterado-json.zkagent"
    tampered_pkg.write_bytes(raw_wire[:-4] + b"????")

    corrupted_res = verifier.verify_package(tampered_pkg, mmr_leaves=mmr_leaves)
    assert corrupted_res.allowed is False
    assert corrupted_res.reason == REJECTED_INVALID_ENVELOPE

    # Round-trip binário e JSON canônico preservam igualdade estrutural.
    assert ZkAgentEnvelope.from_dict(envelope.to_dict()) == envelope
    assert decode_zkagent_bytes(encode_zkagent_bytes(envelope)) == envelope


def test_python_packed_zkagent_verified_by_rust_core(tmp_path: Path) -> None:
    """Teste consumidor cross-language: valida contrato wire compartilhado entre Python e Rust."""
    envelope, verifier, mmr_leaves, mmr_root, afir_receipt_id = _build_valid_envelope_and_context()

    # 1. Empacota `.zkagent` em Python e verifica enquadramento canônico `ARKHE:ZKAGENT:v1` + JSON.
    pkg_path = tmp_path / "cross-language.zkagent"
    write_zkagent_package(envelope, pkg_path)
    wire_bytes = pkg_path.read_bytes()
    assert wire_bytes.startswith(ZKAGENT_MAGIC)
    assert not wire_bytes.startswith(b"PK\x03\x04")

    decoded_json = json.loads(wire_bytes[len(ZKAGENT_MAGIC) :].decode("utf-8"))
    assert set(decoded_json.keys()) == {
        "schema",
        "version",
        "metadata",
        "io_commitments",
        "afir_mmr",
        "snark",
    }
    assert decoded_json["schema"] == ZKAGENT_ENVELOPE_SCHEMA
    assert decoded_json["version"] == ZKAGENT_FORMAT_VERSION
    assert decoded_json["snark"]["scheme"] == ProofSchemeId.BN254_GROTH16.value
    assert decoded_json["snark"]["verifying_key_id"] == envelope.verifying_key_id
    assert decoded_json["snark"]["proof_bytes"] == list(envelope.proof_bytes)
    assert decoded_json["io_commitments"]["input_digest"] == list(
        bytes.fromhex(envelope.input_digest)
    )
    assert decoded_json["io_commitments"]["output_digest"] == list(
        bytes.fromhex(envelope.output_digest)
    )
    assert decoded_json["afir_mmr"]["receipt_id"] == list(bytes.fromhex(envelope.afir_receipt_id))
    assert decoded_json["afir_mmr"]["mmr_root"] == list(bytes.fromhex(envelope.mmr_root))

    verified = verifier.verify_package(
        pkg_path,
        mmr_leaves=mmr_leaves,
        expected_mmr_root=mmr_root,
        expected_afir_receipt_id=afir_receipt_id,
    )
    assert verified.allowed is True
    assert verified.reason == ZKAGENT_APPROVED

    # 1b. Vetor wire golden compartilhado com `verification/crates/arkhe-verify-core/tests/zkagent.rs`.
    golden_json_bytes = GOLDEN_WIRE_FIXTURE_PATH.read_bytes().strip()
    golden_wire = ZKAGENT_MAGIC + golden_json_bytes
    golden_env = decode_zkagent_bytes(golden_wire)
    assert golden_env.schema == ZKAGENT_ENVELOPE_SCHEMA
    assert golden_env.version == ZKAGENT_FORMAT_VERSION
    assert golden_env.proof_scheme == ProofSchemeId.BN254_GROTH16.value
    assert golden_env.binding_digest == (
        "c19d0f128f465d7ddd93a712da49aff9edea90dfdfbc999132693a02e52af64d"
    )
    assert encode_zkagent_bytes(golden_env) == golden_wire

    # 1c. Layout plano legado de 11 chaves deve ser rejeitado fail-closed.
    legacy_flat_payload = {
        "schema": envelope.schema,
        "version": envelope.version,
        "execution_metadata": dict(envelope.execution_metadata),
        "input_digest": envelope.input_digest,
        "output_digest": envelope.output_digest,
        "proof_scheme": envelope.proof_scheme,
        "verifying_key_id": envelope.verifying_key_id,
        "proof_bytes_hex": envelope.proof_bytes.hex(),
        "afir_receipt_id": envelope.afir_receipt_id,
        "mmr_root": envelope.mmr_root,
        "binding_digest": envelope.binding_digest,
    }
    legacy_flat_wire = ZKAGENT_MAGIC + json.dumps(
        legacy_flat_payload, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    with pytest.raises(ValueError, match="FAIL_CLOSED:"):
        decode_zkagent_bytes(legacy_flat_wire)

    # 2. Paridade estrita de constantes e `#[serde(deny_unknown_fields)]` com `arkhe-verify-core/src/zkagent.rs`.
    rust_src = RUST_ZKAGENT_RS_PATH.read_text(encoding="utf-8")
    assert f"pub const ZKAGENT_FORMAT_VERSION: u8 = {ZKAGENT_FORMAT_VERSION};" in rust_src
    assert f'pub const ZKAGENT_ENVELOPE_SCHEMA: &str = "{ZKAGENT_ENVELOPE_SCHEMA}";' in rust_src
    assert f'pub const ZKAGENT_MAGIC: &[u8; 16] = b"{ZKAGENT_MAGIC.decode("ascii")}";' in rust_src
    assert "pub const ZKAGENT_ENVELOPE_MAX_BYTES: usize = 8 * 1024 * 1024;" in rust_src
    assert ZKAGENT_ENVELOPE_MAX_BYTES == 8 * 1024 * 1024
    assert "pub const ZKAGENT_MAX_PROOF_BYTES: usize = 4 * 1024 * 1024;" in rust_src
    assert ZKAGENT_MAX_PROOF_BYTES == 4 * 1024 * 1024
    assert 'b"ARKHE:ZKAGENT:RECEIPT_ID:v1\\0"' in rust_src
    assert ZKAGENT_RECEIPT_ID_DOMAIN == b"ARKHE:ZKAGENT:RECEIPT_ID:v1\x00"
    assert 'b"ARKHE:ZKAGENT:MMR_LEAF:v1\\0"' in rust_src
    assert ZKAGENT_MMR_LEAF_DOMAIN == b"ARKHE:ZKAGENT:MMR_LEAF:v1\x00"
    assert 'b"ARKHE:ZKAGENT:STATEMENT:v1\\0"' in rust_src
    assert ZKAGENT_STATEMENT_DOMAIN == b"ARKHE:ZKAGENT:STATEMENT:v1\x00"

    for scheme in SUPPORTED_ZKAGENT_PROOF_SCHEMES:
        assert f'"{scheme}"' in rust_src

    for struct_name in (
        "AgentExecutionMetadata",
        "AgentIoCommitments",
        "AfirMmrBinding",
        "SnarkProofEnvelope",
        "ZkAgentPackage",
        "PinnedVerifyingKey",
        "ZkAgentTrustPolicy",
    ):
        pattern = rf"#\[serde\(deny_unknown_fields\)\]\s*pub struct {struct_name}\b"
        assert re.search(pattern, rust_src), (
            f"FAIL_CLOSED: struct Rust `{struct_name}` sem #[serde(deny_unknown_fields)]"
        )

    # 3. Paridade determinística BLAKE3 do statement digest com o vetor canônico de `zkagent.rs`.
    statement_digest = compute_zkagent_statement_digest(
        agent_id="agent-fiduciario-01",
        session_id="sess-cross-lang-001",
        sequence_number=7,
        model_weights_cid="bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi",
        executed_at_unix_secs=1_800_000_000,
        policy_digest=bytes([0x11] * 32),
        trace_digest=bytes([0x22] * 32),
        input_digest=bytes([0x33] * 32),
        output_digest=bytes([0x44] * 32),
        state_before_digest=bytes([0x55] * 32),
        state_after_digest=bytes([0x66] * 32),
        receipt_id=bytes([0x77] * 32),
        mmr_root=bytes([0x88] * 32),
        inference_root=bytes([0x99] * 32),
        proof_scheme=ProofSchemeId.BN254_GROTH16,
        verifying_key_id="vk:bn254:groth16:agent-exec:v1",
        verifying_key_digest=bytes([0xAA] * 32),
    )
    assert statement_digest == "c19d0f128f465d7ddd93a712da49aff9edea90dfdfbc999132693a02e52af64d"

    # 4. Injeção de campo desconhecido no envelope wire `.zkagent` (top-level e aninhado) falha fechado (F0.1).
    unknown_top = json.loads(wire_bytes[len(ZKAGENT_MAGIC) :].decode("utf-8"))
    unknown_top["campo_desconhecido_f01"] = True
    unknown_field_pkg = tmp_path / "unknown-field.zkagent"
    unknown_field_pkg.write_bytes(
        ZKAGENT_MAGIC
        + json.dumps(unknown_top, sort_keys=True, separators=(",", ":")).encode("utf-8")
    )
    unknown_res = verifier.verify_package(
        unknown_field_pkg,
        mmr_leaves=mmr_leaves,
        expected_mmr_root=mmr_root,
        expected_afir_receipt_id=afir_receipt_id,
    )
    assert unknown_res.allowed is False
    assert unknown_res.reason == REJECTED_INVALID_ENVELOPE

    unknown_nested = json.loads(wire_bytes[len(ZKAGENT_MAGIC) :].decode("utf-8"))
    unknown_nested["metadata"]["campo_extra_aninhado"] = "smuggled"
    with pytest.raises(ValueError, match="FAIL_CLOSED:"):
        decode_zkagent_bytes(
            ZKAGENT_MAGIC
            + json.dumps(unknown_nested, sort_keys=True, separators=(",", ":")).encode("utf-8")
        )

    # 5. Chave JSON duplicada (key smuggling) em nível raiz ou aninhado deve falhar fechado (F0.1).
    canonical_text = wire_bytes[len(ZKAGENT_MAGIC) :].decode("utf-8")
    dup_top_text = '{"schema":"evil/v0",' + canonical_text[1:]
    with pytest.raises(ValueError, match="FAIL_CLOSED: chave JSON duplicada"):
        _strict_json_loads(dup_top_text)
    with pytest.raises(ValueError, match="FAIL_CLOSED: chave JSON duplicada"):
        decode_zkagent_bytes(ZKAGENT_MAGIC + dup_top_text.encode("utf-8"))

    dup_top_pkg = tmp_path / "dup-top-key.zkagent"
    dup_top_pkg.write_bytes(ZKAGENT_MAGIC + dup_top_text.encode("utf-8"))
    dup_top_res = verifier.verify_package(
        dup_top_pkg,
        mmr_leaves=mmr_leaves,
        expected_mmr_root=mmr_root,
        expected_afir_receipt_id=afir_receipt_id,
    )
    assert dup_top_res.allowed is False
    assert dup_top_res.reason == REJECTED_INVALID_ENVELOPE

    dup_nested_text = canonical_text.replace(
        '"agent_id":"agent-fiduciario-01"',
        '"agent_id":"evil-agent","agent_id":"agent-fiduciario-01"',
        1,
    )
    assert dup_nested_text != canonical_text
    with pytest.raises(ValueError, match="FAIL_CLOSED: chave JSON duplicada"):
        decode_zkagent_bytes(ZKAGENT_MAGIC + dup_nested_text.encode("utf-8"))

    # 6. Constantes não finitas JSON (NaN, Infinity, -Infinity) devem falhar fechado (F0.1).
    for non_finite in ("NaN", "Infinity", "-Infinity"):
        nan_text = canonical_text.replace(
            '"sequence_number":7', f'"sequence_number":{non_finite}', 1
        )
        assert nan_text != canonical_text
        with pytest.raises(ValueError, match="FAIL_CLOSED:"):
            _strict_json_loads(nan_text)
        with pytest.raises(ValueError, match="FAIL_CLOSED:"):
            decode_zkagent_bytes(ZKAGENT_MAGIC + nan_text.encode("utf-8"))

        nan_pkg = tmp_path / f"non-finite-{non_finite}.zkagent"
        nan_pkg.write_bytes(ZKAGENT_MAGIC + nan_text.encode("utf-8"))
        nan_res = verifier.verify_package(
            nan_pkg,
            mmr_leaves=mmr_leaves,
            expected_mmr_root=mmr_root,
            expected_afir_receipt_id=afir_receipt_id,
        )
        assert nan_res.allowed is False
        assert nan_res.reason == REJECTED_INVALID_ENVELOPE

    # Serialização de NaN/Infinity em metadados também deve falhar fechado (`allow_nan=False`).
    for bad_float in (float("nan"), float("inf"), float("-inf")):
        bad_meta = dict(envelope.execution_metadata)
        bad_meta["sequence_number"] = bad_float
        with pytest.raises(ValueError):
            compute_zkagent_binding_digest(
                execution_metadata=bad_meta,
                input_digest=envelope.input_digest,
                output_digest=envelope.output_digest,
                proof_scheme=envelope.proof_scheme,
                verifying_key_id=envelope.verifying_key_id,
                afir_receipt_id=envelope.afir_receipt_id,
                mmr_root=envelope.mmr_root,
            )
        with pytest.raises(ValueError):
            package_zkagent_envelope(
                execution_metadata=bad_meta,
                input_digest=envelope.input_digest,
                output_digest=envelope.output_digest,
                proof_scheme=envelope.proof_scheme,
                verifying_key_id=envelope.verifying_key_id,
                proof_bytes=envelope.proof_bytes,
                afir_receipt_id=afir_receipt_id,
                mmr_leaves=mmr_leaves,
            )

        bad_float_env = replace(envelope, execution_metadata=bad_meta)
        with pytest.raises(ValueError):
            encode_zkagent_bytes(bad_float_env)

        bad_float_res = verifier.verify(
            bad_float_env,
            mmr_leaves=mmr_leaves,
            expected_mmr_root=mmr_root,
            expected_afir_receipt_id=afir_receipt_id,
        )
        assert bad_float_res.allowed is False
        assert bad_float_res.reason == REJECTED_INVALID_ENVELOPE
