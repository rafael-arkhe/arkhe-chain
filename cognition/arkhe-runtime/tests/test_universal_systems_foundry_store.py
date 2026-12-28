"""Testes unitários e negativos do Artifact Store Imutável da USF (`F2` / `AC` / `USF-I05`)."""

from __future__ import annotations

import unicodedata
from pathlib import Path

import pytest
from arkhe_runtime.universal_systems_foundry_store import (
    ArtifactImmutabilityError,
    ArtifactIntegrityError,
    ArtifactStoreProtocol,
    CanonicalizationError,
    CanonicalizationMode,
    EvidenceRecord,
    EvidenceStatus,
    ImmutableArtifactStore,
    LifecycleState,
    LifecycleViolationError,
    canonicalize_content,
    compute_content_digest,
)


def _sample_evidence(
    *,
    evidence_id: str,
    component_id: str,
    artifact_id: str,
    artifact_digest: str,
    result: EvidenceStatus = EvidenceStatus.PASS,
    executor_identity: str = "usf://execution/EXECUTOR/worker-01",
    independent_verifier: str | None = None,
) -> EvidenceRecord:
    return EvidenceRecord(
        evidence_id=evidence_id,
        subject_ref=component_id,
        artifact_id=artifact_id,
        artifact_digest=artifact_digest,
        claim="Testes de conformidade do componente aprovados no escopo declarado.",
        method="conformance_harness_v1",
        environment="linux-x86_64-sandbox",
        executor_identity=executor_identity,
        inputs_digest="sha256:" + ("1" * 64),
        outputs_digest="sha256:" + ("2" * 64),
        timestamp="2026-12-27T12:00:00Z",
        result=result,
        limitations=("execucao_emulada",),
        independent_verifier=independent_verifier,
    )


class TestCanonicalizationAndDigest:
    def test_raw_bytes_digest_is_deterministic_and_sensitive_to_1_byte(self) -> None:
        payload = b"\x00\x01\x02arkhe-usf-binary"
        digest = compute_content_digest(payload, CanonicalizationMode.RAW_BYTES)
        assert digest.startswith("sha256:")
        assert len(digest) == len("sha256:") + 64

        mutated = bytearray(payload)
        mutated[-1] ^= 0x01
        mutated_digest = compute_content_digest(bytes(mutated), CanonicalizationMode.RAW_BYTES)
        assert mutated_digest != digest

    def test_utf8_nfc_text_accepts_nfc_and_rejects_nfd_and_bom(self) -> None:
        nfc = unicodedata.normalize("NFC", "Ação canônica USF")
        nfd = unicodedata.normalize("NFD", "Ação canônica USF")
        assert nfc != nfd

        canonical = canonicalize_content(nfc, CanonicalizationMode.UTF8_NFC_TEXT)
        assert canonical == nfc.encode("utf-8")

        with pytest.raises(CanonicalizationError) as exc_nfd:
            canonicalize_content(nfd, CanonicalizationMode.UTF8_NFC_TEXT)
        assert exc_nfd.value.error_code == "ERR_NON_NFC_UNICODE"

        with pytest.raises(CanonicalizationError) as exc_bom:
            canonicalize_content("\ufeff" + nfc, CanonicalizationMode.UTF8_NFC_TEXT)
        assert exc_bom.value.error_code == "ERR_UTF8_BOM_FORBIDDEN"

    def test_jcs_canonicalization_orders_keys_and_rejects_duplicates_and_non_nfc(self) -> None:
        obj_a = {"b": 2, "a": {"z": True, "m": [1, "ok", None]}}
        obj_b = {"a": {"m": [1, "ok", None], "z": True}, "b": 2}

        digest_a = compute_content_digest(obj_a, CanonicalizationMode.UTF8_NFC_RFC8785_JCS)
        digest_b = compute_content_digest(obj_b, CanonicalizationMode.UTF8_NFC_RFC8785_JCS)
        assert digest_a == digest_b

        raw_dup = '{"k": 1, "k": 2}'
        with pytest.raises(CanonicalizationError) as exc_dup:
            canonicalize_content(raw_dup, CanonicalizationMode.UTF8_NFC_RFC8785_JCS)
        assert exc_dup.value.error_code == "ERR_DUPLICATE_JSON_KEY"

        nfd_key = unicodedata.normalize("NFD", "ação")
        with pytest.raises(CanonicalizationError) as exc_nfd:
            canonicalize_content({nfd_key: 1}, CanonicalizationMode.UTF8_NFC_RFC8785_JCS)
        assert exc_nfd.value.error_code == "ERR_NON_NFC_UNICODE"

        with pytest.raises(CanonicalizationError) as exc_int:
            canonicalize_content({"big": 1 << 60}, CanonicalizationMode.UTF8_NFC_RFC8785_JCS)
        assert exc_int.value.error_code == "ERR_UNSAFE_JSON_INTEGER"

        with pytest.raises(CanonicalizationError) as exc_nan:
            canonicalize_content({"x": float("nan")}, CanonicalizationMode.UTF8_NFC_RFC8785_JCS)
        assert exc_nan.value.error_code == "ERR_NON_FINITE_FLOAT"

    def test_canonicalize_content_rejects_lone_surrogate_with_canonicalization_error(self) -> None:
        """Surrogate UTF-16 isolado em JSON JCS deve levantar `CanonicalizationError` (nunca `UnicodeEncodeError`)."""
        for payload in ('{"a": "\\ud800"}', b'{"a": "\\ud800"}'):
            with pytest.raises(CanonicalizationError) as exc_surrogate:
                canonicalize_content(payload, CanonicalizationMode.UTF8_NFC_RFC8785_JCS)
            assert exc_surrogate.value.error_code == "ERR_INVALID_UTF8"

    def test_jcs_raw_json_delegates_to_f01_strict_json_loads_for_str_and_bytes(self) -> None:
        # Colisão de chaves após normalização NFC (str e bytes)
        nfc_collision = '{"\\u00e9": 1, "e\\u0301": 2}'
        for payload in (nfc_collision, nfc_collision.encode("utf-8")):
            with pytest.raises(CanonicalizationError) as exc_col:
                canonicalize_content(payload, CanonicalizationMode.UTF8_NFC_RFC8785_JCS)
            assert exc_col.value.error_code == "ERR_DUPLICATE_JSON_KEY"

        # Constantes não finitas e overflow IEEE-754 (str e bytes)
        for bad_num in ("NaN", "Infinity", "-Infinity", "1e309", "-1e309"):
            raw = f'{{"v": {bad_num}}}'
            for payload in (raw, raw.encode("utf-8")):
                with pytest.raises(CanonicalizationError) as exc_nf:
                    canonicalize_content(payload, CanonicalizationMode.UTF8_NFC_RFC8785_JCS)
                assert exc_nf.value.error_code == "ERR_NON_FINITE_FLOAT"

        # Surrogate UTF-16 isolado via escape JSON (str e bytes)
        surrogate_raw = '{"k": "\\ud800"}'
        for payload in (surrogate_raw, surrogate_raw.encode("utf-8")):
            with pytest.raises(CanonicalizationError) as exc_surr:
                canonicalize_content(payload, CanonicalizationMode.UTF8_NFC_RFC8785_JCS)
            assert exc_surr.value.error_code == "ERR_INVALID_UTF8"

        # JSON sintaticamente malformado (str e bytes)
        bad_syntax = '{"k": '
        for payload in (bad_syntax, bad_syntax.encode("utf-8")):
            with pytest.raises(CanonicalizationError) as exc_syn:
                canonicalize_content(payload, CanonicalizationMode.UTF8_NFC_RFC8785_JCS)
            assert exc_syn.value.error_code == "ERR_INVALID_JSON"


class TestImmutableArtifactStore:
    def test_store_satisfies_protocol_and_preserves_immutability(self) -> None:
        store = ImmutableArtifactStore()
        assert isinstance(store, ArtifactStoreProtocol)

        contract, invalidation = store.put_artifact(
            artifact_id="art-compiler-001",
            component_id="LAB-06",
            artifact_type="binary",
            content=b"ELF-usf-compiler-v1",
            canonicalization_mode=CanonicalizationMode.RAW_BYTES,
            origin_ref="git://arkhe-chain/labs/lab-06@abc123",
            build_process="usf-build-v1",
            build_environment="linux-x86_64-hermetic",
            metadata={"mutable_label": "rc1"},
        )
        assert invalidation is None
        assert contract.content_digest.startswith("sha256:")

        # Metadados mutáveis não alteram o digest do conteúdo.
        fetched_contract, raw = store.get_artifact("art-compiler-001")
        assert fetched_contract.content_digest == contract.content_digest
        assert raw == b"ELF-usf-compiler-v1"

        # Tentativa de sobrescrever o mesmo artifact_id com bytes diferentes falha fechado.
        with pytest.raises(ArtifactImmutabilityError) as exc_imm:
            store.put_artifact(
                artifact_id="art-compiler-001",
                component_id="LAB-06",
                artifact_type="binary",
                content=b"ELF-usf-compiler-v1-TAMPERED",
                canonicalization_mode=CanonicalizationMode.RAW_BYTES,
                origin_ref="git://arkhe-chain/labs/lab-06@abc123",
                build_process="usf-build-v1",
                build_environment="linux-x86_64-hermetic",
            )
        assert exc_imm.value.error_code == "ERR_ARTIFACT_IMMUTABLE"

    def test_one_byte_mutation_on_disk_rejected_on_read_and_invalidates_evc_and_lc(
        self, tmp_path: Path
    ) -> None:
        store = ImmutableArtifactStore(storage_dir=tmp_path)
        contract, _ = store.put_artifact(
            artifact_id="art-vm-001",
            component_id="LAB-03",
            artifact_type="binary",
            content=b"\x7fELF-usf-vm-runtime-payload",
            canonicalization_mode=CanonicalizationMode.RAW_BYTES,
            origin_ref="git://arkhe-chain/labs/lab-03@def456",
            build_process="usf-build-v1",
            build_environment="linux-x86_64-hermetic",
        )
        evc = _sample_evidence(
            evidence_id="evc-vm-001",
            component_id="LAB-03",
            artifact_id=contract.artifact_id,
            artifact_digest=contract.content_digest,
            independent_verifier="usf://verification/VERIFIER/independent-01",
        )
        store.register_evidence(evc)
        lc = store.set_component_lifecycle(
            component_id="LAB-03",
            artifact_id=contract.artifact_id,
            state=LifecycleState.HOMOLOGATED,
            evidence_ids=(evc.evidence_id,),
        )
        assert lc.state is LifecycleState.HOMOLOGATED

        # Adultera exatamente 1 byte do blob armazenado em disco.
        blob_hex = contract.content_digest.split(":", 1)[1]
        blob_path = tmp_path / f"{blob_hex}.blob"
        original_bytes = blob_path.read_bytes()
        tampered = bytearray(original_bytes)
        tampered[0] ^= 0x01
        blob_path.write_bytes(bytes(tampered))

        with pytest.raises(ArtifactIntegrityError) as exc_tamper:
            store.get_artifact("art-vm-001")
        assert exc_tamper.value.error_code == "ARTIFACT_INTEGRITY_FAILURE"
        assert exc_tamper.value.artifact_id == "art-vm-001"
        assert exc_tamper.value.expected_digest == contract.content_digest
        assert exc_tamper.value.actual_digest != contract.content_digest

        # Artefato fica em quarentena, EVC é invalidada sem apagar histórico e LC rebaixa para IMPLEMENTED.
        assert store.is_quarantined("art-vm-001") is True
        updated_evc = store.get_evidence("evc-vm-001")
        assert updated_evc.result is EvidenceStatus.INVALIDATED
        assert updated_evc.invalidation_reason is not None

        updated_lc = store.get_component_lifecycle("LAB-03")
        assert updated_lc is not None
        assert updated_lc.state is LifecycleState.IMPLEMENTED
        assert "HOMOLOGATED->IMPLEMENTED" in updated_lc.history[-1]

    def test_new_artifact_version_propagates_evc_and_lc_invalidation_verified_to_implemented(
        self,
    ) -> None:
        store = ImmutableArtifactStore()
        v1, _ = store.put_artifact(
            artifact_id="art-fs-v1",
            component_id="LAB-12",
            artifact_type="manifest",
            content={"lab": "LAB-12", "version": "0.1.0"},
            canonicalization_mode=CanonicalizationMode.UTF8_NFC_RFC8785_JCS,
            origin_ref="git://arkhe-chain/labs/lab-12@v1",
            build_process="usf-build-v1",
            build_environment="linux-x86_64",
        )
        evc_v1 = _sample_evidence(
            evidence_id="evc-fs-v1",
            component_id="LAB-12",
            artifact_id=v1.artifact_id,
            artifact_digest=v1.content_digest,
        )
        store.register_evidence(evc_v1)
        store.set_component_lifecycle(
            component_id="LAB-12",
            artifact_id=v1.artifact_id,
            state=LifecycleState.VERIFIED,
            evidence_ids=(evc_v1.evidence_id,),
        )

        # Publica nova versão do artefato com conteúdo diferente -> propagação automática.
        v2, invalidation = store.put_artifact(
            artifact_id="art-fs-v2",
            component_id="LAB-12",
            artifact_type="manifest",
            content={"lab": "LAB-12", "version": "0.2.0"},
            canonicalization_mode=CanonicalizationMode.UTF8_NFC_RFC8785_JCS,
            origin_ref="git://arkhe-chain/labs/lab-12@v2",
            build_process="usf-build-v1",
            build_environment="linux-x86_64",
        )
        assert v2.content_digest != v1.content_digest
        assert invalidation is not None
        assert invalidation.invalidated_evidence_ids == ("evc-fs-v1",)
        assert invalidation.previous_lifecycle_state is LifecycleState.VERIFIED
        assert invalidation.new_lifecycle_state is LifecycleState.IMPLEMENTED

        # Evidência histórica preservada como INVALIDATED (nunca apagada).
        preserved = store.get_evidence("evc-fs-v1")
        assert preserved.result is EvidenceStatus.INVALIDATED
        assert preserved.artifact_digest == v1.content_digest

        lc_after = store.get_component_lifecycle("LAB-12")
        assert lc_after is not None
        assert lc_after.state is LifecycleState.IMPLEMENTED
        assert lc_after.artifact_id == "art-fs-v2"

    def test_lifecycle_blocks_promotion_without_valid_bound_evidence(self) -> None:
        store = ImmutableArtifactStore()
        art, _ = store.put_artifact(
            artifact_id="art-db-v1",
            component_id="LAB-02",
            artifact_type="binary",
            content=b"db-engine-v1",
            canonicalization_mode=CanonicalizationMode.RAW_BYTES,
            origin_ref="git://arkhe-chain/labs/lab-02@v1",
            build_process="usf-build-v1",
            build_environment="linux-x86_64",
        )

        # Não permite promover para VERIFIED sem evidência PASS vinculada.
        with pytest.raises(LifecycleViolationError):
            store.set_component_lifecycle(
                component_id="LAB-02",
                artifact_id=art.artifact_id,
                state=LifecycleState.VERIFIED,
                evidence_ids=(),
            )

        # Rejeita evidência vinculada a digest divergente (`USF-I09`).
        stale_evc = _sample_evidence(
            evidence_id="evc-db-stale",
            component_id="LAB-02",
            artifact_id=art.artifact_id,
            artifact_digest="sha256:" + ("f" * 64),
        )
        with pytest.raises(ArtifactIntegrityError):
            store.register_evidence(stale_evc)

        # Homologação exige verificador independente distinto do executor.
        self_verified_evc = _sample_evidence(
            evidence_id="evc-db-self",
            component_id="LAB-02",
            artifact_id=art.artifact_id,
            artifact_digest=art.content_digest,
            executor_identity="usf://execution/EXECUTOR/worker-01",
            independent_verifier="usf://execution/EXECUTOR/worker-01",
        )
        store.register_evidence(self_verified_evc)
        with pytest.raises(LifecycleViolationError):
            store.set_component_lifecycle(
                component_id="LAB-02",
                artifact_id=art.artifact_id,
                state=LifecycleState.HOMOLOGATED,
                evidence_ids=(self_verified_evc.evidence_id,),
            )
