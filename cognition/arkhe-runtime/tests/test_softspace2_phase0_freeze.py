"""Testes consumidores fail-closed do congelamento da Phase 0 (`OD-01`–`OD-25`)."""

from __future__ import annotations

import hashlib
import tomllib
from dataclasses import replace
from decimal import Decimal
from pathlib import Path

import pytest
from arkhe_runtime import (
    PHASE0_OD_IDS,
    CapacitySpecification,
    CapacityUnit,
    ContractFreezeStatus,
    CryptoBindingRecord,
    CryptoSuiteClass,
    DecisionState,
    OpenDecisionRecord,
    Phase0FreezeError,
    Phase0FreezeEvaluator,
)
from arkhe_runtime.softspace2_phase0 import (
    CANONICAL_LGPD_REF,
    CANONICAL_MODEL_MANIFEST_REF,
    CANONICAL_MULTITENANT_REF,
    CANONICAL_PQC_CRATE_REF,
    CANONICAL_SOFTSPACE2_CONTRACT_RELPATH,
    CANONICAL_ZERO_TRUST_MATRIX_REF,
    MIN_27B_4BIT_BYTES,
    SOFTSPACE2_CONTRACT_ID,
    SOFTSPACE2_CONTRACT_VERSION,
    default_contract_path,
    load_phase0_contract_decisions,
)


def _sha256_hex(label: str) -> str:
    return hashlib.sha256(label.encode("utf-8")).hexdigest()


def _closed_record(record: OpenDecisionRecord) -> OpenDecisionRecord:
    return replace(
        record,
        state=DecisionState.CLOSED,
        evidence_locale="pt-BR",
        evidence_summary=(
            f"Decisão {record.decision_id} formalmente fechada em pt-BR conforme ADR-021 "
            "com trilha reproduzível pronta para selagem em MANIFEST.sha256."
        ),
        evidence_sha256=_sha256_hex(f"closed:{record.decision_id}"),
    )


def _all_25_closed_records() -> tuple[OpenDecisionRecord, ...]:
    return tuple(
        _closed_record(record) for record in Phase0FreezeEvaluator.default_draft_registry()
    )


def _canonical_crypto_bindings() -> tuple[CryptoBindingRecord, ...]:
    return (
        CryptoBindingRecord(
            suite_class=CryptoSuiteClass.CLASSICAL_ED25519,
            algorithm="Ed25519",
            claimed_pqc=False,
            source_reference=CANONICAL_MODEL_MANIFEST_REF,
            notes="Assinatura clássica Ed25519 do ModelArtifactManifest.",
        ),
        CryptoBindingRecord(
            suite_class=CryptoSuiteClass.PQC_FIPS_204_ML_DSA,
            algorithm="ML-DSA-65",
            claimed_pqc=True,
            source_reference=CANONICAL_PQC_CRATE_REF,
            notes="Assinatura pós-quântica NIST FIPS 204 via arkhe-pqc-core.",
        ),
        CryptoBindingRecord(
            suite_class=CryptoSuiteClass.PQC_FIPS_205_SLH_DSA,
            algorithm="SLH-DSA-SHA2-128s",
            claimed_pqc=True,
            source_reference=CANONICAL_PQC_CRATE_REF,
            notes="Assinatura pós-quântica NIST FIPS 205 via arkhe-pqc-core.",
        ),
    )


def test_phase0_freeze_blocks_promotion_until_all_25_ods_closed_and_enforces_units_and_pqc_labels() -> (
    None
):
    """Teste consumidor obrigatório do congelamento da Phase 0 (`OD-01`–`OD-25`).

    Verifica:
    (a) qualquer `OD-01..OD-25` em estado `OPEN` mantém `contract_status == "DRAFT / NOT FROZEN"`
        e bloqueia promoção;
    (b) `27B 4-bit < 13.5 GB decimal` falha fechado;
    (c) rotular `Ed25519` como PQC falha fechado;
    (d) somente 25/25 ODs fechadas com evidência `pt-BR` habilitam o freeze.
    """
    evaluator = Phase0FreezeEvaluator()
    draft_registry = Phase0FreezeEvaluator.default_draft_registry()
    assert tuple(record.decision_id for record in draft_registry) == PHASE0_OD_IDS
    assert len(draft_registry) == 25

    valid_capacity = CapacitySpecification(
        model_profile="27b-4bit",
        value=Decimal("13.5"),
        unit=CapacityUnit.GB_DECIMAL,
    )
    valid_crypto = _canonical_crypto_bindings()

    # (a) Qualquer OD-01..OD-25 em estado OPEN mantém DRAFT / NOT FROZEN e bloqueia promoção
    closed_all = list(_all_25_closed_records())
    with_one_open = list(closed_all)
    with_one_open[12] = replace(
        with_one_open[12],
        state=DecisionState.OPEN,
        evidence_summary="",
        evidence_sha256=None,
    )

    partial_eval = evaluator.evaluate(
        with_one_open,
        capacity_spec=valid_capacity,
        crypto_bindings=valid_crypto,
    )
    assert partial_eval.contract_id == SOFTSPACE2_CONTRACT_ID
    assert partial_eval.contract_version == SOFTSPACE2_CONTRACT_VERSION
    assert partial_eval.contract_status == ContractFreezeStatus.DRAFT_NOT_FROZEN
    assert partial_eval.contract_status.value == "DRAFT / NOT FROZEN"
    assert partial_eval.promotion_allowed is False
    assert partial_eval.open_decisions == ("OD-13",)
    assert partial_eval.freeze_manifest_sha256 is None

    with pytest.raises(Phase0FreezeError, match="FAIL_CLOSED:.*DRAFT / NOT FROZEN"):
        evaluator.require_frozen(
            with_one_open,
            capacity_spec=valid_capacity,
            crypto_bindings=valid_crypto,
        )

    # (b) 27B 4-bit < 13.5 GB decimal falha fechado
    under_floor_capacity = CapacitySpecification(
        model_profile="27b-4bit",
        value=Decimal("13.49"),
        unit=CapacityUnit.GB_DECIMAL,
    )
    with pytest.raises(Phase0FreezeError, match="FAIL_CLOSED:.*13_500_000_000|13\\.5"):
        evaluator.evaluate(
            closed_all,
            capacity_spec=under_floor_capacity,
            crypto_bindings=valid_crypto,
        )

    # (c) Rotular Ed25519 como PQC falha fechado
    mislabeled_ed25519 = CryptoBindingRecord(
        suite_class=CryptoSuiteClass.PQC_FIPS_204_ML_DSA,
        algorithm="Ed25519",
        claimed_pqc=True,
        source_reference=CANONICAL_MODEL_MANIFEST_REF,
        notes="Tentativa inválida de classificar Ed25519 como PQC.",
    )
    with pytest.raises(Phase0FreezeError, match="FAIL_CLOSED:.*CLASSICAL_ED25519|Ed25519"):
        evaluator.evaluate(
            closed_all,
            capacity_spec=valid_capacity,
            crypto_bindings=(mislabeled_ed25519,),
        )

    # (d.1) 25/25 ODs fechadas porém com evidência fora de pt-BR bloqueia o freeze (ADR-021)
    non_ptbr_records = list(closed_all)
    non_ptbr_records[0] = replace(non_ptbr_records[0], evidence_locale="en-US")
    with pytest.raises(Phase0FreezeError, match="FAIL_CLOSED:.*pt-BR"):
        evaluator.evaluate(
            non_ptbr_records,
            capacity_spec=valid_capacity,
            crypto_bindings=valid_crypto,
        )

    # (d.2) Somente 25/25 ODs fechadas com evidência pt-BR habilitam o freeze
    frozen_eval = evaluator.require_frozen(
        closed_all,
        capacity_spec=valid_capacity,
        crypto_bindings=valid_crypto,
    )
    assert frozen_eval.contract_status == ContractFreezeStatus.FROZEN
    assert frozen_eval.promotion_allowed is True
    assert frozen_eval.closed_decisions == PHASE0_OD_IDS
    assert frozen_eval.open_decisions == ()
    assert frozen_eval.missing_decisions == ()
    assert frozen_eval.blocking_reasons == ()
    assert frozen_eval.freeze_manifest_sha256 is not None
    assert len(frozen_eval.freeze_manifest_sha256) == 64


def test_capacity_unit_must_be_explicit_and_supports_gib_binary_comparison() -> None:
    """Rejeita capacidade sem unidade e valida conversão exata GB_DECIMAL vs GIB_BINARY."""
    evaluator = Phase0FreezeEvaluator()

    # Unidade ausente falha fechado
    missing_unit = CapacitySpecification(
        model_profile="27b-4bit",
        value=Decimal("16.0"),
        unit=None,
    )
    with pytest.raises(Phase0FreezeError, match="FAIL_CLOSED:.*unidade|unit"):
        evaluator.validate_capacity(missing_unit)

    # Exatamente 13.5 GB decimais == 13_500_000_000 bytes
    exact_decimal = CapacitySpecification(
        model_profile="27b-4bit",
        value=Decimal("13.5"),
        unit=CapacityUnit.GB_DECIMAL,
    )
    assert evaluator.validate_capacity(exact_decimal) == MIN_27B_4BIT_BYTES

    # 12.5 GiB binários = 13_421_772_800 bytes < 13_500_000_000 bytes -> falha fechado
    below_floor_gib = CapacitySpecification(
        model_profile="27b-4bit",
        value=Decimal("12.5"),
        unit=CapacityUnit.GIB_BINARY,
    )
    with pytest.raises(Phase0FreezeError, match="FAIL_CLOSED:"):
        evaluator.validate_capacity(below_floor_gib)

    # 12.6 GiB binários = 13_529_146_982 bytes >= 13_500_000_000 bytes -> válido
    above_floor_gib = CapacitySpecification(
        model_profile="27b-4bit",
        value=Decimal("12.6"),
        unit=CapacityUnit.GIB_BINARY,
    )
    assert evaluator.validate_capacity(above_floor_gib) >= MIN_27B_4BIT_BYTES


def test_ed25519_prose_claim_as_pqc_and_suite_mismatches_fail_closed() -> None:
    """Rejeita texto ou metadados que associem Ed25519 a PQC e garante FIPS 204/205."""
    evaluator = Phase0FreezeEvaluator()

    # Mesmo com suite_class CLASSICAL_ED25519, texto alegando Ed25519 pós-quântico falha fechado
    deceptive_notes = CryptoBindingRecord(
        suite_class=CryptoSuiteClass.CLASSICAL_ED25519,
        algorithm="Ed25519",
        claimed_pqc=False,
        source_reference=CANONICAL_MODEL_MANIFEST_REF,
        notes="Ed25519 é assinatura pós-quântica equivalente a FIPS 204.",
    )
    with pytest.raises(Phase0FreezeError, match="FAIL_CLOSED:"):
        evaluator.validate_crypto_binding(deceptive_notes)

    # claimed_pqc=True com CLASSICAL_ED25519 falha fechado
    contradictory_flag = CryptoBindingRecord(
        suite_class=CryptoSuiteClass.CLASSICAL_ED25519,
        algorithm="Ed25519",
        claimed_pqc=True,
        source_reference=CANONICAL_MODEL_MANIFEST_REF,
    )
    with pytest.raises(Phase0FreezeError, match="FAIL_CLOSED:"):
        evaluator.validate_crypto_binding(contradictory_flag)

    # Algoritmo FIPS 204 rotulado como FIPS 205 falha fechado
    wrong_fips = CryptoBindingRecord(
        suite_class=CryptoSuiteClass.PQC_FIPS_205_SLH_DSA,
        algorithm="ML-DSA-87",
        claimed_pqc=True,
        source_reference=CANONICAL_PQC_CRATE_REF,
    )
    with pytest.raises(Phase0FreezeError, match="FAIL_CLOSED:"):
        evaluator.validate_crypto_binding(wrong_fips)

    # Texto em evidência de OD classificando Ed25519 como PQC falha fechado
    closed_all = list(_all_25_closed_records())
    closed_all[3] = replace(
        closed_all[3],
        evidence_summary="Assinatura Ed25519 validada como PQC para selagem do manifesto.",
    )
    with pytest.raises(Phase0FreezeError, match="FAIL_CLOSED:"):
        evaluator.evaluate(closed_all)


def test_default_registry_preserves_canonical_lgpd_multitenant_and_pqc_references() -> None:
    """Garante referências canônicas obrigatórias para LGPD (OD-23), Multi-Tenant e PQC."""
    registry = {
        record.decision_id: record for record in Phase0FreezeEvaluator.default_draft_registry()
    }
    assert set(registry.keys()) == set(PHASE0_OD_IDS)
    assert all(record.state is DecisionState.OPEN for record in registry.values())

    od23 = registry["OD-23"]
    od23_refs = " ".join(od23.canonical_references)
    assert CANONICAL_LGPD_REF in od23_refs
    assert "PiiMaskVault" in od23_refs
    assert "RetractionEvent" in od23_refs
    assert "arkhe-wormgraph" in od23_refs

    all_refs = " ".join(ref for record in registry.values() for ref in record.canonical_references)
    assert CANONICAL_MULTITENANT_REF in all_refs
    assert "RetrievalSecurityContext" in all_refs
    assert CANONICAL_PQC_CRATE_REF in all_refs
    assert CANONICAL_ZERO_TRUST_MATRIX_REF in all_refs
    assert CANONICAL_MODEL_MANIFEST_REF in all_refs


def test_registry_rejects_missing_duplicate_unknown_ods_and_pt_pt_evidence() -> None:
    """Valida integridade do catálogo OD-01..OD-25, bloqueio de pt-PT e integração com Phase0ClosureGate."""
    from arkhe_runtime.softspace2_kv_lifecycle import Phase0ClosureGate

    evaluator = Phase0FreezeEvaluator()

    # Catálogo inicial padrão permanece DRAFT / NOT FROZEN com 25 decisões OPEN
    initial_eval = evaluator.evaluate(Phase0FreezeEvaluator.default_draft_registry())
    assert initial_eval.contract_status == ContractFreezeStatus.DRAFT_NOT_FROZEN
    assert initial_eval.promotion_allowed is False
    assert initial_eval.open_decisions == PHASE0_OD_IDS
    assert initial_eval.freeze_manifest_sha256 is None

    closed_all = list(_all_25_closed_records())

    # Decisão ausente mantém DRAFT / NOT FROZEN
    missing_one_eval = evaluator.evaluate(closed_all[:-1])
    assert missing_one_eval.contract_status == ContractFreezeStatus.DRAFT_NOT_FROZEN
    assert missing_one_eval.missing_decisions == ("OD-25",)
    assert missing_one_eval.promotion_allowed is False

    # Decisão duplicada falha fechado
    with pytest.raises(Phase0FreezeError, match="FAIL_CLOSED:.*duplicada"):
        evaluator.evaluate([*closed_all, closed_all[0]])

    # Decisão desconhecida fora de OD-01..OD-25 falha fechado
    unknown_od = OpenDecisionRecord(
        decision_id="OD-26",
        title="Decisão fora do escopo",
        state=DecisionState.OPEN,
    )
    with pytest.raises(Phase0FreezeError, match="FAIL_CLOSED:.*OD-26"):
        evaluator.evaluate([*closed_all, unknown_od])

    # Idioma do contrato diferente de pt-BR falha fechado (ADR-021)
    with pytest.raises(Phase0FreezeError, match="FAIL_CLOSED:.*pt-BR"):
        evaluator.evaluate(closed_all, contract_locale="en-US")

    # Termo pt-PT proibido em evidência falha fechado (ADR-021)
    pt_pt_term = "fich" + "eiro"
    with_pt_pt = list(closed_all)
    with_pt_pt[0] = replace(
        with_pt_pt[0],
        evidence_summary=f"Evidência registrada no {pt_pt_term} de contrato.",
    )
    with pytest.raises(Phase0FreezeError, match="FAIL_CLOSED:.*pt-PT"):
        evaluator.evaluate(with_pt_pt)

    # Interoperabilidade com Phase0ClosureGate (softspace2_kv_lifecycle)
    frozen_eval = evaluator.require_frozen(closed_all)
    assert frozen_eval.freeze_manifest_sha256 is not None
    closure_gate = Phase0ClosureGate(
        closed_decisions=frozenset(frozen_eval.closed_decisions),
        closure_manifest_sha256=frozen_eval.freeze_manifest_sha256,
    )
    closure_gate.validate()


def test_phase0_freeze_loads_normative_contract_and_validates_all_25_ods(
    tmp_path: Path,
) -> None:
    """Teste consumidor obrigatório que carrega `docs/contracts/SOFTSPACE2-CORE-CONTRACT.md`.

    Falha imediatamente se o documento normativo for deletado, adulterado, perder
    qualquer decisão `OD-01`–`OD-25`, violar o piso 13,5 GB decimais / rótulos
    `CLASSICAL_ED25519` vs FIPS 204/205 / `OD-23` LGPD ou perder o registro em
    `architecture-registry.toml`.
    """
    contract_path = default_contract_path()
    assert contract_path.as_posix().endswith(CANONICAL_SOFTSPACE2_CONTRACT_RELPATH)
    assert contract_path.is_file(), (
        f"Documento normativo obrigatório ausente: {CANONICAL_SOFTSPACE2_CONTRACT_RELPATH}"
    )

    decisions = load_phase0_contract_decisions(contract_path)
    assert len(decisions) == 25
    assert tuple(record.decision_id for record in decisions) == PHASE0_OD_IDS
    assert all(record.state is DecisionState.CLOSED for record in decisions)
    assert all(record.evidence_locale == "pt-BR" for record in decisions)
    assert all(
        record.evidence_sha256 is not None and len(record.evidence_sha256) == 64
        for record in decisions
    )

    by_id = {record.decision_id: record for record in decisions}

    # Piso de 13,5 GB decimais (13_500_000_000 bytes) para 27B 4-bit
    od02 = by_id["OD-02"]
    assert od02.capacity_spec is not None
    evaluator = Phase0FreezeEvaluator()
    assert evaluator.validate_capacity(od02.capacity_spec) == MIN_27B_4BIT_BYTES

    # Separação explícita CLASSICAL_ED25519 vs NIST FIPS 204 (ML-DSA) / FIPS 205 (SLH-DSA)
    crypto_classes = {
        record.crypto_binding.suite_class
        for record in decisions
        if record.crypto_binding is not None
    }
    assert CryptoSuiteClass.CLASSICAL_ED25519 in crypto_classes
    assert CryptoSuiteClass.PQC_FIPS_204_ML_DSA in crypto_classes
    assert CryptoSuiteClass.PQC_FIPS_205_SLH_DSA in crypto_classes

    # OD-23 LGPD: PiiMaskVault, crypto-shredding + RetractionEvent append-only em arkhe-wormgraph
    od23 = by_id["OD-23"]
    od23_text = f"{od23.title} {od23.evidence_summary} {' '.join(od23.canonical_references)}"
    assert CANONICAL_LGPD_REF in od23_text
    assert "PiiMaskVault" in od23_text
    assert "crypto-shredding" in od23_text
    assert "RetractionEvent" in od23_text
    assert "arkhe-wormgraph" in od23_text

    # Avaliação fail-closed do contrato completo -> FROZEN com freeze_manifest_sha256
    frozen_eval = evaluator.require_frozen_contract(contract_path)
    assert frozen_eval.contract_status is ContractFreezeStatus.FROZEN
    assert frozen_eval.promotion_allowed is True
    assert frozen_eval.closed_decisions == PHASE0_OD_IDS
    assert frozen_eval.open_decisions == ()
    assert frozen_eval.missing_decisions == ()
    assert frozen_eval.freeze_manifest_sha256 is not None
    assert len(frozen_eval.freeze_manifest_sha256) == 64

    # Registro obrigatório em architecture-registry.toml com SHA-256 íntegro
    repo_root = contract_path.parents[2]
    registry = tomllib.loads((repo_root / "architecture-registry.toml").read_text(encoding="utf-8"))
    normative_contracts = registry.get("normative_contracts", {})
    assert SOFTSPACE2_CONTRACT_ID in normative_contracts
    entry = normative_contracts[SOFTSPACE2_CONTRACT_ID]
    assert entry["canonical_path"] == CANONICAL_SOFTSPACE2_CONTRACT_RELPATH
    assert entry["locale"] == "pt-BR"
    expected_doc_sha = hashlib.sha256(contract_path.read_bytes()).hexdigest()
    assert entry["sha256"] == expected_doc_sha

    # Negativo 1: contrato ausente falha fechado
    with pytest.raises(Phase0FreezeError, match="FAIL_CLOSED:.*missing_contract_document"):
        load_phase0_contract_decisions(tmp_path / "SOFTSPACE2-MISSING.md")

    # Negativo 2: adulteração de texto sem atualizar Evidência SHA-256 falha fechado
    tampered_path = tmp_path / "SOFTSPACE2-TAMPERED.md"
    raw_contract = contract_path.read_text(encoding="utf-8")
    tampered_path.write_text(
        raw_contract.replace("crypto-shredding", "crypto-shredding-adulterado"),
        encoding="utf-8",
    )
    with pytest.raises(Phase0FreezeError, match="FAIL_CLOSED:.*evidence_sha256_mismatch"):
        load_phase0_contract_decisions(tampered_path)


def test_phase0_evidence_and_manifest_enforce_utf8_nfc_jcs() -> None:
    """Teste consumidor obrigatório (`F0-I03`): exige `UTF-8 -> NFC -> RFC 8785 JCS` na Phase 0."""
    import unicodedata

    from arkhe_runtime.experiment_contract import jcs_canonical_bytes
    from arkhe_runtime.softspace2_phase0 import (
        PHASE0_FREEZE_MANIFEST_DOMAIN,
        _compute_freeze_manifest_sha256,
        compute_decision_evidence_sha256,
    )

    nfc_word = unicodedata.normalize("NFC", "Decisão")
    nfd_word = unicodedata.normalize("NFD", "Decisão")
    assert nfc_word != nfd_word

    # Equivalência NFC == NFD em compute_decision_evidence_sha256
    ev_nfc = compute_decision_evidence_sha256("OD-01", f"Seção {nfc_word} congelada")
    ev_nfd = compute_decision_evidence_sha256("OD-01", f"Seção {nfd_word} congelada")
    assert ev_nfc == ev_nfd

    # Validação UTF-8 estrita em compute_decision_evidence_sha256 (surrogate isolado falha fechado)
    with pytest.raises(Phase0FreezeError, match="FAIL_CLOSED:"):
        compute_decision_evidence_sha256("OD-01", "texto inválido \ud800")

    # Equivalência NFC == NFD e paridade JCS em _compute_freeze_manifest_sha256
    manifest_nfc = {"titulo": nfc_word, "versao": 1}
    manifest_nfd = {"titulo": nfd_word, "versao": 1}
    digest_nfc = _compute_freeze_manifest_sha256(manifest_nfc)
    digest_nfd = _compute_freeze_manifest_sha256(manifest_nfd)
    assert digest_nfc == digest_nfd
    expected_jcs_digest = hashlib.sha256(
        PHASE0_FREEZE_MANIFEST_DOMAIN + jcs_canonical_bytes(manifest_nfc)
    ).hexdigest()
    assert digest_nfd == expected_jcs_digest

    # Rejeição fail-closed de NaN / +Inf / -Inf
    for bad_value in (float("nan"), float("inf"), float("-inf")):
        with pytest.raises(Phase0FreezeError, match="FAIL_CLOSED:"):
            _compute_freeze_manifest_sha256({"metric": bad_value})

    # Rejeição fail-closed de colisão de chaves após normalização NFC
    nfc_key = unicodedata.normalize("NFC", "café")
    nfd_key = unicodedata.normalize("NFD", "café")
    assert nfc_key != nfd_key
    with pytest.raises(Phase0FreezeError, match="FAIL_CLOSED:"):
        _compute_freeze_manifest_sha256({nfc_key: 1, nfd_key: 2})


@pytest.mark.parametrize(
    "bad_hex64",
    [
        "aa" + (" " * 60) + "bb",
        "aa" + ("\t" * 60) + "bb",
        "aa" + ("\n" * 60) + "bb",
        "aa" + ("\r" * 60) + "bb",
    ],
)
def test_softspace2_phase0_sha256_validator_rejects_internal_whitespace(bad_hex64: str) -> None:
    """Validador _is_valid_sha256_hex em softspace2_phase0 deve rejeitar whitespace interno."""
    from arkhe_runtime.softspace2_phase0 import _is_valid_sha256_hex

    assert _is_valid_sha256_hex(bad_hex64) is False
    assert _is_valid_sha256_hex("b" * 64) is True


def test_softspace2_phase0_sha256_hex_rejects_whitespace_bypass() -> None:
    """Fail-closed: _is_valid_sha256_hex em softspace2_phase0 rejeita whitespace aceito por bytes.fromhex."""
    from arkhe_runtime.softspace2_phase0 import _is_valid_sha256_hex

    assert _is_valid_sha256_hex("b" * 64) is True
    for bad_sha in (
        " " * 64,
        "a" * 30 + "  " + "b" * 32,
        "0" * 62 + "  ",
        "a" * 31 + "\t\n" + "b" * 31,
        "  " + "a" * 62,
    ):
        assert _is_valid_sha256_hex(bad_sha) is False, f"SHA-256 inválido aceito: {bad_sha!r}"
