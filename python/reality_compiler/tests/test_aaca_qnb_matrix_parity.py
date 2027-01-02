"""Teste consumidor de paridade fail-closed entre `AACA-QNB-EXPERIMENT-MATRIX-v0.1` e `reality_compiler`.

Valida:
- Paridade canônica (digest RFC 8785 JCS SHA-256) entre a fixture canônica em
  ``python/reality_compiler/fixtures/aaca_qnb_experiment_matrix_v0_1.fixture.json`` e o SSOT em
  ``rafael-arkhe/arkhe-os/docs/contracts/AACA-QNB-EXPERIMENT-MATRIX-v0.1.json`` quando o checkout
  irmão ``../arkhe-os`` está presente;
- Ausência total de instruções ``assert`` em ``aaca_qnb_matrix_validator.py`` (seguro sob ``python -O``);
- Cruzamento positivo de perfis físicos/estatísticos ``D02`` contra todos os 8 experimentos
  ``QNB-BENCH-01..QNB-BENCH-08`` e projeção em ``EpistemicNode`` + ``ObservationGateway``;
- Rejeição fail-closed de violações de ``QNB-I01`` (epistemic laundering), ``QNB-I02`` (travas
  ``IMPLEMENTATION = NOT_APPLICABLE`` e ``SPECIFICATION = NOT_FROZEN``), ``QNB-I03`` (modelos nulos
  clássicos obrigatórios ausentes/não falsificados), ``QNB-I04`` (não-equivalência a emaranhamento),
  ``QNB-I05`` (envelope físico/estatístico ``D02``) e ``QNB-I07`` (replicação multi-laboratório).
"""

from __future__ import annotations

import ast
import copy
import os
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

_PYTHON_ROOT = str(Path(__file__).resolve().parents[2])
if _PYTHON_ROOT not in sys.path:
    sys.path.insert(0, _PYTHON_ROOT)

from reality_compiler.aaca_qnb_matrix_validator import (  # noqa: E402
    AACA_QNB_CONTRACT_ID,
    AACA_QNB_DOMAIN_PROFILE_CODE,
    AACA_QNB_EXPECTED_EXPERIMENT_IDS,
    AACA_QNB_REQUIRED_INVARIANTS,
    AacaQnbMatrixValidator,
    AacaQnbMatrixValidatorProtocol,
    D02PhysicalStatisticalProfile,
    QnbClassicalNullModelResult,
    QnbCrossValidationVerdict,
    QnbMatrixValidationError,
    QnbMultiLabReplicationRecord,
)
from reality_compiler.ir_contracts import (  # noqa: E402
    DataOrigin,
    EpistemicCategory,
    EpistemicLaunderingError,
    EpistemicMaturity,
    ObservationGateway,
    RealityExtension,
)

_REALITY_COMPILER_DIR = Path(__file__).resolve().parents[1]
_FIXTURE_PATH = _REALITY_COMPILER_DIR / "fixtures" / "aaca_qnb_experiment_matrix_v0_1.fixture.json"
_VALIDATOR_MODULE_PATH = _REALITY_COMPILER_DIR / "aaca_qnb_matrix_validator.py"
_EXPECTED_MATRIX_JCS_DIGEST_SHA256 = (
    "17641bece66542c099e008215034dd3db6a8f606dd88501b49808db02b74b972"
)
_SIBLING_ARKHE_OS_MATRIX = (
    Path(__file__).resolve().parents[4]
    / "arkhe-os"
    / "docs"
    / "contracts"
    / "AACA-QNB-EXPERIMENT-MATRIX-v0.1.json"
)
_SSOT_PATH_ENV_VAR = "ARKHE_OS_AACA_QNB_MATRIX_PATH"
_REQUIRE_SSOT_ENV_VAR = "ARKHE_REQUIRE_ARKHE_OS_SSOT_MATRIX"


def _resolve_ssot_matrix_path() -> tuple[Path | None, bool]:
    """Resolve o caminho do SSOT em `arkhe-os` e indica se sua validação é obrigatória."""
    env_path = os.environ.get(_SSOT_PATH_ENV_VAR, "").strip()
    require_ssot = os.environ.get(_REQUIRE_SSOT_ENV_VAR, "").strip().lower() in {
        "1",
        "true",
        "yes",
    }
    if env_path:
        return Path(env_path), True
    if _SIBLING_ARKHE_OS_MATRIX.is_file():
        return _SIBLING_ARKHE_OS_MATRIX, True
    return None, require_ssot


def _build_valid_d02_profile(
    matrix: dict[str, Any],
    experiment_id: str,
    *,
    origin: DataOrigin = DataOrigin.EXPERIMENT,
    category: EpistemicCategory = EpistemicCategory.OBSERVATION,
    maturity: EpistemicMaturity = EpistemicMaturity.TESTED,
    claims_non_trivial_quantum_effect: bool = True,
    claims_quantum_entanglement: bool = False,
    entanglement_witness_verified: bool = False,
    coherence_signature_only: bool = True,
    null_falsified: bool = True,
    null_p_value: float = 0.001,
    lab_count: int | None = None,
    blinded_protocol: bool = True,
    preregistered: bool = True,
    independent_analysis_pipeline: bool = True,
    raw_data_open_audit: bool = True,
    temperature_k: float | None = None,
    snr_db: float | None = None,
    metadata_jcs: str = "{}",
) -> D02PhysicalStatisticalProfile:
    entry = next(e for e in matrix["experiments"] if e["experiment_id"] == experiment_id)
    d02 = entry["d02_physical_statistical_profile"]
    min_labs = int(entry["multi_lab_replication"]["min_independent_labs"])
    resolved_labs = min_labs if lab_count is None else lab_count
    resolved_temp = (
        (float(d02["temperature_min_k"]) + float(d02["temperature_max_k"])) / 2.0
        if temperature_k is None
        else temperature_k
    )
    resolved_snr = float(d02["min_snr_db"]) + 3.0 if snr_db is None else snr_db
    null_results = tuple(
        QnbClassicalNullModelResult(
            null_model_id=m["null_model_id"],
            evaluated=True,
            falsified=null_falsified,
            p_value=null_p_value,
            bayes_factor_10=25.0,
            test_statistic="likelihood_ratio_z=4.2",
        )
        for m in entry["classical_null_models"]
    )
    return D02PhysicalStatisticalProfile(
        profile_id=f"d02-audit-{experiment_id.lower()}",
        experiment_id=experiment_id,
        domain_code=AACA_QNB_DOMAIN_PROFILE_CODE,
        temperature_k=resolved_temp,
        decoherence_time_s=float(d02["expected_decoherence_max_s"]) * 0.5,
        observation_window_s=float(d02["observation_window_min_s"]) * 2.0,
        snr_db=resolved_snr,
        sample_size=int(d02["min_sample_size"]) + 20,
        alpha=float(d02["alpha_max"]),
        statistical_power=float(d02["min_statistical_power"]) + 0.02,
        origin=origin,
        epistemic_category=category,
        maturity=maturity,
        claims_non_trivial_quantum_effect=claims_non_trivial_quantum_effect,
        claims_quantum_entanglement=claims_quantum_entanglement,
        entanglement_witness_verified=entanglement_witness_verified,
        coherence_signature_only=coherence_signature_only,
        classical_null_results=null_results,
        replication=QnbMultiLabReplicationRecord(
            independent_lab_ids=tuple(
                f"lab-independent-{i:02d}" for i in range(1, resolved_labs + 1)
            ),
            blinded_protocol=blinded_protocol,
            preregistered=preregistered,
            independent_analysis_pipeline=independent_analysis_pipeline,
            raw_data_open_audit=raw_data_open_audit,
        ),
        source_id=f"bench-{experiment_id.lower()}-01",
        metadata_jcs=metadata_jcs,
    )


def test_validator_module_contains_zero_assert_statements_for_python_o_safety() -> None:
    """Garante zero usos de `assert` em `aaca_qnb_matrix_validator.py` (seguro sob `python -O`)."""
    tree = ast.parse(_VALIDATOR_MODULE_PATH.read_text(encoding="utf-8"))
    assert_nodes = [node for node in ast.walk(tree) if isinstance(node, ast.Assert)]
    assert assert_nodes == []


def test_fixture_and_arkhe_os_ssot_matrix_jcs_parity() -> None:
    """Valida a fixture canônica e garante paridade exata com o SSOT em `arkhe-os`."""
    validator = AacaQnbMatrixValidator()
    assert isinstance(validator, AacaQnbMatrixValidatorProtocol)

    fixture_matrix, fixture_digest = validator.load_and_validate_matrix(_FIXTURE_PATH)
    assert len(fixture_digest) == 64
    assert fixture_digest == _EXPECTED_MATRIX_JCS_DIGEST_SHA256
    assert fixture_matrix["contract_id"] == AACA_QNB_CONTRACT_ID
    assert fixture_matrix["status"] == "NORMATIVE_CLOSED_MATRIX"
    assert fixture_matrix["normative_state"] == {
        "IMPLEMENTATION": "NOT_APPLICABLE",
        "SPECIFICATION": "NOT_FROZEN",
    }

    ssot_path, ssot_required = _resolve_ssot_matrix_path()
    if ssot_required:
        if ssot_path is None or not ssot_path.is_file():
            pytest.fail(
                "FAIL_CLOSED: SSOT AACA-QNB-EXPERIMENT-MATRIX-v0.1.json obrigatório "
                f"({_SSOT_PATH_ENV_VAR} / {_REQUIRE_SSOT_ENV_VAR}=1) ausente em {ssot_path!s}."
            )
        _, ssot_digest = validator.load_and_validate_matrix(ssot_path)
        assert fixture_digest == ssot_digest
        assert ssot_digest == _EXPECTED_MATRIX_JCS_DIGEST_SHA256


def test_required_ssot_env_fails_closed_when_missing(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Garante falha fechada quando o SSOT pinado obrigatório estiver ausente no CI."""
    missing_path = tmp_path / "missing-AACA-QNB-EXPERIMENT-MATRIX-v0.1.json"
    monkeypatch.setenv(_SSOT_PATH_ENV_VAR, str(missing_path))
    monkeypatch.setenv(_REQUIRE_SSOT_ENV_VAR, "1")
    with pytest.raises(pytest.fail.Exception, match="FAIL_CLOSED"):
        test_fixture_and_arkhe_os_ssot_matrix_jcs_parity()


@pytest.mark.parametrize("experiment_id", AACA_QNB_EXPECTED_EXPERIMENT_IDS)
def test_cross_validate_all_qnb_01_to_qnb_08_d02_profiles_succeeds(experiment_id: str) -> None:
    """Cruza perfis D02 conformes contra todas as 8 entradas QNB-BENCH-01..QNB-BENCH-08 com authority_eligible=False."""
    validator = AacaQnbMatrixValidator()
    matrix, matrix_digest = validator.load_and_validate_matrix(_FIXTURE_PATH)
    profile = _build_valid_d02_profile(matrix, experiment_id)

    report = validator.cross_validate_d02_profile(matrix, profile)
    assert report.contract_id == AACA_QNB_CONTRACT_ID
    assert report.experiment_id == experiment_id
    assert report.domain_code == AACA_QNB_DOMAIN_PROFILE_CODE
    assert report.verdict is QnbCrossValidationVerdict.CONFORMANT_WITHIN_AUDIT_SCOPE
    assert report.matrix_digest_sha256 == matrix_digest
    assert report.checked_invariants == AACA_QNB_REQUIRED_INVARIANTS
    assert report.implementation_status == "NOT_APPLICABLE"
    assert report.specification_status == "NOT_FROZEN"
    assert report.authority_eligible is False


def test_map_to_epistemic_node_integrates_with_observation_gateway() -> None:
    """Valida projeção em `EpistemicNode` com `RawObservationRecord` imutável e `RealityExtension`."""
    validator = AacaQnbMatrixValidator()
    gateway = ObservationGateway()
    matrix, _ = validator.load_and_validate_matrix(_FIXTURE_PATH)
    profile = _build_valid_d02_profile(
        matrix,
        "QNB-BENCH-05",
        claims_quantum_entanglement=True,
        entanglement_witness_verified=True,
        coherence_signature_only=False,
    )
    obs = gateway.ingest(
        source_id=profile.source_id,
        payload={"experiment_id": "QNB-BENCH-05", "snr_db": profile.snr_db, "unit": "dB"},
        observed_at_utc=datetime(2027, 1, 2, 12, 0, 0, tzinfo=UTC),
    )
    node, report = validator.map_to_epistemic_node(matrix, profile, observation_record=obs)
    assert node.extension is RealityExtension.QUANTUM
    assert node.observation_digest_sha256 == obs.raw_digest_sha256
    assert report.authority_eligible is False


def test_qnb_i03_rejects_missing_or_unfalsified_classical_null_models() -> None:
    """QNB-I03: falha fail-closed se modelo nulo clássico obrigatório faltar ou não for falsificado."""
    validator = AacaQnbMatrixValidator()
    matrix, _ = validator.load_and_validate_matrix(_FIXTURE_PATH)

    # 1. Modelo nulo clássico ausente
    valid_profile = _build_valid_d02_profile(matrix, "QNB-BENCH-01")
    missing_null = D02PhysicalStatisticalProfile(
        **{
            **valid_profile.__dict__,
            "classical_null_results": valid_profile.classical_null_results[:1],
        }
    )
    with pytest.raises(QnbMatrixValidationError, match="QNB-I03"):
        validator.cross_validate_d02_profile(matrix, missing_null)

    # 2. Modelo nulo clássico não falsificado sob afirmação de efeito quântico não-trivial
    unfalsified = _build_valid_d02_profile(
        matrix,
        "QNB-BENCH-01",
        claims_non_trivial_quantum_effect=True,
        null_falsified=False,
        null_p_value=0.25,
    )
    with pytest.raises(EpistemicLaunderingError, match="QNB-I03"):
        validator.cross_validate_d02_profile(matrix, unfalsified)


def test_qnb_i04_rejects_coherence_equated_to_entanglement_without_witness() -> None:
    """QNB-I04: falha fail-closed ao reivindicar emaranhamento apenas por coerência ou sem testemunha."""
    validator = AacaQnbMatrixValidator()
    matrix, _ = validator.load_and_validate_matrix(_FIXTURE_PATH)

    coherence_as_entanglement = _build_valid_d02_profile(
        matrix,
        "QNB-BENCH-02",
        claims_quantum_entanglement=True,
        entanglement_witness_verified=True,
        coherence_signature_only=True,
    )
    with pytest.raises(EpistemicLaunderingError, match="QNB-I04"):
        validator.cross_validate_d02_profile(matrix, coherence_as_entanglement)

    missing_witness = _build_valid_d02_profile(
        matrix,
        "QNB-BENCH-06",
        claims_quantum_entanglement=True,
        entanglement_witness_verified=False,
        coherence_signature_only=False,
    )
    with pytest.raises(EpistemicLaunderingError, match="QNB-I04"):
        validator.cross_validate_d02_profile(matrix, missing_witness)


def test_qnb_i07_rejects_single_lab_or_unblinded_replication() -> None:
    """QNB-I07: rejeita laboratório único ou ausência de cegamento/pré-registro em evidência."""
    validator = AacaQnbMatrixValidator()
    matrix, _ = validator.load_and_validate_matrix(_FIXTURE_PATH)

    single_lab = _build_valid_d02_profile(
        matrix,
        "QNB-BENCH-04",
        category=EpistemicCategory.EVIDENCE,
        maturity=EpistemicMaturity.VERIFIED_IN_SCOPE,
        lab_count=1,
    )
    with pytest.raises(QnbMatrixValidationError, match="QNB-I07"):
        validator.cross_validate_d02_profile(matrix, single_lab)

    unblinded = _build_valid_d02_profile(
        matrix,
        "QNB-BENCH-08",
        category=EpistemicCategory.EVIDENCE,
        blinded_protocol=False,
    )
    with pytest.raises(QnbMatrixValidationError, match="QNB-I07"):
        validator.cross_validate_d02_profile(matrix, unblinded)


def test_qnb_i01_i02_i05_reject_epistemic_laundering_d02_drift_and_tampered_locks() -> None:
    """Rejeita epistemic laundering (QNB-I01), trava adulterada (QNB-I02) e deriva D02 (QNB-I05)."""
    validator = AacaQnbMatrixValidator()
    matrix, _ = validator.load_and_validate_matrix(_FIXTURE_PATH)

    # QNB-I01: simulação rotulada como OBSERVATION
    sim_launder = _build_valid_d02_profile(
        matrix,
        "QNB-BENCH-03",
        origin=DataOrigin.SIMULATION,
        category=EpistemicCategory.OBSERVATION,
    )
    with pytest.raises(EpistemicLaunderingError, match="QNB-I01"):
        validator.cross_validate_d02_profile(matrix, sim_launder)

    # QNB-I05: temperatura fora do envelope térmico D02 e SNR abaixo do mínimo
    bad_temp = _build_valid_d02_profile(matrix, "QNB-BENCH-07", temperature_k=4.2)
    with pytest.raises(QnbMatrixValidationError, match="QNB-I05/D02"):
        validator.cross_validate_d02_profile(matrix, bad_temp)

    bad_snr = _build_valid_d02_profile(matrix, "QNB-BENCH-07", snr_db=2.0)
    with pytest.raises(QnbMatrixValidationError, match="QNB-I05/D02"):
        validator.cross_validate_d02_profile(matrix, bad_snr)

    # QNB-I02: matriz adulterada com SPECIFICATION=FROZEN ou IMPLEMENTATION=AUTHORIZED
    tampered_matrix = copy.deepcopy(matrix)
    tampered_matrix["normative_state"]["SPECIFICATION"] = "FROZEN"
    valid_profile = _build_valid_d02_profile(matrix, "QNB-BENCH-01")
    with pytest.raises(QnbMatrixValidationError, match="QNB-I02"):
        validator.cross_validate_d02_profile(tampered_matrix, valid_profile)


def test_ssot_closed_sections_reject_tampering_fail_closed() -> None:
    """Rejeita adulterações nas travas fechadas do SSOT (ARCHITECTURE_FREEZE, baseline, subdomínios, protocolos, D04)."""
    validator = AacaQnbMatrixValidator()
    matrix, _ = validator.load_and_validate_matrix(_FIXTURE_PATH)

    tampered_freeze = copy.deepcopy(matrix)
    tampered_freeze["epistemic_locks"]["ARCHITECTURE_FREEZE"] = "AUTHORIZED"
    with pytest.raises(QnbMatrixValidationError, match="ARCHITECTURE_FREEZE"):
        validator.validate_matrix(tampered_freeze)

    tampered_baseline = copy.deepcopy(matrix)
    tampered_baseline["evidence_tier_baseline_policy"]["implicit_promotion_allowed"] = True
    with pytest.raises(QnbMatrixValidationError, match="evidence_tier_baseline_policy"):
        validator.validate_matrix(tampered_baseline)

    tampered_subdomain = copy.deepcopy(matrix)
    tampered_subdomain["subdomains"][0]["evidence_levels"]["E1"] = "TESTED"
    with pytest.raises(QnbMatrixValidationError, match="evidence_levels"):
        validator.validate_matrix(tampered_subdomain)

    tampered_d04 = copy.deepcopy(matrix)
    tampered_d04["aaca_integration_mapping"]["D04"]["agi_core_depends_on_qnb"] = True
    with pytest.raises(QnbMatrixValidationError, match="agi_core_depends_on_qnb"):
        validator.validate_matrix(tampered_d04)

    tampered_protocols = copy.deepcopy(matrix)
    tampered_protocols["experimental_protocols"] = tampered_protocols["experimental_protocols"][:-1]
    with pytest.raises(QnbMatrixValidationError, match="experimental_protocols"):
        validator.validate_matrix(tampered_protocols)


def test_validate_matrix_rejects_subdomains_cardinality_and_baseline_mutations() -> None:
    """Falha fail-closed para mutações em `subdomains` (cardinalidade, linha de base e promoção)."""
    validator = AacaQnbMatrixValidator()
    matrix, _ = validator.load_and_validate_matrix(_FIXTURE_PATH)

    # 1. Cardinalidade fechada violada (< 8 subdomínios)
    missing_subdomain = copy.deepcopy(matrix)
    missing_subdomain["subdomains"].pop()
    with pytest.raises(QnbMatrixValidationError, match=r"\$\.subdomains"):
        validator.validate_matrix(missing_subdomain)

    # 2. Promoção implícita ou alteração do nível de evidência inicial E1
    promoted_e1 = copy.deepcopy(matrix)
    promoted_e1["subdomains"][0]["evidence_levels"]["E1"] = "TESTED"
    with pytest.raises(QnbMatrixValidationError, match=r"evidence_levels\.E1"):
        validator.validate_matrix(promoted_e1)

    implicit_promotion = copy.deepcopy(matrix)
    implicit_promotion["subdomains"][0]["implicit_promotion_allowed"] = True
    with pytest.raises(QnbMatrixValidationError, match=r"implicit_promotion_allowed"):
        validator.validate_matrix(implicit_promotion)

    # 3. Referência a protocolo fora da matriz fechada
    bad_protocol_ref = copy.deepcopy(matrix)
    bad_protocol_ref["subdomains"][0]["covered_by_protocols"] = ["QNB-EXP-99"]
    with pytest.raises(QnbMatrixValidationError, match=r"covered_by_protocols"):
        validator.validate_matrix(bad_protocol_ref)


def test_validate_matrix_rejects_experimental_protocols_mutations() -> None:
    """Falha fail-closed para mutações em `experimental_protocols` (cardinalidade, labs e travas)."""
    validator = AacaQnbMatrixValidator()
    matrix, _ = validator.load_and_validate_matrix(_FIXTURE_PATH)

    # 1. Cardinalidade fechada violada (< 5 protocolos)
    missing_protocol = copy.deepcopy(matrix)
    missing_protocol["experimental_protocols"].pop()
    with pytest.raises(QnbMatrixValidationError, match=r"\$\.experimental_protocols"):
        validator.validate_matrix(missing_protocol)

    # 2. Replicação mono-laboratório (< 2)
    single_lab_protocol = copy.deepcopy(matrix)
    single_lab_protocol["experimental_protocols"][0]["multi_lab_replication_min_labs"] = 1
    with pytest.raises(QnbMatrixValidationError, match=r"multi_lab_replication_min_labs"):
        validator.validate_matrix(single_lab_protocol)

    # 3. Trava epistêmica ARCHITECTURE_FREEZE adulterada
    tampered_lock = copy.deepcopy(matrix)
    tampered_lock["experimental_protocols"][0]["epistemic_locks"]["ARCHITECTURE_FREEZE"] = (
        "AUTHORIZED"
    )
    with pytest.raises(QnbMatrixValidationError, match=r"ARCHITECTURE_FREEZE"):
        validator.validate_matrix(tampered_lock)


def test_validate_matrix_rejects_integration_mapping_and_d04_agi_dependency_mutations() -> None:
    """Falha fail-closed se `aaca_integration_mapping` perder domínio ou habilitar dependência AGI em D04."""
    validator = AacaQnbMatrixValidator()
    matrix, _ = validator.load_and_validate_matrix(_FIXTURE_PATH)

    # 1. D04.mandatory_agi_dependency = True
    d04_mandatory = copy.deepcopy(matrix)
    d04_mandatory["aaca_integration_mapping"]["D04"]["mandatory_agi_dependency"] = True
    with pytest.raises(QnbMatrixValidationError, match=r"D04\.mandatory_agi_dependency"):
        validator.validate_matrix(d04_mandatory)

    # 2. D04.agi_core_depends_on_qnb = True
    d04_core_dep = copy.deepcopy(matrix)
    d04_core_dep["aaca_integration_mapping"]["D04"]["agi_core_depends_on_qnb"] = True
    with pytest.raises(QnbMatrixValidationError, match=r"D04\.agi_core_depends_on_qnb"):
        validator.validate_matrix(d04_core_dep)

    # 3. Domínio obrigatório ausente (D11 removido)
    missing_domain = copy.deepcopy(matrix)
    del missing_domain["aaca_integration_mapping"]["D11"]
    with pytest.raises(QnbMatrixValidationError, match=r"\$\.aaca_integration_mapping"):
        validator.validate_matrix(missing_domain)


def test_validate_matrix_rejects_missing_or_invalid_experiment_subdomain_id() -> None:
    """Falha fail-closed quando `$.experiments[*].subdomain_id` está ausente, vazio ou fora de QNB-01..QNB-08."""
    validator = AacaQnbMatrixValidator()
    matrix, _ = validator.load_and_validate_matrix(_FIXTURE_PATH)

    # 1. subdomain_id ausente
    missing_subdomain = copy.deepcopy(matrix)
    del missing_subdomain["experiments"][0]["subdomain_id"]
    with pytest.raises(QnbMatrixValidationError, match=r"\$\.experiments\[0\]\.subdomain_id"):
        validator.validate_matrix(missing_subdomain)

    # 2. subdomain_id vazio
    empty_subdomain = copy.deepcopy(matrix)
    empty_subdomain["experiments"][0]["subdomain_id"] = "   "
    with pytest.raises(QnbMatrixValidationError, match=r"\$\.experiments\[0\]\.subdomain_id"):
        validator.validate_matrix(empty_subdomain)

    # 3. subdomain_id fora da matriz fechada QNB-01..QNB-08
    out_of_matrix = copy.deepcopy(matrix)
    out_of_matrix["experiments"][0]["subdomain_id"] = "QNB-99"
    with pytest.raises(QnbMatrixValidationError, match=r"\$\.experiments\[0\]\.subdomain_id"):
        validator.validate_matrix(out_of_matrix)

    # 4. subdomain_id contaminado com namespace de experimento (QNB-BENCH-01)
    wrong_namespace = copy.deepcopy(matrix)
    wrong_namespace["experiments"][0]["subdomain_id"] = "QNB-BENCH-01"
    with pytest.raises(QnbMatrixValidationError, match=r"\$\.experiments\[0\]\.subdomain_id"):
        validator.validate_matrix(wrong_namespace)


def test_validate_matrix_rejects_experiment_subdomain_id_and_namespace_collision() -> None:
    """Falha fail-closed para `subdomain_id` ausente/inválido ou colisão semântica `QNB-01` em `experiments`."""
    validator = AacaQnbMatrixValidator()
    matrix, _ = validator.load_and_validate_matrix(_FIXTURE_PATH)

    # 1. subdomain_id fora da matriz fechada QNB-01..QNB-08
    invalid_subdomain = copy.deepcopy(matrix)
    invalid_subdomain["experiments"][0]["subdomain_id"] = "QNB-99"
    with pytest.raises(QnbMatrixValidationError, match=r"experiments\[0\]\.subdomain_id"):
        validator.validate_matrix(invalid_subdomain)

    # 2. subdomain_id ausente
    missing_subdomain = copy.deepcopy(matrix)
    del missing_subdomain["experiments"][0]["subdomain_id"]
    with pytest.raises(QnbMatrixValidationError, match=r"experiments\[0\]\.subdomain_id"):
        validator.validate_matrix(missing_subdomain)

    # 3. Colisão semântica: experiment_id reutilizando namespace de subdomains (QNB-01)
    namespace_collision = copy.deepcopy(matrix)
    namespace_collision["experiments"][0]["experiment_id"] = "QNB-01"
    with pytest.raises(QnbMatrixValidationError, match=r"colisão semântica proibida"):
        validator.validate_matrix(namespace_collision)

    # 4. Perfil D02 submetido com experiment_id legado (QNB-01) rejeitado fail-closed
    valid_profile = _build_valid_d02_profile(matrix, "QNB-BENCH-01")
    legacy_id_profile = D02PhysicalStatisticalProfile(
        **{**valid_profile.__dict__, "experiment_id": "QNB-01"}
    )
    with pytest.raises(QnbMatrixValidationError, match=r"QNB-BENCH-01\.\.QNB-BENCH-08"):
        validator.cross_validate_d02_profile(matrix, legacy_id_profile)


def test_validate_matrix_rejects_canonical_subdomain_name_and_experiment_subdomain_id_mutations() -> (
    None
):
    """Falha fail-closed para mutação de nome canônico de subdomínio e subdomain_id inválido em $.experiments."""
    validator = AacaQnbMatrixValidator()
    matrix, _ = validator.load_and_validate_matrix(_FIXTURE_PATH)

    # 1. Nome canônico de subdomínio adulterado em $.subdomains[*]
    tampered_sub_name = copy.deepcopy(matrix)
    tampered_sub_name["subdomains"][0]["name"] = "Non-Canonical Myelin Speculation"
    with pytest.raises(QnbMatrixValidationError, match=r"\$\.subdomains\[0\]\.name"):
        validator.validate_matrix(tampered_sub_name)

    # 2. subdomain_id fora de QNB-01..QNB-08 em $.experiments[*]
    tampered_exp_subdomain = copy.deepcopy(matrix)
    tampered_exp_subdomain["experiments"][0]["subdomain_id"] = "QNB-99"
    with pytest.raises(QnbMatrixValidationError, match=r"\$\.experiments\[0\]\.subdomain_id"):
        validator.validate_matrix(tampered_exp_subdomain)

    # 3. subdomain_id ausente em $.experiments[*]
    missing_exp_subdomain = copy.deepcopy(matrix)
    del missing_exp_subdomain["experiments"][0]["subdomain_id"]
    with pytest.raises(QnbMatrixValidationError, match=r"\$\.experiments\[0\]\.subdomain_id"):
        validator.validate_matrix(missing_exp_subdomain)
