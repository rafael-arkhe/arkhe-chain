"""Testes consumidores e negativos do núcleo Reality IR & Epistemic Parser (`RC-T001..RC-T006`).

Valida mecanicamente todos os invariantes *fail-closed* `RC-I01..RC-I06`:
- `RC-T001` (`RC-I01`): rejeição de reinterpretação silenciosa e mutação pós-ingestão;
- `RC-T002` (`RC-I02`): obrigatoriedade de calibração SI, resolução e incerteza finita;
- `RC-T003` (`RC-I03`): bloqueio mecânico de *epistemic laundering* (0 violações);
- `RC-T004` (`RC-I04`): isolamento de extensões de ontologia `RealityIR.*`;
- `RC-T005` (`RC-I05`): auditabilidade e versionamento de hipóteses concorrentes;
- `RC-T006` (`RC-I06`): round-trip canônico RFC 8785 JCS e parser JSON estrito.
"""

from __future__ import annotations

import math

import pytest
from arkhe_runtime.f01_jcs_core import sha256_jcs_canonical
from arkhe_runtime.reality_ir_core import (
    DefaultCalibrationEngine,
    DefaultEpistemicParser,
    DefaultHypothesisGenerator,
    DefaultObservationGateway,
    DefaultOntologyRegistry,
    assert_compatible_dimensions,
    compute_reality_ir_digest,
    deserialize_reality_ir_strict,
    serialize_reality_ir_jcs,
)
from arkhe_runtime.reality_ir_core_contracts import (
    DIM_LENGTH,
    DIM_TIME,
    DIM_VELOCITY,
    CalibrationCertificate,
    CalibrationEngine,
    CalibrationError,
    CausalEdge,
    CausalRelationKind,
    DataOrigin,
    DimensionalMismatchError,
    DimensionVector,
    EpistemicKind,
    EpistemicLaunderingError,
    EpistemicParser,
    HypothesisAuditError,
    HypothesisGenerator,
    ObservationGateway,
    ObservationIntegrityError,
    OntologyExtensionSpec,
    OntologyIsolationError,
    OntologyNamespace,
    OntologyRegistry,
    RealityIRDocument,
    RealityIRError,
    RealityIRErrorCode,
    RealityIRSerializationError,
)

UTC_T0 = "2026-12-29T10:00:00Z"
UTC_T1 = "2027-12-29T10:00:00Z"


def _sample_certificate(cert_id: str = "cert-lidar-01") -> CalibrationCertificate:
    return CalibrationCertificate(
        certificate_id=cert_id,
        instrument_id="lidar-front-01",
        si_unit="m",
        dimension=DIM_LENGTH,
        resolution=0.001,
        uncertainty=0.005,
        calibrated_at_utc=UTC_T0,
        valid_until_utc=UTC_T1,
        scale_factor=1.0,
        offset=0.0,
        parameters=(("temp_ref_k", 293.15),),
    )


def _sample_extension(
    namespace: OntologyNamespace,
    symbols: tuple[str, ...],
    version: str = "1.0.0",
) -> OntologyExtensionSpec:
    digest = sha256_jcs_canonical(
        {"namespace": namespace.value, "version": version, "symbols": list(symbols)}
    )
    return OntologyExtensionSpec(
        namespace=namespace,
        version=version,
        symbols=symbols,
        schema_digest_sha256=digest,
    )


# =============================================================================
# RC-T001 (`RC-I01`): Observation Gateway — Imutabilidade & Anti-Reinterpretação
# =============================================================================


def test_rc_t001_rejects_silent_observation_reinterpretation() -> None:
    """RC-T001: ingestão é imutável por SHA-256 JCS e bloqueia reinterpretação silenciosa."""
    gateway = DefaultObservationGateway()
    assert isinstance(gateway, ObservationGateway)

    raw_payload = {"sensor": "lidar-front-01", "distance_m": 12.5, "frame": 42}
    record = gateway.ingest(
        observation_id="obs-001",
        source_id="lidar-front-01",
        captured_at_utc=UTC_T0,
        raw_payload=raw_payload,
        origin=DataOrigin.EMPIRICAL_SENSOR,
    )

    assert record.raw_payload_jcs_sha256 == sha256_jcs_canonical(raw_payload)
    assert gateway.verify_integrity("obs-001") is True

    # Mutação externa do dicionário original NÃO altera o snapshot nem o digest armazenado.
    raw_payload["distance_m"] = 999.0
    raw_payload["tampered"] = True
    assert gateway.verify_integrity("obs-001") is True
    stored_copy = gateway.raw_payload_copy("obs-001")
    assert stored_copy["distance_m"] == 12.5
    assert "tampered" not in stored_copy

    # Tentativa de reinterpretar silenciosamente o mesmo observation_id falha *fail-closed*.
    with pytest.raises(ObservationIntegrityError) as exc_info:
        gateway.ingest(
            observation_id="obs-001",
            source_id="lidar-front-01",
            captured_at_utc=UTC_T0,
            raw_payload={"sensor": "lidar-front-01", "distance_m": 13.0, "frame": 42},
            origin=DataOrigin.EMPIRICAL_SENSOR,
        )
    assert exc_info.value.invariant == "RC-I01"
    assert exc_info.value.error_code == RealityIRErrorCode.ERR_OBSERVATION_REINTERPRETATION.value

    # Registro imutável não aceita mutação direta de atributo.
    with pytest.raises(AttributeError):
        record.raw_payload_jcs_sha256 = "f" * 64  # type: ignore[misc]


# =============================================================================
# RC-T002 (`RC-I02`): Measurement & Calibration Engine — SI & Incerteza Finita
# =============================================================================


def test_rc_t002_uncertainty_and_calibration_required() -> None:
    """RC-T002: exige certificado SI, resolução positiva e incerteza finita (sem NaN/Inf/negativa)."""
    engine = DefaultCalibrationEngine()
    assert isinstance(engine, CalibrationEngine)

    # Sem certificado registrado -> erro fail-closed.
    with pytest.raises(CalibrationError) as missing_exc:
        engine.calibrate(certificate_id="cert-inexistente", raw_value=10.0)
    assert missing_exc.value.invariant == "RC-I02"
    assert missing_exc.value.error_code == RealityIRErrorCode.ERR_CALIBRATION_REQUIRED.value

    # Incerteza NaN, Inf ou negativa -> rejeitada na criação do certificado.
    for bad_uncertainty in (math.nan, math.inf, -math.inf, -0.01):
        with pytest.raises(CalibrationError) as exc_info:
            CalibrationCertificate(
                certificate_id="cert-bad-u",
                instrument_id="sensor-1",
                si_unit="m",
                dimension=DIM_LENGTH,
                resolution=0.001,
                uncertainty=bad_uncertainty,
                calibrated_at_utc=UTC_T0,
                valid_until_utc=UTC_T1,
            )
        assert exc_info.value.invariant == "RC-I02"
        assert exc_info.value.error_code == RealityIRErrorCode.ERR_UNCERTAINTY_INVALID.value

    # Resolução zero, negativa ou NaN -> rejeitada.
    for bad_resolution in (0.0, -0.1, math.nan, math.inf):
        with pytest.raises(CalibrationError) as exc_info:
            CalibrationCertificate(
                certificate_id="cert-bad-res",
                instrument_id="sensor-1",
                si_unit="m",
                dimension=DIM_LENGTH,
                resolution=bad_resolution,
                uncertainty=0.01,
                calibrated_at_utc=UTC_T0,
                valid_until_utc=UTC_T1,
            )
        assert exc_info.value.error_code == RealityIRErrorCode.ERR_RESOLUTION_INVALID.value

    # Unidade SI vazia -> rejeitada.
    with pytest.raises(CalibrationError) as unit_exc:
        CalibrationCertificate(
            certificate_id="cert-bad-unit",
            instrument_id="sensor-1",
            si_unit="   ",
            dimension=DIM_LENGTH,
            resolution=0.01,
            uncertainty=0.01,
            calibrated_at_utc=UTC_T0,
            valid_until_utc=UTC_T1,
        )
    assert unit_exc.value.error_code == RealityIRErrorCode.ERR_SI_UNIT_INVALID.value

    # Caminho feliz: calibração válida com combinação quadrática de incerteza finita.
    cert = engine.register_certificate(_sample_certificate())
    measured = engine.calibrate(
        certificate_id=cert.certificate_id,
        raw_value=4.0,
        extra_uncertainty=0.012,
    )
    assert measured.si_unit == "m"
    assert measured.dimension == DIM_LENGTH
    assert measured.value == pytest.approx(4.0)
    assert measured.uncertainty == pytest.approx(math.hypot(0.005, 0.012))

    # Valor bruto não finito na calibração -> rejeitado.
    with pytest.raises(CalibrationError):
        engine.calibrate(certificate_id=cert.certificate_id, raw_value=math.nan)

    # Nó empírico sem medição calibrada -> rejeitado quando exigido.
    gateway = DefaultObservationGateway()
    gateway.ingest(
        observation_id="obs-uncalibrated",
        source_id="sensor-raw",
        captured_at_utc=UTC_T0,
        raw_payload={"counts": 1024},
        origin=DataOrigin.EMPIRICAL_SENSOR,
        measurement=None,
    )
    parser = DefaultEpistemicParser(observation_gateway=gateway, require_calibrated_empirical=True)
    with pytest.raises(CalibrationError) as uncal_exc:
        parser.parse_claim(
            node_id="node-uncal",
            declared_kind=EpistemicKind.OBSERVATION,
            namespace=OntologyNamespace.PHYSICAL,
            statement="Contagem bruta sem calibração",
            origin=DataOrigin.EMPIRICAL_SENSOR,
            source_observation_ids=("obs-uncalibrated",),
        )
    assert uncal_exc.value.invariant == "RC-I02"


# =============================================================================
# RC-T003 (`RC-I03`): Epistemic Parser — Bloqueio de Epistemic Laundering
# =============================================================================


def test_rc_t003_blocks_epistemic_laundering_unknown_to_observation() -> None:
    """RC-T003: bloqueia promoção de Unknown/Hypothesis/Inference/Prediction/sintético para Observation/Evidence."""
    gateway = DefaultObservationGateway()
    engine = DefaultCalibrationEngine()
    cert = engine.register_certificate(_sample_certificate())
    measurement = engine.calibrate(certificate_id=cert.certificate_id, raw_value=2.5)

    gateway.ingest(
        observation_id="obs-real-1",
        source_id="lidar-front-01",
        captured_at_utc=UTC_T0,
        raw_payload={"distance_m": 2.5},
        origin=DataOrigin.EMPIRICAL_SENSOR,
        measurement=measurement,
    )
    gateway.ingest(
        observation_id="obs-synth-1",
        source_id="sim-engine",
        captured_at_utc=UTC_T0,
        raw_payload={"distance_m": 2.5},
        origin=DataOrigin.SYNTHETIC,
        measurement=measurement,
    )

    parser = DefaultEpistemicParser(observation_gateway=gateway, require_calibrated_empirical=True)
    assert isinstance(parser, EpistemicParser)

    # 1. Bloqueio direto de promoção de todos os tipos não empíricos para Observation ou Evidence.
    forbidden_sources = (
        EpistemicKind.UNKNOWN,
        EpistemicKind.HYPOTHESIS,
        EpistemicKind.INFERENCE,
        EpistemicKind.PREDICTION,
        EpistemicKind.ASSUMPTION,
        EpistemicKind.MODEL,
    )
    for source_kind in forbidden_sources:
        for target_kind in (EpistemicKind.OBSERVATION, EpistemicKind.EVIDENCE):
            with pytest.raises(EpistemicLaunderingError) as exc_info:
                parser.parse_claim(
                    node_id=f"launder-{source_kind.value}-{target_kind.value}",
                    declared_kind=target_kind,
                    source_kind=source_kind,
                    namespace=OntologyNamespace.CORE,
                    statement="Tentativa de lavagem epistêmica",
                    origin=DataOrigin.EMPIRICAL_SENSOR,
                    measurement=measurement,
                    source_observation_ids=("obs-real-1",),
                )
            assert exc_info.value.invariant == "RC-I03"
            assert exc_info.value.error_code == RealityIRErrorCode.ERR_EPISTEMIC_LAUNDERING.value

    # 2. Bloqueio de reclassificação de nó Unknown -> Observation / Evidence.
    unknown_node = parser.parse_claim(
        node_id="node-unknown-1",
        declared_kind=EpistemicKind.UNKNOWN,
        namespace=OntologyNamespace.CORE,
        statement="Estado não observado",
        origin=DataOrigin.UNKNOWN_ORIGIN,
    )
    with pytest.raises(EpistemicLaunderingError) as reclass_exc:
        parser.reclassify_node(unknown_node, target_kind=EpistemicKind.OBSERVATION)
    assert reclass_exc.value.invariant == "RC-I03"

    # 3. Bloqueio de dado sintético/simulado classificado como Observation ou Evidence.
    for synthetic_origin in (DataOrigin.SYNTHETIC, DataOrigin.SIMULATED, DataOrigin.DERIVED):
        with pytest.raises(EpistemicLaunderingError) as synth_exc:
            parser.parse_claim(
                node_id=f"synth-{synthetic_origin.value}",
                declared_kind=EpistemicKind.OBSERVATION,
                namespace=OntologyNamespace.PHYSICAL,
                statement="Dado sintético disfarçado de observação",
                origin=synthetic_origin,
                measurement=measurement,
                source_observation_ids=("obs-real-1",),
            )
        assert synth_exc.value.error_code == RealityIRErrorCode.ERR_SYNTHETIC_AS_EMPIRICAL.value

    # 4. Bloqueio de observação no gateway cuja origem é SYNTHETIC mesmo se declarada EMPIRICAL_SENSOR.
    with pytest.raises(EpistemicLaunderingError) as gw_synth_exc:
        parser.parse_claim(
            node_id="launder-via-gateway",
            declared_kind=EpistemicKind.EVIDENCE,
            namespace=OntologyNamespace.PHYSICAL,
            statement="Tentativa de lastrear Evidence em observação sintética do gateway",
            origin=DataOrigin.EMPIRICAL_SENSOR,
            measurement=measurement,
            source_observation_ids=("obs-synth-1",),
        )
    assert gw_synth_exc.value.error_code == RealityIRErrorCode.ERR_SYNTHETIC_AS_EMPIRICAL.value

    # 5. Caminho legítimo: observação empírica calibrada lastreada no gateway é aceita.
    valid_obs = parser.parse_claim(
        node_id="node-obs-valid",
        declared_kind=EpistemicKind.OBSERVATION,
        namespace=OntologyNamespace.PHYSICAL,
        statement="Distância medida por LiDAR calibrado",
        origin=DataOrigin.EMPIRICAL_SENSOR,
        source_observation_ids=("obs-real-1",),
    )
    assert valid_obs.kind is EpistemicKind.OBSERVATION
    assert valid_obs.measurement == measurement


# =============================================================================
# RC-T004 (`RC-I04`): Ontology & Domain Registry — Isolamento de Namespaces
# =============================================================================


def test_rc_t004_ontology_extension_isolation() -> None:
    """RC-T004: extensões RealityIR.* são isoladas e rejeitam colisão ou sobrescrita silenciosa."""
    registry = DefaultOntologyRegistry()
    assert isinstance(registry, OntologyRegistry)

    phys_ext = _sample_extension(
        OntologyNamespace.PHYSICAL,
        ("RealityIR.Physical.Distance", "RealityIR.Physical.Velocity"),
    )
    quantum_ext = _sample_extension(
        OntologyNamespace.QUANTUM,
        ("RealityIR.Quantum.Observable", "RealityIR.Quantum.DecoherenceRate"),
    )
    registry.register_extension(phys_ext)
    registry.register_extension(quantum_ext)

    assert registry.resolve_symbol("RealityIR.Physical.Distance") is OntologyNamespace.PHYSICAL
    assert registry.resolve_symbol("RealityIR.Quantum.Observable") is OntologyNamespace.QUANTUM
    assert registry.list_namespaces() == (
        OntologyNamespace.PHYSICAL,
        OntologyNamespace.QUANTUM,
    )

    # Símbolo fora do prefixo do namespace -> rejeitado na especificação.
    with pytest.raises(OntologyIsolationError) as prefix_exc:
        _sample_extension(
            OntologyNamespace.BIOLOGICAL,
            ("RealityIR.Physical.Distance",),
        )
    assert prefix_exc.value.invariant == "RC-I04"
    assert prefix_exc.value.error_code == RealityIRErrorCode.ERR_ONTOLOGY_SYMBOL_ISOLATION.value

    # Sobrescrita silenciosa de namespace já registrado -> rejeitada.
    with pytest.raises(OntologyIsolationError) as overwrite_exc:
        registry.register_extension(
            _sample_extension(
                OntologyNamespace.PHYSICAL,
                ("RealityIR.Physical.Mass",),
                version="1.1.0",
            )
        )
    assert overwrite_exc.value.invariant == "RC-I04"
    assert overwrite_exc.value.error_code == RealityIRErrorCode.ERR_ONTOLOGY_SILENT_OVERWRITE.value

    # Símbolo não registrado -> rejeitado.
    with pytest.raises(OntologyIsolationError):
        registry.resolve_symbol("RealityIR.Causal.Unregistered")

    # Parser bloqueia uso de símbolo de outro namespace em nó.
    parser = DefaultEpistemicParser(ontology_registry=registry, require_calibrated_empirical=False)
    with pytest.raises(OntologyIsolationError) as cross_exc:
        parser.parse_claim(
            node_id="node-cross-ns",
            declared_kind=EpistemicKind.MODEL,
            namespace=OntologyNamespace.QUANTUM,
            statement="Uso indevido de símbolo Physical em nó Quantum",
            origin=DataOrigin.DERIVED,
            ontology_symbols=("RealityIR.Physical.Distance",),
        )
    assert cross_exc.value.invariant == "RC-I04"


# =============================================================================
# RC-T005 (`RC-I05`): Hypothesis Generator — Auditabilidade & Versionamento
# =============================================================================


def test_rc_t005_competing_hypotheses_auditability() -> None:
    """RC-T005: hipóteses concorrentes exigem assumptions, falsification_criteria e histórico imutável."""
    generator = DefaultHypothesisGenerator()
    assert isinstance(generator, HypothesisGenerator)

    # Sem assumptions -> rejeitada.
    with pytest.raises(HypothesisAuditError) as no_assump:
        generator.generate(
            hypothesis_id="hyp-bad-1",
            namespace=OntologyNamespace.CAUSAL,
            claim="Modelo A explica desvio térmico",
            assumptions=(),
            falsification_criteria=("Se delta_T < 0.5K sob carga nominal, refutar",),
        )
    assert no_assump.value.invariant == "RC-I05"
    assert (
        no_assump.value.error_code == RealityIRErrorCode.ERR_HYPOTHESIS_ASSUMPTIONS_REQUIRED.value
    )

    # Sem falsification_criteria -> rejeitada.
    with pytest.raises(HypothesisAuditError) as no_falsif:
        generator.generate(
            hypothesis_id="hyp-bad-2",
            namespace=OntologyNamespace.CAUSAL,
            claim="Modelo B explica desvio térmico",
            assumptions=("Sensor calibrado em regime estacionário",),
            falsification_criteria=(),
        )
    assert no_falsif.value.invariant == "RC-I05"
    assert (
        no_falsif.value.error_code == RealityIRErrorCode.ERR_HYPOTHESIS_FALSIFICATION_REQUIRED.value
    )

    # Conjunto concorrente exige ao menos 2 hipóteses.
    with pytest.raises(HypothesisAuditError) as single_exc:
        generator.register_competing_set(
            [
                {
                    "hypothesis_id": "hyp-solo",
                    "namespace": OntologyNamespace.CAUSAL,
                    "claim": "Hipótese isolada",
                    "assumptions": ("Premissa 1",),
                    "falsification_criteria": ("Critério 1",),
                }
            ]
        )
    assert single_exc.value.error_code == RealityIRErrorCode.ERR_HYPOTHESIS_COMPETING_REQUIRED.value

    # Registro de duas hipóteses concorrentes com cross-link explícito.
    h1_v1, h2_v1 = generator.register_competing_set(
        [
            {
                "hypothesis_id": "hyp-drift",
                "namespace": OntologyNamespace.PHYSICAL,
                "claim": "Deriva térmica do sensor causa erro de distância",
                "assumptions": ("Temperatura ambiente > 310 K",),
                "falsification_criteria": ("Erro persiste após resfriamento a 293 K",),
                "supporting_observation_ids": ("obs-001",),
            },
            {
                "hypothesis_id": "hyp-obstacle",
                "namespace": OntologyNamespace.PHYSICAL,
                "claim": "Obstáculo real deslocou-se em 0.3 m",
                "assumptions": ("Sensor LiDAR sem deriva",),
                "falsification_criteria": (
                    "Câmera estéreo independente mede 0.0 m de deslocamento",
                ),
                "supporting_observation_ids": ("obs-001",),
            },
        ]
    )
    assert h1_v1.version == 1
    assert h2_v1.version == 1
    assert h1_v1.competing_with_ids == ("hyp-obstacle",)
    assert h2_v1.competing_with_ids == ("hyp-drift",)
    assert h1_v1.digest_sha256 != h2_v1.digest_sha256

    # Revisão monotônica preserva histórico imutável de v1 e cria v2 com novo digest.
    h1_v2 = generator.revise(
        hypothesis_id="hyp-drift",
        claim="Deriva térmica linear de +0.02 m/K explica erro de distância",
        assumptions=("Temperatura ambiente > 310 K", "Coeficiente térmico constante"),
        falsification_criteria=("Inclinação medida fora de [0.015, 0.025] m/K",),
        supporting_observation_ids=("obs-001",),
        competing_with_ids=("hyp-obstacle",),
    )
    assert h1_v2.version == 2
    assert h1_v2.digest_sha256 != h1_v1.digest_sha256

    history = generator.get_history("hyp-drift")
    assert len(history) == 2
    assert history[0] == h1_v1
    assert history[1] == h1_v2


# =============================================================================
# RC-T006 (`RC-I06`): Reality IR AST — JCS RFC 8785 Round-Trip & JSON Estrito
# =============================================================================


def test_rc_t006_jcs_canonical_roundtrip_and_strict_json() -> None:
    """RC-T006: serialização canônica RFC 8785 JCS é idempotente e rejeita JSON não estrito."""
    gateway = DefaultObservationGateway()
    engine = DefaultCalibrationEngine()
    cert = engine.register_certificate(_sample_certificate())
    measurement = engine.calibrate(certificate_id=cert.certificate_id, raw_value=10.0)
    gateway.ingest(
        observation_id="obs-ir-1",
        source_id="lidar-front-01",
        captured_at_utc=UTC_T0,
        raw_payload={"distance_m": 10.0},
        origin=DataOrigin.EMPIRICAL_SENSOR,
        measurement=measurement,
    )

    parser = DefaultEpistemicParser(observation_gateway=gateway, require_calibrated_empirical=True)
    obs_node = parser.parse_claim(
        node_id="n-obs-1",
        declared_kind=EpistemicKind.OBSERVATION,
        namespace=OntologyNamespace.PHYSICAL,
        statement="Distância medida de 10 m",
        origin=DataOrigin.EMPIRICAL_SENSOR,
        source_observation_ids=("obs-ir-1",),
    )
    pred_node = parser.parse_claim(
        node_id="n-pred-1",
        declared_kind=EpistemicKind.PREDICTION,
        namespace=OntologyNamespace.CAUSAL,
        statement="Tempo estimado de chegada em 2 s",
        origin=DataOrigin.DERIVED,
        dimension=DIM_TIME,
        parent_node_ids=("n-obs-1",),
    )

    gen = DefaultHypothesisGenerator()
    h1, h2 = gen.register_competing_set(
        [
            {
                "hypothesis_id": "h-const-v",
                "namespace": OntologyNamespace.PHYSICAL,
                "claim": "Velocidade constante de 5 m/s",
                "assumptions": ("Aceleração nula",),
                "falsification_criteria": ("Acelerômetro registra |a| > 0.1 m/s^2",),
                "supporting_observation_ids": ("obs-ir-1",),
            },
            {
                "hypothesis_id": "h-decel",
                "namespace": OntologyNamespace.PHYSICAL,
                "claim": "Desaceleração uniforme",
                "assumptions": ("Frenagem ativa",),
                "falsification_criteria": ("Velocidade constante em 3 quadros seguidos",),
                "supporting_observation_ids": ("obs-ir-1",),
            },
        ]
    )

    doc = RealityIRDocument(
        document_id="doc-rc-001",
        namespaces=(OntologyNamespace.PHYSICAL, OntologyNamespace.CAUSAL),
        nodes=(obs_node, pred_node),
        edges=(
            CausalEdge(
                edge_id="e-1",
                source_node_id="n-obs-1",
                target_node_id="n-pred-1",
                relation=CausalRelationKind.SUPPORTS,
                intervention_controlled=False,
            ),
        ),
        hypotheses=(h1, h2),
    )

    raw_jcs_1 = serialize_reality_ir_jcs(doc)
    digest_1 = compute_reality_ir_digest(doc)

    # Round-trip estrito preserva igualdade estrutural, bytes JCS e digest SHA-256.
    restored = deserialize_reality_ir_strict(raw_jcs_1)
    assert restored == doc
    assert serialize_reality_ir_jcs(restored) == raw_jcs_1
    assert compute_reality_ir_digest(restored) == digest_1

    # Rejeita chaves duplicadas no JSON estrito.
    dup_json = '{"schema_version":"1.0.0","schema_version":"1.0.0","document_id":"d"}'
    with pytest.raises(RealityIRSerializationError) as dup_exc:
        deserialize_reality_ir_strict(dup_json)
    assert dup_exc.value.invariant == "RC-I06"

    # Rejeita constante NaN no JSON estrito.
    nan_json = raw_jcs_1.decode("utf-8").replace('"value":10', '"value":NaN')
    with pytest.raises(RealityIRSerializationError) as nan_exc:
        deserialize_reality_ir_strict(nan_json)
    assert nan_exc.value.invariant == "RC-I06"

    # Rejeita campo desconhecido (schema fechado).
    extra_field_json = raw_jcs_1.decode("utf-8")[:-1] + ',"unexpected_key":1}'
    with pytest.raises(RealityIRSerializationError) as extra_exc:
        deserialize_reality_ir_strict(extra_field_json)
    assert extra_exc.value.error_code == RealityIRErrorCode.ERR_REALITY_IR_SCHEMA_VIOLATION.value


# =============================================================================
# Testes Adicionais de Dimensões SI e Integridade Causal
# =============================================================================


def test_dimension_vector_exact_integer_algebra_and_fail_closed() -> None:
    """DimensionVector impõe expoentes inteiros exatos e álgebra SI consistente."""
    assert (DIM_LENGTH / DIM_TIME) == DIM_VELOCITY
    assert (DIM_VELOCITY * DIM_TIME) == DIM_LENGTH
    assert (DIM_LENGTH**2) == DimensionVector(length=2)
    assert (DIM_LENGTH / DIM_LENGTH).is_dimensionless is True

    assert_compatible_dimensions(DIM_LENGTH / DIM_TIME, DIM_VELOCITY, context="velocidade")

    with pytest.raises(DimensionalMismatchError):
        assert_compatible_dimensions(DIM_LENGTH, DIM_TIME, context="soma_invalida")

    # Booleano e float são rejeitados como expoente inteiro exato.
    with pytest.raises(DimensionalMismatchError):
        DimensionVector(length=True)  # type: ignore[arg-type]
    with pytest.raises(DimensionalMismatchError):
        DimensionVector(time=1.5)  # type: ignore[arg-type]


def test_causal_edge_rejects_self_loop_and_dangling_node_references() -> None:
    """AST causal rejeita auto-laços e arestas apontando para nós inexistentes."""
    with pytest.raises(RealityIRError) as loop_exc:
        CausalEdge(
            edge_id="e-loop",
            source_node_id="n-1",
            target_node_id="n-1",
            relation=CausalRelationKind.CAUSES,
        )
    assert loop_exc.value.error_code == RealityIRErrorCode.ERR_REALITY_IR_CAUSAL_INTEGRITY.value

    parser = DefaultEpistemicParser(require_calibrated_empirical=False)
    node = parser.parse_claim(
        node_id="n-1",
        declared_kind=EpistemicKind.MODEL,
        namespace=OntologyNamespace.MATHEMATICAL,
        statement="Equação diferencial linear",
        origin=DataOrigin.DERIVED,
    )
    with pytest.raises(RealityIRError) as dangling_exc:
        RealityIRDocument(
            document_id="doc-dangling",
            namespaces=(OntologyNamespace.MATHEMATICAL,),
            nodes=(node,),
            edges=(
                CausalEdge(
                    edge_id="e-bad",
                    source_node_id="n-1",
                    target_node_id="n-missing",
                    relation=CausalRelationKind.INFLUENCES,
                ),
            ),
        )
    assert dangling_exc.value.error_code == RealityIRErrorCode.ERR_REALITY_IR_CAUSAL_INTEGRITY.value
