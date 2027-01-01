"""Testes de consumidor e integração para Reality IR v0 (`arkhe.reality-ir`) e `RIR-C14N-2`.

Exercita serialização, validação semântica fail-closed, canonicalização determinística
`RIR-C14N-2` e exportação dos contratos JSON Schema draft 2020-12 e `proto3`
(`package arkhe.reality_ir.v0`). Remover `rir_v0_c14n2.py` faz todos os testes
falharem imediatamente.
"""

from __future__ import annotations

import ast
import hashlib
import json
import math
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest
from reality_compiler.rir_v0_c14n2 import (
    REALITY_IR_COLLECTION_NAMES,
    REALITY_IR_FORMAT,
    REALITY_IR_FORMAT_VERSION,
    REALITY_IR_JSON_SCHEMA_DRAFT,
    REALITY_IR_PROTO_PACKAGE,
    REALITY_IR_REQUIRED_TOP_LEVEL_FIELDS,
    REALITY_IR_SCHEMA_ID,
    RIR_C14N_2_DOMAIN_SEPARATOR,
    RIR_C14N_2_PROFILE,
    CollectionPresence,
    CollectionPresenceMap,
    Digest,
    DimensionVector,
    DocumentHeader,
    EvidenceTruth,
    ExtensionMap,
    InterventionStatus,
    JsonValue,
    NumericKind,
    NumericValue,
    ProvenanceRecord,
    Quantity,
    RealityIrCanonicalizer,
    RealityIrContractExporter,
    RealityIRDocument,
    RealityIrEpistemicState,
    RealityIrSchemaError,
    RealityIrSemanticError,
    RealityIrV0ContractExporter,
    RealityIrV0Validator,
    RealityIrValidator,
    RirC14n2Canonicalizer,
    SemanticContract,
    UncertaintyKind,
    UncertaintyModel,
    UncertaintyProfile,
    UncertaintySpec,
    ValidationState,
    canonicalize_rir_c14n_2,
    compute_rir_c14n_2_digest,
    document_from_dict,
    document_to_dict,
    export_json_schema,
    export_proto3,
    validate_reality_ir_v0,
)


def _sample_digest(seed: str = "input-1") -> Digest:
    digest_hex = hashlib.sha256(seed.encode("utf-8")).hexdigest()
    return Digest(
        algorithm="sha256",
        hex=digest_hex,
        domain_separator="arkhe.reality-ir.v0:source",
    )


def _build_valid_document() -> RealityIRDocument:
    return RealityIRDocument(
        header=DocumentHeader(
            document_id="rir-doc-001",
            title="Experimento térmico controlado",
            created_at="2026-12-29T12:00:00Z",
            epistemic_state=RealityIrEpistemicState.SUPPORTED_WITHIN_SCOPE,
            validation_state=ValidationState.VALID,
            source_digest=_sample_digest("source-doc"),
        ),
        semantic_contract=SemanticContract(
            domain="thermodynamics",
            scope="bench-v0",
        ),
        provenance=ProvenanceRecord(
            producer="reality-compiler/v0",
            input_digests=(_sample_digest("in-b"), _sample_digest("in-a")),
        ),
        uncertainty_model=UncertaintyModel(
            profile=UncertaintyProfile.MIXED,
            specs=(
                UncertaintySpec(
                    spec_id="unc-temp-01",
                    kind=UncertaintyKind.MEASUREMENT,
                    description="Termopar calibrado ±0.05 K",
                    parameters=ExtensionMap.from_mapping({"sigma_k": 0.05, "unit": "K"}),
                ),
            ),
        ),
        extensions=ExtensionMap.from_mapping(
            {
                "lab": {"region": "br-sp", "run": 42, "flags": [True, None, "ok"]},
                "trace_id": "trace-001",
            }
        ),
        collection_presence=CollectionPresenceMap(
            entities=CollectionPresence.PRESENT,
            state_variables=CollectionPresence.PRESENT,
            observations=CollectionPresence.EMPTY,
            interventions=CollectionPresence.PRESENT,
            evidence=CollectionPresence.PRESENT,
        ),
        entities=({"id": "ent-reactor", "label": "Reator A"},),
        state_variables=(
            {
                "id": "var-temp",
                "quantity": Quantity(
                    value=NumericValue(kind=NumericKind.DECIMAL_EXACT, decimal_exact="298.1500"),
                    dimensions=DimensionVector(thermodynamic_temperature=1),
                    unit="K",
                    uncertainty_ref="unc-temp-01",
                ).to_dict(),
            },
            {
                "id": "var-ratio",
                "quantity": Quantity(
                    value=NumericValue(kind=NumericKind.RATIONAL, numerator=2, denominator=4),
                    dimensions=DimensionVector(),
                    unit="1",
                ).to_dict(),
            },
            {
                "id": "var-count",
                "quantity": Quantity(
                    value=NumericValue(
                        kind=NumericKind.INTEGER,
                        integer_exact=9007199254740993123456789,
                    ),
                    dimensions=DimensionVector(),
                    unit="1",
                ).to_dict(),
            },
        ),
        observations=(),
        interventions=(
            {
                "id": "int-01",
                "status": InterventionStatus.COMPLETED.value,
                "authorization_ref": "auth-token-2026-001",
            },
        ),
        evidence=(
            {
                "id": "ev-01",
                "evidence_truth": EvidenceTruth.TRUE_ONLY.value,
                "epistemic_state": RealityIrEpistemicState.SUPPORTED_WITHIN_SCOPE.value,
                "validation_state": ValidationState.VALID.value,
            },
            {
                "id": "ev-02",
                "evidence_truth": EvidenceTruth.BOTH.value,
                "epistemic_state": RealityIrEpistemicState.CONTRADICTED.value,
                "validation_state": ValidationState.INCONCLUSIVE.value,
            },
        ),
    )


def test_contract_constants_and_protocols() -> None:
    assert REALITY_IR_FORMAT == "arkhe.reality-ir"
    assert REALITY_IR_FORMAT_VERSION == "0"
    assert RIR_C14N_2_PROFILE == "RIR-C14N-2"
    assert RIR_C14N_2_DOMAIN_SEPARATOR == "arkhe.reality-ir.v0:RIR-C14N-2"
    assert (
        REALITY_IR_SCHEMA_ID == "https://arkhe.example/schemas/reality-ir/v0/reality_ir.schema.json"
    )
    assert REALITY_IR_PROTO_PACKAGE == "arkhe.reality_ir.v0"
    assert len(REALITY_IR_COLLECTION_NAMES) == 15
    assert isinstance(RirC14n2Canonicalizer(), RealityIrCanonicalizer)
    assert isinstance(RealityIrV0Validator(), RealityIrValidator)
    assert isinstance(RealityIrV0ContractExporter(), RealityIrContractExporter)


def test_ast_guard_forbids_epistemic_state_class_in_python_module() -> None:
    module_path = Path(__file__).resolve().parents[1] / "rir_v0_c14n2.py"
    tree = ast.parse(module_path.read_text(encoding="utf-8"))
    declared_classes = {node.name for node in ast.walk(tree) if isinstance(node, ast.ClassDef)}
    assert "EpistemicState" not in declared_classes
    assert "RealityIrEpistemicState" in declared_classes


def test_all_seven_canonical_enums_match_normative_spec() -> None:
    assert [e.value for e in RealityIrEpistemicState] == [
        "UNASSESSED",
        "PROPOSED",
        "SUPPORTED_WITHIN_SCOPE",
        "CONTRADICTED",
        "INCONCLUSIVE",
        "RESTRICTED",
        "RETIRED",
    ]
    assert [e.value for e in ValidationState] == [
        "NOT_VALIDATED",
        "VALID",
        "INVALID",
        "INCONCLUSIVE",
    ]
    assert [e.value for e in EvidenceTruth] == [
        "TRUE_ONLY",
        "FALSE_ONLY",
        "BOTH",
        "NEITHER",
    ]
    assert [e.value for e in NumericKind] == [
        "INTEGER",
        "RATIONAL",
        "DECIMAL_EXACT",
        "FLOAT64",
    ]
    assert [e.value for e in UncertaintyProfile] == [
        "EXACT",
        "INTERVAL",
        "PROBABILISTIC",
        "MEASUREMENT",
        "EPISTEMIC",
        "STRUCTURAL",
        "MIXED",
    ]
    assert [e.value for e in UncertaintyKind] == [
        "EXACT",
        "INTERVAL",
        "PROBABILISTIC",
        "MEASUREMENT",
        "EPISTEMIC",
        "STRUCTURAL",
    ]
    assert [e.value for e in InterventionStatus] == [
        "PROPOSED",
        "AUTHORIZED",
        "EXECUTING",
        "COMPLETED",
        "FAILED",
        "CANCELLED",
        "UNCONFIRMED",
    ]
    assert [e.value for e in CollectionPresence] == ["ABSENT", "EMPTY", "PRESENT"]


def test_export_json_schema_draft_2020_12() -> None:
    schema = export_json_schema()
    assert schema["$schema"] == REALITY_IR_JSON_SCHEMA_DRAFT
    assert schema["$id"] == REALITY_IR_SCHEMA_ID
    assert schema["additionalProperties"] is False
    assert tuple(schema["required"]) == REALITY_IR_REQUIRED_TOP_LEVEL_FIELDS

    defs = schema["$defs"]
    for def_name in (
        "EpistemicState",
        "ValidationState",
        "EvidenceTruth",
        "NumericKind",
        "UncertaintyProfile",
        "UncertaintyKind",
        "InterventionStatus",
        "CollectionPresence",
        "CollectionPresenceMap",
        "Quantity",
        "NumericValue",
        "DimensionVector",
        "Digest",
        "ExtensionMap",
        "JsonValue",
    ):
        assert def_name in defs

    assert defs["EpistemicState"]["enum"] == [e.value for e in RealityIrEpistemicState]
    assert set(defs["CollectionPresenceMap"]["required"]) == set(REALITY_IR_COLLECTION_NAMES)


def test_export_proto3_contains_package_enums_and_messages() -> None:
    proto = export_proto3()
    assert 'syntax = "proto3";' in proto
    assert "package arkhe.reality_ir.v0;" in proto
    for symbol in (
        "enum EpistemicState",
        "enum ValidationState",
        "enum EvidenceTruth",
        "enum NumericKind",
        "enum UncertaintyProfile",
        "enum UncertaintyKind",
        "enum InterventionStatus",
        "enum CollectionPresence",
        "message RealityIRDocument",
        "message Quantity",
        "message NumericValue",
        "message DimensionVector",
        "message Digest",
        "message ExtensionMap",
        "message JsonValue",
    ):
        assert symbol in proto
    for col_name in REALITY_IR_COLLECTION_NAMES:
        assert f" {col_name} =" in proto


def test_serialization_round_trip_and_validation_success() -> None:
    doc = _build_valid_document()
    payload = document_to_dict(doc)
    rehydrated = document_from_dict(payload)
    assert document_to_dict(rehydrated) == payload

    report = validate_reality_ir_v0(payload)
    assert report.valid is True
    assert report.format == REALITY_IR_FORMAT
    assert report.format_version == REALITY_IR_FORMAT_VERSION
    assert report.canonicalization_profile == RIR_C14N_2_PROFILE
    assert report.checked_collections == REALITY_IR_COLLECTION_NAMES
    assert report.digest.domain_separator == RIR_C14N_2_DOMAIN_SEPARATOR
    assert report.digest.algorithm == "sha256"
    assert len(report.digest.hex) == 64


def test_canonicalization_rir_c14n_2_deterministic_across_key_and_insertion_order() -> None:
    doc = _build_valid_document()
    payload_a = document_to_dict(doc)

    # Reordena chaves de topo, subobjetos e ordem de inserção nas coleções e extensões
    payload_b: dict[str, Any] = {
        "evidence": list(reversed(payload_a["evidence"])),
        "state_variables": list(reversed(payload_a["state_variables"])),
        "interventions": list(payload_a["interventions"]),
        "observations": [],
        "entities": list(payload_a["entities"]),
        "collection_presence": dict(reversed(list(payload_a["collection_presence"].items()))),
        "extensions": {
            "trace_id": "trace-001",
            "lab": {"flags": [True, None, "ok"], "run": 42, "region": "br-sp"},
        },
        "uncertainty_model": payload_a["uncertainty_model"],
        "provenance": {
            "input_digests": list(reversed(payload_a["provenance"]["input_digests"])),
            "traceability_matrix_version": payload_a["provenance"]["traceability_matrix_version"],
            "producer": payload_a["provenance"]["producer"],
        },
        "semantic_contract": dict(reversed(list(payload_a["semantic_contract"].items()))),
        "header": dict(reversed(list(payload_a["header"].items()))),
        "canonicalization_profile": RIR_C14N_2_PROFILE,
        "format_version": REALITY_IR_FORMAT_VERSION,
        "format": REALITY_IR_FORMAT,
    }

    res_a = canonicalize_rir_c14n_2(payload_a)
    res_b = canonicalize_rir_c14n_2(payload_b)

    assert res_a.canonical_bytes == res_b.canonical_bytes
    assert res_a.digest == res_b.digest
    assert res_a.digest == compute_rir_c14n_2_digest(res_a.canonical_bytes)

    # Preservação exata de INTEGER > 2^53, RATIONAL reduzido (2/4 -> 1/2) e DECIMAL_EXACT (298.1500 -> 298.15)
    parsed = json.loads(res_a.canonical_bytes.decode("utf-8"))
    by_id = {item["id"]: item for item in parsed["state_variables"]}
    assert by_id["var-count"]["quantity"]["value"] == {
        "kind": "INTEGER",
        "integer_exact": 9007199254740993123456789,
    }
    assert by_id["var-ratio"]["quantity"]["value"] == {
        "kind": "RATIONAL",
        "numerator": 1,
        "denominator": 2,
    }
    assert by_id["var-temp"]["quantity"]["value"] == {
        "kind": "DECIMAL_EXACT",
        "decimal_exact": "298.15",
    }


def test_rejects_unknown_additional_properties_fail_closed() -> None:
    payload = document_to_dict(_build_valid_document())
    payload["unexpected_field"] = "forbidden"
    with pytest.raises(RealityIrSchemaError, match="additionalProperties=false"):
        validate_reality_ir_v0(payload)

    payload_header = document_to_dict(_build_valid_document())
    payload_header["header"]["extra_header_key"] = 123
    with pytest.raises(RealityIrSchemaError, match="header"):
        validate_reality_ir_v0(payload_header)


def test_rejects_collection_presence_inconsistencies() -> None:
    # PRESENT com lista vazia -> rejeitado
    payload_present_empty = document_to_dict(_build_valid_document())
    payload_present_empty["entities"] = []
    with pytest.raises(RealityIrSemanticError, match="PRESENT"):
        validate_reality_ir_v0(payload_present_empty)

    # ABSENT com itens -> rejeitado
    payload_absent_with_items = document_to_dict(_build_valid_document())
    payload_absent_with_items["hypotheses"] = [{"id": "hyp-1"}]
    with pytest.raises(RealityIrSemanticError, match="ABSENT"):
        validate_reality_ir_v0(payload_absent_with_items)

    # EMPTY com itens -> rejeitado
    payload_empty_with_items = document_to_dict(_build_valid_document())
    payload_empty_with_items["observations"] = [{"id": "obs-1"}]
    with pytest.raises(RealityIrSemanticError, match="EMPTY"):
        validate_reality_ir_v0(payload_empty_with_items)


def test_rejects_belnap_contradiction_with_supported_within_scope() -> None:
    payload = document_to_dict(_build_valid_document())
    payload["evidence"] = [
        {
            "id": "ev-conflict",
            "evidence_truth": EvidenceTruth.BOTH.value,
            "epistemic_state": RealityIrEpistemicState.SUPPORTED_WITHIN_SCOPE.value,
        }
    ]
    with pytest.raises(RealityIrSemanticError, match="Belnap"):
        validate_reality_ir_v0(payload)

    # INCONCLUSIVE e CONTRADICTED são permitidos com EvidenceTruth.BOTH
    payload["evidence"][0]["epistemic_state"] = RealityIrEpistemicState.INCONCLUSIVE.value
    assert validate_reality_ir_v0(payload).valid is True


@pytest.mark.parametrize("status", [InterventionStatus.EXECUTING, InterventionStatus.COMPLETED])
def test_rejects_executing_or_completed_intervention_without_authorization(
    status: InterventionStatus,
) -> None:
    payload = document_to_dict(_build_valid_document())
    payload["interventions"] = [{"id": "int-unauth", "status": status.value}]
    with pytest.raises(RealityIrSemanticError, match="authorization_ref"):
        validate_reality_ir_v0(payload)


@pytest.mark.parametrize("bad_float", [math.nan, math.inf, -math.inf])
def test_rejects_non_finite_float64_and_zero_denominator_rational(bad_float: float) -> None:
    payload_float = document_to_dict(_build_valid_document())
    payload_float["state_variables"] = [
        {
            "id": "var-bad-float",
            "quantity": {
                "value": {"kind": NumericKind.FLOAT64.value, "float64": bad_float},
                "dimensions": DimensionVector().to_dict(),
                "unit": "1",
            },
        }
    ]
    with pytest.raises(RealityIrSemanticError, match="FLOAT64"):
        validate_reality_ir_v0(payload_float)

    payload_rat = document_to_dict(_build_valid_document())
    payload_rat["state_variables"] = [
        {
            "id": "var-zero-den",
            "quantity": {
                "value": {
                    "kind": NumericKind.RATIONAL.value,
                    "numerator": 5,
                    "denominator": 0,
                },
                "dimensions": DimensionVector().to_dict(),
                "unit": "1",
            },
        }
    ]
    with pytest.raises(RealityIrSemanticError, match="denominador zero"):
        validate_reality_ir_v0(payload_rat)


def test_digest_and_json_value_fail_closed_checks() -> None:
    with pytest.raises(RealityIrSemanticError, match="domain_separator"):
        Digest(
            algorithm="sha256",
            hex="a" * 64,
            domain_separator="   ",
        ).validate()

    with pytest.raises(RealityIrSchemaError, match="hexadecimal"):
        Digest(
            algorithm="sha256",
            hex="A" * 64,
            domain_separator=RIR_C14N_2_DOMAIN_SEPARATOR,
        ).validate()

    with pytest.raises(RealityIrSemanticError, match="NaN/Inf"):
        JsonValue.from_python({"bad": math.nan})


def test_browser_bridge_payload_matches_rir_v0_c14n2_digest() -> None:
    """Teste consumidor cross-runtime: Node.js (AB-M17) == Python stdlib (RIR-C14N-2) + /reality-compiler/v1."""
    from reality_compiler.service_cli import API_PREFIX, ApiRequest, RealityCompilerService

    repo_root = Path(__file__).resolve().parents[3]
    fixture_path = (
        Path(__file__).resolve().parents[1]
        / "fixtures"
        / "browser_bridge_rir_v0_c14n2.fixture.json"
    )
    bridge_path = repo_root / "browser" / "arkhe-agi-browser" / "cognitive_research_bridge.mjs"
    assert fixture_path.is_file(), f"Fixture compartilhada ausente: {fixture_path}"
    assert bridge_path.is_file(), f"Ponte cognitiva ausente: {bridge_path}"

    fixture = json.loads(fixture_path.read_text(encoding="utf-8"))
    contract = fixture["contract"]

    node_script = (
        "import fs from 'node:fs';"
        "import { pathToFileURL } from 'node:url';"
        "const [bridgeFile, fixtureFile] = process.argv.slice(1);"
        "const mod = await import(pathToFileURL(bridgeFile).href);"
        "const fixture = JSON.parse(fs.readFileSync(fixtureFile, 'utf8'));"
        "const bridge = new mod.RealityCompilerBridge();"
        "const observation = bridge.compileCapturedPageToObservation(fixture.captured_page);"
        "const candidate_claim = bridge.compileCandidateClaim(observation, fixture.candidate_claim);"
        "const typed_artifact = bridge.compileTypedArtifact("
        "  fixture.typed_artifact.node_type,"
        "  fixture.typed_artifact.payload"
        ");"
        "process.stdout.write(JSON.stringify({ observation, candidate_claim, typed_artifact }));"
    )
    proc = subprocess.run(
        ["node", "--input-type=module", "-e", node_script, str(bridge_path), str(fixture_path)],
        check=True,
        capture_output=True,
        text=True,
    )
    emitted = json.loads(proc.stdout)

    for artifact_key in ("observation", "candidate_claim", "typed_artifact"):
        artifact = emitted[artifact_key]
        assert artifact["schema_version"] == contract["schema_version"]
        assert artifact["schema_version"] != "RC-M01..M12/v0.1"
        assert artifact["canonicalization_profile"] == RIR_C14N_2_PROFILE
        assert artifact["can_authorize_browser_action"] is False

        rir_doc = artifact["reality_ir_document"]
        assert rir_doc["format"] == REALITY_IR_FORMAT
        assert rir_doc["format_version"] == REALITY_IR_FORMAT_VERSION
        assert rir_doc["canonicalization_profile"] == RIR_C14N_2_PROFILE

        report = validate_reality_ir_v0(rir_doc)
        assert report.valid is True
        c14n = canonicalize_rir_c14n_2(rir_doc)

        assert artifact["artifact_sha256"] == c14n.digest.hex
        assert artifact["rir_c14n_2_digest"] == {
            "algorithm": "sha256",
            "hex": c14n.digest.hex,
            "domain_separator": RIR_C14N_2_DOMAIN_SEPARATOR,
        }
        assert rir_doc["provenance"]["canonical_digest"] == artifact["rir_c14n_2_digest"]
        assert report.digest == c14n.digest

    # Valida ingestão da observação emitida pela ponte na superfície /reality-compiler/v1
    obs = emitted["observation"]
    service = RealityCompilerService()
    response = service.handle(
        ApiRequest(
            method="POST",
            path=f"{API_PREFIX}/observations",
            body={
                "observation_id": obs["observation_id"],
                "source_id": obs["provenance"]["source_url"],
                "epistemic_category": "OBSERVATION",
                "is_synthetic": False,
                "observed_at_utc": obs["provenance"]["captured_at"],
                "payload": obs["reality_ir_document"],
                "metadata": {
                    "schema_version": obs["schema_version"],
                    "canonicalization_profile": obs["canonicalization_profile"],
                    "artifact_sha256": obs["artifact_sha256"],
                },
            },
        )
    )
    assert response.status_code == 201, response.body
    assert response.body["observation_id"] == obs["observation_id"]
    assert response.body["epistemic_category"] == "OBSERVATION"
    assert response.body["is_synthetic"] is False
    assert len(response.body["raw_digest_sha256"]) == 64


def test_ab_m17_to_reality_ir_v0_envelope_validates_with_rir_c14n_2() -> None:
    """Valida envelopes emitidos por `cognitive_research_bridge.mjs::toRealityIrV0Envelope()`."""
    node_bin = shutil.which("node")
    if node_bin is None:
        pytest.skip("node runtime indisponível neste ambiente")
        return

    repo_root = Path(__file__).resolve().parents[3]
    bridge_path = repo_root / "browser" / "arkhe-agi-browser" / "cognitive_research_bridge.mjs"
    script = f"""
import {{ RealityCompilerBridge, KnowledgeNodeType }} from {json.dumps(bridge_path.as_uri())};
const bridge = new RealityCompilerBridge();
const obs = bridge.compileCapturedPageToObservation({{
  source_url: "https://example.org/benchmark",
  captured_at: "2026-12-29T12:10:00Z",
  tab_identity: {{ tab_id: "tab-17", origin: "https://example.org" }},
  content: "latencia_p99_ms=42",
  title: "Benchmark Público",
}});
const claim = bridge.compileCandidateClaim(obs, {{
  statement: "A latência p99 observada na captura foi de 42ms.",
}});
const evalRec = bridge.compileTypedArtifact(KnowledgeNodeType.EVALUATION_RECORD, {{
  summary: "Registro inicial sem validação independente",
}});
console.log(JSON.stringify({{
  obs_schema: obs.schema_version,
  claim_schema: claim.schema_version,
  envelopes: [
    bridge.toRealityIrV0Envelope(obs),
    bridge.toRealityIrV0Envelope(claim, {{ createdAt: "2026-12-29T12:15:00Z" }}),
    bridge.toRealityIrV0Envelope(evalRec, {{ createdAt: "2026-12-29T12:20:00Z" }}),
  ],
}}));
"""
    proc = subprocess.run(
        [node_bin, "--input-type=module", "-e", script],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    emitted = json.loads(proc.stdout)
    assert emitted["obs_schema"] == REALITY_IR_PROTO_PACKAGE
    assert emitted["claim_schema"] == REALITY_IR_PROTO_PACKAGE

    for envelope in emitted["envelopes"]:
        report = validate_reality_ir_v0(envelope)
        assert report.valid is True
        assert report.format == REALITY_IR_FORMAT
        assert report.format_version == REALITY_IR_FORMAT_VERSION
        assert report.canonicalization_profile == RIR_C14N_2_PROFILE
        c14n = canonicalize_rir_c14n_2(envelope)
        assert c14n.digest == report.digest


def test_digest_rejects_trailing_newline_63_hex() -> None:
    """Digest deve rejeitar fail-closed 63 hex + '\\n' (len=64) e 64 hex + '\\n'."""
    with pytest.raises(RealityIrSchemaError, match="hexadecimal"):
        Digest.from_mapping(
            {
                "algorithm": "sha256",
                "hex": ("a" * 63) + "\n",
                "domain_separator": "arkhe.rir.v0.test",
            }
        )

    with pytest.raises(RealityIrSchemaError, match="hexadecimal"):
        Digest(
            algorithm="sha256",
            hex=("a" * 63) + "\n",
            domain_separator="arkhe.rir.v0.test",
        ).validate()

    with pytest.raises(RealityIrSchemaError, match="hexadecimal"):
        Digest.from_mapping(
            {
                "algorithm": "sha256",
                "hex": ("a" * 64) + "\n",
                "domain_separator": "arkhe.rir.v0.test",
            }
        )

    # Caso positivo: 64 caracteres hex lowercase válidos sem quebra de linha
    valid_digest = Digest.from_mapping(
        {
            "algorithm": "sha256",
            "hex": "a" * 64,
            "domain_separator": "arkhe.rir.v0.test",
        }
    )
    assert valid_digest.hex == "a" * 64
