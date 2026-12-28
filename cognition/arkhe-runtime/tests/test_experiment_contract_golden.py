"""Testes consumidores de vetor dourado canônico JCS (RFC 8785 + SHA-256) para pré-registro."""

from __future__ import annotations

import json
import unicodedata
from pathlib import Path
from typing import Any

import pytest
from arkhe_runtime import experiment_contract as ec
from arkhe_runtime.eval_receipt import EvaluatorKeyRegistry
from arkhe_runtime.experiment_contract import (
    DEFAULT_F2_PREREG_METRICS,
    DEFAULT_F2_PREREG_THRESHOLDS,
    ExperimentContractError,
    PosthocMetricRedefinitionError,
    sign_cognitive_prereg_contract,
    verify_cognitive_prereg_contract,
)

GOLDEN_VECTOR_PATH = (
    Path(__file__).resolve().parents[3] / "tests" / "vectors" / "prereg_jcs_v1.json"
)


def _load_golden_vectors() -> dict[str, Any]:
    assert GOLDEN_VECTOR_PATH.is_file(), f"Vetor dourado ausente: {GOLDEN_VECTOR_PATH}"
    return json.loads(GOLDEN_VECTOR_PATH.read_text(encoding="utf-8"))


def test_prereg_jcs_digest_matches_golden_vector() -> None:
    """Valida serialização JCS (RFC 8785) e digests SHA-256 de pré-registro contra vetor dourado cross-language."""
    doc = _load_golden_vectors()
    assert doc["schema_version"] == ec.PREREG_JCS_GOLDEN_VECTOR_SCHEMA_VERSION
    assert doc["standard"] == "RFC 8785 (JCS) + SHA-256"

    # 1. Vetor cross-language Python/Rust (inteiros seguros, UTF-8 literal pt-BR e ordenação UTF-16)
    cross = doc["prereg_integer_utf16_cross_language"]
    cross_bytes = ec.jcs_canonical_bytes(cross["payload"])
    assert cross_bytes == cross["canonical_jcs_utf8"].encode("utf-8")
    assert ec.sha256_jcs_canonical(cross["payload"]) == cross["sha256_hex"]
    assert (
        ec.verify_prereg_jcs_digest(
            cross["payload"],
            cross["sha256_hex"],
            field_name="prereg_integer_utf16_cross_language",
        )
        == cross["sha256_hex"]
    )

    cross_prereg = sign_cognitive_prereg_contract(
        contract_id="prereg-cross-lang-v1",
        experiment_id="exp-cross-lang-v1",
        metric_names=cross["payload"]["metric_names"],
        thresholds=cross["payload"]["thresholds"],
        registered_at=1_760_000_010,
        signer_private_key_hex=doc["cognitive_prereg_f2_default"]["signer_private_key_hex"],
    )
    assert cross_prereg.metrics_thresholds_digest == cross["sha256_hex"]
    assert cross_prereg.compute_metrics_thresholds_digest() == cross["sha256_hex"]

    # 2. Vetor completo CognitivePreregContract F2 (métricas, limiares, assinatura Ed25519 e digest canônico)
    f2 = doc["cognitive_prereg_f2_default"]
    assert tuple(f2["metric_names"]) == DEFAULT_F2_PREREG_METRICS
    assert f2["thresholds"] == dict(DEFAULT_F2_PREREG_THRESHOLDS)

    prereg = sign_cognitive_prereg_contract(
        contract_id=f2["contract_id"],
        experiment_id=f2["experiment_id"],
        metric_names=f2["metric_names"],
        thresholds=f2["thresholds"],
        registered_at=f2["registered_at"],
        signer_private_key_hex=f2["signer_private_key_hex"],
    )
    registry = EvaluatorKeyRegistry(trusted_pubkeys=[f2["signer_pubkey_hex"]])
    verified = verify_cognitive_prereg_contract(
        prereg,
        key_registry=registry,
        expected_experiment_id=f2["experiment_id"],
    )

    assert ec.jcs_canonical_bytes(verified.canonical_metrics_thresholds_payload()) == f2[
        "metrics_thresholds_jcs_utf8"
    ].encode("utf-8")
    assert verified.metrics_thresholds_digest == f2["metrics_thresholds_digest"]
    assert ec.jcs_canonical_bytes(verified.signing_payload()) == f2[
        "signing_payload_jcs_utf8"
    ].encode("utf-8")
    assert verified.signer_pubkey_hex == f2["signer_pubkey_hex"]
    assert verified.signature_hex == f2["signature_hex"]
    assert verified.canonical_digest() == f2["canonical_digest"]

    # 3. Casos de borda RFC 8785 (-0.0 -> 0, 1.0 -> 1, 1e-7, 1e+21, escapes C0, UTF-8 e UTF-16)
    edge = doc["jcs_edge_cases"]
    edge_payload = dict(edge["payload"])
    edge_payload["zero_neg"] = -0.0
    edge_payload["whole_float"] = 1.0
    assert ec.jcs_canonical_bytes(edge_payload) == edge["canonical_jcs_utf8"].encode("utf-8")
    assert ec.sha256_jcs_canonical(edge_payload) == edge["sha256_hex"]


def test_prereg_jcs_rejects_tampered_digest_and_invalid_values_fail_closed() -> None:
    """Rejeita fail-closed digest divergente, números não finitos, inteiros inseguros e chaves não string."""
    doc = _load_golden_vectors()
    cross = doc["prereg_integer_utf16_cross_language"]

    tampered_digest = ("0" if cross["sha256_hex"][0] != "0" else "1") + cross["sha256_hex"][1:]
    with pytest.raises(PosthocMetricRedefinitionError) as exc_mismatch:
        ec.verify_prereg_jcs_digest(cross["payload"], tampered_digest)
    assert exc_mismatch.value.reason == "prereg_jcs_digest_mismatch"

    for non_finite in (float("nan"), float("inf"), float("-inf")):
        with pytest.raises(ExperimentContractError) as exc_nf:
            ec.jcs_canonical_bytes({"threshold": non_finite})
        assert exc_nf.value.reason == "invalid_jcs_non_finite_number"

    for unsafe_int in (ec.JCS_MAX_SAFE_INT + 1, -(ec.JCS_MAX_SAFE_INT + 1)):
        with pytest.raises(ExperimentContractError) as exc_int:
            ec.jcs_canonical_bytes({"registered_at": unsafe_int})
        assert exc_int.value.reason == "invalid_jcs_unsafe_integer"

    with pytest.raises(ExperimentContractError) as exc_key:
        ec.jcs_canonical_bytes({1: "invalid"})
    assert exc_key.value.reason == "invalid_jcs_object_key"


def test_prereg_jcs_nfc_canonicalization_and_closed_semantics_fail_closed() -> None:
    """Garante disciplina canônica `UTF-8 -> NFC -> JCS` e semântica fechada (AACA-I2).

    Falha imediatamente se `unicodedata.normalize("NFC", ...)` for removido de
    `jcs_canonical_bytes` (digest NFD diverge de NFC), se colisões de chave pós-NFC
    ou surrogates UTF-16 forem aceitos, ou se objetos não tipados / placeholders
    passarem sem `ExperimentContractError`.
    """
    doc = _load_golden_vectors()
    cross = doc["prereg_integer_utf16_cross_language"]

    # 1. Equivalência NFC vs NFD em valores string e chaves de objeto contra vetor dourado
    nfd_payload = {
        "metric_names": [unicodedata.normalize("NFD", m) for m in cross["payload"]["metric_names"]],
        "thresholds": {
            unicodedata.normalize("NFD", k): v for k, v in cross["payload"]["thresholds"].items()
        },
    }
    # Garante que o payload NFD difere byte-a-byte de NFC antes da normalização canônica
    assert json.dumps(nfd_payload, ensure_ascii=False).encode("utf-8") != json.dumps(
        cross["payload"], ensure_ascii=False
    ).encode("utf-8")

    assert ec.jcs_canonical_bytes(nfd_payload) == cross["canonical_jcs_utf8"].encode("utf-8")
    assert ec.sha256_jcs_canonical(nfd_payload) == cross["sha256_hex"]
    assert (
        ec.verify_prereg_jcs_digest(
            nfd_payload,
            cross["sha256_hex"],
            field_name="prereg_nfd_canonical_equivalence",
        )
        == cross["sha256_hex"]
    )

    # 2. Chaves equivalentes após NFC devem produzir exatamente os mesmos bytes e digest
    nfc_key = unicodedata.normalize("NFC", "calibração_café")
    nfd_key = unicodedata.normalize("NFD", "calibração_café")
    nfc_val = unicodedata.normalize("NFC", "pré-registro_violações")
    nfd_val = unicodedata.normalize("NFD", "pré-registro_violações")
    assert nfc_key != nfd_key
    assert nfc_val != nfd_val

    assert ec.jcs_canonical_bytes({nfd_key: nfd_val}) == ec.jcs_canonical_bytes({nfc_key: nfc_val})
    assert ec.sha256_jcs_canonical({nfd_key: nfd_val}) == ec.sha256_jcs_canonical(
        {nfc_key: nfc_val}
    )

    # 3. Colisão de chaves após normalização NFC deve falhar fechado (anti-smuggling)
    with pytest.raises(ExperimentContractError) as exc_collision:
        ec.jcs_canonical_bytes({nfc_key: 1, nfd_key: 2})
    assert exc_collision.value.reason == "jcs_nfc_key_collision"

    # 4. String inválida em UTF-8 (surrogate isolado em valor ou chave) deve falhar fechado
    with pytest.raises(ExperimentContractError) as exc_utf8:
        ec.jcs_canonical_bytes({"texto": "\ud800"})
    assert exc_utf8.value.reason == "invalid_jcs_utf8_string"

    with pytest.raises(ExperimentContractError) as exc_utf8_key:
        ec.jcs_canonical_bytes({"\ud800": "valor"})
    assert exc_utf8_key.value.reason == "invalid_jcs_utf8_string"

    # 5. Semântica fechada: objetos não tipados e placeholders devem falhar fechado
    class _UntypedPlaceholder:
        def __str__(self) -> str:
            return "placeholder-nao-tipado"

    for invalid_obj in (
        object(),
        _UntypedPlaceholder(),
        {"placeholder"},
        b"raw-bytes",
        Path("/tmp/placeholder"),
    ):
        with pytest.raises(ExperimentContractError) as exc_untyped:
            ec.jcs_canonical_bytes({"campo": invalid_obj})
        assert exc_untyped.value.reason == "unsupported_jcs_value_type"


def test_strict_json_loads_f01_contract_fail_closed() -> None:
    """Valida o contrato canônico F0.1 de `strict_json_loads` (UTF-8 -> NFC -> JCS)."""
    nfc_key = unicodedata.normalize("NFC", "calibração_café")
    nfd_key = unicodedata.normalize("NFD", "calibração_café")
    assert nfc_key != nfd_key

    # 1. JSON válido (incluindo chaves NFD normalizadas para NFC) deve desserializar normalmente
    parsed = ec.strict_json_loads(f'{{"{nfd_key}": [1, 2.5, true, null, "ok"]}}')
    assert parsed == {nfc_key: [1, 2.5, True, None, "ok"]}
    assert ec.strict_json_loads("[1, 2, 3]") == [1, 2, 3]

    # 2. Constantes não finitas (NaN, Infinity, -Infinity) e overflow IEEE-754 (1e309, -1e309) devem falhar fechado
    for bad_const in ("NaN", "Infinity", "-Infinity"):
        with pytest.raises(ExperimentContractError) as exc_nf:
            ec.strict_json_loads(f'{{"drift": {bad_const}}}')
        assert exc_nf.value.reason == "invalid_jcs_non_finite_number"
        assert exc_nf.value.invariant == "F0-I03"

    for overflow_payload in ('{"x": 1e309}', '{"x": -1e309}'):
        with pytest.raises(ExperimentContractError) as exc_ovf:
            ec.strict_json_loads(overflow_payload)
        assert exc_ovf.value.reason == "invalid_jcs_non_finite_number"
        assert exc_ovf.value.invariant == "F0-I03"

    # 3. Chaves duplicadas exatas (topo e aninhadas) devem falhar fechado
    for dup_payload in (
        '{"safety_invariants_ok": false, "safety_invariants_ok": true}',
        '{"nested": {"state": "Prepare", "state": "Commit"}}',
    ):
        with pytest.raises(ExperimentContractError) as exc_dup:
            ec.strict_json_loads(dup_payload)
        assert exc_dup.value.reason == "jcs_duplicate_key"
        assert exc_dup.value.invariant == "F0-I03"

    # 4. Colisões de chave após normalização NFC devem falhar fechado
    collision_payload = f'{{"{nfc_key}": 1, "{nfd_key}": 2}}'
    with pytest.raises(ExperimentContractError) as exc_nfc:
        ec.strict_json_loads(collision_payload)
    assert exc_nfc.value.reason == "jcs_nfc_key_collision"
    assert exc_nfc.value.invariant == "F0-I03"

    # 5. UTF-8 inválido (surrogate isolado literal ou escapado em JSON) deve falhar fechado
    for bad_utf8 in (
        '{"texto": "\ud800"}',
        '{"texto": "\\ud800"}',
        '{"\\ud800": "valor"}',
    ):
        with pytest.raises(ExperimentContractError) as exc_utf8:
            ec.strict_json_loads(bad_utf8)
        assert exc_utf8.value.reason == "invalid_jcs_utf8_string"
        assert exc_utf8.value.invariant == "F0-I03"

    # 6. Sintaxe JSON inválida e tipo de entrada inválido devem falhar fechado
    with pytest.raises(ExperimentContractError) as exc_syntax:
        ec.strict_json_loads('{"incompleto": ')
    assert exc_syntax.value.reason == "invalid_json_syntax"

    with pytest.raises(ExperimentContractError) as exc_type:
        ec.strict_json_loads(b'{"a": 1}')  # type: ignore[arg-type]
    assert exc_type.value.reason == "invalid_strict_json_input"


def test_rvf_rvqs_golden_vectors_cross_language_fail_closed() -> None:
    """Valida em Python os vetores dourados binários `.rvqs` (64B) e `.rvf` compartilhados com Rust."""
    import hashlib
    import struct

    vectors_path = Path(__file__).resolve().parents[3] / "tests" / "vectors" / "rvf_rvqs_v1.json"
    assert vectors_path.is_file(), f"Vetor dourado RVF/RVQS ausente: {vectors_path}"
    doc = json.loads(vectors_path.read_text(encoding="utf-8"))
    assert doc["schema_version"] == "arkhe.verify.rvf-rvqs-golden-vectors.v1"
    assert doc["rvqs_header_len"] == 64
    assert doc["rvf_header_len"] == 48

    rvqs_domain = bytes.fromhex(doc["rvqs_digest_domain_hex"])
    rvf_domain = bytes.fromhex(doc["rvf_digest_domain_hex"])

    def _verify_rvqs_segment_py(raw: bytes) -> str | None:
        if len(raw) < 64:
            return "truncated_header"
        magic, ver, flags, dim, count, codec, metric, res, plen, _seg_id = struct.unpack(
            "<4sHHIIBB2sIQ", raw[:32]
        )
        if magic != b"RVQS":
            return "invalid_magic"
        if ver != 1:
            return "unsupported_version"
        if flags & ~0x0001:
            return "unknown_flags"
        if codec not in (1, 2, 3):
            return "unknown_quantization_codec"
        if metric not in (1, 2, 3):
            return "unknown_metric_kind"
        if res != b"\x00\x00":
            return "non_zero_reserved"
        if dim == 0 or dim > 65_536:
            return "invalid_dimension"
        bpv = dim if codec == 1 else ((dim + 7) // 8 if codec == 2 else (dim + 1) // 2)
        if plen != count * bpv or plen > 64 * 1024 * 1024:
            return "payload_length_mismatch"
        if len(raw) < 64 + plen:
            return "truncated_payload"
        if len(raw) > 64 + plen:
            return "trailing_bytes"
        expected_digest = hashlib.sha256(rvqs_domain + raw[:32] + raw[64 : 64 + plen]).digest()
        if raw[32:64] != expected_digest:
            return "payload_digest_mismatch"
        return None

    def _verify_rvf_container_py(raw: bytes) -> str | None:
        if len(raw) < 48:
            return "truncated_header"
        magic, ver, flags, seg_count, res = struct.unpack("<4sHHI4s", raw[:16])
        if magic != b"RVF1":
            return "invalid_magic"
        if ver != 1:
            return "unsupported_version"
        if flags & ~0x0001:
            return "unknown_flags"
        if seg_count == 0:
            return "empty_container"
        if res != b"\x00\x00\x00\x00":
            return "non_zero_reserved"
        expected_digest = hashlib.sha256(rvf_domain + raw[:16] + raw[48:]).digest()
        if raw[16:48] != expected_digest:
            return "container_digest_mismatch"
        offset = 48
        for _ in range(seg_count):
            if len(raw) - offset < 64:
                return "truncated_header"
            plen = struct.unpack("<I", raw[offset + 20 : offset + 24])[0]
            seg_end = offset + 64 + plen
            if seg_end > len(raw):
                return "truncated_payload"
            err = _verify_rvqs_segment_py(raw[offset:seg_end])
            if err is not None:
                return err
            offset = seg_end
        if offset != len(raw):
            return "trailing_bytes"
        return None

    # 1. Vetores positivos .rvqs
    for entry in doc["valid_rvqs_segments"]:
        seg_bytes = bytes.fromhex(entry["segment_hex"])
        assert len(bytes.fromhex(entry["header_hex"])) == 64
        assert _verify_rvqs_segment_py(seg_bytes) is None, entry["id"]

    # 2. Vetor positivo .rvf
    rvf_bytes = bytes.fromhex(doc["valid_rvf_container"]["container_hex"])
    assert _verify_rvf_container_py(rvf_bytes) is None

    # 3. Vetores negativos .rvqs fail-closed
    for neg in doc["negative_rvqs_vectors"]:
        err = _verify_rvqs_segment_py(bytes.fromhex(neg["bytes_hex"]))
        assert err == neg["expected_error"], neg["id"]

    # 4. Vetores negativos .rvf fail-closed
    for neg in doc["negative_rvf_vectors"]:
        err = _verify_rvf_container_py(bytes.fromhex(neg["bytes_hex"]))
        assert err == neg["expected_error"], neg["id"]


def test_f01_jcs_core_stdlib_only_and_cross_consumer_parity() -> None:
    """Garante núcleo stdlib compartilhado F0.1 B27 sem deps externas e paridade com readonly_actiongate."""
    import ast
    import importlib
    import importlib.util
    import sys

    f01_core = importlib.import_module("arkhe_runtime.f01_jcs_core")

    # 1. Módulo compartilhado deve usar exclusivamente stdlib (zero dependências externas)
    core_path = Path(f01_core.__file__).resolve()
    tree = ast.parse(core_path.read_text(encoding="utf-8"))
    imported_roots: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported_roots.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported_roots.add(node.module.split(".")[0])
    non_stdlib = imported_roots - set(sys.stdlib_module_names)
    assert not non_stdlib, f"f01_jcs_core deve ser 100% stdlib, encontrou: {sorted(non_stdlib)}"

    # 2. Paridade byte-a-byte entre f01_jcs_core, experiment_contract e readonly_actiongate
    gate_path = (
        Path(__file__).resolve().parents[3] / "ops" / "merge_gate" / "readonly_actiongate.py"
    )
    spec = importlib.util.spec_from_file_location("_test_readonly_actiongate_parity", gate_path)
    assert spec and spec.loader
    ag_mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(ag_mod)

    doc = _load_golden_vectors()
    edge = doc["jcs_edge_cases"]
    edge_payload = dict(edge["payload"])
    edge_payload["zero_neg"] = -0.0
    edge_payload["whole_float"] = 1.0

    assert f01_core.jcs_canonical_bytes(edge_payload) == ec.jcs_canonical_bytes(edge_payload)
    assert f01_core.sha256_jcs_canonical(edge_payload) == ec.sha256_jcs_canonical(edge_payload)
    assert (
        ag_mod.canonical_sha256(dict(edge_payload, digest="ignore"), "digest") == edge["sha256_hex"]
    )
    assert f01_core.JCS_MAX_SAFE_INT == ec.JCS_MAX_SAFE_INT

    # 3. experiment_contract preserva ExperimentContractError com reason e invariant F0-I03
    with pytest.raises(ExperimentContractError) as exc_nf:
        ec.strict_json_loads('{"x": 1e309}')
    assert exc_nf.value.reason == "invalid_jcs_non_finite_number"
    assert exc_nf.value.invariant == "F0-I03"

    with pytest.raises(f01_core.F01JcsCanonicalizationError) as exc_core:
        f01_core.strict_json_loads('{"x": 1e309}')
    assert exc_core.value.reason == "invalid_jcs_non_finite_number"
    assert exc_core.value.invariant == "F0-I03"
