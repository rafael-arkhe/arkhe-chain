"""Testes fail-closed de validação de templates, tokenizers, pesos portáteis e bloqueio de pickle.

Cobre integralmente os quatro pilares de segurança (`INV-ARKHE-09`):
1. Templates `.jinja`/`.j2` (anti-SSTI via sandbox/AST) e `.prompt`/`.mdc` (estrutural).
2. Tokenizers `vocab.json`, `merges.txt` e `.mtok` (consistência e limites).
3. Pesos portáteis `.tflite`, `.keras` e `.mlmodel` (cabeçalho/magic e integridade).
4. Bloqueio determinístico de `.pkl`/`.pickle` (extensão + protocolos 0–5) e integração
   nos carregadores de modelos e checkpoints do `arkhe-chain`.
"""

from __future__ import annotations

import io
import json
import pickle
import struct
import sys
import zipfile
from pathlib import Path
from typing import Any

import numpy as np
import pytest
from arkhe_runtime.artifact_security_validation import (
    ArtifactFormat,
    ArtifactSecurityValidator,
    ArtifactSecurityValidatorProtocol,
    ArtifactValidationPolicy,
    PickleDeserializationBlockedError,
    PortableWeightValidationError,
    TemplateSstiViolationError,
    TokenizerValidationError,
    TokenizerValidationResult,
    ValidationStatus,
    _is_valid_json_bytes,
    assert_not_pickle_artifact,
    inspect_pickle_artifact,
    validate_artifact_file,
    validate_jinja_template,
    validate_keras,
    validate_merges_txt,
    validate_mlmodel,
    validate_mtok,
    validate_prompt_or_mdc,
    validate_tflite,
    validate_vocab_json,
)
from arkhe_runtime.eval_receipt import EvaluationReceiptError
from arkhe_runtime.eval_runner import _load_checkpoint_artifact
from arkhe_runtime.model_artifact_manifest import (
    ModelArtifactManifestError,
    compute_weights_sha256,
)


class _PickleExploitPayload:
    """Payload sintético de RCE via `__reduce__` usado apenas como entrada negativa."""

    def __reduce__(self) -> tuple[Any, tuple[str]]:
        import os

        return (os.system, ("echo should_never_execute",))


def _build_valid_tflite_bytes() -> bytes:
    """Constrói um FlatBuffer mínimo válido com identificador `TFL3` e vtable consistente."""
    # Layout:
    # [0..4]   root_offset = 12 (uint32 LE)
    # [4..8]   file_identifier = b"TFL3"
    # [8..12]  vtable: vtable_size=4 (uint16 LE), table_size=4 (uint16 LE)
    # [12..16] root table: soffset = 4 (int32 LE -> vtable_pos = 12 - 4 = 8)
    header = struct.pack("<I", 12) + b"TFL3"
    vtable = struct.pack("<HH", 4, 4)
    root_table = struct.pack("<i", 4)
    return header + vtable + root_table


def _build_valid_keras_bytes(
    *,
    config_obj: dict[str, Any] | None = None,
    metadata_obj: dict[str, Any] | None = None,
    include_h5: bool = True,
    h5_bytes: bytes | None = None,
    extra_members: dict[str, bytes] | None = None,
) -> bytes:
    """Constrói um artefato `.keras` v3 ZIP válido em memória."""
    buf = io.BytesIO()
    cfg = (
        config_obj
        if config_obj is not None
        else {
            "class_name": "Sequential",
            "config": {
                "name": "safe_model",
                "layers": [{"class_name": "Dense", "config": {"units": 4}}],
            },
        }
    )
    meta = (
        metadata_obj
        if metadata_obj is not None
        else {"keras_version": "3.6.0", "date_saved": "2026-12-23"}
    )
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("config.json", json.dumps(cfg))
        zf.writestr("metadata.json", json.dumps(meta))
        if include_h5:
            zf.writestr(
                "model.weights.h5",
                h5_bytes if h5_bytes is not None else b"\x89HDF\r\n\x1a\n" + b"\x00" * 32,
            )
        if extra_members:
            for name, content in extra_members.items():
                zf.writestr(name, content)
    return buf.getvalue()


def _encode_varint(value: int) -> bytes:
    out = bytearray()
    n = value
    while True:
        chunk = n & 0x7F
        n >>= 7
        if n:
            out.append(chunk | 0x80)
        else:
            out.append(chunk)
            break
    return bytes(out)


def _encode_pb_varint_field(field_number: int, value: int) -> bytes:
    return _encode_varint((field_number << 3) | 0) + _encode_varint(value)


def _encode_pb_bytes_field(field_number: int, payload: bytes) -> bytes:
    return _encode_varint((field_number << 3) | 2) + _encode_varint(len(payload)) + payload


def _build_valid_mlmodel_bytes(spec_version: int = 7) -> bytes:
    """Constrói mensagem Protobuf CoreML `Model` mínima válida."""
    desc_msg = _encode_pb_bytes_field(1, b"input_tensor")
    neural_net_msg = _encode_pb_varint_field(1, 1)
    return (
        _encode_pb_varint_field(1, spec_version)
        + _encode_pb_bytes_field(2, desc_msg)
        + _encode_pb_bytes_field(200, neural_net_msg)
    )


# ---------------------------------------------------------------------------
# 0. Contrato / Protocolo
# ---------------------------------------------------------------------------


def test_validator_implements_canonical_protocol() -> None:
    validator = ArtifactSecurityValidator()
    assert isinstance(validator, ArtifactSecurityValidatorProtocol)


# ---------------------------------------------------------------------------
# 1. Templates: .jinja/.j2 (anti-SSTI) e .prompt/.mdc (validação estrutural)
# ---------------------------------------------------------------------------


def test_jinja_valid_safe_template_passes() -> None:
    tpl = (
        "{% if user.name is defined %}"
        "Olá, {{ user.name | trim | default('visitante') }}!\n"
        "{% for item in items %}- {{ item.title ~ ': ' ~ item.score }}\n{% endfor %}"
        "{% endif %}"
    )
    res = validate_jinja_template(tpl, source="chat.jinja")
    assert res.status is ValidationStatus.VALID
    assert res.artifact_format is ArtifactFormat.JINJA
    assert res.expression_count == 2
    assert len(res.sha256) == 64


@pytest.mark.parametrize(
    "malicious_template",
    [
        "{{ ''.__class__.__mro__[1].__subclasses__() }}",
        "{{ ().__class__.__bases__[0].__subclasses__() }}",
        "{{ cycler.__init__.__globals__.os.popen('id').read() }}",
        "{{ namespace.__init__.__globals__['os'].system('id') }}",
        "{{ os.system('whoami') }}",
        "{{ subprocess.Popen(['id']) }}",
        "{{ eval('1 + 1') }}",
        "{{ exec('import os') }}",
        "{{ '' | attr('__class__') }}",
        "{{ payload['__globals__'] }}",
        "{{ '{0.__class__}'.format(user) }}",
        "{% import 'evil.j2' as e %}{{ e }}",
        "{% include '/etc/passwd' %}",
        "{% extends 'base.j2' %}",
        "{{ [x for x in items] }}",
        "{{ unclosed_expr",
        "trailing }}",
    ],
)
def test_jinja_anti_ssti_blocks_malicious_payloads(malicious_template: str) -> None:
    """Teste negativo consumidor anti-SSTI `.jinja`/`.j2` (falha se controle for removido)."""
    with pytest.raises(TemplateSstiViolationError) as exc_info:
        validate_jinja_template(malicious_template, source="attack.j2")
    assert "FAIL_CLOSED" in str(exc_info.value)


def test_prompt_and_mdc_structural_validation_positive_and_negative() -> None:
    valid_mdc = (
        "---\n"
        "description: Regras de segurança Arkhe\n"
        "globs: cognition/**/*.py\n"
        "alwaysApply: true\n"
        "---\n\n"
        "# Regra\nUse sempre validação fail-closed para {{ artifact.name }}.\n"
    )
    res_mdc = validate_prompt_or_mdc(
        valid_mdc, artifact_format=ArtifactFormat.MDC, source="rule.mdc"
    )
    assert res_mdc.status is ValidationStatus.VALID
    assert set(res_mdc.frontmatter_keys) == {"alwaysApply", "description", "globs"}
    assert res_mdc.expression_count == 1

    valid_prompt = (
        "---\nname: triagem-segura\nversion: 1\n---\n\nAnalise o texto: {{ entrada | trim }}\n"
    )
    res_prompt = validate_prompt_or_mdc(
        valid_prompt, artifact_format=ArtifactFormat.PROMPT, source="triage.prompt"
    )
    assert res_prompt.status is ValidationStatus.VALID

    # .mdc sem frontmatter obrigatório -> rejeitado
    with pytest.raises(TemplateSstiViolationError) as exc_missing:
        validate_prompt_or_mdc("# Sem frontmatter", artifact_format=ArtifactFormat.MDC)
    assert exc_missing.value.reason == "missing_required_frontmatter"

    # .mdc com globs path traversal -> rejeitado
    bad_globs = "---\ndescription: x\nglobs: ../../etc/*\n---\nCorpo\n"
    with pytest.raises(TemplateSstiViolationError) as exc_globs:
        validate_prompt_or_mdc(bad_globs, artifact_format=ArtifactFormat.MDC)
    assert exc_globs.value.reason == "mdc_invalid_globs_path"

    # .prompt com tag YAML insegura (!!python/object/apply) -> rejeitado
    yaml_rce = "---\nname: !!python/object/apply:os.system ['id']\n---\nCorpo\n"
    with pytest.raises(TemplateSstiViolationError) as exc_yaml:
        validate_prompt_or_mdc(yaml_rce, artifact_format=ArtifactFormat.PROMPT)
    assert exc_yaml.value.reason == "unsafe_yaml_tag_in_frontmatter"

    # .prompt com SSTI embutido no corpo -> rejeitado
    prompt_ssti = "---\nname: test\n---\n{{ ''.__class__.__subclasses__() }}\n"
    with pytest.raises(TemplateSstiViolationError):
        validate_prompt_or_mdc(prompt_ssti, artifact_format=ArtifactFormat.PROMPT)


# ---------------------------------------------------------------------------
# 2. Tokenizers: vocab.json, merges.txt e .mtok
# ---------------------------------------------------------------------------


def test_tokenizer_vocab_merges_and_mtok_valid_and_inconsistent() -> None:
    vocab = {"a": 0, "b": 1, "ab": 2, "c": 3, "abc": 4}
    vocab_raw = json.dumps(vocab)
    merges_raw = "#version: 0.2\na b\nab c\n"

    v_res = validate_vocab_json(vocab_raw, source="vocab.json")
    assert v_res.status is ValidationStatus.VALID
    assert v_res.vocab_size == 5

    m_res = validate_merges_txt(merges_raw, vocab=vocab, source="merges.txt")
    assert m_res.status is ValidationStatus.VALID
    assert m_res.merges_count == 2

    # .mtok binário válido
    mtok_bin = b"MTOK" + struct.pack("<HII", 1, 5, 2) + b"a\x00b\x00ab\x00c\x00abc\x00"
    mtok_res = validate_mtok(mtok_bin, source="tokenizer.mtok")
    assert mtok_res.status is ValidationStatus.VALID
    assert mtok_res.vocab_size == 5
    assert mtok_res.merges_count == 2

    # .mtok JSON válido
    mtok_json = json.dumps(
        {"format": "mtok", "version": 1, "vocab": vocab, "merges": ["a b", "ab c"]}
    ).encode("utf-8")
    mtok_json_res = validate_mtok(mtok_json, source="tokenizer.mtok")
    assert mtok_json_res.status is ValidationStatus.VALID

    # Inconsistência: merge produz token ausente em vocab.json -> rejeitado
    with pytest.raises(TokenizerValidationError) as exc_missing_merged:
        validate_merges_txt("#version: 0.2\na c\n", vocab=vocab)
    assert exc_missing_merged.value.reason == "merged_token_missing_in_vocab"

    # Chave duplicada em vocab.json -> rejeitado
    with pytest.raises(TokenizerValidationError) as exc_dup:
        validate_vocab_json('{"a": 0, "a": 1}')
    assert exc_dup.value.reason == "duplicate_json_key"

    # IDs não contíguos -> rejeitado
    with pytest.raises(TokenizerValidationError) as exc_gap:
        validate_vocab_json('{"a": 0, "b": 2}')
    assert exc_gap.value.reason == "non_contiguous_vocab_ids"

    # Limite de tamanho de vocabulário -> rejeitado
    small_policy = ArtifactValidationPolicy(max_vocab_size=2)
    with pytest.raises(TokenizerValidationError) as exc_limit:
        validate_vocab_json(vocab_raw, policy=small_policy)
    assert exc_limit.value.reason == "vocab_size_limit_exceeded"

    # .mtok com magic inválido -> rejeitado
    with pytest.raises(TokenizerValidationError) as exc_mtok_magic:
        validate_mtok(b"BADM" + b"\x00" * 20)
    assert exc_mtok_magic.value.reason == "mtok_invalid_magic"


# ---------------------------------------------------------------------------
# 3. Pesos portáteis: .tflite, .keras e .mlmodel
# ---------------------------------------------------------------------------


def test_portable_weights_tflite_keras_mlmodel_valid_and_negative() -> None:
    # .tflite válido
    tflite_ok = _build_valid_tflite_bytes()
    t_res = validate_tflite(tflite_ok, source="edge.tflite")
    assert t_res.status is ValidationStatus.VALID
    assert t_res.format_version == "TFL3"

    # .tflite magic inválido -> rejeitado
    with pytest.raises(PortableWeightValidationError) as exc_tfl:
        validate_tflite(struct.pack("<I", 12) + b"TFL1" + b"\x00" * 16)
    assert exc_tfl.value.reason == "tflite_invalid_magic"

    # .keras válido
    keras_ok = _build_valid_keras_bytes()
    k_res = validate_keras(keras_ok, source="vision.keras")
    assert k_res.status is ValidationStatus.VALID
    assert k_res.format_version == "3.6.0"

    # .keras com camada Lambda (vetor RCE) -> rejeitado
    keras_lambda = _build_valid_keras_bytes(
        config_obj={
            "class_name": "Sequential",
            "config": {"layers": [{"class_name": "Lambda", "config": {"function": "evil"}}]},
        }
    )
    with pytest.raises(PortableWeightValidationError) as exc_lambda:
        validate_keras(keras_lambda, source="evil.keras")
    assert exc_lambda.value.reason == "keras_forbidden_lambda_layer"

    # .keras com membro .pkl interno -> rejeitado (bloqueado antes mesmo de abrir config)
    keras_with_pkl = _build_valid_keras_bytes(extra_members={"weights.pkl": b"not_even_pickle"})
    with pytest.raises(PickleDeserializationBlockedError):
        validate_keras(keras_with_pkl, source="smuggled.keras")

    # .mlmodel válido
    mlmodel_ok = _build_valid_mlmodel_bytes(spec_version=7)
    ml_res = validate_mlmodel(mlmodel_ok, source="mobile.mlmodel")
    assert ml_res.status is ValidationStatus.VALID
    assert ml_res.format_version == "coreml-spec-v7"

    # .mlmodel com wire_type inválido (wire_type=6) -> rejeitado
    bad_mlmodel = _encode_pb_varint_field(1, 7) + _encode_varint((2 << 3) | 6)
    with pytest.raises(PortableWeightValidationError) as exc_ml:
        validate_mlmodel(bad_mlmodel, source="corrupted.mlmodel")
    assert exc_ml.value.reason == "mlmodel_invalid_wire_type"


# ---------------------------------------------------------------------------
# 4. Bloqueio fail-closed de .pkl/.pickle (protocolos 0–5) e loaders
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("protocol", [0, 1, 2, 3, 4, 5])
def test_pickle_guard_blocks_all_protocols_0_to_5_by_magic_bytes(protocol: int) -> None:
    """Bloqueia payloads pickle de todos os protocolos 0–5 mesmo renomeados sem extensão .pkl."""
    benign_payload = pickle.dumps({"weights": [1.0, 2.0]}, protocol=protocol)
    exploit_payload = pickle.dumps(_PickleExploitPayload(), protocol=protocol)

    for payload in (benign_payload, exploit_payload):
        decision = inspect_pickle_artifact(path="disguised.safetensors", data=payload)
        assert decision.blocked is True
        assert decision.detected_protocol == protocol
        with pytest.raises(PickleDeserializationBlockedError) as exc_info:
            assert_not_pickle_artifact(path="disguised.safetensors", data=payload)
        assert exc_info.value.detected_protocol == protocol


@pytest.mark.parametrize(
    "bad_filename",
    ["model.pkl", "checkpoint.pickle", "MODEL.PKL", "weights.pkl.gz", "state.dill", "rf.joblib"],
)
def test_pickle_guard_blocks_forbidden_extensions(bad_filename: str) -> None:
    with pytest.raises(PickleDeserializationBlockedError) as exc_info:
        assert_not_pickle_artifact(path=bad_filename)
    assert exc_info.value.reason.startswith("forbidden_pickle_extension:")


def test_pickle_guard_no_false_positives_on_legitimate_formats() -> None:
    # NumPy .npy (\x93NUMPY)
    buf = io.BytesIO()
    np.save(buf, np.array([1.0, 2.0], dtype=np.float32), allow_pickle=False)
    assert inspect_pickle_artifact(path="tensor.npy", data=buf.getvalue()).blocked is False

    # JSON válido
    assert inspect_pickle_artifact(path="ckpt.json", data=b'{"weights": [1, 2]}').blocked is False

    # Safetensors com header_size = 0x0280 (bytes iniciais \x80\x02\x00\x00\x00\x00\x00\x00)
    st_header = b'{"w":{"dtype":"F32","shape":[1],"data_offsets":[0,4]}}'
    st_header = st_header.ljust(0x0280, b" ")
    st_bytes = struct.pack("<Q", len(st_header)) + st_header + struct.pack("<f", 1.0)
    assert inspect_pickle_artifact(path="model.safetensors", data=st_bytes).blocked is False


def test_loaders_reject_pickle_fail_closed(tmp_path: Path) -> None:
    """Testes negativos consumidores nos loaders reais de modelos/checkpoints em arkhe-chain."""
    # 1. model_artifact_manifest.compute_weights_sha256 rejeita pickle protocolos 0–5
    for proto in (0, 1, 2, 3, 4, 5):
        payload = pickle.dumps(_PickleExploitPayload(), protocol=proto)
        with pytest.raises(ModelArtifactManifestError) as exc_manifest:
            compute_weights_sha256(payload)
        assert exc_manifest.value.reason == "pickle_deserialization_forbidden"

    # 2. eval_runner._load_checkpoint_artifact rejeita .pkl por extensão e disfarçado em .json
    pkl_ckpt = tmp_path / "candidate.pkl"
    pkl_ckpt.write_bytes(pickle.dumps({"weights": [1.0]}, protocol=4))
    with pytest.raises(EvaluationReceiptError) as exc_eval_ext:
        _load_checkpoint_artifact(pkl_ckpt)
    assert exc_eval_ext.value.reason == "pickle_deserialization_forbidden"

    disguised_json = tmp_path / "candidate.json"
    disguised_json.write_bytes(pickle.dumps(_PickleExploitPayload(), protocol=2))
    with pytest.raises(EvaluationReceiptError) as exc_eval_magic:
        _load_checkpoint_artifact(disguised_json)
    assert exc_eval_magic.value.reason == "pickle_deserialization_forbidden"

    # 3. validate_artifact_file rejeita .pkl em disco
    with pytest.raises(PickleDeserializationBlockedError):
        validate_artifact_file(pkl_ckpt)

    # 4. DoubleDQNAgent.load (catedral-os) rejeita .pkl e disfarçado em .npz fail-closed
    catedral_root = Path(__file__).resolve().parents[3] / "python" / "packages" / "catedral-os"
    if str(catedral_root) not in sys.path:
        sys.path.insert(0, str(catedral_root))
    from catedral_os.orchestration.v280.learning.dqn_agent import DoubleDQNAgent

    agent = DoubleDQNAgent(obs_dim=4, act_dim=2, hidden=4)
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        agent.load(str(pkl_ckpt))

    disguised_npz = tmp_path / "weights.npz"
    disguised_npz.write_bytes(pickle.dumps(_PickleExploitPayload(), protocol=4))
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        agent.load(str(disguised_npz))


def test_validate_artifact_file_end_to_end_dispatch(tmp_path: Path) -> None:
    vocab_path = tmp_path / "vocab.json"
    vocab_path.write_text(json.dumps({"a": 0, "b": 1, "ab": 2}), encoding="utf-8")
    merges_path = tmp_path / "merges.txt"
    merges_path.write_text("#version: 0.2\na b\n", encoding="utf-8")

    res = validate_artifact_file(merges_path, vocab_path=vocab_path)
    assert isinstance(res, TokenizerValidationResult)
    assert res.status is ValidationStatus.VALID
    assert res.merges_count == 1
    assert res.vocab_size == 3

    tflite_path = tmp_path / "model.tflite"
    tflite_path.write_bytes(_build_valid_tflite_bytes())
    assert validate_artifact_file(tflite_path).status is ValidationStatus.VALID

    keras_path = tmp_path / "model.keras"
    keras_path.write_bytes(_build_valid_keras_bytes())
    assert validate_artifact_file(keras_path).status is ValidationStatus.VALID

    mlmodel_path = tmp_path / "model.mlmodel"
    mlmodel_path.write_bytes(_build_valid_mlmodel_bytes())
    assert validate_artifact_file(mlmodel_path).status is ValidationStatus.VALID


def test_artifact_security_validator_delegates_jinja_ssti_guard_and_blocks_dynamic_synthesis(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Garante delegação de ArtifactSecurityValidator para jinja_ssti_guard bloqueando os 6 vetores PoC."""
    from arkhe_runtime import jinja_ssti_guard

    poc_payloads = (
        "{{ ''[['__', 'class', '__']|join] }}",
        "{{ ''['_' * 2 ~ 'class' ~ '_' * 2] }}",
        "{{ ''['%sclass%s' % ('__', '__')] }}",
        "{{ ''['XXclassXX'|replace('X', '_')] }}",
        "{% set u = '_' %}{% set c = u ~ u ~ 'class' ~ u ~ u %}{{ ''[c] }}",
        "{% set u = '_' %}{% set c = u ~ u ~ 'class' ~ u ~ u %}"
        "{% set m = u ~ u ~ 'mro' ~ u ~ u %}{% set s = u ~ u ~ 'subclasses' ~ u ~ u %}"
        "{{ ''[c][m][1][s]() }}",
    )
    for payload in poc_payloads:
        with pytest.raises(TemplateSstiViolationError):
            validate_jinja_template(payload, source="poc.jinja")

    delegated_calls: list[str] = []
    real_validate = jinja_ssti_guard.validate_jinja_template

    def _spy_validate(content: str | bytes, **kwargs: Any) -> Any:
        delegated_calls.append(str(kwargs.get("source_name", "")))
        return real_validate(content, **kwargs)

    monkeypatch.setattr(jinja_ssti_guard, "validate_jinja_template", _spy_validate)
    res = validate_jinja_template("Olá {{ user_name | trim }}", source="delegated.jinja")
    assert res.status is ValidationStatus.VALID
    assert delegated_calls == ["delegated.jinja"]


def test_artifact_security_validator_rejects_non_finite_and_nfc_colliding_json_fail_closed() -> (
    None
):
    """Rejeita NaN/Infinity e chaves duplicadas pós-NFC em vocab.json, .mtok, .keras e _is_valid_json_bytes."""
    # validate_vocab_json: colisão NFC e NaN
    with pytest.raises(TokenizerValidationError) as exc_vocab_nfc:
        validate_vocab_json(b'{"caf\\u00e9": 0, "cafe\\u0301": 1}')
    assert exc_vocab_nfc.value.reason == "duplicate_json_key"

    with pytest.raises(TokenizerValidationError) as exc_vocab_nan:
        validate_vocab_json(b'{"tok": NaN}')
    assert exc_vocab_nan.value.reason == "non_finite_json_constant"

    # validate_mtok: NaN, Infinity e colisão NFC
    with pytest.raises(TokenizerValidationError) as exc_mtok_nan:
        validate_mtok(b'{"version": 1, "tokens": ["a"], "scale": NaN}')
    assert exc_mtok_nan.value.reason == "non_finite_json_constant"

    with pytest.raises(TokenizerValidationError) as exc_mtok_inf:
        validate_mtok(b'{"version": 1, "tokens": ["a"], "scale": Infinity}')
    assert exc_mtok_inf.value.reason == "non_finite_json_constant"

    with pytest.raises(TokenizerValidationError) as exc_mtok_nfc:
        validate_mtok(b'{"version": 1, "tokens": ["a"], "caf\\u00e9": 1, "cafe\\u0301": 2}')
    assert exc_mtok_nfc.value.reason == "duplicate_json_key"

    # validate_keras: NaN/Infinity e colisão NFC em config.json
    keras_nan_buf = io.BytesIO()
    with zipfile.ZipFile(keras_nan_buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(
            "config.json",
            b'{"class_name": "Sequential", "lr": NaN, "clip": Infinity}',
        )
        zf.writestr("metadata.json", b'{"keras_version": "3.0.0"}')
        zf.writestr("model.weights.h5", b"\x89HDF\r\n\x1a\n" + b"\x00" * 56)
    with pytest.raises(PortableWeightValidationError) as exc_keras_nan:
        validate_keras(keras_nan_buf.getvalue())
    assert exc_keras_nan.value.reason == "non_finite_json_constant"

    keras_nfc_buf = io.BytesIO()
    with zipfile.ZipFile(keras_nfc_buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(
            "config.json",
            b'{"class_name": "Sequential", "caf\\u00e9": 1, "cafe\\u0301": 2}',
        )
        zf.writestr("metadata.json", b'{"keras_version": "3.0.0"}')
        zf.writestr("model.weights.h5", b"\x89HDF\r\n\x1a\n" + b"\x00" * 56)
    with pytest.raises(PortableWeightValidationError) as exc_keras_nfc:
        validate_keras(keras_nfc_buf.getvalue())
    assert exc_keras_nfc.value.reason == "duplicate_json_key"

    # _is_valid_json_bytes: rejeita NaN, Infinity, overflow IEEE-754, surrogates, chaves duplicadas e colisão NFC
    assert _is_valid_json_bytes(b'{"a": NaN, "b": 2}') is False
    assert _is_valid_json_bytes(b'{"a": Infinity}') is False
    assert _is_valid_json_bytes(b'{"a": 1e309}') is False
    assert _is_valid_json_bytes(b'{"a": -1e309}') is False
    assert _is_valid_json_bytes(b'{"a": "\\ud800"}') is False
    assert _is_valid_json_bytes(b'{"\\ud800": 1}') is False
    assert _is_valid_json_bytes(b'{"a": 1, "a": 2}') is False
    assert _is_valid_json_bytes(b'{"caf\\u00e9": 0, "cafe\\u0301": 1}') is False
    assert _is_valid_json_bytes(b'{"ok": 1}') is True

    # validate_vocab_json / validate_mtok / validate_keras: overflow IEEE-754 (1e309/-1e309) e surrogates (\uD800)
    for overflow_vocab in (b'{"tok": 1e309}', b'{"tok": -1e309}'):
        with pytest.raises(TokenizerValidationError) as exc_vocab_overflow:
            validate_vocab_json(overflow_vocab)
        assert exc_vocab_overflow.value.reason == "non_finite_json_constant"

    with pytest.raises(TokenizerValidationError) as exc_vocab_surrogate:
        validate_vocab_json(b'{"\\ud800": 0}')
    assert exc_vocab_surrogate.value.reason == "invalid_json"

    for overflow_mtok in (
        b'{"version": 1, "tokens": ["a"], "scale": 1e309}',
        b'{"version": 1, "tokens": ["a"], "scale": -1e309}',
    ):
        with pytest.raises(TokenizerValidationError) as exc_mtok_overflow:
            validate_mtok(overflow_mtok)
        assert exc_mtok_overflow.value.reason == "non_finite_json_constant"

    with pytest.raises(TokenizerValidationError) as exc_mtok_surrogate:
        validate_mtok(b'{"version": 1, "tokens": ["\\ud800"]}')
    assert exc_mtok_surrogate.value.reason == "invalid_json"

    for bad_keras_cfg, expected_reason in (
        (b'{"class_name": "Sequential", "lr": 1e309}', "non_finite_json_constant"),
        (b'{"class_name": "Sequential", "lr": -1e309}', "non_finite_json_constant"),
        (b'{"class_name": "Sequential", "name": "\\ud800"}', "invalid_json"),
    ):
        keras_f01_buf = io.BytesIO()
        with zipfile.ZipFile(keras_f01_buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("config.json", bad_keras_cfg)
            zf.writestr("metadata.json", b'{"keras_version": "3.0.0"}')
            zf.writestr("model.weights.h5", b"\x89HDF\r\n\x1a\n" + b"\x00" * 56)
        with pytest.raises(PortableWeightValidationError) as exc_keras_f01:
            validate_keras(keras_f01_buf.getvalue())
        assert exc_keras_f01.value.reason == expected_reason
