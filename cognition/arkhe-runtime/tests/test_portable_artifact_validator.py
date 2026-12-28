"""Testes fail-closed do validador unificado de artefatos portáteis e integração com o manifesto."""

from __future__ import annotations

import ast
import hashlib
import io
import json
import struct
import zipfile
from pathlib import Path

import pytest
from arkhe_runtime.eval_receipt import EvaluatorKeyRegistry, generate_evaluator_keypair
from arkhe_runtime.model_artifact_manifest import (
    ModelArtifactManifest,
    ModelArtifactManifestError,
    PretrainingArchitectureMetadata,
    QatProfileMetadata,
    sign_model_artifact_manifest,
    validate_manifest_portable_artifacts,
    verify_model_artifact_manifest,
)
from arkhe_runtime.portable_artifact_validator import (
    HDF5_MAGIC_BYTES,
    MTOK_MAGIC_BYTES,
    TFLITE_MAGIC_BYTES,
    PortableArtifactFormat,
    PortableArtifactLimits,
    PortableArtifactValidationError,
    PortableArtifactValidator,
    UnifiedPortableArtifactValidator,
    ValidationVerdict,
    validate_portable_artifact,
)

REPO_ROOT = Path(__file__).resolve().parents[3]


# ---------------------------------------------------------------------------
# Helpers determinísticos para construir artefatos válidos dos 10 formatos
# ---------------------------------------------------------------------------


def _make_valid_tflite() -> bytes:
    """Constrói um FlatBuffer mínimo estruturalmente válido com magic `TFL3`."""
    # Layout:
    # [0..4): root_offset = 16
    # [4..8): file_identifier = b"TFL3"
    # [8..16): vtable (vtable_size=6, table_size=4, field0_offset=0, pad=0)
    # [16..20): root table (vtable_rel = 16 - 8 = 8)
    header = struct.pack("<I", 16) + TFLITE_MAGIC_BYTES
    vtable = struct.pack("<HHHH", 6, 4, 0, 0)
    root_table = struct.pack("<i", 8)
    return header + vtable + root_table


def _make_valid_keras_zip(*, extra_members: dict[str, bytes] | None = None) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        config = {
            "class_name": "Sequential",
            "module": "keras",
            "config": {"name": "tiny_dense", "layers": []},
        }
        zf.writestr("config.json", json.dumps(config).encode("utf-8"))
        zf.writestr("metadata.json", json.dumps({"keras_version": "3.0.0"}).encode("utf-8"))
        zf.writestr("model.weights.h5", HDF5_MAGIC_BYTES + bytes([0]) + b"\x00" * 47)
        if extra_members:
            for name, content in extra_members.items():
                zf.writestr(name, content)
    return buf.getvalue()


def _make_valid_keras_hdf5() -> bytes:
    return HDF5_MAGIC_BYTES + bytes([2]) + b"\x00" * 55


def _encode_varint(value: int) -> bytes:
    out = bytearray()
    while True:
        chunk = value & 0x7F
        value >>= 7
        if value:
            out.append(chunk | 0x80)
        else:
            out.append(chunk)
            break
    return bytes(out)


def _make_valid_mlmodel(spec_version: int = 5) -> bytes:
    # Field 1 (specificationVersion): tag=(1<<3)|0 = 0x08, varint=spec_version
    f1 = b"\x08" + _encode_varint(spec_version)
    # Submensagem ModelDescription: field 10 (metadata string) tag=(10<<3)|2 = 0x52
    desc_payload = b"\x52" + _encode_varint(5) + b"arkhe"
    # Field 2 (description): tag=(2<<3)|2 = 0x12
    f2 = b"\x12" + _encode_varint(len(desc_payload)) + desc_payload
    return f1 + f2


def _make_valid_mtok_binary(tokens: list[str]) -> bytes:
    buf = bytearray()
    buf.extend(MTOK_MAGIC_BYTES)
    buf.extend(struct.pack("<HHI", 1, 0, len(tokens)))
    for tok in tokens:
        raw = tok.encode("utf-8")
        buf.extend(struct.pack("<H", len(raw)))
        buf.extend(raw)
    return bytes(buf)


def _make_signed_manifest(
    weights_bytes: bytes,
) -> tuple[ModelArtifactManifest, EvaluatorKeyRegistry]:
    priv_hex, pub_hex = generate_evaluator_keypair()
    registry = EvaluatorKeyRegistry(trusted_pubkeys=[pub_hex])
    weights_sha256 = hashlib.sha256(weights_bytes).hexdigest()
    manifest = ModelArtifactManifest(
        model_id="arkhe-portable-10m",
        model_version="v1.0.0-portable",
        scale_tier="10M",
        architecture=PretrainingArchitectureMetadata(
            attention_type="GQA",
            qk_norm=True,
            rope_enabled=True,
            rope_theta=10000.0,
            d_model=256,
            n_layers=4,
            n_heads=8,
            n_kv_heads=2,
            ffn_hidden_dim=1024,
            vocab_size=32768,
            max_seq_len=1024,
            total_params=10_000_000,
            active_params=10_000_000,
            mup_enabled=True,
        ),
        qat_profile=QatProfileMetadata(
            scheme="1.58-bit/BitLLM",
            weight_bits=1.58,
            quantization_levels=(-1, 0, 1),
            absmean_scaling=True,
            quantized_layer_count=4,
            quantized_params=8_000_000,
            export_digest="b" * 64,
        ),
        weights_sha256=weights_sha256,
        dataset_manifest_blake3="a" * 64,
        mup_coordinate_digest="c" * 64,
        shard_report_digest="d" * 64,
        arch_contract_digest="e" * 64,
        tokenizer_digest="f" * 64,
        seed=42,
    )
    signed = sign_model_artifact_manifest(
        manifest,
        private_key_hex=priv_hex,
        signer_id="arkhe-portable-signer",
        signed_at=1_760_000_000,
    )
    return signed, registry


# ---------------------------------------------------------------------------
# Teste consumidor obrigatório (Guardrail Mecânico #3)
# ---------------------------------------------------------------------------


def test_portable_templates_tokenizers_weights_fail_closed() -> None:
    """Teste consumidor fail-closed: bloqueia SSTI em .jinja/.j2, vocab.json truncado e .tflite corrompido."""
    validator = UnifiedPortableArtifactValidator()
    assert isinstance(validator, PortableArtifactValidator)

    ssti_payload = b"{{ ''.__class__.__mro__[1].__subclasses__() }}"
    truncated_vocab = b'{"<bos>": 0, "<eos>": 1, "arkhe": '
    corrupted_tflite = struct.pack("<I", 16) + b"BAD!" + b"\x00" * 16

    # 1. Rejeição direta fail-closed no validador unificado
    verdict_jinja = validator.validate_bytes(ssti_payload, artifact_name="prompt.jinja")
    assert verdict_jinja.passed is False
    assert verdict_jinja.artifact_format is PortableArtifactFormat.JINJA
    assert "ssti_forbidden" in verdict_jinja.reason

    verdict_j2 = validator.validate_bytes(ssti_payload, artifact_name="prompt.j2")
    assert verdict_j2.passed is False
    assert verdict_j2.artifact_format is PortableArtifactFormat.J2
    assert "ssti_forbidden" in verdict_j2.reason

    verdict_vocab = validator.validate_bytes(truncated_vocab, artifact_name="vocab.json")
    assert verdict_vocab.passed is False
    assert verdict_vocab.artifact_format is PortableArtifactFormat.VOCAB_JSON
    assert verdict_vocab.reason == "vocab_json_truncated_or_invalid"

    verdict_tflite = validator.validate_bytes(corrupted_tflite, artifact_name="model.tflite")
    assert verdict_tflite.passed is False
    assert verdict_tflite.artifact_format is PortableArtifactFormat.TFLITE
    assert verdict_tflite.reason == "tflite_invalid_magic"

    # 2. Integração fail-closed com verify_model_artifact_manifest
    valid_tflite = _make_valid_tflite()
    signed_manifest, key_registry = _make_signed_manifest(valid_tflite)

    valid_bundle = {
        "system.jinja": b"Ola {{ user_name | upper }}!",
        "chat.j2": b"{% if greeting %}{{ greeting }}{% endif %}",
        "task.prompt": b"---\nname: resumo\n---\nResuma {{ topic }}.",
        "rule.mdc": b"---\ndescription: Regra de seguranca\nalwaysApply: true\n---\n# Regra\nNunca exponha segredos.\n",
        "tokenizer.mtok": _make_valid_mtok_binary(["<bos>", "<eos>", "arkhe"]),
        "merges.txt": b"#version: 0.2\na r\nar k\n",
        "vocab.json": b'{"<bos>": 0, "<eos>": 1, "arkhe": 2}',
        "edge.tflite": valid_tflite,
        "head.keras": _make_valid_keras_zip(),
        "mobile.mlmodel": _make_valid_mlmodel(),
    }

    digest = verify_model_artifact_manifest(
        signed_manifest,
        key_registry=key_registry,
        weights_bytes=valid_tflite,
        weights_format=PortableArtifactFormat.TFLITE,
        portable_artifacts=valid_bundle,
    )
    assert len(digest) == 64

    # 3. Qualquer artefato malicioso/corrompido no manifesto deve falhar fechado
    for bad_name, bad_payload in (
        ("system.jinja", ssti_payload),
        ("chat.j2", ssti_payload),
        ("vocab.json", truncated_vocab),
        ("edge.tflite", corrupted_tflite),
    ):
        tampered_bundle = dict(valid_bundle)
        tampered_bundle[bad_name] = bad_payload
        with pytest.raises(ModelArtifactManifestError) as exc_info:
            verify_model_artifact_manifest(
                signed_manifest,
                key_registry=key_registry,
                weights_bytes=valid_tflite,
                weights_format=PortableArtifactFormat.TFLITE,
                portable_artifacts=tampered_bundle,
            )
        assert exc_info.value.reason.startswith("portable_artifact_rejected:")

    # 4. Pesos .tflite corrompidos diretamente em weights_bytes também falham fechado
    corrupted_manifest, corrupted_registry = _make_signed_manifest(corrupted_tflite)
    with pytest.raises(ModelArtifactManifestError) as exc_weights:
        verify_model_artifact_manifest(
            corrupted_manifest,
            key_registry=corrupted_registry,
            weights_bytes=corrupted_tflite,
            weights_format=PortableArtifactFormat.TFLITE,
        )
    assert exc_weights.value.reason == "portable_artifact_rejected:tflite_invalid_magic"


# ---------------------------------------------------------------------------
# Testes detalhados dos 10 formatos
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "payload",
    [
        b"{{ obj.__class__ }}",
        b"{{ obj.__subclasses__() }}",
        b"{{ fn.__globals__ }}",
        b"{{ cls.__mro__ }}",
        b"{{ os.system('id') }}",
        b"{{ subprocess.Popen(['id']) }}",
        b"{{ eval('1+1') }}",
        b"{{ exec('import os') }}",
        b"{{ open('/etc/passwd').read() }}",
        b"{{ '' | attr('__class__') }}",
        b"{{ obj['__globals__'] }}",
        b"{% import 'macros.jinja' as m %}{{ m.run() }}",
        b"{{ unclosed_var",
        b"{% if cond %}sem endif",
    ],
)
def test_jinja_and_j2_reject_ssti_and_malformed_syntax(payload: bytes) -> None:
    validator = UnifiedPortableArtifactValidator()
    for ext in ("template.jinja", "template.j2"):
        verdict = validator.validate_bytes(payload, artifact_name=ext)
        assert verdict.passed is False, f"Payload deveria ser rejeitado em {ext}: {payload!r}"


def test_real_repository_jinja_templates_pass_validator() -> None:
    validator = UnifiedPortableArtifactValidator()
    template_dir = REPO_ROOT / "templates" / "python-package" / "template"
    jinja_files = sorted(template_dir.rglob("*.jinja"))
    assert len(jinja_files) >= 3
    for path in jinja_files:
        verdict = validator.validate_path(path)
        assert verdict.passed is True, f"Template legítimo falhou: {path} -> {verdict}"
        assert verdict.artifact_format is PortableArtifactFormat.JINJA


def test_prompt_and_mdc_structural_validation() -> None:
    validator = UnifiedPortableArtifactValidator()

    # .prompt válido e inválidos
    assert validator.validate_bytes(b"Analise {{ item }}.", artifact_name="a.prompt").passed is True
    assert (
        validator.validate_bytes(
            b"---\nmodel: arkhe\n---\nResponda curto.", artifact_name="b.prompt"
        ).passed
        is True
    )
    assert (
        validator.validate_bytes(
            b"---\nmodel: arkhe\nsem fechamento", artifact_name="c.prompt"
        ).passed
        is False
    )
    assert (
        validator.validate_bytes(b"---\nmodel: arkhe\n---\n   \n", artifact_name="d.prompt").passed
        is False
    )
    assert (
        validator.validate_bytes(b"{{ ''.__class__.__mro__ }}", artifact_name="e.prompt").passed
        is False
    )

    # .mdc válido e inválidos
    valid_mdc = b"---\ndescription: Politica Arkhe\nalwaysApply: false\n---\n# Guia\nTexto.\n"
    assert validator.validate_bytes(valid_mdc, artifact_name="policy.mdc").passed is True
    assert validator.validate_bytes(b"# Sem frontmatter", artifact_name="bad1.mdc").passed is False
    assert (
        validator.validate_bytes(
            b"---\ndescription: x\nalwaysApply: talvez\n---\nCorpo", artifact_name="bad2.mdc"
        ).reason
        == "mdc_invalid_always_apply_flag"
    )
    assert (
        validator.validate_bytes(b"---\ndescription: x\n---\n   ", artifact_name="bad3.mdc").reason
        == "mdc_empty_body"
    )


def test_tokenizer_formats_mtok_merges_and_vocab_json() -> None:
    validator = UnifiedPortableArtifactValidator(
        limits=PortableArtifactLimits(max_vocab_entries=4, max_merges_entries=4, max_mtok_entries=4)
    )

    # .mtok binário e JSON
    valid_mtok_bin = _make_valid_mtok_binary(["<bos>", "a", "b"])
    assert validator.validate_bytes(valid_mtok_bin, artifact_name="tok.mtok").passed is True
    assert (
        validator.validate_bytes(valid_mtok_bin + b"\x00", artifact_name="tok.mtok").reason
        == "mtok_trailing_bytes"
    )
    assert validator.validate_bytes(valid_mtok_bin[:-2], artifact_name="tok.mtok").passed is False
    assert (
        validator.validate_bytes(b"NOPE12345678", artifact_name="tok.mtok").reason
        == "mtok_invalid_magic"
    )
    assert (
        validator.validate_bytes(
            json.dumps({"version": 1, "tokens": ["<bos>", "x"]}).encode("utf-8"),
            artifact_name="tok.mtok",
        ).passed
        is True
    )
    assert (
        validator.validate_bytes(
            json.dumps({"version": 1, "tokens": ["a", "a"]}).encode("utf-8"),
            artifact_name="tok.mtok",
        ).reason
        == "mtok_duplicate_token"
    )

    # merges.txt
    assert (
        validator.validate_bytes(b"#version: 0.2\na b\nc d\n", artifact_name="merges.txt").passed
        is True
    )
    assert (
        validator.validate_bytes(b"#badheader\na b\n", artifact_name="merges.txt").reason
        == "merges_txt_invalid_header"
    )
    assert (
        validator.validate_bytes(b"a b c\n", artifact_name="merges.txt").reason
        == "merges_txt_invalid_pair_line"
    )
    assert (
        validator.validate_bytes(b"a b\na b\n", artifact_name="merges.txt").reason
        == "merges_txt_duplicate_pair"
    )
    assert (
        validator.validate_bytes(b"a b\nc d\ne f\ng h\ni j\n", artifact_name="merges.txt").reason
        == "merges_txt_entry_limit_exceeded"
    )

    # vocab.json
    assert validator.validate_bytes(b'{"a": 0, "b": 1}', artifact_name="vocab.json").passed is True
    assert (
        validator.validate_bytes(b'{"a": true}', artifact_name="vocab.json").reason
        == "vocab_json_invalid_token_id_type"
    )
    assert (
        validator.validate_bytes(b'{"a": 0, "b": 0}', artifact_name="vocab.json").reason
        == "vocab_json_duplicate_token_id"
    )
    assert (
        validator.validate_bytes(b'{"a": 0, "b": 5}', artifact_name="vocab.json").reason
        == "vocab_json_token_id_out_of_range"
    )
    assert (
        validator.validate_bytes(b'{"a": 0, "a": 1}', artifact_name="vocab.json").reason
        == "vocab_json_duplicate_token"
    )
    assert (
        validator.validate_bytes(
            json.dumps({f"t{i}": i for i in range(5)}).encode("utf-8"),
            artifact_name="vocab.json",
        ).reason
        == "vocab_json_entry_limit_exceeded"
    )


def test_portable_weights_keras_and_mlmodel() -> None:
    validator = UnifiedPortableArtifactValidator()

    # .keras ZIP válido e HDF5 válido
    assert validator.validate_bytes(_make_valid_keras_zip(), artifact_name="m.keras").passed is True
    assert (
        validator.validate_bytes(_make_valid_keras_hdf5(), artifact_name="legacy.keras").passed
        is True
    )

    # .keras com pickle embutido (.pkl ou opcodes pickle), Lambda inseguro, path traversal ou magic inválido
    keras_with_pkl = _make_valid_keras_zip(extra_members={"evil.pkl": b"\x80\x04\x95\x00."})
    assert (
        validator.validate_bytes(keras_with_pkl, artifact_name="m.keras").reason
        == "keras_embedded_pickle_forbidden"
    )

    keras_with_pickle_bytes = _make_valid_keras_zip(
        extra_members={"payload.dat": b"\x80\x04cposix\nsystem\n."}
    )
    assert (
        validator.validate_bytes(keras_with_pickle_bytes, artifact_name="m.keras").reason
        == "keras_embedded_pickle_forbidden"
    )

    keras_with_traversal = _make_valid_keras_zip(extra_members={"../escape.txt": b"boom"})
    assert (
        validator.validate_bytes(keras_with_traversal, artifact_name="m.keras").reason
        == "keras_zip_path_traversal"
    )

    hdf5_with_pickle = _make_valid_keras_hdf5() + b"cposix\nsystem\n"
    assert (
        validator.validate_bytes(hdf5_with_pickle, artifact_name="legacy.keras").reason
        == "keras_embedded_pickle_forbidden"
    )

    buf_lambda = io.BytesIO()
    with zipfile.ZipFile(buf_lambda, "w") as zf:
        zf.writestr("config.json", json.dumps({"class_name": "Lambda", "config": {}}))
    assert (
        validator.validate_bytes(buf_lambda.getvalue(), artifact_name="lambda.keras").reason
        == "keras_unsafe_lambda_or_module_forbidden"
    )
    assert (
        validator.validate_bytes(b"NOT_KERAS", artifact_name="bad.keras").reason
        == "keras_invalid_container_magic"
    )

    # .mlmodel Protobuf válido e corrompidos
    assert validator.validate_bytes(_make_valid_mlmodel(), artifact_name="m.mlmodel").passed is True
    # Wire type inválido (3 = start group deprecated)
    assert (
        validator.validate_bytes(b"\x0b\x00", artifact_name="bad_wire.mlmodel").reason
        == "mlmodel_invalid_protobuf_wire_type"
    )
    # Sem specificationVersion (apenas campo 2)
    assert (
        validator.validate_bytes(b"\x12\x00", artifact_name="no_spec.mlmodel").reason
        == "mlmodel_missing_specification_version"
    )
    # Comprimento truncado no campo 2
    assert (
        validator.validate_bytes(b"\x08\x05\x12\x20abc", artifact_name="trunc.mlmodel").reason
        == "mlmodel_protobuf_truncated_bytes"
    )


def test_unknown_format_and_manifest_digest_mismatch_fail_closed(tmp_path: Path) -> None:
    validator = UnifiedPortableArtifactValidator()

    unknown = validator.validate_bytes(b"abc", artifact_name="weights.pkl")
    assert unknown.passed is False
    assert unknown.artifact_format is None
    assert unknown.reason == "unsupported_or_unknown_artifact_format"

    missing = validator.validate_path(tmp_path / "does_not_exist.tflite")
    assert missing.passed is False
    assert missing.reason == "artifact_file_not_found"

    with pytest.raises(PortableArtifactValidationError) as exc_err:
        validate_portable_artifact(b"corrupt", artifact_format=PortableArtifactFormat.TFLITE)
    assert exc_err.value.reason == "tflite_truncated_header"

    vocab_bytes = b'{"a": 0}'
    verdicts = validate_manifest_portable_artifacts(
        {"vocab.json": vocab_bytes},
        expected_digests={"vocab.json": hashlib.sha256(vocab_bytes).hexdigest()},
    )
    assert len(verdicts) == 1
    assert isinstance(verdicts[0], ValidationVerdict)
    assert verdicts[0].to_canonical_dict()["passed"] is True

    with pytest.raises(ModelArtifactManifestError) as exc_digest:
        validate_manifest_portable_artifacts(
            {"vocab.json": vocab_bytes},
            expected_digests={"vocab.json": "1" * 64},
        )
    assert exc_digest.value.reason == "portable_artifact_digest_mismatch"


def test_portable_validator_delegates_jinja_ssti_guard_and_blocks_dynamic_subscripts(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Teste consumidor obrigatório: falha se portable_artifact_validator deixar de delegar ao jinja_ssti_guard."""
    from arkhe_runtime import jinja_ssti_guard

    validator = UnifiedPortableArtifactValidator()
    poc_payloads = (
        b"{{ ''[['__', 'class', '__']|join] }}",
        b"{{ ''['_' * 2 ~ 'class' ~ '_' * 2] }}",
        b"{{ ''['%sclass%s' % ('__', '__')] }}",
        b"{{ ''['XXclassXX'|replace('X', '_')] }}",
        b"{% set u = '_' %}{% set c = u ~ u ~ 'class' ~ u ~ u %}{{ ''[c] }}",
        (
            b"{% set u = '_' %}{% set c = u ~ u ~ 'class' ~ u ~ u %}"
            b"{% set m = u ~ u ~ 'mro' ~ u ~ u %}{% set s = u ~ u ~ 'subclasses' ~ u ~ u %}"
            b"{{ ''[c][m][1][s]() }}"
        ),
    )

    for payload in poc_payloads:
        for artifact_name in ("poc.jinja", "poc.j2", "poc.prompt"):
            verdict = validator.validate_bytes(payload, artifact_name=artifact_name)
            assert verdict.passed is False, (
                f"Vetor SSTI dinâmico deveria ser bloqueado em {artifact_name}: {payload!r}"
            )

    # Verifica delegação efetiva para a fonte canônica `jinja_ssti_guard.validate_jinja_template`
    delegated_calls: list[str] = []
    real_validate = jinja_ssti_guard.validate_jinja_template

    def _spy_validate(content: str | bytes, **kwargs: object) -> object:
        delegated_calls.append(str(kwargs.get("source_name", "")))
        return real_validate(content, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(jinja_ssti_guard, "validate_jinja_template", _spy_validate)
    verdict_ok = validator.validate_bytes(b"Ola {{ user_name | upper }}!", artifact_name="ok.jinja")
    assert verdict_ok.passed is True
    assert delegated_calls == ["ok.jinja"]


def test_portable_validator_rejects_duplicate_nfc_keys_and_non_finite_json_fail_closed() -> None:
    """Rejeita chaves duplicadas/colisão NFC, NaN/Infinity e garante guarda AST em json.loads (F0.1/F0.2)."""
    # (a) .keras com chave duplicada mascarando Lambda + constante não finita NaN
    keras_buf = io.BytesIO()
    with zipfile.ZipFile(keras_buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(
            "config.json",
            b'{"class_name": "Lambda", "class_name": "Dense", "lr": NaN}',
        )
        zf.writestr("metadata.json", b'{"keras_version": "3.0.0"}')
        zf.writestr("model.weights.h5", HDF5_MAGIC_BYTES + bytes([0]) + b"\x00" * 47)
    keras_verdict = validate_portable_artifact(
        keras_buf.getvalue(), artifact_name="bypass.keras", raise_on_failure=False
    )
    assert keras_verdict.passed is False
    assert keras_verdict.reason == "keras_invalid_config_json"

    # Também rejeita .keras apenas com chave duplicada mascarando Lambda (sem NaN)
    keras_dup_buf = io.BytesIO()
    with zipfile.ZipFile(keras_dup_buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(
            "config.json",
            b'{"class_name": "Lambda", "class_name": "Dense", "config": {}}',
        )
        zf.writestr("metadata.json", b'{"keras_version": "3.0.0"}')
        zf.writestr("model.weights.h5", HDF5_MAGIC_BYTES + bytes([0]) + b"\x00" * 47)
    keras_dup_verdict = validate_portable_artifact(
        keras_dup_buf.getvalue(), artifact_name="dup_lambda.keras", raise_on_failure=False
    )
    assert keras_dup_verdict.passed is False
    assert keras_dup_verdict.reason == "keras_invalid_config_json"

    # (b) vocab.json com colisão Unicode NFC ("caf\u00e9" vs "cafe\u0301") e NaN
    vocab_nfc_bytes = b'{"caf\\u00e9": 0, "cafe\\u0301": 1}'
    vocab_nfc_verdict = validate_portable_artifact(
        vocab_nfc_bytes, artifact_name="vocab.json", raise_on_failure=False
    )
    assert vocab_nfc_verdict.passed is False
    assert vocab_nfc_verdict.reason == "vocab_json_duplicate_token"

    vocab_nan_bytes = b'{"ok": 0, "bad": NaN}'
    vocab_nan_verdict = validate_portable_artifact(
        vocab_nan_bytes, artifact_name="vocab.json", raise_on_failure=False
    )
    assert vocab_nan_verdict.passed is False

    # (c) .mtok JSON com NaN, Infinity e colisão NFC
    mtok_nan_bytes = b'{"version": 1, "tokens": ["a"], "scale": NaN}'
    mtok_nan_verdict = validate_portable_artifact(
        mtok_nan_bytes, artifact_name="tok_nan.mtok", raise_on_failure=False
    )
    assert mtok_nan_verdict.passed is False
    assert mtok_nan_verdict.reason == "mtok_invalid_json"

    mtok_inf_bytes = b'{"version": 1, "tokens": ["a"], "scale": Infinity}'
    mtok_inf_verdict = validate_portable_artifact(
        mtok_inf_bytes, artifact_name="tok_inf.mtok", raise_on_failure=False
    )
    assert mtok_inf_verdict.passed is False
    assert mtok_inf_verdict.reason == "mtok_invalid_json"

    mtok_nfc_bytes = b'{"version": 1, "tokens": ["a"], "caf\\u00e9": 1, "cafe\\u0301": 2}'
    mtok_nfc_verdict = validate_portable_artifact(
        mtok_nfc_bytes, artifact_name="tok_nfc.mtok", raise_on_failure=False
    )
    assert mtok_nfc_verdict.passed is False
    assert mtok_nfc_verdict.reason == "mtok_invalid_json"

    # (c2) Overflow IEEE-754 (1e309 / -1e309) e lone surrogates (\ud800) em .keras, vocab.json e .mtok
    for bad_cfg in (
        b'{"class_name": "Dense", "lr": 1e309}',
        b'{"class_name": "Dense", "lr": -1e309}',
        b'{"class_name": "Dense", "note": "\\ud800"}',
    ):
        keras_bad_buf = io.BytesIO()
        with zipfile.ZipFile(keras_bad_buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("config.json", bad_cfg)
            zf.writestr("metadata.json", b'{"keras_version": "3.0.0"}')
            zf.writestr("model.weights.h5", HDF5_MAGIC_BYTES + bytes([0]) + b"\x00" * 47)
        keras_bad_verdict = validate_portable_artifact(
            keras_bad_buf.getvalue(), artifact_name="f01_bad.keras", raise_on_failure=False
        )
        assert keras_bad_verdict.passed is False
        assert keras_bad_verdict.reason == "keras_invalid_config_json"

    for bad_vocab in (
        b'{"ok": 0, "overflow": 1e309}',
        b'{"ok": 0, "overflow_neg": -1e309}',
        b'{"ok": 0, "bad": "\\ud800"}',
        b'{"\\ud800": 0}',
    ):
        vocab_bad_verdict = validate_portable_artifact(
            bad_vocab, artifact_name="vocab.json", raise_on_failure=False
        )
        assert vocab_bad_verdict.passed is False
        assert vocab_bad_verdict.reason == "vocab_json_truncated_or_invalid"

    for bad_mtok in (
        b'{"version": 1, "tokens": ["a"], "scale": 1e309}',
        b'{"version": 1, "tokens": ["a"], "scale": -1e309}',
        b'{"version": 1, "tokens": ["\\ud800"]}',
    ):
        mtok_bad_verdict = validate_portable_artifact(
            bad_mtok, artifact_name="tok_f01.mtok", raise_on_failure=False
        )
        assert mtok_bad_verdict.passed is False
        assert mtok_bad_verdict.reason == "mtok_invalid_json"

    # (d) Guarda AST: nenhum json.loads nos validadores pode omitir parse_constant, parse_float ou object_pairs_hook
    target_modules = (
        REPO_ROOT / "cognition/arkhe-runtime/arkhe_runtime/portable_artifact_validator.py",
        REPO_ROOT / "cognition/arkhe-runtime/arkhe_runtime/artifact_security_validation.py",
    )
    for module_path in target_modules:
        tree = ast.parse(module_path.read_text(encoding="utf-8"), filename=str(module_path))
        json_loads_calls = [
            node
            for node in ast.walk(tree)
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "loads"
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id == "json"
        ]
        assert json_loads_calls, f"Esperado ao menos um json.loads em {module_path.name}"
        for call in json_loads_calls:
            kw_map = {kw.arg: kw.value for kw in call.keywords if kw.arg is not None}
            for required_kw in ("parse_constant", "parse_float", "object_pairs_hook"):
                assert required_kw in kw_map, (
                    f"{module_path.name}:{call.lineno} chama json.loads sem {required_kw}"
                )
                kw_val = kw_map[required_kw]
                assert not (isinstance(kw_val, ast.Constant) and kw_val.value is None), (
                    f"{module_path.name}:{call.lineno} passa {required_kw}=None em json.loads"
                )
