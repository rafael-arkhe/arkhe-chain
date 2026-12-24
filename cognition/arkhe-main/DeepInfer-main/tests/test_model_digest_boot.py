"""Testes de regressão de consumidor para verificação estática de digest do modelo no boot (`--expected-model-digest`).

Escopo (Alternativa Rank 2): valida exclusivamente a integridade estática no boot/carregamento
inicial do checkpoint HF, sem rastreamento por inferência de `active_adapters` nem
`memory_patch_guard_enabled`.
"""

from __future__ import annotations

import json
import os
import pickle
import sys
import types
from contextlib import nullcontext
from pathlib import Path
from typing import Any

import pytest

# Permite importar os módulos DeepInfer em hosts somente CPU sem torch/safetensors.
if "torch" not in sys.modules:
    try:
        import torch  # noqa: F401
    except ImportError:
        _torch_stub = types.ModuleType("torch")
        _torch_stub.bfloat16 = "bfloat16"
        _torch_stub.float32 = "float32"
        _torch_stub.float8_e4m3fn = "float8_e4m3fn"
        _torch_stub.float8_e8m0fnu = "float8_e8m0fnu"
        _torch_stub.float16 = "float16"
        _torch_stub.float64 = "float64"
        _torch_stub.uint8 = "uint8"
        _torch_stub.int8 = "int8"
        _torch_stub.int16 = "int16"
        _torch_stub.int32 = "int32"
        _torch_stub.int64 = "int64"
        _torch_stub.bool = "bool"
        _torch_stub.dtype = object
        _torch_stub.Tensor = object
        _torch_stub.nn = types.SimpleNamespace(Module=object, Parameter=object)
        _torch_stub.distributed = types.ModuleType("torch.distributed")
        _torch_stub.distributed.ProcessGroup = object
        _torch_stub.cuda = types.SimpleNamespace(is_initialized=lambda: False)
        _torch_stub.get_default_dtype = lambda: "bfloat16"
        _torch_stub.set_default_dtype = lambda _dtype: None
        _torch_stub.device = lambda _dev: nullcontext()
        sys.modules["torch"] = _torch_stub
        sys.modules["torch.nn"] = _torch_stub.nn
        sys.modules["torch.distributed"] = _torch_stub.distributed

if "safetensors" not in sys.modules:
    try:
        import safetensors  # noqa: F401
    except ImportError:
        _st_stub = types.ModuleType("safetensors")
        _st_stub.safe_open = object
        sys.modules["safetensors"] = _st_stub

if "deepinfer.model_executor.models" not in sys.modules and not hasattr(sys.modules["torch"], "__file__"):
    _models_stub = types.ModuleType("deepinfer.model_executor.models")
    _models_stub.ModelRegistry = types.SimpleNamespace(load_model_cls=lambda _arch: None, get_supported_archs=lambda: [])
    sys.modules["deepinfer.model_executor.models"] = _models_stub

if "deepinfer.model_executor.parallel_utils.parallel_state" not in sys.modules and not hasattr(sys.modules["torch"], "__file__"):
    _ps_stub = types.ModuleType("deepinfer.model_executor.parallel_utils.parallel_state")
    _ps_stub.PG = types.SimpleNamespace(expert_parallel_group=lambda: None, context_parallel_group=lambda: None)
    sys.modules["deepinfer.model_executor.parallel_utils.parallel_state"] = _ps_stub

if "deepinfer.model_executor.eplb" not in sys.modules and not hasattr(sys.modules["torch"], "__file__"):
    _eplb_stub = types.ModuleType("deepinfer.model_executor.eplb")
    _eplb_stub.resolve_num_extra_experts = lambda _n, m, _ep: m
    sys.modules["deepinfer.model_executor.eplb"] = _eplb_stub

from deepinfer import AttrDict, environ
from deepinfer.config import ModelConfig
from deepinfer.engine.arg_utils import EngineArgs
from deepinfer.hugging_face import (
    ModelDigestError,
    compute_hf_model_digest,
    normalize_expected_model_digest,
    verify_hf_model_digest,
)
from deepinfer.model_executor import model_loader


def _write_indexed_checkpoint(root: Path) -> Path:
    ckpt = root / "hf_ckpt"
    ckpt.mkdir(parents=True, exist_ok=True)
    (ckpt / "config.json").write_text(
        json.dumps({"architectures": ["DeepseekV4ForCausalLM"], "vocab_size": 1024}),
        encoding="utf-8",
    )
    (ckpt / "model-00001-of-00002.safetensors").write_bytes(b"SHARD_ONE_WEIGHTS_V1")
    (ckpt / "model-00002-of-00002.safetensors").write_bytes(b"SHARD_TWO_WEIGHTS_V1")
    (ckpt / "model.safetensors.index.json").write_text(
        json.dumps(
            {
                "metadata": {"total_size": 40},
                "weight_map": {
                    "model.embed_tokens.weight": "model-00001-of-00002.safetensors",
                    "lm_head.weight": "model-00002-of-00002.safetensors",
                },
            }
        ),
        encoding="utf-8",
    )
    return ckpt


def _stub_model_cfg() -> AttrDict:
    return AttrDict(
        {
            "architecture": "DeepseekV4ForCausalLM",
            "gpt": AttrDict({"vocab_size": 1024}),
            "vl_aligner": AttrDict({}),
        }
    )


def test_normalize_expected_model_digest_accepts_valid_and_rejects_malformed() -> None:
    raw = "A" * 64
    assert normalize_expected_model_digest(raw) == "a" * 64
    assert normalize_expected_model_digest(f"SHA256:{raw}") == "a" * 64
    assert normalize_expected_model_digest(f"sha256:{'0f' * 32}") == "0f" * 32

    for bad in ("", "   ", "abc", "g" * 64, "a" * 63, "a" * 65, f"md5:{'a' * 64}", f" {'a' * 64}"):
        with pytest.raises(ModelDigestError, match="FAIL_CLOSED"):
            normalize_expected_model_digest(bad)


def test_compute_and_verify_indexed_and_single_shard_checkpoints(tmp_path: Path) -> None:
    ckpt = _write_indexed_checkpoint(tmp_path)
    digest_a = compute_hf_model_digest(ckpt)
    digest_b = compute_hf_model_digest(ckpt)
    assert len(digest_a) == 64
    assert digest_a == digest_b
    assert verify_hf_model_digest(ckpt, f"sha256:{digest_a.upper()}") == digest_a

    # Checkpoint de shard único sem model.safetensors.index.json.
    single = tmp_path / "single_ckpt"
    single.mkdir()
    (single / "config.json").write_text("{}", encoding="utf-8")
    (single / "model.safetensors").write_bytes(b"SINGLE_SHARD_BYTES")
    single_digest = compute_hf_model_digest(single)
    assert verify_hf_model_digest(single, single_digest) == single_digest


def test_verify_hf_model_digest_fails_closed_on_tampering(tmp_path: Path) -> None:
    ckpt = _write_indexed_checkpoint(tmp_path)
    expected = compute_hf_model_digest(ckpt)

    # Adultera 1 byte em um shard.
    shard1 = ckpt / "model-00001-of-00002.safetensors"
    orig = shard1.read_bytes()
    shard1.write_bytes(orig[:-1] + b"X")
    with pytest.raises(ModelDigestError, match="FAIL_CLOSED"):
        verify_hf_model_digest(ckpt, expected)

    # Restaura shard e adultera config.json.
    shard1.write_bytes(orig)
    assert verify_hf_model_digest(ckpt, expected) == expected
    (ckpt / "config.json").write_text('{"architectures":["Tampered"]}', encoding="utf-8")
    with pytest.raises(ModelDigestError, match="FAIL_CLOSED"):
        verify_hf_model_digest(ckpt, expected)


def test_compute_hf_model_digest_rejects_traversal_symlink_escape_and_missing_shards(tmp_path: Path) -> None:
    outside = tmp_path / "outside.safetensors"
    outside.write_bytes(b"OUTSIDE_SECRET")

    # 1. Path traversal em weight_map.
    trav = tmp_path / "trav"
    trav.mkdir()
    (trav / "config.json").write_text("{}", encoding="utf-8")
    (trav / "model.safetensors.index.json").write_text(
        json.dumps({"weight_map": {"w": "../outside.safetensors"}}),
        encoding="utf-8",
    )
    with pytest.raises(ModelDigestError, match="FAIL_CLOSED"):
        compute_hf_model_digest(trav)

    # 2. Symlink escape em shard.
    sym = tmp_path / "sym"
    sym.mkdir()
    (sym / "config.json").write_text("{}", encoding="utf-8")
    os.symlink(outside, sym / "evil.safetensors")
    (sym / "model.safetensors.index.json").write_text(
        json.dumps({"weight_map": {"w": "evil.safetensors"}}),
        encoding="utf-8",
    )
    with pytest.raises(ModelDigestError, match="FAIL_CLOSED"):
        compute_hf_model_digest(sym)

    # 3. Diretório sem index e sem shards .safetensors.
    empty = tmp_path / "empty_weights"
    empty.mkdir()
    (empty / "config.json").write_text("{}", encoding="utf-8")
    with pytest.raises(ModelDigestError, match="FAIL_CLOSED"):
        compute_hf_model_digest(empty)


def test_model_config_enforces_boot_digest_and_env_fallback(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ckpt = _write_indexed_checkpoint(tmp_path)
    expected = compute_hf_model_digest(ckpt)

    load_cfg_calls = 0

    def fake_load_model_config(_model: str) -> AttrDict:
        nonlocal load_cfg_calls
        load_cfg_calls += 1
        return _stub_model_cfg()

    monkeypatch.setattr("deepinfer.config.load_model_config", fake_load_model_config)
    monkeypatch.delenv("DEEPINFER_EXPECTED_MODEL_DIGEST", raising=False)
    environ.rearm("DEEPINFER_EXPECTED_MODEL_DIGEST")

    # 1. Sem expected_model_digest -> compatibilidade preservada.
    cfg_plain = ModelConfig(str(ckpt), str(ckpt), False, "auto", 0, 4)
    assert cfg_plain.expected_model_digest is None
    assert cfg_plain.verified_model_digest is None
    assert load_cfg_calls == 1

    # 2. Com expected_model_digest válido -> aprovado no boot.
    cfg_ok = ModelConfig(str(ckpt), str(ckpt), False, "auto", 0, 4, expected_model_digest=f"sha256:{expected}")
    assert cfg_ok.expected_model_digest == expected
    assert cfg_ok.verified_model_digest == expected
    assert load_cfg_calls == 2

    # 3. Com digest divergente -> falha fail-closed ANTES de load_model_config.
    wrong = "0" * 64 if expected != "0" * 64 else "1" * 64
    with pytest.raises(ModelDigestError, match="FAIL_CLOSED"):
        ModelConfig(str(ckpt), str(ckpt), False, "auto", 0, 4, expected_model_digest=wrong)
    assert load_cfg_calls == 2

    # 4. Combinação com load_format='dummy' é recusada em modo fail-closed.
    with pytest.raises(ModelDigestError, match="FAIL_CLOSED"):
        ModelConfig(str(ckpt), str(ckpt), False, "dummy", 0, 4, expected_model_digest=expected)
    assert load_cfg_calls == 2

    # 5. Fallback via variável de ambiente DEEPINFER_EXPECTED_MODEL_DIGEST.
    monkeypatch.setenv("DEEPINFER_EXPECTED_MODEL_DIGEST", expected)
    environ.rearm("DEEPINFER_EXPECTED_MODEL_DIGEST")
    cfg_env = ModelConfig(str(ckpt), str(ckpt), False, "auto", 0, 4)
    assert cfg_env.verified_model_digest == expected
    assert load_cfg_calls == 3

    # 6. Desserialização no worker (__setstate__) revalida digest contra adulteração.
    blob = pickle.dumps(cfg_ok)
    (ckpt / "model-00002-of-00002.safetensors").write_bytes(b"TAMPERED_BEFORE_WORKER_UNPICKLE")
    with pytest.raises(ModelDigestError, match="FAIL_CLOSED"):
        pickle.loads(blob)

    monkeypatch.delenv("DEEPINFER_EXPECTED_MODEL_DIGEST", raising=False)
    environ.rearm("DEEPINFER_EXPECTED_MODEL_DIGEST")


def test_engine_args_and_get_model_enforce_static_boot_digest(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ckpt = _write_indexed_checkpoint(tmp_path)
    expected = compute_hf_model_digest(ckpt)

    monkeypatch.delenv("DEEPINFER_EXPECTED_MODEL_DIGEST", raising=False)
    environ.rearm("DEEPINFER_EXPECTED_MODEL_DIGEST")
    monkeypatch.setattr("deepinfer.config.load_model_config", lambda _m: _stub_model_cfg())

    # Simula ModelMetadata leve para testar EngineArgs.create_engine_configs().
    fake_meta_mod = types.ModuleType("deepinfer.model_executor.model_metadata_utils")

    class _FakeModelMetadata:
        def __init__(self, _gpt: Any) -> None:
            self.resolved_tokens_per_block = 64
            self.engram_enabled = False

    fake_meta_mod.ModelMetadata = _FakeModelMetadata
    monkeypatch.setitem(sys.modules, "deepinfer.model_executor.model_metadata_utils", fake_meta_mod)

    engine_args = EngineArgs(
        model=str(ckpt),
        max_num_seqs=4,
        max_model_len=4096,
        expected_model_digest=expected,
    )
    model_cfg, _, _, _ = engine_args.create_engine_configs()
    assert model_cfg.verified_model_digest == expected

    # get_model rejeita skip_load=True quando expected_model_digest está ativo.
    with pytest.raises(ModelDigestError, match="FAIL_CLOSED"):
        model_loader.get_model(model_cfg, skip_load=True)

    # get_model revalida antes de chamar model_class.load_model.
    load_model_calls = 0

    class _FakeLoadedModel:
        def named_parameters(self) -> list[tuple[str, Any]]:
            return []

        def eval(self) -> _FakeLoadedModel:
            return self

        def requires_grad_(self, _flag: bool) -> _FakeLoadedModel:
            return self

    class _FakeModelCls:
        @staticmethod
        def load_model(_path: str, _cfg: Any, _skip: bool) -> _FakeLoadedModel:
            nonlocal load_model_calls
            load_model_calls += 1
            return _FakeLoadedModel()

    monkeypatch.setattr(model_loader, "_get_model_architecture", lambda _cfg: _FakeModelCls)
    loaded = model_loader.get_model(model_cfg, skip_load=False)
    assert isinstance(loaded, _FakeLoadedModel)
    assert load_model_calls == 1

    # Se o checkpoint mudar entre ModelConfig e get_model, get_model falha fechado antes de carregar.
    (ckpt / "model-00001-of-00002.safetensors").write_bytes(b"TAMPERED_BETWEEN_INIT_AND_LOAD")
    with pytest.raises(ModelDigestError, match="FAIL_CLOSED"):
        model_loader.get_model(model_cfg, skip_load=False)
    assert load_model_calls == 1


def test_cli_entrypoints_declare_expected_model_digest_flag() -> None:
    repo_root = Path(__file__).resolve().parent.parent
    for rel in ("examples/offline_inference.py", "examples/benchmark.py", "eval/run_eval.py"):
        content = (repo_root / rel).read_text(encoding="utf-8")
        assert '"--expected-model-digest"' in content, f"{rel} deve expor a flag --expected-model-digest"
        assert "expected_model_digest=args.expected_model_digest" in content, f"{rel} deve propagar args.expected_model_digest"


class _PickleExploit:
    def __reduce__(self) -> tuple[object, tuple[str]]:
        return (os.system, ("echo should-never-execute",))


def test_model_loaders_reject_pickle_extension_and_disguised_magic_bytes(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Teste consumidor que falha ao remover o controle anti-pickle de `model_loader.get_model`."""
    from deepinfer.hugging_face import UnsafePickleArtifactError

    load_model_calls = 0

    class _FakeLoadedModel:
        def named_parameters(self) -> list[tuple[str, Any]]:
            return []

        def eval(self) -> _FakeLoadedModel:
            return self

        def requires_grad_(self, _flag: bool) -> _FakeLoadedModel:
            return self

    class _FakeModelCls:
        @staticmethod
        def load_model(_path: str, _cfg: Any, _skip: bool) -> _FakeLoadedModel:
            nonlocal load_model_calls
            load_model_calls += 1
            return _FakeLoadedModel()

    monkeypatch.setattr(model_loader, "_get_model_architecture", lambda _cfg: _FakeModelCls)

    def _cfg_for(model_path: Path) -> Any:
        return types.SimpleNamespace(
            model=str(model_path),
            expected_model_digest=None,
            verified_model_digest=None,
            architecture="DeepseekV4ForCausalLM",
            dtype="bfloat16",
            model_cfg=_stub_model_cfg(),
        )

    # 1. Arquivo `.pkl` / `.pickle` direto ou dentro de diretório de checkpoint falha antes de load_model.
    for ext in (".pkl", ".pickle"):
        bad_file = tmp_path / f"weights{ext}"
        bad_file.write_bytes(b"not-pickle-bytes")
        with pytest.raises(UnsafePickleArtifactError, match="FAIL_CLOSED"):
            model_loader.get_model(_cfg_for(bad_file), skip_load=False)

        ckpt_dir = tmp_path / f"ckpt_{ext.lstrip('.')}"
        ckpt_dir.mkdir()
        (ckpt_dir / "config.json").write_text('{"vocab_size": 1024}', encoding="utf-8")
        (ckpt_dir / f"shard{ext}").write_bytes(b"not-pickle-bytes")
        with pytest.raises(UnsafePickleArtifactError, match="FAIL_CLOSED"):
            model_loader.get_model(_cfg_for(ckpt_dir), skip_load=False)

    # 2. Payloads pickle (protocolos 0–5) renomeados como `.bin` ou `.pt` falham fechado.
    for proto in range(6):
        payload = pickle.dumps(_PickleExploit(), protocol=proto)
        for disguised_name in (f"weights_p{proto}.bin", f"weights_p{proto}.pt"):
            disguised_file = tmp_path / disguised_name
            disguised_file.write_bytes(payload)
            with pytest.raises(UnsafePickleArtifactError, match="FAIL_CLOSED"):
                model_loader.get_model(_cfg_for(disguised_file), skip_load=False)

            ckpt_dir = tmp_path / f"ckpt_disguised_{proto}_{disguised_file.suffix.lstrip('.')}"
            ckpt_dir.mkdir()
            (ckpt_dir / "config.json").write_text('{"vocab_size": 1024}', encoding="utf-8")
            (ckpt_dir / disguised_name).write_bytes(payload)
            with pytest.raises(UnsafePickleArtifactError, match="FAIL_CLOSED"):
                model_loader.get_model(_cfg_for(ckpt_dir), skip_load=False)

    assert load_model_calls == 0, "load_model jamais deve ser chamado para artefatos pickle"

    # 3. Controle positivo: diretório safetensors válido passa pela guarda e chama load_model.
    valid_ckpt = _write_indexed_checkpoint(tmp_path / "valid_case")
    loaded = model_loader.get_model(_cfg_for(valid_ckpt), skip_load=False)
    assert isinstance(loaded, _FakeLoadedModel)
    assert load_model_calls == 1


def test_compute_hf_model_digest_rejects_pickle_extension_and_magic_protocols_0_to_5(tmp_path: Path) -> None:
    """Teste negativo consumidor: bloqueia .pkl/.pickle por extensão e por magic bytes 0–5 no loader HF."""
    # 1. Arquivo .pkl presente no diretório do checkpoint -> rejeição fail-closed.
    ckpt_ext = _write_indexed_checkpoint(tmp_path / "ckpt_with_pkl")
    (ckpt_ext / "rogue.pkl").write_bytes(b"not_even_pickle")
    with pytest.raises(ModelDigestError, match="FAIL_CLOSED"):
        compute_hf_model_digest(ckpt_ext)

    # 2. Payload pickle protocolos 0–5 disfarçado como shard .safetensors -> rejeição fail-closed.
    for proto in (0, 1, 2, 3, 4, 5):
        ckpt_magic = _write_indexed_checkpoint(tmp_path / f"ckpt_magic_p{proto}")
        (ckpt_magic / "model-00001-of-00002.safetensors").write_bytes(
            pickle.dumps({"malicious": True}, protocol=proto)
        )
        with pytest.raises(ModelDigestError, match="FAIL_CLOSED"):
            compute_hf_model_digest(ckpt_magic)
