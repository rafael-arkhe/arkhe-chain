"""Public HF integration API, imported lazily from its implementations.

Callers outside this package import from here; package internals import directly
from their sibling modules.
"""

from importlib import import_module
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from deepinfer.hugging_face.config import load_hf_model_config as load_hf_model_config
    from deepinfer.hugging_face.loading import MODEL_DIGEST_DOMAIN as MODEL_DIGEST_DOMAIN
    from deepinfer.hugging_face.loading import ModelDigestError as ModelDigestError
    from deepinfer.hugging_face.loading import UnsafePickleArtifactError as UnsafePickleArtifactError
    from deepinfer.hugging_face.loading import assert_not_pickle_artifact as assert_not_pickle_artifact
    from deepinfer.hugging_face.loading import assert_not_pickle_file as assert_not_pickle_file
    from deepinfer.hugging_face.loading import compute_hf_model_digest as compute_hf_model_digest
    from deepinfer.hugging_face.loading import cover_tied_parameters as cover_tied_parameters
    from deepinfer.hugging_face.loading import normalize_expected_model_digest as normalize_expected_model_digest
    from deepinfer.hugging_face.loading import prepare_hf_coverage as prepare_hf_coverage
    from deepinfer.hugging_face.loading import validate_hf_shapes as validate_hf_shapes
    from deepinfer.hugging_face.loading import verify_hf_model_digest as verify_hf_model_digest
    from deepinfer.hugging_face.parameters import model_params as model_params
    from deepinfer.hugging_face.processor import build_mm_processor as build_mm_processor
    from deepinfer.hugging_face.processor import load_processor_config as load_processor_config
    from deepinfer.hugging_face.tokenizer import get_hf_tokenizer as get_hf_tokenizer
    from deepinfer.hugging_face.weights import HFCoverage as HFCoverage
    from deepinfer.hugging_face.weights import load_covered_params as load_covered_params
    from deepinfer.hugging_face.weights import log_load_phase as log_load_phase

_EXPORTS = {
    "HFCoverage": "weights",
    "MODEL_DIGEST_DOMAIN": "loading",
    "ModelDigestError": "loading",
    "UnsafePickleArtifactError": "loading",
    "assert_not_pickle_artifact": "loading",
    "assert_not_pickle_file": "loading",
    "build_mm_processor": "processor",
    "compute_hf_model_digest": "loading",
    "cover_tied_parameters": "loading",
    "get_hf_tokenizer": "tokenizer",
    "load_covered_params": "weights",
    "load_hf_model_config": "config",
    "load_processor_config": "processor",
    "log_load_phase": "weights",
    "model_params": "parameters",
    "normalize_expected_model_digest": "loading",
    "prepare_hf_coverage": "loading",
    "validate_hf_shapes": "loading",
    "verify_hf_model_digest": "loading",
}

__all__ = list(_EXPORTS)


def __getattr__(name: str) -> Any:
    if name not in _EXPORTS:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    value = getattr(import_module(f"{__name__}.{_EXPORTS[name]}"), name)
    globals()[name] = value
    return value


def __dir__() -> list[str]:
    return sorted(set(globals()) | set(__all__))
