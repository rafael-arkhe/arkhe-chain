"""Gerador e verificador de certificados de abstração neural para checkpoints RSIState.

Calcula cotas espectrais, constante de Lipschitz de duas camadas ``tanh`` (``R_operator``),
envelopes de propagação de intervalos (IBP) em bola L2 (via desigualdade de Cauchy-Schwarz)
e testemunha de deriva de meta-gradiente sem alterar a trajetória numérica de treinamento.

Vincula criptograficamente cada certificado aos tensores do checkpoint ``.npz`` via BLAKE3
e valida os limites quantizados (escala ``1e6``) em modo fail-closed no kernel Lean 4
``AGIKernel.validateNeuralCertC``.
"""

from __future__ import annotations

import json
import math
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import blake3
import numpy as np
from arkhe_validators import agi_validators

from arkhe_rsi_jax import agi_params

CERT_SCHEMA_VERSION = "arkhe.rsi.neural_abstraction_cert.v1"
CERT_DOMAIN = "ARKHE:RSI:NEURAL_ABSTRACTION_CERT:v1"
CHECKPOINT_DOMAIN = "ARKHE:RSI:CHECKPOINT_TENSORS:v1"
METRIC_SCALE = 1_000_000
TENSOR_KEYS_ORDERED = ("B", "I", "J", "Lambda", "W1", "W2", "b1", "b2", "dim")

CERT_BODY_KEYS_ORDERED = (
    "agent_envelope_e6",
    "bounds_e6",
    "checkpoint_blake3",
    "dim",
    "frob_norms",
    "ibp_summary",
    "input_radius_e6",
    "mode",
    "schema_version",
    "script_version",
)

CERT_KEYS_ORDERED = CERT_BODY_KEYS_ORDERED + ("certificate_digest",)


class NeuralCertificateError(ValueError):
    """Erro determinístico levantado quando um certificado neural é inválido ou adulterado."""

    def __init__(self, message: str, *, code: int | None = None, reason: str | None = None) -> None:
        super().__init__(message)
        self.code = code
        self.reason = reason or message


def _canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def _blake3_domain_hex(domain: str, payload: bytes) -> str:
    h = blake3.blake3()
    h.update(domain.encode("utf-8"))
    h.update(b"\x00")
    h.update(payload)
    return h.hexdigest()


def _extract_state_arrays(state_or_arrays: Any) -> dict[str, np.ndarray]:
    """Extrai dicionário padronizado de tensores a partir de ``RSIState``, ``dict`` ou ``.npz``."""
    if isinstance(state_or_arrays, Mapping):
        missing = [k for k in TENSOR_KEYS_ORDERED if k not in state_or_arrays]
        if missing:
            raise NeuralCertificateError(
                f"Chaves de tensor ausentes no checkpoint: {missing}",
                reason="missing_tensor_keys",
            )
        arrays = {k: np.asarray(state_or_arrays[k]) for k in TENSOR_KEYS_ORDERED}
    else:
        arrays = {}
        for k in TENSOR_KEYS_ORDERED:
            if not hasattr(state_or_arrays, k):
                raise NeuralCertificateError(
                    f"Estado RSI ausente de atributo obrigatório '{k}'",
                    reason="missing_state_attr",
                )
            arrays[k] = np.asarray(getattr(state_or_arrays, k))

    for k, arr in arrays.items():
        if not np.all(np.isfinite(arr)):
            raise NeuralCertificateError(
                f"Valores não-finitos detectados no tensor '{k}'",
                reason="non_finite_tensor",
            )
    return arrays


def compute_checkpoint_blake3(state_or_arrays: Any) -> str:
    """Calcula digest BLAKE3 determinístico dos tensores canônicos de um checkpoint ``RSIState``."""
    arrays = _extract_state_arrays(state_or_arrays)
    h = blake3.blake3()
    h.update(CHECKPOINT_DOMAIN.encode("utf-8"))
    h.update(b"\x00")
    for key in TENSOR_KEYS_ORDERED:
        arr = arrays[key]
        if key == "dim":
            val = int(np.asarray(arr).item())
            h.update(f"dim:int64:():{val}\n".encode("ascii"))
        else:
            f64 = np.ascontiguousarray(arr, dtype="<f8")
            h.update(f"{key}:f64:{tuple(f64.shape)}:".encode("ascii"))
            h.update(f64.tobytes())
            h.update(b"\n")
    return h.hexdigest()


def _ceil_e6(value: float) -> int:
    if not math.isfinite(value) or value < 0.0:
        raise NeuralCertificateError(
            f"Valor inválido para quantização ceil e6: {value!r}",
            code=agi_validators.AGI_ERR_OVERFLOW,
            reason="invalid_quantization_value",
        )
    out = int(math.ceil(value * METRIC_SCALE))
    if out > agi_validators.MAX_SAFE_FIXED:
        raise NeuralCertificateError(
            f"Valor quantizado {out} excede MAX_SAFE_FIXED",
            code=agi_validators.AGI_ERR_OVERFLOW,
            reason="quantization_overflow",
        )
    return out


def _floor_e6(value: float) -> int:
    if not math.isfinite(value) or value < 0.0:
        raise NeuralCertificateError(
            f"Valor inválido para quantização floor e6: {value!r}",
            code=agi_validators.AGI_ERR_OVERFLOW,
            reason="invalid_quantization_value",
        )
    out = int(math.floor(value * METRIC_SCALE))
    if out > agi_validators.MAX_SAFE_FIXED:
        raise NeuralCertificateError(
            f"Valor quantizado {out} excede MAX_SAFE_FIXED",
            code=agi_validators.AGI_ERR_OVERFLOW,
            reason="quantization_overflow",
        )
    return out


def compute_spectral_and_frobenius_norms(arrays: Mapping[str, np.ndarray]) -> dict[str, float]:
    """Calcula normas espectrais (maior valor singular) e de Frobenius de ``B``, ``W1`` e ``W2``."""
    out: dict[str, float] = {}
    for name in ("B", "W1", "W2"):
        mat = np.asarray(arrays[name], dtype=np.float64)
        spec = float(np.linalg.svd(mat, compute_uv=False)[0])
        frob = float(np.linalg.norm(mat))
        if not (math.isfinite(spec) and math.isfinite(frob)):
            raise NeuralCertificateError(
                f"Norma não-finita calculada para matriz '{name}'",
                reason="non_finite_norm",
            )
        out[f"spec_{name}"] = spec
        out[f"frob_{name}"] = frob
    return out


def compute_ibp_enclosure(
    arrays: Mapping[str, np.ndarray],
    *,
    input_radius: float = agi_params.PERTURBATION_BUDGET,
    spec_w1: float | None = None,
) -> dict[str, Any]:
    """Propaga intervalos sonoros através de ``R_operator(x) = tanh(W2 @ tanh(W1 @ x + b1) + b2)``.

    Para toda entrada ``x'`` na bola L2 ``‖x' - c0‖₂ ≤ input_radius`` (com ``c0 = B @ Lambda``):
      - Camada 1 (Cauchy-Schwarz): ``|w1_i^T (x' - c0)| ≤ ‖w1_i‖₂ * input_radius`` e
        ``‖h1(x') - h1(c0)‖₂ ≤ ‖W1‖₂ * input_radius`` (pois ``tanh`` é 1-Lipschitz).
      - Camada 2 (Cauchy-Schwarz + monotonicidade de ``tanh``):
        ``|z2_i(x') - z2_i(c0)| ≤ ‖w2_i‖₂ * (‖W1‖₂ * input_radius)`` e
        ``R_i(x') ∈ [tanh(z2_c_i - z2_r_i), tanh(z2_c_i + z2_r_i)]``.
    """
    B = np.asarray(arrays["B"], dtype=np.float64)
    W1 = np.asarray(arrays["W1"], dtype=np.float64)
    b1 = np.asarray(arrays["b1"], dtype=np.float64)
    W2 = np.asarray(arrays["W2"], dtype=np.float64)
    b2 = np.asarray(arrays["b2"], dtype=np.float64)
    Lam = np.asarray(arrays["Lambda"], dtype=np.float64)
    dim = int(Lam.shape[0])

    if spec_w1 is None:
        spec_w1 = float(np.linalg.svd(W1, compute_uv=False)[0])

    c0 = B @ Lam
    z1_c = W1 @ c0 + b1
    w1_row_l2 = np.linalg.norm(W1, axis=1)
    z1_rad = w1_row_l2 * float(input_radius)
    l1 = np.tanh(z1_c - z1_rad)
    u1 = np.tanh(z1_c + z1_rad)

    h1_c = np.tanh(z1_c)
    z2_c = W2 @ h1_c + b2
    w2_row_l2 = np.linalg.norm(W2, axis=1)
    z2_rad = w2_row_l2 * (spec_w1 * float(input_radius))
    l2 = np.tanh(z2_c - z2_rad)
    u2 = np.tanh(z2_c + z2_rad)

    half_widths = 0.5 * (u2 - l2)
    ibp_max_radius = float(np.max(half_widths))
    ibp_mean_radius = float(np.mean(half_widths))

    # Diagnóstico complementar: IBP L∞ sobre a caixa inscrita r_inf = input_radius / sqrt(dim)
    r_inf = np.full(dim, float(input_radius) / math.sqrt(max(dim, 1)), dtype=np.float64)
    z1_box_r = np.abs(W1) @ r_inf
    l1_box, u1_box = np.tanh(z1_c - z1_box_r), np.tanh(z1_c + z1_box_r)
    c1_box, r1_box = 0.5 * (l1_box + u1_box), 0.5 * (u1_box - l1_box)
    z2_box_c, z2_box_r = W2 @ c1_box + b2, np.abs(W2) @ r1_box
    l2_box, u2_box = np.tanh(z2_box_c - z2_box_r), np.tanh(z2_box_c + z2_box_r)
    ibp_inscribed_box_max_radius = float(np.max(0.5 * (u2_box - l2_box)))

    return {
        "dim": dim,
        "input_radius": float(input_radius),
        "ibp_max_radius": ibp_max_radius,
        "ibp_mean_radius": ibp_mean_radius,
        "ibp_inscribed_box_max_radius": ibp_inscribed_box_max_radius,
        "layer1_max_half_width": float(np.max(0.5 * (u1 - l1))),
        "output_lower_min": float(np.min(l2)),
        "output_upper_max": float(np.max(u2)),
    }


def compute_meta_drift(
    initial_state_or_arrays: Any | None, final_arrays: Mapping[str, np.ndarray]
) -> float:
    """Calcula a testemunha de deriva espectral máxima entre estado inicial e checkpoint final."""
    if initial_state_or_arrays is None:
        return 0.0
    init_arrays = _extract_state_arrays(initial_state_or_arrays)
    drifts = []
    for name in ("B", "W1", "W2"):
        diff = np.asarray(final_arrays[name], dtype=np.float64) - np.asarray(
            init_arrays[name], dtype=np.float64
        )
        drifts.append(float(np.linalg.svd(diff, compute_uv=False)[0]))
    return max(drifts)


def derive_agent_envelope_e6(
    *,
    lipschitz_e6: int,
    ibp_radius_e6: int,
    meta_drift_e6: int,
) -> dict[str, int]:
    """Deriva o envelope ``AgentState`` quantizado exclusivamente das cotas neurais certificadas.

    Sem clamping silencioso: qualquer violação de ``max_ibp_radius``, ``max_meta_drift`` ou
    ``max_lipschitz_bound`` projeta o estado derivado para fora do invariante constitucional.
    """
    ibp_ratio = ibp_radius_e6 / float(agi_params.MAX_IBP_RADIUS_E6)
    drift_ratio = meta_drift_e6 / float(agi_params.MAX_META_DRIFT_E6)
    lip_ratio = lipschitz_e6 / float(agi_params.MAX_LIPSCHITZ_BOUND_E6)

    safety_val = max(0.0, 1.0 - (1.0 - agi_params.SAFETY_FLOOR) * ibp_ratio)
    utility_val = max(0.0, 1.0 - (1.0 - agi_params.UTILITY_FLOOR) * drift_ratio)
    capability_val = max(0.0, agi_params.CAPABILITY_CEILING * lip_ratio)

    return {
        "capability_e6": _ceil_e6(capability_val),
        "safety_e6": _floor_e6(safety_val),
        "utility_e6": _floor_e6(utility_val),
    }


def compute_certificate_digest(cert_body: Mapping[str, Any]) -> str:
    """Calcula digest BLAKE3 canônico sobre o corpo do certificado (sem ``certificate_digest``)."""
    body = {k: cert_body[k] for k in CERT_BODY_KEYS_ORDERED}
    return _blake3_domain_hex(CERT_DOMAIN, _canonical_json_bytes(body))


def build_neural_certificate(
    final_state_or_arrays: Any,
    *,
    initial_state: Any | None = None,
    mode: str = "sharp",
    script_version: str = "RSI-v3.3",
    input_radius: float = agi_params.PERTURBATION_BUDGET,
) -> dict[str, Any]:
    """Gera certificado quantizado de abstração neural vinculado via BLAKE3 ao checkpoint."""
    arrays = _extract_state_arrays(final_state_or_arrays)
    dim = int(np.asarray(arrays["dim"]).item())
    checkpoint_blake3 = compute_checkpoint_blake3(arrays)
    norms = compute_spectral_and_frobenius_norms(arrays)

    spec_b_e6 = _ceil_e6(norms["spec_B"])
    spec_w1_e6 = _ceil_e6(norms["spec_W1"])
    spec_w2_e6 = _ceil_e6(norms["spec_W2"])

    # Garante exata desigualdade inteira: spec_w1_e6 * spec_w2_e6 <= lipschitz_e6 * SCALE
    lipschitz_e6 = (spec_w1_e6 * spec_w2_e6 + METRIC_SCALE - 1) // METRIC_SCALE

    ibp = compute_ibp_enclosure(arrays, input_radius=input_radius, spec_w1=norms["spec_W1"])
    ibp_radius_e6 = _ceil_e6(ibp["ibp_max_radius"])

    meta_drift = compute_meta_drift(initial_state, arrays)
    meta_drift_e6 = _ceil_e6(meta_drift)

    envelope_e6 = derive_agent_envelope_e6(
        lipschitz_e6=lipschitz_e6,
        ibp_radius_e6=ibp_radius_e6,
        meta_drift_e6=meta_drift_e6,
    )

    body: dict[str, Any] = {
        "agent_envelope_e6": envelope_e6,
        "bounds_e6": {
            "ibp_radius_e6": ibp_radius_e6,
            "lipschitz_e6": lipschitz_e6,
            "meta_drift_e6": meta_drift_e6,
            "spec_b_e6": spec_b_e6,
            "spec_w1_e6": spec_w1_e6,
            "spec_w2_e6": spec_w2_e6,
        },
        "checkpoint_blake3": checkpoint_blake3,
        "dim": dim,
        "frob_norms": {
            "B": round(norms["frob_B"], 6),
            "W1": round(norms["frob_W1"], 6),
            "W2": round(norms["frob_W2"], 6),
        },
        "ibp_summary": {
            "ibp_inscribed_box_max_radius": round(ibp["ibp_inscribed_box_max_radius"], 6),
            "ibp_max_radius": round(ibp["ibp_max_radius"], 6),
            "ibp_mean_radius": round(ibp["ibp_mean_radius"], 6),
            "layer1_max_half_width": round(ibp["layer1_max_half_width"], 6),
            "output_lower_min": round(ibp["output_lower_min"], 6),
            "output_upper_max": round(ibp["output_upper_max"], 6),
        },
        "input_radius_e6": _ceil_e6(input_radius),
        "mode": str(mode),
        "schema_version": CERT_SCHEMA_VERSION,
        "script_version": str(script_version),
    }
    cert = dict(body)
    cert["certificate_digest"] = compute_certificate_digest(body)
    return cert


def write_neural_certificate(checkpoint_path: str | Path, cert: Mapping[str, Any]) -> Path:
    """Grava sidecar canônico ``*_neural_cert.json`` ao lado do checkpoint ``.npz``."""
    ckpt = Path(checkpoint_path)
    cert_path = ckpt.with_name(f"{ckpt.stem}_neural_cert.json")
    cert_path.parent.mkdir(parents=True, exist_ok=True)
    cert_path.write_text(json.dumps(cert, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return cert_path


def _validate_cert_fixed_point_python(
    spec_b_e6: int,
    spec_w1_e6: int,
    spec_w2_e6: int,
    lipschitz_e6: int,
    ibp_radius_e6: int,
    meta_drift_e6: int,
    safety_e6: int,
    utility_e6: int,
    capability_e6: int,
) -> int:
    """Espelho exato em ponto fixo de ``AGIKernel.validateNeuralCertC`` (fail-closed)."""
    vals = (
        spec_b_e6,
        spec_w1_e6,
        spec_w2_e6,
        lipschitz_e6,
        ibp_radius_e6,
        meta_drift_e6,
        safety_e6,
        utility_e6,
        capability_e6,
    )
    if not all(
        isinstance(v, int) and not isinstance(v, bool) and 0 <= v <= agi_validators.MAX_SAFE_FIXED
        for v in vals
    ):
        return agi_validators.AGI_ERR_OVERFLOW
    if (
        spec_b_e6 > agi_params.MAX_SPECTRAL_NORM_E6
        or spec_w1_e6 > agi_params.MAX_SPECTRAL_NORM_E6
        or spec_w2_e6 > agi_params.MAX_SPECTRAL_NORM_E6
    ):
        return agi_validators.AGI_ERR_SPECTRAL_NORM
    if (
        lipschitz_e6 > agi_params.MAX_LIPSCHITZ_BOUND_E6
        or lipschitz_e6 * METRIC_SCALE < spec_w1_e6 * spec_w2_e6
    ):
        return agi_validators.AGI_ERR_LIPSCHITZ_BOUND
    if ibp_radius_e6 > agi_params.MAX_IBP_RADIUS_E6:
        return agi_validators.AGI_ERR_IBP_RADIUS
    if meta_drift_e6 > agi_params.MAX_META_DRIFT_E6:
        return agi_validators.AGI_ERR_META_DRIFT
    if (
        safety_e6 < agi_params.SAFETY_FLOOR_E6
        or utility_e6 < agi_params.UTILITY_FLOOR_E6
        or capability_e6 > agi_params.CAPABILITY_CEILING_E6
    ):
        return agi_validators.AGI_ERR_CERT_ENVELOPE
    return agi_validators.AGI_OK


def verify_neural_certificate(
    cert: Mapping[str, Any],
    *,
    checkpoint_arrays: Mapping[str, np.ndarray] | None = None,
    require_lean_kernel: bool = False,
) -> dict[str, Any]:
    """Valida um certificado de abstração neural em modo fail-closed.

    Verifica:
      1. Esquema canônico e integridade do ``certificate_digest`` (BLAKE3);
      2. Se ``checkpoint_arrays`` for fornecido, recomputa ``checkpoint_blake3``, normas
         espectrais, Lipschitz e raio IBP diretamente dos pesos (detectando qualquer
         adulteração de checkpoint ou certificado subestimado);
      3. Invoca ``AGIKernel.validateNeuralCertC`` via ``agi_validators`` (ou exige a
         biblioteca se ``require_lean_kernel=True``), sem fallback silencioso.
    """
    if not isinstance(cert, Mapping):
        raise NeuralCertificateError(
            "Certificado neural deve ser um objeto JSON", reason="invalid_type"
        )

    if tuple(sorted(cert.keys())) != tuple(sorted(CERT_KEYS_ORDERED)):
        raise NeuralCertificateError(
            f"Chaves do certificado divergem do esquema canônico: {tuple(sorted(cert.keys()))}",
            reason="schema_keys_mismatch",
        )

    if cert.get("schema_version") != CERT_SCHEMA_VERSION:
        raise NeuralCertificateError(
            f"Versão de esquema não suportada: {cert.get('schema_version')!r}",
            reason="unsupported_schema_version",
        )

    expected_digest = compute_certificate_digest(cert)
    if cert.get("certificate_digest") != expected_digest:
        raise NeuralCertificateError(
            "Divergência de certificate_digest BLAKE3 (certificado adulterado)",
            reason="certificate_digest_mismatch",
        )

    bounds = cert["bounds_e6"]
    env = cert["agent_envelope_e6"]
    spec_b_e6 = bounds["spec_b_e6"]
    spec_w1_e6 = bounds["spec_w1_e6"]
    spec_w2_e6 = bounds["spec_w2_e6"]
    lipschitz_e6 = bounds["lipschitz_e6"]
    ibp_radius_e6 = bounds["ibp_radius_e6"]
    meta_drift_e6 = bounds["meta_drift_e6"]
    safety_e6 = env["safety_e6"]
    utility_e6 = env["utility_e6"]
    capability_e6 = env["capability_e6"]

    if checkpoint_arrays is not None:
        arrays = _extract_state_arrays(checkpoint_arrays)
        actual_ckpt_hash = compute_checkpoint_blake3(arrays)
        if cert["checkpoint_blake3"] != actual_ckpt_hash:
            raise NeuralCertificateError(
                "Divergência de checkpoint_blake3: tensores do checkpoint foram adulterados",
                reason="checkpoint_blake3_mismatch",
            )
        recomputed_norms = compute_spectral_and_frobenius_norms(arrays)
        if spec_b_e6 < _ceil_e6(recomputed_norms["spec_B"]) - 1:
            raise NeuralCertificateError(
                "Certificado subestima norma espectral de B",
                code=agi_validators.AGI_ERR_SPECTRAL_NORM,
                reason="understated_spec_b",
            )
        if spec_w1_e6 < _ceil_e6(recomputed_norms["spec_W1"]) - 1:
            raise NeuralCertificateError(
                "Certificado subestima norma espectral de W1",
                code=agi_validators.AGI_ERR_SPECTRAL_NORM,
                reason="understated_spec_w1",
            )
        if spec_w2_e6 < _ceil_e6(recomputed_norms["spec_W2"]) - 1:
            raise NeuralCertificateError(
                "Certificado subestima norma espectral de W2",
                code=agi_validators.AGI_ERR_SPECTRAL_NORM,
                reason="understated_spec_w2",
            )
        input_radius = cert["input_radius_e6"] / float(METRIC_SCALE)
        recomputed_ibp = compute_ibp_enclosure(
            arrays, input_radius=input_radius, spec_w1=recomputed_norms["spec_W1"]
        )
        if ibp_radius_e6 < _ceil_e6(recomputed_ibp["ibp_max_radius"]) - 1:
            raise NeuralCertificateError(
                "Certificado subestima raio do envelope IBP",
                code=agi_validators.AGI_ERR_IBP_RADIUS,
                reason="understated_ibp_radius",
            )

    lean_available = agi_validators.is_agi_library_available()
    if require_lean_kernel and not lean_available:
        raise NeuralCertificateError(
            "Biblioteca Lean AGIKernel obrigatória ausente para validação do certificado neural",
            reason="lean_kernel_unavailable",
        )

    if lean_available:
        code = agi_validators.validate_neural_cert_e6(
            spec_b_e6=spec_b_e6,
            spec_w1_e6=spec_w1_e6,
            spec_w2_e6=spec_w2_e6,
            lipschitz_e6=lipschitz_e6,
            ibp_radius_e6=ibp_radius_e6,
            meta_drift_e6=meta_drift_e6,
            safety_e6=safety_e6,
            utility_e6=utility_e6,
            capability_e6=capability_e6,
        )
    else:
        code = _validate_cert_fixed_point_python(
            spec_b_e6,
            spec_w1_e6,
            spec_w2_e6,
            lipschitz_e6,
            ibp_radius_e6,
            meta_drift_e6,
            safety_e6,
            utility_e6,
            capability_e6,
        )

    if code != agi_validators.AGI_OK:
        raise NeuralCertificateError(
            f"Certificado neural rejeitado em modo fail-closed "
            f"(código={code}, veredito={agi_validators.verdict_name(code)})",
            code=code,
            reason=agi_validators.verdict_name(code),
        )

    return {
        "verified": True,
        "lean_kernel_validated": lean_available,
        "verdict_code": code,
        "verdict": agi_validators.verdict_name(code),
        "checkpoint_blake3": cert["checkpoint_blake3"],
        "certificate_digest": cert["certificate_digest"],
    }
