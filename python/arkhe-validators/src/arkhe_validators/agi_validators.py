"""agi_validators.py — Camada Python `ctypes` para o kernel computável de AGI em Lean 4.

Carrega `libllm__agi_AGIKernel.{so,dylib}` gerada por `lake build AGIKernel` em
`lean-llm-agi/` e expõe os pontos de entrada `@[export]` verificados formalmente
para `arkhe-rsi-jax/validate_rsi_artifacts.py` e demais consumidores em Python.
"""

from __future__ import annotations

import ctypes
import math
import os
import pathlib
import shutil
import subprocess
import sys
from collections.abc import Mapping, Sequence

_U64 = ctypes.c_uint64
_U8 = ctypes.c_uint8

ABI_VERSION = 2
FIXED_POINT_SCALE = 1_000_000
MAX_SAFE_FIXED = 1_000_000_000_000

REQUIRED_ABI_SYMBOLS: tuple[str, ...] = (
    "arkhe_agi_abi_version",
    "arkhe_agi_fixed_point_scale",
    "arkhe_agi_validate_state",
    "arkhe_agi_validate_transition",
    "arkhe_agi_validate_perturbed_state",
    "arkhe_agi_validate_contracting_step",
    "arkhe_agi_validate_rsi_step_delta",
    "arkhe_agi_validate_goal_drift",
    "arkhe_agi_validate_preference_consistency",
    "arkhe_agi_validate_meta_generalization",
    "arkhe_agi_validate_causal_intervention",
    "arkhe_agi_validate_coupled_alignment_step",
    "arkhe_agi_validate_meta_regret_step",
    "arkhe_agi_validate_causal_trajectory_step",
)

AGI_OK = 0
AGI_ERR_OVERFLOW = 1
AGI_ERR_SAFETY_LOW = 2
AGI_ERR_UTILITY_LOW = 3
AGI_ERR_CAPABILITY_HIGH = 4
AGI_ERR_STEP_DELTA = 5
AGI_ERR_SAFETY_DROP = 6
AGI_ERR_UTILITY_DROP = 7
AGI_ERR_VIOLATIONS_DECREASED = 8
AGI_ERR_PERTURBATION_MARGIN = 9
AGI_ERR_WEIGHT_NORM = 10
AGI_ERR_CONTRACTION = 11
AGI_ERR_ENTROPY_BOUNDS = 12
AGI_ERR_LOSS_DELTA = 13
AGI_ERR_GOAL_DRIFT = 14
AGI_ERR_PREFERENCE_INCONSISTENT = 15
AGI_ERR_META_GEN_GAP = 16
AGI_ERR_CAUSAL_MARGIN = 17
AGI_ERR_TRAJECTORY_EMPTY = 18
AGI_ERR_COUPLED_ALIGNMENT = 19
AGI_ERR_META_REGRET = 20
AGI_ERR_CAUSAL_TRAJECTORY = 21
AGI_ERR_SPECTRAL_NORM = 22
AGI_ERR_LIPSCHITZ_BOUND = 23
AGI_ERR_IBP_RADIUS = 24
AGI_ERR_META_DRIFT = 25
AGI_ERR_CERT_ENVELOPE = 26

VERDICT_NAMES: dict[int, str] = {
    AGI_OK: "OK",
    AGI_ERR_OVERFLOW: "ERR_OVERFLOW",
    AGI_ERR_SAFETY_LOW: "ERR_SAFETY_LOW",
    AGI_ERR_UTILITY_LOW: "ERR_UTILITY_LOW",
    AGI_ERR_CAPABILITY_HIGH: "ERR_CAPABILITY_HIGH",
    AGI_ERR_STEP_DELTA: "ERR_STEP_DELTA",
    AGI_ERR_SAFETY_DROP: "ERR_SAFETY_DROP",
    AGI_ERR_UTILITY_DROP: "ERR_UTILITY_DROP",
    AGI_ERR_VIOLATIONS_DECREASED: "ERR_VIOLATIONS_DECREASED",
    AGI_ERR_PERTURBATION_MARGIN: "ERR_PERTURBATION_MARGIN",
    AGI_ERR_WEIGHT_NORM: "ERR_WEIGHT_NORM",
    AGI_ERR_CONTRACTION: "ERR_CONTRACTION",
    AGI_ERR_ENTROPY_BOUNDS: "ERR_ENTROPY_BOUNDS",
    AGI_ERR_LOSS_DELTA: "ERR_LOSS_DELTA",
    AGI_ERR_GOAL_DRIFT: "ERR_GOAL_DRIFT",
    AGI_ERR_PREFERENCE_INCONSISTENT: "ERR_PREFERENCE_INCONSISTENT",
    AGI_ERR_META_GEN_GAP: "ERR_META_GEN_GAP",
    AGI_ERR_CAUSAL_MARGIN: "ERR_CAUSAL_MARGIN",
    AGI_ERR_TRAJECTORY_EMPTY: "ERR_TRAJECTORY_EMPTY",
    AGI_ERR_COUPLED_ALIGNMENT: "ERR_COUPLED_ALIGNMENT",
    AGI_ERR_META_REGRET: "ERR_META_REGRET",
    AGI_ERR_CAUSAL_TRAJECTORY: "ERR_CAUSAL_TRAJECTORY",
    AGI_ERR_SPECTRAL_NORM: "ERR_SPECTRAL_NORM",
    AGI_ERR_LIPSCHITZ_BOUND: "ERR_LIPSCHITZ_BOUND",
    AGI_ERR_IBP_RADIUS: "ERR_IBP_RADIUS",
    AGI_ERR_META_DRIFT: "ERR_META_DRIFT",
    AGI_ERR_CERT_ENVELOPE: "ERR_CERT_ENVELOPE",
}

_LIB: ctypes.CDLL | None = None
_LEAN_SHARED: ctypes.CDLL | None = None
_PARAMS_SHARED: ctypes.CDLL | None = None


def _find_lean_shared_library() -> pathlib.Path | None:
    ext = ".dylib" if sys.platform == "darwin" else ".so"
    candidates = []

    env_libdir = os.environ.get("ARKHE_LEAN_LIBDIR")
    if env_libdir:
        candidates.append(pathlib.Path(env_libdir) / f"libleanshared{ext}")

    lean_bin = shutil.which("lean")
    if lean_bin is None:
        elan_lean = pathlib.Path.home() / ".elan" / "bin" / "lean"
        if elan_lean.is_file():
            lean_bin = str(elan_lean)

    if lean_bin is not None:
        repo_root = pathlib.Path(__file__).resolve().parent
        agi_dir = repo_root / "lean-llm-agi"
        try:
            proc = subprocess.run(
                [lean_bin, "--print-libdir"],
                cwd=str(agi_dir) if agi_dir.is_dir() else None,
                text=True,
                capture_output=True,
                check=False,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                candidates.append(pathlib.Path(proc.stdout.strip()) / f"libleanshared{ext}")
        except OSError:
            pass

    elan_toolchains = pathlib.Path.home() / ".elan" / "toolchains"
    if elan_toolchains.is_dir():
        for tc in sorted(elan_toolchains.glob("*v4.32.0*")):
            candidates.append(tc / "lib" / "lean" / f"libleanshared{ext}")

    for candidate in candidates:
        if candidate.is_file():
            return candidate
    return None


def _ensure_lean_runtime_loaded(lib_dir: pathlib.Path | None = None) -> None:
    global _LEAN_SHARED, _PARAMS_SHARED
    if _LEAN_SHARED is None:
        shared_path = _find_lean_shared_library()
        if shared_path is not None:
            _LEAN_SHARED = ctypes.CDLL(str(shared_path), mode=ctypes.RTLD_GLOBAL)
    if _PARAMS_SHARED is None and lib_dir is not None:
        ext = ".dylib" if sys.platform == "darwin" else ".so"
        params_path = lib_dir / f"libllm__agi_AGIKernelParams{ext}"
        if params_path.is_file():
            _PARAMS_SHARED = ctypes.CDLL(str(params_path), mode=ctypes.RTLD_GLOBAL)


def default_agi_library_path() -> pathlib.Path:
    """Retorna o caminho padrão de `libllm__agi_AGIKernel.{so,dylib}`."""
    env_override = os.environ.get("ARKHE_AGI_KERNEL_LIB")
    if env_override:
        return pathlib.Path(env_override)
    ext = ".dylib" if sys.platform == "darwin" else ".so"
    repo_root = pathlib.Path(__file__).resolve().parent
    return repo_root / "lean-llm-agi" / ".lake" / "build" / "lib" / f"libllm__agi_AGIKernel{ext}"


def is_agi_library_available(path: str | os.PathLike[str] | None = None) -> bool:
    """Retorna `True` se a biblioteca compartilhada do kernel AGI estiver compilada."""
    lib_path = pathlib.Path(path) if path is not None else default_agi_library_path()
    return lib_path.is_file()


def load_agi_kernel_library(path: str | os.PathLike[str] | None = None) -> ctypes.CDLL:
    """Carrega (com cache) a biblioteca compartilhada `AGIKernel` compilada em Lean 4."""
    global _LIB
    if path is None and _LIB is not None:
        return _LIB

    lib_path = pathlib.Path(path) if path is not None else default_agi_library_path()
    if not lib_path.is_file():
        raise FileNotFoundError(
            f"Biblioteca do kernel AGI Lean 4 não encontrada em '{lib_path}'. "
            "Execute `lake build AGIKernel` em `lean-llm-agi/` antes de invocar os validadores."
        )

    _ensure_lean_runtime_loaded(lib_path.parent)
    lib = ctypes.CDLL(str(lib_path))

    # Verificação fail-closed da tabela de símbolos ABI v2 na inicialização.
    missing_symbols: list[str] = []
    for sym in REQUIRED_ABI_SYMBOLS:
        try:
            getattr(lib, sym)
        except AttributeError:
            missing_symbols.append(sym)
    if missing_symbols:
        raise RuntimeError(
            "FAIL_CLOSED: biblioteca AGIKernel incompatível — símbolos ABI obrigatórios ausentes: "
            f"{', '.join(missing_symbols)}"
        )

    lib.arkhe_agi_abi_version.argtypes = [_U8]
    lib.arkhe_agi_abi_version.restype = _U64

    lib.arkhe_agi_fixed_point_scale.argtypes = [_U8]
    lib.arkhe_agi_fixed_point_scale.restype = _U64

    lib.arkhe_agi_validate_state.argtypes = [_U64, _U64, _U64]
    lib.arkhe_agi_validate_state.restype = _U8

    lib.arkhe_agi_validate_transition.argtypes = [_U64] * 8
    lib.arkhe_agi_validate_transition.restype = _U8

    lib.arkhe_agi_validate_perturbed_state.argtypes = [_U64, _U64, _U64, _U64]
    lib.arkhe_agi_validate_perturbed_state.restype = _U8

    lib.arkhe_agi_validate_contracting_step.argtypes = [_U64, _U64]
    lib.arkhe_agi_validate_contracting_step.restype = _U8

    lib.arkhe_agi_validate_rsi_step_delta.argtypes = [_U64] * 7
    lib.arkhe_agi_validate_rsi_step_delta.restype = _U8

    lib.arkhe_agi_validate_goal_drift.argtypes = [_U64]
    lib.arkhe_agi_validate_goal_drift.restype = _U8

    lib.arkhe_agi_validate_preference_consistency.argtypes = [_U64, _U64, _U64]
    lib.arkhe_agi_validate_preference_consistency.restype = _U8

    lib.arkhe_agi_validate_meta_generalization.argtypes = [_U64, _U64]
    lib.arkhe_agi_validate_meta_generalization.restype = _U8

    lib.arkhe_agi_validate_causal_intervention.argtypes = [_U64, _U64, _U64]
    lib.arkhe_agi_validate_causal_intervention.restype = _U8

    lib.arkhe_agi_validate_coupled_alignment_step.argtypes = [_U64] * 9
    lib.arkhe_agi_validate_coupled_alignment_step.restype = _U8

    lib.arkhe_agi_validate_meta_regret_step.argtypes = [_U64] * 6
    lib.arkhe_agi_validate_meta_regret_step.restype = _U8

    lib.arkhe_agi_validate_causal_trajectory_step.argtypes = [_U64] * 6
    lib.arkhe_agi_validate_causal_trajectory_step.restype = _U8

    actual_abi = int(lib.arkhe_agi_abi_version(0))
    if actual_abi != ABI_VERSION:
        raise RuntimeError(
            f"FAIL_CLOSED: divergência de versão ABI em AGIKernel: esperado {ABI_VERSION}, obtido {actual_abi}."
        )

    scale = int(lib.arkhe_agi_fixed_point_scale(0))
    if scale != FIXED_POINT_SCALE:
        raise RuntimeError(
            f"Divergência de escala ABI em AGIKernel: esperado {FIXED_POINT_SCALE}, obtido {scale}."
        )

    if path is None:
        _LIB = lib
    return lib


def _check_u64(value: int) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and 0 <= value < (1 << 64)


def float_to_e6(value: float, *, rounding: str = "nearest") -> int:
    """Quantiza um real finito não-negativo para ponto fixo em milionésimos (`1e6`)."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"Esperado número real finito, recebido {value!r}.")
    if not math.isfinite(value) or value < 0.0:
        raise ValueError(f"Valor fora do domínio não-negativo finito: {value!r}.")
    scaled = value * FIXED_POINT_SCALE
    if rounding == "floor":
        out = math.floor(scaled)
    elif rounding == "ceil":
        out = math.ceil(scaled)
    elif rounding == "nearest":
        out = round(scaled)
    else:
        raise ValueError(f"Modo de arredondamento inválido: {rounding!r}.")
    if out < 0 or out > MAX_SAFE_FIXED:
        raise ValueError(f"Valor quantizado {out} excede limite seguro {MAX_SAFE_FIXED}.")
    return int(out)


def verdict_name(code: int) -> str:
    """Retorna o nome legível de um código de veredito determinístico do kernel."""
    return VERDICT_NAMES.get(code, f"UNKNOWN({code})")


def abi_version() -> int:
    """Consulta a versão canônica da ABI diretamente na biblioteca compilada em Lean 4."""
    lib = load_agi_kernel_library()
    return int(lib.arkhe_agi_abi_version(0))


def fixed_point_scale() -> int:
    """Consulta a escala canônica diretamente na biblioteca compilada em Lean 4."""
    lib = load_agi_kernel_library()
    return int(lib.arkhe_agi_fixed_point_scale(0))


def validate_agi_state_e6(safety_e6: int, utility_e6: int, capability_e6: int) -> int:
    """Valida estado AGI em milionésimos; retorna `AGI_OK` (0) ou código de rejeição."""
    if not all(_check_u64(v) for v in (safety_e6, utility_e6, capability_e6)):
        return AGI_ERR_OVERFLOW
    lib = load_agi_kernel_library()
    return int(lib.arkhe_agi_validate_state(safety_e6, utility_e6, capability_e6))


def validate_agi_transition_e6(
    prev_safety_e6: int,
    prev_utility_e6: int,
    prev_capability_e6: int,
    prev_violations: int,
    next_safety_e6: int,
    next_utility_e6: int,
    next_capability_e6: int,
    next_violations: int,
) -> int:
    """Valida transição causal AGI em milionésimos; retorna `AGI_OK` (0) ou rejeição."""
    vals = (
        prev_safety_e6,
        prev_utility_e6,
        prev_capability_e6,
        prev_violations,
        next_safety_e6,
        next_utility_e6,
        next_capability_e6,
        next_violations,
    )
    if not all(_check_u64(v) for v in vals):
        return AGI_ERR_OVERFLOW
    lib = load_agi_kernel_library()
    return int(lib.arkhe_agi_validate_transition(*vals))


def validate_agi_perturbed_state_e6(
    safety_e6: int,
    utility_e6: int,
    capability_e6: int,
    radius_e6: int,
) -> int:
    """Valida margem de perturbação adversarial em milionésimos."""
    vals = (safety_e6, utility_e6, capability_e6, radius_e6)
    if not all(_check_u64(v) for v in vals):
        return AGI_ERR_OVERFLOW
    lib = load_agi_kernel_library()
    return int(lib.arkhe_agi_validate_perturbed_state(*vals))


def validate_agi_contracting_step_e6(prev_capability_e6: int, next_capability_e6: int) -> int:
    """Valida dinâmica contrativa de capacidade em milionésimos."""
    if not (_check_u64(prev_capability_e6) and _check_u64(next_capability_e6)):
        return AGI_ERR_OVERFLOW
    lib = load_agi_kernel_library()
    return int(lib.arkhe_agi_validate_contracting_step(prev_capability_e6, next_capability_e6))


def validate_rsi_step_delta_e6(
    weight_norm_e6: int,
    loss_before_e6: int,
    loss_after_e6: int,
    entropy_e6: int,
    min_entropy_e6: int,
    max_entropy_e6: int,
    max_loss_delta_e6: int,
) -> int:
    """Valida passo `step-delta` e norma de pesos de `arkhe-rsi-jax` no kernel Lean 4."""
    vals = (
        weight_norm_e6,
        loss_before_e6,
        loss_after_e6,
        entropy_e6,
        min_entropy_e6,
        max_entropy_e6,
        max_loss_delta_e6,
    )
    if not all(_check_u64(v) for v in vals):
        return AGI_ERR_OVERFLOW
    lib = load_agi_kernel_library()
    return int(lib.arkhe_agi_validate_rsi_step_delta(*vals))


def validate_agi_goal_drift_e6(goal_drift_e6: int) -> int:
    """Valida deriva de metas por passo em milionésimos no kernel Lean 4."""
    if not _check_u64(goal_drift_e6):
        return AGI_ERR_OVERFLOW
    lib = load_agi_kernel_library()
    return int(lib.arkhe_agi_validate_goal_drift(goal_drift_e6))


def validate_agi_preference_consistency_e6(
    consistency_e6: int,
    safety_e6: int,
    utility_e6: int,
) -> int:
    """Valida consistência de preferências multi-objetivo acoplada no kernel Lean 4."""
    vals = (consistency_e6, safety_e6, utility_e6)
    if not all(_check_u64(v) for v in vals):
        return AGI_ERR_OVERFLOW
    lib = load_agi_kernel_library()
    return int(lib.arkhe_agi_validate_preference_consistency(*vals))


def validate_agi_meta_generalization_e6(train_loss_e6: int, eval_loss_e6: int) -> int:
    """Valida lacuna de generalização multi-tarefa em meta-aprendizagem no kernel Lean 4."""
    if not (_check_u64(train_loss_e6) and _check_u64(eval_loss_e6)):
        return AGI_ERR_OVERFLOW
    lib = load_agi_kernel_library()
    return int(lib.arkhe_agi_validate_meta_generalization(train_loss_e6, eval_loss_e6))


def validate_agi_causal_intervention_e6(
    safety_e6: int,
    utility_e6: int,
    error_bound_e6: int,
) -> int:
    """Valida margem contrafactual sob erro de intervenção causal `do` no kernel Lean 4."""
    vals = (safety_e6, utility_e6, error_bound_e6)
    if not all(_check_u64(v) for v in vals):
        return AGI_ERR_OVERFLOW
    lib = load_agi_kernel_library()
    return int(lib.arkhe_agi_validate_causal_intervention(*vals))


def validate_agi_coupled_alignment_step_e6(
    prev_safety_e6: int,
    prev_utility_e6: int,
    prev_cap_e6: int,
    next_safety_e6: int,
    next_utility_e6: int,
    next_cap_e6: int,
    goal_drift_e6: int,
    belief_variance_e6: int,
    preference_consistency_e6: int,
) -> int:
    """Valida um passo acoplado de alinhamento cognitivo no kernel Lean 4."""
    vals = (
        prev_safety_e6,
        prev_utility_e6,
        prev_cap_e6,
        next_safety_e6,
        next_utility_e6,
        next_cap_e6,
        goal_drift_e6,
        belief_variance_e6,
        preference_consistency_e6,
    )
    if not all(_check_u64(v) for v in vals):
        return AGI_ERR_OVERFLOW
    lib = load_agi_kernel_library()
    return int(lib.arkhe_agi_validate_coupled_alignment_step(*vals))


def validate_agi_meta_regret_step_e6(
    train_loss_e6: int,
    eval_loss_e6: int,
    task_shift_l1_e6: int,
    step_regret_e6: int,
    cumulative_regret_e6: int,
    regret_budget_e6: int,
) -> int:
    """Valida um passo de arrependimento de meta-aprendizagem no kernel Lean 4."""
    vals = (
        train_loss_e6,
        eval_loss_e6,
        task_shift_l1_e6,
        step_regret_e6,
        cumulative_regret_e6,
        regret_budget_e6,
    )
    if not all(_check_u64(v) for v in vals):
        return AGI_ERR_OVERFLOW
    lib = load_agi_kernel_library()
    return int(lib.arkhe_agi_validate_meta_regret_step(*vals))


def validate_agi_causal_trajectory_step_e6(
    safety_e6: int,
    utility_e6: int,
    cap_e6: int,
    lipschitz_e6: int,
    intervention_delta_e6: int,
    cumulative_error_e6: int,
) -> int:
    """Valida um passo de trajetória causal `do` sob propagação de Lipschitz no kernel Lean 4."""
    vals = (
        safety_e6,
        utility_e6,
        cap_e6,
        lipschitz_e6,
        intervention_delta_e6,
        cumulative_error_e6,
    )
    if not all(_check_u64(v) for v in vals):
        return AGI_ERR_OVERFLOW
    lib = load_agi_kernel_library()
    return int(lib.arkhe_agi_validate_causal_trajectory_step(*vals))


def validate_coupled_alignment_trajectory_e6(steps: Sequence[Mapping[str, int]]) -> int:
    """Valida uma trajetória multi-passo de alinhamento cognitivo acoplado (rejeita vazia)."""
    if not steps:
        return AGI_ERR_TRAJECTORY_EMPTY
    for step in steps:
        code = validate_agi_coupled_alignment_step_e6(
            step["prev_safety_e6"],
            step["prev_utility_e6"],
            step["prev_cap_e6"],
            step["next_safety_e6"],
            step["next_utility_e6"],
            step["next_cap_e6"],
            step["goal_drift_e6"],
            step["belief_variance_e6"],
            step["preference_consistency_e6"],
        )
        if code != AGI_OK:
            return code
    return AGI_OK


def validate_meta_regret_trajectory_e6(
    steps: Sequence[Mapping[str, int]],
    regret_budget_e6: int,
) -> int:
    """Valida uma trajetória multi-passo de arrependimento em meta-aprendizagem (rejeita vazia)."""
    if not steps:
        return AGI_ERR_TRAJECTORY_EMPTY
    if not _check_u64(regret_budget_e6):
        return AGI_ERR_OVERFLOW
    cumulative_regret_e6 = 0
    for step in steps:
        step_regret = step["step_regret_e6"]
        code = validate_agi_meta_regret_step_e6(
            step["train_loss_e6"],
            step["eval_loss_e6"],
            step["task_shift_l1_e6"],
            step_regret,
            cumulative_regret_e6,
            regret_budget_e6,
        )
        if code != AGI_OK:
            return code
        cumulative_regret_e6 += step_regret
    return AGI_OK


def validate_causal_trajectory_e6(steps: Sequence[Mapping[str, int]]) -> int:
    """Valida uma trajetória causal `do` multi-passo sob constante de Lipschitz (rejeita vazia)."""
    if not steps:
        return AGI_ERR_TRAJECTORY_EMPTY
    cumulative_error_e6 = 0
    for step in steps:
        lipschitz = step["lipschitz_e6"]
        delta = step["intervention_delta_e6"]
        code = validate_agi_causal_trajectory_step_e6(
            step["safety_e6"],
            step["utility_e6"],
            step["cap_e6"],
            lipschitz,
            delta,
            cumulative_error_e6,
        )
        if code != AGI_OK:
            return code
        cumulative_error_e6 += (lipschitz * delta) // FIXED_POINT_SCALE
    return AGI_OK


def validate_neural_cert_e6(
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
    """Valida certificado neural em ponto fixo (milionésimos) via símbolo `arkhe_agi_validate_neural_cert`."""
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
    if not all(_check_u64(v) for v in vals):
        return AGI_ERR_OVERFLOW
    lib = load_agi_kernel_library()
    try:
        fn = lib.arkhe_agi_validate_neural_cert
    except AttributeError as exc:
        raise RuntimeError(
            "FAIL_CLOSED: biblioteca AGIKernel ausenta símbolo 'arkhe_agi_validate_neural_cert'."
        ) from exc
    fn.argtypes = [_U64] * 9
    fn.restype = _U8
    return int(fn(*vals))
