"""governance_validators.py — Camada Python `ctypes` para validadores compilados em Lean 4.

Carrega `libgovernance__proofs_Governance.{so,dylib}` gerada por `lake build` em
`src/Governance/` e expõe os pontos de entrada `@[export]` verificados formalmente
para `toon_ledger.py`, `likelihood_analysis.py`, `cluster_client.py` e demais
consumidores em Python.
"""

from __future__ import annotations

import ctypes
import os
import pathlib
import shutil
import subprocess
import sys

_U64 = ctypes.c_uint64
_U8 = ctypes.c_uint8

_LIB: ctypes.CDLL | None = None
_LEAN_SHARED: ctypes.CDLL | None = None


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
        cwd_gov_dir = pathlib.Path.cwd() / "src" / "Governance"
        pkg_gov_dir = pathlib.Path(__file__).resolve().parent / "src" / "Governance"
        gov_dir = cwd_gov_dir if cwd_gov_dir.is_dir() else pkg_gov_dir
        try:
            proc = subprocess.run(
                [lean_bin, "--print-libdir"],
                cwd=str(gov_dir) if gov_dir.is_dir() else None,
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


def _ensure_lean_runtime_loaded() -> None:
    global _LEAN_SHARED
    if _LEAN_SHARED is not None:
        return
    shared_path = _find_lean_shared_library()
    if shared_path is not None:
        _LEAN_SHARED = ctypes.CDLL(str(shared_path), mode=ctypes.RTLD_GLOBAL)


def _default_library_path() -> pathlib.Path:
    env_override = os.environ.get("ARKHE_GOVERNANCE_LIB")
    if env_override:
        return pathlib.Path(env_override)
    ext = ".dylib" if sys.platform == "darwin" else ".so"
    lib_rel = (
        pathlib.Path("src")
        / "Governance"
        / ".lake"
        / "build"
        / "lib"
        / f"libgovernance__proofs_Governance{ext}"
    )
    cwd_candidate = pathlib.Path.cwd() / lib_rel
    if cwd_candidate.is_file():
        return cwd_candidate
    pkg_candidate = pathlib.Path(__file__).resolve().parent / lib_rel
    if pkg_candidate.is_file():
        return pkg_candidate
    return cwd_candidate


def load_governance_library(path: str | os.PathLike[str] | None = None) -> ctypes.CDLL:
    """Carrega (com cache) a biblioteca compartilhada compilada a partir do Lean 4."""
    global _LIB
    if path is None and _LIB is not None:
        return _LIB

    lib_path = pathlib.Path(path) if path is not None else _default_library_path()
    if not lib_path.is_file():
        raise FileNotFoundError(
            f"Biblioteca de validadores Lean 4 não encontrada em '{lib_path}'. "
            "Execute `lake build` em `src/Governance/` antes de invocar os validadores."
        )

    _ensure_lean_runtime_loaded()
    lib = ctypes.CDLL(str(lib_path))

    # --- Integrity.ToonLedgerTheorems ---
    lib.arkhe_toon_validate_genesis.argtypes = [_U64] * 13
    lib.arkhe_toon_validate_genesis.restype = _U8

    lib.arkhe_toon_validate_link.argtypes = [_U64] * 18
    lib.arkhe_toon_validate_link.restype = _U8

    lib.arkhe_toon_validate_block_hash.argtypes = [_U64] * 8
    lib.arkhe_toon_validate_block_hash.restype = _U8

    # --- Randomness.ARPAVerifiable ---
    lib.arkhe_arpa_validate_fulfillment.argtypes = [_U64] * 8
    lib.arkhe_arpa_validate_fulfillment.restype = _U8

    lib.arkhe_arpa_seed_bits.argtypes = [_U64]
    lib.arkhe_arpa_seed_bits.restype = _U64

    # --- Statistics.LikelihoodTheorems ---
    lib.arkhe_likelihood_validate_report.argtypes = [_U64] * 5
    lib.arkhe_likelihood_validate_report.restype = _U8

    lib.arkhe_likelihood_is_signal.argtypes = [_U64, _U64]
    lib.arkhe_likelihood_is_signal.restype = _U8

    # --- External.ClusterProtocol ---
    lib.arkhe_cluster_validate_response.argtypes = [_U64, _U64, _U64, _U64, _U8]
    lib.arkhe_cluster_validate_response.restype = _U8

    lib.arkhe_cluster_price_per_chat_mills.argtypes = [_U8]
    lib.arkhe_cluster_price_per_chat_mills.restype = _U64

    # --- Thermodynamics.ExactInequalities ---
    lib.arkhe_thermo_validate_landauer.argtypes = [_U64, _U64]
    lib.arkhe_thermo_validate_landauer.restype = _U8

    lib.arkhe_thermo_validate_monotonic_step.argtypes = [_U64, _U64]
    lib.arkhe_thermo_validate_monotonic_step.restype = _U8

    lib.arkhe_thermo_mean_div_le_self.argtypes = [_U64, _U64]
    lib.arkhe_thermo_mean_div_le_self.restype = _U8

    # --- Metatron.CubeTheorems ---
    lib.arkhe_metatron_validate_cube.argtypes = [_U64, _U64]
    lib.arkhe_metatron_validate_cube.restype = _U8

    lib.arkhe_metatron_validate_evolution.argtypes = [_U64] * 7
    lib.arkhe_metatron_validate_evolution.restype = _U8

    if path is None:
        _LIB = lib
    return lib


def hex256_to_limbs(hex_str: str) -> tuple[int, int, int, int]:
    """Converte um digest hexadecimal de 256 bits (64 caracteres hex) em 4 limbs uint64 big-endian."""
    if not isinstance(hex_str, str):
        raise ValueError("Digest hexadecimal deve ser uma string.")
    cleaned = hex_str[2:] if hex_str.startswith(("0x", "0X")) else hex_str
    if len(cleaned) != 64:
        raise ValueError(
            f"Digest hexadecimal de 256 bits deve ter 64 caracteres, recebido {len(cleaned)}."
        )
    raw = bytes.fromhex(cleaned)
    return (
        int.from_bytes(raw[0:8], "big"),
        int.from_bytes(raw[8:16], "big"),
        int.from_bytes(raw[16:24], "big"),
        int.from_bytes(raw[24:32], "big"),
    )


def _check_u64(value: int) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and 0 <= value < (1 << 64)


# ---------------------------------------------------------------------------
# Integrity.ToonLedgerTheorems
# ---------------------------------------------------------------------------


def validate_toon_genesis(height: int, prev_hash: str, block_hash: str, expected_hash: str) -> bool:
    if not _check_u64(height):
        return False
    try:
        p0, p1, p2, p3 = hex256_to_limbs(prev_hash)
        b0, b1, b2, b3 = hex256_to_limbs(block_hash)
        e0, e1, e2, e3 = hex256_to_limbs(expected_hash)
    except ValueError:
        return False
    lib = load_governance_library()
    return bool(
        lib.arkhe_toon_validate_genesis(height, p0, p1, p2, p3, b0, b1, b2, b3, e0, e1, e2, e3)
    )


def validate_toon_link(
    prev_height: int,
    curr_height: int,
    prev_block_hash: str,
    curr_prev_hash: str,
    curr_block_hash: str,
    expected_hash: str,
) -> bool:
    if not (_check_u64(prev_height) and _check_u64(curr_height)):
        return False
    try:
        pb0, pb1, pb2, pb3 = hex256_to_limbs(prev_block_hash)
        cp0, cp1, cp2, cp3 = hex256_to_limbs(curr_prev_hash)
        cb0, cb1, cb2, cb3 = hex256_to_limbs(curr_block_hash)
        e0, e1, e2, e3 = hex256_to_limbs(expected_hash)
    except ValueError:
        return False
    lib = load_governance_library()
    return bool(
        lib.arkhe_toon_validate_link(
            prev_height,
            curr_height,
            pb0,
            pb1,
            pb2,
            pb3,
            cp0,
            cp1,
            cp2,
            cp3,
            cb0,
            cb1,
            cb2,
            cb3,
            e0,
            e1,
            e2,
            e3,
        )
    )


def validate_toon_block_hash(block_hash: str, expected_hash: str) -> bool:
    try:
        b0, b1, b2, b3 = hex256_to_limbs(block_hash)
        e0, e1, e2, e3 = hex256_to_limbs(expected_hash)
    except ValueError:
        return False
    lib = load_governance_library()
    return bool(lib.arkhe_toon_validate_block_hash(b0, b1, b2, b3, e0, e1, e2, e3))


# ---------------------------------------------------------------------------
# Randomness.ARPAVerifiable
# ---------------------------------------------------------------------------


def validate_arpa_fulfillment(request_id_hex: str, randomness_hex: str) -> bool:
    try:
        r0, r1, r2, r3 = hex256_to_limbs(request_id_hex)
        d0, d1, d2, d3 = hex256_to_limbs(randomness_hex)
    except ValueError:
        return False
    lib = load_governance_library()
    return bool(lib.arkhe_arpa_validate_fulfillment(r0, r1, r2, r3, d0, d1, d2, d3))


def arpa_seed_bits(top64: int) -> int:
    if not _check_u64(top64):
        raise ValueError("top64 deve ser um inteiro sem sinal de 64 bits.")
    lib = load_governance_library()
    return int(lib.arkhe_arpa_seed_bits(top64))


# ---------------------------------------------------------------------------
# Statistics.LikelihoodTheorems
# ---------------------------------------------------------------------------


def validate_likelihood_report(
    mu_hat_ppm: int,
    p_local_ppm: int,
    p_global_ppm: int,
    chi2_thousandths: int,
    num_events: int,
) -> bool:
    if not all(
        _check_u64(v) for v in (mu_hat_ppm, p_local_ppm, p_global_ppm, chi2_thousandths, num_events)
    ):
        return False
    lib = load_governance_library()
    return bool(
        lib.arkhe_likelihood_validate_report(
            mu_hat_ppm, p_local_ppm, p_global_ppm, chi2_thousandths, num_events
        )
    )


def likelihood_is_signal(sig_global_thousandths: int, mu_hat_ppm: int) -> bool:
    if not (_check_u64(sig_global_thousandths) and _check_u64(mu_hat_ppm)):
        return False
    lib = load_governance_library()
    return bool(lib.arkhe_likelihood_is_signal(sig_global_thousandths, mu_hat_ppm))


# ---------------------------------------------------------------------------
# External.ClusterProtocol
# ---------------------------------------------------------------------------


def validate_cluster_response(
    max_tokens: int,
    prompt_tokens: int,
    completion_tokens: int,
    total_tokens: int,
    has_content: bool,
) -> bool:
    if not all(_check_u64(v) for v in (max_tokens, prompt_tokens, completion_tokens, total_tokens)):
        return False
    lib = load_governance_library()
    return bool(
        lib.arkhe_cluster_validate_response(
            max_tokens, prompt_tokens, completion_tokens, total_tokens, 1 if has_content else 0
        )
    )


def cluster_price_per_chat_mills() -> int:
    lib = load_governance_library()
    return int(lib.arkhe_cluster_price_per_chat_mills(0))


# ---------------------------------------------------------------------------
# Thermodynamics.ExactInequalities
# ---------------------------------------------------------------------------


def validate_thermo_landauer(energy_cut: int, bits_erased: int) -> bool:
    if not (_check_u64(energy_cut) and _check_u64(bits_erased)):
        return False
    lib = load_governance_library()
    return bool(lib.arkhe_thermo_validate_landauer(energy_cut, bits_erased))


def validate_thermo_monotonic_step(prev_total: int, energy_cut: int) -> bool:
    if not (_check_u64(prev_total) and _check_u64(energy_cut)):
        return False
    lib = load_governance_library()
    return bool(lib.arkhe_thermo_validate_monotonic_step(prev_total, energy_cut))


def thermo_mean_div_le_self(a: int, b: int) -> bool:
    if not (_check_u64(a) and _check_u64(b)):
        return False
    lib = load_governance_library()
    return bool(lib.arkhe_thermo_mean_div_le_self(a, b))


# ---------------------------------------------------------------------------
# Metatron.CubeTheorems
# ---------------------------------------------------------------------------


def validate_metatron_cube(handover_millionths: int, norm_millionths: int) -> bool:
    if not (_check_u64(handover_millionths) and _check_u64(norm_millionths)):
        return False
    lib = load_governance_library()
    return bool(lib.arkhe_metatron_validate_cube(handover_millionths, norm_millionths))


def validate_metatron_evolution(
    handover_before: int,
    norm_before: int,
    steps_before: int,
    handover_after: int,
    norm_after: int,
    steps_after: int,
    k: int,
) -> bool:
    vals = (handover_before, norm_before, steps_before, handover_after, norm_after, steps_after, k)
    if not all(_check_u64(v) for v in vals):
        return False
    lib = load_governance_library()
    return bool(lib.arkhe_metatron_validate_evolution(*vals))
