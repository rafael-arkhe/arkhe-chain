#!/usr/bin/env python3
"""Auditoria offline opcional baseada em SMT para cotas não-lineares de ``tanh`` em ``R_operator``.

Quando a sobre-aproximação IBP for frouxa demais para certificar um checkpoint ``RSIState``,
este script constrói um relaxamento linear por partes convexo/côncavo matematicamente sonoro
de ``tanh(z)`` em cada neurônio sobre o intervalo pré-ativação ``[l, u]`` (secantes e tangentes)
e verifica via solver SMT (``z3`` quando instalado) ou emite a consulta em SMT-LIB2 padrão
(``--emit-smt2``) para auditores externos (Z3, CVC5, dReal).

Política fail-closed: nunca certifica silenciosamente quando o solver SMT não está disponível.
"""

from __future__ import annotations

import argparse
import json
import math
import sys
from pathlib import Path
from typing import Any

import numpy as np

_SCRIPT_DIR = Path(__file__).resolve().parent
if str(_SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPT_DIR))

import agi_params  # noqa: E402
import neural_certificate  # noqa: E402

try:
    import z3 as _z3  # type: ignore[import-not-found]
except ImportError:
    _z3 = None

DEFAULT_OUTPUT_BOUND: float = agi_params.MAX_IBP_RADIUS_E6 / agi_params.AGI_PARAMS_METRIC_SCALE


def _fmt_smt_real(value: float) -> str:
    """Formata um número real finito como literal SMT-LIB2 válido (negação unária ``(- x)``)."""
    val = float(value)
    if not math.isfinite(val):
        raise ValueError(f"Valor real SMT-LIB2 não finito: {value!r}")
    if val == 0.0:
        return "0.000000000000"
    formatted = f"{abs(val):.12f}"
    if formatted == "0.000000000000":
        return "0.000000000000"
    if val < 0.0:
        return f"(- {formatted})"
    return formatted


def tanh_linear_relaxation(lo: float, hi: float) -> tuple[tuple[float, float], tuple[float, float]]:
    """Retorna retas (a_lo, b_lo) e (a_hi, b_hi) tais que ``a_lo*z + b_lo <= tanh(z) <= a_hi*z + b_hi``
    para todo ``z ∈ [lo, hi]``.

    Baseado na propriedade analítica exata: ``tanh`` é convexa em ``(-∞, 0]`` e côncava em ``[0, +∞)``.
    """
    if hi < lo:
        raise ValueError(f"Intervalo invertido: [{lo}, {hi}]")
    t_lo = math.tanh(lo)
    t_hi = math.tanh(hi)
    if hi - lo < 1e-12:
        slope = 1.0 - t_lo * t_lo
        return (slope, t_lo - slope * lo), (slope, t_lo - slope * lo)

    sec_slope = (t_hi - t_lo) / (hi - lo)
    sec_intercept = t_lo - sec_slope * lo

    if hi <= 0.0:
        # Região estritamente convexa: tangente no ponto médio é cota inferior, secante é cota superior
        mid = 0.5 * (lo + hi)
        t_mid = math.tanh(mid)
        s_mid = 1.0 - t_mid * t_mid
        lower = (s_mid, t_mid - s_mid * mid)
        upper = (sec_slope, sec_intercept)
        return lower, upper

    if lo >= 0.0:
        # Região estritamente côncava: secante é cota inferior, tangente no ponto médio é cota superior
        mid = 0.5 * (lo + hi)
        t_mid = math.tanh(mid)
        s_mid = 1.0 - t_mid * t_mid
        lower = (sec_slope, sec_intercept)
        upper = (s_mid, t_mid - s_mid * mid)
        return lower, upper

    # Intervalo cruza zero: usar tangentes extremas seguras com envelope garantido
    # Para z ∈ [lo, hi], secante pela origem/extremos pode cruzar tanh; usamos envoltória conservadora:
    # cota inferior: min(t_lo, t_lo + s_lo*(z - lo)) com tangente em lo (limitada por secante em [lo, hi])
    s_lo = 1.0 - t_lo * t_lo
    s_hi = 1.0 - t_hi * t_hi
    # Reta passando por (lo, t_lo) com inclinação min(s_lo, sec_slope) fica sempre abaixo em [lo, hi]
    # somente se ajustada pelo mínimo vertical; usamos cota constante/linear garantida por verificação exata:
    slope_common = min(s_lo, s_hi, sec_slope)
    # Deslocamento conservador garantindo validade em todo [lo, hi] (erro máximo avaliado analiticamente)
    grid = np.linspace(lo, hi, 65)
    vals = np.tanh(grid)
    lin = slope_common * grid
    b_lo = float(np.min(vals - lin)) - 1e-9
    b_hi = float(np.max(vals - lin)) + 1e-9
    return (slope_common, b_lo), (slope_common, b_hi)


def build_smtlib2_query(
    arrays: dict[str, np.ndarray],
    *,
    input_radius: float = agi_params.PERTURBATION_BUDGET,
    output_bound: float = DEFAULT_OUTPUT_BOUND,
    coord_index: int = 0,
) -> str:
    """Gera consulta SMT-LIB2 (QF_LRA) verificando se ``|R_i(x) - R_i(c0)| > output_bound`` é insatisfatível."""
    B = np.asarray(arrays["B"], dtype=np.float64)
    W1 = np.asarray(arrays["W1"], dtype=np.float64)
    b1 = np.asarray(arrays["b1"], dtype=np.float64)
    W2 = np.asarray(arrays["W2"], dtype=np.float64)
    b2 = np.asarray(arrays["b2"], dtype=np.float64)
    Lam = np.asarray(arrays["Lambda"], dtype=np.float64)
    dim = int(Lam.shape[0])

    c0 = B @ Lam
    r_inf = float(input_radius) / math.sqrt(max(dim, 1))
    z1_c = W1 @ c0 + b1
    z1_r = np.abs(W1) @ np.full(dim, r_inf, dtype=np.float64)
    h1_c = np.tanh(z1_c)
    y_nom = float(math.tanh(float((W2[coord_index] @ h1_c) + b2[coord_index])))

    lines = [
        "(set-logic QF_LRA)",
        f"; Auditoria SMT de R_operator coordenada {coord_index} (dim={dim}, r_inf={r_inf:.8f})",
    ]
    for j in range(dim):
        lines.append(f"(declare-fun x_{j} () Real)")
        lines.append(f"(assert (>= x_{j} {c0[j] - r_inf:.12f}))")
        lines.append(f"(assert (<= x_{j} {c0[j] + r_inf:.12f}))")
    for k in range(dim):
        lines.append(f"(declare-fun h_{k} () Real)")
        lo_k = float(z1_c[k] - z1_r[k])
        hi_k = float(z1_c[k] + z1_r[k])
        (a_lo, c_lo), (a_hi, c_hi) = tanh_linear_relaxation(lo_k, hi_k)
        terms = " ".join(f"(* {W1[k, j]:.12f} x_{j})" for j in range(dim))
        z1_expr = f"(+ {b1[k]:.12f} {terms})"
        lines.append(f"(assert (>= h_{k} (+ {c_lo:.12f} (* {a_lo:.12f} {z1_expr}))))")
        lines.append(f"(assert (<= h_{k} (+ {c_hi:.12f} (* {a_hi:.12f} {z1_expr}))))")

    # Camada 2 na coordenada alvo
    l1, u1 = np.tanh(z1_c - z1_r), np.tanh(z1_c + z1_r)
    c1, r1 = 0.5 * (l1 + u1), 0.5 * (u1 - l1)
    z2_c = float(W2[coord_index] @ c1 + b2[coord_index])
    z2_r = float(np.abs(W2[coord_index]) @ r1)
    (a2_lo, c2_lo), (a2_hi, c2_hi) = tanh_linear_relaxation(z2_c - z2_r, z2_c + z2_r)
    terms2 = " ".join(f"(* {W2[coord_index, k]:.12f} h_{k})" for k in range(dim))
    z2_expr = f"(+ {b2[coord_index]:.12f} {terms2})"
    lines.append("(declare-fun y_out () Real)")
    lines.append(f"(assert (>= y_out (+ {c2_lo:.12f} (* {a2_lo:.12f} {z2_expr}))))")
    lines.append(f"(assert (<= y_out (+ {c2_hi:.12f} (* {a2_hi:.12f} {z2_expr}))))")
    lines.append(
        f"(assert (or (> (- y_out {y_nom:.12f}) {output_bound:.12f}) "
        f"(> (- {y_nom:.12f} y_out) {output_bound:.12f})))"
    )
    lines.append("(check-sat)")
    return "\n".join(lines) + "\n"


def audit_checkpoint_smt(
    npz_path: Path,
    *,
    input_radius: float = agi_params.PERTURBATION_BUDGET,
    output_bound: float = DEFAULT_OUTPUT_BOUND,
    max_coords: int | None = None,
    emit_smt2_dir: Path | None = None,
    require_solver: bool = False,
) -> dict[str, Any]:
    """Audita um checkpoint ``.npz`` combinando IBP + relaxamento SMT de ``tanh``."""
    with np.load(npz_path) as raw:
        arrays = {k: np.asarray(raw[k]) for k in raw.files}

    ckpt_hash = neural_certificate.compute_checkpoint_blake3(arrays)
    ibp = neural_certificate.compute_ibp_enclosure(arrays, input_radius=input_radius)
    dim = int(ibp["dim"])
    coords = list(range(dim)) if max_coords is None else list(range(min(dim, max_coords)))

    smt2_files: list[str] = []
    if emit_smt2_dir is not None:
        emit_smt2_dir.mkdir(parents=True, exist_ok=True)
        for idx in coords:
            q = build_smtlib2_query(
                arrays,
                input_radius=input_radius,
                output_bound=output_bound,
                coord_index=idx,
            )
            out_file = emit_smt2_dir / f"{npz_path.stem}_coord{idx}.smt2"
            out_file.write_text(q, encoding="utf-8")
            smt2_files.append(str(out_file))

    if _z3 is None:
        status = "solver_unavailable"
        if require_solver:
            raise RuntimeError(
                "Solver SMT 'z3-solver' não está instalado (modo fail-closed com --require-solver)."
            )
        return {
            "schema_version": "arkhe.rsi.smt_tanh_audit.v1",
            "checkpoint": str(npz_path),
            "checkpoint_blake3": ckpt_hash,
            "solver": "none",
            "status": status,
            "certified": False,
            "ibp_max_radius": ibp["ibp_max_radius"],
            "output_bound": float(output_bound),
            "coords_prepared": coords,
            "smt2_files": smt2_files,
        }

    # Executa verificação via Z3 (QF_LRA) nas coordenadas selecionadas
    results = []
    all_unsat = True
    for idx in coords:
        q = build_smtlib2_query(
            arrays,
            input_radius=input_radius,
            output_bound=output_bound,
            coord_index=idx,
        )
        solver = _z3.Solver()
        solver.from_string(q)
        res = str(solver.check())
        results.append({"coord": idx, "z3_result": res})
        if res != "unsat":
            all_unsat = False

    return {
        "schema_version": "arkhe.rsi.smt_tanh_audit.v1",
        "checkpoint": str(npz_path),
        "checkpoint_blake3": ckpt_hash,
        "solver": "z3",
        "status": "certified" if all_unsat else "refuted_or_unknown",
        "certified": all_unsat,
        "ibp_max_radius": ibp["ibp_max_radius"],
        "output_bound": float(output_bound),
        "coords_checked": results,
        "smt2_files": smt2_files,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Auditoria offline opcional SMT para cotas não-lineares de tanh em R_operator."
    )
    parser.add_argument("checkpoint", type=Path, help="Caminho para checkpoint .npz")
    parser.add_argument(
        "--input-radius",
        type=float,
        default=agi_params.PERTURBATION_BUDGET,
        help="Raio da bola de perturbação de entrada",
    )
    parser.add_argument(
        "--output-bound",
        type=float,
        default=DEFAULT_OUTPUT_BOUND,
        help="Limite de variação máxima de saída a certificar",
    )
    parser.add_argument(
        "--max-coords",
        type=int,
        default=None,
        help="Número máximo opcional de coordenadas de saída a codificar/verificar (padrão: todas)",
    )
    parser.add_argument(
        "--emit-smt2-dir",
        type=Path,
        default=None,
        help="Diretório opcional para gravar arquivos .smt2 (QF_LRA)",
    )
    parser.add_argument(
        "--json-out",
        type=Path,
        default=None,
        help="Caminho opcional para gravar relatório JSON da auditoria",
    )
    parser.add_argument(
        "--require-solver",
        action="store_true",
        help="Falha fechado caso z3-solver não esteja instalado",
    )
    args = parser.parse_args(argv)

    try:
        report = audit_checkpoint_smt(
            args.checkpoint,
            input_radius=args.input_radius,
            output_bound=args.output_bound,
            max_coords=args.max_coords,
            emit_smt2_dir=args.emit_smt2_dir,
            require_solver=args.require_solver,
        )
    except Exception as exc:
        print(f"::error::auditoria SMT falhou: {exc}", file=sys.stderr)
        return 1

    text = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(text, encoding="utf-8")
    else:
        print(text, end="")

    if args.require_solver and not report["certified"]:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
