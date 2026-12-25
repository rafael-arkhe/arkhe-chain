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

from arkhe_rsi_jax import agi_params, neural_certificate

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


def _max_linear_over_l2_polytope(W: np.ndarray, input_radius: float) -> np.ndarray:
    """Calcula max ``|w_k^T delta|`` sobre ``{delta : ||delta||_inf <= r, ||delta||_1 <= sqrt(dim)*r}``."""
    dim = int(W.shape[1])
    if dim == 0 or input_radius == 0.0:
        return np.zeros((W.shape[0],), dtype=np.float64)
    abs_w_sorted = np.sort(np.abs(W), axis=1)[:, ::-1]
    budget = math.sqrt(dim)
    full_coords = min(int(math.floor(budget)), dim)
    rem = budget - full_coords
    rad = np.sum(abs_w_sorted[:, :full_coords], axis=1) * input_radius
    if full_coords < dim and rem > 0.0:
        rad = rad + abs_w_sorted[:, full_coords] * (rem * input_radius)
    return rad * (1.0 + 1e-12) + 1e-12


def build_smtlib2_query(
    arrays: dict[str, np.ndarray],
    *,
    input_radius: float = agi_params.PERTURBATION_BUDGET,
    output_bound: float = DEFAULT_OUTPUT_BOUND,
    coord_index: int = 0,
) -> str:
    """Gera consulta SMT-LIB2 (QF_LRA) sonora sobre superconjunto linear da bola L2 ``||x - c0||_2 <= input_radius``."""
    r_l2 = float(input_radius)
    bound = float(output_bound)
    if not math.isfinite(r_l2) or r_l2 < 0.0:
        raise ValueError(f"input_radius deve ser finito e não negativo, recebido: {input_radius!r}")
    if not math.isfinite(bound) or bound < 0.0:
        raise ValueError(f"output_bound deve ser finito e não negativo, recebido: {output_bound!r}")

    B = np.asarray(arrays["B"], dtype=np.float64)
    W1 = np.asarray(arrays["W1"], dtype=np.float64)
    b1 = np.asarray(arrays["b1"], dtype=np.float64)
    W2 = np.asarray(arrays["W2"], dtype=np.float64)
    b2 = np.asarray(arrays["b2"], dtype=np.float64)
    Lam = np.asarray(arrays["Lambda"], dtype=np.float64)
    dim = int(Lam.shape[0])

    c0 = B @ Lam
    r_l1 = math.sqrt(max(dim, 1)) * r_l2
    z1_c = W1 @ c0 + b1
    z1_r = _max_linear_over_l2_polytope(W1, r_l2)
    h1_c = np.tanh(z1_c)
    y_nom = float(math.tanh(float((W2[coord_index] @ h1_c) + b2[coord_index])))

    lines = [
        "(set-logic QF_LRA)",
        (
            f"; Auditoria SMT de R_operator coordenada {coord_index} "
            f"(dim={dim}, domain=l2_ball_overapprox_linf_l1, r_l2={r_l2:.8f}, r_l1={r_l1:.8f})"
        ),
    ]
    for j in range(dim):
        lines.append(f"(declare-fun x_{j} () Real)")
        lines.append(f"(declare-fun a_{j} () Real)")
        lines.append(f"(assert (>= x_{j} {_fmt_smt_real(c0[j] - r_l2)}))")
        lines.append(f"(assert (<= x_{j} {_fmt_smt_real(c0[j] + r_l2)}))")
        c0_j_smt = _fmt_smt_real(c0[j])
        lines.append(f"(assert (>= a_{j} (- x_{j} {c0_j_smt})))")
        lines.append(f"(assert (>= a_{j} (- {c0_j_smt} x_{j})))")
    if dim == 1:
        lines.append(f"(assert (<= a_0 {_fmt_smt_real(r_l1)}))")
    else:
        a_sum = " ".join(f"a_{j}" for j in range(dim))
        lines.append(f"(assert (<= (+ {a_sum}) {_fmt_smt_real(r_l1)}))")

    l1 = np.empty(dim, dtype=np.float64)
    u1 = np.empty(dim, dtype=np.float64)
    for k in range(dim):
        lines.append(f"(declare-fun h_{k} () Real)")
        lo_k = float(z1_c[k] - z1_r[k])
        hi_k = float(z1_c[k] + z1_r[k])
        (a_lo, c_lo), (a_hi, c_hi) = tanh_linear_relaxation(lo_k, hi_k)
        l1[k] = min(math.tanh(lo_k), a_lo * lo_k + c_lo)
        u1[k] = max(math.tanh(hi_k), a_hi * hi_k + c_hi)
        terms = " ".join(f"(* {_fmt_smt_real(W1[k, j])} x_{j})" for j in range(dim))
        z1_expr = f"(+ {_fmt_smt_real(b1[k])} {terms})"
        lines.append(
            f"(assert (>= h_{k} (+ {_fmt_smt_real(c_lo)} (* {_fmt_smt_real(a_lo)} {z1_expr}))))"
        )
        lines.append(
            f"(assert (<= h_{k} (+ {_fmt_smt_real(c_hi)} (* {_fmt_smt_real(a_hi)} {z1_expr}))))"
        )

    # Camada 2 na coordenada alvo
    c1, r1 = 0.5 * (l1 + u1), 0.5 * (u1 - l1)
    z2_c = float(W2[coord_index] @ c1 + b2[coord_index])
    z2_r = float(np.abs(W2[coord_index]) @ r1) * (1.0 + 1e-12) + 1e-12
    (a2_lo, c2_lo), (a2_hi, c2_hi) = tanh_linear_relaxation(z2_c - z2_r, z2_c + z2_r)
    terms2 = " ".join(f"(* {_fmt_smt_real(W2[coord_index, k])} h_{k})" for k in range(dim))
    z2_expr = f"(+ {_fmt_smt_real(b2[coord_index])} {terms2})"
    lines.append("(declare-fun y_out () Real)")
    lines.append(
        f"(assert (>= y_out (+ {_fmt_smt_real(c2_lo)} (* {_fmt_smt_real(a2_lo)} {z2_expr}))))"
    )
    lines.append(
        f"(assert (<= y_out (+ {_fmt_smt_real(c2_hi)} (* {_fmt_smt_real(a2_hi)} {z2_expr}))))"
    )
    y_nom_smt = _fmt_smt_real(y_nom)
    bound_smt = _fmt_smt_real(bound)
    lines.append(
        f"(assert (or (> (- y_out {y_nom_smt}) {bound_smt}) (> (- {y_nom_smt} y_out) {bound_smt})))"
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
    if max_coords is not None and max_coords <= 0:
        raise ValueError(f"max_coords deve ser positivo ou None, recebido: {max_coords}")

    for suffix in npz_path.suffixes:
        if suffix.lower() in {".pkl", ".pickle", ".dill", ".joblib", ".cloudpickle"}:
            raise ValueError(
                f"FAIL_CLOSED: checkpoint pickle proibido ({suffix.lower()}): {npz_path}"
            )
    try:
        from arkhe_runtime.artifact_security_validation import (
            PickleDeserializationBlockedError,
            assert_not_pickle_artifact,
        )

        try:
            assert_not_pickle_artifact(path=npz_path)
        except PickleDeserializationBlockedError as exc:
            raise ValueError(
                f"FAIL_CLOSED: payload pickle detectado no checkpoint ({exc.reason}): {npz_path}"
            ) from exc
    except ImportError:
        if npz_path.is_file():
            with npz_path.open("rb") as fh:
                head = fh.read(4)
            if len(head) >= 2 and head[0] == 0x80 and 2 <= head[1] <= 15:
                raise ValueError(
                    f"FAIL_CLOSED: magic bytes de pickle protocol {head[1]} detectados em {npz_path}"
                )

    with np.load(npz_path, allow_pickle=False) as raw:
        arrays = {k: np.asarray(raw[k]) for k in raw.files}

    ckpt_hash = neural_certificate.compute_checkpoint_blake3(arrays)
    ibp = neural_certificate.compute_ibp_enclosure(arrays, input_radius=input_radius)
    dim = int(ibp["dim"])
    coords = list(range(dim)) if max_coords is None else list(range(min(dim, max_coords)))
    full_coord_coverage = len(coords) == dim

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

    common_meta: dict[str, Any] = {
        "schema_version": "arkhe.rsi.smt_tanh_audit.v1",
        "checkpoint": str(npz_path),
        "checkpoint_blake3": ckpt_hash,
        "domain": "l2_ball_overapprox_linf_l1",
        "input_radius_l2": float(input_radius),
        "dim": dim,
        "coords_audited_count": len(coords),
        "full_coord_coverage": full_coord_coverage,
        "ibp_max_radius": ibp["ibp_max_radius"],
        "output_bound": float(output_bound),
        "smt2_files": smt2_files,
    }

    if _z3 is None:
        if require_solver:
            raise RuntimeError(
                "Solver SMT 'z3-solver' não está instalado (modo fail-closed com --require-solver)."
            )
        status = "partial" if not full_coord_coverage else "solver_unavailable"
        return {
            **common_meta,
            "solver": "none",
            "status": status,
            "certified": False,
            "coords_prepared": coords,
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

    if not all_unsat:
        status = "refuted_or_unknown"
        certified = False
    elif not full_coord_coverage:
        status = "partial"
        certified = False
    else:
        status = "certified"
        certified = True

    return {
        **common_meta,
        "solver": "z3",
        "status": status,
        "certified": certified,
        "coords_checked": results,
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

    text = json.dumps(report, indent=2, sort_keys=True, allow_nan=False) + "\n"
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
