"""
ARKHE-RSI-v3.3 — Recursao de Interferencia com Ensemble
============================================================================
Aprimoramentos sobre v3.1 (as tres melhorias acordadas):
  1. --eig-jitter EPS : rho <- (1-eps)*rho + eps*I/dim antes de eigvalsh,
     estabilizando o gradiente perto de autovalores degenerados (0 = off).
  2. Modo "explore" : MAXIMIZA o rank efetivo (1/Tr rho^2). Implementado como
     MINIMIZAR a pureza Tr(rho^2) -- objetivo suave e estavel, matematicamente
     equivalente a maximizar 1/P, mas sem o 1/P^2 explosivo no gradiente.
     (Modo "sharp" continua minimizando S(rho) -> estado puro.)
  3. Visualizacao interativa : todas as espirais sao PRE-COMPUTADAS em arrays
     NumPy; o callback do slider so faz set_data/set_sizes -- zero JAX no GUI.

Otimizadores: adam (default) e sgd-momentum, ambos com gradient clipping global.
Medicao honesta: a chave de ensemble do treino e controlada por --train-key-mode
(stochastic = subchave nova por passo, default em sharp; fixed = chave fixa de
treino disjunta de eval_key para estabilidade, default em explore). As metricas
de trajetoria sempre avaliam density_matrix em uma eval_key held-out derivada de
--seed que nunca se sobrepoe ao calculo de gradiente; inicializacao, piso de
ruido e evento Nostr recebem subchaves independentes.

Uso:
  python arkhe_rsi_v3_3.py --mode sharp   --steps 80  --eig-jitter 1e-6
  python arkhe_rsi_v3_3.py --mode explore --steps 150 --optimizer adam
  python arkhe_rsi_v3_3.py --mode sharp   --steps 60  --interactive
============================================================================
"""

import argparse
import os
import time
import warnings

warnings.filterwarnings("ignore", category=UserWarning, module="matplotlib")

import jax  # noqa: E402, F401
import jax.numpy as jnp  # noqa: E402
import numpy as np  # noqa: E402
from jax import jit, random, value_and_grad, vmap  # noqa: E402, F401

from arkhe_rsi_jax import (  # noqa: E402
    neural_certificate,
    rsi_core,
    rsi_evidence,
)
from arkhe_rsi_jax import rsi_provenance as rsi_provenance  # noqa: E402
from arkhe_rsi_jax.rsi_core import (  # noqa: E402, F401
    DEFAULT_CLIP_NORM,
    DEFAULT_DIM,
    DEFAULT_EIG_JITTER,
    DEFAULT_ENSEMBLE_N,
    DEFAULT_LR,
    DEFAULT_MAX_1D_RMS,
    DEFAULT_MAX_BACKTRACK_STEPS,
    DEFAULT_MAX_SPECTRAL_NORM,
    DEFAULT_MAX_WEIGHT_NORM,
    DEFAULT_MODE,
    DEFAULT_OPTIMIZER,
    DEFAULT_OUTPUT_DIR,
    DEFAULT_PERT,
    DEFAULT_SEED,
    DEFAULT_STEPS,
    DEFAULT_WARMUP_STEPS,
    DEFAULT_WEIGHT_DECAY,
    FIXED_ENSEMBLE_KEY,
    HIGH_DIM_SHARP_MIN_WARMUP_STEPS,
    HIGH_DIM_SHARP_WARMUP_THRESHOLD,
    STEP_BOUND_MARGIN,
    AdamState,
    R_operator,
    RsiPreregProtocol,
    RsiPreregProtocolError,
    RSIState,
    SgdState,
    _all_finite,
    _cap_param_norm,
    _clip,
    _eval_ensemble_entropy_and_purity,
    _get_git_commit,
    _global_norm,
    _normalized_membrane,
    _normalized_membrane_batch,
    _scheduled_step_lr,
    adam_init,
    adam_update,
    density_matrix,
    effective_rank,
    entropy_from_ensemble,
    fidelity,
    gram_matrix,
    membrane,
    purity,
    sample_pair,
    sgd_init,
    sgd_update,
    visibility,
    von_neumann_entropy,
    write_metadata_sidecar,
)

try:
    import matplotlib

    matplotlib.use("Agg")  # padrao headless-safe; trocado sob --interactive
    import matplotlib.pyplot as plt
    from matplotlib.widgets import Button, Slider

    _HAVE_MPL = True
except Exception as _e:  # pragma: no cover - ambiente sem matplotlib
    _HAVE_MPL = False
    _MPL_ERR = _e

# ==============================================================================
# CONFIGURACAO
# ==============================================================================
SCRIPT_VERSION = "RSI-v3.3"

# ==============================================================================
# LOSS SOBRE A TUPLA DE PARAMETROS
# ==============================================================================
# params = (B, W1, b1, W2, b2, Lambda)


def _rho_from_params(params, key, n_samples, pert):
    B, W1, b1, W2, b2, Lambda = params
    return density_matrix(Lambda, B, W1, b1, W2, b2, key, n_samples, pert)


def _loss(params, key, n_samples, pert, mode, eig_jitter):
    if mode == "sharp":
        B, W1, b1, W2, b2, Lambda = params
        return entropy_from_ensemble(Lambda, B, W1, b1, W2, b2, key, n_samples, pert, eig_jitter)
    # explore: minimizar pureza == maximizar rank efetivo (1/P). Suave/estavel.
    rho = _rho_from_params(params, key, n_samples, pert)
    return purity(rho)


# ==============================================================================
# TREINO
# ==============================================================================


def train(
    state,
    key,
    steps=DEFAULT_STEPS,
    lr=DEFAULT_LR,
    mode=DEFAULT_MODE,
    optimizer=DEFAULT_OPTIMIZER,
    n_samples=DEFAULT_ENSEMBLE_N,
    pert=DEFAULT_PERT,
    clip_norm=DEFAULT_CLIP_NORM,
    eig_jitter=DEFAULT_EIG_JITTER,
    weight_decay=DEFAULT_WEIGHT_DECAY,
    max_weight_norm=DEFAULT_MAX_WEIGHT_NORM,
    max_spectral_norm=DEFAULT_MAX_SPECTRAL_NORM,
    max_1d_rms=DEFAULT_MAX_1D_RMS,
    warmup_steps=DEFAULT_WARMUP_STEPS,
    eval_key=None,
    train_key_mode=None,
    max_backtrack_steps=DEFAULT_MAX_BACKTRACK_STEPS,
    prereg_protocol: RsiPreregProtocol | None = None,
):
    if train_key_mode is None:
        train_key_mode = "fixed" if mode == "explore" else "stochastic"
    protocol = (
        prereg_protocol
        if prereg_protocol is not None
        else RsiPreregProtocol.create(
            steps=steps,
            lr=lr,
            max_weight_norm=max_weight_norm,
            max_spectral_norm=max_spectral_norm,
            max_1d_rms=max_1d_rms,
            protocol_id=f"arkhe.rsi.prereg.{SCRIPT_VERSION.lower()}.{mode}",
        )
    )
    return rsi_core.run_training_loop(
        state,
        key,
        loss_fn=_loss,
        prereg_protocol=protocol,
        loss_extra_args=(mode, eig_jitter),
        value_and_grad_fn=value_and_grad,
        sample_pair_fn=sample_pair,
        density_matrix_fn=density_matrix,
        mode=mode,
        optimizer=optimizer,
        n_samples=n_samples,
        pert=pert,
        clip_norm=clip_norm,
        eig_jitter=eig_jitter,
        weight_decay=weight_decay,
        warmup_steps=warmup_steps,
        max_backtrack_steps=max_backtrack_steps,
        eval_key=eval_key,
        eval_loss_fn=lambda s_val, p_val: float(s_val) if mode == "sharp" else float(p_val),
        train_key_mode=train_key_mode,
        grad_norm_key="grad_norm",
        include_lambda_ratio=False,
        include_m_norm=True,
    )


# ==============================================================================
# VISUALIZACAO
# ==============================================================================


def _precompute_spirals(states):
    """Pre-computa (x,y) de cada espiral em NumPy puro (zero JAX no callback)."""
    theta = np.linspace(0, 4 * np.pi, 500)
    r = np.linspace(0.1, 5, 500)
    out = []
    for st in states:
        M = np.asarray(membrane(st.I, st.J, st.B, st.W1, st.b1, st.W2, st.b2))
        amp = 1 + 0.3 * np.sin(theta * 3 + np.linalg.norm(M[:2]) * theta)
        out.append((r * np.cos(theta) * amp, r * np.sin(theta) * amp))
    return out


def plot_static(hist, out_path, mode):
    steps = len(hist["S"])
    if steps == 0:
        print("    [!] Sem dados de metricas para gerar figura estatica.")
        return
    x, y = _precompute_spirals(hist["states"][-1:])[0]
    fig, ax = plt.subplots(2, 3, figsize=(18, 10))
    ax[0, 0].plot(x, y, lw=0.8, color="#00d4ff")
    ax[0, 0].set_title("Arkhe Spiral (final)")
    ax[0, 0].axis("off")
    ax[0, 0].set_aspect("equal")
    ax[0, 1].plot(hist["S"], "o-", color="#ff6b6b", ms=3)
    ax[0, 1].set_title(f"S(rho) — {mode}")
    ax[0, 1].grid(True, alpha=0.3)
    ax[0, 2].plot(hist["P"], "o-", color="#4ecdc4", ms=3)
    ax[0, 2].set_title("Pureza P = Tr(rho^2)")
    ax[0, 2].grid(True, alpha=0.3)
    ax[1, 0].plot(hist["eff_rank"], "o-", color="#a29bfe", ms=3)
    ax[1, 0].set_title("Rank efetivo 1/P")
    ax[1, 0].grid(True, alpha=0.3)
    ax[1, 1].plot(hist["F"], "^-", color="#ffe66d", ms=3, label="F")
    ax[1, 1].plot(hist["V"], "d-", color="#ff8c42", ms=3, label="V")
    ax[1, 1].set_title("Fidelidade / Visibilidade")
    ax[1, 1].legend()
    ax[1, 1].grid(True, alpha=0.3)
    sc = ax[1, 2].scatter(hist["F"], hist["S"], c=range(steps), cmap="viridis", s=40)
    ax[1, 2].set_title("Fidelidade vs S(rho)")
    ax[1, 2].grid(True, alpha=0.3)
    fig.colorbar(sc, ax=ax[1, 2], label="passo")
    plt.tight_layout()
    plt.savefig(out_path, dpi=150, bbox_inches="tight", facecolor="#0a0a0a")
    plt.close(fig)
    print(f"    figura salva em {out_path}")


def _try_gui_backend():
    for backend in ("QtAgg", "Qt5Agg", "TkAgg"):
        try:
            matplotlib.use(backend, force=True)
            import matplotlib.pyplot as _p

            globals()["plt"] = _p
            return True
        except Exception:
            continue
    return False


def interactive_plot(hist, out_path=None, mode="sharp"):
    steps = len(hist["S"])
    if steps == 0:
        print("Sem dados.")
        return
    spirals = _precompute_spirals(hist["states"])  # pre-computa ANTES do GUI
    if not _try_gui_backend():
        print("    [!] Sem backend GUI (headless); gerando figura estatica.")
        if out_path:
            plot_static(hist, out_path, mode)
        return

    S, P, F, V = hist["S"], hist["P"], hist["F"], hist["V"]
    fig, axes = plt.subplots(2, 2, figsize=(14, 10))
    plt.subplots_adjust(left=0.08, bottom=0.25, right=0.95, top=0.93)
    ax_sp, ax_S, ax_P, ax_sc = axes[0, 0], axes[0, 1], axes[1, 0], axes[1, 1]

    slider = Slider(
        plt.axes([0.15, 0.10, 0.65, 0.03]),
        "Passo",
        0,
        steps - 1,
        valinit=steps - 1,
        valfmt="%d",
        valstep=1,
    )
    xx, yy = spirals[-1]
    (sp_line,) = ax_sp.plot(xx, yy, lw=0.8, color="#00d4ff")
    ax_sp.set_title(f"Arkhe Spiral — S={S[-1]:.4f}")
    ax_sp.set_aspect("equal")
    ax_sp.axis("off")
    ax_S.plot(range(steps), S, "-", color="#ff6b6b", lw=1.5)
    ax_S.set_title("Entropia S(rho)")
    ax_S.grid(True, alpha=0.3)
    ax_P.plot(range(steps), P, "-", color="#4ecdc4", lw=1.5, label="P")
    ax_P.plot(range(steps), V, "-", color="#ffe66d", lw=1.5, label="V")
    ax_P.set_title("Pureza / Visibilidade")
    ax_P.legend()
    ax_P.grid(True, alpha=0.3)
    sc = ax_sc.scatter(F, S, c=range(steps), cmap="viridis", s=40)
    ax_sc.set_title("Fidelidade vs Entropia")
    ax_sc.grid(True, alpha=0.3)
    fig.colorbar(sc, ax=ax_sc, label="passo")
    vS = ax_S.axvline(steps - 1, color="gray", ls="--", alpha=0.5)
    vP = ax_P.axvline(steps - 1, color="gray", ls="--", alpha=0.5)
    (dS,) = ax_S.plot([steps - 1], [S[-1]], "ro", ms=8)
    (dP,) = ax_P.plot([steps - 1], [P[-1]], "ro", ms=8)

    def update(_):  # PURO NumPy — nenhuma chamada JAX aqui
        i = int(slider.val)
        x, y = spirals[i]
        sp_line.set_data(x, y)
        ax_sp.set_title(f"Arkhe Spiral — S={S[i]:.4f}")
        dS.set_data([i], [S[i]])
        dP.set_data([i], [P[i]])
        vS.set_xdata([i])
        vP.set_xdata([i])
        sizes = np.full(steps, 30)
        sizes[i] = 140
        sc.set_sizes(sizes)
        fig.canvas.draw_idle()

    slider.on_changed(update)
    btn = Button(plt.axes([0.85, 0.05, 0.08, 0.04]), "Reset")
    btn.on_clicked(lambda _e: slider.set_val(steps - 1))
    if out_path:
        plt.savefig(out_path, dpi=150, bbox_inches="tight", facecolor="#0a0a0a")
        print(f"    figura salva em {out_path}")
    plt.show()


# ==============================================================================
# EVENTO NOSTR (kind 39000) — apenas montagem local; NAO publica
# ==============================================================================


def prepare_nostr_event(
    state,
    key,
    n_samples=DEFAULT_ENSEMBLE_N,
    pert=DEFAULT_PERT,
    mode="trained",
    accumulator_hash=None,
    delta_bundle_digest=None,
    bundle_header_digest=None,
    private_key_hex=None,
    created_at=None,
    tags=None,
):
    return rsi_core.prepare_nostr_event(
        state,
        key,
        n_samples=n_samples,
        pert=pert,
        mode=mode,
        accumulator_hash=accumulator_hash,
        delta_bundle_digest=delta_bundle_digest,
        bundle_header_digest=bundle_header_digest,
        private_key_hex=private_key_hex,
        created_at=created_at,
        tags=tags,
        script_version=SCRIPT_VERSION,
        include_lambda_ratio=False,
        density_matrix_fn=density_matrix,
    )


# ==============================================================================
# PROVENIENCIA / METADADOS SIDECAR
# ==============================================================================


def build_metadata(
    args,
    *,
    initial_model_sha256=None,
    harness_sha256=None,
    seeds=None,
    compute_cost=None,
):
    return rsi_core.build_metadata(
        args,
        script_version=SCRIPT_VERSION,
        eig_jitter=float(args.eig_jitter),
        train_key_mode=args.train_key_mode,
        git_commit=_get_git_commit(),
        initial_model_sha256=initial_model_sha256,
        harness_sha256=harness_sha256 or rsi_core.compute_harness_sha256(__file__),
        seeds=[int(args.seed)] if seeds is None else seeds,
        compute_cost=compute_cost,
    )


# ==============================================================================
# MAIN
# ==============================================================================


def main():
    p = argparse.ArgumentParser(description="ARKHE-RSI-v3.3")
    rsi_core.add_common_cli_args(
        p,
        lr_default=None,
        lr_help="taxa de aprendizagem (default: 0.02 para sharp e explore)",
        nostr_privkey_env_help=(
            "variavel de ambiente contendo a chave privada secp256k1 (64 hex) "
            "para assinatura NIP-01/BIP-340"
        ),
    )
    p.add_argument(
        "--eig-jitter",
        type=float,
        default=DEFAULT_EIG_JITTER,
        help="[depreciado] eps p/ rho<-(1-eps)rho+eps I/dim (default=0.0)",
    )
    p.add_argument(
        "--train-key-mode",
        default=None,
        choices=["stochastic", "fixed"],
        help="chave de ensemble no treino: stochastic (default em sharp) "
        "ou fixed (chave fixa disjunta de eval_key; default em explore)",
    )
    p.add_argument(
        "--envelope-out",
        default=None,
        help="caminho para gravar SignedRsiEvidenceEnvelope assinado com Ed25519 (JSON)",
    )
    p.add_argument(
        "--extensions-out",
        default=None,
        help="caminho opcional para gravar o anexo canonico rsi_extensions.v1 (JSON)",
    )
    p.add_argument(
        "--signing-key-hex",
        default=None,
        help="semente privada Ed25519 de 32 bytes em hex (64 chars) para assinar o envelope",
    )
    p.add_argument(
        "--signing-key-file",
        default=None,
        help="arquivo contendo semente privada Ed25519 (32 bytes raw ou 64 chars hex)",
    )
    args = p.parse_args()
    if args.lr is None:
        args.lr = DEFAULT_LR
    if args.train_key_mode is None:
        args.train_key_mode = "fixed" if args.mode == "explore" else "stochastic"

    os.makedirs(args.output, exist_ok=True)
    print("=" * 70)
    print(
        f"ARKHE-RSI-v3.3 — modo={args.mode}  opt={args.optimizer}  "
        f"eig_jitter={args.eig_jitter}  train_key_mode={args.train_key_mode}"
    )
    print("=" * 70)

    root_key = random.PRNGKey(args.seed)
    k_init, k_train, k_eval, k_noise, k_nostr = random.split(root_key, 5)
    state = RSIState(args.dim, k_init)
    initial_model_sha256 = rsi_core.compute_initial_state_sha256(state)
    harness_sha256 = rsi_core.compute_harness_sha256(__file__)

    obj = "S(rho)" if args.mode == "sharp" else "rank efetivo (via pureza)"
    print(
        f"\n[1] Treinando ({args.mode}: {obj}, {args.steps} passos, "
        f"lr={args.lr}, wd={args.weight_decay}, max_norm={args.max_weight_norm}, "
        f"max_spec={args.max_spectral_norm}, max_1d_rms={args.max_1d_rms}, "
        f"warmup={args.warmup_steps}, train_key_mode={args.train_key_mode})..."
    )
    train_t0 = time.perf_counter()
    hist = train(
        state,
        k_train,
        steps=args.steps,
        lr=args.lr,
        mode=args.mode,
        optimizer=args.optimizer,
        n_samples=args.ensemble,
        eig_jitter=args.eig_jitter,
        weight_decay=args.weight_decay,
        max_weight_norm=args.max_weight_norm,
        max_spectral_norm=args.max_spectral_norm,
        max_1d_rms=args.max_1d_rms,
        warmup_steps=args.warmup_steps,
        eval_key=k_eval,
        train_key_mode=args.train_key_mode,
    )
    wall_clock_seconds = max(time.perf_counter() - train_t0, 1e-6)
    compute_cost = {
        "estimated_flops": rsi_core.estimate_training_flops(args.dim, args.ensemble, args.steps),
        "wall_clock_seconds": wall_clock_seconds,
    }

    if hist["aborted"]:
        print(f"    [!] Treino abortado: {hist['abort_reason']}")
    if len(hist["S"]) > 0:
        print(
            f"    S(rho):    {hist['S'][0]:.4f} -> {hist['S'][-1]:.4f}  "
            f"(delta {hist['S'][-1] - hist['S'][0]:+.4f})"
        )
        print(f"    P:         {hist['P'][0]:.4f} -> {hist['P'][-1]:.4f}")
        print(
            f"    eff_rank:  {hist['eff_rank'][0]:.2f} -> {hist['eff_rank'][-1]:.2f}"
            f"  (delta {hist['eff_rank'][-1] - hist['eff_rank'][0]:+.2f})"
        )
        print(f"    ||grad||:  {hist['grad_norm'][0]:.4e} -> {hist['grad_norm'][-1]:.4e}")
        print(
            f"    F: [{min(hist['F']):.4f}, {max(hist['F']):.4f}]  "
            f"({'varia => sem bug de chave fixa' if max(hist['F']) - min(hist['F']) > 1e-3 else 'CONSTANTE!'})"
        )
    else:
        print("    [!] Nenhum passo valido registrado; preservando estado inicial.")

    # piso de ruido no objetivo pertinente ao modo
    final = hist["states"][-1]
    key_series = k_noise
    if args.mode == "sharp":
        vals = []
        for _ in range(20):
            key_series, k = random.split(key_series)
            vals.append(
                float(
                    entropy_from_ensemble(
                        final.Lambda,
                        final.B,
                        final.W1,
                        final.b1,
                        final.W2,
                        final.b2,
                        k,
                        args.ensemble,
                        eig_jitter=args.eig_jitter,
                    )
                )
            )
        nstd = float(jnp.std(jnp.array(vals)))
        delta = abs(hist["S"][-1] - hist["S"][0]) if len(hist["S"]) > 0 else None
        name = "S"
    else:
        vals = []
        for _ in range(20):
            key_series, k = random.split(key_series)
            rho_n = density_matrix(
                final.Lambda, final.B, final.W1, final.b1, final.W2, final.b2, k, args.ensemble
            )
            vals.append(float(effective_rank(rho_n)))
        nstd = float(jnp.std(jnp.array(vals)))
        delta = (
            abs(hist["eff_rank"][-1] - hist["eff_rank"][0]) if len(hist["eff_rank"]) > 0 else None
        )
        name = "eff_rank"
    print(f"\n[2] Piso de ruido ({name}): std = {nstd:.4f}")
    if delta is not None:
        print(
            f"    => delta {name} {'DOMINA' if delta > 3 * nstd else 'e comparavel a'}"
            f" o ruido (3*std = {3 * nstd:.4f})"
        )

    nostr_privkey = os.environ.get(args.nostr_privkey_env)
    if (args.nostr or args.evidence_out or args.envelope_out) and not nostr_privkey:
        nostr_privkey = rsi_evidence.generate_nostr_private_key_hex()

    nostr_ev = None
    if args.nostr or args.evidence_out or args.envelope_out:
        nostr_ev = prepare_nostr_event(
            final,
            k_nostr,
            args.ensemble,
            mode=args.mode,
            private_key_hex=nostr_privkey,
        )

    # Gera certificado quantizado de abstracao neural sem alterar a trajetoria numerica
    neural_cert = neural_certificate.build_neural_certificate(
        final,
        initial_state=state,
        mode=args.mode,
        script_version=SCRIPT_VERSION,
    )

    bundle = None
    extensions = None
    ext_digest = None
    policy_profile = None
    convergence_bounds = None
    if args.evidence_out or args.envelope_out:
        policy_profile, convergence_bounds = rsi_evidence.select_convergence_bounds_profile(
            args.mode, args.ensemble
        )
        alignment_metrics, coupled_trajectory = (
            rsi_evidence.derive_alignment_and_coupled_trajectory(hist, mode=args.mode)
        )
        extensions = rsi_evidence.build_extensions_attachment(
            alignment_metrics=alignment_metrics,
            coupled_trajectory=coupled_trajectory,
            neural_abstraction_certificate=neural_cert,
        )
        ext_digest = rsi_evidence.compute_extensions_digest(extensions)
        bundle = rsi_evidence.build_evidence_bundle(
            initial_state=state,
            hist=hist,
            script_version=SCRIPT_VERSION,
            mode=args.mode,
            optimizer=args.optimizer,
            dim=args.dim,
            n_samples=args.ensemble,
            seed=args.seed,
            nostr_event=nostr_ev,
            convergence_bounds=convergence_bounds,
            nostr_private_key_hex=nostr_privkey,
            extensions_digest=ext_digest,
        )
        nostr_ev = bundle["nostr_event"]

    if args.evidence_out:
        ev_path = rsi_evidence.write_evidence_bundle(
            args.evidence_out,
            bundle,
            policy_ceiling=convergence_bounds,
        )
        ext_out_path = args.extensions_out or rsi_evidence.default_extensions_path(
            args.evidence_out
        )
        written_ext_path = rsi_evidence.write_extensions_attachment(ext_out_path, extensions)
        print(f"\n[3b] Evidencia canonica step-delta salva em {ev_path}")
        print(f"     anexo rsi_extensions.v1 = {written_ext_path}")
        print(f"     ext_digest              = {ext_digest}")
        print(f"     policy_profile          = {policy_profile}")
        print(f"     final_accumulator_hash  = {bundle['final_accumulator_hash']}")

    if args.envelope_out:
        key_seed = args.signing_key_hex or os.environ.get("ARKHE_RSI_ED25519_SEED_HEX")
        if key_seed is None and args.signing_key_file:
            raw_key = open(args.signing_key_file, "rb").read()
            key_seed = raw_key if len(raw_key) == 32 else raw_key.decode("utf-8").strip()
        if not key_seed:
            raise SystemExit(
                "Erro: --envelope-out requer --signing-key-hex, --signing-key-file "
                "ou ARKHE_RSI_ED25519_SEED_HEX"
            )
        envelope = rsi_evidence.sign_evidence_envelope(bundle, key_seed)
        env_path = rsi_evidence.write_signed_envelope(args.envelope_out, envelope)
        env_ext_path = args.extensions_out or rsi_evidence.default_extensions_path(
            args.envelope_out
        )
        written_env_ext = rsi_evidence.write_extensions_attachment(env_ext_path, extensions)
        print(f"\n[3c] Envelope assinado (Ed25519, v2) salvo em {env_path}")
        print(f"     anexo rsi_extensions.v1 = {written_env_ext}")
        print(f"     ext_digest              = {ext_digest}")
        print(f"     envelope_digest         = {envelope['envelope_digest']}")
        print(f"     public_key_hex          = {envelope['attestation']['public_key_hex']}")

    if args.nostr:
        c = rsi_evidence.parse_nostr_content(nostr_ev)
        print(
            "\n[3] Evento Nostr (kind 39000, NIP-01/BIP-340) [montado localmente, NAO publicado]:"
        )
        for kk in ("s_measure", "purity", "effective_rank", "visibility"):
            print(f"    {kk:14s}= {c[kk]:.6f}")
        print(f"    state_digest  = {c['state_digest']}")
        print(f"    pubkey        = {nostr_ev['pubkey']}")
        print(f"    event_id      = {nostr_ev['id']}")

    if not args.no_plot:
        out_png = os.path.join(args.output, f"arkhe_rsi_v3_3_{args.mode}_{args.optimizer}.png")
        if not _HAVE_MPL:
            print(f"\n[4] matplotlib indisponivel ({_MPL_ERR!r}); pulando a figura.")
        elif args.interactive:
            print("\n[4] Visualizacao interativa...")
            interactive_plot(hist, out_png, args.mode)
        else:
            print("\n[4] Figura estatica...")
            plot_static(hist, out_png, args.mode)

    sp = os.path.join(args.output, f"arkhe_rsi_v3_3_{args.mode}_{args.optimizer}_state.npz")
    np.savez(
        sp,
        B=np.asarray(final.B),
        W1=np.asarray(final.W1),
        b1=np.asarray(final.b1),
        W2=np.asarray(final.W2),
        b2=np.asarray(final.b2),
        Lambda=np.asarray(final.Lambda),
        I=np.asarray(final.I),
        J=np.asarray(final.J),
        dim=final.dim,
    )
    meta_path = write_metadata_sidecar(
        sp,
        build_metadata(
            args,
            initial_model_sha256=initial_model_sha256,
            harness_sha256=harness_sha256,
            seeds=[int(args.seed)],
            compute_cost=compute_cost,
        ),
    )
    cert_path = neural_certificate.write_neural_certificate(sp, neural_cert)
    print(f"\n[5] Estado salvo em {sp}")
    print(f"    Metadados salvos em {meta_path}")
    print(f"    Certificado neural salvo em {cert_path}")
    print("\n" + "=" * 70)
    print("ARKHE-RSI-v3.3 — COMPLETO")
    print("=" * 70)


if __name__ == "__main__":
    main()
