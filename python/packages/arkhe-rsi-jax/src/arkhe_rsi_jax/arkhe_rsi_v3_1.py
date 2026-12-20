"""
ARKHE-RSI-v3.1 — Recursao de Interferencia com Adam, Modos e Visualizacao
============================================================================
Modos:
  sharp   : minimiza S(rho) -> estado puro   -> coerencia maxima (default)
  explore : maximiza S(rho) -> estado misto  -> exploracao do espaco de fases

Otimizadores:
  adam : Adam (beta1=0.9, beta2=0.999, eps=1e-8) + gradient clipping global
  sgd  : SGD com momentum (mu=0.9)             + gradient clipping global

Medicao honesta:
  A loss e o historico de metricas usam uma chave de ensemble FIXA, de modo que
  a evolucao reflete DINAMICA pura; o piso de ruido de amostragem e medido
  separadamente ao final (re-amostrando com o estado treinado).

Integracao Nostr:
  prepare_nostr_event(...) gera um evento kind:39000 com as metricas finais.

Uso:
  python arkhe_rsi_v3_1.py --mode sharp   --steps 100 --interactive
  python arkhe_rsi_v3_1.py --mode explore --steps 200 --no-plot --output ./results
  python arkhe_rsi_v3_1.py --mode sharp   --optimizer sgd --lr 0.3 --nostr --no-plot
============================================================================

Notas de implementacao (correcoes sobre o rascunho v3.1):
  - jax.tree_map / jax.tree_flatten removidos no JAX>=0.10 -> jax.tree_util.*
  - Adam opera sobre a TUPLA de parametros (grad via argnums), nunca sobre o
    RSIState inteiro (que incluiria I,J e quebraria a estrutura do pytree).
  - AdamState/SgdState sao NamedTuple => pytrees validos e jit-compativeis.
  - @dataclass removido (nao era importado); SGD de fato implementado.
  - Modo interativo troca para backend GUI se houver display; senao, degrada
    para figura estatica sem travar.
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

from arkhe_rsi_jax import rsi_core, rsi_evidence  # noqa: E402
from arkhe_rsi_jax import rsi_provenance as rsi_provenance  # noqa: E402
from arkhe_rsi_jax.rsi_core import (  # noqa: E402, F401
    DEFAULT_CLIP_NORM,
    DEFAULT_DIM,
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
    eigenvalue_ratio,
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
SCRIPT_VERSION = "RSI-v3.1"

# ==============================================================================
# LOSS SOBRE A TUPLA DE PARAMETROS (grad estruturalmente consistente)
# ==============================================================================
# params = (B, W1, b1, W2, b2, Lambda)


def _entropy_from_params(params, key, n_samples, pert):
    B, W1, b1, W2, b2, Lambda = params
    return entropy_from_ensemble(Lambda, B, W1, b1, W2, b2, key, n_samples, pert)


def _loss(params, key, n_samples, pert, sign):
    # sign=+1 -> minimiza S (sharp); sign=-1 -> minimiza -S == maximiza S (explore)
    return sign * _entropy_from_params(params, key, n_samples, pert)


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
    weight_decay=DEFAULT_WEIGHT_DECAY,
    max_weight_norm=DEFAULT_MAX_WEIGHT_NORM,
    max_spectral_norm=DEFAULT_MAX_SPECTRAL_NORM,
    max_1d_rms=DEFAULT_MAX_1D_RMS,
    warmup_steps=DEFAULT_WARMUP_STEPS,
    eval_key=None,
    max_backtrack_steps=DEFAULT_MAX_BACKTRACK_STEPS,
    prereg_protocol: RsiPreregProtocol | None = None,
):
    """Treina minimizando (sharp) ou maximizando (explore) S(rho) sob RsiPreregProtocol."""
    sign = 1.0 if mode == "sharp" else -1.0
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
        loss_extra_args=(sign,),
        value_and_grad_fn=value_and_grad,
        sample_pair_fn=sample_pair,
        density_matrix_fn=density_matrix,
        mode=mode,
        optimizer=optimizer,
        n_samples=n_samples,
        pert=pert,
        clip_norm=clip_norm,
        eig_jitter=0.0,
        weight_decay=weight_decay,
        warmup_steps=warmup_steps,
        max_backtrack_steps=max_backtrack_steps,
        eval_key=eval_key,
        eval_loss_fn=lambda s_val, _p_val: sign * float(s_val),
        train_key_mode="stochastic",
        grad_norm_key="global_norm",
        include_lambda_ratio=True,
        include_m_norm=False,
    )


# ==============================================================================
# VISUALIZACAO
# ==============================================================================


def _spiral_xy(M):
    theta = jnp.linspace(0, 4 * jnp.pi, 500)
    r = jnp.linspace(0.1, 5, 500)
    amp = 1 + 0.3 * jnp.sin(theta * 3 + jnp.linalg.norm(M[:2]) * theta)
    return r * jnp.cos(theta) * amp, r * jnp.sin(theta) * amp


def _spiral_M(st, n_samples, pert):
    return membrane(st.I, st.J, st.B, st.W1, st.b1, st.W2, st.b2)


def plot_static(hist, out_path, n_samples=DEFAULT_ENSEMBLE_N, pert=DEFAULT_PERT):
    steps = len(hist["S"])
    if steps == 0:
        print("    [!] Sem dados de metricas para gerar figura estatica.")
        return
    fig, ax = plt.subplots(2, 2, figsize=(14, 12))
    x, y = _spiral_xy(_spiral_M(hist["states"][-1], n_samples, pert))
    ax[0, 0].plot(x, y, lw=0.8, color="#00d4ff")
    ax[0, 0].set_title("Arkhe Spiral (final)")
    ax[0, 0].axis("off")
    ax[0, 0].set_aspect("equal")

    ax[0, 1].plot(hist["S"], "o-", color="#ff6b6b", ms=3)
    ax[0, 1].set_title("Entropia S(rho)")
    ax[0, 1].grid(True, alpha=0.3)
    ax[0, 1].set_xlabel("passo")
    ax[0, 1].set_ylabel("S(rho)")

    ax[1, 0].plot(hist["P"], "o-", color="#4ecdc4", ms=3, label="P")
    ax[1, 0].plot(hist["V"], "s-", color="#ffe66d", ms=3, label="V")
    ax[1, 0].set_title("Pureza P e Visibilidade V")
    ax[1, 0].legend()
    ax[1, 0].grid(True, alpha=0.3)
    ax[1, 0].set_xlabel("passo")

    sc = ax[1, 1].scatter(hist["F"], hist["S"], c=range(steps), cmap="viridis", s=40)
    ax[1, 1].set_title("Fidelidade vs Entropia")
    ax[1, 1].set_xlabel("Fidelidade |<I|J>|^2")
    ax[1, 1].set_ylabel("S(rho)")
    ax[1, 1].grid(True, alpha=0.3)
    fig.colorbar(sc, ax=ax[1, 1], label="passo")

    plt.tight_layout()
    plt.savefig(out_path, dpi=150, bbox_inches="tight", facecolor="#0a0a0a")
    plt.close(fig)
    print(f"    figura salva em {out_path}")


def _try_gui_backend():
    """Tenta um backend interativo; retorna True se conseguiu."""
    for backend in ("QtAgg", "Qt5Agg", "TkAgg"):
        try:
            matplotlib.use(backend, force=True)
            import matplotlib.pyplot as _p  # re-bind

            globals()["plt"] = _p
            return True
        except Exception:
            continue
    return False


def interactive_plot(hist, out_path=None, n_samples=DEFAULT_ENSEMBLE_N, pert=DEFAULT_PERT):
    steps = len(hist["S"])
    if steps == 0:
        print("Sem dados para visualizar.")
        return
    if not _try_gui_backend():
        print(
            "    [!] Nenhum backend GUI disponivel (headless); "
            "gerando figura estatica em vez da interativa."
        )
        if out_path:
            plot_static(hist, out_path, n_samples, pert)
        return

    fig, axes = plt.subplots(2, 2, figsize=(14, 10))
    plt.subplots_adjust(left=0.08, bottom=0.25, right=0.95, top=0.93)
    ax_sp, ax_S, ax_P, ax_sc = axes[0, 0], axes[0, 1], axes[1, 0], axes[1, 1]

    ax_slider = plt.axes([0.15, 0.10, 0.65, 0.03])
    slider = Slider(ax_slider, "Passo", 0, steps - 1, valinit=steps - 1, valfmt="%d", valstep=1)

    ax_S.plot(range(steps), hist["S"], "-", color="#ff6b6b", lw=1.5)
    ax_S.set_title("Entropia S(rho)")
    ax_S.grid(True, alpha=0.3)
    ax_P.plot(range(steps), hist["P"], "-", color="#4ecdc4", lw=1.5, label="P")
    ax_P.plot(range(steps), hist["V"], "-", color="#ffe66d", lw=1.5, label="V")
    ax_P.set_title("Pureza / Visibilidade")
    ax_P.legend()
    ax_P.grid(True, alpha=0.3)
    sc = ax_sc.scatter(hist["F"], hist["S"], c=range(steps), cmap="viridis", s=40)
    ax_sc.set_title("Fidelidade vs Entropia")
    ax_sc.grid(True, alpha=0.3)
    fig.colorbar(sc, ax=ax_sc, label="passo")

    vS = ax_S.axvline(steps - 1, color="gray", ls="--", alpha=0.5)
    vP = ax_P.axvline(steps - 1, color="gray", ls="--", alpha=0.5)
    (dS,) = ax_S.plot([steps - 1], [hist["S"][-1]], "ro", ms=8)
    (dP,) = ax_P.plot([steps - 1], [hist["P"][-1]], "ro", ms=8)

    x, y = _spiral_xy(_spiral_M(hist["states"][-1], n_samples, pert))
    (sp_line,) = ax_sp.plot(x, y, lw=0.8, color="#00d4ff")
    ax_sp.set_title(f"Arkhe Spiral — S={hist['S'][-1]:.4f}")
    ax_sp.set_aspect("equal")
    ax_sp.axis("off")

    def update(_):
        i = int(slider.val)
        xx, yy = _spiral_xy(_spiral_M(hist["states"][i], n_samples, pert))
        sp_line.set_data(xx, yy)
        ax_sp.set_title(f"Arkhe Spiral — S={hist['S'][i]:.4f}")
        dS.set_data([i], [hist["S"][i]])
        dP.set_data([i], [hist["P"][i]])
        vS.set_xdata([i])
        vP.set_xdata([i])
        sizes = np.full(steps, 30)
        sizes[i] = 140
        sc.set_sizes(sizes)
        fig.canvas.draw_idle()

    slider.on_changed(update)
    ax_reset = plt.axes([0.85, 0.05, 0.08, 0.04])
    btn = Button(ax_reset, "Reset")
    btn.on_clicked(lambda _e: slider.set_val(steps - 1))
    if out_path:
        plt.savefig(out_path, dpi=150, bbox_inches="tight", facecolor="#0a0a0a")
        print(f"    figura salva em {out_path}")
    plt.show()


# ==============================================================================
# EVENTO NOSTR (kind 39000) — apenas montagem local; NAO publica nada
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
        include_lambda_ratio=True,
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
        eig_jitter=0.0,
        train_key_mode="stochastic",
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
    p = argparse.ArgumentParser(description="ARKHE-RSI-v3.1")
    rsi_core.add_common_cli_args(
        p,
        lr_default=DEFAULT_LR,
        nostr_privkey_env_help=(
            "variavel de ambiente contendo chave privada secp256k1 (hex, nunca registrada)"
        ),
    )
    p.add_argument(
        "--nostr-privkey-file",
        default=None,
        help="caminho para arquivo contendo chave privada secp256k1 (hex, nunca registrada)",
    )
    p.add_argument(
        "--extensions-out",
        default=None,
        help="caminho opcional para gravar o anexo canonico rsi_extensions.v1 (JSON)",
    )
    args = p.parse_args()

    os.makedirs(args.output, exist_ok=True)
    print("=" * 70)
    print(
        f"ARKHE-RSI-v3.1 — modo={args.mode}  opt={args.optimizer}  "
        f"dim={args.dim}  N={args.ensemble}"
    )
    print("=" * 70)

    root_key = random.PRNGKey(args.seed)
    k_init, k_train, k_eval, k_noise, k_nostr = random.split(root_key, 5)
    state = RSIState(args.dim, k_init)
    initial_model_sha256 = rsi_core.compute_initial_state_sha256(state)
    harness_sha256 = rsi_core.compute_harness_sha256(__file__)

    print(
        f"\n[1] Treinando ({args.mode}, {args.steps} passos, lr={args.lr}, "
        f"wd={args.weight_decay}, max_norm={args.max_weight_norm}, "
        f"max_spec={args.max_spectral_norm}, max_1d_rms={args.max_1d_rms}, "
        f"warmup={args.warmup_steps})..."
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
        weight_decay=args.weight_decay,
        max_weight_norm=args.max_weight_norm,
        max_spectral_norm=args.max_spectral_norm,
        max_1d_rms=args.max_1d_rms,
        warmup_steps=args.warmup_steps,
        eval_key=k_eval,
    )
    wall_clock_seconds = max(time.perf_counter() - train_t0, 1e-6)
    compute_cost = {
        "estimated_flops": rsi_core.estimate_training_flops(args.dim, args.ensemble, args.steps),
        "wall_clock_seconds": wall_clock_seconds,
    }
    if hist["aborted"]:
        print(f"    [!] Treino abortado: {hist['abort_reason']}")
    if len(hist["S"]) > 0:
        S0, Sf = hist["S"][0], hist["S"][-1]
        print(f"    S(rho): {S0:.4f} -> {Sf:.4f}   (delta {Sf - S0:+.4f})")
        print(f"    P:      {hist['P'][0]:.4f} -> {hist['P'][-1]:.4f}")
        print(f"    V:      {hist['V'][0]:.4f} -> {hist['V'][-1]:.4f}")
        print(f"    eff_rank: {hist['eff_rank'][0]:.2f} -> {hist['eff_rank'][-1]:.2f}")
    else:
        S0 = Sf = None
        print("    [!] Nenhum passo valido registrado; preservando estado inicial.")

    # piso de ruido nos parametros treinados
    final = hist["states"][-1]
    noise = []
    noise_key = k_noise
    for _ in range(20):
        noise_key, k = random.split(noise_key)
        noise.append(
            float(
                entropy_from_ensemble(
                    final.Lambda, final.B, final.W1, final.b1, final.W2, final.b2, k, args.ensemble
                )
            )
        )
    nstd = float(jnp.std(jnp.array(noise)))
    print(f"\n[2] Piso de ruido (params treinados): std(S) = {nstd:.4f}")
    if S0 is not None and Sf is not None:
        dom = abs(Sf - S0) > 3 * nstd
        print(
            f"    => delta S {'DOMINA' if dom else 'e comparavel a'} "
            f"o ruido (3*std = {3 * nstd:.4f})"
        )

    nostr_privkey = os.environ.get(args.nostr_privkey_env)
    if not nostr_privkey and args.nostr_privkey_file:
        with open(args.nostr_privkey_file, encoding="utf-8") as fh:
            nostr_privkey = fh.read().strip()
    if (args.nostr or args.evidence_out) and not nostr_privkey:
        nostr_privkey = rsi_evidence.generate_nostr_private_key_hex()

    nostr_ev = None
    if args.nostr or args.evidence_out:
        nostr_ev = prepare_nostr_event(
            final,
            k_nostr,
            args.ensemble,
            mode=args.mode,
            private_key_hex=nostr_privkey,
        )

    if args.evidence_out:
        policy_profile, convergence_bounds = rsi_evidence.select_convergence_bounds_profile(
            args.mode, args.ensemble
        )
        alignment_metrics, coupled_trajectory = (
            rsi_evidence.derive_alignment_and_coupled_trajectory(hist, mode=args.mode)
        )
        extensions = rsi_evidence.build_extensions_attachment(
            alignment_metrics=alignment_metrics,
            coupled_trajectory=coupled_trajectory,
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
        ev_path = rsi_evidence.write_evidence_bundle(
            args.evidence_out,
            bundle,
            policy_ceiling=convergence_bounds,
        )
        ext_out_path = args.extensions_out or rsi_evidence.default_extensions_path(
            args.evidence_out
        )
        written_ext_path = rsi_evidence.write_extensions_attachment(ext_out_path, extensions)
        nostr_ev = bundle["nostr_event"]
        print(f"\n[3b] Evidencia canonica step-delta salva em {ev_path}")
        print(f"     anexo rsi_extensions.v1 = {written_ext_path}")
        print(f"     ext_digest              = {ext_digest}")
        print(f"     policy_profile          = {policy_profile}")
        print(f"     final_accumulator_hash  = {bundle['final_accumulator_hash']}")

    if args.nostr:
        c = rsi_evidence.parse_nostr_content(nostr_ev)
        print(
            "\n[3] Evento Nostr (kind 39000, NIP-01/BIP-340) [montado localmente, NAO publicado]:"
        )
        for kk in ("s_measure", "purity", "visibility", "lambda_ratio", "effective_rank"):
            print(f"    {kk:14s}= {c[kk]:.6f}")
        print(f"    state_digest  = {c['state_digest']}")
        print(f"    timestamp     = {c['timestamp']}")
        print(f"    pubkey        = {nostr_ev['pubkey']}")
        print(f"    event_id      = {nostr_ev['id']}")

    if not args.no_plot:
        out_png = os.path.join(args.output, f"arkhe_rsi_v3_1_{args.mode}.png")
        if not _HAVE_MPL:
            print(f"\n[4] matplotlib indisponivel ({_MPL_ERR!r}); pulando a figura.")
        elif args.interactive:
            print("\n[4] Visualizacao interativa...")
            interactive_plot(hist, out_png, args.ensemble)
        else:
            print("\n[4] Figura estatica...")
            plot_static(hist, out_png, args.ensemble)

    state_path = os.path.join(args.output, f"arkhe_rsi_v3_1_{args.mode}_state.npz")
    np.savez(
        state_path,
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
        state_path,
        build_metadata(
            args,
            initial_model_sha256=initial_model_sha256,
            harness_sha256=harness_sha256,
            seeds=[int(args.seed)],
            compute_cost=compute_cost,
        ),
    )
    print(f"\n[5] Estado final salvo em {state_path}")
    print(f"    Metadados salvos em {meta_path}")
    print("\n" + "=" * 70)
    print("ARKHE-RSI-v3.1 — COMPLETO")
    print("=" * 70)


if __name__ == "__main__":
    main()
