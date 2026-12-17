"""
================================================================================
ARKHE-RSI-v3.0 — Recursao de Interferencia com Ensemble (versao corrigida)
================================================================================
Autor: Arkhe Architect (draft) + correcoes de implementacao
Data:  2026-08-05

IDEIA CENTRAL (correta, mantida do draft):
------------------------------------------
v2.0: rho = outer(M,M)/||M||^2         -> rank 1  -> S(rho) = 0 (congelado)
v3.0: rho = (1/N) sum_k |M_k><M_k|/||M_k||^2 -> rank <= N -> S(rho) > 0 (vivo)

A matriz de densidade e uma MISTURA DE ENSEMBLE sobre amostras estocasticas
de pares (I,J). Isso produz estados MISTOS genuinos, sem regularizacao ad-hoc.
Essa parte do draft esta matematicamente correta e foi preservada.

CORRECOES em relacao ao draft pasted (v3.0 "95/100"):
------------------------------------------------------
1. BUG: I e J eram amostrados com a MESMA chave k5 -> I == J exatamente ->
   fidelity(I,J) == 1.0 sempre. Agora usam chaves independentes.
2. recursion_step reconstruia um RSIState aleatorio inteiro (127x127 * varios)
   so para descarta-lo via .replace(); alem disso nunca atualizava I/J. Agora
   e uma transicao pura e barata que atualiza Lambda e re-amostra (I,J).
3. A alegacao "a entropia EVOLUI" confundia deriva dinamica com ruido de
   amostragem (cada passo usava uma chave nova). Agora medimos as duas coisas
   separadamente: uma trajetoria de chave-FIXA (dinamica pura de Lambda) e o
   desvio-padrao de S sob re-amostragem com Lambda fixo (piso de ruido).
4. Caminho de saida Linux (/mnt/agents/output) -> saida relativa ao script.

DEPENDENCIAS: pip install jax jaxlib matplotlib
EXECUCAO:     python arkhe_rsi_v3_0.py
================================================================================
"""

import os
from functools import partial

import jax
import jax.numpy as jnp
from jax import grad, random, vmap

# matplotlib e opcional: o script imprime todas as verificacoes numericas mesmo
# sem backend grafico. So tentamos plotar se o import funcionar.
try:
    import matplotlib

    matplotlib.use("Agg")  # headless-safe
    import matplotlib.pyplot as plt

    _HAVE_MPL = True
except Exception as _e:  # pragma: no cover - ambiente sem matplotlib
    _HAVE_MPL = False
    _MPL_ERR = _e

# ==============================================================================
# CONFIGURACAO
# ==============================================================================
DIM = 127  # dimensao do espaco de Hilbert
ENSEMBLE_N = 64  # tamanho do ensemble (controla o rank maximo de rho)
SEED = 42
PERT = 0.5  # escala da perturbacao de (I,J) em torno de Lambda
DEFAULT_WEIGHT_DECAY = 1e-2
DEFAULT_MAX_WEIGHT_NORM = 25.0
DEFAULT_MAX_SPECTRAL_NORM = 2.5
DEFAULT_MAX_1D_RMS = 1.0

# ==============================================================================
# ESTADO RSI (pytree registrado — compativel com JAX autodiff)
# ==============================================================================


class RSIState:
    """Estado da recursao RSI, estruturado como pytree JAX.

    Campos-folha (differenciaveis / transformaveis): B, W1, b1, W2, b2, Lambda,
    I, J. `dim` fica em aux_data (estatico), portanto nao vira folha e nao e
    diferenciado nem "tracado".
    """

    __slots__ = ("B", "W1", "b1", "W2", "b2", "Lambda", "I", "J", "dim")

    def __init__(self, dim, key=None):
        if key is None:
            key = random.PRNGKey(SEED)
        k_B, k_W1, k_W2, k_L, k_I, k_J = random.split(key, 6)

        # Operador B: projecao linear.
        self.B = random.normal(k_B, (dim, dim)) * 0.05
        # Operador R: MLP de 2 camadas.
        self.W1 = random.normal(k_W1, (dim, dim)) * 0.1
        self.b1 = jnp.zeros(dim)
        self.W2 = random.normal(k_W2, (dim, dim)) * 0.1
        self.b2 = jnp.zeros(dim)
        # Estado latente Lambda e amostras (I,J) — CHAVES INDEPENDENTES (fix #1).
        self.Lambda = random.normal(k_L, (dim,)) * 0.1
        self.I = self.Lambda + random.normal(k_I, (dim,)) * PERT
        self.J = self.Lambda + random.normal(k_J, (dim,)) * PERT
        self.dim = dim

    # -- pytree protocol -------------------------------------------------------
    def tree_flatten(self):
        children = (self.B, self.W1, self.b1, self.W2, self.b2, self.Lambda, self.I, self.J)
        aux_data = {"dim": self.dim}
        return children, aux_data

    @classmethod
    def tree_unflatten(cls, aux_data, children):
        obj = cls.__new__(cls)
        (obj.B, obj.W1, obj.b1, obj.W2, obj.b2, obj.Lambda, obj.I, obj.J) = children
        obj.dim = aux_data["dim"]
        return obj

    # -- update funcional (imutavel) ------------------------------------------
    def replace(self, **kwargs):
        obj = RSIState.__new__(RSIState)
        obj.B = kwargs.get("B", self.B)
        obj.W1 = kwargs.get("W1", self.W1)
        obj.b1 = kwargs.get("b1", self.b1)
        obj.W2 = kwargs.get("W2", self.W2)
        obj.b2 = kwargs.get("b2", self.b2)
        obj.Lambda = kwargs.get("Lambda", self.Lambda)
        obj.I = kwargs.get("I", self.I)
        obj.J = kwargs.get("J", self.J)
        obj.dim = kwargs.get("dim", self.dim)
        return obj


jax.tree_util.register_pytree_node(
    RSIState,
    lambda s: s.tree_flatten(),
    RSIState.tree_unflatten,
)

# ==============================================================================
# OPERADORES
# ==============================================================================


def R_operator(x, W1, b1, W2, b2):
    """Operador nao-linear R: MLP de 2 camadas com tanh."""
    h = jnp.tanh(W1 @ x + b1)
    return jnp.tanh(W2 @ h + b2)


def membrane(i_vec, J, B, W1, b1, W2, b2):
    """Membrana de interferencia: M(I,J) = R(BI+BJ) - R(BI) - R(BJ).

    Mede a NAO-LINEARIDADE de R: se R fosse linear, M seria identicamente 0.
    """
    BI = B @ i_vec
    BJ = B @ J
    return (
        R_operator(BI + BJ, W1, b1, W2, b2)
        - R_operator(BI, W1, b1, W2, b2)
        - R_operator(BJ, W1, b1, W2, b2)
    )


# ==============================================================================
# MATRIZ DE DENSIDADE (ENSEMBLE)
# ==============================================================================


def sample_pair(Lambda, key):
    """Amostra (I,J) como perturbacoes INDEPENDENTES de Lambda."""
    k1, k2 = random.split(key)
    i_vec = Lambda + random.normal(k1, Lambda.shape) * PERT
    J = Lambda + random.normal(k2, Lambda.shape) * PERT
    return i_vec, J


def _normalized_membrane(Lambda, B, W1, b1, W2, b2, key):
    """Membrana normalizada M / sqrt(||M||^2 + 1e-10) para uma amostra."""
    i_vec, J = sample_pair(Lambda, key)
    M = membrane(i_vec, J, B, W1, b1, W2, b2)
    return M / jnp.sqrt(jnp.dot(M, M) + 1e-10)


def _normalized_membrane_batch(Lambda, B, W1, b1, W2, b2, key, n_samples=ENSEMBLE_N):
    """Constroi matriz U de forma (N, d) com linhas M_k / sqrt(||M_k||^2 + 1e-10)."""
    keys = random.split(key, n_samples)
    return vmap(lambda k: _normalized_membrane(Lambda, B, W1, b1, W2, b2, k))(keys)


@partial(jax.jit, static_argnames=("n_samples",))
def density_matrix(Lambda, B, W1, b1, W2, b2, key, n_samples=ENSEMBLE_N):
    """rho = (U.T @ U) / (Tr(U.T @ U) + 1e-10) de forma (d, d).

    Mistura de ensemble -> estado misto genuino (rank <= N), permitindo
    S(rho) > 0 sem hacks. Deterministica dada `key` (fix #3).
    """
    U = _normalized_membrane_batch(Lambda, B, W1, b1, W2, b2, key, n_samples=n_samples)
    rho = U.T @ U
    rho = (rho + rho.T) / 2  # simetrizacao numerica
    rho = rho / (jnp.trace(rho) + 1e-10)  # normalizacao do traco
    return rho


@partial(jax.jit, static_argnames=("n_samples",))
def gram_matrix(Lambda, B, W1, b1, W2, b2, key, n_samples=ENSEMBLE_N):
    """Matriz de Gram dual G = (U @ U.T) / (Tr(U @ U.T) + 1e-10) de forma (N, N)."""
    U = _normalized_membrane_batch(Lambda, B, W1, b1, W2, b2, key, n_samples=n_samples)
    G = U @ U.T
    G = (G + G.T) / 2
    return G / (jnp.trace(G) + 1e-10)


# ==============================================================================
# METRICAS QUANTICAS
# ==============================================================================


def von_neumann_entropy(rho):
    """S(rho) = -Tr(rho log rho) usando padrao double-where do JAX."""
    ev = jnp.linalg.eigvalsh(rho)
    mask = ev > 1e-12
    ev_safe = jnp.where(mask, ev, 1.0)
    return -jnp.sum(jnp.where(mask, ev_safe * jnp.log(ev_safe), 0.0))


def entropy_from_ensemble(Lambda, B, W1, b1, W2, b2, key, n_samples=ENSEMBLE_N):
    """Calcula S(rho) via matriz de Gram dual (N x N) quando N < dim."""
    dim = Lambda.shape[0]
    if n_samples < dim:
        G = gram_matrix(Lambda, B, W1, b1, W2, b2, key, n_samples=n_samples)
        return von_neumann_entropy(G)
    rho = density_matrix(Lambda, B, W1, b1, W2, b2, key, n_samples=n_samples)
    return von_neumann_entropy(rho)


def purity(rho):
    """P = Tr(rho^2)."""
    return jnp.trace(rho @ rho)


def fidelity(i_vec, J):
    """Fidelidade de estados (nao-normalizados): |<I|J>|^2 / (||I||^2 ||J||^2)."""
    return jnp.abs(jnp.dot(i_vec, J)) ** 2 / (jnp.dot(i_vec, i_vec) * jnp.dot(J, J) + 1e-10)


# ==============================================================================
# SHARPNESS (OBJETIVO DIFERENCIAVEL)
# ==============================================================================


def sharpness(state, key, n_samples=ENSEMBLE_N):
    """Sharpness = S(rho): entropia de von Neumann da matriz de densidade.

    Diferenciavel em relacao a todos os parametros via JAX autodiff.
    """
    return entropy_from_ensemble(
        state.Lambda, state.B, state.W1, state.b1, state.W2, state.b2, key, n_samples=n_samples
    )


def sharpness_of_W1(W1_flat, state, key):
    """Wrapper: S(rho) como funcao de W1 achatado (para jax.grad)."""
    W1 = W1_flat.reshape((state.dim, state.dim))
    return sharpness(state.replace(W1=W1), key)


# ==============================================================================
# RECURSAO MESTRA (transicao pura e barata — fix #2)
# ==============================================================================


def recursion_step(state, key):
    """U_{n+1} = Phi(U_n + eta * M_bar(U_n)).

    M_bar = membrana media sobre um mini-batch do ensemble. Operadores
    (B, W1, b1, W2, b2) sao FIXOS; atualizamos Lambda com saturacao tanh e
    re-amostramos (I,J) a partir do novo Lambda para que evoluam de fato.
    """
    k_batch, k_pair = random.split(key)
    keys = random.split(k_batch, 32)

    def single_membrane(k):
        i_vec, J = sample_pair(state.Lambda, k)
        return membrane(i_vec, J, state.B, state.W1, state.b1, state.W2, state.b2)

    M_avg = jnp.mean(vmap(single_membrane)(keys), axis=0)
    new_Lambda = jnp.tanh(state.Lambda + 0.1 * M_avg)
    new_I, new_J = sample_pair(new_Lambda, k_pair)
    return state.replace(Lambda=new_Lambda, I=new_I, J=new_J)


# ==============================================================================
# TREINAMENTO POR GRADIENTE DESCENDENTE (minimiza S(rho))
# ==============================================================================
# Objetivo: encontrar (B, W1, b1, W2, b2, Lambda) que MINIMIZAM a entropia de
# von Neumann de rho -> o ensemble de membranas se ALINHA numa direcao comum,
# o rank de rho colapsa e o estado "afia" (sharpens) para quase-puro.
#
# Chave FIXA do ensemble durante todo o treino => a loss e deterministica e a
# trajetoria de S mede DINAMICA pura (sem ruido de amostragem), exatamente como
# na ablacao do passo [5].

# Ordem dos parametros treinaveis no tuple:
_PARAM_NAMES = ("B", "W1", "b1", "W2", "b2", "Lambda")


@partial(jax.jit, static_argnames=("n_samples",))
def _entropy_loss(params, ens_key, n_samples):
    B, W1, b1, W2, b2, Lambda = params
    return entropy_from_ensemble(Lambda, B, W1, b1, W2, b2, ens_key, n_samples=n_samples)


# value_and_grad diferencia em relacao ao PRIMEIRO argumento (o tuple params).
_entropy_vg = jax.jit(jax.value_and_grad(_entropy_loss), static_argnames=("n_samples",))


def _all_finite(pytree):
    """Retorna True se todos os elementos de todas as folhas forem finitos."""
    return all(bool(jnp.all(jnp.isfinite(x))) for x in jax.tree_util.tree_leaves(pytree))


def _cap_param_norm(p, max_weight_norm, max_spectral_norm, max_1d_rms):
    """Aplica tetos de norma espectral/Frobenius em matrizes (>=2D) e RMS em vetores 1D."""
    if p.ndim >= 2:
        if max_spectral_norm is not None and max_spectral_norm > 0.0:
            sigma = jnp.linalg.svd(p, compute_uv=False)[0]
            scale = jnp.where(
                jnp.isfinite(sigma),
                jnp.minimum(1.0, max_spectral_norm / (sigma + 1e-10)),
                jnp.nan,
            )
            p = p * scale
        if max_weight_norm is not None and max_weight_norm > 0.0:
            norm = jnp.linalg.norm(p)
            scale = jnp.where(
                jnp.isfinite(norm),
                jnp.minimum(1.0, max_weight_norm / (norm + 1e-10)),
                jnp.nan,
            )
            p = p * scale
        return p
    if p.ndim == 1 and max_1d_rms is not None and max_1d_rms > 0.0:
        rms = jnp.sqrt(jnp.mean(p * p))
        scale = jnp.where(
            jnp.isfinite(rms),
            jnp.minimum(1.0, max_1d_rms / (rms + 1e-10)),
            jnp.nan,
        )
        return p * scale
    return p


def _global_norm(pytree):
    leaves = jax.tree_util.tree_leaves(pytree)
    return jnp.sqrt(sum(jnp.vdot(x, x).real for x in leaves))


@partial(
    jax.jit,
    static_argnames=(
        "n_samples",
        "eta",
        "clip",
        "weight_decay",
        "max_weight_norm",
        "max_spectral_norm",
        "max_1d_rms",
    ),
)
def _train_step(
    params,
    ens_key,
    eta,
    n_samples,
    clip,
    weight_decay=DEFAULT_WEIGHT_DECAY,
    max_weight_norm=DEFAULT_MAX_WEIGHT_NORM,
    max_spectral_norm=DEFAULT_MAX_SPECTRAL_NORM,
    max_1d_rms=DEFAULT_MAX_1D_RMS,
):
    """Um passo de SGD com clipping de norma global, weight decay e tetos de norma."""
    S, grads = _entropy_vg(params, ens_key, n_samples)
    gnorm = _global_norm(grads)
    scale = jnp.minimum(1.0, clip / (gnorm + 1e-12))
    cand_params = tuple(
        _cap_param_norm(
            p - eta * (scale * g + weight_decay * p),
            max_weight_norm,
            max_spectral_norm,
            max_1d_rms,
        )
        for p, g in zip(params, grads)
    )
    return cand_params, S, grads, gnorm


def train_min_entropy(
    state,
    ens_key,
    eta=0.5,
    steps=80,
    n_samples=ENSEMBLE_N,
    clip=10.0,
    eval_key=None,
    weight_decay=DEFAULT_WEIGHT_DECAY,
    max_weight_norm=DEFAULT_MAX_WEIGHT_NORM,
    max_spectral_norm=DEFAULT_MAX_SPECTRAL_NORM,
    max_1d_rms=DEFAULT_MAX_1D_RMS,
):
    """Minimiza S(rho) por SGD em TODOS os parametros, com chave de ensemble
    FIXA de treino. Se `eval_key` for fornecido (disjunto de `ens_key`),
    registra o historico de S(rho) avaliado na chave held-out.
    Valida finitude antes de aplicar cada passo e retorna o ultimo estado finito.
    Retorna (novo_estado, historico_S, historico_gnorm)."""
    params = (state.B, state.W1, state.b1, state.W2, state.b2, state.Lambda)
    S_hist, g_hist = [], []
    for _ in range(steps):
        cand_params, S, grads, gnorm = _train_step(
            params,
            ens_key,
            eta,
            n_samples,
            clip,
            weight_decay=weight_decay,
            max_weight_norm=max_weight_norm,
            max_spectral_norm=max_spectral_norm,
            max_1d_rms=max_1d_rms,
        )
        if not (bool(jnp.isfinite(S)) and _all_finite(grads) and _all_finite(cand_params)):
            break
        if eval_key is not None:
            B, W1, b1, W2, b2, Lambda = cand_params
            S_eval = entropy_from_ensemble(Lambda, B, W1, b1, W2, b2, eval_key, n_samples=n_samples)
            if not bool(jnp.isfinite(S_eval)):
                break
            S_logged = S_eval
        else:
            S_logged = S
        params = cand_params
        S_hist.append(float(S_logged))
        g_hist.append(float(gnorm))
    B, W1, b1, W2, b2, Lambda = params
    new_state = state.replace(B=B, W1=W1, b1=b1, W2=W2, b2=b2, Lambda=Lambda)
    return new_state, jnp.array(S_hist), jnp.array(g_hist)


# ==============================================================================
# MAIN — DEMONSTRACAO / VERIFICACAO
# ==============================================================================


def main():
    print("=" * 70)
    print("ARKHE-RSI-v3.0 — DEMONSTRACAO JAX (corrigida)")
    print("=" * 70)

    root_key = random.PRNGKey(SEED)
    (k_init, k_diag, k_rec, k_rec_eval, k_rec_noise, k_train, k_eval, k_noise) = random.split(
        root_key, 8
    )
    state = RSIState(DIM, k_init)

    # [1] M != 0 (R e de fato nao-linear)
    k_diag, k1 = random.split(k_diag)
    I0, J0 = sample_pair(state.Lambda, k1)
    M = membrane(I0, J0, state.B, state.W1, state.b1, state.W2, state.b2)
    print(f"\n[1] ||M|| = {jnp.linalg.norm(M):.6f}  (nao-zero => R nao-linear)")

    # [2] rho misto: rank > 1, S > 0, P < 1
    k_diag, k = random.split(k_diag)
    rho = density_matrix(
        state.Lambda, state.B, state.W1, state.b1, state.W2, state.b2, k, n_samples=ENSEMBLE_N
    )
    eigvals = jnp.linalg.eigvalsh(rho)
    rank = int(jnp.sum(eigvals > 1e-6))
    S = float(von_neumann_entropy(rho))
    P = float(purity(rho))
    print(f"[2] rank(rho) = {rank}  (esperado <= N={ENSEMBLE_N}, e > 1)")
    print(f"    S(rho)     = {S:.6f}  (> 0)")
    print(f"    P=Tr(rho^2)= {P:.6f}  (< 1)")
    print(f"    Tr(rho)    = {float(jnp.trace(rho)):.6f}  (== 1)")
    assert rank > 1 and S > 0.0 and P < 1.0

    # [3] Gradiente via autodiff
    k_diag, k = random.split(k_diag)
    grad_S = grad(sharpness_of_W1)(state.W1.flatten(), state, k)
    gnorm = float(jnp.linalg.norm(grad_S))
    print(
        f"[3] ||grad_W1 S(rho)|| = {gnorm:.6e}  "
        f"({'nao-nulo => diferenciavel' if gnorm > 0 else 'NULO!'})"
    )
    assert jnp.all(jnp.isfinite(grad_S))

    # [4] Fidelidade agora e nao-trivial (fix #1)
    F0 = float(fidelity(state.I, state.J))
    print(f"[4] fidelity(I,J) inicial = {F0:.6f}  (< 1 => I != J, bug do draft corrigido)")
    assert F0 < 0.9999

    # [5] Recursao: dinamica pura (chave FIXA) vs. piso de ruido de amostragem
    print("\n[5] Recursao mestra (20 passos):")
    S_dyn, P_hist, F_hist = [], [], []
    state_rec = state
    for _ in range(20):
        k_rec, k = random.split(k_rec)
        state_rec = recursion_step(state_rec, k)
        # medida com chave FIXA => variacao reflete so a deriva de Lambda
        rho_n = density_matrix(
            state_rec.Lambda,
            state_rec.B,
            state_rec.W1,
            state_rec.b1,
            state_rec.W2,
            state_rec.b2,
            k_rec_eval,
            n_samples=ENSEMBLE_N,
        )
        S_dyn.append(float(von_neumann_entropy(rho_n)))
        P_hist.append(float(purity(rho_n)))
        F_hist.append(float(fidelity(state_rec.I, state_rec.J)))

    # piso de ruido: S com Lambda FIXO (o inicial) sob re-amostragem
    noise = []
    for _ in range(20):
        k_rec_noise, k = random.split(k_rec_noise)
        rho_n = density_matrix(
            state.Lambda, state.B, state.W1, state.b1, state.W2, state.b2, k, n_samples=ENSEMBLE_N
        )
        noise.append(float(von_neumann_entropy(rho_n)))
    noise = jnp.array(noise)
    S_dyn_arr = jnp.array(S_dyn)
    dyn_range = float(jnp.max(S_dyn_arr) - jnp.min(S_dyn_arr))
    noise_std = float(jnp.std(noise))
    print(
        f"    S dinamico (chave fixa): {S_dyn_arr[0]:.4f} -> {S_dyn_arr[-1]:.4f}"
        f"  (amplitude {dyn_range:.4f})"
    )
    print(f"    piso de ruido de amostragem: std(S) = {noise_std:.4f}")
    verdict = (
        "deriva de Lambda domina o ruido"
        if dyn_range > 3 * noise_std
        else "variacao comparavel ao ruido de amostragem"
    )
    print(f"    => {verdict}")

    # [6] Treinamento por gradiente: minimizar S(rho) sobre TODOS os parametros
    print("\n[6] Treinamento (SGD, minimiza S(rho), avaliacao em chave held-out):")
    eta = 0.5
    trained, S_train, g_train = train_min_entropy(
        state, k_train, eta=eta, steps=80, n_samples=ENSEMBLE_N, eval_key=k_eval
    )
    S_start, S_end = float(S_train[0]), float(S_train[-1])
    drop = S_start - S_end
    print(f"    eta = {eta}, passos = {len(S_train)}")
    print(f"    S (held-out): {S_start:.4f} -> {S_end:.4f}  (queda {drop:.4f})")
    print(f"    ||grad|| final = {float(g_train[-1]):.4e}")

    # piso de ruido nos PARAMETROS TREINADOS: std de S sob re-amostragem
    noise_tr = []
    for _ in range(30):
        k_noise, k = random.split(k_noise)
        rho_n = density_matrix(
            trained.Lambda,
            trained.B,
            trained.W1,
            trained.b1,
            trained.W2,
            trained.b2,
            k,
            n_samples=ENSEMBLE_N,
        )
        noise_tr.append(float(von_neumann_entropy(rho_n)))
    noise_tr = jnp.array(noise_tr)
    noise_tr_std = float(jnp.std(noise_tr))
    rho_tr = density_matrix(
        trained.Lambda,
        trained.B,
        trained.W1,
        trained.b1,
        trained.W2,
        trained.b2,
        k_eval,
        n_samples=ENSEMBLE_N,
    )
    rank_tr = int(jnp.sum(jnp.linalg.eigvalsh(rho_tr) > 1e-6))
    print(f"    piso de ruido (params treinados): std(S) = {noise_tr_std:.4f}")
    print(
        f"    rank(rho) treinado (held-out) = {rank_tr} (vs {rank} inicial)  "
        f"P treinado = {float(purity(rho_tr)):.4f}"
    )
    dominates = drop > 3 * noise_tr_std
    print(
        f"    => queda de S {'DOMINA' if dominates else 'NAO domina'} o "
        f"ruido de amostragem (3*std = {3 * noise_tr_std:.4f})"
    )

    # [7] Figura (se matplotlib disponivel)
    out_png = os.path.join(os.path.dirname(os.path.abspath(__file__)), "arkhe_rsi_v3_0_jax.png")
    if not _HAVE_MPL:
        print(f"\n[7] matplotlib indisponivel ({_MPL_ERR!r}); pulando a figura.")
    else:
        fig, axes = plt.subplots(2, 3, figsize=(20, 12))

        ax = axes[0, 0]
        theta = jnp.linspace(0, 4 * jnp.pi, 500)
        r = jnp.linspace(0.1, 5, 500)
        amp = 1 + 0.3 * jnp.sin(theta * 3 + jnp.linalg.norm(M[:2]) * theta)
        ax.plot(
            r * jnp.cos(theta) * amp, r * jnp.sin(theta) * amp, lw=0.8, alpha=0.7, color="#00d4ff"
        )
        ax.set_title("Arkhe Spiral — amplitude modulada por ||M||")
        ax.set_aspect("equal")
        ax.axis("off")

        ax = axes[0, 1]
        ax.plot(S_dyn, marker="o", color="#ff6b6b", lw=2, label="S dinamico")
        ax.axhspan(
            float(noise.mean() - noise_std),
            float(noise.mean() + noise_std),
            color="gray",
            alpha=0.25,
            label="+/-1 std ruido",
        )
        ax.set_title("Entropia S(rho) — dinamica vs. ruido")
        ax.set_xlabel("passo n")
        ax.set_ylabel("S(rho)")
        ax.legend(fontsize=8)
        ax.grid(True, alpha=0.3)

        ax = axes[1, 0]
        ax.plot(P_hist, marker="s", color="#4ecdc4", lw=2)
        ax.set_title("Pureza P = Tr(rho^2)")
        ax.set_xlabel("passo n")
        ax.set_ylabel("P")
        ax.grid(True, alpha=0.3)

        ax = axes[1, 1]
        sc = ax.scatter(F_hist, S_dyn, c=range(len(F_hist)), cmap="viridis", s=60)
        ax.set_title("Fidelidade vs Entropia (colorido por passo)")
        ax.set_xlabel("fidelity |<I|J>|^2")
        ax.set_ylabel("S(rho)")
        ax.grid(True, alpha=0.3)
        fig.colorbar(sc, ax=ax, label="passo")

        # coluna 2: treinamento por gradiente
        ax = axes[0, 2]
        ax.plot(S_train, color="#f9c74f", lw=2)
        ax.axhline(S_end, color="#f9c74f", ls=":", alpha=0.6)
        ax.set_title(f"Treino: S(rho) minimizada (eta={eta})")
        ax.set_xlabel("iteracao SGD")
        ax.set_ylabel("S(rho)")
        ax.grid(True, alpha=0.3)

        ax = axes[1, 2]
        ax.semilogy(g_train, color="#90be6d", lw=2)
        ax.set_title("Treino: ||grad|| (log)")
        ax.set_xlabel("iteracao SGD")
        ax.set_ylabel("||grad||")
        ax.grid(True, alpha=0.3, which="both")

        plt.tight_layout()
        plt.savefig(out_png, dpi=150, bbox_inches="tight", facecolor="#0a0a0a")
        print(f"\n[7] Figura salva em {out_png}")

    print("\n" + "=" * 70)
    print("ARKHE-RSI-v3.0 — COMPLETO (todas as assercoes passaram)")
    print("=" * 70)


if __name__ == "__main__":
    main()
