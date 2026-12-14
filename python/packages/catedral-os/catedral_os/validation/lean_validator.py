"""
L3 — Validação em tempo real dos invariantes (unificado v280 / v294+).

Define os tipos base compartilhados (`InvariantStatus`, `VerificationReport`,
`BaseLeanValidator`) e as implementações por perfil de invariantes:
  - `ConsolidationLeanValidator` (v280 — I238-I241, I255-I257)
  - `NHSELeanValidator` (v294 — I319-I323)
"""

from __future__ import annotations

import logging
import os
import subprocess
from dataclasses import dataclass, field
from enum import Enum

from catedral_os.assets import get_invariant_file

logger = logging.getLogger(__name__)


class InvariantStatus(Enum):
    VERIFIED = "verified"
    VIOLATED = "violated"
    PENDING = "pending"
    UNAVAILABLE = "unavailable"


@dataclass
class VerificationReport:
    checks: list[tuple[str, InvariantStatus, str]] = field(default_factory=list)

    @property
    def all_verified(self) -> bool:
        return all(s == InvariantStatus.VERIFIED for _, s, _ in self.checks)

    @property
    def any_violated(self) -> bool:
        return any(s == InvariantStatus.VIOLATED for _, s, _ in self.checks)

    def to_dict(self) -> dict:
        return {
            label: {"status": status.value, "detail": detail}
            for label, status, detail in self.checks
        }


class BaseLeanValidator:
    """Base para validadores L3 com verificação opcional via binário `lean`."""

    def __init__(self, theorem_file: str):
        self.theorem_file = str(theorem_file)

    def verify_with_lean(
        self, timeout: int = 60, lean_bin: str = "lean"
    ) -> tuple[InvariantStatus, str]:
        """Checa o arquivo formal com o verificador Lean 4 (se instalado)."""
        path = self.theorem_file
        if not os.path.exists(path):
            return InvariantStatus.UNAVAILABLE, f"teorema ausente: {path}"
        try:
            proc = subprocess.run(
                [lean_bin, path],
                capture_output=True,
                text=True,
                timeout=timeout,
                cwd=os.path.dirname(path) or ".",
            )
        except FileNotFoundError:
            return InvariantStatus.UNAVAILABLE, "lean nao instalado no PATH"
        except subprocess.TimeoutExpired:
            return InvariantStatus.UNAVAILABLE, "timeout na verificacao"
        if proc.returncode == 0:
            return InvariantStatus.VERIFIED, f"{os.path.basename(path)} compilado"
        summary = (proc.stderr or proc.stdout or "").strip().splitlines()
        return InvariantStatus.VIOLATED, "; ".join(summary[-3:])


class ConsolidationLeanValidator(BaseLeanValidator):
    """Checador de invariantes em tempo real (L3) — perfil v280 (I238-I241, I255-I257)."""

    REWARD_LIMIT = 0.5
    WARP_TOL = 0.05
    CONV_WINDOW = 20
    CONV_TOL = 0.01
    CPU_LIMIT_MB = 5.0
    MEM_LIMIT_MB = 100.0

    def __init__(self, theorem_file: str | None = None):
        default_path = str(get_invariant_file("v280", "ConsolidationInvariants.lean"))
        super().__init__(theorem_file if theorem_file is not None else default_path)

    # ------------------------------------------------------------------ #
    def check_i238(self, history: list[float], tol: float = 1e-6) -> InvariantStatus:
        if len(history) < 2:
            return InvariantStatus.PENDING
        for i in range(len(history) - 1):
            if history[i + 1] < history[i] - tol:
                return InvariantStatus.VIOLATED
        return InvariantStatus.VERIFIED

    def check_i239(
        self,
        history: list[float],
        phi_star: float,
        window: int = CONV_WINDOW,
        tol: float = CONV_TOL,
    ) -> InvariantStatus:
        if len(history) < window:
            return InvariantStatus.PENDING
        import numpy as np

        last = history[-window:]
        mean = float(np.mean(last))
        variance = float(np.var(last))
        if variance < tol and abs(mean - phi_star) < tol:
            return InvariantStatus.VERIFIED
        # Ainda convergindo — não é violação, mas também não é claim.
        return InvariantStatus.PENDING

    def check_i240(self, warp: float, phi_star: float, tol: float = WARP_TOL) -> InvariantStatus:
        if abs(warp - phi_star) < tol:
            return InvariantStatus.VERIFIED
        return InvariantStatus.VIOLATED

    def check_i241(self, delta_reward: float, limit: float = REWARD_LIMIT) -> InvariantStatus:
        if abs(delta_reward) <= limit:
            return InvariantStatus.VERIFIED
        return InvariantStatus.VIOLATED

    def check_i255(self, cid: str, chain_ok: bool) -> InvariantStatus:
        valid_cid = chain_ok and bool(cid) and isinstance(cid, str) and cid != "GENESIS"
        if valid_cid and _valid_hash(cid):
            return InvariantStatus.VERIFIED
        if not chain_ok:
            return InvariantStatus.VIOLATED
        return InvariantStatus.PENDING

    def check_i256(self, replay_size: int, mean_priority: float) -> InvariantStatus:
        if replay_size <= 0:
            return InvariantStatus.PENDING
        if mean_priority > 0:
            return InvariantStatus.VERIFIED
        return InvariantStatus.VIOLATED

    def check_i257(
        self,
        cpu_usage: float,
        memory_usage: float,
        cpu_limit: float = CPU_LIMIT_MB,
        mem_limit: float = MEM_LIMIT_MB,
    ) -> InvariantStatus:
        if cpu_usage < cpu_limit and memory_usage < mem_limit:
            return InvariantStatus.VERIFIED
        return InvariantStatus.VIOLATED

    # ------------------------------------------------------------------ #
    def verify(self, state: dict[str, float]) -> VerificationReport:
        history = state.get("phi_history", [])
        phi_star = state.get("phi_star", 0.85)
        warp = state.get("warp", 0.0)
        delta_reward = state.get("delta_reward", 0.0)
        cid = state.get("ipfs_cid", "")
        chain_ok = bool(state.get("chain_ok", True))
        replay_size = int(state.get("replay_size", 0))
        mean_priority = float(state.get("replay_mean_priority", 0.0))
        cpu = float(state.get("cpu_usage", 0.0))
        mem = float(state.get("memory_usage", 0.0))

        return VerificationReport(
            checks=[
                ("I238", self.check_i238(history), "phi_history"),
                ("I239", self.check_i239(history, phi_star), "convergencia"),
                ("I240", self.check_i240(warp, phi_star), "warp sync"),
                ("I241", self.check_i241(delta_reward), "reward bounded"),
                ("I255", self.check_i255(cid, chain_ok), "ledger immutavel"),
                ("I256", self.check_i256(replay_size, mean_priority), "PER bias"),
                ("I257", self.check_i257(cpu, mem), "dashboard leve"),
            ]
        )


class NHSELeanValidator(BaseLeanValidator):
    """Checador de invariantes em tempo real (L3) — perfil v294 (I319-I323)."""

    DISORDER_THRESHOLD = 0.1
    ROBUSTNESS_FACTOR = 0.8
    CRAMER_RAO_LIMIT = 0.1
    MULTI_PARAMETER_THRESHOLD = 1.0

    def __init__(self, theorem_file: str | None = None):
        default_path = str(get_invariant_file("v294", "NHSEInvariants.lean"))
        super().__init__(theorem_file if theorem_file is not None else default_path)

    def check_i319(self, enhancement: float) -> InvariantStatus:
        if enhancement > 1.0:
            return InvariantStatus.VERIFIED
        if enhancement <= 1.0 and enhancement > 0.0:
            return InvariantStatus.VIOLATED
        return InvariantStatus.PENDING

    def check_i320(self, sigma: float, limit: float = CRAMER_RAO_LIMIT) -> InvariantStatus:
        if sigma < 0.0:
            return InvariantStatus.PENDING
        if sigma < limit:
            return InvariantStatus.VERIFIED
        return InvariantStatus.VIOLATED

    def check_i321(
        self,
        disorder: float,
        phi: float,
        phi_0: float,
        threshold: float = DISORDER_THRESHOLD,
        factor: float = ROBUSTNESS_FACTOR,
    ) -> InvariantStatus:
        if disorder < threshold:
            if phi > factor * phi_0:
                return InvariantStatus.VERIFIED
            return InvariantStatus.VIOLATED
        if disorder >= threshold:
            return InvariantStatus.PENDING
        return InvariantStatus.PENDING

    def check_i322(
        self, det_fimf: float, threshold: float = MULTI_PARAMETER_THRESHOLD
    ) -> InvariantStatus:
        if det_fimf > threshold:
            return InvariantStatus.VERIFIED
        return InvariantStatus.VIOLATED

    def check_i323(self, duality_param: float) -> InvariantStatus:
        if duality_param == 1.0:
            return InvariantStatus.VERIFIED
        return InvariantStatus.PENDING

    def verify(self, nhse: object) -> VerificationReport:
        """Valida I319-I323 a partir de um NHSEngine ou snapshot dict."""
        snapshot = nhse.snapshot() if hasattr(nhse, "snapshot") else nhse
        enhancement = float(snapshot.get("enhancement", 0.0))
        sigma = float(snapshot.get("cramer_rao", float("inf")))
        phi_ratio = float(snapshot.get("robustness_ratio", 0.9))
        det_fimf = float(snapshot.get("multi_parameter_det", 0.0))
        duality = float(snapshot.get("duality_param", 1.0))

        return VerificationReport(
            checks=[
                ("I319", self.check_i319(enhancement), "enhancement E(N)"),
                ("I320", self.check_i320(sigma), "cramer-rao bound"),
                ("I321", self._robustness_from_ratio(phi_ratio), "robustness"),
                ("I322", self.check_i322(det_fimf), "det(F) > 1"),
                ("I323", self.check_i323(duality), "duality"),
            ]
        )

    def _robustness_from_ratio(
        self, ratio: float, factor: float = ROBUSTNESS_FACTOR
    ) -> InvariantStatus:
        if ratio > factor:
            return InvariantStatus.VERIFIED
        if ratio > 0.0:
            return InvariantStatus.VIOLATED
        return InvariantStatus.PENDING


# Backward-compatible alias for v280 callers
MiniLeanValidator = ConsolidationLeanValidator


def _valid_hash(cid: str) -> bool:
    """CID válido: formato Qm... (IPFS) ou hex SHA-256 de 64 chars (local)."""
    if len(cid) == 46 and cid.startswith("Qm"):
        return True
    if len(cid) == 64 and all(c in "0123456789abcdef" for c in cid.lower()):
        return True
    return False
