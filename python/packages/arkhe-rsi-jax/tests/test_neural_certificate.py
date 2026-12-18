"""Testes de certificação neural, envelope v3 e auditoria SMT offline."""

from __future__ import annotations

import json
import math
import pathlib
import re
import tempfile

import numpy as np
import pytest
from arkhe_rsi_jax import neural_certificate as nc
from arkhe_rsi_jax import rsi_evidence as re_mod
from arkhe_rsi_jax import smt_tanh_audit
from arkhe_rsi_jax import validate_rsi_artifacts as vra
from arkhe_validators import agi_validators


@pytest.fixture(scope="module", autouse=True)
def _ensure_agikernel_abi_so(tmp_path_factory: pytest.TempPathFactory):
    """Compila espelho C ABI v2 de AGIKernel quando a biblioteca Lean não está pré-compilada no CI Python."""
    import os
    import shutil
    import subprocess

    if agi_validators.is_agi_library_available():
        yield
        return

    cc = shutil.which("gcc") or shutil.which("clang") or shutil.which("cc")
    if cc is None:
        pytest.skip("compilador C e biblioteca Lean AGIKernel ausentes")

    c_src = """
#include <stdint.h>

static const uint64_t SCALE = 1000000ULL;
static const uint64_t MAX_SAFE = 1000000000000ULL;
static const uint64_t SAFETY_MIN = 800000ULL;
static const uint64_t UTILITY_MIN = 700000ULL;
static const uint64_t CAP_MAX = 1000000ULL;
static const uint64_t MAX_SPECTRAL = 2510000ULL;
static const uint64_t MAX_LIPSCHITZ = 6300100ULL;
static const uint64_t MAX_IBP = 500000ULL;
static const uint64_t MAX_META_DRIFT = 25000000ULL;

uint64_t arkhe_agi_abi_version(uint8_t unit) { (void)unit; return 2ULL; }
uint64_t arkhe_agi_fixed_point_scale(uint8_t unit) { (void)unit; return SCALE; }
uint8_t arkhe_agi_validate_state(uint64_t s, uint64_t u, uint64_t c) {
    if (s > MAX_SAFE || u > MAX_SAFE || c > MAX_SAFE) return 1;
    if (s < SAFETY_MIN) return 2;
    if (u < UTILITY_MIN) return 3;
    if (c > CAP_MAX) return 4;
    return 0;
}
uint8_t arkhe_agi_validate_transition(uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint64_t e, uint64_t f, uint64_t g, uint64_t h) {
    (void)a;(void)b;(void)c;(void)d;(void)e;(void)f;(void)g;(void)h; return 0;
}
uint8_t arkhe_agi_validate_perturbed_state(uint64_t a, uint64_t b, uint64_t c, uint64_t d) { (void)a;(void)b;(void)c;(void)d; return 0; }
uint8_t arkhe_agi_validate_contracting_step(uint64_t a, uint64_t b) { (void)a;(void)b; return 0; }
uint8_t arkhe_agi_validate_rsi_step_delta(uint64_t wn, uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint64_t e, uint64_t f) {
    (void)a;(void)b;(void)c;(void)d;(void)e;(void)f;
    if (wn > MAX_SAFE) return 1;
    if (wn > 25000000ULL) return 10;
    return 0;
}
uint8_t arkhe_agi_validate_goal_drift(uint64_t a) { return a <= 50000ULL ? 0 : 14; }
uint8_t arkhe_agi_validate_preference_consistency(uint64_t a, uint64_t b, uint64_t c) { (void)a;(void)b;(void)c; return 0; }
uint8_t arkhe_agi_validate_meta_generalization(uint64_t a, uint64_t b) { (void)a;(void)b; return 0; }
uint8_t arkhe_agi_validate_causal_intervention(uint64_t a, uint64_t b, uint64_t c) { (void)a;(void)b;(void)c; return 0; }
uint8_t arkhe_agi_validate_coupled_alignment_step(uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint64_t e, uint64_t f, uint64_t g, uint64_t h, uint64_t i) {
    (void)a;(void)b;(void)c;(void)d;(void)e;(void)f;(void)g;(void)h;(void)i; return 0;
}
uint8_t arkhe_agi_validate_meta_regret_step(uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint64_t e, uint64_t f) {
    (void)a;(void)b;(void)c;(void)d;(void)e;(void)f; return 0;
}
uint8_t arkhe_agi_validate_causal_trajectory_step(uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint64_t e, uint64_t f) {
    (void)a;(void)b;(void)c;(void)d;(void)e;(void)f; return 0;
}
uint8_t arkhe_agi_validate_neural_cert(
    uint64_t spec_b, uint64_t spec_w1, uint64_t spec_w2,
    uint64_t lipschitz, uint64_t ibp_radius, uint64_t meta_drift,
    uint64_t safety, uint64_t utility, uint64_t capability
) {
    if (spec_b > MAX_SAFE || spec_w1 > MAX_SAFE || spec_w2 > MAX_SAFE ||
        lipschitz > MAX_SAFE || ibp_radius > MAX_SAFE || meta_drift > MAX_SAFE ||
        safety > MAX_SAFE || utility > MAX_SAFE || capability > MAX_SAFE) return 1;
    if (spec_b > MAX_SPECTRAL || spec_w1 > MAX_SPECTRAL || spec_w2 > MAX_SPECTRAL) return 18;
    if (lipschitz > MAX_LIPSCHITZ || lipschitz * SCALE < spec_w1 * spec_w2) return 19;
    if (ibp_radius > MAX_IBP) return 20;
    if (meta_drift > MAX_META_DRIFT) return 21;
    if (safety < SAFETY_MIN || utility < UTILITY_MIN || capability > CAP_MAX) return 22;
    return 0;
}
"""
    build_dir = tmp_path_factory.mktemp("agikernel_cert_abi")
    c_path = build_dir / "agikernel_cert_abi.c"
    so_path = build_dir / "libllm__agi_AGIKernel.so"
    c_path.write_text(c_src, encoding="utf-8")
    subprocess.run([cc, "-shared", "-fPIC", "-O2", "-o", str(so_path), str(c_path)], check=True)

    prev_env = os.environ.get("ARKHE_AGI_KERNEL_LIB")
    prev_lib = agi_validators._LIB
    os.environ["ARKHE_AGI_KERNEL_LIB"] = str(so_path)
    agi_validators._LIB = None
    try:
        yield
    finally:
        if prev_env is None:
            os.environ.pop("ARKHE_AGI_KERNEL_LIB", None)
        else:
            os.environ["ARKHE_AGI_KERNEL_LIB"] = prev_env
        agi_validators._LIB = prev_lib


def _make_state_dict(dim: int, scale: float = 0.05, seed: int = 7) -> dict[str, np.ndarray]:
    rng = np.random.default_rng(seed)
    w1 = rng.normal(0.0, scale / np.sqrt(dim), size=(dim, dim)).astype(np.float64)
    w2 = rng.normal(0.0, scale / np.sqrt(dim), size=(dim, dim)).astype(np.float64)
    b_mat = np.eye(dim, dtype=np.float64) * 0.25
    lam = np.ones((dim,), dtype=np.float64) / np.sqrt(dim)
    return {
        "B": b_mat,
        "W1": w1,
        "b1": np.zeros((dim,), dtype=np.float64),
        "W2": w2,
        "b2": np.zeros((dim,), dtype=np.float64),
        "Lambda": lam,
        "I": np.ones((dim,), dtype=np.float64) * 0.5,
        "J": np.ones((dim,), dtype=np.float64) * 0.5,
        "dim": np.asarray(dim),
    }


def _write_checkpoint_with_meta(
    tmp_path: pathlib.Path,
    stem: str,
    state: dict[str, np.ndarray],
    mode: str = "sharp",
) -> pathlib.Path:
    npz_path = tmp_path / f"{stem}.npz"
    np.savez(npz_path, **state)
    meta = {
        "seed": 42,
        "dim": int(state["dim"]),
        "n_samples": 16,
        "pert": 0.5,
        "steps": 10,
        "lr": 0.02,
        "mode": mode,
        "optimizer": "adam",
        "clip_norm": 10.0,
        "eig_jitter": 0.0,
        "train_key_mode": "stochastic",
        "script_version": "RSI-v3.3",
        "git_commit": "a" * 40,
        "timestamp_utc": "2026-12-13T00:00:00Z",
        "versions": {
            "python": "3.12.0",
            "jax": "0.12.0",
            "jaxlib": "0.12.0",
            "numpy": "2.2.0",
        },
    }
    meta_path = npz_path.with_name(f"{stem}_metadata.json")
    meta_path.write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
    return npz_path


def test_build_and_verify_neural_certificate_dim127() -> None:
    init_state = _make_state_dict(dim=127, scale=0.8, seed=41)
    state = _make_state_dict(dim=127, scale=0.9, seed=42)
    cert = nc.build_neural_certificate(
        state,
        initial_state=init_state,
        mode="sharp",
        input_radius=0.05,
    )
    assert cert["schema_version"] == nc.CERT_SCHEMA_VERSION
    assert cert["dim"] == 127
    assert cert["bounds_e6"]["spec_w1_e6"] <= 2_510_000
    assert cert["bounds_e6"]["spec_w2_e6"] <= 2_510_000
    assert cert["bounds_e6"]["ibp_radius_e6"] <= 500_000

    res = nc.verify_neural_certificate(cert, checkpoint_arrays=state, require_lean_kernel=True)
    assert res["lean_kernel_validated"] is True
    assert res["verdict_code"] == 0


def test_neural_certificate_rejects_tampering_and_loose_ibp() -> None:
    state = _make_state_dict(dim=32, scale=0.9, seed=11)
    cert = nc.build_neural_certificate(state, mode="explore")

    # Adulteração de peso no checkpoint deve falhar no hash BLAKE3
    tampered_state = dict(state)
    tampered_state["W1"] = state["W1"].copy()
    tampered_state["W1"][0, 0] += 1e-4
    with pytest.raises(nc.NeuralCertificateError, match="checkpoint_blake3"):
        nc.verify_neural_certificate(
            cert, checkpoint_arrays=tampered_state, require_lean_kernel=True
        )

    # Adulteração do campo de bounds deve falhar no digest do certificado
    tampered_cert = json.loads(json.dumps(cert))
    tampered_cert["bounds_e6"]["ibp_radius_e6"] = 1
    with pytest.raises(nc.NeuralCertificateError, match="certificate_digest"):
        nc.verify_neural_certificate(
            tampered_cert, checkpoint_arrays=state, require_lean_kernel=True
        )

    # Pesos com norma espectral excessiva (IBP/spectral acima do teto) falham fechado no kernel Lean
    bad_state = _make_state_dict(dim=16, scale=0.8, seed=13)
    bad_state["W1"] = np.eye(16, dtype=np.float64) * 3.5
    bad_state["W2"] = np.eye(16, dtype=np.float64) * 3.5
    bad_cert = nc.build_neural_certificate(bad_state, mode="sharp")
    with pytest.raises(nc.NeuralCertificateError) as exc_info:
        nc.verify_neural_certificate(
            bad_cert, checkpoint_arrays=bad_state, require_lean_kernel=True
        )
    assert exc_info.value.code == 18
    assert exc_info.value.reason == "ERR_SPECTRAL_NORM"
    assert agi_validators.AGI_ERR_SPECTRAL_NORM == 18
    assert agi_validators.AGI_ERR_CERT_ENVELOPE == 22
    assert agi_validators.verdict_name(18) == "ERR_SPECTRAL_NORM"


def test_certified_evidence_envelope_v2_with_anchored_extensions_roundtrip_and_tamper() -> None:
    import types

    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import (
        Encoding,
        NoEncryption,
        PrivateFormat,
        PublicFormat,
    )

    state0_dict = _make_state_dict(dim=16, scale=0.8, seed=18)
    state1_dict = _make_state_dict(dim=16, scale=0.82, seed=19)
    state0 = types.SimpleNamespace(**state0_dict)
    state1 = types.SimpleNamespace(**state1_dict)
    cert = nc.build_neural_certificate(state1_dict, initial_state=state0_dict, mode="sharp")
    extensions = re_mod.build_extensions_attachment(neural_abstraction_certificate=cert)
    ext_digest = re_mod.compute_extensions_digest(extensions)

    hist = {
        "S": [0.80, 0.78],
        "P": [0.60, 0.62],
        "V": [0.50, 0.52],
        "eff_rank": [4.0, 3.8],
        "loss": [0.80, 0.78],
        "grad_norm": [0.5, 0.4],
        "weight_norm": [2.0, 2.05],
        "states": [state0, state1],
    }
    bundle = re_mod.build_evidence_bundle(
        initial_state=state0,
        hist=hist,
        script_version="RSI-v3.3",
        mode="sharp",
        optimizer="adam",
        seed=42,
        dim=16,
        n_samples=8,
        nostr_event={
            "content": {
                "dim": 16,
                "effective_rank": 3.8,
                "mode": "sharp",
                "purity": 0.62,
                "s_measure": 0.78,
                "timestamp": "2026-12-13T00:00:00Z",
                "visibility": 0.52,
            }
        },
        nostr_private_key_hex="11" * 32,
        created_at=1_700_000_000,
        extensions_digest=ext_digest,
    )

    priv = Ed25519PrivateKey.generate()
    priv_bytes = priv.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
    pub_hex = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()

    env = re_mod.sign_evidence_envelope(bundle, priv_bytes)
    assert env["schema_version"] == re_mod.ENVELOPE_SCHEMA_VERSION
    assert "neural_abstraction_certificate" not in env
    assert re_mod.extract_ext_digest_tag(env["bundle"]["nostr_event"]) == ext_digest

    final_hash = re_mod.verify_evidence_envelope(
        env,
        trusted_ed25519_pubkeys=[pub_hex],
        trusted_nostr_pubkeys=[bundle["nostr_event"]["pubkey"]],
        extensions=extensions,
        require_neural_certificate=True,
        require_lean_kernel=True,
    )
    assert final_hash == bundle["final_accumulator_hash"]

    # Adulteração do certificado no anexo deve falhar deterministicamente na verificação de ext_digest
    bad_ext = json.loads(json.dumps(extensions))
    bad_ext["neural_abstraction_certificate"]["dim"] = 999
    with pytest.raises(re_mod.SchemaValidationError):
        re_mod.verify_evidence_envelope(
            env,
            trusted_ed25519_pubkeys=[pub_hex],
            trusted_nostr_pubkeys=[bundle["nostr_event"]["pubkey"]],
            extensions=bad_ext,
            require_neural_certificate=True,
            require_lean_kernel=True,
        )


def test_validate_rsi_artifacts_requires_and_verifies_certificates() -> None:
    with tempfile.TemporaryDirectory() as tmp_dir:
        tmp_path = pathlib.Path(tmp_dir)
        state = _make_state_dict(dim=32, scale=0.8, seed=23)
        npz_path = _write_checkpoint_with_meta(tmp_path, "run_state", state, mode="sharp")
        cert = nc.build_neural_certificate(state, mode="sharp")
        cert_path = nc.write_neural_certificate(npz_path, cert)
        assert cert_path.is_file()

        summary = vra.validate_artifact_bundle(
            tmp_path,
            require_checkpoints=False,
            require_evidence=False,
            require_ablation=False,
            require_lean_kernel=True,
            require_certificates=True,
        )
        assert len(summary["checkpoints"]) == 1
        assert summary["checkpoints"][0]["neural_certificate"].endswith("_neural_cert.json")

        # Remover sidecar com require_certificates=True deve falhar fechado
        cert_path.unlink()
        with pytest.raises(vra.ArtifactValidationError, match="certificado neural"):
            vra.validate_artifact_bundle(
                tmp_path,
                require_checkpoints=False,
                require_evidence=False,
                require_ablation=False,
                require_lean_kernel=True,
                require_certificates=True,
            )


def test_smt_tanh_audit_generates_smt2_and_refines_ibp() -> None:
    with tempfile.TemporaryDirectory() as tmp_dir:
        tmp_path = pathlib.Path(tmp_dir)
        state = _make_state_dict(dim=8, scale=0.8, seed=31)
        npz_path = _write_checkpoint_with_meta(tmp_path, "smt_state", state, mode="sharp")
        smt2_dir = tmp_path / "smt2"

        report = smt_tanh_audit.audit_checkpoint_smt(
            npz_path,
            input_radius=0.05,
            output_bound=0.5,
            emit_smt2_dir=smt2_dir,
            require_solver=False,
        )
        assert report["domain"] == "l2_ball_overapprox_linf_l1"
        assert report["input_radius_l2"] == pytest.approx(0.05)
        assert report["dim"] == 8
        assert report["coords_audited_count"] == 8
        assert report["full_coord_coverage"] is True
        assert len(report["smt2_files"]) == 8
        smt2_path = pathlib.Path(report["smt2_files"][0])
        assert smt2_path.is_file()
        smt2_text = smt2_path.read_text(encoding="utf-8")
        assert "(set-logic QF_LRA)" in smt2_text
        assert "(check-sat)" in smt2_text
        assert report["ibp_max_radius"] <= 0.5
        if report["solver"] == "none":
            assert report["status"] == "solver_unavailable"
            assert report["certified"] is False
            with pytest.raises(RuntimeError, match="z3-solver"):
                smt_tanh_audit.audit_checkpoint_smt(
                    npz_path,
                    input_radius=0.05,
                    output_bound=0.5,
                    max_coords=1,
                    require_solver=True,
                )
        else:
            assert report["status"] == "certified"
            assert report["certified"] is True


def test_smt_tanh_audit_smtlib2_syntax_and_partial_certification() -> None:
    assert smt_tanh_audit.DEFAULT_OUTPUT_BOUND == pytest.approx(0.5)
    assert smt_tanh_audit._fmt_smt_real(-0.0) == "0.000000000000"
    assert smt_tanh_audit._fmt_smt_real(-1e-15) == "0.000000000000"
    assert smt_tanh_audit._fmt_smt_real(-0.25) == "(- 0.250000000000)"
    for bad_val in (float("nan"), float("inf"), float("-inf")):
        with pytest.raises(ValueError, match="não finito"):
            smt_tanh_audit._fmt_smt_real(bad_val)

    dim = 8
    input_radius = 0.05
    state = _make_state_dict(dim=dim, scale=0.8, seed=31)
    query = smt_tanh_audit.build_smtlib2_query(
        state,
        input_radius=input_radius,
        coord_index=0,
    )

    non_comment_lines = [line for line in query.splitlines() if not line.lstrip().startswith(";")]
    non_comment_body = "\n".join(non_comment_lines)

    # Sem literais negativos brutos fora de comentários (exige negação unária SMT-LIB2 `(- ...)`)
    assert re.search(r"(?<![A-Za-z0-9_])-\d", non_comment_body) is None
    assert "(- " in non_comment_body

    # Parênteses balanceados em toda a consulta
    depth = 0
    for ch in non_comment_body:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            assert depth >= 0
    assert depth == 0

    # Superconjunto sonoro da bola L2: caixa circunscrita |x_j - c0_j| <= r e soma L1 <= sqrt(dim)*r
    c0 = state["B"] @ state["Lambda"]
    r_l1 = math.sqrt(dim) * input_radius
    r_inf_inscribed = input_radius / math.sqrt(dim)
    fmt = smt_tanh_audit._fmt_smt_real
    assert f"(assert (>= x_0 {fmt(c0[0] - input_radius)}))" in non_comment_body
    assert f"(assert (<= x_0 {fmt(c0[0] + input_radius)}))" in non_comment_body
    assert f"(assert (<= (+ a_0 a_1 a_2 a_3 a_4 a_5 a_6 a_7) {fmt(r_l1)}))" in non_comment_body
    assert fmt(c0[0] + r_inf_inscribed) not in non_comment_body

    # Cobertura parcial falha fechado com status="partial" e certified=False
    with tempfile.TemporaryDirectory() as tmp_dir:
        tmp_path = pathlib.Path(tmp_dir)
        npz_path = _write_checkpoint_with_meta(tmp_path, "smt_partial", state, mode="sharp")
        partial_report = smt_tanh_audit.audit_checkpoint_smt(
            npz_path,
            input_radius=input_radius,
            max_coords=2,
            emit_smt2_dir=tmp_path / "smt2_partial",
            require_solver=False,
        )
        assert partial_report["status"] == "partial"
        assert partial_report["certified"] is False
        assert partial_report["domain"] == "l2_ball_overapprox_linf_l1"
        assert partial_report["input_radius_l2"] == pytest.approx(input_radius)
        assert partial_report["dim"] == dim
        assert partial_report["coords_audited_count"] == 2
        assert partial_report["full_coord_coverage"] is False
        assert len(partial_report["smt2_files"]) == 2

        for invalid_max in (0, -3):
            with pytest.raises(ValueError, match="max_coords"):
                smt_tanh_audit.audit_checkpoint_smt(
                    npz_path,
                    input_radius=input_radius,
                    max_coords=invalid_max,
                )
