"""Schema validation, NIP-01 BIP-340 signing, and BLAKE3 winding accumulator tests."""

from __future__ import annotations

import copy
import json
import os
import subprocess
import sys

import pytest
from arkhe_rsi_jax import arkhe_rsi_v3_1 as v31
from arkhe_rsi_jax import arkhe_rsi_v3_3 as v33
from arkhe_rsi_jax import rsi_evidence
from jax import random

pytestmark = pytest.mark.fast

TEST_NOSTR_PRIVKEY_HEX = "11" * 32
TEST_NOSTR_PUBKEY_HEX = rsi_evidence.bip340_pubkey_from_seckey(TEST_NOSTR_PRIVKEY_HEX)
OTHER_NOSTR_PRIVKEY_HEX = "22" * 32
OTHER_NOSTR_PUBKEY_HEX = rsi_evidence.bip340_pubkey_from_seckey(OTHER_NOSTR_PRIVKEY_HEX)


def _generate_sample_bundle(mod=v33, mode="sharp", steps=4, convergence_bounds=None):
    root = random.PRNGKey(42)
    k_init, k_train, k_eval, k_nostr = random.split(root, 4)
    state = mod.RSIState(dim=16, key=k_init)
    hist = mod.train(state, k_train, steps=steps, lr=0.02, mode=mode, n_samples=8, eval_key=k_eval)
    final = hist["states"][-1]
    nostr_ev = mod.prepare_nostr_event(
        final,
        k_nostr,
        n_samples=8,
        mode=mode,
        private_key_hex=TEST_NOSTR_PRIVKEY_HEX,
        created_at=1770000100,
    )
    return rsi_evidence.build_evidence_bundle(
        initial_state=state,
        hist=hist,
        script_version=mod.SCRIPT_VERSION,
        mode=mode,
        optimizer="adam",
        dim=16,
        n_samples=8,
        seed=42,
        nostr_event=nostr_ev,
        convergence_bounds=convergence_bounds,
        nostr_private_key_hex=TEST_NOSTR_PRIVKEY_HEX,
        created_at=1770000100,
        aux_rand=bytes(32),
    )


def test_bip340_reference_vector():
    """Verify pure-Python BIP-340 implementation against official BIP-340 test vector #0."""
    seckey = "0000000000000000000000000000000000000000000000000000000000000003"
    expected_pubkey = "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9"
    msg = bytes(32)
    aux = bytes(32)
    expected_sig = (
        "e907831f80848d1069a5371b402410364bdf1c5f8307b0084c55f1ce2dca8215"
        "25f66a4a85ea8b71e482a74f382d2ce5ebeee8fdb2172f477df4900d310536c0"
    )
    assert rsi_evidence.bip340_pubkey_from_seckey(seckey) == expected_pubkey
    sig = rsi_evidence.bip340_sign(msg, seckey, aux_rand=aux)
    assert sig == expected_sig
    assert rsi_evidence.bip340_verify(msg, expected_pubkey, sig)
    assert not rsi_evidence.bip340_verify(b"\x01" + bytes(31), expected_pubkey, sig)


def test_winding_accumulator_matches_arkhe_ann_spec_vector():
    """Verify Python WindingAccumulator matches arkhe-ann-spec Rust BLAKE3 transition formula."""
    acc = rsi_evidence.WindingAccumulator(modulus=1000)
    h0 = acc.accumulator_hash_hex
    assert h0 == "00" * 32

    metrics = rsi_evidence.StepMetrics(
        weight_norm_fp=10 * rsi_evidence.METRIC_SCALE,
        loss_delta_fp=-50_000,
        entropy_fp=2 * rsi_evidence.METRIC_SCALE,
    )
    h1 = acc.wind_step(b"delta1", metrics)
    assert h1 != h0
    assert acc.winding_index == 1
    assert acc.verify_state_transition(h0, b"delta1", h1, 1, metrics)
    assert not acc.verify_state_transition(h0, b"delta2", h1, 1, metrics)
    assert not acc.verify_state_transition(h0, b"delta1", h1, 2, metrics)

    # Violating convergence bounds must fail both wind_step (leaving state unchanged)
    # and verify_state_transition.
    bad_metrics = rsi_evidence.StepMetrics(
        weight_norm_fp=101 * rsi_evidence.METRIC_SCALE,
        loss_delta_fp=0,
        entropy_fp=rsi_evidence.METRIC_SCALE,
    )
    with pytest.raises(rsi_evidence.SchemaValidationError):
        acc.wind_step(b"delta2", bad_metrics)
    assert acc.winding_index == 1
    assert acc.accumulator_hash_hex == h1
    assert not acc.verify_state_transition(h0, b"delta1", h1, 1, bad_metrics)


def test_canonical_json_key_ordering_is_strictly_sorted():
    bundle = _generate_sample_bundle()
    assert bundle["schema_version"] == rsi_evidence.SCHEMA_VERSION
    assert tuple(bundle.keys()) == rsi_evidence.BUNDLE_KEYS_ORDERED
    assert tuple(sorted(bundle["nostr_event"].keys())) == rsi_evidence.NOSTR_EVENT_KEYS_ORDERED
    for rec in bundle["steps"]:
        assert tuple(rec.keys()) == rsi_evidence.RECORD_KEYS_ORDERED
        assert tuple(rec["payload"].keys()) == rsi_evidence.PAYLOAD_KEYS_ORDERED
        assert rec["payload"]["weight_norm_e6"] > 0

    canonical = rsi_evidence.canonical_json_bytes(bundle["steps"][0]["payload"]).decode("utf-8")
    assert ": " not in canonical
    assert ", " not in canonical
    positions = [canonical.index(f'"{k}":') for k in rsi_evidence.PAYLOAD_KEYS_ORDERED]
    assert positions == sorted(positions)

    # Private signing key must never be serialized in the bundle
    assert TEST_NOSTR_PRIVKEY_HEX not in json.dumps(bundle)


@pytest.mark.parametrize("mod", [v31, v33])
def test_prepare_nostr_event_contains_valid_nip01_bip340_contract(mod):
    root = random.PRNGKey(99)
    k_init, k_nostr = random.split(root, 2)
    state = mod.RSIState(dim=16, key=k_init)
    ev = mod.prepare_nostr_event(
        state,
        k_nostr,
        n_samples=8,
        mode="sharp",
        private_key_hex=TEST_NOSTR_PRIVKEY_HEX,
        created_at=1770000100,
    )
    rsi_evidence.validate_nostr_event(
        ev,
        require_accumulator_binding=False,
        trusted_pubkeys={TEST_NOSTR_PUBKEY_HEX},
    )

    # Untrusted pubkey rejected (fail-closed)
    with pytest.raises(rsi_evidence.SchemaValidationError):
        rsi_evidence.validate_nostr_event(ev, trusted_pubkeys={OTHER_NOSTR_PUBKEY_HEX})
    with pytest.raises(rsi_evidence.SchemaValidationError):
        rsi_evidence.validate_nostr_event(ev, trusted_pubkeys=set())

    # Tampering timestamp inside content (even if re-signed) must break state_digest
    tampered_ts = copy.deepcopy(ev)
    parsed = rsi_evidence.parse_nostr_content(tampered_ts)
    parsed["timestamp"] = "2099-01-01T00:00:00Z"
    resigned_ts = rsi_evidence.sign_nostr_event(
        parsed, TEST_NOSTR_PRIVKEY_HEX, created_at=1770000100, tags=ev["tags"]
    )
    with pytest.raises(rsi_evidence.SchemaValidationError):
        rsi_evidence.validate_nostr_event(resigned_ts)

    # Tampering lambda_ratio when present (v3.1) breaks state_digest
    if "lambda_ratio" in parsed:
        parsed_lr = rsi_evidence.parse_nostr_content(ev)
        parsed_lr["lambda_ratio"] = parsed_lr["lambda_ratio"] + 1.0
        resigned_lr = rsi_evidence.sign_nostr_event(
            parsed_lr, TEST_NOSTR_PRIVKEY_HEX, created_at=1770000100, tags=ev["tags"]
        )
        with pytest.raises(rsi_evidence.SchemaValidationError):
            rsi_evidence.validate_nostr_event(resigned_lr)

    # Corrupted BIP-340 signature rejected
    bad_sig = copy.deepcopy(ev)
    bad_sig["sig"] = ("0" if bad_sig["sig"][0] != "0" else "1") + bad_sig["sig"][1:]
    with pytest.raises(rsi_evidence.SchemaValidationError):
        rsi_evidence.validate_nostr_event(bad_sig)


def test_validate_evidence_bundle_rejects_tampering_and_metadata_drift():
    bundle = _generate_sample_bundle()
    verified_hash = rsi_evidence.validate_evidence_bundle(
        bundle,
        trusted_pubkeys={TEST_NOSTR_PUBKEY_HEX},
    )
    assert verified_hash == bundle["final_accumulator_hash"]

    # 0. Missing or empty trusted pubkeys fails closed
    with pytest.raises(rsi_evidence.SchemaValidationError) as exc_missing:
        rsi_evidence.validate_evidence_bundle(bundle)
    assert exc_missing.value.reason == "missing_trusted_pubkeys"

    with pytest.raises(rsi_evidence.SchemaValidationError) as exc_empty:
        rsi_evidence.validate_evidence_bundle(bundle, trusted_pubkeys=[])
    assert exc_empty.value.reason == "empty_trusted_pubkeys"

    # 0b. Untrusted publisher pubkey fails closed
    with pytest.raises(rsi_evidence.SchemaValidationError):
        rsi_evidence.validate_evidence_bundle(bundle, trusted_pubkeys=[OTHER_NOSTR_PUBKEY_HEX])

    # 1. Tampered metric value
    bad_metric = copy.deepcopy(bundle)
    bad_metric["steps"][1]["payload"]["entropy_e6"] += 1
    with pytest.raises(rsi_evidence.SchemaValidationError):
        rsi_evidence.validate_evidence_bundle(bad_metric, trusted_pubkeys=[TEST_NOSTR_PUBKEY_HEX])

    # 2. Tampered weight_norm_e6 or loss_delta_e6
    bad_weight = copy.deepcopy(bundle)
    bad_weight["steps"][0]["payload"]["weight_norm_e6"] += 1
    with pytest.raises(rsi_evidence.SchemaValidationError):
        rsi_evidence.validate_evidence_bundle(bad_weight, trusted_pubkeys=[TEST_NOSTR_PUBKEY_HEX])

    bad_loss_delta = copy.deepcopy(bundle)
    bad_loss_delta["steps"][1]["payload"]["loss_delta_e6"] += 1
    with pytest.raises(rsi_evidence.SchemaValidationError):
        rsi_evidence.validate_evidence_bundle(
            bad_loss_delta, trusted_pubkeys=[TEST_NOSTR_PUBKEY_HEX]
        )

    # 3. Tampered accumulator_hash
    bad_acc = copy.deepcopy(bundle)
    bad_acc["steps"][0]["accumulator_hash"] = "ff" * 32
    with pytest.raises(rsi_evidence.SchemaValidationError):
        rsi_evidence.validate_evidence_bundle(bad_acc, trusted_pubkeys=[TEST_NOSTR_PUBKEY_HEX])

    # 4. Tampered winding_index
    bad_idx = copy.deepcopy(bundle)
    bad_idx["steps"][0]["winding_index"] = 99
    with pytest.raises(rsi_evidence.SchemaValidationError):
        rsi_evidence.validate_evidence_bundle(bad_idx, trusted_pubkeys=[TEST_NOSTR_PUBKEY_HEX])

    # 4. Tampered top-level bundle metadata (seed, n_samples, dim) breaks bundle_header_digest
    bad_seed = copy.deepcopy(bundle)
    bad_seed["seed"] = 999
    with pytest.raises(rsi_evidence.SchemaValidationError):
        rsi_evidence.validate_evidence_bundle(bad_seed, trusted_pubkeys=[TEST_NOSTR_PUBKEY_HEX])

    bad_samples = copy.deepcopy(bundle)
    bad_samples["n_samples"] = 999
    with pytest.raises(rsi_evidence.SchemaValidationError):
        rsi_evidence.validate_evidence_bundle(bad_samples, trusted_pubkeys=[TEST_NOSTR_PUBKEY_HEX])

    bad_dim = copy.deepcopy(bundle)
    bad_dim["dim"] = 32
    with pytest.raises(rsi_evidence.SchemaValidationError):
        rsi_evidence.validate_evidence_bundle(bad_dim, trusted_pubkeys=[TEST_NOSTR_PUBKEY_HEX])

    # 5. Unsigned / legacy Nostr event (missing sig/id/pubkey) rejected
    legacy_nostr = copy.deepcopy(bundle)
    legacy_nostr["nostr_event"] = {
        "kind": 39000,
        "content": json.loads(bundle["nostr_event"]["content"]),
    }
    with pytest.raises(rsi_evidence.SchemaValidationError):
        rsi_evidence.validate_evidence_bundle(legacy_nostr, trusted_pubkeys=[TEST_NOSTR_PUBKEY_HEX])

    # 6. Untrusted pubkey rejected
    with pytest.raises(rsi_evidence.SchemaValidationError):
        rsi_evidence.validate_evidence_bundle(bundle, trusted_pubkeys={OTHER_NOSTR_PUBKEY_HEX})

    # 7. Unsupported schema_version
    bad_schema = copy.deepcopy(bundle)
    bad_schema["schema_version"] = "arkhe.rsi.step_delta.v1"
    with pytest.raises(rsi_evidence.SchemaValidationError):
        rsi_evidence.validate_evidence_bundle(bad_schema, trusted_pubkeys=[TEST_NOSTR_PUBKEY_HEX])

    # 8. Empty steps rejected
    empty_steps = copy.deepcopy(bundle)
    empty_steps["steps"] = []
    with pytest.raises(rsi_evidence.SchemaValidationError):
        rsi_evidence.validate_evidence_bundle(empty_steps, trusted_pubkeys=[TEST_NOSTR_PUBKEY_HEX])


def test_convergence_bounds_and_policy_ceiling_enforcement():
    # Bundle with stricter bounds than default policy passes default verifier
    strict_bounds = rsi_evidence.ConvergenceBounds(
        max_weight_norm_fp=50 * rsi_evidence.METRIC_SCALE,
        max_loss_delta_fp=50_000,
        min_entropy_fp=0,
        max_entropy_fp=50 * rsi_evidence.METRIC_SCALE,
    )
    bundle = _generate_sample_bundle(convergence_bounds=strict_bounds)
    assert (
        rsi_evidence.validate_evidence_bundle(bundle, trusted_pubkeys=[TEST_NOSTR_PUBKEY_HEX])
        == bundle["final_accumulator_hash"]
    )

    # Verifier with an even stricter policy ceiling rejects the bundle
    tighter_policy = rsi_evidence.ConvergenceBounds(
        max_weight_norm_fp=10 * rsi_evidence.METRIC_SCALE,
        max_loss_delta_fp=50_000,
        min_entropy_fp=0,
        max_entropy_fp=50 * rsi_evidence.METRIC_SCALE,
    )
    with pytest.raises(rsi_evidence.SchemaValidationError, match="Policy ceiling exceeded"):
        rsi_evidence.validate_evidence_bundle(
            bundle,
            trusted_pubkeys=[TEST_NOSTR_PUBKEY_HEX],
            policy_ceiling=tighter_policy,
        )

    # Weakened committed bounds exceeding default policy ceiling fail closed
    weak_bounds = rsi_evidence.ConvergenceBounds(
        max_weight_norm_fp=500 * rsi_evidence.METRIC_SCALE,
        max_loss_delta_fp=100_000,
        min_entropy_fp=0,
        max_entropy_fp=100 * rsi_evidence.METRIC_SCALE,
    )
    weak_bundle = _generate_sample_bundle(convergence_bounds=weak_bounds)
    with pytest.raises(rsi_evidence.SchemaValidationError, match="Policy ceiling exceeded"):
        rsi_evidence.validate_evidence_bundle(weak_bundle, trusted_pubkeys=[TEST_NOSTR_PUBKEY_HEX])


def test_diverging_synthetic_metrics_fail_construction_and_validation():
    """Diverging metrics (entropy=-999, loss=999999, grad_norm=1e9) must fail closed."""
    root = random.PRNGKey(7)
    k_init, k_nostr = random.split(root, 2)
    state = v33.RSIState(dim=16, key=k_init)
    nostr_ev = v33.prepare_nostr_event(state, k_nostr, n_samples=8, mode="sharp")

    diverging_hist = {
        "S": [-999.0, -999.0],
        "P": [0.5, 0.5],
        "V": [0.5, 0.5],
        "eff_rank": [2.0, 2.0],
        "loss": [1.0, 999999.0],
        "grad_norm": [1e9, 1e9],
        "weight_norm": [200.0, 200.0],
        "states": [state, state],
    }
    with pytest.raises(rsi_evidence.SchemaValidationError):
        rsi_evidence.build_evidence_bundle(
            initial_state=state,
            hist=diverging_hist,
            script_version=v33.SCRIPT_VERSION,
            mode="sharp",
            optimizer="adam",
            dim=16,
            n_samples=8,
            seed=7,
            nostr_event=nostr_ev,
        )

    # Even if an attacker hand-crafts a cryptographically consistent v2 bundle with
    # diverging metrics under default bounds, validate_evidence_bundle must reject it.
    bundle = _generate_sample_bundle(steps=2)
    forged = copy.deepcopy(bundle)
    payload0 = forged["steps"][0]["payload"]
    payload0["entropy_e6"] = -999 * rsi_evidence.METRIC_SCALE
    payload0["weight_norm_e6"] = 200 * rsi_evidence.METRIC_SCALE
    payload0["metric_delta_hash"] = rsi_evidence.compute_metric_delta_hash(
        entropy_e6=payload0["entropy_e6"],
        purity_e6=payload0["purity_e6"],
        visibility_e6=payload0["visibility_e6"],
        effective_rank_e6=payload0["effective_rank_e6"],
        loss_delta_e6=payload0["loss_delta_e6"],
        loss_e6=payload0["loss_e6"],
        grad_norm_e6=payload0["grad_norm_e6"],
        weight_norm_e6=payload0["weight_norm_e6"],
    )
    delta0 = rsi_evidence.canonical_json_bytes(payload0)
    forged["steps"][0]["delta_digest"] = rsi_evidence.blake3_hex(delta0)
    with pytest.raises(rsi_evidence.SchemaValidationError):
        rsi_evidence.validate_evidence_bundle(forged, trusted_pubkeys=[TEST_NOSTR_PUBKEY_HEX])


def _rehash_and_resign_v2_bundle(bundle: dict) -> dict:
    """Recompute all step digests, accumulator hashes, and Nostr BIP-340 signature."""
    modulus = bundle["quasi_periodic_modulus"]
    prev_hash = bytes(32)
    winding_index = 0
    delta_digests: list[str] = []

    for rec in bundle["steps"]:
        p = rec["payload"]
        p["metric_delta_hash"] = rsi_evidence.compute_metric_delta_hash(
            entropy_e6=p["entropy_e6"],
            purity_e6=p["purity_e6"],
            visibility_e6=p["visibility_e6"],
            effective_rank_e6=p["effective_rank_e6"],
            loss_delta_e6=p["loss_delta_e6"],
            loss_e6=p["loss_e6"],
            grad_norm_e6=p["grad_norm_e6"],
            weight_norm_e6=p["weight_norm_e6"],
        )
        canonical = rsi_evidence.canonical_json_bytes(p)
        delta_digest = rsi_evidence.blake3_hex(canonical)
        delta_digests.append(delta_digest)
        rec["delta_digest"] = delta_digest
        rec["previous_accumulator_hash"] = prev_hash.hex()
        winding_index = (winding_index + 1) % modulus
        rec["winding_index"] = winding_index
        next_hash = rsi_evidence.blake3.blake3(
            prev_hash + winding_index.to_bytes(8, "big") + canonical
        ).digest()
        rec["accumulator_hash"] = next_hash.hex()
        prev_hash = next_hash

    final_hash_hex = prev_hash.hex()
    bundle["final_accumulator_hash"] = final_hash_hex
    content = rsi_evidence.parse_nostr_content(bundle["nostr_event"])
    content["accumulator_hash"] = final_hash_hex
    content["delta_bundle_digest"] = rsi_evidence.compute_delta_bundle_digest(delta_digests)
    bundle["nostr_event"] = rsi_evidence.sign_nostr_event(
        content,
        TEST_NOSTR_PRIVKEY_HEX,
        created_at=1770000100,
        tags=bundle["nostr_event"]["tags"],
        aux_rand=bytes(32),
    )
    return bundle


def test_validate_evidence_bundle_rejects_signed_diverging_and_unphysical_payloads():
    """Cryptographically valid signed bundles with diverging/unphysical metrics must be rejected."""
    base = _generate_sample_bundle(steps=2)

    # 1. Combined diverging payload: entropy=-999, loss=999999, grad_norm=1e9, effective_rank=-50
    diverging = copy.deepcopy(base)
    p1 = diverging["steps"][1]["payload"]
    p1["entropy_e6"] = -999 * rsi_evidence.METRIC_SCALE
    p1["loss_e6"] = 999_999 * rsi_evidence.METRIC_SCALE
    p1["grad_norm_e6"] = 1_000_000_000 * rsi_evidence.METRIC_SCALE
    p1["effective_rank_e6"] = -50 * rsi_evidence.METRIC_SCALE
    _rehash_and_resign_v2_bundle(diverging)
    with pytest.raises(rsi_evidence.SchemaValidationError):
        rsi_evidence.validate_evidence_bundle(diverging, trusted_pubkeys=[TEST_NOSTR_PUBKEY_HEX])

    # 2. Isolated negative effective_rank (-50)
    bad_rank = copy.deepcopy(base)
    bad_rank["steps"][0]["payload"]["effective_rank_e6"] = -50 * rsi_evidence.METRIC_SCALE
    _rehash_and_resign_v2_bundle(bad_rank)
    with pytest.raises(rsi_evidence.SchemaValidationError, match="effective_rank_e6"):
        rsi_evidence.validate_evidence_bundle(bad_rank, trusted_pubkeys=[TEST_NOSTR_PUBKEY_HEX])

    # 3. Isolated excessive gradient norm (1e9)
    bad_grad = copy.deepcopy(base)
    bad_grad["steps"][0]["payload"]["grad_norm_e6"] = 1_000_000_000 * rsi_evidence.METRIC_SCALE
    _rehash_and_resign_v2_bundle(bad_grad)
    with pytest.raises(rsi_evidence.SchemaValidationError, match="grad_norm_e6"):
        rsi_evidence.validate_evidence_bundle(bad_grad, trusted_pubkeys=[TEST_NOSTR_PUBKEY_HEX])

    # 4. Isolated exploding consecutive loss_e6 (even if loss_delta_e6 is forged to 0)
    bad_loss = copy.deepcopy(base)
    bad_loss["steps"][1]["payload"]["loss_e6"] = 999_999 * rsi_evidence.METRIC_SCALE
    bad_loss["steps"][1]["payload"]["loss_delta_e6"] = 0
    _rehash_and_resign_v2_bundle(bad_loss)
    with pytest.raises(rsi_evidence.SchemaValidationError, match="consecutive loss delta"):
        rsi_evidence.validate_evidence_bundle(bad_loss, trusted_pubkeys=[TEST_NOSTR_PUBKEY_HEX])

    # 5. Out-of-range purity (> 1.0) and visibility (< 0.0)
    bad_purity = copy.deepcopy(base)
    bad_purity["steps"][0]["payload"]["purity_e6"] = rsi_evidence.METRIC_SCALE + 1
    _rehash_and_resign_v2_bundle(bad_purity)
    with pytest.raises(rsi_evidence.SchemaValidationError, match="purity_e6"):
        rsi_evidence.validate_evidence_bundle(bad_purity, trusted_pubkeys=[TEST_NOSTR_PUBKEY_HEX])

    bad_vis = copy.deepcopy(base)
    bad_vis["steps"][0]["payload"]["visibility_e6"] = -1
    _rehash_and_resign_v2_bundle(bad_vis)
    with pytest.raises(rsi_evidence.SchemaValidationError, match="visibility_e6"):
        rsi_evidence.validate_evidence_bundle(bad_vis, trusted_pubkeys=[TEST_NOSTR_PUBKEY_HEX])


@pytest.mark.parametrize("mod", [v31, v33])
def test_prepare_nostr_event_header_digest_fallback_and_explicit(mod):
    """prepare_nostr_event must use ZERO_DIGEST_HEX fallback and accept explicit header digest."""
    root = random.PRNGKey(123)
    k_init, k_nostr = random.split(root, 2)
    state = mod.RSIState(dim=16, key=k_init)

    ev_default = mod.prepare_nostr_event(
        state,
        k_nostr,
        n_samples=8,
        mode="sharp",
        private_key_hex=TEST_NOSTR_PRIVKEY_HEX,
        created_at=1770000100,
    )
    c_default = rsi_evidence.validate_nostr_event(
        ev_default,
        trusted_pubkeys={TEST_NOSTR_PUBKEY_HEX},
    )
    assert c_default["bundle_header_digest"] == rsi_evidence.ZERO_DIGEST_HEX

    explicit_digest = "ab" * 32
    ev_explicit = mod.prepare_nostr_event(
        state,
        k_nostr,
        n_samples=8,
        mode="sharp",
        bundle_header_digest=explicit_digest,
        private_key_hex=TEST_NOSTR_PRIVKEY_HEX,
        created_at=1770000100,
    )
    c_explicit = rsi_evidence.validate_nostr_event(
        ev_explicit,
        trusted_pubkeys={TEST_NOSTR_PUBKEY_HEX},
    )
    assert c_explicit["bundle_header_digest"] == explicit_digest


@pytest.mark.parametrize("module_name", ["arkhe_rsi_v3_1", "arkhe_rsi_v3_3"])
def test_cli_nostr_and_evidence_out_roundtrip(module_name, tmp_path):
    """CLI --nostr --evidence-out must complete without NameError and emit a valid v2 bundle."""
    import os
    import subprocess

    evidence_path = tmp_path / f"{module_name}.json"
    out_dir = tmp_path / "out"
    env = dict(os.environ)
    env["JAX_PLATFORMS"] = "cpu"
    env["ARKHE_NOSTR_PRIVKEY_HEX"] = TEST_NOSTR_PRIVKEY_HEX
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            f"arkhe_rsi_jax.{module_name}",
            "--mode",
            "sharp",
            "--steps",
            "3",
            "--dim",
            "16",
            "--ensemble",
            "8",
            "--seed",
            "42",
            "--no-plot",
            "--nostr",
            "--output",
            str(out_dir),
            "--evidence-out",
            str(evidence_path),
        ],
        env=env,
        capture_output=True,
        text=True,
        check=False,
        timeout=120,
    )
    assert proc.returncode == 0, (
        f"{module_name} failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
    )
    bundle = rsi_evidence.load_and_validate_evidence_file(
        evidence_path,
        trusted_pubkeys={TEST_NOSTR_PUBKEY_HEX},
    )
    assert bundle["schema_version"] == rsi_evidence.SCHEMA_VERSION
    assert len(bundle["steps"]) == 3


def test_pure_python_fallback_when_rust_unavailable(monkeypatch):
    """Pure-Python verifier must continue working locally when arkhe_ann_py is absent."""
    bundle = _generate_sample_bundle(mod=v33, steps=3)
    monkeypatch.setattr(rsi_evidence, "_arkhe_ann_py", None)
    monkeypatch.delenv("ARKHE_REQUIRE_RUST_VERIFIER", raising=False)
    assert not rsi_evidence.has_rust_verifier()
    assert (
        rsi_evidence.validate_evidence_bundle(bundle, trusted_pubkeys=[TEST_NOSTR_PUBKEY_HEX])
        == bundle["final_accumulator_hash"]
    )

    monkeypatch.setenv("ARKHE_REQUIRE_RUST_VERIFIER", "1")
    with pytest.raises(rsi_evidence.SchemaValidationError) as exc_info:
        rsi_evidence.validate_evidence_bundle(bundle, trusted_pubkeys=[TEST_NOSTR_PUBKEY_HEX])
    assert exc_info.value.reason == "rust_verifier_unavailable"


@pytest.mark.parametrize("mod", [v31, v33])
def test_rust_and_python_verifiers_agree_byte_for_byte(mod):
    """Both v3.1 and v3.3 v2 bundles must verify identically in Python and Rust arkhe_ann_py."""
    if not rsi_evidence.has_rust_verifier():
        if rsi_evidence.require_rust_verifier_enabled():
            pytest.fail("ARKHE_REQUIRE_RUST_VERIFIER=1 is set but arkhe_ann_py is not installed")
        pytest.skip("arkhe_ann_py not installed in local environment")

    bundle = _generate_sample_bundle(mod=mod, steps=4)
    py_hash = rsi_evidence.validate_evidence_bundle(
        bundle,
        trusted_pubkeys={TEST_NOSTR_PUBKEY_HEX},
        verify_with_rust=False,
    )
    rs_hash = rsi_evidence.validate_evidence_bundle_rust(
        bundle,
        trusted_pubkeys={TEST_NOSTR_PUBKEY_HEX},
    )
    assert py_hash == rs_hash == bundle["final_accumulator_hash"]


def _tamper_metric(b):
    b["steps"][1]["payload"]["entropy_e6"] += 1
    return 2, "metric_delta_hash_mismatch"


def _tamper_param_hash(b):
    b["steps"][0]["payload"]["param_delta_hash"] = "ff" * 32
    return 1, "delta_digest_mismatch"


def _tamper_prev_acc(b):
    b["steps"][1]["previous_accumulator_hash"] = "aa" * 32
    return 2, "previous_accumulator_hash_mismatch"


def _tamper_winding_idx(b):
    b["steps"][0]["winding_index"] = 99
    return 1, "winding_index_mismatch"


def _tamper_acc_hash(b):
    b["steps"][2]["accumulator_hash"] = "bb" * 32
    return 3, "accumulator_hash_mismatch"


def _tamper_final_acc(b):
    b["final_accumulator_hash"] = "cc" * 32
    return None, "final_accumulator_hash_mismatch"


def _tamper_nostr_sig(b):
    b["nostr_event"]["sig"] = "00" * 64
    return None, "invalid_nostr_signature"


def _tamper_nostr_event_id(b):
    b["nostr_event"]["id"] = "00" * 32
    return None, "nostr_event_id_mismatch"


def _tamper_nostr_state_digest(b):
    c = rsi_evidence.parse_nostr_content(b["nostr_event"])
    c["state_digest"] = "dd" * 32
    b["nostr_event"] = rsi_evidence.sign_nostr_event(
        c,
        TEST_NOSTR_PRIVKEY_HEX,
        created_at=1770000100,
        tags=b["nostr_event"]["tags"],
        aux_rand=bytes(32),
    )
    return None, "nostr_state_digest_mismatch"


def _tamper_nostr_acc_hash(b):
    c = rsi_evidence.parse_nostr_content(b["nostr_event"])
    c["accumulator_hash"] = "ee" * 32
    b["nostr_event"] = rsi_evidence.sign_nostr_event(
        c,
        TEST_NOSTR_PRIVKEY_HEX,
        created_at=1770000100,
        tags=b["nostr_event"]["tags"],
        aux_rand=bytes(32),
    )
    return None, "nostr_accumulator_hash_mismatch"


def _tamper_nostr_delta_bundle_digest(b):
    c = rsi_evidence.parse_nostr_content(b["nostr_event"])
    c["delta_bundle_digest"] = "ab" * 32
    b["nostr_event"] = rsi_evidence.sign_nostr_event(
        c,
        TEST_NOSTR_PRIVKEY_HEX,
        created_at=1770000100,
        tags=b["nostr_event"]["tags"],
        aux_rand=bytes(32),
    )
    return None, "nostr_delta_bundle_digest_mismatch"


def _tamper_nostr_policy_digest(b):
    c = rsi_evidence.parse_nostr_content(b["nostr_event"])
    c["policy_digest"] = "cd" * 32
    b["nostr_event"] = rsi_evidence.sign_nostr_event(
        c,
        TEST_NOSTR_PRIVKEY_HEX,
        created_at=1770000100,
        tags=b["nostr_event"]["tags"],
        aux_rand=bytes(32),
    )
    return None, "nostr_policy_digest_mismatch"


def _tamper_nostr_header_digest(b):
    b["seed"] = 9999
    return None, "nostr_bundle_header_digest_mismatch"


@pytest.mark.parametrize(
    "tamper_fn",
    [
        _tamper_metric,
        _tamper_param_hash,
        _tamper_prev_acc,
        _tamper_winding_idx,
        _tamper_acc_hash,
        _tamper_final_acc,
        _tamper_nostr_sig,
        _tamper_nostr_event_id,
        _tamper_nostr_state_digest,
        _tamper_nostr_acc_hash,
        _tamper_nostr_delta_bundle_digest,
        _tamper_nostr_policy_digest,
        _tamper_nostr_header_digest,
    ],
)
def test_rust_and_python_tamper_errors_match_step_index_and_reason(tamper_fn):
    """Tampering with any metric, accumulator hash, or Nostr digest must raise matching errors."""
    if not rsi_evidence.has_rust_verifier():
        if rsi_evidence.require_rust_verifier_enabled():
            pytest.fail("ARKHE_REQUIRE_RUST_VERIFIER=1 is set but arkhe_ann_py is not installed")
        pytest.skip("arkhe_ann_py not installed in local environment")

    bundle = _generate_sample_bundle(mod=v33, steps=4)
    expected_step, expected_reason = tamper_fn(bundle)

    with pytest.raises(rsi_evidence.SchemaValidationError) as py_exc:
        rsi_evidence.validate_evidence_bundle(
            bundle,
            trusted_pubkeys={TEST_NOSTR_PUBKEY_HEX},
            verify_with_rust=False,
        )
    with pytest.raises(rsi_evidence.SchemaValidationError) as rs_exc:
        rsi_evidence.validate_evidence_bundle_rust(
            bundle,
            trusted_pubkeys={TEST_NOSTR_PUBKEY_HEX},
        )

    assert py_exc.value.step_index == expected_step
    assert rs_exc.value.step_index == expected_step
    assert py_exc.value.reason == expected_reason
    assert rs_exc.value.reason == expected_reason


def test_half_to_even_rounding_parity():
    """Python scale_metric and Rust arkhe_ann_py.StepMetrics.from_f64 must agree on .5 ties."""
    cases = [
        (5e-7, 0),
        (1.5e-6, 2),
        (2.5e-6, 2),
        (3.5e-6, 4),
        (0.9999985, 999_998),
        (1.0000015, 1_000_002),
        (-5e-7, 0),
        (-1.5e-6, -2),
        (-2.5e-6, -2),
    ]
    for raw, expected in cases:
        assert rsi_evidence.scale_metric(raw) == expected

    if rsi_evidence.has_rust_verifier():
        ann_py = rsi_evidence._arkhe_ann_py
        assert ann_py is not None
        for val, expected in cases:
            if val >= 0:
                m = ann_py.StepMetrics.from_f64(val, val, val)
                assert m.weight_norm_fp == expected
                assert m.loss_delta_fp == expected
                assert m.entropy_fp == expected
            else:
                m = ann_py.StepMetrics.from_f64(0.0, val, 0.0)
                assert m.loss_delta_fp == expected


def test_loss_delta_inconsistent_rejected_and_1_ulp_accepted():
    """Fabricated loss_delta_e6 (> 1 ULP from loss_e6 - prev_loss_e6) must fail with loss_delta_inconsistent."""
    base = _generate_sample_bundle(mod=v33, steps=3)
    prev_loss = base["steps"][0]["payload"]["loss_e6"]
    curr_loss = base["steps"][1]["payload"]["loss_e6"]
    exact_delta = curr_loss - prev_loss

    # +/- 1 ULP tolerance around exact_delta must pass.
    for offset in (-1, 0, 1):
        within = copy.deepcopy(base)
        within["steps"][1]["payload"]["loss_delta_e6"] = exact_delta + offset
        _rehash_and_resign_v2_bundle(within)
        assert (
            rsi_evidence.validate_evidence_bundle(
                within,
                trusted_pubkeys={TEST_NOSTR_PUBKEY_HEX},
                verify_with_rust=False,
            )
            == within["final_accumulator_hash"]
        )
        if rsi_evidence.has_rust_verifier():
            assert (
                rsi_evidence.validate_evidence_bundle_rust(
                    within,
                    trusted_pubkeys={TEST_NOSTR_PUBKEY_HEX},
                )
                == within["final_accumulator_hash"]
            )

    # Divergence > 1 ULP must fail closed in both Python and Rust.
    for offset in (-2, 2, -500):
        forged = copy.deepcopy(base)
        forged["steps"][1]["payload"]["loss_delta_e6"] = exact_delta + offset
        _rehash_and_resign_v2_bundle(forged)
        with pytest.raises(rsi_evidence.SchemaValidationError) as py_exc:
            rsi_evidence.validate_evidence_bundle(
                forged,
                trusted_pubkeys={TEST_NOSTR_PUBKEY_HEX},
                verify_with_rust=False,
            )
        assert py_exc.value.step_index == 2
        assert py_exc.value.reason == "loss_delta_inconsistent"

        if rsi_evidence.has_rust_verifier():
            with pytest.raises(rsi_evidence.SchemaValidationError) as rs_exc:
                rsi_evidence.validate_evidence_bundle_rust(
                    forged,
                    trusted_pubkeys={TEST_NOSTR_PUBKEY_HEX},
                )
            assert rs_exc.value.step_index == 2
            assert rs_exc.value.reason == "loss_delta_inconsistent"


def test_winding_accumulator_verify_state_transition_provenance_rules():
    """WindingAccumulator.verify_state_transition must enforce provenance and consecutive steps."""
    acc = rsi_evidence.WindingAccumulator(modulus=10)
    m = rsi_evidence.StepMetrics(
        weight_norm_fp=10 * rsi_evidence.METRIC_SCALE,
        loss_delta_fp=-50_000,
        entropy_fp=2 * rsi_evidence.METRIC_SCALE,
    )
    h0 = acc.accumulator_hash_hex
    h1 = acc.wind_step(b"d1", m)
    # Genesis -> h1 is valid immediately after step 1.
    assert acc.verify_state_transition(h0, b"d1", h1, 1, m)

    h2 = acc.wind_step(b"d2", m)
    # Historical transition h1 -> h2 is valid; genesis -> h1 is no longer valid after step 2.
    assert acc.verify_state_transition(h1, b"d2", h2, 2, m)
    assert not acc.verify_state_transition(h0, b"d1", h1, 1, m)

    # Forged previous_hash_hex with valid BLAKE3 digest must be rejected.
    forged_prev = rsi_evidence.blake3_hex(b"attacker-root")
    forged_next = rsi_evidence.blake3_hex(
        bytes.fromhex(forged_prev) + (3).to_bytes(8, "big") + b"d3"
    )
    assert not acc.verify_state_transition(forged_prev, b"d3", forged_next, 3, m)

    # Out-of-order / skipped step from current head must be rejected.
    skipped_next = rsi_evidence.blake3_hex(bytes.fromhex(h2) + (4).to_bytes(8, "big") + b"d3")
    assert not acc.verify_state_transition(h2, b"d3", skipped_next, 4, m)

    # Valid candidate next step from current head (step 3) must be accepted.
    valid_h3 = rsi_evidence.blake3_hex(bytes.fromhex(h2) + (3).to_bytes(8, "big") + b"d3")
    assert acc.verify_state_transition(h2, b"d3", valid_h3, 3, m)

    # Edge case: previous_hash_hex matches head AND appears earlier in invariant_roots.
    acc.invariant_roots.append(h1)
    acc.accumulator_hash = bytes.fromhex(h1)
    acc.winding_index = 3
    # Transition h1 -> h2 at historical position (pos=0, steps_back=1, expected_step=2) still verifies
    # via fallback to historical roots even though h1 is also the current head.
    assert acc.verify_state_transition(h1, b"d2", h2, 2, m)


def test_signed_evidence_envelope_verify_and_fail_closed(tmp_path):
    """verify_evidence_envelope and load_and_verify_envelope_file must verify valid envelopes and fail closed."""
    bundle = _generate_sample_bundle(mod=v33, steps=2)
    seed_hex = "33" * 32
    other_seed_hex = "44" * 32
    pub_hex = (
        rsi_evidence.Ed25519PrivateKey.from_private_bytes(bytes.fromhex(seed_hex))
        .public_key()
        .public_bytes_raw()
        .hex()
    )
    other_pub_hex = (
        rsi_evidence.Ed25519PrivateKey.from_private_bytes(bytes.fromhex(other_seed_hex))
        .public_key()
        .public_bytes_raw()
        .hex()
    )

    envelope = rsi_evidence.sign_evidence_envelope(bundle, seed_hex)
    assert tuple(sorted(envelope.keys())) == rsi_evidence.ENVELOPE_KEYS_ORDERED
    assert (
        rsi_evidence.verify_evidence_envelope(
            envelope,
            trusted_ed25519_pubkeys=[pub_hex],
            trusted_nostr_pubkeys=[TEST_NOSTR_PUBKEY_HEX],
        )
        == bundle["final_accumulator_hash"]
    )

    env_path = tmp_path / "signed_envelope.json"
    rsi_evidence.write_signed_envelope(env_path, envelope)
    loaded = rsi_evidence.load_and_verify_envelope_file(
        env_path,
        trusted_ed25519_pubkeys=[pub_hex],
        trusted_nostr_pubkeys=[TEST_NOSTR_PUBKEY_HEX],
    )
    assert loaded["envelope_digest"] == envelope["envelope_digest"]

    # Missing trusted_nostr_pubkeys fails closed.
    with pytest.raises(rsi_evidence.SchemaValidationError) as exc_missing_nostr:
        rsi_evidence.verify_evidence_envelope(envelope, trusted_ed25519_pubkeys=[pub_hex])
    assert exc_missing_nostr.value.reason == "missing_trusted_pubkeys"

    # Empty trusted key list fails closed.
    with pytest.raises(rsi_evidence.SchemaValidationError) as exc_empty:
        rsi_evidence.load_and_verify_envelope_file(
            env_path,
            trusted_ed25519_pubkeys=[],
            trusted_nostr_pubkeys=[TEST_NOSTR_PUBKEY_HEX],
        )
    assert exc_empty.value.reason == "empty_trusted_ed25519_pubkeys"

    # Untrusted signer key fails closed.
    with pytest.raises(rsi_evidence.SchemaValidationError) as exc_untrusted:
        rsi_evidence.verify_evidence_envelope(
            envelope,
            trusted_ed25519_pubkeys=[other_pub_hex],
            trusted_nostr_pubkeys=[TEST_NOSTR_PUBKEY_HEX],
        )
    assert exc_untrusted.value.reason == "untrusted_ed25519_pubkey"

    # Corrupted Ed25519 signature fails closed.
    bad_sig_env = copy.deepcopy(envelope)
    sig = bad_sig_env["attestation"]["signature_hex"]
    bad_sig_env["attestation"]["signature_hex"] = ("00" if sig[:2] != "00" else "ff") + sig[2:]
    with pytest.raises(rsi_evidence.SchemaValidationError) as exc_sig:
        rsi_evidence.verify_evidence_envelope(
            bad_sig_env,
            trusted_ed25519_pubkeys=[pub_hex],
            trusted_nostr_pubkeys=[TEST_NOSTR_PUBKEY_HEX],
        )
    assert exc_sig.value.reason == "invalid_ed25519_signature"

    # Tampered inner bundle fails closed on envelope_digest mismatch.
    bad_bundle_env = copy.deepcopy(envelope)
    bad_bundle_env["bundle"]["seed"] = 9999
    with pytest.raises(rsi_evidence.SchemaValidationError) as exc_digest:
        rsi_evidence.verify_evidence_envelope(
            bad_bundle_env,
            trusted_ed25519_pubkeys=[pub_hex],
            trusted_nostr_pubkeys=[TEST_NOSTR_PUBKEY_HEX],
        )
    assert exc_digest.value.reason == "envelope_digest_mismatch"


def test_rust_verifier_accepts_real_v3_3_v2_envelope_with_ext_digest(tmp_path):
    """Envelope v2 real de arkhe_rsi_v3_3.py com anexo rsi_extensions.v1 deve passar direto no Rust."""
    if not rsi_evidence.has_rust_verifier():
        if rsi_evidence.require_rust_verifier_enabled():
            pytest.fail("ARKHE_REQUIRE_RUST_VERIFIER=1 is set but arkhe_ann_py is not installed")
        pytest.skip("arkhe_ann_py not installed in local environment")

    ed_seed_hex = "55" * 32
    ed_pub_hex = (
        rsi_evidence.Ed25519PrivateKey.from_private_bytes(bytes.fromhex(ed_seed_hex))
        .public_key()
        .public_bytes_raw()
        .hex()
    )
    out_dir = tmp_path / "run_out"
    env_path = tmp_path / "v3_3_real_envelope.json"
    ext_path = rsi_evidence.default_extensions_path(env_path)

    env = dict(os.environ)
    env["JAX_PLATFORMS"] = "cpu"
    env["ARKHE_NOSTR_PRIVKEY_HEX"] = TEST_NOSTR_PRIVKEY_HEX
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "arkhe_rsi_jax.arkhe_rsi_v3_3",
            "--mode",
            "sharp",
            "--dim",
            "32",
            "--ensemble",
            "16",
            "--steps",
            "3",
            "--seed",
            "42",
            "--no-plot",
            "--output",
            str(out_dir),
            "--envelope-out",
            str(env_path),
            "--signing-key-hex",
            ed_seed_hex,
        ],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, (
        f"arkhe_rsi_v3_3.py falhou:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
    )
    assert env_path.is_file()
    assert ext_path.is_file()

    envelope_raw = env_path.read_text(encoding="utf-8")
    envelope = json.loads(envelope_raw)
    extensions = json.loads(ext_path.read_text(encoding="utf-8"))

    # Núcleo v2 estrito sem extensões embutidas
    assert envelope["schema_version"] == rsi_evidence.ENVELOPE_SCHEMA_VERSION
    assert tuple(sorted(envelope.keys())) == rsi_evidence.ENVELOPE_KEYS_ORDERED
    assert "neural_abstraction_certificate" not in envelope
    assert "alignment_metrics" not in envelope["bundle"]
    assert "coupled_trajectory" not in envelope["bundle"]

    # Anexo rsi_extensions.v1 ancorado na tag ext_digest autenticada em nostr_event.tags
    assert extensions["schema_version"] == rsi_evidence.EXTENSIONS_SCHEMA_VERSION
    assert "alignment_metrics" in extensions
    assert "coupled_trajectory" in extensions
    assert "neural_abstraction_certificate" in extensions
    ext_digest = rsi_evidence.compute_extensions_digest(extensions)
    assert rsi_evidence.extract_ext_digest_tag(envelope["bundle"]["nostr_event"]) == ext_digest

    # Verificador Rust (arkhe-rsi-verifier via arkhe_ann_py) aceita o JSON bruto sem filtragem
    rust_final_hash = rsi_evidence._arkhe_ann_py.verify_rsi_evidence_envelope_json(
        envelope_raw,
        [ed_pub_hex],
        [TEST_NOSTR_PUBKEY_HEX],
    )
    assert rust_final_hash == envelope["bundle"]["final_accumulator_hash"]

    # Validação completa Python + Rust + anexo com certificado neural
    loaded = rsi_evidence.load_and_verify_envelope_file(
        env_path,
        trusted_ed25519_pubkeys=[ed_pub_hex],
        trusted_nostr_pubkeys=[TEST_NOSTR_PUBKEY_HEX],
        require_neural_certificate=True,
    )
    assert loaded["envelope_digest"] == envelope["envelope_digest"]

    # Qualquer alteração no anexo de extensões falha deterministicamente contra ext_digest
    tampered_ext = copy.deepcopy(extensions)
    tampered_ext["alignment_metrics"]["goal_drift_e6"] += 1
    with pytest.raises(rsi_evidence.SchemaValidationError) as exc_ext:
        rsi_evidence.verify_evidence_envelope(
            envelope,
            trusted_ed25519_pubkeys=[ed_pub_hex],
            trusted_nostr_pubkeys=[TEST_NOSTR_PUBKEY_HEX],
            extensions=tampered_ext,
            require_neural_certificate=True,
        )
    assert exc_ext.value.reason == "ext_digest_mismatch"


def test_dream_rsi_calibrates_via_rust_acal_ipc_v2(tmp_path, monkeypatch):
    """Envelope acal-ipc/v2 gerado por dream_rsi_eval.py deve ser aceito pelo validador Rust
    e rejeitado fail-closed quando tau_status='CONFIRMADO' sem hardware ou quando ece_bps regride."""
    if not rsi_evidence.has_rust_verifier():
        if rsi_evidence.require_rust_verifier_enabled():
            pytest.fail("ARKHE_REQUIRE_RUST_VERIFIER=1 is set but arkhe_ann_py is not installed")
        pytest.skip("arkhe_ann_py not installed in local environment")

    from arkhe_rsi_jax import dream_rsi_eval, validate_rsi_artifacts

    monkeypatch.setenv("ARKHE_REQUIRE_RUST_VERIFIER", "1")
    monkeypatch.setenv("JAX_PLATFORMS", "cpu")

    result = dream_rsi_eval.run_dream_rsi_evaluation(
        seed=42,
        dim=12,
        out_dim=3,
        base_steps=16,
        adapt_steps=10,
        dream_steps=5,
        nostr_private_key_hex=TEST_NOSTR_PRIVKEY_HEX,
        created_at=1770000900,
    )

    bundle = result["evidence_bundle"]
    extensions = result["extensions"]
    acal_block = result["acal_ipc_calibration"]
    assert isinstance(acal_block, dict)
    assert isinstance(result["report"]["acal_calibration"], dict)
    assert "ece_bps" in result["report"]["acal_calibration"]

    assert "acal_calibration" in extensions
    assert "acal_ipc_calibration" in extensions
    assert result["acal_calibration"] == result["report"]["acal_calibration"]
    assert result["acal_calibration"] == extensions["acal_calibration"]
    assert result["report"]["acal_ipc_calibration"] == acal_block["calibration_report"]
    assert result["acal_calibration"]["ece_bps"] == acal_block["calibration_report"]["ece_bps"]
    assert result["acal_calibration"]["brier_ppm"] == acal_block["calibration_report"]["brier_ppm"]
    assert acal_block["acal_ipc"]["schema_version"] == rsi_evidence.ACAL_IPC_SCHEMA_VERSION
    assert acal_block["acal_ipc"]["provenance"] == "in_memory_simulation"
    assert acal_block["acal_ipc"]["tau_status"] == "DERIVADO"
    assert acal_block["attestation"]["scheme"] == "bip340"
    assert acal_block["attestation"]["pubkey"] == TEST_NOSTR_PUBKEY_HEX

    # 1. Validador Rust aceita o envelope gerado por dream_rsi_eval.py
    rust_report = rsi_evidence._arkhe_ann_py.verify_acal_rsi_calibration(
        json.dumps(acal_block["acal_ipc"]),
        [(int(p), bool(o)) for p, o in acal_block["predictions"]],
        cohort_label=acal_block["cohort_label"],
        minimum_samples=acal_block["minimum_samples"],
        baseline_ece_bps=acal_block["baseline_ece_bps"],
        max_ece_regression_bps=acal_block["max_ece_regression_bps"],
    )
    assert rust_report["schema_version"] == "acal-ipc/v2"
    assert rust_report["provenance"] == "in_memory_simulation"
    assert rust_report["tau_status"] == "DERIVADO"
    assert rust_report["ece_bps"] == acal_block["calibration_report"]["ece_bps"]
    assert rust_report["brier_ppm"] == acal_block["calibration_report"]["brier_ppm"]
    assert rust_report["report_digest"] == acal_block["calibration_report"]["report_digest"]

    # 2. validate_rsi_artifacts aceita o bundle + anexo assinado sob ARKHE_REQUIRE_RUST_VERIFIER=1
    artifact_dir = tmp_path / "valid_artifacts"
    ev_path = artifact_dir / "evidence" / "dream_rsi.json"
    ext_path = rsi_evidence.default_extensions_path(ev_path)
    rsi_evidence.write_evidence_bundle(ev_path, bundle)
    rsi_evidence.write_extensions_attachment(ext_path, extensions)

    summary = validate_rsi_artifacts.validate_artifact_bundle(
        artifact_dir,
        require_checkpoints=False,
        require_evidence=False,
        require_ablation=False,
        require_acal_calibration=True,
        trusted_pubkeys=[TEST_NOSTR_PUBKEY_HEX],
        replication_manifest={
            "initial_model_sha256": "e" * 64,
            "harness_sha256": "f" * 64,
            "seeds": [42],
            "compute_cost": {"estimated_flops": 1.0e6, "wall_clock_seconds": 0.5},
        },
    )
    assert len(summary["evidence_bundles"]) == 1
    assert summary["evidence_bundles"][0]["acal_calibration"]["ece_bps"] == rust_report["ece_bps"]

    # 3. Rejeição fail-closed quando tau_status="CONFIRMADO" sem atestação de hardware
    bad_tau_ipc = copy.deepcopy(acal_block["acal_ipc"])
    bad_tau_ipc["tau_status"] = "CONFIRMADO"
    with pytest.raises(rsi_evidence.SchemaValidationError) as exc_tau:
        rsi_evidence.verify_acal_rsi_calibration(
            bad_tau_ipc,
            acal_block["predictions"],
            cohort_label=acal_block["cohort_label"],
            minimum_samples=acal_block["minimum_samples"],
            require_rust=True,
        )
    assert exc_tau.value.reason == "invalid_provenance_tau"

    # Também rejeita hardware_attested com attestation_digest vazio
    empty_hw_ipc = copy.deepcopy(acal_block["acal_ipc"])
    empty_hw_ipc["provenance"] = "hardware_attested"
    empty_hw_ipc["attestation_digest"] = "   "
    empty_hw_ipc["tau_status"] = "CONFIRMADO"
    with pytest.raises(rsi_evidence.SchemaValidationError) as exc_hw:
        rsi_evidence.verify_acal_rsi_calibration(
            empty_hw_ipc,
            acal_block["predictions"],
            cohort_label=acal_block["cohort_label"],
            minimum_samples=acal_block["minimum_samples"],
            require_rust=True,
        )
    assert exc_hw.value.reason == "invalid_provenance_tau"

    # 4. Rejeição fail-closed quando ece_bps regride (predições inversas -> ECE ~ 10_000 bps)
    regressed_preds = [(10_000, False) for _ in range(max(16, len(acal_block["predictions"])))]
    with pytest.raises(rsi_evidence.SchemaValidationError) as exc_ece:
        rsi_evidence.verify_acal_rsi_calibration(
            acal_block["acal_ipc"],
            regressed_preds,
            cohort_label=acal_block["cohort_label"],
            minimum_samples=acal_block["minimum_samples"],
            baseline_ece_bps=acal_block["baseline_ece_bps"],
            max_ece_regression_bps=acal_block["max_ece_regression_bps"],
            require_rust=True,
        )
    assert exc_ece.value.reason == "ece_regression"

    # 5. Rejeição fail-closed no validate_rsi_artifacts se o bloco gravado tentar forjar CONFIRMADO
    forged_dir = tmp_path / "forged_tau_artifacts"
    forged_ev_path = forged_dir / "evidence" / "dream_rsi_forged.json"
    forged_ext_path = rsi_evidence.default_extensions_path(forged_ev_path)
    forged_ext = copy.deepcopy(extensions)
    forged_ext["acal_ipc_calibration"]["acal_ipc"]["tau_status"] = "CONFIRMADO"
    forged_body = {
        k: v
        for k, v in forged_ext["acal_ipc_calibration"].items()
        if k not in ("acal_digest", "attestation")
    }
    forged_digest = rsi_evidence.compute_acal_calibration_digest(forged_body)
    forged_ext["acal_ipc_calibration"]["acal_digest"] = forged_digest
    forged_ext["acal_ipc_calibration"]["attestation"]["sig"] = rsi_evidence.bip340_sign(
        bytes.fromhex(forged_digest),
        TEST_NOSTR_PRIVKEY_HEX,
        aux_rand=b"\x01" * 32,
    )
    forged_ext_digest = rsi_evidence.compute_extensions_digest(forged_ext)
    forged_bundle = copy.deepcopy(bundle)
    forged_content = rsi_evidence.parse_nostr_content(forged_bundle["nostr_event"])
    forged_tags = [
        t for t in forged_bundle["nostr_event"]["tags"] if not (t and t[0] == "ext_digest")
    ]
    forged_tags.append(["ext_digest", forged_ext_digest])
    forged_bundle["nostr_event"] = rsi_evidence.sign_nostr_event(
        forged_content,
        TEST_NOSTR_PRIVKEY_HEX,
        created_at=forged_bundle["nostr_event"]["created_at"],
        kind=forged_bundle["nostr_event"]["kind"],
        tags=forged_tags,
        aux_rand=b"\x02" * 32,
    )
    rsi_evidence.write_evidence_bundle(forged_ev_path, forged_bundle)
    forged_ext_path.write_bytes(rsi_evidence.canonical_json_bytes(forged_ext) + b"\n")

    with pytest.raises(
        validate_rsi_artifacts.ArtifactValidationError, match="invalid_provenance_tau"
    ):
        validate_rsi_artifacts.validate_artifact_bundle(
            forged_dir,
            require_checkpoints=False,
            require_evidence=False,
            require_ablation=False,
            require_acal_calibration=True,
            trusted_pubkeys=[TEST_NOSTR_PUBKEY_HEX],
        )

    # 6. Rejeição fail-closed no validate_rsi_artifacts se acal_calibration e
    # acal_ipc_calibration divergirem em ece_bps/brier_ppm no mesmo anexo
    divergent_dir = tmp_path / "divergent_acal_artifacts"
    divergent_ev_path = divergent_dir / "evidence" / "dream_rsi_divergent.json"
    divergent_ext_path = rsi_evidence.default_extensions_path(divergent_ev_path)
    divergent_ext = copy.deepcopy(extensions)
    divergent_ext["acal_calibration"]["ece_bps"] = (
        int(divergent_ext["acal_calibration"]["ece_bps"]) + 1
    ) % 10_000
    divergent_ext_digest = rsi_evidence.compute_extensions_digest(divergent_ext)
    divergent_bundle = copy.deepcopy(bundle)
    divergent_content = rsi_evidence.parse_nostr_content(divergent_bundle["nostr_event"])
    divergent_tags = [
        t for t in divergent_bundle["nostr_event"]["tags"] if not (t and t[0] == "ext_digest")
    ]
    divergent_tags.append(["ext_digest", divergent_ext_digest])
    divergent_bundle["nostr_event"] = rsi_evidence.sign_nostr_event(
        divergent_content,
        TEST_NOSTR_PRIVKEY_HEX,
        created_at=divergent_bundle["nostr_event"]["created_at"],
        kind=divergent_bundle["nostr_event"]["kind"],
        tags=divergent_tags,
        aux_rand=b"\x03" * 32,
    )
    rsi_evidence.write_evidence_bundle(divergent_ev_path, divergent_bundle)
    divergent_ext_path.write_bytes(rsi_evidence.canonical_json_bytes(divergent_ext) + b"\n")

    with pytest.raises(
        validate_rsi_artifacts.ArtifactValidationError, match="acal_calibration_mismatch"
    ):
        validate_rsi_artifacts.validate_artifact_bundle(
            divergent_dir,
            require_checkpoints=False,
            require_evidence=False,
            require_ablation=False,
            require_acal_calibration=True,
            trusted_pubkeys=[TEST_NOSTR_PUBKEY_HEX],
        )


def test_rsi_evidence_rejects_confirmado_tau_from_in_memory_simulation():
    """Falha fechado para qualquer bundle/anexo in_memory_simulation com tau_status='CONFIRMADO'."""
    valid_acal = rsi_evidence.AcalCalibrationMetrics(
        ece_bps=120,
        brier_ppm=45_000,
        ablation_delta_e6=25_000,
        seed_count=20,
        provenance="in_memory_simulation",
        tau_status="DERIVADO",
    )
    ext_valid = rsi_evidence.build_extensions_attachment(acal_calibration=valid_acal)
    assert "acal_calibration" in ext_valid
    digest = rsi_evidence.validate_extensions_attachment(ext_valid, require_acal_calibration=True)
    assert digest == rsi_evidence.compute_extensions_digest(ext_valid)

    # HIPÓTESE também é permitida para in_memory_simulation
    hyp_acal = rsi_evidence.AcalCalibrationMetrics(
        ece_bps=120,
        brier_ppm=45_000,
        ablation_delta_e6=25_000,
        seed_count=20,
        provenance="in_memory_simulation",
        tau_status="HIPÓTESE",
    )
    hyp_acal.validate()

    # CONFIRMADO com in_memory_simulation deve falhar fechado na construção, anexo e validação
    for forbidden_tau in ("CONFIRMADO", "REPORTADO", "NÃO ENCONTRADO"):
        forged_payload = {
            "ablation_delta_e6": 25_000,
            "brier_ppm": 45_000,
            "ece_bps": 120,
            "provenance": "in_memory_simulation",
            "seed_count": 20,
            "tau_status": forbidden_tau,
        }
        with pytest.raises(rsi_evidence.SchemaValidationError) as exc_metrics:
            rsi_evidence.AcalCalibrationMetrics.from_mapping(forged_payload)
        assert exc_metrics.value.reason == "invalid_provenance_tau"

        with pytest.raises(rsi_evidence.SchemaValidationError) as exc_build:
            rsi_evidence.build_extensions_attachment(acal_calibration=forged_payload)
        assert exc_build.value.reason == "invalid_provenance_tau"

        forged_ext = {
            "schema_version": rsi_evidence.EXTENSIONS_SCHEMA_VERSION,
            "acal_calibration": forged_payload,
        }
        with pytest.raises(rsi_evidence.SchemaValidationError) as exc_val:
            rsi_evidence.validate_extensions_attachment(forged_ext, require_acal_calibration=True)
        assert exc_val.value.reason == "invalid_provenance_tau"

    # CONFIRMADO só é aceito quando provenance == "hardware_attested"
    hw_acal = rsi_evidence.AcalCalibrationMetrics(
        ece_bps=120,
        brier_ppm=45_000,
        ablation_delta_e6=25_000,
        seed_count=20,
        provenance="hardware_attested",
        tau_status="CONFIRMADO",
    )
    hw_ext = rsi_evidence.build_extensions_attachment(acal_calibration=hw_acal)
    rsi_evidence.validate_extensions_attachment(hw_ext, require_acal_calibration=True)
