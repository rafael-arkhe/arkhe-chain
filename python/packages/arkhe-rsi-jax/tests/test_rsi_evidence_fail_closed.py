"""Fail-closed verification tests for rsi_evidence trusted_pubkeys enforcement."""

from __future__ import annotations

import copy
import json
import os
from pathlib import Path

import pytest
from arkhe_rsi_jax import rsi_evidence


def _find_fixture_path() -> Path:
    rel = Path("p2p") / "tests" / "fixtures" / "rsi_step_delta_v3_3_sharp.json"
    for parent in Path(__file__).resolve().parents:
        candidate = parent / rel
        if candidate.is_file():
            return candidate
    return Path(__file__).resolve().parents[1] / rel


FIXTURE_PATH = _find_fixture_path()
TRUSTED_PUBKEY_HEX = "4f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa"
EPHEMERAL_PRIVKEY = os.urandom(32)


def _sample_bundle() -> dict:
    if FIXTURE_PATH.is_file():
        return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
    # Self-contained fallback bundle signed with a known key
    priv = bytes.fromhex("11" * 32)
    step = {
        "effective_rank_e6": 1_000_000,
        "entropy_e6": 100_000,
        "grad_norm_e6": 10_000,
        "loss_delta_e6": 0,
        "loss_e6": 500_000,
        "param_delta_hash": "a" * 64,
        "purity_e6": 990_000,
        "visibility_e6": 750_000,
        "weight_norm_e6": 1_000_000,
    }
    return rsi_evidence.build_evidence_bundle(
        dim=16,
        mode="sharp",
        n_samples=8,
        optimizer="adam",
        script_version="RSI-v3.3",
        seed=42,
        step_metrics=[step],
        nostr_privkey_bytes=priv,
    )


def test_validate_evidence_bundle_requires_trusted_pubkeys_by_default() -> None:
    bundle = _sample_bundle()
    with pytest.raises(rsi_evidence.SchemaValidationError) as exc_info:
        rsi_evidence.validate_evidence_bundle(bundle)
    assert exc_info.value.reason == "missing_trusted_pubkeys"


def test_validate_evidence_bundle_rust_requires_trusted_pubkeys_by_default() -> None:
    bundle = _sample_bundle()
    with pytest.raises(rsi_evidence.SchemaValidationError) as exc_info:
        rsi_evidence.validate_evidence_bundle_rust(bundle)
    assert exc_info.value.reason == "missing_trusted_pubkeys"


def test_validate_evidence_bundle_rejects_empty_and_ephemeral_pubkeys() -> None:
    bundle = _sample_bundle()
    signer_pubkey = bundle["nostr_event"]["pubkey"]

    with pytest.raises(rsi_evidence.SchemaValidationError):
        rsi_evidence.validate_evidence_bundle(bundle, trusted_pubkeys=[])

    # Ephemeral / untrusted pubkey allowlist must reject the bundle
    wrong_pubkey = "0" * 64 if signer_pubkey != "0" * 64 else "1" * 64
    with pytest.raises(rsi_evidence.SchemaValidationError):
        rsi_evidence.validate_evidence_bundle(
            bundle, trusted_pubkeys=[wrong_pubkey], verify_with_rust=False
        )

    # Pinned pubkey succeeds
    verified = rsi_evidence.validate_evidence_bundle(
        bundle, trusted_pubkeys=[signer_pubkey], verify_with_rust=False
    )
    assert verified == bundle["final_accumulator_hash"]


def test_validate_evidence_bundle_allows_explicit_lab_opt_in() -> None:
    bundle = copy.deepcopy(_sample_bundle())
    verified = rsi_evidence.validate_evidence_bundle(
        bundle, allow_untrusted_pubkeys=True, verify_with_rust=False
    )
    assert verified == bundle["final_accumulator_hash"]


def test_loaders_and_nostr_content_reject_duplicate_keys_and_nan(tmp_path: Path) -> None:
    """Loaders de arquivo e parse_nostr_content devem rejeitar chaves duplicadas, colisões NFC e NaN/Inf."""
    bad_vectors = (
        '{"a":1,"a":2}',
        '{"caf\\u00e9":1,"cafe\\u0301":2}',
        '{"a":NaN}',
        '{"a":Infinity}',
        '{"a":-Infinity}',
    )

    for idx, raw_json in enumerate(bad_vectors):
        with pytest.raises(rsi_evidence.SchemaValidationError):
            rsi_evidence.parse_nostr_content({"content": raw_json})

        bad_file = tmp_path / f"bad_{idx}.json"
        bad_file.write_text(raw_json, encoding="utf-8")

        with pytest.raises(rsi_evidence.SchemaValidationError):
            rsi_evidence.load_and_validate_evidence_file(bad_file, allow_untrusted_pubkeys=True)

        with pytest.raises(rsi_evidence.SchemaValidationError):
            rsi_evidence.load_and_validate_provenance_file(bad_file)

        with pytest.raises(rsi_evidence.SchemaValidationError):
            rsi_evidence.load_and_validate_extensions_file(bad_file)

        with pytest.raises(rsi_evidence.SchemaValidationError):
            rsi_evidence.load_and_verify_envelope_file(
                bad_file,
                trusted_ed25519_pubkeys=["0" * 64],
            )


def test_convergence_bounds_numerical_envelope_policy_digest_parity_and_closed_schema() -> None:
    """Garante paridade de NumericalEnvelope em ConvergenceBounds, policy_digest e esquema fechado."""
    base_mapping = rsi_evidence.ConvergenceBounds.default().to_dict()
    assert "numerical_envelope" not in base_mapping

    default_from_map = rsi_evidence.ConvergenceBounds.from_mapping(base_mapping)
    assert default_from_map.numerical_envelope == rsi_evidence.NumericalEnvelope.default()
    assert default_from_map.to_dict() == base_mapping

    # Envelope padrão explícito continua omitido em to_dict() para paridade com CanonicalConvergenceBounds
    explicit_default_map = dict(
        base_mapping,
        numerical_envelope=rsi_evidence.NumericalEnvelope.default().to_dict(),
    )
    explicit_default = rsi_evidence.ConvergenceBounds.from_mapping(explicit_default_map)
    assert explicit_default == default_from_map
    assert "numerical_envelope" not in explicit_default.to_dict()
    assert rsi_evidence.compute_policy_digest(
        explicit_default
    ) == rsi_evidence.compute_policy_digest(default_from_map)

    # Envelope não-padrão (mais restritivo) entra em to_dict() e altera compute_policy_digest
    strict_env = rsi_evidence.NumericalEnvelope(
        min_precision_bits=32,
        max_precision_bits=64,
        max_condition_number_fp=500_000 * rsi_evidence.METRIC_SCALE,
        max_iterations=500_000,
    )
    strict_map = dict(base_mapping, numerical_envelope=strict_env.to_dict())
    strict_bounds = rsi_evidence.ConvergenceBounds.from_mapping(strict_map)
    assert strict_bounds.numerical_envelope == strict_env
    strict_dict = strict_bounds.to_dict()
    assert strict_dict["numerical_envelope"] == strict_env.to_dict()
    assert tuple(strict_dict.keys()) == (
        "max_entropy_fp",
        "max_loss_delta_fp",
        "max_weight_norm_fp",
        "min_entropy_fp",
        "numerical_envelope",
    )
    assert rsi_evidence.compute_policy_digest(strict_bounds) != rsi_evidence.compute_policy_digest(
        default_from_map
    )

    # Envelope mais restritivo passa dentro do teto padrão; afrouxar qualquer eixo falha fail-closed
    strict_bounds.check_within_policy(default_from_map)

    looser_envelopes = (
        rsi_evidence.NumericalEnvelope(
            min_precision_bits=16,
            max_precision_bits=64,
            max_condition_number_fp=500_000 * rsi_evidence.METRIC_SCALE,
            max_iterations=500_000,
        ),
        rsi_evidence.NumericalEnvelope(
            min_precision_bits=32,
            max_precision_bits=128,
            max_condition_number_fp=500_000 * rsi_evidence.METRIC_SCALE,
            max_iterations=500_000,
        ),
        rsi_evidence.NumericalEnvelope(
            min_precision_bits=32,
            max_precision_bits=64,
            max_condition_number_fp=900_000 * rsi_evidence.METRIC_SCALE,
            max_iterations=500_000,
        ),
        rsi_evidence.NumericalEnvelope(
            min_precision_bits=32,
            max_precision_bits=64,
            max_condition_number_fp=500_000 * rsi_evidence.METRIC_SCALE,
            max_iterations=900_000,
        ),
    )
    for looser_env in looser_envelopes:
        looser_bounds = rsi_evidence.ConvergenceBounds(numerical_envelope=looser_env)
        with pytest.raises(rsi_evidence.SchemaValidationError):
            looser_bounds.check_within_policy(strict_bounds)

    # Esquema fechado rejeita chaves desconhecidas dentro de numerical_envelope
    bad_env_map = dict(
        base_mapping,
        numerical_envelope=dict(strict_env.to_dict(), unknown_knob=1),
    )
    with pytest.raises(rsi_evidence.SchemaValidationError):
        rsi_evidence.ConvergenceBounds.from_mapping(bad_env_map)
