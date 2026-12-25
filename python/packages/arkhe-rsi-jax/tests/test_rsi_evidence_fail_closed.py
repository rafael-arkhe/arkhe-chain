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
