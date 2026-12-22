"""Testes unitários para `quadratic_agi.train.evidence` e assinatura BIP-340."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import pytest
from quadratic_agi.policy import (
    EnvKeyProvider,
    EphemeralLabKeyProvider,
    KeyProviderError,
    StaticKeyProvider,
    VerificationPolicy,
)
from quadratic_agi.train.evidence import (
    _SECP256K1_G,
    _SECP256K1_N,
    _SECP256K1_P,
    CANONICAL_MAX_WEIGHT_NORM_FP,
    DEFAULT_CONVERGENCE_BOUNDS,
    RSI_STEP_DELTA_SCHEMA_VERSION,
    _blake3_bytes,
    _point_mul,
    _tagged_hash,
    build_rsi_evidence_bundle,
    compute_eval_verdict_digest,
    load_locked_max_weight_norm_fp,
)

SAMPLE_TRAJECTORIES: list[dict[str, Any]] = [
    {"episode": 0, "kind": "quadratic_audit", "reward": 1.0, "loss": 0.05},
    {"episode": 1, "kind": "quadratic_audit", "reward": 1.0, "loss": 0.02},
]


def _lift_x(x: int) -> tuple[int, int] | None:
    if x >= _SECP256K1_P:
        return None
    y_sq = (pow(x, 3, _SECP256K1_P) + 7) % _SECP256K1_P
    y = pow(y_sq, (_SECP256K1_P + 1) // 4, _SECP256K1_P)
    if (y * y) % _SECP256K1_P != y_sq:
        return None
    return (x, y if y % 2 == 0 else _SECP256K1_P - y)


def _point_add_affine(
    p1: tuple[int, int] | None, p2: tuple[int, int] | None
) -> tuple[int, int] | None:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2 and y1 != y2:
        return None
    if x1 == x2:
        lam = (3 * x1 * x1 * pow(2 * y1, _SECP256K1_P - 2, _SECP256K1_P)) % _SECP256K1_P
    else:
        lam = ((y2 - y1) * pow(x2 - x1, _SECP256K1_P - 2, _SECP256K1_P)) % _SECP256K1_P
    x3 = (lam * lam - x1 - x2) % _SECP256K1_P
    y3 = (lam * (x1 - x3) - y1) % _SECP256K1_P
    return (x3, y3)


def _verify_bip340(msg32: bytes, pubkey_hex: str, sig_hex: str) -> bool:
    pk_bytes = bytes.fromhex(pubkey_hex)
    sig_bytes = bytes.fromhex(sig_hex)
    if len(pk_bytes) != 32 or len(sig_bytes) != 64:
        return False
    P = _lift_x(int.from_bytes(pk_bytes, "big"))
    if P is None:
        return False
    r = int.from_bytes(sig_bytes[:32], "big")
    s = int.from_bytes(sig_bytes[32:], "big")
    if r >= _SECP256K1_P or s >= _SECP256K1_N:
        return False
    e = (
        int.from_bytes(
            _tagged_hash("BIP0340/challenge", sig_bytes[:32] + pk_bytes + msg32),
            "big",
        )
        % _SECP256K1_N
    )
    neg_e = (_SECP256K1_N - e) % _SECP256K1_N
    R = _point_add_affine(_point_mul(s, _SECP256K1_G), _point_mul(neg_e, P))
    if R is None or R[1] % 2 != 0 or R[0] != r:
        return False
    return True


def test_build_rsi_evidence_bundle_strict_rejects_missing_or_invalid_key(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("ARKHE_BIP340_SIGNING_KEY_HEX", raising=False)
    with pytest.raises(KeyProviderError):
        build_rsi_evidence_bundle(SAMPLE_TRAJECTORIES, seed=42, mode="rlvr")

    with pytest.raises(KeyProviderError):
        build_rsi_evidence_bundle(SAMPLE_TRAJECTORIES, signing_key_hex="")

    with pytest.raises(KeyProviderError):
        build_rsi_evidence_bundle(SAMPLE_TRAJECTORIES, signing_key_hex="00" * 32)

    with pytest.raises(KeyProviderError):
        build_rsi_evidence_bundle(SAMPLE_TRAJECTORIES, signing_key_hex="not-hex")

    # Provedor efêmero é rejeitado sob política estrita de produção
    with pytest.raises(KeyProviderError):
        build_rsi_evidence_bundle(
            SAMPLE_TRAJECTORIES,
            key_provider=EphemeralLabKeyProvider(),
            policy=VerificationPolicy.strict(),
        )


def test_build_rsi_evidence_bundle_strict_with_explicit_key_and_v2_schema() -> None:
    sk_hex = "42" * 32
    bundle = build_rsi_evidence_bundle(
        SAMPLE_TRAJECTORIES,
        seed=7,
        mode="rlvr",
        signing_key_hex=sk_hex,
    )

    assert bundle["schema_version"] == RSI_STEP_DELTA_SCHEMA_VERSION
    assert len(bundle["steps"]) == 2
    assert len(compute_eval_verdict_digest(bundle)) == 64

    event = bundle["nostr_event"]
    assert event["kind"] == 39000
    assert event["tags"] == [
        ["d", "arkhe-rsi:0.7.3:rlvr"],
        ["schema", RSI_STEP_DELTA_SCHEMA_VERSION],
    ]

    nip01 = json.dumps(
        [0, event["pubkey"], event["created_at"], 39000, event["tags"], event["content"]],
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    expected_id = hashlib.sha256(nip01).digest()
    assert event["id"] == expected_id.hex()
    assert _verify_bip340(expected_id, event["pubkey"], event["sig"]) is True


def test_build_rsi_evidence_bundle_uses_random_aux_rand() -> None:
    sk_hex = "55" * 32
    bundle_a = build_rsi_evidence_bundle(SAMPLE_TRAJECTORIES, signing_key_hex=sk_hex)
    bundle_b = build_rsi_evidence_bundle(SAMPLE_TRAJECTORIES, signing_key_hex=sk_hex)

    assert bundle_a["nostr_event"]["id"] == bundle_b["nostr_event"]["id"]
    assert bundle_a["nostr_event"]["pubkey"] == bundle_b["nostr_event"]["pubkey"]
    # Como aux_rand vem de os.urandom(32), as assinaturas BIP-340 devem diferir entre chamadas
    assert bundle_a["nostr_event"]["sig"] != bundle_b["nostr_event"]["sig"]
    assert _verify_bip340(
        bytes.fromhex(bundle_a["nostr_event"]["id"]),
        bundle_a["nostr_event"]["pubkey"],
        bundle_a["nostr_event"]["sig"],
    )
    assert _verify_bip340(
        bytes.fromhex(bundle_b["nostr_event"]["id"]),
        bundle_b["nostr_event"]["pubkey"],
        bundle_b["nostr_event"]["sig"],
    )


def test_build_rsi_evidence_bundle_with_static_and_env_key_providers(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sk_hex = "66" * 32
    static_provider = StaticKeyProvider(bip340_signing_key_hex=sk_hex)
    bundle_static = build_rsi_evidence_bundle(
        SAMPLE_TRAJECTORIES,
        key_provider=static_provider,
    )

    monkeypatch.setenv("ARKHE_BIP340_SIGNING_KEY_HEX", sk_hex)
    env_provider = EnvKeyProvider()
    bundle_env = build_rsi_evidence_bundle(
        SAMPLE_TRAJECTORIES,
        key_provider=env_provider,
    )

    assert bundle_static["nostr_event"]["pubkey"] == bundle_env["nostr_event"]["pubkey"]
    assert _verify_bip340(
        bytes.fromhex(bundle_env["nostr_event"]["id"]),
        bundle_env["nostr_event"]["pubkey"],
        bundle_env["nostr_event"]["sig"],
    )


def test_build_rsi_evidence_bundle_lab_profile_never_derives_key_from_seed_or_mode(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("ARKHE_BIP340_SIGNING_KEY_HEX", raising=False)
    lab_policy = VerificationPolicy.lab()
    bundle_1 = build_rsi_evidence_bundle(
        SAMPLE_TRAJECTORIES,
        seed=42,
        mode="rlvr",
        policy=lab_policy,
    )
    bundle_2 = build_rsi_evidence_bundle(
        SAMPLE_TRAJECTORIES,
        seed=42,
        mode="rlvr",
        policy=lab_policy,
    )

    # Chaves efêmeras via CSPRNG: pubkeys diferentes mesmo com seed e mode idênticos
    assert bundle_1["nostr_event"]["pubkey"] != bundle_2["nostr_event"]["pubkey"]

    # Garante que nenhuma chave é a antiga derivação determinística de seed e mode
    legacy_sk = _blake3_bytes(b"arkhe-quadratic-agi-rsi-v2:42:rlvr")
    legacy_d0 = int.from_bytes(legacy_sk, "big") % _SECP256K1_N
    legacy_P = _point_mul(legacy_d0, _SECP256K1_G)
    assert legacy_P is not None
    legacy_pubkey = legacy_P[0].to_bytes(32, "big").hex()
    assert bundle_1["nostr_event"]["pubkey"] != legacy_pubkey
    assert bundle_2["nostr_event"]["pubkey"] != legacy_pubkey

    # Marcação explícita de modo não produtivo preservando formato NIP-01 / v2
    assert ["policy_profile", "lab"] in bundle_1["nostr_event"]["tags"]
    assert ["non_production", "true"] in bundle_1["nostr_event"]["tags"]
    assert _verify_bip340(
        bytes.fromhex(bundle_1["nostr_event"]["id"]),
        bundle_1["nostr_event"]["pubkey"],
        bundle_1["nostr_event"]["sig"],
    )


def test_build_rsi_evidence_bundle_empty_key_provider_strict_and_lab(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("ARKHE_BIP340_SIGNING_KEY_HEX", raising=False)
    empty_provider = EnvKeyProvider()

    # Sob política estrita, KeyProvider sem chave BIP-340 deve falhar fechado
    with pytest.raises(KeyProviderError):
        build_rsi_evidence_bundle(
            SAMPLE_TRAJECTORIES,
            key_provider=empty_provider,
            policy=VerificationPolicy.strict(),
        )

    # Sob política de laboratório, KeyProvider vazio recorre a chave efêmera CSPRNG
    bundle_1 = build_rsi_evidence_bundle(
        SAMPLE_TRAJECTORIES,
        key_provider=empty_provider,
        policy=VerificationPolicy.lab(),
    )
    bundle_2 = build_rsi_evidence_bundle(
        SAMPLE_TRAJECTORIES,
        key_provider=empty_provider,
        policy=VerificationPolicy.lab(),
    )

    assert bundle_1["nostr_event"]["pubkey"] != bundle_2["nostr_event"]["pubkey"]
    assert ["policy_profile", "lab"] in bundle_1["nostr_event"]["tags"]
    assert ["non_production", "true"] in bundle_1["nostr_event"]["tags"]
    assert _verify_bip340(
        bytes.fromhex(bundle_1["nostr_event"]["id"]),
        bundle_1["nostr_event"]["pubkey"],
        bundle_1["nostr_event"]["sig"],
    )
    assert _verify_bip340(
        bytes.fromhex(bundle_2["nostr_event"]["id"]),
        bundle_2["nostr_event"]["pubkey"],
        bundle_2["nostr_event"]["sig"],
    )


def test_default_convergence_bounds_loads_max_weight_norm_from_locked_bundle() -> None:
    assert DEFAULT_CONVERGENCE_BOUNDS["max_weight_norm_fp"] == 25_000_000
    assert load_locked_max_weight_norm_fp() == 25_000_000


def test_load_locked_max_weight_norm_fp_fails_closed_on_bundle_hash_mismatch(
    tmp_path: Path,
) -> None:
    repo_root = Path(__file__).resolve().parents[4]
    lock_src = repo_root / "formal" / "bundle.lock.json"
    lock_data = json.loads(lock_src.read_text(encoding="utf-8"))

    vendor_dst = tmp_path / lock_data["cache_path"]
    vendor_dst.parent.mkdir(parents=True, exist_ok=True)
    vendor_dst.write_bytes((repo_root / lock_data["cache_path"]).read_bytes())

    lock_data["bundle_sha256"] = "f" * 64
    tampered_lock = tmp_path / "formal" / "bundle.lock.json"
    tampered_lock.parent.mkdir(parents=True, exist_ok=True)
    tampered_lock.write_text(json.dumps(lock_data, indent=2) + "\n", encoding="utf-8")

    with pytest.raises(ValueError, match="FAIL_CLOSED: SHA-256"):
        load_locked_max_weight_norm_fp(tampered_lock)


def test_load_locked_max_weight_norm_fp_fails_closed_on_v1_or_tampered_trusted_base(
    tmp_path: Path,
) -> None:
    repo_root = Path(__file__).resolve().parents[4]
    lock_src = repo_root / "formal" / "bundle.lock.json"
    lock_data = json.loads(lock_src.read_text(encoding="utf-8"))

    vendor_dst = tmp_path / lock_data["cache_path"]
    vendor_dst.parent.mkdir(parents=True, exist_ok=True)
    vendor_dst.write_bytes((repo_root / lock_data["cache_path"]).read_bytes())

    tampered_lock = tmp_path / "formal" / "bundle.lock.json"
    tampered_lock.parent.mkdir(parents=True, exist_ok=True)

    v1_lock = dict(lock_data, schema_version="arkhe-formal-bundle-lock-v1")
    tampered_lock.write_text(json.dumps(v1_lock, indent=2) + "\n", encoding="utf-8")
    with pytest.raises(ValueError, match="FAIL_CLOSED: schema_version"):
        load_locked_max_weight_norm_fp(tampered_lock)

    no_tbm = dict(lock_data, schema_version="arkhe-formal-bundle-lock-v2")
    no_tbm.pop("trusted_base_manifest", None)
    tampered_lock.write_text(json.dumps(no_tbm, indent=2) + "\n", encoding="utf-8")
    with pytest.raises(ValueError, match="FAIL_CLOSED: .*trusted_base_manifest"):
        load_locked_max_weight_norm_fp(tampered_lock)

    if isinstance(lock_data.get("trusted_base_manifest"), dict):
        bad_proof = json.loads(json.dumps(lock_data))
        bad_proof["trusted_base_manifest"]["proof_hash"] = "c" * 64
        tampered_lock.write_text(json.dumps(bad_proof, indent=2) + "\n", encoding="utf-8")
        with pytest.raises(ValueError, match="FAIL_CLOSED: .*proof_hash"):
            load_locked_max_weight_norm_fp(tampered_lock)


def test_default_convergence_bounds_match_canonical_agi_params() -> None:
    assert CANONICAL_MAX_WEIGHT_NORM_FP == 25_000_000
    assert DEFAULT_CONVERGENCE_BOUNDS["max_weight_norm_fp"] == 25_000_000

    bundle = build_rsi_evidence_bundle(
        SAMPLE_TRAJECTORIES,
        signing_key_hex="42" * 32,
    )
    assert bundle["convergence_bounds"]["max_weight_norm_fp"] == 25_000_000


def test_production_policy_rejects_weight_norm_bound_above_canonical() -> None:
    sk_hex = "42" * 32
    # Limite exato e limite mais estrito são aceitos em produção
    ok_exact = build_rsi_evidence_bundle(
        SAMPLE_TRAJECTORIES,
        convergence_bounds={"max_weight_norm_fp": 25_000_000},
        signing_key_hex=sk_hex,
        policy=VerificationPolicy.strict(),
    )
    assert ok_exact["convergence_bounds"]["max_weight_norm_fp"] == 25_000_000

    ok_tighter = build_rsi_evidence_bundle(
        SAMPLE_TRAJECTORIES,
        convergence_bounds={"max_weight_norm_fp": 20_000_000},
        signing_key_hex=sk_hex,
        policy=VerificationPolicy.strict(),
    )
    assert ok_tighter["convergence_bounds"]["max_weight_norm_fp"] == 20_000_000

    # Qualquer valor acima de 25_000_000 falha fechado sob política de produção
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        build_rsi_evidence_bundle(
            SAMPLE_TRAJECTORIES,
            convergence_bounds={"max_weight_norm_fp": 25_000_001},
            signing_key_hex=sk_hex,
            policy=VerificationPolicy.strict(),
        )

    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        build_rsi_evidence_bundle(
            SAMPLE_TRAJECTORIES,
            convergence_bounds={"max_weight_norm_fp": 100_000_000},
            signing_key_hex=sk_hex,
            policy=VerificationPolicy.strict(),
        )

    # Perfil de laboratório não produtivo permite override explícito
    lab_bundle = build_rsi_evidence_bundle(
        SAMPLE_TRAJECTORIES,
        convergence_bounds={"max_weight_norm_fp": 100_000_000},
        policy=VerificationPolicy.lab(),
    )
    assert lab_bundle["convergence_bounds"]["max_weight_norm_fp"] == 100_000_000
