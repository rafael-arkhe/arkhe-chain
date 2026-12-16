"""Testes da suite Dream-RSI, handoff ``WorkerExecutionRecord`` e limpeza de ``rsi_evidence``."""

from __future__ import annotations

import copy
import json
import re
import subprocess
import sys
from pathlib import Path

import blake3
import jax.numpy as jnp
import pytest

pytestmark = pytest.mark.fast

RSI_DIR = Path(__file__).resolve().parents[1]
if str(RSI_DIR) not in sys.path:
    sys.path.insert(0, str(RSI_DIR))

import arkhe_chain_handoff  # noqa: E402
import dream_rsi_eval  # noqa: E402
import rsi_evidence  # noqa: E402

HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
TEST_PRIVKEY_HEX = "33" * 32
TEST_PUBKEY_HEX = rsi_evidence.bip340_pubkey_from_seckey(TEST_PRIVKEY_HEX)


def test_rust_error_helper_is_wired_in_rsi_evidence():
    """Garante que ``_schema_error_from_rust`` está ativo para erros do verificador Rust."""
    assert callable(rsi_evidence._schema_error_from_rust)
    step_err = rsi_evidence._schema_error_from_rust(
        ValueError("[StepMetrics] step=3: loss_delta_mismatch")
    )
    assert isinstance(step_err, rsi_evidence.SchemaValidationError)
    assert step_err.step_index == 3
    assert step_err.reason == "loss_delta_mismatch"


def test_dream_rsi_evaluation_metrics_and_signed_bundle():
    """Valida métricas baseline/adapted/consolidated e assinatura v2 do Dream-RSI."""
    res = dream_rsi_eval.run_dream_rsi_evaluation(
        seed=42,
        dim=16,
        out_dim=4,
        base_steps=30,
        adapt_steps=20,
        dream_steps=8,
        nostr_private_key_hex=TEST_PRIVKEY_HEX,
        created_at=1770000200,
    )
    metrics = res["report"]["metrics"]
    baseline = metrics["baseline"]
    adapted = metrics["adapted"]
    consolidated = metrics["consolidated"]

    # Adaptação reduz perda em T_shift
    assert adapted["shift_loss"] < baseline["shift_loss"]
    assert adapted["adaptation_gain"] > 0.0

    # Consolidação Dream-RSI recupera retenção em T_base e melhora T_heldout
    assert consolidated["base_loss"] < adapted["base_loss"]
    assert consolidated["retention_recovery"] > 0.0
    assert consolidated["heldout_loss"] < baseline["heldout_loss"]
    assert consolidated["heldout_gain"] > 0.0

    # Bundle assinado arkhe.rsi.step_delta.v2 válido sob chave pública confiável
    bundle = res["evidence_bundle"]
    verified_hash = rsi_evidence.validate_evidence_bundle(
        bundle,
        trusted_pubkeys={TEST_PUBKEY_HEX},
    )
    assert verified_hash == bundle["final_accumulator_hash"]
    assert bundle["schema_version"] == rsi_evidence.SCHEMA_VERSION
    assert bundle["script_version"] == dream_rsi_eval.SCRIPT_VERSION
    assert len(bundle["steps"]) == 8

    # WorkerExecutionRecord válido e consistente com arkhe-learning/src/lib.rs
    record = res["worker_record"]
    arkhe_chain_handoff.validate_worker_execution_record(record)
    refs = res["report"]["handoff_refs"]

    assert record["module_id"] == "arkhe-learning"
    assert record["input_digest"] == refs["baseline_ref"]
    assert record["evidence_refs"] == [refs["evaluation_ref"], refs["rollback_ref"]]
    assert record["execution_id"] == f"learn:{record['output_digest']}"
    assert HEX64_RE.match(record["input_digest"])
    assert HEX64_RE.match(record["output_digest"])
    assert all(HEX64_RE.match(ref) for ref in record["evidence_refs"])

    # Verifica fórmula exata de arkhe_learning::propose (AKG:LEARNING:PROPOSAL:v0\0)
    expected_out = blake3.blake3(
        b"AKG:LEARNING:PROPOSAL:v0\0"
        + bytes.fromhex(refs["baseline_ref"])
        + bytes.fromhex(refs["candidate_ref"])
        + bytes.fromhex(refs["evaluation_ref"])
        + bytes.fromhex(refs["rollback_ref"])
    ).hexdigest()
    assert record["output_digest"] == expected_out


def test_dream_rsi_deterministic_replay():
    """Duas execuções com mesma seed, created_at e chave produzem digests e execution_id idênticos."""
    fixed_ts = 1770000300
    kwargs = dict(
        seed=1337,
        dim=12,
        out_dim=3,
        base_steps=12,
        adapt_steps=8,
        dream_steps=4,
        nostr_private_key_hex=TEST_PRIVKEY_HEX,
        created_at=fixed_ts,
    )
    r1 = dream_rsi_eval.run_dream_rsi_evaluation(**kwargs)
    r2 = dream_rsi_eval.run_dream_rsi_evaluation(**kwargs)

    assert r1["report"]["metrics"] == r2["report"]["metrics"]
    assert r1["report"]["handoff_refs"] == r2["report"]["handoff_refs"]
    assert (
        r1["report"]["handoff_refs"]["evaluation_ref"]
        == r2["report"]["handoff_refs"]["evaluation_ref"]
    )
    assert r1["report"]["worker_execution_id"] == r2["report"]["worker_execution_id"]
    assert r1["worker_record"] == r2["worker_record"]

    # ts_iso é derivado de created_at em UTC (1770000300 -> 2026-02-02T02:45:00Z)
    c1 = rsi_evidence.parse_nostr_content(r1["evidence_bundle"]["nostr_event"])
    c2 = rsi_evidence.parse_nostr_content(r2["evidence_bundle"]["nostr_event"])
    assert c1["timestamp"] == c2["timestamp"] == "2026-02-02T02:45:00Z"

    # Assinatura BIP-340 continua usando aux_rand aleatório por padrão
    assert (
        r1["evidence_bundle"]["nostr_event"]["sig"] != r2["evidence_bundle"]["nostr_event"]["sig"]
    )


def test_compute_evidence_bundle_digest_ignores_sig_and_clock_but_rejects_invalid_sig():
    """compute_evidence_bundle_digest ignora variações de sig/relógio e rejeita assinatura inválida."""
    res = dream_rsi_eval.run_dream_rsi_evaluation(
        seed=99,
        dim=10,
        out_dim=3,
        base_steps=8,
        adapt_steps=6,
        dream_steps=3,
        nostr_private_key_hex=TEST_PRIVKEY_HEX,
        created_at=1770000400,
    )
    bundle = res["evidence_bundle"]
    with pytest.raises(rsi_evidence.SchemaValidationError) as exc_missing:
        arkhe_chain_handoff.compute_evidence_bundle_digest(bundle)
    assert exc_missing.value.reason == "missing_trusted_pubkeys"

    digest_orig = arkhe_chain_handoff.compute_evidence_bundle_digest(
        bundle,
        trusted_pubkeys=[TEST_PUBKEY_HEX],
    )

    # Reassinar o mesmo evento com aux_rand diferente gera sig distinta, mas mesmo digest
    resigned_same_ts = copy.deepcopy(bundle)
    orig_ev = resigned_same_ts["nostr_event"]
    orig_content = rsi_evidence.parse_nostr_content(orig_ev)
    resigned_same_ts["nostr_event"] = rsi_evidence.sign_nostr_event(
        orig_content,
        TEST_PRIVKEY_HEX,
        created_at=orig_ev["created_at"],
        kind=orig_ev["kind"],
        tags=orig_ev["tags"],
        aux_rand=b"\x07" * 32,
    )
    assert resigned_same_ts["nostr_event"]["sig"] != bundle["nostr_event"]["sig"]
    assert (
        arkhe_chain_handoff.compute_evidence_bundle_digest(
            resigned_same_ts,
            trusted_pubkeys=[TEST_PUBKEY_HEX],
        )
        == digest_orig
    )

    # Alterar assinatura para valor inválido deve falhar fechado (SchemaValidationError)
    tampered_sig = copy.deepcopy(bundle)
    sig_hex = tampered_sig["nostr_event"]["sig"]
    flipped_last = "0" if sig_hex[-1] != "0" else "1"
    tampered_sig["nostr_event"]["sig"] = sig_hex[:-1] + flipped_last
    with pytest.raises(rsi_evidence.SchemaValidationError):
        arkhe_chain_handoff.compute_evidence_bundle_digest(
            tampered_sig,
            trusted_pubkeys=[TEST_PUBKEY_HEX],
        )


def test_dream_rsi_eval_stress_lr_bounds_weight_norm_and_finiteness_aborts():
    """Sob lr=5.0, dream_rsi_eval mantém weight_norm <= 25.0 ou falha fechado; NaN aborta."""
    try:
        res = dream_rsi_eval.run_dream_rsi_evaluation(
            seed=42,
            dim=12,
            out_dim=3,
            base_steps=10,
            adapt_steps=8,
            dream_steps=4,
            lr=5.0,
            dream_lr=5.0,
            nostr_private_key_hex=TEST_PRIVKEY_HEX,
            created_at=1770000500,
        )
    except (ValueError, rsi_evidence.SchemaValidationError):
        # Fail-closed explícito também é aceito sob estresse extremo
        pass
    else:
        for step_rec in res["evidence_bundle"]["steps"]:
            weight_norm = step_rec["payload"]["weight_norm_e6"] / float(rsi_evidence.METRIC_SCALE)
            assert weight_norm <= 25.0 + 1e-4

    # Checagem direta de aborto fail-closed em NaN/Inf

    with pytest.raises(ValueError, match="não finita"):
        dream_rsi_eval._assert_finite_step(
            "baseline", 1, jnp.asarray(float("nan")), (jnp.zeros((2,)),)
        )
    with pytest.raises(ValueError, match="Gradientes não finitos"):
        dream_rsi_eval._assert_finite_step(
            "baseline", 1, jnp.asarray(0.5), (jnp.asarray([float("inf")]),)
        )
    with pytest.raises(ValueError, match="Parâmetros não finitos"):
        dream_rsi_eval._assert_finite_params("baseline", 1, (jnp.asarray([float("nan")]),))


def test_worker_execution_record_validation_rejects_malformed_digests():
    """Validador rejeita digests fora do padrão ^[0-9a-f]{64}$ ou campos ausentes."""
    valid = arkhe_chain_handoff.build_worker_execution_record(
        baseline_ref="a" * 64,
        candidate_ref="b" * 64,
        evaluation_ref="c" * 64,
        rollback_ref="d" * 64,
    )
    arkhe_chain_handoff.validate_worker_execution_record(valid)

    bad_upper = copy.deepcopy(valid)
    bad_upper["input_digest"] = "A" * 64
    with pytest.raises(arkhe_chain_handoff.HandoffValidationError):
        arkhe_chain_handoff.validate_worker_execution_record(bad_upper)

    bad_refs = copy.deepcopy(valid)
    bad_refs["evidence_refs"] = ["c" * 64]
    with pytest.raises(arkhe_chain_handoff.HandoffValidationError):
        arkhe_chain_handoff.validate_worker_execution_record(bad_refs)

    missing_exec = copy.deepcopy(valid)
    del missing_exec["execution_id"]
    with pytest.raises(arkhe_chain_handoff.HandoffValidationError):
        arkhe_chain_handoff.validate_worker_execution_record(missing_exec)


def test_dream_rsi_cli_end_to_end_and_validate(tmp_path):
    """CLI de dream_rsi_eval.py gera bundle v2 e handoff JSON válidos em CPU."""
    ev_path = tmp_path / "dream_evidence.json"
    handoff_path = tmp_path / "dream_handoff.json"
    report_path = tmp_path / "dream_report.json"

    cmd = [
        sys.executable,
        str(RSI_DIR / "dream_rsi_eval.py"),
        "--seed",
        "42",
        "--dim",
        "12",
        "--out-dim",
        "3",
        "--base-steps",
        "10",
        "--adapt-steps",
        "8",
        "--dream-steps",
        "4",
        "--evidence-out",
        str(ev_path),
        "--handoff-out",
        str(handoff_path),
        "--report-out",
        str(report_path),
    ]
    res = subprocess.run(cmd, capture_output=True, text=True, check=True)
    assert "Consolidated" in res.stdout
    assert ev_path.exists()
    assert handoff_path.exists()
    assert report_path.exists()

    # Validação via CLI oficial python -m rsi_evidence validate
    ev_pubkey = json.loads(ev_path.read_text(encoding="utf-8"))["nostr_event"]["pubkey"]
    val_res = subprocess.run(
        [
            sys.executable,
            "-m",
            "rsi_evidence",
            "validate",
            str(ev_path),
            "--trusted-pubkey",
            ev_pubkey,
        ],
        cwd=str(RSI_DIR),
        capture_output=True,
        text=True,
        check=True,
    )
    assert "OK:" in val_res.stdout

    record = arkhe_chain_handoff.load_and_validate_worker_execution_record(handoff_path)
    report = json.loads(report_path.read_text(encoding="utf-8"))
    assert record["execution_id"] == report["worker_execution_id"]
    assert record["evidence_refs"] == [
        report["handoff_refs"]["evaluation_ref"],
        report["handoff_refs"]["rollback_ref"],
    ]


def test_dream_rsi_cli_deterministic_replay_with_privkey_and_created_at(tmp_path):
    """CLI aceita --nostr-privkey e --created-at e gera evaluation_ref/execution_id idênticos."""
    outputs = []
    for idx in (1, 2):
        ev_path = tmp_path / f"ev_{idx}.json"
        ho_path = tmp_path / f"ho_{idx}.json"
        rp_path = tmp_path / f"rp_{idx}.json"
        cmd = [
            sys.executable,
            str(RSI_DIR / "dream_rsi_eval.py"),
            "--seed",
            "77",
            "--dim",
            "10",
            "--out-dim",
            "3",
            "--base-steps",
            "8",
            "--adapt-steps",
            "6",
            "--dream-steps",
            "3",
            "--nostr-privkey",
            TEST_PRIVKEY_HEX,
            "--created-at",
            "1770000600",
            "--evidence-out",
            str(ev_path),
            "--handoff-out",
            str(ho_path),
            "--report-out",
            str(rp_path),
        ]
        subprocess.run(cmd, capture_output=True, text=True, check=True)
        outputs.append(
            (
                json.loads(ev_path.read_text(encoding="utf-8")),
                json.loads(ho_path.read_text(encoding="utf-8")),
                json.loads(rp_path.read_text(encoding="utf-8")),
            )
        )

    (ev1, ho1, rp1), (ev2, ho2, rp2) = outputs
    assert rp1["handoff_refs"]["evaluation_ref"] == rp2["handoff_refs"]["evaluation_ref"]
    assert rp1["worker_execution_id"] == rp2["worker_execution_id"]
    assert ho1 == ho2
    assert ev1["nostr_event"]["sig"] != ev2["nostr_event"]["sig"]
