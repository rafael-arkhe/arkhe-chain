"""Suíte negativa e consumidora fail-closed para Soberania Federada (P-01..P-03, P-05)."""

from __future__ import annotations

import ast
import copy
import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
SCRIPTS_DIR = ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import verify_federated_sovereignty_contract as vfsc  # noqa: E402

TEST_NOW_UNIX = 1_760_000_000
TEST_P02_KEY = b"arkhe-test-p02-endpoint-signing-key-v1"
TEST_P03_KEY = b"arkhe-test-p03-eas-attester-signing-key-v1"
TEST_DID = "did:arkhe:sovereign-alice-01"


def _build_valid_p01() -> dict[str, Any]:
    payload: dict[str, Any] = {
        "schema_version": vfsc.SCHEMA_VERSION_P01,
        "did": TEST_DID,
        "erc4337_account": {
            "entryPoint": "0x5FF137D4b0FDCD49DcA30c7CF57E578a026d2789",
            "accountAddress": "0x1111111111111111111111111111111111111111",
            "chainId": 421614,
        },
        "social_recovery": {
            "threshold": 2,
            "guardians": [
                "did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH",
                "did:web:guardian.arkhe.example",
                "0x2222222222222222222222222222222222222222",
            ],
            "timelock_seconds": 86400,
        },
        "session_keys": [
            {
                "key_id": "sess-mobile-01",
                "public_key_hex": "0x" + "ab" * 32,
                "scope": ["vote", "pds:write"],
                "not_before": TEST_NOW_UNIX - 3600,
                "expires_at": TEST_NOW_UNIX + 3600,
                "revocable": True,
                "revoked": False,
            }
        ],
    }
    payload["binding_digest"] = vfsc.compute_p01_binding_digest(payload)
    return payload


def _build_valid_p02(signing_key: bytes = TEST_P02_KEY) -> dict[str, Any]:
    root_bytes = b'{"type":"pds-root","records":["rec-1","rec-2"]}'
    leaf_bytes = b'{"type":"pds-post","id":"rec-1","text":"soberania"}'
    root_block = {
        "cid": "bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi",
        "sha256": hashlib.sha256(root_bytes).hexdigest(),
        "payload_hex": root_bytes.hex(),
        "record_count": 2,
    }
    leaf_block = {
        "cid": "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku",
        "sha256": hashlib.sha256(leaf_bytes).hexdigest(),
        "payload_hex": leaf_bytes.hex(),
        "record_count": 1,
    }
    transition: dict[str, Any] = {
        "did": TEST_DID,
        "previous_endpoint": "https://pds-old.arkhe.example",
        "new_endpoint": "https://pds-new.arkhe.example",
        "previous_sequence": 4,
        "sequence": 5,
        "signed_at": TEST_NOW_UNIX - 60,
        "signature_algorithm": vfsc.SUPPORTED_SIGNATURE_ALGORITHM,
        "signer_key_id": "did:arkhe:sovereign-alice-01#key-1",
    }
    transition["signature_hex"] = vfsc.compute_p02_endpoint_signature(transition, signing_key)
    payload: dict[str, Any] = {
        "schema_version": vfsc.SCHEMA_VERSION_P02,
        "did": TEST_DID,
        "root_cid": root_block["cid"],
        "source_record_count": 3,
        "exported_record_count": 3,
        "blocks": [root_block, leaf_block],
        "endpoint_transition": transition,
    }
    payload["car_manifest_digest"] = vfsc.compute_p02_car_manifest_digest(payload)
    return payload


def _build_valid_p03(attester_key: bytes = TEST_P03_KEY) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "schema_version": vfsc.SCHEMA_VERSION_P03,
        "schema_uid": "0x" + "11" * 32,
        "attester": "0x3333333333333333333333333333333333333333",
        "recipient_did": TEST_DID,
        "issued_at": TEST_NOW_UNIX - 1200,
        "expiration_time": TEST_NOW_UNIX + 86400,
        "revocation_time": 0,
        "revocable": True,
        "ref_uid": "0x" + "00" * 32,
        "data": {
            "reputation_tier": "steward",
            "score_bps": 9200,
            "domain": "plural-public",
        },
        "signature_algorithm": vfsc.SUPPORTED_SIGNATURE_ALGORITHM,
    }
    payload["uid"] = vfsc.compute_p03_eas_uid(payload)
    payload["canonical_digest"] = vfsc.compute_p03_canonical_digest(payload)
    payload["signature_hex"] = vfsc.compute_p03_eas_signature(payload, attester_key)
    return payload


def _build_valid_p05_context(context_id: str = "ctx-plural-2026-q4") -> dict[str, Any]:
    manifest: dict[str, Any] = {
        "schema_version": vfsc.SCHEMA_VERSION_P05_CONTEXT,
        "context_id": context_id,
        "community_id": "comm-arkhe-federated",
        "governance_epoch": 7,
        "rules_digest": "c" * 64,
    }
    manifest["manifest_digest"] = vfsc.compute_p05_context_manifest_digest(manifest)
    return manifest


def _build_valid_p05_action(
    context_manifest: dict[str, Any],
    *,
    action_type: str = "vote",
) -> dict[str, Any]:
    envelope: dict[str, Any] = {
        "schema_version": vfsc.SCHEMA_VERSION_P05_ACTION,
        "action_id": "act-0001",
        "action_type": action_type,
        "actor_did": TEST_DID,
        "plural_public_context_digest": context_manifest["manifest_digest"],
        "payload": {"proposal_id": "prop-42", "weight": 3},
        "submitted_at": TEST_NOW_UNIX - 30,
    }
    envelope["envelope_digest"] = vfsc.compute_p05_action_envelope_digest(envelope)
    return envelope


class FederatedSovereigntyContractTests(unittest.TestCase):
    """Testes positivos e negativos fail-closed para P-01, P-02, P-03, P-05 e AACA/F0.1."""

    # --- P-01: Identidade soberana ---
    def test_p01_accepts_valid_sovereign_identity_binding(self) -> None:
        doc = _build_valid_p01()
        result = vfsc.verify_sovereign_identity_binding(json.dumps(doc), now_unix=TEST_NOW_UNIX)
        self.assertTrue(result.ok, msg=result.errors)
        self.assertEqual(result.verdict, "PASS")
        self.assertEqual(result.canonical_digest, doc["binding_digest"])

    def test_p01_rejects_duplicate_guardians(self) -> None:
        doc = _build_valid_p01()
        doc["social_recovery"]["guardians"] = [
            "0x2222222222222222222222222222222222222222",
            "0x2222222222222222222222222222222222222222".upper().replace("0X", "0x"),
            "did:web:guardian.arkhe.example",
        ]
        doc["binding_digest"] = vfsc.compute_p01_binding_digest(doc)
        result = vfsc.verify_sovereign_identity_binding(doc, now_unix=TEST_NOW_UNIX)
        self.assertFalse(result.ok)
        self.assertEqual(result.verdict, "FAIL_CLOSED")
        self.assertTrue(any("duplicado" in err.lower() for err in result.errors), msg=result.errors)

    def test_p01_rejects_threshold_below_two(self) -> None:
        doc = _build_valid_p01()
        doc["social_recovery"]["threshold"] = 1
        doc["binding_digest"] = vfsc.compute_p01_binding_digest(doc)
        result = vfsc.verify_sovereign_identity_binding(doc, now_unix=TEST_NOW_UNIX)
        self.assertFalse(result.ok)
        self.assertTrue(any("threshold" in err.lower() for err in result.errors), msg=result.errors)

    def test_p01_rejects_threshold_exceeding_guardians(self) -> None:
        doc = _build_valid_p01()
        doc["social_recovery"]["threshold"] = 5
        doc["binding_digest"] = vfsc.compute_p01_binding_digest(doc)
        result = vfsc.verify_sovereign_identity_binding(doc, now_unix=TEST_NOW_UNIX)
        self.assertFalse(result.ok)
        self.assertTrue(any("threshold" in err.lower() for err in result.errors), msg=result.errors)

    def test_p01_rejects_expired_session_key(self) -> None:
        doc = _build_valid_p01()
        doc["session_keys"][0]["expires_at"] = TEST_NOW_UNIX - 1
        doc["binding_digest"] = vfsc.compute_p01_binding_digest(doc)
        result = vfsc.verify_sovereign_identity_binding(doc, now_unix=TEST_NOW_UNIX)
        self.assertFalse(result.ok)
        self.assertTrue(any("expirad" in err.lower() for err in result.errors), msg=result.errors)

    def test_p01_rejects_non_revocable_or_revoked_session_key(self) -> None:
        doc = _build_valid_p01()
        doc["session_keys"][0]["revocable"] = False
        doc["binding_digest"] = vfsc.compute_p01_binding_digest(doc)
        result = vfsc.verify_sovereign_identity_binding(doc, now_unix=TEST_NOW_UNIX)
        self.assertFalse(result.ok)

        doc_revoked = _build_valid_p01()
        doc_revoked["session_keys"][0]["revoked"] = True
        doc_revoked["binding_digest"] = vfsc.compute_p01_binding_digest(doc_revoked)
        result_revoked = vfsc.verify_sovereign_identity_binding(doc_revoked, now_unix=TEST_NOW_UNIX)
        self.assertFalse(result_revoked.ok)

    # --- P-02: Saída crível PDS + CAR ---
    def test_p02_accepts_valid_credible_exit_car_bundle(self) -> None:
        doc = _build_valid_p02()
        result = vfsc.verify_credible_exit_car_bundle(json.dumps(doc), signing_key=TEST_P02_KEY)
        self.assertTrue(result.ok, msg=result.errors)
        self.assertEqual(result.verdict, "PASS")
        self.assertEqual(result.canonical_digest, doc["car_manifest_digest"])

    def test_p02_rejects_missing_car_block_or_record_loss(self) -> None:
        doc = _build_valid_p02()
        doc["blocks"] = [doc["blocks"][0]]
        doc["car_manifest_digest"] = vfsc.compute_p02_car_manifest_digest(doc)
        result = vfsc.verify_credible_exit_car_bundle(doc, signing_key=TEST_P02_KEY)
        self.assertFalse(result.ok)
        self.assertTrue(
            any("contagem" in err.lower() or "bloco" in err.lower() for err in result.errors),
            msg=result.errors,
        )

        doc_missing_root = _build_valid_p02()
        doc_missing_root["root_cid"] = "bafkreiaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        doc_missing_root["car_manifest_digest"] = vfsc.compute_p02_car_manifest_digest(
            doc_missing_root
        )
        result_root = vfsc.verify_credible_exit_car_bundle(
            doc_missing_root, signing_key=TEST_P02_KEY
        )
        self.assertFalse(result_root.ok)
        self.assertTrue(any("root_cid" in err.lower() for err in result_root.errors))

    def test_p02_rejects_tampered_block_digest(self) -> None:
        doc = _build_valid_p02()
        doc["blocks"][1]["payload_hex"] = b'{"tampered":true}'.hex()
        result = vfsc.verify_credible_exit_car_bundle(doc, signing_key=TEST_P02_KEY)
        self.assertFalse(result.ok)
        self.assertTrue(any("sha-256" in err.lower() for err in result.errors), msg=result.errors)

    def test_p02_rejects_non_strict_payload_hex(self) -> None:
        raw_bytes = b'{"record":"strict-hex-check"}'
        raw_hex = raw_bytes.hex()
        raw_sha256 = hashlib.sha256(raw_bytes).hexdigest()
        empty_sha256 = hashlib.sha256(b"").hexdigest()

        bad_cases = [
            ("internal_space", raw_hex[:8] + "  " + raw_hex[8:], raw_sha256),
            ("internal_tab_newline", raw_hex[:8] + "\t\n" + raw_hex[8:], raw_sha256),
            ("uppercase", raw_hex.upper(), raw_sha256),
            ("spaces_decoding_to_empty", "    ", empty_sha256),
        ]
        for label, bad_payload_hex, matching_sha256 in bad_cases:
            with self.subTest(case=label):
                doc = _build_valid_p02()
                doc["blocks"][0]["payload_hex"] = bad_payload_hex
                doc["blocks"][0]["sha256"] = matching_sha256
                doc["car_manifest_digest"] = vfsc.compute_p02_car_manifest_digest(doc)
                result = vfsc.verify_credible_exit_car_bundle(doc, signing_key=TEST_P02_KEY)
                self.assertFalse(
                    result.ok,
                    msg=f"payload_hex={bad_payload_hex!r} deveria ser rejeitado fail-closed",
                )
                self.assertTrue(
                    any("payload_hex" in err for err in result.errors),
                    msg=result.errors,
                )

    def test_p02_rejects_non_monotonic_service_endpoint_transition(self) -> None:
        doc = _build_valid_p02()
        doc["endpoint_transition"]["sequence"] = doc["endpoint_transition"]["previous_sequence"]
        doc["endpoint_transition"]["signature_hex"] = vfsc.compute_p02_endpoint_signature(
            doc["endpoint_transition"], TEST_P02_KEY
        )
        result = vfsc.verify_credible_exit_car_bundle(doc, signing_key=TEST_P02_KEY)
        self.assertFalse(result.ok)
        self.assertTrue(
            any("monot" in err.lower() or "sequence" in err.lower() for err in result.errors),
            msg=result.errors,
        )

    def test_p02_rejects_tampered_endpoint_signature(self) -> None:
        doc = _build_valid_p02()
        doc["endpoint_transition"]["new_endpoint"] = "https://evil-pds.example"
        result = vfsc.verify_credible_exit_car_bundle(doc, signing_key=TEST_P02_KEY)
        self.assertFalse(result.ok)
        self.assertTrue(
            any("assinatura" in err.lower() for err in result.errors), msg=result.errors
        )

    # --- P-03: Reputação portátil EAS ---
    def test_p03_accepts_valid_portable_eas_attestation(self) -> None:
        doc = _build_valid_p03()
        result = vfsc.verify_portable_eas_attestation(
            json.dumps(doc),
            attester_key=TEST_P03_KEY,
            now_unix=TEST_NOW_UNIX,
            expected_schema_uid=doc["schema_uid"],
            expected_recipient_did=TEST_DID,
        )
        self.assertTrue(result.ok, msg=result.errors)
        self.assertEqual(result.verdict, "PASS")
        self.assertEqual(result.canonical_digest, doc["canonical_digest"])

    def test_p03_rejects_revoked_eas_attestation(self) -> None:
        doc = _build_valid_p03()
        doc["revocation_time"] = TEST_NOW_UNIX - 10
        doc["canonical_digest"] = vfsc.compute_p03_canonical_digest(doc)
        doc["signature_hex"] = vfsc.compute_p03_eas_signature(doc, TEST_P03_KEY)
        result = vfsc.verify_portable_eas_attestation(
            doc, attester_key=TEST_P03_KEY, now_unix=TEST_NOW_UNIX
        )
        self.assertFalse(result.ok)
        self.assertTrue(any("revogad" in err.lower() for err in result.errors), msg=result.errors)

    def test_p03_rejects_expired_eas_attestation(self) -> None:
        doc = _build_valid_p03()
        doc["expiration_time"] = TEST_NOW_UNIX - 1
        doc["uid"] = vfsc.compute_p03_eas_uid(doc)
        doc["canonical_digest"] = vfsc.compute_p03_canonical_digest(doc)
        doc["signature_hex"] = vfsc.compute_p03_eas_signature(doc, TEST_P03_KEY)
        result = vfsc.verify_portable_eas_attestation(
            doc, attester_key=TEST_P03_KEY, now_unix=TEST_NOW_UNIX
        )
        self.assertFalse(result.ok)
        self.assertTrue(any("expirad" in err.lower() for err in result.errors), msg=result.errors)

    def test_p03_rejects_tampered_uid_or_signature(self) -> None:
        doc_uid = _build_valid_p03()
        doc_uid["uid"] = "0x" + "ff" * 32
        result_uid = vfsc.verify_portable_eas_attestation(
            doc_uid, attester_key=TEST_P03_KEY, now_unix=TEST_NOW_UNIX
        )
        self.assertFalse(result_uid.ok)
        self.assertTrue(
            any("uid" in err.lower() for err in result_uid.errors), msg=result_uid.errors
        )

        doc_sig = _build_valid_p03()
        doc_sig["signature_hex"] = "0" * 64
        result_sig = vfsc.verify_portable_eas_attestation(
            doc_sig, attester_key=TEST_P03_KEY, now_unix=TEST_NOW_UNIX
        )
        self.assertFalse(result_sig.ok)
        self.assertTrue(
            any("assinatura" in err.lower() for err in result_sig.errors), msg=result_sig.errors
        )

    # --- P-05: Context binding social ---
    def test_p05_accepts_valid_vote_and_allocation_envelopes(self) -> None:
        ctx = _build_valid_p05_context()
        for action_type in ("vote", "allocation"):
            env = _build_valid_p05_action(ctx, action_type=action_type)
            result = vfsc.verify_plural_public_action_envelope(json.dumps(env), json.dumps(ctx))
            self.assertTrue(result.ok, msg=f"{action_type}: {result.errors}")
            self.assertEqual(result.verdict, "PASS")

    def test_p05_rejects_missing_context_digest(self) -> None:
        ctx = _build_valid_p05_context()
        env = _build_valid_p05_action(ctx, action_type="vote")
        env.pop("plural_public_context_digest")
        result = vfsc.verify_plural_public_action_envelope(env, ctx)
        self.assertFalse(result.ok)
        self.assertTrue(
            any("plural_public_context_digest" in err for err in result.errors),
            msg=result.errors,
        )

    def test_p05_rejects_mismatched_context_digest(self) -> None:
        ctx_origin = _build_valid_p05_context(context_id="ctx-origin-a")
        ctx_other = _build_valid_p05_context(context_id="ctx-foreign-b")
        env = _build_valid_p05_action(ctx_other, action_type="allocation")
        result = vfsc.verify_plural_public_action_envelope(env, ctx_origin)
        self.assertFalse(result.ok)
        self.assertTrue(
            any("divergente" in err.lower() or "context" in err.lower() for err in result.errors),
            msg=result.errors,
        )

    # --- AACA/F0.1 strictness ---
    def test_aaca_f01_rejects_unknown_keys(self) -> None:
        doc = _build_valid_p01()
        doc["unexpected_extension"] = "forbidden"
        result = vfsc.verify_sovereign_identity_binding(json.dumps(doc), now_unix=TEST_NOW_UNIX)
        self.assertFalse(result.ok)
        self.assertTrue(
            any("desconhecid" in err.lower() for err in result.errors), msg=result.errors
        )

    def test_aaca_f01_rejects_duplicate_keys_and_non_finite_numbers(self) -> None:
        base_ctx = _build_valid_p05_context()
        raw_dup = '{"schema_version": "arkhe.federated-sovereignty.plural-public-action.v1", "action_id": "a", "action_id": "b"}'
        result_dup = vfsc.verify_plural_public_action_envelope(raw_dup, base_ctx)
        self.assertFalse(result_dup.ok)
        self.assertTrue(
            any("duplicada" in err.lower() for err in result_dup.errors), msg=result_dup.errors
        )

        raw_nan = '{"schema_version": "arkhe.federated-sovereignty.plural-public-action.v1", "payload": {"weight": NaN}}'
        result_nan = vfsc.verify_plural_public_action_envelope(raw_nan, base_ctx)
        self.assertFalse(result_nan.ok)
        self.assertTrue(
            any("não-finit" in err.lower() for err in result_nan.errors), msg=result_nan.errors
        )

        raw_overflow = '{"schema_version": "arkhe.federated-sovereignty.plural-public-action.v1", "payload": {"weight": 1e309}}'
        result_overflow = vfsc.verify_plural_public_action_envelope(raw_overflow, base_ctx)
        self.assertFalse(result_overflow.ok)
        self.assertTrue(
            any("não-finit" in err.lower() for err in result_overflow.errors),
            msg=result_overflow.errors,
        )

    # --- Bundle & CLI --self-check ---
    def test_bundle_verifies_cross_contract_did_consistency(self) -> None:
        ctx = _build_valid_p05_context()
        bundle = {
            "schema_version": vfsc.SCHEMA_VERSION_BUNDLE,
            "p01_identity_binding": _build_valid_p01(),
            "p02_credible_exit": _build_valid_p02(),
            "p03_portable_attestation": _build_valid_p03(),
            "p05_context_manifest": ctx,
            "p05_action_envelope": _build_valid_p05_action(ctx),
        }
        report = vfsc.verify_federated_sovereignty_bundle(
            bundle,
            p02_signing_key=TEST_P02_KEY,
            p03_attester_key=TEST_P03_KEY,
            now_unix=TEST_NOW_UNIX,
        )
        self.assertTrue(report["ok"], msg=report)
        self.assertEqual(report["verdict"], "PASS")

        broken_bundle = copy.deepcopy(bundle)
        broken_bundle["p05_action_envelope"]["actor_did"] = "did:arkhe:other-actor-99"
        broken_bundle["p05_action_envelope"]["envelope_digest"] = (
            vfsc.compute_p05_action_envelope_digest(broken_bundle["p05_action_envelope"])
        )
        broken_report = vfsc.verify_federated_sovereignty_bundle(
            broken_bundle,
            p02_signing_key=TEST_P02_KEY,
            p03_attester_key=TEST_P03_KEY,
            now_unix=TEST_NOW_UNIX,
        )
        self.assertFalse(broken_report["ok"])
        self.assertEqual(broken_report["verdict"], "FAIL_CLOSED")

    def test_cli_self_check_passes_and_emits_valid_json(self) -> None:
        proc = subprocess.run(
            [
                sys.executable,
                str(SCRIPTS_DIR / "verify_federated_sovereignty_contract.py"),
                "--self-check",
                "--json",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr or proc.stdout)
        parsed = vfsc.loads_strict_json_object(proc.stdout, context="self-check stdout")
        self.assertEqual(parsed["verdict"], "PASS")
        self.assertTrue(parsed["ok"])
        self.assertGreaterEqual(len(parsed["negative_probes"]), 8)

    def test_cli_rejects_whitespace_in_p02_and_p03_key_hex(self) -> None:
        ctx = _build_valid_p05_context()
        bundle = {
            "schema_version": vfsc.SCHEMA_VERSION_BUNDLE,
            "p01_identity_binding": _build_valid_p01(),
            "p02_credible_exit": _build_valid_p02(),
            "p03_portable_attestation": _build_valid_p03(),
            "p05_context_manifest": ctx,
            "p05_action_envelope": _build_valid_p05_action(ctx),
        }
        p02_valid_hex = TEST_P02_KEY.hex()
        p03_valid_hex = TEST_P03_KEY.hex()

        with tempfile.TemporaryDirectory() as tmp_dir:
            bundle_path = Path(tmp_dir) / "bundle.json"
            bundle_path.write_text(
                json.dumps(bundle, ensure_ascii=False, allow_nan=False),
                encoding="utf-8",
            )

            # Sanidade: CLI com chaves estritas passa.
            self.assertEqual(
                vfsc.main(
                    [
                        "--bundle",
                        str(bundle_path),
                        "--p02-key-hex",
                        p02_valid_hex,
                        "--p03-key-hex",
                        p03_valid_hex,
                        "--now-unix",
                        str(TEST_NOW_UNIX),
                    ]
                ),
                0,
            )

            bad_key_cases = [
                ("p02_space", p02_valid_hex[:8] + " " + p02_valid_hex[8:], p03_valid_hex),
                ("p02_tab", p02_valid_hex[:8] + "\t" + p02_valid_hex[8:], p03_valid_hex),
                ("p02_newline", p02_valid_hex[:8] + "\n" + p02_valid_hex[8:], p03_valid_hex),
                ("p02_only_spaces", "    ", p03_valid_hex),
                ("p03_space", p02_valid_hex, p03_valid_hex[:8] + " " + p03_valid_hex[8:]),
                ("p03_tab", p02_valid_hex, p03_valid_hex[:8] + "\t" + p03_valid_hex[8:]),
                ("p03_newline", p02_valid_hex, p03_valid_hex[:8] + "\n" + p03_valid_hex[8:]),
                ("p03_only_spaces", p02_valid_hex, "    "),
            ]
            for label, p02_arg, p03_arg in bad_key_cases:
                with self.subTest(case=label):
                    rc = vfsc.main(
                        [
                            "--bundle",
                            str(bundle_path),
                            "--p02-key-hex",
                            p02_arg,
                            "--p03-key-hex",
                            p03_arg,
                            "--now-unix",
                            str(TEST_NOW_UNIX),
                        ]
                    )
                    self.assertEqual(
                        rc,
                        1,
                        msg=f"CLI deveria rejeitar chave com whitespace no caso {label}",
                    )

    def test_script_enforces_strict_json_f01_and_run_self_check(self) -> None:
        """Verifica conformidade AACA/F0.1 (`allow_nan=False`, sem `json.loads` nu) e `run_self_check()`."""
        script_path = SCRIPTS_DIR / "verify_federated_sovereignty_contract.py"
        tree = ast.parse(script_path.read_text(encoding="utf-8"), filename=str(script_path))

        bare_loads_lines: list[int] = []
        permissive_dumps_lines: list[int] = []
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            if not (
                isinstance(func, ast.Attribute)
                and isinstance(func.value, ast.Name)
                and func.value.id == "json"
            ):
                continue
            if func.attr in {"loads", "load"}:
                bare_loads_lines.append(node.lineno)
            elif func.attr in {"dumps", "dump"}:
                allow_nan_kw = next((kw for kw in node.keywords if kw.arg == "allow_nan"), None)
                is_strict_false = (
                    allow_nan_kw is not None
                    and isinstance(allow_nan_kw.value, ast.Constant)
                    and allow_nan_kw.value.value is False
                )
                if not is_strict_false:
                    permissive_dumps_lines.append(node.lineno)

        self.assertEqual(
            bare_loads_lines,
            [],
            f"Chamadas `json.loads`/`json.load` nuas proibidas por AACA/F0.1: {bare_loads_lines}",
        )
        self.assertEqual(
            permissive_dumps_lines,
            [],
            f"Chamadas `json.dumps`/`json.dump` sem `allow_nan=False`: {permissive_dumps_lines}",
        )

        report = vfsc.run_self_check()
        self.assertTrue(report["ok"], msg=report)
        self.assertEqual(report["verdict"], "PASS")
        self.assertGreaterEqual(len(report["negative_probes"]), 8)
        self.assertTrue(
            all(probe["rejected_fail_closed"] for probe in report["negative_probes"]),
            msg=report["negative_probes"],
        )

        with (
            mock.patch.object(
                vfsc,
                "run_self_check",
                return_value={"ok": True, "verdict": "PASS", "invalid_float": float("nan")},
            ),
            self.assertRaises(ValueError),
        ):
            vfsc.main(["--self-check", "--json"])

    def test_p02_rejects_whitespace_and_uppercase_payload_hex(self) -> None:
        """Garante rejeição fail-closed de payload_hex com espaços, somente espaços ou maiúsculo."""
        base_p02 = _build_valid_p02()
        valid_hex = base_p02["blocks"][0]["payload_hex"]
        valid_sha = base_p02["blocks"][0]["sha256"]
        empty_sha = hashlib.sha256(b"").hexdigest()

        cases = [
            ("whitespace_only", "    ", empty_sha),
            ("internal_whitespace", f"{valid_hex[:4]}  {valid_hex[4:]}", valid_sha),
            ("uppercase_hex", valid_hex.upper(), valid_sha),
        ]
        for label, bad_payload_hex, matching_sha in cases:
            with self.subTest(case=label):
                p02 = copy.deepcopy(base_p02)
                p02["blocks"][0]["payload_hex"] = bad_payload_hex
                p02["blocks"][0]["sha256"] = matching_sha
                p02["car_manifest_digest"] = vfsc.compute_p02_car_manifest_digest(p02)
                report = vfsc.verify_credible_exit_car_bundle(p02, signing_key=TEST_P02_KEY)
                self.assertFalse(report.ok, msg=f"Caso {label} deveria falhar fechado")
                self.assertEqual(report.verdict, "FAIL_CLOSED")
                self.assertTrue(
                    any("payload_hex" in e and "hexadecimal" in e for e in report.errors),
                    msg=report.errors,
                )

    def test_cli_rejects_whitespace_and_uppercase_key_hex(self) -> None:
        """Garante rejeição fail-closed de --p02-key-hex e --p03-key-hex com espaços ou maiúsculo."""
        p01 = _build_valid_p01()
        p02 = _build_valid_p02()
        p03 = _build_valid_p03()
        ctx = _build_valid_p05_context()
        act = _build_valid_p05_action(ctx)
        bundle = {
            "schema_version": vfsc.SCHEMA_VERSION_BUNDLE,
            "p01_identity_binding": p01,
            "p02_credible_exit": p02,
            "p03_portable_attestation": p03,
            "p05_context_manifest": ctx,
            "p05_action_envelope": act,
        }
        p02_hex = TEST_P02_KEY.hex()
        p03_hex = TEST_P03_KEY.hex()

        with tempfile.TemporaryDirectory() as tmpdir:
            bundle_path = Path(tmpdir) / "bundle.json"
            bundle_path.write_text(json.dumps(bundle, allow_nan=False), encoding="utf-8")

            bad_cases = [
                ("p02_whitespace_only", "    ", p03_hex),
                ("p02_internal_whitespace", f"{p02_hex[:4]}  {p02_hex[4:]}", p03_hex),
                ("p02_uppercase", p02_hex.upper(), p03_hex),
                ("p03_whitespace_only", p02_hex, "    "),
                ("p03_internal_whitespace", p02_hex, f"{p03_hex[:4]}  {p03_hex[4:]}"),
                ("p03_uppercase", p02_hex, p03_hex.upper()),
            ]
            for label, k2, k3 in bad_cases:
                with self.subTest(case=label):
                    proc = subprocess.run(
                        [
                            sys.executable,
                            str(SCRIPTS_DIR / "verify_federated_sovereignty_contract.py"),
                            "--bundle",
                            str(bundle_path),
                            "--p02-key-hex",
                            k2,
                            "--p03-key-hex",
                            k3,
                            "--now-unix",
                            str(TEST_NOW_UNIX),
                        ],
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertEqual(
                        proc.returncode,
                        1,
                        msg=f"Caso {label} deveria retornar 1 (stdout={proc.stdout!r}, stderr={proc.stderr!r})",
                    )
                    self.assertIn("chave hexadecimal inválida", proc.stderr)


if __name__ == "__main__":
    unittest.main()
