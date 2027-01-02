"""Adversarial fixtures. The separate run command audits the real checkout."""

import ast
import concurrent.futures
import copy
import json
import os
import secrets
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import delegated_audit as audit


class DelegatedAuditTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.directory = tempfile.TemporaryDirectory()
        cls.root = Path(cls.directory.name).resolve()
        repo = Path(__file__).resolve().parents[1]
        target = Path(os.environ.get("CARGO_TARGET_DIR", repo / "target"))
        name = "delegated_audit_ledger" + (".exe" if os.name == "nt" else "")
        cls.binary = target / "debug/examples" / name
        if not cls.binary.is_file():
            raise RuntimeError("build delegated_audit_ledger before running these tests")
        cls.secrets = {
            name: list(secrets.token_bytes(32))
            for name in ["delegate", "mldsa", "validator_a", "validator_b"]
        }
        public = audit.ledger_call(cls.binary, "keys", cls.secrets)
        cls.authority = audit.Ed25519PrivateKey.generate()
        cls.delegate = audit.Ed25519PrivateKey.from_private_bytes(bytes(cls.secrets["delegate"]))
        cls.trust = {
            "version": 1,
            "authority_public": cls.authority.public_key().public_bytes_raw().hex(),
            "network_keys": public,
        }
        cls.trust_path = cls.root / "trust.json"
        audit.write_json(cls.trust_path, cls.trust)
        cls.pin = audit.digest(cls.trust_path.read_bytes())
        cls.bundle = cls.root / "fixture"
        cls.bundle.mkdir()
        now = int(time.time())
        cls.grant = {
            "version": 1,
            "task_id": "0" * 32,
            "source_commit": "a" * 40,
            "source_tree": "b" * 40,
            "delegate_public": cls.delegate.public_key().public_bytes_raw().hex(),
            "network_keys_digest": audit.digest(audit.canonical(public)),
            "action": audit.ACTION,
            "max_attempts": 1,
            "max_seconds": 300,
            "issued_at": now - 1,
            "expires_at": now + 600,
            "output_directory": str(cls.bundle),
        }
        cls.envelope = audit.sign(cls.grant, cls.authority)
        cls.plan = {
            "task_id": cls.grant["task_id"],
            "action": audit.ACTION,
            "expected_commit": "a" * 40,
        }
        audit.write_json(cls.bundle / "grant.json", cls.envelope)
        audit.write_json(cls.bundle / "plan.json", cls.plan)
        gate = cls.bundle / "gate"
        gate.mkdir()
        log = b"test result: ok. 1 passed; 0 failed; 0 ignored\n"
        (gate / "cargo-test.log").write_bytes(log)
        # This is deliberately a synthetic fixture, never reported as a real gate run.
        audit.write_json(
            gate / "manifest.json",
            {
                "commit": "a" * 40,
                "tree": "b" * 40,
                "test_exit_code": 0,
                "checkout_unchanged": True,
                "command": ["cargo", "test", "--locked", "-p", "arkhe-chain", "--no-fail-fast"],
                "log_sha256": audit.digest(log),
            },
        )
        (cls.bundle / "report.md").write_bytes(b"Synthetic adversarial-test fixture.\n")
        receipt = {
            "version": 1,
            "task_id": cls.grant["task_id"],
            "source_commit": "a" * 40,
            "source_tree": "b" * 40,
            "grant_digest": audit.digest(audit.canonical(cls.envelope)),
            "plan_digest": audit.digest(audit.canonical(cls.plan)),
            "manifest_digest": audit.digest((gate / "manifest.json").read_bytes()),
            "log_digest": audit.digest(log),
            "report_digest": audit.digest((cls.bundle / "report.md").read_bytes()),
            "counts": {"passed": 1, "failed": 0, "ignored": 0},
            "status": "success",
            "started_at": now,
            "finished_at": now,
            "planner": "synthetic test fixture",
        }
        audit.write_json(cls.bundle / "receipt.json", audit.sign(receipt, cls.delegate))
        ledger = cls.bundle / "ledger"
        ledger.mkdir()
        cls.receipt_digest = audit.digest((cls.bundle / "receipt.json").read_bytes())
        cls.evidence = audit.ledger_call(
            cls.binary,
            "seal",
            {
                "secrets": cls.secrets,
                "receipt_digest": cls.receipt_digest,
            },
            ledger,
        )
        audit.write_json(ledger / "evidence.json", cls.evidence)

    @classmethod
    def tearDownClass(cls):
        cls.directory.cleanup()

    def validate(self, grant=None, plan=None, commit=None, tree=None, now=None):
        envelope = self.envelope if grant is None else audit.sign(grant, self.authority)
        return audit.validate_grant(
            envelope,
            self.trust,
            plan or self.plan,
            commit or "a" * 40,
            tree or "b" * 40,
            self.bundle,
            now or int(time.time()),
        )

    def ledger_verify(self, evidence=None, keys=None, digest=None):
        return audit.ledger_call(
            self.binary,
            "verify",
            {
                "public_keys": keys or self.trust["network_keys"],
                "receipt_digest": digest or self.receipt_digest,
                "evidence": evidence or self.evidence,
            },
        )

    def altered_bundle(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        directory = Path(temporary.name) / "bundle"
        shutil.copytree(self.bundle, directory)
        return directory

    def test_public_bundle_verifies_without_private_keys(self):
        verified = audit.verify_bundle(self.bundle, self.trust_path, self.pin, self.binary)
        self.assertTrue(verified["verified"])
        self.assertEqual(verified["ledger"]["certificate_votes"], 2)

    def test_tampered_signature_is_rejected(self):
        envelope = copy.deepcopy(self.envelope)
        envelope["signature"] = "00" * 64
        with self.assertRaises(ValueError):
            audit.verify_signature(envelope, self.trust["authority_public"])

    def test_unknown_authority_is_rejected(self):
        envelope = audit.sign(self.grant, audit.Ed25519PrivateKey.generate())
        with self.assertRaises(ValueError):
            audit.verify_signature(envelope, self.trust["authority_public"])

    def test_expired_delegation_is_rejected(self):
        with self.assertRaises(ValueError):
            self.validate(now=self.grant["expires_at"])

    def test_future_delegation_is_rejected(self):
        with self.assertRaises(ValueError):
            self.validate(now=self.grant["issued_at"] - 1)

    def test_unknown_action_is_rejected(self):
        grant = dict(self.grant, action="send_money")
        with self.assertRaises(ValueError):
            self.validate(grant=grant)

    def test_command_injection_field_is_rejected(self):
        plan = dict(self.plan, command="echo unauthorized")
        with self.assertRaises(ValueError):
            self.validate(plan=plan)

    def test_other_commit_is_rejected(self):
        with self.assertRaises(ValueError):
            self.validate(commit="c" * 40)

    def test_other_tree_is_rejected(self):
        with self.assertRaises(ValueError):
            self.validate(tree="c" * 40)

    def test_other_delegate_is_rejected(self):
        with self.assertRaises(ValueError):
            self.validate(grant=dict(self.grant, delegate_public="00" * 32))

    def test_other_output_is_rejected(self):
        with self.assertRaises(ValueError):
            self.validate(grant=dict(self.grant, output_directory=str(self.root / "elsewhere")))

    def test_historical_verification_preserves_foreign_execution_path(self):
        grant = dict(self.grant, output_directory="Z:\\original-host\\audit-bundle")
        envelope = audit.sign(grant, self.authority)
        verified = audit.validate_grant(
            envelope,
            self.trust,
            self.plan,
            "a" * 40,
            "b" * 40,
            grant["output_directory"],
            int(time.time()),
            check_execution_path=False,
        )
        self.assertEqual(verified["output_directory"], grant["output_directory"])

    def test_invalid_budgets_are_rejected(self):
        for value in [0, -1, True, 4]:
            with self.subTest(value=value), self.assertRaises(ValueError):
                self.validate(grant=dict(self.grant, max_attempts=value))

    def test_duplicate_json_keys_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "invalid.json"
            path.write_bytes(b'{"action":"run_chain_gate","action":"send_money"}')
            with self.assertRaises(ValueError):
                audit.read_json(path)

    def test_read_json_rejects_nan_infinity_overflow_and_nfc_collision(self):
        payloads = {
            "nan": b'{"value": NaN}',
            "infinity": b'{"value": Infinity}',
            "neg_infinity": b'{"value": -Infinity}',
            "overflow": b'{"value": 1e309}',
            "nfc_collision": '{"caf\u00e9": 1, "cafe\u0301": 2}'.encode("utf-8"),
        }
        with tempfile.TemporaryDirectory() as directory:
            for label, raw in payloads.items():
                path = Path(directory) / f"{label}.json"
                path.write_bytes(raw)
                with self.subTest(case=label), self.assertRaises(ValueError):
                    audit.read_json(path)

    def test_verify_signature_rejects_hex_whitespace_and_uppercase(self):
        key = audit.Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
        public = key.public_key().public_bytes_raw().hex()
        envelope = audit.sign(self.grant, key)
        signature = envelope["signature"]
        self.assertNotEqual(public, public.upper())
        self.assertNotEqual(signature, signature.upper())
        self.assertEqual(audit.verify_signature(envelope, public), self.grant)

        bad_publics = {
            "internal_whitespace": f"{public[:32]} \t\n {public[32:]}",
            "surrounding_whitespace": f" {public}\n",
            "uppercase": public.upper(),
            "0x_prefix": f"0x{public}",
        }
        for label, bad_public in bad_publics.items():
            with self.subTest(field="public", case=label), self.assertRaises(ValueError):
                audit.verify_signature(envelope, bad_public)

        bad_signatures = {
            "internal_whitespace": f"{signature[:64]} \t\n {signature[64:]}",
            "surrounding_whitespace": f"\t{signature} ",
            "uppercase": signature.upper(),
            "0x_prefix": f"0x{signature}",
        }
        for label, bad_sig in bad_signatures.items():
            tampered = dict(envelope, signature=bad_sig)
            with self.subTest(field="signature", case=label), self.assertRaises(ValueError):
                audit.verify_signature(tampered, public)

    def test_verify_bundle_rejects_duplicate_keys_in_trust_root(self):
        network_keys_json = json.dumps(self.trust["network_keys"], separators=(",", ":"))
        real_pub = self.trust["authority_public"]
        decoy_pub = "00" * 32
        cases = {
            "duplicate_authority_public": (
                f'{{"version":1,"authority_public":"{decoy_pub}",'
                f'"authority_public":"{real_pub}","network_keys":{network_keys_json}}}'
            ).encode(),
            "nan_in_trust_root": (
                f'{{"version":1,"authority_public":"{real_pub}",'
                f'"network_keys":{network_keys_json},"extra":NaN}}'
            ).encode(),
        }
        with tempfile.TemporaryDirectory() as directory:
            for label, raw in cases.items():
                trust_path = Path(directory) / f"{label}.json"
                trust_path.write_bytes(raw)
                pinned = audit.digest(raw)
                with self.subTest(case=label), self.assertRaises(ValueError):
                    audit.verify_bundle(self.bundle, trust_path, pinned, self.binary)

    def test_scripts_forbid_bare_json_loads_and_bytes_fromhex(self):
        repo = Path(__file__).resolve().parents[1]
        targets = [
            repo / "scripts/delegated_audit.py",
            repo / "scripts/exercise_reconciliation.py",
        ]
        violations = []
        for path in targets:
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.ImportFrom) and node.module == "json":
                    for alias in node.names:
                        if alias.name == "loads":
                            violations.append(f"{path.name}:{node.lineno}: from json import loads")
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                    owner = node.func.value
                    if (
                        isinstance(owner, ast.Name)
                        and owner.id == "json"
                        and node.func.attr == "loads"
                    ):
                        violations.append(f"{path.name}:{node.lineno}: json.loads(")
                    if (
                        isinstance(owner, ast.Name)
                        and owner.id in {"bytes", "bytearray"}
                        and node.func.attr == "fromhex"
                    ):
                        violations.append(f"{path.name}:{node.lineno}: {owner.id}.fromhex(")
        self.assertEqual(violations, [], f"Bare JSON/hex decoders forbidden: {violations}")

    def test_reservation_survives_restart_and_refuses_replay(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "state.sqlite"
            audit.Reservations(path).reserve(self.grant, self.envelope)
            with self.assertRaises(ValueError):
                audit.Reservations(path).reserve(self.grant, self.envelope)

    def test_concurrent_dispatch_has_one_winner(self):
        with tempfile.TemporaryDirectory() as directory:
            reservations = audit.Reservations(Path(directory) / "state.sqlite")
            barrier = threading.Barrier(2)

            def reserve():
                barrier.wait()
                try:
                    reservations.reserve(self.grant, self.envelope)
                    return True
                except ValueError:
                    return False

            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                results = list(pool.map(lambda _: reserve(), range(2)))
            self.assertEqual(sorted(results), [False, True])

    def test_failed_attempt_consumes_budget(self):
        with tempfile.TemporaryDirectory() as directory:
            reservations = audit.Reservations(Path(directory) / "state.sqlite")
            reservations.reserve(self.grant, self.envelope)
            reservations.finish(self.grant["task_id"], False)
            with self.assertRaises(ValueError):
                reservations.reserve(self.grant, self.envelope)

    def test_completed_task_cannot_be_dispatched_again(self):
        with tempfile.TemporaryDirectory() as directory:
            grant = dict(self.grant, max_attempts=2)
            envelope = audit.sign(grant, self.authority)
            reservations = audit.Reservations(Path(directory) / "state.sqlite")
            reservations.reserve(grant, envelope)
            reservations.finish(grant["task_id"], True)
            with self.assertRaises(ValueError):
                reservations.reserve(grant, envelope)

    def test_cancel_before_dispatch_creates_no_log(self):
        with tempfile.TemporaryDirectory() as directory:
            log = Path(directory) / "log"
            with self.assertRaises(ValueError):
                audit.run_process(
                    [sys.executable, "-c", "raise SystemExit(99)"], directory, log, 10, lambda: True
                )
            self.assertFalse(log.exists())

    def test_timeout_stops_running_process(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaisesRegex(ValueError, "timeout"):
                audit.run_process(
                    [sys.executable, "-c", "import time;time.sleep(10)"],
                    directory,
                    Path(directory) / "log",
                    0.1,
                )

    def test_cancellation_stops_running_process(self):
        with tempfile.TemporaryDirectory() as directory:
            started = time.monotonic()
            with self.assertRaisesRegex(ValueError, "cancelled"):
                audit.run_process(
                    [sys.executable, "-c", "import time;time.sleep(10)"],
                    directory,
                    Path(directory) / "log",
                    10,
                    lambda: time.monotonic() - started > 0.1,
                )

    def test_altered_log_is_rejected(self):
        bundle = self.altered_bundle()
        with (bundle / "gate/cargo-test.log").open("ab") as stream:
            stream.write(b"forged success")
        with self.assertRaises(ValueError):
            audit.verify_bundle(bundle, self.trust_path, self.pin, self.binary)

    def test_altered_report_is_rejected(self):
        bundle = self.altered_bundle()
        (bundle / "report.md").write_bytes(b"invented result")
        with self.assertRaises(ValueError):
            audit.verify_bundle(bundle, self.trust_path, self.pin, self.binary)

    def test_altered_receipt_is_rejected(self):
        bundle = self.altered_bundle()
        receipt = audit.read_json(bundle / "receipt.json")
        receipt["body"]["counts"]["passed"] = 999999
        (bundle / "receipt.json").write_bytes(audit.canonical(receipt))
        with self.assertRaises(ValueError):
            audit.verify_bundle(bundle, self.trust_path, self.pin, self.binary)

    def test_substituted_trust_root_is_rejected(self):
        with self.assertRaises(ValueError):
            audit.verify_bundle(self.bundle, self.trust_path, "00" * 32, self.binary)

    def test_altered_block_is_rejected(self):
        evidence = copy.deepcopy(self.evidence)
        evidence["block"][-1] ^= 1
        with self.assertRaises(ValueError):
            self.ledger_verify(evidence=evidence)

    def test_altered_vote_is_rejected(self):
        evidence = copy.deepcopy(self.evidence)
        evidence["signatures"][0][0] ^= 1
        with self.assertRaises(ValueError):
            self.ledger_verify(evidence=evidence)

    def test_missing_quorum_is_rejected(self):
        evidence = copy.deepcopy(self.evidence)
        evidence["signatures"].pop()
        with self.assertRaises(ValueError):
            self.ledger_verify(evidence=evidence)

    def test_altered_mmr_proof_is_rejected(self):
        evidence = copy.deepcopy(self.evidence)
        evidence["mmr_proof"]["leaf_index"] = 1
        with self.assertRaises(ValueError):
            self.ledger_verify(evidence=evidence)

    def test_another_receipt_digest_is_rejected(self):
        with self.assertRaises(ValueError):
            self.ledger_verify(digest="00" * 32)

    def test_duplicate_validator_keys_are_rejected(self):
        keys = copy.deepcopy(self.trust["network_keys"])
        keys["validator_b"] = keys["validator_a"]
        with self.assertRaises(ValueError):
            self.ledger_verify(keys=keys)

    def recovery_output(self, failed=False):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        output = Path(temporary.name).resolve()
        shutil.copytree(self.bundle, output / "bundle")
        shutil.copyfile(self.trust_path, output / "trust.json")
        (output / "runtime").mkdir()
        reservations = audit.Reservations(output / "runtime/reservations.sqlite3")
        reservations.reserve(self.grant, self.envelope)
        if failed:
            reservations.finish(self.grant["task_id"], False)
        return output

    def reservation_row(self, output):
        with audit.closing(sqlite3.connect(output / "runtime/reservations.sqlite3")) as db:
            return db.execute("SELECT attempts,status FROM tasks").fetchone()

    def test_reconciliation_is_public_only_and_idempotent(self):
        output = self.recovery_output()
        with mock.patch.object(audit, "ledger_call", wraps=audit.ledger_call) as calls:
            first = audit.reconcile_task(output, self.pin, self.binary)
            second = audit.reconcile_task(output, self.pin, self.binary)
        self.assertTrue(first["reservation_changed"])
        self.assertFalse(second["reservation_changed"])
        self.assertEqual(first["task_id"], self.grant["task_id"])
        self.assertEqual([call.args[1] for call in calls.call_args_list], ["verify", "verify"])
        self.assertEqual(self.reservation_row(output), (1, "completed"))

    def test_reconciliation_refuses_incomplete_ledger(self):
        output = self.recovery_output()
        (output / "bundle/ledger/evidence.json").unlink()
        with self.assertRaises(FileNotFoundError):
            audit.reconcile_task(output, self.pin, self.binary)
        self.assertEqual(self.reservation_row(output), (1, "running"))

    def test_reconciliation_refuses_altered_receipt(self):
        output = self.recovery_output()
        receipt = audit.read_json(output / "bundle/receipt.json")
        receipt["body"]["counts"]["passed"] = 999999
        (output / "bundle/receipt.json").write_bytes(audit.canonical(receipt))
        with self.assertRaises(ValueError):
            audit.reconcile_task(output, self.pin, self.binary)
        self.assertEqual(self.reservation_row(output), (1, "running"))

    def test_reconciliation_refuses_an_absent_reservation(self):
        output = self.recovery_output()
        with audit.closing(sqlite3.connect(output / "runtime/reservations.sqlite3")) as db, db:
            db.execute("DELETE FROM tasks")
        with self.assertRaisesRegex(ValueError, "no reservation"):
            audit.reconcile_task(output, self.pin, self.binary)
        self.assertIsNone(self.reservation_row(output))

    def test_reconciliation_refuses_another_delegation(self):
        output = self.recovery_output()
        with audit.closing(sqlite3.connect(output / "runtime/reservations.sqlite3")) as db, db:
            db.execute("UPDATE tasks SET grant_digest=?", ("00" * 32,))
        with self.assertRaisesRegex(ValueError, "identity or budget"):
            audit.reconcile_task(output, self.pin, self.binary)
        self.assertEqual(self.reservation_row(output), (1, "running"))

    def test_reconciliation_refuses_delegation_swapped_after_verification(self):
        output = self.recovery_output()
        other_grant = dict(self.grant, task_id="1" * 32)
        other_envelope = audit.sign(other_grant, self.authority)
        audit.Reservations(output / "runtime/reservations.sqlite3").reserve(
            other_grant, other_envelope
        )
        original_verifier = audit.verify_bundle

        def swap_after_verification(*arguments):
            verified = original_verifier(*arguments)
            (output / "bundle/grant.json").write_bytes(audit.canonical(other_envelope))
            return verified

        with mock.patch.object(audit, "verify_bundle", side_effect=swap_after_verification):
            with self.assertRaisesRegex(ValueError, "changed during reconciliation"):
                audit.reconcile_task(output, self.pin, self.binary)
        with audit.closing(sqlite3.connect(output / "runtime/reservations.sqlite3")) as db:
            states = db.execute("SELECT status FROM tasks").fetchall()
        self.assertEqual(states, [("running",), ("running",)])

    def test_reconciliation_refuses_invalid_attempt_counts(self):
        for attempts in [0, 2]:
            with self.subTest(attempts=attempts):
                output = self.recovery_output()
                with (
                    audit.closing(sqlite3.connect(output / "runtime/reservations.sqlite3")) as db,
                    db,
                ):
                    db.execute("UPDATE tasks SET attempts=?", (attempts,))
                with self.assertRaisesRegex(ValueError, "identity or budget"):
                    audit.reconcile_task(output, self.pin, self.binary)
                self.assertEqual(self.reservation_row(output), (attempts, "running"))

    def test_valid_published_result_reconciles_a_failed_reservation(self):
        output = self.recovery_output(failed=True)
        result = audit.reconcile_task(output, self.pin, self.binary)
        self.assertTrue(result["reservation_changed"])
        self.assertEqual(self.reservation_row(output), (1, "completed"))

    def test_successful_finish_is_idempotent_and_terminal(self):
        output = self.recovery_output()
        reservations = audit.Reservations(output / "runtime/reservations.sqlite3")
        reservations.finish(self.grant["task_id"], True)
        reservations.finish(self.grant["task_id"], True)
        with self.assertRaises(ValueError):
            reservations.finish(self.grant["task_id"], False)
        self.assertEqual(self.reservation_row(output), (1, "completed"))

    def test_reconciliation_works_through_cli_without_private_keys(self):
        output = self.recovery_output()
        script = Path(audit.__file__).resolve()
        result = subprocess.run(
            [
                sys.executable,
                "-B",
                str(script),
                "reconcile",
                "--output",
                str(output),
                "--trust-sha256",
                self.pin,
                "--ledger-binary",
                str(self.binary.resolve()),
            ],
            cwd=output,
            capture_output=True,
            timeout=60,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["reservation_status"], "completed")
        self.assertEqual(self.reservation_row(output), (1, "completed"))

    def test_killed_process_leaves_a_reservation_that_refuses_replay(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory).resolve()
            state = output / "state.sqlite3"
            ready = output / "reserved"
            child_code = (
                "import json,sys,time;from pathlib import Path;"
                f"sys.path.insert(0,{str(Path(audit.__file__).resolve().parent)!r});"
                "import delegated_audit as audit;payload=json.load(sys.stdin);"
                "audit.Reservations(payload['state']).reserve(payload['grant'],payload['envelope']);"
                "Path(payload['ready']).write_text('reserved');time.sleep(60)"
            )
            process = subprocess.Popen(
                [sys.executable, "-B", "-c", child_code],
                stdin=subprocess.PIPE,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
            )
            try:
                process.stdin.write(
                    audit.canonical(
                        {
                            "state": str(state),
                            "ready": str(ready),
                            "grant": self.grant,
                            "envelope": self.envelope,
                        }
                    )
                )
                process.stdin.close()
                deadline = time.monotonic() + 10
                while not ready.exists() and process.poll() is None and time.monotonic() < deadline:
                    time.sleep(0.01)
                self.assertTrue(ready.exists(), "child did not commit its reservation")
                process.kill()
                process.wait(timeout=10)
                self.assertNotEqual(process.returncode, 0)
                with self.assertRaises(ValueError):
                    audit.Reservations(state).reserve(self.grant, self.envelope)
            finally:
                if process.poll() is None:
                    process.kill()
                    process.wait(timeout=10)
                process.stderr.close()


class StrictJsonAndHexTests(unittest.TestCase):
    def write_temp_json(self, raw_bytes):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        path = Path(temporary.name) / "payload.json"
        path.write_bytes(raw_bytes)
        return path

    def test_non_finite_json_constants_are_rejected(self):
        for payload in [b'{"v":NaN}', b'{"v":Infinity}', b'{"v":-Infinity}']:
            with self.subTest(payload=payload), self.assertRaises(ValueError):
                audit.read_json(self.write_temp_json(payload))

    def test_float_overflow_json_is_rejected(self):
        for payload in [b'{"v":1e309}', b'{"v":-1e309}']:
            with self.subTest(payload=payload), self.assertRaises(ValueError):
                audit.read_json(self.write_temp_json(payload))

    def test_unicode_nfc_colliding_keys_are_rejected(self):
        payload = '{"\u00e9":1,"e\u0301":2}'.encode()
        with self.assertRaises(ValueError):
            audit.read_json(self.write_temp_json(payload))

    def test_lone_utf8_surrogates_and_invalid_utf8_are_rejected(self):
        payloads = [
            b'{"a":"\\ud800"}',
            b'{"nested":["ok","\\udfff"]}',
            b'{"\\ud800":"value"}',
            b'{"a":"\xff"}',
        ]
        for payload in payloads:
            with self.subTest(payload=payload), self.assertRaises(ValueError):
                audit.read_json(self.write_temp_json(payload))

    def test_non_object_json_root_is_rejected(self):
        for payload in [b"[1,2,3]", b'"text"', b"123", b"null", b"true"]:
            with self.subTest(payload=payload), self.assertRaises(ValueError):
                audit.read_json(self.write_temp_json(payload))

    def test_strict_hex_rejects_uppercase_whitespace_and_wrong_length(self):
        key = audit.Ed25519PrivateKey.generate()
        public = key.public_key().public_bytes_raw().hex()
        envelope = audit.sign({"action": audit.ACTION}, key)
        self.assertEqual(audit.verify_signature(envelope, public), {"action": audit.ACTION})

        signature = envelope["signature"]
        bad_signatures = [
            signature.upper(),
            " " + signature,
            signature + "\n",
            signature[:64] + " " + signature[64:],
            signature[:-2],
            "zz" * 64,
            12345,
        ]
        for bad_sig in bad_signatures:
            with self.subTest(bad_sig=bad_sig), self.assertRaises(ValueError):
                audit.verify_signature({"body": envelope["body"], "signature": bad_sig}, public)

        bad_publics = [
            public.upper(),
            " " + public,
            public + "\t",
            public[:32] + " " + public[32:],
            public[:-2],
            "zz" * 32,
            None,
        ]
        for bad_pub in bad_publics:
            with self.subTest(bad_pub=bad_pub), self.assertRaises(ValueError):
                audit.verify_signature(envelope, bad_pub)

    def test_ledger_call_rejects_non_strict_json_stdout(self):
        for stdout in [b'{"verified":NaN}', b'{"a":1,"a":2}', b"[]", b'{"a":"\\ud800"}']:
            completed = subprocess.CompletedProcess(["ledger"], 0, stdout=stdout, stderr=b"")
            with (
                self.subTest(stdout=stdout),
                mock.patch.object(audit.subprocess, "run", return_value=completed),
                self.assertRaises(ValueError),
            ):
                audit.ledger_call(Path("/tmp/fake-ledger"), "verify", {"k": "v"})

    def test_verify_bundle_rejects_non_strict_trust_json(self):
        for raw_trust in [b'{"version":1,"version":1}', b'{"version":NaN}', b"[1]"]:
            with self.subTest(raw_trust=raw_trust):
                temporary = tempfile.TemporaryDirectory()
                self.addCleanup(temporary.cleanup)
                root = Path(temporary.name)
                bundle = root / "bundle"
                bundle.mkdir()
                trust_path = root / "trust.json"
                trust_path.write_bytes(raw_trust)
                pin = audit.digest(raw_trust)
                with self.assertRaises(ValueError):
                    audit.verify_bundle(bundle, trust_path, pin, Path("/tmp/fake-ledger"))

    def test_exercise_reconciliation_rejects_non_strict_reconcile_stdout(self):
        import exercise_reconciliation as exercise

        for bad_stdout in [
            b'{"reservation_changed":NaN}',
            b'{"reservation_changed":true,"reservation_changed":true}',
            '{"reservation_changed":true,"\u00e9":1,"e\u0301":2}'.encode(),
            b'{"reservation_changed":true,"v":"\\ud800"}',
        ]:
            with self.subTest(bad_stdout=bad_stdout):
                temporary = tempfile.TemporaryDirectory()
                self.addCleanup(temporary.cleanup)
                root = Path(temporary.name).resolve()
                source = root / "source"
                (source / "bundle").mkdir(parents=True)
                (source / "runtime").mkdir()
                trust_bytes = b'{"version":1}\n'
                (source / "trust.json").write_bytes(trust_bytes)
                pin = audit.digest(trust_bytes)
                audit.write_json(
                    source / "verification.json",
                    {"trust_sha256": pin, "commit": "a" * 40},
                )
                with (
                    audit.closing(sqlite3.connect(source / "runtime/reservations.sqlite3")) as db,
                    db,
                ):
                    db.execute(
                        "CREATE TABLE tasks (task_id TEXT PRIMARY KEY, grant_digest TEXT NOT NULL, attempts INTEGER NOT NULL, status TEXT NOT NULL)"
                    )
                    db.execute("INSERT INTO tasks VALUES ('t1', 'd1', 1, 'completed')")
                output = root / "out"
                completed = subprocess.CompletedProcess(
                    ["python"], 0, stdout=bad_stdout, stderr=b""
                )
                argv = [
                    "exercise_reconciliation.py",
                    "--source-run",
                    str(source),
                    "--output",
                    str(output),
                    "--ledger-binary",
                    str(root / "fake-ledger"),
                ]
                with (
                    mock.patch.object(sys, "argv", argv),
                    mock.patch.object(
                        exercise, "source_identity", return_value=("a" * 40, "b" * 40)
                    ),
                    mock.patch.object(exercise.subprocess, "run", return_value=completed),
                    self.assertRaises(ValueError),
                ):
                    exercise.main()
                self.assertFalse((output / "reconcile-first.json").exists())


if __name__ == "__main__":
    unittest.main()
