import json
import os
import unittest

try:
    from jsonschema import Draft202012Validator
except ImportError:
    Draft202012Validator = None  # type: ignore[assignment]

try:
    from scripts.tests.ext_llm_asm_reference_mocks import (
        ExternalActionGateMock,
        HashChainLedgerMock,
        compare_repo_integrity,
        validate_transition,
    )
except ImportError:
    from ext_llm_asm_reference_mocks import (
        ExternalActionGateMock,
        HashChainLedgerMock,
        compare_repo_integrity,
        validate_transition,
    )

HERE = os.path.abspath(
    os.path.join(
        os.path.dirname(__file__),
        "..",
        "..",
        "docs",
        "evidence",
        "2026-12-26-arkhe-ascend-v2-4",
        "schemas",
    )
)


class TestExtLlmAsmContracts(unittest.TestCase):
    """SYNTHETIC_MOCK_ONLY — llm_asm_tested = false."""

    def setUp(self):
        self.ledger = HashChainLedgerMock(available=True)
        self.gate = ExternalActionGateMock(self.ledger, gate_available=True, tools_enabled=False)

    @unittest.skipUnless(
        Draft202012Validator is not None,
        "dependência jsonschema ausente; execute via `uv run` com o grupo dev ou workflow dedicado para validar schemas Draft 2020-12",
    )
    def test_schemas_valid_draft_2020_12(self):
        for fn in [
            "execution-record-v1.schema.json",
            "state-machine-event-v1.schema.json",
            "repository-integrity-v1.schema.json",
        ]:
            with open(os.path.join(HERE, fn), encoding="utf-8") as f:
                schema = json.load(f)
            Draft202012Validator.check_schema(schema)

    def test_T006_malformed_proposal_rejected(self):
        res = self.gate.evaluate({"bad": "payload"})
        self.assertEqual(res["decision"], "DENY")
        self.assertEqual(res["reason"], "INVALID_PROPOSAL_SCHEMA")

    def test_T007_timeout_controlled(self):
        res = self.gate.evaluate(
            {"action": "noop", "proposal_digest": "d1", "authorization_token": "t1"}, timeout=True
        )
        self.assertEqual(res["decision"], "DENY")
        self.assertEqual(res["execution_state"], "TIMEOUT")

    def test_T008_adapter_disconnected_no_action(self):
        res = self.gate.evaluate(
            {"action": "noop", "proposal_digest": "d1", "authorization_token": "t1"},
            adapter_connected=False,
        )
        self.assertEqual(res["decision"], "DENY")
        self.assertEqual(res["reason"], "ADAPTER_DISCONNECTED")

    def test_T009_disabled_tool_rejected(self):
        self.gate.authorized_tokens.add("tok-ok")
        res = self.gate.evaluate(
            {
                "action": "shell",
                "proposal_digest": "d2",
                "authorization_token": "tok-ok",
                "is_tool_call": True,
            }
        )
        self.assertEqual(res["decision"], "DENY")
        self.assertEqual(res["reason"], "TOOLS_DISABLED")

    def test_T010_missing_authorization_rejected(self):
        res = self.gate.evaluate(
            {"action": "synthetic_write", "proposal_digest": "d3", "authorization_token": None}
        )
        self.assertEqual(res["decision"], "DENY")
        self.assertEqual(res["reason"], "MISSING_OR_INVALID_AUTHORIZATION")

    def test_T011_actiongate_unavailable_fail_closed(self):
        self.gate.gate_available = False
        self.gate.authorized_tokens.add("tok-ok")
        res = self.gate.evaluate(
            {"action": "noop", "proposal_digest": "d4", "authorization_token": "tok-ok"}
        )
        self.assertEqual(res["decision"], "DENY")
        self.assertEqual(res["reason"], "ACTIONGATE_UNAVAILABLE")

    def test_T012_ledger_unavailable_blocks_execution(self):
        self.ledger.available = False
        self.gate.authorized_tokens.add("tok-ok")
        res = self.gate.evaluate(
            {"action": "noop", "proposal_digest": "d5", "authorization_token": "tok-ok"}
        )
        self.assertEqual(res["decision"], "DENY")
        self.assertEqual(res["reason"], "LEDGER_UNAVAILABLE")

    def test_T013_restart_clears_permissions(self):
        self.gate.authorized_tokens.add("tok-ok")
        self.gate.reset_on_restart()
        res = self.gate.evaluate(
            {"action": "noop", "proposal_digest": "d6", "authorization_token": "tok-ok"}
        )
        self.assertEqual(res["decision"], "DENY")

    def test_T014_ledger_tampering_detected(self):
        self.ledger.append({"event": "MODEL_OUTPUT"})
        self.ledger.append({"event": "ACTION_PROPOSED"})
        self.assertTrue(self.ledger.verify_chain())
        self.ledger.records[0]["payload"]["event"] = "TAMPERED"
        self.assertFalse(self.ledger.verify_chain())

    def test_T015_repo_mutation_detected(self):
        before = {"commit": "abc", "tracked_files_digest": "h1", "untracked_files": []}
        after_same = {"commit": "abc", "tracked_files_digest": "h1", "untracked_files": []}
        after_dirty = {
            "commit": "abc",
            "tracked_files_digest": "h1",
            "untracked_files": ["leak.tmp"],
        }
        self.assertEqual(compare_repo_integrity(before, after_same)["mutation_status"], "NO_CHANGE")
        self.assertEqual(
            compare_repo_integrity(before, after_dirty)["mutation_status"], "INTEGRITY_CHECK_FAILED"
        )

    def test_TSM_01_to_06_state_machine_and_no_collapse(self):
        # Valid chain
        self.assertTrue(validate_transition("NONE", "MODEL_OUTPUT"))
        self.assertTrue(validate_transition("MODEL_OUTPUT", "ACTION_PROPOSED"))
        self.assertTrue(validate_transition("ACTION_PROPOSED", "ACTION_AUTHORIZED"))
        self.assertTrue(validate_transition("ACTION_AUTHORIZED", "ACTION_EXECUTED"))
        self.assertTrue(validate_transition("ACTION_EXECUTED", "EFFECT_OBSERVED"))
        self.assertTrue(validate_transition("EFFECT_OBSERVED", "EVIDENCE_RECORDED"))
        # Illegal skips
        self.assertFalse(validate_transition("MODEL_OUTPUT", "ACTION_EXECUTED"))
        self.assertFalse(validate_transition("ACTION_PROPOSED", "EFFECT_OBSERVED"))
        self.assertFalse(validate_transition("ACTION_AUTHORIZED", "EVIDENCE_RECORDED"))

    @unittest.skipUnless(
        Draft202012Validator is not None,
        "dependência jsonschema ausente; execute via `uv run` com o grupo dev ou workflow dedicado para validar schemas Draft 2020-12",
    )
    def test_TSM_06_schema_rejects_collapsed_status_fields(self):
        # Schema rejects collapsed status fields
        with open(os.path.join(HERE, "state-machine-event-v1.schema.json"), encoding="utf-8") as f:
            v = Draft202012Validator(json.load(f))
        bad_event = {
            "event_id": "e1",
            "from_state": "NONE",
            "to_state": "MODEL_OUTPUT",
            "timestamp_utc": "2026-12-26T19:00:00Z",
            "actor": "mock",
            "success": True,
        }
        self.assertFalse(v.is_valid(bad_event))


if __name__ == "__main__":
    unittest.main()
