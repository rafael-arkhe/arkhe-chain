import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parents[1]))
from generality_pilot import digest, schedule, summarize
from run_pilot import execute_fixture
from tool_broker import BudgetExceeded, ToolBroker


class BrokerTests(unittest.TestCase):
    def setUp(self):
        self.limits = {"max_tokens": 10, "max_tool_calls": 2, "max_wall_clock": 10}

    def test_real_worker_and_tool_cap(self):
        broker = ToolBroker(self.limits, {"x": 7})
        self.assertEqual(broker.call("lookup", {"key": "x"}), 7)
        self.assertEqual(broker.call("add", {"values": [2, 3]}), 5)
        with self.assertRaises(BudgetExceeded) as error:
            broker.call("add", {"values": []})
        self.assertEqual(error.exception.reason, "tool_limit")
        self.assertEqual(broker.usage()["tool_calls"], 2)
        with self.assertRaises(BudgetExceeded):
            broker.finish()

    def test_reservation_blocks_before_model_call(self):
        broker = ToolBroker(self.limits)
        broker.reserve_tokens(8)
        with self.assertRaises(BudgetExceeded):
            broker.reserve_tokens(3)
        self.assertEqual(broker.usage()["tokens"], 8)

    def test_settlement_is_single_use(self):
        broker = ToolBroker(self.limits)
        grant = broker.reserve_tokens(8)
        broker.settle_tokens(grant, 5)
        with self.assertRaises(ValueError):
            broker.settle_tokens(grant, 1)
        self.assertEqual(broker.finish()["tokens"], 5)

    def test_unsettled_grant_prevents_success(self):
        broker = ToolBroker(self.limits)
        broker.reserve_tokens(8)
        with self.assertRaises(RuntimeError):
            broker.finish()

    def test_overrun_keeps_actual_cost(self):
        broker = ToolBroker(self.limits)
        grant = broker.reserve_tokens(8)
        with self.assertRaises(BudgetExceeded):
            broker.settle_tokens(grant, 12)
        self.assertEqual(broker.usage()["tokens"], 12)

    def test_deadline_and_terminal_close(self):
        now = [0]
        broker = ToolBroker(self.limits, clock=lambda: now[0])
        now[0] = 10
        with self.assertRaises(BudgetExceeded) as error:
            broker.call("add", {"values": []})
        self.assertEqual(error.exception.reason, "timeout")
        closed = ToolBroker(self.limits)
        closed.finish()
        with self.assertRaises(RuntimeError):
            closed.reserve_tokens(1)

    def test_tools_cannot_read_other_broker_data(self):
        first = ToolBroker(self.limits, {"private": 42})
        second = ToolBroker(self.limits)
        self.assertEqual(first.call("lookup", {"key": "private"}), 42)
        with self.assertRaises(ValueError):
            second.call("lookup", {"key": "private"})

    def test_bad_limits(self):
        for bad in (True, -1, 1.5):
            with self.assertRaises(ValueError):
                ToolBroker({**self.limits, "max_tokens": bad})

    def test_settle_tokens_rejects_boolean_and_non_integer_grants(self):
        broker = ToolBroker(self.limits)
        grant_zero = broker.reserve_tokens(4)
        grant_one = broker.reserve_tokens(4)
        self.assertEqual(grant_zero, 0)
        self.assertEqual(grant_one, 1)
        for bad_grant in (False, True, 0.0, 1.0, -1, "0", None):
            with self.assertRaises(ValueError):
                broker.settle_tokens(bad_grant, 1)
        # Neither grant 0 nor grant 1 may be settled by coerced keys.
        self.assertEqual(broker.usage()["reserved_tokens"], 8)
        broker.settle_tokens(grant_zero, 2)
        broker.settle_tokens(grant_one, 3)
        self.assertEqual(broker.finish()["tokens"], 5)

    def test_strict_printable_str_and_loopback_url_helpers(self):
        import tool_broker

        self.assertEqual(
            tool_broker.strict_printable_str("amd-sev-snp-1.0", "tcb"), "amd-sev-snp-1.0"
        )
        for bad in (
            "",
            "   ",
            " lead",
            "trail ",
            "a\nb",
            "a\rb",
            "a\tb",
            "a\x00b",
            "a\u200bb",
            "e\u0301",
            123,
            None,
            "x" * 257,
        ):
            with self.assertRaises(ValueError):
                tool_broker.strict_printable_str(bad, "field")

        self.assertEqual(
            tool_broker.strict_loopback_http_url("http://127.0.0.1:11434/"),
            "http://127.0.0.1:11434",
        )
        self.assertEqual(
            tool_broker.strict_loopback_http_url("http://localhost:11434"),
            "http://localhost:11434",
        )
        self.assertEqual(
            tool_broker.strict_loopback_http_url("http://[::1]:11434"),
            "http://[::1]:11434",
        )
        for bad_url in (
            None,
            123,
            "",
            "http://127.0.0.1:11434\r\n",
            "http://127.0.0.1:11434\t",
            " http://127.0.0.1:11434",
            "http://127.0.0.1:11434 /",
            "http://@127.0.0.1:11434",
            "http://:@127.0.0.1:11434",
            "http://127.0.0.1:11434?",
            "http://127.0.0.1:11434#",
            "http://127.0.0.1:0",
            "http://127.0.0.1:65536",
            "http://127.0.0.1:abc",
            "http://127.0.0.1:",
            "https://127.0.0.1:11434",
            "http://example.com:11434",
            "http://127.0.0.1:11434/api",
        ):
            with self.assertRaises(ValueError):
                tool_broker.strict_loopback_http_url(bad_url)

    def test_strict_https_or_loopback_url_contract(self):
        import tool_broker

        for good_url in (
            "https://kms.example/sign",
            "https://kms.example:8443/v1/sign",
            "https://tsa.example/rfc3161",
            "https://127.0.0.1:8443/sign",
            "https://[::1]:8443/sign",
            "http://127.0.0.1:8080/sign",
            "http://localhost:8080/sign",
            "http://[::1]:8080/sign",
            "http://localhost",
        ):
            with self.subTest(good_url=good_url):
                self.assertEqual(
                    tool_broker.strict_https_or_loopback_url(good_url, "endpoint"),
                    good_url,
                )

        for bad_url in (
            None,
            123,
            "",
            "   ",
            " https://kms.example/sign",
            "https://kms.example/sign ",
            "https://kms.example/sign\r\nX-Injected: 1",
            "https://kms.example/sign\n",
            "https://kms.example/sign\t",
            "https://kms.example/sign\x00",
            "https://kms.example/sign\u200b",
            "https://kms.example/cafe\u0301",
            "https://kms.example/a b",
            "https://",
            "https:///sign",
            "https://:443/sign",
            "ftp://kms.example/sign",
            "file:///etc/passwd",
            "https://kms.example:",
            "https://kms.example:0/sign",
            "https://kms.example:65536/sign",
            "https://kms.example:abc/sign",
            "https://user:pass@kms.example/sign",
            "https://@kms.example/sign",
            "http://127.0.0.1@evil.example/sign",
            "http://user@127.0.0.1:8080/sign",
            "http://:@localhost:8080/sign",
            "http://kms.example/sign",
            "http://127.0.0.1.evil.example/sign",
            "http://localhost.evil.example/sign",
            "http://[::1].evil.example/sign",
            "http://127.0.0.2:8080/sign",
            "http://0.0.0.0:8080/sign",
            "http://127.0.0.1\\@evil.example/sign",
            "http://[::1/sign",
        ):
            with self.subTest(bad_url=bad_url):
                with self.assertRaises(ValueError):
                    tool_broker.strict_https_or_loopback_url(bad_url, "endpoint")

    def test_settle_tokens_rejects_boolean_grants_and_preserves_reservation(self):
        broker = ToolBroker(self.limits)
        grant_zero = broker.reserve_tokens(5)
        grant_one = broker.reserve_tokens(3)
        self.assertEqual(grant_zero, 0)
        self.assertEqual(grant_one, 1)
        with self.assertRaises(ValueError):
            broker.settle_tokens(False, 5)
        self.assertEqual(broker.usage()["reserved_tokens"], 8)
        with self.assertRaises(ValueError):
            broker.settle_tokens(True, 1)
        self.assertEqual(broker.usage()["reserved_tokens"], 8)
        broker.settle_tokens(grant_zero, 5)
        broker.settle_tokens(grant_one, 1)
        self.assertEqual(broker.finish()["tokens"], 6)

    def test_parse_strict_json_f01_contract(self):
        import tool_broker

        self.assertEqual(
            tool_broker.parse_strict_json('{"a": 1, "b": "caf\\u00e9", "c": [true, null]}'),
            {"a": 1, "b": "café", "c": [True, None]},
        )
        self.assertEqual(
            tool_broker.parse_strict_json(b'{"ok": true, "n": 1.25}'),
            {"ok": True, "n": 1.25},
        )
        for bad_payload in (
            None,
            123,
            {},
            b'{"a": "\xff"}',
            '{"x": NaN}',
            '{"x": Infinity}',
            '{"x": -Infinity}',
            '{"x": 1e309}',
            '{"x": -1e309}',
            '{"a": 1, "a": 2}',
            '{"caf\\u00e9": 1, "cafe\\u0301": 2}',
            '{"café": 1, "cafe\u0301": 2}',
            '{"a": "\\ud800"}',
            '["\\udfff"]',
            '{"\\ud800": 1}',
            '{"a": "\ud800"}',
        ):
            with self.subTest(payload=bad_payload):
                with self.assertRaises(ValueError):
                    tool_broker.parse_strict_json(bad_payload)


class RunnerTests(unittest.TestCase):
    def setUp(self):
        self.tasks = [
            {
                "id": "f1",
                "axis": "E1",
                "expected": 5,
                "fixture_steps": [{"tool": "add", "arguments": {"values": [2, 3]}}],
            }
        ]
        self.agenda = {
            "tasks_sha256": digest(self.tasks),
            "seed": 12,
            "schedule": schedule(self.tasks, 12),
        }
        self.limits = {"max_tokens": 0, "max_tool_calls": 1, "max_wall_clock": 10}

    def test_executed_fixture_all_arms_and_schedule(self):
        records, report = execute_fixture(self.tasks, self.agenda, self.limits)
        self.assertEqual(len(records), 3)
        self.assertTrue(all(r["status"] == "SUCCESS" for r in records))
        self.assertTrue(all(r["tokens"] == 0 for r in records))
        self.assertEqual(report["phase"], "fixture")
        self.assertEqual(report["schedule_seed"], 12)
        self.assertEqual(report["schedule_validation"], "MATCHED_RECORD_ORDER")
        self.assertFalse(report["capability_demonstrated"])

    def test_order_tampering_rejected(self):
        records, _ = execute_fixture(self.tasks, self.agenda, self.limits)
        with self.assertRaises(ValueError):
            summarize(self.tasks, records[::-1], agenda=self.agenda)

    def test_independent_arm_budgets(self):
        records, report = execute_fixture(
            self.tasks, self.agenda, {**self.limits, "max_tool_calls": 0}
        )
        self.assertTrue(all(r["reason"] == "tool_limit" for r in records))
        self.assertTrue(
            all(
                report["axes"]["E1"]["arms"][a]["capacity_denominator"] == 1
                for a in ("A", "B", "C")
            )
        )

    def test_altered_seed_rejected(self):
        with self.assertRaises(ValueError):
            execute_fixture(self.tasks, {**self.agenda, "tasks_sha256": "wrong"}, self.limits)


if __name__ == "__main__":
    unittest.main()
