import importlib.util
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

spec = importlib.util.spec_from_file_location(
    "pilot", Path(__file__).resolve().parents[1] / "scripts/cognitive_pilot.py"
)
pilot = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pilot)


class PilotTests(unittest.TestCase):
    def test_rejects_external_and_credentialed_endpoints(self):
        for url in [
            "https://example.org/v1",
            "http://localhost:80/v1",
            "http://user:secret@127.0.0.1:80/v1",
            "http://127.0.0.1:80/v1?key=x",
            "http://127.0.0.1/v1",
        ]:
            with self.subTest(url=url), self.assertRaises(ValueError):
                pilot.validate_endpoint(url)

    def test_fixed_balanced_protocol(self):
        cases = list(pilot.cases())
        self.assertEqual(len(cases), 18)
        self.assertEqual(len({c["id"] for c in cases}), 18)
        for condition in ["explicit_rule", "examples", "transfer"]:
            self.assertEqual(sum(c["condition"] == condition for c in cases), 6)

    def test_labels_are_not_serialized_into_requests(self):
        for case in pilot.cases():
            request = pilot.payload(case, "test-model")
            changed = dict(case, expected="SECRET_GOLD_LABEL")
            self.assertEqual(request, pilot.payload(changed, "test-model"))
            self.assertEqual(request["max_tokens"], 128)
            self.assertEqual(request["temperature"], 0)

    def test_truncation_and_explanations_are_not_repaired(self):
        self.assertTrue(pilot.correct_answer(" 11\n", "stop", "11"))
        for answer, finish in [
            ("11", "length"),
            ("answer: 11", "stop"),
            ("<think>reason</think>11", "stop"),
            ("12", "stop"),
        ]:
            self.assertFalse(pilot.correct_answer(answer, finish, "11"))

    def test_transport_errors_remain_in_denominator(self):
        with tempfile.TemporaryDirectory() as root:
            root = Path(root)
            weights = root / "weights"
            binary = root / "server"
            weights.write_bytes(b"synthetic unit fixture, not a model")
            binary.write_bytes(b"synthetic unit fixture, not a server")
            args = SimpleNamespace(
                endpoint="http://127.0.0.1:8087/v1",
                output=root / "output",
                weights=weights,
                model="unit-fixture",
                weights_sha256=pilot.digest(weights),
                server_binary=binary,
                server_sha256=pilot.digest(binary),
            )
            with (
                patch.object(
                    pilot, "identity", return_value={"commit": "fixture", "tree": "fixture"}
                ),
                patch.object(pilot, "infer", side_effect=TimeoutError("synthetic timeout")),
                patch("builtins.print"),
            ):
                self.assertEqual(pilot.run(args), 1)
            summary = json.loads((args.output / "summary.json").read_text())
            for score in summary["conditions"].values():
                self.assertEqual(score, {"correct": 0, "total": 6, "errors": 6})
            events = [
                json.loads(line)
                for line in (args.output / "attempts.jsonl").read_text().splitlines()
            ]
            self.assertEqual(sum(e["event"] == "started" for e in events), 18)
            self.assertEqual(sum(e["event"] == "finished" for e in events), 18)

    def test_bad_weights_prevent_network_calls(self):
        with tempfile.TemporaryDirectory() as root:
            weights = Path(root) / "weights"
            weights.write_bytes(b"fixture")
            args = SimpleNamespace(
                endpoint="http://127.0.0.1:8087/v1",
                output=Path(root) / "out",
                weights=weights,
                weights_sha256="0" * 64,
            )
            with (
                patch.object(pilot, "identity", return_value={}),
                patch.object(pilot, "infer") as infer,
            ):
                with self.assertRaisesRegex(ValueError, "weights SHA256 mismatch"):
                    pilot.run(args)
                infer.assert_not_called()

    def test_grammar_constrained_schema_and_zero_format_violations(self):
        for case in pilot.cases():
            req = pilot.payload(case, "pinned-model", grammar_constrained=True)
            self.assertEqual(req["response_format"]["type"], "json_schema")
            self.assertTrue(req["response_format"]["json_schema"]["strict"])
            self.assertEqual(
                req["response_format"]["json_schema"]["schema"],
                pilot.AFFINE_RESPONSE_SCHEMA,
            )
        self.assertTrue(
            pilot.correct_answer(
                '{"answer":11,"confidence_bps":9000}',
                "stop",
                "11",
                grammar_constrained=True,
            )
        )
        self.assertFalse(
            pilot.correct_answer(
                '<think>x</think>{"answer":11,"confidence_bps":9000}',
                "stop",
                "11",
                grammar_constrained=True,
            )
        )

    def test_end_to_end_grammar_constrained_pilot_with_rust_verifier(self):
        repo = Path(__file__).resolve().parents[1]
        verifier = repo / "target/debug/arkhe-eval-worker"
        with tempfile.TemporaryDirectory() as root:
            root = Path(root)
            weights = root / "weights"
            binary = root / "server"
            weights.write_bytes(b"pinned-model-weights-fixture")
            binary.write_bytes(b"pinned-server-binary-fixture")

            def mock_infer(_endpoint, request):
                prompt = request["messages"][1]["content"]
                # Deterministic lookup matching declared pilot cases
                matched = next(c for c in pilot.cases() if c["prompt"] == prompt)
                content = json.dumps(
                    {
                        "answer": int(matched["expected"]),
                        "confidence_bps": 9000,
                    }
                )
                return (
                    {"choices": [{"message": {"content": content}, "finish_reason": "stop"}]},
                    content,
                    "stop",
                )

            args = SimpleNamespace(
                endpoint="http://127.0.0.1:8087/v1",
                allow_remote_endpoint=False,
                grammar_constrained=True,
                model="qwen3-pinned",
                model_revision="23749fefcc72300e3a2ad315e1317431b06b590a",
                output=root / "output",
                weights=weights,
                weights_sha256=pilot.digest(weights),
                server_binary=binary,
                server_sha256=pilot.digest(binary),
                verifier_bin=verifier if verifier.exists() else None,
            )
            with (
                patch.object(
                    pilot, "identity", return_value={"commit": "pinned", "tree": "pinned"}
                ),
                patch.object(pilot, "infer", side_effect=mock_infer),
                patch("builtins.print"),
            ):
                self.assertEqual(pilot.run(args), 0)

            summary = json.loads((args.output / "summary.json").read_text())
            self.assertEqual(summary["model_capabilities"]["format_violations"], 0)
            self.assertEqual(summary["model_capabilities"]["calibration"]["samples"], 18)
            self.assertEqual(summary["model_capabilities"]["calibration"]["ece_bps"], 1000)
            for score in summary["conditions"].values():
                self.assertEqual(score, {"correct": 6, "total": 6, "errors": 0})
            if verifier.exists():
                self.assertTrue(summary["rust_verifier_guarantees"]["verifier_invoked"])
                self.assertEqual(len(summary["rust_verifier_guarantees"]["artifact_digests"]), 18)
                self.assertTrue(
                    all(
                        len(d) == 64
                        for d in summary["rust_verifier_guarantees"]["artifact_digests"]
                    )
                )

    def test_validate_structured_answer_and_infer_reject_duplicate_keys_and_nan_f01(self):
        duplicate_and_non_finite_answers = (
            '{"answer": 99, "answer": 11, "confidence_bps": 9000}',
            '{"answer": 11, "confidence_bps": 1000, "confidence_bps": 9000}',
            '{"answer": 999, "answer": 11, "confidence_bps": 0, "confidence_bps": 9000}',
            '{"answer": NaN, "confidence_bps": 9000}',
            '{"answer": 11, "confidence_bps": NaN}',
            '{"answer": 11, "confidence_bps": Infinity}',
            '{"answer": 11, "confidence_bps": -Infinity}',
        )
        for forged in duplicate_and_non_finite_answers:
            with self.subTest(structured_answer=forged):
                self.assertEqual(pilot.validate_structured_answer(forged), (False, None, None))
                self.assertFalse(
                    pilot.correct_answer(forged, "stop", "11", grammar_constrained=True)
                )

        class _FakeResponse:
            def __init__(self, payload_bytes: bytes):
                self._payload = payload_bytes

            def __enter__(self):
                return self

            def __exit__(self, exc_type, exc, tb):
                return False

            def read(self, _limit: int = -1) -> bytes:
                return self._payload

        class _FakeOpener:
            def __init__(self, payload_bytes: bytes):
                self._payload = payload_bytes

            def open(self, _req, timeout=60):
                return _FakeResponse(self._payload)

        bad_infer_payloads = (
            (
                b'{"choices": [{"message": {"content": "999"}, "finish_reason": "stop"}], '
                b'"choices": [{"message": {"content": "11"}, "finish_reason": "stop"}]}'
            ),
            b'{"choices": [{"message": {"content": "11"}, "finish_reason": "stop"}], "score": NaN}',
            (
                b'{"choices": [{"message": {"content": "11"}, "finish_reason": "stop"}], '
                b'"score": Infinity}'
            ),
        )
        for raw_payload in bad_infer_payloads:
            with (
                self.subTest(infer_payload=raw_payload),
                patch.object(
                    pilot.urllib.request,
                    "build_opener",
                    return_value=_FakeOpener(raw_payload),
                ),
                self.assertRaises(ValueError),
            ):
                pilot.infer("http://127.0.0.1:8087/v1", {"model": "unit-fixture"})

        for bad_float in (float("nan"), float("inf"), float("-inf")):
            with (
                self.subTest(bad_request_float=bad_float),
                patch.object(
                    pilot.urllib.request,
                    "build_opener",
                    return_value=_FakeOpener(
                        b'{"choices": [{"message": {"content": "11"}, "finish_reason": "stop"}]}'
                    ),
                ),
                self.assertRaises(ValueError),
            ):
                pilot.infer("http://127.0.0.1:8087/v1", {"temperature": bad_float})

        sample_case = next(pilot.cases())
        bad_worker_outputs = (
            '{"ready": true}\n{"response": {"verified": false}, "response": {"verified": true}}\n',
            '{"ready": true}\n{"response": {"verified": true, "score": NaN}}\n',
        )
        for worker_stdout in bad_worker_outputs:
            with (
                self.subTest(worker_stdout=worker_stdout),
                patch.object(
                    pilot.subprocess,
                    "run",
                    return_value=SimpleNamespace(stdout=worker_stdout),
                ),
                self.assertRaises(ValueError),
            ):
                pilot.verify_with_rust_worker(
                    Path("/bin/true"),
                    sample_case,
                    '{"answer": 11, "confidence_bps": 9000}',
                    "unit-fixture",
                    "rev-1",
                )

        with tempfile.TemporaryDirectory() as root_str:
            root = Path(root_str)
            weights = root / "weights"
            binary = root / "server"
            weights.write_bytes(b"synthetic unit fixture")
            binary.write_bytes(b"synthetic server fixture")

            def _make_args(out_name, *, grammar_constrained=False):
                return SimpleNamespace(
                    endpoint="http://127.0.0.1:8087/v1",
                    allow_remote_endpoint=False,
                    grammar_constrained=grammar_constrained,
                    model="unit-fixture",
                    model_revision="rev-1",
                    output=root / out_name,
                    weights=weights,
                    weights_sha256=pilot.digest(weights),
                    server_binary=binary,
                    server_sha256=pilot.digest(binary),
                    verifier_bin=None,
                )

            # 1. manifest.json rejeita NaN
            with (
                patch.object(
                    pilot,
                    "identity",
                    return_value={"commit": float("nan"), "tree": "fixture"},
                ),
                patch("builtins.print"),
                self.assertRaises(ValueError),
            ):
                pilot.run(_make_args("out-manifest-nan"))

            # 2. attempts.jsonl rejeita Infinity
            with (
                patch.object(
                    pilot,
                    "identity",
                    return_value={"commit": "fixture", "tree": "fixture"},
                ),
                patch.object(
                    pilot,
                    "infer",
                    return_value=({"score": float("inf")}, "11", "stop"),
                ),
                patch("builtins.print"),
                self.assertRaises(ValueError),
            ):
                pilot.run(_make_args("out-attempts-inf"))

            # 3. summary.json rejeita NaN/Infinity
            with (
                patch.object(
                    pilot,
                    "identity",
                    return_value={"commit": "fixture", "tree": "fixture"},
                ),
                patch.object(
                    pilot,
                    "infer",
                    return_value=(
                        {
                            "choices": [
                                {"message": {"content": '{"answer": 11, "confidence_bps": 9000}'}}
                            ]
                        },
                        '{"answer": 11, "confidence_bps": 9000}',
                        "stop",
                    ),
                ),
                patch.object(
                    pilot,
                    "compute_calibration",
                    return_value={"samples": 18, "brier_score_ppm": float("nan"), "ece_bps": 0},
                ),
                patch("builtins.print"),
                self.assertRaises(ValueError),
            ):
                pilot.run(_make_args("out-summary-nan", grammar_constrained=True))


if __name__ == "__main__":
    unittest.main()
