import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).parents[1]))
import ollama
import ollama_arm_a as adapter
from tool_broker import BudgetExceeded, ToolBroker

launcher = ollama


class AdapterTests(unittest.TestCase):
    def setUp(self):
        self.config = {
            "base_url": "http://127.0.0.1:11434",
            "model": "test:latest",
            "model_digest": "abc",
            "context_tokens": 4096,
        }
        self.broker = ToolBroker({"max_tokens": 100, "max_tool_calls": 0, "max_wall_clock": 10})

    def process(self, **overrides):
        response = {
            "done": True,
            "done_reason": "stop",
            "response": "4",
            "prompt_eval_count": 10,
            "eval_count": 2,
            **overrides,
        }
        return subprocess.CompletedProcess(
            [],
            0,
            json.dumps(
                {
                    "provider_response": response,
                    "request_sha256": "request",
                    "sampling": {
                        "num_predict": 20,
                        "temperature": adapter.SAMPLING_TEMPERATURE,
                        "seed": adapter.SAMPLING_SEED,
                        "num_ctx": 4096,
                    },
                }
            ).encode(),
            b"",
        )

    def test_strict_total_refused_without_request(self):
        with patch.object(adapter.subprocess, "run") as run:
            with self.assertRaises(adapter.UnsupportedBudget):
                adapter.generate(self.config, "2+2", self.broker)
            run.assert_not_called()
        self.assertEqual(self.broker.usage()["tokens"], 0)

    def test_provider_usage_settled_host_side(self):
        with patch.object(adapter.subprocess, "run", return_value=self.process()):
            result = adapter.generate(
                self.config, "2+2", self.broker, output_cap=20, require_hard_total_cap=False
            )
        self.assertEqual(self.broker.finish()["tokens"], 12)
        self.assertEqual(result["total_token_cap"], "POSTCHECK_ONLY")

    def test_reservation_exists_before_provider_worker_starts_and_grant_zero_is_id(self):
        def worker(*args, **kwargs):
            usage = self.broker.usage()
            self.assertEqual(usage["reserved_tokens"], 100)
            self.assertEqual(
                self.broker.events[0], {"event": "tokens_reserved", "grant": 0, "upper_bound": 100}
            )
            return self.process()

        with patch.object(adapter.subprocess, "run", side_effect=worker):
            adapter.generate(
                self.config, "prompt", self.broker, output_cap=20, require_hard_total_cap=False
            )
        self.assertEqual(self.broker.finish()["tokens"], 12)

    def test_post_generation_model_digest_drift_is_rejected(self):
        tags = {"models": [{"name": "test:latest", "digest": "abc"}]}
        changed = {"models": [{"name": "test:latest", "digest": "different"}]}
        with patch.object(
            adapter, "request_json", side_effect=[tags, {"done": True}, changed]
        ) as request:
            with self.assertRaises(ValueError):
                adapter.provider_worker(self.config, "prompt", 20, 1)
        self.assertEqual(request.call_count, 3)

    def test_missing_usage_is_not_zero(self):
        process = self.process()
        envelope = json.loads(process.stdout)
        del envelope["provider_response"]["eval_count"]
        process.stdout = json.dumps(envelope).encode()
        with patch.object(adapter.subprocess, "run", return_value=process):
            with self.assertRaises(KeyError):
                adapter.generate(
                    self.config, "2+2", self.broker, output_cap=20, require_hard_total_cap=False
                )
        self.assertEqual(self.broker.usage()["reserved_tokens"], 100)

    def test_total_overrun_preserves_measured_cost(self):
        with patch.object(
            adapter.subprocess, "run", return_value=self.process(prompt_eval_count=101)
        ):
            with self.assertRaises(BudgetExceeded):
                adapter.generate(
                    self.config, "2+2", self.broker, output_cap=20, require_hard_total_cap=False
                )
        self.assertEqual(self.broker.usage()["measured_tokens"], 103)

    def test_timeout_keeps_unknown_usage_reserved(self):
        with patch.object(adapter.subprocess, "run", side_effect=subprocess.TimeoutExpired([], 1)):
            with self.assertRaises(BudgetExceeded) as error:
                adapter.generate(
                    self.config, "2+2", self.broker, output_cap=20, require_hard_total_cap=False
                )
        self.assertEqual(error.exception.reason, "timeout")
        self.assertEqual(self.broker.usage()["measured_tokens"], 0)
        self.assertEqual(self.broker.usage()["reserved_tokens"], 100)

    def test_output_limit_is_failure_even_with_text(self):
        with patch.object(
            adapter.subprocess, "run", return_value=self.process(done_reason="length")
        ):
            with self.assertRaises(BudgetExceeded) as error:
                adapter.generate(
                    self.config, "2+2", self.broker, output_cap=20, require_hard_total_cap=False
                )
        self.assertEqual(
            error.exception.provider_observation["provider_response"]["done_reason"], "length"
        )
        with self.assertRaises(BudgetExceeded):
            self.broker.finish()

    def test_worker_caps_provider_and_pins_before_and_after(self):
        tags = {"models": [{"name": "test:latest", "digest": "abc"}]}
        response = {"done": True, "response": "4", "prompt_eval_count": 10, "eval_count": 2}
        with patch.object(adapter, "request_json", side_effect=[tags, response, tags]) as request:
            envelope = adapter.provider_worker(self.config, "2+2", 20, 1)
        self.assertEqual(request.call_args_list[1].args[2]["options"]["num_predict"], 20)
        self.assertEqual(request.call_args_list[1].args[2]["prompt"], "2+2")
        self.assertFalse(request.call_args_list[1].args[2]["raw"])
        self.assertFalse(envelope["raw_prompt"])
        self.assertEqual(request.call_count, 3)
        self.assertEqual(envelope["provider_response"], response)

    def test_worker_passes_system_role_without_raw_mode(self):
        tags = {"models": [{"name": "test:latest", "digest": "abc"}]}
        response = {"done": True, "response": "4", "prompt_eval_count": 10, "eval_count": 2}
        with patch.object(adapter, "request_json", side_effect=[tags, response, tags]) as request:
            adapter.provider_worker(self.config, "2+2", 20, 1, system="You are a verifier.")
        sent = request.call_args_list[1].args[2]
        self.assertFalse(sent["raw"])
        self.assertEqual(sent["system"], "You are a verifier.")

    def test_response_format_is_sent_to_provider(self):
        tags = {"models": [{"name": "test:latest", "digest": "abc"}]}
        result = {"done": True, "response": "{}", "prompt_eval_count": 1, "eval_count": 1}
        schema = {"type": "object"}
        with patch.object(adapter, "request_json", side_effect=[tags, result, tags]) as request:
            adapter.provider_worker(self.config, "prompt", 20, 1, response_format=schema)
        self.assertEqual(request.call_args_list[1].args[2]["format"], schema)

    def test_default_placement_omits_num_gpu(self):
        tags = {"models": [{"name": "test:latest", "digest": "abc"}]}
        response = {"done": True, "response": "4", "prompt_eval_count": 10, "eval_count": 2}
        with patch.object(adapter, "request_json", side_effect=[tags, response, tags]) as request:
            adapter.provider_worker(self.config, "2+2", 20, 1)
        self.assertNotIn("num_gpu", request.call_args_list[1].args[2]["options"])

    def test_cpu_placement_requests_num_gpu_zero_and_is_recorded(self):
        tags = {"models": [{"name": "test:latest", "digest": "abc"}]}
        response = {"done": True, "response": "4", "prompt_eval_count": 10, "eval_count": 2}
        with patch.object(adapter, "request_json", side_effect=[tags, response, tags]) as request:
            adapter.provider_worker(self.config, "2+2", 20, 1, device_placement="cpu")
        self.assertEqual(request.call_args_list[1].args[2]["options"]["num_gpu"], 0)
        with patch.object(adapter.subprocess, "run", return_value=self.process()):
            result = adapter.generate(
                self.config,
                "2+2",
                self.broker,
                output_cap=20,
                require_hard_total_cap=False,
                device_placement="cpu",
            )
        self.assertEqual(result["device_placement_requested"], "cpu")

    def test_unknown_placement_rejected_before_generation(self):
        tags = {"models": [{"name": "test:latest", "digest": "abc"}]}
        with patch.object(adapter, "request_json", return_value=tags):
            with self.assertRaises(ValueError):
                adapter.provider_worker(self.config, "2+2", 20, 1, device_placement="gpu-max")
        with self.assertRaises(ValueError):
            adapter.generate(
                self.config,
                "2+2",
                self.broker,
                output_cap=20,
                require_hard_total_cap=False,
                device_placement="gpu-max",
            )
        self.assertEqual(self.broker.usage()["tokens"], 0)

    def test_token_meter_class_is_provider_reported(self):
        with patch.object(adapter.subprocess, "run", return_value=self.process()):
            result = adapter.generate(
                self.config, "2+2", self.broker, output_cap=20, require_hard_total_cap=False
            )
        self.assertEqual(result["token_meter_class"], "PROVIDER_REPORTED")

    def test_gpu_state_unavailable_is_recorded_not_fatal(self):
        with patch.object(adapter.subprocess, "run", side_effect=OSError):
            state = adapter.gpu_state()
        self.assertFalse(state["available"])
        self.assertEqual(state["source"], "nvidia-smi")
        self.assertEqual(state["gpus"], [])

    def test_gpu_state_parses_rows(self):
        process = subprocess.CompletedProcess([], 0, b"GPU0, 1404, 0\n", b"")
        with patch.object(adapter.subprocess, "run", return_value=process):
            state = adapter.gpu_state()
        self.assertTrue(state["available"])
        self.assertEqual(state["gpus"], ["GPU0, 1404, 0"])

    def test_manifest_check_accepts_match_and_rejects_drift(self):
        with patch.object(adapter.subprocess, "run", return_value=self.process()):
            result = adapter.generate(
                self.config, "2+2", self.broker, output_cap=20, require_hard_total_cap=False
            )
        manifest = {
            "config": self.config,
            "prompt_sha256": result["prompt_sha256"],
            "output_cap": 20,
            "device_placement_requested": "provider-default",
            "sampling": {
                "seed": adapter.SAMPLING_SEED,
                "temperature": adapter.SAMPLING_TEMPERATURE,
                "num_ctx": 4096,
            },
        }
        adapter.check_matches_manifest(result, manifest)
        for drift in (
            {"prompt_sha256": "x"},
            {"output_cap": 21},
            {"device_placement_requested": "cpu"},
            {"sampling": {"seed": 1, "temperature": 0, "num_ctx": 4096}},
        ):
            with self.assertRaises(adapter.ManifestMismatch):
                adapter.check_matches_manifest(result, {**manifest, **drift})

    def test_usage_boolean_rejected(self):
        with patch.object(adapter.subprocess, "run", return_value=self.process(eval_count=True)):
            with self.assertRaises(ValueError):
                adapter.generate(
                    self.config, "2+2", self.broker, output_cap=20, require_hard_total_cap=False
                )

    def test_pin_mismatch_prevents_generation(self):
        with patch.object(adapter, "request_json", return_value={"models": []}) as request:
            with self.assertRaises(ValueError):
                adapter.provider_worker(self.config, "2+2", 20, 1)
            self.assertEqual(request.call_count, 1)

    def test_loopback_only(self):
        for url in ("https://example.com", "http://127.0.0.1@evil.com", "http://localhost/path"):
            with self.assertRaises(ValueError):
                adapter.local_endpoint(url)

    def test_local_endpoint_rejects_control_chars_empty_userinfo_and_bad_ports(self):
        for bad_url in (
            None,
            123,
            "http://127.0.0.1:11434\r\n",
            "http://127.0.0.1:11434\t",
            "http://@127.0.0.1:11434",
            "http://127.0.0.1:11434?",
            "http://127.0.0.1:11434#",
            "http://127.0.0.1:0",
            "http://127.0.0.1:99999",
            "http://127.0.0.1:abc",
            "http://127.0.0.1:",
        ):
            with self.assertRaises(ValueError):
                adapter.local_endpoint(bad_url)

    def test_manifest_check_rejects_bool_coercion_non_printable_and_raw_prompt_truthy(self):
        with patch.object(adapter.subprocess, "run", return_value=self.process()):
            result = adapter.generate(
                self.config, "2+2", self.broker, output_cap=20, require_hard_total_cap=False
            )
        manifest = {
            "config": self.config,
            "prompt_sha256": result["prompt_sha256"],
            "output_cap": 20,
            "device_placement_requested": "provider-default",
            "sampling": {
                "seed": adapter.SAMPLING_SEED,
                "temperature": adapter.SAMPLING_TEMPERATURE,
                "num_ctx": 4096,
            },
        }
        # Truthy non-bool raw_prompt must be rejected by the prompt firewall.
        for bad_raw in (1, "true", "yes"):
            with self.assertRaises(adapter.ManifestMismatch):
                adapter.check_matches_manifest(
                    result,
                    {**manifest, "sampling": {**manifest["sampling"], "raw_prompt": bad_raw}},
                )
            with self.assertRaises(adapter.ManifestMismatch):
                adapter.check_matches_manifest({**result, "raw_prompt": bad_raw}, manifest)

        # Boolean False == 0 coercion in sampling fields must be rejected.
        with self.assertRaises(adapter.ManifestMismatch):
            adapter.check_matches_manifest(
                {**result, "sampling": {**result["sampling"], "temperature": False}}, manifest
            )
        with self.assertRaises(adapter.ManifestMismatch):
            adapter.check_matches_manifest(
                {
                    **result,
                    "device_placement_requested": "cpu",
                    "sampling": {**result["sampling"], "num_gpu": False},
                },
                {**manifest, "device_placement_requested": "cpu"},
            )

        # Unexpected response_format_sha256 in result must be rejected.
        with self.assertRaises(adapter.ManifestMismatch):
            adapter.check_matches_manifest({**result, "response_format_sha256": "abc"}, manifest)

        # Non-printable or empty model identifiers must be rejected even when equal.
        for bad_model in ("", "bad\nmodel", " lead", None):
            with self.assertRaises(adapter.ManifestMismatch):
                adapter.check_matches_manifest(
                    {**result, "model": bad_model},
                    {**manifest, "config": {**self.config, "model": bad_model}},
                )

    def test_local_endpoint_rejects_control_chars_whitespace_and_empty_userinfo(self):
        for bad_url in (
            "http://127.0.0.1:11434\r\nX-Injected: 1",
            "http://@127.0.0.1:11434",
            " http://127.0.0.1:11434 ",
            "http://127.0.0.1:11434\t",
        ):
            with self.subTest(bad_url=bad_url):
                with self.assertRaises(ValueError):
                    adapter.local_endpoint(bad_url)

    def test_manifest_check_rejects_non_false_raw_prompt_and_boolean_numeric_fields(self):
        with patch.object(adapter.subprocess, "run", return_value=self.process()):
            base_result = adapter.generate(
                self.config, "2+2", self.broker, output_cap=20, require_hard_total_cap=False
            )
        base_manifest = {
            "config": self.config,
            "prompt_sha256": base_result["prompt_sha256"],
            "output_cap": 20,
            "device_placement_requested": "provider-default",
            "sampling": {
                "seed": adapter.SAMPLING_SEED,
                "temperature": adapter.SAMPLING_TEMPERATURE,
                "num_ctx": 4096,
                "raw_prompt": False,
            },
        }
        for bad_raw in ("true", 1):
            with self.subTest(manifest_raw_prompt=bad_raw):
                bad_manifest = {
                    **base_manifest,
                    "sampling": {**base_manifest["sampling"], "raw_prompt": bad_raw},
                }
                with self.assertRaises(adapter.ManifestMismatch):
                    adapter.check_matches_manifest(base_result, bad_manifest)
            with self.subTest(result_raw_prompt=bad_raw):
                bad_result = {**base_result, "raw_prompt": bad_raw}
                with self.assertRaises(adapter.ManifestMismatch):
                    adapter.check_matches_manifest(bad_result, base_manifest)

        bool_cases = [
            (
                "temperature",
                {**base_result, "sampling": {**base_result["sampling"], "temperature": False}},
                base_manifest,
            ),
            (
                "seed",
                {**base_result, "sampling": {**base_result["sampling"], "seed": True}},
                {**base_manifest, "sampling": {**base_manifest["sampling"], "seed": 1}},
            ),
            (
                "num_gpu_cpu",
                {
                    **base_result,
                    "device_placement_requested": "cpu",
                    "sampling": {**base_result["sampling"], "num_gpu": False},
                },
                {**base_manifest, "device_placement_requested": "cpu"},
            ),
            (
                "num_gpu_default",
                {
                    **base_result,
                    "sampling": {**base_result["sampling"], "num_gpu": True},
                },
                base_manifest,
            ),
            (
                "num_ctx",
                {**base_result, "sampling": {**base_result["sampling"], "num_ctx": True}},
                {**base_manifest, "sampling": {**base_manifest["sampling"], "num_ctx": 1}},
            ),
            (
                "num_predict",
                {
                    **base_result,
                    "output_token_cap": 1,
                    "sampling": {**base_result["sampling"], "num_predict": True},
                },
                {**base_manifest, "output_cap": 1},
            ),
            (
                "output_token_cap",
                {
                    **base_result,
                    "output_token_cap": True,
                    "sampling": {**base_result["sampling"], "num_predict": 1},
                },
                {**base_manifest, "output_cap": 1},
            ),
        ]
        for label, result_case, manifest_case in bool_cases:
            with self.subTest(bool_field=label):
                with self.assertRaises(adapter.ManifestMismatch):
                    adapter.check_matches_manifest(result_case, manifest_case)

    def test_ollama_launcher_rejects_crlf_userinfo_path_and_non_strict_json(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            config_path = Path(tmpdir) / "ollama.json"

            # Valid loopback endpoint is normalized and returns matching SplitResult.
            config_path.write_text(
                json.dumps({"base_url": "http://127.0.0.1:11434/"}),
                encoding="utf-8",
            )
            endpoint, parsed = ollama.load_endpoint(config_path)
            self.assertEqual(endpoint, "http://127.0.0.1:11434")
            self.assertEqual(parsed.netloc, "127.0.0.1:11434")

            bad_urls = (
                "http://127.0.0.1:11434\r\nX-Injected: 1",
                "http://@127.0.0.1:11434",
                "http://user:pass@127.0.0.1:11434",
                "http://127.0.0.1:11434/evil?q=1",
            )
            for bad_url in bad_urls:
                with self.subTest(bad_url=bad_url):
                    config_path.write_text(
                        json.dumps({"base_url": bad_url}),
                        encoding="utf-8",
                    )
                    with self.assertRaises(ValueError):
                        ollama.load_endpoint(config_path)

            bad_json_payloads = (
                (
                    "duplicate_keys",
                    '{"base_url": "http://127.0.0.1:11434", "base_url": "http://127.0.0.1:11434"}',
                ),
                (
                    "nfc_key_collision",
                    '{"base_url": "http://127.0.0.1:11434", "\\u00e9": 1, "e\\u0301": 2}',
                ),
                (
                    "float_overflow_1e309",
                    '{"base_url": "http://127.0.0.1:11434", "timeout_seconds": 1e309}',
                ),
                (
                    "nan_constant",
                    '{"base_url": "http://127.0.0.1:11434", "timeout_seconds": NaN}',
                ),
                (
                    "infinity_constant",
                    '{"base_url": "http://127.0.0.1:11434", "timeout_seconds": Infinity}',
                ),
            )
            for label, payload in bad_json_payloads:
                with self.subTest(bad_json=label):
                    config_path.write_text(payload, encoding="utf-8")
                    with self.assertRaises(ValueError):
                        ollama.load_endpoint(config_path)

    def test_request_json_rejects_non_strict_f01_payloads(self):
        class _FakeResponse:
            def __init__(self, payload: bytes):
                self._payload = payload

            def __enter__(self):
                return self

            def __exit__(self, exc_type, exc, tb):
                return False

            def read(self, _limit: int = -1) -> bytes:
                return self._payload

        class _FakeOpener:
            def __init__(self, payload: bytes):
                self._payload = payload

            def open(self, _request, timeout=None):
                return _FakeResponse(self._payload)

        bad_payloads = (
            ("duplicate_key", b'{"done": true, "done": false}'),
            ("nan_constant", b'{"eval_count": NaN}'),
            ("infinity_constant", b'{"eval_count": Infinity}'),
            ("neg_infinity_constant", b'{"eval_count": -Infinity}'),
            ("float_overflow_1e309", b'{"eval_count": 1e309}'),
            ("nfc_collision", b'{"\\u00e9": 1, "e\\u0301": 2}'),
            ("lone_surrogate", b'{"response": "\\ud800"}'),
            ("lone_surrogate_nested", b'{"models": [{"name": "\\udfff"}]}'),
            ("lone_surrogate_key", b'{"\\ud800": "x"}'),
            ("invalid_utf8", b'\xff\xfe{"done": true}'),
        )
        for label, raw_bytes in bad_payloads:
            with self.subTest(case=label):
                with patch.object(
                    adapter.urllib.request, "build_opener", return_value=_FakeOpener(raw_bytes)
                ):
                    with self.assertRaises(ValueError):
                        adapter.request_json("http://127.0.0.1:11434", "/api/generate", None, 1)

    def test_main_rejects_non_strict_config_before_writing_manifest(self):
        bad_configs = (
            (
                "duplicate_model_key",
                b'{"base_url": "http://127.0.0.1:11434", "model": "good-model", '
                b'"model": "evil-model", "model_digest": "abc", "context_tokens": 4096}',
            ),
            (
                "nan_constant",
                b'{"base_url": "http://127.0.0.1:11434", "model": "good-model", '
                b'"model_digest": "abc", "context_tokens": 4096, "timeout_seconds": NaN}',
            ),
            (
                "float_overflow_1e309",
                b'{"base_url": "http://127.0.0.1:11434", "model": "good-model", '
                b'"model_digest": "abc", "context_tokens": 4096, "timeout_seconds": 1e309}',
            ),
            (
                "nfc_collision",
                b'{"base_url": "http://127.0.0.1:11434", "model": "good-model", '
                b'"model_digest": "abc", "context_tokens": 4096, "\\u00e9": 1, "e\\u0301": 2}',
            ),
            (
                "lone_surrogate",
                b'{"base_url": "http://127.0.0.1:11434", "model": "\\ud800", '
                b'"model_digest": "abc", "context_tokens": 4096}',
            ),
            (
                "invalid_utf8",
                b'\xff\xfe{"base_url": "http://127.0.0.1:11434"}',
            ),
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            prompt_path = tmp / "prompt.txt"
            prompt_path.write_text("2+2", encoding="utf-8")
            for label, raw_config in bad_configs:
                with self.subTest(case=label):
                    cfg_path = tmp / f"ollama_{label}.json"
                    cfg_path.write_bytes(raw_config)
                    out_dir = tmp / f"out_{label}"
                    argv = [
                        "ollama_arm_a.py",
                        "--config",
                        str(cfg_path),
                        "--prompt-file",
                        str(prompt_path),
                        "--output-dir",
                        str(out_dir),
                    ]
                    with patch.object(sys, "argv", argv):
                        with self.assertRaises(ValueError):
                            adapter.main()
                    self.assertFalse(out_dir.exists())
                    self.assertFalse((out_dir / "manifest.json").exists())

    def test_generate_rejects_non_strict_worker_envelope(self):
        bad_envelopes = (
            (
                "duplicate_key",
                b'{"provider_response": {"done": false, "done": true, "response": "4", '
                b'"prompt_eval_count": 10, "eval_count": 2}, "request_sha256": "req", "sampling": {}}',
            ),
            (
                "nan_constant",
                b'{"provider_response": {"done": true, "response": "4", '
                b'"prompt_eval_count": 10, "eval_count": 2, "extra_metric": NaN}, '
                b'"request_sha256": "req", "sampling": {}}',
            ),
            (
                "float_overflow_1e309",
                b'{"provider_response": {"done": true, "response": "4", '
                b'"prompt_eval_count": 10, "eval_count": 2, "extra_metric": 1e309}, '
                b'"request_sha256": "req", "sampling": {}}',
            ),
            (
                "nfc_collision",
                b'{"provider_response": {"done": true, "response": "4", '
                b'"prompt_eval_count": 10, "eval_count": 2, "\\u00e9": 1, "e\\u0301": 2}, '
                b'"request_sha256": "req", "sampling": {}}',
            ),
            (
                "lone_surrogate",
                b'{"provider_response": {"done": true, "response": "\\ud800", '
                b'"prompt_eval_count": 10, "eval_count": 2}, "request_sha256": "req", "sampling": {}}',
            ),
            (
                "invalid_utf8",
                b'\xff\xfe{"provider_response": {}}',
            ),
        )
        for label, raw_stdout in bad_envelopes:
            with self.subTest(case=label):
                broker = ToolBroker({"max_tokens": 100, "max_tool_calls": 0, "max_wall_clock": 10})
                proc = subprocess.CompletedProcess([], 0, raw_stdout, b"")
                with patch.object(adapter.subprocess, "run", return_value=proc):
                    with self.assertRaises(ValueError):
                        adapter.generate(
                            self.config,
                            "2+2",
                            broker,
                            output_cap=20,
                            require_hard_total_cap=False,
                        )

    def test_worker_cli_rejects_non_strict_stdin_payload(self):
        worker_script = str(Path(adapter.__file__).resolve())
        bad_inputs = (
            (
                "duplicate_key",
                b'{"config": {"base_url": "http://127.0.0.1:11434", "model": "good", '
                b'"model": "evil", "model_digest": "abc", "context_tokens": 4096}, '
                b'"prompt": "hi", "output_cap": 1, "timeout": 1}',
            ),
            (
                "nan_constant",
                b'{"config": {"base_url": "http://127.0.0.1:11434", "model": "good", '
                b'"model_digest": "abc", "context_tokens": 4096, "timeout_seconds": NaN}, '
                b'"prompt": "hi", "output_cap": 1, "timeout": 1}',
            ),
            (
                "float_overflow_1e309",
                b'{"config": {"base_url": "http://127.0.0.1:11434", "model": "good", '
                b'"model_digest": "abc", "context_tokens": 4096, "timeout_seconds": 1e309}, '
                b'"prompt": "hi", "output_cap": 1, "timeout": 1}',
            ),
            (
                "nfc_collision",
                b'{"config": {"base_url": "http://127.0.0.1:11434", "model": "good", '
                b'"model_digest": "abc", "context_tokens": 4096, "\\u00e9": 1, "e\\u0301": 2}, '
                b'"prompt": "hi", "output_cap": 1, "timeout": 1}',
            ),
            (
                "lone_surrogate",
                b'{"config": {"base_url": "http://127.0.0.1:11434", "model": "good", '
                b'"model_digest": "abc", "context_tokens": 4096}, '
                b'"prompt": "\\ud800", "output_cap": 1, "timeout": 1}',
            ),
            (
                "invalid_utf8",
                b'\xff\xfe{"prompt": "hi"}',
            ),
        )
        for label, raw_stdin in bad_inputs:
            with self.subTest(case=label):
                proc = subprocess.run(
                    [sys.executable, worker_script, "--worker"],
                    input=raw_stdin,
                    capture_output=True,
                    timeout=10,
                    check=False,
                )
                self.assertNotEqual(proc.returncode, 0)
                self.assertEqual(proc.stdout, b"")
                self.assertIn(b"ValueError", proc.stderr)


class LauncherTests(unittest.TestCase):
    def _write_config(self, directory, content, *, binary=False):
        path = Path(directory) / "ollama.json"
        if binary:
            path.write_bytes(content)
        else:
            path.write_text(content, encoding="utf-8")
        return path

    def test_load_config_accepts_canonical_repo_config_and_loopback_variants(self):
        repo_config = Path(__file__).parents[2] / "config" / "ollama.json"
        config, endpoint = launcher.load_config(repo_config)
        self.assertEqual(endpoint, "http://127.0.0.1:11434")
        self.assertIn("model", config)

        with tempfile.TemporaryDirectory() as tmpdir:
            for raw_url, expected in (
                ("http://127.0.0.1:11434/", "http://127.0.0.1:11434"),
                ("http://localhost:11434", "http://localhost:11434"),
                ("http://[::1]:11434/", "http://[::1]:11434"),
            ):
                with self.subTest(raw_url=raw_url):
                    cfg_path = self._write_config(tmpdir, json.dumps({"base_url": raw_url}))
                    _, parsed_endpoint = launcher.load_config(cfg_path)
                    self.assertEqual(parsed_endpoint, expected)

    def test_load_config_rejects_invalid_loopback_urls(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            for bad_url in (
                None,
                123,
                "",
                "https://127.0.0.1:11434",
                "http://example.com:11434",
                "http://127.0.0.1@evil.com",
                "http://@127.0.0.1:11434",
                "http://127.0.0.1:11434\r\n",
                "http://127.0.0.1:11434\t",
                " http://127.0.0.1:11434",
                "http://127.0.0.1:11434?",
                "http://127.0.0.1:11434#",
                "http://127.0.0.1:11434/api",
                "http://127.0.0.1:0",
                "http://127.0.0.1:65536",
                "http://127.0.0.1:abc",
                "http://127.0.0.1:",
            ):
                with self.subTest(bad_url=bad_url):
                    cfg_path = self._write_config(tmpdir, json.dumps({"base_url": bad_url}))
                    with self.assertRaises(ValueError):
                        launcher.load_config(cfg_path)

    def test_load_config_rejects_invalid_utf8_strict_json_and_unknown_keys(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            bad_utf8 = self._write_config(
                tmpdir, b'\xff\xfe{"base_url": "http://127.0.0.1"}', binary=True
            )
            with self.assertRaises(UnicodeDecodeError):
                launcher.load_config(bad_utf8)

            bad_payloads = (
                "{not-json",
                '["http://127.0.0.1:11434"]',
                '"http://127.0.0.1:11434"',
                "null",
                "{}",
                '{"base_url": "http://127.0.0.1:11434", "timeout_seconds": NaN}',
                '{"base_url": "http://127.0.0.1:11434", "timeout_seconds": Infinity}',
                '{"base_url": "http://127.0.0.1:11434", "timeout_seconds": -Infinity}',
                '{"base_url": "http://127.0.0.1:11434", "base_url": "http://localhost:11434"}',
                '{"base_url": "http://127.0.0.1:11434", "caf\\u00e9": 1, "cafe\\u0301": 2}',
                '{"base_url": "http://127.0.0.1:11434", "unexpected_key": true}',
                '{"base_url": "http://127.0.0.1:11434", "model": "\\ud800"}',
                '{"base_url": "http://127.0.0.1:11434", "model": "\\udfff"}',
                '{"base_url": "http://127.0.0.1:11434", "model": ["\\ud800"]}',
                '{"base_url": "http://127.0.0.1:11434", "model": {"nested": "\\ud800"}}',
            )
            for raw in bad_payloads:
                with self.subTest(raw=raw):
                    cfg_path = self._write_config(tmpdir, raw)
                    with self.assertRaises(ValueError):
                        launcher.load_config(cfg_path)

    def test_load_config_rejects_f01_strict_json_violations_including_lone_surrogate(self):
        bad_payloads = (
            ("lone_surrogate", '{"base_url": "http://127.0.0.1:11434", "model": "\\ud800"}'),
            (
                "duplicate_key",
                '{"base_url": "http://127.0.0.1:11434", "model": "good", "model": "evil"}',
            ),
            (
                "nfc_collision",
                '{"base_url": "http://127.0.0.1:11434", "\\u00e9": 1, "e\\u0301": 2}',
            ),
            ("nan_constant", '{"base_url": "http://127.0.0.1:11434", "timeout_seconds": NaN}'),
            (
                "float_overflow_1e309",
                '{"base_url": "http://127.0.0.1:11434", "timeout_seconds": 1e309}',
            ),
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            for label, raw in bad_payloads:
                with self.subTest(case=label):
                    cfg_path = self._write_config(tmpdir, raw)
                    with self.assertRaises(ValueError):
                        launcher.load_config(cfg_path)

    def test_resolve_ollama_executable_rejects_invalid_paths_and_non_executables(self):
        for bad_raw in (
            "",
            "   ",
            " /bin/sh ",
            "/usr/bin/ollama\x00",
            "/usr/bin/ollama\n",
            "/usr/bin/ollama\r",
            "/usr/bin/ollama\t",
            "\x1b/usr/bin/ollama",
            "ollama",
            "./ollama",
            "../ollama",
            123,
        ):
            with self.subTest(bad_raw=bad_raw):
                with self.assertRaises(ValueError):
                    launcher.resolve_ollama_executable(bad_raw)

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            missing = tmp / "missing-ollama"
            with self.assertRaises(FileNotFoundError):
                launcher.resolve_ollama_executable(str(missing))

            dangling = tmp / "dangling-ollama"
            dangling.symlink_to(missing)
            with self.assertRaises(FileNotFoundError):
                launcher.resolve_ollama_executable(str(dangling))

            with self.assertRaises(ValueError):
                launcher.resolve_ollama_executable(str(tmp))

            non_exec = tmp / "not-executable"
            non_exec.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            non_exec.chmod(0o644)
            if os.name != "nt":
                with self.assertRaises(ValueError):
                    launcher.resolve_ollama_executable(str(non_exec))

    def test_resolve_ollama_executable_supports_wrappers_and_symlinks(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            wrapper = tmp / "ollama-wrapper.sh"
            wrapper.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            wrapper.chmod(0o755)
            resolved_wrapper = launcher.resolve_ollama_executable(str(wrapper))
            self.assertEqual(resolved_wrapper, wrapper.resolve(strict=True))

            symlink = tmp / "ollama-link"
            symlink.symlink_to(wrapper)
            resolved_symlink = launcher.resolve_ollama_executable(str(symlink))
            self.assertEqual(resolved_symlink, wrapper.resolve(strict=True))

    def test_main_fails_closed_before_spawning_on_bad_config_or_executable(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            bad_cfg = self._write_config(
                tmpdir,
                json.dumps({"base_url": "http://127.0.0.1:11434", "extra": "nope"}),
            )
            with (
                patch.object(sys, "argv", ["ollama.py", "--config", str(bad_cfg), "status"]),
                patch.object(launcher.subprocess, "Popen") as popen,
                patch.object(launcher.subprocess, "run") as run,
            ):
                with self.assertRaises(ValueError):
                    launcher.main()
                popen.assert_not_called()
                run.assert_not_called()

            good_cfg = self._write_config(
                tmpdir, json.dumps({"base_url": "http://127.0.0.1:11434"})
            )
            with (
                patch.object(sys, "argv", ["ollama.py", "--config", str(good_cfg), "status"]),
                patch.object(launcher.urllib.request, "urlopen", side_effect=OSError("down")),
                patch.dict(os.environ, {"ARKHE_OLLAMA_EXE": "relative/ollama"}, clear=False),
                patch.object(launcher.subprocess, "Popen") as popen,
                patch.object(launcher.subprocess, "run") as run,
            ):
                with self.assertRaises(ValueError):
                    launcher.main()
                popen.assert_not_called()
                run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
