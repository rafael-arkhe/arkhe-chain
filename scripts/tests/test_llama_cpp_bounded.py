import json
import subprocess
import sys
import unittest
from types import SimpleNamespace
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).parents[1]))
import llama_cpp_bounded as adapter
from tool_broker import ToolBroker, BudgetExceeded


class BoundedTests(unittest.TestCase):
    def setUp(self):
        self.config = {"model": "fixture", "model_digest": "a"*64, "context_tokens": 128}
        self.broker = ToolBroker({"max_tokens": 30, "max_tool_calls": 0, "max_wall_clock": 10})

    def process(self, payload):
        return subprocess.CompletedProcess([], 0, json.dumps(payload).encode(), b"")

    def completion(self, **usage):
        return {"choices": [{"text": "answer", "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 10, "completion_tokens": 2, "total_tokens": 12, **usage}}

    def test_exact_precheck_precedes_generation_and_settles_actual_cost(self):
        def runtime(*args, **kwargs):
            request = json.loads(kwargs["input"])
            if request["mode"] == "prepare":
                self.assertEqual(self.broker.usage()["reserved_tokens"], 0)
                return self.process({"prompt_tokens": 10})
            self.assertEqual(self.broker.usage()["reserved_tokens"], 30)
            self.assertEqual(request["expected_prompt_tokens"], 10)
            return self.process(self.completion())
        with patch.object(adapter.subprocess, "run", side_effect=runtime):
            result = adapter.generate(self.config, "prompt", self.broker, output_cap=20)
        self.assertEqual(result["total_token_cap"], "PRECHECK_AND_POSTCHECK")
        self.assertEqual(self.broker.finish()["tokens"], 12)

    def test_insufficient_budget_never_starts_inference(self):
        with patch.object(adapter.subprocess, "run", return_value=self.process({"prompt_tokens": 11})) as run:
            with self.assertRaises(BudgetExceeded):
                adapter.generate(self.config, "prompt", self.broker, output_cap=20)
        self.assertEqual(run.call_count, 1)

    def test_overrun_is_measured_terminal_and_output_is_diagnostic_only(self):
        with patch.object(adapter.subprocess, "run", side_effect=[self.process({"prompt_tokens": 10}),
                self.process(self.completion(completion_tokens=21, total_tokens=31))]):
            with self.assertRaises(BudgetExceeded) as error:
                adapter.generate(self.config, "prompt", self.broker, output_cap=20)
        self.assertEqual(self.broker.usage()["measured_tokens"], 31)
        self.assertEqual(error.exception.provider_observation["answer"], "answer")
        with self.assertRaises(BudgetExceeded): self.broker.finish()

    def test_missing_usage_and_timeout_keep_reservation(self):
        for completion in ({"choices": []}, subprocess.TimeoutExpired([], 1)):
            self.setUp()
            with patch.object(adapter.subprocess, "run", side_effect=[self.process({"prompt_tokens": 10}),
                    completion if isinstance(completion, Exception) else self.process(completion)]):
                with self.assertRaises((KeyError, BudgetExceeded)):
                    adapter.generate(self.config, "prompt", self.broker, output_cap=20)
            self.assertEqual(self.broker.usage()["reserved_tokens"], 30)

    def test_changed_tokenizer_count_and_inconsistent_totals_rejected(self):
        for usage in ({"prompt_tokens": 9, "total_tokens": 11}, {"total_tokens": 13}):
            self.setUp()
            with patch.object(adapter.subprocess, "run", side_effect=[self.process({"prompt_tokens": 10}),
                    self.process(self.completion(**usage))]):
                with self.assertRaises(BudgetExceeded):
                    adapter.generate(self.config, "prompt", self.broker, output_cap=20)

    def test_unlimited_output_refused_before_worker(self):
        with patch.object(adapter.subprocess, "run") as run:
            with self.assertRaises(ValueError): adapter.generate(self.config, "prompt", self.broker, output_cap=0)
            run.assert_not_called()

    def test_runtime_receives_exact_tokens_and_positive_cap(self):
        class Model:
            def __init__(self): self.closed = False; self.request = None
            def tokenize(self, raw, **kwargs): return [1, 2, 3]
            def n_ctx(self): return 128
            def create_completion(self, **kwargs): self.request = kwargs; return {"done": True}
            def close(self): self.closed = True
        model = Model()
        package = SimpleNamespace(Llama=lambda **kwargs: model, LlamaGrammar=object)
        with patch.dict(sys.modules, {"llama_cpp": package}), \
             patch.object(adapter.importlib.metadata, "version", return_value="test"), \
             patch.object(adapter, "pinned_file", return_value=Path("fixture.gguf")):
            result = adapter.worker("generate", {**self.config, "runtime_version": "test"}, "prompt", 20,
                                    expected_prompt_tokens=3)
        self.assertEqual(result, {"done": True})
        self.assertEqual(model.request["prompt"], [1, 2, 3])
        self.assertEqual(model.request["max_tokens"], 20)
        self.assertTrue(model.closed)

    def test_runtime_rejects_tokenizer_drift_before_inference(self):
        from unittest.mock import Mock
        model = Mock()
        model.tokenize.return_value = [1, 2, 3]
        package = SimpleNamespace(Llama=lambda **kwargs: model, LlamaGrammar=object)
        with patch.dict(sys.modules, {"llama_cpp": package}), \
             patch.object(adapter.importlib.metadata, "version", return_value="test"), \
             patch.object(adapter, "pinned_file", return_value=Path("fixture.gguf")):
            with self.assertRaises(ValueError):
                adapter.worker("generate", {**self.config, "runtime_version": "test"}, "prompt", 20,
                               expected_prompt_tokens=4)
        model.create_completion.assert_not_called()
        model.close.assert_called_once()

    def test_weight_hash_is_checked_before_loading_model(self):
        import tempfile
        with tempfile.TemporaryDirectory() as temporary:
            path=Path(temporary)/"fixture.gguf"
            path.write_bytes(b"not a model")
            with self.assertRaises(ValueError):
                adapter.pinned_file({"model_path":str(path),"model_digest":"a"*64})

    def test_runtime_tuning_passes_threads_batch_and_gpu_layers_and_rejects_mismatches(self):
        captured = {}
        class Model:
            def tokenize(self, raw, **kwargs): return [1, 2, 3]
            def n_ctx(self): return 128
            def create_completion(self, **kwargs): return {"done": True}
            def close(self): pass
        def fake_llama(**kwargs):
            captured.update(kwargs)
            return Model()
        package = SimpleNamespace(Llama=fake_llama, LlamaGrammar=object)
        cfg = {**self.config, "runtime_version": "test", "n_threads": 6, "n_batch": 256, "n_gpu_layers": 24}
        with patch.dict(sys.modules, {"llama_cpp": package}), \
             patch.object(adapter.importlib.metadata, "version", return_value="test"), \
             patch.object(adapter, "pinned_file", return_value=Path("fixture.gguf")):
            adapter.worker("prepare", cfg, "prompt", 20, device_placement="gpu")
        self.assertEqual(captured["n_threads"], 6)
        self.assertEqual(captured["n_batch"], 256)
        self.assertEqual(captured["n_gpu_layers"], 24)

        # CPU placement with n_gpu_layers > 0 must fail before worker starts.
        with patch.object(adapter.subprocess, "run") as run:
            with self.assertRaises(ValueError):
                adapter.generate(cfg, "prompt", self.broker, output_cap=20, device_placement="cpu")
            run.assert_not_called()

        # GPU placement with n_gpu_layers == 0 must fail before worker starts.
        with patch.object(adapter.subprocess, "run") as run:
            with self.assertRaises(ValueError):
                adapter.generate(self.config, "prompt", self.broker, output_cap=20, device_placement="gpu")
            run.assert_not_called()

        # Non-positive n_threads or n_batch must fail before worker starts.
        for bad in ({"n_threads": 0}, {"n_batch": 0}):
            with patch.object(adapter.subprocess, "run") as run:
                with self.assertRaises(ValueError):
                    adapter.generate({**self.config, **bad}, "prompt", self.broker, output_cap=20)
                run.assert_not_called()

    def test_tee_profile_sizes_compute_and_emits_model_attestation(self):
        cfg = {
            **self.config,
            "n_threads": 4,
            "tee_profile": {"platform": "amd-sev-snp", "measurement_pcr": "b" * 64},
        }
        with patch.object(adapter.subprocess, "run", side_effect=[
            self.process({"prompt_tokens": 10}),
            self.process(self.completion()),
        ]):
            result = adapter.generate(cfg, "prompt", self.broker, output_cap=20, device_placement="confidential_gpu")
        self.assertEqual(result["identity_trust"], "TEE_ATTESTED_GGUF_SHA256")
        self.assertEqual(result["model_attestation"], "VERIFIED_TEE_REMOTE_ATTESTATION")
        self.assertEqual(result["compute_profile"]["n_threads"], 4)
        self.assertEqual(result["compute_profile"]["n_gpu_layers"], -1)
        self.assertEqual(self.broker.usage()["reserved_tokens"], 0)

    def test_confidential_gpu_without_tee_profile_is_rejected(self):
        with self.assertRaises(ValueError):
            adapter.generate(self.config, "prompt", self.broker, output_cap=20, device_placement="confidential_gpu")


if __name__ == "__main__": unittest.main()
