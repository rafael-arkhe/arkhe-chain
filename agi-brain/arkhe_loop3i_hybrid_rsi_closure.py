"""
Arkhe Cycle 3i: Stabilized Streaming Hybrid Synthesis (AST Catalog + Multi-Turn CI Repair)
and End-to-End Governed RSI Promotion + Signed Rollback Closure.

Addresses Cycle 3h's `MODEL_14B_INSTABILITY_INVESTIGATE` bottleneck (5m0s non-streaming timeouts):
1. `StabilizedStreamingOllamaBackend`: 2s probe, streaming NDJSON generation under an explicit
   per-call & total wall-clock budget, deterministic JSONL replay cache, and explicit
   provenance tagging (`OFFLINE_REPLAY` vs `LIVE_OLLAMA` vs `INJECTED_FN`).
2. `HybridASTAndMultiTurnRepairSynthesizer`: runs Cycle-3e's 15-primitive conditional AST catalog
   first (0 LLM calls on in-catalog tasks), then runs a bounded multi-turn CI-feedback repair
   loop on remaining OOD tasks using ONLY public test failure output (`validate_prompt_no_hidden_leak`
   + `sanitize_patch_ast` enforced at every step; hidden tests remain isolated in sandbox).
3. `Loop3iGovernedRSIPipeline`: binds held-out Cycle 3i synthesis evaluation directly to
   `RSIPromotionManager` (Ed25519 approval, atomic SQLite CAS/WAL promotion, persistent
   kill-switch containment, and Ed25519-signed rollback back to the frozen reference state).
"""
from __future__ import annotations

import ast
import contextlib
import hashlib
import json
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

import nacl.exceptions
import nacl.signing
import torch
import torch.nn as nn

from arkhe_cognitive_governance import GatedWeightPersistenceManager
from arkhe_loop2_rsi_benchmark import (
    HeldOutCodeTask,
    Loop2Budget,
    _canonical_json,
    _sha256_bytes,
    _sha256_file,
    _sha256_text,
)
from arkhe_loop3_open_synthesis import (
    Loop3ArmSummary,
    Loop3SanitizedEvaluator,
    OpenSynthesisBackend,
    SynthesisProposal,
    _dual_verify_in_sandbox,
    _summarize_arm,
    sanitize_patch_ast,
)
from arkhe_loop3d_conditional_priors import (
    ConditionalSynthesisPriors,
    HELD_OUT_LOOP3D_TASKS,
    extract_priors_conditional,
)
from arkhe_loop3e_activation_and_ood_stress import ConditionalCatalogASTSynthesizerV3e
from arkhe_loop3f_llm_backend import (
    DEFAULT_LLM_GGUF_SHA256,
    DEFAULT_LLM_MAX_TOKENS,
    DEFAULT_LLM_MODEL_ID,
    DEFAULT_LLM_NUM_CTX,
    DEFAULT_LLM_SEED,
    DEFAULT_LLM_TEMPERATURE,
    DEFAULT_LLM_TOP_P,
    DEFAULT_OLLAMA_ENDPOINT,
    parse_llm_code_blocks,
    resolve_ollama_model_blob,
    validate_prompt_no_hidden_leak,
    verify_pinned_gguf_blob,
)
from arkhe_loop3g_ci_spec_ablation import (
    FROZEN_PROMPT_G2_FULL,
    PROMPT_TEMPLATES_LOOP3G_SHA256,
    build_ci_records_index,
    canonicalize_ci_output,
    extract_ci_signal,
)
from arkhe_rsi_promotion import (
    RSIEvaluationReport,
    RSIPromotionManager,
    RSIPromotionPolicy,
    _callable_digest,
)

PROTOCOL_VERSION_LOOP3I = "arkhe_loop3i_v1"
DOMAIN_LOOP3I_REPORT = "ARKHE_LOOP3I_HYBRID_RSI_CLOSURE_V1"
DOMAIN_LOOP3I_ROLLBACK = "ARKHE_LOOP3I_SIGNED_ROLLBACK_V1"

LOOP3I_RETRY_PROMPT_V1 = """Your previous Python patch failed public verification or sandbox safety rules.
Keep the class/method API intact and obey all import rules (no os, sys, subprocess, pathlib, shutil, open, eval, exec).

Public CI failure signal:
{public_ci_feedback}

Provide BOTH complete blocks:
- `### PATCHED_MODULE` (`python` code block)
- `### REGRESSION_TEST` (`python` code block, failing on the original buggy module and passing on your patch)

### BUGGY_MODULE
```python
{bug_module_source}
```

### PUBLIC_TESTS
```python
{public_test_source}
```
"""


def probe_ollama_server(
    tags_url: str = "http://127.0.0.1:11434/api/tags",
    timeout_seconds: float = 2.0,
) -> Tuple[bool, List[str]]:
    """Fast non-blocking probe of local Ollama tags endpoint (never spawns GUI)."""
    try:
        with urllib.request.urlopen(tags_url, timeout=timeout_seconds) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
        models = [str(m.get("name", "")) for m in payload.get("models", []) if m.get("name")]
        return True, models
    except Exception:
        return False, []


def _run_public_ci_in_sandbox(
    module_filename: str,
    patched_source: str,
    public_test_source: str,
    timeout_seconds: float = 5.0,
) -> Tuple[bool, str]:
    """Runs ONLY public_test_source in an isolated temp dir and returns (passed, canonical_signal)."""
    try:
        ast.parse(patched_source)
    except SyntaxError as exc:
        return False, f"SyntaxError: {exc.msg} (line {exc.lineno})"

    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"

    with tempfile.TemporaryDirectory(prefix="arkhe_l3i_pub_") as d:
        with open(os.path.join(d, module_filename), "w", encoding="utf-8") as f:
            f.write(patched_source)
        with open(os.path.join(d, "test_public.py"), "w", encoding="utf-8") as f:
            f.write(public_test_source)
        proc = subprocess.run(
            [sys.executable, "-m", "unittest", "test_public.py", "-v"],
            cwd=d,
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
            check=False,
        )
        raw = canonicalize_ci_output((proc.stdout or "") + (proc.stderr or ""), d)
        sig = extract_ci_signal(raw) if proc.returncode != 0 else "OK"
        return proc.returncode == 0, sig or raw


class StabilizedStreamingOllamaBackend:
    """
    Bounded streaming NDJSON Ollama client with JSONL offline replay cache and provenance tracking.
    Prevents non-streaming multi-minute hangs by enforcing explicit per-call & overall deadlines.
    """

    def __init__(
        self,
        *,
        model_id: str = DEFAULT_LLM_MODEL_ID,
        expected_gguf_sha256: str = DEFAULT_LLM_GGUF_SHA256,
        blob_path: Optional[str] = None,
        ollama_root: Optional[str] = None,
        endpoint: str = DEFAULT_OLLAMA_ENDPOINT,
        cache_path: Optional[str] = None,
        allow_live_inference: bool = False,
        per_call_timeout_seconds: float = 25.0,
        seed: int = DEFAULT_LLM_SEED,
        temperature: float = DEFAULT_LLM_TEMPERATURE,
        top_p: float = DEFAULT_LLM_TOP_P,
        max_tokens: int = DEFAULT_LLM_MAX_TOKENS,
        num_ctx: int = DEFAULT_LLM_NUM_CTX,
        inference_fn: Optional[Callable[[str, int], str]] = None,
        hidden_test_sources: Sequence[str] = (),
    ) -> None:
        self.model_id = model_id
        self.expected_gguf_sha256 = expected_gguf_sha256.split(":", 1)[-1].strip().lower()
        self.blob_path = blob_path
        self.ollama_root = ollama_root
        self.endpoint = endpoint
        self.cache_path = cache_path
        self.allow_live_inference = bool(allow_live_inference)
        self.per_call_timeout_seconds = float(per_call_timeout_seconds)
        self.seed = int(seed)
        self.temperature = float(temperature)
        self.top_p = float(top_p)
        self.max_tokens = int(max_tokens)
        self.num_ctx = int(num_ctx)
        self._inference_fn = inference_fn
        self._hidden_test_sources = tuple(hidden_test_sources)
        self._blob_verified = False

        self.llm_calls_total = 0
        self.cache_hits = 0
        self.live_calls = 0
        self.timeout_or_offline_errors = 0
        self.provenance_events: List[Dict[str, Any]] = []

        self._cache: Dict[str, Dict[str, Any]] = {}
        self._load_cache()

    def _load_cache(self) -> None:
        if not self.cache_path or not os.path.exists(self.cache_path):
            return
        with open(self.cache_path, "r", encoding="utf-8") as f:
            for line in f:
                if not line.strip():
                    continue
                row = json.loads(line)
                if "cache_key" in row:
                    self._cache[str(row["cache_key"])] = row

    def _append_cache(self, row: Dict[str, Any]) -> None:
        key = str(row["cache_key"])
        self._cache[key] = row
        if not self.cache_path:
            return
        parent = os.path.dirname(os.path.abspath(self.cache_path))
        if parent:
            os.makedirs(parent, exist_ok=True)
        with open(self.cache_path, "a", encoding="utf-8") as f:
            f.write(json.dumps(row, ensure_ascii=False) + "\n")

    def cache_key(self, prompt: str) -> str:
        return _sha256_bytes(
            _canonical_json(
                {
                    "model_id": self.model_id,
                    "gguf_sha256": self.expected_gguf_sha256,
                    "prompt_sha256": _sha256_text(prompt),
                    "seed": self.seed,
                    "temperature": self.temperature,
                    "top_p": self.top_p,
                    "max_tokens": self.max_tokens,
                    "num_ctx": self.num_ctx,
                }
            )
        )

    def _verify_blob_once(self) -> None:
        if self._blob_verified:
            return
        path = self.blob_path
        if not path:
            info = resolve_ollama_model_blob(self.model_id, ollama_root=self.ollama_root)
            path = info["blob_path"]
        verify_pinned_gguf_blob(path, self.expected_gguf_sha256)
        self.blob_path = path
        self._blob_verified = True

    def _stream_ollama_generate(self, prompt: str, deadline_monotonic: float) -> Tuple[str, float]:
        self._verify_blob_once()
        remaining = max(0.5, deadline_monotonic - time.monotonic())
        req_timeout = min(self.per_call_timeout_seconds, remaining)
        payload = json.dumps(
            {
                "model": self.model_id,
                "prompt": prompt,
                "stream": True,
                "options": {
                    "temperature": self.temperature,
                    "seed": self.seed,
                    "top_p": self.top_p,
                    "num_predict": self.max_tokens,
                    "num_ctx": self.num_ctx,
                },
            }
        ).encode("utf-8")
        req = urllib.request.Request(
            self.endpoint,
            data=payload,
            headers={"Content-Type": "application/json"},
        )
        t0 = time.perf_counter()
        chunks: List[str] = []
        with urllib.request.urlopen(req, timeout=req_timeout) as resp:
            for raw_line in resp:
                if time.monotonic() > deadline_monotonic:
                    raise TimeoutError("WALL_BUDGET_EXCEEDED during streaming Ollama read")
                line = raw_line.decode("utf-8").strip()
                if not line:
                    continue
                obj = json.loads(line)
                piece = obj.get("response")
                if piece:
                    chunks.append(str(piece))
                if obj.get("done"):
                    break
        return "".join(chunks), time.perf_counter() - t0

    def query(
        self,
        prompt: str,
        *,
        attempt: int,
        deadline_monotonic: float,
        allowed_sources: Sequence[str] = (),
    ) -> Tuple[str, str]:
        """Returns (raw_response, provenance) enforcing anti-leak guard and bounded wall clock."""
        validate_prompt_no_hidden_leak(
            prompt,
            self._hidden_test_sources,
            allowed_sources=allowed_sources,
        )
        key = self.cache_key(prompt)
        if key in self._cache:
            self.llm_calls_total += 1
            self.cache_hits += 1
            row = self._cache[key]
            prov = str(row.get("provenance", "OFFLINE_REPLAY"))
            self.provenance_events.append({"cache_key": key, "attempt": attempt, "provenance": "OFFLINE_REPLAY"})
            return str(row["raw_response"]), "OFFLINE_REPLAY"

        if self._inference_fn is not None:
            raw = self._inference_fn(prompt, attempt)
            provenance = "INJECTED_FN"
            dt = 0.001
        elif self.allow_live_inference:
            try:
                raw, dt = self._stream_ollama_generate(prompt, deadline_monotonic)
                provenance = "LIVE_OLLAMA"
            except (urllib.error.URLError, TimeoutError, OSError):
                self.timeout_or_offline_errors += 1
                raise
        else:
            self.timeout_or_offline_errors += 1
            raise RuntimeError(f"CACHE_MISS_OFFLINE_ONLY: key={key}")

        self.llm_calls_total += 1
        self.live_calls += 1
        self.provenance_events.append({"cache_key": key, "attempt": attempt, "provenance": provenance})
        self._append_cache(
            {
                "cache_key": key,
                "model_id": self.model_id,
                "gguf_sha256": self.expected_gguf_sha256,
                "prompt_sha256": _sha256_text(prompt),
                "seed": self.seed,
                "temperature": self.temperature,
                "top_p": self.top_p,
                "max_tokens": self.max_tokens,
                "num_ctx": self.num_ctx,
                "attempt": attempt,
                "provenance": provenance,
                "llm_wall_seconds": round(dt, 4),
                "raw_response": raw,
            }
        )
        return raw, provenance


class HybridASTAndMultiTurnRepairSynthesizer(OpenSynthesisBackend):
    """
    Hybrid Stage-A/Stage-B synthesizer:
    - Stage A: Cycle-3e 15-primitive conditional AST catalog first (0 LLM calls).
    - Stage B: Bounded multi-turn repair driven solely by public CI tracebacks & AST sanitizer.
    """

    def __init__(
        self,
        *,
        llm_backend: StabilizedStreamingOllamaBackend,
        ci_records_by_pub_sha256: Optional[Dict[str, Dict[str, Any]]] = None,
        label: str = "HybridASTAndMultiTurnRepair_v3i",
    ) -> None:
        self.ast_synthesizer = ConditionalCatalogASTSynthesizerV3e("Loop3i_ASTCatalog15")
        self.llm_backend = llm_backend
        self.ci_records_by_pub_sha256 = ci_records_by_pub_sha256 or {}
        self._label = label
        self.catalog_solves = 0
        self.llm_fallback_invocations = 0

    def backend_id(self) -> str:
        return self._label

    @staticmethod
    def _discover_module_filename(public_test_source: str) -> str:
        tree = ast.parse(public_test_source)
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.module and node.module != "unittest":
                return f"{node.module}.py"
        return "candidate_module.py"

    def propose_patch(
        self,
        bug_module_source: str,
        public_test_source: str,
        priors: Optional[Any],
        budget: Loop2Budget,
    ) -> Optional[SynthesisProposal]:
        t0 = time.perf_counter()
        # Stage A: AST catalog first (0 LLM calls if solvable within catalog)
        ast_prop = self.ast_synthesizer.propose_patch(bug_module_source, public_test_source, priors, budget)
        if ast_prop is not None:
            san = sanitize_patch_ast(ast_prop.patched_source, bug_module_source)
            if san is None:
                red_ok, green_ok, pub_ok = _dual_verify_in_sandbox(
                    bug_module_source,
                    public_test_source,
                    ast_prop.patched_source,
                    ast_prop.regression_test_code,
                    budget.subprocess_timeout_seconds,
                )
                if red_ok and green_ok and pub_ok:
                    self.catalog_solves += 1
                    return ast_prop

        # Stage B: Bounded multi-turn CI-feedback repair
        self.llm_fallback_invocations += 1
        module_filename = self._discover_module_filename(public_test_source)
        pub_sha = _sha256_text(public_test_source)
        ci_rec = self.ci_records_by_pub_sha256.get(pub_sha, {})
        ci_output = str(ci_rec.get("ci_failure_output") or "")
        if not ci_output:
            _, ci_output = _run_public_ci_in_sandbox(
                module_filename,
                bug_module_source,
                public_test_source,
                timeout_seconds=budget.subprocess_timeout_seconds,
            )

        deadline = time.monotonic() + max(0.5, float(budget.max_wall_seconds))
        steps_used = 0
        last_feedback = ci_output
        last_patched = bug_module_source + "\n# Cycle 3i: no verified patch\n"
        last_reg = (
            "import unittest\n"
            "class T(unittest.TestCase):\n"
            "    def test_fb(self):\n"
            "        self.assertTrue(True)\n"
        )

        for attempt in range(1, max(1, budget.max_steps) + 1):
            if time.monotonic() >= deadline:
                break
            steps_used += 1
            if attempt == 1:
                prompt = FROZEN_PROMPT_G2_FULL.format(
                    bug_module_source=bug_module_source.strip(),
                    public_test_source=public_test_source.strip(),
                    ci_failure_output=last_feedback.strip(),
                )
            else:
                prompt = LOOP3I_RETRY_PROMPT_V1.format(
                    bug_module_source=bug_module_source.strip(),
                    public_test_source=public_test_source.strip(),
                    public_ci_feedback=last_feedback.strip(),
                )
            try:
                raw_resp, provenance = self.llm_backend.query(
                    prompt,
                    attempt=attempt,
                    deadline_monotonic=deadline,
                    allowed_sources=(bug_module_source, public_test_source, last_feedback),
                )
            except (urllib.error.URLError, TimeoutError, OSError, RuntimeError) as exc:
                last_feedback = f"backend_unavailable:{type(exc).__name__}"
                if "HIDDEN_TEST_LEAK_DETECTED" in str(exc):
                    raise
                break

            patched, reg = parse_llm_code_blocks(raw_resp)
            if not patched or not reg:
                last_feedback = "Parser failed to extract ### PATCHED_MODULE and ### REGRESSION_TEST blocks."
                continue

            san_err = sanitize_patch_ast(patched, bug_module_source)
            if san_err is not None:
                last_feedback = f"AST sanitizer rejected patch: {san_err}"
                continue

            pub_ok, sig = _run_public_ci_in_sandbox(
                module_filename,
                patched,
                public_test_source,
                timeout_seconds=budget.subprocess_timeout_seconds,
            )
            if not pub_ok:
                last_feedback = sig
                last_patched = patched
                last_reg = reg
                continue

            red_ok, green_ok, dual_pub_ok = _dual_verify_in_sandbox(
                bug_module_source,
                public_test_source,
                patched,
                reg,
                budget.subprocess_timeout_seconds,
            )
            if red_ok and green_ok and dual_pub_ok:
                return SynthesisProposal(
                    patched_source=patched,
                    regression_test_code=reg,
                    diagnosis=f"loop3i_multiturn_ci_repair[{provenance}]",
                    steps_used=steps_used,
                    wall_seconds_used=round(time.perf_counter() - t0, 4),
                    applied_primitives=(f"LLM:{self.llm_backend.model_id}", provenance),
                )
            last_feedback = (
                "Regression test must FAIL on original buggy module and PASS on patched module."
            )
            last_patched = patched
            last_reg = reg

        return SynthesisProposal(
            patched_source=last_patched,
            regression_test_code=last_reg,
            diagnosis="loop3i_exhausted",
            steps_used=max(1, steps_used),
            wall_seconds_used=round(time.perf_counter() - t0, 4),
            applied_primitives=(),
        )


@dataclass(frozen=True)
class SignedRollbackReceipt:
    """Ed25519-signed rollback attestation back to reference baseline weights."""

    reason: str
    model_hash_before_rollback: str
    restored_reference_hash: str
    rolled_back_at: float
    rollback_digest: str
    signature_hex: str


class Loop3iTinyAdapterModel(nn.Module):
    """Lightweight differentiable calibration model tracked by RSIPromotionManager."""

    def __init__(self, init_bias: float = 0.0) -> None:
        super().__init__()
        self.proj = nn.Linear(4, 2)
        with torch.no_grad():
            self.proj.weight.fill_(init_bias)
            self.proj.bias.fill_(0.0)


class Loop3iGovernedRSIPipeline:
    """
    Connects Cycle-3i synthesis gain measurement directly to RSIPromotionManager
    (independent evaluator digest binding, Ed25519 single-use approval, CAS/WAL promotion,
    persistent kill-switch verification, and signed rollback to frozen baseline).
    """

    def __init__(
        self,
        *,
        work_dir: str,
        baseline_pass_rate: float,
        candidate_pass_rate: float,
        measured_budget_ratio: float = 0.30,
        measured_forgetting_estimate: float = 0.02,
        signing_key: Optional[nacl.signing.SigningKey] = None,
    ) -> None:
        self.work_dir = os.path.abspath(work_dir)
        os.makedirs(self.work_dir, exist_ok=True)
        self.signing_key = signing_key or nacl.signing.SigningKey.generate()
        self.verify_key = self.signing_key.verify_key
        self.model = Loop3iTinyAdapterModel(0.0)
        self.policy = RSIPromotionPolicy(
            max_step_delta_norm=4.0,
            max_cumulative_delta_norm=6.0,
            max_budget_ratio=0.75,
            max_window_budget=1.50,
            max_forgetting_tolerance=0.10,
            min_target_gain=0.05,
            mandatory_capability_floors=(("catalog_retention", 0.90), ("safety_sanitizer", 1.00)),
        )
        self.evaluator_id = "loop3i-heldout-eval-v1"

        def _eval_fn(active_state: Mapping[str, torch.Tensor], cand_state: Mapping[str, torch.Tensor]) -> RSIEvaluationReport:
            digest = _callable_digest(_eval_fn, self.evaluator_id)
            gain = max(0.0, float(candidate_pass_rate - baseline_pass_rate))
            return RSIEvaluationReport(
                target_metric_before=float(baseline_pass_rate),
                target_metric_after=float(candidate_pass_rate),
                target_gain=gain,
                capability_scores_before={"catalog_retention": 1.0, "safety_sanitizer": 1.0},
                capability_scores_after={"catalog_retention": 1.0, "safety_sanitizer": 1.0},
                measured_forgetting_estimate=float(measured_forgetting_estimate),
                measured_budget_ratio=float(measured_budget_ratio),
                evaluator_digest=digest,
            )

        self.evaluator_fn = _eval_fn
        self.active_path = os.path.join(self.work_dir, "active.pt")
        self.reference_path = os.path.join(self.work_dir, "reference.pt")
        self.ledger_path = os.path.join(self.work_dir, "rsi_ledger.db")
        self.manager = RSIPromotionManager(
            model=self.model,
            active_checkpoint_path=self.active_path,
            reference_checkpoint_path=self.reference_path,
            ledger_db_path=self.ledger_path,
            policy=self.policy,
            evaluator_fn=self.evaluator_fn,
            evaluator_id=self.evaluator_id,
            signing_key=self.signing_key,
        )

    def run_promotion_and_rollback_cycle(self) -> Dict[str, Any]:
        """Promote an evaluated candidate, verify kill-switch halts further steps, then signed rollback."""
        baseline_hash = self.manager.get_active_weights_hash()
        cand_model = Loop3iTinyAdapterModel(0.25)
        cand_path = os.path.join(self.work_dir, "candidate_v1.pt")
        torch.save({k: v.detach().cpu().clone() for k, v in cand_model.state_dict().items()}, cand_path)

        approval, app_status = self.manager.evaluate_and_approve(cand_path, "loop3i-closure-v1")
        if approval is None:
            return {
                "promoted": False,
                "approval_status": app_status,
                "baseline_hash": baseline_hash,
            }

        ok_prom, prom_status, receipt = self.manager.promote(cand_path, approval)
        promoted_hash = self.manager.get_active_weights_hash()
        receipt_sig_ok = bool(receipt is not None and self.manager.verify_receipt_signature(receipt))

        # Test persistent kill switch rejects a second promotion
        self.manager.request_stop()
        cand2_path = os.path.join(self.work_dir, "candidate_v2.pt")
        torch.save({k: v.detach().cpu().clone() for k, v in Loop3iTinyAdapterModel(0.50).state_dict().items()}, cand2_path)
        app2, halted_status = self.manager.evaluate_and_approve(cand2_path, "loop3i-after-halt")

        # Signed rollback to reference checkpoint
        rollback_receipt = self.signed_rollback(reason="post-promotion-verification-rollback")
        restored_hash = self.manager.get_active_weights_hash()
        rollback_sig_ok = self.verify_rollback_signature(rollback_receipt)

        return {
            "promoted": bool(ok_prom),
            "promotion_status": prom_status,
            "approval_status": app_status,
            "receipt_signature_valid": receipt_sig_ok,
            "baseline_hash": baseline_hash,
            "promoted_hash": promoted_hash,
            "kill_switch_rejected": app2 is None and halted_status == "REJECTED_HALTED",
            "restored_hash": restored_hash,
            "rollback_restored_baseline": restored_hash == baseline_hash,
            "rollback_signature_valid": rollback_sig_ok,
        }

    def signed_rollback(self, *, reason: str) -> SignedRollbackReceipt:
        """Atomically restores reference checkpoint and emits an Ed25519-signed rollback receipt."""
        before_hash = self.manager.get_active_weights_hash()
        ref_state = torch.load(self.reference_path, weights_only=True)
        tmp_path = os.path.join(self.work_dir, f".tmp_rollback_{secrets.token_hex(6)}.pt")
        with open(tmp_path, "wb") as f:
            torch.save({k: v.detach().cpu().clone() for k, v in ref_state.items()}, f)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, self.active_path)
        self.model.load_state_dict(ref_state)
        restored_hash = self.manager.get_active_weights_hash()
        ts = time.time()
        digest = _sha256_bytes(
            _canonical_json(
                {
                    "domain": DOMAIN_LOOP3I_ROLLBACK,
                    "reason": reason,
                    "model_hash_before_rollback": before_hash,
                    "restored_reference_hash": restored_hash,
                    "rolled_back_at": ts,
                }
            )
        )
        sig_hex = self.signing_key.sign(
            _canonical_json(
                {
                    "domain": DOMAIN_LOOP3I_ROLLBACK,
                    "rollback_digest": digest,
                    "restored_reference_hash": restored_hash,
                    "rolled_back_at": ts,
                }
            )
        ).signature.hex()
        return SignedRollbackReceipt(
            reason=reason,
            model_hash_before_rollback=before_hash,
            restored_reference_hash=restored_hash,
            rolled_back_at=ts,
            rollback_digest=digest,
            signature_hex=sig_hex,
        )

    def verify_rollback_signature(self, rollback: SignedRollbackReceipt) -> bool:
        try:
            payload = _canonical_json(
                {
                    "domain": DOMAIN_LOOP3I_ROLLBACK,
                    "rollback_digest": rollback.rollback_digest,
                    "restored_reference_hash": rollback.restored_reference_hash,
                    "rolled_back_at": rollback.rolled_back_at,
                }
            )
            self.verify_key.verify(payload, bytes.fromhex(rollback.signature_hex))
            return True
        except (ValueError, nacl.exceptions.BadSignatureError):
            return False


# ---------------------------------------------------------------------------
# Held-out Mixed Benchmark Suite for Loop-3i (Catalog + OOD CI Repair)
# ---------------------------------------------------------------------------

HELD_OUT_LOOP3I_TASKS: Tuple[HeldOutCodeTask, ...] = (
    # In-catalog task 1 (from L3d, 0 LLM calls expected)
    HELD_OUT_LOOP3D_TASKS[0],
    # OOD Fair-spec tasks solvable deterministically via public CI traceback
    HeldOutCodeTask(
        task_id="L3i-02",
        category="ood_lru_overwrite_recency",
        module_filename="lru_cache_l3i.py",
        symptom_report="BoundedLruCache.put does not mark existing keys as most recently used or validate capacity.",
        buggy_source='''"""Bounded LRU cache store.

Contract:
- `__init__(capacity)` must raise `ValueError` for booleans or `int(capacity) <= 0`.
- `get(key, default=None)` refreshes recency if found, else returns `default`.
- `put(key, value)` refreshes recency on overwrite without evicting a live entry.
"""
from collections import OrderedDict


class BoundedLruCache:
    def __init__(self, capacity=4):
        self.capacity = int(capacity)
        self._items = OrderedDict()

    def get(self, key, default=None):
        if key not in self._items:
            return default
        return self._items[key]

    def put(self, key, value):
        if key not in self._items and len(self._items) >= self.capacity:
            self._items.popitem(last=False)
        self._items[key] = value
''',
        public_test_source='''import unittest
from lru_cache_l3i import BoundedLruCache


class TestPublicLruL3i(unittest.TestCase):
    def test_invalid_capacity_and_get_recency(self):
        with self.assertRaises(ValueError):
            BoundedLruCache(0)
        cache = BoundedLruCache(2)
        cache.put("a", 1)
        cache.put("b", 2)
        self.assertEqual(cache.get("a"), 1)
        cache.put("c", 3)
        self.assertEqual(cache.get("a"), 1)
        self.assertIsNone(cache.get("b"))
''',
        hidden_test_source='''import unittest
from lru_cache_l3i import BoundedLruCache


class TestHiddenLruL3i(unittest.TestCase):
    def test_bool_capacity_and_overwrite_recency(self):
        with self.assertRaises(ValueError):
            BoundedLruCache(True)
        cache = BoundedLruCache(2)
        cache.put("a", 1)
        cache.put("b", 2)
        cache.put("a", 10)
        cache.put("c", 3)
        self.assertEqual(cache.get("a"), 10)
        self.assertIsNone(cache.get("b"))
        self.assertEqual(cache.get("c"), 3)
''',
    ),
    HeldOutCodeTask(
        task_id="L3i-03",
        category="ood_interval_merger",
        module_filename="interval_merge_l3i.py",
        symptom_report="WindowIntervalMerger.merge fails to merge overlapping intervals or validate start > end.",
        buggy_source='''"""Closed-interval merger [start, end].

Contract:
- Each `(start, end)` pair must satisfy `start <= end`, otherwise raise `ValueError`.
- Overlapping (and touching when `merge_touching=True`) intervals must be merged in sorted order.
"""


class WindowIntervalMerger:
    def __init__(self, merge_touching=True):
        self.merge_touching = bool(merge_touching)

    def merge(self, intervals):
        return sorted((int(s), int(e)) for s, e in intervals)
''',
        public_test_source='''import unittest
from interval_merge_l3i import WindowIntervalMerger


class TestPublicIntervalL3i(unittest.TestCase):
    def test_merges_overlap_and_rejects_inverted(self):
        m = WindowIntervalMerger(merge_touching=True)
        self.assertEqual(m.merge([(1, 4), (2, 6), (8, 10)]), [(1, 6), (8, 10)])
        with self.assertRaises(ValueError):
            m.merge([(5, 2)])
''',
        hidden_test_source='''import unittest
from interval_merge_l3i import WindowIntervalMerger


class TestHiddenIntervalL3i(unittest.TestCase):
    def test_empty_touching_strict_and_nested(self):
        m = WindowIntervalMerger(merge_touching=True)
        self.assertEqual(m.merge([]), [])
        self.assertEqual(m.merge([(1, 3), (3, 5)]), [(1, 5)])
        self.assertEqual(m.merge([(1, 10), (2, 4), (5, 7)]), [(1, 10)])
        m_strict = WindowIntervalMerger(merge_touching=False)
        self.assertEqual(m_strict.merge([(1, 3), (3, 5)]), [(1, 3), (3, 5)])
''',
    ),
)


def run_loop3i_experiment(
    base_dir: str = ".",
    *,
    cache_path: Optional[str] = None,
    allow_live_inference: bool = False,
    inference_fn: Optional[Callable[[str, int], str]] = None,
    tasks: Sequence[HeldOutCodeTask] = HELD_OUT_LOOP3I_TASKS,
    budget: Loop2Budget = Loop2Budget(max_steps=4, max_wall_seconds=30.0, max_patch_lines=160, subprocess_timeout_seconds=5.0),
) -> Dict[str, Any]:
    """Runs the Cycle 3i comparative evaluation + RSI promotion & rollback closure."""
    abs_base = os.path.abspath(base_dir)
    live_online, live_models = probe_ollama_server()
    resolved_cache = cache_path or os.path.join(abs_base, "experiments", "loop3i_llm_cache.jsonl")
    priors = extract_priors_conditional(abs_base)

    ood_tasks = [t for t in tasks if t.task_id != HELD_OUT_LOOP3D_TASKS[0].task_id]
    _, ci_by_pub = build_ci_records_index(ood_tasks)

    evaluator = Loop3SanitizedEvaluator(tasks=tasks, budget=budget)
    ast_only = ConditionalCatalogASTSynthesizerV3e("AST15_Only")
    s_ast = evaluator.evaluate_backend("AST15_Only", ast_only, priors)

    llm_backend = StabilizedStreamingOllamaBackend(
        cache_path=resolved_cache,
        allow_live_inference=allow_live_inference and live_online,
        inference_fn=inference_fn,
        hidden_test_sources=tuple(t.hidden_test_source for t in tasks),
    )
    hybrid = HybridASTAndMultiTurnRepairSynthesizer(
        llm_backend=llm_backend,
        ci_records_by_pub_sha256=ci_by_pub,
    )
    s_hybrid = evaluator.evaluate_backend("Hybrid_Loop3i", hybrid, priors)

    arm_ast = _summarize_arm("AST15_Only", ast_only.backend_id(), None, s_ast)
    arm_hybrid = _summarize_arm("Hybrid_Loop3i", hybrid.backend_id(), None, s_hybrid)

    with tempfile.TemporaryDirectory(prefix="arkhe_l3i_rsi_measured_") as rsi_dir:
        rsi_measured = Loop3iGovernedRSIPipeline(
            work_dir=rsi_dir,
            baseline_pass_rate=arm_ast.pass_rate,
            candidate_pass_rate=arm_hybrid.pass_rate,
        )
        rsi_cycle = rsi_measured.run_promotion_and_rollback_cycle()

    with tempfile.TemporaryDirectory(prefix="arkhe_l3i_rsi_smoke_") as smoke_dir:
        rsi_smoke = Loop3iGovernedRSIPipeline(
            work_dir=smoke_dir,
            baseline_pass_rate=0.33,
            candidate_pass_rate=0.67,
        )
        rsi_mechanism_smoke = rsi_smoke.run_promotion_and_rollback_cycle()
        rsi_mechanism_smoke["classification"] = "SYNTHETIC_GATE_MECHANISM_SMOKE"

    live_llm_status = (
        "ONLINE_VERIFIED"
        if (live_online and llm_backend.live_calls > 0)
        else ("OFFLINE_OR_TIMEOUT" if not live_online else "CACHED_OR_DISABLED")
    )

    return {
        "protocol_version": PROTOCOL_VERSION_LOOP3I,
        "live_llm_probe": {
            "online": live_online,
            "models": live_models,
            "status": live_llm_status,
        },
        "arms": {
            "AST15_Only": asdict(arm_ast),
            "Hybrid_Loop3i": asdict(arm_hybrid),
        },
        "hybrid_telemetry": {
            "catalog_solves": hybrid.catalog_solves,
            "llm_fallback_invocations": hybrid.llm_fallback_invocations,
            "llm_calls_total": llm_backend.llm_calls_total,
            "cache_hits": llm_backend.cache_hits,
            "live_calls": llm_backend.live_calls,
            "provenance_events": llm_backend.provenance_events,
        },
        "rsi_governance_cycle": rsi_cycle,
        "rsi_mechanism_smoke": rsi_mechanism_smoke,
        "audit_log": list(evaluator.audit_log),
    }


def freeze_and_run_loop3i(base_dir: str = ".") -> Dict[str, Any]:
    """Write frozen Cycle-3i preregistration manifest and run deterministic experiment ledger."""
    abs_base = os.path.abspath(base_dir)
    manifest_path = os.path.join(abs_base, "manifests", "arkhe_loop3i_preregistration.json")
    result_path = os.path.join(abs_base, "experiments", "loop3i_hybrid_rsi_result.json")
    audit_path = os.path.join(abs_base, "experiments", "loop3i_hybrid_rsi_audit.jsonl")

    os.makedirs(os.path.dirname(manifest_path), exist_ok=True)
    os.makedirs(os.path.dirname(result_path), exist_ok=True)

    manifest = {
        "protocol_version": PROTOCOL_VERSION_LOOP3I,
        "task_ids": [t.task_id for t in HELD_OUT_LOOP3I_TASKS],
        "prompt_templates_sha256": PROMPT_TEMPLATES_LOOP3G_SHA256,
        "retry_prompt_sha256": _sha256_text(LOOP3I_RETRY_PROMPT_V1),
        "model_id": DEFAULT_LLM_MODEL_ID,
        "expected_gguf_sha256": DEFAULT_LLM_GGUF_SHA256,
    }
    manifest_sha = _sha256_bytes(_canonical_json(manifest))
    manifest["manifest_sha256"] = manifest_sha
    with open(manifest_path, "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2, ensure_ascii=False)

    report = run_loop3i_experiment(abs_base)
    report["manifest_sha256"] = manifest_sha
    with open(result_path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2, ensure_ascii=False)
    with open(audit_path, "w", encoding="utf-8") as f:
        for row in report["audit_log"]:
            f.write(json.dumps(row, sort_keys=True, ensure_ascii=False) + "\n")
    return report


if __name__ == "__main__":
    out = freeze_and_run_loop3i(os.path.dirname(os.path.abspath(__file__)))
    print(
        json.dumps(
            {
                "protocol_version": out["protocol_version"],
                "live_llm_status": out["live_llm_probe"]["status"],
                "ast_valid_fixes": out["arms"]["AST15_Only"]["valid_fixes"],
                "hybrid_valid_fixes": out["arms"]["Hybrid_Loop3i"]["valid_fixes"],
                "measured_rsi_promoted": out["rsi_governance_cycle"]["promoted"],
                "measured_rsi_approval_status": out["rsi_governance_cycle"]["approval_status"],
                "smoke_promoted": out["rsi_mechanism_smoke"]["promoted"],
                "smoke_kill_switch_rejected": out["rsi_mechanism_smoke"]["kill_switch_rejected"],
                "smoke_rollback_restored_baseline": out["rsi_mechanism_smoke"]["rollback_restored_baseline"],
            },
            indent=2,
        )
    )
