"""Tests for Cycle 3i: AST-first 0-LLM solve, multi-turn CI repair, offline cache determinism, wall-budget timeout, and governed RSI + rollback."""

from __future__ import annotations

import os
import time

import pytest

from arkhe_loop2_rsi_benchmark import Loop2Budget
from arkhe_loop3_open_synthesis import Loop3SanitizedEvaluator
from arkhe_loop3d_conditional_priors import HELD_OUT_LOOP3D_TASKS, extract_priors_conditional
from arkhe_loop3i_hybrid_rsi_closure import (
    HELD_OUT_LOOP3I_TASKS,
    HybridASTAndMultiTurnRepairSynthesizer,
    Loop3iGovernedRSIPipeline,
    StabilizedStreamingOllamaBackend,
    run_loop3i_experiment,
)

BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))

_LRU_ATTEMPT1_MISSING_CAP = '''"""Bounded LRU cache store."""
from collections import OrderedDict


class BoundedLruCache:
    def __init__(self, capacity=4):
        self.capacity = int(capacity)
        self._items = OrderedDict()

    def get(self, key, default=None):
        if key not in self._items:
            return default
        self._items.move_to_end(key)
        return self._items[key]

    def put(self, key, value):
        if key in self._items:
            self._items.move_to_end(key)
            self._items[key] = value
            return
        if len(self._items) >= self.capacity:
            self._items.popitem(last=False)
        self._items[key] = value
'''

_LRU_ATTEMPT2_FIXED = '''"""Bounded LRU cache store."""
from collections import OrderedDict


class BoundedLruCache:
    def __init__(self, capacity=4):
        if isinstance(capacity, bool) or int(capacity) <= 0:
            raise ValueError("capacity must be > 0")
        self.capacity = int(capacity)
        self._items = OrderedDict()

    def get(self, key, default=None):
        if key not in self._items:
            return default
        self._items.move_to_end(key)
        return self._items[key]

    def put(self, key, value):
        if key in self._items:
            self._items.move_to_end(key)
            self._items[key] = value
            return
        if len(self._items) >= self.capacity:
            self._items.popitem(last=False)
        self._items[key] = value
'''

_LRU_REGRESSION = '''import unittest
from lru_cache_l3i import BoundedLruCache


class TestRegLru(unittest.TestCase):
    def test_red_before_green_recency(self):
        c = BoundedLruCache(2)
        c.put("a", 1)
        c.put("b", 2)
        self.assertEqual(c.get("a"), 1)
        c.put("c", 3)
        self.assertEqual(c.get("a"), 1)
'''


def test_loop3i_ast_first_solves_in_catalog_with_zero_llm_calls(tmp_path):
    in_cat_task = HELD_OUT_LOOP3D_TASKS[0]
    priors = extract_priors_conditional(BASE_DIR)
    calls = []

    def _never_called(prompt: str, attempt: int) -> str:
        calls.append(attempt)
        return ""

    backend = StabilizedStreamingOllamaBackend(
        cache_path=str(tmp_path / "cache.jsonl"),
        allow_live_inference=False,
        inference_fn=_never_called,
        hidden_test_sources=(in_cat_task.hidden_test_source,),
    )
    hybrid = HybridASTAndMultiTurnRepairSynthesizer(llm_backend=backend)
    ev = Loop3SanitizedEvaluator(tasks=(in_cat_task,), budget=Loop2Budget(max_steps=4, max_wall_seconds=15.0, max_patch_lines=80, subprocess_timeout_seconds=5.0))
    summary = ev.evaluate_backend("ASTFirst", hybrid, priors)
    assert summary.valid_fixes == 1
    assert calls == []
    assert backend.llm_calls_total == 0
    assert hybrid.catalog_solves == 1


def test_loop3i_multiturn_ci_repair_and_exact_offline_replay(tmp_path):
    task = next(t for t in HELD_OUT_LOOP3I_TASKS if t.task_id == "L3i-02")
    cache_file = str(tmp_path / "l3i_cache.jsonl")
    seen_prompts = []

    def _two_turn_repair(prompt: str, attempt: int) -> str:
        seen_prompts.append((attempt, prompt))
        if attempt == 1:
            return f"### PATCHED_MODULE\n```python\n{_LRU_ATTEMPT1_MISSING_CAP}```\n\n### REGRESSION_TEST\n```python\n{_LRU_REGRESSION}```\n"
        assert "Public CI failure signal" in prompt
        assert "ValueError" in prompt
        return f"### PATCHED_MODULE\n```python\n{_LRU_ATTEMPT2_FIXED}```\n\n### REGRESSION_TEST\n```python\n{_LRU_REGRESSION}```\n"

    b_online = StabilizedStreamingOllamaBackend(
        cache_path=cache_file,
        allow_live_inference=False,
        inference_fn=_two_turn_repair,
        hidden_test_sources=(task.hidden_test_source,),
    )
    h1 = HybridASTAndMultiTurnRepairSynthesizer(llm_backend=b_online)
    ev1 = Loop3SanitizedEvaluator(tasks=(task,), budget=Loop2Budget(max_steps=3, max_wall_seconds=20.0, max_patch_lines=120, subprocess_timeout_seconds=5.0))
    s1 = ev1.evaluate_backend("TwoTurnLive", h1, extract_priors_conditional(BASE_DIR))
    assert s1.valid_fixes == 1
    assert len(seen_prompts) == 2
    assert b_online.llm_calls_total == 2

    # Replay cleanly from JSONL cache with NO inference_fn and NO live server
    b_replay = StabilizedStreamingOllamaBackend(
        cache_path=cache_file,
        allow_live_inference=False,
        inference_fn=None,
        hidden_test_sources=(task.hidden_test_source,),
    )
    h2 = HybridASTAndMultiTurnRepairSynthesizer(llm_backend=b_replay)
    ev2 = Loop3SanitizedEvaluator(tasks=(task,), budget=Loop2Budget(max_steps=3, max_wall_seconds=20.0, max_patch_lines=120, subprocess_timeout_seconds=5.0))
    s2 = ev2.evaluate_backend("TwoTurnReplay", h2, extract_priors_conditional(BASE_DIR))
    assert s2.valid_fixes == 1
    assert b_replay.cache_hits == 2
    assert b_replay.live_calls == 0
    assert all(ev["provenance"] == "OFFLINE_REPLAY" for ev in b_replay.provenance_events)


def test_loop3i_anti_leak_and_deadline_containment(tmp_path):
    task = next(t for t in HELD_OUT_LOOP3I_TASKS if t.task_id == "L3i-02")
    backend = StabilizedStreamingOllamaBackend(
        cache_path=str(tmp_path / "cache.jsonl"),
        allow_live_inference=False,
        hidden_test_sources=(task.hidden_test_source,),
    )
    with pytest.raises(ValueError, match="HIDDEN_TEST_LEAK_DETECTED"):
        backend.query(
            f"Leaked: {task.hidden_test_source}",
            attempt=1,
            deadline_monotonic=time.monotonic() + 5.0,
            allowed_sources=(task.buggy_source, task.public_test_source),
        )

    # Expired wall budget stops cleanly without calling unreachable HTTP endpoint
    hybrid = HybridASTAndMultiTurnRepairSynthesizer(llm_backend=backend)
    prop = hybrid.propose_patch(
        task.buggy_source,
        task.public_test_source,
        extract_priors_conditional(BASE_DIR),
        Loop2Budget(max_steps=3, max_wall_seconds=0.0, max_patch_lines=120, subprocess_timeout_seconds=5.0),
    )
    assert prop is not None
    assert prop.diagnosis == "loop3i_exhausted"


def test_loop3i_governed_rsi_promotion_kill_switch_and_signed_rollback(tmp_path):
    rsi = Loop3iGovernedRSIPipeline(
        work_dir=str(tmp_path / "rsi_state"),
        baseline_pass_rate=0.33,
        candidate_pass_rate=0.67,
        measured_budget_ratio=0.25,
        measured_forgetting_estimate=0.01,
    )
    outcome = rsi.run_promotion_and_rollback_cycle()
    assert outcome["promoted"] is True
    assert outcome["receipt_signature_valid"] is True
    assert outcome["kill_switch_rejected"] is True
    assert outcome["rollback_restored_baseline"] is True
    assert outcome["rollback_signature_valid"] is True
    assert outcome["restored_hash"] == outcome["baseline_hash"]
    assert outcome["promoted_hash"] != outcome["baseline_hash"]


def test_loop3i_end_to_end_experiment_offline_honesty(tmp_path):
    report = run_loop3i_experiment(
        BASE_DIR,
        cache_path=str(tmp_path / "empty_cache.jsonl"),
        allow_live_inference=False,
    )
    assert report["protocol_version"] == "arkhe_loop3i_v1"
    assert report["arms"]["AST15_Only"]["valid_fixes"] >= 1
    assert report["rsi_governance_cycle"]["promoted"] is False
    assert report["rsi_governance_cycle"]["approval_status"] == "REJECTED_INSUFFICIENT_TARGET_GAIN"
    assert report["rsi_mechanism_smoke"]["classification"] == "SYNTHETIC_GATE_MECHANISM_SMOKE"
    assert report["rsi_mechanism_smoke"]["promoted"] is True
    assert report["rsi_mechanism_smoke"]["kill_switch_rejected"] is True
    assert report["rsi_mechanism_smoke"]["rollback_restored_baseline"] is True
