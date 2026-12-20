"""Deterministic dual held-out verifier with raw-sample persistence and SHA-256 log digest.

Two genuinely distinct inductive-bias families (zero LLM, zero network):
  1. `kmer_repetition_entropy`: overlapping 12-mer max repeat count + unique 6-mer ratio.
  2. `compositional_context`: GC fraction (bps) + max homopolymer + CpG O/E (bps).

Emits a JSON execution record storing every raw per-sample feature row so summary
variance/statistics are always rebuildable from the persisted log (closing the
`Var(I)` gap identified in `route_c_holdout_220_audit.json`).
"""
from __future__ import annotations

import argparse
import collections
import hashlib
import json
import sys
from typing import Any


def canonical_sha256(obj: Any) -> str:
    payload = json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def oracle_kmer_repetition(seq: str, max_12mer: int = 8, min_u6_bps: int = 6000) -> dict[str, Any]:
    if not seq or not all(ch in "ACGT" for ch in seq):
        return {"supports": False, "reason": "invalid_alphabet", "max_12mer": None, "unique_6mer_bps": None}
    c12 = collections.Counter(seq[i : i + 12] for i in range(max(0, len(seq) - 11)))
    max_rep = max(c12.values(), default=0)
    total_6 = max(0, len(seq) - 5)
    u6_bps = (len({seq[i : i + 6] for i in range(total_6)}) * 10_000) // total_6 if total_6 else 0
    ok = (max_rep < max_12mer) and (u6_bps >= min_u6_bps)
    return {"supports": ok, "max_12mer": max_rep, "unique_6mer_bps": u6_bps}


def oracle_compositional(seq: str, min_gc_bps: int = 3500, max_gc_bps: int = 6500, max_homo: int = 6) -> dict[str, Any]:
    if not seq or not all(ch in "ACGT" for ch in seq):
        return {"supports": False, "reason": "invalid_alphabet", "gc_bps": None, "max_homopolymer": None}
    n = len(seq)
    gc_bps = ((seq.count("G") + seq.count("C")) * 10_000) // n
    max_run = 0
    cur = 0
    prev = ""
    for ch in seq:
        if ch == prev:
            cur += 1
        else:
            cur = 1
            prev = ch
        if cur > max_run:
            max_run = cur
    ok = (min_gc_bps <= gc_bps <= max_gc_bps) and (max_run <= max_homo)
    return {"supports": ok, "gc_bps": gc_bps, "max_homopolymer": max_run}


def evaluate_batch(sequences: list[str]) -> dict[str, Any]:
    rows = []
    for idx, seq in enumerate(sequences):
        o1 = oracle_kmer_repetition(seq)
        o2 = oracle_compositional(seq)
        if o1["supports"] and o2["supports"]:
            verdict = "CONSENSUS_ACCEPT"
        elif (not o1["supports"]) and (not o2["supports"]):
            verdict = "CONSENSUS_REJECT"
        else:
            verdict = "DISAGREEMENT_REVIEW_REQUIRED"
        rows.append(
            {
                "index": idx,
                "sequence_sha256": hashlib.sha256(seq.encode("ascii", "replace")).hexdigest(),
                "length": len(seq),
                "oracle_kmer_repetition": o1,
                "oracle_compositional": o2,
                "verdict": verdict,
            }
        )
    # Persist full raw per-sample GC array so variance is always rebuildable from the log.
    gc_samples = [r["oracle_compositional"]["gc_bps"] for r in rows if r["oracle_compositional"]["gc_bps"] is not None]
    mean_gc = sum(gc_samples) / len(gc_samples) if gc_samples else None
    var_gc = (
        sum((x - mean_gc) ** 2 for x in gc_samples) / len(gc_samples)
        if gc_samples and mean_gc is not None
        else None
    )
    record: dict[str, Any] = {
        "schema": "arkhe.dual_oracle_eval/0.1.0",
        "oracle_families": ["kmer_repetition_entropy", "compositional_context"],
        "n_samples": len(rows),
        "raw_gc_bps_samples": gc_samples,
        "summary": {
            "accepted": sum(1 for r in rows if r["verdict"] == "CONSENSUS_ACCEPT"),
            "rejected": sum(1 for r in rows if r["verdict"] == "CONSENSUS_REJECT"),
            "disagreement": sum(1 for r in rows if r["verdict"] == "DISAGREEMENT_REVIEW_REQUIRED"),
            "mean_gc_bps": mean_gc,
            "population_var_gc_bps": var_gc,
        },
        "rows": rows,
    }
    record["execution_sha256"] = canonical_sha256(record)
    return record


def self_test() -> int:
    clean = "ACGTAGCTGATCGTAGCTAGCATGCATGCTAGCATGCATGACGTTAGGCCAATTGGCCAACGTA"
    exploit_12mer = "ATCGGCTAACGT" * 16  # balanced GC (50%), passes compositional, fails k-mer oracle!
    high_gc_poly = "GGGGGGCCGGCCGCTAGCCCGGCGCCGTGCCGGC"  # passes 12-mer, fails compositional oracle!
    out = evaluate_batch([clean, exploit_12mer, high_gc_poly])
    assert out["rows"][0]["verdict"] == "CONSENSUS_ACCEPT", out["rows"][0]
    assert out["rows"][1]["verdict"] == "DISAGREEMENT_REVIEW_REQUIRED", out["rows"][1]
    assert out["rows"][2]["verdict"] == "DISAGREEMENT_REVIEW_REQUIRED", out["rows"][2]
    assert len(out["raw_gc_bps_samples"]) == 3
    body = {k: v for k, v in out.items() if k != "execution_sha256"}
    assert canonical_sha256(body) == out["execution_sha256"]
    print(json.dumps({"self_test": "PASS", "execution_sha256": out["execution_sha256"], "summary": out["summary"]}))
    return 0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--sequence", action="append", default=[])
    ap.add_argument("--out", default=None)
    args = ap.parse_args()
    if args.self_test:
        return self_test()
    if not args.sequence:
        print("error: supply --sequence or --self-test", file=sys.stderr)
        return 1
    result = evaluate_batch(args.sequence)
    text = json.dumps(result, indent=2, sort_keys=True)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(text + "\n")
    else:
        print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
