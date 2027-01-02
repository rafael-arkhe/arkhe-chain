"""Read-only audit of retained four-stage experimental artifacts.

--write-manifest records hashes after validation; does not change fixture labels,
review status, broker policy or model predictions.
"""

import argparse
import hashlib
import json
import unicodedata
from pathlib import Path

from provenance_extraction_harness import (
    artifact_ref,
    check_spans,
    extraction_comparison,
    integration_stage,
    support_stage,
)
from validate_provenance_broker import _ensure_nfc, _require, decode_strict_hex

ROOT = Path(__file__).resolve().parents[1]
EXPERIMENT = ROOT / "tests/provenance-broker/extraction-harness"


def _read_strict_json(path: Path):
    raw_text = path.read_text(encoding="utf-8")
    if raw_text.startswith("\ufeff"):
        raise ValueError(f"UTF-8 BOM rejected: {path}")

    def pairs(items):
        out = {}
        seen_nfc = {}
        for k, v in items:
            if k in out:
                raise ValueError(f"duplicate JSON key in {path}: {k}")
            if not unicodedata.is_normalized("NFC", k):
                raise ValueError(f"non-NFC JSON key in {path}: {k!r}")
            nfc_k = unicodedata.normalize("NFC", k)
            if nfc_k in seen_nfc:
                raise ValueError(f"NFC-colliding JSON key in {path}: {k}")
            seen_nfc[nfc_k] = k
            out[k] = v
        return out

    def bad_constant(v):
        raise ValueError(f"non-finite JSON constant in {path}: {v}")

    data = json.loads(
        raw_text,
        object_pairs_hook=pairs,
        parse_constant=bad_constant,
    )
    _ensure_nfc(data)
    return data


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--run", type=Path, default=EXPERIMENT / "runs/gliner2.5-multi-rule-pt-v1")
    parser.add_argument("--write-manifest", action="store_true")
    args = parser.parse_args()
    manifest_file = args.run / "manifest.json"
    if manifest_file.is_file() and not args.write_manifest:
        for rel, sha in _read_strict_json(manifest_file)["files"].items():
            decode_strict_hex(sha, expected_bytes=32, label=f"manifest sha256 ({rel})")
            path = ROOT / rel
            _require(path.resolve().is_relative_to(ROOT.resolve()), f"path escapes ROOT: {rel}")
            _require(hashlib.sha256(path.read_bytes()).hexdigest() == sha, rel)
    report = _read_strict_json(args.run / "report.json")
    config = _read_strict_json(EXPERIMENT / "config.json")
    _require(report["config"] == config, "report config mismatch")
    _require(report["model"]["revision"] == config["model_revision"], "model revision mismatch")
    _require(
        report["model"]["config_ref"] == artifact_ref("CONFIG", config),
        "model config_ref mismatch",
    )
    decode_strict_hex(report["source_code_sha256"], expected_bytes=32, label="source_code_sha256")
    _require(
        report["source_code_sha256"]
        == hashlib.sha256(
            (ROOT / "scripts/provenance_extraction_harness.py").read_bytes()
        ).hexdigest(),
        "source_code_sha256 mismatch",
    )
    _require(
        report["independent_review"] == "pending" and not report["reserved_corpus"],
        "independent_review/reserved_corpus invariant violated",
    )
    _require(not report["integration"]["policy_promoted"], "policy_promoted must be false")
    _require(
        not report["integration"]["authenticated_experimental_ingestion"],
        "authenticated_experimental_ingestion must be false",
    )
    fixtures = {}
    text_by_hash = {}
    for rel, sha in report["fixture_hashes"].items():
        decode_strict_hex(sha, expected_bytes=32, label=f"fixture sha256 ({rel})")
        path = ROOT / rel.replace("\\", "/")
        _require(path.resolve().is_relative_to(ROOT.resolve()), f"path escapes ROOT: {rel}")
        _require(hashlib.sha256(path.read_bytes()).hexdigest() == sha, f"fixture hash: {rel}")
        f = _read_strict_json(path)
        fixtures[f["fixture_id"]] = f
        _require(
            f["independent_review"]["status"] == "pending",
            f"{f['fixture_id']}: independent_review must be pending",
        )
        for chunk in f["chunks"]:
            text = decode_strict_hex(chunk["bytes_hex"], label="chunks[].bytes_hex").decode("utf-8")
            text_by_hash[hashlib.sha256(text.encode("utf-8")).hexdigest()] = text
    _require(len(fixtures) == report["fixture_count"], "fixture_count mismatch")
    extracted = {}
    for path in (args.run / "extraction").glob("*.json"):
        a = _read_strict_json(path)
        sha = a["source_utf8_sha256"]
        decode_strict_hex(sha, expected_bytes=32, label="source_utf8_sha256")
        _require(
            path.stem == sha and a["extractor"] == report["model"],
            f"extraction stem/extractor mismatch: {path.name}",
        )
        _require(
            a["span_checks"] == check_spans(a["raw"], text_by_hash[sha]),
            f"span_checks mismatch: {path.name}",
        )
        _require(
            a["truncated"] is False and a["word_tokens"] <= config["max_len"],
            f"extraction truncation/max_len violated: {path.name}",
        )
        _require(all(s["valid"] for s in a["span_checks"]), f"invalid span check: {path.name}")
        extracted[sha] = a
    _require(
        len(extracted) == report["unique_sources"] == len(text_by_hash),
        "unique_sources count mismatch",
    )
    metrics = json.loads(json.dumps(extraction_comparison(list(extracted.values()), text_by_hash)))
    stored_metrics = dict(report["extraction_comparison"])
    # Tuple span keys serialize as arrays; file-system order is not metric order.
    observed_disagreements = sorted(metrics.pop("disagreements"), key=lambda d: d["source_sha256"])
    stored_disagreements = sorted(
        stored_metrics.pop("disagreements"), key=lambda d: d["source_sha256"]
    )
    _require(
        metrics == stored_metrics and observed_disagreements == stored_disagreements,
        "extraction_comparison metrics mismatch",
    )
    agreements = 0
    decisions = payloads = 0
    confusion = {}
    disagreements = []
    for fid, f in fixtures.items():
        artifacts = [
            extracted[
                hashlib.sha256(
                    decode_strict_hex(c["bytes_hex"], label="chunks[].bytes_hex")
                ).hexdigest()
            ]
            for c in f["chunks"]
        ]
        evaluation = _read_strict_json(args.run / "support" / (fid + ".json"))
        _require(
            evaluation
            == support_stage(
                f["candidate"]["claim"], f["chunks"], artifacts, config["support_evaluator"]
            ),
            f"{fid}: support_stage mismatch",
        )
        expected, observed = (
            f["observations"]["semantic"]["body"]["outcome"],
            evaluation["semantic_outcome"],
        )
        agreements += observed == expected
        key = expected + "->" + observed
        confusion[key] = confusion.get(key, 0) + 1
        if expected != observed:
            disagreements.append(
                {
                    "fixture_id": fid,
                    "expected_provisional": expected,
                    "observed": observed,
                    "reason": evaluation["reason"],
                }
            )
        integration = _read_strict_json(args.run / "integration" / (fid + ".json"))
        profile_version = "v2" if f["profile_id"].endswith("v2") else "v1"
        profile = _read_strict_json(
            ROOT / f"schemas/provenance-broker/profile-{profile_version}.json"
        )
        _require(
            integration == integration_stage(f, evaluation, artifacts, profile),
            f"{fid}: integration_stage mismatch",
        )
        _require(
            integration["evaluation_ref"] == artifact_ref("SUPPORT", evaluation),
            f"{fid}: evaluation_ref mismatch",
        )
        _require(
            integration["extraction_refs"] == [artifact_ref("EXTRACTION", a) for a in artifacts],
            f"{fid}: extraction_refs mismatch",
        )
        _require(
            integration["experimental_ingestion"]["status"] == "Blocked",
            f"{fid}: experimental_ingestion must be Blocked",
        )
        _require(
            integration["experimental_ingestion"]["agent_payload"]["chunks"] == [],
            f"{fid}: experimental_ingestion must not release chunks",
        )
        _require(
            bool(integration["retained_control_payload_match"]),
            f"{fid}: retained_control_payload_match must be true",
        )
        _require(
            bool(integration["pure_policy_simulation_only"] and integration["policy_unchanged"]),
            f"{fid}: pure_policy_simulation_only/policy_unchanged violated",
        )
        decisions += integration["simulation_decision_matches_authored_oracle"]
        payloads += integration["simulation_payload_matches_authored_oracle"]
    _require(agreements == report["support_comparison"]["agreements"], "agreements count mismatch")
    _require(confusion == report["support_comparison"]["confusion"], "confusion matrix mismatch")
    _require(
        sorted(disagreements, key=lambda d: d["fixture_id"])
        == sorted(report["support_comparison"]["disagreements"], key=lambda d: d["fixture_id"]),
        "support disagreements mismatch",
    )
    _require(
        decisions == report["integration"]["simulation_decision_matches"],
        "simulation_decision_matches mismatch",
    )
    _require(
        payloads == report["integration"]["simulation_payload_matches"],
        "simulation_payload_matches mismatch",
    )
    for directory in ("support", "integration"):
        _require(
            len(list((args.run / directory).glob("*.json"))) == len(fixtures),
            f"{directory} artifact count mismatch",
        )
    # Independently retain integrity of all prior material inventories.
    for rel in (
        "tests/provenance-broker/v3.1/manifest.json",
        "tests/provenance-broker/v3.1/extensions-v2/manifest.json",
    ):
        for file, sha in _read_strict_json(ROOT / rel)["files"].items():
            decode_strict_hex(sha, expected_bytes=32, label=f"prior manifest sha256 ({file})")
            _require(
                hashlib.sha256((ROOT / file).read_bytes()).hexdigest() == sha,
                f"prior manifest hash mismatch: {file}",
            )
    if args.write_manifest:
        paths = sorted(p for p in args.run.rglob("*.json") if p.name != "manifest.json")
        files = {
            p.relative_to(ROOT).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in paths
        }
        for rel in (
            "scripts/provenance_extraction_harness.py",
            "scripts/validate_provenance_extraction_run.py",
            "tests/provenance-broker/extraction-harness/config.json",
            "tests/provenance-broker/extraction-harness/requirements.txt",
            "tests/provenance-broker/extraction-harness/test_harness.py",
        ):
            files[rel] = hashlib.sha256((ROOT / rel).read_bytes()).hexdigest()
        (args.run / "manifest.json").write_text(
            json.dumps({"independent_review": "pending", "files": files}, indent=2) + "\n",
            encoding="utf-8",
        )
    print(
        f"PASS: {len(extracted)} real extraction artifacts, {len(fixtures)} rule evaluations and blocked experimental integrations."
    )
    print(
        "PASS: character/UTF-8 bindings, artifact references, provisional metrics, prior fixture hashes and pending review preserved."
    )


if __name__ == "__main__":
    main()
