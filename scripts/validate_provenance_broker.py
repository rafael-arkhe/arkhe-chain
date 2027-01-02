"""Read-only material audit; NOT a broker decision implementation.

Validates schema, digests, signatures, retained MMR proofs, byte bindings,
snapshots and expected-payload safety. Does not produce expected decisions,
call a model, query live state or claim independent review.
"""

import hashlib
import json
import re
import unicodedata
from pathlib import Path

import blake3
import jsonschema
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "tests/provenance-broker/v3.1"
SCHEMAS = ROOT / "schemas/provenance-broker"
_STRICT_HEX_RE = re.compile(r"^[0-9a-f]*$")


def _require(cond: bool, msg: str) -> None:
    if not cond:
        raise ValueError(msg)


def _parse_strict_hex(raw: str, *, expected_bytes: int | None = None) -> bytes:
    if not isinstance(raw, str) or len(raw) % 2 != 0 or _STRICT_HEX_RE.fullmatch(raw) is None:
        raise ValueError(f"invalid strict hex string: {raw!r}")
    out = bytes.fromhex(raw)
    if expected_bytes is not None and len(out) != expected_bytes:
        raise ValueError(f"expected {expected_bytes} hex bytes, got {len(out)}")
    return out


def canonical(v):
    return json.dumps(
        v, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False
    ).encode("utf-8")


def digest(kind, v):
    raw = v if isinstance(v, bytes) else canonical(v)
    return hashlib.sha256(("ARKHE:BROKER:" + kind + ":v1\0").encode("ascii") + raw).hexdigest()


def b3(raw):
    return blake3.blake3(raw).digest()


def load(path):
    def pairs(items):
        out = {}
        seen_nfc = set()
        for k, v in items:
            k_nfc = unicodedata.normalize("NFC", k)
            if k in out or k_nfc in seen_nfc:
                raise ValueError("duplicate or NFC-colliding JSON key: " + k)
            seen_nfc.add(k_nfc)
            out[k] = v
        return out

    def bad(v):
        raise ValueError("non-integer number: " + v)

    v = json.loads(
        path.read_text(encoding="utf-8"),
        object_pairs_hook=pairs,
        parse_float=bad,
        parse_constant=bad,
    )
    canonical(v)  # also rejects unpaired surrogates
    return v


def ordered_unique(items, key=lambda x: x):
    keys = [key(x) for x in items]
    _require(keys == sorted(keys) and len(keys) == len(set(keys)), "noncanonical list")


def signature(envelope, kind, anchors):
    _require(envelope["key_id"] == anchors["key_id"], "key id mismatch")
    msg = ("ARKHE:BROKER:SIGN:" + kind + ":v1\0").encode() + canonical(envelope["body"])
    Ed25519PublicKey.from_public_bytes(
        _parse_strict_hex(anchors["public_key_hex"], expected_bytes=32)
    ).verify(_parse_strict_hex(envelope["signature_hex"], expected_bytes=64), msg)


def audit(f, profile):
    actual_errors = set()
    p, obs, exp = f["policy"], f["observations"], f["expected_output"]
    _require(f["policy_digest"] == digest("POLICY", p), "policy digest mismatch")
    _require(
        f["anchors"]["public_key_hex"] == profile["signatures"]["public_key_hex"],
        "unpinned signing public key",
    )
    _require(
        f["anchors"]["key_id"] == profile["signatures"]["authority"],
        "signing key authority mismatch",
    )
    _require(p["profile_id"] == profile["profile_id"], "profile_id mismatch")
    _require(exp["applied_rule"] in profile["diagnostics"]["rule_ids"], "unknown applied_rule")
    _require(f["independent_review"]["status"] == "pending", "independent_review must be pending")
    _require(
        f["clock_ms"] <= exp["snapshot"]["valid_until"], "clock_ms exceeds snapshot valid_until"
    )
    for k in ["purposes", "accepted_transforms", "rejected_transforms", "accepted_rules"]:
        ordered_unique(p[k])
    ordered_unique(f["chunks"], lambda x: x["chunk_id"])
    ordered_unique(obs["transform_items"], lambda x: x["transformation_ref"])
    ordered_unique(obs["failures"], lambda x: (x["code"], x["ref"]))
    ordered_unique(exp["flags"])
    ordered_unique(exp["reasons"], lambda x: (x["rule_id"], x["code"]))
    for failure in obs["failures"]:
        _require(
            failure["code"] in profile["diagnostics"]["failure_codes"],
            f"unknown failure code: {failure['code']}",
        )
    _require(
        all(r["code"] in profile["diagnostics"]["reason_codes"] for r in exp["reasons"]),
        "unknown reason code in expected_output",
    )
    _require(
        all(x in profile["diagnostics"]["flag_codes"] for x in exp["flags"]),
        "unknown flag code in expected_output",
    )
    signature(obs["bundle"], "BUNDLE", f["anchors"])
    signature(obs["semantic"], "SEMANTIC", f["anchors"])
    body = obs["bundle"]["body"]
    _require(body["authority"] == f["anchors"]["key_id"], "bundle authority mismatch")
    _require(body["subject"] == f["session"]["principal"], "bundle subject mismatch")
    _require(
        body["revisions"] in p["accepted_revision_combinations"],
        "bundle revisions not accepted by policy",
    )
    _require(body["observed_at"] <= f["clock_ms"], "bundle observed_at exceeds clock_ms")
    _require(
        body["effective_from"] < body["effective_to"],
        "bundle effective_from must be less than effective_to",
    )
    _require(
        f["clock_ms"] - body["observed_at"] <= p["max_state_age_ms"],
        "bundle state age exceeds max_state_age_ms",
    )
    _require(
        all(t >= body["observed_at"] for t in body["expires_at"].values()),
        "bundle expires_at precedes observed_at",
    )
    state_hash = b3(b"AKG:BROKER:STATE:v1\0" + canonical(body))
    _require(state_hash.hex() == f["anchors"]["state_record_hash"], "state_record_hash mismatch")
    _require(b3(b"\0" + state_hash).hex() == f["anchors"]["state_root"], "state_root mismatch")
    _require(
        f["anchors"]["state_proof"] == {"leaf_count": 1, "leaf_index": 0, "steps": []},
        "unexpected state_proof shape",
    )
    for c in f["chunks"]:
        r = c["record"]
        raw = _parse_strict_hex(c["bytes_hex"])
        source = _parse_strict_hex(c["source_bytes_hex"])
        representation = _parse_strict_hex(c["representation_hex"])
        _require(r["chunk_id"] == c["chunk_id"], "record chunk_id mismatch")
        _require(c["chunk_id"] in body["resources"], "chunk_id not in bundle resources")
        _require(len(raw) <= profile["limits"]["chunk_bytes"], "chunk exceeds chunk_bytes limit")
        _require(
            len(source) <= profile["limits"]["source_bytes"],
            "source exceeds source_bytes limit",
        )
        _require(
            len(representation) <= profile["limits"]["representation_bytes"],
            "representation exceeds representation_bytes limit",
        )
        chunk_matches = digest("CHUNK", raw) == r["chunk_digest"]
        if not chunk_matches:
            actual_errors.add("CHUNK_DIGEST_MISMATCH")
        _require(digest("SOURCE", source) == r["source_digest"], "source_digest mismatch")
        _require(
            digest("REPRESENTATION", representation) == r["text_position"]["repr_digest"],
            "repr_digest mismatch",
        )
        _require(
            source == representation,
            "source and representation must match for utf8-identity@1 fixture transform",
        )
        pos = r["text_position"]
        start, end = pos["offset"], pos["offset"] + pos["length"]
        _require(end <= len(representation) and end <= 2**64 - 1, "text_position out of bounds")
        representation[:start].decode("utf-8")
        representation[start:end].decode("utf-8")
        if chunk_matches:
            _require(
                raw == representation[start:end], "chunk bytes do not match representation slice"
            )
        rh = b3(b"AKG:BROKER:RECORD:v1\0" + canonical(r))
        _require(rh.hex() == c["record_hash"], "record_hash mismatch")
        proof = c["proof"]
        # These material fixtures intentionally use the frozen native two-leaf shape.
        _require(
            proof["leaf_count"] == 2 and proof["leaf_index"] in (0, 1),
            "unexpected proof leaf_count or leaf_index",
        )
        _require(len(proof["steps"]) == 1, "expected exactly one proof step")
        step = proof["steps"][0]
        _require(step["kind"] == "node", "proof step kind must be node")
        _require(
            step["direction"] == ("right" if proof["leaf_index"] == 0 else "left"),
            "proof step direction mismatch",
        )
        leaf = b3(b"\0" + rh)
        sibling = _parse_strict_hex(step["hash"], expected_bytes=32)
        root = (
            b3(b"\1" + leaf + sibling)
            if step["direction"] == "right"
            else b3(b"\1" + sibling + leaf)
        )
        if root.hex() != f["anchors"]["root"]:
            actual_errors.add("PROOF_INVALID")
    _require(f["anchors"]["leaf_count"] == 2, "anchors leaf_count must be 2")
    sem = obs["semantic"]["body"]
    refs = sorted(c["record_hash"] for c in f["chunks"])
    _require(
        sem["claim_digest"] == digest("CLAIM", f["candidate"]["claim"]),
        "semantic claim_digest mismatch",
    )
    _require(
        sem["support_set_digest"] == digest("SUPPORT", refs),
        "semantic support_set_digest mismatch",
    )
    _require(sem["support_refs"] == refs, "semantic support_refs mismatch")
    _require(sem["evaluator"] == p["accepted_evaluator"], "semantic evaluator mismatch")
    if obs["mechanism"]["kind"] == "Derived" and "derivation_artifact" in f:
        m, a = obs["mechanism"], f["derivation_artifact"]
        _require(
            "predicate_span_valid" not in m,
            "Derived mechanism must not include predicate_span_valid",
        )
        _require(m["premise_refs"] == refs == a["premise_refs"], "derivation premise_refs mismatch")
        _require(
            m["derivation_artifact_ref"] == digest("DERIVATION", a),
            "derivation_artifact_ref mismatch",
        )
        _require(
            m["rule_id"] + "@" + m["rule_version"] in p["accepted_rules"],
            "derivation rule not in accepted_rules",
        )
        _require(
            a["conclusion"] == a["premise_claim"] == f["candidate"]["claim"],
            "derivation conclusion/premise_claim mismatch",
        )
    elif obs["mechanism"]["kind"] == "Derived":
        _require(
            obs["documental"] == "Invalid",
            "missing derivation artifact must not be treated as complete",
        )
    for t in obs["transform_items"]:
        ref = t["transformation_ref"]
        expected = (
            "Rejected"
            if ref in p["rejected_transforms"]
            else "Accepted"
            if ref in p["accepted_transforms"]
            else "Unknown"
        )
        _require(t["verdict"] == expected, f"transform verdict mismatch for {ref}")
    snap = exp["snapshot"]
    _require(
        snap["evaluated_at"] == snap["temporal_guarantee"]["validated_at"] == f["clock_ms"],
        "snapshot evaluated_at/validated_at mismatch",
    )
    _require(
        snap["valid_until"]
        == min(*body["expires_at"].values(), f["clock_ms"] + p["max_decision_ttl_ms"]),
        "snapshot valid_until mismatch",
    )
    _require(snap["revisions"] == body["revisions"], "snapshot revisions mismatch")
    _require(snap["policy_digest"] == f["policy_digest"], "snapshot policy_digest mismatch")
    _require(
        snap["anchor_set_digest"] == digest("ANCHORS", f["anchors"]),
        "snapshot anchor_set_digest mismatch",
    )
    _require(
        snap["consistency"]["observation_digest"] == digest("OBSERVATIONS", obs),
        "snapshot observation_digest mismatch",
    )
    _require(
        snap["temporal_guarantee"]["accepted_interval_ms"] == p["accepted_interval_ms"],
        "snapshot accepted_interval_ms mismatch",
    )
    _require(p["best_effort_permitted"], "policy best_effort_permitted must be true")
    hist = f["candidate"]["query"].get("historical_req")
    if exp["decision"] == "AdmitHistorical":
        _require(
            bool(hist) and p["historical_permitted"] and body["historical_state"] == "Active",
            "AdmitHistorical requirements not met",
        )
        _require(
            body["effective_from"] <= hist["requested_instant"] < body["effective_to"],
            "requested_instant outside effective window",
        )
    payload = exp["released_payload"]
    ordered_unique(payload["chunks"], lambda x: x["chunk_id"])
    _require(
        sum(len(_parse_strict_hex(c["bytes_hex"])) for c in payload["chunks"])
        <= profile["limits"]["released_bytes"],
        "released payload exceeds released_bytes limit",
    )
    if exp["decision"] in ("Reject", "Exclude"):
        _require(
            payload["chunks"] == [] and payload["claim_status"] == "Omitted",
            "negative decision must omit chunks and claim",
        )
        _require(
            "claim" not in payload and "semantic" not in payload,
            "negative decision payload must not include claim or semantic",
        )
    else:
        for released in payload["chunks"]:
            c = next(c for c in f["chunks"] if c["chunk_id"] == released["chunk_id"])
            r = c["record"]
            _require(
                c["per_chunk"]
                == {
                    "integrity": "OK",
                    "access": "Permitted",
                    "state": "Current",
                    "transform": "Accepted",
                },
                f"released chunk {c['chunk_id']} does not have clean per_chunk state",
            )
            _require(
                released
                == {
                    "chunk_id": c["chunk_id"],
                    "bytes_hex": c["bytes_hex"],
                    "chunk_digest": r["chunk_digest"],
                    "text_position": r["text_position"],
                    "source_digest": r["source_digest"],
                    "evidence_ref": c["record_hash"],
                },
                f"released chunk {c['chunk_id']} binding mismatch",
            )
        _require(bool(payload["chunks"]), "admitted decision must release at least one chunk")
        if exp["decision"] == "AdmitChunksOnly":
            _require(
                "claim" not in payload and "semantic" not in payload,
                "AdmitChunksOnly must omit claim and semantic",
            )
            _require(
                payload["claim_status"] == "Omitted",
                "AdmitChunksOnly claim_status must be Omitted",
            )
            _require(
                payload["restrictions"] == ["ANALYSIS_ONLY", "NO_RELATION_SUPPORT"],
                "AdmitChunksOnly restrictions mismatch",
            )
            _require(exp["flags"] == ["RELATION_OMITTED"], "AdmitChunksOnly flags mismatch")
        else:
            _require(
                payload["claim"] == f["candidate"]["claim"] and payload["semantic"] == sem,
                "released payload claim/semantic mismatch",
            )
            if f["candidate"]["query"]["purpose"] == "Assertion":
                _require(
                    sem["outcome"] == "Supported"
                    and payload["claim_status"] == "SupportedByEvaluation",
                    "Assertion purpose requires Supported outcome and SupportedByEvaluation status",
                )
    d = f["delivery"]
    if "grant" in d:
        g = d["grant"]["body"]
        try:
            signature(d["grant"], "GRANT", f["anchors"])
        except InvalidSignature:
            actual_errors.add("GRANT_SIGNATURE_INVALID")
        _require(g["subject"] == f["session"]["principal"], "grant subject mismatch")
        _require(g["resources"] == body["resources"], "grant resources mismatch")
        _require(g["purpose"] == f["candidate"]["query"]["purpose"], "grant purpose mismatch")
        _require(
            g["operations"] == ["access_check"] and p["grants_permitted"],
            "grant operations/policy mismatch",
        )
        _require(g["conditions"] == [], "grant conditions must be empty")
    _require(
        sorted(actual_errors) == exp["material_errors"],
        f"material_errors mismatch: {(actual_errors, exp['material_errors'])}",
    )


def main():
    manifest = load(DATA / "manifest.json")
    for rel, sha in manifest["files"].items():
        path = ROOT / rel
        _require(
            path.resolve().is_relative_to(ROOT.resolve()), f"manifest path outside ROOT: {rel}"
        )
        _require(hashlib.sha256(path.read_bytes()).hexdigest() == sha, "manifest: " + rel)
    profile = load(SCHEMAS / "profile-v1.json")
    schema = load(SCHEMAS / "fixture-v1.schema.json")
    jsonschema.Draft202012Validator.check_schema(schema)
    validator = jsonschema.Draft202012Validator(schema)
    fixtures = sorted((DATA / "fixtures").glob("*.json"))
    _require(len(fixtures) == manifest["fixture_count"], "fixture_count mismatch")
    for path in fixtures:
        _require(
            path.stat().st_size <= profile["limits"]["fixture_bytes"],
            f"fixture exceeds fixture_bytes limit: {path.name}",
        )
        f = load(path)
        validator.validate(f)
        try:
            audit(f, profile)
        except Exception as exc:
            raise ValueError(path.name + ": " + str(exc)) from exc
    print(
        f"PASS: {len(fixtures)} schemas/materials; signatures, native-shape MMR proofs, bindings, snapshots and payloads audited."
    )
    print(
        "NOT RUN: broker decision implementations, live delivery/integration, independent fixture review."
    )


if __name__ == "__main__":
    main()
