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

_STRICT_LOWER_HEX_RE = re.compile(r"\A[0-9a-f]*\Z", re.ASCII)


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def decode_strict_hex(
    value: object, *, expected_bytes: int | None = None, label: str = "hex"
) -> bytes:
    if not isinstance(value, str):
        raise ValueError(f"{label}: expected lowercase hex string, got {type(value).__name__}")
    if len(value) % 2 != 0 or not _STRICT_LOWER_HEX_RE.fullmatch(value):
        raise ValueError(f"{label}: non-canonical or invalid lowercase hex")
    if expected_bytes is not None and len(value) != expected_bytes * 2:
        raise ValueError(
            f"{label}: expected {expected_bytes} bytes ({expected_bytes * 2} hex chars), "
            f"got {len(value)} chars"
        )
    return bytes.fromhex(value)


def _parse_strict_hex(raw: str, *, expected_bytes: int | None = None) -> bytes:
    return decode_strict_hex(raw, expected_bytes=expected_bytes, label="hex")


def _ensure_nfc(value: object, path: str = "$") -> None:
    if isinstance(value, str):
        if not unicodedata.is_normalized("NFC", value):
            raise ValueError(f"non-NFC Unicode string at {path}")
    elif isinstance(value, list):
        for idx, item in enumerate(value):
            _ensure_nfc(item, f"{path}[{idx}]")
    elif isinstance(value, dict):
        for k, v in value.items():
            if not isinstance(k, str) or not unicodedata.is_normalized("NFC", k):
                raise ValueError(f"non-NFC JSON key at {path}: {k!r}")
            _ensure_nfc(v, f"{path}.{k}")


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
    raw_text = path.read_text(encoding="utf-8")
    if raw_text.startswith("\ufeff"):
        raise ValueError("UTF-8 BOM rejected")

    def pairs(items):
        out = {}
        seen_nfc = {}
        for k, v in items:
            if k in out:
                raise ValueError("duplicate JSON key: " + k)
            if not unicodedata.is_normalized("NFC", k):
                raise ValueError(f"non-NFC JSON key: {k!r}")
            nfc_k = unicodedata.normalize("NFC", k)
            if nfc_k in seen_nfc:
                raise ValueError("NFC-colliding JSON key: " + k)
            seen_nfc[nfc_k] = k
            out[k] = v
        return out

    def bad(v):
        raise ValueError("non-integer number: " + v)

    v = json.loads(
        raw_text,
        object_pairs_hook=pairs,
        parse_float=bad,
        parse_constant=bad,
    )
    _ensure_nfc(v)
    canonical(v)  # also rejects unpaired surrogates
    return v


def ordered_unique(items, key=lambda x: x):
    keys = [key(x) for x in items]
    _require(keys == sorted(keys) and len(keys) == len(set(keys)), "noncanonical list")


def signature(envelope, kind, anchors):
    _require(envelope["key_id"] == anchors["key_id"], "key id mismatch")
    msg = ("ARKHE:BROKER:SIGN:" + kind + ":v1\0").encode() + canonical(envelope["body"])
    pub = decode_strict_hex(anchors["public_key_hex"], expected_bytes=32, label="public_key_hex")
    sig = decode_strict_hex(envelope["signature_hex"], expected_bytes=64, label="signature_hex")
    Ed25519PublicKey.from_public_bytes(pub).verify(sig, msg)


def audit(f, profile):
    actual_errors = set()
    p, obs, exp = f["policy"], f["observations"], f["expected_output"]
    _require(f["policy_digest"] == digest("POLICY", p), "policy digest mismatch")
    _require(
        f["anchors"]["public_key_hex"] == profile["signatures"]["public_key_hex"],
        "unpinned anchor public key",
    )
    _require(
        f["anchors"]["key_id"] == profile["signatures"]["authority"],
        "unpinned anchor authority",
    )
    _require(p["profile_id"] == profile["profile_id"], "profile_id mismatch")
    _require(
        exp["applied_rule"] in profile["diagnostics"]["rule_ids"],
        "unknown applied_rule",
    )
    _require(f["independent_review"]["status"] == "pending", "independent_review must be pending")
    _require(
        f["clock_ms"] <= exp["snapshot"]["valid_until"],
        "snapshot valid_until precedes clock_ms",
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
            "unknown failure code",
        )
    _require(
        all(r["code"] in profile["diagnostics"]["reason_codes"] for r in exp["reasons"]),
        "unknown reason code",
    )
    _require(
        all(x in profile["diagnostics"]["flag_codes"] for x in exp["flags"]),
        "unknown flag code",
    )
    signature(obs["bundle"], "BUNDLE", f["anchors"])
    signature(obs["semantic"], "SEMANTIC", f["anchors"])
    body = obs["bundle"]["body"]
    _require(body["authority"] == f["anchors"]["key_id"], "bundle authority mismatch")
    _require(body["subject"] == f["session"]["principal"], "bundle subject mismatch")
    _require(
        body["revisions"] in p["accepted_revision_combinations"],
        "unaccepted revision combination",
    )
    _require(body["observed_at"] <= f["clock_ms"], "future bundle observation")
    _require(body["effective_from"] < body["effective_to"], "invalid effective interval")
    _require(
        f["clock_ms"] - body["observed_at"] <= p["max_state_age_ms"],
        "state age exceeds max_state_age_ms",
    )
    _require(
        all(t >= body["observed_at"] for t in body["expires_at"].values()),
        "expires_at precedes observed_at",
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
        raw = decode_strict_hex(c["bytes_hex"], label="chunks[].bytes_hex")
        source = decode_strict_hex(c["source_bytes_hex"], label="chunks[].source_bytes_hex")
        representation = decode_strict_hex(
            c["representation_hex"], label="chunks[].representation_hex"
        )
        _require(r["chunk_id"] == c["chunk_id"], "record chunk_id mismatch")
        _require(c["chunk_id"] in body["resources"], "chunk_id missing from bundle resources")
        _require(len(raw) <= profile["limits"]["chunk_bytes"], "chunk_bytes limit exceeded")
        _require(len(source) <= profile["limits"]["source_bytes"], "source_bytes limit exceeded")
        _require(
            len(representation) <= profile["limits"]["representation_bytes"],
            "representation_bytes limit exceeded",
        )
        chunk_matches = digest("CHUNK", raw) == r["chunk_digest"]
        if not chunk_matches:
            actual_errors.add("CHUNK_DIGEST_MISMATCH")
        _require(digest("SOURCE", source) == r["source_digest"], "source_digest mismatch")
        _require(
            digest("REPRESENTATION", representation) == r["text_position"]["repr_digest"],
            "repr_digest mismatch",
        )
        _require(source == representation, "source/representation mismatch")  # utf8-identity@1
        pos = r["text_position"]
        start, end = pos["offset"], pos["offset"] + pos["length"]
        _require(end <= len(representation) and end <= 2**64 - 1, "text_position out of bounds")
        representation[:start].decode("utf-8")
        representation[start:end].decode("utf-8")
        if chunk_matches:
            _require(raw == representation[start:end], "chunk bytes not bound to representation")
        rh = b3(b"AKG:BROKER:RECORD:v1\0" + canonical(r))
        _require(rh.hex() == c["record_hash"], "record_hash mismatch")
        proof = c["proof"]
        # These material fixtures intentionally use the frozen native two-leaf shape.
        _require(
            proof["leaf_count"] == 2 and proof["leaf_index"] in (0, 1),
            "unexpected native proof leaf shape",
        )
        _require(len(proof["steps"]) == 1, "unexpected native proof step count")
        step = proof["steps"][0]
        _require(step["kind"] == "node", "unexpected proof step kind")
        _require(
            step["direction"] == ("right" if proof["leaf_index"] == 0 else "left"),
            "unexpected proof step direction",
        )
        leaf = b3(b"\0" + rh)
        sibling = decode_strict_hex(step["hash"], expected_bytes=32, label="proof.steps[].hash")
        root = (
            b3(b"\1" + leaf + sibling)
            if step["direction"] == "right"
            else b3(b"\1" + sibling + leaf)
        )
        if root.hex() != f["anchors"]["root"]:
            actual_errors.add("PROOF_INVALID")
    _require(f["anchors"]["leaf_count"] == 2, "unexpected anchor leaf_count")
    sem = obs["semantic"]["body"]
    refs = sorted(c["record_hash"] for c in f["chunks"])
    _require(
        sem["claim_digest"] == digest("CLAIM", f["candidate"]["claim"]), "claim_digest mismatch"
    )
    _require(sem["support_set_digest"] == digest("SUPPORT", refs), "support_set_digest mismatch")
    _require(sem["support_refs"] == refs, "support_refs mismatch")
    _require(sem["evaluator"] == p["accepted_evaluator"], "semantic evaluator mismatch")
    if obs["mechanism"]["kind"] == "Derived" and "derivation_artifact" in f:
        m, a = obs["mechanism"], f["derivation_artifact"]
        _require("predicate_span_valid" not in m, "unexpected predicate_span_valid in Derived")
        _require(m["premise_refs"] == refs == a["premise_refs"], "premise_refs mismatch")
        _require(
            m["derivation_artifact_ref"] == digest("DERIVATION", a),
            "derivation_artifact_ref mismatch",
        )
        _require(
            m["rule_id"] + "@" + m["rule_version"] in p["accepted_rules"],
            "unaccepted derivation rule",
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
        _require(t["verdict"] == expected, "transform verdict mismatch")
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
    _require(bool(p["best_effort_permitted"]), "best_effort_permitted must be true")
    hist = f["candidate"]["query"].get("historical_req")
    if exp["decision"] == "AdmitHistorical":
        _require(
            bool(hist and p["historical_permitted"] and body["historical_state"] == "Active"),
            "AdmitHistorical preconditions not met",
        )
        _require(
            body["effective_from"] <= hist["requested_instant"] < body["effective_to"],
            "historical requested_instant outside effective interval",
        )
    payload = exp["released_payload"]
    ordered_unique(payload["chunks"], lambda x: x["chunk_id"])
    _require(
        sum(
            len(decode_strict_hex(c["bytes_hex"], label="released_payload.chunks[].bytes_hex"))
            for c in payload["chunks"]
        )
        <= profile["limits"]["released_bytes"],
        "released_bytes limit exceeded",
    )
    if exp["decision"] in ("Reject", "Exclude"):
        _require(
            payload["chunks"] == [] and payload["claim_status"] == "Omitted",
            "negative decision must omit chunks and claim_status",
        )
        _require(
            "claim" not in payload and "semantic" not in payload,
            "negative decision must omit claim and semantic",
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
                "released chunk per_chunk checks not all clean",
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
                "released chunk does not match bound source",
            )
        _require(bool(payload["chunks"]), "admitted decision must release at least one chunk")
        if exp["decision"] == "AdmitChunksOnly":
            _require(
                "claim" not in payload and "semantic" not in payload,
                "AdmitChunksOnly must omit claim and semantic",
            )
            _require(payload["claim_status"] == "Omitted", "AdmitChunksOnly claim_status mismatch")
            _require(
                payload["restrictions"] == ["ANALYSIS_ONLY", "NO_RELATION_SUPPORT"],
                "AdmitChunksOnly restrictions mismatch",
            )
            _require(exp["flags"] == ["RELATION_OMITTED"], "AdmitChunksOnly flags mismatch")
        else:
            _require(
                payload["claim"] == f["candidate"]["claim"] and payload["semantic"] == sem,
                "released claim/semantic mismatch",
            )
            if f["candidate"]["query"]["purpose"] == "Assertion":
                _require(
                    sem["outcome"] == "Supported"
                    and payload["claim_status"] == "SupportedByEvaluation",
                    "Assertion must be SupportedByEvaluation",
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
            g["operations"] == ["access_check"] and bool(p["grants_permitted"]),
            "grant operations/permission mismatch",
        )
        _require(g["conditions"] == [], "grant conditions must be empty")
    _require(
        sorted(actual_errors) == exp["material_errors"],
        f"material_errors mismatch: {(actual_errors, exp['material_errors'])}",
    )


def main():
    manifest = load(DATA / "manifest.json")
    for rel, sha in manifest["files"].items():
        decode_strict_hex(sha, expected_bytes=32, label=f"manifest sha256 ({rel})")
        path = ROOT / rel
        _require(path.resolve().is_relative_to(ROOT.resolve()), f"path escapes ROOT: {rel}")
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
            f"fixture_bytes limit exceeded: {path.name}",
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
