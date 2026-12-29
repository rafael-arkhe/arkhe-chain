#!/usr/bin/env python3
"""Self-contained, fail-closed verifier for Arkhe MMR Profile v1 golden vectors."""

from __future__ import annotations

import argparse
import json
import re
import sys
import unicodedata
from pathlib import Path
from typing import Any, NoReturn

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_GOLDEN_VECTORS_PATH = ROOT / "tests" / "golden_vectors.json"
DEFAULT_PROFILE_PATH = ROOT / "spec" / "mmr-profile-v1.json"

HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
ALLOWED_DIRECTIONS = frozenset(("left", "right"))
ALLOWED_KINDS = frozenset(("node", "bag"))


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(f"FAIL_CLOSED: {message}")


def _require_dict(value: Any, message: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ValueError(f"FAIL_CLOSED: {message}")
    return value


def _require_list(value: Any, message: str) -> list[Any]:
    if not isinstance(value, list):
        raise ValueError(f"FAIL_CLOSED: {message}")
    return value


def _require_int(value: Any, message: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError(f"FAIL_CLOSED: {message}")
    return value


def _is_hex64(value: Any) -> bool:
    return isinstance(value, str) and HEX64_RE.fullmatch(value) is not None


def _reject_non_finite_json_constant(token: str) -> NoReturn:
    raise ValueError(
        f"FAIL_CLOSED: non-finite JSON constant forbidden by AACA/F0.1 discipline: {token}"
    )


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    seen_nfc: set[str] = set()
    for key, value in pairs:
        try:
            key.encode("utf-8", errors="strict")
        except UnicodeEncodeError as exc:
            raise ValueError(
                "FAIL_CLOSED: invalid UTF-8 JSON key forbidden by AACA/F0.1 discipline"
            ) from exc
        nfc_key = unicodedata.normalize("NFC", key)
        if key in result or nfc_key in seen_nfc:
            raise ValueError(
                f"FAIL_CLOSED: duplicate JSON key forbidden by AACA/F0.1 discipline: {key!r}"
            )
        seen_nfc.add(nfc_key)
        result[key] = value
    return result


def loads_strict_json(raw_text: str) -> Any:
    """Deserialize JSON in strict fail-closed F0.1 mode in O(N) time and space."""
    if not isinstance(raw_text, str):
        raise ValueError(
            f"FAIL_CLOSED: strict JSON input must be str, got {type(raw_text).__name__}"
        )
    try:
        raw_text.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise ValueError(
            "FAIL_CLOSED: invalid UTF-8 JSON payload forbidden by AACA/F0.1 discipline"
        ) from exc
    return json.loads(
        raw_text,
        parse_constant=_reject_non_finite_json_constant,
        object_pairs_hook=_reject_duplicate_json_keys,
    )


def loads_strict_json_object(raw_text: str, *, context: str = "JSON") -> dict[str, Any]:
    parsed = loads_strict_json(raw_text)
    _require(isinstance(parsed, dict), f"{context} must contain a JSON object")
    return parsed


def _load_and_validate_profile(profile_path: Path) -> dict[str, Any]:
    _require(profile_path.is_file(), f"MMR profile file not found: {profile_path}")
    profile = loads_strict_json_object(
        profile_path.read_text(encoding="utf-8"),
        context=str(profile_path),
    )
    profile_ref = _require_dict(
        profile.get("profile_ref"), "mmr-profile-v1.json missing profile_ref object"
    )
    _require(profile_ref.get("profile_id") == "arkhe-mmr", "unexpected profile_ref.profile_id")
    _require(
        _require_int(profile_ref.get("version"), "unexpected profile_ref.version") == 1,
        "unexpected profile_ref.version",
    )
    _require(
        profile_ref.get("digest_algorithm") == "BLAKE3-256",
        "unexpected profile_ref.digest_algorithm",
    )
    _require(_is_hex64(profile_ref.get("digest_hex")), "invalid profile_ref.digest_hex")

    profile_core = _require_dict(
        profile.get("profile_core"), "mmr-profile-v1.json missing profile_core object"
    )
    _require(profile_core.get("profile_id") == "arkhe-mmr", "unexpected profile_core.profile_id")
    _require(
        _require_int(profile_core.get("version"), "unexpected profile_core.version") == 1,
        "unexpected profile_core.version",
    )
    _require(
        profile_core.get("hash_algorithm") == "BLAKE3-256",
        "unexpected profile_core.hash_algorithm",
    )
    _require(
        _require_int(
            profile_core.get("digest_size_bytes"), "unexpected profile_core.digest_size_bytes"
        )
        == 32,
        "unexpected profile_core.digest_size_bytes",
    )
    _require(profile_core.get("leaf_domain_hex") == "00", "unexpected leaf_domain_hex")
    _require(profile_core.get("node_domain_hex") == "01", "unexpected node_domain_hex")
    _require(profile_core.get("bag_domain_hex") == "02", "unexpected bag_domain_hex")
    _require(profile_core.get("empty_mmr") == "invalid", "unexpected empty_mmr policy")
    return profile_ref


def _expected_proof_geometry(leaf_count: int, leaf_index: int) -> tuple[list[str], list[str]]:
    """Compute exact (kinds, directions) sequence for leaf_index in O(log L) time and space."""
    peak_heights = [
        bit for bit in range(leaf_count.bit_length() - 1, -1, -1) if (leaf_count >> bit) & 1
    ]
    num_peaks = len(peak_heights)
    offset = 0
    for peak_pos, height in enumerate(peak_heights):
        span = 1 << height
        if leaf_index < offset + span:
            local_index = leaf_index - offset
            kinds: list[str] = []
            directions: list[str] = []
            for level in range(height):
                kinds.append("node")
                directions.append("left" if ((local_index >> level) & 1) else "right")
            if peak_pos < num_peaks - 1:
                kinds.append("bag")
                directions.append("right")
            for _ in range(peak_pos):
                kinds.append("bag")
                directions.append("left")
            return kinds, directions
        offset += span
    raise ValueError(f"FAIL_CLOSED: leaf_index {leaf_index} out of bounds for {leaf_count} leaves")


def verify_mmr_vectors(
    golden_path: Path = DEFAULT_GOLDEN_VECTORS_PATH,
    profile_path: Path | None = None,
) -> list[int]:
    """Verify WormGraph MMR v1 golden vectors fail-closed and return verified leaf counts."""
    resolved_profile_path = DEFAULT_PROFILE_PATH if profile_path is None else Path(profile_path)
    expected_profile_ref = _load_and_validate_profile(resolved_profile_path)

    resolved_golden_path = Path(golden_path)
    _require(
        resolved_golden_path.is_file(), f"golden vectors file not found: {resolved_golden_path}"
    )
    data = loads_strict_json_object(
        resolved_golden_path.read_text(encoding="utf-8"),
        context=str(resolved_golden_path),
    )

    _require(
        data.get("mmr_profile_ref") == expected_profile_ref,
        "golden_vectors.json mmr_profile_ref does not match spec/mmr-profile-v1.json",
    )

    vectors = _require_list(data.get("vectors"), "vectors must be a non-empty list")
    _require(len(vectors) > 0, "vectors must be a non-empty list")

    seen_ids: set[str] = set()
    mmrs: list[dict[str, Any]] = []
    for raw_entry in vectors:
        entry = _require_dict(raw_entry, "every vector entry must be a JSON object")
        vid = entry.get("id")
        if not isinstance(vid, str) or not vid:
            raise ValueError("FAIL_CLOSED: vector entry missing non-empty string id")
        _require(vid not in seen_ids, f"duplicate vector id: {vid}")
        seen_ids.add(vid)
        if entry.get("component") == "WormGraph MMR":
            mmrs.append(entry)

    _require(len(mmrs) > 0, "no WormGraph MMR vectors found")

    verified_sizes: list[int] = []
    for vec in mmrs:
        vid = vec["id"]
        _require(vec.get("status") == "READY", f"{vid}: status must be READY")
        _require(
            vec.get("profile_ref") == expected_profile_ref,
            f"{vid}: profile_ref does not match spec/mmr-profile-v1.json",
        )

        inp = _require_dict(vec.get("input"), f"{vid}: input must be an object")
        out = _require_dict(vec.get("expected_output"), f"{vid}: expected_output must be an object")

        leaf_count = _require_int(
            inp.get("leaf_count"),
            f"{vid}: leaf_count must be an integer >= 1 (empty_mmr is invalid)",
        )
        _require(
            leaf_count >= 1,
            f"{vid}: leaf_count must be an integer >= 1 (empty_mmr is invalid)",
        )
        expected_mmr_size = 2 * leaf_count - leaf_count.bit_count()
        mmr_size = _require_int(
            inp.get("mmr_size"),
            f"{vid}: mmr_size must be an integer matching 2*leaf_count - popcount(leaf_count)",
        )
        _require(
            mmr_size == expected_mmr_size,
            f"{vid}: mmr_size={mmr_size!r} does not match 2*leaf_count - popcount(leaf_count)={expected_mmr_size}",
        )
        index_base = _require_int(inp.get("index_base"), f"{vid}: index_base must be 0")
        _require(index_base == 0, f"{vid}: index_base must be 0")

        leaves = _require_list(
            inp.get("leaves"),
            f"{vid}: leaves length must equal leaf_count ({leaf_count})",
        )
        _require(
            len(leaves) == leaf_count,
            f"{vid}: leaves length must equal leaf_count ({leaf_count})",
        )
        for leaf_idx, leaf_hex in enumerate(leaves):
            _require(
                _is_hex64(leaf_hex),
                f"{vid}: leaf[{leaf_idx}] must be a 64-char lowercase hex digest",
            )

        target_index = _require_int(
            inp.get("target_index"),
            f"{vid}: target_index out of bounds for leaf_count={leaf_count}",
        )
        _require(
            0 <= target_index < leaf_count,
            f"{vid}: target_index={target_index!r} out of bounds for leaf_count={leaf_count}",
        )

        expected_peaks = leaf_count.bit_count()
        peak_hashes = _require_list(
            out.get("peak_hashes"),
            f"{vid}: peak_hashes length must equal popcount(leaf_count) ({expected_peaks})",
        )
        _require(
            len(peak_hashes) == expected_peaks,
            f"{vid}: peak_hashes length must equal popcount(leaf_count) ({expected_peaks})",
        )
        for peak_idx, peak_hex in enumerate(peak_hashes):
            _require(
                _is_hex64(peak_hex),
                f"{vid}: peak_hashes[{peak_idx}] must be a 64-char lowercase hex digest",
            )

        root_hash_hex = out.get("root_hash_hex")
        _require(
            _is_hex64(root_hash_hex),
            f"{vid}: root_hash_hex must be a 64-char lowercase hex digest",
        )
        if expected_peaks == 1:
            _require(
                root_hash_hex == peak_hashes[0],
                f"{vid}: single-peak MMR root_hash_hex must equal peak_hashes[0]",
            )

        proofs_raw = _require_list(
            out.get("proofs"),
            f"{vid}: proofs length must equal leaf_count ({leaf_count})",
        )
        _require(
            len(proofs_raw) == leaf_count,
            f"{vid}: proofs length must equal leaf_count ({leaf_count})",
        )

        proofs: list[dict[str, Any]] = []
        for idx, raw_proof in enumerate(proofs_raw):
            proof = _require_dict(raw_proof, f"{vid}: proofs[{idx}] must be an object")
            proofs.append(proof)
            p_target = _require_int(
                proof.get("target_index"), f"{vid}: proofs[{idx}].target_index must equal {idx}"
            )
            _require(p_target == idx, f"{vid}: proofs[{idx}].target_index must equal {idx}")
            hashes = _require_list(
                proof.get("inclusion_proof_hashes"),
                f"{vid}: proofs[{idx}] inclusion proof fields must be lists",
            )
            directions = _require_list(
                proof.get("inclusion_proof_directions"),
                f"{vid}: proofs[{idx}] inclusion proof fields must be lists",
            )
            kinds = _require_list(
                proof.get("inclusion_proof_kinds"),
                f"{vid}: proofs[{idx}] inclusion proof fields must be lists",
            )
            _require(
                len(hashes) == len(directions) == len(kinds),
                f"{vid}: proofs[{idx}] mismatched lengths across hashes/directions/kinds",
            )
            for step_idx, digest in enumerate(hashes):
                _require(
                    _is_hex64(digest),
                    f"{vid}: proofs[{idx}].inclusion_proof_hashes[{step_idx}] invalid 64-hex digest",
                )
            for step_idx, direction in enumerate(directions):
                _require(
                    isinstance(direction, str) and direction in ALLOWED_DIRECTIONS,
                    f"{vid}: proofs[{idx}].inclusion_proof_directions[{step_idx}] invalid direction {direction!r}",
                )
            for step_idx, kind in enumerate(kinds):
                _require(
                    isinstance(kind, str) and kind in ALLOWED_KINDS,
                    f"{vid}: proofs[{idx}].inclusion_proof_kinds[{step_idx}] invalid kind {kind!r}",
                )

            expected_kinds, expected_directions = _expected_proof_geometry(leaf_count, idx)
            _require(
                kinds == expected_kinds,
                f"{vid}: proofs[{idx}].inclusion_proof_kinds={kinds!r} != expected {expected_kinds!r}",
            )
            _require(
                directions == expected_directions,
                f"{vid}: proofs[{idx}].inclusion_proof_directions={directions!r} != expected {expected_directions!r}",
            )

        selected_proof = proofs[target_index]
        _require(
            out.get("inclusion_proof_hashes") == selected_proof["inclusion_proof_hashes"]
            and out.get("inclusion_proof_directions")
            == selected_proof["inclusion_proof_directions"]
            and out.get("inclusion_proof_kinds") == selected_proof["inclusion_proof_kinds"],
            f"{vid}: top-level inclusion_proof_* fields do not match proofs[{target_index}]",
        )

        verified_sizes.append(leaf_count)

    return verified_sizes


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Fail-closed verifier for Arkhe MMR Profile v1 golden vectors."
    )
    parser.add_argument(
        "--vectors",
        type=Path,
        default=DEFAULT_GOLDEN_VECTORS_PATH,
        help="Path to golden_vectors.json (default: specs/mmr/tests/golden_vectors.json)",
    )
    parser.add_argument(
        "--profile",
        type=Path,
        default=DEFAULT_PROFILE_PATH,
        help="Path to mmr-profile-v1.json (default: specs/mmr/spec/mmr-profile-v1.json)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _build_arg_parser().parse_args(argv)
    try:
        sizes = verify_mmr_vectors(args.vectors, profile_path=args.profile)
    except (ValueError, OSError) as exc:
        message = str(exc)
        if not message.startswith("FAIL_CLOSED:"):
            message = f"FAIL_CLOSED: {message}"
        print(message, file=sys.stderr)
        return 1
    print(
        "PASS: committed MMR vectors are structurally complete for sizes",
        sizes,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
