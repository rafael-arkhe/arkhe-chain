#!/usr/bin/env python3
"""
Arkhe MMR Profile v1 reference generator backed by canonical PyO3 `arkhe-verify-core`.

This script delegates all BLAKE3 and `arkhe-mmr@1` operations directly to
`arkhe_attestation.mmr` (Rust `arkhe-verify-core`).
"""

from __future__ import annotations

from arkhe_attestation import mmr as _arkhe_mmr


def b3(data: bytes) -> bytes:
    return _arkhe_mmr.blake3_digest(data)


def size(n: int) -> int:
    return _arkhe_mmr.mmr_v1_size(n)


def root(raw: list[bytes]) -> bytes:
    root_bytes, _ = _arkhe_mmr.mmr_v1_build_root_and_proof(raw, 0)
    return root_bytes


def proof(raw: list[bytes], idx: int) -> list[tuple[str, str, bytes]]:
    _, steps = _arkhe_mmr.mmr_v1_build_root_and_proof(raw, idx)
    return [(s["kind"], s["direction"], bytes(s["hash"])) for s in steps]


if __name__ == "__main__":
    assert b3(b"").hex() == "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
    assert b3(b"abc").hex() == "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85"
    for n in (1, 3, 4, 5, 7):
        raw = [i.to_bytes(32, "big") for i in range(1, n + 1)]
        print(f"n={n} mmr_size={size(n)} root={root(raw).hex()}")
        for i in range(n):
            print(" ", i, [(k, d, h.hex()) for k, d, h in proof(raw, i)])
