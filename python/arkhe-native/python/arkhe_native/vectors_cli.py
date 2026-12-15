"""CLI oficial de geração determinística de vetores MMR/BLAKE3 apoiada por `arkhe-native`.

Substitui os scripts duplicados `generate_vectors.py` que existiam em `arkhe-chain`,
`quadratic-agi`, `arkhe-os` e `arkhe-solana`.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from arkhe_native import (
    AKG_MMR_V2_PROFILE_DIGEST_HEX,
    AKG_MMR_V2_PROFILE_ID,
    AKG_MMR_V2_PROFILE_VERSION,
    MMR_V1_PROFILE_DIGEST_HEX,
    MMR_V1_PROFILE_ID,
    MMR_V1_PROFILE_VERSION,
    MmrV2,
    blake3_hex,
    mmr_size,
    mmr_v1_build_root_and_proof,
    mmr_v1_verify_proof_at,
    verify_mmr_v2_inclusion,
)


def generate_mmr_v1_vectors(counts: tuple[int, ...] = (1, 3, 4, 5, 7)) -> dict[str, Any]:
    """Gera vetores determinísticos para o perfil congelado `arkhe-mmr@1`."""
    vectors: list[dict[str, Any]] = []
    for n in counts:
        leaves = [i.to_bytes(32, "big") for i in range(1, n + 1)]
        root_bytes, _ = mmr_v1_build_root_and_proof(leaves, 0)
        proofs = []
        for idx in range(n):
            idx_root, steps = mmr_v1_build_root_and_proof(leaves, idx)
            assert idx_root == root_bytes
            assert mmr_v1_verify_proof_at(leaves[idx], n, idx, steps, root_bytes)
            proofs.append({"leaf_index": idx, "steps": steps})
        vectors.append(
            {
                "leaf_count": n,
                "mmr_size": mmr_size(n),
                "root_hex": root_bytes.hex(),
                "proofs": proofs,
            }
        )
    return {
        "profile_id": MMR_V1_PROFILE_ID,
        "profile_version": MMR_V1_PROFILE_VERSION,
        "profile_digest_hex": MMR_V1_PROFILE_DIGEST_HEX,
        "blake3_empty_hex": blake3_hex(b""),
        "blake3_abc_hex": blake3_hex(b"abc"),
        "vectors": vectors,
    }


def generate_mmr_v2_vectors(counts: tuple[int, ...] = (1, 3, 4, 5, 7)) -> dict[str, Any]:
    """Gera vetores determinísticos para o perfil normativo `AKG-MMR-v2`."""
    vectors: list[dict[str, Any]] = []
    for n in counts:
        mmr = MmrV2()
        leaves = [i.to_bytes(32, "big") for i in range(1, n + 1)]
        for leaf in leaves:
            mmr.append(leaf)
        root_hex = mmr.root_hex()
        proofs = []
        for idx in range(n):
            proof = mmr.inclusion_proof(idx)
            assert verify_mmr_v2_inclusion(
                leaves[idx],
                proof["leaf_index"],
                proof["total_leaves"],
                proof["hashes"],
                proof["directions"],
                root_hex,
                proof["profile"],
            )
            proofs.append(proof)
        vectors.append(
            {
                "leaf_count": n,
                "root_hex": root_hex,
                "peaks_hex": [p.hex() for p in mmr.peaks()],
                "proofs": proofs,
            }
        )
    return {
        "profile_id": AKG_MMR_V2_PROFILE_ID,
        "profile_version": AKG_MMR_V2_PROFILE_VERSION,
        "profile_digest_hex": AKG_MMR_V2_PROFILE_DIGEST_HEX,
        "blake3_empty_hex": blake3_hex(b""),
        "blake3_abc_hex": blake3_hex(b"abc"),
        "vectors": vectors,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="arkhe-vectors",
        description="Gera vetores criptográficos MMR/BLAKE3 canônicos via arkhe-native (Rust).",
    )
    parser.add_argument(
        "--profile",
        choices=("v1", "v2", "all"),
        default="all",
        help="Perfil MMR para geração de vetores (padrão: all).",
    )
    parser.add_argument(
        "--counts",
        default="1,3,4,5,7",
        help="Lista de contagens de folhas separadas por vírgula (padrão: 1,3,4,5,7).",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Caminho opcional de saída JSON; omite para imprimir em stdout.",
    )
    args = parser.parse_args(argv)
    counts = tuple(int(c.strip()) for c in args.counts.split(",") if c.strip())
    if not counts or any(c <= 0 for c in counts):
        parser.error("--counts deve conter inteiros positivos.")

    if args.profile == "v1":
        payload: dict[str, Any] = generate_mmr_v1_vectors(counts)
    elif args.profile == "v2":
        payload = generate_mmr_v2_vectors(counts)
    else:
        payload = {
            "v1": generate_mmr_v1_vectors(counts),
            "v2": generate_mmr_v2_vectors(counts),
        }

    rendered = json.dumps(payload, indent=2, sort_keys=True) + "\n"
    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8")
    else:
        print(rendered, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
