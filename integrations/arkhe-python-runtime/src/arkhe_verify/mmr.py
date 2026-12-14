"""Offline verification against a root supplied by trusted application config."""

import json
from pathlib import Path

import wasmtime


class VerificationError(ValueError):
    pass


class MmrVerifier:
    def __init__(self, module_path: str | Path):
        config = wasmtime.Config()
        config.consume_fuel = True
        self.engine = wasmtime.Engine(config)
        self.module = wasmtime.Module.from_file(self.engine, str(module_path))
        if self.module.imports:
            raise VerificationError("expected the import-free arkhe-python-bridge module")

    def verify(self, leaf: bytes, proof: dict, trusted_root: bytes) -> bool:
        if not isinstance(leaf, (bytes, bytearray)) or len(leaf) != 32:
            raise VerificationError("leaf must contain 32 bytes")
        if not isinstance(trusted_root, (bytes, bytearray)) or len(trusted_root) != 32:
            raise VerificationError("trusted_root must contain 32 bytes")
        if not isinstance(proof, dict):
            raise VerificationError("proof must be an AKG-MMR-v2 InclusionProof object")
        expected_keys = {"profile", "leaf_index", "total_leaves", "hashes", "directions"}
        if set(proof.keys()) != expected_keys:
            raise VerificationError("proof must contain exact AKG-MMR-v2 InclusionProof fields")
        if proof.get("profile") != "AKG-MMR-v2":
            raise VerificationError("unsupported MMR profile: expected AKG-MMR-v2")
        leaf_index = proof["leaf_index"]
        total_leaves = proof["total_leaves"]
        if type(total_leaves) is not int or total_leaves <= 0:
            raise VerificationError("total_leaves must be a positive integer")
        if type(leaf_index) is not int or not 0 <= leaf_index < total_leaves:
            raise VerificationError("leaf_index must satisfy 0 <= leaf_index < total_leaves")
        payload = json.dumps(
            {
                "leaf": list(leaf),
                "proof": {
                    "profile": "AKG-MMR-v2",
                    "leaf_index": leaf_index,
                    "total_leaves": total_leaves,
                    "hashes": proof["hashes"],
                    "directions": proof["directions"],
                },
                "root": list(trusted_root),
            },
            allow_nan=False,
        ).encode()
        if len(payload) > 65536:
            raise VerificationError("proof request exceeds 64 KiB")
        try:
            with wasmtime.Store(self.engine) as store:
                store.set_fuel(10_000_000)
                store.set_limits(memory_size=32 * 1024 * 1024, instances=1, memories=1)
                exports = wasmtime.Instance(store, self.module, []).exports(store)
                if exports["arkhe_abi_version"](store) != 2:
                    raise VerificationError("unsupported Arkhe ABI")
                if len(payload) > exports["arkhe_input_capacity"](store):
                    raise VerificationError("proof exceeds guest capacity")
                exports["memory"].write(store, payload, exports["arkhe_input_ptr"](store))
                result = exports["arkhe_verify_mmr"](store, len(payload))
        except (wasmtime.WasmtimeError, wasmtime.Trap, KeyError) as error:
            raise VerificationError("WASM verification failed") from error
        if result not in (0, 1):
            raise VerificationError("invalid MMR proof encoding")
        return result == 1
