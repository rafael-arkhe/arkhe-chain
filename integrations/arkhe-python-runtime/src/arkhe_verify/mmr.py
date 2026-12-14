"""Offline AKG-MMR-v2 verification against a root supplied by trusted application config."""

import json
from pathlib import Path

import wasmtime

AKG_MMR_V2_PROFILE = "AKG-MMR-v2"
MAX_INCLUSION_PROOF_HASHES = 128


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
        if not isinstance(proof, dict) or proof.get("profile") != AKG_MMR_V2_PROFILE:
            raise VerificationError(f"proof must specify profile {AKG_MMR_V2_PROFILE!r}")
        hashes = proof.get("hashes")
        directions = proof.get("directions")
        if (
            not isinstance(hashes, list)
            or not isinstance(directions, list)
            or len(hashes) > MAX_INCLUSION_PROOF_HASHES
            or len(directions) > MAX_INCLUSION_PROOF_HASHES
        ):
            raise VerificationError("proof exceeds AKG-MMR-v2 length bounds")
        if len(trusted_root) != 32:
            raise VerificationError("trusted_root must contain 32 bytes")
        payload = json.dumps(
            {
                "leaf": list(leaf),
                "proof": proof,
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
                    raise VerificationError("unsupported Arkhe ABI (expected v2)")
                if len(payload) > exports["arkhe_input_capacity"](store):
                    raise VerificationError("proof exceeds guest capacity")
                exports["memory"].write(store, payload, exports["arkhe_input_ptr"](store))
                result = exports["arkhe_verify_mmr"](store, len(payload))
        except (wasmtime.WasmtimeError, wasmtime.Trap, KeyError) as error:
            raise VerificationError("WASM verification failed") from error
        if result not in (0, 1):
            raise VerificationError("invalid AKG-MMR-v2 proof encoding")
        return result == 1
