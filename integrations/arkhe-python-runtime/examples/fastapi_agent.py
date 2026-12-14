"""Run from this directory with uvicorn fastapi_agent:create_app --factory."""

import os

from arkhe_agent_guard import guarded_tool
from arkhe_verify import (
    AuthorizationRejected,
    MmrVerifier,
    SignedAttestationGate,
    VerificationError,
)
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, ConfigDict


class Simulation(BaseModel):
    model_config = ConfigDict(extra="forbid")
    value: int


class Proof(BaseModel):
    model_config = ConfigDict(extra="forbid")
    leaf_hex: str
    leaf_count: int
    proof: list[dict]


def create_app():
    secret_hex = os.environ.get("ARKHE_GATE_ED25519_SECRET")
    secret_key = bytes.fromhex(secret_hex) if secret_hex else None
    gate = SignedAttestationGate(secret_key=secret_key)
    verifier = MmrVerifier()
    # Root comes from server configuration, never from the proof submitter.
    root = bytes.fromhex(os.environ["ARKHE_TRUSTED_ROOT"])
    if len(root) != 32:
        raise ValueError("ARKHE_TRUSTED_ROOT must contain 32 bytes")
    app = FastAPI(title="Arkhe Python local development example")

    @guarded_tool(gate, intent_type="Simulate")
    async def simulate(value: int):
        return {"simulated_value": value * 2}

    @app.post("/agent/simulate")
    async def run(request: Simulation):
        try:
            return await simulate(value=request.value)
        except AuthorizationRejected as error:
            raise HTTPException(403, str(error)) from error
        except (OSError, TimeoutError) as error:
            raise HTTPException(503, "gate unavailable") from error

    @app.post("/verify-mmr-proof")
    def verify(request: Proof):
        try:
            valid = verifier.verify(
                bytes.fromhex(request.leaf_hex), request.leaf_count, request.proof, root
            )
        except (ValueError, VerificationError) as error:
            raise HTTPException(422, str(error)) from error
        if not valid:
            raise HTTPException(403, "proof does not match trusted root")
        return {"verified": True}

    return app
