"""Testes negativos fail-closed para o serviço stub petals-relay."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

SERVICE_ROOT = Path(__file__).resolve().parents[1]
if str(SERVICE_ROOT) not in sys.path:
    sys.path.insert(0, str(SERVICE_ROOT))

from petals_relay.server import (  # noqa: E402
    SYNTHETIC_TEST_ONLY,
    UNAVAILABLE,
    PetalsRelayServer,
    ProductionGuard,
    SyntheticAdapterBlocked,
)


def test_neg_p5_petals_stub_must_reject_in_production() -> None:
    """Em modo produção (default), petals-relay deve falhar fechado e expor UNAVAILABLE/SYNTHETIC_TEST_ONLY."""
    server = PetalsRelayServer()

    assert server.CLASSIFICATION == SYNTHETIC_TEST_ONLY
    assert server.status == UNAVAILABLE

    health = server.health_status()
    assert health["status"] == UNAVAILABLE
    assert health["adapter_classification"] == SYNTHETIC_TEST_ONLY
    assert health["fail_closed"] is True
    assert health["verified_transport"] is False

    with pytest.raises(SyntheticAdapterBlocked) as register_exc:
        server.register_layer(0, "127.0.0.1:5001")
    assert register_exc.value.adapter == "petals-relay"
    assert register_exc.value.status == UNAVAILABLE
    assert server.active_layers == {}

    with pytest.raises(SyntheticAdapterBlocked) as forward_exc:
        server.forward_layers("sess-prod", 0, 8, b"tensor-bytes")
    assert forward_exc.value.adapter == "petals-relay"
    assert forward_exc.value.status == UNAVAILABLE


def test_petals_relay_production_guard_default_blocks_explicitly() -> None:
    """ProductionGuard padrão deve operar fail-closed."""
    guard = ProductionGuard()
    assert guard.is_production is True
    assert guard.status == UNAVAILABLE

    server = PetalsRelayServer(guard=guard)
    with pytest.raises(SyntheticAdapterBlocked):
        server.forward_layers("sess-guard", 0, 4, b"payload")


def test_petals_relay_explicit_synthetic_mode_never_claims_forwarded() -> None:
    """Mesmo em modo sintético explícito para testes, nunca retorna status 'forwarded'."""
    server = PetalsRelayServer(guard=ProductionGuard.synthetic_test_only())
    assert server.status == SYNTHETIC_TEST_ONLY

    server.register_layer(0, "127.0.0.1:5001")
    assert server.active_layers == {0: "127.0.0.1:5001"}

    response = server.forward_layers("sess-test", 0, 4, b"abcde")
    assert response["status"] == SYNTHETIC_TEST_ONLY
    assert response["status"] != "forwarded"
    assert response["verified_transport"] is False
    assert response["output_length"] == 5


def test_petals_relay_cli_entrypoint_fails_closed() -> None:
    """Execução direta via __main__ deve encerrar com código != 0 e mensagem FAIL_CLOSED."""
    proc = subprocess.run(
        [sys.executable, str(SERVICE_ROOT / "petals_relay" / "server.py")],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 1
    assert "FAIL_CLOSED" in proc.stderr
    assert UNAVAILABLE in proc.stderr
    assert SYNTHETIC_TEST_ONLY in proc.stderr
