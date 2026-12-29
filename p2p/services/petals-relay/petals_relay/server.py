"""
Serviço de fallback Petals Relay.
Aviso normativo: este componente é um stub sem verificação criptográfica independente
(`arkhe-afir` / TLS autenticado) e falha fechado em modo produção.
"""

import sys
from typing import Any

SYNTHETIC_TEST_ONLY = "SYNTHETIC_TEST_ONLY"
UNAVAILABLE = "UNAVAILABLE"


class SyntheticAdapterBlocked(RuntimeError):
    """Erro fail-closed disparado quando um stub sintético é acionado em modo produção."""

    def __init__(self, adapter: str, reason: str, status: str = UNAVAILABLE) -> None:
        self.adapter = adapter
        self.status = status
        self.reason = reason
        super().__init__(
            f"FAIL_CLOSED: adaptador sintético `{adapter}` ({status}) bloqueado em modo produção: {reason}"
        )


class ProductionGuard:
    """Guarda de runtime fail-closed que bloqueia stubs sintéticos em modo produção."""

    def __init__(self, *, allow_synthetic_test_only: bool = False) -> None:
        self._allow_synthetic_test_only = bool(allow_synthetic_test_only)

    @classmethod
    def production(cls) -> "ProductionGuard":
        """Cria um guarda em modo produção (fail-closed)."""
        return cls(allow_synthetic_test_only=False)

    @classmethod
    def synthetic_test_only(cls) -> "ProductionGuard":
        """Cria um guarda explícito permitindo execução sintética apenas em testes."""
        return cls(allow_synthetic_test_only=True)

    @property
    def is_production(self) -> bool:
        return not self._allow_synthetic_test_only

    @property
    def status(self) -> str:
        return SYNTHETIC_TEST_ONLY if self._allow_synthetic_test_only else UNAVAILABLE

    def ensure_synthetic_allowed(self, adapter: str, reason: str) -> None:
        """Falha fechado com SyntheticAdapterBlocked quando em modo produção."""
        if self.is_production:
            raise SyntheticAdapterBlocked(
                adapter=adapter,
                status=UNAVAILABLE,
                reason=reason,
            )


PETALS_RELAY_STUB_REASON = (
    "relay Petals stub sem verificação criptográfica independente (arkhe-afir / TLS autenticado)"
)


class PetalsRelayServer:
    """Stub de relay Petals fail-closed em produção (UNAVAILABLE / SYNTHETIC_TEST_ONLY)."""

    CLASSIFICATION = SYNTHETIC_TEST_ONLY

    def __init__(self, port: int = 5000, guard: ProductionGuard | None = None) -> None:
        self.port = port
        self.guard = guard if guard is not None else ProductionGuard.production()
        self.active_layers: dict[int, str] = {}

    @property
    def status(self) -> str:
        """Retorna UNAVAILABLE em produção ou SYNTHETIC_TEST_ONLY em modo teste explícito."""
        return self.guard.status

    def health_status(self) -> dict[str, Any]:
        """Expõe status explícito de indisponibilidade/classificação sintética sem sucesso silencioso."""
        return {
            "service": "petals-relay",
            "port": self.port,
            "status": self.status,
            "adapter_classification": self.CLASSIFICATION,
            "fail_closed": self.guard.is_production,
            "verified_transport": False,
            "reason": PETALS_RELAY_STUB_REASON,
        }

    def register_layer(self, layer_id: int, peer_address: str) -> None:
        self.guard.ensure_synthetic_allowed("petals-relay", PETALS_RELAY_STUB_REASON)
        self.active_layers[layer_id] = peer_address

    def forward_layers(
        self, session_id: str, start_layer: int, end_layer: int, tensor_data: bytes
    ) -> dict[str, Any]:
        self.guard.ensure_synthetic_allowed("petals-relay", PETALS_RELAY_STUB_REASON)
        return {
            "session_id": session_id,
            "start_layer": start_layer,
            "end_layer": end_layer,
            "output_length": len(tensor_data),
            "status": SYNTHETIC_TEST_ONLY,
            "verified_transport": False,
        }


if __name__ == "__main__":
    print(
        f"FAIL_CLOSED: petals-relay ({UNAVAILABLE} / {SYNTHETIC_TEST_ONLY}) bloqueado em modo produção: "
        f"{PETALS_RELAY_STUB_REASON}",
        file=sys.stderr,
    )
    raise SystemExit(1)
